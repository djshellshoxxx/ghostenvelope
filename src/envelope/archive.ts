/**
 * Local multi-file archive (`GEAR` v1) packer and strict unpacker (PROTOCOL.md §6.3).
 */

import {
  GEAR_MAGIC,
  GEAR_VERSION,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ARCHIVE_FILES,
  type Result,
  ok,
  err,
  isUint8Array,
  isSharedBuffer,
  encodeUtf8Strict,
  decodeUtf8Strict,
  isValidEnvelopeFilename,
  isValidMimeAscii,
  wipeBytes,
} from "../shared/index.js";

const GEAR_HEADER_BYTES = 7;
const MAX_FILENAME_UTF8_BYTES = 255;
const MAX_MIME_ASCII_BYTES = 127;

export interface ArchiveFileEntry {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

function readU16BE(buf: Uint8Array, offset: number): number {
  return (buf[offset]! << 8) | buf[offset + 1]!;
}

function writeU16BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 8) & 0xff;
  buf[offset + 1] = value & 0xff;
}

function readU64BE(buf: Uint8Array, offset: number): bigint {
  let value = 0n;
  for (let i = 0; i < 8; i++) {
    value = (value << 8n) | BigInt(buf[offset + i]!);
  }
  return value;
}

function writeU64BE(buf: Uint8Array, offset: number, value: bigint): void {
  let v = value;
  for (let i = 7; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function canonicalArchiveNameKey(name: string): string {
  return name.normalize("NFC").toLowerCase();
}

/**
 * Pack 1..64 validated files into a canonical `GEAR` v1 archive buffer.
 * Enforces strict filename rules, ASCII MIME rules, and case-insensitive + NFC
 * duplicate filename rejection.
 */
export function packArchive(
  entries: readonly ArchiveFileEntry[],
  maxArchiveBytes = HARD_MAX_PAYLOAD_BYTES,
): Result<Uint8Array> {
  if (!Array.isArray(entries) || entries.length === 0) {
    return err("MALFORMED_PAYLOAD", "EMPTY_ARCHIVE", "Archive must contain at least 1 file.");
  }
  if (entries.length > MAX_ARCHIVE_FILES) {
    return err(
      "RESOURCE_LIMIT",
      "ARCHIVE_FILE_COUNT_EXCEEDED",
      "Archive exceeds the maximum limit of 64 files.",
    );
  }

  const seenNames = new Set<string>();
  const prepared: Array<{
    readonly nameBytes: Uint8Array;
    readonly mimeBytes: Uint8Array;
    readonly data: Uint8Array;
  }> = [];

  let totalBytes = GEAR_HEADER_BYTES;

  try {
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      if (entry === null || typeof entry !== "object") {
        return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_ENTRY", "Archive entry is malformed.");
      }
      if (!isValidEnvelopeFilename(entry.filename, false)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_ARCHIVE_FILENAME",
          "Archive contains an invalid or unsafe filename.",
        );
      }
      const dedupKey = canonicalArchiveNameKey(entry.filename);
      if (seenNames.has(dedupKey)) {
        return err(
          "MALFORMED_PAYLOAD",
          "DUPLICATE_ARCHIVE_FILENAME",
          "Archive contains duplicate filenames (case-insensitive NFC collision).",
        );
      }
      seenNames.add(dedupKey);

      if (!isValidMimeAscii(entry.mimeType)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_ARCHIVE_MIME",
          "Archive entry contains an invalid MIME type.",
        );
      }
      if (!isUint8Array(entry.bytes) || isSharedBuffer(entry.bytes)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_ARCHIVE_FILE_BYTES",
          "Archive entry bytes must be a non-shared Uint8Array.",
        );
      }

      const nameBytes = encodeUtf8Strict(entry.filename);
      const mimeBytes = encodeUtf8Strict(entry.mimeType);
      if (
        nameBytes === null ||
        nameBytes.byteLength < 1 ||
        nameBytes.byteLength > MAX_FILENAME_UTF8_BYTES ||
        mimeBytes === null ||
        mimeBytes.byteLength > MAX_MIME_ASCII_BYTES
      ) {
        wipeBytes(nameBytes, mimeBytes);
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_ARCHIVE_METADATA",
          "Archive entry metadata failed encoding validation.",
        );
      }

      const entryOverhead = 2 + nameBytes.byteLength + 2 + mimeBytes.byteLength + 8;
      const nextTotal = totalBytes + entryOverhead + entry.bytes.byteLength;
      if (nextTotal > maxArchiveBytes) {
        wipeBytes(nameBytes, mimeBytes);
        return err(
          "RESOURCE_LIMIT",
          "ARCHIVE_SIZE_LIMIT_EXCEEDED",
          "Archive exceeds the maximum payload size ceiling.",
        );
      }
      totalBytes = nextTotal;
      prepared.push({ nameBytes, mimeBytes, data: entry.bytes });
    }

    const out = new Uint8Array(totalBytes);
    out[0] = GEAR_MAGIC[0];
    out[1] = GEAR_MAGIC[1];
    out[2] = GEAR_MAGIC[2];
    out[3] = GEAR_MAGIC[3];
    out[4] = GEAR_VERSION;
    writeU16BE(out, 5, prepared.length);

    let pos = GEAR_HEADER_BYTES;
    for (let i = 0; i < prepared.length; i++) {
      const item = prepared[i]!;
      writeU16BE(out, pos, item.nameBytes.byteLength);
      pos += 2;
      out.set(item.nameBytes, pos);
      pos += item.nameBytes.byteLength;

      writeU16BE(out, pos, item.mimeBytes.byteLength);
      pos += 2;
      out.set(item.mimeBytes, pos);
      pos += item.mimeBytes.byteLength;

      writeU64BE(out, pos, BigInt(item.data.byteLength));
      pos += 8;
      out.set(item.data, pos);
      pos += item.data.byteLength;
    }

    return ok(out);
  } finally {
    for (let i = 0; i < prepared.length; i++) {
      const item = prepared[i]!;
      wipeBytes(item.nameBytes, item.mimeBytes);
    }
  }
}

/**
 * Strictly unpack and validate a `GEAR` v1 archive buffer.
 * Rejects bad headers, >64 or 0 files, unsafe filenames, case-insensitive+NFC
 * collisions, BigInt-overflow lengths, truncation, and trailing bytes.
 */
export function unpackArchive(
  bytes: Uint8Array,
  maxArchiveBytes = HARD_MAX_PAYLOAD_BYTES,
): Result<readonly ArchiveFileEntry[]> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_ARCHIVE_BUFFER",
      "Archive input must be a non-shared Uint8Array.",
    );
  }
  if (bytes.byteLength > maxArchiveBytes) {
    return err(
      "RESOURCE_LIMIT",
      "ARCHIVE_SIZE_LIMIT_EXCEEDED",
      "Archive exceeds the maximum payload size ceiling.",
    );
  }
  const end = bytes.byteLength;
  if (end < GEAR_HEADER_BYTES) {
    return err("MALFORMED_PAYLOAD", "TRUNCATED_GEAR_HEADER", "GEAR archive header is truncated.");
  }
  if (
    bytes[0] !== GEAR_MAGIC[0] ||
    bytes[1] !== GEAR_MAGIC[1] ||
    bytes[2] !== GEAR_MAGIC[2] ||
    bytes[3] !== GEAR_MAGIC[3]
  ) {
    return err("MALFORMED_PAYLOAD", "INVALID_GEAR_MAGIC", "Payload is not a valid GEAR v1 archive.");
  }
  if (bytes[4] !== GEAR_VERSION) {
    return err("MALFORMED_PAYLOAD", "UNSUPPORTED_GEAR_VERSION", "Unsupported GEAR archive version.");
  }

  const fileCount = readU16BE(bytes, 5);
  if (fileCount < 1 || fileCount > MAX_ARCHIVE_FILES) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_GEAR_FILE_COUNT",
      "GEAR archive file count must be between 1 and 64.",
    );
  }

  const entries: ArchiveFileEntry[] = [];
  const seenNames = new Set<string>();
  let pos = GEAR_HEADER_BYTES;
  let succeeded = false;

  try {
    for (let i = 0; i < fileCount; i++) {
      if (end - pos < 2) {
        return err("MALFORMED_PAYLOAD", "TRUNCATED_GEAR_ENTRY", "GEAR archive entry is truncated.", pos);
      }
      const nameLen = readU16BE(bytes, pos);
      pos += 2;
      if (nameLen < 1 || nameLen > MAX_FILENAME_UTF8_BYTES || end - pos < nameLen) {
        return err("MALFORMED_PAYLOAD", "INVALID_GEAR_NAME_LENGTH", "GEAR entry filename length is invalid.", pos);
      }
      const filename = decodeUtf8Strict(bytes.subarray(pos, pos + nameLen));
      pos += nameLen;
      if (filename === null || !isValidEnvelopeFilename(filename, false)) {
        return err("MALFORMED_PAYLOAD", "INVALID_GEAR_FILENAME", "GEAR entry contains an invalid filename.", pos);
      }

      const dedupKey = canonicalArchiveNameKey(filename);
      if (seenNames.has(dedupKey)) {
        return err(
          "MALFORMED_PAYLOAD",
          "DUPLICATE_ARCHIVE_FILENAME",
          "GEAR archive contains duplicate filenames (case-insensitive NFC collision).",
          pos,
        );
      }
      seenNames.add(dedupKey);

      if (end - pos < 2) {
        return err("MALFORMED_PAYLOAD", "TRUNCATED_GEAR_MIME", "GEAR entry MIME header is truncated.", pos);
      }
      const mimeLen = readU16BE(bytes, pos);
      pos += 2;
      if (mimeLen > MAX_MIME_ASCII_BYTES || end - pos < mimeLen) {
        return err("MALFORMED_PAYLOAD", "INVALID_GEAR_MIME_LENGTH", "GEAR entry MIME length is invalid.", pos);
      }
      const mimeType = decodeUtf8Strict(bytes.subarray(pos, pos + mimeLen));
      pos += mimeLen;
      if (mimeType === null || !isValidMimeAscii(mimeType)) {
        return err("MALFORMED_PAYLOAD", "INVALID_GEAR_MIME", "GEAR entry contains an invalid MIME type.", pos);
      }

      if (end - pos < 8) {
        return err("MALFORMED_PAYLOAD", "TRUNCATED_GEAR_DATA_LENGTH", "GEAR entry data length is truncated.", pos);
      }
      const dataLenBig = readU64BE(bytes, pos);
      pos += 8;
      if (dataLenBig > BigInt(end - pos)) {
        return err("MALFORMED_PAYLOAD", "TRUNCATED_GEAR_DATA", "GEAR entry data exceeds archive bounds.", pos);
      }
      const dataLen = Number(dataLenBig);
      const dataCopy = bytes.slice(pos, pos + dataLen);
      pos += dataLen;

      entries.push({ filename, mimeType, bytes: dataCopy });
    }

    if (pos !== end) {
      return err(
        "MALFORMED_PAYLOAD",
        "GEAR_TRAILING_BYTES",
        "GEAR archive contains unexpected trailing bytes.",
        pos,
      );
    }

    succeeded = true;
    return ok(entries);
  } finally {
    if (!succeeded) {
      for (const entry of entries) wipeBytes(entry.bytes);
    }
  }
}
