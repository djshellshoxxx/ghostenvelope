/**
 * `GENV` v1 & v2 envelope binary contracts, pre-crypto outer framing parsers,
 * unified `inspectEnvelope` version dispatcher, v1 inner header encoder/parser,
 * and v1 AAD/subkey/nonce builders.
 */

import {
  AEAD_ID,
  AEAD_TAG_BYTES,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GENV_HEADER_BASE_BYTES,
  GENV_MAGIC,
  GENV_V2_HEADER_BASE_BYTES,
  GENV_V2_HPKE_SLOT_BYTES,
  GENV_V2_MAX_ENVELOPE_BYTES,
  GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT,
  GENV_V2_MAX_SLOT_CAPACITY_BYTES,
  GENV_V2_MIN_SLOT_CAPACITY_BYTES,
  GENV_V2_PW_WRAP_BYTES,
  GENV_V2_SHARED_ARGON2_BYTES,
  GENV_V2_VERSION,
  GENV_VERSION,
  HARD_MAX_PAYLOAD_BYTES,
  INNER_HEADER_VERSION,
  KEY_COMMIT_BYTES,
  MAX_CHUNK_SIZE_EXP,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  MAX_INNER_OVERHEAD_BYTES,
  MAX_PADDING_BYTES,
  MAX_RECIPIENT_SLOTS,
  MIN_CHUNK_SIZE_EXP,
  MIN_INNER_HEADER_BYTES,
  PAYLOAD_KIND_ID,
  PER_KIND_MAX_PAYLOAD_BYTES,
  SLOT_HPKE_BODY_BYTES,
  SLOT_PW_BODY_BYTES,
  SLOT_TYPE,
  type AeadSuite,
  type Argon2Params,
  type Argon2Preset,
  type PayloadKind,
  type Result,
  ok,
  err,
  isUint8Array,
  isSharedBuffer,
  isPayloadKind,
  decodeUtf8Strict,
  encodeUtf8Strict,
  isValidEnvelopeFilename,
  isValidMimeAscii,
  wipeBytes,
} from "../shared/index.js";
import {
  aeadNonceLength,
  hkdfSha256,
  sha256Concat,
  validateArgon2Params,
} from "../crypto/index.js";
import type { EnvelopePolicyHooks, OpenedPolicySummary } from "../policy/types.js";
import { type ArchiveFileEntry, unpackArchive } from "./archive.js";

const utf8Encoder = new TextEncoder();

export const WRAP_PW_DOMAIN = utf8Encoder.encode("GhostEnvelope-v1-Wrap-PW\0");
export const HPKE_SLOT_INFO = utf8Encoder.encode("GhostEnvelope-v1-HPKE-X25519");
export const WRAP_HPKE_DOMAIN = utf8Encoder.encode("GhostEnvelope-v1-Wrap-HPKE-X25519\0");
export const KEY_COMMIT_INFO = utf8Encoder.encode("GhostEnvelope-v1-KeyCommit");
export const PAYLOAD_KEY_INFO = utf8Encoder.encode("GhostEnvelope-v1-PayloadKey");
export const NONCE_PREFIX_INFO = utf8Encoder.encode("GhostEnvelope-v1-NoncePrefix");
export const CHUNK_AAD_DOMAIN = utf8Encoder.encode("GENV1-CHK\0");

const MAX_U32_CHUNKS = 0x1_0000_0000;
const MAX_FILENAME_UTF8_BYTES = 255;
const MAX_MIME_ASCII_BYTES = 127;

export type RecipientSpec =
  | {
      readonly type: "password";
      readonly password: string;
      readonly preset?: Argon2Preset;
      readonly params?: Argon2Params;
    }
  | {
      readonly type: "x25519";
      readonly publicKey: Uint8Array;
    };

export interface SealRequest {
  readonly kind: PayloadKind;
  readonly payload?: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename?: string;
  readonly mimeType?: string;
  readonly aead?: AeadSuite;
  readonly recipients: readonly RecipientSpec[];
  readonly padding?: boolean;
  readonly chunkSizeExp?: number;
}

export type UnlockCredential =
  | { readonly type: "password"; readonly password: string }
  | { readonly type: "x25519"; readonly privateKey: Uint8Array };

export interface EnvelopeInspection {
  readonly version: 1 | 2;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly chunkSizeBytes: number;
  readonly chunkCount: number;
  readonly totalBytes: number;
  readonly headerBytes: number;
  readonly hasPasswordSlot: boolean;
  readonly passwordKdf?: Argon2Params;
  readonly recipientKeySlotCount: number;
  readonly slotCapacityBytes?: number;
  readonly deniableFormat?: boolean;
}

export interface OpenedEnvelope {
  readonly kind: PayloadKind;
  readonly payload: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename: string;
  readonly mimeType: string;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly authenticated: true;
  readonly envelopeVersion?: 1 | 2;
  readonly policy?: OpenedPolicySummary;
}

export interface EnvelopeOptions {
  readonly maxPayloadBytes?: number;
  readonly policyHooks?: EnvelopePolicyHooks;
}

export interface ParsedPasswordSlot {
  readonly params: Argon2Params;
  readonly salt: Uint8Array;
  readonly wrapNonce: Uint8Array;
  readonly wrappedFk: Uint8Array;
}

export interface ParsedHpkeSlot {
  readonly enc: Uint8Array;
  readonly wrappedFk: Uint8Array;
}

export interface ParsedOuterEnvelope {
  readonly headerBase: Uint8Array;
  readonly publicHeader: Uint8Array;
  readonly keyCommit: Uint8Array;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly chunkSizeExp: number;
  readonly chunkSizeBytes: number;
  readonly fileId: Uint8Array;
  readonly passwordSlot: ParsedPasswordSlot | null;
  readonly hpkeSlots: readonly ParsedHpkeSlot[];
  readonly chunksOffset: number;
  readonly chunkCount: number;
  readonly totalPlaintextBytes: number;
  readonly inspection: EnvelopeInspection;
}

export interface ParsedV2HpkeSlot {
  readonly enc: Uint8Array;
  readonly wrappedSlotSecret: Uint8Array;
}

export interface ParsedV2Compartment {
  readonly index: 0 | 1;
  readonly wrapNonce: Uint8Array;
  readonly wrappedSlotSecret: Uint8Array;
  readonly hpkeSlots: readonly ParsedV2HpkeSlot[];
  readonly keyCommit: Uint8Array;
  readonly streamOffset: number;
}

export interface ParsedOuterEnvelopeV2 {
  readonly headerBase: Uint8Array;
  readonly sharedArgon2: Uint8Array;
  readonly publicHeader: Uint8Array;
  readonly aead: AeadSuite;
  readonly chunkSizeExp: number;
  readonly chunkSizeBytes: number;
  readonly fileId: Uint8Array;
  readonly slotCapacityBytes: number;
  readonly hpkeSlotsPerCompartment: number;
  readonly kdfParams: Argon2Params;
  readonly sharedSalt: Uint8Array;
  readonly chunkCount: number;
  readonly compartmentWireBytes: number;
  readonly compartments: readonly [ParsedV2Compartment, ParsedV2Compartment];
  readonly inspection: EnvelopeInspection;
}

export interface ParsedInnerStream {
  readonly kind: PayloadKind;
  readonly payload: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename: string;
  readonly mimeType: string;
}

export interface EnvelopeSubkeys {
  readonly keyCommit: Uint8Array;
  readonly payloadKey: Uint8Array;
  readonly noncePrefix: Uint8Array;
}

export function readU16BE(buf: Uint8Array, offset: number): number {
  return (buf[offset]! << 8) | buf[offset + 1]!;
}

export function writeU16BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 8) & 0xff;
  buf[offset + 1] = value & 0xff;
}

export function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0
  );
}

export function writeU32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

export function readU64BE(buf: Uint8Array, offset: number): bigint {
  let value = 0n;
  for (let i = 0; i < 8; i++) {
    value = (value << 8n) | BigInt(buf[offset + i]!);
  }
  return value;
}

export function writeU64BE(buf: Uint8Array, offset: number, value: bigint): void {
  let v = value;
  for (let i = 7; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function resolveMaxPayloadBytes(options?: EnvelopeOptions): Result<number> {
  const max = options?.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  if (!Number.isInteger(max) || max < 1 || max > HARD_MAX_PAYLOAD_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_MAX_PAYLOAD_LIMIT",
      "Configured maxPayloadBytes exceeds the hard 128 MiB protocol ceiling.",
    );
  }
  return ok(max);
}

export function aeadSuiteToId(suite: AeadSuite): number | null {
  if (suite === "xchacha20-poly1305") return AEAD_ID.XCHACHA20_POLY1305;
  if (suite === "aes-256-gcm") return AEAD_ID.AES_256_GCM;
  return null;
}

export function aeadIdToSuite(id: number): AeadSuite | null {
  if (id === AEAD_ID.XCHACHA20_POLY1305) return "xchacha20-poly1305";
  if (id === AEAD_ID.AES_256_GCM) return "aes-256-gcm";
  return null;
}

export function payloadKindIdToKind(id: number): PayloadKind | null {
  switch (id) {
    case PAYLOAD_KIND_ID.file:
      return "file";
    case PAYLOAD_KIND_ID.note:
      return "note";
    case PAYLOAD_KIND_ID.archive:
      return "archive";
    case PAYLOAD_KIND_ID["ghostpay-payment-request"]:
      return "ghostpay-payment-request";
    case PAYLOAD_KIND_ID["ghostpay-receipt"]:
      return "ghostpay-receipt";
    default:
      return null;
  }
}

/**
 * `SHA-256("GhostEnvelope-v1-Wrap-PW\0" || headerBase || u32BE(m) || u32BE(t) || u8(p) || salt || wrapNonce)`
 */
export function buildPasswordSlotAad(
  headerBase28: Uint8Array,
  params: Argon2Params,
  salt16: Uint8Array,
  wrapNonce24: Uint8Array,
): Uint8Array {
  const paramBytes = new Uint8Array(9);
  writeU32BE(paramBytes, 0, params.memoryKiB);
  writeU32BE(paramBytes, 4, params.iterations);
  paramBytes[8] = params.parallelism;
  return sha256Concat(WRAP_PW_DOMAIN, headerBase28, paramBytes, salt16, wrapNonce24);
}

/**
 * `SHA-256("GhostEnvelope-v1-Wrap-HPKE-X25519\0" || headerBase)`
 */
export function buildHpkeSlotAad(headerBase28: Uint8Array): Uint8Array {
  return sha256Concat(WRAP_HPKE_DOMAIN, headerBase28);
}

/**
 * Derive `keyCommit`, `payloadKey`, and `noncePrefix` from `FK` and `headerHash`.
 */
export function deriveEnvelopeSubkeys(
  fk32: Uint8Array,
  headerHash32: Uint8Array,
  aead: AeadSuite,
): EnvelopeSubkeys {
  const keyCommit = hkdfSha256(fk32, headerHash32, KEY_COMMIT_INFO, KEY_COMMIT_BYTES);
  const payloadKey = hkdfSha256(fk32, headerHash32, PAYLOAD_KEY_INFO, 32);
  const noncePrefix = hkdfSha256(fk32, headerHash32, NONCE_PREFIX_INFO, aeadNonceLength(aead));
  return { keyCommit, payloadKey, noncePrefix };
}

/**
 * Build deterministic per-chunk nonce:
 * `noncePrefix XOR (0..0 || u64_BE(chunkIndex) || u8(isFinal))`
 */
export function buildChunkNonce(
  noncePrefix: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
): Uint8Array {
  const n = noncePrefix.byteLength;
  const nonce = new Uint8Array(noncePrefix);
  const mask = new Uint8Array(n);
  writeU64BE(mask, n - 9, BigInt(chunkIndex));
  mask[n - 1] = isFinal ? 0x01 : 0x00;
  for (let k = 0; k < n; k++) {
    nonce[k] = nonce[k]! ^ mask[k]!;
  }
  return nonce;
}

/**
 * Build 55-byte per-chunk AAD:
 * `"GENV1-CHK\0" (10 B) || headerHash (32 B) || u64_BE(i) (8 B) || u8(isFinal) (1 B) || u32_BE(ptLen) (4 B)`
 */
export function buildChunkAad(
  headerHash32: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
  plaintextLen: number,
): Uint8Array {
  const aad = new Uint8Array(55);
  aad.set(CHUNK_AAD_DOMAIN, 0);
  aad.set(headerHash32, 10);
  writeU64BE(aad, 42, BigInt(chunkIndex));
  aad[50] = isFinal ? 0x01 : 0x00;
  writeU32BE(aad, 51, plaintextLen);
  return aad;
}

/**
 * Encode the encrypted `innerHeader` (18..400 bytes) per PROTOCOL.md §6.1.
 */
export function encodeInnerHeader(params: {
  readonly kind: PayloadKind;
  readonly filename: string;
  readonly mimeType: string;
  readonly payloadLength: number;
  readonly paddingLength: number;
}): Result<Uint8Array> {
  if (!isValidEnvelopeFilename(params.filename, true)) {
    return err("MALFORMED_PAYLOAD", "INVALID_FILENAME", "Envelope filename is invalid or unsafe.");
  }
  if (!isValidMimeAscii(params.mimeType)) {
    return err("MALFORMED_PAYLOAD", "INVALID_MIME_TYPE", "Envelope MIME type must be printable ASCII (<= 127 bytes).");
  }
  if (!isPayloadKind(params.kind)) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported envelope payload kind.");
  }
  const kindId = PAYLOAD_KIND_ID[params.kind];
  const nameBytes = encodeUtf8Strict(params.filename);
  const mimeBytes = encodeUtf8Strict(params.mimeType);
  try {
    if (
      nameBytes === null ||
      nameBytes.byteLength > MAX_FILENAME_UTF8_BYTES ||
      mimeBytes === null ||
      mimeBytes.byteLength > MAX_MIME_ASCII_BYTES
    ) {
      return err("MALFORMED_PAYLOAD", "INVALID_INNER_METADATA", "Envelope inner metadata failed encoding validation.");
    }
    if (!Number.isSafeInteger(params.payloadLength) || params.payloadLength < 0) {
      return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_LENGTH", "Payload length must be a non-negative integer.");
    }
    if (
      !Number.isInteger(params.paddingLength) ||
      params.paddingLength < 0 ||
      params.paddingLength > MAX_PADDING_BYTES
    ) {
      return err("MALFORMED_ENVELOPE", "INVALID_PADDING_LENGTH", "Padding length is out of bounds.");
    }

    const totalLen = MIN_INNER_HEADER_BYTES + nameBytes.byteLength + mimeBytes.byteLength;
    const out = new Uint8Array(totalLen);
    let pos = 0;
    out[pos++] = INNER_HEADER_VERSION;
    out[pos++] = kindId;
    writeU16BE(out, pos, nameBytes.byteLength);
    pos += 2;
    out.set(nameBytes, pos);
    pos += nameBytes.byteLength;
    writeU16BE(out, pos, mimeBytes.byteLength);
    pos += 2;
    out.set(mimeBytes, pos);
    pos += mimeBytes.byteLength;
    writeU64BE(out, pos, BigInt(params.payloadLength));
    pos += 8;
    writeU32BE(out, pos, params.paddingLength);

    return ok(out);
  } finally {
    wipeBytes(nameBytes, mimeBytes);
  }
}

/**
 * Perform the complete pre-crypto outer framing pass over a `GENV` v1 envelope:
 * validates magic, size limits, Header Base, Recipient Slots, Argon2id DoS
 * bounds, 32-byte keyCommit presence, and every chunk frame through exact EOF
 * at `isFinal = 1`. Performs ZERO cryptographic work and allocates ZERO output.
 */
export function parseOuterEnvelope(
  bytes: Uint8Array,
  options?: EnvelopeOptions,
): Result<ParsedOuterEnvelope> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_INPUT_BUFFER",
      "Envelope input must be a non-shared Uint8Array.",
    );
  }

  const end = bytes.byteLength;
  if (
    end < 4 ||
    bytes[0] !== GENV_MAGIC[0] ||
    bytes[1] !== GENV_MAGIC[1] ||
    bytes[2] !== GENV_MAGIC[2] ||
    bytes[3] !== GENV_MAGIC[3]
  ) {
    return err("UNSUPPORTED_FORMAT", "INVALID_GENV_MAGIC", "Data is not a GhostEnvelope (GENV) file.", 0);
  }

  const maxPayloadRes = resolveMaxPayloadBytes(options);
  if (!maxPayloadRes.ok) return maxPayloadRes;
  const maxPayloadBytes = maxPayloadRes.value;

  const maxEnvelopeFileBytes = maxPayloadBytes + MAX_ENVELOPE_OVERHEAD_BYTES;
  if (end > maxEnvelopeFileBytes) {
    return err(
      "RESOURCE_LIMIT",
      "ENVELOPE_FILE_SIZE_EXCEEDED",
      "Envelope exceeds the maximum allowed file size ceiling.",
    );
  }

  if (end < 5) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_HEADER_BASE", "Envelope header base is truncated.", 0);
  }

  const version = bytes[4]!;
  if (version !== GENV_VERSION) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_ENVELOPE_VERSION", "Unsupported GhostEnvelope version.", 4);
  }

  if (end < GENV_HEADER_BASE_BYTES) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_HEADER_BASE", "Envelope header base is truncated.", 0);
  }

  const aead = aeadIdToSuite(bytes[5]!);
  if (aead === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_ID", "Unsupported envelope AEAD identifier.", 5);
  }

  const flags = bytes[6]!;
  if ((flags & 0xfe) !== 0) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_FLAGS", "Envelope header contains unknown flag bits.", 6);
  }
  const padded = (flags & 0x01) === 0x01;

  if (bytes[25]! !== 0 || bytes[26]! !== 0 || bytes[27]! !== 0) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_HEADER", "Envelope header contains non-zero reserved bytes.", 25);
  }

  const chunkSizeExp = bytes[7]!;
  if (chunkSizeExp < MIN_CHUNK_SIZE_EXP || chunkSizeExp > MAX_CHUNK_SIZE_EXP) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_CHUNK_SIZE_EXP",
      "Envelope chunk size exponent must be between 14 and 20.",
      7,
    );
  }
  const chunkSizeBytes = 1 << chunkSizeExp;

  const recipientCount = bytes[24]!;
  if (recipientCount < 1 || recipientCount > MAX_RECIPIENT_SLOTS) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_RECIPIENT_COUNT",
      "Envelope recipient count must be between 1 and 16.",
      24,
    );
  }

  const headerBase = bytes.subarray(0, GENV_HEADER_BASE_BYTES);
  const fileId = bytes.subarray(8, 24);

  let pos = GENV_HEADER_BASE_BYTES;
  let passwordSlot: ParsedPasswordSlot | null = null;
  const hpkeSlots: ParsedHpkeSlot[] = [];

  for (let s = 0; s < recipientCount; s++) {
    if (end - pos < 3) {
      return err("MALFORMED_ENVELOPE", "TRUNCATED_SLOT_HEADER", "Recipient slot header is truncated.", pos);
    }
    const slotType = bytes[pos]!;
    const slotBodyLen = readU16BE(bytes, pos + 1);
    pos += 3;

    if (slotType === SLOT_TYPE.ARGON2ID_PW) {
      if (passwordSlot !== null) {
        return err(
          "MALFORMED_ENVELOPE",
          "DUPLICATE_PASSWORD_SLOT",
          "Envelope contains more than one password recipient slot.",
          pos - 3,
        );
      }
      if (slotBodyLen !== SLOT_PW_BODY_BYTES) {
        return err(
          "MALFORMED_ENVELOPE",
          "INVALID_PW_SLOT_LENGTH",
          "Password slot body length must be exactly 97 bytes.",
          pos - 2,
        );
      }
      if (end - pos < SLOT_PW_BODY_BYTES) {
        return err("MALFORMED_ENVELOPE", "TRUNCATED_PW_SLOT", "Password slot body is truncated.", pos);
      }
      const memoryKiB = readU32BE(bytes, pos);
      const iterations = readU32BE(bytes, pos + 4);
      const parallelism = bytes[pos + 8]!;
      const validKdf = validateArgon2Params({
        memoryKiB,
        iterations,
        parallelism: parallelism as 1,
      });
      if (!validKdf.ok) {
        return err(validKdf.error.code, validKdf.error.reason, validKdf.error.message, pos);
      }
      passwordSlot = {
        params: validKdf.value,
        salt: bytes.subarray(pos + 9, pos + 25),
        wrapNonce: bytes.subarray(pos + 25, pos + 49),
        wrappedFk: bytes.subarray(pos + 49, pos + 97),
      };
      pos += SLOT_PW_BODY_BYTES;
    } else if (slotType === SLOT_TYPE.HPKE_X25519_BASE) {
      if (slotBodyLen !== SLOT_HPKE_BODY_BYTES) {
        return err(
          "MALFORMED_ENVELOPE",
          "INVALID_HPKE_SLOT_LENGTH",
          "HPKE slot body length must be exactly 80 bytes.",
          pos - 2,
        );
      }
      if (end - pos < SLOT_HPKE_BODY_BYTES) {
        return err("MALFORMED_ENVELOPE", "TRUNCATED_HPKE_SLOT", "HPKE slot body is truncated.", pos);
      }
      hpkeSlots.push({
        enc: bytes.subarray(pos, pos + 32),
        wrappedFk: bytes.subarray(pos + 32, pos + 80),
      });
      pos += SLOT_HPKE_BODY_BYTES;
    } else {
      return err(
        "UNSUPPORTED_VERSION",
        "UNSUPPORTED_SLOT_TYPE",
        "Envelope contains an unsupported recipient slot type.",
        pos - 3,
      );
    }
  }

  const publicHeaderEnd = pos;
  const publicHeader = bytes.subarray(0, publicHeaderEnd);

  if (end - pos < KEY_COMMIT_BYTES) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_KEY_COMMIT", "Envelope key commitment tag is truncated.", pos);
  }
  const keyCommit = bytes.subarray(pos, pos + KEY_COMMIT_BYTES);
  pos += KEY_COMMIT_BYTES;

  const chunksOffset = pos;
  const maxDecryptedStreamBytes = maxPayloadBytes + MAX_INNER_OVERHEAD_BYTES;
  const fullChunkCtLen = chunkSizeBytes + AEAD_TAG_BYTES;
  const minChunkCtLen = AEAD_TAG_BYTES + 1;

  let chunkCount = 0;
  let totalPlaintextBytes = 0;
  let sawFinal = false;

  while (pos < end) {
    if (sawFinal) {
      return err(
        "MALFORMED_ENVELOPE",
        "TRAILING_BYTES_AFTER_FINAL_CHUNK",
        "Envelope contains unexpected trailing bytes after the final chunk.",
        pos,
      );
    }
    if (chunkCount >= MAX_U32_CHUNKS) {
      return err(
        "RESOURCE_LIMIT",
        "CHUNK_COUNT_LIMIT_EXCEEDED",
        "Envelope exceeds the maximum chunk count.",
        pos,
      );
    }
    if (end - pos < CHUNK_FRAME_HEADER_BYTES) {
      return err("MALFORMED_ENVELOPE", "TRUNCATED_CHUNK_HEADER", "Chunk frame header is truncated.", pos);
    }
    const chunkFlags = bytes[pos]!;
    const ciphertextLen = readU32BE(bytes, pos + 1);
    pos += CHUNK_FRAME_HEADER_BYTES;

    if (chunkFlags !== 0x00 && chunkFlags !== 0x01) {
      return err("MALFORMED_ENVELOPE", "INVALID_CHUNK_FLAGS", "Chunk frame contains invalid flags.", pos - 5);
    }
    if (ciphertextLen < minChunkCtLen) {
      return err(
        "MALFORMED_ENVELOPE",
        "EMPTY_OR_SHORT_CHUNK",
        "Empty or under-sized chunks are forbidden in GhostEnvelope v1.",
        pos - 4,
      );
    }
    if (ciphertextLen > fullChunkCtLen) {
      return err(
        "MALFORMED_ENVELOPE",
        "OVERSIZED_CHUNK",
        "Chunk ciphertext length exceeds the configured chunk size.",
        pos - 4,
      );
    }
    if (chunkFlags === 0x00 && ciphertextLen !== fullChunkCtLen) {
      return err(
        "MALFORMED_ENVELOPE",
        "NON_CANONICAL_CHUNK_SIZE",
        "Non-final chunk must match the exact configured chunk size.",
        pos - 4,
      );
    }
    if (end - pos < ciphertextLen) {
      return err("MALFORMED_ENVELOPE", "TRUNCATED_CHUNK_BODY", "Chunk ciphertext is truncated.", pos);
    }

    const ptLen = ciphertextLen - AEAD_TAG_BYTES;
    totalPlaintextBytes += ptLen;
    if (totalPlaintextBytes > maxDecryptedStreamBytes) {
      return err(
        "RESOURCE_LIMIT",
        "DECRYPTED_STREAM_LIMIT_EXCEEDED",
        "Envelope decrypted stream size exceeds the resource safety limit.",
        pos,
      );
    }

    pos += ciphertextLen;
    chunkCount++;
    if (chunkFlags === 0x01) {
      sawFinal = true;
    }
  }

  if (!sawFinal || chunkCount === 0) {
    return err(
      "MALFORMED_ENVELOPE",
      "MISSING_FINAL_CHUNK",
      "Envelope is missing a final authenticated chunk.",
      pos,
    );
  }
  if (totalPlaintextBytes < MIN_INNER_HEADER_BYTES) {
    return err(
      "MALFORMED_ENVELOPE",
      "INNER_STREAM_TOO_SHORT",
      "Envelope encrypted stream is smaller than the minimum inner header size.",
    );
  }

  const inspection: EnvelopeInspection =
    passwordSlot !== null
      ? {
          version: 1,
          aead,
          padded,
          chunkSizeBytes,
          chunkCount,
          totalBytes: end,
          headerBytes: publicHeaderEnd + KEY_COMMIT_BYTES,
          hasPasswordSlot: true,
          passwordKdf: passwordSlot.params,
          recipientKeySlotCount: hpkeSlots.length,
        }
      : {
          version: 1,
          aead,
          padded,
          chunkSizeBytes,
          chunkCount,
          totalBytes: end,
          headerBytes: publicHeaderEnd + KEY_COMMIT_BYTES,
          hasPasswordSlot: false,
          recipientKeySlotCount: hpkeSlots.length,
        };

  return ok({
    headerBase,
    publicHeader,
    keyCommit,
    aead,
    padded,
    chunkSizeExp,
    chunkSizeBytes,
    fileId,
    passwordSlot,
    hpkeSlots,
    chunksOffset,
    chunkCount,
    totalPlaintextBytes,
    inspection,
  });
}

/**
 * Perform the complete pre-crypto outer framing pass over a `GENV` v2 deniable
 * envelope: validates magic, version `0x02`, header base, reserved bytes,
 * `slotCapacityBytes`, `hpkeSlotsPerCompartment`, shared Argon2id DoS bounds,
 * and exact total wire length `pubEnd + 64 + 2 * C_wire`. Performs ZERO
 * cryptographic work and allocates ZERO payload buffers.
 */
export function parseOuterEnvelopeV2(
  bytes: Uint8Array,
  options?: EnvelopeOptions,
): Result<ParsedOuterEnvelopeV2> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_INPUT_BUFFER",
      "Envelope input must be a non-shared Uint8Array.",
    );
  }

  const end = bytes.byteLength;
  if (
    end < 4 ||
    bytes[0] !== GENV_MAGIC[0] ||
    bytes[1] !== GENV_MAGIC[1] ||
    bytes[2] !== GENV_MAGIC[2] ||
    bytes[3] !== GENV_MAGIC[3]
  ) {
    return err("UNSUPPORTED_FORMAT", "INVALID_GENV_MAGIC", "Data is not a GhostEnvelope (GENV) file.", 0);
  }

  const maxPayloadRes = resolveMaxPayloadBytes(options);
  if (!maxPayloadRes.ok) return maxPayloadRes;
  const maxPayloadBytes = maxPayloadRes.value;

  const maxV2EnvelopeBytes = Math.min(
    GENV_V2_MAX_ENVELOPE_BYTES,
    maxPayloadBytes * 2 + MAX_ENVELOPE_OVERHEAD_BYTES,
  );
  if (end > maxV2EnvelopeBytes) {
    return err(
      "RESOURCE_LIMIT",
      "ENVELOPE_FILE_SIZE_EXCEEDED",
      "Envelope exceeds the maximum allowed GENV v2 file size ceiling.",
    );
  }

  if (end < 5) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_HEADER_BASE", "Envelope header base is truncated.", 0);
  }

  const version = bytes[4]!;
  if (version !== GENV_V2_VERSION) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_ENVELOPE_VERSION", "Unsupported GhostEnvelope version.", 4);
  }

  if (end < GENV_V2_HEADER_BASE_BYTES) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_HEADER_BASE", "Envelope header base is truncated.", 0);
  }

  const aead = aeadIdToSuite(bytes[5]!);
  if (aead === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_ID", "Unsupported envelope AEAD identifier.", 5);
  }

  const flags = bytes[6]!;
  if (flags !== 0x00) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_FLAGS", "Envelope header contains unknown flag bits.", 6);
  }

  if (bytes[29]! !== 0 || bytes[30]! !== 0 || bytes[31]! !== 0) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_HEADER", "Envelope header contains non-zero reserved bytes.", 29);
  }

  const chunkSizeExp = bytes[7]!;
  if (chunkSizeExp < MIN_CHUNK_SIZE_EXP || chunkSizeExp > MAX_CHUNK_SIZE_EXP) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_CHUNK_SIZE_EXP",
      "Envelope chunk size exponent must be between 14 and 20.",
      7,
    );
  }
  const chunkSizeBytes = 1 << chunkSizeExp;

  const slotCapacityBytes = readU32BE(bytes, 24);
  if (
    slotCapacityBytes < GENV_V2_MIN_SLOT_CAPACITY_BYTES ||
    slotCapacityBytes > GENV_V2_MAX_SLOT_CAPACITY_BYTES
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_SLOT_CAPACITY",
      "GENV v2 slotCapacityBytes must be between 512 bytes and 32 MiB.",
      24,
    );
  }

  const hpkeSlotsPerCompartment = bytes[28]!;
  if (hpkeSlotsPerCompartment > GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_HPKE_SLOT_COUNT",
      "GENV v2 hpkeSlotsPerCompartment must be between 0 and 8.",
      28,
    );
  }

  const sharedArgon2End = GENV_V2_HEADER_BASE_BYTES + GENV_V2_SHARED_ARGON2_BYTES;
  if (end < sharedArgon2End) {
    return err(
      "MALFORMED_ENVELOPE",
      "TRUNCATED_SHARED_ARGON2",
      "GENV v2 shared Argon2id header block is truncated.",
      GENV_V2_HEADER_BASE_BYTES,
    );
  }

  const memoryKiB = readU32BE(bytes, 32);
  const iterations = readU32BE(bytes, 36);
  const parallelism = bytes[40]!;
  const validKdf = validateArgon2Params({
    memoryKiB,
    iterations,
    parallelism: parallelism as 1,
  });
  if (!validKdf.ok) {
    return err(validKdf.error.code, validKdf.error.reason, validKdf.error.message, 32);
  }

  const slotWrapBytes = GENV_V2_PW_WRAP_BYTES + hpkeSlotsPerCompartment * GENV_V2_HPKE_SLOT_BYTES;
  const pubEnd = sharedArgon2End + 2 * slotWrapBytes;
  const chunkCount = Math.ceil(slotCapacityBytes / chunkSizeBytes);
  const compartmentWireBytes = slotCapacityBytes + chunkCount * AEAD_TAG_BYTES;
  const expectedTotalBytes = pubEnd + 2 * KEY_COMMIT_BYTES + 2 * compartmentWireBytes;

  if (expectedTotalBytes > GENV_V2_MAX_ENVELOPE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "ENVELOPE_FILE_SIZE_EXCEEDED",
      "Envelope exceeds the maximum allowed GENV v2 file size ceiling.",
    );
  }

  if (end !== expectedTotalBytes) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_V2_ENVELOPE_LENGTH",
      "GENV v2 envelope byte length does not match its declared compartment layout.",
      end,
    );
  }

  const headerBase = bytes.subarray(0, GENV_V2_HEADER_BASE_BYTES);
  const sharedArgon2 = bytes.subarray(GENV_V2_HEADER_BASE_BYTES, sharedArgon2End);
  const publicHeader = bytes.subarray(0, pubEnd);
  const fileId = bytes.subarray(8, 24);
  const sharedSalt = bytes.subarray(41, 57);

  const buildCompartment = (index: 0 | 1): ParsedV2Compartment => {
    const slotBase = sharedArgon2End + index * slotWrapBytes;
    const wrapNonce = bytes.subarray(slotBase, slotBase + 24);
    const wrappedSlotSecret = bytes.subarray(slotBase + 24, slotBase + GENV_V2_PW_WRAP_BYTES);
    const hpkeSlots: ParsedV2HpkeSlot[] = [];
    for (let j = 0; j < hpkeSlotsPerCompartment; j++) {
      const hpkeOff = slotBase + GENV_V2_PW_WRAP_BYTES + j * GENV_V2_HPKE_SLOT_BYTES;
      hpkeSlots.push({
        enc: bytes.subarray(hpkeOff, hpkeOff + 32),
        wrappedSlotSecret: bytes.subarray(hpkeOff + 32, hpkeOff + GENV_V2_HPKE_SLOT_BYTES),
      });
    }
    const keyCommitOff = pubEnd + index * KEY_COMMIT_BYTES;
    const keyCommit = bytes.subarray(keyCommitOff, keyCommitOff + KEY_COMMIT_BYTES);
    const streamOffset = pubEnd + 2 * KEY_COMMIT_BYTES + index * compartmentWireBytes;
    return {
      index,
      wrapNonce,
      wrappedSlotSecret,
      hpkeSlots,
      keyCommit,
      streamOffset,
    };
  };

  const compartments: readonly [ParsedV2Compartment, ParsedV2Compartment] = [
    buildCompartment(0),
    buildCompartment(1),
  ];

  const inspection: EnvelopeInspection = {
    version: 2,
    aead,
    padded: true,
    chunkSizeBytes,
    chunkCount,
    totalBytes: end,
    headerBytes: pubEnd + 2 * KEY_COMMIT_BYTES,
    hasPasswordSlot: true,
    passwordKdf: validKdf.value,
    recipientKeySlotCount: hpkeSlotsPerCompartment,
    slotCapacityBytes,
    deniableFormat: true,
  };

  return ok({
    headerBase,
    sharedArgon2,
    publicHeader,
    aead,
    chunkSizeExp,
    chunkSizeBytes,
    fileId,
    slotCapacityBytes,
    hpkeSlotsPerCompartment,
    kdfParams: validKdf.value,
    sharedSalt,
    chunkCount,
    compartmentWireBytes,
    compartments,
    inspection,
  });
}

/**
 * Inspect a `GENV` v1 or v2 envelope's public metadata and complete outer framing
 * without performing any key derivation or decryption.
 */
export function inspectEnvelope(
  bytes: Uint8Array,
  options?: EnvelopeOptions,
): Result<EnvelopeInspection> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_INPUT_BUFFER",
      "Envelope input must be a non-shared Uint8Array.",
    );
  }

  const end = bytes.byteLength;
  if (
    end < 4 ||
    bytes[0] !== GENV_MAGIC[0] ||
    bytes[1] !== GENV_MAGIC[1] ||
    bytes[2] !== GENV_MAGIC[2] ||
    bytes[3] !== GENV_MAGIC[3]
  ) {
    return err("UNSUPPORTED_FORMAT", "INVALID_GENV_MAGIC", "Data is not a GhostEnvelope (GENV) file.", 0);
  }

  const maxPayloadRes = resolveMaxPayloadBytes(options);
  if (!maxPayloadRes.ok) return maxPayloadRes;

  if (end < 5) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_HEADER_BASE", "Envelope header base is truncated.", 0);
  }

  const version = bytes[4]!;
  if (version === GENV_VERSION) {
    const parsed = parseOuterEnvelope(bytes, options);
    if (!parsed.ok) return parsed;
    return ok(parsed.value.inspection);
  }
  if (version === GENV_V2_VERSION) {
    const parsed = parseOuterEnvelopeV2(bytes, options);
    if (!parsed.ok) return parsed;
    return ok(parsed.value.inspection);
  }

  return err("UNSUPPORTED_VERSION", "UNSUPPORTED_ENVELOPE_VERSION", "Unsupported GhostEnvelope version.", 4);
}

/**
 * Strictly parse and validate a fully authenticated decrypted inner stream.
 * Returns owned payload/archive copies so callers can wipe `decryptedStream`.
 */
export function parseInnerStream(
  decryptedStream: Uint8Array,
  outerPadded: boolean,
  maxPayloadBytes: number,
): Result<ParsedInnerStream> {
  if (!isUint8Array(decryptedStream) || isSharedBuffer(decryptedStream)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_INPUT_BUFFER",
      "Decrypted inner stream must be a non-shared Uint8Array.",
    );
  }
  const end = decryptedStream.byteLength;
  if (end < MIN_INNER_HEADER_BYTES) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_INNER_HEADER", "Decrypted inner header is truncated.");
  }

  const innerVersion = decryptedStream[0]!;
  if (innerVersion !== INNER_HEADER_VERSION) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_INNER_VERSION", "Unsupported inner header version.");
  }

  const kind = payloadKindIdToKind(decryptedStream[1]!);
  if (kind === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported payload kind in inner header.");
  }

  const nameLen = readU16BE(decryptedStream, 2);
  if (nameLen > MAX_FILENAME_UTF8_BYTES || end - 4 < nameLen + 2 + 8 + 4) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_FILENAME_LENGTH", "Inner header filename length is invalid.");
  }
  const filename = decodeUtf8Strict(decryptedStream.subarray(4, 4 + nameLen));
  if (filename === null || !isValidEnvelopeFilename(filename, true)) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_FILENAME", "Inner header contains an invalid filename.");
  }

  let pos = 4 + nameLen;
  const mimeLen = readU16BE(decryptedStream, pos);
  pos += 2;
  if (mimeLen > MAX_MIME_ASCII_BYTES || end - pos < mimeLen + 8 + 4) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_MIME_LENGTH", "Inner header MIME length is invalid.");
  }
  const mimeType = decodeUtf8Strict(decryptedStream.subarray(pos, pos + mimeLen));
  if (mimeType === null || !isValidMimeAscii(mimeType)) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_MIME", "Inner header contains an invalid MIME type.");
  }
  pos += mimeLen;

  const payloadLengthBig = readU64BE(decryptedStream, pos);
  pos += 8;
  const paddingLength = readU32BE(decryptedStream, pos);
  pos += 4;

  if (!outerPadded && paddingLength !== 0) {
    return err(
      "MALFORMED_ENVELOPE",
      "UNEXPECTED_PADDING_LENGTH",
      "Unpadded envelope contains non-zero inner padding length.",
    );
  }
  if (outerPadded && paddingLength > MAX_PADDING_BYTES) {
    return err(
      "MALFORMED_ENVELOPE",
      "EXCESSIVE_PADDING_LENGTH",
      "Inner padding length exceeds the 1 MiB protocol maximum.",
    );
  }

  const remainingBig = BigInt(end - pos);
  if (payloadLengthBig + BigInt(paddingLength) !== remainingBig) {
    return err(
      "MALFORMED_ENVELOPE",
      "INNER_STREAM_LENGTH_MISMATCH",
      "Inner header lengths do not match the decrypted stream size.",
    );
  }

  const perKindLimit = Math.min(maxPayloadBytes, PER_KIND_MAX_PAYLOAD_BYTES[kind]);
  if (payloadLengthBig > BigInt(perKindLimit)) {
    return err(
      "RESOURCE_LIMIT",
      "PAYLOAD_KIND_LIMIT_EXCEEDED",
      "Decrypted payload exceeds the per-kind protocol size ceiling.",
    );
  }

  const payloadLength = Number(payloadLengthBig);
  const payload = decryptedStream.slice(pos, pos + payloadLength);

  if (kind === "note") {
    if (decodeUtf8Strict(payload) === null) {
      wipeBytes(payload);
      return err("MALFORMED_PAYLOAD", "INVALID_NOTE_UTF8", "Decrypted note payload is not valid UTF-8.");
    }
  }

  if (kind === "archive") {
    const unpacked = unpackArchive(payload, perKindLimit);
    if (!unpacked.ok) {
      wipeBytes(payload);
      return unpacked;
    }
    return ok({
      kind,
      payload,
      archiveEntries: unpacked.value,
      filename,
      mimeType,
    });
  }

  return ok({
    kind,
    payload,
    filename,
    mimeType,
  });
}
