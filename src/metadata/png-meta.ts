/**
 * Bounded pure-TypeScript PNG metadata reader & raw ancillary chunk builder.
 *
 * Security invariants:
 * - ZERO pako / zlib imports: NEVER inflates zTXt, compressed iTXt (compressionFlag !== 0),
 *   or iCCP chunks (eliminates decompression-bomb attack surface during metadata inspection).
 * - Strictly validates PNG magic, chunk bounds, chunk count (<= APP_PNG_LIMITS.maxChunks),
 *   IHDR/IEND framing, and exact IEEE 802.3 CRC-32 on every chunk.
 * - Bounds uncompressed tEXt and iTXt parsing to <= 4,096 B/chunk and delegates eXIf
 *   chunks (<= 65,536 B) to parseExifTiff().
 * - Emits validated raw { type, data } ancillary chunks (sRGB, gAMA, pHYs, eXIf, tEXt,
 *   uncompressed iTXt with compressionFlag === 0) ready for insertion after IHDR before IDAT.
 */

import {
  APP_PNG_LIMITS,
  PNG_MAGIC,
  crc32,
  decodeUtf8Strict,
  encodeUtf8Strict,
  err,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";
import {
  MAX_EXIF_PARSE_BYTES,
  MAX_EXIF_WRITE_BYTES,
  parseExifTiff,
  sanitizeMetadataPreview,
  type ParsedExif,
} from "./exif.js";
import {
  containsForbiddenMetadataValue,
  isForbiddenFabricationKey,
  isLocationMetadataKey,
} from "./key-guard.js";
import type { MetadataCategory, MetadataField, RawPngAncillaryChunk } from "./types.js";

export const MAX_PNG_TEXT_CHUNK_BYTES = 4_096;
export const MAX_PNG_ANCILLARY_EMIT_CHUNKS = 32;
export const MAX_PNG_METADATA_FIELDS = 64;
export const SRGB_GAMMA_INT = 45_455; // 1 / 2.2 * 100_000 per PNG spec

const CRITICAL_CHUNKS = new Set<string>(["IHDR", "PLTE", "IDAT", "IEND"]);
const SRGB_INTENT_NAMES: readonly string[] = [
  "Perceptual",
  "Relative colorimetric",
  "Saturation",
  "Absolute colorimetric",
];

const AI_WORKFLOW_KEYS = new Set<string>([
  "parameters",
  "prompt",
  "workflow",
  "negative_prompt",
  "seed",
  "steps",
  "model",
  "sampler",
  "cfg",
  "comfyui",
]);

const SOFTWARE_KEYS = new Set<string>(["software", "source", "creation software", "generator"]);

const FORBIDDEN_UTF8_TEXT_CONTROL_RE =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

export interface PngPhysInfo {
  readonly pixelsPerUnitX: number;
  readonly pixelsPerUnitY: number;
  readonly unitSpecifier: number;
  readonly dpiX?: number;
  readonly dpiY?: number;
}

export interface ExtractedPngMetadata {
  readonly chunkCount: number;
  readonly phys?: PngPhysInfo;
  readonly srgbIntent?: number;
  readonly gamma?: number;
  readonly exif?: ParsedExif;
  readonly hasCompressedText: boolean;
  readonly hasSensitiveFields: boolean;
  readonly truncatedFieldCount: number;
  readonly fields: readonly MetadataField[];
}

export interface PngTextEntry {
  readonly keyword: string;
  readonly value: string;
  /** Force uncompressed UTF-8 iTXt emission even when value fits in Latin-1. */
  readonly forceUtf8ITxt?: boolean;
}

export interface PngAncillaryChunkPlan {
  readonly srgbIntent?: 0 | 1 | 2 | 3;
  readonly gamma?: number;
  readonly dpi?: number;
  readonly pixelsPerMeterX?: number;
  readonly pixelsPerMeterY?: number;
  readonly exifTiffBytes?: Uint8Array;
  readonly textEntries?: readonly PngTextEntry[];
}

export function dpiToPixelsPerMeter(dpi: number): number {
  return Math.max(1, Math.round(dpi / 0.0254));
}

export function pixelsPerMeterToDpi(ppm: number): number {
  return Math.max(1, Math.round(ppm * 0.0254));
}

function normalizeBytes(input: Uint8Array): Result<Uint8Array> {
  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Input is not a Uint8Array.");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }
  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  return ok(bytes);
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

function writeU32BE(out: Uint8Array, offset: number, val: number): void {
  out[offset] = (val >>> 24) & 0xff;
  out[offset + 1] = (val >>> 16) & 0xff;
  out[offset + 2] = (val >>> 8) & 0xff;
  out[offset + 3] = val & 0xff;
}

function isAsciiLetter(byte: number): boolean {
  return (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a);
}

function decodeLatin1(bytes: Uint8Array, start: number, end: number): string {
  let out = "";
  for (let i = start; i < end; i++) {
    out += String.fromCharCode(bytes[i]!);
  }
  return out;
}

/**
 * Validate a PNG tEXt/iTXt keyword per ISO/IEC 15948 §11.3.4.2:
 * 1..79 Latin-1 printable characters (0x20..0x7E or 0xA1..0xFF),
 * no NUL, no leading/trailing spaces, no consecutive spaces.
 */
export function isValidPngTextKeyword(keyword: string): boolean {
  if (typeof keyword !== "string" || keyword.length < 1 || keyword.length > 79) {
    return false;
  }
  if (hasLoneSurrogate(keyword)) return false;
  if (keyword.startsWith(" ") || keyword.endsWith(" ") || keyword.includes("  ")) {
    return false;
  }
  for (let i = 0; i < keyword.length; i++) {
    const code = keyword.charCodeAt(i);
    const valid = (code >= 0x20 && code <= 0x7e) || (code >= 0xa1 && code <= 0xff);
    if (!valid) return false;
  }
  return true;
}

/**
 * Validate whether text can be encoded safely in a PNG tEXt chunk (Latin-1 printable
 * plus optional LF/TAB; no NUL or C0/C1 controls).
 */
export function isValidPngLatin1Text(text: string): boolean {
  if (typeof text !== "string" || hasLoneSurrogate(text)) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const valid =
      code === 0x09 ||
      code === 0x0a ||
      (code >= 0x20 && code <= 0x7e) ||
      (code >= 0xa0 && code <= 0xff && code !== 0xad);
    if (!valid) return false;
  }
  return true;
}

/**
 * Validate whether text is safe UTF-8 for uncompressed PNG iTXt/tEXt emission
 * (no lone surrogates, no forbidden C0/C1 control or BiDi override characters; TAB and LF allowed).
 */
export function isValidPngUtf8Text(text: string): boolean {
  if (typeof text !== "string" || hasLoneSurrogate(text)) return false;
  if (FORBIDDEN_UTF8_TEXT_CONTROL_RE.test(text)) return false;
  return true;
}

function classifyPngTextKey(keyword: string): {
  readonly category: MetadataCategory;
  readonly sensitive: boolean;
} {
  const lower = keyword.trim().toLowerCase();
  if (isForbiddenFabricationKey(keyword)) {
    return {
      category: isLocationMetadataKey(keyword) ? "location-sensitive" : "identifier-sensitive",
      sensitive: true,
    };
  }
  if (AI_WORKFLOW_KEYS.has(lower)) {
    return { category: "ai-workflow", sensitive: false };
  }
  if (SOFTWARE_KEYS.has(lower)) {
    return { category: "software", sensitive: false };
  }
  return { category: "descriptive", sensitive: false };
}

function findByte(bytes: Uint8Array, value: number, start: number, end: number): number {
  for (let i = start; i < end; i++) {
    if (bytes[i] === value) return i;
  }
  return -1;
}

export interface ExtractPngMetadataOptions {
  readonly signal?: AbortSignal;
  readonly skipCrc?: boolean;
  readonly tolerantAncillary?: boolean;
}

/**
 * Extract bounded metadata fields from a PNG byte stream without EVER inflating
 * IDAT, zTXt, compressed iTXt (compressionFlag !== 0), or iCCP chunks.
 * Never throws; returns a typed Result.
 */
export function extractPngMetadataFields(
  pngBytes: Uint8Array,
  options?: ExtractPngMetadataOptions,
): Result<ExtractedPngMetadata> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "INSPECT_CANCELLED", "PNG metadata inspection cancelled.");
  }

  const norm = normalizeBytes(pngBytes);
  if (!norm.ok) return norm;
  const bytes = norm.value;

  if (bytes.length > APP_PNG_LIMITS.maxFileBytes) {
    return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "PNG file exceeds maximum allowed byte size.");
  }
  if (bytes.length < 33) {
    return err("MALFORMED_CARRIER", "TRUNCATED_PNG", "PNG file is truncated.");
  }
  for (let i = 0; i < PNG_MAGIC.length; i++) {
    if (bytes[i] !== PNG_MAGIC[i]) {
      return err("UNSUPPORTED_FORMAT", "BAD_PNG_SIGNATURE", "Input is not a valid PNG file.", i);
    }
  }

  let pos = 8;
  let chunkCount = 0;
  let sawIhdr = false;
  let sawIend = false;
  let hasCompressedText = false;
  let phys: PngPhysInfo | undefined;
  let srgbIntent: number | undefined;
  let gamma: number | undefined;
  let exif: ParsedExif | undefined;

  const skipCrc = options?.skipCrc === true;
  const tolerantAncillary = options?.tolerantAncillary === true;
  const signal = options?.signal;

  const fields: MetadataField[] = [];
  let truncatedFieldCount = 0;
  let sawSensitiveField = false;
  let sawTruncatedSensitiveField = false;
  const pushField = (field: MetadataField): void => {
    if (field.sensitive) {
      sawSensitiveField = true;
    }
    if (fields.length < MAX_PNG_METADATA_FIELDS) {
      fields.push(field);
    } else {
      truncatedFieldCount++;
      if (field.sensitive) {
        sawTruncatedSensitiveField = true;
      }
    }
  };
  const recordMalformedAncillary = (chunkType: string, chunkLen: number): void => {
    pushField({
      key: `PNG:Malformed:${chunkType}`,
      category: "identifier-sensitive",
      sensitive: true,
      value: `Malformed ${chunkType} ancillary chunk (${chunkLen} bytes)`,
      container: "png-ancillary",
    });
  };
  const recordDuplicateSingleton = (chunkType: string, chunkLen: number): void => {
    pushField({
      key: `PNG:Duplicate:${chunkType}`,
      category: "identifier-sensitive",
      sensitive: true,
      value: `Duplicate ${chunkType} chunk ignored (${chunkLen} bytes)`,
      container: "png-ancillary",
    });
  };

  while (pos < bytes.length) {
    if ((chunkCount & 0x3f) === 0 && signal?.aborted) {
      return err("CANCELLED", "INSPECT_CANCELLED", "PNG metadata inspection cancelled.");
    }
    if (bytes.length - pos < 12) {
      return err("MALFORMED_CARRIER", "TRUNCATED_CHUNK", "Truncated PNG chunk header.", pos);
    }
    chunkCount++;
    if (chunkCount > APP_PNG_LIMITS.maxChunks) {
      return err("RESOURCE_LIMIT", "TOO_MANY_CHUNKS", "PNG chunk count exceeds limit.", pos);
    }

    const chunkLen = readU32BE(bytes, pos);
    if (chunkLen > 0x7fffffff) {
      return err("MALFORMED_CARRIER", "INVALID_CHUNK_LENGTH", "PNG chunk length exceeds 31-bit limit.", pos);
    }
    if (BigInt(pos) + 12n + BigInt(chunkLen) > BigInt(bytes.length)) {
      return err("MALFORMED_CARRIER", "TRUNCATED_CHUNK", "PNG chunk extends past end of file.", pos);
    }

    const t0 = bytes[pos + 4]!;
    const t1 = bytes[pos + 5]!;
    const t2 = bytes[pos + 6]!;
    const t3 = bytes[pos + 7]!;
    if (!isAsciiLetter(t0) || !isAsciiLetter(t1) || !isAsciiLetter(t2) || !isAsciiLetter(t3)) {
      return err("MALFORMED_CARRIER", "INVALID_CHUNK_TYPE", "Invalid PNG chunk type bytes.", pos + 4);
    }
    const type = String.fromCharCode(t0, t1, t2, t3);

    const dataStart = pos + 8;
    const dataEnd = dataStart + chunkLen;
    if (!skipCrc) {
      const declaredCrc = readU32BE(bytes, dataEnd);
      const computedCrc = crc32(bytes, pos + 4, dataEnd);
      if (declaredCrc !== computedCrc) {
        return err("MALFORMED_CARRIER", "BAD_CRC", "PNG chunk failed CRC-32 check.", dataEnd);
      }
    }

    if (chunkCount === 1) {
      if (type !== "IHDR" || chunkLen !== 13) {
        return err("MALFORMED_CARRIER", "MISSING_IHDR", "First PNG chunk must be a 13-byte IHDR.", pos);
      }
      sawIhdr = true;
    } else if (type === "IHDR") {
      return err("MALFORMED_CARRIER", "DUPLICATE_IHDR", "Duplicate IHDR chunk in PNG.", pos);
    }

    if (type === "IEND") {
      if (chunkLen !== 0) {
        return err("MALFORMED_CARRIER", "NON_EMPTY_IEND", "PNG IEND chunk must be empty.", pos);
      }
      sawIend = true;
      pos = dataEnd + 4;
      if (pos !== bytes.length) {
        return err("MALFORMED_CARRIER", "TRAILING_DATA", "Trailing bytes found after PNG IEND.", pos);
      }
      break;
    }

    if (!CRITICAL_CHUNKS.has(type) && type !== "tRNS") {
      if (type === "pHYs") {
        if (phys !== undefined) {
          recordDuplicateSingleton(type, chunkLen);
        } else if (chunkLen !== 9) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_PHYS", "PNG pHYs chunk must be exactly 9 bytes.", pos);
          }
        } else {
          const ppuX = readU32BE(bytes, dataStart);
          const ppuY = readU32BE(bytes, dataStart + 4);
          const unit = bytes[dataStart + 8]!;
          if (unit !== 0 && unit !== 1) {
            if (tolerantAncillary) {
              recordMalformedAncillary(type, chunkLen);
            } else {
              return err("MALFORMED_CARRIER", "INVALID_PHYS", "PNG pHYs unit specifier must be 0 or 1.", pos);
            }
          } else {
            const dpiX = unit === 1 && ppuX > 0 ? pixelsPerMeterToDpi(ppuX) : undefined;
            const dpiY = unit === 1 && ppuY > 0 ? pixelsPerMeterToDpi(ppuY) : undefined;
            phys = { pixelsPerUnitX: ppuX, pixelsPerUnitY: ppuY, unitSpecifier: unit, dpiX, dpiY };
            const preview =
              unit === 1 && dpiX !== undefined && dpiY !== undefined
                ? `${ppuX}x${ppuY} px/m (${dpiX}x${dpiY} DPI)`
                : `${ppuX}x${ppuY} (unit ${unit})`;
            pushField({
              key: "PNG:pHYs",
              category: "dimensions",
              sensitive: false,
              value: preview,
              rawValue: dpiX !== undefined ? String(dpiX) : undefined,
              container: "png-phys",
            });
          }
        }
      } else if (type === "sRGB") {
        if (srgbIntent !== undefined) {
          recordDuplicateSingleton(type, chunkLen);
        } else if (chunkLen !== 1) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_SRGB", "PNG sRGB chunk must be 1 byte.", pos);
          }
        } else {
          const intent = bytes[dataStart]!;
          if (intent > 3) {
            if (tolerantAncillary) {
              recordMalformedAncillary(type, chunkLen);
            } else {
              return err("MALFORMED_CARRIER", "INVALID_SRGB", "PNG sRGB rendering intent must be 0..3.", pos);
            }
          } else {
            srgbIntent = intent;
            pushField({
              key: "PNG:sRGB",
              category: "color",
              sensitive: false,
              value: `sRGB (${SRGB_INTENT_NAMES[intent]!})`,
              rawValue: String(intent),
              container: "png-srgb",
            });
          }
        }
      } else if (type === "gAMA") {
        if (gamma !== undefined) {
          recordDuplicateSingleton(type, chunkLen);
        } else if (chunkLen !== 4) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_GAMA", "PNG gAMA chunk must be 4 bytes.", pos);
          }
        } else {
          const g = readU32BE(bytes, dataStart);
          gamma = g;
          pushField({
            key: "PNG:gAMA",
            category: "color",
            sensitive: false,
            value: `${(g / 100_000).toFixed(5)} (${g})`,
            rawValue: String(g),
            container: "png-gama",
          });
        }
      } else if (type === "eXIf") {
        if (exif !== undefined) {
          recordDuplicateSingleton(type, chunkLen);
        } else if (chunkLen > MAX_EXIF_PARSE_BYTES) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err(
              "RESOURCE_LIMIT",
              "EXIF_TOO_LARGE",
              "PNG eXIf chunk exceeds 65,536-byte safety limit.",
              pos,
            );
          }
        } else {
          const parsed = parseExifTiff(bytes.subarray(dataStart, dataEnd));
          if (!parsed.ok) {
            if (tolerantAncillary) {
              recordMalformedAncillary(type, chunkLen);
            } else {
              return parsed;
            }
          } else {
            exif = parsed.value;
            if (parsed.value.hasSensitiveFields) {
              sawSensitiveField = true;
            }
            for (const f of parsed.value.fields) {
              pushField(f);
            }
          }
        }
      } else if (type === "tEXt") {
        const keySearchEnd = Math.min(dataEnd, dataStart + 80);
        const nulPos = findByte(bytes, 0, dataStart, keySearchEnd);
        if (nulPos <= dataStart) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_TEXT_CHUNK", "PNG tEXt chunk has invalid keyword.", pos);
          }
        } else {
          const rawKey = decodeLatin1(bytes, dataStart, nulPos);
          const safeKey = sanitizeMetadataPreview(rawKey, 79) || "unknown";
          const cls = classifyPngTextKey(safeKey);
          if (chunkLen > MAX_PNG_TEXT_CHUNK_BYTES) {
            const sampleEnd = Math.min(dataEnd, nulPos + 1 + 256);
            const sample = sanitizeMetadataPreview(decodeLatin1(bytes, nulPos + 1, sampleEnd));
            pushField({
              key: `PNG:tEXt:${safeKey}`,
              category: cls.category,
              sensitive: true,
              value: sanitizeMetadataPreview(
                `${sample} [truncated; ${chunkLen} bytes exceeds 4096 B inspection bound]`,
              ),
              container: "png-text",
            });
          } else {
            const rawVal = decodeLatin1(bytes, nulPos + 1, dataEnd);
            const hasForbiddenVal = containsForbiddenMetadataValue(rawVal);
            pushField({
              key: `PNG:tEXt:${safeKey}`,
              category: hasForbiddenVal && !cls.sensitive ? "identifier-sensitive" : cls.category,
              sensitive: cls.sensitive || hasForbiddenVal,
              value: sanitizeMetadataPreview(rawVal),
              rawValue: rawVal,
              container: "png-text",
            });
          }
        }
      } else if (type === "iTXt") {
        const keySearchEnd = Math.min(dataEnd, dataStart + 80);
        const nul1 = findByte(bytes, 0, dataStart, keySearchEnd);
        if (nul1 <= dataStart || dataEnd - nul1 < 3) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_ITXT_CHUNK", "PNG iTXt chunk header is malformed.", pos);
          }
        } else {
          const rawKey = decodeLatin1(bytes, dataStart, nul1);
          const safeKey = sanitizeMetadataPreview(rawKey, 79) || "unknown";
          const compressionFlag = bytes[nul1 + 1]!;
          const cls = classifyPngTextKey(safeKey);

          // CRITICAL ANTI-BOMB INVARIANT: NEVER inflate compressed iTXt (compressionFlag !== 0)
          if (compressionFlag !== 0) {
            hasCompressedText = true;
            pushField({
              key: `PNG:iTXt:${safeKey}`,
              category: cls.sensitive ? cls.category : "identifier-sensitive",
              sensitive: true,
              value: `Compressed iTXt chunk (${chunkLen} bytes, not inflated)`,
              container: "png-itxt",
            });
          } else if (chunkLen > MAX_PNG_TEXT_CHUNK_BYTES) {
            pushField({
              key: `PNG:iTXt:${safeKey}`,
              category: cls.category,
              sensitive: true,
              value: `Uncompressed iTXt chunk (${chunkLen} bytes, exceeds 4096 B inspection bound)`,
              container: "png-itxt",
            });
          } else {
            const langStart = nul1 + 3;
            const nul2 = findByte(bytes, 0, langStart, dataEnd);
            if (nul2 === -1) {
              if (tolerantAncillary) {
                recordMalformedAncillary(type, chunkLen);
              } else {
                return err(
                  "MALFORMED_CARRIER",
                  "INVALID_ITXT_CHUNK",
                  "PNG iTXt chunk is missing language tag terminator.",
                  pos,
                );
              }
            } else {
              const nul3 = findByte(bytes, 0, nul2 + 1, dataEnd);
              if (nul3 === -1) {
                if (tolerantAncillary) {
                  recordMalformedAncillary(type, chunkLen);
                } else {
                  return err(
                    "MALFORMED_CARRIER",
                    "INVALID_ITXT_CHUNK",
                    "PNG iTXt chunk is missing translated keyword terminator.",
                    pos,
                  );
                }
              } else {
                const textBytes = bytes.subarray(nul3 + 1, dataEnd);
                const decoded = decodeUtf8Strict(textBytes);
                if (decoded === null) {
                  if (tolerantAncillary) {
                    recordMalformedAncillary(type, chunkLen);
                  } else {
                    return err(
                      "MALFORMED_CARRIER",
                      "INVALID_ITXT_UTF8",
                      "PNG iTXt chunk contains invalid UTF-8 bytes.",
                      nul3 + 1,
                    );
                  }
                } else {
                  const hasForbiddenVal = containsForbiddenMetadataValue(decoded);
                  pushField({
                    key: `PNG:iTXt:${safeKey}`,
                    category: hasForbiddenVal && !cls.sensitive ? "identifier-sensitive" : cls.category,
                    sensitive: cls.sensitive || hasForbiddenVal,
                    value: sanitizeMetadataPreview(decoded),
                    rawValue: decoded,
                    container: "png-itxt",
                  });
                }
              }
            }
          }
        }
      } else if (type === "zTXt") {
        // CRITICAL ANTI-BOMB INVARIANT: NEVER inflate zTXt
        const keySearchEnd = Math.min(dataEnd, dataStart + 80);
        const nulPos = findByte(bytes, 0, dataStart, keySearchEnd);
        if (nulPos <= dataStart || dataEnd - nulPos < 2) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_ZTXT_CHUNK", "PNG zTXt chunk header is malformed.", pos);
          }
        } else {
          const rawKey = decodeLatin1(bytes, dataStart, nulPos);
          const safeKey = sanitizeMetadataPreview(rawKey, 79) || "unknown";
          hasCompressedText = true;
          pushField({
            key: `PNG:zTXt:${safeKey}`,
            category: "identifier-sensitive",
            sensitive: true,
            value: `Compressed zTXt chunk (${chunkLen} bytes, not inflated)`,
            container: "png-ztxt",
          });
        }
      } else if (type === "tIME") {
        if (chunkLen !== 7) {
          if (tolerantAncillary) {
            recordMalformedAncillary(type, chunkLen);
          } else {
            return err("MALFORMED_CARRIER", "INVALID_TIME_CHUNK", "PNG tIME chunk must be 7 bytes.", pos);
          }
        } else {
          const year = (bytes[dataStart]! << 8) | bytes[dataStart + 1]!;
          const month = String(bytes[dataStart + 2]!).padStart(2, "0");
          const day = String(bytes[dataStart + 3]!).padStart(2, "0");
          const hour = String(bytes[dataStart + 4]!).padStart(2, "0");
          const min = String(bytes[dataStart + 5]!).padStart(2, "0");
          const sec = String(bytes[dataStart + 6]!).padStart(2, "0");
          pushField({
            key: "PNG:tIME",
            category: "descriptive",
            sensitive: true,
            value: `${year}-${month}-${day} ${hour}:${min}:${sec} UTC`,
            container: "png-ancillary",
          });
        }
      } else if (type === "iCCP") {
        // NEVER inflate compressed ICC profile
        pushField({
          key: "PNG:iCCP",
          category: "color",
          sensitive: false,
          value: `Compressed ICC profile (${chunkLen} bytes, not inflated)`,
          container: "png-ancillary",
        });
      } else {
        const isPrivate = (t1 & 0x20) !== 0;
        pushField({
          key: `PNG:${type}`,
          category: isPrivate ? "identifier-sensitive" : "descriptive",
          sensitive: isPrivate,
          value: `Ancillary ${type} chunk (${chunkLen} bytes)`,
          container: "png-ancillary",
        });
      }
    }

    pos = dataEnd + 4;
  }

  if (!sawIhdr || !sawIend) {
    return err("MALFORMED_CARRIER", "MISSING_IEND", "PNG file is missing required IHDR or IEND chunk.");
  }

  if (truncatedFieldCount > 0) {
    fields.push({
      key: "PNG:TruncatedMetadata",
      category: sawTruncatedSensitiveField ? "identifier-sensitive" : "descriptive",
      sensitive: sawTruncatedSensitiveField,
      value: sanitizeMetadataPreview(
        `${truncatedFieldCount} additional metadata field(s) omitted from display (limit ${MAX_PNG_METADATA_FIELDS})${sawTruncatedSensitiveField ? "; sensitive fields detected" : ""}`,
      ),
      container: "png-ancillary",
    });
  }

  const hasSensitiveFields =
    hasCompressedText ||
    (exif?.hasSensitiveFields ?? false) ||
    sawSensitiveField;

  return ok({
    chunkCount,
    phys,
    srgbIntent,
    gamma,
    exif,
    hasCompressedText,
    hasSensitiveFields,
    truncatedFieldCount,
    fields,
  });
}

function encodeLatin1(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

/**
 * Build validated raw PNG ancillary chunks ({ type, data }[]) ready for insertion
 * immediately after IHDR and before the first IDAT.
 *
 * Emits only: sRGB, gAMA, pHYs, eXIf (raw TIFF without "Exif\0\0"), tEXt, and
 * uncompressed iTXt (compressionFlag === 0). NEVER emits zTXt or compressed iTXt.
 */
export function buildPngAncillaryChunks(
  plan: PngAncillaryChunkPlan,
): Result<RawPngAncillaryChunk[]> {
  const chunks: RawPngAncillaryChunk[] = [];

  if (plan.srgbIntent !== undefined) {
    if (
      !Number.isInteger(plan.srgbIntent) ||
      plan.srgbIntent < 0 ||
      plan.srgbIntent > 3
    ) {
      return err("MALFORMED_PAYLOAD", "INVALID_SRGB", "PNG sRGB rendering intent must be 0..3.");
    }
    chunks.push({ type: "sRGB", data: Uint8Array.from([plan.srgbIntent]) });
  }

  if (plan.gamma !== undefined) {
    if (!Number.isSafeInteger(plan.gamma) || plan.gamma < 1 || plan.gamma > 0x7fffffff) {
      return err("MALFORMED_PAYLOAD", "INVALID_GAMA", "PNG gAMA value must be a positive 31-bit integer.");
    }
    const gData = new Uint8Array(4);
    writeU32BE(gData, 0, plan.gamma);
    chunks.push({ type: "gAMA", data: gData });
  }

  if (
    plan.dpi !== undefined ||
    plan.pixelsPerMeterX !== undefined ||
    plan.pixelsPerMeterY !== undefined
  ) {
    let ppmX: number;
    let ppmY: number;
    if (plan.pixelsPerMeterX !== undefined || plan.pixelsPerMeterY !== undefined) {
      ppmX = plan.pixelsPerMeterX ?? plan.pixelsPerMeterY!;
      ppmY = plan.pixelsPerMeterY ?? plan.pixelsPerMeterX!;
      if (
        !Number.isSafeInteger(ppmX) ||
        ppmX < 1 ||
        ppmX > 0x7fffffff ||
        !Number.isSafeInteger(ppmY) ||
        ppmY < 1 ||
        ppmY > 0x7fffffff
      ) {
        return err("MALFORMED_PAYLOAD", "INVALID_PHYS", "PNG pHYs pixels-per-meter values are out of range.");
      }
    } else {
      const dpi = plan.dpi!;
      if (!Number.isFinite(dpi) || dpi <= 0 || dpi > 65_535) {
        return err("MALFORMED_PAYLOAD", "INVALID_DPI", "DPI must be a finite positive number <= 65535.");
      }
      ppmX = dpiToPixelsPerMeter(dpi);
      ppmY = ppmX;
    }
    const pData = new Uint8Array(9);
    writeU32BE(pData, 0, ppmX);
    writeU32BE(pData, 4, ppmY);
    pData[8] = 1; // meters
    chunks.push({ type: "pHYs", data: pData });
  }

  if (plan.exifTiffBytes !== undefined) {
    const normExif = normalizeBytes(plan.exifTiffBytes);
    if (!normExif.ok) return normExif;
    const exifBytes = normExif.value;
    if (exifBytes.length < 8) {
      return err("MALFORMED_PAYLOAD", "EXIF_TRUNCATED", "PNG eXIf payload is too short.");
    }
    if (exifBytes.length > MAX_EXIF_WRITE_BYTES) {
      return err(
        "RESOURCE_LIMIT",
        "EXIF_TOO_LARGE",
        "PNG eXIf chunk exceeds 16,384-byte emission limit.",
      );
    }
    const isII = exifBytes[0] === 0x49 && exifBytes[1] === 0x49;
    const isMM = exifBytes[0] === 0x4d && exifBytes[1] === 0x4d;
    if (!isII && !isMM) {
      return err(
        "MALFORMED_PAYLOAD",
        "EXIF_BAD_BYTE_ORDER",
        "PNG eXIf chunk must contain raw TIFF bytes starting with 'II' or 'MM' (without 'Exif\\0\\0').",
      );
    }
    const exifCheck = parseExifTiff(exifBytes);
    if (!exifCheck.ok) {
      return err(
        exifCheck.error.code,
        exifCheck.error.reason,
        exifCheck.error.message,
        exifCheck.error.offset,
      );
    }
    chunks.push({ type: "eXIf", data: exifBytes.slice() });
  }

  if (plan.textEntries !== undefined) {
    for (const entry of plan.textEntries) {
      if (!isValidPngTextKeyword(entry.keyword)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_PNG_KEYWORD",
          "PNG text keyword must be 1..79 printable Latin-1 characters with no leading/trailing/double spaces.",
        );
      }
      if (!isValidPngUtf8Text(entry.value)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_PNG_TEXT",
          "PNG text value contains forbidden control or BiDi characters.",
        );
      }
      const keyBytes = encodeLatin1(entry.keyword);
      const useITxt = entry.forceUtf8ITxt === true || !isValidPngLatin1Text(entry.value);

      if (!useITxt) {
        const valBytes = encodeLatin1(entry.value);
        const totalLen = keyBytes.length + 1 + valBytes.length;
        if (totalLen > MAX_PNG_TEXT_CHUNK_BYTES) {
          return err(
            "RESOURCE_LIMIT",
            "PNG_TEXT_TOO_LARGE",
            "PNG tEXt chunk exceeds 4,096-byte safety limit.",
          );
        }
        const data = new Uint8Array(totalLen);
        data.set(keyBytes, 0);
        data[keyBytes.length] = 0;
        data.set(valBytes, keyBytes.length + 1);
        chunks.push({ type: "tEXt", data });
      } else {
        const utf8Val = encodeUtf8Strict(entry.value);
        if (utf8Val === null) {
          return err("MALFORMED_PAYLOAD", "INVALID_PNG_TEXT", "PNG iTXt value is not valid UTF-8.");
        }
        // keyword || 0x00 || compFlag(0) || compMethod(0) || langTag("") || 0x00 || transKey("") || 0x00 || utf8Val
        const totalLen = keyBytes.length + 5 + utf8Val.length;
        if (totalLen > MAX_PNG_TEXT_CHUNK_BYTES) {
          return err(
            "RESOURCE_LIMIT",
            "PNG_TEXT_TOO_LARGE",
            "PNG uncompressed iTXt chunk exceeds 4,096-byte safety limit.",
          );
        }
        const data = new Uint8Array(totalLen);
        data.set(keyBytes, 0);
        data[keyBytes.length] = 0x00; // NUL after keyword
        data[keyBytes.length + 1] = 0x00; // compressionFlag = 0 (uncompressed ONLY)
        data[keyBytes.length + 2] = 0x00; // compressionMethod = 0
        data[keyBytes.length + 3] = 0x00; // NUL after empty language tag
        data[keyBytes.length + 4] = 0x00; // NUL after empty translated keyword
        data.set(utf8Val, keyBytes.length + 5);
        chunks.push({ type: "iTXt", data });
      }
    }
  }

  if (chunks.length > MAX_PNG_ANCILLARY_EMIT_CHUNKS) {
    return err(
      "RESOURCE_LIMIT",
      "TOO_MANY_ANCILLARY_CHUNKS",
      "Ancillary chunk count exceeds safety limit.",
    );
  }

  return ok(chunks);
}

/**
 * Serialize a raw PNG chunk ({ type, data }) into wire bytes:
 * u32BE(length) || type(4) || data || u32BE(crc32(type || data)).
 */
export function serializePngChunk(chunk: RawPngAncillaryChunk): Result<Uint8Array> {
  if (typeof chunk.type !== "string" || chunk.type.length !== 4) {
    return err("MALFORMED_PAYLOAD", "INVALID_CHUNK_TYPE", "PNG chunk type must be 4 ASCII letters.");
  }
  const t0 = chunk.type.charCodeAt(0);
  const t1 = chunk.type.charCodeAt(1);
  const t2 = chunk.type.charCodeAt(2);
  const t3 = chunk.type.charCodeAt(3);
  if (!isAsciiLetter(t0) || !isAsciiLetter(t1) || !isAsciiLetter(t2) || !isAsciiLetter(t3)) {
    return err("MALFORMED_PAYLOAD", "INVALID_CHUNK_TYPE", "PNG chunk type must contain ASCII letters only.");
  }
  const norm = normalizeBytes(chunk.data);
  if (!norm.ok) return norm;
  const data = norm.value;
  if (data.length > MAX_EXIF_PARSE_BYTES) {
    return err("RESOURCE_LIMIT", "CHUNK_TOO_LARGE", "Ancillary PNG chunk exceeds safety limit.");
  }

  const out = new Uint8Array(12 + data.length);
  writeU32BE(out, 0, data.length);
  out[4] = t0;
  out[5] = t1;
  out[6] = t2;
  out[7] = t3;
  out.set(data, 8);
  const checksum = crc32(out, 4, 8 + data.length);
  writeU32BE(out, 8 + data.length, checksum);
  return ok(out);
}
