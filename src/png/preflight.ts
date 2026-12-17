/**
 * Bounded PNG carrier preflight validator (GE05-A).
 *
 * Pure function over bytes: no network, no storage, no logging, no decoding
 * (IDAT is never inflated). Never throws on untrusted input; invalid limit
 * configuration throws RangeError (caller bug, not input).
 * Error messages are static strings: never include file bytes or metadata.
 */

import { isSharedBuffer, isUint8Array } from "../shared/index.js";

export type PreflightErrorCode =
  | "UNSUPPORTED_FORMAT"
  | "MALFORMED_CARRIER"
  | "RESOURCE_LIMIT";

export type PreflightReason =
  | "NOT_BYTES"
  | "SHARED_INPUT"
  | "BAD_SIGNATURE"
  | "TRUNCATED"
  | "MISSING_IHDR"
  | "BAD_IHDR_LENGTH"
  | "ZERO_DIMENSION"
  | "DIMENSION_TOO_LARGE"
  | "BAD_COLOR_TYPE"
  | "BAD_BIT_DEPTH"
  | "BAD_COMPRESSION_METHOD"
  | "BAD_FILTER_METHOD"
  | "BAD_INTERLACE_METHOD"
  | "BAD_CHUNK_TYPE"
  | "CHUNK_LENGTH_INVALID"
  | "CHUNK_OVERRUN"
  | "BAD_CRC"
  | "DUPLICATE_CHUNK"
  | "CHUNK_ORDER"
  | "BAD_PALETTE"
  | "UNKNOWN_CRITICAL_CHUNK"
  | "ANIMATED_PNG"
  | "MISSING_IDAT"
  | "MISSING_IEND"
  | "TRAILING_DATA"
  | "FILE_TOO_LARGE"
  | "TOO_MANY_PIXELS"
  | "DECODED_MEMORY_EXCEEDED"
  | "TOO_MANY_CHUNKS";

export interface PreflightError {
  readonly code: PreflightErrorCode;
  readonly reason: PreflightReason;
  /** Byte offset of the offending structure, when known. Never file content. */
  readonly offset?: number;
  readonly message: string;
}

export interface PngLimits {
  maxFileBytes: number;
  maxWidth: number;
  maxHeight: number;
  maxPixels: number;
  /** Upper bound on raw decoded bytes (with filter bytes) + RGBA8 working copy. */
  maxDecodedBytes: number;
  maxChunks: number;
}

export const DEFAULT_PNG_LIMITS: Readonly<PngLimits> = Object.freeze({
  maxFileBytes: 16 * 1024 * 1024,
  maxWidth: 8192,
  maxHeight: 8192,
  maxPixels: 16_000_000,
  maxDecodedBytes: 128 * 1024 * 1024,
  maxChunks: 1024,
});

/** Absolute ceilings; configurable limits above these are rejected. */
export const HARD_PNG_LIMITS: Readonly<PngLimits> = Object.freeze({
  maxFileBytes: 256 * 1024 * 1024,
  maxWidth: 0x7fffffff,
  maxHeight: 0x7fffffff,
  maxPixels: 2 ** 32,
  maxDecodedBytes: 2 ** 32,
  maxChunks: 65536,
});

export interface PngInfo {
  width: number;
  height: number;
  bitDepth: 1 | 2 | 4 | 8 | 16;
  colorType: 0 | 2 | 3 | 4 | 6;
  interlaced: boolean;
  pixelCount: number;
  /** Raw decoded size incl. filter bytes (exact, Adam7-aware). */
  rawDecodedBytes: number;
  /** rawDecodedBytes + width*height*4 (RGBA8 working copy). */
  estimatedDecodedBytes: number;
  chunkCount: number;
  idatBytes: number;
}

export type PreflightResult =
  | { ok: true; info: PngInfo }
  | { ok: false; error: PreflightError };

const SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const MAX_CHUNK_LEN = 0x7fffffff;

const MESSAGES: Record<PreflightReason, string> = {
  NOT_BYTES: "input is not a Uint8Array",
  SHARED_INPUT: "shared input memory is not supported",
  BAD_SIGNATURE: "PNG signature mismatch",
  TRUNCATED: "file truncated",
  MISSING_IHDR: "first chunk is not IHDR",
  BAD_IHDR_LENGTH: "IHDR length is not 13",
  ZERO_DIMENSION: "zero image dimension",
  DIMENSION_TOO_LARGE: "image dimension exceeds limit",
  BAD_COLOR_TYPE: "invalid color type",
  BAD_BIT_DEPTH: "invalid bit depth for color type",
  BAD_COMPRESSION_METHOD: "unsupported compression method",
  BAD_FILTER_METHOD: "unsupported filter method",
  BAD_INTERLACE_METHOD: "unsupported interlace method",
  BAD_CHUNK_TYPE: "invalid chunk type",
  CHUNK_LENGTH_INVALID: "chunk length out of range",
  CHUNK_OVERRUN: "chunk length exceeds remaining data",
  BAD_CRC: "chunk CRC mismatch",
  DUPLICATE_CHUNK: "duplicate singleton chunk",
  CHUNK_ORDER: "chunk out of order",
  BAD_PALETTE: "invalid palette",
  UNKNOWN_CRITICAL_CHUNK: "unknown critical chunk",
  ANIMATED_PNG: "animated PNG not supported",
  MISSING_IDAT: "no IDAT chunk",
  MISSING_IEND: "no IEND chunk",
  TRAILING_DATA: "data after IEND",
  FILE_TOO_LARGE: "file exceeds size limit",
  TOO_MANY_PIXELS: "pixel count exceeds limit",
  DECODED_MEMORY_EXCEEDED: "decoded memory estimate exceeds limit",
  TOO_MANY_CHUNKS: "chunk count exceeds limit",
};

function fail(
  code: PreflightErrorCode,
  reason: PreflightReason,
  offset?: number,
): PreflightResult {
  const error: PreflightError =
    offset === undefined
      ? { code, reason, message: MESSAGES[reason] }
      : { code, reason, offset, message: MESSAGES[reason] };
  return { ok: false, error };
}

let crcTable: Uint32Array | undefined;
function crc32(b: Uint8Array, start: number, end: number): number {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = start; i < end; i++) c = crcTable[(c ^ b[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function u32(b: Uint8Array, o: number): number {
  return ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
}

/** Validate and normalise a limits override. Throws RangeError on bad config. */
export function resolveLimits(overrides: Partial<PngLimits> = {}): PngLimits {
  const out: PngLimits = { ...DEFAULT_PNG_LIMITS };
  for (const key of Object.keys(DEFAULT_PNG_LIMITS) as (keyof PngLimits)[]) {
    const v = overrides[key];
    if (v === undefined) continue;
    if (!Number.isSafeInteger(v) || v < 1 || v > HARD_PNG_LIMITS[key]) {
      throw new RangeError(`invalid limit: ${key}`);
    }
    out[key] = v;
  }
  return out;
}

const CHANNELS: Record<number, number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
const DEPTHS: Record<number, readonly number[]> = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16],
};

/** Exact raw size in BigInt (no overflow possible). */
function rawBytes(w: bigint, h: bigint, bpp: bigint, interlaced: boolean): bigint {
  const rows = (width: bigint, height: bigint): bigint =>
    width === 0n || height === 0n
      ? 0n
      : height * (1n + (width * bpp + 7n) / 8n);
  if (!interlaced) return rows(w, h);
  // Adam7: [xStart, yStart, xStep, yStep]
  const passes = [
    [0n, 0n, 8n, 8n], [4n, 0n, 8n, 8n], [0n, 4n, 4n, 8n], [2n, 0n, 4n, 4n],
    [0n, 2n, 2n, 4n], [1n, 0n, 2n, 2n], [0n, 1n, 1n, 2n],
  ] as const;
  let total = 0n;
  for (const [xs, ys, dx, dy] of passes) {
    total += rows((w - xs + dx - 1n) / dx, (h - ys + dy - 1n) / dy);
  }
  return total;
}

const APNG = new Set(["acTL", "fcTL", "fdAT"]);

export function validatePngPreflight(
  input: Uint8Array,
  overrides: Partial<PngLimits> = {},
  options?: { readonly skipCrc?: boolean },
): PreflightResult {
  const limits = resolveLimits(overrides);
  const skipCrc = options?.skipCrc === true;
  if (!isUint8Array(input)) return fail("UNSUPPORTED_FORMAT", "NOT_BYTES");
  if (isSharedBuffer(input)) return fail("UNSUPPORTED_FORMAT", "SHARED_INPUT");
  const len = input.length;
  if (len > limits.maxFileBytes) return fail("RESOURCE_LIMIT", "FILE_TOO_LARGE");
  if (len < 8) return fail(len === 0 ? "UNSUPPORTED_FORMAT" : "MALFORMED_CARRIER", len === 0 ? "BAD_SIGNATURE" : "TRUNCATED", 0);
  for (let i = 0; i < 8; i++) {
    if (input[i] !== SIGNATURE[i]) return fail("UNSUPPORTED_FORMAT", "BAD_SIGNATURE", 0);
  }

  let pos = 8;
  let chunkCount = 0;
  let info: PngInfo | undefined;
  let palette = false;
  let idatSeen = false;
  let idatEnded = false;
  let idatBytes = 0;
  let iendSeen = false;

  // Loop is bounded: each iteration consumes >= 12 bytes and chunkCount <= maxChunks.
  while (pos < len) {
    if (iendSeen) return fail("MALFORMED_CARRIER", "TRAILING_DATA", pos);
    if (len - pos < 12) return fail("MALFORMED_CARRIER", "TRUNCATED", pos);
    if (++chunkCount > limits.maxChunks) return fail("RESOURCE_LIMIT", "TOO_MANY_CHUNKS", pos);

    const clen = u32(input, pos);
    if (clen > MAX_CHUNK_LEN) return fail("MALFORMED_CARRIER", "CHUNK_LENGTH_INVALID", pos);
    // Subtraction form: no overflow, compares against remaining after len+type+crc.
    if (clen > len - pos - 12) return fail("MALFORMED_CARRIER", "CHUNK_OVERRUN", pos);

    const t0 = input[pos + 4]!, t1 = input[pos + 5]!, t2 = input[pos + 6]!, t3 = input[pos + 7]!;
    const isAlpha = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (!isAlpha(t0) || !isAlpha(t1) || !isAlpha(t2) || !isAlpha(t3) || (t2 & 0x20) !== 0) {
      return fail("MALFORMED_CARRIER", "BAD_CHUNK_TYPE", pos + 4);
    }
    const type = String.fromCharCode(t0, t1, t2, t3);
    const dataStart = pos + 8;
    const dataEnd = dataStart + clen;
    if (!skipCrc && u32(input, dataEnd) !== crc32(input, pos + 4, dataEnd)) {
      return fail("MALFORMED_CARRIER", "BAD_CRC", pos);
    }

    if (chunkCount === 1 && type !== "IHDR") return fail("MALFORMED_CARRIER", "MISSING_IHDR", pos);
    if (APNG.has(type)) return fail("UNSUPPORTED_FORMAT", "ANIMATED_PNG", pos);
    if (type === "PLTE" && palette) {
      return fail("MALFORMED_CARRIER", "DUPLICATE_CHUNK", pos);
    }

    if (type === "IHDR") {
      if (chunkCount !== 1) return fail("MALFORMED_CARRIER", "DUPLICATE_CHUNK", pos);
      if (clen !== 13) return fail("MALFORMED_CARRIER", "BAD_IHDR_LENGTH", pos);
      const w = u32(input, dataStart), h = u32(input, dataStart + 4);
      const depth = input[dataStart + 8]!, ct = input[dataStart + 9]!;
      const comp = input[dataStart + 10]!, filt = input[dataStart + 11]!, il = input[dataStart + 12]!;
      if (w === 0 || h === 0) return fail("MALFORMED_CARRIER", "ZERO_DIMENSION", dataStart);
      if (w > MAX_CHUNK_LEN || h > MAX_CHUNK_LEN || w > limits.maxWidth || h > limits.maxHeight) {
        return fail("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", dataStart);
      }
      const channels = CHANNELS[ct];
      if (channels === undefined) return fail("UNSUPPORTED_FORMAT", "BAD_COLOR_TYPE", dataStart + 9);
      if (!DEPTHS[ct]!.includes(depth)) return fail("UNSUPPORTED_FORMAT", "BAD_BIT_DEPTH", dataStart + 8);
      if (comp !== 0) return fail("UNSUPPORTED_FORMAT", "BAD_COMPRESSION_METHOD", dataStart + 10);
      if (filt !== 0) return fail("UNSUPPORTED_FORMAT", "BAD_FILTER_METHOD", dataStart + 11);
      if (il !== 0 && il !== 1) return fail("UNSUPPORTED_FORMAT", "BAD_INTERLACE_METHOD", dataStart + 12);

      const pixels = BigInt(w) * BigInt(h);
      if (pixels > BigInt(limits.maxPixels)) return fail("RESOURCE_LIMIT", "TOO_MANY_PIXELS", dataStart);
      const raw = rawBytes(BigInt(w), BigInt(h), BigInt(channels * depth), il === 1);
      const est = raw + pixels * 4n;
      if (est > BigInt(limits.maxDecodedBytes)) {
        return fail("RESOURCE_LIMIT", "DECODED_MEMORY_EXCEEDED", dataStart);
      }
      info = {
        width: w, height: h,
        bitDepth: depth as PngInfo["bitDepth"],
        colorType: ct as PngInfo["colorType"],
        interlaced: il === 1,
        pixelCount: Number(pixels),
        rawDecodedBytes: Number(raw),
        estimatedDecodedBytes: Number(est),
        chunkCount: 0,
        idatBytes: 0,
      };
    } else if (type === "PLTE") {
      if (idatSeen) return fail("MALFORMED_CARRIER", "CHUNK_ORDER", pos);
      const ct = info!.colorType;
      if (ct === 0 || ct === 4) return fail("MALFORMED_CARRIER", "BAD_PALETTE", pos);
      if (clen === 0 || clen % 3 !== 0 || clen / 3 > 256 || (ct === 3 && clen / 3 > 2 ** info!.bitDepth)) {
        return fail("MALFORMED_CARRIER", "BAD_PALETTE", pos);
      }
      palette = true;
    } else if (type === "IDAT") {
      if (idatEnded) return fail("MALFORMED_CARRIER", "CHUNK_ORDER", pos);
      if (info!.colorType === 3 && !palette) return fail("MALFORMED_CARRIER", "BAD_PALETTE", pos);
      idatSeen = true;
      idatBytes += clen; // <= file size, safe
    } else {
      if (idatSeen) idatEnded = true;
      if (type === "IEND") {
        if (clen !== 0) return fail("MALFORMED_CARRIER", "CHUNK_LENGTH_INVALID", pos);
        if (!idatSeen) return fail("MALFORMED_CARRIER", "MISSING_IDAT", pos);
        iendSeen = true;
      } else if ((t0 & 0x20) === 0) {
        return fail("UNSUPPORTED_FORMAT", "UNKNOWN_CRITICAL_CHUNK", pos);
      }
    }
    pos = dataEnd + 4;
  }
  if (!iendSeen) return fail("MALFORMED_CARRIER", chunkCount === 0 ? "TRUNCATED" : "MISSING_IEND", pos);
  info!.chunkCount = chunkCount;
  info!.idatBytes = idatBytes;
  return { ok: true, info: info! };
}
