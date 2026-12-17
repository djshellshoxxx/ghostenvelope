/**
 * Single-pass bounded PNG RGBA8 decoder and stripped deterministic PNG encoder (GE05-C).
 *
 * Security & resource invariants:
 * - Zero Canvas / DOM / network / storage usage (Tor Browser Safer compatible).
 * - Single-pass streaming inflate via pako low-level ZStream/zlibInflateInit2(15)
 *   with 32 KiB input slices and one reusable 32 KiB output scratch buffer.
 * - Enforces all GE05-A preflight, GE05-B inflate/scanline, and strict tRNS / PLTE bounds.
 * - Unfilters scanlines on-the-fly with only two reusable row buffers (prevRow, currRow).
 * - Encoder strips all ancillary chunks, emits canonical RGB8 (type 2) when fully opaque
 *   or RGBA8 (type 6) with RGB zeroed on alpha === 0 when any pixel is non-opaque.
 */

import {
  Deflate,
  ZStream,
  Z_BUF_ERROR,
  Z_NO_FLUSH,
  Z_OK,
  Z_STREAM_END,
  zlibInflate,
  zlibInflateEnd,
  zlibInflateInit2,
} from "pako";
import {
  APP_PNG_LIMITS,
  PNG_MAGIC,
  crc32,
  decodeUtf8Strict,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import { PNG_INFLATE_BUFFER_BYTES } from "./decode.js";
import {
  resolveLimits,
  validatePngPreflight,
  type PngInfo,
  type PngLimits,
} from "./preflight.js";

export const DEFAULT_PNG_CODEC_DURATION_MS = 15_000;
export const MAX_PNG_CODEC_DURATION_MS = 90_000;
export const IDAT_CHUNK_BYTES = 65_536;

export interface DecodedRgba8Image {
  readonly width: number;
  readonly height: number;
  readonly rgba: Uint8Array;
  readonly info: PngInfo;
  readonly ancillaryChunkTypes: readonly string[];
}

export interface PngCodecOptions {
  readonly limits?: Partial<PngLimits>;
  readonly maxDurationMs?: number;
  readonly signal?: AbortSignal;
}

const CRITICAL_CHUNKS = new Set<string>(["IHDR", "PLTE", "IDAT", "IEND"]);
const CHANNELS_BY_COLOR_TYPE: Readonly<Record<PngInfo["colorType"], number>> = {
  0: 1,
  2: 3,
  3: 1,
  4: 2,
  6: 4,
};

const ADAM7_GEOMETRY: readonly (readonly [number, number, number, number])[] = [
  [0, 0, 8, 8],
  [4, 0, 8, 8],
  [0, 4, 4, 8],
  [2, 0, 4, 4],
  [0, 2, 2, 4],
  [1, 0, 2, 2],
  [0, 1, 1, 2],
];

const NON_INTERLACED_GEOMETRY: readonly (readonly [number, number, number, number])[] = [
  [0, 0, 1, 1],
];

interface DecodePass {
  readonly xs: number;
  readonly ys: number;
  readonly dx: number;
  readonly dy: number;
  readonly width: number;
  readonly rows: number;
  readonly rowBytes: number;
}

function resolveAppLimits(overrides?: Partial<PngLimits>): PngLimits {
  if (!overrides) return resolveLimits(APP_PNG_LIMITS);
  const merged: Partial<PngLimits> = { ...APP_PNG_LIMITS };
  for (const key of Object.keys(APP_PNG_LIMITS) as (keyof PngLimits)[]) {
    const val = overrides[key];
    if (val !== undefined) {
      merged[key] = val;
    }
  }
  return resolveLimits(merged);
}

function resolveCodecOptions(options: PngCodecOptions = {}): {
  limits: PngLimits;
  maxDurationMs: number;
} {
  const limits = resolveAppLimits(options.limits);
  const maxDurationMs = options.maxDurationMs ?? DEFAULT_PNG_CODEC_DURATION_MS;
  if (
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_PNG_CODEC_DURATION_MS
  ) {
    throw new RangeError("invalid PNG codec duration");
  }
  return { limits, maxDurationMs };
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

function writeU32BE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = (value >>> 24) & 0xff;
  bytes[offset + 1] = (value >>> 16) & 0xff;
  bytes[offset + 2] = (value >>> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function buildDecodePasses(info: PngInfo): DecodePass[] {
  const channels = CHANNELS_BY_COLOR_TYPE[info.colorType];
  const geometry = info.interlaced ? ADAM7_GEOMETRY : NON_INTERLACED_GEOMETRY;
  const passes: DecodePass[] = [];
  for (const [xs, ys, dx, dy] of geometry) {
    const width = Math.max(0, Math.ceil((info.width - xs) / dx));
    const rows = Math.max(0, Math.ceil((info.height - ys) / dy));
    if (width > 0 && rows > 0) {
      passes.push({
        xs,
        ys,
        dx,
        dy,
        width,
        rows,
        rowBytes: Math.ceil((width * channels * info.bitDepth) / 8),
      });
    }
  }
  return passes;
}

function unfilterScanline(
  filterType: number,
  currRow: Uint8Array,
  prevRow: Uint8Array,
  rowBytes: number,
  bpp: number,
): void {
  if (filterType === 0) {
    return;
  }
  if (filterType === 1) {
    for (let i = bpp; i < rowBytes; i++) {
      currRow[i] = (currRow[i]! + currRow[i - bpp]!) & 0xff;
    }
    return;
  }
  if (filterType === 2) {
    for (let i = 0; i < rowBytes; i++) {
      currRow[i] = (currRow[i]! + prevRow[i]!) & 0xff;
    }
    return;
  }
  if (filterType === 3) {
    const head = Math.min(bpp, rowBytes);
    for (let i = 0; i < head; i++) {
      currRow[i] = (currRow[i]! + (prevRow[i]! >>> 1)) & 0xff;
    }
    for (let i = bpp; i < rowBytes; i++) {
      currRow[i] = (currRow[i]! + ((currRow[i - bpp]! + prevRow[i]!) >>> 1)) & 0xff;
    }
    return;
  }
  // filterType === 4 (Paeth)
  const head = Math.min(bpp, rowBytes);
  for (let i = 0; i < head; i++) {
    // When i < bpp, a = 0 and c = 0, so PaethPredictor(0, b, 0) === b.
    currRow[i] = (currRow[i]! + prevRow[i]!) & 0xff;
  }
  for (let i = bpp; i < rowBytes; i++) {
    currRow[i] =
      (currRow[i]! + paethPredictor(currRow[i - bpp]!, prevRow[i]!, prevRow[i - bpp]!)) & 0xff;
  }
}

interface UnpackContext {
  readonly colorType: PngInfo["colorType"];
  readonly bitDepth: PngInfo["bitDepth"];
  readonly imageWidth: number;
  readonly rgba: Uint8Array;
  readonly plte: Uint8Array | undefined;
  readonly plteEntryCount: number;
  readonly trns: Uint8Array | undefined;
  readonly trnsGray: number;
  readonly hasTrnsRgb: boolean;
  readonly trnsR: number;
  readonly trnsG: number;
  readonly trnsB: number;
}

/**
 * Unpack one reconstructed scanline directly into non-premultiplied RGBA8.
 * Returns false if an indexed PNG contains an out-of-bounds palette index.
 */
function unpackScanline(
  ctx: UnpackContext,
  pass: DecodePass,
  row: number,
  currRow: Uint8Array,
): boolean {
  const { colorType, bitDepth, rgba, imageWidth } = ctx;
  const destY = pass.ys + row * pass.dy;
  let dest = (destY * imageWidth + pass.xs) * 4;
  const stepDest = pass.dx * 4;
  const passWidth = pass.width;

  if (colorType === 0) {
    const { trnsGray } = ctx;
    if (bitDepth < 8) {
      const maxVal = (1 << bitDepth) - 1;
      const pixelsPerByte = 8 / bitDepth;
      for (let px = 0; px < passWidth; px++) {
        const byteIdx = Math.floor(px / pixelsPerByte);
        const shift = 8 - bitDepth - (px % pixelsPerByte) * bitDepth;
        const raw = (currRow[byteIdx]! >>> shift) & maxVal;
        const g = Math.round((raw * 255) / maxVal);
        rgba[dest] = g;
        rgba[dest + 1] = g;
        rgba[dest + 2] = g;
        rgba[dest + 3] = raw === trnsGray ? 0 : 255;
        dest += stepDest;
      }
      return true;
    }
    if (bitDepth === 8) {
      for (let px = 0; px < passWidth; px++) {
        const g = currRow[px]!;
        rgba[dest] = g;
        rgba[dest + 1] = g;
        rgba[dest + 2] = g;
        rgba[dest + 3] = g === trnsGray ? 0 : 255;
        dest += stepDest;
      }
      return true;
    }
    // bitDepth === 16
    for (let px = 0; px < passWidth; px++) {
      const o = px * 2;
      const hi = currRow[o]!;
      const raw = (hi << 8) | currRow[o + 1]!;
      rgba[dest] = hi;
      rgba[dest + 1] = hi;
      rgba[dest + 2] = hi;
      rgba[dest + 3] = raw === trnsGray ? 0 : 255;
      dest += stepDest;
    }
    return true;
  }

  if (colorType === 2) {
    const { hasTrnsRgb, trnsR, trnsG, trnsB } = ctx;
    if (bitDepth === 8) {
      for (let px = 0; px < passWidth; px++) {
        const o = px * 3;
        const r = currRow[o]!;
        const g = currRow[o + 1]!;
        const b = currRow[o + 2]!;
        rgba[dest] = r;
        rgba[dest + 1] = g;
        rgba[dest + 2] = b;
        rgba[dest + 3] = hasTrnsRgb && r === trnsR && g === trnsG && b === trnsB ? 0 : 255;
        dest += stepDest;
      }
      return true;
    }
    // bitDepth === 16
    for (let px = 0; px < passWidth; px++) {
      const o = px * 6;
      const rHi = currRow[o]!;
      const gHi = currRow[o + 2]!;
      const bHi = currRow[o + 4]!;
      let a = 255;
      if (hasTrnsRgb) {
        const r16 = (rHi << 8) | currRow[o + 1]!;
        const g16 = (gHi << 8) | currRow[o + 3]!;
        const b16 = (bHi << 8) | currRow[o + 5]!;
        if (r16 === trnsR && g16 === trnsG && b16 === trnsB) a = 0;
      }
      rgba[dest] = rHi;
      rgba[dest + 1] = gHi;
      rgba[dest + 2] = bHi;
      rgba[dest + 3] = a;
      dest += stepDest;
    }
    return true;
  }

  if (colorType === 3) {
    const plte = ctx.plte!;
    const { plteEntryCount, trns } = ctx;
    const trnsLen = trns ? trns.length : 0;
    if (bitDepth < 8) {
      const maxVal = (1 << bitDepth) - 1;
      const pixelsPerByte = 8 / bitDepth;
      for (let px = 0; px < passWidth; px++) {
        const byteIdx = Math.floor(px / pixelsPerByte);
        const shift = 8 - bitDepth - (px % pixelsPerByte) * bitDepth;
        const idx = (currRow[byteIdx]! >>> shift) & maxVal;
        if (idx >= plteEntryCount) return false;
        const po = idx * 3;
        rgba[dest] = plte[po]!;
        rgba[dest + 1] = plte[po + 1]!;
        rgba[dest + 2] = plte[po + 2]!;
        rgba[dest + 3] = idx < trnsLen ? trns![idx]! : 255;
        dest += stepDest;
      }
      return true;
    }
    // bitDepth === 8
    for (let px = 0; px < passWidth; px++) {
      const idx = currRow[px]!;
      if (idx >= plteEntryCount) return false;
      const po = idx * 3;
      rgba[dest] = plte[po]!;
      rgba[dest + 1] = plte[po + 1]!;
      rgba[dest + 2] = plte[po + 2]!;
      rgba[dest + 3] = idx < trnsLen ? trns![idx]! : 255;
      dest += stepDest;
    }
    return true;
  }

  if (colorType === 4) {
    if (bitDepth === 8) {
      for (let px = 0; px < passWidth; px++) {
        const o = px * 2;
        const g = currRow[o]!;
        rgba[dest] = g;
        rgba[dest + 1] = g;
        rgba[dest + 2] = g;
        rgba[dest + 3] = currRow[o + 1]!;
        dest += stepDest;
      }
      return true;
    }
    // bitDepth === 16
    for (let px = 0; px < passWidth; px++) {
      const o = px * 4;
      const g = currRow[o]!;
      rgba[dest] = g;
      rgba[dest + 1] = g;
      rgba[dest + 2] = g;
      rgba[dest + 3] = currRow[o + 2]!;
      dest += stepDest;
    }
    return true;
  }

  // colorType === 6 (RGBA)
  if (bitDepth === 8) {
    for (let px = 0; px < passWidth; px++) {
      const o = px * 4;
      rgba[dest] = currRow[o]!;
      rgba[dest + 1] = currRow[o + 1]!;
      rgba[dest + 2] = currRow[o + 2]!;
      rgba[dest + 3] = currRow[o + 3]!;
      dest += stepDest;
    }
    return true;
  }
  // bitDepth === 16
  for (let px = 0; px < passWidth; px++) {
    const o = px * 8;
    rgba[dest] = currRow[o]!;
    rgba[dest + 1] = currRow[o + 2]!;
    rgba[dest + 2] = currRow[o + 4]!;
    rgba[dest + 3] = currRow[o + 6]!;
    dest += stepDest;
  }
  return true;
}

/**
 * Decode a PNG byte stream into normalized non-premultiplied RGBA8 in one
 * bounded streaming inflate pass. Throws RangeError only on invalid caller
 * options; untrusted input returns a typed Result failure and never throws.
 */
export function decodePngToRgba8(
  input: Uint8Array,
  options: PngCodecOptions = {},
): Result<DecodedRgba8Image> {
  const { limits, maxDurationMs } = resolveCodecOptions(options);
  const started = performance.now();
  const checkStopped = (): Result<DecodedRgba8Image> | undefined => {
    if (options.signal?.aborted) {
      return err("CANCELLED", "DECODE_CANCELLED", "PNG decoding cancelled");
    }
    if (performance.now() - started >= maxDurationMs) {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "PNG decoding time limit exceeded");
    }
    return undefined;
  };

  const before = checkStopped();
  if (before) return before;

  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "input is not a Uint8Array");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "shared input memory is not supported");
  }

  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  const preflight = validatePngPreflight(bytes, limits);
  if (!preflight.ok) {
    return err(
      preflight.error.code,
      preflight.error.reason,
      preflight.error.message,
      preflight.error.offset,
    );
  }

  const afterPreflight = checkStopped();
  if (afterPreflight) return afterPreflight;

  const { info } = preflight;

  // Single chunk walk: locate PLTE, validate strict tRNS rules, collect ancillary chunk types and IDAT ranges.
  let plteData: Uint8Array | undefined;
  let plteSeen = false;
  let trnsData: Uint8Array | undefined;
  let trnsSeen = false;
  let idatSeen = false;
  const ancillaryChunkTypes: string[] = [];
  const idatRanges: number[] = [];

  for (let pos = 8; pos < bytes.length; ) {
    const clen = readU32BE(bytes, pos);
    const type = String.fromCharCode(
      bytes[pos + 4]!,
      bytes[pos + 5]!,
      bytes[pos + 6]!,
      bytes[pos + 7]!,
    );
    const dataStart = pos + 8;
    const dataEnd = dataStart + clen;

    if (type === "PLTE") {
      if (trnsSeen) {
        return err("MALFORMED_CARRIER", "CHUNK_ORDER", "tRNS chunk must appear after PLTE", pos);
      }
      plteSeen = true;
      plteData = bytes.subarray(dataStart, dataEnd);
    } else if (type === "IDAT") {
      idatSeen = true;
      if (clen > 0) {
        idatRanges.push(dataStart, dataEnd);
      }
    } else if (type === "tRNS") {
      ancillaryChunkTypes.push("tRNS");
      if (trnsSeen) {
        return err("MALFORMED_CARRIER", "DUPLICATE_TRNS", "duplicate tRNS chunk", pos);
      }
      if (idatSeen) {
        return err("MALFORMED_CARRIER", "CHUNK_ORDER", "tRNS chunk must appear before IDAT", pos);
      }
      if (info.colorType === 4 || info.colorType === 6) {
        return err(
          "MALFORMED_CARRIER",
          "BAD_TRNS",
          "tRNS chunk is not permitted for color types with alpha",
          pos,
        );
      }
      if (info.colorType === 0 && clen !== 2) {
        return err("MALFORMED_CARRIER", "BAD_TRNS", "tRNS chunk for grayscale must be 2 bytes", pos);
      }
      if (info.colorType === 2 && clen !== 6) {
        return err("MALFORMED_CARRIER", "BAD_TRNS", "tRNS chunk for RGB must be 6 bytes", pos);
      }
      if (info.colorType === 3) {
        if (!plteSeen || !plteData) {
          return err(
            "MALFORMED_CARRIER",
            "CHUNK_ORDER",
            "tRNS chunk must appear after PLTE for indexed PNG",
            pos,
          );
        }
        const plteCount = plteData.length / 3;
        if (clen === 0 || clen > plteCount) {
          return err(
            "MALFORMED_CARRIER",
            "BAD_TRNS",
            "tRNS chunk length is invalid for palette",
            pos,
          );
        }
      }
      trnsSeen = true;
      trnsData = bytes.subarray(dataStart, dataEnd);
    } else if (!CRITICAL_CHUNKS.has(type)) {
      ancillaryChunkTypes.push(type);
    }

    pos = dataEnd + 4;
  }

  if (info.colorType === 3 && !plteData) {
    return err("MALFORMED_CARRIER", "BAD_PALETTE", "missing palette for indexed PNG");
  }

  const passes = buildDecodePasses(info);
  const channels = CHANNELS_BY_COLOR_TYPE[info.colorType];
  const bpp = Math.max(1, Math.ceil((channels * info.bitDepth) / 8));
  let maxRowBytes = 0;
  for (const pass of passes) {
    if (pass.rowBytes > maxRowBytes) maxRowBytes = pass.rowBytes;
  }

  const strm = new ZStream();
  // Strict zlib-only mode (windowBits = 15): rejects raw DEFLATE, gzip, and preset dicts.
  if (zlibInflateInit2(strm, 15) !== Z_OK) {
    return err("MALFORMED_CARRIER", "DECODE_FAILED", "PNG decoding failed");
  }

  const scratch: Uint8Array[] = [];
  let rgbaOut: Uint8Array | undefined;
  let succeeded = false;

  try {
    const output = new Uint8Array(PNG_INFLATE_BUFFER_BYTES);
    let prevRow = new Uint8Array(maxRowBytes);
    let currRow = new Uint8Array(maxRowBytes);
    const rgba = new Uint8Array(info.pixelCount * 4);
    rgbaOut = rgba;
    scratch.push(output, prevRow, currRow);

    const unpackCtx: UnpackContext = {
      colorType: info.colorType,
      bitDepth: info.bitDepth,
      imageWidth: info.width,
      rgba,
      plte: plteData,
      plteEntryCount: plteData ? plteData.length / 3 : 0,
      trns: trnsData,
      trnsGray: info.colorType === 0 && trnsData ? (trnsData[0]! << 8) | trnsData[1]! : -1,
      hasTrnsRgb: info.colorType === 2 && trnsData !== undefined,
      trnsR: info.colorType === 2 && trnsData ? (trnsData[0]! << 8) | trnsData[1]! : -1,
      trnsG: info.colorType === 2 && trnsData ? (trnsData[2]! << 8) | trnsData[3]! : -1,
      trnsB: info.colorType === 2 && trnsData ? (trnsData[4]! << 8) | trnsData[5]! : -1,
    };

    let passIndex = 0;
    let row = 0;
    let rowOffset = 0;
    let filterType = 0;
    let decodedBytes = 0;

    for (let r = 0; r < idatRanges.length; r += 2) {
      const rangeStart = idatRanges[r]!;
      const rangeEnd = idatRanges[r + 1]!;
      for (let sliceStart = rangeStart; sliceStart < rangeEnd; sliceStart += PNG_INFLATE_BUFFER_BYTES) {
        const inputSlice = bytes.subarray(
          sliceStart,
          Math.min(sliceStart + PNG_INFLATE_BUFFER_BYTES, rangeEnd),
        );
        strm.input = inputSlice;
        strm.next_in = 0;
        strm.avail_in = inputSlice.length;

        for (;;) {
          const stop = checkStopped();
          if (stop) return stop;

          strm.output = output;
          strm.next_out = 0;
          // Allow one sentinel byte beyond expected size to detect overflow immediately.
          strm.avail_out = Math.min(output.length, info.rawDecodedBytes - decodedBytes + 1);
          const availableBefore = strm.avail_in;
          const status = zlibInflate(strm, Z_NO_FLUSH);
          const count = strm.next_out;

          if (count > info.rawDecodedBytes - decodedBytes) {
            return err(
              "RESOURCE_LIMIT",
              "INFLATED_DATA_EXCEEDED",
              "scanline data exceeds the declared size",
            );
          }
          if (status !== Z_OK && status !== Z_BUF_ERROR && status !== Z_STREAM_END) {
            return err("MALFORMED_CARRIER", "INVALID_ZLIB_STREAM", "invalid PNG zlib stream");
          }

          let cursor = 0;
          while (cursor < count) {
            if (passIndex >= passes.length) {
              return err(
                "RESOURCE_LIMIT",
                "INFLATED_DATA_EXCEEDED",
                "scanline data exceeds the declared size",
              );
            }
            const pass = passes[passIndex]!;
            if (rowOffset === 0) {
              filterType = output[cursor]!;
              if (filterType > 4) {
                return err("MALFORMED_CARRIER", "BAD_FILTER", "invalid PNG scanline filter");
              }
              cursor++;
              rowOffset = 1;
            }
            const take = Math.min(count - cursor, pass.rowBytes + 1 - rowOffset);
            if (take > 0) {
              currRow.set(output.subarray(cursor, cursor + take), rowOffset - 1);
              rowOffset += take;
              cursor += take;
            }
            if (rowOffset === pass.rowBytes + 1) {
              unfilterScanline(filterType, currRow, prevRow, pass.rowBytes, bpp);
              if (!unpackScanline(unpackCtx, pass, row, currRow)) {
                return err(
                  "MALFORMED_CARRIER",
                  "BAD_PALETTE_INDEX",
                  "palette index out of bounds",
                );
              }
              const swap = prevRow;
              prevRow = currRow;
              currRow = swap;
              rowOffset = 0;
              row++;
              if (row === pass.rows) {
                passIndex++;
                row = 0;
                if (passIndex < passes.length) {
                  prevRow.fill(0);
                }
              }
            }
          }

          decodedBytes += count;
          const afterStep = checkStopped();
          if (afterStep) return afterStep;

          if (status === Z_STREAM_END) {
            if (strm.total_in !== info.idatBytes) {
              return err(
                "MALFORMED_CARRIER",
                "TRAILING_COMPRESSED_DATA",
                "data follows the PNG zlib stream",
              );
            }
            if (decodedBytes !== info.rawDecodedBytes || passIndex !== passes.length) {
              return err(
                "MALFORMED_CARRIER",
                "DECODED_LENGTH_MISMATCH",
                "scanline data is shorter than declared",
              );
            }
            succeeded = true;
            return ok({
              width: info.width,
              height: info.height,
              rgba,
              info,
              ancillaryChunkTypes,
            });
          }

          if (strm.avail_in === 0 && strm.avail_out !== 0) break;
          if (availableBefore === strm.avail_in && count === 0) {
            if (strm.avail_in === 0) break;
            return err("MALFORMED_CARRIER", "INVALID_ZLIB_STREAM", "invalid PNG zlib stream");
          }
        }
      }
    }

    return err("MALFORMED_CARRIER", "TRUNCATED_ZLIB_STREAM", "incomplete PNG zlib stream");
  } catch {
    return err("MALFORMED_CARRIER", "DECODE_FAILED", "PNG decoding failed");
  } finally {
    wipeBytes(...scratch);
    if (!succeeded) {
      wipeBytes(rgbaOut);
    }
    zlibInflateEnd(strm);
  }
}

function writeChunk(
  out: Uint8Array,
  offset: number,
  type0: number,
  type1: number,
  type2: number,
  type3: number,
  data?: Uint8Array,
): number {
  const len = data ? data.length : 0;
  writeU32BE(out, offset, len);
  out[offset + 4] = type0;
  out[offset + 5] = type1;
  out[offset + 6] = type2;
  out[offset + 7] = type3;
  if (data && len > 0) {
    out.set(data, offset + 8);
  }
  const crcOffset = offset + 8 + len;
  writeU32BE(out, crcOffset, crc32(out, offset + 4, crcOffset));
  return crcOffset + 4;
}

export type PngCompressionLevel = 0 | 3 | 6 | 9;

export interface PngAncillaryChunk {
  readonly type: string;
  readonly data: Uint8Array;
}

export interface PngEncodeOptions {
  readonly compressionLevel?: PngCompressionLevel;
  readonly ancillaryChunks?: readonly PngAncillaryChunk[];
  readonly maxDurationMs?: number;
  readonly signal?: AbortSignal;
}

interface ValidatedAncillaryChunk {
  readonly t0: number;
  readonly t1: number;
  readonly t2: number;
  readonly t3: number;
  readonly data: Uint8Array;
}

const ALLOWED_ANCILLARY_INJECT_CHUNKS = new Set<string>(["sRGB", "gAMA", "pHYs", "eXIf", "tEXt", "iTXt"]);
const SINGLETON_ANCILLARY_CHUNKS = new Set<string>(["sRGB", "gAMA", "pHYs", "eXIf"]);
const EMPTY_U8 = new Uint8Array(0);

function isAsciiLetterByte(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * Pure byte-level PNG tEXt/iTXt keyword check (ISO/IEC 15948 §11.3.4.2):
 * 1..79 printable Latin-1 bytes (0x20..0x7E or 0xA1..0xFF), no leading/trailing
 * space (0x20), and no consecutive spaces.
 */
function isValidPngKeywordBytes(data: Uint8Array, end: number): boolean {
  if (end < 1 || end > 79) return false;
  if (data[0] === 0x20 || data[end - 1] === 0x20) return false;
  for (let i = 0; i < end; i++) {
    const b = data[i]!;
    if (!((b >= 0x20 && b <= 0x7e) || (b >= 0xa1 && b <= 0xff))) {
      return false;
    }
    if (b === 0x20 && i > 0 && data[i - 1] === 0x20) {
      return false;
    }
  }
  return true;
}

function validateInjectedAncillaryPayload(type: string, data: Uint8Array): Result<void> {
  if (type === "sRGB") {
    if (data.length !== 1 || data[0]! > 3) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG sRGB chunk must be 1 byte (0..3)");
    }
    return ok(undefined);
  }
  if (type === "gAMA") {
    if (data.length !== 4) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG gAMA chunk must be 4 bytes");
    }
    const g = readU32BE(data, 0);
    if (g < 1 || g > 0x7fffffff) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG gAMA chunk value out of range");
    }
    return ok(undefined);
  }
  if (type === "pHYs") {
    if (data.length !== 9 || (data[8] !== 0 && data[8] !== 1)) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG pHYs chunk must be 9 bytes with unit 0 or 1");
    }
    if (readU32BE(data, 0) > 0x7fffffff || readU32BE(data, 4) > 0x7fffffff) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_ANCILLARY_CHUNK",
        "PNG pHYs pixel-per-unit axes must not exceed 0x7fffffff",
      );
    }
    return ok(undefined);
  }
  if (type === "eXIf") {
    if (data.length < 8 || data.length > 65_536) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG eXIf chunk length is out of bounds");
    }
    const isII = data[0] === 0x49 && data[1] === 0x49 && data[2] === 0x2a && data[3] === 0x00;
    const isMM = data[0] === 0x4d && data[1] === 0x4d && data[2] === 0x00 && data[3] === 0x2a;
    if (!isII && !isMM) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG eXIf chunk must contain raw TIFF header");
    }
    return ok(undefined);
  }
  if (type === "tEXt") {
    const nul = data.indexOf(0);
    if (nul < 1 || !isValidPngKeywordBytes(data, nul)) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG tEXt chunk keyword is malformed");
    }
    if (data.indexOf(0, nul + 1) !== -1) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG tEXt chunk text must not contain NUL bytes");
    }
    return ok(undefined);
  }
  if (type === "iTXt") {
    const nul1 = data.indexOf(0);
    if (nul1 < 1 || !isValidPngKeywordBytes(data, nul1)) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt chunk keyword is malformed");
    }
    if (nul1 + 2 >= data.length) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt chunk header is truncated");
    }
    if (data[nul1 + 1] !== 0) {
      return err(
        "MALFORMED_CARRIER",
        "COMPRESSED_ITXT_FORBIDDEN",
        "PNG iTXt ancillary injection only permits valid uncompressed UTF-8 iTXt chunks",
      );
    }
    if (data[nul1 + 2] !== 0) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt compression method must be 0");
    }
    const nul2 = data.indexOf(0, nul1 + 3);
    if (nul2 === -1) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt chunk is missing language tag terminator");
    }
    for (let i = nul1 + 3; i < nul2; i++) {
      const b = data[i]!;
      if (b < 0x20 || b > 0x7e) {
        return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt language tag contains invalid bytes");
      }
    }
    const nul3 = data.indexOf(0, nul2 + 1);
    if (nul3 === -1) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_ANCILLARY_CHUNK",
        "PNG iTXt chunk is missing translated keyword terminator",
      );
    }
    if (nul3 > nul2 + 1 && decodeUtf8Strict(data.subarray(nul2 + 1, nul3)) === null) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_ANCILLARY_CHUNK",
        "PNG iTXt translated keyword is not valid UTF-8",
      );
    }
    if (data.indexOf(0, nul3 + 1) !== -1) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt text must not contain NUL bytes");
    }
    if (nul3 + 1 < data.length && decodeUtf8Strict(data.subarray(nul3 + 1)) === null) {
      return err("MALFORMED_CARRIER", "INVALID_ANCILLARY_CHUNK", "PNG iTXt text is not valid UTF-8");
    }
    return ok(undefined);
  }
  return ok(undefined);
}

function validateEncodeOptions(options?: PngEncodeOptions): Result<{
  readonly compressionLevel: PngCompressionLevel;
  readonly ancillaryChunks: readonly ValidatedAncillaryChunk[];
  readonly ancillaryTotalBytes: number;
  readonly maxDurationMs: number;
}> {
  if (options === undefined) {
    return ok({
      compressionLevel: 6,
      ancillaryChunks: [],
      ancillaryTotalBytes: 0,
      maxDurationMs: MAX_PNG_CODEC_DURATION_MS,
    });
  }
  if (options === null || typeof options !== "object") {
    return err("MALFORMED_CARRIER", "INVALID_ENCODE_OPTIONS", "PNG encode options must be an object");
  }

  const levelRaw = options.compressionLevel ?? 6;
  if (levelRaw !== 0 && levelRaw !== 3 && levelRaw !== 6 && levelRaw !== 9) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_COMPRESSION_LEVEL",
      "PNG compression level must be 0, 3, 6, or 9",
    );
  }
  const compressionLevel: PngCompressionLevel = levelRaw;

  const maxDurationMs = options.maxDurationMs ?? MAX_PNG_CODEC_DURATION_MS;
  if (
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_PNG_CODEC_DURATION_MS
  ) {
    return err("RESOURCE_LIMIT", "INVALID_LIMITS", "PNG encode duration is out of range");
  }

  if (options.ancillaryChunks === undefined) {
    return ok({ compressionLevel, ancillaryChunks: [], ancillaryTotalBytes: 0, maxDurationMs });
  }
  if (!Array.isArray(options.ancillaryChunks)) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_ANCILLARY_CHUNKS",
      "PNG ancillary chunks must be an array",
    );
  }
  if (options.ancillaryChunks.length > APP_PNG_LIMITS.maxChunks - 3) {
    return err(
      "RESOURCE_LIMIT",
      "TOO_MANY_CHUNKS",
      "ancillary chunk count exceeds PNG chunk limit",
    );
  }

  const validated: ValidatedAncillaryChunk[] = [];
  const seenSingletons = new Set<string>();
  let ancillaryTotalBytes = 0;

  for (const chunk of options.ancillaryChunks) {
    if (chunk === null || typeof chunk !== "object") {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_ANCILLARY_CHUNK",
        "ancillary chunk entry must be an object",
      );
    }
    if (typeof chunk.type !== "string" || chunk.type.length !== 4) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_CHUNK_TYPE",
        "ancillary chunk type must be a 4-character ASCII string",
      );
    }
    const t0 = chunk.type.charCodeAt(0);
    const t1 = chunk.type.charCodeAt(1);
    const t2 = chunk.type.charCodeAt(2);
    const t3 = chunk.type.charCodeAt(3);
    if (
      !isAsciiLetterByte(t0) ||
      !isAsciiLetterByte(t1) ||
      !isAsciiLetterByte(t2) ||
      !isAsciiLetterByte(t3) ||
      (t0 & 0x20) === 0 ||
      (t2 & 0x20) !== 0 ||
      CRITICAL_CHUNKS.has(chunk.type) ||
      !ALLOWED_ANCILLARY_INJECT_CHUNKS.has(chunk.type)
    ) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_CHUNK_TYPE",
        "chunk type is not a valid injectable PNG ancillary chunk",
      );
    }
    if (SINGLETON_ANCILLARY_CHUNKS.has(chunk.type)) {
      if (seenSingletons.has(chunk.type)) {
        return err(
          "MALFORMED_CARRIER",
          "DUPLICATE_ANCILLARY_CHUNK",
          "duplicate singleton ancillary PNG chunk is not permitted",
        );
      }
      seenSingletons.add(chunk.type);
    }
    if (!isUint8Array(chunk.data)) {
      return err(
        "UNSUPPORTED_FORMAT",
        "NOT_BYTES",
        "ancillary chunk data must be a Uint8Array",
      );
    }
    if (isSharedBuffer(chunk.data)) {
      return err(
        "UNSUPPORTED_FORMAT",
        "SHARED_INPUT",
        "shared input memory is not supported",
      );
    }
    const rawData: ArrayBufferView = chunk.data;
    const data =
      rawData instanceof Uint8Array
        ? rawData
        : new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength);
    if (data.length > 0x7fffffff || ancillaryTotalBytes + 12 + data.length > APP_PNG_LIMITS.maxFileBytes) {
      return err(
        "RESOURCE_LIMIT",
        "FILE_TOO_LARGE",
        "ancillary chunk bytes exceed PNG file size limit",
      );
    }
    const payloadCheck = validateInjectedAncillaryPayload(chunk.type, data);
    if (!payloadCheck.ok) return payloadCheck;
    ancillaryTotalBytes += 12 + data.length;
    validated.push({ t0, t1, t2, t3, data });
  }

  return ok({ compressionLevel, ancillaryChunks: validated, ancillaryTotalBytes, maxDurationMs });
}

/**
 * Encode normalized non-premultiplied RGBA8 pixels into a canonical PNG.
 *
 * - Default (no options): emits ONLY PNG_MAGIC, IHDR, deterministic 65,536-byte
 *   IDAT chunks (deflate level 6), and IEND (100% stripped v1 output).
 * - Optional `options.compressionLevel` (`0 | 3 | 6 | 9`) configures deflate level.
 * - Optional `options.ancillaryChunks` injects strictly validated ancillary chunks
 *   right after IHDR and before IDAT with exact IEEE 802.3 CRC-32.
 * - Optional `options.signal` and `options.maxDurationMs` cooperatively bound encoding.
 * - Streams filtered rows directly into `pako.Deflate` emitting 64 KiB `IDAT` blocks
 *   (avoiding full-image `filtered` and concatenated `compressed` memory spikes).
 * - Uses colorType 2 (RGB8) when every pixel has alpha === 255.
 * - Uses colorType 6 (RGBA8) otherwise, zeroing (R, G, B) on pixels where alpha === 0.
 * - Selects per-row filter deterministically among {0: None, 1: Sub, 2: Up, 4: Paeth}
 *   by minimum sum of absolute signed byte deviations (ties broken by lowest filter ID).
 */
export function encodeRgba8ToPng(
  width: number,
  height: number,
  rgba: Uint8Array,
  options?: PngEncodeOptions,
): Result<Uint8Array> {
  if (!isUint8Array(rgba)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "RGBA buffer is not a Uint8Array");
  }
  if (isSharedBuffer(rgba)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "shared input memory is not supported");
  }
  if (!Number.isSafeInteger(width) || width < 1 || !Number.isSafeInteger(height) || height < 1) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "PNG dimensions must be positive safe integers",
    );
  }
  if (width > APP_PNG_LIMITS.maxWidth || height > APP_PNG_LIMITS.maxHeight) {
    return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "image dimension exceeds limit");
  }
  const pixelCount = width * height;
  if (pixelCount > APP_PNG_LIMITS.maxPixels) {
    return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "pixel count exceeds limit");
  }
  if (rgba.length !== pixelCount * 4) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_BUFFER",
      "RGBA buffer length does not match image dimensions",
    );
  }

  const optRes = validateEncodeOptions(options);
  if (!optRes.ok) {
    return optRes;
  }
  const { compressionLevel, ancillaryChunks, ancillaryTotalBytes, maxDurationMs } = optRes.value;
  const signal = options?.signal;
  const deadlineMs = performance.now() + maxDurationMs;

  const checkStopped = (): Result<Uint8Array> | undefined => {
    if (signal?.aborted) {
      return err("CANCELLED", "ENCODE_CANCELLED", "PNG encoding cancelled");
    }
    if (performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "PNG encoding time limit exceeded");
    }
    return undefined;
  };

  const before = checkStopped();
  if (before) return before;

  const raw: ArrayBufferView = rgba;
  const pixels =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  let allOpaque = true;
  for (let i = 3; i < pixels.length; i += 4) {
    if (pixels[i] !== 255) {
      allOpaque = false;
      break;
    }
  }

  const colorType = allOpaque ? 2 : 6;
  const bpp = allOpaque ? 3 : 4;
  const rowBytes = width * bpp;

  const scratch: Uint8Array[] = [];
  const idatBlocks: Uint8Array[] = [];
  let pendingBlock: Uint8Array | undefined;
  let pendingOffset = 0;

  try {
    let prevRow = new Uint8Array(rowBytes);
    let currRow = new Uint8Array(rowBytes);
    let candBuf = new Uint8Array(1 + rowBytes);
    let bestBuf = new Uint8Array(1 + rowBytes);
    scratch.push(prevRow, currRow, candBuf, bestBuf);

    let totalCompressedBytes = 0;
    let streamLimitError: Result<Uint8Array> | undefined;
    const maxIdatChunks = APP_PNG_LIMITS.maxChunks - (1 + ancillaryChunks.length + 1);
    // PNG_MAGIC (8) + IHDR (25) + ancillary + IEND (12)
    const fixedOverheadBytes = 8 + 25 + ancillaryTotalBytes + 12;

    const deflator = new Deflate({
      level: compressionLevel,
      chunkSize: IDAT_CHUNK_BYTES,
    });
    deflator.onData = (chunk: Uint8Array<ArrayBuffer>): void => {
      if (chunk.length === 0 || streamLimitError) return;
      if (pendingOffset === 0 && chunk.length === IDAT_CHUNK_BYTES) {
        idatBlocks.push(chunk);
        totalCompressedBytes += IDAT_CHUNK_BYTES;
      } else {
        let offset = 0;
        while (offset < chunk.length) {
          if (pendingOffset === 0 && chunk.length - offset >= IDAT_CHUNK_BYTES) {
            const full = new Uint8Array(IDAT_CHUNK_BYTES);
            full.set(chunk.subarray(offset, offset + IDAT_CHUNK_BYTES), 0);
            idatBlocks.push(full);
            offset += IDAT_CHUNK_BYTES;
            totalCompressedBytes += IDAT_CHUNK_BYTES;
          } else {
            if (!pendingBlock) pendingBlock = new Uint8Array(IDAT_CHUNK_BYTES);
            const take = Math.min(IDAT_CHUNK_BYTES - pendingOffset, chunk.length - offset);
            pendingBlock.set(chunk.subarray(offset, offset + take), pendingOffset);
            pendingOffset += take;
            offset += take;
            totalCompressedBytes += take;
            if (pendingOffset === IDAT_CHUNK_BYTES) {
              idatBlocks.push(pendingBlock);
              pendingBlock = undefined;
              pendingOffset = 0;
            }
          }
        }
        chunk.fill(0);
      }

      const currentChunks = idatBlocks.length + (pendingOffset > 0 ? 1 : 0);
      if (currentChunks > maxIdatChunks) {
        streamLimitError = err(
          "RESOURCE_LIMIT",
          "TOO_MANY_CHUNKS",
          "encoded PNG exceeds maximum chunk count",
        );
        return;
      }
      const projectedBytes = fixedOverheadBytes + currentChunks * 12 + totalCompressedBytes;
      if (projectedBytes > APP_PNG_LIMITS.maxFileBytes) {
        streamLimitError = err(
          "RESOURCE_LIMIT",
          "FILE_TOO_LARGE",
          "encoded PNG exceeds maximum file size limit",
        );
      }
    };
    deflator.onEnd = (): void => {
      // Streaming output is already captured in idatBlocks; prevent pako from concatenating chunks.
    };

    for (let y = 0; y < height; y++) {
      if ((y & 63) === 0) {
        const stopped = checkStopped();
        if (stopped) return stopped;
      }

      const srcRowOffset = y * width * 4;
      if (allOpaque) {
        for (let x = 0; x < width; x++) {
          const s = srcRowOffset + x * 4;
          const d = x * 3;
          currRow[d] = pixels[s]!;
          currRow[d + 1] = pixels[s + 1]!;
          currRow[d + 2] = pixels[s + 2]!;
        }
      } else {
        for (let x = 0; x < width; x++) {
          const s = srcRowOffset + x * 4;
          const d = x * 4;
          const a = pixels[s + 3]!;
          if (a === 0) {
            currRow[d] = 0;
            currRow[d + 1] = 0;
            currRow[d + 2] = 0;
            currRow[d + 3] = 0;
          } else {
            currRow[d] = pixels[s]!;
            currRow[d + 1] = pixels[s + 1]!;
            currRow[d + 2] = pixels[s + 2]!;
            currRow[d + 3] = a;
          }
        }
      }

      // Filter 0 (None)
      bestBuf[0] = 0;
      let bestScore = 0;
      for (let i = 0; i < rowBytes; i++) {
        const v = currRow[i]!;
        bestBuf[i + 1] = v;
        bestScore += v < 128 ? v : 256 - v;
      }

      // Filter 1 (Sub)
      {
        candBuf[0] = 1;
        let score = 0;
        for (let i = 0; i < bpp; i++) {
          const v = currRow[i]!;
          candBuf[i + 1] = v;
          score += v < 128 ? v : 256 - v;
        }
        for (let i = bpp; i < rowBytes; i++) {
          const v = (currRow[i]! - currRow[i - bpp]!) & 0xff;
          candBuf[i + 1] = v;
          score += v < 128 ? v : 256 - v;
        }
        if (score < bestScore) {
          bestScore = score;
          const swap = bestBuf;
          bestBuf = candBuf;
          candBuf = swap;
        }
      }

      // Filter 2 (Up) — on row 0, prevRow is all zeros so Up is identical to None (ties break to 0).
      if (y > 0) {
        candBuf[0] = 2;
        let score = 0;
        for (let i = 0; i < rowBytes; i++) {
          const v = (currRow[i]! - prevRow[i]!) & 0xff;
          candBuf[i + 1] = v;
          score += v < 128 ? v : 256 - v;
        }
        if (score < bestScore) {
          bestScore = score;
          const swap = bestBuf;
          bestBuf = candBuf;
          candBuf = swap;
        }
      }

      // Filter 4 (Paeth)
      {
        candBuf[0] = 4;
        let score = 0;
        for (let i = 0; i < bpp; i++) {
          const v = (currRow[i]! - prevRow[i]!) & 0xff;
          candBuf[i + 1] = v;
          score += v < 128 ? v : 256 - v;
        }
        for (let i = bpp; i < rowBytes; i++) {
          const pred = paethPredictor(currRow[i - bpp]!, prevRow[i]!, prevRow[i - bpp]!);
          const v = (currRow[i]! - pred) & 0xff;
          candBuf[i + 1] = v;
          score += v < 128 ? v : 256 - v;
        }
        if (score < bestScore) {
          bestScore = score;
          const swap = bestBuf;
          bestBuf = candBuf;
          candBuf = swap;
        }
      }

      const pushed = deflator.push(bestBuf, false);
      if (streamLimitError) return streamLimitError;
      if (!pushed || deflator.err !== Z_OK) {
        return err("MALFORMED_CARRIER", "ENCODE_FAILED", "PNG encoding failed");
      }

      const swapRow = prevRow;
      prevRow = currRow;
      currRow = swapRow;
    }

    const beforeFinish = checkStopped();
    if (beforeFinish) return beforeFinish;

    const finished = deflator.push(EMPTY_U8, true);
    if (streamLimitError) return streamLimitError;
    if (!finished || deflator.err !== Z_OK) {
      return err("MALFORMED_CARRIER", "ENCODE_FAILED", "PNG encoding failed");
    }

    const finalBlock =
      pendingBlock !== undefined && pendingOffset > 0
        ? pendingBlock.subarray(0, pendingOffset)
        : undefined;
    const idatChunkCount = Math.max(1, idatBlocks.length + (finalBlock ? 1 : 0));
    const totalChunkCount = 1 + ancillaryChunks.length + idatChunkCount + 1;
    if (totalChunkCount > APP_PNG_LIMITS.maxChunks) {
      return err("RESOURCE_LIMIT", "TOO_MANY_CHUNKS", "encoded PNG exceeds maximum chunk count");
    }
    const totalBytes = fixedOverheadBytes + idatChunkCount * 12 + totalCompressedBytes;
    if (totalBytes > APP_PNG_LIMITS.maxFileBytes) {
      return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "encoded PNG exceeds maximum file size limit");
    }

    const beforeAlloc = checkStopped();
    if (beforeAlloc) return beforeAlloc;

    const out = new Uint8Array(totalBytes);
    out.set(PNG_MAGIC, 0);

    const ihdrData = new Uint8Array(13);
    writeU32BE(ihdrData, 0, width);
    writeU32BE(ihdrData, 4, height);
    ihdrData[8] = 8; // bitDepth
    ihdrData[9] = colorType;
    ihdrData[10] = 0; // compression
    ihdrData[11] = 0; // filter
    ihdrData[12] = 0; // interlace

    let cursor = writeChunk(out, 8, 0x49, 0x48, 0x44, 0x52, ihdrData); // IHDR

    for (const chunk of ancillaryChunks) {
      cursor = writeChunk(out, cursor, chunk.t0, chunk.t1, chunk.t2, chunk.t3, chunk.data);
    }

    if (idatBlocks.length === 0 && !finalBlock) {
      cursor = writeChunk(out, cursor, 0x49, 0x44, 0x41, 0x54, EMPTY_U8); // IDAT
    } else {
      for (let i = 0; i < idatBlocks.length; i++) {
        const blk = idatBlocks[i]!;
        cursor = writeChunk(out, cursor, 0x49, 0x44, 0x41, 0x54, blk); // IDAT
        blk.fill(0);
      }
      if (finalBlock) {
        cursor = writeChunk(out, cursor, 0x49, 0x44, 0x41, 0x54, finalBlock); // IDAT
      }
    }

    writeChunk(out, cursor, 0x49, 0x45, 0x4e, 0x44); // IEND

    return ok(out);
  } catch {
    return err("MALFORMED_CARRIER", "ENCODE_FAILED", "PNG encoding failed");
  } finally {
    wipeBytes(...scratch, pendingBlock);
    for (let i = 0; i < idatBlocks.length; i++) {
      idatBlocks[i]!.fill(0);
    }
  }
}
