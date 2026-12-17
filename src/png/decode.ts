/** Bounded IDAT/scanline validation, not pixel normalization or authentication. */
import {
  ZStream, Z_OK, Z_STREAM_END, Z_BUF_ERROR, Z_NO_FLUSH,
  zlibInflateInit2, zlibInflate, zlibInflateEnd,
} from "pako";
import { isSharedBuffer, isUint8Array } from "../shared/index.js";
import {
  resolveLimits, validatePngPreflight,
  type PngInfo, type PngLimits, type PreflightError,
} from "./preflight.js";

export const PNG_INFLATE_BUFFER_BYTES = 32 * 1024;
export const DEFAULT_PNG_DECODE_DURATION_MS = 5_000;
export const MAX_PNG_DECODE_DURATION_MS = 30_000;

export type PngDecodeReason =
  | "SHARED_INPUT" | "INVALID_ZLIB_STREAM" | "TRUNCATED_ZLIB_STREAM"
  | "TRAILING_COMPRESSED_DATA" | "DECODED_LENGTH_MISMATCH"
  | "INFLATED_DATA_EXCEEDED" | "BAD_FILTER" | "DECODE_TIMEOUT"
  | "DECODE_CANCELLED" | "DECODE_BUSY" | "DECODER_UNAVAILABLE" | "DECODE_FAILED";

export interface PngDecodeError {
  readonly code: PreflightError["code"] | "CANCELLED";
  readonly reason: PngDecodeReason;
  readonly message: string;
}

export type PngDecodeResult =
  | { ok: true; info: PngInfo; decodedBytes: number; scanlineCount: number }
  | { ok: false; error: PreflightError | PngDecodeError };

export interface PngDecodeOptions {
  limits?: Partial<PngLimits>;
  /** Cooperative in the synchronous core; the worker API enforces termination. */
  maxDurationMs?: number;
  signal?: AbortSignal;
}

const ERRORS: Record<PngDecodeReason, [PngDecodeError["code"], string]> = {
  SHARED_INPUT: ["UNSUPPORTED_FORMAT", "shared input memory is not supported"],
  INVALID_ZLIB_STREAM: ["MALFORMED_CARRIER", "invalid PNG zlib stream"],
  TRUNCATED_ZLIB_STREAM: ["MALFORMED_CARRIER", "incomplete PNG zlib stream"],
  TRAILING_COMPRESSED_DATA: ["MALFORMED_CARRIER", "data follows the PNG zlib stream"],
  DECODED_LENGTH_MISMATCH: ["MALFORMED_CARRIER", "scanline data is shorter than declared"],
  INFLATED_DATA_EXCEEDED: ["RESOURCE_LIMIT", "scanline data exceeds the declared size"],
  BAD_FILTER: ["MALFORMED_CARRIER", "invalid PNG scanline filter"],
  DECODE_TIMEOUT: ["RESOURCE_LIMIT", "PNG decoding time limit exceeded"],
  DECODE_CANCELLED: ["CANCELLED", "PNG decoding cancelled"],
  DECODE_BUSY: ["RESOURCE_LIMIT", "a PNG decoding job is already running"],
  DECODER_UNAVAILABLE: ["UNSUPPORTED_FORMAT", "PNG decoding worker is unavailable"],
  DECODE_FAILED: ["MALFORMED_CARRIER", "PNG decoding failed"],
};

/** Static errors only: no inflater messages, payload, metadata or exception text. */
export function pngDecodeFailure(reason: PngDecodeReason): PngDecodeResult {
  const [code, message] = ERRORS[reason];
  return { ok: false, error: { code, reason, message } };
}

export function resolvePngDecodeOptions(options: PngDecodeOptions = {}) {
  const limits = resolveLimits(options.limits);
  const maxDurationMs = options.maxDurationMs ?? DEFAULT_PNG_DECODE_DURATION_MS;
  if (!Number.isSafeInteger(maxDurationMs) || maxDurationMs < 1 || maxDurationMs > MAX_PNG_DECODE_DURATION_MS) {
    throw new RangeError("invalid PNG decoding duration");
  }
  return { limits, maxDurationMs };
}

export function isSharedPngInput(input: Uint8Array): boolean {
  // An instanceof SharedArrayBuffer check misses shared buffers from other
  // realms. The ordinary ArrayBuffer getter checks the actual internal brand,
  // including when this realm does not expose a SharedArrayBuffer constructor.
  return isSharedBuffer(input);
}

interface Pass { rowBytes: number; rows: number }
function scanlinePasses(info: PngInfo): Pass[] {
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[info.colorType];
  // Geometry uses validated dimensions/pixel limits, all within safe integers.
  const geometry = info.interlaced
    ? [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4],
       [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]]
    : [[0, 0, 1, 1]];
  const passes: Pass[] = [];
  for (const [x, y, dx, dy] of geometry) {
    const width = Math.max(0, Math.ceil((info.width - x!) / dx!));
    const rows = Math.max(0, Math.ceil((info.height - y!) / dy!));
    if (width && rows) passes.push({ rowBytes: Math.ceil(width * channels * info.bitDepth / 8), rows });
  }
  return passes;
}

/** Slices refer only to validated, immutable-for-this-call input. No IDAT copy. */
function* idatSlices(input: Uint8Array): Generator<Uint8Array> {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  for (let pos = 8; pos < input.length;) {
    const size = view.getUint32(pos);
    if (view.getUint32(pos + 4) === 0x49444154) {
      for (let offset = pos + 8; offset < pos + 8 + size; offset += PNG_INFLATE_BUFFER_BYTES) {
        yield input.subarray(offset, Math.min(offset + PNG_INFLATE_BUFFER_BYTES, pos + 8 + size));
      }
    }
    pos += size + 12;
  }
}

/**
 * Validate actual decompression with constant-size scratch, then discard it.
 * Checks the zlib checksum/end, exact scanline length and filter bytes (Adam7
 * included). Does not unfilter pixels, check palette indices, interpret/inflate
 * ancillary data, normalize colors, or authenticate an embedded envelope.
 *
 * Run untrusted UI work via validatePngDecodeInWorker: this synchronous core
 * cannot receive a new abort event while it owns the calling thread.
 */
export function validatePngDecode(input: Uint8Array, options: PngDecodeOptions = {}): PngDecodeResult {
  const { limits, maxDurationMs } = resolvePngDecodeOptions(options);
  const started = performance.now();
  const stopped = (): PngDecodeResult | undefined => {
    if (options.signal?.aborted) return pngDecodeFailure("DECODE_CANCELLED");
    if (performance.now() - started >= maxDurationMs) return pngDecodeFailure("DECODE_TIMEOUT");
  };
  const before = stopped();
  if (before) return before;
  if (!isUint8Array(input)) {
    const preflight = validatePngPreflight(input, limits);
    return preflight.ok ? pngDecodeFailure("DECODE_FAILED") : preflight;
  }
  if (isSharedPngInput(input)) return pngDecodeFailure("SHARED_INPUT");
  const preflight = validatePngPreflight(input, limits);
  if (!preflight.ok) return preflight;
  const afterPreflight = stopped();
  if (afterPreflight) return afterPreflight;

  const { info } = preflight;
  const passes = scanlinePasses(info);
  let passIndex = 0, row = 0, rowOffset = 0, scanlineCount = 0, decodedBytes = 0;
  const strm = new ZStream();
  // Explicit zlib-only mode. Never accept raw DEFLATE, gzip or a dictionary.
  if (zlibInflateInit2(strm, 15) !== Z_OK) return pngDecodeFailure("DECODE_FAILED");
  let output: Uint8Array<ArrayBuffer> | undefined;
  try {
    const raw: ArrayBufferView = input;
    const bytes =
      raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    output = new Uint8Array(PNG_INFLATE_BUFFER_BYTES);
    for (const inputSlice of idatSlices(bytes)) {
      strm.input = inputSlice;
      strm.next_in = 0;
      strm.avail_in = inputSlice.length;
      for (;;) {
        const stop = stopped();
        if (stop) return stop;
        strm.output = output;
        strm.next_out = 0;
        // One extra byte detects overflow, even after the exact expected size.
        strm.avail_out = Math.min(output.length, info.rawDecodedBytes - decodedBytes + 1);
        const availableBefore = strm.avail_in;
        const status = zlibInflate(strm, Z_NO_FLUSH);
        const count = strm.next_out;
        if (count > info.rawDecodedBytes - decodedBytes) return pngDecodeFailure("INFLATED_DATA_EXCEEDED");
        if (status !== Z_OK && status !== Z_BUF_ERROR && status !== Z_STREAM_END) {
          return pngDecodeFailure("INVALID_ZLIB_STREAM");
        }
        let cursor = 0;
        while (cursor < count) {
          const pass = passes[passIndex]!;
          if (rowOffset === 0) {
            if (output[cursor]! > 4) return pngDecodeFailure("BAD_FILTER");
            cursor++;
            rowOffset = 1;
          }
          const skip = Math.min(count - cursor, pass.rowBytes + 1 - rowOffset);
          rowOffset += skip;
          cursor += skip;
          if (rowOffset === pass.rowBytes + 1) {
            rowOffset = 0;
            scanlineCount++;
            if (++row === pass.rows) { passIndex++; row = 0; }
          }
        }
        decodedBytes += count;
        const afterStep = stopped();
        if (afterStep) return afterStep;
        if (status === Z_STREAM_END) {
          if (strm.total_in !== info.idatBytes) return pngDecodeFailure("TRAILING_COMPRESSED_DATA");
          if (decodedBytes !== info.rawDecodedBytes || passIndex !== passes.length) {
            return pngDecodeFailure("DECODED_LENGTH_MISMATCH");
          }
          return { ok: true, info, decodedBytes, scanlineCount };
        }
        // Drain buffered matches even when the current IDAT input is exhausted.
        if (strm.avail_in === 0 && strm.avail_out !== 0) break;
        if (availableBefore === strm.avail_in && count === 0) {
          if (strm.avail_in === 0) break;
          return pngDecodeFailure("INVALID_ZLIB_STREAM");
        }
      }
    }
    return pngDecodeFailure("TRUNCATED_ZLIB_STREAM");
  } catch {
    return pngDecodeFailure("DECODE_FAILED");
  } finally {
    output?.fill(0);
    zlibInflateEnd(strm);
  }
}
