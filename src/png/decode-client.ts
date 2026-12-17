import { isUint8Array, wipeBytes } from "../shared/index.js";
import {
  isSharedPngInput, pngDecodeFailure, resolvePngDecodeOptions,
  type PngDecodeOptions, type PngDecodeReason, type PngDecodeResult,
} from "./decode.js";
import { validatePngPreflight, type PngLimits, type PreflightError } from "./preflight.js";

// One worker per JS realm, without a queue or unbounded pending input snapshots.
let active = false;

const DECODE_REASONS = new Set<string>([
  "SHARED_INPUT", "INVALID_ZLIB_STREAM", "TRUNCATED_ZLIB_STREAM", "TRAILING_COMPRESSED_DATA",
  "DECODED_LENGTH_MISMATCH", "INFLATED_DATA_EXCEEDED", "BAD_FILTER", "DECODE_TIMEOUT",
  "DECODE_CANCELLED", "DECODE_BUSY", "DECODER_UNAVAILABLE", "DECODE_FAILED",
]);
const PREFLIGHT_REASONS = new Set([
  "NOT_BYTES", "BAD_SIGNATURE", "TRUNCATED", "MISSING_IHDR", "BAD_IHDR_LENGTH", "ZERO_DIMENSION",
  "DIMENSION_TOO_LARGE", "BAD_COLOR_TYPE", "BAD_BIT_DEPTH", "BAD_COMPRESSION_METHOD",
  "BAD_FILTER_METHOD", "BAD_INTERLACE_METHOD", "BAD_CHUNK_TYPE", "CHUNK_LENGTH_INVALID",
  "CHUNK_OVERRUN", "BAD_CRC", "DUPLICATE_CHUNK", "CHUNK_ORDER", "BAD_PALETTE",
  "UNKNOWN_CRITICAL_CHUNK", "ANIMATED_PNG", "MISSING_IDAT", "MISSING_IEND", "TRAILING_DATA",
  "FILE_TOO_LARGE", "TOO_MANY_PIXELS", "DECODED_MEMORY_EXCEEDED", "TOO_MANY_CHUNKS",
]);

/** Rebuild the small reply; never return extra fields or arbitrary message text. */
function boundedReply(result: PngDecodeResult, limits: PngLimits, fileBytes: number): PngDecodeResult {
  const invalid = () => pngDecodeFailure("DECODE_FAILED");
  if (!result || typeof result !== "object") return invalid();
  if (result.ok === false) {
    const error = result.error;
    if (!error || typeof error !== "object") return invalid();
    if (DECODE_REASONS.has(error.reason)) return pngDecodeFailure(error.reason as PngDecodeReason);
    if (!PREFLIGHT_REASONS.has(error.reason)
        || !["UNSUPPORTED_FORMAT", "MALFORMED_CARRIER", "RESOURCE_LIMIT"].includes(error.code)) return invalid();
    const offset = "offset" in error ? error.offset : undefined;
    if (offset !== undefined && (!Number.isSafeInteger(offset) || offset < 0 || offset > fileBytes)) return invalid();
    return { ok: false, error: { code: error.code as PreflightError["code"], reason: error.reason as PreflightError["reason"],
      message: "PNG carrier validation failed", ...(offset === undefined ? {} : { offset }) } };
  }
  if (result.ok !== true || !result.info || typeof result.info !== "object") return invalid();
  const { width, height, bitDepth, colorType, interlaced, pixelCount, rawDecodedBytes,
    estimatedDecodedBytes, chunkCount, idatBytes } = result.info;
  const { decodedBytes, scanlineCount } = result;
  if (![width, height, pixelCount, rawDecodedBytes, estimatedDecodedBytes, chunkCount, idatBytes,
    decodedBytes, scanlineCount].every((n) => Number.isSafeInteger(n) && n > 0)
      || ![1, 2, 4, 8, 16].includes(bitDepth) || ![0, 2, 3, 4, 6].includes(colorType)
      || typeof interlaced !== "boolean" || width > limits.maxWidth || height > limits.maxHeight
      || pixelCount !== width * height || pixelCount > limits.maxPixels
      || estimatedDecodedBytes !== rawDecodedBytes + pixelCount * 4 || estimatedDecodedBytes > limits.maxDecodedBytes
      || chunkCount < 3 || chunkCount > limits.maxChunks || idatBytes > fileBytes
      || decodedBytes !== rawDecodedBytes || scanlineCount > decodedBytes) return invalid();
  return { ok: true, info: { width, height, bitDepth, colorType, interlaced, pixelCount,
    rawDecodedBytes, estimatedDecodedBytes, chunkCount, idatBytes }, decodedBytes, scanlineCount };
}

/**
 * Validate hostile PNG data off the UI thread. Copies only the bounded input
 * view, transfers that copy, and terminates the worker on every exit path.
 * The timeout includes snapshotting and worker startup. A backgrounded browser
 * may delay timer delivery; an overdue message is still never accepted.
 */
export async function validatePngDecodeInWorker(
  input: Uint8Array,
  options: PngDecodeOptions = {},
): Promise<PngDecodeResult> {
  const { limits, maxDurationMs } = resolvePngDecodeOptions(options);
  const started = performance.now();
  if (options.signal?.aborted) return pngDecodeFailure("DECODE_CANCELLED");
  // These preflight cases return before examining contents or allocating.
  if (!isUint8Array(input)) {
    const preflight = validatePngPreflight(input, limits);
    return preflight.ok ? pngDecodeFailure("DECODE_FAILED") : preflight;
  }
  if (isSharedPngInput(input)) return pngDecodeFailure("SHARED_INPUT");
  if (input.byteLength > limits.maxFileBytes) {
    const preflight = validatePngPreflight(input, limits);
    return preflight.ok ? pngDecodeFailure("DECODE_FAILED") : preflight;
  }
  const fileBytes = input.byteLength;
  if (active) return pngDecodeFailure("DECODE_BUSY");
  if (typeof Worker === "undefined") return pngDecodeFailure("DECODER_UNAVAILABLE");
  active = true;

  return new Promise<PngDecodeResult>((resolve) => {
    let worker: Worker | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let snapshot: Uint8Array<ArrayBuffer> | undefined;
    let settled = false;
    const finish = (result: PngDecodeResult): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      try { options.signal?.removeEventListener("abort", onAbort); } catch { /* Ignore */ }
      if (worker) {
        worker.onmessage = null;
        worker.onerror = null;
        worker.onmessageerror = null;
        try { worker.terminate(); } catch { /* Still release the local job. */ }
      }
      wipeBytes(snapshot);
      snapshot = undefined;
      active = false;
      resolve(result);
    };
    const onAbort = (): void => finish(pngDecodeFailure("DECODE_CANCELLED"));
    const expired = (): boolean => performance.now() - started >= maxDurationMs;
    try {
      options.signal?.addEventListener("abort", onAbort, { once: true });
    } catch {
      finish(pngDecodeFailure("DECODE_FAILED"));
      return;
    }
    if (options.signal?.aborted) { onAbort(); return; }

    try {
      // new Uint8Array also copies Node Buffer views; Buffer.slice() aliases.
      snapshot = new Uint8Array(input);
    } catch {
      finish(pngDecodeFailure("DECODE_FAILED"));
      return;
    }
    if (expired()) { finish(pngDecodeFailure("DECODE_TIMEOUT")); return; }
    try {
      worker = new Worker(new URL("./decode-worker.js", import.meta.url), { type: "module" });
    } catch {
      finish(pngDecodeFailure("DECODER_UNAVAILABLE"));
      return;
    }
    if (expired()) { finish(pngDecodeFailure("DECODE_TIMEOUT")); return; }

    worker.onmessage = (event: MessageEvent<PngDecodeResult>): void => {
      if (options.signal?.aborted) { onAbort(); return; }
      if (expired()) { finish(pngDecodeFailure("DECODE_TIMEOUT")); return; }
      finish(boundedReply(event.data, limits, fileBytes));
    };
    worker.onerror = (event): void => {
      if (event && typeof event.preventDefault === "function") {
        try { event.preventDefault(); } catch { /* Ignore */ }
      }
      finish(pngDecodeFailure("DECODE_FAILED"));
    };
    worker.onmessageerror = (): void => finish(pngDecodeFailure("DECODE_FAILED"));
    timer = setTimeout(() => finish(pngDecodeFailure("DECODE_TIMEOUT")),
      Math.max(0, maxDurationMs - (performance.now() - started)));
    try {
      worker.postMessage({ bytes: snapshot, limits, maxDurationMs }, [snapshot.buffer]);
    } catch {
      finish(pngDecodeFailure("DECODE_FAILED"));
    }
  });
}
