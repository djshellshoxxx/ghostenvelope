import { isUint8Array } from "../shared/index.js";
import { isSharedPngInput, pngDecodeFailure, validatePngDecode, type PngDecodeResult } from "./decode.js";
import type { PngLimits } from "./preflight.js";

interface DecodeRequest {
  bytes: Uint8Array;
  limits: PngLimits;
  maxDurationMs: number;
}

// Use a narrow worker interface rather than mixing DOM and WebWorker lib types.
const scope = globalThis as unknown as {
  onmessage: ((event: MessageEvent<DecodeRequest>) => void) | null;
  postMessage(result: PngDecodeResult): void;
};

scope.onmessage = ({ data }): void => {
  let result: PngDecodeResult;
  try {
    result = validatePngDecode(data.bytes, { limits: data.limits, maxDurationMs: data.maxDurationMs });
  } catch {
    result = pngDecodeFailure("DECODE_FAILED");
  } finally {
    // This is the worker-owned transferred copy, never the caller's buffer.
    if (data && isUint8Array(data.bytes) && !isSharedPngInput(data.bytes)) {
      try {
        data.bytes.fill(0);
      } catch {
        // Ignore already-detached/read-only views.
      }
    }
  }
  scope.postMessage(result);
};
