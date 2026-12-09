/**
 * Dedicated ES module Web Worker for GhostEnvelope PNG carrier inspection,
 * `GES1` LSB steganographic embedding (+ mandatory round-trip verification),
 * and extraction (docs/ARCHITECTURE.md §3–§5).
 *
 * Security invariants:
 * - Never throws uncaught errors; always posts a sanitized Result event.
 * - Emits bounded progress stages (`decoding`, `embedding`, `verifying`, `extracting`).
 * - Transfers owned, non-shared output PNG / envelope ArrayBuffers cleanly.
 * - Best-effort wipes all transferred input copies in `finally`.
 */

import { ok, isUint8Array, type Result } from "../shared/index.js";
import {
  DEFAULT_PNG_CODEC_DURATION_MS,
  MAX_PNG_CODEC_DURATION_MS,
  type PngCodecOptions,
} from "../png/index.js";
import {
  embedEnvelopeInPng,
  extractEnvelopeFromPng,
  inspectPngCarrier,
  type StegoEmbedResult,
  type StegoExtractResult,
} from "../stego/index.js";
import {
  ALLOWED_PROGRESS_STAGES,
  MAX_PROGRESS_EVENTS_PER_JOB,
  collectUniqueTransferBuffers,
  ensureOwnedUint8Array,
  safeWipeBytes,
  sanitizeWorkerError,
  type StegoWorkerEvent,
  type StegoWorkerOp,
  type StegoWorkerRequest,
  type StegoWorkerResultEvent,
  type WorkerMessageScope,
  type WorkerProgressStage,
} from "./protocol.js";

function collectStegoInputBuffers(data: unknown): Uint8Array[] {
  const inputs: Uint8Array[] = [];
  if (data === null || typeof data !== "object") return inputs;
  const req = data as Partial<StegoWorkerRequest>;
  if ("pngBytes" in req && isUint8Array(req.pngBytes)) {
    inputs.push(req.pngBytes);
  }
  if (req.op === "embedInPng" && isUint8Array(req.envelopeBytes)) {
    inputs.push(req.envelopeBytes);
  }
  return inputs;
}

function detachSafeOutput(
  bytes: Uint8Array,
  inputBackingSet: ReadonlySet<ArrayBufferLike>,
): Uint8Array<ArrayBuffer> {
  const owned = ensureOwnedUint8Array(bytes);
  if (inputBackingSet.has(owned.buffer)) {
    const copy = new Uint8Array(owned.byteLength);
    copy.set(owned);
    return copy;
  }
  return owned;
}

function resolveWorkerCodecOptions(maxDurationMs?: number): PngCodecOptions {
  if (typeof maxDurationMs !== "number" || !Number.isFinite(maxDurationMs)) {
    return { maxDurationMs: DEFAULT_PNG_CODEC_DURATION_MS };
  }
  const clamped = Math.max(1, Math.min(MAX_PNG_CODEC_DURATION_MS, Math.floor(maxDurationMs)));
  return { maxDurationMs: clamped };
}

function sanitizeResultError<T>(result: Result<T>): Result<T> {
  if (result.ok) return result;
  return { ok: false, error: sanitizeWorkerError(result.error) };
}

function createBoundedProgressEmitter(
  scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent>,
): (percent: number, stage: WorkerProgressStage) => void {
  let lastPercent = -1;
  let lastStage = "";
  let emittedCount = 0;

  return (percent: number, stage: WorkerProgressStage): void => {
    if (emittedCount >= MAX_PROGRESS_EVENTS_PER_JOB) return;
    if (!Number.isFinite(percent) || !ALLOWED_PROGRESS_STAGES.has(stage)) return;
    const clamped = Math.max(0, Math.min(100, Math.round(percent)));
    if (clamped === lastPercent && stage === lastStage) return;
    lastPercent = clamped;
    lastStage = stage;
    emittedCount++;
    try {
      scope.postMessage({ kind: "progress", percent: clamped, stage });
    } catch {
      // Progress emission is best-effort and must never abort execution.
    }
  };
}

function postSafeResult(
  scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent>,
  event: StegoWorkerResultEvent,
  transfer: ArrayBuffer[],
): void {
  try {
    if (transfer.length > 0) {
      scope.postMessage(event, transfer);
    } else {
      scope.postMessage(event);
    }
  } catch {
    try {
      scope.postMessage({
        kind: "result",
        op: event.op,
        result: { ok: false, error: sanitizeWorkerError(null) },
      } as StegoWorkerResultEvent);
    } catch {
      // Worker channel already closed/terminated.
    }
  }
}

/**
 * Execute a single `StegoWorkerRequest` and post bounded progress + final
 * sanitized result back on `scope`. Never throws.
 */
export function handleStegoWorkerMessage(
  data: StegoWorkerRequest,
  scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent>,
): void {
  const inputBuffers = collectStegoInputBuffers(data);
  const inputBackingSet = new Set<ArrayBufferLike>();
  for (const buf of inputBuffers) {
    inputBackingSet.add(buf.buffer);
  }

  const emitProgress = createBoundedProgressEmitter(scope);
  let op: StegoWorkerOp = "inspectPngCarrier";
  let resultEvent: StegoWorkerResultEvent | undefined;
  let transfers: ArrayBuffer[] = [];

  try {
    if (data === null || typeof data !== "object" || typeof data.op !== "string") {
      resultEvent = {
        kind: "result",
        op,
        result: { ok: false, error: sanitizeWorkerError(null) },
      };
    } else switch (data.op) {
      case "inspectPngCarrier": {
        op = "inspectPngCarrier";
        emitProgress(10, "decoding");
        const codecOpts = resolveWorkerCodecOptions(data.maxDurationMs);
        const res = inspectPngCarrier(data.pngBytes, codecOpts);
        if (res.ok) {
          emitProgress(100, "decoding");
          resultEvent = { kind: "result", op: "inspectPngCarrier", result: res };
        } else {
          resultEvent = {
            kind: "result",
            op: "inspectPngCarrier",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "embedInPng": {
        op = "embedInPng";
        const codecOpts = resolveWorkerCodecOptions(data.maxDurationMs);
        const res = embedEnvelopeInPng(
          data.pngBytes,
          data.envelopeBytes,
          data.embedOpts,
          codecOpts,
          emitProgress,
        );
        if (res.ok) {
          const outputPng = detachSafeOutput(res.value.outputPng, inputBackingSet);
          const embedResult: StegoEmbedResult = {
            outputPng,
            verifiedRoundTrip: true,
            width: res.value.width,
            height: res.value.height,
            eligiblePixels: res.value.eligiblePixels,
            totalEligibleChannels: res.value.totalEligibleChannels,
            modifiedChannels: res.value.modifiedChannels,
            capacityMaxBytes: res.value.capacityMaxBytes,
            capacityUsedBytes: res.value.capacityUsedBytes,
            utilizationPercent: res.value.utilizationPercent,
            psnrDb: res.value.psnrDb,
            strippedChunks: [...res.value.strippedChunks],
          };
          transfers = collectUniqueTransferBuffers([outputPng]);
          resultEvent = { kind: "result", op: "embedInPng", result: ok(embedResult) };
        } else {
          resultEvent = {
            kind: "result",
            op: "embedInPng",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "extractFromPng": {
        op = "extractFromPng";
        const codecOpts = resolveWorkerCodecOptions(data.maxDurationMs);
        const res = extractEnvelopeFromPng(
          data.pngBytes,
          data.extractOpts,
          codecOpts,
          emitProgress,
        );
        if (res.ok) {
          emitProgress(100, "extracting");
          const envelopeBytes = detachSafeOutput(res.value.envelopeBytes, inputBackingSet);
          const extractResult: StegoExtractResult = {
            envelopeBytes,
            lsbDepth: res.value.lsbDepth,
            placement: res.value.placement,
            width: res.value.width,
            height: res.value.height,
          };
          transfers = collectUniqueTransferBuffers([envelopeBytes]);
          resultEvent = { kind: "result", op: "extractFromPng", result: ok(extractResult) };
        } else {
          resultEvent = {
            kind: "result",
            op: "extractFromPng",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      default: {
        resultEvent = {
          kind: "result",
          op,
          result: { ok: false, error: sanitizeWorkerError(null) },
        };
        break;
      }
    }
  } catch (thrown) {
    resultEvent = {
      kind: "result",
      op,
      result: { ok: false, error: sanitizeWorkerError(thrown) },
    } as StegoWorkerResultEvent;
    transfers = [];
  } finally {
    safeWipeBytes(...inputBuffers);
  }

  if (resultEvent) {
    postSafeResult(scope, resultEvent, transfers);
  }
}

/** Attach the stego worker handler to a worker message scope. */
export function attachStegoWorker(
  scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent>,
): void {
  scope.onmessage = (event: MessageEvent<StegoWorkerRequest>): void => {
    handleStegoWorkerMessage(event.data, scope);
  };
}

// Auto-attach only inside a DedicatedWorkerGlobalScope (never in Node tests or Window).
const maybeWorkerGlobal = globalThis as {
  readonly WorkerGlobalScope?: new (...args: never[]) => unknown;
  readonly postMessage?: unknown;
};

if (
  typeof maybeWorkerGlobal.WorkerGlobalScope === "function" &&
  globalThis instanceof maybeWorkerGlobal.WorkerGlobalScope &&
  typeof maybeWorkerGlobal.postMessage === "function"
) {
  const workerScope = globalThis as unknown as WorkerMessageScope<
    StegoWorkerRequest,
    StegoWorkerEvent
  >;
  attachStegoWorker(workerScope);
  try {
    workerScope.postMessage({ kind: "ready" });
  } catch {
    // Ignore if worker was terminated during boot.
  }
}
