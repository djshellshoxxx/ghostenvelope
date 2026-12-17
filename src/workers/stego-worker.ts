/**
 * Dedicated ES module Web Worker for GhostEnvelope steganographic carriers:
 * - Preserved v1 PNG operations (`inspectPngCarrier`, `embedInPng`, `extractFromPng`)
 * - Unified v2 multi-carrier operations (`inspectCarrier`, `embedCarrier`,
 *   `extractCarrier`) across PNG, BMP, and JPEG via `src/carriers/`
 * (docs/ARCHITECTURE.md §1 #5, §3–§5).
 *
 * Security invariants:
 * - ZERO `localStorage`, ZERO DOM, ZERO Canvas, ZERO imports from `src/policy-store/`.
 * - Never throws uncaught errors; always posts a sanitized Result event.
 * - Emits bounded progress stages (`decoding`, `embedding`, `verifying`, `extracting`).
 * - Transfers owned, non-shared output carrier / envelope ArrayBuffers cleanly.
 * - Best-effort wipes all transferred input copies in `finally`.
 */

import { ok, isUint8Array, type Result } from "../shared/index.js";
import {
  DEFAULT_PNG_CODEC_DURATION_MS,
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
  embedEnvelopeInCarrier,
  extractEnvelopeFromCarrier,
  inspectCarrier,
  type CarrierEmbedResult,
  type CarrierExtractResult,
} from "../carriers/index.js";
import {
  ALLOWED_PROGRESS_STAGES,
  CARRIER_EMBED_MAX_TIMEOUT_MS,
  MAX_PROGRESS_EVENTS_PER_JOB,
  PNG_EMBED_MAX_TIMEOUT_MS,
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

const MAX_WORKER_CODEC_DURATION_MS = Math.max(
  PNG_EMBED_MAX_TIMEOUT_MS,
  CARRIER_EMBED_MAX_TIMEOUT_MS,
);

function collectStegoInputBuffers(data: unknown): Uint8Array[] {
  const inputs: Uint8Array[] = [];
  if (data === null || typeof data !== "object") return inputs;
  const req = data as Partial<StegoWorkerRequest>;
  if ("pngBytes" in req && isUint8Array(req.pngBytes)) {
    inputs.push(req.pngBytes);
  }
  if ("carrierBytes" in req && isUint8Array(req.carrierBytes)) {
    inputs.push(req.carrierBytes);
  }
  if ("sourceBytes" in req && isUint8Array(req.sourceBytes)) {
    inputs.push(req.sourceBytes);
  }
  if (
    (req.op === "embedInPng" || req.op === "embedCarrier") &&
    isUint8Array(req.envelopeBytes)
  ) {
    inputs.push(req.envelopeBytes);
  }
  if (
    req.op === "embedInPng" &&
    req.embedOpts &&
    typeof req.embedOpts === "object" &&
    Array.isArray(req.embedOpts.ancillaryChunks)
  ) {
    for (const chunk of req.embedOpts.ancillaryChunks) {
      if (chunk && typeof chunk === "object" && isUint8Array(chunk.data)) {
        inputs.push(chunk.data);
      }
    }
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
  const clamped = Math.max(1, Math.min(MAX_WORKER_CODEC_DURATION_MS, Math.floor(maxDurationMs)));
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
    for (const ab of transfer) {
      try {
        if (ab.byteLength > 0) safeWipeBytes(new Uint8Array(ab));
      } catch {
        // Already detached or inaccessible.
      }
    }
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
  const emitCarrierProgress = (fraction: number, stage: string): void => {
    if (!ALLOWED_PROGRESS_STAGES.has(stage)) return;
    emitProgress(Math.round(fraction * 100), stage as WorkerProgressStage);
  };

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

      case "inspectCarrier": {
        op = "inspectCarrier";
        emitProgress(10, "decoding");
        const codecOpts = resolveWorkerCodecOptions(data.maxDurationMs);
        const res = inspectCarrier(data.carrierBytes, { maxDurationMs: codecOpts.maxDurationMs });
        if (res.ok) {
          emitProgress(100, "decoding");
          resultEvent = { kind: "result", op: "inspectCarrier", result: res };
        } else {
          resultEvent = {
            kind: "result",
            op: "inspectCarrier",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "embedCarrier": {
        op = "embedCarrier";
        const rawDuration =
          data.maxDurationMs ??
          (data.options && typeof data.options === "object" ? data.options.maxDurationMs : undefined);
        const codecOpts = resolveWorkerCodecOptions(rawDuration);
        const embedOptions =
          data.options && typeof data.options === "object"
            ? { ...data.options, maxDurationMs: codecOpts.maxDurationMs }
            : data.options;
        const res = embedEnvelopeInCarrier(
          data.sourceBytes,
          data.envelopeBytes,
          embedOptions,
          emitCarrierProgress,
        );
        if (res.ok) {
          const outputBytes = detachSafeOutput(res.value.outputBytes, inputBackingSet);
          const embedResult: CarrierEmbedResult = {
            format: res.value.format,
            outputBytes,
            width: res.value.width,
            height: res.value.height,
            maxCapacityBytes: res.value.maxCapacityBytes,
            embeddedBytes: res.value.embeddedBytes,
            utilizationPercent: res.value.utilizationPercent,
            qualityMetric: {
              kind: res.value.qualityMetric.kind,
              value: res.value.qualityMetric.value,
            },
            metadataDiff: res.value.metadataDiff.map((d) => ({ ...d })),
            metadataWarnings: [...res.value.metadataWarnings],
            roundTripVerified: true,
          };
          transfers = collectUniqueTransferBuffers([outputBytes]);
          resultEvent = { kind: "result", op: "embedCarrier", result: ok(embedResult) };
        } else {
          resultEvent = {
            kind: "result",
            op: "embedCarrier",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "extractCarrier": {
        op = "extractCarrier";
        const codecOpts = resolveWorkerCodecOptions(data.maxDurationMs);
        const res = extractEnvelopeFromCarrier(
          data.carrierBytes,
          {
            ...(data.placementKey !== undefined ? { placementKey: data.placementKey } : {}),
            maxDurationMs: codecOpts.maxDurationMs,
          },
          emitCarrierProgress,
        );
        if (res.ok) {
          emitProgress(100, "extracting");
          const envelopeBytes = detachSafeOutput(res.value.envelopeBytes, inputBackingSet);
          const extractResult: CarrierExtractResult = {
            format: res.value.format,
            envelopeBytes,
            placementMode: res.value.placementMode,
            bitsPerUnit: res.value.bitsPerUnit,
          };
          transfers = collectUniqueTransferBuffers([envelopeBytes]);
          resultEvent = { kind: "result", op: "extractCarrier", result: ok(extractResult) };
        } else {
          resultEvent = {
            kind: "result",
            op: "extractCarrier",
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
