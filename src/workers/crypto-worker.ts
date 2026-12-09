/**
 * Dedicated ES module Web Worker for GhostEnvelope cryptographic, envelope,
 * key-backup, and GhostPay verification operations (docs/ARCHITECTURE.md §3–§5).
 *
 * Security invariants:
 * - Never throws uncaught errors; always posts a sanitized Result event.
 * - Emits bounded, deduplicated progress events wired to Argon2id / scrypt / AEAD.
 * - Transfers only owned, non-shared output ArrayBuffers back to the main thread.
 * - Best-effort wipes all transferred input secret/payload buffers in `finally`.
 */

import { HARD_MAX_PAYLOAD_BYTES, ok, isUint8Array, type Result } from "../shared/index.js";
import {
  exportEncryptedKeyBackup,
  importEncryptedKeyBackup,
  type KeyPair,
} from "../crypto/index.js";
import {
  inspectEnvelope,
  openEnvelope,
  sealEnvelope,
  type ArchiveFileEntry,
  type OpenedEnvelope,
} from "../envelope/index.js";
import { inspectGhostPayArtifact, type GhostPayInspection } from "../ghostpay/index.js";
import {
  ALLOWED_PROGRESS_STAGES,
  MAX_PROGRESS_EVENTS_PER_JOB,
  collectUniqueTransferBuffers,
  ensureOwnedUint8Array,
  safeWipeBytes,
  sanitizeWorkerError,
  type CryptoWorkerEvent,
  type CryptoWorkerOp,
  type CryptoWorkerRequest,
  type CryptoWorkerResultEvent,
  type WorkerMessageScope,
  type WorkerProgressStage,
} from "./protocol.js";

function collectCryptoInputBuffers(data: unknown): Uint8Array[] {
  const inputs: Uint8Array[] = [];
  if (data === null || typeof data !== "object") return inputs;
  const req = data as Partial<CryptoWorkerRequest>;
  switch (req.op) {
    case "sealEnvelope": {
      const sealReq = req.req;
      if (sealReq && typeof sealReq === "object") {
        if (isUint8Array(sealReq.payload)) inputs.push(sealReq.payload);
        if (Array.isArray(sealReq.archiveEntries)) {
          for (const entry of sealReq.archiveEntries) {
            if (entry && typeof entry === "object" && isUint8Array(entry.bytes)) {
              inputs.push(entry.bytes);
            }
          }
        }
        if (Array.isArray(sealReq.recipients)) {
          for (const rec of sealReq.recipients) {
            if (rec && typeof rec === "object" && rec.type === "x25519" && isUint8Array(rec.publicKey)) {
              inputs.push(rec.publicKey);
            }
          }
        }
      }
      break;
    }
    case "openEnvelope": {
      if (isUint8Array(req.bytes)) inputs.push(req.bytes);
      if (req.cred && typeof req.cred === "object" && req.cred.type === "x25519" && isUint8Array(req.cred.privateKey)) {
        inputs.push(req.cred.privateKey);
      }
      break;
    }
    case "inspectEnvelope": {
      if (isUint8Array(req.bytes)) inputs.push(req.bytes);
      break;
    }
    case "exportKeyBackup": {
      if (isUint8Array(req.privateKey)) inputs.push(req.privateKey);
      break;
    }
    case "importKeyBackup": {
      if (isUint8Array(req.backupBytes)) inputs.push(req.backupBytes);
      break;
    }
    case "inspectGhostPay": {
      if (isUint8Array(req.bytes)) inputs.push(req.bytes);
      break;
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

function sanitizeResultError<T>(result: Result<T>): Result<T> {
  if (result.ok) return result;
  return { ok: false, error: sanitizeWorkerError(result.error) };
}

function createBoundedProgressEmitter(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): (percent: number, stage: string) => void {
  let lastPercent = -1;
  let lastStage = "";
  let emittedCount = 0;

  return (percent: number, stage: string): void => {
    if (emittedCount >= MAX_PROGRESS_EVENTS_PER_JOB) return;
    if (!Number.isFinite(percent) || !ALLOWED_PROGRESS_STAGES.has(stage)) return;
    const clamped = Math.max(0, Math.min(100, Math.round(percent)));
    if (clamped === lastPercent && stage === lastStage) return;
    lastPercent = clamped;
    lastStage = stage;
    emittedCount++;
    try {
      scope.postMessage({
        kind: "progress",
        percent: clamped,
        stage: stage as WorkerProgressStage,
      });
    } catch {
      // Progress emission is best-effort and must never abort execution.
    }
  };
}

function postSafeResult(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
  event: CryptoWorkerResultEvent,
  transfer: ArrayBuffer[],
): void {
  try {
    if (transfer.length > 0) {
      scope.postMessage(event, transfer);
    } else {
      scope.postMessage(event);
    }
  } catch {
    // Best-effort wipe any untransferred output buffers before posting generic error.
    for (const ab of transfer) {
      try {
        if (ab.byteLength > 0) safeWipeBytes(new Uint8Array(ab));
      } catch {
        // Already detached or inaccessible.
      }
    }
    // Fallback without transfer if transfer failed unexpectedly.
    try {
      scope.postMessage({
        kind: "result",
        op: event.op,
        result: { ok: false, error: sanitizeWorkerError(null) },
      } as CryptoWorkerResultEvent);
    } catch {
      // Worker channel already closed/terminated.
    }
  }
}

/**
 * Execute a single `CryptoWorkerRequest` and post bounded progress + final
 * sanitized result back on `scope`. Never throws.
 */
export async function handleCryptoWorkerMessage(
  data: CryptoWorkerRequest,
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): Promise<void> {
  const inputBuffers = collectCryptoInputBuffers(data);
  const inputBackingSet = new Set<ArrayBufferLike>();
  for (const buf of inputBuffers) {
    inputBackingSet.add(buf.buffer);
  }

  const emitProgress = createBoundedProgressEmitter(scope);
  let op: CryptoWorkerOp = "inspectEnvelope";
  let resultEvent: CryptoWorkerResultEvent | undefined;
  let transfers: ArrayBuffer[] = [];

  try {
    if (data === null || typeof data !== "object" || typeof data.op !== "string") {
      resultEvent = {
        kind: "result",
        op,
        result: { ok: false, error: sanitizeWorkerError(null) },
      };
    } else switch (data.op) {
      case "sealEnvelope": {
        op = "sealEnvelope";
        const res = await sealEnvelope(data.req, emitProgress);
        if (res.ok) {
          const out = detachSafeOutput(res.value, inputBackingSet);
          transfers = collectUniqueTransferBuffers([out]);
          resultEvent = { kind: "result", op: "sealEnvelope", result: ok(out) };
        } else {
          resultEvent = {
            kind: "result",
            op: "sealEnvelope",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "openEnvelope": {
        op = "openEnvelope";
        const res = await openEnvelope(data.bytes, data.cred, emitProgress, {
          maxPayloadBytes: HARD_MAX_PAYLOAD_BYTES,
        });
        if (res.ok) {
          const payload = detachSafeOutput(res.value.payload, inputBackingSet);
          const buffersToTransfer: Uint8Array[] = [payload];
          let archiveEntries: ArchiveFileEntry[] | undefined;
          if (res.value.archiveEntries !== undefined) {
            archiveEntries = res.value.archiveEntries.map((entry) => {
              const entryBytes = detachSafeOutput(entry.bytes, inputBackingSet);
              buffersToTransfer.push(entryBytes);
              return {
                filename: entry.filename,
                mimeType: entry.mimeType,
                bytes: entryBytes,
              };
            });
          }
          const opened: OpenedEnvelope =
            archiveEntries !== undefined
              ? {
                  kind: res.value.kind,
                  payload,
                  archiveEntries,
                  filename: res.value.filename,
                  mimeType: res.value.mimeType,
                  aead: res.value.aead,
                  padded: res.value.padded,
                  authenticated: true,
                }
              : {
                  kind: res.value.kind,
                  payload,
                  filename: res.value.filename,
                  mimeType: res.value.mimeType,
                  aead: res.value.aead,
                  padded: res.value.padded,
                  authenticated: true,
                };
          transfers = collectUniqueTransferBuffers(buffersToTransfer);
          resultEvent = { kind: "result", op: "openEnvelope", result: ok(opened) };
        } else {
          resultEvent = {
            kind: "result",
            op: "openEnvelope",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "inspectEnvelope": {
        op = "inspectEnvelope";
        emitProgress(0, "inspect");
        const res = inspectEnvelope(data.bytes, {
          maxPayloadBytes: HARD_MAX_PAYLOAD_BYTES,
        });
        if (res.ok) {
          emitProgress(100, "inspect");
          resultEvent = { kind: "result", op: "inspectEnvelope", result: res };
        } else {
          resultEvent = {
            kind: "result",
            op: "inspectEnvelope",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "exportKeyBackup": {
        op = "exportKeyBackup";
        const res = await exportEncryptedKeyBackup(
          data.privateKey,
          data.password,
          data.preset,
          (p) => emitProgress(Math.round(p * 95), "kdf"),
        );
        if (res.ok) {
          emitProgress(100, "encrypt");
          const out = detachSafeOutput(res.value, inputBackingSet);
          transfers = collectUniqueTransferBuffers([out]);
          resultEvent = { kind: "result", op: "exportKeyBackup", result: ok(out) };
        } else {
          resultEvent = {
            kind: "result",
            op: "exportKeyBackup",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "importKeyBackup": {
        op = "importKeyBackup";
        const res = await importEncryptedKeyBackup(
          data.backupBytes,
          data.password,
          (p) => emitProgress(Math.round(p * 95), "kdf"),
        );
        if (res.ok) {
          emitProgress(100, "decrypt");
          const publicKey = detachSafeOutput(res.value.publicKey, inputBackingSet);
          const privateKey = detachSafeOutput(res.value.privateKey, inputBackingSet);
          const pair: KeyPair = {
            publicKey,
            privateKey,
            publicKeyEncoded: res.value.publicKeyEncoded,
            privateKeyEncoded: res.value.privateKeyEncoded,
            fingerprint: res.value.fingerprint,
          };
          transfers = collectUniqueTransferBuffers([publicKey, privateKey]);
          resultEvent = { kind: "result", op: "importKeyBackup", result: ok(pair) };
        } else {
          resultEvent = {
            kind: "result",
            op: "importKeyBackup",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "inspectGhostPay": {
        op = "inspectGhostPay";
        emitProgress(0, "inspect");
        const res = await inspectGhostPayArtifact(data.bytes, {
          ...(data.pinnedSigner !== undefined ? { pinnedSigner: data.pinnedSigner } : {}),
          ...(data.passphrase !== undefined ? { passphrase: data.passphrase } : {}),
          onProgress: (p) => emitProgress(Math.round(p * 95), "kdf"),
        });
        if (res.ok) {
          emitProgress(100, "verify");
          const rawCanonicalBytes = detachSafeOutput(
            res.value.rawCanonicalBytes,
            inputBackingSet,
          );
          const inspection: GhostPayInspection = {
            ...res.value,
            rawCanonicalBytes,
          };
          transfers = collectUniqueTransferBuffers([rawCanonicalBytes]);
          resultEvent = { kind: "result", op: "inspectGhostPay", result: ok(inspection) };
        } else {
          resultEvent = {
            kind: "result",
            op: "inspectGhostPay",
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
    } as CryptoWorkerResultEvent;
    transfers = [];
  } finally {
    safeWipeBytes(...inputBuffers);
  }

  if (resultEvent) {
    postSafeResult(scope, resultEvent, transfers);
  }
}

/** Attach the crypto worker handler to a worker message scope. */
export function attachCryptoWorker(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): void {
  scope.onmessage = (event: MessageEvent<CryptoWorkerRequest>): void => {
    void handleCryptoWorkerMessage(event.data, scope);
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
    CryptoWorkerRequest,
    CryptoWorkerEvent
  >;
  attachCryptoWorker(workerScope);
  try {
    workerScope.postMessage({ kind: "ready" });
  } catch {
    // Ignore if worker was terminated during boot.
  }
}
