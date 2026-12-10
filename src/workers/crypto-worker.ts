/**
 * Dedicated ES module Web Worker for GhostEnvelope cryptographic, envelope
 * (GENV v1 & v2 deniable), key-backup, and GhostPay verification operations
 * (docs/ARCHITECTURE.md §1 #4–5, §3–§5).
 *
 * Security invariants:
 * - ZERO `localStorage`, ZERO DOM, ZERO imports from `src/policy-store/`.
 * - Never throws uncaught errors; always posts a sanitized Result event.
 * - For `GENV` v2 `openEnvelope`, bridges `resolveDeviceKey` and `claimPolicy`
 *   to the main thread over two-phase RPC (`lookup-device-key` / `claim-policy`)
 *   so unapproved plaintext NEVER leaves the worker and is wiped in `finally`
 *   on denial or cancellation.
 * - Emits bounded, deduplicated progress events wired to Argon2id / scrypt / AEAD.
 * - Transfers only owned, non-shared output ArrayBuffers back to the main thread.
 * - Best-effort wipes all transferred input secret/payload and RPC key buffers in `finally`.
 */

import {
  HARD_MAX_PAYLOAD_BYTES,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";
import {
  exportEncryptedKeyBackup,
  importEncryptedKeyBackup,
  type KeyPair,
} from "../crypto/index.js";
import {
  isValidPolicyIdHex,
  type AuthenticatedEnvelopePolicy,
  type DeviceKeyLookupResult,
  type EnvelopePolicyHooks,
  type OpenedPolicySummary,
  type PolicyClaimResult,
} from "../policy/index.js";
import {
  inspectEnvelope,
  openEnvelope,
  sealDeniableEnvelope,
  sealEnvelope,
  type ArchiveFileEntry,
  type DeniableCompartmentRequest,
  type DeviceKeyRegistration,
  type OpenedEnvelope,
  type SealedDeniableEnvelope,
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
  type CryptoWorkerJobRequest,
  type CryptoWorkerOp,
  type CryptoWorkerRequest,
  type CryptoWorkerResultEvent,
  type CryptoWorkerRpcReply,
  type WorkerMessageScope,
  type WorkerProgressStage,
} from "./protocol.js";

// --- Per-scope pending two-phase policy RPC registry ---

interface PendingRpcEntry {
  readonly jobId: string;
  readonly resolve: (payload: { readonly cancelled: boolean; readonly result?: unknown }) => void;
}

const scopePendingRpcs = new WeakMap<object, Map<string, PendingRpcEntry>>();
const scopeCancelledJobs = new WeakMap<
  WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
  Set<string>
>();

function getScopeRpcMap(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): Map<string, PendingRpcEntry> {
  let map = scopePendingRpcs.get(scope);
  if (!map) {
    map = new Map<string, PendingRpcEntry>();
    scopePendingRpcs.set(scope, map);
  }
  return map;
}

function getScopeCancelledJobs(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): Set<string> {
  let set = scopeCancelledJobs.get(scope);
  if (!set) {
    set = new Set<string>();
    scopeCancelledJobs.set(scope, set);
  }
  return set;
}

function rpcMapKey(
  jobId: string,
  expectedReplyKind: "lookup-device-key-reply" | "claim-policy-reply",
): string {
  return `${jobId}\0${expectedReplyKind}`;
}

function clearPendingRpcsForJob(
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
  jobId: string,
  cancelPending: boolean,
): void {
  const map = scopePendingRpcs.get(scope);
  if (!map || map.size === 0) return;
  for (const [key, entry] of Array.from(map.entries())) {
    if (entry.jobId === jobId) {
      map.delete(key);
      if (cancelPending) {
        entry.resolve({ cancelled: true });
      }
    }
  }
}

function isRpcReplyMessage(data: unknown): data is CryptoWorkerRpcReply {
  if (data === null || typeof data !== "object") return false;
  const kind = (data as { readonly kind?: unknown }).kind;
  return (
    kind === "lookup-device-key-reply" ||
    kind === "claim-policy-reply" ||
    kind === "cancel"
  );
}

function handleRpcReplyMessage(
  msg: CryptoWorkerRpcReply,
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): void {
  const jobId = typeof msg.jobId === "string" ? msg.jobId : "";
  if (msg.kind === "cancel") {
    if (jobId.length > 0 && jobId.length <= 128) {
      const set = getScopeCancelledJobs(scope);
      if (set.size >= 64) {
        const oldest = set.values().next().value;
        if (oldest !== undefined) set.delete(oldest);
      }
      set.add(jobId);
      clearPendingRpcsForJob(scope, jobId, true);
    }
    return;
  }

  const map = scopePendingRpcs.get(scope);
  const key = jobId.length > 0 ? rpcMapKey(jobId, msg.kind) : "";
  const entry = key.length > 0 ? map?.get(key) : undefined;

  if (!entry) {
    // Wipe any stale/unsolicited deviceKey buffer that arrived after job exit.
    if (msg.kind === "lookup-device-key-reply") {
      const maybeKey = (msg.result as { readonly deviceKey?: unknown } | undefined)?.deviceKey;
      if (isUint8Array(maybeKey)) {
        safeWipeBytes(maybeKey);
      }
    }
    return;
  }

  map!.delete(key);
  entry.resolve({ cancelled: false, result: msg.result });
}

function isSafeNonNegInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isAllZero32Bytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

function sanitizeRpcDeviceKeyResult(
  raw: unknown,
  receivedRpcBuffers: Uint8Array[],
): DeviceKeyLookupResult {
  if (raw === null || typeof raw !== "object") {
    return {
      ok: false,
      code: "STORAGE_UNAVAILABLE",
      reason: "POLICY_HOOK_FAILED",
      message: "Local device-key storage lookup failed.",
    };
  }
  const r = raw as {
    readonly ok?: unknown;
    readonly deviceKey?: unknown;
    readonly code?: unknown;
    readonly reason?: unknown;
  };
  if (r.ok === true) {
    if (
      isUint8Array(r.deviceKey) &&
      !isSharedBuffer(r.deviceKey) &&
      r.deviceKey.byteLength === 32 &&
      !isAllZero32Bytes(r.deviceKey)
    ) {
      receivedRpcBuffers.push(r.deviceKey);
      return { ok: true, deviceKey: r.deviceKey };
    }
    if (isUint8Array(r.deviceKey)) {
      safeWipeBytes(r.deviceKey);
    }
    return {
      ok: false,
      code: "STORAGE_UNAVAILABLE",
      reason: "POLICY_RECORD_CORRUPTED",
      message: "Local device key record is invalid or corrupted.",
    };
  }
  const safeErr = sanitizeWorkerError({ code: r.code, reason: r.reason });
  const code = safeErr.code === "ENVELOPE_EXPIRED" ? "ENVELOPE_EXPIRED" : "STORAGE_UNAVAILABLE";
  return { ok: false, code, reason: safeErr.reason, message: safeErr.message };
}

function sanitizeRpcClaimResult(raw: unknown): PolicyClaimResult {
  if (raw === null || typeof raw !== "object") {
    return {
      ok: false,
      code: "STORAGE_UNAVAILABLE",
      reason: "POLICY_HOOK_FAILED",
      message: "Local expiration policy claim failed.",
    };
  }
  const r = raw as {
    readonly ok?: unknown;
    readonly summary?: unknown;
    readonly code?: unknown;
    readonly reason?: unknown;
  };
  if (r.ok === true && r.summary !== null && typeof r.summary === "object") {
    const s = r.summary as Record<string, unknown>;
    if (
      isValidPolicyIdHex(s["policyIdHex"]) &&
      isSafeNonNegInt(s["expiresAtMs"]) &&
      s["expiresAtMs"] <= MAX_EXPIRY_TIMESTAMP_MS &&
      isSafeNonNegInt(s["maxExtractions"]) &&
      s["maxExtractions"] <= MAX_EXTRACTION_LIMIT &&
      isSafeNonNegInt(s["usedExtractions"]) &&
      (s["remainingExtractions"] === null || isSafeNonNegInt(s["remainingExtractions"])) &&
      typeof s["isDeviceBound"] === "boolean" &&
      typeof s["expireOnSessionEnd"] === "boolean"
    ) {
      const cleanSummary: OpenedPolicySummary = {
        policyIdHex: s["policyIdHex"],
        expiresAtMs: s["expiresAtMs"],
        maxExtractions: s["maxExtractions"],
        usedExtractions: s["usedExtractions"],
        remainingExtractions: s["remainingExtractions"],
        isDeviceBound: s["isDeviceBound"],
        expireOnSessionEnd: s["expireOnSessionEnd"],
      };
      return { ok: true, summary: cleanSummary };
    }
    return {
      ok: false,
      code: "STORAGE_UNAVAILABLE",
      reason: "POLICY_RECORD_CORRUPTED",
      message: "Local policy claim summary was malformed.",
    };
  }
  const safeErr = sanitizeWorkerError({ code: r.code, reason: r.reason });
  const code = safeErr.code === "ENVELOPE_EXPIRED" ? "ENVELOPE_EXPIRED" : "STORAGE_UNAVAILABLE";
  return { ok: false, code, reason: safeErr.reason, message: safeErr.message };
}

// --- Input buffer collection for guaranteed zeroization in `finally` ---

function collectCompartmentInputBuffers(
  comp: Partial<DeniableCompartmentRequest> | undefined,
  out: Uint8Array[],
): void {
  if (!comp || typeof comp !== "object") return;
  if (isUint8Array(comp.payload)) out.push(comp.payload);
  if (Array.isArray(comp.archiveEntries)) {
    for (const entry of comp.archiveEntries) {
      if (entry && typeof entry === "object" && isUint8Array(entry.bytes)) {
        out.push(entry.bytes);
      }
    }
  }
  if (Array.isArray(comp.x25519PublicKeys)) {
    for (const pk of comp.x25519PublicKeys) {
      if (isUint8Array(pk)) out.push(pk);
    }
  }
}

function collectCryptoInputBuffers(data: unknown): Uint8Array[] {
  const inputs: Uint8Array[] = [];
  if (data === null || typeof data !== "object") return inputs;
  const req = data as Partial<CryptoWorkerJobRequest>;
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
    case "sealDeniable": {
      const deniableReq = req.req;
      if (deniableReq && typeof deniableReq === "object") {
        collectCompartmentInputBuffers(deniableReq.primary, inputs);
        collectCompartmentInputBuffers(deniableReq.decoy, inputs);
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
 * Execute a single `CryptoWorkerRequest` (or resolve an in-flight two-phase
 * policy RPC reply / cancel message) on `scope`. Never throws.
 */
export async function handleCryptoWorkerMessage(
  data: CryptoWorkerRequest,
  scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent>,
): Promise<void> {
  if (isRpcReplyMessage(data)) {
    handleRpcReplyMessage(data, scope);
    return;
  }

  const inputBuffers = collectCryptoInputBuffers(data);
  const receivedRpcBuffers: Uint8Array[] = [];
  const inputBackingSet = new Set<ArrayBufferLike>();
  for (const buf of inputBuffers) {
    inputBackingSet.add(buf.buffer);
  }

  const emitProgress = createBoundedProgressEmitter(scope);
  let op: CryptoWorkerOp = "inspectEnvelope";
  let resultEvent: CryptoWorkerResultEvent | undefined;
  let transfers: ArrayBuffer[] = [];
  let activeJobId: string | undefined;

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

      case "sealDeniable": {
        op = "sealDeniable";
        const res = await sealDeniableEnvelope(data.req, emitProgress);
        if (res.ok) {
          const bytes = detachSafeOutput(res.value.bytes, inputBackingSet);
          const buffersToTransfer: Uint8Array[] = [bytes];
          const deviceKeyRegistrations: DeviceKeyRegistration[] =
            res.value.deviceKeyRegistrations.map((reg) => {
              const deviceKey = detachSafeOutput(reg.deviceKey, inputBackingSet);
              buffersToTransfer.push(deviceKey);
              return {
                policyIdHex: reg.policyIdHex,
                deviceKey,
                expiresAtMs: reg.expiresAtMs,
                maxExtractions: reg.maxExtractions,
                expireOnSessionEnd: reg.expireOnSessionEnd,
              };
            });
          const createdPolicies: AuthenticatedEnvelopePolicy[] = res.value.createdPolicies.map(
            (p) => ({
              policyFlags: p.policyFlags,
              policyIdHex: p.policyIdHex,
              expiresAtMs: p.expiresAtMs,
              maxExtractions: p.maxExtractions,
              isDeviceBound: p.isDeviceBound,
              expireOnSessionEnd: p.expireOnSessionEnd,
            }),
          );
          const sealed: SealedDeniableEnvelope = {
            bytes,
            slotCapacityBytes: res.value.slotCapacityBytes,
            aead: res.value.aead,
            hpkeSlotsPerCompartment: res.value.hpkeSlotsPerCompartment,
            deviceKeyRegistrations,
            createdPolicies,
          };
          transfers = collectUniqueTransferBuffers(buffersToTransfer);
          resultEvent = { kind: "result", op: "sealDeniable", result: ok(sealed) };
        } else {
          resultEvent = {
            kind: "result",
            op: "sealDeniable",
            result: sanitizeResultError(res),
          };
        }
        break;
      }

      case "openEnvelope": {
        op = "openEnvelope";
        let jobCancelled = false;
        let policyHooks: EnvelopePolicyHooks | undefined;

        const nowOverride =
          typeof data.nowMs === "number" && Number.isFinite(data.nowMs) ? data.nowMs : undefined;

        if (typeof data.jobId === "string" && data.jobId.length > 0 && data.jobId.length <= 128) {
          const jobId = data.jobId;
          activeJobId = jobId;
          const rpcMap = getScopeRpcMap(scope);
          const cancelledJobs = getScopeCancelledJobs(scope);
          if (cancelledJobs.has(jobId)) {
            resultEvent = {
              kind: "result",
              op: "openEnvelope",
              result: err("CANCELLED", "CANCELLED", "Operation cancelled."),
            };
            break;
          }

          const awaitRpc = (
            expectedReplyKind: "lookup-device-key-reply" | "claim-policy-reply",
            postEvent: () => void,
          ): Promise<{ readonly cancelled: boolean; readonly result?: unknown }> => {
            if (jobCancelled || cancelledJobs.has(jobId)) {
              jobCancelled = true;
              return Promise.resolve({ cancelled: true });
            }
            const key = rpcMapKey(jobId, expectedReplyKind);
            return new Promise((resolve) => {
              rpcMap.set(key, { jobId, resolve });
              try {
                postEvent();
              } catch {
                rpcMap.delete(key);
                resolve({ cancelled: false, result: null });
              }
            });
          };

          policyHooks = {
            resolveDeviceKey: async (policyIdHex: string): Promise<DeviceKeyLookupResult> => {
              const reply = await awaitRpc("lookup-device-key-reply", () => {
                scope.postMessage({
                  kind: "lookup-device-key",
                  jobId,
                  policyIdHex,
                });
              });
              if (reply.cancelled) {
                jobCancelled = true;
                return {
                  ok: false,
                  code: "STORAGE_UNAVAILABLE",
                  reason: "CANCELLED",
                  message: "Operation cancelled.",
                };
              }
              return sanitizeRpcDeviceKeyResult(reply.result, receivedRpcBuffers);
            },
            claimPolicy: async (policy: AuthenticatedEnvelopePolicy): Promise<PolicyClaimResult> => {
              const reply = await awaitRpc("claim-policy-reply", () => {
                scope.postMessage({
                  kind: "claim-policy",
                  jobId,
                  policy: {
                    policyFlags: policy.policyFlags,
                    policyIdHex: policy.policyIdHex,
                    expiresAtMs: policy.expiresAtMs,
                    maxExtractions: policy.maxExtractions,
                    isDeviceBound: policy.isDeviceBound,
                    expireOnSessionEnd: policy.expireOnSessionEnd,
                  },
                });
              });
              if (reply.cancelled) {
                jobCancelled = true;
                return {
                  ok: false,
                  code: "STORAGE_UNAVAILABLE",
                  reason: "CANCELLED",
                  message: "Operation cancelled.",
                };
              }
              return sanitizeRpcClaimResult(reply.result);
            },
            ...(nowOverride !== undefined ? { nowMs: () => nowOverride } : {}),
          };
        } else if (nowOverride !== undefined) {
          policyHooks = { nowMs: () => nowOverride };
        }

        const res = await openEnvelope(
          data.bytes,
          data.cred,
          emitProgress,
          { maxPayloadBytes: HARD_MAX_PAYLOAD_BYTES },
          policyHooks,
        );

        if (
          jobCancelled ||
          (activeJobId !== undefined && scopeCancelledJobs.get(scope)?.has(activeJobId) === true)
        ) {
          if (res.ok) {
            safeWipeBytes(res.value.payload);
            if (res.value.archiveEntries) {
              for (const entry of res.value.archiveEntries) {
                safeWipeBytes(entry.bytes);
              }
            }
          }
          resultEvent = {
            kind: "result",
            op: "openEnvelope",
            result: err("CANCELLED", "CANCELLED", "Operation cancelled."),
          };
        } else if (res.ok) {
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
          const opened: OpenedEnvelope = {
            kind: res.value.kind,
            payload,
            ...(archiveEntries !== undefined ? { archiveEntries } : {}),
            filename: res.value.filename,
            mimeType: res.value.mimeType,
            aead: res.value.aead,
            padded: res.value.padded,
            authenticated: true,
            ...(res.value.envelopeVersion !== undefined
              ? { envelopeVersion: res.value.envelopeVersion }
              : {}),
            ...(res.value.policy !== undefined
              ? {
                  policy: {
                    policyIdHex: res.value.policy.policyIdHex,
                    expiresAtMs: res.value.policy.expiresAtMs,
                    maxExtractions: res.value.policy.maxExtractions,
                    usedExtractions: res.value.policy.usedExtractions,
                    remainingExtractions: res.value.policy.remainingExtractions,
                    isDeviceBound: res.value.policy.isDeviceBound,
                    expireOnSessionEnd: res.value.policy.expireOnSessionEnd,
                  },
                }
              : {}),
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
    if (activeJobId !== undefined) {
      clearPendingRpcsForJob(scope, activeJobId, false);
      scopeCancelledJobs.get(scope)?.delete(activeJobId);
    }
    safeWipeBytes(...inputBuffers, ...receivedRpcBuffers);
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
