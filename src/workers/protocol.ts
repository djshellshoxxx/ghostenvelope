/**
 * Frozen Web Worker message protocol, KDF-scaled timeout calculator,
 * bounded progress sanitization, and fail-closed error sanitization
 * (docs/ARCHITECTURE.md §4 & §5).
 */

import {
  ARGON2_BOUNDS,
  ARGON2_PRESETS,
  AUTH_FAILED_MESSAGE,
  isSharedBuffer,
  isUint8Array,
  type Argon2Params,
  type Argon2Preset,
  type GhostEnvelopeError,
  type GhostEnvelopeErrorCode,
  type Result,
} from "../shared/index.js";
import type { KeyPair } from "../crypto/index.js";
import type {
  EnvelopeInspection,
  OpenedEnvelope,
  SealRequest,
  UnlockCredential,
} from "../envelope/index.js";
import type { GhostPayInspection } from "../ghostpay/index.js";
import type {
  PngCarrierInspection,
  StegoEmbedOptions,
  StegoEmbedResult,
  StegoExtractOptions,
  StegoExtractResult,
} from "../stego/index.js";

// --- Timeout constants (docs/ARCHITECTURE.md §5) ---

export const PNG_INSPECT_DEFAULT_TIMEOUT_MS = 15_000;
export const PNG_INSPECT_MAX_TIMEOUT_MS = 45_000;
export const PNG_EXTRACT_DEFAULT_TIMEOUT_MS = 15_000;
export const PNG_EXTRACT_MAX_TIMEOUT_MS = 45_000;
export const PNG_EMBED_DEFAULT_TIMEOUT_MS = 45_000;
export const PNG_EMBED_MAX_TIMEOUT_MS = 90_000;
export const CRYPTO_BASE_TIMEOUT_MS = 60_000;
export const CRYPTO_MAX_TIMEOUT_MS = 180_000;

export const MAX_PROGRESS_EVENTS_PER_JOB = 250;

// --- Progress protocol ---

export type WorkerProgressStage =
  | "kdf"
  | "encrypt"
  | "decrypt"
  | "inspect"
  | "verify"
  | "decoding"
  | "embedding"
  | "verifying"
  | "extracting";

export const ALLOWED_PROGRESS_STAGES: ReadonlySet<string> = new Set<WorkerProgressStage>([
  "kdf",
  "encrypt",
  "decrypt",
  "inspect",
  "verify",
  "decoding",
  "embedding",
  "verifying",
  "extracting",
]);

export interface WorkerProgressEvent {
  readonly kind: "progress";
  readonly percent: number;
  readonly stage: WorkerProgressStage;
}

// --- Crypto Worker protocol ---

export type CryptoWorkerRequest =
  | {
      readonly op: "sealEnvelope";
      readonly req: SealRequest;
    }
  | {
      readonly op: "openEnvelope";
      readonly bytes: Uint8Array;
      readonly cred: UnlockCredential;
    }
  | {
      readonly op: "inspectEnvelope";
      readonly bytes: Uint8Array;
    }
  | {
      readonly op: "exportKeyBackup";
      readonly privateKey: Uint8Array;
      readonly password: string;
      readonly preset?: Argon2Preset;
    }
  | {
      readonly op: "importKeyBackup";
      readonly backupBytes: Uint8Array;
      readonly password: string;
    }
  | {
      readonly op: "inspectGhostPay";
      readonly bytes: Uint8Array;
      readonly pinnedSigner?: string;
      readonly passphrase?: string;
    };

export type CryptoWorkerOp = CryptoWorkerRequest["op"];

export type CryptoWorkerResultEvent =
  | {
      readonly kind: "result";
      readonly op: "sealEnvelope";
      readonly result: Result<Uint8Array>;
    }
  | {
      readonly kind: "result";
      readonly op: "openEnvelope";
      readonly result: Result<OpenedEnvelope>;
    }
  | {
      readonly kind: "result";
      readonly op: "inspectEnvelope";
      readonly result: Result<EnvelopeInspection>;
    }
  | {
      readonly kind: "result";
      readonly op: "exportKeyBackup";
      readonly result: Result<Uint8Array>;
    }
  | {
      readonly kind: "result";
      readonly op: "importKeyBackup";
      readonly result: Result<KeyPair>;
    }
  | {
      readonly kind: "result";
      readonly op: "inspectGhostPay";
      readonly result: Result<GhostPayInspection>;
    };

export interface WorkerReadyEvent {
  readonly kind: "ready";
}

export type CryptoWorkerEvent = WorkerReadyEvent | WorkerProgressEvent | CryptoWorkerResultEvent;

// --- Stego Worker protocol ---

export type StegoWorkerRequest =
  | {
      readonly op: "inspectPngCarrier";
      readonly pngBytes: Uint8Array;
      readonly maxDurationMs?: number;
    }
  | {
      readonly op: "embedInPng";
      readonly pngBytes: Uint8Array;
      readonly envelopeBytes: Uint8Array;
      readonly embedOpts?: StegoEmbedOptions;
      readonly maxDurationMs?: number;
    }
  | {
      readonly op: "extractFromPng";
      readonly pngBytes: Uint8Array;
      readonly extractOpts?: StegoExtractOptions;
      readonly maxDurationMs?: number;
    };

export type StegoWorkerOp = StegoWorkerRequest["op"];

export type StegoWorkerResultEvent =
  | {
      readonly kind: "result";
      readonly op: "inspectPngCarrier";
      readonly result: Result<PngCarrierInspection>;
    }
  | {
      readonly kind: "result";
      readonly op: "embedInPng";
      readonly result: Result<StegoEmbedResult>;
    }
  | {
      readonly kind: "result";
      readonly op: "extractFromPng";
      readonly result: Result<StegoExtractResult>;
    };

export type StegoWorkerEvent = WorkerReadyEvent | WorkerProgressEvent | StegoWorkerResultEvent;

// --- Narrow worker global scope interface (avoids DOM/WebWorker lib clashes) ---

export interface WorkerMessageScope<TReq, TEvent> {
  onmessage: ((event: MessageEvent<TReq>) => void) | null;
  postMessage(message: TEvent, transfer?: Transferable[]): void;
}

// --- KDF-scaled timeout helper ---

export type CryptoKdfTimeoutHint =
  | Pick<Argon2Params, "memoryKiB" | "iterations">
  | { readonly scryptN: number };

const STANDARD_ARGON2_WORK =
  ARGON2_PRESETS.standard.memoryKiB * ARGON2_PRESETS.standard.iterations;
const MAX_ARGON2_WORK = ARGON2_BOUNDS.MAX_WORK_PRODUCT;
const BASE_SCRYPT_N = 32_768;

/**
 * Compute an adaptive timeout for cryptographic worker jobs.
 * Uses a 60,000 ms base and scales smoothly up to 180,000 ms when Argon2id
 * `m * t` or GhostPay scrypt `N` is large so pure-JS no-JIT Tor Browser Safer
 * can unlock legitimate envelopes while `AbortSignal` allows instant cancel.
 */
export function computeCryptoTimeoutMs(
  baseMs: number = CRYPTO_BASE_TIMEOUT_MS,
  kdf?: CryptoKdfTimeoutHint,
): number {
  const safeBase =
    typeof baseMs === "number" && Number.isFinite(baseMs) && baseMs >= 1
      ? Math.min(CRYPTO_MAX_TIMEOUT_MS, Math.floor(baseMs))
      : CRYPTO_BASE_TIMEOUT_MS;

  if (!kdf || typeof kdf !== "object") {
    return safeBase;
  }

  if ("scryptN" in kdf) {
    const n = kdf.scryptN;
    if (typeof n !== "number" || !Number.isFinite(n) || n <= BASE_SCRYPT_N) {
      return safeBase;
    }
    const scaled = Math.round(safeBase * (n / BASE_SCRYPT_N));
    return Math.min(CRYPTO_MAX_TIMEOUT_MS, Math.max(safeBase, scaled));
  }

  const { memoryKiB, iterations } = kdf;
  if (
    typeof memoryKiB !== "number" ||
    typeof iterations !== "number" ||
    !Number.isFinite(memoryKiB) ||
    !Number.isFinite(iterations) ||
    memoryKiB <= 0 ||
    iterations <= 0
  ) {
    return safeBase;
  }

  const work = memoryKiB * iterations;
  if (work <= STANDARD_ARGON2_WORK) {
    return safeBase;
  }

  const clampedWork = Math.min(work, MAX_ARGON2_WORK);
  const ratio = (clampedWork - STANDARD_ARGON2_WORK) / (MAX_ARGON2_WORK - STANDARD_ARGON2_WORK);
  const scaled = Math.round(safeBase * (1 + ratio * 2));
  return Math.min(CRYPTO_MAX_TIMEOUT_MS, Math.max(safeBase, scaled));
}

// --- Static error sanitization across the worker boundary ---

const VALID_ERROR_CODES: ReadonlySet<GhostEnvelopeErrorCode> = new Set<GhostEnvelopeErrorCode>([
  "UNSUPPORTED_FORMAT",
  "UNSUPPORTED_VERSION",
  "MALFORMED_CARRIER",
  "MALFORMED_ENVELOPE",
  "MALFORMED_PAYLOAD",
  "CAPACITY_EXCEEDED",
  "AUTHENTICATION_FAILED",
  "RESOURCE_LIMIT",
  "CANCELLED",
  "INVALID_KEY",
  "GHOSTPAY_VALIDATION_FAILED",
  "ENVELOPE_EXPIRED",
  "STORAGE_UNAVAILABLE",
]);

const SAFE_REASON_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const MAX_SAFE_OFFSET = 256 * 1024 * 1024;

const STATIC_CODE_MESSAGES: Readonly<Record<GhostEnvelopeErrorCode, string>> = Object.freeze({
  UNSUPPORTED_FORMAT: "Unsupported input format.",
  UNSUPPORTED_VERSION: "Unsupported protocol or carrier version.",
  MALFORMED_CARRIER: "Carrier file is malformed or does not contain a valid embedded envelope.",
  MALFORMED_ENVELOPE: "GhostEnvelope structure is malformed.",
  MALFORMED_PAYLOAD: "Envelope payload is malformed.",
  CAPACITY_EXCEEDED: "Envelope exceeds carrier steganographic capacity.",
  AUTHENTICATION_FAILED: AUTH_FAILED_MESSAGE,
  RESOURCE_LIMIT: "Operation exceeded safety resource limits.",
  CANCELLED: "Operation cancelled.",
  INVALID_KEY: "Key or passphrase is invalid.",
  GHOSTPAY_VALIDATION_FAILED: "GhostPay artifact validation failed.",
  ENVELOPE_EXPIRED: "Envelope has expired, reached its extraction limit, been revoked locally, or its local key was deleted.",
  STORAGE_UNAVAILABLE: "Local browser policy storage is unavailable, full, or corrupted.",
});

const STATIC_REASON_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  JOB_BUSY: "Another operation is already running in this worker.",
  WORKER_TIMEOUT: "Worker operation timed out.",
  WORKER_UNAVAILABLE: "Web Workers are unavailable in this environment.",
  WORKER_FAILED: "Worker operation failed unexpectedly.",
  SHARED_INPUT: "SharedArrayBuffer input is not supported.",
  CANCELLED: "Operation cancelled.",
  AUTHENTICATION_FAILED: AUTH_FAILED_MESSAGE,
  INVALID_TIMEOUT: "Worker timeout must be a positive finite number.",
  CAPACITY_EXCEEDED: "Envelope exceeds carrier steganographic capacity.",
  NO_EMBEDDED_ENVELOPE: "No GhostEnvelope steganographic header found in carrier.",
  PLACEMENT_MODE_MISMATCH: "Steganographic placement mode does not match carrier header.",
  CARRIER_CORRUPTED: "Steganographic carrier header or payload is corrupted.",
  ROUND_TRIP_VERIFY_FAILED: "Embedded carrier failed mandatory local round-trip verification.",
  ROUND_TRIP_MISMATCH: "Embedded carrier round-trip verification bytes did not match input envelope.",
  INVALID_GENV_MAGIC: "Data is not a GhostEnvelope (GENV) file.",
  INVALID_GEKB_MAGIC: "File is not a GhostEnvelope key backup (GEKB).",
  INVALID_GEKB_LENGTH: "Key backup must be exactly 103 bytes.",
  ARGON2_MEMORY_LIMIT_EXCEEDED: "Argon2id memory parameter exceeds the 128 MiB safety ceiling.",
  ARGON2_ITERATIONS_LIMIT_EXCEEDED: "Argon2id iterations parameter exceeds the maximum ceiling of 6.",
  ARGON2_WORK_PRODUCT_EXCEEDED: "Argon2id work product (memory * iterations) exceeds the safety ceiling.",
  ENVELOPE_FILE_SIZE_EXCEEDED: "Envelope exceeds the maximum allowed file size ceiling.",
  PAYLOAD_KIND_LIMIT_EXCEEDED: "Payload exceeds the per-kind protocol size ceiling.",
  FILE_TOO_LARGE: "Carrier file exceeds the maximum allowed size.",
  ARTIFACT_TOO_LARGE: "GhostPay artifact exceeds the maximum allowed size.",
  PASSPHRASE_TOO_LONG: "Passphrase exceeds maximum allowed length.",
  INVALID_X25519_PUBLIC_KEY: "X25519 public key is invalid or non-canonical.",
  INVALID_X25519_PRIVATE_KEY: "X25519 private key must be 32 non-zero bytes.",
  PASSWORD_EMPTY: "Password must not be empty.",
  PASSWORD_TOO_LONG: "Password exceeds the maximum length of 1024 UTF-8 bytes.",
  PASSWORD_LONE_SURROGATE: "Password contains invalid Unicode surrogate code units.",
  TIMESTAMP_EXPIRED: "This envelope has passed its authenticated expiration time.",
  EXTRACTION_LIMIT_REACHED: "This envelope has reached its local extraction limit.",
  REVOKED_LOCALLY: "This envelope was manually revoked in this browser profile.",
  DEVICE_KEY_MISSING_OR_DELETED: "This device-bound envelope cannot be opened because its local key is missing or deleted.",
  CONCURRENT_EXTRACTION_CONFLICT: "Another tab extracted this limited-use envelope concurrently.",
  POLICY_RECORD_CORRUPTED: "Local policy storage record is corrupted; refusing to open fail-closed.",
  STORAGE_BLOCKED: "Local policy storage is blocked or unavailable in this browser context.",
  STORAGE_QUOTA_EXCEEDED: "Local browser storage quota exceeded.",
});

const FALLBACK_WORKER_ERROR: GhostEnvelopeError = Object.freeze({
  code: "RESOURCE_LIMIT",
  reason: "WORKER_FAILED",
  message: STATIC_REASON_MESSAGES["WORKER_FAILED"]!,
});

/**
 * Rebuild a safe static `GhostEnvelopeError` from any untrusted error object
 * or exception crossing a Web Worker boundary. Never forwards arbitrary
 * exception messages, stack traces, or extra properties.
 */
export function sanitizeWorkerError(err: unknown): GhostEnvelopeError {
  if (err === null || typeof err !== "object") {
    return { ...FALLBACK_WORKER_ERROR };
  }

  const candidate = err as {
    readonly code?: unknown;
    readonly reason?: unknown;
    readonly offset?: unknown;
  };

  const code = candidate.code;
  if (typeof code !== "string" || !VALID_ERROR_CODES.has(code as GhostEnvelopeErrorCode)) {
    return { ...FALLBACK_WORKER_ERROR };
  }
  const safeCode = code as GhostEnvelopeErrorCode;

  if (safeCode === "AUTHENTICATION_FAILED") {
    return {
      code: "AUTHENTICATION_FAILED",
      reason: "AUTHENTICATION_FAILED",
      message: AUTH_FAILED_MESSAGE,
    };
  }

  const reason = candidate.reason;
  if (typeof reason !== "string" || !SAFE_REASON_RE.test(reason)) {
    return { ...FALLBACK_WORKER_ERROR };
  }

  const message = STATIC_REASON_MESSAGES[reason] ?? STATIC_CODE_MESSAGES[safeCode];

  const offset = candidate.offset;
  if (
    typeof offset === "number" &&
    Number.isSafeInteger(offset) &&
    offset >= 0 &&
    offset <= MAX_SAFE_OFFSET
  ) {
    return { code: safeCode, reason, message, offset };
  }

  return { code: safeCode, reason, message };
}

/**
 * Validate and normalize an untrusted progress event received from a worker.
 * Returns `null` if the event is malformed or uses an unrecognized stage.
 */
export function sanitizeProgressEvent(input: unknown): WorkerProgressEvent | null {
  if (input === null || typeof input !== "object") return null;
  const candidate = input as {
    readonly kind?: unknown;
    readonly percent?: unknown;
    readonly stage?: unknown;
  };
  if (candidate.kind !== "progress") return null;
  if (typeof candidate.percent !== "number" || !Number.isFinite(candidate.percent)) return null;
  if (typeof candidate.stage !== "string" || !ALLOWED_PROGRESS_STAGES.has(candidate.stage)) {
    return null;
  }
  const clamped = Math.max(0, Math.min(100, Math.round(candidate.percent)));
  return {
    kind: "progress",
    percent: clamped,
    stage: candidate.stage as WorkerProgressStage,
  };
}

// --- Safe buffer ownership, wiping, and transfer helpers ---

/**
 * Best-effort zeroization that safely skips detached (already transferred)
 * and shared buffers without throwing TypeError.
 */
export function safeWipeBytes(...buffers: Array<Uint8Array | undefined | null>): void {
  for (const buf of buffers) {
    if (!buf || !isUint8Array(buf) || isSharedBuffer(buf)) continue;
    try {
      if (buf.byteLength > 0) {
        buf.fill(0);
      }
    } catch {
      // Buffer was detached via transfer; no local bytes remain to wipe.
    }
  }
}

/**
 * Guarantee a non-shared `Uint8Array<ArrayBuffer>` that owns its entire
 * underlying `ArrayBuffer` (safe to transfer without detaching sibling views).
 */
export function ensureOwnedUint8Array(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (
    !isSharedBuffer(bytes) &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength &&
    bytes.buffer instanceof ArrayBuffer
  ) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const owned = new Uint8Array(bytes.byteLength);
  owned.set(bytes);
  return owned;
}

/**
 * Collect unique non-shared `ArrayBuffer` instances for postMessage transfer.
 */
export function collectUniqueTransferBuffers(
  buffers: readonly (Uint8Array | undefined)[],
): ArrayBuffer[] {
  const seen = new Set<ArrayBuffer>();
  const transfers: ArrayBuffer[] = [];
  for (const buf of buffers) {
    if (!buf || !isUint8Array(buf) || isSharedBuffer(buf)) continue;
    if (
      buf.byteOffset === 0 &&
      buf.byteLength === buf.buffer.byteLength &&
      buf.buffer instanceof ArrayBuffer &&
      !seen.has(buf.buffer)
    ) {
      seen.add(buf.buffer);
      transfers.push(buf.buffer);
    }
  }
  return transfers;
}
