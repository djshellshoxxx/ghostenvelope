/**
 * Web Worker message protocol (v1 frozen + v2 deniable/policy RPC & unified
 * multi-carrier adapters), KDF-scaled timeout calculator (including 2x v2
 * dual-password seal scaling), bounded progress sanitization, and fail-closed
 * error sanitization (docs/ARCHITECTURE.md §1 #4–5, §4 & §5).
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
  AuthenticatedEnvelopePolicy,
  DeviceKeyLookupResult,
  PolicyClaimResult,
} from "../policy/index.js";
import type {
  EnvelopeInspection,
  OpenedEnvelope,
  SealDeniableRequest,
  SealRequest,
  SealedDeniableEnvelope,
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
import type {
  CarrierEmbedResult,
  CarrierExportOptions,
  CarrierExtractResult,
  CarrierInspection,
} from "../carriers/index.js";

// --- Timeout & Watchdog constants (docs/ARCHITECTURE.md §4–§5) ---

export const PNG_INSPECT_DEFAULT_TIMEOUT_MS = 15_000;
export const PNG_INSPECT_MAX_TIMEOUT_MS = 45_000;
export const PNG_EXTRACT_DEFAULT_TIMEOUT_MS = 15_000;
export const PNG_EXTRACT_MAX_TIMEOUT_MS = 45_000;
export const PNG_EMBED_DEFAULT_TIMEOUT_MS = 45_000;
export const PNG_EMBED_MAX_TIMEOUT_MS = 90_000;

export const CARRIER_INSPECT_DEFAULT_TIMEOUT_MS = 15_000;
export const CARRIER_INSPECT_MAX_TIMEOUT_MS = 45_000;
export const CARRIER_EXTRACT_DEFAULT_TIMEOUT_MS = 15_000;
export const CARRIER_EXTRACT_MAX_TIMEOUT_MS = 45_000;
export const CARRIER_EMBED_DEFAULT_TIMEOUT_MS = 45_000;
export const CARRIER_EMBED_MAX_TIMEOUT_MS = 90_000;

export const CRYPTO_BASE_TIMEOUT_MS = 60_000;
export const CRYPTO_MAX_TIMEOUT_MS = 180_000;
export const CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS = CRYPTO_MAX_TIMEOUT_MS * 2; // 360_000 ms for v2 dual-password seal

/** Online worker boot watchdog raised from 2.5s -> 10s for high-latency multi-hop I2P tunnels. */
export const WORKER_BOOT_WATCHDOG_MS = 10_000;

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

export type CryptoWorkerJobRequest =
  | {
      readonly op: "sealEnvelope";
      readonly req: SealRequest;
    }
  | {
      readonly op: "sealDeniable";
      readonly req: SealDeniableRequest;
    }
  | {
      readonly op: "openEnvelope";
      readonly bytes: Uint8Array;
      readonly cred: UnlockCredential;
      /** Active job identifier enabling two-phase policy RPC for GENV v2 envelopes. */
      readonly jobId?: string;
      /** Optional wall-clock override in Unix epoch ms (used when no claimPolicy RPC is active). */
      readonly nowMs?: number;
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

/** Main-thread -> Crypto Worker two-phase policy RPC replies & cancellation control messages. */
export type CryptoWorkerRpcReply =
  | {
      readonly kind: "lookup-device-key-reply";
      readonly op?: never;
      readonly jobId: string;
      readonly result: DeviceKeyLookupResult;
    }
  | {
      readonly kind: "claim-policy-reply";
      readonly op?: never;
      readonly jobId: string;
      readonly result: PolicyClaimResult;
    }
  | {
      readonly kind: "cancel";
      readonly op?: never;
      readonly jobId: string;
    };

export type CryptoWorkerRequest = CryptoWorkerJobRequest | CryptoWorkerRpcReply;

export type CryptoWorkerOp = CryptoWorkerJobRequest["op"];

/** Crypto Worker -> Main-thread two-phase policy RPC requests (zero localStorage in workers). */
export type CryptoWorkerRpcRequestEvent =
  | {
      readonly kind: "lookup-device-key";
      readonly jobId: string;
      readonly policyIdHex: string;
    }
  | {
      readonly kind: "claim-policy";
      readonly jobId: string;
      readonly policy: AuthenticatedEnvelopePolicy;
    };

export type CryptoWorkerResultEvent =
  | {
      readonly kind: "result";
      readonly op: "sealEnvelope";
      readonly result: Result<Uint8Array>;
    }
  | {
      readonly kind: "result";
      readonly op: "sealDeniable";
      readonly result: Result<SealedDeniableEnvelope>;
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

export type CryptoWorkerEvent =
  | WorkerReadyEvent
  | WorkerProgressEvent
  | CryptoWorkerRpcRequestEvent
  | CryptoWorkerResultEvent;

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
    }
  | {
      readonly op: "inspectCarrier";
      readonly carrierBytes: Uint8Array;
      readonly maxDurationMs?: number;
    }
  | {
      readonly op: "embedCarrier";
      readonly sourceBytes: Uint8Array;
      readonly envelopeBytes: Uint8Array;
      readonly options: CarrierExportOptions;
      readonly maxDurationMs?: number;
    }
  | {
      readonly op: "extractCarrier";
      readonly carrierBytes: Uint8Array;
      readonly placementKey?: string;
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
    }
  | {
      readonly kind: "result";
      readonly op: "inspectCarrier";
      readonly result: Result<CarrierInspection>;
    }
  | {
      readonly kind: "result";
      readonly op: "embedCarrier";
      readonly result: Result<CarrierEmbedResult>;
    }
  | {
      readonly kind: "result";
      readonly op: "extractCarrier";
      readonly result: Result<CarrierExtractResult>;
    };

export type StegoWorkerEvent = WorkerReadyEvent | WorkerProgressEvent | StegoWorkerResultEvent;

// --- Narrow worker global scope interface (avoids DOM/WebWorker lib clashes) ---

export interface WorkerMessageScope<TReq, TEvent> {
  onmessage: ((event: MessageEvent<TReq>) => void) | null;
  postMessage(message: TEvent, transfer?: Transferable[]): void;
}

// --- KDF-scaled timeout helper ---

export type CryptoKdfTimeoutHint =
  | (Pick<Argon2Params, "memoryKiB" | "iterations"> & { readonly kdfCount?: 1 | 2 })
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
 * When sealing a dual-password `GENV` v2 envelope (`kdfCount === 2`), scales
 * the computed Argon2id timeout by `2x` up to `CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS`.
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

  const kdfMultiplier = kdf.kdfCount === 2 ? 2 : 1;
  const maxCeiling =
    kdfMultiplier === 2 ? CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS : CRYPTO_MAX_TIMEOUT_MS;

  const { memoryKiB, iterations } = kdf;
  if (
    typeof memoryKiB !== "number" ||
    typeof iterations !== "number" ||
    !Number.isFinite(memoryKiB) ||
    !Number.isFinite(iterations) ||
    memoryKiB <= 0 ||
    iterations <= 0
  ) {
    return Math.min(maxCeiling, safeBase * kdfMultiplier);
  }

  const work = memoryKiB * iterations;
  let singleMs: number;
  if (work <= STANDARD_ARGON2_WORK) {
    singleMs = safeBase;
  } else {
    const clampedWork = Math.min(work, MAX_ARGON2_WORK);
    const ratio = (clampedWork - STANDARD_ARGON2_WORK) / (MAX_ARGON2_WORK - STANDARD_ARGON2_WORK);
    const scaled = Math.round(safeBase * (1 + ratio * 2));
    singleMs = Math.min(CRYPTO_MAX_TIMEOUT_MS, Math.max(safeBase, scaled));
  }

  return Math.min(maxCeiling, singleMs * kdfMultiplier);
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
  ENVELOPE_EXPIRED:
    "Envelope has expired, reached its extraction limit, been revoked locally, or its local key was deleted.",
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
  UNSUPPORTED_CARRIER_FORMAT: "Unsupported carrier format. Supported formats are PNG, BMP, and JPEG.",
  CARRIER_FORMAT_MISMATCH: "Requested carrier output format does not match the selected adapter.",
  INVALID_GENV_MAGIC: "Data is not a GhostEnvelope (GENV) file.",
  INVALID_GEKB_MAGIC: "File is not a GhostEnvelope key backup (GEKB).",
  INVALID_GEKB_LENGTH: "Key backup must be exactly 103 bytes.",
  ARGON2_MEMORY_LIMIT_EXCEEDED: "Argon2id memory parameter exceeds the 128 MiB safety ceiling.",
  ARGON2_ITERATIONS_LIMIT_EXCEEDED: "Argon2id iterations parameter exceeds the maximum ceiling of 6.",
  ARGON2_WORK_PRODUCT_EXCEEDED: "Argon2id work product (memory * iterations) exceeds the safety ceiling.",
  ENVELOPE_FILE_SIZE_EXCEEDED: "Envelope exceeds the maximum allowed file size ceiling.",
  SLOT_CAPACITY_EXCEEDED: "Compartment content exceeds the 32 MiB GENV v2 compartment ceiling.",
  INVALID_V2_ENVELOPE_LENGTH: "GENV v2 envelope byte length does not match its declared compartment layout.",
  PAYLOAD_KIND_LIMIT_EXCEEDED: "Payload exceeds the per-kind protocol size ceiling.",
  FILE_TOO_LARGE: "Carrier file exceeds the maximum allowed size.",
  DIMENSION_TOO_LARGE: "Image dimension exceeds allowed limit.",
  TOO_MANY_PIXELS: "Image pixel count exceeds allowed limit.",
  INVALID_CROP_BOUNDS: "Crop rectangle is outside image bounds.",
  INVALID_EXIF_ORIENTATION: "EXIF orientation must be an integer between 1 and 8.",
  INVALID_SUBSAMPLING: "JPEG chroma subsampling must be '4:2:0' or '4:4:4'.",
  INVALID_JPEG_QUALITY: "JPEG quality must be an integer between 50 and 100.",
  BAD_PALETTE_INDEX: "BMP pixel references an out-of-range palette index.",
  FORBIDDEN_FABRICATION_FIELD:
    "Fabricating provenance, C2PA, signatures, GPS, serial numbers, unique IDs, owner names, or MakerNotes is strictly forbidden.",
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
  DEVICE_KEY_MISSING_OR_DELETED:
    "This device-bound envelope cannot be opened because its local key is missing or deleted.",
  DEVICE_BINDING_FLAG_MISMATCH: "Envelope device-binding metadata does not match slot binding.",
  POLICY_DEVICE_ID_MISMATCH: "Envelope policy identifier does not match slot device key identifier.",
  CONCURRENT_EXTRACTION_CONFLICT: "Another tab extracted this limited-use envelope concurrently.",
  POLICY_RECORD_CORRUPTED: "Local policy storage record is corrupted; refusing to open fail-closed.",
  POLICY_HOOK_FAILED: "Local expiration policy evaluation failed.",
  STORAGE_UNAVAILABLE: "Local browser policy storage is unavailable, full, or corrupted.",
  STORAGE_BLOCKED: "Local policy storage is blocked or unavailable in this browser context.",
  STORAGE_QUOTA_EXCEEDED: "Local browser storage quota exceeded.",
  IDENTICAL_COMPARTMENT_PASSWORDS: "Primary and decoy passwords must be distinct.",
  DUPLICATE_X25519_PUBLIC_KEY:
    "Duplicate or overlapping X25519 recipient public keys are not allowed.",
  EXPIRY_TIMESTAMP_IN_PAST: "Expiration timestamp must be strictly in the future.",
  INVALID_CUSTOM_DURATION: "Custom expiration duration must be between 1 minute and 3,650 days.",
  CONFLICTING_EXPIRATION_TIME:
    "Specify at most one expiration time option (preset, custom duration, or UTC timestamp).",
  DUPLICATE_ARCHIVE_FILENAME: "Archive contains duplicate filenames.",
  ARCHIVE_FILE_COUNT_EXCEEDED: "Archive exceeds the maximum limit of 64 files.",
  ARCHIVE_SIZE_LIMIT_EXCEEDED: "Archive exceeds the maximum payload size ceiling.",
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

  const message = Object.hasOwn(STATIC_REASON_MESSAGES, reason)
    ? STATIC_REASON_MESSAGES[reason]!
    : STATIC_CODE_MESSAGES[safeCode];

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
