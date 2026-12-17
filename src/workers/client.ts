/**
 * Browser Web Worker orchestration client implementing the GhostEnvelope v1+v2
 * `GhostEnvelopeWorkerClient` contract (docs/ARCHITECTURE.md §1 #4–5, §4 & §5).
 *
 * Lifecycle & security invariants:
 * - Single active job per independent domain slot (`crypto` and `stego`).
 * - Concurrent job in an occupied domain returns `RESOURCE_LIMIT` / `JOB_BUSY`
 *   immediately WITHOUT copying input buffers or constructing a worker.
 * - Rejects cross-realm `SharedArrayBuffer` inputs BEFORE copying.
 * - Snapshots only bounded input views into fresh `Uint8Array<ArrayBuffer>`
 *   copies and transfers them cleanly; caller buffers remain untouched.
 * - Enforces `AbortSignal` (`CANCELLED`), KDF-scaled / 2x dual-KDF / domain
 *   timeouts (`WORKER_TIMEOUT`), 10s I2P online worker boot watchdog, and
 *   overdue-reply rejection.
 * - Bridges `GENV` v2 `openEnvelope` policy hooks (`resolveDeviceKey`,
 *   `claimPolicy`) over two-phase worker <-> client RPC so workers stay 100%
 *   storage-free and unapproved plaintext never leaves `crypto-worker.ts`.
 * - Terminates the worker, detaches handlers, clears timers, wipes untransferred
 *   snapshots, and releases the domain slot on EVERY exit path.
 * - Sanitizes and rebuilds all worker replies, dropping extra fields and
 *   arbitrary exception text.
 */

import {
  APP_BMP_LIMITS,
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  ARGON2_BOUNDS,
  ARGON2_PRESETS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GEKB_MAGIC,
  GEKB_V1_BYTES,
  GEKB_VERSION,
  GENV_HEADER_BASE_BYTES,
  GENV_MAGIC,
  GENV_V2_HEADER_BASE_BYTES,
  GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT,
  GENV_V2_MAX_SLOT_CAPACITY_BYTES,
  GENV_V2_MIN_SLOT_CAPACITY_BYTES,
  GENV_V2_SHARED_ARGON2_BYTES,
  GENV_V2_VERSION,
  GENV_VERSION,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ARCHIVE_FILES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  MAX_RECIPIENT_SLOTS,
  PAYLOAD_KIND_ID,
  SLOT_HPKE_BODY_BYTES,
  SLOT_PW_BODY_BYTES,
  SLOT_TYPE,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  type AeadSuite,
  type Argon2Params,
  type Argon2Preset,
  type GhostEnvelopeError,
  type PayloadKind,
  type Result,
} from "../shared/index.js";
import type { KeyPair } from "../crypto/index.js";
import {
  DEFAULT_LEASE_SETTLE_WINDOW_MS,
  evaluateEffectiveClock,
  isNonZeroPolicyIdHex,
  isTimestampExpired,
  isValidPolicyIdHex,
  validateAuthenticatedEnvelopePolicy,
  type AuthenticatedEnvelopePolicy,
  type DeviceKeyLookupResult,
  type EnvelopePolicyHooks,
  type OpenedPolicySummary,
  type PolicyClaimResult,
} from "../policy/index.js";
import type {
  ArchiveFileEntry,
  DeniableCompartmentRequest,
  DeviceKeyRegistration,
  EnvelopeInspection,
  OpenedEnvelope,
  RecipientSpec,
  SealDeniableRequest,
  SealRequest,
  SealedDeniableEnvelope,
  UnlockCredential,
} from "../envelope/index.js";
import type {
  MetadataCategory,
  MetadataDiffEntry,
  MetadataExportPlan,
  MetadataField,
  MetadataFieldStatus,
  MetadataSourceContainer,
} from "../metadata/index.js";
import type {
  GhostPayInspection,
  GhostPayLockedInspection,
  GhostPayUnlockedInspection,
} from "../ghostpay/index.js";
import type {
  PngCarrierInspection,
  PlacementMode,
  StegoEmbedOptions,
  StegoEmbedResult,
  StegoExtractOptions,
  StegoExtractResult,
} from "../stego/index.js";
import type { AncillaryChunkInfo } from "../png/index.js";
import type {
  CarrierEmbedResult,
  CarrierExportOptions,
  CarrierExtractResult,
  CarrierInspection,
  ImageTransformOptions,
  QualifiedCarrierFormat,
} from "../carriers/index.js";
import {
  CARRIER_EMBED_DEFAULT_TIMEOUT_MS,
  CARRIER_EMBED_MAX_TIMEOUT_MS,
  CARRIER_EXTRACT_DEFAULT_TIMEOUT_MS,
  CARRIER_EXTRACT_MAX_TIMEOUT_MS,
  CARRIER_INSPECT_DEFAULT_TIMEOUT_MS,
  CARRIER_INSPECT_MAX_TIMEOUT_MS,
  CRYPTO_BASE_TIMEOUT_MS,
  CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS,
  CRYPTO_MAX_TIMEOUT_MS,
  PNG_EMBED_DEFAULT_TIMEOUT_MS,
  PNG_EMBED_MAX_TIMEOUT_MS,
  PNG_EXTRACT_DEFAULT_TIMEOUT_MS,
  PNG_EXTRACT_MAX_TIMEOUT_MS,
  PNG_INSPECT_DEFAULT_TIMEOUT_MS,
  PNG_INSPECT_MAX_TIMEOUT_MS,
  WORKER_BOOT_WATCHDOG_MS,
  computeCryptoTimeoutMs,
  safeWipeBytes,
  sanitizeProgressEvent,
  sanitizeWorkerError,
  type CryptoKdfTimeoutHint,
  type CryptoWorkerEvent,
  type CryptoWorkerJobRequest,
  type CryptoWorkerOp,
  type CryptoWorkerRequest,
  type CryptoWorkerRpcReply,
  type StegoWorkerEvent,
  type StegoWorkerOp,
  type StegoWorkerRequest,
  type WorkerMessageScope,
} from "./protocol.js";
import { attachCryptoWorker } from "./crypto-worker.js";
import { handleStegoWorkerMessage } from "./stego-worker.js";

// --- Worker Client Contract (v1 preserved + v2 deniable & unified carriers) ---

export interface WorkerCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly onProgress?: (percent: number, stage: string) => void;
}

export interface OpenEnvelopeWorkerOptions extends WorkerCallOptions {
  /** Optional main-thread expiration/device-key policy hooks (bridged over two-phase RPC). */
  readonly policyHooks?: EnvelopePolicyHooks;
}

export interface GhostEnvelopeWorkerClient {
  sealEnvelope(req: SealRequest, opts?: WorkerCallOptions): Promise<Result<Uint8Array>>;
  sealDeniable(
    req: SealDeniableRequest,
    opts?: WorkerCallOptions,
  ): Promise<Result<SealedDeniableEnvelope>>;
  openEnvelope(
    bytes: Uint8Array,
    cred: UnlockCredential,
    opts?: OpenEnvelopeWorkerOptions,
  ): Promise<Result<OpenedEnvelope>>;
  inspectEnvelope(bytes: Uint8Array, opts?: WorkerCallOptions): Promise<Result<EnvelopeInspection>>;
  exportKeyBackup(
    privateKey: Uint8Array,
    password: string,
    preset?: Argon2Preset,
    opts?: WorkerCallOptions,
  ): Promise<Result<Uint8Array>>;
  importKeyBackup(
    backupBytes: Uint8Array,
    password: string,
    opts?: WorkerCallOptions,
  ): Promise<Result<KeyPair>>;
  inspectGhostPay(
    bytes: Uint8Array,
    opts?: { pinnedSigner?: string; passphrase?: string } & WorkerCallOptions,
  ): Promise<Result<GhostPayInspection>>;
  inspectPngCarrier(
    pngBytes: Uint8Array,
    opts?: WorkerCallOptions,
  ): Promise<Result<PngCarrierInspection>>;
  embedInPng(
    pngBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    embedOpts?: StegoEmbedOptions,
    opts?: WorkerCallOptions,
  ): Promise<Result<StegoEmbedResult>>;
  extractFromPng(
    pngBytes: Uint8Array,
    extractOpts?: StegoExtractOptions,
    opts?: WorkerCallOptions,
  ): Promise<Result<StegoExtractResult>>;
  inspectCarrier(
    carrierBytes: Uint8Array,
    opts?: WorkerCallOptions,
  ): Promise<Result<CarrierInspection>>;
  embedCarrier(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    opts?: WorkerCallOptions,
  ): Promise<Result<CarrierEmbedResult>>;
  extractCarrier(
    carrierBytes: Uint8Array,
    extractOpts?: { readonly placementKey?: string },
    opts?: WorkerCallOptions,
  ): Promise<Result<CarrierExtractResult>>;
}

// --- Injectable Worker interfaces for deterministic testing ---

export interface WorkerLike {
  onmessage: ((event: MessageEvent<unknown>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  onmessageerror: ((event: MessageEvent<unknown>) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
}

export interface WorkerFactories {
  readonly createCryptoWorker?: () => WorkerLike;
  readonly createStegoWorker?: () => WorkerLike;
  /**
   * Controls whether a Worker startup load error (before any message is received)
   * falls back to the identical local bounded handler for offline browsers whose
   * network stack refuses cached Worker module loads (e.g. WebKit offline mode).
   * Defaults to `true` for real browser workers and `false` for injected test doubles.
   */
  readonly allowOfflineStartupFallback?: boolean;
}

type WorkerDomain = "crypto" | "stego";

const MAX_ENVELOPE_FILE_BYTES = HARD_MAX_PAYLOAD_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES;
const MAX_CARRIER_FILE_BYTES = Math.max(
  APP_PNG_LIMITS.maxFileBytes,
  APP_BMP_LIMITS.maxFileBytes,
  APP_JPEG_LIMITS.maxFileBytes,
);
const MAX_GHOSTPAY_ARTIFACT_BYTES = 65_536;
const MAX_KEY_BACKUP_INPUT_BYTES = 65_536;
const MAX_RAW_KEY_INPUT_BYTES = 1_024;
const GHOSTPAY_MAX_SCRYPT_N = 131_072;
const MAX_METADATA_SUMMARY_FIELDS = 256;
const MAX_METADATA_DIFF_ENTRIES = 512;
const MAX_METADATA_WARNINGS = 128;

const VALID_METADATA_CATEGORIES: ReadonlySet<string> = new Set<MetadataCategory>([
  "camera",
  "software",
  "dimensions",
  "color",
  "location-sensitive",
  "identifier-sensitive",
  "ai-workflow",
  "descriptive",
]);

const VALID_METADATA_STATUSES: ReadonlySet<string> = new Set<MetadataFieldStatus>([
  "preserved",
  "removed",
  "modified",
  "user-supplied",
  "synthetic-preset",
  "unsupported-by-format",
]);

const VALID_METADATA_CONTAINERS: ReadonlySet<string> = new Set<MetadataSourceContainer>([
  "exif",
  "png-text",
  "png-itxt",
  "png-ztxt",
  "png-phys",
  "png-srgb",
  "png-gama",
  "png-ancillary",
  "bmp-dib",
  "profile",
  "user",
]);

// --- Default Vite 7 static ES module worker constructors ---

function defaultCreateCryptoWorker(): WorkerLike {
  return new Worker(new URL("./crypto-worker.js", import.meta.url), { type: "module" });
}

function defaultCreateStegoWorker(): WorkerLike {
  return new Worker(new URL("./stego-worker.js", import.meta.url), { type: "module" });
}

// --- Static error constructors ---

function cancelledErr<T = never>(): Result<T> {
  return err("CANCELLED", "CANCELLED", "Operation cancelled.");
}

function busyErr<T = never>(): Result<T> {
  return err("RESOURCE_LIMIT", "JOB_BUSY", "Another operation is already running in this worker.");
}

function timeoutErr<T = never>(): Result<T> {
  return err("RESOURCE_LIMIT", "WORKER_TIMEOUT", "Worker operation timed out.");
}

function unavailableErr<T = never>(): Result<T> {
  return err(
    "UNSUPPORTED_FORMAT",
    "WORKER_UNAVAILABLE",
    "Web Workers are unavailable in this environment.",
  );
}

function sharedInputErr<T = never>(): Result<T> {
  return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
}

function workerFailedErr<T = never>(): Result<T> {
  return err("RESOURCE_LIMIT", "WORKER_FAILED", "Worker operation failed unexpectedly.");
}

function invalidTimeoutErr<T = never>(): Result<T> {
  return err(
    "RESOURCE_LIMIT",
    "INVALID_TIMEOUT",
    "Worker timeout must be a positive finite number.",
  );
}

const arrayBufferByteLengthGetter = Object.getOwnPropertyDescriptor(
  ArrayBuffer.prototype,
  "byteLength",
)?.get;
const sharedArrayBufferByteLengthGetter =
  typeof SharedArrayBuffer === "function"
    ? Object.getOwnPropertyDescriptor(SharedArrayBuffer.prototype, "byteLength")?.get
    : undefined;
const dataViewBufferGetter = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer")?.get;
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object | null;
const typedArrayBufferGetter = typedArrayPrototype
  ? Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get
  : undefined;

function isRawSharedArrayBuffer(value: unknown): boolean {
  if (value === null || typeof value !== "object" || !sharedArrayBufferByteLengthGetter) {
    return false;
  }
  try {
    sharedArrayBufferByteLengthGetter.call(value);
    return true;
  } catch {
    return false;
  }
}

function isPlainArrayBuffer(value: unknown): boolean {
  if (value === null || typeof value !== "object" || !arrayBufferByteLengthGetter) {
    return false;
  }
  try {
    arrayBufferByteLengthGetter.call(value);
    return true;
  } catch {
    return false;
  }
}

function getArrayBufferViewBacking(value: ArrayBufferView): ArrayBufferLike | undefined {
  if (dataViewBufferGetter) {
    try {
      return dataViewBufferGetter.call(value) as ArrayBufferLike;
    } catch {
      // Not a DataView; fall through to TypedArray backing getter.
    }
  }
  if (typedArrayBufferGetter) {
    try {
      return typedArrayBufferGetter.call(value) as ArrayBufferLike;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Cross-realm safe check returning `true` for raw `SharedArrayBuffer` objects
 * or any `ArrayBufferView` (`TypedArray` or `DataView`) backed by a `SharedArrayBuffer`.
 * Returns `false` for plain `ArrayBuffer`-backed views (including `DataView`),
 * plain `ArrayBuffer`s, and non-buffer values.
 */
function isSharedArrayBufferBacking(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  if (isRawSharedArrayBuffer(value)) return true;
  if (!ArrayBuffer.isView(value)) return false;
  const backing = getArrayBufferViewBacking(value);
  if (!backing) return false;
  if (isRawSharedArrayBuffer(backing)) return true;
  return !isPlainArrayBuffer(backing);
}

// --- Timeout & O(1) KDF-header peeking helpers ---

function resolveTimeoutMs(
  requestedMs: number | undefined,
  defaultMs: number,
  maxMs: number,
): Result<number> {
  if (requestedMs === undefined) {
    return ok(Math.min(maxMs, Math.max(1, Math.floor(defaultMs))));
  }
  if (typeof requestedMs !== "number" || !Number.isFinite(requestedMs) || requestedMs < 1) {
    return invalidTimeoutErr();
  }
  return ok(Math.min(maxMs, Math.floor(requestedMs)));
}

function isValidArgon2Hint(m: number, t: number, p: number): boolean {
  return (
    Number.isInteger(m) &&
    Number.isInteger(t) &&
    Number.isInteger(p) &&
    p === ARGON2_BOUNDS.PARALLELISM &&
    m >= ARGON2_BOUNDS.MIN_MEMORY_KIB &&
    m <= ARGON2_BOUNDS.MAX_MEMORY_KIB &&
    t >= ARGON2_BOUNDS.MIN_ITERATIONS &&
    t <= ARGON2_BOUNDS.MAX_ITERATIONS &&
    m * t <= ARGON2_BOUNDS.MAX_WORK_PRODUCT
  );
}

function readU16BE(buf: Uint8Array, offset: number): number {
  return (buf[offset]! << 8) | buf[offset + 1]!;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0
  );
}

/**
 * O(1) header peek for valid `GENV` v1 or `GENV` v2 Argon2id KDF cost
 * (never parses chunks):
 * - v1: scans `1..16` recipient slot headers for `SLOT_TYPE.ARGON2ID_PW`.
 * - v2: reads shared Argon2id header directly at `[32, 41)` (`memoryKiB[32..36)`,
 *   `iterations[36..40)`, `parallelism[40]`).
 */
function peekEnvelopeKdfHint(bytes: Uint8Array): CryptoKdfTimeoutHint | undefined {
  if (
    bytes.byteLength < 5 ||
    bytes[0] !== GENV_MAGIC[0] ||
    bytes[1] !== GENV_MAGIC[1] ||
    bytes[2] !== GENV_MAGIC[2] ||
    bytes[3] !== GENV_MAGIC[3]
  ) {
    return undefined;
  }

  const version = bytes[4]!;

  if (version === GENV_V2_VERSION) {
    if (bytes.byteLength < GENV_V2_HEADER_BASE_BYTES + GENV_V2_SHARED_ARGON2_BYTES) {
      return undefined;
    }
    const memoryKiB = readU32BE(bytes, 32);
    const iterations = readU32BE(bytes, 36);
    const parallelism = bytes[40]!;
    return isValidArgon2Hint(memoryKiB, iterations, parallelism)
      ? { memoryKiB, iterations }
      : undefined;
  }

  if (version !== GENV_VERSION || bytes.byteLength < GENV_HEADER_BASE_BYTES) {
    return undefined;
  }

  const recipientCount = bytes[24]!;
  if (recipientCount < 1 || recipientCount > MAX_RECIPIENT_SLOTS) return undefined;

  let pos = GENV_HEADER_BASE_BYTES;
  for (let i = 0; i < recipientCount; i++) {
    if (bytes.byteLength - pos < 3) return undefined;
    const slotType = bytes[pos]!;
    const bodyLen = readU16BE(bytes, pos + 1);
    pos += 3;
    if (slotType === SLOT_TYPE.ARGON2ID_PW) {
      if (bodyLen !== SLOT_PW_BODY_BYTES || bytes.byteLength - pos < SLOT_PW_BODY_BYTES) {
        return undefined;
      }
      const memoryKiB = readU32BE(bytes, pos);
      const iterations = readU32BE(bytes, pos + 4);
      const parallelism = bytes[pos + 8]!;
      return isValidArgon2Hint(memoryKiB, iterations, parallelism)
        ? { memoryKiB, iterations }
        : undefined;
    }
    if (slotType === SLOT_TYPE.HPKE_X25519_BASE) {
      if (bodyLen !== SLOT_HPKE_BODY_BYTES || bytes.byteLength - pos < SLOT_HPKE_BODY_BYTES) {
        return undefined;
      }
      pos += SLOT_HPKE_BODY_BYTES;
    } else {
      return undefined;
    }
  }
  return undefined;
}

/** O(1) header peek for valid GEKB v1 Argon2id KDF cost. */
function peekKeyBackupKdfHint(bytes: Uint8Array): CryptoKdfTimeoutHint | undefined {
  if (
    bytes.byteLength !== GEKB_V1_BYTES ||
    bytes[0] !== GEKB_MAGIC[0] ||
    bytes[1] !== GEKB_MAGIC[1] ||
    bytes[2] !== GEKB_MAGIC[2] ||
    bytes[3] !== GEKB_MAGIC[3] ||
    bytes[4] !== GEKB_VERSION
  ) {
    return undefined;
  }
  const memoryKiB = readU32BE(bytes, 5);
  const iterations = readU32BE(bytes, 9);
  const parallelism = bytes[13]!;
  return isValidArgon2Hint(memoryKiB, iterations, parallelism)
    ? { memoryKiB, iterations }
    : undefined;
}

function resolvePresetHint(preset: Argon2Preset | undefined): Pick<Argon2Params, "memoryKiB" | "iterations"> {
  if (preset === "mobile-tor" || preset === "standard" || preset === "high") {
    return ARGON2_PRESETS[preset];
  }
  return ARGON2_PRESETS.standard;
}

function peekSealRequestKdfHint(req: SealRequest): CryptoKdfTimeoutHint | undefined {
  if (!req || typeof req !== "object" || !Array.isArray(req.recipients)) return undefined;
  const limit = Math.min(req.recipients.length, MAX_RECIPIENT_SLOTS);
  for (let i = 0; i < limit; i++) {
    const rec = req.recipients[i];
    if (rec && typeof rec === "object" && rec.type === "password") {
      if (
        rec.params &&
        typeof rec.params === "object" &&
        isValidArgon2Hint(rec.params.memoryKiB, rec.params.iterations, rec.params.parallelism)
      ) {
        return { memoryKiB: rec.params.memoryKiB, iterations: rec.params.iterations };
      }
      return resolvePresetHint(rec.preset);
    }
  }
  return undefined;
}

function peekSealDeniableKdfHint(req: SealDeniableRequest): {
  readonly hint?: CryptoKdfTimeoutHint;
  readonly maxTimeoutMs: number;
} {
  if (!req || typeof req !== "object") {
    return { maxTimeoutMs: CRYPTO_MAX_TIMEOUT_MS };
  }
  const primaryHasPw =
    req.primary !== null &&
    typeof req.primary === "object" &&
    typeof req.primary.password === "string";
  const decoyHasPw =
    req.decoy !== undefined &&
    req.decoy !== null &&
    typeof req.decoy === "object" &&
    typeof req.decoy.password === "string";

  const pwCount = (primaryHasPw ? 1 : 0) + (decoyHasPw ? 1 : 0);
  if (pwCount === 0) {
    return { maxTimeoutMs: CRYPTO_MAX_TIMEOUT_MS };
  }

  let baseKdf: Pick<Argon2Params, "memoryKiB" | "iterations">;
  if (
    req.kdfParams &&
    typeof req.kdfParams === "object" &&
    isValidArgon2Hint(req.kdfParams.memoryKiB, req.kdfParams.iterations, req.kdfParams.parallelism)
  ) {
    baseKdf = {
      memoryKiB: req.kdfParams.memoryKiB,
      iterations: req.kdfParams.iterations,
    };
  } else {
    baseKdf = resolvePresetHint(req.kdfPreset);
  }

  const kdfCount: 1 | 2 = pwCount === 2 ? 2 : 1;
  return {
    hint: {
      memoryKiB: baseKdf.memoryKiB,
      iterations: baseKdf.iterations,
      kdfCount,
    },
    maxTimeoutMs: kdfCount === 2 ? CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS : CRYPTO_MAX_TIMEOUT_MS,
  };
}

// --- Snapshot copying (bounded view -> owned transferable ArrayBuffer) ---

function snapshotUint8Array(
  input: Uint8Array,
  transfers: ArrayBuffer[],
  snapshots: Uint8Array[],
): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  transfers.push(copy.buffer);
  snapshots.push(copy);
  return copy;
}

function validateDeniableCompartmentInputs(
  comp: DeniableCompartmentRequest,
  label: string,
): Result<void> {
  if (comp === null || typeof comp !== "object") {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_SEAL_REQUEST",
      `${label} compartment must be an object.`,
    );
  }
  if (comp.payload !== undefined) {
    if (!isUint8Array(comp.payload)) {
      return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
    }
    if (isSharedBuffer(comp.payload)) return sharedInputErr();
    if (comp.payload.byteLength > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
      return err(
        "RESOURCE_LIMIT",
        "SLOT_CAPACITY_EXCEEDED",
        "Compartment payload exceeds the 32 MiB GENV v2 ceiling.",
      );
    }
  }
  if (comp.archiveEntries !== undefined) {
    if (!Array.isArray(comp.archiveEntries)) {
      return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_ENTRY", "Archive entries must be an array.");
    }
    if (comp.archiveEntries.length > MAX_ARCHIVE_FILES) {
      return err(
        "RESOURCE_LIMIT",
        "ARCHIVE_FILE_COUNT_EXCEEDED",
        "Archive exceeds the maximum limit of 64 files.",
      );
    }
    let totalBytes = 0;
    for (let i = 0; i < comp.archiveEntries.length; i++) {
      const entry = comp.archiveEntries[i];
      if (entry === null || typeof entry !== "object") {
        return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_ENTRY", "Archive entry is malformed.");
      }
      if (!isUint8Array(entry.bytes)) {
        return err(
          "MALFORMED_PAYLOAD",
          "INVALID_ARCHIVE_FILE_BYTES",
          "Archive entry bytes must be a non-shared Uint8Array.",
        );
      }
      if (isSharedBuffer(entry.bytes)) return sharedInputErr();
      totalBytes += entry.bytes.byteLength;
      if (totalBytes > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
        return err(
          "RESOURCE_LIMIT",
          "SLOT_CAPACITY_EXCEEDED",
          "Archive exceeds the 32 MiB GENV v2 compartment ceiling.",
        );
      }
    }
  }
  if (comp.x25519PublicKeys !== undefined) {
    if (!Array.isArray(comp.x25519PublicKeys)) {
      return err("INVALID_KEY", "INVALID_X25519_PUBLIC_KEY", "X25519 public keys must be an array.");
    }
    if (comp.x25519PublicKeys.length > GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_HPKE_SLOT_COUNT",
        "GENV v2 supports at most 8 X25519 recipient keys per compartment.",
      );
    }
    for (let i = 0; i < comp.x25519PublicKeys.length; i++) {
      const pk = comp.x25519PublicKeys[i];
      if (!isUint8Array(pk)) {
        return err(
          "INVALID_KEY",
          "INVALID_X25519_PUBLIC_KEY",
          "Recipient X25519 public key is invalid or non-canonical.",
        );
      }
      if (isSharedBuffer(pk)) return sharedInputErr();
      if (pk.byteLength > MAX_RAW_KEY_INPUT_BYTES) {
        return err(
          "INVALID_KEY",
          "INVALID_X25519_PUBLIC_KEY",
          "Recipient X25519 public key is invalid or non-canonical.",
        );
      }
    }
  }
  return ok(undefined);
}

function cloneDeniableCompartment(
  comp: DeniableCompartmentRequest,
  transfers: ArrayBuffer[],
  snapshots: Uint8Array[],
): DeniableCompartmentRequest {
  const payloadCopy =
    comp.payload !== undefined ? snapshotUint8Array(comp.payload, transfers, snapshots) : undefined;
  const archiveCopies =
    comp.archiveEntries !== undefined
      ? comp.archiveEntries.map((entry) => ({
          filename: entry.filename,
          mimeType: entry.mimeType,
          bytes: snapshotUint8Array(entry.bytes, transfers, snapshots),
        }))
      : undefined;
  const pkCopies =
    comp.x25519PublicKeys !== undefined
      ? comp.x25519PublicKeys.map((pk) => snapshotUint8Array(pk, transfers, snapshots))
      : undefined;
  const policyCopy =
    comp.policy !== undefined &&
    comp.policy !== null &&
    typeof comp.policy === "object" &&
    !Array.isArray(comp.policy)
      ? {
          ...(comp.policy.expiresAtMs !== undefined ? { expiresAtMs: comp.policy.expiresAtMs } : {}),
          ...(comp.policy.durationPreset !== undefined
            ? { durationPreset: comp.policy.durationPreset }
            : {}),
          ...(comp.policy.customDurationMs !== undefined
            ? { customDurationMs: comp.policy.customDurationMs }
            : {}),
          ...(comp.policy.maxExtractions !== undefined
            ? { maxExtractions: comp.policy.maxExtractions }
            : {}),
          ...(comp.policy.isDeviceBound !== undefined
            ? { isDeviceBound: comp.policy.isDeviceBound }
            : {}),
          ...(comp.policy.expireOnSessionEnd !== undefined
            ? { expireOnSessionEnd: comp.policy.expireOnSessionEnd }
            : {}),
        }
      : comp.policy;

  return {
    kind: comp.kind,
    ...(payloadCopy !== undefined ? { payload: payloadCopy } : {}),
    ...(archiveCopies !== undefined ? { archiveEntries: archiveCopies } : {}),
    ...(comp.filename !== undefined ? { filename: comp.filename } : {}),
    ...(comp.mimeType !== undefined ? { mimeType: comp.mimeType } : {}),
    ...(comp.password !== undefined ? { password: comp.password } : {}),
    ...(pkCopies !== undefined ? { x25519PublicKeys: pkCopies } : {}),
    ...(policyCopy !== undefined ? { policy: policyCopy } : {}),
  };
}

function cloneCarrierExportOptions(options: CarrierExportOptions): CarrierExportOptions {
  let transformCopy: ImageTransformOptions | undefined;
  if (options.transform !== undefined) {
    if (
      options.transform !== null &&
      typeof options.transform === "object" &&
      !Array.isArray(options.transform)
    ) {
      const t = options.transform;
      const cropCopy =
        t.crop !== undefined
          ? t.crop !== null && typeof t.crop === "object" && !Array.isArray(t.crop)
            ? {
                x: t.crop.x,
                y: t.crop.y,
                width: t.crop.width,
                height: t.crop.height,
              }
            : t.crop
          : undefined;
      transformCopy = {
        ...(t.targetWidth !== undefined ? { targetWidth: t.targetWidth } : {}),
        ...(t.targetHeight !== undefined ? { targetHeight: t.targetHeight } : {}),
        ...(t.preserveAspectRatio !== undefined ? { preserveAspectRatio: t.preserveAspectRatio } : {}),
        ...(cropCopy !== undefined ? { crop: cropCopy } : {}),
        ...(t.applyExifOrientation !== undefined
          ? { applyExifOrientation: t.applyExifOrientation }
          : {}),
      };
    } else {
      transformCopy = options.transform;
    }
  }

  let metadataPlanCopy: MetadataExportPlan | undefined;
  if (options.metadataPlan !== undefined) {
    if (
      options.metadataPlan !== null &&
      typeof options.metadataPlan === "object" &&
      !Array.isArray(options.metadataPlan)
    ) {
      const m = options.metadataPlan;
      metadataPlanCopy = {
        mode: m.mode,
        ...(m.profileId !== undefined ? { profileId: m.profileId } : {}),
        ...(m.userFields !== undefined
          ? {
              userFields: Array.isArray(m.userFields)
                ? m.userFields.map((u) =>
                    u !== null && typeof u === "object" && !Array.isArray(u)
                      ? { key: u.key, value: u.value }
                      : u,
                  )
                : m.userFields,
            }
          : {}),
        ...(m.dpi !== undefined ? { dpi: m.dpi } : {}),
        ...(m.includeColorSpace !== undefined ? { includeColorSpace: m.includeColorSpace } : {}),
        ...(m.includeProfileIdentityLabels !== undefined
          ? { includeProfileIdentityLabels: m.includeProfileIdentityLabels }
          : {}),
        ...(m.allowConfirmedSensitiveKeys !== undefined
          ? {
              allowConfirmedSensitiveKeys: Array.isArray(m.allowConfirmedSensitiveKeys)
                ? [...m.allowConfirmedSensitiveKeys]
                : m.allowConfirmedSensitiveKeys,
            }
          : {}),
        ...(m.customFilename !== undefined ? { customFilename: m.customFilename } : {}),
      };
    } else {
      metadataPlanCopy = options.metadataPlan;
    }
  }

  return {
    format: options.format,
    ...(options.lsbDepth !== undefined ? { lsbDepth: options.lsbDepth } : {}),
    ...(options.placementKey !== undefined ? { placementKey: options.placementKey } : {}),
    ...(options.pngCompressionLevel !== undefined
      ? { pngCompressionLevel: options.pngCompressionLevel }
      : {}),
    ...(options.jpegQuality !== undefined ? { jpegQuality: options.jpegQuality } : {}),
    ...(options.jpegSubsampling !== undefined ? { jpegSubsampling: options.jpegSubsampling } : {}),
    ...(transformCopy !== undefined ? { transform: transformCopy } : {}),
    ...(metadataPlanCopy !== undefined ? { metadataPlan: metadataPlanCopy } : {}),
  };
}

function cloneStegoEmbedOptions(
  embedOpts: StegoEmbedOptions,
  transfers: ArrayBuffer[],
  snapshots: Uint8Array[],
): StegoEmbedOptions {
  if (embedOpts === null || typeof embedOpts !== "object" || Array.isArray(embedOpts)) {
    return embedOpts;
  }
  let ancillaryCopy: StegoEmbedOptions["ancillaryChunks"];
  if (embedOpts.ancillaryChunks !== undefined) {
    if (Array.isArray(embedOpts.ancillaryChunks)) {
      ancillaryCopy = embedOpts.ancillaryChunks.map((chunk) => {
        if (
          chunk !== null &&
          typeof chunk === "object" &&
          !Array.isArray(chunk) &&
          isUint8Array(chunk.data)
        ) {
          return {
            type: chunk.type,
            data: snapshotUint8Array(chunk.data, transfers, snapshots),
          };
        }
        return chunk;
      });
    } else {
      ancillaryCopy = embedOpts.ancillaryChunks;
    }
  }

  return {
    ...(embedOpts.lsbDepth !== undefined ? { lsbDepth: embedOpts.lsbDepth } : {}),
    ...(embedOpts.placement !== undefined ? { placement: embedOpts.placement } : {}),
    ...(embedOpts.placementKey !== undefined ? { placementKey: embedOpts.placementKey } : {}),
    ...(embedOpts.compressionLevel !== undefined
      ? { compressionLevel: embedOpts.compressionLevel }
      : {}),
    ...(ancillaryCopy !== undefined ? { ancillaryChunks: ancillaryCopy } : {}),
  };
}

// --- Strict untrusted worker result validators (rebuild & drop extra fields) ---

function isSafeNonNegInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isSafePosInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0;
}

function isOwnedNonSharedBytes(v: unknown): v is Uint8Array {
  return isUint8Array(v) && !isSharedBuffer(v);
}

function isValidAeadSuite(v: unknown): v is AeadSuite {
  return v === "xchacha20-poly1305" || v === "aes-256-gcm";
}

function isValidPayloadKind(v: unknown): v is PayloadKind {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(PAYLOAD_KIND_ID, v);
}

function isQualifiedCarrierFormat(v: unknown): v is QualifiedCarrierFormat {
  return v === "png" || v === "bmp" || v === "jpeg";
}

function validateBytesReply(value: unknown): Uint8Array | null {
  return isOwnedNonSharedBytes(value) ? value : null;
}

function validateKeyBackupBytesReply(value: unknown): Uint8Array | null {
  return isOwnedNonSharedBytes(value) && value.byteLength === GEKB_V1_BYTES ? value : null;
}

function validateOpenedPolicySummary(value: unknown): OpenedPolicySummary | null {
  if (value === null || typeof value !== "object") return null;
  const s = value as Record<string, unknown>;
  if (
    !isValidPolicyIdHex(s["policyIdHex"]) ||
    !isSafeNonNegInt(s["expiresAtMs"]) ||
    s["expiresAtMs"] > MAX_EXPIRY_TIMESTAMP_MS ||
    !isSafeNonNegInt(s["maxExtractions"]) ||
    s["maxExtractions"] > MAX_EXTRACTION_LIMIT ||
    !isSafeNonNegInt(s["usedExtractions"]) ||
    (s["remainingExtractions"] !== null && !isSafeNonNegInt(s["remainingExtractions"])) ||
    typeof s["isDeviceBound"] !== "boolean" ||
    typeof s["expireOnSessionEnd"] !== "boolean"
  ) {
    return null;
  }
  return {
    policyIdHex: s["policyIdHex"],
    expiresAtMs: s["expiresAtMs"],
    maxExtractions: s["maxExtractions"],
    usedExtractions: s["usedExtractions"],
    remainingExtractions: s["remainingExtractions"] as number | null,
    isDeviceBound: s["isDeviceBound"],
    expireOnSessionEnd: s["expireOnSessionEnd"],
  };
}

function validateAuthenticatedPolicyClean(value: unknown): AuthenticatedEnvelopePolicy | null {
  if (value === null || typeof value !== "object") return null;
  const res = validateAuthenticatedEnvelopePolicy(value as AuthenticatedEnvelopePolicy);
  if (!res.ok) return null;
  const p = res.value;
  return {
    policyFlags: p.policyFlags,
    policyIdHex: p.policyIdHex,
    expiresAtMs: p.expiresAtMs,
    maxExtractions: p.maxExtractions,
    isDeviceBound: p.isDeviceBound,
    expireOnSessionEnd: p.expireOnSessionEnd,
  };
}

function validateSealedDeniableReply(value: unknown): SealedDeniableEnvelope | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    !isOwnedNonSharedBytes(v["bytes"]) ||
    !isSafePosInt(v["slotCapacityBytes"]) ||
    v["slotCapacityBytes"] < GENV_V2_MIN_SLOT_CAPACITY_BYTES ||
    v["slotCapacityBytes"] > GENV_V2_MAX_SLOT_CAPACITY_BYTES ||
    !isValidAeadSuite(v["aead"]) ||
    !isSafeNonNegInt(v["hpkeSlotsPerCompartment"]) ||
    v["hpkeSlotsPerCompartment"] > GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT ||
    !Array.isArray(v["deviceKeyRegistrations"]) ||
    v["deviceKeyRegistrations"].length > 2 ||
    !Array.isArray(v["createdPolicies"]) ||
    v["createdPolicies"].length < 1 ||
    v["createdPolicies"].length > 2
  ) {
    return null;
  }

  const deviceKeyRegistrations: DeviceKeyRegistration[] = [];
  for (const rawReg of v["deviceKeyRegistrations"]) {
    if (rawReg === null || typeof rawReg !== "object") return null;
    const reg = rawReg as Record<string, unknown>;
    if (
      !isNonZeroPolicyIdHex(reg["policyIdHex"]) ||
      !isOwnedNonSharedBytes(reg["deviceKey"]) ||
      reg["deviceKey"].byteLength !== 32 ||
      !isSafeNonNegInt(reg["expiresAtMs"]) ||
      reg["expiresAtMs"] > MAX_EXPIRY_TIMESTAMP_MS ||
      !isSafeNonNegInt(reg["maxExtractions"]) ||
      reg["maxExtractions"] > MAX_EXTRACTION_LIMIT ||
      typeof reg["expireOnSessionEnd"] !== "boolean"
    ) {
      return null;
    }
    deviceKeyRegistrations.push({
      policyIdHex: reg["policyIdHex"],
      deviceKey: reg["deviceKey"],
      expiresAtMs: reg["expiresAtMs"],
      maxExtractions: reg["maxExtractions"],
      expireOnSessionEnd: reg["expireOnSessionEnd"],
    });
  }

  const createdPolicies: AuthenticatedEnvelopePolicy[] = [];
  for (const rawPolicy of v["createdPolicies"]) {
    const cleanPolicy = validateAuthenticatedPolicyClean(rawPolicy);
    if (cleanPolicy === null) return null;
    createdPolicies.push(cleanPolicy);
  }

  return {
    bytes: v["bytes"],
    slotCapacityBytes: v["slotCapacityBytes"],
    aead: v["aead"],
    hpkeSlotsPerCompartment: v["hpkeSlotsPerCompartment"],
    deviceKeyRegistrations,
    createdPolicies,
  };
}

function validateOpenedEnvelopeReply(value: unknown): OpenedEnvelope | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    !isValidPayloadKind(v["kind"]) ||
    !isOwnedNonSharedBytes(v["payload"]) ||
    typeof v["filename"] !== "string" ||
    typeof v["mimeType"] !== "string" ||
    !isValidAeadSuite(v["aead"]) ||
    typeof v["padded"] !== "boolean" ||
    v["authenticated"] !== true
  ) {
    return null;
  }

  let archiveEntries: ArchiveFileEntry[] | undefined;
  if (v["archiveEntries"] !== undefined) {
    if (!Array.isArray(v["archiveEntries"]) || v["archiveEntries"].length > MAX_ARCHIVE_FILES) {
      return null;
    }
    archiveEntries = [];
    for (const rawEntry of v["archiveEntries"]) {
      if (rawEntry === null || typeof rawEntry !== "object") return null;
      const entry = rawEntry as Record<string, unknown>;
      if (
        typeof entry["filename"] !== "string" ||
        typeof entry["mimeType"] !== "string" ||
        !isOwnedNonSharedBytes(entry["bytes"])
      ) {
        return null;
      }
      archiveEntries.push({
        filename: entry["filename"],
        mimeType: entry["mimeType"],
        bytes: entry["bytes"],
      });
    }
  }

  let envelopeVersion: 1 | 2 | undefined;
  if (v["envelopeVersion"] !== undefined) {
    if (v["envelopeVersion"] !== 1 && v["envelopeVersion"] !== 2) return null;
    envelopeVersion = v["envelopeVersion"];
  }

  let policy: OpenedPolicySummary | undefined;
  if (v["policy"] !== undefined) {
    const cleanPolicy = validateOpenedPolicySummary(v["policy"]);
    if (cleanPolicy === null) return null;
    policy = cleanPolicy;
  }
  if (envelopeVersion === 2 && policy === undefined) {
    return null;
  }

  return {
    kind: v["kind"],
    payload: v["payload"],
    ...(archiveEntries !== undefined ? { archiveEntries } : {}),
    filename: v["filename"],
    mimeType: v["mimeType"],
    aead: v["aead"],
    padded: v["padded"],
    authenticated: true,
    ...(envelopeVersion !== undefined ? { envelopeVersion } : {}),
    ...(policy !== undefined ? { policy } : {}),
  };
}

function validateEnvelopeInspectionReply(value: unknown): EnvelopeInspection | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  const version = v["version"];
  if (version !== 1 && version !== 2) return null;

  const maxSlots =
    version === 2 ? GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT : MAX_RECIPIENT_SLOTS;

  if (
    !isValidAeadSuite(v["aead"]) ||
    typeof v["padded"] !== "boolean" ||
    !isSafePosInt(v["chunkSizeBytes"]) ||
    !isSafePosInt(v["chunkCount"]) ||
    !isSafePosInt(v["totalBytes"]) ||
    !isSafePosInt(v["headerBytes"]) ||
    typeof v["hasPasswordSlot"] !== "boolean" ||
    !isSafeNonNegInt(v["recipientKeySlotCount"]) ||
    v["recipientKeySlotCount"] > maxSlots
  ) {
    return null;
  }

  let passwordKdf: Argon2Params | undefined;
  if (v["passwordKdf"] !== undefined) {
    if (v["passwordKdf"] === null || typeof v["passwordKdf"] !== "object") return null;
    const k = v["passwordKdf"] as Record<string, unknown>;
    if (
      typeof k["memoryKiB"] !== "number" ||
      typeof k["iterations"] !== "number" ||
      typeof k["parallelism"] !== "number" ||
      !isValidArgon2Hint(k["memoryKiB"], k["iterations"], k["parallelism"])
    ) {
      return null;
    }
    passwordKdf = {
      memoryKiB: k["memoryKiB"],
      iterations: k["iterations"],
      parallelism: 1,
    };
  }

  if (version === 2) {
    const slotCap = v["slotCapacityBytes"];
    if (
      v["padded"] !== true ||
      v["hasPasswordSlot"] !== true ||
      passwordKdf === undefined ||
      !isSafePosInt(slotCap) ||
      slotCap < GENV_V2_MIN_SLOT_CAPACITY_BYTES ||
      slotCap > GENV_V2_MAX_SLOT_CAPACITY_BYTES ||
      v["deniableFormat"] !== true
    ) {
      return null;
    }
    return {
      version: 2,
      aead: v["aead"],
      padded: true,
      chunkSizeBytes: v["chunkSizeBytes"],
      chunkCount: v["chunkCount"],
      totalBytes: v["totalBytes"],
      headerBytes: v["headerBytes"],
      hasPasswordSlot: true,
      passwordKdf,
      recipientKeySlotCount: v["recipientKeySlotCount"],
      slotCapacityBytes: slotCap,
      deniableFormat: true,
    };
  }

  return passwordKdf !== undefined
    ? {
        version: 1,
        aead: v["aead"],
        padded: v["padded"],
        chunkSizeBytes: v["chunkSizeBytes"],
        chunkCount: v["chunkCount"],
        totalBytes: v["totalBytes"],
        headerBytes: v["headerBytes"],
        hasPasswordSlot: v["hasPasswordSlot"],
        passwordKdf,
        recipientKeySlotCount: v["recipientKeySlotCount"],
      }
    : {
        version: 1,
        aead: v["aead"],
        padded: v["padded"],
        chunkSizeBytes: v["chunkSizeBytes"],
        chunkCount: v["chunkCount"],
        totalBytes: v["totalBytes"],
        headerBytes: v["headerBytes"],
        hasPasswordSlot: v["hasPasswordSlot"],
        recipientKeySlotCount: v["recipientKeySlotCount"],
      };
}

function validateKeyPairReply(value: unknown): KeyPair | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    !isOwnedNonSharedBytes(v["publicKey"]) ||
    v["publicKey"].byteLength !== 32 ||
    !isOwnedNonSharedBytes(v["privateKey"]) ||
    v["privateKey"].byteLength !== 32 ||
    typeof v["publicKeyEncoded"] !== "string" ||
    typeof v["privateKeyEncoded"] !== "string" ||
    typeof v["fingerprint"] !== "string"
  ) {
    return null;
  }
  return {
    publicKey: v["publicKey"],
    privateKey: v["privateKey"],
    publicKeyEncoded: v["publicKeyEncoded"],
    privateKeyEncoded: v["privateKeyEncoded"],
    fingerprint: v["fingerprint"],
  };
}

function validateGhostPayReply(value: unknown): GhostPayInspection | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (!isOwnedNonSharedBytes(v["rawCanonicalBytes"])) return null;

  if (v["trustStatus"] === "encrypted-passphrase-locked") {
    if (
      v["artifactType"] !== "payment-request" ||
      !isSafeNonNegInt(v["claimedChainId"]) ||
      typeof v["claimedChainName"] !== "string" ||
      typeof v["chainRecognized"] !== "boolean" ||
      typeof v["isTestnet"] !== "boolean" ||
      typeof v["claimedSignerPublicKey"] !== "string" ||
      v["kdf"] === null ||
      typeof v["kdf"] !== "object"
    ) {
      return null;
    }
    const kdf = v["kdf"] as Record<string, unknown>;
    if (!isSafePosInt(kdf["N"]) || !isSafePosInt(kdf["r"]) || !isSafePosInt(kdf["p"])) {
      return null;
    }
    const locked: GhostPayLockedInspection = {
      artifactType: "payment-request",
      trustStatus: "encrypted-passphrase-locked",
      claimedChainId: v["claimedChainId"],
      claimedChainName: v["claimedChainName"],
      chainRecognized: v["chainRecognized"],
      isTestnet: v["isTestnet"],
      claimedSignerPublicKey: v["claimedSignerPublicKey"],
      kdf: { N: kdf["N"], r: kdf["r"], p: kdf["p"] },
      rawCanonicalBytes: v["rawCanonicalBytes"],
    };
    return locked;
  }

  const trustStatus = v["trustStatus"];
  const artifactType = v["artifactType"];
  if (
    (artifactType !== "payment-request" && artifactType !== "signed-receipt") ||
    (trustStatus !== "invalid-signature" &&
      trustStatus !== "valid-signature-unpinned" &&
      trustStatus !== "trusted-pinned-signer") ||
    !isSafeNonNegInt(v["chainId"]) ||
    typeof v["chainName"] !== "string" ||
    typeof v["chainRecognized"] !== "boolean" ||
    typeof v["isTestnet"] !== "boolean" ||
    typeof v["assetSymbol"] !== "string" ||
    typeof v["assetAddress"] !== "string" ||
    typeof v["assetRecognized"] !== "boolean" ||
    typeof v["recipientAddress"] !== "string" ||
    typeof v["signerPublicKey"] !== "string"
  ) {
    return null;
  }

  if (v["amountMinorUnits"] !== undefined && typeof v["amountMinorUnits"] !== "string") return null;
  if (v["formattedAmount"] !== undefined && typeof v["formattedAmount"] !== "string") return null;
  if (v["fiatDisplay"] !== undefined && typeof v["fiatDisplay"] !== "string") return null;
  if (v["invoiceDigest"] !== undefined && typeof v["invoiceDigest"] !== "string") return null;
  if (v["txHash"] !== undefined && typeof v["txHash"] !== "string") return null;
  if (v["expiresAt"] !== undefined && !isSafeNonNegInt(v["expiresAt"])) return null;
  if (v["isExpired"] !== undefined && typeof v["isExpired"] !== "boolean") return null;
  if (v["memo"] !== undefined && typeof v["memo"] !== "string") return null;
  if (v["lineItemCount"] !== undefined && !isSafeNonNegInt(v["lineItemCount"])) return null;

  const unlocked: GhostPayUnlockedInspection = {
    artifactType,
    trustStatus,
    chainId: v["chainId"],
    chainName: v["chainName"],
    chainRecognized: v["chainRecognized"],
    isTestnet: v["isTestnet"],
    assetSymbol: v["assetSymbol"],
    assetAddress: v["assetAddress"],
    assetRecognized: v["assetRecognized"],
    recipientAddress: v["recipientAddress"],
    signerPublicKey: v["signerPublicKey"],
    rawCanonicalBytes: v["rawCanonicalBytes"],
    ...(v["amountMinorUnits"] !== undefined
      ? { amountMinorUnits: v["amountMinorUnits"] as string }
      : {}),
    ...(v["formattedAmount"] !== undefined
      ? { formattedAmount: v["formattedAmount"] as string }
      : {}),
    ...(v["fiatDisplay"] !== undefined ? { fiatDisplay: v["fiatDisplay"] as string } : {}),
    ...(v["invoiceDigest"] !== undefined ? { invoiceDigest: v["invoiceDigest"] as string } : {}),
    ...(v["txHash"] !== undefined ? { txHash: v["txHash"] as string } : {}),
    ...(v["expiresAt"] !== undefined ? { expiresAt: v["expiresAt"] as number } : {}),
    ...(v["isExpired"] !== undefined ? { isExpired: v["isExpired"] as boolean } : {}),
    ...(v["memo"] !== undefined ? { memo: v["memo"] as string } : {}),
    ...(v["lineItemCount"] !== undefined ? { lineItemCount: v["lineItemCount"] as number } : {}),
  };
  return unlocked;
}

function validatePngCarrierInspectionReply(value: unknown): PngCarrierInspection | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  const bitDepth = v["bitDepth"];
  const colorType = v["colorType"];
  if (
    !isSafePosInt(v["width"]) ||
    !isSafePosInt(v["height"]) ||
    (bitDepth !== 1 && bitDepth !== 2 && bitDepth !== 4 && bitDepth !== 8 && bitDepth !== 16) ||
    (colorType !== 0 && colorType !== 2 && colorType !== 3 && colorType !== 4 && colorType !== 6) ||
    typeof v["interlaced"] !== "boolean" ||
    !isSafeNonNegInt(v["eligiblePixels"]) ||
    !isSafeNonNegInt(v["capacity1BitBytes"]) ||
    !isSafeNonNegInt(v["capacity2BitBytes"]) ||
    typeof v["hasStandardStegoHeader"] !== "boolean" ||
    !Array.isArray(v["ancillaryChunks"]) ||
    v["ancillaryChunks"].length > APP_PNG_LIMITS.maxChunks
  ) {
    return null;
  }

  const ancillaryChunks: AncillaryChunkInfo[] = [];
  for (const rawChunk of v["ancillaryChunks"]) {
    if (rawChunk === null || typeof rawChunk !== "object") return null;
    const c = rawChunk as Record<string, unknown>;
    if (typeof c["type"] !== "string" || !isSafeNonNegInt(c["byteLength"])) return null;
    if (c["preview"] !== undefined && typeof c["preview"] !== "string") return null;
    ancillaryChunks.push(
      c["preview"] !== undefined
        ? { type: c["type"], byteLength: c["byteLength"], preview: c["preview"] }
        : { type: c["type"], byteLength: c["byteLength"] },
    );
  }

  return {
    width: v["width"],
    height: v["height"],
    bitDepth,
    colorType,
    interlaced: v["interlaced"],
    eligiblePixels: v["eligiblePixels"],
    capacity1BitBytes: v["capacity1BitBytes"],
    capacity2BitBytes: v["capacity2BitBytes"],
    hasStandardStegoHeader: v["hasStandardStegoHeader"],
    ancillaryChunks,
  };
}

function validateStegoEmbedReply(value: unknown): StegoEmbedResult | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  const psnrDb = v["psnrDb"];
  const validPsnr =
    typeof psnrDb === "number" &&
    (psnrDb === Number.POSITIVE_INFINITY || (Number.isFinite(psnrDb) && psnrDb >= 0));
  if (
    !isOwnedNonSharedBytes(v["outputPng"]) ||
    v["verifiedRoundTrip"] !== true ||
    !isSafePosInt(v["width"]) ||
    !isSafePosInt(v["height"]) ||
    !isSafeNonNegInt(v["eligiblePixels"]) ||
    !isSafeNonNegInt(v["totalEligibleChannels"]) ||
    !isSafeNonNegInt(v["modifiedChannels"]) ||
    !isSafeNonNegInt(v["capacityMaxBytes"]) ||
    !isSafeNonNegInt(v["capacityUsedBytes"]) ||
    typeof v["utilizationPercent"] !== "number" ||
    !Number.isFinite(v["utilizationPercent"]) ||
    v["utilizationPercent"] < 0 ||
    !validPsnr ||
    !Array.isArray(v["strippedChunks"]) ||
    v["strippedChunks"].length > APP_PNG_LIMITS.maxChunks
  ) {
    return null;
  }

  const strippedChunks: string[] = [];
  for (const chunkType of v["strippedChunks"]) {
    if (typeof chunkType !== "string") return null;
    strippedChunks.push(chunkType);
  }

  return {
    outputPng: v["outputPng"],
    verifiedRoundTrip: true,
    width: v["width"],
    height: v["height"],
    eligiblePixels: v["eligiblePixels"],
    totalEligibleChannels: v["totalEligibleChannels"],
    modifiedChannels: v["modifiedChannels"],
    capacityMaxBytes: v["capacityMaxBytes"],
    capacityUsedBytes: v["capacityUsedBytes"],
    utilizationPercent: v["utilizationPercent"],
    psnrDb,
    strippedChunks,
  };
}

function validateStegoExtractReply(value: unknown): StegoExtractResult | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  const lsbDepth = v["lsbDepth"];
  const placement = v["placement"];
  if (
    !isOwnedNonSharedBytes(v["envelopeBytes"]) ||
    (lsbDepth !== 1 && lsbDepth !== 2) ||
    (placement !== "standard" && placement !== "keyed") ||
    !isSafePosInt(v["width"]) ||
    !isSafePosInt(v["height"])
  ) {
    return null;
  }
  return {
    envelopeBytes: v["envelopeBytes"],
    lsbDepth,
    placement: placement as PlacementMode,
    width: v["width"],
    height: v["height"],
  };
}

function validateMetadataField(value: unknown): MetadataField | null {
  if (value === null || typeof value !== "object") return null;
  const f = value as Record<string, unknown>;
  if (
    typeof f["key"] !== "string" ||
    typeof f["category"] !== "string" ||
    !VALID_METADATA_CATEGORIES.has(f["category"]) ||
    typeof f["sensitive"] !== "boolean" ||
    typeof f["value"] !== "string" ||
    (f["rawValue"] !== undefined && typeof f["rawValue"] !== "string") ||
    (f["tagId"] !== undefined && !isSafeNonNegInt(f["tagId"])) ||
    typeof f["container"] !== "string" ||
    !VALID_METADATA_CONTAINERS.has(f["container"])
  ) {
    return null;
  }
  return {
    key: f["key"],
    category: f["category"] as MetadataCategory,
    sensitive: f["sensitive"],
    value: f["value"],
    ...(f["rawValue"] !== undefined ? { rawValue: f["rawValue"] as string } : {}),
    ...(f["tagId"] !== undefined ? { tagId: f["tagId"] as number } : {}),
    container: f["container"] as MetadataSourceContainer,
  };
}

function validateMetadataDiffEntry(value: unknown): MetadataDiffEntry | null {
  if (value === null || typeof value !== "object") return null;
  const d = value as Record<string, unknown>;
  if (
    typeof d["key"] !== "string" ||
    typeof d["category"] !== "string" ||
    !VALID_METADATA_CATEGORIES.has(d["category"]) ||
    typeof d["sensitive"] !== "boolean" ||
    (d["sourceValue"] !== undefined && typeof d["sourceValue"] !== "string") ||
    (d["outputValue"] !== undefined && typeof d["outputValue"] !== "string") ||
    typeof d["status"] !== "string" ||
    !VALID_METADATA_STATUSES.has(d["status"]) ||
    typeof d["reason"] !== "string"
  ) {
    return null;
  }
  return {
    key: d["key"],
    category: d["category"] as MetadataCategory,
    sensitive: d["sensitive"],
    ...(d["sourceValue"] !== undefined ? { sourceValue: d["sourceValue"] as string } : {}),
    ...(d["outputValue"] !== undefined ? { outputValue: d["outputValue"] as string } : {}),
    status: d["status"] as MetadataFieldStatus,
    reason: d["reason"],
  };
}

function validateCarrierInspectionReply(value: unknown): CarrierInspection | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    !isQualifiedCarrierFormat(v["format"]) ||
    !isSafePosInt(v["width"]) ||
    !isSafePosInt(v["height"]) ||
    !isSafePosInt(v["fileBytes"]) ||
    typeof v["hasAlpha"] !== "boolean" ||
    !isSafePosInt(v["bitDepth"]) ||
    typeof v["colorSummary"] !== "string" ||
    v["capacityBytes"] === null ||
    typeof v["capacityBytes"] !== "object" ||
    !Array.isArray(v["metadataSummary"]) ||
    v["metadataSummary"].length > MAX_METADATA_SUMMARY_FIELDS
  ) {
    return null;
  }

  const cap = v["capacityBytes"] as Record<string, unknown>;
  if (
    !isSafeNonNegInt(cap["primary"]) ||
    (cap["extended"] !== undefined && !isSafeNonNegInt(cap["extended"]))
  ) {
    return null;
  }

  let exifOrientation: number | undefined;
  if (v["exifOrientation"] !== undefined) {
    if (
      typeof v["exifOrientation"] !== "number" ||
      !Number.isSafeInteger(v["exifOrientation"]) ||
      v["exifOrientation"] < 1 ||
      v["exifOrientation"] > 8
    ) {
      return null;
    }
    exifOrientation = v["exifOrientation"];
  }

  const metadataSummary: MetadataField[] = [];
  for (const rawField of v["metadataSummary"]) {
    const cleanField = validateMetadataField(rawField);
    if (cleanField === null) return null;
    metadataSummary.push(cleanField);
  }

  let hasStandardStegoHeader: boolean | undefined;
  if (v["hasStandardStegoHeader"] !== undefined) {
    if (typeof v["hasStandardStegoHeader"] !== "boolean") return null;
    hasStandardStegoHeader = v["hasStandardStegoHeader"];
  }

  let directPathEligible: boolean | undefined;
  if (v["directPathEligible"] !== undefined) {
    if (typeof v["directPathEligible"] !== "boolean") return null;
    directPathEligible = v["directPathEligible"];
  }

  let eligibleUnits: number | undefined;
  if (v["eligibleUnits"] !== undefined) {
    if (!isSafeNonNegInt(v["eligibleUnits"])) return null;
    eligibleUnits = v["eligibleUnits"];
  }

  const cleaned: CarrierInspection = {
    format: v["format"],
    width: v["width"],
    height: v["height"],
    fileBytes: v["fileBytes"],
    hasAlpha: v["hasAlpha"],
    bitDepth: v["bitDepth"],
    colorSummary: v["colorSummary"],
    capacityBytes:
      cap["extended"] !== undefined
        ? { primary: cap["primary"], extended: cap["extended"] }
        : { primary: cap["primary"] },
    metadataSummary,
    ...(exifOrientation !== undefined ? { exifOrientation } : {}),
    ...(hasStandardStegoHeader !== undefined ? { hasStandardStegoHeader } : {}),
    ...(directPathEligible !== undefined ? { directPathEligible } : {}),
    ...(eligibleUnits !== undefined ? { eligibleUnits } : {}),
  };
  return cleaned;
}

function validateCarrierEmbedReply(value: unknown): CarrierEmbedResult | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    !isQualifiedCarrierFormat(v["format"]) ||
    !isOwnedNonSharedBytes(v["outputBytes"]) ||
    !isSafePosInt(v["width"]) ||
    !isSafePosInt(v["height"]) ||
    !isSafeNonNegInt(v["maxCapacityBytes"]) ||
    !isSafeNonNegInt(v["embeddedBytes"]) ||
    typeof v["utilizationPercent"] !== "number" ||
    !Number.isFinite(v["utilizationPercent"]) ||
    v["utilizationPercent"] < 0 ||
    v["qualityMetric"] === null ||
    typeof v["qualityMetric"] !== "object" ||
    !Array.isArray(v["metadataDiff"]) ||
    v["metadataDiff"].length > MAX_METADATA_DIFF_ENTRIES ||
    !Array.isArray(v["metadataWarnings"]) ||
    v["metadataWarnings"].length > MAX_METADATA_WARNINGS ||
    v["roundTripVerified"] !== true
  ) {
    return null;
  }

  const qm = v["qualityMetric"] as Record<string, unknown>;
  const qmKind = qm["kind"];
  const qmValue = qm["value"];
  if (qmKind === "psnr-db") {
    const validPsnr =
      typeof qmValue === "number" &&
      (qmValue === Number.POSITIVE_INFINITY || (Number.isFinite(qmValue) && qmValue >= 0));
    if (!validPsnr) return null;
  } else if (qmKind === "modified-dct-coeffs") {
    if (!isSafeNonNegInt(qmValue)) return null;
  } else {
    return null;
  }

  const metadataDiff: MetadataDiffEntry[] = [];
  for (const rawDiff of v["metadataDiff"]) {
    const cleanDiff = validateMetadataDiffEntry(rawDiff);
    if (cleanDiff === null) return null;
    metadataDiff.push(cleanDiff);
  }

  const metadataWarnings: string[] = [];
  for (const rawWarn of v["metadataWarnings"]) {
    if (typeof rawWarn !== "string") return null;
    metadataWarnings.push(rawWarn);
  }

  return {
    format: v["format"],
    outputBytes: v["outputBytes"],
    width: v["width"],
    height: v["height"],
    maxCapacityBytes: v["maxCapacityBytes"],
    embeddedBytes: v["embeddedBytes"],
    utilizationPercent: v["utilizationPercent"],
    qualityMetric: {
      kind: qmKind,
      value: qmValue as number,
    },
    metadataDiff,
    metadataWarnings,
    roundTripVerified: true,
  };
}

function validateCarrierExtractReply(value: unknown): CarrierExtractResult | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  const placementMode = v["placementMode"];
  const bitsPerUnit = v["bitsPerUnit"];
  if (
    !isQualifiedCarrierFormat(v["format"]) ||
    !isOwnedNonSharedBytes(v["envelopeBytes"]) ||
    (placementMode !== "standard" && placementMode !== "keyed") ||
    (bitsPerUnit !== 1 && bitsPerUnit !== 2)
  ) {
    return null;
  }
  return {
    format: v["format"],
    envelopeBytes: v["envelopeBytes"],
    placementMode,
    bitsPerUnit,
  };
}

// --- Client factory ---

/**
 * Create a `GhostEnvelopeWorkerClient` with independent single-job `crypto`
 * and `stego` domain slots. Optional `factories` enables deterministic testing
 * with controlled Worker doubles.
 */
export function createWorkerClient(factories?: WorkerFactories): GhostEnvelopeWorkerClient {
  const activeSlots: Record<WorkerDomain, boolean> = {
    crypto: false,
    stego: false,
  };
  let nextJobSeq = 0;

  function runJob<TReq extends CryptoWorkerJobRequest | StegoWorkerRequest, TOut>(params: {
    readonly domain: WorkerDomain;
    readonly expectedOp: CryptoWorkerOp | StegoWorkerOp;
    readonly timeoutMs: number;
    readonly opts?: WorkerCallOptions;
    readonly jobId?: string;
    readonly policyHooks?: EnvelopePolicyHooks;
    readonly expectedEnvelopeVersion?: 1 | 2;
    readonly buildRequest: (
      transfers: ArrayBuffer[],
      snapshots: Uint8Array[],
    ) => TReq;
    readonly validateValue: (value: unknown) => TOut | null;
  }): Promise<Result<TOut>> {
    const {
      domain,
      expectedOp,
      timeoutMs,
      opts,
      jobId,
      policyHooks,
      expectedEnvelopeVersion,
      buildRequest,
      validateValue,
    } = params;
    const started = performance.now();

    if (opts?.signal?.aborted) {
      return Promise.resolve(cancelledErr<TOut>());
    }
    if (activeSlots[domain]) {
      return Promise.resolve(busyErr<TOut>());
    }

    const customFactory =
      domain === "crypto" ? factories?.createCryptoWorker : factories?.createStegoWorker;
    if (customFactory === undefined && typeof Worker === "undefined") {
      return Promise.resolve(unavailableErr<TOut>());
    }

    activeSlots[domain] = true;

    return new Promise<Result<TOut>>((resolve) => {
      let worker: WorkerLike | undefined;
      let fallbackCryptoScope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> | undefined;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let bootTimer: ReturnType<typeof setTimeout> | undefined;
      let settled = false;
      let deadlineMs = started + timeoutMs;
      const jobAbortController = new AbortController();
      const snapshots: Uint8Array[] = [];
      const transfers: ArrayBuffer[] = [];
      let pendingRequest: TReq | undefined;
      let dispatchedToWorker = false;
      let deviceKeyRpcCount = 0;
      let claimPolicyRpcCount = 0;
      let deviceKeyDenied = false;
      let claimPolicyDenied = false;
      let approvedPolicySummary: OpenedPolicySummary | null = null;

      const clearBootTimer = (): void => {
        if (bootTimer !== undefined) {
          clearTimeout(bootTimer);
          bootTimer = undefined;
        }
      };

      const rescheduleTimer = (): void => {
        if (settled) return;
        if (timer !== undefined) {
          clearTimeout(timer);
        }
        const rem = Math.max(0, deadlineMs - performance.now());
        timer = setTimeout(() => finish(timeoutErr<TOut>()), rem);
      };

      const finish = (result: Result<TOut>): void => {
        if (settled) return;
        settled = true;
        if (!result.ok && !jobAbortController.signal.aborted) {
          jobAbortController.abort();
        }
        clearBootTimer();
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        try {
          opts?.signal?.removeEventListener("abort", onAbort);
        } catch {
          // Ignore broken custom AbortSignal implementations.
        }
        if (fallbackCryptoScope && jobId !== undefined) {
          try {
            fallbackCryptoScope.onmessage?.({
              data: { kind: "cancel", jobId },
            } as MessageEvent<CryptoWorkerRequest>);
          } catch {
            // Best-effort cancellation to release pending in-process RPC promises.
          }
          fallbackCryptoScope.onmessage = null;
          fallbackCryptoScope = undefined;
        }
        if (worker) {
          worker.onmessage = null;
          worker.onerror = null;
          worker.onmessageerror = null;
          try {
            worker.terminate();
          } catch {
            // Still release the local domain slot even if terminate() throws.
          }
        }
        pendingRequest = undefined;
        safeWipeBytes(...snapshots);
        activeSlots[domain] = false;
        resolve(result);
      };

      const onAbort = (): void => {
        if (!jobAbortController.signal.aborted) {
          jobAbortController.abort();
        }
        finish(cancelledErr<TOut>());
      };
      const expired = (): boolean => performance.now() >= deadlineMs;

      try {
        opts?.signal?.addEventListener("abort", onAbort, { once: true });
      } catch {
        finish(workerFailedErr<TOut>());
        return;
      }
      if (opts?.signal?.aborted) {
        onAbort();
        return;
      }

      const allowOfflineFallback =
        factories?.allowOfflineStartupFallback ?? customFactory === undefined;
      const browserOffline =
        typeof navigator !== "undefined" && navigator.onLine === false;

      const wipeUntrustedReplyBuffers = (
        value: unknown,
        depth = 0,
        seen = new Set<object>(),
      ): void => {
        if (depth > 8 || value === null || typeof value !== "object") return;
        if (seen.has(value)) return;
        seen.add(value);
        if (isUint8Array(value)) {
          safeWipeBytes(value);
          return;
        }
        if (ArrayBuffer.isView(value)) {
          try {
            const view = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
            safeWipeBytes(view);
          } catch {
            // SharedArrayBuffer or inaccessible view.
          }
          return;
        }
        if (value instanceof ArrayBuffer) {
          try {
            if (value.byteLength > 0) {
              safeWipeBytes(new Uint8Array(value));
            }
          } catch {
            // SharedArrayBuffer or detached ArrayBuffer.
          }
          return;
        }
        if (Array.isArray(value)) {
          for (let i = 0; i < Math.min(value.length, 256); i++) {
            wipeUntrustedReplyBuffers(value[i], depth + 1, seen);
          }
          return;
        }
        for (const v of Object.values(value as Record<string, unknown>)) {
          wipeUntrustedReplyBuffers(v, depth + 1, seen);
        }
      };

      let receivedAnyMessage = false;
      let usedOfflineFallback = false;

      const postRpcReply = (reply: CryptoWorkerRpcReply, transfers: ArrayBuffer[] = []): void => {
        if (settled) return;
        if (usedOfflineFallback) {
          const scopeRef = fallbackCryptoScope;
          if (!scopeRef) return;
          queueMicrotask(() => {
            if (settled) return;
            scopeRef.onmessage?.({ data: reply } as MessageEvent<CryptoWorkerRequest>);
          });
          return;
        }
        if (!worker) return;
        try {
          if (transfers.length > 0) {
            worker.postMessage(reply, transfers);
          } else {
            worker.postMessage(reply);
          }
        } catch {
          finish(workerFailedErr<TOut>());
        }
      };

      const handleLookupDeviceKeyRpc = async (policyIdHex: string): Promise<void> => {
        let rawResult: DeviceKeyLookupResult | undefined;
        try {
          if (!policyHooks?.resolveDeviceKey) {
            rawResult = {
              ok: false,
              code: "ENVELOPE_EXPIRED",
              reason: "DEVICE_KEY_MISSING_OR_DELETED",
              message:
                "This device-bound envelope cannot be opened because its local key is missing or deleted.",
            };
          } else {
            try {
              rawResult = await policyHooks.resolveDeviceKey(policyIdHex);
            } catch {
              rawResult = {
                ok: false,
                code: "STORAGE_UNAVAILABLE",
                reason: "POLICY_HOOK_FAILED",
                message: "Local expiration policy evaluation failed.",
              };
            }
          }

          if (settled) return;
          if (opts?.signal?.aborted) {
            onAbort();
            return;
          }
          if (expired()) {
            finish(timeoutErr<TOut>());
            return;
          }

          if (rawResult && rawResult.ok === true) {
            if (
              !isOwnedNonSharedBytes(rawResult.deviceKey) ||
              rawResult.deviceKey.byteLength !== 32
            ) {
              deviceKeyDenied = true;
              postRpcReply({
                kind: "lookup-device-key-reply",
                jobId: jobId!,
                result: {
                  ok: false,
                  code: "STORAGE_UNAVAILABLE",
                  reason: "POLICY_RECORD_CORRUPTED",
                  message: "Local policy storage record is corrupted; refusing to open fail-closed.",
                },
              });
              return;
            }
            const transfers: ArrayBuffer[] = [];
            const keyCopy = snapshotUint8Array(rawResult.deviceKey, transfers, snapshots);
            postRpcReply(
              {
                kind: "lookup-device-key-reply",
                jobId: jobId!,
                result: { ok: true, deviceKey: keyCopy },
              },
              transfers,
            );
            return;
          }

          deviceKeyDenied = true;
          const safeErr = sanitizeWorkerError(rawResult);
          const safeCode =
            safeErr.code === "ENVELOPE_EXPIRED" ? "ENVELOPE_EXPIRED" : "STORAGE_UNAVAILABLE";
          postRpcReply({
            kind: "lookup-device-key-reply",
            jobId: jobId!,
            result: {
              ok: false,
              code: safeCode,
              reason: safeErr.reason,
              message: safeErr.message,
            },
          });
        } finally {
          const maybeKey = (rawResult as { readonly deviceKey?: unknown } | undefined)?.deviceKey;
          if (isUint8Array(maybeKey)) {
            safeWipeBytes(maybeKey);
          }
        }
      };

      const handleClaimPolicyRpc = async (policy: AuthenticatedEnvelopePolicy): Promise<void> => {
        if (settled) return;
        if (opts?.signal?.aborted) {
          onAbort();
          return;
        }
        if (expired()) {
          finish(timeoutErr<TOut>());
          return;
        }

        const casClaimMinHeadroomMs = DEFAULT_LEASE_SETTLE_WINDOW_MS * 2 + 50;
        const casClaimCommitGraceMs = DEFAULT_LEASE_SETTLE_WINDOW_MS * 4 + 250;
        const isStatefulCasClaim =
          policy.maxExtractions > 0 && policyHooks?.claimPolicy !== undefined;

        let rawResult: PolicyClaimResult;
        if (policyHooks?.claimPolicy) {
          if (isStatefulCasClaim) {
            const remainingBeforeClaim = deadlineMs - performance.now();
            if (remainingBeforeClaim < casClaimMinHeadroomMs) {
              // Fail closed before starting the irreversible CAS settle commit so a near-expiry
              // timeout cannot abort mid-settle and orphan a consumed extraction.
              finish(timeoutErr<TOut>());
              return;
            }
            if (remainingBeforeClaim < casClaimCommitGraceMs) {
              deadlineMs = performance.now() + casClaimCommitGraceMs;
              rescheduleTimer();
            }
          }
          try {
            rawResult = await policyHooks.claimPolicy(policy, jobAbortController.signal);
          } catch {
            rawResult = {
              ok: false,
              code: "STORAGE_UNAVAILABLE",
              reason: "POLICY_HOOK_FAILED",
              message: "Local expiration policy evaluation failed.",
            };
          }
        } else {
          // Default portable policy evaluation when no local policy store hook is supplied.
          if (policy.expiresAtMs > 0) {
            let rawNow: number;
            let nowFailed = false;
            try {
              rawNow = typeof policyHooks?.nowMs === "function" ? policyHooks.nowMs() : Date.now();
            } catch {
              nowFailed = true;
              rawNow = 0;
            }
            if (nowFailed) {
              rawResult = {
                ok: false,
                code: "STORAGE_UNAVAILABLE",
                reason: "POLICY_HOOK_FAILED",
                message: "Local expiration policy evaluation failed.",
              };
            } else {
              const clockRes = evaluateEffectiveClock(rawNow, 0);
              if (!clockRes.ok) {
                rawResult = {
                  ok: false,
                  code: "ENVELOPE_EXPIRED",
                  reason: clockRes.error.reason,
                  message: clockRes.error.message,
                };
              } else if (isTimestampExpired(policy.expiresAtMs, clockRes.value.effectiveNowMs)) {
                rawResult = {
                  ok: false,
                  code: "ENVELOPE_EXPIRED",
                  reason: "TIMESTAMP_EXPIRED",
                  message: "This envelope has passed its authenticated expiration time.",
                };
              } else {
                rawResult = {
                  ok: true,
                  summary: {
                    policyIdHex: policy.policyIdHex,
                    expiresAtMs: policy.expiresAtMs,
                    maxExtractions: policy.maxExtractions,
                    usedExtractions: policy.maxExtractions > 0 ? 1 : 0,
                    remainingExtractions:
                      policy.maxExtractions > 0 ? Math.max(0, policy.maxExtractions - 1) : null,
                    isDeviceBound: policy.isDeviceBound,
                    expireOnSessionEnd: policy.expireOnSessionEnd,
                  },
                };
              }
            }
          } else {
            rawResult = {
              ok: true,
              summary: {
                policyIdHex: policy.policyIdHex,
                expiresAtMs: policy.expiresAtMs,
                maxExtractions: policy.maxExtractions,
                usedExtractions: policy.maxExtractions > 0 ? 1 : 0,
                remainingExtractions:
                  policy.maxExtractions > 0 ? Math.max(0, policy.maxExtractions - 1) : null,
                isDeviceBound: policy.isDeviceBound,
                expireOnSessionEnd: policy.expireOnSessionEnd,
              },
            };
          }
        }

        if (settled) return;
        if (opts?.signal?.aborted) {
          onAbort();
          return;
        }

        if (rawResult && rawResult.ok === true) {
          const cleanSummary = validateOpenedPolicySummary(rawResult.summary);
          if (cleanSummary === null || cleanSummary.policyIdHex !== policy.policyIdHex) {
            claimPolicyDenied = true;
            postRpcReply({
              kind: "claim-policy-reply",
              jobId: jobId!,
              result: {
                ok: false,
                code: "STORAGE_UNAVAILABLE",
                reason: "POLICY_RECORD_CORRUPTED",
                message: "Local policy storage record is corrupted; refusing to open fail-closed.",
              },
            });
            return;
          }
          if (isStatefulCasClaim) {
            // Extraction count has been irreversibly committed; allow bounded grace for
            // the worker's immediate plaintext transfer so it cannot be orphaned by jitter.
            const now = performance.now();
            if (deadlineMs - now < casClaimCommitGraceMs) {
              deadlineMs = now + casClaimCommitGraceMs;
              rescheduleTimer();
            }
          } else if (expired()) {
            finish(timeoutErr<TOut>());
            return;
          }
          approvedPolicySummary = cleanSummary;
          postRpcReply({
            kind: "claim-policy-reply",
            jobId: jobId!,
            result: { ok: true, summary: cleanSummary },
          });
          return;
        }

        if (expired()) {
          finish(timeoutErr<TOut>());
          return;
        }

        claimPolicyDenied = true;
        const safeErr = sanitizeWorkerError(rawResult);
        const safeCode =
          safeErr.code === "ENVELOPE_EXPIRED" ? "ENVELOPE_EXPIRED" : "STORAGE_UNAVAILABLE";
        postRpcReply({
          kind: "claim-policy-reply",
          jobId: jobId!,
          result: {
            ok: false,
            code: safeCode,
            reason: safeErr.reason,
            message: safeErr.message,
          },
        });
      };

      const dispatchRequestToWorker = (): void => {
        if (settled || dispatchedToWorker || !worker || pendingRequest === undefined) return;
        dispatchedToWorker = true;
        const reqToSend = pendingRequest;
        pendingRequest = undefined;
        try {
          if (transfers.length > 0) {
            worker.postMessage(reqToSend, transfers);
          } else {
            worker.postMessage(reqToSend);
          }
        } catch {
          finish(workerFailedErr<TOut>());
        }
      };

      const handleMessageData = (data: unknown): void => {
        if (!receivedAnyMessage) {
          receivedAnyMessage = true;
        }
        clearBootTimer();
        if (settled) {
          wipeUntrustedReplyBuffers(data);
          return;
        }
        if (opts?.signal?.aborted) {
          wipeUntrustedReplyBuffers(data);
          onAbort();
          return;
        }
        if (expired()) {
          wipeUntrustedReplyBuffers(data);
          finish(timeoutErr<TOut>());
          return;
        }

        if (data === null || typeof data !== "object") {
          finish(workerFailedErr<TOut>());
          return;
        }

        const msg = data as {
          readonly kind?: unknown;
          readonly op?: unknown;
          readonly result?: unknown;
          readonly jobId?: unknown;
          readonly policyIdHex?: unknown;
          readonly policy?: unknown;
        };

        if (msg.kind === "ready") {
          if (!usedOfflineFallback && !dispatchedToWorker) {
            dispatchRequestToWorker();
          }
          return;
        }

        if (msg.kind === "progress") {
          const progress = sanitizeProgressEvent(msg);
          if (progress && opts?.onProgress) {
            try {
              opts.onProgress(progress.percent, progress.stage);
            } catch {
              // Caller progress callback errors must not break worker cleanup.
            }
          }
          return;
        }

        if (msg.kind === "lookup-device-key") {
          if (
            domain !== "crypto" ||
            expectedOp !== "openEnvelope" ||
            jobId === undefined ||
            msg.jobId !== jobId ||
            deviceKeyRpcCount >= 1 ||
            !isNonZeroPolicyIdHex(msg.policyIdHex)
          ) {
            wipeUntrustedReplyBuffers(data);
            finish(workerFailedErr<TOut>());
            return;
          }
          deviceKeyRpcCount++;
          void handleLookupDeviceKeyRpc(msg.policyIdHex);
          return;
        }

        if (msg.kind === "claim-policy") {
          if (
            domain !== "crypto" ||
            expectedOp !== "openEnvelope" ||
            jobId === undefined ||
            msg.jobId !== jobId ||
            claimPolicyRpcCount >= 1
          ) {
            wipeUntrustedReplyBuffers(data);
            finish(workerFailedErr<TOut>());
            return;
          }
          const cleanPolicy = validateAuthenticatedPolicyClean(msg.policy);
          if (cleanPolicy === null) {
            wipeUntrustedReplyBuffers(data);
            finish(workerFailedErr<TOut>());
            return;
          }
          claimPolicyRpcCount++;
          void handleClaimPolicyRpc(cleanPolicy);
          return;
        }

        if (msg.kind !== "result" || msg.op !== expectedOp) {
          wipeUntrustedReplyBuffers(data);
          finish(workerFailedErr<TOut>());
          return;
        }

        const rawRes = msg.result;
        if (rawRes === null || typeof rawRes !== "object") {
          wipeUntrustedReplyBuffers(data);
          finish(workerFailedErr<TOut>());
          return;
        }

        const resObj = rawRes as {
          readonly ok?: unknown;
          readonly value?: unknown;
          readonly error?: unknown;
        };

        if (resObj.ok === false) {
          wipeUntrustedReplyBuffers(resObj.value);
          const safeErr: GhostEnvelopeError = sanitizeWorkerError(resObj.error);
          finish({ ok: false, error: safeErr });
          return;
        }

        if (resObj.ok === true) {
          const validated = validateValue(resObj.value);
          if (validated === null) {
            wipeUntrustedReplyBuffers(resObj.value);
            finish(workerFailedErr<TOut>());
            return;
          }
          if (expectedOp === "openEnvelope") {
            if (deviceKeyDenied || claimPolicyDenied) {
              wipeUntrustedReplyBuffers(resObj.value);
              finish(workerFailedErr<TOut>());
              return;
            }
            const opened = validated as unknown as OpenedEnvelope;
            if (expectedEnvelopeVersion === 2 && opened.envelopeVersion !== 2) {
              wipeUntrustedReplyBuffers(resObj.value);
              finish(workerFailedErr<TOut>());
              return;
            }
            if (opened.envelopeVersion === 2) {
              const p = opened.policy;
              if (
                approvedPolicySummary === null ||
                p === undefined ||
                p.policyIdHex !== approvedPolicySummary.policyIdHex ||
                p.expiresAtMs !== approvedPolicySummary.expiresAtMs ||
                p.maxExtractions !== approvedPolicySummary.maxExtractions ||
                p.usedExtractions !== approvedPolicySummary.usedExtractions ||
                p.remainingExtractions !== approvedPolicySummary.remainingExtractions ||
                p.isDeviceBound !== approvedPolicySummary.isDeviceBound ||
                p.expireOnSessionEnd !== approvedPolicySummary.expireOnSessionEnd
              ) {
                wipeUntrustedReplyBuffers(resObj.value);
                finish(workerFailedErr<TOut>());
                return;
              }
            }
          }
          finish(ok(validated));
          return;
        }

        wipeUntrustedReplyBuffers(data);
        finish(workerFailedErr<TOut>());
      };

      const runOfflineStartupFallback = (): void => {
        if (usedOfflineFallback || settled) return;
        usedOfflineFallback = true;
        deviceKeyRpcCount = 0;
        claimPolicyRpcCount = 0;
        deviceKeyDenied = false;
        claimPolicyDenied = false;
        approvedPolicySummary = null;
        clearBootTimer();
        if (worker) {
          worker.onmessage = null;
          worker.onerror = null;
          worker.onmessageerror = null;
          try {
            worker.terminate();
          } catch {
            // Ignore cleanup throw on failed worker.
          }
          worker = undefined;
        }
        if (opts?.signal?.aborted) {
          onAbort();
          return;
        }
        if (expired()) {
          finish(timeoutErr<TOut>());
          return;
        }

        const fallbackRequest = pendingRequest;
        pendingRequest = undefined;
        if (fallbackRequest === undefined) {
          finish(workerFailedErr<TOut>());
          return;
        }

        if (timer === undefined) {
          rescheduleTimer();
        }

        setTimeout(() => {
          if (settled) return;
          if (opts?.signal?.aborted) {
            onAbort();
            return;
          }
          if (expired()) {
            finish(timeoutErr<TOut>());
            return;
          }

          if (domain === "crypto") {
            const scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
              onmessage: null,
              postMessage: (msg) => {
                queueMicrotask(() => handleMessageData(msg));
              },
            };
            attachCryptoWorker(scope);
            fallbackCryptoScope = scope;
            scope.onmessage?.({
              data: fallbackRequest as CryptoWorkerRequest,
            } as MessageEvent<CryptoWorkerRequest>);
          } else {
            const scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent> = {
              onmessage: null,
              postMessage: (msg) => handleMessageData(msg),
            };
            handleStegoWorkerMessage(fallbackRequest as StegoWorkerRequest, scope);
          }
        }, 0);
      };

      // Build ONE single snapshot upfront (preserving TOCTOU isolation without double-buffering).
      try {
        pendingRequest = buildRequest(transfers, snapshots);
      } catch {
        finish(workerFailedErr<TOut>());
        return;
      }

      if (expired()) {
        finish(timeoutErr<TOut>());
        return;
      }

      // When the browser is explicitly offline (e.g. Airplane mode / WebKit setOffline(true)),
      // avoid hanging on an uncached ES-module Worker script fetch and execute via the identical
      // bounded local worker handler immediately using the un-transferred single snapshot.
      if (allowOfflineFallback && browserOffline) {
        runOfflineStartupFallback();
        return;
      }

      const factory =
        customFactory ??
        (domain === "crypto" ? defaultCreateCryptoWorker : defaultCreateStegoWorker);
      try {
        worker = factory();
      } catch {
        finish(unavailableErr<TOut>());
        return;
      }

      if (expired()) {
        finish(timeoutErr<TOut>());
        return;
      }

      worker.onmessage = (event: MessageEvent<unknown>): void => {
        handleMessageData(event?.data);
      };

      worker.onerror = (event: ErrorEvent): void => {
        if (event && typeof event.preventDefault === "function") {
          event.preventDefault();
        }
        // If a real browser ES-module worker failed to fetch/boot (e.g. WebKit/Safari or
        // cache-evicted Tor Browser in offline mode) before executing any message, fall
        // back seamlessly to the identical bounded local worker handler so offline use works.
        if (allowOfflineFallback && !receivedAnyMessage && !usedOfflineFallback) {
          runOfflineStartupFallback();
          return;
        }
        finish(workerFailedErr<TOut>());
      };

      worker.onmessageerror = (): void => {
        finish(workerFailedErr<TOut>());
      };

      const remainingMs = Math.max(0, deadlineMs - performance.now());
      timer = setTimeout(() => finish(timeoutErr<TOut>()), remainingMs);

      if (allowOfflineFallback && remainingMs > 500) {
        // Watchdog for offline browsers where new Worker() hangs silently instead of firing onerror.
        // Raised to 10s (WORKER_BOOT_WATCHDOG_MS) to accommodate high-latency multi-hop I2P tunnels.
        bootTimer = setTimeout(() => {
          if (!settled && !receivedAnyMessage && !usedOfflineFallback) {
            runOfflineStartupFallback();
          }
        }, Math.min(WORKER_BOOT_WATCHDOG_MS, remainingMs - 100));
      }

      // When offline startup fallback is enabled, wait for the worker's `{ kind: "ready" }`
      // handshake before transferring the single snapshot so `onerror` / boot-watchdog fallback
      // can reuse `pendingRequest` directly without allocating a second copy.
      if (!allowOfflineFallback) {
        dispatchRequestToWorker();
      }
    });
  }

  return {
    async sealEnvelope(req: SealRequest, opts?: WorkerCallOptions): Promise<Result<Uint8Array>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (req === null || typeof req !== "object") {
        return err("MALFORMED_ENVELOPE", "INVALID_SEAL_REQUEST", "Seal request must be an object.");
      }

      // Zero-copy shared-buffer and ceiling checks BEFORE slot / snapshot allocation.
      if (req.payload !== undefined) {
        if (!isUint8Array(req.payload)) {
          return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
        }
        if (isSharedBuffer(req.payload)) return sharedInputErr();
        if (req.payload.byteLength > DEFAULT_MAX_PAYLOAD_BYTES) {
          return err("RESOURCE_LIMIT", "PAYLOAD_KIND_LIMIT_EXCEEDED", "Payload exceeds the per-kind protocol size ceiling.");
        }
      }

      if (req.archiveEntries !== undefined) {
        if (!Array.isArray(req.archiveEntries)) {
          return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_ENTRY", "Archive entries must be an array.");
        }
        if (req.archiveEntries.length > MAX_ARCHIVE_FILES) {
          return err("RESOURCE_LIMIT", "ARCHIVE_FILE_COUNT_EXCEEDED", "Archive exceeds the maximum limit of 64 files.");
        }
        let totalArchiveBytes = 0;
        for (let i = 0; i < req.archiveEntries.length; i++) {
          const entry = req.archiveEntries[i];
          if (entry === null || typeof entry !== "object") {
            return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_ENTRY", "Archive entry is malformed.");
          }
          if (!isUint8Array(entry.bytes)) {
            return err("MALFORMED_PAYLOAD", "INVALID_ARCHIVE_FILE_BYTES", "Archive entry bytes must be a non-shared Uint8Array.");
          }
          if (isSharedBuffer(entry.bytes)) return sharedInputErr();
          totalArchiveBytes += entry.bytes.byteLength;
          if (totalArchiveBytes > DEFAULT_MAX_PAYLOAD_BYTES) {
            return err("RESOURCE_LIMIT", "ARCHIVE_SIZE_LIMIT_EXCEEDED", "Archive exceeds the maximum payload size ceiling.");
          }
        }
      }

      if (Array.isArray(req.recipients)) {
        if (req.recipients.length > MAX_RECIPIENT_SLOTS) {
          return err("MALFORMED_ENVELOPE", "TOO_MANY_RECIPIENTS", "Envelope supports at most 16 recipient slots.");
        }
        for (let i = 0; i < req.recipients.length; i++) {
          const rec = req.recipients[i];
          if (rec && typeof rec === "object" && rec.type === "x25519") {
            if (!isUint8Array(rec.publicKey)) {
              return err("INVALID_KEY", "INVALID_X25519_PUBLIC_KEY", "Recipient X25519 public key is invalid or non-canonical.");
            }
            if (isSharedBuffer(rec.publicKey)) return sharedInputErr();
            if (rec.publicKey.byteLength > MAX_RAW_KEY_INPUT_BYTES) {
              return err("INVALID_KEY", "INVALID_X25519_PUBLIC_KEY", "Recipient X25519 public key is invalid or non-canonical.");
            }
          }
        }
      }

      const kdfHint = peekSealRequestKdfHint(req);
      const defaultTimeout = computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, kdfHint);
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, Uint8Array>({
        domain: "crypto",
        expectedOp: "sealEnvelope",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => {
          const payloadCopy =
            req.payload !== undefined
              ? snapshotUint8Array(req.payload, transfers, snapshots)
              : undefined;
          const archiveCopies =
            req.archiveEntries !== undefined
              ? req.archiveEntries.map((entry) => ({
                  filename: entry.filename,
                  mimeType: entry.mimeType,
                  bytes: snapshotUint8Array(entry.bytes, transfers, snapshots),
                }))
              : undefined;
          const recipientCopies: RecipientSpec[] = Array.isArray(req.recipients)
            ? req.recipients.map((rec): RecipientSpec => {
                if (rec && typeof rec === "object" && rec.type === "x25519") {
                  return {
                    type: "x25519",
                    publicKey: snapshotUint8Array(rec.publicKey, transfers, snapshots),
                  };
                }
                if (rec && typeof rec === "object" && rec.type === "password") {
                  return {
                    type: "password",
                    password: rec.password,
                    ...(rec.preset !== undefined ? { preset: rec.preset } : {}),
                    ...(rec.params !== undefined
                      ? {
                          params:
                            rec.params !== null && typeof rec.params === "object"
                              ? {
                                  memoryKiB: rec.params.memoryKiB,
                                  iterations: rec.params.iterations,
                                  parallelism: rec.params.parallelism,
                                }
                              : rec.params,
                        }
                      : {}),
                  };
                }
                return rec;
              })
            : (req.recipients as unknown as RecipientSpec[]);

          const clonedReq: SealRequest = {
            kind: req.kind,
            recipients: recipientCopies,
            ...(payloadCopy !== undefined ? { payload: payloadCopy } : {}),
            ...(archiveCopies !== undefined ? { archiveEntries: archiveCopies } : {}),
            ...(req.filename !== undefined ? { filename: req.filename } : {}),
            ...(req.mimeType !== undefined ? { mimeType: req.mimeType } : {}),
            ...(req.aead !== undefined ? { aead: req.aead } : {}),
            ...(req.padding !== undefined ? { padding: req.padding } : {}),
            ...(req.chunkSizeExp !== undefined ? { chunkSizeExp: req.chunkSizeExp } : {}),
          };
          return { op: "sealEnvelope", req: clonedReq };
        },
        validateValue: validateBytesReply,
      });
    },

    async sealDeniable(
      req: SealDeniableRequest,
      opts?: WorkerCallOptions,
    ): Promise<Result<SealedDeniableEnvelope>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (req === null || typeof req !== "object") {
        return err("MALFORMED_ENVELOPE", "INVALID_SEAL_REQUEST", "Seal request must be an object.");
      }

      const primaryCheck = validateDeniableCompartmentInputs(req.primary, "Primary");
      if (!primaryCheck.ok) return primaryCheck;
      if (req.decoy !== undefined) {
        const decoyCheck = validateDeniableCompartmentInputs(req.decoy, "Decoy");
        if (!decoyCheck.ok) return decoyCheck;
      }

      const { hint, maxTimeoutMs } = peekSealDeniableKdfHint(req);
      const defaultTimeout = computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, hint);
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, maxTimeoutMs);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, SealedDeniableEnvelope>({
        domain: "crypto",
        expectedOp: "sealDeniable",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => {
          const primaryCopy = cloneDeniableCompartment(req.primary, transfers, snapshots);
          const decoyCopy =
            req.decoy !== undefined
              ? cloneDeniableCompartment(req.decoy, transfers, snapshots)
              : undefined;
          const clonedReq: SealDeniableRequest = {
            primary: primaryCopy,
            ...(decoyCopy !== undefined ? { decoy: decoyCopy } : {}),
            ...(req.aead !== undefined ? { aead: req.aead } : {}),
            ...(req.kdfPreset !== undefined ? { kdfPreset: req.kdfPreset } : {}),
            ...(req.kdfParams !== undefined
              ? {
                  kdfParams:
                    req.kdfParams !== null && typeof req.kdfParams === "object"
                      ? {
                          memoryKiB: req.kdfParams.memoryKiB,
                          iterations: req.kdfParams.iterations,
                          parallelism: req.kdfParams.parallelism,
                        }
                      : req.kdfParams,
                }
              : {}),
            ...(req.chunkSizeExp !== undefined ? { chunkSizeExp: req.chunkSizeExp } : {}),
            ...(req.minSlotCapacityBytes !== undefined
              ? { minSlotCapacityBytes: req.minSlotCapacityBytes }
              : {}),
            ...(req.nowMs !== undefined ? { nowMs: req.nowMs } : {}),
          };
          return { op: "sealDeniable", req: clonedReq };
        },
        validateValue: validateSealedDeniableReply,
      });
    },

    async openEnvelope(
      bytes: Uint8Array,
      cred: UnlockCredential,
      opts?: OpenEnvelopeWorkerOptions,
    ): Promise<Result<OpenedEnvelope>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(bytes)) {
        return err("UNSUPPORTED_FORMAT", "INVALID_INPUT_BUFFER", "Envelope input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(bytes)) return sharedInputErr();
      if (bytes.byteLength > MAX_ENVELOPE_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "ENVELOPE_FILE_SIZE_EXCEEDED", "Envelope exceeds the maximum allowed file size ceiling.");
      }
      if (cred === null || typeof cred !== "object") {
        return err("INVALID_KEY", "INVALID_CREDENTIAL", "Unlock credential is missing or invalid.");
      }
      if (cred.type === "x25519") {
        if (!isUint8Array(cred.privateKey)) {
          return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "X25519 private key must be 32 non-zero bytes.");
        }
        if (isSharedBuffer(cred.privateKey)) return sharedInputErr();
        if (cred.privateKey.byteLength > MAX_RAW_KEY_INPUT_BYTES) {
          return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "X25519 private key must be 32 non-zero bytes.");
        }
      }

      const expectedEnvelopeVersion: 1 | 2 | undefined =
        bytes.byteLength >= 5 &&
        bytes[0] === GENV_MAGIC[0] &&
        bytes[1] === GENV_MAGIC[1] &&
        bytes[2] === GENV_MAGIC[2] &&
        bytes[3] === GENV_MAGIC[3]
          ? bytes[4] === GENV_V2_VERSION
            ? 2
            : bytes[4] === GENV_VERSION
              ? 1
              : undefined
          : undefined;
      const kdfHint = cred.type === "password" ? peekEnvelopeKdfHint(bytes) : undefined;
      const defaultTimeout = computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, kdfHint);
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      const jobId = `open-${++nextJobSeq}`;

      return runJob<CryptoWorkerJobRequest, OpenedEnvelope>({
        domain: "crypto",
        expectedOp: "openEnvelope",
        timeoutMs: timeoutRes.value,
        opts,
        jobId,
        policyHooks: opts?.policyHooks,
        ...(expectedEnvelopeVersion !== undefined ? { expectedEnvelopeVersion } : {}),
        buildRequest: (transfers, snapshots) => {
          const bytesCopy = snapshotUint8Array(bytes, transfers, snapshots);
          const credCopy: UnlockCredential =
            cred.type === "x25519"
              ? {
                  type: "x25519",
                  privateKey: snapshotUint8Array(cred.privateKey, transfers, snapshots),
                }
              : { type: "password", password: cred.password };
          return { op: "openEnvelope", bytes: bytesCopy, cred: credCopy, jobId };
        },
        validateValue: validateOpenedEnvelopeReply,
      });
    },

    async inspectEnvelope(
      bytes: Uint8Array,
      opts?: WorkerCallOptions,
    ): Promise<Result<EnvelopeInspection>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(bytes)) {
        return err("UNSUPPORTED_FORMAT", "INVALID_INPUT_BUFFER", "Envelope input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(bytes)) return sharedInputErr();
      if (bytes.byteLength > MAX_ENVELOPE_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "ENVELOPE_FILE_SIZE_EXCEEDED", "Envelope exceeds the maximum allowed file size ceiling.");
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        CRYPTO_BASE_TIMEOUT_MS,
        CRYPTO_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, EnvelopeInspection>({
        domain: "crypto",
        expectedOp: "inspectEnvelope",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "inspectEnvelope",
          bytes: snapshotUint8Array(bytes, transfers, snapshots),
        }),
        validateValue: validateEnvelopeInspectionReply,
      });
    },

    async exportKeyBackup(
      privateKey: Uint8Array,
      password: string,
      preset?: Argon2Preset,
      opts?: WorkerCallOptions,
    ): Promise<Result<Uint8Array>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(privateKey)) {
        return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "Private key must be 32 non-zero bytes.");
      }
      if (isSharedBuffer(privateKey)) return sharedInputErr();
      if (privateKey.byteLength > MAX_RAW_KEY_INPUT_BYTES) {
        return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "Private key must be 32 non-zero bytes.");
      }

      const defaultTimeout = computeCryptoTimeoutMs(
        CRYPTO_BASE_TIMEOUT_MS,
        resolvePresetHint(preset),
      );
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, Uint8Array>({
        domain: "crypto",
        expectedOp: "exportKeyBackup",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "exportKeyBackup",
          privateKey: snapshotUint8Array(privateKey, transfers, snapshots),
          password,
          ...(preset !== undefined ? { preset } : {}),
        }),
        validateValue: validateKeyBackupBytesReply,
      });
    },

    async importKeyBackup(
      backupBytes: Uint8Array,
      password: string,
      opts?: WorkerCallOptions,
    ): Promise<Result<KeyPair>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(backupBytes)) {
        return err("UNSUPPORTED_FORMAT", "INVALID_INPUT_BUFFER", "Backup input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(backupBytes)) return sharedInputErr();
      if (backupBytes.byteLength > MAX_KEY_BACKUP_INPUT_BYTES) {
        return err("RESOURCE_LIMIT", "ENVELOPE_FILE_SIZE_EXCEEDED", "Key backup exceeds maximum allowed input size.");
      }

      const kdfHint = peekKeyBackupKdfHint(backupBytes);
      const defaultTimeout = computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, kdfHint);
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, KeyPair>({
        domain: "crypto",
        expectedOp: "importKeyBackup",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "importKeyBackup",
          backupBytes: snapshotUint8Array(backupBytes, transfers, snapshots),
          password,
        }),
        validateValue: validateKeyPairReply,
      });
    },

    async inspectGhostPay(
      bytes: Uint8Array,
      opts?: { pinnedSigner?: string; passphrase?: string } & WorkerCallOptions,
    ): Promise<Result<GhostPayInspection>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(bytes)) {
        return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "GhostPay artifact must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(bytes)) return sharedInputErr();
      if (bytes.byteLength > MAX_GHOSTPAY_ARTIFACT_BYTES) {
        return err("RESOURCE_LIMIT", "ARTIFACT_TOO_LARGE", "GhostPay artifact exceeds the 64 KiB maximum size.");
      }

      const defaultTimeout = computeCryptoTimeoutMs(
        CRYPTO_BASE_TIMEOUT_MS,
        opts?.passphrase !== undefined ? { scryptN: GHOSTPAY_MAX_SCRYPT_N } : undefined,
      );
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerJobRequest, GhostPayInspection>({
        domain: "crypto",
        expectedOp: "inspectGhostPay",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "inspectGhostPay",
          bytes: snapshotUint8Array(bytes, transfers, snapshots),
          ...(opts?.pinnedSigner !== undefined ? { pinnedSigner: opts.pinnedSigner } : {}),
          ...(opts?.passphrase !== undefined ? { passphrase: opts.passphrase } : {}),
        }),
        validateValue: validateGhostPayReply,
      });
    },

    async inspectPngCarrier(
      pngBytes: Uint8Array,
      opts?: WorkerCallOptions,
    ): Promise<Result<PngCarrierInspection>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(pngBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "PNG input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(pngBytes)) return sharedInputErr();
      if (pngBytes.byteLength > APP_PNG_LIMITS.maxFileBytes) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "PNG file exceeds the maximum allowed size.");
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        PNG_INSPECT_DEFAULT_TIMEOUT_MS,
        PNG_INSPECT_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, PngCarrierInspection>({
        domain: "stego",
        expectedOp: "inspectPngCarrier",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "inspectPngCarrier",
          pngBytes: snapshotUint8Array(pngBytes, transfers, snapshots),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validatePngCarrierInspectionReply,
      });
    },

    async embedInPng(
      pngBytes: Uint8Array,
      envelopeBytes: Uint8Array,
      embedOpts?: StegoEmbedOptions,
      opts?: WorkerCallOptions,
    ): Promise<Result<StegoEmbedResult>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(pngBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "PNG input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(pngBytes)) return sharedInputErr();
      if (pngBytes.byteLength > APP_PNG_LIMITS.maxFileBytes) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "PNG file exceeds the maximum allowed size.");
      }
      if (!isUint8Array(envelopeBytes)) {
        return err("MALFORMED_ENVELOPE", "INVALID_ENVELOPE_BUFFER", "Envelope input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(envelopeBytes)) return sharedInputErr();
      if (envelopeBytes.byteLength > MAX_ENVELOPE_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "ENVELOPE_FILE_SIZE_EXCEEDED", "Envelope exceeds the maximum allowed file size ceiling.");
      }

      if (embedOpts !== undefined && embedOpts !== null && typeof embedOpts === "object") {
        const chunks = embedOpts.ancillaryChunks;
        if (chunks !== undefined) {
          if (isSharedArrayBufferBacking(chunks)) {
            return sharedInputErr();
          }
          if (!Array.isArray(chunks)) {
            return err(
              "MALFORMED_CARRIER",
              "INVALID_ANCILLARY_CHUNKS",
              "PNG ancillary chunks must be an array.",
            );
          }
          if (chunks.length > APP_PNG_LIMITS.maxChunks - 3) {
            return err(
              "RESOURCE_LIMIT",
              "TOO_MANY_CHUNKS",
              "Ancillary chunk count exceeds PNG chunk limit.",
            );
          }
          let ancillaryTotalBytes = 0;
          for (let i = 0; i < chunks.length; i++) {
            const ch = chunks[i];
            if (isSharedArrayBufferBacking(ch)) {
              return sharedInputErr();
            }
            if (ch === null || typeof ch !== "object" || Array.isArray(ch)) {
              return err(
                "MALFORMED_CARRIER",
                "INVALID_ANCILLARY_CHUNK",
                "Ancillary chunk entry must be an object.",
              );
            }
            if (isSharedArrayBufferBacking(ch.type) || isSharedArrayBufferBacking(ch.data)) {
              return sharedInputErr();
            }
            if (!isUint8Array(ch.data)) {
              return err(
                "UNSUPPORTED_FORMAT",
                "NOT_BYTES",
                "Ancillary chunk data must be a non-shared Uint8Array.",
              );
            }
            if (isSharedBuffer(ch.data)) return sharedInputErr();
            ancillaryTotalBytes += 12 + ch.data.byteLength;
            if (ancillaryTotalBytes > APP_PNG_LIMITS.maxFileBytes) {
              return err(
                "RESOURCE_LIMIT",
                "FILE_TOO_LARGE",
                "Ancillary chunk bytes exceed PNG file size limit.",
              );
            }
          }
        }
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        PNG_EMBED_DEFAULT_TIMEOUT_MS,
        PNG_EMBED_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, StegoEmbedResult>({
        domain: "stego",
        expectedOp: "embedInPng",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "embedInPng",
          pngBytes: snapshotUint8Array(pngBytes, transfers, snapshots),
          envelopeBytes: snapshotUint8Array(envelopeBytes, transfers, snapshots),
          ...(embedOpts !== undefined
            ? { embedOpts: cloneStegoEmbedOptions(embedOpts, transfers, snapshots) }
            : {}),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validateStegoEmbedReply,
      });
    },

    async extractFromPng(
      pngBytes: Uint8Array,
      extractOpts?: StegoExtractOptions,
      opts?: WorkerCallOptions,
    ): Promise<Result<StegoExtractResult>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(pngBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "PNG input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(pngBytes)) return sharedInputErr();
      if (pngBytes.byteLength > APP_PNG_LIMITS.maxFileBytes) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "PNG file exceeds the maximum allowed size.");
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        PNG_EXTRACT_DEFAULT_TIMEOUT_MS,
        PNG_EXTRACT_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, StegoExtractResult>({
        domain: "stego",
        expectedOp: "extractFromPng",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "extractFromPng",
          pngBytes: snapshotUint8Array(pngBytes, transfers, snapshots),
          ...(extractOpts !== undefined ? { extractOpts } : {}),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validateStegoExtractReply,
      });
    },

    async inspectCarrier(
      carrierBytes: Uint8Array,
      opts?: WorkerCallOptions,
    ): Promise<Result<CarrierInspection>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(carrierBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Carrier input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(carrierBytes)) return sharedInputErr();
      if (carrierBytes.byteLength > MAX_CARRIER_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "Carrier file exceeds the maximum allowed size.");
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        CARRIER_INSPECT_DEFAULT_TIMEOUT_MS,
        CARRIER_INSPECT_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, CarrierInspection>({
        domain: "stego",
        expectedOp: "inspectCarrier",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "inspectCarrier",
          carrierBytes: snapshotUint8Array(carrierBytes, transfers, snapshots),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validateCarrierInspectionReply,
      });
    },

    async embedCarrier(
      sourceBytes: Uint8Array,
      envelopeBytes: Uint8Array,
      options: CarrierExportOptions,
      opts?: WorkerCallOptions,
    ): Promise<Result<CarrierEmbedResult>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(sourceBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Carrier input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(sourceBytes)) return sharedInputErr();
      if (sourceBytes.byteLength > MAX_CARRIER_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "Carrier file exceeds the maximum allowed size.");
      }
      if (!isUint8Array(envelopeBytes)) {
        return err("MALFORMED_ENVELOPE", "INVALID_ENVELOPE_BUFFER", "Envelope input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(envelopeBytes)) return sharedInputErr();
      if (envelopeBytes.byteLength > MAX_ENVELOPE_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "ENVELOPE_FILE_SIZE_EXCEEDED", "Envelope exceeds the maximum allowed file size ceiling.");
      }
      if (options === null || typeof options !== "object" || !isQualifiedCarrierFormat(options.format)) {
        return err(
          "UNSUPPORTED_FORMAT",
          "UNSUPPORTED_CARRIER_FORMAT",
          "Target carrier format must be png, bmp, or jpeg.",
        );
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        CARRIER_EMBED_DEFAULT_TIMEOUT_MS,
        CARRIER_EMBED_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, CarrierEmbedResult>({
        domain: "stego",
        expectedOp: "embedCarrier",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "embedCarrier",
          sourceBytes: snapshotUint8Array(sourceBytes, transfers, snapshots),
          envelopeBytes: snapshotUint8Array(envelopeBytes, transfers, snapshots),
          options: cloneCarrierExportOptions(options),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validateCarrierEmbedReply,
      });
    },

    async extractCarrier(
      carrierBytes: Uint8Array,
      extractOpts?: { readonly placementKey?: string },
      opts?: WorkerCallOptions,
    ): Promise<Result<CarrierExtractResult>> {
      if (opts?.signal?.aborted) return cancelledErr();
      if (!isUint8Array(carrierBytes)) {
        return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Carrier input must be a non-shared Uint8Array.");
      }
      if (isSharedBuffer(carrierBytes)) return sharedInputErr();
      if (carrierBytes.byteLength > MAX_CARRIER_FILE_BYTES) {
        return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "Carrier file exceeds the maximum allowed size.");
      }

      const timeoutRes = resolveTimeoutMs(
        opts?.timeoutMs,
        CARRIER_EXTRACT_DEFAULT_TIMEOUT_MS,
        CARRIER_EXTRACT_MAX_TIMEOUT_MS,
      );
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<StegoWorkerRequest, CarrierExtractResult>({
        domain: "stego",
        expectedOp: "extractCarrier",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => ({
          op: "extractCarrier",
          carrierBytes: snapshotUint8Array(carrierBytes, transfers, snapshots),
          ...(extractOpts?.placementKey !== undefined
            ? { placementKey: extractOpts.placementKey }
            : {}),
          maxDurationMs: timeoutRes.value,
        }),
        validateValue: validateCarrierExtractReply,
      });
    },
  };
}

/** Default singleton worker client for application views. */
export const workerClient: GhostEnvelopeWorkerClient = createWorkerClient();
