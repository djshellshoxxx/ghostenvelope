/**
 * Browser Web Worker orchestration client implementing the frozen
 * `GhostEnvelopeWorkerClient` contract (docs/ARCHITECTURE.md §4 & §5).
 *
 * Lifecycle & security invariants (GE05-B rigor):
 * - Single active job per independent domain slot (`crypto` and `stego`).
 * - Concurrent job in an occupied domain returns `RESOURCE_LIMIT` / `JOB_BUSY`
 *   immediately WITHOUT copying input buffers or constructing a worker.
 * - Rejects cross-realm `SharedArrayBuffer` inputs BEFORE copying.
 * - Snapshots only bounded input views into fresh `Uint8Array<ArrayBuffer>`
 *   copies and transfers them cleanly; caller buffers remain untouched.
 * - Enforces `AbortSignal` (`CANCELLED`), KDF-scaled / domain timeouts
 *   (`WORKER_TIMEOUT`), and overdue-reply rejection.
 * - Terminates the worker, detaches handlers, clears timers, wipes untransferred
 *   snapshots, and releases the domain slot on EVERY exit path.
 * - Sanitizes and rebuilds all worker replies, dropping extra fields and
 *   arbitrary exception text.
 */

import {
  APP_PNG_LIMITS,
  ARGON2_BOUNDS,
  ARGON2_PRESETS,
  GEKB_MAGIC,
  GEKB_V1_BYTES,
  GEKB_VERSION,
  GENV_HEADER_BASE_BYTES,
  GENV_MAGIC,
  GENV_VERSION,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ARCHIVE_FILES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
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
import type {
  ArchiveFileEntry,
  EnvelopeInspection,
  OpenedEnvelope,
  RecipientSpec,
  SealRequest,
  UnlockCredential,
} from "../envelope/index.js";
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
import {
  CRYPTO_BASE_TIMEOUT_MS,
  CRYPTO_MAX_TIMEOUT_MS,
  PNG_EMBED_DEFAULT_TIMEOUT_MS,
  PNG_EMBED_MAX_TIMEOUT_MS,
  PNG_EXTRACT_DEFAULT_TIMEOUT_MS,
  PNG_EXTRACT_MAX_TIMEOUT_MS,
  PNG_INSPECT_DEFAULT_TIMEOUT_MS,
  PNG_INSPECT_MAX_TIMEOUT_MS,
  computeCryptoTimeoutMs,
  safeWipeBytes,
  sanitizeProgressEvent,
  sanitizeWorkerError,
  type CryptoKdfTimeoutHint,
  type CryptoWorkerEvent,
  type CryptoWorkerOp,
  type CryptoWorkerRequest,
  type StegoWorkerEvent,
  type StegoWorkerOp,
  type StegoWorkerRequest,
  type WorkerMessageScope,
} from "./protocol.js";
import { handleCryptoWorkerMessage } from "./crypto-worker.js";
import { handleStegoWorkerMessage } from "./stego-worker.js";

// --- Frozen Worker Client Contract (docs/ARCHITECTURE.md §4) ---

export interface WorkerCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly onProgress?: (percent: number, stage: string) => void;
}

export interface GhostEnvelopeWorkerClient {
  sealEnvelope(req: SealRequest, opts?: WorkerCallOptions): Promise<Result<Uint8Array>>;
  openEnvelope(
    bytes: Uint8Array,
    cred: UnlockCredential,
    opts?: WorkerCallOptions,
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
const MAX_GHOSTPAY_ARTIFACT_BYTES = 65_536;
const MAX_KEY_BACKUP_INPUT_BYTES = 65_536;
const MAX_RAW_KEY_INPUT_BYTES = 1_024;
const GHOSTPAY_MAX_SCRYPT_N = 131_072;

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

/** O(1) header peek for valid GENV v1 Argon2id KDF cost (never parses chunks). */
function peekEnvelopeKdfHint(bytes: Uint8Array): CryptoKdfTimeoutHint | undefined {
  if (
    bytes.byteLength < GENV_HEADER_BASE_BYTES ||
    bytes[0] !== GENV_MAGIC[0] ||
    bytes[1] !== GENV_MAGIC[1] ||
    bytes[2] !== GENV_MAGIC[2] ||
    bytes[3] !== GENV_MAGIC[3] ||
    bytes[4] !== GENV_VERSION
  ) {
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

function resolvePresetHint(preset: Argon2Preset | undefined): CryptoKdfTimeoutHint {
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

function validateBytesReply(value: unknown): Uint8Array | null {
  return isOwnedNonSharedBytes(value) ? value : null;
}

function validateKeyBackupBytesReply(value: unknown): Uint8Array | null {
  return isOwnedNonSharedBytes(value) && value.byteLength === GEKB_V1_BYTES ? value : null;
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

  return archiveEntries !== undefined
    ? {
        kind: v["kind"],
        payload: v["payload"],
        archiveEntries,
        filename: v["filename"],
        mimeType: v["mimeType"],
        aead: v["aead"],
        padded: v["padded"],
        authenticated: true,
      }
    : {
        kind: v["kind"],
        payload: v["payload"],
        filename: v["filename"],
        mimeType: v["mimeType"],
        aead: v["aead"],
        padded: v["padded"],
        authenticated: true,
      };
}

function validateEnvelopeInspectionReply(value: unknown): EnvelopeInspection | null {
  if (value === null || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (
    v["version"] !== 1 ||
    !isValidAeadSuite(v["aead"]) ||
    typeof v["padded"] !== "boolean" ||
    !isSafePosInt(v["chunkSizeBytes"]) ||
    !isSafePosInt(v["chunkCount"]) ||
    !isSafePosInt(v["totalBytes"]) ||
    !isSafePosInt(v["headerBytes"]) ||
    typeof v["hasPasswordSlot"] !== "boolean" ||
    !isSafeNonNegInt(v["recipientKeySlotCount"]) ||
    v["recipientKeySlotCount"] > MAX_RECIPIENT_SLOTS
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

  function runJob<TReq extends CryptoWorkerRequest | StegoWorkerRequest, TOut>(params: {
    readonly domain: WorkerDomain;
    readonly expectedOp: CryptoWorkerOp | StegoWorkerOp;
    readonly timeoutMs: number;
    readonly opts?: WorkerCallOptions;
    readonly buildRequest: (
      transfers: ArrayBuffer[],
      snapshots: Uint8Array[],
    ) => TReq;
    readonly validateValue: (value: unknown) => TOut | null;
  }): Promise<Result<TOut>> {
    const { domain, expectedOp, timeoutMs, opts, buildRequest, validateValue } = params;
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
      let timer: ReturnType<typeof setTimeout> | undefined;
      let bootTimer: ReturnType<typeof setTimeout> | undefined;
      let settled = false;
      const snapshots: Uint8Array[] = [];

      const clearBootTimer = (): void => {
        if (bootTimer !== undefined) {
          clearTimeout(bootTimer);
          bootTimer = undefined;
        }
      };

      const finish = (result: Result<TOut>): void => {
        if (settled) return;
        settled = true;
        clearBootTimer();
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        opts?.signal?.removeEventListener("abort", onAbort);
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
        safeWipeBytes(...snapshots);
        activeSlots[domain] = false;
        resolve(result);
      };

      const onAbort = (): void => finish(cancelledErr<TOut>());
      const expired = (): boolean => performance.now() - started >= timeoutMs;

      opts?.signal?.addEventListener("abort", onAbort, { once: true });
      if (opts?.signal?.aborted) {
        onAbort();
        return;
      }

      const allowOfflineFallback =
        factories?.allowOfflineStartupFallback ?? customFactory === undefined;
      const browserOffline =
        typeof navigator !== "undefined" && navigator.onLine === false;

      const wipeUntrustedReplyBuffers = (value: unknown, depth = 0): void => {
        if (depth > 4 || value === null || typeof value !== "object") return;
        if (isUint8Array(value) && !isSharedBuffer(value)) {
          safeWipeBytes(value);
          return;
        }
        if (Array.isArray(value)) {
          for (let i = 0; i < Math.min(value.length, 64); i++) {
            wipeUntrustedReplyBuffers(value[i], depth + 1);
          }
          return;
        }
        for (const v of Object.values(value as Record<string, unknown>)) {
          wipeUntrustedReplyBuffers(v, depth + 1);
        }
      };

      let receivedAnyMessage = false;
      let usedOfflineFallback = false;

      const handleMessageData = (data: unknown): void => {
        receivedAnyMessage = true;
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
        };

        if (msg.kind === "ready") {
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
          finish(ok(validated));
          return;
        }

        wipeUntrustedReplyBuffers(data);
        finish(workerFailedErr<TOut>());
      };

      const runOfflineStartupFallback = (): void => {
        if (usedOfflineFallback || settled) return;
        usedOfflineFallback = true;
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

        const fallbackTransfers: ArrayBuffer[] = [];
        let fallbackRequest: TReq;
        try {
          fallbackRequest = buildRequest(fallbackTransfers, snapshots);
        } catch {
          finish(workerFailedErr<TOut>());
          return;
        }

        if (timer === undefined) {
          const rem = Math.max(0, timeoutMs - (performance.now() - started));
          timer = setTimeout(() => finish(timeoutErr<TOut>()), rem);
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
              postMessage: (msg) => handleMessageData(msg),
            };
            void handleCryptoWorkerMessage(fallbackRequest as CryptoWorkerRequest, scope);
          } else {
            const scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent> = {
              onmessage: null,
              postMessage: (msg) => handleMessageData(msg),
            };
            handleStegoWorkerMessage(fallbackRequest as StegoWorkerRequest, scope);
          }
        }, 0);
      };

      // When the browser is explicitly offline (e.g. Airplane mode / WebKit setOffline(true)),
      // avoid hanging on an uncached ES-module Worker script fetch and execute via the identical
      // bounded local worker handler immediately.
      if (allowOfflineFallback && browserOffline) {
        runOfflineStartupFallback();
        return;
      }

      const transfers: ArrayBuffer[] = [];
      let request: TReq;
      try {
        request = buildRequest(transfers, snapshots);
      } catch {
        finish(workerFailedErr<TOut>());
        return;
      }

      if (expired()) {
        finish(timeoutErr<TOut>());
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

      const remainingMs = Math.max(0, timeoutMs - (performance.now() - started));
      timer = setTimeout(() => finish(timeoutErr<TOut>()), remainingMs);

      if (allowOfflineFallback && remainingMs > 500) {
        // Watchdog for offline browsers where new Worker() hangs silently instead of firing onerror.
        bootTimer = setTimeout(() => {
          if (!settled && !receivedAnyMessage && !usedOfflineFallback) {
            runOfflineStartupFallback();
          }
        }, Math.min(2_500, remainingMs - 100));
      }

      try {
        if (transfers.length > 0) {
          worker.postMessage(request, transfers);
        } else {
          worker.postMessage(request);
        }
      } catch {
        finish(workerFailedErr<TOut>());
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
        if (req.payload.byteLength > HARD_MAX_PAYLOAD_BYTES) {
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
          if (totalArchiveBytes > HARD_MAX_PAYLOAD_BYTES) {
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

      return runJob<CryptoWorkerRequest, Uint8Array>({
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
                          params: {
                            memoryKiB: rec.params.memoryKiB,
                            iterations: rec.params.iterations,
                            parallelism: rec.params.parallelism,
                          },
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

    async openEnvelope(
      bytes: Uint8Array,
      cred: UnlockCredential,
      opts?: WorkerCallOptions,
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

      const kdfHint = cred.type === "password" ? peekEnvelopeKdfHint(bytes) : undefined;
      const defaultTimeout = computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, kdfHint);
      const timeoutRes = resolveTimeoutMs(opts?.timeoutMs, defaultTimeout, CRYPTO_MAX_TIMEOUT_MS);
      if (!timeoutRes.ok) return timeoutRes;

      return runJob<CryptoWorkerRequest, OpenedEnvelope>({
        domain: "crypto",
        expectedOp: "openEnvelope",
        timeoutMs: timeoutRes.value,
        opts,
        buildRequest: (transfers, snapshots) => {
          const bytesCopy = snapshotUint8Array(bytes, transfers, snapshots);
          const credCopy: UnlockCredential =
            cred.type === "x25519"
              ? {
                  type: "x25519",
                  privateKey: snapshotUint8Array(cred.privateKey, transfers, snapshots),
                }
              : { type: "password", password: cred.password };
          return { op: "openEnvelope", bytes: bytesCopy, cred: credCopy };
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

      return runJob<CryptoWorkerRequest, EnvelopeInspection>({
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

      return runJob<CryptoWorkerRequest, Uint8Array>({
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

      return runJob<CryptoWorkerRequest, KeyPair>({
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

      return runJob<CryptoWorkerRequest, GhostPayInspection>({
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
          ...(embedOpts !== undefined ? { embedOpts } : {}),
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
  };
}

/** Default singleton worker client for application views. */
export const workerClient: GhostEnvelopeWorkerClient = createWorkerClient();
