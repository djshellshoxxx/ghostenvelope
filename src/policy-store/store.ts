/**
 * Isolated GhostEnvelope v2 Local Policy & Device Key Store
 * (`docs/EXPIRATION_POLICY.md` §§4–6, `docs/ARCHITECTURE.md` §1 #4 & §3.1).
 *
 * SECURITY & ISOLATION BOUNDARY:
 * - SOLE module in the codebase permitted to touch `localStorage` and
 *   `window.addEventListener("storage", ...)`.
 * - Zero plaintext storage: stores ONLY opaque 128-bit hex policy IDs,
 *   numeric counters/timestamps, booleans, and opt-in 32-byte random DWKs.
 * - Zero Secure-Context-only APIs (works on HTTP-only `http://*.i2p/`).
 * - Zero writes for default portable `never` or `timestamp-only` envelopes.
 */

import {
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import {
  DEFAULT_LEASE_SETTLE_WINDOW_MS,
  DEVICE_KEY_BYTES,
  MAX_LEASE_SETTLE_WINDOW_MS,
  POLICY_HWM_STORAGE_KEY,
  POLICY_STORAGE_PREFIX,
  ZERO_POLICY_ID_HEX,
  buildCasClaimRecord,
  buildOpenedPolicySummary,
  buildPortableRevocationTombstone,
  buildRevokedPolicyRecord,
  bytesToLowerHex,
  createBaselineLedgerRecord,
  createInitialStoredRecord,
  evaluateCasVerification,
  evaluateEffectiveClock,
  evaluatePreClaimPolicy,
  isNonZeroPolicyIdHex,
  isTimestampExpired,
  isValidLeaseTabId,
  lowerHexToBytes,
  parseHighWaterClockRecord,
  parsePolicyIdFromStorageKey,
  parseStoredPolicyRecord,
  policyStorageKey,
  resolveEffectiveExpiryMs,
  serializeHighWaterClockRecord,
  serializeStoredPolicyRecord,
  validateAuthenticatedEnvelopePolicy,
  type AuthenticatedEnvelopePolicy,
  type CasForeignEventSample,
  type DeviceKeyLookupResult,
  type EnvelopePolicyHooks,
  type PolicyClaimResult,
  type StoredPolicyRecord,
} from "../policy/index.js";

// --- Injectable Storage & Event Interfaces ---

export interface StorageLike {
  readonly length: number;
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  key(index: number): string | null;
}

export interface StorageEventLike {
  readonly key: string | null;
  readonly newValue: string | null;
  readonly oldValue?: string | null;
  readonly storageArea?: unknown;
}

export type StorageEventListener = (event: StorageEventLike) => void;

export interface StorageEventSource {
  addEventListener(type: "storage", listener: StorageEventListener): void;
  removeEventListener(type: "storage", listener: StorageEventListener): void;
}

// --- Public Store Contracts ---

export interface SealedPolicyRegistration {
  readonly policyIdHex: string;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
  /** Required 32-byte DWK when `isDeviceBound === true`; must be omitted otherwise. */
  readonly deviceKey?: Uint8Array;
}

/** Safe non-secret metadata for UI policy management — NEVER exposes `deviceKeyHex`. */
export interface ManagedPolicySummary {
  readonly policyIdHex: string;
  readonly storageScope: "session-ram" | "persistent-local";
  readonly mode: "ledger" | "device-bound";
  readonly hasDeviceKey: boolean;
  readonly usedCount: number;
  readonly maxCount: number;
  readonly remainingCount: number | null;
  readonly expiresAtMs: number;
  readonly revoked: boolean;
  readonly expireOnSessionEnd: boolean;
  readonly updatedAtMs: number;
}

/** Non-secret diagnostic summary of `ge_policy_v1:*` localStorage health (`SEC-05`). */
export interface PolicyStorageHealth {
  readonly validCount: number;
  readonly corruptedRecordCount: number;
  readonly corruptedHwm: boolean;
  readonly totalPrefixedKeys: number;
}

export interface PolicyStoreChangeEvent {
  readonly kind: "updated" | "removed" | "cleared" | "hwm" | "corrupted";
  readonly policyIdHex: string | null;
  readonly source: "local" | "remote";
  readonly revoked?: boolean;
  readonly exhausted?: boolean;
  readonly deviceKeyDeleted?: boolean;
}

export type PolicyStoreChangeListener = (event: PolicyStoreChangeEvent) => void;

export interface LocalPolicyManagerOptions {
  /** Injectable storage backend; defaults to browser `globalThis.localStorage`. Pass `null` to simulate unavailable storage. */
  readonly storage?: StorageLike | null;
  /** Injectable cross-tab `storage` event source; defaults to browser `window`. Pass `null` to disable. */
  readonly eventSource?: StorageEventSource | null;
  /** Injectable wall-clock provider returning epoch ms (defaults to `Date.now`). */
  readonly nowMs?: () => number;
  /** Async lease-settle window in milliseconds (default `50`; configurable to `0` in tests). */
  readonly settleWindowMs?: number;
  /** Injectable ephemeral tab identifier (defaults to 16 CSPRNG bytes as 32 lowercase hex chars). */
  readonly tabId?: string;
  /** Injectable async delay helper for deterministic concurrency testing. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Optional pre-existing volatile single-tab RAM vault. */
  readonly volatileVault?: VolatileSessionPolicyVault;
}

// --- Static Safe Error Messages ---

const MSG_STORAGE_UNAVAILABLE =
  "Local browser storage is unavailable. Opt-in persistent policies require writable local storage.";
const MSG_STORAGE_QUOTA =
  "Local browser storage quota was exceeded while updating policy state.";
const MSG_POLICY_CORRUPTED =
  "Local policy storage record is corrupted and cannot be trusted.";
const MSG_KEY_MISSING =
  "The local device key for this envelope is missing or has been deleted.";
const MSG_REVOKED = "This envelope has been revoked in this browser profile.";
const MSG_EXPIRED = "This envelope has expired.";
const MSG_LIMIT_REACHED = "This envelope has reached its local extraction limit.";
const MSG_CONCURRENT_CONFLICT =
  "Another tab accessed this limited-extraction envelope concurrently. Extraction was blocked.";
const MSG_INVALID_CLOCK = "System clock returned an invalid timestamp.";

// --- Internal Helpers ---

function generateEphemeralTabId(): string {
  const cryptoObj = globalThis.crypto;
  if (typeof cryptoObj?.getRandomValues !== "function") {
    throw new Error("Cryptographically secure randomness (crypto.getRandomValues) is unavailable.");
  }
  const bytes = new Uint8Array(16);
  try {
    cryptoObj.getRandomValues(bytes);
    return bytesToLowerHex(bytes);
  } finally {
    bytes.fill(0);
  }
}

function isQuotaExceededError(error: unknown): boolean {
  if (error === null || typeof error !== "object") return false;
  const candidate = error as { readonly name?: unknown; readonly code?: unknown };
  return (
    candidate.name === "QuotaExceededError" ||
    candidate.name === "NS_ERROR_DOM_QUOTA_REACHED" ||
    candidate.code === 22 ||
    candidate.code === 1014
  );
}

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function resolveDefaultBrowserStorage(): StorageLike | null {
  try {
    if (typeof globalThis === "undefined") return null;
    const candidate = globalThis.localStorage;
    if (
      candidate !== undefined &&
      candidate !== null &&
      typeof candidate.getItem === "function" &&
      typeof candidate.setItem === "function" &&
      typeof candidate.removeItem === "function" &&
      typeof candidate.key === "function"
    ) {
      return candidate;
    }
    return null;
  } catch {
    return null;
  }
}

function createDefaultBrowserEventSource(
  getStorageArea: () => StorageLike | null,
): StorageEventSource | null {
  try {
    if (
      typeof window === "undefined" ||
      typeof window.addEventListener !== "function" ||
      typeof window.removeEventListener !== "function"
    ) {
      return null;
    }
    const wrappedListeners = new Map<StorageEventListener, (event: StorageEvent) => void>();
    return {
      addEventListener(type, listener): void {
        if (type !== "storage" || wrappedListeners.has(listener)) return;
        const handler = (event: StorageEvent): void => {
          const expectedArea = getStorageArea();
          if (
            expectedArea !== null &&
            event.storageArea !== null &&
            event.storageArea !== undefined &&
            event.storageArea !== expectedArea
          ) {
            return;
          }
          listener({
            key: event.key,
            newValue: event.newValue,
            oldValue: event.oldValue,
            storageArea: event.storageArea,
          });
        };
        wrappedListeners.set(listener, handler);
        window.addEventListener("storage", handler);
      },
      removeEventListener(type, listener): void {
        if (type !== "storage") return;
        const handler = wrappedListeners.get(listener);
        if (!handler) return;
        wrappedListeners.delete(listener);
        window.removeEventListener("storage", handler);
      },
    };
  } catch {
    return null;
  }
}

function storageFailure(
  reason: string,
  message: string,
): { readonly ok: false; readonly code: "STORAGE_UNAVAILABLE"; readonly reason: string; readonly message: string } {
  return { ok: false, code: "STORAGE_UNAVAILABLE", reason, message };
}

function expiredFailure(
  reason: string,
  message: string,
): { readonly ok: false; readonly code: "ENVELOPE_EXPIRED"; readonly reason: string; readonly message: string } {
  return { ok: false, code: "ENVELOPE_EXPIRED", reason, message };
}

// --- Volatile Single-Tab RAM Vault (`expireOnSessionEnd`) ---

interface VolatilePolicyEntry {
  readonly policyIdHex: string;
  deviceKey: Uint8Array | null;
  usedCount: number;
  readonly maxCount: number;
  readonly expiresAtMs: number;
  revoked: boolean;
  updatedAtMs: number;
}

export interface VolatilePolicyRegistration {
  readonly policyIdHex: string;
  readonly deviceKey: Uint8Array;
  readonly maxExtractions: number;
  readonly expiresAtMs: number;
  readonly nowMs?: number;
}

function isAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

/**
 * Strictly in-memory single-tab RAM vault for `expireOnSessionEnd` envelopes.
 *
 * - Performs ZERO `localStorage` reads or writes.
 * - Stores owned 32-byte `Uint8Array` copies of each DWK and zeros every byte
 *   with `.fill(0)` on revocation, expiry, exhaustion, or `.clear()`.
 */
export class VolatileSessionPolicyVault {
  private readonly entries = new Map<string, VolatilePolicyEntry>();
  private maxSeenUtcMs = 0;

  /** Highest UTC wall-clock timestamp seen by this volatile vault. */
  get highWaterMs(): number {
    return this.maxSeenUtcMs;
  }

  /** Number of entries currently tracked in volatile RAM. */
  get size(): number {
    return this.entries.size;
  }

  /** Check whether a policy ID is tracked in volatile RAM. */
  has(policyIdHex: string): boolean {
    return isNonZeroPolicyIdHex(policyIdHex) && this.entries.has(policyIdHex);
  }

  /** Check whether a live, non-revoked 32-byte DWK is currently held in volatile RAM. */
  hasActiveDeviceKey(policyIdHex: string): boolean {
    const entry = this.entries.get(policyIdHex);
    return entry !== undefined && !entry.revoked && entry.deviceKey !== null;
  }

  /** Register a session-only device-bound policy strictly in volatile RAM. */
  register(reg: VolatilePolicyRegistration): Result<void> {
    if (!isNonZeroPolicyIdHex(reg.policyIdHex)) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_POLICY_ID",
        "Policy identifier must be 32 non-zero lowercase hex characters.",
      );
    }
    if (
      !isUint8Array(reg.deviceKey) ||
      isSharedBuffer(reg.deviceKey) ||
      reg.deviceKey.byteLength !== DEVICE_KEY_BYTES ||
      isAllZeroBytes(reg.deviceKey)
    ) {
      return err(
        "INVALID_KEY",
        "INVALID_DEVICE_KEY",
        "Device wrapping key must be a non-shared, non-zero 32-byte Uint8Array.",
      );
    }
    if (
      typeof reg.maxExtractions !== "number" ||
      !Number.isSafeInteger(reg.maxExtractions) ||
      reg.maxExtractions < 0 ||
      reg.maxExtractions > MAX_EXTRACTION_LIMIT
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_MAX_EXTRACTIONS",
        "Maximum extraction count is out of bounds.",
      );
    }
    if (
      typeof reg.expiresAtMs !== "number" ||
      !Number.isSafeInteger(reg.expiresAtMs) ||
      reg.expiresAtMs < 0 ||
      reg.expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_EXPIRY_TIMESTAMP",
        "Expiration timestamp is out of bounds.",
      );
    }

    const clockRes = evaluateEffectiveClock(reg.nowMs ?? Date.now(), this.maxSeenUtcMs);
    if (!clockRes.ok) {
      return err("MALFORMED_ENVELOPE", "INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }
    this.maxSeenUtcMs = clockRes.value.effectiveNowMs;

    const prev = this.entries.get(reg.policyIdHex);
    if (prev?.deviceKey) {
      prev.deviceKey.fill(0);
      prev.deviceKey = null;
    }

    const keyCopy = new Uint8Array(DEVICE_KEY_BYTES);
    keyCopy.set(reg.deviceKey);

    this.entries.set(reg.policyIdHex, {
      policyIdHex: reg.policyIdHex,
      deviceKey: keyCopy,
      usedCount: 0,
      maxCount: reg.maxExtractions,
      expiresAtMs: reg.expiresAtMs,
      revoked: false,
      updatedAtMs: clockRes.value.effectiveNowMs,
    });
    return ok(undefined);
  }

  /**
   * Resolve a fresh copy of the 32-byte DWK from volatile RAM.
   * Wipes the stored DWK immediately if the entry has expired or exhausted.
   */
  resolveDeviceKey(policyIdHex: string, nowMs: number = Date.now()): DeviceKeyLookupResult {
    if (!isNonZeroPolicyIdHex(policyIdHex)) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }
    const entry = this.entries.get(policyIdHex);
    if (!entry) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    const clockRes = evaluateEffectiveClock(nowMs, this.maxSeenUtcMs);
    if (!clockRes.ok) {
      return expiredFailure("INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }

    if (entry.maxCount > 0 && entry.usedCount >= entry.maxCount) {
      this.wipeEntryKey(entry);
      entry.revoked = true;
      entry.updatedAtMs = clockRes.value.effectiveNowMs;
      return expiredFailure("EXTRACTION_LIMIT_REACHED", MSG_LIMIT_REACHED);
    }
    if (isTimestampExpired(entry.expiresAtMs, clockRes.value.effectiveNowMs)) {
      this.wipeEntryKey(entry);
      entry.revoked = true;
      entry.updatedAtMs = clockRes.value.effectiveNowMs;
      return expiredFailure("TIMESTAMP_EXPIRED", MSG_EXPIRED);
    }
    if (entry.revoked) {
      this.wipeEntryKey(entry);
      return expiredFailure("REVOKED_LOCALLY", MSG_REVOKED);
    }
    if (entry.deviceKey === null) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    const copy = new Uint8Array(DEVICE_KEY_BYTES);
    copy.set(entry.deviceKey);
    return { ok: true, deviceKey: copy };
  }

  /**
   * Evaluate and claim a `session-only` extraction strictly in volatile RAM.
   * Immediately wipes the 32-byte DWK on expiry or upon reaching `maxExtractions`.
   */
  claim(policy: AuthenticatedEnvelopePolicy, nowMs: number = Date.now()): PolicyClaimResult {
    const validPolicy = validateAuthenticatedEnvelopePolicy(policy);
    if (!validPolicy.ok) {
      return expiredFailure("INVALID_EXPIRATION_POLICY", "Envelope policy metadata is invalid.");
    }
    const entry = this.entries.get(policy.policyIdHex);
    if (!entry) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    const clockRes = evaluateEffectiveClock(nowMs, this.maxSeenUtcMs);
    if (!clockRes.ok) {
      return expiredFailure("INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }
    const effectiveNow = clockRes.value.effectiveNowMs;
    this.maxSeenUtcMs = effectiveNow;

    if (policy.maxExtractions > 0 && entry.usedCount >= policy.maxExtractions) {
      this.wipeEntryKey(entry);
      entry.revoked = true;
      entry.updatedAtMs = effectiveNow;
      return expiredFailure("EXTRACTION_LIMIT_REACHED", MSG_LIMIT_REACHED);
    }

    const effectiveExpiry =
      policy.expiresAtMs > 0 && entry.expiresAtMs > 0
        ? Math.min(policy.expiresAtMs, entry.expiresAtMs)
        : policy.expiresAtMs || entry.expiresAtMs;
    if (isTimestampExpired(effectiveExpiry, effectiveNow)) {
      this.wipeEntryKey(entry);
      entry.revoked = true;
      entry.updatedAtMs = effectiveNow;
      return expiredFailure("TIMESTAMP_EXPIRED", MSG_EXPIRED);
    }

    if (entry.revoked) {
      this.wipeEntryKey(entry);
      return expiredFailure("REVOKED_LOCALLY", MSG_REVOKED);
    }

    if (entry.deviceKey === null) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    if (policy.maxExtractions > 0) {
      entry.usedCount += 1;
      entry.updatedAtMs = effectiveNow;
      if (entry.usedCount >= policy.maxExtractions) {
        this.wipeEntryKey(entry);
        entry.revoked = true;
      }
    }

    return {
      ok: true,
      summary: buildOpenedPolicySummary(policy, entry.usedCount),
    };
  }

  /** Revoke a volatile session policy and immediately zero its 32-byte DWK. */
  revoke(policyIdHex: string, nowMs: number = Date.now()): boolean {
    const entry = this.entries.get(policyIdHex);
    if (!entry) return false;
    this.wipeEntryKey(entry);
    entry.revoked = true;
    if (Number.isFinite(nowMs) && nowMs >= 0 && nowMs <= MAX_EXPIRY_TIMESTAMP_MS) {
      const effectiveNow = Math.max(Math.trunc(nowMs), this.maxSeenUtcMs);
      this.maxSeenUtcMs = effectiveNow;
      entry.updatedAtMs = effectiveNow;
    }
    return true;
  }

  /** Delete a volatile session DWK and mark the entry revoked. */
  deleteDeviceKey(policyIdHex: string, nowMs: number = Date.now()): boolean {
    return this.revoke(policyIdHex, nowMs);
  }

  /** Remove an unpublished volatile session policy completely, immediately wiping its DWK. */
  remove(policyIdHex: string): boolean {
    const entry = this.entries.get(policyIdHex);
    if (!entry) return false;
    this.wipeEntryKey(entry);
    this.entries.delete(policyIdHex);
    return true;
  }

  /** Return safe non-secret metadata for UI display (never includes key material). */
  listMetadata(): ManagedPolicySummary[] {
    const out: ManagedPolicySummary[] = [];
    for (const entry of this.entries.values()) {
      out.push({
        policyIdHex: entry.policyIdHex,
        storageScope: "session-ram",
        mode: "device-bound",
        hasDeviceKey: entry.deviceKey !== null && !entry.revoked,
        usedCount: entry.usedCount,
        maxCount: entry.maxCount,
        remainingCount:
          entry.maxCount > 0 ? Math.max(0, entry.maxCount - entry.usedCount) : null,
        expiresAtMs: entry.expiresAtMs,
        revoked: entry.revoked,
        expireOnSessionEnd: true,
        updatedAtMs: entry.updatedAtMs,
      });
    }
    return out;
  }

  /**
   * Immediately zero every 32-byte `Uint8Array` DWK in volatile RAM with `.fill(0)`
   * and empty the vault (invoked by `Clear Session`, `pagehide`, or tab close).
   */
  clear(): void {
    for (const entry of this.entries.values()) {
      this.wipeEntryKey(entry);
    }
    this.entries.clear();
    this.maxSeenUtcMs = 0;
  }

  private wipeEntryKey(entry: VolatilePolicyEntry): void {
    if (entry.deviceKey !== null) {
      entry.deviceKey.fill(0);
      entry.deviceKey = null;
    }
  }
}

// --- Combined Persistent + Volatile Policy Manager ---

/**
 * Coordinates volatile single-tab RAM (`VolatileSessionPolicyVault`) and the
 * isolated persistent `localStorage` policy ledger (`ge_policy_v1:*`).
 */
export class LocalPolicyManager {
  readonly tabId: string;
  readonly volatileVault: VolatileSessionPolicyVault;

  private readonly injectedStorage: StorageLike | null | undefined;
  private readonly injectedEventSource: StorageEventSource | null | undefined;
  private readonly nowProvider: () => number;
  private readonly settleWindowMs: number;
  private readonly sleepFn: (ms: number) => Promise<void>;

  private readonly listeners = new Set<PolicyStoreChangeListener>();
  private resolvedDefaultEventSource: StorageEventSource | null | undefined = undefined;
  private sharedStorageListener: StorageEventListener | null = null;

  constructor(options: LocalPolicyManagerOptions = {}) {
    this.injectedStorage = options.storage;
    this.injectedEventSource = options.eventSource;
    this.nowProvider = options.nowMs ?? (() => Date.now());
    this.sleepFn = options.sleep ?? defaultSleep;
    this.volatileVault = options.volatileVault ?? new VolatileSessionPolicyVault();

    const settle = options.settleWindowMs ?? DEFAULT_LEASE_SETTLE_WINDOW_MS;
    if (
      typeof settle !== "number" ||
      !Number.isFinite(settle) ||
      settle < 0 ||
      settle > MAX_LEASE_SETTLE_WINDOW_MS
    ) {
      throw new RangeError("settleWindowMs must be a finite number between 0 and 5000.");
    }
    this.settleWindowMs = settle;

    if (options.tabId !== undefined) {
      if (!isValidLeaseTabId(options.tabId) || options.tabId.length === 0) {
        throw new TypeError("tabId must be a non-empty safe identifier (1..64 chars).");
      }
      this.tabId = options.tabId;
    } else {
      this.tabId = generateEphemeralTabId();
    }
  }

  /** Build async `EnvelopePolicyHooks` suitable for `openEnvelope` / worker RPC. */
  createEnvelopePolicyHooks(): EnvelopePolicyHooks {
    return {
      resolveDeviceKey: (policyIdHex) => this.resolveDeviceKey(policyIdHex),
      claimPolicy: (policy) => this.claimPolicy(policy),
      nowMs: () => this.nowProvider(),
    };
  }

  /**
   * Register a newly sealed envelope's local policy state:
   * - Portable `never` or `timestamp-only` (`!isDeviceBound && maxExtractions === 0`):
   *   performs **ZERO** storage reads or writes.
   * - `expireOnSessionEnd`: routes strictly to volatile single-tab RAM (`VolatileSessionPolicyVault`).
   * - Persistent `isDeviceBound` or `maxExtractions > 0`: persists to `localStorage` and
   *   updates `ge_policy_v1:__hwm`, failing closed `STORAGE_UNAVAILABLE` if blocked or corrupted.
   */
  registerSealedPolicy(reg: SealedPolicyRegistration): Result<void> {
    if (reg === null || typeof reg !== "object") {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Policy registration is missing.");
    }
    if (typeof reg.isDeviceBound !== "boolean" || typeof reg.expireOnSessionEnd !== "boolean") {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Policy registration flags must be booleans.");
    }
    if (reg.expireOnSessionEnd && !reg.isDeviceBound) {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Session-only expiration requires device binding.");
    }
    if (
      typeof reg.maxExtractions !== "number" ||
      !Number.isSafeInteger(reg.maxExtractions) ||
      reg.maxExtractions < 0 ||
      reg.maxExtractions > MAX_EXTRACTION_LIMIT
    ) {
      return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "Maximum extraction count is out of bounds.");
    }
    if (
      typeof reg.expiresAtMs !== "number" ||
      !Number.isSafeInteger(reg.expiresAtMs) ||
      reg.expiresAtMs < 0 ||
      reg.expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
    ) {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "Expiration timestamp is out of bounds.");
    }

    // Portable `never` or `timestamp-only`: ZERO storage access.
    if (!reg.isDeviceBound && reg.maxExtractions === 0) {
      if (reg.deviceKey !== undefined) {
        return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Portable policy must not include a device key.");
      }
      return ok(undefined);
    }

    // Session-only (`expireOnSessionEnd`): strictly volatile RAM, ZERO localStorage access.
    if (reg.expireOnSessionEnd) {
      if (reg.deviceKey === undefined) {
        return err("INVALID_KEY", "INVALID_DEVICE_KEY", "Session-only policy requires a 32-byte device key.");
      }
      const res = this.volatileVault.register({
        policyIdHex: reg.policyIdHex,
        deviceKey: reg.deviceKey,
        maxExtractions: reg.maxExtractions,
        expiresAtMs: reg.expiresAtMs,
        nowMs: this.nowProvider(),
      });
      if (res.ok) {
        this.emitChange({
          kind: "updated",
          policyIdHex: reg.policyIdHex,
          source: "local",
          revoked: false,
          exhausted: false,
          deviceKeyDeleted: false,
        });
      }
      return res;
    }

    // Persistent `isDeviceBound` or persistent `maxExtractions > 0`:
    if (!isNonZeroPolicyIdHex(reg.policyIdHex)) {
      return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Policy identifier must be 32 non-zero lowercase hex characters.");
    }

    let deviceKeyHex: string | undefined;
    if (reg.isDeviceBound) {
      if (
        !isUint8Array(reg.deviceKey) ||
        isSharedBuffer(reg.deviceKey) ||
        reg.deviceKey.byteLength !== DEVICE_KEY_BYTES ||
        isAllZeroBytes(reg.deviceKey)
      ) {
        return err("INVALID_KEY", "INVALID_DEVICE_KEY", "Device wrapping key must be a non-shared, non-zero 32-byte Uint8Array.");
      }
      deviceKeyHex = bytesToLowerHex(reg.deviceKey);
    } else if (reg.deviceKey !== undefined) {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Portable policy must not include a device key.");
    }

    const storage = this.getStorage();
    if (storage === null) {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const hwmRead = this.readHwmStrict(storage);
    if (!hwmRead.ok) return hwmRead;

    const clockRes = evaluateEffectiveClock(this.nowProvider(), hwmRead.value.maxSeenUtcMs);
    if (!clockRes.ok) {
      return err("MALFORMED_ENVELOPE", "INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }
    const effectiveNow = clockRes.value.effectiveNowMs;

    const recordRes = createInitialStoredRecord({
      policyIdHex: reg.policyIdHex,
      isDeviceBound: reg.isDeviceBound,
      deviceKeyHex,
      maxExtractions: reg.maxExtractions,
      expiresAtMs: reg.expiresAtMs,
      nowMs: effectiveNow,
      leaseTabId: "",
    });
    if (!recordRes.ok) return recordRes;

    // Persist HWM first (so a subsequent quota failure on the record leaves no dangling partial key).
    const hwmWrite = this.writeHwm(storage, effectiveNow);
    if (!hwmWrite.ok) return hwmWrite;

    const key = policyStorageKey(reg.policyIdHex);
    const writeRes = this.safeSetItem(storage, key, serializeStoredPolicyRecord(recordRes.value));
    if (!writeRes.ok) return writeRes;

    this.emitChange({
      kind: "updated",
      policyIdHex: reg.policyIdHex,
      source: "local",
      revoked: false,
      exhausted: false,
      deviceKeyDeleted: false,
    });

    return ok(undefined);
  }

  /**
   * Resolve a 32-byte Device Wrapping Key (`DWK`) for a device-bound compartment.
   * Checks volatile single-tab RAM first, then persistent `ge_policy_v1:<policyIdHex>`.
   * Fails closed `STORAGE_UNAVAILABLE` on corrupted JSON or blocked storage, and
   * `ENVELOPE_EXPIRED` when missing, revoked, deleted, exhausted, or expired.
   */
  resolveDeviceKey(policyIdHex: string): DeviceKeyLookupResult {
    if (!isNonZeroPolicyIdHex(policyIdHex)) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    // 1. Check volatile RAM vault first (zero localStorage access for session-only envelopes).
    if (this.volatileVault.has(policyIdHex)) {
      return this.volatileVault.resolveDeviceKey(policyIdHex, this.nowProvider());
    }

    // 2. Check persistent localStorage.
    const storage = this.getStorage();
    if (storage === null) {
      return storageFailure("STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const recordKey = policyStorageKey(policyIdHex);
    let rawRecord: string | null;
    let rawHwm: string | null;
    try {
      rawRecord = storage.getItem(recordKey);
      rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
    } catch {
      return storageFailure("STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    let storedHwm = 0;
    let hwmCorrupted = false;
    if (rawHwm !== null) {
      const parsedHwm = parseHighWaterClockRecord(rawHwm);
      if (!parsedHwm.ok) {
        hwmCorrupted = true;
      } else {
        storedHwm = parsedHwm.value.maxSeenUtcMs;
      }
    }

    if (hwmCorrupted) {
      if (rawRecord !== null) {
        const parsedRec = parseStoredPolicyRecord(rawRecord, policyIdHex);
        if (parsedRec.ok) {
          this.purgeIfRecordDeadUnderCorruptedHwm(storage, recordKey, parsedRec.value);
        }
      }
      return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
    }

    if (rawRecord === null) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    const parsedRec = parseStoredPolicyRecord(rawRecord, policyIdHex);
    if (!parsedRec.ok) {
      return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
    }
    const record = parsedRec.value;

    const clockRes = evaluateEffectiveClock(this.nowProvider(), storedHwm);
    if (!clockRes.ok) {
      return expiredFailure("INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }
    const effectiveNow = clockRes.value.effectiveNowMs;

    if (record.maxCount > 0 && record.usedCount >= record.maxCount) {
      if (record.deviceKeyHex !== undefined || !record.revoked) {
        this.purgePersistentDeviceKey(storage, recordKey, record, effectiveNow);
        this.emitChange({
          kind: "updated",
          policyIdHex,
          source: "local",
          revoked: true,
          exhausted: true,
          deviceKeyDeleted: record.deviceKeyHex !== undefined,
        });
      }
      return expiredFailure("EXTRACTION_LIMIT_REACHED", MSG_LIMIT_REACHED);
    }

    if (isTimestampExpired(record.expiresAtMs, effectiveNow)) {
      if (record.deviceKeyHex !== undefined || !record.revoked) {
        this.purgePersistentDeviceKey(storage, recordKey, record, effectiveNow);
        this.emitChange({
          kind: "updated",
          policyIdHex,
          source: "local",
          revoked: true,
          deviceKeyDeleted: record.deviceKeyHex !== undefined,
        });
      }
      return expiredFailure("TIMESTAMP_EXPIRED", MSG_EXPIRED);
    }

    if (record.revoked) {
      if (record.deviceKeyHex !== undefined) {
        this.purgePersistentDeviceKey(storage, recordKey, record, effectiveNow);
      }
      return expiredFailure("REVOKED_LOCALLY", MSG_REVOKED);
    }

    if (record.mode !== "device-bound" || record.deviceKeyHex === undefined) {
      return expiredFailure("DEVICE_KEY_MISSING_OR_DELETED", MSG_KEY_MISSING);
    }

    const keyBytes = lowerHexToBytes(record.deviceKeyHex, DEVICE_KEY_BYTES);
    if (keyBytes === null) {
      return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
    }

    return { ok: true, deviceKey: keyBytes };
  }

  /**
   * Evaluate and claim an authenticated envelope policy BEFORE plaintext is released
   * to the UI (`docs/EXPIRATION_POLICY.md` §5).
   *
   * - `expireOnSessionEnd`: strictly volatile RAM, zero `localStorage` access.
   * - Portable `never` / `timestamp-only`: **ZERO writes**, fail-open read-only on
   *   `SecurityError`, still fails closed on corrupted existing `ge_policy_v1:*` records.
   * - Persistent `maxExtractions > 0` or `isDeviceBound`: enforces monotonic `__hwm`,
   *   executes async lease-settle CAS with live `storage` event watch, fail-closed
   *   collision handling, max 1 retry, and immediate `deviceKeyHex` deletion
   *   (with `removeItem` priority fallback on `QuotaExceededError`).
   */
  async claimPolicy(
    policy: AuthenticatedEnvelopePolicy,
    signal?: AbortSignal,
  ): Promise<PolicyClaimResult> {
    if (signal?.aborted) {
      return {
        ok: false,
        code: "STORAGE_UNAVAILABLE",
        reason: "CANCELLED",
        message: "Operation cancelled.",
      };
    }
    const validPolicy = validateAuthenticatedEnvelopePolicy(policy);
    if (!validPolicy.ok) {
      return expiredFailure("INVALID_EXPIRATION_POLICY", "Envelope policy metadata is invalid.");
    }

    // 1. Session-only (`expireOnSessionEnd`): strictly volatile single-tab RAM.
    if (policy.expireOnSessionEnd) {
      const claimRes = this.volatileVault.claim(policy, this.nowProvider());
      if (claimRes.ok && policy.maxExtractions > 0 && claimRes.summary.remainingExtractions === 0) {
        this.emitChange({
          kind: "updated",
          policyIdHex: policy.policyIdHex,
          source: "local",
          revoked: true,
          exhausted: true,
          deviceKeyDeleted: true,
        });
      }
      return claimRes;
    }

    // 2. Portable `never` or `timestamp-only`: ZERO storage writes, fail-open read-only.
    if (policy.maxExtractions === 0 && !policy.isDeviceBound) {
      return this.claimReadOnlyPortablePolicy(policy);
    }

    // 3. Persistent opt-in policy (`maxExtractions > 0 || isDeviceBound`):
    return this.executePersistentClaimAttempt(policy, 0, signal);
  }

  /**
   * Manually revoke a policy ID in volatile RAM or persistent `localStorage`.
   * Immediately deletes any retained `deviceKeyHex` (falling back to `removeItem`
   * on `QuotaExceededError` so DWK deletion always takes priority).
   */
  revokePolicy(policyIdHex: string): Result<void> {
    if (!isNonZeroPolicyIdHex(policyIdHex)) {
      return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Policy identifier must be 32 non-zero lowercase hex characters.");
    }

    // Volatile RAM check first.
    if (this.volatileVault.has(policyIdHex)) {
      this.volatileVault.revoke(policyIdHex, this.nowProvider());
      this.emitChange({
        kind: "updated",
        policyIdHex,
        source: "local",
        revoked: true,
        deviceKeyDeleted: true,
      });
      return ok(undefined);
    }

    const storage = this.getStorage();
    if (storage === null) {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const recordKey = policyStorageKey(policyIdHex);
    let rawRecord: string | null;
    let rawHwm: string | null;
    try {
      rawRecord = storage.getItem(recordKey);
      rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
    } catch {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    let storedHwm = 0;
    let canAdvanceHwm = true;
    if (rawHwm !== null) {
      const parsedHwm = parseHighWaterClockRecord(rawHwm);
      if (parsedHwm.ok) {
        storedHwm = parsedHwm.value.maxSeenUtcMs;
      } else if (rawRecord === null) {
        return err("STORAGE_UNAVAILABLE", "POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
      } else {
        canAdvanceHwm = false;
      }
    }

    const clockRes = evaluateEffectiveClock(this.nowProvider(), storedHwm);
    const effectiveNow = clockRes.ok ? clockRes.value.effectiveNowMs : Math.max(0, storedHwm);

    if (rawRecord === null) {
      const tombstone = buildPortableRevocationTombstone(policyIdHex, this.tabId, effectiveNow);
      const writeRes = this.safeSetItem(storage, recordKey, serializeStoredPolicyRecord(tombstone));
      if (!writeRes.ok) return writeRes;
      if (canAdvanceHwm) {
        this.tryAdvanceHwmBestEffort(storage, effectiveNow, storedHwm);
      }
      this.emitChange({
        kind: "updated",
        policyIdHex,
        source: "local",
        revoked: true,
        deviceKeyDeleted: false,
      });
      return ok(undefined);
    }

    const parsedRec = parseStoredPolicyRecord(rawRecord, policyIdHex);
    if (!parsedRec.ok) {
      // If a corrupted record exists, remove it so any trapped key material cannot remain.
      try {
        storage.removeItem(recordKey);
      } catch {
        return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
      }
      this.emitChange({
        kind: "removed",
        policyIdHex,
        source: "local",
        revoked: true,
        deviceKeyDeleted: true,
      });
      return ok(undefined);
    }

    const existing = parsedRec.value;
    const revokedRecord = buildRevokedPolicyRecord(existing, this.tabId, effectiveNow);
    const writeRes = this.safeSetItem(storage, recordKey, serializeStoredPolicyRecord(revokedRecord));
    if (!writeRes.ok) {
      if (existing.mode === "device-bound" || existing.deviceKeyHex !== undefined) {
        // Key deletion ALWAYS takes priority over tombstone write on quota error!
        try {
          storage.removeItem(recordKey);
        } catch {
          return writeRes;
        }
        this.emitChange({
          kind: "removed",
          policyIdHex,
          source: "local",
          revoked: true,
          deviceKeyDeleted: true,
        });
        return ok(undefined);
      }
      return writeRes;
    }

    if (canAdvanceHwm) {
      this.tryAdvanceHwmBestEffort(storage, effectiveNow, storedHwm);
    }
    this.emitChange({
      kind: "updated",
      policyIdHex,
      source: "local",
      revoked: true,
      deviceKeyDeleted: existing.deviceKeyHex !== undefined,
    });
    return ok(undefined);
  }

  /**
   * Immediately delete any retained local DWK for `policyIdHex` and mark the record
   * revoked, falling back to `removeItem` on `QuotaExceededError` so key destruction
   * always succeeds.
   */
  deleteDeviceKey(policyIdHex: string): Result<void> {
    if (!isNonZeroPolicyIdHex(policyIdHex)) {
      return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Policy identifier must be 32 non-zero lowercase hex characters.");
    }

    if (this.volatileVault.has(policyIdHex)) {
      this.volatileVault.deleteDeviceKey(policyIdHex, this.nowProvider());
      this.emitChange({
        kind: "updated",
        policyIdHex,
        source: "local",
        revoked: true,
        deviceKeyDeleted: true,
      });
      return ok(undefined);
    }

    const storage = this.getStorage();
    if (storage === null) {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const recordKey = policyStorageKey(policyIdHex);
    let rawRecord: string | null;
    try {
      rawRecord = storage.getItem(recordKey);
    } catch {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    if (rawRecord === null) {
      return ok(undefined);
    }

    const parsedRec = parseStoredPolicyRecord(rawRecord, policyIdHex);
    if (!parsedRec.ok) {
      // Remove corrupted entry so no residual key material stays in storage.
      try {
        storage.removeItem(recordKey);
      } catch {
        return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
      }
      this.emitChange({
        kind: "removed",
        policyIdHex,
        source: "local",
        revoked: true,
        deviceKeyDeleted: true,
      });
      return ok(undefined);
    }

    const existing = parsedRec.value;
    let storedHwm = 0;
    let canAdvanceHwm = true;
    try {
      const rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
      if (rawHwm !== null) {
        const parsedHwm = parseHighWaterClockRecord(rawHwm);
        if (parsedHwm.ok) {
          storedHwm = parsedHwm.value.maxSeenUtcMs;
        } else {
          canAdvanceHwm = false;
        }
      }
    } catch {
      // Ignore HWM read failure during destructive key deletion, and do not overwrite __hwm.
      canAdvanceHwm = false;
    }

    const clockRes = evaluateEffectiveClock(this.nowProvider(), storedHwm);
    const effectiveNow = clockRes.ok ? clockRes.value.effectiveNowMs : Math.max(0, storedHwm);
    const revokedRecord = buildRevokedPolicyRecord(existing, this.tabId, effectiveNow);

    const writeRes = this.safeSetItem(storage, recordKey, serializeStoredPolicyRecord(revokedRecord));
    if (!writeRes.ok) {
      if (existing.mode === "device-bound" || existing.deviceKeyHex !== undefined) {
        // Priority fallback: removeItem guarantees DWK destruction even when quota is exhausted.
        try {
          storage.removeItem(recordKey);
        } catch {
          return writeRes;
        }
        this.emitChange({
          kind: "removed",
          policyIdHex,
          source: "local",
          revoked: true,
          deviceKeyDeleted: true,
        });
        return ok(undefined);
      }
      return writeRes;
    }

    if (canAdvanceHwm) {
      this.tryAdvanceHwmBestEffort(storage, effectiveNow, storedHwm);
    }
    this.emitChange({
      kind: "updated",
      policyIdHex,
      source: "local",
      revoked: true,
      deviceKeyDeleted: true,
    });
    return ok(undefined);
  }

  /**
   * Return safe non-secret metadata for all managed session-RAM and persistent
   * policies. NEVER returns `deviceKeyHex` or raw key bytes.
   */
  listManagedPolicies(): ManagedPolicySummary[] {
    const out: ManagedPolicySummary[] = [...this.volatileVault.listMetadata()];
    const storage = this.getStorage();
    if (storage !== null) {
      try {
        const len = storage.length;
        for (let i = 0; i < len; i++) {
          const storageKey = storage.key(i);
          const policyIdHex = parsePolicyIdFromStorageKey(storageKey);
          if (policyIdHex === null) continue;
          const raw = storage.getItem(storageKey!);
          if (raw === null) continue;
          const parsed = parseStoredPolicyRecord(raw, policyIdHex);
          if (!parsed.ok) continue;
          const rec = parsed.value;
          out.push({
            policyIdHex: rec.policyIdHex,
            storageScope: "persistent-local",
            mode: rec.mode,
            hasDeviceKey: rec.mode === "device-bound" && rec.deviceKeyHex !== undefined && !rec.revoked,
            usedCount: rec.usedCount,
            maxCount: rec.maxCount,
            remainingCount:
              rec.maxCount > 0 ? Math.max(0, rec.maxCount - rec.usedCount) : null,
            expiresAtMs: rec.expiresAtMs,
            revoked: rec.revoked,
            expireOnSessionEnd: false,
            updatedAtMs: rec.updatedAtMs,
          });
        }
      } catch {
        // Blocked storage yields volatile entries only; never throws.
      }
    }

    out.sort((a, b) => {
      if (b.updatedAtMs !== a.updatedAtMs) return b.updatedAtMs - a.updatedAtMs;
      return a.policyIdHex < b.policyIdHex ? -1 : a.policyIdHex > b.policyIdHex ? 1 : 0;
    });
    return out;
  }

  /**
   * Scan `ge_policy_v1:*` keys safely (`try/catch`, read-only, zero writes) to report
   * valid records, corrupted records, corrupted `__hwm`, and total prefixed keys (`SEC-05`).
   */
  inspectStorageHealth(): PolicyStorageHealth {
    let validCount = 0;
    let corruptedRecordCount = 0;
    let corruptedHwm = false;
    let totalPrefixedKeys = 0;

    const storage = this.getStorage();
    if (storage === null) {
      return { validCount, corruptedRecordCount, corruptedHwm, totalPrefixedKeys };
    }

    try {
      const len = storage.length;
      for (let i = 0; i < len; i++) {
        const storageKey = storage.key(i);
        if (typeof storageKey !== "string" || !storageKey.startsWith(POLICY_STORAGE_PREFIX)) {
          continue;
        }
        totalPrefixedKeys++;

        if (storageKey === POLICY_HWM_STORAGE_KEY) {
          const rawHwm = storage.getItem(storageKey);
          if (rawHwm !== null && !parseHighWaterClockRecord(rawHwm).ok) {
            corruptedHwm = true;
          }
          continue;
        }

        const policyIdHex = parsePolicyIdFromStorageKey(storageKey);
        if (policyIdHex === null) {
          corruptedRecordCount++;
          continue;
        }
        const raw = storage.getItem(storageKey);
        if (raw === null) {
          continue;
        }
        if (parseStoredPolicyRecord(raw, policyIdHex).ok) {
          validCount++;
        } else {
          corruptedRecordCount++;
        }
      }
    } catch {
      // Blocked or throwing storage must never crash callers; return partial/zero health.
    }

    return { validCount, corruptedRecordCount, corruptedHwm, totalPrefixedKeys };
  }

  /**
   * Read-only expiration check using `Math.max(nowMs, storedHwm) >= expiresAtMs` (`RT-11`).
   * - Returns `false` when `expiresAtMs <= 0` (never expires).
   * - Performs ZERO storage writes.
   * - Fails closed returning `true` if `ge_policy_v1:__hwm` is corrupted or system clock is invalid.
   */
  isPolicyExpiredNow(expiresAtMs: number): boolean {
    if (typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs)) {
      return true;
    }
    if (expiresAtMs <= 0) {
      return false;
    }

    let storedHwm = 0;
    const storage = this.getStorage();
    if (storage !== null) {
      let rawHwm: string | null = null;
      try {
        rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
      } catch {
        rawHwm = null;
      }
      if (rawHwm !== null) {
        const parsedHwm = parseHighWaterClockRecord(rawHwm);
        if (!parsedHwm.ok) {
          return true;
        }
        storedHwm = parsedHwm.value.maxSeenUtcMs;
      }
    }

    const effectiveHwm = Math.max(storedHwm, this.volatileVault.highWaterMs);
    const clockRes = evaluateEffectiveClock(this.nowProvider(), effectiveHwm);
    if (!clockRes.ok) {
      return true;
    }
    return isTimestampExpired(expiresAtMs, clockRes.value.effectiveNowMs);
  }

  /**
   * Roll back an unpublished policy registration (e.g., failed multi-compartment seal or
   * failed carrier export before output is emitted) (`BUG-06`).
   * Removes `policyIdHex` from `volatileVault` (wiping its DWK) OR deletes
   * `ge_policy_v1:<policyIdHex>` via `storage.removeItem` WITHOUT writing a revoked tombstone.
   */
  removeUnpublishedPolicy(policyIdHex: string): void {
    if (!isNonZeroPolicyIdHex(policyIdHex)) {
      return;
    }

    if (this.volatileVault.remove(policyIdHex)) {
      this.emitChange({
        kind: "removed",
        policyIdHex,
        source: "local",
        revoked: false,
        deviceKeyDeleted: true,
      });
      return;
    }

    const storage = this.getStorage();
    if (storage === null) {
      return;
    }

    const recordKey = policyStorageKey(policyIdHex);
    let existed = true;
    try {
      existed = storage.getItem(recordKey) !== null;
    } catch {
      existed = true;
    }
    try {
      storage.removeItem(recordKey);
    } catch {
      return;
    }
    if (existed) {
      this.emitChange({
        kind: "removed",
        policyIdHex,
        source: "local",
        revoked: false,
        deviceKeyDeleted: true,
      });
    }
  }

  /**
   * Clear volatile single-tab RAM session keys (`Clear Session` action).
   * Preserves all persistent `localStorage` revocation tombstones and active persistent DWKs.
   */
  clearVolatileSession(): void {
    const hadEntries = this.volatileVault.size > 0;
    this.volatileVault.clear();
    if (hadEntries) {
      this.emitChange({
        kind: "cleared",
        policyIdHex: null,
        source: "local",
        deviceKeyDeleted: true,
      });
    }
  }

  /**
   * Explicit destructive wipe of all `ge_policy_v1:*` persistent keys (including `__hwm`).
   * Never touches unrelated `localStorage` keys belonging to other apps on the same origin.
   */
  wipeAllPersistentPolicies(): Result<number> {
    const storage = this.getStorage();
    if (storage === null) {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const keysToRemove: string[] = [];
    try {
      const len = storage.length;
      for (let i = 0; i < len; i++) {
        const k = storage.key(i);
        if (typeof k === "string" && k.startsWith(POLICY_STORAGE_PREFIX)) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        storage.removeItem(k);
      }
    } catch {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    this.emitChange({
      kind: "cleared",
      policyIdHex: null,
      source: "local",
      deviceKeyDeleted: true,
    });
    return ok(keysToRemove.length);
  }

  /**
   * Subscribe to local and cross-tab (`window.addEventListener("storage", ...)`) policy changes.
   * Returns an idempotent unsubscribe callback.
   */
  subscribe(listener: PolicyStoreChangeListener): () => void {
    this.listeners.add(listener);
    this.ensureSharedStorageListener();

    let active = true;
    return () => {
      if (!active) return;
      active = false;
      this.listeners.delete(listener);
      if (this.listeners.size === 0) {
        this.detachSharedStorageListener();
      }
    };
  }

  /** Detach all listeners and wipe volatile session RAM keys. */
  dispose(): void {
    this.listeners.clear();
    this.detachSharedStorageListener();
    this.volatileVault.clear();
  }

  // --- Internal Claim & Storage Helpers ---

  private claimReadOnlyPortablePolicy(policy: AuthenticatedEnvelopePolicy): PolicyClaimResult {
    let storedHwm = 0;
    let record: StoredPolicyRecord | null = null;

    const storage = this.getStorage();
    if (storage !== null) {
      let rawHwm: string | null = null;
      let rawRecord: string | null = null;
      let readBlocked = false;

      try {
        // Only read/validate `__hwm` when timestamp expiration is enabled (`RT-05`)
        // so a corrupted `__hwm` never DoSes `never`-expiring portable envelopes.
        if (policy.expiresAtMs > 0) {
          rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
        }
        if (policy.policyIdHex !== ZERO_POLICY_ID_HEX) {
          rawRecord = storage.getItem(policyStorageKey(policy.policyIdHex));
        }
      } catch {
        // Fail-open read-only on SecurityError / blocked storage for never & timestamp-only.
        readBlocked = true;
      }

      if (!readBlocked) {
        if (policy.expiresAtMs > 0 && rawHwm !== null) {
          const parsedHwm = parseHighWaterClockRecord(rawHwm);
          if (!parsedHwm.ok) {
            return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
          }
          storedHwm = parsedHwm.value.maxSeenUtcMs;
        }
        if (rawRecord !== null) {
          const parsedRec = parseStoredPolicyRecord(rawRecord, policy.policyIdHex);
          if (!parsedRec.ok) {
            return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
          }
          record = parsedRec.value;
        }
      }
    }

    const clockRes = evaluateEffectiveClock(this.nowProvider(), storedHwm);
    if (!clockRes.ok) {
      return expiredFailure("INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
    }

    const decision = evaluatePreClaimPolicy(policy, record, clockRes.value.effectiveNowMs);
    if (!decision.allowed) {
      return expiredFailure(decision.reason, decision.message);
    }

    return {
      ok: true,
      summary: buildOpenedPolicySummary(policy, record ? record.usedCount : 0),
    };
  }

  private async executePersistentClaimAttempt(
    policy: AuthenticatedEnvelopePolicy,
    attempt: 0 | 1,
    signal?: AbortSignal,
  ): Promise<PolicyClaimResult> {
    if (signal?.aborted) {
      return storageFailure("CANCELLED", "Operation cancelled.");
    }
    const storage = this.getStorage();
    if (storage === null) {
      return storageFailure("STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }

    const recordKey = policyStorageKey(policy.policyIdHex);
    const eventSource = this.getEventSource();
    const foreignEvents: CasForeignEventSample[] = [];
    let casWatcher: StorageEventListener | null = null;

    const detachWatcher = (): void => {
      if (casWatcher !== null && eventSource !== null) {
        try {
          eventSource.removeEventListener("storage", casWatcher);
        } catch {
          // Ignore detach failure.
        }
        casWatcher = null;
      }
    };

    try {
      // Attach cross-tab storage watcher BEFORE reading baseline to close TOCTOU window.
      if (policy.maxExtractions > 0 && eventSource !== null) {
        casWatcher = (event: StorageEventLike): void => {
          if (event.key !== null && event.key !== recordKey) return;
          if (event.key === null || event.newValue === null) {
            foreignEvents.push({ removed: true, corrupted: false, record: null });
            return;
          }
          const parsed = parseStoredPolicyRecord(event.newValue, policy.policyIdHex);
          if (!parsed.ok) {
            foreignEvents.push({ removed: false, corrupted: true, record: null });
          } else {
            foreignEvents.push({ removed: false, corrupted: false, record: parsed.value });
          }
        };
        eventSource.addEventListener("storage", casWatcher);
      }

      let rawRecord: string | null;
      let rawHwm: string | null;
      try {
        rawRecord = storage.getItem(recordKey);
        rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
      } catch {
        return storageFailure("STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
      }

      let storedHwm = 0;
      let hwmCorrupted = false;
      if (rawHwm !== null) {
        const parsedHwm = parseHighWaterClockRecord(rawHwm);
        if (!parsedHwm.ok) {
          hwmCorrupted = true;
        } else {
          storedHwm = parsedHwm.value.maxSeenUtcMs;
        }
      }

      let parsedRecord: StoredPolicyRecord | null = null;
      if (rawRecord !== null) {
        const parsedRec = parseStoredPolicyRecord(rawRecord, policy.policyIdHex);
        if (!parsedRec.ok) {
          return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
        }
        parsedRecord = parsedRec.value;
      }

      if (hwmCorrupted) {
        if (parsedRecord !== null) {
          this.purgeIfRecordDeadUnderCorruptedHwm(
            storage,
            recordKey,
            parsedRecord,
            policy.expiresAtMs,
            policy.maxExtractions,
          );
        }
        return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
      }

      const clockRes = evaluateEffectiveClock(this.nowProvider(), storedHwm);
      if (!clockRes.ok) {
        return expiredFailure("INVALID_SYSTEM_CLOCK", MSG_INVALID_CLOCK);
      }
      const effectiveNow = clockRes.value.effectiveNowMs;

      // Baseline initialization for fresh portable `maxExtractions > 0` envelopes (`R === null`).
      const baselineRecord: StoredPolicyRecord | null =
        parsedRecord !== null
          ? parsedRecord
          : !policy.isDeviceBound && policy.maxExtractions > 0
            ? createBaselineLedgerRecord(policy, effectiveNow)
            : null;

      // Pre-claim checks BEFORE persisting new writes so quota-exhausted expiry still deletes DWK!
      const preDecision = evaluatePreClaimPolicy(policy, baselineRecord, effectiveNow);
      if (!preDecision.allowed) {
        if (preDecision.shouldPurgeRecord && parsedRecord !== null) {
          this.purgePersistentDeviceKey(storage, recordKey, parsedRecord, effectiveNow);
          this.emitChange({
            kind: "updated",
            policyIdHex: policy.policyIdHex,
            source: "local",
            revoked: true,
            exhausted: preDecision.reason === "EXTRACTION_LIMIT_REACHED",
            deviceKeyDeleted: parsedRecord.deviceKeyHex !== undefined,
          });
        }
        this.tryAdvanceHwmBestEffort(storage, effectiveNow, storedHwm);
        return expiredFailure(preDecision.reason, preDecision.message);
      }

      // Persist monotonic HWM (also verifies writability when `maxExtractions === 0 && isDeviceBound`).
      if (rawHwm === null || effectiveNow > storedHwm || policy.maxExtractions === 0) {
        let hwmToWrite = effectiveNow;
        if (rawHwm !== null && policy.maxExtractions === 0 && effectiveNow === storedHwm) {
          const recheckHwm = this.readHwmStrict(storage);
          if (!recheckHwm.ok) {
            return storageFailure(recheckHwm.error.reason, recheckHwm.error.message);
          }
          hwmToWrite = Math.max(effectiveNow, recheckHwm.value.maxSeenUtcMs);
        }
        const hwmWrite = this.writeHwm(storage, hwmToWrite);
        if (!hwmWrite.ok) {
          return storageFailure(hwmWrite.error.reason, hwmWrite.error.message);
        }
      }

      // Unlimited persistent device-bound envelope (no extraction counter to CAS-increment).
      if (policy.maxExtractions === 0) {
        if (signal?.aborted) {
          return storageFailure("CANCELLED", "Operation cancelled.");
        }
        return {
          ok: true,
          summary: buildOpenedPolicySummary(policy, baselineRecord ? baselineRecord.usedCount : 0),
        };
      }

      if (signal?.aborted) {
        return storageFailure("CANCELLED", "Operation cancelled.");
      }

      // Async lease-settle CAS claim (`maxExtractions > 0`).
      const currentRecord = baselineRecord!;
      const nextRecord = buildCasClaimRecord(currentRecord, policy, this.tabId, effectiveNow);
      const serializedNext = serializeStoredPolicyRecord(nextRecord);
      const writeRes = this.safeSetItem(storage, recordKey, serializedNext);
      if (!writeRes.ok) {
        return storageFailure(writeRes.error.reason, writeRes.error.message);
      }

      // Yield for bounded lease-settle window so cross-tab browser IPC delivers concurrent writes.
      await this.sleepFn(this.settleWindowMs);
      detachWatcher();

      let rawVerify: string | null;
      try {
        rawVerify = storage.getItem(recordKey);
      } catch {
        return storageFailure("STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
      }

      let observed: StoredPolicyRecord | null = null;
      if (rawVerify !== null) {
        const parsedVerify = parseStoredPolicyRecord(rawVerify, policy.policyIdHex);
        if (!parsedVerify.ok) {
          return storageFailure("POLICY_RECORD_CORRUPTED", MSG_POLICY_CORRUPTED);
        }
        observed = parsedVerify.value;
      }

      const casOutcome = evaluateCasVerification({
        written: nextRecord,
        observed,
        currentTabId: this.tabId,
        foreignEvents,
        maxExtractions: policy.maxExtractions,
        isDeviceBound: policy.isDeviceBound,
        baselineRevSeq: currentRecord.revSeq,
        baselineUsedCount: currentRecord.usedCount,
      });

      if (casOutcome.won && !signal?.aborted) {
        this.emitChange({
          kind: "updated",
          policyIdHex: policy.policyIdHex,
          source: "local",
          revoked: nextRecord.revoked,
          exhausted: nextRecord.usedCount >= policy.maxExtractions,
          deviceKeyDeleted:
            currentRecord.mode === "device-bound" && nextRecord.deviceKeyHex === undefined,
        });
        return {
          ok: true,
          summary: buildOpenedPolicySummary(policy, nextRecord.usedCount),
        };
      }

      // BT-01 / BT-01-R1 / BT-01-R2 / CAS-01 / CAS-02:
      // Inspect foreign events whenever ANY arrived during the watcher window — even if a
      // 3rd tab subsequently overwrote our stale write or holds an active lease during settle.
      let suppressRetryAfterReconcile = false;
      if (foreignEvents.length > 0) {
        let sawRemoved = false;
        let lastForeignWasRemoved = false;
        let sawNonRemoveDestructive = false;
        let maxForeignRevSeq = currentRecord.revSeq;
        let maxForeignUsedCount = currentRecord.usedCount;
        const nonStaleForeignRecords: StoredPolicyRecord[] = [];

        for (const evt of foreignEvents) {
          if (evt.removed) {
            sawRemoved = true;
            lastForeignWasRemoved = true;
            continue;
          }
          if (evt.corrupted || evt.record === null) {
            lastForeignWasRemoved = false;
            sawNonRemoveDestructive = true;
            continue;
          }
          if (
            !sawRemoved &&
            !evt.record.revoked &&
            evt.record.usedCount < policy.maxExtractions &&
            (currentRecord.mode !== "device-bound" || evt.record.deviceKeyHex !== undefined) &&
            evt.record.revSeq <= currentRecord.revSeq &&
            evt.record.usedCount <= currentRecord.usedCount
          ) {
            // Strictly stale pre-baseline non-destructive event already reflected in baseline.
            continue;
          }
          lastForeignWasRemoved = false;
          nonStaleForeignRecords.push(evt.record);
          if (evt.record.revSeq > maxForeignRevSeq) {
            maxForeignRevSeq = evt.record.revSeq;
          }
          if (evt.record.usedCount > maxForeignUsedCount) {
            maxForeignUsedCount = evt.record.usedCount;
          }
          if (
            evt.record.revoked ||
            evt.record.usedCount >= policy.maxExtractions ||
            (currentRecord.mode === "device-bound" && evt.record.deviceKeyHex === undefined)
          ) {
            sawNonRemoveDestructive = true;
          }
        }

        let latestRaw: string | null = null;
        try {
          latestRaw = storage.getItem(recordKey);
        } catch {
          latestRaw = null;
        }
        const latestParsed =
          latestRaw !== null ? parseStoredPolicyRecord(latestRaw, policy.policyIdHex) : null;
        const stillOurWrite = latestRaw !== null && latestRaw === serializedNext;

        if (stillOurWrite && lastForeignWasRemoved && !sawNonRemoveDestructive) {
          try {
            storage.removeItem(recordKey);
          } catch {
            // Best-effort cleanup if storage became blocked.
          }
          this.emitChange({
            kind: "removed",
            policyIdHex: policy.policyIdHex,
            source: "local",
            revoked: true,
            exhausted: true,
            deviceKeyDeleted: currentRecord.mode === "device-bound",
          });
          suppressRetryAfterReconcile = true;
        } else if (
          sawNonRemoveDestructive ||
          (sawRemoved && currentRecord.mode === "device-bound")
        ) {
          suppressRetryAfterReconcile = true;
          const hasForeignActiveLease =
            latestParsed !== null &&
            latestParsed.ok &&
            latestParsed.value.leaseTabId !== "" &&
            latestParsed.value.leaseTabId !== this.tabId;
          if (
            latestParsed !== null &&
            latestParsed.ok &&
            (!latestParsed.value.revoked ||
              latestParsed.value.deviceKeyHex !== undefined ||
              hasForeignActiveLease)
          ) {
            const purgeBase: StoredPolicyRecord = {
              ...latestParsed.value,
              revSeq: Math.max(latestParsed.value.revSeq, maxForeignRevSeq),
              usedCount: Math.max(latestParsed.value.usedCount, maxForeignUsedCount),
            };
            this.purgePersistentDeviceKey(storage, recordKey, purgeBase, effectiveNow);
            this.emitChange({
              kind: "updated",
              policyIdHex: policy.policyIdHex,
              source: "local",
              revoked: true,
              exhausted: purgeBase.usedCount >= policy.maxExtractions,
              deviceKeyDeleted: latestParsed.value.deviceKeyHex !== undefined,
            });
          }
        } else if (latestParsed !== null && latestParsed.ok && !latestParsed.value.revoked) {
          const latestRec = latestParsed.value;
          const distinctForeignClaims = new Set<string>();
          for (const rec of nonStaleForeignRecords) {
            if (
              !rec.revoked &&
              rec.leaseTabId !== "" &&
              rec.leaseTabId !== this.tabId &&
              rec.usedCount > currentRecord.usedCount
            ) {
              distinctForeignClaims.add(
                `${rec.leaseTabId}|${rec.revSeq}|${rec.usedCount}|${rec.updatedAtMs}`,
              );
            }
          }
          if (
            !stillOurWrite &&
            latestRec.leaseTabId !== "" &&
            latestRec.leaseTabId !== this.tabId &&
            latestRec.usedCount > currentRecord.usedCount
          ) {
            distinctForeignClaims.add(
              `${latestRec.leaseTabId}|${latestRec.revSeq}|${latestRec.usedCount}|${latestRec.updatedAtMs}`,
            );
          }

          const hasForeignActiveLease =
            latestRec.leaseTabId !== "" && latestRec.leaseTabId !== this.tabId;
          const baseWatermark = Math.max(latestRec.usedCount, maxForeignUsedCount);
          const upperBoundUsedCount = Math.min(
            policy.maxExtractions,
            Math.max(baseWatermark, currentRecord.usedCount + distinctForeignClaims.size),
          );
          const reconciledUsedCount = stillOurWrite ? baseWatermark : upperBoundUsedCount;
          const effectiveExpiryMs = resolveEffectiveExpiryMs(
            policy.expiresAtMs,
            latestRec.expiresAtMs,
          );
          const expiredByClock = isTimestampExpired(effectiveExpiryMs, effectiveNow);
          const exhausted = reconciledUsedCount >= policy.maxExtractions || expiredByClock;
          const needsReconcile =
            reconciledUsedCount > latestRec.usedCount ||
            maxForeignRevSeq > latestRec.revSeq ||
            exhausted ||
            (stillOurWrite && (hasForeignActiveLease || latestRec.leaseTabId === this.tabId));

          if (needsReconcile) {
            const reconciledBase: StoredPolicyRecord = {
              v: 1,
              mode: latestRec.mode,
              policyIdHex: latestRec.policyIdHex,
              ...(latestRec.deviceKeyHex !== undefined && !exhausted
                ? { deviceKeyHex: latestRec.deviceKeyHex }
                : {}),
              usedCount: reconciledUsedCount,
              maxCount: Math.max(latestRec.maxCount, policy.maxExtractions),
              expiresAtMs: effectiveExpiryMs,
              revoked: latestRec.revoked || exhausted,
              revSeq: Math.max(latestRec.revSeq, maxForeignRevSeq),
              leaseTabId: "",
              updatedAtMs: effectiveNow,
            };
            if (exhausted) {
              this.purgePersistentDeviceKey(storage, recordKey, reconciledBase, effectiveNow);
            } else {
              const reconciled: StoredPolicyRecord = {
                ...reconciledBase,
                revSeq: reconciledBase.revSeq + 1,
              };
              const reconcileWrite = this.safeSetItem(
                storage,
                recordKey,
                serializeStoredPolicyRecord(reconciled),
              );
              if (!reconcileWrite.ok) {
                this.purgePersistentDeviceKey(storage, recordKey, reconciledBase, effectiveNow);
              }
            }
            this.emitChange({
              kind: "updated",
              policyIdHex: policy.policyIdHex,
              source: "local",
              revoked: reconciledBase.revoked,
              exhausted,
              deviceKeyDeleted:
                latestRec.deviceKeyHex !== undefined && reconciledBase.deviceKeyHex === undefined,
            });
            suppressRetryAfterReconcile = true;
          }
        }
      }

      if (signal?.aborted) {
        return storageFailure("CANCELLED", "Operation cancelled.");
      }

      // At most 1 retry if remaining extractions > 0 and record is still active.
      if (attempt === 0 && casOutcome.canRetry && !suppressRetryAfterReconcile) {
        return this.executePersistentClaimAttempt(policy, 1, signal);
      }

      return expiredFailure("CONCURRENT_EXTRACTION_CONFLICT", MSG_CONCURRENT_CONFLICT);
    } finally {
      detachWatcher();
    }
  }

  /**
   * Even when `ge_policy_v1:__hwm` is corrupted (`RT-05`), still purge any retained
   * `deviceKeyHex` on records that are already revoked, exhausted, or expired by wall clock
   * BEFORE returning `STORAGE_UNAVAILABLE (POLICY_RECORD_CORRUPTED)`.
   */
  private purgeIfRecordDeadUnderCorruptedHwm(
    storage: StorageLike,
    recordKey: string,
    record: StoredPolicyRecord,
    policyExpiresAtMs: number = 0,
    policyMaxExtractions: number = 0,
  ): void {
    const rawNow = this.nowProvider();
    const nowValid =
      typeof rawNow === "number" &&
      Number.isFinite(rawNow) &&
      rawNow >= 0 &&
      rawNow <= MAX_EXPIRY_TIMESTAMP_MS;
    const now = nowValid ? Math.trunc(rawNow) : 0;

    const effectiveExpiry = resolveEffectiveExpiryMs(policyExpiresAtMs, record.expiresAtMs);
    const effectiveMax =
      policyMaxExtractions > 0 && record.maxCount > 0
        ? Math.min(policyMaxExtractions, record.maxCount)
        : policyMaxExtractions || record.maxCount;

    const isExhausted = effectiveMax > 0 && record.usedCount >= effectiveMax;
    const isExpired = effectiveExpiry > 0 && nowValid && now >= effectiveExpiry;
    const shouldPurge =
      (record.revoked && record.deviceKeyHex !== undefined) ||
      ((isExhausted || isExpired) && (record.deviceKeyHex !== undefined || !record.revoked));

    if (!shouldPurge) return;

    const purgeNow = nowValid ? now : record.updatedAtMs;
    this.purgePersistentDeviceKey(storage, recordKey, record, purgeNow);
    this.emitChange({
      kind: "updated",
      policyIdHex: record.policyIdHex,
      source: "local",
      revoked: true,
      ...(isExhausted ? { exhausted: true } : {}),
      deviceKeyDeleted: record.deviceKeyHex !== undefined,
    });
  }

  private purgePersistentDeviceKey(
    storage: StorageLike,
    recordKey: string,
    record: StoredPolicyRecord,
    effectiveNow: number,
  ): void {
    const revokedRecord = buildRevokedPolicyRecord(record, this.tabId, effectiveNow);
    const writeRes = this.safeSetItem(storage, recordKey, serializeStoredPolicyRecord(revokedRecord));
    if (!writeRes.ok && (record.mode === "device-bound" || record.deviceKeyHex !== undefined)) {
      // Priority fallback: deleting DWK via removeItem ALWAYS takes precedence over tombstone write.
      // For portable ledger records (no DWK), never removeItem on quota failure because deleting
      // the ledger entry would reset usedCount to 0 instead of preserving the existing state.
      try {
        storage.removeItem(recordKey);
      } catch {
        // Nothing further possible if storage refuses even removeItem.
      }
    }
  }

  private readHwmStrict(storage: StorageLike): Result<{ readonly maxSeenUtcMs: number }> {
    let rawHwm: string | null;
    try {
      rawHwm = storage.getItem(POLICY_HWM_STORAGE_KEY);
    } catch {
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }
    if (rawHwm === null) {
      return ok({ maxSeenUtcMs: 0 });
    }
    const parsed = parseHighWaterClockRecord(rawHwm);
    if (!parsed.ok) return parsed;
    return ok({ maxSeenUtcMs: parsed.value.maxSeenUtcMs });
  }

  private writeHwm(storage: StorageLike, maxSeenUtcMs: number): Result<void> {
    return this.safeSetItem(
      storage,
      POLICY_HWM_STORAGE_KEY,
      serializeHighWaterClockRecord({ v: 1, maxSeenUtcMs }),
    );
  }

  private tryAdvanceHwmBestEffort(
    storage: StorageLike,
    effectiveNow: number,
    storedHwm: number,
  ): void {
    if (effectiveNow <= storedHwm) return;
    try {
      storage.setItem(
        POLICY_HWM_STORAGE_KEY,
        serializeHighWaterClockRecord({ v: 1, maxSeenUtcMs: effectiveNow }),
      );
    } catch {
      // Best-effort update when already denying extraction or post-revocation.
    }
  }

  private safeSetItem(storage: StorageLike, key: string, value: string): Result<void> {
    try {
      storage.setItem(key, value);
      return ok(undefined);
    } catch (error) {
      if (isQuotaExceededError(error)) {
        return err("STORAGE_UNAVAILABLE", "STORAGE_QUOTA_EXCEEDED", MSG_STORAGE_QUOTA);
      }
      return err("STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", MSG_STORAGE_UNAVAILABLE);
    }
  }

  private getStorage(): StorageLike | null {
    if (this.injectedStorage !== undefined) {
      return this.injectedStorage;
    }
    return resolveDefaultBrowserStorage();
  }

  private getEventSource(): StorageEventSource | null {
    if (this.injectedEventSource !== undefined) {
      return this.injectedEventSource;
    }
    if (this.resolvedDefaultEventSource === undefined) {
      this.resolvedDefaultEventSource = createDefaultBrowserEventSource(() => this.getStorage());
    }
    return this.resolvedDefaultEventSource;
  }

  private ensureSharedStorageListener(): void {
    if (this.sharedStorageListener !== null) return;
    const eventSource = this.getEventSource();
    if (eventSource === null) return;

    const handler: StorageEventListener = (event: StorageEventLike): void => {
      if (event.key === null) {
        this.emitChange({
          kind: "cleared",
          policyIdHex: null,
          source: "remote",
          deviceKeyDeleted: true,
        });
        return;
      }
      if (event.key === POLICY_HWM_STORAGE_KEY) {
        this.emitChange({
          kind: "hwm",
          policyIdHex: null,
          source: "remote",
        });
        return;
      }
      const policyIdHex = parsePolicyIdFromStorageKey(event.key);
      if (policyIdHex === null) return;

      if (event.newValue === null) {
        this.emitChange({
          kind: "removed",
          policyIdHex,
          source: "remote",
          revoked: true,
          deviceKeyDeleted: true,
        });
        return;
      }

      const parsed = parseStoredPolicyRecord(event.newValue, policyIdHex);
      if (!parsed.ok) {
        this.emitChange({
          kind: "corrupted",
          policyIdHex,
          source: "remote",
        });
        return;
      }

      const rec = parsed.value;
      this.emitChange({
        kind: "updated",
        policyIdHex,
        source: "remote",
        revoked: rec.revoked,
        exhausted: rec.maxCount > 0 && rec.usedCount >= rec.maxCount,
        deviceKeyDeleted: rec.mode === "device-bound" && rec.deviceKeyHex === undefined,
      });
    };

    this.sharedStorageListener = handler;
    eventSource.addEventListener("storage", handler);
  }

  private detachSharedStorageListener(): void {
    if (this.sharedStorageListener === null) return;
    const eventSource = this.getEventSource();
    if (eventSource !== null) {
      try {
        eventSource.removeEventListener("storage", this.sharedStorageListener);
      } catch {
        // Ignore cleanup failures.
      }
    }
    this.sharedStorageListener = null;
  }

  private emitChange(event: PolicyStoreChangeEvent): void {
    for (const listener of [...this.listeners]) {
      try {
        listener(event);
      } catch {
        // Subscriber errors must never disrupt policy state enforcement.
      }
    }
  }
}

/** Convenience factory for creating a browser-backed or test-injected `LocalPolicyManager`. */
export function createLocalPolicyManager(options?: LocalPolicyManagerOptions): LocalPolicyManager {
  return new LocalPolicyManager(options);
}

// Re-export wipeBytes for callers wiping transient DWK copies returned by resolveDeviceKey.
export { wipeBytes };
