import { describe, expect, it, vi } from "vitest";
import {
  EXPIRATION_DURATION_PRESETS_MS,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  POLICY_FLAGS,
  type ExpirationDurationPreset,
} from "../src/shared/index.js";
import {
  DEFAULT_LEASE_SETTLE_WINDOW_MS,
  MAX_CUSTOM_DURATION_MS,
  MIN_CUSTOM_DURATION_MS,
  POLICY_HWM_STORAGE_KEY,
  ZERO_POLICY_ID_HEX,
  bytesToLowerHex,
  evaluateCasVerification,
  evaluateEffectiveClock,
  lowerHexToBytes,
  parseHighWaterClockRecord,
  parseStoredPolicyRecord,
  parseUtcTimestampMs,
  policyStorageKey,
  resolveExpirationPolicyConfig,
  serializeHighWaterClockRecord,
  serializeStoredPolicyRecord,
  validateAuthenticatedEnvelopePolicy,
  type AuthenticatedEnvelopePolicy,
  type StoredPolicyRecord,
} from "../src/policy/index.js";
import {
  LocalPolicyManager,
  VolatileSessionPolicyVault,
  createLocalPolicyManager,
  type PolicyStoreChangeEvent,
  type StorageEventLike,
  type StorageEventListener,
  type StorageEventSource,
  type StorageLike,
} from "../src/policy-store/index.js";

// --- Deterministic Test Fakes (Injectable Storage & Cross-Tab Event Bus) ---

class FakeStorageEventBus {
  private readonly tabListeners = new Map<string, Set<StorageEventListener>>();

  forTab(tabId: string): StorageEventSource {
    let set = this.tabListeners.get(tabId);
    if (!set) {
      set = new Set<StorageEventListener>();
      this.tabListeners.set(tabId, set);
    }
    const targetSet = set;
    return {
      addEventListener(type, listener): void {
        if (type === "storage") targetSet.add(listener);
      },
      removeEventListener(type, listener): void {
        if (type === "storage") targetSet.delete(listener);
      },
    };
  }

  dispatchFrom(sourceTabId: string | null, event: StorageEventLike): void {
    for (const [tabId, listeners] of this.tabListeners.entries()) {
      if (sourceTabId !== null && tabId === sourceTabId) continue;
      for (const listener of [...listeners]) {
        listener(event);
      }
    }
  }
}

class FakeStorage implements StorageLike {
  readonly data = new Map<string, string>();
  getCalls = 0;
  setCalls = 0;
  removeCalls = 0;

  throwOnGet: Error | null = null;
  throwOnSet: Error | null = null;
  throwOnRemove: Error | null = null;
  throwOnLength: Error | null = null;

  constructor(private readonly bus?: FakeStorageEventBus) {}

  get length(): number {
    if (this.throwOnLength) throw this.throwOnLength;
    return this.data.size;
  }

  getItem(key: string): string | null {
    this.getCalls++;
    if (this.throwOnGet) throw this.throwOnGet;
    return this.data.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.setCalls++;
    if (this.throwOnSet) throw this.throwOnSet;
    const oldValue = this.data.get(key) ?? null;
    this.data.set(key, value);
    this.bus?.dispatchFrom(null, { key, newValue: value, oldValue });
  }

  removeItem(key: string): void {
    this.removeCalls++;
    if (this.throwOnRemove) throw this.throwOnRemove;
    const oldValue = this.data.get(key) ?? null;
    this.data.delete(key);
    this.bus?.dispatchFrom(null, { key, newValue: null, oldValue });
  }

  key(index: number): string | null {
    if (this.throwOnGet) throw this.throwOnGet;
    const keys = [...this.data.keys()];
    return keys[index] ?? null;
  }

  clearAll(): void {
    this.data.clear();
    this.bus?.dispatchFrom(null, { key: null, newValue: null, oldValue: null });
  }

  snapshot(): Map<string, string> {
    return new Map(this.data);
  }

  restore(snap: Map<string, string>): void {
    this.data.clear();
    for (const [k, v] of snap.entries()) {
      this.data.set(k, v);
    }
  }

  clone(): FakeStorage {
    const copy = new FakeStorage();
    copy.restore(this.snapshot());
    return copy;
  }

  /** Create a tab-scoped proxy that dispatches `storage` events only to OTHER tabs. */
  viewForTab(tabId: string): StorageLike {
    return createTabStorageView(this, tabId, this.bus);
  }
}

function createTabStorageView(
  parent: FakeStorage,
  tabId: string,
  bus?: FakeStorageEventBus,
): StorageLike {
  return {
    get length(): number {
      return parent.length;
    },
    getItem(key: string): string | null {
      return parent.getItem(key);
    },
    setItem(key: string, value: string): void {
      parent.setCalls++;
      if (parent.throwOnSet) throw parent.throwOnSet;
      const oldValue = parent.data.get(key) ?? null;
      parent.data.set(key, value);
      bus?.dispatchFrom(tabId, { key, newValue: value, oldValue });
    },
    removeItem(key: string): void {
      parent.removeCalls++;
      if (parent.throwOnRemove) throw parent.throwOnRemove;
      const oldValue = parent.data.get(key) ?? null;
      parent.data.delete(key);
      bus?.dispatchFrom(tabId, { key, newValue: null, oldValue });
    },
    key(index: number): string | null {
      return parent.key(index);
    },
  };
}

function makeQuotaError(): Error {
  const e = new Error("Storage quota exceeded");
  e.name = "QuotaExceededError";
  return e;
}

function makeSecurityError(): Error {
  const e = new Error("Storage access denied");
  e.name = "SecurityError";
  return e;
}

function makePolicyIdHex(seedByte: number): string {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = (seedByte + i * 17) & 0xff;
  }
  if (bytes.every((b) => b === 0)) bytes[0] = 1;
  return bytesToLowerHex(bytes);
}

function makeDeviceKey(seedByte: number): Uint8Array {
  const key = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    key[i] = (seedByte * 7 + i * 13 + 1) & 0xff;
  }
  return key;
}

function makeAuthPolicy(overrides: Partial<AuthenticatedEnvelopePolicy> = {}): AuthenticatedEnvelopePolicy {
  const expiresAtMs = overrides.expiresAtMs ?? 0;
  const maxExtractions = overrides.maxExtractions ?? 0;
  const expireOnSessionEnd = overrides.expireOnSessionEnd ?? false;
  const isDeviceBound = overrides.isDeviceBound ?? expireOnSessionEnd;
  let policyFlags = 0;
  if (expiresAtMs > 0) policyFlags |= POLICY_FLAGS.HAS_EXPIRES_AT_MS;
  if (maxExtractions > 0) policyFlags |= POLICY_FLAGS.HAS_MAX_EXTRACTIONS;
  if (isDeviceBound) policyFlags |= POLICY_FLAGS.IS_DEVICE_BOUND;
  if (expireOnSessionEnd) policyFlags |= POLICY_FLAGS.EXPIRE_ON_SESSION_END;
  return {
    policyFlags: overrides.policyFlags ?? policyFlags,
    policyIdHex: overrides.policyIdHex ?? makePolicyIdHex(0x11),
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
  };
}

const BASE_NOW = 1_760_000_000_000;

// ============================================================================
// 1. Pure Hex, UTC Parsing, All 10 Duration Presets & Config Validation
// ============================================================================

describe("Pure Expiration Policy Evaluation (src/policy/evaluate.ts)", () => {
  it("bytesToLowerHex and lowerHexToBytes round-trip strictly and reject malformed hex", () => {
    const raw = makeDeviceKey(0x2a);
    const hex = bytesToLowerHex(raw);
    expect(hex).toMatch(/^[0-9a-f]{64}$/);
    expect(lowerHexToBytes(hex, 32)).toEqual(raw);

    // Reject uppercase, odd length, non-hex, wrong length, non-string.
    expect(lowerHexToBytes(hex.toUpperCase(), 32)).toBeNull();
    expect(lowerHexToBytes("abc")).toBeNull();
    expect(lowerHexToBytes("zzzz", 2)).toBeNull();
    expect(lowerHexToBytes(hex, 16)).toBeNull();
    expect(lowerHexToBytes(123 as unknown as string)).toBeNull();
  });

  it("parseUtcTimestampMs parses strict UTC timestamps and rejects invalid calendar dates", () => {
    const okMin = parseUtcTimestampMs("2030-05-15T14:30Z");
    expect(okMin.ok).toBe(true);
    if (okMin.ok) {
      expect(okMin.value).toBe(Date.UTC(2030, 4, 15, 14, 30, 0, 0));
    }

    const okMs = parseUtcTimestampMs("2030-05-15T14:30:45.12Z");
    expect(okMs.ok).toBe(true);
    if (okMs.ok) {
      expect(okMs.value).toBe(Date.UTC(2030, 4, 15, 14, 30, 45, 120));
    }

    expect(parseUtcTimestampMs("2030-02-31T00:00Z").ok).toBe(false);
    expect(parseUtcTimestampMs("2030-05-15T14:30+02:00").ok).toBe(false);
    expect(parseUtcTimestampMs("not-a-date").ok).toBe(false);
  });

  it("resolves all 10 duration presets accurately (9 named presets + customDurationMs)", () => {
    const expectedPresets: ReadonlyArray<readonly [ExpirationDurationPreset, number]> = [
      ["5m", 300_000],
      ["15m", 900_000],
      ["30m", 1_800_000],
      ["1h", 3_600_000],
      ["6h", 21_600_000],
      ["24h", 86_400_000],
      ["3d", 259_200_000],
      ["7d", 604_800_000],
      ["30d", 2_592_000_000],
    ];

    expect(Object.keys(EXPIRATION_DURATION_PRESETS_MS)).toHaveLength(9);

    for (const [preset, expectedDelta] of expectedPresets) {
      const res = resolveExpirationPolicyConfig({ durationPreset: preset }, BASE_NOW);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;
      expect(res.value.expiresAtMs).toBe(BASE_NOW + expectedDelta);
      expect(res.value.policyFlags).toBe(POLICY_FLAGS.HAS_EXPIRES_AT_MS);
      expect(res.value.requiresLocalPolicyRecord).toBe(false);
      expect(res.value.requiresPersistentStorage).toBe(false);
    }

    // 10th preset: customDurationMs bounds [60_000, 3650 * 86_400_000].
    const minCustom = resolveExpirationPolicyConfig(
      { customDurationMs: MIN_CUSTOM_DURATION_MS },
      BASE_NOW,
    );
    expect(minCustom.ok).toBe(true);
    if (minCustom.ok) expect(minCustom.value.expiresAtMs).toBe(BASE_NOW + 60_000);

    const maxCustom = resolveExpirationPolicyConfig(
      { customDurationMs: MAX_CUSTOM_DURATION_MS },
      BASE_NOW,
    );
    expect(maxCustom.ok).toBe(true);
    if (maxCustom.ok) expect(maxCustom.value.expiresAtMs).toBe(BASE_NOW + 3_650 * 86_400_000);

    // Reject out-of-bounds custom durations and invalid presets (including Object.prototype keys).
    expect(resolveExpirationPolicyConfig({ customDurationMs: MIN_CUSTOM_DURATION_MS - 1 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ customDurationMs: MAX_CUSTOM_DURATION_MS + 1 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ customDurationMs: 60_000.5 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ customDurationMs: Number.NaN }, BASE_NOW).ok).toBe(false);
    expect(
      resolveExpirationPolicyConfig(
        { durationPreset: "toString" as ExpirationDurationPreset },
        BASE_NOW,
      ).ok,
    ).toBe(false);
    expect(
      resolveExpirationPolicyConfig(
        { durationPreset: "__proto__" as ExpirationDurationPreset },
        BASE_NOW,
      ).ok,
    ).toBe(false);
  });

  it("enforces UTC timestamp bounds, maxExtractions bounds, conflicting specs, and expireOnSessionEnd => isDeviceBound", () => {
    // Default never policy.
    const neverRes = resolveExpirationPolicyConfig(undefined, BASE_NOW);
    expect(neverRes.ok).toBe(true);
    if (neverRes.ok) {
      expect(neverRes.value.policyFlags).toBe(0);
      expect(neverRes.value.expiresAtMs).toBe(0);
      expect(neverRes.value.maxExtractions).toBe(0);
      expect(neverRes.value.isDeviceBound).toBe(false);
      expect(neverRes.value.expireOnSessionEnd).toBe(false);
      expect(neverRes.value.requiresPersistentStorage).toBe(false);
    }

    // Valid future UTC timestamp + max bound.
    expect(resolveExpirationPolicyConfig({ expiresAtMs: BASE_NOW + 1 }, BASE_NOW).ok).toBe(true);
    expect(resolveExpirationPolicyConfig({ expiresAtMs: MAX_EXPIRY_TIMESTAMP_MS }, BASE_NOW).ok).toBe(true);
    // Reject past, equal, or > MAX_EXPIRY_TIMESTAMP_MS.
    expect(resolveExpirationPolicyConfig({ expiresAtMs: BASE_NOW }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ expiresAtMs: BASE_NOW - 1 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ expiresAtMs: MAX_EXPIRY_TIMESTAMP_MS + 1 }, BASE_NOW).ok).toBe(false);

    // Reject conflicting time specs.
    expect(
      resolveExpirationPolicyConfig({ durationPreset: "5m", customDurationMs: 120_000 }, BASE_NOW).ok,
    ).toBe(false);
    expect(
      resolveExpirationPolicyConfig({ durationPreset: "5m", expiresAtMs: BASE_NOW + 60_000 }, BASE_NOW).ok,
    ).toBe(false);

    // maxExtractions boundaries.
    expect(resolveExpirationPolicyConfig({ maxExtractions: 0 }, BASE_NOW).ok).toBe(true);
    expect(resolveExpirationPolicyConfig({ maxExtractions: 1 }, BASE_NOW).ok).toBe(true);
    expect(resolveExpirationPolicyConfig({ maxExtractions: MAX_EXTRACTION_LIMIT }, BASE_NOW).ok).toBe(true);
    expect(resolveExpirationPolicyConfig({ maxExtractions: -1 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ maxExtractions: MAX_EXTRACTION_LIMIT + 1 }, BASE_NOW).ok).toBe(false);
    expect(resolveExpirationPolicyConfig({ maxExtractions: 1.5 }, BASE_NOW).ok).toBe(false);

    // expireOnSessionEnd => isDeviceBound = true (even when isDeviceBound omitted or false).
    const sess = resolveExpirationPolicyConfig(
      { expireOnSessionEnd: true, isDeviceBound: false, durationPreset: "1h", maxExtractions: 2 },
      BASE_NOW,
    );
    expect(sess.ok).toBe(true);
    if (sess.ok) {
      expect(sess.value.isDeviceBound).toBe(true);
      expect(sess.value.expireOnSessionEnd).toBe(true);
      expect(sess.value.policyFlags).toBe(
        POLICY_FLAGS.HAS_EXPIRES_AT_MS |
          POLICY_FLAGS.HAS_MAX_EXTRACTIONS |
          POLICY_FLAGS.IS_DEVICE_BOUND |
          POLICY_FLAGS.EXPIRE_ON_SESSION_END,
      );
      expect(sess.value.requiresLocalPolicyRecord).toBe(true);
      expect(sess.value.requiresPersistentStorage).toBe(false);
    }
  });

  it("validates wire AuthenticatedEnvelopePolicy invariants strictly", () => {
    const valid = makeAuthPolicy({ expiresAtMs: BASE_NOW + 60_000, maxExtractions: 1, isDeviceBound: true });
    expect(validateAuthenticatedEnvelopePolicy(valid).ok).toBe(true);

    // Reserved bits 4..7 -> UNSUPPORTED_VERSION.
    const reservedRes = validateAuthenticatedEnvelopePolicy({ ...valid, policyFlags: 0x10 });
    expect(reservedRes.ok).toBe(false);
    if (!reservedRes.ok) expect(reservedRes.error.code).toBe("UNSUPPORTED_VERSION");

    // expireOnSessionEnd without isDeviceBound -> MALFORMED_ENVELOPE.
    const badSess = validateAuthenticatedEnvelopePolicy({
      policyFlags: POLICY_FLAGS.EXPIRE_ON_SESSION_END,
      policyIdHex: makePolicyIdHex(1),
      expiresAtMs: 0,
      maxExtractions: 0,
      isDeviceBound: false,
      expireOnSessionEnd: true,
    });
    expect(badSess.ok).toBe(false);

    // All-zero policyIdHex disallowed when maxExtractions > 0 or isDeviceBound.
    const zeroStateful = validateAuthenticatedEnvelopePolicy({
      ...valid,
      policyIdHex: ZERO_POLICY_ID_HEX,
    });
    expect(zeroStateful.ok).toBe(false);
  });

  it("strictly validates StoredPolicyRecord & HighWaterClockRecord JSON and blocks prototype pollution", () => {
    const id = makePolicyIdHex(0x42);
    const dwkHex = bytesToLowerHex(makeDeviceKey(0x42));
    const validRec: StoredPolicyRecord = {
      v: 1,
      mode: "device-bound",
      policyIdHex: id,
      deviceKeyHex: dwkHex,
      usedCount: 2,
      maxCount: 5,
      expiresAtMs: BASE_NOW + 60_000,
      revoked: false,
      revSeq: 2,
      leaseTabId: "abcdef0123456789",
      updatedAtMs: BASE_NOW,
    };

    const json = serializeStoredPolicyRecord(validRec);
    const parsed = parseStoredPolicyRecord(json, id);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.value).toEqual(validRec);

    // Pretty-printed JSON also passes.
    expect(parseStoredPolicyRecord(JSON.stringify(validRec, null, 2), id).ok).toBe(true);

    // Mismatched expectedPolicyIdHex fails closed.
    const wrongId = parseStoredPolicyRecord(json, makePolicyIdHex(0x99));
    expect(wrongId.ok).toBe(false);
    if (!wrongId.ok) {
      expect(wrongId.error.code).toBe("STORAGE_UNAVAILABLE");
      expect(wrongId.error.reason).toBe("POLICY_RECORD_CORRUPTED");
    }

    // Prototype pollution (raw & unicode-escaped), duplicate keys, invalid fields.
    const hostilePayloads = [
      `{"__proto__":{"polluted":true},"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"\\u005f\\u005fproto\\u005f\\u005f":1,"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"constructor":1,"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"prototype":1,"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      // Duplicate key trying to reset usedCount from 5 -> 0!
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":5,"usedCount":0,"maxCount":5,"expiresAtMs":0,"revoked":false,"revSeq":5,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      // Negative count, float, NaN, uppercase hex, deviceKeyHex on ledger, extra key.
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":-1,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":1.5,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id.toUpperCase()}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","deviceKeyHex":"${dwkHex}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"device-bound","policyIdHex":"${id}","deviceKeyHex":"${dwkHex.toUpperCase()}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"device-bound","policyIdHex":"${id}","deviceKeyHex":"deadbeef","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":2,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":"false","revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW}}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id}","usedCount":0,"maxCount":1,"expiresAtMs":0,"revoked":false,"revSeq":0,"leaseTabId":"","updatedAtMs":${BASE_NOW},"extra":1}`,
      `{"v":1,"mode":"ledger","policyIdHex":"${id}"`,
    ];

    for (const payload of hostilePayloads) {
      const res = parseStoredPolicyRecord(payload, id);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("STORAGE_UNAVAILABLE");
        expect(res.error.reason).toBe("POLICY_RECORD_CORRUPTED");
      }
    }

    // Verify Object.prototype was never polluted.
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();

    // HWM parser checks.
    const validHwm = parseHighWaterClockRecord(
      serializeHighWaterClockRecord({ v: 1, maxSeenUtcMs: BASE_NOW }),
    );
    expect(validHwm.ok).toBe(true);
    if (validHwm.ok) expect(validHwm.value.maxSeenUtcMs).toBe(BASE_NOW);

    for (const badHwm of [
      `{"__proto__":1,"v":1,"maxSeenUtcMs":${BASE_NOW}}`,
      `{"v":1,"maxSeenUtcMs":${BASE_NOW},"maxSeenUtcMs":0}`,
      `{"v":1,"maxSeenUtcMs":-5}`,
      `{"v":1,"maxSeenUtcMs":${MAX_EXPIRY_TIMESTAMP_MS + 1}}`,
      `{"v":2,"maxSeenUtcMs":${BASE_NOW}}`,
      `{"v":1,"maxSeenUtcMs":"${BASE_NOW}"}`,
      `truncated`,
    ]) {
      const res = parseHighWaterClockRecord(badHwm);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("STORAGE_UNAVAILABLE");
        expect(res.error.reason).toBe("POLICY_RECORD_CORRUPTED");
      }
    }
  });
});

// ============================================================================
// 2. All 8 Expiration Modes via LocalPolicyManager & VolatileSessionPolicyVault
// ============================================================================

describe("All 8 Expiration Modes & Isolated Policy Store", () => {
  it("Mode 1 (never): performs ZERO storage reads/writes on register and ZERO writes on claim", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    const policyIdHex = makePolicyIdHex(1);

    const reg = mgr.registerSealedPolicy({
      policyIdHex,
      expiresAtMs: 0,
      maxExtractions: 0,
      isDeviceBound: false,
      expireOnSessionEnd: false,
    });
    expect(reg.ok).toBe(true);
    expect(storage.getCalls).toBe(0);
    expect(storage.setCalls).toBe(0);

    const policy = makeAuthPolicy({ policyIdHex });
    for (let i = 0; i < 3; i++) {
      const claim = await mgr.claimPolicy(policy);
      expect(claim.ok).toBe(true);
      if (claim.ok) {
        expect(claim.summary.remainingExtractions).toBeNull();
        expect(claim.summary.usedExtractions).toBe(0);
      }
    }
    expect(storage.setCalls).toBe(0);
    expect(storage.data.size).toBe(0);
  });

  it("Mode 2 (duration) & Mode 3 (utc-timestamp): portable performs ZERO writes and expires at >= expiresAtMs", async () => {
    let clock = BASE_NOW;
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => clock, settleWindowMs: 0 });

    const resolved = resolveExpirationPolicyConfig({ durationPreset: "5m" }, clock);
    expect(resolved.ok).toBe(true);
    if (!resolved.ok) return;

    const policyIdHex = makePolicyIdHex(2);
    const reg = mgr.registerSealedPolicy({
      policyIdHex,
      expiresAtMs: resolved.value.expiresAtMs,
      maxExtractions: 0,
      isDeviceBound: false,
      expireOnSessionEnd: false,
    });
    expect(reg.ok).toBe(true);
    expect(storage.setCalls).toBe(0);

    const policy = makeAuthPolicy({ policyIdHex, expiresAtMs: resolved.value.expiresAtMs });

    // 1 ms before expiry -> allowed, zero writes.
    clock = resolved.value.expiresAtMs - 1;
    const before = await mgr.claimPolicy(policy);
    expect(before.ok).toBe(true);
    expect(storage.setCalls).toBe(0);

    // Exact expiry boundary -> denied with TIMESTAMP_EXPIRED, still zero writes.
    clock = resolved.value.expiresAtMs;
    const atBoundary = await mgr.claimPolicy(policy);
    expect(atBoundary.ok).toBe(false);
    if (!atBoundary.ok) {
      expect(atBoundary.code).toBe("ENVELOPE_EXPIRED");
      expect(atBoundary.reason).toBe("TIMESTAMP_EXPIRED");
    }
    expect(storage.setCalls).toBe(0);

    // Mode 3 (explicit UTC timestamp, device-bound): deletes DWK on expiry.
    const utcRes = parseUtcTimestampMs("2030-01-01T00:00Z");
    expect(utcRes.ok).toBe(true);
    if (!utcRes.ok) return;

    const dbId = makePolicyIdHex(3);
    const dwk = makeDeviceKey(3);
    clock = utcRes.value - 60_000;
    const dbReg = mgr.registerSealedPolicy({
      policyIdHex: dbId,
      expiresAtMs: utcRes.value,
      maxExtractions: 0,
      isDeviceBound: true,
      expireOnSessionEnd: false,
      deviceKey: dwk,
    });
    expect(dbReg.ok).toBe(true);
    expect(mgr.resolveDeviceKey(dbId).ok).toBe(true);

    clock = utcRes.value;
    const expiredClaim = await mgr.claimPolicy(
      makeAuthPolicy({ policyIdHex: dbId, expiresAtMs: utcRes.value, isDeviceBound: true }),
    );
    expect(expiredClaim.ok).toBe(false);
    if (!expiredClaim.ok) {
      expect(expiredClaim.code).toBe("ENVELOPE_EXPIRED");
      expect(expiredClaim.reason).toBe("TIMESTAMP_EXPIRED");
    }
    // DWK must be immediately deleted from storage.
    const storedAfter = storage.data.get(policyStorageKey(dbId));
    expect(storedAfter).toBeDefined();
    expect(storedAfter!).not.toContain(bytesToLowerHex(dwk));
  });

  it("Mode 4 (single-use, maxExtractions = 1): portable baseline init & device-bound immediate DWK deletion", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    // Portable single-use opened on fresh browser profile (R === null baseline init!).
    const portableId = makePolicyIdHex(4);
    const portablePolicy = makeAuthPolicy({ policyIdHex: portableId, maxExtractions: 1 });
    const first = await mgr.claimPolicy(portablePolicy);
    expect(first.ok).toBe(true);
    if (first.ok) {
      expect(first.summary.usedExtractions).toBe(1);
      expect(first.summary.remainingExtractions).toBe(0);
    }
    const second = await mgr.claimPolicy(portablePolicy);
    expect(second.ok).toBe(false);
    if (!second.ok) {
      expect(second.code).toBe("ENVELOPE_EXPIRED");
      expect(second.reason).toBe("EXTRACTION_LIMIT_REACHED");
    }

    // Device-bound single-use: DWK deleted immediately upon 1st claim.
    const dbId = makePolicyIdHex(5);
    const dwk = makeDeviceKey(5);
    expect(
      mgr.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: 0,
        maxExtractions: 1,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    const lookup1 = mgr.resolveDeviceKey(dbId);
    expect(lookup1.ok).toBe(true);
    if (lookup1.ok) expect(lookup1.deviceKey).toEqual(dwk);

    const dbClaim1 = await mgr.claimPolicy(
      makeAuthPolicy({ policyIdHex: dbId, maxExtractions: 1, isDeviceBound: true }),
    );
    expect(dbClaim1.ok).toBe(true);

    // DWK MUST be gone from localStorage immediately.
    const rawRec = storage.data.get(policyStorageKey(dbId));
    expect(rawRec).toBeDefined();
    expect(rawRec!).not.toContain(bytesToLowerHex(dwk));
    const parsedRec = parseStoredPolicyRecord(rawRec, dbId);
    expect(parsedRec.ok).toBe(true);
    if (parsedRec.ok) {
      expect(parsedRec.value.deviceKeyHex).toBeUndefined();
      expect(parsedRec.value.revoked).toBe(true);
      expect(parsedRec.value.usedCount).toBe(1);
    }

    const lookup2 = mgr.resolveDeviceKey(dbId);
    expect(lookup2.ok).toBe(false);
    if (!lookup2.ok) {
      expect(lookup2.code).toBe("ENVELOPE_EXPIRED");
      expect(lookup2.reason).toBe("EXTRACTION_LIMIT_REACHED");
    }
  });

  it("Mode 5 (max-extractions = N): allows exact N opens then deletes DWK and blocks N+1", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    const id = makePolicyIdHex(6);
    const dwk = makeDeviceKey(6);
    const dwkHex = bytesToLowerHex(dwk);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: id,
        expiresAtMs: 0,
        maxExtractions: 3,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    const policy = makeAuthPolicy({ policyIdHex: id, maxExtractions: 3, isDeviceBound: true });

    for (let i = 1; i <= 3; i++) {
      const keyRes = mgr.resolveDeviceKey(id);
      expect(keyRes.ok).toBe(true);
      const claimRes = await mgr.claimPolicy(policy);
      expect(claimRes.ok).toBe(true);
      if (claimRes.ok) {
        expect(claimRes.summary.usedExtractions).toBe(i);
        expect(claimRes.summary.remainingExtractions).toBe(3 - i);
      }
      const raw = storage.data.get(policyStorageKey(id))!;
      if (i < 3) {
        expect(raw).toContain(dwkHex);
      } else {
        expect(raw).not.toContain(dwkHex);
      }
    }

    const fourth = await mgr.claimPolicy(policy);
    expect(fourth.ok).toBe(false);
    if (!fourth.ok) {
      expect(fourth.code).toBe("ENVELOPE_EXPIRED");
      expect(fourth.reason).toBe("EXTRACTION_LIMIT_REACHED");
    }
  });

  it("Mode 6 (session-only): strictly volatile RAM, ZERO localStorage access, .clear() calls .fill(0) on DWKs", async () => {
    const throwingStorage = new FakeStorage();
    throwingStorage.throwOnGet = makeSecurityError();
    throwingStorage.throwOnSet = makeSecurityError();

    const vault = new VolatileSessionPolicyVault();
    const mgr = new LocalPolicyManager({
      storage: throwingStorage,
      eventSource: null,
      nowMs: () => BASE_NOW,
      volatileVault: vault,
      settleWindowMs: 0,
    });

    const id = makePolicyIdHex(7);
    const dwk = makeDeviceKey(7);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: id,
        expiresAtMs: BASE_NOW + 60_000,
        maxExtractions: 2,
        isDeviceBound: true,
        expireOnSessionEnd: true,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Zero localStorage calls despite throwing storage!
    expect(throwingStorage.getCalls).toBe(0);
    expect(throwingStorage.setCalls).toBe(0);

    // resolveDeviceKey returns an independent defensive copy: caller wiping copy must NOT wipe vault RAM!
    const key1 = mgr.resolveDeviceKey(id);
    expect(key1.ok).toBe(true);
    if (key1.ok) {
      expect(key1.deviceKey).toEqual(dwk);
      key1.deviceKey.fill(0);
    }

    const key2 = mgr.resolveDeviceKey(id);
    expect(key2.ok).toBe(true);
    if (key2.ok) expect(key2.deviceKey).toEqual(dwk);

    // Claim #1 succeeds, still keeps key in RAM for claim #2.
    const policy = makeAuthPolicy({
      policyIdHex: id,
      expiresAtMs: BASE_NOW + 60_000,
      maxExtractions: 2,
      isDeviceBound: true,
      expireOnSessionEnd: true,
    });
    const claim1 = await mgr.claimPolicy(policy);
    expect(claim1.ok).toBe(true);
    expect(vault.hasActiveDeviceKey(id)).toBe(true);

    // Clear Session wipes all 32-byte DWKs via Uint8Array.prototype.fill(0).
    const fillSpy = vi.spyOn(Uint8Array.prototype, "fill");
    try {
      mgr.clearVolatileSession();
      const zeroWiped32 = fillSpy.mock.calls.some((args, idx) => {
        const instance = fillSpy.mock.instances[idx];
        return args[0] === 0 && instance instanceof Uint8Array && instance.byteLength === 32;
      });
      expect(zeroWiped32).toBe(true);
    } finally {
      fillSpy.mockRestore();
    }

    expect(vault.size).toBe(0);
    expect(throwingStorage.getCalls).toBe(0);
    expect(throwingStorage.setCalls).toBe(0);

    const afterClear = await mgr.claimPolicy(policy);
    expect(afterClear.ok).toBe(false);
    if (!afterClear.ok) {
      expect(afterClear.code).toBe("ENVELOPE_EXPIRED");
      expect(afterClear.reason).toBe("DEVICE_KEY_MISSING_OR_DELETED");
    }
  });

  it("Mode 7 (revoke) & Mode 8 (delete-key, wipeAllPersistentPolicies, listManagedPolicies): never leaks DWK and preserves unrelated keys", async () => {
    const bus = new FakeStorageEventBus();
    const sharedStorage = new FakeStorage(bus);
    sharedStorage.data.set("unrelated_app_pref", "keep-me");

    const tabA = createLocalPolicyManager({
      storage: sharedStorage.viewForTab("tab-a"),
      eventSource: bus.forTab("tab-a"),
      tabId: "tab-a",
      nowMs: () => BASE_NOW,
      settleWindowMs: 0,
    });
    const tabB = createLocalPolicyManager({
      storage: sharedStorage.viewForTab("tab-b"),
      eventSource: bus.forTab("tab-b"),
      tabId: "tab-b",
      nowMs: () => BASE_NOW,
      settleWindowMs: 0,
    });

    // Ephemeral default tabId check (32 lowercase hex via crypto.getRandomValues, unique).
    const autoTab1 = new LocalPolicyManager({ storage: null, eventSource: null });
    const autoTab2 = new LocalPolicyManager({ storage: null, eventSource: null });
    expect(autoTab1.tabId).toMatch(/^[0-9a-f]{32}$/);
    expect(autoTab2.tabId).toMatch(/^[0-9a-f]{32}$/);
    expect(autoTab1.tabId).not.toBe(autoTab2.tabId);

    const remoteEventsOnB: PolicyStoreChangeEvent[] = [];
    const unsubscribeB = tabB.subscribe((evt) => remoteEventsOnB.push(evt));

    // Register 1 persistent device-bound, 1 session-only, and revoke 1 portable `never`.
    const dbId = makePolicyIdHex(8);
    const dbKey = makeDeviceKey(8);
    const dbKeyHex = bytesToLowerHex(dbKey);
    const sessId = makePolicyIdHex(9);
    const sessKey = makeDeviceKey(9);
    const sessKeyHex = bytesToLowerHex(sessKey);
    const portableId = makePolicyIdHex(10);

    expect(
      tabA.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: 0,
        maxExtractions: 5,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dbKey,
      }).ok,
    ).toBe(true);

    expect(
      tabA.registerSealedPolicy({
        policyIdHex: sessId,
        expiresAtMs: 0,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: true,
        deviceKey: sessKey,
      }).ok,
    ).toBe(true);

    // listManagedPolicies NEVER exposes deviceKeyHex or raw key bytes!
    const listed = tabA.listManagedPolicies();
    expect(listed).toHaveLength(2);
    const serializedList = JSON.stringify(listed);
    expect(serializedList).not.toContain(dbKeyHex);
    expect(serializedList).not.toContain(sessKeyHex);
    expect(serializedList).not.toContain("deviceKeyHex");

    // Mode 7: Manual revoke of portable `never` policy blocks future read-only opens.
    expect(tabA.revokePolicy(portableId).ok).toBe(true);
    const revokedPortable = await tabB.claimPolicy(makeAuthPolicy({ policyIdHex: portableId }));
    expect(revokedPortable.ok).toBe(false);
    if (!revokedPortable.ok) {
      expect(revokedPortable.code).toBe("ENVELOPE_EXPIRED");
      expect(revokedPortable.reason).toBe("REVOKED_LOCALLY");
    }

    // Mode 8: Manual deleteDeviceKey removes DWK and notifies Tab B via storage event.
    expect(tabA.deleteDeviceKey(dbId).ok).toBe(true);
    expect(sharedStorage.data.get(policyStorageKey(dbId))!).not.toContain(dbKeyHex);
    expect(
      remoteEventsOnB.some(
        (e) => e.source === "remote" && e.policyIdHex === dbId && e.revoked && e.deviceKeyDeleted,
      ),
    ).toBe(true);
    expect(tabB.resolveDeviceKey(dbId).ok).toBe(false);

    // Clear Session preserves persistent records while wiping session RAM.
    tabA.clearVolatileSession();
    expect(tabA.volatileVault.size).toBe(0);
    expect(sharedStorage.data.has(policyStorageKey(portableId))).toBe(true);

    // Explicit wipeAllPersistentPolicies deletes all ge_policy_v1:* keys and keeps unrelated keys!
    const wipeRes = tabA.wipeAllPersistentPolicies();
    expect(wipeRes.ok).toBe(true);
    if (wipeRes.ok) expect(wipeRes.value).toBeGreaterThanOrEqual(3); // dbId, portableId, __hwm
    expect(sharedStorage.data.get("unrelated_app_pref")).toBe("keep-me");
    expect([...sharedStorage.data.keys()].filter((k) => k.startsWith("ge_policy_v1:"))).toHaveLength(0);

    unsubscribeB();
    tabA.dispose();
    tabB.dispose();
  });
});

// ============================================================================
// 3. Mandatory 14-Scenario Threat & Failure Mode Matrix (EXPIRATION_POLICY.md §6)
// ============================================================================

describe("Mandatory 14-Scenario Threat & Failure Matrix (EXPIRATION_POLICY.md §6)", () => {
  it("Scenario 1: System-clock rollback blocked by monotonic __hwm and permanent DWK deletion", async () => {
    let clock = BASE_NOW;
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => clock, settleWindowMs: 0 });

    const expiresAt = BASE_NOW + 60_000;
    const portableId = makePolicyIdHex(101);
    const dbId = makePolicyIdHex(102);
    const dwk = makeDeviceKey(102);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: expiresAt,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Advance clock past expiry and trigger check -> advances __hwm AND deletes DWK.
    clock = expiresAt + 5_000;
    const dbExpired = await mgr.claimPolicy(
      makeAuthPolicy({ policyIdHex: dbId, expiresAtMs: expiresAt, isDeviceBound: true }),
    );
    expect(dbExpired.ok).toBe(false);
    if (!dbExpired.ok) expect(dbExpired.reason).toBe("TIMESTAMP_EXPIRED");

    // Roll system clock BACKWARD below expiresAt!
    clock = BASE_NOW + 1_000;

    // Portable envelope in same profile is STILL blocked by __hwm!
    const portableRolledBack = await mgr.claimPolicy(
      makeAuthPolicy({ policyIdHex: portableId, expiresAtMs: expiresAt }),
    );
    expect(portableRolledBack.ok).toBe(false);
    if (!portableRolledBack.ok) {
      expect(portableRolledBack.code).toBe("ENVELOPE_EXPIRED");
      expect(portableRolledBack.reason).toBe("TIMESTAMP_EXPIRED");
    }

    // Device-bound envelope has DWK permanently deleted -> even if __hwm were removed, still unopenable!
    storage.data.delete(POLICY_HWM_STORAGE_KEY);
    const dbAfterRollback = mgr.resolveDeviceKey(dbId);
    expect(dbAfterRollback.ok).toBe(false);
    if (!dbAfterRollback.ok) expect(dbAfterRollback.code).toBe("ENVELOPE_EXPIRED");

    // Pure clock rollback detector check.
    const evalClock = evaluateEffectiveClock(BASE_NOW + 1_000, expiresAt + 5_000);
    expect(evalClock.ok).toBe(true);
    if (evalClock.ok) {
      expect(evalClock.value.rollbackDetected).toBe(true);
      expect(evalClock.value.effectiveNowMs).toBe(expiresAt + 5_000);
    }
  });

  it("Scenario 2: Browser reload preserves persistent counters/DWKs/tombstones and wipes session-only DWKs", async () => {
    const storage = new FakeStorage();
    const beforeReload = new LocalPolicyManager({
      storage,
      eventSource: null,
      nowMs: () => BASE_NOW,
      settleWindowMs: 0,
    });

    const portableCapId = makePolicyIdHex(103);
    const persistentDbId = makePolicyIdHex(104);
    const persistentDwk = makeDeviceKey(104);
    const sessionId = makePolicyIdHex(105);
    const sessionDwk = makeDeviceKey(105);

    // 1st extraction of 2-use portable envelope.
    const pCap = makeAuthPolicy({ policyIdHex: portableCapId, maxExtractions: 2 });
    expect((await beforeReload.claimPolicy(pCap)).ok).toBe(true);

    // Persistent device-bound + session-only envelopes.
    expect(
      beforeReload.registerSealedPolicy({
        policyIdHex: persistentDbId,
        expiresAtMs: 0,
        maxExtractions: 2,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: persistentDwk,
      }).ok,
    ).toBe(true);
    expect(
      beforeReload.registerSealedPolicy({
        policyIdHex: sessionId,
        expiresAtMs: 0,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: true,
        deviceKey: sessionDwk,
      }).ok,
    ).toBe(true);

    // Simulate page reload: brand-new manager with fresh volatile RAM on the same localStorage.
    const afterReload = new LocalPolicyManager({
      storage,
      eventSource: null,
      nowMs: () => BASE_NOW + 1_000,
      settleWindowMs: 0,
    });

    // Persistent portable counter survived reload (only 1 extraction left!).
    const secondCap = await afterReload.claimPolicy(pCap);
    expect(secondCap.ok).toBe(true);
    if (secondCap.ok) expect(secondCap.summary.remainingExtractions).toBe(0);
    expect((await afterReload.claimPolicy(pCap)).ok).toBe(false);

    // Persistent DWK survived reload.
    const dbKeyAfter = afterReload.resolveDeviceKey(persistentDbId);
    expect(dbKeyAfter.ok).toBe(true);
    if (dbKeyAfter.ok) expect(dbKeyAfter.deviceKey).toEqual(persistentDwk);

    // Session-only DWK lost on reload (by design).
    const sessKeyAfter = afterReload.resolveDeviceKey(sessionId);
    expect(sessKeyAfter.ok).toBe(false);
    if (!sessKeyAfter.ok) expect(sessKeyAfter.reason).toBe("DEVICE_KEY_MISSING_OR_DELETED");
  });

  it("Scenario 3: Browser suspension / tab discard clears volatile session while keeping persistent ledger intact", () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    const persistentId = makePolicyIdHex(106);
    const sessionId = makePolicyIdHex(107);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: persistentId,
        expiresAtMs: 0,
        maxExtractions: 1,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: makeDeviceKey(106),
      }).ok,
    ).toBe(true);
    expect(
      mgr.registerSealedPolicy({
        policyIdHex: sessionId,
        expiresAtMs: 0,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: true,
        deviceKey: makeDeviceKey(107),
      }).ok,
    ).toBe(true);

    // Simulate tab discard -> dispose/clear volatile state.
    mgr.clearVolatileSession();
    expect(mgr.resolveDeviceKey(sessionId).ok).toBe(false);
    expect(mgr.resolveDeviceKey(persistentId).ok).toBe(true);
  });

  it("Scenario 4: Device sleep & wake across expiry boundary blocks portable and deletes device-bound DWK", async () => {
    let clock = BASE_NOW;
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => clock, settleWindowMs: 0 });

    const expiresAt = BASE_NOW + 30 * 60_000;
    const portablePolicy = makeAuthPolicy({ policyIdHex: makePolicyIdHex(108), expiresAtMs: expiresAt });
    const dbId = makePolicyIdHex(109);
    const dbPolicy = makeAuthPolicy({ policyIdHex: dbId, expiresAtMs: expiresAt, isDeviceBound: true });
    const dwk = makeDeviceKey(109);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: expiresAt,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Device sleeps for 2 hours and wakes past expiresAt.
    clock += 2 * 60 * 60_000;

    const pRes = await mgr.claimPolicy(portablePolicy);
    expect(pRes.ok).toBe(false);
    if (!pRes.ok) expect(pRes.reason).toBe("TIMESTAMP_EXPIRED");

    const dRes = mgr.resolveDeviceKey(dbId);
    expect(dRes.ok).toBe(false);
    if (!dRes.ok) expect(dRes.reason).toBe("TIMESTAMP_EXPIRED");
    expect(storage.data.get(policyStorageKey(dbId))!).not.toContain(bytesToLowerHex(dwk));

    const dClaim = await mgr.claimPolicy(dbPolicy);
    expect(dClaim.ok).toBe(false);
    if (!dClaim.ok) expect(dClaim.reason).toBe("TIMESTAMP_EXPIRED");
  });

  it("Scenario 5: Browser crash / corrupted JSON fails closed with STORAGE_UNAVAILABLE (never resets usedCount or __hwm)", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    const id = makePolicyIdHex(110);
    // Truncated JSON record.
    storage.data.set(policyStorageKey(id), '{"v":1,"mode":"device-bound","policyIdHex":');

    // Device-bound lookup fails closed.
    const lookup = mgr.resolveDeviceKey(id);
    expect(lookup.ok).toBe(false);
    if (!lookup.ok) {
      expect(lookup.code).toBe("STORAGE_UNAVAILABLE");
      expect(lookup.reason).toBe("POLICY_RECORD_CORRUPTED");
    }

    // Even portable `never` fails closed when an existing record for that policyId is corrupted!
    const portableNever = await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: id }));
    expect(portableNever.ok).toBe(false);
    if (!portableNever.ok) {
      expect(portableNever.code).toBe("STORAGE_UNAVAILABLE");
      expect(portableNever.reason).toBe("POLICY_RECORD_CORRUPTED");
    }

    // Corrupted record was NEVER overwritten/reset.
    expect(storage.data.get(policyStorageKey(id))).toBe('{"v":1,"mode":"device-bound","policyIdHex":');

    // Corrupted __hwm fails closed across ALL modes (including portable `never` and registration).
    storage.data.delete(policyStorageKey(id));
    storage.data.set(POLICY_HWM_STORAGE_KEY, '{"v":1,"maxSeenUtcMs":-999}');

    const neverWithBadHwm = await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: id }));
    expect(neverWithBadHwm.ok).toBe(false);
    if (!neverWithBadHwm.ok) {
      expect(neverWithBadHwm.code).toBe("STORAGE_UNAVAILABLE");
      expect(neverWithBadHwm.reason).toBe("POLICY_RECORD_CORRUPTED");
    }

    const regWithBadHwm = mgr.registerSealedPolicy({
      policyIdHex: id,
      expiresAtMs: 0,
      maxExtractions: 1,
      isDeviceBound: false,
      expireOnSessionEnd: false,
    });
    expect(regWithBadHwm.ok).toBe(false);
    if (!regWithBadHwm.ok) {
      expect(regWithBadHwm.error.code).toBe("STORAGE_UNAVAILABLE");
      expect(regWithBadHwm.error.reason).toBe("POLICY_RECORD_CORRUPTED");
    }
  });

  it("Scenario 6: Concurrent tabs (maxExtractions = 1 & 2) enforce async lease-settle CAS, deterministic tie-break, max 1 retry & cross-tab sync", async () => {
    // 6A: Both tabs race on maxExtractions = 1 (Tab A < Tab B; Tab A writes first, Tab B overwrites -> Tab B wins, Tab A loses).
    {
      const bus = new FakeStorageEventBus();
      const shared = new FakeStorage(bus);
      const id = makePolicyIdHex(111);
      const dwk = makeDeviceKey(111);

      let releaseSleepA!: () => void;
      let releaseSleepB!: () => void;
      const sleepA = (): Promise<void> => new Promise((r) => { releaseSleepA = r; });
      const sleepB = (): Promise<void> => new Promise((r) => { releaseSleepB = r; });

      const tabA = new LocalPolicyManager({
        storage: shared.viewForTab("aaaa"),
        eventSource: bus.forTab("aaaa"),
        tabId: "aaaa",
        nowMs: () => BASE_NOW,
        settleWindowMs: DEFAULT_LEASE_SETTLE_WINDOW_MS,
        sleep: sleepA,
      });
      const tabB = new LocalPolicyManager({
        storage: shared.viewForTab("zzzz"),
        eventSource: bus.forTab("zzzz"),
        tabId: "zzzz",
        nowMs: () => BASE_NOW,
        settleWindowMs: DEFAULT_LEASE_SETTLE_WINDOW_MS,
        sleep: sleepB,
      });

      expect(
        tabA.registerSealedPolicy({
          policyIdHex: id,
          expiresAtMs: 0,
          maxExtractions: 1,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: dwk,
        }).ok,
      ).toBe(true);

      const policy = makeAuthPolicy({ policyIdHex: id, maxExtractions: 1, isDeviceBound: true });

      // Simulate true simultaneous read of revSeq=0 before write by injecting a second identical race:
      // Start Tab A -> writes revSeq=1 ("aaaa"), enters settle sleep.
      const pA = tabA.claimPolicy(policy);
      // Restore revSeq=0 temporarily to model both tabs reading revSeq=0 at the exact same instant before IPC sync!
      const rawAfterA = shared.data.get(policyStorageKey(id))!;
      const initialRec = serializeStoredPolicyRecord({
        v: 1,
        mode: "device-bound",
        policyIdHex: id,
        deviceKeyHex: bytesToLowerHex(dwk),
        usedCount: 0,
        maxCount: 1,
        expiresAtMs: 0,
        revoked: false,
        revSeq: 0,
        leaseTabId: "",
        updatedAtMs: BASE_NOW,
      });
      shared.data.set(policyStorageKey(id), initialRec);
      // Tab B also reads revSeq=0 and writes revSeq=1 ("zzzz"), firing storage event to Tab A!
      const pB = tabB.claimPolicy(policy);
      // Tab B also receives Tab A's earlier write as an in-flight storage event.
      bus.dispatchFrom("aaaa", { key: policyStorageKey(id), newValue: rawAfterA });

      releaseSleepA();
      releaseSleepB();
      const [resA, resB] = await Promise.all([pA, pB]);

      // Exactly 1 winner ("zzzz" > "aaaa"), 1 CONCURRENT_EXTRACTION_CONFLICT, DWK deleted!
      expect(resA.ok).toBe(false);
      if (!resA.ok) {
        expect(resA.code).toBe("ENVELOPE_EXPIRED");
        expect(resA.reason).toBe("CONCURRENT_EXTRACTION_CONFLICT");
      }
      expect(resB.ok).toBe(true);
      expect(shared.data.get(policyStorageKey(id))!).not.toContain(bytesToLowerHex(dwk));
    }

    // 6B: Reverse write order where lexically smaller tab ("aaaa") overwrites "zzzz" -> FAIL CLOSED (0 winners, NEVER 2)!
    {
      const writtenA: StoredPolicyRecord = {
        v: 1,
        mode: "device-bound",
        policyIdHex: makePolicyIdHex(112),
        usedCount: 1,
        maxCount: 1,
        expiresAtMs: 0,
        revoked: true,
        revSeq: 1,
        leaseTabId: "aaaa",
        updatedAtMs: BASE_NOW,
      };
      const foreignZ: StoredPolicyRecord = { ...writtenA, leaseTabId: "zzzz" };

      // Tab A sees its own record in storage, PLUS foreign event from "zzzz" -> "aaaa" <= "zzzz" -> loses!
      const outA = evaluateCasVerification({
        written: writtenA,
        observed: writtenA,
        currentTabId: "aaaa",
        foreignEvents: [{ removed: false, corrupted: false, record: foreignZ }],
        maxExtractions: 1,
        isDeviceBound: true,
      });
      expect(outA.won).toBe(false);

      // Tab Z sees "aaaa" in storage -> leaseTabId !== "zzzz" -> also loses!
      const outZ = evaluateCasVerification({
        written: foreignZ,
        observed: writtenA,
        currentTabId: "zzzz",
        foreignEvents: [{ removed: false, corrupted: false, record: writtenA }],
        maxExtractions: 1,
        isDeviceBound: true,
      });
      expect(outZ.won).toBe(false);
    }

    // 6C: maxExtractions = 2 concurrent conflict retries ONCE and succeeds for the 2nd slot!
    {
      const bus = new FakeStorageEventBus();
      const shared = new FakeStorage(bus);
      const id = makePolicyIdHex(113);
      const dwk = makeDeviceKey(113);
      const policy = makeAuthPolicy({ policyIdHex: id, maxExtractions: 2, isDeviceBound: true });

      let tabASleeps = 0;
      let releaseFirstSleepA!: () => void;

      const tabA = new LocalPolicyManager({
        storage: shared.viewForTab("aaaa"),
        eventSource: bus.forTab("aaaa"),
        tabId: "aaaa",
        nowMs: () => BASE_NOW,
        settleWindowMs: 10,
        sleep: () => {
          tabASleeps++;
          if (tabASleeps === 1) {
            return new Promise<void>((r) => {
              releaseFirstSleepA = r;
            });
          }
          return Promise.resolve();
        },
      });
      const tabB = new LocalPolicyManager({
        storage: shared.viewForTab("zzzz"),
        eventSource: bus.forTab("zzzz"),
        tabId: "zzzz",
        nowMs: () => BASE_NOW,
        settleWindowMs: 0,
      });

      expect(
        tabA.registerSealedPolicy({
          policyIdHex: id,
          expiresAtMs: 0,
          maxExtractions: 2,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: dwk,
        }).ok,
      ).toBe(true);

      // Tab A starts claiming slot #1 (writes revSeq=1, usedCount=1) and enters settle sleep.
      const pA = tabA.claimPolicy(policy);
      // While Tab A is settling, Tab B collides by writing revSeq=1, usedCount=1 with leaseTabId="zzzz"
      // (simulating both tabs reading revSeq=0 simultaneously).
      const collidedRec: StoredPolicyRecord = {
        v: 1,
        mode: "device-bound",
        policyIdHex: id,
        deviceKeyHex: bytesToLowerHex(dwk),
        usedCount: 1,
        maxCount: 2,
        expiresAtMs: 0,
        revoked: false,
        revSeq: 1,
        leaseTabId: "zzzz",
        updatedAtMs: BASE_NOW,
      };
      shared.viewForTab("zzzz").setItem(policyStorageKey(id), serializeStoredPolicyRecord(collidedRec));

      releaseFirstSleepA();
      const resA = await pA;
      // Tab A saw conflict on attempt 0, retried ONCE (attempt 1), and claimed slot #2!
      expect(tabASleeps).toBe(2);
      expect(resA.ok).toBe(true);
      if (resA.ok) {
        expect(resA.summary.usedExtractions).toBe(2);
        expect(resA.summary.remainingExtractions).toBe(0);
      }
      // DWK now deleted after slot #2; 3rd open fails.
      expect(shared.data.get(policyStorageKey(id))!).not.toContain(bytesToLowerHex(dwk));
      expect((await tabB.claimPolicy(policy)).ok).toBe(false);
    }
  });

  it("Scenario 7: Private browsing / SecurityError storage fails open for portable never/timestamp, fails closed for capped/device-bound", async () => {
    const blocked = new FakeStorage();
    blocked.throwOnGet = makeSecurityError();
    blocked.throwOnSet = makeSecurityError();
    blocked.throwOnRemove = makeSecurityError();

    const mgr = new LocalPolicyManager({ storage: blocked, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    // Portable never & timestamp-only succeed fail-open read-only.
    expect((await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: makePolicyIdHex(114) }))).ok).toBe(true);
    expect(
      (await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: makePolicyIdHex(115), expiresAtMs: BASE_NOW + 60_000 }))).ok,
    ).toBe(true);

    // Persistent device-bound and capped policies fail closed STORAGE_UNAVAILABLE.
    const regDb = mgr.registerSealedPolicy({
      policyIdHex: makePolicyIdHex(116),
      expiresAtMs: 0,
      maxExtractions: 0,
      isDeviceBound: true,
      expireOnSessionEnd: false,
      deviceKey: makeDeviceKey(116),
    });
    expect(regDb.ok).toBe(false);
    if (!regDb.ok) expect(regDb.error.code).toBe("STORAGE_UNAVAILABLE");

    const claimCap = await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: makePolicyIdHex(117), maxExtractions: 1 }));
    expect(claimCap.ok).toBe(false);
    if (!claimCap.ok) expect(claimCap.code).toBe("STORAGE_UNAVAILABLE");

    const lookupDb = mgr.resolveDeviceKey(makePolicyIdHex(116));
    expect(lookupDb.ok).toBe(false);
    if (!lookupDb.ok) expect(lookupDb.code).toBe("STORAGE_UNAVAILABLE");

    // Tor New Identity (storage: null) behaves identically.
    const nullMgr = new LocalPolicyManager({ storage: null, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    expect((await nullMgr.claimPolicy(makeAuthPolicy({ policyIdHex: makePolicyIdHex(118) }))).ok).toBe(true);
    const nullCap = await nullMgr.claimPolicy(makeAuthPolicy({ policyIdHex: makePolicyIdHex(118), maxExtractions: 1 }));
    expect(nullCap.ok).toBe(false);
    if (!nullCap.ok) expect(nullCap.code).toBe("STORAGE_UNAVAILABLE");
  });

  it("Scenario 8: Cleared application storage contrasts portable reset vs device-bound fail-closed destruction", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    const portableId = makePolicyIdHex(119);
    const dbId = makePolicyIdHex(120);
    const portablePolicy = makeAuthPolicy({ policyIdHex: portableId, maxExtractions: 1 });

    expect((await mgr.claimPolicy(portablePolicy)).ok).toBe(true);
    expect((await mgr.claimPolicy(portablePolicy)).ok).toBe(false);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: 0,
        maxExtractions: 0,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: makeDeviceKey(120),
      }).ok,
    ).toBe(true);

    // User clears all browser application storage.
    storage.clearAll();

    // Portable envelope counter resets (explicitly disclosed offline limitation).
    expect((await mgr.claimPolicy(portablePolicy)).ok).toBe(true);

    // Device-bound envelope is permanently unopenable (fail-closed).
    const dbLookup = mgr.resolveDeviceKey(dbId);
    expect(dbLookup.ok).toBe(false);
    if (!dbLookup.ok) {
      expect(dbLookup.code).toBe("ENVELOPE_EXPIRED");
      expect(dbLookup.reason).toBe("DEVICE_KEY_MISSING_OR_DELETED");
    }
  });

  it("Scenario 9: OS / browser-profile storage snapshot rollback reflects disclosed offline limitation", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    const dbId = makePolicyIdHex(121);
    const dwk = makeDeviceKey(121);
    const policy = makeAuthPolicy({ policyIdHex: dbId, maxExtractions: 1, isDeviceBound: true });

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: dbId,
        expiresAtMs: 0,
        maxExtractions: 1,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    const osSnapshot = storage.snapshot();

    // Consume single extraction -> DWK deleted in current storage.
    expect((await mgr.claimPolicy(policy)).ok).toBe(true);
    expect(mgr.resolveDeviceKey(dbId).ok).toBe(false);

    // Adversary restores older OS/profile snapshot -> old DWK returns (disclosed offline physics boundary).
    storage.restore(osSnapshot);
    const afterRestore = mgr.resolveDeviceKey(dbId);
    expect(afterRestore.ok).toBe(true);
    if (afterRestore.ok) expect(afterRestore.deviceKey).toEqual(dwk);
  });

  it("Scenario 10: File duplication (copied carrier/GENV sharing same policyId) enforces shared local counter & DWK", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });

    const sharedPolicyId = makePolicyIdHex(122);
    const dwk = makeDeviceKey(122);
    expect(
      mgr.registerSealedPolicy({
        policyIdHex: sharedPolicyId,
        expiresAtMs: 0,
        maxExtractions: 2,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Copy A and Copy B embed the exact same authenticated policyIdHex.
    const copyAPolicy = makeAuthPolicy({ policyIdHex: sharedPolicyId, maxExtractions: 2, isDeviceBound: true });
    const copyBPolicy = makeAuthPolicy({ policyIdHex: sharedPolicyId, maxExtractions: 2, isDeviceBound: true });

    expect((await mgr.claimPolicy(copyAPolicy)).ok).toBe(true);
    expect((await mgr.claimPolicy(copyBPolicy)).ok).toBe(true);
    // Exhausted across both copies; DWK deleted so neither copy can open again.
    expect(mgr.resolveDeviceKey(sharedPolicyId).ok).toBe(false);
    expect((await mgr.claimPolicy(copyAPolicy)).ok).toBe(false);
  });

  it("Scenario 11: Backup restoration (file + profile backup) reflects disclosed residual risk", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    const id = makePolicyIdHex(123);
    const policy = makeAuthPolicy({ policyIdHex: id, maxExtractions: 1 });

    const preBackup = storage.snapshot();
    expect((await mgr.claimPolicy(policy)).ok).toBe(true);
    expect((await mgr.claimPolicy(policy)).ok).toBe(false);

    // Restoring profile backup replays pre-claim state (disclosed in EXPIRATION_POLICY.md §6 #11).
    storage.restore(preBackup);
    expect((await mgr.claimPolicy(policy)).ok).toBe(true);
  });

  it("Scenario 12: Browser-profile duplication isolates cloned profiles independently (disclosed residual risk)", async () => {
    const profileAStorage = new FakeStorage();
    const id = makePolicyIdHex(124);
    const dwk = makeDeviceKey(124);
    const policy = makeAuthPolicy({ policyIdHex: id, maxExtractions: 1, isDeviceBound: true });

    const profileA = new LocalPolicyManager({
      storage: profileAStorage,
      eventSource: null,
      nowMs: () => BASE_NOW,
      settleWindowMs: 0,
    });
    expect(
      profileA.registerSealedPolicy({
        policyIdHex: id,
        expiresAtMs: 0,
        maxExtractions: 1,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Clone browser profile directory before extraction.
    const profileBStorage = profileAStorage.clone();
    const profileB = new LocalPolicyManager({
      storage: profileBStorage,
      eventSource: null,
      nowMs: () => BASE_NOW,
      settleWindowMs: 0,
    });

    // Exhausting Profile A invalidates Profile A only; cloned Profile B retains its independent copy.
    expect((await profileA.claimPolicy(policy)).ok).toBe(true);
    expect(profileA.resolveDeviceKey(id).ok).toBe(false);
    expect(profileB.resolveDeviceKey(id).ok).toBe(true);
  });

  it("Scenario 13: Interrupted extraction / wrong password before claimPolicy NEVER consumes count or deletes DWK", async () => {
    const storage = new FakeStorage();
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => BASE_NOW, settleWindowMs: 0 });
    const id = makePolicyIdHex(125);
    const dwk = makeDeviceKey(125);

    expect(
      mgr.registerSealedPolicy({
        policyIdHex: id,
        expiresAtMs: 0,
        maxExtractions: 1,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    // Simulate 10 interrupted/cancelled/wrong-password decrypt attempts where resolveDeviceKey runs
    // (or auth fails before claimPolicy) and caller wipes transient DWK copy in `finally`.
    for (let i = 0; i < 10; i++) {
      const lookup = mgr.resolveDeviceKey(id);
      expect(lookup.ok).toBe(true);
      if (lookup.ok) {
        expect(lookup.deviceKey).toEqual(dwk);
        lookup.deviceKey.fill(0);
      }
    }

    // usedCount MUST still be 0 and DWK MUST remain intact!
    const raw = storage.data.get(policyStorageKey(id))!;
    const rec = parseStoredPolicyRecord(raw, id);
    expect(rec.ok).toBe(true);
    if (rec.ok) {
      expect(rec.value.usedCount).toBe(0);
      expect(rec.value.revoked).toBe(false);
      expect(rec.value.deviceKeyHex).toBe(bytesToLowerHex(dwk));
    }

    // Legitimate extraction still succeeds cleanly.
    const claimed = await mgr.claimPolicy(
      makeAuthPolicy({ policyIdHex: id, maxExtractions: 1, isDeviceBound: true }),
    );
    expect(claimed.ok).toBe(true);
  });

  it("Scenario 14: QuotaExceededError blocks capped claims fail-closed while DWK deletion ALWAYS succeeds via removeItem fallback", async () => {
    const storage = new FakeStorage();
    let clock = BASE_NOW;
    const mgr = new LocalPolicyManager({ storage, eventSource: null, nowMs: () => clock, settleWindowMs: 0 });

    const capId = makePolicyIdHex(126);
    const delId = makePolicyIdHex(127);
    const expId = makePolicyIdHex(128);
    const revId = makePolicyIdHex(129);

    for (const [id, seed, exp] of [
      [delId, 127, 0],
      [expId, 128, BASE_NOW + 60_000],
      [revId, 129, 0],
    ] as const) {
      expect(
        mgr.registerSealedPolicy({
          policyIdHex: id,
          expiresAtMs: exp,
          maxExtractions: 2,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: makeDeviceKey(seed),
        }).ok,
      ).toBe(true);
    }

    // Exhaust localStorage quota: every setItem now throws QuotaExceededError!
    storage.throwOnSet = makeQuotaError();

    // 1. Capped portable open fails closed (STORAGE_UNAVAILABLE) without approving plaintext release.
    const capClaim = await mgr.claimPolicy(makeAuthPolicy({ policyIdHex: capId, maxExtractions: 1 }));
    expect(capClaim.ok).toBe(false);
    if (!capClaim.ok) {
      expect(capClaim.code).toBe("STORAGE_UNAVAILABLE");
      expect(capClaim.reason).toBe("STORAGE_QUOTA_EXCEEDED");
    }

    // 2. deleteDeviceKey falls back to removeItem -> DWK is completely destroyed!
    expect(mgr.deleteDeviceKey(delId).ok).toBe(true);
    expect(storage.data.has(policyStorageKey(delId))).toBe(false);
    expect(mgr.resolveDeviceKey(delId).ok).toBe(false);

    // 3. revokePolicy on device-bound falls back to removeItem -> DWK is completely destroyed!
    expect(mgr.revokePolicy(revId).ok).toBe(true);
    expect(storage.data.has(policyStorageKey(revId))).toBe(false);
    expect(mgr.resolveDeviceKey(revId).ok).toBe(false);

    // 4. Expiry-triggered deletion during resolveDeviceKey / claimPolicy falls back to removeItem!
    clock = BASE_NOW + 120_000;
    const expRes = await mgr.claimPolicy(
      makeAuthPolicy({
        policyIdHex: expId,
        expiresAtMs: BASE_NOW + 60_000,
        maxExtractions: 2,
        isDeviceBound: true,
      }),
    );
    expect(expRes.ok).toBe(false);
    if (!expRes.ok) expect(expRes.reason).toBe("TIMESTAMP_EXPIRED");
    expect(storage.data.has(policyStorageKey(expId))).toBe(false);

    // 5. Portable manual revocation on quota-full MUST fail closed (cannot pretend it wrote a tombstone!).
    const revPortable = mgr.revokePolicy(makePolicyIdHex(130));
    expect(revPortable.ok).toBe(false);
    if (!revPortable.ok) expect(revPortable.error.code).toBe("STORAGE_UNAVAILABLE");
  });

  it("Regression: rejects unclosed trailing-comma JSON, supports createEnvelopePolicyHooks, real settle timer, and all cross-tab event variants", async () => {
    // Trailing-comma unclosed JSON must fail closed.
    expect(parseHighWaterClockRecord(`{"v":1,"maxSeenUtcMs":${BASE_NOW},`).ok).toBe(false);
    expect(parseHighWaterClockRecord("{").ok).toBe(false);

    const bus = new FakeStorageEventBus();
    const shared = new FakeStorage(bus);
    const mgr = createLocalPolicyManager({
      storage: shared.viewForTab("tab-main"),
      eventSource: bus.forTab("tab-main"),
      tabId: "tab-main",
      nowMs: () => BASE_NOW,
      settleWindowMs: 5, // Exercises default setTimeout-backed settle window.
    });

    const events: PolicyStoreChangeEvent[] = [];
    const unsub = mgr.subscribe((e) => events.push(e));

    // Exercise createEnvelopePolicyHooks() end-to-end.
    const hooks = mgr.createEnvelopePolicyHooks();
    const id = makePolicyIdHex(131);
    const dwk = makeDeviceKey(131);
    expect(
      mgr.registerSealedPolicy({
        policyIdHex: id,
        expiresAtMs: 0,
        maxExtractions: 2,
        isDeviceBound: true,
        expireOnSessionEnd: false,
        deviceKey: dwk,
      }).ok,
    ).toBe(true);

    const keyRes = await hooks.resolveDeviceKey!(id);
    expect(keyRes.ok).toBe(true);
    if (keyRes.ok) expect(keyRes.deviceKey).toEqual(dwk);

    const claimRes = await hooks.claimPolicy!(
      makeAuthPolicy({ policyIdHex: id, maxExtractions: 2, isDeviceBound: true }),
    );
    expect(claimRes.ok).toBe(true);
    if (claimRes.ok) expect(claimRes.summary.remainingExtractions).toBe(1);

    // Remote corrupted, removed, and storage-cleared events delivered to subscriber.
    bus.dispatchFrom("other-tab", { key: policyStorageKey(id), newValue: "{bad-json" });
    bus.dispatchFrom("other-tab", { key: policyStorageKey(id), newValue: null });
    bus.dispatchFrom("other-tab", { key: null, newValue: null });

    expect(events.some((e) => e.source === "remote" && e.kind === "corrupted" && e.policyIdHex === id)).toBe(true);
    expect(events.some((e) => e.source === "remote" && e.kind === "removed" && e.policyIdHex === id)).toBe(true);
    expect(events.some((e) => e.source === "remote" && e.kind === "cleared" && e.policyIdHex === null)).toBe(true);

    // Unsubscribe is idempotent and stops delivering events.
    const countBeforeUnsub = events.length;
    unsub();
    unsub();
    bus.dispatchFrom("other-tab", { key: null, newValue: null });
    expect(events.length).toBe(countBeforeUnsub);
    mgr.dispose();
  });
});

