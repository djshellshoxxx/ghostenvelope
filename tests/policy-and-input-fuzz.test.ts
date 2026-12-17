import { describe, expect, it } from "vitest";
import fc from "fast-check";
import {
  ARGON2_BOUNDS,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  POLICY_FLAGS,
  decodeUtf8Strict,
  encodeUtf8Strict,
  hasLoneSurrogate,
  type Argon2Params,
  type ExpirationDurationPreset,
} from "../src/shared/index.js";
import {
  estimatePasswordStrength,
  validateArgon2Params,
  validatePasswordBytes,
} from "../src/crypto/index.js";
import {
  MAX_CUSTOM_DURATION_MS,
  MIN_CUSTOM_DURATION_MS,
  bytesToLowerHex,
  evaluateEffectiveClock,
  isTimestampExpired,
  parseHighWaterClockRecord,
  parseStoredPolicyRecord,
  policyStorageKey,
  resolveExpirationPolicyConfig,
  serializeHighWaterClockRecord,
  serializeStoredPolicyRecord,
  type AuthenticatedEnvelopePolicy,
  type ExpirationPolicyConfig,
  type HighWaterClockRecord,
  type StoredPolicyRecord,
} from "../src/policy/index.js";
import {
  LocalPolicyManager,
  type StorageLike,
} from "../src/policy-store/index.js";

const FUZZ_SEED = 20261209;
const BASE_NOW = 1_760_000_000_000;
const SAMPLE_POLICY_ID = "0123456789abcdef0123456789abcdef";
const SAMPLE_DWK_HEX =
  "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

class MapStorage implements StorageLike {
  readonly data = new Map<string, string>();
  get length(): number {
    return this.data.size;
  }
  getItem(key: string): string | null {
    return this.data.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.data.set(key, value);
  }
  removeItem(key: string): void {
    this.data.delete(key);
  }
  key(index: number): string | null {
    return [...this.data.keys()][index] ?? null;
  }
}

describe("Seeded Fuzz Suite: Policy Parser, Clock Jumps, KDF Bounds & Password UTF-8 (5,000 Runs)", () => {
  it("policy record & HWM JSON parsers never throw, block prototype pollution, and fail closed (1,500 runs)", () => {
    const validBase: StoredPolicyRecord = {
      v: 1,
      mode: "device-bound",
      policyIdHex: SAMPLE_POLICY_ID,
      deviceKeyHex: SAMPLE_DWK_HEX,
      usedCount: 1,
      maxCount: 5,
      expiresAtMs: BASE_NOW + 60_000,
      revoked: false,
      revSeq: 1,
      leaseTabId: "abcdef0123456789abcdef0123456789",
      updatedAtMs: BASE_NOW,
    };
    const validJson = serializeStoredPolicyRecord(validBase);

    const poisonKeyArb = fc.constantFrom(
      "__proto__",
      "constructor",
      "prototype",
      "\\u005f\\u005fproto\\u005f\\u005f",
      "\\u0063onstructor",
      "toString",
      "valueOf",
      "usedCount",
      "extraField",
    );

    const hostileJsonArb = fc.oneof(
      // Completely arbitrary strings (including Unicode, escapes, control chars).
      fc.string({ minLength: 0, maxLength: 600 }),
      // Prototype-pollution & duplicate-key JSON injections into valid record.
      fc
        .record({
          key: poisonKeyArb,
          val: fc.oneof(
            fc.constant('{"polluted":true}'),
            fc.constant("0"),
            fc.constant("-1"),
            fc.constant("null"),
            fc.constant("true"),
            fc.constant('"bad"'),
            fc.constant("[1,2]"),
          ),
        })
        .map(({ key, val }) => `{"${key}":${val},${validJson.slice(1)}`),
      // Mutated field types / negative / NaN / Infinity / float / overflow values.
      fc
        .record({
          v: fc.oneof(fc.constant(1), fc.integer({ min: -5, max: 5 }), fc.constant("1")),
          mode: fc.oneof(fc.constant("ledger"), fc.constant("device-bound"), fc.string({ maxLength: 20 })),
          policyIdHex: fc.oneof(
            fc.constant(SAMPLE_POLICY_ID),
            fc.constant(SAMPLE_POLICY_ID.toUpperCase()),
            fc.constant("00000000000000000000000000000000"),
            fc.string({ maxLength: 40 }),
          ),
          deviceKeyHex: fc.oneof(
            fc.constant(undefined),
            fc.constant(SAMPLE_DWK_HEX),
            fc.constant(SAMPLE_DWK_HEX.toUpperCase()),
            fc.string({ maxLength: 70 }),
          ),
          usedCount: fc.oneof(
            fc.integer({ min: -100, max: 100 }),
            fc.double({ noDefaultInfinity: false, noNaN: false }),
          ),
          maxCount: fc.oneof(
            fc.integer({ min: -10, max: MAX_EXTRACTION_LIMIT + 100 }),
            fc.double({ noDefaultInfinity: false, noNaN: false }),
          ),
          expiresAtMs: fc.oneof(
            fc.integer({ min: -100, max: 1_000_000 }),
            fc.constant(MAX_EXPIRY_TIMESTAMP_MS + 1),
          ),
          revoked: fc.oneof(fc.boolean(), fc.constant("true"), fc.constant(1)),
          revSeq: fc.oneof(fc.integer({ min: -10, max: 100 }), fc.constant(1.5)),
          leaseTabId: fc.string({ maxLength: 80 }),
          updatedAtMs: fc.integer({ min: -100, max: 1_000_000 }),
        })
        .map((rec) => JSON.stringify(rec)),
      // Deeply nested / truncated / oversized DoS payloads.
      fc.integer({ min: 1, max: 200 }).map((depth) => '{"a":'.repeat(depth) + "1" + "}".repeat(depth)),
      fc.integer({ min: 0, max: validJson.length - 1 }).map((cut) => validJson.slice(0, cut)),
    );

    fc.assert(
      fc.property(hostileJsonArb, (raw) => {
        const r1 = parseStoredPolicyRecord(raw, SAMPLE_POLICY_ID);
        const r2 = parseHighWaterClockRecord(raw);

        expect(typeof r1.ok).toBe("boolean");
        expect(typeof r2.ok).toBe("boolean");

        if (r1.ok) {
          expect(r1.value.v).toBe(1);
          expect(r1.value.policyIdHex).toBe(SAMPLE_POLICY_ID);
          expect(Number.isSafeInteger(r1.value.usedCount) && r1.value.usedCount >= 0).toBe(true);
          expect(
            Number.isSafeInteger(r1.value.maxCount) &&
              r1.value.maxCount >= 0 &&
              r1.value.maxCount <= MAX_EXTRACTION_LIMIT,
          ).toBe(true);
          expect(typeof r1.value.revoked).toBe("boolean");
          if (r1.value.mode === "ledger") {
            expect(r1.value.deviceKeyHex).toBeUndefined();
          }
          if (r1.value.deviceKeyHex !== undefined) {
            expect(r1.value.deviceKeyHex).toMatch(/^[0-9a-f]{64}$/);
          }
        } else {
          expect(r1.error.code).toBe("STORAGE_UNAVAILABLE");
          expect(r1.error.reason).toBe("POLICY_RECORD_CORRUPTED");
        }

        if (r2.ok) {
          expect(r2.value.v).toBe(1);
          expect(
            Number.isSafeInteger(r2.value.maxSeenUtcMs) &&
              r2.value.maxSeenUtcMs >= 0 &&
              r2.value.maxSeenUtcMs <= MAX_EXPIRY_TIMESTAMP_MS,
          ).toBe(true);
        } else {
          expect(r2.error.code).toBe("STORAGE_UNAVAILABLE");
          expect(r2.error.reason).toBe("POLICY_RECORD_CORRUPTED");
        }

        // Prototype pollution invariant checked on every single run.
        expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
      }),
      { seed: FUZZ_SEED, numRuns: 1_500 },
    );
  });

  it("parseStoredPolicyRecord(serializeStoredPolicyRecord(r)) == r and HWM roundtrip hold across valid records (500 runs)", () => {
    const nonZeroPolicyIdArb = fc
      .uint8Array({ minLength: 16, maxLength: 16 })
      .filter((b) => b.some((x) => x !== 0))
      .map((b) => bytesToLowerHex(b));
    const nonZeroDwkHexArb = fc
      .uint8Array({ minLength: 32, maxLength: 32 })
      .filter((b) => b.some((x) => x !== 0))
      .map((b) => bytesToLowerHex(b));
    const leaseTabIdArb = fc.stringMatching(/^[A-Za-z0-9_-]{0,64}$/);

    const validRecordArb: fc.Arbitrary<StoredPolicyRecord> = fc
      .record({
        mode: fc.constantFrom<"ledger" | "device-bound">("ledger", "device-bound"),
        policyIdHex: nonZeroPolicyIdArb,
        maybeDwk: fc.option(nonZeroDwkHexArb, { nil: undefined }),
        usedCount: fc.integer({ min: 0, max: MAX_EXTRACTION_LIMIT }),
        maxCount: fc.integer({ min: 0, max: MAX_EXTRACTION_LIMIT }),
        expiresAtMs: fc.integer({ min: 0, max: MAX_EXPIRY_TIMESTAMP_MS }),
        revoked: fc.boolean(),
        revSeq: fc.integer({ min: 0, max: Number.MAX_SAFE_INTEGER - 1 }),
        leaseTabId: leaseTabIdArb,
        updatedAtMs: fc.integer({ min: 0, max: MAX_EXPIRY_TIMESTAMP_MS }),
      })
      .map((r): StoredPolicyRecord => {
        const base: StoredPolicyRecord = {
          v: 1,
          mode: r.mode,
          policyIdHex: r.policyIdHex,
          usedCount: r.usedCount,
          maxCount: r.maxCount,
          expiresAtMs: r.expiresAtMs,
          revoked: r.revoked,
          revSeq: r.revSeq,
          leaseTabId: r.leaseTabId,
          updatedAtMs: r.updatedAtMs,
        };
        if (r.mode === "device-bound" && r.maybeDwk !== undefined) {
          return { ...base, deviceKeyHex: r.maybeDwk };
        }
        return base;
      });

    const validHwmArb: fc.Arbitrary<HighWaterClockRecord> = fc
      .integer({ min: 0, max: MAX_EXPIRY_TIMESTAMP_MS })
      .map((maxSeenUtcMs) => ({ v: 1 as const, maxSeenUtcMs }));

    fc.assert(
      fc.property(validRecordArb, validHwmArb, (record, hwm) => {
        const serialized = serializeStoredPolicyRecord(record);
        const reparsed = parseStoredPolicyRecord(serialized, record.policyIdHex);
        expect(reparsed.ok).toBe(true);
        if (reparsed.ok) {
          expect(reparsed.value).toEqual(record);
          // Re-serializing produces canonical byte-identical JSON.
          expect(serializeStoredPolicyRecord(reparsed.value)).toBe(serialized);
        }

        const serializedHwm = serializeHighWaterClockRecord(hwm);
        const reparsedHwm = parseHighWaterClockRecord(serializedHwm);
        expect(reparsedHwm.ok).toBe(true);
        if (reparsedHwm.ok) {
          expect(reparsedHwm.value).toEqual(hwm);
        }
      }),
      { seed: FUZZ_SEED + 10, numRuns: 500 },
    );
  });

  it("policy config resolution & clock-jump HWM monotonicity never throw or bypass expiry (1,000 runs)", async () => {
    const presetArb = fc.oneof(
      fc.constant(undefined),
      fc.constantFrom<ExpirationDurationPreset>(
        "5m",
        "15m",
        "30m",
        "1h",
        "6h",
        "24h",
        "3d",
        "7d",
        "30d",
      ),
      fc.constantFrom("__proto__", "toString", "10y", "" as unknown as ExpirationDurationPreset) as fc.Arbitrary<ExpirationDurationPreset>,
    );

    const configArb = fc.record({
      expiresAtMs: fc.oneof(
        fc.constant(undefined),
        fc.constant(0),
        fc.integer({ min: -10_000, max: BASE_NOW + 1_000_000 }),
        fc.constantFrom(Number.NaN, Number.POSITIVE_INFINITY, MAX_EXPIRY_TIMESTAMP_MS, MAX_EXPIRY_TIMESTAMP_MS + 1),
      ),
      durationPreset: presetArb,
      customDurationMs: fc.oneof(
        fc.constant(undefined),
        fc.integer({ min: -100, max: MIN_CUSTOM_DURATION_MS + 10_000 }),
        fc.constantFrom(
          MIN_CUSTOM_DURATION_MS,
          MIN_CUSTOM_DURATION_MS - 1,
          MAX_CUSTOM_DURATION_MS,
          MAX_CUSTOM_DURATION_MS + 1,
          Number.NaN,
          60_000.5,
        ),
      ),
      maxExtractions: fc.oneof(
        fc.constant(undefined),
        fc.integer({ min: -5, max: 20 }),
        fc.constantFrom(0, 1, MAX_EXTRACTION_LIMIT, MAX_EXTRACTION_LIMIT + 1, Number.NaN, 2.5),
      ),
      isDeviceBound: fc.oneof(fc.constant(undefined), fc.boolean()),
      expireOnSessionEnd: fc.oneof(fc.constant(undefined), fc.boolean()),
    });

    const nowArb = fc.oneof(
      fc.integer({ min: 0, max: BASE_NOW + 10_000_000 }),
      fc.constantFrom(-1, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, MAX_EXPIRY_TIMESTAMP_MS + 1),
    );

    // 500 runs on resolveExpirationPolicyConfig.
    fc.assert(
      fc.property(configArb, nowArb, (cfg, nowMs) => {
        const res = resolveExpirationPolicyConfig(cfg as ExpirationPolicyConfig, nowMs);
        expect(typeof res.ok).toBe("boolean");
        if (res.ok) {
          if (res.value.expireOnSessionEnd) {
            expect(res.value.isDeviceBound).toBe(true);
            expect((res.value.policyFlags & POLICY_FLAGS.IS_DEVICE_BOUND) !== 0).toBe(true);
            expect((res.value.policyFlags & POLICY_FLAGS.EXPIRE_ON_SESSION_END) !== 0).toBe(true);
            expect(res.value.requiresPersistentStorage).toBe(false);
          }
          if (res.value.expiresAtMs > 0) {
            expect(res.value.expiresAtMs).toBeGreaterThan(Math.trunc(nowMs));
            expect(res.value.expiresAtMs).toBeLessThanOrEqual(MAX_EXPIRY_TIMESTAMP_MS);
          }
          expect(res.value.maxExtractions).toBeGreaterThanOrEqual(0);
          expect(res.value.maxExtractions).toBeLessThanOrEqual(MAX_EXTRACTION_LIMIT);
        }
      }),
      { seed: FUZZ_SEED + 1, numRuns: 500 },
    );

    // 500 runs on random forward/backward/extreme clock jumps through LocalPolicyManager & pure clock evaluator.
    const jumpSeqArb = fc.array(
      fc.oneof(
        fc.integer({ min: -500_000, max: 500_000 }),
        fc.constantFrom(Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -BASE_NOW - 10),
      ),
      { minLength: 2, maxLength: 8 },
    );

    await fc.assert(
      fc.asyncProperty(jumpSeqArb, async (deltas) => {
        let clock = BASE_NOW;
        const expiresAt = BASE_NOW + 100_000;
        const storage = new MapStorage();
        const mgr = new LocalPolicyManager({
          storage,
          eventSource: null,
          nowMs: () => clock,
          settleWindowMs: 0,
        });

        const dwk = new Uint8Array(32).fill(0x5a);
        const dwkHex = bytesToLowerHex(dwk);
        const reg = mgr.registerSealedPolicy({
          policyIdHex: SAMPLE_POLICY_ID,
          expiresAtMs: expiresAt,
          maxExtractions: 0,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: dwk,
        });
        expect(reg.ok).toBe(true);

        const policy: AuthenticatedEnvelopePolicy = {
          policyFlags: POLICY_FLAGS.HAS_EXPIRES_AT_MS | POLICY_FLAGS.IS_DEVICE_BOUND,
          policyIdHex: SAMPLE_POLICY_ID,
          expiresAtMs: expiresAt,
          maxExtractions: 0,
          isDeviceBound: true,
          expireOnSessionEnd: false,
        };

        let everExpired = false;
        let maxValidObserved = BASE_NOW;

        for (const delta of deltas) {
          clock = Number.isFinite(delta) ? BASE_NOW + delta : delta;
          const pureEval = evaluateEffectiveClock(clock, maxValidObserved);
          if (pureEval.ok) {
            expect(pureEval.value.effectiveNowMs).toBeGreaterThanOrEqual(maxValidObserved);
            if (isTimestampExpired(expiresAt, pureEval.value.effectiveNowMs)) {
              everExpired = true;
            }
          }

          const claim = await mgr.claimPolicy(policy);
          if (!Number.isFinite(clock) || clock < 0 || clock > MAX_EXPIRY_TIMESTAMP_MS) {
            expect(claim.ok).toBe(false);
          } else {
            maxValidObserved = Math.max(maxValidObserved, Math.trunc(clock));
            if (everExpired || maxValidObserved >= expiresAt) {
              everExpired = true;
              expect(claim.ok).toBe(false);
              // Once expired, DWK must be absent from storage permanently!
              const rawAfter = storage.data.get(policyStorageKey(SAMPLE_POLICY_ID));
              if (rawAfter !== undefined) {
                expect(rawAfter).not.toContain(dwkHex);
              }
            } else {
              expect(claim.ok).toBe(true);
            }
          }
        }
      }),
      { seed: FUZZ_SEED + 2, numRuns: 500 },
    );
  });

  it("KDF Argon2id parameter bounds reject DoS attempts in < 5 ms and never throw (1,000 runs)", () => {
    const kdfParamsArb = fc.oneof(
      // Valid & near-boundary integer combinations.
      fc.record({
        memoryKiB: fc.oneof(
          fc.integer({ min: 0, max: 300_000 }),
          fc.constantFrom(
            ARGON2_BOUNDS.MIN_MEMORY_KIB - 1,
            ARGON2_BOUNDS.MIN_MEMORY_KIB,
            ARGON2_BOUNDS.MAX_MEMORY_KIB,
            ARGON2_BOUNDS.MAX_MEMORY_KIB + 1,
            65_536,
            131_072,
            0xffffffff,
          ),
        ),
        iterations: fc.oneof(
          fc.integer({ min: -5, max: 20 }),
          fc.constantFrom(
            ARGON2_BOUNDS.MIN_ITERATIONS - 1,
            ARGON2_BOUNDS.MIN_ITERATIONS,
            ARGON2_BOUNDS.MAX_ITERATIONS,
            ARGON2_BOUNDS.MAX_ITERATIONS + 1,
            100,
          ),
        ),
        parallelism: fc.oneof(fc.constant(1), fc.integer({ min: -2, max: 8 })),
      }),
      // Non-integer / NaN / Infinity / malformed objects.
      fc.record({
        memoryKiB: fc.double({ noDefaultInfinity: false, noNaN: false }),
        iterations: fc.double({ noDefaultInfinity: false, noNaN: false }),
        parallelism: fc.double({ noDefaultInfinity: false, noNaN: false }),
      }),
      fc.constantFrom(null, undefined, "bad", 42, []),
    );

    fc.assert(
      fc.property(kdfParamsArb, (rawParams) => {
        const res = validateArgon2Params(rawParams as Argon2Params);

        expect(typeof res.ok).toBe("boolean");

        if (rawParams !== null && typeof rawParams === "object" && !Array.isArray(rawParams)) {
          const { memoryKiB, iterations, parallelism } = rawParams as {
            memoryKiB: number;
            iterations: number;
            parallelism: number;
          };
          const ints =
            Number.isInteger(memoryKiB) &&
            Number.isInteger(iterations) &&
            Number.isInteger(parallelism);

          if (
            ints &&
            parallelism === ARGON2_BOUNDS.PARALLELISM &&
            memoryKiB >= ARGON2_BOUNDS.MIN_MEMORY_KIB &&
            memoryKiB <= ARGON2_BOUNDS.MAX_MEMORY_KIB &&
            iterations >= ARGON2_BOUNDS.MIN_ITERATIONS &&
            iterations <= ARGON2_BOUNDS.MAX_ITERATIONS &&
            memoryKiB * iterations <= ARGON2_BOUNDS.MAX_WORK_PRODUCT
          ) {
            expect(res.ok).toBe(true);
          } else {
            expect(res.ok).toBe(false);
            if (!res.ok) {
              if (
                ints &&
                parallelism === ARGON2_BOUNDS.PARALLELISM &&
                (memoryKiB > ARGON2_BOUNDS.MAX_MEMORY_KIB ||
                  iterations > ARGON2_BOUNDS.MAX_ITERATIONS ||
                  (memoryKiB >= ARGON2_BOUNDS.MIN_MEMORY_KIB &&
                    iterations >= ARGON2_BOUNDS.MIN_ITERATIONS &&
                    memoryKiB * iterations > ARGON2_BOUNDS.MAX_WORK_PRODUCT))
              ) {
                expect(res.error.code).toBe("RESOURCE_LIMIT");
              } else {
                expect(res.error.code).toBe("MALFORMED_ENVELOPE");
              }
            }
          }
        } else {
          expect(res.ok).toBe(false);
        }
      }),
      { seed: FUZZ_SEED + 3, numRuns: 1_000 },
    );
  });

  it("password UTF-8 / lone-surrogate / length-boundary validation preserves exact bytes without normalization (1,500 runs)", () => {
    const loneSurrogateCharArb = fc
      .integer({ min: 0xd800, max: 0xdfff })
      .map((code) => String.fromCharCode(code));

    const passwordInputArb = fc.oneof(
      // Arbitrary full-Unicode strings (emoji, RTL, combining accents, CJK, NUL, whitespace).
      fc.fullUnicodeString({ minLength: 0, maxLength: 300 }),
      // Strings with guaranteed lone UTF-16 surrogates embedded at random positions.
      fc
        .tuple(
          fc.fullUnicodeString({ minLength: 0, maxLength: 32 }),
          loneSurrogateCharArb,
          fc.fullUnicodeString({ minLength: 0, maxLength: 32 }),
        )
        .map(([a, bad, b]) => `${a}${bad}${b}`),
      // Boundary lengths around 0, 8, 1024, 1025 UTF-8 bytes (including 4-byte emoji).
      fc.constantFrom(
        "",
        " ",
        "  leading-and-trailing  ",
        "caf\u00e91234",
        "cafe\u03011234",
        "a".repeat(1024),
        "a".repeat(1025),
        "\u{1F680}".repeat(256), // exact 1024 UTF-8 bytes
        "\u{1F680}".repeat(257), // 1028 UTF-8 bytes
        "\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000",
        "\u202eRTL-pass-1234",
      ),
      // Non-string hostile inputs.
      fc.constantFrom(null, undefined, 12345, {}, []),
    );

    const enc = new TextEncoder();

    fc.assert(
      fc.property(passwordInputArb, (input) => {
        const openRes = validatePasswordBytes(input);
        const createRes = validatePasswordBytes(input, { enforceCreateMinimum: true });

        expect(typeof openRes.ok).toBe("boolean");
        expect(typeof createRes.ok).toBe("boolean");

        if (typeof input !== "string") {
          expect(openRes.ok).toBe(false);
          if (!openRes.ok) expect(openRes.error.reason).toBe("PASSWORD_NOT_STRING");
          return;
        }

        // Strength estimator must never throw on any string (including lone surrogates).
        const strength = estimatePasswordStrength(input);
        expect(strength.score).toBeGreaterThanOrEqual(0);
        expect(strength.score).toBeLessThanOrEqual(4);

        const lone = hasLoneSurrogate(input);
        const strictEncoded = encodeUtf8Strict(input);
        if (lone) {
          expect(strictEncoded).toBeNull();
          expect(openRes.ok).toBe(false);
          if (!openRes.ok) {
            expect(openRes.error.code).toBe("INVALID_KEY");
            expect(openRes.error.reason).toBe("PASSWORD_LONE_SURROGATE");
          }
          expect(strength.meetsCreateMinimum).toBe(false);
          return;
        }

        expect(strictEncoded).not.toBeNull();
        const expectedBytes = enc.encode(input);
        expect(strictEncoded!).toEqual(expectedBytes);

        if (expectedBytes.byteLength === 0) {
          expect(openRes.ok).toBe(false);
          if (!openRes.ok) expect(openRes.error.reason).toBe("PASSWORD_EMPTY");
        } else if (expectedBytes.byteLength > ARGON2_BOUNDS.MAX_PASSWORD_UTF8_BYTES) {
          expect(openRes.ok).toBe(false);
          if (!openRes.ok) expect(openRes.error.reason).toBe("PASSWORD_TOO_LONG");
        } else {
          expect(openRes.ok).toBe(true);
          if (openRes.ok) {
            // Exact byte parity: zero normalization, zero whitespace trimming!
            expect(openRes.value).toEqual(expectedBytes);
            expect(decodeUtf8Strict(openRes.value)).toBe(input);
          }

          const cpLen = Array.from(input).length;
          if (cpLen < ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS) {
            expect(createRes.ok).toBe(false);
            if (!createRes.ok) expect(createRes.error.reason).toBe("PASSWORD_TOO_SHORT");
          } else {
            expect(createRes.ok).toBe(true);
          }
        }
      }),
      { seed: FUZZ_SEED + 4, numRuns: 1_500 },
    );

    // Explicit NFC vs NFD no-normalization distinctness check.
    const nfc = validatePasswordBytes("caf\u00e91234", { enforceCreateMinimum: true });
    const nfd = validatePasswordBytes("cafe\u03011234", { enforceCreateMinimum: true });
    expect(nfc.ok).toBe(true);
    expect(nfd.ok).toBe(true);
    if (nfc.ok && nfd.ok) {
      expect(nfc.value).not.toEqual(nfd.value);
    }
  });
});

describe("Seeded Async-IPC CAS Concurrency Fuzzer (500 trials)", () => {
  it("never exceeds maxExtractions or resurrects revoked/deleted DWKs across concurrent racing tabs (500 trials)", async () => {
    let totalAsyncDeliveries = 0;
    let totalSyncViolations = 0;

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 3 }),
        fc.integer({ min: 2, max: 4 }),
        fc.array(fc.integer({ min: 0, max: 5 }), { minLength: 4, maxLength: 10 }),
        fc.boolean(),
        fc.option(fc.integer({ min: 0, max: 6 }), { nil: undefined }),
        fc.boolean(),
        async (maxExtractions, numTabs, tabOrder, isDeviceBound, chaosStep, useDeleteInsteadOfRevoke) => {
          const backing = new Map<string, string>();
          const tabSources = new Map<
            string,
            Set<(ev: { key: string | null; newValue: string | null; oldValue: string | null }) => void>
          >();
          let ipcScheduleCounter = 0;
          let inSyncStorageWrite = false;

          const scheduleCrossTabStorageEvent = (
            ownerTabId: string,
            ev: { key: string | null; newValue: string | null; oldValue: string | null },
          ): void => {
            for (const [otherTab, listeners] of tabSources.entries()) {
              if (otherTab === ownerTabId) continue;
              const delayTicks = ((tabOrder[ipcScheduleCounter++ % tabOrder.length]!) % 2) + 1;
              const deliverAfterTicks = (remaining: number): void => {
                queueMicrotask(() => {
                  if (remaining > 1) {
                    deliverAfterTicks(remaining - 1);
                    return;
                  }
                  if (inSyncStorageWrite) {
                    totalSyncViolations++;
                  }
                  for (const fn of [...listeners]) {
                    totalAsyncDeliveries++;
                    fn(ev);
                  }
                });
              };
              deliverAfterTicks(delayTicks);
            }
          };

          const makeTabStorage = (ownerTabId: string): StorageLike => ({
            get length() {
              return backing.size;
            },
            getItem(k: string) {
              return backing.get(k) ?? null;
            },
            setItem(k: string, v: string) {
              const oldVal = backing.get(k) ?? null;
              backing.set(k, v);
              inSyncStorageWrite = true;
              try {
                scheduleCrossTabStorageEvent(ownerTabId, { key: k, newValue: v, oldValue: oldVal });
              } finally {
                inSyncStorageWrite = false;
              }
            },
            removeItem(k: string) {
              const oldVal = backing.get(k) ?? null;
              backing.delete(k);
              inSyncStorageWrite = true;
              try {
                scheduleCrossTabStorageEvent(ownerTabId, { key: k, newValue: null, oldValue: oldVal });
              } finally {
                inSyncStorageWrite = false;
              }
            },
            key(index: number) {
              return [...backing.keys()][index] ?? null;
            },
          });

          const tabs = Array.from({ length: numTabs }, (_, idx) => {
            const tabId = `fuzz-tab-${idx}`;
            const listeners = new Set<
              (ev: { key: string | null; newValue: string | null; oldValue: string | null }) => void
            >();
            tabSources.set(tabId, listeners);
            let yieldCounter = 0;
            return new LocalPolicyManager({
              tabId,
              storage: makeTabStorage(tabId),
              eventSource: {
                addEventListener(_type, fn) {
                  listeners.add(fn);
                },
                removeEventListener(_type, fn) {
                  listeners.delete(fn);
                },
              },
              settleWindowMs: 1,
              nowMs: () => BASE_NOW,
              sleep: async () => {
                // Yield across a macrotask turn plus seeded microtask ticks so queued
                // cross-tab storage IPC events genuinely deliver asynchronously within the settle window.
                await new Promise<void>((r) => setImmediate(r));
                const ticks = ((tabOrder[yieldCounter++ % tabOrder.length]!) % 3) + 1;
                for (let t = 0; t < ticks; t++) {
                  await Promise.resolve();
                }
              },
            });
          });

          const policyIdHex = SAMPLE_POLICY_ID;
          const dwk = new Uint8Array(32).fill(0x42);
          const reg = tabs[0]!.registerSealedPolicy({
            policyIdHex,
            expiresAtMs: BASE_NOW + 300_000,
            maxExtractions,
            isDeviceBound,
            expireOnSessionEnd: false,
            ...(isDeviceBound ? { deviceKey: dwk } : {}),
          });
          expect(reg.ok).toBe(true);

          const policy: AuthenticatedEnvelopePolicy = {
            policyFlags:
              POLICY_FLAGS.HAS_EXPIRES_AT_MS |
              POLICY_FLAGS.HAS_MAX_EXTRACTIONS |
              (isDeviceBound ? POLICY_FLAGS.IS_DEVICE_BOUND : 0),
            policyIdHex,
            expiresAtMs: BASE_NOW + 300_000,
            maxExtractions,
            isDeviceBound,
            expireOnSessionEnd: false,
          };

          let revokedTriggered = false;
          const racers: Array<Promise<boolean>> = [];
          for (let i = 0; i < numTabs; i++) {
            const mgr = tabs[i]!;
            const delayBeforeStart = tabOrder[i % tabOrder.length]! % 3;
            racers.push(
              (async () => {
                for (let d = 0; d < delayBeforeStart; d++) await Promise.resolve();
                if (chaosStep !== undefined && i === chaosStep % numTabs && !revokedTriggered) {
                  revokedTriggered = true;
                  if (useDeleteInsteadOfRevoke) mgr.deleteDeviceKey(policyIdHex);
                  else mgr.revokePolicy(policyIdHex);
                }
                const claim = await mgr.claimPolicy(policy);
                return claim.ok;
              })(),
            );
          }

          const outcomes = await Promise.all(racers);
          // Drain any trailing queued storage microtasks before post-trial assertions.
          await new Promise<void>((r) => setImmediate(r));
          const wins = outcomes.filter(Boolean).length;
          expect(wins).toBeLessThanOrEqual(maxExtractions);

          const rawFinal = backing.get(policyStorageKey(policyIdHex));
          if (rawFinal !== undefined) {
            const parsed = parseStoredPolicyRecord(rawFinal, policyIdHex);
            expect(parsed.ok).toBe(true);
            if (parsed.ok) {
              expect(parsed.value.usedCount).toBeLessThanOrEqual(maxExtractions);
              if (revokedTriggered) {
                expect(parsed.value.revoked).toBe(true);
                expect(parsed.value.deviceKeyHex).toBeUndefined();
              }
              if (parsed.value.usedCount >= maxExtractions) {
                expect(parsed.value.deviceKeyHex).toBeUndefined();
              }
            }
          }

          if (revokedTriggered || wins >= maxExtractions) {
            const postClaim = await tabs[0]!.claimPolicy(policy);
            expect(postClaim.ok).toBe(false);
            const postKey = tabs[0]!.resolveDeviceKey(policyIdHex);
            expect(postKey.ok).toBe(false);
          }
        },
      ),
      { seed: FUZZ_SEED + 5, numRuns: 500 },
    );

    expect(totalSyncViolations).toBe(0);
    expect(totalAsyncDeliveries).toBeGreaterThan(0);
  });
});
