import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { MAX_PNG_DECODE_DURATION_MS, validatePngDecode } from "../src/png/decode.js";
import { APP_PNG_LIMITS, isUint8Array, type Result } from "../src/shared/index.js";
import { attachCryptoWorker, handleCryptoWorkerMessage } from "../src/workers/crypto-worker.js";
import { attachStegoWorker } from "../src/workers/stego-worker.js";
import {
  computeCryptoTimeoutMs,
  sanitizeProgressEvent,
  sanitizeWorkerError,
  type CryptoWorkerEvent,
  type CryptoWorkerRequest,
  type StegoWorkerEvent,
  type StegoWorkerRequest,
  type WorkerMessageScope,
} from "../src/workers/protocol.js";

const VALID_ERROR_CODES = new Set([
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

function assertSanitizedResult(res: Result<unknown>): void {
  expect(typeof res.ok).toBe("boolean");
  if (!res.ok) {
    expect(VALID_ERROR_CODES.has(res.error.code)).toBe(true);
    expect(typeof res.error.reason).toBe("string");
    expect(res.error.reason.length).toBeGreaterThan(0);
    expect(typeof res.error.message).toBe("string");
    expect(res.error.message.length).toBeGreaterThan(0);
    expect(res.error.message.includes("secret")).toBe(false);
    expect(Object.keys(res.error).every((k) => ["code", "reason", "message", "offset"].includes(k))).toBe(true);
  }
}

describe("Worker Protocol, Crypto/Stego/Decode Worker Seeded Fuzz Suite (Surface 12)", () => {
  it("1. protocol sanitizers (sanitizeWorkerError idempotence & secret stripping, sanitizeProgressEvent, computeCryptoTimeoutMs monotonicity) (800 runs)", () => {
    const CANARY = "canary-private-99182736";
    const errorCodeArb = fc.constantFrom(...VALID_ERROR_CODES, "UNKNOWN_CODE", 42, null);
    const structuredErrArb = fc.record({
      code: errorCodeArb,
      reason: fc.oneof(
        fc.constantFrom(
          "BAD_CRC",
          "WORKER_TIMEOUT",
          "IDENTICAL_COMPARTMENT_PASSWORDS",
          "DUPLICATE_X25519_PUBLIC_KEY",
          "EXPIRY_TIMESTAMP_IN_PAST",
          "INVALID_CUSTOM_DURATION",
          "CONFLICTING_EXPIRATION_TIME",
          "DUPLICATE_ARCHIVE_FILENAME",
          "ARCHIVE_FILE_COUNT_EXCEEDED",
          "ARCHIVE_SIZE_LIMIT_EXCEEDED",
          "UNMAPPED_REASON_TOKEN",
        ),
        fc.string({ maxLength: 40 }).map((s) => `${s}${CANARY}`),
      ),
      message: fc.string({ maxLength: 80 }).map((s) => `${CANARY}:${s}`),
      offset: fc.oneof(
        fc.constant(undefined),
        fc.integer({ min: -10, max: 100_000 }),
        fc.constant(Number.NaN),
        fc.constant("12"),
      ),
      extraLeak: fc.constant(CANARY),
    });

    fc.assert(
      fc.property(
        fc.oneof(fc.anything(), structuredErrArb, fc.string().map((s) => new Error(`${CANARY}:${s}`))),
        fc.oneof(
          fc.constant(undefined),
          fc.constant(Number.NaN),
          fc.constant(-1),
          fc.integer({ min: 1, max: 1_000_000 }),
        ),
        fc.boolean(),
        fc.integer({ min: 0, max: 2_000_000 }),
        fc.integer({ min: 0, max: 20 }),
        (arbitraryInput, baseMs, useScrypt, memOrScrypt, iters) => {
          const sanitizedErr = sanitizeWorkerError(arbitraryInput);
          expect(VALID_ERROR_CODES.has(sanitizedErr.code)).toBe(true);
          expect(typeof sanitizedErr.reason).toBe("string");
          expect(typeof sanitizedErr.message).toBe("string");

          // Idempotence: sanitizeWorkerError(sanitizeWorkerError(x)) == sanitizeWorkerError(x)
          expect(sanitizeWorkerError(sanitizedErr)).toEqual(sanitizedErr);
          // Canary / raw error text stripping & strict field allowlist invariant:
          const serialized = JSON.stringify(sanitizedErr);
          expect(serialized).not.toContain(CANARY);
          expect(
            Object.keys(sanitizedErr).every((k) => ["code", "reason", "message", "offset"].includes(k)),
          ).toBe(true);
          if (sanitizedErr.code === "AUTHENTICATION_FAILED") {
            expect(sanitizedErr.reason).toBe("AUTHENTICATION_FAILED");
            expect(sanitizedErr.offset).toBeUndefined();
          }

          const sanitizedProg = sanitizeProgressEvent(arbitraryInput);
          if (sanitizedProg !== null) {
            expect(sanitizedProg.kind).toBe("progress");
            expect(sanitizedProg.percent).toBeGreaterThanOrEqual(0);
            expect(sanitizedProg.percent).toBeLessThanOrEqual(100);
          }

          const hint = useScrypt
            ? { scryptN: memOrScrypt }
            : { memoryKiB: memOrScrypt, iterations: iters, kdfCount: (iters % 2 === 0 ? 2 : 1) as 1 | 2 };
          const timeoutMs = computeCryptoTimeoutMs(baseMs, hint);
          expect(Number.isFinite(timeoutMs)).toBe(true);
          expect(timeoutMs).toBeGreaterThanOrEqual(1);
          expect(timeoutMs).toBeLessThanOrEqual(360_000);
        },
      ),
      { seed: 20261201, numRuns: 600 },
    );

    // Monotonicity of computeCryptoTimeoutMs across memoryKiB, iterations, scryptN, and kdfCount (1 -> 2).
    fc.assert(
      fc.property(
        fc.integer({ min: 1_000, max: 180_000 }),
        fc.integer({ min: 19_456, max: 131_072 }),
        fc.integer({ min: 0, max: 65_536 }),
        fc.integer({ min: 2, max: 6 }),
        fc.integer({ min: 0, max: 4 }),
        fc.integer({ min: 1_024, max: 131_072 }),
        fc.integer({ min: 0, max: 131_072 }),
        (baseMs, memA, memDelta, iterA, iterDelta, scryptA, scryptDelta) => {
          const memB = memA + memDelta;
          const iterB = iterA + iterDelta;
          const scryptB = scryptA + scryptDelta;

          const tMemA = computeCryptoTimeoutMs(baseMs, { memoryKiB: memA, iterations: iterA, kdfCount: 1 });
          const tMemB = computeCryptoTimeoutMs(baseMs, { memoryKiB: memB, iterations: iterA, kdfCount: 1 });
          const tIterB = computeCryptoTimeoutMs(baseMs, { memoryKiB: memA, iterations: iterB, kdfCount: 1 });
          const tDual = computeCryptoTimeoutMs(baseMs, { memoryKiB: memA, iterations: iterA, kdfCount: 2 });

          expect(tMemB).toBeGreaterThanOrEqual(tMemA);
          expect(tIterB).toBeGreaterThanOrEqual(tMemA);
          expect(tDual).toBeGreaterThanOrEqual(tMemA);

          const tScryptA = computeCryptoTimeoutMs(baseMs, { scryptN: scryptA });
          const tScryptB = computeCryptoTimeoutMs(baseMs, { scryptN: scryptB });
          expect(tScryptB).toBeGreaterThanOrEqual(tScryptA);
        },
      ),
      { seed: 20261204, numRuns: 200 },
    );
  });

  it("2. handleCryptoWorkerMessage survives arbitrary malformed/hostile requests, structured malformed seal/deniable reqs, and RPC replies without throwing (600 runs)", async () => {
    const posted: CryptoWorkerEvent[] = [];
    const scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => posted.push(msg),
    };
    attachCryptoWorker(scope);

    const malformedPolicyArb = fc.oneof(
      fc.constant(undefined),
      fc.constant(null),
      fc.constant("invalid-policy"),
      fc.record({
        expiresAtMs: fc.oneof(fc.constant(undefined), fc.constant(-1), fc.constant(Number.NaN), fc.constant("bad")),
        durationPreset: fc.oneof(fc.constant(undefined), fc.constant("99y"), fc.constant("__proto__")),
        customDurationMs: fc.oneof(fc.constant(undefined), fc.constant(10), fc.constant(Number.POSITIVE_INFINITY)),
        maxExtractions: fc.oneof(fc.constant(undefined), fc.constant(-5), fc.constant(1_000_000), fc.constant(1.5)),
        isDeviceBound: fc.oneof(fc.constant(undefined), fc.boolean(), fc.constant("yes")),
        expireOnSessionEnd: fc.oneof(fc.constant(undefined), fc.boolean(), fc.constant(1)),
      }),
    );

    const malformedSealReqArb = fc.oneof(
      fc.constant(undefined),
      fc.constant(null),
      fc.constant("not-an-object"),
      fc.record({
        kind: fc.constantFrom("note", "file", "archive", "invalid-kind", 123, null),
        aead: fc.constantFrom("xchacha20-poly1305", "aes-256-gcm", "bogus-aead", 99),
        payload: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 64 }), fc.constant("bad-payload")),
        filename: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 40 }), fc.constant(42)),
        archiveEntries: fc.oneof(
          fc.constant(undefined),
          fc.constant("not-array"),
          fc.array(
            fc.oneof(
              fc.constant(null),
              fc.record({
                filename: fc.constantFrom("a.txt", "a.txt", "", "\uD800"),
                mimeType: fc.constantFrom("text/plain", 123),
                bytes: fc.oneof(fc.uint8Array({ maxLength: 32 }), fc.constant("bad")),
              }),
            ),
            { maxLength: 3 },
          ),
        ),
        recipients: fc.oneof(
          fc.constant(undefined),
          fc.constant([]),
          fc.constant("bad-recipients"),
          fc.array(
            fc.oneof(
              fc.constant(null),
              fc.constant({ type: "password", password: "" }),
              fc.constant({ type: "password", password: "\uD800bad" }),
              fc.constant({ type: "x25519", publicKey: new Uint8Array(32) }), // all-zero small-order
              fc.constant({ type: "x25519", publicKey: new Uint8Array(4) }),
              fc.constant({ type: "unknown-recipient" }),
            ),
            { minLength: 1, maxLength: 3 },
          ),
        ),
      }),
    );

    const malformedCompartmentArb = fc.oneof(
      fc.constant(undefined),
      fc.constant(null),
      fc.constant("bad-compartment"),
      fc.record({
        kind: fc.constantFrom("note", "archive", "bogus-kind", null),
        payload: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 48 }), fc.constant(123)),
        archiveEntries: fc.oneof(
          fc.constant(undefined),
          fc.constant([]),
          fc.constant([{ filename: "dup.txt", bytes: new Uint8Array(4) }, { filename: "dup.txt", bytes: new Uint8Array(4) }]),
        ),
        password: fc.oneof(fc.constant(undefined), fc.constant(""), fc.constant("\uD800"), fc.constant(123)),
        x25519PublicKeys: fc.oneof(
          fc.constant(undefined),
          fc.constant("not-array"),
          fc.constant([new Uint8Array(32)]), // all-zero small-order rejected pre-KDF
          fc.constant([new Uint8Array(5)]),
        ),
        policy: malformedPolicyArb,
      }),
    );

    const malformedDeniableReqArb = fc.oneof(
      fc.constant(undefined),
      fc.constant(null),
      fc.record({
        aead: fc.constantFrom("aes-256-gcm", "xchacha20-poly1305", "bad-aead"),
        kdfPreset: fc.constantFrom("mobile-tor", "bogus-preset", 123),
        chunkSizeExp: fc.constantFrom(undefined, 14, 99, -1),
        primary: malformedCompartmentArb,
        decoy: fc.oneof(fc.constant(undefined), malformedCompartmentArb),
      }),
    );

    const payloadArb = fc.oneof(
      fc.constant(null),
      fc.constant(undefined),
      fc.integer(),
      fc.string(),
      fc.record({
        op: fc.constant("sealEnvelope"),
        req: malformedSealReqArb,
      }),
      fc.record({
        op: fc.constant("sealDeniable"),
        req: malformedDeniableReqArb,
      }),
      fc.record({
        op: fc.constantFrom(
          "sealEnvelope",
          "sealDeniable",
          "openEnvelope",
          "inspectEnvelope",
          "exportKeyBackup",
          "importKeyBackup",
          "inspectGhostPay",
          "unknownOp",
        ),
        kind: fc.constantFrom(undefined, "cancel", "lookup-device-key-reply", "claim-policy-reply", "bogus"),
        jobId: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 32 })),
        bytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 128 }), fc.string()),
        backupBytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 128 })),
        privateKey: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 64 })),
        password: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 32 })),
        pinnedSigner: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 132 })),
        passphrase: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 32 })),
        cred: fc.oneof(
          fc.constant(undefined),
          fc.constant({ type: "password", password: "" }),
          fc.constant({ type: "x25519", privateKey: new Uint8Array(4) }),
        ),
        req: fc.constant(undefined),
      }),
    );

    await fc.assert(
      fc.asyncProperty(payloadArb, async (msg) => {
        const before = posted.length;
        await expect(
          handleCryptoWorkerMessage(msg as unknown as CryptoWorkerRequest, scope),
        ).resolves.toBeUndefined();

        for (let i = before; i < posted.length; i++) {
          const ev = posted[i]!;
          if (ev.kind === "result") {
            assertSanitizedResult(ev.result);
          }
        }
        if (
          msg &&
          typeof msg === "object" &&
          (!("kind" in msg) || msg.kind === undefined) &&
          "bytes" in msg &&
          ["openEnvelope", "inspectEnvelope", "inspectGhostPay"].includes(String(msg.op)) &&
          isUint8Array(msg.bytes) &&
          msg.bytes.length > 0
        ) {
          // Verify best-effort wipe zeroes input buffer on job requests that consume `bytes`
          expect(msg.bytes.every((b) => b === 0)).toBe(true);
        }
      }),
      { seed: 20261202, numRuns: 600 },
    );
  });

  it("3. attachStegoWorker & validatePngDecode handle malformed ops, maxDurationMs extremes, and corrupt carriers without throwing (600 runs)", () => {
    const posted: StegoWorkerEvent[] = [];
    const scope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => posted.push(msg),
    };
    attachStegoWorker(scope);

    const stegoMsgArb = fc.record({
      op: fc.constantFrom(
        "inspectPngCarrier",
        "embedInPng",
        "extractFromPng",
        "inspectCarrier",
        "embedCarrier",
        "extractCarrier",
        "badOp",
      ),
      pngBytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 160 })),
      carrierBytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 160 })),
      sourceBytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 160 })),
      envelopeBytes: fc.oneof(fc.constant(undefined), fc.uint8Array({ maxLength: 160 })),
      placementKey: fc.oneof(fc.constant(undefined), fc.string({ maxLength: 32 })),
      maxDurationMs: fc.oneof(
        fc.constant(undefined),
        fc.constant(Number.NaN),
        fc.constant(Number.POSITIVE_INFINITY),
        fc.integer({ min: -100, max: 120_000 }),
      ),
      options: fc.oneof(
        fc.constant(undefined),
        fc.constant({ format: "png" }),
        fc.constant({ format: "jpeg", quality: 999 }),
      ),
    });

    fc.assert(
      fc.property(stegoMsgArb, fc.uint8Array({ maxLength: 128 }), (msg, rawDecodeBytes) => {
        const before = posted.length;
        expect(() => {
          scope.onmessage?.({ data: msg as unknown as StegoWorkerRequest } as MessageEvent<StegoWorkerRequest>);
        }).not.toThrow();
        for (let i = before; i < posted.length; i++) {
          const ev = posted[i]!;
          if (ev.kind === "result") {
            assertSanitizedResult(ev.result);
          }
        }

        const safeDur =
          typeof msg.maxDurationMs === "number" &&
          Number.isSafeInteger(msg.maxDurationMs) &&
          msg.maxDurationMs >= 1 &&
          msg.maxDurationMs <= MAX_PNG_DECODE_DURATION_MS
            ? msg.maxDurationMs
            : 1000;
        const decodeRes = validatePngDecode(rawDecodeBytes, {
          limits: APP_PNG_LIMITS,
          maxDurationMs: safeDur,
        });
        expect(typeof decodeRes.ok).toBe("boolean");
        if (!decodeRes.ok) {
          expect(decodeRes.error.reason.length).toBeGreaterThan(0);
        }
      }),
      { seed: 20261203, numRuns: 600 },
    );
  });
});
