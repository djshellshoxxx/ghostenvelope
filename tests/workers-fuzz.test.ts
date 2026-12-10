import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { MAX_PNG_DECODE_DURATION_MS, validatePngDecode } from "../src/png/decode.js";
import { APP_PNG_LIMITS, isUint8Array, type Result } from "../src/shared/index.js";
import { attachCryptoWorker } from "../src/workers/crypto-worker.js";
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

describe("Worker Protocol, Crypto/Stego/Decode Worker Seeded Fuzz Suite (Surface 12, 1,700 runs)", () => {
  it("1. protocol sanitizers (sanitizeWorkerError, sanitizeProgressEvent, computeCryptoTimeoutMs) never throw or leak raw text (600 runs)", () => {
    fc.assert(
      fc.property(
        fc.anything(),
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
  });

  it("2. attachCryptoWorker survives arbitrary malformed/hostile requests & RPC replies without throwing (500 runs)", async () => {
    const posted: CryptoWorkerEvent[] = [];
    const scope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => posted.push(msg),
    };
    attachCryptoWorker(scope);

    const payloadArb = fc.oneof(
      fc.constant(null),
      fc.constant(undefined),
      fc.integer(),
      fc.string(),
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
        expect(() => {
          scope.onmessage?.({ data: msg } as unknown as MessageEvent<CryptoWorkerRequest>);
        }).not.toThrow();
        // Flush async microtask completion
        await Promise.resolve();
        await Promise.resolve();
        for (let i = before; i < posted.length; i++) {
          const ev = posted[i]!;
          if (ev.kind === "result") {
            assertSanitizedResult(ev.result);
          }
        }
        if (
          msg &&
          typeof msg === "object" &&
          msg.kind === undefined &&
          "bytes" in msg &&
          ["openEnvelope", "inspectEnvelope", "inspectGhostPay"].includes(String(msg.op)) &&
          isUint8Array(msg.bytes) &&
          msg.bytes.length > 0
        ) {
          // Verify best-effort wipe zeroes input buffer on job requests that consume `bytes`
          expect(msg.bytes.every((b) => b === 0)).toBe(true);
        }
      }),
      { seed: 20261202, numRuns: 500 },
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
