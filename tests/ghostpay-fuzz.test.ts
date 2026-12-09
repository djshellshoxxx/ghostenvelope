import { describe, expect, it } from "vitest";
import fc from "fast-check";

import {
  canonicalize,
  decodeBase64Url,
  encodeBase64Url,
  inspectGhostPayArtifact,
  inspectGhostPayPaymentRequest,
  inspectGhostPayReceipt,
  parsePaymentRequestFile,
  parseStrictJson,
  validateInvoice,
  validateSignedReceipt,
} from "../src/ghostpay/index.js";

const enc = new TextEncoder();

describe("GhostPay seeded fuzz suite (3,000+ runs, zero throws)", () => {
  it("parseStrictJson never throws on arbitrary unicode strings (500 runs)", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 512 }), (input) => {
        const res = parseStrictJson(input);
        expect(typeof res.ok).toBe("boolean");
        if (res.ok) {
          const canonical = canonicalize(res.value);
          const reparsed = parseStrictJson(canonical);
          expect(reparsed.ok).toBe(true);
        } else {
          expect(res.error.code).toBe("GHOSTPAY_VALIDATION_FAILED");
          expect(res.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: 20261209, numRuns: 500 },
    );
  });

  it("base64url round-trips arbitrary bytes and never throws on arbitrary strings (600 runs)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 256 }), (bytes) => {
        const encoded = encodeBase64Url(bytes);
        const decoded = decodeBase64Url(encoded);
        expect(decoded.ok).toBe(true);
        if (decoded.ok) expect(decoded.value).toEqual(bytes);
      }),
      { seed: 20261210, numRuns: 300 },
    );

    fc.assert(
      fc.property(fc.string({ maxLength: 256 }), (raw) => {
        const decoded = decodeBase64Url(raw, 256);
        expect(typeof decoded.ok).toBe("boolean");
        if (decoded.ok) {
          expect(encodeBase64Url(decoded.value)).toBe(raw);
        }
      }),
      { seed: 20261211, numRuns: 300 },
    );
  });

  it("parsePaymentRequestFile and inspectGhostPayPaymentRequest never throw on arbitrary bytes or #gpi=v1. mutations (700 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 1024 }), async (bytes) => {
        const parsed = parsePaymentRequestFile(bytes);
        expect(typeof parsed.ok).toBe("boolean");
        const inspected = await inspectGhostPayPaymentRequest(bytes);
        expect(typeof inspected.ok).toBe("boolean");
      }),
      { seed: 20261212, numRuns: 350 },
    );

    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 512 }), async (payload) => {
        const fragment = `#gpi=v1.${encodeBase64Url(payload)}`;
        const res = await inspectGhostPayPaymentRequest(enc.encode(fragment));
        expect(typeof res.ok).toBe("boolean");
      }),
      { seed: 20261213, numRuns: 350 },
    );
  });

  it("inspectGhostPayReceipt never throws on arbitrary bytes or mutated JSON objects (700 runs)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 1024 }), (bytes) => {
        const res = inspectGhostPayReceipt(bytes);
        expect(typeof res.ok).toBe("boolean");
      }),
      { seed: 20261214, numRuns: 350 },
    );

    fc.assert(
      fc.property(
        fc.dictionary(fc.string({ maxLength: 24 }), fc.oneof(fc.string({ maxLength: 140 }), fc.integer(), fc.boolean())),
        (obj) => {
          const r1 = validateSignedReceipt(obj);
          expect(typeof r1.ok).toBe("boolean");
          const r2 = validateInvoice(obj);
          expect(typeof r2.ok).toBe("boolean");
        },
      ),
      { seed: 20261215, numRuns: 350 },
    );
  });

  it("inspectGhostPayArtifact never throws on arbitrary byte inputs (500 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 1024 }), async (bytes) => {
        const res = await inspectGhostPayArtifact(bytes);
        expect(typeof res.ok).toBe("boolean");
      }),
      { seed: 20261216, numRuns: 500 },
    );
  });
});
