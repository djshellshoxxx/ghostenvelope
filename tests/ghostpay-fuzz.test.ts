import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { gcm } from "@noble/ciphers/aes.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";

import {
  bytesToHex,
  canonicalize,
  decodeBase64Url,
  encodeBase64Url,
  hexToBytes,
  inspectGhostPayArtifact,
  inspectGhostPayPaymentRequest,
  inspectGhostPayReceipt,
  invoiceDigest,
  MAX_INVOICE_TIME,
  MAX_JSON_INPUT_CHARS,
  parsePaymentRequestFile,
  parseStrictCanonicalJsonBytes,
  parseStrictJson,
  receiptDigest,
  validateInvoice,
  validateSignedReceipt,
  verifyInvoiceSignature,
  verifyReceiptSignature,
  wrapFragmentAsRequestFile,
  type Invoice,
  type JsonObject,
  type JsonValue,
  type ReceiptPayload,
  type SignedReceipt,
} from "../src/ghostpay/index.js";

const enc = new TextEncoder();

// Deterministic synthetic secp256k1 test keys (tests ONLY; src/ghostpay never signs).
const SIGNER_SK = hexToBytes("11".repeat(32));
const SIGNER_PUB = bytesToHex(secp256k1.getPublicKey(SIGNER_SK, true));
const SPEND_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("33".repeat(32)), true));
const VIEW_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("44".repeat(32)), true));
const VALID_META_ADDRESS = `st:eth:0x${SPEND_PUB}${VIEW_PUB}`;

const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const JSON_KEY_CTRL_RE = /[\u0000-\u001f\u007f]/g;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

function sanitizeJsonString(s: string): string {
  return s.replace(LONE_SURROGATE_RE, "");
}

function sanitizeJsonKey(k: string): string {
  const cleaned = sanitizeJsonString(k).replace(JSON_KEY_CTRL_RE, "_");
  return FORBIDDEN_JSON_KEYS.has(cleaned) ? `k_${cleaned}` : cleaned;
}

/**
 * Project an arbitrary fast-check JSON value into GhostPay's strict JSON domain
 * (safe non-negative integers, no lone surrogates, no prototype or control-char keys,
 * null-prototype objects matching parseStrictJson).
 */
function toStrictJsonValue(raw: unknown, depth = 0): JsonValue {
  if (raw === null || typeof raw === "boolean") return raw;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return 0;
    const trunc = Math.abs(Math.trunc(raw));
    return Math.min(Number.MAX_SAFE_INTEGER, trunc);
  }
  if (typeof raw === "string") {
    return sanitizeJsonString(raw);
  }
  if (depth >= 5) return 0;
  if (Array.isArray(raw)) {
    return raw.slice(0, 8).map((item) => toStrictJsonValue(item, depth + 1));
  }
  if (typeof raw === "object") {
    const out = Object.create(null) as JsonObject;
    for (const [k, v] of Object.entries(raw as Record<string, unknown>).slice(0, 8)) {
      out[sanitizeJsonKey(k)] = toStrictJsonValue(v, depth + 1);
    }
    return out;
  }
  return null;
}

/** Recursively permute object key insertion order deterministically by shiftSeed. */
function permuteObjectKeys(val: JsonValue, shiftSeed: number): JsonValue {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) {
    return val.map((item, idx) => permuteObjectKeys(item, shiftSeed + idx + 1));
  }
  const keys = Object.keys(val);
  const permuted = Object.create(null) as JsonObject;
  if (keys.length === 0) return permuted;
  const reversed = (shiftSeed & 1) === 1 ? [...keys].reverse() : [...keys];
  const shift = ((shiftSeed >>> 1) % reversed.length + reversed.length) % reversed.length;
  const rotated = [...reversed.slice(shift), ...reversed.slice(0, shift)];
  for (let i = 0; i < rotated.length; i++) {
    const k = rotated[i]!;
    permuted[k] = permuteObjectKeys(val[k]!, shiftSeed + i + 3);
  }
  return permuted;
}

function signDigestLowS(digest: Uint8Array, sk: Uint8Array): string {
  const sig = secp256k1.sign(digest, sk, { prehash: false, lowS: true, format: "compact" });
  return bytesToHex(sig);
}

function flipBitInHex(hex: string, bitIndex: number): string {
  const bytes = hexToBytes(hex);
  const byteIdx = (bitIndex >>> 3) % bytes.length;
  const mask = 1 << (bitIndex & 7);
  bytes[byteIdx] = bytes[byteIdx]! ^ mask;
  return bytesToHex(bytes);
}

function toHighSSignature(lowSHex: string): string {
  const sig = secp256k1.Signature.fromHex(lowSHex, "compact");
  const n = secp256k1.Point.Fn.ORDER;
  const highS = n - sig.s;
  return new secp256k1.Signature(sig.r, highS).toHex("compact");
}

function writeU64BE(out: Uint8Array, offset: number, value: number): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(offset, BigInt(value), false);
}

function makeNoneFragment(invoice: Invoice, sig: string): string {
  const canonicalPayload = canonicalize({ alg: "none", inv: invoice, sig });
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalPayload))}`;
}

function makeBearerGcmFragment(invoice: Invoice, sig: string): string {
  const { lineItems, memo, ...pub } = invoice;
  const priv = memo !== undefined ? { lineItems, memo } : { lineItems };
  const privBytes = enc.encode(canonicalize(priv));

  const keyBytes = hexToBytes("aa".repeat(32));
  const nonceBytes = hexToBytes("bb".repeat(12));
  const aad = new Uint8Array(45);
  aad.set(enc.encode("GPI1"), 0);
  writeU64BE(aad, 4, invoice.chainId);
  aad.set(hexToBytes(invoice.signer), 12);

  const ctBytes = gcm(keyBytes, nonceBytes, aad).encrypt(privBytes);
  const envelope = {
    alg: "A256GCM",
    pub,
    enc: { k: bytesToHex(keyBytes), n: bytesToHex(nonceBytes), c: bytesToHex(ctBytes) },
    sig,
  };
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalize(envelope)))}`;
}

// --- Structure-aware GhostPay arbitraries ---

const lowerHexCharArb = fc.constantFrom(
  "0",
  "1",
  "2",
  "3",
  "4",
  "5",
  "6",
  "7",
  "8",
  "9",
  "a",
  "b",
  "c",
  "d",
  "e",
  "f",
);

const hexStringArb = (length: number): fc.Arbitrary<string> =>
  fc.stringOf(lowerHexCharArb, { minLength: length, maxLength: length });

const safeTextArb = (minLen: number, maxLen: number): fc.Arbitrary<string> =>
  fc.stringOf(
    fc.constantFrom(
      ..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 .,:#-_/+()".split(""),
    ),
    { minLength: minLen, maxLength: maxLen },
  );

const positiveUintStringArb = fc
  .bigInt({ min: 1n, max: 1_000_000_000_000_000_000n })
  .map((n) => n.toString());

const nonNegMinorUnitsArb = fc
  .bigInt({ min: 0n, max: 999_999_999_999n })
  .map((n) => n.toString());

const validInvoiceArb: fc.Arbitrary<Invoice> = fc
  .record({
    v: fc.constantFrom<1 | 2>(1, 2),
    chainId: fc.constantFrom(1, 11155111, 84532, 421614, 10, 137),
    nonce: hexStringArb(32),
    currency: fc.constantFrom("USD", "EUR", "GBP", "CAD", "JPY"),
    fiatMinorUnits: nonNegMinorUnitsArb,
    isNative: fc.boolean(),
    erc20Hex: hexStringArb(40),
    fixedToken: fc.boolean(),
    tokenAmount: positiveUintStringArb,
    quoteSource: fc.constantFrom("coingecko:v3", "chainlink:eth-usd", "manual:spot"),
    quoteTs: fc.integer({ min: 1_700_000_000, max: 1_800_000_000 }),
    quoteDelta: fc.integer({ min: 0, max: 3_600 }),
    maxSlippageBps: fc.integer({ min: 0, max: 10_000 }),
    expiresAt: fc.integer({ min: 1_700_000_000, max: Math.min(2_000_000_000, MAX_INVOICE_TIME) }),
    lineItems: fc.array(
      fc.record({
        description: safeTextArb(1, 48),
        quantity: fc.integer({ min: 1, max: 999 }).map(String),
        unitMinorUnits: nonNegMinorUnitsArb,
      }),
      { minLength: 1, maxLength: 4 },
    ),
    taxRateBps: fc.integer({ min: 0, max: 10_000 }),
    taxMinorUnits: nonNegMinorUnitsArb,
    feePolicy: fc.constantFrom<"payer_pays" | "seller_pays">("payer_pays", "seller_pays"),
    memo: fc.option(safeTextArb(1, 64), { nil: undefined }),
    acceptBuffer: fc.boolean(),
    minWei: fc.bigInt({ min: 1n, max: 1_000_000_000_000_000n }),
    extraWei: fc.bigInt({ min: 0n, max: 5_000_000_000_000_000n }),
  })
  .map((r): Invoice => {
    // Buffer policy accepted: true requires an ERC-20 token (not "native")
    const token = r.v === 2 && r.acceptBuffer ? `0x${r.erc20Hex}` : r.isNative ? "native" : `0x${r.erc20Hex}`;
    const base = {
      chainId: r.chainId,
      schemeId: 1 as const,
      metaAddress: VALID_META_ADDRESS,
      nonce: r.nonce,
      fiat: { currency: r.currency, minorUnits: r.fiatMinorUnits },
      token,
      amountPolicy: r.fixedToken
        ? ({ mode: "fixed_token", tokenAmount: r.tokenAmount } as const)
        : ({ mode: "fiat_quote" } as const),
      quote: {
        source: r.quoteSource,
        timestamp: r.quoteTs,
        expiresAt: r.quoteTs + r.quoteDelta,
        maxSlippageBps: r.maxSlippageBps,
      },
      expiresAt: r.expiresAt,
      lineItems: r.lineItems,
      tax: { rateBps: r.taxRateBps, minorUnits: r.taxMinorUnits },
      feePolicy: r.feePolicy,
      ...(r.memo !== undefined ? { memo: r.memo } : {}),
      signer: SIGNER_PUB,
    };

    if (r.v === 1) {
      return { v: 1, ...base };
    }
    return {
      v: 2,
      ...base,
      bufferPolicy: r.acceptBuffer
        ? {
            accepted: true,
            minWei: r.minWei.toString(),
            maxWei: (r.minWei + r.extraWei).toString(),
            refund: "none",
          }
        : {
            accepted: false,
            minWei: "0",
            maxWei: "0",
            refund: "none",
          },
    };
  });

const validReceiptPayloadArb: fc.Arbitrary<ReceiptPayload> = fc
  .record({
    invoiceDigestHex: hexStringArb(64),
    chainId: fc.constantFrom(1, 11155111, 84532, 421614, 10, 137),
    txHashHex: hexStringArb(64),
    stealthHex: hexStringArb(40),
    isNative: fc.boolean(),
    assetHex: hexStringArb(40),
    amountMinorUnits: positiveUintStringArb,
    issuedAt: fc.integer({ min: 1_700_000_000, max: 2_000_000_000 }),
  })
  .map((r) => ({
    version: 1 as const,
    invoiceDigest: `0x${r.invoiceDigestHex}`,
    chainId: r.chainId,
    txHash: `0x${r.txHashHex}`,
    stealthAddress: `0x${r.stealthHex}`,
    asset: r.isNative ? "native" : `0x${r.assetHex}`,
    amountMinorUnits: r.amountMinorUnits,
    issuedAt: r.issuedAt,
    signerPublicKey: SIGNER_PUB,
  }));

describe("GhostPay algebraic & structure-aware property-based tests (2,700 runs)", () => {
  it("PBT: strict JSON roundtrip, canonicalize idempotence, and object-key permutation invariance (600 runs)", () => {
    fc.assert(
      fc.property(
        fc.jsonValue({ maxDepth: 4 }),
        fc.integer({ min: 0, max: 1_000 }),
        (rawJson, shiftSeed) => {
          const strictVal = toStrictJsonValue(rawJson);
          const canonical = canonicalize(strictVal);

          // 1. Roundtrip: parseStrictJson(canonicalize(v)) == v
          const parsed = parseStrictJson(canonical);
          expect(parsed.ok).toBe(true);
          if (!parsed.ok) return;
          expect(parsed.value).toEqual(strictVal);

          // 2. Idempotence: canonicalize(parseStrictJson(canonicalize(v))) === canonicalize(v)
          expect(canonicalize(parsed.value)).toBe(canonical);

          // 3. Object-key permutation invariance
          const permuted = permuteObjectKeys(strictVal, shiftSeed);
          expect(canonicalize(permuted)).toBe(canonical);

          // 4. Byte-exact canonical byte parser accepts canonical UTF-8 bytes
          const bytesRes = parseStrictCanonicalJsonBytes(enc.encode(canonical), MAX_JSON_INPUT_CHARS);
          expect(bytesRes.ok).toBe(true);
          if (bytesRes.ok) {
            expect(bytesRes.value).toEqual(strictVal);
          }
        },
      ),
      { seed: 20261209, numRuns: 350 },
    );

    // Arbitrary unicode strings never throw and always return valid Result
    fc.assert(
      fc.property(fc.string({ maxLength: 512 }), (input) => {
        const res = parseStrictJson(input);
        expect(typeof res.ok).toBe("boolean");
        if (res.ok) {
          const canonical = canonicalize(res.value);
          const reparsed = parseStrictJson(canonical);
          expect(reparsed.ok).toBe(true);
          if (reparsed.ok) {
            expect(canonicalize(reparsed.value)).toBe(canonical);
          }
        } else {
          expect(["GHOSTPAY_VALIDATION_FAILED", "RESOURCE_LIMIT"]).toContain(res.error.code);
          expect(res.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: 20261217, numRuns: 250 },
    );
  });

  it("PBT: base64url is a canonical bijection on arbitrary bytes and rejects non-canonical inputs (600 runs)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 256 }), (bytes) => {
        const encoded = encodeBase64Url(bytes);
        expect(/^[A-Za-z0-9_-]*$/.test(encoded)).toBe(true);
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

  it("PBT: structure-aware valid & tampered Invoice v1/v2 verification and #gpi=v1. inspection (500 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(
        validInvoiceArb,
        fc.constantFrom<"none" | "A256GCM">("none", "A256GCM"),
        fc.integer({ min: 0, max: 511 }),
        fc.constantFrom<"expiresAt" | "chainId" | "nonce">("expiresAt", "chainId", "nonce"),
        async (invoice, alg, flipBit, tamperField) => {
          // 1. Schema validation & low-S ECDSA signature verify on valid invoice
          const valRes = validateInvoice(invoice);
          expect(valRes.ok).toBe(true);

          const sig = signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
          expect(verifyInvoiceSignature(invoice, sig)).toBe(true);

          // 2. End-to-end payment request inspection (unpinned + pinned)
          const fragment = alg === "none" ? makeNoneFragment(invoice, sig) : makeBearerGcmFragment(invoice, sig);
          const wrapped = wrapFragmentAsRequestFile(fragment);
          expect(wrapped.ok).toBe(true);
          if (!wrapped.ok) return;

          const unpinned = await inspectGhostPayPaymentRequest(wrapped.value);
          expect(unpinned.ok).toBe(true);
          if (unpinned.ok) {
            expect(unpinned.value.trustStatus).toBe("valid-signature-unpinned");
            expect(unpinned.value.rawCanonicalBytes).toEqual(wrapped.value);
          }

          const pinned = await inspectGhostPayPaymentRequest(wrapped.value, { pinnedSigner: SIGNER_PUB });
          expect(pinned.ok).toBe(true);
          if (pinned.ok) {
            expect(pinned.value.trustStatus).toBe("trusted-pinned-signer");
          }

          // 3. Signature bit-flip tamper MUST ALWAYS fail verification
          const flippedSig = flipBitInHex(sig, flipBit);
          expect(verifyInvoiceSignature(invoice, flippedSig)).toBe(false);
          const badSigFrag =
            alg === "none" ? makeNoneFragment(invoice, flippedSig) : makeBearerGcmFragment(invoice, flippedSig);
          const badSigInsp = await inspectGhostPayPaymentRequest(enc.encode(badSigFrag), {
            pinnedSigner: SIGNER_PUB,
          });
          expect(badSigInsp.ok).toBe(true);
          if (badSigInsp.ok) {
            expect(badSigInsp.value.trustStatus).toBe("invalid-signature");
          }

          // 4. High-S malleable signature MUST ALWAYS fail verification
          expect(verifyInvoiceSignature(invoice, toHighSSignature(sig))).toBe(false);

          // 5. Payload mutation under original signature MUST ALWAYS fail verification
          const mutated: Invoice =
            tamperField === "expiresAt"
              ? { ...invoice, expiresAt: invoice.expiresAt === 0 ? 1 : invoice.expiresAt - 1 }
              : tamperField === "chainId"
                ? { ...invoice, chainId: invoice.chainId + 1 }
                : { ...invoice, nonce: flipBitInHex(invoice.nonce, 0) };
          expect(verifyInvoiceSignature(mutated, sig)).toBe(false);

          // 6. Closed schema rejects unexpected extra fields
          const withExtra = { ...invoice, unexpectedExtraField: 1 };
          const extraRes = validateInvoice(withExtra);
          expect(extraRes.ok).toBe(false);
        },
      ),
      { seed: 20261212, numRuns: 100 },
    );

    // Arbitrary byte & #gpi=v1. fuzzing never throws
    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 512 }), async (bytes) => {
        const parsed = parsePaymentRequestFile(bytes);
        expect(typeof parsed.ok).toBe("boolean");
        const inspected = await inspectGhostPayPaymentRequest(bytes);
        expect(typeof inspected.ok).toBe("boolean");
        const fragRes = await inspectGhostPayPaymentRequest(enc.encode(`#gpi=v1.${encodeBase64Url(bytes)}`));
        expect(typeof fragRes.ok).toBe("boolean");
      }),
      { seed: 20261213, numRuns: 400 },
    );
  }, 15_000);

  it("PBT: structure-aware valid & tampered SignedReceipt v1 verification (500 runs)", () => {
    fc.assert(
      fc.property(
        validReceiptPayloadArb,
        fc.integer({ min: 0, max: 511 }),
        fc.constantFrom<"amount" | "chainId" | "issuedAt" | "txHash">("amount", "chainId", "issuedAt", "txHash"),
        (payload, flipBit, tamperField) => {
          const signature = signDigestLowS(receiptDigest(payload), SIGNER_SK);
          const receipt: SignedReceipt = { ...payload, signature };

          // 1. Valid receipt passes closed-schema validation & signature checks
          const valRes = validateSignedReceipt(receipt);
          expect(valRes.ok).toBe(true);
          expect(verifyReceiptSignature(receipt)).toBe(true);

          const rawBytes = enc.encode(canonicalize(receipt));
          const unpinned = inspectGhostPayReceipt(rawBytes);
          expect(unpinned.ok).toBe(true);
          if (unpinned.ok) {
            expect(unpinned.value.trustStatus).toBe("valid-signature-unpinned");
            expect(unpinned.value.rawCanonicalBytes).toEqual(rawBytes);
          }
          const pinned = inspectGhostPayReceipt(rawBytes, { pinnedSigner: SIGNER_PUB });
          expect(pinned.ok).toBe(true);
          if (pinned.ok) {
            expect(pinned.value.trustStatus).toBe("trusted-pinned-signer");
          }

          // 2. Signature bit-flip tamper MUST ALWAYS fail
          const badSigReceipt: SignedReceipt = { ...payload, signature: flipBitInHex(signature, flipBit) };
          expect(verifyReceiptSignature(badSigReceipt)).toBe(false);
          const badSigInsp = inspectGhostPayReceipt(enc.encode(canonicalize(badSigReceipt)), {
            pinnedSigner: SIGNER_PUB,
          });
          expect(badSigInsp.ok).toBe(true);
          if (badSigInsp.ok) {
            expect(badSigInsp.value.trustStatus).toBe("invalid-signature");
          }

          // 3. High-S signature MUST ALWAYS fail
          expect(verifyReceiptSignature({ ...payload, signature: toHighSSignature(signature) })).toBe(false);

          // 4. Payload tamper under original signature MUST ALWAYS fail
          const tamperedPayload: ReceiptPayload =
            tamperField === "amount"
              ? { ...payload, amountMinorUnits: (BigInt(payload.amountMinorUnits) + 1n).toString() }
              : tamperField === "chainId"
                ? { ...payload, chainId: payload.chainId + 1 }
                : tamperField === "issuedAt"
                  ? { ...payload, issuedAt: payload.issuedAt + 1 }
                  : { ...payload, txHash: `0x${flipBitInHex(payload.txHash.slice(2), 0)}` };
          const tamperedReceipt: SignedReceipt = { ...tamperedPayload, signature };
          expect(verifyReceiptSignature(tamperedReceipt)).toBe(false);
          const tamperInsp = inspectGhostPayReceipt(enc.encode(canonicalize(tamperedReceipt)));
          expect(tamperInsp.ok).toBe(true);
          if (tamperInsp.ok) {
            expect(tamperInsp.value.trustStatus).toBe("invalid-signature");
          }

          // 5. Closed schema rejects unexpected extra fields
          expect(validateSignedReceipt({ ...receipt, extra: "nope" }).ok).toBe(false);
        },
      ),
      { seed: 20261214, numRuns: 100 },
    );

    // Random bytes & arbitrary objects never throw
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 512 }),
        fc.dictionary(fc.string({ maxLength: 24 }), fc.oneof(fc.string({ maxLength: 140 }), fc.integer(), fc.boolean())),
        (bytes, obj) => {
          expect(typeof inspectGhostPayReceipt(bytes).ok).toBe("boolean");
          expect(typeof validateSignedReceipt(obj).ok).toBe("boolean");
          expect(typeof validateInvoice(obj).ok).toBe("boolean");
        },
      ),
      { seed: 20261215, numRuns: 400 },
    );
  }, 15_000);

  it("PBT: inspectGhostPayArtifact dispatches valid & tampered artifacts accurately and never throws on arbitrary bytes (500 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.oneof(
          validInvoiceArb.map((inv) => ({ kind: "invoice" as const, inv })),
          validReceiptPayloadArb.map((rec) => ({ kind: "receipt" as const, rec })),
        ),
        fc.boolean(),
        async (item, tamperSig) => {
          if (item.kind === "invoice") {
            const rawSig = signDigestLowS(invoiceDigest(item.inv), SIGNER_SK);
            const sig = tamperSig ? flipBitInHex(rawSig, 17) : rawSig;
            const bytes = enc.encode(makeNoneFragment(item.inv, sig));
            const res = await inspectGhostPayArtifact(bytes, { pinnedSigner: SIGNER_PUB });
            expect(res.ok).toBe(true);
            if (res.ok) {
              expect(res.value.artifactType).toBe("payment-request");
              expect(res.value.trustStatus).toBe(tamperSig ? "invalid-signature" : "trusted-pinned-signer");
              expect(res.value.rawCanonicalBytes).toEqual(bytes);
            }
          } else {
            const rawSig = signDigestLowS(receiptDigest(item.rec), SIGNER_SK);
            const sig = tamperSig ? flipBitInHex(rawSig, 23) : rawSig;
            const bytes = enc.encode(canonicalize({ ...item.rec, signature: sig }));
            const res = await inspectGhostPayArtifact(bytes, { pinnedSigner: SIGNER_PUB });
            expect(res.ok).toBe(true);
            if (res.ok) {
              expect(res.value.artifactType).toBe("signed-receipt");
              expect(res.value.trustStatus).toBe(tamperSig ? "invalid-signature" : "trusted-pinned-signer");
              expect(res.value.rawCanonicalBytes).toEqual(bytes);
            }
          }
        },
      ),
      { seed: 20261216, numRuns: 100 },
    );

    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 1024 }), async (bytes) => {
        const res = await inspectGhostPayArtifact(bytes);
        expect(typeof res.ok).toBe("boolean");
      }),
      { seed: 20261218, numRuns: 400 },
    );
  }, 15_000);
});
