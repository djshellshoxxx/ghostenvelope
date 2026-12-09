import { describe, expect, it } from "vitest";
import { gcm } from "@noble/ciphers/aes.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { scrypt } from "@noble/hashes/scrypt.js";

import {
  bindReceiptToInvoice,
  bytesToHex,
  canonicalize,
  CHAINS,
  decodeBase64Url,
  encodeBase64Url,
  findChain,
  findToken,
  formatTokenMinorUnits,
  GHOSTPAY_TRUST_BADGES,
  GHOSTPAY_TRUST_DISCLOSURE,
  hexToBytes,
  inspectGhostPayArtifact,
  inspectGhostPayPaymentRequest,
  inspectGhostPayReceipt,
  invoiceDigest,
  invoiceDigestHex,
  MAX_INVOICE_TIME,
  MAX_PAYMENT_REQUEST_FILE_BYTES,
  MAX_RECEIPT_JSON_BYTES,
  parsePaymentRequestFile,
  parseStrictCanonicalJsonBytes,
  parseStrictJson,
  receiptDigest,
  TOKENS,
  validateInvoice,
  validatePinnedSigner,
  validatePrivatePart,
  validateSignedReceipt,
  verifyInvoiceSignature,
  verifyReceiptSignature,
  wrapFragmentAsRequestFile,
  type Invoice,
  type InvoiceV1,
  type InvoiceV2,
  type ReceiptPayload,
  type SignedReceipt,
} from "../src/ghostpay/index.js";

const enc = new TextEncoder();

// Deterministic synthetic secp256k1 test keypairs (tests ONLY; src/ghostpay never signs).
const SIGNER_SK = hexToBytes("11".repeat(32));
const SIGNER_PUB = bytesToHex(secp256k1.getPublicKey(SIGNER_SK, true));
const OTHER_SK = hexToBytes("22".repeat(32));
const OTHER_PUB = bytesToHex(secp256k1.getPublicKey(OTHER_SK, true));
const SPEND_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("33".repeat(32)), true));
const VIEW_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("44".repeat(32)), true));

const VALID_META_ADDRESS = `st:eth:0x${SPEND_PUB}${VIEW_PUB}`;
const SEPOLIA_USDC = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";

function signDigestLowS(digest: Uint8Array, sk: Uint8Array): string {
  const sig = secp256k1.sign(digest, sk, { prehash: false, lowS: true, format: "compact" });
  return bytesToHex(sig);
}

function makeHighSSignature(lowSHex: string): string {
  const sig = secp256k1.Signature.fromHex(lowSHex, "compact");
  const n = secp256k1.Point.Fn.ORDER;
  const highS = n - sig.s;
  const highSig = new secp256k1.Signature(sig.r, highS);
  return highSig.toHex("compact");
}

function makeBaseInvoiceV1(overrides: Partial<InvoiceV1> = {}): InvoiceV1 {
  return {
    v: 1,
    chainId: 11155111,
    schemeId: 1,
    metaAddress: VALID_META_ADDRESS,
    nonce: "0123456789abcdef0123456789abcdef",
    fiat: { currency: "USD", minorUnits: "2500" },
    token: SEPOLIA_USDC,
    amountPolicy: { mode: "fixed_token", tokenAmount: "25000000" },
    quote: {
      source: "coingecko:v3",
      timestamp: 1_750_000_000,
      expiresAt: 1_750_000_600,
      maxSlippageBps: 50,
    },
    expiresAt: 1_750_003_600,
    lineItems: [
      { description: "Hardware security audit", quantity: "1", unitMinorUnits: "2500" },
    ],
    tax: { rateBps: 0, minorUnits: "0" },
    feePolicy: "payer_pays",
    memo: "Thank you for your business\nRef #42",
    signer: SIGNER_PUB,
    ...overrides,
  };
}

function makeBaseInvoiceV2(overrides: Partial<InvoiceV2> = {}): InvoiceV2 {
  const { v: _v, ...rest } = makeBaseInvoiceV1();
  return {
    v: 2,
    ...rest,
    bufferPolicy: {
      accepted: true,
      minWei: "1000000000000000",
      maxWei: "5000000000000000",
      refund: "none",
    },
    ...overrides,
  };
}

function makeNoneFragment(invoice: Invoice, sigOverride?: string): string {
  const sig = sigOverride ?? signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
  const canonicalPayload = canonicalize({ alg: "none", inv: invoice, sig });
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalPayload))}`;
}

function writeU64BE(out: Uint8Array, offset: number, value: number): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(offset, BigInt(value), false);
}

function writeU32BE(out: Uint8Array, offset: number, value: number): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(offset, value >>> 0, false);
}

function makeBearerGcmFragment(invoice: Invoice, sigOverride?: string): string {
  const sig = sigOverride ?? signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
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

function makePasswordGcmFragment(
  invoice: Invoice,
  passphrase: string,
  opts?: { N?: number; headerChainId?: number; headerSigner?: string; sigOverride?: string },
): string {
  const sig = opts?.sigOverride ?? signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
  const N = opts?.N ?? 32_768;
  const r = 8;
  const p = 1;
  const headerChainId = opts?.headerChainId ?? invoice.chainId;
  const headerSigner = opts?.headerSigner ?? invoice.signer;

  const saltBytes = hexToBytes("cc".repeat(16));
  const nonceBytes = hexToBytes("dd".repeat(12));
  const pwBytes = enc.encode(passphrase.normalize("NFKC"));
  const keyBytes = scrypt(pwBytes, saltBytes, { N, r, p, dkLen: 32 });

  const aad = new Uint8Array(77);
  aad.set(enc.encode("GPI1-PW\0"), 0);
  writeU64BE(aad, 8, headerChainId);
  aad.set(hexToBytes(headerSigner), 16);
  writeU32BE(aad, 49, N);
  writeU32BE(aad, 53, r);
  writeU32BE(aad, 57, p);
  aad.set(saltBytes, 61);

  const innerBytes = enc.encode(canonicalize({ inv: invoice, sig }));
  const ctBytes = gcm(keyBytes, nonceBytes, aad).encrypt(innerBytes);

  const envelope = {
    alg: "A256GCM-PW",
    chainId: headerChainId,
    signer: headerSigner,
    kdf: { N, r, p, s: encodeBase64Url(saltBytes) },
    enc: { n: encodeBase64Url(nonceBytes), c: encodeBase64Url(ctBytes) },
  };
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalize(envelope)))}`;
}

function makeSignedReceipt(
  invoice: Invoice,
  overrides: Partial<ReceiptPayload> = {},
  sigOverride?: string,
): SignedReceipt {
  const payload: ReceiptPayload = {
    version: 1,
    invoiceDigest: invoiceDigestHex(invoice),
    chainId: invoice.chainId,
    txHash: `0x${"ab".repeat(32)}`,
    stealthAddress: `0x${"cd".repeat(20)}`,
    asset: invoice.token,
    amountMinorUnits:
      invoice.amountPolicy.mode === "fixed_token" ? invoice.amountPolicy.tokenAmount : "25000000",
    issuedAt: 1_750_000_123,
    signerPublicKey: invoice.signer,
    ...overrides,
  };
  const signature = sigOverride ?? signDigestLowS(receiptDigest(payload), SIGNER_SK);
  return { ...payload, signature };
}

describe("GhostPay strict JSON & canonicalization", () => {
  it("parses valid strict JSON with safe uints and surrogate-pair emoji", () => {
    const res = parseStrictJson('{"b":0,"a":9007199254740991,"ok":true,"n":null,"e":"\\uD83D\\uDE00"}');
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(canonicalize(res.value)).toBe('{"a":9007199254740991,"b":0,"e":"😀","n":null,"ok":true}');
  });

  it("rejects duplicate keys, prototype keys, depth > 8, floats, negatives, unsafe ints, control chars, and lone surrogates", () => {
    expect(parseStrictJson('{"a":1,"a":2}').ok).toBe(false);
    expect(parseStrictJson('{"__proto__":1}').ok).toBe(false);
    expect(parseStrictJson('{"constructor":1}').ok).toBe(false);
    expect(parseStrictJson('{"prototype":1}').ok).toBe(false);
    expect(parseStrictJson("[[[[[[[[]]]]]]]]").ok).toBe(true); // depth 8
    expect(parseStrictJson("[[[[[[[[[]]]]]]]]]").ok).toBe(false); // depth 9
    expect(parseStrictJson("-1").ok).toBe(false);
    expect(parseStrictJson("-0").ok).toBe(false);
    expect(parseStrictJson("1.5").ok).toBe(false);
    expect(parseStrictJson("1.0").ok).toBe(false);
    expect(parseStrictJson("1e2").ok).toBe(false);
    expect(parseStrictJson("01").ok).toBe(false);
    expect(parseStrictJson("9007199254740992").ok).toBe(false);
    expect(parseStrictJson('"\\uD800"').ok).toBe(false);
    expect(parseStrictJson('"\\uDC00"').ok).toBe(false);
    expect(parseStrictJson(`"\uD800"`).ok).toBe(false);
    expect(parseStrictJson('"\x07"').ok).toBe(false);
    expect(parseStrictJson('{"a":1} trailing').ok).toBe(false);
  });

  it("rejects UTF-8 BOM and non-canonical byte order in parseStrictCanonicalJsonBytes", () => {
    const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...enc.encode('{"a":1}')]);
    expect(parseStrictCanonicalJsonBytes(bomBytes, 1024).ok).toBe(false);
    expect(parseStrictCanonicalJsonBytes(enc.encode('{"b":1,"a":2}'), 1024).ok).toBe(false);
    expect(parseStrictCanonicalJsonBytes(enc.encode('{ "a": 1 }'), 1024).ok).toBe(false);
    expect(parseStrictCanonicalJsonBytes(enc.encode('{"a":1,"b":2}'), 1024).ok).toBe(true);
  });
});

describe("GhostPay strict unpadded base64url", () => {
  it("round-trips bytes cleanly without padding", () => {
    for (const len of [0, 1, 2, 3, 4, 15, 16, 32, 64]) {
      const input = new Uint8Array(len);
      for (let i = 0; i < len; i++) input[i] = (i * 37 + 13) & 0xff;
      const encoded = encodeBase64Url(input);
      expect(encoded).not.toContain("=");
      expect(encoded).not.toContain("+");
      expect(encoded).not.toContain("/");
      const decoded = decodeBase64Url(encoded);
      expect(decoded.ok).toBe(true);
      if (decoded.ok) expect(decoded.value).toEqual(input);
    }
  });

  it("rejects padding, standard base64 chars, bad length, whitespace, and non-zero pad bits", () => {
    expect(decodeBase64Url("AA==").ok).toBe(false);
    expect(decodeBase64Url("ab+c").ok).toBe(false);
    expect(decodeBase64Url("ab/c").ok).toBe(false);
    expect(decodeBase64Url("a").ok).toBe(false); // len % 4 === 1
    expect(decodeBase64Url("AA ").ok).toBe(false);
    // rem=2: 2nd char lower 4 bits must be 0 -> 'AB' has c1=1 (non-zero lower 4 bits)
    expect(decodeBase64Url("AB").ok).toBe(false);
    // rem=3: 3rd char lower 2 bits must be 0 -> 'AAB' has c2=1 (non-zero lower 2 bits)
    expect(decodeBase64Url("AAB").ok).toBe(false);
    expect(decodeBase64Url("AAAA", 2).ok).toBe(false);
  });
});

describe("GhostPay static chain & token registry", () => {
  it("exposes all 7 enabled testnets, 7 disabled mainnets, and 9 Circle 6-decimal testnet tokens", () => {
    const enabledTestnets = CHAINS.filter((c) => c.testnet && c.enabled);
    const disabledMainnets = CHAINS.filter((c) => !c.testnet && !c.enabled);
    expect(enabledTestnets).toHaveLength(7);
    expect(disabledMainnets).toHaveLength(7);
    expect(TOKENS).toHaveLength(9);
    expect(TOKENS.every((t) => t.decimals === 6)).toBe(true);

    expect(findChain(11155111)?.name).toBe("Ethereum Sepolia");
    expect(findChain(1)?.enabled).toBe(false);
    expect(findChain(999999)).toBeUndefined();

    expect(findToken(11155111, SEPOLIA_USDC.toUpperCase())?.symbol).toBe("USDC");
    expect(findToken(43113, "0x5e44db7996c682e92a960b65ac713a54ad815c6b")?.symbol).toBe("EURC");
    expect(findToken(1, SEPOLIA_USDC)).toBeUndefined();
  });

  it("formats uint256 minor units losslessly", () => {
    expect(formatTokenMinorUnits("0", 6)).toBe("0");
    expect(formatTokenMinorUnits("1000000", 6)).toBe("1");
    expect(formatTokenMinorUnits("1250000", 6)).toBe("1.25");
    expect(formatTokenMinorUnits("1", 18)).toBe("0.000000000000000001");
    expect(formatTokenMinorUnits("1000000000000000000", 18)).toBe("1");
    expect(formatTokenMinorUnits("115792089237316195423570985008687907853269984665640564039457584007913129639935", 18)).toBe(
      "115792089237316195423570985008687907853269984665640564039457.584007913129639935",
    );
  });
});

describe("GhostPay Invoice v1/v2, #gpi=v1., gpr.json, and trust status", () => {
  it("verifies alg=none Invoice v1, wraps raw fragment unmodified, and classifies all trust states", async () => {
    const invoice = makeBaseInvoiceV1();
    const fragment = makeNoneFragment(invoice);
    const wrappedRes = wrapFragmentAsRequestFile(fragment);
    expect(wrappedRes.ok).toBe(true);
    if (!wrappedRes.ok) return;

    const parsed = parsePaymentRequestFile(wrappedRes.value);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.fragment).toBe(fragment);

    // Unpinned valid signature
    const unpinned = await inspectGhostPayArtifact(wrappedRes.value, { nowSec: 1_750_000_500 });
    expect(unpinned.ok).toBe(true);
    if (!unpinned.ok || unpinned.value.trustStatus === "encrypted-passphrase-locked") return;
    expect(unpinned.value.artifactType).toBe("payment-request");
    expect(unpinned.value.trustStatus).toBe("valid-signature-unpinned");
    expect(unpinned.value.chainRecognized).toBe(true);
    expect(unpinned.value.isTestnet).toBe(true);
    expect(unpinned.value.assetSymbol).toBe("USDC");
    expect(unpinned.value.assetRecognized).toBe(true);
    expect(unpinned.value.formattedAmount).toBe("25 USDC");
    expect(unpinned.value.fiatDisplay).toBe("25.00 USD");
    expect(unpinned.value.isExpired).toBe(false);
    expect(unpinned.value.lineItemCount).toBe(1);
    expect(unpinned.value.memo).toBe("Thank you for your business\nRef #42");
    expect(unpinned.value.rawCanonicalBytes).toEqual(wrappedRes.value);

    // Exclusive expiry check (nowSec === expiresAt -> expired)
    const expired = await inspectGhostPayPaymentRequest(wrappedRes.value, { nowSec: invoice.expiresAt });
    expect(expired.ok).toBe(true);
    if (expired.ok && expired.value.trustStatus !== "encrypted-passphrase-locked") {
      expect(expired.value.isExpired).toBe(true);
    }

    // Matching pinned signer (uppercase tested for case-insensitivity)
    const pinned = await inspectGhostPayPaymentRequest(wrappedRes.value, {
      pinnedSigner: SIGNER_PUB.toUpperCase(),
    });
    expect(pinned.ok).toBe(true);
    if (pinned.ok) expect(pinned.value.trustStatus).toBe("trusted-pinned-signer");

    // Non-matching valid pinned signer -> stays valid-signature-unpinned
    const wrongPin = await inspectGhostPayPaymentRequest(wrappedRes.value, {
      pinnedSigner: OTHER_PUB,
    });
    expect(wrongPin.ok).toBe(true);
    if (wrongPin.ok) expect(wrongPin.value.trustStatus).toBe("valid-signature-unpinned");

    // Invalid pinned signer format -> INVALID_KEY error
    expect(validatePinnedSigner(`0x${SIGNER_PUB}`).ok).toBe(false);
    const badPin = await inspectGhostPayPaymentRequest(wrappedRes.value, { pinnedSigner: "02" + "ff".repeat(32) });
    expect(badPin.ok).toBe(false);
    if (!badPin.ok) expect(badPin.error.code).toBe("INVALID_KEY");

    // Raw #gpi=v1. text also works directly in inspectGhostPayArtifact
    const rawFragmentInspect = await inspectGhostPayArtifact(enc.encode(fragment));
    expect(rawFragmentInspect.ok).toBe(true);
    if (rawFragmentInspect.ok) expect(rawFragmentInspect.value.trustStatus).toBe("valid-signature-unpinned");
  });

  it("verifies Invoice v2 bufferPolicy accepted (ERC-20) and declined (native), and rejects invalid combos", async () => {
    const v2Accepted = makeBaseInvoiceV2();
    const resAccepted = await inspectGhostPayPaymentRequest(enc.encode(makeNoneFragment(v2Accepted)));
    expect(resAccepted.ok).toBe(true);
    if (resAccepted.ok) expect(resAccepted.value.trustStatus).toBe("valid-signature-unpinned");

    const v2Declined = makeBaseInvoiceV2({
      token: "native",
      amountPolicy: { mode: "fiat_quote" },
      bufferPolicy: { accepted: false, minWei: "0", maxWei: "0", refund: "none" },
    });
    const resDeclined = await inspectGhostPayPaymentRequest(enc.encode(makeNoneFragment(v2Declined)));
    expect(resDeclined.ok).toBe(true);
    if (resDeclined.ok && resDeclined.value.trustStatus !== "encrypted-passphrase-locked") {
      expect(resDeclined.value.assetSymbol).toBe("ETH");
      expect(resDeclined.value.amountMinorUnits).toBeUndefined();
      expect(resDeclined.value.formattedAmount).toBeUndefined();
    }

    // Invalid v2 bufferPolicy rules
    expect(
      validateInvoice(makeBaseInvoiceV2({ token: "native" })).ok, // accepted=true with native forbidden
    ).toBe(false);
    expect(
      validateInvoice(
        makeBaseInvoiceV2({
          bufferPolicy: { accepted: false, minWei: "1", maxWei: "0", refund: "none" },
        }),
      ).ok,
    ).toBe(false);
    expect(
      validateInvoice(
        makeBaseInvoiceV2({
          bufferPolicy: { accepted: true, minWei: "0", maxWei: "10", refund: "none" },
        }),
      ).ok,
    ).toBe(false);
    expect(
      validateInvoice(
        makeBaseInvoiceV2({
          bufferPolicy: { accepted: true, minWei: "20", maxWei: "10", refund: "none" },
        }),
      ).ok,
    ).toBe(false);
    // v1 with bufferPolicy forbidden
    expect(
      validateInvoice({
        ...makeBaseInvoiceV1(),
        bufferPolicy: { accepted: false, minWei: "0", maxWei: "0", refund: "none" },
      }).ok,
    ).toBe(false);
    // v2 without bufferPolicy forbidden
    const { bufferPolicy: _bp, ...v2Missing } = makeBaseInvoiceV2();
    expect(validateInvoice(v2Missing).ok).toBe(false);
  });

  it("decrypts and verifies alg=A256GCM bearer fragments", async () => {
    const invoice = makeBaseInvoiceV2();
    const fragment = makeBearerGcmFragment(invoice);
    const res = await inspectGhostPayPaymentRequest(enc.encode(fragment), {
      pinnedSigner: SIGNER_PUB,
    });
    expect(res.ok).toBe(true);
    if (!res.ok || res.value.trustStatus === "encrypted-passphrase-locked") return;
    expect(res.value.trustStatus).toBe("trusted-pinned-signer");
    expect(res.value.memo).toBe(invoice.memo);
    expect(res.value.lineItemCount).toBe(1);

    // Private part validator rejects extra keys
    expect(validatePrivatePart({ lineItems: [], extra: 1 }).ok).toBe(false);
  });

  it("handles alg=A256GCM-PW locked (zero KDF), unlocked with NFKC passphrase, wrong passphrase, bad scrypt N, and header mismatch", async () => {
    const invoice = makeBaseInvoiceV1();
    const fragment = makePasswordGcmFragment(invoice, "correct horse \uFB01le");
    const wrapped = wrapFragmentAsRequestFile(fragment);
    expect(wrapped.ok).toBe(true);
    if (!wrapped.ok) return;

    // 1. Without passphrase -> immediate locked response with ZERO KDF work
    const start = Date.now();
    const locked = await inspectGhostPayArtifact(wrapped.value);
    const elapsedMs = Date.now() - start;
    expect(elapsedMs).toBeLessThan(200);
    expect(locked.ok).toBe(true);
    if (!locked.ok || locked.value.trustStatus !== "encrypted-passphrase-locked") return;
    expect(locked.value.claimedChainId).toBe(11155111);
    expect(locked.value.claimedChainName).toBe("Ethereum Sepolia");
    expect(locked.value.claimedSignerPublicKey).toBe(SIGNER_PUB);
    expect(locked.value.kdf).toEqual({ N: 32_768, r: 8, p: 1 });
    expect(locked.value.rawCanonicalBytes).toEqual(wrapped.value);

    // 2. With NFKC-equivalent passphrase ("fi" matches "\uFB01") -> unlocks and verifies pin
    const unlocked = await inspectGhostPayPaymentRequest(wrapped.value, {
      passphrase: "correct horse file",
      pinnedSigner: SIGNER_PUB,
    });
    expect(unlocked.ok).toBe(true);
    if (!unlocked.ok || unlocked.value.trustStatus === "encrypted-passphrase-locked") return;
    expect(unlocked.value.trustStatus).toBe("trusted-pinned-signer");
    expect(unlocked.value.formattedAmount).toBe("25 USDC");

    // 3. Wrong passphrase -> AUTHENTICATION_FAILED
    const wrongPw = await inspectGhostPayPaymentRequest(wrapped.value, {
      passphrase: "wrong passphrase",
    });
    expect(wrongPw.ok).toBe(false);
    if (!wrongPw.ok) expect(wrongPw.error.code).toBe("AUTHENTICATION_FAILED");

    // 4. Header/inner chainId mismatch -> rejected fail-closed
    const mismatchFrag = makePasswordGcmFragment(invoice, "pw123456", { headerChainId: 84532 });
    const mismatchRes = await inspectGhostPayPaymentRequest(enc.encode(mismatchFrag), {
      passphrase: "pw123456",
    });
    expect(mismatchRes.ok).toBe(false);
    if (!mismatchRes.ok) expect(mismatchRes.error.reason).toBe("PW_HEADER_MISMATCH");

    // 5. Invalid scrypt N (not in {32768, 65536, 131072}) rejected before KDF
    const badNPayload = canonicalize({
      alg: "A256GCM-PW",
      chainId: 11155111,
      signer: SIGNER_PUB,
      kdf: { N: 16_384, r: 8, p: 1, s: encodeBase64Url(new Uint8Array(16)) },
      enc: { n: encodeBase64Url(new Uint8Array(12)), c: encodeBase64Url(new Uint8Array(32)) },
    });
    const badNFrag = `#gpi=v1.${encodeBase64Url(enc.encode(badNPayload))}`;
    const badNRes = await inspectGhostPayPaymentRequest(enc.encode(badNFrag));
    expect(badNRes.ok).toBe(false);
    if (!badNRes.ok) expect(badNRes.error.reason).toBe("INVALID_SCRYPT_PARAMS");
  });

  it("flips to invalid-signature on tampered amount, recipient, chain, expiry, memo, sig, or high-s signature", async () => {
    const base = makeBaseInvoiceV1();
    const validSig = signDigestLowS(invoiceDigest(base), SIGNER_SK);
    expect(verifyInvoiceSignature(base, validSig)).toBe(true);

    // High-s signature must be rejected!
    const highS = makeHighSSignature(validSig);
    expect(highS).not.toBe(validSig);
    expect(verifyInvoiceSignature(base, highS)).toBe(false);
    const highSRes = await inspectGhostPayPaymentRequest(enc.encode(makeNoneFragment(base, highS)), {
      pinnedSigner: SIGNER_PUB,
    });
    expect(highSRes.ok).toBe(true);
    if (highSRes.ok) expect(highSRes.value.trustStatus).toBe("invalid-signature");

    // Tampered fields with original signature
    const mutatedInvoices: InvoiceV1[] = [
      { ...base, amountPolicy: { mode: "fixed_token", tokenAmount: "25000001" } },
      { ...base, metaAddress: `st:eth:0x${VIEW_PUB}${SPEND_PUB}` },
      { ...base, chainId: 84532 },
      { ...base, expiresAt: base.expiresAt + 1 },
      { ...base, memo: "Tampered memo" },
    ];
    for (const tampered of mutatedInvoices) {
      const res = await inspectGhostPayPaymentRequest(enc.encode(makeNoneFragment(tampered, validSig)), {
        pinnedSigner: SIGNER_PUB,
      });
      expect(res.ok).toBe(true);
      if (res.ok) expect(res.value.trustStatus).toBe("invalid-signature");
    }

    // Tampered signature byte
    const badSig = `${validSig.slice(0, -1)}${validSig.endsWith("0") ? "1" : "0"}`;
    const badSigRes = await inspectGhostPayPaymentRequest(enc.encode(makeNoneFragment(base, badSig)));
    expect(badSigRes.ok).toBe(true);
    if (badSigRes.ok) expect(badSigRes.value.trustStatus).toBe("invalid-signature");
  });

  it("enforces S3-12 text hygiene without echoing offending text", () => {
    const base = makeBaseInvoiceV1();
    const bidi = "Invoice \u202Egpj.exe";
    const zwsp = "Price\u200B100";
    const c0 = "Hello\x07World";
    const nonNfc = "Cafe\u0301";
    const unicodeTag = "Test\u{E0001}";

    for (const bad of [bidi, zwsp, c0, nonNfc, unicodeTag, "Line1\nLine2"]) {
      const res = validateInvoice({
        ...base,
        lineItems: [{ description: bad, quantity: "1", unitMinorUnits: "100" }],
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.message).not.toContain(bad);
      }
    }

    // LF allowed in memo, BiDi/ZWSP/C0/non-NFC forbidden in memo
    expect(validateInvoice({ ...base, memo: "Line 1\nLine 2" }).ok).toBe(true);
    for (const bad of [bidi, zwsp, c0, nonNfc, unicodeTag]) {
      const res = validateInvoice({ ...base, memo: bad });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.message).not.toContain(bad);
    }

    // Code-point length boundaries (astral emoji = 1 code point, 2 UTF-16 units)
    expect(
      validateInvoice({
        ...base,
        lineItems: [{ description: "😀".repeat(200), quantity: "1", unitMinorUnits: "10" }],
      }).ok,
    ).toBe(true);
    expect(
      validateInvoice({
        ...base,
        lineItems: [{ description: "😀".repeat(201), quantity: "1", unitMinorUnits: "10" }],
      }).ok,
    ).toBe(false);
    expect(validateInvoice({ ...base, memo: "a".repeat(500) }).ok).toBe(true);
    expect(validateInvoice({ ...base, memo: "a".repeat(501) }).ok).toBe(false);

    // Distinct spend/view points and MAX_INVOICE_TIME boundary
    expect(validateInvoice({ ...base, metaAddress: `st:eth:0x${SPEND_PUB}${SPEND_PUB}` }).ok).toBe(false);
    expect(validateInvoice({ ...base, expiresAt: MAX_INVOICE_TIME }).ok).toBe(true);
    expect(validateInvoice({ ...base, expiresAt: MAX_INVOICE_TIME + 1 }).ok).toBe(false);
  });

  it("flags unrecognized chains and tokens without guessing decimals, enforces size caps, and preserves rawCanonicalBytes", async () => {
    const unknownAsset = "0x1111111111111111111111111111111111111111";
    const unknownChainInv = makeBaseInvoiceV1({ chainId: 999999, token: unknownAsset });
    const fragment = makeNoneFragment(unknownChainInv);

    // Pretty-printed outer gpr.json with extra whitespace MUST be preserved byte-for-byte
    const prettyWrapper = enc.encode(
      `{\n  "version": 1,\n  "format": "ghostpay-payment-request",\n  "fragment": "${fragment}"\n}\n`,
    );
    const snapshot = new Uint8Array(prettyWrapper);

    const res = await inspectGhostPayPaymentRequest(prettyWrapper);
    // Mutate caller's buffer to prove rawCanonicalBytes is isolated
    prettyWrapper.fill(0);

    expect(res.ok).toBe(true);
    if (!res.ok || res.value.trustStatus === "encrypted-passphrase-locked") return;
    expect(res.value.chainRecognized).toBe(false);
    expect(res.value.assetRecognized).toBe(false);
    expect(res.value.assetAddress).toBe(unknownAsset);
    expect(res.value.formattedAmount).toBeUndefined();
    expect(res.value.rawCanonicalBytes).toEqual(snapshot);

    // Oversized payment request (> 24,576 B)
    const oversizedReq = new Uint8Array(MAX_PAYMENT_REQUEST_FILE_BYTES + 1).fill(0x20);
    const overRes = await inspectGhostPayPaymentRequest(oversizedReq);
    expect(overRes.ok).toBe(false);
    if (!overRes.ok) expect(overRes.error.code).toBe("RESOURCE_LIMIT");
  });
});

describe("GhostPay SignedReceipt v1 & bindReceiptToInvoice", () => {
  it("validates, verifies, binds, preserves exact bytes, and rejects tampering / high-s / oversize", async () => {
    const invoice = makeBaseInvoiceV1();
    const receipt = makeSignedReceipt(invoice);
    expect(verifyReceiptSignature(receipt)).toBe(true);

    const prettyReceiptBytes = enc.encode(`${JSON.stringify(receipt, null, 2)}\n`);
    const snapshot = new Uint8Array(prettyReceiptBytes);

    const auto = await inspectGhostPayArtifact(prettyReceiptBytes, { pinnedSigner: SIGNER_PUB });
    prettyReceiptBytes.fill(0);
    expect(auto.ok).toBe(true);
    if (!auto.ok || auto.value.trustStatus === "encrypted-passphrase-locked") return;
    expect(auto.value.artifactType).toBe("signed-receipt");
    expect(auto.value.trustStatus).toBe("trusted-pinned-signer");
    expect(auto.value.formattedAmount).toBe("25 USDC");
    expect(auto.value.txHash).toBe(receipt.txHash);
    expect(auto.value.recipientAddress).toBe(receipt.stealthAddress);
    expect(auto.value.rawCanonicalBytes).toEqual(snapshot);

    // Binding matches
    expect(bindReceiptToInvoice(receipt, invoice)).toEqual({
      bound: true,
      digestMatches: true,
      chainMatches: true,
      assetMatches: true,
      signerMatches: true,
      amountMatches: true,
      mismatches: [],
    });

    // Binding detects mismatches
    const wrongAmtReceipt = makeSignedReceipt(invoice, { amountMinorUnits: "1" });
    const binding = bindReceiptToInvoice(wrongAmtReceipt, invoice);
    expect(binding.bound).toBe(false);
    expect(binding.mismatches).toEqual(["amountMinorUnits"]);

    // Tampered receipt & high-s signature -> invalid-signature
    const tampered = { ...receipt, amountMinorUnits: "99999999" };
    const tamperedRes = inspectGhostPayReceipt(enc.encode(JSON.stringify(tampered)));
    expect(tamperedRes.ok).toBe(true);
    if (tamperedRes.ok) expect(tamperedRes.value.trustStatus).toBe("invalid-signature");

    const highSReceipt: SignedReceipt = { ...receipt, signature: makeHighSSignature(receipt.signature) };
    const highSRes = inspectGhostPayReceipt(enc.encode(JSON.stringify(highSReceipt)));
    expect(highSRes.ok).toBe(true);
    if (highSRes.ok) expect(highSRes.value.trustStatus).toBe("invalid-signature");

    // Closed schema & oversize checks
    expect(validateSignedReceipt({ ...receipt, extra: true }).ok).toBe(false);
    expect(validateSignedReceipt({ ...receipt, version: 2 }).ok).toBe(false);
    expect(validateSignedReceipt({ ...receipt, amountMinorUnits: "0" }).ok).toBe(false);
    expect(validateSignedReceipt({ ...receipt, txHash: receipt.txHash.toUpperCase() }).ok).toBe(false);

    const oversized = new Uint8Array(MAX_RECEIPT_JSON_BYTES + 1).fill(0x20);
    const overRes = inspectGhostPayReceipt(oversized);
    expect(overRes.ok).toBe(false);
    if (!overRes.ok) expect(overRes.error.code).toBe("RESOURCE_LIMIT");

    // Disclosure and badges exported
    expect(GHOSTPAY_TRUST_DISCLOSURE).toContain("does NOT prove seller identity");
    expect(Object.keys(GHOSTPAY_TRUST_BADGES)).toHaveLength(4);
  });
});
