import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { gcm } from "@noble/ciphers/aes.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { scrypt } from "@noble/hashes/scrypt.js";

import {
  ARGON2_PRESETS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GEKB_V1_BYTES,
  GENV_MAGIC,
} from "../src/shared/index.js";
import { generateKeyPair } from "../src/crypto/index.js";
import {
  bytesToHex,
  canonicalize,
  encodeBase64Url,
  hexToBytes,
  invoiceDigest,
  invoiceDigestHex,
  receiptDigest,
  type InvoiceV1,
  type ReceiptPayload,
  type SignedReceipt,
} from "../src/ghostpay/index.js";
import { encodeRgba8ToBmp } from "../src/bmp/index.js";
import { encodeRgba8ToJpeg } from "../src/jpeg/index.js";
import { encodeRgba8ToPng } from "../src/png/index.js";
import { DEFAULT_LEASE_SETTLE_WINDOW_MS } from "../src/policy/index.js";
import { LocalPolicyManager, type StorageLike } from "../src/policy-store/index.js";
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
  createWorkerClient,
  sanitizeProgressEvent,
  sanitizeWorkerError,
  workerClient,
  type CryptoWorkerEvent,
  type CryptoWorkerRequest,
  type StegoWorkerEvent,
  type StegoWorkerRequest,
  type WorkerLike,
  type WorkerMessageScope,
} from "../src/workers/index.js";
import { attachCryptoWorker, handleCryptoWorkerMessage } from "../src/workers/crypto-worker.js";
import { attachStegoWorker, handleStegoWorkerMessage } from "../src/workers/stego-worker.js";
import { chunk, makePng } from "./fixtures.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

// --- Synthetic GhostPay fixtures (tests only; src/ghostpay never signs) ---

const SIGNER_SK = hexToBytes("11".repeat(32));
const SIGNER_PUB = bytesToHex(secp256k1.getPublicKey(SIGNER_SK, true));
const SPEND_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("33".repeat(32)), true));
const VIEW_PUB = bytesToHex(secp256k1.getPublicKey(hexToBytes("44".repeat(32)), true));
const VALID_META_ADDRESS = `st:eth:0x${SPEND_PUB}${VIEW_PUB}`;
const SEPOLIA_USDC = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";

function signDigestLowS(digest: Uint8Array, sk: Uint8Array): string {
  return bytesToHex(secp256k1.sign(digest, sk, { prehash: false, lowS: true, format: "compact" }));
}

function makeTestInvoice(): InvoiceV1 {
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
    lineItems: [{ description: "Security review", quantity: "1", unitMinorUnits: "2500" }],
    tax: { rateBps: 0, minorUnits: "0" },
    feePolicy: "payer_pays",
    memo: "Worker test invoice",
    signer: SIGNER_PUB,
  };
}

function makeNoneFragment(invoice: InvoiceV1): string {
  const sig = signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
  const canonicalPayload = canonicalize({ alg: "none", inv: invoice, sig });
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalPayload))}`;
}

function writeU64BE(out: Uint8Array, offset: number, value: number): void {
  new DataView(out.buffer, out.byteOffset, out.byteLength).setBigUint64(offset, BigInt(value), false);
}

function writeU32BE(out: Uint8Array, offset: number, value: number): void {
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(offset, value >>> 0, false);
}

function makePasswordGcmFragment(invoice: InvoiceV1, passphrase: string, N = 32_768): string {
  const sig = signDigestLowS(invoiceDigest(invoice), SIGNER_SK);
  const r = 8;
  const p = 1;
  const saltBytes = hexToBytes("cc".repeat(16));
  const nonceBytes = hexToBytes("dd".repeat(12));
  const pwBytes = enc.encode(passphrase.normalize("NFKC"));
  const keyBytes = scrypt(pwBytes, saltBytes, { N, r, p, dkLen: 32 });

  const aad = new Uint8Array(77);
  aad.set(enc.encode("GPI1-PW\0"), 0);
  writeU64BE(aad, 8, invoice.chainId);
  aad.set(hexToBytes(invoice.signer), 16);
  writeU32BE(aad, 49, N);
  writeU32BE(aad, 53, r);
  writeU32BE(aad, 57, p);
  aad.set(saltBytes, 61);

  const innerBytes = enc.encode(canonicalize({ inv: invoice, sig }));
  const ctBytes = gcm(keyBytes, nonceBytes, aad).encrypt(innerBytes);

  const envelope = {
    alg: "A256GCM-PW",
    chainId: invoice.chainId,
    signer: invoice.signer,
    kdf: { N, r, p, s: encodeBase64Url(saltBytes) },
    enc: { n: encodeBase64Url(nonceBytes), c: encodeBase64Url(ctBytes) },
  };
  return `#gpi=v1.${encodeBase64Url(enc.encode(canonicalize(envelope)))}`;
}

function makeSignedReceipt(invoice: InvoiceV1): SignedReceipt {
  const payload: ReceiptPayload = {
    version: 1,
    invoiceDigest: invoiceDigestHex(invoice),
    chainId: invoice.chainId,
    txHash: `0x${"ab".repeat(32)}`,
    stealthAddress: `0x${"cd".repeat(20)}`,
    asset: invoice.token,
    amountMinorUnits: "25000000",
    issuedAt: 1_750_000_120,
    signerPublicKey: SIGNER_PUB,
  };
  const signature = signDigestLowS(receiptDigest(payload), SIGNER_SK);
  return { ...payload, signature };
}

function makeCarrierPng(width = 32, height = 32, addTextChunk = false): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    rgba[i * 4] = (i * 17) & 0xff;
    rgba[i * 4 + 1] = (i * 31 + 40) & 0xff;
    rgba[i * 4 + 2] = (i * 53 + 90) & 0xff;
    rgba[i * 4 + 3] = 255;
  }
  const encoded = encodeRgba8ToPng(width, height, rgba);
  if (!encoded.ok) throw new Error("Failed to create synthetic PNG carrier");
  if (!addTextChunk) return encoded.value;

  // Insert an uncompressed tEXt chunk right before IEND to verify inspection & stripping.
  const base = encoded.value;
  const iendStart = base.length - 12;
  const textChunk = chunk("tEXt", enc.encode("Author\0Secret Camera"));
  const out = new Uint8Array(base.length + textChunk.length);
  out.set(base.subarray(0, iendStart), 0);
  out.set(textChunk, iendStart);
  out.set(base.subarray(iendStart), iendStart + textChunk.length);
  return out;
}

// --- Deterministic Worker Double with Real structuredClone + Transfer Semantics ---

class RealLogicWorkerDouble<TReq, TEvent> implements WorkerLike {
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: ((event: MessageEvent<unknown>) => void) | null = null;

  terminated = 0;
  postMessageCount = 0;
  lastReceivedRequest: TReq | undefined;
  inputTransfersDetached = false;
  outputTransferCounts: number[] = [];
  private readonly pendingDeliveries: Array<() => void> = [];
  private readonly scope: WorkerMessageScope<TReq, TEvent>;
  private readonly autoRun: boolean;
  private readonly failPost: boolean;

  constructor(
    attach: (scope: WorkerMessageScope<TReq, TEvent>) => void,
    options?: {
      readonly autoRun?: boolean;
      readonly failPost?: boolean;
      readonly emitReady?: boolean;
    },
  ) {
    this.autoRun = options?.autoRun ?? true;
    this.failPost = options?.failPost ?? false;

    this.scope = {
      onmessage: null,
      postMessage: (message: TEvent, transfer?: Transferable[]) => {
        if (this.terminated > 0) return;
        const transferList = transfer ?? [];
        this.outputTransferCounts.push(transferList.length);
        // Real structuredClone + transfer from worker -> main thread!
        const cloned = structuredClone(message, { transfer: transferList });
        queueMicrotask(() => {
          if (this.terminated > 0) return;
          this.onmessage?.({ data: cloned } as MessageEvent<unknown>);
        });
      },
    };
    attach(this.scope);
    if (options?.emitReady) {
      queueMicrotask(() => {
        if (this.terminated > 0) return;
        this.onmessage?.({ data: { kind: "ready" } } as MessageEvent<unknown>);
      });
    }
  }

  postMessage(message: unknown, transfer?: Transferable[]): void {
    this.postMessageCount++;
    if (this.failPost) {
      throw new Error("synthetic private postMessage error");
    }
    const transferList = transfer ?? [];
    // Real structuredClone + transfer from main thread -> worker!
    const cloned = structuredClone(message, { transfer: transferList }) as TReq;
    this.inputTransfersDetached = transferList.every(
      (item) => item instanceof ArrayBuffer && item.byteLength === 0,
    );
    this.lastReceivedRequest = cloned;

    const deliver = (): void => {
      if (this.terminated > 0) return;
      this.scope.onmessage?.({ data: cloned } as MessageEvent<TReq>);
    };

    if (this.autoRun) {
      queueMicrotask(deliver);
    } else {
      this.pendingDeliveries.push(deliver);
    }
  }

  flush(): void {
    while (this.pendingDeliveries.length > 0) {
      const fn = this.pendingDeliveries.shift()!;
      fn();
    }
  }

  terminate(): void {
    this.terminated++;
  }
}

class ControlledMockWorker implements WorkerLike {
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: ((event: MessageEvent<unknown>) => void) | null = null;
  terminated = 0;
  posted: unknown;
  transfers: Transferable[] | undefined;

  constructor(private readonly failPost = false) {}

  postMessage(message: unknown, transfer?: Transferable[]): void {
    if (this.failPost) throw new Error("synthetic private postMessage failure");
    this.transfers = transfer;
    this.posted = structuredClone(message, { transfer: transfer ?? [] });
  }

  terminate(): void {
    this.terminated++;
  }

  sendRaw(data: unknown): void {
    this.onmessage?.({ data } as MessageEvent<unknown>);
  }
}

function createRealTestHarness(opts?: { autoRun?: boolean }) {
  const cryptoWorkers: Array<RealLogicWorkerDouble<CryptoWorkerRequest, CryptoWorkerEvent>> = [];
  const stegoWorkers: Array<RealLogicWorkerDouble<StegoWorkerRequest, StegoWorkerEvent>> = [];

  const client = createWorkerClient({
    createCryptoWorker: () => {
      const w = new RealLogicWorkerDouble(attachCryptoWorker, { autoRun: opts?.autoRun ?? true });
      cryptoWorkers.push(w);
      return w;
    },
    createStegoWorker: () => {
      const w = new RealLogicWorkerDouble(attachStegoWorker, { autoRun: opts?.autoRun ?? true });
      stegoWorkers.push(w);
      return w;
    },
  });

  return { client, cryptoWorkers, stegoWorkers };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

// ============================================================================
// 1. Protocol Helpers: computeCryptoTimeoutMs, sanitizeWorkerError, sanitizeProgressEvent
// ============================================================================

describe("worker protocol helpers", () => {
  it("computes KDF-scaled crypto timeouts with 60s base and 180s cap", () => {
    expect(computeCryptoTimeoutMs()).toBe(CRYPTO_BASE_TIMEOUT_MS);
    expect(computeCryptoTimeoutMs(60_000, ARGON2_PRESETS["mobile-tor"])).toBe(60_000);
    expect(computeCryptoTimeoutMs(60_000, ARGON2_PRESETS.standard)).toBe(60_000);

    const highMs = computeCryptoTimeoutMs(60_000, ARGON2_PRESETS.high);
    expect(highMs).toBeGreaterThan(60_000);
    expect(highMs).toBeLessThan(CRYPTO_MAX_TIMEOUT_MS);

    expect(computeCryptoTimeoutMs(60_000, { memoryKiB: 131_072, iterations: 3 })).toBe(
      CRYPTO_MAX_TIMEOUT_MS,
    );
    expect(computeCryptoTimeoutMs(60_000, { memoryKiB: 131_072, iterations: 6 })).toBe(
      CRYPTO_MAX_TIMEOUT_MS,
    );

    // GhostPay scrypt N scaling
    expect(computeCryptoTimeoutMs(60_000, { scryptN: 32_768 })).toBe(60_000);
    expect(computeCryptoTimeoutMs(60_000, { scryptN: 65_536 })).toBe(120_000);
    expect(computeCryptoTimeoutMs(60_000, { scryptN: 131_072 })).toBe(180_000);
    expect(computeCryptoTimeoutMs(60_000, { scryptN: 1_048_576 })).toBe(180_000);

    // Invalid baseMs falls back safely; excessive baseMs caps at 180s
    expect(computeCryptoTimeoutMs(Number.NaN)).toBe(60_000);
    expect(computeCryptoTimeoutMs(-5)).toBe(60_000);
    expect(computeCryptoTimeoutMs(500_000)).toBe(180_000);
  });

  it("sanitizes arbitrary errors and drops untrusted message text and extra fields", () => {
    const fromException = sanitizeWorkerError(new Error("leaked secret passphrase"));
    expect(fromException.code).toBe("RESOURCE_LIMIT");
    expect(fromException.reason).toBe("WORKER_FAILED");
    expect(JSON.stringify(fromException)).not.toContain("leaked");

    const fromSpoofed = sanitizeWorkerError({
      code: "MALFORMED_CARRIER",
      reason: "BAD_CRC",
      message: "private secret text that must never survive",
      offset: 42,
      extra: "smuggled",
    });
    expect(fromSpoofed).toEqual({
      code: "MALFORMED_CARRIER",
      reason: "BAD_CRC",
      message: expect.any(String),
      offset: 42,
    });
    expect(JSON.stringify(fromSpoofed)).not.toContain("private");
    expect(fromSpoofed).not.toHaveProperty("extra");

    // AUTHENTICATION_FAILED is always normalized uniformly without offset
    const authErr = sanitizeWorkerError({
      code: "AUTHENTICATION_FAILED",
      reason: "SPECIFIC_ORACLE_HINT",
      message: "wrong slot #2",
      offset: 12,
    });
    expect(authErr.code).toBe("AUTHENTICATION_FAILED");
    expect(authErr.reason).toBe("AUTHENTICATION_FAILED");
    expect(authErr.offset).toBeUndefined();
    expect(JSON.stringify(authErr)).not.toContain("ORACLE");

    // Invalid reason format is rejected
    const badReason = sanitizeWorkerError({
      code: "MALFORMED_ENVELOPE",
      reason: "contains spaces or secret",
      message: "nope",
    });
    expect(badReason.reason).toBe("WORKER_FAILED");
  });

  it("sanitizes and clamps progress events while dropping unknown stages", () => {
    expect(sanitizeProgressEvent({ kind: "progress", percent: 42.6, stage: "kdf" })).toEqual({
      kind: "progress",
      percent: 43,
      stage: "kdf",
    });
    expect(sanitizeProgressEvent({ kind: "progress", percent: 150, stage: "verifying" })).toEqual({
      kind: "progress",
      percent: 100,
      stage: "verifying",
    });
    expect(sanitizeProgressEvent({ kind: "progress", percent: -10, stage: "decoding" })).toEqual({
      kind: "progress",
      percent: 0,
      stage: "decoding",
    });
    expect(sanitizeProgressEvent({ kind: "progress", percent: 50, stage: "evil_stage" })).toBeNull();
    expect(sanitizeProgressEvent({ kind: "progress", percent: Number.NaN, stage: "kdf" })).toBeNull();
  });
});

// ============================================================================
// 2. End-to-End Tests for ALL 9 GhostEnvelopeWorkerClient Methods
// ============================================================================

describe("all 9 GhostEnvelopeWorkerClient operations end-to-end", () => {
  it("sealEnvelope, inspectEnvelope, and openEnvelope with password + progress + buffer wipe", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const plaintext = enc.encode("Top secret note across worker boundary");
    const sealProgress: Array<{ percent: number; stage: string }> = [];

    const sealed = await client.sealEnvelope(
      {
        kind: "note",
        payload: plaintext,
        filename: "secret.txt",
        mimeType: "text/plain",
        aead: "xchacha20-poly1305",
        padding: true,
        recipients: [{ type: "password", password: "correct horse battery staple", preset: "mobile-tor" }],
      },
      { onProgress: (percent, stage) => sealProgress.push({ percent, stage }) },
    );

    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    expect(Array.from(sealed.value.subarray(0, 4))).toEqual(Array.from(GENV_MAGIC));
    // Caller's original buffer remained completely untouched!
    expect(dec.decode(plaintext)).toBe("Top secret note across worker boundary");
    // Worker transferred snapshot in, wiped worker-side input copy in finally, transferred output out, and terminated!
    const sealWorker = cryptoWorkers[0]!;
    expect(sealWorker.terminated).toBe(1);
    expect(sealWorker.inputTransfersDetached).toBe(true);
    expect(sealWorker.outputTransferCounts.at(-1)).toBe(1);
    const workerReq = sealWorker.lastReceivedRequest;
    expect(workerReq?.op).toBe("sealEnvelope");
    if (workerReq?.op === "sealEnvelope" && workerReq.req.payload) {
      expect(workerReq.req.payload.every((b) => b === 0)).toBe(true);
    }
    // Progress included kdf and encrypt stages
    expect(sealProgress.some((p) => p.stage === "kdf")).toBe(true);
    expect(sealProgress.some((p) => p.stage === "encrypt" && p.percent === 100)).toBe(true);

    // inspectEnvelope
    const inspectProgress: Array<{ percent: number; stage: string }> = [];
    const inspected = await client.inspectEnvelope(sealed.value, {
      onProgress: (percent, stage) => inspectProgress.push({ percent, stage }),
    });
    expect(inspected.ok).toBe(true);
    if (!inspected.ok) return;
    expect(inspected.value.version).toBe(1);
    expect(inspected.value.aead).toBe("xchacha20-poly1305");
    expect(inspected.value.padded).toBe(true);
    expect(inspected.value.hasPasswordSlot).toBe(true);
    expect(inspected.value.passwordKdf).toEqual(ARGON2_PRESETS["mobile-tor"]);
    expect(inspected.value.recipientKeySlotCount).toBe(0);
    expect(inspectProgress.some((p) => p.stage === "inspect")).toBe(true);

    // openEnvelope with right password
    const openProgress: Array<{ percent: number; stage: string }> = [];
    const opened = await client.openEnvelope(
      sealed.value,
      { type: "password", password: "correct horse battery staple" },
      { onProgress: (percent, stage) => openProgress.push({ percent, stage }) },
    );
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    expect(opened.value.authenticated).toBe(true);
    expect(opened.value.kind).toBe("note");
    expect(opened.value.filename).toBe("secret.txt");
    expect(dec.decode(opened.value.payload)).toBe("Top secret note across worker boundary");
    expect(openProgress.some((p) => p.stage === "kdf")).toBe(true);
    expect(openProgress.some((p) => p.stage === "decrypt" && p.percent === 100)).toBe(true);

    // openEnvelope with wrong password returns uniform AUTHENTICATION_FAILED
    const wrong = await client.openEnvelope(sealed.value, {
      type: "password",
      password: "wrong password",
    });
    expect(wrong.ok).toBe(false);
    if (!wrong.ok) {
      expect(wrong.error.code).toBe("AUTHENTICATION_FAILED");
      expect(wrong.error.reason).toBe("AUTHENTICATION_FAILED");
    }
  });

  it("sealEnvelope and openEnvelope with X25519 HPKE + multi-file GEAR archive + AES-256-GCM", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();
    const fileA = enc.encode("alpha-content");
    const fileB = enc.encode("beta-content");

    const sealed = await client.sealEnvelope({
      kind: "archive",
      aead: "aes-256-gcm",
      archiveEntries: [
        { filename: "alpha.txt", mimeType: "text/plain", bytes: fileA },
        { filename: "beta.bin", mimeType: "application/octet-stream", bytes: fileB },
      ],
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const opened = await client.openEnvelope(sealed.value, {
      type: "x25519",
      privateKey: kp.privateKey,
    });
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    expect(opened.value.kind).toBe("archive");
    expect(opened.value.aead).toBe("aes-256-gcm");
    expect(opened.value.archiveEntries).toHaveLength(2);
    expect(dec.decode(opened.value.archiveEntries![0]!.bytes)).toBe("alpha-content");
    expect(dec.decode(opened.value.archiveEntries![1]!.bytes)).toBe("beta-content");
    // Caller privateKey untouched, worker-side copy wiped to zero!
    expect(kp.privateKey.some((b) => b !== 0)).toBe(true);
    const openWorker = cryptoWorkers.at(-1)!;
    expect(openWorker.outputTransferCounts.at(-1)).toBe(3); // payload + 2 archive entries
    const openReq = openWorker.lastReceivedRequest;
    if (openReq?.op === "openEnvelope" && openReq.cred.type === "x25519") {
      expect(openReq.cred.privateKey.every((b) => b === 0)).toBe(true);
    }
  });

  it("exportKeyBackup and importKeyBackup round-trip with Argon2id progress and wipe", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const original = generateKeyPair();
    const exportProgress: Array<{ percent: number; stage: string }> = [];
    const importProgress: Array<{ percent: number; stage: string }> = [];

    const exported = await client.exportKeyBackup(
      original.privateKey,
      "backup-secret-passphrase",
      "mobile-tor",
      { onProgress: (percent, stage) => exportProgress.push({ percent, stage }) },
    );
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;
    expect(exported.value.byteLength).toBe(GEKB_V1_BYTES);
    expect(exportProgress.some((p) => p.stage === "kdf")).toBe(true);
    expect(exportProgress.some((p) => p.stage === "encrypt" && p.percent === 100)).toBe(true);
    const exportReq = cryptoWorkers[0]!.lastReceivedRequest;
    if (exportReq?.op === "exportKeyBackup") {
      expect(exportReq.privateKey.every((b) => b === 0)).toBe(true);
    }

    const imported = await client.importKeyBackup(exported.value, "backup-secret-passphrase", {
      onProgress: (percent, stage) => importProgress.push({ percent, stage }),
    });
    expect(imported.ok).toBe(true);
    if (!imported.ok) return;
    expect(imported.value.publicKeyEncoded).toBe(original.publicKeyEncoded);
    expect(imported.value.privateKeyEncoded).toBe(original.privateKeyEncoded);
    expect(imported.value.fingerprint).toBe(original.fingerprint);
    expect(imported.value.privateKey).toEqual(original.privateKey);
    expect(importProgress.some((p) => p.stage === "kdf")).toBe(true);
    expect(importProgress.some((p) => p.stage === "decrypt" && p.percent === 100)).toBe(true);
    expect(cryptoWorkers[1]!.outputTransferCounts.at(-1)).toBe(2); // publicKey + privateKey

    const badImport = await client.importKeyBackup(exported.value, "wrong-passphrase");
    expect(badImport.ok).toBe(false);
    if (!badImport.ok) {
      expect(badImport.error.code).toBe("AUTHENTICATION_FAILED");
    }
  });

  it("inspectGhostPay handles none payment requests, A256GCM-PW locked & unlocked via scrypt, and signed receipts", async () => {
    const { client } = createRealTestHarness();
    const invoice = makeTestInvoice();

    // 1. Plain #gpi=v1. payment request with pinned signer
    const noneBytes = enc.encode(makeNoneFragment(invoice));
    const noneRes = await client.inspectGhostPay(noneBytes, { pinnedSigner: SIGNER_PUB });
    expect(noneRes.ok).toBe(true);
    if (!noneRes.ok) return;
    expect(noneRes.value.artifactType).toBe("payment-request");
    expect(noneRes.value.trustStatus).toBe("trusted-pinned-signer");

    // 2. A256GCM-PW without passphrase -> encrypted-passphrase-locked
    const pwFragBytes = enc.encode(makePasswordGcmFragment(invoice, "merchant-passphrase-42"));
    const lockedRes = await client.inspectGhostPay(pwFragBytes);
    expect(lockedRes.ok).toBe(true);
    if (!lockedRes.ok) return;
    expect(lockedRes.value.trustStatus).toBe("encrypted-passphrase-locked");
    if (lockedRes.value.trustStatus === "encrypted-passphrase-locked") {
      expect(lockedRes.value.kdf).toEqual({ N: 32_768, r: 8, p: 1 });
      expect(lockedRes.value.claimedChainId).toBe(11155111);
    }

    // 3. A256GCM-PW with passphrase -> scryptAsync runs in crypto worker with kdf progress
    const gpProgress: Array<{ percent: number; stage: string }> = [];
    const unlockedRes = await client.inspectGhostPay(pwFragBytes, {
      passphrase: "merchant-passphrase-42",
      pinnedSigner: SIGNER_PUB,
      onProgress: (percent, stage) => gpProgress.push({ percent, stage }),
    });
    expect(unlockedRes.ok).toBe(true);
    if (!unlockedRes.ok) return;
    expect(unlockedRes.value.trustStatus).toBe("trusted-pinned-signer");
    if (unlockedRes.value.trustStatus !== "encrypted-passphrase-locked") {
      expect(unlockedRes.value.memo).toBe("Worker test invoice");
      expect(unlockedRes.value.lineItemCount).toBe(1);
    }
    expect(gpProgress.some((p) => p.stage === "kdf")).toBe(true);
    expect(gpProgress.some((p) => p.stage === "verify" && p.percent === 100)).toBe(true);

    // 4. Signed receipt v1
    const receiptBytes = enc.encode(canonicalize(makeSignedReceipt(invoice)));
    const receiptRes = await client.inspectGhostPay(receiptBytes);
    expect(receiptRes.ok).toBe(true);
    if (!receiptRes.ok) return;
    expect(receiptRes.value.artifactType).toBe("signed-receipt");
    expect(receiptRes.value.trustStatus).toBe("valid-signature-unpinned");
  });

  it("inspectPngCarrier, embedInPng, and extractFromPng round-trip in standard and keyed modes with progress", async () => {
    const { client, stegoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();
    const carrierPng = makeCarrierPng(64, 64, true);

    // Inspect clean carrier (with tEXt chunk)
    const inspectProgress: Array<{ percent: number; stage: string }> = [];
    const carrier = await client.inspectPngCarrier(carrierPng, {
      onProgress: (percent, stage) => inspectProgress.push({ percent, stage }),
    });
    expect(carrier.ok).toBe(true);
    if (!carrier.ok) return;
    expect(carrier.value.width).toBe(64);
    expect(carrier.value.height).toBe(64);
    expect(carrier.value.eligiblePixels).toBe(64 * 64);
    expect(carrier.value.hasStandardStegoHeader).toBe(false);
    expect(carrier.value.ancillaryChunks.some((c) => c.type === "tEXt")).toBe(true);
    expect(inspectProgress.map((p) => p.stage)).toContain("decoding");

    // Seal a real GENV envelope (X25519 so fast & compact)
    const sealed = await client.sealEnvelope({
      kind: "note",
      payload: enc.encode("Hidden in pixels via stego worker"),
      filename: "pixel.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    // Embed in standard mode (1-bit)
    const embedProgress: Array<{ percent: number; stage: string }> = [];
    const embedded = await client.embedInPng(
      carrierPng,
      sealed.value,
      { lsbDepth: 1, placement: "standard" },
      { onProgress: (percent, stage) => embedProgress.push({ percent, stage }) },
    );
    expect(embedded.ok).toBe(true);
    if (!embedded.ok) return;
    expect(embedded.value.verifiedRoundTrip).toBe(true);
    expect(embedded.value.strippedChunks).toContain("tEXt");
    expect(embedProgress.map((p) => p.stage)).toEqual([
      "decoding",
      "embedding",
      "embedding",
      "verifying",
      "verifying",
    ]);
    const embedWorker = stegoWorkers.at(-1)!;
    expect(embedWorker.terminated).toBe(1);
    expect(embedWorker.inputTransfersDetached).toBe(true);
    expect(embedWorker.outputTransferCounts.at(-1)).toBe(1);
    const embedReq = embedWorker.lastReceivedRequest;
    if (embedReq?.op === "embedInPng") {
      expect(embedReq.pngBytes.every((b) => b === 0)).toBe(true);
      expect(embedReq.envelopeBytes.every((b) => b === 0)).toBe(true);
    }

    // Re-inspect embedded carrier: metadata stripped, GES1 header detected
    const carrierAfter = await client.inspectPngCarrier(embedded.value.outputPng);
    expect(carrierAfter.ok).toBe(true);
    if (carrierAfter.ok) {
      expect(carrierAfter.value.hasStandardStegoHeader).toBe(true);
      expect(carrierAfter.value.ancillaryChunks).toHaveLength(0);
    }

    // Extract in standard mode
    const extractProgress: Array<{ percent: number; stage: string }> = [];
    const extracted = await client.extractFromPng(
      embedded.value.outputPng,
      { placement: "standard" },
      { onProgress: (percent, stage) => extractProgress.push({ percent, stage }) },
    );
    expect(extracted.ok).toBe(true);
    if (!extracted.ok) return;
    expect(extracted.value.lsbDepth).toBe(1);
    expect(extracted.value.placement).toBe("standard");
    expect(extracted.value.envelopeBytes).toEqual(sealed.value);
    expect(extractProgress.map((p) => p.stage)).toEqual(["decoding", "extracting", "extracting"]);

    // Keyed mode (2-bit) embed + extract + open
    const keyedEmbedded = await client.embedInPng(carrierPng, sealed.value, {
      lsbDepth: 2,
      placement: "keyed",
      placementKey: "stego-placement-key",
    });
    expect(keyedEmbedded.ok).toBe(true);
    if (!keyedEmbedded.ok) return;

    const keyedExtracted = await client.extractFromPng(keyedEmbedded.value.outputPng, {
      placement: "keyed",
      placementKey: "stego-placement-key",
    });
    expect(keyedExtracted.ok).toBe(true);
    if (!keyedExtracted.ok) return;
    expect(keyedExtracted.value.lsbDepth).toBe(2);
    expect(keyedExtracted.value.placement).toBe("keyed");

    const openedFromPng = await client.openEnvelope(keyedExtracted.value.envelopeBytes, {
      type: "x25519",
      privateKey: kp.privateKey,
    });
    expect(openedFromPng.ok).toBe(true);
    if (openedFromPng.ok) {
      expect(dec.decode(openedFromPng.value.payload)).toBe("Hidden in pixels via stego worker");
    }
  });
});

// ============================================================================
// 3. Concurrency, Domain Isolation, SharedArrayBuffer, View Snapshots
// ============================================================================

describe("concurrency, domain slots, SharedArrayBuffer, and view safety", () => {
  it("enforces single active job per domain (JOB_BUSY) without copying buffers or spawning a 2nd worker", async () => {
    const { client, cryptoWorkers, stegoWorkers } = createRealTestHarness({ autoRun: false });
    const png = makeCarrierPng(16, 16);
    const kp = generateKeyPair();

    // Start crypto job #1 (held pending)
    const cryptoJob1 = client.sealEnvelope({
      kind: "note",
      payload: enc.encode("job-1"),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(cryptoWorkers).toHaveLength(1);

    // Concurrent crypto job #2 -> immediately JOB_BUSY without copying or creating a 2nd worker!
    const setSpy = vi.spyOn(Uint8Array.prototype, "set");
    const cryptoJob2 = await client.inspectEnvelope(new Uint8Array(1024));
    expect(cryptoJob2.ok).toBe(false);
    if (!cryptoJob2.ok) {
      expect(cryptoJob2.error.code).toBe("RESOURCE_LIMIT");
      expect(cryptoJob2.error.reason).toBe("JOB_BUSY");
    }
    expect(cryptoWorkers).toHaveLength(1);
    expect(setSpy).not.toHaveBeenCalled();
    setSpy.mockRestore();

    // Start stego job #1 WHILE crypto job #1 is still active -> independent domain slot works!
    const stegoJob1 = client.inspectPngCarrier(png);
    expect(stegoWorkers).toHaveLength(1);

    // Concurrent stego job #2 -> immediately JOB_BUSY without copying or creating a 2nd stego worker!
    const stegoSetSpy = vi.spyOn(Uint8Array.prototype, "set");
    const stegoJob2 = await client.extractFromPng(png);
    expect(stegoJob2.ok).toBe(false);
    if (!stegoJob2.ok) {
      expect(stegoJob2.error.code).toBe("RESOURCE_LIMIT");
      expect(stegoJob2.error.reason).toBe("JOB_BUSY");
    }
    expect(stegoWorkers).toHaveLength(1);
    expect(stegoSetSpy).not.toHaveBeenCalled();
    stegoSetSpy.mockRestore();

    // Finish both independent jobs concurrently
    cryptoWorkers[0]!.flush();
    stegoWorkers[0]!.flush();
    const [cryptoRes, stegoRes] = await Promise.all([cryptoJob1, stegoJob1]);
    expect(cryptoRes.ok).toBe(true);
    expect(stegoRes.ok).toBe(true);

    // Both slots are released for subsequent jobs
    const nextStego = client.inspectPngCarrier(png);
    stegoWorkers[1]!.flush();
    expect((await nextStego).ok).toBe(true);
  });

  it("rejects SharedArrayBuffer inputs BEFORE copying or constructing a worker", async () => {
    const { client, cryptoWorkers, stegoWorkers } = createRealTestHarness();
    const shared = new Uint8Array(new SharedArrayBuffer(64)).fill(0x5a);
    const kp = generateKeyPair();
    const png = makeCarrierPng(16, 16);

    const results = await Promise.all([
      client.sealEnvelope({
        kind: "file",
        payload: shared,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      }),
      client.sealEnvelope({
        kind: "archive",
        archiveEntries: [{ filename: "a.bin", mimeType: "application/octet-stream", bytes: shared }],
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      }),
      client.sealEnvelope({
        kind: "note",
        payload: enc.encode("ok"),
        recipients: [{ type: "x25519", publicKey: shared.subarray(0, 32) }],
      }),
      client.openEnvelope(shared, { type: "password", password: "test" }),
      client.openEnvelope(new Uint8Array(32), { type: "x25519", privateKey: shared.subarray(0, 32) }),
      client.inspectEnvelope(shared),
      client.exportKeyBackup(shared.subarray(0, 32), "test"),
      client.importKeyBackup(shared, "test"),
      client.inspectGhostPay(shared),
      client.inspectPngCarrier(shared),
      client.embedInPng(shared, new Uint8Array(32)),
      client.embedInPng(png, shared),
      client.extractFromPng(shared),
    ]);

    for (const res of results) {
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("UNSUPPORTED_FORMAT");
        expect(res.error.reason).toBe("SHARED_INPUT");
      }
    }
    expect(cryptoWorkers).toHaveLength(0);
    expect(stegoWorkers).toHaveLength(0);
    // Shared memory untouched
    expect(shared.every((b) => b === 0x5a)).toBe(true);
  });

  it("snapshots only the selected Buffer subarray view and tolerates caller mutation/detachment", async () => {
    const { client, stegoWorkers } = createRealTestHarness({ autoRun: false });
    const png = makePng(4, 4);
    const backing = Buffer.alloc(1024 * 1024, 0x77);
    backing.set(png, 251);
    const slice = backing.subarray(251, 251 + png.length);

    const job = client.inspectPngCarrier(slice);
    const worker = stegoWorkers[0]!;
    expect(worker.inputTransfersDetached).toBe(true);
    const req = worker.lastReceivedRequest;
    expect(req?.op).toBe("inspectPngCarrier");
    if (req?.op === "inspectPngCarrier") {
      expect(req.pngBytes.buffer.byteLength).toBe(png.length);
    }

    // Mutating the caller's original buffer after dispatch must NOT affect the worker snapshot!
    backing.fill(0);
    worker.flush();
    const res = await job;
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.width).toBe(4);
      expect(res.value.height).toBe(4);
    }
  });
});

// ============================================================================
// 4. Cancellation, Timeout, Crashes, Malformed Replies, and Unavailable Worker
// ============================================================================

describe("cancellation, timeouts, crashes, malformed replies, and fallback", () => {
  it("handles pre-aborted AbortSignal without constructing a worker", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const ac = new AbortController();
    ac.abort(new Error("private abort detail"));

    const res = await client.inspectEnvelope(new Uint8Array(64), { signal: ac.signal });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("CANCELLED");
      expect(res.error.reason).toBe("CANCELLED");
      expect(JSON.stringify(res)).not.toContain("private");
    }
    expect(cryptoWorkers).toHaveLength(0);
  });

  it("aborts in-flight work, calls terminate(), removes listeners, ignores late replies, and frees slot", async () => {
    vi.useFakeTimers();
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const ac = new AbortController();
    const removeSpy = vi.spyOn(ac.signal, "removeEventListener");

    const job1 = client.inspectEnvelope(new Uint8Array(32), { signal: ac.signal });
    const w1 = workers[0]!;
    const staleOnMessage = w1.onmessage!;

    ac.abort("synthetic private reason");
    const res1 = await job1;
    expect(res1.ok).toBe(false);
    if (!res1.ok) {
      expect(res1.error.code).toBe("CANCELLED");
      expect(res1.error.reason).toBe("CANCELLED");
    }
    expect(w1.terminated).toBe(1);
    expect(w1.onmessage).toBeNull();
    expect(removeSpy).toHaveBeenCalledWith("abort", expect.any(Function));
    expect(vi.getTimerCount()).toBe(0);

    // Start job 2 and deliver a stale message from w1: must NOT disturb job 2!
    const job2 = client.inspectEnvelope(new Uint8Array(32));
    staleOnMessage({
      data: { kind: "result", op: "inspectEnvelope", result: { ok: false, error: { code: "MALFORMED_ENVELOPE", reason: "BAD" } } },
    } as MessageEvent<unknown>);

    // Slot is still occupied by job2
    const busy = await client.inspectEnvelope(new Uint8Array(32));
    expect(busy.ok).toBe(false);
    if (!busy.ok) expect(busy.error.reason).toBe("JOB_BUSY");

    // Settle job2 cleanly
    workers[1]!.sendRaw({
      kind: "result",
      op: "inspectEnvelope",
      result: { ok: false, error: { code: "UNSUPPORTED_FORMAT", reason: "INVALID_GENV_MAGIC", message: "ignored" } },
    });
    const res2 = await job2;
    expect(res2.ok).toBe(false);
    if (!res2.ok) expect(res2.error.reason).toBe("INVALID_GENV_MAGIC");
    expect(workers[1]!.terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("terminates non-responding workers at timeoutMs (WORKER_TIMEOUT) and rejects overdue replies", async () => {
    vi.useFakeTimers();
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const job = client.inspectPngCarrier(makePng(), { timeoutMs: 50 });
    await vi.advanceTimersByTimeAsync(50);
    const res = await job;
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("RESOURCE_LIMIT");
      expect(res.error.reason).toBe("WORKER_TIMEOUT");
    }
    expect(workers[0]!.terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);

    // Overdue reply before timer callback fires is still rejected with WORKER_TIMEOUT
    let now = 1_000;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const job2 = client.inspectPngCarrier(makePng(), { timeoutMs: 40 });
    now = 1_045;
    workers[1]!.sendRaw({
      kind: "result",
      op: "inspectPngCarrier",
      result: { ok: false, error: { code: "MALFORMED_CARRIER", reason: "BAD_CRC", message: "x" } },
    });
    const res2 = await job2;
    expect(res2.ok).toBe(false);
    if (!res2.ok) expect(res2.error.reason).toBe("WORKER_TIMEOUT");
    expect(workers[1]!.terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);

    // Invalid timeoutMs rejected immediately without spawning worker
    const invalidRes = await client.inspectPngCarrier(makePng(), { timeoutMs: 0 });
    expect(invalidRes.ok).toBe(false);
    if (!invalidRes.ok) {
      expect(invalidRes.error.code).toBe("RESOURCE_LIMIT");
      expect(invalidRes.error.reason).toBe("INVALID_TIMEOUT");
    }
    expect(workers).toHaveLength(2);
  });

  it("handles worker onerror, onmessageerror, construction failure, and postMessage failure cleanly", async () => {
    const workers: ControlledMockWorker[] = [];
    let failConstruction = false;
    let failPost = false;

    const client = createWorkerClient({
      createCryptoWorker: () => {
        if (failConstruction) throw new Error("synthetic private ctor failure");
        const w = new ControlledMockWorker(failPost);
        workers.push(w);
        return w;
      },
    });

    // 1. onerror
    const job1 = client.inspectEnvelope(new Uint8Array(32));
    const preventDefault = vi.fn();
    workers[0]!.onerror!({
      message: "synthetic private crash detail",
      preventDefault,
    } as unknown as ErrorEvent);
    const res1 = await job1;
    expect(res1.ok).toBe(false);
    if (!res1.ok) {
      expect(res1.error.code).toBe("RESOURCE_LIMIT");
      expect(res1.error.reason).toBe("WORKER_FAILED");
      expect(JSON.stringify(res1)).not.toContain("private");
    }
    expect(preventDefault).toHaveBeenCalledOnce();
    expect(workers[0]!.terminated).toBe(1);

    // 2. onmessageerror (proves slot was released after crash!)
    const job2 = client.inspectEnvelope(new Uint8Array(32));
    workers[1]!.onmessageerror!({} as MessageEvent<unknown>);
    const res2 = await job2;
    expect(res2.ok).toBe(false);
    if (!res2.ok) expect(res2.error.reason).toBe("WORKER_FAILED");
    expect(workers[1]!.terminated).toBe(1);

    // 3. Construction failure -> WORKER_UNAVAILABLE & slot released
    failConstruction = true;
    const res3 = await client.inspectEnvelope(new Uint8Array(32));
    expect(res3.ok).toBe(false);
    if (!res3.ok) {
      expect(res3.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(res3.error.reason).toBe("WORKER_UNAVAILABLE");
      expect(JSON.stringify(res3)).not.toContain("private");
    }
    failConstruction = false;

    // 4. postMessage failure -> WORKER_FAILED, terminate() called, slot released
    failPost = true;
    const res4 = await client.inspectEnvelope(new Uint8Array(32));
    expect(res4.ok).toBe(false);
    if (!res4.ok) {
      expect(res4.error.reason).toBe("WORKER_FAILED");
      expect(JSON.stringify(res4)).not.toContain("private");
    }
    expect(workers[2]!.terminated).toBe(1);
    failPost = false;

    // 5. Slot is still usable afterwards
    const job5 = client.inspectEnvelope(new Uint8Array(32));
    workers[3]!.sendRaw({
      kind: "result",
      op: "inspectEnvelope",
      result: { ok: false, error: { code: "UNSUPPORTED_FORMAT", reason: "INVALID_GENV_MAGIC", message: "ok" } },
    });
    const res5 = await job5;
    expect(res5.ok).toBe(false);
    if (!res5.ok) expect(res5.error.reason).toBe("INVALID_GENV_MAGIC");
  });

  it("drops extra fields on success/error replies and rejects malformed or mismatched op messages", async () => {
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    // Extra field on success is stripped
    const job1 = client.inspectEnvelope(new Uint8Array(32));
    workers[0]!.sendRaw({
      kind: "result",
      op: "inspectEnvelope",
      result: {
        ok: true,
        value: {
          version: 1,
          aead: "xchacha20-poly1305",
          padded: false,
          chunkSizeBytes: 65536,
          chunkCount: 1,
          totalBytes: 200,
          headerBytes: 143,
          hasPasswordSlot: false,
          recipientKeySlotCount: 1,
          smuggledExtra: "must-be-dropped",
        },
      },
    });
    const res1 = await job1;
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.value).not.toHaveProperty("smuggledExtra");
    }

    // Wrong op rejected
    const job2 = client.inspectEnvelope(new Uint8Array(32));
    workers[1]!.sendRaw({
      kind: "result",
      op: "sealEnvelope",
      result: { ok: true, value: new Uint8Array([1, 2, 3]) },
    });
    const res2 = await job2;
    expect(res2.ok).toBe(false);
    if (!res2.ok) expect(res2.error.reason).toBe("WORKER_FAILED");
    expect(workers[1]!.terminated).toBe(1);

    // Malformed payloads rejected
    for (const bad of [null, undefined, "raw secret", { kind: "unknown" }, { kind: "result", op: "inspectEnvelope", result: { ok: true, value: {} } }]) {
      const job = client.inspectEnvelope(new Uint8Array(32));
      workers.at(-1)!.sendRaw(bad);
      const res = await job;
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.reason).toBe("WORKER_FAILED");
        expect(JSON.stringify(res)).not.toContain("raw secret");
      }
      expect(workers.at(-1)!.terminated).toBe(1);
    }
  });

  it("ignores malformed progress events and survives throwing onProgress callbacks", async () => {
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const received: Array<{ percent: number; stage: string }> = [];
    const job = client.inspectPngCarrier(makePng(), {
      onProgress: (percent, stage) => {
        received.push({ percent, stage });
        throw new Error("UI callback boom");
      },
    });

    const w = workers[0]!;
    w.sendRaw({ kind: "progress", percent: 50, stage: "untrusted_stage" }); // dropped
    w.sendRaw({ kind: "progress", percent: 25, stage: "decoding" }); // forwarded & throws safely
    w.sendRaw({
      kind: "result",
      op: "inspectPngCarrier",
      result: {
        ok: true,
        value: {
          width: 1,
          height: 1,
          bitDepth: 8,
          colorType: 2,
          interlaced: false,
          eligiblePixels: 1,
          capacity1BitBytes: 0,
          capacity2BitBytes: 0,
          hasStandardStegoHeader: false,
          ancillaryChunks: [],
        },
      },
    });

    const res = await job;
    expect(res.ok).toBe(true);
    expect(received).toEqual([{ percent: 25, stage: "decoding" }]);
    expect(w.terminated).toBe(1);
  });

  it("returns WORKER_UNAVAILABLE gracefully when global Worker is undefined", async () => {
    vi.stubGlobal("Worker", undefined);
    const defaultClient = createWorkerClient();

    const cryptoRes = await defaultClient.inspectEnvelope(new Uint8Array(32));
    expect(cryptoRes.ok).toBe(false);
    if (!cryptoRes.ok) {
      expect(cryptoRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(cryptoRes.error.reason).toBe("WORKER_UNAVAILABLE");
    }

    const stegoRes = await defaultClient.inspectPngCarrier(makePng());
    expect(stegoRes.ok).toBe(false);
    if (!stegoRes.ok) {
      expect(stegoRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(stegoRes.error.reason).toBe("WORKER_UNAVAILABLE");
    }

    // Singleton workerClient also fails gracefully when Worker === undefined
    const singletonRes = await workerClient.inspectEnvelope(new Uint8Array(32));
    expect(singletonRes.ok).toBe(false);
    if (!singletonRes.ok) {
      expect(singletonRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(singletonRes.error.reason).toBe("WORKER_UNAVAILABLE");
    }
  });

  it("supports 20 sequential worker jobs with clean termination and slot reuse", async () => {
    const { client, stegoWorkers } = createRealTestHarness();
    const png = makeCarrierPng(16, 16);
    for (let i = 0; i < 20; i++) {
      const res = await client.inspectPngCarrier(png);
      expect(res.ok).toBe(true);
    }
    expect(stegoWorkers).toHaveLength(20);
    expect(stegoWorkers.every((w) => w.terminated === 1)).toBe(true);
  });

  it("rejects cross-realm SharedArrayBuffer views before copying or creating a worker", async () => {
    const { client, cryptoWorkers, stegoWorkers } = createRealTestHarness();
    const crossRealmShared = vm.runInNewContext("new Uint8Array(new SharedArrayBuffer(64)).fill(9)") as Uint8Array;

    const cryptoRes = await client.inspectEnvelope(crossRealmShared);
    expect(cryptoRes.ok).toBe(false);
    if (!cryptoRes.ok) {
      expect(cryptoRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(cryptoRes.error.reason).toBe("SHARED_INPUT");
    }

    const stegoRes = await client.inspectPngCarrier(crossRealmShared);
    expect(stegoRes.ok).toBe(false);
    if (!stegoRes.ok) {
      expect(stegoRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(stegoRes.error.reason).toBe("SHARED_INPUT");
    }
    expect(cryptoWorkers).toHaveLength(0);
    expect(stegoWorkers).toHaveLength(0);
  });

  it("constructs default ES module workers at ./crypto-worker.js and ./stego-worker.js", async () => {
    const constructed: Array<{ url: URL; options: WorkerOptions; instance: ControlledMockWorker }> = [];
    class SpyWorker extends ControlledMockWorker {
      constructor(url: URL, options: WorkerOptions) {
        super();
        constructed.push({ url, options, instance: this });
      }
    }
    vi.stubGlobal("Worker", SpyWorker);
    const defaultClient = createWorkerClient();

    const cryptoJob = defaultClient.inspectEnvelope(new Uint8Array(32));
    expect(constructed).toHaveLength(1);
    expect(constructed[0]!.url.pathname).toMatch(/\/crypto-worker\.js$/);
    expect(constructed[0]!.options).toEqual({ type: "module" });
    constructed[0]!.instance.sendRaw({
      kind: "result",
      op: "inspectEnvelope",
      result: { ok: false, error: { code: "UNSUPPORTED_FORMAT", reason: "INVALID_GENV_MAGIC", message: "x" } },
    });
    expect((await cryptoJob).ok).toBe(false);

    const stegoJob = defaultClient.inspectPngCarrier(makePng());
    expect(constructed).toHaveLength(2);
    expect(constructed[1]!.url.pathname).toMatch(/\/stego-worker\.js$/);
    expect(constructed[1]!.options).toEqual({ type: "module" });
    constructed[1]!.instance.sendRaw({
      kind: "result",
      op: "inspectPngCarrier",
      result: { ok: false, error: { code: "MALFORMED_CARRIER", reason: "BAD_CRC", message: "x" } },
    });
    expect((await stegoJob).ok).toBe(false);
  });

  it("applies domain defaults, max clamps, and KDF-scaled timeouts for high Argon2id and GhostPay scrypt", async () => {
    vi.useFakeTimers();
    const now = 10_000;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const timeoutDelays: number[] = [];
    const origSetTimeout = globalThis.setTimeout;
    vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, ms?: number) => {
      timeoutDelays.push(ms ?? 0);
      return origSetTimeout(fn, ms);
    }) as typeof setTimeout);

    const cryptoWorkers: ControlledMockWorker[] = [];
    const stegoWorkers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        cryptoWorkers.push(w);
        return w;
      },
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        stegoWorkers.push(w);
        return w;
      },
    });

    const settle = (w: ControlledMockWorker, op: string) => {
      w.sendRaw({
        kind: "result",
        op,
        result: { ok: false, error: { code: "MALFORMED_ENVELOPE", reason: "TEST_DONE", message: "x" } },
      });
    };

    // High Argon2id preset scales above 60_000 ms
    const sealHigh = client.sealEnvelope({
      kind: "note",
      payload: enc.encode("hi"),
      recipients: [{ type: "password", password: "long enough password", preset: "high" }],
    });
    expect(timeoutDelays.at(-1)).toBe(computeCryptoTimeoutMs(CRYPTO_BASE_TIMEOUT_MS, ARGON2_PRESETS.high));
    settle(cryptoWorkers.at(-1)!, "sealEnvelope");
    await sealHigh;

    // GhostPay with passphrase scales to 180_000 ms; without passphrase stays at 60_000 ms
    const gpNoPw = client.inspectGhostPay(enc.encode("{}"));
    expect(timeoutDelays.at(-1)).toBe(CRYPTO_BASE_TIMEOUT_MS);
    settle(cryptoWorkers.at(-1)!, "inspectGhostPay");
    await gpNoPw;

    const gpPw = client.inspectGhostPay(enc.encode("{}"), { passphrase: "secret" });
    expect(timeoutDelays.at(-1)).toBe(CRYPTO_MAX_TIMEOUT_MS);
    settle(cryptoWorkers.at(-1)!, "inspectGhostPay");
    await gpPw;

    // PNG inspect default 15_000 / max 45_000
    const pngInspectDef = client.inspectPngCarrier(makePng());
    expect(timeoutDelays.at(-1)).toBe(PNG_INSPECT_DEFAULT_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "inspectPngCarrier");
    await pngInspectDef;

    const pngInspectClamped = client.inspectPngCarrier(makePng(), { timeoutMs: 999_999 });
    expect(timeoutDelays.at(-1)).toBe(PNG_INSPECT_MAX_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "inspectPngCarrier");
    await pngInspectClamped;

    // PNG extract default 15_000 / max 45_000
    const pngExtractDef = client.extractFromPng(makePng());
    expect(timeoutDelays.at(-1)).toBe(PNG_EXTRACT_DEFAULT_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "extractFromPng");
    await pngExtractDef;

    const pngExtractClamped = client.extractFromPng(makePng(), undefined, { timeoutMs: 999_999 });
    expect(timeoutDelays.at(-1)).toBe(PNG_EXTRACT_MAX_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "extractFromPng");
    await pngExtractClamped;

    // PNG embed default 45_000 / max 90_000
    const pngEmbedDef = client.embedInPng(makePng(), new Uint8Array(64));
    expect(timeoutDelays.at(-1)).toBe(PNG_EMBED_DEFAULT_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "embedInPng");
    await pngEmbedDef;

    const pngEmbedClamped = client.embedInPng(makePng(), new Uint8Array(64), undefined, { timeoutMs: 999_999 });
    expect(timeoutDelays.at(-1)).toBe(PNG_EMBED_MAX_TIMEOUT_MS);
    settle(stegoWorkers.at(-1)!, "embedInPng");
    await pngEmbedClamped;
  });

  it("includes worker startup time in the deadline and terminates before postMessage", async () => {
    let now = 500;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        now = 600; // Exceeds 50 ms deadline during construction
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const res = await client.inspectEnvelope(new Uint8Array(32), { timeoutMs: 50 });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("RESOURCE_LIMIT");
      expect(res.error.reason).toBe("WORKER_TIMEOUT");
    }
    expect(workers[0]!.posted).toBeUndefined();
    expect(workers[0]!.terminated).toBe(1);
  });

  it("never throws uncaught errors inside worker message handlers on malformed requests", async () => {
    const cryptoPosted: CryptoWorkerEvent[] = [];
    const cryptoScope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => cryptoPosted.push(msg),
    };
    await handleCryptoWorkerMessage(null as unknown as CryptoWorkerRequest, cryptoScope);
    await handleCryptoWorkerMessage({ op: "bogus" } as unknown as CryptoWorkerRequest, cryptoScope);
    expect(cryptoPosted).toHaveLength(2);
    for (const ev of cryptoPosted) {
      expect(ev.kind).toBe("result");
      if (ev.kind === "result") {
        expect(ev.result.ok).toBe(false);
        if (!ev.result.ok) expect(ev.result.error.reason).toBe("WORKER_FAILED");
      }
    }

    const stegoPosted: StegoWorkerEvent[] = [];
    const stegoScope: WorkerMessageScope<StegoWorkerRequest, StegoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => stegoPosted.push(msg),
    };
    handleStegoWorkerMessage(null as unknown as StegoWorkerRequest, stegoScope);
    handleStegoWorkerMessage({ op: "bogus" } as unknown as StegoWorkerRequest, stegoScope);
    expect(stegoPosted).toHaveLength(2);
    for (const ev of stegoPosted) {
      expect(ev.kind).toBe("result");
      if (ev.kind === "result") {
        expect(ev.result.ok).toBe(false);
        if (!ev.result.ok) expect(ev.result.error.reason).toBe("WORKER_FAILED");
      }
    }
  });

  it("Phase 8 L-5: wipes Uint8Array buffers inside rejected or overdue worker replies", async () => {
    let now = 1000;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const p = client.inspectEnvelope(new Uint8Array(32), { timeoutMs: 100 });
    const overdueBuf = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    now = 1500; // Past 100 ms deadline
    workers[0]!.sendRaw({
      kind: "result",
      op: "inspectEnvelope",
      result: { ok: true, value: { payload: overdueBuf } },
    });
    const res = await p;
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.reason).toBe("WORKER_TIMEOUT");
    // Overdue reply payload buffer must be wiped to all zeroes
    expect(overdueBuf.every((b) => b === 0)).toBe(true);
  });

  it("falls back cleanly when a browser worker fails to load offline before sending any message", async () => {
    const failedWorkers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      allowOfflineStartupFallback: true,
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        failedWorkers.push(w);
        queueMicrotask(() => {
          w.onerror?.({ preventDefault() {} } as ErrorEvent);
        });
        return w;
      },
    });

    const stages: string[] = [];
    const res = await client.inspectPngCarrier(makeCarrierPng(16, 16), {
      onProgress: (_pct, stage) => stages.push(stage),
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.width).toBe(16);
      expect(res.value.height).toBe(16);
    }
    expect(failedWorkers[0]!.terminated).toBe(1);
    expect(stages).toContain("decoding");
  });
});

// ============================================================================
// 5. v2 Deniable Seal, Two-Phase Policy RPC, 2x KDF Timeout, 10s I2P Watchdog
//    & Unified Multi-Carrier Worker Operations (PNG / BMP / JPEG)
// ============================================================================

function createInMemoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    get length(): number {
      return map.size;
    },
    getItem(key: string): string | null {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
    key(index: number): string | null {
      return Array.from(map.keys())[index] ?? null;
    },
  };
}

function makeRichCarrierRgba(width = 128, height = 96): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let s = 0x51a7c0de;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const o = (y * width + x) * 4;
      const wave = Math.round(52 * Math.sin(x * 0.41) * Math.cos(y * 0.37));
      rgba[o] = Math.max(0, Math.min(255, 128 + wave + (((s >>> 24) & 0x7f) - 64)));
      rgba[o + 1] = Math.max(0, Math.min(255, 122 - wave + (((s >>> 16) & 0x7f) - 64)));
      rgba[o + 2] = Math.max(0, Math.min(255, 130 + (((s >>> 8) & 0x7f) - 64)));
      rgba[o + 3] = 255;
    }
  }
  return rgba;
}

describe("v2 deniable envelopes, two-phase policy RPC, I2P watchdog & unified carrier workers", () => {
  it("sealDeniable, inspectEnvelope (v2), and openEnvelope unlock primary & decoy without leaking compartmentIndex", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const realPayload = enc.encode("Top-secret v2 primary payload across worker boundary");
    const decoyPayload = enc.encode("Innocent v2 decoy recipe notes");

    const sealed = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: realPayload,
        filename: "real.txt",
        mimeType: "text/plain",
        password: "primary-strong-passphrase",
      },
      decoy: {
        kind: "note",
        payload: decoyPayload,
        filename: "recipe.txt",
        mimeType: "text/plain",
        password: "decoy-strong-passphrase",
      },
      aead: "aes-256-gcm",
      kdfPreset: "mobile-tor",
    });

    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    expect(sealed.value.aead).toBe("aes-256-gcm");
    expect(sealed.value.slotCapacityBytes).toBeGreaterThanOrEqual(512);
    expect(sealed.value.createdPolicies).toHaveLength(2);
    expect(sealed.value.deviceKeyRegistrations).toHaveLength(0);

    // Caller buffers untouched; worker-side payload copies wiped!
    expect(dec.decode(realPayload)).toBe("Top-secret v2 primary payload across worker boundary");
    const sealWorker = cryptoWorkers[0]!;
    expect(sealWorker.terminated).toBe(1);
    expect(sealWorker.inputTransfersDetached).toBe(true);
    const sealReq = sealWorker.lastReceivedRequest;
    if (sealReq?.op === "sealDeniable") {
      expect(sealReq.req.primary.payload?.every((b) => b === 0)).toBe(true);
      expect(sealReq.req.decoy?.payload?.every((b) => b === 0)).toBe(true);
    }

    // inspectEnvelope recognizes GENV v2 with slotCapacityBytes & deniableFormat
    const inspected = await client.inspectEnvelope(sealed.value.bytes);
    expect(inspected.ok).toBe(true);
    if (!inspected.ok) return;
    expect(inspected.value.version).toBe(2);
    expect(inspected.value.padded).toBe(true);
    expect(inspected.value.hasPasswordSlot).toBe(true);
    expect(inspected.value.slotCapacityBytes).toBe(sealed.value.slotCapacityBytes);
    expect(inspected.value.deniableFormat).toBe(true);
    expect(inspected.value.passwordKdf).toEqual(ARGON2_PRESETS["mobile-tor"]);

    // Open primary compartment
    const openReal = await client.openEnvelope(sealed.value.bytes, {
      type: "password",
      password: "primary-strong-passphrase",
    });
    expect(openReal.ok).toBe(true);
    if (openReal.ok) {
      expect(openReal.value.envelopeVersion).toBe(2);
      expect(dec.decode(openReal.value.payload)).toBe(
        "Top-secret v2 primary payload across worker boundary",
      );
      expect(openReal.value).not.toHaveProperty("compartmentIndex");
      expect(openReal.value.policy).toBeDefined();
    }

    // Open decoy compartment
    const openDecoy = await client.openEnvelope(sealed.value.bytes, {
      type: "password",
      password: "decoy-strong-passphrase",
    });
    expect(openDecoy.ok).toBe(true);
    if (openDecoy.ok) {
      expect(openDecoy.value.envelopeVersion).toBe(2);
      expect(dec.decode(openDecoy.value.payload)).toBe("Innocent v2 decoy recipe notes");
      expect(openDecoy.value).not.toHaveProperty("compartmentIndex");
    }
  });

  it("bridges two-phase lookup-device-key & claim-policy RPC with LocalPolicyManager and enforces single-use & session-only policies", async () => {
    const { client } = createRealTestHarness();
    const storage = createInMemoryStorage();
    let clockMs = 1_750_000_000_000;
    const policyMgr = new LocalPolicyManager({
      storage,
      eventSource: null,
      nowMs: () => clockMs,
      settleWindowMs: 0,
    });
    const kp = generateKeyPair();

    // 1. Device-bound single-use persistent envelope
    const sealedSingle = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Burn-after-reading device-bound secret"),
        filename: "once.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
        policy: { maxExtractions: 1, isDeviceBound: true },
      },
      nowMs: clockMs,
    });
    expect(sealedSingle.ok).toBe(true);
    if (!sealedSingle.ok) return;
    expect(sealedSingle.value.deviceKeyRegistrations).toHaveLength(1);
    const reg = sealedSingle.value.deviceKeyRegistrations[0]!;
    expect(reg.deviceKey.byteLength).toBe(32);

    const regRes = policyMgr.registerSealedPolicy({
      policyIdHex: reg.policyIdHex,
      deviceKey: reg.deviceKey,
      expiresAtMs: reg.expiresAtMs,
      maxExtractions: reg.maxExtractions,
      isDeviceBound: true,
      expireOnSessionEnd: false,
    });
    expect(regRes.ok).toBe(true);

    // Without policyHooks, opening device-bound fails closed!
    const noHooks = await client.openEnvelope(sealedSingle.value.bytes, {
      type: "x25519",
      privateKey: kp.privateKey,
    });
    expect(noHooks.ok).toBe(false);
    if (!noHooks.ok) {
      expect(noHooks.error.code).toBe("ENVELOPE_EXPIRED");
      expect(noHooks.error.reason).toBe("DEVICE_KEY_MISSING_OR_DELETED");
    }

    // First open with policyHooks succeeds via lookup-device-key -> claim-policy RPC
    const hooks = policyMgr.createEnvelopePolicyHooks();
    const firstOpen = await client.openEnvelope(
      sealedSingle.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      { policyHooks: hooks },
    );
    expect(firstOpen.ok).toBe(true);
    if (firstOpen.ok) {
      expect(dec.decode(firstOpen.value.payload)).toBe("Burn-after-reading device-bound secret");
      expect(firstOpen.value.policy?.usedExtractions).toBe(1);
      expect(firstOpen.value.policy?.remainingExtractions).toBe(0);
      expect(firstOpen.value.policy?.isDeviceBound).toBe(true);
    }

    // Second open is denied fail-closed because single-use DWK was deleted & exhausted!
    const secondOpen = await client.openEnvelope(
      sealedSingle.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      { policyHooks: hooks },
    );
    expect(secondOpen.ok).toBe(false);
    if (!secondOpen.ok) {
      expect(secondOpen.error.code).toBe("ENVELOPE_EXPIRED");
    }

    // 2. Session-only volatile RAM envelope (zero localStorage writes!)
    const sessionStorage = createInMemoryStorage();
    const sessionMgr = new LocalPolicyManager({
      storage: sessionStorage,
      eventSource: null,
      nowMs: () => clockMs,
      settleWindowMs: 0,
    });
    const sealedSession = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Volatile tab-RAM only note"),
        x25519PublicKeys: [kp.publicKey],
        policy: { isDeviceBound: true, expireOnSessionEnd: true },
      },
      nowMs: clockMs,
    });
    expect(sealedSession.ok).toBe(true);
    if (!sealedSession.ok) return;
    const sReg = sealedSession.value.deviceKeyRegistrations[0]!;
    expect(
      sessionMgr.registerSealedPolicy({
        policyIdHex: sReg.policyIdHex,
        deviceKey: sReg.deviceKey,
        expiresAtMs: sReg.expiresAtMs,
        maxExtractions: sReg.maxExtractions,
        isDeviceBound: true,
        expireOnSessionEnd: true,
      }).ok,
    ).toBe(true);
    expect(sessionStorage.length).toBe(0);

    const openSession1 = await client.openEnvelope(
      sealedSession.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      { policyHooks: sessionMgr.createEnvelopePolicyHooks() },
    );
    expect(openSession1.ok).toBe(true);
    expect(sessionStorage.length).toBe(0);

    // Clearing volatile session vault immediately destroys key and blocks future opens
    sessionMgr.volatileVault.clear();
    const openSession2 = await client.openEnvelope(
      sealedSession.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      { policyHooks: sessionMgr.createEnvelopePolicyHooks() },
    );
    expect(openSession2.ok).toBe(false);
    if (!openSession2.ok) {
      expect(openSession2.error.code).toBe("ENVELOPE_EXPIRED");
      expect(openSession2.error.reason).toBe("DEVICE_KEY_MISSING_OR_DELETED");
    }
    clockMs += 1000;
  });

  it("wipes plaintext inside crypto-worker on claimPolicy denial, direct RPC cancel, and client abort (worker & offline fallback)", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();

    const sealed = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Plaintext that MUST never leave worker if denied"),
        filename: "secret.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
      },
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    // 1. Denial during claimPolicy -> worker transfers ZERO payload buffers and wipes plaintext in finally
    const denied = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        policyHooks: {
          claimPolicy: async () => ({
            ok: false,
            code: "ENVELOPE_EXPIRED",
            reason: "REVOKED_LOCALLY",
            message: "Revoked",
          }),
        },
      },
    );
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.error.code).toBe("ENVELOPE_EXPIRED");
      expect(denied.error.reason).toBe("REVOKED_LOCALLY");
    }
    const deniedWorker = cryptoWorkers.at(-1)!;
    // Final result message transferred 0 ArrayBuffers (no plaintext crossed boundary!)
    expect(deniedWorker.outputTransferCounts.at(-1)).toBe(0);

    // 2. Direct crypto-worker RPC cancellation via { kind: "cancel", jobId } settles cleanly without hanging
    const directEvents: CryptoWorkerEvent[] = [];
    let resolveRpcSeen!: () => void;
    const rpcSeen = new Promise<void>((r) => {
      resolveRpcSeen = r;
    });
    const directScope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => {
        directEvents.push(msg);
        if (msg.kind === "claim-policy") {
          resolveRpcSeen();
        }
      },
    };
    attachCryptoWorker(directScope);
    const workerPromise = handleCryptoWorkerMessage(
      {
        op: "openEnvelope",
        bytes: sealed.value.bytes.slice(),
        cred: { type: "x25519", privateKey: kp.privateKey.slice() },
        jobId: "direct-cancel-job",
      },
      directScope,
    );
    await rpcSeen;
    // Send cancel while worker awaits claim-policy-reply
    directScope.onmessage!({
      data: { kind: "cancel", jobId: "direct-cancel-job" },
    } as MessageEvent<CryptoWorkerRequest>);
    await workerPromise;
    const finalEv = directEvents.at(-1);
    expect(finalEv?.kind).toBe("result");
    if (finalEv?.kind === "result" && finalEv.op === "openEnvelope") {
      expect(finalEv.result.ok).toBe(false);
      if (!finalEv.result.ok) expect(finalEv.result.error.code).toBe("CANCELLED");
    }

    // 3. Offline fallback cleanly bridges policyHooks AND handles AbortSignal during pending claimPolicy!
    const offlineClient = createWorkerClient({
      allowOfflineStartupFallback: true,
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        queueMicrotask(() => {
          w.onerror?.({ preventDefault() {} } as ErrorEvent);
        });
        return w;
      },
    });

    // 3a. Offline fallback success with policyHooks
    let offlineClaimCalled = false;
    const offlineOk = await offlineClient.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        policyHooks: {
          claimPolicy: async (policy) => {
            offlineClaimCalled = true;
            return {
              ok: true,
              summary: {
                policyIdHex: policy.policyIdHex,
                expiresAtMs: policy.expiresAtMs,
                maxExtractions: policy.maxExtractions,
                usedExtractions: 1,
                remainingExtractions: null,
                isDeviceBound: policy.isDeviceBound,
                expireOnSessionEnd: policy.expireOnSessionEnd,
              },
            };
          },
        },
      },
    );
    expect(offlineOk.ok).toBe(true);
    expect(offlineClaimCalled).toBe(true);
    if (offlineOk.ok) {
      expect(dec.decode(offlineOk.value.payload)).toBe(
        "Plaintext that MUST never leave worker if denied",
      );
    }

    // 3b. Offline fallback abort while waiting on pending claimPolicy -> CANCELLED & slot released
    const ac = new AbortController();
    let releaseDeferred!: () => void;
    const deferred = new Promise<void>((r) => {
      releaseDeferred = r;
    });
    const abortJob = offlineClient.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        signal: ac.signal,
        policyHooks: {
          claimPolicy: async (policy) => {
            ac.abort();
            await deferred;
            return {
              ok: true,
              summary: {
                policyIdHex: policy.policyIdHex,
                expiresAtMs: policy.expiresAtMs,
                maxExtractions: policy.maxExtractions,
                usedExtractions: 1,
                remainingExtractions: null,
                isDeviceBound: policy.isDeviceBound,
                expireOnSessionEnd: policy.expireOnSessionEnd,
              },
            };
          },
        },
      },
    );
    const abortRes = await abortJob;
    releaseDeferred();
    expect(abortRes.ok).toBe(false);
    if (!abortRes.ok) {
      expect(abortRes.error.code).toBe("CANCELLED");
    }
  });

  it("scales 2x dual-password seal timeout, peeks GENV v2 [32,41) KDF hint, and uses 10s I2P worker boot watchdog", async () => {
    // 1. Protocol helper 2x dual-KDF scaling
    expect(computeCryptoTimeoutMs(60_000, { ...ARGON2_PRESETS.standard, kdfCount: 2 })).toBe(120_000);
    const highSingle = computeCryptoTimeoutMs(60_000, ARGON2_PRESETS.high);
    expect(computeCryptoTimeoutMs(60_000, { ...ARGON2_PRESETS.high, kdfCount: 2 })).toBe(
      highSingle * 2,
    );
    expect(
      computeCryptoTimeoutMs(60_000, { memoryKiB: 131_072, iterations: 3, kdfCount: 2 }),
    ).toBe(CRYPTO_DUAL_KDF_MAX_TIMEOUT_MS);
    expect(WORKER_BOOT_WATCHDOG_MS).toBe(10_000);

    // 2. Verify client.sealDeniable 2x timeout and client.openEnvelope GENV v2 KDF peek [32, 41)
    vi.useFakeTimers();
    const now = 5_000;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const timeoutDelays: number[] = [];
    const origSetTimeout = globalThis.setTimeout;
    vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, ms?: number) => {
      timeoutDelays.push(ms ?? 0);
      return origSetTimeout(fn, ms);
    }) as typeof setTimeout);

    const cryptoWorkers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        cryptoWorkers.push(w);
        return w;
      },
    });
    const settle = (w: ControlledMockWorker, op: string) => {
      w.sendRaw({
        kind: "result",
        op,
        result: { ok: false, error: { code: "MALFORMED_ENVELOPE", reason: "TEST_DONE", message: "x" } },
      });
    };

    // Dual-password sealDeniable with `high` preset -> 2x timeout!
    const dualSeal = client.sealDeniable({
      primary: { kind: "note", payload: enc.encode("a"), password: "password-one-123" },
      decoy: { kind: "note", payload: enc.encode("b"), password: "password-two-456" },
      kdfPreset: "high",
    });
    expect(timeoutDelays.at(-1)).toBe(highSingle * 2);
    settle(cryptoWorkers.at(-1)!, "sealDeniable");
    await dualSeal;

    // Single-password sealDeniable with `high` preset -> 1x timeout
    const singleSeal = client.sealDeniable({
      primary: { kind: "note", payload: enc.encode("a"), password: "password-one-123" },
      kdfPreset: "high",
    });
    expect(timeoutDelays.at(-1)).toBe(highSingle);
    settle(cryptoWorkers.at(-1)!, "sealDeniable");
    await singleSeal;

    // GENV v2 header with `high` Argon2id at [32, 41) -> openEnvelope peeks and scales timeout!
    const fakeV2Header = new Uint8Array(64);
    fakeV2Header.set(GENV_MAGIC, 0);
    fakeV2Header[4] = 2; // version 2
    writeU32BE(fakeV2Header, 32, ARGON2_PRESETS.high.memoryKiB);
    writeU32BE(fakeV2Header, 36, ARGON2_PRESETS.high.iterations);
    fakeV2Header[40] = ARGON2_PRESETS.high.parallelism;

    const openV2 = client.openEnvelope(fakeV2Header, {
      type: "password",
      password: "any-password",
    });
    expect(timeoutDelays.at(-1)).toBe(highSingle);
    settle(cryptoWorkers.at(-1)!, "openEnvelope");
    await openV2;

    // 3. Verify 10s I2P online worker boot watchdog (does NOT trigger at 2.5s or 9.9s; triggers at 10s)
    let fallbackWorkerCount = 0;
    const i2pClient = createWorkerClient({
      allowOfflineStartupFallback: true,
      createStegoWorker: () => {
        fallbackWorkerCount++;
        return new ControlledMockWorker(); // hangs silently, simulating slow I2P tunnel fetch
      },
    });
    let resolved = false;
    const i2pJob = i2pClient.inspectCarrier(makeCarrierPng(16, 16)).then((r) => {
      resolved = true;
      return r;
    });
    expect(fallbackWorkerCount).toBe(1);
    await vi.advanceTimersByTimeAsync(2_500);
    expect(resolved).toBe(false);
    await vi.advanceTimersByTimeAsync(7_400); // total 9,900 ms
    expect(resolved).toBe(false);
    await vi.advanceTimersByTimeAsync(200); // crosses 10,000 ms watchdog + fallback setTimeout(0)
    const i2pRes = await i2pJob;
    expect(resolved).toBe(true);
    expect(i2pRes.ok).toBe(true);
    if (i2pRes.ok) {
      expect(i2pRes.value.format).toBe("png");
      expect(i2pRes.value.width).toBe(16);
    }
  });

  it("executes unified inspectCarrier, embedCarrier, and extractCarrier across PNG, BMP, and JPEG in stego-worker", async () => {
    const { client, stegoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();
    const rgba = makeRichCarrierRgba(240, 180);

    const pngRes = encodeRgba8ToPng(240, 180, rgba);
    const bmpRes = encodeRgba8ToBmp(240, 180, rgba, { dpi: 96 });
    const jpegRes = encodeRgba8ToJpeg(240, 180, rgba, { quality: 92 });
    expect(pngRes.ok && bmpRes.ok && jpegRes.ok).toBe(true);
    if (!pngRes.ok || !bmpRes.ok || !jpegRes.ok) return;

    const sealedV2 = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Unified worker multi-carrier secret"),
        filename: "carrier.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
      },
    });
    expect(sealedV2.ok).toBe(true);
    if (!sealedV2.ok) return;

    // Inspect PNG, BMP, and JPEG through unified inspectCarrier
    for (const [bytes, expectedFormat] of [
      [pngRes.value, "png"],
      [bmpRes.value, "bmp"],
      [jpegRes.value, "jpeg"],
    ] as const) {
      const insp = await client.inspectCarrier(bytes);
      expect(insp.ok).toBe(true);
      if (insp.ok) {
        expect(insp.value.format).toBe(expectedFormat);
        expect(insp.value.width).toBe(240);
        expect(insp.value.height).toBe(180);
        expect(insp.value.capacityBytes.primary).toBeGreaterThan(sealedV2.value.bytes.length);
      }
    }

    // Embed & extract across PNG, BMP, JPEG (including cross-format PNG -> JPEG with profile metadata!)
    const embedCases = [
      { src: pngRes.value, target: "png" as const, key: undefined },
      { src: bmpRes.value, target: "bmp" as const, key: "bmp-worker-key" },
      { src: jpegRes.value, target: "jpeg" as const, key: "jpeg-worker-key" },
      { src: pngRes.value, target: "jpeg" as const, key: undefined },
    ];

    for (const tc of embedCases) {
      const stages: string[] = [];
      const embedded = await client.embedCarrier(
        tc.src,
        sealedV2.value.bytes,
        {
          format: tc.target,
          ...(tc.key !== undefined ? { placementKey: tc.key } : {}),
          metadataPlan: { mode: "profile-and-user", profileId: "gen-web" },
        },
        { onProgress: (_pct, stage) => stages.push(stage) },
      );
      expect(embedded.ok).toBe(true);
      if (!embedded.ok) continue;

      expect(embedded.value.format).toBe(tc.target);
      expect(embedded.value.roundTripVerified).toBe(true);
      expect(embedded.value.metadataDiff.length).toBeGreaterThan(0);
      expect(stages).toContain("embedding");
      expect(stages).toContain("verifying");

      // Verify worker wiped transferred inputs and transferred output cleanly
      const w = stegoWorkers.at(-1)!;
      expect(w.terminated).toBe(1);
      expect(w.inputTransfersDetached).toBe(true);
      expect(w.outputTransferCounts.at(-1)).toBe(1);
      const req = w.lastReceivedRequest;
      if (req?.op === "embedCarrier") {
        expect(req.sourceBytes.every((b) => b === 0)).toBe(true);
        expect(req.envelopeBytes.every((b) => b === 0)).toBe(true);
      }

      const extracted = await client.extractCarrier(
        embedded.value.outputBytes,
        tc.key !== undefined ? { placementKey: tc.key } : undefined,
      );
      expect(extracted.ok).toBe(true);
      if (!extracted.ok) continue;
      expect(extracted.value.format).toBe(tc.target);
      expect(extracted.value.placementMode).toBe(tc.key !== undefined ? "keyed" : "standard");
      expect(extracted.value.envelopeBytes).toEqual(sealedV2.value.bytes);

      const opened = await client.openEnvelope(extracted.value.envelopeBytes, {
        type: "x25519",
        privateKey: kp.privateKey,
      });
      expect(opened.ok).toBe(true);
      if (opened.ok) {
        expect(dec.decode(opened.value.payload)).toBe("Unified worker multi-carrier secret");
      }
    }

    // Verify carrier timeout constants exported & SharedArrayBuffer rejected pre-worker
    expect(CARRIER_INSPECT_DEFAULT_TIMEOUT_MS).toBe(15_000);
    expect(CARRIER_INSPECT_MAX_TIMEOUT_MS).toBe(45_000);
    expect(CARRIER_EXTRACT_DEFAULT_TIMEOUT_MS).toBe(15_000);
    expect(CARRIER_EXTRACT_MAX_TIMEOUT_MS).toBe(45_000);
    expect(CARRIER_EMBED_DEFAULT_TIMEOUT_MS).toBe(45_000);
    expect(CARRIER_EMBED_MAX_TIMEOUT_MS).toBe(90_000);

    const shared = new Uint8Array(new SharedArrayBuffer(64));
    const sharedResults = await Promise.all([
      client.inspectCarrier(shared),
      client.embedCarrier(shared, sealedV2.value.bytes, { format: "png" }),
      client.embedCarrier(pngRes.value, shared, { format: "png" }),
      client.extractCarrier(shared),
      client.sealDeniable({
        primary: { kind: "note", payload: shared, x25519PublicKeys: [kp.publicKey] },
      }),
    ]);
    for (const r of sharedResults) {
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
        expect(r.error.reason).toBe("SHARED_INPUT");
      }
    }
  });

  it("rejects unsolicited/duplicate policy RPC and strips smuggled compartmentIndex from untrusted worker replies", async () => {
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    // 1. Unsolicited lookup-device-key during inspectEnvelope -> fail-closed WORKER_FAILED
    const inspectJob = client.inspectEnvelope(new Uint8Array(32));
    workers.at(-1)!.sendRaw({
      kind: "lookup-device-key",
      jobId: "bogus",
      policyIdHex: "aa".repeat(16),
    });
    const inspectRes = await inspectJob;
    expect(inspectRes.ok).toBe(false);
    if (!inspectRes.ok) expect(inspectRes.error.reason).toBe("WORKER_FAILED");

    // 2. Compromised worker bypassing claim-policy RPC on GENV v2 is rejected fail-closed (WRK-01)!
    const bypassJob = client.openEnvelope(new Uint8Array(64), {
      type: "password",
      password: "test-password",
    });
    workers.at(-1)!.sendRaw({
      kind: "result",
      op: "openEnvelope",
      result: {
        ok: true,
        value: {
          kind: "note",
          payload: enc.encode("forged"),
          filename: "note.txt",
          mimeType: "text/plain",
          aead: "aes-256-gcm",
          padded: true,
          authenticated: true,
          envelopeVersion: 2,
        },
      },
    });
    const bypassRes = await bypassJob;
    expect(bypassRes.ok).toBe(false);
    if (!bypassRes.ok) expect(bypassRes.error.reason).toBe("WORKER_FAILED");

    // 3. Smuggled compartmentIndex & isDecoy on authorized GENV v2 reply are stripped!
    const openJob = client.openEnvelope(new Uint8Array(64), {
      type: "password",
      password: "test-password",
    });
    const mockWorker = workers.at(-1)!;
    const postedJobId = (mockWorker.posted as { readonly jobId: string }).jobId;
    const policyIdHex = "bb".repeat(16);
    mockWorker.sendRaw({
      kind: "claim-policy",
      jobId: postedJobId,
      policy: {
        policyFlags: 0,
        policyIdHex,
        expiresAtMs: 0,
        maxExtractions: 0,
        isDeviceBound: false,
        expireOnSessionEnd: false,
      },
    });
    await new Promise((r) => setTimeout(r, 0));
    mockWorker.sendRaw({
      kind: "result",
      op: "openEnvelope",
      result: {
        ok: true,
        value: {
          kind: "note",
          payload: enc.encode("clean"),
          filename: "note.txt",
          mimeType: "text/plain",
          aead: "aes-256-gcm",
          padded: true,
          authenticated: true,
          envelopeVersion: 2,
          policy: {
            policyIdHex,
            expiresAtMs: 0,
            maxExtractions: 0,
            usedExtractions: 0,
            remainingExtractions: null,
            isDeviceBound: false,
            expireOnSessionEnd: false,
          },
          compartmentIndex: 1,
          isDecoy: true,
        },
      },
    });
    const openRes = await openJob;
    expect(openRes.ok).toBe(true);
    if (openRes.ok) {
      expect(openRes.value).not.toHaveProperty("compartmentIndex");
      expect(openRes.value).not.toHaveProperty("isDecoy");
      expect(openRes.value.envelopeVersion).toBe(2);
      expect(openRes.value.policy?.policyIdHex).toBe(policyIdHex);
    }
  });

  it("SEC-01: cancelling in-process offline fallback openEnvelope mid-Argon2id settles cleanly without hanging awaitRpc and wipes buffers", async () => {
    const { client } = createRealTestHarness();
    const sealedPw = await client.sealDeniable({
      kdfPreset: "mobile-tor",
      primary: {
        kind: "note",
        payload: enc.encode("Secret cancelled mid-Argon2id in offline fallback"),
        filename: "mid-kdf.txt",
        mimeType: "text/plain",
        password: "mid-argon2-cancel-password",
      },
    });
    expect(sealedPw.ok).toBe(true);
    if (!sealedPw.ok) return;

    // 1. Direct handleCryptoWorkerMessage cancelled mid-Argon2id BEFORE awaitRpc is reached
    const directEvents: CryptoWorkerEvent[] = [];
    const inputCopy = sealedPw.value.bytes.slice();
    let cancelSent = false;
    const directScope: WorkerMessageScope<CryptoWorkerRequest, CryptoWorkerEvent> = {
      onmessage: null,
      postMessage: (msg) => {
        directEvents.push(msg);
        if (msg.kind === "progress" && msg.stage === "kdf" && !cancelSent) {
          cancelSent = true;
          directScope.onmessage!({
            data: { kind: "cancel", jobId: "mid-kdf-job" },
          } as MessageEvent<CryptoWorkerRequest>);
        }
      },
    };
    attachCryptoWorker(directScope);

    const workerPromise = handleCryptoWorkerMessage(
      {
        op: "openEnvelope",
        bytes: inputCopy,
        cred: { type: "password", password: "mid-argon2-cancel-password" },
        jobId: "mid-kdf-job",
      },
      directScope,
    );

    // Must settle cleanly (never hang waiting on an unreachable claim-policy-reply)
    await workerPromise;
    expect(cancelSent).toBe(true);
    // Must NEVER post lookup-device-key or claim-policy after cancel arrived mid-KDF!
    expect(directEvents.some((e) => e.kind === "claim-policy" || e.kind === "lookup-device-key")).toBe(
      false,
    );
    const finalDirect = directEvents.at(-1);
    expect(finalDirect?.kind).toBe("result");
    if (finalDirect?.kind === "result" && finalDirect.op === "openEnvelope") {
      expect(finalDirect.result.ok).toBe(false);
      if (!finalDirect.result.ok) {
        expect(finalDirect.result.error.code).toBe("CANCELLED");
      }
    }
    // Worker finally block MUST have wiped input buffer!
    expect(inputCopy.every((b) => b === 0)).toBe(true);

    // 2. End-to-end offline fallback client abort mid-Argon2id settles CANCELLED, never invokes claimPolicy, and frees slot
    const offlineClient = createWorkerClient({
      allowOfflineStartupFallback: true,
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        queueMicrotask(() => {
          w.onerror?.({ preventDefault() {} } as ErrorEvent);
        });
        return w;
      },
    });

    const ac = new AbortController();
    let claimPolicyCalled = false;
    const abortRes = await offlineClient.openEnvelope(
      sealedPw.value.bytes,
      { type: "password", password: "mid-argon2-cancel-password" },
      {
        signal: ac.signal,
        onProgress: (_pct, stage) => {
          if (stage === "kdf" && !ac.signal.aborted) {
            ac.abort();
          }
        },
        policyHooks: {
          claimPolicy: async (policy) => {
            claimPolicyCalled = true;
            return {
              ok: true,
              summary: {
                policyIdHex: policy.policyIdHex,
                expiresAtMs: policy.expiresAtMs,
                maxExtractions: policy.maxExtractions,
                usedExtractions: 0,
                remainingExtractions: null,
                isDeviceBound: policy.isDeviceBound,
                expireOnSessionEnd: policy.expireOnSessionEnd,
              },
            };
          },
        },
      },
    );
    expect(ac.signal.aborted).toBe(true);
    expect(abortRes.ok).toBe(false);
    if (!abortRes.ok) {
      expect(abortRes.error.code).toBe("CANCELLED");
    }
    // Wait briefly for in-process Argon2id background promise to reach awaitRpc and exit cleanly
    await new Promise((r) => setTimeout(r, 150));
    expect(claimPolicyCalled).toBe(false);

    // Subsequent job on the same offlineClient runs immediately (slot released & no stale cancelled state)
    const nextRes = await offlineClient.inspectEnvelope(sealedPw.value.bytes);
    expect(nextRes.ok).toBe(true);
  }, 15_000);

  it("SEC-02: handleLookupDeviceKeyRpc wipes rawResult.deviceKey on happy, aborted, and malformed paths", async () => {
    const { client } = createRealTestHarness();
    const kp = generateKeyPair();

    const sealed = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Device-bound payload for SEC-02 wipe verification"),
        filename: "sec02.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
        policy: { isDeviceBound: true },
      },
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const reg = sealed.value.deviceKeyRegistrations[0]!;
    expect(reg.deviceKey.some((b) => b !== 0)).toBe(true);

    // 1. Happy path: rawResult.deviceKey returned by resolveDeviceKey MUST be zeroed after snapshot copy!
    const happyReturnedKey = new Uint8Array(reg.deviceKey);
    const happyOpen = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        policyHooks: {
          resolveDeviceKey: () => ({ ok: true, deviceKey: happyReturnedKey }),
        },
      },
    );
    expect(happyOpen.ok).toBe(true);
    if (happyOpen.ok) {
      expect(dec.decode(happyOpen.value.payload)).toBe(
        "Device-bound payload for SEC-02 wipe verification",
      );
    }
    expect(happyReturnedKey.every((b) => b === 0)).toBe(true);

    // 2. Aborted path: AbortSignal fires while resolveDeviceKey is pending -> returned key STILL wiped!
    const ac = new AbortController();
    const abortedReturnedKey = new Uint8Array(reg.deviceKey);
    let releaseAbortedLookup!: () => void;
    const abortedLookupGate = new Promise<void>((r) => {
      releaseAbortedLookup = r;
    });
    const abortedJob = client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        signal: ac.signal,
        policyHooks: {
          resolveDeviceKey: async () => {
            ac.abort();
            await abortedLookupGate;
            return { ok: true, deviceKey: abortedReturnedKey };
          },
        },
      },
    );
    const abortedRes = await abortedJob;
    expect(abortedRes.ok).toBe(false);
    if (!abortedRes.ok) {
      expect(abortedRes.error.code).toBe("CANCELLED");
    }
    releaseAbortedLookup();
    // Allow handleLookupDeviceKeyRpc finally block to execute on next microtasks
    await new Promise((r) => setTimeout(r, 20));
    expect(abortedReturnedKey.every((b) => b === 0)).toBe(true);

    // 3. Malformed length path: wrong-length deviceKey returned by hook -> fails closed & STILL wiped!
    const badLenKey = new Uint8Array(16).fill(0xab);
    const malformedRes = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        policyHooks: {
          resolveDeviceKey: () => ({ ok: true, deviceKey: badLenKey }),
        },
      },
    );
    expect(malformedRes.ok).toBe(false);
    if (!malformedRes.ok) {
      expect(malformedRes.error.code).toBe("STORAGE_UNAVAILABLE");
      expect(malformedRes.error.reason).toBe("POLICY_RECORD_CORRUPTED");
    }
    expect(badLenKey.every((b) => b === 0)).toBe(true);
  });
});

describe("Audit Regression Hardening (HIGH-1, HIGH F15, MEDIUM F5, LOW-3, LOW-5)", () => {
  function makeInMemoryStorage(): StorageLike & { readonly map: Map<string, string>; setCalls: number } {
    const map = new Map<string, string>();
    return {
      map,
      setCalls: 0,
      get length() {
        return map.size;
      },
      getItem(key: string) {
        return map.get(key) ?? null;
      },
      setItem(key: string, value: string) {
        this.setCalls++;
        map.set(key, value);
      },
      removeItem(key: string) {
        map.delete(key);
      },
      key(index: number) {
        return [...map.keys()][index] ?? null;
      },
    };
  }

  it("HIGH F15: builds a single snapshot without double-buffering across ready handshake and offline startup fallback", async () => {
    const kp = generateKeyPair();

    // 1. Online worker with allowOfflineStartupFallback: true waits for `{ kind: "ready" }`
    //    before postMessage and copies caller payload EXACTLY ONCE (no double-buffer).
    const readyWorkers: Array<RealLogicWorkerDouble<CryptoWorkerRequest, CryptoWorkerEvent>> = [];
    const onlineClient = createWorkerClient({
      allowOfflineStartupFallback: true,
      createCryptoWorker: () => {
        const w = new RealLogicWorkerDouble(attachCryptoWorker, { emitReady: true });
        readyWorkers.push(w);
        return w;
      },
    });

    const payloadA = new Uint8Array(2_048);
    for (let i = 0; i < payloadA.length; i++) payloadA[i] = (i * 13 + 7) & 0xff;
    const expectedA = payloadA.slice();

    const setSpyA = vi.spyOn(Uint8Array.prototype, "set");
    const sealPromiseA = onlineClient.sealEnvelope({
      kind: "file",
      payload: payloadA,
      filename: "single-copy.bin",
      mimeType: "application/octet-stream",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });

    // Synchronous post-call invariants: worker has NOT yet received postMessage before `ready`,
    // yet caller payload was already snapshotted ONCE for TOCTOU isolation.
    expect(readyWorkers).toHaveLength(1);
    expect(readyWorkers[0]!.postMessageCount).toBe(0);
    const copiesOfPayloadA = setSpyA.mock.calls.filter((args) => args[0] === payloadA).length;
    expect(copiesOfPayloadA).toBe(1);

    // Mutate caller buffer immediately to prove TOCTOU snapshot isolation.
    payloadA.fill(0xee);
    const sealedA = await sealPromiseA;
    setSpyA.mockRestore();

    expect(sealedA.ok).toBe(true);
    expect(readyWorkers[0]!.postMessageCount).toBe(1);
    if (!sealedA.ok) return;

    const openedA = await onlineClient.openEnvelope(sealedA.value, {
      type: "x25519",
      privateKey: kp.privateKey,
    });
    expect(openedA.ok).toBe(true);
    if (openedA.ok) {
      expect(openedA.value.payload).toEqual(expectedA);
    }

    // 2. Startup `onerror` fallback reuses the SAME single snapshot (still copied ONCE)
    //    and preserves TOCTOU isolation even if caller mutates buffer immediately.
    const fallbackClient = createWorkerClient({
      allowOfflineStartupFallback: true,
      createCryptoWorker: () => {
        const w = new ControlledMockWorker();
        queueMicrotask(() => {
          w.onerror?.({ preventDefault() {} } as ErrorEvent);
        });
        return w;
      },
    });

    const payloadB = new Uint8Array(2_048);
    for (let i = 0; i < payloadB.length; i++) payloadB[i] = (i * 29 + 3) & 0xff;
    const expectedB = payloadB.slice();

    const setSpyB = vi.spyOn(Uint8Array.prototype, "set");
    const sealPromiseB = fallbackClient.sealEnvelope({
      kind: "file",
      payload: payloadB,
      filename: "fallback-single-copy.bin",
      mimeType: "application/octet-stream",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });

    const copiesOfPayloadB = setSpyB.mock.calls.filter((args) => args[0] === payloadB).length;
    expect(copiesOfPayloadB).toBe(1);
    payloadB.fill(0xaa);

    const sealedB = await sealPromiseB;
    setSpyB.mockRestore();

    expect(sealedB.ok).toBe(true);
    if (!sealedB.ok) return;
    const openedB = await onlineClient.openEnvelope(sealedB.value, {
      type: "x25519",
      privateKey: kp.privateKey,
    });
    expect(openedB.ok).toBe(true);
    if (openedB.ok) {
      expect(openedB.value.payload).toEqual(expectedB);
    }
  });

  it("HIGH-1: binds job-scoped AbortSignal to policyHooks.claimPolicy and prevents mid-settle timeout orphaning", async () => {
    const { client } = createRealTestHarness();
    const kp = generateKeyPair();

    // Seal a single-use device-bound GENV v2 envelope.
    const sealed = await client.sealDeniable({
      primary: {
        kind: "note",
        payload: enc.encode("Single-use secret guarded by HIGH-1"),
        filename: "single-use.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
        policy: { isDeviceBound: true, maxExtractions: 1 },
      },
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const reg = sealed.value.deviceKeyRegistrations[0]!;

    // 1. Timeout during hanging claimPolicy aborts the job-scoped AbortSignal passed to claimPolicy.
    let capturedClaimSignal: AbortSignal | undefined;
    const hangingTimeoutRes = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        timeoutMs: 350,
        policyHooks: {
          resolveDeviceKey: () => ({ ok: true, deviceKey: new Uint8Array(reg.deviceKey) }),
          claimPolicy: (_policy, signal) => {
            capturedClaimSignal = signal;
            return new Promise(() => {
              // Intentionally hangs until worker timeout fires
            });
          },
        },
      },
    );
    expect(hangingTimeoutRes.ok).toBe(false);
    if (!hangingTimeoutRes.ok) {
      expect(hangingTimeoutRes.error.code).toBe("RESOURCE_LIMIT");
      expect(hangingTimeoutRes.error.reason).toBe("WORKER_TIMEOUT");
    }
    expect(capturedClaimSignal).toBeDefined();
    expect(capturedClaimSignal?.aborted).toBe(true);

    // 2. Insufficient timeout headroom (< 2 * settleWindow + 50ms = 150ms) before stateful CAS
    //    rejects WORKER_TIMEOUT BEFORE calling claimPolicy (zero storage writes, DWK preserved!).
    const storage = makeInMemoryStorage();
    const policyMgr = new LocalPolicyManager({
      storage,
      eventSource: null,
      nowMs: () => 1_760_000_000_000,
      settleWindowMs: DEFAULT_LEASE_SETTLE_WINDOW_MS,
    });
    expect(
      policyMgr.registerSealedPolicy({
        policyIdHex: reg.policyIdHex,
        expiresAtMs: reg.expiresAtMs,
        maxExtractions: reg.maxExtractions,
        isDeviceBound: true,
        expireOnSessionEnd: reg.expireOnSessionEnd,
        deviceKey: reg.deviceKey,
      }).ok,
    ).toBe(true);

    const hooks = policyMgr.createEnvelopePolicyHooks();
    const writesBeforeLowHeadroom = storage.setCalls;
    const claimSpy = vi.fn(hooks.claimPolicy!);
    const lowHeadroomRes = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        timeoutMs: 100, // < 150ms required CAS settle headroom
        policyHooks: {
          resolveDeviceKey: hooks.resolveDeviceKey,
          claimPolicy: claimSpy,
        },
      },
    );
    expect(lowHeadroomRes.ok).toBe(false);
    if (!lowHeadroomRes.ok) {
      expect(lowHeadroomRes.error.code).toBe("RESOURCE_LIMIT");
      expect(lowHeadroomRes.error.reason).toBe("WORKER_TIMEOUT");
    }
    expect(claimSpy).not.toHaveBeenCalled();
    expect(storage.setCalls).toBe(writesBeforeLowHeadroom);

    // 3. Sufficient headroom (>= 150ms) grants bounded commit grace so minor timer jitter during
    //    the irreversible CAS settle does NOT spuriously timeout and orphan the single extraction!
    const graceMgr = new LocalPolicyManager({
      storage,
      eventSource: null,
      nowMs: () => 1_760_000_000_000,
      settleWindowMs: DEFAULT_LEASE_SETTLE_WINDOW_MS,
      sleep: async () => {
        await new Promise<void>((resolve) => {
          setTimeout(resolve, 360);
        });
      },
    });
    const graceHooks = graceMgr.createEnvelopePolicyHooks();
    const graceOpen = await client.openEnvelope(
      sealed.value.bytes,
      { type: "x25519", privateKey: kp.privateKey },
      {
        timeoutMs: 350, // >= 150ms headroom (< 450ms grace); 360ms settle completes inside bounded commit grace!
        policyHooks: graceHooks,
      },
    );
    expect(graceOpen.ok).toBe(true);
    if (graceOpen.ok) {
      expect(dec.decode(graceOpen.value.payload)).toBe("Single-use secret guarded by HIGH-1");
      expect(graceOpen.value.policy?.usedExtractions).toBe(1);
      expect(graceOpen.value.policy?.remainingExtractions).toBe(0);
    }
  }, 15_000);

  it("MEDIUM F5: rejects SharedArrayBuffer ancillaryChunks pre-worker, snapshots & wipes valid chunks, and preserves malformed carrier options", async () => {
    const { client, stegoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();
    const png = makeCarrierPng(64, 64);

    const sealed = await client.sealEnvelope({
      kind: "note",
      payload: enc.encode("Ancillary chunk isolation test"),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    // 1. SAB-backed ancillaryChunks[0].data rejected BEFORE spawning any worker!
    const sharedChunkData = new Uint8Array(new SharedArrayBuffer(4)).fill(0x01);
    const sabRes = await client.embedInPng(png, sealed.value, {
      lsbDepth: 1,
      placement: "standard",
      ancillaryChunks: [{ type: "sRGB", data: sharedChunkData }],
    });
    expect(sabRes.ok).toBe(false);
    if (!sabRes.ok) {
      expect(sabRes.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(sabRes.error.reason).toBe("SHARED_INPUT");
    }
    expect(stegoWorkers).toHaveLength(0);

    // 1b. MEDIUM-3: raw SharedArrayBuffer, SAB-backed DataView, and SAB-backed Int32Array all reject
    //     pre-worker with SHARED_INPUT; plain ArrayBuffer-backed DataView and other non-Uint8Array
    //     values reject pre-worker with NOT_BYTES (NOT SHARED_INPUT) without entering postMessage.
    const sabBackingVariants: readonly unknown[] = [
      new SharedArrayBuffer(4),
      new DataView(new SharedArrayBuffer(4)),
      new Int32Array(new SharedArrayBuffer(4)),
    ];
    for (const badShared of sabBackingVariants) {
      const res = await client.embedInPng(png, sealed.value, {
        lsbDepth: 1,
        placement: "standard",
        ancillaryChunks: [{ type: "sRGB", data: badShared as Uint8Array }],
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("UNSUPPORTED_FORMAT");
        expect(res.error.reason).toBe("SHARED_INPUT");
      }
    }
    const plainNonUint8Variants: readonly unknown[] = [
      new DataView(new ArrayBuffer(4)),
      new Int32Array(new ArrayBuffer(4)),
      new ArrayBuffer(4),
      "not-bytes",
      null,
      undefined,
    ];
    for (const nonBytes of plainNonUint8Variants) {
      const res = await client.embedInPng(png, sealed.value, {
        lsbDepth: 1,
        placement: "standard",
        ancillaryChunks: [{ type: "sRGB", data: nonBytes as Uint8Array }],
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("UNSUPPORTED_FORMAT");
        expect(res.error.reason).toBe("NOT_BYTES");
      }
    }
    expect(stegoWorkers).toHaveLength(0);

    // 2. Valid ancillaryChunks (sRGB = 1 byte) snapshots cleanly, leaves caller buffer untouched,
    //    and wipes worker-side chunk data buffer in `finally`.
    const srgbData = new Uint8Array([0x01]);
    const validRes = await client.embedInPng(png, sealed.value, {
      lsbDepth: 1,
      placement: "standard",
      ancillaryChunks: [{ type: "sRGB", data: srgbData }],
    });
    expect(validRes.ok).toBe(true);
    expect(srgbData[0]).toBe(0x01); // Caller buffer preserved!
    expect(stegoWorkers).toHaveLength(1);
    const embedReq = stegoWorkers[0]!.lastReceivedRequest;
    expect(embedReq?.op).toBe("embedInPng");
    if (embedReq?.op === "embedInPng") {
      expect(embedReq.embedOpts?.ancillaryChunks?.[0]?.data).toEqual(new Uint8Array([0x00]));
    }

    // 3. cloneCarrierExportOptions preserves malformed shapes so core validators fail closed!
    const malformedOptionsCases = [
      { format: "png", transform: null },
      { format: "png", metadataPlan: "invalid-plan" },
      { format: "png", metadataPlan: [] },
      { format: "png", transform: { crop: null } },
      { format: "png", metadataPlan: { mode: "user-only", userFields: "bad" } },
    ] as unknown as Array<Parameters<typeof client.embedCarrier>[2]>;

    for (const badOpts of malformedOptionsCases) {
      const res = await client.embedCarrier(png, sealed.value, badOpts);
      expect(res.ok, `Expected fail-closed rejection for ${JSON.stringify(badOpts)}`).toBe(false);
    }
  });

  it("LOW-5: sealEnvelope rejects payloads exceeding DEFAULT_MAX_PAYLOAD_BYTES (64 MiB) before copying or spawning a worker", async () => {
    const { client, cryptoWorkers } = createRealTestHarness();
    const kp = generateKeyPair();
    const oversizedPayload = new Uint8Array(DEFAULT_MAX_PAYLOAD_BYTES + 1);

    const setSpy = vi.spyOn(Uint8Array.prototype, "set");
    const res = await client.sealEnvelope({
      kind: "file",
      payload: oversizedPayload,
      filename: "too-big.bin",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    const copies = setSpy.mock.calls.filter((args) => args[0] === oversizedPayload).length;
    setSpy.mockRestore();

    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("RESOURCE_LIMIT");
      expect(res.error.reason).toBe("PAYLOAD_KIND_LIMIT_EXCEEDED");
    }
    expect(copies).toBe(0);
    expect(cryptoWorkers).toHaveLength(0);
  });

  it("LOW-3: validateCarrierInspectionReply handles optional hasStandardStegoHeader, directPathEligible, and eligibleUnits strictly", async () => {
    const workers: ControlledMockWorker[] = [];
    const client = createWorkerClient({
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        workers.push(w);
        return w;
      },
    });

    const baseInspection = {
      format: "png",
      width: 64,
      height: 64,
      fileBytes: 1234,
      hasAlpha: true,
      bitDepth: 8,
      colorSummary: "RGBA 8-bit",
      capacityBytes: { primary: 1500, extended: 3000 },
      metadataSummary: [],
    };

    // 1. Backwards-compatible reply without optional fields succeeds.
    const job1 = client.inspectCarrier(makeCarrierPng(16, 16));
    workers.at(-1)!.sendRaw({
      kind: "result",
      op: "inspectCarrier",
      result: { ok: true, value: baseInspection },
    });
    const r1 = await job1;
    expect(r1.ok).toBe(true);

    // 2. Reply with valid optional fields preserves them cleanly.
    const job2 = client.inspectCarrier(makeCarrierPng(16, 16));
    workers.at(-1)!.sendRaw({
      kind: "result",
      op: "inspectCarrier",
      result: {
        ok: true,
        value: {
          ...baseInspection,
          hasStandardStegoHeader: true,
          directPathEligible: true,
          eligibleUnits: 4096,
          smuggledField: "must-be-dropped",
        },
      },
    });
    const r2 = await job2;
    expect(r2.ok).toBe(true);
    if (r2.ok) {
      const val = r2.value as unknown as Record<string, unknown>;
      expect(val["hasStandardStegoHeader"]).toBe(true);
      expect(val["directPathEligible"]).toBe(true);
      expect(val["eligibleUnits"]).toBe(4096);
      expect(val["smuggledField"]).toBeUndefined();
    }

    // 3. Invalid optional field types fail closed with WORKER_FAILED.
    const invalidVariants = [
      { ...baseInspection, hasStandardStegoHeader: "true" },
      { ...baseInspection, directPathEligible: 1 },
      { ...baseInspection, eligibleUnits: -1 },
      { ...baseInspection, eligibleUnits: 12.5 },
    ];
    for (const badReply of invalidVariants) {
      const badJob = client.inspectCarrier(makeCarrierPng(16, 16));
      workers.at(-1)!.sendRaw({
        kind: "result",
        op: "inspectCarrier",
        result: { ok: true, value: badReply },
      });
      const badRes = await badJob;
      expect(badRes.ok).toBe(false);
      if (!badRes.ok) {
        expect(badRes.error.reason).toBe("WORKER_FAILED");
      }
    }
  });

  it("protocol STATIC_REASON_MESSAGES maps all newly added safe reason codes without leaking private text", async () => {
    const newReasons: ReadonlyArray<readonly [string, string]> = [
      ["INVALID_KEY", "IDENTICAL_COMPARTMENT_PASSWORDS"],
      ["INVALID_KEY", "DUPLICATE_X25519_PUBLIC_KEY"],
      ["MALFORMED_ENVELOPE", "EXPIRY_TIMESTAMP_IN_PAST"],
      ["MALFORMED_ENVELOPE", "INVALID_CUSTOM_DURATION"],
      ["MALFORMED_ENVELOPE", "CONFLICTING_EXPIRATION_TIME"],
      ["MALFORMED_PAYLOAD", "DUPLICATE_ARCHIVE_FILENAME"],
      ["RESOURCE_LIMIT", "ARCHIVE_FILE_COUNT_EXCEEDED"],
      ["RESOURCE_LIMIT", "ARCHIVE_SIZE_LIMIT_EXCEEDED"],
    ];

    for (const [code, reason] of newReasons) {
      const genericFallback = sanitizeWorkerError({
        code,
        reason: "UNMAPPED_SYNTHETIC_REASON",
        message: "private secret canary",
      });
      const specific = sanitizeWorkerError({
        code,
        reason,
        message: "private secret canary",
      });
      expect(specific.code).toBe(code);
      expect(specific.reason).toBe(reason);
      expect(specific.message).not.toBe(genericFallback.message);
      expect(specific.message.toLowerCase()).not.toContain("canary");
      expect(specific.message.toLowerCase()).not.toContain("secret");
    }

    // Verify client forwards 90_000ms maxDurationMs matching protocol.ts, and stego-worker
    // handles 90_000ms without throwing (note: underlying PNG codec cap is lifted in Worker 2).
    const mockStegoWorkers: ControlledMockWorker[] = [];
    const mockClient = createWorkerClient({
      createStegoWorker: () => {
        const w = new ControlledMockWorker();
        mockStegoWorkers.push(w);
        return w;
      },
    });
    const png = makeCarrierPng(16, 16);
    const embed90sJob = mockClient.embedInPng(png, new Uint8Array(64), undefined, {
      timeoutMs: PNG_EMBED_MAX_TIMEOUT_MS,
    });
    const posted90s = mockStegoWorkers[0]!.posted as { readonly maxDurationMs?: number };
    expect(posted90s.maxDurationMs).toBe(90_000);
    mockStegoWorkers[0]!.sendRaw({
      kind: "result",
      op: "embedInPng",
      result: { ok: false, error: { code: "MALFORMED_ENVELOPE", reason: "TEST_DONE", message: "done" } },
    });
    await embed90sJob;

    const events: StegoWorkerEvent[] = [];
    handleStegoWorkerMessage(
      {
        op: "inspectPngCarrier",
        pngBytes: new Uint8Array([0x00, 0x01, 0x02]),
        maxDurationMs: PNG_EMBED_MAX_TIMEOUT_MS,
      },
      { onmessage: null, postMessage: (msg) => events.push(msg) },
    );
    const resEv = events.find((e) => e.kind === "result");
    expect(resEv?.kind).toBe("result");
    if (resEv?.kind === "result") {
      expect(resEv.result.ok).toBe(false);
      if (!resEv.result.ok) {
        expect(resEv.result.error.code).toBe("MALFORMED_CARRIER");
      }
    }
  });
});

