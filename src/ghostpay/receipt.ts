/**
 * GhostPay SignedReceipt v1 closed 10-field validation, Keccak-256 domain-separated
 * digest, low-s secp256k1 signature verification, byte-exact inspection, and
 * receipt-to-invoice cryptographic binding helper (docs/GHOSTPAY_INTEROP.md §5).
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

import { err, isSharedBuffer, isUint8Array, ok, type Result } from "../shared/index.js";
import {
  bytesToHex,
  classifyUnlockedTrust,
  hexToBytes,
  invoiceDigestHex,
  isValidCompressedSecp256k1Hex,
  MAX_UINT256,
  validatePinnedSigner,
  type GhostPayUnlockedInspection,
  type Invoice,
} from "./invoice.js";
import {
  canonicalize,
  decodeStrictUtf8NoBom,
  isPlainObject,
  parseStrictJson,
  type JsonObject,
} from "./json.js";
import { findChain, findToken, formatTokenMinorUnits } from "./registry.js";

export const MAX_RECEIPT_JSON_BYTES = 65_536;

const utf8Encoder = new TextEncoder();
const RECEIPT_SIGN_DOMAIN_BYTES = utf8Encoder.encode("GhostPay/receipt/v1\n");

const HEX32_RE = /^0x[0-9a-f]{64}$/;
const HEX20_RE = /^0x[0-9a-f]{40}$/;
const POSITIVE_UINT256_RE = /^[1-9][0-9]{0,77}$/;
const SIG_HEX_RE = /^[0-9a-f]{128}$/;

const RECEIPT_REQUIRED_KEYS = [
  "version",
  "invoiceDigest",
  "chainId",
  "txHash",
  "stealthAddress",
  "asset",
  "amountMinorUnits",
  "issuedAt",
  "signerPublicKey",
  "signature",
] as const;

export interface ReceiptPayload {
  readonly version: 1;
  readonly invoiceDigest: string;
  readonly chainId: number;
  readonly txHash: string;
  readonly stealthAddress: string;
  readonly asset: string;
  readonly amountMinorUnits: string;
  readonly issuedAt: number;
  readonly signerPublicKey: string;
}

export interface SignedReceipt extends ReceiptPayload {
  readonly signature: string;
}

export interface ReceiptInspectOptions {
  readonly pinnedSigner?: string;
}

export interface ReceiptInvoiceBindingResult {
  readonly bound: boolean;
  readonly digestMatches: boolean;
  readonly chainMatches: boolean;
  readonly assetMatches: boolean;
  readonly signerMatches: boolean;
  readonly amountMatches: boolean;
  readonly mismatches: readonly string[];
}

function hasExactReceiptKeys(obj: JsonObject): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== RECEIPT_REQUIRED_KEYS.length) return false;
  for (const key of RECEIPT_REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) return false;
  }
  return true;
}

/**
 * Validate a closed 10-field GhostPay SignedReceipt v1 object.
 */
export function validateSignedReceipt(raw: unknown): Result<SignedReceipt> {
  if (!isPlainObject(raw)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_RECEIPT", "GhostPay receipt must be a JSON object.");
  }
  if (!hasExactReceiptKeys(raw)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_RECEIPT_KEYS",
      "GhostPay SignedReceipt must contain exactly the 10 canonical v1 fields.",
    );
  }

  const version = raw["version"];
  if (version !== 1) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_RECEIPT_VERSION", "GhostPay SignedReceipt version must be 1.");
  }

  const invDigest = raw["invoiceDigest"];
  if (typeof invDigest !== "string" || !HEX32_RE.test(invDigest)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_INVOICE_DIGEST",
      "GhostPay receipt invoiceDigest must be a 0x-prefixed 64-char lowercase hex string.",
    );
  }

  const chainId = raw["chainId"];
  if (typeof chainId !== "number" || !Number.isSafeInteger(chainId) || chainId <= 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_CHAIN_ID", "GhostPay receipt chainId must be a positive integer.");
  }

  const txHash = raw["txHash"];
  if (typeof txHash !== "string" || !HEX32_RE.test(txHash)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_TX_HASH",
      "GhostPay receipt txHash must be a 0x-prefixed 64-char lowercase hex string.",
    );
  }

  const stealthAddress = raw["stealthAddress"];
  if (typeof stealthAddress !== "string" || !HEX20_RE.test(stealthAddress)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_STEALTH_ADDRESS",
      "GhostPay receipt stealthAddress must be a 0x-prefixed 40-char lowercase hex address.",
    );
  }

  const asset = raw["asset"];
  if (typeof asset !== "string" || (asset !== "native" && !HEX20_RE.test(asset))) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_ASSET",
      "GhostPay receipt asset must be 'native' or a 0x-prefixed 40-char lowercase hex address.",
    );
  }

  const amountMinorUnits = raw["amountMinorUnits"];
  if (
    typeof amountMinorUnits !== "string" ||
    !POSITIVE_UINT256_RE.test(amountMinorUnits) ||
    BigInt(amountMinorUnits) > MAX_UINT256
  ) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_AMOUNT",
      "GhostPay receipt amountMinorUnits must be a positive uint256 decimal string.",
    );
  }

  const issuedAt = raw["issuedAt"];
  if (typeof issuedAt !== "number" || !Number.isSafeInteger(issuedAt) || issuedAt <= 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ISSUED_AT", "GhostPay receipt issuedAt must be a positive integer.");
  }

  const signerPublicKey = raw["signerPublicKey"];
  if (typeof signerPublicKey !== "string" || !isValidCompressedSecp256k1Hex(signerPublicKey)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_SIGNER",
      "GhostPay receipt signerPublicKey must be a valid lowercase 66-hex compressed secp256k1 point.",
    );
  }

  const signature = raw["signature"];
  if (typeof signature !== "string" || !SIG_HEX_RE.test(signature)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_SIGNATURE_FORMAT",
      "GhostPay receipt signature must be 128 lowercase hex characters.",
    );
  }

  return ok({
    version: 1,
    invoiceDigest: invDigest,
    chainId,
    txHash,
    stealthAddress,
    asset,
    amountMinorUnits,
    issuedAt,
    signerPublicKey,
    signature,
  });
}

/**
 * Compute domain-separated Keccak-256 digest over the 9 payload fields (excluding signature):
 * keccak_256(UTF8("GhostPay/receipt/v1\n") || UTF8(canonicalize(receiptPayload))).
 */
export function receiptDigest(payload: ReceiptPayload): Uint8Array {
  const cleanPayload: ReceiptPayload = {
    version: payload.version,
    invoiceDigest: payload.invoiceDigest,
    chainId: payload.chainId,
    txHash: payload.txHash,
    stealthAddress: payload.stealthAddress,
    asset: payload.asset,
    amountMinorUnits: payload.amountMinorUnits,
    issuedAt: payload.issuedAt,
    signerPublicKey: payload.signerPublicKey,
  };
  const canonicalBytes = utf8Encoder.encode(canonicalize(cleanPayload));
  const combined = new Uint8Array(RECEIPT_SIGN_DOMAIN_BYTES.length + canonicalBytes.length);
  combined.set(RECEIPT_SIGN_DOMAIN_BYTES, 0);
  combined.set(canonicalBytes, RECEIPT_SIGN_DOMAIN_BYTES.length);
  return keccak_256(combined);
}

export function receiptDigestHex(payload: ReceiptPayload): string {
  return `0x${bytesToHex(receiptDigest(payload))}`;
}

/**
 * Verify a 64-byte compact low-s secp256k1 ECDSA signature over a SignedReceipt v1.
 */
export function verifyReceiptSignature(receipt: SignedReceipt): boolean {
  if (typeof receipt.signature !== "string" || !SIG_HEX_RE.test(receipt.signature)) {
    return false;
  }
  if (!isValidCompressedSecp256k1Hex(receipt.signerPublicKey)) {
    return false;
  }
  try {
    const digest = receiptDigest(receipt);
    const sigBytes = hexToBytes(receipt.signature);
    const pubBytes = hexToBytes(receipt.signerPublicKey);
    return secp256k1.verify(sigBytes, digest, pubBytes, {
      prehash: false,
      lowS: true,
      format: "compact",
    });
  } catch {
    return false;
  }
}

/**
 * Parse, validate, and locally verify a GhostPay SignedReceipt v1 JSON artifact
 * while preserving exact original UTF-8 bytes.
 */
export function inspectGhostPayReceipt(
  bytes: Uint8Array,
  opts?: ReceiptInspectOptions,
): Result<GhostPayUnlockedInspection> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "Receipt input must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "Receipt file is empty.");
  }
  if (bytes.byteLength > MAX_RECEIPT_JSON_BYTES) {
    return err("RESOURCE_LIMIT", "RECEIPT_TOO_LARGE", "GhostPay receipt exceeds the 64 KiB limit.");
  }

  let normalizedPin: string | undefined;
  if (opts?.pinnedSigner !== undefined && opts.pinnedSigner !== "") {
    const pinRes = validatePinnedSigner(opts.pinnedSigner);
    if (!pinRes.ok) return pinRes;
    normalizedPin = pinRes.value;
  }

  const rawCopy = new Uint8Array(bytes);
  const decoded = decodeStrictUtf8NoBom(rawCopy, MAX_RECEIPT_JSON_BYTES);
  if (!decoded.ok) return decoded;
  const parsed = parseStrictJson(decoded.value);
  if (!parsed.ok) return parsed;
  const receiptRes = validateSignedReceipt(parsed.value);
  if (!receiptRes.ok) return receiptRes;

  const receipt = receiptRes.value;
  const sigValid = verifyReceiptSignature(receipt);
  const trustStatus = classifyUnlockedTrust(sigValid, receipt.signerPublicKey, normalizedPin);

  const chain = findChain(receipt.chainId);
  const chainRecognized = chain !== undefined;
  const chainName = chain ? chain.name : `Unrecognized Chain (${receipt.chainId})`;
  const isTestnet = chain ? chain.testnet : false;

  let assetSymbol: string;
  let assetAddress: string;
  let assetRecognized: boolean;
  let assetDecimals: number | undefined;

  if (receipt.asset === "native") {
    assetAddress = "native";
    if (chain) {
      assetSymbol = chain.nativeSymbol;
      assetRecognized = true;
      assetDecimals = chain.nativeDecimals;
    } else {
      assetSymbol = "UNRECOGNIZED";
      assetRecognized = false;
    }
  } else {
    assetAddress = receipt.asset;
    const tokenInfo = findToken(receipt.chainId, receipt.asset);
    if (tokenInfo) {
      assetSymbol = tokenInfo.symbol;
      assetRecognized = true;
      assetDecimals = tokenInfo.decimals;
    } else {
      assetSymbol = "UNRECOGNIZED";
      assetRecognized = false;
    }
  }

  const formattedAmount =
    assetRecognized && assetDecimals !== undefined
      ? `${formatTokenMinorUnits(receipt.amountMinorUnits, assetDecimals)} ${assetSymbol}`
      : undefined;

  return ok({
    artifactType: "signed-receipt",
    trustStatus,
    chainId: receipt.chainId,
    chainName,
    chainRecognized,
    isTestnet,
    assetSymbol,
    assetAddress,
    assetRecognized,
    amountMinorUnits: receipt.amountMinorUnits,
    ...(formattedAmount !== undefined ? { formattedAmount } : {}),
    recipientAddress: receipt.stealthAddress,
    signerPublicKey: receipt.signerPublicKey,
    invoiceDigest: receipt.invoiceDigest,
    txHash: receipt.txHash,
    rawCanonicalBytes: rawCopy,
  });
}

/**
 * Verify cryptographic and semantic binding between a validated SignedReceipt
 * and a validated Invoice.
 */
export function bindReceiptToInvoice(
  receipt: SignedReceipt,
  invoice: Invoice,
): ReceiptInvoiceBindingResult {
  const expectedDigest = invoiceDigestHex(invoice);
  const digestMatches = receipt.invoiceDigest === expectedDigest;
  const chainMatches = receipt.chainId === invoice.chainId;
  const assetMatches = receipt.asset === invoice.token;
  const signerMatches = receipt.signerPublicKey === invoice.signer;
  const amountMatches =
    invoice.amountPolicy.mode === "fixed_token"
      ? receipt.amountMinorUnits === invoice.amountPolicy.tokenAmount
      : true;

  const mismatches: string[] = [];
  if (!digestMatches) mismatches.push("invoiceDigest");
  if (!chainMatches) mismatches.push("chainId");
  if (!assetMatches) mismatches.push("asset");
  if (!signerMatches) mismatches.push("signerPublicKey");
  if (!amountMatches) mismatches.push("amountMinorUnits");

  return {
    bound: mismatches.length === 0,
    digestMatches,
    chainMatches,
    assetMatches,
    signerMatches,
    amountMatches,
    mismatches,
  };
}
