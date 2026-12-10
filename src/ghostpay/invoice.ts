/**
 * GhostPay payment request file (ghostpay-request.gpr.json), #gpi=v1. envelope
 * (none / A256GCM / A256GCM-PW), Invoice v1/v2 closed schema validation, S3-12
 * text hygiene, and local low-s secp256k1 signature verification.
 *
 * Strictly data-only and verify-only: never signs, accesses wallets, or makes
 * network/storage calls.
 */

import { gcm } from "@noble/ciphers/aes.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

import {
  err,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import { decodeBase64Url } from "./base64url.js";
import {
  canonicalize,
  decodeStrictUtf8NoBom,
  isPlainObject,
  parseStrictCanonicalJsonBytes,
  parseStrictJson,
  type JsonObject,
} from "./json.js";
import { findChain, findToken, formatFiatDisplay, formatTokenMinorUnits } from "./registry.js";

export const MAX_PAYMENT_REQUEST_FILE_BYTES = 24_576;
export const MAX_GPI_DECODED_BYTES = 16_384;
export const MAX_GPI_ENCODED_CHARS = Math.ceil((MAX_GPI_DECODED_BYTES * 4) / 3); // 21,846
export const GPI_FRAGMENT_PREFIX = "#gpi=v1.";
export const MAX_INVOICE_TIME = 253_402_300_799;
export const MAX_LINE_ITEMS = 50;
export const MAX_DESCRIPTION_LENGTH = 200;
export const MAX_MEMO_LENGTH = 500;
export const MAX_UINT256 = (1n << 256n) - 1n;

export const ALLOWED_SCRYPT_N: ReadonlySet<number> = new Set([32_768, 65_536, 131_072]);
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;

/**
 * GhostPay S3-12 forbidden character sets:
 * BiDi controls, zero-width / invisible / line separators, Unicode tag chars,
 * and C0/C1 controls (with U+000A permitted in memo only).
 */
export const FORBIDDEN_RE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

export const FORBIDDEN_EXCEPT_LF_RE =
  /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

const utf8Encoder = new TextEncoder();
const INVOICE_SIGN_DOMAIN_BYTES = utf8Encoder.encode("GhostPay.Invoice.v1\0");
const GPI_GCM_AAD_PREFIX_BYTES = utf8Encoder.encode("GPI1");
const GPI_PW_AAD_PREFIX_BYTES = utf8Encoder.encode("GPI1-PW\0");

const META_ADDRESS_RE = /^st:eth:0x([0-9a-f]{132})$/;
const COMPRESSED_PUBKEY_LOWER_RE = /^(?:02|03)[0-9a-f]{64}$/;
const COMPRESSED_PUBKEY_ANYCASE_RE = /^(?:02|03)[0-9a-fA-F]{64}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const MINOR_UNITS_RE = /^(?:0|[1-9][0-9]{0,29})$/;
const ERC20_ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const POSITIVE_UINT256_RE = /^[1-9][0-9]{0,77}$/;
const NON_NEG_UINT256_RE = /^(?:0|[1-9][0-9]{0,77})$/;
const QUOTE_SOURCE_RE = /^[a-z0-9][a-z0-9._:-]{0,63}$/;
const QUANTITY_RE = /^[1-9][0-9]{0,8}$/;
const SIG_HEX_RE = /^[0-9a-f]{128}$/;
const AES_KEY_HEX_RE = /^[0-9a-f]{64}$/;
const AES_NONCE_HEX_RE = /^[0-9a-f]{24}$/;
const HEX_LOWER_RE = /^[0-9a-f]+$/;

export type GhostPayTrustStatus =
  | "invalid-signature"
  | "valid-signature-unpinned"
  | "trusted-pinned-signer"
  | "encrypted-passphrase-locked";

export interface GhostPayLockedInspection {
  readonly artifactType: "payment-request";
  readonly trustStatus: "encrypted-passphrase-locked";
  readonly claimedChainId: number;
  readonly claimedChainName: string;
  readonly chainRecognized: boolean;
  readonly isTestnet: boolean;
  readonly claimedSignerPublicKey: string;
  readonly kdf: { readonly N: number; readonly r: number; readonly p: number };
  readonly rawCanonicalBytes: Uint8Array;
}

export interface GhostPayUnlockedInspection {
  readonly artifactType: "payment-request" | "signed-receipt";
  readonly trustStatus: "invalid-signature" | "valid-signature-unpinned" | "trusted-pinned-signer";
  readonly chainId: number;
  readonly chainName: string;
  readonly chainRecognized: boolean;
  readonly isTestnet: boolean;
  readonly assetSymbol: string;
  readonly assetAddress: string;
  readonly assetRecognized: boolean;
  readonly amountMinorUnits?: string;
  readonly formattedAmount?: string;
  readonly fiatDisplay?: string;
  readonly recipientAddress: string;
  readonly signerPublicKey: string;
  readonly invoiceDigest?: string;
  readonly txHash?: string;
  readonly expiresAt?: number;
  readonly isExpired?: boolean;
  readonly memo?: string;
  readonly lineItemCount?: number;
  readonly rawCanonicalBytes: Uint8Array;
}

export type GhostPayInspection = GhostPayLockedInspection | GhostPayUnlockedInspection;

export interface InvoiceFiat {
  readonly currency: string;
  readonly minorUnits: string;
}

export type InvoiceAmountPolicy =
  | { readonly mode: "fiat_quote" }
  | { readonly mode: "fixed_token"; readonly tokenAmount: string };

export interface InvoiceQuote {
  readonly source: string;
  readonly timestamp: number;
  readonly expiresAt: number;
  readonly maxSlippageBps: number;
}

export interface InvoiceLineItem {
  readonly description: string;
  readonly quantity: string;
  readonly unitMinorUnits: string;
}

export interface InvoiceTax {
  readonly rateBps: number;
  readonly minorUnits: string;
}

export interface InvoiceBufferPolicy {
  readonly accepted: boolean;
  readonly minWei: string;
  readonly maxWei: string;
  readonly refund: "none";
}

export interface InvoiceBase {
  readonly chainId: number;
  readonly schemeId: 1;
  readonly metaAddress: string;
  readonly nonce: string;
  readonly fiat: InvoiceFiat;
  readonly token: string;
  readonly amountPolicy: InvoiceAmountPolicy;
  readonly quote: InvoiceQuote;
  readonly expiresAt: number;
  readonly lineItems: readonly InvoiceLineItem[];
  readonly tax: InvoiceTax;
  readonly feePolicy: "payer_pays" | "seller_pays";
  readonly memo?: string;
  readonly signer: string;
}

export interface InvoiceV1 extends InvoiceBase {
  readonly v: 1;
}

export interface InvoiceV2 extends InvoiceBase {
  readonly v: 2;
  readonly bufferPolicy: InvoiceBufferPolicy;
}

export type Invoice = InvoiceV1 | InvoiceV2;

export interface InvoicePrivatePart {
  readonly lineItems: readonly InvoiceLineItem[];
  readonly memo?: string;
}

export interface ParsedPaymentRequestFile {
  readonly format: "ghostpay-payment-request";
  readonly version: 1;
  readonly fragment: string;
  readonly rawCanonicalBytes: Uint8Array;
}

export interface GhostPayInspectOptions {
  readonly pinnedSigner?: string;
  readonly passphrase?: string;
  readonly nowSec?: number;
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: number) => void;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new RangeError("Hex string must have even length.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      throw new RangeError("Invalid hex digit.");
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function isValidCompressedSecp256k1Hex(hex: string): boolean {
  if (typeof hex !== "string" || !COMPRESSED_PUBKEY_LOWER_RE.test(hex)) {
    return false;
  }
  try {
    const pt = secp256k1.Point.fromHex(hex);
    pt.assertValidity();
    return !pt.is0();
  } catch {
    return false;
  }
}

/**
 * Validate an optional out-of-band pinned signer key (66 hex chars, no 0x prefix,
 * case-insensitive, valid compressed secp256k1 point). Returns lowercase hex.
 */
export function validatePinnedSigner(pinnedSigner: string): Result<string> {
  if (typeof pinnedSigner !== "string" || !COMPRESSED_PUBKEY_ANYCASE_RE.test(pinnedSigner)) {
    return err(
      "INVALID_KEY",
      "INVALID_PINNED_SIGNER",
      "Pinned signer key must be 66 hex characters (compressed secp256k1 public key without 0x prefix).",
    );
  }
  const normalized = pinnedSigner.toLowerCase();
  if (!isValidCompressedSecp256k1Hex(normalized)) {
    return err(
      "INVALID_KEY",
      "INVALID_PINNED_SIGNER_POINT",
      "Pinned signer key is not a valid compressed secp256k1 curve point.",
    );
  }
  return ok(normalized);
}

/**
 * Classify unlocked signature trust status per docs/GHOSTPAY_INTEROP.md §6.
 */
export function classifyUnlockedTrust(
  signatureValid: boolean,
  signerPublicKey: string,
  normalizedPin?: string,
): "invalid-signature" | "valid-signature-unpinned" | "trusted-pinned-signer" {
  if (!signatureValid) return "invalid-signature";
  if (normalizedPin !== undefined && normalizedPin === signerPublicKey) {
    return "trusted-pinned-signer";
  }
  return "valid-signature-unpinned";
}

function hasExactKeys(obj: JsonObject, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(obj);
  const reqSet = new Set(required);
  const allowedSet = new Set([...required, ...optional]);
  for (const key of keys) {
    if (!allowedSet.has(key)) return false;
  }
  for (const req of reqSet) {
    if (!Object.prototype.hasOwnProperty.call(obj, req)) return false;
  }
  return true;
}

function isSafeIntInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}

/**
 * Validate S3-12 free-text fields (description, memo) without echoing offending text.
 */
export function validateSafeText(
  value: unknown,
  maxCodePoints: number,
  allowLf: boolean,
  fieldLabel: string,
): Result<string> {
  if (typeof value !== "string") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_TEXT_TYPE", `GhostPay ${fieldLabel} must be a string.`);
  }
  if (hasLoneSurrogate(value)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "LONE_SURROGATE",
      `GhostPay ${fieldLabel} contains an unpaired UTF-16 surrogate.`,
    );
  }
  if (value !== value.normalize("NFC")) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "NON_NFC_TEXT",
      `GhostPay ${fieldLabel} must be in Unicode NFC normalization form.`,
    );
  }
  let codePoints = 0;
  for (const _cp of value) {
    codePoints++;
    if (codePoints > maxCodePoints) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "TEXT_TOO_LONG",
        `GhostPay ${fieldLabel} exceeds the maximum allowed character length.`,
      );
    }
  }
  if (codePoints === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_TEXT", `GhostPay ${fieldLabel} must not be empty.`);
  }
  const re = allowLf ? FORBIDDEN_EXCEPT_LF_RE : FORBIDDEN_RE;
  if (re.test(value)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "FORBIDDEN_TEXT_CHAR",
      `GhostPay ${fieldLabel} contains forbidden control, BiDi, or invisible characters.`,
    );
  }
  return ok(value);
}

function validateLineItems(raw: unknown): Result<readonly InvoiceLineItem[]> {
  if (!Array.isArray(raw) || raw.length > MAX_LINE_ITEMS) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_LINE_ITEMS",
      "GhostPay invoice lineItems must be an array of at most 50 items.",
    );
  }
  const items: InvoiceLineItem[] = [];
  for (let i = 0; i < raw.length; i++) {
    const entry: unknown = raw[i];
    if (!isPlainObject(entry) || !hasExactKeys(entry, ["description", "quantity", "unitMinorUnits"])) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_LINE_ITEM",
        "GhostPay invoice line item has invalid structure or unexpected fields.",
      );
    }
    const desc = validateSafeText(entry["description"], MAX_DESCRIPTION_LENGTH, false, "line item description");
    if (!desc.ok) return desc;
    const quantity = entry["quantity"];
    if (typeof quantity !== "string" || !QUANTITY_RE.test(quantity)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_LINE_ITEM_QUANTITY", "Invalid line item quantity.");
    }
    const unitMinorUnits = entry["unitMinorUnits"];
    if (typeof unitMinorUnits !== "string" || !MINOR_UNITS_RE.test(unitMinorUnits)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_LINE_ITEM_UNIT", "Invalid line item unitMinorUnits.");
    }
    items.push({ description: desc.value, quantity, unitMinorUnits });
  }
  return ok(items);
}

/**
 * Validate the decrypted private part ({ lineItems, memo? }) of an A256GCM fragment.
 */
export function validatePrivatePart(raw: unknown): Result<InvoicePrivatePart> {
  if (!isPlainObject(raw) || !hasExactKeys(raw, ["lineItems"], ["memo"])) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_PRIVATE_PART",
      "Decrypted GhostPay private payload must contain only lineItems and optional memo.",
    );
  }
  const lineItems = validateLineItems(raw["lineItems"]);
  if (!lineItems.ok) return lineItems;

  if (Object.prototype.hasOwnProperty.call(raw, "memo")) {
    const memo = validateSafeText(raw["memo"], MAX_MEMO_LENGTH, true, "memo");
    if (!memo.ok) return memo;
    return ok({ lineItems: lineItems.value, memo: memo.value });
  }
  return ok({ lineItems: lineItems.value });
}

/**
 * Validate a closed Invoice v1 or v2 object per docs/GHOSTPAY_INTEROP.md §4.1.
 */
export function validateInvoice(raw: unknown): Result<Invoice> {
  if (!isPlainObject(raw)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_INVOICE", "GhostPay invoice must be a JSON object.");
  }

  const v = raw["v"];
  if (v !== 1 && v !== 2) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_INVOICE_VERSION", "GhostPay invoice version must be 1 or 2.");
  }

  const requiredKeys =
    v === 2
      ? [
          "v",
          "chainId",
          "schemeId",
          "metaAddress",
          "nonce",
          "fiat",
          "token",
          "amountPolicy",
          "quote",
          "expiresAt",
          "lineItems",
          "tax",
          "feePolicy",
          "signer",
          "bufferPolicy",
        ]
      : [
          "v",
          "chainId",
          "schemeId",
          "metaAddress",
          "nonce",
          "fiat",
          "token",
          "amountPolicy",
          "quote",
          "expiresAt",
          "lineItems",
          "tax",
          "feePolicy",
          "signer",
        ];

  if (!hasExactKeys(raw, requiredKeys, ["memo"])) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_INVOICE_KEYS",
      "GhostPay invoice contains missing or unexpected fields.",
    );
  }

  const chainId = raw["chainId"];
  if (!isSafeIntInRange(chainId, 1, Number.MAX_SAFE_INTEGER)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_CHAIN_ID", "GhostPay invoice chainId must be a positive integer.");
  }

  const schemeId = raw["schemeId"];
  if (schemeId !== 1) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SCHEME_ID", "GhostPay invoice schemeId must be 1.");
  }

  const metaAddress = raw["metaAddress"];
  if (typeof metaAddress !== "string") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_META_ADDRESS", "Invalid GhostPay stealth meta-address.");
  }
  const metaMatch = META_ADDRESS_RE.exec(metaAddress);
  if (!metaMatch || !metaMatch[1]) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_META_ADDRESS", "Invalid GhostPay stealth meta-address format.");
  }
  const spendPub = metaMatch[1].slice(0, 66);
  const viewPub = metaMatch[1].slice(66, 132);
  if (
    spendPub === viewPub ||
    !isValidCompressedSecp256k1Hex(spendPub) ||
    !isValidCompressedSecp256k1Hex(viewPub)
  ) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_META_ADDRESS_POINTS",
      "GhostPay stealth meta-address must contain two distinct valid secp256k1 compressed points.",
    );
  }

  const nonce = raw["nonce"];
  if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_NONCE", "GhostPay invoice nonce must be 32 lowercase hex chars.");
  }

  const fiatRaw = raw["fiat"];
  if (!isPlainObject(fiatRaw) || !hasExactKeys(fiatRaw, ["currency", "minorUnits"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_FIAT", "Invalid GhostPay invoice fiat object.");
  }
  const currency = fiatRaw["currency"];
  const fiatMinorUnits = fiatRaw["minorUnits"];
  if (typeof currency !== "string" || !CURRENCY_RE.test(currency)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_FIAT_CURRENCY", "Invalid GhostPay fiat currency code.");
  }
  if (typeof fiatMinorUnits !== "string" || !MINOR_UNITS_RE.test(fiatMinorUnits)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_FIAT_AMOUNT", "Invalid GhostPay fiat minorUnits.");
  }

  const token = raw["token"];
  if (typeof token !== "string" || (token !== "native" && !ERC20_ADDRESS_RE.test(token))) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_TOKEN",
      "GhostPay invoice token must be 'native' or a lowercase 20-byte 0x hex address.",
    );
  }

  const amountPolicyRaw = raw["amountPolicy"];
  if (!isPlainObject(amountPolicyRaw)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_AMOUNT_POLICY", "Invalid GhostPay amountPolicy.");
  }
  let amountPolicy: InvoiceAmountPolicy;
  if (amountPolicyRaw["mode"] === "fiat_quote") {
    if (!hasExactKeys(amountPolicyRaw, ["mode"])) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_AMOUNT_POLICY",
        "fiat_quote amountPolicy must not include extra fields.",
      );
    }
    amountPolicy = { mode: "fiat_quote" };
  } else if (amountPolicyRaw["mode"] === "fixed_token") {
    if (!hasExactKeys(amountPolicyRaw, ["mode", "tokenAmount"])) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_AMOUNT_POLICY",
        "fixed_token amountPolicy must contain only mode and tokenAmount.",
      );
    }
    const tokenAmount = amountPolicyRaw["tokenAmount"];
    if (
      typeof tokenAmount !== "string" ||
      !POSITIVE_UINT256_RE.test(tokenAmount) ||
      BigInt(tokenAmount) > MAX_UINT256
    ) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_TOKEN_AMOUNT",
        "GhostPay fixed_token tokenAmount must be a positive uint256 decimal string.",
      );
    }
    amountPolicy = { mode: "fixed_token", tokenAmount };
  } else {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_AMOUNT_POLICY", "Unsupported GhostPay amountPolicy mode.");
  }

  const quoteRaw = raw["quote"];
  if (
    !isPlainObject(quoteRaw) ||
    !hasExactKeys(quoteRaw, ["source", "timestamp", "expiresAt", "maxSlippageBps"])
  ) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_QUOTE", "Invalid GhostPay invoice quote object.");
  }
  const quoteSource = quoteRaw["source"];
  const quoteTs = quoteRaw["timestamp"];
  const quoteExp = quoteRaw["expiresAt"];
  const quoteSlippage = quoteRaw["maxSlippageBps"];
  if (typeof quoteSource !== "string" || !QUOTE_SOURCE_RE.test(quoteSource)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_QUOTE_SOURCE", "Invalid GhostPay quote source.");
  }
  if (
    !isSafeIntInRange(quoteTs, 0, MAX_INVOICE_TIME) ||
    !isSafeIntInRange(quoteExp, 0, MAX_INVOICE_TIME) ||
    quoteExp < quoteTs ||
    !isSafeIntInRange(quoteSlippage, 0, 10_000)
  ) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_QUOTE_BOUNDS", "Invalid GhostPay quote timestamps or slippage.");
  }

  const expiresAt = raw["expiresAt"];
  if (!isSafeIntInRange(expiresAt, 0, MAX_INVOICE_TIME)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_EXPIRES_AT", "Invalid GhostPay invoice expiresAt.");
  }

  const lineItems = validateLineItems(raw["lineItems"]);
  if (!lineItems.ok) return lineItems;

  const taxRaw = raw["tax"];
  if (!isPlainObject(taxRaw) || !hasExactKeys(taxRaw, ["rateBps", "minorUnits"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_TAX", "Invalid GhostPay invoice tax object.");
  }
  const rateBps = taxRaw["rateBps"];
  const taxMinorUnits = taxRaw["minorUnits"];
  if (!isSafeIntInRange(rateBps, 0, 10_000)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_TAX_RATE", "Invalid GhostPay tax rateBps.");
  }
  if (typeof taxMinorUnits !== "string" || !MINOR_UNITS_RE.test(taxMinorUnits)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_TAX_AMOUNT", "Invalid GhostPay tax minorUnits.");
  }

  const feePolicy = raw["feePolicy"];
  if (feePolicy !== "payer_pays" && feePolicy !== "seller_pays") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_FEE_POLICY", "Invalid GhostPay feePolicy.");
  }

  let memo: string | undefined;
  if (Object.prototype.hasOwnProperty.call(raw, "memo")) {
    const memoRes = validateSafeText(raw["memo"], MAX_MEMO_LENGTH, true, "memo");
    if (!memoRes.ok) return memoRes;
    memo = memoRes.value;
  }

  const signer = raw["signer"];
  if (typeof signer !== "string" || !isValidCompressedSecp256k1Hex(signer)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_SIGNER",
      "GhostPay invoice signer must be a valid lowercase 66-hex compressed secp256k1 point.",
    );
  }

  const base: InvoiceBase = {
    chainId,
    schemeId: 1,
    metaAddress,
    nonce,
    fiat: { currency, minorUnits: fiatMinorUnits },
    token,
    amountPolicy,
    quote: {
      source: quoteSource,
      timestamp: quoteTs,
      expiresAt: quoteExp,
      maxSlippageBps: quoteSlippage,
    },
    expiresAt,
    lineItems: lineItems.value,
    tax: { rateBps, minorUnits: taxMinorUnits },
    feePolicy,
    ...(memo !== undefined ? { memo } : {}),
    signer,
  };

  if (v === 1) {
    return ok({ v: 1, ...base });
  }

  const bpRaw = raw["bufferPolicy"];
  if (!isPlainObject(bpRaw) || !hasExactKeys(bpRaw, ["accepted", "minWei", "maxWei", "refund"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER_POLICY", "Invalid GhostPay v2 bufferPolicy.");
  }
  const accepted = bpRaw["accepted"];
  const minWei = bpRaw["minWei"];
  const maxWei = bpRaw["maxWei"];
  const refund = bpRaw["refund"];
  if (typeof accepted !== "boolean" || refund !== "none") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER_POLICY", "Invalid GhostPay bufferPolicy fields.");
  }
  if (
    typeof minWei !== "string" ||
    typeof maxWei !== "string" ||
    !NON_NEG_UINT256_RE.test(minWei) ||
    !NON_NEG_UINT256_RE.test(maxWei)
  ) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER_WEI", "Invalid GhostPay bufferPolicy wei bounds.");
  }
  const minBig = BigInt(minWei);
  const maxBig = BigInt(maxWei);
  if (minBig > MAX_UINT256 || maxBig > MAX_UINT256) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER_WEI", "GhostPay bufferPolicy wei exceeds uint256.");
  }
  if (!accepted) {
    if (minBig !== 0n || maxBig !== 0n) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_BUFFER_POLICY",
        "Declined GhostPay bufferPolicy must have minWei and maxWei equal to 0.",
      );
    }
  } else {
    if (token === "native") {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_BUFFER_POLICY",
        "Accepted GhostPay bufferPolicy is forbidden for native token invoices.",
      );
    }
    if (minBig < 1n || minBig > maxBig) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_BUFFER_POLICY",
        "Accepted GhostPay bufferPolicy requires 1 <= minWei <= maxWei.",
      );
    }
  }

  return ok({
    v: 2,
    ...base,
    bufferPolicy: { accepted, minWei, maxWei, refund: "none" },
  });
}

/**
 * Compute domain-separated Keccak-256 invoice digest:
 * keccak_256(UTF8("GhostPay.Invoice.v1\0") || UTF8(canonicalize(invoice))).
 */
export function invoiceDigest(invoice: Invoice): Uint8Array {
  const canonicalBytes = utf8Encoder.encode(canonicalize(invoice));
  const combined = new Uint8Array(INVOICE_SIGN_DOMAIN_BYTES.length + canonicalBytes.length);
  combined.set(INVOICE_SIGN_DOMAIN_BYTES, 0);
  combined.set(canonicalBytes, INVOICE_SIGN_DOMAIN_BYTES.length);
  return keccak_256(combined);
}

/**
 * Compute 0x-prefixed lowercase hex invoice digest matching SignedReceipt.invoiceDigest.
 */
export function invoiceDigestHex(invoice: Invoice): string {
  return `0x${bytesToHex(invoiceDigest(invoice))}`;
}

/**
 * Verify a 64-byte compact low-s secp256k1 ECDSA signature over an Invoice.
 */
export function verifyInvoiceSignature(invoice: Invoice, signatureHex: string): boolean {
  if (typeof signatureHex !== "string" || !SIG_HEX_RE.test(signatureHex)) {
    return false;
  }
  if (!isValidCompressedSecp256k1Hex(invoice.signer)) {
    return false;
  }
  try {
    const digest = invoiceDigest(invoice);
    const sigBytes = hexToBytes(signatureHex);
    const pubBytes = hexToBytes(invoice.signer);
    return secp256k1.verify(sigBytes, digest, pubBytes, {
      prehash: false,
      lowS: true,
      format: "compact",
    });
  } catch {
    return false;
  }
}

function writeU64BE(out: Uint8Array, offset: number, value: number): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(offset, BigInt(value), false);
}

function writeU32BE(out: Uint8Array, offset: number, value: number): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(offset, value >>> 0, false);
}

function buildBearerGcmAad(chainId: number, signerBytes: Uint8Array): Uint8Array {
  // UTF8("GPI1") (4 B) || u64_BE(chainId) (8 B) || signer (33 B) = 45 B
  const aad = new Uint8Array(45);
  aad.set(GPI_GCM_AAD_PREFIX_BYTES, 0);
  writeU64BE(aad, 4, chainId);
  aad.set(signerBytes, 12);
  return aad;
}

function buildPasswordGcmAad(
  chainId: number,
  signerBytes: Uint8Array,
  N: number,
  r: number,
  p: number,
  saltBytes: Uint8Array,
): Uint8Array {
  // UTF8("GPI1-PW\0") (8) || u64_BE(chainId) (8) || signer (33) || u32_BE(N) (4) || u32_BE(r) (4) || u32_BE(p) (4) || s (16) = 77 B
  const aad = new Uint8Array(77);
  aad.set(GPI_PW_AAD_PREFIX_BYTES, 0);
  writeU64BE(aad, 8, chainId);
  aad.set(signerBytes, 16);
  writeU32BE(aad, 49, N);
  writeU32BE(aad, 53, r);
  writeU32BE(aad, 57, p);
  aad.set(saltBytes, 61);
  return aad;
}

/**
 * Parse a ghostpay-request.gpr.json wrapper file while preserving exact original bytes.
 */
export function parsePaymentRequestFile(bytes: Uint8Array): Result<ParsedPaymentRequestFile> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "Payment request input must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "Payment request file is empty.");
  }
  if (bytes.byteLength > MAX_PAYMENT_REQUEST_FILE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "REQUEST_FILE_TOO_LARGE",
      "GhostPay payment request file exceeds the 24 KiB limit.",
    );
  }
  const rawCopy = new Uint8Array(bytes);
  const decoded = decodeStrictUtf8NoBom(rawCopy, MAX_PAYMENT_REQUEST_FILE_BYTES);
  if (!decoded.ok) return decoded;
  const parsed = parseStrictJson(decoded.value);
  if (!parsed.ok) return parsed;
  if (!isPlainObject(parsed.value) || !hasExactKeys(parsed.value, ["format", "version", "fragment"])) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_REQUEST_WRAPPER",
      "GhostPay payment request file must contain only format, version, and fragment fields.",
    );
  }
  const format = parsed.value["format"];
  const version = parsed.value["version"];
  const fragment = parsed.value["fragment"];
  if (format !== "ghostpay-payment-request") {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_REQUEST_FORMAT",
      "GhostPay payment request format field must equal 'ghostpay-payment-request'.",
    );
  }
  if (version !== 1) {
    return err(
      "UNSUPPORTED_VERSION",
      "UNSUPPORTED_REQUEST_VERSION",
      "GhostPay payment request file version must be 1.",
    );
  }
  if (typeof fragment !== "string" || !fragment.startsWith(GPI_FRAGMENT_PREFIX)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_FRAGMENT_PREFIX",
      "GhostPay payment request fragment must start with '#gpi=v1.'.",
    );
  }
  const encodedPayload = fragment.slice(GPI_FRAGMENT_PREFIX.length);
  if (encodedPayload.length === 0 || encodedPayload.length > MAX_GPI_ENCODED_CHARS) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_FRAGMENT_LENGTH",
      "GhostPay payment request fragment payload length is out of bounds.",
    );
  }
  return ok({
    format: "ghostpay-payment-request",
    version: 1,
    fragment,
    rawCanonicalBytes: rawCopy,
  });
}

function decodeFragmentEnvelopeJson(fragment: string): Result<JsonObject> {
  if (typeof fragment !== "string" || !fragment.startsWith(GPI_FRAGMENT_PREFIX)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_FRAGMENT_PREFIX",
      "GhostPay fragment must start with '#gpi=v1.'.",
    );
  }
  const encoded = fragment.slice(GPI_FRAGMENT_PREFIX.length);
  if (encoded.length === 0 || encoded.length > MAX_GPI_ENCODED_CHARS) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_FRAGMENT_LENGTH",
      "GhostPay fragment encoded payload length is out of bounds.",
    );
  }
  const decodedBytes = decodeBase64Url(encoded, MAX_GPI_DECODED_BYTES);
  if (!decodedBytes.ok) return decodedBytes;
  const parsed = parseStrictCanonicalJsonBytes(decodedBytes.value, MAX_GPI_DECODED_BYTES);
  if (!parsed.ok) return parsed;
  if (!isPlainObject(parsed.value)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_FRAGMENT_ENVELOPE",
      "GhostPay fragment payload must be a canonical JSON object.",
    );
  }
  return ok(parsed.value);
}

interface ParsedPwHeader {
  readonly chainId: number;
  readonly signer: string;
  readonly N: number;
  readonly r: 8;
  readonly p: 1;
  readonly saltBytes: Uint8Array;
  readonly nonceBytes: Uint8Array;
  readonly ciphertextBytes: Uint8Array;
}

function parsePwEnvelopeHeader(env: JsonObject): Result<ParsedPwHeader> {
  if (!hasExactKeys(env, ["alg", "chainId", "signer", "kdf", "enc"])) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_PW_ENVELOPE_KEYS",
      "GhostPay A256GCM-PW envelope has missing or unexpected fields.",
    );
  }
  const chainId = env["chainId"];
  if (!isSafeIntInRange(chainId, 1, Number.MAX_SAFE_INTEGER)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_CHAIN_ID", "Invalid chainId in A256GCM-PW header.");
  }
  const signer = env["signer"];
  if (typeof signer !== "string" || !isValidCompressedSecp256k1Hex(signer)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNER", "Invalid signer public key in A256GCM-PW header.");
  }
  const kdf = env["kdf"];
  if (!isPlainObject(kdf) || !hasExactKeys(kdf, ["N", "r", "p", "s"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_KDF", "Invalid kdf parameters in A256GCM-PW header.");
  }
  const N = kdf["N"];
  const r = kdf["r"];
  const p = kdf["p"];
  const s = kdf["s"];
  if (
    typeof N !== "number" ||
    !ALLOWED_SCRYPT_N.has(N) ||
    r !== SCRYPT_R ||
    p !== SCRYPT_P ||
    typeof s !== "string" ||
    s.length !== 22
  ) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_SCRYPT_PARAMS",
      "Unsupported or out-of-bounds scrypt parameters in GhostPay A256GCM-PW envelope.",
    );
  }
  const saltRes = decodeBase64Url(s, 16);
  if (!saltRes.ok || saltRes.value.byteLength !== 16) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_KDF_SALT", "Invalid base64url salt in A256GCM-PW header.");
  }

  const enc = env["enc"];
  if (!isPlainObject(enc) || !hasExactKeys(enc, ["n", "c"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC", "Invalid enc fields in A256GCM-PW envelope.");
  }
  const n = enc["n"];
  const c = enc["c"];
  if (typeof n !== "string" || n.length !== 16) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC_NONCE", "Invalid nonce length in A256GCM-PW envelope.");
  }
  const nonceRes = decodeBase64Url(n, 12);
  if (!nonceRes.ok || nonceRes.value.byteLength !== 12) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC_NONCE", "Invalid base64url nonce in A256GCM-PW envelope.");
  }
  if (typeof c !== "string" || c.length < 23) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_ENC_CIPHERTEXT",
      "Invalid ciphertext length in A256GCM-PW envelope.",
    );
  }
  const ctRes = decodeBase64Url(c, MAX_GPI_DECODED_BYTES);
  if (!ctRes.ok || ctRes.value.byteLength < 17) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_ENC_CIPHERTEXT",
      "Invalid base64url ciphertext in A256GCM-PW envelope.",
    );
  }

  return ok({
    chainId,
    signer,
    N,
    r: 8,
    p: 1,
    saltBytes: saltRes.value,
    nonceBytes: nonceRes.value,
    ciphertextBytes: ctRes.value,
  });
}

function decryptBearerGcmInvoice(env: JsonObject): Result<{ invoice: Invoice; sig: string }> {
  if (!hasExactKeys(env, ["alg", "pub", "enc", "sig"])) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_GCM_ENVELOPE_KEYS",
      "GhostPay A256GCM envelope has missing or unexpected fields.",
    );
  }
  const sig = env["sig"];
  if (typeof sig !== "string" || !SIG_HEX_RE.test(sig)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNATURE_FORMAT", "Invalid signature hex format.");
  }
  const pub = env["pub"];
  if (!isPlainObject(pub)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_PUB_PART", "GhostPay A256GCM pub field must be an object.");
  }
  if (
    Object.prototype.hasOwnProperty.call(pub, "lineItems") ||
    Object.prototype.hasOwnProperty.call(pub, "memo")
  ) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "DUPLICATE_PRIVATE_FIELDS",
      "GhostPay A256GCM pub field must not contain private fields.",
    );
  }
  const chainId = pub["chainId"];
  if (!isSafeIntInRange(chainId, 1, Number.MAX_SAFE_INTEGER)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_CHAIN_ID", "Invalid chainId in A256GCM pub section.");
  }
  const signer = pub["signer"];
  if (typeof signer !== "string" || !isValidCompressedSecp256k1Hex(signer)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNER", "Invalid signer in A256GCM pub section.");
  }

  const enc = env["enc"];
  if (!isPlainObject(enc) || !hasExactKeys(enc, ["k", "n", "c"])) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC", "Invalid enc fields in A256GCM envelope.");
  }
  const k = enc["k"];
  const n = enc["n"];
  const c = enc["c"];
  if (typeof k !== "string" || !AES_KEY_HEX_RE.test(k)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC_KEY", "Invalid AES-256 key hex in A256GCM envelope.");
  }
  if (typeof n !== "string" || !AES_NONCE_HEX_RE.test(n)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC_NONCE", "Invalid GCM nonce hex in A256GCM envelope.");
  }
  if (
    typeof c !== "string" ||
    c.length < 32 ||
    c.length % 2 !== 0 ||
    c.length / 2 > MAX_GPI_DECODED_BYTES ||
    !HEX_LOWER_RE.test(c)
  ) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_ENC_CIPHERTEXT", "Invalid ciphertext hex in A256GCM envelope.");
  }

  const keyBytes = hexToBytes(k);
  const nonceBytes = hexToBytes(n);
  const ctBytes = hexToBytes(c);
  const signerBytes = hexToBytes(signer);
  const aad = buildBearerGcmAad(chainId, signerBytes);
  let ptBytes: Uint8Array | undefined;
  try {
    try {
      ptBytes = gcm(keyBytes, nonceBytes, aad).decrypt(ctBytes);
    } catch {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "GCM_DECRYPT_FAILED",
        "Failed to decrypt GhostPay A256GCM private invoice payload.",
      );
    }
    const parsedPriv = parseStrictCanonicalJsonBytes(ptBytes, MAX_GPI_DECODED_BYTES);
    if (!parsedPriv.ok) return parsedPriv;
    const priv = validatePrivatePart(parsedPriv.value);
    if (!priv.ok) return priv;

    const merged = Object.create(null) as JsonObject;
    for (const [key, val] of Object.entries(pub)) {
      merged[key] = val;
    }
    merged["lineItems"] = priv.value.lineItems as unknown as JsonObject[string];
    if (priv.value.memo !== undefined) {
      merged["memo"] = priv.value.memo;
    }
    const invoiceRes = validateInvoice(merged);
    if (!invoiceRes.ok) return invoiceRes;
    return ok({ invoice: invoiceRes.value, sig });
  } finally {
    wipeBytes(keyBytes, ptBytes);
  }
}

function buildUnlockedInvoiceInspection(
  invoice: Invoice,
  sig: string,
  rawCanonicalBytes: Uint8Array,
  normalizedPin: string | undefined,
  nowSec: number,
): GhostPayUnlockedInspection {
  const sigValid = verifyInvoiceSignature(invoice, sig);
  const trustStatus = classifyUnlockedTrust(sigValid, invoice.signer, normalizedPin);

  const chain = findChain(invoice.chainId);
  const chainRecognized = chain !== undefined;
  const chainName = chain ? chain.name : `Unrecognized Chain (${invoice.chainId})`;
  const isTestnet = chain ? chain.testnet : false;

  let assetSymbol: string;
  let assetAddress: string;
  let assetRecognized: boolean;
  let assetDecimals: number | undefined;

  if (invoice.token === "native") {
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
    assetAddress = invoice.token;
    const tokenInfo = findToken(invoice.chainId, invoice.token);
    if (tokenInfo) {
      assetSymbol = tokenInfo.symbol;
      assetRecognized = true;
      assetDecimals = tokenInfo.decimals;
    } else {
      assetSymbol = "UNRECOGNIZED";
      assetRecognized = false;
    }
  }

  const amountMinorUnits =
    invoice.amountPolicy.mode === "fixed_token" ? invoice.amountPolicy.tokenAmount : undefined;
  const formattedAmount =
    amountMinorUnits !== undefined && assetRecognized && assetDecimals !== undefined
      ? `${formatTokenMinorUnits(amountMinorUnits, assetDecimals)} ${assetSymbol}`
      : undefined;

  const fiatDisplay = formatFiatDisplay(invoice.fiat.currency, invoice.fiat.minorUnits);

  return {
    artifactType: "payment-request",
    trustStatus,
    chainId: invoice.chainId,
    chainName,
    chainRecognized,
    isTestnet,
    assetSymbol,
    assetAddress,
    assetRecognized,
    ...(amountMinorUnits !== undefined ? { amountMinorUnits } : {}),
    ...(formattedAmount !== undefined ? { formattedAmount } : {}),
    fiatDisplay,
    recipientAddress: invoice.metaAddress,
    signerPublicKey: invoice.signer,
    invoiceDigest: invoiceDigestHex(invoice),
    expiresAt: invoice.expiresAt,
    isExpired: nowSec >= invoice.expiresAt,
    ...(invoice.memo !== undefined ? { memo: invoice.memo } : {}),
    lineItemCount: invoice.lineItems.length,
    rawCanonicalBytes,
  };
}

/**
 * Validate a raw #gpi=v1.<base64url> fragment strictly without modifying it,
 * and wrap it into canonical ghostpay-request.gpr.json UTF-8 bytes.
 */
export function wrapFragmentAsRequestFile(fragmentText: string): Result<Uint8Array> {
  if (typeof fragmentText !== "string") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_FRAGMENT", "Fragment input must be a string.");
  }
  const envRes = decodeFragmentEnvelopeJson(fragmentText);
  if (!envRes.ok) return envRes;

  const env = envRes.value;
  const alg = env["alg"];
  if (alg === "none") {
    if (!hasExactKeys(env, ["alg", "inv", "sig"])) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_NONE_ENVELOPE_KEYS",
        "GhostPay alg=none envelope has missing or unexpected fields.",
      );
    }
    const sig = env["sig"];
    if (typeof sig !== "string" || !SIG_HEX_RE.test(sig)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNATURE_FORMAT", "Invalid signature hex format.");
    }
    const invRes = validateInvoice(env["inv"]);
    if (!invRes.ok) return invRes;
  } else if (alg === "A256GCM") {
    const gcmRes = decryptBearerGcmInvoice(env);
    if (!gcmRes.ok) return gcmRes;
  } else if (alg === "A256GCM-PW") {
    const pwRes = parsePwEnvelopeHeader(env);
    if (!pwRes.ok) return pwRes;
  } else {
    return err("GHOSTPAY_VALIDATION_FAILED", "UNSUPPORTED_ENVELOPE_ALG", "Unsupported GhostPay fragment algorithm.");
  }

  // Exact wrapper per docs/GHOSTPAY_INTEROP.md §3.1 preserving fragment unmodified.
  const wrappedJson = `{"format":"ghostpay-payment-request","version":1,"fragment":${JSON.stringify(fragmentText)}}`;
  const wrappedBytes = utf8Encoder.encode(wrappedJson);
  if (wrappedBytes.byteLength > MAX_PAYMENT_REQUEST_FILE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "REQUEST_FILE_TOO_LARGE",
      "Wrapped GhostPay payment request exceeds the 24 KiB limit.",
    );
  }
  return ok(wrappedBytes);
}

/**
 * Inspect and locally verify a GhostPay payment request (either ghostpay-request.gpr.json
 * bytes or raw #gpi=v1. UTF-8 bytes) with exact byte preservation.
 */
class GhostPayAbortError extends Error {
  constructor() {
    super("GhostPay operation cancelled.");
  }
}

export async function inspectGhostPayPaymentRequest(
  bytes: Uint8Array,
  opts?: GhostPayInspectOptions,
): Promise<Result<GhostPayInspection>> {
  if (opts?.signal?.aborted) {
    return err("CANCELLED", "GHOSTPAY_UNLOCK_CANCELLED", "GhostPay inspection was cancelled.");
  }
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "Payment request input must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "Payment request input is empty.");
  }
  if (bytes.byteLength > MAX_PAYMENT_REQUEST_FILE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "REQUEST_FILE_TOO_LARGE",
      "GhostPay payment request exceeds the 24 KiB limit.",
    );
  }

  let normalizedPin: string | undefined;
  if (opts?.pinnedSigner !== undefined && opts.pinnedSigner !== "") {
    const pinRes = validatePinnedSigner(opts.pinnedSigner);
    if (!pinRes.ok) return pinRes;
    normalizedPin = pinRes.value;
  }

  const nowSec = opts?.nowSec ?? Math.floor(Date.now() / 1000);
  const rawCopy = new Uint8Array(bytes);
  const decodedText = decodeStrictUtf8NoBom(rawCopy, MAX_PAYMENT_REQUEST_FILE_BYTES);
  if (!decodedText.ok) return decodedText;

  let fragment: string;
  if (decodedText.value.startsWith(GPI_FRAGMENT_PREFIX)) {
    fragment = decodedText.value;
  } else {
    const parsedFile = parsePaymentRequestFile(rawCopy);
    if (!parsedFile.ok) return parsedFile;
    fragment = parsedFile.value.fragment;
  }

  const envRes = decodeFragmentEnvelopeJson(fragment);
  if (!envRes.ok) return envRes;
  const env = envRes.value;
  const alg = env["alg"];

  if (alg === "none") {
    if (!hasExactKeys(env, ["alg", "inv", "sig"])) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_NONE_ENVELOPE_KEYS",
        "GhostPay alg=none envelope has missing or unexpected fields.",
      );
    }
    const sig = env["sig"];
    if (typeof sig !== "string" || !SIG_HEX_RE.test(sig)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNATURE_FORMAT", "Invalid signature hex format.");
    }
    const invRes = validateInvoice(env["inv"]);
    if (!invRes.ok) return invRes;
    return ok(buildUnlockedInvoiceInspection(invRes.value, sig, rawCopy, normalizedPin, nowSec));
  }

  if (alg === "A256GCM") {
    const gcmRes = decryptBearerGcmInvoice(env);
    if (!gcmRes.ok) return gcmRes;
    return ok(
      buildUnlockedInvoiceInspection(
        gcmRes.value.invoice,
        gcmRes.value.sig,
        rawCopy,
        normalizedPin,
        nowSec,
      ),
    );
  }

  if (alg === "A256GCM-PW") {
    const headerRes = parsePwEnvelopeHeader(env);
    if (!headerRes.ok) return headerRes;
    const header = headerRes.value;

    // Without GhostPay passphrase: ZERO KDF work; return locked claimed header.
    if (opts?.passphrase === undefined) {
      const chain = findChain(header.chainId);
      const locked: GhostPayLockedInspection = {
        artifactType: "payment-request",
        trustStatus: "encrypted-passphrase-locked",
        claimedChainId: header.chainId,
        claimedChainName: chain ? chain.name : `Unrecognized Chain (${header.chainId})`,
        chainRecognized: chain !== undefined,
        isTestnet: chain ? chain.testnet : false,
        claimedSignerPublicKey: header.signer,
        kdf: { N: header.N, r: header.r, p: header.p },
        rawCanonicalBytes: rawCopy,
      };
      return ok(locked);
    }

    if (typeof opts.passphrase !== "string" || hasLoneSurrogate(opts.passphrase)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_PASSPHRASE", "Invalid GhostPay passphrase string.");
    }
    if (opts.passphrase.length === 0 || opts.passphrase.length > 1024) {
      return err(
        opts.passphrase.length === 0 ? "GHOSTPAY_VALIDATION_FAILED" : "RESOURCE_LIMIT",
        opts.passphrase.length === 0 ? "INVALID_PASSPHRASE" : "PASSPHRASE_TOO_LONG",
        opts.passphrase.length === 0
          ? "GhostPay passphrase must not be empty."
          : "GhostPay passphrase exceeds maximum allowed length.",
      );
    }

    if (opts.signal?.aborted) {
      return err("CANCELLED", "GHOSTPAY_UNLOCK_CANCELLED", "GhostPay passphrase unlock was cancelled.");
    }

    const pwBytes = utf8Encoder.encode(opts.passphrase.normalize("NFKC"));
    if (pwBytes.byteLength === 0 || pwBytes.byteLength > 1024) {
      wipeBytes(pwBytes);
      return err("RESOURCE_LIMIT", "PASSPHRASE_TOO_LONG", "GhostPay passphrase exceeds maximum allowed length.");
    }

    let derivedKey: Uint8Array | undefined;
    let ptBytes: Uint8Array | undefined;
    try {
      const scryptProgress =
        opts.onProgress || opts.signal
          ? (ratio: number): void => {
              if (opts.signal?.aborted) {
                throw new GhostPayAbortError();
              }
              opts.onProgress?.(ratio);
            }
          : undefined;
      try {
        derivedKey = await scryptAsync(pwBytes, header.saltBytes, {
          N: header.N,
          r: header.r,
          p: header.p,
          dkLen: 32,
          maxmem: 134_234_112,
          ...(scryptProgress ? { onProgress: scryptProgress } : {}),
        });
      } catch (caught) {
        if (caught instanceof GhostPayAbortError || opts.signal?.aborted) {
          return err(
            "CANCELLED",
            "GHOSTPAY_UNLOCK_CANCELLED",
            "GhostPay passphrase unlock was cancelled.",
          );
        }
        throw caught;
      }

      if (opts.signal?.aborted) {
        return err(
          "CANCELLED",
          "GHOSTPAY_UNLOCK_CANCELLED",
          "GhostPay passphrase unlock was cancelled.",
        );
      }

      const signerBytes = hexToBytes(header.signer);
      const aad = buildPasswordGcmAad(
        header.chainId,
        signerBytes,
        header.N,
        header.r,
        header.p,
        header.saltBytes,
      );
      const subtle = globalThis.crypto?.subtle;
      let usedWebCrypto = false;
      if (subtle && typeof subtle.importKey === "function" && typeof subtle.decrypt === "function") {
        let cryptoKey: CryptoKey | null = null;
        try {
          cryptoKey = await subtle.importKey(
            "raw",
            new Uint8Array(derivedKey.buffer as ArrayBuffer, derivedKey.byteOffset, derivedKey.byteLength),
            { name: "AES-GCM" },
            false,
            ["decrypt"],
          );
        } catch {
          cryptoKey = null;
        }
        if (cryptoKey !== null) {
          usedWebCrypto = true;
          try {
            const plainBuf = await subtle.decrypt(
              {
                name: "AES-GCM",
                iv: new Uint8Array(
                  header.nonceBytes.buffer as ArrayBuffer,
                  header.nonceBytes.byteOffset,
                  header.nonceBytes.byteLength,
                ),
                additionalData: new Uint8Array(aad.buffer as ArrayBuffer, aad.byteOffset, aad.byteLength),
                tagLength: 128,
              },
              cryptoKey,
              new Uint8Array(
                header.ciphertextBytes.buffer as ArrayBuffer,
                header.ciphertextBytes.byteOffset,
                header.ciphertextBytes.byteLength,
              ),
            );
            ptBytes = new Uint8Array(plainBuf);
          } catch {
            return err(
              "AUTHENTICATION_FAILED",
              "GHOSTPAY_PASSPHRASE_FAILED",
              "GhostPay passphrase decryption failed: wrong passphrase or tampered data.",
            );
          }
        }
      }
      if (!usedWebCrypto) {
        try {
          ptBytes = gcm(derivedKey, header.nonceBytes, aad).decrypt(header.ciphertextBytes);
        } catch {
          return err(
            "AUTHENTICATION_FAILED",
            "GHOSTPAY_PASSPHRASE_FAILED",
            "GhostPay passphrase decryption failed: wrong passphrase or tampered data.",
          );
        }
      }

      if (!ptBytes) {
        return err(
          "AUTHENTICATION_FAILED",
          "GHOSTPAY_PASSPHRASE_FAILED",
          "GhostPay passphrase decryption failed: wrong passphrase or tampered data.",
        );
      }
      const parsedInner = parseStrictCanonicalJsonBytes(ptBytes, MAX_GPI_DECODED_BYTES);
      if (!parsedInner.ok) return parsedInner;
      if (!isPlainObject(parsedInner.value) || !hasExactKeys(parsedInner.value, ["inv", "sig"])) {
        return err(
          "GHOSTPAY_VALIDATION_FAILED",
          "INVALID_PW_INNER_PAYLOAD",
          "Decrypted A256GCM-PW payload must contain only inv and sig.",
        );
      }
      const sig = parsedInner.value["sig"];
      if (typeof sig !== "string" || !SIG_HEX_RE.test(sig)) {
        return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_SIGNATURE_FORMAT", "Invalid signature hex format.");
      }
      const invRes = validateInvoice(parsedInner.value["inv"]);
      if (!invRes.ok) return invRes;

      // Critical header binding check per docs/GHOSTPAY_INTEROP.md §3.2.
      if (invRes.value.chainId !== header.chainId || invRes.value.signer !== header.signer) {
        return err(
          "GHOSTPAY_VALIDATION_FAILED",
          "PW_HEADER_MISMATCH",
          "Decrypted invoice chainId or signer does not match A256GCM-PW envelope header.",
        );
      }

      return ok(buildUnlockedInvoiceInspection(invRes.value, sig, rawCopy, normalizedPin, nowSec));
    } finally {
      wipeBytes(pwBytes, derivedKey, ptBytes);
    }
  }

  return err(
    "GHOSTPAY_VALIDATION_FAILED",
    "UNSUPPORTED_ENVELOPE_ALG",
    "Unsupported GhostPay fragment envelope algorithm.",
  );
}
