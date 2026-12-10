/**
 * GhostPay data-only interoperability barrel and auto-detecting artifact inspector.
 * Strictly verify-only: zero wallet access, zero signing, zero RPC/network/storage.
 */

import { err, isSharedBuffer, isUint8Array, type Result } from "../shared/index.js";
import {
  GPI_FRAGMENT_PREFIX,
  inspectGhostPayPaymentRequest,
  type GhostPayInspectOptions,
  type GhostPayInspection,
  type GhostPayTrustStatus,
} from "./invoice.js";
import { decodeStrictUtf8NoBom, isPlainObject, parseStrictJson } from "./json.js";
import { inspectGhostPayReceipt, MAX_RECEIPT_JSON_BYTES } from "./receipt.js";

export * from "./json.js";
export * from "./base64url.js";
export * from "./registry.js";
export * from "./invoice.js";
export * from "./receipt.js";

export const GHOSTPAY_TRUST_DISCLOSURE =
  "Successful GhostEnvelope decryption does NOT prove seller identity or authorize a payment. Export the unmodified file and complete verification inside GhostPay.";

export const GHOSTPAY_TRUST_BADGES: Readonly<
  Record<GhostPayTrustStatus, { readonly severity: "danger" | "warning" | "success" | "neutral"; readonly label: string }>
> = Object.freeze({
  "invalid-signature": Object.freeze({
    severity: "danger",
    label: "Invalid Signature — Do NOT trust or pay",
  }),
  "valid-signature-unpinned": Object.freeze({
    severity: "warning",
    label: "Valid Self-Signature (Integrity Only — Seller Identity NOT Verified)",
  }),
  "trusted-pinned-signer": Object.freeze({
    severity: "success",
    label: "Signature Matches Your Pinned Signer Key",
  }),
  "encrypted-passphrase-locked": Object.freeze({
    severity: "neutral",
    label: "GhostPay Passphrase Locked — Claimed Header Unauthenticated",
  }),
});

/**
 * Auto-detect and inspect a GhostPay artifact from raw UTF-8 bytes:
 * - Raw #gpi=v1.<base64url> payment request fragment
 * - ghostpay-request.gpr.json payment request wrapper
 * - GhostPay SignedReceipt v1 JSON
 */
export async function inspectGhostPayArtifact(
  bytes: Uint8Array,
  opts?: GhostPayInspectOptions,
): Promise<Result<GhostPayInspection>> {
  if (opts?.signal?.aborted) {
    return err("CANCELLED", "GHOSTPAY_UNLOCK_CANCELLED", "GhostPay inspection was cancelled.");
  }
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "GhostPay artifact must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "GhostPay artifact input is empty.");
  }
  if (bytes.byteLength > MAX_RECEIPT_JSON_BYTES) {
    return err("RESOURCE_LIMIT", "ARTIFACT_TOO_LARGE", "GhostPay artifact exceeds the 64 KiB maximum size.");
  }

  const rawCopy = new Uint8Array(bytes);
  const decoded = decodeStrictUtf8NoBom(rawCopy, MAX_RECEIPT_JSON_BYTES);
  if (!decoded.ok) return decoded;

  if (decoded.value.startsWith(GPI_FRAGMENT_PREFIX)) {
    return inspectGhostPayPaymentRequest(rawCopy, opts);
  }

  const parsed = parseStrictJson(decoded.value);
  if (!parsed.ok) return parsed;
  if (!isPlainObject(parsed.value)) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "UNRECOGNIZED_GHOSTPAY_ARTIFACT",
      "GhostPay artifact must be a #gpi=v1. fragment or JSON object.",
    );
  }

  const obj = parsed.value;
  if (
    Object.prototype.hasOwnProperty.call(obj, "format") ||
    Object.prototype.hasOwnProperty.call(obj, "fragment")
  ) {
    return inspectGhostPayPaymentRequest(rawCopy, opts);
  }

  if (
    Object.prototype.hasOwnProperty.call(obj, "invoiceDigest") ||
    Object.prototype.hasOwnProperty.call(obj, "txHash") ||
    Object.prototype.hasOwnProperty.call(obj, "stealthAddress") ||
    Object.prototype.hasOwnProperty.call(obj, "version")
  ) {
    return inspectGhostPayReceipt(rawCopy, opts);
  }

  return err(
    "GHOSTPAY_VALIDATION_FAILED",
    "UNRECOGNIZED_GHOSTPAY_ARTIFACT",
    "Input is not a recognized GhostPay payment request or signed receipt.",
  );
}
