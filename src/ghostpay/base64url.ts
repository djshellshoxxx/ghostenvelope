/**
 * Strict unpadded canonical base64url encoder and decoder (RFC 4648 §5 without padding).
 * Mirrors docs/GHOSTPAY_INTEROP.md §2.2:
 * - Alphabet [A-Za-z0-9_-] only; rejects '=', whitespace, '+', '/'.
 * - Rejects lengths where len % 4 === 1.
 * - Rejects non-zero trailing pad bits (non-canonical encodings).
 */

import { err, isSharedBuffer, isUint8Array, ok, type Result } from "../shared/index.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const DECODE_TABLE = new Int8Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  DECODE_TABLE[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Encode arbitrary bytes to unpadded canonical base64url.
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    throw new TypeError("encodeBase64Url expects a non-shared Uint8Array.");
  }
  const len = bytes.length;
  if (len === 0) return "";

  const parts: string[] = [];
  let i = 0;
  for (; i + 2 < len; i += 3) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    const b2 = bytes[i + 2]!;
    parts.push(
      ALPHABET[(b0 >>> 2) & 0x3f]! +
        ALPHABET[((b0 & 0x03) << 4) | (b1 >>> 4)]! +
        ALPHABET[((b1 & 0x0f) << 2) | (b2 >>> 6)]! +
        ALPHABET[b2 & 0x3f]!,
    );
  }
  const rem = len - i;
  if (rem === 1) {
    const b0 = bytes[i]!;
    parts.push(ALPHABET[(b0 >>> 2) & 0x3f]! + ALPHABET[(b0 & 0x03) << 4]!);
  } else if (rem === 2) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    parts.push(
      ALPHABET[(b0 >>> 2) & 0x3f]! +
        ALPHABET[((b0 & 0x03) << 4) | (b1 >>> 4)]! +
        ALPHABET[(b1 & 0x0f) << 2]!,
    );
  }
  return parts.join("");
}

/**
 * Decode strict unpadded canonical base64url with optional pre-allocation byte ceiling.
 */
export function decodeBase64Url(input: string, maxDecodedBytes?: number): Result<Uint8Array> {
  if (typeof input !== "string") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BASE64URL", "Base64url input must be a string.");
  }
  const len = input.length;
  if (len === 0) {
    return ok(new Uint8Array(0));
  }
  const rem = len % 4;
  if (rem === 1) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BASE64URL_LENGTH", "Invalid unpadded base64url length.");
  }

  const outLen = Math.floor((len * 3) / 4);
  if (maxDecodedBytes !== undefined && outLen > maxDecodedBytes) {
    return err("RESOURCE_LIMIT", "BASE64URL_TOO_LARGE", "Decoded base64url payload exceeds maximum allowed size.");
  }

  const out = new Uint8Array(outLen);
  const fullChunks = len - rem;
  let outPos = 0;

  for (let i = 0; i < fullChunks; i += 4) {
    const c0 = lookupChar(input, i);
    const c1 = lookupChar(input, i + 1);
    const c2 = lookupChar(input, i + 2);
    const c3 = lookupChar(input, i + 3);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BASE64URL_CHAR", "Base64url contains an invalid character.");
    }
    out[outPos++] = (c0 << 2) | (c1 >>> 4);
    out[outPos++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
    out[outPos++] = ((c2 & 0x03) << 6) | c3;
  }

  if (rem === 2) {
    const c0 = lookupChar(input, fullChunks);
    const c1 = lookupChar(input, fullChunks + 1);
    if (c0 < 0 || c1 < 0) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BASE64URL_CHAR", "Base64url contains an invalid character.");
    }
    if ((c1 & 0x0f) !== 0) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "NON_CANONICAL_BASE64URL",
        "Base64url has non-zero trailing pad bits.",
      );
    }
    out[outPos++] = (c0 << 2) | (c1 >>> 4);
  } else if (rem === 3) {
    const c0 = lookupChar(input, fullChunks);
    const c1 = lookupChar(input, fullChunks + 1);
    const c2 = lookupChar(input, fullChunks + 2);
    if (c0 < 0 || c1 < 0 || c2 < 0) {
      return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BASE64URL_CHAR", "Base64url contains an invalid character.");
    }
    if ((c2 & 0x03) !== 0) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "NON_CANONICAL_BASE64URL",
        "Base64url has non-zero trailing pad bits.",
      );
    }
    out[outPos++] = (c0 << 2) | (c1 >>> 4);
    out[outPos++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
  }

  return ok(out);
}

function lookupChar(input: string, index: number): number {
  const code = input.charCodeAt(index);
  if (code >= 128) return -1;
  return DECODE_TABLE[code]!;
}
