/**
 * Authenticated encryption primitives (XChaCha20-Poly1305, ChaCha20-Poly1305,
 * AES-256-GCM via Web Crypto with pure-JS @noble fallback) and raw IETF
 * ChaCha20 keystream generation for steganographic pixel permutation.
 */

import {
  xchacha20poly1305,
  chacha20poly1305,
  chacha20,
} from "@noble/ciphers/chacha.js";
import { gcm as nobleAesGcm } from "@noble/ciphers/aes.js";
import {
  AEAD_TAG_BYTES,
  type AeadSuite,
  type Result,
  ok,
  err,
  authFailed,
  isDetachedBuffer,
  isUint8Array,
  isSharedBuffer,
} from "../shared/index.js";

const KEY_BYTES = 32;
const XCHACHA_NONCE_BYTES = 24;
const IETF_NONCE_BYTES = 12;
const CHACHA20_BLOCK_BYTES = 64;
const MAX_U32_PLUS_ONE = 0x1_0000_0000;

function isOwnBytes(value: unknown): value is Uint8Array {
  return isUint8Array(value) && !isSharedBuffer(value) && !isDetachedBuffer(value);
}

/**
 * Zero-copy ArrayBuffer-backed view for Web Crypto SubtleCrypto.
 * Safe because callers reject SharedArrayBuffer via `isOwnBytes` first.
 */
function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes.buffer as ArrayBuffer, bytes.byteOffset, bytes.byteLength);
}

/** Return the required nonce length in bytes for a GhostEnvelope AEAD suite. */
export function aeadNonceLength(suite: AeadSuite): 24 | 12 {
  return suite === "xchacha20-poly1305" ? XCHACHA_NONCE_BYTES : IETF_NONCE_BYTES;
}

/** Encrypt plaintext with XChaCha20-Poly1305 (32-byte key, 24-byte nonce). */
export function xchachaEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "XChaCha20-Poly1305 key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== XCHACHA_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "XChaCha20-Poly1305 nonce must be 24 non-shared bytes.");
  }
  if (!isOwnBytes(plaintext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD plaintext and AAD must be non-shared Uint8Array.");
  }
  try {
    return ok(xchacha20poly1305(key, nonce, aad).encrypt(plaintext));
  } catch {
    return err("MALFORMED_ENVELOPE", "AEAD_ENCRYPT_FAILED", "XChaCha20-Poly1305 encryption failed.");
  }
}

/** Decrypt ciphertext (including 16-byte Poly1305 tag) with XChaCha20-Poly1305. */
export function xchachaDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "XChaCha20-Poly1305 key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== XCHACHA_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "XChaCha20-Poly1305 nonce must be 24 non-shared bytes.");
  }
  if (!isOwnBytes(ciphertext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD ciphertext and AAD must be non-shared Uint8Array.");
  }
  if (ciphertext.length < AEAD_TAG_BYTES) {
    return authFailed();
  }
  try {
    return ok(xchacha20poly1305(key, nonce, aad).decrypt(ciphertext));
  } catch {
    return authFailed();
  }
}

/** Encrypt plaintext with IETF ChaCha20-Poly1305 (RFC 8439: 32-byte key, 12-byte nonce). */
export function chacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "ChaCha20-Poly1305 key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "ChaCha20-Poly1305 nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(plaintext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD plaintext and AAD must be non-shared Uint8Array.");
  }
  try {
    return ok(chacha20poly1305(key, nonce, aad).encrypt(plaintext));
  } catch {
    return err("MALFORMED_ENVELOPE", "AEAD_ENCRYPT_FAILED", "ChaCha20-Poly1305 encryption failed.");
  }
}

/** Decrypt ciphertext (including 16-byte tag) with IETF ChaCha20-Poly1305 (RFC 8439). */
export function chacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "ChaCha20-Poly1305 key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "ChaCha20-Poly1305 nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(ciphertext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD ciphertext and AAD must be non-shared Uint8Array.");
  }
  if (ciphertext.length < AEAD_TAG_BYTES) {
    return authFailed();
  }
  try {
    return ok(chacha20poly1305(key, nonce, aad).decrypt(ciphertext));
  } catch {
    return authFailed();
  }
}

/**
 * Generate raw RFC 8439 IETF ChaCha20 keystream bytes (32-byte key, 12-byte nonce,
 * 32-bit initial block counter). Used by deterministic steganographic permutation.
 */
export function chacha20Keystream(
  key: Uint8Array,
  nonce: Uint8Array,
  byteLength: number,
  counter = 0,
): Uint8Array {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    throw new RangeError("ChaCha20 key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    throw new RangeError("ChaCha20 nonce must be 12 non-shared bytes.");
  }
  if (!Number.isInteger(byteLength) || byteLength < 0) {
    throw new RangeError("ChaCha20 byteLength must be a non-negative integer.");
  }
  if (!Number.isInteger(counter) || counter < 0 || counter >= MAX_U32_PLUS_ONE) {
    throw new RangeError("ChaCha20 counter must be an integer in [0, 2^32 - 1].");
  }
  if (byteLength === 0) {
    return new Uint8Array(0);
  }
  const blocksNeeded = Math.ceil(byteLength / CHACHA20_BLOCK_BYTES);
  if (counter + blocksNeeded > MAX_U32_PLUS_ONE) {
    throw new RangeError("ChaCha20 block counter overflow.");
  }
  const out = new Uint8Array(byteLength);
  return chacha20(key, nonce, out, out, counter);
}

/** Pure-JS AES-256-GCM encryption via @noble/ciphers (fallback & differential testing). */
export function aes256GcmEncryptNoble(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "AES-256-GCM key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "AES-256-GCM nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(plaintext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD plaintext and AAD must be non-shared Uint8Array.");
  }
  try {
    return ok(nobleAesGcm(key, nonce, aad).encrypt(plaintext));
  } catch {
    return err("MALFORMED_ENVELOPE", "AEAD_ENCRYPT_FAILED", "AES-256-GCM encryption failed.");
  }
}

/** Pure-JS AES-256-GCM decryption via @noble/ciphers (fallback & differential testing). */
export function aes256GcmDecryptNoble(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Result<Uint8Array> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "AES-256-GCM key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "AES-256-GCM nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(ciphertext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD ciphertext and AAD must be non-shared Uint8Array.");
  }
  if (ciphertext.length < AEAD_TAG_BYTES) {
    return authFailed();
  }
  try {
    return ok(nobleAesGcm(key, nonce, aad).decrypt(ciphertext));
  } catch {
    return authFailed();
  }
}

/**
 * Encrypt plaintext with AES-256-GCM (32-byte key, 12-byte nonce, 128-bit tag).
 * Uses Web Crypto `crypto.subtle` when available, with transparent fallback to
 * `@noble/ciphers/aes.js` producing bit-identical ciphertext and tag.
 */
export async function aes256GcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Result<Uint8Array>> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "AES-256-GCM key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "AES-256-GCM nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(plaintext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD plaintext and AAD must be non-shared Uint8Array.");
  }

  const subtle = globalThis.crypto?.subtle;
  if (
    subtle !== undefined &&
    typeof subtle.importKey === "function" &&
    typeof subtle.encrypt === "function"
  ) {
    let cryptoKey: CryptoKey | null = null;
    try {
      cryptoKey = await subtle.importKey(
        "raw",
        toArrayBufferView(key),
        { name: "AES-GCM" },
        false,
        ["encrypt"],
      );
    } catch {
      cryptoKey = null;
    }
    if (cryptoKey !== null) {
      const algorithm: AesGcmParams =
        aad !== undefined && aad.byteLength > 0
          ? {
              name: "AES-GCM",
              iv: toArrayBufferView(nonce),
              additionalData: toArrayBufferView(aad),
              tagLength: 128,
            }
          : {
              name: "AES-GCM",
              iv: toArrayBufferView(nonce),
              tagLength: 128,
            };
      try {
        const ctBuffer = await subtle.encrypt(algorithm, cryptoKey, toArrayBufferView(plaintext));
        return ok(new Uint8Array(ctBuffer));
      } catch {
        return err("MALFORMED_ENVELOPE", "AEAD_ENCRYPT_FAILED", "AES-256-GCM encryption failed.");
      }
    }
  }

  return aes256GcmEncryptNoble(key, nonce, plaintext, aad);
}

/**
 * Decrypt ciphertext with AES-256-GCM (32-byte key, 12-byte nonce, 128-bit tag).
 * Uses Web Crypto `crypto.subtle` when available; never falls back on tag failure.
 */
export async function aes256GcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Result<Uint8Array>> {
  if (!isOwnBytes(key) || key.length !== KEY_BYTES) {
    return err("INVALID_KEY", "INVALID_AEAD_KEY_LENGTH", "AES-256-GCM key must be 32 non-shared bytes.");
  }
  if (!isOwnBytes(nonce) || nonce.length !== IETF_NONCE_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_NONCE_LENGTH", "AES-256-GCM nonce must be 12 non-shared bytes.");
  }
  if (!isOwnBytes(ciphertext) || (aad !== undefined && !isOwnBytes(aad))) {
    return err("MALFORMED_ENVELOPE", "INVALID_AEAD_INPUT", "AEAD ciphertext and AAD must be non-shared Uint8Array.");
  }
  if (ciphertext.length < AEAD_TAG_BYTES) {
    return authFailed();
  }

  const subtle = globalThis.crypto?.subtle;
  if (
    subtle !== undefined &&
    typeof subtle.importKey === "function" &&
    typeof subtle.decrypt === "function"
  ) {
    let cryptoKey: CryptoKey | null = null;
    try {
      cryptoKey = await subtle.importKey(
        "raw",
        toArrayBufferView(key),
        { name: "AES-GCM" },
        false,
        ["decrypt"],
      );
    } catch {
      cryptoKey = null;
    }
    if (cryptoKey !== null) {
      const algorithm: AesGcmParams =
        aad !== undefined && aad.byteLength > 0
          ? {
              name: "AES-GCM",
              iv: toArrayBufferView(nonce),
              additionalData: toArrayBufferView(aad),
              tagLength: 128,
            }
          : {
              name: "AES-GCM",
              iv: toArrayBufferView(nonce),
              tagLength: 128,
            };
      try {
        const ptBuffer = await subtle.decrypt(algorithm, cryptoKey, toArrayBufferView(ciphertext));
        return ok(new Uint8Array(ptBuffer));
      } catch {
        return authFailed();
      }
    }
  }

  return aes256GcmDecryptNoble(key, nonce, ciphertext, aad);
}

/** Unified async AEAD encryption across GhostEnvelope v1 suites. */
export async function aeadEncrypt(
  suite: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Result<Uint8Array>> {
  if (suite === "xchacha20-poly1305") {
    return xchachaEncrypt(key, nonce, plaintext, aad);
  }
  if (suite === "aes-256-gcm") {
    return aes256GcmEncrypt(key, nonce, plaintext, aad);
  }
  return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_SUITE", "Unsupported AEAD cipher suite.");
}

/** Unified async AEAD decryption across GhostEnvelope v1 suites. */
export async function aeadDecrypt(
  suite: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Result<Uint8Array>> {
  if (suite === "xchacha20-poly1305") {
    return xchachaDecrypt(key, nonce, ciphertext, aad);
  }
  if (suite === "aes-256-gcm") {
    return aes256GcmDecrypt(key, nonce, ciphertext, aad);
  }
  return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_SUITE", "Unsupported AEAD cipher suite.");
}
