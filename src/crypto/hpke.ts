/**
 * Exact RFC 9180 HPKE Base mode implementation for:
 *   Mode: 0x00 (mode_base)
 *   KEM:  0x0020 DHKEM(X25519, HKDF-SHA256)
 *   KDF:  0x0001 HKDF-SHA256
 *   AEAD: 0x0003 ChaCha20Poly1305
 */

import { x25519 } from "@noble/curves/ed25519.js";
import {
  AEAD_TAG_BYTES,
  type Result,
  ok,
  err,
  authFailed,
  isUint8Array,
  isSharedBuffer,
  wipeBytes,
} from "../shared/index.js";
import { randomBytes } from "./random.js";
import {
  hkdfExtractSha256,
  hkdfExpandSha256,
  isAllZeroConstantTime,
} from "./kdf.js";
import { chacha20Poly1305Encrypt, chacha20Poly1305Decrypt } from "./aead.js";

const utf8Encoder = new TextEncoder();

const HPKE_VERSION_LABEL = utf8Encoder.encode("HPKE-v1");
const KEM_SUITE_ID = Uint8Array.of(0x4b, 0x45, 0x4d, 0x00, 0x20); // "KEM" || I2OSP(0x0020, 2)
const HPKE_SUITE_ID = Uint8Array.of(
  0x48, 0x50, 0x4b, 0x45, // "HPKE"
  0x00, 0x20, // KEM  = DHKEM(X25519, HKDF-SHA256)
  0x00, 0x01, // KDF  = HKDF-SHA256
  0x00, 0x03, // AEAD = ChaCha20Poly1305
);

const MODE_BASE = 0x00;
const N_SECRET = 32;
const N_SK = 32;
const N_PK = 32;
const N_K = 32;
const N_N = 12;
const N_H = 32;

const EMPTY_BYTES = new Uint8Array(0);
const LABEL_DKP_PRK = utf8Encoder.encode("dkp_prk");
const LABEL_SK = utf8Encoder.encode("sk");
const LABEL_EAE_PRK = utf8Encoder.encode("eae_prk");
const LABEL_SHARED_SECRET = utf8Encoder.encode("shared_secret");
const LABEL_PSK_ID_HASH = utf8Encoder.encode("psk_id_hash");
const LABEL_INFO_HASH = utf8Encoder.encode("info_hash");
const LABEL_SECRET = utf8Encoder.encode("secret");
const LABEL_KEY = utf8Encoder.encode("key");
const LABEL_BASE_NONCE = utf8Encoder.encode("base_nonce");
const LABEL_EXP = utf8Encoder.encode("exp");

/** Field prime p = 2^255 - 19 for Curve25519. */
const P_25519 = (1n << 255n) - 19n;

/**
 * All 5 canonical u-coordinates mod p of small-order points on Curve25519
 * (order dividing 8) and its quadratic twist (order dividing 4). Together with
 * the canonical range check u < 2^255 - 19 (unmasked bit 255), this rejects
 * every non-canonical encoding and all 12 classic small-order X25519 points.
 */
const SMALL_ORDER_U_COORDINATES: ReadonlySet<bigint> = new Set([
  0n,
  1n,
  P_25519 - 1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
]);

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

function labeledExtract(
  suiteId: Uint8Array,
  salt: Uint8Array,
  label: Uint8Array,
  ikm: Uint8Array,
): Uint8Array {
  const labeledIkm = concatBytes(HPKE_VERSION_LABEL, suiteId, label, ikm);
  try {
    return hkdfExtractSha256(salt, labeledIkm);
  } finally {
    wipeBytes(labeledIkm);
  }
}

function labeledExpand(
  suiteId: Uint8Array,
  prk: Uint8Array,
  label: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const lenBytes = Uint8Array.of((length >>> 8) & 0xff, length & 0xff);
  const labeledInfo = concatBytes(lenBytes, HPKE_VERSION_LABEL, suiteId, label, info);
  try {
    return hkdfExpandSha256(prk, labeledInfo, length);
  } finally {
    wipeBytes(labeledInfo);
  }
}

function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array): Uint8Array {
  const eaePrk = labeledExtract(KEM_SUITE_ID, EMPTY_BYTES, LABEL_EAE_PRK, dh);
  try {
    return labeledExpand(KEM_SUITE_ID, eaePrk, LABEL_SHARED_SECRET, kemContext, N_SECRET);
  } finally {
    wipeBytes(eaePrk);
  }
}

export interface HpkeBaseContextMaterial {
  readonly enc: Uint8Array;
  readonly sharedSecret: Uint8Array;
  readonly key: Uint8Array;
  readonly baseNonce: Uint8Array;
  readonly exporterSecret: Uint8Array;
}

export interface HpkeSealedBox {
  readonly enc: Uint8Array;
  readonly ciphertext: Uint8Array;
}

function keyScheduleBase(
  sharedSecret: Uint8Array,
  info: Uint8Array,
): {
  readonly key: Uint8Array;
  readonly baseNonce: Uint8Array;
  readonly exporterSecret: Uint8Array;
} {
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, EMPTY_BYTES, LABEL_PSK_ID_HASH, EMPTY_BYTES);
  const infoHash = labeledExtract(HPKE_SUITE_ID, EMPTY_BYTES, LABEL_INFO_HASH, info);
  const context = concatBytes(Uint8Array.of(MODE_BASE), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, LABEL_SECRET, EMPTY_BYTES);
  try {
    const key = labeledExpand(HPKE_SUITE_ID, secret, LABEL_KEY, context, N_K);
    const baseNonce = labeledExpand(HPKE_SUITE_ID, secret, LABEL_BASE_NONCE, context, N_N);
    const exporterSecret = labeledExpand(HPKE_SUITE_ID, secret, LABEL_EXP, context, N_H);
    return { key, baseNonce, exporterSecret };
  } finally {
    wipeBytes(pskIdHash, infoHash, context, secret);
  }
}

/**
 * Validate a 32-byte X25519 public key for canonical encoding and subgroup safety:
 * - Exact length 32 bytes (non-SharedArrayBuffer).
 * - Unmasked little-endian integer u < 2^255 - 19 (bit 255 must be 0).
 * - Not all-zero or any known small-order u-coordinate on Curve25519 or its twist.
 */
export function isCanonicalX25519PublicKey(pk32: Uint8Array): boolean {
  if (!isUint8Array(pk32) || isSharedBuffer(pk32) || pk32.length !== N_PK) {
    return false;
  }
  if ((pk32[31]! & 0x80) !== 0) {
    return false;
  }
  let u = 0n;
  for (let i = 31; i >= 0; i--) {
    u = (u << 8n) | BigInt(pk32[i]!);
  }
  if (u >= P_25519) {
    return false;
  }
  if (SMALL_ORDER_U_COORDINATES.has(u)) {
    return false;
  }
  return true;
}

/**
 * RFC 9180 §7.1.3 deterministic `DeriveKeyPair(ikm)` for DHKEM(X25519, HKDF-SHA256).
 * Exposed strictly for RFC 9180 Appendix A.2.1 KAT verification; production
 * key generation uses CSPRNG `generateKeyPair()`.
 */
export function deriveKeyPairX25519(ikm: Uint8Array): {
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
} {
  if (!isUint8Array(ikm) || isSharedBuffer(ikm) || ikm.byteLength < N_SK) {
    throw new RangeError("DeriveKeyPair ikm must be a non-shared Uint8Array of at least 32 bytes.");
  }
  const dkpPrk = labeledExtract(KEM_SUITE_ID, EMPTY_BYTES, LABEL_DKP_PRK, ikm);
  try {
    const privateKey = labeledExpand(KEM_SUITE_ID, dkpPrk, LABEL_SK, EMPTY_BYTES, N_SK);
    const publicKey = x25519.getPublicKey(privateKey);
    return { privateKey, publicKey };
  } finally {
    wipeBytes(dkpPrk);
  }
}

/**
 * RFC 9180 §5.1.1 `SetupBaseS` for DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
 * ChaCha20Poly1305. Optional `ephemeralSk` is intended solely for deterministic KATs.
 */
export function hpkeSetupBaseS(
  pkR: Uint8Array,
  info: Uint8Array,
  ephemeralSk?: Uint8Array,
): Result<HpkeBaseContextMaterial> {
  if (!isCanonicalX25519PublicKey(pkR)) {
    return err("INVALID_KEY", "INVALID_X25519_PUBLIC_KEY", "Recipient X25519 public key is invalid.");
  }
  if (!isUint8Array(info) || isSharedBuffer(info)) {
    return err("MALFORMED_ENVELOPE", "INVALID_HPKE_INFO", "HPKE info must be a Uint8Array.");
  }

  let skE: Uint8Array;
  if (ephemeralSk !== undefined) {
    if (
      !isUint8Array(ephemeralSk) ||
      isSharedBuffer(ephemeralSk) ||
      ephemeralSk.length !== N_SK ||
      isAllZeroConstantTime(ephemeralSk)
    ) {
      return err("INVALID_KEY", "INVALID_EPHEMERAL_KEY", "HPKE ephemeral private key must be 32 non-zero bytes.");
    }
    skE = new Uint8Array(ephemeralSk);
  } else {
    skE = randomBytes(N_SK);
  }

  let dh: Uint8Array | undefined;
  let kemContext: Uint8Array | undefined;
  try {
    const enc = x25519.getPublicKey(skE);
    try {
      dh = x25519.getSharedSecret(skE, pkR);
    } catch {
      return err("INVALID_KEY", "LOW_ORDER_X25519_KEY", "Recipient X25519 public key failed Diffie-Hellman validation.");
    }
    if (dh.length !== 32 || isAllZeroConstantTime(dh)) {
      return err("INVALID_KEY", "ZERO_DH_SHARED_SECRET", "Diffie-Hellman shared secret was all-zero.");
    }
    kemContext = concatBytes(enc, pkR);
    const sharedSecret = extractAndExpand(dh, kemContext);
    const { key, baseNonce, exporterSecret } = keyScheduleBase(sharedSecret, info);
    return ok({ enc, sharedSecret, key, baseNonce, exporterSecret });
  } finally {
    wipeBytes(skE, dh, kemContext);
  }
}

/**
 * RFC 9180 §6.1 single-shot `SealBase` (seq = 0).
 */
export function hpkeSealBase(
  pkR: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
  ephemeralSk?: Uint8Array,
): Result<HpkeSealedBox> {
  if (!isUint8Array(aad) || isSharedBuffer(aad) || !isUint8Array(plaintext) || isSharedBuffer(plaintext)) {
    return err("MALFORMED_ENVELOPE", "INVALID_HPKE_INPUT", "HPKE AAD and plaintext must be Uint8Array.");
  }
  const setupRes = hpkeSetupBaseS(pkR, info, ephemeralSk);
  if (!setupRes.ok) return setupRes;

  const { enc, sharedSecret, key, baseNonce, exporterSecret } = setupRes.value;
  try {
    const sealed = chacha20Poly1305Encrypt(key, baseNonce, plaintext, aad);
    if (!sealed.ok) return sealed;
    return ok({ enc, ciphertext: sealed.value });
  } finally {
    wipeBytes(sharedSecret, key, baseNonce, exporterSecret);
  }
}

/**
 * RFC 9180 §6.1 single-shot `OpenBase` (seq = 0).
 * Invalid local `skR` returns `INVALID_KEY`; any untrusted wire `enc` or tag
 * failure returns uniform `AUTHENTICATION_FAILED`.
 */
export function hpkeOpenBase(
  enc: Uint8Array,
  skR: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Result<Uint8Array> {
  if (
    !isUint8Array(skR) ||
    isSharedBuffer(skR) ||
    skR.length !== N_SK ||
    isAllZeroConstantTime(skR)
  ) {
    return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "Recipient X25519 private key is invalid.");
  }
  if (
    !isUint8Array(info) ||
    isSharedBuffer(info) ||
    !isUint8Array(aad) ||
    isSharedBuffer(aad)
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_HPKE_INPUT", "HPKE info and AAD must be Uint8Array.");
  }
  if (
    !isUint8Array(enc) ||
    isSharedBuffer(enc) ||
    !isCanonicalX25519PublicKey(enc) ||
    !isUint8Array(ciphertext) ||
    isSharedBuffer(ciphertext) ||
    ciphertext.length < AEAD_TAG_BYTES
  ) {
    return authFailed();
  }

  let dh: Uint8Array | undefined;
  let pkRm: Uint8Array | undefined;
  let kemContext: Uint8Array | undefined;
  let sharedSecret: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  let baseNonce: Uint8Array | undefined;
  let exporterSecret: Uint8Array | undefined;

  try {
    try {
      dh = x25519.getSharedSecret(skR, enc);
    } catch {
      return authFailed();
    }
    if (dh.length !== 32 || isAllZeroConstantTime(dh)) {
      return authFailed();
    }
    pkRm = x25519.getPublicKey(skR);
    kemContext = concatBytes(enc, pkRm);
    sharedSecret = extractAndExpand(dh, kemContext);
    const schedule = keyScheduleBase(sharedSecret, info);
    key = schedule.key;
    baseNonce = schedule.baseNonce;
    exporterSecret = schedule.exporterSecret;

    return chacha20Poly1305Decrypt(key, baseNonce, ciphertext, aad);
  } finally {
    wipeBytes(dh, pkRm, kemContext, sharedSecret, key, baseNonce, exporterSecret);
  }
}
