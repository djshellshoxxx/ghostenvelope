/**
 * X25519 key generation, strict BIP-350 Bech32m encoding/decoding (`gepub1` /
 * `gesec1`), key fingerprints, and optional encrypted private key backup (`GEKB` v1).
 */

import { x25519 } from "@noble/curves/ed25519.js";
import {
  ARGON2_PRESETS,
  BECH32M_HRP,
  GEKB_MAGIC,
  GEKB_V1_BYTES,
  GEKB_VERSION,
  KEY_VERSION_X25519,
  type Argon2Params,
  type Argon2Preset,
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
  sha256Concat,
  isAllZeroConstantTime,
  validateArgon2Params,
  validatePasswordBytes,
  deriveArgon2id,
} from "./kdf.js";
import { xchachaEncrypt, xchachaDecrypt } from "./aead.js";
import { isCanonicalX25519PublicKey } from "./hpke.js";

const utf8Encoder = new TextEncoder();

const FINGERPRINT_DOMAIN = utf8Encoder.encode("GhostEnvelope-v1-KeyFingerprint\0");
const KEY_BACKUP_DOMAIN = utf8Encoder.encode("GhostEnvelope-v1-KeyBackup\0");

const BECH32M_CONST = 0x2bc830a3;
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3] as const;

const BECH32_CHARSET_REV: Readonly<Int8Array> = (() => {
  const table = new Int8Array(128).fill(-1);
  for (let i = 0; i < BECH32_CHARSET.length; i++) {
    table[BECH32_CHARSET.charCodeAt(i)] = i;
  }
  return table;
})();

export interface KeyPair {
  readonly publicKey: Uint8Array;
  readonly privateKey: Uint8Array;
  readonly publicKeyEncoded: string;
  readonly privateKeyEncoded: string;
  readonly fingerprint: string;
}

export interface ParsedPublicKey {
  readonly publicKey: Uint8Array;
  readonly fingerprint: string;
  readonly encoded: string;
}

export interface DecodedBech32mRaw {
  readonly hrp: string;
  readonly words: Uint8Array;
}

export interface DecodedBech32m {
  readonly hrp: string;
  readonly data: Uint8Array;
}

function bech32Polymod(values: readonly number[]): number {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i]!;
    for (let j = 0; j < 5; j++) {
      chk ^= -((top >>> j) & 1) & BECH32_GEN[j]!;
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) >>> 5);
  }
  out.push(0);
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) & 31);
  }
  return out;
}

function createBech32mChecksum(hrp: string, dataWords: readonly number[]): number[] {
  const values = bech32HrpExpand(hrp);
  try {
    for (let i = 0; i < dataWords.length; i++) {
      values.push(dataWords[i]!);
    }
    values.push(0, 0, 0, 0, 0, 0);
    const mod = (bech32Polymod(values) ^ BECH32M_CONST) >>> 0;
    const checksum: number[] = [];
    for (let i = 0; i < 6; i++) {
      checksum.push((mod >>> (5 * (5 - i))) & 31);
    }
    return checksum;
  } finally {
    values.fill(0);
  }
}

function convertBits(
  input: Uint8Array | readonly number[],
  fromBits: number,
  toBits: number,
  pad: boolean,
): Uint8Array | null {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;
  const result: number[] = [];

  try {
    for (let i = 0; i < input.length; i++) {
      const value = input[i]!;
      if (value < 0 || (value >>> fromBits) !== 0) {
        return null;
      }
      acc = ((acc << fromBits) | value) & maxAcc;
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        result.push((acc >>> bits) & maxv);
      }
    }

    if (pad) {
      if (bits > 0) {
        result.push((acc << (toBits - bits)) & maxv);
      }
    } else {
      if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
        return null;
      }
    }
    return Uint8Array.from(result);
  } finally {
    result.fill(0);
  }
}

/**
 * Encode raw 5-bit words using strict BIP-350 Bech32m (`0x2bc830a3`).
 */
export function encodeBech32mWords(hrp: string, words: readonly number[] | Uint8Array): string {
  if (typeof hrp !== "string" || hrp.length < 1 || hrp.length > 83) {
    throw new RangeError("Bech32m HRP length must be between 1 and 83.");
  }
  for (let i = 0; i < hrp.length; i++) {
    const code = hrp.charCodeAt(i);
    if (code < 33 || code > 126 || (code >= 65 && code <= 90)) {
      throw new RangeError("Bech32m HRP must contain lowercase printable ASCII characters.");
    }
  }
  const wordArr: number[] = [];
  let checksum: number[] | undefined;
  try {
    for (let i = 0; i < words.length; i++) {
      const w = words[i]!;
      if (!Number.isInteger(w) || w < 0 || w > 31) {
        throw new RangeError("Bech32m data words must be 5-bit integers in [0, 31].");
      }
      wordArr.push(w);
    }
    const totalLen = hrp.length + 1 + wordArr.length + 6;
    if (totalLen > 90) {
      throw new RangeError("Bech32m encoded string exceeds the 90-character BIP-350 limit.");
    }
    checksum = createBech32mChecksum(hrp, wordArr);
    let out = `${hrp}1`;
    for (let i = 0; i < wordArr.length; i++) {
      out += BECH32_CHARSET[wordArr[i]!]!;
    }
    for (let i = 0; i < checksum.length; i++) {
      out += BECH32_CHARSET[checksum[i]!]!;
    }
    return out;
  } finally {
    wordArr.fill(0);
    checksum?.fill(0);
  }
}

/**
 * Encode raw bytes to strict BIP-350 Bech32m (`0x2bc830a3`).
 */
export function encodeBech32m(hrp: string, data: Uint8Array): string {
  if (!isUint8Array(data) || isSharedBuffer(data)) {
    throw new TypeError("Bech32m data must be a non-shared Uint8Array.");
  }
  const words = convertBits(data, 8, 5, true);
  if (words === null) {
    throw new RangeError("Failed to convert bytes to 5-bit Bech32m words.");
  }
  try {
    return encodeBech32mWords(hrp, words);
  } finally {
    wipeBytes(words);
  }
}

/**
 * Decode a strict BIP-350 Bech32m string into HRP + 5-bit data words.
 * Rejects Bech32 v1 (`1`), mixed-case input, out-of-range ASCII, missing/empty
 * HRP, invalid characters, and strings longer than 90 characters.
 */
export function decodeBech32mRaw(encoded: string): Result<DecodedBech32mRaw> {
  if (typeof encoded !== "string" || encoded.length < 8 || encoded.length > 90) {
    return err("INVALID_KEY", "BECH32M_INVALID_LENGTH", "Bech32m string length is out of bounds.");
  }
  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < encoded.length; i++) {
    const code = encoded.charCodeAt(i);
    if (code < 33 || code > 126) {
      return err("INVALID_KEY", "BECH32M_INVALID_CHAR", "Bech32m string contains out-of-range characters.");
    }
    if (code >= 97 && code <= 122) hasLower = true;
    if (code >= 65 && code <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    return err("INVALID_KEY", "BECH32M_MIXED_CASE", "Bech32m string must not mix uppercase and lowercase.");
  }

  const lower = encoded.toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || sep + 7 > lower.length) {
    return err("INVALID_KEY", "BECH32M_INVALID_SEPARATOR", "Bech32m string has missing or misplaced separator.");
  }

  const hrp = lower.slice(0, sep);
  const dataPartLen = lower.length - sep - 1;
  const dataWords = new Uint8Array(dataPartLen);
  const polymodInput = bech32HrpExpand(hrp);

  try {
    for (let i = 0; i < dataPartLen; i++) {
      const code = lower.charCodeAt(sep + 1 + i);
      const val = code < 128 ? BECH32_CHARSET_REV[code]! : -1;
      if (val === -1) {
        wipeBytes(dataWords);
        return err("INVALID_KEY", "BECH32M_INVALID_DATA_CHAR", "Bech32m data part contains an invalid character.");
      }
      dataWords[i] = val;
      polymodInput.push(val);
    }

    if (bech32Polymod(polymodInput) !== BECH32M_CONST) {
      wipeBytes(dataWords);
      return err("INVALID_KEY", "BECH32M_INVALID_CHECKSUM", "Bech32m checksum verification failed.");
    }

    wipeBytes(dataWords.subarray(dataPartLen - 6));
    return ok({ hrp, words: dataWords.subarray(0, dataPartLen - 6) });
  } finally {
    polymodInput.fill(0);
  }
}

/**
 * Decode a strict BIP-350 Bech32m string to HRP + 8-bit payload bytes,
 * requiring strictly zero trailing padding bits.
 */
export function decodeBech32m(encoded: string): Result<DecodedBech32m> {
  const rawRes = decodeBech32mRaw(encoded);
  if (!rawRes.ok) return rawRes;

  try {
    const data = convertBits(rawRes.value.words, 5, 8, false);
    if (data === null) {
      return err(
        "INVALID_KEY",
        "BECH32M_INVALID_PADDING",
        "Bech32m string has non-zero or superfluous padding bits.",
      );
    }
    return ok({ hrp: rawRes.value.hrp, data });
  } finally {
    wipeBytes(rawRes.value.words);
  }
}

/**
 * Compute the 128-bit GhostEnvelope v1 public key fingerprint:
 * `SHA-256("GhostEnvelope-v1-KeyFingerprint\0" || 0x01 || pk32)[0, 16)`
 * formatted as `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
 */
export function computeKeyFingerprint(pk32: Uint8Array): string {
  if (!isUint8Array(pk32) || isSharedBuffer(pk32) || pk32.length !== 32) {
    throw new RangeError("Public key must be 32 non-shared bytes to compute fingerprint.");
  }
  const digest = sha256Concat(FINGERPRINT_DOMAIN, Uint8Array.of(KEY_VERSION_X25519), pk32);
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const hi = digest[i]!.toString(16).padStart(2, "0");
    const lo = digest[i + 1]!.toString(16).padStart(2, "0");
    groups.push(`${hi}${lo}`.toUpperCase());
  }
  return groups.join("-");
}

function buildVersionedKeyPayload(key32: Uint8Array): Uint8Array {
  const payload = new Uint8Array(33);
  payload[0] = KEY_VERSION_X25519;
  payload.set(key32, 1);
  return payload;
}

function buildKeyPairFromPrivateKey(sk32: Uint8Array): KeyPair {
  const publicKey = x25519.getPublicKey(sk32);
  const pubPayload = buildVersionedKeyPayload(publicKey);
  const secPayload = buildVersionedKeyPayload(sk32);
  try {
    const publicKeyEncoded = encodeBech32m(BECH32M_HRP.PUBLIC, pubPayload);
    const privateKeyEncoded = encodeBech32m(BECH32M_HRP.PRIVATE, secPayload);
    const fingerprint = computeKeyFingerprint(publicKey);
    return {
      publicKey,
      privateKey: sk32,
      publicKeyEncoded,
      privateKeyEncoded,
      fingerprint,
    };
  } finally {
    wipeBytes(secPayload);
  }
}

/** Generate a fresh CSPRNG X25519 key pair with Bech32m encodings and fingerprint. */
export function generateKeyPair(): KeyPair {
  let sk = randomBytes(32);
  while (isAllZeroConstantTime(sk)) {
    wipeBytes(sk);
    sk = randomBytes(32);
  }
  try {
    return buildKeyPairFromPrivateKey(sk);
  } catch (e) {
    wipeBytes(sk);
    throw e;
  }
}

/**
 * Generate a genuine random Curve25519 public key without allocating Bech32m
 * key strings, immediately wiping the discarded ephemeral private key.
 */
export function generateRandomX25519PublicKey(): Uint8Array {
  let sk = randomBytes(32);
  while (isAllZeroConstantTime(sk)) {
    wipeBytes(sk);
    sk = randomBytes(32);
  }
  try {
    return x25519.getPublicKey(sk);
  } finally {
    wipeBytes(sk);
  }
}

/** Parse and validate a `gepub1...` Bech32m public key string. */
export function parsePublicKey(encoded: string): Result<ParsedPublicKey> {
  if (typeof encoded !== "string") {
    return err("INVALID_KEY", "PUBLIC_KEY_NOT_STRING", "Public key must be a string.");
  }
  const decodedRes = decodeBech32m(encoded.trim());
  if (!decodedRes.ok) return decodedRes;

  const { hrp, data } = decodedRes.value;
  try {
    if (hrp !== BECH32M_HRP.PUBLIC) {
      return err("INVALID_KEY", "INVALID_PUBLIC_KEY_HRP", "Public key must use the gepub prefix.");
    }
    if (data.length !== 33) {
      return err("INVALID_KEY", "INVALID_PUBLIC_KEY_LENGTH", "Public key payload must be 33 bytes.");
    }
    if (data[0] !== KEY_VERSION_X25519) {
      return err("UNSUPPORTED_VERSION", "UNSUPPORTED_KEY_VERSION", "Unsupported public key version.");
    }
    const publicKey = data.slice(1, 33);
    if (!isCanonicalX25519PublicKey(publicKey)) {
      return err("INVALID_KEY", "INVALID_X25519_PUBLIC_KEY", "Public key is not a valid canonical X25519 key.");
    }
    return ok({
      publicKey,
      fingerprint: computeKeyFingerprint(publicKey),
      encoded: encodeBech32m(BECH32M_HRP.PUBLIC, data),
    });
  } finally {
    wipeBytes(data);
  }
}

/** Parse and validate a `gesec1...` Bech32m private key string. */
export function parsePrivateKey(encoded: string): Result<KeyPair> {
  if (typeof encoded !== "string") {
    return err("INVALID_KEY", "PRIVATE_KEY_NOT_STRING", "Private key must be a string.");
  }
  const decodedRes = decodeBech32m(encoded.trim());
  if (!decodedRes.ok) return decodedRes;

  const { hrp, data } = decodedRes.value;
  try {
    if (hrp !== BECH32M_HRP.PRIVATE) {
      return err("INVALID_KEY", "INVALID_PRIVATE_KEY_HRP", "Private key must use the gesec prefix.");
    }
    if (data.length !== 33) {
      return err("INVALID_KEY", "INVALID_PRIVATE_KEY_LENGTH", "Private key payload must be 33 bytes.");
    }
    if (data[0] !== KEY_VERSION_X25519) {
      return err("UNSUPPORTED_VERSION", "UNSUPPORTED_KEY_VERSION", "Unsupported private key version.");
    }
    const sk32 = data.slice(1, 33);
    if (isAllZeroConstantTime(sk32)) {
      wipeBytes(sk32);
      return err("INVALID_KEY", "ZERO_PRIVATE_KEY", "Private key must not be all-zero.");
    }
    try {
      return ok(buildKeyPairFromPrivateKey(sk32));
    } catch (e) {
      wipeBytes(sk32);
      throw e;
    }
  } finally {
    wipeBytes(data);
  }
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0
  );
}

function writeU32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

function resolveBackupArgon2Params(
  presetOrParams?: Argon2Preset | Argon2Params,
): Result<Argon2Params> {
  if (presetOrParams === undefined) {
    return ok(ARGON2_PRESETS.standard);
  }
  if (typeof presetOrParams === "string") {
    if (
      presetOrParams === "mobile-tor" ||
      presetOrParams === "standard" ||
      presetOrParams === "high"
    ) {
      return ok(ARGON2_PRESETS[presetOrParams]);
    }
    return err("MALFORMED_ENVELOPE", "INVALID_ARGON2_PRESET", "Unknown Argon2id preset.");
  }
  return validateArgon2Params(presetOrParams);
}

function buildKeyBackupAad(header54: Uint8Array): Uint8Array {
  const aad = new Uint8Array(KEY_BACKUP_DOMAIN.byteLength + header54.byteLength);
  aad.set(KEY_BACKUP_DOMAIN, 0);
  aad.set(header54, KEY_BACKUP_DOMAIN.byteLength);
  return aad;
}

/**
 * Export an encrypted private key backup (`GEKB` v1, exact 103 bytes).
 * Uses Argon2id + XChaCha20-Poly1305 with header-bound AAD and wipes all
 * temporary secret buffers in `finally`.
 */
export async function exportEncryptedKeyBackup(
  privateKey: Uint8Array,
  password: string,
  preset?: Argon2Preset | Argon2Params,
  onProgress?: (progress: number) => void,
): Promise<Result<Uint8Array>> {
  if (
    !isUint8Array(privateKey) ||
    isSharedBuffer(privateKey) ||
    privateKey.length !== 32 ||
    isAllZeroConstantTime(privateKey)
  ) {
    return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "Private key must be 32 non-zero bytes.");
  }

  const pwRes = validatePasswordBytes(password);
  if (!pwRes.ok) return pwRes;

  const paramsRes = resolveBackupArgon2Params(preset);
  if (!paramsRes.ok) {
    wipeBytes(pwRes.value);
    return paramsRes;
  }

  const passwordUtf8 = pwRes.value;
  const params = paramsRes.value;
  let kek: Uint8Array | undefined;
  let plaintext: Uint8Array | undefined;

  try {
    const out = new Uint8Array(GEKB_V1_BYTES);
    out[0] = GEKB_MAGIC[0];
    out[1] = GEKB_MAGIC[1];
    out[2] = GEKB_MAGIC[2];
    out[3] = GEKB_MAGIC[3];
    out[4] = GEKB_VERSION;
    writeU32BE(out, 5, params.memoryKiB);
    writeU32BE(out, 9, params.iterations);
    out[13] = params.parallelism;

    const salt = randomBytes(16);
    const nonce = randomBytes(24);
    out.set(salt, 14);
    out.set(nonce, 30);

    const kekRes = await deriveArgon2id(passwordUtf8, salt, params, onProgress);
    if (!kekRes.ok) return kekRes;
    kek = kekRes.value;

    plaintext = buildVersionedKeyPayload(privateKey);
    const aad = buildKeyBackupAad(out.subarray(0, 54));
    const ctRes = xchachaEncrypt(kek, nonce, plaintext, aad);
    if (!ctRes.ok) return ctRes;

    out.set(ctRes.value, 54);
    return ok(out);
  } finally {
    wipeBytes(passwordUtf8, kek, plaintext);
  }
}

/**
 * Import and decrypt an encrypted private key backup (`GEKB` v1, exact 103 bytes).
 * Enforces exact length and Argon2id DoS bounds before executing KDF.
 */
export async function importEncryptedKeyBackup(
  bytes: Uint8Array,
  password: string,
  onProgress?: (progress: number) => void,
): Promise<Result<KeyPair>> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("UNSUPPORTED_FORMAT", "INVALID_INPUT_BUFFER", "Backup input must be a non-shared Uint8Array.");
  }
  if (
    bytes.length < 4 ||
    bytes[0] !== GEKB_MAGIC[0] ||
    bytes[1] !== GEKB_MAGIC[1] ||
    bytes[2] !== GEKB_MAGIC[2] ||
    bytes[3] !== GEKB_MAGIC[3]
  ) {
    return err("UNSUPPORTED_FORMAT", "INVALID_GEKB_MAGIC", "File is not a GhostEnvelope key backup (GEKB).");
  }
  if (bytes.length < 5) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_GEKB", "Key backup is truncated.");
  }
  if (bytes[4] !== GEKB_VERSION) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_GEKB_VERSION", "Unsupported key backup version.");
  }
  if (bytes.length !== GEKB_V1_BYTES) {
    return err("MALFORMED_ENVELOPE", "INVALID_GEKB_LENGTH", "Key backup must be exactly 103 bytes.");
  }

  const memoryKiB = readU32BE(bytes, 5);
  const iterations = readU32BE(bytes, 9);
  const parallelism = bytes[13]!;
  const paramsRes = validateArgon2Params({
    memoryKiB,
    iterations,
    parallelism: parallelism as 1,
  });
  if (!paramsRes.ok) return paramsRes;

  const pwRes = validatePasswordBytes(password);
  if (!pwRes.ok) return pwRes;

  const passwordUtf8 = pwRes.value;
  let kek: Uint8Array | undefined;
  let plaintext: Uint8Array | undefined;

  try {
    const salt = bytes.subarray(14, 30);
    const nonce = bytes.subarray(30, 54);
    const ciphertext = bytes.subarray(54, 103);

    const kekRes = await deriveArgon2id(passwordUtf8, salt, paramsRes.value, onProgress);
    if (!kekRes.ok) return kekRes;
    kek = kekRes.value;

    const aad = buildKeyBackupAad(bytes.subarray(0, 54));
    const ptRes = xchachaDecrypt(kek, nonce, ciphertext, aad);
    if (!ptRes.ok) return authFailed();
    plaintext = ptRes.value;

    if (plaintext.length !== 33) {
      return err("MALFORMED_PAYLOAD", "INVALID_GEKB_PAYLOAD_LENGTH", "Decrypted key backup has invalid length.");
    }
    if (plaintext[0] !== KEY_VERSION_X25519) {
      return err("UNSUPPORTED_VERSION", "UNSUPPORTED_KEY_VERSION", "Unsupported key version inside backup.");
    }
    const sk32 = plaintext.slice(1, 33);
    if (isAllZeroConstantTime(sk32)) {
      wipeBytes(sk32);
      return err("INVALID_KEY", "ZERO_PRIVATE_KEY", "Decrypted private key must not be all-zero.");
    }
    try {
      return ok(buildKeyPairFromPrivateKey(sk32));
    } catch (e) {
      wipeBytes(sk32);
      throw e;
    }
  } finally {
    wipeBytes(passwordUtf8, kek, plaintext);
  }
}
