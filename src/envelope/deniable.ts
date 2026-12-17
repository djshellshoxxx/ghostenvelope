/**
 * `GENV` v2 Ephemeral Deniable Envelope implementation:
 * - Fixed dual-compartment wire format (`Compartment 0` + `Compartment 1`)
 * - Discrete `slotCapacityBytes` buckets with CSPRNG padding
 * - 50/50 CSPRNG compartment order randomization
 * - Default `AES-256-GCM` (`0x02`) + optional `XChaCha20-Poly1305` (`0x01`)
 * - Shared outer Argon2id salt (single KDF call on open) + symmetric HPKE slots
 * - Encrypted two-stage device binding (`stageKey[32] || deviceKeyId[16]`)
 * - Constant-count compartment/HPKE unwrap, mandatory CMT-4 `keyCommit`,
 *   authenticated `innerHeader` v2, and pre-release policy enforcement hooks.
 *
 * Strictly DOM-free, network-free, and storage-free.
 */

import {
  AEAD_TAG_BYTES,
  ARGON2_PRESETS,
  DEFAULT_CHUNK_SIZE_EXP,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GENV_MAGIC,
  GENV_V2_HEADER_BASE_BYTES,
  GENV_V2_HPKE_SLOT_BYTES,
  GENV_V2_LARGE_BUCKET_STEP_BYTES,
  GENV_V2_MAX_ENVELOPE_BYTES,
  GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT,
  GENV_V2_MAX_SLOT_CAPACITY_BYTES,
  GENV_V2_MIN_INNER_HEADER_BYTES,
  GENV_V2_PW_WRAP_BYTES,
  GENV_V2_SHARED_ARGON2_BYTES,
  GENV_V2_SLOT_CAPACITY_BUCKETS,
  GENV_V2_VERSION,
  INNER_HEADER_V2_VERSION,
  KEY_COMMIT_BYTES,
  MAX_CHUNK_SIZE_EXP,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  MIN_CHUNK_SIZE_EXP,
  PAYLOAD_KIND_ID,
  PER_KIND_MAX_PAYLOAD_BYTES,
  POLICY_FLAGS,
  type AeadSuite,
  type Argon2Params,
  type Argon2Preset,
  type GhostEnvelopeErrorCode,
  type PayloadKind,
  type Result,
  ok,
  err,
  authFailed,
  isUint8Array,
  isSharedBuffer,
  isPayloadKind,
  decodeUtf8Strict,
  encodeUtf8Strict,
  isValidEnvelopeFilename,
  isValidMimeAscii,
  wipeBytes,
} from "../shared/index.js";
import {
  aeadDecrypt,
  aeadEncrypt,
  aeadNonceLength,
  constantTimeEqual,
  deriveArgon2id,
  generateRandomX25519PublicKey,
  hkdfSha256,
  hpkeOpenBase,
  hpkeSealBase,
  isAllZeroConstantTime,
  isCanonicalX25519PublicKey,
  randomBytes,
  sha256,
  sha256Concat,
  validateArgon2Params,
  validatePasswordBytes,
} from "../crypto/index.js";
import {
  evaluateEffectiveClock,
  isTimestampExpired,
  resolveExpirationPolicyConfig,
  type AuthenticatedEnvelopePolicy,
  type EnvelopePolicyHooks,
  type ExpirationPolicyConfig,
  type OpenedPolicySummary,
} from "../policy/index.js";
import { type ArchiveFileEntry, packArchive, unpackArchive } from "./archive.js";
import {
  type EnvelopeOptions,
  type EnvelopeSubkeys,
  type OpenedEnvelope,
  type UnlockCredential,
  aeadSuiteToId,
  parseOuterEnvelopeV2,
  payloadKindIdToKind,
  readU16BE,
  readU32BE,
  readU64BE,
  resolveMaxPayloadBytes,
  writeU16BE,
  writeU32BE,
  writeU64BE,
} from "./format.js";

const utf8Encoder = new TextEncoder();

export const V2_SLOT_KEK_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-SlotKEK-0"),
  utf8Encoder.encode("GhostEnvelope-v2-SlotKEK-1"),
]);

export const V2_WRAP_PW_DOMAIN = utf8Encoder.encode("GhostEnvelope-v2-Wrap-PW\0");

export const V2_HPKE_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-HPKE-X25519-0"),
  utf8Encoder.encode("GhostEnvelope-v2-HPKE-X25519-1"),
]);

export const V2_WRAP_HPKE_DOMAIN = utf8Encoder.encode("GhostEnvelope-v2-Wrap-HPKE\0");

export const V2_DEVICE_BOUND_FK_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-DeviceBoundFK-0"),
  utf8Encoder.encode("GhostEnvelope-v2-DeviceBoundFK-1"),
]);

export const V2_KEY_COMMIT_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-KeyCommit-0"),
  utf8Encoder.encode("GhostEnvelope-v2-KeyCommit-1"),
]);

export const V2_PAYLOAD_KEY_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-PayloadKey-0"),
  utf8Encoder.encode("GhostEnvelope-v2-PayloadKey-1"),
]);

export const V2_NONCE_PREFIX_INFO: readonly [Uint8Array, Uint8Array] = Object.freeze([
  utf8Encoder.encode("GhostEnvelope-v2-NoncePrefix-0"),
  utf8Encoder.encode("GhostEnvelope-v2-NoncePrefix-1"),
]);

export const V2_CHUNK_AAD_DOMAIN = utf8Encoder.encode("GENV2-CHK\0");

const SLOT_SECRET_PLAINTEXT_BYTES = 48; // stageKey (32 B) || deviceKeyId (16 B)
const MAX_FILENAME_UTF8_BYTES = 255;
const MAX_MIME_ASCII_BYTES = 127;
const RANDOM_FILL_CHUNK_BYTES = 65_536;

export interface DeniableCompartmentRequest {
  readonly kind: PayloadKind;
  readonly payload?: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename?: string;
  readonly mimeType?: string;
  readonly password?: string;
  readonly x25519PublicKeys?: readonly Uint8Array[];
  readonly policy?: ExpirationPolicyConfig;
}

export interface SealDeniableRequest {
  readonly primary: DeniableCompartmentRequest;
  readonly decoy?: DeniableCompartmentRequest;
  /** Default AEAD suite in `GENV` v2 is `"aes-256-gcm"` (`0x02`). */
  readonly aead?: AeadSuite;
  readonly kdfPreset?: Argon2Preset;
  readonly kdfParams?: Argon2Params;
  readonly chunkSizeExp?: number;
  /** Optional minimum compartment capacity floor (snapped up to a discrete bucket). */
  readonly minSlotCapacityBytes?: number;
  /** Optional creation wall-clock override in Unix epoch ms (defaults to `Date.now()`). */
  readonly nowMs?: number;
}

export interface DeviceKeyRegistration {
  readonly policyIdHex: string;
  readonly deviceKey: Uint8Array;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly expireOnSessionEnd: boolean;
}

export interface SealedDeniableEnvelope {
  readonly bytes: Uint8Array;
  readonly slotCapacityBytes: number;
  readonly aead: AeadSuite;
  readonly hpkeSlotsPerCompartment: number;
  readonly deviceKeyRegistrations: readonly DeviceKeyRegistration[];
  readonly createdPolicies: readonly AuthenticatedEnvelopePolicy[];
}

export interface ParsedInnerStreamV2 {
  readonly kind: PayloadKind;
  readonly payload: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename: string;
  readonly mimeType: string;
  readonly policy: AuthenticatedEnvelopePolicy;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function fillRandomInPlace(target: Uint8Array): void {
  for (let off = 0; off < target.byteLength; off += RANDOM_FILL_CHUNK_BYTES) {
    const len = Math.min(RANDOM_FILL_CHUNK_BYTES, target.byteLength - off);
    const chunk = randomBytes(len);
    target.set(chunk, off);
    wipeBytes(chunk);
  }
}

function randomNonZeroBytes(length: number): Uint8Array {
  let out = randomBytes(length);
  while (isAllZeroConstantTime(out)) {
    wipeBytes(out);
    out = randomBytes(length);
  }
  return out;
}

/**
 * Unbiased CSPRNG Fisher-Yates shuffle (zero `Math.random()`).
 * Uses bitmask rejection sampling (zero modulo on secret randomness) suitable for `items.length <= 256`.
 */
function csprngShuffleInPlace<T>(items: T[]): void {
  if (items.length > 256) {
    throw new RangeError("csprngShuffleInPlace supports at most 256 items.");
  }
  for (let i = items.length - 1; i > 0; i--) {
    const bound = i + 1;
    const bits = 32 - Math.clz32(bound - 1);
    const mask = (1 << bits) - 1;
    let j = bound;
    while (j >= bound) {
      const randBuf = randomBytes(1);
      j = randBuf[0]! & mask;
      wipeBytes(randBuf);
    }
    const tmp = items[i]!;
    items[i] = items[j]!;
    items[j] = tmp;
  }
}

/**
 * Generate a genuine random Curve25519 public key (`x25519.getPublicKey(randomBytes(32))`)
 * for dummy HPKE slots without Bech32m key serialization, wiping the ephemeral scalar.
 */
function generateDummyX25519Enc(): Uint8Array {
  return generateRandomX25519PublicKey();
}

/**
 * Compute the discrete `GENV` v2 `slotCapacityBytes` bucket for `unpaddedBytes`
 * per `docs/ENVELOPE_FORMAT.md` §3.4:
 * - Standard buckets: `512 B .. 1 MiB` (powers of 2)
 * - Above `1 MiB`: next multiple of `256 KiB` up to `32 MiB`.
 */
export function computeV2SlotCapacity(unpaddedBytes: number): Result<number> {
  if (!Number.isInteger(unpaddedBytes) || unpaddedBytes < 0) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_SLOT_CAPACITY",
      "Unpadded compartment size must be a non-negative integer.",
    );
  }
  if (unpaddedBytes > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "SLOT_CAPACITY_EXCEEDED",
      "Compartment content exceeds the 32 MiB GENV v2 compartment ceiling.",
    );
  }
  for (let i = 0; i < GENV_V2_SLOT_CAPACITY_BUCKETS.length; i++) {
    const bucket = GENV_V2_SLOT_CAPACITY_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) {
      return ok(bucket);
    }
  }
  const stepped =
    Math.ceil(unpaddedBytes / GENV_V2_LARGE_BUCKET_STEP_BYTES) * GENV_V2_LARGE_BUCKET_STEP_BYTES;
  if (stepped > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "SLOT_CAPACITY_EXCEEDED",
      "Compartment content exceeds the 32 MiB GENV v2 compartment ceiling.",
    );
  }
  return ok(stepped);
}

/**
 * Derive per-compartment password wrap key:
 * `HKDF-SHA256(ikm = outerKek, salt = headerBase, info = "GhostEnvelope-v2-SlotKEK-" || ascii(c), L = 32)`
 */
export function deriveV2SlotKek(
  outerKek32: Uint8Array,
  headerBase32: Uint8Array,
  compartmentIndex: 0 | 1,
): Uint8Array {
  return hkdfSha256(outerKek32, headerBase32, V2_SLOT_KEK_INFO[compartmentIndex], 32);
}

/**
 * `SHA-256("GhostEnvelope-v2-Wrap-PW\0" || headerBase || sharedArgon2 || u8(c) || wrapNonce)`
 */
export function buildV2PasswordWrapAad(
  headerBase32: Uint8Array,
  sharedArgon2_25: Uint8Array,
  compartmentIndex: 0 | 1,
  wrapNonce24: Uint8Array,
): Uint8Array {
  return sha256Concat(
    V2_WRAP_PW_DOMAIN,
    headerBase32,
    sharedArgon2_25,
    Uint8Array.of(compartmentIndex),
    wrapNonce24,
  );
}

/**
 * `SHA-256("GhostEnvelope-v2-Wrap-HPKE\0" || headerBase || sharedArgon2 || u8(c))`
 */
export function buildV2HpkeWrapAad(
  headerBase32: Uint8Array,
  sharedArgon2_25: Uint8Array,
  compartmentIndex: 0 | 1,
): Uint8Array {
  return sha256Concat(
    V2_WRAP_HPKE_DOMAIN,
    headerBase32,
    sharedArgon2_25,
    Uint8Array.of(compartmentIndex),
  );
}

/**
 * Derive effective File Key `FK[c]` for a device-bound compartment:
 * `HKDF-SHA256(ikm = stageKey || localDWK, salt = headerHash, info = "GhostEnvelope-v2-DeviceBoundFK-" || ascii(c), L = 32)`
 */
export function deriveV2DeviceBoundFk(
  stageKey32: Uint8Array,
  localDwk32: Uint8Array,
  headerHash32: Uint8Array,
  compartmentIndex: 0 | 1,
): Uint8Array {
  const ikm = new Uint8Array(64);
  try {
    ikm.set(stageKey32, 0);
    ikm.set(localDwk32, 32);
    return hkdfSha256(ikm, headerHash32, V2_DEVICE_BOUND_FK_INFO[compartmentIndex], 32);
  } finally {
    wipeBytes(ikm);
  }
}

/**
 * Derive per-compartment `keyCommit[c]`, `payloadKey[c]`, and `noncePrefix[c]`
 * from `FK[c]` and `headerHash`.
 */
export function deriveV2CompartmentSubkeys(
  fk32: Uint8Array,
  headerHash32: Uint8Array,
  aead: AeadSuite,
  compartmentIndex: 0 | 1,
): EnvelopeSubkeys {
  const keyCommit = hkdfSha256(
    fk32,
    headerHash32,
    V2_KEY_COMMIT_INFO[compartmentIndex],
    KEY_COMMIT_BYTES,
  );
  const payloadKey = hkdfSha256(
    fk32,
    headerHash32,
    V2_PAYLOAD_KEY_INFO[compartmentIndex],
    32,
  );
  const noncePrefix = hkdfSha256(
    fk32,
    headerHash32,
    V2_NONCE_PREFIX_INFO[compartmentIndex],
    aeadNonceLength(aead),
  );
  return { keyCommit, payloadKey, noncePrefix };
}

/**
 * Build deterministic per-chunk nonce for `GENV` v2:
 * `noncePrefix[c] XOR [0.., u8(c), u64_BE(chunkIndex), u8(isFinal)]` in `[N_nonce - 10, N_nonce)`.
 */
export function buildV2ChunkNonce(
  noncePrefix: Uint8Array,
  compartmentIndex: 0 | 1,
  chunkIndex: number,
  isFinal: boolean,
): Uint8Array {
  const n = noncePrefix.byteLength;
  const nonce = new Uint8Array(noncePrefix);
  const mask = new Uint8Array(n);
  mask[n - 10] = compartmentIndex;
  writeU64BE(mask, n - 9, BigInt(chunkIndex));
  mask[n - 1] = isFinal ? 0x01 : 0x00;
  for (let k = 0; k < n; k++) {
    nonce[k] = nonce[k]! ^ mask[k]!;
  }
  return nonce;
}

/**
 * Build 56-byte per-chunk AAD for `GENV` v2:
 * `"GENV2-CHK\0" (10 B) || headerHash (32 B) || u8(c) (1 B) || u64_BE(i) (8 B) || u8(isFinal) (1 B) || u32_BE(ptLen) (4 B)`
 */
export function buildV2ChunkAad(
  headerHash32: Uint8Array,
  compartmentIndex: 0 | 1,
  chunkIndex: number,
  isFinal: boolean,
  plaintextLen: number,
): Uint8Array {
  const aad = new Uint8Array(56);
  aad.set(V2_CHUNK_AAD_DOMAIN, 0);
  aad.set(headerHash32, 10);
  aad[42] = compartmentIndex;
  writeU64BE(aad, 43, BigInt(chunkIndex));
  aad[51] = isFinal ? 0x01 : 0x00;
  writeU32BE(aad, 52, plaintextLen);
  return aad;
}

/**
 * Encode the encrypted `GENV` v2 `innerHeader` (47..429 bytes) per `docs/ENVELOPE_FORMAT.md` §4.1.
 */
export function encodeInnerHeaderV2(params: {
  readonly kind: PayloadKind;
  readonly policyFlags: number;
  readonly policyId: Uint8Array;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly filename: string;
  readonly mimeType: string;
  readonly payloadLength: number;
  readonly paddingLength: number;
}): Result<Uint8Array> {
  if (!isPayloadKind(params.kind)) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported envelope payload kind.");
  }
  const kindId = PAYLOAD_KIND_ID[params.kind];
  if (!Number.isInteger(params.policyFlags) || params.policyFlags < 0 || params.policyFlags > 0xff) {
    return err("MALFORMED_ENVELOPE", "INVALID_POLICY_FLAGS", "Invalid policyFlags value.");
  }
  if ((params.policyFlags & 0xf0) !== 0) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_POLICY_FLAGS", "Unknown policy flag bits set.");
  }

  const hasExpiresAtMs = (params.policyFlags & POLICY_FLAGS.HAS_EXPIRES_AT_MS) !== 0;
  const hasMaxExtractions = (params.policyFlags & POLICY_FLAGS.HAS_MAX_EXTRACTIONS) !== 0;
  const isDeviceBound = (params.policyFlags & POLICY_FLAGS.IS_DEVICE_BOUND) !== 0;
  const expireOnSessionEnd = (params.policyFlags & POLICY_FLAGS.EXPIRE_ON_SESSION_END) !== 0;

  if (expireOnSessionEnd && !isDeviceBound) {
    return err(
      "MALFORMED_ENVELOPE",
      "SESSION_ONLY_REQUIRES_DEVICE_BOUND",
      "expireOnSessionEnd requires isDeviceBound to be enabled.",
    );
  }
  if (!isUint8Array(params.policyId) || isSharedBuffer(params.policyId) || params.policyId.byteLength !== 16) {
    return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "policyId must be 16 non-shared bytes.");
  }
  if ((hasMaxExtractions || isDeviceBound) && isAllZeroConstantTime(params.policyId)) {
    return err("MALFORMED_ENVELOPE", "ZERO_POLICY_ID", "policyId must be non-zero for capped or device-bound envelopes.");
  }

  if (
    !Number.isSafeInteger(params.expiresAtMs) ||
    params.expiresAtMs < 0 ||
    params.expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRES_AT_MS", "expiresAtMs is out of range.");
  }
  if (!hasExpiresAtMs && params.expiresAtMs !== 0) {
    return err("MALFORMED_ENVELOPE", "UNEXPECTED_EXPIRES_AT_MS", "expiresAtMs must be 0 when hasExpiresAtMs is clear.");
  }
  if (hasExpiresAtMs && params.expiresAtMs <= 0) {
    return err("MALFORMED_ENVELOPE", "MISSING_EXPIRES_AT_MS", "expiresAtMs must be positive when hasExpiresAtMs is set.");
  }

  if (
    !Number.isInteger(params.maxExtractions) ||
    params.maxExtractions < 0 ||
    params.maxExtractions > MAX_EXTRACTION_LIMIT
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "maxExtractions is out of range.");
  }
  if (!hasMaxExtractions && params.maxExtractions !== 0) {
    return err(
      "MALFORMED_ENVELOPE",
      "UNEXPECTED_MAX_EXTRACTIONS",
      "maxExtractions must be 0 when hasMaxExtractions is clear.",
    );
  }
  if (hasMaxExtractions && params.maxExtractions < 1) {
    return err(
      "MALFORMED_ENVELOPE",
      "MISSING_MAX_EXTRACTIONS",
      "maxExtractions must be >= 1 when hasMaxExtractions is set.",
    );
  }

  if (!isValidEnvelopeFilename(params.filename, true)) {
    return err("MALFORMED_PAYLOAD", "INVALID_FILENAME", "Envelope filename is invalid or unsafe.");
  }
  if (!isValidMimeAscii(params.mimeType)) {
    return err("MALFORMED_PAYLOAD", "INVALID_MIME_TYPE", "Envelope MIME type must be printable ASCII (<= 127 bytes).");
  }
  const nameBytes = encodeUtf8Strict(params.filename);
  const mimeBytes = encodeUtf8Strict(params.mimeType);
  try {
    if (
      nameBytes === null ||
      nameBytes.byteLength > MAX_FILENAME_UTF8_BYTES ||
      mimeBytes === null ||
      mimeBytes.byteLength > MAX_MIME_ASCII_BYTES
    ) {
      return err("MALFORMED_PAYLOAD", "INVALID_INNER_METADATA", "Envelope inner metadata failed encoding validation.");
    }
    if (!Number.isSafeInteger(params.payloadLength) || params.payloadLength < 0) {
      return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_LENGTH", "Payload length must be a non-negative integer.");
    }
    if (
      !Number.isInteger(params.paddingLength) ||
      params.paddingLength < 0 ||
      params.paddingLength > GENV_V2_MAX_SLOT_CAPACITY_BYTES - GENV_V2_MIN_INNER_HEADER_BYTES
    ) {
      return err("MALFORMED_ENVELOPE", "INVALID_PADDING_LENGTH", "Padding length is out of bounds.");
    }

    const totalLen = GENV_V2_MIN_INNER_HEADER_BYTES + nameBytes.byteLength + mimeBytes.byteLength;
    const out = new Uint8Array(totalLen);
    let pos = 0;
    out[pos++] = INNER_HEADER_V2_VERSION;
    out[pos++] = kindId;
    out[pos++] = params.policyFlags;
    out.set(params.policyId, pos);
    pos += 16;
    writeU64BE(out, pos, BigInt(params.expiresAtMs));
    pos += 8;
    writeU32BE(out, pos, params.maxExtractions);
    pos += 4;
    writeU16BE(out, pos, nameBytes.byteLength);
    pos += 2;
    out.set(nameBytes, pos);
    pos += nameBytes.byteLength;
    writeU16BE(out, pos, mimeBytes.byteLength);
    pos += 2;
    out.set(mimeBytes, pos);
    pos += mimeBytes.byteLength;
    writeU64BE(out, pos, BigInt(params.payloadLength));
    pos += 8;
    writeU32BE(out, pos, params.paddingLength);

    return ok(out);
  } finally {
    wipeBytes(nameBytes, mimeBytes);
  }
}

/**
 * Strictly parse and validate a fully authenticated `GENV` v2 decrypted compartment
 * stream, enforcing all cross-field policy & device-binding invariants.
 * Returns owned payload/archive copies so callers can wipe `decryptedStream`.
 */
export function parseInnerStreamV2(
  decryptedStream: Uint8Array,
  slotDeviceKeyId16: Uint8Array,
  maxPayloadBytes: number,
): Result<ParsedInnerStreamV2> {
  if (!isUint8Array(decryptedStream) || isSharedBuffer(decryptedStream)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_INPUT_BUFFER",
      "Decrypted inner stream must be a non-shared Uint8Array.",
    );
  }
  if (
    !isUint8Array(slotDeviceKeyId16) ||
    isSharedBuffer(slotDeviceKeyId16) ||
    slotDeviceKeyId16.byteLength !== 16
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_DEVICE_KEY_ID",
      "Slot deviceKeyId must be 16 non-shared bytes.",
    );
  }
  const end = decryptedStream.byteLength;
  if (end < GENV_V2_MIN_INNER_HEADER_BYTES) {
    return err("MALFORMED_ENVELOPE", "TRUNCATED_INNER_HEADER", "Decrypted inner header v2 is truncated.");
  }

  const innerVersion = decryptedStream[0]!;
  if (innerVersion !== INNER_HEADER_V2_VERSION) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_INNER_VERSION", "Unsupported inner header version.");
  }

  const kind = payloadKindIdToKind(decryptedStream[1]!);
  if (kind === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported payload kind in inner header.");
  }

  const policyFlags = decryptedStream[2]!;
  if ((policyFlags & 0xf0) !== 0) {
    return err("UNSUPPORTED_VERSION", "NONZERO_RESERVED_POLICY_FLAGS", "Inner header contains unknown policy flag bits.");
  }

  const hasExpiresAtMs = (policyFlags & POLICY_FLAGS.HAS_EXPIRES_AT_MS) !== 0;
  const hasMaxExtractions = (policyFlags & POLICY_FLAGS.HAS_MAX_EXTRACTIONS) !== 0;
  const isDeviceBound = (policyFlags & POLICY_FLAGS.IS_DEVICE_BOUND) !== 0;
  const expireOnSessionEnd = (policyFlags & POLICY_FLAGS.EXPIRE_ON_SESSION_END) !== 0;

  if (expireOnSessionEnd && !isDeviceBound) {
    return err(
      "MALFORMED_ENVELOPE",
      "SESSION_ONLY_REQUIRES_DEVICE_BOUND",
      "Inner header sets expireOnSessionEnd without isDeviceBound.",
    );
  }

  const policyId = decryptedStream.subarray(3, 19);
  const slotIsDeviceBound = !isAllZeroConstantTime(slotDeviceKeyId16);
  if (isDeviceBound !== slotIsDeviceBound) {
    return err(
      "MALFORMED_ENVELOPE",
      "DEVICE_BINDING_FLAG_MISMATCH",
      "Inner header device-binding flag does not match slot deviceKeyId.",
    );
  }
  if (isDeviceBound && !constantTimeEqual(policyId, slotDeviceKeyId16)) {
    return err(
      "MALFORMED_ENVELOPE",
      "POLICY_DEVICE_ID_MISMATCH",
      "Inner header policyId does not match slot deviceKeyId.",
    );
  }
  if ((hasMaxExtractions || isDeviceBound) && isAllZeroConstantTime(policyId)) {
    return err(
      "MALFORMED_ENVELOPE",
      "ZERO_POLICY_ID",
      "Inner header policyId must not be all-zero when extraction limits or device binding are enabled.",
    );
  }

  const expiresAtMsBig = readU64BE(decryptedStream, 19);
  if (!hasExpiresAtMs) {
    if (expiresAtMsBig !== 0n) {
      return err(
        "MALFORMED_ENVELOPE",
        "UNEXPECTED_EXPIRES_AT_MS",
        "Inner header expiresAtMs must be 0 when hasExpiresAtMs is clear.",
      );
    }
  } else if (expiresAtMsBig === 0n || expiresAtMsBig > BigInt(MAX_EXPIRY_TIMESTAMP_MS)) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRES_AT_MS",
      "Inner header expiresAtMs is out of valid UTC timestamp range.",
    );
  }
  const expiresAtMs = Number(expiresAtMsBig);

  const maxExtractions = readU32BE(decryptedStream, 27);
  if (!hasMaxExtractions) {
    if (maxExtractions !== 0) {
      return err(
        "MALFORMED_ENVELOPE",
        "UNEXPECTED_MAX_EXTRACTIONS",
        "Inner header maxExtractions must be 0 when hasMaxExtractions is clear.",
      );
    }
  } else if (maxExtractions < 1 || maxExtractions > MAX_EXTRACTION_LIMIT) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_MAX_EXTRACTIONS",
      "Inner header maxExtractions is out of valid bounds.",
    );
  }

  const nameLen = readU16BE(decryptedStream, 31);
  if (nameLen > MAX_FILENAME_UTF8_BYTES || end - 33 < nameLen + 2 + 8 + 4) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_FILENAME_LENGTH", "Inner header filename length is invalid.");
  }
  const filename = decodeUtf8Strict(decryptedStream.subarray(33, 33 + nameLen));
  if (filename === null || !isValidEnvelopeFilename(filename, true)) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_FILENAME", "Inner header contains an invalid filename.");
  }

  let pos = 33 + nameLen;
  const mimeLen = readU16BE(decryptedStream, pos);
  pos += 2;
  if (mimeLen > MAX_MIME_ASCII_BYTES || end - pos < mimeLen + 8 + 4) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_MIME_LENGTH", "Inner header MIME length is invalid.");
  }
  const mimeType = decodeUtf8Strict(decryptedStream.subarray(pos, pos + mimeLen));
  if (mimeType === null || !isValidMimeAscii(mimeType)) {
    return err("MALFORMED_ENVELOPE", "INVALID_INNER_MIME", "Inner header contains an invalid MIME type.");
  }
  pos += mimeLen;

  const payloadLengthBig = readU64BE(decryptedStream, pos);
  pos += 8;
  const paddingLength = readU32BE(decryptedStream, pos);
  pos += 4;

  const remainingBig = BigInt(end - pos);
  if (payloadLengthBig + BigInt(paddingLength) !== remainingBig) {
    return err(
      "MALFORMED_ENVELOPE",
      "INNER_STREAM_LENGTH_MISMATCH",
      "Inner header lengths do not match the decrypted compartment slotCapacityBytes.",
    );
  }

  const perKindLimit = Math.min(
    maxPayloadBytes,
    GENV_V2_MAX_SLOT_CAPACITY_BYTES,
    PER_KIND_MAX_PAYLOAD_BYTES[kind],
  );
  if (payloadLengthBig > BigInt(perKindLimit)) {
    return err(
      "RESOURCE_LIMIT",
      "PAYLOAD_KIND_LIMIT_EXCEEDED",
      "Decrypted payload exceeds the per-kind protocol size ceiling.",
    );
  }

  const payloadLength = Number(payloadLengthBig);
  const payload = decryptedStream.slice(pos, pos + payloadLength);

  if (kind === "note") {
    if (decodeUtf8Strict(payload) === null) {
      wipeBytes(payload);
      return err("MALFORMED_PAYLOAD", "INVALID_NOTE_UTF8", "Decrypted note payload is not valid UTF-8.");
    }
  }

  const policy: AuthenticatedEnvelopePolicy = {
    policyFlags,
    policyIdHex: bytesToHex(policyId),
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
  };

  if (kind === "archive") {
    const unpacked = unpackArchive(payload, perKindLimit);
    if (!unpacked.ok) {
      wipeBytes(payload);
      return unpacked;
    }
    return ok({
      kind,
      payload,
      archiveEntries: unpacked.value,
      filename,
      mimeType,
      policy,
    });
  }

  return ok({
    kind,
    payload,
    filename,
    mimeType,
    policy,
  });
}

function resolveV2Argon2Params(
  preset?: Argon2Preset,
  params?: Argon2Params,
): Result<Argon2Params> {
  if (params !== undefined) {
    return validateArgon2Params(params);
  }
  const chosen = preset ?? "standard";
  if (chosen === "mobile-tor" || chosen === "standard" || chosen === "high") {
    return ok(ARGON2_PRESETS[chosen]);
  }
  return err("MALFORMED_ENVELOPE", "INVALID_ARGON2_PRESET", "Unknown Argon2id preset.");
}

interface ResolvedPolicy {
  readonly policyFlags: number;
  readonly policyId: Uint8Array;
  readonly policyIdHex: string;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
  readonly deviceKeyId: Uint8Array;
  readonly localDwk?: Uint8Array;
  readonly authenticated: AuthenticatedEnvelopePolicy;
}

function resolveCompartmentPolicy(
  config: ExpirationPolicyConfig | undefined,
  nowMs: number,
  avoidPolicyId?: Uint8Array,
): Result<ResolvedPolicy> {
  const policyRes = resolveExpirationPolicyConfig(config, nowMs);
  if (!policyRes.ok) return policyRes;
  const resolved = policyRes.value;

  let policyId = randomNonZeroBytes(16);
  while (avoidPolicyId !== undefined && constantTimeEqual(policyId, avoidPolicyId)) {
    wipeBytes(policyId);
    policyId = randomNonZeroBytes(16);
  }
  const policyIdHex = bytesToHex(policyId);
  const deviceKeyId = resolved.isDeviceBound ? new Uint8Array(policyId) : new Uint8Array(16);
  const localDwk = resolved.isDeviceBound ? randomNonZeroBytes(32) : undefined;

  const authenticated: AuthenticatedEnvelopePolicy = {
    policyFlags: resolved.policyFlags,
    policyIdHex,
    expiresAtMs: resolved.expiresAtMs,
    maxExtractions: resolved.maxExtractions,
    isDeviceBound: resolved.isDeviceBound,
    expireOnSessionEnd: resolved.expireOnSessionEnd,
  };

  return ok({
    policyFlags: resolved.policyFlags,
    policyId,
    policyIdHex,
    expiresAtMs: resolved.expiresAtMs,
    maxExtractions: resolved.maxExtractions,
    isDeviceBound: resolved.isDeviceBound,
    expireOnSessionEnd: resolved.expireOnSessionEnd,
    deviceKeyId,
    localDwk,
    authenticated,
  });
}

interface PreparedCompartment {
  readonly kind: PayloadKind;
  readonly filename: string;
  readonly mimeType: string;
  readonly payloadBytes: Uint8Array;
  readonly ownsPayloadBuffer: boolean;
  readonly passwordUtf8?: Uint8Array;
  readonly x25519PublicKeys: readonly Uint8Array[];
  readonly policy: ResolvedPolicy;
  readonly innerHeaderLen: number;
  readonly unpaddedBytes: number;
}

function prepareCompartment(
  comp: DeniableCompartmentRequest,
  maxPayloadBytes: number,
  nowMs: number,
  seenPubKeyHexes: Set<string>,
  avoidPolicyId?: Uint8Array,
): Result<PreparedCompartment> {
  if (comp === null || typeof comp !== "object") {
    return err("MALFORMED_ENVELOPE", "INVALID_COMPARTMENT_REQUEST", "Compartment request must be an object.");
  }
  if (!isPayloadKind(comp.kind)) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported payload kind.");
  }

  let passwordUtf8: Uint8Array | undefined;
  let policy: ResolvedPolicy | undefined;
  let payloadBytes: Uint8Array | undefined;
  let ownsPayloadBuffer = false;
  let succeeded = false;

  try {
    if (comp.password !== undefined) {
      const pwRes = validatePasswordBytes(comp.password);
      if (!pwRes.ok) return pwRes;
      passwordUtf8 = pwRes.value;
    }

    const x25519PublicKeys: Uint8Array[] = [];
    if (comp.x25519PublicKeys !== undefined) {
      if (!Array.isArray(comp.x25519PublicKeys)) {
        return err("MALFORMED_ENVELOPE", "INVALID_RECIPIENT", "x25519PublicKeys must be an array.");
      }
      if (comp.x25519PublicKeys.length > GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT) {
        return err(
          "MALFORMED_ENVELOPE",
          "TOO_MANY_HPKE_RECIPIENTS",
          "GENV v2 supports at most 8 X25519 recipient public keys per compartment.",
        );
      }
      for (let i = 0; i < comp.x25519PublicKeys.length; i++) {
        const pk = comp.x25519PublicKeys[i]!;
        if (!isCanonicalX25519PublicKey(pk)) {
          return err(
            "INVALID_KEY",
            "INVALID_X25519_PUBLIC_KEY",
            "Recipient X25519 public key is invalid or non-canonical.",
          );
        }
        const pkHex = bytesToHex(pk);
        if (seenPubKeyHexes.has(pkHex)) {
          return err(
            "INVALID_KEY",
            "DUPLICATE_X25519_PUBLIC_KEY",
            "Duplicate or overlapping X25519 recipient public keys are forbidden in GENV v2.",
          );
        }
        seenPubKeyHexes.add(pkHex);
        x25519PublicKeys.push(pk);
      }
    }

    if (passwordUtf8 === undefined && x25519PublicKeys.length === 0) {
      return err(
        "MALFORMED_ENVELOPE",
        "MISSING_RECIPIENTS",
        "Each active GENV v2 compartment requires a password and/or at least one X25519 public key.",
      );
    }

    const policyRes = resolveCompartmentPolicy(comp.policy, nowMs, avoidPolicyId);
    if (!policyRes.ok) {
      return policyRes;
    }
    policy = policyRes.value;

    const perKindLimit = Math.min(
      maxPayloadBytes,
      GENV_V2_MAX_SLOT_CAPACITY_BYTES,
      PER_KIND_MAX_PAYLOAD_BYTES[comp.kind],
    );

    if (comp.kind === "archive") {
      if (comp.archiveEntries !== undefined) {
        const packed = packArchive(comp.archiveEntries, perKindLimit);
        if (!packed.ok) {
          return packed;
        }
        payloadBytes = packed.value;
        ownsPayloadBuffer = true;
      } else if (comp.payload !== undefined) {
        if (!isUint8Array(comp.payload) || isSharedBuffer(comp.payload)) {
          return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
        }
        if (comp.payload.byteLength > perKindLimit) {
          return err("RESOURCE_LIMIT", "PAYLOAD_KIND_LIMIT_EXCEEDED", "Archive payload exceeds size limit.");
        }
        const verified = unpackArchive(comp.payload, perKindLimit);
        if (!verified.ok) {
          return verified;
        }
        for (const entry of verified.value) wipeBytes(entry.bytes);
        payloadBytes = comp.payload;
      } else {
        return err(
          "MALFORMED_PAYLOAD",
          "MISSING_ARCHIVE_PAYLOAD",
          "Archive compartment requires archiveEntries or a valid GEAR payload.",
        );
      }
    } else {
      if (comp.payload === undefined || !isUint8Array(comp.payload) || isSharedBuffer(comp.payload)) {
        return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
      }
      if (comp.payload.byteLength > perKindLimit) {
        return err(
          "RESOURCE_LIMIT",
          "PAYLOAD_KIND_LIMIT_EXCEEDED",
          "Payload exceeds the per-kind protocol size ceiling.",
        );
      }
      if (comp.kind === "note" && decodeUtf8Strict(comp.payload) === null) {
        return err("MALFORMED_PAYLOAD", "INVALID_NOTE_UTF8", "Note payload must be valid UTF-8.");
      }
      payloadBytes = comp.payload;
    }

    const filename = comp.filename ?? "";
    const mimeType = comp.mimeType ?? "";

    // Probe inner header v2 encoding to validate filename/MIME and measure exact header length.
    const probeRes = encodeInnerHeaderV2({
      kind: comp.kind,
      policyFlags: policy.policyFlags,
      policyId: policy.policyId,
      expiresAtMs: policy.expiresAtMs,
      maxExtractions: policy.maxExtractions,
      filename,
      mimeType,
      payloadLength: payloadBytes.byteLength,
      paddingLength: 0,
    });
    if (!probeRes.ok) {
      return probeRes;
    }
    const innerHeaderLen = probeRes.value.byteLength;
    wipeBytes(probeRes.value);

    const unpaddedBytes = innerHeaderLen + payloadBytes.byteLength;
    if (unpaddedBytes > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
      return err(
        "RESOURCE_LIMIT",
        "SLOT_CAPACITY_EXCEEDED",
        "Compartment inner header plus payload exceeds the 32 MiB GENV v2 limit.",
      );
    }

    succeeded = true;
    return ok({
      kind: comp.kind,
      filename,
      mimeType,
      payloadBytes,
      ownsPayloadBuffer,
      passwordUtf8,
      x25519PublicKeys,
      policy,
      innerHeaderLen,
      unpaddedBytes,
    });
  } finally {
    if (!succeeded) {
      wipeBytes(passwordUtf8, policy?.policyId, policy?.deviceKeyId, policy?.localDwk);
      if (ownsPayloadBuffer) wipeBytes(payloadBytes);
    }
  }
}

/**
 * Seal a single-message (World 0) or confidential+decoy (World 1) `GENV` v2
 * fixed dual-compartment deniable envelope.
 *
 * Returns the wire bytes and any created `deviceKeyRegistrations` for the caller
 * (main thread) to register in `AppSession` / `PolicyStore`, keeping `src/envelope/`
 * 100% storage-free.
 */
export async function sealDeniableEnvelope(
  req: SealDeniableRequest,
  onProgress?: (percent: number, stage: string) => void,
  options?: EnvelopeOptions,
): Promise<Result<SealedDeniableEnvelope>> {
  if (req === null || typeof req !== "object") {
    return err("MALFORMED_ENVELOPE", "INVALID_SEAL_REQUEST", "Seal request must be an object.");
  }

  const aead: AeadSuite = req.aead ?? "aes-256-gcm";
  const aeadId = aeadSuiteToId(aead);
  if (aeadId === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_SUITE", "Unsupported AEAD cipher suite.");
  }

  const chunkSizeExp = req.chunkSizeExp ?? DEFAULT_CHUNK_SIZE_EXP;
  if (
    !Number.isInteger(chunkSizeExp) ||
    chunkSizeExp < MIN_CHUNK_SIZE_EXP ||
    chunkSizeExp > MAX_CHUNK_SIZE_EXP
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_CHUNK_SIZE_EXP",
      "Chunk size exponent must be an integer between 14 and 20.",
    );
  }
  const chunkSizeBytes = 1 << chunkSizeExp;

  const kdfRes = resolveV2Argon2Params(req.kdfPreset, req.kdfParams);
  if (!kdfRes.ok) return kdfRes;
  const kdfParams = kdfRes.value;

  const maxPayloadRes = resolveMaxPayloadBytes(options);
  if (!maxPayloadRes.ok) return maxPayloadRes;
  const maxPayloadBytes = maxPayloadRes.value;

  const nowMs = req.nowMs ?? Date.now();
  if (
    typeof nowMs !== "number" ||
    !Number.isSafeInteger(nowMs) ||
    nowMs <= 0 ||
    nowMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err("MALFORMED_PAYLOAD", "INVALID_CLOCK_TIME", "Invalid creation clock timestamp.");
  }

  if (req.minSlotCapacityBytes !== undefined) {
    if (
      typeof req.minSlotCapacityBytes !== "number" ||
      !Number.isInteger(req.minSlotCapacityBytes) ||
      req.minSlotCapacityBytes < 0 ||
      req.minSlotCapacityBytes > GENV_V2_MAX_SLOT_CAPACITY_BYTES
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_SLOT_CAPACITY",
        "minSlotCapacityBytes must be an integer between 0 and 32 MiB.",
      );
    }
  }

  const seenPubKeyHexes = new Set<string>();
  const primaryRes = prepareCompartment(req.primary, maxPayloadBytes, nowMs, seenPubKeyHexes);
  if (!primaryRes.ok) return primaryRes;
  const primaryPrep = primaryRes.value;

  let decoyPrep: PreparedCompartment | undefined;
  let sealSucceeded = false;

  try {
    if (req.decoy !== undefined) {
      const decoyRes = prepareCompartment(
        req.decoy,
        maxPayloadBytes,
        nowMs,
        seenPubKeyHexes,
        primaryPrep.policy.policyId,
      );
      if (!decoyRes.ok) return decoyRes;
      decoyPrep = decoyRes.value;

      // Reject identical passwords across primary & decoy prior to KDF execution.
      if (
        primaryPrep.passwordUtf8 !== undefined &&
        decoyPrep.passwordUtf8 !== undefined &&
        constantTimeEqual(primaryPrep.passwordUtf8, decoyPrep.passwordUtf8)
      ) {
        return err(
          "INVALID_KEY",
          "IDENTICAL_COMPARTMENT_PASSWORDS",
          "Primary and decoy passwords must be distinct.",
        );
      }
    }

    const requiredBytes = Math.max(
      primaryPrep.unpaddedBytes,
      decoyPrep?.unpaddedBytes ?? 0,
      req.minSlotCapacityBytes ?? 0,
    );
    const slotCapRes = computeV2SlotCapacity(requiredBytes);
    if (!slotCapRes.ok) return slotCapRes;
    const slotCapacityBytes = slotCapRes.value;

    const hpkeSlotsPerCompartment = Math.max(
      primaryPrep.x25519PublicKeys.length,
      decoyPrep?.x25519PublicKeys.length ?? 0,
    );

    const slotWrapBytes =
      GENV_V2_PW_WRAP_BYTES + hpkeSlotsPerCompartment * GENV_V2_HPKE_SLOT_BYTES;
    const sharedArgon2End = GENV_V2_HEADER_BASE_BYTES + GENV_V2_SHARED_ARGON2_BYTES;
    const pubEnd = sharedArgon2End + 2 * slotWrapBytes;
    const chunkCount = Math.ceil(slotCapacityBytes / chunkSizeBytes);
    const compartmentWireBytes = slotCapacityBytes + chunkCount * AEAD_TAG_BYTES;
    const totalOutBytes = pubEnd + 2 * KEY_COMMIT_BYTES + 2 * compartmentWireBytes;
    const maxV2EnvelopeBytes = Math.min(
      GENV_V2_MAX_ENVELOPE_BYTES,
      maxPayloadBytes * 2 + MAX_ENVELOPE_OVERHEAD_BYTES,
    );
    if (totalOutBytes > maxV2EnvelopeBytes) {
      return err(
        "RESOURCE_LIMIT",
        "ENVELOPE_FILE_SIZE_EXCEEDED",
        "Envelope exceeds the maximum allowed GENV v2 file size ceiling.",
      );
    }

    // 50/50 CSPRNG compartment order flip.
    const coinBuf = randomBytes(1);
    const primarySlot = (coinBuf[0]! & 1) as 0 | 1;
    wipeBytes(coinBuf);
    const decoySlot = (primarySlot ^ 1) as 0 | 1;
    const slotAssignments: [PreparedCompartment | undefined, PreparedCompartment | undefined] = [
      undefined,
      undefined,
    ];
    slotAssignments[primarySlot] = primaryPrep;
    if (decoyPrep !== undefined) {
      slotAssignments[decoySlot] = decoyPrep;
    }

    // Build output buffer and populate headerBase + sharedArgon2.
    const out = new Uint8Array(totalOutBytes);
    const headerBase = out.subarray(0, GENV_V2_HEADER_BASE_BYTES);
    headerBase[0] = GENV_MAGIC[0];
    headerBase[1] = GENV_MAGIC[1];
    headerBase[2] = GENV_MAGIC[2];
    headerBase[3] = GENV_MAGIC[3];
    headerBase[4] = GENV_V2_VERSION;
    headerBase[5] = aeadId;
    headerBase[6] = 0x00;
    headerBase[7] = chunkSizeExp;
    headerBase.set(randomBytes(16), 8);
    writeU32BE(headerBase, 24, slotCapacityBytes);
    headerBase[28] = hpkeSlotsPerCompartment;
    headerBase[29] = 0x00;
    headerBase[30] = 0x00;
    headerBase[31] = 0x00;

    const sharedArgon2 = out.subarray(GENV_V2_HEADER_BASE_BYTES, sharedArgon2End);
    writeU32BE(sharedArgon2, 0, kdfParams.memoryKiB);
    writeU32BE(sharedArgon2, 4, kdfParams.iterations);
    sharedArgon2[8] = kdfParams.parallelism;
    const sharedSalt = randomBytes(16);
    sharedArgon2.set(sharedSalt, 9);

    const passwordKdfCount =
      (primaryPrep.passwordUtf8 !== undefined ? 1 : 0) +
      (decoyPrep?.passwordUtf8 !== undefined ? 1 : 0);
    const kdfBudgetPercent = passwordKdfCount === 2 ? 70 : passwordKdfCount === 1 ? 60 : 10;
    let completedKdfs = 0;

    const stageKeys: [Uint8Array | undefined, Uint8Array | undefined] = [undefined, undefined];

    try {
      // Step 1: Populate slotWrap[0] and slotWrap[1].
      for (let cNum = 0; cNum < 2; cNum++) {
        const c = cNum as 0 | 1;
        const slotBase = sharedArgon2End + c * slotWrapBytes;
        const comp = slotAssignments[c];

        if (comp === undefined) {
          // World 0 unused compartment: CSPRNG password wrap + genuine Curve25519 dummy HPKE slots.
          fillRandomInPlace(out.subarray(slotBase, slotBase + GENV_V2_PW_WRAP_BYTES));
          for (let j = 0; j < hpkeSlotsPerCompartment; j++) {
            const hpkeOff = slotBase + GENV_V2_PW_WRAP_BYTES + j * GENV_V2_HPKE_SLOT_BYTES;
            out.set(generateDummyX25519Enc(), hpkeOff);
            fillRandomInPlace(out.subarray(hpkeOff + 32, hpkeOff + GENV_V2_HPKE_SLOT_BYTES));
          }
          continue;
        }

        const stageKey = randomBytes(32);
        stageKeys[c] = stageKey;
        const slotSecret48 = new Uint8Array(SLOT_SECRET_PLAINTEXT_BYTES);
        slotSecret48.set(stageKey, 0);
        slotSecret48.set(comp.policy.deviceKeyId, 32);

        try {
          // Password wrap (88 bytes).
          if (comp.passwordUtf8 !== undefined) {
            const kdfIndex = completedKdfs;
            const kdfShare = passwordKdfCount === 2 ? 35 : 60;
            let outerKek: Uint8Array | undefined;
            let slotKek: Uint8Array | undefined;
            try {
              const kekRes = await deriveArgon2id(
                comp.passwordUtf8,
                sharedSalt,
                kdfParams,
                onProgress
                  ? (p) => onProgress(Math.round(kdfIndex * kdfShare + p * kdfShare), "kdf")
                  : undefined,
              );
              if (!kekRes.ok) return kekRes;
              outerKek = kekRes.value;
              completedKdfs++;

              slotKek = deriveV2SlotKek(outerKek, headerBase, c);
              const wrapNonce = randomBytes(24);
              const wrapAad = buildV2PasswordWrapAad(headerBase, sharedArgon2, c, wrapNonce);
              const wrapIv = aead === "aes-256-gcm" ? wrapNonce.subarray(0, 12) : wrapNonce;
              const wrappedRes = await aeadEncrypt(aead, slotKek, wrapIv, slotSecret48, wrapAad);
              if (!wrappedRes.ok) return wrappedRes;

              out.set(wrapNonce, slotBase);
              out.set(wrappedRes.value, slotBase + 24);
            } finally {
              wipeBytes(outerKek, slotKek);
            }
          } else {
            // HPKE-only compartment: fill 88-byte password wrap with CSPRNG bytes.
            fillRandomInPlace(out.subarray(slotBase, slotBase + GENV_V2_PW_WRAP_BYTES));
          }

          // Symmetric HPKE slots (H * 96 bytes), CSPRNG-shuffled across [0..H-1].
          if (hpkeSlotsPerCompartment > 0) {
            const hpkeAad = buildV2HpkeWrapAad(headerBase, sharedArgon2, c);
            const hpkeInfo = V2_HPKE_INFO[c];
            const entries: Array<{ readonly enc: Uint8Array; readonly ciphertext: Uint8Array }> = [];

            for (let j = 0; j < comp.x25519PublicKeys.length; j++) {
              const pk = comp.x25519PublicKeys[j]!;
              const sealed = hpkeSealBase(pk, hpkeInfo, hpkeAad, slotSecret48);
              if (!sealed.ok) return sealed;
              entries.push(sealed.value);
            }
            while (entries.length < hpkeSlotsPerCompartment) {
              entries.push({
                enc: generateDummyX25519Enc(),
                ciphertext: randomBytes(64),
              });
            }

            csprngShuffleInPlace(entries);

            for (let j = 0; j < hpkeSlotsPerCompartment; j++) {
              const hpkeOff = slotBase + GENV_V2_PW_WRAP_BYTES + j * GENV_V2_HPKE_SLOT_BYTES;
              const entry = entries[j]!;
              out.set(entry.enc, hpkeOff);
              out.set(entry.ciphertext, hpkeOff + 32);
            }
          }
        } finally {
          wipeBytes(slotSecret48);
        }
      }

      // Step 2: Hash complete publicHeader (`headerBase || sharedArgon2 || slotWrap[0] || slotWrap[1]`).
      const headerHash = sha256(out.subarray(0, pubEnd));

      // Step 3: Populate keyCommit[c] and encrypted compartment streams for c = 0, 1.
      const activeCount = decoyPrep !== undefined ? 2 : 1;
      const totalActiveChunks = activeCount * chunkCount;
      let encryptedChunksDone = 0;
      const encryptSpan = 100 - kdfBudgetPercent;

      for (let cNum = 0; cNum < 2; cNum++) {
        const c = cNum as 0 | 1;
        const comp = slotAssignments[c];
        const keyCommitOff = pubEnd + c * KEY_COMMIT_BYTES;
        const streamStart = pubEnd + 2 * KEY_COMMIT_BYTES + c * compartmentWireBytes;

        if (comp === undefined) {
          fillRandomInPlace(out.subarray(keyCommitOff, keyCommitOff + KEY_COMMIT_BYTES));
          fillRandomInPlace(out.subarray(streamStart, streamStart + compartmentWireBytes));
          continue;
        }

        const stageKey = stageKeys[c]!;
        let fk: Uint8Array | undefined;
        let payloadKey: Uint8Array | undefined;
        let noncePrefix: Uint8Array | undefined;
        let innerHeader: Uint8Array | undefined;
        let chunkBuf: Uint8Array | undefined;

        try {
          fk =
            comp.policy.isDeviceBound && comp.policy.localDwk !== undefined
              ? deriveV2DeviceBoundFk(stageKey, comp.policy.localDwk, headerHash, c)
              : new Uint8Array(stageKey);

          const subkeys = deriveV2CompartmentSubkeys(fk, headerHash, aead, c);
          payloadKey = subkeys.payloadKey;
          noncePrefix = subkeys.noncePrefix;
          out.set(subkeys.keyCommit, keyCommitOff);
          wipeBytes(subkeys.keyCommit);

          const paddingLength = slotCapacityBytes - comp.unpaddedBytes;
          const ihRes = encodeInnerHeaderV2({
            kind: comp.kind,
            policyFlags: comp.policy.policyFlags,
            policyId: comp.policy.policyId,
            expiresAtMs: comp.policy.expiresAtMs,
            maxExtractions: comp.policy.maxExtractions,
            filename: comp.filename,
            mimeType: comp.mimeType,
            payloadLength: comp.payloadBytes.byteLength,
            paddingLength,
          });
          if (!ihRes.ok) return ihRes;
          innerHeader = ihRes.value;

          const innerHeaderEnd = innerHeader.byteLength;
          const payloadEnd = innerHeaderEnd + comp.payloadBytes.byteLength;
          chunkBuf = new Uint8Array(Math.min(chunkSizeBytes, slotCapacityBytes));

          let outPos = streamStart;
          let streamPos = 0;

          for (let chunkIdx = 0; chunkIdx < chunkCount; chunkIdx++) {
            const ptLen = Math.min(chunkSizeBytes, slotCapacityBytes - streamPos);
            const chunkEnd = streamPos + ptLen;
            let dstOff = 0;
            let cur = streamPos;

            if (cur < innerHeaderEnd) {
              const takeEnd = Math.min(chunkEnd, innerHeaderEnd);
              chunkBuf.set(innerHeader.subarray(cur, takeEnd), dstOff);
              dstOff += takeEnd - cur;
              cur = takeEnd;
            }
            if (cur < payloadEnd && cur < chunkEnd) {
              const takeEnd = Math.min(chunkEnd, payloadEnd);
              chunkBuf.set(
                comp.payloadBytes.subarray(cur - innerHeaderEnd, takeEnd - innerHeaderEnd),
                dstOff,
              );
              dstOff += takeEnd - cur;
              cur = takeEnd;
            }
            if (cur < chunkEnd) {
              const padSliceLen = chunkEnd - cur;
              const padSlice = randomBytes(padSliceLen);
              chunkBuf.set(padSlice, dstOff);
              wipeBytes(padSlice);
              dstOff += padSliceLen;
            }

            const isFinal = chunkIdx === chunkCount - 1;
            const chunkPlaintext = chunkBuf.subarray(0, ptLen);
            const chunkNonce = buildV2ChunkNonce(noncePrefix, c, chunkIdx, isFinal);
            const chunkAad = buildV2ChunkAad(headerHash, c, chunkIdx, isFinal, ptLen);

            let ctRes;
            try {
              ctRes = await aeadEncrypt(aead, payloadKey, chunkNonce, chunkPlaintext, chunkAad);
            } finally {
              wipeBytes(chunkNonce);
            }
            if (!ctRes.ok) return ctRes;

            out.set(ctRes.value, outPos);
            outPos += ctRes.value.byteLength;
            streamPos = chunkEnd;
            encryptedChunksDone++;

            if (onProgress) {
              const pct = Math.min(
                100,
                kdfBudgetPercent + Math.round((encryptedChunksDone / totalActiveChunks) * encryptSpan),
              );
              onProgress(pct, "encrypt");
            }
          }
        } finally {
          wipeBytes(fk, payloadKey, noncePrefix, innerHeader, chunkBuf);
        }
      }

      // Collect device-bound registrations and policy metadata sorted by random policyIdHex
      // so returned ordering never leaks compartment slot assignment.
      const deviceKeyRegistrations: DeviceKeyRegistration[] = [];
      const createdPolicies: AuthenticatedEnvelopePolicy[] = [];

      for (const prep of [primaryPrep, decoyPrep]) {
        if (prep === undefined) continue;
        createdPolicies.push(prep.policy.authenticated);
        if (prep.policy.isDeviceBound && prep.policy.localDwk !== undefined) {
          deviceKeyRegistrations.push({
            policyIdHex: prep.policy.policyIdHex,
            deviceKey: prep.policy.localDwk,
            expiresAtMs: prep.policy.expiresAtMs,
            maxExtractions: prep.policy.maxExtractions,
            expireOnSessionEnd: prep.policy.expireOnSessionEnd,
          });
        }
      }

      deviceKeyRegistrations.sort((a, b) => a.policyIdHex.localeCompare(b.policyIdHex));
      createdPolicies.sort((a, b) => a.policyIdHex.localeCompare(b.policyIdHex));

      sealSucceeded = true;
      return ok({
        bytes: out,
        slotCapacityBytes,
        aead,
        hpkeSlotsPerCompartment,
        deviceKeyRegistrations,
        createdPolicies,
      });
    } finally {
      wipeBytes(stageKeys[0], stageKeys[1]);
    }
  } finally {
    wipeBytes(
      primaryPrep.passwordUtf8,
      primaryPrep.policy.policyId,
      primaryPrep.policy.deviceKeyId,
      decoyPrep?.passwordUtf8,
      decoyPrep?.policy.policyId,
      decoyPrep?.policy.deviceKeyId,
    );
    if (primaryPrep.ownsPayloadBuffer) wipeBytes(primaryPrep.payloadBytes);
    if (decoyPrep?.ownsPayloadBuffer) wipeBytes(decoyPrep.payloadBytes);
    if (!sealSucceeded) {
      wipeBytes(primaryPrep.policy.localDwk, decoyPrep?.policy.localDwk);
    }
  }
}

/**
 * Authenticate, verify `keyCommit`, decrypt, and enforce expiration/device-bound
 * policy hooks on a `GENV` v2 deniable envelope.
 *
 * Security invariants:
 * - Constant-count slot unwrap across BOTH compartments (or all `2 * H` HPKE slots).
 * - Fails closed with uniform `AUTHENTICATION_FAILED` if `0` or `> 1` compartment
 *   matches, or if `> 1` HPKE slot yields distinct slot secrets.
 * - Mandatory CMT-4 `keyCommit[c]` verification for BOTH portable and device-bound slots.
 * - Invokes `hooks.claimPolicy(policy)` (or local wall-clock check) BEFORE returning
 *   plaintext; wipes decrypted buffers and any resolved local DWK in `finally` on any error
 *   or completion.
 * - NEVER exposes `compartmentIndex` or `"decoy"`/`"real"` labels on `OpenedEnvelope`.
 *
 * Note for direct library callers: when invoked directly without
 * `policyHooks.claimPolicy`, `openDeniableEnvelope` remains strictly storage-free —
 * it enforces wall-clock `expiresAtMs`, but does NOT persist or decrement local
 * `maxExtractions` counters (or consult local revocation tombstones). Callers that
 * enforce local extraction limits MUST supply `policyHooks` from
 * `LocalPolicyManager.createEnvelopePolicyHooks()`.
 */
export async function openDeniableEnvelope(
  bytes: Uint8Array,
  cred: UnlockCredential,
  onProgress?: (percent: number, stage: string) => void,
  options?: EnvelopeOptions,
  policyHooks?: EnvelopePolicyHooks,
): Promise<Result<OpenedEnvelope>> {
  const parsedRes = parseOuterEnvelopeV2(bytes, options);
  if (!parsedRes.ok) return parsedRes;
  const parsed = parsedRes.value;

  if (cred === null || typeof cred !== "object") {
    return err("INVALID_KEY", "INVALID_CREDENTIAL", "Unlock credential is missing or invalid.");
  }

  if (
    policyHooks !== undefined &&
    (policyHooks === null || typeof policyHooks !== "object")
  ) {
    return err("STORAGE_UNAVAILABLE", "POLICY_HOOK_FAILED", "Policy hooks must be an object.");
  }
  if (
    options?.policyHooks !== undefined &&
    (options.policyHooks === null || typeof options.policyHooks !== "object")
  ) {
    return err("STORAGE_UNAVAILABLE", "POLICY_HOOK_FAILED", "Policy hooks must be an object.");
  }
  const hooks = policyHooks ?? options?.policyHooks;

  let passwordUtf8: Uint8Array | undefined;
  if (cred.type === "password") {
    const pwRes = validatePasswordBytes(cred.password);
    if (!pwRes.ok) return pwRes;
    passwordUtf8 = pwRes.value;
  } else if (cred.type === "x25519") {
    if (
      !isUint8Array(cred.privateKey) ||
      isSharedBuffer(cred.privateKey) ||
      cred.privateKey.length !== 32 ||
      isAllZeroConstantTime(cred.privateKey)
    ) {
      return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "X25519 private key must be 32 non-zero bytes.");
    }
  } else {
    return err("INVALID_KEY", "UNSUPPORTED_CREDENTIAL_TYPE", "Unsupported unlock credential type.");
  }

  let matchedSecret48: Uint8Array | undefined;
  let resolvedDeviceKey: Uint8Array | undefined;
  let fk: Uint8Array | undefined;
  let payloadKey: Uint8Array | undefined;
  let noncePrefix: Uint8Array | undefined;
  let decryptedStream: Uint8Array | undefined;
  let ownedPayload: Uint8Array | undefined;
  let ownedArchiveEntries: readonly ArchiveFileEntry[] | undefined;
  let releasePlaintext = false;

  try {
    const headerHash = sha256(parsed.publicHeader);
    let matchedCompartment: 0 | 1 | null = null;

    if (cred.type === "password") {
      if (passwordUtf8 === undefined) {
        return authFailed();
      }
      let outerKek: Uint8Array | undefined;
      const unwrappedSecrets: [Uint8Array | undefined, Uint8Array | undefined] = [
        undefined,
        undefined,
      ];
      try {
        const kekRes = await deriveArgon2id(
          passwordUtf8,
          parsed.sharedSalt,
          parsed.kdfParams,
          onProgress ? (p) => onProgress(Math.round(p * 60), "kdf") : undefined,
        );
        if (!kekRes.ok) return authFailed();
        outerKek = kekRes.value;

        // Constant-count evaluation across BOTH Compartment 0 and Compartment 1 (no early exit).
        for (let cNum = 0; cNum < 2; cNum++) {
          const c = cNum as 0 | 1;
          const comp = parsed.compartments[c];
          const slotKek = deriveV2SlotKek(outerKek, parsed.headerBase, c);
          try {
            const wrapAad = buildV2PasswordWrapAad(
              parsed.headerBase,
              parsed.sharedArgon2,
              c,
              comp.wrapNonce,
            );
            const wrapIv =
              parsed.aead === "aes-256-gcm" ? comp.wrapNonce.subarray(0, 12) : comp.wrapNonce;
            const decRes = await aeadDecrypt(
              parsed.aead,
              slotKek,
              wrapIv,
              comp.wrappedSlotSecret,
              wrapAad,
            );
            if (decRes.ok && decRes.value.byteLength === SLOT_SECRET_PLAINTEXT_BYTES) {
              unwrappedSecrets[c] = decRes.value;
            } else if (decRes.ok) {
              wipeBytes(decRes.value);
            }
          } finally {
            wipeBytes(slotKek);
          }
        }

        const match0 = unwrappedSecrets[0] !== undefined;
        const match1 = unwrappedSecrets[1] !== undefined;
        if (match0 === match1) {
          // Either 0 matches OR ambiguous 2 matches -> fail closed uniformly.
          return authFailed();
        }
        if (match0) {
          matchedCompartment = 0;
          matchedSecret48 = unwrappedSecrets[0];
        } else {
          matchedCompartment = 1;
          matchedSecret48 = unwrappedSecrets[1];
        }
      } finally {
        wipeBytes(outerKek, passwordUtf8);
        passwordUtf8 = undefined;
        if (matchedSecret48 !== unwrappedSecrets[0]) {
          wipeBytes(unwrappedSecrets[0]);
        }
        if (matchedSecret48 !== unwrappedSecrets[1]) {
          wipeBytes(unwrappedSecrets[1]);
        }
      }
    } else {
      const H = parsed.hpkeSlotsPerCompartment;
      if (H === 0) {
        return authFailed();
      }

      // Constant-count evaluation across ALL `2 * H` HPKE slots (no early exit).
      const compSecrets: [Uint8Array | undefined, Uint8Array | undefined] = [undefined, undefined];
      const compConflicts: [boolean, boolean] = [false, false];

      try {
        for (let cNum = 0; cNum < 2; cNum++) {
          const c = cNum as 0 | 1;
          const comp = parsed.compartments[c];
          const hpkeInfo = V2_HPKE_INFO[c];
          const hpkeAad = buildV2HpkeWrapAad(parsed.headerBase, parsed.sharedArgon2, c);

          for (let j = 0; j < H; j++) {
            const slot = comp.hpkeSlots[j]!;
            const decRes = hpkeOpenBase(
              slot.enc,
              cred.privateKey,
              hpkeInfo,
              hpkeAad,
              slot.wrappedSlotSecret,
            );
            if (decRes.ok && decRes.value.byteLength === SLOT_SECRET_PLAINTEXT_BYTES) {
              if (compSecrets[c] === undefined) {
                compSecrets[c] = decRes.value;
              } else {
                if (!constantTimeEqual(compSecrets[c]!, decRes.value)) {
                  compConflicts[c] = true;
                }
                wipeBytes(decRes.value);
              }
            } else if (decRes.ok) {
              wipeBytes(decRes.value);
            }
          }
        }

        const match0 = compSecrets[0] !== undefined;
        const match1 = compSecrets[1] !== undefined;
        if (compConflicts[0] || compConflicts[1] || match0 === match1) {
          return authFailed();
        }
        if (match0) {
          matchedCompartment = 0;
          matchedSecret48 = compSecrets[0];
        } else {
          matchedCompartment = 1;
          matchedSecret48 = compSecrets[1];
        }
      } finally {
        if (matchedSecret48 !== compSecrets[0]) {
          wipeBytes(compSecrets[0]);
        }
        if (matchedSecret48 !== compSecrets[1]) {
          wipeBytes(compSecrets[1]);
        }
      }
    }

    if (matchedCompartment === null || matchedSecret48 === undefined) {
      return authFailed();
    }

    const stageKey = matchedSecret48.subarray(0, 32);
    const deviceKeyId = matchedSecret48.subarray(32, 48);
    const isDeviceBound = !isAllZeroConstantTime(deviceKeyId);

    // Two-stage device binding resolution.
    if (!isDeviceBound) {
      fk = new Uint8Array(stageKey);
    } else {
      if (typeof hooks?.resolveDeviceKey !== "function") {
        return err(
          "ENVELOPE_EXPIRED",
          "DEVICE_KEY_MISSING_OR_DELETED",
          "This device-bound envelope cannot be unlocked because its local device key is missing or deleted.",
        );
      }
      let lookup: unknown;
      try {
        lookup = await hooks.resolveDeviceKey(bytesToHex(deviceKeyId));
      } catch {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_HOOK_FAILED",
          "Local device-key storage lookup failed.",
        );
      }
      if (lookup === null || typeof lookup !== "object") {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_RECORD_CORRUPTED",
          "Local device key record is invalid or corrupted.",
        );
      }
      const typedLookup = lookup as {
        readonly ok?: unknown;
        readonly code?: unknown;
        readonly reason?: unknown;
        readonly message?: unknown;
        readonly deviceKey?: unknown;
      };
      if (typedLookup.ok !== true) {
        if (typedLookup.code === "STORAGE_UNAVAILABLE") {
          return err(
            "STORAGE_UNAVAILABLE",
            typeof typedLookup.reason === "string" && typedLookup.reason.length > 0
              ? typedLookup.reason
              : "POLICY_HOOK_FAILED",
            typeof typedLookup.message === "string" && typedLookup.message.length > 0
              ? typedLookup.message
              : "Local device-key storage lookup failed.",
          );
        }
        // Before CMT-4 keyCommit is verified, collapse pre-authentication expiry/missing-key
        // statuses into a uniform missing-key reason (CRYPTOGRAPHIC_SPEC.md §4.2).
        return err(
          "ENVELOPE_EXPIRED",
          "DEVICE_KEY_MISSING_OR_DELETED",
          "This device-bound envelope cannot be unlocked because its local device key is missing or deleted.",
        );
      }
      if (isUint8Array(typedLookup.deviceKey) && !isSharedBuffer(typedLookup.deviceKey)) {
        resolvedDeviceKey = typedLookup.deviceKey;
      }
      if (
        !isUint8Array(typedLookup.deviceKey) ||
        isSharedBuffer(typedLookup.deviceKey) ||
        typedLookup.deviceKey.byteLength !== 32 ||
        isAllZeroConstantTime(typedLookup.deviceKey)
      ) {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_RECORD_CORRUPTED",
          "Local device key record is invalid or corrupted.",
        );
      }
      fk = deriveV2DeviceBoundFk(stageKey, typedLookup.deviceKey, headerHash, matchedCompartment);
    }

    // Mandatory CMT-4 keyCommit[c] constant-time check for BOTH portable AND device-bound compartments.
    const subkeys = deriveV2CompartmentSubkeys(fk, headerHash, parsed.aead, matchedCompartment);
    payloadKey = subkeys.payloadKey;
    noncePrefix = subkeys.noncePrefix;
    const commitMatches = constantTimeEqual(
      subkeys.keyCommit,
      parsed.compartments[matchedCompartment].keyCommit,
    );
    wipeBytes(subkeys.keyCommit);
    if (!commitMatches) {
      return authFailed();
    }

    // Decrypt all K chunks in matchedCompartment (zero partial release on failure).
    decryptedStream = new Uint8Array(parsed.slotCapacityBytes);
    const basePercent = cred.type === "password" ? 60 : 10;
    const decryptSpan = 100 - basePercent;

    let pos = parsed.compartments[matchedCompartment].streamOffset;
    let outPos = 0;

    for (let chunkIdx = 0; chunkIdx < parsed.chunkCount; chunkIdx++) {
      const isFinal = chunkIdx === parsed.chunkCount - 1;
      const ptLen = isFinal
        ? parsed.slotCapacityBytes - chunkIdx * parsed.chunkSizeBytes
        : parsed.chunkSizeBytes;
      const ctLen = ptLen + AEAD_TAG_BYTES;
      const ciphertext = bytes.subarray(pos, pos + ctLen);
      pos += ctLen;

      const chunkNonce = buildV2ChunkNonce(noncePrefix, matchedCompartment, chunkIdx, isFinal);
      const chunkAad = buildV2ChunkAad(headerHash, matchedCompartment, chunkIdx, isFinal, ptLen);
      let ptRes;
      try {
        ptRes = await aeadDecrypt(parsed.aead, payloadKey, chunkNonce, ciphertext, chunkAad);
      } finally {
        wipeBytes(chunkNonce);
      }
      if (!ptRes.ok || ptRes.value.byteLength !== ptLen) {
        if (ptRes.ok) wipeBytes(ptRes.value);
        return authFailed();
      }

      decryptedStream.set(ptRes.value, outPos);
      wipeBytes(ptRes.value);
      outPos += ptLen;

      if (onProgress) {
        const pct = Math.min(
          100,
          basePercent + Math.round(((chunkIdx + 1) / parsed.chunkCount) * decryptSpan),
        );
        onProgress(pct, "decrypt");
      }
    }

    // Parse and validate authenticated innerHeader v2.
    const maxPayloadBytes = options?.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    const innerRes = parseInnerStreamV2(decryptedStream, deviceKeyId, maxPayloadBytes);
    if (!innerRes.ok) return innerRes;
    const inner = innerRes.value;
    ownedPayload = inner.payload;
    ownedArchiveEntries = inner.archiveEntries;

    // Enforce expiration & extraction-count policy BEFORE returning plaintext!
    let policySummary: OpenedPolicySummary;
    if (hooks?.claimPolicy !== undefined) {
      if (typeof hooks.claimPolicy !== "function") {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_HOOK_FAILED",
          "Local expiration policy claim hook is invalid.",
        );
      }
      let claimRes: unknown;
      try {
        claimRes = await hooks.claimPolicy(inner.policy);
      } catch {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_HOOK_FAILED",
          "Local expiration policy claim failed.",
        );
      }
      if (claimRes === null || typeof claimRes !== "object") {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_HOOK_FAILED",
          "Local expiration policy claim failed.",
        );
      }
      const typedClaim = claimRes as {
        readonly ok?: unknown;
        readonly code?: unknown;
        readonly reason?: unknown;
        readonly message?: unknown;
        readonly summary?: unknown;
      };
      if (typedClaim.ok !== true) {
        const validCodes: ReadonlySet<string> = new Set([
          "ENVELOPE_EXPIRED",
          "STORAGE_UNAVAILABLE",
          "MALFORMED_ENVELOPE",
          "INVALID_KEY",
        ]);
        const safeCode: GhostEnvelopeErrorCode =
          typeof typedClaim.code === "string" && validCodes.has(typedClaim.code)
            ? (typedClaim.code as GhostEnvelopeErrorCode)
            : "STORAGE_UNAVAILABLE";
        const safeReason =
          typeof typedClaim.reason === "string" && typedClaim.reason.length > 0
            ? typedClaim.reason
            : "POLICY_HOOK_FAILED";
        const safeMsg =
          typeof typedClaim.message === "string" && typedClaim.message.length > 0
            ? typedClaim.message
            : "Local expiration policy denied access.";
        return err(safeCode, safeReason, safeMsg);
      }
      if (typedClaim.summary === null || typeof typedClaim.summary !== "object") {
        return err(
          "STORAGE_UNAVAILABLE",
          "POLICY_HOOK_FAILED",
          "Local expiration policy claim returned an invalid summary.",
        );
      }
      policySummary = typedClaim.summary as OpenedPolicySummary;
    } else {
      if (inner.policy.expiresAtMs > 0) {
        let rawNow: number;
        try {
          rawNow = typeof hooks?.nowMs === "function" ? hooks.nowMs() : Date.now();
        } catch {
          return err(
            "STORAGE_UNAVAILABLE",
            "POLICY_HOOK_FAILED",
            "Local policy clock lookup failed.",
          );
        }
        const clockRes = evaluateEffectiveClock(rawNow, 0);
        if (!clockRes.ok) {
          return clockRes;
        }
        if (isTimestampExpired(inner.policy.expiresAtMs, clockRes.value.effectiveNowMs)) {
          return err(
            "ENVELOPE_EXPIRED",
            "TIMESTAMP_EXPIRED",
            "This envelope has passed its expiration time and can no longer be opened.",
          );
        }
      }
      policySummary = {
        policyIdHex: inner.policy.policyIdHex,
        expiresAtMs: inner.policy.expiresAtMs,
        maxExtractions: inner.policy.maxExtractions,
        usedExtractions: inner.policy.maxExtractions > 0 ? 1 : 0,
        remainingExtractions:
          inner.policy.maxExtractions > 0
            ? Math.max(0, inner.policy.maxExtractions - 1)
            : null,
        isDeviceBound: inner.policy.isDeviceBound,
        expireOnSessionEnd: inner.policy.expireOnSessionEnd,
      };
    }

    // Never expose compartmentIndex or decoy/real classification on OpenedEnvelope.
    const opened: OpenedEnvelope =
      inner.archiveEntries !== undefined
        ? {
            kind: inner.kind,
            payload: inner.payload,
            archiveEntries: inner.archiveEntries,
            filename: inner.filename,
            mimeType: inner.mimeType,
            aead: parsed.aead,
            padded: true,
            authenticated: true,
            envelopeVersion: 2,
            policy: policySummary,
          }
        : {
            kind: inner.kind,
            payload: inner.payload,
            filename: inner.filename,
            mimeType: inner.mimeType,
            aead: parsed.aead,
            padded: true,
            authenticated: true,
            envelopeVersion: 2,
            policy: policySummary,
          };

    releasePlaintext = true;
    return ok(opened);
  } finally {
    wipeBytes(
      passwordUtf8,
      matchedSecret48,
      resolvedDeviceKey,
      fk,
      payloadKey,
      noncePrefix,
      decryptedStream,
    );
    if (!releasePlaintext) {
      wipeBytes(ownedPayload);
      if (ownedArchiveEntries !== undefined) {
        for (let i = 0; i < ownedArchiveEntries.length; i++) {
          wipeBytes(ownedArchiveEntries[i]!.bytes);
        }
      }
    }
  }
}
