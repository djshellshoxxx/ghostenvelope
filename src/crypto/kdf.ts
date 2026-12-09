/**
 * Cryptographic hash, HKDF-SHA256, constant-time comparison, strict Argon2id
 * DoS-bounded validation/derivation, and exact-UTF-8 password validation.
 */

import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import {
  extract as nobleHkdfExtract,
  expand as nobleHkdfExpand,
  hkdf as nobleHkdf,
} from "@noble/hashes/hkdf.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import {
  ARGON2_BOUNDS,
  type Argon2Params,
  type Result,
  ok,
  err,
  isUint8Array,
  isSharedBuffer,
  encodeUtf8Strict,
  wipeBytes,
} from "../shared/index.js";

/** Incremental SHA-256 hasher interface for bounded streaming digests. */
export interface Sha256Hasher {
  update(data: Uint8Array): this;
  digest(): Uint8Array;
  destroy(): void;
}

/** Create an incremental SHA-256 hasher (for bounded chunked hashing). */
export function createSha256Hasher(): Sha256Hasher {
  const inner = nobleSha256.create();
  const wrapper: Sha256Hasher = {
    update(data: Uint8Array): Sha256Hasher {
      inner.update(data);
      return wrapper;
    },
    digest(): Uint8Array {
      return inner.digest();
    },
    destroy(): void {
      inner.destroy();
    },
  };
  return wrapper;
}

/** Compute SHA-256 digest of a byte buffer (32 bytes). */
export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

/** Compute SHA-256 over the concatenation of multiple buffers without extra copies. */
export function sha256Concat(...parts: readonly Uint8Array[]): Uint8Array {
  const hasher = nobleSha256.create();
  try {
    for (const part of parts) {
      hasher.update(part);
    }
    return hasher.digest();
  } finally {
    hasher.destroy();
  }
}

/** RFC 5869 HKDF-Extract using SHA-256 (salt first, matching RFC 5869 & RFC 9180). */
export function hkdfExtractSha256(salt: Uint8Array | undefined, ikm: Uint8Array): Uint8Array {
  const effectiveSalt = salt !== undefined && salt.byteLength > 0 ? salt : undefined;
  return nobleHkdfExtract(nobleSha256, ikm, effectiveSalt);
}

/** RFC 5869 HKDF-Expand using SHA-256. */
export function hkdfExpandSha256(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  return nobleHkdfExpand(nobleSha256, prk, info, length);
}

/** RFC 5869 HKDF-SHA256 (Extract + Expand). */
export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const effectiveSalt = salt !== undefined && salt.byteLength > 0 ? salt : undefined;
  return nobleHkdf(nobleSha256, ikm, effectiveSalt, info, length);
}

/** Constant-time byte array equality comparison using XOR fold. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/** Constant-time all-zero check using OR fold across all bytes. */
export function isAllZeroConstantTime(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

/**
 * Validate Argon2id parameters strictly per docs/PROTOCOL.md §4.2 & §8:
 * - m in [19456, 131072], t in [2, 6], p === 1, m * t <= 393216.
 * - Exceeding upper limits or work product -> RESOURCE_LIMIT.
 * - Below floor, p !== 1, or non-integer -> MALFORMED_ENVELOPE.
 */
export function validateArgon2Params(params: Argon2Params): Result<Argon2Params> {
  if (params === null || typeof params !== "object") {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_ARGON2_PARAMS",
      "Argon2id parameters are missing or malformed.",
    );
  }
  const { memoryKiB, iterations, parallelism } = params;
  if (
    !Number.isInteger(memoryKiB) ||
    !Number.isInteger(iterations) ||
    !Number.isInteger(parallelism)
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_ARGON2_PARAMS",
      "Argon2id parameters must be integers.",
    );
  }
  if (parallelism !== ARGON2_BOUNDS.PARALLELISM) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_ARGON2_PARALLELISM",
      "Argon2id parallelism must be 1 in v1.",
    );
  }
  if (memoryKiB > ARGON2_BOUNDS.MAX_MEMORY_KIB) {
    return err(
      "RESOURCE_LIMIT",
      "ARGON2_MEMORY_LIMIT_EXCEEDED",
      "Argon2id memory parameter exceeds the 128 MiB safety ceiling.",
    );
  }
  if (iterations > ARGON2_BOUNDS.MAX_ITERATIONS) {
    return err(
      "RESOURCE_LIMIT",
      "ARGON2_ITERATIONS_LIMIT_EXCEEDED",
      "Argon2id iterations parameter exceeds the maximum ceiling of 6.",
    );
  }
  if (memoryKiB < ARGON2_BOUNDS.MIN_MEMORY_KIB) {
    return err(
      "MALFORMED_ENVELOPE",
      "ARGON2_MEMORY_BELOW_MINIMUM",
      "Argon2id memory parameter is below the 19 MiB security floor.",
    );
  }
  if (iterations < ARGON2_BOUNDS.MIN_ITERATIONS) {
    return err(
      "MALFORMED_ENVELOPE",
      "ARGON2_ITERATIONS_BELOW_MINIMUM",
      "Argon2id iterations parameter is below the minimum floor of 2.",
    );
  }
  if (memoryKiB * iterations > ARGON2_BOUNDS.MAX_WORK_PRODUCT) {
    return err(
      "RESOURCE_LIMIT",
      "ARGON2_WORK_PRODUCT_EXCEEDED",
      "Argon2id work product (memory * iterations) exceeds the safety ceiling.",
    );
  }
  return ok({ memoryKiB, iterations, parallelism: 1 });
}

export interface PasswordValidationOptions {
  readonly enforceCreateMinimum?: boolean;
}

/**
 * Validate a password string and encode it to exact UTF-8 bytes without
 * Unicode normalization or whitespace trimming.
 */
export function validatePasswordBytes(
  password: unknown,
  options?: PasswordValidationOptions,
): Result<Uint8Array> {
  if (typeof password !== "string") {
    return err("INVALID_KEY", "PASSWORD_NOT_STRING", "Password must be a string.");
  }
  const utf8 = encodeUtf8Strict(password);
  if (utf8 === null) {
    return err(
      "INVALID_KEY",
      "PASSWORD_LONE_SURROGATE",
      "Password contains invalid Unicode surrogate code units.",
    );
  }
  if (utf8.byteLength === 0) {
    return err("INVALID_KEY", "PASSWORD_EMPTY", "Password must not be empty.");
  }
  if (utf8.byteLength > ARGON2_BOUNDS.MAX_PASSWORD_UTF8_BYTES) {
    wipeBytes(utf8);
    return err(
      "INVALID_KEY",
      "PASSWORD_TOO_LONG",
      "Password exceeds the maximum length of 1024 UTF-8 bytes.",
    );
  }
  if (options?.enforceCreateMinimum) {
    const codePointCount = Array.from(password).length;
    if (codePointCount < ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS) {
      wipeBytes(utf8);
      return err(
        "INVALID_KEY",
        "PASSWORD_TOO_SHORT",
        "Password must contain at least 8 characters.",
      );
    }
  }
  return ok(utf8);
}

/**
 * Derive a 32-byte key with Argon2id (v0x13) after enforcing DoS bounds.
 * Calls `onProgress` with progress in [0, 1] when provided.
 */
export async function deriveArgon2id(
  passwordUtf8: Uint8Array,
  salt: Uint8Array,
  params: Argon2Params,
  onProgress?: (progress: number) => void,
): Promise<Result<Uint8Array>> {
  const validParams = validateArgon2Params(params);
  if (!validParams.ok) return validParams;

  if (
    !isUint8Array(passwordUtf8) ||
    isSharedBuffer(passwordUtf8) ||
    passwordUtf8.byteLength === 0 ||
    passwordUtf8.byteLength > ARGON2_BOUNDS.MAX_PASSWORD_UTF8_BYTES
  ) {
    return err("INVALID_KEY", "INVALID_PASSWORD_BYTES", "Invalid password byte input.");
  }
  if (
    !isUint8Array(salt) ||
    isSharedBuffer(salt) ||
    salt.byteLength !== ARGON2_BOUNDS.SALT_BYTES
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_ARGON2_SALT", "Argon2id salt must be 16 bytes.");
  }

  const derived = await argon2idAsync(passwordUtf8, salt, {
    m: validParams.value.memoryKiB,
    t: validParams.value.iterations,
    p: validParams.value.parallelism,
    dkLen: 32,
    version: 0x13,
    onProgress,
  });
  return ok(derived);
}
