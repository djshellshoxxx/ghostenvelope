/**
 * Size-bucket padding policy for GhostEnvelope v1 inner streams (PROTOCOL.md §6.2).
 */

import { MAX_PADDING_BYTES, PADDING_BUCKETS } from "../shared/index.js";
import { randomBytes } from "../crypto/index.js";

const LARGE_PADDING_STEP = 65_536;

/**
 * Compute the padded target byte length for an unpadded inner stream
 * (`innerHeader + payload`).
 */
export function computeTargetPaddedSize(unpaddedBytes: number): number {
  if (!Number.isInteger(unpaddedBytes) || unpaddedBytes < 0) {
    throw new RangeError("unpaddedBytes must be a non-negative integer.");
  }
  for (let i = 0; i < PADDING_BUCKETS.length; i++) {
    const bucket = PADDING_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) {
      return bucket;
    }
  }
  return Math.ceil(unpaddedBytes / LARGE_PADDING_STEP) * LARGE_PADDING_STEP;
}

/**
 * Compute the exact number of random padding bytes to append for `unpaddedBytes`.
 * Guaranteed to lie in `[0, MAX_PADDING_BYTES]`.
 */
export function computePaddingLength(unpaddedBytes: number): number {
  const target = computeTargetPaddedSize(unpaddedBytes);
  const paddingLen = target - unpaddedBytes;
  if (paddingLen < 0 || paddingLen > MAX_PADDING_BYTES) {
    throw new RangeError("Computed padding length exceeded protocol ceiling.");
  }
  return paddingLen;
}

/**
 * Generate CSPRNG padding bytes of the requested length.
 */
export function generatePaddingBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0 || length > MAX_PADDING_BYTES) {
    throw new RangeError("Padding length must be an integer in [0, MAX_PADDING_BYTES].");
  }
  if (length === 0) return new Uint8Array(0);
  return randomBytes(length);
}
