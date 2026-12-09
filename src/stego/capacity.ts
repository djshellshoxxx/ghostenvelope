/**
 * PNG steganography eligible-pixel accounting and exact capacity calculation
 * per docs/STEGANOGRAPHY.md §3.1.
 *
 * Pure domain module: zero DOM, Canvas, network, or storage dependencies.
 */

import { GES1_HEADER_PIXELS, MAX_STEGO_ENVELOPE_BYTES } from "../shared/index.js";

/**
 * Count pixels `p` in an RGBA8 buffer whose alpha channel is strictly opaque
 * (`rgba[p * 4 + 3] === 255`). Alpha is never modified by GES1 embedding.
 */
export function countEligibleOpaquePixels(rgba: Uint8Array): number {
  let count = 0;
  const len = rgba.length;
  for (let i = 3; i < len; i += 4) {
    if (rgba[i] === 255) {
      count++;
    }
  }
  return count;
}

/**
 * Compute exact maximum embeddable GENV envelope byte length for `eligiblePixels`
 * opaque pixels at `lsbDepth` (1 or 2 bits per RGB channel), reserving the first
 * 32 eligible pixels for the 12-byte GES1 carrier header (at 1 bit/channel) and
 * capping at `MAX_STEGO_ENVELOPE_BYTES` (11,999,976 bytes).
 */
export function calculateStegoCapacityBytes(eligiblePixels: number, lsbDepth: 1 | 2): number {
  if (
    !Number.isSafeInteger(eligiblePixels) ||
    eligiblePixels < GES1_HEADER_PIXELS ||
    (lsbDepth !== 1 && lsbDepth !== 2)
  ) {
    return 0;
  }
  const usablePixels = eligiblePixels - GES1_HEADER_PIXELS;
  const bitsPerPixel = 3 * lsbDepth;
  // Guard against floating-point precision loss for synthetic huge counts.
  const pixelsForMaxCeiling = Math.ceil((MAX_STEGO_ENVELOPE_BYTES * 8) / bitsPerPixel);
  if (usablePixels >= pixelsForMaxCeiling) {
    return MAX_STEGO_ENVELOPE_BYTES;
  }
  return Math.min(MAX_STEGO_ENVELOPE_BYTES, Math.floor((usablePixels * bitsPerPixel) / 8));
}

/**
 * Compute exact number of body pixels required to store `payloadLength` bytes
 * at `lsbDepth` bits per RGB channel.
 */
export function calculateBodyPixels(payloadLength: number, lsbDepth: 1 | 2): number {
  if (!Number.isSafeInteger(payloadLength) || payloadLength <= 0) {
    return 0;
  }
  return Math.ceil((payloadLength * 8) / (3 * lsbDepth));
}

/**
 * Collect row-major indices of strictly opaque pixels (`alpha === 255`).
 *
 * Returns `null` as an identity fast-path when every pixel in `rgba` is opaque
 * (`eligiblePixels === rgba.length / 4`), avoiding up to 64 MiB allocation on
 * fully opaque carriers. Otherwise returns a dense `Uint32Array(eligiblePixels)`.
 */
export function collectEligiblePixelIndices(
  rgba: Uint8Array,
  eligiblePixels: number,
): Uint32Array | null {
  const totalPixels = rgba.length >>> 2;
  if (eligiblePixels === totalPixels && totalPixels * 4 === rgba.length) {
    return null;
  }
  const indices = new Uint32Array(eligiblePixels);
  let cursor = 0;
  for (let p = 0; p < totalPixels && cursor < eligiblePixels; p++) {
    if (rgba[p * 4 + 3] === 255) {
      indices[cursor++] = p;
    }
  }
  return indices;
}
