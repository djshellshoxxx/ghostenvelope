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

/** Fixed pixel block size for compact O(log(N/64) + 64) eligible-pixel prefix-sum indexing. */
export const ELIGIBLE_PIXEL_BLOCK_SIZE = 64;

/**
 * Compact per-64-pixel-block cumulative index of strictly opaque pixels (`alpha === 255`).
 * Uses `Uint32Array(Math.ceil(totalPixels / 64))` (`<= 1 MiB` even at 16 Mpx) instead of a
 * flat `Uint32Array(eligiblePixels)` (up to 64 MiB), enabling worst-case `O(log(N/64) + 64)`
 * lookup regardless of image aspect ratio or transparency layout, with an O(1) fast-path
 * for fully opaque 64-pixel blocks.
 */
export interface EligiblePixelBlockIndex {
  readonly totalPixels: number;
  readonly eligiblePixels: number;
  readonly rgba: Uint8Array;
  readonly blockPrefixSums: Uint32Array;
}

/**
 * Build a compact `Uint32Array(Math.ceil(totalPixels / 64))` (`<= 1 MiB` at 16 Mpx)
 * 64-pixel block prefix-sum index of opaque pixels (`alpha === 255`). Returns `null`
 * as an identity fast-path when every pixel is opaque (`eligiblePixels === totalPixels`).
 */
export function buildEligiblePixelBlockPrefixSums(
  rgba: Uint8Array,
  eligiblePixels: number,
): EligiblePixelBlockIndex | null {
  const totalPixels = rgba.length >>> 2;
  if (eligiblePixels === totalPixels && totalPixels * 4 === rgba.length) {
    return null;
  }
  const blockCount = Math.ceil(totalPixels / ELIGIBLE_PIXEL_BLOCK_SIZE);
  const blockPrefixSums = new Uint32Array(blockCount);
  let running = 0;
  for (let b = 0; b < blockCount; b++) {
    const startPixel = b * ELIGIBLE_PIXEL_BLOCK_SIZE;
    const endPixel = Math.min(totalPixels, startPixel + ELIGIBLE_PIXEL_BLOCK_SIZE);
    const byteEnd = endPixel * 4;
    for (let i = startPixel * 4 + 3; i < byteEnd; i += 4) {
      if (rgba[i] === 255) {
        running++;
      }
    }
    blockPrefixSums[b] = running;
  }
  return {
    totalPixels,
    eligiblePixels,
    rgba,
    blockPrefixSums,
  };
}

/**
 * Resolve the `ordinal`-th strictly opaque pixel (`0 <= ordinal < eligiblePixels`)
 * to its row-major pixel index in `[0, totalPixels)` using binary search on
 * 64-pixel `blockPrefixSums` (`<= 18` steps at 16 Mpx) plus an O(1) fast-path
 * when all pixels in the block are opaque (`blockEligible === 64` for full blocks)
 * and at most a 64-pixel linear scan otherwise.
 */
export function resolveEligiblePixelIndexFromBlockPrefixSums(
  index: EligiblePixelBlockIndex,
  ordinal: number,
): number {
  const { totalPixels, rgba, blockPrefixSums } = index;
  const blockCount = blockPrefixSums.length;
  if (ordinal < 0 || ordinal >= index.eligiblePixels || blockCount <= 0) {
    throw new RangeError("Eligible pixel ordinal out of bounds.");
  }
  let lo = 0;
  let hi = blockCount - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (blockPrefixSums[mid]! > ordinal) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  const prev = lo > 0 ? blockPrefixSums[lo - 1]! : 0;
  const cur = blockPrefixSums[lo]!;
  if (ordinal >= cur) {
    throw new RangeError("Eligible pixel ordinal out of bounds.");
  }
  const inBlockOrd = ordinal - prev;
  const blockEligible = cur - prev;
  const blockStart = lo * ELIGIBLE_PIXEL_BLOCK_SIZE;
  const blockEnd = Math.min(totalPixels, blockStart + ELIGIBLE_PIXEL_BLOCK_SIZE);
  // O(1) fast-path when the entire block is opaque (blockEligible === 64 for full blocks).
  if (blockEligible === ELIGIBLE_PIXEL_BLOCK_SIZE || blockEligible === blockEnd - blockStart) {
    return blockStart + inBlockOrd;
  }
  let remaining = inBlockOrd;
  for (let p = blockStart; p < blockEnd; p++) {
    if (rgba[p * 4 + 3] === 255) {
      if (remaining === 0) {
        return p;
      }
      remaining--;
    }
  }
  throw new RangeError("Eligible pixel ordinal out of bounds.");
}
