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

/**
 * Compact per-row cumulative index of strictly opaque pixels (`alpha === 255`).
 * Uses `Uint32Array(height)` (`<= 32 KiB` even at `height = 8,192`) instead of a
 * flat `Uint32Array(eligiblePixels)` (up to 64 MiB), enabling O(log H + W) lookup
 * with an O(1) fast-path for fully opaque rows.
 */
export interface EligiblePixelRowIndex {
  readonly width: number;
  readonly height: number;
  readonly eligiblePixels: number;
  readonly rgba: Uint8Array;
  readonly rowPrefixSums: Uint32Array;
}

/**
 * Build a compact `Uint32Array(height)` (`<= 32 KiB`) prefix-sum index of opaque
 * pixels (`alpha === 255`). Returns `null` as an identity fast-path when every
 * pixel is opaque (`eligiblePixels === width * height`).
 */
export function buildEligiblePixelRowPrefixSums(
  rgba: Uint8Array,
  width: number,
  height: number,
  eligiblePixels: number,
): EligiblePixelRowIndex | null {
  const totalPixels = width * height;
  if (eligiblePixels === totalPixels && totalPixels * 4 === rgba.length) {
    return null;
  }
  const rowPrefixSums = new Uint32Array(height);
  let running = 0;
  for (let y = 0; y < height; y++) {
    const rowEnd = (y + 1) * width * 4;
    for (let i = y * width * 4 + 3; i < rowEnd; i += 4) {
      if (rgba[i] === 255) {
        running++;
      }
    }
    rowPrefixSums[y] = running;
  }
  return {
    width,
    height,
    eligiblePixels,
    rgba,
    rowPrefixSums,
  };
}

/**
 * Resolve the `ordinal`-th strictly opaque pixel (`0 <= ordinal < eligiblePixels`)
 * to its row-major pixel index in `[0, width * height)` using binary search on
 * `rowPrefixSums` plus an O(1) fast-path on fully opaque rows.
 */
export function resolveEligiblePixelIndexFromRowPrefixSums(
  index: EligiblePixelRowIndex,
  ordinal: number,
): number {
  const { width, height, rgba, rowPrefixSums } = index;
  if (ordinal < 0 || ordinal >= index.eligiblePixels || height <= 0) {
    throw new RangeError("Eligible pixel ordinal out of bounds.");
  }
  let lo = 0;
  let hi = height - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (rowPrefixSums[mid]! > ordinal) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  const prev = lo > 0 ? rowPrefixSums[lo - 1]! : 0;
  const inRowOrd = ordinal - prev;
  const rowEligible = rowPrefixSums[lo]! - prev;
  const rowStart = lo * width;
  // O(1) fast-path when the entire row is opaque.
  if (rowEligible === width) {
    return rowStart + inRowOrd;
  }
  let remaining = inRowOrd;
  for (let x = 0; x < width; x++) {
    if (rgba[(rowStart + x) * 4 + 3] === 255) {
      if (remaining === 0) {
        return rowStart + x;
      }
      remaining--;
    }
  }
  throw new RangeError("Eligible pixel ordinal out of bounds.");
}
