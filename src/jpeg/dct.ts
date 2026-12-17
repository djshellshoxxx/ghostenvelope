/**
 * Exact separable IEEE-754 Float64 8x8 FDCT & IDCT (ITU-T T.81 Annex A.3.3),
 * quantization/dequantization helpers, ITU-R BT.601 RGB <-> YCbCr (4:4:4 & 4:2:0)
 * conversions, and pure-TS EXIF orientation normalization (1..8).
 *
 * Pure domain module: zero DOM, Canvas, network, storage, or external dependencies.
 */

import { ZIGZAG_TO_NATURAL } from "./tables.js";

// Precomputed orthogonal 8x8 DCT-II basis split by even/odd frequency symmetry:
// W[u, x] = (u === 0 ? 1/sqrt(2) : 1) * 0.5 * cos((2x + 1) * u * pi / 16)
const EVEN_BASIS = new Float64Array(16); // [k * 4 + x] = W[2k, x]
const ODD_BASIS = new Float64Array(16); // [k * 4 + x] = W[2k + 1, x]

for (let k = 0; k < 4; k++) {
  const uEven = k * 2;
  const uOdd = k * 2 + 1;
  const cEven = uEven === 0 ? Math.SQRT1_2 * 0.5 : 0.5;
  const cOdd = 0.5;
  for (let x = 0; x < 4; x++) {
    const angleBase = ((2 * x + 1) * Math.PI) / 16;
    EVEN_BASIS[k * 4 + x] = cEven * Math.cos(angleBase * uEven);
    ODD_BASIS[k * 4 + x] = cOdd * Math.cos(angleBase * uOdd);
  }
}

const E00 = EVEN_BASIS[0]!;
const E01 = EVEN_BASIS[1]!;
const E02 = EVEN_BASIS[2]!;
const E03 = EVEN_BASIS[3]!;
const E10 = EVEN_BASIS[4]!;
const E11 = EVEN_BASIS[5]!;
const E12 = EVEN_BASIS[6]!;
const E13 = EVEN_BASIS[7]!;
const E20 = EVEN_BASIS[8]!;
const E21 = EVEN_BASIS[9]!;
const E22 = EVEN_BASIS[10]!;
const E23 = EVEN_BASIS[11]!;
const E30 = EVEN_BASIS[12]!;
const E31 = EVEN_BASIS[13]!;
const E32 = EVEN_BASIS[14]!;
const E33 = EVEN_BASIS[15]!;

const O00 = ODD_BASIS[0]!;
const O01 = ODD_BASIS[1]!;
const O02 = ODD_BASIS[2]!;
const O03 = ODD_BASIS[3]!;
const O10 = ODD_BASIS[4]!;
const O11 = ODD_BASIS[5]!;
const O12 = ODD_BASIS[6]!;
const O13 = ODD_BASIS[7]!;
const O20 = ODD_BASIS[8]!;
const O21 = ODD_BASIS[9]!;
const O22 = ODD_BASIS[10]!;
const O23 = ODD_BASIS[11]!;
const O30 = ODD_BASIS[12]!;
const O31 = ODD_BASIS[13]!;
const O32 = ODD_BASIS[14]!;
const O33 = ODD_BASIS[15]!;

/**
 * Exact separable 2D 8x8 Forward DCT-II (`input` and `output` are 64-element row-major Float64Arrays,
 * already level-shifted by `-128` if transforming 8-bit image samples).
 * Caller supplies a 64-element `scratch` buffer to avoid per-block heap allocations.
 */
export function forwardDct8x8(
  input: Float64Array,
  output: Float64Array,
  scratch: Float64Array,
): void {
  // Pass 1: 1D FDCT across 8 rows -> scratch
  for (let row = 0; row < 8; row++) {
    const r = row * 8;
    const x0 = input[r]!;
    const x1 = input[r + 1]!;
    const x2 = input[r + 2]!;
    const x3 = input[r + 3]!;
    const x4 = input[r + 4]!;
    const x5 = input[r + 5]!;
    const x6 = input[r + 6]!;
    const x7 = input[r + 7]!;

    const s0 = x0 + x7;
    const s1 = x1 + x6;
    const s2 = x2 + x5;
    const s3 = x3 + x4;

    const d0 = x0 - x7;
    const d1 = x1 - x6;
    const d2 = x2 - x5;
    const d3 = x3 - x4;

    scratch[r] = E00 * s0 + E01 * s1 + E02 * s2 + E03 * s3;
    scratch[r + 2] = E10 * s0 + E11 * s1 + E12 * s2 + E13 * s3;
    scratch[r + 4] = E20 * s0 + E21 * s1 + E22 * s2 + E23 * s3;
    scratch[r + 6] = E30 * s0 + E31 * s1 + E32 * s2 + E33 * s3;

    scratch[r + 1] = O00 * d0 + O01 * d1 + O02 * d2 + O03 * d3;
    scratch[r + 3] = O10 * d0 + O11 * d1 + O12 * d2 + O13 * d3;
    scratch[r + 5] = O20 * d0 + O21 * d1 + O22 * d2 + O23 * d3;
    scratch[r + 7] = O30 * d0 + O31 * d1 + O32 * d2 + O33 * d3;
  }

  // Pass 2: 1D FDCT across 8 columns -> output
  for (let col = 0; col < 8; col++) {
    const y0 = scratch[col]!;
    const y1 = scratch[col + 8]!;
    const y2 = scratch[col + 16]!;
    const y3 = scratch[col + 24]!;
    const y4 = scratch[col + 32]!;
    const y5 = scratch[col + 40]!;
    const y6 = scratch[col + 48]!;
    const y7 = scratch[col + 56]!;

    const s0 = y0 + y7;
    const s1 = y1 + y6;
    const s2 = y2 + y5;
    const s3 = y3 + y4;

    const d0 = y0 - y7;
    const d1 = y1 - y6;
    const d2 = y2 - y5;
    const d3 = y3 - y4;

    output[col] = E00 * s0 + E01 * s1 + E02 * s2 + E03 * s3;
    output[col + 16] = E10 * s0 + E11 * s1 + E12 * s2 + E13 * s3;
    output[col + 32] = E20 * s0 + E21 * s1 + E22 * s2 + E23 * s3;
    output[col + 48] = E30 * s0 + E31 * s1 + E32 * s2 + E33 * s3;

    output[col + 8] = O00 * d0 + O01 * d1 + O02 * d2 + O03 * d3;
    output[col + 24] = O10 * d0 + O11 * d1 + O12 * d2 + O13 * d3;
    output[col + 40] = O20 * d0 + O21 * d1 + O22 * d2 + O23 * d3;
    output[col + 56] = O30 * d0 + O31 * d1 + O32 * d2 + O33 * d3;
  }
}

/**
 * Exact separable 2D 8x8 Inverse DCT-III (`input` and `output` are 64-element row-major Float64Arrays).
 * Does NOT apply `+128` level shift or clamping; caller handles sample post-processing.
 */
export function inverseDct8x8(
  input: Float64Array,
  output: Float64Array,
  scratch: Float64Array,
): void {
  // Pass 1: 1D IDCT across 8 rows -> scratch
  for (let row = 0; row < 8; row++) {
    const r = row * 8;
    const f0 = input[r]!;
    const f1 = input[r + 1]!;
    const f2 = input[r + 2]!;
    const f3 = input[r + 3]!;
    const f4 = input[r + 4]!;
    const f5 = input[r + 5]!;
    const f6 = input[r + 6]!;
    const f7 = input[r + 7]!;

    const ev0 = E00 * f0 + E10 * f2 + E20 * f4 + E30 * f6;
    const ev1 = E01 * f0 + E11 * f2 + E21 * f4 + E31 * f6;
    const ev2 = E02 * f0 + E12 * f2 + E22 * f4 + E32 * f6;
    const ev3 = E03 * f0 + E13 * f2 + E23 * f4 + E33 * f6;

    const od0 = O00 * f1 + O10 * f3 + O20 * f5 + O30 * f7;
    const od1 = O01 * f1 + O11 * f3 + O21 * f5 + O31 * f7;
    const od2 = O02 * f1 + O12 * f3 + O22 * f5 + O32 * f7;
    const od3 = O03 * f1 + O13 * f3 + O23 * f5 + O33 * f7;

    scratch[r] = ev0 + od0;
    scratch[r + 1] = ev1 + od1;
    scratch[r + 2] = ev2 + od2;
    scratch[r + 3] = ev3 + od3;
    scratch[r + 4] = ev3 - od3;
    scratch[r + 5] = ev2 - od2;
    scratch[r + 6] = ev1 - od1;
    scratch[r + 7] = ev0 - od0;
  }

  // Pass 2: 1D IDCT across 8 columns -> output
  for (let col = 0; col < 8; col++) {
    const f0 = scratch[col]!;
    const f1 = scratch[col + 8]!;
    const f2 = scratch[col + 16]!;
    const f3 = scratch[col + 24]!;
    const f4 = scratch[col + 32]!;
    const f5 = scratch[col + 40]!;
    const f6 = scratch[col + 48]!;
    const f7 = scratch[col + 56]!;

    const ev0 = E00 * f0 + E10 * f2 + E20 * f4 + E30 * f6;
    const ev1 = E01 * f0 + E11 * f2 + E21 * f4 + E31 * f6;
    const ev2 = E02 * f0 + E12 * f2 + E22 * f4 + E32 * f6;
    const ev3 = E03 * f0 + E13 * f2 + E23 * f4 + E33 * f6;

    const od0 = O00 * f1 + O10 * f3 + O20 * f5 + O30 * f7;
    const od1 = O01 * f1 + O11 * f3 + O21 * f5 + O31 * f7;
    const od2 = O02 * f1 + O12 * f3 + O22 * f5 + O32 * f7;
    const od3 = O03 * f1 + O13 * f3 + O23 * f5 + O33 * f7;

    output[col] = ev0 + od0;
    output[col + 8] = ev1 + od1;
    output[col + 16] = ev2 + od2;
    output[col + 24] = ev3 + od3;
    output[col + 32] = ev3 - od3;
    output[col + 40] = ev2 - od2;
    output[col + 48] = ev1 - od1;
    output[col + 56] = ev0 - od0;
  }
}

export function clampByte(v: number): number {
  const r = Math.round(v);
  return r < 0 ? 0 : r > 255 ? 255 : r;
}

/**
 * Level-shift an 8x8 sample block (`0..255`), run exact separable FDCT, quantize by
 * `quantZigzag[0..63]`, clamp DC to `[-1024, 1023]` and AC to `[-1023, 1023]` (ensuring
 * strict Baseline `SOF0` `SSSS <= 11` DC diff and `SSSS <= 10` AC validity), and write
 * 64 zigzag coefficients into `outBlocks[outOffset .. outOffset + 63]`.
 */
export function fdctQuantizeBlockToZigzag(
  spatialSamples: Float64Array,
  quantZigzag: Uint16Array,
  outBlocks: Int16Array,
  outOffset: number,
  dctBuf: Float64Array,
  scratchBuf: Float64Array,
): void {
  // Level shift by -128 in-place into dctBuf, then run FDCT -> dctBuf (using scratchBuf).
  for (let i = 0; i < 64; i++) {
    dctBuf[i] = spatialSamples[i]! - 128;
  }
  forwardDct8x8(dctBuf, dctBuf, scratchBuf);

  // DC coefficient (k = 0), clamped to [-1024, 1023] so |DC_i - DC_{i-1}| <= 2047 (Baseline SSSS <= 11).
  const q0 = quantZigzag[0]!;
  let dc = Math.round(dctBuf[0]! / q0);
  if (dc < -1024) dc = -1024;
  else if (dc > 1023) dc = 1023;
  outBlocks[outOffset] = dc;

  // AC coefficients (k = 1..63), strictly clamped to [-1023, 1023] (Baseline SSSS <= 10).
  for (let k = 1; k < 64; k++) {
    const natIdx = ZIGZAG_TO_NATURAL[k]!;
    const q = quantZigzag[k]!;
    let ac = Math.round(dctBuf[natIdx]! / q);
    if (ac < -1023) ac = -1023;
    else if (ac > 1023) ac = 1023;
    outBlocks[outOffset + k] = ac;
  }
}

/**
 * Dequantize 64 zigzag coefficients at `inBlocks[inOffset .. inOffset + 63]` using `quantZigzag`,
 * run exact separable IDCT, add `+128` level shift, and clamp to `[0, 255]` into `outSamples` (Uint8Array(64)).
 */
export function dequantizeIdctBlockFromZigzag(
  inBlocks: Int16Array,
  inOffset: number,
  quantZigzag: Uint16Array,
  outSamples: Uint8Array,
  dctBuf: Float64Array,
  spatialBuf: Float64Array,
  scratchBuf: Float64Array,
): void {
  for (let k = 0; k < 64; k++) {
    const natIdx = ZIGZAG_TO_NATURAL[k]!;
    dctBuf[natIdx] = inBlocks[inOffset + k]! * quantZigzag[k]!;
  }
  inverseDct8x8(dctBuf, spatialBuf, scratchBuf);
  for (let i = 0; i < 64; i++) {
    const v = Math.round(spatialBuf[i]! + 128);
    outSamples[i] = v < 0 ? 0 : v > 255 ? 255 : v;
  }
}

/**
 * Full-range ITU-R BT.601 RGB -> YCbCr conversion for a single pixel.
 */
export function rgbToYCbCr(r: number, g: number, b: number): readonly [number, number, number] {
  const y = 0.299 * r + 0.587 * g + 0.114 * b;
  const cb = -0.168736 * r - 0.331264 * g + 0.5 * b + 128;
  const cr = 0.5 * r - 0.418688 * g - 0.081312 * b + 128;
  return [
    y < 0 ? 0 : y > 255 ? 255 : y,
    cb < 0 ? 0 : cb > 255 ? 255 : cb,
    cr < 0 ? 0 : cr > 255 ? 255 : cr,
  ];
}

/**
 * Full-range ITU-R BT.601 YCbCr -> RGB conversion (clamped integer `[0..255]`).
 */
export function ycbcrToRgb(y: number, cb: number, cr: number): readonly [number, number, number] {
  const cbShift = cb - 128;
  const crShift = cr - 128;
  const r = Math.round(y + 1.402 * crShift);
  const g = Math.round(y - 0.344136 * cbShift - 0.714136 * crShift);
  const b = Math.round(y + 1.772 * cbShift);
  return [
    r < 0 ? 0 : r > 255 ? 255 : r,
    g < 0 ? 0 : g > 255 ? 255 : g,
    b < 0 ? 0 : b > 255 ? 255 : b,
  ];
}

export interface YCbCrPlanes {
  readonly yPlane: Float64Array;
  readonly yWidth: number;
  readonly yHeight: number;
  readonly cbPlane: Float64Array;
  readonly crPlane: Float64Array;
  readonly chromaWidth: number;
  readonly chromaHeight: number;
}

/**
 * Convert non-premultiplied RGBA8 pixels (`width * height * 4`) to edge-replicated
 * BT.601 Y, Cb, Cr float planes padded to 8-pixel block boundaries for either
 * `4:4:4` or `4:2:0` chroma subsampling.
 *
 * Returns `null` if cancelled via `signal`.
 */
export function rgba8ToYCbCrPlanes(
  width: number,
  height: number,
  rgba: Uint8Array,
  subsampling: "4:4:4" | "4:2:0",
  signal?: AbortSignal,
): YCbCrPlanes | null {
  const yBlocksW = Math.ceil(width / 8);
  const yBlocksH = Math.ceil(height / 8);
  const yWidth = yBlocksW * 8;
  const yHeight = yBlocksH * 8;

  const yPlane = new Float64Array(yWidth * yHeight);

  if (subsampling === "4:4:4") {
    const cbPlane = new Float64Array(yWidth * yHeight);
    const crPlane = new Float64Array(yWidth * yHeight);

    for (let y = 0; y < yHeight; y++) {
      if ((y & 0x3f) === 0 && signal?.aborted) {
        return null;
      }
      const sy = y < height ? y : height - 1;
      const srcRow = sy * width * 4;
      const dstRow = y * yWidth;
      for (let x = 0; x < yWidth; x++) {
        const sx = x < width ? x : width - 1;
        const p = srcRow + sx * 4;
        const r = rgba[p]!;
        const g = rgba[p + 1]!;
        const b = rgba[p + 2]!;
        const yy = 0.299 * r + 0.587 * g + 0.114 * b;
        const cb = -0.168736 * r - 0.331264 * g + 0.5 * b + 128;
        const cr = 0.5 * r - 0.418688 * g - 0.081312 * b + 128;
        const dst = dstRow + x;
        yPlane[dst] = yy < 0 ? 0 : yy > 255 ? 255 : yy;
        cbPlane[dst] = cb < 0 ? 0 : cb > 255 ? 255 : cb;
        crPlane[dst] = cr < 0 ? 0 : cr > 255 ? 255 : cr;
      }
    }

    return {
      yPlane,
      yWidth,
      yHeight,
      cbPlane,
      crPlane,
      chromaWidth: yWidth,
      chromaHeight: yHeight,
    };
  }

  // 4:2:0 subsampling: chroma component spans ceil(width / 2) x ceil(height / 2), padded to 8x8 blocks.
  const chromaSamplesW = Math.ceil(width / 2);
  const chromaSamplesH = Math.ceil(height / 2);
  const chromaBlocksW = Math.ceil(chromaSamplesW / 8);
  const chromaBlocksH = Math.ceil(chromaSamplesH / 8);
  const chromaWidth = chromaBlocksW * 8;
  const chromaHeight = chromaBlocksH * 8;

  // Populate full-res Y plane (edge-replicated).
  for (let y = 0; y < yHeight; y++) {
    if ((y & 0x3f) === 0 && signal?.aborted) {
      return null;
    }
    const sy = y < height ? y : height - 1;
    const srcRow = sy * width * 4;
    const dstRow = y * yWidth;
    for (let x = 0; x < yWidth; x++) {
      const sx = x < width ? x : width - 1;
      const p = srcRow + sx * 4;
      const yy = 0.299 * rgba[p]! + 0.587 * rgba[p + 1]! + 0.114 * rgba[p + 2]!;
      yPlane[dstRow + x] = yy < 0 ? 0 : yy > 255 ? 255 : yy;
    }
  }

  // Populate 2x2 box-averaged Cb and Cr planes (edge-replicated).
  const cbPlane = new Float64Array(chromaWidth * chromaHeight);
  const crPlane = new Float64Array(chromaWidth * chromaHeight);

  for (let cy = 0; cy < chromaHeight; cy++) {
    if ((cy & 0x3f) === 0 && signal?.aborted) {
      return null;
    }
    const y0 = Math.min(cy * 2, height - 1);
    const y1 = Math.min(cy * 2 + 1, height - 1);
    const row0 = y0 * width * 4;
    const row1 = y1 * width * 4;
    const dstRow = cy * chromaWidth;

    for (let cx = 0; cx < chromaWidth; cx++) {
      const x0 = Math.min(cx * 2, width - 1);
      const x1 = Math.min(cx * 2 + 1, width - 1);

      const p00 = row0 + x0 * 4;
      const p01 = row0 + x1 * 4;
      const p10 = row1 + x0 * 4;
      const p11 = row1 + x1 * 4;

      const rAvg = (rgba[p00]! + rgba[p01]! + rgba[p10]! + rgba[p11]!) * 0.25;
      const gAvg = (rgba[p00 + 1]! + rgba[p01 + 1]! + rgba[p10 + 1]! + rgba[p11 + 1]!) * 0.25;
      const bAvg = (rgba[p00 + 2]! + rgba[p01 + 2]! + rgba[p10 + 2]! + rgba[p11 + 2]!) * 0.25;

      const cb = -0.168736 * rAvg - 0.331264 * gAvg + 0.5 * bAvg + 128;
      const cr = 0.5 * rAvg - 0.418688 * gAvg - 0.081312 * bAvg + 128;

      const dst = dstRow + cx;
      cbPlane[dst] = cb < 0 ? 0 : cb > 255 ? 255 : cb;
      crPlane[dst] = cr < 0 ? 0 : cr > 255 ? 255 : cr;
    }
  }

  return {
    yPlane,
    yWidth,
    yHeight,
    cbPlane,
    crPlane,
    chromaWidth,
    chromaHeight,
  };
}

/**
 * Losslessly apply EXIF orientation (`1..8`) to an RGBA8 pixel buffer, producing
 * canonical orientation `1` (top-left). Returns `null` if cancelled via `signal`.
 */
export function applyExifOrientationRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  orientation: number,
  signal?: AbortSignal,
): { readonly width: number; readonly height: number; readonly rgba: Uint8Array } | null {
  if (signal?.aborted) {
    return null;
  }
  if (orientation <= 1 || orientation > 8) {
    return { width, height, rgba: new Uint8Array(rgba) };
  }

  const swapDims = orientation >= 5 && orientation <= 8;
  const outWidth = swapDims ? height : width;
  const outHeight = swapDims ? width : height;
  const out = new Uint8Array(outWidth * outHeight * 4);
  const TILE = 32;
  let succeeded = false;

  try {
    switch (orientation) {
      case 2: {
        // Mirror horizontal
        for (let y = 0; y < height; y++) {
          if ((y & 0x3f) === 0 && signal?.aborted) return null;
          const srcRow = y * width * 4;
          const dstRow = y * outWidth * 4;
          for (let x = 0; x < width; x++) {
            const srcOff = srcRow + x * 4;
            const dstOff = dstRow + (width - 1 - x) * 4;
            out[dstOff] = rgba[srcOff]!;
            out[dstOff + 1] = rgba[srcOff + 1]!;
            out[dstOff + 2] = rgba[srcOff + 2]!;
            out[dstOff + 3] = rgba[srcOff + 3]!;
          }
        }
        break;
      }
      case 3: {
        // Rotate 180
        for (let y = 0; y < height; y++) {
          if ((y & 0x3f) === 0 && signal?.aborted) return null;
          const srcRow = y * width * 4;
          const dstRow = (height - 1 - y) * outWidth * 4;
          for (let x = 0; x < width; x++) {
            const srcOff = srcRow + x * 4;
            const dstOff = dstRow + (width - 1 - x) * 4;
            out[dstOff] = rgba[srcOff]!;
            out[dstOff + 1] = rgba[srcOff + 1]!;
            out[dstOff + 2] = rgba[srcOff + 2]!;
            out[dstOff + 3] = rgba[srcOff + 3]!;
          }
        }
        break;
      }
      case 4: {
        // Mirror vertical
        const rowStride = width * 4;
        for (let y = 0; y < height; y++) {
          if ((y & 0x3f) === 0 && signal?.aborted) return null;
          const srcStart = y * rowStride;
          out.set(rgba.subarray(srcStart, srcStart + rowStride), (height - 1 - y) * rowStride);
        }
        break;
      }
      case 5: {
        // Transpose (dx = y, dy = x)
        for (let ty = 0; ty < height; ty += TILE) {
          if (signal?.aborted) return null;
          const yEnd = Math.min(height, ty + TILE);
          for (let tx = 0; tx < width; tx += TILE) {
            const xEnd = Math.min(width, tx + TILE);
            for (let y = ty; y < yEnd; y++) {
              const srcRow = y * width * 4;
              for (let x = tx; x < xEnd; x++) {
                const srcOff = srcRow + x * 4;
                const dstOff = (x * outWidth + y) * 4;
                out[dstOff] = rgba[srcOff]!;
                out[dstOff + 1] = rgba[srcOff + 1]!;
                out[dstOff + 2] = rgba[srcOff + 2]!;
                out[dstOff + 3] = rgba[srcOff + 3]!;
              }
            }
          }
        }
        break;
      }
      case 6: {
        // Rotate 90 CW (dx = height - 1 - y, dy = x)
        for (let ty = 0; ty < height; ty += TILE) {
          if (signal?.aborted) return null;
          const yEnd = Math.min(height, ty + TILE);
          for (let tx = 0; tx < width; tx += TILE) {
            const xEnd = Math.min(width, tx + TILE);
            for (let y = ty; y < yEnd; y++) {
              const srcRow = y * width * 4;
              const dx = height - 1 - y;
              for (let x = tx; x < xEnd; x++) {
                const srcOff = srcRow + x * 4;
                const dstOff = (x * outWidth + dx) * 4;
                out[dstOff] = rgba[srcOff]!;
                out[dstOff + 1] = rgba[srcOff + 1]!;
                out[dstOff + 2] = rgba[srcOff + 2]!;
                out[dstOff + 3] = rgba[srcOff + 3]!;
              }
            }
          }
        }
        break;
      }
      case 7: {
        // Transverse (dx = height - 1 - y, dy = width - 1 - x)
        for (let ty = 0; ty < height; ty += TILE) {
          if (signal?.aborted) return null;
          const yEnd = Math.min(height, ty + TILE);
          for (let tx = 0; tx < width; tx += TILE) {
            const xEnd = Math.min(width, tx + TILE);
            for (let y = ty; y < yEnd; y++) {
              const srcRow = y * width * 4;
              const dx = height - 1 - y;
              for (let x = tx; x < xEnd; x++) {
                const srcOff = srcRow + x * 4;
                const dstOff = ((width - 1 - x) * outWidth + dx) * 4;
                out[dstOff] = rgba[srcOff]!;
                out[dstOff + 1] = rgba[srcOff + 1]!;
                out[dstOff + 2] = rgba[srcOff + 2]!;
                out[dstOff + 3] = rgba[srcOff + 3]!;
              }
            }
          }
        }
        break;
      }
      case 8: {
        // Rotate 270 CW / 90 CCW (dx = y, dy = width - 1 - x)
        for (let ty = 0; ty < height; ty += TILE) {
          if (signal?.aborted) return null;
          const yEnd = Math.min(height, ty + TILE);
          for (let tx = 0; tx < width; tx += TILE) {
            const xEnd = Math.min(width, tx + TILE);
            for (let y = ty; y < yEnd; y++) {
              const srcRow = y * width * 4;
              for (let x = tx; x < xEnd; x++) {
                const srcOff = srcRow + x * 4;
                const dstOff = ((width - 1 - x) * outWidth + y) * 4;
                out[dstOff] = rgba[srcOff]!;
                out[dstOff + 1] = rgba[srcOff + 1]!;
                out[dstOff + 2] = rgba[srcOff + 2]!;
                out[dstOff + 3] = rgba[srcOff + 3]!;
              }
            }
          }
        }
        break;
      }
    }

    succeeded = true;
    return { width: outWidth, height: outHeight, rgba: out };
  } finally {
    if (!succeeded) {
      out.fill(0);
    }
  }
}
