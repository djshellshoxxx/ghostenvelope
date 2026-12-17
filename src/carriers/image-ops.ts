/**
 * Pure-TypeScript bounded RGBA8 image transformations for GhostEnvelope v2.
 *
 * Security & resource invariants:
 * - Zero Canvas / DOM / network / storage dependencies (Tor Browser Safer compatible).
 * - Rejects SharedArrayBuffer-backed inputs fail-closed (`UNSUPPORTED_FORMAT`).
 * - Enforces explicit dimension (1..8192) and pixel-count (<= 16,000,000) ceilings.
 * - Deterministic EXIF orientation normalization (1..8), bounded crop, area-box
 *   downscaling (anti-aliasing), and center-aligned bilinear upscaling.
 * - Uses O(dstW) streaming row scratch (< 1 MiB even at 16 Mpx) and wipes
 *   intermediate/cancelled buffers in `finally`.
 */

import {
  APP_PNG_LIMITS,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import type { ImageCropRect, ImageTransformOptions } from "./types.js";

export const IMAGE_OPS_MAX_DIMENSION = APP_PNG_LIMITS.maxWidth; // 8,192
export const IMAGE_OPS_MAX_PIXELS = APP_PNG_LIMITS.maxPixels; // 16,000,000

const ABORT_CHECK_ROW_MASK = 63; // Cooperative AbortSignal check every 64 rows.
const WEIGHT_EPSILON = 1e-12;

export interface Rgba8Image {
  readonly width: number;
  readonly height: number;
  /** Non-premultiplied RGBA8 pixels (`width * height * 4` bytes). */
  readonly rgba: Uint8Array;
}

export interface ImageOpsLimits {
  readonly maxDimension?: number;
  readonly maxPixels?: number;
}

function resolveOpsLimits(limits?: ImageOpsLimits): {
  readonly maxDimension: number;
  readonly maxPixels: number;
} {
  const maxDimension = limits?.maxDimension ?? IMAGE_OPS_MAX_DIMENSION;
  const maxPixels = limits?.maxPixels ?? IMAGE_OPS_MAX_PIXELS;
  if (
    !Number.isSafeInteger(maxDimension) ||
    maxDimension < 1 ||
    maxDimension > IMAGE_OPS_MAX_DIMENSION
  ) {
    throw new RangeError("invalid maxDimension limit");
  }
  if (!Number.isSafeInteger(maxPixels) || maxPixels < 1 || maxPixels > IMAGE_OPS_MAX_PIXELS) {
    throw new RangeError("invalid maxPixels limit");
  }
  return { maxDimension, maxPixels };
}

function validateRgba8Buffer(
  width: number,
  height: number,
  rgba: Uint8Array,
  maxDimension: number,
  maxPixels: number,
): Result<Uint8Array> {
  if (!isUint8Array(rgba)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "RGBA buffer is not a Uint8Array.");
  }
  if (isSharedBuffer(rgba)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }
  if (!Number.isSafeInteger(width) || width < 1 || !Number.isSafeInteger(height) || height < 1) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "Image dimensions must be positive safe integers.",
    );
  }
  if (width > maxDimension || height > maxDimension) {
    return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Image dimension exceeds allowed limit.");
  }
  if (BigInt(width) * BigInt(height) > BigInt(maxPixels)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "Image pixel count exceeds allowed limit.");
  }
  const expectedBytes = width * height * 4;
  if (rgba.length !== expectedBytes) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_BUFFER",
      "RGBA buffer length does not match image dimensions.",
    );
  }
  const raw: ArrayBufferView = rgba;
  const pixels =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  return ok(pixels);
}

function clampByte(value: number): number {
  const r = Math.round(value);
  if (r <= 0) return 0;
  if (r >= 255) return 255;
  return r;
}

const ORIENT_TILE_SIZE = 32;

/**
 * Losslessly rotate/flip non-premultiplied RGBA8 pixels according to EXIF
 * Orientation tag values `1..8` into canonical orientation `1` (top-left).
 * Always returns an owned output buffer without mutating `rgba`.
 */
export function applyExifOrientationRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  orientation: number,
  signal?: AbortSignal,
  limits?: ImageOpsLimits,
  deadlineMs?: number,
): Result<Rgba8Image> {
  const { maxDimension, maxPixels } = resolveOpsLimits(limits);
  if (signal?.aborted) {
    return err("CANCELLED", "TRANSFORM_CANCELLED", "Image orientation transform cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image orientation transform time limit exceeded.");
  }
  const bufRes = validateRgba8Buffer(width, height, rgba, maxDimension, maxPixels);
  if (!bufRes.ok) return bufRes;
  const src = bufRes.value;

  if (!Number.isSafeInteger(orientation) || orientation < 1 || orientation > 8) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_EXIF_ORIENTATION",
      "EXIF orientation must be an integer between 1 and 8.",
    );
  }

  if (orientation === 1) {
    return ok({ width, height, rgba: src.slice() });
  }

  const swapDims = orientation >= 5;
  const outWidth = swapDims ? height : width;
  const outHeight = swapDims ? width : height;
  const out = new Uint8Array(outWidth * outHeight * 4);
  let succeeded = false;

  const checkStopped = (): Result<Rgba8Image> | undefined => {
    if (signal?.aborted) {
      return err("CANCELLED", "TRANSFORM_CANCELLED", "Image orientation transform cancelled.");
    }
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image orientation transform time limit exceeded.");
    }
    return undefined;
  };

  try {
    switch (orientation) {
      case 2: {
        // Flip horizontal (Top-Right)
        for (let sy = 0; sy < height; sy++) {
          if ((sy & ABORT_CHECK_ROW_MASK) === 0) {
            const stopped = checkStopped();
            if (stopped) return stopped;
          }
          const srcRowOff = sy * width * 4;
          const dstRowEnd = (sy * width + (width - 1)) * 4;
          for (let sx = 0; sx < width; sx++) {
            const sOff = srcRowOff + sx * 4;
            const dOff = dstRowEnd - sx * 4;
            out[dOff] = src[sOff]!;
            out[dOff + 1] = src[sOff + 1]!;
            out[dOff + 2] = src[sOff + 2]!;
            out[dOff + 3] = src[sOff + 3]!;
          }
        }
        break;
      }
      case 3: {
        // Rotate 180 deg (Bottom-Right)
        for (let sy = 0; sy < height; sy++) {
          if ((sy & ABORT_CHECK_ROW_MASK) === 0) {
            const stopped = checkStopped();
            if (stopped) return stopped;
          }
          const srcRowOff = sy * width * 4;
          const dstRowEnd = ((height - 1 - sy) * width + (width - 1)) * 4;
          for (let sx = 0; sx < width; sx++) {
            const sOff = srcRowOff + sx * 4;
            const dOff = dstRowEnd - sx * 4;
            out[dOff] = src[sOff]!;
            out[dOff + 1] = src[sOff + 1]!;
            out[dOff + 2] = src[sOff + 2]!;
            out[dOff + 3] = src[sOff + 3]!;
          }
        }
        break;
      }
      case 4: {
        // Flip vertical (Bottom-Left): row-level memcpy
        const rowBytes = width * 4;
        for (let sy = 0; sy < height; sy++) {
          if ((sy & ABORT_CHECK_ROW_MASK) === 0) {
            const stopped = checkStopped();
            if (stopped) return stopped;
          }
          const srcOff = sy * rowBytes;
          const dstOff = (height - 1 - sy) * rowBytes;
          out.set(src.subarray(srcOff, srcOff + rowBytes), dstOff);
        }
        break;
      }
      case 5: {
        // Transpose (Left-Top): 32x32 tiled for L1 cache locality
        for (let by = 0; by < height; by += ORIENT_TILE_SIZE) {
          const stopped = checkStopped();
          if (stopped) return stopped;
          const yEnd = Math.min(by + ORIENT_TILE_SIZE, height);
          for (let bx = 0; bx < width; bx += ORIENT_TILE_SIZE) {
            const xEnd = Math.min(bx + ORIENT_TILE_SIZE, width);
            for (let sy = by; sy < yEnd; sy++) {
              const srcRow = sy * width;
              for (let sx = bx; sx < xEnd; sx++) {
                const sOff = (srcRow + sx) * 4;
                const dOff = (sx * outWidth + sy) * 4;
                out[dOff] = src[sOff]!;
                out[dOff + 1] = src[sOff + 1]!;
                out[dOff + 2] = src[sOff + 2]!;
                out[dOff + 3] = src[sOff + 3]!;
              }
            }
          }
        }
        break;
      }
      case 6: {
        // Rotate 90 deg CW (Right-Top): 32x32 tiled
        for (let by = 0; by < height; by += ORIENT_TILE_SIZE) {
          const stopped = checkStopped();
          if (stopped) return stopped;
          const yEnd = Math.min(by + ORIENT_TILE_SIZE, height);
          for (let bx = 0; bx < width; bx += ORIENT_TILE_SIZE) {
            const xEnd = Math.min(bx + ORIENT_TILE_SIZE, width);
            for (let sy = by; sy < yEnd; sy++) {
              const srcRow = sy * width;
              const dx = height - 1 - sy;
              for (let sx = bx; sx < xEnd; sx++) {
                const sOff = (srcRow + sx) * 4;
                const dOff = (sx * outWidth + dx) * 4;
                out[dOff] = src[sOff]!;
                out[dOff + 1] = src[sOff + 1]!;
                out[dOff + 2] = src[sOff + 2]!;
                out[dOff + 3] = src[sOff + 3]!;
              }
            }
          }
        }
        break;
      }
      case 7: {
        // Transverse (Right-Bottom): 32x32 tiled
        for (let by = 0; by < height; by += ORIENT_TILE_SIZE) {
          const stopped = checkStopped();
          if (stopped) return stopped;
          const yEnd = Math.min(by + ORIENT_TILE_SIZE, height);
          for (let bx = 0; bx < width; bx += ORIENT_TILE_SIZE) {
            const xEnd = Math.min(bx + ORIENT_TILE_SIZE, width);
            for (let sy = by; sy < yEnd; sy++) {
              const srcRow = sy * width;
              const dx = height - 1 - sy;
              for (let sx = bx; sx < xEnd; sx++) {
                const sOff = (srcRow + sx) * 4;
                const dOff = ((width - 1 - sx) * outWidth + dx) * 4;
                out[dOff] = src[sOff]!;
                out[dOff + 1] = src[sOff + 1]!;
                out[dOff + 2] = src[sOff + 2]!;
                out[dOff + 3] = src[sOff + 3]!;
              }
            }
          }
        }
        break;
      }
      default: {
        // 8: Rotate 270 deg CW / 90 deg CCW (Left-Bottom): 32x32 tiled
        for (let by = 0; by < height; by += ORIENT_TILE_SIZE) {
          const stopped = checkStopped();
          if (stopped) return stopped;
          const yEnd = Math.min(by + ORIENT_TILE_SIZE, height);
          for (let bx = 0; bx < width; bx += ORIENT_TILE_SIZE) {
            const xEnd = Math.min(bx + ORIENT_TILE_SIZE, width);
            for (let sy = by; sy < yEnd; sy++) {
              const srcRow = sy * width;
              for (let sx = bx; sx < xEnd; sx++) {
                const sOff = (srcRow + sx) * 4;
                const dOff = ((width - 1 - sx) * outWidth + sy) * 4;
                out[dOff] = src[sOff]!;
                out[dOff + 1] = src[sOff + 1]!;
                out[dOff + 2] = src[sOff + 2]!;
                out[dOff + 3] = src[sOff + 3]!;
              }
            }
          }
        }
        break;
      }
    }
    succeeded = true;
    return ok({ width: outWidth, height: outHeight, rgba: out });
  } finally {
    if (!succeeded) {
      wipeBytes(out);
    }
  }
}

/**
 * Extract a strictly bounded rectangular sub-region from non-premultiplied RGBA8 pixels.
 */
export function cropRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  crop: ImageCropRect,
  signal?: AbortSignal,
  limits?: ImageOpsLimits,
  deadlineMs?: number,
): Result<Rgba8Image> {
  const { maxDimension, maxPixels } = resolveOpsLimits(limits);
  if (signal?.aborted) {
    return err("CANCELLED", "TRANSFORM_CANCELLED", "Image crop cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image crop time limit exceeded.");
  }
  const bufRes = validateRgba8Buffer(width, height, rgba, maxDimension, maxPixels);
  if (!bufRes.ok) return bufRes;
  const src = bufRes.value;

  if (crop === null || typeof crop !== "object") {
    return err("MALFORMED_CARRIER", "INVALID_CROP_BOUNDS", "Crop rectangle must be an object.");
  }
  const { x, y, width: cropW, height: cropH } = crop;
  if (
    !Number.isSafeInteger(x) ||
    !Number.isSafeInteger(y) ||
    !Number.isSafeInteger(cropW) ||
    !Number.isSafeInteger(cropH) ||
    x < 0 ||
    y < 0 ||
    cropW < 1 ||
    cropH < 1 ||
    x + cropW > width ||
    y + cropH > height
  ) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_CROP_BOUNDS",
      "Crop rectangle is outside image bounds.",
    );
  }
  if (cropW > maxDimension || cropH > maxDimension) {
    return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Crop dimension exceeds allowed limit.");
  }
  if (BigInt(cropW) * BigInt(cropH) > BigInt(maxPixels)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "Crop pixel count exceeds allowed limit.");
  }

  const out = new Uint8Array(cropW * cropH * 4);
  const srcRowStride = width * 4;
  const dstRowStride = cropW * 4;
  const xByteOffset = x * 4;
  let succeeded = false;

  try {
    for (let row = 0; row < cropH; row++) {
      if ((row & ABORT_CHECK_ROW_MASK) === 0) {
        if (signal?.aborted) {
          return err("CANCELLED", "TRANSFORM_CANCELLED", "Image crop cancelled.");
        }
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image crop time limit exceeded.");
        }
      }
      const srcStart = (y + row) * srcRowStride + xByteOffset;
      out.set(src.subarray(srcStart, srcStart + dstRowStride), row * dstRowStride);
    }
    succeeded = true;
    return ok({ width: cropW, height: cropH, rgba: out });
  } finally {
    if (!succeeded) {
      wipeBytes(out);
    }
  }
}

/**
 * Resolve bounded output dimensions from optional targetWidth/targetHeight and
 * aspect-ratio lock (`preserveAspectRatio !== false` by default).
 */
export function resolveTargetDimensions(
  srcWidth: number,
  srcHeight: number,
  targetWidth?: number,
  targetHeight?: number,
  preserveAspectRatio = true,
  limits?: ImageOpsLimits,
): Result<{ readonly width: number; readonly height: number }> {
  const { maxDimension, maxPixels } = resolveOpsLimits(limits);
  if (
    !Number.isSafeInteger(srcWidth) ||
    srcWidth < 1 ||
    !Number.isSafeInteger(srcHeight) ||
    srcHeight < 1
  ) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "Source dimensions must be positive safe integers.",
    );
  }

  if (targetWidth !== undefined) {
    if (!Number.isSafeInteger(targetWidth) || targetWidth < 1) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_DIMENSIONS",
        "Target width must be a positive safe integer.",
      );
    }
    if (targetWidth > maxDimension) {
      return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Target width exceeds allowed limit.");
    }
  }
  if (targetHeight !== undefined) {
    if (!Number.isSafeInteger(targetHeight) || targetHeight < 1) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_DIMENSIONS",
        "Target height must be a positive safe integer.",
      );
    }
    if (targetHeight > maxDimension) {
      return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Target height exceeds allowed limit.");
    }
  }

  let outWidth: number;
  let outHeight: number;

  if (targetWidth === undefined && targetHeight === undefined) {
    outWidth = srcWidth;
    outHeight = srcHeight;
  } else if (targetWidth !== undefined && targetHeight === undefined) {
    outWidth = targetWidth;
    outHeight = preserveAspectRatio
      ? Math.max(1, Math.round((srcHeight * targetWidth) / srcWidth))
      : srcHeight;
  } else if (targetWidth === undefined && targetHeight !== undefined) {
    outHeight = targetHeight;
    outWidth = preserveAspectRatio
      ? Math.max(1, Math.round((srcWidth * targetHeight) / srcHeight))
      : srcWidth;
  } else {
    const tw = targetWidth!;
    const th = targetHeight!;
    if (!preserveAspectRatio) {
      outWidth = tw;
      outHeight = th;
    } else {
      const scale = Math.min(tw / srcWidth, th / srcHeight);
      outWidth = Math.max(1, Math.min(tw, Math.round(srcWidth * scale)));
      outHeight = Math.max(1, Math.min(th, Math.round(srcHeight * scale)));
    }
  }

  if (outWidth > maxDimension || outHeight > maxDimension) {
    return err(
      "RESOURCE_LIMIT",
      "DIMENSION_TOO_LARGE",
      "Resolved target dimension exceeds allowed limit.",
    );
  }
  if (BigInt(outWidth) * BigInt(outHeight) > BigInt(maxPixels)) {
    return err(
      "RESOURCE_LIMIT",
      "TOO_MANY_PIXELS",
      "Resolved target pixel count exceeds 16,000,000 pixel limit.",
    );
  }

  return ok({ width: outWidth, height: outHeight });
}

interface BilinearPlan {
  readonly x0: Int32Array;
  readonly x1: Int32Array;
  readonly fx: Float64Array;
}

function buildBilinearPlan(srcLen: number, dstLen: number): BilinearPlan {
  const x0 = new Int32Array(dstLen);
  const x1 = new Int32Array(dstLen);
  const fx = new Float64Array(dstLen);
  const maxIdx = srcLen - 1;
  for (let d = 0; d < dstLen; d++) {
    const raw = ((d + 0.5) * srcLen) / dstLen - 0.5;
    const clamped = raw <= 0 ? 0 : raw >= maxIdx ? maxIdx : raw;
    const i0 = Math.floor(clamped);
    const i1 = i0 < maxIdx ? i0 + 1 : maxIdx;
    x0[d] = i0;
    x1[d] = i1;
    fx[d] = clamped - i0;
  }
  return { x0, x1, fx };
}

interface AreaBoxSpan {
  readonly start: Int32Array;
  readonly end: Int32Array;
  readonly lo: Float64Array;
  readonly hi: Float64Array;
}

function buildAreaBoxPlan(srcLen: number, dstLen: number): AreaBoxSpan {
  const start = new Int32Array(dstLen);
  const end = new Int32Array(dstLen);
  const lo = new Float64Array(dstLen);
  const hi = new Float64Array(dstLen);
  const maxIdx = srcLen - 1;
  for (let d = 0; d < dstLen; d++) {
    const a = (d * srcLen) / dstLen;
    const b = ((d + 1) * srcLen) / dstLen;
    const iStart = Math.max(0, Math.min(maxIdx, Math.floor(a)));
    const iEnd = Math.max(iStart, Math.min(maxIdx, Math.ceil(b) - 1));
    start[d] = iStart;
    end[d] = iEnd;
    lo[d] = a;
    hi[d] = b;
  }
  return { start, end, lo, hi };
}

/**
 * Deterministic pure-TS RGBA8 resizer:
 * - Area-box averaging along any downscaled axis (anti-aliased, energy-preserving).
 * - Center-aligned bilinear interpolation along any upscaled axis.
 * - Uses alpha-weighted RGB accumulation when transparency is present to avoid
 *   dark edge halos, and a 2-row Float64 streaming cache (< 1 MiB scratch).
 */
export function resizeRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  targetWidth: number,
  targetHeight: number,
  signal?: AbortSignal,
  limits?: ImageOpsLimits,
  deadlineMs?: number,
): Result<Rgba8Image> {
  const { maxDimension, maxPixels } = resolveOpsLimits(limits);
  if (signal?.aborted) {
    return err("CANCELLED", "TRANSFORM_CANCELLED", "Image resize cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image resize time limit exceeded.");
  }
  const bufRes = validateRgba8Buffer(width, height, rgba, maxDimension, maxPixels);
  if (!bufRes.ok) return bufRes;
  const src = bufRes.value;

  const dimRes = resolveTargetDimensions(
    width,
    height,
    targetWidth,
    targetHeight,
    false,
    { maxDimension, maxPixels },
  );
  if (!dimRes.ok) return dimRes;
  const dstW = dimRes.value.width;
  const dstH = dimRes.value.height;

  if (dstW === width && dstH === height) {
    return ok({ width: dstW, height: dstH, rgba: src.slice() });
  }

  let allOpaque = true;
  for (let i = 3; i < src.length; i += 4) {
    if (src[i] !== 255) {
      allOpaque = false;
      break;
    }
  }

  const channels = allOpaque ? 3 : 4;
  const downX = dstW < width;
  const downY = dstH < height;
  const xBox = downX ? buildAreaBoxPlan(width, dstW) : null;
  const xLin = !downX && dstW !== width ? buildBilinearPlan(width, dstW) : null;
  const yBox = downY ? buildAreaBoxPlan(height, dstH) : null;
  const yLin = !downY && dstH !== height ? buildBilinearPlan(height, dstH) : null;

  const out = new Uint8Array(dstW * dstH * 4);
  const accRow = new Float64Array(dstW * channels);
  const cacheBuf0 = new Float64Array(dstW * channels);
  const cacheBuf1 = new Float64Array(dstW * channels);
  let cacheSy0 = -1;
  let cacheSy1 = -1;
  let cacheTurn = 0;
  let succeeded = false;

  const resampleRowX = (sy: number, target: Float64Array): void => {
    const srcRow = sy * width * 4;
    if (dstW === width) {
      if (allOpaque) {
        for (let x = 0; x < dstW; x++) {
          const s = srcRow + x * 4;
          const d = x * 3;
          target[d] = src[s]!;
          target[d + 1] = src[s + 1]!;
          target[d + 2] = src[s + 2]!;
        }
      } else {
        for (let x = 0; x < dstW; x++) {
          const s = srcRow + x * 4;
          const d = x * 4;
          const a = src[s + 3]!;
          target[d] = src[s]! * a;
          target[d + 1] = src[s + 1]! * a;
          target[d + 2] = src[s + 2]! * a;
          target[d + 3] = a;
        }
      }
      return;
    }

    if (xBox !== null) {
      const { start, end, lo, hi } = xBox;
      if (allOpaque) {
        for (let dx = 0; dx < dstW; dx++) {
          const sx0 = start[dx]!;
          const sx1 = end[dx]!;
          const xLo = lo[dx]!;
          const xHi = hi[dx]!;
          const d = dx * 3;
          if (sx0 === sx1) {
            const s = srcRow + sx0 * 4;
            target[d] = src[s]!;
            target[d + 1] = src[s + 1]!;
            target[d + 2] = src[s + 2]!;
            continue;
          }
          let sr = 0;
          let sg = 0;
          let sb = 0;
          let sw = 0;
          // Left boundary pixel
          const w0 = Math.min(sx0 + 1, xHi) - Math.max(sx0, xLo);
          if (w0 > WEIGHT_EPSILON) {
            const s0 = srcRow + sx0 * 4;
            sr += src[s0]! * w0;
            sg += src[s0 + 1]! * w0;
            sb += src[s0 + 2]! * w0;
            sw += w0;
          }
          // Strict interior pixels: exact weight === 1.0 (no Math.min/Math.max/multiply)
          const interiorCount = sx1 - sx0 - 1;
          if (interiorCount > 0) {
            let s = srcRow + (sx0 + 1) * 4;
            const sEnd = srcRow + sx1 * 4;
            for (; s < sEnd; s += 4) {
              sr += src[s]!;
              sg += src[s + 1]!;
              sb += src[s + 2]!;
            }
            sw += interiorCount;
          }
          // Right boundary pixel
          const w1 = Math.min(sx1 + 1, xHi) - Math.max(sx1, xLo);
          if (w1 > WEIGHT_EPSILON) {
            const s1 = srcRow + sx1 * 4;
            sr += src[s1]! * w1;
            sg += src[s1 + 1]! * w1;
            sb += src[s1 + 2]! * w1;
            sw += w1;
          }
          const inv = sw > 0 ? 1 / sw : 0;
          target[d] = sr * inv;
          target[d + 1] = sg * inv;
          target[d + 2] = sb * inv;
        }
      } else {
        for (let dx = 0; dx < dstW; dx++) {
          const sx0 = start[dx]!;
          const sx1 = end[dx]!;
          const xLo = lo[dx]!;
          const xHi = hi[dx]!;
          const d = dx * 4;
          if (sx0 === sx1) {
            const s = srcRow + sx0 * 4;
            const a = src[s + 3]!;
            target[d] = src[s]! * a;
            target[d + 1] = src[s + 1]! * a;
            target[d + 2] = src[s + 2]! * a;
            target[d + 3] = a;
            continue;
          }
          let sra = 0;
          let sga = 0;
          let sba = 0;
          let sa = 0;
          let sw = 0;
          const w0 = Math.min(sx0 + 1, xHi) - Math.max(sx0, xLo);
          if (w0 > WEIGHT_EPSILON) {
            const s0 = srcRow + sx0 * 4;
            const wa = w0 * src[s0 + 3]!;
            sra += src[s0]! * wa;
            sga += src[s0 + 1]! * wa;
            sba += src[s0 + 2]! * wa;
            sa += wa;
            sw += w0;
          }
          // Strict interior pixels: exact weight === 1.0
          const interiorCount = sx1 - sx0 - 1;
          if (interiorCount > 0) {
            let s = srcRow + (sx0 + 1) * 4;
            const sEnd = srcRow + sx1 * 4;
            for (; s < sEnd; s += 4) {
              const a = src[s + 3]!;
              sra += src[s]! * a;
              sga += src[s + 1]! * a;
              sba += src[s + 2]! * a;
              sa += a;
            }
            sw += interiorCount;
          }
          const w1 = Math.min(sx1 + 1, xHi) - Math.max(sx1, xLo);
          if (w1 > WEIGHT_EPSILON) {
            const s1 = srcRow + sx1 * 4;
            const wa = w1 * src[s1 + 3]!;
            sra += src[s1]! * wa;
            sga += src[s1 + 1]! * wa;
            sba += src[s1 + 2]! * wa;
            sa += wa;
            sw += w1;
          }
          const inv = sw > 0 ? 1 / sw : 0;
          target[d] = sra * inv;
          target[d + 1] = sga * inv;
          target[d + 2] = sba * inv;
          target[d + 3] = sa * inv;
        }
      }
      return;
    }

    // Horizontal bilinear upscale (xLin !== null)
    const { x0, x1, fx } = xLin!;
    if (allOpaque) {
      for (let dx = 0; dx < dstW; dx++) {
        const s0 = srcRow + x0[dx]! * 4;
        const s1 = srcRow + x1[dx]! * 4;
        const f = fx[dx]!;
        const mf = 1 - f;
        const d = dx * 3;
        target[d] = src[s0]! * mf + src[s1]! * f;
        target[d + 1] = src[s0 + 1]! * mf + src[s1 + 1]! * f;
        target[d + 2] = src[s0 + 2]! * mf + src[s1 + 2]! * f;
      }
    } else {
      for (let dx = 0; dx < dstW; dx++) {
        const s0 = srcRow + x0[dx]! * 4;
        const s1 = srcRow + x1[dx]! * 4;
        const f = fx[dx]!;
        const mf = 1 - f;
        const a0 = src[s0 + 3]!;
        const a1 = src[s1 + 3]!;
        const w0 = mf * a0;
        const w1 = f * a1;
        const d = dx * 4;
        target[d] = src[s0]! * w0 + src[s1]! * w1;
        target[d + 1] = src[s0 + 1]! * w0 + src[s1 + 1]! * w1;
        target[d + 2] = src[s0 + 2]! * w0 + src[s1 + 2]! * w1;
        target[d + 3] = w0 + w1;
      }
    }
  };

  const getHorizontalRow = (sy: number): Float64Array => {
    if (cacheSy0 === sy) return cacheBuf0;
    if (cacheSy1 === sy) return cacheBuf1;
    if (cacheTurn === 0) {
      cacheTurn = 1;
      cacheSy0 = sy;
      resampleRowX(sy, cacheBuf0);
      return cacheBuf0;
    }
    cacheTurn = 0;
    cacheSy1 = sy;
    resampleRowX(sy, cacheBuf1);
    return cacheBuf1;
  };

  const flushOutputRow = (dy: number, rowData: Float64Array, scale: number): void => {
    const dstRow = dy * dstW * 4;
    if (allOpaque) {
      for (let dx = 0; dx < dstW; dx++) {
        const s = dx * 3;
        const d = dstRow + dx * 4;
        out[d] = clampByte(rowData[s]! * scale);
        out[d + 1] = clampByte(rowData[s + 1]! * scale);
        out[d + 2] = clampByte(rowData[s + 2]! * scale);
        out[d + 3] = 255;
      }
    } else {
      for (let dx = 0; dx < dstW; dx++) {
        const s = dx * 4;
        const d = dstRow + dx * 4;
        const alphaF = rowData[s + 3]! * scale;
        const alphaByte = clampByte(alphaF);
        if (alphaByte === 0 || alphaF <= WEIGHT_EPSILON) {
          out[d] = 0;
          out[d + 1] = 0;
          out[d + 2] = 0;
          out[d + 3] = 0;
        } else {
          const invA = scale / alphaF;
          out[d] = clampByte(rowData[s]! * invA);
          out[d + 1] = clampByte(rowData[s + 1]! * invA);
          out[d + 2] = clampByte(rowData[s + 2]! * invA);
          out[d + 3] = alphaByte;
        }
      }
    }
  };

  try {
    const rowLen = dstW * channels;
    for (let dy = 0; dy < dstH; dy++) {
      if ((dy & ABORT_CHECK_ROW_MASK) === 0) {
        if (signal?.aborted) {
          return err("CANCELLED", "TRANSFORM_CANCELLED", "Image resize cancelled.");
        }
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image resize time limit exceeded.");
        }
      }

      if (dstH === height) {
        const row = getHorizontalRow(dy);
        flushOutputRow(dy, row, 1);
      } else if (yBox !== null) {
        const sy0 = yBox.start[dy]!;
        const sy1 = yBox.end[dy]!;
        const yLo = yBox.lo[dy]!;
        const yHi = yBox.hi[dy]!;
        if (sy0 === sy1) {
          const row = getHorizontalRow(sy0);
          flushOutputRow(dy, row, 1);
        } else {
          accRow.fill(0);
          let totalWy = 0;
          // Top boundary row
          const wy0 = Math.min(sy0 + 1, yHi) - Math.max(sy0, yLo);
          if (wy0 > WEIGHT_EPSILON) {
            const row = getHorizontalRow(sy0);
            for (let i = 0; i < rowLen; i++) {
              accRow[i] = accRow[i]! + row[i]! * wy0;
            }
            totalWy += wy0;
          }
          // Strict interior rows: exact weight === 1.0 (no weight multiply)
          for (let sy = sy0 + 1; sy < sy1; sy++) {
            const row = getHorizontalRow(sy);
            for (let i = 0; i < rowLen; i++) {
              accRow[i] = accRow[i]! + row[i]!;
            }
            totalWy += 1;
          }
          // Bottom boundary row
          const wy1 = Math.min(sy1 + 1, yHi) - Math.max(sy1, yLo);
          if (wy1 > WEIGHT_EPSILON) {
            const row = getHorizontalRow(sy1);
            for (let i = 0; i < rowLen; i++) {
              accRow[i] = accRow[i]! + row[i]! * wy1;
            }
            totalWy += wy1;
          }
          flushOutputRow(dy, accRow, totalWy > 0 ? 1 / totalWy : 0);
        }
      } else {
        // Vertical bilinear upscale (yLin !== null)
        const sy0 = yLin!.x0[dy]!;
        const sy1 = yLin!.x1[dy]!;
        const fy = yLin!.fx[dy]!;
        if (sy0 === sy1 || fy <= WEIGHT_EPSILON) {
          const row = getHorizontalRow(sy0);
          flushOutputRow(dy, row, 1);
        } else {
          const r0 = getHorizontalRow(sy0);
          const r1 = getHorizontalRow(sy1);
          const mfy = 1 - fy;
          for (let i = 0; i < rowLen; i++) {
            accRow[i] = r0[i]! * mfy + r1[i]! * fy;
          }
          flushOutputRow(dy, accRow, 1);
        }
      }
    }

    succeeded = true;
    return ok({ width: dstW, height: dstH, rgba: out });
  } finally {
    accRow.fill(0);
    cacheBuf0.fill(0);
    cacheBuf1.fill(0);
    if (!succeeded) {
      wipeBytes(out);
    }
  }
}

/**
 * Unified pre-embed RGBA8 image transformation pipeline:
 * 1. EXIF orientation normalization (1..8 -> 1) when enabled (default true).
 * 2. Bounded rectangular crop (if specified).
 * 3. Bounded deterministic resize with optional aspect-ratio lock (default true).
 *
 * Always returns a freshly owned `Rgba8Image` and wipes all intermediate buffers.
 */
export function transformRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  options?: ImageTransformOptions,
  exifOrientation?: number,
  signal?: AbortSignal,
  limits?: ImageOpsLimits,
  deadlineMs?: number,
): Result<Rgba8Image> {
  const { maxDimension, maxPixels } = resolveOpsLimits(limits);
  if (signal?.aborted) {
    return err("CANCELLED", "TRANSFORM_CANCELLED", "Image transform cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "TRANSFORM_TIMEOUT", "Image transform time limit exceeded.");
  }
  const bufRes = validateRgba8Buffer(width, height, rgba, maxDimension, maxPixels);
  if (!bufRes.ok) return bufRes;

  if (options !== undefined && (options === null || typeof options !== "object")) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_TRANSFORM_OPTIONS",
      "Image transform options must be an object.",
    );
  }

  let curW = width;
  let curH = height;
  let curRgba = bufRes.value;
  let ownsCur = false;

  try {
    // Step 1: EXIF orientation normalization (default enabled when orientation is provided).
    const applyOrientation = options?.applyExifOrientation !== false;
    if (applyOrientation && exifOrientation !== undefined) {
      if (!Number.isSafeInteger(exifOrientation) || exifOrientation < 1 || exifOrientation > 8) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_EXIF_ORIENTATION",
          "EXIF orientation must be an integer between 1 and 8.",
        );
      }
      if (exifOrientation !== 1) {
        const rotRes = applyExifOrientationRgba8(
          curW,
          curH,
          curRgba,
          exifOrientation,
          signal,
          { maxDimension, maxPixels },
          deadlineMs,
        );
        if (!rotRes.ok) return rotRes;
        curW = rotRes.value.width;
        curH = rotRes.value.height;
        curRgba = rotRes.value.rgba;
        ownsCur = true;
      }
    }

    // Step 2: Bounded crop.
    if (options?.crop !== undefined) {
      const cropRes = cropRgba8(
        curW,
        curH,
        curRgba,
        options.crop,
        signal,
        { maxDimension, maxPixels },
        deadlineMs,
      );
      if (ownsCur) wipeBytes(curRgba);
      ownsCur = false;
      if (!cropRes.ok) return cropRes;
      curW = cropRes.value.width;
      curH = cropRes.value.height;
      curRgba = cropRes.value.rgba;
      ownsCur = true;
    }

    // Step 3: Bounded resize.
    if (options?.targetWidth !== undefined || options?.targetHeight !== undefined) {
      const preserveAspect = options.preserveAspectRatio !== false;
      const dimRes = resolveTargetDimensions(
        curW,
        curH,
        options.targetWidth,
        options.targetHeight,
        preserveAspect,
        { maxDimension, maxPixels },
      );
      if (!dimRes.ok) {
        if (ownsCur) wipeBytes(curRgba);
        ownsCur = false;
        return dimRes;
      }
      if (dimRes.value.width !== curW || dimRes.value.height !== curH) {
        const resizeRes = resizeRgba8(
          curW,
          curH,
          curRgba,
          dimRes.value.width,
          dimRes.value.height,
          signal,
          { maxDimension, maxPixels },
          deadlineMs,
        );
        if (ownsCur) wipeBytes(curRgba);
        ownsCur = false;
        if (!resizeRes.ok) return resizeRes;
        curW = resizeRes.value.width;
        curH = resizeRes.value.height;
        curRgba = resizeRes.value.rgba;
        ownsCur = true;
      }
    }

    const finalRgba = ownsCur ? curRgba : curRgba.slice();
    ownsCur = false;
    return ok({ width: curW, height: curH, rgba: finalRgba });
  } finally {
    if (ownsCur) {
      wipeBytes(curRgba);
    }
  }
}
