import { describe, expect, it } from "vitest";
import {
  IMAGE_OPS_MAX_DIMENSION,
  IMAGE_OPS_MAX_PIXELS,
  applyExifOrientationRgba8,
  cropRgba8,
  resizeRgba8,
  resolveTargetDimensions,
  transformRgba8,
} from "../src/carriers/image-ops.js";
import { generateKeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealDeniableEnvelope, sealEnvelope } from "../src/envelope/index.js";
import {
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
  validatePngPreflight,
} from "../src/png/index.js";
import { crc32 } from "../src/shared/index.js";
import {
  embedEnvelopeInPng,
  embedEnvelopeInRgba8ToPng,
  extractEnvelopeFromPng,
} from "../src/stego/png-stego.js";

const encoder = new TextEncoder();

function makePixel(r: number, g: number, b: number, a = 255): [number, number, number, number] {
  return [r, g, b, a];
}

function getPixel(
  rgba: Uint8Array,
  width: number,
  x: number,
  y: number,
): [number, number, number, number] {
  const o = (y * width + x) * 4;
  return [rgba[o]!, rgba[o + 1]!, rgba[o + 2]!, rgba[o + 3]!];
}

function setPixel(
  rgba: Uint8Array,
  width: number,
  x: number,
  y: number,
  px: readonly [number, number, number, number],
): void {
  const o = (y * width + x) * 4;
  rgba[o] = px[0];
  rgba[o + 1] = px[1];
  rgba[o + 2] = px[2];
  rgba[o + 3] = px[3];
}

/** Asymmetric 3x2 image where every pixel has a unique RGBA tuple. */
function makeAsymmetric3x2(): {
  width: number;
  height: number;
  rgba: Uint8Array;
  A: [number, number, number, number];
  B: [number, number, number, number];
  C: [number, number, number, number];
  D: [number, number, number, number];
  E: [number, number, number, number];
  F: [number, number, number, number];
} {
  // Stored layout (width=3, height=2):
  // row 0: A B C
  // row 1: D E F
  const A = makePixel(10, 20, 30, 255);
  const B = makePixel(40, 50, 60, 200);
  const C = makePixel(70, 80, 90, 255);
  const D = makePixel(100, 110, 120, 128);
  const E = makePixel(130, 140, 150, 255);
  const F = makePixel(160, 170, 180, 0);
  const rgba = new Uint8Array(3 * 2 * 4);
  setPixel(rgba, 3, 0, 0, A);
  setPixel(rgba, 3, 1, 0, B);
  setPixel(rgba, 3, 2, 0, C);
  setPixel(rgba, 3, 0, 1, D);
  setPixel(rgba, 3, 1, 1, E);
  setPixel(rgba, 3, 2, 1, F);
  return { width: 3, height: 2, rgba, A, B, C, D, E, F };
}

function makePatternedRgba(width: number, height: number, seed = 42): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let state = (seed >>> 0) || 1;
  for (let i = 0; i < width * height; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const o = i * 4;
    rgba[o] = (state >>> 24) & 0xff;
    rgba[o + 1] = (state >>> 16) & 0xff;
    rgba[o + 2] = (state >>> 8) & 0xff;
    rgba[o + 3] = 255;
  }
  return rgba;
}

function parsePngChunks(png: Uint8Array): Array<{ type: string; data: Uint8Array; crcValid: boolean }> {
  const chunks: Array<{ type: string; data: Uint8Array; crcValid: boolean }> = [];
  let pos = 8;
  while (pos < png.length) {
    const len =
      ((png[pos]! << 24) | (png[pos + 1]! << 16) | (png[pos + 2]! << 8) | png[pos + 3]!) >>> 0;
    const type = String.fromCharCode(
      png[pos + 4]!,
      png[pos + 5]!,
      png[pos + 6]!,
      png[pos + 7]!,
    );
    const data = png.subarray(pos + 8, pos + 8 + len);
    const storedCrc =
      ((png[pos + 8 + len]! << 24) |
        (png[pos + 9 + len]! << 16) |
        (png[pos + 10 + len]! << 8) |
        png[pos + 11 + len]!) >>>
      0;
    const computedCrc = crc32(png, pos + 4, pos + 8 + len);
    chunks.push({ type, data, crcValid: storedCrc === computedCrc });
    pos += 12 + len;
  }
  return chunks;
}

describe("image-ops: EXIF orientation normalization (1..8)", () => {
  it("transforms all 8 EXIF orientations accurately on an asymmetric 3x2 RGBA8 image", () => {
    const { width, height, rgba, A, B, C, D, E, F } = makeAsymmetric3x2();
    const origCopy = rgba.slice();

    const expected: Record<
      number,
      { width: number; height: number; rows: Array<Array<[number, number, number, number]>> }
    > = {
      // 1: identity
      1: { width: 3, height: 2, rows: [[A, B, C], [D, E, F]] },
      // 2: flip horizontal
      2: { width: 3, height: 2, rows: [[C, B, A], [F, E, D]] },
      // 3: rotate 180
      3: { width: 3, height: 2, rows: [[F, E, D], [C, B, A]] },
      // 4: flip vertical
      4: { width: 3, height: 2, rows: [[D, E, F], [A, B, C]] },
      // 5: transpose (main diagonal)
      5: { width: 2, height: 3, rows: [[A, D], [B, E], [C, F]] },
      // 6: rotate 90 CW
      6: { width: 2, height: 3, rows: [[D, A], [E, B], [F, C]] },
      // 7: transverse (anti-diagonal)
      7: { width: 2, height: 3, rows: [[F, C], [E, B], [D, A]] },
      // 8: rotate 270 CW / 90 CCW
      8: { width: 2, height: 3, rows: [[C, F], [B, E], [A, D]] },
    };

    for (let ori = 1; ori <= 8; ori++) {
      const res = applyExifOrientationRgba8(width, height, rgba, ori);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;
      const exp = expected[ori]!;
      expect(res.value.width).toBe(exp.width);
      expect(res.value.height).toBe(exp.height);
      for (let y = 0; y < exp.height; y++) {
        for (let x = 0; x < exp.width; x++) {
          expect(getPixel(res.value.rgba, exp.width, x, y)).toEqual(exp.rows[y]![x]);
        }
      }
    }

    // Group-theory checks: {2,3,4,5,7} are involutions; 6 followed by 8 is identity.
    for (const invOri of [2, 3, 4, 5, 7]) {
      const r1 = applyExifOrientationRgba8(width, height, rgba, invOri);
      expect(r1.ok).toBe(true);
      if (!r1.ok) continue;
      const r2 = applyExifOrientationRgba8(r1.value.width, r1.value.height, r1.value.rgba, invOri);
      expect(r2.ok).toBe(true);
      if (!r2.ok) continue;
      expect(r2.value.width).toBe(width);
      expect(r2.value.height).toBe(height);
      expect(r2.value.rgba).toEqual(origCopy);
    }

    const r6 = applyExifOrientationRgba8(width, height, rgba, 6);
    expect(r6.ok).toBe(true);
    if (r6.ok) {
      const r68 = applyExifOrientationRgba8(r6.value.width, r6.value.height, r6.value.rgba, 8);
      expect(r68.ok).toBe(true);
      if (r68.ok) {
        expect(r68.value.width).toBe(width);
        expect(r68.value.height).toBe(height);
        expect(r68.value.rgba).toEqual(origCopy);
      }
    }

    // Source input must not be mutated.
    expect(rgba).toEqual(origCopy);
  });

  it("rejects out-of-range or non-integer EXIF orientations", () => {
    const { width, height, rgba } = makeAsymmetric3x2();
    for (const bad of [0, 9, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const res = applyExifOrientationRgba8(width, height, rgba, bad);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("MALFORMED_CARRIER");
    }
  });
});

describe("image-ops: bounded crop", () => {
  it("extracts exact sub-regions and enforces strict bounds", () => {
    const w = 6;
    const h = 5;
    const rgba = new Uint8Array(w * h * 4);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        setPixel(rgba, w, x, y, [x * 30, y * 40, (x + y) * 15, 255 - y * 20]);
      }
    }

    const cropped = cropRgba8(w, h, rgba, { x: 2, y: 1, width: 3, height: 2 });
    expect(cropped.ok).toBe(true);
    if (cropped.ok) {
      expect(cropped.value.width).toBe(3);
      expect(cropped.value.height).toBe(2);
      for (let cy = 0; cy < 2; cy++) {
        for (let cx = 0; cx < 3; cx++) {
          expect(getPixel(cropped.value.rgba, 3, cx, cy)).toEqual(
            getPixel(rgba, w, cx + 2, cy + 1),
          );
        }
      }
    }

    // 1x1 corner crop
    const corner = cropRgba8(w, h, rgba, { x: 5, y: 4, width: 1, height: 1 });
    expect(corner.ok).toBe(true);
    if (corner.ok) {
      expect(getPixel(corner.value.rgba, 1, 0, 0)).toEqual(getPixel(rgba, w, 5, 4));
    }

    // Invalid crop bounds
    const badCrops = [
      { x: -1, y: 0, width: 2, height: 2 },
      { x: 0, y: -1, width: 2, height: 2 },
      { x: 0, y: 0, width: 0, height: 2 },
      { x: 0, y: 0, width: 2, height: 0 },
      { x: 4, y: 0, width: 3, height: 2 }, // 4 + 3 = 7 > 6
      { x: 0, y: 4, width: 2, height: 2 }, // 4 + 2 = 6 > 5
      { x: 1.5, y: 0, width: 2, height: 2 },
      { x: 0, y: 0, width: 2, height: Number.NaN },
    ];
    for (const bad of badCrops) {
      const res = cropRgba8(w, h, rgba, bad);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("MALFORMED_CARRIER");
    }
  });
});

describe("image-ops: aspect-ratio lock & 16Mpx / 8192 limits", () => {
  it("resolves target dimensions with preserveAspectRatio true (default) and false", () => {
    // Only targetWidth set -> scales height proportionally
    const r1 = resolveTargetDimensions(1000, 500, 500, undefined, true);
    expect(r1).toEqual({ ok: true, value: { width: 500, height: 250 } });

    // Only targetWidth with preserveAspectRatio=false -> keeps original height
    const r2 = resolveTargetDimensions(1000, 500, 500, undefined, false);
    expect(r2).toEqual({ ok: true, value: { width: 500, height: 500 } });

    // Only targetHeight set -> scales width proportionally
    const r3 = resolveTargetDimensions(1000, 500, undefined, 250, true);
    expect(r3).toEqual({ ok: true, value: { width: 500, height: 250 } });

    // Both targetWidth & targetHeight with preserveAspectRatio=true -> fit within bounding box
    const r4 = resolveTargetDimensions(1000, 500, 400, 400, true);
    expect(r4).toEqual({ ok: true, value: { width: 400, height: 200 } });

    const r5 = resolveTargetDimensions(500, 1000, 400, 400, true);
    expect(r5).toEqual({ ok: true, value: { width: 200, height: 400 } });

    // Both targetWidth & targetHeight with preserveAspectRatio=false -> exact stretch
    const r6 = resolveTargetDimensions(1000, 500, 400, 400, false);
    expect(r6).toEqual({ ok: true, value: { width: 400, height: 400 } });

    // Extreme aspect ratio never rounds height down to 0
    const r7 = resolveTargetDimensions(1000, 1, 100, undefined, true);
    expect(r7).toEqual({ ok: true, value: { width: 100, height: 1 } });
  });

  it("enforces exact maxDimension=8192 and maxPixels=16,000,000 caps", () => {
    expect(IMAGE_OPS_MAX_DIMENSION).toBe(8_192);
    expect(IMAGE_OPS_MAX_PIXELS).toBe(16_000_000);

    // 4000x4000 = exactly 16,000,000 -> allowed
    const exactCap = resolveTargetDimensions(100, 100, 4000, 4000, false);
    expect(exactCap).toEqual({ ok: true, value: { width: 4000, height: 4000 } });

    // 4001x4000 = 16,004,000 > 16,000,000 -> RESOURCE_LIMIT
    const overPixels = resolveTargetDimensions(100, 100, 4001, 4000, false);
    expect(overPixels.ok).toBe(false);
    if (!overPixels.ok) expect(overPixels.error.code).toBe("RESOURCE_LIMIT");

    // 5000x5000 = 25,000,000 -> RESOURCE_LIMIT even though each side <= 8192
    const smallRgba = makePatternedRgba(4, 4, 1);
    const overResize = resizeRgba8(4, 4, smallRgba, 5000, 5000);
    expect(overResize.ok).toBe(false);
    if (!overResize.ok) expect(overResize.error.code).toBe("RESOURCE_LIMIT");

    // 8193x1 -> RESOURCE_LIMIT (> 8192)
    const overDim = resizeRgba8(4, 4, smallRgba, 8193, 1);
    expect(overDim.ok).toBe(false);
    if (!overDim.ok) expect(overDim.error.code).toBe("RESOURCE_LIMIT");

    // Aspect-ratio lock blowing out height above 8192 -> RESOURCE_LIMIT
    const blownHeight = resolveTargetDimensions(100, 8000, 200, undefined, true);
    expect(blownHeight.ok).toBe(false);
    if (!blownHeight.ok) expect(blownHeight.error.code).toBe("RESOURCE_LIMIT");

    // Custom tight maxPixels limit
    const tightCap = resizeRgba8(4, 4, smallRgba, 11, 10, undefined, { maxPixels: 100 });
    expect(tightCap.ok).toBe(false);
    if (!tightCap.ok) expect(tightCap.error.code).toBe("RESOURCE_LIMIT");
  });
});

describe("image-ops: deterministic area-box downscale & bilinear upscale", () => {
  it("area-box downscales 2x2 blocks and checkerboard without aliasing", () => {
    // 4x4 image where each 2x2 quadrant has 4 distinct pixel values
    const w = 4;
    const h = 4;
    const rgba = new Uint8Array(w * h * 4);
    // Top-left 2x2: [0, 40, 80, 120] -> mean 60
    setPixel(rgba, w, 0, 0, [0, 10, 20, 255]);
    setPixel(rgba, w, 1, 0, [40, 50, 60, 255]);
    setPixel(rgba, w, 0, 1, [80, 90, 100, 255]);
    setPixel(rgba, w, 1, 1, [120, 130, 140, 255]);
    // Top-right 2x2: checkerboard 0 / 255 -> mean 127.5 -> 128
    setPixel(rgba, w, 2, 0, [0, 0, 0, 255]);
    setPixel(rgba, w, 3, 0, [255, 255, 255, 255]);
    setPixel(rgba, w, 2, 1, [255, 255, 255, 255]);
    setPixel(rgba, w, 3, 1, [0, 0, 0, 255]);
    // Bottom-left 2x2: uniform 200, 100, 50
    for (let y = 2; y < 4; y++) {
      for (let x = 0; x < 2; x++) {
        setPixel(rgba, w, x, y, [200, 100, 50, 255]);
      }
    }
    // Bottom-right 2x2: [10, 20, 30, 40] -> mean 25
    setPixel(rgba, w, 2, 2, [10, 0, 200, 255]);
    setPixel(rgba, w, 3, 2, [20, 0, 200, 255]);
    setPixel(rgba, w, 2, 3, [30, 0, 200, 255]);
    setPixel(rgba, w, 3, 3, [40, 0, 200, 255]);

    const res = resizeRgba8(4, 4, rgba, 2, 2);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.width).toBe(2);
    expect(res.value.height).toBe(2);
    expect(getPixel(res.value.rgba, 2, 0, 0)).toEqual([60, 70, 80, 255]);
    expect(getPixel(res.value.rgba, 2, 1, 0)).toEqual([128, 128, 128, 255]);
    expect(getPixel(res.value.rgba, 2, 0, 1)).toEqual([200, 100, 50, 255]);
    expect(getPixel(res.value.rgba, 2, 1, 1)).toEqual([25, 0, 200, 255]);
  });

  it("area-box downscales non-integer ratios (5x5 -> 3x3) deterministically preserving uniform color", () => {
    const solid = new Uint8Array(5 * 5 * 4);
    for (let i = 0; i < 25; i++) {
      solid[i * 4] = 173;
      solid[i * 4 + 1] = 89;
      solid[i * 4 + 2] = 211;
      solid[i * 4 + 3] = 255;
    }
    const r1 = resizeRgba8(5, 5, solid, 3, 3);
    const r2 = resizeRgba8(5, 5, solid, 3, 3);
    expect(r1.ok && r2.ok).toBe(true);
    if (!r1.ok || !r2.ok) return;
    expect(r1.value.rgba).toEqual(r2.value.rgba);
    for (let y = 0; y < 3; y++) {
      for (let x = 0; x < 3; x++) {
        expect(getPixel(r1.value.rgba, 3, x, y)).toEqual([173, 89, 211, 255]);
      }
    }
  });

  it("bilinearly upscales 2x2 -> 4x4 symmetrically and handles 1x1 -> 4x4", () => {
    // 2x2 horizontal ramp: col 0 = 0, col 1 = 200
    const src = new Uint8Array(2 * 2 * 4);
    setPixel(src, 2, 0, 0, [0, 100, 200, 255]);
    setPixel(src, 2, 1, 0, [200, 100, 0, 255]);
    setPixel(src, 2, 0, 1, [0, 100, 200, 255]);
    setPixel(src, 2, 1, 1, [200, 100, 0, 255]);

    const up = resizeRgba8(2, 2, src, 4, 4);
    expect(up.ok).toBe(true);
    if (up.ok) {
      // Center-aligned 2->4 taps: [0, 0.25, 0.75, 1.0] => [0, 50, 150, 200]
      expect(getPixel(up.value.rgba, 4, 0, 0)).toEqual([0, 100, 200, 255]);
      expect(getPixel(up.value.rgba, 4, 1, 0)).toEqual([50, 100, 150, 255]);
      expect(getPixel(up.value.rgba, 4, 2, 0)).toEqual([150, 100, 50, 255]);
      expect(getPixel(up.value.rgba, 4, 3, 0)).toEqual([200, 100, 0, 255]);
      // Identical across all 4 rows
      expect(getPixel(up.value.rgba, 4, 1, 3)).toEqual([50, 100, 150, 255]);
    }

    // 1x1 upscale to 4x3
    const one = Uint8Array.from([42, 142, 242, 255]);
    const upOne = resizeRgba8(1, 1, one, 4, 3);
    expect(upOne.ok).toBe(true);
    if (upOne.ok) {
      for (let y = 0; y < 3; y++) {
        for (let x = 0; x < 4; x++) {
          expect(getPixel(upOne.value.rgba, 4, x, y)).toEqual([42, 142, 242, 255]);
        }
      }
    }
  });

  it("handles mixed-axis resize (downscale X + upscale Y) and alpha-weighted transparency without black halos", () => {
    // 4x2 image: left half red opaque, right half fully transparent black -> downscale X to 2, upscale Y to 4
    const rgba = new Uint8Array(4 * 2 * 4);
    for (let y = 0; y < 2; y++) {
      setPixel(rgba, 4, 0, y, [240, 20, 40, 255]);
      setPixel(rgba, 4, 1, y, [0, 0, 0, 0]);
      setPixel(rgba, 4, 2, y, [0, 0, 0, 0]);
      setPixel(rgba, 4, 3, y, [0, 0, 0, 0]);
    }

    const res = resizeRgba8(4, 2, rgba, 2, 4);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    // Left column averages (240,20,40,A=255) with (0,0,0,A=0):
    // Alpha-weighted RGB stays (240, 20, 40) with alpha = 128 (no dark fringe!).
    expect(getPixel(res.value.rgba, 2, 0, 1)).toEqual([240, 20, 40, 128]);
    // Right column is fully transparent -> zeroed RGB (0, 0, 0, 0)
    expect(getPixel(res.value.rgba, 2, 1, 1)).toEqual([0, 0, 0, 0]);
  });

  it("executes transformRgba8 in strict EXIF -> crop -> resize order and honors AbortSignal & SharedArrayBuffer guards", () => {
    const { width, height, rgba, D, A } = makeAsymmetric3x2();
    // Orientation 6 rotates 3x2 -> 2x3:
    // row 0: D A
    // row 1: E B
    // row 2: F C
    // Crop top row (x=0, y=0, width=2, height=1) -> [D, A], then upscale 2x1 -> 4x2
    const t = transformRgba8(
      width,
      height,
      rgba,
      {
        crop: { x: 0, y: 0, width: 2, height: 1 },
        targetWidth: 4,
        targetHeight: 2,
        preserveAspectRatio: false,
      },
      6,
    );
    expect(t.ok).toBe(true);
    if (t.ok) {
      expect(t.value.width).toBe(4);
      expect(t.value.height).toBe(2);
      expect(getPixel(t.value.rgba, 4, 0, 0)).toEqual(D);
      expect(getPixel(t.value.rgba, 4, 3, 1)).toEqual(A);
    }

    // applyExifOrientation: false skips rotation (dims stay 3x2)
    const noRot = transformRgba8(width, height, rgba, { applyExifOrientation: false }, 6);
    expect(noRot.ok).toBe(true);
    if (noRot.ok) {
      expect(noRot.value.width).toBe(3);
      expect(noRot.value.height).toBe(2);
      expect(noRot.value.rgba).toEqual(rgba);
    }

    // SharedArrayBuffer rejected
    const sab = new SharedArrayBuffer(4 * 4 * 4);
    const shared = new Uint8Array(sab);
    const sharedRes = transformRgba8(4, 4, shared);
    expect(sharedRes.ok).toBe(false);
    if (!sharedRes.ok) expect(sharedRes.error.code).toBe("UNSUPPORTED_FORMAT");

    // AbortSignal cancellation
    const ac = new AbortController();
    ac.abort();
    const cancelRes = transformRgba8(width, height, rgba, { targetWidth: 6 }, 6, ac.signal);
    expect(cancelRes.ok).toBe(false);
    if (!cancelRes.ok) expect(cancelRes.error.code).toBe("CANCELLED");
  });
});

describe("enhanced PNG codec & pre-transformed RGBA8 GES1 embedding (GENV v1 & v2)", () => {
  it("supports compressionLevel 0|3|6|9 and validated ancillary chunk injection right after IHDR before IDAT", () => {
    // Compressible smooth gradient image so deflate level 0 (store) vs level 9 differ sharply
    const rgba = new Uint8Array(32 * 32 * 4);
    for (let y = 0; y < 32; y++) {
      for (let x = 0; x < 32; x++) {
        const o = (y * 32 + x) * 4;
        rgba[o] = (x * 8) & 0xff;
        rgba[o + 1] = (y * 8) & 0xff;
        rgba[o + 2] = ((x + y) * 4) & 0xff;
        rgba[o + 3] = 255;
      }
    }

    // Default call vs explicit { compressionLevel: 6 } produces identical bytes
    const defaultPng = encodeRgba8ToPng(32, 32, rgba);
    const level6Png = encodeRgba8ToPng(32, 32, rgba, { compressionLevel: 6 });
    expect(defaultPng.ok && level6Png.ok).toBe(true);
    if (!defaultPng.ok || !level6Png.ok) return;
    expect(level6Png.value).toEqual(defaultPng.value);

    // All valid compression levels round-trip losslessly; level 0 (store) is strictly larger than level 9
    const byLevel: Record<number, Uint8Array> = {};
    for (const level of [0, 3, 6, 9] as const) {
      const enc = encodeRgba8ToPng(32, 32, rgba, { compressionLevel: level });
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;
      byLevel[level] = enc.value;
      const dec = decodePngToRgba8(enc.value);
      expect(dec.ok).toBe(true);
      if (dec.ok) expect(dec.value.rgba).toEqual(rgba);
    }
    expect(byLevel[0]!.length).toBeGreaterThan(byLevel[9]!.length);

    // Validated ancillary chunks injected right after IHDR before IDAT with valid CRC-32
    const srgbData = Uint8Array.from([0]);
    const physData = Uint8Array.from([0, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1]);
    const textData = encoder.encode("Software\0GhostEnvelope-Test");
    const withMeta = encodeRgba8ToPng(32, 32, rgba, {
      compressionLevel: 9,
      ancillaryChunks: [
        { type: "sRGB", data: srgbData },
        { type: "pHYs", data: physData },
        { type: "tEXt", data: textData },
      ],
    });
    expect(withMeta.ok).toBe(true);
    if (!withMeta.ok) return;

    const pf = validatePngPreflight(withMeta.value);
    expect(pf.ok).toBe(true);

    const chunks = parsePngChunks(withMeta.value);
    expect(chunks.map((c) => c.type)).toEqual(["IHDR", "sRGB", "pHYs", "tEXt", "IDAT", "IEND"]);
    for (const c of chunks) {
      expect(c.crcValid).toBe(true);
    }
    const metaReport = inspectPngMetadata(withMeta.value);
    expect(metaReport.ok).toBe(true);
    if (metaReport.ok) {
      expect(metaReport.value.ancillaryChunks.map((c) => c.type)).toEqual(["sRGB", "pHYs", "tEXt"]);
    }

    // Reject invalid compression level & forbidden / critical / non-ASCII / SharedArrayBuffer ancillary chunks
    const badLevel = encodeRgba8ToPng(32, 32, rgba, { compressionLevel: 5 as 6 });
    expect(badLevel.ok).toBe(false);

    for (const badType of ["IHDR", "IDAT", "IEND", "PLTE", "XyzA", "tEX1", "tExt", "acTL", "tRNS", "ab"]) {
      const badChunk = encodeRgba8ToPng(32, 32, rgba, {
        ancillaryChunks: [{ type: badType, data: new Uint8Array(1) }],
      });
      expect(badChunk.ok).toBe(false);
      if (!badChunk.ok) expect(badChunk.error.code).toBe("MALFORMED_CARRIER");
    }

    const sab = new SharedArrayBuffer(4);
    const badSharedChunk = encodeRgba8ToPng(32, 32, rgba, {
      ancillaryChunks: [{ type: "tEXt", data: new Uint8Array(sab) }],
    });
    expect(badSharedChunk.ok).toBe(false);
    if (!badSharedChunk.ok) expect(badSharedChunk.error.code).toBe("UNSUPPORTED_FORMAT");
  });

  it("embeds BOTH GENV v1 and GENV v2 envelopes into transformed RGBA8 -> PNG with ancillary chunks and keyed placement", async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const v1 = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("GENV v1 pre-transformed PNG test"),
      recipients: [{ type: "x25519", publicKey: kp1.publicKey }],
      padding: false,
    });
    const v2 = await sealDeniableEnvelope({
      primary: {
        kind: "note",
        payload: encoder.encode("GENV v2 primary payload inside PNG"),
        x25519PublicKeys: [kp1.publicKey],
      },
      decoy: {
        kind: "note",
        payload: encoder.encode("GENV v2 decoy payload inside PNG"),
        x25519PublicKeys: [kp2.publicKey],
      },
    });
    expect(v1.ok && v2.ok).toBe(true);
    if (!v1.ok || !v2.ok) return;

    // Start with 120x80 RGBA8, rotate 90 CW (orientation 6) -> 80x120, crop 70x90, resize to 70x70
    const srcRgba = makePatternedRgba(120, 80, 999);
    const transformed = transformRgba8(
      120,
      80,
      srcRgba,
      {
        crop: { x: 5, y: 10, width: 70, height: 90 },
        targetWidth: 70,
        targetHeight: 70,
        preserveAspectRatio: false,
      },
      6,
    );
    expect(transformed.ok).toBe(true);
    if (!transformed.ok) return;

    // Embed GENV v2 directly from RGBA8 with ancillary sRGB + compressionLevel 3 + placementKey (inferred keyed mode!)
    const beforeSnapshot = transformed.value.rgba.slice();
    const embV2 = embedEnvelopeInRgba8ToPng(
      transformed.value.width,
      transformed.value.height,
      transformed.value.rgba,
      v2.value.bytes,
      {
        lsbDepth: 1,
        placementKey: "v2-png-direct-key",
        compressionLevel: 3,
        ancillaryChunks: [{ type: "sRGB", data: Uint8Array.from([0]) }],
      },
    );
    expect(embV2.ok).toBe(true);
    if (!embV2.ok) return;
    expect(embV2.value.verifiedRoundTrip).toBe(true);
    // Input RGBA buffer must not be mutated
    expect(transformed.value.rgba).toEqual(beforeSnapshot);
    expect(parsePngChunks(embV2.value.outputPng).map((c) => c.type)).toEqual([
      "IHDR",
      "sRGB",
      "IDAT",
      "IEND",
    ]);

    // Extract GENV v2 and open BOTH primary and decoy compartments!
    const extV2 = extractEnvelopeFromPng(embV2.value.outputPng, {
      placementKey: "v2-png-direct-key",
    });
    expect(extV2.ok).toBe(true);
    if (!extV2.ok) return;
    expect(extV2.value.placement).toBe("keyed");
    expect(extV2.value.envelopeBytes).toEqual(v2.value.bytes);

    const openPrimary = await openEnvelope(extV2.value.envelopeBytes, {
      type: "x25519",
      privateKey: kp1.privateKey,
    });
    const openDecoy = await openEnvelope(extV2.value.envelopeBytes, {
      type: "x25519",
      privateKey: kp2.privateKey,
    });
    expect(openPrimary.ok && openDecoy.ok).toBe(true);
    if (openPrimary.ok && openDecoy.ok) {
      expect(new TextDecoder().decode(openPrimary.value.payload)).toBe(
        "GENV v2 primary payload inside PNG",
      );
      expect(new TextDecoder().decode(openDecoy.value.payload)).toBe(
        "GENV v2 decoy payload inside PNG",
      );
    }

    // Empty string placementKey fails closed with INVALID_KEY on both embed and extract
    const emptyKeyEmb = embedEnvelopeInPng(embV2.value.outputPng, v1.value, { placementKey: "" });
    expect(emptyKeyEmb.ok).toBe(false);
    if (!emptyKeyEmb.ok) expect(emptyKeyEmb.error.code).toBe("INVALID_KEY");

    const emptyKeyExt = extractEnvelopeFromPng(embV2.value.outputPng, { placementKey: "" });
    expect(emptyKeyExt.ok).toBe(false);
    if (!emptyKeyExt.ok) expect(emptyKeyExt.error.code).toBe("INVALID_KEY");
  });
});
