import { describe, expect, it } from "vitest";
import {
  BMP_BI_ALPHABITFIELDS,
  BMP_BI_BITFIELDS,
  BMP_BI_RGB,
  BMP_LCS_SRGB,
  decodeBmpToRgba8,
  encodeRgba8ToBmp,
  matchesBmpMagic,
} from "../src/bmp/index.js";
import { generateKeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealDeniableEnvelope, sealEnvelope } from "../src/envelope/index.js";
import { APP_BMP_LIMITS } from "../src/shared/index.js";
import {
  embedEnvelopeInBmp,
  embedEnvelopeInRgba8ToBmp,
  extractEnvelopeFromBmp,
  inspectBmpCarrier,
} from "../src/stego/bmp-stego.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function readU16LE(bytes: Uint8Array, off: number): number {
  return bytes[off]! | (bytes[off + 1]! << 8);
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off]! |
      (bytes[off + 1]! << 8) |
      (bytes[off + 2]! << 16) |
      (bytes[off + 3]! << 24)) >>>
    0
  );
}

function readI32LE(bytes: Uint8Array, off: number): number {
  return (
    bytes[off]! |
    (bytes[off + 1]! << 8) |
    (bytes[off + 2]! << 16) |
    (bytes[off + 3]! << 24)
  );
}

function writeU16LE(bytes: Uint8Array, off: number, val: number): void {
  bytes[off] = val & 0xff;
  bytes[off + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(bytes: Uint8Array, off: number, val: number): void {
  bytes[off] = val & 0xff;
  bytes[off + 1] = (val >>> 8) & 0xff;
  bytes[off + 2] = (val >>> 16) & 0xff;
  bytes[off + 3] = (val >>> 24) & 0xff;
}

interface RawBmpSpec {
  width: number;
  height: number; // negative => top-down
  bitCount: number;
  compression?: number;
  dibHeaderSize?: number;
  planes?: number;
  clrUsed?: number;
  ppmX?: number;
  ppmY?: number;
  masks?: readonly number[]; // 3 or 4 u32 masks written at offset 54
  paletteBgra?: Uint8Array; // 4 bytes per entry
  pixelData: Uint8Array;
  overrideOffBits?: number;
}

/** Independent ground-truth BMP builder for arbitrary headers, palettes, masks, and row layouts. */
function buildRawBmp(spec: RawBmpSpec): Uint8Array {
  const dibSize = spec.dibHeaderSize ?? 40;
  const compression = spec.compression ?? BMP_BI_RGB;
  const extraMasks =
    dibSize === 40 && compression === BMP_BI_BITFIELDS
      ? 12
      : dibSize === 40 && compression === BMP_BI_ALPHABITFIELDS
        ? 16
        : 0;
  const paletteBytes = spec.paletteBgra ? spec.paletteBgra.length : 0;
  const computedOffBits = 14 + dibSize + extraMasks + paletteBytes;
  const bfOffBits = spec.overrideOffBits ?? computedOffBits;
  const totalLen = Math.max(computedOffBits, bfOffBits) + spec.pixelData.length;
  const buf = new Uint8Array(totalLen);

  // BITMAPFILEHEADER (14 B)
  buf[0] = 0x42; // 'B'
  buf[1] = 0x4d; // 'M'
  writeU32LE(buf, 2, totalLen);
  writeU32LE(buf, 10, bfOffBits);

  // Core BITMAPINFOHEADER fields (first 40 B of DIB header)
  writeU32LE(buf, 14, dibSize);
  writeU32LE(buf, 18, spec.width >>> 0);
  writeU32LE(buf, 22, spec.height >>> 0);
  writeU16LE(buf, 26, spec.planes ?? 1);
  writeU16LE(buf, 28, spec.bitCount);
  writeU32LE(buf, 30, compression);
  writeU32LE(buf, 34, spec.pixelData.length);
  writeU32LE(buf, 38, (spec.ppmX ?? 0) >>> 0);
  writeU32LE(buf, 42, (spec.ppmY ?? 0) >>> 0);
  writeU32LE(buf, 46, spec.clrUsed ?? 0);

  if (spec.masks) {
    for (let i = 0; i < spec.masks.length; i++) {
      writeU32LE(buf, 54 + i * 4, spec.masks[i]!);
    }
  }
  if (dibSize >= 108) {
    writeU32LE(buf, 70, BMP_LCS_SRGB);
  }
  if (spec.paletteBgra) {
    buf.set(spec.paletteBgra, 14 + dibSize + extraMasks);
  }
  buf.set(spec.pixelData, Math.max(computedOffBits, bfOffBits));
  return buf;
}

function makePatternedRgba(width: number, height: number, seed = 101): Uint8Array {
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

function makeOpaqueBmp(width: number, height: number, seed = 101): Uint8Array {
  const enc = encodeRgba8ToBmp(width, height, makePatternedRgba(width, height, seed));
  if (!enc.ok) throw new Error(`BMP encode failed: ${enc.error.reason}`);
  return enc.value;
}

describe("BMP decoder: all bit depths (1, 4, 8, 16, 24, 32), top-down/bottom-up, padding & heuristics", () => {
  it("decodes 1-bit palette BMP (bottom-up and top-down) with sub-byte & 4-byte row padding", () => {
    // 5x2 image -> rowStride = floor((5*1 + 31)/32)*4 = 4 bytes
    const palette = Uint8Array.from([
      10, 20, 30, 0, // idx 0: RGB(30, 20, 10)
      200, 150, 100, 0, // idx 1: RGB(100, 150, 200)
    ]);
    // Visual row 0 bits: 1,0,1,1,0 (0b10110_111 -> trailing 3 bits set to 1 to prove they are ignored!)
    // Visual row 1 bits: 0,1,0,0,1 (0b01001_000)
    const row0Byte = 0b10110111;
    const row1Byte = 0b01001000;

    // Bottom-up: file row 0 is visual row 1, file row 1 is visual row 0
    const bottomUpPixels = new Uint8Array(8);
    bottomUpPixels[0] = row1Byte;
    bottomUpPixels[4] = row0Byte;
    const bmpBU = buildRawBmp({
      width: 5,
      height: 2,
      bitCount: 1,
      paletteBgra: palette,
      pixelData: bottomUpPixels,
    });

    // Top-down: file row 0 is visual row 0, file row 1 is visual row 1
    const topDownPixels = new Uint8Array(8);
    topDownPixels[0] = row0Byte;
    topDownPixels[4] = row1Byte;
    const bmpTD = buildRawBmp({
      width: 5,
      height: -2,
      bitCount: 1,
      paletteBgra: palette,
      pixelData: topDownPixels,
    });

    const decBU = decodeBmpToRgba8(bmpBU);
    const decTD = decodeBmpToRgba8(bmpTD);
    expect(decBU.ok && decTD.ok).toBe(true);
    if (!decBU.ok || !decTD.ok) return;

    expect(decBU.value.info.topDown).toBe(false);
    expect(decTD.value.info.topDown).toBe(true);
    expect(decBU.value.rgba).toEqual(decTD.value.rgba);

    const expectedBits = [1, 0, 1, 1, 0, 0, 1, 0, 0, 1];
    for (let i = 0; i < 10; i++) {
      const o = i * 4;
      const exp = expectedBits[i] === 0 ? [30, 20, 10, 255] : [100, 150, 200, 255];
      expect([decBU.value.rgba[o], decBU.value.rgba[o + 1], decBU.value.rgba[o + 2], decBU.value.rgba[o + 3]]).toEqual(
        exp,
      );
    }
  });

  it("decodes 4-bit palette BMP with odd width (3x2), nibble unpacking, and partial biClrUsed", () => {
    // 3x2 4-bit: 3 pixels = 12 bits = 2 bytes, padded to rowStride = 4 bytes
    const palette = Uint8Array.from([
      0, 0, 255, 0, // 0: Red
      0, 255, 0, 0, // 1: Green
      255, 0, 0, 0, // 2: Blue
      10, 20, 30, 0, // 3: RGB(30,20,10)
    ]);
    // Top-down: row 0 = [0, 1, 2], row 1 = [3, 2, 1]
    // Trailing low nibble of byte 1 set to 0xF (out-of-range!) to verify padding nibbles are ignored!
    const pixels = new Uint8Array(8);
    pixels[0] = (0 << 4) | 1;
    pixels[1] = (2 << 4) | 0x0f;
    pixels[4] = (3 << 4) | 2;
    pixels[5] = (1 << 4) | 0x0f;

    const bmp = buildRawBmp({
      width: 3,
      height: -2,
      bitCount: 4,
      clrUsed: 4,
      paletteBgra: palette,
      pixelData: pixels,
    });
    const dec = decodeBmpToRgba8(bmp);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    expect(dec.value.info.paletteCount).toBe(4);
    expect(Array.from(dec.value.rgba)).toEqual([
      255, 0, 0, 255,
      0, 255, 0, 255,
      0, 0, 255, 255,
      30, 20, 10, 255,
      0, 0, 255, 255,
      0, 255, 0, 255,
    ]);
  });

  it("decodes 8-bit palette BMP with row padding and enforces BAD_PALETTE_INDEX on 1/4/8-bit OOB indices", () => {
    // 5x2 8-bit -> rowStride = 8 bytes (3 padding bytes per row)
    const palette = new Uint8Array(3 * 4);
    palette.set([10, 20, 30, 0], 0);
    palette.set([40, 50, 60, 0], 4);
    palette.set([70, 80, 90, 0], 8);

    const pixels = new Uint8Array(16);
    pixels.set([0, 1, 2, 1, 0, 99, 99, 99], 0); // padding bytes = 99 (ignored!)
    pixels.set([2, 2, 0, 1, 2, 88, 88, 88], 8);

    const bmp = buildRawBmp({
      width: 5,
      height: -2,
      bitCount: 8,
      clrUsed: 3,
      paletteBgra: palette,
      pixelData: pixels,
    });
    const dec = decodeBmpToRgba8(bmp);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(Array.from(dec.value.rgba.subarray(0, 12))).toEqual([
        30, 20, 10, 255,
        60, 50, 40, 255,
        90, 80, 70, 255,
      ]);
    }

    // 8-bit out-of-range palette index -> BAD_PALETTE_INDEX
    const bad8Pixels = pixels.slice();
    bad8Pixels[2] = 3; // >= clrUsed (3)
    const bad8 = decodeBmpToRgba8(
      buildRawBmp({
        width: 5,
        height: -2,
        bitCount: 8,
        clrUsed: 3,
        paletteBgra: palette,
        pixelData: bad8Pixels,
      }),
    );
    expect(bad8.ok).toBe(false);
    if (!bad8.ok) {
      expect(bad8.error.code).toBe("MALFORMED_CARRIER");
      expect(bad8.error.reason).toBe("BAD_PALETTE_INDEX");
    }

    // 4-bit out-of-range palette index -> BAD_PALETTE_INDEX
    const bad4 = decodeBmpToRgba8(
      buildRawBmp({
        width: 2,
        height: -1,
        bitCount: 4,
        clrUsed: 3,
        paletteBgra: palette,
        pixelData: Uint8Array.from([0x04, 0, 0, 0]),
      }),
    );
    expect(bad4.ok).toBe(false);
    if (!bad4.ok) expect(bad4.error.reason).toBe("BAD_PALETTE_INDEX");

    // 1-bit out-of-range palette index (clrUsed=1, pixel bit=1) -> BAD_PALETTE_INDEX
    const bad1 = decodeBmpToRgba8(
      buildRawBmp({
        width: 2,
        height: -1,
        bitCount: 1,
        clrUsed: 1,
        paletteBgra: Uint8Array.from([1, 2, 3, 0]),
        pixelData: Uint8Array.from([0b01000000, 0, 0, 0]),
      }),
    );
    expect(bad1.ok).toBe(false);
    if (!bad1.ok) expect(bad1.error.reason).toBe("BAD_PALETTE_INDEX");
  });

  it("decodes 16-bit BI_RGB (5-5-5), 16-bit BI_BITFIELDS (5-6-5 on V1/V2), and 16-bit BI_ALPHABITFIELDS (4-4-4-4)", () => {
    // 16-bit BI_RGB 5-5-5: 3x1 (rowStride = 8 bytes)
    // Pixel 0: R=31, G=0, B=0 -> 0x7C00 -> (255, 0, 0, 255)
    // Pixel 1: R=0, G=31, B=0 -> 0x03E0 -> (0, 255, 0, 255)
    // Pixel 2: R=15, G=16, B=31 -> (15<<10)|(16<<5)|31 -> R=round(15*255/31)=123, G=round(16*255/31)=132, B=255
    const px555 = new Uint8Array(8);
    writeU16LE(px555, 0, 0x7c00);
    writeU16LE(px555, 2, 0x03e0);
    writeU16LE(px555, 4, (15 << 10) | (16 << 5) | 31);
    const dec555 = decodeBmpToRgba8(
      buildRawBmp({ width: 3, height: -1, bitCount: 16, compression: BMP_BI_RGB, pixelData: px555 }),
    );
    expect(dec555.ok).toBe(true);
    if (dec555.ok) {
      expect(Array.from(dec555.value.rgba)).toEqual([
        255, 0, 0, 255,
        0, 255, 0, 255,
        123, 132, 255, 255,
      ]);
    }

    // 16-bit BI_BITFIELDS 5-6-5 on both biSize=40 (trailing masks) and biSize=52 (V2 inline masks)
    const px565 = new Uint8Array(4);
    // R=31 (0xF800), G=63 (0x07E0), B=0 -> yellow (255, 255, 0, 255)
    // R=0, G=32 (round(32*255/63)=130), B=31 -> (0, 130, 255, 255)
    writeU16LE(px565, 0, 0xf800 | 0x07e0);
    writeU16LE(px565, 2, (32 << 5) | 31);

    for (const dibHeaderSize of [40, 52, 56, 108] as const) {
      const masks = dibHeaderSize >= 56 ? [0xf800, 0x07e0, 0x001f, 0] : [0xf800, 0x07e0, 0x001f];
      const dec565 = decodeBmpToRgba8(
        buildRawBmp({
          width: 2,
          height: -1,
          bitCount: 16,
          compression: BMP_BI_BITFIELDS,
          dibHeaderSize,
          masks,
          pixelData: px565,
        }),
      );
      expect(dec565.ok).toBe(true);
      if (dec565.ok) {
        expect(dec565.value.hasAlpha).toBe(false);
        expect(Array.from(dec565.value.rgba)).toEqual([255, 255, 0, 255, 0, 130, 255, 255]);
      }
    }

    // 16-bit BI_ALPHABITFIELDS 4-4-4-4 with real alpha
    const px4444 = new Uint8Array(4);
    writeU16LE(px4444, 0, 0x8f05); // A=8 (136), R=15 (255), G=0, B=5 (85)
    const dec4444 = decodeBmpToRgba8(
      buildRawBmp({
        width: 1,
        height: -1,
        bitCount: 16,
        compression: BMP_BI_ALPHABITFIELDS,
        dibHeaderSize: 40,
        masks: [0x0f00, 0x00f0, 0x000f, 0xf000],
        pixelData: px4444,
      }),
    );
    expect(dec4444.ok).toBe(true);
    if (dec4444.ok) {
      expect(dec4444.value.hasAlpha).toBe(true);
      expect(Array.from(dec4444.value.rgba)).toEqual([255, 0, 85, 136]);
    }
  });

  it("decodes 24-bit BI_RGB with odd widths and 32-bit BI_RGB (RGBX all-zero-alpha heuristic vs real alpha) + V4/V5 BI_BITFIELDS", () => {
    // 24-bit odd width = 3 (rowStride = 12, 3 padding bytes)
    const px24 = new Uint8Array(12);
    px24.set([10, 20, 30, 40, 50, 60, 70, 80, 90, 0xff, 0xff, 0xff], 0);
    const dec24 = decodeBmpToRgba8(
      buildRawBmp({ width: 3, height: -1, bitCount: 24, compression: BMP_BI_RGB, pixelData: px24 }),
    );
    expect(dec24.ok).toBe(true);
    if (dec24.ok) {
      expect(Array.from(dec24.value.rgba)).toEqual([
        30, 20, 10, 255,
        60, 50, 40, 255,
        90, 80, 70, 255,
      ]);
    }

    // 32-bit BI_RGB with all 4th bytes === 0 -> RGBX heuristic normalizes alpha to 255!
    const px32Rgbx = Uint8Array.from([
      11, 22, 33, 0,
      44, 55, 66, 0,
    ]);
    const decRgbx = decodeBmpToRgba8(
      buildRawBmp({ width: 2, height: -1, bitCount: 32, compression: BMP_BI_RGB, pixelData: px32Rgbx }),
    );
    expect(decRgbx.ok).toBe(true);
    if (decRgbx.ok) {
      expect(decRgbx.value.info.normalizedRgbxAlpha).toBe(true);
      expect(decRgbx.value.hasAlpha).toBe(false);
      expect(Array.from(decRgbx.value.rgba)).toEqual([33, 22, 11, 255, 66, 55, 44, 255]);
    }

    // 32-bit BI_RGB with non-zero alpha -> preserves exact alpha (no RGBX override)
    const px32Alpha = Uint8Array.from([
      11, 22, 33, 0,
      44, 55, 66, 128,
    ]);
    const decRealAlpha = decodeBmpToRgba8(
      buildRawBmp({ width: 2, height: -1, bitCount: 32, compression: BMP_BI_RGB, pixelData: px32Alpha }),
    );
    expect(decRealAlpha.ok).toBe(true);
    if (decRealAlpha.ok) {
      expect(decRealAlpha.value.info.normalizedRgbxAlpha).toBe(false);
      expect(decRealAlpha.value.hasAlpha).toBe(true);
      expect(Array.from(decRealAlpha.value.rgba)).toEqual([33, 22, 11, 0, 66, 55, 44, 128]);
    }

    // 32-bit V4 (108) & V5 (124) with custom RGBA masks and zero vs non-zero alpha mask
    const px32Custom = new Uint8Array(8);
    // Custom masks: R=0x000000FF, G=0x0000FF00, B=0x00FF0000, A=0xFF000000
    writeU32LE(px32Custom, 0, 0x80_33_22_11 >>> 0); // R=0x11, G=0x22, B=0x33, A=0x80
    writeU32LE(px32Custom, 4, 0xff_66_55_44 >>> 0); // R=0x44, G=0x55, B=0x66, A=0xFF
    for (const dibHeaderSize of [56, 108, 124] as const) {
      const decWithA = decodeBmpToRgba8(
        buildRawBmp({
          width: 2,
          height: -1,
          bitCount: 32,
          compression: BMP_BI_BITFIELDS,
          dibHeaderSize,
          masks: [0x000000ff, 0x0000ff00, 0x00ff0000, 0xff000000],
          pixelData: px32Custom,
        }),
      );
      expect(decWithA.ok).toBe(true);
      if (decWithA.ok) {
        expect(decWithA.value.hasAlpha).toBe(true);
        expect(Array.from(decWithA.value.rgba)).toEqual([
          0x11, 0x22, 0x33, 0x80,
          0x44, 0x55, 0x66, 0xff,
        ]);
      }

      // alphaMask === 0 -> alpha decodes as 255
      const decNoA = decodeBmpToRgba8(
        buildRawBmp({
          width: 2,
          height: -1,
          bitCount: 32,
          compression: BMP_BI_BITFIELDS,
          dibHeaderSize,
          masks: [0x000000ff, 0x0000ff00, 0x00ff0000, 0],
          pixelData: px32Custom,
        }),
      );
      expect(decNoA.ok).toBe(true);
      if (decNoA.ok) {
        expect(decNoA.value.hasAlpha).toBe(false);
        expect(Array.from(decNoA.value.rgba)).toEqual([
          0x11, 0x22, 0x33, 255,
          0x44, 0x55, 0x66, 255,
        ]);
      }
    }
  });
});

describe("BMP decoder: strict security bounds, header/overflow/bitmask rejections", () => {
  it("rejects SharedArrayBuffer, < 54 bytes, non-BM magic, and > maxFileBytes", () => {
    const sab = new SharedArrayBuffer(128);
    const shared = new Uint8Array(sab);
    shared[0] = 0x42;
    shared[1] = 0x4d;
    expect(matchesBmpMagic(shared)).toBe(false);
    const rSab = decodeBmpToRgba8(shared);
    expect(rSab.ok).toBe(false);
    if (!rSab.ok) expect(rSab.error.code).toBe("UNSUPPORTED_FORMAT");

    for (const shortLen of [0, 1, 2, 53]) {
      const b = new Uint8Array(shortLen);
      if (shortLen >= 2) {
        b[0] = 0x42;
        b[1] = 0x4d;
      }
      const r = decodeBmpToRgba8(b);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
    }

    const notBm = new Uint8Array(64);
    notBm[0] = 0x89;
    notBm[1] = 0x50;
    expect(matchesBmpMagic(notBm)).toBe(false);
    const rNotBm = decodeBmpToRgba8(notBm);
    expect(rNotBm.ok).toBe(false);
    if (!rNotBm.ok) expect(rNotBm.error.code).toBe("UNSUPPORTED_FORMAT");

    // > maxFileBytes (using tighter caller limit)
    const valid = makeOpaqueBmp(8, 8);
    const rTooBig = decodeBmpToRgba8(valid, { limits: { maxFileBytes: valid.length - 1 } });
    expect(rTooBig.ok).toBe(false);
    if (!rTooBig.ok) expect(rTooBig.error.code).toBe("RESOURCE_LIMIT");
  });

  it("rejects OS/2 & unknown DIB sizes, biSize===52 && BI_ALPHABITFIELDS, bad compressions, and INT32_MIN", () => {
    // OS/2 biSize=12 and unknown biSize=64
    for (const badDib of [12, 36, 64, 128]) {
      const buf = new Uint8Array(200);
      buf[0] = 0x42;
      buf[1] = 0x4d;
      writeU32LE(buf, 10, 14 + badDib);
      writeU32LE(buf, 14, badDib);
      writeU32LE(buf, 18, 1);
      writeU32LE(buf, 22, 1);
      writeU16LE(buf, 26, 1);
      writeU16LE(buf, 28, 24);
      const r = decodeBmpToRgba8(buf);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
    }

    // biSize === 52 && BI_ALPHABITFIELDS (6) -> MALFORMED_CARRIER
    const v2Alpha = buildRawBmp({
      width: 2,
      height: 2,
      bitCount: 32,
      dibHeaderSize: 52,
      compression: BMP_BI_ALPHABITFIELDS,
      masks: [0x00ff0000, 0x0000ff00, 0x000000ff],
      pixelData: new Uint8Array(16),
    });
    const rV2Alpha = decodeBmpToRgba8(v2Alpha);
    expect(rV2Alpha.ok).toBe(false);
    if (!rV2Alpha.ok) expect(rV2Alpha.error.code).toBe("MALFORMED_CARRIER");

    // INT32_MIN (-2147483648), zero height, zero/negative width, biPlanes !== 1
    const badHeaderCases: Array<Partial<RawBmpSpec>> = [
      { height: -2_147_483_648 },
      { height: 0 },
      { width: 0 },
      { width: -4 },
      { planes: 0 },
      { planes: 2 },
    ];
    for (const patch of badHeaderCases) {
      const raw = buildRawBmp({
        width: 2,
        height: 2,
        bitCount: 24,
        pixelData: new Uint8Array(16),
        ...patch,
      });
      const r = decodeBmpToRgba8(raw);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("MALFORMED_CARRIER");
    }

    // Unsupported compressions: RLE8 (1), RLE4 (2), JPEG (4), PNG (5)
    for (const comp of [1, 2, 4, 5]) {
      const raw = buildRawBmp({
        width: 2,
        height: 2,
        bitCount: 8,
        compression: comp,
        pixelData: new Uint8Array(32),
      });
      const r = decodeBmpToRgba8(raw);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
    }
  });

  it("rejects bfOffBits < 14 + biSize + extraMaskBytes, invalid bitfield masks, palette overrun, and pixel truncation", () => {
    // biSize=40 + BI_BITFIELDS (extraMaskBytes=12) requires bfOffBits >= 66
    for (const badOff of [54, 65]) {
      const r = decodeBmpToRgba8(
        buildRawBmp({
          width: 2,
          height: 1,
          bitCount: 16,
          compression: BMP_BI_BITFIELDS,
          dibHeaderSize: 40,
          masks: [0xf800, 0x07e0, 0x001f],
          pixelData: new Uint8Array(16),
          overrideOffBits: badOff,
        }),
      );
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("MALFORMED_CARRIER");
    }

    // biSize=40 + BI_ALPHABITFIELDS (extraMaskBytes=16) requires bfOffBits >= 70
    const rAlphaOff = decodeBmpToRgba8(
      buildRawBmp({
        width: 2,
        height: 1,
        bitCount: 32,
        compression: BMP_BI_ALPHABITFIELDS,
        dibHeaderSize: 40,
        masks: [0x00ff0000, 0x0000ff00, 0x000000ff, 0xff000000],
        pixelData: new Uint8Array(16),
        overrideOffBits: 66,
      }),
    );
    expect(rAlphaOff.ok).toBe(false);
    if (!rAlphaOff.ok) expect(rAlphaOff.error.code).toBe("MALFORMED_CARRIER");

    // Bitmask validation: zero mask, non-contiguous mask, width overflow on 16-bit, overlapping masks
    const badMaskCases: Array<{ bitCount: 16 | 32; comp: 3 | 6; masks: number[] }> = [
      { bitCount: 32, comp: 3, masks: [0, 0x0000ff00, 0x000000ff] }, // zero R mask
      { bitCount: 32, comp: 3, masks: [0x00ff0000, 0x00000500, 0x000000ff] }, // non-contiguous G mask
      { bitCount: 16, comp: 3, masks: [0x00010000, 0x07e0, 0x001f] }, // R mask exceeds 16-bit width
      { bitCount: 32, comp: 3, masks: [0x00ff0000, 0x0001ff00, 0x000000ff] }, // R & G overlap
      { bitCount: 32, comp: 6, masks: [0x00ff0000, 0x0000ff00, 0x000000ff, 0xff800000] }, // R & A overlap
    ];
    for (const tc of badMaskCases) {
      const r = decodeBmpToRgba8(
        buildRawBmp({
          width: 2,
          height: 1,
          bitCount: tc.bitCount,
          compression: tc.comp,
          dibHeaderSize: 40,
          masks: tc.masks,
          pixelData: new Uint8Array(16),
        }),
      );
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("MALFORMED_CARRIER");
    }

    // Palette count > (1 << biBitCount) and palette extending past bfOffBits
    const rBadClrUsed = decodeBmpToRgba8(
      buildRawBmp({
        width: 2,
        height: 1,
        bitCount: 4,
        clrUsed: 17, // > 16
        paletteBgra: new Uint8Array(17 * 4),
        pixelData: new Uint8Array(4),
      }),
    );
    expect(rBadClrUsed.ok).toBe(false);
    if (!rBadClrUsed.ok) expect(rBadClrUsed.error.code).toBe("MALFORMED_CARRIER");

    const rTruncPal = decodeBmpToRgba8(
      buildRawBmp({
        width: 2,
        height: 1,
        bitCount: 8,
        clrUsed: 10,
        paletteBgra: new Uint8Array(40),
        pixelData: new Uint8Array(16),
        overrideOffBits: 54 + 32, // < 54 + 40
      }),
    );
    expect(rTruncPal.ok).toBe(false);
    if (!rTruncPal.ok) expect(rTruncPal.error.code).toBe("MALFORMED_CARRIER");

    // Dimension / pixel ceiling checks (5000x5000 = 25Mpx > 16Mpx; 8193x1 > 8192)
    for (const dims of [
      { width: 5000, height: 5000 },
      { width: 8193, height: 1 },
      { width: 1, height: 8193 },
    ]) {
      const r = decodeBmpToRgba8(
        buildRawBmp({ width: dims.width, height: dims.height, bitCount: 24, pixelData: new Uint8Array(4) }),
      );
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("RESOURCE_LIMIT");
    }

    // Truncated pixel array
    const valid = makeOpaqueBmp(4, 4);
    const trunc = decodeBmpToRgba8(valid.subarray(0, valid.length - 1));
    expect(trunc.ok).toBe(false);
    if (!trunc.ok) expect(trunc.error.code).toBe("MALFORMED_CARRIER");

    // AbortSignal cancellation
    const ac = new AbortController();
    ac.abort();
    const cancelled = decodeBmpToRgba8(valid, { signal: ac.signal });
    expect(cancelled.ok).toBe(false);
    if (!cancelled.ok) expect(cancelled.error.code).toBe("CANCELLED");
  });
});

describe("BMP canonical encoder (24-bit BI_RGB + DPI & 32-bit BITMAPV4HEADER LCS_sRGB)", () => {
  it("encodes opaque RGBA8 as 24-bit BI_RGB bottom-up BITMAPINFOHEADER with optional DPI/PPM", () => {
    const rgba = makePatternedRgba(5, 3, 2026);
    const enc = encodeRgba8ToBmp(5, 3, rgba, { dpi: 300 });
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const bmp = enc.value;
    expect(matchesBmpMagic(bmp)).toBe(true);
    expect(readU32LE(bmp, 10)).toBe(54); // bfOffBits
    expect(readU32LE(bmp, 14)).toBe(40); // BITMAPINFOHEADER
    expect(readI32LE(bmp, 18)).toBe(5); // width
    expect(readI32LE(bmp, 22)).toBe(3); // positive => bottom-up
    expect(readU16LE(bmp, 28)).toBe(24); // 24-bit
    expect(readU32LE(bmp, 30)).toBe(BMP_BI_RGB);
    expect(readI32LE(bmp, 38)).toBe(11_811); // round(300 / 0.0254)
    expect(readI32LE(bmp, 42)).toBe(11_811);
    // 5px * 3 B = 15 B -> padded to 16 B stride -> 54 + 16*3 = 102 B
    expect(bmp.length).toBe(102);
    // Check padding byte at end of each row is strictly 0
    expect(bmp[54 + 15]).toBe(0);
    expect(bmp[54 + 31]).toBe(0);
    expect(bmp[54 + 47]).toBe(0);

    const dec = decodeBmpToRgba8(bmp);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.value.rgba).toEqual(rgba);
      expect(dec.value.info.pixelsPerMeterX).toBe(11_811);
      expect(dec.value.info.pixelsPerMeterY).toBe(11_811);
    }
  });

  it("encodes semi-transparent RGBA8 as 32-bit BITMAPV4HEADER (LCS_sRGB, bfOffBits=122) zeroing RGB on alpha===0", () => {
    const rgba = makePatternedRgba(4, 3, 303);
    // Pixel 0: transparent with non-zero RGB (must be zeroed!)
    rgba[0] = 222;
    rgba[1] = 111;
    rgba[2] = 55;
    rgba[3] = 0;
    // Pixel 1: semi-transparent (preserved!)
    rgba[4] = 90;
    rgba[5] = 140;
    rgba[6] = 210;
    rgba[7] = 128;

    const enc = encodeRgba8ToBmp(4, 3, rgba, { pixelsPerMeterX: 2835, pixelsPerMeterY: 2835 });
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const bmp = enc.value;
    expect(readU32LE(bmp, 10)).toBe(122); // bfOffBits = 14 + 108
    expect(readU32LE(bmp, 14)).toBe(108); // BITMAPV4HEADER
    expect(readU16LE(bmp, 28)).toBe(32); // 32-bit
    expect(readU32LE(bmp, 30)).toBe(BMP_BI_BITFIELDS);
    expect(readI32LE(bmp, 38)).toBe(2835);
    expect(readI32LE(bmp, 42)).toBe(2835);
    expect(readU32LE(bmp, 54)).toBe(0x00ff0000); // R mask
    expect(readU32LE(bmp, 58)).toBe(0x0000ff00); // G mask
    expect(readU32LE(bmp, 62)).toBe(0x000000ff); // B mask
    expect(readU32LE(bmp, 66)).toBe(0xff000000); // A mask
    expect(readU32LE(bmp, 70)).toBe(BMP_LCS_SRGB); // 0x73524742 LCS_sRGB
    expect(bmp.length).toBe(122 + 4 * 3 * 4);

    const dec = decodeBmpToRgba8(bmp);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    expect(dec.value.hasAlpha).toBe(true);
    // Pixel 0 RGB zeroed because alpha===0
    expect(Array.from(dec.value.rgba.subarray(0, 4))).toEqual([0, 0, 0, 0]);
    // Pixel 1 semi-transparent preserved exactly
    expect(Array.from(dec.value.rgba.subarray(4, 8))).toEqual([90, 140, 210, 128]);
    // Remaining opaque pixels preserved identically
    expect(dec.value.rgba.subarray(8)).toEqual(rgba.subarray(8));
  });
});

describe("BMP GES1 steganography: 1-bit & 2-bit, standard & keyed, GENV v1 & GENV v2", () => {
  it("round-trips BOTH GENV v1 and GENV v2 envelopes across 1-bit & 2-bit LSB and standard & keyed placement", async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();

    const sealedV1 = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("BMP carrier GENV v1 secret message."),
      filename: "v1.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: kp1.publicKey }],
      padding: false,
    });
    const sealedV2 = await sealDeniableEnvelope({
      primary: {
        kind: "note",
        payload: encoder.encode("BMP carrier GENV v2 primary compartment."),
        x25519PublicKeys: [kp1.publicKey],
      },
      decoy: {
        kind: "note",
        payload: encoder.encode("BMP carrier GENV v2 decoy compartment."),
        x25519PublicKeys: [kp2.publicKey],
      },
    });
    expect(sealedV1.ok && sealedV2.ok).toBe(true);
    if (!sealedV1.ok || !sealedV2.ok) return;

    const coverBmp = makeOpaqueBmp(80, 60, 5150);

    const modes: ReadonlyArray<{ lsbDepth: 1 | 2; placementKey?: string }> = [
      { lsbDepth: 1 },
      { lsbDepth: 2 },
      { lsbDepth: 1, placementKey: "bmp-keyed-1bit-passphrase" },
      { lsbDepth: 2, placementKey: "bmp-keyed-2bit-passphrase" },
    ];

    for (const envEntry of [
      { label: "v1", bytes: sealedV1.value },
      { label: "v2", bytes: sealedV2.value.bytes },
    ]) {
      for (const mode of modes) {
        const emb = embedEnvelopeInBmp(coverBmp, envEntry.bytes, {
          lsbDepth: mode.lsbDepth,
          placementKey: mode.placementKey,
          dpi: 96,
        });
        expect(emb.ok).toBe(true);
        if (!emb.ok) continue;

        expect(emb.value.verifiedRoundTrip).toBe(true);
        expect(emb.value.lsbDepth).toBe(mode.lsbDepth);
        expect(emb.value.placement).toBe(mode.placementKey ? "keyed" : "standard");
        expect(emb.value.psnrDb).toBeGreaterThan(40);
        expect(emb.value.hasAlpha).toBe(false);

        const insp = inspectBmpCarrier(emb.value.outputBmp);
        expect(insp.ok).toBe(true);
        if (insp.ok) {
          expect(insp.value.hasStandardStegoHeader).toBe(mode.placementKey === undefined);
          expect(insp.value.pixelsPerMeterX).toBe(Math.round(96 / 0.0254));
        }

        const ext = extractEnvelopeFromBmp(emb.value.outputBmp, {
          placementKey: mode.placementKey,
        });
        expect(ext.ok).toBe(true);
        if (!ext.ok) continue;
        expect(ext.value.envelopeBytes).toEqual(envEntry.bytes);
        expect(ext.value.lsbDepth).toBe(mode.lsbDepth);

        const opened = await openEnvelope(ext.value.envelopeBytes, {
          type: "x25519",
          privateKey: kp1.privateKey,
        });
        expect(opened.ok).toBe(true);
        if (opened.ok) {
          const text = decoder.decode(opened.value.payload);
          expect(text).toContain(envEntry.label === "v1" ? "GENV v1" : "GENV v2 primary");
        }
        if (envEntry.label === "v2") {
          const openedDecoy = await openEnvelope(ext.value.envelopeBytes, {
            type: "x25519",
            privateKey: kp2.privateKey,
          });
          expect(openedDecoy.ok).toBe(true);
          if (openedDecoy.ok) {
            expect(decoder.decode(openedDecoy.value.payload)).toBe(
              "BMP carrier GENV v2 decoy compartment.",
            );
          }
        }
      }
    }
  });

  it("embeds into semi-transparent RGBA8 (emitting 32-bit V4 LCS_sRGB) and 32-bit RGBX all-zero-alpha BMP covers", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Alpha V4 and RGBX BMP stego verification."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    // 1. Semi-transparent RGBA8 via embedEnvelopeInRgba8ToBmp -> V4 32-bit LCS_sRGB output
    const rgba = makePatternedRgba(40, 40, 808);
    for (let p = 0; p < 20; p++) {
      rgba[p * 4] = 200;
      rgba[p * 4 + 1] = 100;
      rgba[p * 4 + 2] = 50;
      rgba[p * 4 + 3] = 0; // transparent
    }
    for (let p = 20; p < 30; p++) {
      rgba[p * 4 + 3] = 128; // semi-transparent
    }
    const origCopy = rgba.slice();
    const embV4 = embedEnvelopeInRgba8ToBmp(40, 40, rgba, sealed.value, {
      lsbDepth: 1,
      placementKey: "v4-alpha-key",
    });
    expect(embV4.ok).toBe(true);
    if (embV4.ok) {
      expect(rgba).toEqual(origCopy); // caller buffer untouched
      expect(embV4.value.hasAlpha).toBe(true);
      expect(readU32LE(embV4.value.outputBmp, 14)).toBe(108); // BITMAPV4HEADER
      expect(readU32LE(embV4.value.outputBmp, 70)).toBe(BMP_LCS_SRGB);
      const extV4 = extractEnvelopeFromBmp(embV4.value.outputBmp, { placementKey: "v4-alpha-key" });
      expect(extV4.ok).toBe(true);
      if (extV4.ok) expect(extV4.value.envelopeBytes).toEqual(sealed.value);
    }

    // 2. 32-bit BI_RGB RGBX (all byte 3 === 0) cover -> normalized opaque -> embeds cleanly!
    const rgbxPixels = new Uint8Array(40 * 40 * 4);
    for (let i = 0; i < 40 * 40; i++) {
      rgbxPixels[i * 4] = (i * 7) & 0xff;
      rgbxPixels[i * 4 + 1] = (i * 13) & 0xff;
      rgbxPixels[i * 4 + 2] = (i * 29) & 0xff;
      rgbxPixels[i * 4 + 3] = 0;
    }
    const rgbxBmp = buildRawBmp({
      width: 40,
      height: 40,
      bitCount: 32,
      compression: BMP_BI_RGB,
      pixelData: rgbxPixels,
    });
    const embRgbx = embedEnvelopeInBmp(rgbxBmp, sealed.value);
    expect(embRgbx.ok).toBe(true);
    if (embRgbx.ok) {
      expect(embRgbx.value.hasAlpha).toBe(false);
      expect(readU16LE(embRgbx.value.outputBmp, 28)).toBe(24); // canonical 24-bit BI_RGB
      const extRgbx = extractEnvelopeFromBmp(embRgbx.value.outputBmp);
      expect(extRgbx.ok).toBe(true);
      if (extRgbx.ok) expect(extRgbx.value.envelopeBytes).toEqual(sealed.value);
    }
  });

  it("enforces encrypt-first gate, strict placementKey rule, capacity bounds, and corruption detection", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Strict BMP security gates."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const coverBmp = makeOpaqueBmp(40, 40, 123);

    // Plaintext rejected (encrypt-first gate)
    const plainRes = embedEnvelopeInBmp(coverBmp, encoder.encode("A".repeat(256)));
    expect(plainRes.ok).toBe(false);
    if (!plainRes.ok) expect(plainRes.error.code).toBe("MALFORMED_ENVELOPE");

    // placementKey fail-closed: "" / lone surrogate / > 1024 B -> INVALID_KEY
    for (const badKey of ["", "\uD800", "k".repeat(1025)]) {
      const rEmb = embedEnvelopeInBmp(coverBmp, sealed.value, { placementKey: badKey });
      expect(rEmb.ok).toBe(false);
      if (!rEmb.ok) expect(rEmb.error.code).toBe("INVALID_KEY");

      const rExt = extractEnvelopeFromBmp(coverBmp, { placementKey: badKey });
      expect(rExt.ok).toBe(false);
      if (!rExt.ok) expect(rExt.error.code).toBe("INVALID_KEY");
    }

    // Capacity exceeded on tiny BMP (10x10 = 100 px -> 25 B @ 1-bit < 182 B)
    const tinyBmp = makeOpaqueBmp(10, 10, 1);
    const capRes = embedEnvelopeInBmp(tinyBmp, sealed.value);
    expect(capRes.ok).toBe(false);
    if (!capRes.ok) expect(capRes.error.code).toBe("CAPACITY_EXCEEDED");

    // Wrong placement key fails fast with NO_EMBEDDED_ENVELOPE
    const keyed = embedEnvelopeInBmp(coverBmp, sealed.value, { placementKey: "right-key" });
    expect(keyed.ok).toBe(true);
    if (!keyed.ok) return;
    const wrongKey = extractEnvelopeFromBmp(keyed.value.outputBmp, { placementKey: "wrong-key" });
    expect(wrongKey.ok).toBe(false);
    if (!wrongKey.ok) {
      expect(wrongKey.error.code).toBe("MALFORMED_CARRIER");
      expect(wrongKey.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }

    // 1-bit flip in BMP pixel data detected at extraction or AEAD open
    const std = embedEnvelopeInBmp(coverBmp, sealed.value);
    expect(std.ok).toBe(true);
    if (!std.ok) return;
    const mutated = std.value.outputBmp.slice();
    // Flip LSB of first byte of visual row 0 (bottom-up => last row in file)
    const rowStride = ((40 * 3 + 3) & ~3) >>> 0;
    const visualRow0Off = 54 + 39 * rowStride;
    mutated[visualRow0Off + 2] = mutated[visualRow0Off + 2]! ^ 1; // R of pixel (0,0) = GES1 magic bit!
    const badMagic = extractEnvelopeFromBmp(mutated);
    expect(badMagic.ok).toBe(false);
    if (!badMagic.ok) expect(badMagic.error.reason).toBe("NO_EMBEDDED_ENVELOPE");

    expect(APP_BMP_LIMITS.maxFileBytes).toBe(65 * 1024 * 1024);
  });
});
