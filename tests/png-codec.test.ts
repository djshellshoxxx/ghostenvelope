import { deflateSync, deflateRawSync, gzipSync, inflateSync } from "node:zlib";
import { runInNewContext } from "node:vm";
import { describe, expect, it, vi } from "vitest";
import {
  IDAT_CHUNK_BYTES,
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
  validatePngPreflight,
  type PngInfo,
} from "../src/png/index.js";
import { APP_PNG_LIMITS } from "../src/shared/index.js";
import { cat, chunk, ihdr, SIG } from "./fixtures.js";

// Independent Adam7 tile map (same ground-truth table as PNG §8.2, not shared with codec.ts).
const PASS_TILE = [
  [0, 5, 3, 5, 1, 5, 3, 5],
  [6, 6, 6, 6, 6, 6, 6, 6],
  [4, 5, 4, 5, 4, 5, 4, 5],
  [6, 6, 6, 6, 6, 6, 6, 6],
  [2, 5, 3, 5, 2, 5, 3, 5],
  [6, 6, 6, 6, 6, 6, 6, 6],
  [4, 5, 4, 5, 4, 5, 4, 5],
  [6, 6, 6, 6, 6, 6, 6, 6],
] as const;

const CHANNELS: Record<PngInfo["colorType"], number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };

const ALL_15_MODES: ReadonlyArray<{
  colorType: PngInfo["colorType"];
  bitDepth: PngInfo["bitDepth"];
}> = [
  { colorType: 0, bitDepth: 1 },
  { colorType: 0, bitDepth: 2 },
  { colorType: 0, bitDepth: 4 },
  { colorType: 0, bitDepth: 8 },
  { colorType: 0, bitDepth: 16 },
  { colorType: 2, bitDepth: 8 },
  { colorType: 2, bitDepth: 16 },
  { colorType: 3, bitDepth: 1 },
  { colorType: 3, bitDepth: 2 },
  { colorType: 3, bitDepth: 4 },
  { colorType: 3, bitDepth: 8 },
  { colorType: 4, bitDepth: 8 },
  { colorType: 4, bitDepth: 16 },
  { colorType: 6, bitDepth: 8 },
  { colorType: 6, bitDepth: 16 },
];

function refPaeth(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/** Independent forward PNG scanline filter (supports all 5 filters 0..4). */
function refForwardFilter(
  filterType: 0 | 1 | 2 | 3 | 4,
  curr: Uint8Array,
  prev: Uint8Array,
  bpp: number,
): Uint8Array {
  const out = new Uint8Array(curr.length + 1);
  out[0] = filterType;
  for (let i = 0; i < curr.length; i++) {
    const x = curr[i]!;
    const a = i >= bpp ? curr[i - bpp]! : 0;
    const b = prev[i]!;
    const c = i >= bpp ? prev[i - bpp]! : 0;
    let pred = 0;
    if (filterType === 1) pred = a;
    else if (filterType === 2) pred = b;
    else if (filterType === 3) pred = Math.floor((a + b) / 2);
    else if (filterType === 4) pred = refPaeth(a, b, c);
    out[i + 1] = (x - pred) & 0xff;
  }
  return out;
}

interface RefBuildOptions {
  width: number;
  height: number;
  colorType: PngInfo["colorType"];
  bitDepth: PngInfo["bitDepth"];
  interlaced?: boolean;
  filterForRow?: (pass: number, row: number) => 0 | 1 | 2 | 3 | 4;
  palette?: Uint8Array;
  trns?: Uint8Array;
  extraBeforeIdat?: Uint8Array[];
  extraAfterIdat?: Uint8Array[];
  splitIdatBytes?: number;
  padSubByteOnes?: boolean;
}

/**
 * Independent reference PNG builder for all 15 (colorType, bitDepth) modes,
 * non-interlaced and Adam7 interlaced, returning both the encoded PNG and
 * the exact ground-truth normalized RGBA8 buffer.
 */
function buildReferencePng(opts: RefBuildOptions): { png: Uint8Array; expectedRgba: Uint8Array } {
  const { width, height, colorType, bitDepth, interlaced = false } = opts;
  const channels = CHANNELS[colorType];
  const bpp = Math.max(1, Math.ceil((channels * bitDepth) / 8));
  const maxSample = (1 << bitDepth) - 1;

  // Build deterministic palette for colorType 3 if not provided.
  const palette =
    opts.palette ??
    (colorType === 3
      ? (() => {
          const count = Math.min(256, 1 << bitDepth);
          const p = new Uint8Array(count * 3);
          for (let i = 0; i < count; i++) {
            p[i * 3] = (i * 53 + 17) & 0xff;
            p[i * 3 + 1] = (i * 97 + 41) & 0xff;
            p[i * 3 + 2] = (i * 193 + 83) & 0xff;
          }
          return p;
        })()
      : undefined);

  const plteCount = palette ? palette.length / 3 : 0;
  const expectedRgba = new Uint8Array(width * height * 4);

  // Generate raw sample values per (x, y) and compute ground-truth RGBA8 independently.
  const sampleAt = (x: number, y: number, ch: number): number => {
    const seed = (x * 37 + y * 91 + ch * 131 + 11) >>> 0;
    if (colorType === 3) {
      return seed % plteCount;
    }
    if (bitDepth === 16) {
      return ((seed * 257) ^ (x * 1009 + y * 2027 + ch * 4099)) & 0xffff;
    }
    return seed % (maxSample + 1);
  };

  const trnsGray =
    colorType === 0 && opts.trns ? ((opts.trns[0]! << 8) | opts.trns[1]!) : -1;
  const trnsRgb =
    colorType === 2 && opts.trns
      ? [
          (opts.trns[0]! << 8) | opts.trns[1]!,
          (opts.trns[2]! << 8) | opts.trns[3]!,
          (opts.trns[4]! << 8) | opts.trns[5]!,
        ]
      : undefined;

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const dst = (y * width + x) * 4;
      if (colorType === 0) {
        const s = sampleAt(x, y, 0);
        const g = bitDepth === 16 ? s >>> 8 : Math.round((s * 255) / maxSample);
        expectedRgba[dst] = g;
        expectedRgba[dst + 1] = g;
        expectedRgba[dst + 2] = g;
        expectedRgba[dst + 3] = s === trnsGray ? 0 : 255;
      } else if (colorType === 2) {
        const r = sampleAt(x, y, 0);
        const g = sampleAt(x, y, 1);
        const b = sampleAt(x, y, 2);
        expectedRgba[dst] = bitDepth === 16 ? r >>> 8 : r;
        expectedRgba[dst + 1] = bitDepth === 16 ? g >>> 8 : g;
        expectedRgba[dst + 2] = bitDepth === 16 ? b >>> 8 : b;
        expectedRgba[dst + 3] =
          trnsRgb && r === trnsRgb[0] && g === trnsRgb[1] && b === trnsRgb[2] ? 0 : 255;
      } else if (colorType === 3) {
        const idx = sampleAt(x, y, 0);
        expectedRgba[dst] = palette![idx * 3]!;
        expectedRgba[dst + 1] = palette![idx * 3 + 1]!;
        expectedRgba[dst + 2] = palette![idx * 3 + 2]!;
        expectedRgba[dst + 3] = opts.trns && idx < opts.trns.length ? opts.trns[idx]! : 255;
      } else if (colorType === 4) {
        const g = sampleAt(x, y, 0);
        const a = sampleAt(x, y, 1);
        const g8 = bitDepth === 16 ? g >>> 8 : g;
        const a8 = bitDepth === 16 ? a >>> 8 : a;
        expectedRgba[dst] = g8;
        expectedRgba[dst + 1] = g8;
        expectedRgba[dst + 2] = g8;
        expectedRgba[dst + 3] = a8;
      } else {
        const r = sampleAt(x, y, 0);
        const g = sampleAt(x, y, 1);
        const b = sampleAt(x, y, 2);
        const a = sampleAt(x, y, 3);
        expectedRgba[dst] = bitDepth === 16 ? r >>> 8 : r;
        expectedRgba[dst + 1] = bitDepth === 16 ? g >>> 8 : g;
        expectedRgba[dst + 2] = bitDepth === 16 ? b >>> 8 : b;
        expectedRgba[dst + 3] = bitDepth === 16 ? a >>> 8 : a;
      }
    }
  }

  // Pack scanlines using independent PASS_TILE assignment.
  const scanlines: Uint8Array[] = [];
  const totalPasses = interlaced ? 7 : 1;
  for (let pass = 0; pass < totalPasses; pass++) {
    let passRow = 0;
    let prevRow: Uint8Array | undefined;
    for (let y = 0; y < height; y++) {
      const xs: number[] = [];
      for (let x = 0; x < width; x++) {
        if (!interlaced || PASS_TILE[y % 8]![x % 8] === pass) {
          xs.push(x);
        }
      }
      if (xs.length === 0) continue;

      const rowBytes = Math.ceil((xs.length * channels * bitDepth) / 8);
      const currRow = new Uint8Array(rowBytes);
      if (bitDepth < 8) {
        if (opts.padSubByteOnes) currRow.fill(0xff);
        const perByte = 8 / bitDepth;
        for (let i = 0; i < xs.length; i++) {
          const val = sampleAt(xs[i]!, y, 0);
          const byteIdx = Math.floor(i / perByte);
          const shift = 8 - bitDepth - (i % perByte) * bitDepth;
          const mask = ((1 << bitDepth) - 1) << shift;
          currRow[byteIdx] = (currRow[byteIdx]! & ~mask) | ((val << shift) & mask);
        }
      } else if (bitDepth === 8) {
        let o = 0;
        for (const x of xs) {
          for (let ch = 0; ch < channels; ch++) {
            currRow[o++] = sampleAt(x, y, ch);
          }
        }
      } else {
        let o = 0;
        for (const x of xs) {
          for (let ch = 0; ch < channels; ch++) {
            const v = sampleAt(x, y, ch);
            currRow[o++] = (v >>> 8) & 0xff;
            currRow[o++] = v & 0xff;
          }
        }
      }

      if (!prevRow) prevRow = new Uint8Array(rowBytes);
      const f = opts.filterForRow
        ? opts.filterForRow(pass, passRow)
        : (((pass + passRow) % 5) as 0 | 1 | 2 | 3 | 4);
      scanlines.push(refForwardFilter(f, currRow, prevRow, bpp));
      prevRow = currRow;
      passRow++;
    }
  }

  const raw = cat(...scanlines);
  const compressed = deflateSync(raw);
  const idatChunks: Uint8Array[] = [];
  const step = opts.splitIdatBytes ?? Math.max(1, compressed.length);
  for (let i = 0; i < compressed.length; i += step) {
    idatChunks.push(chunk("IDAT", compressed.subarray(i, i + step)));
  }

  const chunks: Uint8Array[] = [
    SIG,
    ihdr(width, height, bitDepth, colorType, 0, 0, interlaced ? 1 : 0),
  ];
  if (palette) chunks.push(chunk("PLTE", palette));
  if (opts.trns) chunks.push(chunk("tRNS", opts.trns));
  if (opts.extraBeforeIdat) chunks.push(...opts.extraBeforeIdat);
  chunks.push(...idatChunks);
  if (opts.extraAfterIdat) chunks.push(...opts.extraAfterIdat);
  chunks.push(chunk("IEND"));

  return { png: cat(...chunks), expectedRgba };
}

function parseChunkList(png: Uint8Array): Array<{ type: string; data: Uint8Array }> {
  const out: Array<{ type: string; data: Uint8Array }> = [];
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  let pos = 8;
  while (pos < png.length) {
    const len = view.getUint32(pos);
    const type = String.fromCharCode(
      png[pos + 4]!,
      png[pos + 5]!,
      png[pos + 6]!,
      png[pos + 7]!,
    );
    out.push({ type, data: png.subarray(pos + 8, pos + 8 + len) });
    pos += 12 + len;
  }
  return out;
}

describe("PNG single-pass RGBA8 decoder — all 15 (colorType, bitDepth) modes", () => {
  for (const { colorType, bitDepth } of ALL_15_MODES) {
    for (const interlaced of [false, true]) {
      it(`decodes colorType=${colorType} bitDepth=${bitDepth} interlaced=${interlaced} across varied dimensions`, () => {
        for (const [width, height] of [
          [1, 1],
          [2, 3],
          [5, 7],
          [9, 11],
          [13, 9],
        ] as const) {
          const { png, expectedRgba } = buildReferencePng({
            width,
            height,
            colorType,
            bitDepth,
            interlaced,
            padSubByteOnes: bitDepth < 8,
          });
          const res = decodePngToRgba8(png);
          expect(res.ok).toBe(true);
          if (!res.ok) continue;
          expect(res.value.width).toBe(width);
          expect(res.value.height).toBe(height);
          expect(res.value.info.colorType).toBe(colorType);
          expect(res.value.info.bitDepth).toBe(bitDepth);
          expect(res.value.info.interlaced).toBe(interlaced);
          expect(res.value.ancillaryChunkTypes).toEqual([]);
          expect(res.value.rgba).toEqual(expectedRgba);
        }
      });
    }
  }
});

describe("PNG reverse scanline filters (None, Sub, Up, Average, Paeth)", () => {
  const filters: ReadonlyArray<0 | 1 | 2 | 3 | 4> = [0, 1, 2, 3, 4];
  const bppCases: ReadonlyArray<{ colorType: PngInfo["colorType"]; bitDepth: PngInfo["bitDepth"] }> =
    [
      { colorType: 0, bitDepth: 8 }, // bpp = 1
      { colorType: 0, bitDepth: 16 }, // bpp = 2
      { colorType: 2, bitDepth: 8 }, // bpp = 3
      { colorType: 6, bitDepth: 8 }, // bpp = 4
      { colorType: 2, bitDepth: 16 }, // bpp = 6
      { colorType: 6, bitDepth: 16 }, // bpp = 8
    ];

  for (const filterType of filters) {
    it(`reconstructs filter=${filterType} identically for bpp 1,2,3,4,6,8 (non-interlaced and Adam7)`, () => {
      for (const { colorType, bitDepth } of bppCases) {
        for (const interlaced of [false, true]) {
          const { png, expectedRgba } = buildReferencePng({
            width: 11,
            height: 9,
            colorType,
            bitDepth,
            interlaced,
            filterForRow: () => filterType,
          });
          const res = decodePngToRgba8(png);
          expect(res.ok).toBe(true);
          if (!res.ok) continue;
          expect(res.value.rgba).toEqual(expectedRgba);
        }
      }
    });
  }

  it("resets prevRow to all zeros at the start of every Adam7 pass", () => {
    // Pass 0 writes non-zero pixels; Passes 1..6 row 0 use Up/Average/Paeth relying on prevRow === 0.
    for (const firstRowFilter of [2, 3, 4] as const) {
      const { png, expectedRgba } = buildReferencePng({
        width: 9,
        height: 9,
        colorType: 6,
        bitDepth: 8,
        interlaced: true,
        filterForRow: (_pass, row) => (row === 0 ? firstRowFilter : 4),
      });
      const res = decodePngToRgba8(png);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.value.rgba).toEqual(expectedRgba);
      }
    }
  });
});

describe("Strict tRNS and PLTE bounds validation", () => {
  it("applies 2-byte tRNS on grayscale depths 1, 2, 4, 8, and 16 (raw 16-bit precision)", () => {
    for (const bitDepth of [1, 2, 4, 8] as const) {
      const target = bitDepth === 1 ? 1 : 2;
      const trns = new Uint8Array([(target >>> 8) & 0xff, target & 0xff]);
      const { png, expectedRgba } = buildReferencePng({
        width: 7,
        height: 5,
        colorType: 0,
        bitDepth,
        trns,
      });
      const res = decodePngToRgba8(png);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.value.rgba).toEqual(expectedRgba);
        expect(res.value.ancillaryChunkTypes).toEqual(["tRNS"]);
      }
    }

    // Explicit 16-bit grayscale precision check: 0x8001 matches tRNS, 0x8000 stays opaque.
    const rawScanline = new Uint8Array([0, 0x80, 0x00, 0x80, 0x01]);
    const png16 = cat(
      SIG,
      ihdr(2, 1, 16, 0),
      chunk("tRNS", [0x80, 0x01]),
      chunk("IDAT", deflateSync(rawScanline)),
      chunk("IEND"),
    );
    const res16 = decodePngToRgba8(png16);
    expect(res16.ok).toBe(true);
    if (res16.ok) {
      expect(Array.from(res16.value.rgba)).toEqual([
        0x80, 0x80, 0x80, 255, // 0x8000 != 0x8001 -> opaque
        0x80, 0x80, 0x80, 0,   // 0x8001 == 0x8001 -> transparent
      ]);
    }
  });

  it("applies 6-byte tRNS on RGB depths 8 and 16 (raw 16-bit precision)", () => {
    // 8-bit RGB
    const raw8 = new Uint8Array([0, 10, 20, 30, 10, 20, 31]);
    const png8 = cat(
      SIG,
      ihdr(2, 1, 8, 2),
      chunk("tRNS", [0, 10, 0, 20, 0, 30]),
      chunk("IDAT", deflateSync(raw8)),
      chunk("IEND"),
    );
    const res8 = decodePngToRgba8(png8);
    expect(res8.ok).toBe(true);
    if (res8.ok) {
      expect(Array.from(res8.value.rgba)).toEqual([10, 20, 30, 0, 10, 20, 31, 255]);
    }

    // 16-bit RGB: two pixels share high bytes (0x12, 0x34, 0x56), only one matches low bytes.
    const raw16 = new Uint8Array([
      0,
      0x12, 0x01, 0x34, 0x02, 0x56, 0x03, // exact match -> alpha 0
      0x12, 0x01, 0x34, 0x02, 0x56, 0x04, // low byte differs -> alpha 255
    ]);
    const png16 = cat(
      SIG,
      ihdr(2, 1, 16, 2),
      chunk("tRNS", [0x12, 0x01, 0x34, 0x02, 0x56, 0x03]),
      chunk("IDAT", deflateSync(raw16)),
      chunk("IEND"),
    );
    const res16 = decodePngToRgba8(png16);
    expect(res16.ok).toBe(true);
    if (res16.ok) {
      expect(Array.from(res16.value.rgba)).toEqual([
        0x12, 0x34, 0x56, 0,
        0x12, 0x34, 0x56, 255,
      ]);
    }
  });

  it("applies tRNS palette alpha for colorType 3 (shorter than PLTE and equal to PLTE)", () => {
    const palette = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120]);
    const trnsShort = new Uint8Array([0, 128]); // indices 2,3 default to 255
    const raw = new Uint8Array([0, 0, 1, 2, 3]);
    const pngShort = cat(
      SIG,
      ihdr(4, 1, 8, 3),
      chunk("PLTE", palette),
      chunk("tRNS", trnsShort),
      chunk("IDAT", deflateSync(raw)),
      chunk("IEND"),
    );
    const resShort = decodePngToRgba8(pngShort);
    expect(resShort.ok).toBe(true);
    if (resShort.ok) {
      expect(Array.from(resShort.value.rgba)).toEqual([
        10, 20, 30, 0,
        40, 50, 60, 128,
        70, 80, 90, 255,
        100, 110, 120, 255,
      ]);
    }

    const trnsFull = new Uint8Array([10, 20, 30, 40]);
    const pngFull = cat(
      SIG,
      ihdr(4, 1, 8, 3),
      chunk("PLTE", palette),
      chunk("tRNS", trnsFull),
      chunk("IDAT", deflateSync(raw)),
      chunk("IEND"),
    );
    const resFull = decodePngToRgba8(pngFull);
    expect(resFull.ok).toBe(true);
    if (resFull.ok) {
      expect(Array.from(resFull.value.rgba)).toEqual([
        10, 20, 30, 10,
        40, 50, 60, 20,
        70, 80, 90, 30,
        100, 110, 120, 40,
      ]);
    }
  });

  it("ignores optional PLTE chunk on color types 2 and 6", () => {
    const palette = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const pngRgb = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("PLTE", palette),
      chunk("IDAT", deflateSync(new Uint8Array([0, 11, 22, 33]))),
      chunk("IEND"),
    );
    const resRgb = decodePngToRgba8(pngRgb);
    expect(resRgb.ok).toBe(true);
    if (resRgb.ok) {
      expect(Array.from(resRgb.value.rgba)).toEqual([11, 22, 33, 255]);
    }

    const pngRgba = cat(
      SIG,
      ihdr(1, 1, 8, 6),
      chunk("PLTE", palette),
      chunk("IDAT", deflateSync(new Uint8Array([0, 11, 22, 33, 44]))),
      chunk("IEND"),
    );
    const resRgba = decodePngToRgba8(pngRgba);
    expect(resRgba.ok).toBe(true);
    if (resRgba.ok) {
      expect(Array.from(resRgba.value.rgba)).toEqual([11, 22, 33, 44]);
    }
  });

  it("rejects duplicate tRNS with MALFORMED_CARRIER / DUPLICATE_TRNS", () => {
    const png = cat(
      SIG,
      ihdr(1, 1, 8, 0),
      chunk("tRNS", [0, 1]),
      chunk("tRNS", [0, 2]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "DUPLICATE_TRNS" },
    });
  });

  it("rejects tRNS before PLTE on colorType 3 with MALFORMED_CARRIER / CHUNK_ORDER", () => {
    const png = cat(
      SIG,
      ihdr(1, 1, 8, 3),
      chunk("tRNS", [128]),
      chunk("PLTE", [10, 20, 30]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "CHUNK_ORDER" },
    });
  });

  it("rejects tRNS after IDAT with MALFORMED_CARRIER / CHUNK_ORDER", () => {
    const png = cat(
      SIG,
      ihdr(1, 1, 8, 0),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0]))),
      chunk("tRNS", [0, 1]),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "CHUNK_ORDER" },
    });
  });

  it("rejects tRNS on color types 4 and 6 with MALFORMED_CARRIER / BAD_TRNS", () => {
    const png4 = cat(
      SIG,
      ihdr(1, 1, 8, 4),
      chunk("tRNS", [0, 1]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 10, 20]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png4)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_TRNS" },
    });

    const png6 = cat(
      SIG,
      ihdr(1, 1, 8, 6),
      chunk("tRNS", [0, 1, 0, 2, 0, 3]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 10, 20, 30, 40]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png6)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_TRNS" },
    });
  });

  it("rejects wrong tRNS lengths on color types 0, 2, and 3 (including 0-length and > plteCount)", () => {
    // Color type 0: must be 2
    for (const badLen of [0, 1, 3, 6]) {
      const png = cat(
        SIG,
        ihdr(1, 1, 8, 0),
        chunk("tRNS", new Uint8Array(badLen)),
        chunk("IDAT", deflateSync(new Uint8Array([0, 0]))),
        chunk("IEND"),
      );
      expect(decodePngToRgba8(png)).toMatchObject({
        ok: false,
        error: { code: "MALFORMED_CARRIER", reason: "BAD_TRNS" },
      });
    }

    // Color type 2: must be 6
    for (const badLen of [0, 2, 5, 7]) {
      const png = cat(
        SIG,
        ihdr(1, 1, 8, 2),
        chunk("tRNS", new Uint8Array(badLen)),
        chunk("IDAT", deflateSync(new Uint8Array([0, 0, 0, 0]))),
        chunk("IEND"),
      );
      expect(decodePngToRgba8(png)).toMatchObject({
        ok: false,
        error: { code: "MALFORMED_CARRIER", reason: "BAD_TRNS" },
      });
    }

    // Color type 3: 0-length and > plteCount (plteCount = 2)
    for (const badLen of [0, 3, 5]) {
      const png = cat(
        SIG,
        ihdr(1, 1, 8, 3),
        chunk("PLTE", [1, 2, 3, 4, 5, 6]),
        chunk("tRNS", new Uint8Array(badLen)),
        chunk("IDAT", deflateSync(new Uint8Array([0, 0]))),
        chunk("IEND"),
      );
      expect(decodePngToRgba8(png)).toMatchObject({
        ok: false,
        error: { code: "MALFORMED_CARRIER", reason: "BAD_TRNS" },
      });
    }
  });

  it("rejects out-of-bounds PLTE indices on indexed depths 1, 2, 4, and 8 (BAD_PALETTE_INDEX)", () => {
    // 1-bit with 1 palette entry, pixel index = 1 (0x80)
    const png1 = cat(
      SIG,
      ihdr(1, 1, 1, 3),
      chunk("PLTE", [10, 20, 30]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0x80]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png1)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_PALETTE_INDEX" },
    });

    // 2-bit with 2 palette entries, pixel index = 2 (0x80 = 0b10_00_00_00)
    const png2 = cat(
      SIG,
      ihdr(1, 1, 2, 3),
      chunk("PLTE", [10, 20, 30, 40, 50, 60]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0x80]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png2)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_PALETTE_INDEX" },
    });

    // 4-bit with 3 palette entries, second pixel index = 3 (0x03)
    const png4 = cat(
      SIG,
      ihdr(2, 1, 4, 3),
      chunk("PLTE", [1, 2, 3, 4, 5, 6, 7, 8, 9]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 0x03]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png4)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_PALETTE_INDEX" },
    });

    // 8-bit with 3 palette entries, pixel index = 3
    const png8 = cat(
      SIG,
      ihdr(2, 1, 8, 3),
      chunk("PLTE", [1, 2, 3, 4, 5, 6, 7, 8, 9]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 2, 3]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(png8)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_PALETTE_INDEX" },
    });
  });

  it("ignores trailing sub-byte padding bits on 1/2/4-bit indexed rows (no false BAD_PALETTE_INDEX)", () => {
    for (const bitDepth of [1, 2, 4] as const) {
      // 1-pixel wide, 1-entry palette (only index 0 valid), all padding bits set to 1.
      const padByte = (1 << (8 - bitDepth)) - 1;
      const png = cat(
        SIG,
        ihdr(1, 1, bitDepth, 3),
        chunk("PLTE", [12, 34, 56]),
        chunk("IDAT", deflateSync(new Uint8Array([0, padByte]))),
        chunk("IEND"),
      );
      const res = decodePngToRgba8(png);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(Array.from(res.value.rgba)).toEqual([12, 34, 56, 255]);
      }
    }
  });
});

describe("Canonical stripped PNG encoder (encodeRgba8ToPng)", () => {
  it("emits colorType 2 (RGB8) with ONLY IHDR/IDAT/IEND for fully opaque images", () => {
    const width = 16;
    const height = 12;
    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < width * height; i++) {
      rgba[i * 4] = (i * 13) & 0xff;
      rgba[i * 4 + 1] = (i * 29 + 7) & 0xff;
      rgba[i * 4 + 2] = (i * 47 + 19) & 0xff;
      rgba[i * 4 + 3] = 255;
    }

    const enc1 = encodeRgba8ToPng(width, height, rgba);
    const enc2 = encodeRgba8ToPng(width, height, rgba);
    expect(enc1.ok).toBe(true);
    expect(enc2.ok).toBe(true);
    if (!enc1.ok || !enc2.ok) return;

    // Strictly deterministic output
    expect(enc1.value).toEqual(enc2.value);

    const pre = validatePngPreflight(enc1.value, APP_PNG_LIMITS);
    expect(pre.ok).toBe(true);
    if (pre.ok) {
      expect(pre.info.colorType).toBe(2);
      expect(pre.info.bitDepth).toBe(8);
      expect(pre.info.interlaced).toBe(false);
    }

    const chunks = parseChunkList(enc1.value);
    expect(chunks[0]?.type).toBe("IHDR");
    expect(chunks.at(-1)?.type).toBe("IEND");
    expect(chunks.slice(1, -1).every((c) => c.type === "IDAT")).toBe(true);

    // Round-trip pixel identity
    const dec = decodePngToRgba8(enc1.value);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.value.rgba).toEqual(rgba);
      expect(dec.value.ancillaryChunkTypes).toEqual([]);
    }
  });

  it("emits colorType 6 (RGBA8) and zeroes RGB on alpha === 0 without mutating caller buffer", () => {
    const width = 4;
    const height = 2;
    const rgba = new Uint8Array([
      // Row 0: opaque, semi-transparent, fully transparent with hidden secret RGB, opaque
      10, 20, 30, 255,
      40, 50, 60, 128,
      99, 88, 77, 0,
      1, 2, 3, 255,
      // Row 1: alpha=0 with 255s, alpha=1 (must preserve RGB), alpha=254, alpha=0
      255, 254, 253, 0,
      7, 8, 9, 1,
      11, 22, 33, 254,
      123, 234, 45, 0,
    ]);
    const originalSnapshot = rgba.slice();

    const enc = encodeRgba8ToPng(width, height, rgba);
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    // Caller buffer MUST NOT be mutated
    expect(rgba).toEqual(originalSnapshot);

    const chunks = parseChunkList(enc.value);
    expect(chunks.map((c) => c.type)).toEqual(["IHDR", "IDAT", "IEND"]);

    const dec = decodePngToRgba8(enc.value);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;

    expect(dec.value.info.colorType).toBe(6);
    expect(dec.value.info.bitDepth).toBe(8);
    expect(dec.value.info.interlaced).toBe(false);
    expect(Array.from(dec.value.rgba)).toEqual([
      10, 20, 30, 255,
      40, 50, 60, 128,
      0, 0, 0, 0,
      1, 2, 3, 255,
      0, 0, 0, 0,
      7, 8, 9, 1,
      11, 22, 33, 254,
      0, 0, 0, 0,
    ]);
  });

  it("strips all ancillary chunks and PLTE when decoding and re-encoding", () => {
    const { png } = buildReferencePng({
      width: 5,
      height: 5,
      colorType: 3,
      bitDepth: 4,
      interlaced: true,
      extraBeforeIdat: [
        chunk("gAMA", [0, 0, 177, 143]),
        chunk("tEXt", Array.from(new TextEncoder().encode("Author\0Secret"))),
        chunk("eXIf", [0x4d, 0x4d, 0x00, 0x2a]),
      ],
      extraAfterIdat: [
        chunk("tIME", [0x07, 0xea, 12, 8, 10, 20, 30]),
      ],
    });

    const dec = decodePngToRgba8(png);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    expect(dec.value.ancillaryChunkTypes).toEqual(["gAMA", "tEXt", "eXIf", "tIME"]);

    const reencoded = encodeRgba8ToPng(dec.value.width, dec.value.height, dec.value.rgba);
    expect(reencoded.ok).toBe(true);
    if (!reencoded.ok) return;

    const meta = inspectPngMetadata(reencoded.value);
    expect(meta.ok).toBe(true);
    if (meta.ok) {
      expect(meta.value.ancillaryChunks).toEqual([]);
      expect(meta.value.hasExif).toBe(false);
      expect(meta.value.hasCompressedText).toBe(false);
    }

    const dec2 = decodePngToRgba8(reencoded.value);
    expect(dec2.ok).toBe(true);
    if (dec2.ok) {
      expect(dec2.value.rgba).toEqual(dec.value.rgba);
    }
  });

  it("splits compressed IDAT deterministically into 65,536-byte chunks and only selects filters {0,1,2,4}", () => {
    // Pseudo-random incompressible 256x200 opaque RGB image -> compressed > 100 KiB -> >= 2 IDAT chunks.
    const width = 256;
    const height = 200;
    const rgba = new Uint8Array(width * height * 4);
    let state = 0x12345678;
    for (let i = 0; i < width * height; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      rgba[i * 4] = (state >>> 24) & 0xff;
      rgba[i * 4 + 1] = (state >>> 16) & 0xff;
      rgba[i * 4 + 2] = (state >>> 8) & 0xff;
      rgba[i * 4 + 3] = 255;
    }

    const enc = encodeRgba8ToPng(width, height, rgba);
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const chunks = parseChunkList(enc.value);
    const idats = chunks.filter((c) => c.type === "IDAT");
    expect(idats.length).toBeGreaterThanOrEqual(2);
    for (let i = 0; i < idats.length - 1; i++) {
      expect(idats[i]!.data.length).toBe(IDAT_CHUNK_BYTES);
    }
    expect(idats.at(-1)!.data.length).toBeLessThanOrEqual(IDAT_CHUNK_BYTES);

    // Inflate with independent Node zlib and verify filter bytes are strictly in {0, 1, 2, 4}
    const raw = new Uint8Array(inflateSync(cat(...idats.map((c) => c.data))));
    const stride = 1 + width * 3;
    expect(raw.length).toBe(height * stride);
    for (let y = 0; y < height; y++) {
      const f = raw[y * stride]!;
      expect([0, 1, 2, 4]).toContain(f);
    }

    const dec = decodePngToRgba8(enc.value);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.value.rgba).toEqual(rgba);
    }
  });

  it("breaks filter ties in favor of the lowest filter ID and selects optimal filters per row", () => {
    // 4x3 image:
    // Row 0: all zeros -> None (0) ties with Sub/Up/Paeth at score 0 -> must pick 0
    // Row 1: constant 100 across row -> Sub (1) beats None (0) and Up (2)
    // Row 2: identical to Row 1 -> Up (2) gets score 0, beating None (0) and Sub (1)
    const width = 8;
    const height = 3;
    const rgba = new Uint8Array(width * height * 4);
    for (let x = 0; x < width; x++) {
      // Row 0: (0,0,0,255)
      rgba[x * 4 + 3] = 255;
      // Row 1: (100, 100, 100, 255)
      const r1 = (width + x) * 4;
      rgba[r1] = 100;
      rgba[r1 + 1] = 100;
      rgba[r1 + 2] = 100;
      rgba[r1 + 3] = 255;
      // Row 2: identical to Row 1
      const r2 = (2 * width + x) * 4;
      rgba[r2] = 100;
      rgba[r2 + 1] = 100;
      rgba[r2 + 2] = 100;
      rgba[r2 + 3] = 255;
    }

    const enc = encodeRgba8ToPng(width, height, rgba);
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const idat = parseChunkList(enc.value).find((c) => c.type === "IDAT")!;
    const raw = new Uint8Array(inflateSync(idat.data));
    const stride = 1 + width * 3;
    expect(raw[0]).toBe(0); // Row 0 tie -> filter 0
    expect(raw[stride]).toBe(1); // Row 1 constant -> filter 1 (Sub)
    expect(raw[2 * stride]).toBe(2); // Row 2 vertical copy -> filter 2 (Up)
  });

  it("rejects invalid encoder arguments cleanly", () => {
    expect(encodeRgba8ToPng(1, 1, null as unknown as Uint8Array)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "NOT_BYTES" },
    });

    const sab = new SharedArrayBuffer(4);
    expect(encodeRgba8ToPng(1, 1, new Uint8Array(sab))).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });

    expect(encodeRgba8ToPng(0, 1, new Uint8Array(0))).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_DIMENSIONS" },
    });
    expect(encodeRgba8ToPng(1, -2, new Uint8Array(4))).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_DIMENSIONS" },
    });
    expect(encodeRgba8ToPng(1.5, 1, new Uint8Array(4))).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_DIMENSIONS" },
    });
    expect(encodeRgba8ToPng(8193, 1, new Uint8Array(4))).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "DIMENSION_TOO_LARGE" },
    });
    expect(encodeRgba8ToPng(4001, 4001, new Uint8Array(4))).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "TOO_MANY_PIXELS" },
    });
    expect(encodeRgba8ToPng(2, 2, new Uint8Array(12))).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_PIXEL_BUFFER" },
    });
  });
});

describe("Safe ancillary metadata inspector (inspectPngMetadata)", () => {
  it("extracts bounded tEXt previews and detects eXIf, zTXt, and iTXt", () => {
    const enc = new TextEncoder();
    const longText = new Uint8Array(2000);
    const prefix = enc.encode("Comment\0");
    longText.set(prefix, 0);
    longText.fill(0x41, prefix.length); // 'A'

    const text1 = new Uint8Array([
      ...enc.encode("Author"),
      0x00,
      ...enc.encode("Alice"),
      0x0a,
      0x01,
      0xff,
      ...enc.encode("Bob"),
    ]);

    const png = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("tEXt", text1),
      chunk("tEXt", longText),
      chunk("tEXt", enc.encode("NoNullHere\x07!")),
      chunk("eXIf", [0x49, 0x49, 0x2a, 0x00]),
      chunk("zTXt", [0x41, 0x00, 0x00, 0x78, 0x9c]),
      chunk("iTXt", enc.encode("Title\0\x01\x00en\0\0compressed")),
      chunk("pHYs", [0, 0, 11, 19, 0, 0, 11, 19, 1]),
      chunk("IDAT", deflateSync(new Uint8Array([0, 1, 2, 3]))),
      chunk("IEND"),
    );

    const res = inspectPngMetadata(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.chunkCount).toBe(10); // IHDR + 7 ancillary + IDAT + IEND
    expect(res.value.hasExif).toBe(true);
    expect(res.value.hasCompressedText).toBe(true);
    expect(res.value.ancillaryChunks).toHaveLength(7);

    expect(res.value.ancillaryChunks[0]).toEqual({
      type: "tEXt",
      byteLength: 18,
      preview: "Author: Alice...Bob",
    });
    expect(res.value.ancillaryChunks[1]?.type).toBe("tEXt");
    expect(res.value.ancillaryChunks[1]?.byteLength).toBe(2000);
    expect(res.value.ancillaryChunks[1]?.preview?.length).toBeLessThanOrEqual(512);
    expect(res.value.ancillaryChunks[1]?.preview?.startsWith("Comment: AAAA")).toBe(true);

    expect(res.value.ancillaryChunks[2]).toEqual({
      type: "tEXt",
      byteLength: 12,
      preview: "NoNullHere.!",
    });
    expect(res.value.ancillaryChunks[3]).toEqual({ type: "eXIf", byteLength: 4 });
    expect(res.value.ancillaryChunks[4]).toEqual({ type: "zTXt", byteLength: 5 });
    expect(res.value.ancillaryChunks[5]?.type).toBe("iTXt");
    expect(res.value.ancillaryChunks[5]?.preview).toBeUndefined();
    expect(res.value.ancillaryChunks[6]).toEqual({ type: "pHYs", byteLength: 9 });
  });

  it("caps tEXt previews at 32 total entries even when more tEXt chunks exist", () => {
    const enc = new TextEncoder();
    const textChunks: Uint8Array[] = [];
    for (let i = 0; i < 40; i++) {
      textChunks.push(chunk("tEXt", enc.encode(`Key${i}\0Val${i}`)));
    }
    const png = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      ...textChunks,
      chunk("IDAT", deflateSync(new Uint8Array([0, 0, 0, 0]))),
      chunk("IEND"),
    );

    const res = inspectPngMetadata(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.ancillaryChunks).toHaveLength(40);
    const withPreview = res.value.ancillaryChunks.filter((c) => c.preview !== undefined);
    expect(withPreview).toHaveLength(32);
    expect(res.value.ancillaryChunks[31]?.preview).toBe("Key31: Val31");
    expect(res.value.ancillaryChunks[32]?.preview).toBeUndefined();
  });

  it("NEVER inflates a 16 MiB zTXt or iTXt compression bomb (< 5 ms)", () => {
    const bomb = deflateSync(new Uint8Array(16 * 1024 * 1024));
    const ztxtChunk = chunk("zTXt", cat(new Uint8Array([0x41, 0x00, 0x00]), bomb));
    const itxtChunk = chunk("iTXt", cat(new Uint8Array([0x42, 0x00, 0x01, 0x00, 0x00, 0x00]), bomb));
    const png = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      ztxtChunk,
      itxtChunk,
      chunk("IDAT", deflateSync(new Uint8Array([0, 10, 20, 30]))),
      chunk("IEND"),
    );

    // Warm up JIT/CRC table once on a tiny PNG before timing.
    inspectPngMetadata(
      cat(SIG, ihdr(1, 1, 8, 2), chunk("IDAT", deflateSync(new Uint8Array([0, 0, 0, 0]))), chunk("IEND")),
    );

    const start = performance.now();
    const res = inspectPngMetadata(png);
    const elapsedMs = performance.now() - start;

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.hasCompressedText).toBe(true);
      expect(res.value.hasExif).toBe(false);
      expect(res.value.ancillaryChunks.map((c) => c.type)).toEqual(["zTXt", "iTXt"]);
      expect(res.value.ancillaryChunks[0]?.preview).toBeUndefined();
      expect(res.value.ancillaryChunks[1]?.preview).toBeUndefined();
    }
    expect(elapsedMs).toBeLessThan(5);
  });

  it("rejects non-Uint8Array and cross-realm SharedArrayBuffer", () => {
    expect(inspectPngMetadata("not bytes" as unknown as Uint8Array)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "NOT_BYTES" },
    });

    const foreignShared = runInNewContext("new SharedArrayBuffer(16)");
    expect(inspectPngMetadata(new Uint8Array(foreignShared))).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
  });
});

describe("Security bounds, bombs, streaming splits, cancellation, and error handling", () => {
  it("rejects a 16 MiB inflate bomb behind a 1x1 header immediately with INFLATED_DATA_EXCEEDED", () => {
    const bomb = deflateSync(new Uint8Array(16 * 1024 * 1024));
    const png = cat(SIG, ihdr(1, 1, 8, 2), chunk("IDAT", bomb), chunk("IEND"));

    const start = performance.now();
    const res = decodePngToRgba8(png);
    const elapsedMs = performance.now() - start;

    expect(res).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "INFLATED_DATA_EXCEEDED" },
    });
    expect(elapsedMs).toBeLessThan(50);
  });

  it("handles 1-byte IDAT chunks, empty IDAT chunks, and >32 KiB scanline streams seamlessly", () => {
    // 1-byte IDAT splits + empty chunks
    const { png: splitPng, expectedRgba: splitExpected } = buildReferencePng({
      width: 9,
      height: 7,
      colorType: 6,
      bitDepth: 8,
      interlaced: true,
      splitIdatBytes: 1,
    });
    const res1 = decodePngToRgba8(splitPng);
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.value.rgba).toEqual(splitExpected);
    }

    // Large scanline stream (> 32 KiB raw so output buffer wraps multiple times)
    const width = 400;
    const height = 100;
    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < width * height; i++) {
      rgba[i * 4] = (i * 17) & 0xff;
      rgba[i * 4 + 1] = (i * 31) & 0xff;
      rgba[i * 4 + 2] = (i * 61) & 0xff;
      rgba[i * 4 + 3] = 255;
    }
    const enc = encodeRgba8ToPng(width, height, rgba);
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    // Also test non-zero byteOffset subarray view
    const padded = new Uint8Array(enc.value.length + 37);
    padded.set(enc.value, 19);
    const view = padded.subarray(19, 19 + enc.value.length);

    const dec = decodePngToRgba8(view);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.value.rgba).toEqual(rgba);
    }
  });

  it("rejects raw DEFLATE, gzip, trailing data, truncated zlib, short scanlines, and bad filter byte", () => {
    const rawScanline = new Uint8Array([0, 1, 2, 3]);

    // Raw DEFLATE (not zlib)
    const pngRaw = cat(SIG, ihdr(1, 1, 8, 2), chunk("IDAT", deflateRawSync(rawScanline)), chunk("IEND"));
    expect(decodePngToRgba8(pngRaw)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_ZLIB_STREAM" },
    });

    // Gzip (not zlib)
    const pngGzip = cat(SIG, ihdr(1, 1, 8, 2), chunk("IDAT", gzipSync(rawScanline)), chunk("IEND"));
    expect(decodePngToRgba8(pngGzip)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_ZLIB_STREAM" },
    });

    // Trailing compressed data
    const validZlib = deflateSync(rawScanline);
    const pngTrailing = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("IDAT", cat(validZlib, new Uint8Array([0]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(pngTrailing)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "TRAILING_COMPRESSED_DATA" },
    });

    // Truncated zlib
    const pngTrunc = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("IDAT", validZlib.subarray(0, validZlib.length - 2)),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(pngTrunc)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "TRUNCATED_ZLIB_STREAM" },
    });

    // Short decoded scanlines
    const pngShort = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("IDAT", deflateSync(new Uint8Array([0, 1, 2]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(pngShort)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "DECODED_LENGTH_MISMATCH" },
    });

    // Invalid filter byte (> 4)
    const pngBadFilter = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("IDAT", deflateSync(new Uint8Array([5, 1, 2, 3]))),
      chunk("IEND"),
    );
    expect(decodePngToRgba8(pngBadFilter)).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "BAD_FILTER" },
    });
  });

  it("enforces AbortSignal cancellation, invalid option RangeError, cross-realm SharedArrayBuffer, and cross-realm Uint8Array", () => {
    const { png, expectedRgba } = buildReferencePng({
      width: 2,
      height: 2,
      colorType: 2,
      bitDepth: 8,
    });

    // Aborted signal
    const ac = new AbortController();
    ac.abort();
    expect(decodePngToRgba8(png, { signal: ac.signal })).toMatchObject({
      ok: false,
      error: { code: "CANCELLED", reason: "DECODE_CANCELLED" },
    });

    // Invalid duration throws RangeError (valid up to MAX_PNG_CODEC_DURATION_MS = 90_000)
    expect(() => decodePngToRgba8(png, { maxDurationMs: 0 })).toThrow(RangeError);
    expect(() => decodePngToRgba8(png, { maxDurationMs: 90_001 })).toThrow(RangeError);
    expect(decodePngToRgba8(png, { maxDurationMs: 90_000 }).ok).toBe(true);
    expect(() => decodePngToRgba8(png, { limits: { maxChunks: 0 } })).toThrow(RangeError);

    // Non-Uint8Array
    expect(decodePngToRgba8(new Uint16Array(4) as unknown as Uint8Array)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "NOT_BYTES" },
    });

    // Cross-realm SharedArrayBuffer rejected
    const foreignShared = runInNewContext("new SharedArrayBuffer(size)", { size: png.length });
    const sharedView = new Uint8Array(foreignShared);
    sharedView.set(png);
    expect(decodePngToRgba8(sharedView)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });

    // Cross-realm non-shared Uint8Array accepted cleanly
    const foreignBytes = runInNewContext("new Uint8Array(arr)", { arr: Array.from(png) }) as Uint8Array;
    const crossRealmRes = decodePngToRgba8(foreignBytes);
    expect(crossRealmRes.ok).toBe(true);
    if (crossRealmRes.ok) {
      expect(crossRealmRes.value.rgba).toEqual(expectedRgba);
    }
  });

  it("never inflates zTXt bomb during decodePngToRgba8, enforces limits overrides, and checks cooperative timeout", () => {
    const bomb = deflateSync(new Uint8Array(16 * 1024 * 1024));
    const pngWithZtxtBomb = cat(
      SIG,
      ihdr(1, 1, 8, 2),
      chunk("zTXt", cat(new Uint8Array([0x41, 0x00, 0x00]), bomb)),
      chunk("IDAT", deflateSync(new Uint8Array([0, 7, 8, 9]))),
      chunk("IEND"),
    );

    const start = performance.now();
    const res = decodePngToRgba8(pngWithZtxtBomb);
    const elapsedMs = performance.now() - start;
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(Array.from(res.value.rgba)).toEqual([7, 8, 9, 255]);
      expect(res.value.ancillaryChunkTypes).toEqual(["zTXt"]);
    }
    expect(elapsedMs).toBeLessThan(20);

    // Limits overrides on both decodePngToRgba8 and inspectPngMetadata
    expect(
      decodePngToRgba8(pngWithZtxtBomb, { limits: { maxFileBytes: pngWithZtxtBomb.length - 1 } }),
    ).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "FILE_TOO_LARGE" },
    });
    expect(
      inspectPngMetadata(pngWithZtxtBomb, { maxFileBytes: pngWithZtxtBomb.length - 1 }),
    ).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "FILE_TOO_LARGE" },
    });
    expect(() => inspectPngMetadata(pngWithZtxtBomb, { maxChunks: 0 })).toThrow(RangeError);

    // Cooperative timeout via mocked performance.now()
    let tick = 1000;
    const spy = vi.spyOn(performance, "now").mockImplementation(() => {
      const val = tick;
      tick += 50;
      return val;
    });
    try {
      const timedOut = decodePngToRgba8(pngWithZtxtBomb, { maxDurationMs: 10 });
      expect(timedOut).toMatchObject({
        ok: false,
        error: { code: "RESOURCE_LIMIT", reason: "DECODE_TIMEOUT" },
      });
    } finally {
      spy.mockRestore();
    }
  });

  it("hardens encodeRgba8ToPng ancillary payload validation for tEXt, iTXt, and pHYs (MEDIUM F3)", () => {
    const enc = new TextEncoder();
    const px = new Uint8Array([10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255]);

    // Valid tEXt, uncompressed UTF-8 iTXt, and 31-bit pHYs succeed
    const validRes = encodeRgba8ToPng(2, 2, px, {
      ancillaryChunks: [
        { type: "pHYs", data: new Uint8Array([0x7f, 0xff, 0xff, 0xff, 0x00, 0x00, 0x0b, 0x13, 1]) },
        { type: "tEXt", data: enc.encode("Title\0Hello world") },
        {
          type: "iTXt",
          data: cat(
            enc.encode("Comment"),
            new Uint8Array([0, 0, 0]), // NUL + compFlag=0 + compMethod=0
            enc.encode("en"),
            new Uint8Array([0]),
            enc.encode("Kommentar"),
            new Uint8Array([0]),
            enc.encode("UTF-8 café"),
          ),
        },
      ],
    });
    expect(validRes.ok).toBe(true);

    // pHYs exceeding 31-bit unsigned int (> 0x7fffffff) MUST fail
    const badPhysX = new Uint8Array([0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x13, 1]);
    const badPhysY = new Uint8Array([0x00, 0x00, 0x0b, 0x13, 0x80, 0x00, 0x00, 0x00, 1]);
    expect(encodeRgba8ToPng(2, 2, px, { ancillaryChunks: [{ type: "pHYs", data: badPhysX }] })).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_ANCILLARY_CHUNK" },
    });
    expect(encodeRgba8ToPng(2, 2, px, { ancillaryChunks: [{ type: "pHYs", data: badPhysY }] })).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "INVALID_ANCILLARY_CHUNK" },
    });

    // tEXt malformed keywords (leading space, trailing space, consecutive spaces, control byte) & embedded NUL in text
    const badTexts = [
      enc.encode(" Leading\0val"),
      enc.encode("Trailing \0val"),
      enc.encode("Double  Space\0val"),
      new Uint8Array([0x41, 0x07, 0x00, 0x56]), // control byte 0x07 in keyword
      new Uint8Array([0x41, 0x85, 0x00, 0x56]), // C1 byte 0x85 in keyword
      new Uint8Array([0x41, 0x00, 0x56, 0x00, 0x57]), // embedded NUL in text
    ];
    for (const badData of badTexts) {
      expect(encodeRgba8ToPng(2, 2, px, { ancillaryChunks: [{ type: "tEXt", data: badData }] })).toMatchObject({
        ok: false,
        error: { code: "MALFORMED_CARRIER", reason: "INVALID_ANCILLARY_CHUNK" },
      });
    }

    // iTXt compressed flag -> COMPRESSED_ITXT_FORBIDDEN
    expect(
      encodeRgba8ToPng(2, 2, px, {
        ancillaryChunks: [{ type: "iTXt", data: enc.encode("Title\0\x01\x00en\0\0body") }],
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "MALFORMED_CARRIER", reason: "COMPRESSED_ITXT_FORBIDDEN" },
    });

    // iTXt malformed method, missing NUL terminators, invalid language byte, invalid UTF-8, embedded NUL
    const badItxts = [
      enc.encode(" Leading\0\x00\x00en\0\0body"),
      enc.encode("Title\0\x00\x01en\0\0body"), // compressionMethod !== 0
      enc.encode("Title\0\x00\x00en"), // missing nul2 & nul3
      enc.encode("Title\0\x00\x00en\0noThirdNul"), // missing nul3
      new Uint8Array([0x54, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x41]), // non-ASCII control in language tag
      new Uint8Array([0x54, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x41]), // invalid UTF-8 in translated keyword
      new Uint8Array([0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfe]), // invalid UTF-8 in text
      new Uint8Array([0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x42]), // embedded NUL in text
    ];
    for (const badData of badItxts) {
      expect(encodeRgba8ToPng(2, 2, px, { ancillaryChunks: [{ type: "iTXt", data: badData }] })).toMatchObject({
        ok: false,
        error: { code: "MALFORMED_CARRIER", reason: "INVALID_ANCILLARY_CHUNK" },
      });
    }
  });

  it("streams multi-IDAT PNGs deterministically and enforces cooperative AbortSignal and maxDurationMs in encodeRgba8ToPng (HIGH F12)", () => {
    // 256x256 pseudorandom noise -> > 192 KiB compressed (> 3 full 65,536-byte IDAT chunks)
    const w = 256;
    const h = 256;
    const rgba = new Uint8Array(w * h * 4);
    let s = 0x12345678;
    for (let i = 0; i < w * h; i++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const o = i * 4;
      rgba[o] = (s >>> 24) & 0xff;
      rgba[o + 1] = (s >>> 16) & 0xff;
      rgba[o + 2] = (s >>> 8) & 0xff;
      rgba[o + 3] = 255;
    }

    const enc1 = encodeRgba8ToPng(w, h, rgba, { compressionLevel: 6 });
    const enc2 = encodeRgba8ToPng(w, h, rgba, { compressionLevel: 6 });
    expect(enc1.ok && enc2.ok).toBe(true);
    if (!enc1.ok || !enc2.ok) return;
    // Streaming deflate output is 100% deterministic
    expect(enc1.value).toEqual(enc2.value);

    // Every non-final IDAT chunk is exact IDAT_CHUNK_BYTES (65,536) and full round-trip matches
    const idatLens: number[] = [];
    for (let pos = 8; pos < enc1.value.length; ) {
      const len =
        ((enc1.value[pos]! << 24) |
          (enc1.value[pos + 1]! << 16) |
          (enc1.value[pos + 2]! << 8) |
          enc1.value[pos + 3]!) >>>
        0;
      const type = String.fromCharCode(
        enc1.value[pos + 4]!,
        enc1.value[pos + 5]!,
        enc1.value[pos + 6]!,
        enc1.value[pos + 7]!,
      );
      if (type === "IDAT") idatLens.push(len);
      pos += 12 + len;
    }
    expect(idatLens.length).toBeGreaterThanOrEqual(2);
    for (let i = 0; i < idatLens.length - 1; i++) {
      expect(idatLens[i]).toBe(65_536);
    }

    const dec = decodePngToRgba8(enc1.value);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.value.rgba).toEqual(rgba);
    }

    // Cooperative AbortSignal cancellation
    const ac = new AbortController();
    ac.abort();
    expect(encodeRgba8ToPng(w, h, rgba, { signal: ac.signal })).toMatchObject({
      ok: false,
      error: { code: "CANCELLED", reason: "ENCODE_CANCELLED" },
    });

    // Invalid maxDurationMs rejected cleanly
    expect(encodeRgba8ToPng(w, h, rgba, { maxDurationMs: 0 })).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "INVALID_LIMITS" },
    });
    expect(encodeRgba8ToPng(w, h, rgba, { maxDurationMs: 90_001 })).toMatchObject({
      ok: false,
      error: { code: "RESOURCE_LIMIT", reason: "INVALID_LIMITS" },
    });

    // Cooperative deadline timeout via mocked performance.now()
    let tick = 1000;
    const spy = vi.spyOn(performance, "now").mockImplementation(() => {
      const val = tick;
      tick += 50;
      return val;
    });
    try {
      expect(encodeRgba8ToPng(w, h, rgba, { maxDurationMs: 10 })).toMatchObject({
        ok: false,
        error: { code: "RESOURCE_LIMIT", reason: "ENCODE_TIMEOUT" },
      });
    } finally {
      spy.mockRestore();
    }
  });
});

