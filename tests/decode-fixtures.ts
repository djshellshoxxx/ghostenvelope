import { deflateSync } from "node:zlib";
import { SIG, cat, chunk, ihdr } from "./fixtures.js";

export interface ScanlineSpec {
  width: number;
  height: number;
  depth: 1 | 2 | 4 | 8 | 16;
  colorType: 0 | 2 | 3 | 4 | 6;
  interlaced?: boolean;
}

// Independent Adam7 oracle: assign each coordinate in an 8x8 tile to its
// pass, rather than repeating the production start/stride size formula.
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

export function scanlineFixture(spec: ScanlineSpec, salt = 0): {
  raw: Uint8Array;
  rowOffsets: number[];
  rowPasses: number[];
} {
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[spec.colorType];
  const rowBytes: number[] = [];
  const rowPasses: number[] = [];
  for (let pass = 0; pass < (spec.interlaced ? 7 : 1); pass++) {
    for (let y = 0; y < spec.height; y++) {
      let pixels = spec.width;
      if (spec.interlaced) {
        pixels = 0;
        for (let x = 0; x < spec.width; x++) {
          if (PASS_TILE[y % 8]![x % 8] === pass) pixels++;
        }
      }
      if (pixels > 0) {
        rowBytes.push(Math.ceil(pixels * channels * spec.depth / 8));
        rowPasses.push(pass);
      }
    }
  }
  const raw = new Uint8Array(rowBytes.reduce((sum, n) => sum + n + 1, 0));
  const rowOffsets: number[] = [];
  let offset = 0;
  for (const [row, length] of rowBytes.entries()) {
    rowOffsets.push(offset);
    raw[offset++] = (row + salt) % 5;
    for (let i = 0; i < length; i++) raw[offset++] = (i * 73 + row * 29 + salt) & 255;
  }
  return { raw, rowOffsets, rowPasses };
}

/** Frames one IDAT zlib stream; no claim of palette/pixel semantic validity. */
export function pngWithIdat(
  spec: ScanlineSpec,
  compressed: Uint8Array,
  splitBytes?: number,
  emptyChunks = false,
): Uint8Array {
  const chunks: Uint8Array[] = [];
  if (emptyChunks) chunks.push(chunk("IDAT"));
  if (compressed.length === 0) chunks.push(chunk("IDAT"));
  const step = splitBytes ?? Math.max(1, compressed.length);
  for (let i = 0; i < compressed.length; i += step) {
    chunks.push(chunk("IDAT", compressed.subarray(i, i + step)));
    if (emptyChunks) chunks.push(chunk("IDAT"));
  }
  const palette = spec.colorType === 3
    ? [chunk("PLTE", new Uint8Array(3 * (2 ** spec.depth)))]
    : [];
  return cat(
    SIG,
    ihdr(spec.width, spec.height, spec.depth, spec.colorType, 0, 0, spec.interlaced ? 1 : 0),
    ...palette,
    ...chunks,
    chunk("IEND"),
  );
}

export function scanlinePng(spec: ScanlineSpec, salt = 0): Uint8Array {
  return pngWithIdat(spec, deflateSync(scanlineFixture(spec, salt).raw));
}
