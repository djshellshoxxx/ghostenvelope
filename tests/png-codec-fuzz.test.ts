import { deflateSync } from "node:zlib";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
  validatePngPreflight,
  type PngInfo,
} from "../src/png/index.js";
import { APP_PNG_LIMITS, type Result } from "../src/shared/index.js";
import { cat, chunk, ihdr, SIG } from "./fixtures.js";

const VALID_CODES = new Set([
  "UNSUPPORTED_FORMAT",
  "UNSUPPORTED_VERSION",
  "MALFORMED_CARRIER",
  "MALFORMED_ENVELOPE",
  "MALFORMED_PAYLOAD",
  "CAPACITY_EXCEEDED",
  "AUTHENTICATION_FAILED",
  "RESOURCE_LIMIT",
  "CANCELLED",
  "INVALID_KEY",
  "GHOSTPAY_VALIDATION_FAILED",
]);

function assertWellFormedResult<T>(res: Result<T>): void {
  expect(typeof res.ok).toBe("boolean");
  if (!res.ok) {
    expect(VALID_CODES.has(res.error.code)).toBe(true);
    expect(typeof res.error.reason).toBe("string");
    expect(res.error.reason.length).toBeGreaterThan(0);
    expect(typeof res.error.message).toBe("string");
    expect(res.error.message.length).toBeGreaterThan(0);
  }
}

describe("PNG codec & metadata seeded fast-check fuzzing (2,500+ runs)", () => {
  it("never throws on arbitrary random bytes (800 runs)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 512 }), (bytes) => {
        const dec = decodePngToRgba8(bytes);
        assertWellFormedResult(dec);
        const meta = inspectPngMetadata(bytes);
        assertWellFormedResult(meta);
        // Arbitrary bytes cannot pass decode if metadata preflight failed
        if (!meta.ok) {
          expect(dec.ok).toBe(false);
        }
      }),
      { seed: 20261209, numRuns: 800 },
    );
  });

  it("never throws on mutated valid PNGs (700 runs)", () => {
    const baseImages: Uint8Array[] = [];
    for (const [w, h, allOpaque] of [
      [3, 3, true],
      [7, 5, false],
      [1, 1, true],
    ] as const) {
      const rgba = new Uint8Array(w * h * 4);
      for (let i = 0; i < w * h; i++) {
        rgba[i * 4] = (i * 37) & 0xff;
        rgba[i * 4 + 1] = (i * 73) & 0xff;
        rgba[i * 4 + 2] = (i * 113) & 0xff;
        rgba[i * 4 + 3] = allOpaque ? 255 : (i % 3 === 0 ? 0 : 180);
      }
      const enc = encodeRgba8ToPng(w, h, rgba);
      if (enc.ok) baseImages.push(enc.value);
    }

    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: baseImages.length - 1 }),
        fc.constantFrom("flip", "truncate", "append", "splice", "rechunk-corrupt-idat"),
        fc.integer({ min: 0, max: 10_000 }),
        fc.integer({ min: 0, max: 255 }),
        fc.uint8Array({ minLength: 1, maxLength: 32 }),
        (baseIdx, mode, posSeed, byteVal, extra) => {
          const base = baseImages[baseIdx]!;
          let mutated: Uint8Array;
          if (mode === "flip") {
            mutated = base.slice();
            const flipIdx = posSeed % mutated.length;
            mutated[flipIdx] = (mutated[flipIdx]! ^ (byteVal | 1)) & 0xff;
          } else if (mode === "truncate") {
            const cut = posSeed % base.length;
            mutated = base.subarray(0, cut);
          } else if (mode === "append") {
            mutated = cat(base, extra);
          } else if (mode === "splice") {
            const at = posSeed % base.length;
            mutated = cat(base.subarray(0, at), extra, base.subarray(at));
          } else {
            // Valid CRC around corrupted IDAT payload
            mutated = cat(
              SIG,
              ihdr(3, 3, 8, 2),
              chunk("IDAT", extra),
              chunk("IEND"),
            );
          }

          const dec = decodePngToRgba8(mutated);
          assertWellFormedResult(dec);
          if (dec.ok) {
            expect(dec.value.rgba.length).toBe(dec.value.width * dec.value.height * 4);
          }
          const meta = inspectPngMetadata(mutated);
          assertWellFormedResult(meta);
        },
      ),
      { seed: 20261210, numRuns: 700 },
    );
  });

  it("preserves exact RGBA8 round-trip identity & canonical encoding across compression levels (500 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 24 }),
        fc.constantFrom("opaque", "mixed", "transparent"),
        fc.constantFrom(0 as const, 3 as const, 6 as const, 9 as const),
        fc.integer({ min: 0, max: 0xffffffff }),
        (width, height, alphaMode, compressionLevel, prngSeed) => {
          const rgba = new Uint8Array(width * height * 4);
          const expected = new Uint8Array(width * height * 4);
          let s = prngSeed >>> 0;
          const nextByte = (): number => {
            s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
            return (s >>> 24) & 0xff;
          };

          let allOpaque = true;
          for (let i = 0; i < width * height; i++) {
            const r = nextByte();
            const g = nextByte();
            const b = nextByte();
            let a = 255;
            if (alphaMode === "transparent") {
              a = nextByte() < 128 ? 0 : 255;
            } else if (alphaMode === "mixed") {
              const m = nextByte() % 4;
              a = m === 0 ? 0 : m === 1 ? 255 : (nextByte() % 254) + 1;
            }
            if (a !== 255) allOpaque = false;

            const o = i * 4;
            rgba[o] = r;
            rgba[o + 1] = g;
            rgba[o + 2] = b;
            rgba[o + 3] = a;

            if (a === 0) {
              expected[o] = 0;
              expected[o + 1] = 0;
              expected[o + 2] = 0;
              expected[o + 3] = 0;
            } else {
              expected[o] = r;
              expected[o + 1] = g;
              expected[o + 2] = b;
              expected[o + 3] = a;
            }
          }

          const inputCopy = rgba.slice();
          const enc = encodeRgba8ToPng(width, height, rgba, { compressionLevel });
          expect(enc.ok).toBe(true);
          if (!enc.ok) return;

          // Input buffer is never mutated
          expect(rgba).toEqual(inputCopy);

          const pre = validatePngPreflight(enc.value, APP_PNG_LIMITS);
          expect(pre.ok).toBe(true);
          if (pre.ok) {
            expect(pre.info.colorType).toBe(allOpaque ? 2 : 6);
            expect(pre.info.bitDepth).toBe(8);
            expect(pre.info.interlaced).toBe(false);
          }

          const meta = inspectPngMetadata(enc.value);
          expect(meta.ok).toBe(true);
          if (meta.ok) {
            expect(meta.value.ancillaryChunks).toEqual([]);
            expect(meta.value.hasCompressedText).toBe(false);
            expect(meta.value.hasExif).toBe(false);
          }

          const dec = decodePngToRgba8(enc.value);
          expect(dec.ok).toBe(true);
          if (dec.ok) {
            expect(dec.value.width).toBe(width);
            expect(dec.value.height).toBe(height);
            expect(dec.value.ancillaryChunkTypes).toEqual([]);
            expect(dec.value.rgba).toEqual(expected);
          }
        },
      ),
      { seed: 20261211, numRuns: 500 },
    );
  });

  it("enforces strict tRNS and PLTE invariants under random mutations (500 runs)", () => {
    fc.assert(
      fc.property(
        fc.constantFrom<PngInfo["colorType"]>(0, 2, 3, 4, 6),
        fc.integer({ min: 1, max: 16 }), // palette entries (for type 3)
        fc.uint8Array({ minLength: 0, maxLength: 20 }), // tRNS payload
        fc.constantFrom("before-plte", "after-plte", "after-idat", "duplicate"),
        fc.integer({ min: 0, max: 255 }), // pixel sample/index
        (colorType, plteEntries, trnsBytes, trnsPos, pixelVal) => {
          const width = 2;
          const height = 1;
          const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[colorType];
          const raw = new Uint8Array(1 + width * channels);
          raw[0] = 0; // None filter
          for (let i = 1; i < raw.length; i++) raw[i] = pixelVal;

          const plteData = new Uint8Array(plteEntries * 3);
          for (let i = 0; i < plteData.length; i++) plteData[i] = (i * 41 + 7) & 0xff;

          const trnsChunk = chunk("tRNS", trnsBytes);
          const idatChunk = chunk("IDAT", deflateSync(raw));
          const parts: Uint8Array[] = [SIG, ihdr(width, height, 8, colorType)];

          if (colorType === 3) {
            if (trnsPos === "before-plte") {
              parts.push(trnsChunk, chunk("PLTE", plteData), idatChunk);
            } else if (trnsPos === "after-plte") {
              parts.push(chunk("PLTE", plteData), trnsChunk, idatChunk);
            } else if (trnsPos === "after-idat") {
              parts.push(chunk("PLTE", plteData), idatChunk, trnsChunk);
            } else {
              parts.push(chunk("PLTE", plteData), trnsChunk, trnsChunk, idatChunk);
            }
          } else {
            if (trnsPos === "after-idat") {
              parts.push(idatChunk, trnsChunk);
            } else if (trnsPos === "duplicate") {
              parts.push(trnsChunk, trnsChunk, idatChunk);
            } else {
              parts.push(trnsChunk, idatChunk);
            }
          }
          parts.push(chunk("IEND"));

          const png = cat(...parts);
          const dec = decodePngToRgba8(png);
          assertWellFormedResult(dec);

          // Determine exact expected validity according to PNG + GE05-C rules
          const isDuplicate = trnsPos === "duplicate";
          const isAfterIdat = trnsPos === "after-idat";
          const isBeforePlteOnIndexed = colorType === 3 && trnsPos === "before-plte";
          const isForbiddenColorType = colorType === 4 || colorType === 6;
          const badLength =
            (colorType === 0 && trnsBytes.length !== 2) ||
            (colorType === 2 && trnsBytes.length !== 6) ||
            (colorType === 3 && (trnsBytes.length === 0 || trnsBytes.length > plteEntries));
          const badPaletteIndex = colorType === 3 && pixelVal >= plteEntries;

          const shouldSucceed =
            !isDuplicate &&
            !isAfterIdat &&
            !isBeforePlteOnIndexed &&
            !isForbiddenColorType &&
            !badLength &&
            !badPaletteIndex;

          expect(dec.ok).toBe(shouldSucceed);
          if (!shouldSucceed && !dec.ok) {
            expect(dec.error.code).toBe("MALFORMED_CARRIER");
            if (isDuplicate) {
              // Note: for duplicate on type 3 with invalid first tRNS, first tRNS fails earlier;
              // if first tRNS was valid, second fails with DUPLICATE_TRNS.
              if (!isForbiddenColorType && !badLength) {
                expect(dec.error.reason).toBe("DUPLICATE_TRNS");
              }
            } else if (isAfterIdat || isBeforePlteOnIndexed) {
              expect(dec.error.reason).toBe("CHUNK_ORDER");
            } else if (isForbiddenColorType || badLength) {
              expect(dec.error.reason).toBe("BAD_TRNS");
            } else if (badPaletteIndex) {
              expect(dec.error.reason).toBe("BAD_PALETTE_INDEX");
            }
          }
        },
      ),
      { seed: 20261212, numRuns: 500 },
    );
  });
});
