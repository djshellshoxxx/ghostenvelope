import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { validatePngPreflight as v, type PreflightResult } from "../src/png";
import { SIG, cat, chunk, ihdr, makePng } from "./fixtures";

const wellFormed = (r: PreflightResult): boolean =>
  r.ok ||
  (["UNSUPPORTED_FORMAT", "MALFORMED_CARRIER", "RESOURCE_LIMIT"].includes(r.error.code) &&
    typeof r.error.reason === "string" && r.error.message.length > 0);
const base = makePng(6, 5, 8, 6);

describe("property: never throws, typed result", () => {
  it("arbitrary bytes", () =>
    fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => wellFormed(v(b))), {
      seed: 20261001,
      numRuns: 3000,
    }));
  it("signature + arbitrary bytes", () =>
    fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => wellFormed(v(cat(SIG, b)))), {
      seed: 20261002,
      numRuns: 3000,
    }));
  it("random IHDR fields with valid CRC", () =>
    fc.assert(
      fc.property(fc.nat(0xffffffff), fc.nat(0xffffffff), fc.nat(255), fc.nat(255), fc.nat(255), fc.nat(255), fc.nat(255), (w, h, d, c, a, b, i) => {
        const r = v(cat(SIG, ihdr(w, h, d, c, a, b, i), chunk("IDAT", [1]), chunk("IEND")));
        if (r.ok) {
          expect(r.info.pixelCount).toBeLessThanOrEqual(16_000_000);
          expect(r.info.estimatedDecodedBytes).toBeLessThanOrEqual(128 * 1024 * 1024);
          expect(Number.isSafeInteger(r.info.estimatedDecodedBytes)).toBe(true);
        }
        return wellFormed(r);
      }),
      { seed: 20261003, numRuns: 5000 },
    ));
  it("random chunk length / type / crc with valid framing around", () =>
    fc.assert(
      fc.property(fc.nat(0xffffffff), fc.uint8Array({ minLength: 4, maxLength: 4 }), fc.uint8Array({ maxLength: 64 }), fc.nat(0xffffffff), (len, type, data, crcv) => {
        const raw = Uint8Array.from([(len >>> 24) & 255, (len >>> 16) & 255, (len >>> 8) & 255, len & 255, ...type, ...data, (crcv >>> 24) & 255, (crcv >>> 16) & 255, (crcv >>> 8) & 255, crcv & 255]);
        return wellFormed(v(cat(SIG, ihdr(2, 2), raw, chunk("IEND"))));
      }),
      { seed: 20261004, numRuns: 3000 },
    ));
  it("single-byte mutations of valid PNG", () =>
    fc.assert(
      fc.property(fc.nat(base.length - 1), fc.nat(255), (i, x) => {
        const m = base.slice(); m[i] = x;
        return wellFormed(v(m));
      }),
      { seed: 20261005, numRuns: 4000 },
    ));
  it("any byte flip in CRC-covered area of valid PNG is rejected", () =>
    fc.assert(
      fc.property(fc.nat(base.length - 1), fc.integer({ min: 1, max: 255 }), (i, x) => {
        const m = base.slice(); m[i] = m[i]! ^ x;
        // flips in a chunk's length field can still yield failure; every flip must fail or be benign ancillary-free => must fail
        return !v(m).ok;
      }),
      { seed: 20261006, numRuns: 4000 },
    ));
  it("truncation, extension and arbitrary suffix replacement", () =>
    fc.assert(fc.property(fc.nat(base.length), fc.uint8Array({ maxLength: 32 }), (n, tail) => {
      const truncated = v(base.subarray(0, n));
      const extended = v(cat(base, tail));
      const replaced = v(cat(base.subarray(0, n), tail));
      // A replacement suffix can restore the original (or another valid PNG).
      // Only genuine truncation and data after the original IEND must fail.
      return wellFormed(truncated) && wellFormed(extended) && wellFormed(replaced)
        && truncated.ok === (n === base.length)
        && extended.ok === (tail.length === 0);
    }), { numRuns: 2000, seed: -1885881829 }));
  it("accepts the CI counterexample that restores the original last CRC byte", () => {
    const restored = cat(base.subarray(0, base.length - 1), base.subarray(base.length - 1));
    expect(restored).toEqual(base);
    expect(v(restored).ok).toBe(true);
  });
  it("result deterministic", () =>
    fc.assert(fc.property(fc.uint8Array({ maxLength: 300 }), (b) => JSON.stringify(v(b)) === JSON.stringify(v(b))), {
      seed: 20261007,
      numRuns: 1000,
    }));
});

describe("structure-aware fuzz", () => {
  const ctDepth = fc.constantFrom(
    ...([[0, [1, 2, 4, 8, 16]], [2, [8, 16]], [3, [1, 2, 4, 8]], [4, [8, 16]], [6, [8, 16]]] as const).flatMap(([c, ds]) => ds.map((d) => [c, d] as const)),
  );
  it("random valid PNGs (dims, ct/depth, interlace, ancillary, multi-IDAT) always accepted with consistent info", () =>
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 300 }), fc.integer({ min: 1, max: 300 }), ctDepth, fc.boolean(), fc.array(fc.uint8Array({ maxLength: 40 }), { maxLength: 4 }), fc.integer({ min: 1, max: 3 }), (w, h, [ct, d], il, anc, nIdat) => {
        const plte = ct === 3 ? [chunk("PLTE", new Array(3 * Math.min(2 ** d, 256)).fill(7))] : [];
        const r = v(cat(SIG, ihdr(w, h, d, ct, 0, 0, il ? 1 : 0), ...plte, ...anc.map((a) => chunk("tEXt", a)), ...Array.from({ length: nIdat }, () => chunk("IDAT", [1, 2, 3])), chunk("IEND")));
        expect(r.ok).toBe(true);
        if (r.ok) {
          expect(r.info.pixelCount).toBe(w * h);
          expect(r.info.chunkCount).toBe(3 + plte.length + anc.length + nIdat - 1);
          expect(r.info.rawDecodedBytes).toBeGreaterThanOrEqual(w * h * 0 + h); // at least filter bytes
          if (!il) expect(r.info.rawDecodedBytes).toBe(h * (1 + Math.ceil((w * { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ct] * d) / 8)));
        }
      }),
      { seed: 20261008, numRuns: 3000 },
    ));
  it("mutated chunk bodies with RECOMPUTED CRC never throw and respect limits", () =>
    fc.assert(
      fc.property(fc.nat(12), fc.nat(255), fc.nat(0xffffffff), (i, x, len) => {
        // mutate IHDR payload byte then re-frame with valid CRC; also random declared len on IDAT
        const hd = [0, 0, 0, 6, 0, 0, 0, 5, 8, 6, 0, 0, 0];
        hd[i] = x;
        const r = v(cat(SIG, chunk("IHDR", hd), chunk("IDAT", [1], { len: len % 3 === 0 ? len : 1 }), chunk("IEND")));
        if (r.ok) expect(r.info.estimatedDecodedBytes).toBeLessThanOrEqual(128 * 1024 * 1024);
        return wellFormed(r);
      }),
      { seed: 20261009, numRuns: 4000 },
    ));
  it("arbitrary limit overrides: exact acceptance predicate for maxPixels and maxDecodedBytes", () => {
    const cleanInfo = v(base);
    expect(cleanInfo.ok).toBe(true);
    if (!cleanInfo.ok) return;
    const { pixelCount, estimatedDecodedBytes } = cleanInfo.info;

    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 64 }),
        fc.integer({ min: 1, max: 512 }),
        (maxPixels, maxDecodedBytes) => {
          const r = v(base, { maxPixels, maxDecodedBytes });
          expect(wellFormed(r)).toBe(true);
          const expectedOk = pixelCount <= maxPixels && estimatedDecodedBytes <= maxDecodedBytes;
          expect(r.ok).toBe(expectedOk);
          if (r.ok) {
            expect(r.info.pixelCount).toBe(pixelCount);
            expect(r.info.estimatedDecodedBytes).toBe(estimatedDecodedBytes);
          } else if (pixelCount > maxPixels) {
            expect(r.error.reason).toBe("TOO_MANY_PIXELS");
          } else {
            expect(r.error.reason).toBe("DECODED_MEMORY_EXCEEDED");
          }
          return true;
        },
      ),
      { seed: 20261010, numRuns: 2000 },
    );
  });
});
