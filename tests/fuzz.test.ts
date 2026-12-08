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
  it("arbitrary bytes", () => fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => wellFormed(v(b))), { numRuns: 3000 }));
  it("signature + arbitrary bytes", () =>
    fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => wellFormed(v(cat(SIG, b)))), { numRuns: 3000 }));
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
      { numRuns: 5000 },
    ));
  it("random chunk length / type / crc with valid framing around", () =>
    fc.assert(
      fc.property(fc.nat(0xffffffff), fc.uint8Array({ minLength: 4, maxLength: 4 }), fc.uint8Array({ maxLength: 64 }), fc.nat(0xffffffff), (len, type, data, crcv) => {
        const raw = Uint8Array.from([(len >>> 24) & 255, (len >>> 16) & 255, (len >>> 8) & 255, len & 255, ...type, ...data, (crcv >>> 24) & 255, (crcv >>> 16) & 255, (crcv >>> 8) & 255, crcv & 255]);
        return wellFormed(v(cat(SIG, ihdr(2, 2), raw, chunk("IEND"))));
      }),
      { numRuns: 3000 },
    ));
  it("single-byte mutations of valid PNG", () =>
    fc.assert(
      fc.property(fc.nat(base.length - 1), fc.nat(255), (i, x) => {
        const m = base.slice(); m[i] = x;
        return wellFormed(v(m));
      }),
      { numRuns: 4000 },
    ));
  it("any byte flip in CRC-covered area of valid PNG is rejected", () =>
    fc.assert(
      fc.property(fc.nat(base.length - 1), fc.integer({ min: 1, max: 255 }), (i, x) => {
        const m = base.slice(); m[i] = m[i]! ^ x;
        // flips in a chunk's length field can still yield failure; every flip must fail or be benign ancillary-free => must fail
        return !v(m).ok;
      }),
      { numRuns: 4000 },
    ));
  it("truncation + extension of valid PNG", () =>
    fc.assert(fc.property(fc.nat(base.length), fc.uint8Array({ maxLength: 32 }), (n, tail) => {
      const r = v(cat(base.slice(0, n), tail));
      return wellFormed(r) && (n === base.length && tail.length === 0 ? r.ok : !r.ok);
    }), { numRuns: 2000 }));
  it("result deterministic", () =>
    fc.assert(fc.property(fc.uint8Array({ maxLength: 300 }), (b) => JSON.stringify(v(b)) === JSON.stringify(v(b)))));
});
