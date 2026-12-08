import { describe, expect, it } from "vitest";
import { validatePngPreflight as v, resolveLimits, DEFAULT_PNG_LIMITS } from "../src/png";
import { SIG, cat, chunk, ihdr, makePng, be32 } from "./fixtures";
import { deflateSync } from "node:zlib";

const err = (b: Uint8Array, l = {}) => {
  const r = v(b, l);
  if (r.ok) throw new Error("expected failure");
  return r.error;
};
const idat = chunk("IDAT", deflateSync(new Uint8Array(100)));

describe("valid fixtures", () => {
  const cases: [number, number[]][] = [[0, [1, 2, 4, 8, 16]], [2, [8, 16]], [3, [1, 2, 4, 8]], [4, [8, 16]], [6, [8, 16]]];
  for (const [ct, depths] of cases) for (const d of depths) {
    it(`ct${ct} depth${d}`, () => {
      const r = v(makePng(5, 3, d, ct));
      expect(r.ok).toBe(true);
      if (r.ok) { expect(r.info.width).toBe(5); expect(r.info.colorType).toBe(ct); expect(r.info.pixelCount).toBe(15); }
    });
  }
  it("computes raw size exactly (rgb8 4x4 = 4*(1+12))", () => {
    const r = v(makePng());
    expect(r.ok && r.info.rawDecodedBytes).toBe(52);
    expect(r.ok && r.info.estimatedDecodedBytes).toBe(52 + 64);
  });
  it("accepts ancillary chunks and interlace", () => {
    const b = cat(SIG, ihdr(8, 8, 8, 2, 0, 0, 1), chunk("tEXt", [65, 0, 66]), idat, chunk("IEND"));
    const r = v(b);
    expect(r.ok && r.info.interlaced).toBe(true);
  });
  it("Adam7 1x1 = 7 passes only first non-empty", () => {
    const r = v(cat(SIG, ihdr(1, 1, 8, 0, 0, 0, 1), idat, chunk("IEND")));
    expect(r.ok && r.info.rawDecodedBytes).toBe(2);
  });
});

describe("invalid headers", () => {
  it("non-bytes", () => expect(err("x" as never).reason).toBe("NOT_BYTES"));
  it("empty", () => expect(err(new Uint8Array()).code).toBe("UNSUPPORTED_FORMAT"));
  it("short", () => expect(err(SIG.slice(0, 5)).reason).toBe("TRUNCATED"));
  it("bad sig", () => { const b = makePng(); b[1] = 0; expect(err(b).reason).toBe("BAD_SIGNATURE"); });
  it("signature only", () => expect(err(SIG).reason).toBe("TRUNCATED"));
  it("first chunk not IHDR", () => expect(err(cat(SIG, idat, chunk("IEND"))).reason).toBe("MISSING_IHDR"));
  it("IHDR bad length", () => expect(err(cat(SIG, chunk("IHDR", [0, 1]), idat, chunk("IEND"))).reason).toBe("BAD_IHDR_LENGTH"));
  it("zero width", () => expect(err(cat(SIG, ihdr(0, 1), idat, chunk("IEND"))).reason).toBe("ZERO_DIMENSION"));
  it("zero height", () => expect(err(cat(SIG, ihdr(1, 0), idat, chunk("IEND"))).reason).toBe("ZERO_DIMENSION"));
  it("bad color type", () => expect(err(cat(SIG, ihdr(1, 1, 8, 5), idat, chunk("IEND"))).reason).toBe("BAD_COLOR_TYPE"));
  it("bad depth for ct", () => expect(err(cat(SIG, ihdr(1, 1, 4, 2), idat, chunk("IEND"))).reason).toBe("BAD_BIT_DEPTH"));
  it("depth 3", () => expect(err(cat(SIG, ihdr(1, 1, 3, 0), idat, chunk("IEND"))).reason).toBe("BAD_BIT_DEPTH"));
  it("bad compression", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2, 1), idat, chunk("IEND"))).reason).toBe("BAD_COMPRESSION_METHOD"));
  it("bad filter", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2, 0, 1), idat, chunk("IEND"))).reason).toBe("BAD_FILTER_METHOD"));
  it("bad interlace", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2, 0, 0, 2), idat, chunk("IEND"))).reason).toBe("BAD_INTERLACE_METHOD"));
  it("bad IHDR crc", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2, 0, 0, 0, { crc: 1 }), idat, chunk("IEND"))).reason).toBe("BAD_CRC"));
  it("duplicate IHDR", () => expect(err(cat(SIG, ihdr(1, 1), ihdr(1, 1), idat, chunk("IEND"))).reason).toBe("DUPLICATE_CHUNK"));
});

describe("chunk structure", () => {
  it("length > remaining", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IDAT", [1, 2], { len: 50 }), chunk("IEND"))).reason).toBe("CHUNK_OVERRUN"));
  it("length 0xFFFFFFFF", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IDAT", [1], { len: 0xffffffff }))).reason).toBe("CHUNK_LENGTH_INVALID"));
  it("length 0x7FFFFFFF overrun", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IDAT", [1], { len: 0x7fffffff }))).reason).toBe("CHUNK_OVERRUN"));
  it("truncated mid chunk", () => { const b = makePng(); expect(err(b.slice(0, b.length - 6)).code).toBe("MALFORMED_CARRIER"); });
  it("truncated every prefix never ok", () => { const b = makePng(); for (let i = 0; i < b.length; i++) expect(v(b.slice(0, i)).ok).toBe(false); });
  it("bad CRC", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IDAT", [1], { crc: 9 }), chunk("IEND"))).reason).toBe("BAD_CRC"));
  it("bad chunk type chars", () => expect(err(cat(SIG, ihdr(1, 1), chunk("ID4T", [1]), chunk("IEND"))).reason).toBe("BAD_CHUNK_TYPE"));
  it("reserved bit lowercase", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IDat", [1]), chunk("IEND"))).reason).toBe("BAD_CHUNK_TYPE"));
  it("trailing data", () => expect(err(cat(makePng(), Uint8Array.from([0]))).reason).toBe("TRAILING_DATA"));
  it("trailing chunk after IEND", () => expect(err(cat(makePng(), chunk("tEXt", [1]))).reason).toBe("TRAILING_DATA"));
  it("missing IEND", () => expect(err(cat(SIG, ihdr(1, 1), idat)).reason).toBe("MISSING_IEND"));
  it("missing IDAT", () => expect(err(cat(SIG, ihdr(1, 1), chunk("IEND"))).reason).toBe("MISSING_IDAT"));
  it("IEND nonzero length", () => expect(err(cat(SIG, ihdr(1, 1), idat, chunk("IEND", [1]))).reason).toBe("CHUNK_LENGTH_INVALID"));
  it("non-contiguous IDAT", () => expect(err(cat(SIG, ihdr(1, 1), idat, chunk("tEXt", [1]), idat, chunk("IEND"))).reason).toBe("CHUNK_ORDER"));
  it("contiguous multi IDAT ok", () => expect(v(cat(SIG, ihdr(1, 1), idat, idat, chunk("IEND"))).ok).toBe(true));
  it("unknown critical", () => expect(err(cat(SIG, ihdr(1, 1), chunk("ABCD", [1]), idat, chunk("IEND"))).reason).toBe("UNKNOWN_CRITICAL_CHUNK"));
  it("palette missing for ct3", () => expect(err(cat(SIG, ihdr(1, 1, 8, 3), idat, chunk("IEND"))).reason).toBe("BAD_PALETTE"));
  it("palette not mult of 3", () => expect(err(cat(SIG, ihdr(1, 1, 8, 3), chunk("PLTE", [1, 2]), idat, chunk("IEND"))).reason).toBe("BAD_PALETTE"));
  it("palette too big for depth", () => expect(err(cat(SIG, ihdr(1, 1, 1, 3), chunk("PLTE", new Array(9).fill(0)), idat, chunk("IEND"))).reason).toBe("BAD_PALETTE"));
  it("palette forbidden in gray", () => expect(err(cat(SIG, ihdr(1, 1, 8, 0), chunk("PLTE", [0, 0, 0]), idat, chunk("IEND"))).reason).toBe("BAD_PALETTE"));
  it("palette after IDAT", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2), idat, chunk("PLTE", [0, 0, 0]), chunk("IEND"))).reason).toBe("CHUNK_ORDER"));
  it("duplicate palette", () => expect(err(cat(SIG, ihdr(1, 1, 8, 2), chunk("PLTE", [0, 0, 0]), chunk("PLTE", [0, 0, 0]), idat, chunk("IEND"))).reason).toBe("DUPLICATE_CHUNK"));
});

describe("APNG", () => {
  for (const t of ["acTL", "fcTL", "fdAT"]) it(`rejects ${t}`, () => {
    const b = cat(SIG, ihdr(1, 1), chunk("acTL", [0, 0, 0, 2, 0, 0, 0, 0]), idat, chunk("IEND"));
    const r = err(t === "acTL" ? b : cat(SIG, ihdr(1, 1), idat, chunk(t, [0, 0, 0, 0]), chunk("IEND")));
    expect(r.reason).toBe("ANIMATED_PNG");
    expect(r.code).toBe("UNSUPPORTED_FORMAT");
  });
});

describe("limits", () => {
  it("file size", () => expect(err(makePng(), { maxFileBytes: 20 }).reason).toBe("FILE_TOO_LARGE"));
  it("width", () => expect(err(makePng(10, 1), { maxWidth: 9 }).reason).toBe("DIMENSION_TOO_LARGE"));
  it("pixels", () => expect(err(makePng(10, 10), { maxPixels: 99 }).reason).toBe("TOO_MANY_PIXELS"));
  it("memory", () => expect(err(makePng(10, 10), { maxDecodedBytes: 100 }).reason).toBe("DECODED_MEMORY_EXCEEDED"));
  it("chunks", () => expect(err(makePng(), { maxChunks: 2 }).reason).toBe("TOO_MANY_CHUNKS"));
  it("exact boundary accepted", () => expect(v(makePng(10, 10), { maxPixels: 100 }).ok).toBe(true));
  it("2^31-1 dims rejected by default, no overflow", () => {
    const r = err(cat(SIG, ihdr(0x7fffffff, 0x7fffffff), idat, chunk("IEND")));
    expect(r.code).toBe("RESOURCE_LIMIT");
  });
  it("dims > 2^31-1 under hard-max limits still rejected by pixel/memory", () => {
    const r = err(cat(SIG, ihdr(0x7fffffff, 0x7fffffff), idat, chunk("IEND")), { maxWidth: 0x7fffffff, maxHeight: 0x7fffffff, maxPixels: 2 ** 32 });
    expect(r.reason).toBe("TOO_MANY_PIXELS");
  });
  it("memory overflow check beyond 2^53 with 16-bit RGBA", () => {
    const r = err(cat(SIG, ihdr(0x7fffffff, 0x7fffffff, 16, 6), idat, chunk("IEND")), { maxWidth: 0x7fffffff, maxHeight: 0x7fffffff, maxPixels: 2 ** 32 });
    expect(r.code).toBe("RESOURCE_LIMIT");
  });
  it("wide but small image: memory limit", () => {
    const r = err(cat(SIG, ihdr(0x7fffffff, 1, 16, 6), idat, chunk("IEND")), { maxWidth: 0x7fffffff, maxPixels: 2 ** 32, maxDecodedBytes: 2 ** 32 });
    expect(r.reason).toBe("DECODED_MEMORY_EXCEEDED");
  });
  it("invalid limits throw RangeError", () => {
    for (const bad of [0, -1, 1.5, NaN, Infinity, 2 ** 60]) expect(() => resolveLimits({ maxPixels: bad })).toThrow(RangeError);
    expect(() => resolveLimits({ maxFileBytes: 2 ** 40 })).toThrow(RangeError);
  });
  it("defaults frozen", () => expect(Object.isFrozen(DEFAULT_PNG_LIMITS)).toBe(true));
  it("does not mutate input", () => { const b = makePng(); const c = b.slice(); v(b); expect(b).toEqual(c); });
  it("error never contains file bytes", () => {
    const b = cat(SIG, ihdr(1, 1), chunk("tEXt", [...Buffer.from("SECRETMETA")]), chunk("ABCD", [1]), idat, chunk("IEND"));
    expect(JSON.stringify(err(b))).not.toContain("SECRET");
  });
  void be32;
});
