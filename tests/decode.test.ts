import { deflateRawSync, deflateSync, gzipSync, inflateSync } from "node:zlib";
import fc from "fast-check";
import { afterEach, describe, expect, it, vi } from "vitest";
import { validatePngDecode } from "../src/png/decode.js";
import { validatePngPreflight } from "../src/png/preflight.js";
import { cat } from "./fixtures.js";
import { pngWithIdat, scanlineFixture, scanlinePng, type ScanlineSpec } from "./decode-fixtures.js";

// Observe caller-owned buffers while still running the actual pako inflater.
const inflateProbe = vi.hoisted(() => ({
  observe: undefined as undefined | ((stream: { output: Uint8Array; avail_out: number }) => void),
}));
vi.mock("pako", async (importOriginal) => {
  const actual = await importOriginal<typeof import("pako")>();
  return {
    ...actual,
    zlibInflate: (...args: Parameters<typeof actual.zlibInflate>) => {
      inflateProbe.observe?.(args[0]);
      return actual.zlibInflate(...args);
    },
  };
});

const RGB: ScanlineSpec = { width: 3, height: 2, depth: 8, colorType: 2 };
const TINY: ScanlineSpec = { width: 1, height: 1, depth: 8, colorType: 2 };
const FORMATS = [
  [0, 1], [0, 2], [0, 4], [0, 8], [0, 16],
  [2, 8], [2, 16], [3, 1], [3, 2], [3, 4], [3, 8],
  [4, 8], [4, 16], [6, 8], [6, 16],
] as const;

afterEach(() => {
  inflateProbe.observe = undefined;
  vi.restoreAllMocks();
});

function rejectIdat(compressed: Uint8Array, reason: string, spec = RGB): void {
  const bytes = pngWithIdat(spec, compressed);
  // These vectors specifically cross the preflight/decode boundary: their PNG
  // framing and chunk CRCs are valid even though their IDAT data is not.
  expect(validatePngPreflight(bytes).ok).toBe(true);
  const result = validatePngDecode(bytes);
  expect(result).toMatchObject({ ok: false, error: { reason } });
  expect(result).not.toHaveProperty("decodedBytes");
  expect(result).not.toHaveProperty("info");
}

describe("bounded IDAT validation: scanline streams", () => {
  for (const [colorType, depth] of FORMATS) {
    for (const interlaced of [false, true]) {
      it(`accepts ${colorType}/${depth}, interlaced=${interlaced}, including empty Adam7 passes`, () => {
        // Small dimensions stress partial tiles and passes with no scanlines.
        for (let width = 1; width <= 8; width++) {
          for (let height = 1; height <= 8; height++) {
            const spec = { width, height, colorType, depth, interlaced };
            const { raw, rowOffsets } = scanlineFixture(spec, 3);
            const result = validatePngDecode(pngWithIdat(spec, deflateSync(raw)));
            expect(result).toMatchObject({
              ok: true, decodedBytes: raw.length, scanlineCount: rowOffsets.length,
              info: { width, height, colorType, bitDepth: depth, interlaced, rawDecodedBytes: raw.length },
            });
          }
        }
      });
    }
  }

  it("handles zlib header, deflate blocks and Adler checksum split at every byte with empty IDATs", () => {
    const { raw, rowOffsets } = scanlineFixture({ ...RGB, interlaced: true });
    const bytes = pngWithIdat({ ...RGB, interlaced: true }, deflateSync(raw), 1, true);
    expect(validatePngDecode(bytes)).toMatchObject({
      ok: true, decodedBytes: raw.length, scanlineCount: rowOffsets.length,
    });
  });

  it("handles rows and filter markers crossing the fixed output-buffer boundary", () => {
    const spec: ScanlineSpec = { width: 8192, height: 3, depth: 8, colorType: 6 };
    const { raw, rowOffsets } = scanlineFixture(spec);
    expect(rowOffsets).toEqual([0, 32769, 65538]);
    expect(validatePngDecode(pngWithIdat(spec, deflateSync(raw), 17))).toMatchObject({
      ok: true, decodedBytes: raw.length, scanlineCount: 3,
    });
    raw[rowOffsets[1]!] = 5;
    rejectIdat(deflateSync(raw), "BAD_FILTER", spec);
  });

  it("accepts an exact 32 KiB output boundary and verifies its following zlib trailer", () => {
    const spec: ScanlineSpec = { width: 8191, height: 4, depth: 1, colorType: 0 };
    // 1024 packed bytes + filter byte per row, deliberately not output-aligned.
    // Use an independent dimension choice for exactly one 32768-byte row.
    const exact: ScanlineSpec = { ...spec, width: 32767, height: 1, depth: 8 };
    const { raw } = scanlineFixture(exact);
    expect(raw.length).toBe(32768);
    expect(validatePngDecode(pngWithIdat(exact, deflateSync(raw)), {
      limits: { maxWidth: exact.width },
    })).toMatchObject({ ok: true, decodedBytes: 32768, scanlineCount: 1 });
  });

  it("accepts a bounded Uint8Array view without inspecting prefix/suffix bytes", () => {
    const png = scanlinePng(RGB);
    const backing = cat(new Uint8Array(19).fill(255), png, new Uint8Array(31).fill(255));
    const view = backing.subarray(19, 19 + png.length);
    const before = backing.slice();
    expect(validatePngDecode(view).ok).toBe(true);
    expect(backing).toEqual(before);
  });
});

describe("bounded IDAT validation: malformed compressed data", () => {
  const raw = scanlineFixture(RGB).raw;
  const compressed = deflateSync(raw);

  it("rejects empty IDAT data", () => rejectIdat(new Uint8Array(), "TRUNCATED_ZLIB_STREAM"));
  it("rejects garbage despite correct PNG CRC", () => rejectIdat(new Uint8Array([1, 2, 3, 4]), "INVALID_ZLIB_STREAM"));
  it("rejects raw DEFLATE instead of zlib", () => rejectIdat(deflateRawSync(raw), "INVALID_ZLIB_STREAM"));
  it("rejects gzip instead of zlib", () => rejectIdat(gzipSync(raw), "INVALID_ZLIB_STREAM"));
  it("rejects a preset dictionary", () => rejectIdat(deflateSync(raw, { dictionary: new Uint8Array([1, 2, 3, 4]) }), "INVALID_ZLIB_STREAM"));

  it("rejects an invalid zlib header check", () => {
    const bad = Uint8Array.from(compressed);
    bad[1] = bad[1]! ^ 1;
    rejectIdat(bad, "INVALID_ZLIB_STREAM");
  });

  it("rejects unsupported compression method even when FCHECK is valid", () => {
    const bad = Uint8Array.from(compressed);
    bad[0] = 0x79;
    bad[1] = (31 - ((bad[0]! << 8) % 31)) % 31;
    rejectIdat(bad, "INVALID_ZLIB_STREAM");
  });

  it("rejects a zlib window larger than PNG permits", () => {
    const bad = Uint8Array.from(compressed);
    bad[0] = 0x88;
    bad[1] = (31 - ((bad[0]! << 8) % 31)) % 31;
    rejectIdat(bad, "INVALID_ZLIB_STREAM");
  });

  it("rejects a corrupt Adler-32 even though all pixels were inflated", () => {
    const bad = Uint8Array.from(compressed);
    bad[bad.length - 1] = bad[bad.length - 1]! ^ 1;
    rejectIdat(bad, "INVALID_ZLIB_STREAM");
  });

  it("rejects every compressed-stream truncation with intact PNG framing", () => {
    for (let end = 0; end < compressed.length; end++) {
      rejectIdat(compressed.subarray(0, end), "TRUNCATED_ZLIB_STREAM");
    }
  });

  it("rejects trailing compressed bytes in the same IDAT", () => {
    for (const trailing of [new Uint8Array([0]), new Uint8Array([42]), compressed]) {
      rejectIdat(cat(compressed, trailing), "TRAILING_COMPRESSED_DATA");
    }
  });

  it("rejects a second complete zlib stream at an IDAT boundary", () => {
    const joined = cat(compressed, compressed);
    const png = pngWithIdat(RGB, joined, compressed.length, true);
    expect(validatePngPreflight(png).ok).toBe(true);
    expect(validatePngDecode(png)).toMatchObject({ ok: false, error: { reason: "TRAILING_COMPRESSED_DATA" } });
  });

  it("rejects a valid zlib stream that produces too few scanline bytes", () => {
    rejectIdat(deflateSync(raw.subarray(0, raw.length - 1)), "DECODED_LENGTH_MISMATCH");
    rejectIdat(deflateSync(new Uint8Array()), "DECODED_LENGTH_MISMATCH");
  });

  it("rejects one extra inflated byte", () => {
    rejectIdat(deflateSync(cat(raw, new Uint8Array([0]))), "INFLATED_DATA_EXCEEDED");
  });

  it("stops a small compressed bomb at the 1x1 IHDR budget", () => {
    const bomb = deflateSync(new Uint8Array(16 * 1024 * 1024));
    expect(bomb.length).toBeLessThan(32 * 1024);
    const png = pngWithIdat(TINY, bomb);
    expect(validatePngPreflight(png).ok).toBe(true);
    const observed: { allocation: number; writable: number }[] = [];
    inflateProbe.observe = (stream) => {
      observed.push({ allocation: stream.output.byteLength, writable: stream.avail_out });
    };
    expect(validatePngDecode(png)).toMatchObject({
      ok: false, error: { code: "RESOURCE_LIMIT", reason: "INFLATED_DATA_EXCEEDED" },
    });
    // Observe the actual inflater seam: four declared raw bytes plus a single
    // overflow-detection byte, in a fixed scratch buffer. No 16 MiB output.
    expect(observed).toEqual([{ allocation: 32768, writable: 5 }]);
  });

  it("rejects every unsupported filter value", () => {
    for (let filter = 5; filter <= 255; filter++) {
      const bad = raw.slice();
      bad[0] = filter;
      rejectIdat(deflateSync(bad), "BAD_FILTER");
    }
  });

  it("checks filters in the final scanline and every nonempty Adam7 pass", () => {
    const spec = { ...RGB, width: 9, height: 9, interlaced: true };
    const fixture = scanlineFixture(spec);
    expect(new Set(fixture.rowPasses).size).toBe(7);
    const rows = [...new Set(fixture.rowPasses.map((pass) => fixture.rowPasses.indexOf(pass))), fixture.rowOffsets.length - 1];
    for (const row of rows) {
      const bad = fixture.raw.slice();
      bad[fixture.rowOffsets[row]!] = 255;
      rejectIdat(deflateSync(bad), "BAD_FILTER", spec);
    }
  });
});

describe("bounded IDAT validation: limits and lifetime", () => {
  it("propagates preflight failures without inflating", () => {
    const png = scanlinePng(RGB);
    const options = { maxFileBytes: png.length - 1 };
    expect(validatePngDecode(png, { limits: options })).toEqual(validatePngPreflight(png, options));
    expect(validatePngDecode(new Uint8Array([1, 2, 3]))).toEqual(validatePngPreflight(new Uint8Array([1, 2, 3])));
    expect(validatePngDecode(null as unknown as Uint8Array)).toMatchObject({ ok: false, error: { reason: "NOT_BYTES" } });
  });

  it("enforces the exact configured decoded-memory threshold", () => {
    const png = scanlinePng(RGB);
    const required = scanlineFixture(RGB).raw.length + RGB.width * RGB.height * 4;
    expect(validatePngDecode(png, { limits: { maxDecodedBytes: required } }).ok).toBe(true);
    expect(validatePngDecode(png, { limits: { maxDecodedBytes: required - 1 } })).toMatchObject({
      ok: false, error: { reason: "DECODED_MEMORY_EXCEEDED" },
    });
  });

  it("rejects shared input to prevent concurrent mutation after preflight", () => {
    const png = scanlinePng(RGB);
    const bytes = new Uint8Array(new SharedArrayBuffer(png.length));
    bytes.set(png);
    expect(validatePngDecode(bytes)).toMatchObject({ ok: false, error: { reason: "SHARED_INPUT" } });
  });

  it("honors an already cancelled signal with a static error", () => {
    const controller = new AbortController();
    controller.abort(new Error("sensitive cancellation message"));
    const result = validatePngDecode(scanlinePng(RGB), { signal: controller.signal });
    expect(result).toMatchObject({ ok: false, error: { code: "CANCELLED", reason: "DECODE_CANCELLED" } });
    expect(JSON.stringify(result)).not.toContain("sensitive");
  });

  it("uses a checked deadline instead of returning success after its budget", () => {
    let inflating = false;
    inflateProbe.observe = () => { inflating = true; };
    vi.spyOn(performance, "now").mockImplementation(() => inflating ? 2 : 0);
    expect(validatePngDecode(scanlinePng(RGB), { maxDurationMs: 1 })).toMatchObject({
      ok: false, error: { code: "RESOURCE_LIMIT", reason: "DECODE_TIMEOUT" },
    });
    expect(inflating).toBe(true);
  });

  it.each([0, -1, 1.5, NaN, Infinity, 30001])("rejects invalid deadline configuration %s", (maxDurationMs) => {
    expect(() => validatePngDecode(scanlinePng(RGB), { maxDurationMs })).toThrow(RangeError);
  });

  it("rejects invalid preflight limit configuration", () => {
    expect(() => validatePngDecode(scanlinePng(RGB), { limits: { maxPixels: NaN } })).toThrow(RangeError);
  });
});

describe("seeded differential and adversarial IDAT properties", () => {
  it("matches native zlib and an independent scanline geometry oracle", () => {
    fc.assert(fc.property(
      fc.integer({ min: 1, max: 24 }), fc.integer({ min: 1, max: 24 }),
      fc.constantFrom(...FORMATS), fc.boolean(), fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 1, max: 43 }),
      (width, height, [colorType, depth], interlaced, salt, split) => {
        const spec = { width, height, colorType, depth, interlaced };
        const { raw, rowOffsets } = scanlineFixture(spec, salt);
        const compressed = deflateSync(raw);
        expect(new Uint8Array(inflateSync(compressed))).toEqual(raw);
        const result = validatePngDecode(pngWithIdat(spec, compressed, split));
        expect(result).toMatchObject({ ok: true, decodedBytes: raw.length, scanlineCount: rowOffsets.length });
      },
    ), { numRuns: 500, seed: 0x50554e47 });
  });

  it("agrees with native zlib on recomputed-CRC compressed mutations", () => {
    const spec: ScanlineSpec = { width: 7, height: 5, depth: 8, colorType: 6, interlaced: true };
    const { raw, rowOffsets } = scanlineFixture(spec, 7);
    const original = deflateSync(raw);
    fc.assert(fc.property(
      fc.integer({ min: 0, max: original.length - 1 }), fc.integer({ min: 1, max: 255 }),
      (offset, xor) => {
        const compressed = Uint8Array.from(original);
        compressed[offset] = compressed[offset]! ^ xor;
        let expected = false;
        try {
          const native = inflateSync(compressed, { info: true, maxOutputLength: raw.length + 1 }) as unknown as {
            buffer: Uint8Array; engine: { bytesWritten: number };
          };
          expected = native.engine.bytesWritten === compressed.length &&
            native.buffer.length === raw.length && rowOffsets.every((row) => native.buffer[row]! < 5);
        } catch { /* native zlib independently rejects this stream */ }
        expect(validatePngDecode(pngWithIdat(spec, compressed)).ok).toBe(expected);
      },
    ), { numRuns: 1000, seed: 0x49444154 });
  });

  it("rejects arbitrary IDAT bytes unless independently valid", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 192 }), (compressed) => {
      const result = validatePngDecode(pngWithIdat(TINY, compressed));
      if (result.ok) {
        const raw = inflateSync(compressed, { maxOutputLength: 5 });
        expect(raw.length).toBe(4);
        expect(raw[0]).toBeLessThan(5);
      } else {
        expect(["MALFORMED_CARRIER", "RESOURCE_LIMIT"]).toContain(result.error.code);
        expect(result.error.message.length).toBeGreaterThan(0);
        expect(result).not.toHaveProperty("info");
      }
    }), { numRuns: 1000, seed: 0x424f554e });
  });
});
