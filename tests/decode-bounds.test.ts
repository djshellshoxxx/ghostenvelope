import { deflateSync, inflateSync, constants } from "node:zlib";
import { runInNewContext } from "node:vm";
import { describe, expect, it, vi } from "vitest";
import { PNG_INFLATE_BUFFER_BYTES, validatePngDecode } from "../src/png/decode.js";
import { validatePngDecodeInWorker } from "../src/png/decode-client.js";
import { validatePngPreflight } from "../src/png/preflight.js";
import { cat, chunk, ihdr, SIG } from "./fixtures.js";
import { pngWithIdat, scanlineFixture, type ScanlineSpec } from "./decode-fixtures.js";

const observations = vi.hoisted(() => ({
  inputSizes: [] as number[], outputSizes: [] as number[], produced: [] as number[],
}));
vi.mock("pako", async (importOriginal) => {
  const pako = await importOriginal<typeof import("pako")>();
  return {
    ...pako,
    zlibInflate: (...args: Parameters<typeof pako.zlibInflate>) => {
      const [stream] = args;
      observations.inputSizes.push(stream.input.length);
      observations.outputSizes.push(stream.output.length);
      const result = pako.zlibInflate(...args);
      observations.produced.push(stream.total_out);
      return result;
    },
  };
});

function reset() {
  observations.inputSizes.length = 0;
  observations.outputSizes.length = 0;
  observations.produced.length = 0;
}

describe("actual inflater resource boundaries", () => {
  it("rejects shared backing memory created in a different JavaScript realm", async () => {
    const bytes = pngWithIdat({ width: 1, height: 1, colorType: 2, depth: 8 }, deflateSync(new Uint8Array(4)));
    const foreignShared = runInNewContext("new SharedArrayBuffer(size)", { size: bytes.length });
    expect(foreignShared instanceof SharedArrayBuffer).toBe(false);
    const input = new Uint8Array(foreignShared);
    input.set(bytes);
    expect(validatePngDecode(input)).toMatchObject({ ok: false, error: { reason: "SHARED_INPUT" } });

    // Cross-realm Uint8Array wrapping cross-realm SharedArrayBuffer (both normal and oversized > maxFileBytes)
    // MUST return SHARED_INPUT rather than NOT_BYTES or FILE_TOO_LARGE across preflight, decode, and worker client.
    const crossRealmSharedView = runInNewContext(
      "(() => { const v = new Uint8Array(new SharedArrayBuffer(arr.length)); v.set(arr); return v; })()",
      { arr: Array.from(bytes) },
    ) as Uint8Array;
    expect(crossRealmSharedView instanceof Uint8Array).toBe(false);

    expect(validatePngPreflight(crossRealmSharedView)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
    expect(validatePngPreflight(crossRealmSharedView, { maxFileBytes: 1 })).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
    expect(validatePngDecode(crossRealmSharedView)).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
    expect(validatePngDecode(crossRealmSharedView, { limits: { maxFileBytes: 1 } })).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
    expect(await validatePngDecodeInWorker(crossRealmSharedView, { limits: { maxFileBytes: 1 } })).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_FORMAT", reason: "SHARED_INPUT" },
    });
  });
  it("never expands a 16 MiB bomb beyond the expected 4 bytes plus one sentinel", () => {
    const compressed = deflateSync(new Uint8Array(16 * 1024 * 1024));
    reset();
    const result = validatePngDecode(pngWithIdat({ width: 1, height: 1, colorType: 2, depth: 8 }, compressed));
    expect(result).toMatchObject({ ok: false, error: { reason: "INFLATED_DATA_EXCEEDED" } });
    expect(observations.produced).toEqual([5]);
    expect(observations.outputSizes).toEqual([PNG_INFLATE_BUFFER_BYTES]);
  });

  it("bounds both sides of native stored/fixed/dynamic streams while reusing the output", () => {
    const spec: ScanlineSpec = { width: 8191, height: 8, colorType: 0, depth: 8 };
    const { raw } = scanlineFixture(spec);
    for (const options of [{ level: 0 as const }, { strategy: constants.Z_FIXED }, { level: 9 as const }]) {
      reset();
      expect(validatePngDecode(pngWithIdat(spec, deflateSync(raw, options)))).toMatchObject({
        ok: true, decodedBytes: 65536, scanlineCount: 8,
      });
      expect(observations.inputSizes.length).toBeGreaterThan(1);
      expect(Math.max(...observations.inputSizes)).toBeLessThanOrEqual(PNG_INFLATE_BUFFER_BYTES);
      expect(new Set(observations.outputSizes)).toEqual(new Set([PNG_INFLATE_BUFFER_BYTES]));
      expect(observations.produced.at(-1)).toBe(raw.length);
    }
  });

  it("rejects a bad filter at the first byte of a reused output buffer", () => {
    const spec: ScanlineSpec = { width: 8191, height: 8, colorType: 0, depth: 8 };
    const { raw } = scanlineFixture(spec);
    raw[32768] = 255;
    expect(validatePngDecode(pngWithIdat(spec, deflateSync(raw)))).toMatchObject({
      ok: false, error: { reason: "BAD_FILTER" },
    });
  });

  it("never inflates compressed ancillary metadata", () => {
    const metadataBomb = deflateSync(new Uint8Array(16 * 1024 * 1024));
    const image = cat(SIG, ihdr(1, 1), chunk("zTXt", cat(new Uint8Array([65, 0, 0]), metadataBomb)),
      chunk("IDAT", deflateSync(new Uint8Array(4))), chunk("IEND"));
    reset();
    expect(validatePngDecode(image)).toMatchObject({ ok: true, decodedBytes: 4 });
    expect(observations.produced).toEqual([4]);
  });

  it("bounds input work even when thousands of empty DEFLATE blocks produce nothing", () => {
    // Zlib with 10,000 empty nonfinal stored blocks, one final four-byte block,
    // then the independently known Adler-32 of four zero bytes (0x00040001).
    const compressed = new Uint8Array(2 + 10_000 * 5 + 9 + 4);
    compressed.set([0x78, 0x01]);
    for (let pos = 2; pos < 50_002; pos += 5) compressed.set([0, 0, 0, 255, 255], pos);
    compressed.set([1, 4, 0, 251, 255, 0, 0, 0, 0, 0, 4, 0, 1], 50_002);
    expect(new Uint8Array(inflateSync(compressed))).toEqual(new Uint8Array(4));
    reset();
    expect(validatePngDecode(pngWithIdat({ width: 1, height: 1, colorType: 2, depth: 8 }, compressed))).toMatchObject({
      ok: true, decodedBytes: 4,
    });
    expect(observations.produced).toEqual([0, 4]);
    expect(Math.max(...observations.inputSizes)).toBe(PNG_INFLATE_BUFFER_BYTES);
  });

  it("never calls the inflater after preflight rejects a resource limit", () => {
    const bytes = pngWithIdat({ width: 1, height: 1, colorType: 2, depth: 8 }, deflateSync(new Uint8Array(4)));
    reset();
    expect(validatePngDecode(bytes, { limits: { maxFileBytes: bytes.length - 1 } })).toMatchObject({
      ok: false, error: { reason: "FILE_TOO_LARGE" },
    });
    expect(observations.produced).toEqual([]);
  });
});
