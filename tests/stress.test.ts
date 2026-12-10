import { describe, expect, it } from "vitest";
import { validatePngPreflight as v } from "../src/png";
import { SIG, cat, chunk, ihdr, makePng } from "./fixtures";

describe("stress", () => {
  it("repeated validation 20k times is stable and fast", () => {
    const b = makePng(32, 32, 8, 6);
    const startMem = process.memoryUsage();
    const startTotal = startMem.heapUsed + startMem.arrayBuffers;
    const t = Date.now();
    for (let i = 0; i < 20000; i++) expect(v(b).ok).toBe(true);
    expect(Date.now() - t).toBeLessThan(20000);
    const endMem = process.memoryUsage();
    const totalDelta = (endMem.heapUsed + endMem.arrayBuffers) - startTotal;
    expect(totalDelta).toBeLessThan(32 * 1024 * 1024);
  });
  it("many tiny chunks hit chunk cap quickly (bounded loop)", () => {
    const many = Array.from({ length: 5000 }, () => chunk("tEXt", [0]));
    const r = v(cat(SIG, ihdr(1, 1), ...many, chunk("IDAT", [1]), chunk("IEND")));
    expect(!r.ok && r.error.reason).toBe("TOO_MANY_CHUNKS");
  });
  it("huge declared length fields with tiny files cause no allocation/hang", () => {
    for (const len of [0x7fffffff, 0x80000000, 0xffffffff, 0x7ffffff0]) {
      const r = v(cat(SIG, ihdr(1, 1), chunk("IDAT", [1], { len })));
      expect(r.ok).toBe(false);
    }
  });
  it("max-size input just under/over file limit", () => {
    const big = new Uint8Array(1024 * 1024 + 1);
    big.set(SIG);
    const r = v(big, { maxFileBytes: 1024 * 1024 });
    expect(!r.ok && r.error.reason).toBe("FILE_TOO_LARGE");
    expect(v(big.subarray(0, 1024 * 1024), { maxFileBytes: 1024 * 1024 }).ok).toBe(false);
  });
  it("large valid IDAT (8 MiB) validates in bounded time", () => {
    const b = cat(SIG, ihdr(1, 1), chunk("IDAT", new Uint8Array(8 * 1024 * 1024)), chunk("IEND"));
    const t = Date.now();
    expect(v(b).ok).toBe(true);
    expect(Date.now() - t).toBeLessThan(5000);
  });
  it("works on subarray views with byteOffset", () => {
    const b = makePng(); const holder = new Uint8Array(b.length + 7); holder.set(b, 3);
    expect(v(holder.subarray(3, 3 + b.length)).ok).toBe(true);
  });
  it("does not touch network/storage globals", () => {
    const g = globalThis as Record<string, unknown>;
    const saved = { fetch: g.fetch, XMLHttpRequest: g.XMLHttpRequest };
    g.fetch = () => { throw new Error("network"); };
    expect(v(makePng()).ok).toBe(true);
    g.fetch = saved.fetch;
  });
});
