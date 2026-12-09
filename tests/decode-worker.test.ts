import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { validatePngDecodeInWorker } from "../src/png/decode-client.js";
import { validatePngDecode, type PngDecodeResult } from "../src/png/decode.js";
import { makePng } from "./fixtures.js";

class FakeWorker {
  static instances: FakeWorker[] = [];
  static failConstruction = false;
  static failPost = false;
  onmessage: ((event: MessageEvent<PngDecodeResult>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: (() => void) | null = null;
  terminated = 0;
  posted: { bytes: Uint8Array; limits: unknown; maxDurationMs: number } | undefined;
  transferred: ArrayBuffer | undefined;
  constructor(readonly url: URL, readonly options: WorkerOptions) {
    if (FakeWorker.failConstruction) throw new Error("synthetic private exception");
    FakeWorker.instances.push(this);
  }
  postMessage(message: typeof this.posted, transfers: ArrayBuffer[]): void {
    if (FakeWorker.failPost) throw new Error("synthetic private exception");
    this.transferred = transfers[0];
    this.posted = structuredClone(message, { transfer: transfers });
  }
  terminate(): void { this.terminated++; }
  reply(result?: PngDecodeResult): void {
    this.onmessage?.({ data: result ?? validatePngDecode(this.posted!.bytes) } as MessageEvent<PngDecodeResult>);
  }
}

const first = (): FakeWorker => FakeWorker.instances.at(-1)!;
const expectReason = (result: PngDecodeResult, reason: string): void => {
  expect(result).toMatchObject({ ok: false, error: { reason } });
};

beforeEach(() => {
  vi.useFakeTimers();
  FakeWorker.instances = [];
  FakeWorker.failConstruction = false;
  FakeWorker.failPost = false;
  vi.stubGlobal("Worker", FakeWorker);
});

afterEach(() => {
  // Complete any pending job even if an assertion failed, avoiding test bleed.
  for (const worker of FakeWorker.instances) worker.onmessageerror?.();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("worker input and resource boundary", () => {
  it("validates in a dedicated module worker and returns only validation results", async () => {
    const png = makePng();
    const expected = validatePngDecode(png);
    const job = validatePngDecodeInWorker(png);
    expect(first().url.pathname).toMatch(/\/decode-worker\.js$/);
    expect(first().options).toEqual({ type: "module" });
    first().reply();
    expect(await job).toEqual(expected);
    expect(first().terminated).toBe(1);
    expect(first().onmessage).toBeNull();
    expect(first().onerror).toBeNull();
    expect(first().onmessageerror).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
    expect(validatePngDecode(png)).toEqual(expected);
  });

  it("copies and transfers only the selected view, including Buffer views", async () => {
    const png = makePng();
    const backing = Buffer.alloc(2 * 1024 * 1024, 0x31);
    backing.set(png, 127);
    const selected = backing.subarray(127, 127 + png.length);
    const job = validatePngDecodeInWorker(selected);
    expect(first().posted!.bytes).toEqual(png);
    expect(first().posted!.bytes.buffer.byteLength).toBe(png.length);
    expect(first().transferred!.byteLength).toBe(0);
    expect(backing.buffer.byteLength).toBe(2 * 1024 * 1024);
    selected.fill(0);
    expect(first().posted!.bytes).toEqual(png);
    first().reply();
    expect((await job).ok).toBe(true);
  });

  it("rejects input size before allocating a worker or input snapshot", async () => {
    expectReason(await validatePngDecodeInWorker(new Uint8Array(10), { limits: { maxFileBytes: 9 } }), "FILE_TOO_LARGE");
    expect(FakeWorker.instances).toHaveLength(0);
  });

  it("continues to validate its own snapshot if the caller detaches the original", async () => {
    const png = makePng();
    const job = validatePngDecodeInWorker(png);
    structuredClone(png, { transfer: [png.buffer] });
    expect(png.byteLength).toBe(0);
    first().reply();
    expect((await job).ok).toBe(true);
  });

  it("rejects nonbytes and shared input before creating a worker", async () => {
    expectReason(await validatePngDecodeInWorker(null as unknown as Uint8Array), "NOT_BYTES");
    const shared = new Uint8Array(new SharedArrayBuffer(32)).fill(7);
    expectReason(await validatePngDecodeInWorker(shared), "SHARED_INPUT");
    expect(shared.every((byte) => byte === 7)).toBe(true);
    expect(FakeWorker.instances).toHaveLength(0);
  });

  it("rejects invalid limits/duration without starting a worker", async () => {
    await expect(validatePngDecodeInWorker(makePng(), { limits: { maxPixels: 0 } })).rejects.toThrow(RangeError);
    await expect(validatePngDecodeInWorker(makePng(), { maxDurationMs: 30_001 })).rejects.toThrow(RangeError);
    expect(FakeWorker.instances).toHaveLength(0);
  });

  it("rejects overlapping jobs without a queue and releases the slot on completion", async () => {
    const job = validatePngDecodeInWorker(makePng());
    expectReason(await validatePngDecodeInWorker(makePng()), "DECODE_BUSY");
    expect(FakeWorker.instances).toHaveLength(1);
    first().reply();
    expect((await job).ok).toBe(true);
    const next = validatePngDecodeInWorker(makePng());
    expect(FakeWorker.instances).toHaveLength(2);
    first().reply();
    expect((await next).ok).toBe(true);
  });
});

describe("worker cancellation, deadlines and cleanup", () => {
  it("handles pre-abort without creating a worker", async () => {
    const abort = new AbortController();
    abort.abort(new Error("synthetic private abort reason"));
    expectReason(await validatePngDecodeInWorker(makePng(), { signal: abort.signal }), "DECODE_CANCELLED");
    expect(FakeWorker.instances).toHaveLength(0);
  });

  it("terminates in-flight work, removes listeners and ignores late replies", async () => {
    const abort = new AbortController();
    const remove = vi.spyOn(abort.signal, "removeEventListener");
    const job = validatePngDecodeInWorker(makePng(), { signal: abort.signal });
    const old = first();
    const lateReply = old.onmessage!;
    abort.abort(new Error("synthetic private abort reason"));
    expectReason(await job, "DECODE_CANCELLED");
    expect(old.terminated).toBe(1);
    expect(remove).toHaveBeenCalledWith("abort", expect.any(Function));
    expect(vi.getTimerCount()).toBe(0);
    const next = validatePngDecodeInWorker(makePng());
    lateReply({ data: validatePngDecode(makePng()) } as MessageEvent<PngDecodeResult>);
    expectReason(await validatePngDecodeInWorker(makePng()), "DECODE_BUSY");
    first().reply();
    expect((await next).ok).toBe(true);
    expect(old.terminated).toBe(1);
  });

  it("terminates a nonresponding worker at the deadline", async () => {
    const job = validatePngDecodeInWorker(makePng(), { maxDurationMs: 25 });
    await vi.advanceTimersByTimeAsync(25);
    expectReason(await job, "DECODE_TIMEOUT");
    expect(first().terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("rejects an overdue result even if the timer callback has not run", async () => {
    let now = 100;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const job = validatePngDecodeInWorker(makePng(), { maxDurationMs: 25 });
    const result = validatePngDecode(makePng());
    now = 125;
    first().reply(result);
    expectReason(await job, "DECODE_TIMEOUT");
    expect(first().terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("includes worker startup in the deadline", async () => {
    let now = 100;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    class SlowWorker extends FakeWorker {
      constructor(url: URL, options: WorkerOptions) { super(url, options); now = 126; }
    }
    vi.stubGlobal("Worker", SlowWorker);
    expectReason(await validatePngDecodeInWorker(makePng(), { maxDurationMs: 25 }), "DECODE_TIMEOUT");
    expect(first().posted).toBeUndefined();
    expect(first().terminated).toBe(1);
  });
});

describe("worker failures fail closed", () => {
  it("returns an unavailable error without Worker support", async () => {
    vi.stubGlobal("Worker", undefined);
    expectReason(await validatePngDecodeInWorker(makePng()), "DECODER_UNAVAILABLE");
  });

  it("releases ownership after construction failure and hides exception text", async () => {
    FakeWorker.failConstruction = true;
    const result = await validatePngDecodeInWorker(makePng());
    expectReason(result, "DECODER_UNAVAILABLE");
    expect(JSON.stringify(result)).not.toContain("private");
    FakeWorker.failConstruction = false;
    const next = validatePngDecodeInWorker(makePng());
    first().reply();
    expect((await next).ok).toBe(true);
  });

  it("terminates and releases ownership after postMessage failure", async () => {
    FakeWorker.failPost = true;
    expectReason(await validatePngDecodeInWorker(makePng()), "DECODE_FAILED");
    expect(first().terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
    FakeWorker.failPost = false;
    const next = validatePngDecodeInWorker(makePng());
    first().reply();
    expect((await next).ok).toBe(true);
  });

  it("suppresses worker errors and prevents their default event handling", async () => {
    const job = validatePngDecodeInWorker(makePng());
    const preventDefault = vi.fn();
    first().onerror!({ message: "synthetic private error", preventDefault } as unknown as ErrorEvent);
    const result = await job;
    expectReason(result, "DECODE_FAILED");
    expect(JSON.stringify(result)).not.toContain("private");
    expect(preventDefault).toHaveBeenCalledOnce();
    expect(first().terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("terminates after message deserialization failure", async () => {
    const job = validatePngDecodeInWorker(makePng());
    first().onmessageerror!();
    expectReason(await job, "DECODE_FAILED");
    expect(first().terminated).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("drops extra fields and arbitrary worker error text", async () => {
    const good = validatePngDecode(makePng());
    expect(good.ok).toBe(true);
    const success = validatePngDecodeInWorker(makePng());
    first().reply({ ...good, extra: new Uint8Array([12, 34]) } as unknown as PngDecodeResult);
    expect(await success).toEqual(good);
    const failed = validatePngDecodeInWorker(makePng());
    first().reply({ ok: false, error: { code: "MALFORMED_CARRIER", reason: "BAD_CRC",
      message: "synthetic private content", offset: 20 }, extra: new Uint8Array([12, 34]) } as PngDecodeResult);
    const result = await failed;
    expectReason(result, "BAD_CRC");
    expect(JSON.stringify(result)).not.toContain("private");
    expect(result).not.toHaveProperty("extra");
  });

  it("rejects a success result outside the requested resource limits", async () => {
    const job = validatePngDecodeInWorker(makePng(), { limits: { maxPixels: 16 } });
    first().reply(validatePngDecode(makePng(5, 5)));
    expectReason(await job, "DECODE_FAILED");
  });

  it.each([null, undefined, "private content", { ok: true }, { ok: false }])(
    "rejects malformed worker replies without exposing their contents (%j)", async (data) => {
      const job = validatePngDecodeInWorker(makePng());
      first().onmessage!({ data } as MessageEvent<PngDecodeResult>);
      const result = await job;
      expectReason(result, "DECODE_FAILED");
      expect(JSON.stringify(result)).not.toContain("private content");
      expect(first().terminated).toBe(1);
    },
  );
});
