/**
 * Phase 12 Comprehensive Stress & Resource Budget Qualification Suite (`docs/TEST_PLAN.md` §4).
 *
 * Verifies all documented resource, latency, security, cancellation, crash-recovery,
 * and storage-exhaustion budgets for GhostEnvelope v2:
 *  1. 50 consecutive encrypt + extract cycles across GENV v2 + PNG, BMP, and JPEG (`mobile-tor` KDF)
 *     asserting 0 errors and net heap retention < 64 MiB.
 *  2. Large carrier images: 4K (3840x2160, 8.29 Mpx) PNG & BMP and high-res (2048x1536) JPEG
 *     embed + extract round-trips asserting exact byte equality, peak heap delta < 256 MiB, < 15s elapsed.
 *  3. Oversized rejected inputs (< 50 ms, RESOURCE_LIMIT, < 8 MiB parser heap delta):
 *     49 MiB PNG, 66 MiB BMP, 25 MiB JPEG, 133 MiB GENV v1 / 69 MiB GENV v2 envelopes,
 *     and m=131072, t=6 KDF bomb (m * t = 786,432 > 393,216).
 *  4. 20 consecutive wrong passwords on a single-use (maxExtractions = 1) device-bound GENV v2 envelope:
 *     usedCount === 0, DWK intact, uniform AUTHENTICATION_FAILED, then valid password succeeds once,
 *     and second valid attempt returns ENVELOPE_EXPIRED.
 *  5. 15 rapid cancel & restart cycles on GhostEnvelopeWorkerClient:
 *     0 unhandled rejections, 0 stale callbacks, clean idle recovery.
 *  6. Worker crash recovery (synthetic onerror mid-job on crypto & stego workers -> clean failure,
 *     subsequent job succeeds cleanly on fresh worker).
 *  7. Storage exhaustion (QuotaExceededError on setItem):
 *     counter-capped open fails closed with STORAGE_UNAVAILABLE, and deleteDeviceKey / revokePolicy
 *     STILL delete the DWK via removeItem fallback.
 */

import { describe, expect, it } from "vitest";
import { encodeRgba8ToBmp, decodeBmpToRgba8 } from "../src/bmp/index.js";
import {
  decodeCarrierToRgba8,
  embedEnvelopeInCarrier,
  extractEnvelopeFromCarrier,
  inspectCarrier,
  type QualifiedCarrierFormat,
} from "../src/carriers/index.js";
import { validateArgon2Params } from "../src/crypto/index.js";
import {
  inspectEnvelope,
  openEnvelope,
  sealDeniableEnvelope,
  sealEnvelope,
} from "../src/envelope/index.js";
import { decodeJpegDct, encodeRgba8ToJpeg } from "../src/jpeg/index.js";
import { encodeRgba8ToPng, validatePngPreflight } from "../src/png/index.js";
import { policyStorageKey } from "../src/policy/index.js";
import {
  createLocalPolicyManager,
  type StorageLike,
} from "../src/policy-store/index.js";
import {
  BMP_MAGIC,
  GENV_MAGIC,
  GENV_V2_VERSION,
  GENV_VERSION,
  JPEG_SOI_MAGIC,
  PNG_MAGIC,
} from "../src/shared/index.js";
import { inspectPngCarrier } from "../src/stego/index.js";
import {
  createWorkerClient,
  type CryptoWorkerEvent,
  type CryptoWorkerRequest,
  type StegoWorkerEvent,
  type StegoWorkerRequest,
  type WorkerLike,
  type WorkerMessageScope,
} from "../src/workers/index.js";
import { attachCryptoWorker } from "../src/workers/crypto-worker.js";
import { attachStegoWorker } from "../src/workers/stego-worker.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const MIB = 1024 * 1024;

function toMiB(bytes: number): string {
  return `${(bytes / MIB).toFixed(2)} MiB`;
}

function tryGc(): void {
  const g = globalThis as unknown as { gc?: () => void };
  if (typeof g.gc === "function") {
    g.gc();
  }
}

/**
 * Deterministic textured RGBA8 pattern using fast xorshift32 so JPEG luminance
 * AC DCT blocks have abundant eligible coefficients (2 <= |c| <= 1023) while
 * still encoding rapidly in pure TypeScript.
 */
function makeTexturedRgba(width: number, height: number, seed = 0x13579bdf): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let x = seed >>> 0;
  for (let py = 0; py < height; py++) {
    const rowOff = py * width * 4;
    for (let px = 0; px < width; px++) {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      const idx = rowOff + px * 4;
      // Rich high-contrast multi-frequency pattern + deterministic micro-texture
      const wave = (((px * 7) ^ (py * 11)) & 0x7f) + ((px + py) & 0x3f);
      rgba[idx] = (wave + (x & 0x7f)) & 0xff;
      rgba[idx + 1] = ((wave * 2) + ((x >>> 8) & 0x7f)) & 0xff;
      rgba[idx + 2] = ((wave * 3) + ((x >>> 16) & 0x7f)) & 0xff;
      rgba[idx + 3] = 255;
    }
  }
  return rgba;
}

/**
 * Fast smooth-gradient RGBA8 pattern for 4K PNG/BMP so lossless deflate stays
 * well within the 15s latency budget while testing every pixel row at full 4K.
 */
function makeFast4kRgba(width: number, height: number): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  for (let py = 0; py < height; py++) {
    const rowOff = py * width * 4;
    const g = (py * 255 / height) & 0xff;
    for (let px = 0; px < width; px++) {
      const idx = rowOff + px * 4;
      rgba[idx] = (px >>> 4) & 0xff;
      rgba[idx + 1] = g;
      rgba[idx + 2] = ((px >>> 4) + (py >>> 4)) & 0xff;
      rgba[idx + 3] = 255;
    }
  }
  return rgba;
}

class MemoryStorage implements StorageLike {
  private readonly map = new Map<string, string>();
  quotaExceeded = false;
  removeItemCalls: string[] = [];

  get length(): number {
    return this.map.size;
  }

  getItem(key: string): string | null {
    return this.map.has(key) ? this.map.get(key)! : null;
  }

  setItem(key: string, value: string): void {
    if (this.quotaExceeded) {
      const quotaErr = new Error("Simulated QuotaExceededError");
      quotaErr.name = "QuotaExceededError";
      (quotaErr as unknown as { code: number }).code = 22;
      throw quotaErr;
    }
    this.map.set(key, String(value));
  }

  removeItem(key: string): void {
    this.removeItemCalls.push(key);
    this.map.delete(key);
  }

  key(index: number): string | null {
    if (index < 0 || index >= this.map.size) return null;
    return Array.from(this.map.keys())[index] ?? null;
  }
}

class RealLogicWorkerDouble<TReq, TEvent> implements WorkerLike {
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: ((event: MessageEvent<unknown>) => void) | null = null;

  terminated = 0;
  private readonly scope: WorkerMessageScope<TReq, TEvent>;
  private readonly delayMs: number;
  private pendingTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    attach: (scope: WorkerMessageScope<TReq, TEvent>) => void,
    options?: { readonly delayMs?: number },
  ) {
    this.delayMs = options?.delayMs ?? 0;
    this.scope = {
      onmessage: null,
      postMessage: (message: TEvent, transfer?: Transferable[]) => {
        if (this.terminated > 0) return;
        const cloned = structuredClone(message, { transfer: transfer ?? [] });
        queueMicrotask(() => {
          if (this.terminated > 0) return;
          this.onmessage?.({ data: cloned } as MessageEvent<unknown>);
        });
      },
    };
    attach(this.scope);
  }

  postMessage(message: unknown, transfer?: Transferable[]): void {
    const cloned = structuredClone(message, { transfer: transfer ?? [] }) as TReq;
    const deliver = (): void => {
      this.pendingTimer = null;
      if (this.terminated > 0) return;
      this.scope.onmessage?.({ data: cloned } as MessageEvent<TReq>);
    };
    if (this.delayMs > 0) {
      this.pendingTimer = setTimeout(deliver, this.delayMs);
    } else {
      queueMicrotask(deliver);
    }
  }

  terminate(): void {
    this.terminated++;
    if (this.pendingTimer !== null) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }
  }
}

class ControlledMockWorker implements WorkerLike {
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: ((event: MessageEvent<unknown>) => void) | null = null;
  terminated = 0;
  lastJobId = "";
  postedMessages: unknown[] = [];

  postMessage(message: unknown, transfer?: Transferable[]): void {
    const cloned = structuredClone(message, { transfer: transfer ?? [] }) as { jobId?: string };
    this.postedMessages.push(cloned);
    if (typeof cloned.jobId === "string") {
      this.lastJobId = cloned.jobId;
    }
  }

  terminate(): void {
    this.terminated++;
  }

  emitMessage(data: unknown): void {
    this.onmessage?.({ data } as MessageEvent<unknown>);
  }

  emitError(message = "synthetic worker crash"): void {
    this.onerror?.({ message, preventDefault() {} } as unknown as ErrorEvent);
  }
}

describe("Phase 12: GhostEnvelope v2 Stress & Resource Budget Suite", () => {
  it(
    "1. executes 50 consecutive GENV v2 encrypt + extract cycles across PNG, BMP, and JPEG with 0 errors and < 64 MiB heap retention",
    async () => {
      // Pre-build compact, fast cover carriers with ample headroom for 1,353-byte GENV v2 envelopes
      const smallRgba = makeTexturedRgba(96, 96, 0x10203040);
      const pngCoverRes = encodeRgba8ToPng(96, 96, smallRgba, { compressionLevel: 3 });
      expect(pngCoverRes.ok).toBe(true);
      if (!pngCoverRes.ok) throw new Error(pngCoverRes.error.message);

      const bmpCoverRes = encodeRgba8ToBmp(96, 96, smallRgba);
      expect(bmpCoverRes.ok).toBe(true);
      if (!bmpCoverRes.ok) throw new Error(bmpCoverRes.error.message);

      const jpegRgba = makeTexturedRgba(256, 256, 0x55aa33cc);
      const jpegCoverRes = encodeRgba8ToJpeg(256, 256, jpegRgba, {
        quality: 92,
        subsampling: "4:2:0",
      });
      expect(jpegCoverRes.ok).toBe(true);
      if (!jpegCoverRes.ok) throw new Error(jpegCoverRes.error.message);

      const covers: Record<QualifiedCarrierFormat, Uint8Array> = {
        png: pngCoverRes.value,
        bmp: bmpCoverRes.value,
        jpeg: jpegCoverRes.value,
      };
      const formatCycle: readonly QualifiedCarrierFormat[] = ["png", "bmp", "jpeg"];

      // Warm up JIT + Argon2id path once before snapshotting baseline heap
      const warmSeal = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("warmup"),
          filename: "warmup.txt",
          mimeType: "text/plain",
          password: "warmup-stress-password",
        },
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
      });
      expect(warmSeal.ok).toBe(true);

      tryGc();
      const memStart = process.memoryUsage();
      const heapStart = memStart.heapUsed;
      const totalStart = memStart.heapUsed + memStart.arrayBuffers;
      let peakHeap = heapStart;
      let peakTotal = totalStart;
      const t0 = performance.now();

      const counts: Record<QualifiedCarrierFormat, number> = { png: 0, bmp: 0, jpeg: 0 };
      let errorCount = 0;

      for (let i = 0; i < 50; i++) {
        const format = formatCycle[i % formatCycle.length]!;
        counts[format]++;
        const password = `stress-v2-cycle-${i}-passphrase`;
        const plaintext = `Cycle #${i} secret payload on ${format.toUpperCase()} carrier (GENV v2 mobile-tor)`;

        const sealed = await sealDeniableEnvelope({
          primary: {
            kind: "note",
            payload: enc.encode(plaintext),
            filename: `cycle-${i}.txt`,
            mimeType: "text/plain",
            password,
          },
          aead: i % 2 === 0 ? "aes-256-gcm" : "xchacha20-poly1305",
          kdfPreset: "mobile-tor",
        });
        if (!sealed.ok) {
          errorCount++;
          throw new Error(`Seal failed on cycle ${i}: ${sealed.error.code}/${sealed.error.reason}`);
        }

        const embedded = embedEnvelopeInCarrier(covers[format], sealed.value.bytes, {
          format,
          pngCompressionLevel: 3,
        });
        if (!embedded.ok) {
          errorCount++;
          throw new Error(
            `Embed failed on cycle ${i} (${format}): ${embedded.error.code}/${embedded.error.reason}`,
          );
        }

        const extracted = extractEnvelopeFromCarrier(embedded.value.outputBytes);
        if (!extracted.ok) {
          errorCount++;
          throw new Error(
            `Extract failed on cycle ${i} (${format}): ${extracted.error.code}/${extracted.error.reason}`,
          );
        }
        expect(extracted.value.format).toBe(format);
        expect(extracted.value.envelopeBytes).toEqual(sealed.value.bytes);

        const opened = await openEnvelope(extracted.value.envelopeBytes, {
          type: "password",
          password,
        });
        if (!opened.ok) {
          errorCount++;
          throw new Error(
            `Open failed on cycle ${i} (${format}): ${opened.error.code}/${opened.error.reason}`,
          );
        }
        expect(opened.value.authenticated).toBe(true);
        expect(opened.value.envelopeVersion).toBe(2);
        expect(dec.decode(opened.value.payload)).toBe(plaintext);

        const curMem = process.memoryUsage();
        if (curMem.heapUsed > peakHeap) peakHeap = curMem.heapUsed;
        const curTotal = curMem.heapUsed + curMem.arrayBuffers;
        if (curTotal > peakTotal) peakTotal = curTotal;
      }

      tryGc();
      const elapsedMs = performance.now() - t0;
      const memEnd = process.memoryUsage();
      const netHeapDelta = memEnd.heapUsed - heapStart;
      const peakHeapDelta = peakHeap - heapStart;
      const netTotalDelta = (memEnd.heapUsed + memEnd.arrayBuffers) - totalStart;
      const peakTotalDelta = peakTotal - totalStart;

      console.log(
        `[stress-v2] 50 consecutive cycles (PNG=${counts.png}, BMP=${counts.bmp}, JPEG=${counts.jpeg}): ` +
          `elapsed=${elapsedMs.toFixed(1)} ms, errors=${errorCount}, ` +
          `heapStart=${toMiB(heapStart)}, heapEnd=${toMiB(memEnd.heapUsed)}, ` +
          `netHeapDelta=${toMiB(netHeapDelta)}, peakHeapDelta=${toMiB(peakHeapDelta)}, ` +
          `netHeapPlusABDelta=${toMiB(netTotalDelta)}, peakHeapPlusABDelta=${toMiB(peakTotalDelta)}, rss=${toMiB(memEnd.rss)}`,
      );

      expect(errorCount).toBe(0);
      expect(counts.png + counts.bmp + counts.jpeg).toBe(50);
      expect(netHeapDelta).toBeLessThan(64 * MIB);
      expect(netTotalDelta).toBeLessThan(96 * MIB);
    },
    120_000,
  );

  it(
    "2. round-trips 4K (3840x2160) PNG & BMP and high-res (2048x1536) JPEG within < 256 MiB peak heap delta and < 15s elapsed each",
    async () => {
      const password = "large-carrier-4k-password-2026";
      const secretText = "GhostEnvelope v2 4K & High-Res Carrier Integrity Verification Payload";
      const sealed = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode(secretText),
          filename: "4k-secret.txt",
          mimeType: "text/plain",
          password,
        },
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) throw new Error(sealed.error.message);
      const envelopeBytes = sealed.value.bytes;

      const sampleTotalMem = (): { heap: number; total: number } => {
        const m = process.memoryUsage();
        return { heap: m.heapUsed, total: m.heapUsed + m.arrayBuffers };
      };

      // 2a. 4K (3840x2160, 8.29 Mpx) PNG & BMP
      const rgba4k = makeFast4kRgba(3840, 2160);
      const srcPng4k = encodeRgba8ToPng(3840, 2160, rgba4k, { compressionLevel: 3 });
      expect(srcPng4k.ok).toBe(true);
      if (!srcPng4k.ok) throw new Error(srcPng4k.error.message);

      const srcBmp4k = encodeRgba8ToBmp(3840, 2160, rgba4k);
      expect(srcBmp4k.ok).toBe(true);
      if (!srcBmp4k.ok) throw new Error(srcBmp4k.error.message);

      // 4K PNG embed + extract round-trip
      {
        tryGc();
        const before = sampleTotalMem();
        let peakHeap = before.heap;
        let peakTotal = before.total;
        const t0 = performance.now();

        const embedded = embedEnvelopeInCarrier(srcPng4k.value, envelopeBytes, {
          format: "png",
          pngCompressionLevel: 3,
        });
        const m1 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m1.heap);
        peakTotal = Math.max(peakTotal, m1.total);
        expect(embedded.ok).toBe(true);
        if (!embedded.ok) throw new Error(`${embedded.error.code}/${embedded.error.reason}`);
        expect(embedded.value.width).toBe(3840);
        expect(embedded.value.height).toBe(2160);
        expect(embedded.value.roundTripVerified).toBe(true);

        const extracted = extractEnvelopeFromCarrier(embedded.value.outputBytes);
        const m2 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m2.heap);
        peakTotal = Math.max(peakTotal, m2.total);
        expect(extracted.ok).toBe(true);
        if (!extracted.ok) throw new Error(`${extracted.error.code}/${extracted.error.reason}`);

        const elapsedMs = performance.now() - t0;
        const peakHeapDelta = peakHeap - before.heap;
        const peakTotalDelta = peakTotal - before.total;

        console.log(
          `[stress-v2] 4K PNG (3840x2160, 8.29 Mpx): outBytes=${toMiB(embedded.value.outputBytes.byteLength)}, ` +
            `elapsed=${elapsedMs.toFixed(1)} ms, peakHeapDelta=${toMiB(peakHeapDelta)}, peakHeapPlusABDelta=${toMiB(peakTotalDelta)}`,
        );

        expect(extracted.value.envelopeBytes).toEqual(envelopeBytes);
        expect(elapsedMs).toBeLessThan(15_000);
        expect(peakHeapDelta).toBeLessThan(256 * MIB);
        expect(peakTotalDelta).toBeLessThan(256 * MIB);

        const opened = await openEnvelope(extracted.value.envelopeBytes, { type: "password", password });
        expect(opened.ok).toBe(true);
        if (opened.ok) expect(dec.decode(opened.value.payload)).toBe(secretText);
      }

      // 4K BMP embed + extract round-trip
      {
        tryGc();
        const before = sampleTotalMem();
        let peakHeap = before.heap;
        let peakTotal = before.total;
        const t0 = performance.now();

        const embedded = embedEnvelopeInCarrier(srcBmp4k.value, envelopeBytes, {
          format: "bmp",
        });
        const m1 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m1.heap);
        peakTotal = Math.max(peakTotal, m1.total);
        expect(embedded.ok).toBe(true);
        if (!embedded.ok) throw new Error(`${embedded.error.code}/${embedded.error.reason}`);
        expect(embedded.value.width).toBe(3840);
        expect(embedded.value.height).toBe(2160);
        expect(embedded.value.roundTripVerified).toBe(true);

        const extracted = extractEnvelopeFromCarrier(embedded.value.outputBytes);
        const m2 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m2.heap);
        peakTotal = Math.max(peakTotal, m2.total);
        expect(extracted.ok).toBe(true);
        if (!extracted.ok) throw new Error(`${extracted.error.code}/${extracted.error.reason}`);

        const elapsedMs = performance.now() - t0;
        const peakHeapDelta = peakHeap - before.heap;
        const peakTotalDelta = peakTotal - before.total;

        console.log(
          `[stress-v2] 4K BMP (3840x2160, 8.29 Mpx): outBytes=${toMiB(embedded.value.outputBytes.byteLength)}, ` +
            `elapsed=${elapsedMs.toFixed(1)} ms, peakHeapDelta=${toMiB(peakHeapDelta)}, peakHeapPlusABDelta=${toMiB(peakTotalDelta)}`,
        );

        expect(extracted.value.envelopeBytes).toEqual(envelopeBytes);
        expect(elapsedMs).toBeLessThan(15_000);
        expect(peakHeapDelta).toBeLessThan(256 * MIB);
        expect(peakTotalDelta).toBeLessThan(256 * MIB);

        const opened = await openEnvelope(extracted.value.envelopeBytes, { type: "password", password });
        expect(opened.ok).toBe(true);
        if (opened.ok) expect(dec.decode(opened.value.payload)).toBe(secretText);
      }

      // 2b. High-res (2048x1536, 3.15 Mpx) JPEG embed + extract round-trip
      {
        const rgbaJpeg = makeTexturedRgba(2048, 1536, 0x7799bbdd);
        const srcJpeg = encodeRgba8ToJpeg(2048, 1536, rgbaJpeg, {
          quality: 90,
          subsampling: "4:2:0",
        });
        expect(srcJpeg.ok).toBe(true);
        if (!srcJpeg.ok) throw new Error(srcJpeg.error.message);

        tryGc();
        const before = sampleTotalMem();
        let peakHeap = before.heap;
        let peakTotal = before.total;
        const t0 = performance.now();

        const embedded = embedEnvelopeInCarrier(srcJpeg.value, envelopeBytes, {
          format: "jpeg",
        });
        const m1 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m1.heap);
        peakTotal = Math.max(peakTotal, m1.total);
        expect(embedded.ok).toBe(true);
        if (!embedded.ok) throw new Error(`${embedded.error.code}/${embedded.error.reason}`);
        expect(embedded.value.width).toBe(2048);
        expect(embedded.value.height).toBe(1536);
        expect(embedded.value.roundTripVerified).toBe(true);

        const extracted = extractEnvelopeFromCarrier(embedded.value.outputBytes);
        const m2 = sampleTotalMem();
        peakHeap = Math.max(peakHeap, m2.heap);
        peakTotal = Math.max(peakTotal, m2.total);
        expect(extracted.ok).toBe(true);
        if (!extracted.ok) throw new Error(`${extracted.error.code}/${extracted.error.reason}`);

        const elapsedMs = performance.now() - t0;
        const peakHeapDelta = peakHeap - before.heap;
        const peakTotalDelta = peakTotal - before.total;

        console.log(
          `[stress-v2] High-Res JPEG (2048x1536, 3.15 Mpx): outBytes=${toMiB(embedded.value.outputBytes.byteLength)}, ` +
            `elapsed=${elapsedMs.toFixed(1)} ms, peakHeapDelta=${toMiB(peakHeapDelta)}, peakHeapPlusABDelta=${toMiB(peakTotalDelta)}`,
        );

        expect(extracted.value.envelopeBytes).toEqual(envelopeBytes);
        expect(elapsedMs).toBeLessThan(15_000);
        expect(peakHeapDelta).toBeLessThan(256 * MIB);
        expect(peakTotalDelta).toBeLessThan(256 * MIB);

        const opened = await openEnvelope(extracted.value.envelopeBytes, { type: "password", password });
        expect(opened.ok).toBe(true);
        if (opened.ok) expect(dec.decode(opened.value.payload)).toBe(secretText);
      }
    },
    120_000,
  );

  it(
    "3. rejects oversized inputs (49 MiB PNG, 66 MiB BMP, 25 MiB JPEG, 133 MiB .genv, m=131072/t=6 KDF bomb) in < 50 ms with RESOURCE_LIMIT and < 8 MiB heap delta",
    async () => {
      // Helper measuring parser execution time and heap + arrayBuffers delta excluding fixture allocation
      const measureReject = async (
        label: string,
        fn: () => Promise<{ ok: boolean; error?: { code: string; reason: string } }> | { ok: boolean; error?: { code: string; reason: string } },
      ) => {
        const startMem = process.memoryUsage();
        const heapBefore = startMem.heapUsed;
        const totalBefore = startMem.heapUsed + startMem.arrayBuffers;
        const t0 = performance.now();
        const res = await fn();
        const elapsedMs = performance.now() - t0;
        const endMem = process.memoryUsage();
        const heapDelta = endMem.heapUsed - heapBefore;
        const totalDelta = (endMem.heapUsed + endMem.arrayBuffers) - totalBefore;

        console.log(
          `[stress-v2] oversized reject [${label}]: elapsed=${elapsedMs.toFixed(2)} ms, ` +
            `code=${res.error?.code ?? "OK"}, reason=${res.error?.reason ?? "NONE"}, ` +
            `heapDelta=${toMiB(heapDelta)}, heapPlusABDelta=${toMiB(totalDelta)}`,
        );

        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe("RESOURCE_LIMIT");
        expect(elapsedMs).toBeLessThan(50);
        expect(heapDelta).toBeLessThan(8 * MIB);
        expect(totalDelta).toBeLessThan(8 * MIB);
      };

      // 3a. 49 MiB PNG (exceeds APP_PNG_LIMITS.maxFileBytes = 48 MiB)
      {
        const buf = new Uint8Array(49 * MIB);
        buf.set(PNG_MAGIC, 0);
        await measureReject("49 MiB PNG validatePngPreflight", () =>
          validatePngPreflight(buf, { maxFileBytes: 48 * MIB }),
        );
        await measureReject("49 MiB PNG inspectPngCarrier", () => inspectPngCarrier(buf));
        await measureReject("49 MiB PNG inspectCarrier", () => inspectCarrier(buf));
        await measureReject("49 MiB PNG extractEnvelopeFromCarrier", () =>
          extractEnvelopeFromCarrier(buf),
        );
      }

      // 3b. 66 MiB BMP (exceeds APP_BMP_LIMITS.maxFileBytes = 65 MiB)
      {
        const buf = new Uint8Array(66 * MIB);
        buf.set(BMP_MAGIC, 0);
        const dv = new DataView(buf.buffer);
        dv.setUint32(2, buf.byteLength, true);
        dv.setUint32(10, 54, true);
        dv.setUint32(14, 40, true);
        await measureReject("66 MiB BMP decodeBmpToRgba8", () => decodeBmpToRgba8(buf));
        await measureReject("66 MiB BMP inspectCarrier", () => inspectCarrier(buf));
        await measureReject("66 MiB BMP decodeCarrierToRgba8", () => decodeCarrierToRgba8(buf));
        await measureReject("66 MiB BMP extractEnvelopeFromCarrier", () =>
          extractEnvelopeFromCarrier(buf),
        );
      }

      // 3c. 25 MiB JPEG (exceeds APP_JPEG_LIMITS.maxFileBytes = 24 MiB)
      {
        const buf = new Uint8Array(25 * MIB);
        buf.set(JPEG_SOI_MAGIC, 0);
        buf[3] = 0xe0;
        await measureReject("25 MiB JPEG decodeJpegDct", () => decodeJpegDct(buf));
        await measureReject("25 MiB JPEG inspectCarrier", () => inspectCarrier(buf));
        await measureReject("25 MiB JPEG extractEnvelopeFromCarrier", () =>
          extractEnvelopeFromCarrier(buf),
        );
      }

      // 3d. 133 MiB .genv v1 envelope (exceeds 128 MiB + 4 MiB = 132 MiB hard ceiling)
      //     AND 69 MiB .genv v2 envelope (exceeds GENV_V2_MAX_ENVELOPE_BYTES = 68 MiB)
      {
        const bufV1 = new Uint8Array(133 * MIB);
        bufV1.set(GENV_MAGIC, 0);
        bufV1[4] = GENV_VERSION;
        await measureReject("133 MiB GENV v1 inspectEnvelope", () => inspectEnvelope(bufV1));
        await measureReject("133 MiB GENV v1 openEnvelope", () =>
          openEnvelope(bufV1, { type: "password", password: "any-password" }),
        );
      }
      {
        const bufV2 = new Uint8Array(69 * MIB);
        bufV2.set(GENV_MAGIC, 0);
        bufV2[4] = GENV_V2_VERSION;
        await measureReject("69 MiB GENV v2 inspectEnvelope", () => inspectEnvelope(bufV2));
        await measureReject("69 MiB GENV v2 openEnvelope", () =>
          openEnvelope(bufV2, { type: "password", password: "any-password" }),
        );
      }

      // 3e. m=131072, t=6 KDF bomb (m * t = 786,432 > 393,216 MAX_WORK_PRODUCT)
      {
        await measureReject("KDF bomb validateArgon2Params (m=131072, t=6)", () =>
          validateArgon2Params({ memoryKiB: 131_072, iterations: 6, parallelism: 1 }),
        );

        // Craft a structurally valid GENV v2 envelope then patch shared Argon2id header (offsets 32..40) to m=131072, t=6
        const validV2 = await sealDeniableEnvelope({
          primary: {
            kind: "note",
            payload: enc.encode("kdf-bomb-fixture"),
            filename: "kdf.txt",
            mimeType: "text/plain",
            password: "fixture-password-123",
          },
          kdfPreset: "mobile-tor",
        });
        expect(validV2.ok).toBe(true);
        if (!validV2.ok) throw new Error(validV2.error.message);

        const kdfBombV2 = new Uint8Array(validV2.value.bytes);
        const dv2 = new DataView(kdfBombV2.buffer, kdfBombV2.byteOffset, kdfBombV2.byteLength);
        dv2.setUint32(32, 131_072, false);
        dv2.setUint32(36, 6, false);
        kdfBombV2[40] = 1;

        await measureReject("KDF bomb GENV v2 inspectEnvelope (m=131072, t=6)", () =>
          inspectEnvelope(kdfBombV2),
        );
        await measureReject("KDF bomb GENV v2 openEnvelope (m=131072, t=6)", () =>
          openEnvelope(kdfBombV2, { type: "password", password: "fixture-password-123" }),
        );

        // Also verify GENV v1 password slot KDF bomb rejection
        const validV1 = await sealEnvelope({
          kind: "note",
          payload: enc.encode("kdf-bomb-v1"),
          filename: "kdf-v1.txt",
          mimeType: "text/plain",
          recipients: [{ type: "password", password: "fixture-password-123", preset: "mobile-tor" }],
        });
        expect(validV1.ok).toBe(true);
        if (!validV1.ok) throw new Error(validV1.error.message);

        const kdfBombV1 = new Uint8Array(validV1.value);
        // v1 header base = 28 bytes; slot 0 header = 3 bytes (type=0x01, bodyLen=97); body starts at offset 31
        const dv1 = new DataView(kdfBombV1.buffer, kdfBombV1.byteOffset, kdfBombV1.byteLength);
        dv1.setUint32(31, 131_072, false);
        dv1.setUint32(35, 6, false);
        kdfBombV1[39] = 1;

        await measureReject("KDF bomb GENV v1 inspectEnvelope (m=131072, t=6)", () =>
          inspectEnvelope(kdfBombV1),
        );
        await measureReject("KDF bomb GENV v1 openEnvelope (m=131072, t=6)", () =>
          openEnvelope(kdfBombV1, { type: "password", password: "fixture-password-123" }),
        );
      }
    },
    30_000,
  );

  it(
    "4. endures 20 consecutive wrong passwords on single-use device-bound GENV v2 without consuming quota or deleting DWK, then opens once and expires",
    async () => {
      const storage = new MemoryStorage();
      const policyManager = createLocalPolicyManager({
        storage,
        eventSource: null,
        settleWindowMs: 0,
      });

      const validPassword = "single-use-device-bound-valid-pw-2026";
      const secretNote = "Burn-after-reading device-bound secret";

      const sealed = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode(secretNote),
          filename: "single-use.txt",
          mimeType: "text/plain",
          password: validPassword,
          policy: {
            maxExtractions: 1,
            isDeviceBound: true,
          },
        },
        kdfPreset: "mobile-tor",
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) throw new Error(sealed.error.message);
      expect(sealed.value.deviceKeyRegistrations).toHaveLength(1);

      const reg = sealed.value.deviceKeyRegistrations[0]!;
      const regRes = policyManager.registerSealedPolicy({
        policyIdHex: reg.policyIdHex,
        expiresAtMs: reg.expiresAtMs,
        maxExtractions: reg.maxExtractions,
        isDeviceBound: true,
        expireOnSessionEnd: reg.expireOnSessionEnd,
        deviceKey: reg.deviceKey,
      });
      expect(regRes.ok).toBe(true);

      const hooks = policyManager.createEnvelopePolicyHooks();
      const t0 = performance.now();

      for (let attempt = 1; attempt <= 20; attempt++) {
        const res = await openEnvelope(
          sealed.value.bytes,
          { type: "password", password: `wrong-attempt-${attempt}-nope` },
          undefined,
          undefined,
          hooks,
        );
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("AUTHENTICATION_FAILED");
        }
      }
      const wrongElapsed = performance.now() - t0;

      // Verify usedCount === 0 and DWK is completely intact after 20 failed password attempts
      const managedBefore = policyManager.listManagedPolicies();
      expect(managedBefore).toHaveLength(1);
      expect(managedBefore[0]!.policyIdHex).toBe(reg.policyIdHex);
      expect(managedBefore[0]!.usedCount).toBe(0);
      expect(managedBefore[0]!.hasDeviceKey).toBe(true);
      expect(managedBefore[0]!.revoked).toBe(false);

      const dwkCheck = policyManager.resolveDeviceKey(reg.policyIdHex);
      expect(dwkCheck.ok).toBe(true);
      if (dwkCheck.ok) {
        expect(dwkCheck.deviceKey).toEqual(reg.deviceKey);
        dwkCheck.deviceKey.fill(0);
      }

      // First valid open MUST succeed
      const firstOpen = await openEnvelope(
        sealed.value.bytes,
        { type: "password", password: validPassword },
        undefined,
        undefined,
        hooks,
      );
      expect(firstOpen.ok).toBe(true);
      if (!firstOpen.ok) throw new Error(`${firstOpen.error.code}/${firstOpen.error.reason}`);
      expect(firstOpen.value.authenticated).toBe(true);
      expect(dec.decode(firstOpen.value.payload)).toBe(secretNote);
      expect(firstOpen.value.policy?.usedExtractions).toBe(1);
      expect(firstOpen.value.policy?.remainingExtractions).toBe(0);

      // Verify DWK was auto-deleted upon reaching maxExtractions = 1
      const managedAfter = policyManager.listManagedPolicies();
      expect(managedAfter[0]!.usedCount).toBe(1);
      expect(managedAfter[0]!.hasDeviceKey).toBe(false);

      // Second valid open MUST fail closed with ENVELOPE_EXPIRED
      const secondOpen = await openEnvelope(
        sealed.value.bytes,
        { type: "password", password: validPassword },
        undefined,
        undefined,
        hooks,
      );
      expect(secondOpen.ok).toBe(false);
      if (!secondOpen.ok) {
        expect(secondOpen.error.code).toBe("ENVELOPE_EXPIRED");
      }

      console.log(
        `[stress-v2] 20 wrong passwords + 1 valid open + 1 expired retry: wrong20Elapsed=${wrongElapsed.toFixed(1)} ms`,
      );
    },
    60_000,
  );

  it(
    "5. handles 15 rapid cancel & restart cycles on GhostEnvelopeWorkerClient with 0 unhandled rejections, 0 stale callbacks, and clean idle recovery",
    async () => {
      const unhandled: unknown[] = [];
      const onUnhandled = (reason: unknown): void => {
        unhandled.push(reason);
      };
      process.on("unhandledRejection", onUnhandled);

      try {
        const sealed = await sealDeniableEnvelope({
          primary: {
            kind: "note",
            payload: enc.encode("worker-cancel-stress"),
            filename: "cancel.txt",
            mimeType: "text/plain",
            password: "cancel-stress-password",
          },
          kdfPreset: "mobile-tor",
        });
        expect(sealed.ok).toBe(true);
        if (!sealed.ok) throw new Error(sealed.error.message);

        const pngCover = encodeRgba8ToPng(64, 64, makeTexturedRgba(64, 64));
        expect(pngCover.ok).toBe(true);
        if (!pngCover.ok) throw new Error(pngCover.error.message);

        // Controlled phase: 15 rapid start -> abort -> stale-callback attempt -> restart cycles
        // alternating between crypto and stego domains, then switching to real logic workers for idle recovery.
        let useRealWorkers = false;
        const mockCryptoWorkers: ControlledMockWorker[] = [];
        const mockStegoWorkers: ControlledMockWorker[] = [];

        const client = createWorkerClient({
          allowOfflineStartupFallback: false,
          createCryptoWorker: () => {
            if (useRealWorkers) {
              return new RealLogicWorkerDouble<CryptoWorkerRequest, CryptoWorkerEvent>(attachCryptoWorker);
            }
            const w = new ControlledMockWorker();
            mockCryptoWorkers.push(w);
            return w;
          },
          createStegoWorker: () => {
            if (useRealWorkers) {
              return new RealLogicWorkerDouble<StegoWorkerRequest, StegoWorkerEvent>(attachStegoWorker);
            }
            const w = new ControlledMockWorker();
            mockStegoWorkers.push(w);
            return w;
          },
        });

        let staleProgressCount = 0;
        const t0 = performance.now();

        for (let i = 0; i < 15; i++) {
          const ac = new AbortController();
          let aborted = false;

          if (i % 2 === 0) {
            const p = client.inspectEnvelope(sealed.value.bytes, {
              signal: ac.signal,
              onProgress: () => {
                if (aborted) staleProgressCount++;
              },
            });
            const worker = mockCryptoWorkers[mockCryptoWorkers.length - 1]!;
            // Emit one legitimate pre-abort progress event
            worker.emitMessage({
              kind: "progress",
              jobId: worker.lastJobId,
              percent: 10,
              stage: "inspect",
            });
            aborted = true;
            ac.abort("rapid-stress-cancel");
            // Attempt stale post-abort progress & result events
            worker.emitMessage({
              kind: "progress",
              jobId: worker.lastJobId,
              percent: 99,
              stage: "stale-after-abort",
            });
            worker.emitMessage({
              kind: "result",
              jobId: worker.lastJobId,
              result: { ok: false, error: { code: "MALFORMED_ENVELOPE", reason: "STALE", message: "stale" } },
            });

            const res = await p;
            expect(res.ok).toBe(false);
            if (!res.ok) expect(res.error.code).toBe("CANCELLED");
            expect(worker.terminated).toBe(1);
          } else {
            const p = client.inspectCarrier(pngCover.value, {
              signal: ac.signal,
              onProgress: () => {
                if (aborted) staleProgressCount++;
              },
            });
            const worker = mockStegoWorkers[mockStegoWorkers.length - 1]!;
            aborted = true;
            ac.abort("rapid-stego-cancel");
            worker.emitMessage({
              kind: "progress",
              jobId: worker.lastJobId,
              percent: 88,
              stage: "stale-stego",
            });

            const res = await p;
            expect(res.ok).toBe(false);
            if (!res.ok) expect(res.error.code).toBe("CANCELLED");
            expect(worker.terminated).toBe(1);
          }
        }

        // Flush microtasks/timers to surface any stray rejections or stale callbacks
        await new Promise((r) => setTimeout(r, 20));
        expect(staleProgressCount).toBe(0);
        expect(unhandled).toHaveLength(0);

        // Verify clean idle recovery on BOTH crypto and stego slots using real worker logic
        useRealWorkers = true;
        const [cryptoRecovery, stegoRecovery] = await Promise.all([
          client.inspectEnvelope(sealed.value.bytes),
          client.inspectCarrier(pngCover.value),
        ]);
        expect(cryptoRecovery.ok).toBe(true);
        if (cryptoRecovery.ok) {
          expect(cryptoRecovery.value.version).toBe(2);
        }
        expect(stegoRecovery.ok).toBe(true);
        if (stegoRecovery.ok) {
          expect(stegoRecovery.value.format).toBe("png");
          expect(stegoRecovery.value.width).toBe(64);
        }

        const elapsedMs = performance.now() - t0;
        console.log(
          `[stress-v2] 15 rapid cancel & restart cycles + idle recovery: elapsed=${elapsedMs.toFixed(1)} ms, ` +
            `unhandledRejections=${unhandled.length}, staleCallbacks=${staleProgressCount}`,
        );
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }
    },
    30_000,
  );

  it(
    "6. recovers cleanly from synthetic mid-job worker onerror crashes on both crypto and stego domains",
    async () => {
      const sealed = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("crash-recovery-payload"),
          filename: "crash.txt",
          mimeType: "text/plain",
          password: "crash-recovery-password",
        },
        kdfPreset: "mobile-tor",
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) throw new Error(sealed.error.message);

      const pngCover = encodeRgba8ToPng(64, 64, makeTexturedRgba(64, 64));
      expect(pngCover.ok).toBe(true);
      if (!pngCover.ok) throw new Error(pngCover.error.message);

      let cryptoSpawnCount = 0;
      let stegoSpawnCount = 0;
      let crashingCryptoWorker: ControlledMockWorker | null = null;
      let crashingStegoWorker: ControlledMockWorker | null = null;

      const client = createWorkerClient({
        allowOfflineStartupFallback: false,
        createCryptoWorker: () => {
          cryptoSpawnCount++;
          if (cryptoSpawnCount === 1) {
            crashingCryptoWorker = new ControlledMockWorker();
            return crashingCryptoWorker;
          }
          return new RealLogicWorkerDouble<CryptoWorkerRequest, CryptoWorkerEvent>(attachCryptoWorker);
        },
        createStegoWorker: () => {
          stegoSpawnCount++;
          if (stegoSpawnCount === 1) {
            crashingStegoWorker = new ControlledMockWorker();
            return crashingStegoWorker;
          }
          return new RealLogicWorkerDouble<StegoWorkerRequest, StegoWorkerEvent>(attachStegoWorker);
        },
      });

      // 6a. Crypto worker synthetic mid-job crash (after emitting progress so it's genuinely mid-job)
      const cryptoCrashPromise = client.inspectEnvelope(sealed.value.bytes);
      expect(crashingCryptoWorker).not.toBeNull();
      crashingCryptoWorker!.emitMessage({
        kind: "progress",
        jobId: crashingCryptoWorker!.lastJobId,
        percent: 42,
        stage: "inspect",
      });
      crashingCryptoWorker!.emitError("Simulated V8 worker OOM / crash");

      const cryptoCrashRes = await cryptoCrashPromise;
      expect(cryptoCrashRes.ok).toBe(false);
      if (!cryptoCrashRes.ok) {
        expect(cryptoCrashRes.error.code).toBe("RESOURCE_LIMIT");
        expect(cryptoCrashRes.error.reason).toBe("WORKER_FAILED");
        expect(cryptoCrashRes.error.message).not.toContain("Simulated V8 worker OOM");
      }
      expect(crashingCryptoWorker!.terminated).toBe(1);

      // Next crypto job MUST succeed on fresh worker #2
      const cryptoRecovered = await client.openEnvelope(sealed.value.bytes, {
        type: "password",
        password: "crash-recovery-password",
      });
      expect(cryptoRecovered.ok).toBe(true);
      if (cryptoRecovered.ok) {
        expect(dec.decode(cryptoRecovered.value.payload)).toBe("crash-recovery-payload");
      }
      expect(cryptoSpawnCount).toBe(2);

      // 6b. Stego worker synthetic mid-job crash
      const stegoCrashPromise = client.inspectCarrier(pngCover.value);
      expect(crashingStegoWorker).not.toBeNull();
      crashingStegoWorker!.emitMessage({
        kind: "progress",
        jobId: crashingStegoWorker!.lastJobId,
        percent: 33,
        stage: "decoding",
      });
      crashingStegoWorker!.emitError("Simulated stego worker crash");

      const stegoCrashRes = await stegoCrashPromise;
      expect(stegoCrashRes.ok).toBe(false);
      if (!stegoCrashRes.ok) {
        expect(stegoCrashRes.error.code).toBe("RESOURCE_LIMIT");
        expect(stegoCrashRes.error.reason).toBe("WORKER_FAILED");
      }
      expect(crashingStegoWorker!.terminated).toBe(1);

      // Next stego job MUST succeed on fresh worker #2
      const stegoRecovered = await client.inspectCarrier(pngCover.value);
      expect(stegoRecovered.ok).toBe(true);
      if (stegoRecovered.ok) {
        expect(stegoRecovered.value.format).toBe("png");
        expect(stegoRecovered.value.width).toBe(64);
      }
      expect(stegoSpawnCount).toBe(2);

      console.log(
        `[stress-v2] worker crash recovery PASSED (cryptoSpawns=${cryptoSpawnCount}, stegoSpawns=${stegoSpawnCount})`,
      );
    },
    30_000,
  );

  it(
    "7. fails closed with STORAGE_UNAVAILABLE under QuotaExceededError while deleteDeviceKey and revokePolicy still destroy DWKs via removeItem fallback",
    async () => {
      const storage = new MemoryStorage();
      const policyManager = createLocalPolicyManager({
        storage,
        eventSource: null,
        settleWindowMs: 0,
      });

      const pw1 = "quota-exhaustion-pw-1-2026";
      const pw2 = "quota-exhaustion-pw-2-2026";

      const sealed1 = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("quota-secret-1"),
          filename: "q1.txt",
          mimeType: "text/plain",
          password: pw1,
          policy: { maxExtractions: 2, isDeviceBound: true },
        },
        kdfPreset: "mobile-tor",
      });
      const sealed2 = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("quota-secret-2"),
          filename: "q2.txt",
          mimeType: "text/plain",
          password: pw2,
          policy: { maxExtractions: 2, isDeviceBound: true },
        },
        kdfPreset: "mobile-tor",
      });
      expect(sealed1.ok && sealed2.ok).toBe(true);
      if (!sealed1.ok || !sealed2.ok) throw new Error("Failed to seal quota test envelopes");

      const reg1 = sealed1.value.deviceKeyRegistrations[0]!;
      const reg2 = sealed2.value.deviceKeyRegistrations[0]!;

      expect(
        policyManager.registerSealedPolicy({
          policyIdHex: reg1.policyIdHex,
          expiresAtMs: reg1.expiresAtMs,
          maxExtractions: reg1.maxExtractions,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: reg1.deviceKey,
        }).ok,
      ).toBe(true);

      expect(
        policyManager.registerSealedPolicy({
          policyIdHex: reg2.policyIdHex,
          expiresAtMs: reg2.expiresAtMs,
          maxExtractions: reg2.maxExtractions,
          isDeviceBound: true,
          expireOnSessionEnd: false,
          deviceKey: reg2.deviceKey,
        }).ok,
      ).toBe(true);

      // Exhaust browser storage quota: all subsequent setItem calls throw QuotaExceededError
      storage.quotaExceeded = true;

      // Counter-capped open MUST fail closed with STORAGE_UNAVAILABLE (zero plaintext release)
      const hooks = policyManager.createEnvelopePolicyHooks();
      const openUnderQuota = await openEnvelope(
        sealed1.value.bytes,
        { type: "password", password: pw1 },
        undefined,
        undefined,
        hooks,
      );
      expect(openUnderQuota.ok).toBe(false);
      if (!openUnderQuota.ok) {
        expect(openUnderQuota.error.code).toBe("STORAGE_UNAVAILABLE");
        expect(openUnderQuota.error.reason).toBe("STORAGE_QUOTA_EXCEEDED");
      }

      // deleteDeviceKey MUST still succeed and delete DWK #1 via removeItem fallback
      const key1 = policyStorageKey(reg1.policyIdHex);
      expect(storage.getItem(key1)).not.toBeNull();
      const delRes = policyManager.deleteDeviceKey(reg1.policyIdHex);
      expect(delRes.ok).toBe(true);
      expect(storage.removeItemCalls).toContain(key1);
      expect(storage.getItem(key1)).toBeNull();
      const lookup1 = policyManager.resolveDeviceKey(reg1.policyIdHex);
      expect(lookup1.ok).toBe(false);
      if (!lookup1.ok) expect(lookup1.code).toBe("ENVELOPE_EXPIRED");

      // revokePolicy MUST still succeed and delete DWK #2 via removeItem fallback
      const key2 = policyStorageKey(reg2.policyIdHex);
      expect(storage.getItem(key2)).not.toBeNull();
      const revRes = policyManager.revokePolicy(reg2.policyIdHex);
      expect(revRes.ok).toBe(true);
      expect(storage.removeItemCalls).toContain(key2);
      expect(storage.getItem(key2)).toBeNull();
      const lookup2 = policyManager.resolveDeviceKey(reg2.policyIdHex);
      expect(lookup2.ok).toBe(false);
      if (!lookup2.ok) expect(lookup2.code).toBe("ENVELOPE_EXPIRED");

      // Even after quota recovers, neither deleted DWK can ever reopen its envelope
      storage.quotaExceeded = false;
      const reopen1 = await openEnvelope(
        sealed1.value.bytes,
        { type: "password", password: pw1 },
        undefined,
        undefined,
        hooks,
      );
      const reopen2 = await openEnvelope(
        sealed2.value.bytes,
        { type: "password", password: pw2 },
        undefined,
        undefined,
        hooks,
      );
      expect(reopen1.ok).toBe(false);
      expect(reopen2.ok).toBe(false);
      if (!reopen1.ok) expect(reopen1.error.code).toBe("ENVELOPE_EXPIRED");
      if (!reopen2.ok) expect(reopen2.error.code).toBe("ENVELOPE_EXPIRED");

      console.log(
        `[stress-v2] QuotaExceededError fail-closed + removeItem DWK destruction fallback PASSED ` +
          `(removedKeys=${storage.removeItemCalls.length})`,
      );
    },
    30_000,
  );

  it(
    "8. processes 16 Mpx (4000x4000) PNG, BMP, JPEG carriers & keyed permutation within < 384 MiB combined heapUsed+arrayBuffers delta",
    async () => {
      const { createKeyedPermutation } = await import("../src/stego/permutation.js");
      const { decodeCarrierToRgba8 } = await import("../src/carriers/index.js");

      // Fast textured 4000x4000 (16,000,000 px) buffer outside measurement window
      const w = 4000;
      const h = 4000;
      const rgba16 = new Uint8Array(w * h * 4);
      for (let py = 0; py < h; py++) {
        const row = py * w * 4;
        const py3 = (py * 3) & 0xff;
        for (let px = 0; px < w; px++) {
          const i = row + px * 4;
          const v = (((px >> 2) * 37) ^ ((py >> 2) * 53)) & 0x7f;
          rgba16[i] = (v + (px & 0x3f)) & 0xff;
          rgba16[i + 1] = ((v * 2) + py3) & 0xff;
          rgba16[i + 2] = ((v * 3) + ((px + py) & 0x3f)) & 0xff;
          rgba16[i + 3] = 255;
        }
      }

      tryGc();
      const memBefore = process.memoryUsage();
      const totalBefore = memBefore.heapUsed + memBefore.arrayBuffers;
      let peakTotal = totalBefore;
      const samplePeak = (): void => {
        const m = process.memoryUsage();
        const cur = m.heapUsed + m.arrayBuffers;
        if (cur > peakTotal) peakTotal = cur;
      };

      const t0 = performance.now();
      const permRes = createKeyedPermutation({
        width: w,
        height: h,
        eligiblePixels: w * h,
        rgba: rgba16,
        eligibleIndices: null,
        placementKey: "16mpx-stress-perm-key",
      });
      expect(permRes.ok).toBe(true);
      if (permRes.ok) {
        for (let i = 0; i < 4096; i++) {
          const idx = permRes.value.nextPixelIndex();
          expect(idx).toBeGreaterThanOrEqual(0);
          expect(idx).toBeLessThan(w * h);
        }
        permRes.value.wipe();
      }
      samplePeak();

      const sealed = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("16 Mpx boundary stress payload"),
          filename: "16mpx.txt",
          mimeType: "text/plain",
          password: "16mpx-stress-password-2026",
        },
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) throw new Error(sealed.error.message);

      // 16 Mpx PNG round-trip
      const png16 = encodeRgba8ToPng(w, h, rgba16, { compressionLevel: 3 });
      expect(png16.ok).toBe(true);
      if (!png16.ok) throw new Error(png16.error.message);
      samplePeak();
      const decPng16 = decodeCarrierToRgba8(png16.value);
      expect(decPng16.ok).toBe(true);
      samplePeak();

      // 16 Mpx BMP round-trip
      const bmp16 = encodeRgba8ToBmp(w, h, rgba16);
      expect(bmp16.ok).toBe(true);
      if (!bmp16.ok) throw new Error(bmp16.error.message);
      samplePeak();
      const decBmp16 = decodeBmpToRgba8(bmp16.value);
      expect(decBmp16.ok).toBe(true);
      samplePeak();

      // 16 Mpx JPEG embed + extract round-trip
      const jpg16 = encodeRgba8ToJpeg(w, h, rgba16, { quality: 88, subsampling: "4:2:0" });
      expect(jpg16.ok).toBe(true);
      if (!jpg16.ok) throw new Error(jpg16.error.message);
      samplePeak();
      const embJpg16 = embedEnvelopeInCarrier(jpg16.value, sealed.value.bytes, { format: "jpeg" });
      expect(embJpg16.ok).toBe(true);
      if (!embJpg16.ok) throw new Error(embJpg16.error.message);
      samplePeak();
      const extJpg16 = extractEnvelopeFromCarrier(embJpg16.value.outputBytes);
      expect(extJpg16.ok).toBe(true);
      if (extJpg16.ok) {
        expect(extJpg16.value.envelopeBytes).toEqual(sealed.value.bytes);
      }
      samplePeak();

      const elapsedMs = performance.now() - t0;
      const peakTotalDelta = peakTotal - totalBefore;
      console.log(
        `[stress-v2] 16 Mpx (4000x4000) PNG+BMP+JPEG+KeyedPerm: elapsed=${elapsedMs.toFixed(1)} ms, peakHeapPlusABDelta=${toMiB(peakTotalDelta)}`,
      );
      expect(peakTotalDelta).toBeLessThan(384 * MIB);
    },
    120_000,
  );
});
