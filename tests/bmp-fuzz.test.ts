import fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { decodeBmpToRgba8, encodeRgba8ToBmp } from "../src/bmp/index.js";
import { generateKeyPair, type KeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealEnvelope } from "../src/envelope/index.js";
import { type Result } from "../src/shared/index.js";
import {
  embedEnvelopeInBmp,
  embedEnvelopeInRgba8ToBmp,
  extractEnvelopeFromBmp,
  inspectBmpCarrier,
} from "../src/stego/bmp-stego.js";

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
  "ENVELOPE_EXPIRED",
  "STORAGE_UNAVAILABLE",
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

function writeU16LE(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function makePatternedRgba(width: number, height: number, seed: number): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let s = (seed >>> 0) || 1;
  for (let i = 0; i < width * height; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const o = i * 4;
    rgba[o] = (s >>> 24) & 0xff;
    rgba[o + 1] = (s >>> 16) & 0xff;
    rgba[o + 2] = (s >>> 8) & 0xff;
    rgba[o + 3] = 255;
  }
  return rgba;
}

describe("BMP codec & steganography seeded fast-check fuzzing (3,100 runs)", () => {
  let keyPair: KeyPair;
  let validEnvelope: Uint8Array;
  let embeddedOpaqueStdBmp: Uint8Array;
  let embeddedOpaqueKeyedBmp: Uint8Array;
  let embeddedAlphaV4Bmp: Uint8Array;
  const FUZZ_PLACEMENT_KEY = "bmp-fuzz-placement-key-2026";

  beforeAll(async () => {
    keyPair = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("BMP fuzz test authenticated envelope payload."),
      filename: "bmp-fuzz.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: keyPair.publicKey }],
      padding: false,
    });
    if (!sealed.ok) throw new Error("Failed to seal BMP fuzz fixture envelope");
    validEnvelope = sealed.value;

    const baseRgba = makePatternedRgba(32, 32, 2026);
    const coverRes = encodeRgba8ToBmp(32, 32, baseRgba);
    if (!coverRes.ok) throw new Error("Failed to encode BMP fuzz cover");

    const e1 = embedEnvelopeInBmp(coverRes.value, validEnvelope, { lsbDepth: 1 });
    const e2 = embedEnvelopeInBmp(coverRes.value, validEnvelope, {
      lsbDepth: 2,
      placementKey: FUZZ_PLACEMENT_KEY,
    });
    const alphaRgba = baseRgba.slice();
    for (let p = 0; p < 12; p++) {
      alphaRgba[p * 4 + 3] = p % 2 === 0 ? 0 : 128;
    }
    const e3 = embedEnvelopeInRgba8ToBmp(32, 32, alphaRgba, validEnvelope, { lsbDepth: 1 });
    if (!e1.ok || !e2.ok || !e3.ok) throw new Error("Failed to embed BMP fuzz fixtures");

    embeddedOpaqueStdBmp = e1.value.outputBmp;
    embeddedOpaqueKeyedBmp = e2.value.outputBmp;
    embeddedAlphaV4Bmp = e3.value.outputBmp;
  });

  it("never throws on arbitrary random bytes in decodeBmpToRgba8, inspectBmpCarrier, and extractEnvelopeFromBmp (1,000 runs)", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 0, maxLength: 512 }),
        fc.boolean(),
        (bytes, keyed) => {
          const dec = decodeBmpToRgba8(bytes);
          assertWellFormedResult(dec);

          const insp = inspectBmpCarrier(bytes);
          assertWellFormedResult(insp);

          const ext = extractEnvelopeFromBmp(
            bytes,
            keyed ? { placementKey: FUZZ_PLACEMENT_KEY } : undefined,
          );
          assertWellFormedResult(ext);
          // 0..512 bytes cannot hold a valid BMP carrying a >= 182-byte GENV envelope.
          expect(ext.ok).toBe(false);
        },
      ),
      { numRuns: 1000, seed: 20260401 },
    );
  });

  it("never throws or OOMs on structured adversarial BMP headers (800 runs)", () => {
    const dibSizes = fc.constantFrom(0, 12, 40, 52, 56, 64, 108, 124, 256);
    const bitCounts = fc.constantFrom(0, 1, 2, 4, 8, 15, 16, 24, 32, 64);
    const compressions = fc.constantFrom(0, 1, 2, 3, 4, 5, 6, 7, 99);
    const heights = fc.oneof(
      fc.integer({ min: -32, max: 32 }),
      fc.constantFrom(-2_147_483_648, -9000, 0, 8193, 2_147_483_647),
    );
    const widths = fc.oneof(
      fc.integer({ min: -4, max: 32 }),
      fc.constantFrom(0, 5000, 8193, 2_147_483_647),
    );

    fc.assert(
      fc.property(
        dibSizes,
        widths,
        heights,
        bitCounts,
        compressions,
        fc.integer({ min: 0, max: 2 }), // planes
        fc.integer({ min: 0, max: 300 }), // clrUsed
        fc.integer({ min: 0, max: 300 }), // offBits
        fc.uint8Array({ minLength: 0, maxLength: 384 }), // tail payload/masks/palette
        (dibSize, width, height, bitCount, comp, planes, clrUsed, offBits, tail) => {
          const buf = new Uint8Array(54 + tail.length);
          buf[0] = 0x42;
          buf[1] = 0x4d;
          writeU32LE(buf, 2, buf.length);
          writeU32LE(buf, 10, offBits);
          writeU32LE(buf, 14, dibSize);
          writeU32LE(buf, 18, width >>> 0);
          writeU32LE(buf, 22, height >>> 0);
          writeU16LE(buf, 26, planes);
          writeU16LE(buf, 28, bitCount);
          writeU32LE(buf, 30, comp);
          writeU32LE(buf, 46, clrUsed);
          buf.set(tail, 54);

          const dec = decodeBmpToRgba8(buf);
          assertWellFormedResult(dec);
          if (dec.ok) {
            expect(dec.value.rgba.length).toBe(dec.value.width * dec.value.height * 4);
            expect(dec.value.width).toBeGreaterThan(0);
            expect(dec.value.height).toBeGreaterThan(0);
            expect(dec.value.width * dec.value.height).toBeLessThanOrEqual(16_000_000);
          }

          const ext = extractEnvelopeFromBmp(buf);
          assertWellFormedResult(ext);
        },
      ),
      { numRuns: 800, seed: 20260402 },
    );
  });

  it("encodeRgba8ToBmp -> decodeBmpToRgba8 round-trips arbitrary RGBA8 buffers & DPI settings (700 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 20 }),
        fc.integer({ min: 1, max: 20 }),
        fc.boolean(), // includeAlpha
        fc.integer({ min: 1, max: 0x7fffffff }), // pixel seed
        fc.option(fc.integer({ min: 1, max: 600 }), { nil: undefined }), // optional dpi
        (width, height, includeAlpha, seed, dpi) => {
          const rgba = makePatternedRgba(width, height, seed);
          if (includeAlpha) {
            let s = seed >>> 0;
            for (let i = 0; i < width * height; i++) {
              s = (Math.imul(s, 1103515245) + 12345) >>> 0;
              const mod = s & 7;
              rgba[i * 4 + 3] = mod === 0 ? 0 : mod === 1 ? (s >>> 8) & 0xff : 255;
            }
          }

          const enc = encodeRgba8ToBmp(width, height, rgba, dpi !== undefined ? { dpi } : undefined);
          assertWellFormedResult(enc);
          expect(enc.ok).toBe(true);
          if (!enc.ok) return;

          const dec = decodeBmpToRgba8(enc.value);
          assertWellFormedResult(dec);
          expect(dec.ok).toBe(true);
          if (!dec.ok) return;

          expect(dec.value.width).toBe(width);
          expect(dec.value.height).toBe(height);
          const expectedPpm = dpi !== undefined ? Math.max(1, Math.round(dpi / 0.0254)) : 0;
          expect(dec.value.info.pixelsPerMeterX).toBe(expectedPpm);
          expect(dec.value.info.pixelsPerMeterY).toBe(expectedPpm);
          if (dpi !== undefined) {
            expect(Math.round(dec.value.info.pixelsPerMeterX * 0.0254)).toBe(dpi);
            expect(Math.round(dec.value.info.pixelsPerMeterY * 0.0254)).toBe(dpi);
          }
          // Compare exact pixel equality accounting for canonical RGB zeroing on alpha === 0
          for (let i = 0; i < rgba.length; i += 4) {
            const a = rgba[i + 3]!;
            expect(dec.value.rgba[i + 3]).toBe(a);
            if (a === 0) {
              expect(dec.value.rgba[i]).toBe(0);
              expect(dec.value.rgba[i + 1]).toBe(0);
              expect(dec.value.rgba[i + 2]).toBe(0);
            } else {
              expect(dec.value.rgba[i]).toBe(rgba[i]);
              expect(dec.value.rgba[i + 1]).toBe(rgba[i + 1]);
              expect(dec.value.rgba[i + 2]).toBe(rgba[i + 2]);
            }
          }
        },
      ),
      { numRuns: 700, seed: 20260403 },
    );
  });

  it("embedEnvelopeInBmp -> extractEnvelopeFromBmp round-trips across randomized dimensions, alpha, LSB depth, DPI, and placement modes (300 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 8, max: 44 }),
        fc.integer({ min: 8, max: 44 }),
        fc.integer({ min: 0, max: 70 }), // transparent percentage
        fc.constantFrom(1 as const, 2 as const),
        fc.constantFrom("standard" as const, "keyed" as const),
        fc.option(fc.integer({ min: 72, max: 300 }), { nil: undefined }),
        fc.integer({ min: 1, max: 0x7fffffff }),
        (width, height, transparentPct, lsbDepth, placement, dpi, seed) => {
          const rgba = makePatternedRgba(width, height, seed);
          let s = seed >>> 0;
          let opaqueCount = 0;
          for (let p = 0; p < width * height; p++) {
            s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
            if (s % 100 < transparentPct) {
              rgba[p * 4 + 3] = (s >>> 8) % 2 === 0 ? 0 : 128;
            } else {
              rgba[p * 4 + 3] = 255;
              opaqueCount++;
            }
          }
          const enc = encodeRgba8ToBmp(width, height, rgba, dpi !== undefined ? { dpi } : undefined);
          expect(enc.ok).toBe(true);
          if (!enc.ok) return;

          const insp = inspectBmpCarrier(enc.value);
          expect(insp.ok).toBe(true);
          if (!insp.ok) return;
          expect(insp.value.eligiblePixels).toBe(opaqueCount);
          const expectedCap = lsbDepth === 1 ? insp.value.capacity1BitBytes : insp.value.capacity2BitBytes;

          const placementKey = placement === "keyed" ? FUZZ_PLACEMENT_KEY : undefined;
          const emb = embedEnvelopeInBmp(enc.value, validEnvelope, {
            lsbDepth,
            placement,
            placementKey,
            dpi,
          });
          assertWellFormedResult(emb);

          if (validEnvelope.length > expectedCap) {
            expect(emb.ok).toBe(false);
            if (!emb.ok) expect(emb.error.code).toBe("CAPACITY_EXCEEDED");
          } else {
            expect(emb.ok).toBe(true);
            if (!emb.ok) return;
            expect(emb.value.verifiedRoundTrip).toBe(true);
            expect(emb.value.eligiblePixels).toBe(opaqueCount);
            const ext = extractEnvelopeFromBmp(emb.value.outputBmp, { placement, placementKey });
            expect(ext.ok).toBe(true);
            if (ext.ok) {
              expect(ext.value.envelopeBytes).toEqual(validEnvelope);
              expect(ext.value.lsbDepth).toBe(lsbDepth);
              expect(ext.value.placement).toBe(placement);
            }
          }
        },
      ),
      { numRuns: 300, seed: 20260405 },
    );
  });

  it("never throws on mutated embedded BMP carriers and rejects corrupted envelopes at extract or AEAD open (600 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(0, 1, 2), // fixture selector
        fc.array(
          fc.record({
            offsetFrac: fc.integer({ min: 0, max: 9999 }),
            mask: fc.integer({ min: 1, max: 255 }),
          }),
          { minLength: 1, maxLength: 5 },
        ),
        async (fixtureIdx, mutations) => {
          const base =
            fixtureIdx === 0
              ? embeddedOpaqueStdBmp
              : fixtureIdx === 1
                ? embeddedOpaqueKeyedBmp
                : embeddedAlphaV4Bmp;
          const mutated = base.slice();
          for (const m of mutations) {
            const pos = Math.floor((m.offsetFrac / 10000) * mutated.length);
            mutated[pos] = mutated[pos]! ^ m.mask;
          }

          const ext = extractEnvelopeFromBmp(
            mutated,
            fixtureIdx === 1 ? { placementKey: FUZZ_PLACEMENT_KEY } : undefined,
          );
          assertWellFormedResult(ext);
          if (ext.ok) {
            const opened = await openEnvelope(ext.value.envelopeBytes, {
              type: "x25519",
              privateKey: keyPair.privateKey,
            });
            assertWellFormedResult(opened);
            if (opened.ok) {
              // Only possible if all random mutations landed in unused pixels/padding:
              // extracted envelope MUST match original exact bytes!
              expect(ext.value.envelopeBytes).toEqual(validEnvelope);
            }
          }
        },
      ),
      { numRuns: 600, seed: 20260404 },
    );
  });
});
