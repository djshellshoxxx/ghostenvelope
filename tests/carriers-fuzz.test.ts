import fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { encodeRgba8ToBmp } from "../src/bmp/index.js";
import {
  detectCarrierFormat,
  embedEnvelopeInCarrier,
  extractEnvelopeFromCarrier,
  inspectCarrier,
  transformRgba8,
} from "../src/carriers/index.js";
import { generateKeyPair } from "../src/crypto/index.js";
import { inspectEnvelope, sealEnvelope } from "../src/envelope/index.js";
import { encodeRgba8ToJpeg } from "../src/jpeg/index.js";
import { encodeRgba8ToPng } from "../src/png/index.js";
import { BMP_MAGIC, JPEG_SOI_MAGIC, PNG_MAGIC, type Result } from "../src/shared/index.js";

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

function makeTexturedRgba(width: number, height: number, seed: number): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let s = (seed >>> 0) || 1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const o = (y * width + x) * 4;
      const wave = Math.round(48 * Math.sin(x * 0.45) * Math.cos(y * 0.37));
      rgba[o] = Math.max(0, Math.min(255, 128 + wave + (((s >>> 24) & 0x7f) - 64)));
      rgba[o + 1] = Math.max(0, Math.min(255, 120 - wave + (((s >>> 16) & 0x7f) - 64)));
      rgba[o + 2] = Math.max(0, Math.min(255, 132 + (((s >>> 8) & 0x7f) - 64)));
      rgba[o + 3] = 255;
    }
  }
  return rgba;
}

describe("Unified carriers & transformRgba8 seeded fast-check fuzzing (4,000 runs)", () => {
  let validPng: Uint8Array;
  let validBmp: Uint8Array;
  let validJpeg: Uint8Array;
  let embeddedPng: Uint8Array;
  let embeddedBmp: Uint8Array;
  let embeddedJpeg: Uint8Array;

  beforeAll(async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("Carrier fuzz test envelope"),
      filename: "fuzz.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    if (!sealed.ok) throw new Error("Failed sealing fuzz envelope");

    const rgba = makeTexturedRgba(96, 96, 0xfeedface);
    const pngRes = encodeRgba8ToPng(96, 96, rgba);
    const bmpRes = encodeRgba8ToBmp(96, 96, rgba);
    const jpegRes = encodeRgba8ToJpeg(96, 96, rgba, { quality: 92 });
    if (!pngRes.ok || !bmpRes.ok || !jpegRes.ok) {
      throw new Error("Failed building fuzz base carriers");
    }
    validPng = pngRes.value;
    validBmp = bmpRes.value;
    validJpeg = jpegRes.value;

    const ePng = embedEnvelopeInCarrier(validPng, sealed.value, { format: "png" });
    const eBmp = embedEnvelopeInCarrier(validBmp, sealed.value, { format: "bmp" });
    const eJpeg = embedEnvelopeInCarrier(validJpeg, sealed.value, { format: "jpeg" });
    if (!ePng.ok || !eBmp.ok || !eJpeg.ok) {
      throw new Error("Failed building fuzz embedded carriers");
    }
    embeddedPng = ePng.value.outputBytes;
    embeddedBmp = eBmp.value.outputBytes;
    embeddedJpeg = eJpeg.value.outputBytes;
  });

  it("fuzzes detectCarrierFormat across 1,000 arbitrary and magic-prefixed inputs with exact magic oracle", () => {
    const magicArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 64 }),
      fc.uint8Array({ minLength: 0, maxLength: 32 }).map((tail) => {
        const out = new Uint8Array(PNG_MAGIC.length + tail.length);
        out.set(PNG_MAGIC, 0);
        out.set(tail, PNG_MAGIC.length);
        return out;
      }),
      fc.uint8Array({ minLength: 0, maxLength: 32 }).map((tail) => {
        const out = new Uint8Array(BMP_MAGIC.length + tail.length);
        out.set(BMP_MAGIC, 0);
        out.set(tail, BMP_MAGIC.length);
        return out;
      }),
      fc.uint8Array({ minLength: 0, maxLength: 32 }).map((tail) => {
        const out = new Uint8Array(JPEG_SOI_MAGIC.length + tail.length);
        out.set(JPEG_SOI_MAGIC, 0);
        out.set(tail, JPEG_SOI_MAGIC.length);
        return out;
      }),
    );

    const expectedFormat = (bytes: Uint8Array): "png" | "bmp" | "jpeg" | null => {
      if (bytes.length >= PNG_MAGIC.length && PNG_MAGIC.every((b, i) => bytes[i] === b)) {
        return "png";
      }
      if (bytes.length >= BMP_MAGIC.length && BMP_MAGIC.every((b, i) => bytes[i] === b)) {
        return "bmp";
      }
      if (
        bytes.length >= JPEG_SOI_MAGIC.length &&
        JPEG_SOI_MAGIC.every((b, i) => bytes[i] === b)
      ) {
        return "jpeg";
      }
      return null;
    };

    fc.assert(
      fc.property(magicArb, (bytes) => {
        expect(detectCarrierFormat(bytes)).toBe(expectedFormat(bytes));
      }),
      { seed: 20260901, numRuns: 1000 },
    );
  });

  it("fuzzes inspectCarrier across 1,000 arbitrary, magic-prefixed, and mutated valid carriers", () => {
    const baseCarriers = () => [validPng, validBmp, validJpeg];

    const fuzzInputArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 512 }),
      fc
        .tuple(fc.constantFrom(0, 1, 2), fc.uint8Array({ minLength: 0, maxLength: 256 }))
        .map(([kind, tail]) => {
          const prefix = kind === 0 ? PNG_MAGIC : kind === 1 ? BMP_MAGIC : JPEG_SOI_MAGIC;
          const out = new Uint8Array(prefix.length + tail.length);
          out.set(prefix, 0);
          out.set(tail, prefix.length);
          return out;
        }),
      fc
        .tuple(
          fc.constantFrom(0, 1, 2),
          fc.integer({ min: 0, max: 100_000 }),
          fc.integer({ min: 0, max: 255 }),
          fc.integer({ min: 0, max: 64 }),
        )
        .map(([idx, pos, xorByte, trimTail]) => {
          const src = baseCarriers()[idx]!;
          const len = Math.max(0, src.length - trimTail);
          const copy = src.slice(0, len);
          if (copy.length > 0) {
            copy[pos % copy.length] = copy[pos % copy.length]! ^ xorByte;
          }
          return copy;
        }),
    );

    fc.assert(
      fc.property(fuzzInputArb, (bytes) => {
        const res = inspectCarrier(bytes);
        assertWellFormedResult(res);
        if (res.ok) {
          expect(res.value.width).toBeGreaterThanOrEqual(1);
          expect(res.value.height).toBeGreaterThanOrEqual(1);
          expect(res.value.capacityBytes.primary).toBeGreaterThanOrEqual(0);
          expect(Array.isArray(res.value.metadataSummary)).toBe(true);
        }
      }),
      { seed: 20260902, numRuns: 1000 },
    );
  });

  it("fuzzes extractEnvelopeFromCarrier across 1,000 corrupted carriers and placement keys", () => {
    const embeddedCarriers = () => [embeddedPng, embeddedBmp, embeddedJpeg];

    const extractArb = fc.tuple(
      fc.oneof(
        fc.uint8Array({ minLength: 0, maxLength: 512 }),
        fc
          .tuple(
            fc.constantFrom(0, 1, 2),
            fc.array(
              fc.tuple(fc.integer({ min: 0, max: 100_000 }), fc.integer({ min: 1, max: 255 })),
              { minLength: 1, maxLength: 6 },
            ),
            fc.integer({ min: 0, max: 128 }),
          )
          .map(([idx, flips, trim]) => {
            const src = embeddedCarriers()[idx]!;
            const copy = src.slice(0, Math.max(0, src.length - trim));
            if (copy.length > 0) {
              for (const [offset, mask] of flips) {
                copy[offset % copy.length] = copy[offset % copy.length]! ^ mask;
              }
            }
            return copy;
          }),
      ),
      fc.option(fc.oneof(fc.constant(""), fc.string({ minLength: 1, maxLength: 32 })), {
        nil: undefined,
      }),
    );

    fc.assert(
      fc.property(extractArb, ([bytes, placementKey]) => {
        const res = extractEnvelopeFromCarrier(
          bytes,
          placementKey !== undefined ? { placementKey } : undefined,
        );
        assertWellFormedResult(res);
        if (placementKey === "") {
          expect(res.ok).toBe(false);
          if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");
        }
        if (res.ok) {
          // Any extracted payload MUST pass full GENV v1/v2 framing inspection
          expect(inspectEnvelope(res.value.envelopeBytes).ok).toBe(true);
        }
      }),
      { seed: 20260903, numRuns: 1000 },
    );
  });

  it("fuzzes transformRgba8 crop, resize, aspect ratio, and EXIF orientation bounds across 1,000 runs", () => {
    const txArb = fc.record({
      srcW: fc.integer({ min: 1, max: 32 }),
      srcH: fc.integer({ min: 1, max: 32 }),
      hasCrop: fc.boolean(),
      cropX: fc.integer({ min: -4, max: 36 }),
      cropY: fc.integer({ min: -4, max: 36 }),
      cropW: fc.integer({ min: -2, max: 40 }),
      cropH: fc.integer({ min: -2, max: 40 }),
      hasTargetW: fc.boolean(),
      targetW: fc.oneof(fc.integer({ min: -2, max: 48 }), fc.constant(9000)),
      hasTargetH: fc.boolean(),
      targetH: fc.oneof(fc.integer({ min: -2, max: 48 }), fc.constant(9000)),
      preserveAspectRatio: fc.boolean(),
      applyExifOrientation: fc.boolean(),
      exifOrientation: fc.option(fc.integer({ min: 0, max: 10 }), { nil: undefined }),
    });

    fc.assert(
      fc.property(txArb, (cfg) => {
        const src = makeTexturedRgba(cfg.srcW, cfg.srcH, cfg.srcW * 97 + cfg.srcH);
        const beforeCopy = src.slice();

        const res = transformRgba8(
          cfg.srcW,
          cfg.srcH,
          src,
          {
            ...(cfg.hasCrop
              ? { crop: { x: cfg.cropX, y: cfg.cropY, width: cfg.cropW, height: cfg.cropH } }
              : {}),
            ...(cfg.hasTargetW ? { targetWidth: cfg.targetW } : {}),
            ...(cfg.hasTargetH ? { targetHeight: cfg.targetH } : {}),
            preserveAspectRatio: cfg.preserveAspectRatio,
            applyExifOrientation: cfg.applyExifOrientation,
          },
          cfg.exifOrientation,
        );

        assertWellFormedResult(res);
        // Source RGBA buffer is NEVER mutated!
        expect(src).toEqual(beforeCopy);

        if (res.ok) {
          expect(res.value.width).toBeGreaterThanOrEqual(1);
          expect(res.value.height).toBeGreaterThanOrEqual(1);
          expect(res.value.width).toBeLessThanOrEqual(8192);
          expect(res.value.height).toBeLessThanOrEqual(8192);
          expect(res.value.width * res.value.height).toBeLessThanOrEqual(16_000_000);
          expect(res.value.rgba.byteLength).toBe(res.value.width * res.value.height * 4);
        }
      }),
      { seed: 20260904, numRuns: 1000 },
    );
  });

  it("verifies transformRgba8 algebraic properties: identity, EXIF orientation group laws, and constant-color preservation (300 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 0x7fffffff }),
        fc.integer({ min: 0, max: 255 }),
        fc.integer({ min: 0, max: 255 }),
        fc.integer({ min: 0, max: 255 }),
        fc.integer({ min: 1, max: 255 }),
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 8 }),
        (w, h, seed, r, g, b, a, dstW, dstH, randOri) => {
          const src = makeTexturedRgba(w, h, seed);

          // 1. Identity: orientation=1 with no crop/resize preserves exact bytes and dimensions
          const idRes = transformRgba8(w, h, src, {}, 1);
          expect(idRes.ok).toBe(true);
          if (!idRes.ok) return;
          expect(idRes.value.width).toBe(w);
          expect(idRes.value.height).toBe(h);
          expect(idRes.value.rgba).toEqual(src);

          // Helper to compose orientation applications
          const applyOri = (
            curW: number,
            curH: number,
            buf: Uint8Array,
            ori: number,
          ): { width: number; height: number; rgba: Uint8Array } => {
            const res = transformRgba8(curW, curH, buf, { applyExifOrientation: true }, ori);
            expect(res.ok).toBe(true);
            if (!res.ok) throw new Error("unexpected orientation failure");
            return res.value;
          };

          // 2. EXIF orientation group laws:
          // ori=6 (90° CW)^4 = id
          let rot6 = { width: w, height: h, rgba: src };
          for (let step = 0; step < 4; step++) {
            rot6 = applyOri(rot6.width, rot6.height, rot6.rgba, 6);
          }
          expect(rot6.width).toBe(w);
          expect(rot6.height).toBe(h);
          expect(rot6.rgba).toEqual(src);

          // ori=6 followed by ori=8 (270° CW) = id
          const rot6Once = applyOri(w, h, src, 6);
          const rot6Then8 = applyOri(rot6Once.width, rot6Once.height, rot6Once.rgba, 8);
          expect(rot6Then8.width).toBe(w);
          expect(rot6Then8.height).toBe(h);
          expect(rot6Then8.rgba).toEqual(src);

          // Involutions: ori in {2, 3, 4, 5, 7} satisfy ori^2 = id
          for (const invOri of [2, 3, 4, 5, 7]) {
            const once = applyOri(w, h, src, invOri);
            const twice = applyOri(once.width, once.height, once.rgba, invOri);
            expect(twice.width).toBe(w);
            expect(twice.height).toBe(h);
            expect(twice.rgba).toEqual(src);
          }

          // 3. Constant-color preservation across orientation + resize (both downscale & upscale)
          const solid = new Uint8Array(w * h * 4);
          for (let i = 0; i < solid.length; i += 4) {
            solid[i] = r;
            solid[i + 1] = g;
            solid[i + 2] = b;
            solid[i + 3] = a;
          }
          const solidTx = transformRgba8(
            w,
            h,
            solid,
            {
              targetWidth: dstW,
              targetHeight: dstH,
              preserveAspectRatio: false,
              applyExifOrientation: true,
            },
            randOri,
          );
          expect(solidTx.ok).toBe(true);
          if (!solidTx.ok) return;
          expect(solidTx.value.width).toBe(dstW);
          expect(solidTx.value.height).toBe(dstH);
          for (let i = 0; i < solidTx.value.rgba.length; i += 4) {
            expect(solidTx.value.rgba[i]).toBe(r);
            expect(solidTx.value.rgba[i + 1]).toBe(g);
            expect(solidTx.value.rgba[i + 2]).toBe(b);
            expect(solidTx.value.rgba[i + 3]).toBe(a);
          }
        },
      ),
      { seed: 20260905, numRuns: 300 },
    );
  });
});
