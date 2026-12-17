import fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, type KeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealEnvelope } from "../src/envelope/index.js";
import { decodePngToRgba8, encodeRgba8ToPng } from "../src/png/index.js";
import { type Result } from "../src/shared/index.js";
import {
  ELIGIBLE_PIXEL_BLOCK_SIZE,
  SparsePixelPermutation,
  buildEligiblePixelBlockPrefixSums,
  calculateStegoCapacityBytes,
  collectEligiblePixelIndices,
  countEligibleOpaquePixels,
  embedEnvelopeInPng,
  extractEnvelopeFromPng,
  inspectPngCarrier,
} from "../src/stego/index.js";
import { cat, chunk, ihdr, SIG } from "./fixtures.js";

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

describe("PNG steganography seeded fast-check fuzzing (2,700 runs)", () => {
  let keyPair: KeyPair;
  let validEnvelope: Uint8Array;
  let embeddedStd1Png: Uint8Array;
  let embeddedStd2Png: Uint8Array;
  let embeddedKeyed1Png: Uint8Array;
  let embeddedStd1Rgba: Uint8Array;
  let embeddedKeyed1Rgba: Uint8Array;
  const FUZZ_PLACEMENT_KEY = "fuzz-placement-key-2026";
  const BASE_W = 32;
  const BASE_H = 32;

  beforeAll(async () => {
    keyPair = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("Fuzz test authenticated envelope payload."),
      filename: "fuzz.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: keyPair.publicKey }],
      padding: false,
    });
    if (!sealed.ok) throw new Error("Failed to seal fuzz fixture envelope");
    validEnvelope = sealed.value;

    const cover = encodeRgba8ToPng(BASE_W, BASE_H, makePatternedRgba(BASE_W, BASE_H, 2026));
    if (!cover.ok) throw new Error("Failed to encode fuzz base PNG");

    const e1 = embedEnvelopeInPng(cover.value, validEnvelope, { lsbDepth: 1, placement: "standard" });
    const e2 = embedEnvelopeInPng(cover.value, validEnvelope, { lsbDepth: 2, placement: "standard" });
    const e3 = embedEnvelopeInPng(cover.value, validEnvelope, {
      lsbDepth: 1,
      placement: "keyed",
      placementKey: FUZZ_PLACEMENT_KEY,
    });
    if (!e1.ok || !e2.ok || !e3.ok) throw new Error("Failed to embed fuzz fixtures");

    embeddedStd1Png = e1.value.outputPng;
    embeddedStd2Png = e2.value.outputPng;
    embeddedKeyed1Png = e3.value.outputPng;

    const d1 = decodePngToRgba8(embeddedStd1Png);
    const d3 = decodePngToRgba8(embeddedKeyed1Png);
    if (!d1.ok || !d3.ok) throw new Error("Failed to decode fuzz fixtures");
    embeddedStd1Rgba = d1.value.rgba;
    embeddedKeyed1Rgba = d3.value.rgba;
  });

  it("never throws on arbitrary random bytes in inspectPngCarrier and extractEnvelopeFromPng (800 runs)", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 0, maxLength: 512 }),
        fc.boolean(),
        (bytes, keyed) => {
          const insp = inspectPngCarrier(bytes);
          assertWellFormedResult(insp);

          const ext = extractEnvelopeFromPng(
            bytes,
            keyed ? { placement: "keyed", placementKey: FUZZ_PLACEMENT_KEY } : { placement: "standard" },
          );
          assertWellFormedResult(ext);
          // Arbitrary 0..512 bytes cannot yield a valid PNG carrying a >= 182-byte GENV envelope.
          expect(ext.ok).toBe(false);
        },
      ),
      { seed: 20261221, numRuns: 800 },
    );
  });

  it("never throws on mutated embedded PNG byte streams and returns bounded Result errors (800 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 2 }),
        fc.constantFrom("flip", "truncate", "append", "splice", "bad-idat"),
        fc.integer({ min: 0, max: 50_000 }),
        fc.integer({ min: 1, max: 255 }),
        fc.uint8Array({ minLength: 1, maxLength: 32 }),
        (fixtureIdx, mode, posSeed, xorByte, extra) => {
          const bases = [embeddedStd1Png, embeddedStd2Png, embeddedKeyed1Png];
          const base = bases[fixtureIdx]!;
          const isKeyed = fixtureIdx === 2;

          let mutated: Uint8Array;
          if (mode === "flip") {
            mutated = base.slice();
            const idx = posSeed % mutated.length;
            mutated[idx] = (mutated[idx]! ^ xorByte) & 0xff;
          } else if (mode === "truncate") {
            const cut = posSeed % base.length;
            mutated = base.subarray(0, cut);
          } else if (mode === "append") {
            mutated = cat(base, extra);
          } else if (mode === "splice") {
            const at = posSeed % base.length;
            mutated = cat(base.subarray(0, at), extra, base.subarray(at));
          } else {
            mutated = cat(SIG, ihdr(BASE_W, BASE_H, 8, 2), chunk("IDAT", extra), chunk("IEND"));
          }

          const insp = inspectPngCarrier(mutated);
          assertWellFormedResult(insp);

          const ext = extractEnvelopeFromPng(
            mutated,
            isKeyed
              ? { placement: "keyed", placementKey: FUZZ_PLACEMENT_KEY }
              : { placement: "standard" },
          );
          assertWellFormedResult(ext);
        },
      ),
      { seed: 20261222, numRuns: 800 },
    );
  });

  it("never throws on random pixel-domain bit-flips and rejects corrupted envelopes at extract or AEAD open (600 runs)", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.boolean(),
        fc.array(
          fc.record({
            pixel: fc.integer({ min: 0, max: BASE_W * BASE_H - 1 }),
            channel: fc.integer({ min: 0, max: 2 }),
            mask: fc.constantFrom(1, 2, 3, 4),
          }),
          { minLength: 1, maxLength: 4 },
        ),
        async (isKeyed, flips) => {
          const rgba = (isKeyed ? embeddedKeyed1Rgba : embeddedStd1Rgba).slice();
          for (const f of flips) {
            const idx = f.pixel * 4 + f.channel;
            rgba[idx] = rgba[idx]! ^ f.mask;
          }
          const enc = encodeRgba8ToPng(BASE_W, BASE_H, rgba);
          expect(enc.ok).toBe(true);
          if (!enc.ok) return;

          const ext = extractEnvelopeFromPng(
            enc.value,
            isKeyed
              ? { placement: "keyed", placementKey: FUZZ_PLACEMENT_KEY }
              : { placement: "standard" },
          );
          assertWellFormedResult(ext);

          if (ext.ok) {
            const identical =
              ext.value.envelopeBytes.length === validEnvelope.length &&
              ext.value.envelopeBytes.every((b, i) => b === validEnvelope[i]);
            if (!identical) {
              // Any extracted mutation MUST fail AEAD authentication — never decrypt corrupted plaintext!
              const opened = await openEnvelope(ext.value.envelopeBytes, {
                type: "x25519",
                privateKey: keyPair.privateKey,
              });
              expect(opened.ok).toBe(false);
              if (!opened.ok) {
                expect(opened.error.code).toBe("AUTHENTICATION_FAILED");
              }
            }
          }
        },
      ),
      { seed: 20261223, numRuns: 600 },
    );
  });

  it("handles arbitrary carrier dimensions and alpha patterns without throwing and honors exact capacity bounds (500 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 48 }),
        fc.integer({ min: 1, max: 48 }),
        fc.integer({ min: 0, max: 100 }),
        fc.constantFrom(1 as const, 2 as const),
        fc.constantFrom("standard" as const, "keyed" as const),
        fc.integer({ min: 1, max: 100_000 }),
        (width, height, transparentPct, lsbDepth, placement, seed) => {
          const rgba = makePatternedRgba(width, height, seed);
          let s = seed >>> 0;
          for (let p = 0; p < width * height; p++) {
            s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
            if (s % 100 < transparentPct) {
              rgba[p * 4 + 3] = (s >>> 8) % 2 === 0 ? 0 : 128;
            }
          }
          const enc = encodeRgba8ToPng(width, height, rgba);
          expect(enc.ok).toBe(true);
          if (!enc.ok) return;

          const expectedEligible = countEligibleOpaquePixels(rgba);
          const expectedCap = calculateStegoCapacityBytes(expectedEligible, lsbDepth);

          const insp = inspectPngCarrier(enc.value);
          assertWellFormedResult(insp);
          expect(insp.ok).toBe(true);
          if (insp.ok) {
            expect(insp.value.width).toBe(width);
            expect(insp.value.height).toBe(height);
            expect(insp.value.eligiblePixels).toBe(expectedEligible);
            expect(insp.value.capacity1BitBytes).toBe(calculateStegoCapacityBytes(expectedEligible, 1));
            expect(insp.value.capacity2BitBytes).toBe(calculateStegoCapacityBytes(expectedEligible, 2));
          }

          const placementKey = placement === "keyed" ? FUZZ_PLACEMENT_KEY : undefined;
          const embedRes = embedEnvelopeInPng(enc.value, validEnvelope, {
            lsbDepth,
            placement,
            placementKey,
          });
          assertWellFormedResult(embedRes);

          if (validEnvelope.length > expectedCap) {
            expect(embedRes.ok).toBe(false);
            if (!embedRes.ok) {
              expect(embedRes.error.code).toBe("CAPACITY_EXCEEDED");
            }
          } else {
            expect(embedRes.ok).toBe(true);
            if (embedRes.ok) {
              expect(embedRes.value.verifiedRoundTrip).toBe(true);
              expect(embedRes.value.eligiblePixels).toBe(expectedEligible);
              const extRes = extractEnvelopeFromPng(embedRes.value.outputPng, {
                placement,
                placementKey,
              });
              expect(extRes.ok).toBe(true);
              if (extRes.ok) {
                expect(extRes.value.envelopeBytes).toEqual(validEnvelope);
              }
            }
          }
        },
      ),
      { seed: 20261224, numRuns: 500 },
    );
  });

  it("enforces SparsePixelPermutation bijection, determinism, and compact 64-pixel block prefix-sum equivalence invariants (400 runs)", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 12, maxLength: 12 }),
        fc.integer({ min: 1, max: 300 }),
        fc.integer({ min: 1, max: 300 }),
        (key, nonce, total, rawCount) => {
          const count = Math.min(rawCount, total);

          // 1. Strict uniqueness in [0, total) and determinism across two instances
          const permA = new SparsePixelPermutation(key, nonce, total, null);
          const permB = new SparsePixelPermutation(key, nonce, total, null);
          try {
            const seen = new Set<number>();
            for (let i = 0; i < count; i++) {
              const a = permA.nextPixelIndex();
              const b = permB.nextPixelIndex();
              expect(a).toBe(b);
              expect(Number.isInteger(a)).toBe(true);
              expect(a).toBeGreaterThanOrEqual(0);
              expect(a).toBeLessThan(total);
              expect(seen.has(a)).toBe(false);
              seen.add(a);
            }
            expect(seen.size).toBe(count);

            // 2. Full bijection over {0, ..., total - 1} when drawing all elements
            for (let i = count; i < total; i++) {
              const a = permA.nextPixelIndex();
              expect(a).toBeGreaterThanOrEqual(0);
              expect(a).toBeLessThan(total);
              expect(seen.has(a)).toBe(false);
              seen.add(a);
            }
            expect(seen.size).toBe(total);
          } finally {
            permA.wipe();
            permB.wipe();
          }
        },
      ),
      { seed: 20261225, numRuns: 300 },
    );

    // 3. Compact 64-pixel block prefix-sum index produces bit-identical pixel coordinates to flat collectEligiblePixelIndices
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 12, maxLength: 12 }),
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 24 }),
        fc.integer({ min: 1, max: 99 }),
        fc.integer({ min: 1, max: 0x7fffffff }),
        (key, nonce, w, h, transparentPct, seed) => {
          const rgba = makePatternedRgba(w, h, seed);
          let s = seed >>> 0;
          for (let p = 0; p < w * h; p++) {
            s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
            if (s % 100 < transparentPct) {
              rgba[p * 4 + 3] = (s >>> 8) % 2 === 0 ? 0 : 128;
            }
          }
          const eligible = countEligibleOpaquePixels(rgba);
          const flat = collectEligiblePixelIndices(rgba, eligible);
          const compact = buildEligiblePixelBlockPrefixSums(rgba, eligible);
          const pFlat = new SparsePixelPermutation(key, nonce, eligible, flat);
          const pCompact = new SparsePixelPermutation(key, nonce, eligible, compact);
          try {
            for (let i = 0; i < eligible; i++) {
              expect(pCompact.nextPixelIndex()).toBe(pFlat.nextPixelIndex());
            }
          } finally {
            pFlat.wipe();
            pCompact.wipe();
          }
        },
      ),
      { seed: 20261226, numRuns: 100 },
    );
  });

  it("HIGH-1: resolves 64-pixel block prefix-sum keyed coordinates identically on wide 4096x64 semi-transparent carriers in milliseconds and wipes owned prefix sums", () => {
    const w = 4096;
    const h = 64;
    const totalPixels = w * h;
    const rgba = makePatternedRgba(w, h, 20261227);
    // 1-pixel transparent left border: previously defeated row-granular O(1) fast-path on every row (O(E*W)).
    for (let y = 0; y < h; y++) {
      rgba[y * w * 4 + 3] = 0;
    }

    const eligible = countEligibleOpaquePixels(rgba);
    expect(eligible).toBe((w - 1) * h);

    const flat = collectEligiblePixelIndices(rgba, eligible);
    const compact = buildEligiblePixelBlockPrefixSums(rgba, eligible);
    expect(compact).not.toBeNull();
    expect(compact!.blockPrefixSums.length).toBe(Math.ceil(totalPixels / ELIGIBLE_PIXEL_BLOCK_SIZE));
    expect(compact!.blockPrefixSums.byteLength).toBeLessThanOrEqual(1024 * 1024);

    const key = new Uint8Array(32).fill(0x5a);
    const nonce = new Uint8Array(12).fill(0xa5);
    const pFlat = new SparsePixelPermutation(key, nonce, eligible, flat);
    const pCompact = new SparsePixelPermutation(key, nonce, eligible, compact, true);

    const expectedCoords = new Uint32Array(eligible);
    const actualCoords = new Uint32Array(eligible);
    let elapsedMs = 0;
    try {
      for (let i = 0; i < eligible; i++) {
        expectedCoords[i] = pFlat.nextPixelIndex();
      }
      const startMs = performance.now();
      for (let i = 0; i < eligible; i++) {
        actualCoords[i] = pCompact.nextPixelIndex();
      }
      elapsedMs = performance.now() - startMs;
    } finally {
      pFlat.wipe();
      pCompact.wipe();
    }
    let mismatches = 0;
    for (let i = 0; i < eligible; i++) {
      if (actualCoords[i] !== expectedCoords[i]) {
        mismatches++;
      }
    }
    expect(mismatches).toBe(0);
    // Bounded O(log(N/64) + 64) resolution over all 262,080 pixels finishes in milliseconds (old O(E*W) took seconds).
    expect(elapsedMs).toBeLessThan(1_000);
    // wipe() zeroes owned blockPrefixSums buffer.
    expect(compact!.blockPrefixSums.every((v) => v === 0)).toBe(true);
  });

  it("LOW-1: invalid PNG maxDurationMs returns typed Result error instead of throwing RangeError", () => {
    for (const badDuration of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 90_001]) {
      const codecOpts = { maxDurationMs: badDuration };
      const insp = inspectPngCarrier(embeddedStd1Png, codecOpts);
      assertWellFormedResult(insp);
      expect(insp.ok).toBe(false);
      if (!insp.ok) {
        expect(insp.error.code).toBe("RESOURCE_LIMIT");
        expect(insp.error.reason).toBe("INVALID_LIMITS");
      }

      const ext = extractEnvelopeFromPng(embeddedStd1Png, { placement: "standard" }, codecOpts);
      assertWellFormedResult(ext);
      expect(ext.ok).toBe(false);
      if (!ext.ok) {
        expect(ext.error.code).toBe("RESOURCE_LIMIT");
        expect(ext.error.reason).toBe("INVALID_LIMITS");
      }

      const emb = embedEnvelopeInPng(embeddedStd1Png, validEnvelope, { lsbDepth: 1 }, codecOpts);
      assertWellFormedResult(emb);
      expect(emb.ok).toBe(false);
      if (!emb.ok) {
        expect(emb.error.code).toBe("RESOURCE_LIMIT");
        expect(emb.error.reason).toBe("INVALID_LIMITS");
      }
    }
  });
});
