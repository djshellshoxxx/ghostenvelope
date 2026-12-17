import fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, type KeyPair } from "../src/crypto/index.js";
import { inspectEnvelope, openEnvelope, sealEnvelope } from "../src/envelope/index.js";
import {
  buildCanonicalHuffmanTable,
  buildHuffmanDecodeTable,
  decodeJpegDct,
  decodeJpegToRgba8,
  encodeDctToBaselineJpeg,
  encodeRgba8ToDct,
  encodeRgba8ToJpeg,
  validateHuffmanCounts,
} from "../src/jpeg/index.js";
import type { Result } from "../src/shared/index.js";
import {
  embedEnvelopeInJpeg,
  extractEnvelopeFromJpeg,
  inspectJpegCarrier,
  isEligibleJpegAcCoeff,
} from "../src/stego/jpeg-stego.js";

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
      const wave = Math.round(48 * Math.sin(x * 0.41) * Math.cos(y * 0.33));
      rgba[o] = Math.max(0, Math.min(255, 128 + wave + (((s >>> 24) & 0x7f) - 64)));
      rgba[o + 1] = Math.max(0, Math.min(255, 124 - wave + (((s >>> 16) & 0x7f) - 64)));
      rgba[o + 2] = Math.max(0, Math.min(255, 130 + (((s >>> 8) & 0x7f) - 64)));
      rgba[o + 3] = 255;
    }
  }
  return rgba;
}

function makeSegment(marker: number, payload: Uint8Array): Uint8Array {
  const segLen = payload.length + 2;
  const out = new Uint8Array(4 + payload.length);
  out[0] = 0xff;
  out[1] = marker & 0xff;
  out[2] = (segLen >>> 8) & 0xff;
  out[3] = segLen & 0xff;
  out.set(payload, 4);
  return out;
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

describe("JPEG codec & GEJ1 steganography seeded fuzz suite (8,200 runs)", () => {
  let keyPair: KeyPair;
  let validEnvelope: Uint8Array;
  let baseJpeg: Uint8Array;
  let embeddedMode0Jpeg: Uint8Array;
  let embeddedMode1Jpeg: Uint8Array;
  const FUZZ_KEY = "jpeg-fuzz-key-2026";

  beforeAll(async () => {
    keyPair = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("Fuzz test authenticated JPEG GEJ1 payload."),
      filename: "jpeg-fuzz.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: keyPair.publicKey }],
      padding: false,
    });
    if (!sealed.ok) throw new Error("Failed to seal fuzz envelope");
    validEnvelope = sealed.value;

    const cover = encodeRgba8ToJpeg(96, 64, makeTexturedRgba(96, 64, 2026), {
      quality: 92,
      subsampling: "4:2:0",
    });
    if (!cover.ok) throw new Error("Failed to build fuzz base JPEG");
    baseJpeg = cover.value;

    const e0 = embedEnvelopeInJpeg(baseJpeg, validEnvelope, { placement: "standard" });
    const e1 = embedEnvelopeInJpeg(baseJpeg, validEnvelope, { placementKey: FUZZ_KEY });
    if (!e0.ok || !e1.ok) throw new Error("Failed to embed fuzz JPEGs");
    embeddedMode0Jpeg = e0.value.outputJpeg;
    embeddedMode1Jpeg = e1.value.outputJpeg;
  });

  it("1. arbitrary SOI-prefixed byte streams never throw in decoder or extractor (1,200 runs)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 512 }), (tail) => {
        const buf = new Uint8Array(2 + tail.length);
        buf[0] = 0xff;
        buf[1] = 0xd8;
        buf.set(tail, 2);
        assertWellFormedResult(decodeJpegDct(buf));
        assertWellFormedResult(extractEnvelopeFromJpeg(buf));
      }),
      { seed: 20260101, numRuns: 1_200 },
    );
  });

  it("2. structured mutated JPEG marker/DHT/SOF/DRI/SOS streams fail closed without throwing (1,200 runs)", () => {
    const markerArb = fc.constantFrom(
      0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc9, 0xda, 0xdb, 0xdd, 0xe0, 0xe1, 0xee, 0xfe, 0xd0, 0xd9,
    );
    const segArb = fc.tuple(markerArb, fc.uint8Array({ minLength: 0, maxLength: 96 }));

    fc.assert(
      fc.property(
        fc.array(segArb, { minLength: 1, maxLength: 10 }),
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        (segs, trailingScan) => {
          const parts: Uint8Array[] = [new Uint8Array([0xff, 0xd8])];
          for (const [m, payload] of segs) {
            if (m === 0xd0 || m === 0xd9) {
              parts.push(new Uint8Array([0xff, m]));
            } else {
              parts.push(makeSegment(m, payload));
              if (m === 0xda) {
                parts.push(trailingScan);
              }
            }
          }
          parts.push(new Uint8Array([0xff, 0xd9]));
          const buf = concatBytes(...parts);
          assertWellFormedResult(decodeJpegDct(buf));
          assertWellFormedResult(inspectJpegCarrier(buf));
        },
      ),
      { seed: 20260102, numRuns: 1_200 },
    );
  });

  it("3. mutated progressive SOF2 spectral/successive scans never hang or throw (1,200 runs)", () => {
    const q1 = new Uint8Array(65);
    q1.fill(2);
    q1[0] = 0;

    // Valid complete-ish minimal DC/AC DHT (16 codes of length 4)
    const dhtPayload = new Uint8Array(1 + 16 + 16);
    dhtPayload[0] = 0x00;
    dhtPayload[4] = 16;
    for (let i = 0; i < 16; i++) dhtPayload[17 + i] = i;

    const acDhtPayload = new Uint8Array(1 + 16 + 16);
    acDhtPayload[0] = 0x10;
    acDhtPayload[4] = 16;
    for (let i = 0; i < 16; i++) acDhtPayload[17 + i] = (i << 4) | (i === 15 ? 0 : 1);

    const scanSpecArb = fc.record({
      ss: fc.integer({ min: 0, max: 65 }),
      se: fc.integer({ min: 0, max: 65 }),
      ah: fc.integer({ min: 0, max: 15 }),
      al: fc.integer({ min: 0, max: 15 }),
      entropy: fc.uint8Array({ minLength: 0, maxLength: 48 }),
    });

    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 32 }),
        fc.integer({ min: 1, max: 32 }),
        fc.integer({ min: 0, max: 4 }),
        fc.array(scanSpecArb, { minLength: 1, maxLength: 6 }),
        (w, h, dri, scans) => {
          const parts: Uint8Array[] = [
            new Uint8Array([0xff, 0xd8]),
            makeSegment(0xdb, q1),
            makeSegment(0xc2, new Uint8Array([8, 0, h, 0, w, 1, 1, 0x11, 0])),
            makeSegment(0xc4, dhtPayload),
            makeSegment(0xc4, acDhtPayload),
          ];
          if (dri > 0) {
            parts.push(makeSegment(0xdd, new Uint8Array([0, dri])));
          }
          for (const sc of scans) {
            parts.push(
              makeSegment(
                0xda,
                new Uint8Array([1, 1, 0x00, sc.ss & 0xff, sc.se & 0xff, ((sc.ah & 0x0f) << 4) | (sc.al & 0x0f)]),
              ),
            );
            parts.push(sc.entropy);
          }
          parts.push(new Uint8Array([0xff, 0xd9]));
          const buf = concatBytes(...parts);
          const dec = decodeJpegDct(buf);
          assertWellFormedResult(dec);
          if (dec.ok) {
            assertWellFormedResult(decodeJpegToRgba8(buf));
          }
        },
      ),
      { seed: 20260103, numRuns: 1_200 },
    );
  });

  it("4. canonical Huffman builder & Kraft validator fuzz invariants (1,000 runs)", () => {
    fc.assert(
      fc.property(
        fc.array(fc.tuple(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 1, max: 100_000 })), {
          minLength: 0,
          maxLength: 256,
        }),
        fc.uint8Array({ minLength: 16, maxLength: 16 }),
        (pairs, randBits) => {
          // Canonical builder MUST always produce a valid <=16-bit non-all-1s Huffman table
          const freqs = new Float64Array(256);
          for (const [sym, w] of pairs) {
            freqs[sym] = freqs[sym]! + w;
          }
          const table = buildCanonicalHuffmanTable(freqs);
          const valid = validateHuffmanCounts(table.bits, table.values);
          expect(valid.ok).toBe(true);
          if (valid.ok) {
            expect(valid.value.kraftSum).toBeLessThan(65_536);
          }
          const decTbl = buildHuffmanDecodeTable(table.bits, table.values);
          expect(decTbl.ok).toBe(true);
          for (let sym = 0; sym < 256; sym++) {
            if (freqs[sym]! > 0) {
              const len = table.lengths[sym]!;
              expect(len).toBeGreaterThanOrEqual(1);
              expect(len).toBeLessThanOrEqual(16);
              expect(table.codes[sym]).not.toBe((1 << len) - 1);
            }
          }

          // Random untrusted BITS array MUST never throw in validator/decoder builder
          let sum = 0;
          for (let i = 0; i < 16; i++) sum += randBits[i]!;
          const vals = new Uint8Array(Math.min(sum, 260));
          const decRand = buildHuffmanDecodeTable(randBits, vals);
          assertWellFormedResult(decRand);
        },
      ),
      { seed: 20260104, numRuns: 1_000 },
    );
  });

  it("5. byte-level mutations & truncations of embedded GEJ1 JPEGs never throw and never silently forge envelopes (1,200 runs)", () => {
    fc.assert(
      fc.property(
        fc.boolean(),
        fc.array(
          fc.record({
            idx: fc.integer({ min: 0, max: 100_000 }),
            xor: fc.integer({ min: 1, max: 255 }),
          }),
          { minLength: 1, maxLength: 8 },
        ),
        fc.option(fc.integer({ min: 0, max: 100_000 }), { nil: undefined }),
        (useKeyed, flips, truncateTo) => {
          const src = useKeyed ? embeddedMode1Jpeg : embeddedMode0Jpeg;
          const mutated = new Uint8Array(src);
          for (const f of flips) {
            const p = f.idx % mutated.length;
            mutated[p] = mutated[p]! ^ f.xor;
          }
          const target =
            truncateTo !== undefined ? mutated.subarray(0, truncateTo % mutated.length) : mutated;
          const opts = useKeyed ? { placementKey: FUZZ_KEY } : { placement: "standard" as const };
          const res = extractEnvelopeFromJpeg(target, opts);
          assertWellFormedResult(res);
          if (res.ok) {
            expect(inspectEnvelope(res.value.envelopeBytes).ok).toBe(true);
          }
        },
      ),
      { seed: 20260105, numRuns: 1_200 },
    );
  });

  it("6. DCT-level single/multi coefficient bit-flips on embedded GEJ1 JPEGs fail closed at GEJ1 or AEAD (700 runs)", async () => {
    const dct0Res = decodeJpegDct(embeddedMode0Jpeg);
    const dct1Res = decodeJpegDct(embeddedMode1Jpeg);
    if (!dct0Res.ok || !dct1Res.ok) throw new Error("Failed to decode embedded fixtures");

    const collectEligible = (blocks: Int16Array): number[] => {
      const out: number[] = [];
      for (let b = 0; b < blocks.length / 64; b++) {
        const base = b * 64;
        for (let k = 1; k < 64; k++) {
          if (isEligibleJpegAcCoeff(blocks[base + k]!)) out.push(base + k);
        }
      }
      return out;
    };
    const elig0 = collectEligible(dct0Res.value.components[0]!.blocks);
    const elig1 = collectEligible(dct1Res.value.components[0]!.blocks);

    await fc.assert(
      fc.asyncProperty(
        fc.boolean(),
        fc.array(fc.integer({ min: 0, max: 100_000 }), { minLength: 1, maxLength: 4 }),
        async (useKeyed, pickIndices) => {
          const srcDct = useKeyed ? dct1Res.value : dct0Res.value;
          const elig = useKeyed ? elig1 : elig0;
          const clonedY = new Int16Array(srcDct.components[0]!.blocks);

          // Flip magnitude LSB on chosen eligible coefficients
          for (const rawIdx of pickIndices) {
            const idx = elig[rawIdx % elig.length]!;
            const c = clonedY[idx]!;
            const mag = Math.abs(c);
            const flippedMag = mag ^ 1;
            clonedY[idx] = c < 0 ? -flippedMag : flippedMag;
          }

          const modJpeg = encodeDctToBaselineJpeg({
            width: srcDct.width,
            height: srcDct.height,
            components: [
              { ...srcDct.components[0]!, blocks: clonedY },
              srcDct.components[1]!,
              srcDct.components[2]!,
            ],
            quantTables: srcDct.quantTables,
          });
          expect(modJpeg.ok).toBe(true);
          if (!modJpeg.ok) return;

          const opts = useKeyed ? { placementKey: FUZZ_KEY } : { placement: "standard" as const };
          const ext = extractEnvelopeFromJpeg(modJpeg.value, opts);
          assertWellFormedResult(ext);

          if (ext.ok) {
            // If flip landed outside embedded body bits, bytes must equal original;
            // if flip landed inside body bits, openEnvelope AEAD MUST reject!
            const opened = await openEnvelope(ext.value.envelopeBytes, {
              type: "x25519",
              privateKey: keyPair.privateKey,
            });
            if (opened.ok) {
              expect(ext.value.envelopeBytes).toEqual(validEnvelope);
            } else {
              expect(["AUTHENTICATION_FAILED", "MALFORMED_ENVELOPE"]).toContain(opened.error.code);
            }
          }
        },
      ),
      { seed: 20260106, numRuns: 700 },
    );
  }, 30_000);

  it("7. random dimensions, quality 50..100, subsampling, and DRI round-trip bit-identically in DCT domain (500 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 48 }),
        fc.integer({ min: 1, max: 48 }),
        fc.integer({ min: 50, max: 100 }),
        fc.constantFrom("4:2:0" as const, "4:4:4" as const),
        fc.integer({ min: 0, max: 7 }),
        fc.integer({ min: 1, max: 1_000_000 }),
        (w, h, q, sub, dri, seed) => {
          const rgba = makeTexturedRgba(w, h, seed);
          const dctRes = encodeRgba8ToDct(w, h, rgba, { quality: q, subsampling: sub });
          expect(dctRes.ok).toBe(true);
          if (!dctRes.ok) return;

          const encRes = encodeDctToBaselineJpeg(dctRes.value, { restartInterval: dri });
          expect(encRes.ok).toBe(true);
          if (!encRes.ok) return;

          const decRes = decodeJpegDct(encRes.value);
          expect(decRes.ok).toBe(true);
          if (!decRes.ok) return;

          expect(decRes.value.width).toBe(w);
          expect(decRes.value.height).toBe(h);
          expect(decRes.value.subsampling).toBe(sub);
          expect(decRes.value.restartInterval).toBe(dri);
          for (let c = 0; c < 3; c++) {
            expect(decRes.value.components[c]!.blocks).toEqual(dctRes.value.components[c]!.blocks);
          }
        },
      ),
      { seed: 20260107, numRuns: 500 },
    );
  });

  it("8. multi-0xFF stuffing, APP2/11/12/13/ExtendedXMP metadata segments, trailing EOI, and maxDurationMs bounds never throw (1,200 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 6 }),
        fc.constantFrom(0xe2, 0xeb, 0xec, 0xed, 0xe1),
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        fc.uint8Array({ minLength: 0, maxLength: 32 }),
        fc.oneof(
          fc.constant(undefined),
          fc.constant(0),
          fc.constant(-5),
          fc.constant(Number.NaN),
          fc.constant(100),
        ),
        (ffCount, appMarker, appPayload, trailingAfterEoi, maxDurationMs) => {
          const stuffing = new Uint8Array(ffCount);
          stuffing.fill(0xff);
          const appSeg = makeSegment(appMarker, appPayload);
          const baseWithoutSoi = baseJpeg.subarray(2);
          const crafted = concatBytes(
            new Uint8Array([0xff, 0xd8]),
            stuffing,
            appSeg,
            baseWithoutSoi,
            trailingAfterEoi,
          );
          const decOpts = maxDurationMs === undefined ? undefined : { maxDurationMs };
          const dctRes = decodeJpegDct(crafted, decOpts);
          assertWellFormedResult(dctRes);
          const rgbaRes = decodeJpegToRgba8(crafted, decOpts);
          assertWellFormedResult(rgbaRes);
          const inspRes = inspectJpegCarrier(crafted);
          assertWellFormedResult(inspRes);
          if (inspRes.ok && trailingAfterEoi.length > 0) {
            expect(inspRes.value.metadataFields.some((f) => f.key === "JPEG:TrailingAfterEOI")).toBe(true);
          }
        },
      ),
      { seed: 20260108, numRuns: 1_200 },
    );
  });

  it("9. randomized embedEnvelopeInJpeg -> extractEnvelopeFromJpeg round-trips across dimensions, quality, subsampling, and placement modes (200 runs)", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 40, max: 96 }),
        fc.integer({ min: 40, max: 96 }),
        fc.integer({ min: 65, max: 98 }),
        fc.constantFrom("4:2:0" as const, "4:4:4" as const),
        fc.constantFrom("standard" as const, "keyed" as const),
        fc.boolean(), // trigger transcode path via explicit jpegQuality vs direct path
        fc.integer({ min: 1, max: 0x7fffffff }),
        (w, h, quality, subsampling, placement, forceTranscode, seed) => {
          const rgba = makeTexturedRgba(w, h, seed);
          const coverRes = encodeRgba8ToJpeg(w, h, rgba, { quality, subsampling });
          expect(coverRes.ok).toBe(true);
          if (!coverRes.ok) return;

          const insp = inspectJpegCarrier(coverRes.value);
          expect(insp.ok).toBe(true);
          if (!insp.ok) return;

          const placementKey = placement === "keyed" ? FUZZ_KEY : undefined;
          const emb = embedEnvelopeInJpeg(coverRes.value, validEnvelope, {
            placement,
            placementKey,
            ...(forceTranscode ? { jpegQuality: quality, jpegSubsampling: subsampling } : {}),
          });
          assertWellFormedResult(emb);

          if (!forceTranscode && validEnvelope.length > insp.value.capacityBytes) {
            expect(emb.ok).toBe(false);
            if (!emb.ok) expect(emb.error.code).toBe("CAPACITY_EXCEEDED");
            return;
          }

          if (!forceTranscode) {
            expect(emb.ok).toBe(true);
          } else if (!emb.ok) {
            expect(emb.error.code).toBe("CAPACITY_EXCEEDED");
          }

          if (emb.ok) {
            expect(emb.value.verifiedRoundTrip).toBe(true);
            expect(emb.value.pathUsed).toBe(forceTranscode ? "transcode" : "direct");
            const ext = extractEnvelopeFromJpeg(emb.value.outputJpeg, {
              placement,
              placementKey,
            });
            expect(ext.ok).toBe(true);
            if (ext.ok) {
              expect(ext.value.envelopeBytes).toEqual(validEnvelope);
              expect(ext.value.placement).toBe(placement);
            }
          }
        },
      ),
      { seed: 20260109, numRuns: 200 },
    );
  });
});
