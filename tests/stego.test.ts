import { deflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  chacha20Keystream,
  generateKeyPair,
  hkdfSha256,
  sha256,
  sha256Concat,
} from "../src/crypto/index.js";
import { openEnvelope, sealEnvelope } from "../src/envelope/index.js";
import {
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
} from "../src/png/index.js";
import {
  GES1_HEADER_BYTES,
  GES1_HEADER_PIXELS,
  GES1_MAGIC,
  MAX_STEGO_ENVELOPE_BYTES,
  MIN_GENV_V1_BYTES,
  crc24,
} from "../src/shared/index.js";
import {
  GES1_CHACHA_PERM_INFO,
  GES1_PERM_SALT_DOMAIN,
  GES1_STEGO_KEY_DOMAIN,
  SparsePixelPermutation,
  calculateBodyPixels,
  calculateStegoCapacityBytes,
  collectEligiblePixelIndices,
  computeLsbInvariantTop6Hash,
  countEligibleOpaquePixels,
  createKeyedPermutation,
  embedEnvelopeInPng,
  extractEnvelopeFromPng,
  inspectPngCarrier,
} from "../src/stego/index.js";
import { be32, cat, chunk, ihdr, SIG } from "./fixtures.js";

const encoder = new TextEncoder();

/** Deterministic patterned opaque RGBA8 buffer (smooth gradients + texture). */
function makeRgbaBuffer(width: number, height: number, seed = 1): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let state = (seed >>> 0) || 1;
  for (let i = 0; i < width * height; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const o = i * 4;
    rgba[o] = (state >>> 24) & 0xff;
    rgba[o + 1] = (state >>> 16) & 0xff;
    rgba[o + 2] = (state >>> 8) & 0xff;
    rgba[o + 3] = 255;
  }
  return rgba;
}

function makeOpaquePng(width: number, height: number, seed = 1): Uint8Array {
  const res = encodeRgba8ToPng(width, height, makeRgbaBuffer(width, height, seed));
  if (!res.ok) throw new Error(`Failed to encode test PNG: ${res.error.reason}`);
  return res.value;
}

function listPngChunkTypes(png: Uint8Array): string[] {
  const types: string[] = [];
  let pos = 8;
  while (pos < png.length) {
    const len =
      ((png[pos]! << 24) | (png[pos + 1]! << 16) | (png[pos + 2]! << 8) | png[pos + 3]!) >>> 0;
    types.push(
      String.fromCharCode(png[pos + 4]!, png[pos + 5]!, png[pos + 6]!, png[pos + 7]!),
    );
    pos += 12 + len;
  }
  return types;
}

/** Build a custom raw PNG with arbitrary color type, bit depth, interlacing, and ancillary chunks. */
function makeCustomPng(opts: {
  width: number;
  height: number;
  bitDepth: 1 | 2 | 4 | 8 | 16;
  colorType: 0 | 2 | 3 | 4 | 6;
  interlaced?: boolean;
  plte?: Uint8Array;
  trns?: Uint8Array;
  ancillaryBefore?: Uint8Array[];
  ancillaryAfter?: Uint8Array[];
  rawScanlines?: Uint8Array;
}): Uint8Array {
  const { width, height, bitDepth, colorType } = opts;
  const interlaced = opts.interlaced ?? false;
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[colorType];

  let scanlines: Uint8Array;
  if (opts.rawScanlines) {
    scanlines = opts.rawScanlines;
  } else if (!interlaced) {
    const rowBytes = Math.ceil((width * channels * bitDepth) / 8);
    scanlines = new Uint8Array(height * (1 + rowBytes));
    for (let y = 0; y < height; y++) {
      const rowStart = y * (1 + rowBytes);
      scanlines[rowStart] = 0; // None filter
      for (let x = 0; x < rowBytes; x++) {
        scanlines[rowStart + 1 + x] = (x * 13 + y * 29 + 7) & 0xff;
      }
    }
  } else {
    // Adam7 passes
    const adam7 = [
      [0, 0, 8, 8],
      [4, 0, 8, 8],
      [0, 4, 4, 8],
      [2, 0, 4, 4],
      [0, 2, 2, 4],
      [1, 0, 2, 2],
      [0, 1, 1, 2],
    ] as const;
    const parts: Uint8Array[] = [];
    for (const [xs, ys, dx, dy] of adam7) {
      const pw = Math.max(0, Math.ceil((width - xs) / dx));
      const ph = Math.max(0, Math.ceil((height - ys) / dy));
      if (pw > 0 && ph > 0) {
        const rb = Math.ceil((pw * channels * bitDepth) / 8);
        const passBuf = new Uint8Array(ph * (1 + rb));
        for (let r = 0; r < ph; r++) {
          passBuf[r * (1 + rb)] = 0;
          for (let c = 0; c < rb; c++) {
            passBuf[r * (1 + rb) + 1 + c] = (r * 31 + c * 17 + 3) & 0xff;
          }
        }
        parts.push(passBuf);
      }
    }
    scanlines = cat(...parts);
  }

  const chunks: Uint8Array[] = [
    SIG,
    ihdr(width, height, bitDepth, colorType, 0, 0, interlaced ? 1 : 0),
  ];
  if (opts.plte) chunks.push(chunk("PLTE", opts.plte));
  if (opts.trns) chunks.push(chunk("tRNS", opts.trns));
  if (opts.ancillaryBefore) chunks.push(...opts.ancillaryBefore);
  chunks.push(chunk("IDAT", deflateSync(scanlines)));
  if (opts.ancillaryAfter) chunks.push(...opts.ancillaryAfter);
  chunks.push(chunk("IEND"));
  return cat(...chunks);
}

/** Write a raw 12-byte header into the first 32 pixels of `seq` at 1 LSB/channel. */
function writeHeaderIntoRgba(
  rgba: Uint8Array,
  pixelIndices: number[],
  header12: Uint8Array,
): void {
  let bitIdx = 0;
  for (let b = 0; b < header12.length; b++) {
    const val = header12[b]!;
    for (let shift = 7; shift >= 0; shift--) {
      const p = pixelIndices[Math.floor(bitIdx / 3)]!;
      const ch = bitIdx % 3;
      const off = p * 4 + ch;
      rgba[off] = (rgba[off]! & 0xfe) | ((val >>> shift) & 1);
      bitIdx++;
    }
  }
}

function makeRawHeader(
  magic: readonly [number, number, number, number],
  flags: number,
  payloadLength: number,
  overrideCrc24?: number,
): Uint8Array {
  const h = new Uint8Array(GES1_HEADER_BYTES);
  h[0] = magic[0];
  h[1] = magic[1];
  h[2] = magic[2];
  h[3] = magic[3];
  h[4] = flags;
  const lenBytes = be32(payloadLength);
  h[5] = lenBytes[0]!;
  h[6] = lenBytes[1]!;
  h[7] = lenBytes[2]!;
  h[8] = lenBytes[3]!;
  const c = overrideCrc24 ?? crc24(h, 0, 9);
  h[9] = (c >>> 16) & 0xff;
  h[10] = (c >>> 8) & 0xff;
  h[11] = c & 0xff;
  return h;
}

describe("stego capacity and eligible pixel accounting", () => {
  it("counts strictly opaque pixels (alpha === 255 only)", () => {
    const rgba = new Uint8Array([
      10, 20, 30, 0,
      10, 20, 30, 1,
      10, 20, 30, 128,
      10, 20, 30, 254,
      10, 20, 30, 255,
      99, 88, 77, 255,
    ]);
    expect(countEligibleOpaquePixels(rgba)).toBe(2);
    expect(countEligibleOpaquePixels(new Uint8Array(0))).toBe(0);
  });

  it("enforces exact GES1 capacity formula and ceiling", () => {
    expect(calculateStegoCapacityBytes(0, 1)).toBe(0);
    expect(calculateStegoCapacityBytes(31, 1)).toBe(0);
    expect(calculateStegoCapacityBytes(31, 2)).toBe(0);
    expect(calculateStegoCapacityBytes(32, 1)).toBe(0);
    expect(calculateStegoCapacityBytes(32, 2)).toBe(0);
    expect(calculateStegoCapacityBytes(35, 1)).toBe(1);
    expect(calculateStegoCapacityBytes(35, 2)).toBe(2);
    expect(calculateStegoCapacityBytes(100, 1)).toBe(Math.floor(((100 - 32) * 3) / 8));
    expect(calculateStegoCapacityBytes(100, 2)).toBe(Math.floor(((100 - 32) * 6) / 8));
    expect(calculateStegoCapacityBytes(16_000_000, 1)).toBe(5_999_988);
    expect(calculateStegoCapacityBytes(16_000_000, 2)).toBe(MAX_STEGO_ENVELOPE_BYTES);
    expect(calculateStegoCapacityBytes(50_000_000, 2)).toBe(MAX_STEGO_ENVELOPE_BYTES);
    expect(calculateStegoCapacityBytes(Number.MAX_SAFE_INTEGER, 2)).toBe(MAX_STEGO_ENVELOPE_BYTES);
    expect(calculateStegoCapacityBytes(-5, 1)).toBe(0);
    expect(calculateStegoCapacityBytes(100.5, 1)).toBe(0);
    expect(calculateBodyPixels(182, 1)).toBe(Math.ceil((182 * 8) / 3));
    expect(calculateBodyPixels(182, 2)).toBe(Math.ceil((182 * 8) / 6));
  });

  it("uses identity null fast-path when all pixels are opaque and dense Uint32Array otherwise", () => {
    const opaqueRgba = makeRgbaBuffer(8, 8, 7);
    expect(collectEligiblePixelIndices(opaqueRgba, 64)).toBeNull();

    const mixedRgba = opaqueRgba.slice();
    mixedRgba[0 * 4 + 3] = 0;
    mixedRgba[5 * 4 + 3] = 254;
    mixedRgba[63 * 4 + 3] = 128;
    const eligible = countEligibleOpaquePixels(mixedRgba);
    expect(eligible).toBe(61);
    const indices = collectEligiblePixelIndices(mixedRgba, eligible);
    expect(indices).toBeInstanceOf(Uint32Array);
    expect(indices!.length).toBe(61);
    expect(indices![0]).toBe(1);
    expect(indices![3]).toBe(4);
    expect(indices![4]).toBe(6);
    expect(indices![60]).toBe(62);
  });

  it("accepts exact maxPayloadBytes and rejects maxPayloadBytes + 1 with CAPACITY_EXCEEDED", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Exact boundary test payload for GhostEnvelope GES1."),
      filename: "boundary.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const env = sealed.value;

    // 1-bit LSB exact boundary: need 32 + ceil(env.length * 8 / 3) opaque pixels.
    const exactPixels1 = GES1_HEADER_PIXELS + calculateBodyPixels(env.length, 1);
    expect(calculateStegoCapacityBytes(exactPixels1, 1)).toBe(env.length);
    expect(calculateStegoCapacityBytes(exactPixels1 - 1, 1)).toBeLessThan(env.length);

    const exactPng1 = makeOpaquePng(exactPixels1, 1, 11);
    const tooSmallPng1 = makeOpaquePng(exactPixels1 - 1, 1, 11);

    const okRes1 = embedEnvelopeInPng(exactPng1, env, { lsbDepth: 1 });
    expect(okRes1.ok).toBe(true);
    if (okRes1.ok) {
      expect(okRes1.value.verifiedRoundTrip).toBe(true);
      expect(okRes1.value.capacityMaxBytes).toBe(env.length);
      expect(okRes1.value.utilizationPercent).toBeCloseTo(100, 6);
    }

    const failRes1 = embedEnvelopeInPng(tooSmallPng1, env, { lsbDepth: 1 });
    expect(failRes1.ok).toBe(false);
    if (!failRes1.ok) {
      expect(failRes1.error.code).toBe("CAPACITY_EXCEEDED");
    }

    // 2-bit LSB exact boundary: need 32 + ceil(env.length * 8 / 6) opaque pixels.
    const exactPixels2 = GES1_HEADER_PIXELS + calculateBodyPixels(env.length, 2);
    expect(calculateStegoCapacityBytes(exactPixels2, 2)).toBeGreaterThanOrEqual(env.length);
    // Find largest pixel count whose 2-bit capacity is strictly less than env.length.
    let underPixels2 = exactPixels2 - 1;
    while (calculateStegoCapacityBytes(underPixels2, 2) >= env.length) {
      underPixels2--;
    }

    const okRes2 = embedEnvelopeInPng(makeOpaquePng(exactPixels2, 1, 22), env, { lsbDepth: 2 });
    expect(okRes2.ok).toBe(true);

    const failRes2 = embedEnvelopeInPng(makeOpaquePng(underPixels2, 1, 22), env, { lsbDepth: 2 });
    expect(failRes2.ok).toBe(false);
    if (!failRes2.ok) {
      expect(failRes2.error.code).toBe("CAPACITY_EXCEEDED");
    }

    // Carrier with < 32 opaque pixels reports 0 capacity and rejects embedding.
    const tinyPng = makeOpaquePng(5, 6, 33); // 30 pixels < 32
    const insp = inspectPngCarrier(tinyPng);
    expect(insp.ok).toBe(true);
    if (insp.ok) {
      expect(insp.value.eligiblePixels).toBe(30);
      expect(insp.value.capacity1BitBytes).toBe(0);
      expect(insp.value.capacity2BitBytes).toBe(0);
      expect(insp.value.hasStandardStegoHeader).toBe(false);
    }
    const tinyEmbed = embedEnvelopeInPng(tinyPng, env);
    expect(tinyEmbed.ok).toBe(false);
    if (!tinyEmbed.ok) {
      expect(tinyEmbed.error.code).toBe("CAPACITY_EXCEEDED");
    }
  });
});

describe("GES1 keyed permutation & LSB-invariant top6Hash", () => {
  it("computes LSB-invariant top6Hash immune to 1-bit and 2-bit RGB LSB edits but sensitive to top 6 bits and alpha", () => {
    const rgba = makeRgbaBuffer(16, 16, 42);
    const hBase = computeLsbInvariantTop6Hash(rgba);
    expect(hBase.length).toBe(32);

    // Direct spec check: SHA-256 over [R & 0xFC, G & 0xFC, B & 0xFC, A].
    const expectedMasked = new Uint8Array(rgba.length);
    for (let i = 0; i < rgba.length; i += 4) {
      expectedMasked[i] = rgba[i]! & 0xfc;
      expectedMasked[i + 1] = rgba[i + 1]! & 0xfc;
      expectedMasked[i + 2] = rgba[i + 2]! & 0xfc;
      expectedMasked[i + 3] = rgba[i + 3]!;
    }
    expect(hBase).toEqual(sha256(expectedMasked));

    // Flip all 2 LSBs of every R, G, B channel -> top6Hash MUST stay identical.
    const lsbMutated = rgba.slice();
    for (let i = 0; i < lsbMutated.length; i += 4) {
      lsbMutated[i] = lsbMutated[i]! ^ 0x03;
      lsbMutated[i + 1] = lsbMutated[i + 1]! ^ 0x02;
      lsbMutated[i + 2] = lsbMutated[i + 2]! ^ 0x01;
    }
    expect(computeLsbInvariantTop6Hash(lsbMutated)).toEqual(hBase);

    // Flip bit 2 of one R channel -> top6Hash MUST change.
    const top6Mutated = rgba.slice();
    top6Mutated[40] = top6Mutated[40]! ^ 0x04;
    expect(computeLsbInvariantTop6Hash(top6Mutated)).not.toEqual(hBase);

    // Flip bit 0 of one Alpha channel -> top6Hash MUST change.
    const alphaMutated = rgba.slice();
    alphaMutated[43] = alphaMutated[43]! ^ 0x01;
    expect(computeLsbInvariantTop6Hash(alphaMutated)).not.toEqual(hBase);
  });

  it("matches exact frozen HKDF + ChaCha20 upward partial Fisher-Yates reference across 4096-byte slice boundaries", () => {
    const width = 50;
    const height = 30;
    const E = width * height; // 1500 > 1024 draws, crosses ChaCha20 slice counter 0 -> 64!
    const rgba = makeRgbaBuffer(width, height, 99);
    const placementKey = "correct-horse-battery-staple-stego";

    const permRes = createKeyedPermutation({
      width,
      height,
      eligiblePixels: E,
      rgba,
      eligibleIndices: null,
      placementKey,
    });
    expect(permRes.ok).toBe(true);
    if (!permRes.ok) return;
    const perm = permRes.value;

    // Independent reference computation following docs/STEGANOGRAPHY.md §3.4 word-for-word.
    const top6 = computeLsbInvariantTop6Hash(rgba);
    const salt = cat(GES1_PERM_SALT_DOMAIN, Uint8Array.from(be32(width)), Uint8Array.from(be32(height)), Uint8Array.from(be32(E)), top6);
    expect(salt.length).toBe(54);
    const ikm = sha256Concat(GES1_STEGO_KEY_DOMAIN, encoder.encode(placementKey));
    const seed = hkdfSha256(ikm, salt, GES1_CHACHA_PERM_INFO, 44);
    const key = seed.subarray(0, 32);
    const nonce = seed.subarray(32, 44);

    // Reference full array upward Fisher-Yates using 4096-byte slices (counter 0, 64, ...).
    const arr = Array.from({ length: E }, (_, idx) => idx);
    const stream = cat(
      chacha20Keystream(key, nonce, 4096, 0),
      chacha20Keystream(key, nonce, 4096, 64),
    );
    let offset = 0;
    const nextRefU32 = (): number => {
      const v =
        ((stream[offset]! << 24) |
          (stream[offset + 1]! << 16) |
          (stream[offset + 2]! << 8) |
          stream[offset + 3]!) >>>
        0;
      offset += 4;
      return v;
    };

    const refOut: number[] = [];
    for (let k = 0; k < E; k++) {
      const range = E - k;
      const limit = 0x1_0000_0000 - (0x1_0000_0000 % range);
      let x = nextRefU32();
      while (x >= limit) x = nextRefU32();
      const r = k + (x % range);
      const tmp = arr[k]!;
      arr[k] = arr[r]!;
      arr[r] = tmp;
      refOut.push(arr[k]!);
    }

    const actualOut: number[] = [];
    for (let k = 0; k < E; k++) {
      actualOut.push(perm.nextPixelIndex());
    }

    expect(actualOut).toEqual(refOut);
    expect(new Set(actualOut).size).toBe(E);

    perm.wipe();
    expect(() => perm.nextEligibleOrdinal()).toThrow();
  });

  it("binds keyed placement to top6Hash so two different covers of identical dimensions yield different sequences for the same key", () => {
    const rgbaA = makeRgbaBuffer(32, 32, 100);
    const rgbaB = makeRgbaBuffer(32, 32, 200);
    const key = "shared-placement-key";

    const pA = createKeyedPermutation({
      width: 32,
      height: 32,
      eligiblePixels: 1024,
      rgba: rgbaA,
      eligibleIndices: null,
      placementKey: key,
    });
    const pB = createKeyedPermutation({
      width: 32,
      height: 32,
      eligiblePixels: 1024,
      rgba: rgbaB,
      eligibleIndices: null,
      placementKey: key,
    });
    expect(pA.ok && pB.ok).toBe(true);
    if (!pA.ok || !pB.ok) return;

    const seqA = Array.from({ length: 64 }, () => pA.value.nextPixelIndex());
    const seqB = Array.from({ length: 64 }, () => pB.value.nextPixelIndex());
    pA.value.wipe();
    pB.value.wipe();

    expect(seqA).not.toEqual(seqB);
  });

  it("validates SparsePixelPermutation constructor bounds", () => {
    expect(() => new SparsePixelPermutation(new Uint8Array(16), new Uint8Array(12), 10)).toThrow(RangeError);
    expect(() => new SparsePixelPermutation(new Uint8Array(32), new Uint8Array(8), 10)).toThrow(RangeError);
    expect(() => new SparsePixelPermutation(new Uint8Array(32), new Uint8Array(12), -1)).toThrow(RangeError);
  });
});

describe("end-to-end seal -> embed -> extract -> open round-trips", () => {
  it("round-trips across lsbDepth (1 & 2), placement (standard & keyed), and AEAD suites", async () => {
    const kp = generateKeyPair();
    const coverPng = makeOpaquePng(48, 48, 777); // 2304 pixels -> 852 B @1-bit, 1704 B @2-bit
    const plaintext = encoder.encode("GhostEnvelope v1 end-to-end PNG stego verification payload.");

    for (const aead of ["xchacha20-poly1305", "aes-256-gcm"] as const) {
      const sealed = await sealEnvelope({
        kind: "note",
        payload: plaintext,
        filename: "secret.txt",
        mimeType: "text/plain",
        aead,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
        padding: true,
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      for (const lsbDepth of [1, 2] as const) {
        for (const placement of ["standard", "keyed"] as const) {
          const placementKey = placement === "keyed" ? "high-entropy-stego-key-v1" : undefined;
          const embedRes = embedEnvelopeInPng(coverPng, sealed.value, {
            lsbDepth,
            placement,
            placementKey,
          });
          expect(embedRes.ok).toBe(true);
          if (!embedRes.ok) return;

          const embedded = embedRes.value;
          expect(embedded.verifiedRoundTrip).toBe(true);
          expect(embedded.width).toBe(48);
          expect(embedded.height).toBe(48);
          expect(embedded.eligiblePixels).toBe(48 * 48);
          expect(embedded.totalEligibleChannels).toBe(48 * 48 * 3);
          expect(embedded.capacityUsedBytes).toBe(sealed.value.length);
          expect(embedded.capacityMaxBytes).toBe(calculateStegoCapacityBytes(48 * 48, lsbDepth));
          expect(embedded.utilizationPercent).toBeCloseTo(
            (sealed.value.length / embedded.capacityMaxBytes) * 100,
            6,
          );
          if (lsbDepth === 1) {
            expect(embedded.psnrDb).toBeGreaterThan(50);
          } else {
            expect(embedded.psnrDb).toBeGreaterThan(44);
          }

          // Output PNG is canonical stripped RGB8 (colorType = 2), ONLY IHDR/IDAT/IEND.
          const chunkTypes = listPngChunkTypes(embedded.outputPng);
          expect(chunkTypes[0]).toBe("IHDR");
          expect(chunkTypes[chunkTypes.length - 1]).toBe("IEND");
          expect(chunkTypes.slice(1, -1).every((t) => t === "IDAT")).toBe(true);

          const carrierInsp = inspectPngCarrier(embedded.outputPng);
          expect(carrierInsp.ok).toBe(true);
          if (carrierInsp.ok) {
            expect(carrierInsp.value.colorType).toBe(2);
            expect(carrierInsp.value.bitDepth).toBe(8);
            expect(carrierInsp.value.interlaced).toBe(false);
            expect(carrierInsp.value.ancillaryChunks).toEqual([]);
            expect(carrierInsp.value.hasStandardStegoHeader).toBe(placement === "standard");
          }

          const extractRes = extractEnvelopeFromPng(embedded.outputPng, {
            placement,
            placementKey,
          });
          expect(extractRes.ok).toBe(true);
          if (!extractRes.ok) return;
          expect(extractRes.value.lsbDepth).toBe(lsbDepth);
          expect(extractRes.value.placement).toBe(placement);
          expect(extractRes.value.envelopeBytes).toEqual(sealed.value);

          const opened = await openEnvelope(extractRes.value.envelopeBytes, {
            type: "x25519",
            privateKey: kp.privateKey,
          });
          expect(opened.ok).toBe(true);
          if (opened.ok) {
            expect(opened.value.authenticated).toBe(true);
            expect(opened.value.payload).toEqual(plaintext);
            expect(opened.value.filename).toBe("secret.txt");
          }
        }
      }
    }
  });

  it("round-trips password-sealed (Argon2id) envelope through PNG steganography", async () => {
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Password-locked message inside PNG."),
      recipients: [{ type: "password", password: "correct horse battery staple", preset: "mobile-tor" }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const coverPng = makeOpaquePng(40, 40, 314);
    const embedRes = embedEnvelopeInPng(coverPng, sealed.value, { lsbDepth: 1, placement: "standard" });
    expect(embedRes.ok).toBe(true);
    if (!embedRes.ok) return;

    const extRes = extractEnvelopeFromPng(embedRes.value.outputPng);
    expect(extRes.ok).toBe(true);
    if (!extRes.ok) return;

    const opened = await openEnvelope(extRes.value.envelopeBytes, {
      type: "password",
      password: "correct horse battery staple",
    });
    expect(opened.ok).toBe(true);
    if (opened.ok) {
      expect(new TextDecoder().decode(opened.value.payload)).toBe("Password-locked message inside PNG.");
    }
  });

  it("strips ancillary chunks from opaque RGB, Grayscale, PLTE, and Adam7 covers into canonical colorType 2", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Strip metadata and normalize cover formats."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const textChunk = chunk("tEXt", encoder.encode("Software\0SecretCameraApp"));
    const exifChunk = chunk("eXIf", Uint8Array.from([0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08]));
    const timeChunk = chunk("tIME", Uint8Array.from([0x07, 0xea, 0x0c, 0x09, 0x04, 0x00, 0x00]));

    const plte = new Uint8Array(256 * 3);
    for (let i = 0; i < 256; i++) {
      plte[i * 3] = i;
      plte[i * 3 + 1] = (i * 3) & 0xff;
      plte[i * 3 + 2] = (255 - i) & 0xff;
    }

    const covers: readonly { name: string; png: Uint8Array; expectStripped: string[] }[] = [
      {
        name: "RGB8 with tEXt/eXIf/tIME",
        png: makeCustomPng({
          width: 32,
          height: 32,
          bitDepth: 8,
          colorType: 2,
          ancillaryBefore: [textChunk, exifChunk],
          ancillaryAfter: [timeChunk],
        }),
        expectStripped: ["tEXt", "eXIf", "tIME"],
      },
      {
        name: "Grayscale 8-bit",
        png: makeCustomPng({
          width: 32,
          height: 32,
          bitDepth: 8,
          colorType: 0,
          ancillaryBefore: [textChunk],
        }),
        expectStripped: ["tEXt"],
      },
      {
        name: "Grayscale 16-bit",
        png: makeCustomPng({ width: 32, height: 32, bitDepth: 16, colorType: 0 }),
        expectStripped: [],
      },
      {
        name: "Indexed PLTE 8-bit",
        png: makeCustomPng({
          width: 32,
          height: 32,
          bitDepth: 8,
          colorType: 3,
          plte,
          ancillaryBefore: [exifChunk],
        }),
        expectStripped: ["eXIf"],
      },
      {
        name: "Adam7 interlaced RGB8",
        png: makeCustomPng({
          width: 32,
          height: 32,
          bitDepth: 8,
          colorType: 2,
          interlaced: true,
        }),
        expectStripped: [],
      },
    ];

    for (const cover of covers) {
      const inspBefore = inspectPngCarrier(cover.png);
      expect(inspBefore.ok, cover.name).toBe(true);
      if (inspBefore.ok) {
        expect(inspBefore.value.hasStandardStegoHeader).toBe(false);
        expect(inspBefore.value.ancillaryChunks.map((c) => c.type)).toEqual(cover.expectStripped);
        if (cover.expectStripped.includes("tEXt")) {
          const textInfo = inspBefore.value.ancillaryChunks.find((c) => c.type === "tEXt");
          expect(textInfo?.preview).toBe("Software: SecretCameraApp");
        }
      }

      const embedRes = embedEnvelopeInPng(cover.png, sealed.value, { lsbDepth: 1, placement: "standard" });
      expect(embedRes.ok, cover.name).toBe(true);
      if (!embedRes.ok) continue;

      expect(embedRes.value.strippedChunks).toEqual(cover.expectStripped);

      const outTypes = listPngChunkTypes(embedRes.value.outputPng);
      expect(outTypes[0]).toBe("IHDR");
      expect(outTypes[outTypes.length - 1]).toBe("IEND");
      expect(outTypes.slice(1, -1).every((t) => t === "IDAT")).toBe(true);

      const metaAfter = inspectPngMetadata(embedRes.value.outputPng);
      expect(metaAfter.ok).toBe(true);
      if (metaAfter.ok) {
        expect(metaAfter.value.ancillaryChunks).toEqual([]);
      }

      const decAfter = decodePngToRgba8(embedRes.value.outputPng);
      expect(decAfter.ok).toBe(true);
      if (decAfter.ok) {
        expect(decAfter.value.info.colorType).toBe(2);
        expect(decAfter.value.info.interlaced).toBe(false);
      }

      const extRes = extractEnvelopeFromPng(embedRes.value.outputPng);
      expect(extRes.ok).toBe(true);
      if (extRes.ok) {
        expect(extRes.value.envelopeBytes).toEqual(sealed.value);
      }
    }
  });

  it("preserves alpha, skips non-opaque pixels, zeroes RGB on alpha === 0, and supports keyed placement on transparent & tRNS covers", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Transparent RGBA cover with dirty hidden RGB under alpha=0."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const width = 40;
    const height = 40;
    const rgba = makeRgbaBuffer(width, height, 555);
    // Mark ~25% of pixels as alpha=0 (with dirty non-zero RGB!) and ~15% as semi-transparent.
    const rawScanlines = new Uint8Array(height * (1 + width * 4));
    for (let y = 0; y < height; y++) {
      const rowOff = y * (1 + width * 4);
      rawScanlines[rowOff] = 0;
      for (let x = 0; x < width; x++) {
        const p = y * width + x;
        const o = p * 4;
        if (p % 4 === 0) {
          rgba[o] = 222;
          rgba[o + 1] = 173;
          rgba[o + 2] = 190;
          rgba[o + 3] = 0; // fully transparent with non-zero RGB
        } else if (p % 7 === 0) {
          rgba[o + 3] = 128; // semi-transparent
        } else if (p % 11 === 0) {
          rgba[o + 3] = 254; // nearly opaque, STILL ineligible
        }
        rawScanlines[rowOff + 1 + x * 4] = rgba[o]!;
        rawScanlines[rowOff + 1 + x * 4 + 1] = rgba[o + 1]!;
        rawScanlines[rowOff + 1 + x * 4 + 2] = rgba[o + 2]!;
        rawScanlines[rowOff + 1 + x * 4 + 3] = rgba[o + 3]!;
      }
    }

    // Build raw RGBA PNG that preserves dirty RGB on alpha === 0 pixels in the input!
    const dirtyAlphaPng = makeCustomPng({
      width,
      height,
      bitDepth: 8,
      colorType: 6,
      rawScanlines,
    });

    for (const placement of ["standard", "keyed"] as const) {
      const placementKey = placement === "keyed" ? "transparent-cover-key-v1" : undefined;
      const embedRes = embedEnvelopeInPng(dirtyAlphaPng, sealed.value, {
        lsbDepth: 1,
        placement,
        placementKey,
      });
      expect(embedRes.ok, placement).toBe(true);
      if (!embedRes.ok) continue;

      const decOut = decodePngToRgba8(embedRes.value.outputPng);
      expect(decOut.ok).toBe(true);
      if (!decOut.ok) continue;

      expect(decOut.value.info.colorType).toBe(6);
      const outRgba = decOut.value.rgba;

      for (let p = 0; p < width * height; p++) {
        const o = p * 4;
        // Alpha is NEVER modified.
        expect(outRgba[o + 3]).toBe(rgba[o + 3]);
        if (rgba[o + 3] === 0) {
          // Fully transparent pixels MUST have RGB zeroed.
          expect(outRgba[o]).toBe(0);
          expect(outRgba[o + 1]).toBe(0);
          expect(outRgba[o + 2]).toBe(0);
        } else if (rgba[o + 3]! < 255) {
          // Semi-transparent pixels MUST remain completely untouched.
          expect(outRgba[o]).toBe(rgba[o]);
          expect(outRgba[o + 1]).toBe(rgba[o + 1]);
          expect(outRgba[o + 2]).toBe(rgba[o + 2]);
        }
      }

      const extRes = extractEnvelopeFromPng(embedRes.value.outputPng, { placement, placementKey });
      expect(extRes.ok).toBe(true);
      if (extRes.ok) {
        expect(extRes.value.envelopeBytes).toEqual(sealed.value);
      }
    }

    // Also test PLTE + tRNS cover (entry 0 transparent with non-zero RGB palette color) with keyed placement!
    const plte = Uint8Array.from([
      250, 120, 60, // idx 0 -> transparent via tRNS
      40, 80, 120, // idx 1 -> semi-transparent via tRNS
      100, 150, 200, // idx 2 -> opaque
      200, 100, 50, // idx 3 -> opaque
    ]);
    const trns = Uint8Array.from([0, 100]);
    const plteScanlines = new Uint8Array(height * (1 + width));
    for (let y = 0; y < height; y++) {
      plteScanlines[y * (1 + width)] = 0;
      for (let x = 0; x < width; x++) {
        const idx = (x + y) % 5 === 0 ? 0 : (x + y) % 7 === 0 ? 1 : 2 + ((x ^ y) & 1);
        plteScanlines[y * (1 + width) + 1 + x] = idx;
      }
    }
    const trnsPltePng = makeCustomPng({
      width,
      height,
      bitDepth: 8,
      colorType: 3,
      plte,
      trns,
      rawScanlines: plteScanlines,
    });

    const keyedTrnsEmbed = embedEnvelopeInPng(trnsPltePng, sealed.value, {
      lsbDepth: 2,
      placement: "keyed",
      placementKey: "trns-plte-key",
    });
    expect(keyedTrnsEmbed.ok).toBe(true);
    if (keyedTrnsEmbed.ok) {
      expect(keyedTrnsEmbed.value.strippedChunks).toContain("tRNS");
      const ext = extractEnvelopeFromPng(keyedTrnsEmbed.value.outputPng, {
        placement: "keyed",
        placementKey: "trns-plte-key",
      });
      expect(ext.ok).toBe(true);
      if (ext.ok) {
        expect(ext.value.envelopeBytes).toEqual(sealed.value);
      }
    }
  });

  it("leaves unused trailing channels and pixels completely untouched and reports psnrDb === Infinity on zero-diff re-embed", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Check trailing channels untouched."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const env = sealed.value;

    const width = 40;
    const height = 40;
    const origRgba = makeRgbaBuffer(width, height, 12345);
    const coverPng = encodeRgba8ToPng(width, height, origRgba);
    expect(coverPng.ok).toBe(true);
    if (!coverPng.ok) return;

    const embedRes = embedEnvelopeInPng(coverPng.value, env, { lsbDepth: 1, placement: "standard" });
    expect(embedRes.ok).toBe(true);
    if (!embedRes.ok) return;

    const decOut = decodePngToRgba8(embedRes.value.outputPng);
    expect(decOut.ok).toBe(true);
    if (!decOut.ok) return;

    const totalBitsUsed = (GES1_HEADER_BYTES + env.length) * 8;
    const totalPixelsUsed = GES1_HEADER_PIXELS + calculateBodyPixels(env.length, 1);

    // Every channel after totalBitsUsed in the final partial pixel, and every pixel >= totalPixelsUsed, MUST be unchanged.
    const finalPixelUsedChannels = (env.length * 8) % 3;
    if (finalPixelUsedChannels !== 0) {
      const lastPixel = totalPixelsUsed - 1;
      for (let ch = finalPixelUsedChannels; ch < 3; ch++) {
        expect(decOut.value.rgba[lastPixel * 4 + ch]).toBe(origRgba[lastPixel * 4 + ch]);
      }
    }
    expect(totalBitsUsed).toBeLessThan(width * height * 3);
    for (let p = totalPixelsUsed; p < width * height; p++) {
      for (let ch = 0; ch < 4; ch++) {
        expect(decOut.value.rgba[p * 4 + ch]).toBe(origRgba[p * 4 + ch]);
      }
    }

    // Re-embedding the exact same envelope into the already-embedded PNG modifies 0 channels -> Infinity PSNR!
    const reEmbed = embedEnvelopeInPng(embedRes.value.outputPng, env, {
      lsbDepth: 1,
      placement: "standard",
    });
    expect(reEmbed.ok).toBe(true);
    if (reEmbed.ok) {
      expect(reEmbed.value.modifiedChannels).toBe(0);
      expect(reEmbed.value.psnrDb).toBe(Number.POSITIVE_INFINITY);
    }
  });
});

describe("security invariants, encrypt-first enforcement, and 10-step extraction validation", () => {
  it("rejects non-GENV plaintext and malformed envelopes before mutating pixels (encrypt-first invariant)", () => {
    const coverPng = makeOpaquePng(40, 40, 1);

    // Raw plaintext >= 182 bytes
    const rawPlaintext = encoder.encode("A".repeat(300));
    const r1 = embedEnvelopeInPng(coverPng, rawPlaintext);
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.error.code).toBe("MALFORMED_ENVELOPE");

    // Fake "GENV" magic with garbage framing
    const fakeGenv = new Uint8Array(300);
    fakeGenv.set(encoder.encode("GENV"), 0);
    const r2 = embedEnvelopeInPng(coverPng, fakeGenv);
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("MALFORMED_ENVELOPE");

    // SharedArrayBuffer-backed Uint8Array rejected cleanly
    const sab = new SharedArrayBuffer(256);
    const sharedView = new Uint8Array(sab);
    const r3 = embedEnvelopeInPng(coverPng, sharedView);
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.error.code).toBe("MALFORMED_ENVELOPE");

    const r4 = extractEnvelopeFromPng(sharedView);
    expect(r4.ok).toBe(false);
    if (!r4.ok) expect(r4.error.code).toBe("UNSUPPORTED_FORMAT");
  });

  it("enforces strict placementKey validation and fails fast on wrong key or mode mismatch", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Keyed placement security checks."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const coverPng = makeOpaquePng(40, 40, 88);

    // Invalid placementKey options on embed
    for (const badKey of [undefined, "", "\uD800", "a".repeat(1025)]) {
      const res = embedEnvelopeInPng(coverPng, sealed.value, {
        placement: "keyed",
        placementKey: badKey,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");
    }

    // Unexpected placementKey in standard mode rejected
    const unexpectedKeyEmbed = embedEnvelopeInPng(coverPng, sealed.value, {
      placement: "standard",
      placementKey: "should-not-be-here",
    });
    expect(unexpectedKeyEmbed.ok).toBe(false);
    if (!unexpectedKeyEmbed.ok) expect(unexpectedKeyEmbed.error.code).toBe("INVALID_KEY");

    const unexpectedKeyExtract = extractEnvelopeFromPng(coverPng, {
      placement: "standard",
      placementKey: "should-not-be-here",
    });
    expect(unexpectedKeyExtract.ok).toBe(false);
    if (!unexpectedKeyExtract.ok) expect(unexpectedKeyExtract.error.code).toBe("INVALID_KEY");

    // Embed keyed, test wrong key and standard extract
    const keyedRes = embedEnvelopeInPng(coverPng, sealed.value, {
      placement: "keyed",
      placementKey: "real-key-alpha",
    });
    expect(keyedRes.ok).toBe(true);
    if (!keyedRes.ok) return;

    const wrongKeyRes = extractEnvelopeFromPng(keyedRes.value.outputPng, {
      placement: "keyed",
      placementKey: "wrong-key-beta",
    });
    expect(wrongKeyRes.ok).toBe(false);
    if (!wrongKeyRes.ok) {
      expect(wrongKeyRes.error.code).toBe("MALFORMED_CARRIER");
      expect(wrongKeyRes.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }

    const stdOnKeyed = extractEnvelopeFromPng(keyedRes.value.outputPng, { placement: "standard" });
    expect(stdOnKeyed.ok).toBe(false);
    if (!stdOnKeyed.ok) {
      expect(stdOnKeyed.error.code).toBe("MALFORMED_CARRIER");
      expect(stdOnKeyed.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }

    // Embed standard, test keyed extract
    const stdRes = embedEnvelopeInPng(coverPng, sealed.value, { placement: "standard" });
    expect(stdRes.ok).toBe(true);
    if (!stdRes.ok) return;

    const keyedOnStd = extractEnvelopeFromPng(stdRes.value.outputPng, {
      placement: "keyed",
      placementKey: "any-key",
    });
    expect(keyedOnStd.ok).toBe(false);
    if (!keyedOnStd.ok) {
      expect(keyedOnStd.error.code).toBe("MALFORMED_CARRIER");
      expect(keyedOnStd.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }
  });

  it("enforces exact 10-step extraction validation order including spoofed placementMode, flags, length, CRC24, and GENV framing", () => {
    const width = 40;
    const height = 40;
    const seq32 = Array.from({ length: 32 }, (_, i) => i);

    const makePngWithHeader = (header12: Uint8Array, seed = 500): Uint8Array => {
      const rgba = makeRgbaBuffer(width, height, seed);
      writeHeaderIntoRgba(rgba, seq32, header12);
      const enc = encodeRgba8ToPng(width, height, rgba);
      if (!enc.ok) throw new Error("encode failed");
      return enc.value;
    };

    // Step 2: E < 32 -> NO_EMBEDDED_ENVELOPE
    const smallPng = makeOpaquePng(5, 6, 1);
    const s2 = extractEnvelopeFromPng(smallPng);
    expect(s2.ok).toBe(false);
    if (!s2.ok) {
      expect(s2.error.code).toBe("MALFORMED_CARRIER");
      expect(s2.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }

    // Step 4: Clean cover (bad magic) -> NO_EMBEDDED_ENVELOPE
    const cleanPng = makeOpaquePng(width, height, 2);
    const s4 = extractEnvelopeFromPng(cleanPng);
    expect(s4.ok).toBe(false);
    if (!s4.ok) {
      expect(s4.error.code).toBe("MALFORMED_CARRIER");
      expect(s4.error.reason).toBe("NO_EMBEDDED_ENVELOPE");
    }

    // Step 5: Valid "GES1" magic + bad headerCrc24 -> CARRIER_CORRUPTED
    const badCrcHdr = makeRawHeader(GES1_MAGIC, 0x01, 200, 0x123456);
    const s5 = extractEnvelopeFromPng(makePngWithHeader(badCrcHdr));
    expect(s5.ok).toBe(false);
    if (!s5.ok) {
      expect(s5.error.code).toBe("MALFORMED_CARRIER");
      expect(s5.error.reason).toBe("CARRIER_CORRUPTED");
    }

    // Step 6: Valid CRC24 + reserved flag bit set (0x09) or invalid lsbDepth (0 or 3) -> UNSUPPORTED_VERSION
    for (const badFlags of [0x00, 0x03, 0x08, 0x09, 0x81]) {
      const badFlagHdr = makeRawHeader(GES1_MAGIC, badFlags, 200);
      const s6 = extractEnvelopeFromPng(makePngWithHeader(badFlagHdr));
      expect(s6.ok).toBe(false);
      if (!s6.ok) {
        expect(s6.error.code).toBe("UNSUPPORTED_VERSION");
      }
    }

    // Step 7: Spoofed placementMode = 1 in sequential header -> PLACEMENT_MODE_MISMATCH
    const spoofStdHdr = makeRawHeader(GES1_MAGIC, 0x05, 200); // lsbDepth=1, placementMode=1
    const spoofStdPng = makePngWithHeader(spoofStdHdr);
    const s7a = extractEnvelopeFromPng(spoofStdPng, { placement: "standard" });
    expect(s7a.ok).toBe(false);
    if (!s7a.ok) {
      expect(s7a.error.code).toBe("MALFORMED_CARRIER");
      expect(s7a.error.reason).toBe("PLACEMENT_MODE_MISMATCH");
    }
    // inspectPngCarrier MUST also report hasStandardStegoHeader: false on spoofed placementMode=1!
    const inspSpoof = inspectPngCarrier(spoofStdPng);
    expect(inspSpoof.ok).toBe(true);
    if (inspSpoof.ok) {
      expect(inspSpoof.value.hasStandardStegoHeader).toBe(false);
    }

    // Step 7 (symmetric): Spoofed placementMode = 0 placed at keyed seq[0..32) -> PLACEMENT_MODE_MISMATCH
    const keyedRgba = makeRgbaBuffer(width, height, 600);
    const permRes = createKeyedPermutation({
      width,
      height,
      eligiblePixels: width * height,
      rgba: keyedRgba,
      eligibleIndices: null,
      placementKey: "spoof-test-key",
    });
    expect(permRes.ok).toBe(true);
    if (permRes.ok) {
      const keyedSeq32 = Array.from({ length: 32 }, () => permRes.value.nextPixelIndex());
      permRes.value.wipe();
      writeHeaderIntoRgba(keyedRgba, keyedSeq32, makeRawHeader(GES1_MAGIC, 0x01, 200));
      const encSpoofKeyed = encodeRgba8ToPng(width, height, keyedRgba);
      expect(encSpoofKeyed.ok).toBe(true);
      if (encSpoofKeyed.ok) {
        const s7b = extractEnvelopeFromPng(encSpoofKeyed.value, {
          placement: "keyed",
          placementKey: "spoof-test-key",
        });
        expect(s7b.ok).toBe(false);
        if (!s7b.ok) {
          expect(s7b.error.code).toBe("MALFORMED_CARRIER");
          expect(s7b.error.reason).toBe("PLACEMENT_MODE_MISMATCH");
        }
      }
    }

    // Step 8: payloadLength < MIN_GENV_V1_BYTES or > maxPayloadBytes -> CARRIER_CORRUPTED
    const maxCap1 = calculateStegoCapacityBytes(width * height, 1);
    for (const badLen of [0, 1, MIN_GENV_V1_BYTES - 1, maxCap1 + 1, 0xffffffff]) {
      const s8 = extractEnvelopeFromPng(makePngWithHeader(makeRawHeader(GES1_MAGIC, 0x01, badLen)));
      expect(s8.ok).toBe(false);
      if (!s8.ok) {
        expect(s8.error.code).toBe("MALFORMED_CARRIER");
        expect(s8.error.reason).toBe("CARRIER_CORRUPTED");
      }
    }

    // Step 10: Valid GES1 header pointing to non-GENV body -> MALFORMED_ENVELOPE
    const s10 = extractEnvelopeFromPng(makePngWithHeader(makeRawHeader(GES1_MAGIC, 0x01, 200)));
    expect(s10.ok).toBe(false);
    if (!s10.ok) {
      expect(s10.error.code).toBe("MALFORMED_ENVELOPE");
    }
  });

  it("detects 1-bit pixel corruption in header or body and never outputs corrupted plaintext", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Integrity must hold under any 1-bit pixel corruption."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const coverPng = makeOpaquePng(40, 40, 404);
    const embedRes = embedEnvelopeInPng(coverPng, sealed.value, { lsbDepth: 1, placement: "standard" });
    expect(embedRes.ok).toBe(true);
    if (!embedRes.ok) return;

    const decBase = decodePngToRgba8(embedRes.value.outputPng);
    expect(decBase.ok).toBe(true);
    if (!decBase.ok) return;

    const flipChannelLsb = (pixelIndex: number, channel: 0 | 1 | 2): Uint8Array => {
      const copy = decBase.value.rgba.slice();
      copy[pixelIndex * 4 + channel] = copy[pixelIndex * 4 + channel]! ^ 1;
      const enc = encodeRgba8ToPng(decBase.value.width, decBase.value.height, copy);
      if (!enc.ok) throw new Error("encode failed");
      return enc.value;
    };

    // Flip 1 bit in GES1 magic (pixel 0, R) -> NO_EMBEDDED_ENVELOPE
    const corruptMagic = extractEnvelopeFromPng(flipChannelLsb(0, 0));
    expect(corruptMagic.ok).toBe(false);
    if (!corruptMagic.ok) expect(corruptMagic.error.reason).toBe("NO_EMBEDDED_ENVELOPE");

    // Flip 1 bit in GES1 payloadLength/flags/crc24 (pixel 16, G) -> CARRIER_CORRUPTED
    const corruptHdrCrc = extractEnvelopeFromPng(flipChannelLsb(16, 1));
    expect(corruptHdrCrc.ok).toBe(false);
    if (!corruptHdrCrc.ok) expect(corruptHdrCrc.error.reason).toBe("CARRIER_CORRUPTED");

    // Flip 1 bit in GENV magic (pixel 32, R) -> MALFORMED_ENVELOPE
    const corruptGenvMagic = extractEnvelopeFromPng(flipChannelLsb(32, 0));
    expect(corruptGenvMagic.ok).toBe(false);
    if (!corruptGenvMagic.ok) expect(corruptGenvMagic.error.code).toBe("MALFORMED_ENVELOPE");

    // Flip 1 bit deep in GENV ciphertext/tag -> MUST fail either extract or AEAD authentication!
    const lastBodyPixel = GES1_HEADER_PIXELS + calculateBodyPixels(sealed.value.length, 1) - 2;
    const corruptBodyExt = extractEnvelopeFromPng(flipChannelLsb(lastBodyPixel, 0));
    if (corruptBodyExt.ok) {
      const opened = await openEnvelope(corruptBodyExt.value.envelopeBytes, {
        type: "x25519",
        privateKey: kp.privateKey,
      });
      expect(opened.ok).toBe(false);
      if (!opened.ok) {
        expect(opened.error.code).toBe("AUTHENTICATION_FAILED");
      }
    } else {
      expect(corruptBodyExt.error.code).toBe("MALFORMED_ENVELOPE");
    }
  });

  it("supports AbortSignal cancellation and enforces tighter maxFileBytes limit", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Abort and resource-limit test."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const coverPng = makeOpaquePng(40, 40, 909);
    const ac = new AbortController();
    ac.abort();

    const r1 = inspectPngCarrier(coverPng, { signal: ac.signal });
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.error.code).toBe("CANCELLED");

    const r2 = embedEnvelopeInPng(coverPng, sealed.value, {}, { signal: ac.signal });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("CANCELLED");

    const r3 = extractEnvelopeFromPng(coverPng, {}, { signal: ac.signal });
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.error.code).toBe("CANCELLED");

    // Tight maxFileBytes smaller than output PNG but larger than input PNG (solid cover compresses tiny, noisy embedded PNG expands!)
    const solidRgba = new Uint8Array(64 * 64 * 4);
    for (let i = 0; i < 64 * 64; i++) {
      solidRgba[i * 4] = 128;
      solidRgba[i * 4 + 1] = 128;
      solidRgba[i * 4 + 2] = 128;
      solidRgba[i * 4 + 3] = 255;
    }
    const tinyCoverRes = encodeRgba8ToPng(64, 64, solidRgba);
    expect(tinyCoverRes.ok).toBe(true);
    if (!tinyCoverRes.ok) return;

    const limitRes = embedEnvelopeInPng(
      tinyCoverRes.value,
      sealed.value,
      { lsbDepth: 1 },
      { limits: { maxFileBytes: tinyCoverRes.value.length + 10 } },
    );
    expect(limitRes.ok).toBe(false);
    if (!limitRes.ok) expect(limitRes.error.code).toBe("RESOURCE_LIMIT");
  });

  it("Phase 8 M-1: streaming 64 KiB computeLsbInvariantTop6Hash matches full-buffer SHA-256 on >64 KiB RGBA images", () => {
    // 200x200 RGBA = 160,000 bytes (> 2x 65,536-byte streaming chunk, non-multiple of 64 KiB)
    const rgba = makeRgbaBuffer(200, 200, 4242);
    // Inject semi-transparent & alpha=0 pixels across chunk boundaries
    rgba[65_535] = 0;
    rgba[65_539] = 128;
    const expectedMasked = new Uint8Array(rgba.length);
    for (let i = 0; i < rgba.length; i += 4) {
      expectedMasked[i] = rgba[i]! & 0xfc;
      expectedMasked[i + 1] = rgba[i + 1]! & 0xfc;
      expectedMasked[i + 2] = rgba[i + 2]! & 0xfc;
      expectedMasked[i + 3] = rgba[i + 3]!;
    }
    expect(computeLsbInvariantTop6Hash(rgba)).toEqual(sha256(expectedMasked));
  });

  it("Phase 8 L-1 & L-5: emits ordered stego progress stages and normalizes alpha===0 RGB symmetrically on keyed extract", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: encoder.encode("Alpha zero keyed extraction symmetry check."),
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      padding: false,
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    // Cover with several alpha===0 pixels carrying non-zero RGB channels
    const rgba = makeRgbaBuffer(48, 48, 31337);
    for (let p = 0; p < 16; p++) {
      rgba[p * 4] = 200;
      rgba[p * 4 + 1] = 150;
      rgba[p * 4 + 2] = 90;
      rgba[p * 4 + 3] = 0;
    }
    const coverRes = encodeRgba8ToPng(48, 48, rgba);
    expect(coverRes.ok).toBe(true);
    if (!coverRes.ok) return;

    const embedStages: string[] = [];
    const embedRes = embedEnvelopeInPng(
      coverRes.value,
      sealed.value,
      { lsbDepth: 1, placement: "keyed", placementKey: "alpha-zero-sym-key" },
      undefined,
      (pct, stage) => embedStages.push(`${stage}:${pct}`),
    );
    expect(embedRes.ok).toBe(true);
    if (!embedRes.ok) return;
    expect(embedStages).toEqual(["decoding:10", "embedding:35", "embedding:60", "verifying:80", "verifying:100"]);

    // Simulate an external lossless PNG re-encoder that alters invisible RGB under alpha===0
    const decodedOut = decodePngToRgba8(embedRes.value.outputPng);
    expect(decodedOut.ok).toBe(true);
    if (!decodedOut.ok) return;
    const mutated = decodedOut.value.rgba;
    for (let p = 0; p < 16; p++) {
      expect(mutated[p * 4 + 3]).toBe(0);
      mutated[p * 4] = 250;
      mutated[p * 4 + 1] = 123;
      mutated[p * 4 + 2] = 77;
    }
    // Manually craft raw RGBA8 PNG keeping non-zero RGB under alpha===0
    const rawScanlines = new Uint8Array(48 * (1 + 48 * 4));
    for (let y = 0; y < 48; y++) {
      rawScanlines[y * (1 + 48 * 4)] = 0; // filter None
      rawScanlines.set(mutated.subarray(y * 48 * 4, (y + 1) * 48 * 4), y * (1 + 48 * 4) + 1);
    }
    const dirtyPng = cat(
      SIG,
      ihdr(48, 48, 8, 6),
      chunk("IDAT", deflateSync(rawScanlines)),
      chunk("IEND", new Uint8Array(0)),
    );

    const extractStages: string[] = [];
    const extRes = extractEnvelopeFromPng(
      dirtyPng,
      { placement: "keyed", placementKey: "alpha-zero-sym-key" },
      undefined,
      (pct, stage) => extractStages.push(`${stage}:${pct}`),
    );
    expect(extRes.ok).toBe(true);
    if (!extRes.ok) return;
    expect(extRes.value.envelopeBytes).toEqual(sealed.value);
    expect(extractStages).toEqual(["decoding:10", "extracting:55"]);
  });
});
