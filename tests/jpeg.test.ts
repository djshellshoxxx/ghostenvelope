import { beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, type KeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealDeniableEnvelope, sealEnvelope } from "../src/envelope/index.js";
import {
  ANNEX_K_LUMA_QUANT_NATURAL,
  NATURAL_TO_ZIGZAG,
  ZIGZAG_TO_NATURAL,
  applyExifOrientationRgba8,
  bitCategory,
  buildCanonicalHuffmanTable,
  buildHuffmanDecodeTable,
  buildQuantTableZigzag,
  dctToRgba8,
  decodeJpegDct,
  decodeJpegToRgba8,
  encodeAdditionalBits,
  encodeDctToBaselineJpeg,
  encodeRgba8ToDct,
  encodeRgba8ToJpeg,
  extendSign,
  fdctQuantizeBlockToZigzag,
  forwardDct8x8,
  inverseDct8x8,
  matchesJpegMagic,
  rgbToYCbCr,
  rgba8ToYCbCrPlanes,
  validateHuffmanCounts,
  validateJpegQuality,
  ycbcrToRgb,
  type JpegDctEncodeInput,
} from "../src/jpeg/index.js";
import { buildExifTiff, wrapExifApp1 } from "../src/metadata/index.js";
import { APP_JPEG_LIMITS, GEJ1_MAGIC, crc24 } from "../src/shared/index.js";
import {
  calculateJpegStegoCapacityBytes,
  computeJpegCapacityFromBlocks,
  computeJpegDctTopHash,
  embedBitInJpegCoeff,
  embedEnvelopeInJpeg,
  embedEnvelopeInRgba8ToJpeg,
  extractBitFromJpegCoeff,
  extractEnvelopeFromJpeg,
  inspectJpegCarrier,
  isDirectJpegPathEligible,
  isEligibleJpegAcCoeff,
} from "../src/stego/jpeg-stego.js";

// ---------------------------------------------------------------------------
// Deterministic test image & synthetic JPEG helpers
// ---------------------------------------------------------------------------

function makeTexturedRgba(width: number, height: number, seed: number): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let s = (seed >>> 0) || 1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const o = (y * width + x) * 4;
      // Rich high-frequency texture + gradient so quantized DCT has plenty of |c| >= 2 AC coeffs.
      const wave = Math.round(50 * Math.sin(x * 0.45) * Math.cos(y * 0.37));
      const noise = ((s >>> 24) & 0x7f) - 64;
      const baseR = 128 + wave + noise;
      const baseG = 120 - wave + (((s >>> 16) & 0x7f) - 64);
      const baseB = 132 + Math.round(wave * 0.5) + (((s >>> 8) & 0x7f) - 64);
      rgba[o] = Math.max(0, Math.min(255, baseR));
      rgba[o + 1] = Math.max(0, Math.min(255, baseG));
      rgba[o + 2] = Math.max(0, Math.min(255, baseB));
      rgba[o + 3] = 255;
    }
  }
  return rgba;
}

function computePsnrDb(a: Uint8Array, b: Uint8Array): number {
  let sse = 0;
  let channels = 0;
  for (let i = 0; i < a.length; i += 4) {
    for (let c = 0; c < 3; c++) {
      const diff = a[i + c]! - b[i + c]!;
      sse += diff * diff;
      channels++;
    }
  }
  if (sse === 0) return Number.POSITIVE_INFINITY;
  const mse = sse / channels;
  return 10 * Math.log10((255 * 255) / mse);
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

/**
 * Simple bit writer for crafting multi-scan Progressive `SOF2` and Extended `SOF1`
 * test fixtures directly from quantized DCT grids.
 */
class TestJpegBitWriter {
  readonly bytes: number[] = [];
  private bitBuf = 0;
  private bitCount = 0;

  writeBits(val: number, len: number): void {
    if (len === 0) return;
    this.bitBuf = (this.bitBuf << len) | (val & ((1 << len) - 1));
    this.bitCount += len;
    while (this.bitCount >= 8) {
      this.bitCount -= 8;
      const b = (this.bitBuf >>> this.bitCount) & 0xff;
      this.bytes.push(b);
      if (b === 0xff) this.bytes.push(0x00);
    }
    this.bitBuf = this.bitCount > 0 ? this.bitBuf & ((1 << this.bitCount) - 1) : 0;
  }

  flush(): void {
    if (this.bitCount > 0) {
      const pad = 8 - this.bitCount;
      const b = ((this.bitBuf << pad) | ((1 << pad) - 1)) & 0xff;
      this.bytes.push(b);
      if (b === 0xff) this.bytes.push(0x00);
      this.bitBuf = 0;
      this.bitCount = 0;
    }
  }

  writeRawMarker(marker: number): void {
    this.flush();
    this.bytes.push(0xff, marker & 0xff);
  }

  toUint8Array(): Uint8Array {
    this.flush();
    return new Uint8Array(this.bytes);
  }
}

/**
 * ITU-T T.81 multi-scan Progressive (`SOF2`) test encoder supporting:
 * - Interleaved DC First (Al=1) + Interleaved DC Refine (Ah=1, Al=0)
 * - Spectral-split non-interleaved AC First (Ss..Se, Al=1) with EOBRUN & ZRL
 * - Non-interleaved AC Refine (Ss=1, Se=63, Ah=1, Al=0) with sign-magnitude bit refinement,
 *   newly non-zero +/-1 symbols, EOBRUN & ZRL
 * - Optional DRI / RST restart markers across scans!
 */
function encodeProgressiveSof2TestFixture(
  dct: JpegDctEncodeInput,
  options?: { readonly restartInterval?: number; readonly extraDht?: Uint8Array },
): Uint8Array {
  const { width, height, components, quantTables } = dct;
  const numComps = components.length;
  const maxH = Math.max(...components.map((c) => c.h));
  const maxV = Math.max(...components.map((c) => c.v));
  const mcuCols = Math.ceil(width / (maxH * 8));
  const mcuRows = Math.ceil(height / (maxV * 8));
  const dri = options?.restartInterval ?? 0;

  const segments: Uint8Array[] = [new Uint8Array([0xff, 0xd8])];

  // DQT
  const qtIds = Array.from(new Set(components.map((c) => c.quantTableId))).sort((a, b) => a - b);
  const dqtPayload: number[] = [];
  for (const id of qtIds) {
    const qt = quantTables[id]!;
    const pq = qt.precision === 16 ? 1 : 0;
    dqtPayload.push((pq << 4) | id);
    for (let k = 0; k < 64; k++) {
      if (pq === 0) {
        dqtPayload.push(qt.values[k]! & 0xff);
      } else {
        dqtPayload.push((qt.values[k]! >>> 8) & 0xff, qt.values[k]! & 0xff);
      }
    }
  }
  segments.push(makeSegment(0xdb, new Uint8Array(dqtPayload)));

  // SOF2
  const sofPayload: number[] = [8, (height >>> 8) & 0xff, height & 0xff, (width >>> 8) & 0xff, width & 0xff, numComps];
  for (const c of components) {
    sofPayload.push(c.id, (c.h << 4) | c.v, c.quantTableId);
  }
  segments.push(makeSegment(0xc2, new Uint8Array(sofPayload)));

  if (dri > 0) {
    segments.push(makeSegment(0xdd, new Uint8Array([(dri >>> 8) & 0xff, dri & 0xff])));
  }

  const pushDht = (tc: 0 | 1, th: number, table: ReturnType<typeof buildCanonicalHuffmanTable>): void => {
    const body = new Uint8Array(1 + 16 + table.values.length);
    body[0] = (tc << 4) | th;
    body.set(table.bits, 1);
    body.set(table.values, 17);
    segments.push(makeSegment(0xc4, body));
  };

  // Scan 1: Interleaved DC First (Ss=0, Se=0, Ah=0, Al=1)
  {
    const dcFreq = new Float64Array(256);
    const prevDc = new Int32Array(numComps);
    let mcuIdx = 0;
    for (let mr = 0; mr < mcuRows; mr++) {
      for (let mc = 0; mc < mcuCols; mc++) {
        if (dri > 0 && mcuIdx > 0 && mcuIdx % dri === 0) prevDc.fill(0);
        for (let ci = 0; ci < numComps; ci++) {
          const comp = components[ci]!;
          for (let v = 0; v < comp.v; v++) {
            const by = mr * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mc * comp.h + h;
              const val = bx < comp.blocksW && by < comp.blocksH ? comp.blocks[(by * comp.blocksW + bx) * 64]! >> 1 : prevDc[ci]!;
              const diff = val - prevDc[ci]!;
              prevDc[ci] = val;
              dcFreq[bitCategory(diff)] = dcFreq[bitCategory(diff)]! + 1;
            }
          }
        }
        mcuIdx++;
      }
    }
    const dcTable = buildCanonicalHuffmanTable(dcFreq);
    pushDht(0, 0, dcTable);

    const sosBody = [numComps];
    for (const c of components) sosBody.push(c.id, 0x00);
    sosBody.push(0, 0, 0x01); // Ss=0, Se=0, Ah=0, Al=1
    segments.push(makeSegment(0xda, new Uint8Array(sosBody)));

    const bw = new TestJpegBitWriter();
    prevDc.fill(0);
    mcuIdx = 0;
    let rst = 0;
    for (let mr = 0; mr < mcuRows; mr++) {
      for (let mc = 0; mc < mcuCols; mc++) {
        if (dri > 0 && mcuIdx > 0 && mcuIdx % dri === 0) {
          bw.writeRawMarker(0xd0 + (rst++ & 7));
          prevDc.fill(0);
        }
        for (let ci = 0; ci < numComps; ci++) {
          const comp = components[ci]!;
          for (let v = 0; v < comp.v; v++) {
            const by = mr * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mc * comp.h + h;
              const val = bx < comp.blocksW && by < comp.blocksH ? comp.blocks[(by * comp.blocksW + bx) * 64]! >> 1 : prevDc[ci]!;
              const diff = val - prevDc[ci]!;
              prevDc[ci] = val;
              const cat = bitCategory(diff);
              bw.writeBits(dcTable.codes[cat]!, dcTable.lengths[cat]!);
              if (cat > 0) bw.writeBits(encodeAdditionalBits(diff, cat), cat);
            }
          }
        }
        mcuIdx++;
      }
    }
    segments.push(bw.toUint8Array());
  }

  // Scan 2: Interleaved DC Refine (Ss=0, Se=0, Ah=1, Al=0)
  {
    const sosBody = [numComps];
    for (const c of components) sosBody.push(c.id, 0x00);
    sosBody.push(0, 0, 0x10); // Ss=0, Se=0, Ah=1, Al=0
    segments.push(makeSegment(0xda, new Uint8Array(sosBody)));

    const bw = new TestJpegBitWriter();
    let mcuIdx = 0;
    let rst = 0;
    for (let mr = 0; mr < mcuRows; mr++) {
      for (let mc = 0; mc < mcuCols; mc++) {
        if (dri > 0 && mcuIdx > 0 && mcuIdx % dri === 0) {
          bw.writeRawMarker(0xd0 + (rst++ & 7));
        }
        for (let ci = 0; ci < numComps; ci++) {
          const comp = components[ci]!;
          for (let v = 0; v < comp.v; v++) {
            const by = mr * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mc * comp.h + h;
              const bit = bx < comp.blocksW && by < comp.blocksH ? comp.blocks[(by * comp.blocksW + bx) * 64]! & 1 : 0;
              bw.writeBits(bit, 1);
            }
          }
        }
        mcuIdx++;
      }
    }
    segments.push(bw.toUint8Array());
  }

  // Helper to emit an AC First scan for component `comp`, spectral range [ss..se], Al=al (with EOBRUN!)
  const emitAcFirst = (comp: JpegDctEncodeInput["components"][number], ss: number, se: number, al: number): void => {
    const totalBlocks = comp.blocksW * comp.blocksH;
    type Token = { sym: number; extraVal: number; extraBits: number } | { rst: number };
    const tokens: Token[] = [];
    const freq = new Float64Array(256);

    let eobRun = 0;
    const flushEobRun = (): void => {
      while (eobRun > 0) {
        const chunk = Math.min(eobRun, 32767);
        const r = 31 - Math.clz32(chunk); // floor(log2(chunk)) in 0..14
        const extraVal = chunk - (1 << r);
        const sym = r << 4;
        freq[sym] = freq[sym]! + 1;
        tokens.push({ sym, extraVal, extraBits: r });
        eobRun -= chunk;
      }
    };

    let rst = 0;
    for (let b = 0; b < totalBlocks; b++) {
      if (dri > 0 && b > 0 && b % dri === 0) {
        flushEobRun();
        tokens.push({ rst: rst++ & 7 });
      }
      const base = b * 64;
      let lastNonZero = -1;
      for (let k = se; k >= ss; k--) {
        const raw = comp.blocks[base + k]!;
        const shifted = raw < 0 ? -((-raw) >> al) : raw >> al;
        if (shifted !== 0) {
          lastNonZero = k;
          break;
        }
      }
      if (lastNonZero === -1) {
        eobRun++;
        continue;
      }
      flushEobRun();
      let zeroRun = 0;
      for (let k = ss; k <= lastNonZero; k++) {
        const raw = comp.blocks[base + k]!;
        const shifted = raw < 0 ? -((-raw) >> al) : raw >> al;
        if (shifted === 0) {
          zeroRun++;
          continue;
        }
        while (zeroRun >= 16) {
          freq[0xf0] = freq[0xf0]! + 1;
          tokens.push({ sym: 0xf0, extraVal: 0, extraBits: 0 });
          zeroRun -= 16;
        }
        const cat = bitCategory(shifted);
        const sym = (zeroRun << 4) | cat;
        freq[sym] = freq[sym]! + 1;
        tokens.push({ sym, extraVal: encodeAdditionalBits(shifted, cat), extraBits: cat });
        zeroRun = 0;
      }
      if (lastNonZero < se) {
        eobRun = 1;
      }
    }
    flushEobRun();

    const acTable = buildCanonicalHuffmanTable(freq);
    pushDht(1, 0, acTable);
    segments.push(makeSegment(0xda, new Uint8Array([1, comp.id, 0x00, ss, se, al])));

    const bw = new TestJpegBitWriter();
    for (const tok of tokens) {
      if ("rst" in tok) {
        bw.writeRawMarker(0xd0 + tok.rst);
      } else {
        bw.writeBits(acTable.codes[tok.sym]!, acTable.lengths[tok.sym]!);
        if (tok.extraBits > 0) bw.writeBits(tok.extraVal, tok.extraBits);
      }
    }
    segments.push(bw.toUint8Array());
  };

  // Helper to emit an AC Refine scan (Ah=1, Al=0) for component `comp`, spectral range [ss..se]
  const emitAcRefine = (comp: JpegDctEncodeInput["components"][number], ss: number, se: number): void => {
    const totalBlocks = comp.blocksW * comp.blocksH;
    type RefineEvent =
      | { kind: "sym"; sym: number; extraVal: number; extraBits: number; refBits: number[] }
      | { kind: "eob"; run: number; refBits: number[] }
      | { kind: "rst"; idx: number };

    const events: RefineEvent[] = [];
    const freq = new Float64Array(256);
    let eobRun = 0;
    let eobRefBits: number[] = [];

    const flushEob = (): void => {
      if (eobRun === 0) return;
      const r = 31 - Math.clz32(eobRun);
      const sym = r << 4;
      freq[sym] = freq[sym]! + 1;
      events.push({ kind: "eob", run: eobRun, refBits: eobRefBits });
      eobRun = 0;
      eobRefBits = [];
    };

    let rst = 0;
    for (let b = 0; b < totalBlocks; b++) {
      if (dri > 0 && b > 0 && b % dri === 0) {
        flushEob();
        events.push({ kind: "rst", idx: rst++ & 7 });
      }
      const base = b * 64;
      // Find last newly non-zero coeff (|raw| === 1, since Ah=1, Al=0).
      let lastNew = -1;
      for (let k = se; k >= ss; k--) {
        const mag = Math.abs(comp.blocks[base + k]!);
        if (mag === 1) {
          lastNew = k;
          break;
        }
      }

      if (lastNew === -1) {
        // Entire block has no newly non-zero coeffs: merge into EOBRUN and collect refinement bits!
        if (eobRun >= 32767) flushEob();
        eobRun++;
        for (let k = ss; k <= se; k++) {
          const mag = Math.abs(comp.blocks[base + k]!);
          if (mag >= 2) {
            eobRefBits.push(mag & 1);
          }
        }
        continue;
      }

      flushEob();
      let zeroRun = 0;
      let pendingRef: number[] = [];

      for (let k = ss; k <= lastNew; k++) {
        const raw = comp.blocks[base + k]!;
        const mag = Math.abs(raw);
        if (mag >= 2) {
          // Previously non-zero: refined as we traverse past it.
          pendingRef.push(mag & 1);
          continue;
        }
        if (mag === 0) {
          zeroRun++;
          if (zeroRun === 16) {
            // Look ahead: emit ZRL only if there is still a newly non-zero coeff at or after k+1 (guaranteed since k < lastNew!).
            freq[0xf0] = freq[0xf0]! + 1;
            events.push({ kind: "sym", sym: 0xf0, extraVal: 0, extraBits: 0, refBits: pendingRef });
            zeroRun = 0;
            pendingRef = [];
          }
          continue;
        }
        // mag === 1: newly non-zero!
        const sym = (zeroRun << 4) | 1;
        freq[sym] = freq[sym]! + 1;
        events.push({
          kind: "sym",
          sym,
          extraVal: raw > 0 ? 1 : 0,
          extraBits: 1,
          refBits: pendingRef,
        });
        zeroRun = 0;
        pendingRef = [];
      }

      if (lastNew < se) {
        // Tail of this block becomes EOB run of 1 (potentially coalescing with subsequent blocks!)
        eobRun = 1;
        eobRefBits = [];
        for (let k = lastNew + 1; k <= se; k++) {
          const mag = Math.abs(comp.blocks[base + k]!);
          if (mag >= 2) {
            eobRefBits.push(mag & 1);
          }
        }
      }
    }
    flushEob();

    const acTable = buildCanonicalHuffmanTable(freq);
    pushDht(1, 0, acTable);
    segments.push(makeSegment(0xda, new Uint8Array([1, comp.id, 0x00, ss, se, 0x10])));

    const bw = new TestJpegBitWriter();
    for (const ev of events) {
      if (ev.kind === "rst") {
        bw.writeRawMarker(0xd0 + ev.idx);
      } else if (ev.kind === "sym") {
        bw.writeBits(acTable.codes[ev.sym]!, acTable.lengths[ev.sym]!);
        if (ev.extraBits > 0) bw.writeBits(ev.extraVal, ev.extraBits);
        for (const rb of ev.refBits) bw.writeBits(rb, 1);
      } else {
        const r = 31 - Math.clz32(ev.run);
        const sym = r << 4;
        bw.writeBits(acTable.codes[sym]!, acTable.lengths[sym]!);
        if (r > 0) bw.writeBits(ev.run - (1 << r), r);
        for (const rb of ev.refBits) bw.writeBits(rb, 1);
      }
    }
    segments.push(bw.toUint8Array());
  };

  // Emit split AC First (1..10 and 11..63, Al=1) + AC Refine (1..63, Ah=1, Al=0) per component!
  for (const comp of components) {
    emitAcFirst(comp, 1, 10, 1);
    emitAcFirst(comp, 11, 63, 1);
    emitAcRefine(comp, 1, 63);
  }

  segments.push(new Uint8Array([0xff, 0xd9]));
  return concatBytes(...segments);
}

/**
 * Inject an APP segment (e.g. EXIF APP1 or Adobe APP14) right after SOI (offset 2).
 */
function injectSegmentAfterSoi(jpeg: Uint8Array, marker: number, payload: Uint8Array): Uint8Array {
  const seg = makeSegment(marker, payload);
  return concatBytes(jpeg.subarray(0, 2), seg, jpeg.subarray(2));
}

/**
 * Build a minimal raw EXIF APP1 payload with arbitrary orientation (1..8) for orientation tests.
 */
function buildRawExifWithOrientation(orientation: number): Uint8Array {
  // Minimal little-endian TIFF with 1 IFD0 entry: Orientation (0x0112), SHORT (3), count 1
  const tiff = new Uint8Array(26);
  tiff[0] = 0x49; // 'I'
  tiff[1] = 0x49; // 'I'
  tiff[2] = 42;
  tiff[4] = 8; // IFD0 offset = 8
  tiff[8] = 1; // 1 entry
  // Tag 0x0112
  tiff[10] = 0x12;
  tiff[11] = 0x01;
  // Type SHORT (3)
  tiff[12] = 3;
  // Count = 1
  tiff[14] = 1;
  // Value = orientation
  tiff[18] = orientation & 0xff;
  // Next IFD = 0 (bytes 22..25)
  const wrapped = wrapExifApp1(tiff);
  if (!wrapped.ok) throw new Error("Failed to wrap synthetic EXIF");
  return wrapped.value;
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------

describe("JPEG tables, DCT, codec, and GEJ1 steganography", () => {
  let keyPair: KeyPair;
  let validGenvV1: Uint8Array;
  let validGenvV2: Uint8Array;

  beforeAll(async () => {
    keyPair = generateKeyPair();
    const v1 = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("GhostEnvelope v1 JPEG DCT steganography test payload!"),
      filename: "secret-v1.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: keyPair.publicKey }],
      padding: false,
    });
    if (!v1.ok) throw new Error(`Failed to seal GENV v1: ${v1.error.reason}`);
    validGenvV1 = v1.value;

    const v2 = await sealDeniableEnvelope({
      primary: {
        kind: "note",
        payload: new TextEncoder().encode("GhostEnvelope v2 primary deniable payload in JPEG!"),
        filename: "secret-v2.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [keyPair.publicKey],
      },
      decoy: {
        kind: "note",
        payload: new TextEncoder().encode("GhostEnvelope v2 decoy note"),
        filename: "decoy.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [generateKeyPair().publicKey],
      },
    });
    if (!v2.ok) throw new Error(`Failed to seal GENV v2: ${v2.error.reason}`);
    validGenvV2 = v2.value.bytes;
  });

  // -------------------------------------------------------------------------
  // 1. Tables & Canonical Huffman Builder / Kraft Validator
  // -------------------------------------------------------------------------
  describe("ITU-T T.81 tables & canonical Huffman", () => {
    it("maintains exact zigzag <-> natural bijection on 0..63", () => {
      const seen = new Set<number>();
      for (let k = 0; k < 64; k++) {
        const nat = ZIGZAG_TO_NATURAL[k]!;
        expect(nat).toBeGreaterThanOrEqual(0);
        expect(nat).toBeLessThan(64);
        expect(NATURAL_TO_ZIGZAG[nat]).toBe(k);
        seen.add(nat);
      }
      expect(seen.size).toBe(64);
    });

    it("scales Annex K quantization tables across quality 50..100", () => {
      const q50 = buildQuantTableZigzag(false, 50);
      const q92 = buildQuantTableZigzag(false, 92);
      const q100 = buildQuantTableZigzag(false, 100);
      for (let k = 0; k < 64; k++) {
        expect(q50[k]).toBe(ANNEX_K_LUMA_QUANT_NATURAL[ZIGZAG_TO_NATURAL[k]!]);
        expect(q100[k]).toBe(1);
        expect(q92[k]!).toBeLessThanOrEqual(q50[k]!);
        expect(q92[k]!).toBeGreaterThanOrEqual(1);
        expect(q92[k]!).toBeLessThanOrEqual(255);
      }
      expect(validateJpegQuality(49).ok).toBe(false);
      expect(validateJpegQuality(101).ok).toBe(false);
      expect(validateJpegQuality(92.5).ok).toBe(false);
      expect(validateJpegQuality(Number.NaN).ok).toBe(false);
      expect(validateJpegQuality(92).ok).toBe(true);
    });

    it("round-trips bitCategory / encodeAdditionalBits / extendSign over [-2047..2047]", () => {
      for (let v = -2047; v <= 2047; v++) {
        const cat = bitCategory(v);
        if (v === 0) {
          expect(cat).toBe(0);
        } else {
          expect(cat).toBeGreaterThanOrEqual(1);
          expect(cat).toBeLessThanOrEqual(11);
          const bits = encodeAdditionalBits(v, cat);
          expect(bits).toBeGreaterThanOrEqual(0);
          expect(bits).toBeLessThan(1 << cat);
          expect(extendSign(bits, cat)).toBe(v);
        }
      }
    });

    it("builds valid <=16-bit canonical Huffman tables without all-1s codes even for deep Fibonacci frequencies", () => {
      const cases: Float64Array[] = [
        new Float64Array(256), // all zeros
        (() => {
          const f = new Float64Array(256);
          f[42] = 100;
          return f;
        })(), // 1 symbol
        (() => {
          const f = new Float64Array(256);
          for (let i = 0; i < 256; i++) f[i] = i + 1;
          return f;
        })(), // all 256 symbols
        (() => {
          // Skewed Fibonacci frequencies -> raw Huffman tree depth > 35!
          const f = new Float64Array(256);
          let a = 1;
          let b = 1;
          for (let i = 0; i < 40; i++) {
            f[i] = a;
            const next = a + b;
            a = b;
            b = next;
          }
          return f;
        })(),
      ];

      for (const freqs of cases) {
        const tbl = buildCanonicalHuffmanTable(freqs);
        const valid = validateHuffmanCounts(tbl.bits, tbl.values);
        expect(valid.ok).toBe(true);
        if (valid.ok) {
          expect(valid.value.kraftSum).toBeLessThan(65_536);
        }

        const decRes = buildHuffmanDecodeTable(tbl.bits, tbl.values);
        expect(decRes.ok).toBe(true);

        for (let sym = 0; sym < 256; sym++) {
          if (freqs[sym]! > 0) {
            const len = tbl.lengths[sym]!;
            const code = tbl.codes[sym]!;
            expect(len).toBeGreaterThanOrEqual(1);
            expect(len).toBeLessThanOrEqual(16);
            // Must never be the all-1s codeword
            expect(code).not.toBe((1 << len) - 1);
          }
        }
      }
    });

    it("rejects Kraft-inequality invalid DHT tables fail-closed", () => {
      const overBits = new Uint8Array(16);
      overBits[0] = 3; // 3 codes of length 1 -> Kraft = 98304 > 65536
      const res1 = buildHuffmanDecodeTable(overBits, new Uint8Array([0, 1, 2]));
      expect(res1.ok).toBe(false);
      if (!res1.ok) {
        expect(res1.error.code).toBe("MALFORMED_CARRIER");
        expect(res1.error.reason).toBe("DHT_KRAFT_VIOLATION");
      }

      const barelyOver = new Uint8Array(16);
      barelyOver[0] = 2;
      barelyOver[15] = 1; // 65536 + 1 = 65537 > 65536
      const res2 = validateHuffmanCounts(barelyOver, new Uint8Array([0, 1, 2]));
      expect(res2.ok).toBe(false);
      if (!res2.ok) {
        expect(res2.error.code).toBe("MALFORMED_CARRIER");
        expect(res2.error.reason).toBe("DHT_KRAFT_VIOLATION");
      }

      // Too many symbols (> 256)
      const tooMany = new Uint8Array(16);
      tooMany[14] = 200;
      tooMany[15] = 100;
      const res3 = validateHuffmanCounts(tooMany, new Uint8Array(300));
      expect(res3.ok).toBe(false);
      if (!res3.ok) {
        expect(res3.error.reason).toBe("DHT_TOO_MANY_SYMBOLS");
      }
    });
  });

  // -------------------------------------------------------------------------
  // 2. Separable 8x8 FDCT/IDCT, BT.601 & EXIF Orientation
  // -------------------------------------------------------------------------
  describe("Exact separable 8x8 DCT, BT.601, and EXIF orientation", () => {
    it("round-trips forwardDct8x8 and inverseDct8x8 to float64 precision (< 1e-11)", () => {
      const src = new Float64Array(64);
      const freq = new Float64Array(64);
      const dst = new Float64Array(64);
      const scratch = new Float64Array(64);
      let s = 12345;
      for (let i = 0; i < 64; i++) {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        src[i] = ((s >>> 24) & 0xff) - 128;
      }
      forwardDct8x8(src, freq, scratch);
      inverseDct8x8(freq, dst, scratch);
      for (let i = 0; i < 64; i++) {
        expect(Math.abs(dst[i]! - src[i]!)).toBeLessThan(1e-11);
      }
    });

    it("round-trips BT.601 RGB <-> YCbCr within <= 1 LSB", () => {
      const colors = [
        [0, 0, 0],
        [255, 255, 255],
        [255, 0, 0],
        [0, 255, 0],
        [0, 0, 255],
        [123, 45, 210],
        [200, 180, 30],
      ] as const;
      for (const [r, g, b] of colors) {
        const [y, cb, cr] = rgbToYCbCr(r, g, b);
        const [r2, g2, b2] = ycbcrToRgb(y, cb, cr);
        expect(Math.abs(r2 - r)).toBeLessThanOrEqual(1);
        expect(Math.abs(g2 - g)).toBeLessThanOrEqual(1);
        expect(Math.abs(b2 - b)).toBeLessThanOrEqual(1);
      }
    });

    it("applies all 8 EXIF orientations (1..8) accurately on an asymmetric 3x2 RGBA8 grid", () => {
      // 3x2 pixels uniquely tagged by R = 10*y + x
      const w = 3;
      const h = 2;
      const rgba = new Uint8Array(w * h * 4);
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const o = (y * w + x) * 4;
          rgba[o] = y * 10 + x;
          rgba[o + 3] = 255;
        }
      }
      const readGrid = (out: { width: number; height: number; rgba: Uint8Array }): number[][] => {
        const rows: number[][] = [];
        for (let y = 0; y < out.height; y++) {
          const row: number[] = [];
          for (let x = 0; x < out.width; x++) {
            row.push(out.rgba[(y * out.width + x) * 4]!);
          }
          rows.push(row);
        }
        return rows;
      };

      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 1)!)).toEqual([
        [0, 1, 2],
        [10, 11, 12],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 2)!)).toEqual([
        [2, 1, 0],
        [12, 11, 10],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 3)!)).toEqual([
        [12, 11, 10],
        [2, 1, 0],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 4)!)).toEqual([
        [10, 11, 12],
        [0, 1, 2],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 5)!)).toEqual([
        [0, 10],
        [1, 11],
        [2, 12],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 6)!)).toEqual([
        [10, 0],
        [11, 1],
        [12, 2],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 7)!)).toEqual([
        [12, 2],
        [11, 1],
        [10, 0],
      ]);
      expect(readGrid(applyExifOrientationRgba8(w, h, rgba, 8)!)).toEqual([
        [2, 12],
        [1, 11],
        [0, 10],
      ]);
    });
  });

  // -------------------------------------------------------------------------
  // 3. JPEG Codec (SOF0 4:4:4 / 4:2:0 / Grayscale, SOF1, SOF2 Progressive, DRI/RST, EXIF, APP14)
  // -------------------------------------------------------------------------
  describe("JPEG decoder & canonical Baseline encoder", () => {
    it("round-trips Baseline SOF0 4:4:4, 4:2:0 (aligned & odd dimensions), and grayscale bit-identically in DCT domain", () => {
      const configs: Array<{ w: number; h: number; sub: "4:4:4" | "4:2:0"; q: number }> = [
        { w: 48, h: 32, sub: "4:4:4", q: 92 },
        { w: 48, h: 32, sub: "4:2:0", q: 92 },
        { w: 37, h: 29, sub: "4:4:4", q: 95 },
        { w: 37, h: 29, sub: "4:2:0", q: 95 },
        { w: 20, h: 20, sub: "4:2:0", q: 90 },
        { w: 7, h: 5, sub: "4:2:0", q: 100 },
      ];

      for (const cfg of configs) {
        const rgba = makeTexturedRgba(cfg.w, cfg.h, cfg.w * 31 + cfg.h);
        const dctRes = encodeRgba8ToDct(cfg.w, cfg.h, rgba, { quality: cfg.q, subsampling: cfg.sub });
        expect(dctRes.ok).toBe(true);
        if (!dctRes.ok) continue;

        const encRes = encodeDctToBaselineJpeg(dctRes.value);
        expect(encRes.ok).toBe(true);
        if (!encRes.ok) continue;

        expect(matchesJpegMagic(encRes.value)).toBe(true);
        // Must terminate cleanly with EOI and zero trailing bytes
        expect(encRes.value[encRes.value.length - 2]).toBe(0xff);
        expect(encRes.value[encRes.value.length - 1]).toBe(0xd9);

        const decRes = decodeJpegDct(encRes.value);
        expect(decRes.ok).toBe(true);
        if (!decRes.ok) continue;

        expect(decRes.value.frameType).toBe("SOF0");
        expect(decRes.value.subsampling).toBe(cfg.sub);
        expect(decRes.value.width).toBe(cfg.w);
        expect(decRes.value.height).toBe(cfg.h);
        expect(decRes.value.components.length).toBe(3);

        for (let c = 0; c < 3; c++) {
          expect(decRes.value.components[c]!.blocks).toEqual(dctRes.value.components[c]!.blocks);
        }

        const rgbaDec = dctToRgba8(decRes.value);
        expect(rgbaDec.ok).toBe(true);
        if (rgbaDec.ok && cfg.sub === "4:4:4" && cfg.q >= 92) {
          // High-frequency random noise texture at q92/q95
          expect(computePsnrDb(rgba, rgbaDec.value.rgba)).toBeGreaterThan(30);
        }
      }

      // Smooth natural gradient: verify high visual PSNR (> 42 dB at q92, > 48 dB at q100) + 0xFF00 stuffing!
      const gradW = 64;
      const gradH = 64;
      const gradRgba = new Uint8Array(gradW * gradH * 4);
      for (let y = 0; y < gradH; y++) {
        for (let x = 0; x < gradW; x++) {
          const o = (y * gradW + x) * 4;
          gradRgba[o] = Math.round((x * 255) / (gradW - 1));
          gradRgba[o + 1] = Math.round((y * 255) / (gradH - 1));
          gradRgba[o + 2] = Math.round(((x + y) * 255) / (gradW + gradH - 2));
          gradRgba[o + 3] = 255;
        }
      }
      const grad92 = encodeRgba8ToJpeg(gradW, gradH, gradRgba, { quality: 92, subsampling: "4:4:4" });
      const grad100 = encodeRgba8ToJpeg(gradW, gradH, gradRgba, { quality: 100, subsampling: "4:4:4" });
      expect(grad92.ok && grad100.ok).toBe(true);
      if (grad92.ok && grad100.ok) {
        const dec92 = decodeJpegToRgba8(grad92.value);
        const dec100 = decodeJpegToRgba8(grad100.value);
        expect(dec92.ok && dec100.ok).toBe(true);
        if (dec92.ok && dec100.ok) {
          expect(computePsnrDb(gradRgba, dec92.value.rgba)).toBeGreaterThan(42);
          expect(computePsnrDb(gradRgba, dec100.value.rgba)).toBeGreaterThan(48);
        }
      }

      // Confirm 0xFF00 byte stuffing occurs on a large noisy image and decodes bit-identically
      const noisyW = 128;
      const noisyH = 128;
      const noisyDct = encodeRgba8ToDct(noisyW, noisyH, makeTexturedRgba(noisyW, noisyH, 99999), {
        quality: 98,
        subsampling: "4:4:4",
      });
      expect(noisyDct.ok).toBe(true);
      if (noisyDct.ok) {
        const noisyJpeg = encodeDctToBaselineJpeg(noisyDct.value);
        expect(noisyJpeg.ok).toBe(true);
        if (noisyJpeg.ok) {
          let stuffedCount = 0;
          for (let i = 2; i < noisyJpeg.value.length - 1; i++) {
            if (noisyJpeg.value[i] === 0xff && noisyJpeg.value[i + 1] === 0x00) stuffedCount++;
          }
          expect(stuffedCount).toBeGreaterThan(0);
          const noisyDec = decodeJpegDct(noisyJpeg.value);
          expect(noisyDec.ok).toBe(true);
          if (noisyDec.ok) {
            expect(noisyDec.value.components[0]!.blocks).toEqual(noisyDct.value.components[0]!.blocks);
          }
        }
      }

      // Grayscale (1-component SOF0)
      const grayW = 35;
      const grayH = 27;
      const rgba = makeTexturedRgba(grayW, grayH, 777);
      const dctFull = encodeRgba8ToDct(grayW, grayH, rgba, { quality: 92, subsampling: "4:4:4" });
      expect(dctFull.ok).toBe(true);
      if (!dctFull.ok) return;
      const grayDct: JpegDctEncodeInput = {
        width: grayW,
        height: grayH,
        components: [dctFull.value.components[0]!],
        quantTables: [dctFull.value.quantTables[0]],
      };
      const grayJpeg = encodeDctToBaselineJpeg(grayDct);
      expect(grayJpeg.ok).toBe(true);
      if (!grayJpeg.ok) return;
      const grayDec = decodeJpegDct(grayJpeg.value);
      expect(grayDec.ok).toBe(true);
      if (!grayDec.ok) return;
      expect(grayDec.value.colorSpace).toBe("grayscale");
      expect(grayDec.value.subsampling).toBe("grayscale");
      expect(grayDec.value.components[0]!.blocks).toEqual(grayDct.components[0]!.blocks);

      const grayRgba = decodeJpegToRgba8(grayJpeg.value);
      expect(grayRgba.ok).toBe(true);
      if (grayRgba.ok) {
        // Grayscale pixels have R === G === B and A === 255
        expect(grayRgba.value.rgba[0]).toBe(grayRgba.value.rgba[1]);
        expect(grayRgba.value.rgba[1]).toBe(grayRgba.value.rgba[2]);
        expect(grayRgba.value.rgba[3]).toBe(255);
      }
    });

    it("decodes Progressive SOF2 multi-scan spectral/successive streams bit-identically to SOF0", () => {
      for (const [w, h, dri] of [
        [48, 32, 0],
        [37, 29, 0],
        [48, 32, 3],
      ] as const) {
        const rgba = makeTexturedRgba(w, h, 9001 + w + dri);
        const dctRes = encodeRgba8ToDct(w, h, rgba, { quality: 92, subsampling: "4:2:0" });
        expect(dctRes.ok).toBe(true);
        if (!dctRes.ok) continue;

        const progBytes = encodeProgressiveSof2TestFixture(dctRes.value, { restartInterval: dri });
        const decProg = decodeJpegDct(progBytes);
        expect(decProg.ok).toBe(true);
        if (!decProg.ok) continue;

        expect(decProg.value.frameType).toBe("SOF2");
        expect(decProg.value.scanCount).toBe(11); // 2 DC scans + 3 * 3 AC scans
        expect(decProg.value.restartInterval).toBe(dri);

        // Every single quantized DCT coefficient across Y, Cb, Cr MUST match SOF0 bit-for-bit!
        for (let c = 0; c < 3; c++) {
          expect(decProg.value.components[c]!.blocks).toEqual(dctRes.value.components[c]!.blocks);
        }
      }
    });

    it("handles DRI/RST0..RST7 restart intervals cleanly and rejects corrupted RST sequences", () => {
      const rgba = makeTexturedRgba(48, 32, 4242);
      const dctRes = encodeRgba8ToDct(48, 32, rgba, { quality: 92, subsampling: "4:2:0" });
      expect(dctRes.ok).toBe(true);
      if (!dctRes.ok) return;

      // 48x32 in 4:2:0 = 3x2 = 6 MCUs; restartInterval=1 emits RST0..RST4; test bigger image for RST0..RST7 wrap!
      const bigRgba = makeTexturedRgba(80, 64, 8064);
      const bigDct = encodeRgba8ToDct(80, 64, bigRgba, { quality: 92, subsampling: "4:2:0" });
      expect(bigDct.ok).toBe(true);
      if (!bigDct.ok) return;

      const withRst = encodeDctToBaselineJpeg(bigDct.value, { restartInterval: 2 });
      expect(withRst.ok).toBe(true);
      if (!withRst.ok) return;

      const dec = decodeJpegDct(withRst.value);
      expect(dec.ok).toBe(true);
      if (!dec.ok) return;
      expect(dec.value.restartInterval).toBe(2);
      expect(dec.value.components[0]!.blocks).toEqual(bigDct.value.components[0]!.blocks);

      // Corrupt the first RST0 (0xFF 0xD0) -> 0xFF 0xD1
      const tampered = new Uint8Array(withRst.value);
      let flipped = false;
      for (let i = 2; i < tampered.length - 1; i++) {
        if (tampered[i] === 0xff && tampered[i + 1] === 0xd0) {
          tampered[i + 1] = 0xd1;
          flipped = true;
          break;
        }
      }
      expect(flipped).toBe(true);
      const badDec = decodeJpegDct(tampered);
      expect(badDec.ok).toBe(false);
      if (!badDec.ok) {
        expect(badDec.error.code).toBe("MALFORMED_CARRIER");
        expect(badDec.error.reason).toBe("BAD_RESTART_MARKER");
      }
    });

    it("decodes Extended Sequential SOF1 (including 16-bit DQT & |AC| > 1023) and marks non-direct", () => {
      const w = 16;
      const h = 16;
      const rgba = makeTexturedRgba(w, h, 1337);
      const baseDct = encodeRgba8ToDct(w, h, rgba, { quality: 92, subsampling: "4:4:4" });
      expect(baseDct.ok).toBe(true);
      if (!baseDct.ok) return;

      // Build a baseline JPEG then change SOF0 (0xC0) -> SOF1 (0xC1)
      const baseJpeg = encodeDctToBaselineJpeg(baseDct.value);
      expect(baseJpeg.ok).toBe(true);
      if (!baseJpeg.ok) return;
      const sof1Jpeg = new Uint8Array(baseJpeg.value);
      let patched = false;
      for (let i = 2; i < sof1Jpeg.length - 1; i++) {
        if (sof1Jpeg[i] === 0xff && sof1Jpeg[i + 1] === 0xc0) {
          sof1Jpeg[i + 1] = 0xc1;
          patched = true;
          break;
        }
      }
      expect(patched).toBe(true);

      const decSof1 = decodeJpegDct(sof1Jpeg);
      expect(decSof1.ok).toBe(true);
      if (!decSof1.ok) return;
      expect(decSof1.value.frameType).toBe("SOF1");
      expect(decSof1.value.components[0]!.blocks).toEqual(baseDct.value.components[0]!.blocks);

      // Also verify 16-bit DQT decoding (via SOF2 fixture with precision=16 quant table)
      const dct16: JpegDctEncodeInput = {
        ...baseDct.value,
        quantTables: [
          { values: baseDct.value.quantTables[0]!.values, precision: 16 },
          { values: baseDct.value.quantTables[1]!.values, precision: 8 },
        ],
      };
      const prog16 = encodeProgressiveSof2TestFixture(dct16);
      const dec16 = decodeJpegDct(prog16);
      expect(dec16.ok).toBe(true);
      if (!dec16.ok) return;
      expect(dec16.value.allQuantTables8Bit).toBe(false);
      expect(isDirectJpegPathEligible(dec16.value)).toBe(false);

      // Verify |AC| > 1023 (e.g. 1025) in SOF2 decodes cleanly, disables Direct Path, and embeds via Transcode Path
      const bigW = 128;
      const bigH = 96;
      const bigDctRes = encodeRgba8ToDct(bigW, bigH, makeTexturedRgba(bigW, bigH, 54321), {
        quality: 92,
        subsampling: "4:2:0",
      });
      expect(bigDctRes.ok).toBe(true);
      if (!bigDctRes.ok) return;
      bigDctRes.value.components[0]!.blocks[1] = 1025; // Exceeds Baseline SSSS=10 max (1023)
      const progOver = encodeProgressiveSof2TestFixture(bigDctRes.value);
      const decOver = decodeJpegDct(progOver);
      expect(decOver.ok).toBe(true);
      if (!decOver.ok) return;
      expect(decOver.value.maxAbsAcCoeff).toBe(1025);
      expect(isDirectJpegPathEligible(decOver.value)).toBe(false);

      const embOver = embedEnvelopeInJpeg(progOver, validGenvV1);
      expect(embOver.ok).toBe(true);
      if (embOver.ok) {
        expect(embOver.value.pathUsed).toBe("transcode");
        expect(embOver.value.verifiedRoundTrip).toBe(true);
      }
    });

    it("parses APP1 EXIF orientation & metadata, syncs APP0 JFIF density, and detects Adobe APP14 RGB", () => {
      const w = 32;
      const h = 24;
      const rgba = makeTexturedRgba(w, h, 555);
      const exifRes = buildExifTiff(
        {
          make: "Canon",
          model: "EOS Test",
          software: "GhostEnvelope Test",
          xResolution: 300,
          yResolution: 300,
          resolutionUnit: 2,
          colorSpace: "sRGB",
        },
        { outputWidth: w, outputHeight: h },
      );
      expect(exifRes.ok).toBe(true);
      if (!exifRes.ok) return;

      const enc = encodeRgba8ToJpeg(w, h, rgba, {
        quality: 92,
        subsampling: "4:2:0",
        exifApp1Bytes: exifRes.value,
      });
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const dec = decodeJpegDct(enc.value);
      expect(dec.ok).toBe(true);
      if (!dec.ok) return;
      expect(dec.value.exifOrientation).toBe(1);
      expect(dec.value.jfifDensity).toEqual({ units: 1, xDensity: 300, yDensity: 300 });
      expect(dec.value.metadataFields.some((f) => f.key === "EXIF:Make" && f.value === "Canon")).toBe(true);

      // Inject Adobe APP14 transform=0 (RGB)
      const adobePayload = new Uint8Array([
        0x41, 0x64, 0x6f, 0x62, 0x65, // "Adobe"
        0x00, 0x64, // version 100
        0x00, 0x00, // flags0
        0x00, 0x00, // flags1
        0x00, // transform = 0 (RGB)
      ]);
      const rgbJpeg = injectSegmentAfterSoi(enc.value, 0xee, adobePayload);
      const decRgb = decodeJpegDct(rgbJpeg);
      expect(decRgb.ok).toBe(true);
      if (!decRgb.ok) return;
      expect(decRgb.value.adobeTransform).toBe(0);
      expect(decRgb.value.colorSpace).toBe("rgb");
      expect(isDirectJpegPathEligible(decRgb.value)).toBe(false);
    });

    it("rejects SharedArrayBuffer, unsupported SOF3/5/6/7/9/10/11/13/14/15, H*V > 10, Kraft DHT bombs, >32 scans, and APP_JPEG_LIMITS", () => {
      // SharedArrayBuffer
      const sab = new SharedArrayBuffer(16);
      const sabView = new Uint8Array(sab);
      sabView[0] = 0xff;
      sabView[1] = 0xd8;
      const rSab = decodeJpegDct(sabView);
      expect(rSab.ok).toBe(false);
      if (!rSab.ok) expect(rSab.error.code).toBe("UNSUPPORTED_FORMAT");

      // Non-Uint8Array
      const rBadType = decodeJpegDct("not-bytes" as unknown as Uint8Array);
      expect(rBadType.ok).toBe(false);
      if (!rBadType.ok) expect(rBadType.error.code).toBe("UNSUPPORTED_FORMAT");

      // Non-JPEG signature
      const rNotJpeg = decodeJpegDct(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
      expect(rNotJpeg.ok).toBe(false);
      if (!rNotJpeg.ok) expect(rNotJpeg.error.code).toBe("UNSUPPORTED_FORMAT");

      // Unsupported SOF markers (SOF3, 5, 6, 7, 9, 10, 11, 13, 14, 15)
      for (const sofMarker of [0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]) {
        const fake = concatBytes(
          new Uint8Array([0xff, 0xd8]),
          makeSegment(sofMarker, new Uint8Array([8, 0, 16, 0, 16, 1, 1, 0x11, 0])),
          new Uint8Array([0xff, 0xd9]),
        );
        const r = decodeJpegDct(fake);
        expect(r.ok).toBe(false);
        if (!r.ok) {
          expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
          expect(r.error.reason).toBe("UNSUPPORTED_SOF");
        }
      }

      // 12-bit precision -> UNSUPPORTED_FORMAT
      const prec12 = concatBytes(
        new Uint8Array([0xff, 0xd8]),
        makeSegment(0xc0, new Uint8Array([12, 0, 16, 0, 16, 1, 1, 0x11, 0])),
        new Uint8Array([0xff, 0xd9]),
      );
      const rPrec = decodeJpegDct(prec12);
      expect(rPrec.ok).toBe(false);
      if (!rPrec.ok) expect(rPrec.error.code).toBe("UNSUPPORTED_FORMAT");

      // H*V > 10 rejection (3 components each 2x2 => sum(H*V) = 12 > 10)
      const hvBomb = concatBytes(
        new Uint8Array([0xff, 0xd8]),
        makeSegment(
          0xc0,
          new Uint8Array([
            8, 0, 16, 0, 16, 3,
            1, 0x22, 0,
            2, 0x22, 0,
            3, 0x22, 0,
          ]),
        ),
        new Uint8Array([0xff, 0xd9]),
      );
      const rHv = decodeJpegDct(hvBomb);
      expect(rHv.ok).toBe(false);
      if (!rHv.ok) {
        expect(rHv.error.code).toBe("MALFORMED_CARRIER");
        expect(rHv.error.reason).toBe("MCU_BLOCKS_EXCEED_LIMIT");
      }

      // Kraft-inequality invalid DHT inside JPEG stream
      const badDht = new Uint8Array(1 + 16 + 3);
      badDht[0] = 0x00; // Tc=0, Th=0
      badDht[1] = 3; // L[1] = 3 -> Kraft 98304 > 65536
      const kraftJpeg = concatBytes(
        new Uint8Array([0xff, 0xd8]),
        makeSegment(0xc4, badDht),
        new Uint8Array([0xff, 0xd9]),
      );
      const rKraft = decodeJpegDct(kraftJpeg);
      expect(rKraft.ok).toBe(false);
      if (!rKraft.ok) {
        expect(rKraft.error.code).toBe("MALFORMED_CARRIER");
        expect(rKraft.error.reason).toBe("DHT_KRAFT_VIOLATION");
      }

      // Invalid DHT Tc=2 / Th=4
      const badTcDht = new Uint8Array(1 + 16);
      badTcDht[0] = 0x20;
      const rTc = decodeJpegDct(
        concatBytes(new Uint8Array([0xff, 0xd8]), makeSegment(0xc4, badTcDht), new Uint8Array([0xff, 0xd9])),
      );
      expect(rTc.ok).toBe(false);
      if (!rTc.ok) expect(rTc.error.reason).toBe("INVALID_DHT_HEADER");

      // > 32 progressive scans bomb -> RESOURCE_LIMIT (TOO_MANY_PROGRESSIVE_SCANS)
      const q1 = new Uint8Array(65);
      q1.fill(1);
      q1[0] = 0; // Pq=0, Tq=0
      const minDcDht = new Uint8Array(1 + 16 + 1);
      minDcDht[0] = 0x00; // Tc=0 (DC), Th=0
      minDcDht[1] = 1; // 1-bit code 0 -> symbol 0
      minDcDht[17] = 0;
      const minAcDht = new Uint8Array(1 + 16 + 1);
      minAcDht[0] = 0x10; // Tc=1 (AC), Th=0
      minAcDht[1] = 1; // 1-bit code 0 -> symbol 0 (EOB)
      minAcDht[17] = 0;
      const bombParts: Uint8Array[] = [
        new Uint8Array([0xff, 0xd8]),
        makeSegment(0xdb, q1),
        makeSegment(0xc2, new Uint8Array([8, 0, 8, 0, 8, 1, 1, 0x11, 0])), // 8x8 1-block SOF2
        makeSegment(0xc4, minDcDht),
        makeSegment(0xc4, minAcDht),
        makeSegment(0xda, new Uint8Array([1, 1, 0x00, 0, 0, 0x00])), // Scan 1: DC band 0..0
        new Uint8Array([0x7f]),
      ];
      // Push 32 more disjoint single-coefficient AC scans (total 33 scans -> exceeds 32 scan limit!)
      for (let k = 1; k <= 32; k++) {
        bombParts.push(makeSegment(0xda, new Uint8Array([1, 1, 0x00, k, k, 0x00])));
        bombParts.push(new Uint8Array([0x7f]));
      }
      bombParts.push(new Uint8Array([0xff, 0xd9]));
      const rBomb = decodeJpegDct(concatBytes(...bombParts));
      expect(rBomb.ok).toBe(false);
      if (!rBomb.ok) {
        expect(rBomb.error.code).toBe("RESOURCE_LIMIT");
        expect(rBomb.error.reason).toBe("TOO_MANY_PROGRESSIVE_SCANS");
      }

      // APP_JPEG_LIMITS bounds: width > maxWidth, maxSegments, maxTotalDctBlocks, maxFileBytes, AbortSignal
      const hugeDim = concatBytes(
        new Uint8Array([0xff, 0xd8]),
        makeSegment(0xc0, new Uint8Array([8, 0, 16, 0x20, 0x01, 1, 1, 0x11, 0])), // width = 8193
        new Uint8Array([0xff, 0xd9]),
      );
      const rDim = decodeJpegDct(hugeDim);
      expect(rDim.ok).toBe(false);
      if (!rDim.ok) expect(rDim.error.code).toBe("RESOURCE_LIMIT");

      // Custom lower limits check
      const small = encodeRgba8ToJpeg(32, 32, makeTexturedRgba(32, 32, 1));
      expect(small.ok).toBe(true);
      if (small.ok) {
        const rMaxFile = decodeJpegDct(small.value, { limits: { maxFileBytes: 64 } });
        expect(rMaxFile.ok).toBe(false);
        if (!rMaxFile.ok) expect(rMaxFile.error.code).toBe("RESOURCE_LIMIT");

        const rMaxBlocks = decodeJpegDct(small.value, { limits: { maxTotalDctBlocks: 4 } });
        expect(rMaxBlocks.ok).toBe(false);
        if (!rMaxBlocks.ok) expect(rMaxBlocks.error.reason).toBe("TOO_MANY_DCT_BLOCKS");

        const rMaxSegs = decodeJpegDct(small.value, { limits: { maxSegments: 2 } });
        expect(rMaxSegs.ok).toBe(false);
        if (!rMaxSegs.ok) expect(rMaxSegs.error.reason).toBe("TOO_MANY_SEGMENTS");

        const rMaxScan = decodeJpegDct(small.value, { limits: { maxScanBytes: 8 } });
        expect(rMaxScan.ok).toBe(false);
        if (!rMaxScan.ok) expect(rMaxScan.error.reason).toBe("SCAN_TOO_LARGE");

        const withExif = injectSegmentAfterSoi(small.value, 0xe1, buildRawExifWithOrientation(1));
        const rMaxExif = decodeJpegDct(withExif, { limits: { maxExifBytes: 16 } });
        expect(rMaxExif.ok).toBe(false);
        if (!rMaxExif.ok) expect(rMaxExif.error.reason).toBe("EXIF_TOO_LARGE");

        const ac = new AbortController();
        ac.abort();
        const rAbort = decodeJpegDct(small.value, { signal: ac.signal });
        expect(rAbort.ok).toBe(false);
        if (!rAbort.ok) expect(rAbort.error.code).toBe("CANCELLED");
      }

      // Verify APP_JPEG_LIMITS constants match spec
      expect(APP_JPEG_LIMITS.maxFileBytes).toBe(24 * 1024 * 1024);
      expect(APP_JPEG_LIMITS.maxProgressiveScans).toBe(32);
      expect(APP_JPEG_LIMITS.maxTotalDctBlocks).toBe(800_000);
    });
  });

  // -------------------------------------------------------------------------
  // 4. GEJ1 Steganography
  // -------------------------------------------------------------------------
  describe("GEJ1 lossless quantized DCT steganography", () => {
    it("enforces exact 2 <= |c| <= 1023 eligibility and sign-preserving magnitude-LSB pairs", () => {
      // Ineligible values
      for (const c of [-32768, -2048, -1024, -1, 0, 1, 1024, 2048, 32767]) {
        expect(isEligibleJpegAcCoeff(c)).toBe(false);
      }
      // Eligible boundary pairs
      for (const c of [-1023, -1022, -3, -2, 2, 3, 1022, 1023]) {
        expect(isEligibleJpegAcCoeff(c)).toBe(true);
      }

      // Negative & positive boundary sign-preserving pairs
      expect(embedBitInJpegCoeff(-2, 0)).toBe(-2);
      expect(embedBitInJpegCoeff(-2, 1)).toBe(-3);
      expect(embedBitInJpegCoeff(-3, 0)).toBe(-2);
      expect(embedBitInJpegCoeff(-3, 1)).toBe(-3);
      expect(embedBitInJpegCoeff(-1022, 1)).toBe(-1023);
      expect(embedBitInJpegCoeff(-1023, 0)).toBe(-1022);
      expect(embedBitInJpegCoeff(2, 1)).toBe(3);
      expect(embedBitInJpegCoeff(3, 0)).toBe(2);
      expect(embedBitInJpegCoeff(1022, 1)).toBe(1023);
      expect(embedBitInJpegCoeff(1023, 0)).toBe(1022);

      // Extract matches |c| & 1
      expect(extractBitFromJpegCoeff(-2)).toBe(0);
      expect(extractBitFromJpegCoeff(-3)).toBe(1);
      expect(extractBitFromJpegCoeff(-1022)).toBe(0);
      expect(extractBitFromJpegCoeff(-1023)).toBe(1);
      expect(extractBitFromJpegCoeff(2)).toBe(0);
      expect(extractBitFromJpegCoeff(3)).toBe(1);

      // Capacity skips DC (k=0) and skips -1, 0, +1, >1023
      const blocks = new Int16Array(128); // 2 blocks
      blocks[0] = 500; // DC: ignored!
      blocks[1] = -1; // skipped
      blocks[2] = 0; // skipped
      blocks[3] = 1; // skipped
      blocks[4] = 1024; // skipped
      blocks[5] = -1024; // skipped
      blocks[6] = -32768; // skipped
      blocks[7] = -2; // eligible #1
      blocks[8] = -1023; // eligible #2
      blocks[9] = 2; // eligible #3
      blocks[10] = 1023; // eligible #4
      const cap = computeJpegCapacityFromBlocks(blocks);
      expect(cap.eligibleCoeffs).toBe(4);
      expect(cap.capacityBytes).toBe(0); // < 96 header coeffs
      expect(calculateJpegStegoCapacityBytes(95)).toBe(0);
      expect(calculateJpegStegoCapacityBytes(96)).toBe(0);
      expect(calculateJpegStegoCapacityBytes(96 + 182 * 8)).toBe(182);
    });

    it("maintains strict block raster order invariance across 4:2:0, 4:4:4, and SOF2 Progressive", () => {
      // Non-MCU-aligned 37x29 image so MCU padding differs between 4:2:0 and 4:4:4!
      const w = 128;
      const h = 99;
      const rgba = makeTexturedRgba(w, h, 31415);
      const dct420 = encodeRgba8ToDct(w, h, rgba, { quality: 92, subsampling: "4:2:0" });
      const dct444 = encodeRgba8ToDct(w, h, rgba, { quality: 92, subsampling: "4:4:4" });
      expect(dct420.ok && dct444.ok).toBe(true);
      if (!dct420.ok || !dct444.ok) return;

      // Y blocks are computed identically in raster order regardless of chroma subsampling
      expect(dct420.value.components[0]!.blocksW).toBe(Math.ceil(w / 8));
      expect(dct420.value.components[0]!.blocksH).toBe(Math.ceil(h / 8));
      expect(dct420.value.components[0]!.blocks).toEqual(dct444.value.components[0]!.blocks);

      const jpeg420 = encodeDctToBaselineJpeg(dct420.value);
      const jpeg444 = encodeDctToBaselineJpeg(dct444.value);
      const jpegSof2 = encodeProgressiveSof2TestFixture(dct420.value);
      expect(jpeg420.ok && jpeg444.ok).toBe(true);
      if (!jpeg420.ok || !jpeg444.ok) return;

      const dec420 = decodeJpegDct(jpeg420.value);
      const dec444 = decodeJpegDct(jpeg444.value);
      const decSof2 = decodeJpegDct(jpegSof2);
      expect(dec420.ok && dec444.ok && decSof2.ok).toBe(true);
      if (!dec420.ok || !dec444.ok || !decSof2.ok) return;

      // Exact same Y blocks & dctTopHash across all three encodings!
      expect(dec420.value.components[0]!.blocks).toEqual(dec444.value.components[0]!.blocks);
      expect(dec420.value.components[0]!.blocks).toEqual(decSof2.value.components[0]!.blocks);

      const cap = computeJpegCapacityFromBlocks(dec420.value.components[0]!.blocks);
      const h420 = computeJpegDctTopHash(w, h, cap.eligibleCoeffs, dec420.value.components[0]!.blocks);
      const h444 = computeJpegDctTopHash(w, h, cap.eligibleCoeffs, dec444.value.components[0]!.blocks);
      const hSof2 = computeJpegDctTopHash(w, h, cap.eligibleCoeffs, decSof2.value.components[0]!.blocks);
      expect(h420).toEqual(h444);
      expect(h420).toEqual(hSof2);

      // Embedding the same envelope with Mode 1 keyed placement produces IDENTICAL Y blocks in all 3!
      const key = "raster-invariance-key-2026";
      const e420 = embedEnvelopeInJpeg(jpeg420.value, validGenvV1, { placementKey: key });
      const e444 = embedEnvelopeInJpeg(jpeg444.value, validGenvV1, { placementKey: key });
      const eSof2 = embedEnvelopeInJpeg(jpegSof2, validGenvV1, { placementKey: key });
      expect(e420.ok && e444.ok && eSof2.ok).toBe(true);
      if (!e420.ok || !e444.ok || !eSof2.ok) return;

      expect(e420.value.pathUsed).toBe("direct");
      expect(e444.value.pathUsed).toBe("direct");
      expect(eSof2.value.pathUsed).toBe("direct");

      const outY420 = decodeJpegDct(e420.value.outputJpeg);
      const outY444 = decodeJpegDct(e444.value.outputJpeg);
      const outYSof2 = decodeJpegDct(eSof2.value.outputJpeg);
      expect(outY420.ok && outY444.ok && outYSof2.ok).toBe(true);
      if (!outY420.ok || !outY444.ok || !outYSof2.ok) return;

      expect(outY420.value.components[0]!.blocks).toEqual(outY444.value.components[0]!.blocks);
      expect(outY420.value.components[0]!.blocks).toEqual(outYSof2.value.components[0]!.blocks);
    });

    it("round-trips GENV v1 AND GENV v2 in Mode 0 (standard) and Mode 1 (keyed) with full openEnvelope verification", async () => {
      const rgba = makeTexturedRgba(192, 160, 2026);
      const coverRes = encodeRgba8ToJpeg(192, 160, rgba, { quality: 92, subsampling: "4:2:0" });
      expect(coverRes.ok).toBe(true);
      if (!coverRes.ok) return;
      const coverJpeg = coverRes.value;

      const insp = inspectJpegCarrier(coverJpeg);
      expect(insp.ok).toBe(true);
      if (!insp.ok) return;
      expect(insp.value.capacityBytes).toBeGreaterThan(validGenvV2.length);
      expect(insp.value.hasStandardStegoHeader).toBe(false);
      expect(insp.value.directPathEligible).toBe(true);

      // Test all 4 combinations: {GENV v1, GENV v2} x {Mode 0 standard, Mode 1 keyed}
      const cases = [
        { label: "v1-mode0", env: validGenvV1, opts: { placement: "standard" as const } },
        { label: "v1-mode1", env: validGenvV1, opts: { placementKey: "mode1-secret-key-v1" } },
        { label: "v2-mode0", env: validGenvV2, opts: { placement: "standard" as const } },
        { label: "v2-mode1", env: validGenvV2, opts: { placementKey: "mode1-secret-key-v2-unicode-🔐" } },
      ];

      for (const tc of cases) {
        const emb = embedEnvelopeInJpeg(coverJpeg, tc.env, tc.opts);
        expect(emb.ok).toBe(true);
        if (!emb.ok) continue;

        expect(emb.value.verifiedRoundTrip).toBe(true);
        expect(emb.value.pathUsed).toBe("direct");
        expect(emb.value.capacityUsedBytes).toBe(tc.env.length);

        const postInsp = inspectJpegCarrier(emb.value.outputJpeg);
        expect(postInsp.ok).toBe(true);
        if (postInsp.ok) {
          expect(postInsp.value.hasStandardStegoHeader).toBe(tc.opts.placement === "standard");
        }

        const ext = extractEnvelopeFromJpeg(emb.value.outputJpeg, tc.opts);
        expect(ext.ok).toBe(true);
        if (!ext.ok) continue;
        expect(ext.value.envelopeBytes).toEqual(tc.env);
        expect(ext.value.bitsPerCoeff).toBe(1);
        expect(ext.value.placement).toBe(tc.opts.placement === "standard" ? "standard" : "keyed");

        const opened = await openEnvelope(ext.value.envelopeBytes, {
          type: "x25519",
          privateKey: keyPair.privateKey,
        });
        expect(opened.ok).toBe(true);
        if (opened.ok) {
          expect(opened.value.authenticated).toBe(true);
        }

        // Wrong key or wrong mode must fail closed
        if (tc.opts.placementKey) {
          const wrongKey = extractEnvelopeFromJpeg(emb.value.outputJpeg, {
            placementKey: "wrong-key-999",
          });
          expect(wrongKey.ok).toBe(false);
          const wrongMode = extractEnvelopeFromJpeg(emb.value.outputJpeg, { placement: "standard" });
          expect(wrongMode.ok).toBe(false);
        } else {
          const wrongMode = extractEnvelopeFromJpeg(emb.value.outputJpeg, {
            placementKey: "some-key",
          });
          expect(wrongMode.ok).toBe(false);
        }
      }
    });

    it("verifies Direct-Path zero re-quantization vs Transcode-Path quality/subsampling/EXIF-orientation", () => {
      const rgba = makeTexturedRgba(128, 96, 8888);
      const coverRes = encodeRgba8ToJpeg(128, 96, rgba, { quality: 87, subsampling: "4:2:0" });
      expect(coverRes.ok).toBe(true);
      if (!coverRes.ok) return;

      const srcDctRes = decodeJpegDct(coverRes.value);
      expect(srcDctRes.ok).toBe(true);
      if (!srcDctRes.ok) return;

      // 1. Direct Path: ZERO re-quantization!
      const directRes = embedEnvelopeInJpeg(coverRes.value, validGenvV1);
      expect(directRes.ok).toBe(true);
      if (!directRes.ok) return;
      expect(directRes.value.pathUsed).toBe("direct");

      const directOutDct = decodeJpegDct(directRes.value.outputJpeg);
      expect(directOutDct.ok).toBe(true);
      if (!directOutDct.ok) return;

      // Exact original DQT tables preserved byte-for-byte!
      expect(directOutDct.value.quantTables[0]!.values).toEqual(srcDctRes.value.quantTables[0]!.values);
      expect(directOutDct.value.quantTables[1]!.values).toEqual(srcDctRes.value.quantTables[1]!.values);
      // Cb and Cr blocks 100% untouched!
      expect(directOutDct.value.components[1]!.blocks).toEqual(srcDctRes.value.components[1]!.blocks);
      expect(directOutDct.value.components[2]!.blocks).toEqual(srcDctRes.value.components[2]!.blocks);
      // Y DC and ineligible Y AC untouched; eligible Y AC changed by at most +/-1 with same sign!
      const srcY = srcDctRes.value.components[0]!.blocks;
      const outY = directOutDct.value.components[0]!.blocks;
      let diffCount = 0;
      for (let b = 0; b < srcY.length / 64; b++) {
        const base = b * 64;
        expect(outY[base]).toBe(srcY[base]); // DC untouched
        for (let k = 1; k < 64; k++) {
          const s = srcY[base + k]!;
          const o = outY[base + k]!;
          if (!isEligibleJpegAcCoeff(s)) {
            expect(o).toBe(s);
          } else {
            expect(Math.sign(o)).toBe(Math.sign(s));
            expect(Math.abs(o - s)).toBeLessThanOrEqual(1);
            if (o !== s) diffCount++;
          }
        }
      }
      expect(diffCount).toBe(directRes.value.modifiedCoeffs);

      // 2. Transcode Path via quality/subsampling override
      const transRes = embedEnvelopeInJpeg(coverRes.value, validGenvV1, {
        jpegQuality: 95,
        jpegSubsampling: "4:4:4",
      });
      expect(transRes.ok).toBe(true);
      if (!transRes.ok) return;
      expect(transRes.value.pathUsed).toBe("transcode");
      const transDct = decodeJpegDct(transRes.value.outputJpeg);
      expect(transDct.ok).toBe(true);
      if (transDct.ok) {
        expect(transDct.value.subsampling).toBe("4:4:4");
        expect(transDct.value.quantTables[0]!.values).toEqual(buildQuantTableZigzag(false, 95));
      }

      // 3. Transcode Path via EXIF Orientation = 6 (rotates 128x96 -> 96x128 and strips APP1 by default)
      const orientedJpeg = injectSegmentAfterSoi(coverRes.value, 0xe1, buildRawExifWithOrientation(6));
      const orientEmb = embedEnvelopeInJpeg(orientedJpeg, validGenvV1);
      expect(orientEmb.ok).toBe(true);
      if (!orientEmb.ok) return;
      expect(orientEmb.value.pathUsed).toBe("transcode");
      expect(orientEmb.value.width).toBe(96);
      expect(orientEmb.value.height).toBe(128);
      const orientDec = decodeJpegDct(orientEmb.value.outputJpeg);
      expect(orientDec.ok).toBe(true);
      if (orientDec.ok) {
        expect(orientDec.value.parsedExif).toBeUndefined(); // default strip-all!
      }

      // With applyExifOrientation: false -> stays on Direct Path!
      const noOrientEmb = embedEnvelopeInJpeg(orientedJpeg, validGenvV1, {
        applyExifOrientation: false,
      });
      expect(noOrientEmb.ok).toBe(true);
      if (noOrientEmb.ok) {
        expect(noOrientEmb.value.pathUsed).toBe("direct");
        expect(noOrientEmb.value.width).toBe(128);
        expect(noOrientEmb.value.height).toBe(96);
      }

      // 4. Direct RGBA8 -> JPEG embedding with optional EXIF preservation
      const exif = buildExifTiff(
        { make: "Nikon", software: "GE Test", xResolution: 240, yResolution: 240, resolutionUnit: 2 },
        { outputWidth: 128, outputHeight: 96 },
      );
      expect(exif.ok).toBe(true);
      if (!exif.ok) return;
      const fromRgba = embedEnvelopeInRgba8ToJpeg(128, 96, rgba, validGenvV1, {
        jpegQuality: 92,
        jpegSubsampling: "4:2:0",
        exifApp1Bytes: exif.value,
      });
      expect(fromRgba.ok).toBe(true);
      if (!fromRgba.ok) return;
      expect(fromRgba.value.pathUsed).toBe("transcode");
      const fromRgbaDec = decodeJpegDct(fromRgba.value.outputJpeg);
      expect(fromRgbaDec.ok).toBe(true);
      if (fromRgbaDec.ok) {
        expect(fromRgbaDec.value.exifOrientation).toBe(1);
        expect(fromRgbaDec.value.jfifDensity).toEqual({ units: 1, xDensity: 240, yDensity: 240 });
        expect(fromRgbaDec.value.metadataFields.some((f) => f.key === "EXIF:Make" && f.value === "Nikon")).toBe(true);
      }
      const extFromRgba = extractEnvelopeFromJpeg(fromRgba.value.outputJpeg);
      expect(extFromRgba.ok).toBe(true);
      if (extFromRgba.ok) {
        expect(extFromRgba.value.envelopeBytes).toEqual(validGenvV1);
      }
    });

    it("enforces encrypt-first gate, INVALID_KEY on empty placementKey, CAPACITY_EXCEEDED, and 10-step extraction errors", () => {
      const rgba = makeTexturedRgba(128, 96, 1234);
      const cover = encodeRgba8ToJpeg(128, 96, rgba, { quality: 92 });
      expect(cover.ok).toBe(true);
      if (!cover.ok) return;

      // Encrypt-first gate: plaintext rejected!
      const ptRes = embedEnvelopeInJpeg(
        cover.value,
        new TextEncoder().encode("This is plaintext and definitely not a valid GENV envelope!".repeat(5)),
      );
      expect(ptRes.ok).toBe(false);
      if (!ptRes.ok) expect(ptRes.error.code).toBe("MALFORMED_ENVELOPE");

      // Empty placementKey -> INVALID_KEY on both embed and extract!
      const emptyKeyEmbed = embedEnvelopeInJpeg(cover.value, validGenvV1, { placementKey: "" });
      expect(emptyKeyEmbed.ok).toBe(false);
      if (!emptyKeyEmbed.ok) expect(emptyKeyEmbed.error.code).toBe("INVALID_KEY");

      const emptyKeyExtract = extractEnvelopeFromJpeg(cover.value, { placementKey: "" });
      expect(emptyKeyExtract.ok).toBe(false);
      if (!emptyKeyExtract.ok) expect(emptyKeyExtract.error.code).toBe("INVALID_KEY");

      // Overlong placementKey (> 1024 B) -> INVALID_KEY
      const longKey = "a".repeat(1025);
      const longKeyRes = extractEnvelopeFromJpeg(cover.value, { placementKey: longKey });
      expect(longKeyRes.ok).toBe(false);
      if (!longKeyRes.ok) expect(longKeyRes.error.code).toBe("INVALID_KEY");

      // Capacity exceeded on tiny 16x16 JPEG
      const tiny = encodeRgba8ToJpeg(16, 16, makeTexturedRgba(16, 16, 1));
      expect(tiny.ok).toBe(true);
      if (tiny.ok) {
        const capErr = embedEnvelopeInJpeg(tiny.value, validGenvV1);
        expect(capErr.ok).toBe(false);
        if (!capErr.ok) expect(capErr.error.code).toBe("CAPACITY_EXCEEDED");
      }

      // Helper to craft a JPEG with raw custom GEJ1 header + body bits in Mode 0
      const craftRawGej1Jpeg = (headerBytes: Uint8Array, bodyBytes: Uint8Array): Uint8Array => {
        const dctRes = decodeJpegDct(cover.value);
        if (!dctRes.ok) throw new Error("decode failed");
        const yBlocks = dctRes.value.components[0]!.blocks;
        const payload = concatBytes(headerBytes, bodyBytes);
        let bitIdx = 0;
        const totalBits = payload.length * 8;
        for (let b = 0; b < yBlocks.length / 64 && bitIdx < totalBits; b++) {
          const base = b * 64;
          for (let k = 1; k < 64 && bitIdx < totalBits; k++) {
            const c = yBlocks[base + k]!;
            if (!isEligibleJpegAcCoeff(c)) continue;
            const byteVal = payload[bitIdx >>> 3]!;
            const bit = ((byteVal >>> (7 - (bitIdx & 7))) & 1) as 0 | 1;
            yBlocks[base + k] = embedBitInJpegCoeff(c, bit);
            bitIdx++;
          }
        }
        const out = encodeDctToBaselineJpeg(dctRes.value);
        if (!out.ok) throw new Error("encode failed");
        return out.value;
      };

      const makeHeader = (flags: number, len: number, corruptCrc = false): Uint8Array => {
        const h = new Uint8Array(12);
        h.set(GEJ1_MAGIC, 0);
        h[4] = flags;
        h[5] = (len >>> 24) & 0xff;
        h[6] = (len >>> 16) & 0xff;
        h[7] = (len >>> 8) & 0xff;
        h[8] = len & 0xff;
        let c = crc24(h, 0, 9);
        if (corruptCrc) c ^= 1;
        h[9] = (c >>> 16) & 0xff;
        h[10] = (c >>> 8) & 0xff;
        h[11] = c & 0xff;
        return h;
      };

      // Step 5: Corrupted CRC24 -> CARRIER_CORRUPTED
      const badCrc = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x01, 200, true), new Uint8Array(0)));
      expect(badCrc.ok).toBe(false);
      if (!badCrc.ok) {
        expect(badCrc.error.code).toBe("MALFORMED_CARRIER");
        expect(badCrc.error.reason).toBe("CARRIER_CORRUPTED");
      }

      // Step 6: Bad flags reserved bit (0x09) -> UNSUPPORTED_VERSION
      const badFlags = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x09, 200), new Uint8Array(0)));
      expect(badFlags.ok).toBe(false);
      if (!badFlags.ok) {
        expect(badFlags.error.code).toBe("UNSUPPORTED_VERSION");
        expect(badFlags.error.reason).toBe("UNSUPPORTED_STEGO_FLAGS");
      }

      // Step 6: Bad bits/coeff (0x02 instead of 0x01) -> UNSUPPORTED_VERSION
      const badDepth = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x02, 200), new Uint8Array(0)));
      expect(badDepth.ok).toBe(false);
      if (!badDepth.ok) expect(badDepth.error.code).toBe("UNSUPPORTED_VERSION");

      // Step 7: Placement mode mismatch (header flags=0x05 keyed, extracted sequentially) -> PLACEMENT_MODE_MISMATCH
      const modeMismatch = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x05, 200), new Uint8Array(0)));
      expect(modeMismatch.ok).toBe(false);
      if (!modeMismatch.ok) {
        expect(modeMismatch.error.code).toBe("MALFORMED_CARRIER");
        expect(modeMismatch.error.reason).toBe("PLACEMENT_MODE_MISMATCH");
      }

      // Step 8: Payload length < MIN_GENV_V1_BYTES (181) -> CARRIER_CORRUPTED
      const tooShortLen = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x01, 181), new Uint8Array(0)));
      expect(tooShortLen.ok).toBe(false);
      if (!tooShortLen.ok) {
        expect(tooShortLen.error.code).toBe("MALFORMED_CARRIER");
        expect(tooShortLen.error.reason).toBe("CARRIER_CORRUPTED");
      }

      // Step 10: Valid GEJ1 header wrapping non-GENV garbage -> MALFORMED_ENVELOPE
      const garbageBody = new Uint8Array(200).fill(0x41);
      const badEnv = extractEnvelopeFromJpeg(craftRawGej1Jpeg(makeHeader(0x01, 200), garbageBody));
      expect(badEnv.ok).toBe(false);
      if (!badEnv.ok) expect(badEnv.error.code).toBe("MALFORMED_ENVELOPE");
    });
  });

  // -------------------------------------------------------------------------
  // 5. Phase 9–10 & Phase 16 Security/Bug Hardening Regressions
  // -------------------------------------------------------------------------
  describe("Hardening regressions (RT-13, RT-06, BUG-04)", () => {
    it("RT-13 (JPEG): records sensitive warning fields for duplicate APP1 Exif and duplicate COM segments", () => {
      const baseRes = encodeRgba8ToJpeg(32, 24, makeTexturedRgba(32, 24, 1313), { quality: 90 });
      expect(baseRes.ok).toBe(true);
      if (!baseRes.ok) return;

      const exif1Res = buildExifTiff({ make: "Canon" }, { outputWidth: 32, outputHeight: 24 });
      const exif2Res = buildExifTiff({ make: "HiddenCamera", artist: "Secret" }, { outputWidth: 32, outputHeight: 24 });
      expect(exif1Res.ok && exif2Res.ok).toBe(true);
      if (!exif1Res.ok || !exif2Res.ok) return;
      const app1A = wrapExifApp1(exif1Res.value);
      const app1B = wrapExifApp1(exif2Res.value);
      expect(app1A.ok && app1B.ok).toBe(true);
      if (!app1A.ok || !app1B.ok) return;

      const enc = new TextEncoder();

      // Single APP1 + single COM: NO duplicate warnings emitted
      const single = concatBytes(
        baseRes.value.subarray(0, 2),
        makeSegment(0xe1, app1A.value),
        makeSegment(0xfe, enc.encode("First comment")),
        baseRes.value.subarray(2),
      );
      const decSingle = decodeJpegDct(single);
      expect(decSingle.ok).toBe(true);
      if (!decSingle.ok) return;
      expect(decSingle.value.metadataFields.some((f) => f.key === "JPEG:AdditionalAPP1Exif")).toBe(false);
      expect(decSingle.value.metadataFields.some((f) => f.key === "JPEG:AdditionalCOM")).toBe(false);
      expect(decSingle.value.metadataFields.find((f) => f.key === "JPEG:COM")?.value).toBe("First comment");

      // Duplicate APP1 Exif + duplicate COM: sensitive warnings MUST be surfaced
      const duplicated = concatBytes(
        baseRes.value.subarray(0, 2),
        makeSegment(0xe1, app1A.value),
        makeSegment(0xe1, app1B.value),
        makeSegment(0xfe, enc.encode("Primary comment")),
        makeSegment(0xfe, enc.encode("Hidden secondary comment")),
        baseRes.value.subarray(2),
      );
      const decDup = decodeJpegDct(duplicated);
      expect(decDup.ok).toBe(true);
      if (!decDup.ok) return;

      const extraExif = decDup.value.metadataFields.find((f) => f.key === "JPEG:AdditionalAPP1Exif");
      expect(extraExif).toBeDefined();
      expect(extraExif?.sensitive).toBe(true);
      expect(extraExif?.value).toContain("1 additional APP1 Exif");

      const extraCom = decDup.value.metadataFields.find((f) => f.key === "JPEG:AdditionalCOM");
      expect(extraCom).toBeDefined();
      expect(extraCom?.sensitive).toBe(true);
      expect(extraCom?.value).toContain("1 additional JPEG COM");
    });

    it("RT-06: streaming MCU FDCT matches full-plane reference bit-for-bit across odd/aligned dimensions and avoids large Float64 allocations", () => {
      const refQuantizePlane = (
        plane: Float64Array,
        planeWidth: number,
        blocksW: number,
        blocksH: number,
        quantZigzag: Uint16Array,
      ): Int16Array => {
        const blocks = new Int16Array(blocksW * blocksH * 64);
        const blockSamples = new Float64Array(64);
        const dctBuf = new Float64Array(64);
        const scratchBuf = new Float64Array(64);
        for (let by = 0; by < blocksH; by++) {
          for (let bx = 0; bx < blocksW; bx++) {
            for (let py = 0; py < 8; py++) {
              const srcRow = (by * 8 + py) * planeWidth + bx * 8;
              const dstRow = py * 8;
              for (let px = 0; px < 8; px++) {
                blockSamples[dstRow + px] = plane[srcRow + px]!;
              }
            }
            fdctQuantizeBlockToZigzag(
              blockSamples,
              quantZigzag,
              blocks,
              (by * blocksW + bx) * 64,
              dctBuf,
              scratchBuf,
            );
          }
        }
        return blocks;
      };

      const dims: ReadonlyArray<readonly [number, number]> = [
        [1, 1],
        [7, 5],
        [15, 17],
        [16, 16],
        [37, 29],
        [48, 32],
      ];
      for (const [w, h] of dims) {
        const rgba = makeTexturedRgba(w, h, w * 97 + h);
        for (const subsampling of ["4:2:0", "4:4:4"] as const) {
          for (const quality of [50, 92, 100] as const) {
            const streamed = encodeRgba8ToDct(w, h, rgba, { quality, subsampling });
            expect(streamed.ok).toBe(true);
            if (!streamed.ok) continue;

            const planes = rgba8ToYCbCrPlanes(w, h, rgba, subsampling)!;
            const lumaQt = buildQuantTableZigzag(false, quality);
            const chromaQt = buildQuantTableZigzag(true, quality);
            const refY = refQuantizePlane(planes.yPlane, planes.yWidth, planes.yWidth >>> 3, planes.yHeight >>> 3, lumaQt);
            const refCb = refQuantizePlane(planes.cbPlane, planes.chromaWidth, planes.chromaWidth >>> 3, planes.chromaHeight >>> 3, chromaQt);
            const refCr = refQuantizePlane(planes.crPlane, planes.chromaWidth, planes.chromaWidth >>> 3, planes.chromaHeight >>> 3, chromaQt);

            expect(streamed.value.components[0]!.blocks).toEqual(refY);
            expect(streamed.value.components[1]!.blocks).toEqual(refCb);
            expect(streamed.value.components[2]!.blocks).toEqual(refCr);
          }
        }
      }

      // Memory-hygiene check: monitor Float64Array allocations during 512x512 4:4:4 encodeRgba8ToDct
      // (old full-plane implementation allocated three 262,144-element Float64Arrays = 6 MiB;
      // streaming implementation MUST NEVER allocate any Float64Array larger than 64 elements!).
      const largeW = 512;
      const largeH = 512;
      const largeRgba = makeTexturedRgba(largeW, largeH, 60606);
      const OrigFloat64Array = globalThis.Float64Array;
      let maxFloat64AllocElements = 0;
      const TrackedFloat64Array = new Proxy(OrigFloat64Array, {
        construct(target, args, newTarget) {
          const inst = Reflect.construct(target, args, newTarget) as Float64Array;
          if (inst.length > maxFloat64AllocElements) {
            maxFloat64AllocElements = inst.length;
          }
          return inst;
        },
      });
      globalThis.Float64Array = TrackedFloat64Array;
      try {
        const res444 = encodeRgba8ToDct(largeW, largeH, largeRgba, { quality: 92, subsampling: "4:4:4" });
        expect(res444.ok).toBe(true);
        const res420 = encodeRgba8ToDct(largeW, largeH, largeRgba, { quality: 92, subsampling: "4:2:0" });
        expect(res420.ok).toBe(true);
      } finally {
        globalThis.Float64Array = OrigFloat64Array;
      }
      expect(maxFloat64AllocElements).toBeLessThanOrEqual(64);
    });

    it("BUG-04: Adobe APP14 transform=1 with ['R','G','B'] component IDs round-trips via Direct Path as canonical JFIF ycbcr", () => {
      const w = 128;
      const h = 96;
      const rgba = makeTexturedRgba(w, h, 40404);
      const baseRes = encodeRgba8ToJpeg(w, h, rgba, { quality: 92, subsampling: "4:2:0" });
      expect(baseRes.ok).toBe(true);
      if (!baseRes.ok) return;

      // Patch SOF0 and SOS component IDs [1, 2, 3] -> ['R','G','B'] (0x52, 0x47, 0x42)
      const patched = new Uint8Array(baseRes.value);
      let patchedSof = false;
      let patchedSos = false;
      let pos = 2;
      while (pos + 4 <= patched.length) {
        if (patched[pos] !== 0xff) break;
        const marker = patched[pos + 1]!;
        if (marker === 0xd9) break;
        const segLen = (patched[pos + 2]! << 8) | patched[pos + 3]!;
        const segStart = pos + 4;
        if (marker === 0xc0) {
          // SOF0: precision(1) + height(2) + width(2) + numComp(1) + 3 * [id, hv, qt]
          patched[segStart + 6] = 0x52; // 'R'
          patched[segStart + 9] = 0x47; // 'G'
          patched[segStart + 12] = 0x42; // 'B'
          patchedSof = true;
        } else if (marker === 0xda) {
          // SOS: ns(1) + 3 * [cs, tdTa]
          patched[segStart + 1] = 0x52; // 'R'
          patched[segStart + 3] = 0x47; // 'G'
          patched[segStart + 5] = 0x42; // 'B'
          patchedSos = true;
          break;
        }
        pos += 2 + segLen;
      }
      expect(patchedSof).toBe(true);
      expect(patchedSos).toBe(true);

      // Inject Adobe APP14 with transform = 1 (YCbCr)
      const adobeYcbcrPayload = new Uint8Array([
        0x41, 0x64, 0x6f, 0x62, 0x65, // "Adobe"
        0x00, 0x64, // version 100
        0x00, 0x00, // flags0
        0x00, 0x00, // flags1
        0x01, // transform = 1 (YCbCr!)
      ]);
      const adobeYcbcrJpeg = injectSegmentAfterSoi(patched, 0xee, adobeYcbcrPayload);

      // Confirm source parses as ycbcr with ['R','G','B'] component IDs and Direct Path eligible
      const srcDec = decodeJpegDct(adobeYcbcrJpeg);
      expect(srcDec.ok).toBe(true);
      if (!srcDec.ok) return;
      expect(srcDec.value.adobeTransform).toBe(1);
      expect(srcDec.value.colorSpace).toBe("ycbcr");
      expect(srcDec.value.components.map((c) => c.id)).toEqual([0x52, 0x47, 0x42]);
      expect(isDirectJpegPathEligible(srcDec.value)).toBe(true);

      // 1. Direct encodeDctToBaselineJpeg canonicalizes component IDs to [1, 2, 3]
      const reEncoded = encodeDctToBaselineJpeg(srcDec.value);
      expect(reEncoded.ok).toBe(true);
      if (!reEncoded.ok) return;
      const reDec = decodeJpegDct(reEncoded.value);
      expect(reDec.ok).toBe(true);
      if (!reDec.ok) return;
      expect(reDec.value.adobeTransform).toBeUndefined();
      expect(reDec.value.colorSpace).toBe("ycbcr");
      expect(reDec.value.components.map((c) => c.id)).toEqual([1, 2, 3]);

      // 2. Direct-path embedEnvelopeInJpeg round-trips cleanly as ycbcr (never corrupted as rgb)
      const emb = embedEnvelopeInJpeg(adobeYcbcrJpeg, validGenvV1);
      expect(emb.ok).toBe(true);
      if (!emb.ok) return;
      expect(emb.value.pathUsed).toBe("direct");
      expect(emb.value.verifiedRoundTrip).toBe(true);

      const outDec = decodeJpegDct(emb.value.outputJpeg);
      expect(outDec.ok).toBe(true);
      if (!outDec.ok) return;
      expect(outDec.value.adobeTransform).toBeUndefined();
      expect(outDec.value.colorSpace).toBe("ycbcr");
      expect(outDec.value.components.map((c) => c.id)).toEqual([1, 2, 3]);

      // Visual sanity: decoded pixels stay faithful to source (YCbCr-as-RGB corruption would crash PSNR < 15 dB)
      const srcPixels = dctToRgba8(srcDec.value);
      const outPixels = dctToRgba8(outDec.value);
      expect(srcPixels.ok && outPixels.ok).toBe(true);
      if (srcPixels.ok && outPixels.ok) {
        expect(computePsnrDb(srcPixels.value.rgba, outPixels.value.rgba)).toBeGreaterThan(35);
      }

      const ext = extractEnvelopeFromJpeg(emb.value.outputJpeg);
      expect(ext.ok).toBe(true);
      if (ext.ok) {
        expect(ext.value.envelopeBytes).toEqual(validGenvV1);
      }
    });

    it("HIGH F1 (SOF0/SOF1): rejects sequential JPEGs missing scans for declared frame components", () => {
      const q1 = new Uint8Array(65);
      q1.fill(2);
      q1[0] = 0;

      // Minimal DC table (code '0' -> cat 0) and AC table (code '0' -> EOB 0x00)
      const dcDht = new Uint8Array(1 + 16 + 1);
      dcDht[0] = 0x00;
      dcDht[1] = 1; // 1 code of length 1
      dcDht[17] = 0x00;
      const acDht = new Uint8Array(1 + 16 + 1);
      acDht[0] = 0x10;
      acDht[1] = 1;
      acDht[17] = 0x00;

      // 3-component 8x8 frame declaring components 1, 2, 3, but SOS only scans component 1
      for (const sofMarker of [0xc0, 0xc1] as const) {
        const sofPayload = new Uint8Array([
          8, // precision
          0, 8, // height = 8
          0, 8, // width = 8
          3, // 3 components
          1, 0x11, 0,
          2, 0x11, 0,
          3, 0x11, 0,
        ]);
        const sosPayload = new Uint8Array([
          1, // only 1 component scanned
          1, 0x00, // component 1, dc=0, ac=0
          0, 63, 0, // ss=0, se=63, ah/al=0
        ]);
        const missingCompJpeg = concatBytes(
          new Uint8Array([0xff, 0xd8]),
          makeSegment(0xdb, q1),
          makeSegment(sofMarker, sofPayload),
          makeSegment(0xc4, dcDht),
          makeSegment(0xc4, acDht),
          makeSegment(0xda, sosPayload),
          new Uint8Array([0x00]), // 1 block: DC=0, AC=EOB
          new Uint8Array([0xff, 0xd9]),
        );

        const dec = decodeJpegDct(missingCompJpeg);
        expect(dec.ok).toBe(false);
        if (!dec.ok) {
          expect(dec.error.code).toBe("MALFORMED_CARRIER");
          expect(dec.error.reason).toBe("MISSING_COMPONENT_SCAN");
        }
      }
    });

    it("HIGH F1 (SOF2): enforces per-(component, k) bitplane state on progressive refinement scans", () => {
      const q1 = new Uint8Array(65);
      q1.fill(2);
      q1[0] = 0;

      // Minimal DC & AC tables: code '0' -> symbol 0x00 (DC diff 0 / AC EOB)
      const dcDht = new Uint8Array(1 + 16 + 1);
      dcDht[0] = 0x00;
      dcDht[1] = 1;
      dcDht[17] = 0x00;
      const acDht = new Uint8Array(1 + 16 + 1);
      acDht[0] = 0x10;
      acDht[1] = 1;
      acDht[17] = 0x00;

      const sof2Payload = new Uint8Array([8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
      const buildProg = (scans: ReadonlyArray<[number, number, number, number]>): Uint8Array => {
        const parts: Uint8Array[] = [
          new Uint8Array([0xff, 0xd8]),
          makeSegment(0xdb, q1),
          makeSegment(0xc2, sof2Payload),
          makeSegment(0xc4, dcDht),
          makeSegment(0xc4, acDht),
        ];
        for (const [ss, se, ah, al] of scans) {
          parts.push(
            makeSegment(
              0xda,
              new Uint8Array([1, 1, 0x00, ss, se, ((ah & 0x0f) << 4) | (al & 0x0f)]),
            ),
          );
          parts.push(new Uint8Array([0x00]));
        }
        parts.push(new Uint8Array([0xff, 0xd9]));
        return concatBytes(...parts);
      };

      // 1. Refinement without prior ah === 0 scan -> PROGRESSIVE_REFINE_BEFORE_FIRST
      const refineFirst = decodeJpegDct(buildProg([[0, 0, 0, 0], [1, 63, 1, 0]]));
      expect(refineFirst.ok).toBe(false);
      if (!refineFirst.ok) {
        expect(refineFirst.error.code).toBe("MALFORMED_CARRIER");
        expect(refineFirst.error.reason).toBe("PROGRESSIVE_REFINE_BEFORE_FIRST");
      }

      // 2. Skipped bitplane (al=2 followed by ah=1) -> PROGRESSIVE_SKIPPED_BITPLANE
      const skippedPlane = decodeJpegDct(
        buildProg([
          [0, 0, 0, 0],
          [1, 63, 0, 2],
          [1, 63, 1, 0],
        ]),
      );
      expect(skippedPlane.ok).toBe(false);
      if (!skippedPlane.ok) {
        expect(skippedPlane.error.code).toBe("MALFORMED_CARRIER");
        expect(skippedPlane.error.reason).toBe("PROGRESSIVE_SKIPPED_BITPLANE");
      }

      // 3. Overlapping refinement scan (1..30 refined 1->0, then 10..63 tries 1->0 again) -> OVERLAPPING_PROGRESSIVE_SCAN
      const overlappingRefine = decodeJpegDct(
        buildProg([
          [0, 0, 0, 0],
          [1, 63, 0, 1],
          [1, 30, 1, 0],
          [10, 63, 1, 0],
        ]),
      );
      expect(overlappingRefine.ok).toBe(false);
      if (!overlappingRefine.ok) {
        expect(overlappingRefine.error.code).toBe("MALFORMED_CARRIER");
        expect(overlappingRefine.error.reason).toBe("OVERLAPPING_PROGRESSIVE_SCAN");
      }

      // 4. Valid monotonic refinement chain (0->2, 2->1, 1->0) succeeds cleanly
      const validChain = decodeJpegDct(
        buildProg([
          [0, 0, 0, 0],
          [1, 63, 0, 2],
          [1, 63, 2, 1],
          [1, 63, 1, 0],
        ]),
      );
      expect(validChain.ok).toBe(true);
    });

    it("MEDIUM F8 #3: emits sensitive metadata notices for APP0:JFXX, unrecognized APP1, APP3..APP10, and APP15", () => {
      const baseRes = encodeRgba8ToJpeg(32, 24, makeTexturedRgba(32, 24, 8803), { quality: 90 });
      expect(baseRes.ok).toBe(true);
      if (!baseRes.ok) return;

      const enc = new TextEncoder();
      const jfxxPayload = concatBytes(enc.encode("JFXX\0"), new Uint8Array([0x10, 0x01, 0x02]));
      const unknownApp1Payload = enc.encode("VendorPrivateMeta\0secret");
      const crafted = concatBytes(
        baseRes.value.subarray(0, 2),
        makeSegment(0xe0, jfxxPayload),
        makeSegment(0xe1, unknownApp1Payload),
        makeSegment(0xe3, new Uint8Array([1, 2, 3])), // APP3
        makeSegment(0xe7, new Uint8Array([4, 5, 6])), // APP7
        makeSegment(0xea, new Uint8Array([7, 8, 9])), // APP10
        makeSegment(0xef, new Uint8Array([10, 11, 12])), // APP15
        baseRes.value.subarray(2),
      );

      const dec = decodeJpegDct(crafted);
      expect(dec.ok).toBe(true);
      if (!dec.ok) return;

      const expectedKeys = [
        "JPEG:APP0:JFXX",
        "JPEG:APP1",
        "JPEG:APP3",
        "JPEG:APP7",
        "JPEG:APP10",
        "JPEG:APP15",
      ];
      for (const key of expectedKeys) {
        const field = dec.value.metadataFields.find((f) => f.key === key);
        expect(field, `expected metadata field ${key}`).toBeDefined();
        expect(field?.sensitive).toBe(true);
      }
    });

    it("MEDIUM F10: tolerantExif handles real-world >4-IFD EXIF JPEGs while strict default rejects and direct path is conservatively disabled", () => {
      const baseRes = encodeRgba8ToJpeg(96, 64, makeTexturedRgba(96, 64, 10101), { quality: 92 });
      expect(baseRes.ok).toBe(true);
      if (!baseRes.ok) return;

      // Build synthetic 5-IFD little-endian TIFF (exceeds EXIF_MAX_IFDS = 4):
      // Header (8B) + 5 empty IFDs (each 2B count=0 + 4B nextIfdOffset = 6B -> offsets 8, 14, 20, 26, 32)
      const tiff5Ifds = new Uint8Array(8 + 5 * 6);
      tiff5Ifds.set([0x49, 0x49, 0x2a, 0x00, 8, 0, 0, 0], 0);
      for (let i = 0; i < 4; i++) {
        const off = 8 + i * 6;
        const nextOff = 8 + (i + 1) * 6;
        tiff5Ifds[off + 2] = nextOff & 0xff;
      }
      const app1Payload = concatBytes(new TextEncoder().encode("Exif\0\0"), tiff5Ifds);
      const smartphoneJpeg = injectSegmentAfterSoi(baseRes.value, 0xe1, app1Payload);

      // 1. Strict default (tolerantExif: false) rejects >4 IFDs
      const strictDec = decodeJpegDct(smartphoneJpeg);
      expect(strictDec.ok).toBe(false);
      if (!strictDec.ok) {
        expect(strictDec.error.reason).toBe("EXIF_TOO_MANY_IFDS");
      }

      // 2. tolerantExif: true succeeds, flags hasMalformedExif, emits sensitive notice, and disables direct path
      const tolDec = decodeJpegDct(smartphoneJpeg, { tolerantExif: true });
      expect(tolDec.ok).toBe(true);
      if (!tolDec.ok) return;
      expect(tolDec.value.hasMalformedExif).toBe(true);
      const malField = tolDec.value.metadataFields.find((f) => f.key === "JPEG:MalformedAPP1Exif");
      expect(malField).toBeDefined();
      expect(malField?.sensitive).toBe(true);
      expect(isDirectJpegPathEligible(tolDec.value)).toBe(false);
      expect(isDirectJpegPathEligible(tolDec.value, { applyExifOrientation: false })).toBe(true);

      // 3. strip-all embedEnvelopeInJpeg succeeds cleanly via transcode path and strips malformed EXIF
      const emb = embedEnvelopeInJpeg(smartphoneJpeg, validGenvV1);
      expect(emb.ok).toBe(true);
      if (!emb.ok) return;
      expect(emb.value.pathUsed).toBe("transcode");
      expect(emb.value.verifiedRoundTrip).toBe(true);

      // Output JPEG is strictly valid even under strict EXIF mode
      const outStrict = decodeJpegDct(emb.value.outputJpeg);
      expect(outStrict.ok).toBe(true);

      // 4. extractEnvelopeFromJpeg succeeds even when malformed >4-IFD APP1 is present on a GEJ1 JPEG
      const embeddedWithMalformedExif = injectSegmentAfterSoi(emb.value.outputJpeg, 0xe1, app1Payload);
      const ext = extractEnvelopeFromJpeg(embeddedWithMalformedExif);
      expect(ext.ok).toBe(true);
      if (ext.ok) {
        expect(ext.value.envelopeBytes).toEqual(validGenvV1);
      }

      // 5. inspectJpegCarrier defaults to tolerantExif: true (surfacing sensitive JPEG:MalformedAPP1Exif)
      //    while explicit tolerantExif: false preserves strict rejection
      const inspTol = inspectJpegCarrier(smartphoneJpeg);
      expect(inspTol.ok).toBe(true);
      if (inspTol.ok) {
        expect(inspTol.value.directPathEligible).toBe(false);
        const inspMal = inspTol.value.metadataFields.find((f) => f.key === "JPEG:MalformedAPP1Exif");
        expect(inspMal).toBeDefined();
        expect(inspMal?.sensitive).toBe(true);
      }
      const inspStrict = inspectJpegCarrier(smartphoneJpeg, { tolerantExif: false });
      expect(inspStrict.ok).toBe(false);
      if (!inspStrict.ok) {
        expect(inspStrict.error.reason).toBe("EXIF_TOO_MANY_IFDS");
      }
    });
  });
});
