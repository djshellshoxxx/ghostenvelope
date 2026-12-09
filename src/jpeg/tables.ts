/**
 * ITU-T T.81 JPEG tables, quantization scaling, Kraft-inequality DHT validator,
 * decoder Huffman tables, and frequency-optimal canonical Huffman table builder
 * (ITU-T T.81 Annex K.2, guaranteed <= 16-bit codes with no all-1s codeword).
 *
 * Pure domain module: zero DOM, Canvas, network, storage, or external dependencies.
 */

import { err, ok, type Result } from "../shared/index.js";

export const MIN_JPEG_QUALITY = 50;
export const MAX_JPEG_QUALITY = 100;
export const DEFAULT_JPEG_QUALITY = 92;

/**
 * ITU-T T.81 Figure A.6 zigzag scan order: maps zigzag index `k in [0..63]`
 * to natural row-major 8x8 index `v * 8 + u in [0..63]`.
 */
export const ZIGZAG_TO_NATURAL: Uint8Array = new Uint8Array([
  0, 1, 8, 16, 9, 2, 3, 10,
  17, 24, 32, 25, 18, 11, 4, 5,
  12, 19, 26, 33, 40, 48, 41, 34,
  27, 20, 13, 6, 7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36,
  29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46,
  53, 60, 61, 54, 47, 55, 62, 63,
]);

/**
 * Inverse zigzag table: maps natural row-major 8x8 index `v * 8 + u`
 * to zigzag scan index `k in [0..63]`.
 */
export const NATURAL_TO_ZIGZAG: Uint8Array = (() => {
  const inv = new Uint8Array(64);
  for (let k = 0; k < 64; k++) {
    inv[ZIGZAG_TO_NATURAL[k]!] = k;
  }
  return inv;
})();

/**
 * ITU-T T.81 Table K.1 standard luminance quantization table (natural 8x8 order).
 */
export const ANNEX_K_LUMA_QUANT_NATURAL: Uint8Array = new Uint8Array([
  16, 11, 10, 16, 24, 40, 51, 61,
  12, 12, 14, 19, 26, 58, 60, 55,
  14, 13, 16, 24, 40, 57, 69, 56,
  14, 17, 22, 29, 51, 87, 80, 62,
  18, 22, 37, 56, 68, 109, 103, 77,
  24, 35, 55, 64, 81, 104, 113, 92,
  49, 64, 78, 87, 103, 121, 120, 101,
  72, 92, 95, 98, 112, 100, 103, 99,
]);

/**
 * ITU-T T.81 Table K.2 standard chrominance quantization table (natural 8x8 order).
 */
export const ANNEX_K_CHROMA_QUANT_NATURAL: Uint8Array = new Uint8Array([
  17, 18, 24, 47, 99, 99, 99, 99,
  18, 21, 26, 66, 99, 99, 99, 99,
  24, 26, 56, 99, 99, 99, 99, 99,
  47, 66, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
]);

/**
 * Validate a JPEG quality parameter in `[50..100]`.
 */
export function validateJpegQuality(quality: unknown): Result<number> {
  if (
    typeof quality !== "number" ||
    !Number.isFinite(quality) ||
    !Number.isInteger(quality) ||
    quality < MIN_JPEG_QUALITY ||
    quality > MAX_JPEG_QUALITY
  ) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_JPEG_QUALITY",
      "JPEG quality must be an integer between 50 and 100.",
    );
  }
  return ok(quality);
}

/**
 * Scale an ITU-T T.81 Annex K quantization table (natural 8x8 order) using standard
 * IJG quality scaling for `quality in [50..100]`, returning 64 8-bit values (`1..255`)
 * in **zigzag scan order** (matching DQT and DCT block layout).
 */
export function buildQuantTableZigzag(isChroma: boolean, quality: number): Uint16Array {
  const q = Math.max(1, Math.min(100, Math.round(quality)));
  const scale = q < 50 ? Math.floor(5000 / q) : 200 - q * 2;
  const base = isChroma ? ANNEX_K_CHROMA_QUANT_NATURAL : ANNEX_K_LUMA_QUANT_NATURAL;
  const out = new Uint16Array(64);
  for (let k = 0; k < 64; k++) {
    const natIdx = ZIGZAG_TO_NATURAL[k]!;
    const raw = Math.floor((base[natIdx]! * scale + 50) / 100);
    out[k] = raw < 1 ? 1 : raw > 255 ? 255 : raw;
  }
  return out;
}

/**
 * Compute JPEG magnitude category `SSSS` (`bitLength(|v|)`) for an integer `v`.
 * `0 => 0`, `+-1 => 1`, `+-2..+-3 => 2`, ..., `+-512..+-1023 => 10`, `+-1024..+-2047 => 11`.
 */
export function bitCategory(v: number): number {
  const abs = v < 0 ? -v : v;
  return abs === 0 ? 0 : 32 - Math.clz32(abs);
}

/**
 * ITU-T T.81 Figure F.12 `EXTEND`: sign-extend an unsigned `t`-bit additional-bits value `v`.
 */
export function extendSign(v: number, t: number): number {
  const threshold = 1 << (t - 1);
  return v < threshold ? v + ((-1 << t) + 1) : v;
}

/**
 * Inverse of `extendSign`: map a non-zero signed integer `v` of category `t` to its
 * unsigned `t`-bit representation for JPEG entropy coding.
 */
export function encodeAdditionalBits(v: number, t: number): number {
  return v < 0 ? v + (1 << t) - 1 : v;
}

export const HUFFMAN_FAST_BITS = 8;
export const HUFFMAN_FAST_SIZE = 1 << HUFFMAN_FAST_BITS;

export interface HuffmanDecodeTable {
  readonly bits: Uint8Array;
  readonly values: Uint8Array;
  /** Minimum canonical code of length `len` (`1..16`). */
  readonly minCode: Int32Array;
  /** Maximum canonical code of length `len` (`1..16`), or `-1` if no codes of length `len`. */
  readonly maxCode: Int32Array;
  /** Starting index into `values` for codes of length `len` (`1..16`). */
  readonly valPtr: Int32Array;
  /**
   * 8-bit fast lookup table: entry is `(symbol << 8) | length` for codes of length `<= 8`,
   * or `-1` if the code is longer than 8 bits (or invalid).
   */
  readonly fastLookup: Int32Array;
}

export interface HuffmanEncodeTable {
  /** 16-byte DHT `BITS` array: `bits[len - 1]` = number of codes of length `len` (`1..16`). */
  readonly bits: Uint8Array;
  /** `HUFFVAL` symbol array ordered by ascending code length. */
  readonly values: Uint8Array;
  /** Canonical code indexed by symbol (`0..255`). */
  readonly codes: Uint16Array;
  /** Code bit length (`0` if symbol absent, else `1..16`) indexed by symbol (`0..255`). */
  readonly lengths: Uint8Array;
}

/**
 * Strictly validate a DHT Huffman table's length counts (`BITS[1..16]`) and symbol list
 * (`HUFFVAL`) against the Kraft inequality (`sum_{k=1..16} L[k] * 2^(16-k) <= 65536`)
 * and symbol count bounds (`totalSymbols <= 256`).
 */
export function validateHuffmanCounts(
  bits: Uint8Array,
  values: Uint8Array,
): Result<{ readonly totalSymbols: number; readonly kraftSum: number }> {
  if (bits.length !== 16) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DHT_BITS",
      "JPEG DHT length counts array must have exactly 16 entries.",
    );
  }
  let totalSymbols = 0;
  let kraftSum = 0;
  for (let i = 0; i < 16; i++) {
    const count = bits[i]!;
    totalSymbols += count;
    kraftSum += count * (1 << (15 - i));
  }
  if (totalSymbols > 256) {
    return err(
      "MALFORMED_CARRIER",
      "DHT_TOO_MANY_SYMBOLS",
      "JPEG DHT symbol count exceeds 256.",
    );
  }
  if (values.length !== totalSymbols) {
    return err(
      "MALFORMED_CARRIER",
      "DHT_SYMBOL_LENGTH_MISMATCH",
      "JPEG DHT symbol payload length does not match BITS sum.",
    );
  }
  if (kraftSum > 65_536) {
    return err(
      "MALFORMED_CARRIER",
      "DHT_KRAFT_VIOLATION",
      "JPEG DHT table violates the Kraft inequality (oversubscribed Huffman tree).",
    );
  }
  return ok({ totalSymbols, kraftSum });
}

/**
 * Validate and construct a canonical ITU-T T.81 Annex C Huffman decoding table
 * with an 8-bit fast lookup table.
 */
export function buildHuffmanDecodeTable(
  bits: Uint8Array,
  values: Uint8Array,
): Result<HuffmanDecodeTable> {
  const valid = validateHuffmanCounts(bits, values);
  if (!valid.ok) return valid;

  const bitsCopy = new Uint8Array(bits);
  const valuesCopy = new Uint8Array(values);
  const minCode = new Int32Array(17);
  const maxCode = new Int32Array(17).fill(-1);
  const valPtr = new Int32Array(17);
  const fastLookup = new Int32Array(HUFFMAN_FAST_SIZE).fill(-1);

  let code = 0;
  let idx = 0;
  for (let len = 1; len <= 16; len++) {
    const count = bitsCopy[len - 1]!;
    valPtr[len] = idx;
    if (count > 0) {
      minCode[len] = code;
      for (let j = 0; j < count; j++) {
        if (len <= HUFFMAN_FAST_BITS) {
          const pad = HUFFMAN_FAST_BITS - len;
          const base = code << pad;
          const span = 1 << pad;
          const sym = valuesCopy[idx + j]!;
          const packed = (sym << 8) | len;
          for (let p = 0; p < span; p++) {
            fastLookup[base + p] = packed;
          }
        }
        code++;
      }
      maxCode[len] = code - 1;
      idx += count;
    }
    code <<= 1;
  }

  return ok({
    bits: bitsCopy,
    values: valuesCopy,
    minCode,
    maxCode,
    valPtr,
    fastLookup,
  });
}

/**
 * Build a frequency-optimal canonical JPEG Huffman encoder table using the exact
 * ITU-T T.81 Annex K.2 algorithm (Figures K.1–K.4) with a reserved pseudo-symbol (256)
 * so that:
 * 1. EVERY symbol `s in 0..255` with `freqs[s] > 0` receives a valid canonical code
 *    of length `1..16`.
 * 2. NO real symbol ever receives an all-1s codeword (`kraftSum <= 65535`).
 * 3. Arbitrary skewed frequency distributions (even Fibonacci-like distributions with
 *    raw tree depth > 32) are length-limited safely to `<= 16` bits.
 */
export function buildCanonicalHuffmanTable(freqs: Uint32Array | Float64Array): HuffmanEncodeTable {
  const workFreq = new Float64Array(257);
  let activeCount = 0;
  for (let i = 0; i < 256; i++) {
    const f = i < freqs.length ? freqs[i]! : 0;
    if (f > 0) {
      workFreq[i] = f;
      activeCount++;
    }
  }

  // Degenerate all-zero frequency table: emit minimal valid 1-symbol DHT (symbol 0 -> bit 0).
  if (activeCount === 0) {
    const bits = new Uint8Array(16);
    bits[0] = 1;
    const values = new Uint8Array([0]);
    const codes = new Uint16Array(256);
    const lengths = new Uint8Array(256);
    codes[0] = 0;
    lengths[0] = 1;
    return { bits, values, codes, lengths };
  }

  // Reserve pseudo-symbol 256 at weight 1 so no real symbol receives the all-1s codeword.
  workFreq[256] = 1;

  const codeSize = new Int32Array(257);
  const others = new Int32Array(257).fill(-1);

  // ITU-T T.81 Figure K.1: iterative Huffman tree merge via linked chains.
  for (;;) {
    let c1 = -1;
    let min1 = Number.POSITIVE_INFINITY;
    for (let i = 0; i < 257; i++) {
      const f = workFreq[i]!;
      if (f > 0 && f <= min1) {
        min1 = f;
        c1 = i;
      }
    }

    let c2 = -1;
    let min2 = Number.POSITIVE_INFINITY;
    for (let i = 0; i < 257; i++) {
      if (i === c1) continue;
      const f = workFreq[i]!;
      if (f > 0 && f <= min2) {
        min2 = f;
        c2 = i;
      }
    }

    if (c2 === -1) {
      break;
    }

    workFreq[c1] = workFreq[c1]! + workFreq[c2]!;
    workFreq[c2] = 0;

    let p = c1;
    codeSize[p] = codeSize[p]! + 1;
    while (others[p]! !== -1) {
      p = others[p]!;
      codeSize[p] = codeSize[p]! + 1;
    }
    others[p] = c2;

    let q = c2;
    codeSize[q] = codeSize[q]! + 1;
    while (others[q]! !== -1) {
      q = others[q]!;
      codeSize[q] = codeSize[q]! + 1;
    }
  }

  // ITU-T T.81 Figure K.2: count symbols at each code length (up to 256 max raw depth).
  const rawBits = new Int32Array(258);
  let maxDepth = 0;
  for (let i = 0; i < 257; i++) {
    const cs = codeSize[i]!;
    if (cs > 0) {
      rawBits[cs] = rawBits[cs]! + 1;
      if (cs > maxDepth) maxDepth = cs;
    }
  }

  // ITU-T T.81 Figure K.3 (`Adjust_BITS`): limit all code lengths to <= 16 while preserving Kraft sum.
  let level = maxDepth;
  while (level > 16) {
    while (rawBits[level]! > 0) {
      let j = level - 2;
      while (j > 0 && rawBits[j]! === 0) {
        j--;
      }
      rawBits[level] = rawBits[level]! - 2;
      rawBits[level - 1] = rawBits[level - 1]! + 1;
      rawBits[j + 1] = rawBits[j + 1]! + 2;
      rawBits[j] = rawBits[j]! - 1;
    }
    level--;
  }

  // Remove the single deepest leaf reserved for pseudo-symbol 256 (eliminating the all-1s code).
  while (level > 0 && rawBits[level]! === 0) {
    level--;
  }
  rawBits[level] = rawBits[level]! - 1;

  const bits = new Uint8Array(16);
  for (let len = 1; len <= 16; len++) {
    bits[len - 1] = rawBits[len]!;
  }

  // ITU-T T.81 Figure K.4 (`Sort_input`): order real symbols (0..255) by ascending original codeSize.
  const values = new Uint8Array(activeCount);
  let vIdx = 0;
  for (let cs = 1; cs <= maxDepth; cs++) {
    for (let sym = 0; sym < 256; sym++) {
      if (codeSize[sym] === cs) {
        values[vIdx++] = sym;
      }
    }
  }

  // Assign canonical Huffman codes and bit lengths.
  const codes = new Uint16Array(256);
  const lengths = new Uint8Array(256);
  let code = 0;
  let symCursor = 0;
  for (let len = 1; len <= 16; len++) {
    const count = bits[len - 1]!;
    for (let j = 0; j < count; j++) {
      const sym = values[symCursor++]!;
      codes[sym] = code;
      lengths[sym] = len;
      code++;
    }
    code <<= 1;
  }

  return { bits, values, codes, lengths };
}

/**
 * Standard ITU-T T.81 Annex K.3 luminance DC Huffman table (useful for reference & tests).
 */
export const ANNEX_K_DC_LUMA_BITS = new Uint8Array([
  0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
]);
export const ANNEX_K_DC_LUMA_VALUES = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
]);

/**
 * Standard ITU-T T.81 Annex K.3 chrominance DC Huffman table.
 */
export const ANNEX_K_DC_CHROMA_BITS = new Uint8Array([
  0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
]);
export const ANNEX_K_DC_CHROMA_VALUES = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
]);

/**
 * Standard ITU-T T.81 Annex K.3 luminance AC Huffman table.
 */
export const ANNEX_K_AC_LUMA_BITS = new Uint8Array([
  0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125,
]);
export const ANNEX_K_AC_LUMA_VALUES = new Uint8Array([
  0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
  0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
  0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08,
  0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
  0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16,
  0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
  0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
  0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
  0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
  0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
  0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
  0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
  0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
  0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
  0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
  0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
  0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4,
  0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
  0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea,
  0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
  0xf9, 0xfa,
]);
