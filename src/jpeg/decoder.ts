/**
 * Bounded pure-TypeScript ITU-T T.81 JPEG decoder.
 *
 * Supported frame types:
 * - SOF0 (Baseline Sequential DCT, 8-bit)
 * - SOF1 (Extended Sequential DCT, 8-bit)
 * - SOF2 (Progressive DCT, 8-bit, bounded <= 32 scans; full DC/AC first & refine + EOBRUN)
 *
 * Fail-closed rejections:
 * - SharedArrayBuffer or non-Uint8Array input -> UNSUPPORTED_FORMAT
 * - Arithmetic (SOF9/10), Lossless (SOF3/7/11/15), Hierarchical (SOF5/6/13/14),
 *   non-8-bit precision, numComponents not in {1, 3} -> UNSUPPORTED_FORMAT
 * - Kraft inequality DHT violations, H*V > 10, truncated/corrupted markers/scans,
 *   DRI/RST mismatch -> MALFORMED_CARRIER
 * - APP_JPEG_LIMITS bounds (24 MiB file/scan, 8192x8192, 16 Mpx, 800k DCT blocks,
 *   256 segments, 32 progressive scans, 64 KiB EXIF) -> RESOURCE_LIMIT
 *
 * Canonical block layout:
 * Quantized DCT blocks are stored per component in strict block raster order
 * `blocks[(by * blocksW + bx) * 64 + k]` (zigzag `k = 0..63`), where for Y
 * `blocksW = ceil(width / 8)` and `blocksH = ceil(height / 8)` identically across
 * 4:2:0, 4:4:4, grayscale, SOF0, SOF1, and SOF2.
 *
 * Pure domain module: zero DOM, Canvas, network, storage, or external dependencies.
 */

import {
  EXIF_APP1_PREFIX,
  parseExifTiff,
  sanitizeMetadataPreview,
  type MetadataField,
  type ParsedExif,
} from "../metadata/index.js";
import {
  APP_JPEG_LIMITS,
  JPEG_SOI_MAGIC,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import { dequantizeIdctBlockFromZigzag } from "./dct.js";
import {
  buildHuffmanDecodeTable,
  extendSign,
  type HuffmanDecodeTable,
} from "./tables.js";

export const DEFAULT_JPEG_CODEC_DURATION_MS = 15_000;
export const MAX_JPEG_CODEC_DURATION_MS = 90_000;

export interface JpegLimits {
  readonly maxFileBytes: number;
  readonly maxWidth: number;
  readonly maxHeight: number;
  readonly maxPixels: number;
  readonly maxTotalDctBlocks: number;
  readonly maxSegments: number;
  readonly maxScanBytes: number;
  readonly maxProgressiveScans: number;
  readonly maxExifBytes: number;
}

export interface JpegDecodeOptions {
  readonly limits?: Partial<JpegLimits>;
  readonly maxDurationMs?: number;
  readonly signal?: AbortSignal;
  /**
   * When `true`, tolerate malformed or complex APP1 EXIF payloads (such as smartphone
   * JPEGs with >4 IFDs) by recording a sensitive `JPEG:MalformedAPP1Exif` notice instead
   * of failing decode. Defaults to `false` (strict fail-closed).
   */
  readonly tolerantExif?: boolean;
}

export interface DecodedJpegQuantTable {
  readonly id: number;
  readonly precision: 8 | 16;
  /** 64 quantization values in zigzag scan order (0..63). */
  readonly values: Uint16Array;
}

export interface DecodedJpegComponent {
  readonly id: number;
  readonly h: 1 | 2;
  readonly v: 1 | 2;
  readonly quantTableId: number;
  /** Image-covering horizontal 8x8 block count (`ceil(ceil(width * h / maxH) / 8)`). */
  readonly blocksW: number;
  /** Image-covering vertical 8x8 block count (`ceil(ceil(height * v / maxV) / 8)`). */
  readonly blocksH: number;
  /** Quantized DCT blocks in strict block raster order `[(by * blocksW + bx) * 64 + k]` (zigzag `k = 0..63`). */
  readonly blocks: Int16Array;
}

export type JpegFrameType = "SOF0" | "SOF1" | "SOF2";
export type JpegColorSpace = "grayscale" | "ycbcr" | "rgb";
export type JpegSubsampling = "grayscale" | "4:4:4" | "4:2:0" | "4:2:2" | "other";

export interface JfifDensityInfo {
  readonly units: number;
  readonly xDensity: number;
  readonly yDensity: number;
}

export interface DecodedJpegDct {
  readonly width: number;
  readonly height: number;
  readonly fileBytes: number;
  readonly frameType: JpegFrameType;
  readonly colorSpace: JpegColorSpace;
  readonly subsampling: JpegSubsampling;
  readonly maxH: 1 | 2;
  readonly maxV: 1 | 2;
  readonly components: readonly DecodedJpegComponent[];
  readonly quantTables: ReadonlyArray<DecodedJpegQuantTable | undefined>;
  readonly allQuantTables8Bit: boolean;
  readonly maxAbsAcCoeff: number;
  readonly allDcDiffsBaselineValid: boolean;
  readonly scanCount: number;
  readonly restartInterval: number;
  readonly adobeTransform?: number;
  readonly jfifDensity?: JfifDensityInfo;
  readonly exifOrientation?: number;
  readonly parsedExif?: ParsedExif;
  readonly hasMalformedExif?: boolean;
  readonly metadataFields: readonly MetadataField[];
}

export interface DecodedJpegRgba8 {
  readonly width: number;
  readonly height: number;
  readonly rgba: Uint8Array;
  readonly dct: DecodedJpegDct;
  readonly exifOrientation?: number;
}

const UNSUPPORTED_SOF_MARKERS = new Set<number>([
  0xc3, // SOF3: Lossless (Huffman)
  0xc5, // SOF5: Differential Sequential (Huffman)
  0xc6, // SOF6: Differential Progressive (Huffman)
  0xc7, // SOF7: Differential Lossless (Huffman)
  0xc9, // SOF9: Extended Sequential (Arithmetic)
  0xca, // SOF10: Progressive (Arithmetic)
  0xcb, // SOF11: Lossless (Arithmetic)
  0xcd, // SOF13: Differential Sequential (Arithmetic)
  0xce, // SOF14: Differential Progressive (Arithmetic)
  0xcf, // SOF15: Differential Lossless (Arithmetic)
]);

const JFIF_PREFIX = [0x4a, 0x46, 0x49, 0x46, 0x00] as const; // "JFIF\0"
const JFXX_PREFIX = [0x4a, 0x46, 0x58, 0x58, 0x00] as const; // "JFXX\0"
const ADOBE_PREFIX = [0x41, 0x64, 0x6f, 0x62, 0x65] as const; // "Adobe"
const XMP_PREFIX = [
  0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x6e, 0x73, 0x2e, 0x61, 0x64, 0x6f, 0x62, 0x65, 0x2e,
  0x63, 0x6f, 0x6d, 0x2f, 0x78, 0x61, 0x70, 0x2f, 0x31, 0x2e, 0x30, 0x2f, 0x00,
] as const; // "http://ns.adobe.com/xap/1.0/\0"
const EXTENDED_XMP_PREFIX = [
  0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x6e, 0x73, 0x2e, 0x61, 0x64, 0x6f, 0x62, 0x65, 0x2e,
  0x63, 0x6f, 0x6d, 0x2f, 0x78, 0x6d, 0x70, 0x2f, 0x65, 0x78, 0x74, 0x65, 0x6e, 0x73, 0x69, 0x6f,
  0x6e, 0x2f, 0x00,
] as const; // "http://ns.adobe.com/xmp/extension/\0"
const ICC_PROFILE_PREFIX = [
  0x49, 0x43, 0x43, 0x5f, 0x50, 0x52, 0x4f, 0x46, 0x49, 0x4c, 0x45, 0x00,
] as const; // "ICC_PROFILE\0"
const MPF_PREFIX = [0x4d, 0x50, 0x46, 0x00] as const; // "MPF\0"
const PHOTOSHOP_PREFIX = [
  0x50, 0x68, 0x6f, 0x74, 0x6f, 0x73, 0x68, 0x6f, 0x70, 0x20, 0x33, 0x2e, 0x30, 0x00,
] as const; // "Photoshop 3.0\0"

const ABORT_CHECK_BLOCK_MASK = 0xff; // Check AbortSignal every 256 blocks/MCUs.

function resolveJpegDurationMs(maxDurationMs?: number): Result<number> {
  if (maxDurationMs === undefined) {
    return ok(DEFAULT_JPEG_CODEC_DURATION_MS);
  }
  if (
    typeof maxDurationMs !== "number" ||
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_JPEG_CODEC_DURATION_MS
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_LIMITS",
      "JPEG maxDurationMs must be a positive integer within bounds.",
    );
  }
  return ok(maxDurationMs);
}

function readU16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset]! << 8) | bytes[offset + 1]!) >>> 0;
}

function hasPrefix(bytes: Uint8Array, offset: number, end: number, prefix: readonly number[]): boolean {
  if (end - offset < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[offset + i] !== prefix[i]) return false;
  }
  return true;
}

export function matchesJpegMagic(bytes: Uint8Array): boolean {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) return false;
  return (
    bytes.length >= JPEG_SOI_MAGIC.length &&
    bytes[0] === JPEG_SOI_MAGIC[0] &&
    bytes[1] === JPEG_SOI_MAGIC[1] &&
    bytes[2] === JPEG_SOI_MAGIC[2]
  );
}

export function resolveJpegLimits(partial?: Partial<JpegLimits>): Result<JpegLimits> {
  if (partial === undefined) {
    return ok(APP_JPEG_LIMITS);
  }
  if (partial === null || typeof partial !== "object") {
    return err("RESOURCE_LIMIT", "INVALID_LIMITS", "JPEG limits must be an object.");
  }

  const clampField = (val: unknown, hardMax: number, name: string): Result<number> => {
    if (val === undefined) return ok(hardMax);
    if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 1) {
      return err("RESOURCE_LIMIT", "INVALID_LIMITS", `JPEG limit '${name}' must be a positive integer.`);
    }
    return ok(Math.min(val, hardMax));
  };

  const maxFileBytes = clampField(partial.maxFileBytes, APP_JPEG_LIMITS.maxFileBytes, "maxFileBytes");
  if (!maxFileBytes.ok) return maxFileBytes;
  const maxWidth = clampField(partial.maxWidth, APP_JPEG_LIMITS.maxWidth, "maxWidth");
  if (!maxWidth.ok) return maxWidth;
  const maxHeight = clampField(partial.maxHeight, APP_JPEG_LIMITS.maxHeight, "maxHeight");
  if (!maxHeight.ok) return maxHeight;
  const maxPixels = clampField(partial.maxPixels, APP_JPEG_LIMITS.maxPixels, "maxPixels");
  if (!maxPixels.ok) return maxPixels;
  const maxTotalDctBlocks = clampField(
    partial.maxTotalDctBlocks,
    APP_JPEG_LIMITS.maxTotalDctBlocks,
    "maxTotalDctBlocks",
  );
  if (!maxTotalDctBlocks.ok) return maxTotalDctBlocks;
  const maxSegments = clampField(partial.maxSegments, APP_JPEG_LIMITS.maxSegments, "maxSegments");
  if (!maxSegments.ok) return maxSegments;
  const maxScanBytes = clampField(partial.maxScanBytes, APP_JPEG_LIMITS.maxScanBytes, "maxScanBytes");
  if (!maxScanBytes.ok) return maxScanBytes;
  const maxProgressiveScans = clampField(
    partial.maxProgressiveScans,
    APP_JPEG_LIMITS.maxProgressiveScans,
    "maxProgressiveScans",
  );
  if (!maxProgressiveScans.ok) return maxProgressiveScans;
  const maxExifBytes = clampField(partial.maxExifBytes, APP_JPEG_LIMITS.maxExifBytes, "maxExifBytes");
  if (!maxExifBytes.ok) return maxExifBytes;

  return ok({
    maxFileBytes: maxFileBytes.value,
    maxWidth: maxWidth.value,
    maxHeight: maxHeight.value,
    maxPixels: maxPixels.value,
    maxTotalDctBlocks: maxTotalDctBlocks.value,
    maxSegments: maxSegments.value,
    maxScanBytes: maxScanBytes.value,
    maxProgressiveScans: maxProgressiveScans.value,
    maxExifBytes: maxExifBytes.value,
  });
}

// BitReader error codes (negative sentinel returns avoid per-symbol Result object allocation)
const BR_ERR_LIMIT = -1;
const BR_ERR_TRUNCATED = -2;
const BR_ERR_HUFFMAN = -3;
const BR_ERR_STUFFING = -4;

/**
 * Bounded JPEG entropy-coded bitstream reader with exact 0xFF00 unescaping,
 * marker lookahead isolation, and strict scan-byte ceiling enforcement.
 */
class JpegBitReader {
  readonly bytes: Uint8Array;
  pos: number;
  readonly maxScanBytes: number;
  scanBytesRead = 0;

  bitBuf = 0;
  bitCount = 0;
  eofBits = 0;
  /** 0 = no marker seen yet, -1 = hit EOF without marker, 0x01..0xFF = marker byte after 0xFF. */
  pendingMarker = 0;
  limitExceeded = false;
  badStuffing = false;

  constructor(bytes: Uint8Array, startPos: number, maxScanBytes: number) {
    this.bytes = bytes;
    this.pos = startPos;
    this.maxScanBytes = maxScanBytes;
  }

  private fillBits(needed: number): void {
    const bytes = this.bytes;
    const len = bytes.length;
    while (this.bitCount < needed) {
      if (this.pendingMarker !== 0 || this.pos >= len) {
        if (this.pos >= len && this.pendingMarker === 0) {
          this.pendingMarker = -1;
        }
        this.bitBuf = (this.bitBuf << 8) >>> 0;
        this.bitCount += 8;
        this.eofBits += 8;
        continue;
      }

      if (this.scanBytesRead >= this.maxScanBytes) {
        this.limitExceeded = true;
        this.pendingMarker = -1;
        this.bitBuf = (this.bitBuf << 8) >>> 0;
        this.bitCount += 8;
        this.eofBits += 8;
        continue;
      }

      const b = bytes[this.pos++]!;
      this.scanBytesRead++;

      if (b === 0xff) {
        // Skip optional fill 0xFF bytes per ITU-T T.81 B.1.1.2 (valid only before a marker, not before 0x00).
        let ffCount = 1;
        let next = 0xff;
        while (this.pos < len) {
          if (this.scanBytesRead >= this.maxScanBytes) {
            this.limitExceeded = true;
            this.pendingMarker = -1;
            break;
          }
          next = bytes[this.pos++]!;
          this.scanBytesRead++;
          if (next !== 0xff) break;
          ffCount++;
        }

        if (this.limitExceeded) {
          this.bitBuf = (this.bitBuf << 8) >>> 0;
          this.bitCount += 8;
          this.eofBits += 8;
          continue;
        }

        if (next === 0xff) {
          // Hit EOF after 0xFF fill bytes.
          this.pendingMarker = -1;
          this.bitBuf = (this.bitBuf << 8) >>> 0;
          this.bitCount += 8;
          this.eofBits += 8;
          continue;
        }

        if (next === 0x00) {
          if (ffCount > 1) {
            this.badStuffing = true;
            this.pendingMarker = -1;
            this.bitBuf = (this.bitBuf << 8) >>> 0;
            this.bitCount += 8;
            this.eofBits += 8;
            continue;
          }
          // Byte-stuffed literal 0xFF data byte.
          this.bitBuf = ((this.bitBuf << 8) | 0xff) >>> 0;
          this.bitCount += 8;
        } else {
          // Actual marker encountered: stop reading bytes and record pending marker.
          this.pendingMarker = next;
          this.bitBuf = (this.bitBuf << 8) >>> 0;
          this.bitCount += 8;
          this.eofBits += 8;
        }
      } else {
        this.bitBuf = ((this.bitBuf << 8) | b) >>> 0;
        this.bitCount += 8;
      }
    }
  }

  readBits(n: number): number {
    if (n === 0) return 0;
    this.fillBits(n);
    if (this.badStuffing) return BR_ERR_STUFFING;
    if (this.limitExceeded) return BR_ERR_LIMIT;
    if (n > this.bitCount - this.eofBits) {
      return BR_ERR_TRUNCATED;
    }
    const shift = this.bitCount - n;
    const val = (this.bitBuf >>> shift) & ((1 << n) - 1);
    this.bitCount = shift;
    return val;
  }

  decodeHuffman(table: HuffmanDecodeTable): number {
    this.fillBits(8);
    if (this.badStuffing) return BR_ERR_STUFFING;
    if (this.limitExceeded) return BR_ERR_LIMIT;
    const peek8 = (this.bitBuf >>> (this.bitCount - 8)) & 0xff;
    const fast = table.fastLookup[peek8]!;
    if (fast !== -1) {
      const len = fast & 0xff;
      if (len > this.bitCount - this.eofBits) {
        return BR_ERR_TRUNCATED;
      }
      this.bitCount -= len;
      return fast >>> 8;
    }

    this.fillBits(16);
    if (this.badStuffing) return BR_ERR_STUFFING;
    if (this.limitExceeded) return BR_ERR_LIMIT;
    const peek16 = (this.bitBuf >>> (this.bitCount - 16)) & 0xffff;
    const realAvail = this.bitCount - this.eofBits;

    for (let len = 9; len <= 16; len++) {
      const maxC = table.maxCode[len]!;
      if (maxC === -1) continue;
      const code = peek16 >>> (16 - len);
      const minC = table.minCode[len]!;
      if (code >= minC && code <= maxC) {
        if (len > realAvail) {
          return BR_ERR_TRUNCATED;
        }
        const idx = table.valPtr[len]! + (code - minC);
        if (idx < 0 || idx >= table.values.length) {
          return BR_ERR_HUFFMAN;
        }
        this.bitCount -= len;
        return table.values[idx]!;
      }
    }

    return BR_ERR_HUFFMAN;
  }

  /**
   * Align to byte boundary (discarding 0..7 trailing pad bits) and consume
   * the expected `RSTm` (`0xD0 + (expectedIndex & 7)`) restart marker.
   */
  consumeRestartMarker(expectedIndex: number): Result<void> {
    const realBits = this.bitCount - this.eofBits;
    if (realBits > 7) {
      return err(
        "MALFORMED_CARRIER",
        "BAD_RESTART_MARKER",
        "Unexpected entropy data before JPEG restart marker.",
        this.pos,
      );
    }

    this.bitBuf = 0;
    this.bitCount = 0;
    this.eofBits = 0;

    let marker = this.pendingMarker;
    this.pendingMarker = 0;

    if (marker === 0) {
      const bytes = this.bytes;
      const len = bytes.length;
      if (this.pos >= len || bytes[this.pos] !== 0xff) {
        return err(
          "MALFORMED_CARRIER",
          "MISSING_RESTART_MARKER",
          "Expected JPEG restart marker RSTm was missing.",
          this.pos,
        );
      }
      while (this.pos < len && bytes[this.pos] === 0xff) {
        if (this.scanBytesRead >= this.maxScanBytes) {
          return err(
            "RESOURCE_LIMIT",
            "SCAN_TOO_LARGE",
            "JPEG entropy scan exceeds maximum allowed byte length.",
            this.pos,
          );
        }
        this.pos++;
        this.scanBytesRead++;
      }
      if (this.pos >= len) {
        return err(
          "MALFORMED_CARRIER",
          "MISSING_RESTART_MARKER",
          "JPEG stream truncated while reading restart marker.",
          this.pos,
        );
      }
      marker = bytes[this.pos++]!;
      this.scanBytesRead++;
    }

    const expectedMarker = 0xd0 + (expectedIndex & 7);
    if (marker !== expectedMarker) {
      return err(
        "MALFORMED_CARRIER",
        "BAD_RESTART_MARKER",
        "JPEG restart marker RSTm was missing or out of sequence.",
        this.pos,
      );
    }

    return ok(undefined);
  }

  /**
   * Finalize scan: ensure <= 7 trailing pad bits remain and return any prefetched marker.
   */
  finishScan(): Result<number> {
    if (this.badStuffing) {
      return err(
        "MALFORMED_CARRIER",
        "BAD_BYTE_STUFFING",
        "Invalid multi-0xFF byte stuffing in JPEG entropy scan.",
        this.pos,
      );
    }
    if (this.limitExceeded) {
      return err(
        "RESOURCE_LIMIT",
        "SCAN_TOO_LARGE",
        "JPEG entropy scan exceeds maximum allowed byte length.",
        this.pos,
      );
    }
    const realBits = this.bitCount - this.eofBits;
    if (realBits > 7) {
      return err(
        "MALFORMED_CARRIER",
        "TRAILING_SCAN_DATA",
        "Unexpected trailing entropy data after JPEG scan completion.",
        this.pos,
      );
    }
    const nextMarker = this.pendingMarker;
    this.bitBuf = 0;
    this.bitCount = 0;
    this.eofBits = 0;
    this.pendingMarker = 0;
    return ok(nextMarker);
  }
}

function bitReaderError<T = never>(code: number, pos: number): Result<T> {
  if (code === BR_ERR_STUFFING) {
    return err(
      "MALFORMED_CARRIER",
      "BAD_BYTE_STUFFING",
      "Invalid multi-0xFF byte stuffing in JPEG entropy scan.",
      pos,
    );
  }
  if (code === BR_ERR_LIMIT) {
    return err(
      "RESOURCE_LIMIT",
      "SCAN_TOO_LARGE",
      "JPEG entropy scan exceeds maximum allowed byte length.",
      pos,
    );
  }
  if (code === BR_ERR_HUFFMAN) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_HUFFMAN_CODE",
      "Invalid Huffman codeword encountered in JPEG scan.",
      pos,
    );
  }
  return err(
    "MALFORMED_CARRIER",
    "TRUNCATED_SCAN",
    "JPEG entropy scan truncated before all blocks were decoded.",
    pos,
  );
}

interface ScanComponentBinding {
  readonly compIndex: number;
  readonly comp: DecodedJpegComponent;
  readonly dcTable: HuffmanDecodeTable | undefined;
  readonly acTable: HuffmanDecodeTable | undefined;
}

function decodeSequentialBlock(
  reader: JpegBitReader,
  binding: ScanComponentBinding,
  blockOffset: number,
  inBounds: boolean,
  prevDc: Int32Array,
  scanCompIdx: number,
  isBaseline: boolean,
): Result<void> {
  const dcTable = binding.dcTable!;
  const acTable = binding.acTable!;
  const maxDcCat = isBaseline ? 11 : 15;
  const maxAcCat = isBaseline ? 10 : 14;

  const t = reader.decodeHuffman(dcTable);
  if (t < 0) return bitReaderError(t, reader.pos);
  if (t > maxDcCat) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DC_CATEGORY",
      "JPEG DC magnitude category exceeds allowed range.",
      reader.pos,
    );
  }

  let diff = 0;
  if (t > 0) {
    const bits = reader.readBits(t);
    if (bits < 0) return bitReaderError(bits, reader.pos);
    diff = extendSign(bits, t);
  }

  const dc = prevDc[scanCompIdx]! + diff;
  if (dc < -32768 || dc > 32767) {
    return err(
      "MALFORMED_CARRIER",
      "COEFF_OVERFLOW",
      "Decoded JPEG DC coefficient exceeds 16-bit signed range.",
      reader.pos,
    );
  }
  prevDc[scanCompIdx] = dc;

  const blocks = binding.comp.blocks;
  if (inBounds) {
    blocks[blockOffset] = dc;
  }

  let k = 1;
  while (k < 64) {
    const rs = reader.decodeHuffman(acTable);
    if (rs < 0) return bitReaderError(rs, reader.pos);
    const r = rs >>> 4;
    const s = rs & 0x0f;

    if (s === 0) {
      if (r === 15) {
        // ZRL: 16 zeros
        if (k + 15 >= 64) {
          return err(
            "MALFORMED_CARRIER",
            "AC_INDEX_OVERFLOW",
            "JPEG ZRL zero-run exceeds 8x8 block boundary.",
            reader.pos,
          );
        }
        if (inBounds) {
          for (let z = 0; z < 16; z++) {
            blocks[blockOffset + k + z] = 0;
          }
        }
        k += 16;
      } else if (r === 0) {
        // EOB
        if (inBounds) {
          for (let z = k; z < 64; z++) {
            blocks[blockOffset + z] = 0;
          }
        }
        break;
      } else {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_SEQUENTIAL_AC_SYMBOL",
          "Invalid progressive EOBn symbol encountered in sequential JPEG scan.",
          reader.pos,
        );
      }
    } else {
      if (s > maxAcCat) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_AC_CATEGORY",
          "JPEG AC magnitude category exceeds allowed range.",
          reader.pos,
        );
      }
      if (k + r >= 64) {
        return err(
          "MALFORMED_CARRIER",
          "AC_INDEX_OVERFLOW",
          "JPEG AC coefficient index exceeds 8x8 block boundary.",
          reader.pos,
        );
      }
      if (inBounds) {
        for (let z = 0; z < r; z++) {
          blocks[blockOffset + k + z] = 0;
        }
      }
      k += r;
      const bits = reader.readBits(s);
      if (bits < 0) return bitReaderError(bits, reader.pos);
      const val = extendSign(bits, s);
      if (inBounds) {
        blocks[blockOffset + k] = val;
      }
      k++;
    }
  }

  return ok(undefined);
}

function decodeSequentialScan(
  reader: JpegBitReader,
  scanComps: readonly ScanComponentBinding[],
  mcuCols: number,
  mcuRows: number,
  restartInterval: number,
  isBaseline: boolean,
  signal?: AbortSignal,
  deadlineMs = Number.POSITIVE_INFINITY,
): Result<number> {
  const ns = scanComps.length;
  const prevDc = new Int32Array(ns);
  let mcuIndex = 0;
  let expectedRst = 0;

  if (ns === 1) {
    const binding = scanComps[0]!;
    const comp = binding.comp;
    const totalBlocks = comp.blocksW * comp.blocksH;
    for (let b = 0; b < totalBlocks; b++) {
      if ((b & ABORT_CHECK_BLOCK_MASK) === 0) {
        if (signal?.aborted) {
          return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
        }
        if (performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
        }
      }
      if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
        const rstRes = reader.consumeRestartMarker(expectedRst++);
        if (!rstRes.ok) return rstRes;
        prevDc[0] = 0;
      }
      const res = decodeSequentialBlock(reader, binding, b * 64, true, prevDc, 0, isBaseline);
      if (!res.ok) return res;
      mcuIndex++;
    }
  } else {
    for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
      for (let mcuCol = 0; mcuCol < mcuCols; mcuCol++) {
        if ((mcuIndex & ABORT_CHECK_BLOCK_MASK) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
          }
        }
        if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
          const rstRes = reader.consumeRestartMarker(expectedRst++);
          if (!rstRes.ok) return rstRes;
          prevDc.fill(0);
        }

        for (let sc = 0; sc < ns; sc++) {
          const binding = scanComps[sc]!;
          const comp = binding.comp;
          for (let v = 0; v < comp.v; v++) {
            const by = mcuRow * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mcuCol * comp.h + h;
              const inBounds = bx < comp.blocksW && by < comp.blocksH;
              const blockOffset = inBounds ? (by * comp.blocksW + bx) * 64 : 0;
              const res = decodeSequentialBlock(
                reader,
                binding,
                blockOffset,
                inBounds,
                prevDc,
                sc,
                isBaseline,
              );
              if (!res.ok) return res;
            }
          }
        }
        mcuIndex++;
      }
    }
  }

  return reader.finishScan();
}

function decodeProgressiveDcScan(
  reader: JpegBitReader,
  scanComps: readonly ScanComponentBinding[],
  mcuCols: number,
  mcuRows: number,
  restartInterval: number,
  ah: number,
  al: number,
  signal?: AbortSignal,
  deadlineMs = Number.POSITIVE_INFINITY,
): Result<number> {
  const ns = scanComps.length;
  const prevDc = new Int32Array(ns);
  const isFirst = ah === 0;
  let mcuIndex = 0;
  let expectedRst = 0;

  const decodeOneDc = (
    binding: ScanComponentBinding,
    blockOffset: number,
    inBounds: boolean,
    sc: number,
  ): Result<void> => {
    if (isFirst) {
      const t = reader.decodeHuffman(binding.dcTable!);
      if (t < 0) return bitReaderError(t, reader.pos);
      if (t > 15) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_DC_CATEGORY",
          "Progressive JPEG DC category exceeds allowed range.",
          reader.pos,
        );
      }
      let diff = 0;
      if (t > 0) {
        const bits = reader.readBits(t);
        if (bits < 0) return bitReaderError(bits, reader.pos);
        diff = extendSign(bits, t);
      }
      const dc = prevDc[sc]! + diff;
      const shifted = dc << al;
      if (dc < -32768 || dc > 32767 || shifted < -32768 || shifted > 32767) {
        return err(
          "MALFORMED_CARRIER",
          "COEFF_OVERFLOW",
          "Progressive JPEG DC coefficient exceeds 16-bit signed range.",
          reader.pos,
        );
      }
      prevDc[sc] = dc;
      if (inBounds) {
        binding.comp.blocks[blockOffset] = shifted;
      }
      return ok(undefined);
    }

    // DC refinement scan (Ah > 0): 1 raw bit per block.
    const bit = reader.readBits(1);
    if (bit < 0) return bitReaderError(bit, reader.pos);
    if (inBounds && bit !== 0) {
      binding.comp.blocks[blockOffset] = binding.comp.blocks[blockOffset]! | (1 << al);
    }
    return ok(undefined);
  };

  if (ns === 1) {
    const binding = scanComps[0]!;
    const totalBlocks = binding.comp.blocksW * binding.comp.blocksH;
    for (let b = 0; b < totalBlocks; b++) {
      if ((b & ABORT_CHECK_BLOCK_MASK) === 0) {
        if (signal?.aborted) {
          return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
        }
        if (performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
        }
      }
      if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
        const rstRes = reader.consumeRestartMarker(expectedRst++);
        if (!rstRes.ok) return rstRes;
        prevDc[0] = 0;
      }
      const res = decodeOneDc(binding, b * 64, true, 0);
      if (!res.ok) return res;
      mcuIndex++;
    }
  } else {
    for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
      for (let mcuCol = 0; mcuCol < mcuCols; mcuCol++) {
        if ((mcuIndex & ABORT_CHECK_BLOCK_MASK) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
          }
        }
        if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
          const rstRes = reader.consumeRestartMarker(expectedRst++);
          if (!rstRes.ok) return rstRes;
          prevDc.fill(0);
        }
        for (let sc = 0; sc < ns; sc++) {
          const binding = scanComps[sc]!;
          const comp = binding.comp;
          for (let v = 0; v < comp.v; v++) {
            const by = mcuRow * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mcuCol * comp.h + h;
              const inBounds = bx < comp.blocksW && by < comp.blocksH;
              const blockOffset = inBounds ? (by * comp.blocksW + bx) * 64 : 0;
              const res = decodeOneDc(binding, blockOffset, inBounds, sc);
              if (!res.ok) return res;
            }
          }
        }
        mcuIndex++;
      }
    }
  }

  return reader.finishScan();
}

function decodeProgressiveAcFirstScan(
  reader: JpegBitReader,
  binding: ScanComponentBinding,
  restartInterval: number,
  ss: number,
  se: number,
  al: number,
  signal?: AbortSignal,
  deadlineMs = Number.POSITIVE_INFINITY,
): Result<number> {
  const comp = binding.comp;
  const blocks = comp.blocks;
  const acTable = binding.acTable!;
  const totalBlocks = comp.blocksW * comp.blocksH;
  let eobRun = 0;
  let expectedRst = 0;

  for (let b = 0; b < totalBlocks; b++) {
    if ((b & ABORT_CHECK_BLOCK_MASK) === 0) {
      if (signal?.aborted) {
        return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
      }
      if (performance.now() >= deadlineMs) {
        return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
      }
    }
    if (restartInterval > 0 && b > 0 && b % restartInterval === 0) {
      if (eobRun > 0) {
        return err(
          "MALFORMED_CARRIER",
          "EOBRUN_OVERFLOW",
          "Progressive JPEG EOBRUN exceeds restart interval block count.",
          reader.pos,
        );
      }
      const rstRes = reader.consumeRestartMarker(expectedRst++);
      if (!rstRes.ok) return rstRes;
      eobRun = 0;
    }

    if (eobRun > 0) {
      eobRun--;
      continue;
    }

    const blockOffset = b * 64;
    let k = ss;
    while (k <= se) {
      const rs = reader.decodeHuffman(acTable);
      if (rs < 0) return bitReaderError(rs, reader.pos);
      const r = rs >>> 4;
      const s = rs & 0x0f;

      if (s === 0) {
        if (r === 15) {
          if (k + 15 > se) {
            return err(
              "MALFORMED_CARRIER",
              "AC_INDEX_OVERFLOW",
              "Progressive JPEG AC ZRL exceeds Se.",
              reader.pos,
            );
          }
          k += 16;
        } else {
          let run = 1 << r;
          if (r > 0) {
            const extra = reader.readBits(r);
            if (extra < 0) return bitReaderError(extra, reader.pos);
            run += extra;
          }
          eobRun = run - 1;
          break;
        }
      } else {
        if (s > 14) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_AC_CATEGORY",
            "Progressive JPEG AC category exceeds allowed range.",
            reader.pos,
          );
        }
        k += r;
        if (k > se) {
          return err(
            "MALFORMED_CARRIER",
            "AC_INDEX_OVERFLOW",
            "Progressive JPEG AC coefficient index exceeds Se.",
            reader.pos,
          );
        }
        const bits = reader.readBits(s);
        if (bits < 0) return bitReaderError(bits, reader.pos);
        const val = extendSign(bits, s);
        const shifted = val << al;
        if (shifted < -32768 || shifted > 32767) {
          return err(
            "MALFORMED_CARRIER",
            "COEFF_OVERFLOW",
            "Progressive JPEG AC coefficient exceeds 16-bit signed range.",
            reader.pos,
          );
        }
        blocks[blockOffset + k] = shifted;
        k++;
      }
    }
  }

  if (eobRun > 0) {
    return err(
      "MALFORMED_CARRIER",
      "EOBRUN_OVERFLOW",
      "Progressive JPEG EOBRUN exceeds scan block count.",
      reader.pos,
    );
  }

  return reader.finishScan();
}

function decodeProgressiveAcRefineScan(
  reader: JpegBitReader,
  binding: ScanComponentBinding,
  restartInterval: number,
  ss: number,
  se: number,
  al: number,
  signal?: AbortSignal,
  deadlineMs = Number.POSITIVE_INFINITY,
): Result<number> {
  const comp = binding.comp;
  const blocks = comp.blocks;
  const acTable = binding.acTable!;
  const totalBlocks = comp.blocksW * comp.blocksH;
  const p1 = 1 << al;
  const m1 = -p1;
  let eobRun = 0;
  let expectedRst = 0;

  for (let b = 0; b < totalBlocks; b++) {
    if ((b & ABORT_CHECK_BLOCK_MASK) === 0) {
      if (signal?.aborted) {
        return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
      }
      if (performance.now() >= deadlineMs) {
        return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
      }
    }
    if (restartInterval > 0 && b > 0 && b % restartInterval === 0) {
      if (eobRun > 0) {
        return err(
          "MALFORMED_CARRIER",
          "EOBRUN_OVERFLOW",
          "Progressive JPEG AC refine EOBRUN exceeds restart interval block count.",
          reader.pos,
        );
      }
      const rstRes = reader.consumeRestartMarker(expectedRst++);
      if (!rstRes.ok) return rstRes;
      eobRun = 0;
    }

    const blockOffset = b * 64;
    let k = ss;

    if (eobRun === 0) {
      while (k <= se) {
        const rs = reader.decodeHuffman(acTable);
        if (rs < 0) return bitReaderError(rs, reader.pos);
        let r = rs >>> 4;
        const s = rs & 0x0f;
        let newVal = 0;

        if (s !== 0) {
          if (s !== 1) {
            return err(
              "MALFORMED_CARRIER",
              "INVALID_AC_REFINE_SYMBOL",
              "Progressive AC refinement newly non-zero coefficient must have SSSS === 1.",
              reader.pos,
            );
          }
          const signBit = reader.readBits(1);
          if (signBit < 0) return bitReaderError(signBit, reader.pos);
          newVal = signBit !== 0 ? p1 : m1;
        } else if (r !== 15) {
          let run = 1 << r;
          if (r > 0) {
            const extra = reader.readBits(r);
            if (extra < 0) return bitReaderError(extra, reader.pos);
            run += extra;
          }
          eobRun = run;
          break;
        }

        // Skip `r` zero coefficients (16 zeros for ZRL where r=15, s=0), refining every non-zero coeff along the way.
        while (k <= se) {
          const idx = blockOffset + k;
          const cur = blocks[idx]!;
          if (cur !== 0) {
            const bit = reader.readBits(1);
            if (bit < 0) return bitReaderError(bit, reader.pos);
            if (bit !== 0 && (Math.abs(cur) & p1) === 0) {
              if (Math.abs(cur) + p1 > 32767) {
                return err(
                  "MALFORMED_CARRIER",
                  "COEFF_OVERFLOW",
                  "Progressive AC refinement overflowed 16-bit signed coefficient.",
                  reader.pos,
                );
              }
              blocks[idx] = cur > 0 ? cur + p1 : cur + m1;
            }
          } else {
            if (r === 0) {
              break;
            }
            r--;
          }
          k++;
        }

        if (k > se) {
          return err(
            "MALFORMED_CARRIER",
            "AC_INDEX_OVERFLOW",
            "Progressive AC refinement exceeded Se boundary.",
            reader.pos,
          );
        }

        if (s !== 0) {
          blocks[blockOffset + k] = newVal;
        }
        k++;
      }
    }

    if (eobRun > 0) {
      for (; k <= se; k++) {
        const idx = blockOffset + k;
        const cur = blocks[idx]!;
        if (cur !== 0) {
          const bit = reader.readBits(1);
          if (bit < 0) return bitReaderError(bit, reader.pos);
          if (bit !== 0 && (Math.abs(cur) & p1) === 0) {
            if (Math.abs(cur) + p1 > 32767) {
              return err(
                "MALFORMED_CARRIER",
                "COEFF_OVERFLOW",
                "Progressive AC refinement overflowed 16-bit signed coefficient.",
                reader.pos,
              );
            }
            blocks[idx] = cur > 0 ? cur + p1 : cur + m1;
          }
        }
      }
      eobRun--;
    }
  }

  if (eobRun > 0) {
    return err(
      "MALFORMED_CARRIER",
      "EOBRUN_OVERFLOW",
      "Progressive JPEG AC refine EOBRUN exceeds scan block count.",
      reader.pos,
    );
  }

  return reader.finishScan();
}

function classifySubsampling(components: readonly DecodedJpegComponent[]): JpegSubsampling {
  if (components.length === 1) return "grayscale";
  if (components.length !== 3) return "other";
  const c0 = components[0]!;
  const c1 = components[1]!;
  const c2 = components[2]!;
  if (c1.h === 1 && c1.v === 1 && c2.h === 1 && c2.v === 1) {
    if (c0.h === 1 && c0.v === 1) return "4:4:4";
    if (c0.h === 2 && c0.v === 2) return "4:2:0";
    if (c0.h === 2 && c0.v === 1) return "4:2:2";
  }
  return "other";
}

function checkAllDcDiffsBaselineValid(
  components: readonly DecodedJpegComponent[],
  mcuCols: number,
  mcuRows: number,
): boolean {
  const numComps = components.length;
  const prevDc = new Int32Array(numComps);
  for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
    for (let mcuCol = 0; mcuCol < mcuCols; mcuCol++) {
      for (let c = 0; c < numComps; c++) {
        const comp = components[c]!;
        for (let v = 0; v < comp.v; v++) {
          const by = mcuRow * comp.v + v;
          for (let h = 0; h < comp.h; h++) {
            const bx = mcuCol * comp.h + h;
            if (bx < comp.blocksW && by < comp.blocksH) {
              const dc = comp.blocks[(by * comp.blocksW + bx) * 64]!;
              const diff = dc - prevDc[c]!;
              if (diff < -2047 || diff > 2047) {
                return false;
              }
              prevDc[c] = dc;
            }
          }
        }
      }
    }
  }
  return true;
}

/**
 * Decode a JPEG byte buffer (`SOF0`, `SOF1`, or `SOF2`) into bounded quantized
 * `Int16Array` DCT block grids in strict block raster order, along with quantization
 * tables, EXIF metadata/orientation, and Adobe APP14 color space detection.
 */
export function decodeJpegDct(
  input: Uint8Array,
  options?: JpegDecodeOptions,
): Result<DecodedJpegDct> {
  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "JPEG input must be a Uint8Array.");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }

  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  if (options?.signal?.aborted) {
    return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
  }

  const durRes = resolveJpegDurationMs(options?.maxDurationMs);
  if (!durRes.ok) return durRes;
  const deadlineMs = performance.now() + durRes.value;

  const limitsRes = resolveJpegLimits(options?.limits);
  if (!limitsRes.ok) return limitsRes;
  const limits = limitsRes.value;

  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return err("UNSUPPORTED_FORMAT", "NOT_JPEG", "Input does not start with JPEG SOI signature.");
  }
  if (bytes.length > limits.maxFileBytes) {
    return err(
      "RESOURCE_LIMIT",
      "FILE_TOO_LARGE",
      "JPEG file size exceeds maximum allowed limit.",
    );
  }

  const quantTables: Array<DecodedJpegQuantTable | undefined> = [
    undefined,
    undefined,
    undefined,
    undefined,
  ];
  const dcTables: Array<HuffmanDecodeTable | undefined> = [
    undefined,
    undefined,
    undefined,
    undefined,
  ];
  const acTables: Array<HuffmanDecodeTable | undefined> = [
    undefined,
    undefined,
    undefined,
    undefined,
  ];

  let pos = 2;
  let prefetchedMarker = 0;
  let segmentCount = 0;
  let scanCount = 0;
  let totalScanBytes = 0;
  let restartInterval = 0;

  let seenSof = false;
  let seenSos = false;
  let seenEoi = false;
  const seenSequentialComponents = new Set<number>();
  let progressiveBitState: Int8Array | undefined;
  let frameType: JpegFrameType = "SOF0";
  let width = 0;
  let height = 0;
  let maxH: 1 | 2 = 1;
  let maxV: 1 | 2 = 1;
  let mcuCols = 0;
  let mcuRows = 0;
  let components: DecodedJpegComponent[] = [];
  let succeeded = false;

  let adobeTransform: number | undefined;
  let jfifDensity: JfifDensityInfo | undefined;
  let parsedExif: ParsedExif | undefined;
  let hasMalformedExif = false;
  let exifApp1Count = 0;
  let extraExifApp1Bytes = 0;
  let comSegmentCount = 0;
  let extraComBytes = 0;
  const metadataFields: MetadataField[] = [];
  const seenMetaKeys = new Set<string>();
  const pushMetaField = (field: MetadataField): void => {
    if (seenMetaKeys.has(field.key)) return;
    seenMetaKeys.add(field.key);
    metadataFields.push(field);
  };

  try {
  while (pos < bytes.length || prefetchedMarker !== 0) {
    if (options?.signal?.aborted) {
      return err("CANCELLED", "DECODE_CANCELLED", "JPEG decoding cancelled.");
    }
    if (performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
    }

    let marker: number;
    if (prefetchedMarker !== 0) {
      if (prefetchedMarker === -1) {
        return err("MALFORMED_CARRIER", "MISSING_EOI", "JPEG stream ended before EOI marker.", pos);
      }
      marker = prefetchedMarker;
      prefetchedMarker = 0;
    } else {
      if (bytes[pos] !== 0xff) {
        return err("MALFORMED_CARRIER", "BAD_MARKER", "Expected 0xFF JPEG marker prefix.", pos);
      }
      while (pos < bytes.length && bytes[pos] === 0xff) {
        pos++;
      }
      if (pos >= bytes.length) {
        return err("MALFORMED_CARRIER", "TRUNCATED_MARKER", "Truncated JPEG marker at end of stream.", pos);
      }
      marker = bytes[pos++]!;
    }

    if (marker === 0x00) {
      return err("MALFORMED_CARRIER", "INVALID_MARKER", "Unexpected 0xFF00 byte outside entropy scan.", pos);
    }

    segmentCount++;
    if (segmentCount > limits.maxSegments) {
      return err(
        "RESOURCE_LIMIT",
        "TOO_MANY_SEGMENTS",
        "JPEG marker segment count exceeds safety limit.",
        pos,
      );
    }

    // Standalone markers (no 2-byte length)
    if (marker === 0xd9) {
      seenEoi = true;
      if (pos < bytes.length) {
        pushMetaField({
          key: "JPEG:TrailingAfterEOI",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Trailing bytes after EOI marker (${bytes.length - pos} bytes)`,
          container: "exif",
        });
      }
      break;
    }
    if (marker === 0xd8) {
      return err("MALFORMED_CARRIER", "DUPLICATE_SOI", "Duplicate JPEG SOI marker encountered.", pos);
    }
    if (marker === 0x01) {
      // TEM standalone marker
      continue;
    }
    if (marker >= 0xd0 && marker <= 0xd7) {
      return err(
        "MALFORMED_CARRIER",
        "UNEXPECTED_RST",
        "Unexpected JPEG restart marker RSTm outside entropy scan.",
        pos,
      );
    }

    // All remaining markers carry a 2-byte big-endian segment length.
    if (pos + 2 > bytes.length) {
      return err("MALFORMED_CARRIER", "TRUNCATED_SEGMENT", "Truncated JPEG marker segment length.", pos);
    }
    const segLen = readU16BE(bytes, pos);
    if (segLen < 2 || pos + segLen > bytes.length) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_SEGMENT_LENGTH",
        "JPEG marker segment length is invalid or extends past EOF.",
        pos,
      );
    }
    const segStart = pos + 2;
    const segEnd = pos + segLen;
    pos = segEnd;

    // Unsupported SOF types -> fail-closed UNSUPPORTED_FORMAT
    if (UNSUPPORTED_SOF_MARKERS.has(marker)) {
      return err(
        "UNSUPPORTED_FORMAT",
        "UNSUPPORTED_SOF",
        "Unsupported JPEG frame type (arithmetic, lossless, or hierarchical JPEG is not supported).",
        segStart - 4,
      );
    }

    // SOF0 (Baseline), SOF1 (Extended Sequential), SOF2 (Progressive)
    if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
      if (seenSof) {
        return err("MALFORMED_CARRIER", "DUPLICATE_SOF", "Duplicate JPEG SOF frame header.", segStart - 4);
      }
      if (segEnd - segStart < 6) {
        return err("MALFORMED_CARRIER", "BAD_SOF_LENGTH", "Truncated JPEG SOF header.", segStart);
      }
      const precision = bytes[segStart]!;
      if (precision !== 8) {
        return err(
          "UNSUPPORTED_FORMAT",
          "UNSUPPORTED_PRECISION",
          "Only 8-bit JPEG sample precision is supported.",
          segStart,
        );
      }

      height = readU16BE(bytes, segStart + 1);
      width = readU16BE(bytes, segStart + 3);
      if (width === 0 || height === 0) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_DIMENSIONS",
          "JPEG image dimensions must be positive (DNL height=0 is not supported).",
          segStart + 1,
        );
      }
      if (
        width > limits.maxWidth ||
        height > limits.maxHeight ||
        BigInt(width) * BigInt(height) > BigInt(limits.maxPixels)
      ) {
        return err(
          "RESOURCE_LIMIT",
          "DIMENSIONS_EXCEED_LIMIT",
          "JPEG image dimensions exceed maximum allowed safety limits.",
          segStart + 1,
        );
      }

      const numComponents = bytes[segStart + 5]!;
      if (numComponents !== 1 && numComponents !== 3) {
        return err(
          "UNSUPPORTED_FORMAT",
          "UNSUPPORTED_COMPONENTS",
          "Only 1-component (grayscale) and 3-component (YCbCr/RGB) JPEGs are supported.",
          segStart + 5,
        );
      }
      if (segEnd - segStart !== 6 + numComponents * 3) {
        return err("MALFORMED_CARRIER", "BAD_SOF_LENGTH", "JPEG SOF length does not match component count.", segStart);
      }

      const compSpecs: Array<{ id: number; h: 1 | 2; v: 1 | 2; quantTableId: number }> = [];
      const seenCompIds = new Set<number>();
      let sumHV = 0;
      let frameMaxH: 1 | 2 = 1;
      let frameMaxV: 1 | 2 = 1;

      for (let i = 0; i < numComponents; i++) {
        const o = segStart + 6 + i * 3;
        const id = bytes[o]!;
        if (seenCompIds.has(id)) {
          return err("MALFORMED_CARRIER", "DUPLICATE_COMPONENT_ID", "Duplicate JPEG component ID in SOF.", o);
        }
        seenCompIds.add(id);

        const hv = bytes[o + 1]!;
        const h = hv >>> 4;
        const v = hv & 0x0f;
        if (h === 0 || v === 0) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_SAMPLING_FACTOR",
            "JPEG component sampling factor cannot be zero.",
            o + 1,
          );
        }
        sumHV += h * v;
        if (sumHV > 10) {
          return err(
            "MALFORMED_CARRIER",
            "MCU_BLOCKS_EXCEED_LIMIT",
            "JPEG MCU component sampling sum H*V exceeds ITU-T T.81 limit of 10.",
            o + 1,
          );
        }
        if ((h !== 1 && h !== 2) || (v !== 1 && v !== 2)) {
          return err(
            "UNSUPPORTED_FORMAT",
            "UNSUPPORTED_SAMPLING_FACTOR",
            "Only JPEG component sampling factors H, V in {1, 2} are supported.",
            o + 1,
          );
        }

        const quantTableId = bytes[o + 2]!;
        if (quantTableId > 3) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_DQT_ID",
            "JPEG component quantization table ID exceeds 3.",
            o + 2,
          );
        }

        if (h > frameMaxH) frameMaxH = h;
        if (v > frameMaxV) frameMaxV = v;
        compSpecs.push({ id, h, v, quantTableId });
      }

      maxH = frameMaxH;
      maxV = frameMaxV;
      mcuCols = Math.ceil(width / (maxH * 8));
      mcuRows = Math.ceil(height / (maxV * 8));

      // Enforce maxTotalDctBlocks before allocating Int16Arrays.
      let totalStoredBlocks = 0n;
      let totalPaddedBlocks = 0n;
      const blockDims: Array<{ blocksW: number; blocksH: number }> = [];
      for (const spec of compSpecs) {
        const compSamplesW = Math.ceil((width * spec.h) / maxH);
        const compSamplesH = Math.ceil((height * spec.v) / maxV);
        const blocksW = Math.ceil(compSamplesW / 8);
        const blocksH = Math.ceil(compSamplesH / 8);
        blockDims.push({ blocksW, blocksH });
        totalStoredBlocks += BigInt(blocksW) * BigInt(blocksH);
        totalPaddedBlocks += BigInt(mcuCols) * BigInt(spec.h) * BigInt(mcuRows) * BigInt(spec.v);
      }

      const maxBlocksBig = BigInt(limits.maxTotalDctBlocks);
      if (totalStoredBlocks > maxBlocksBig || totalPaddedBlocks > maxBlocksBig) {
        return err(
          "RESOURCE_LIMIT",
          "TOO_MANY_DCT_BLOCKS",
          "JPEG total DCT block count exceeds safety limit.",
          segStart,
        );
      }

      components = compSpecs.map((spec, idx) => {
        const { blocksW, blocksH } = blockDims[idx]!;
        return {
          id: spec.id,
          h: spec.h,
          v: spec.v,
          quantTableId: spec.quantTableId,
          blocksW,
          blocksH,
          blocks: new Int16Array(blocksW * blocksH * 64),
        };
      });

      frameType = marker === 0xc0 ? "SOF0" : marker === 0xc1 ? "SOF1" : "SOF2";
      if (marker === 0xc2) {
        progressiveBitState = new Int8Array(components.length * 64);
        progressiveBitState.fill(-1);
      }
      seenSof = true;
      continue;
    }

    // DQT: Define Quantization Table(s)
    if (marker === 0xdb) {
      let p = segStart;
      if (p === segEnd) {
        return err("MALFORMED_CARRIER", "EMPTY_DQT", "Empty JPEG DQT segment.", p);
      }
      while (p < segEnd) {
        const pqTq = bytes[p++]!;
        const pq = pqTq >>> 4;
        const tq = pqTq & 0x0f;
        if ((pq !== 0 && pq !== 1) || tq > 3) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_DQT_HEADER",
            "Invalid JPEG DQT precision or table ID.",
            p - 1,
          );
        }
        const tableBytes = pq === 0 ? 64 : 128;
        if (p + tableBytes > segEnd) {
          return err("MALFORMED_CARRIER", "TRUNCATED_DQT", "Truncated JPEG DQT table.", p);
        }
        const values = new Uint16Array(64);
        for (let k = 0; k < 64; k++) {
          const val = pq === 0 ? bytes[p++]! : readU16BE(bytes, (p += 2) - 2);
          if (val === 0) {
            return err(
              "MALFORMED_CARRIER",
              "ZERO_QUANT_VALUE",
              "JPEG quantization table contains an invalid zero entry.",
              p - (pq === 0 ? 1 : 2),
            );
          }
          values[k] = val;
        }
        quantTables[tq] = {
          id: tq,
          precision: pq === 0 ? 8 : 16,
          values,
        };
      }
      continue;
    }

    // DHT: Define Huffman Table(s)
    if (marker === 0xc4) {
      let p = segStart;
      if (p === segEnd) {
        return err("MALFORMED_CARRIER", "EMPTY_DHT", "Empty JPEG DHT segment.", p);
      }
      while (p < segEnd) {
        if (p + 17 > segEnd) {
          return err("MALFORMED_CARRIER", "TRUNCATED_DHT", "Truncated JPEG DHT header.", p);
        }
        const tcTh = bytes[p++]!;
        const tc = tcTh >>> 4;
        const th = tcTh & 0x0f;
        if ((tc !== 0 && tc !== 1) || th > 3) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_DHT_HEADER",
            "Invalid JPEG DHT table class or destination ID.",
            p - 1,
          );
        }
        const bits = bytes.subarray(p, p + 16);
        p += 16;
        let totalSymbols = 0;
        for (let i = 0; i < 16; i++) {
          totalSymbols += bits[i]!;
        }
        if (totalSymbols > 256 || p + totalSymbols > segEnd) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_DHT_LENGTH",
            "JPEG DHT symbol list exceeds segment bounds or 256-symbol limit.",
            p,
          );
        }
        const values = bytes.subarray(p, p + totalSymbols);
        p += totalSymbols;

        const tableRes = buildHuffmanDecodeTable(bits, values);
        if (!tableRes.ok) {
          return err(tableRes.error.code, tableRes.error.reason, tableRes.error.message, p);
        }
        if (tc === 0) {
          dcTables[th] = tableRes.value;
        } else {
          acTables[th] = tableRes.value;
        }
      }
      continue;
    }

    // DRI: Define Restart Interval
    if (marker === 0xdd) {
      if (segEnd - segStart !== 2) {
        return err("MALFORMED_CARRIER", "INVALID_DRI_LENGTH", "JPEG DRI segment must be 2 bytes.", segStart);
      }
      restartInterval = readU16BE(bytes, segStart);
      continue;
    }

    // APP0: JFIF or JFXX extension/thumbnail
    if (marker === 0xe0) {
      if (segEnd - segStart >= 14 && hasPrefix(bytes, segStart, segEnd, JFIF_PREFIX)) {
        jfifDensity = {
          units: bytes[segStart + 7]!,
          xDensity: readU16BE(bytes, segStart + 8),
          yDensity: readU16BE(bytes, segStart + 10),
        };
      } else if (hasPrefix(bytes, segStart, segEnd, JFXX_PREFIX)) {
        pushMetaField({
          key: "JPEG:APP0:JFXX",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded APP0 JFXX extension/thumbnail segment (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      }
      continue;
    }

    // APP1: EXIF, XMP, ExtendedXMP, or unrecognized APP1
    if (marker === 0xe1) {
      if (hasPrefix(bytes, segStart, segEnd, EXIF_APP1_PREFIX)) {
        const exifLen = segEnd - segStart;
        if (exifLen > limits.maxExifBytes) {
          return err(
            "RESOURCE_LIMIT",
            "EXIF_TOO_LARGE",
            "JPEG APP1 EXIF segment exceeds maximum allowed byte limit.",
            segStart,
          );
        }
        exifApp1Count++;
        if (parsedExif === undefined && !hasMalformedExif) {
          const exifRes = parseExifTiff(bytes.subarray(segStart, segEnd));
          if (!exifRes.ok) {
            if (options?.tolerantExif === true) {
              hasMalformedExif = true;
              pushMetaField({
                key: "JPEG:MalformedAPP1Exif",
                category: "identifier-sensitive",
                sensitive: true,
                value: `Malformed or complex APP1 Exif segment skipped (${exifLen} bytes)`,
                container: "exif",
              });
            } else {
              return exifRes;
            }
          } else {
            parsedExif = exifRes.value;
            for (const field of parsedExif.fields) {
              pushMetaField(field);
            }
          }
        } else {
          extraExifApp1Bytes += exifLen;
        }
      } else if (hasPrefix(bytes, segStart, segEnd, XMP_PREFIX)) {
        pushMetaField({
          key: "EXIF:XMP",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded XMP APP1 packet (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      } else if (hasPrefix(bytes, segStart, segEnd, EXTENDED_XMP_PREFIX)) {
        pushMetaField({
          key: "EXIF:ExtendedXMP",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Extended XMP APP1 packet (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      } else {
        pushMetaField({
          key: "JPEG:APP1",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded unrecognized APP1 segment (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      }
      continue;
    }

    // APP2: ICC Profile / Multi-Picture Format (MPF) / other APP2
    if (marker === 0xe2) {
      if (hasPrefix(bytes, segStart, segEnd, ICC_PROFILE_PREFIX)) {
        pushMetaField({
          key: "JPEG:ICCProfile",
          category: "color",
          sensitive: false,
          value: `Embedded APP2 ICC color profile (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      } else if (hasPrefix(bytes, segStart, segEnd, MPF_PREFIX)) {
        pushMetaField({
          key: "JPEG:MPF",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded APP2 Multi-Picture Format (MPF) segment (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      } else {
        pushMetaField({
          key: "JPEG:APP2",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded APP2 extension segment (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      }
      continue;
    }

    // APP3..APP10: Vendor/camera metadata segments (Meta, Scalado, Thermal, etc.)
    if (marker >= 0xe3 && marker <= 0xea) {
      const appNum = marker - 0xe0;
      pushMetaField({
        key: `JPEG:APP${appNum}`,
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded APP${appNum} metadata segment (${segEnd - segStart} bytes)`,
        container: "exif",
      });
      continue;
    }

    // APP11: JPEG XT / JUMBF / C2PA box
    if (marker === 0xeb) {
      pushMetaField({
        key: "JPEG:APP11:JUMBF",
        category: "identifier-sensitive",
        sensitive: true,
        value: `APP11 JUMBF/C2PA segment (${segEnd - segStart} bytes)`,
        container: "exif",
      });
      continue;
    }

    // APP12: Picture Info / Ducky
    if (marker === 0xec) {
      pushMetaField({
        key: "JPEG:APP12",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded APP12 metadata segment (${segEnd - segStart} bytes)`,
        container: "exif",
      });
      continue;
    }

    // APP13: Photoshop IPTC or non-Photoshop APP13
    if (marker === 0xed) {
      if (hasPrefix(bytes, segStart, segEnd, PHOTOSHOP_PREFIX)) {
        pushMetaField({
          key: "EXIF:IPTC",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded APP13 IPTC block (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      } else {
        pushMetaField({
          key: "JPEG:APP13",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded APP13 metadata segment (${segEnd - segStart} bytes)`,
          container: "exif",
        });
      }
      continue;
    }

    // APP14: Adobe Color Transform
    if (marker === 0xee) {
      if (segEnd - segStart >= 12 && hasPrefix(bytes, segStart, segEnd, ADOBE_PREFIX)) {
        adobeTransform = bytes[segStart + 11]!;
      }
      continue;
    }

    // APP15: Vendor / proprietary application segment
    if (marker === 0xef) {
      pushMetaField({
        key: "JPEG:APP15",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded APP15 metadata segment (${segEnd - segStart} bytes)`,
        container: "exif",
      });
      continue;
    }

    // COM: Comment
    if (marker === 0xfe) {
      comSegmentCount++;
      if (comSegmentCount > 1) {
        extraComBytes += segEnd - segStart;
      }
      const cap = Math.min(segEnd - segStart, 256);
      let rawComment = "";
      for (let i = 0; i < cap; i++) {
        rawComment += String.fromCharCode(bytes[segStart + i]!);
      }
      const preview = sanitizeMetadataPreview(rawComment);
      if (preview.length > 0) {
        pushMetaField({
          key: "JPEG:COM",
          category: "descriptive",
          sensitive: true,
          value: preview,
          container: "exif",
        });
      }
      continue;
    }

    // SOS: Start of Scan
    if (marker === 0xda) {
      if (!seenSof) {
        return err("MALFORMED_CARRIER", "SOS_BEFORE_SOF", "JPEG SOS marker encountered before SOF.", segStart);
      }

      scanCount++;
      if (scanCount > limits.maxProgressiveScans) {
        return err(
          "RESOURCE_LIMIT",
          "TOO_MANY_PROGRESSIVE_SCANS",
          "JPEG scan count exceeds maximum allowed progressive scan limit.",
          segStart,
        );
      }

      if (segEnd - segStart < 4) {
        return err("MALFORMED_CARRIER", "BAD_SOS_LENGTH", "Truncated JPEG SOS header.", segStart);
      }
      const ns = bytes[segStart]!;
      if (ns < 1 || ns > components.length) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_SOS_COMPONENTS",
          "JPEG SOS component count is out of bounds.",
          segStart,
        );
      }
      if (segEnd - segStart !== 1 + ns * 2 + 3) {
        return err("MALFORMED_CARRIER", "BAD_SOS_LENGTH", "JPEG SOS length does not match component count.", segStart);
      }

      const ss = bytes[segEnd - 3]!;
      const se = bytes[segEnd - 2]!;
      const ahAl = bytes[segEnd - 1]!;
      const ah = ahAl >>> 4;
      const al = ahAl & 0x0f;

      const scanComps: ScanComponentBinding[] = [];
      const seenScanCompIds = new Set<number>();
      let scanSumHV = 0;

      for (let i = 0; i < ns; i++) {
        const o = segStart + 1 + i * 2;
        const cs = bytes[o]!;
        if (seenScanCompIds.has(cs)) {
          return err("MALFORMED_CARRIER", "DUPLICATE_SCAN_COMPONENT", "Duplicate component selector in SOS.", o);
        }
        seenScanCompIds.add(cs);

        const compIdx = components.findIndex((c) => c.id === cs);
        if (compIdx === -1) {
          return err("MALFORMED_CARRIER", "UNKNOWN_SCAN_COMPONENT", "JPEG SOS references unknown component ID.", o);
        }
        const comp = components[compIdx]!;

        if (quantTables[comp.quantTableId] === undefined) {
          return err(
            "MALFORMED_CARRIER",
            "UNDEFINED_DQT",
            "JPEG component references an undefined quantization table.",
            o,
          );
        }

        const tdTa = bytes[o + 1]!;
        const td = tdTa >>> 4;
        const ta = tdTa & 0x0f;
        if (td > 3 || ta > 3) {
          return err("MALFORMED_CARRIER", "INVALID_DHT_ID", "JPEG SOS references invalid Huffman table ID.", o + 1);
        }
        if (frameType === "SOF0" && (td > 1 || ta > 1)) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_BASELINE_DHT_ID",
            "Baseline JPEG (SOF0) only permits Huffman table IDs 0 and 1.",
            o + 1,
          );
        }

        scanSumHV += comp.h * comp.v;
        scanComps.push({
          compIndex: compIdx,
          comp,
          dcTable: dcTables[td],
          acTable: acTables[ta],
        });
      }

      if (ns > 1 && scanSumHV > 10) {
        return err(
          "MALFORMED_CARRIER",
          "MCU_BLOCKS_EXCEED_LIMIT",
          "JPEG interleaved scan MCU block count exceeds ITU-T T.81 limit of 10.",
          segStart,
        );
      }

      const remainingScanBytes = limits.maxScanBytes - totalScanBytes;
      if (remainingScanBytes <= 0) {
        return err(
          "RESOURCE_LIMIT",
          "SCAN_TOO_LARGE",
          "JPEG entropy scan exceeds maximum allowed byte length.",
          segEnd,
        );
      }

      const reader = new JpegBitReader(bytes, segEnd, remainingScanBytes);
      let scanRes: Result<number>;

      if (frameType === "SOF0" || frameType === "SOF1") {
        if (ss !== 0 || se !== 63 || ah !== 0 || al !== 0) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_SEQUENTIAL_SOS_PARAMS",
            "Sequential JPEG SOS must have Ss=0, Se=63, Ah=0, Al=0.",
            segEnd - 3,
          );
        }
        for (const sc of scanComps) {
          if (seenSequentialComponents.has(sc.compIndex)) {
            return err(
              "MALFORMED_CARRIER",
              "DUPLICATE_SEQUENTIAL_SCAN",
              "Sequential JPEG component cannot be scanned more than once.",
              segStart,
            );
          }
          if (sc.dcTable === undefined || sc.acTable === undefined) {
            return err(
              "MALFORMED_CARRIER",
              "UNDEFINED_DHT",
              "Sequential JPEG scan references an undefined Huffman table.",
              segStart,
            );
          }
        }
        for (const sc of scanComps) {
          seenSequentialComponents.add(sc.compIndex);
        }
        scanRes = decodeSequentialScan(
          reader,
          scanComps,
          mcuCols,
          mcuRows,
          restartInterval,
          frameType === "SOF0",
          options?.signal,
          deadlineMs,
        );
      } else {
        // SOF2 Progressive scan validation (ITU-T T.81 Table B.3 & Annex G)
        if (ss > 63 || se > 63 || ss > se || al > 13 || (ah !== 0 && ah !== al + 1)) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_PROGRESSIVE_SOS_PARAMS",
            "Progressive JPEG SOS spectral or successive-approximation parameters are invalid.",
            segEnd - 3,
          );
        }
        if (ss === 0 && se !== 0) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_PROGRESSIVE_SOS_PARAMS",
            "Progressive JPEG DC scan must have Se === 0.",
            segEnd - 2,
          );
        }
        if (ss > 0 && ns !== 1) {
          return err(
            "MALFORMED_CARRIER",
            "INVALID_PROGRESSIVE_AC_INTERLEAVE",
            "Progressive JPEG AC scan must contain exactly 1 component.",
            segStart,
          );
        }
        const bitState = progressiveBitState!;
        for (const sc of scanComps) {
          const base = sc.compIndex * 64;
          for (let k = ss; k <= se; k++) {
            const cur = bitState[base + k]!;
            if (ah === 0) {
              if (cur !== -1) {
                return err(
                  "MALFORMED_CARRIER",
                  "OVERLAPPING_PROGRESSIVE_SCAN",
                  "Overlapping progressive JPEG initial scan spectral band detected.",
                  segStart,
                );
              }
            } else {
              if (cur === -1) {
                return err(
                  "MALFORMED_CARRIER",
                  "PROGRESSIVE_REFINE_BEFORE_FIRST",
                  "Progressive JPEG refinement scan encountered before initial scan.",
                  segStart,
                );
              }
              if (cur !== ah) {
                return err(
                  "MALFORMED_CARRIER",
                  cur < ah ? "OVERLAPPING_PROGRESSIVE_SCAN" : "PROGRESSIVE_SKIPPED_BITPLANE",
                  cur < ah
                    ? "Overlapping or duplicate progressive JPEG refinement scan detected."
                    : "Progressive JPEG refinement scan skipped one or more bitplanes.",
                  segStart,
                );
              }
            }
          }
        }
        if (ss === 0) {
          if (ah === 0) {
            for (const sc of scanComps) {
              if (sc.dcTable === undefined) {
                return err(
                  "MALFORMED_CARRIER",
                  "UNDEFINED_DHT",
                  "Progressive JPEG DC scan references an undefined DC Huffman table.",
                  segStart,
                );
              }
            }
          }
          for (const sc of scanComps) {
            bitState[sc.compIndex * 64] = al;
          }
          scanRes = decodeProgressiveDcScan(
            reader,
            scanComps,
            mcuCols,
            mcuRows,
            restartInterval,
            ah,
            al,
            options?.signal,
            deadlineMs,
          );
        } else {
          const binding = scanComps[0]!;
          if (binding.acTable === undefined) {
            return err(
              "MALFORMED_CARRIER",
              "UNDEFINED_DHT",
              "Progressive JPEG AC scan references an undefined AC Huffman table.",
              segStart,
            );
          }
          const base = binding.compIndex * 64;
          for (let k = ss; k <= se; k++) {
            bitState[base + k] = al;
          }
          if (ah === 0) {
            scanRes = decodeProgressiveAcFirstScan(
              reader,
              binding,
              restartInterval,
              ss,
              se,
              al,
              options?.signal,
              deadlineMs,
            );
          } else {
            scanRes = decodeProgressiveAcRefineScan(
              reader,
              binding,
              restartInterval,
              ss,
              se,
              al,
              options?.signal,
              deadlineMs,
            );
          }
        }
      }

      if (!scanRes.ok) return scanRes;

      totalScanBytes += reader.scanBytesRead;
      pos = reader.pos;
      prefetchedMarker = scanRes.value;
      seenSos = true;
      continue;
    }

    // All other benign markers (DNL, etc.) are safely skipped by length.
  }

  if (!seenSof) {
    return err("MALFORMED_CARRIER", "MISSING_SOF", "JPEG stream contains no SOF frame header.");
  }
  if (!seenSos) {
    return err("MALFORMED_CARRIER", "MISSING_SOS", "JPEG stream contains no SOS scan data.");
  }
  if (!seenEoi) {
    return err("MALFORMED_CARRIER", "MISSING_EOI", "JPEG stream ended before EOI marker.");
  }
  if (
    (frameType === "SOF0" || frameType === "SOF1") &&
    seenSequentialComponents.size !== components.length
  ) {
    return err(
      "MALFORMED_CARRIER",
      "MISSING_COMPONENT_SCAN",
      "Sequential JPEG stream is missing scan data for one or more frame components.",
    );
  }

  // Verify all frame components have a defined quantization table and compute Baseline eligibility metrics.
  let allQuantTables8Bit = true;
  for (const comp of components) {
    const qt = quantTables[comp.quantTableId];
    if (qt === undefined) {
      return err(
        "MALFORMED_CARRIER",
        "UNDEFINED_DQT",
        "JPEG component references an undefined quantization table.",
      );
    }
    if (qt.precision !== 8) {
      allQuantTables8Bit = false;
    } else {
      for (let k = 0; k < 64; k++) {
        if (qt.values[k]! > 255) {
          allQuantTables8Bit = false;
          break;
        }
      }
    }
  }

  let maxAbsAcCoeff = 0;
  for (const comp of components) {
    const blocks = comp.blocks;
    const totalBlocks = comp.blocksW * comp.blocksH;
    for (let b = 0; b < totalBlocks; b++) {
      const base = b * 64;
      for (let k = 1; k < 64; k++) {
        const abs = Math.abs(blocks[base + k]!);
        if (abs > maxAbsAcCoeff) maxAbsAcCoeff = abs;
      }
    }
  }

  const allDcDiffsBaselineValid = checkAllDcDiffsBaselineValid(components, mcuCols, mcuRows);

  // Determine color space (grayscale, YCbCr, or Adobe APP14 / ASCII RGB).
  let colorSpace: JpegColorSpace;
  if (components.length === 1) {
    colorSpace = "grayscale";
  } else if (adobeTransform === 0) {
    colorSpace = "rgb";
  } else if (adobeTransform === 1) {
    colorSpace = "ycbcr";
  } else if (
    components[0]!.id === 0x52 &&
    components[1]!.id === 0x47 &&
    components[2]!.id === 0x42
  ) {
    colorSpace = "rgb";
  } else {
    colorSpace = "ycbcr";
  }

  if (exifApp1Count > 1) {
    const extraCount = exifApp1Count - 1;
    pushMetaField({
      key: "JPEG:AdditionalAPP1Exif",
      category: "identifier-sensitive",
      sensitive: true,
      value: `${extraCount} additional APP1 Exif segment(s) detected (${extraExifApp1Bytes} bytes, not parsed)`,
      container: "exif",
    });
  }

  if (comSegmentCount > 1) {
    const extraCount = comSegmentCount - 1;
    pushMetaField({
      key: "JPEG:AdditionalCOM",
      category: "descriptive",
      sensitive: true,
      value: `${extraCount} additional JPEG COM comment segment(s) detected (${extraComBytes} bytes)`,
      container: "exif",
    });
  }

  succeeded = true;
  return ok({
    width,
    height,
    fileBytes: bytes.length,
    frameType,
    colorSpace,
    subsampling: classifySubsampling(components),
    maxH,
    maxV,
    components,
    quantTables,
    allQuantTables8Bit,
    maxAbsAcCoeff,
    allDcDiffsBaselineValid,
    scanCount,
    restartInterval,
    adobeTransform,
    jfifDensity,
    exifOrientation: parsedExif?.orientation,
    parsedExif,
    ...(hasMalformedExif ? { hasMalformedExif: true } : {}),
    metadataFields,
  });
  } finally {
    if (!succeeded) {
      for (const comp of components) {
        comp.blocks.fill(0);
      }
    }
  }
}

/**
 * Reconstruct non-premultiplied RGBA8 pixels (`width * height * 4`) from a decoded
 * `DecodedJpegDct` grid using exact separable 8x8 IDCT and ITU-R BT.601 YCbCr -> RGB
 * (or grayscale / Adobe RGB passthrough).
 */
export function dctToRgba8(
  dct: DecodedJpegDct,
  options?: { readonly signal?: AbortSignal; readonly maxDurationMs?: number },
): Result<DecodedJpegRgba8> {
  const durationRes = resolveJpegDurationMs(options?.maxDurationMs);
  if (!durationRes.ok) return durationRes;
  const deadlineMs = performance.now() + durationRes.value;
  return dctToRgba8WithDeadline(dct, options?.signal, deadlineMs);
}

function dctToRgba8WithDeadline(
  dct: DecodedJpegDct,
  signal: AbortSignal | undefined,
  deadlineMs: number,
): Result<DecodedJpegRgba8> {
  if (signal?.aborted) {
    return err("CANCELLED", "DECODE_CANCELLED", "JPEG IDCT reconstruction cancelled.");
  }
  if (performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG IDCT reconstruction time limit exceeded.");
  }

  const { width, height, components, quantTables, maxH, maxV, colorSpace } = dct;
  const numComps = components.length;

  const qts: Uint16Array[] = [];
  for (let c = 0; c < numComps; c++) {
    const qt = quantTables[components[c]!.quantTableId];
    if (qt === undefined) {
      return err(
        "MALFORMED_CARRIER",
        "UNDEFINED_DQT",
        "JPEG component references an undefined quantization table.",
      );
    }
    qts.push(qt.values);
  }

  // Stream IDCT + color conversion one MCU row (8 or 16 image rows) at a time using
  // small per-component strip buffers (<= 384 KiB total even at maxWidth = 8,192),
  // eliminating the 48 MiB full-image spatial plane allocation at 16 Mpx.
  const strips: Uint8Array[] = [];
  const stripWidths: number[] = [];
  for (let c = 0; c < numComps; c++) {
    const comp = components[c]!;
    const stripW = comp.blocksW * 8;
    const stripH = comp.v * 8;
    strips.push(new Uint8Array(stripW * stripH));
    stripWidths.push(stripW);
  }

  const dctBuf = new Float64Array(64);
  const spatialBuf = new Float64Array(64);
  const scratchBuf = new Float64Array(64);
  const blockPixels = new Uint8Array(64);
  const rgba = new Uint8Array(width * height * 4);
  let succeeded = false;

  const decodeComponentStrip = (c: number, mcuRow: number): void => {
    const comp = components[c]!;
    const qtValues = qts[c]!;
    const strip = strips[c]!;
    const stripW = stripWidths[c]!;
    const blocks = comp.blocks;

    for (let v = 0; v < comp.v; v++) {
      const by = mcuRow * comp.v + v;
      if (by >= comp.blocksH) break;
      const dstBaseY = v * 8;
      for (let bx = 0; bx < comp.blocksW; bx++) {
        const blockOffset = (by * comp.blocksW + bx) * 64;
        dequantizeIdctBlockFromZigzag(
          blocks,
          blockOffset,
          qtValues,
          blockPixels,
          dctBuf,
          spatialBuf,
          scratchBuf,
        );
        const dstBaseX = bx * 8;
        for (let py = 0; py < 8; py++) {
          const dstRow = (dstBaseY + py) * stripW + dstBaseX;
          const srcRow = py * 8;
          strip[dstRow] = blockPixels[srcRow]!;
          strip[dstRow + 1] = blockPixels[srcRow + 1]!;
          strip[dstRow + 2] = blockPixels[srcRow + 2]!;
          strip[dstRow + 3] = blockPixels[srcRow + 3]!;
          strip[dstRow + 4] = blockPixels[srcRow + 4]!;
          strip[dstRow + 5] = blockPixels[srcRow + 5]!;
          strip[dstRow + 6] = blockPixels[srcRow + 6]!;
          strip[dstRow + 7] = blockPixels[srcRow + 7]!;
        }
      }
    }
  };

  try {
    const mcuHeight = maxV * 8;
    const mcuRows = Math.ceil(height / mcuHeight);

    if (numComps === 1) {
      const yStrip = strips[0]!;
      const yStripW = stripWidths[0]!;
      for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
        if ((mcuRow & 0x03) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "DECODE_CANCELLED", "JPEG IDCT reconstruction cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG IDCT reconstruction time limit exceeded.");
          }
        }
        decodeComponentStrip(0, mcuRow);
        const yStart = mcuRow * mcuHeight;
        const yEnd = Math.min(height, yStart + mcuHeight);
        for (let y = yStart; y < yEnd; y++) {
          const srcRow = (y - yStart) * yStripW;
          const dstRow = y * width * 4;
          for (let x = 0; x < width; x++) {
            const g = yStrip[srcRow + x]!;
            const o = dstRow + x * 4;
            rgba[o] = g;
            rgba[o + 1] = g;
            rgba[o + 2] = g;
            rgba[o + 3] = 255;
          }
        }
      }
      succeeded = true;
      return ok({ width, height, rgba, dct, exifOrientation: dct.exifOrientation });
    }

    const c0 = components[0]!;
    const c1 = components[1]!;
    const c2 = components[2]!;
    const s0 = strips[0]!;
    const s1 = strips[1]!;
    const s2 = strips[2]!;
    const w0 = stripWidths[0]!;
    const w1 = stripWidths[1]!;
    const w2 = stripWidths[2]!;

    const shiftX0 = c0.h === maxH ? 0 : 1;
    const shiftY0 = c0.v === maxV ? 0 : 1;
    const shiftX1 = c1.h === maxH ? 0 : 1;
    const shiftY1 = c1.v === maxV ? 0 : 1;
    const shiftX2 = c2.h === maxH ? 0 : 1;
    const shiftY2 = c2.v === maxV ? 0 : 1;

    if (colorSpace === "rgb") {
      for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
        if ((mcuRow & 0x03) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "DECODE_CANCELLED", "JPEG IDCT reconstruction cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG IDCT reconstruction time limit exceeded.");
          }
        }
        decodeComponentStrip(0, mcuRow);
        decodeComponentStrip(1, mcuRow);
        decodeComponentStrip(2, mcuRow);
        const yStart = mcuRow * mcuHeight;
        const yEnd = Math.min(height, yStart + mcuHeight);
        for (let y = yStart; y < yEnd; y++) {
          const localY = y - yStart;
          const row0 = (localY >>> shiftY0) * w0;
          const row1 = (localY >>> shiftY1) * w1;
          const row2 = (localY >>> shiftY2) * w2;
          const dstRow = y * width * 4;
          for (let x = 0; x < width; x++) {
            const o = dstRow + x * 4;
            rgba[o] = s0[row0 + (x >>> shiftX0)]!;
            rgba[o + 1] = s1[row1 + (x >>> shiftX1)]!;
            rgba[o + 2] = s2[row2 + (x >>> shiftX2)]!;
            rgba[o + 3] = 255;
          }
        }
      }
      succeeded = true;
      return ok({ width, height, rgba, dct, exifOrientation: dct.exifOrientation });
    }

    // Standard ITU-R BT.601 YCbCr -> RGB
    for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
      if ((mcuRow & 0x03) === 0) {
        if (signal?.aborted) {
          return err("CANCELLED", "DECODE_CANCELLED", "JPEG IDCT reconstruction cancelled.");
        }
        if (performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG IDCT reconstruction time limit exceeded.");
        }
      }
      decodeComponentStrip(0, mcuRow);
      decodeComponentStrip(1, mcuRow);
      decodeComponentStrip(2, mcuRow);
      const yStart = mcuRow * mcuHeight;
      const yEnd = Math.min(height, yStart + mcuHeight);
      for (let y = yStart; y < yEnd; y++) {
        const localY = y - yStart;
        const row0 = (localY >>> shiftY0) * w0;
        const row1 = (localY >>> shiftY1) * w1;
        const row2 = (localY >>> shiftY2) * w2;
        const dstRow = y * width * 4;
        for (let x = 0; x < width; x++) {
          const yy = s0[row0 + (x >>> shiftX0)]!;
          const cb = s1[row1 + (x >>> shiftX1)]! - 128;
          const cr = s2[row2 + (x >>> shiftX2)]! - 128;

          const r = Math.round(yy + 1.402 * cr);
          const g = Math.round(yy - 0.344136 * cb - 0.714136 * cr);
          const b = Math.round(yy + 1.772 * cb);

          const o = dstRow + x * 4;
          rgba[o] = r < 0 ? 0 : r > 255 ? 255 : r;
          rgba[o + 1] = g < 0 ? 0 : g > 255 ? 255 : g;
          rgba[o + 2] = b < 0 ? 0 : b > 255 ? 255 : b;
          rgba[o + 3] = 255;
        }
      }
    }

    succeeded = true;
    return ok({ width, height, rgba, dct, exifOrientation: dct.exifOrientation });
  } finally {
    wipeBytes(...strips, blockPixels);
    dctBuf.fill(0);
    spatialBuf.fill(0);
    scratchBuf.fill(0);
    if (!succeeded) {
      wipeBytes(rgba);
    }
  }
}

/**
 * Decode a JPEG file directly to non-premultiplied RGBA8 pixels (`width * height * 4`)
 * under `APP_JPEG_LIMITS`.
 */
export function decodeJpegToRgba8(
  input: Uint8Array,
  options?: JpegDecodeOptions,
): Result<DecodedJpegRgba8> {
  const durationRes = resolveJpegDurationMs(options?.maxDurationMs);
  if (!durationRes.ok) return durationRes;
  const deadlineMs = performance.now() + durationRes.value;
  const dctRes = decodeJpegDct(input, options);
  if (!dctRes.ok) return dctRes;
  const rgbaRes = dctToRgba8WithDeadline(dctRes.value, options?.signal, deadlineMs);
  if (!rgbaRes.ok) {
    for (const comp of dctRes.value.components) {
      comp.blocks.fill(0);
    }
  }
  return rgbaRes;
}
