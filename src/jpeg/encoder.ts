/**
 * Canonical Baseline (`SOF0`) pure-TypeScript ITU-T T.81 JPEG encoder.
 *
 * Features:
 * - Encodes quantized `Int16Array` DCT block grids directly with zero re-quantization
 *   using original 8-bit `DQT` tables + freshly computed frequency-optimal canonical
 *   `DHT` tables (ITU-T T.81 Annex K.2 — guaranteed to cover every emitted symbol
 *   with <= 16-bit codes and zero all-1s codewords).
 * - Emits standards-compliant `SOI -> APP0 (JFIF 1.01, density synced to DPI/EXIF)
 *   -> optional validated APP1 (Exif\0\0) -> DQT -> SOF0 -> DHT -> [DRI] -> SOS
 *   + 0xFF00 byte-stuffed entropy stream -> EOI`.
 * - Provides `encodeRgba8ToDct` and `encodeRgba8ToJpeg` (BT.601 RGB -> YCbCr `4:4:4`
 *   or `4:2:0`, separable 8x8 FDCT, Annex K quality `50..100` quantization, strict
 *   Baseline AC `[-1023, 1023]` and DC `[-1024, 1023]` clamping).
 *
 * Pure domain module: zero DOM, Canvas, network, storage, or external dependencies.
 */

import {
  EXIF_APP1_PREFIX,
  parseExifTiff,
  wrapExifApp1,
  type ParsedExif,
} from "../metadata/index.js";
import {
  APP_JPEG_LIMITS,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";
import { fdctQuantizeBlockToZigzag } from "./dct.js";
import { MAX_JPEG_CODEC_DURATION_MS } from "./decoder.js";
import {
  DEFAULT_JPEG_QUALITY,
  bitCategory,
  buildCanonicalHuffmanTable,
  buildQuantTableZigzag,
  encodeAdditionalBits,
  validateJpegQuality,
  type HuffmanEncodeTable,
} from "./tables.js";

export interface JpegQuantTableInput {
  /** 64 8-bit quantization values (`1..255`) in zigzag scan order. */
  readonly values: Uint16Array;
  readonly precision?: 8 | 16;
}

export interface JpegComponentEncodeInput {
  readonly id: number;
  readonly h: 1 | 2;
  readonly v: 1 | 2;
  readonly quantTableId: number;
  readonly blocksW: number;
  readonly blocksH: number;
  /** Quantized DCT blocks in strict block raster order `[(by * blocksW + bx) * 64 + k]` (zigzag `k = 0..63`). */
  readonly blocks: Int16Array;
}

export interface JpegDctEncodeInput {
  readonly width: number;
  readonly height: number;
  readonly components: readonly JpegComponentEncodeInput[];
  readonly quantTables: ReadonlyArray<JpegQuantTableInput | undefined>;
}

export interface JpegEncodeOptions {
  /** Optional DPI (`1..65535`) written to APP0 JFIF (units=1). Automatically synced with EXIF when omitted. */
  readonly dpi?: number;
  /** Optional EXIF APP1 payload (`"Exif\0\0" + TIFF` or raw `"II"/"MM"` TIFF). Omitted by default ("strip-all"). */
  readonly exifApp1Bytes?: Uint8Array;
  /** Optional restart interval in MCUs (`0..65535`, default `0` = disabled). */
  readonly restartInterval?: number;
  /** Maximum encoded JPEG output size in bytes (clamped to `APP_JPEG_LIMITS.maxFileBytes`). */
  readonly maxFileBytes?: number;
  /** Optional cooperative encoding time limit in milliseconds (`1..90000`). */
  readonly maxDurationMs?: number;
  readonly signal?: AbortSignal;
}

export interface JpegRgbaEncodeOptions extends JpegEncodeOptions {
  /** JPEG quality `50..100` (default `92`). */
  readonly quality?: number;
  /** Chroma subsampling (`"4:2:0"` or `"4:4:4"`, default `"4:2:0"`). */
  readonly subsampling?: "4:4:4" | "4:2:0";
}

const MAX_JPEG_APP1_PAYLOAD_BYTES = 65_533; // 65535 - 2-byte length field
const ABORT_CHECK_MASK = 0xff;
const WRITER_SEGMENT_BYTES = 262_144; // 256 KiB chunked writer segments (eliminates 48 MiB doubling spike)
const EMPTY_U8 = new Uint8Array(0);

function resolveEncodeDeadlineMs(maxDurationMs?: number): Result<number> {
  if (maxDurationMs === undefined) {
    return ok(Number.POSITIVE_INFINITY);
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
  return ok(performance.now() + maxDurationMs);
}

class BoundedByteWriter {
  private chunks: Uint8Array[] = [];
  private cur: Uint8Array;
  private curPos = 0;
  private len = 0;
  private readonly maxBytes: number;
  overflowed = false;

  constructor(initialCapacity: number, maxBytes: number) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
      throw new RangeError("BoundedByteWriter maxBytes must be a positive safe integer.");
    }
    this.maxBytes = maxBytes;
    const initCap = Number.isFinite(initialCapacity) ? Math.trunc(initialCapacity) : 4096;
    const firstCap = Math.min(Math.max(4096, Math.min(initCap, WRITER_SEGMENT_BYTES)), maxBytes);
    this.cur = new Uint8Array(firstCap);
    this.chunks.push(this.cur);
  }

  private allocNextSegment(): void {
    const remaining = this.maxBytes - this.len;
    const nextCap = Math.min(WRITER_SEGMENT_BYTES, remaining);
    this.cur = new Uint8Array(nextCap);
    this.curPos = 0;
    this.chunks.push(this.cur);
  }

  writeU8(v: number): void {
    if (this.overflowed) return;
    if (this.len >= this.maxBytes) {
      this.overflowed = true;
      return;
    }
    if (this.curPos === this.cur.length) {
      this.allocNextSegment();
    }
    this.cur[this.curPos++] = v & 0xff;
    this.len++;
  }

  writeU16BE(v: number): void {
    if (this.overflowed) return;
    if (this.len + 2 > this.maxBytes) {
      this.overflowed = true;
      return;
    }
    if (this.curPos + 2 <= this.cur.length) {
      this.cur[this.curPos++] = (v >>> 8) & 0xff;
      this.cur[this.curPos++] = v & 0xff;
      this.len += 2;
      return;
    }
    this.writeU8((v >>> 8) & 0xff);
    this.writeU8(v & 0xff);
  }

  writeBytes(data: Uint8Array): void {
    if (this.overflowed) return;
    const n = data.length;
    if (n === 0) return;
    if (this.len + n > this.maxBytes) {
      this.overflowed = true;
      return;
    }
    let offset = 0;
    while (offset < n) {
      if (this.curPos === this.cur.length) {
        this.allocNextSegment();
      }
      const avail = this.cur.length - this.curPos;
      const take = Math.min(avail, n - offset);
      this.cur.set(data.subarray(offset, offset + take), this.curPos);
      this.curPos += take;
      this.len += take;
      offset += take;
    }
  }

  toUint8Array(): Uint8Array {
    if (this.chunks.length === 1 && this.curPos === this.cur.length) {
      const exact = this.cur;
      this.chunks = [];
      this.cur = EMPTY_U8;
      this.curPos = 0;
      return exact;
    }
    const out = new Uint8Array(this.len);
    let offset = 0;
    const lastIdx = this.chunks.length - 1;
    for (let i = 0; i <= lastIdx; i++) {
      const seg = this.chunks[i]!;
      const segLen = i === lastIdx ? this.curPos : seg.length;
      if (segLen > 0) {
        out.set(seg.subarray(0, segLen), offset);
        offset += segLen;
        seg.fill(0, 0, segLen);
      }
    }
    this.chunks = [];
    this.cur = EMPTY_U8;
    this.curPos = 0;
    return out;
  }

  wipe(): void {
    const lastIdx = this.chunks.length - 1;
    for (let i = 0; i <= lastIdx; i++) {
      const seg = this.chunks[i]!;
      const segLen = i === lastIdx ? this.curPos : seg.length;
      if (segLen > 0) seg.fill(0, 0, segLen);
    }
    this.chunks = [];
    this.cur = EMPTY_U8;
    this.curPos = 0;
    this.len = 0;
  }
}

class JpegBitWriter {
  private readonly out: BoundedByteWriter;
  private bitBuf = 0;
  private bitCount = 0;

  constructor(out: BoundedByteWriter) {
    this.out = out;
  }

  writeBits(val: number, len: number): void {
    if (len === 0 || this.out.overflowed) return;
    this.bitBuf = (this.bitBuf << len) | (val & ((1 << len) - 1));
    this.bitCount += len;
    while (this.bitCount >= 8) {
      this.bitCount -= 8;
      const b = (this.bitBuf >>> this.bitCount) & 0xff;
      this.out.writeU8(b);
      if (b === 0xff) {
        this.out.writeU8(0x00);
      }
    }
    if (this.bitCount > 0) {
      this.bitBuf &= (1 << this.bitCount) - 1;
    } else {
      this.bitBuf = 0;
    }
  }

  /**
   * Flush trailing partial byte by padding with `1`-bits per ITU-T T.81 F.1.2.3.
   */
  flushToByteBoundary(): void {
    if (this.bitCount === 0 || this.out.overflowed) return;
    const pad = 8 - this.bitCount;
    const b = ((this.bitBuf << pad) | ((1 << pad) - 1)) & 0xff;
    this.out.writeU8(b);
    if (b === 0xff) {
      this.out.writeU8(0x00);
    }
    this.bitBuf = 0;
    this.bitCount = 0;
  }
}

function hasExifPrefix(bytes: Uint8Array): boolean {
  if (bytes.length < EXIF_APP1_PREFIX.length) return false;
  for (let i = 0; i < EXIF_APP1_PREFIX.length; i++) {
    if (bytes[i] !== EXIF_APP1_PREFIX[i]) return false;
  }
  return true;
}

function normalizeAndValidateExifApp1(
  input: Uint8Array,
): Result<{ readonly app1Bytes: Uint8Array; readonly parsed: ParsedExif }> {
  if (!isUint8Array(input) || isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "INVALID_EXIF_BUFFER", "EXIF APP1 input must be a non-shared Uint8Array.");
  }
  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  let app1Bytes: Uint8Array;
  if (hasExifPrefix(bytes)) {
    app1Bytes = bytes;
  } else {
    const wrapped = wrapExifApp1(bytes);
    if (!wrapped.ok) return wrapped;
    app1Bytes = wrapped.value;
  }

  if (app1Bytes.length > MAX_JPEG_APP1_PAYLOAD_BYTES || app1Bytes.length > APP_JPEG_LIMITS.maxExifBytes) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_LARGE",
      "EXIF APP1 payload exceeds maximum JPEG segment size.",
    );
  }

  const parsedRes = parseExifTiff(app1Bytes);
  if (!parsedRes.ok) return parsedRes;

  return ok({ app1Bytes, parsed: parsedRes.value });
}

function writeApp0Jfif(
  out: BoundedByteWriter,
  units: number,
  xDensity: number,
  yDensity: number,
): void {
  out.writeU8(0xff);
  out.writeU8(0xe0);
  out.writeU16BE(16); // length including 2-byte length field
  // "JFIF\0"
  out.writeU8(0x4a);
  out.writeU8(0x46);
  out.writeU8(0x49);
  out.writeU8(0x46);
  out.writeU8(0x00);
  // Version 1.01
  out.writeU8(0x01);
  out.writeU8(0x01);
  // Density units & X/Y density
  out.writeU8(units);
  out.writeU16BE(xDensity);
  out.writeU16BE(yDensity);
  // Thumbnail 0x0
  out.writeU8(0x00);
  out.writeU8(0x00);
}

function writeDqtSegment(
  out: BoundedByteWriter,
  referencedIds: readonly number[],
  quantTables: ReadonlyArray<JpegQuantTableInput | undefined>,
): void {
  // 1 byte (Pq|Tq) + 64 bytes per 8-bit table
  const segLen = 2 + referencedIds.length * 65;
  out.writeU8(0xff);
  out.writeU8(0xdb);
  out.writeU16BE(segLen);
  for (const id of referencedIds) {
    const qt = quantTables[id]!;
    out.writeU8(id & 0x0f); // Pq = 0 (8-bit)
    for (let k = 0; k < 64; k++) {
      out.writeU8(qt.values[k]! & 0xff);
    }
  }
}

function writeSof0Segment(
  out: BoundedByteWriter,
  width: number,
  height: number,
  components: readonly JpegComponentEncodeInput[],
): void {
  const segLen = 8 + components.length * 3;
  out.writeU8(0xff);
  out.writeU8(0xc0);
  out.writeU16BE(segLen);
  out.writeU8(8); // 8-bit sample precision
  out.writeU16BE(height);
  out.writeU16BE(width);
  out.writeU8(components.length);
  for (let i = 0; i < components.length; i++) {
    const comp = components[i]!;
    // Canonical JFIF component IDs ([1] or [1, 2, 3]): output always emits APP0 JFIF without Adobe APP14,
    // so normalizing IDs prevents Adobe APP14 transform=1 ['R','G','B'] inputs from decoding as RGB.
    out.writeU8(i + 1);
    out.writeU8(((comp.h & 0x0f) << 4) | (comp.v & 0x0f));
    out.writeU8(comp.quantTableId & 0x03);
  }
}

function writeDhtSegment(
  out: BoundedByteWriter,
  tables: ReadonlyArray<{ readonly tc: 0 | 1; readonly th: 0 | 1; readonly table: HuffmanEncodeTable }>,
): void {
  let payloadLen = 0;
  for (const entry of tables) {
    payloadLen += 1 + 16 + entry.table.values.length;
  }
  out.writeU8(0xff);
  out.writeU8(0xc4);
  out.writeU16BE(2 + payloadLen);
  for (const entry of tables) {
    out.writeU8(((entry.tc & 0x01) << 4) | (entry.th & 0x03));
    out.writeBytes(entry.table.bits);
    out.writeBytes(entry.table.values);
  }
}

function writeDriSegment(out: BoundedByteWriter, restartInterval: number): void {
  out.writeU8(0xff);
  out.writeU8(0xdd);
  out.writeU16BE(4);
  out.writeU16BE(restartInterval);
}

function writeSosSegment(
  out: BoundedByteWriter,
  components: readonly JpegComponentEncodeInput[],
): void {
  const segLen = 6 + components.length * 2;
  out.writeU8(0xff);
  out.writeU8(0xda);
  out.writeU16BE(segLen);
  out.writeU8(components.length);
  for (let i = 0; i < components.length; i++) {
    const th = i === 0 ? 0 : 1;
    out.writeU8(i + 1);
    out.writeU8((th << 4) | th);
  }
  out.writeU8(0); // Ss = 0
  out.writeU8(63); // Se = 63
  out.writeU8(0); // Ah = 0, Al = 0
}

function encodeBlockHuffman(
  bw: JpegBitWriter,
  blocks: Int16Array,
  blockOffset: number,
  inBounds: boolean,
  prevDc: Int32Array,
  compIdx: number,
  dcTable: HuffmanEncodeTable,
  acTable: HuffmanEncodeTable,
): void {
  if (!inBounds) {
    // Padding block outside [0..width) x [0..height): repeat previous DC (diff=0) + EOB.
    bw.writeBits(dcTable.codes[0]!, dcTable.lengths[0]!);
    bw.writeBits(acTable.codes[0x00]!, acTable.lengths[0x00]!);
    return;
  }

  const dc = blocks[blockOffset]!;
  const dcDiff = dc - prevDc[compIdx]!;
  prevDc[compIdx] = dc;
  const dcCat = bitCategory(dcDiff);
  bw.writeBits(dcTable.codes[dcCat]!, dcTable.lengths[dcCat]!);
  if (dcCat > 0) {
    bw.writeBits(encodeAdditionalBits(dcDiff, dcCat), dcCat);
  }

  let zeroRun = 0;
  for (let k = 1; k < 64; k++) {
    const ac = blocks[blockOffset + k]!;
    if (ac === 0) {
      zeroRun++;
      continue;
    }
    while (zeroRun >= 16) {
      bw.writeBits(acTable.codes[0xf0]!, acTable.lengths[0xf0]!);
      zeroRun -= 16;
    }
    const acCat = bitCategory(ac);
    const sym = (zeroRun << 4) | acCat;
    bw.writeBits(acTable.codes[sym]!, acTable.lengths[sym]!);
    bw.writeBits(encodeAdditionalBits(ac, acCat), acCat);
    zeroRun = 0;
  }
  if (zeroRun > 0) {
    bw.writeBits(acTable.codes[0x00]!, acTable.lengths[0x00]!);
  }
}

/**
 * Encode quantized `Int16Array` DCT block grids into a canonical Baseline (`SOF0`)
 * ITU-T T.81 JPEG using frequency-optimal canonical Huffman tables (`DHT`).
 */
export function encodeDctToBaselineJpeg(
  dct: JpegDctEncodeInput,
  options?: JpegEncodeOptions,
): Result<Uint8Array> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "ENCODE_CANCELLED", "JPEG encoding cancelled.");
  }
  const deadlineRes = resolveEncodeDeadlineMs(options?.maxDurationMs);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  const { width, height, components, quantTables } = dct;
  if (
    !Number.isSafeInteger(width) ||
    width < 1 ||
    width > APP_JPEG_LIMITS.maxWidth ||
    !Number.isSafeInteger(height) ||
    height < 1 ||
    height > APP_JPEG_LIMITS.maxHeight ||
    BigInt(width) * BigInt(height) > BigInt(APP_JPEG_LIMITS.maxPixels)
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_DIMENSIONS",
      "JPEG output dimensions exceed allowed limits.",
    );
  }

  const numComps = components.length;
  if (numComps !== 1 && numComps !== 3) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_COMPONENTS",
      "Baseline JPEG encoder supports 1 (grayscale) or 3 (YCbCr) components.",
    );
  }

  if (
    options?.maxFileBytes !== undefined &&
    (!Number.isSafeInteger(options.maxFileBytes) || options.maxFileBytes < 1)
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_LIMITS",
      "JPEG maxFileBytes must be a positive safe integer.",
    );
  }
  const effectiveMaxFileBytes =
    options?.maxFileBytes !== undefined
      ? Math.min(APP_JPEG_LIMITS.maxFileBytes, options.maxFileBytes)
      : APP_JPEG_LIMITS.maxFileBytes;

  const restartInterval = options?.restartInterval ?? 0;
  if (!Number.isSafeInteger(restartInterval) || restartInterval < 0 || restartInterval > 65_535) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_RESTART_INTERVAL",
      "JPEG restart interval must be an integer in [0..65535].",
    );
  }

  // Validate optional EXIF APP1 payload and compute synced JFIF APP0 density.
  let exifApp1: Uint8Array | undefined;
  let parsedExif: ParsedExif | undefined;
  if (options?.exifApp1Bytes !== undefined) {
    const exifRes = normalizeAndValidateExifApp1(options.exifApp1Bytes);
    if (!exifRes.ok) return exifRes;
    exifApp1 = exifRes.value.app1Bytes;
    parsedExif = exifRes.value.parsed;
  }

  let jfifUnits = 0;
  let jfifXDensity = 1;
  let jfifYDensity = 1;
  if (options?.dpi !== undefined) {
    if (!Number.isFinite(options.dpi) || options.dpi < 1 || options.dpi > 65_535) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_DPI",
        "JPEG DPI must be a finite number in [1..65535].",
      );
    }
  }
  if (parsedExif?.xResolution !== undefined || parsedExif?.yResolution !== undefined) {
    const xRes = parsedExif.xResolution ?? parsedExif.yResolution ?? 72;
    const yRes = parsedExif.yResolution ?? parsedExif.xResolution ?? 72;
    const unit = parsedExif.resolutionUnit ?? 2;
    jfifUnits = unit === 3 ? 2 : unit === 2 ? 1 : 0;
    jfifXDensity = Math.max(1, Math.min(65_535, Math.round(xRes)));
    jfifYDensity = Math.max(1, Math.min(65_535, Math.round(yRes)));
  } else if (options?.dpi !== undefined) {
    if (parsedExif?.resolutionUnit === 3) {
      jfifUnits = 2;
      const cmDensity = Math.max(1, Math.min(65_535, Math.round(options.dpi / 2.54)));
      jfifXDensity = cmDensity;
      jfifYDensity = cmDensity;
    } else {
      jfifUnits = 1;
      jfifXDensity = Math.round(options.dpi);
      jfifYDensity = Math.round(options.dpi);
    }
  }

  // Validate components, sampling factors, and 8-bit quantization tables.
  let maxH: 1 | 2 = 1;
  let maxV: 1 | 2 = 1;
  let sumHV = 0;
  const referencedQtIds = new Set<number>();
  const seenIds = new Set<number>();

  for (const comp of components) {
    if (seenIds.has(comp.id)) {
      return err("MALFORMED_CARRIER", "DUPLICATE_COMPONENT_ID", "Duplicate JPEG component ID.");
    }
    seenIds.add(comp.id);
    if ((comp.h !== 1 && comp.h !== 2) || (comp.v !== 1 && comp.v !== 2)) {
      return err("UNSUPPORTED_FORMAT", "UNSUPPORTED_SAMPLING_FACTOR", "Sampling factors H, V must be 1 or 2.");
    }
    sumHV += comp.h * comp.v;
    if (comp.h > maxH) maxH = comp.h;
    if (comp.v > maxV) maxV = comp.v;
    if (comp.quantTableId < 0 || comp.quantTableId > 3) {
      return err("MALFORMED_CARRIER", "INVALID_DQT_ID", "Quantization table ID must be in [0..3].");
    }
    referencedQtIds.add(comp.quantTableId);
  }
  if (sumHV > 10) {
    return err("MALFORMED_CARRIER", "MCU_BLOCKS_EXCEED_LIMIT", "MCU sum(H*V) exceeds 10.");
  }

  const sortedQtIds = Array.from(referencedQtIds).sort((a, b) => a - b);
  for (const qtId of sortedQtIds) {
    const qt = quantTables[qtId];
    if (!qt || qt.values.length !== 64) {
      return err("MALFORMED_CARRIER", "UNDEFINED_DQT", "Referenced JPEG quantization table is missing.");
    }
    if (qt.precision === 16) {
      return err(
        "UNSUPPORTED_FORMAT",
        "NON_BASELINE_DQT",
        "Baseline SOF0 encoder requires 8-bit quantization tables.",
      );
    }
    for (let k = 0; k < 64; k++) {
      const q = qt.values[k]!;
      if (q < 1 || q > 255) {
        return err(
          "MALFORMED_CARRIER",
          "NON_BASELINE_DQT",
          "Baseline SOF0 quantization table values must be in [1..255].",
        );
      }
    }
  }

  const mcuCols = Math.ceil(width / (maxH * 8));
  const mcuRows = Math.ceil(height / (maxV * 8));

  let totalBlocks = 0n;
  for (const comp of components) {
    const expectedBlocksW = Math.ceil(Math.ceil((width * comp.h) / maxH) / 8);
    const expectedBlocksH = Math.ceil(Math.ceil((height * comp.v) / maxV) / 8);
    if (comp.blocksW !== expectedBlocksW || comp.blocksH !== expectedBlocksH) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_BLOCK_GRID",
        "Component block dimensions do not match image dimensions and sampling factors.",
      );
    }
    if (comp.blocks.length !== comp.blocksW * comp.blocksH * 64) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_BLOCK_BUFFER",
        "Component DCT block array length does not match blocksW * blocksH * 64.",
      );
    }
    totalBlocks += BigInt(mcuCols) * BigInt(comp.h) * BigInt(mcuRows) * BigInt(comp.v);
  }
  if (totalBlocks > BigInt(APP_JPEG_LIMITS.maxTotalDctBlocks)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_DCT_BLOCKS", "Total DCT blocks exceed safety limit.");
  }

  // Pass 1: Count exact DC and AC Huffman symbol frequencies (using Float64Array to avoid u32 overflow)
  // and verify all DC diffs fit [-2047, 2047] and all ACs fit [-1023, 1023].
  const dcFreqs = [new Float64Array(256), new Float64Array(256)] as const;
  const acFreqs = [new Float64Array(256), new Float64Array(256)] as const;
  const prevDc = new Int32Array(numComps);
  let mcuIndex = 0;

  for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
    for (let mcuCol = 0; mcuCol < mcuCols; mcuCol++) {
      if ((mcuIndex & ABORT_CHECK_MASK) === 0) {
        if (options?.signal?.aborted) {
          return err("CANCELLED", "ENCODE_CANCELLED", "JPEG encoding cancelled.");
        }
        if (performance.now() >= deadlineMs) {
          return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
        }
      }
      if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
        prevDc.fill(0);
      }

      for (let c = 0; c < numComps; c++) {
        const comp = components[c]!;
        const th = c === 0 ? 0 : 1;
        const dcF = dcFreqs[th]!;
        const acF = acFreqs[th]!;
        const blocks = comp.blocks;

        for (let v = 0; v < comp.v; v++) {
          const by = mcuRow * comp.v + v;
          for (let h = 0; h < comp.h; h++) {
            const bx = mcuCol * comp.h + h;
            if (bx >= comp.blocksW || by >= comp.blocksH) {
              dcF[0] = dcF[0]! + 1;
              acF[0x00] = acF[0x00]! + 1;
              continue;
            }

            const base = (by * comp.blocksW + bx) * 64;
            const dc = blocks[base]!;
            const dcDiff = dc - prevDc[c]!;
            if (dcDiff < -2047 || dcDiff > 2047) {
              return err(
                "MALFORMED_CARRIER",
                "BASELINE_COEFF_OUT_OF_RANGE",
                "JPEG DC difference exceeds Baseline SOF0 category limit ([-2047, 2047]).",
              );
            }
            prevDc[c] = dc;
            const dcCat = bitCategory(dcDiff);
            dcF[dcCat] = dcF[dcCat]! + 1;

            let zeroRun = 0;
            for (let k = 1; k < 64; k++) {
              const ac = blocks[base + k]!;
              if (ac < -1023 || ac > 1023) {
                return err(
                  "MALFORMED_CARRIER",
                  "BASELINE_COEFF_OUT_OF_RANGE",
                  "JPEG AC coefficient exceeds Baseline SOF0 category limit ([-1023, 1023]).",
                );
              }
              if (ac === 0) {
                zeroRun++;
                continue;
              }
              while (zeroRun >= 16) {
                acF[0xf0] = acF[0xf0]! + 1;
                zeroRun -= 16;
              }
              const acCat = bitCategory(ac);
              const sym = (zeroRun << 4) | acCat;
              acF[sym] = acF[sym]! + 1;
              zeroRun = 0;
            }
            if (zeroRun > 0) {
              acF[0x00] = acF[0x00]! + 1;
            }
          }
        }
      }
      mcuIndex++;
    }
  }

  // Build frequency-optimal canonical Huffman tables (guaranteed <= 16-bit codes, no all-1s).
  const dcTable0 = buildCanonicalHuffmanTable(dcFreqs[0]);
  const acTable0 = buildCanonicalHuffmanTable(acFreqs[0]);
  const dcTable1 = numComps === 3 ? buildCanonicalHuffmanTable(dcFreqs[1]) : undefined;
  const acTable1 = numComps === 3 ? buildCanonicalHuffmanTable(acFreqs[1]) : undefined;

  const dhtEntries: Array<{ readonly tc: 0 | 1; readonly th: 0 | 1; readonly table: HuffmanEncodeTable }> = [
    { tc: 0, th: 0, table: dcTable0 },
    { tc: 1, th: 0, table: acTable0 },
  ];
  if (dcTable1 && acTable1) {
    dhtEntries.push({ tc: 0, th: 1, table: dcTable1 });
    dhtEntries.push({ tc: 1, th: 1, table: acTable1 });
  }

  // Estimate initial segment size cleanly (capped to 256 KiB per chunked segment).
  const estSize = Math.min(
    effectiveMaxFileBytes,
    Math.max(4096, Math.trunc(Number(totalBlocks) * 16) + 2048 + (exifApp1?.length ?? 0)),
  );
  const out = new BoundedByteWriter(estSize, effectiveMaxFileBytes);

  try {
    // SOI
    out.writeU8(0xff);
    out.writeU8(0xd8);

    // APP0 (JFIF 1.01)
    writeApp0Jfif(out, jfifUnits, jfifXDensity, jfifYDensity);

    // Optional validated APP1 (Exif\0\0)
    if (exifApp1 !== undefined) {
      out.writeU8(0xff);
      out.writeU8(0xe1);
      out.writeU16BE(2 + exifApp1.length);
      out.writeBytes(exifApp1);
    }

    // DQT, SOF0, DHT, optional DRI, SOS
    writeDqtSegment(out, sortedQtIds, quantTables);
    writeSof0Segment(out, width, height, components);
    writeDhtSegment(out, dhtEntries);
    if (restartInterval > 0) {
      writeDriSegment(out, restartInterval);
    }
    writeSosSegment(out, components);

    // Pass 2: Emit entropy-coded bitstream with 0xFF -> 0xFF 0x00 stuffing.
    const bw = new JpegBitWriter(out);
    prevDc.fill(0);
    mcuIndex = 0;
    let rstCounter = 0;

    for (let mcuRow = 0; mcuRow < mcuRows; mcuRow++) {
      for (let mcuCol = 0; mcuCol < mcuCols; mcuCol++) {
        if ((mcuIndex & ABORT_CHECK_MASK) === 0) {
          if (options?.signal?.aborted) {
            return err("CANCELLED", "ENCODE_CANCELLED", "JPEG encoding cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
          }
          if (out.overflowed) {
            return err(
              "RESOURCE_LIMIT",
              "FILE_TOO_LARGE",
              "Encoded JPEG exceeds maximum allowed file size.",
            );
          }
        }

        if (restartInterval > 0 && mcuIndex > 0 && mcuIndex % restartInterval === 0) {
          bw.flushToByteBoundary();
          out.writeU8(0xff);
          out.writeU8(0xd0 + (rstCounter & 7));
          rstCounter++;
          prevDc.fill(0);
        }

        for (let c = 0; c < numComps; c++) {
          const comp = components[c]!;
          const dcT = c === 0 ? dcTable0 : dcTable1!;
          const acT = c === 0 ? acTable0 : acTable1!;
          for (let v = 0; v < comp.v; v++) {
            const by = mcuRow * comp.v + v;
            for (let h = 0; h < comp.h; h++) {
              const bx = mcuCol * comp.h + h;
              const inBounds = bx < comp.blocksW && by < comp.blocksH;
              const blockOffset = inBounds ? (by * comp.blocksW + bx) * 64 : 0;
              encodeBlockHuffman(bw, comp.blocks, blockOffset, inBounds, prevDc, c, dcT, acT);
            }
          }
        }
        mcuIndex++;
      }
    }

    bw.flushToByteBoundary();

    // EOI
    out.writeU8(0xff);
    out.writeU8(0xd9);

    if (out.overflowed) {
      return err(
        "RESOURCE_LIMIT",
        "FILE_TOO_LARGE",
        "Encoded JPEG exceeds maximum allowed file size.",
      );
    }

    return ok(out.toUint8Array());
  } finally {
    out.wipe();
  }
}

/**
 * Convert non-premultiplied RGBA8 pixels into a Baseline-valid quantized `JpegDctEncodeInput`
 * using streaming MCU-block ITU-R BT.601 RGB -> YCbCr (`4:4:4` or `4:2:0`), exact separable
 * 8x8 FDCT, and Annex K quantization tables scaled by `quality` (`50..100`, default `92`).
 *
 * Uses strictly three reusable 64-element Float64Array scratch buffers (1.5 KiB total)
 * instead of allocating full-image Float64 YCbCr planes (avoids ~384 MiB RAM spike at 16 Mpx).
 */
export function encodeRgba8ToDct(
  width: number,
  height: number,
  rgbaInput: Uint8Array,
  options?: {
    readonly quality?: number;
    readonly subsampling?: "4:4:4" | "4:2:0";
    readonly signal?: AbortSignal;
    readonly maxDurationMs?: number;
  },
): Result<JpegDctEncodeInput> {
  if (!isUint8Array(rgbaInput) || isSharedBuffer(rgbaInput)) {
    return err("UNSUPPORTED_FORMAT", "INVALID_RGBA_BUFFER", "RGBA8 input must be a non-shared Uint8Array.");
  }
  const raw: ArrayBufferView = rgbaInput;
  const rgba =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  if (options?.signal?.aborted) {
    return err("CANCELLED", "ENCODE_CANCELLED", "JPEG FDCT encoding cancelled.");
  }
  const deadlineRes = resolveEncodeDeadlineMs(options?.maxDurationMs);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  if (
    !Number.isSafeInteger(width) ||
    width < 1 ||
    width > APP_JPEG_LIMITS.maxWidth ||
    !Number.isSafeInteger(height) ||
    height < 1 ||
    height > APP_JPEG_LIMITS.maxHeight ||
    BigInt(width) * BigInt(height) > BigInt(APP_JPEG_LIMITS.maxPixels)
  ) {
    return err("RESOURCE_LIMIT", "INVALID_DIMENSIONS", "Image dimensions exceed JPEG limits.");
  }
  if (rgba.length !== width * height * 4) {
    return err("MALFORMED_CARRIER", "INVALID_RGBA_LENGTH", "RGBA8 buffer length does not match width * height * 4.");
  }

  const qualityRes = validateJpegQuality(options?.quality ?? DEFAULT_JPEG_QUALITY);
  if (!qualityRes.ok) return qualityRes;
  const quality = qualityRes.value;

  const subsampling = options?.subsampling ?? "4:2:0";
  if (subsampling !== "4:4:4" && subsampling !== "4:2:0") {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_SUBSAMPLING",
      "JPEG chroma subsampling must be '4:2:0' or '4:4:4'.",
    );
  }

  const yBlocksW = Math.ceil(width / 8);
  const yBlocksH = Math.ceil(height / 8);
  const cBlocksW = subsampling === "4:2:0" ? Math.ceil(Math.ceil(width / 2) / 8) : yBlocksW;
  const cBlocksH = subsampling === "4:2:0" ? Math.ceil(Math.ceil(height / 2) / 8) : yBlocksH;

  const totalBlocks =
    BigInt(yBlocksW) * BigInt(yBlocksH) + 2n * BigInt(cBlocksW) * BigInt(cBlocksH);
  if (totalBlocks > BigInt(APP_JPEG_LIMITS.maxTotalDctBlocks)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_DCT_BLOCKS", "Total DCT blocks exceed safety limit.");
  }

  const lumaQt = buildQuantTableZigzag(false, quality);
  const chromaQt = buildQuantTableZigzag(true, quality);

  const yBlocks = new Int16Array(yBlocksW * yBlocksH * 64);
  const cbBlocks = new Int16Array(cBlocksW * cBlocksH * 64);
  const crBlocks = new Int16Array(cBlocksW * cBlocksH * 64);

  // Three reusable 64-element Float64 scratch arrays (1,536 bytes < 2 KiB total).
  // fdctQuantizeBlockToZigzag safely supports in-place spatialSamples === dctBuf aliasing.
  const bufA = new Float64Array(64);
  const bufB = new Float64Array(64);
  const scratchBuf = new Float64Array(64);
  const maxX = width - 1;
  const maxY = height - 1;
  const rowStride = width * 4;
  const signal = options?.signal;
  let succeeded = false;

  try {
    if (subsampling === "4:4:4") {
      for (let by = 0; by < yBlocksH; by++) {
        if ((by & 0x0f) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "ENCODE_CANCELLED", "JPEG FDCT encoding cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG FDCT encoding time limit exceeded.");
          }
        }
        const baseY = by * 8;
        for (let bx = 0; bx < yBlocksW; bx++) {
          const baseX = bx * 8;
          const blockOffset = (by * yBlocksW + bx) * 64;

          // 1. Edge-replicated BT.601 Y block -> FDCT + quantize directly into yBlocks
          for (let py = 0; py < 8; py++) {
            const sy = baseY + py < height ? baseY + py : maxY;
            const srcRow = sy * rowStride;
            const dstRow = py * 8;
            for (let px = 0; px < 8; px++) {
              const sx = baseX + px < width ? baseX + px : maxX;
              const p = srcRow + sx * 4;
              const yy = 0.299 * rgba[p]! + 0.587 * rgba[p + 1]! + 0.114 * rgba[p + 2]!;
              bufA[dstRow + px] = yy < 0 ? 0 : yy > 255 ? 255 : yy;
            }
          }
          fdctQuantizeBlockToZigzag(bufA, lumaQt, yBlocks, blockOffset, bufA, scratchBuf);

          // 2. Edge-replicated BT.601 Cb & Cr blocks -> FDCT + quantize directly into cbBlocks/crBlocks
          for (let py = 0; py < 8; py++) {
            const sy = baseY + py < height ? baseY + py : maxY;
            const srcRow = sy * rowStride;
            const dstRow = py * 8;
            for (let px = 0; px < 8; px++) {
              const sx = baseX + px < width ? baseX + px : maxX;
              const p = srcRow + sx * 4;
              const r = rgba[p]!;
              const g = rgba[p + 1]!;
              const b = rgba[p + 2]!;
              const cb = -0.168736 * r - 0.331264 * g + 0.5 * b + 128;
              const cr = 0.5 * r - 0.418688 * g - 0.081312 * b + 128;
              const dst = dstRow + px;
              bufA[dst] = cb < 0 ? 0 : cb > 255 ? 255 : cb;
              bufB[dst] = cr < 0 ? 0 : cr > 255 ? 255 : cr;
            }
          }
          fdctQuantizeBlockToZigzag(bufA, chromaQt, cbBlocks, blockOffset, bufA, scratchBuf);
          fdctQuantizeBlockToZigzag(bufB, chromaQt, crBlocks, blockOffset, bufB, scratchBuf);
        }
      }
    } else {
      // 4:2:0 streaming 16x16 MCU blocks: up to 4 Y blocks + 1 box-averaged Cb block + 1 Cr block.
      for (let mcuRow = 0; mcuRow < cBlocksH; mcuRow++) {
        if ((mcuRow & 0x0f) === 0) {
          if (signal?.aborted) {
            return err("CANCELLED", "ENCODE_CANCELLED", "JPEG FDCT encoding cancelled.");
          }
          if (performance.now() >= deadlineMs) {
            return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG FDCT encoding time limit exceeded.");
          }
        }
        for (let mcuCol = 0; mcuCol < cBlocksW; mcuCol++) {
          // 1. Up to four 8x8 Y blocks inside this 16x16 MCU
          for (let subY = 0; subY < 2; subY++) {
            const by = mcuRow * 2 + subY;
            if (by >= yBlocksH) continue;
            const baseY = by * 8;
            for (let subX = 0; subX < 2; subX++) {
              const bx = mcuCol * 2 + subX;
              if (bx >= yBlocksW) continue;
              const baseX = bx * 8;
              for (let py = 0; py < 8; py++) {
                const sy = baseY + py < height ? baseY + py : maxY;
                const srcRow = sy * rowStride;
                const dstRow = py * 8;
                for (let px = 0; px < 8; px++) {
                  const sx = baseX + px < width ? baseX + px : maxX;
                  const p = srcRow + sx * 4;
                  const yy = 0.299 * rgba[p]! + 0.587 * rgba[p + 1]! + 0.114 * rgba[p + 2]!;
                  bufA[dstRow + px] = yy < 0 ? 0 : yy > 255 ? 255 : yy;
                }
              }
              fdctQuantizeBlockToZigzag(
                bufA,
                lumaQt,
                yBlocks,
                (by * yBlocksW + bx) * 64,
                bufA,
                scratchBuf,
              );
            }
          }

          // 2. 2x2 box-averaged edge-replicated BT.601 Cb & Cr 8x8 blocks
          const baseCy = mcuRow * 8;
          const baseCx = mcuCol * 8;
          for (let py = 0; py < 8; py++) {
            const cy = baseCy + py;
            const y0 = cy * 2 < maxY ? cy * 2 : maxY;
            const y1 = cy * 2 + 1 < maxY ? cy * 2 + 1 : maxY;
            const row0 = y0 * rowStride;
            const row1 = y1 * rowStride;
            const dstRow = py * 8;
            for (let px = 0; px < 8; px++) {
              const cx = baseCx + px;
              const x0 = cx * 2 < maxX ? cx * 2 : maxX;
              const x1 = cx * 2 + 1 < maxX ? cx * 2 + 1 : maxX;

              const p00 = row0 + x0 * 4;
              const p01 = row0 + x1 * 4;
              const p10 = row1 + x0 * 4;
              const p11 = row1 + x1 * 4;

              const rAvg = (rgba[p00]! + rgba[p01]! + rgba[p10]! + rgba[p11]!) * 0.25;
              const gAvg = (rgba[p00 + 1]! + rgba[p01 + 1]! + rgba[p10 + 1]! + rgba[p11 + 1]!) * 0.25;
              const bAvg = (rgba[p00 + 2]! + rgba[p01 + 2]! + rgba[p10 + 2]! + rgba[p11 + 2]!) * 0.25;

              const cb = -0.168736 * rAvg - 0.331264 * gAvg + 0.5 * bAvg + 128;
              const cr = 0.5 * rAvg - 0.418688 * gAvg - 0.081312 * bAvg + 128;
              const dst = dstRow + px;
              bufA[dst] = cb < 0 ? 0 : cb > 255 ? 255 : cb;
              bufB[dst] = cr < 0 ? 0 : cr > 255 ? 255 : cr;
            }
          }
          const chromaOffset = (mcuRow * cBlocksW + mcuCol) * 64;
          fdctQuantizeBlockToZigzag(bufA, chromaQt, cbBlocks, chromaOffset, bufA, scratchBuf);
          fdctQuantizeBlockToZigzag(bufB, chromaQt, crBlocks, chromaOffset, bufB, scratchBuf);
        }
      }
    }

    const yHv: 1 | 2 = subsampling === "4:2:0" ? 2 : 1;
    succeeded = true;

    return ok({
      width,
      height,
      components: [
        { id: 1, h: yHv, v: yHv, quantTableId: 0, blocksW: yBlocksW, blocksH: yBlocksH, blocks: yBlocks },
        { id: 2, h: 1, v: 1, quantTableId: 1, blocksW: cBlocksW, blocksH: cBlocksH, blocks: cbBlocks },
        { id: 3, h: 1, v: 1, quantTableId: 1, blocksW: cBlocksW, blocksH: cBlocksH, blocks: crBlocks },
      ],
      quantTables: [
        { values: lumaQt, precision: 8 },
        { values: chromaQt, precision: 8 },
      ],
    });
  } finally {
    bufA.fill(0);
    bufB.fill(0);
    scratchBuf.fill(0);
    if (!succeeded) {
      yBlocks.fill(0);
      cbBlocks.fill(0);
      crBlocks.fill(0);
    }
  }
}

/**
 * Encode non-premultiplied RGBA8 pixels directly to a canonical Baseline (`SOF0`) JPEG.
 */
export function encodeRgba8ToJpeg(
  width: number,
  height: number,
  rgba: Uint8Array,
  options?: JpegRgbaEncodeOptions,
): Result<Uint8Array> {
  const deadlineRes = resolveEncodeDeadlineMs(options?.maxDurationMs);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  const dctRes = encodeRgba8ToDct(width, height, rgba, {
    quality: options?.quality,
    subsampling: options?.subsampling,
    signal: options?.signal,
    maxDurationMs: options?.maxDurationMs,
  });
  if (!dctRes.ok) return dctRes;

  try {
    let remainingDurationMs: number | undefined;
    if (options?.maxDurationMs !== undefined) {
      const rem = deadlineMs - performance.now();
      if (rem <= 0) {
        return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
      }
      remainingDurationMs = Math.max(1, Math.min(MAX_JPEG_CODEC_DURATION_MS, Math.ceil(rem)));
    }
    return encodeDctToBaselineJpeg(dctRes.value, {
      ...options,
      ...(remainingDurationMs !== undefined ? { maxDurationMs: remainingDurationMs } : {}),
    });
  } finally {
    for (const comp of dctRes.value.components) {
      comp.blocks.fill(0);
    }
  }
}
