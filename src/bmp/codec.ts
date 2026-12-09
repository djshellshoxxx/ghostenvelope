/**
 * Bounded pure-TypeScript BMP decoder (1/4/8/16/24/32-bit) and canonical
 * 24-bit BI_RGB / 32-bit BITMAPV4HEADER (LCS_sRGB) encoder.
 *
 * Strictly conforms to docs/CARRIER_FORMATS.md §4:
 * - Zero Canvas / DOM / network / storage / external npm dependencies.
 * - Rejects SharedArrayBuffer-backed inputs fail-closed (`UNSUPPORTED_FORMAT`).
 * - Enforces APP_BMP_LIMITS (65 MiB file, 8192x8192, 16 Mpx, 128 MiB decoded).
 * - Guards against INT32_MIN height negation overflow, bitfield mask overlap /
 *   non-contiguity / width overflow, palette OOB (`BAD_PALETTE_INDEX`), and
 *   BigInt row-stride / pixel-array overruns BEFORE allocating output buffers.
 * - Applies 32-bit BI_RGB RGBX all-zero-alpha normalization heuristic.
 * - Cooperative AbortSignal checks every 64 rows with wiped buffers on failure.
 */

import {
  APP_BMP_LIMITS,
  BMP_MAGIC,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";

export const BMP_BI_RGB = 0 as const;
export const BMP_BI_BITFIELDS = 3 as const;
export const BMP_BI_ALPHABITFIELDS = 6 as const;
export const BMP_LCS_SRGB = 0x73524742 as const; // 'sRGB' in Windows GDI

const BMP_FILE_HEADER_BYTES = 14;
const BMP_MIN_HEADER_BYTES = 54; // 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER
const BMP_V4_HEADER_BYTES = 108;
const BMP_V4_PIXEL_OFFSET = BMP_FILE_HEADER_BYTES + BMP_V4_HEADER_BYTES; // 122
const INT32_MIN = -2_147_483_648;
const ABORT_CHECK_ROW_MASK = 63; // Cooperative AbortSignal check every 64 rows.

const VALID_DIB_HEADER_SIZES = new Set<number>([40, 52, 56, 108, 124]);
const VALID_BI_RGB_BIT_COUNTS = new Set<number>([1, 4, 8, 16, 24, 32]);

export type BmpBitCount = 1 | 4 | 8 | 16 | 24 | 32;
export type BmpCompression = 0 | 3 | 6;
export type BmpDibHeaderSize = 40 | 52 | 56 | 108 | 124;

export interface BmpLimits {
  readonly maxFileBytes: number;
  readonly maxWidth: number;
  readonly maxHeight: number;
  readonly maxPixels: number;
  readonly maxDecodedBytes: number;
}

export interface BmpCodecOptions {
  readonly limits?: Partial<BmpLimits>;
  readonly signal?: AbortSignal;
}

export interface BmpEncodeOptions {
  readonly pixelsPerMeterX?: number;
  readonly pixelsPerMeterY?: number;
  readonly dpi?: number;
  readonly signal?: AbortSignal;
}

export interface BmpInfo {
  readonly width: number;
  readonly height: number;
  readonly topDown: boolean;
  readonly bitCount: BmpBitCount;
  readonly compression: BmpCompression;
  readonly dibHeaderSize: BmpDibHeaderSize;
  readonly bfOffBits: number;
  readonly paletteCount: number;
  readonly pixelsPerMeterX: number;
  readonly pixelsPerMeterY: number;
  readonly hasAlpha: boolean;
  readonly normalizedRgbxAlpha: boolean;
  readonly fileBytes: number;
}

export interface DecodedBmpImage {
  readonly width: number;
  readonly height: number;
  /** Non-premultiplied RGBA8 pixels (`width * height * 4` bytes). */
  readonly rgba: Uint8Array;
  readonly hasAlpha: boolean;
  readonly info: BmpInfo;
}

interface ChannelMaskInfo {
  readonly mask: number;
  readonly shift: number;
  readonly bits: number;
  readonly maxVal: number;
}

interface ParsedBitfields {
  readonly r: ChannelMaskInfo;
  readonly g: ChannelMaskInfo;
  readonly b: ChannelMaskInfo;
  readonly a: ChannelMaskInfo | null;
}

interface ParsedBmpHeaderInternal {
  readonly width: number;
  readonly height: number;
  readonly topDown: boolean;
  readonly bitCount: BmpBitCount;
  readonly compression: BmpCompression;
  readonly dibHeaderSize: BmpDibHeaderSize;
  readonly bfOffBits: number;
  readonly paletteOffset: number;
  readonly paletteCount: number;
  readonly pixelsPerMeterX: number;
  readonly pixelsPerMeterY: number;
  readonly rowStride: number;
  readonly bitfields: ParsedBitfields | null;
}

function readU16LE(bytes: Uint8Array, offset: number): number {
  return bytes[offset]! | (bytes[offset + 1]! << 8);
}

function readU32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

function readI32LE(bytes: Uint8Array, offset: number): number {
  return (
    bytes[offset]! |
    (bytes[offset + 1]! << 8) |
    (bytes[offset + 2]! << 16) |
    (bytes[offset + 3]! << 24)
  );
}

function writeU16LE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >>> 8) & 0xff;
}

function writeU32LE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >>> 8) & 0xff;
  bytes[offset + 2] = (value >>> 16) & 0xff;
  bytes[offset + 3] = (value >>> 24) & 0xff;
}

function resolveBmpLimits(overrides?: Partial<BmpLimits>): BmpLimits {
  if (!overrides) return APP_BMP_LIMITS;
  const keys: readonly (keyof BmpLimits)[] = [
    "maxFileBytes",
    "maxWidth",
    "maxHeight",
    "maxPixels",
    "maxDecodedBytes",
  ];
  const out: Record<keyof BmpLimits, number> = { ...APP_BMP_LIMITS };
  for (const key of keys) {
    const v = overrides[key];
    if (v === undefined) continue;
    if (!Number.isSafeInteger(v) || v < 1 || v > APP_BMP_LIMITS[key]) {
      throw new RangeError(`invalid BMP limit: ${key}`);
    }
    out[key] = v;
  }
  return out;
}

/**
 * Fast non-allocating magic check for BMP (`"BM"`, `0x42 0x4D`).
 */
export function matchesBmpMagic(bytes: Uint8Array): boolean {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) return false;
  return bytes.length >= 2 && bytes[0] === BMP_MAGIC[0] && bytes[1] === BMP_MAGIC[1];
}

/**
 * Parse and validate a contiguous channel bitmask within `bitWidth` (`16` or `32`).
 * Returns `null` if the mask is zero, non-contiguous, or exceeds `bitWidth`.
 */
function parseContiguousChannelMask(mask: number, bitWidth: 16 | 32): ChannelMaskInfo | null {
  const unsigned = mask >>> 0;
  if (unsigned === 0) return null;
  if (bitWidth === 16 && (unsigned & 0xffff0000) !== 0) {
    return null;
  }
  let shift = 0;
  let m = unsigned;
  while ((m & 1) === 0) {
    m >>>= 1;
    shift++;
  }
  let bits = 0;
  while ((m & 1) === 1) {
    m >>>= 1;
    bits++;
  }
  if (m !== 0) {
    // Non-contiguous bitmask (e.g., 0x0500).
    return null;
  }
  if (shift + bits > bitWidth) {
    return null;
  }
  const maxVal = bits === 32 ? 0xffffffff : ((1 << bits) - 1) >>> 0;
  return { mask: unsigned, shift, bits, maxVal };
}

function validateBitfieldMasks(
  rMaskRaw: number,
  gMaskRaw: number,
  bMaskRaw: number,
  aMaskRaw: number,
  bitWidth: 16 | 32,
): Result<ParsedBitfields> {
  const rMask = rMaskRaw >>> 0;
  const gMask = gMaskRaw >>> 0;
  const bMask = bMaskRaw >>> 0;
  const aMask = aMaskRaw >>> 0;

  const r = parseContiguousChannelMask(rMask, bitWidth);
  const g = parseContiguousChannelMask(gMask, bitWidth);
  const b = parseContiguousChannelMask(bMask, bitWidth);
  if (r === null || g === null || b === null) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_BITFIELDS_MASK",
      "BMP bitfield masks must be non-zero, contiguous, and within bit depth.",
      54,
    );
  }

  let a: ChannelMaskInfo | null = null;
  if (aMask !== 0) {
    a = parseContiguousChannelMask(aMask, bitWidth);
    if (a === null) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_BITFIELDS_MASK",
        "BMP alpha bitfield mask must be contiguous and within bit depth.",
        66,
      );
    }
  }

  if (
    (rMask & gMask) !== 0 ||
    (rMask & bMask) !== 0 ||
    (gMask & bMask) !== 0 ||
    (rMask & aMask) !== 0 ||
    (gMask & aMask) !== 0 ||
    (bMask & aMask) !== 0
  ) {
    return err(
      "MALFORMED_CARRIER",
      "OVERLAPPING_BITFIELDS_MASK",
      "BMP channel bitfield masks must not overlap.",
      54,
    );
  }

  return ok({ r, g, b, a });
}

function extractMaskedChannel8(pixel: number, info: ChannelMaskInfo): number {
  const v = ((pixel & info.mask) >>> info.shift) >>> 0;
  if (info.bits === 8) return v;
  if (info.bits < 8) return Math.round((v * 255) / info.maxVal);
  return (v >>> (info.bits - 8)) & 0xff;
}

const MASK_555: ParsedBitfields = {
  r: { mask: 0x7c00, shift: 10, bits: 5, maxVal: 31 },
  g: { mask: 0x03e0, shift: 5, bits: 5, maxVal: 31 },
  b: { mask: 0x001f, shift: 0, bits: 5, maxVal: 31 },
  a: null,
};

function parseBmpHeaderInternal(
  bytes: Uint8Array,
  limits: BmpLimits,
): Result<ParsedBmpHeaderInternal> {
  if (bytes.length > limits.maxFileBytes) {
    return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "BMP file exceeds maximum allowed byte size.");
  }
  if (bytes.length < BMP_MIN_HEADER_BYTES) {
    return err(
      "UNSUPPORTED_FORMAT",
      "TRUNCATED_BMP",
      "Input is shorter than the 54-byte BMP header.",
      0,
    );
  }
  if (bytes[0] !== BMP_MAGIC[0] || bytes[1] !== BMP_MAGIC[1]) {
    return err("UNSUPPORTED_FORMAT", "BAD_BMP_SIGNATURE", "Input does not start with BMP 'BM' magic.", 0);
  }

  // BITMAPFILEHEADER: [0..2) magic, [2..6) bfSize, [6..10) reserved, [10..14) bfOffBits.
  const bfOffBits = readU32LE(bytes, 10);

  // DIB header size at offset 14.
  const biSize = readU32LE(bytes, 14);
  if (!VALID_DIB_HEADER_SIZES.has(biSize)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_DIB_HEADER",
      "Unsupported BMP DIB header size (only 40, 52, 56, 108, and 124 are supported).",
      14,
    );
  }
  const dibHeaderSize = biSize as BmpDibHeaderSize;
  if (BMP_FILE_HEADER_BYTES + biSize > bytes.length) {
    return err(
      "MALFORMED_CARRIER",
      "TRUNCATED_DIB_HEADER",
      "BMP DIB header extends past end of file.",
      14,
    );
  }

  const biWidth = readI32LE(bytes, 18);
  const biHeight = readI32LE(bytes, 22);
  const biPlanes = readU16LE(bytes, 26);
  const biBitCount = readU16LE(bytes, 28);
  const biCompression = readU32LE(bytes, 30);
  const biXPelsPerMeter = readI32LE(bytes, 38);
  const biYPelsPerMeter = readI32LE(bytes, 42);
  const biClrUsed = readU32LE(bytes, 46);

  if (biPlanes !== 1) {
    return err("MALFORMED_CARRIER", "INVALID_PLANES", "BMP biPlanes must be 1.", 26);
  }

  // Reject non-positive width, zero height, and INT32_MIN height negation overflow.
  if (biWidth <= 0) {
    return err("MALFORMED_CARRIER", "INVALID_DIMENSIONS", "BMP width must be positive.", 18);
  }
  if (biHeight === 0 || biHeight === INT32_MIN) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "BMP height must be non-zero and not INT32_MIN.",
      22,
    );
  }

  const topDown = biHeight < 0;
  const width = biWidth;
  const height = topDown ? -biHeight : biHeight;

  if (width > limits.maxWidth || height > limits.maxHeight) {
    return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "BMP image dimension exceeds allowed limit.");
  }
  const pixelCountBig = BigInt(width) * BigInt(height);
  if (pixelCountBig > BigInt(limits.maxPixels)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "BMP pixel count exceeds allowed limit.");
  }
  if (pixelCountBig * 4n > BigInt(limits.maxDecodedBytes)) {
    return err(
      "RESOURCE_LIMIT",
      "DECODED_MEMORY_EXCEEDED",
      "BMP decoded RGBA8 memory exceeds allowed limit.",
    );
  }

  // Validate compression & bit depth combinations.
  if (biCompression === BMP_BI_RGB) {
    if (!VALID_BI_RGB_BIT_COUNTS.has(biBitCount)) {
      return err(
        "UNSUPPORTED_FORMAT",
        "UNSUPPORTED_BIT_COUNT",
        "Unsupported BMP bit depth for BI_RGB.",
        28,
      );
    }
  } else if (biCompression === BMP_BI_BITFIELDS || biCompression === BMP_BI_ALPHABITFIELDS) {
    if (biSize === 52 && biCompression === BMP_BI_ALPHABITFIELDS) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_BITFIELDS_HEADER",
        "BITMAPV2INFOHEADER (52 bytes) cannot use BI_ALPHABITFIELDS.",
        30,
      );
    }
    if (biBitCount !== 16 && biBitCount !== 32) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_BITFIELDS_BIT_COUNT",
        "BI_BITFIELDS / BI_ALPHABITFIELDS is only valid for 16-bit and 32-bit BMPs.",
        28,
      );
    }
  } else {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_COMPRESSION",
      "Unsupported BMP compression mode (RLE, JPEG, and PNG BMPs are rejected).",
      30,
    );
  }

  const bitCount = biBitCount as BmpBitCount;
  const compression = biCompression as BmpCompression;

  // Validate bfOffBits against header + trailing BI_BITFIELDS/BI_ALPHABITFIELDS mask bytes.
  const extraMaskBytes =
    biSize === 40 && compression === BMP_BI_BITFIELDS
      ? 12
      : biSize === 40 && compression === BMP_BI_ALPHABITFIELDS
        ? 16
        : 0;
  const minOffBits = BMP_FILE_HEADER_BYTES + biSize + extraMaskBytes;
  if (bfOffBits < minOffBits || bfOffBits > bytes.length) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_OFFSET",
      "BMP bfOffBits is outside valid header/file bounds.",
      10,
    );
  }

  // Resolve and validate channel bitfield masks for 16/32-bit modes.
  let bitfields: ParsedBitfields | null = null;
  if (bitCount === 16 && compression === BMP_BI_RGB) {
    bitfields = MASK_555;
  } else if (compression === BMP_BI_BITFIELDS || compression === BMP_BI_ALPHABITFIELDS) {
    const rMask = readU32LE(bytes, 54);
    const gMask = readU32LE(bytes, 58);
    const bMask = readU32LE(bytes, 62);
    const hasAlphaMaskSlot =
      (biSize === 40 && compression === BMP_BI_ALPHABITFIELDS) || biSize >= 56;
    const aMask = hasAlphaMaskSlot ? readU32LE(bytes, 66) : 0;
    const maskRes = validateBitfieldMasks(rMask, gMask, bMask, aMask, bitCount as 16 | 32);
    if (!maskRes.ok) return maskRes;
    bitfields = maskRes.value;
  }

  // Validate palette bounds for indexed formats (1, 4, 8-bit).
  let paletteCount = 0;
  const paletteOffset = BMP_FILE_HEADER_BYTES + biSize;
  if (bitCount === 1 || bitCount === 4 || bitCount === 8) {
    const maxEntries = 1 << bitCount;
    paletteCount = biClrUsed === 0 ? maxEntries : biClrUsed;
    if (paletteCount === 0 || paletteCount > maxEntries) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_PALETTE",
        "BMP palette entry count is invalid for bit depth.",
        46,
      );
    }
    if (BigInt(paletteOffset) + BigInt(paletteCount) * 4n > BigInt(bfOffBits)) {
      return err(
        "MALFORMED_CARRIER",
        "TRUNCATED_PALETTE",
        "BMP palette extends past bfOffBits.",
        paletteOffset,
      );
    }
  }

  // Validate exact 4-byte padded row stride and total pixel-array bounds before allocating.
  const rowStrideBig = ((BigInt(width) * BigInt(bitCount) + 31n) / 32n) * 4n;
  const requiredEndBig = BigInt(bfOffBits) + rowStrideBig * BigInt(height);
  if (requiredEndBig > BigInt(bytes.length)) {
    return err(
      "MALFORMED_CARRIER",
      "TRUNCATED_PIXEL_DATA",
      "BMP pixel data is truncated.",
      bfOffBits,
    );
  }
  const rowStride = Number(rowStrideBig);

  return ok({
    width,
    height,
    topDown,
    bitCount,
    compression,
    dibHeaderSize,
    bfOffBits,
    paletteOffset,
    paletteCount,
    pixelsPerMeterX: biXPelsPerMeter,
    pixelsPerMeterY: biYPelsPerMeter,
    rowStride,
    bitfields,
  });
}

/**
 * Decode a BMP byte stream (1/4/8/16/24/32-bit, top-down or bottom-up,
 * BI_RGB / BI_BITFIELDS / BI_ALPHABITFIELDS, DIB header sizes 40/52/56/108/124)
 * into canonical non-premultiplied RGBA8 pixels.
 *
 * Throws RangeError only on invalid caller limits; untrusted bytes always return
 * a typed Result and never throw.
 */
export function decodeBmpToRgba8(
  input: Uint8Array,
  options: BmpCodecOptions = {},
): Result<DecodedBmpImage> {
  const limits = resolveBmpLimits(options.limits);
  if (options.signal?.aborted) {
    return err("CANCELLED", "DECODE_CANCELLED", "BMP decoding cancelled.");
  }
  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Input is not a Uint8Array.");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }

  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  const headerRes = parseBmpHeaderInternal(bytes, limits);
  if (!headerRes.ok) return headerRes;

  const hdr = headerRes.value;
  const { width, height, topDown, bitCount, compression, bfOffBits, rowStride, paletteOffset, paletteCount, bitfields } =
    hdr;

  const rgba = new Uint8Array(width * height * 4);
  let succeeded = false;
  let anyNonZeroAlpha = false;
  let hasAlpha = false;
  let normalizedRgbxAlpha = false;

  try {
    for (let y = 0; y < height; y++) {
      if ((y & ABORT_CHECK_ROW_MASK) === 0 && options.signal?.aborted) {
        return err("CANCELLED", "DECODE_CANCELLED", "BMP decoding cancelled.");
      }

      const srcRow = topDown ? y : height - 1 - y;
      const srcRowOff = bfOffBits + srcRow * rowStride;
      const dstRowOff = y * width * 4;

      if (bitCount === 1) {
        for (let x = 0; x < width; x++) {
          const byteVal = bytes[srcRowOff + (x >>> 3)]!;
          const idx = (byteVal >>> (7 - (x & 7))) & 1;
          if (idx >= paletteCount) {
            return err(
              "MALFORMED_CARRIER",
              "BAD_PALETTE_INDEX",
              "BMP 1-bit pixel index exceeds palette length.",
              srcRowOff + (x >>> 3),
            );
          }
          const po = paletteOffset + idx * 4;
          const d = dstRowOff + x * 4;
          rgba[d] = bytes[po + 2]!;
          rgba[d + 1] = bytes[po + 1]!;
          rgba[d + 2] = bytes[po]!;
          rgba[d + 3] = 255;
        }
      } else if (bitCount === 4) {
        for (let x = 0; x < width; x++) {
          const byteVal = bytes[srcRowOff + (x >>> 1)]!;
          const idx = (x & 1) === 0 ? (byteVal >>> 4) & 0x0f : byteVal & 0x0f;
          if (idx >= paletteCount) {
            return err(
              "MALFORMED_CARRIER",
              "BAD_PALETTE_INDEX",
              "BMP 4-bit pixel index exceeds palette length.",
              srcRowOff + (x >>> 1),
            );
          }
          const po = paletteOffset + idx * 4;
          const d = dstRowOff + x * 4;
          rgba[d] = bytes[po + 2]!;
          rgba[d + 1] = bytes[po + 1]!;
          rgba[d + 2] = bytes[po]!;
          rgba[d + 3] = 255;
        }
      } else if (bitCount === 8) {
        for (let x = 0; x < width; x++) {
          const idx = bytes[srcRowOff + x]!;
          if (idx >= paletteCount) {
            return err(
              "MALFORMED_CARRIER",
              "BAD_PALETTE_INDEX",
              "BMP 8-bit pixel index exceeds palette length.",
              srcRowOff + x,
            );
          }
          const po = paletteOffset + idx * 4;
          const d = dstRowOff + x * 4;
          rgba[d] = bytes[po + 2]!;
          rgba[d + 1] = bytes[po + 1]!;
          rgba[d + 2] = bytes[po]!;
          rgba[d + 3] = 255;
        }
      } else if (bitCount === 16) {
        const bf = bitfields!;
        for (let x = 0; x < width; x++) {
          const px = readU16LE(bytes, srcRowOff + x * 2);
          const d = dstRowOff + x * 4;
          rgba[d] = extractMaskedChannel8(px, bf.r);
          rgba[d + 1] = extractMaskedChannel8(px, bf.g);
          rgba[d + 2] = extractMaskedChannel8(px, bf.b);
          const a = bf.a === null ? 255 : extractMaskedChannel8(px, bf.a);
          rgba[d + 3] = a;
          if (a < 255) hasAlpha = true;
        }
      } else if (bitCount === 24) {
        for (let x = 0; x < width; x++) {
          const s = srcRowOff + x * 3;
          const d = dstRowOff + x * 4;
          rgba[d] = bytes[s + 2]!;
          rgba[d + 1] = bytes[s + 1]!;
          rgba[d + 2] = bytes[s]!;
          rgba[d + 3] = 255;
        }
      } else if (compression === BMP_BI_RGB) {
        // 32-bit BI_RGB (BGRA or BGRX).
        for (let x = 0; x < width; x++) {
          const s = srcRowOff + x * 4;
          const d = dstRowOff + x * 4;
          const a = bytes[s + 3]!;
          rgba[d] = bytes[s + 2]!;
          rgba[d + 1] = bytes[s + 1]!;
          rgba[d + 2] = bytes[s]!;
          rgba[d + 3] = a;
          if (a !== 0) anyNonZeroAlpha = true;
          if (a < 255) hasAlpha = true;
        }
      } else {
        // 32-bit BI_BITFIELDS / BI_ALPHABITFIELDS.
        const bf = bitfields!;
        for (let x = 0; x < width; x++) {
          const px = readU32LE(bytes, srcRowOff + x * 4);
          const d = dstRowOff + x * 4;
          rgba[d] = extractMaskedChannel8(px, bf.r);
          rgba[d + 1] = extractMaskedChannel8(px, bf.g);
          rgba[d + 2] = extractMaskedChannel8(px, bf.b);
          const a = bf.a === null ? 255 : extractMaskedChannel8(px, bf.a);
          rgba[d + 3] = a;
          if (a < 255) hasAlpha = true;
        }
      }
    }

    // 32-bit BI_RGB RGBX heuristic (docs/CARRIER_FORMATS.md §4.1 #11):
    // If every pixel has 4th byte === 0, normalize alpha to 255.
    if (bitCount === 32 && compression === BMP_BI_RGB && !anyNonZeroAlpha) {
      for (let i = 3; i < rgba.length; i += 4) {
        rgba[i] = 255;
      }
      normalizedRgbxAlpha = true;
      hasAlpha = false;
    }

    succeeded = true;
    return ok({
      width,
      height,
      rgba,
      hasAlpha,
      info: {
        width,
        height,
        topDown,
        bitCount,
        compression,
        dibHeaderSize: hdr.dibHeaderSize,
        bfOffBits,
        paletteCount,
        pixelsPerMeterX: hdr.pixelsPerMeterX,
        pixelsPerMeterY: hdr.pixelsPerMeterY,
        hasAlpha,
        normalizedRgbxAlpha,
        fileBytes: bytes.length,
      },
    });
  } finally {
    if (!succeeded) {
      wipeBytes(rgba);
    }
  }
}

function resolveEncodePpm(options?: BmpEncodeOptions): Result<{ readonly ppmX: number; readonly ppmY: number }> {
  if (options === undefined) {
    return ok({ ppmX: 0, ppmY: 0 });
  }
  if (options === null || typeof options !== "object") {
    return err("MALFORMED_CARRIER", "INVALID_ENCODE_OPTIONS", "BMP encode options must be an object.");
  }
  if (options.pixelsPerMeterX !== undefined || options.pixelsPerMeterY !== undefined) {
    const ppmX = options.pixelsPerMeterX ?? options.pixelsPerMeterY!;
    const ppmY = options.pixelsPerMeterY ?? options.pixelsPerMeterX!;
    if (
      !Number.isSafeInteger(ppmX) ||
      ppmX < 0 ||
      ppmX > 0x7fffffff ||
      !Number.isSafeInteger(ppmY) ||
      ppmY < 0 ||
      ppmY > 0x7fffffff
    ) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_RESOLUTION",
        "BMP pixels-per-meter values must be integers in [0, 2147483647].",
      );
    }
    return ok({ ppmX, ppmY });
  }
  if (options.dpi !== undefined) {
    if (!Number.isFinite(options.dpi) || options.dpi <= 0 || options.dpi > 65_535) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_RESOLUTION",
        "BMP DPI must be a finite positive number <= 65535.",
      );
    }
    const ppm = Math.max(1, Math.round(options.dpi / 0.0254));
    return ok({ ppmX: ppm, ppmY: ppm });
  }
  return ok({ ppmX: 0, ppmY: 0 });
}

/**
 * Encode normalized non-premultiplied RGBA8 pixels into a canonical BMP:
 * - Fully opaque -> 24-bit BI_RGB bottom-up BITMAPINFOHEADER (bfOffBits = 54,
 *   4-byte zero-padded BGR rows, optional biXPelsPerMeter / biYPelsPerMeter).
 * - Semi-transparent -> 32-bit BITMAPV4HEADER (biSize = 108, BI_BITFIELDS,
 *   R=0x00FF0000, G=0x0000FF00, B=0x000000FF, A=0xFF000000, LCS_sRGB = 0x73524742,
 *   bfOffBits = 122), zeroing RGB on pixels where alpha === 0.
 */
export function encodeRgba8ToBmp(
  width: number,
  height: number,
  rgba: Uint8Array,
  options?: BmpEncodeOptions,
): Result<Uint8Array> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "ENCODE_CANCELLED", "BMP encoding cancelled.");
  }
  if (!isUint8Array(rgba)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "RGBA buffer is not a Uint8Array.");
  }
  if (isSharedBuffer(rgba)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }
  if (!Number.isSafeInteger(width) || width < 1 || !Number.isSafeInteger(height) || height < 1) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "BMP dimensions must be positive safe integers.",
    );
  }
  if (width > APP_BMP_LIMITS.maxWidth || height > APP_BMP_LIMITS.maxHeight) {
    return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "BMP image dimension exceeds limit.");
  }
  const pixelCount = width * height;
  if (BigInt(width) * BigInt(height) > BigInt(APP_BMP_LIMITS.maxPixels)) {
    return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "BMP pixel count exceeds limit.");
  }
  if (rgba.length !== pixelCount * 4) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_BUFFER",
      "RGBA buffer length does not match image dimensions.",
    );
  }

  const ppmRes = resolveEncodePpm(options);
  if (!ppmRes.ok) return ppmRes;
  const { ppmX, ppmY } = ppmRes.value;

  const raw: ArrayBufferView = rgba;
  const pixels =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  let allOpaque = true;
  for (let i = 3; i < pixels.length; i += 4) {
    if (pixels[i] !== 255) {
      allOpaque = false;
      break;
    }
  }

  if (allOpaque) {
    const rowStride = ((width * 3 + 3) & ~3) >>> 0;
    const imageSizeBig = BigInt(rowStride) * BigInt(height);
    const fileSizeBig = BigInt(BMP_MIN_HEADER_BYTES) + imageSizeBig;
    if (fileSizeBig > BigInt(APP_BMP_LIMITS.maxFileBytes)) {
      return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "Encoded BMP exceeds maximum file size limit.");
    }
    const imageSize = Number(imageSizeBig);
    const fileSize = Number(fileSizeBig);
    const out = new Uint8Array(fileSize);
    let succeeded = false;

    try {
      // BITMAPFILEHEADER (14 bytes)
      out[0] = BMP_MAGIC[0];
      out[1] = BMP_MAGIC[1];
      writeU32LE(out, 2, fileSize);
      // bfReserved1/2 = 0
      writeU32LE(out, 10, BMP_MIN_HEADER_BYTES);

      // BITMAPINFOHEADER (40 bytes)
      writeU32LE(out, 14, 40);
      writeU32LE(out, 18, width);
      writeU32LE(out, 22, height); // positive => bottom-up
      writeU16LE(out, 26, 1); // biPlanes
      writeU16LE(out, 28, 24); // biBitCount
      writeU32LE(out, 30, BMP_BI_RGB);
      writeU32LE(out, 34, imageSize);
      writeU32LE(out, 38, ppmX);
      writeU32LE(out, 42, ppmY);
      // biClrUsed = 0, biClrImportant = 0

      // Bottom-up 24-bit BGR pixel rows (zero-padded to 4-byte boundary)
      for (let y = 0; y < height; y++) {
        if ((y & ABORT_CHECK_ROW_MASK) === 0 && options?.signal?.aborted) {
          return err("CANCELLED", "ENCODE_CANCELLED", "BMP encoding cancelled.");
        }
        const srcRowOff = y * width * 4;
        const dstRowOff = BMP_MIN_HEADER_BYTES + (height - 1 - y) * rowStride;
        for (let x = 0; x < width; x++) {
          const s = srcRowOff + x * 4;
          const d = dstRowOff + x * 3;
          out[d] = pixels[s + 2]!; // B
          out[d + 1] = pixels[s + 1]!; // G
          out[d + 2] = pixels[s]!; // R
        }
      }

      succeeded = true;
      return ok(out);
    } finally {
      if (!succeeded) {
        wipeBytes(out);
      }
    }
  }

  // Semi-transparent: 32-bit BITMAPV4HEADER (biSize = 108, BI_BITFIELDS, LCS_sRGB, bfOffBits = 122)
  const rowStride = width * 4;
  const imageSizeBig = BigInt(rowStride) * BigInt(height);
  const fileSizeBig = BigInt(BMP_V4_PIXEL_OFFSET) + imageSizeBig;
  if (fileSizeBig > BigInt(APP_BMP_LIMITS.maxFileBytes)) {
    return err("RESOURCE_LIMIT", "FILE_TOO_LARGE", "Encoded BMP exceeds maximum file size limit.");
  }
  const imageSize = Number(imageSizeBig);
  const fileSize = Number(fileSizeBig);
  const out = new Uint8Array(fileSize);
  let succeeded = false;

  try {
    // BITMAPFILEHEADER (14 bytes)
    out[0] = BMP_MAGIC[0];
    out[1] = BMP_MAGIC[1];
    writeU32LE(out, 2, fileSize);
    writeU32LE(out, 10, BMP_V4_PIXEL_OFFSET);

    // BITMAPV4HEADER (108 bytes, offsets [14..122))
    writeU32LE(out, 14, BMP_V4_HEADER_BYTES);
    writeU32LE(out, 18, width);
    writeU32LE(out, 22, height); // positive => bottom-up
    writeU16LE(out, 26, 1); // bV4Planes
    writeU16LE(out, 28, 32); // bV4BitCount
    writeU32LE(out, 30, BMP_BI_BITFIELDS);
    writeU32LE(out, 34, imageSize);
    writeU32LE(out, 38, ppmX);
    writeU32LE(out, 42, ppmY);
    // bV4ClrUsed = 0, bV4ClrImportant = 0
    writeU32LE(out, 54, 0x00ff0000); // bV4RedMask
    writeU32LE(out, 58, 0x0000ff00); // bV4GreenMask
    writeU32LE(out, 62, 0x000000ff); // bV4BlueMask
    writeU32LE(out, 66, 0xff000000); // bV4AlphaMask
    writeU32LE(out, 70, BMP_LCS_SRGB); // bV4CSType = LCS_sRGB (0x73524742)
    // bV4Endpoints [74..110) and bV4Gamma* [110..122) remain zeroed.

    // Bottom-up 32-bit BGRA pixel rows, zeroing RGB where alpha === 0.
    for (let y = 0; y < height; y++) {
      if ((y & ABORT_CHECK_ROW_MASK) === 0 && options?.signal?.aborted) {
        return err("CANCELLED", "ENCODE_CANCELLED", "BMP encoding cancelled.");
      }
      const srcRowOff = y * width * 4;
      const dstRowOff = BMP_V4_PIXEL_OFFSET + (height - 1 - y) * rowStride;
      for (let x = 0; x < width; x++) {
        const s = srcRowOff + x * 4;
        const d = dstRowOff + x * 4;
        const a = pixels[s + 3]!;
        if (a === 0) {
          out[d] = 0;
          out[d + 1] = 0;
          out[d + 2] = 0;
          out[d + 3] = 0;
        } else {
          out[d] = pixels[s + 2]!; // B
          out[d + 1] = pixels[s + 1]!; // G
          out[d + 2] = pixels[s]!; // R
          out[d + 3] = a; // A
        }
      }
    }

    succeeded = true;
    return ok(out);
  } finally {
    if (!succeeded) {
      wipeBytes(out);
    }
  }
}
