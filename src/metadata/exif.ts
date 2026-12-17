/**
 * Bounded pure-TypeScript TIFF/EXIF parser and canonical little-endian writer.
 *
 * Security invariants:
 * - Strictly bounded input (<= 65,536 B parse) and output (<= 16,384 B write).
 * - Supports both little-endian ("II") and big-endian ("MM") TIFF headers (magic === 42),
 *   and accepts either raw TIFF (PNG eXIf) or JPEG APP1 payloads ("Exif\0\0" + TIFF).
 * - Visited-offset cycle detection across all IFD and sub-IFD pointers (maxIfds = 4,
 *   maxEntriesPerIfd = 128) plus BigInt/subtraction overflow checks.
 * - Flags GPS IFD, MakerNote, OwnerName, SerialNumbers, ImageUniqueID, XMP/IPTC,
 *   original timestamps, Artist/Copyright, and embedded IFD1 thumbnails as sensitive.
 * - Canonical writer ALWAYS enforces Orientation = 1, PixelXDimension = outputWidth,
 *   and PixelYDimension = outputHeight (post-transform consistency invariant) with
 *   strictly ascending tag IDs and zero GPS/MakerNote/serial/thumbnail emission.
 */

import {
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  decodeUtf8Strict,
  err,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";
import { containsForbiddenMetadataValue } from "./key-guard.js";
import type { MetadataCategory, MetadataField } from "./types.js";

export const MAX_EXIF_PARSE_BYTES = APP_JPEG_LIMITS.maxExifBytes; // 65_536
export const MAX_EXIF_WRITE_BYTES = 16_384;
export const MAX_EXIF_IFDS = 4;
export const MAX_EXIF_ENTRIES_PER_IFD = 128;
export const MAX_METADATA_PREVIEW_CHARS = 256;
export const MAX_EXIF_ASCII_TEXT_BYTES = 1_024;
/** Raw encoded TIFF ASCII tag byte ceiling (1,024 ASCII payload bytes + 1 mandatory NUL terminator). */
export const MAX_EXIF_ASCII_TAG_BYTES = MAX_EXIF_ASCII_TEXT_BYTES + 1;

export const EXIF_APP1_PREFIX = Object.freeze([0x45, 0x78, 0x69, 0x66, 0x00, 0x00] as const); // "Exif\0\0"

export const EXIF_TAG = Object.freeze({
  DOCUMENT_NAME: 0x010d,
  IMAGE_DESCRIPTION: 0x010e,
  MAKE: 0x010f,
  MODEL: 0x0110,
  ORIENTATION: 0x0112,
  X_RESOLUTION: 0x011a,
  Y_RESOLUTION: 0x011b,
  RESOLUTION_UNIT: 0x0128,
  SOFTWARE: 0x0131,
  DATE_TIME: 0x0132,
  ARTIST: 0x013b,
  HOST_COMPUTER: 0x013c,
  XMP_PACKET: 0x02bc,
  COPYRIGHT: 0x8298,
  IPTC_NAA: 0x83bb,
  EXIF_IFD_POINTER: 0x8769,
  GPS_INFO_IFD_POINTER: 0x8825,
  DATE_TIME_ORIGINAL: 0x9003,
  DATE_TIME_DIGITIZED: 0x9004,
  OFFSET_TIME: 0x9010,
  OFFSET_TIME_ORIGINAL: 0x9011,
  OFFSET_TIME_DIGITIZED: 0x9012,
  MAKER_NOTE: 0x927c,
  USER_COMMENT: 0x9286,
  XP_TITLE: 0x9c9b,
  XP_COMMENT: 0x9c9c,
  XP_AUTHOR: 0x9c9d,
  XP_KEYWORDS: 0x9c9e,
  XP_SUBJECT: 0x9c9f,
  COLOR_SPACE: 0xa001,
  PIXEL_X_DIMENSION: 0xa002,
  PIXEL_Y_DIMENSION: 0xa003,
  IMAGE_UNIQUE_ID: 0xa420,
  CAMERA_OWNER_NAME: 0xa430,
  BODY_SERIAL_NUMBER: 0xa431,
  LENS_SERIAL_NUMBER: 0xa435,
  SERIAL_NUMBER: 0xc62f,
} as const);

const TIFF_TYPE = Object.freeze({
  BYTE: 1,
  ASCII: 2,
  SHORT: 3,
  LONG: 4,
  RATIONAL: 5,
  SBYTE: 6,
  UNDEFINED: 7,
  SSHORT: 8,
  SLONG: 9,
  SRATIONAL: 10,
  FLOAT: 11,
  DOUBLE: 12,
  IFD: 13,
} as const);

const TIFF_TYPE_SIZES: Readonly<Record<number, number>> = Object.freeze({
  1: 1,
  2: 1,
  3: 2,
  4: 4,
  5: 8,
  6: 1,
  7: 1,
  8: 2,
  9: 4,
  10: 8,
  11: 4,
  12: 8,
  13: 4,
});

const FORBIDDEN_PREVIEW_RE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;

const PRINTABLE_ASCII_RE = /^[\x20-\x7e]*$/;

export interface ParsedExif {
  readonly byteOrder: "II" | "MM";
  readonly orientation?: number;
  readonly xResolution?: number;
  readonly yResolution?: number;
  readonly resolutionUnit?: number;
  readonly colorSpace?: string;
  readonly pixelXDimension?: number;
  readonly pixelYDimension?: number;
  readonly hasGps: boolean;
  readonly hasMakerNote: boolean;
  readonly hasThumbnail: boolean;
  readonly hasSensitiveFields: boolean;
  readonly fields: readonly MetadataField[];
}

export interface ExifWriteFields {
  readonly imageDescription?: string;
  readonly make?: string;
  readonly model?: string;
  readonly software?: string;
  readonly dateTime?: string;
  readonly artist?: string;
  readonly copyright?: string;
  readonly xResolution?: number;
  readonly yResolution?: number;
  readonly resolutionUnit?: 1 | 2 | 3;
  readonly colorSpace?: "sRGB" | "Uncalibrated";
}

export interface BuildExifOptions {
  readonly outputWidth: number;
  readonly outputHeight: number;
  readonly maxBytes?: number;
  readonly orientation?: number;
}

function stripLoneSurrogates(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += s[i]! + s[i + 1]!;
        i++;
      }
    } else if (c < 0xdc00 || c > 0xdfff) {
      out += s[i]!;
    }
  }
  return out;
}

/**
 * Sanitize untrusted metadata text into a bounded printable display preview
 * (<= maxChars code points, default 256). Never throws.
 */
export function sanitizeMetadataPreview(
  raw: string,
  maxChars = MAX_METADATA_PREVIEW_CHARS,
): string {
  if (typeof raw !== "string" || maxChars <= 0) return "";
  const collapsed = raw.replace(/[\r\n\t]+/g, " ");
  const cleaned = stripLoneSurrogates(collapsed.replace(FORBIDDEN_PREVIEW_RE, "")).trim();
  let out = "";
  let count = 0;
  for (const cp of cleaned) {
    if (count >= maxChars) break;
    out += cp;
    count++;
  }
  return out;
}

function normalizeBytes(input: Uint8Array): Result<Uint8Array> {
  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "Input is not a Uint8Array.");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }
  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  return ok(bytes);
}

function hasExifApp1Prefix(bytes: Uint8Array): boolean {
  if (bytes.length < EXIF_APP1_PREFIX.length) return false;
  for (let i = 0; i < EXIF_APP1_PREFIX.length; i++) {
    if (bytes[i] !== EXIF_APP1_PREFIX[i]) return false;
  }
  return true;
}

function readU16(bytes: Uint8Array, offset: number, le: boolean): number {
  const b0 = bytes[offset]!;
  const b1 = bytes[offset + 1]!;
  return le ? b0 | (b1 << 8) : (b0 << 8) | b1;
}

function readU32(bytes: Uint8Array, offset: number, le: boolean): number {
  const b0 = bytes[offset]!;
  const b1 = bytes[offset + 1]!;
  const b2 = bytes[offset + 2]!;
  const b3 = bytes[offset + 3]!;
  return le
    ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0
    : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
}

function writeU16LE(out: Uint8Array, offset: number, val: number): void {
  out[offset] = val & 0xff;
  out[offset + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(out: Uint8Array, offset: number, val: number): void {
  out[offset] = val & 0xff;
  out[offset + 1] = (val >>> 8) & 0xff;
  out[offset + 2] = (val >>> 16) & 0xff;
  out[offset + 3] = (val >>> 24) & 0xff;
}

function decodeExifAsciiBytes(slice: Uint8Array): string {
  let end = slice.length;
  for (let i = 0; i < slice.length; i++) {
    if (slice[i] === 0) {
      end = i;
      break;
    }
  }
  const trimmed = slice.subarray(0, Math.min(end, MAX_EXIF_ASCII_TEXT_BYTES));
  const utf8 = decodeUtf8Strict(trimmed);
  if (utf8 !== null) return utf8;
  let latin1 = "";
  for (let i = 0; i < trimmed.length; i++) {
    latin1 += String.fromCharCode(trimmed[i]!);
  }
  return latin1;
}

function formatRational(num: number, den: number): { readonly numeric?: number; readonly text: string } {
  if (den === 0) {
    return { text: `${num}/0` };
  }
  const val = num / den;
  if (!Number.isFinite(val)) {
    return { text: `${num}/${den}` };
  }
  if (Number.isInteger(val)) {
    return { numeric: val, text: String(val) };
  }
  return { numeric: val, text: val.toFixed(2).replace(/\.?0+$/, "") };
}

function formatResolutionUnit(unit: number): string {
  if (unit === 1) return "None";
  if (unit === 2) return "inches";
  if (unit === 3) return "cm";
  return String(unit);
}

interface TagDescriptor {
  readonly key: string;
  readonly category: MetadataCategory;
  readonly sensitive: boolean;
}

const IFD0_ASCII_TAGS: Readonly<Record<number, TagDescriptor>> = Object.freeze({
  [EXIF_TAG.DOCUMENT_NAME]: {
    key: "EXIF:DocumentName",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.IMAGE_DESCRIPTION]: {
    key: "EXIF:ImageDescription",
    category: "descriptive",
    sensitive: false,
  },
  [EXIF_TAG.MAKE]: {
    key: "EXIF:Make",
    category: "camera",
    sensitive: false,
  },
  [EXIF_TAG.MODEL]: {
    key: "EXIF:Model",
    category: "camera",
    sensitive: false,
  },
  [EXIF_TAG.SOFTWARE]: {
    key: "EXIF:Software",
    category: "software",
    sensitive: false,
  },
  [EXIF_TAG.DATE_TIME]: {
    key: "EXIF:DateTime",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.ARTIST]: {
    key: "EXIF:Artist",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.HOST_COMPUTER]: {
    key: "EXIF:HostComputer",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.COPYRIGHT]: {
    key: "EXIF:Copyright",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.SERIAL_NUMBER]: {
    key: "EXIF:SerialNumber",
    category: "identifier-sensitive",
    sensitive: true,
  },
});

const EXIF_SUBIFD_ASCII_TAGS: Readonly<Record<number, TagDescriptor>> = Object.freeze({
  [EXIF_TAG.DATE_TIME_ORIGINAL]: {
    key: "EXIF:DateTimeOriginal",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.DATE_TIME_DIGITIZED]: {
    key: "EXIF:DateTimeDigitized",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.OFFSET_TIME]: {
    key: "EXIF:OffsetTime",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.OFFSET_TIME_ORIGINAL]: {
    key: "EXIF:OffsetTimeOriginal",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.OFFSET_TIME_DIGITIZED]: {
    key: "EXIF:OffsetTimeDigitized",
    category: "descriptive",
    sensitive: true,
  },
  [EXIF_TAG.IMAGE_UNIQUE_ID]: {
    key: "EXIF:ImageUniqueID",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.CAMERA_OWNER_NAME]: {
    key: "EXIF:CameraOwnerName",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.BODY_SERIAL_NUMBER]: {
    key: "EXIF:BodySerialNumber",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.LENS_SERIAL_NUMBER]: {
    key: "EXIF:LensSerialNumber",
    category: "identifier-sensitive",
    sensitive: true,
  },
  [EXIF_TAG.SERIAL_NUMBER]: {
    key: "EXIF:SerialNumber",
    category: "identifier-sensitive",
    sensitive: true,
  },
});

interface SensitiveSummaryDescriptor extends TagDescriptor {
  readonly label: string;
}

const SENSITIVE_SUMMARY_TAGS: Readonly<Record<number, SensitiveSummaryDescriptor>> = Object.freeze({
  [EXIF_TAG.USER_COMMENT]: {
    key: "EXIF:UserComment",
    category: "identifier-sensitive",
    sensitive: true,
    label: "UserComment",
  },
  [EXIF_TAG.XP_TITLE]: {
    key: "EXIF:XPTitle",
    category: "identifier-sensitive",
    sensitive: true,
    label: "Windows XPTitle",
  },
  [EXIF_TAG.XP_COMMENT]: {
    key: "EXIF:XPComment",
    category: "identifier-sensitive",
    sensitive: true,
    label: "Windows XPComment",
  },
  [EXIF_TAG.XP_AUTHOR]: {
    key: "EXIF:XPAuthor",
    category: "identifier-sensitive",
    sensitive: true,
    label: "Windows XPAuthor",
  },
  [EXIF_TAG.XP_KEYWORDS]: {
    key: "EXIF:XPKeywords",
    category: "identifier-sensitive",
    sensitive: true,
    label: "Windows XPKeywords",
  },
  [EXIF_TAG.XP_SUBJECT]: {
    key: "EXIF:XPSubject",
    category: "identifier-sensitive",
    sensitive: true,
    label: "Windows XPSubject",
  },
});

function formatTiffTypeName(tiffType: number): string {
  if (tiffType === TIFF_TYPE.UNDEFINED) return "UNDEFINED";
  if (tiffType === TIFF_TYPE.BYTE) return "BYTE";
  if (tiffType === TIFF_TYPE.ASCII) return "ASCII";
  return `type ${tiffType}`;
}

interface IfdEntrySlice {
  readonly tag: number;
  readonly type: number;
  readonly count: number;
  readonly valueOffset: number;
  readonly byteLength: number;
}

interface ParsedIfdBlock {
  readonly entries: readonly IfdEntrySlice[];
  readonly nextIfdOffset: number;
}

function readIfdBlock(
  tiff: Uint8Array,
  offset: number,
  le: boolean,
  requireNextPointer: boolean,
  visited: Set<number>,
  state: { ifdCount: number },
): Result<ParsedIfdBlock> {
  if (visited.has(offset)) {
    return err("MALFORMED_CARRIER", "EXIF_IFD_CYCLE", "Cyclic TIFF IFD pointer detected.", offset);
  }
  if (state.ifdCount >= MAX_EXIF_IFDS) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_MANY_IFDS",
      "EXIF IFD count exceeds safety limit.",
      offset,
    );
  }
  if (offset < 8 || offset > tiff.length || tiff.length - offset < 2) {
    return err("MALFORMED_CARRIER", "EXIF_BAD_IFD_OFFSET", "TIFF IFD offset is out of bounds.", offset);
  }

  visited.add(offset);
  state.ifdCount++;

  const entryCount = readU16(tiff, offset, le);
  if (entryCount > MAX_EXIF_ENTRIES_PER_IFD) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_MANY_ENTRIES",
      "TIFF IFD entry count exceeds safety limit.",
      offset,
    );
  }

  const entriesBytes = BigInt(entryCount) * 12n;
  const entriesEndBig = BigInt(offset) + 2n + entriesBytes;
  const tiffLenBig = BigInt(tiff.length);
  if (entriesEndBig > tiffLenBig) {
    return err("MALFORMED_CARRIER", "EXIF_TRUNCATED_IFD", "TIFF IFD entries extend past buffer.", offset);
  }

  const entriesEnd = Number(entriesEndBig);
  let nextIfdOffset = 0;
  const remaining = tiff.length - entriesEnd;
  if (remaining >= 4) {
    nextIfdOffset = readU32(tiff, entriesEnd, le);
  } else if (requireNextPointer || remaining > 0) {
    return err(
      "MALFORMED_CARRIER",
      "EXIF_TRUNCATED_IFD",
      "TIFF IFD next-offset pointer is truncated.",
      entriesEnd,
    );
  }

  const entries: IfdEntrySlice[] = [];
  for (let i = 0; i < entryCount; i++) {
    const entryPos = offset + 2 + i * 12;
    const tag = readU16(tiff, entryPos, le);
    const type = readU16(tiff, entryPos + 2, le);
    const count = readU32(tiff, entryPos + 4, le);
    const typeSize = TIFF_TYPE_SIZES[type] ?? 0;

    if (typeSize === 0 || count === 0) {
      entries.push({ tag, type, count, valueOffset: entryPos + 8, byteLength: 0 });
      continue;
    }

    const totalBytesBig = BigInt(count) * BigInt(typeSize);
    if (totalBytesBig <= 4n) {
      entries.push({
        tag,
        type,
        count,
        valueOffset: entryPos + 8,
        byteLength: Number(totalBytesBig),
      });
    } else {
      const externalOff = readU32(tiff, entryPos + 8, le);
      if (externalOff < 8 || BigInt(externalOff) + totalBytesBig > tiffLenBig) {
        return err(
          "MALFORMED_CARRIER",
          "EXIF_VALUE_OUT_OF_BOUNDS",
          "TIFF entry value offset exceeds buffer bounds.",
          entryPos,
        );
      }
      entries.push({
        tag,
        type,
        count,
        valueOffset: externalOff,
        byteLength: Number(totalBytesBig),
      });
    }
  }

  return ok({ entries, nextIfdOffset });
}

function readShortOrLongValue(
  tiff: Uint8Array,
  entry: IfdEntrySlice,
  le: boolean,
): number | undefined {
  if (entry.count < 1) return undefined;
  if (entry.type === TIFF_TYPE.SHORT && entry.byteLength >= 2) {
    return readU16(tiff, entry.valueOffset, le);
  }
  if ((entry.type === TIFF_TYPE.LONG || entry.type === TIFF_TYPE.IFD) && entry.byteLength >= 4) {
    return readU32(tiff, entry.valueOffset, le);
  }
  return undefined;
}

/**
 * Parse a bounded TIFF/EXIF payload (either raw TIFF starting with "II"/"MM"
 * or JPEG APP1 payload starting with "Exif\0\0").
 * Never throws; returns a typed Result.
 */
export function parseExifTiff(tiffBytes: Uint8Array): Result<ParsedExif> {
  const norm = normalizeBytes(tiffBytes);
  if (!norm.ok) return norm;
  const input = norm.value;

  if (input.length > MAX_EXIF_PARSE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_LARGE",
      "EXIF payload exceeds maximum allowed size (65,536 bytes).",
    );
  }

  const tiff = hasExifApp1Prefix(input) ? input.subarray(EXIF_APP1_PREFIX.length) : input;
  if (tiff.length < 8) {
    return err("MALFORMED_CARRIER", "EXIF_TRUNCATED", "EXIF TIFF header is truncated.");
  }

  let le: boolean;
  let byteOrder: "II" | "MM";
  if (tiff[0] === 0x49 && tiff[1] === 0x49) {
    le = true;
    byteOrder = "II";
  } else if (tiff[0] === 0x4d && tiff[1] === 0x4d) {
    le = false;
    byteOrder = "MM";
  } else {
    return err("MALFORMED_CARRIER", "EXIF_BAD_BYTE_ORDER", "Invalid TIFF byte order marker.", 0);
  }

  const magic = readU16(tiff, 2, le);
  if (magic !== 42) {
    return err("MALFORMED_CARRIER", "EXIF_BAD_MAGIC", "Invalid TIFF magic number (expected 42).", 2);
  }

  const ifd0Offset = readU32(tiff, 4, le);
  if (ifd0Offset < 8 || ifd0Offset > tiff.length || tiff.length - ifd0Offset < 2) {
    return err("MALFORMED_CARRIER", "EXIF_BAD_IFD_OFFSET", "Invalid IFD0 offset.", 4);
  }

  const visited = new Set<number>();
  const state = { ifdCount: 0 };

  const ifd0Res = readIfdBlock(tiff, ifd0Offset, le, true, visited, state);
  if (!ifd0Res.ok) return ifd0Res;

  const fields: MetadataField[] = [];
  const seenKeys = new Set<string>();
  const pushField = (field: MetadataField): void => {
    if (seenKeys.has(field.key)) return;
    seenKeys.add(field.key);
    fields.push(field);
  };

  let orientation: number | undefined;
  let xResolution: number | undefined;
  let yResolution: number | undefined;
  let resolutionUnit: number | undefined;
  let colorSpace: string | undefined;
  let pixelXDimension: number | undefined;
  let pixelYDimension: number | undefined;
  let hasGps = false;
  let hasMakerNote = false;
  let hasThumbnail = false;

  let exifSubIfdOffset: number | undefined;
  let gpsSubIfdOffset: number | undefined;

  const pushAsciiOrSensitiveSummary = (
    desc: TagDescriptor,
    entry: IfdEntrySlice,
    allowRawValue: boolean,
  ): void => {
    if (entry.type === TIFF_TYPE.ASCII && entry.byteLength > 0) {
      const capLen = Math.min(entry.byteLength, MAX_EXIF_ASCII_TAG_BYTES);
      const rawText = decodeExifAsciiBytes(tiff.subarray(entry.valueOffset, entry.valueOffset + capLen));
      const preview = sanitizeMetadataPreview(rawText);
      const hasForbiddenVal = containsForbiddenMetadataValue(rawText);
      pushField({
        key: desc.key,
        category: hasForbiddenVal ? "identifier-sensitive" : desc.category,
        sensitive: desc.sensitive || hasForbiddenVal,
        value: preview,
        ...(allowRawValue ? { rawValue: rawText } : {}),
        tagId: entry.tag,
        container: "exif",
      });
      return;
    }
    if (desc.sensitive) {
      const shortName = desc.key.startsWith("EXIF:") ? desc.key.slice(5) : desc.key;
      const typeName = formatTiffTypeName(entry.type);
      pushField({
        key: desc.key,
        category: desc.category,
        sensitive: true,
        value: sanitizeMetadataPreview(
          `Non-ASCII ${shortName} (${typeName}, ${entry.byteLength} bytes)`,
        ),
        tagId: entry.tag,
        container: "exif",
      });
    }
  };

  const pushSensitiveSummaryIfMatched = (entry: IfdEntrySlice): boolean => {
    const summaryDesc = SENSITIVE_SUMMARY_TAGS[entry.tag];
    if (!summaryDesc) return false;
    pushField({
      key: summaryDesc.key,
      category: summaryDesc.category,
      sensitive: true,
      value: sanitizeMetadataPreview(
        `Embedded ${summaryDesc.label} metadata (${entry.byteLength} bytes)`,
      ),
      tagId: entry.tag,
      container: "exif",
    });
    return true;
  };

  for (const entry of ifd0Res.value.entries) {
    const asciiDesc = IFD0_ASCII_TAGS[entry.tag];
    if (asciiDesc) {
      pushAsciiOrSensitiveSummary(asciiDesc, entry, true);
      continue;
    }

    if (entry.tag === EXIF_TAG.ORIENTATION) {
      const val = readShortOrLongValue(tiff, entry, le);
      if (val !== undefined && val >= 1 && val <= 8) {
        orientation = val;
        pushField({
          key: "EXIF:Orientation",
          category: "dimensions",
          sensitive: false,
          value: String(val),
          rawValue: String(val),
          tagId: entry.tag,
          container: "exif",
        });
      }
      continue;
    }

    if (entry.tag === EXIF_TAG.X_RESOLUTION && entry.type === TIFF_TYPE.RATIONAL && entry.byteLength >= 8) {
      const num = readU32(tiff, entry.valueOffset, le);
      const den = readU32(tiff, entry.valueOffset + 4, le);
      const formatted = formatRational(num, den);
      if (formatted.numeric !== undefined) xResolution = formatted.numeric;
      pushField({
        key: "EXIF:XResolution",
        category: "dimensions",
        sensitive: false,
        value: formatted.text,
        rawValue: formatted.text,
        tagId: entry.tag,
        container: "exif",
      });
      continue;
    }

    if (entry.tag === EXIF_TAG.Y_RESOLUTION && entry.type === TIFF_TYPE.RATIONAL && entry.byteLength >= 8) {
      const num = readU32(tiff, entry.valueOffset, le);
      const den = readU32(tiff, entry.valueOffset + 4, le);
      const formatted = formatRational(num, den);
      if (formatted.numeric !== undefined) yResolution = formatted.numeric;
      pushField({
        key: "EXIF:YResolution",
        category: "dimensions",
        sensitive: false,
        value: formatted.text,
        rawValue: formatted.text,
        tagId: entry.tag,
        container: "exif",
      });
      continue;
    }

    if (entry.tag === EXIF_TAG.RESOLUTION_UNIT) {
      const val = readShortOrLongValue(tiff, entry, le);
      if (val !== undefined) {
        resolutionUnit = val;
        pushField({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          value: formatResolutionUnit(val),
          rawValue: String(val),
          tagId: entry.tag,
          container: "exif",
        });
      }
      continue;
    }

    if (entry.tag === EXIF_TAG.EXIF_IFD_POINTER) {
      const ptr = readShortOrLongValue(tiff, entry, le);
      if (ptr === undefined) {
        return err("MALFORMED_CARRIER", "EXIF_BAD_SUBIFD_POINTER", "Malformed ExifIFD pointer.");
      }
      if (exifSubIfdOffset !== undefined) {
        return err("MALFORMED_CARRIER", "EXIF_DUPLICATE_SUBIFD", "Duplicate ExifIFD pointer detected.");
      }
      exifSubIfdOffset = ptr;
      continue;
    }

    if (entry.tag === EXIF_TAG.GPS_INFO_IFD_POINTER) {
      const ptr = readShortOrLongValue(tiff, entry, le);
      if (ptr === undefined) {
        return err("MALFORMED_CARRIER", "EXIF_BAD_GPS_POINTER", "Malformed GPSInfo IFD pointer.");
      }
      if (gpsSubIfdOffset !== undefined) {
        return err("MALFORMED_CARRIER", "EXIF_DUPLICATE_SUBIFD", "Duplicate GPSInfo pointer detected.");
      }
      gpsSubIfdOffset = ptr;
      hasGps = true;
      continue;
    }

    if (entry.tag === EXIF_TAG.XMP_PACKET) {
      pushField({
        key: "EXIF:XMP",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded XMP packet (${entry.byteLength} bytes)`,
        tagId: entry.tag,
        container: "exif",
      });
      continue;
    }

    if (entry.tag === EXIF_TAG.IPTC_NAA) {
      pushField({
        key: "EXIF:IPTC",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded IPTC block (${entry.byteLength} bytes)`,
        tagId: entry.tag,
        container: "exif",
      });
      continue;
    }

    if (entry.tag === EXIF_TAG.MAKER_NOTE) {
      hasMakerNote = true;
      pushField({
        key: "EXIF:MakerNote",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Proprietary binary MakerNote (${entry.byteLength} bytes)`,
        tagId: entry.tag,
        container: "exif",
      });
      continue;
    }

    if (pushSensitiveSummaryIfMatched(entry)) {
      continue;
    }

    const crossSubIfdDesc = EXIF_SUBIFD_ASCII_TAGS[entry.tag];
    if (crossSubIfdDesc?.sensitive) {
      pushAsciiOrSensitiveSummary(crossSubIfdDesc, entry, false);
    }
  }

  // Walk ExifIFD sub-IFD if present
  if (exifSubIfdOffset !== undefined) {
    const exifIfdRes = readIfdBlock(tiff, exifSubIfdOffset, le, false, visited, state);
    if (!exifIfdRes.ok) return exifIfdRes;

    for (const entry of exifIfdRes.value.entries) {
      const asciiDesc = EXIF_SUBIFD_ASCII_TAGS[entry.tag];
      if (asciiDesc) {
        pushAsciiOrSensitiveSummary(asciiDesc, entry, true);
        continue;
      }

      if (entry.tag === EXIF_TAG.MAKER_NOTE) {
        hasMakerNote = true;
        pushField({
          key: "EXIF:MakerNote",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Proprietary binary MakerNote (${entry.byteLength} bytes)`,
          tagId: entry.tag,
          container: "exif",
        });
        continue;
      }

      if (entry.tag === EXIF_TAG.COLOR_SPACE) {
        const val = readShortOrLongValue(tiff, entry, le);
        if (val !== undefined) {
          colorSpace = val === 1 ? "sRGB" : val === 0xffff ? "Uncalibrated" : String(val);
          pushField({
            key: "EXIF:ColorSpace",
            category: "color",
            sensitive: false,
            value: colorSpace,
            rawValue: colorSpace,
            tagId: entry.tag,
            container: "exif",
          });
        }
        continue;
      }

      if (entry.tag === EXIF_TAG.PIXEL_X_DIMENSION) {
        const val = readShortOrLongValue(tiff, entry, le);
        if (val !== undefined && val > 0) {
          pixelXDimension = val;
          pushField({
            key: "EXIF:PixelXDimension",
            category: "dimensions",
            sensitive: false,
            value: String(val),
            rawValue: String(val),
            tagId: entry.tag,
            container: "exif",
          });
        }
        continue;
      }

      if (entry.tag === EXIF_TAG.PIXEL_Y_DIMENSION) {
        const val = readShortOrLongValue(tiff, entry, le);
        if (val !== undefined && val > 0) {
          pixelYDimension = val;
          pushField({
            key: "EXIF:PixelYDimension",
            category: "dimensions",
            sensitive: false,
            value: String(val),
            rawValue: String(val),
            tagId: entry.tag,
            container: "exif",
          });
        }
        continue;
      }

      // Catch nested cyclic pointers even if placed inside ExifIFD
      if (entry.tag === EXIF_TAG.EXIF_IFD_POINTER || entry.tag === EXIF_TAG.GPS_INFO_IFD_POINTER) {
        const nestedPtr = readShortOrLongValue(tiff, entry, le);
        if (nestedPtr !== undefined && visited.has(nestedPtr)) {
          return err("MALFORMED_CARRIER", "EXIF_IFD_CYCLE", "Cyclic nested TIFF IFD pointer detected.");
        }
        continue;
      }

      if (entry.tag === EXIF_TAG.XMP_PACKET) {
        pushField({
          key: "EXIF:XMP",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded XMP packet (${entry.byteLength} bytes)`,
          tagId: entry.tag,
          container: "exif",
        });
        continue;
      }

      if (entry.tag === EXIF_TAG.IPTC_NAA) {
        pushField({
          key: "EXIF:IPTC",
          category: "identifier-sensitive",
          sensitive: true,
          value: `Embedded IPTC block (${entry.byteLength} bytes)`,
          tagId: entry.tag,
          container: "exif",
        });
        continue;
      }

      if (pushSensitiveSummaryIfMatched(entry)) {
        continue;
      }

      const crossIfd0Desc = IFD0_ASCII_TAGS[entry.tag];
      if (crossIfd0Desc?.sensitive) {
        pushAsciiOrSensitiveSummary(crossIfd0Desc, entry, false);
      }
    }

    if (exifIfdRes.value.nextIfdOffset !== 0) {
      if (visited.has(exifIfdRes.value.nextIfdOffset)) {
        return err("MALFORMED_CARRIER", "EXIF_IFD_CYCLE", "Cyclic ExifIFD next-IFD pointer detected.");
      }
    }
  }

  // Validate GPS IFD if present (cycle & bounds check; never expose raw coordinate strings as safe)
  if (gpsSubIfdOffset !== undefined) {
    const gpsIfdRes = readIfdBlock(tiff, gpsSubIfdOffset, le, false, visited, state);
    if (!gpsIfdRes.ok) return gpsIfdRes;
    if (gpsIfdRes.value.nextIfdOffset !== 0 && visited.has(gpsIfdRes.value.nextIfdOffset)) {
      return err("MALFORMED_CARRIER", "EXIF_IFD_CYCLE", "Cyclic GPS IFD next-IFD pointer detected.");
    }
    pushField({
      key: "EXIF:GPSInfo",
      category: "location-sensitive",
      sensitive: true,
      value: `GPS location IFD present (${gpsIfdRes.value.entries.length} tags)`,
      tagId: EXIF_TAG.GPS_INFO_IFD_POINTER,
      container: "exif",
    });
  }

  // Walk chained IFD1+ (embedded thumbnail detection & cycle/count defense)
  let nextOffset = ifd0Res.value.nextIfdOffset;
  while (nextOffset !== 0) {
    const chainRes = readIfdBlock(tiff, nextOffset, le, false, visited, state);
    if (!chainRes.ok) return chainRes;
    if (!hasThumbnail) {
      hasThumbnail = true;
      pushField({
        key: "EXIF:Thumbnail",
        category: "identifier-sensitive",
        sensitive: true,
        value: `Embedded IFD1 thumbnail detected (${chainRes.value.entries.length} tags)`,
        container: "exif",
      });
    }
    nextOffset = chainRes.value.nextIfdOffset;
  }

  const hasSensitiveFields =
    hasGps || hasMakerNote || hasThumbnail || fields.some((field) => field.sensitive);

  return ok({
    byteOrder,
    orientation,
    xResolution,
    yResolution,
    resolutionUnit,
    colorSpace,
    pixelXDimension,
    pixelYDimension,
    hasGps,
    hasMakerNote,
    hasThumbnail,
    hasSensitiveFields,
    fields,
  });
}

interface WritableIfdEntry {
  readonly tag: number;
  readonly type: number;
  readonly count: number;
  readonly inlineValue?: number;
  readonly payloadBytes?: Uint8Array;
}

function validateExifAsciiString(value: string, label: string): Result<Uint8Array> {
  if (typeof value !== "string" || hasLoneSurrogate(value)) {
    return err("MALFORMED_PAYLOAD", "INVALID_EXIF_ASCII", `EXIF ${label} must be a valid string.`);
  }
  if (!PRINTABLE_ASCII_RE.test(value)) {
    return err(
      "MALFORMED_PAYLOAD",
      "NON_ASCII_EXIF_VALUE",
      `EXIF ${label} must contain printable ASCII characters only.`,
    );
  }
  if (value.length > MAX_EXIF_ASCII_TEXT_BYTES || value.length + 1 > MAX_EXIF_ASCII_TAG_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_FIELD_TOO_LARGE",
      `EXIF ${label} exceeds maximum field length.`,
    );
  }
  const buf = new Uint8Array(value.length + 1);
  for (let i = 0; i < value.length; i++) {
    buf[i] = value.charCodeAt(i);
  }
  buf[value.length] = 0; // NUL-terminated per TIFF 6.0 ASCII spec
  return ok(buf);
}

function encodePositiveRational(value: number, label: string): Result<Uint8Array> {
  if (!Number.isFinite(value) || value <= 0 || value > 65_535) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_EXIF_RESOLUTION",
      `EXIF ${label} must be a finite positive number <= 65535.`,
    );
  }
  let num: number;
  let den: number;
  if (Number.isInteger(value)) {
    num = value;
    den = 1;
  } else {
    den = 10_000;
    num = Math.max(1, Math.round(value * den));
  }
  const buf = new Uint8Array(8);
  writeU32LE(buf, 0, num);
  writeU32LE(buf, 4, den);
  return ok(buf);
}

function makeAsciiEntry(tag: number, bytes: Uint8Array): WritableIfdEntry {
  return {
    tag,
    type: TIFF_TYPE.ASCII,
    count: bytes.length,
    payloadBytes: bytes,
  };
}

function makeShortEntry(tag: number, value: number): WritableIfdEntry {
  return {
    tag,
    type: TIFF_TYPE.SHORT,
    count: 1,
    inlineValue: value & 0xffff,
  };
}

function makeLongEntry(tag: number, value: number): WritableIfdEntry {
  return {
    tag,
    type: TIFF_TYPE.LONG,
    count: 1,
    inlineValue: value >>> 0,
  };
}

function makeRationalEntry(tag: number, bytes: Uint8Array): WritableIfdEntry {
  return {
    tag,
    type: TIFF_TYPE.RATIONAL,
    count: 1,
    payloadBytes: bytes,
  };
}

function align2(n: number): number {
  return (n + 1) & ~1;
}

/**
 * Build a minimal canonical little-endian TIFF ("II") payload with strictly
 * ascending tag IDs in IFD0 and ExifIFD, bounded <= 16,384 bytes.
 *
 * Post-transform consistency invariant:
 * - ALWAYS sets Orientation (0x0112) = 1.
 * - ALWAYS sets PixelXDimension (0xA002) = options.outputWidth.
 * - ALWAYS sets PixelYDimension (0xA003) = options.outputHeight.
 * - NEVER emits GPSInfo, MakerNote, serial numbers, OwnerName, ImageUniqueID, or IFD1 thumbnails.
 */
export function buildExifTiff(
  fields: ExifWriteFields,
  options: BuildExifOptions,
): Result<Uint8Array> {
  const { outputWidth, outputHeight } = options;
  if (
    !Number.isSafeInteger(outputWidth) ||
    outputWidth < 1 ||
    outputWidth > APP_PNG_LIMITS.maxWidth ||
    !Number.isSafeInteger(outputHeight) ||
    outputHeight < 1 ||
    outputHeight > APP_PNG_LIMITS.maxHeight ||
    outputWidth * outputHeight > APP_PNG_LIMITS.maxPixels
  ) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_DIMENSIONS",
      "EXIF output dimensions must be valid positive integers within carrier limits.",
    );
  }

  if (
    options.maxBytes !== undefined &&
    (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 1)
  ) {
    return err("RESOURCE_LIMIT", "INVALID_LIMITS", "EXIF maxBytes must be a positive safe integer.");
  }
  const maxBytes =
    options.maxBytes === undefined
      ? MAX_EXIF_WRITE_BYTES
      : Math.min(options.maxBytes, MAX_EXIF_WRITE_BYTES);

  const outOrientation = options.orientation ?? 1;
  if (!Number.isSafeInteger(outOrientation) || outOrientation < 1 || outOrientation > 8) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_EXIF_ORIENTATION",
      "EXIF orientation must be an integer between 1 and 8.",
    );
  }

  const ifd0Entries: WritableIfdEntry[] = [];

  const asciiInputs: ReadonlyArray<readonly [number, string | undefined, string]> = [
    [EXIF_TAG.IMAGE_DESCRIPTION, fields.imageDescription, "ImageDescription"],
    [EXIF_TAG.MAKE, fields.make, "Make"],
    [EXIF_TAG.MODEL, fields.model, "Model"],
    [EXIF_TAG.SOFTWARE, fields.software, "Software"],
    [EXIF_TAG.DATE_TIME, fields.dateTime, "DateTime"],
    [EXIF_TAG.ARTIST, fields.artist, "Artist"],
    [EXIF_TAG.COPYRIGHT, fields.copyright, "Copyright"],
  ];

  for (const [tag, val, label] of asciiInputs) {
    if (val !== undefined && val.length > 0) {
      const enc = validateExifAsciiString(val, label);
      if (!enc.ok) return enc;
      ifd0Entries.push(makeAsciiEntry(tag, enc.value));
    }
  }

  // Post-transform consistency invariant: Orientation = 1 by default (or preserved orientation when unrotated)
  ifd0Entries.push(makeShortEntry(EXIF_TAG.ORIENTATION, outOrientation));

  const xRes = fields.xResolution ?? fields.yResolution;
  const yRes = fields.yResolution ?? fields.xResolution;
  if (xRes !== undefined && yRes !== undefined) {
    const xEnc = encodePositiveRational(xRes, "XResolution");
    if (!xEnc.ok) return xEnc;
    const yEnc = encodePositiveRational(yRes, "YResolution");
    if (!yEnc.ok) return yEnc;
    const unit = fields.resolutionUnit ?? 2;
    if (unit !== 1 && unit !== 2 && unit !== 3) {
      return err("MALFORMED_PAYLOAD", "INVALID_RESOLUTION_UNIT", "EXIF ResolutionUnit must be 1, 2, or 3.");
    }
    ifd0Entries.push(makeRationalEntry(EXIF_TAG.X_RESOLUTION, xEnc.value));
    ifd0Entries.push(makeRationalEntry(EXIF_TAG.Y_RESOLUTION, yEnc.value));
    ifd0Entries.push(makeShortEntry(EXIF_TAG.RESOLUTION_UNIT, unit));
  }

  // ExifIFD pointer placeholder (patched after layout calculation)
  ifd0Entries.push(makeLongEntry(EXIF_TAG.EXIF_IFD_POINTER, 0));

  // Strictly ascending tag IDs in IFD0
  ifd0Entries.sort((a, b) => a.tag - b.tag);

  // ExifIFD entries (strictly ascending tag IDs)
  const colorSpaceVal = fields.colorSpace === "Uncalibrated" ? 0xffff : 1;
  const exifEntries: WritableIfdEntry[] = [
    makeShortEntry(EXIF_TAG.COLOR_SPACE, colorSpaceVal),
    makeLongEntry(EXIF_TAG.PIXEL_X_DIMENSION, outputWidth),
    makeLongEntry(EXIF_TAG.PIXEL_Y_DIMENSION, outputHeight),
  ];
  exifEntries.sort((a, b) => a.tag - b.tag);

  // Layout calculation
  const headerSize = 8;
  const ifd0Size = 2 + ifd0Entries.length * 12 + 4;
  let cursor = align2(headerSize + ifd0Size);

  const ifd0DataOffsets: number[] = new Array<number>(ifd0Entries.length).fill(0);
  for (let i = 0; i < ifd0Entries.length; i++) {
    const entry = ifd0Entries[i]!;
    if (entry.payloadBytes && entry.payloadBytes.length > 4) {
      ifd0DataOffsets[i] = cursor;
      cursor = align2(cursor + entry.payloadBytes.length);
    }
  }

  const exifIfdOffset = align2(cursor);
  const exifIfdSize = 2 + exifEntries.length * 12 + 4;
  const totalSize = exifIfdOffset + exifIfdSize;

  if (totalSize > maxBytes) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_LARGE",
      "Constructed EXIF TIFF exceeds maximum write size (16,384 bytes).",
    );
  }

  const out = new Uint8Array(totalSize);

  // TIFF Header: "II", 42, IFD0 offset = 8
  out[0] = 0x49;
  out[1] = 0x49;
  writeU16LE(out, 2, 42);
  writeU32LE(out, 4, headerSize);

  // Write IFD0
  writeU16LE(out, headerSize, ifd0Entries.length);
  for (let i = 0; i < ifd0Entries.length; i++) {
    const entry = ifd0Entries[i]!;
    const pos = headerSize + 2 + i * 12;
    writeU16LE(out, pos, entry.tag);
    writeU16LE(out, pos + 2, entry.type);
    writeU32LE(out, pos + 4, entry.count);

    if (entry.tag === EXIF_TAG.EXIF_IFD_POINTER) {
      writeU32LE(out, pos + 8, exifIfdOffset);
    } else if (entry.payloadBytes) {
      if (entry.payloadBytes.length <= 4) {
        out.set(entry.payloadBytes, pos + 8);
      } else {
        const dataOff = ifd0DataOffsets[i]!;
        writeU32LE(out, pos + 8, dataOff);
        out.set(entry.payloadBytes, dataOff);
      }
    } else if (entry.type === TIFF_TYPE.SHORT) {
      writeU16LE(out, pos + 8, entry.inlineValue ?? 0);
    } else {
      writeU32LE(out, pos + 8, entry.inlineValue ?? 0);
    }
  }
  // IFD0 next-IFD pointer = 0 (never emit IFD1 thumbnail)
  writeU32LE(out, headerSize + 2 + ifd0Entries.length * 12, 0);

  // Write ExifIFD
  writeU16LE(out, exifIfdOffset, exifEntries.length);
  for (let i = 0; i < exifEntries.length; i++) {
    const entry = exifEntries[i]!;
    const pos = exifIfdOffset + 2 + i * 12;
    writeU16LE(out, pos, entry.tag);
    writeU16LE(out, pos + 2, entry.type);
    writeU32LE(out, pos + 4, entry.count);
    if (entry.type === TIFF_TYPE.SHORT) {
      writeU16LE(out, pos + 8, entry.inlineValue ?? 0);
    } else {
      writeU32LE(out, pos + 8, entry.inlineValue ?? 0);
    }
  }
  // ExifIFD next-IFD pointer = 0
  writeU32LE(out, exifIfdOffset + 2 + exifEntries.length * 12, 0);

  return ok(out);
}

/**
 * Wrap raw TIFF bytes with the 6-byte JPEG APP1 EXIF prefix ("Exif\0\0").
 */
export function wrapExifApp1(tiffBytes: Uint8Array): Result<Uint8Array> {
  const norm = normalizeBytes(tiffBytes);
  if (!norm.ok) return norm;
  const bytes = norm.value;

  if (bytes.length < 8) {
    return err("MALFORMED_CARRIER", "EXIF_TRUNCATED", "TIFF payload is too short to wrap in APP1.");
  }
  const isII = bytes[0] === 0x49 && bytes[1] === 0x49;
  const isMM = bytes[0] === 0x4d && bytes[1] === 0x4d;
  if (!isII && !isMM) {
    return err(
      "MALFORMED_CARRIER",
      "EXIF_BAD_BYTE_ORDER",
      "TIFF payload must start with 'II' or 'MM' byte order marker.",
    );
  }
  if (bytes.length + EXIF_APP1_PREFIX.length > MAX_EXIF_PARSE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "EXIF_TOO_LARGE",
      "Wrapped EXIF APP1 payload exceeds 65,536-byte limit.",
    );
  }

  const out = new Uint8Array(EXIF_APP1_PREFIX.length + bytes.length);
  out.set(EXIF_APP1_PREFIX, 0);
  out.set(bytes, EXIF_APP1_PREFIX.length);
  return ok(out);
}
