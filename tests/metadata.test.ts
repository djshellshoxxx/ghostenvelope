import { describe, expect, it } from "vitest";
import {
  EXIF_APP1_PREFIX,
  EXIF_TAG,
  MAX_CUSTOM_FIELD_VALUE_BYTES,
  MAX_CUSTOM_METADATA_FIELDS,
  MAX_EXIF_ASCII_TAG_BYTES,
  MAX_EXIF_ASCII_TEXT_BYTES,
  MAX_EXIF_PARSE_BYTES,
  MAX_EXIF_WRITE_BYTES,
  MAX_PNG_ANCILLARY_EMIT_CHUNKS,
  MAX_PNG_METADATA_FIELDS,
  MAX_PROFILE_PRESET_PIXELS,
  METADATA_PROFILES,
  METADATA_PROFILES_BY_ID,
  METADATA_PROFILE_REGISTRY_VERSION,
  NON_FABRICATION_NOTICE,
  SRGB_GAMMA_INT,
  buildExifTiff,
  buildPngAncillaryChunks,
  dpiToPixelsPerMeter,
  extractPngMetadataFields,
  findCompatibilityProfile,
  generateProfileFilename,
  getCompatibilityProfile,
  getProfilesByCategory,
  isForbiddenFabricationKey,
  isProfileId,
  isValidPngLatin1Text,
  isValidPngUtf8Text,
  parseExifTiff,
  pixelsPerMeterToDpi,
  planMetadataExport,
  sanitizeMetadataPreview,
  serializePngChunk,
  validateCustomMetadataEntry,
  validateCustomMetadataFields,
  wrapExifApp1,
  type MetadataField,
  type MetadataFieldStatus,
  type ProfileId,
} from "../src/metadata/index.js";
import { containsForbiddenMetadataValue } from "../src/metadata/key-guard.js";
import { validatePngPreflight } from "../src/png/index.js";
import { APP_PNG_LIMITS } from "../src/shared/index.js";
import { createMetadataStatusBadge } from "../src/ui/components/metadata-inspector.js";
import { be32, cat, chunk, makePng } from "./fixtures.js";

function u16Bytes(val: number, le: boolean): number[] {
  return le ? [val & 0xff, (val >>> 8) & 0xff] : [(val >>> 8) & 0xff, val & 0xff];
}

function u32Bytes(val: number, le: boolean): number[] {
  return le
    ? [val & 0xff, (val >>> 8) & 0xff, (val >>> 16) & 0xff, (val >>> 24) & 0xff]
    : [(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff];
}

interface RawIfdEntrySpec {
  tag: number;
  type: number;
  count: number;
  inlineBytes?: number[];
  externalBytes?: Uint8Array;
}

/**
 * Helper to synthesize raw II (LE) or MM (BE) TIFF buffers with arbitrary IFD0,
 * ExifIFD, GPS IFD, and IFD1 structures for parser testing.
 */
function buildSyntheticTiff(opts: {
  le: boolean;
  ifd0: RawIfdEntrySpec[];
  exifIfd?: RawIfdEntrySpec[];
  gpsIfd?: RawIfdEntrySpec[];
  ifd1?: RawIfdEntrySpec[];
  ifd0NextOverride?: number;
  ifd1NextOverride?: number;
  prependApp1?: boolean;
}): Uint8Array {
  const { le } = opts;
  const ifd0Entries = [...opts.ifd0];
  const hasExif = opts.exifIfd !== undefined;
  const hasGps = opts.gpsIfd !== undefined;

  if (hasExif) {
    ifd0Entries.push({ tag: EXIF_TAG.EXIF_IFD_POINTER, type: 4, count: 1 });
  }
  if (hasGps) {
    ifd0Entries.push({ tag: EXIF_TAG.GPS_INFO_IFD_POINTER, type: 4, count: 1 });
  }
  ifd0Entries.sort((a, b) => a.tag - b.tag);

  const align2 = (n: number): number => (n + 1) & ~1;
  const headerLen = 8;
  const ifdSize = (n: number): number => 2 + n * 12 + 4;

  let cursor = align2(headerLen + ifdSize(ifd0Entries.length));
  const ifd0ExtOffsets = new Map<number, number>();
  for (let i = 0; i < ifd0Entries.length; i++) {
    const e = ifd0Entries[i]!;
    if (e.externalBytes && e.externalBytes.length > 4) {
      ifd0ExtOffsets.set(i, cursor);
      cursor = align2(cursor + e.externalBytes.length);
    }
  }

  let exifOffset = 0;
  const exifExtOffsets = new Map<number, number>();
  const exifEntries = opts.exifIfd ? [...opts.exifIfd].sort((a, b) => a.tag - b.tag) : [];
  if (hasExif) {
    exifOffset = align2(cursor);
    cursor = align2(exifOffset + ifdSize(exifEntries.length));
    for (let i = 0; i < exifEntries.length; i++) {
      const e = exifEntries[i]!;
      if (e.externalBytes && e.externalBytes.length > 4) {
        exifExtOffsets.set(i, cursor);
        cursor = align2(cursor + e.externalBytes.length);
      }
    }
  }

  let gpsOffset = 0;
  const gpsEntries = opts.gpsIfd ? [...opts.gpsIfd].sort((a, b) => a.tag - b.tag) : [];
  if (hasGps) {
    gpsOffset = align2(cursor);
    cursor = align2(gpsOffset + ifdSize(gpsEntries.length));
  }

  let ifd1Offset = 0;
  const ifd1Entries = opts.ifd1 ? [...opts.ifd1].sort((a, b) => a.tag - b.tag) : [];
  if (opts.ifd1 !== undefined) {
    ifd1Offset = align2(cursor);
    cursor = align2(ifd1Offset + ifdSize(ifd1Entries.length));
  }

  const buf = new Uint8Array(cursor);
  // Header
  buf[0] = le ? 0x49 : 0x4d;
  buf[1] = le ? 0x49 : 0x4d;
  buf.set(u16Bytes(42, le), 2);
  buf.set(u32Bytes(8, le), 4);

  const writeIfd = (
    offset: number,
    entries: RawIfdEntrySpec[],
    extOffsets: Map<number, number>,
    nextPtr: number,
  ): void => {
    buf.set(u16Bytes(entries.length, le), offset);
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!;
      const p = offset + 2 + i * 12;
      buf.set(u16Bytes(e.tag, le), p);
      buf.set(u16Bytes(e.type, le), p + 2);
      buf.set(u32Bytes(e.count, le), p + 4);
      if (e.tag === EXIF_TAG.EXIF_IFD_POINTER && e.inlineBytes === undefined) {
        buf.set(u32Bytes(exifOffset, le), p + 8);
      } else if (e.tag === EXIF_TAG.GPS_INFO_IFD_POINTER && e.inlineBytes === undefined) {
        buf.set(u32Bytes(gpsOffset, le), p + 8);
      } else if (e.externalBytes) {
        if (e.externalBytes.length <= 4) {
          buf.set(e.externalBytes, p + 8);
        } else {
          const extOff = extOffsets.get(i)!;
          buf.set(u32Bytes(extOff, le), p + 8);
          buf.set(e.externalBytes, extOff);
        }
      } else if (e.inlineBytes) {
        buf.set(e.inlineBytes.slice(0, 4), p + 8);
      }
    }
    buf.set(u32Bytes(nextPtr, le), offset + 2 + entries.length * 12);
  };

  writeIfd(8, ifd0Entries, ifd0ExtOffsets, opts.ifd0NextOverride ?? ifd1Offset);
  if (hasExif) writeIfd(exifOffset, exifEntries, exifExtOffsets, 0);
  if (hasGps) writeIfd(gpsOffset, gpsEntries, new Map(), 0);
  if (opts.ifd1 !== undefined) writeIfd(ifd1Offset, ifd1Entries, new Map(), opts.ifd1NextOverride ?? 0);

  if (opts.prependApp1) {
    return cat(Uint8Array.from(EXIF_APP1_PREFIX), buf);
  }
  return buf;
}

function asciiBytes(s: string): Uint8Array {
  return Uint8Array.from([...s].map((c) => c.charCodeAt(0)).concat([0]));
}

function rationalBytes(num: number, den: number, le: boolean): Uint8Array {
  return Uint8Array.from([...u32Bytes(num, le), ...u32Bytes(den, le)]);
}

describe("EXIF TIFF parser & canonical writer (src/metadata/exif.ts)", () => {
  for (const le of [true, false]) {
    const label = le ? "little-endian (II)" : "big-endian (MM)";
    it(`parses all standard & sensitive tags in ${label} TIFF and APP1 wrapper`, () => {
      const make = asciiBytes("Canon");
      const model = asciiBytes("EOS R5");
      const software = asciiBytes("Digital Photo Professional");
      const dateTime = asciiBytes("2026:01:02 03:04:05");
      const desc = asciiBytes("Mountain sunset");
      const artist = asciiBytes("Alice Photographer");
      const copyright = asciiBytes("Copyright 2026 Alice");
      const owner = asciiBytes("Alice Owner");
      const bodySerial = asciiBytes("SN-BODY-999999");
      const lensSerial = asciiBytes("SN-LENS-888888");
      const uniqueId = asciiBytes("0123456789abcdef0123456789abcdef");
      const makerNote = Uint8Array.from([0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44]);

      const rawTiff = buildSyntheticTiff({
        le,
        ifd0: [
          { tag: EXIF_TAG.IMAGE_DESCRIPTION, type: 2, count: desc.length, externalBytes: desc },
          { tag: EXIF_TAG.MAKE, type: 2, count: make.length, externalBytes: make },
          { tag: EXIF_TAG.MODEL, type: 2, count: model.length, externalBytes: model },
          { tag: EXIF_TAG.ORIENTATION, type: 3, count: 1, inlineBytes: u16Bytes(6, le) },
          { tag: EXIF_TAG.X_RESOLUTION, type: 5, count: 1, externalBytes: rationalBytes(300, 1, le) },
          { tag: EXIF_TAG.Y_RESOLUTION, type: 5, count: 1, externalBytes: rationalBytes(300, 1, le) },
          { tag: EXIF_TAG.RESOLUTION_UNIT, type: 3, count: 1, inlineBytes: u16Bytes(2, le) },
          { tag: EXIF_TAG.SOFTWARE, type: 2, count: software.length, externalBytes: software },
          { tag: EXIF_TAG.DATE_TIME, type: 2, count: dateTime.length, externalBytes: dateTime },
          { tag: EXIF_TAG.ARTIST, type: 2, count: artist.length, externalBytes: artist },
          { tag: EXIF_TAG.COPYRIGHT, type: 2, count: copyright.length, externalBytes: copyright },
        ],
        exifIfd: [
          { tag: EXIF_TAG.MAKER_NOTE, type: 7, count: makerNote.length, externalBytes: makerNote },
          { tag: EXIF_TAG.COLOR_SPACE, type: 3, count: 1, inlineBytes: u16Bytes(1, le) },
          { tag: EXIF_TAG.PIXEL_X_DIMENSION, type: 4, count: 1, inlineBytes: u32Bytes(4800, le) },
          { tag: EXIF_TAG.PIXEL_Y_DIMENSION, type: 4, count: 1, inlineBytes: u32Bytes(3200, le) },
          { tag: EXIF_TAG.IMAGE_UNIQUE_ID, type: 2, count: uniqueId.length, externalBytes: uniqueId },
          { tag: EXIF_TAG.CAMERA_OWNER_NAME, type: 2, count: owner.length, externalBytes: owner },
          { tag: EXIF_TAG.BODY_SERIAL_NUMBER, type: 2, count: bodySerial.length, externalBytes: bodySerial },
          { tag: EXIF_TAG.LENS_SERIAL_NUMBER, type: 2, count: lensSerial.length, externalBytes: lensSerial },
        ],
        gpsIfd: [{ tag: 0x0000, type: 1, count: 4, inlineBytes: [2, 3, 0, 0] }],
        ifd1: [{ tag: 0x0103, type: 3, count: 1, inlineBytes: u16Bytes(6, le) }],
      });

      const app1Wrapped = wrapExifApp1(rawTiff);
      expect(app1Wrapped.ok).toBe(true);
      if (!app1Wrapped.ok) return;

      for (const sample of [rawTiff, app1Wrapped.value]) {
        const res = parseExifTiff(sample);
        expect(res.ok).toBe(true);
        if (!res.ok) return;

        expect(res.value.byteOrder).toBe(le ? "II" : "MM");
        expect(res.value.orientation).toBe(6);
        expect(res.value.xResolution).toBe(300);
        expect(res.value.yResolution).toBe(300);
        expect(res.value.resolutionUnit).toBe(2);
        expect(res.value.colorSpace).toBe("sRGB");
        expect(res.value.pixelXDimension).toBe(4800);
        expect(res.value.pixelYDimension).toBe(3200);
        expect(res.value.hasGps).toBe(true);
        expect(res.value.hasMakerNote).toBe(true);
        expect(res.value.hasThumbnail).toBe(true);
        expect(res.value.hasSensitiveFields).toBe(true);

        const byKey = new Map(res.value.fields.map((f) => [f.key, f]));
        expect(byKey.get("EXIF:Make")?.value).toBe("Canon");
        expect(byKey.get("EXIF:Model")?.value).toBe("EOS R5");
        expect(byKey.get("EXIF:Software")?.value).toBe("Digital Photo Professional");
        expect(byKey.get("EXIF:DateTime")?.value).toBe("2026:01:02 03:04:05");
        expect(byKey.get("EXIF:ImageDescription")?.value).toBe("Mountain sunset");
        expect(byKey.get("EXIF:Artist")?.value).toBe("Alice Photographer");
        expect(byKey.get("EXIF:Artist")?.sensitive).toBe(true);
        expect(byKey.get("EXIF:Copyright")?.value).toBe("Copyright 2026 Alice");
        expect(byKey.get("EXIF:Copyright")?.sensitive).toBe(true);

        // Mandatory sensitive tags flagged sensitive: true
        for (const sensitiveKey of [
          "EXIF:GPSInfo",
          "EXIF:MakerNote",
          "EXIF:CameraOwnerName",
          "EXIF:BodySerialNumber",
          "EXIF:LensSerialNumber",
          "EXIF:ImageUniqueID",
          "EXIF:Thumbnail",
        ]) {
          expect(byKey.get(sensitiveKey)?.sensitive).toBe(true);
        }
        expect(byKey.get("EXIF:GPSInfo")?.category).toBe("location-sensitive");
      }
    });
  }

  it("defends against cyclic IFD pointers, excessive IFDs, excessive entries, overflow, and oversized payloads", () => {
    // 1. Self-loop IFD0 -> IFD0
    const selfLoop = buildSyntheticTiff({
      le: true,
      ifd0: [{ tag: EXIF_TAG.ORIENTATION, type: 3, count: 1, inlineBytes: [1, 0, 0, 0] }],
      ifd0NextOverride: 8,
    });
    const rSelf = parseExifTiff(selfLoop);
    expect(rSelf.ok).toBe(false);
    if (!rSelf.ok) expect(rSelf.error.reason).toBe("EXIF_IFD_CYCLE");

    // 2. Two-node cycle IFD0 -> IFD1 -> IFD0
    const twoCycle = buildSyntheticTiff({
      le: true,
      ifd0: [{ tag: EXIF_TAG.ORIENTATION, type: 3, count: 1, inlineBytes: [1, 0, 0, 0] }],
      ifd1: [{ tag: 0x0103, type: 3, count: 1, inlineBytes: [6, 0, 0, 0] }],
      ifd1NextOverride: 8,
    });
    const rTwo = parseExifTiff(twoCycle);
    expect(rTwo.ok).toBe(false);
    if (!rTwo.ok) expect(rTwo.error.reason).toBe("EXIF_IFD_CYCLE");

    // 3. Sub-IFD pointer back to IFD0
    const subCycle = buildSyntheticTiff({
      le: true,
      ifd0: [{ tag: EXIF_TAG.EXIF_IFD_POINTER, type: 4, count: 1, inlineBytes: u32Bytes(8, true) }],
    });
    const rSub = parseExifTiff(subCycle);
    expect(rSub.ok).toBe(false);
    if (!rSub.ok) expect(rSub.error.reason).toBe("EXIF_IFD_CYCLE");

    // 4. Excessive IFD entry count (> 128)
    const tooManyEntries = new Uint8Array(32);
    tooManyEntries.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0);
    tooManyEntries.set(u16Bytes(129, true), 8);
    const rEntries = parseExifTiff(tooManyEntries);
    expect(rEntries.ok).toBe(false);
    if (!rEntries.ok) {
      expect(rEntries.error.code).toBe("RESOURCE_LIMIT");
      expect(rEntries.error.reason).toBe("EXIF_TOO_MANY_ENTRIES");
    }

    // 5. BigInt count * typeSize overflow attempt (0xFFFFFFFF * 8)
    const overflowTiff = new Uint8Array(26);
    overflowTiff.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0);
    overflowTiff.set(u16Bytes(1, true), 8);
    overflowTiff.set(u16Bytes(EXIF_TAG.X_RESOLUTION, true), 10);
    overflowTiff.set(u16Bytes(5, true), 12); // RATIONAL (8 bytes)
    overflowTiff.set(u32Bytes(0xffffffff, true), 14);
    overflowTiff.set(u32Bytes(8, true), 18);
    overflowTiff.set(u32Bytes(0, true), 22);
    const rOverflow = parseExifTiff(overflowTiff);
    expect(rOverflow.ok).toBe(false);
    if (!rOverflow.ok) expect(rOverflow.error.reason).toBe("EXIF_VALUE_OUT_OF_BOUNDS");

    // 6. Oversized payload (> 65,536 bytes)
    const oversized = new Uint8Array(MAX_EXIF_PARSE_BYTES + 1);
    oversized[0] = 0x49;
    oversized[1] = 0x49;
    const rBig = parseExifTiff(oversized);
    expect(rBig.ok).toBe(false);
    if (!rBig.ok) {
      expect(rBig.error.code).toBe("RESOURCE_LIMIT");
      expect(rBig.error.reason).toBe("EXIF_TOO_LARGE");
    }

    // 7. > 4 IFDs (chain of 5 distinct IFDs)
    const fiveIfds = new Uint8Array(8 + 5 * 6);
    fiveIfds.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0);
    for (let i = 0; i < 5; i++) {
      const off = 8 + i * 6;
      fiveIfds.set(u16Bytes(0, true), off); // 0 entries
      fiveIfds.set(u32Bytes(i < 4 ? off + 6 : 0, true), off + 2);
    }
    const rFive = parseExifTiff(fiveIfds);
    expect(rFive.ok).toBe(false);
    if (!rFive.ok) {
      expect(rFive.error.code).toBe("RESOURCE_LIMIT");
      expect(rFive.error.reason).toBe("EXIF_TOO_MANY_IFDS");
    }

    // 8. SharedArrayBuffer rejected fail-closed
    const sab = new SharedArrayBuffer(32);
    const rSab = parseExifTiff(new Uint8Array(sab));
    expect(rSab.ok).toBe(false);
    if (!rSab.ok) expect(rSab.error.reason).toBe("SHARED_INPUT");
  });

  it("writes canonical LE TIFF with strictly ascending tag IDs and enforces post-transform consistency", () => {
    const built = buildExifTiff(
      {
        software: "GIMP",
        make: "Canon",
        model: "EOS R6",
        imageDescription: "Clean export",
        xResolution: 300,
        yResolution: 300,
        resolutionUnit: 2,
        colorSpace: "sRGB",
      },
      { outputWidth: 1920, outputHeight: 1280 },
    );
    expect(built.ok).toBe(true);
    if (!built.ok) return;

    const tiff = built.value;
    expect(tiff.length).toBeLessThanOrEqual(MAX_EXIF_WRITE_BYTES);
    expect(tiff[0]).toBe(0x49);
    expect(tiff[1]).toBe(0x49);
    expect(tiff[2]! | (tiff[3]! << 8)).toBe(42);

    // Verify strictly ascending tags in IFD0
    const ifd0Count = tiff[8]! | (tiff[9]! << 8);
    let prevTag = -1;
    let exifIfdOff = 0;
    for (let i = 0; i < ifd0Count; i++) {
      const pos = 10 + i * 12;
      const tag = tiff[pos]! | (tiff[pos + 1]! << 8);
      expect(tag).toBeGreaterThan(prevTag);
      prevTag = tag;
      if (tag === EXIF_TAG.EXIF_IFD_POINTER) {
        exifIfdOff =
          (tiff[pos + 8]! | (tiff[pos + 9]! << 8) | (tiff[pos + 10]! << 16) | (tiff[pos + 11]! << 24)) >>> 0;
      }
    }
    // IFD0 next pointer must be 0 (no IFD1 thumbnail)
    const nextPtrOff = 10 + ifd0Count * 12;
    const nextPtr =
      (tiff[nextPtrOff]! | (tiff[nextPtrOff + 1]! << 8) | (tiff[nextPtrOff + 2]! << 16) | (tiff[nextPtrOff + 3]! << 24)) >>>
      0;
    expect(nextPtr).toBe(0);

    // Verify strictly ascending tags in ExifIFD
    expect(exifIfdOff).toBeGreaterThan(8);
    const exifCount = tiff[exifIfdOff]! | (tiff[exifIfdOff + 1]! << 8);
    let prevExifTag = -1;
    for (let i = 0; i < exifCount; i++) {
      const pos = exifIfdOff + 2 + i * 12;
      const tag = tiff[pos]! | (tiff[pos + 1]! << 8);
      expect(tag).toBeGreaterThan(prevExifTag);
      prevExifTag = tag;
    }

    // Round-trip through parseExifTiff
    const parsed = parseExifTiff(tiff);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.orientation).toBe(1);
    expect(parsed.value.pixelXDimension).toBe(1920);
    expect(parsed.value.pixelYDimension).toBe(1280);
    expect(parsed.value.xResolution).toBe(300);
    expect(parsed.value.yResolution).toBe(300);
    expect(parsed.value.colorSpace).toBe("sRGB");
    expect(parsed.value.hasGps).toBe(false);
    expect(parsed.value.hasMakerNote).toBe(false);
    expect(parsed.value.hasThumbnail).toBe(false);
  });

  it("sanitizes preview strings by removing control/BiDi/lone-surrogates and bounding to 256 chars", () => {
    const hostile = "Hello\u0000\u0007\u202EWorld\r\n\tTest\uD800" + "A".repeat(400);
    const cleaned = sanitizeMetadataPreview(hostile);
    expect(cleaned.length).toBeLessThanOrEqual(256);
    expect(cleaned.startsWith("HelloWorld Test")).toBe(true);
    expect(cleaned).not.toContain("\u0000");
    expect(cleaned).not.toContain("\u202E");
  });
});

describe("PNG metadata codec (src/metadata/png-meta.ts)", () => {
  it("builds and extracts sRGB, gAMA, pHYs, eXIf, tEXt, and uncompressed UTF-8 iTXt chunks cleanly", () => {
    const tiffRes = buildExifTiff(
      { make: "Fujifilm", software: "Krita", xResolution: 300, yResolution: 300 },
      { outputWidth: 64, outputHeight: 48 },
    );
    expect(tiffRes.ok).toBe(true);
    if (!tiffRes.ok) return;

    const chunksRes = buildPngAncillaryChunks({
      srgbIntent: 0,
      gamma: SRGB_GAMMA_INT,
      dpi: 300,
      exifTiffBytes: tiffRes.value,
      textEntries: [
        { keyword: "Software", value: "Krita" },
        { keyword: "parameters", value: "landscape, steps: 20, cfg: 7" },
        { keyword: "Description", value: "Café 日本語 🌿" }, // non-Latin-1 -> auto uncompressed iTXt
      ],
    });
    expect(chunksRes.ok).toBe(true);
    if (!chunksRes.ok) return;

    const types = chunksRes.value.map((c) => c.type);
    expect(types).toEqual(["sRGB", "gAMA", "pHYs", "eXIf", "tEXt", "tEXt", "iTXt"]);

    // Verify iTXt has compressionFlag === 0
    const itxtChunk = chunksRes.value.find((c) => c.type === "iTXt")!;
    const nulPos = itxtChunk.data.indexOf(0);
    expect(itxtChunk.data[nulPos + 1]).toBe(0); // compressionFlag === 0

    // Serialize every chunk with exact CRC-32 and insert into a real PNG
    const serialized = chunksRes.value.map((c) => {
      const s = serializePngChunk(c);
      expect(s.ok).toBe(true);
      return s.ok ? s.value : new Uint8Array();
    });
    const png = makePng(64, 48, 8, 2, { before: serialized });

    // Confirm real PNG preflight accepts every emitted chunk and CRC!
    const preflight = validatePngPreflight(png);
    expect(preflight.ok).toBe(true);

    // Extract back through extractPngMetadataFields
    const extracted = extractPngMetadataFields(png);
    expect(extracted.ok).toBe(true);
    if (!extracted.ok) return;

    expect(extracted.value.srgbIntent).toBe(0);
    expect(extracted.value.gamma).toBe(SRGB_GAMMA_INT);
    expect(extracted.value.phys?.dpiX).toBe(300);
    expect(extracted.value.phys?.dpiY).toBe(300);
    expect(extracted.value.hasCompressedText).toBe(false);
    expect(extracted.value.exif?.pixelXDimension).toBe(64);
    expect(extracted.value.exif?.pixelYDimension).toBe(48);

    const byKey = new Map(extracted.value.fields.map((f) => [f.key, f]));
    expect(byKey.get("PNG:sRGB")?.value).toContain("sRGB");
    expect(byKey.get("PNG:gAMA")?.value).toContain("45455");
    expect(byKey.get("PNG:pHYs")?.value).toContain("300x300 DPI");
    expect(byKey.get("EXIF:Make")?.value).toBe("Fujifilm");
    expect(byKey.get("PNG:tEXt:Software")?.value).toBe("Krita");
    expect(byKey.get("PNG:tEXt:parameters")?.category).toBe("ai-workflow");
    expect(byKey.get("PNG:iTXt:Description")?.value).toBe("Café 日本語 🌿");
  });

  it("NEVER inflates zTXt or compressed iTXt (compressionFlag !== 0) and records them safely as sensitive", () => {
    // Adversarial fake zlib bomb garbage inside zTXt and compressed iTXt
    const fakeBomb = Uint8Array.from([0x78, 0x9c, 0xff, 0xff, 0xff, 0x00, 0xde, 0xad]);
    const ztxtPayload = cat(Uint8Array.from([..."XML:com.adobe.xmp".split("").map((c) => c.charCodeAt(0)), 0, 0]), fakeBomb);
    const compressedItxt = cat(
      Uint8Array.from([..."Comment".split("").map((c) => c.charCodeAt(0)), 0, 1, 0, 0, 0]),
      fakeBomb,
    );
    const png = makePng(4, 4, 8, 2, {
      before: [chunk("zTXt", ztxtPayload), chunk("iTXt", compressedItxt)],
    });

    const res = extractPngMetadataFields(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.hasCompressedText).toBe(true);
    expect(res.value.hasSensitiveFields).toBe(true);
    const zField = res.value.fields.find((f) => f.key === "PNG:zTXt:XML:com.adobe.xmp");
    const iField = res.value.fields.find((f) => f.key === "PNG:iTXt:Comment");
    expect(zField?.sensitive).toBe(true);
    expect(zField?.value).toContain("not inflated");
    expect(iField?.sensitive).toBe(true);
    expect(iField?.value).toContain("not inflated");
  });

  it("rejects Exif\\0\\0 prefix inside PNG eXIf builder and validates DPI round-trip", () => {
    const tiffRes = buildExifTiff({ make: "Nikon" }, { outputWidth: 16, outputHeight: 16 });
    expect(tiffRes.ok).toBe(true);
    if (!tiffRes.ok) return;
    const app1Res = wrapExifApp1(tiffRes.value);
    expect(app1Res.ok).toBe(true);
    if (!app1Res.ok) return;

    // PNG eXIf MUST be raw TIFF without Exif\0\0
    const badPngExif = buildPngAncillaryChunks({ exifTiffBytes: app1Res.value });
    expect(badPngExif.ok).toBe(false);

    // Verify all profile DPIs round-trip cleanly via pixels-per-meter
    for (const dpi of [72, 96, 144, 180, 240, 300, 314, 350]) {
      expect(pixelsPerMeterToDpi(dpiToPixelsPerMeter(dpi))).toBe(dpi);
    }
  });

  it("bounds oversized uncompressed iTXt (> 4096 B) safely without crashing", () => {
    const bigText = new Uint8Array(5000).fill(0x41);
    const bigItxt = cat(Uint8Array.from([..."Notes".split("").map((c) => c.charCodeAt(0)), 0, 0, 0, 0, 0]), bigText);
    const png = makePng(4, 4, 8, 2, { before: [chunk("iTXt", bigItxt)] });
    const res = extractPngMetadataFields(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const field = res.value.fields.find((f) => f.key === "PNG:iTXt:Notes");
    expect(field?.value).toContain("exceeds 4096 B");
    expect(field?.rawValue).toBeUndefined();
  });

  it("BT-03: flags provenance, attestation, signature, and watermark PNG text keywords as sensitive", () => {
    const sensitiveKeywords = [
      "C2PA",
      "JUMBF",
      "SynthID",
      "Content-Authenticity",
      "Content_Credential",
      "Provenance",
      "Attestation",
      "Notary",
      "Signature",
      "Watermark",
    ];
    const chunks = sensitiveKeywords.map((kw) =>
      chunk("tEXt", Uint8Array.from([...`${kw}\0test-value`.split("").map((c) => c.charCodeAt(0))])),
    );
    const png = makePng(4, 4, 8, 2, { before: chunks });
    const res = extractPngMetadataFields(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.hasSensitiveFields).toBe(true);
    for (const kw of sensitiveKeywords) {
      const f = res.value.fields.find((field) => field.key === `PNG:tEXt:${kw}`);
      expect(f, `Expected PNG:tEXt:${kw} to be extracted`).toBeDefined();
      expect(f?.sensitive, `Expected PNG:tEXt:${kw} to be marked sensitive`).toBe(true);
    }
  });
});

describe("Versioned Compatibility Profile Registry v2.0.0 (src/metadata/profiles.ts)", () => {
  const EXPECTED_PROFILE_IDS: readonly ProfileId[] = [
    // Category A (10)
    "cam-canon",
    "cam-nikon",
    "cam-sony",
    "cam-fujifilm",
    "cam-panasonic",
    "cam-olympus",
    "mob-iphone",
    "mob-samsung",
    "mob-pixel",
    "mob-android",
    // Category B (9)
    "edit-photoshop",
    "edit-lightroom",
    "edit-gimp",
    "edit-affinity",
    "edit-paintnet",
    "edit-mspaint",
    "edit-preview",
    "edit-krita",
    "edit-imagemagick",
    // Category C (8)
    "ai-sd15",
    "ai-sdxl",
    "ai-flux",
    "ai-midjourney",
    "ai-dalle",
    "ai-comfyui",
    "ai-a1111",
    "ai-other",
    // Category D (8)
    "gen-desktop-ss",
    "gen-mobile-ss",
    "gen-scan",
    "gen-web",
    "gen-social",
    "gen-messaging",
    "gen-photo",
    "custom",
  ];

  it("exposes exact registry version 2.0.0 and all 35 required compatibility profiles", () => {
    expect(METADATA_PROFILE_REGISTRY_VERSION).toBe("2.0.0");
    expect(METADATA_PROFILES.length).toBe(35);
    expect(getProfilesByCategory("camera-mobile").length).toBe(10);
    expect(getProfilesByCategory("image-editor").length).toBe(9);
    expect(getProfilesByCategory("ai-generator").length).toBe(8);
    expect(getProfilesByCategory("general-custom").length).toBe(8);

    const actualIds = METADATA_PROFILES.map((p) => p.id);
    expect(actualIds).toEqual(EXPECTED_PROFILE_IDS);
    for (const id of EXPECTED_PROFILE_IDS) {
      expect(isProfileId(id)).toBe(true);
      expect(findCompatibilityProfile(id)?.id).toBe(id);
      expect(getCompatibilityProfile(id).id).toBe(id);
      expect(METADATA_PROFILES_BY_ID[id].id).toBe(id);
    }
    expect(isProfileId("nonexistent")).toBe(false);
    expect(isProfileId("__proto__")).toBe(false);
    expect(findCompatibilityProfile("__proto__")).toBeUndefined();
  });

  it("enforces width * height <= 16,000,000 and non-fabrication disclosures on EVERY profile preset", () => {
    expect(MAX_PROFILE_PRESET_PIXELS).toBe(16_000_000);
    for (const profile of METADATA_PROFILES) {
      expect(profile.resolutionPresets.length).toBeGreaterThan(0);
      expect(profile.nonFabricationDisclosure).toBe(NON_FABRICATION_NOTICE);
      for (const preset of profile.resolutionPresets) {
        expect(preset.width).toBeGreaterThanOrEqual(1);
        expect(preset.height).toBeGreaterThanOrEqual(1);
        expect(preset.width).toBeLessThanOrEqual(APP_PNG_LIMITS.maxWidth);
        expect(preset.height).toBeLessThanOrEqual(APP_PNG_LIMITS.maxHeight);
        expect(preset.width * preset.height).toBeLessThanOrEqual(16_000_000);
      }
      // Verify no profile suggests forbidden fabrication keys
      for (const key of profile.metadataPreset.suggestedTextKeys ?? []) {
        expect(isForbiddenFabricationKey(key)).toBe(false);
      }
    }

    // Platform fragility UI warnings must be present on social and messaging profiles
    expect(getCompatibilityProfile("gen-social").uiWarning).toContain("recompresses");
    expect(getCompatibilityProfile("gen-messaging").uiWarning).toContain("Document");
  });

  it("generates sanitized profile filenames matching public conventions and sanitizes hostile custom names", () => {
    const fixedDate = new Date(Date.UTC(2026, 4, 15, 9, 8, 7));
    expect(generateProfileFilename("cam-canon", "jpeg", undefined, { sequenceNumber: 42 })).toBe(
      "IMG_0042.JPG",
    );
    expect(generateProfileFilename("cam-nikon", "jpeg", undefined, { sequenceNumber: 7 })).toBe(
      "DSC_0007.JPG",
    );
    expect(generateProfileFilename("mob-pixel", "jpeg", undefined, { sequenceNumber: 5, date: fixedDate })).toBe(
      "PXL_20260515_090807005.jpg",
    );
    expect(generateProfileFilename("gen-desktop-ss", "png", undefined, { date: fixedDate })).toBe(
      "Screenshot-2026-05-15.png",
    );
    expect(generateProfileFilename("cam-canon", "png", undefined, { sequenceNumber: 1 })).toBe(
      "IMG_0001.png",
    );
    expect(generateProfileFilename("edit-mspaint", "bmp")).toBe("Untitled.bmp");

    // Hostile custom filenames must be flattened, sanitized, and matched to format
    expect(generateProfileFilename("custom", "png", "../../etc/passwd")).toBe("passwd.png");
    expect(generateProfileFilename("custom", "jpeg", "CON")).toBe("_CON.jpg");
    expect(generateProfileFilename("custom", "bmp", "bad\u202Ename\x00.png")).toBe("badname.bmp");
    const longEmoji = "🔥".repeat(80);
    const longOut = generateProfileFilename("custom", "png", longEmoji);
    expect(longOut.endsWith(".png")).toBe(true);
    expect(new TextEncoder().encode(longOut).byteLength).toBeLessThanOrEqual(200);
  });
});

describe("Metadata Inspector, Scrubber & Anti-Fabrication Guards (src/metadata/inspector.ts)", () => {
  const mixedSourceFields: readonly MetadataField[] = [
    { key: "EXIF:Make", category: "camera", sensitive: false, value: "Canon", rawValue: "Canon", container: "exif" },
    { key: "EXIF:Model", category: "camera", sensitive: false, value: "EOS R5", rawValue: "EOS R5", container: "exif" },
    { key: "EXIF:Software", category: "software", sensitive: false, value: "Lightroom", rawValue: "Lightroom", container: "exif" },
    { key: "EXIF:Orientation", category: "dimensions", sensitive: false, value: "6", rawValue: "6", container: "exif" },
    { key: "EXIF:XResolution", category: "dimensions", sensitive: false, value: "300", rawValue: "300", container: "exif" },
    { key: "EXIF:PixelXDimension", category: "dimensions", sensitive: false, value: "4800", rawValue: "4800", container: "exif" },
    { key: "EXIF:PixelYDimension", category: "dimensions", sensitive: false, value: "3200", rawValue: "3200", container: "exif" },
    { key: "EXIF:DateTime", category: "descriptive", sensitive: true, value: "2026:01:02 03:04:05", rawValue: "2026:01:02 03:04:05", container: "exif" },
    { key: "EXIF:GPSInfo", category: "location-sensitive", sensitive: true, value: "GPS IFD present (5 tags)", container: "exif" },
    { key: "EXIF:MakerNote", category: "identifier-sensitive", sensitive: true, value: "Binary MakerNote (512 bytes)", container: "exif" },
    { key: "EXIF:BodySerialNumber", category: "identifier-sensitive", sensitive: true, value: "SN-123456", rawValue: "SN-123456", container: "exif" },
    { key: "EXIF:LensSerialNumber", category: "identifier-sensitive", sensitive: true, value: "LN-654321", rawValue: "LN-654321", container: "exif" },
    { key: "EXIF:CameraOwnerName", category: "identifier-sensitive", sensitive: true, value: "Alice", rawValue: "Alice", container: "exif" },
    { key: "EXIF:ImageUniqueID", category: "identifier-sensitive", sensitive: true, value: "deadbeef", rawValue: "deadbeef", container: "exif" },
    { key: "EXIF:Artist", category: "identifier-sensitive", sensitive: true, value: "Alice Artist", rawValue: "Alice Artist", container: "exif" },
    { key: "EXIF:Thumbnail", category: "identifier-sensitive", sensitive: true, value: "Embedded IFD1 thumbnail", container: "exif" },
    { key: "PNG:tEXt:parameters", category: "ai-workflow", sensitive: false, value: "steps: 20", rawValue: "steps: 20", container: "png-text" },
    { key: "PNG:zTXt:XML:com.adobe.xmp", category: "identifier-sensitive", sensitive: true, value: "Compressed zTXt chunk (200 bytes, not inflated)", container: "png-ztxt" },
  ];

  it("strips ALL metadata in default strip-all mode across PNG, JPEG, and BMP", () => {
    for (const targetFormat of ["png", "jpeg", "bmp"] as const) {
      const plan = planMetadataExport(mixedSourceFields, {
        mode: "strip-all",
        targetFormat,
        outputWidth: 1920,
        outputHeight: 1080,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) continue;

      expect(plan.value.outputFields).toEqual([]);
      expect(plan.value.dpi).toBeUndefined();
      expect(plan.value.exifTiffBytes).toBeUndefined();
      expect(plan.value.exifApp1Bytes).toBeUndefined();
      if (targetFormat === "png") {
        expect(plan.value.pngAncillaryChunks).toEqual([]);
      } else {
        expect(plan.value.pngAncillaryChunks).toBeUndefined();
      }
      expect(plan.value.diff.length).toBe(mixedSourceFields.length);
      expect(plan.value.diff.every((d) => d.status === "removed")).toBe(true);
    }
  });

  it("forcibly scrubs GPS, serials, MakerNote, OwnerName, Thumbnail, Artist, DateTime, and zTXt in preserve-safe mode", () => {
    const plan = planMetadataExport(mixedSourceFields, {
      mode: "preserve-safe",
      targetFormat: "jpeg",
      outputWidth: 1920,
      outputHeight: 1280,
    });
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;

    const diffByKey = new Map(plan.value.diff.map((d) => [d.key, d]));
    for (const strippedKey of [
      "EXIF:GPSInfo",
      "EXIF:MakerNote",
      "EXIF:BodySerialNumber",
      "EXIF:LensSerialNumber",
      "EXIF:CameraOwnerName",
      "EXIF:ImageUniqueID",
      "EXIF:Artist",
      "EXIF:Thumbnail",
      "EXIF:DateTime",
      "PNG:zTXt:XML:com.adobe.xmp",
    ]) {
      expect(diffByKey.get(strippedKey)?.status).toBe("removed");
    }

    // PNG-only AI parameters marked unsupported-by-format on JPEG
    expect(diffByKey.get("PNG:tEXt:parameters")?.status).toBe("unsupported-by-format");

    // Safe EXIF fields preserved & post-transform invariants modified
    expect(diffByKey.get("EXIF:Make")?.status).toBe("preserved");
    expect(diffByKey.get("EXIF:Orientation")?.status).toBe("modified");
    expect(diffByKey.get("EXIF:Orientation")?.outputValue).toBe("1");
    expect(diffByKey.get("EXIF:PixelXDimension")?.status).toBe("modified");
    expect(diffByKey.get("EXIF:PixelXDimension")?.outputValue).toBe("1920");
    expect(diffByKey.get("EXIF:PixelYDimension")?.outputValue).toBe("1280");

    // Emitted APP1 EXIF parses cleanly with Orientation=1 and zero sensitive tags
    expect(plan.value.exifApp1Bytes).toBeDefined();
    expect(plan.value.dpi).toBe(300);
    const reparsed = parseExifTiff(plan.value.exifApp1Bytes!);
    expect(reparsed.ok).toBe(true);
    if (!reparsed.ok) return;
    expect(reparsed.value.orientation).toBe(1);
    expect(reparsed.value.pixelXDimension).toBe(1920);
    expect(reparsed.value.pixelYDimension).toBe(1280);
    expect(reparsed.value.hasGps).toBe(false);
    expect(reparsed.value.hasMakerNote).toBe(false);
    expect(reparsed.value.hasThumbnail).toBe(false);
    expect(reparsed.value.hasSensitiveFields).toBe(false);
  });

  it("enforces preserve-genuine-raw warnings, default sensitive stripping, and explicit text confirmation", () => {
    const plan = planMetadataExport(mixedSourceFields, {
      mode: "preserve-genuine-raw",
      targetFormat: "jpeg",
      outputWidth: 1920,
      outputHeight: 1280,
      allowConfirmedSensitiveKeys: ["EXIF:Artist", "EXIF:GPSInfo"],
    });
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;

    expect(plan.value.warnings.length).toBeGreaterThanOrEqual(2);
    const diffByKey = new Map(plan.value.diff.map((d) => [d.key, d]));
    // DateTime is sensitive (capture timestamp) and stripped unless explicitly confirmed
    expect(diffByKey.get("EXIF:DateTime")?.status).toBe("removed");
    // Explicitly confirmed text field Artist preserved
    expect(diffByKey.get("EXIF:Artist")?.status).toBe("preserved");
    // Unconfirmed serial/MakerNote stripped, AND binary GPSInfo still never re-emitted
    expect(diffByKey.get("EXIF:BodySerialNumber")?.status).toBe("removed");
    expect(diffByKey.get("EXIF:GPSInfo")?.status).toBe("removed");

    const reparsed = parseExifTiff(plan.value.exifTiffBytes!);
    expect(reparsed.ok).toBe(true);
    if (!reparsed.ok) return;
    expect(reparsed.value.hasGps).toBe(false);
    expect(reparsed.value.fields.some((f) => f.key === "EXIF:Artist" && f.value === "Alice Artist")).toBe(true);
    expect(reparsed.value.fields.some((f) => f.key === "EXIF:DateTime")).toBe(false);

    // Explicit DateTime confirmation preserves EXIF:DateTime in genuine-raw
    const confirmedDatePlan = planMetadataExport(mixedSourceFields, {
      mode: "preserve-genuine-raw",
      targetFormat: "jpeg",
      outputWidth: 1920,
      outputHeight: 1280,
      allowConfirmedSensitiveKeys: ["EXIF:Artist", "EXIF:DateTime"],
    });
    expect(confirmedDatePlan.ok).toBe(true);
    if (!confirmedDatePlan.ok) return;
    const confirmedDiff = new Map(confirmedDatePlan.value.diff.map((d) => [d.key, d]));
    expect(confirmedDiff.get("EXIF:DateTime")?.status).toBe("preserved");
    const reparsedWithDate = parseExifTiff(confirmedDatePlan.value.exifTiffBytes!);
    expect(reparsedWithDate.ok).toBe(true);
    if (!reparsedWithDate.ok) return;
    expect(
      reparsedWithDate.value.fields.some(
        (f) => f.key === "EXIF:DateTime" && f.value === "2026:01:02 03:04:05",
      ),
    ).toBe(true);
  });

  it("marks EXIF and text metadata unsupported-by-format when exporting to BMP while preserving DIB density", () => {
    const plan = planMetadataExport(mixedSourceFields, {
      mode: "preserve-safe",
      targetFormat: "bmp",
      outputWidth: 800,
      outputHeight: 600,
    });
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;

    expect(plan.value.exifTiffBytes).toBeUndefined();
    expect(plan.value.exifApp1Bytes).toBeUndefined();
    expect(plan.value.pngAncillaryChunks).toBeUndefined();
    expect(plan.value.dpi).toBe(300);
    expect(plan.value.pixelsPerMeter).toBe(dpiToPixelsPerMeter(300));

    const diffByKey = new Map(plan.value.diff.map((d) => [d.key, d]));
    expect(diffByKey.get("EXIF:Make")?.status).toBe("unsupported-by-format");
    expect(diffByKey.get("EXIF:Software")?.status).toBe("unsupported-by-format");
    expect(diffByKey.get("PNG:tEXt:parameters")?.status).toBe("unsupported-by-format");
    expect(diffByKey.get("EXIF:XResolution")?.status).toBe("preserved");
    expect(diffByKey.get("EXIF:GPSInfo")?.status).toBe("removed");
  });

  it("enforces strict anti-fabrication guard against C2PA, JUMBF, signatures, GPS, serials, owner, MakerNote, and prototype pollution", () => {
    const forbiddenKeys = [
      "C2PA",
      "c2pa:manifest",
      "JUMBF",
      "ContentCredentials",
      "Content-Credentials",
      "Provenance",
      "HardwareAttestation",
      "DigitalSignature",
      "CryptographicSignature",
      "X509Certificate",
      "GPSInfo",
      "EXIF:GPSLatitude",
      "GPSLongitude",
      "BodySerialNumber",
      "LensSerialNumber",
      "CameraSerialNumber",
      "ImageUniqueID",
      "CameraOwnerName",
      "MakerNote",
      "XMP",
      "XML:com.adobe.xmp",
      "IPTC",
      "__proto__",
      "constructor",
      "prototype",
    ];

    for (const key of forbiddenKeys) {
      expect(isForbiddenFabricationKey(key)).toBe(true);
      const entryRes = validateCustomMetadataEntry({ key, value: "fabricated" });
      expect(entryRes.ok).toBe(false);
      if (!entryRes.ok) {
        expect(entryRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }

      const planRes = planMetadataExport([], {
        mode: "profile-and-user",
        profileId: "ai-dalle",
        targetFormat: "png",
        outputWidth: 1024,
        outputHeight: 1024,
        userFields: [{ key, value: "fabricated" }],
      });
      expect(planRes.ok).toBe(false);
      if (!planRes.ok) {
        expect(planRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }
    }

    // Bounds enforcement: > 16 fields and > 1024 B values rejected
    const seventeen = Array.from({ length: MAX_CUSTOM_METADATA_FIELDS + 1 }, (_, i) => ({
      key: `Note${i}`,
      value: "ok",
    }));
    expect(validateCustomMetadataFields(seventeen).ok).toBe(false);
    expect(
      validateCustomMetadataEntry({
        key: "Description",
        value: "x".repeat(MAX_CUSTOM_FIELD_VALUE_BYTES + 1),
      }).ok,
    ).toBe(false);
  });

  it("applies profile-and-user presets with explicit synthetic-preset / user-supplied tags and platform warnings", () => {
    // 1. GIMP PNG export with user override + UTF-8 description
    const gimpPlan = planMetadataExport(mixedSourceFields, {
      mode: "profile-and-user",
      profileId: "edit-gimp",
      targetFormat: "png",
      outputWidth: 1920,
      outputHeight: 1080,
      userFields: [
        { key: "Description", value: "Custom note 日本語" },
        { key: "parameters", value: "steps: 30" },
      ],
    });
    expect(gimpPlan.ok).toBe(true);
    if (!gimpPlan.ok) return;

    expect(gimpPlan.value.disclosureNotice).toBe(NON_FABRICATION_NOTICE);
    expect(gimpPlan.value.dpi).toBe(72);
    expect(gimpPlan.value.exifTiffBytes).toBeUndefined(); // Clean GIMP PNG: sRGB + gAMA + pHYs + tEXt/iTXt
    const chunkTypes = (gimpPlan.value.pngAncillaryChunks ?? []).map((c) => c.type);
    expect(chunkTypes).toEqual(["sRGB", "gAMA", "pHYs", "tEXt", "iTXt", "tEXt"]);
    expect(gimpPlan.value.diff.some((d) => d.key === "PNG:tEXt:Software" && d.status === "synthetic-preset")).toBe(true);
    expect(gimpPlan.value.diff.some((d) => d.key === "PNG:iTXt:Description" && d.status === "user-supplied")).toBe(true);
    expect(gimpPlan.value.diff.some((d) => d.key === "EXIF:GPSInfo" && d.status === "removed")).toBe(true);

    // 2. Social profile triggers recompression fragility warning
    const socialPlan = planMetadataExport([], {
      mode: "profile-and-user",
      profileId: "gen-social",
      targetFormat: "png",
      outputWidth: 1080,
      outputHeight: 1080,
    });
    expect(socialPlan.ok).toBe(true);
    if (!socialPlan.ok) return;
    expect(socialPlan.value.warnings.some((w) => w.includes("recompresses"))).toBe(true);
    expect(socialPlan.value.pngAncillaryChunks).toEqual([]);

    // 3. DALL-E profile emits clean stripped PNG with zero C2PA/JUMBF
    const dallePlan = planMetadataExport([], {
      mode: "profile-and-user",
      profileId: "ai-dalle",
      targetFormat: "png",
      outputWidth: 1024,
      outputHeight: 1024,
    });
    expect(dallePlan.ok).toBe(true);
    if (!dallePlan.ok) return;
    expect(dallePlan.value.pngAncillaryChunks).toEqual([]);
    expect(dallePlan.value.exifTiffBytes).toBeUndefined();

    // 4. Camera profile on JPEG emits canonical APP1 EXIF with Make, sRGB, DPI, Orientation=1
    const canonPlan = planMetadataExport([], {
      mode: "profile-and-user",
      profileId: "cam-canon",
      targetFormat: "jpeg",
      outputWidth: 4800,
      outputHeight: 3200,
      userFields: [
        { key: "ImageDescription", value: "Holiday snapshot" },
        { key: "parameters", value: "png-only-field" }, // unsupported on JPEG
      ],
    });
    expect(canonPlan.ok).toBe(true);
    if (!canonPlan.ok) return;
    expect(canonPlan.value.exifApp1Bytes).toBeDefined();
    expect(canonPlan.value.diff.find((d) => d.key === "USER:parameters")?.status).toBe("unsupported-by-format");
    const parsedCanon = parseExifTiff(canonPlan.value.exifApp1Bytes!);
    expect(parsedCanon.ok).toBe(true);
    if (!parsedCanon.ok) return;
    expect(parsedCanon.value.orientation).toBe(1);
    expect(parsedCanon.value.pixelXDimension).toBe(4800);
    expect(parsedCanon.value.pixelYDimension).toBe(3200);
    expect(parsedCanon.value.fields.find((f) => f.key === "EXIF:Make")?.value).toBe("Canon");
    expect(parsedCanon.value.fields.find((f) => f.key === "EXIF:ImageDescription")?.value).toBe(
      "Holiday snapshot",
    );
  });

  it("handles PNG pHYs with non-meter unit and validates zero-denominator TIFF rationals safely", () => {
    const physAspectOnly = chunk("pHYs", [...be32(1), ...be32(2), 0]);
    const png = makePng(4, 4, 8, 2, { before: [physAspectOnly] });
    const res = extractPngMetadataFields(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.phys?.unitSpecifier).toBe(0);
    expect(res.value.phys?.dpiX).toBeUndefined();

    const zeroDenTiff = buildSyntheticTiff({
      le: true,
      ifd0: [{ tag: EXIF_TAG.X_RESOLUTION, type: 5, count: 1, externalBytes: rationalBytes(72, 0, true) }],
    });
    const parsed = parseExifTiff(zeroDenTiff);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.xResolution).toBeUndefined();
    expect(parsed.value.fields.find((f) => f.key === "EXIF:XResolution")?.value).toBe("72/0");
  });

  it("RT-04: rejects Latin-1 diacritic/superscript obfuscation, expanded fabrication keywords across PNG/JPEG, and unifies PNG sensitive key detection", () => {
    // 1. Latin-1 superscripts & diacritics obfuscating forbidden keywords caught by NFKD folding
    for (const obfuscated of ["c²pa", "c2pà", "signáture", "sériàl", "cài_claim", "EXIF:c²pa"]) {
      expect(isForbiddenFabricationKey(obfuscated)).toBe(true);
      const res = validateCustomMetadataEntry({ key: obfuscated, value: "spoof" });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }
    }

    // 2. Non-forbidden Latin-1 (>= 0x80) custom keywords rejected by strict 7-bit printable ASCII rule
    for (const nonAsciiKey of ["Café", "Nöte", "tést²", "Résumé"]) {
      const res = validateCustomMetadataEntry({ key: nonAsciiKey, value: "hello" });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.reason).toBe("INVALID_METADATA_KEY");
      }
    }

    // 3. Expanded substring & /^cai/i prefix denylist enforced across BOTH PNG and JPEG
    const expandedForbidden = [
      "SerialNo",
      "DeviceOwner",
      "LocationName",
      "GeoTagInfo",
      "DeviceIMEI",
      "CaptureUUID",
      "CaptureGUID",
      "CAI_Claim",
      "EXIF:CAI_Claim",
      "ContentAuthenticity",
      "SynthID",
      "DigitalWatermark",
      "NotaryStamp",
      "IFD1Offset",
      "Raw Profile Type exif",
      "DateTimeOriginal",
      "DateTimeDigitized",
      "Author",
      "Artist",
      "Copyright",
    ];
    for (const key of expandedForbidden) {
      expect(isForbiddenFabricationKey(key)).toBe(true);
      for (const targetFormat of ["png", "jpeg"] as const) {
        const plan = planMetadataExport([], {
          mode: "profile-and-user",
          profileId: "custom",
          targetFormat,
          outputWidth: 64,
          outputHeight: 64,
          userFields: [{ key, value: "spoofed" }],
        });
        expect(plan.ok, `expected ${key} on ${targetFormat} to be rejected`).toBe(false);
        if (!plan.ok) {
          expect(plan.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
        }
      }
    }

    // 4. Legitimate user keys MUST still pass validation
    for (const validKey of [
      "Description",
      "Comment",
      "Software",
      "Title",
      "parameters",
      "prompt",
      "workflow",
      "Make",
      "Model",
    ]) {
      expect(isForbiddenFabricationKey(validKey)).toBe(false);
      const res = validateCustomMetadataEntry({ key: validKey, value: "valid value" });
      expect(res.ok, `expected ${validKey} to pass`).toBe(true);
    }

    // 5. Unified SENSITIVE_TEXT_KEY_RE in png-meta.ts flags all sensitive PNG tEXt keywords
    const enc = new TextEncoder();
    const sensitivePngKeywords = [
      "Artist",
      "Creator",
      "Author",
      "Copyright",
      "Latitude",
      "Longitude",
      "Altitude",
      "Coordinates",
      "DeviceIMEI",
      "CaptureUUID",
      "RecordGUID",
      "ImageUniqueID",
      "DocumentID",
      "InstanceID",
      "DeviceID",
      "MakerNote",
      "DateTimeOriginal",
      "DateTimeDigitized",
      "SerialNo",
      "DeviceOwner",
      "GPSInfo",
      "LocationName",
      "GeoTag",
    ];
    const pngChunks = sensitivePngKeywords.map((k) => chunk("tEXt", enc.encode(`${k}\0secret`)));
    const png = makePng(4, 4, 8, 2, { before: pngChunks });
    const extracted = extractPngMetadataFields(png);
    expect(extracted.ok).toBe(true);
    if (!extracted.ok) return;
    expect(extracted.value.hasSensitiveFields).toBe(true);
    for (const k of sensitivePngKeywords) {
      const f = extracted.value.fields.find((item) => item.key === `PNG:tEXt:${k}`);
      expect(f, `missing extracted field for ${k}`).toBeDefined();
      expect(f?.sensitive, `expected PNG:tEXt:${k} to be sensitive`).toBe(true);
    }
  });

  it("RT-07 + BUG-01: normalizes CRLF in preserved PNG text and cleanly drops control/oversized/excess-chunk PNG text without aborting export", () => {
    const enc = new TextEncoder();

    // 1. Real PNG containing Windows CRLF (\r\n) and lone CR (\r) in tEXt:parameters and tEXt:Description
    const crlfPng = makePng(8, 8, 8, 2, {
      before: [
        chunk("tEXt", enc.encode("parameters\0prompt line 1\r\nNegative prompt: blur\rSteps: 20")),
        chunk("tEXt", enc.encode("Description\0Windows\r\nNote")),
      ],
    });
    const crlfExtracted = extractPngMetadataFields(crlfPng);
    expect(crlfExtracted.ok).toBe(true);
    if (!crlfExtracted.ok) return;

    for (const mode of ["preserve-safe", "preserve-genuine-raw"] as const) {
      const plan = planMetadataExport(crlfExtracted.value.fields, {
        mode,
        targetFormat: "png",
        outputWidth: 8,
        outputHeight: 8,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) return;
      const chunks = plan.value.pngAncillaryChunks ?? [];
      expect(chunks.map((c) => c.type)).toEqual(["tEXt", "tEXt"]);
      const repacked = makePng(
        8,
        8,
        8,
        2,
        {
          before: chunks.map((c) => {
            const s = serializePngChunk(c);
            if (!s.ok) throw new Error("serialize failed");
            return s.value;
          }),
        },
      );
      const reparsed = extractPngMetadataFields(repacked);
      expect(reparsed.ok).toBe(true);
      if (!reparsed.ok) return;
      const paramField = reparsed.value.fields.find((f) => f.key === "PNG:tEXt:parameters");
      expect(paramField?.rawValue).toBe("prompt line 1\nNegative prompt: blur\nSteps: 20");
    }

    // 2. Forbidden C0/C1/BiDi controls and 5,000-byte UTF-8 iTXt (length < 4096 chars, bytes > 4096) cleanly dropped to status "removed"
    const hostileFields: readonly MetadataField[] = [
      {
        key: "PNG:tEXt:Software",
        category: "software",
        sensitive: false,
        value: "GoodApp",
        rawValue: "GoodApp\r\n1.0",
        container: "png-text",
      },
      {
        key: "PNG:tEXt:Comment",
        category: "descriptive",
        sensitive: false,
        value: "Bell and C1",
        rawValue: "bad\u0007control\u0085bidi\u202Etext",
        container: "png-text",
      },
      {
        key: "PNG:iTXt:Description",
        category: "descriptive",
        sensitive: false,
        value: "Japanese multi-byte",
        // 1,700 x 3 UTF-8 bytes = 5,100 bytes (> 4,096 B), while JS string length is 1,700 (<= 4,096)!
        rawValue: "日".repeat(1_700),
        container: "png-itxt",
      },
    ];
    for (const mode of ["preserve-safe", "preserve-genuine-raw"] as const) {
      const plan = planMetadataExport(hostileFields, {
        mode,
        targetFormat: "png",
        outputWidth: 32,
        outputHeight: 32,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) return;
      const diffByKey = new Map(plan.value.diff.map((d) => [d.key, d]));
      expect(diffByKey.get("PNG:tEXt:Software")?.status).toBe("preserved");
      expect(diffByKey.get("PNG:tEXt:Comment")?.status).toBe("removed");
      expect(diffByKey.get("PNG:iTXt:Description")?.status).toBe("removed");
      expect(plan.value.pngAncillaryChunks?.length).toBe(1);
    }

    // 3. 35-chunk PNG (plus sRGB/gAMA/pHYs/eXIf) enforces <= 32 total ancillary chunk cap without aborting
    const manyChunks: Uint8Array[] = [
      chunk("sRGB", [0]),
      chunk("gAMA", be32(SRGB_GAMMA_INT)),
      chunk("pHYs", [...be32(dpiToPixelsPerMeter(300)), ...be32(dpiToPixelsPerMeter(300)), 1]),
    ];
    for (let i = 0; i < 35; i++) {
      manyChunks.push(chunk("tEXt", enc.encode(`Note${i}\0value-${i}`)));
    }
    const thirtyFivePng = makePng(8, 8, 8, 2, { before: manyChunks });
    const ext35 = extractPngMetadataFields(thirtyFivePng);
    expect(ext35.ok).toBe(true);
    if (!ext35.ok) return;

    const safePlan35 = planMetadataExport(ext35.value.fields, {
      mode: "preserve-safe",
      targetFormat: "png",
      outputWidth: 8,
      outputHeight: 8,
    });
    expect(safePlan35.ok).toBe(true);
    if (!safePlan35.ok) return;
    expect((safePlan35.value.pngAncillaryChunks ?? []).length).toBeLessThanOrEqual(
      MAX_PNG_ANCILLARY_EMIT_CHUNKS,
    );

    const rawPlan35 = planMetadataExport(
      [
        ...ext35.value.fields,
        { key: "EXIF:Make", category: "camera", sensitive: false, value: "Canon", rawValue: "Canon", container: "exif" },
      ],
      {
        mode: "preserve-genuine-raw",
        targetFormat: "png",
        outputWidth: 8,
        outputHeight: 8,
      },
    );
    expect(rawPlan35.ok).toBe(true);
    if (!rawPlan35.ok) return;
    // 4 non-text chunks (sRGB, gAMA, pHYs, eXIf) + 28 text chunks = 32 max!
    expect(rawPlan35.value.pngAncillaryChunks?.length).toBe(MAX_PNG_ANCILLARY_EMIT_CHUNKS);
    const removedNotes = rawPlan35.value.diff.filter(
      (d) => d.key.startsWith("PNG:tEXt:Note") && d.status === "removed",
    );
    const preservedNotes = rawPlan35.value.diff.filter(
      (d) => d.key.startsWith("PNG:tEXt:Note") && d.status === "preserved",
    );
    expect(preservedNotes.length).toBe(28);
    expect(removedNotes.length).toBe(7);
    expect(
      rawPlan35.value.outputFields.filter((f) => f.key.startsWith("PNG:tEXt:Note")).length,
    ).toBe(28);
  });

  it("BUG-03: round-trips exact 1,024-byte ASCII EXIF values cleanly across validator, planner, buildExifTiff, and parseExifTiff", () => {
    expect(MAX_EXIF_ASCII_TEXT_BYTES).toBe(1_024);
    expect(MAX_EXIF_ASCII_TAG_BYTES).toBe(1_025);

    const exact1024 = "A".repeat(1_024);
    const over1025 = "A".repeat(1_025);

    expect(validateCustomMetadataEntry({ key: "ImageDescription", value: exact1024 }).ok).toBe(true);
    expect(validateCustomMetadataEntry({ key: "ImageDescription", value: over1025 }).ok).toBe(false);

    const built1024 = buildExifTiff(
      { imageDescription: exact1024 },
      { outputWidth: 64, outputHeight: 64 },
    );
    expect(built1024.ok).toBe(true);
    if (!built1024.ok) return;

    const parsed1024 = parseExifTiff(built1024.value);
    expect(parsed1024.ok).toBe(true);
    if (!parsed1024.ok) return;
    const descField = parsed1024.value.fields.find((f) => f.key === "EXIF:ImageDescription");
    expect(descField?.rawValue).toBe(exact1024);
    expect(descField?.rawValue?.length).toBe(1_024);

    // End-to-end through planMetadataExport for JPEG profile-and-user
    const plan = planMetadataExport([], {
      mode: "profile-and-user",
      profileId: "custom",
      targetFormat: "jpeg",
      outputWidth: 64,
      outputHeight: 64,
      userFields: [{ key: "ImageDescription", value: exact1024 }],
    });
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    expect(plan.value.exifApp1Bytes).toBeDefined();
    const reparsedPlan = parseExifTiff(plan.value.exifApp1Bytes!);
    expect(reparsedPlan.ok).toBe(true);
    if (reparsedPlan.ok) {
      expect(reparsedPlan.value.fields.find((f) => f.key === "EXIF:ImageDescription")?.rawValue).toBe(exact1024);
    }

    // 1,025-byte payload is rejected by buildExifTiff
    const built1025 = buildExifTiff(
      { imageDescription: over1025 },
      { outputWidth: 64, outputHeight: 64 },
    );
    expect(built1025.ok).toBe(false);
    if (!built1025.ok) expect(built1025.error.reason).toBe("EXIF_FIELD_TOO_LARGE");

    // Unterminated raw TIFF > 1024 bytes still caps decoded rawValue to 1,024 chars
    const unterminated = new Uint8Array(1_030).fill(0x42); // 'B' with no NUL
    const rawTiff = buildSyntheticTiff({
      le: true,
      ifd0: [{ tag: EXIF_TAG.IMAGE_DESCRIPTION, type: 2, count: unterminated.length, externalBytes: unterminated }],
    });
    const parsedUnterm = parseExifTiff(rawTiff);
    expect(parsedUnterm.ok).toBe(true);
    if (parsedUnterm.ok) {
      expect(parsedUnterm.value.fields.find((f) => f.key === "EXIF:ImageDescription")?.rawValue?.length).toBe(1_024);
    }
  });

  it("BUG-08: emits EXIF:ColorSpace (not PNG:sRGB) in outputFields when preserving Uncalibrated ColorSpace to PNG", () => {
    const uncalFields: readonly MetadataField[] = [
      {
        key: "EXIF:ColorSpace",
        category: "color",
        sensitive: false,
        value: "Uncalibrated",
        rawValue: "Uncalibrated",
        container: "exif",
      },
    ];
    const uncalPlan = planMetadataExport(uncalFields, {
      mode: "preserve-safe",
      targetFormat: "png",
      outputWidth: 64,
      outputHeight: 64,
    });
    expect(uncalPlan.ok).toBe(true);
    if (!uncalPlan.ok) return;

    // Must NOT claim PNG:sRGB in outputFields or emit an sRGB chunk
    expect(uncalPlan.value.outputFields.some((f) => f.key === "PNG:sRGB")).toBe(false);
    const outColor = uncalPlan.value.outputFields.find((f) => f.key === "EXIF:ColorSpace");
    expect(outColor).toBeDefined();
    expect(outColor?.value).toBe("Uncalibrated");
    expect(outColor?.container).toBe("exif");

    const emittedTypes = (uncalPlan.value.pngAncillaryChunks ?? []).map((c) => c.type);
    expect(emittedTypes).not.toContain("sRGB");
    expect(emittedTypes).toContain("eXIf");
    const parsedEmitted = parseExifTiff(uncalPlan.value.exifTiffBytes!);
    expect(parsedEmitted.ok).toBe(true);
    if (parsedEmitted.ok) {
      expect(parsedEmitted.value.colorSpace).toBe("Uncalibrated");
    }

    // Contrast: sRGB source DOES emit PNG:sRGB in outputFields and actual sRGB chunk
    const srgbPlan = planMetadataExport(
      [{ key: "EXIF:ColorSpace", category: "color", sensitive: false, value: "sRGB", rawValue: "sRGB", container: "exif" }],
      { mode: "preserve-safe", targetFormat: "png", outputWidth: 64, outputHeight: 64 },
    );
    expect(srgbPlan.ok).toBe(true);
    if (!srgbPlan.ok) return;
    expect(srgbPlan.value.outputFields.some((f) => f.key === "PNG:sRGB" && f.container === "png-srgb")).toBe(true);
    expect((srgbPlan.value.pngAncillaryChunks ?? []).map((c) => c.type)).toContain("sRGB");
  });

  it("RT-13 (PNG): tracks hasSensitiveFields and truncatedFieldCount accurately past 64 PNG ancillary chunks", () => {
    const enc = new TextEncoder();
    const chunks65: Uint8Array[] = [];
    for (let i = 0; i < MAX_PNG_METADATA_FIELDS; i++) {
      chunks65.push(chunk("tEXt", enc.encode(`Note${i}\0benign-${i}`)));
    }
    // 65th field (past 64-field display limit) is sensitive!
    chunks65.push(chunk("tEXt", enc.encode("Author\0Hidden Secret Author")));
    chunks65.push(chunk("tEXt", enc.encode("GPSLocation\x0037.7749,-122.4194")));

    const png = makePng(4, 4, 8, 2, { before: chunks65 });
    const res = extractPngMetadataFields(png);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.truncatedFieldCount).toBe(2);
    expect(res.value.hasSensitiveFields).toBe(true);
    const truncSummary = res.value.fields.find((f) => f.key === "PNG:TruncatedMetadata");
    expect(truncSummary).toBeDefined();
    expect(truncSummary?.sensitive).toBe(true);
    expect(truncSummary?.value).toContain("2 additional");
    expect(truncSummary?.value).toContain("sensitive");

    // 66 strictly benign chunks: truncatedFieldCount === 2, hasSensitiveFields === false
    const benignChunks66 = Array.from({ length: MAX_PNG_METADATA_FIELDS + 2 }, (_, i) =>
      chunk("tEXt", enc.encode(`Note${i}\0ok-${i}`)),
    );
    const benignPng = makePng(4, 4, 8, 2, { before: benignChunks66 });
    const benignRes = extractPngMetadataFields(benignPng);
    expect(benignRes.ok).toBe(true);
    if (!benignRes.ok) return;
    expect(benignRes.value.truncatedFieldCount).toBe(2);
    expect(benignRes.value.hasSensitiveFields).toBe(false);
    expect(benignRes.value.fields.find((f) => f.key === "PNG:TruncatedMetadata")?.sensitive).toBe(false);
  });

  it("F7: blocks invisible/format Unicode characters, NFKD-evaded XMP/RDF/C2PA values, and preserved-source smuggling", () => {
    // 1. Invisible & format Unicode chars rejected across validator and PNG text codecs
    const invisibleChars = [
      "\u00ad",
      "\u180e",
      "\u200b",
      "\u200c",
      "\u200d",
      "\u2028",
      "\u2029",
      "\u2060",
      "\ufeff",
      "\u{e0001}",
      "\u{e0041}",
    ];
    for (const ch of invisibleChars) {
      const text = `clean${ch}text`;
      expect(isValidPngUtf8Text(text)).toBe(false);
      const valRes = validateCustomMetadataEntry({ key: "Description", value: text });
      expect(valRes.ok).toBe(false);
      if (!valRes.ok) {
        expect(valRes.error.reason).toBe("INVALID_METADATA_VALUE");
      }
      const chunkRes = buildPngAncillaryChunks({ textEntries: [{ keyword: "Description", value: text }] });
      expect(chunkRes.ok).toBe(false);
    }
    expect(isValidPngLatin1Text("soft\u00adhyphen")).toBe(false);

    // 2. Invisible Unicode + NFKD evasion of XMP / RDF / C2PA patterns caught by containsForbiddenMetadataValue
    const smuggledPayloads = [
      "<?x\u200bpacket begin=''?>",
      "c2\u200bpa.manifest",
      "c\u00b2pa.actions",
      "<\u00adrdf:RDF>",
      "＜？ｘｐａｃｋｅｔ",
      'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"',
      'xmlns:dc="http://purl.org/dc/elements/1.1/"',
      'xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"',
      'xmlns:iptcCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"',
      "http://ns.adobe.com/xap/1.0/",
      "adobe:ns:meta/",
      "c2pa.ingredients.v2",
      '"claim_generator": "FakeDevice/1.0"',
      '"claim_\u{e0020}generator": "TagSmuggle"',
    ];
    for (const payload of smuggledPayloads) {
      expect(containsForbiddenMetadataValue(payload), `expected forbidden: ${payload}`).toBe(true);
      const valRes = validateCustomMetadataEntry({ key: "Description", value: payload });
      expect(valRes.ok).toBe(false);
      if (!valRes.ok) {
        expect(valRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }
    }

    // 3. Preserved-source smuggling stripped cleanly as status: "removed" in preserve-safe & preserve-genuine-raw
    const smuggledSource: readonly MetadataField[] = [
      {
        key: "EXIF:ImageDescription",
        category: "descriptive",
        sensitive: false,
        value: "<?xpacket begin=''?>",
        rawValue: "<?x\u200bpacket begin=''?>",
        container: "exif",
      },
      {
        key: "EXIF:Make",
        category: "camera",
        sensitive: false,
        value: "c2pa.manifest",
        rawValue: "c2pa.manifest.v2",
        container: "exif",
      },
      {
        key: "EXIF:Artist",
        category: "identifier-sensitive",
        sensitive: true,
        value: "<rdf:RDF>",
        rawValue: "<rdf:RDF xmlns:dc='x'>",
        container: "exif",
      },
      {
        key: "PNG:tEXt:Description",
        category: "descriptive",
        sensitive: false,
        value: '"claim_generator":"x"',
        rawValue: '{"claim_generator":"FakeSigner"}',
        container: "png-text",
      },
      {
        key: "PNG:iTXt:Comment",
        category: "descriptive",
        sensitive: false,
        value: "c2pa.assertions",
        rawValue: "c2\u200bpa.assertions",
        container: "png-itxt",
      },
      {
        key: "PNG:tEXt:Software",
        category: "software",
        sensitive: false,
        value: "GIMP",
        rawValue: "GIMP",
        container: "png-text",
      },
    ];

    for (const mode of ["preserve-safe", "preserve-genuine-raw"] as const) {
      for (const targetFormat of ["png", "jpeg", "bmp"] as const) {
        const plan = planMetadataExport(smuggledSource, {
          mode,
          targetFormat,
          outputWidth: 64,
          outputHeight: 64,
          allowConfirmedSensitiveKeys: ["EXIF:Artist"],
        });
        expect(plan.ok).toBe(true);
        if (!plan.ok) continue;

        const diffByKey = new Map(plan.value.diff.map((d) => [d.key, d]));
        for (const badKey of [
          "EXIF:ImageDescription",
          "EXIF:Make",
          "EXIF:Artist",
          "PNG:tEXt:Description",
          "PNG:iTXt:Comment",
        ]) {
          expect(diffByKey.get(badKey)?.status, `${mode}/${targetFormat}/${badKey}`).toBe("removed");
          expect(plan.value.outputFields.some((f) => f.key === badKey)).toBe(false);
        }
        // Benign Software field still survives on PNG/JPEG
        if (targetFormat === "png") {
          expect(plan.value.outputFields.some((f) => f.key === "PNG:tEXt:Software")).toBe(true);
        } else if (targetFormat === "jpeg") {
          expect(plan.value.outputFields.some((f) => f.key === "EXIF:Software")).toBe(true);
        }
      }
    }

    // 4. PNG extraction marks smuggled XMP/C2PA values in benign tEXt/iTXt chunks as sensitive
    const enc = new TextEncoder();
    const smugglePng = makePng(4, 4, 8, 2, {
      before: [
        chunk("tEXt", enc.encode("Description\0<rdf:RDF xmlns:rdf='x'></rdf:RDF>")),
        chunk("iTXt", cat(enc.encode("Comment\0"), Uint8Array.from([0, 0, 0, 0]), enc.encode("c2\u200bpa.manifest"))),
      ],
    });
    const ext = extractPngMetadataFields(smugglePng);
    expect(ext.ok).toBe(true);
    if (ext.ok) {
      expect(ext.value.hasSensitiveFields).toBe(true);
      expect(ext.value.fields.find((f) => f.key === "PNG:tEXt:Description")?.sensitive).toBe(true);
      expect(ext.value.fields.find((f) => f.key === "PNG:iTXt:Comment")?.sensitive).toBe(true);
    }
  });

  it("F8: expands PII/provenance/FourCC key blocking and detects non-ASCII & unparsed sensitive EXIF tags", () => {
    const newForbiddenKeys = [
      "HostComputer",
      "DocumentName",
      "CreateDate",
      "ModifyDate",
      "Timestamp",
      "OffsetTimeOriginal",
      "SubSecTimeOriginal",
      "DigitalSourceType",
      "ClaimGenerator",
      "CaptureID",
      "AssetID",
      "jumd",
      "c2cl",
      "c2as",
      "c2cs",
      "PNG:tEXt:jumd",
      "EXIF:HostComputer",
    ];
    for (const key of newForbiddenKeys) {
      expect(isForbiddenFabricationKey(key), `expected ${key} blocked`).toBe(true);
      expect(validateCustomMetadataEntry({ key, value: "test" }).ok).toBe(false);
    }

    // Verify ZERO conflicts with all 35 compatibility profiles' legitimate suggestedTextKeys / make / software keys
    for (const profile of METADATA_PROFILES) {
      for (const suggested of profile.metadataPreset.suggestedTextKeys ?? []) {
        expect(isForbiddenFabricationKey(suggested), `profile ${profile.id} key ${suggested}`).toBe(false);
      }
    }

    // 1. Non-ASCII-typed (UNDEFINED=7 and BYTE=1) encodings of sensitive tags MUST set hasSensitiveFields=true
    const nonAsciiSensitiveCases: ReadonlyArray<{
      readonly name: string;
      readonly ifd0: RawIfdEntrySpec[];
      readonly exifIfd?: RawIfdEntrySpec[];
      readonly expectedKey: string;
    }> = [
      {
        name: "Artist (UNDEFINED)",
        ifd0: [{ tag: EXIF_TAG.ARTIST, type: 7, count: 6, externalBytes: asciiBytes("Alice") }],
        expectedKey: "EXIF:Artist",
      },
      {
        name: "Copyright (BYTE)",
        ifd0: [{ tag: EXIF_TAG.COPYRIGHT, type: 1, count: 8, externalBytes: asciiBytes("2026 Me") }],
        expectedKey: "EXIF:Copyright",
      },
      {
        name: "CameraOwnerName (UNDEFINED)",
        ifd0: [],
        exifIfd: [{ tag: EXIF_TAG.CAMERA_OWNER_NAME, type: 7, count: 6, externalBytes: asciiBytes("Owner") }],
        expectedKey: "EXIF:CameraOwnerName",
      },
      {
        name: "BodySerialNumber (BYTE)",
        ifd0: [],
        exifIfd: [{ tag: EXIF_TAG.BODY_SERIAL_NUMBER, type: 1, count: 9, externalBytes: asciiBytes("SN123456") }],
        expectedKey: "EXIF:BodySerialNumber",
      },
      {
        name: "LensSerialNumber (UNDEFINED)",
        ifd0: [],
        exifIfd: [{ tag: EXIF_TAG.LENS_SERIAL_NUMBER, type: 7, count: 9, externalBytes: asciiBytes("LN654321") }],
        expectedKey: "EXIF:LensSerialNumber",
      },
      {
        name: "ImageUniqueID (BYTE)",
        ifd0: [],
        exifIfd: [{ tag: EXIF_TAG.IMAGE_UNIQUE_ID, type: 1, count: 9, externalBytes: asciiBytes("deadbeef") }],
        expectedKey: "EXIF:ImageUniqueID",
      },
    ];

    for (const tc of nonAsciiSensitiveCases) {
      const raw = buildSyntheticTiff({ le: true, ifd0: tc.ifd0, exifIfd: tc.exifIfd });
      const parsed = parseExifTiff(raw);
      expect(parsed.ok, tc.name).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.value.hasSensitiveFields, tc.name).toBe(true);
      const f = parsed.value.fields.find((item) => item.key === tc.expectedKey);
      expect(f, tc.name).toBeDefined();
      expect(f?.sensitive, tc.name).toBe(true);
      expect(f?.rawValue, `${tc.name} must not expose rawValue for non-ASCII`).toBeUndefined();
    }

    // 2. Additional sensitive/unparsed EXIF tags emit bounded sensitive entries
    const additionalSensitiveTiff = buildSyntheticTiff({
      le: true,
      ifd0: [
        { tag: EXIF_TAG.DOCUMENT_NAME, type: 2, count: 11, externalBytes: asciiBytes("secret.tif") },
        { tag: EXIF_TAG.HOST_COMPUTER, type: 2, count: 11, externalBytes: asciiBytes("alice-mbp1") },
        { tag: EXIF_TAG.XP_TITLE, type: 1, count: 8, externalBytes: Uint8Array.from([0x41, 0, 0x42, 0, 0x43, 0, 0, 0]) },
        { tag: EXIF_TAG.XP_COMMENT, type: 1, count: 6, externalBytes: Uint8Array.from([0x41, 0, 0x42, 0, 0, 0]) },
        { tag: EXIF_TAG.XP_AUTHOR, type: 1, count: 6, externalBytes: Uint8Array.from([0x41, 0, 0x42, 0, 0, 0]) },
        { tag: EXIF_TAG.XP_KEYWORDS, type: 1, count: 6, externalBytes: Uint8Array.from([0x41, 0, 0x42, 0, 0, 0]) },
        { tag: EXIF_TAG.XP_SUBJECT, type: 1, count: 6, externalBytes: Uint8Array.from([0x41, 0, 0x42, 0, 0, 0]) },
        { tag: EXIF_TAG.SERIAL_NUMBER, type: 2, count: 10, externalBytes: asciiBytes("DNG-99887") },
      ],
      exifIfd: [
        { tag: EXIF_TAG.OFFSET_TIME, type: 2, count: 7, externalBytes: asciiBytes("-05:00") },
        { tag: EXIF_TAG.OFFSET_TIME_ORIGINAL, type: 2, count: 7, externalBytes: asciiBytes("-05:00") },
        { tag: EXIF_TAG.OFFSET_TIME_DIGITIZED, type: 2, count: 7, externalBytes: asciiBytes("-05:00") },
        {
          tag: EXIF_TAG.USER_COMMENT,
          type: 7,
          count: 14,
          externalBytes: Uint8Array.from([0x41, 0x53, 0x43, 0x49, 0x49, 0, 0, 0, 0x68, 0x69, 0x21, 0x21, 0x21, 0]),
        },
      ],
    });
    const parsedExtra = parseExifTiff(additionalSensitiveTiff);
    expect(parsedExtra.ok).toBe(true);
    if (!parsedExtra.ok) return;
    expect(parsedExtra.value.hasSensitiveFields).toBe(true);
    const extraKeys = new Map(parsedExtra.value.fields.map((f) => [f.key, f]));
    for (const expected of [
      "EXIF:DocumentName",
      "EXIF:HostComputer",
      "EXIF:XPTitle",
      "EXIF:XPComment",
      "EXIF:XPAuthor",
      "EXIF:XPKeywords",
      "EXIF:XPSubject",
      "EXIF:SerialNumber",
      "EXIF:OffsetTime",
      "EXIF:OffsetTimeOriginal",
      "EXIF:OffsetTimeDigitized",
      "EXIF:UserComment",
    ]) {
      expect(extraKeys.get(expected)?.sensitive, `missing or non-sensitive ${expected}`).toBe(true);
      expect([...(extraKeys.get(expected)?.value ?? "")].length).toBeLessThanOrEqual(256);
    }
  });

  it("F2: enforces exact diff/outputFields vs emitted binary parity across all 6 planMetadataExport edge cases", () => {
    // 1. Unified emitExif/shouldBuildExif: preserve-* with empty sourceFields + dpi or preservedOrientation !== 1
    //    NEVER silently emits EXIF with empty diff/outputFields
    const jpegDpiOnly = planMetadataExport([], {
      mode: "preserve-safe",
      targetFormat: "jpeg",
      outputWidth: 64,
      outputHeight: 64,
      dpi: 300,
    });
    expect(jpegDpiOnly.ok).toBe(true);
    if (!jpegDpiOnly.ok) return;
    expect(jpegDpiOnly.value.exifApp1Bytes).toBeDefined();
    expect(jpegDpiOnly.value.diff.length).toBeGreaterThan(0);
    expect(jpegDpiOnly.value.outputFields.map((f) => f.key).sort()).toEqual([
      "EXIF:ColorSpace",
      "EXIF:Orientation",
      "EXIF:PixelXDimension",
      "EXIF:PixelYDimension",
      "EXIF:ResolutionUnit",
      "EXIF:XResolution",
      "EXIF:YResolution",
    ]);

    const pngOrientOnly = planMetadataExport([], {
      mode: "preserve-safe",
      targetFormat: "png",
      outputWidth: 64,
      outputHeight: 48,
      preservedOrientation: 6,
    });
    expect(pngOrientOnly.ok).toBe(true);
    if (!pngOrientOnly.ok) return;
    expect(pngOrientOnly.value.exifTiffBytes).toBeDefined();
    expect(pngOrientOnly.value.diff.length).toBeGreaterThan(0);
    expect(pngOrientOnly.value.outputFields.map((f) => f.key).sort()).toEqual([
      "EXIF:ColorSpace",
      "EXIF:Orientation",
      "EXIF:PixelXDimension",
      "EXIF:PixelYDimension",
    ]);

    // 2. No phantom "preserved" EXIF:ResolutionUnit when no EXIF block or resolution tags are emitted
    const resUnitOnly: readonly MetadataField[] = [
      { key: "EXIF:ResolutionUnit", category: "dimensions", sensitive: false, value: "inches", rawValue: "2", container: "exif" },
    ];
    for (const targetFormat of ["jpeg", "png"] as const) {
      const plan = planMetadataExport(resUnitOnly, {
        mode: "preserve-safe",
        targetFormat,
        outputWidth: 64,
        outputHeight: 64,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) continue;
      expect(plan.value.exifTiffBytes).toBeUndefined();
      expect(plan.value.outputFields.some((f) => f.key === "EXIF:ResolutionUnit")).toBe(false);
      expect(plan.value.diff.find((d) => d.key === "EXIF:ResolutionUnit")?.status).toBe("removed");
    }

    // 3. Synthetic PNG:gAMA recorded in diff & outputFields when preserving PNG:sRGB without source PNG:gAMA
    const srgbOnly: readonly MetadataField[] = [
      { key: "PNG:sRGB", category: "color", sensitive: false, value: "sRGB (Perceptual)", rawValue: "0", container: "png-srgb" },
    ];
    const srgbPlan = planMetadataExport(srgbOnly, {
      mode: "preserve-safe",
      targetFormat: "png",
      outputWidth: 64,
      outputHeight: 64,
    });
    expect(srgbPlan.ok).toBe(true);
    if (!srgbPlan.ok) return;
    expect((srgbPlan.value.pngAncillaryChunks ?? []).map((c) => c.type)).toEqual(["sRGB", "gAMA"]);
    expect(srgbPlan.value.diff.find((d) => d.key === "PNG:gAMA")?.status).toBe("synthetic-preset");
    expect(srgbPlan.value.outputFields.some((f) => f.key === "PNG:gAMA")).toBe(true);

    // 4. Unified planOptions.dpi override precedence across PNG, BMP, and JPEG
    const srcDensityFields: readonly MetadataField[] = [
      { key: "PNG:pHYs", category: "dimensions", sensitive: false, value: "11811x11811 px/m (300x300 DPI)", rawValue: "300", container: "png-phys" },
      { key: "EXIF:ResolutionUnit", category: "dimensions", sensitive: false, value: "cm", rawValue: "3", container: "exif" },
      { key: "EXIF:XResolution", category: "dimensions", sensitive: false, value: "118", rawValue: "118", container: "exif" },
      { key: "EXIF:YResolution", category: "dimensions", sensitive: false, value: "118", rawValue: "118", container: "exif" },
    ];
    const expectedPpm150 = dpiToPixelsPerMeter(150);
    for (const targetFormat of ["png", "bmp", "jpeg"] as const) {
      const plan = planMetadataExport(srcDensityFields, {
        mode: "preserve-safe",
        targetFormat,
        outputWidth: 64,
        outputHeight: 64,
        dpi: 150,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) continue;
      expect(plan.value.dpi).toBe(150);
      expect(plan.value.pixelsPerMeterX).toBe(expectedPpm150);
      expect(plan.value.pixelsPerMeterY).toBe(expectedPpm150);
      if (targetFormat === "bmp") {
        expect(plan.value.outputFields.find((f) => f.key === "BMP:Density")?.value).toContain("150 DPI");
      } else if (targetFormat === "jpeg") {
        const parsed = parseExifTiff(plan.value.exifApp1Bytes!);
        expect(parsed.ok).toBe(true);
        if (parsed.ok) {
          expect(parsed.value.xResolution).toBe(150);
          expect(parsed.value.yResolution).toBe(150);
          expect(parsed.value.resolutionUnit).toBe(2);
        }
        expect(plan.value.outputFields.find((f) => f.key === "EXIF:XResolution")?.value).toBe("150");
        expect(plan.value.outputFields.find((f) => f.key === "EXIF:YResolution")?.value).toBe("150");
      } else {
        const serialized = (plan.value.pngAncillaryChunks ?? []).map((c) => {
          const s = serializePngChunk(c);
          if (!s.ok) throw new Error(s.error.message);
          return s.value;
        });
        const reparsed = extractPngMetadataFields(makePng(8, 8, 8, 2, { before: serialized }));
        expect(reparsed.ok).toBe(true);
        if (reparsed.ok) {
          expect(reparsed.value.phys?.dpiX).toBe(150);
          expect(reparsed.value.phys?.dpiY).toBe(150);
        }
        expect(plan.value.outputFields.find((f) => f.key === "PNG:pHYs")?.value).toContain("150x150 DPI");
      }
    }

    // 5. Emitted PNG eXIf fields (EXIF:ColorSpace, resolution tags) accurately reported in diff & outputFields
    const canonPngPlan = planMetadataExport([], {
      mode: "profile-and-user",
      profileId: "cam-canon",
      targetFormat: "png",
      outputWidth: 120,
      outputHeight: 80,
    });
    expect(canonPngPlan.ok).toBe(true);
    if (!canonPngPlan.ok) return;
    const canonSerialized = (canonPngPlan.value.pngAncillaryChunks ?? []).map((c) => {
      const s = serializePngChunk(c);
      if (!s.ok) throw new Error(s.error.message);
      return s.value;
    });
    const canonReparsed = extractPngMetadataFields(makePng(120, 80, 8, 2, { before: canonSerialized }));
    expect(canonReparsed.ok).toBe(true);
    if (!canonReparsed.ok) return;
    const emittedKeys = canonReparsed.value.fields.map((f) => f.key).sort();
    const plannedKeys = canonPngPlan.value.outputFields.map((f) => f.key).sort();
    expect(plannedKeys).toEqual(emittedKeys);
    expect(plannedKeys).toContain("EXIF:ColorSpace");
    expect(plannedKeys).toContain("EXIF:XResolution");
    expect(plannedKeys).toContain("EXIF:YResolution");
    expect(plannedKeys).toContain("EXIF:ResolutionUnit");

    // 6. No duplicate keys in outputFields even when both EXIF:ColorSpace and PNG:sRGB are in sourceFields
    const dupColorSource: readonly MetadataField[] = [
      { key: "EXIF:ColorSpace", category: "color", sensitive: false, value: "sRGB", rawValue: "sRGB", container: "exif" },
      { key: "PNG:sRGB", category: "color", sensitive: false, value: "sRGB (Perceptual)", rawValue: "0", container: "png-srgb" },
    ];
    for (const targetFormat of ["jpeg", "png"] as const) {
      const plan = planMetadataExport(dupColorSource, {
        mode: "preserve-safe",
        targetFormat,
        outputWidth: 64,
        outputHeight: 64,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) continue;
      const keys = plan.value.outputFields.map((f) => f.key);
      expect(new Set(keys).size).toBe(keys.length);
    }
  });

  it("M3 #5: createMetadataStatusBadge uses dedicated .meta-status meta-status-${status} classes", () => {
    interface MockSpan {
      tag: string;
      attrs: Record<string, string>;
      children: unknown[];
      setAttribute(name: string, value: string): void;
      appendChild(child: unknown): unknown;
    }
    const prevDocument = globalThis.document;
    try {
      const mockDoc = {
        createElement(tag: string): MockSpan {
          return {
            tag,
            attrs: {},
            children: [],
            setAttribute(name: string, value: string): void {
              this.attrs[name] = value;
            },
            appendChild(child: unknown): unknown {
              this.children.push(child);
              return child;
            },
          };
        },
        createTextNode(text: string): { text: string } {
          return { text };
        },
      };
      (globalThis as unknown as { document: typeof mockDoc }).document = mockDoc;

      const statuses: readonly MetadataFieldStatus[] = [
        "preserved",
        "removed",
        "modified",
        "synthetic-preset",
        "user-supplied",
        "unsupported-by-format",
      ];
      for (const status of statuses) {
        const badge = createMetadataStatusBadge(status) as unknown as MockSpan;
        expect(badge.tag).toBe("span");
        expect(badge.attrs["class"]).toBe(`meta-status meta-status-${status}`);
        expect(badge.children).toEqual([{ text: status }]);
      }
    } finally {
      (globalThis as unknown as { document: Document | undefined }).document = prevDocument;
    }
  });

  it("MEDIUM-4: catches uppercase compat-folded obfuscation, default-namespace RDF/C2PA JSON, EXIF smuggled XMP/C2PA, and reconciles duplicate case-insensitive PNG text diff entries", () => {
    // 1. Uppercase COMPAT_FOLD_MAP characters fold identically to lowercase before pattern matching
    const uppercaseObfuscatedSamples = [
      "ns.adØbe.com/xap",
      '"cŁaim_generator"',
      "ADØBE:ns:meta",
      "ns.aĐobe.com/xap",
      "ns.aÐobe.com/xap",
    ];
    for (const sample of uppercaseObfuscatedSamples) {
      expect(containsForbiddenMetadataValue(sample), `expected forbidden: ${sample}`).toBe(true);
      const valRes = validateCustomMetadataEntry({ key: "Description", value: sample });
      expect(valRes.ok).toBe(false);
      if (!valRes.ok) {
        expect(valRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }
    }

    // 2. Default-namespace <RDF>/<xmpmeta> and C2PA JSON/delimiter forms are blocked without false positives
    const newlyBlockedPatterns = [
      '<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><Description/></RDF>',
      '<xmpmeta xmlns="adobe:ns:meta/">hidden</xmpmeta>',
      "<myns:xmpmeta>smuggled</myns:xmpmeta>",
      '{"c2pa":{"manifest":1}}',
      "{'c2pa': {'claim': true}}",
      "c2pa_manifest=1",
      "c2pa:assertions",
      "c2pa/manifest",
    ];
    for (const sample of newlyBlockedPatterns) {
      expect(containsForbiddenMetadataValue(sample), `expected blocked: ${sample}`).toBe(true);
      const valRes = validateCustomMetadataEntry({ key: "Comment", value: sample });
      expect(valRes.ok).toBe(false);
      if (!valRes.ok) {
        expect(valRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
      }
    }
    expect(containsForbiddenMetadataValue("Golden hour landscape over northern mountains")).toBe(false);
    expect(containsForbiddenMetadataValue("Exported 50mm f/1.8 camera photo")).toBe(false);

    // 3. parseExifTiff flags smuggled XMP/C2PA in EXIF text tags as sensitive + identifier-sensitive
    const smuggledExif = buildExifTiff(
      {
        imageDescription: '<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
        software: '{"c2pa":{"manifest":1}}',
        make: '"claim_generator":"FakeCam"',
        model: "Benign Model 100",
      },
      { outputWidth: 64, outputHeight: 64 },
    );
    expect(smuggledExif.ok).toBe(true);
    if (!smuggledExif.ok) return;
    const parsedExif = parseExifTiff(smuggledExif.value);
    expect(parsedExif.ok).toBe(true);
    if (!parsedExif.ok) return;
    expect(parsedExif.value.hasSensitiveFields).toBe(true);

    for (const key of ["EXIF:ImageDescription", "EXIF:Software", "EXIF:Make"] as const) {
      const f = parsedExif.value.fields.find((field) => field.key === key);
      expect(f, `expected field ${key}`).toBeDefined();
      expect(f?.sensitive).toBe(true);
      expect(f?.category).toBe("identifier-sensitive");
    }
    const safeModel = parsedExif.value.fields.find((field) => field.key === "EXIF:Model");
    expect(safeModel?.sensitive).toBe(false);
    expect(safeModel?.category).toBe("camera");

    // 4. Duplicate case-insensitive PNG text keys reconcile superseded prior diff entries to "removed"
    const duplicateSourceFields: readonly MetadataField[] = [
      {
        key: "PNG:tEXt:Comment",
        category: "descriptive",
        sensitive: false,
        value: "first comment",
        rawValue: "first comment",
        container: "png-text",
      },
      {
        key: "PNG:tEXt:comment",
        category: "descriptive",
        sensitive: false,
        value: "second comment",
        rawValue: "second comment",
        container: "png-text",
      },
      {
        key: "PNG:iTXt:COMMENT",
        category: "descriptive",
        sensitive: false,
        value: "third winning comment",
        rawValue: "third winning comment",
        container: "png-itxt",
      },
    ];

    for (const mode of ["preserve-safe", "preserve-genuine-raw"] as const) {
      const plan = planMetadataExport(duplicateSourceFields, {
        mode,
        targetFormat: "png",
        outputWidth: 64,
        outputHeight: 64,
      });
      expect(plan.ok).toBe(true);
      if (!plan.ok) continue;

      const commentDiffs = plan.value.diff.filter(
        (d) => d.key.toLowerCase().endsWith(":comment"),
      );
      expect(commentDiffs).toHaveLength(3);
      expect(commentDiffs[0]?.status).toBe("removed");
      expect(commentDiffs[0]?.outputValue).toBeUndefined();
      expect(commentDiffs[0]?.sourceValue).toBe("first comment");
      expect(commentDiffs[1]?.status).toBe("removed");
      expect(commentDiffs[1]?.outputValue).toBeUndefined();
      expect(commentDiffs[1]?.sourceValue).toBe("second comment");
      expect(commentDiffs[2]?.status).toBe("preserved");
      expect(commentDiffs[2]?.outputValue).toBe("third winning comment");

      const commentOutputs = plan.value.outputFields.filter(
        (f) => f.key.toLowerCase().endsWith(":comment"),
      );
      expect(commentOutputs).toHaveLength(1);
      expect(commentOutputs[0]?.value).toBe("third winning comment");
      expect(plan.value.pngAncillaryChunks).toHaveLength(1);
    }
  });
});
