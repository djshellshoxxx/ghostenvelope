import { describe, expect, it } from "vitest";
import {
  EXIF_APP1_PREFIX,
  EXIF_TAG,
  MAX_CUSTOM_FIELD_VALUE_BYTES,
  MAX_CUSTOM_METADATA_FIELDS,
  MAX_EXIF_PARSE_BYTES,
  MAX_EXIF_WRITE_BYTES,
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
  parseExifTiff,
  pixelsPerMeterToDpi,
  planMetadataExport,
  sanitizeMetadataPreview,
  serializePngChunk,
  validateCustomMetadataEntry,
  validateCustomMetadataFields,
  wrapExifApp1,
  type MetadataField,
  type ProfileId,
} from "../src/metadata/index.js";
import { validatePngPreflight } from "../src/png/index.js";
import { APP_PNG_LIMITS } from "../src/shared/index.js";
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
    { key: "EXIF:DateTime", category: "descriptive", sensitive: false, value: "2026:01:02 03:04:05", rawValue: "2026:01:02 03:04:05", container: "exif" },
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
    // DateTime preserved in genuine-raw
    expect(diffByKey.get("EXIF:DateTime")?.status).toBe("preserved");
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
    expect(gimpPlan.value.diff.some((d) => d.key === "PNG:tEXt:Description" && d.status === "user-supplied")).toBe(true);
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
});
