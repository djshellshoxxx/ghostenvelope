import { beforeAll, describe, expect, it } from "vitest";
import { encodeRgba8ToBmp } from "../src/bmp/index.js";
import {
  CARRIER_ADAPTERS,
  FUTURE_CARRIER_DESCRIPTORS,
  bmpCarrierAdapter,
  decodeCarrierToRgba8,
  detectCarrierFormat,
  embedEnvelopeInCarrier,
  extractEnvelopeFromCarrier,
  getCarrierAdapter,
  inspectCarrier,
  jpegCarrierAdapter,
  matchesPngMagic,
  pngCarrierAdapter,
  type FutureCarrierFormat,
} from "../src/carriers/index.js";
import { generateKeyPair, type KeyPair } from "../src/crypto/index.js";
import { openEnvelope, sealDeniableEnvelope, sealEnvelope } from "../src/envelope/index.js";
import { decodeJpegDct, encodeRgba8ToJpeg } from "../src/jpeg/index.js";
import {
  EXIF_TAG,
  buildExifTiff,
  extractPngMetadataFields,
  wrapExifApp1,
} from "../src/metadata/index.js";
import { encodeRgba8ToPng } from "../src/png/index.js";
import { chunk } from "./fixtures.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

function makeTexturedRgba(width: number, height: number, seed: number, withAlpha = false): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  let s = (seed >>> 0) || 1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const o = (y * width + x) * 4;
      const wave = Math.round(52 * Math.sin(x * 0.43) * Math.cos(y * 0.39));
      const noise = ((s >>> 24) & 0x7f) - 64;
      rgba[o] = Math.max(0, Math.min(255, 128 + wave + noise));
      rgba[o + 1] = Math.max(0, Math.min(255, 122 - wave + (((s >>> 16) & 0x7f) - 64)));
      rgba[o + 2] = Math.max(0, Math.min(255, 130 + Math.round(wave * 0.5) + (((s >>> 8) & 0x7f) - 64)));
      rgba[o + 3] = withAlpha && x < 4 && y < 4 ? 0 : 255;
    }
  }
  return rgba;
}

function writeU16LE(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
}

function writeU32LE(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

/**
 * Build a synthetic little-endian EXIF TIFF containing BOTH safe tags
 * (Make, Model, Software, Orientation, XResolution, YResolution, ResolutionUnit,
 * ImageDescription) AND sensitive tags (GPS IFD 0x8825, BodySerialNumber 0xA431,
 * MakerNote 0x927C, CameraOwnerName 0xA430) for scrub verification.
 */
function buildRichSensitiveExifTiff(orientation = 1): Uint8Array {
  const make = enc.encode("Canon\0");
  const model = enc.encode("EOS R5\0");
  const software = enc.encode("Darktable 4.6\0");
  const desc = enc.encode("Field test photograph\0");
  const serial = enc.encode("SN-9988776655\0");
  const owner = enc.encode("Alice Secret\0");
  const makerNote = enc.encode("PROPRIETARY_CAMERA_BLOB_XYZ");

  // Layout:
  // [0..8): TIFF header ("II", 42, ifd0Off=8)
  // IFD0 at 8: 10 entries (2 + 10*12 + 4 = 126 bytes -> ends at 134)
  // ExifIFD at 134: 3 entries (2 + 3*12 + 4 = 42 bytes -> ends at 176)
  // GPS IFD at 176: 1 entry (2 + 1*12 + 4 = 18 bytes -> ends at 194)
  const ifd0Count = 10;
  const exifIfdOff = 8 + 2 + ifd0Count * 12 + 4; // 134
  const exifIfdCount = 3;
  const gpsIfdOff = exifIfdOff + 2 + exifIfdCount * 12 + 4; // 176
  const gpsIfdCount = 1;
  const realDataStart = gpsIfdOff + 2 + gpsIfdCount * 12 + 4; // 194

  const out = new Uint8Array(512);
  out[0] = 0x49;
  out[1] = 0x49;
  writeU16LE(out, 2, 42);
  writeU32LE(out, 4, 8);

  let dPos = realDataStart;
  const allocOut = (bytes: Uint8Array): number => {
    const off = dPos;
    out.set(bytes, off);
    dPos += bytes.length;
    if ((dPos & 1) === 1) dPos++;
    return off;
  };
  const dDesc = allocOut(desc);
  const dMake = allocOut(make);
  const dModel = allocOut(model);
  const dXRes = dPos;
  writeU32LE(out, dPos, 300);
  writeU32LE(out, dPos + 4, 1);
  dPos += 8;
  const dYRes = dPos;
  writeU32LE(out, dPos, 300);
  writeU32LE(out, dPos + 4, 1);
  dPos += 8;
  const dSw = allocOut(software);
  const dMaker = allocOut(makerNote);
  const dOwner = allocOut(owner);
  const dSerial = allocOut(serial);

  const wEntry = (
    pos: number,
    tag: number,
    type: number,
    count: number,
    valOrOff: number,
  ): number => {
    writeU16LE(out, pos, tag);
    writeU16LE(out, pos + 2, type);
    writeU32LE(out, pos + 4, count);
    writeU32LE(out, pos + 8, valOrOff);
    return pos + 12;
  };

  let cur = 8;
  writeU16LE(out, cur, ifd0Count);
  cur += 2;
  cur = wEntry(cur, EXIF_TAG.IMAGE_DESCRIPTION, 2, desc.length, dDesc);
  cur = wEntry(cur, EXIF_TAG.MAKE, 2, make.length, dMake);
  cur = wEntry(cur, EXIF_TAG.MODEL, 2, model.length, dModel);
  cur = wEntry(cur, EXIF_TAG.ORIENTATION, 3, 1, orientation);
  cur = wEntry(cur, EXIF_TAG.X_RESOLUTION, 5, 1, dXRes);
  cur = wEntry(cur, EXIF_TAG.Y_RESOLUTION, 5, 1, dYRes);
  cur = wEntry(cur, EXIF_TAG.RESOLUTION_UNIT, 3, 1, 2);
  cur = wEntry(cur, EXIF_TAG.SOFTWARE, 2, software.length, dSw);
  cur = wEntry(cur, EXIF_TAG.EXIF_IFD_POINTER, 4, 1, exifIfdOff);
  cur = wEntry(cur, EXIF_TAG.GPS_INFO_IFD_POINTER, 4, 1, gpsIfdOff);
  writeU32LE(out, cur, 0);

  // ExifIFD
  cur = exifIfdOff;
  writeU16LE(out, cur, exifIfdCount);
  cur += 2;
  cur = wEntry(cur, EXIF_TAG.MAKER_NOTE, 7, makerNote.length, dMaker);
  cur = wEntry(cur, EXIF_TAG.CAMERA_OWNER_NAME, 2, owner.length, dOwner);
  cur = wEntry(cur, EXIF_TAG.BODY_SERIAL_NUMBER, 2, serial.length, dSerial);
  writeU32LE(out, cur, 0);

  // GPS IFD (GPSLatitudeRef = "N\0")
  cur = gpsIfdOff;
  writeU16LE(out, cur, gpsIfdCount);
  cur += 2;
  cur = wEntry(cur, 0x0001, 2, 2, 0x004e); // "N\0" inline
  writeU32LE(out, cur, 0);

  return out.slice(0, dPos);
}

function insertPngChunksBeforeIdat(png: Uint8Array, extraChunks: readonly Uint8Array[]): Uint8Array {
  // IHDR is 8 (sig) + 12 + 13 = 33 bytes
  const ihdrEnd = 33;
  const extraTotal = extraChunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(png.length + extraTotal);
  out.set(png.subarray(0, ihdrEnd), 0);
  let pos = ihdrEnd;
  for (const c of extraChunks) {
    out.set(c, pos);
    pos += c.length;
  }
  out.set(png.subarray(ihdrEnd), pos);
  return out;
}

describe("Unified CarrierAdapter registry, PNG/BMP/JPEG adapters, cross-format, transforms & metadata", () => {
  let kp: KeyPair;
  let kpDecoy: KeyPair;
  let genvV1Bytes: Uint8Array;
  let genvV2Bytes: Uint8Array;
  let samplePng: Uint8Array;
  let sampleBmp: Uint8Array;
  let sampleJpeg: Uint8Array;

  beforeAll(async () => {
    kp = generateKeyPair();
    kpDecoy = generateKeyPair();

    const v1Res = await sealEnvelope({
      kind: "note",
      payload: enc.encode("Unified carrier GENV v1 secret note!"),
      filename: "v1-note.txt",
      mimeType: "text/plain",
      aead: "xchacha20-poly1305",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    if (!v1Res.ok) throw new Error(`Failed sealing v1: ${v1Res.error.message}`);
    genvV1Bytes = v1Res.value;

    const v2Res = await sealDeniableEnvelope({
      primary: {
        kind: "note",
        payload: enc.encode("Real GENV v2 deniable message inside carrier"),
        filename: "real.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kp.publicKey],
      },
      decoy: {
        kind: "note",
        payload: enc.encode("Decoy GENV v2 shopping list"),
        filename: "decoy.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kpDecoy.publicKey],
      },
      aead: "aes-256-gcm",
    });
    if (!v2Res.ok) throw new Error(`Failed sealing v2: ${v2Res.error.message}`);
    genvV2Bytes = v2Res.value.bytes;

    // 240x180 (4:3) rich textured image provides ample pixel LSB & JPEG DCT capacity for GENV v1 & v2
    const rgba = makeTexturedRgba(240, 180, 0x1337c0de);
    const pngRes = encodeRgba8ToPng(240, 180, rgba);
    if (!pngRes.ok) throw new Error("Failed encoding test PNG");
    samplePng = pngRes.value;

    const bmpRes = encodeRgba8ToBmp(240, 180, rgba, { dpi: 96 });
    if (!bmpRes.ok) throw new Error("Failed encoding test BMP");
    sampleBmp = bmpRes.value;

    const jpegRes = encodeRgba8ToJpeg(240, 180, rgba, { quality: 92, subsampling: "4:2:0" });
    if (!jpegRes.ok) throw new Error("Failed encoding test JPEG");
    sampleJpeg = jpegRes.value;
  });

  it("detects PNG, BMP, and JPEG magic bytes accurately and exposes all adapters via registry", () => {
    expect(matchesPngMagic(samplePng)).toBe(true);
    expect(matchesPngMagic(sampleBmp)).toBe(false);
    expect(matchesPngMagic(sampleJpeg)).toBe(false);

    expect(detectCarrierFormat(samplePng)).toBe("png");
    expect(detectCarrierFormat(sampleBmp)).toBe("bmp");
    expect(detectCarrierFormat(sampleJpeg)).toBe("jpeg");
    expect(detectCarrierFormat(new Uint8Array([0x00, 0x01, 0x02, 0x03]))).toBeNull();
    expect(detectCarrierFormat(new Uint8Array(0))).toBeNull();

    expect(getCarrierAdapter("png")).toBe(pngCarrierAdapter);
    expect(getCarrierAdapter("bmp")).toBe(bmpCarrierAdapter);
    expect(getCarrierAdapter("jpeg")).toBe(jpegCarrierAdapter);
    expect(CARRIER_ADAPTERS.png.mimeType).toBe("image/png");
    expect(CARRIER_ADAPTERS.bmp.mimeType).toBe("image/bmp");
    expect(CARRIER_ADAPTERS.jpeg.mimeType).toBe("image/jpeg");
    expect(CARRIER_ADAPTERS.jpeg.extensions).toEqual([".jpg", ".jpeg"]);
  });

  it("inspects and decodes PNG, BMP, and JPEG via unified inspectCarrier & decodeCarrierToRgba8", () => {
    const pngInsp = inspectCarrier(samplePng);
    expect(pngInsp.ok).toBe(true);
    if (pngInsp.ok) {
      expect(pngInsp.value.format).toBe("png");
      expect(pngInsp.value.width).toBe(240);
      expect(pngInsp.value.height).toBe(180);
      expect(pngInsp.value.capacityBytes.primary).toBeGreaterThan(genvV2Bytes.length);
      expect(pngInsp.value.capacityBytes.extended).toBeGreaterThan(pngInsp.value.capacityBytes.primary);
    }

    const bmpInsp = inspectCarrier(sampleBmp);
    expect(bmpInsp.ok).toBe(true);
    if (bmpInsp.ok) {
      expect(bmpInsp.value.format).toBe("bmp");
      expect(bmpInsp.value.width).toBe(240);
      expect(bmpInsp.value.height).toBe(180);
      expect(bmpInsp.value.bitDepth).toBe(24);
      expect(bmpInsp.value.capacityBytes.extended).toBeGreaterThan(bmpInsp.value.capacityBytes.primary);
      expect(bmpInsp.value.metadataSummary.some((f) => f.key === "BMP:Density")).toBe(true);
    }

    const jpegInsp = inspectCarrier(sampleJpeg);
    expect(jpegInsp.ok).toBe(true);
    if (jpegInsp.ok) {
      expect(jpegInsp.value.format).toBe("jpeg");
      expect(jpegInsp.value.width).toBe(240);
      expect(jpegInsp.value.height).toBe(180);
      expect(jpegInsp.value.hasAlpha).toBe(false);
      expect(jpegInsp.value.capacityBytes.primary).toBeGreaterThan(genvV2Bytes.length);
      expect(jpegInsp.value.capacityBytes.extended).toBeUndefined();
    }

    for (const [bytes, expectedFormat] of [
      [samplePng, "png"],
      [sampleBmp, "bmp"],
      [sampleJpeg, "jpeg"],
    ] as const) {
      const decRes = decodeCarrierToRgba8(bytes);
      expect(decRes.ok).toBe(true);
      if (decRes.ok) {
        expect(decRes.value.sourceFormat).toBe(expectedFormat);
        expect(decRes.value.width).toBe(240);
        expect(decRes.value.height).toBe(180);
        expect(decRes.value.rgba.byteLength).toBe(240 * 180 * 4);
      }
    }
  });

  it("round-trips BOTH GENV v1 and GENV v2 deniable envelopes across PNG, BMP, and JPEG (standard & keyed)", async () => {
    const cases = [
      { format: "png" as const, src: samplePng, lsbDepth: 1 as const, key: undefined, env: genvV1Bytes, ver: 1 },
      { format: "png" as const, src: samplePng, lsbDepth: 2 as const, key: "png-key-v2", env: genvV2Bytes, ver: 2 },
      { format: "bmp" as const, src: sampleBmp, lsbDepth: 1 as const, key: undefined, env: genvV1Bytes, ver: 1 },
      { format: "bmp" as const, src: sampleBmp, lsbDepth: 2 as const, key: "bmp-key-v2", env: genvV2Bytes, ver: 2 },
      { format: "jpeg" as const, src: sampleJpeg, lsbDepth: undefined, key: undefined, env: genvV1Bytes, ver: 1 },
      { format: "jpeg" as const, src: sampleJpeg, lsbDepth: undefined, key: "jpeg-key-v2", env: genvV2Bytes, ver: 2 },
    ];

    for (const tc of cases) {
      const stages: string[] = [];
      const embedRes = embedEnvelopeInCarrier(
        tc.src,
        tc.env,
        {
          format: tc.format,
          ...(tc.lsbDepth !== undefined ? { lsbDepth: tc.lsbDepth } : {}),
          ...(tc.key !== undefined ? { placementKey: tc.key } : {}),
        },
        (_f, stage) => stages.push(stage),
      );
      expect(embedRes.ok).toBe(true);
      if (!embedRes.ok) continue;

      expect(embedRes.value.format).toBe(tc.format);
      expect(embedRes.value.roundTripVerified).toBe(true);
      expect(detectCarrierFormat(embedRes.value.outputBytes)).toBe(tc.format);
      expect(embedRes.value.embeddedBytes).toBe(tc.env.byteLength);
      expect(embedRes.value.qualityMetric.kind).toBe(
        tc.format === "jpeg" ? "modified-dct-coeffs" : "psnr-db",
      );
      expect(stages.length).toBeGreaterThan(0);

      const extRes = extractEnvelopeFromCarrier(
        embedRes.value.outputBytes,
        tc.key !== undefined ? { placementKey: tc.key } : undefined,
      );
      expect(extRes.ok).toBe(true);
      if (!extRes.ok) continue;
      expect(extRes.value.format).toBe(tc.format);
      expect(extRes.value.placementMode).toBe(tc.key !== undefined ? "keyed" : "standard");
      expect(extRes.value.bitsPerUnit).toBe(tc.format === "jpeg" ? 1 : (tc.lsbDepth ?? 1));
      expect(extRes.value.envelopeBytes).toEqual(tc.env);

      // Unlock extracted envelope and verify real (and decoy for v2)
      const openReal = await openEnvelope(extRes.value.envelopeBytes, {
        type: "x25519",
        privateKey: kp.privateKey,
      });
      expect(openReal.ok).toBe(true);
      if (openReal.ok) {
        expect(openReal.value.envelopeVersion).toBe(tc.ver);
        expect(dec.decode(openReal.value.payload)).toContain(
          tc.ver === 1 ? "GENV v1" : "Real GENV v2",
        );
      }
      if (tc.ver === 2) {
        const openDecoy = await openEnvelope(extRes.value.envelopeBytes, {
          type: "x25519",
          privateKey: kpDecoy.privateKey,
        });
        expect(openDecoy.ok).toBe(true);
        if (openDecoy.ok) {
          expect(dec.decode(openDecoy.value.payload)).toBe("Decoy GENV v2 shopping list");
        }
      }
    }
  });

  it("supports all 6 cross-format conversions (PNG->JPEG, PNG->BMP, BMP->PNG, BMP->JPEG, JPEG->PNG, JPEG->BMP)", () => {
    const matrix = [
      { name: "PNG->JPEG", src: samplePng, dst: "jpeg" as const },
      { name: "PNG->BMP", src: samplePng, dst: "bmp" as const },
      { name: "BMP->PNG", src: sampleBmp, dst: "png" as const },
      { name: "BMP->JPEG", src: sampleBmp, dst: "jpeg" as const },
      { name: "JPEG->PNG", src: sampleJpeg, dst: "png" as const },
      { name: "JPEG->BMP", src: sampleJpeg, dst: "bmp" as const },
    ];

    for (const entry of matrix) {
      const embedRes = embedEnvelopeInCarrier(entry.src, genvV1Bytes, {
        format: entry.dst,
        pngCompressionLevel: entry.dst === "png" ? 3 : undefined,
      });
      expect(embedRes.ok, `${entry.name} embed failed`).toBe(true);
      if (!embedRes.ok) continue;

      expect(embedRes.value.format).toBe(entry.dst);
      expect(detectCarrierFormat(embedRes.value.outputBytes)).toBe(entry.dst);
      expect(embedRes.value.width).toBe(240);
      expect(embedRes.value.height).toBe(180);

      const extRes = extractEnvelopeFromCarrier(embedRes.value.outputBytes);
      expect(extRes.ok, `${entry.name} extract failed`).toBe(true);
      if (extRes.ok) {
        expect(extRes.value.format).toBe(entry.dst);
        expect(extRes.value.envelopeBytes).toEqual(genvV1Bytes);
      }
    }
  });

  it("uses zero-re-quantization Direct JPEG path when eligible vs Transcode path on resize, crop, quality, or EXIF orientation", () => {
    // 1. Direct lossless JPEG path: DQT tables, DC coeffs, and ALL Cb/Cr blocks remain bit-identical!
    const srcDctRes = decodeJpegDct(sampleJpeg);
    expect(srcDctRes.ok).toBe(true);
    if (!srcDctRes.ok) return;
    const srcDct = srcDctRes.value;

    const directEmbed = embedEnvelopeInCarrier(sampleJpeg, genvV1Bytes, {
      format: "jpeg",
    });
    expect(directEmbed.ok).toBe(true);
    if (!directEmbed.ok) return;

    const outDctRes = decodeJpegDct(directEmbed.value.outputBytes);
    expect(outDctRes.ok).toBe(true);
    if (!outDctRes.ok) return;
    const outDct = outDctRes.value;

    // Exact same quantization tables (zero re-quantization!)
    expect(outDct.quantTables[0]?.values).toEqual(srcDct.quantTables[0]?.values);
    expect(outDct.quantTables[1]?.values).toEqual(srcDct.quantTables[1]?.values);
    // Exact same Cb and Cr quantized DCT blocks (untouched by GEJ1!)
    expect(outDct.components[1]!.blocks).toEqual(srcDct.components[1]!.blocks);
    expect(outDct.components[2]!.blocks).toEqual(srcDct.components[2]!.blocks);
    // Exact same Y DC coefficients and |diff| <= 1 on Y AC coefficients
    const srcY = srcDct.components[0]!.blocks;
    const outY = outDct.components[0]!.blocks;
    expect(outY.length).toBe(srcY.length);
    for (let b = 0; b < srcY.length; b += 64) {
      expect(outY[b]).toBe(srcY[b]); // DC untouched
      for (let k = 1; k < 64; k++) {
        expect(Math.abs(outY[b + k]! - srcY[b + k]!)).toBeLessThanOrEqual(1);
      }
    }

    // 2. Transcode path on resize
    const resized = embedEnvelopeInCarrier(sampleJpeg, genvV1Bytes, {
      format: "jpeg",
      transform: { targetWidth: 128, preserveAspectRatio: true },
    });
    expect(resized.ok).toBe(true);
    if (resized.ok) {
      expect(resized.value.width).toBe(128);
      expect(resized.value.height).toBe(96);
      const ext = extractEnvelopeFromCarrier(resized.value.outputBytes);
      expect(ext.ok && ext.value.envelopeBytes.byteLength === genvV1Bytes.byteLength).toBe(true);
    }

    // 3. Transcode path on crop
    const cropped = embedEnvelopeInCarrier(sampleJpeg, genvV1Bytes, {
      format: "jpeg",
      transform: { crop: { x: 16, y: 12, width: 128, height: 96 } },
    });
    expect(cropped.ok).toBe(true);
    if (cropped.ok) {
      expect(cropped.value.width).toBe(128);
      expect(cropped.value.height).toBe(96);
      const ext = extractEnvelopeFromCarrier(cropped.value.outputBytes);
      expect(ext.ok).toBe(true);
    }

    // 4. Transcode path on EXIF Orientation = 6 (90° CW -> swaps 160x120 to 120x160!)
    const orientedExif = buildRichSensitiveExifTiff(6);
    const orientedApp1 = wrapExifApp1(orientedExif);
    expect(orientedApp1.ok).toBe(true);
    if (!orientedApp1.ok) return;
    const orientedJpegRes = encodeRgba8ToJpeg(160, 120, makeTexturedRgba(160, 120, 77), {
      quality: 92,
      exifApp1Bytes: orientedApp1.value,
    });
    expect(orientedJpegRes.ok).toBe(true);
    if (!orientedJpegRes.ok) return;

    const orientInsp = inspectCarrier(orientedJpegRes.value);
    expect(orientInsp.ok).toBe(true);
    if (orientInsp.ok) {
      expect(orientInsp.value.exifOrientation).toBe(6);
    }

    // Default applyExifOrientation (true): rotates 160x120 -> 120x160 and emits Orientation = 1
    const autoOriented = embedEnvelopeInCarrier(orientedJpegRes.value, genvV1Bytes, {
      format: "jpeg",
      metadataPlan: { mode: "preserve-safe" },
    });
    expect(autoOriented.ok).toBe(true);
    if (autoOriented.ok) {
      expect(autoOriented.value.width).toBe(120);
      expect(autoOriented.value.height).toBe(160);
      const afterInsp = inspectCarrier(autoOriented.value.outputBytes);
      expect(afterInsp.ok).toBe(true);
      if (afterInsp.ok) {
        expect(afterInsp.value.exifOrientation).toBe(1);
        expect(afterInsp.value.metadataSummary.some((f) => f.key === "EXIF:Make" && f.value === "Canon")).toBe(true);
        // Sensitive fields MUST be scrubbed!
        expect(afterInsp.value.metadataSummary.some((f) => f.sensitive)).toBe(false);
      }
      const ext = extractEnvelopeFromCarrier(autoOriented.value.outputBytes);
      expect(ext.ok).toBe(true);
    }

    // applyExifOrientation: false keeps direct path & original 160x120 dimensions
    const noOrient = embedEnvelopeInCarrier(orientedJpegRes.value, genvV1Bytes, {
      format: "jpeg",
      transform: { applyExifOrientation: false },
    });
    expect(noOrient.ok).toBe(true);
    if (noOrient.ok) {
      expect(noOrient.value.width).toBe(160);
      expect(noOrient.value.height).toBe(120);
    }

    // 5. Explicit jpegQuality / jpegSubsampling override forces transcode path
    const reQuality = embedEnvelopeInCarrier(sampleJpeg, genvV1Bytes, {
      format: "jpeg",
      jpegQuality: 85,
      jpegSubsampling: "4:4:4",
    });
    expect(reQuality.ok).toBe(true);
    if (reQuality.ok) {
      const reDct = decodeJpegDct(reQuality.value.outputBytes);
      expect(reDct.ok).toBe(true);
      if (reDct.ok) {
        expect(reDct.value.subsampling).toBe("4:4:4");
      }
      const ext = extractEnvelopeFromCarrier(reQuality.value.outputBytes);
      expect(ext.ok).toBe(true);
    }
  });

  it("enforces strip-all, preserve-safe (GPS/serial/MakerNote scrub), and profile-and-user with MetadataDiffEntry[] across PNG/BMP/JPEG", () => {
    const richTiff = buildRichSensitiveExifTiff(1);
    const richApp1 = wrapExifApp1(richTiff);
    expect(richApp1.ok).toBe(true);
    if (!richApp1.ok) return;

    const jpegWithSensitiveExifRes = encodeRgba8ToJpeg(160, 120, makeTexturedRgba(160, 120, 42), {
      quality: 92,
      exifApp1Bytes: richApp1.value,
    });
    expect(jpegWithSensitiveExifRes.ok).toBe(true);
    if (!jpegWithSensitiveExifRes.ok) return;
    const jpegWithSensitive = jpegWithSensitiveExifRes.value;

    // Confirm sensitive fields are detected on inspection
    const beforeInsp = inspectCarrier(jpegWithSensitive);
    expect(beforeInsp.ok).toBe(true);
    if (beforeInsp.ok) {
      expect(beforeInsp.value.metadataSummary.some((f) => f.key === "EXIF:GPSInfo" && f.sensitive)).toBe(true);
      expect(beforeInsp.value.metadataSummary.some((f) => f.key === "EXIF:BodySerialNumber" && f.sensitive)).toBe(true);
      expect(beforeInsp.value.metadataSummary.some((f) => f.key === "EXIF:MakerNote" && f.sensitive)).toBe(true);
    }

    // 1. "strip-all" (default): removes ALL EXIF including GPS/serials/Make
    const stripped = embedEnvelopeInCarrier(jpegWithSensitive, genvV1Bytes, {
      format: "jpeg",
      metadataPlan: { mode: "strip-all" },
    });
    expect(stripped.ok).toBe(true);
    if (stripped.ok) {
      expect(stripped.value.metadataDiff.some((d) => d.key === "EXIF:GPSInfo" && d.status === "removed")).toBe(true);
      expect(stripped.value.metadataDiff.some((d) => d.key === "EXIF:Make" && d.status === "removed")).toBe(true);
      const afterStrip = inspectCarrier(stripped.value.outputBytes);
      expect(afterStrip.ok).toBe(true);
      if (afterStrip.ok) {
        expect(afterStrip.value.metadataSummary.filter((f) => f.key.startsWith("EXIF:"))).toHaveLength(0);
      }
    }

    // 2. "preserve-safe": keeps Make/Model/Software, forcibly scrubs GPS/serials/MakerNote/OwnerName
    const preserved = embedEnvelopeInCarrier(jpegWithSensitive, genvV1Bytes, {
      format: "jpeg",
      metadataPlan: { mode: "preserve-safe" },
    });
    expect(preserved.ok).toBe(true);
    if (preserved.ok) {
      const diff = preserved.value.metadataDiff;
      expect(diff.some((d) => d.key === "EXIF:Make" && d.status === "preserved")).toBe(true);
      expect(diff.some((d) => d.key === "EXIF:Software" && d.status === "preserved")).toBe(true);
      expect(diff.some((d) => d.key === "EXIF:GPSInfo" && d.status === "removed" && d.sensitive)).toBe(true);
      expect(diff.some((d) => d.key === "EXIF:BodySerialNumber" && d.status === "removed" && d.sensitive)).toBe(true);
      expect(diff.some((d) => d.key === "EXIF:MakerNote" && d.status === "removed" && d.sensitive)).toBe(true);
      expect(diff.some((d) => d.key === "EXIF:CameraOwnerName" && d.status === "removed" && d.sensitive)).toBe(true);

      const afterPreserve = inspectCarrier(preserved.value.outputBytes);
      expect(afterPreserve.ok).toBe(true);
      if (afterPreserve.ok) {
        expect(afterPreserve.value.metadataSummary.some((f) => f.sensitive)).toBe(false);
        expect(afterPreserve.value.metadataSummary.some((f) => f.key === "EXIF:Make" && f.value === "Canon")).toBe(true);
      }
    }

    // 3. "profile-and-user" on PNG with AI workflow profile + user field + PNG source text scrubbing
    const pngWithSensitive = insertPngChunksBeforeIdat(samplePng, [
      chunk("tEXt", enc.encode("Author\0Secret Person")),
      chunk("eXIf", richTiff),
    ]);
    const aiPng = embedEnvelopeInCarrier(pngWithSensitive, genvV1Bytes, {
      format: "png",
      metadataPlan: {
        mode: "profile-and-user",
        profileId: "ai-sdxl",
        dpi: 144,
        userFields: [{ key: "parameters", value: "cinematic landscape, steps: 20" }],
      },
    });
    expect(aiPng.ok).toBe(true);
    if (aiPng.ok) {
      expect(aiPng.value.metadataDiff.some((d) => d.key === "PNG:tEXt:Author" && d.status === "removed")).toBe(true);
      expect(aiPng.value.metadataDiff.some((d) => d.key === "EXIF:GPSInfo" && d.status === "removed")).toBe(true);
      expect(aiPng.value.metadataDiff.some((d) => d.key === "PNG:tEXt:parameters" && d.status === "user-supplied")).toBe(true);
      const parsedMeta = extractPngMetadataFields(aiPng.value.outputBytes);
      expect(parsedMeta.ok).toBe(true);
      if (parsedMeta.ok) {
        expect(parsedMeta.value.hasSensitiveFields).toBe(false);
        expect(parsedMeta.value.fields.some((f) => f.key === "PNG:tEXt:parameters")).toBe(true);
        expect(parsedMeta.value.phys?.dpiX).toBe(144);
      }
    }

    // 4. "profile-and-user" on BMP: writes BMP:Density, marks unsupported EXIF/text fields unsupported-by-format
    const bmpProfiled = embedEnvelopeInCarrier(jpegWithSensitive, genvV1Bytes, {
      format: "bmp",
      metadataPlan: {
        mode: "profile-and-user",
        profileId: "edit-paintnet",
        userFields: [{ key: "Description", value: "Ignored on BMP" }],
      },
    });
    expect(bmpProfiled.ok).toBe(true);
    if (bmpProfiled.ok) {
      expect(bmpProfiled.value.metadataDiff.some((d) => d.key === "BMP:Density" && d.status === "synthetic-preset")).toBe(true);
      expect(bmpProfiled.value.metadataDiff.some((d) => d.status === "unsupported-by-format")).toBe(true);
      const afterBmp = inspectCarrier(bmpProfiled.value.outputBytes);
      expect(afterBmp.ok).toBe(true);
      if (afterBmp.ok) {
        expect(afterBmp.value.metadataSummary.some((f) => f.key === "BMP:Density" && f.value.includes("96x96 DPI"))).toBe(true);
      }
    }

    // 5. Profile warnings propagate (gen-social warns about platform recompression)
    const socialWarn = embedEnvelopeInCarrier(samplePng, genvV1Bytes, {
      format: "jpeg",
      metadataPlan: { mode: "profile-and-user", profileId: "gen-social" },
    });
    expect(socialWarn.ok).toBe(true);
    if (socialWarn.ok) {
      expect(socialWarn.value.metadataWarnings.length).toBeGreaterThan(0);
    }

    // 6. Anti-fabrication policy strictly rejects C2PA / GPS / serial userFields
    const fabricated = embedEnvelopeInCarrier(samplePng, genvV1Bytes, {
      format: "jpeg",
      metadataPlan: {
        mode: "profile-and-user",
        profileId: "custom",
        userFields: [{ key: "C2PA_Manifest", value: "fake-signed-provenance" }],
      },
    });
    expect(fabricated.ok).toBe(false);
    if (!fabricated.ok) {
      expect(fabricated.error.code).toBe("MALFORMED_PAYLOAD");
      expect(fabricated.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
    }
  });

  it("enforces encrypt-first gate, SharedArrayBuffer rejection, cancellation, key validation, and adapter format mismatch", () => {
    // Encrypt-first gate: plaintext rejected across PNG, BMP, JPEG
    const plaintext = enc.encode("Not an encrypted GENV envelope!");
    for (const fmt of ["png", "bmp", "jpeg"] as const) {
      const res = embedEnvelopeInCarrier(samplePng, plaintext, { format: fmt });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("MALFORMED_ENVELOPE");
    }

    // SharedArrayBuffer rejected fail-closed
    const shared = new Uint8Array(new SharedArrayBuffer(64));
    for (const r of [
      inspectCarrier(shared),
      decodeCarrierToRgba8(shared),
      embedEnvelopeInCarrier(shared, genvV1Bytes, { format: "png" }),
      extractEnvelopeFromCarrier(shared),
    ]) {
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect(r.error.code).toBe("UNSUPPORTED_FORMAT");
        expect(r.error.reason).toBe("SHARED_INPUT");
      }
    }

    // Unknown format rejected
    const unknown = enc.encode("RIFF\x00\x00\x00\x00WEBP");
    const unkInsp = inspectCarrier(unknown);
    expect(unkInsp.ok).toBe(false);
    if (!unkInsp.ok) expect(unkInsp.error.code).toBe("UNSUPPORTED_FORMAT");
    const unkExt = extractEnvelopeFromCarrier(unknown);
    expect(unkExt.ok).toBe(false);
    if (!unkExt.ok) expect(unkExt.error.code).toBe("UNSUPPORTED_FORMAT");

    // Adapter format mismatch rejected fail-closed
    const mismatch = pngCarrierAdapter.embed(samplePng, genvV1Bytes, { format: "jpeg" });
    expect(mismatch.ok).toBe(false);
    if (!mismatch.ok) {
      expect(mismatch.error.code).toBe("UNSUPPORTED_FORMAT");
      expect(mismatch.error.reason).toBe("CARRIER_FORMAT_MISMATCH");
    }

    // Empty placementKey rejected with INVALID_KEY
    const emptyKey = embedEnvelopeInCarrier(samplePng, genvV1Bytes, {
      format: "png",
      placementKey: "",
    });
    expect(emptyKey.ok).toBe(false);
    if (!emptyKey.ok) expect(emptyKey.error.code).toBe("INVALID_KEY");

    // Pre-aborted AbortSignal returns CANCELLED
    const ac = new AbortController();
    ac.abort();
    const cancelled = embedEnvelopeInCarrier(samplePng, genvV1Bytes, { format: "png" }, undefined, ac.signal);
    expect(cancelled.ok).toBe(false);
    if (!cancelled.ok) expect(cancelled.error.code).toBe("CANCELLED");

    // Tiny image triggers CAPACITY_EXCEEDED
    const tinyPng = encodeRgba8ToPng(8, 8, makeTexturedRgba(8, 8, 9));
    expect(tinyPng.ok).toBe(true);
    if (tinyPng.ok) {
      const cap = embedEnvelopeInCarrier(tinyPng.value, genvV1Bytes, { format: "png" });
      expect(cap.ok).toBe(false);
      if (!cap.ok) expect(cap.error.code).toBe("CAPACITY_EXCEEDED");
    }
  });

  it("specifies complete FUTURE_CARRIER_DESCRIPTORS for all 9 deferred formats", () => {
    const expectedFormats: readonly FutureCarrierFormat[] = [
      "wav",
      "flac",
      "webp",
      "tiff",
      "avif",
      "gif",
      "mp4",
      "webm",
      "pdf",
    ];
    expect(FUTURE_CARRIER_DESCRIPTORS).toHaveLength(9);
    const actualFormats = FUTURE_CARRIER_DESCRIPTORS.map((d) => d.format);
    expect(actualFormats).toEqual(expectedFormats);

    for (const desc of FUTURE_CARRIER_DESCRIPTORS) {
      expect(desc.status).toBe("specified-deferred");
      expect(desc.mimeTypes.length).toBeGreaterThanOrEqual(1);
      expect(desc.extensions.length).toBeGreaterThanOrEqual(1);
      expect(desc.extensions.every((ext) => ext.startsWith("."))).toBe(true);
      expect(desc.proposedEmbeddingDomain.length).toBeGreaterThan(10);
      expect(desc.securityRisks.length).toBeGreaterThanOrEqual(2);
      expect(desc.requiredQualificationGate).toContain("5,000");
      expect(Object.isFrozen(desc)).toBe(true);
    }

    // Verify canonical PDF EXIF / buildExifTiff sanity import coverage
    const exifRes = buildExifTiff({ make: "Test" }, { outputWidth: 100, outputHeight: 100 });
    expect(exifRes.ok).toBe(true);
  });

  it("exposes hasStandardStegoHeader, directPathEligible, and eligibleUnits on CarrierInspection (MEDIUM F9) and supports strip-all on >4-IFD JPEGs (MEDIUM F10)", () => {
    // Clean covers: hasStandardStegoHeader === false, eligibleUnits > 0
    for (const [carrier, expectDirect] of [
      [samplePng, undefined],
      [sampleBmp, undefined],
      [sampleJpeg, true],
    ] as const) {
      const insp = inspectCarrier(carrier);
      expect(insp.ok).toBe(true);
      if (!insp.ok) continue;
      expect(insp.value.hasStandardStegoHeader).toBe(false);
      expect(insp.value.eligibleUnits).toBeGreaterThan(0);
      expect(insp.value.directPathEligible).toBe(expectDirect);
    }

    // Embedded Mode 0 (standard): hasStandardStegoHeader === true across PNG, BMP, JPEG
    for (const [src, fmt] of [
      [samplePng, "png"],
      [sampleBmp, "bmp"],
      [sampleJpeg, "jpeg"],
    ] as const) {
      const embStd = embedEnvelopeInCarrier(src, genvV1Bytes, { format: fmt });
      expect(embStd.ok).toBe(true);
      if (!embStd.ok) continue;
      const inspStd = inspectCarrier(embStd.value.outputBytes);
      expect(inspStd.ok).toBe(true);
      if (inspStd.ok) {
        expect(inspStd.value.hasStandardStegoHeader).toBe(true);
        expect(inspStd.value.eligibleUnits).toBeGreaterThan(0);
      }

      // Embedded Mode 1 (keyed): hasStandardStegoHeader === false (plausibly indistinguishable from clean cover)
      const embKeyed = embedEnvelopeInCarrier(src, genvV1Bytes, {
        format: fmt,
        placementKey: "carrier-inspect-key",
      });
      expect(embKeyed.ok).toBe(true);
      if (!embKeyed.ok) continue;
      const inspKeyed = inspectCarrier(embKeyed.value.outputBytes);
      expect(inspKeyed.ok).toBe(true);
      if (inspKeyed.ok) {
        expect(inspKeyed.value.hasStandardStegoHeader).toBe(false);
      }
    }

    // Unified embedEnvelopeInCarrier (strip-all) succeeds on a >4-IFD JPEG and allows maxDurationMs up to 90_000
    const tiff5Ifds = new Uint8Array(8 + 5 * 6);
    tiff5Ifds.set([0x49, 0x49, 0x2a, 0x00, 8, 0, 0, 0], 0);
    for (let i = 0; i < 4; i++) {
      tiff5Ifds[8 + i * 6 + 2] = (8 + (i + 1) * 6) & 0xff;
    }
    const exifHeader = new TextEncoder().encode("Exif\0\0");
    const app1Payload = new Uint8Array(exifHeader.length + tiff5Ifds.length);
    app1Payload.set(exifHeader, 0);
    app1Payload.set(tiff5Ifds, exifHeader.length);
    const segLen = app1Payload.length + 2;
    const smartphoneJpeg = new Uint8Array(sampleJpeg.length + 4 + app1Payload.length);
    smartphoneJpeg.set(sampleJpeg.subarray(0, 2), 0);
    smartphoneJpeg[2] = 0xff;
    smartphoneJpeg[3] = 0xe1;
    smartphoneJpeg[4] = (segLen >>> 8) & 0xff;
    smartphoneJpeg[5] = segLen & 0xff;
    smartphoneJpeg.set(app1Payload, 6);
    smartphoneJpeg.set(sampleJpeg.subarray(2), 6 + app1Payload.length);

    // Inspect succeeds end-to-end on >4-IFD JPEG, flags sensitive JPEG:MalformedAPP1Exif, and disables direct path
    const inspSmart = inspectCarrier(smartphoneJpeg);
    expect(inspSmart.ok).toBe(true);
    if (inspSmart.ok) {
      expect(inspSmart.value.format).toBe("jpeg");
      expect(inspSmart.value.directPathEligible).toBe(false);
      const malField = inspSmart.value.metadataSummary.find(
        (f) => f.key === "JPEG:MalformedAPP1Exif",
      );
      expect(malField).toBeDefined();
      expect(malField?.sensitive).toBe(true);
    }

    // decodeCarrierToRgba8 also tolerates >4-IFD JPEG and wipes intermediate DCT blocks on success
    const origFill = Int16Array.prototype.fill;
    let wipedDctBlocksCount = 0;
    Int16Array.prototype.fill = function (value: number, start?: number, end?: number) {
      if (value === 0 && this.length >= 64) {
        wipedDctBlocksCount++;
      }
      return origFill.call(this, value, start, end);
    };
    let decSmart;
    try {
      decSmart = decodeCarrierToRgba8(smartphoneJpeg);
    } finally {
      Int16Array.prototype.fill = origFill;
    }
    expect(decSmart.ok).toBe(true);
    expect(wipedDctBlocksCount).toBeGreaterThanOrEqual(3);
    if (decSmart.ok) {
      expect(decSmart.value.sourceFormat).toBe("jpeg");
      expect(decSmart.value.rgba.length).toBe(decSmart.value.width * decSmart.value.height * 4);
    }

    const embRes = embedEnvelopeInCarrier(smartphoneJpeg, genvV1Bytes, {
      format: "jpeg",
      maxDurationMs: 90_000,
    });
    expect(embRes.ok).toBe(true);
    if (embRes.ok) {
      expect(embRes.value.roundTripVerified).toBe(true);
      const extRes = extractEnvelopeFromCarrier(embRes.value.outputBytes);
      expect(extRes.ok).toBe(true);
      if (extRes.ok) expect(extRes.value.envelopeBytes).toEqual(genvV1Bytes);

      // Extract also succeeds when malformed >4-IFD APP1 is re-injected onto an embedded JPEG
      const embeddedWithMalformedExif = new Uint8Array(
        embRes.value.outputBytes.length + 4 + app1Payload.length,
      );
      embeddedWithMalformedExif.set(embRes.value.outputBytes.subarray(0, 2), 0);
      embeddedWithMalformedExif[2] = 0xff;
      embeddedWithMalformedExif[3] = 0xe1;
      embeddedWithMalformedExif[4] = (segLen >>> 8) & 0xff;
      embeddedWithMalformedExif[5] = segLen & 0xff;
      embeddedWithMalformedExif.set(app1Payload, 6);
      embeddedWithMalformedExif.set(
        embRes.value.outputBytes.subarray(2),
        6 + app1Payload.length,
      );
      const extMalRes = extractEnvelopeFromCarrier(embeddedWithMalformedExif);
      expect(extMalRes.ok).toBe(true);
      if (extMalRes.ok) expect(extMalRes.value.envelopeBytes).toEqual(genvV1Bytes);
    }
  });
});
