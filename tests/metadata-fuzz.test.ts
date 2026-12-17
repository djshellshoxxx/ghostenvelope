import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  EXIF_APP1_PREFIX,
  METADATA_PROFILES,
  SRGB_GAMMA_INT,
  buildExifTiff,
  buildPngAncillaryChunks,
  extractPngMetadataFields,
  generateProfileFilename,
  isForbiddenFabricationKey,
  parseExifTiff,
  planMetadataExport,
  sanitizeMetadataPreview,
  serializePngChunk,
  validateCustomMetadataEntry,
  validateCustomMetadataFields,
  wrapExifApp1,
  type MetadataCarrierFormat,
  type MetadataField,
  type MetadataHandlingMode,
} from "../src/metadata/index.js";
import { containsForbiddenMetadataValue } from "../src/metadata/key-guard.js";
import type { Result } from "../src/shared/index.js";
import { cat, chunk, makePng } from "./fixtures.js";

const VALID_ERROR_CODES = new Set([
  "UNSUPPORTED_FORMAT",
  "UNSUPPORTED_VERSION",
  "MALFORMED_CARRIER",
  "MALFORMED_ENVELOPE",
  "MALFORMED_PAYLOAD",
  "CAPACITY_EXCEEDED",
  "AUTHENTICATION_FAILED",
  "RESOURCE_LIMIT",
  "CANCELLED",
  "INVALID_KEY",
  "GHOSTPAY_VALIDATION_FAILED",
  "ENVELOPE_EXPIRED",
  "STORAGE_UNAVAILABLE",
]);

const FORBIDDEN_FILENAME_CHAR_RE =
  /[/\\\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\s*(?:\..*)?)?$/i;

function assertWellFormedResult<T>(res: Result<T>): void {
  expect(typeof res.ok).toBe("boolean");
  if (!res.ok) {
    expect(VALID_ERROR_CODES.has(res.error.code)).toBe(true);
    expect(typeof res.error.reason).toBe("string");
    expect(res.error.reason.length).toBeGreaterThan(0);
    expect(typeof res.error.message).toBe("string");
    expect(res.error.message.length).toBeGreaterThan(0);
  }
}

describe("Metadata, EXIF, PNG-meta, Validator & Filename seeded fuzzing (5,400 runs)", () => {
  it("EXIF TIFF/APP1 parser never throws on arbitrary random bytes (500 runs)", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 0, maxLength: 1024 }),
        fc.constantFrom("raw", "ii", "mm", "app1-ii", "app1-mm"),
        (payload, prefixMode) => {
          let input: Uint8Array;
          if (prefixMode === "raw") {
            input = payload;
          } else if (prefixMode === "ii") {
            input = cat(Uint8Array.from([0x49, 0x49, 0x2a, 0x00]), payload);
          } else if (prefixMode === "mm") {
            input = cat(Uint8Array.from([0x4d, 0x4d, 0x00, 0x2a]), payload);
          } else if (prefixMode === "app1-ii") {
            input = cat(Uint8Array.from([...EXIF_APP1_PREFIX, 0x49, 0x49, 0x2a, 0x00]), payload);
          } else {
            input = cat(Uint8Array.from([...EXIF_APP1_PREFIX, 0x4d, 0x4d, 0x00, 0x2a]), payload);
          }

          const res = parseExifTiff(input);
          assertWellFormedResult(res);
          if (res.ok) {
            if (res.value.orientation !== undefined) {
              expect(res.value.orientation).toBeGreaterThanOrEqual(1);
              expect(res.value.orientation).toBeLessThanOrEqual(8);
            }
            for (const f of res.value.fields) {
              expect([...f.value].length).toBeLessThanOrEqual(256);
            }
          }
        },
      ),
      { seed: 20262001, numRuns: 500 },
    );
  });

  it("EXIF parser handles mutated valid TIFFs & writer round-trips cleanly (400 runs)", () => {
    const baseTiff = buildExifTiff(
      {
        make: "Canon",
        model: "EOS R5",
        software: "GIMP",
        imageDescription: "Fuzz test cover",
        xResolution: 300,
        yResolution: 300,
        colorSpace: "sRGB",
      },
      { outputWidth: 1920, outputHeight: 1280 },
    );
    expect(baseTiff.ok).toBe(true);
    if (!baseTiff.ok) return;
    const base = baseTiff.value;

    fc.assert(
      fc.property(
        fc.constantFrom("flip", "truncate", "splice", "roundtrip"),
        fc.integer({ min: 0, max: 10_000 }),
        fc.integer({ min: 0, max: 255 }),
        fc.uint8Array({ minLength: 1, maxLength: 32 }),
        fc.integer({ min: 1, max: 4000 }),
        fc.integer({ min: 1, max: 4000 }),
        fc.string({ minLength: 0, maxLength: 40 }),
        (mode, posSeed, byteVal, extra, w, h, text) => {
          if (mode === "roundtrip") {
            const ascii = text.replace(/[^\x20-\x7e]/g, "");
            const built = buildExifTiff(
              { make: ascii || undefined, software: ascii || undefined, xResolution: 72 },
              { outputWidth: w, outputHeight: h },
            );
            assertWellFormedResult(built);
            if (built.ok) {
              const app1 = wrapExifApp1(built.value);
              expect(app1.ok).toBe(true);
              if (app1.ok) {
                const reparsed = parseExifTiff(app1.value);
                expect(reparsed.ok).toBe(true);
                if (reparsed.ok) {
                  expect(reparsed.value.orientation).toBe(1);
                  expect(reparsed.value.pixelXDimension).toBe(w);
                  expect(reparsed.value.pixelYDimension).toBe(h);
                  expect(reparsed.value.xResolution).toBe(72);
                  expect(reparsed.value.yResolution).toBe(72);
                  expect(reparsed.value.resolutionUnit).toBe(2);
                  expect(reparsed.value.colorSpace).toBe("sRGB");
                  expect(reparsed.value.hasSensitiveFields).toBe(false);
                  const byKey = new Map(reparsed.value.fields.map((f) => [f.key, f]));
                  if (ascii.length > 0) {
                    expect(byKey.get("EXIF:Make")?.rawValue).toBe(ascii);
                    expect(byKey.get("EXIF:Software")?.rawValue).toBe(ascii);
                  } else {
                    expect(byKey.has("EXIF:Make")).toBe(false);
                    expect(byKey.has("EXIF:Software")).toBe(false);
                  }
                }
              }
            }
            return;
          }

          let mutated: Uint8Array;
          if (mode === "flip") {
            mutated = base.slice();
            const idx = posSeed % mutated.length;
            mutated[idx] = (mutated[idx]! ^ (byteVal | 1)) & 0xff;
          } else if (mode === "truncate") {
            mutated = base.subarray(0, posSeed % base.length);
          } else {
            const at = posSeed % base.length;
            mutated = cat(base.subarray(0, at), extra, base.subarray(at));
          }

          const res = parseExifTiff(mutated);
          assertWellFormedResult(res);
        },
      ),
      { seed: 20262002, numRuns: 400 },
    );
  });

  it("PNG metadata parser never throws and never inflates zTXt/compressed-iTXt (800 runs)", () => {
    const tiffRes = buildExifTiff({ make: "Nikon" }, { outputWidth: 16, outputHeight: 16 });
    const chunksRes = buildPngAncillaryChunks({
      srgbIntent: 0,
      gamma: SRGB_GAMMA_INT,
      dpi: 96,
      exifTiffBytes: tiffRes.ok ? tiffRes.value : undefined,
      textEntries: [
        { keyword: "Software", value: "GIMP" },
        { keyword: "Description", value: "UTF8 🌿" },
      ],
    });
    expect(chunksRes.ok).toBe(true);
    const serialized = (chunksRes.ok ? chunksRes.value : []).map((c) => {
      const s = serializePngChunk(c);
      return s.ok ? s.value : new Uint8Array();
    });
    const basePng = makePng(16, 16, 8, 2, { before: serialized });

    fc.assert(
      fc.property(
        fc.constantFrom("random", "flip", "truncate", "ztxt-bomb", "compressed-itxt", "uncompressed-itxt"),
        fc.uint8Array({ minLength: 0, maxLength: 384 }),
        fc.integer({ min: 0, max: 10_000 }),
        fc.integer({ min: 1, max: 255 }),
        (mode, randomBytes, posSeed, mask) => {
          let input: Uint8Array;
          if (mode === "random") {
            input = randomBytes;
          } else if (mode === "flip") {
            input = basePng.slice();
            const idx = posSeed % input.length;
            input[idx] = (input[idx]! ^ mask) & 0xff;
          } else if (mode === "truncate") {
            input = basePng.subarray(0, posSeed % basePng.length);
          } else if (mode === "ztxt-bomb") {
            const zPayload = cat(Uint8Array.from([0x6b, 0x65, 0x79, 0x00, 0x00]), randomBytes);
            input = makePng(4, 4, 8, 2, { before: [chunk("zTXt", zPayload)] });
          } else if (mode === "compressed-itxt") {
            const iPayload = cat(
              Uint8Array.from([0x6b, 0x65, 0x79, 0x00, mask, 0x00, 0x00, 0x00]),
              randomBytes,
            );
            input = makePng(4, 4, 8, 2, { before: [chunk("iTXt", iPayload)] });
          } else {
            const iPayload = cat(
              Uint8Array.from([0x6b, 0x65, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00]),
              randomBytes,
            );
            input = makePng(4, 4, 8, 2, { before: [chunk("iTXt", iPayload)] });
          }

          const res = extractPngMetadataFields(input);
          assertWellFormedResult(res);
          if (res.ok && (mode === "ztxt-bomb" || mode === "compressed-itxt")) {
            expect(res.value.hasCompressedText).toBe(true);
            expect(res.value.hasSensitiveFields).toBe(true);
          }
        },
      ),
      { seed: 20262003, numRuns: 800 },
    );
  });

  it("custom field validator & export planner enforce anti-fabrication and never leak sensitive fields (700 runs)", () => {
    const sensitiveSource: readonly MetadataField[] = [
      { key: "EXIF:GPSInfo", category: "location-sensitive", sensitive: true, value: "GPS present", container: "exif" },
      { key: "EXIF:BodySerialNumber", category: "identifier-sensitive", sensitive: true, value: "SN999", container: "exif" },
      { key: "EXIF:MakerNote", category: "identifier-sensitive", sensitive: true, value: "MakerNote", container: "exif" },
      { key: "EXIF:Thumbnail", category: "identifier-sensitive", sensitive: true, value: "IFD1", container: "exif" },
      { key: "EXIF:Make", category: "camera", sensitive: false, value: "Canon", rawValue: "Canon", container: "exif" },
      { key: "PNG:tEXt:parameters", category: "ai-workflow", sensitive: false, value: "steps: 25", rawValue: "steps: 25", container: "png-text" },
    ];

    const forbiddenTemplates = [
      "C2PA",
      "JUMBF",
      "GPSLatitude",
      "BodySerialNumber",
      "LensSerialNumber",
      "ImageUniqueID",
      "CameraOwnerName",
      "MakerNote",
      "ContentCredentials",
      "HardwareAttestation",
      "DigitalSignature",
      "Provenance",
      "__proto__",
      "constructor",
    ];

    fc.assert(
      fc.property(
        fc.string({ minLength: 0, maxLength: 100 }),
        fc.string({ minLength: 0, maxLength: 1200 }),
        fc.constantFrom<MetadataHandlingMode>(
          "strip-all",
          "preserve-safe",
          "preserve-genuine-raw",
          "profile-and-user",
        ),
        fc.constantFrom<MetadataCarrierFormat>("png", "jpeg", "bmp"),
        fc.integer({ min: 0, max: METADATA_PROFILES.length - 1 }),
        fc.integer({ min: 0, max: forbiddenTemplates.length - 1 }),
        fc.constantFrom("", "-", "_", ".", "EXIF:", "PNG:tEXt:"),
        (rawKey, rawValue, mode, targetFormat, profileIdx, forbIdx, sep) => {
          // 1. Arbitrary key/value validation must never throw
          const valRes = validateCustomMetadataEntry({ key: rawKey, value: rawValue });
          assertWellFormedResult(valRes);
          if (valRes.ok) {
            expect(isForbiddenFabricationKey(valRes.value.key)).toBe(false);
          }

          // 2. Mutated forbidden fabrication key MUST ALWAYS be rejected
          const baseForb = forbiddenTemplates[forbIdx]!;
          const mutatedForb =
            sep === "EXIF:" || sep === "PNG:tEXt:"
              ? `${sep}${baseForb}`
              : baseForb.split("").join(sep);
          expect(isForbiddenFabricationKey(mutatedForb)).toBe(true);
          const forbRes = validateCustomMetadataFields([{ key: mutatedForb, value: "fake" }]);
          expect(forbRes.ok).toBe(false);
          if (!forbRes.ok) {
            expect(forbRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
          }

          // 3. Planner across all 4 modes & 3 formats never leaks sensitive fields
          const profile = METADATA_PROFILES[profileIdx]!;
          const planRes = planMetadataExport(sensitiveSource, {
            mode,
            profileId: profile.id,
            targetFormat,
            outputWidth: 640,
            outputHeight: 480,
            userFields: valRes.ok ? [valRes.value] : undefined,
          });
          assertWellFormedResult(planRes);
          if (planRes.ok) {
            expect(planRes.value.outputFields.some((f) => f.sensitive)).toBe(false);
            if (targetFormat === "bmp") {
              expect(planRes.value.exifTiffBytes).toBeUndefined();
              expect(planRes.value.pngAncillaryChunks).toBeUndefined();
            }
            for (const d of planRes.value.diff) {
              if (d.sourceValue !== undefined) {
                expect([...d.sourceValue].length).toBeLessThanOrEqual(256);
              }
              if (d.outputValue !== undefined) {
                expect([...d.outputValue].length).toBeLessThanOrEqual(256);
              }
            }
          }

          // 4. Preview sanitizer always returns <= 256 code points
          expect([...sanitizeMetadataPreview(rawValue)].length).toBeLessThanOrEqual(256);
        },
      ),
      { seed: 20262004, numRuns: 700 },
    );
  });

  it("profile filename generator always returns flat sanitized basenames <= 200 UTF-8 bytes with valid extensions (600 runs)", () => {
    const encoder = new TextEncoder();

    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: METADATA_PROFILES.length - 1 }),
        fc.constantFrom<MetadataCarrierFormat>("png", "jpeg", "bmp"),
        fc.option(
          fc.oneof(
            fc.string({ minLength: 0, maxLength: 300 }),
            fc.constantFrom(
              "../../etc/passwd",
              "..\\..\\Windows\\System32\\cmd.exe",
              "CON",
              "NUL.png",
              "COM1.jpg",
              "LPT9",
              "...",
              "a\u202Eb.png",
              "bad\x00name\x1f.bmp",
              "🔥".repeat(80),
              "\uD800\uDFFF",
            ),
          ),
          { nil: undefined },
        ),
        fc.integer({ min: -1_000_000, max: 1_000_000 }),
        fc.integer({ min: 0, max: 4_102_444_800_000 }),
        (profileIdx, format, customFilename, seq, ts) => {
          const profile = METADATA_PROFILES[profileIdx]!;
          const out = generateProfileFilename(profile, format, customFilename, {
            sequenceNumber: seq,
            date: new Date(ts),
          });

          expect(out.length).toBeGreaterThan(0);
          expect(out).not.toBe(".");
          expect(out).not.toBe("..");
          expect(FORBIDDEN_FILENAME_CHAR_RE.test(out)).toBe(false);
          expect(WINDOWS_RESERVED_RE.test(out)).toBe(false);
          expect(encoder.encode(out).byteLength).toBeLessThanOrEqual(200);

          const lower = out.toLowerCase();
          if (format === "png") {
            expect(lower.endsWith(".png")).toBe(true);
          } else if (format === "bmp") {
            expect(lower.endsWith(".bmp")).toBe(true);
          } else {
            expect(lower.endsWith(".jpg") || lower.endsWith(".jpeg")).toBe(true);
          }
        },
      ),
      { seed: 20262005, numRuns: 600 },
    );
  });

  it("key-guard blocks Unicode combining diacritics, zero-width chars, C2PA/JUMBF, and smuggled XMP/C2PA values (800 runs)", () => {
    const disguisedRoots = ["C2PA", "JUMBF", "GPSLatitude", "BodySerialNumber", "MakerNote", "DigitalSignature", "CameraOwnerName"];
    const spoofChars = ["\u0301", "\u200b", "\u200d", "\ufeff", "-", "_", ".", ":"];
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: disguisedRoots.length - 1 }),
        fc.integer({ min: 0, max: spoofChars.length - 1 }),
        fc.integer({ min: 1, max: 6 }),
        fc.constantFrom(
          "<?xpacket begin='\ufeff'?>",
          "<x:xmpmeta xmlns:x='adobe:ns:meta/'>",
          "urn:c2pa:manifest:sha256",
          "xmlns:c2pa='http://c2pa.org/'",
          "c2pa.assertions.actions",
          "harmless image description",
        ),
        (rootIdx, chIdx, splitPos, val) => {
          const root = disguisedRoots[rootIdx]!;
          const ch = spoofChars[chIdx]!;
          const at = Math.max(1, Math.min(root.length - 1, splitPos));
          const obfuscated = `${root.slice(0, at)}${ch}${root.slice(at)}`;
          expect(isForbiddenFabricationKey(obfuscated)).toBe(true);
          const customRes = validateCustomMetadataFields([{ key: obfuscated, value: "safe" }]);
          expect(customRes.ok).toBe(false);

          const hasBadVal = val !== "harmless image description";
          expect(containsForbiddenMetadataValue(val)).toBe(hasBadVal);
          const valRes = validateCustomMetadataEntry({ key: "Description", value: val });
          expect(valRes.ok).toBe(!hasBadVal);
        },
      ),
      { seed: 20262006, numRuns: 800 },
    );
  });

  it("planMetadataExport enforces ResolutionUnit 1/2/3, preservedOrientation bounds, EXIF:DateTime confirmation, and pHYs metrics (800 runs)", () => {
    fc.assert(
      fc.property(
        fc.constantFrom<MetadataHandlingMode>("strip-all", "preserve-safe", "preserve-genuine-raw", "profile-and-user"),
        fc.constantFrom<MetadataCarrierFormat>("png", "jpeg", "bmp"),
        fc.constantFrom(undefined, 0, 1, 2, 3, 6, 8, 9, Number.NaN),
        fc.constantFrom(undefined, 72, 96, 300),
        fc.boolean(),
        (mode, targetFormat, preservedOrientation, dpi, confirmDateTime) => {
          const srcFields: MetadataField[] = [
            { key: "EXIF:Make", category: "camera", sensitive: false, value: "Nikon", rawValue: "Nikon", container: "exif" },
            { key: "EXIF:DateTime", category: "identifier-sensitive", sensitive: true, value: "2026:01:02 03:04:05", rawValue: "2026:01:02 03:04:05", container: "exif" },
            { key: "EXIF:ResolutionUnit", category: "dimensions", sensitive: false, value: "3", rawValue: "3", container: "exif" },
            { key: "EXIF:XResolution", category: "dimensions", sensitive: false, value: "118", rawValue: "118", container: "exif" },
            { key: "EXIF:YResolution", category: "dimensions", sensitive: false, value: "118", rawValue: "118", container: "exif" },
            { key: "PNG:iTXt:Description", category: "descriptive", sensitive: false, value: "café", rawValue: "café", container: "png-itxt" },
          ];
          const res = planMetadataExport(srcFields, {
            mode,
            profileId: mode === "profile-and-user" ? "cam-nikon" : undefined,
            targetFormat,
            outputWidth: 320,
            outputHeight: 240,
            dpi,
            preservedOrientation,
            allowConfirmedSensitiveKeys: confirmDateTime ? ["EXIF:DateTime"] : undefined,
          });
          assertWellFormedResult(res);
          const validOri =
            preservedOrientation === undefined ||
            (Number.isInteger(preservedOrientation) && preservedOrientation >= 1 && preservedOrientation <= 8);
          expect(res.ok).toBe(validOri);
          if (res.ok) {
            const keptDate = res.value.outputFields.some((f) => f.key === "EXIF:DateTime");
            const shouldKeepDate = mode === "preserve-genuine-raw" && confirmDateTime && targetFormat !== "bmp";
            expect(keptDate).toBe(shouldKeepDate);
            if (targetFormat === "png" && res.value.pngAncillaryChunks) {
              for (const ch of res.value.pngAncillaryChunks) {
                expect(ch.type.length).toBe(4);
              }
            }
          }
        },
      ),
      { seed: 20262007, numRuns: 800 },
    );
  });

  it("PBT: invisible-Unicode XMP/RDF/C2PA evasion and preserved-source smuggling never survive validation or scrubbing (400 runs)", () => {
    const basePatterns = [
      "<?xpacket begin=''?>",
      "<rdf:RDF>",
      'xmlns:rdf="x"',
      'xmlns:dc="x"',
      'xmlns:xmpMM="x"',
      'xmlns:iptcCore="x"',
      "ns.adobe.com/xap/1.0/",
      "adobe:ns:meta/",
      "c2pa.manifest",
      "c2pa.assertions",
      '"claim_generator":"fake"',
    ];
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
      "\u{e0020}",
    ];
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: basePatterns.length - 1 }),
        fc.integer({ min: 0, max: invisibleChars.length - 1 }),
        fc.integer({ min: 1, max: 12 }),
        fc.constantFrom<MetadataHandlingMode>("preserve-safe", "preserve-genuine-raw"),
        fc.constantFrom<MetadataCarrierFormat>("png", "jpeg", "bmp"),
        fc.constantFrom<"exif" | "png-text" | "png-itxt">("exif", "png-text", "png-itxt"),
        (patIdx, invIdx, splitOffset, mode, targetFormat, container) => {
          const base = basePatterns[patIdx]!;
          const inv = invisibleChars[invIdx]!;
          const at = Math.max(1, Math.min(base.length - 1, splitOffset));
          const evaded = `${base.slice(0, at)}${inv}${base.slice(at)}`;

          // 1. Value filter and custom entry validator must ALWAYS reject
          expect(containsForbiddenMetadataValue(evaded)).toBe(true);
          const customRes = validateCustomMetadataEntry({ key: "Description", value: evaded });
          expect(customRes.ok).toBe(false);
          if (!customRes.ok) {
            expect(customRes.error.reason).toBe("FORBIDDEN_FABRICATION_FIELD");
          }

          // 2. Preserved source EXIF/PNG text field smuggling must be stripped as status: "removed"
          const key =
            container === "exif"
              ? "EXIF:ImageDescription"
              : container === "png-text"
                ? "PNG:tEXt:Description"
                : "PNG:iTXt:Comment";
          const plan = planMetadataExport(
            [
              {
                key,
                category: "descriptive",
                sensitive: false,
                value: sanitizeMetadataPreview(evaded),
                rawValue: evaded,
                container,
              },
            ],
            {
              mode,
              targetFormat,
              outputWidth: 64,
              outputHeight: 64,
            },
          );
          expect(plan.ok).toBe(true);
          if (plan.ok) {
            expect(plan.value.diff.find((d) => d.key === key)?.status).toBe("removed");
            expect(plan.value.outputFields.some((f) => f.key === key)).toBe(false);
            expect(plan.value.exifTiffBytes).toBeUndefined();
            expect(plan.value.exifApp1Bytes).toBeUndefined();
            if (targetFormat === "png") {
              expect(plan.value.pngAncillaryChunks).toEqual([]);
            }
          }
        },
      ),
      { seed: 20262008, numRuns: 400 },
    );
  });

  it("PBT: planMetadataExport diff & outputFields match emitted EXIF, PNG ancillary chunks, and BMP density 1-to-1 (400 runs)", () => {
    const candidateSourceFields: readonly MetadataField[] = [
      { key: "EXIF:Make", category: "camera", sensitive: false, value: "Canon", rawValue: "Canon", container: "exif" },
      { key: "EXIF:Software", category: "software", sensitive: false, value: "GIMP", rawValue: "GIMP", container: "exif" },
      { key: "EXIF:ColorSpace", category: "color", sensitive: false, value: "sRGB", rawValue: "sRGB", container: "exif" },
      { key: "EXIF:ColorSpace", category: "color", sensitive: false, value: "Uncalibrated", rawValue: "Uncalibrated", container: "exif" },
      { key: "PNG:sRGB", category: "color", sensitive: false, value: "sRGB (Perceptual)", rawValue: "0", container: "png-srgb" },
      { key: "PNG:gAMA", category: "color", sensitive: false, value: "0.45455 (45455)", rawValue: "45455", container: "png-gama" },
      { key: "PNG:pHYs", category: "dimensions", sensitive: false, value: "11811x11811 px/m (300x300 DPI)", rawValue: "300", container: "png-phys" },
      { key: "EXIF:ResolutionUnit", category: "dimensions", sensitive: false, value: "2", rawValue: "2", container: "exif" },
      { key: "EXIF:XResolution", category: "dimensions", sensitive: false, value: "144", rawValue: "144", container: "exif" },
      { key: "EXIF:YResolution", category: "dimensions", sensitive: false, value: "144", rawValue: "144", container: "exif" },
      { key: "EXIF:Orientation", category: "dimensions", sensitive: false, value: "6", rawValue: "6", container: "exif" },
      { key: "PNG:tEXt:Software", category: "software", sensitive: false, value: "Krita", rawValue: "Krita", container: "png-text" },
      { key: "PNG:iTXt:Description", category: "descriptive", sensitive: false, value: "UTF8 🌿", rawValue: "UTF8 🌿", container: "png-itxt" },
      { key: "EXIF:GPSInfo", category: "location-sensitive", sensitive: true, value: "GPS present", container: "exif" },
    ];

    fc.assert(
      fc.property(
        fc.subarray([...candidateSourceFields]),
        fc.constantFrom<MetadataHandlingMode>(
          "strip-all",
          "preserve-safe",
          "preserve-genuine-raw",
          "profile-and-user",
        ),
        fc.constantFrom<MetadataCarrierFormat>("png", "jpeg", "bmp"),
        fc.constantFrom(undefined, 72, 150, 300),
        fc.constantFrom(undefined, 1, 6),
        fc.integer({ min: 0, max: METADATA_PROFILES.length - 1 }),
        (sourceSubset, mode, targetFormat, dpi, preservedOrientation, profileIdx) => {
          const profile = METADATA_PROFILES[profileIdx]!;
          const planRes = planMetadataExport(sourceSubset, {
            mode,
            profileId: mode === "profile-and-user" ? profile.id : undefined,
            targetFormat,
            outputWidth: 128,
            outputHeight: 96,
            dpi,
            preservedOrientation,
          });
          expect(planRes.ok).toBe(true);
          if (!planRes.ok) return;

          const plan = planRes.value;
          // 1. Zero duplicate keys in outputFields
          const outKeys = plan.outputFields.map((f) => f.key);
          expect(new Set(outKeys).size).toBe(outKeys.length);

          // 2. Binary-vs-outputFields exact key set parity per target format
          if (targetFormat === "bmp") {
            expect(plan.exifTiffBytes).toBeUndefined();
            expect(plan.exifApp1Bytes).toBeUndefined();
            expect(plan.pngAncillaryChunks).toBeUndefined();
            const hasDensityOut = outKeys.includes("BMP:Density");
            expect(hasDensityOut).toBe(plan.pixelsPerMeterX !== undefined);
          } else if (targetFormat === "jpeg") {
            expect(plan.pngAncillaryChunks).toBeUndefined();
            expect(plan.exifApp1Bytes !== undefined).toBe(plan.exifTiffBytes !== undefined);
            if (plan.exifApp1Bytes === undefined) {
              expect(outKeys).toEqual([]);
            } else {
              const parsed = parseExifTiff(plan.exifApp1Bytes);
              expect(parsed.ok).toBe(true);
              if (parsed.ok) {
                const emittedKeys = parsed.value.fields.map((f) => f.key).sort();
                expect([...outKeys].sort()).toEqual(emittedKeys);
                if (dpi !== undefined && mode !== "strip-all") {
                  expect(parsed.value.xResolution).toBe(dpi);
                  expect(parsed.value.yResolution).toBe(dpi);
                  expect(parsed.value.resolutionUnit).toBe(2);
                }
              }
            }
          } else {
            // PNG: re-serialize emitted ancillary chunks into a real PNG and re-extract
            const serialized = (plan.pngAncillaryChunks ?? []).map((c) => {
              const s = serializePngChunk(c);
              expect(s.ok).toBe(true);
              return s.ok ? s.value : new Uint8Array();
            });
            const png = makePng(128, 96, 8, 2, { before: serialized });
            const reparsed = extractPngMetadataFields(png);
            expect(reparsed.ok).toBe(true);
            if (reparsed.ok) {
              const emittedKeys = reparsed.value.fields.map((f) => f.key).sort();
              expect([...outKeys].sort()).toEqual(emittedKeys);
              if (dpi !== undefined && mode !== "strip-all") {
                expect(reparsed.value.phys?.dpiX).toBe(dpi);
                expect(reparsed.value.phys?.dpiY).toBe(dpi);
              }
            }
          }
        },
      ),
      { seed: 20262009, numRuns: 400 },
    );
  });
});
