/**
 * Safe-default metadata scrubber, anti-fabrication guard, format validator,
 * and field-level MetadataDiffEntry[] export planner.
 *
 * Pure domain module: zero DOM, zero storage, zero network, zero pako.
 */

import {
  APP_PNG_LIMITS,
  encodeUtf8Strict,
  err,
  hasLoneSurrogate,
  ok,
  type Result,
} from "../shared/index.js";
import {
  MAX_EXIF_ASCII_TEXT_BYTES,
  buildExifTiff,
  sanitizeMetadataPreview,
  wrapExifApp1,
  type ExifWriteFields,
} from "./exif.js";
import {
  MAX_PNG_ANCILLARY_EMIT_CHUNKS,
  MAX_PNG_TEXT_CHUNK_BYTES,
  SRGB_GAMMA_INT,
  buildPngAncillaryChunks,
  dpiToPixelsPerMeter,
  isValidPngLatin1Text,
  isValidPngTextKeyword,
  isValidPngUtf8Text,
  type PngTextEntry,
} from "./png-meta.js";
import {
  NON_FABRICATION_NOTICE,
  getCompatibilityProfile,
  isProfileId,
} from "./profiles.js";
import type {
  MetadataCarrierFormat,
  MetadataCategory,
  MetadataDiffEntry,
  MetadataField,
  MetadataHandlingMode,
  MetadataPlanOptions,
  PlannedMetadataExport,
  RawPngAncillaryChunk,
  UserMetadataEntry,
} from "./types.js";

export const MAX_CUSTOM_METADATA_FIELDS = 16;
export const MAX_CUSTOM_FIELD_VALUE_BYTES = 1_024;

const VALID_MODES = new Set<MetadataHandlingMode>([
  "strip-all",
  "preserve-safe",
  "preserve-genuine-raw",
  "profile-and-user",
]);

const VALID_FORMATS = new Set<MetadataCarrierFormat>(["png", "jpeg", "bmp"]);

const PRINTABLE_ASCII_RE = /^[\x20-\x7e]*$/;
const FORBIDDEN_USER_TEXT_CONTROL_RE =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;

const PROTOTYPE_POLLUTION_KEYS = new Set<string>([
  "__proto__",
  "proto",
  "constructor",
  "prototype",
  "tostring",
  "valueof",
  "hasownproperty",
]);

const FORBIDDEN_EXACT_COMPACT_KEYS = new Set<string>([
  "cai",
  "gps",
  "xmp",
  "iptc",
  "c2pa",
  "jumbf",
  "ifd1",
  "imei",
  "uuid",
  "guid",
  "owner",
  "serial",
  "location",
  "geotag",
  "notary",
]);

const FORBIDDEN_SUBSTRING_COMPACT_PATTERNS: readonly string[] = [
  "c2pa",
  "jumbf",
  "contentcredential",
  "contentauthenticity",
  "synthid",
  "watermark",
  "provenance",
  "attestation",
  "notary",
  "digitalsignature",
  "cryptographicsignature",
  "signature",
  "x509",
  "certificate",
  "caimanifest",
  "caicredential",
  "gps",
  "latitude",
  "longitude",
  "altitude",
  "geolocation",
  "geotag",
  "location",
  "coordinates",
  "serial",
  "serialnumber",
  "bodyserial",
  "lensserial",
  "cameraserial",
  "deviceserial",
  "imei",
  "uuid",
  "guid",
  "imageuniqueid",
  "uniqueid",
  "documentid",
  "instanceid",
  "owner",
  "cameraowner",
  "ownername",
  "deviceid",
  "hardwareid",
  "macaddress",
  "makernote",
  "thumbnail",
  "ifd1",
  "rawprofiletype",
  "datetimeoriginal",
  "datetimedigitized",
  "author",
  "artist",
  "copyright",
  "xmp",
  "iptc",
];

const SAFE_PRESERVE_EXIF_KEYS = new Set<string>([
  "EXIF:Make",
  "EXIF:Model",
  "EXIF:Software",
  "EXIF:ColorSpace",
  "EXIF:XResolution",
  "EXIF:YResolution",
  "EXIF:ResolutionUnit",
  "EXIF:Orientation",
  "EXIF:PixelXDimension",
  "EXIF:PixelYDimension",
  "EXIF:ImageDescription",
]);

const SAFE_PRESERVE_PNG_CONTAINER_KEYS = new Set<string>(["PNG:pHYs", "PNG:sRGB", "PNG:gAMA"]);

const SAFE_PRESERVE_PNG_TEXT_BARE_KEYS = new Set<string>([
  "software",
  "description",
  "title",
  "comment",
  "disclaimer",
  "warning",
  "source",
  "parameters",
  "prompt",
  "workflow",
  "negative_prompt",
  "seed",
  "steps",
  "model",
]);

const AI_BARE_KEYS = new Set<string>([
  "parameters",
  "prompt",
  "workflow",
  "negative_prompt",
  "seed",
  "steps",
  "model",
  "sampler",
  "cfg",
]);

const CONFIRMED_EMITTABLE_SENSITIVE_EXIF_KEYS = new Set<string>(["EXIF:Artist", "EXIF:Copyright"]);

const COMPAT_FOLD_MAP: Readonly<Record<string, string>> = Object.freeze({
  ß: "ss",
  æ: "ae",
  œ: "oe",
  ø: "o",
  đ: "d",
  ð: "d",
  ł: "l",
  þ: "th",
  "⁰": "0",
  "¹": "1",
  "²": "2",
  "³": "3",
  "⁴": "4",
  "⁵": "5",
  "⁶": "6",
  "⁷": "7",
  "⁸": "8",
  "⁹": "9",
});

function stripKnownPrefix(rawKey: string): string {
  return rawKey
    .trim()
    .replace(/^(?:EXIF|PNG:tEXt|PNG:iTXt|PNG:zTXt|PNG):/i, "")
    .trim();
}

function compactKey(rawKey: string): string {
  const folded = rawKey
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[ßæœøđðłþ⁰¹²³⁴⁵⁶⁷⁸⁹]/g, (ch) => COMPAT_FOLD_MAP[ch] ?? ch);
  return folded.replace(/[^a-z0-9]/g, "");
}

/**
 * Anti-fabrication guard: returns true if a user-supplied metadata key attempts
 * to fabricate provenance/C2PA/JUMBF/signatures/attestations, GPS coordinates,
 * hardware serial numbers, unique capture IDs, owner/author/artist/copyright names,
 * MakerNotes, thumbnails, XMP/IPTC packets, or prototype-pollution keys.
 */
export function isForbiddenFabricationKey(key: string): boolean {
  if (typeof key !== "string" || key.trim().length === 0) return true;
  const trimmed = key.trim();
  const lowerTrimmed = trimmed.toLowerCase();

  if (PROTOTYPE_POLLUTION_KEYS.has(lowerTrimmed)) return true;

  if (/^(?:c2pa|jumbf|gps|xmp|iptc|cai):/i.test(trimmed)) {
    return true;
  }

  const fullCompact = compactKey(trimmed);
  const bareCompact = compactKey(stripKnownPrefix(trimmed));
  if (fullCompact.length === 0 || bareCompact.length === 0) return true;

  if (/^cai/i.test(fullCompact) || /^cai/i.test(bareCompact)) {
    return true;
  }

  if (
    PROTOTYPE_POLLUTION_KEYS.has(bareCompact) ||
    FORBIDDEN_EXACT_COMPACT_KEYS.has(fullCompact) ||
    FORBIDDEN_EXACT_COMPACT_KEYS.has(bareCompact)
  ) {
    return true;
  }

  for (const pattern of FORBIDDEN_SUBSTRING_COMPACT_PATTERNS) {
    if (fullCompact.includes(pattern) || bareCompact.includes(pattern)) {
      return true;
    }
  }
  return false;
}

/**
 * Validate a single user-supplied metadata key/value entry against length bounds,
 * strict 7-bit printable ASCII keyword rules, and the strict anti-fabrication policy.
 */
export function validateCustomMetadataEntry(
  entry: UserMetadataEntry,
): Result<UserMetadataEntry> {
  if (!entry || typeof entry !== "object") {
    return err("MALFORMED_PAYLOAD", "INVALID_METADATA_ENTRY", "Metadata entry must be an object.");
  }
  if (typeof entry.key !== "string" || typeof entry.value !== "string") {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_METADATA_ENTRY",
      "Metadata key and value must be strings.",
    );
  }
  if (hasLoneSurrogate(entry.key) || hasLoneSurrogate(entry.value)) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_METADATA_UNICODE",
      "Metadata entry must not contain lone UTF-16 surrogates.",
    );
  }

  const trimmedKey = entry.key.trim();
  if (trimmedKey.length === 0) {
    return err("MALFORMED_PAYLOAD", "EMPTY_METADATA_KEY", "Metadata key cannot be empty.");
  }
  if (isForbiddenFabricationKey(trimmedKey)) {
    return err(
      "MALFORMED_PAYLOAD",
      "FORBIDDEN_FABRICATION_FIELD",
      "Fabricating provenance, C2PA, signatures, GPS, serial numbers, unique IDs, owner names, or MakerNotes is strictly forbidden.",
    );
  }

  const bareKey = stripKnownPrefix(trimmedKey);
  if (
    !isValidPngTextKeyword(bareKey) ||
    !PRINTABLE_ASCII_RE.test(bareKey) ||
    !PRINTABLE_ASCII_RE.test(trimmedKey)
  ) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_METADATA_KEY",
      "Metadata key must be 1..79 printable 7-bit ASCII characters without control chars or double spaces.",
    );
  }

  if (FORBIDDEN_USER_TEXT_CONTROL_RE.test(entry.value)) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_METADATA_VALUE",
      "Metadata value contains forbidden control or BiDi override characters.",
    );
  }
  const encodedVal = encodeUtf8Strict(entry.value);
  if (encodedVal === null) {
    return err("MALFORMED_PAYLOAD", "INVALID_METADATA_VALUE", "Metadata value is not valid UTF-8.");
  }
  if (encodedVal.byteLength > MAX_CUSTOM_FIELD_VALUE_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "METADATA_VALUE_TOO_LARGE",
      "Custom metadata value exceeds 1,024-byte limit.",
    );
  }

  return ok({ key: bareKey, value: entry.value });
}

/**
 * Validate a list of user-supplied metadata entries (<= 16 fields, unique keys,
 * each <= 1,024 UTF-8 bytes, passing anti-fabrication checks).
 */
export function validateCustomMetadataFields(
  entries: readonly UserMetadataEntry[],
): Result<readonly UserMetadataEntry[]> {
  if (!Array.isArray(entries)) {
    return err("MALFORMED_PAYLOAD", "INVALID_METADATA_LIST", "userFields must be an array.");
  }
  if (entries.length > MAX_CUSTOM_METADATA_FIELDS) {
    return err(
      "RESOURCE_LIMIT",
      "TOO_MANY_CUSTOM_FIELDS",
      "Custom metadata is limited to at most 16 fields.",
    );
  }

  const validated: UserMetadataEntry[] = [];
  const seen = new Set<string>();
  for (const raw of entries) {
    const res = validateCustomMetadataEntry(raw);
    if (!res.ok) return res;
    const normKey = res.value.key.toLowerCase();
    if (seen.has(normKey)) {
      return err(
        "MALFORMED_PAYLOAD",
        "DUPLICATE_METADATA_KEY",
        "Duplicate custom metadata key is not allowed.",
      );
    }
    seen.add(normKey);
    validated.push(res.value);
  }
  return ok(validated);
}

function classifyUserKey(bareKey: string): MetadataCategory {
  const lower = bareKey.toLowerCase();
  if (lower === "make" || lower === "model") return "camera";
  if (lower === "software" || lower === "source") return "software";
  if (lower === "colorspace") return "color";
  if (AI_BARE_KEYS.has(lower)) return "ai-workflow";
  return "descriptive";
}

function parsePositiveDpiFromField(field: MetadataField): number | undefined {
  const raw = field.rawValue ?? field.value;
  const num = Number(raw);
  if (Number.isFinite(num) && num >= 1 && num <= 65_535) {
    return num;
  }
  const dpiMatch = /\((\d+(?:\.\d+)?)x\d+(?:\.\d+)?\s*DPI\)/i.exec(field.value);
  if (dpiMatch && dpiMatch[1]) {
    const parsed = Number(dpiMatch[1]);
    if (Number.isFinite(parsed) && parsed >= 1 && parsed <= 65_535) return parsed;
  }
  return undefined;
}

function isSafePreserveField(field: MetadataField): boolean {
  if (field.sensitive) return false;
  if (SAFE_PRESERVE_EXIF_KEYS.has(field.key)) return true;
  if (SAFE_PRESERVE_PNG_CONTAINER_KEYS.has(field.key)) return true;
  if (field.key.startsWith("PNG:tEXt:") || field.key.startsWith("PNG:iTXt:")) {
    const bare = stripKnownPrefix(field.key).toLowerCase();
    if (isForbiddenFabricationKey(bare)) return false;
    return SAFE_PRESERVE_PNG_TEXT_BARE_KEYS.has(bare);
  }
  return false;
}

type ExifTextSlot =
  | "imageDescription"
  | "make"
  | "model"
  | "software"
  | "dateTime"
  | "artist"
  | "copyright";

function mapBareKeyToExifSlot(bareKey: string): ExifTextSlot | undefined {
  const lower = bareKey.toLowerCase();
  if (lower === "imagedescription" || lower === "description") return "imageDescription";
  if (lower === "make") return "make";
  if (lower === "model") return "model";
  if (lower === "software") return "software";
  if (lower === "datetime") return "dateTime";
  if (lower === "artist") return "artist";
  if (lower === "copyright") return "copyright";
  return undefined;
}

function exifSlotToCanonicalKey(slot: ExifTextSlot): string {
  switch (slot) {
    case "imageDescription":
      return "EXIF:ImageDescription";
    case "make":
      return "EXIF:Make";
    case "model":
      return "EXIF:Model";
    case "software":
      return "EXIF:Software";
    case "dateTime":
      return "EXIF:DateTime";
    case "artist":
      return "EXIF:Artist";
    case "copyright":
      return "EXIF:Copyright";
  }
}

interface MutableExifFields {
  imageDescription?: string;
  make?: string;
  model?: string;
  software?: string;
  dateTime?: string;
  artist?: string;
  copyright?: string;
  xResolution?: number;
  yResolution?: number;
  resolutionUnit?: 1 | 2 | 3;
  colorSpace?: "sRGB" | "Uncalibrated";
}

function hasAnyExifField(e: MutableExifFields): boolean {
  return (
    e.imageDescription !== undefined ||
    e.make !== undefined ||
    e.model !== undefined ||
    e.software !== undefined ||
    e.dateTime !== undefined ||
    e.artist !== undefined ||
    e.copyright !== undefined ||
    e.xResolution !== undefined ||
    e.yResolution !== undefined ||
    e.colorSpace !== undefined
  );
}

function isExifAsciiSafe(text: string): boolean {
  return text.length > 0 && text.length <= MAX_EXIF_ASCII_TEXT_BYTES && PRINTABLE_ASCII_RE.test(text);
}

function computePngTextChunkByteLength(keyword: string, value: string): number | null {
  const keywordBytes = keyword.length; // validated 1-byte Latin-1 keyword
  if (isValidPngLatin1Text(value)) {
    return keywordBytes + 1 + value.length;
  }
  const utf8Val = encodeUtf8Strict(value);
  if (utf8Val === null) return null;
  return keywordBytes + 5 + utf8Val.byteLength;
}

/**
 * Plan metadata handling, scrubbing, format validation, diff reporting,
 * and concrete EXIF / PNG ancillary chunk emission for carrier export.
 *
 * Safe default mode is "strip-all". Anti-fabrication checks are always enforced.
 */
export function planMetadataExport(
  sourceFields: readonly MetadataField[],
  planOptions: MetadataPlanOptions,
): Result<PlannedMetadataExport> {
  if (!Array.isArray(sourceFields)) {
    return err("MALFORMED_PAYLOAD", "INVALID_SOURCE_FIELDS", "sourceFields must be an array.");
  }
  if (!planOptions || typeof planOptions !== "object") {
    return err("MALFORMED_PAYLOAD", "INVALID_PLAN_OPTIONS", "planOptions must be an object.");
  }

  const { mode, targetFormat, outputWidth, outputHeight } = planOptions;
  if (!VALID_MODES.has(mode)) {
    return err("MALFORMED_PAYLOAD", "INVALID_METADATA_MODE", "Unsupported metadata handling mode.");
  }
  if (!VALID_FORMATS.has(targetFormat)) {
    return err("UNSUPPORTED_FORMAT", "UNSUPPORTED_CARRIER_FORMAT", "Target carrier format must be png, jpeg, or bmp.");
  }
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
      "Output dimensions must be valid positive integers within carrier limits.",
    );
  }

  if (planOptions.dpi !== undefined) {
    if (!Number.isFinite(planOptions.dpi) || planOptions.dpi < 1 || planOptions.dpi > 65_535) {
      return err("MALFORMED_PAYLOAD", "INVALID_DPI", "DPI must be a finite number between 1 and 65535.");
    }
  }

  if (planOptions.profileId !== undefined && !isProfileId(planOptions.profileId)) {
    return err("MALFORMED_PAYLOAD", "UNKNOWN_PROFILE", "Unknown compatibility profile identifier.");
  }

  // Always enforce anti-fabrication validation on any supplied userFields
  let validatedUserFields: readonly UserMetadataEntry[] = [];
  if (planOptions.userFields !== undefined) {
    const valRes = validateCustomMetadataFields(planOptions.userFields);
    if (!valRes.ok) return valRes;
    validatedUserFields = valRes.value;
  }

  const profile =
    planOptions.profileId !== undefined ? getCompatibilityProfile(planOptions.profileId) : undefined;
  const disclosureNotice = profile?.nonFabricationDisclosure ?? NON_FABRICATION_NOTICE;

  const diff: MetadataDiffEntry[] = [];
  const outputFields: MetadataField[] = [];
  const warnings: string[] = [];

  // =========================================================================
  // Mode 1: "strip-all" (Safe Privacy Default)
  // =========================================================================
  if (mode === "strip-all") {
    for (const f of sourceFields) {
      diff.push({
        key: f.key,
        category: f.category,
        sensitive: f.sensitive,
        sourceValue: sanitizeMetadataPreview(f.value),
        status: "removed",
        reason: f.sensitive
          ? "Sensitive metadata stripped by safe default (strip-all)."
          : "Ancillary metadata stripped by strip-all mode.",
      });
    }
    if (validatedUserFields.length > 0) {
      warnings.push("Custom user fields are ignored while metadata mode is set to strip-all.");
    }
    return ok({
      mode,
      targetFormat,
      outputFields,
      diff,
      warnings,
      dpi: undefined,
      pixelsPerMeter: undefined,
      exifTiffBytes: undefined,
      exifApp1Bytes: undefined,
      pngAncillaryChunks: targetFormat === "png" ? [] : undefined,
      disclosureNotice,
    });
  }

  // =========================================================================
  // Shared state for modes that emit metadata
  // =========================================================================
  const exifDraft: MutableExifFields = {};
  const pngTextEntries: PngTextEntry[] = [];
  const pngTextIndexByLowerKey = new Map<string, number>();
  let includePngSrgb = false;
  let pngSrgbIntent: 0 | 1 | 2 | 3 = 0;
  let pngGamma: number | undefined;
  let effectiveDpi: number | undefined = planOptions.dpi;

  const upsertPngText = (keyword: string, value: string): void => {
    const lower = keyword.toLowerCase();
    const existingIdx = pngTextIndexByLowerKey.get(lower);
    if (existingIdx !== undefined) {
      pngTextEntries[existingIdx] = { keyword, value };
      return;
    }
    pngTextIndexByLowerKey.set(lower, pngTextEntries.length);
    pngTextEntries.push({ keyword, value });
  };

  // =========================================================================
  // Mode 2 & Mode 3: "preserve-safe" and "preserve-genuine-raw"
  // =========================================================================
  let emitExifForPreserve = false;
  if (mode === "preserve-safe" || mode === "preserve-genuine-raw") {
    const preservedPngTextMeta = new Map<
      string,
      { readonly diffIndices: number[]; readonly outputFieldIndices: number[] }
    >();
    if (mode === "preserve-genuine-raw") {
      warnings.push(
        "Preserve Genuine Raw retains non-sensitive source metadata and may reveal tool or workflow details. Sensitive fields remain stripped unless individually confirmed.",
      );
    }

    const confirmedSensitive = new Set<string>(
      (planOptions.allowConfirmedSensitiveKeys ?? []).map((k) => k.trim().toLowerCase()),
    );

    let preservedSourceOrientation: MetadataField | undefined;
    let preservedSourcePixelX: MetadataField | undefined;
    let preservedSourcePixelY: MetadataField | undefined;

    for (const f of sourceFields) {
      const srcPreview = sanitizeMetadataPreview(f.value);

      if (mode === "preserve-safe") {
        if (!isSafePreserveField(f)) {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            status: "removed",
            reason: f.sensitive
              ? "Sensitive metadata forcibly stripped in preserve-safe mode."
              : "Non-allowlisted source metadata stripped in preserve-safe mode.",
          });
          continue;
        }
      } else {
        // preserve-genuine-raw
        if (f.sensitive) {
          const isConfirmed = confirmedSensitive.has(f.key.toLowerCase());
          if (!isConfirmed) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: true,
              sourceValue: srcPreview,
              status: "removed",
              reason:
                "Sensitive source metadata (GPS, serials, MakerNote, owner, thumbnails, PII) stripped by default until explicitly confirmed.",
            });
            continue;
          }

          // Confirmed sensitive key: only allow safe re-serializable text fields (Artist, Copyright, Author)
          const isEmittableExif = CONFIRMED_EMITTABLE_SENSITIVE_EXIF_KEYS.has(f.key);
          const isEmittablePngText =
            (f.container === "png-text" || f.container === "png-itxt") &&
            f.rawValue !== undefined &&
            (f.key === "PNG:tEXt:Author" ||
              f.key === "PNG:tEXt:Copyright" ||
              f.key === "PNG:iTXt:Author" ||
              f.key === "PNG:iTXt:Copyright");

          if (!isEmittableExif && !isEmittablePngText) {
            warnings.push(
              `Sensitive binary/identifying field "${f.key}" is never re-emitted by GhostEnvelope's minimal canonical writer and remains stripped.`,
            );
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: true,
              sourceValue: srcPreview,
              status: "removed",
              reason:
                "Binary GPS/MakerNote/serial/thumbnail/compressed/XMP blocks are not re-emitted by the canonical writer.",
            });
            continue;
          }
          warnings.push(`Preserving user-confirmed sensitive field "${f.key}".`);
        } else if (f.container === "png-ztxt" || f.container === "png-ancillary") {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            status: "removed",
            reason: "Compressed or opaque ancillary PNG chunks are never re-emitted.",
          });
          continue;
        }
      }

      // Field survived privacy policy — now validate against targetFormat
      if (f.key === "EXIF:Orientation") {
        preservedSourceOrientation = f;
        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "BMP containers do not support EXIF orientation tags; pixels are normalized before embed.",
          });
        }
        continue;
      }

      if (f.key === "EXIF:PixelXDimension") {
        preservedSourcePixelX = f;
        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "BMP containers do not carry EXIF dimension tags.",
          });
        }
        continue;
      }

      if (f.key === "EXIF:PixelYDimension") {
        preservedSourcePixelY = f;
        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "BMP containers do not carry EXIF dimension tags.",
          });
        }
        continue;
      }

      // Density / DPI fields
      if (f.key === "PNG:pHYs" || f.key === "EXIF:XResolution" || f.key === "EXIF:YResolution") {
        const parsedDpi = parsePositiveDpiFromField(f);
        if (parsedDpi !== undefined && effectiveDpi === undefined) {
          effectiveDpi = parsedDpi;
        }
        if (f.key === "EXIF:XResolution" && parsedDpi !== undefined) {
          exifDraft.xResolution = effectiveDpi ?? parsedDpi;
          exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? 2;
        } else if (f.key === "EXIF:YResolution" && parsedDpi !== undefined) {
          exifDraft.yResolution = effectiveDpi ?? parsedDpi;
          exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? 2;
        }

        if (targetFormat === "bmp") {
          if (parsedDpi !== undefined) {
            const ppm = dpiToPixelsPerMeter(effectiveDpi ?? parsedDpi);
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: `${ppm} px/m (${Math.round(effectiveDpi ?? parsedDpi)} DPI)`,
              status: "preserved",
              reason: "Mapped to BMP DIB biXPelsPerMeter / biYPelsPerMeter header.",
            });
            outputFields.push({
              key: "BMP:Density",
              category: "dimensions",
              sensitive: false,
              value: `${ppm} px/m (${Math.round(effectiveDpi ?? parsedDpi)} DPI)`,
              container: "bmp-dib",
            });
          } else {
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              status: "unsupported-by-format",
              reason: "Non-metric aspect ratio cannot be converted to BMP pixels-per-meter.",
            });
          }
          continue;
        }

        if (targetFormat === "jpeg" && parsedDpi !== undefined) {
          exifDraft.xResolution = effectiveDpi ?? parsedDpi;
          exifDraft.yResolution = effectiveDpi ?? parsedDpi;
          exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? 2;
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: `${effectiveDpi ?? parsedDpi} DPI`,
            status: "preserved",
            reason: "Preserved in JPEG EXIF resolution and APP0 JFIF density.",
          });
          outputFields.push({
            key: f.key === "PNG:pHYs" ? "EXIF:XResolution" : f.key,
            category: "dimensions",
            sensitive: false,
            value: String(effectiveDpi ?? parsedDpi),
            container: "exif",
          });
          continue;
        }

        if (targetFormat === "png" && parsedDpi !== undefined) {
          const ppm = dpiToPixelsPerMeter(effectiveDpi ?? parsedDpi);
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: `${ppm}x${ppm} px/m (${Math.round(effectiveDpi ?? parsedDpi)} DPI)`,
            status: "preserved",
            reason: "Preserved in PNG pHYs chunk.",
          });
          outputFields.push({
            key: "PNG:pHYs",
            category: "dimensions",
            sensitive: false,
            value: `${ppm}x${ppm} px/m (${Math.round(effectiveDpi ?? parsedDpi)} DPI)`,
            container: "png-phys",
          });
          continue;
        }

        diff.push({
          key: f.key,
          category: "dimensions",
          sensitive: false,
          sourceValue: srcPreview,
          status: "removed",
          reason: "Invalid or zero resolution value skipped.",
        });
        continue;
      }

      if (f.key === "EXIF:ResolutionUnit") {
        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "BMP DIB density uses fixed meters; EXIF ResolutionUnit is excluded.",
          });
        } else {
          const unitNum = Number(f.rawValue ?? "2");
          if (unitNum === 1 || unitNum === 2 || unitNum === 3) {
            exifDraft.resolutionUnit = unitNum;
          }
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: srcPreview,
            status: "preserved",
            reason: "Preserved EXIF resolution unit.",
          });
          outputFields.push({ ...f, value: srcPreview });
        }
        continue;
      }

      // Color space / gamma
      if (f.key === "EXIF:ColorSpace" || f.key === "PNG:sRGB") {
        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "BMP containers do not support EXIF ColorSpace or PNG sRGB chunks.",
          });
          continue;
        }
        const isSrgb = srcPreview.toLowerCase().includes("srgb");
        if (targetFormat === "jpeg") {
          exifDraft.colorSpace = isSrgb ? "sRGB" : "Uncalibrated";
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: exifDraft.colorSpace,
            status: "preserved",
            reason: "Preserved in JPEG EXIF ColorSpace tag.",
          });
          outputFields.push({
            key: "EXIF:ColorSpace",
            category: "color",
            sensitive: false,
            value: exifDraft.colorSpace,
            container: "exif",
          });
        } else {
          if (isSrgb) {
            includePngSrgb = true;
            const intentNum = Number(f.rawValue ?? "0");
            if (intentNum === 0 || intentNum === 1 || intentNum === 2 || intentNum === 3) {
              pngSrgbIntent = intentNum;
            }
            if (pngGamma === undefined) pngGamma = SRGB_GAMMA_INT;
            if (f.key === "EXIF:ColorSpace") {
              exifDraft.colorSpace = "sRGB";
            }
            diff.push({
              key: f.key,
              category: "color",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: "sRGB",
              status: "preserved",
              reason: "Preserved in PNG sRGB color metadata.",
            });
            outputFields.push({
              key: "PNG:sRGB",
              category: "color",
              sensitive: false,
              value: "sRGB",
              container: "png-srgb",
            });
          } else {
            exifDraft.colorSpace = "Uncalibrated";
            diff.push({
              key: f.key,
              category: "color",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: "Uncalibrated",
              status: "preserved",
              reason: "Preserved in PNG eXIf ColorSpace tag (Uncalibrated; no sRGB chunk emitted).",
            });
            outputFields.push({
              key: "EXIF:ColorSpace",
              category: "color",
              sensitive: false,
              value: "Uncalibrated",
              container: "exif",
            });
          }
        }
        continue;
      }

      if (f.key === "PNG:gAMA") {
        if (targetFormat !== "png") {
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: `PNG gAMA chunk is not supported by ${targetFormat.toUpperCase()} containers.`,
          });
          continue;
        }
        const gNum = Number(f.rawValue ?? "");
        if (Number.isSafeInteger(gNum) && gNum >= 1 && gNum <= 0x7fffffff) {
          pngGamma = gNum;
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: srcPreview,
            status: "preserved",
            reason: "Preserved PNG gAMA chunk.",
          });
          outputFields.push({ ...f, value: srcPreview });
        } else {
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            status: "removed",
            reason: "Invalid PNG gAMA integer omitted.",
          });
        }
        continue;
      }

      // BMP rejects all remaining EXIF and text fields
      if (targetFormat === "bmp") {
        diff.push({
          key: f.key,
          category: f.category,
          sensitive: f.sensitive,
          sourceValue: srcPreview,
          status: "unsupported-by-format",
          reason: "BMP containers only support pixel-per-meter density; EXIF and text metadata are excluded.",
        });
        continue;
      }

      // EXIF text fields
      if (f.container === "exif") {
        const bare = stripKnownPrefix(f.key);
        const slot = mapBareKeyToExifSlot(bare);
        const rawText = f.rawValue ?? f.value;
        if (!slot || !isExifAsciiSafe(rawText)) {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "EXIF text tag is non-ASCII or unsupported for canonical re-emission.",
          });
          continue;
        }
        exifDraft[slot] = rawText;
        diff.push({
          key: f.key,
          category: f.category,
          sensitive: f.sensitive,
          sourceValue: srcPreview,
          outputValue: sanitizeMetadataPreview(rawText),
          status: "preserved",
          reason:
            targetFormat === "jpeg"
              ? "Preserved in canonical JPEG EXIF APP1 segment."
              : "Preserved in canonical PNG eXIf chunk.",
        });
        outputFields.push({
          key: f.key,
          category: f.category,
          sensitive: f.sensitive,
          value: sanitizeMetadataPreview(rawText),
          rawValue: rawText,
          container: "exif",
        });
        continue;
      }

      // PNG uncompressed text fields (tEXt / uncompressed iTXt)
      if (f.container === "png-text" || f.container === "png-itxt") {
        const bare = stripKnownPrefix(f.key);
        const rawText = f.rawValue;
        if (rawText === undefined) {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            status: "removed",
            reason: "Oversized or compressed PNG text chunk is never re-emitted.",
          });
          continue;
        }
        if (targetFormat === "png") {
          const normalizedText = rawText.replace(/\r\n?/g, "\n");
          if (!isValidPngTextKeyword(bare)) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: f.sensitive,
              sourceValue: srcPreview,
              status: "removed",
              reason: "PNG text keyword is invalid for canonical re-emission.",
            });
            continue;
          }
          if (!isValidPngUtf8Text(normalizedText)) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: f.sensitive,
              sourceValue: srcPreview,
              status: "removed",
              reason: "PNG text chunk contains forbidden control or BiDi characters and was stripped.",
            });
            continue;
          }
          const serializedLen = computePngTextChunkByteLength(bare, normalizedText);
          if (serializedLen === null || serializedLen > MAX_PNG_TEXT_CHUNK_BYTES) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: f.sensitive,
              sourceValue: srcPreview,
              status: "removed",
              reason: "PNG text chunk serialized byte length exceeds 4,096-byte safety limit.",
            });
            continue;
          }
          upsertPngText(bare, normalizedText);
          const lowerKey = bare.toLowerCase();
          let meta = preservedPngTextMeta.get(lowerKey);
          if (!meta) {
            meta = { diffIndices: [], outputFieldIndices: [] };
            preservedPngTextMeta.set(lowerKey, meta);
          }
          meta.diffIndices.push(diff.length);
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            outputValue: sanitizeMetadataPreview(normalizedText),
            status: "preserved",
            reason: "Preserved in uncompressed PNG text chunk.",
          });
          meta.outputFieldIndices.push(outputFields.length);
          outputFields.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            value: sanitizeMetadataPreview(normalizedText),
            rawValue: normalizedText,
            container: f.container,
          });
        } else {
          // targetFormat === "jpeg": map compatible text keys to EXIF if ASCII, else mark unsupported-by-format
          const slot = mapBareKeyToExifSlot(bare);
          if (slot && isExifAsciiSafe(rawText) && exifDraft[slot] === undefined) {
            exifDraft[slot] = rawText;
            const outKey = exifSlotToCanonicalKey(slot);
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: f.sensitive,
              sourceValue: srcPreview,
              outputValue: sanitizeMetadataPreview(rawText),
              status: "modified",
              reason: `Mapped PNG text field to JPEG ${outKey}.`,
            });
            outputFields.push({
              key: outKey,
              category: f.category,
              sensitive: f.sensitive,
              value: sanitizeMetadataPreview(rawText),
              rawValue: rawText,
              container: "exif",
            });
          } else {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: f.sensitive,
              sourceValue: srcPreview,
              status: "unsupported-by-format",
              reason: "JPEG containers do not support arbitrary PNG text chunks.",
            });
          }
        }
        continue;
      }

      diff.push({
        key: f.key,
        category: f.category,
        sensitive: f.sensitive,
        sourceValue: srcPreview,
        status: "unsupported-by-format",
        reason: `Field is not supported for emission in ${targetFormat.toUpperCase()}.`,
      });
    }

    // Apply post-transform EXIF consistency entries whenever EXIF TIFF will be emitted
    const emitExif =
      targetFormat !== "bmp" &&
      (hasAnyExifField(exifDraft) ||
        preservedSourceOrientation !== undefined ||
        preservedSourcePixelX !== undefined ||
        preservedSourcePixelY !== undefined);
    emitExifForPreserve = emitExif;

    // Enforce total PNG ancillary chunk budget (<= 32 accounting for sRGB/gAMA/pHYs/eXIf)
    // by cleanly dropping excess preserved source text chunks instead of aborting export.
    if (targetFormat === "png" && pngTextEntries.length > 0) {
      const reservedNonTextChunks =
        (includePngSrgb ? 1 : 0) +
        (pngGamma !== undefined ? 1 : 0) +
        (effectiveDpi !== undefined ? 1 : 0) +
        (emitExif ? 1 : 0);
      const maxTextChunks = Math.max(0, MAX_PNG_ANCILLARY_EMIT_CHUNKS - reservedNonTextChunks);
      if (pngTextEntries.length > maxTextChunks) {
        const droppedEntries = pngTextEntries.splice(maxTextChunks);
        const droppedOutputFieldIndices = new Set<number>();
        for (const dropped of droppedEntries) {
          const lowerKey = dropped.keyword.toLowerCase();
          pngTextIndexByLowerKey.delete(lowerKey);
          const meta = preservedPngTextMeta.get(lowerKey);
          if (meta) {
            for (const diffIdx of meta.diffIndices) {
              const existing = diff[diffIdx];
              if (existing) {
                diff[diffIdx] = {
                  key: existing.key,
                  category: existing.category,
                  sensitive: existing.sensitive,
                  sourceValue: existing.sourceValue,
                  status: "removed",
                  reason: `PNG ancillary chunk budget (${MAX_PNG_ANCILLARY_EMIT_CHUNKS} chunks max) exceeded; excess source text chunk dropped.`,
                };
              }
            }
            for (const outIdx of meta.outputFieldIndices) {
              droppedOutputFieldIndices.add(outIdx);
            }
          }
        }
        if (droppedOutputFieldIndices.size > 0) {
          const kept: MetadataField[] = [];
          for (let i = 0; i < outputFields.length; i++) {
            if (!droppedOutputFieldIndices.has(i)) {
              kept.push(outputFields[i]!);
            }
          }
          outputFields.length = 0;
          outputFields.push(...kept);
        }
      }
    }

    if (emitExif) {
      if (effectiveDpi !== undefined && exifDraft.xResolution === undefined) {
        exifDraft.xResolution = effectiveDpi;
        exifDraft.yResolution = effectiveDpi;
        exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? 2;
      }
      if (exifDraft.colorSpace === undefined) {
        exifDraft.colorSpace = "sRGB";
      }

      const srcOrient = preservedSourceOrientation?.value;
      diff.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        sourceValue: srcOrient,
        outputValue: "1",
        status: srcOrient === "1" ? "preserved" : srcOrient !== undefined ? "modified" : "synthetic-preset",
        reason:
          srcOrient === "1"
            ? "Canonical orientation 1 preserved."
            : "Post-transform consistency invariant: normalized to canonical orientation 1.",
      });
      outputFields.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        value: "1",
        container: "exif",
      });

      const outWStr = String(outputWidth);
      const srcW = preservedSourcePixelX?.value;
      diff.push({
        key: "EXIF:PixelXDimension",
        category: "dimensions",
        sensitive: false,
        sourceValue: srcW,
        outputValue: outWStr,
        status: srcW === outWStr ? "preserved" : srcW !== undefined ? "modified" : "synthetic-preset",
        reason: "Post-transform consistency invariant: matches exact output pixel width.",
      });
      outputFields.push({
        key: "EXIF:PixelXDimension",
        category: "dimensions",
        sensitive: false,
        value: outWStr,
        container: "exif",
      });

      const outHStr = String(outputHeight);
      const srcH = preservedSourcePixelY?.value;
      diff.push({
        key: "EXIF:PixelYDimension",
        category: "dimensions",
        sensitive: false,
        sourceValue: srcH,
        outputValue: outHStr,
        status: srcH === outHStr ? "preserved" : srcH !== undefined ? "modified" : "synthetic-preset",
        reason: "Post-transform consistency invariant: matches exact output pixel height.",
      });
      outputFields.push({
        key: "EXIF:PixelYDimension",
        category: "dimensions",
        sensitive: false,
        value: outHStr,
        container: "exif",
      });
    }
  }

  // =========================================================================
  // Mode 4: "profile-and-user"
  // =========================================================================
  if (mode === "profile-and-user") {
    const activeProfile = profile ?? getCompatibilityProfile("custom");
    if (activeProfile.uiWarning) {
      warnings.push(activeProfile.uiWarning);
    }
    if (!activeProfile.supportedFormats.includes(targetFormat)) {
      warnings.push(
        `Profile "${activeProfile.label}" defaults to ${activeProfile.defaultFormat.toUpperCase()}; applying only ${targetFormat.toUpperCase()}-compatible metadata fields.`,
      );
    }

    // Forcibly strip all source fields (sensitive and non-sensitive)
    for (const f of sourceFields) {
      diff.push({
        key: f.key,
        category: f.category,
        sensitive: f.sensitive,
        sourceValue: sanitizeMetadataPreview(f.value),
        status: "removed",
        reason: f.sensitive
          ? "Sensitive source metadata forcibly stripped in profile-and-user mode."
          : "Source metadata stripped before applying selected compatibility profile.",
      });
    }

    const includeIdentity = planOptions.includeProfileIdentityLabels !== false;
    const preset = activeProfile.metadataPreset;

    // 1. DPI / Resolution
    const dpiFromUser = planOptions.dpi !== undefined;
    effectiveDpi = planOptions.dpi ?? preset.dpi;
    if (effectiveDpi !== undefined) {
      const dpiStatus = dpiFromUser ? "user-supplied" : "synthetic-preset";
      const ppm = dpiToPixelsPerMeter(effectiveDpi);
      if (targetFormat === "bmp") {
        diff.push({
          key: "BMP:Density",
          category: "dimensions",
          sensitive: false,
          outputValue: `${ppm} px/m (${effectiveDpi} DPI)`,
          status: dpiStatus,
          reason: dpiFromUser
            ? "User-supplied pixel density written to BMP DIB header."
            : `Compatibility profile "${activeProfile.label}" DPI preset written to BMP DIB header.`,
        });
        outputFields.push({
          key: "BMP:Density",
          category: "dimensions",
          sensitive: false,
          value: `${ppm} px/m (${effectiveDpi} DPI)`,
          container: dpiFromUser ? "user" : "profile",
        });
      } else if (targetFormat === "jpeg") {
        exifDraft.xResolution = effectiveDpi;
        exifDraft.yResolution = effectiveDpi;
        exifDraft.resolutionUnit = 2;
        diff.push({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          outputValue: `${effectiveDpi} DPI`,
          status: dpiStatus,
          reason: dpiFromUser
            ? "User-supplied resolution synced to EXIF and JFIF APP0 density."
            : `Compatibility profile "${activeProfile.label}" DPI preset (non-attesting).`,
        });
        outputFields.push({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          value: String(effectiveDpi),
          container: dpiFromUser ? "user" : "profile",
        });
      } else {
        diff.push({
          key: "PNG:pHYs",
          category: "dimensions",
          sensitive: false,
          outputValue: `${ppm}x${ppm} px/m (${effectiveDpi} DPI)`,
          status: dpiStatus,
          reason: dpiFromUser
            ? "User-supplied resolution written to PNG pHYs chunk."
            : `Compatibility profile "${activeProfile.label}" pHYs DPI preset (non-attesting).`,
        });
        outputFields.push({
          key: "PNG:pHYs",
          category: "dimensions",
          sensitive: false,
          value: `${ppm}x${ppm} px/m (${effectiveDpi} DPI)`,
          container: dpiFromUser ? "user" : "profile",
        });
      }
    }

    // 2. ColorSpace (sRGB)
    const wantSrgb =
      planOptions.includeColorSpace !== undefined
        ? planOptions.includeColorSpace
        : preset.colorSpace === "sRGB";
    if (wantSrgb) {
      if (targetFormat === "bmp") {
        diff.push({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          status: "unsupported-by-format",
          reason: "BMP containers do not carry EXIF ColorSpace or PNG sRGB chunks.",
        });
      } else if (targetFormat === "jpeg") {
        exifDraft.colorSpace = "sRGB";
        diff.push({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          outputValue: "sRGB",
          status: "synthetic-preset",
          reason: `Compatibility profile "${activeProfile.label}" sRGB color space preset.`,
        });
        outputFields.push({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          value: "sRGB",
          container: "profile",
        });
      } else {
        includePngSrgb = true;
        pngSrgbIntent = 0;
        pngGamma = SRGB_GAMMA_INT;
        diff.push({
          key: "PNG:sRGB",
          category: "color",
          sensitive: false,
          outputValue: "sRGB (Perceptual)",
          status: "synthetic-preset",
          reason: `Compatibility profile "${activeProfile.label}" sRGB + gAMA preset.`,
        });
        outputFields.push({
          key: "PNG:sRGB",
          category: "color",
          sensitive: false,
          value: "sRGB (Perceptual)",
          container: "profile",
        });
        diff.push({
          key: "PNG:gAMA",
          category: "color",
          sensitive: false,
          outputValue: `0.45455 (${SRGB_GAMMA_INT})`,
          status: "synthetic-preset",
          reason: "Standard sRGB 1/2.2 gamma paired with PNG sRGB chunk.",
        });
        outputFields.push({
          key: "PNG:gAMA",
          category: "color",
          sensitive: false,
          value: `0.45455 (${SRGB_GAMMA_INT})`,
          container: "profile",
        });
      }
    }

    // 3. Optional profile Make / Software non-attesting compatibility labels
    if (includeIdentity && preset.make) {
      if (targetFormat === "bmp") {
        diff.push({
          key: "EXIF:Make",
          category: "camera",
          sensitive: false,
          status: "unsupported-by-format",
          reason: "BMP containers do not support EXIF Make metadata.",
        });
      } else {
        exifDraft.make = preset.make;
        diff.push({
          key: "EXIF:Make",
          category: "camera",
          sensitive: false,
          outputValue: preset.make,
          status: "synthetic-preset",
          reason: `Optional non-attesting compatibility label from profile "${activeProfile.label}".`,
        });
        outputFields.push({
          key: "EXIF:Make",
          category: "camera",
          sensitive: false,
          value: preset.make,
          rawValue: preset.make,
          container: "profile",
        });
      }
    }

    if (includeIdentity && preset.software) {
      if (targetFormat === "bmp") {
        diff.push({
          key: "EXIF:Software",
          category: "software",
          sensitive: false,
          status: "unsupported-by-format",
          reason: "BMP containers do not support Software metadata.",
        });
      } else if (targetFormat === "jpeg") {
        exifDraft.software = preset.software;
        diff.push({
          key: "EXIF:Software",
          category: "software",
          sensitive: false,
          outputValue: preset.software,
          status: "synthetic-preset",
          reason: `Optional non-attesting compatibility label from profile "${activeProfile.label}".`,
        });
        outputFields.push({
          key: "EXIF:Software",
          category: "software",
          sensitive: false,
          value: preset.software,
          rawValue: preset.software,
          container: "profile",
        });
      } else {
        upsertPngText("Software", preset.software);
        diff.push({
          key: "PNG:tEXt:Software",
          category: "software",
          sensitive: false,
          outputValue: preset.software,
          status: "synthetic-preset",
          reason: `Optional non-attesting compatibility label from profile "${activeProfile.label}".`,
        });
        outputFields.push({
          key: "PNG:tEXt:Software",
          category: "software",
          sensitive: false,
          value: preset.software,
          rawValue: preset.software,
          container: "profile",
        });
      }
    }

    // 4. User-supplied validated fields (all clearly labeled "user-supplied")
    for (const userEntry of validatedUserFields) {
      const bare = userEntry.key;
      const cat = classifyUserKey(bare);
      const preview = sanitizeMetadataPreview(userEntry.value);

      if (targetFormat === "bmp") {
        diff.push({
          key: `USER:${bare}`,
          category: cat,
          sensitive: false,
          status: "unsupported-by-format",
          reason: "BMP containers only support pixel-per-meter density; custom text metadata is excluded.",
        });
        continue;
      }

      if (targetFormat === "jpeg") {
        const slot = mapBareKeyToExifSlot(bare);
        if (!slot || slot === "artist" || slot === "copyright") {
          diff.push({
            key: `USER:${bare}`,
            category: cat,
            sensitive: false,
            status: "unsupported-by-format",
            reason: `Field "${bare}" is not a standard safe JPEG EXIF tag.`,
          });
          continue;
        }
        if (!isExifAsciiSafe(userEntry.value)) {
          warnings.push(
            `User field "${bare}" contains non-ASCII characters unsupported in JPEG EXIF ASCII tags and was excluded.`,
          );
          diff.push({
            key: exifSlotToCanonicalKey(slot),
            category: cat,
            sensitive: false,
            status: "unsupported-by-format",
            reason: "JPEG EXIF ASCII tags require 7-bit printable ASCII characters.",
          });
          continue;
        }
        exifDraft[slot] = userEntry.value;
        const outKey = exifSlotToCanonicalKey(slot);
        diff.push({
          key: outKey,
          category: cat,
          sensitive: false,
          outputValue: preview,
          status: "user-supplied",
          reason: "Explicitly user-supplied compatibility field (non-attesting).",
        });
        outputFields.push({
          key: outKey,
          category: cat,
          sensitive: false,
          value: preview,
          rawValue: userEntry.value,
          container: "user",
        });
      } else {
        // PNG supports tEXt (Latin-1) & uncompressed iTXt (UTF-8) for all validated keys
        upsertPngText(bare, userEntry.value);
        const keyLabel = `PNG:tEXt:${bare}`;
        diff.push({
          key: keyLabel,
          category: cat,
          sensitive: false,
          outputValue: preview,
          status: "user-supplied",
          reason: "Explicitly user-supplied PNG text field (non-attesting).",
        });
        outputFields.push({
          key: keyLabel,
          category: cat,
          sensitive: false,
          value: preview,
          rawValue: userEntry.value,
          container: "user",
        });
      }
    }

    // 5. Post-transform EXIF consistency entries when EXIF block will be emitted
    if (targetFormat !== "bmp" && hasAnyExifField(exifDraft)) {
      if (exifDraft.colorSpace === undefined) {
        exifDraft.colorSpace = "sRGB";
      }
      diff.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        outputValue: "1",
        status: "synthetic-preset",
        reason: "Post-transform consistency invariant: canonical orientation 1.",
      });
      outputFields.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        value: "1",
        container: "exif",
      });
      diff.push({
        key: "EXIF:PixelXDimension",
        category: "dimensions",
        sensitive: false,
        outputValue: String(outputWidth),
        status: "synthetic-preset",
        reason: "Post-transform consistency invariant: exact output pixel width.",
      });
      outputFields.push({
        key: "EXIF:PixelXDimension",
        category: "dimensions",
        sensitive: false,
        value: String(outputWidth),
        container: "exif",
      });
      diff.push({
        key: "EXIF:PixelYDimension",
        category: "dimensions",
        sensitive: false,
        outputValue: String(outputHeight),
        status: "synthetic-preset",
        reason: "Post-transform consistency invariant: exact output pixel height.",
      });
      outputFields.push({
        key: "EXIF:PixelYDimension",
        category: "dimensions",
        sensitive: false,
        value: String(outputHeight),
        container: "exif",
      });
    }
  }

  // =========================================================================
  // Build concrete binary outputs (EXIF TIFF / APP1 / PNG ancillary chunks)
  // =========================================================================
  let exifTiffBytes: Uint8Array | undefined;
  let exifApp1Bytes: Uint8Array | undefined;
  let pngAncillaryChunks: readonly RawPngAncillaryChunk[] | undefined;

  const shouldBuildExif =
    targetFormat !== "bmp" &&
    (hasAnyExifField(exifDraft) ||
      emitExifForPreserve ||
      (targetFormat === "jpeg" && effectiveDpi !== undefined));

  if (shouldBuildExif) {
    const writeFields: ExifWriteFields = {
      imageDescription: exifDraft.imageDescription,
      make: exifDraft.make,
      model: exifDraft.model,
      software: exifDraft.software,
      dateTime: exifDraft.dateTime,
      artist: exifDraft.artist,
      copyright: exifDraft.copyright,
      xResolution: exifDraft.xResolution ?? effectiveDpi,
      yResolution: exifDraft.yResolution ?? effectiveDpi,
      resolutionUnit:
        exifDraft.xResolution !== undefined || effectiveDpi !== undefined
          ? (exifDraft.resolutionUnit ?? 2)
          : undefined,
      colorSpace: exifDraft.colorSpace ?? "sRGB",
    };

    const tiffRes = buildExifTiff(writeFields, { outputWidth, outputHeight });
    if (!tiffRes.ok) return tiffRes;
    exifTiffBytes = tiffRes.value;

    if (targetFormat === "jpeg") {
      const app1Res = wrapExifApp1(exifTiffBytes);
      if (!app1Res.ok) return app1Res;
      exifApp1Bytes = app1Res.value;
    }
  }

  if (targetFormat === "png") {
    const chunksRes = buildPngAncillaryChunks({
      srgbIntent: includePngSrgb ? pngSrgbIntent : undefined,
      gamma: pngGamma,
      dpi: effectiveDpi,
      exifTiffBytes,
      textEntries: pngTextEntries.length > 0 ? pngTextEntries : undefined,
    });
    if (!chunksRes.ok) return chunksRes;
    pngAncillaryChunks = chunksRes.value;
  }

  const pixelsPerMeter = effectiveDpi !== undefined ? dpiToPixelsPerMeter(effectiveDpi) : undefined;

  return ok({
    mode,
    targetFormat,
    outputFields,
    diff,
    warnings,
    dpi: effectiveDpi,
    pixelsPerMeter,
    exifTiffBytes,
    exifApp1Bytes,
    pngAncillaryChunks,
    disclosureNotice,
  });
}
