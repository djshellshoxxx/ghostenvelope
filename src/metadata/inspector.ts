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
  containsForbiddenMetadataValue,
  isForbiddenFabricationKey,
  stripKnownMetadataPrefix,
} from "./key-guard.js";
import {
  MAX_PNG_ANCILLARY_EMIT_CHUNKS,
  MAX_PNG_TEXT_CHUNK_BYTES,
  SRGB_GAMMA_INT,
  buildPngAncillaryChunks,
  dpiToPixelsPerMeter,
  isValidPngLatin1Text,
  isValidPngTextKeyword,
  isValidPngUtf8Text,
  pixelsPerMeterToDpi,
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

export { isForbiddenFabricationKey };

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
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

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

const CONFIRMED_EMITTABLE_SENSITIVE_EXIF_KEYS = new Set<string>([
  "EXIF:Artist",
  "EXIF:Copyright",
  "EXIF:DateTime",
]);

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

  const bareKey = stripKnownMetadataPrefix(trimmedKey);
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

  if (containsForbiddenMetadataValue(entry.value)) {
    return err(
      "MALFORMED_PAYLOAD",
      "FORBIDDEN_FABRICATION_FIELD",
      "Metadata value cannot contain embedded XMP packets or C2PA provenance manifests.",
    );
  }
  if (FORBIDDEN_USER_TEXT_CONTROL_RE.test(entry.value)) {
    return err(
      "MALFORMED_PAYLOAD",
      "INVALID_METADATA_VALUE",
      "Metadata value contains forbidden control, invisible, or BiDi override characters.",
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

function parsePngPhysMetrics(
  field: MetadataField,
): { readonly ppmX: number; readonly ppmY: number; readonly dpiX: number; readonly dpiY: number } | undefined {
  const match = /^(\d+)x(\d+)\s+px\/m(?:\s+\((\d+(?:\.\d+)?)x(\d+(?:\.\d+)?)\s+DPI\))?/i.exec(field.value);
  if (match && match[1] && match[2]) {
    const ppmX = Number(match[1]);
    const ppmY = Number(match[2]);
    if (
      Number.isSafeInteger(ppmX) &&
      ppmX >= 1 &&
      ppmX <= 0x7fffffff &&
      Number.isSafeInteger(ppmY) &&
      ppmY >= 1 &&
      ppmY <= 0x7fffffff
    ) {
      const dpiX = match[3] ? Number(match[3]) : pixelsPerMeterToDpi(ppmX);
      const dpiY = match[4] ? Number(match[4]) : pixelsPerMeterToDpi(ppmY);
      if (
        Number.isFinite(dpiX) &&
        dpiX >= 1 &&
        dpiX <= 65_535 &&
        Number.isFinite(dpiY) &&
        dpiY >= 1 &&
        dpiY <= 65_535
      ) {
        return { ppmX, ppmY, dpiX, dpiY };
      }
    }
  }
  const dpi = parsePositiveDpiFromField(field);
  if (dpi !== undefined) {
    const ppm = dpiToPixelsPerMeter(dpi);
    return { ppmX: ppm, ppmY: ppm, dpiX: dpi, dpiY: dpi };
  }
  return undefined;
}

function isSafePreserveField(field: MetadataField): boolean {
  if (field.sensitive) return false;
  if (SAFE_PRESERVE_EXIF_KEYS.has(field.key)) return true;
  if (SAFE_PRESERVE_PNG_CONTAINER_KEYS.has(field.key)) return true;
  if (field.key.startsWith("PNG:tEXt:") || field.key.startsWith("PNG:iTXt:")) {
    const bare = stripKnownMetadataPrefix(field.key).toLowerCase();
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

function formatExifResolutionUnitLabel(unit: 1 | 2 | 3): string {
  if (unit === 1) return "1 (None)";
  if (unit === 2) return "2 (inches)";
  return "3 (cm)";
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

  if (planOptions.preservedOrientation !== undefined) {
    if (
      !Number.isSafeInteger(planOptions.preservedOrientation) ||
      planOptions.preservedOrientation < 1 ||
      planOptions.preservedOrientation > 8
    ) {
      return err(
        "MALFORMED_PAYLOAD",
        "INVALID_ORIENTATION",
        "preservedOrientation must be an EXIF orientation integer in [1..8].",
      );
    }
  }
  const targetOrientation = planOptions.preservedOrientation ?? 1;

  if (planOptions.allowConfirmedSensitiveKeys !== undefined) {
    if (
      !Array.isArray(planOptions.allowConfirmedSensitiveKeys) ||
      planOptions.allowConfirmedSensitiveKeys.length > 64 ||
      planOptions.allowConfirmedSensitiveKeys.some(
        (k) => typeof k !== "string" || k.trim().length === 0 || k.trim().length > 128,
      )
    ) {
      return err(
        "MALFORMED_PAYLOAD",
        "INVALID_CONFIRMED_KEYS",
        "allowConfirmedSensitiveKeys must be an array of up to 64 non-empty key strings.",
      );
    }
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
      pixelsPerMeterX: undefined,
      pixelsPerMeterY: undefined,
      resolutionUnit: undefined,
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
  const hasUserDpiOverride = planOptions.dpi !== undefined;
  let effectiveDpi: number | undefined = planOptions.dpi;
  let effectivePpmX: number | undefined =
    planOptions.dpi !== undefined ? dpiToPixelsPerMeter(planOptions.dpi) : undefined;
  let effectivePpmY: number | undefined = effectivePpmX;
  let effectiveResolutionUnit: 1 | 2 | 3 | undefined =
    planOptions.dpi !== undefined ? 2 : undefined;
  let shouldBuildExif = false;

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

  const upsertOutputFieldByKey = (field: MetadataField): void => {
    const idx = outputFields.findIndex((existing) => existing.key === field.key);
    if (idx >= 0) {
      outputFields[idx] = field;
      return;
    }
    outputFields.push(field);
  };

  const removePngTextOutputFieldByLowerKey = (lowerKey: string): void => {
    for (let oi = outputFields.length - 1; oi >= 0; oi--) {
      const existing = outputFields[oi]!;
      if (
        (existing.key.startsWith("PNG:tEXt:") || existing.key.startsWith("PNG:iTXt:")) &&
        stripKnownMetadataPrefix(existing.key).toLowerCase() === lowerKey
      ) {
        outputFields.splice(oi, 1);
      }
    }
  };

  // =========================================================================
  // Mode 2 & Mode 3: "preserve-safe" and "preserve-genuine-raw"
  // =========================================================================
  if (mode === "preserve-safe" || mode === "preserve-genuine-raw") {
    const preservedPngTextDiffIndex = new Map<string, number>();
    if (mode === "preserve-genuine-raw") {
      warnings.push(
        "Preserve Genuine Raw retains non-sensitive source metadata and may reveal tool or workflow details. Sensitive fields remain stripped unless individually confirmed.",
      );
    }

    const confirmedSensitive = new Set<string>(
      (planOptions.allowConfirmedSensitiveKeys ?? []).map((k) => k.trim().toLowerCase()),
    );

    let sourceResolutionUnit: 1 | 2 | 3 = 2;
    for (const sf of sourceFields) {
      if (sf.key === "EXIF:ResolutionUnit") {
        const u = Number(sf.rawValue ?? "");
        if (u === 1 || u === 2 || u === 3) {
          sourceResolutionUnit = u;
        }
      }
    }

    let preservedSourceOrientation: MetadataField | undefined;
    let preservedSourcePixelX: MetadataField | undefined;
    let preservedSourcePixelY: MetadataField | undefined;
    let preservedSourceResolutionUnit:
      | { readonly field: MetadataField; readonly unit: 1 | 2 | 3; readonly srcPreview: string }
      | undefined;
    let sawPreservedPngGamma = false;
    let sawPreservedPngSrgb = false;
    let sawSourceDensityForOverride = false;
    let preservedExifResX: number | undefined;
    let preservedExifResY: number | undefined;
    let preservedExifResUnit: 1 | 2 | 3 | undefined;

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
        if (
          (f.container === "exif" || f.container === "png-text" || f.container === "png-itxt") &&
          containsForbiddenMetadataValue(f.rawValue ?? f.value)
        ) {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: true,
            sourceValue: srcPreview,
            status: "removed",
            reason:
              "Source metadata value contains forbidden embedded XMP/RDF or C2PA provenance content and was stripped.",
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

          // Confirmed sensitive key: only allow safe re-serializable text fields (Artist, Copyright, Author, DateTime)
          const isEmittableExif = CONFIRMED_EMITTABLE_SENSITIVE_EXIF_KEYS.has(f.key);
          const bareConfirmedLower = stripKnownMetadataPrefix(f.key).toLowerCase();
          const isEmittablePngText =
            (f.container === "png-text" || f.container === "png-itxt") &&
            f.rawValue !== undefined &&
            (bareConfirmedLower === "author" || bareConfirmedLower === "copyright");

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
          if (containsForbiddenMetadataValue(f.rawValue ?? f.value)) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: true,
              sourceValue: srcPreview,
              status: "removed",
              reason:
                "Confirmed source metadata value contains forbidden embedded XMP/RDF or C2PA provenance content and was stripped.",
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
        } else if (f.container === "png-text" || f.container === "png-itxt") {
          const bare = stripKnownMetadataPrefix(f.key);
          if (isForbiddenFabricationKey(bare)) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: true,
              sourceValue: srcPreview,
              status: "removed",
              reason: "Sensitive or fabrication-restricted PNG text keyword stripped.",
            });
            continue;
          }
          if (containsForbiddenMetadataValue(f.rawValue ?? f.value)) {
            diff.push({
              key: f.key,
              category: f.category,
              sensitive: true,
              sourceValue: srcPreview,
              status: "removed",
              reason:
                "PNG text value contains forbidden embedded XMP/RDF or C2PA provenance content and was stripped.",
            });
            continue;
          }
        } else if (
          f.container === "exif" &&
          containsForbiddenMetadataValue(f.rawValue ?? f.value)
        ) {
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: true,
            sourceValue: srcPreview,
            status: "removed",
            reason:
              "EXIF text value contains forbidden embedded XMP/RDF or C2PA provenance content and was stripped.",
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
      if (f.key === "PNG:pHYs") {
        if (hasUserDpiOverride) {
          const overrideDpi = planOptions.dpi!;
          const overridePpm = dpiToPixelsPerMeter(overrideDpi);
          sawSourceDensityForOverride = true;
          if (targetFormat === "bmp") {
            const bmpStr = `${overridePpm} px/m (${overrideDpi} DPI)`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: bmpStr,
              status: "modified",
              reason: "Overridden by user-supplied DPI in BMP DIB header.",
            });
            upsertOutputFieldByKey({
              key: "BMP:Density",
              category: "dimensions",
              sensitive: false,
              value: bmpStr,
              container: "user",
            });
          } else if (targetFormat === "jpeg") {
            exifDraft.xResolution = overrideDpi;
            exifDraft.yResolution = overrideDpi;
            exifDraft.resolutionUnit = 2;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: `${overrideDpi} DPI`,
              status: "modified",
              reason: "Overridden by user-supplied DPI in JPEG EXIF resolution and APP0 JFIF density.",
            });
            upsertOutputFieldByKey({
              key: "EXIF:XResolution",
              category: "dimensions",
              sensitive: false,
              value: String(overrideDpi),
              container: "user",
            });
            upsertOutputFieldByKey({
              key: "EXIF:YResolution",
              category: "dimensions",
              sensitive: false,
              value: String(overrideDpi),
              container: "user",
            });
          } else {
            const pngOut = `${overridePpm}x${overridePpm} px/m (${overrideDpi}x${overrideDpi} DPI)`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: pngOut,
              status: "modified",
              reason: "Overridden by user-supplied DPI in PNG pHYs chunk.",
            });
            upsertOutputFieldByKey({
              key: "PNG:pHYs",
              category: "dimensions",
              sensitive: false,
              value: pngOut,
              rawValue: String(overrideDpi),
              container: "user",
            });
          }
          continue;
        }

        const phys = parsePngPhysMetrics(f);
        if (phys !== undefined) {
          effectiveDpi = phys.dpiX;
          effectivePpmX = phys.ppmX;
          effectivePpmY = phys.ppmY;
          effectiveResolutionUnit = 2;
          preservedExifResX = phys.dpiX;
          preservedExifResY = phys.dpiY;
          preservedExifResUnit = 2;

          if (targetFormat === "bmp") {
            const bmpStr =
              phys.ppmX === phys.ppmY
                ? `${phys.ppmX} px/m (${Math.round(phys.dpiX)} DPI)`
                : `${phys.ppmX}x${phys.ppmY} px/m (${Math.round(phys.dpiX)}x${Math.round(phys.dpiY)} DPI)`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: bmpStr,
              status: "preserved",
              reason: "Mapped to BMP DIB biXPelsPerMeter / biYPelsPerMeter header.",
            });
            upsertOutputFieldByKey({
              key: "BMP:Density",
              category: "dimensions",
              sensitive: false,
              value: bmpStr,
              container: "bmp-dib",
            });
            continue;
          }

          if (targetFormat === "jpeg") {
            exifDraft.xResolution = phys.dpiX;
            exifDraft.yResolution = phys.dpiY;
            exifDraft.resolutionUnit = 2;
            const dpiOut =
              phys.dpiX === phys.dpiY ? `${phys.dpiX} DPI` : `${phys.dpiX}x${phys.dpiY} DPI`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: dpiOut,
              status: "preserved",
              reason: "Preserved in JPEG EXIF resolution and APP0 JFIF density.",
            });
            upsertOutputFieldByKey({
              key: "EXIF:XResolution",
              category: "dimensions",
              sensitive: false,
              value: String(phys.dpiX),
              container: "exif",
            });
            upsertOutputFieldByKey({
              key: "EXIF:YResolution",
              category: "dimensions",
              sensitive: false,
              value: String(phys.dpiY),
              container: "exif",
            });
            continue;
          }

          const pngOut = `${phys.ppmX}x${phys.ppmY} px/m (${Math.round(phys.dpiX)}x${Math.round(phys.dpiY)} DPI)`;
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: pngOut,
            status: "preserved",
            reason: "Preserved in PNG pHYs chunk.",
          });
          upsertOutputFieldByKey({
            key: "PNG:pHYs",
            category: "dimensions",
            sensitive: false,
            value: pngOut,
            rawValue: String(phys.dpiX),
            container: "png-phys",
          });
          continue;
        }

        if (targetFormat === "bmp") {
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            status: "unsupported-by-format",
            reason: "Non-metric aspect ratio cannot be converted to BMP pixels-per-meter.",
          });
        } else {
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            status: "removed",
            reason: "Invalid or non-metric PNG pHYs resolution value skipped.",
          });
        }
        continue;
      }

      if (f.key === "EXIF:XResolution" || f.key === "EXIF:YResolution") {
        const isX = f.key === "EXIF:XResolution";
        const rawVal = parsePositiveDpiFromField(f);
        if (rawVal === undefined) {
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

        if (hasUserDpiOverride) {
          const overrideDpi = planOptions.dpi!;
          const overridePpm = dpiToPixelsPerMeter(overrideDpi);
          sawSourceDensityForOverride = true;
          if (targetFormat === "bmp") {
            const bmpStr = `${overridePpm} px/m (${overrideDpi} DPI)`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: bmpStr,
              status: "modified",
              reason: "Overridden by user-supplied DPI in BMP DIB header.",
            });
            upsertOutputFieldByKey({
              key: "BMP:Density",
              category: "dimensions",
              sensitive: false,
              value: bmpStr,
              container: "user",
            });
          } else if (targetFormat === "jpeg") {
            exifDraft.xResolution = overrideDpi;
            exifDraft.yResolution = overrideDpi;
            exifDraft.resolutionUnit = 2;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: `${overrideDpi} DPI`,
              status: "modified",
              reason: "Overridden by user-supplied DPI in JPEG EXIF resolution and APP0 JFIF density.",
            });
            upsertOutputFieldByKey({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              value: String(overrideDpi),
              container: "user",
            });
          } else {
            const pngOut = `${overridePpm}x${overridePpm} px/m (${overrideDpi}x${overrideDpi} DPI)`;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: pngOut,
              status: "modified",
              reason: "Overridden by user-supplied DPI in PNG pHYs chunk.",
            });
            upsertOutputFieldByKey({
              key: "PNG:pHYs",
              category: "dimensions",
              sensitive: false,
              value: pngOut,
              rawValue: String(overrideDpi),
              container: "user",
            });
          }
          continue;
        }

        const unit = sourceResolutionUnit;
        if (unit === 1) {
          if (targetFormat === "jpeg") {
            if (isX) exifDraft.xResolution = rawVal;
            else exifDraft.yResolution = rawVal;
            exifDraft.resolutionUnit = 1;
            effectiveResolutionUnit = 1;
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              outputValue: String(rawVal),
              status: "preserved",
              reason: "Preserved unitless EXIF resolution aspect ratio (ResolutionUnit = 1).",
            });
            upsertOutputFieldByKey({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              value: String(rawVal),
              container: "exif",
            });
          } else {
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              status: "unsupported-by-format",
              reason: "Unitless EXIF aspect ratio (ResolutionUnit = 1) cannot be converted to metric BMP or PNG pHYs density.",
            });
          }
          continue;
        }

        const dpiVal =
          unit === 3
            ? Math.max(1, Math.min(65_535, Math.round(rawVal * 2.54)))
            : rawVal;
        const ppmVal =
          unit === 3
            ? Math.max(1, Math.min(0x7fffffff, Math.round(rawVal * 100)))
            : dpiToPixelsPerMeter(rawVal);

        if (isX) {
          effectivePpmX = ppmVal;
          preservedExifResX = rawVal;
        } else {
          effectivePpmY = ppmVal;
          preservedExifResY = rawVal;
        }
        preservedExifResUnit = unit;
        effectiveResolutionUnit = unit;
        if (effectiveDpi === undefined || isX) {
          effectiveDpi = dpiVal;
        }

        if (targetFormat === "bmp") {
          const outPx = effectivePpmX ?? ppmVal;
          const outPy = effectivePpmY ?? outPx;
          const outDpiX = pixelsPerMeterToDpi(outPx);
          const outDpiY = pixelsPerMeterToDpi(outPy);
          const bmpStr =
            outPx === outPy
              ? `${outPx} px/m (${Math.round(outDpiX)} DPI)`
              : `${outPx}x${outPy} px/m (${Math.round(outDpiX)}x${Math.round(outDpiY)} DPI)`;
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: `${ppmVal} px/m (${Math.round(dpiVal)} DPI)`,
            status: "preserved",
            reason: "Mapped to BMP DIB biXPelsPerMeter / biYPelsPerMeter header.",
          });
          upsertOutputFieldByKey({
            key: "BMP:Density",
            category: "dimensions",
            sensitive: false,
            value: bmpStr,
            container: "bmp-dib",
          });
          continue;
        }

        if (targetFormat === "jpeg") {
          if (isX) exifDraft.xResolution = rawVal;
          else exifDraft.yResolution = rawVal;
          exifDraft.resolutionUnit = unit;
          const jpegOut = unit === 3 ? `${rawVal} px/cm` : `${rawVal} DPI`;
          diff.push({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: jpegOut,
            status: "preserved",
            reason: "Preserved in JPEG EXIF resolution and APP0 JFIF density.",
          });
          upsertOutputFieldByKey({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            value: String(rawVal),
            container: "exif",
          });
          continue;
        }

        const outPx = effectivePpmX ?? ppmVal;
        const outPy = effectivePpmY ?? outPx;
        const outDpiX = pixelsPerMeterToDpi(outPx);
        const outDpiY = pixelsPerMeterToDpi(outPy);
        const pngOut = `${outPx}x${outPy} px/m (${Math.round(outDpiX)}x${Math.round(outDpiY)} DPI)`;
        diff.push({
          key: f.key,
          category: "dimensions",
          sensitive: false,
          sourceValue: srcPreview,
          outputValue: `${ppmVal} px/m (${Math.round(dpiVal)} DPI)`,
          status: "preserved",
          reason:
            unit === 3
              ? "Preserved in PNG pHYs chunk (metric) and PNG eXIf resolution tag."
              : "Preserved in PNG pHYs chunk.",
        });
        upsertOutputFieldByKey({
          key: "PNG:pHYs",
          category: "dimensions",
          sensitive: false,
          value: pngOut,
          container: "png-phys",
        });
        if (unit === 3) {
          if (isX) exifDraft.xResolution = rawVal;
          else exifDraft.yResolution = rawVal;
          exifDraft.resolutionUnit = 3;
          upsertOutputFieldByKey({
            key: f.key,
            category: "dimensions",
            sensitive: false,
            value: String(rawVal),
            container: "exif",
          });
        }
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
          if (targetFormat === "png" && unitNum === 1 && !hasUserDpiOverride) {
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              status: "unsupported-by-format",
              reason: "Unitless EXIF ResolutionUnit (1) is excluded from metric PNG pHYs.",
            });
          } else if (unitNum === 1 || unitNum === 2 || unitNum === 3) {
            preservedSourceResolutionUnit = { field: f, unit: unitNum, srcPreview };
          } else {
            diff.push({
              key: f.key,
              category: "dimensions",
              sensitive: false,
              sourceValue: srcPreview,
              status: "removed",
              reason: "Invalid EXIF ResolutionUnit value omitted.",
            });
          }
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
          upsertOutputFieldByKey({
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
            if (f.key === "PNG:sRGB") {
              sawPreservedPngSrgb = true;
            }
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
              reason:
                f.key === "EXIF:ColorSpace"
                  ? "Preserved in PNG sRGB chunk and PNG eXIf ColorSpace tag."
                  : "Preserved in PNG sRGB color metadata.",
            });
            upsertOutputFieldByKey({
              key: "PNG:sRGB",
              category: "color",
              sensitive: false,
              value: "sRGB",
              container: "png-srgb",
            });
            if (f.key === "EXIF:ColorSpace") {
              upsertOutputFieldByKey({
                key: "EXIF:ColorSpace",
                category: "color",
                sensitive: false,
                value: "sRGB",
                container: "exif",
              });
            }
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
            upsertOutputFieldByKey({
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
          sawPreservedPngGamma = true;
          diff.push({
            key: f.key,
            category: "color",
            sensitive: false,
            sourceValue: srcPreview,
            outputValue: srcPreview,
            status: "preserved",
            reason: "Preserved PNG gAMA chunk.",
          });
          upsertOutputFieldByKey({ ...f, value: srcPreview });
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
        const bare = stripKnownMetadataPrefix(f.key);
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
        upsertOutputFieldByKey({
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
        const bare = stripKnownMetadataPrefix(f.key);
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
              reason: "PNG text chunk contains forbidden control, invisible, or BiDi characters and was stripped.",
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
          const prevDiffIdx = preservedPngTextDiffIndex.get(lowerKey);
          if (prevDiffIdx !== undefined) {
            const superseded = diff[prevDiffIdx];
            if (superseded) {
              diff[prevDiffIdx] = {
                key: superseded.key,
                category: superseded.category,
                sensitive: superseded.sensitive,
                sourceValue: superseded.sourceValue,
                status: "removed",
                reason:
                  "Superseded by a later duplicate case-insensitive PNG text chunk with the same keyword.",
              };
            }
          }
          preservedPngTextDiffIndex.set(lowerKey, diff.length);
          diff.push({
            key: f.key,
            category: f.category,
            sensitive: f.sensitive,
            sourceValue: srcPreview,
            outputValue: sanitizeMetadataPreview(normalizedText),
            status: "preserved",
            reason: "Preserved in uncompressed PNG text chunk.",
          });
          const isLatin1 = isValidPngLatin1Text(normalizedText);
          const emittedKey = isLatin1 ? `PNG:tEXt:${bare}` : `PNG:iTXt:${bare}`;
          removePngTextOutputFieldByLowerKey(lowerKey);
          upsertOutputFieldByKey({
            key: emittedKey,
            category: f.category,
            sensitive: f.sensitive,
            value: sanitizeMetadataPreview(normalizedText),
            rawValue: normalizedText,
            container: isLatin1 ? "png-text" : "png-itxt",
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
            upsertOutputFieldByKey({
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

    // Emit explicit user-supplied DPI override when no source density field existed
    if (hasUserDpiOverride) {
      const overrideDpi = planOptions.dpi!;
      const overridePpm = dpiToPixelsPerMeter(overrideDpi);
      if (targetFormat === "bmp" && !sawSourceDensityForOverride) {
        const bmpStr = `${overridePpm} px/m (${overrideDpi} DPI)`;
        diff.push({
          key: "BMP:Density",
          category: "dimensions",
          sensitive: false,
          outputValue: bmpStr,
          status: "user-supplied",
          reason: "User-supplied pixel density written to BMP DIB header.",
        });
        upsertOutputFieldByKey({
          key: "BMP:Density",
          category: "dimensions",
          sensitive: false,
          value: bmpStr,
          container: "user",
        });
      } else if (targetFormat === "png" && !sawSourceDensityForOverride) {
        const pngOut = `${overridePpm}x${overridePpm} px/m (${overrideDpi}x${overrideDpi} DPI)`;
        diff.push({
          key: "PNG:pHYs",
          category: "dimensions",
          sensitive: false,
          outputValue: pngOut,
          status: "user-supplied",
          reason: "User-supplied resolution written to PNG pHYs chunk.",
        });
        upsertOutputFieldByKey({
          key: "PNG:pHYs",
          category: "dimensions",
          sensitive: false,
          value: pngOut,
          rawValue: String(overrideDpi),
          container: "user",
        });
      } else if (targetFormat === "jpeg") {
        exifDraft.xResolution = overrideDpi;
        exifDraft.yResolution = overrideDpi;
        exifDraft.resolutionUnit = 2;
      }
    }

    // Record synthetic PNG:sRGB / PNG:gAMA when preserving sRGB emits them
    if (targetFormat === "png" && includePngSrgb) {
      if (!sawPreservedPngSrgb) {
        diff.push({
          key: "PNG:sRGB",
          category: "color",
          sensitive: false,
          outputValue: "sRGB",
          status: "synthetic-preset",
          reason: "Paired PNG sRGB chunk emitted for preserved sRGB color space.",
        });
        upsertOutputFieldByKey({
          key: "PNG:sRGB",
          category: "color",
          sensitive: false,
          value: "sRGB",
          container: "png-srgb",
        });
      }
      if (pngGamma !== undefined && !sawPreservedPngGamma) {
        diff.push({
          key: "PNG:gAMA",
          category: "color",
          sensitive: false,
          outputValue: `0.45455 (${pngGamma})`,
          status: "synthetic-preset",
          reason: "Standard sRGB 1/2.2 gamma paired with emitted PNG sRGB chunk.",
        });
        upsertOutputFieldByKey({
          key: "PNG:gAMA",
          category: "color",
          sensitive: false,
          value: `0.45455 (${pngGamma})`,
          rawValue: String(pngGamma),
          container: "png-gama",
        });
      }
    }

    // Unified EXIF emission decision shared identically with concrete TIFF builder
    shouldBuildExif =
      targetFormat !== "bmp" &&
      (hasAnyExifField(exifDraft) ||
        preservedSourceOrientation !== undefined ||
        preservedSourcePixelX !== undefined ||
        preservedSourcePixelY !== undefined ||
        targetOrientation !== 1 ||
        (targetFormat === "jpeg" && effectiveDpi !== undefined));

    // Enforce total PNG ancillary chunk budget (<= 32 accounting for sRGB/gAMA/pHYs/eXIf)
    // by cleanly dropping excess preserved source text chunks instead of aborting export.
    if (targetFormat === "png" && pngTextEntries.length > 0) {
      const reservedNonTextChunks =
        (includePngSrgb ? 1 : 0) +
        (pngGamma !== undefined ? 1 : 0) +
        (effectiveDpi !== undefined || effectivePpmX !== undefined || effectivePpmY !== undefined ? 1 : 0) +
        (shouldBuildExif ? 1 : 0);
      const maxTextChunks = Math.max(0, MAX_PNG_ANCILLARY_EMIT_CHUNKS - reservedNonTextChunks);
      if (pngTextEntries.length > maxTextChunks) {
        const droppedEntries = pngTextEntries.splice(maxTextChunks);
        for (const dropped of droppedEntries) {
          const lowerKey = dropped.keyword.toLowerCase();
          pngTextIndexByLowerKey.delete(lowerKey);
          const diffIdx = preservedPngTextDiffIndex.get(lowerKey);
          if (diffIdx !== undefined) {
            preservedPngTextDiffIndex.delete(lowerKey);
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
          removePngTextOutputFieldByLowerKey(lowerKey);
        }
      }
    }

    if (!shouldBuildExif) {
      if (preservedSourceResolutionUnit !== undefined) {
        diff.push({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          sourceValue: preservedSourceResolutionUnit.srcPreview,
          status: "removed",
          reason: "EXIF ResolutionUnit omitted because no EXIF block is emitted.",
        });
      }
    } else {
      // Sync EXIF resolution fields with concrete buildExifTiff payload
      if (hasUserDpiOverride) {
        exifDraft.xResolution = planOptions.dpi!;
        exifDraft.yResolution = planOptions.dpi!;
        exifDraft.resolutionUnit = 2;
      } else if (exifDraft.xResolution !== undefined && exifDraft.yResolution === undefined) {
        exifDraft.yResolution = exifDraft.xResolution;
      } else if (exifDraft.yResolution !== undefined && exifDraft.xResolution === undefined) {
        exifDraft.xResolution = exifDraft.yResolution;
      } else if (exifDraft.xResolution === undefined && exifDraft.yResolution === undefined) {
        if (preservedExifResX !== undefined || preservedExifResY !== undefined) {
          exifDraft.xResolution = preservedExifResX ?? preservedExifResY;
          exifDraft.yResolution = preservedExifResY ?? preservedExifResX;
          exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? preservedExifResUnit ?? 2;
        } else if (effectiveDpi !== undefined) {
          exifDraft.xResolution = effectiveDpi;
          exifDraft.yResolution = effectiveDpi;
          exifDraft.resolutionUnit = exifDraft.resolutionUnit ?? 2;
        }
      }

      if (exifDraft.xResolution !== undefined && exifDraft.yResolution !== undefined) {
        const emittedUnit: 1 | 2 | 3 = hasUserDpiOverride
          ? 2
          : (exifDraft.resolutionUnit ?? preservedSourceResolutionUnit?.unit ?? 2);
        exifDraft.resolutionUnit = emittedUnit;
        effectiveResolutionUnit = emittedUnit;

        const unitSuffix = emittedUnit === 3 ? " px/cm" : emittedUnit === 1 ? "" : " DPI";
        const resStatus = hasUserDpiOverride ? "user-supplied" : "synthetic-preset";
        const resContainer = hasUserDpiOverride ? "user" : "exif";

        if (!outputFields.some((f) => f.key === "EXIF:XResolution")) {
          if (!diff.some((d) => d.key === "EXIF:XResolution")) {
            diff.push({
              key: "EXIF:XResolution",
              category: "dimensions",
              sensitive: false,
              outputValue: `${exifDraft.xResolution}${unitSuffix}`,
              status: resStatus,
              reason: hasUserDpiOverride
                ? "User-supplied horizontal resolution written to EXIF block."
                : "Horizontal resolution synced into emitted EXIF block.",
            });
          }
          upsertOutputFieldByKey({
            key: "EXIF:XResolution",
            category: "dimensions",
            sensitive: false,
            value: String(exifDraft.xResolution),
            container: resContainer,
          });
        }

        if (!outputFields.some((f) => f.key === "EXIF:YResolution")) {
          if (!diff.some((d) => d.key === "EXIF:YResolution")) {
            diff.push({
              key: "EXIF:YResolution",
              category: "dimensions",
              sensitive: false,
              outputValue: `${exifDraft.yResolution}${unitSuffix}`,
              status: resStatus,
              reason: hasUserDpiOverride
                ? "User-supplied vertical resolution written to EXIF block."
                : "Vertical resolution synced into emitted EXIF block.",
            });
          }
          upsertOutputFieldByKey({
            key: "EXIF:YResolution",
            category: "dimensions",
            sensitive: false,
            value: String(exifDraft.yResolution),
            container: resContainer,
          });
        }

        if (preservedSourceResolutionUnit !== undefined) {
          const unitMatches = emittedUnit === preservedSourceResolutionUnit.unit;
          const outVal = unitMatches
            ? preservedSourceResolutionUnit.srcPreview
            : formatExifResolutionUnitLabel(emittedUnit);
          diff.push({
            key: "EXIF:ResolutionUnit",
            category: "dimensions",
            sensitive: false,
            sourceValue: preservedSourceResolutionUnit.srcPreview,
            outputValue: outVal,
            status: unitMatches ? "preserved" : "modified",
            reason: unitMatches
              ? "Preserved EXIF resolution unit."
              : "Overridden to inches (2) to match user-supplied DPI.",
          });
          upsertOutputFieldByKey({
            ...preservedSourceResolutionUnit.field,
            value: outVal,
            rawValue: String(emittedUnit),
            container: "exif",
          });
        } else {
          const unitLabel = formatExifResolutionUnitLabel(emittedUnit);
          diff.push({
            key: "EXIF:ResolutionUnit",
            category: "dimensions",
            sensitive: false,
            outputValue: unitLabel,
            status: resStatus,
            reason: hasUserDpiOverride
              ? "Resolution unit (inches) paired with user-supplied DPI in EXIF block."
              : "Default EXIF resolution unit emitted alongside resolution tags.",
          });
          upsertOutputFieldByKey({
            key: "EXIF:ResolutionUnit",
            category: "dimensions",
            sensitive: false,
            value: unitLabel,
            rawValue: String(emittedUnit),
            container: resContainer,
          });
        }
      } else {
        exifDraft.resolutionUnit = undefined;
        if (preservedSourceResolutionUnit !== undefined) {
          diff.push({
            key: "EXIF:ResolutionUnit",
            category: "dimensions",
            sensitive: false,
            sourceValue: preservedSourceResolutionUnit.srcPreview,
            status: "removed",
            reason: "EXIF ResolutionUnit omitted because no EXIF resolution tags are emitted.",
          });
        }
      }

      if (exifDraft.colorSpace === undefined) {
        exifDraft.colorSpace = "sRGB";
      }
      if (!outputFields.some((f) => f.key === "EXIF:ColorSpace")) {
        if (!diff.some((d) => d.key === "EXIF:ColorSpace")) {
          diff.push({
            key: "EXIF:ColorSpace",
            category: "color",
            sensitive: false,
            outputValue: exifDraft.colorSpace,
            status: "synthetic-preset",
            reason: "Default color space tag emitted in canonical EXIF block.",
          });
        }
        upsertOutputFieldByKey({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          value: exifDraft.colorSpace,
          container: "exif",
        });
      }

      const srcOrient = preservedSourceOrientation?.value;
      const targetOrientStr = String(targetOrientation);
      diff.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        sourceValue: srcOrient,
        outputValue: targetOrientStr,
        status: srcOrient === targetOrientStr ? "preserved" : srcOrient !== undefined ? "modified" : "synthetic-preset",
        reason:
          srcOrient === targetOrientStr
            ? `Orientation ${targetOrientStr} preserved.`
            : targetOrientation === 1
              ? "Post-transform consistency invariant: normalized to canonical orientation 1."
              : `Preserved unrotated image orientation ${targetOrientStr} (auto-orient disabled).`,
      });
      upsertOutputFieldByKey({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        value: targetOrientStr,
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
      upsertOutputFieldByKey({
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
      upsertOutputFieldByKey({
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
      effectivePpmX = ppm;
      effectivePpmY = ppm;
      effectiveResolutionUnit = 2;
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
        upsertOutputFieldByKey({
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
        const unitReason = dpiFromUser
          ? "User-supplied resolution synced to EXIF and JFIF APP0 density."
          : `Compatibility profile "${activeProfile.label}" DPI preset (non-attesting).`;
        const dpiContainer = dpiFromUser ? "user" : "profile";
        diff.push({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          outputValue: `${effectiveDpi} DPI`,
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          value: String(effectiveDpi),
          container: dpiContainer,
        });
        diff.push({
          key: "EXIF:YResolution",
          category: "dimensions",
          sensitive: false,
          outputValue: `${effectiveDpi} DPI`,
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:YResolution",
          category: "dimensions",
          sensitive: false,
          value: String(effectiveDpi),
          container: dpiContainer,
        });
        diff.push({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          outputValue: "2 (inches)",
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          value: "2 (inches)",
          rawValue: "2",
          container: dpiContainer,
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        upsertOutputFieldByKey({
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
        for (let di = diff.length - 1; di >= 0; di--) {
          if (diff[di]!.status === "synthetic-preset" && diff[di]!.key === outKey) {
            diff.splice(di, 1);
          }
        }
        diff.push({
          key: outKey,
          category: cat,
          sensitive: false,
          outputValue: preview,
          status: "user-supplied",
          reason: "Explicitly user-supplied compatibility field (non-attesting).",
        });
        upsertOutputFieldByKey({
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
        const keyLabel = isValidPngLatin1Text(userEntry.value)
          ? `PNG:tEXt:${bare}`
          : `PNG:iTXt:${bare}`;
        const bareLower = bare.toLowerCase();
        for (let di = diff.length - 1; di >= 0; di--) {
          const entry = diff[di]!;
          if (
            entry.status === "synthetic-preset" &&
            (entry.key.startsWith("PNG:tEXt:") || entry.key.startsWith("PNG:iTXt:")) &&
            stripKnownMetadataPrefix(entry.key).toLowerCase() === bareLower
          ) {
            diff.splice(di, 1);
          }
        }
        removePngTextOutputFieldByLowerKey(bareLower);
        diff.push({
          key: keyLabel,
          category: cat,
          sensitive: false,
          outputValue: preview,
          status: "user-supplied",
          reason: "Explicitly user-supplied PNG text field (non-attesting).",
        });
        upsertOutputFieldByKey({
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
    shouldBuildExif =
      targetFormat !== "bmp" &&
      (hasAnyExifField(exifDraft) ||
        targetOrientation !== 1 ||
        (targetFormat === "jpeg" && effectiveDpi !== undefined));

    if (shouldBuildExif) {
      if (
        effectiveDpi !== undefined &&
        exifDraft.xResolution === undefined &&
        exifDraft.yResolution === undefined
      ) {
        exifDraft.xResolution = effectiveDpi;
        exifDraft.yResolution = effectiveDpi;
        exifDraft.resolutionUnit = 2;
        const dpiStatus = dpiFromUser ? "user-supplied" : "synthetic-preset";
        const dpiContainer = dpiFromUser ? "user" : "profile";
        const unitReason = dpiFromUser
          ? "User-supplied resolution synced to emitted EXIF block."
          : `Compatibility profile "${activeProfile.label}" DPI synced to emitted EXIF block (non-attesting).`;
        diff.push({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          outputValue: `${effectiveDpi} DPI`,
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:XResolution",
          category: "dimensions",
          sensitive: false,
          value: String(effectiveDpi),
          container: dpiContainer,
        });
        diff.push({
          key: "EXIF:YResolution",
          category: "dimensions",
          sensitive: false,
          outputValue: `${effectiveDpi} DPI`,
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:YResolution",
          category: "dimensions",
          sensitive: false,
          value: String(effectiveDpi),
          container: dpiContainer,
        });
        diff.push({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          outputValue: "2 (inches)",
          status: dpiStatus,
          reason: unitReason,
        });
        upsertOutputFieldByKey({
          key: "EXIF:ResolutionUnit",
          category: "dimensions",
          sensitive: false,
          value: "2 (inches)",
          rawValue: "2",
          container: dpiContainer,
        });
      }

      if (exifDraft.colorSpace === undefined) {
        exifDraft.colorSpace = "sRGB";
      }
      if (!outputFields.some((f) => f.key === "EXIF:ColorSpace")) {
        diff.push({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          outputValue: exifDraft.colorSpace,
          status: "synthetic-preset",
          reason: "Default color space tag emitted in canonical EXIF block.",
        });
        upsertOutputFieldByKey({
          key: "EXIF:ColorSpace",
          category: "color",
          sensitive: false,
          value: exifDraft.colorSpace,
          container: "exif",
        });
      }
      const targetOrientStr = String(targetOrientation);
      diff.push({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        outputValue: targetOrientStr,
        status: "synthetic-preset",
        reason:
          targetOrientation === 1
            ? "Post-transform consistency invariant: canonical orientation 1."
            : `Preserved unrotated image orientation ${targetOrientStr} (auto-orient disabled).`,
      });
      upsertOutputFieldByKey({
        key: "EXIF:Orientation",
        category: "dimensions",
        sensitive: false,
        value: targetOrientStr,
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
      upsertOutputFieldByKey({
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
      upsertOutputFieldByKey({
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

  if (shouldBuildExif) {
    const writeFields: ExifWriteFields = {
      imageDescription: exifDraft.imageDescription,
      make: exifDraft.make,
      model: exifDraft.model,
      software: exifDraft.software,
      dateTime: exifDraft.dateTime,
      artist: exifDraft.artist,
      copyright: exifDraft.copyright,
      xResolution: exifDraft.xResolution,
      yResolution: exifDraft.yResolution,
      resolutionUnit:
        exifDraft.xResolution !== undefined && exifDraft.yResolution !== undefined
          ? (exifDraft.resolutionUnit ?? 2)
          : undefined,
      colorSpace: exifDraft.colorSpace ?? "sRGB",
    };

    const tiffRes = buildExifTiff(writeFields, {
      outputWidth,
      outputHeight,
      orientation: targetOrientation,
    });
    if (!tiffRes.ok) return tiffRes;
    exifTiffBytes = tiffRes.value;

    if (targetFormat === "jpeg") {
      const app1Res = wrapExifApp1(exifTiffBytes);
      if (!app1Res.ok) return app1Res;
      exifApp1Bytes = app1Res.value;
    }
  }

  const finalPpmX =
    effectivePpmX ??
    effectivePpmY ??
    (effectiveDpi !== undefined ? dpiToPixelsPerMeter(effectiveDpi) : undefined);
  const finalPpmY = effectivePpmY ?? effectivePpmX ?? finalPpmX;

  if (targetFormat === "png") {
    const chunksRes = buildPngAncillaryChunks({
      srgbIntent: includePngSrgb ? pngSrgbIntent : undefined,
      gamma: pngGamma,
      dpi: finalPpmX === undefined ? effectiveDpi : undefined,
      pixelsPerMeterX: finalPpmX,
      pixelsPerMeterY: finalPpmY,
      exifTiffBytes,
      textEntries: pngTextEntries.length > 0 ? pngTextEntries : undefined,
    });
    if (!chunksRes.ok) return chunksRes;
    pngAncillaryChunks = chunksRes.value;
  }

  return ok({
    mode,
    targetFormat,
    outputFields,
    diff,
    warnings,
    dpi: effectiveDpi,
    pixelsPerMeter: finalPpmX,
    pixelsPerMeterX: finalPpmX,
    pixelsPerMeterY: finalPpmY,
    resolutionUnit: effectiveResolutionUnit,
    exifTiffBytes,
    exifApp1Bytes,
    pngAncillaryChunks,
    disclosureNotice,
  });
}
