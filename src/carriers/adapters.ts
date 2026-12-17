/**
 * Concrete PNG, BMP, and JPEG `CarrierAdapter` implementations, magic-byte
 * format auto-detection, and unified inspect/decode/embed/extract pipelines
 * for GhostEnvelope v2 (docs/CARRIER_FORMATS.md §§1–5).
 *
 * Security & architectural invariants:
 * - Zero Canvas, DOM, storage, or network dependencies (Tor Browser Safer & I2P safe).
 * - Encrypt-first gate: rejects any payload failing full outer `GENV` v1 or v2
 *   framing validation before decoding or mutating carriers.
 * - Rejects cross-realm `SharedArrayBuffer` inputs fail-closed (`UNSUPPORTED_FORMAT`).
 * - Preserves the lossless Direct Huffman-Domain JPEG path (`pathUsed: "direct"`)
 *   when source and target are JPEG with no transform/quality/subsampling change
 *   and all `CARRIER_FORMATS.md` §5.2 preconditions hold.
 * - Runs EXIF orientation normalization, crop, resize, and metadata export planning
 *   strictly BEFORE steganographic embedding, and wipes all intermediate RGBA8
 *   working buffers in `finally`.
 * - Every embedded output passes mandatory local round-trip verification before return.
 */

import {
  decodeBmpToRgba8,
  matchesBmpMagic,
  type BmpInfo,
} from "../bmp/index.js";
import {
  dctToRgba8,
  decodeJpegDct,
  decodeJpegToRgba8,
  matchesJpegMagic,
  validateJpegQuality,
  type DecodedJpegDct,
} from "../jpeg/index.js";
import {
  extractPngMetadataFields,
  pixelsPerMeterToDpi,
  planMetadataExport,
  type MetadataExportPlan,
  type MetadataField,
} from "../metadata/index.js";
import { decodePngToRgba8, type PngCompressionLevel } from "../png/index.js";
import {
  PNG_MAGIC,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import {
  countEligibleOpaquePixels,
  embedEnvelopeInOwnedJpegDct,
  embedEnvelopeInOwnedRgba8ToBmp,
  embedEnvelopeInOwnedRgba8ToJpeg,
  embedEnvelopeInOwnedRgba8ToPng,
  extractEnvelopeFromBmp,
  extractEnvelopeFromJpeg,
  extractEnvelopeFromPng,
  inspectBmpCarrier,
  inspectJpegCarrier,
  inspectPngCarrier,
  isDirectJpegPathEligible,
  validateGes1Envelope,
  validateGes1LsbDepth,
  validateGes1PlacementOptions,
  type StegoProgressCallback,
} from "../stego/index.js";
import { resolveTargetDimensions, transformRgba8 } from "./image-ops.js";
import type {
  CarrierAdapter,
  CarrierCodecCallOptions,
  CarrierEmbedResult,
  CarrierExportOptions,
  CarrierExtractResult,
  CarrierInspection,
  DecodedRgbaImage,
  QualifiedCarrierFormat,
} from "./types.js";

const DEFAULT_STRIP_ALL_PLAN: MetadataExportPlan = Object.freeze({ mode: "strip-all" });

const VALID_PNG_COMPRESSION_LEVELS: ReadonlySet<number> = new Set([0, 3, 6, 9]);
const MAX_CARRIER_DURATION_MS = 90_000;

function remainingCarrierDurationMs(deadlineMs: number | undefined): number | undefined {
  if (deadlineMs === undefined) return undefined;
  const rem = Math.floor(deadlineMs - performance.now());
  return rem < 1 ? 0 : Math.min(MAX_CARRIER_DURATION_MS, rem);
}

function resolveCodecCallOpts(
  signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  fallbackMaxDurationMs?: number,
): { readonly signal?: AbortSignal; readonly maxDurationMs?: number } {
  if (
    signalOrOpts !== undefined &&
    signalOrOpts !== null &&
    typeof signalOrOpts === "object" &&
    !(signalOrOpts instanceof AbortSignal) &&
    !("aborted" in signalOrOpts)
  ) {
    return {
      signal: signalOrOpts.signal,
      maxDurationMs: signalOrOpts.maxDurationMs ?? fallbackMaxDurationMs,
    };
  }
  return {
    signal: signalOrOpts as AbortSignal | undefined,
    maxDurationMs: fallbackMaxDurationMs,
  };
}

function wipeDctBlocks(dct?: DecodedJpegDct): void {
  if (!dct) return;
  for (const comp of dct.components) {
    comp.blocks.fill(0);
  }
}

function checkInputBytes(bytes: Uint8Array, label: string): Result<Uint8Array> {
  if (!isUint8Array(bytes)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", `${label} input must be a Uint8Array.`);
  }
  if (isSharedBuffer(bytes)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "SharedArrayBuffer input is not supported.");
  }
  return ok(bytes);
}

function isQualifiedCarrierFormat(value: unknown): value is QualifiedCarrierFormat {
  return value === "png" || value === "bmp" || value === "jpeg";
}

function adaptStegoProgress(
  onProgress?: (fraction: number, stage: string) => void,
): StegoProgressCallback | undefined {
  if (!onProgress) return undefined;
  return (percent, stage) => {
    const clamped = Math.max(0, Math.min(1, percent / 100));
    onProgress(clamped, stage);
  };
}

function extractBmpMetadataFields(info: Pick<BmpInfo, "pixelsPerMeterX" | "pixelsPerMeterY">): MetadataField[] {
  const fields: MetadataField[] = [];
  if (info.pixelsPerMeterX > 0 || info.pixelsPerMeterY > 0) {
    const ppmX = info.pixelsPerMeterX;
    const ppmY = info.pixelsPerMeterY;
    const dpiX = ppmX > 0 ? pixelsPerMeterToDpi(ppmX) : undefined;
    const dpiY = ppmY > 0 ? pixelsPerMeterToDpi(ppmY) : undefined;
    fields.push({
      key: "BMP:Density",
      category: "dimensions",
      sensitive: false,
      value:
        dpiX !== undefined && dpiY !== undefined
          ? `${ppmX}x${ppmY} px/m (${dpiX}x${dpiY} DPI)`
          : `${ppmX}x${ppmY} px/m`,
      rawValue: dpiX !== undefined ? String(dpiX) : undefined,
      container: "bmp-dib",
    });
  }
  return fields;
}

function formatPngColorSummary(
  colorType: 0 | 2 | 3 | 4 | 6,
  bitDepth: number,
  interlaced: boolean,
  hasTransparency: boolean,
): string {
  let base: string;
  switch (colorType) {
    case 0:
      base = hasTransparency ? "Grayscale + tRNS" : "Grayscale";
      break;
    case 2:
      base = hasTransparency ? "RGB + tRNS" : "RGB";
      break;
    case 3:
      base = hasTransparency ? "Indexed + tRNS" : "Indexed";
      break;
    case 4:
      base = "Grayscale + Alpha";
      break;
    case 6:
      base = "RGBA";
      break;
  }
  return `${base} ${bitDepth}-bit${interlaced ? " interlaced" : ""}`;
}

function formatBmpColorSummary(
  bitCount: number,
  compression: 0 | 3 | 6,
  hasAlpha: boolean,
): string {
  const compName =
    compression === 0 ? "BI_RGB" : compression === 3 ? "BI_BITFIELDS" : "BI_ALPHABITFIELDS";
  const channels = bitCount <= 8 ? "Indexed" : hasAlpha ? "BGRA" : "BGR";
  return `${bitCount}-bit ${channels} BMP (${compName})`;
}

function formatJpegColorSummary(
  frameType: string,
  colorSpace: "grayscale" | "ycbcr" | "rgb",
  subsampling: string,
): string {
  const csName =
    colorSpace === "grayscale" ? "Grayscale" : colorSpace === "rgb" ? "RGB" : "YCbCr";
  return `${frameType} ${csName} (${subsampling})`;
}

/**
 * Match the 8-byte PNG signature (`89 50 4E 47 0D 0A 1A 0A`).
 * Rejects non-Uint8Array and SharedArrayBuffer inputs safely.
 */
export function matchesPngMagic(bytes: Uint8Array): boolean {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) return false;
  if (bytes.length < PNG_MAGIC.length) return false;
  for (let i = 0; i < PNG_MAGIC.length; i++) {
    if (bytes[i] !== PNG_MAGIC[i]) return false;
  }
  return true;
}

/**
 * Auto-detect a qualified GhostEnvelope carrier format (`"png"`, `"bmp"`, or `"jpeg"`)
 * strictly from magic bytes. Returns `null` for unknown, truncated, or shared inputs.
 */
export function detectCarrierFormat(bytes: Uint8Array): QualifiedCarrierFormat | null {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) return null;
  if (matchesPngMagic(bytes)) return "png";
  if (matchesBmpMagic(bytes)) return "bmp";
  if (matchesJpegMagic(bytes)) return "jpeg";
  return null;
}

// --- Unified Embed Pipeline (shared by adapters and `embedEnvelopeInCarrier`) ---

function runUnifiedCarrierEmbed(
  sourceBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  options: CarrierExportOptions,
  onProgress?: (fraction: number, stage: string) => void,
  signal?: AbortSignal,
): Result<CarrierEmbedResult> {
  if (signal?.aborted) {
    return err("CANCELLED", "EMBED_CANCELLED", "Carrier embedding cancelled.");
  }

  const srcCheck = checkInputBytes(sourceBytes, "Carrier source");
  if (!srcCheck.ok) return srcCheck;

  // Encrypt-first gate: validate outer GENV v1/v2 framing BEFORE decoding carrier.
  const envCheck = validateGes1Envelope(envelopeBytes);
  if (!envCheck.ok) return envCheck;
  const envelope = envCheck.value;

  if (options === null || typeof options !== "object") {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_STEGO_OPTIONS",
      "Carrier export options must be an object.",
    );
  }
  if (!isQualifiedCarrierFormat(options.format)) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_CARRIER_FORMAT",
      "Target carrier format must be png, bmp, or jpeg.",
    );
  }

  // Validate placementKey and format-specific options fail-closed up front.
  const placementCheck = validateGes1PlacementOptions(undefined, options.placementKey);
  if (!placementCheck.ok) return placementCheck;

  let lsbDepth: 1 | 2 = 1;
  if (options.format === "png" || options.format === "bmp") {
    const lsbRes = validateGes1LsbDepth(options.lsbDepth);
    if (!lsbRes.ok) return lsbRes;
    lsbDepth = lsbRes.value;
  }

  let pngCompressionLevel: PngCompressionLevel | undefined;
  if (options.format === "png" && options.pngCompressionLevel !== undefined) {
    if (!VALID_PNG_COMPRESSION_LEVELS.has(options.pngCompressionLevel)) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_PNG_COMPRESSION_LEVEL",
        "PNG compression level must be 0, 3, 6, or 9.",
      );
    }
    pngCompressionLevel = options.pngCompressionLevel;
  }

  if (options.jpegQuality !== undefined) {
    const qRes = validateJpegQuality(options.jpegQuality);
    if (!qRes.ok) return qRes;
  }
  if (
    options.jpegSubsampling !== undefined &&
    options.jpegSubsampling !== "4:4:4" &&
    options.jpegSubsampling !== "4:2:0"
  ) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_SUBSAMPLING",
      "JPEG chroma subsampling must be '4:2:0' or '4:4:4'.",
    );
  }
  if (
    options.maxDurationMs !== undefined &&
    (typeof options.maxDurationMs !== "number" ||
      !Number.isSafeInteger(options.maxDurationMs) ||
      options.maxDurationMs < 1 ||
      options.maxDurationMs > MAX_CARRIER_DURATION_MS)
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_LIMITS",
      "Codec maxDurationMs must be a positive integer within bounds.",
    );
  }

  // Single cumulative monotonic deadline shared across decode / transform / embed / encode / verify.
  const deadlineMs =
    options.maxDurationMs !== undefined ? performance.now() + options.maxDurationMs : undefined;

  const sourceFormat = detectCarrierFormat(sourceBytes);
  if (sourceFormat === null) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_CARRIER_FORMAT",
      "Unsupported source carrier format. Supported formats are PNG, BMP, and JPEG.",
    );
  }

  const metadataPlanInput: MetadataExportPlan = options.metadataPlan ?? DEFAULT_STRIP_ALL_PLAN;
  const stegoProgress = adaptStegoProgress(onProgress);

  const hasCropOrResize =
    options.transform?.crop !== undefined ||
    options.transform?.targetWidth !== undefined ||
    options.transform?.targetHeight !== undefined;

  // --- Decode source & inspect source metadata ---
  let decodedRgba: Uint8Array | undefined;
  let transformedRgba: Uint8Array | undefined;

  try {
    let srcWidth: number;
    let srcHeight: number;
    let sourceFields: readonly MetadataField[];
    let sourceExifOrientation: number | undefined;

    if (sourceFormat === "jpeg") {
      onProgress?.(0.05, "decoding");
      const decodeBudget = remainingCarrierDurationMs(deadlineMs);
      if (decodeBudget !== undefined && decodeBudget < 1) {
        return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Carrier decoding time limit exceeded.");
      }
      const dctRes = decodeJpegDct(sourceBytes, {
        signal,
        maxDurationMs: decodeBudget,
        tolerantExif: metadataPlanInput.mode === "strip-all",
      });
      if (!dctRes.ok) return dctRes;
      let dct: DecodedJpegDct | undefined = dctRes.value;

      try {
        // Fast Direct JPEG Path: zero re-quantization loss when all §5.2 preconditions hold!
        const directEligible =
          options.format === "jpeg" &&
          isDirectJpegPathEligible(dct, {
            applyExifOrientation: options.transform?.applyExifOrientation,
            hasTransform: hasCropOrResize,
            jpegQuality: options.jpegQuality,
            jpegSubsampling: options.jpegSubsampling,
          });

        if (directEligible) {
          const planRes = planMetadataExport(dct.metadataFields, {
            ...metadataPlanInput,
            targetFormat: "jpeg",
            outputWidth: dct.width,
            outputHeight: dct.height,
            preservedOrientation:
              options.transform?.applyExifOrientation === false ? dct.exifOrientation : 1,
          });
          if (!planRes.ok) return planRes;
          const planned = planRes.value;

          const directBudget = remainingCarrierDurationMs(deadlineMs);
          if (directBudget !== undefined && directBudget < 1) {
            return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Carrier embedding time limit exceeded.");
          }

          const embedRes = embedEnvelopeInOwnedJpegDct(
            dct,
            envelope,
            {
              placementKey: options.placementKey,
              applyExifOrientation: options.transform?.applyExifOrientation,
              dpi: planned.exifApp1Bytes ? undefined : planned.dpi,
              exifApp1Bytes: planned.exifApp1Bytes,
            },
            { signal, maxDurationMs: directBudget },
            stegoProgress,
          );
          if (embedRes.ok) {
            dct = undefined;
          }
          if (!embedRes.ok) return embedRes;

          return ok({
            format: "jpeg",
            outputBytes: embedRes.value.outputJpeg,
            width: embedRes.value.width,
            height: embedRes.value.height,
            maxCapacityBytes: embedRes.value.capacityMaxBytes,
            embeddedBytes: embedRes.value.capacityUsedBytes,
            utilizationPercent: embedRes.value.utilizationPercent,
            qualityMetric: {
              kind: "modified-dct-coeffs",
              value: embedRes.value.modifiedCoeffs,
            },
            metadataDiff: planned.diff,
            metadataWarnings: planned.warnings,
            roundTripVerified: true,
          });
        }

        const idctBudget = remainingCarrierDurationMs(deadlineMs);
        if (idctBudget !== undefined && idctBudget < 1) {
          return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Carrier decoding time limit exceeded.");
        }

        // General / Cross-Format / Transform Path starting from decoded JPEG DCT grid.
        const rgbaRes = dctToRgba8(dct, {
          signal,
          maxDurationMs: idctBudget,
        });
        if (!rgbaRes.ok) return rgbaRes;
        srcWidth = rgbaRes.value.width;
        srcHeight = rgbaRes.value.height;
        decodedRgba = rgbaRes.value.rgba;
        sourceFields = dct.metadataFields;
        sourceExifOrientation = dct.exifOrientation;
      } finally {
        wipeDctBlocks(dct);
        dct = undefined;
      }
    } else if (sourceFormat === "png") {
      onProgress?.(0.05, "decoding");
      const decodeBudget = remainingCarrierDurationMs(deadlineMs);
      if (decodeBudget !== undefined && decodeBudget < 1) {
        return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Carrier decoding time limit exceeded.");
      }
      const decodeRes = decodePngToRgba8(sourceBytes, {
        signal,
        maxDurationMs: decodeBudget,
      });
      if (!decodeRes.ok) return decodeRes;

      srcWidth = decodeRes.value.width;
      srcHeight = decodeRes.value.height;
      decodedRgba = decodeRes.value.rgba;

      if (decodeRes.value.ancillaryChunkTypes.length === 0) {
        sourceFields = [];
        sourceExifOrientation = undefined;
      } else {
        const metaRes = extractPngMetadataFields(sourceBytes, {
          signal,
          skipCrc: true,
          tolerantAncillary: true,
        });
        if (metaRes.ok) {
          sourceFields = metaRes.value.fields;
          sourceExifOrientation = metaRes.value.exif?.orientation;
        } else if (metadataPlanInput.mode === "strip-all") {
          sourceFields = decodeRes.value.ancillaryChunkTypes.map((chunkType) => ({
            key: `PNG:${chunkType}`,
            category: "descriptive",
            sensitive: true,
            value: "stripped ancillary PNG chunk",
            container: "png-ancillary",
          }));
          sourceExifOrientation = undefined;
        } else {
          return metaRes;
        }
      }
    } else {
      // sourceFormat === "bmp"
      onProgress?.(0.05, "decoding");
      if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
        return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Carrier decoding time limit exceeded.");
      }
      const decodeRes = decodeBmpToRgba8(sourceBytes, { signal });
      if (!decodeRes.ok) return decodeRes;

      srcWidth = decodeRes.value.width;
      srcHeight = decodeRes.value.height;
      decodedRgba = decodeRes.value.rgba;
      sourceFields = extractBmpMetadataFields(decodeRes.value.info);
      sourceExifOrientation = undefined;
    }

    onProgress?.(0.15, "decoding");

    // Step 1: Apply pre-embed RGBA8 transforms (EXIF orientation + optional crop + optional resize).
    // Skip transformRgba8 entirely when the requested transform is a validated no-op (avoids a 64 MiB copy).
    let outWidth = srcWidth;
    let outHeight = srcHeight;
    let workingRgba = decodedRgba;

    if (options.transform !== undefined && (options.transform === null || typeof options.transform !== "object")) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_TRANSFORM_OPTIONS",
        "Image transform options must be an object.",
      );
    }

    const applyOrientation = options.transform?.applyExifOrientation !== false;
    if (applyOrientation && sourceExifOrientation !== undefined) {
      if (
        !Number.isSafeInteger(sourceExifOrientation) ||
        sourceExifOrientation < 1 ||
        sourceExifOrientation > 8
      ) {
        return err(
          "MALFORMED_CARRIER",
          "INVALID_EXIF_ORIENTATION",
          "EXIF orientation must be an integer between 1 and 8.",
        );
      }
    }
    const needsOrientation =
      applyOrientation && sourceExifOrientation !== undefined && sourceExifOrientation !== 1;

    const cropOpt = options.transform?.crop;
    const isFullFrameNoOpCrop =
      cropOpt !== undefined &&
      cropOpt !== null &&
      typeof cropOpt === "object" &&
      cropOpt.x === 0 &&
      cropOpt.y === 0 &&
      cropOpt.width === srcWidth &&
      cropOpt.height === srcHeight;
    const needsCrop = cropOpt !== undefined && !isFullFrameNoOpCrop;

    let needsResize = false;
    if (
      !needsOrientation &&
      !needsCrop &&
      (options.transform?.targetWidth !== undefined || options.transform?.targetHeight !== undefined)
    ) {
      const dimRes = resolveTargetDimensions(
        srcWidth,
        srcHeight,
        options.transform.targetWidth,
        options.transform.targetHeight,
        options.transform.preserveAspectRatio !== false,
      );
      if (!dimRes.ok) return dimRes;
      needsResize = dimRes.value.width !== srcWidth || dimRes.value.height !== srcHeight;
    }

    const needsTransformPass = needsOrientation || needsCrop || needsResize;

    if (needsTransformPass) {
      const txRes = transformRgba8(
        srcWidth,
        srcHeight,
        decodedRgba,
        options.transform,
        sourceExifOrientation,
        signal,
        undefined,
        deadlineMs,
      );
      // Wipe original decoded buffer immediately before checking transform result.
      wipeBytes(decodedRgba);
      decodedRgba = undefined;
      if (!txRes.ok) return txRes;
      outWidth = txRes.value.width;
      outHeight = txRes.value.height;
      transformedRgba = txRes.value.rgba;
      workingRgba = transformedRgba;
    }

    if (signal?.aborted) {
      return err("CANCELLED", "EMBED_CANCELLED", "Carrier embedding cancelled.");
    }
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Carrier embedding time limit exceeded.");
    }

    // Step 2: Plan metadata export against post-transform dimensions & target format.
    const planRes = planMetadataExport(sourceFields, {
      ...metadataPlanInput,
      targetFormat: options.format,
      outputWidth: outWidth,
      outputHeight: outHeight,
      preservedOrientation:
        options.transform?.applyExifOrientation === false ? sourceExifOrientation : 1,
    });
    if (!planRes.ok) return planRes;
    const planned = planRes.value;

    const embedBudget = remainingCarrierDurationMs(deadlineMs);
    if (embedBudget !== undefined && embedBudget < 1) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Carrier embedding time limit exceeded.");
    }

    // Step 3: Dispatch to target format stego encoder (+ mandatory local round-trip verify).
    if (options.format === "png") {
      const owned = workingRgba;
      if (owned === decodedRgba) decodedRgba = undefined;
      if (owned === transformedRgba) transformedRgba = undefined;

      const embedRes = embedEnvelopeInOwnedRgba8ToPng(
        outWidth,
        outHeight,
        owned,
        envelope,
        {
          lsbDepth,
          placementKey: options.placementKey,
          compressionLevel: pngCompressionLevel,
          ancillaryChunks:
            planned.pngAncillaryChunks && planned.pngAncillaryChunks.length > 0
              ? planned.pngAncillaryChunks
              : undefined,
        },
        { signal, maxDurationMs: embedBudget },
        stegoProgress,
      );
      if (!embedRes.ok) return embedRes;

      return ok({
        format: "png",
        outputBytes: embedRes.value.outputPng,
        width: embedRes.value.width,
        height: embedRes.value.height,
        maxCapacityBytes: embedRes.value.capacityMaxBytes,
        embeddedBytes: embedRes.value.capacityUsedBytes,
        utilizationPercent: embedRes.value.utilizationPercent,
        qualityMetric: {
          kind: "psnr-db",
          value: embedRes.value.psnrDb,
        },
        metadataDiff: planned.diff,
        metadataWarnings: planned.warnings,
        roundTripVerified: true,
      });
    }

    if (options.format === "bmp") {
      const owned = workingRgba;
      if (owned === decodedRgba) decodedRgba = undefined;
      if (owned === transformedRgba) transformedRgba = undefined;

      const embedRes = embedEnvelopeInOwnedRgba8ToBmp(
        outWidth,
        outHeight,
        owned,
        envelope,
        {
          lsbDepth,
          placementKey: options.placementKey,
          pixelsPerMeterX: planned.pixelsPerMeterX ?? planned.pixelsPerMeter,
          pixelsPerMeterY: planned.pixelsPerMeterY ?? planned.pixelsPerMeter,
        },
        { signal, maxDurationMs: embedBudget },
        stegoProgress,
      );
      if (!embedRes.ok) return embedRes;

      return ok({
        format: "bmp",
        outputBytes: embedRes.value.outputBmp,
        width: embedRes.value.width,
        height: embedRes.value.height,
        maxCapacityBytes: embedRes.value.capacityMaxBytes,
        embeddedBytes: embedRes.value.capacityUsedBytes,
        utilizationPercent: embedRes.value.utilizationPercent,
        qualityMetric: {
          kind: "psnr-db",
          value: embedRes.value.psnrDb,
        },
        metadataDiff: planned.diff,
        metadataWarnings: planned.warnings,
        roundTripVerified: true,
      });
    }

    // options.format === "jpeg" (transcode path: PNG/BMP source, or transformed/oriented/re-quality JPEG)
    const owned = workingRgba;
    if (owned === decodedRgba) decodedRgba = undefined;
    if (owned === transformedRgba) transformedRgba = undefined;

    const embedRes = embedEnvelopeInOwnedRgba8ToJpeg(
      outWidth,
      outHeight,
      owned,
      envelope,
      {
        placementKey: options.placementKey,
        jpegQuality: options.jpegQuality,
        jpegSubsampling: options.jpegSubsampling,
        dpi: planned.exifApp1Bytes ? undefined : planned.dpi,
        exifApp1Bytes: planned.exifApp1Bytes,
      },
      { signal, maxDurationMs: embedBudget },
      stegoProgress,
    );
    if (!embedRes.ok) return embedRes;

    return ok({
      format: "jpeg",
      outputBytes: embedRes.value.outputJpeg,
      width: embedRes.value.width,
      height: embedRes.value.height,
      maxCapacityBytes: embedRes.value.capacityMaxBytes,
      embeddedBytes: embedRes.value.capacityUsedBytes,
      utilizationPercent: embedRes.value.utilizationPercent,
      qualityMetric: {
        kind: "modified-dct-coeffs",
        value: embedRes.value.modifiedCoeffs,
      },
      metadataDiff: planned.diff,
      metadataWarnings: planned.warnings,
      roundTripVerified: true,
    });
  } finally {
    wipeBytes(decodedRgba, transformedRgba);
  }
}

// --- Concrete Carrier Adapters ---

export const pngCarrierAdapter: CarrierAdapter = Object.freeze({
  format: "png",
  mimeType: "image/png",
  extensions: Object.freeze([".png"]),

  matchesMagic: matchesPngMagic,

  inspect(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<CarrierInspection> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "INSPECT_CANCELLED", "PNG carrier inspection cancelled.");
    }
    const check = checkInputBytes(bytes, "PNG");
    if (!check.ok) return check;

    const inspRes = inspectPngCarrier(bytes, callOpts);
    if (!inspRes.ok) return inspRes;
    const insp = inspRes.value;

    let metadataSummary: readonly MetadataField[] = [];
    let exifOrientation: number | undefined;
    if (insp.ancillaryChunks.length > 0) {
      const metaRes = extractPngMetadataFields(bytes, {
        signal: callOpts.signal,
        skipCrc: true,
        tolerantAncillary: true,
      });
      if (!metaRes.ok) return metaRes;
      metadataSummary = metaRes.value.fields;
      exifOrientation = metaRes.value.exif?.orientation;
    }

    const hasTransparency = insp.eligiblePixels < insp.width * insp.height;
    const hasAlpha = insp.colorType === 4 || insp.colorType === 6 || hasTransparency;

    return ok({
      format: "png",
      width: insp.width,
      height: insp.height,
      fileBytes: bytes.byteLength,
      hasAlpha,
      bitDepth: insp.bitDepth,
      colorSummary: formatPngColorSummary(
        insp.colorType,
        insp.bitDepth,
        insp.interlaced,
        hasTransparency,
      ),
      capacityBytes: {
        primary: insp.capacity1BitBytes,
        extended: insp.capacity2BitBytes,
      },
      metadataSummary,
      ...(exifOrientation !== undefined ? { exifOrientation } : {}),
      hasStandardStegoHeader: insp.hasStandardStegoHeader,
      eligibleUnits: insp.eligiblePixels,
    });
  },

  decodeToRgba8(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<DecodedRgbaImage> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "DECODE_CANCELLED", "PNG decode cancelled.");
    }
    const check = checkInputBytes(bytes, "PNG");
    if (!check.ok) return check;

    const decodeRes = decodePngToRgba8(bytes, callOpts);
    if (!decodeRes.ok) return decodeRes;

    const { width, height, rgba, info, ancillaryChunkTypes } = decodeRes.value;
    let exifOrientation: number | undefined;
    if (ancillaryChunkTypes.includes("eXIf")) {
      const metaRes = extractPngMetadataFields(bytes, {
        signal: callOpts.signal,
        skipCrc: true,
        tolerantAncillary: true,
      });
      if (metaRes.ok) {
        exifOrientation = metaRes.value.exif?.orientation;
      }
    }

    const hasAlpha =
      info.colorType === 4 ||
      info.colorType === 6 ||
      countEligibleOpaquePixels(rgba) < width * height;

    return ok({
      width,
      height,
      rgba,
      hasAlpha,
      sourceFormat: "png",
      ...(exifOrientation !== undefined ? { exifOrientation } : {}),
    });
  },

  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<CarrierEmbedResult> {
    if (options === null || typeof options !== "object" || options.format !== "png") {
      return err(
        "UNSUPPORTED_FORMAT",
        "CARRIER_FORMAT_MISMATCH",
        "PNG carrier adapter requires options.format === 'png'.",
      );
    }
    return runUnifiedCarrierEmbed(sourceBytes, envelopeBytes, options, onProgress, signal);
  },

  extract(
    carrierBytes: Uint8Array,
    options?: {
      readonly placementKey?: string;
      readonly signal?: AbortSignal;
      readonly maxDurationMs?: number;
    },
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<CarrierExtractResult> {
    if (options?.signal?.aborted) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "PNG extraction cancelled.");
    }
    const check = checkInputBytes(carrierBytes, "PNG");
    if (!check.ok) return check;

    const extractRes = extractEnvelopeFromPng(
      carrierBytes,
      options?.placementKey !== undefined ? { placementKey: options.placementKey } : undefined,
      { signal: options?.signal, maxDurationMs: options?.maxDurationMs },
      adaptStegoProgress(onProgress),
    );
    if (!extractRes.ok) return extractRes;
    onProgress?.(1, "extracting");

    return ok({
      format: "png",
      envelopeBytes: extractRes.value.envelopeBytes,
      placementMode: extractRes.value.placement,
      bitsPerUnit: extractRes.value.lsbDepth,
    });
  },
});

export const bmpCarrierAdapter: CarrierAdapter = Object.freeze({
  format: "bmp",
  mimeType: "image/bmp",
  extensions: Object.freeze([".bmp"]),

  matchesMagic: matchesBmpMagic,

  inspect(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<CarrierInspection> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "INSPECT_CANCELLED", "BMP carrier inspection cancelled.");
    }
    const check = checkInputBytes(bytes, "BMP");
    if (!check.ok) return check;

    const inspRes = inspectBmpCarrier(bytes, {
      signal: callOpts.signal,
      maxDurationMs: callOpts.maxDurationMs,
    });
    if (!inspRes.ok) return inspRes;
    const insp = inspRes.value;

    return ok({
      format: "bmp",
      width: insp.width,
      height: insp.height,
      fileBytes: insp.fileBytes,
      hasAlpha: insp.hasAlpha,
      bitDepth: insp.bitCount,
      colorSummary: formatBmpColorSummary(insp.bitCount, insp.compression, insp.hasAlpha),
      capacityBytes: {
        primary: insp.capacity1BitBytes,
        extended: insp.capacity2BitBytes,
      },
      metadataSummary: extractBmpMetadataFields(insp),
      hasStandardStegoHeader: insp.hasStandardStegoHeader,
      eligibleUnits: insp.eligiblePixels,
    });
  },

  decodeToRgba8(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<DecodedRgbaImage> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "DECODE_CANCELLED", "BMP decode cancelled.");
    }
    const check = checkInputBytes(bytes, "BMP");
    if (!check.ok) return check;

    const decodeRes = decodeBmpToRgba8(bytes, { signal: callOpts.signal });
    if (!decodeRes.ok) return decodeRes;

    return ok({
      width: decodeRes.value.width,
      height: decodeRes.value.height,
      rgba: decodeRes.value.rgba,
      hasAlpha: decodeRes.value.hasAlpha,
      sourceFormat: "bmp",
    });
  },

  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<CarrierEmbedResult> {
    if (options === null || typeof options !== "object" || options.format !== "bmp") {
      return err(
        "UNSUPPORTED_FORMAT",
        "CARRIER_FORMAT_MISMATCH",
        "BMP carrier adapter requires options.format === 'bmp'.",
      );
    }
    return runUnifiedCarrierEmbed(sourceBytes, envelopeBytes, options, onProgress, signal);
  },

  extract(
    carrierBytes: Uint8Array,
    options?: {
      readonly placementKey?: string;
      readonly signal?: AbortSignal;
      readonly maxDurationMs?: number;
    },
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<CarrierExtractResult> {
    if (options?.signal?.aborted) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "BMP extraction cancelled.");
    }
    const check = checkInputBytes(carrierBytes, "BMP");
    if (!check.ok) return check;

    const extractRes = extractEnvelopeFromBmp(
      carrierBytes,
      options?.placementKey !== undefined ? { placementKey: options.placementKey } : undefined,
      { signal: options?.signal, maxDurationMs: options?.maxDurationMs },
      adaptStegoProgress(onProgress),
    );
    if (!extractRes.ok) return extractRes;
    onProgress?.(1, "extracting");

    return ok({
      format: "bmp",
      envelopeBytes: extractRes.value.envelopeBytes,
      placementMode: extractRes.value.placement,
      bitsPerUnit: extractRes.value.lsbDepth,
    });
  },
});

export const jpegCarrierAdapter: CarrierAdapter = Object.freeze({
  format: "jpeg",
  mimeType: "image/jpeg",
  extensions: Object.freeze([".jpg", ".jpeg"]),

  matchesMagic: matchesJpegMagic,

  inspect(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<CarrierInspection> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "INSPECT_CANCELLED", "JPEG carrier inspection cancelled.");
    }
    const check = checkInputBytes(bytes, "JPEG");
    if (!check.ok) return check;

    const inspRes = inspectJpegCarrier(bytes, callOpts);
    if (!inspRes.ok) return inspRes;
    const insp = inspRes.value;

    return ok({
      format: "jpeg",
      width: insp.width,
      height: insp.height,
      fileBytes: insp.fileBytes,
      hasAlpha: false,
      bitDepth: 8,
      colorSummary: formatJpegColorSummary(insp.frameType, insp.colorSpace, insp.subsampling),
      capacityBytes: {
        primary: insp.capacityBytes,
      },
      metadataSummary: insp.metadataFields,
      ...(insp.exifOrientation !== undefined ? { exifOrientation: insp.exifOrientation } : {}),
      hasStandardStegoHeader: insp.hasStandardStegoHeader,
      directPathEligible: insp.directPathEligible,
      eligibleUnits: insp.eligibleCoeffs,
    });
  },

  decodeToRgba8(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
  ): Result<DecodedRgbaImage> {
    const callOpts = resolveCodecCallOpts(signalOrOpts);
    if (callOpts.signal?.aborted) {
      return err("CANCELLED", "DECODE_CANCELLED", "JPEG decode cancelled.");
    }
    const check = checkInputBytes(bytes, "JPEG");
    if (!check.ok) return check;

    const decodeRes = decodeJpegToRgba8(bytes, {
      ...callOpts,
      tolerantExif: true,
    });
    if (!decodeRes.ok) return decodeRes;
    wipeDctBlocks(decodeRes.value.dct);

    return ok({
      width: decodeRes.value.width,
      height: decodeRes.value.height,
      rgba: decodeRes.value.rgba,
      hasAlpha: false,
      sourceFormat: "jpeg",
      ...(decodeRes.value.exifOrientation !== undefined
        ? { exifOrientation: decodeRes.value.exifOrientation }
        : {}),
    });
  },

  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<CarrierEmbedResult> {
    if (options === null || typeof options !== "object" || options.format !== "jpeg") {
      return err(
        "UNSUPPORTED_FORMAT",
        "CARRIER_FORMAT_MISMATCH",
        "JPEG carrier adapter requires options.format === 'jpeg'.",
      );
    }
    return runUnifiedCarrierEmbed(sourceBytes, envelopeBytes, options, onProgress, signal);
  },

  extract(
    carrierBytes: Uint8Array,
    options?: {
      readonly placementKey?: string;
      readonly signal?: AbortSignal;
      readonly maxDurationMs?: number;
    },
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<CarrierExtractResult> {
    if (options?.signal?.aborted) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "JPEG extraction cancelled.");
    }
    const check = checkInputBytes(carrierBytes, "JPEG");
    if (!check.ok) return check;

    const extractRes = extractEnvelopeFromJpeg(
      carrierBytes,
      options?.placementKey !== undefined ? { placementKey: options.placementKey } : undefined,
      { signal: options?.signal, maxDurationMs: options?.maxDurationMs },
      adaptStegoProgress(onProgress),
    );
    if (!extractRes.ok) return extractRes;
    onProgress?.(1, "extracting");

    return ok({
      format: "jpeg",
      envelopeBytes: extractRes.value.envelopeBytes,
      placementMode: extractRes.value.placement,
      bitsPerUnit: extractRes.value.bitsPerCoeff,
    });
  },
});

export const CARRIER_ADAPTERS: Readonly<Record<QualifiedCarrierFormat, CarrierAdapter>> =
  Object.freeze({
    png: pngCarrierAdapter,
    bmp: bmpCarrierAdapter,
    jpeg: jpegCarrierAdapter,
  });

/**
 * Retrieve the concrete `CarrierAdapter` for a qualified production carrier format
 * (`"png"`, `"bmp"`, or `"jpeg"`).
 */
export function getCarrierAdapter(format: QualifiedCarrierFormat): CarrierAdapter {
  switch (format) {
    case "png":
      return pngCarrierAdapter;
    case "bmp":
      return bmpCarrierAdapter;
    case "jpeg":
      return jpegCarrierAdapter;
  }
}

/**
 * Auto-detect a carrier's format via magic bytes and inspect its dimensions,
 * steganographic capacity, EXIF orientation, and bounded metadata fields.
 */
export function inspectCarrier(
  bytes: Uint8Array,
  signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
): Result<CarrierInspection> {
  const callOpts = resolveCodecCallOpts(signalOrOpts);
  if (callOpts.signal?.aborted) {
    return err("CANCELLED", "INSPECT_CANCELLED", "Carrier inspection cancelled.");
  }
  const check = checkInputBytes(bytes, "Carrier");
  if (!check.ok) return check;

  const format = detectCarrierFormat(bytes);
  if (format === null) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_CARRIER_FORMAT",
      "Unsupported carrier format. Supported formats are PNG, BMP, and JPEG.",
    );
  }
  return getCarrierAdapter(format).inspect(bytes, signalOrOpts);
}

/**
 * Auto-detect a carrier's format via magic bytes and decode it to non-premultiplied
 * RGBA8 pixels (`width * height * 4` bytes).
 */
export function decodeCarrierToRgba8(
  bytes: Uint8Array,
  signalOrOpts?: AbortSignal | CarrierCodecCallOptions,
): Result<DecodedRgbaImage> {
  const callOpts = resolveCodecCallOpts(signalOrOpts);
  if (callOpts.signal?.aborted) {
    return err("CANCELLED", "DECODE_CANCELLED", "Carrier decode cancelled.");
  }
  const check = checkInputBytes(bytes, "Carrier");
  if (!check.ok) return check;

  const format = detectCarrierFormat(bytes);
  if (format === null) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_CARRIER_FORMAT",
      "Unsupported carrier format. Supported formats are PNG, BMP, and JPEG.",
    );
  }
  return getCarrierAdapter(format).decodeToRgba8(bytes, signalOrOpts);
}

/**
 * Embed a structurally valid encrypted `GENV` v1 or v2 envelope into any supported
 * source carrier (PNG, BMP, or JPEG), with optional pre-embed EXIF orientation /
 * crop / resize transforms, cross-format conversion, metadata profile planning,
 * fast lossless direct JPEG DCT path when eligible, and mandatory local round-trip
 * verification.
 */
export function embedEnvelopeInCarrier(
  sourceBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  options: CarrierExportOptions,
  onProgress?: (fraction: number, stage: string) => void,
  signal?: AbortSignal,
): Result<CarrierEmbedResult> {
  return runUnifiedCarrierEmbed(sourceBytes, envelopeBytes, options, onProgress, signal);
}

/**
 * Auto-detect a carrier's format via magic bytes (PNG, BMP, or JPEG) and extract
 * its embedded `GENV` v1 or v2 envelope.
 */
export function extractEnvelopeFromCarrier(
  carrierBytes: Uint8Array,
  options?: {
    readonly placementKey?: string;
    readonly signal?: AbortSignal;
    readonly maxDurationMs?: number;
  },
  onProgress?: (fraction: number, stage: string) => void,
): Result<CarrierExtractResult> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "EXTRACT_CANCELLED", "Carrier extraction cancelled.");
  }
  const check = checkInputBytes(carrierBytes, "Carrier");
  if (!check.ok) return check;

  if (options !== undefined && (options === null || typeof options !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Extraction options must be an object.");
  }
  const placementCheck = validateGes1PlacementOptions(undefined, options?.placementKey);
  if (!placementCheck.ok) return placementCheck;

  const format = detectCarrierFormat(carrierBytes);
  if (format === null) {
    return err(
      "UNSUPPORTED_FORMAT",
      "UNSUPPORTED_CARRIER_FORMAT",
      "Unsupported carrier format. Supported formats are PNG, BMP, and JPEG.",
    );
  }
  return getCarrierAdapter(format).extract(carrierBytes, options, onProgress);
}
