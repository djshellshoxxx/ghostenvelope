/**
 * GhostEnvelope BMP LSB Steganography Engine (`GES1`, supporting GENV v1 & v2).
 *
 * Strictly conforms to docs/CARRIER_FORMATS.md §1, §4 and docs/STEGANOGRAPHY.md §3:
 * - Encrypt-first invariant: rejects any payload failing `inspectEnvelope` (GENV v1 or v2).
 * - Reuses shared `src/stego/pixel-ges1.ts` LSB engine identically with PNG.
 * - Decodes 1/4/8/16/24/32-bit BMPs under `APP_BMP_LIMITS` (65 MiB) and emits canonical
 *   24-bit BI_RGB BITMAPINFOHEADER (opaque) or 32-bit BITMAPV4HEADER LCS_sRGB (alpha).
 * - Supports direct `embedEnvelopeInRgba8ToBmp` for pre-transformed / cross-format RGBA8 inputs.
 * - Performs mandatory local round-trip verification (`extractEnvelopeFromBmp` +
 *   `constantTimeEqual`) before returning success.
 * - Zero Canvas `getImageData`, DOM, network, or storage usage.
 */

import {
  decodeBmpToRgba8,
  encodeRgba8ToBmp,
  type BmpBitCount,
  type BmpCodecOptions,
  type BmpCompression,
  type BmpDibHeaderSize,
  type BmpEncodeOptions,
} from "../bmp/index.js";
import { constantTimeEqual } from "../crypto/index.js";
import {
  APP_BMP_LIMITS,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import { calculateStegoCapacityBytes, countEligibleOpaquePixels } from "./capacity.js";
import {
  embedGes1InRgba8InPlace,
  extractGes1FromRgba8,
  hasValidStandardGes1Header,
  validateGes1Envelope,
  validateGes1LsbDepth,
  validateGes1PlacementOptions,
  type PlacementMode,
  type StegoProgressCallback,
} from "./pixel-ges1.js";

export interface BmpStegoEmbedOptions {
  readonly lsbDepth?: 1 | 2;
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
  readonly pixelsPerMeterX?: number;
  readonly pixelsPerMeterY?: number;
  readonly dpi?: number;
}

export interface BmpStegoExtractOptions {
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
}

export interface BmpStegoEmbedResult {
  readonly outputBmp: Uint8Array;
  readonly verifiedRoundTrip: true;
  readonly width: number;
  readonly height: number;
  readonly eligiblePixels: number;
  readonly totalEligibleChannels: number;
  readonly modifiedChannels: number;
  readonly capacityMaxBytes: number;
  readonly capacityUsedBytes: number;
  readonly utilizationPercent: number;
  readonly psnrDb: number;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
  readonly hasAlpha: boolean;
}

export interface BmpStegoExtractResult {
  readonly envelopeBytes: Uint8Array;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
  readonly width: number;
  readonly height: number;
}

export interface BmpCarrierInspection {
  readonly width: number;
  readonly height: number;
  readonly bitCount: BmpBitCount;
  readonly compression: BmpCompression;
  readonly dibHeaderSize: BmpDibHeaderSize;
  readonly topDown: boolean;
  readonly hasAlpha: boolean;
  readonly normalizedRgbxAlpha: boolean;
  readonly pixelsPerMeterX: number;
  readonly pixelsPerMeterY: number;
  readonly fileBytes: number;
  readonly eligiblePixels: number;
  readonly capacity1BitBytes: number;
  readonly capacity2BitBytes: number;
  readonly hasStandardStegoHeader: boolean;
}

export interface BmpStegoCodecOptions extends BmpCodecOptions {
  readonly maxDurationMs?: number;
}

const MAX_BMP_STEGO_DURATION_MS = 90_000;

function startBmpDeadline(codecOpts?: BmpStegoCodecOptions): Result<number | undefined> {
  const maxDurationMs = codecOpts?.maxDurationMs;
  if (maxDurationMs === undefined) return ok(undefined);
  if (
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_BMP_STEGO_DURATION_MS
  ) {
    return err("RESOURCE_LIMIT", "INVALID_LIMITS", "BMP codec maxDurationMs is out of range.");
  }
  return ok(performance.now() + maxDurationMs);
}

function resolveBmpEncodeOptions(
  embedOpts?: BmpStegoEmbedOptions,
  signal?: AbortSignal,
): BmpEncodeOptions | undefined {
  if (
    embedOpts?.pixelsPerMeterX === undefined &&
    embedOpts?.pixelsPerMeterY === undefined &&
    embedOpts?.dpi === undefined &&
    signal === undefined
  ) {
    return undefined;
  }
  return {
    pixelsPerMeterX: embedOpts?.pixelsPerMeterX,
    pixelsPerMeterY: embedOpts?.pixelsPerMeterY,
    dpi: embedOpts?.dpi,
    signal,
  };
}

/**
 * Inspect a BMP carrier's dimensions, DIB header attributes, exact 1-bit and 2-bit
 * `GES1` capacities, and whether a valid Mode 0 (`standard`) `GES1` header is present.
 */
export function inspectBmpCarrier(
  bmpBytes: Uint8Array,
  codecOpts?: BmpStegoCodecOptions,
): Result<BmpCarrierInspection> {
  if (codecOpts?.signal?.aborted) {
    return err("CANCELLED", "INSPECT_CANCELLED", "BMP carrier inspection cancelled.");
  }
  const deadlineRes = startBmpDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  const decodeRes = decodeBmpToRgba8(bmpBytes, codecOpts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  const { info, rgba } = decodeRes.value;
  try {
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "BMP carrier inspection time limit exceeded.");
    }
    const eligiblePixels = countEligibleOpaquePixels(rgba);
    const capacity1BitBytes = calculateStegoCapacityBytes(eligiblePixels, 1);
    const capacity2BitBytes = calculateStegoCapacityBytes(eligiblePixels, 2);
    const hasStandardStegoHeader = hasValidStandardGes1Header(rgba, eligiblePixels);

    return ok({
      width: info.width,
      height: info.height,
      bitCount: info.bitCount,
      compression: info.compression,
      dibHeaderSize: info.dibHeaderSize,
      topDown: info.topDown,
      hasAlpha: info.hasAlpha,
      normalizedRgbxAlpha: info.normalizedRgbxAlpha,
      pixelsPerMeterX: info.pixelsPerMeterX,
      pixelsPerMeterY: info.pixelsPerMeterY,
      fileBytes: info.fileBytes,
      eligiblePixels,
      capacity1BitBytes,
      capacity2BitBytes,
      hasStandardStegoHeader,
    });
  } finally {
    wipeBytes(rgba);
  }
}

/**
 * Extract an embedded `GENV` v1 or v2 envelope from a BMP carrier following the
 * exact 10-step fail-closed `GES1` validation order.
 */
export function extractEnvelopeFromBmp(
  bmpBytes: Uint8Array,
  extractOpts?: BmpStegoExtractOptions,
  codecOpts?: BmpStegoCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoExtractResult> {
  const deadlineRes = startBmpDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  if (extractOpts !== undefined && (extractOpts === null || typeof extractOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }

  const placementCheck = validateGes1PlacementOptions(
    extractOpts?.placement,
    extractOpts?.placementKey,
  );
  if (!placementCheck.ok) {
    return placementCheck;
  }
  const { placement, placementKey } = placementCheck.value;

  onProgress?.(10, "decoding");

  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "BMP extraction time limit exceeded.");
  }

  // Step 1: Bounded pure-TS BMP decode under APP_BMP_LIMITS.
  const decodeRes = decodeBmpToRgba8(bmpBytes, codecOpts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  onProgress?.(55, "extracting");

  const { width, height, rgba } = decodeRes.value;
  try {
    return extractGes1FromRgba8(
      width,
      height,
      rgba,
      placement,
      placementKey,
      codecOpts?.signal,
      deadlineMs,
    );
  } finally {
    wipeBytes(rgba);
  }
}

function embedIntoOwnedRgba8ToBmp(
  width: number,
  height: number,
  ownedRgba: Uint8Array,
  envelope: Uint8Array,
  lsbDepth: 1 | 2,
  placement: PlacementMode,
  placementKey: string | undefined,
  encodeOpts: BmpEncodeOptions | undefined,
  codecOpts: BmpStegoCodecOptions | undefined,
  deadlineMs: number | undefined,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoEmbedResult> {
  let rgba: Uint8Array | undefined = ownedRgba;
  let outputBmp: Uint8Array | undefined;
  let embedMetrics: ReturnType<typeof embedGes1InRgba8InPlace>;
  let hasAlpha = false;

  try {
    onProgress?.(35, "embedding");

    embedMetrics = embedGes1InRgba8InPlace(
      width,
      height,
      rgba,
      envelope,
      lsbDepth,
      placement,
      placementKey,
      codecOpts?.signal,
      deadlineMs,
    );
    if (!embedMetrics.ok) {
      return embedMetrics;
    }

    hasAlpha = embedMetrics.value.eligiblePixels < width * height;

    onProgress?.(60, "embedding");

    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "BMP encoding time limit exceeded.");
    }

    const encodedRes = encodeRgba8ToBmp(width, height, rgba, encodeOpts);
    // Wipe RGBA working buffer before mandatory round-trip verification.
    wipeBytes(rgba);
    rgba = undefined;

    if (!encodedRes.ok) {
      return encodedRes;
    }
    outputBmp = encodedRes.value;

    const effectiveMaxFileBytes =
      codecOpts?.limits?.maxFileBytes !== undefined
        ? Math.min(APP_BMP_LIMITS.maxFileBytes, codecOpts.limits.maxFileBytes)
        : APP_BMP_LIMITS.maxFileBytes;
    if (outputBmp.length > effectiveMaxFileBytes) {
      wipeBytes(outputBmp);
      return err(
        "RESOURCE_LIMIT",
        "FILE_TOO_LARGE",
        "Encoded steganographic BMP exceeds maximum file size limit.",
      );
    }
  } finally {
    wipeBytes(rgba);
  }

  onProgress?.(80, "verifying");

  let verifyCodecOpts: BmpStegoCodecOptions | undefined = codecOpts;
  if (deadlineMs !== undefined) {
    const rem = Math.floor(deadlineMs - performance.now());
    if (rem < 1) {
      wipeBytes(outputBmp);
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "BMP verification time limit exceeded.");
    }
    verifyCodecOpts = { ...codecOpts, maxDurationMs: Math.min(MAX_BMP_STEGO_DURATION_MS, rem) };
  }

  // Mandatory local round-trip verification (docs/CARRIER_FORMATS.md §1, §4.2).
  const verifyExtractOpts: BmpStegoExtractOptions =
    placement === "keyed"
      ? { placement: "keyed", placementKey }
      : { placement: "standard" };
  const verifyRes = extractEnvelopeFromBmp(outputBmp, verifyExtractOpts, verifyCodecOpts);
  if (!verifyRes.ok) {
    wipeBytes(outputBmp);
    if (verifyRes.error.code === "CANCELLED" || verifyRes.error.code === "RESOURCE_LIMIT") {
      return verifyRes;
    }
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_VERIFY_FAILED",
      "Embedded BMP failed mandatory local round-trip verification.",
    );
  }

  const roundTripMatched =
    verifyRes.value.lsbDepth === lsbDepth &&
    verifyRes.value.placement === placement &&
    verifyRes.value.width === width &&
    verifyRes.value.height === height &&
    constantTimeEqual(verifyRes.value.envelopeBytes, envelope);
  wipeBytes(verifyRes.value.envelopeBytes);

  if (!roundTripMatched) {
    wipeBytes(outputBmp);
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_MISMATCH",
      "Embedded BMP round-trip verification bytes did not match input envelope.",
    );
  }

  onProgress?.(100, "verifying");

  return ok({
    outputBmp,
    verifiedRoundTrip: true,
    width,
    height,
    eligiblePixels: embedMetrics.value.eligiblePixels,
    totalEligibleChannels: embedMetrics.value.totalEligibleChannels,
    modifiedChannels: embedMetrics.value.modifiedChannels,
    capacityMaxBytes: embedMetrics.value.capacityMaxBytes,
    capacityUsedBytes: embedMetrics.value.capacityUsedBytes,
    utilizationPercent: embedMetrics.value.utilizationPercent,
    psnrDb: embedMetrics.value.psnrDb,
    lsbDepth,
    placement,
    hasAlpha,
  });
}

export function embedEnvelopeInOwnedRgba8ToBmp(
  width: number,
  height: number,
  ownedRgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: BmpStegoEmbedOptions,
  codecOpts?: BmpStegoCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoEmbedResult> {
  return runEmbedRgba8ToBmp(
    width,
    height,
    ownedRgba,
    envelopeBytes,
    true,
    embedOpts,
    codecOpts,
    onProgress,
  );
}

/**
 * Embed a structurally valid encrypted `GENV` v1 or v2 envelope directly into
 * pre-decoded / pre-transformed non-premultiplied RGBA8 pixels, emit a canonical
 * 24-bit BI_RGB or 32-bit BITMAPV4HEADER (LCS_sRGB) BMP, and perform mandatory
 * local round-trip verification before returning.
 * Does not mutate caller's `rgba` buffer.
 */
export function embedEnvelopeInRgba8ToBmp(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: BmpStegoEmbedOptions,
  codecOpts?: BmpStegoCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoEmbedResult> {
  return runEmbedRgba8ToBmp(
    width,
    height,
    rgba,
    envelopeBytes,
    false,
    embedOpts,
    codecOpts,
    onProgress,
  );
}

function runEmbedRgba8ToBmp(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  takeOwnership: boolean,
  embedOpts?: BmpStegoEmbedOptions,
  codecOpts?: BmpStegoCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoEmbedResult> {
  let validatedOwnBuffer = false;
  try {
    const deadlineRes = startBmpDeadline(codecOpts);
    if (!deadlineRes.ok) return deadlineRes;
    const deadlineMs = deadlineRes.value;

    const envRes = validateGes1Envelope(envelopeBytes);
    if (!envRes.ok) return envRes;
    const envelope = envRes.value;

    if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
      return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
    }
    const lsbRes = validateGes1LsbDepth(embedOpts?.lsbDepth);
    if (!lsbRes.ok) return lsbRes;
    const lsbDepth = lsbRes.value;

    const placementCheck = validateGes1PlacementOptions(
      embedOpts?.placement,
      embedOpts?.placementKey,
    );
    if (!placementCheck.ok) return placementCheck;
    const { placement, placementKey } = placementCheck.value;

    if (codecOpts?.signal?.aborted) {
      return err("CANCELLED", "EMBED_CANCELLED", "BMP steganographic embedding cancelled.");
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
    const maxWidth = codecOpts?.limits?.maxWidth ?? APP_BMP_LIMITS.maxWidth;
    const maxHeight = codecOpts?.limits?.maxHeight ?? APP_BMP_LIMITS.maxHeight;
    const maxPixels = codecOpts?.limits?.maxPixels ?? APP_BMP_LIMITS.maxPixels;
    if (width > maxWidth || height > maxHeight) {
      return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Image dimension exceeds BMP limit.");
    }
    if (BigInt(width) * BigInt(height) > BigInt(maxPixels)) {
      return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "Pixel count exceeds BMP limit.");
    }
    if (rgba.length !== width * height * 4) {
      return err(
        "MALFORMED_CARRIER",
        "INVALID_PIXEL_BUFFER",
        "RGBA buffer length does not match image dimensions.",
      );
    }

    const rawRgba: ArrayBufferView = rgba;
    const pixels =
      rawRgba instanceof Uint8Array
        ? rawRgba
        : new Uint8Array(rawRgba.buffer, rawRgba.byteOffset, rawRgba.byteLength);

    // Check capacity before allocating working copy (or modifying owned buffer).
    const eligiblePixels = countEligibleOpaquePixels(pixels);
    const capacityMaxBytes = calculateStegoCapacityBytes(eligiblePixels, lsbDepth);
    if (envelope.length > capacityMaxBytes) {
      return err(
        "CAPACITY_EXCEEDED",
        "CAPACITY_EXCEEDED",
        "Envelope exceeds BMP carrier steganographic capacity.",
      );
    }

    const workRgba = takeOwnership ? pixels : pixels.slice();
    validatedOwnBuffer = true;
    return embedIntoOwnedRgba8ToBmp(
      width,
      height,
      workRgba,
      envelope,
      lsbDepth,
      placement,
      placementKey,
      resolveBmpEncodeOptions(embedOpts, codecOpts?.signal),
      codecOpts,
      deadlineMs,
      onProgress,
    );
  } finally {
    if (takeOwnership && !validatedOwnBuffer && isUint8Array(rgba) && !isSharedBuffer(rgba)) {
      wipeBytes(rgba);
    }
  }
}

/**
 * Embed a structurally valid encrypted `GENV` v1 or v2 envelope into a BMP carrier,
 * emit a canonical 24-bit BI_RGB or 32-bit BITMAPV4HEADER (LCS_sRGB) BMP, and
 * perform mandatory local round-trip verification before returning.
 */
export function embedEnvelopeInBmp(
  bmpBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: BmpStegoEmbedOptions,
  codecOpts?: BmpStegoCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<BmpStegoEmbedResult> {
  const deadlineRes = startBmpDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  const envRes = validateGes1Envelope(envelopeBytes);
  if (!envRes.ok) return envRes;
  const envelope = envRes.value;

  if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }
  const lsbRes = validateGes1LsbDepth(embedOpts?.lsbDepth);
  if (!lsbRes.ok) return lsbRes;
  const lsbDepth = lsbRes.value;

  const placementCheck = validateGes1PlacementOptions(
    embedOpts?.placement,
    embedOpts?.placementKey,
  );
  if (!placementCheck.ok) return placementCheck;
  const { placement, placementKey } = placementCheck.value;

  onProgress?.(10, "decoding");

  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "BMP decoding time limit exceeded.");
  }

  const decodeRes = decodeBmpToRgba8(bmpBytes, codecOpts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  const { width, height, rgba } = decodeRes.value;
  return embedIntoOwnedRgba8ToBmp(
    width,
    height,
    rgba,
    envelope,
    lsbDepth,
    placement,
    placementKey,
    resolveBmpEncodeOptions(embedOpts, codecOpts?.signal),
    codecOpts,
    deadlineMs,
    onProgress,
  );
}
