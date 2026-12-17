/**
 * GhostEnvelope PNG LSB Steganography Engine (`GES1`, supporting GENV v1 & v2).
 *
 * Strictly conforms to docs/STEGANOGRAPHY.md §3 and docs/CARRIER_FORMATS.md §3:
 * - Encrypt-first invariant: rejects any payload that fails `inspectEnvelope` (GENV v1 or v2).
 * - Reuses shared `src/stego/pixel-ges1.ts` LSB engine identically with BMP.
 * - Single-pass bounded RGBA8 decode + deterministic stripped (or opt-in ancillary-chunk)
 *   RGB8/RGBA8 PNG encode with configurable deflate compression level (`0 | 3 | 6 | 9`).
 * - Supports direct `embedEnvelopeInRgba8ToPng` for pre-transformed / cross-format RGBA8 inputs.
 * - Zero Canvas `getImageData`, DOM, network, or storage usage.
 * - Exact 10-step fail-closed extraction validation order.
 * - In-place PSNR / modified-channel tracking + mandatory local round-trip verification.
 */

import { constantTimeEqual } from "../crypto/index.js";
import {
  MAX_PNG_CODEC_DURATION_MS,
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
  type AncillaryChunkInfo,
  type PngAncillaryChunk,
  type PngCodecOptions,
  type PngCompressionLevel,
  type PngEncodeOptions,
} from "../png/index.js";
import {
  APP_PNG_LIMITS,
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
  type StegoProgressStage,
} from "./pixel-ges1.js";

export type { PlacementMode, StegoProgressCallback, StegoProgressStage };

export interface StegoEmbedOptions {
  readonly lsbDepth?: 1 | 2;
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
  readonly compressionLevel?: PngCompressionLevel;
  readonly ancillaryChunks?: readonly PngAncillaryChunk[];
}

export interface StegoExtractOptions {
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
}

export interface StegoEmbedResult {
  readonly outputPng: Uint8Array;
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
  readonly strippedChunks: readonly string[];
}

export interface StegoExtractResult {
  readonly envelopeBytes: Uint8Array;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
  readonly width: number;
  readonly height: number;
}

export interface PngCarrierInspection {
  readonly width: number;
  readonly height: number;
  readonly bitDepth: 1 | 2 | 4 | 8 | 16;
  readonly colorType: 0 | 2 | 3 | 4 | 6;
  readonly interlaced: boolean;
  readonly eligiblePixels: number;
  readonly capacity1BitBytes: number;
  readonly capacity2BitBytes: number;
  readonly hasStandardStegoHeader: boolean;
  readonly ancillaryChunks: readonly AncillaryChunkInfo[];
}

function startPngDeadline(codecOpts?: PngCodecOptions): Result<number | undefined> {
  const maxDurationMs = codecOpts?.maxDurationMs;
  if (maxDurationMs === undefined) return ok(undefined);
  if (
    typeof maxDurationMs !== "number" ||
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_PNG_CODEC_DURATION_MS
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_LIMITS",
      "PNG maxDurationMs must be a positive integer within bounds.",
    );
  }
  return ok(performance.now() + maxDurationMs);
}

function remainingPngDurationMs(deadlineMs: number | undefined): number | undefined {
  if (deadlineMs === undefined) return undefined;
  const rem = Math.floor(deadlineMs - performance.now());
  return rem < 1 ? 0 : Math.min(MAX_PNG_CODEC_DURATION_MS, rem);
}

function withRemainingPngCodecOpts(
  codecOpts: PngCodecOptions | undefined,
  deadlineMs: number | undefined,
): { readonly opts: PngCodecOptions | undefined; readonly timedOut: boolean } {
  const rem = remainingPngDurationMs(deadlineMs);
  if (rem === undefined) return { opts: codecOpts, timedOut: false };
  if (rem < 1) return { opts: codecOpts, timedOut: true };
  return {
    opts: { ...codecOpts, maxDurationMs: rem },
    timedOut: false,
  };
}

function resolvePngEncodeOptions(
  embedOpts?: StegoEmbedOptions,
  signal?: AbortSignal,
  maxDurationMs?: number,
): PngEncodeOptions | undefined {
  if (
    embedOpts?.compressionLevel === undefined &&
    embedOpts?.ancillaryChunks === undefined &&
    signal === undefined &&
    maxDurationMs === undefined
  ) {
    return undefined;
  }
  return {
    compressionLevel: embedOpts?.compressionLevel,
    ancillaryChunks: embedOpts?.ancillaryChunks,
    signal,
    maxDurationMs,
  };
}

/**
 * Inspect a PNG carrier's dimensions, ancillary metadata, exact 1-bit and 2-bit
 * stego capacities, and whether a valid Mode 0 (`standard`) `GES1` header is present.
 */
export function inspectPngCarrier(
  pngBytes: Uint8Array,
  options?: PngCodecOptions,
): Result<PngCarrierInspection> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "INSPECT_CANCELLED", "PNG carrier inspection cancelled.");
  }
  const deadlineRes = startPngDeadline(options);
  if (!deadlineRes.ok) return deadlineRes;

  const decodeRes = decodePngToRgba8(pngBytes, options);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  const { info, rgba, ancillaryChunkTypes } = decodeRes.value;
  try {
    let ancillaryChunks: readonly AncillaryChunkInfo[] = [];
    if (ancillaryChunkTypes.length > 0) {
      const metaRes = inspectPngMetadata(pngBytes, options?.limits, { skipCrc: true });
      if (!metaRes.ok) {
        return metaRes;
      }
      ancillaryChunks = metaRes.value.ancillaryChunks;
    }

    const eligiblePixels = countEligibleOpaquePixels(rgba);
    const capacity1BitBytes = calculateStegoCapacityBytes(eligiblePixels, 1);
    const capacity2BitBytes = calculateStegoCapacityBytes(eligiblePixels, 2);
    const hasStandardStegoHeader = hasValidStandardGes1Header(rgba, eligiblePixels);

    return ok({
      width: info.width,
      height: info.height,
      bitDepth: info.bitDepth,
      colorType: info.colorType,
      interlaced: info.interlaced,
      eligiblePixels,
      capacity1BitBytes,
      capacity2BitBytes,
      hasStandardStegoHeader,
      ancillaryChunks,
    });
  } finally {
    wipeBytes(rgba);
  }
}

/**
 * Extract an embedded `GENV` v1 or v2 envelope from a PNG carrier following the exact
 * 10-step fail-closed validation order in docs/STEGANOGRAPHY.md §3.5.
 */
export function extractEnvelopeFromPng(
  pngBytes: Uint8Array,
  extractOpts?: StegoExtractOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoExtractResult> {
  const deadlineRes = startPngDeadline(codecOpts);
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

  const decodeBudget = withRemainingPngCodecOpts(codecOpts, deadlineMs);
  if (decodeBudget.timedOut) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "PNG decoding time limit exceeded");
  }

  // Step 1: Single-pass bounded RGBA8 decode under APP_PNG_LIMITS.
  const decodeRes = decodePngToRgba8(pngBytes, decodeBudget.opts);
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

function embedIntoOwnedRgba8ToPng(
  width: number,
  height: number,
  ownedRgba: Uint8Array,
  envelope: Uint8Array,
  lsbDepth: 1 | 2,
  placement: PlacementMode,
  placementKey: string | undefined,
  embedOpts: StegoEmbedOptions | undefined,
  strippedChunks: readonly string[],
  codecOpts: PngCodecOptions | undefined,
  deadlineMs: number | undefined,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  let rgba: Uint8Array | undefined = ownedRgba;
  let outputPng: Uint8Array | undefined;
  let embedMetrics: ReturnType<typeof embedGes1InRgba8InPlace>;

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

    onProgress?.(60, "embedding");

    const encRemaining = remainingPngDurationMs(deadlineMs);
    if (encRemaining !== undefined && encRemaining < 1) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "PNG encoding time limit exceeded");
    }

    const encodedRes = encodeRgba8ToPng(
      width,
      height,
      rgba,
      resolvePngEncodeOptions(embedOpts, codecOpts?.signal, encRemaining),
    );
    // Release and wipe the RGBA working buffer before mandatory round-trip verify.
    wipeBytes(rgba);
    rgba = undefined;

    if (!encodedRes.ok) {
      return encodedRes;
    }
    outputPng = encodedRes.value;

    const effectiveMaxFileBytes =
      codecOpts?.limits?.maxFileBytes !== undefined
        ? Math.min(APP_PNG_LIMITS.maxFileBytes, codecOpts.limits.maxFileBytes)
        : APP_PNG_LIMITS.maxFileBytes;
    if (outputPng.length > effectiveMaxFileBytes) {
      wipeBytes(outputPng);
      return err(
        "RESOURCE_LIMIT",
        "FILE_TOO_LARGE",
        "Encoded steganographic PNG exceeds maximum file size limit.",
      );
    }
  } finally {
    wipeBytes(rgba);
  }

  onProgress?.(80, "verifying");

  const verifyBudget = withRemainingPngCodecOpts(codecOpts, deadlineMs);
  if (verifyBudget.timedOut) {
    wipeBytes(outputPng);
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "PNG verification time limit exceeded");
  }

  // Mandatory local round-trip verification (docs/STEGANOGRAPHY.md §3.6).
  const verifyExtractOpts: StegoExtractOptions =
    placement === "keyed"
      ? { placement: "keyed", placementKey }
      : { placement: "standard" };
  const verifyRes = extractEnvelopeFromPng(outputPng, verifyExtractOpts, verifyBudget.opts);
  if (!verifyRes.ok) {
    wipeBytes(outputPng);
    if (verifyRes.error.code === "CANCELLED" || verifyRes.error.code === "RESOURCE_LIMIT") {
      return verifyRes;
    }
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_VERIFY_FAILED",
      "Embedded PNG failed mandatory local round-trip verification.",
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
    wipeBytes(outputPng);
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_MISMATCH",
      "Embedded PNG round-trip verification bytes did not match input envelope.",
    );
  }

  onProgress?.(100, "verifying");

  return ok({
    outputPng,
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
    strippedChunks,
  });
}

export function embedEnvelopeInOwnedRgba8ToPng(
  width: number,
  height: number,
  ownedRgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: StegoEmbedOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  return runEmbedRgba8ToPng(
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
 * PNG (with optional deflate level and validated ancillary chunks), and perform
 * mandatory local round-trip verification before returning.
 * Does not mutate caller's `rgba` buffer.
 */
export function embedEnvelopeInRgba8ToPng(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: StegoEmbedOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  return runEmbedRgba8ToPng(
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

function runEmbedRgba8ToPng(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  takeOwnership: boolean,
  embedOpts?: StegoEmbedOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  let validatedOwnBuffer = false;
  try {
    const deadlineRes = startPngDeadline(codecOpts);
    if (!deadlineRes.ok) return deadlineRes;
    const deadlineMs = deadlineRes.value;
    // Encrypt-first invariant: reject any non-Uint8Array, shared, or non-GENV input.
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
      return err("CANCELLED", "EMBED_CANCELLED", "PNG steganographic embedding cancelled.");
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
        "PNG dimensions must be positive safe integers.",
      );
    }
    const maxWidth = codecOpts?.limits?.maxWidth ?? APP_PNG_LIMITS.maxWidth;
    const maxHeight = codecOpts?.limits?.maxHeight ?? APP_PNG_LIMITS.maxHeight;
    const maxPixels = codecOpts?.limits?.maxPixels ?? APP_PNG_LIMITS.maxPixels;
    if (width > maxWidth || height > maxHeight) {
      return err("RESOURCE_LIMIT", "DIMENSION_TOO_LARGE", "Image dimension exceeds PNG limit.");
    }
    if (BigInt(width) * BigInt(height) > BigInt(maxPixels)) {
      return err("RESOURCE_LIMIT", "TOO_MANY_PIXELS", "Pixel count exceeds PNG limit.");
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
        "Envelope exceeds PNG carrier steganographic capacity.",
      );
    }

    const workRgba = takeOwnership ? pixels : pixels.slice();
    validatedOwnBuffer = true;
    return embedIntoOwnedRgba8ToPng(
      width,
      height,
      workRgba,
      envelope,
      lsbDepth,
      placement,
      placementKey,
      embedOpts,
      [],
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
 * Embed a structurally valid encrypted `GENV` v1 or v2 envelope into a PNG carrier,
 * emit a deterministic PNG (stripped by default, or with validated opt-in ancillary
 * chunks / compression level), and perform mandatory local round-trip verification
 * before returning.
 */
export function embedEnvelopeInPng(
  pngBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: StegoEmbedOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  const deadlineRes = startPngDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;
  // Encrypt-first invariant: reject any non-Uint8Array, shared, or non-GENV input.
  const envRes = validateGes1Envelope(envelopeBytes);
  if (!envRes.ok) return envRes;
  const envelope = envRes.value;

  // Validate embed options.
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

  const decodeBudget = withRemainingPngCodecOpts(codecOpts, deadlineMs);
  if (decodeBudget.timedOut) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "PNG decoding time limit exceeded");
  }

  // Single-pass bounded RGBA8 decode under APP_PNG_LIMITS.
  const decodeRes = decodePngToRgba8(pngBytes, decodeBudget.opts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  const { width, height, rgba, ancillaryChunkTypes } = decodeRes.value;
  return embedIntoOwnedRgba8ToPng(
    width,
    height,
    rgba,
    envelope,
    lsbDepth,
    placement,
    placementKey,
    embedOpts,
    ancillaryChunkTypes,
    codecOpts,
    deadlineMs,
    onProgress,
  );
}
