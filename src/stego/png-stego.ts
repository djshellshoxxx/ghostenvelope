/**
 * GhostEnvelope v1 PNG LSB Steganography Engine (`GES1`).
 *
 * Strictly conforms to docs/STEGANOGRAPHY.md §3 and docs/ARCHITECTURE.md §4:
 * - Encrypt-first invariant: rejects any payload that fails `inspectEnvelope`.
 * - Single-pass bounded RGBA8 decode + deterministic stripped RGB8/RGBA8 encode.
 * - Zero Canvas `getImageData`, DOM, network, or storage usage.
 * - Exact 10-step fail-closed extraction validation order.
 * - In-place PSNR / modified-channel tracking + mandatory local round-trip verification.
 */

import { constantTimeEqual, validatePasswordBytes } from "../crypto/index.js";
import { inspectEnvelope } from "../envelope/index.js";
import {
  decodePngToRgba8,
  encodeRgba8ToPng,
  inspectPngMetadata,
  type AncillaryChunkInfo,
  type PngCodecOptions,
} from "../png/index.js";
import {
  APP_PNG_LIMITS,
  GES1_HEADER_BYTES,
  GES1_HEADER_PIXELS,
  GES1_MAGIC,
  MIN_GENV_V1_BYTES,
  crc24,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import {
  calculateStegoCapacityBytes,
  collectEligiblePixelIndices,
  countEligibleOpaquePixels,
} from "./capacity.js";
import {
  SequentialPixelSequence,
  createKeyedPermutation,
  type PixelSequence,
} from "./permutation.js";

export type PlacementMode = "standard" | "keyed";

export interface StegoEmbedOptions {
  readonly lsbDepth?: 1 | 2;
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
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

interface EmbedMetrics {
  sse: number;
  modifiedChannels: number;
}

const ABORT_CHECK_BYTE_MASK = 0xfff; // Check AbortSignal every 4096 bytes.

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

function writeU32BE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = (value >>> 24) & 0xff;
  bytes[offset + 1] = (value >>> 16) & 0xff;
  bytes[offset + 2] = (value >>> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}

function hasGes1Magic(header: Uint8Array): boolean {
  return (
    header.length >= 4 &&
    header[0] === GES1_MAGIC[0] &&
    header[1] === GES1_MAGIC[1] &&
    header[2] === GES1_MAGIC[2] &&
    header[3] === GES1_MAGIC[3]
  );
}

function validatePlacementOptions(
  placement: unknown,
  placementKey: unknown,
): Result<{ readonly placement: PlacementMode; readonly placementKey?: string }> {
  if (placement !== "standard" && placement !== "keyed") {
    return err(
      "UNSUPPORTED_VERSION",
      "INVALID_PLACEMENT_MODE",
      "Steganographic placement mode must be 'standard' or 'keyed'.",
    );
  }
  if (placement === "keyed") {
    const keyRes = validatePasswordBytes(placementKey);
    if (!keyRes.ok) {
      return err(
        "INVALID_KEY",
        keyRes.error.reason,
        "Placement key must be a non-empty UTF-8 string (1..1024 bytes, no lone surrogates).",
      );
    }
    wipeBytes(keyRes.value);
    return ok({ placement: "keyed", placementKey: placementKey as string });
  }
  if (placementKey !== undefined) {
    return err(
      "INVALID_KEY",
      "UNEXPECTED_PLACEMENT_KEY",
      "Placement key must only be provided when placement mode is 'keyed'.",
    );
  }
  return ok({ placement: "standard" });
}

function createPixelSequence(
  placement: PlacementMode,
  placementKey: string | undefined,
  width: number,
  height: number,
  eligiblePixels: number,
  rgba: Uint8Array,
): Result<PixelSequence> {
  if (placement === "standard") {
    return ok(new SequentialPixelSequence(rgba, eligiblePixels));
  }
  const eligibleIndices = collectEligiblePixelIndices(rgba, eligiblePixels);
  return createKeyedPermutation({
    width,
    height,
    eligiblePixels,
    rgba,
    eligibleIndices,
    placementKey: placementKey!,
  });
}

/**
 * Embed `data` MSB-first across RGB channels of pixels yielded by `seq`,
 * accumulating `sse` and `modifiedChannels` in-place.
 * Returns `false` if cancelled via `signal`.
 */
function embedBytesInPlace(
  rgba: Uint8Array,
  seq: PixelSequence,
  data: Uint8Array,
  lsbDepth: 1 | 2,
  metrics: EmbedMetrics,
  signal?: AbortSignal,
): boolean {
  let ch = 3;
  let pixelOffset = 0;
  let sse = metrics.sse;
  let modifiedChannels = metrics.modifiedChannels;
  const len = data.length;

  if (lsbDepth === 1) {
    for (let i = 0; i < len; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0 && signal?.aborted) {
        return false;
      }
      const byteVal = data[i]!;
      for (let shift = 7; shift >= 0; shift--) {
        if (ch === 3) {
          pixelOffset = seq.nextPixelIndex() * 4;
          ch = 0;
        }
        const idx = pixelOffset + ch;
        const oldVal = rgba[idx]!;
        const newVal = (oldVal & 0xfe) | ((byteVal >>> shift) & 1);
        if (newVal !== oldVal) {
          rgba[idx] = newVal;
          const diff = oldVal - newVal;
          sse += diff * diff;
          modifiedChannels++;
        }
        ch++;
      }
    }
  } else {
    for (let i = 0; i < len; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0 && signal?.aborted) {
        return false;
      }
      const byteVal = data[i]!;
      for (let shift = 6; shift >= 0; shift -= 2) {
        if (ch === 3) {
          pixelOffset = seq.nextPixelIndex() * 4;
          ch = 0;
        }
        const idx = pixelOffset + ch;
        const oldVal = rgba[idx]!;
        const newVal = (oldVal & 0xfc) | ((byteVal >>> shift) & 0x03);
        if (newVal !== oldVal) {
          rgba[idx] = newVal;
          const diff = oldVal - newVal;
          sse += diff * diff;
          modifiedChannels++;
        }
        ch++;
      }
    }
  }

  metrics.sse = sse;
  metrics.modifiedChannels = modifiedChannels;
  return true;
}

/**
 * Extract `byteLength` bytes MSB-first across RGB channels of pixels yielded by `seq`.
 * Returns `null` if cancelled via `signal`.
 */
function extractBytesFromSequence(
  rgba: Uint8Array,
  seq: PixelSequence,
  byteLength: number,
  lsbDepth: 1 | 2,
  signal?: AbortSignal,
): Uint8Array | null {
  const out = new Uint8Array(byteLength);
  let ch = 3;
  let pixelOffset = 0;

  if (lsbDepth === 1) {
    for (let i = 0; i < byteLength; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0 && signal?.aborted) {
        wipeBytes(out);
        return null;
      }
      let byteVal = 0;
      for (let bit = 0; bit < 8; bit++) {
        if (ch === 3) {
          pixelOffset = seq.nextPixelIndex() * 4;
          ch = 0;
        }
        byteVal = (byteVal << 1) | (rgba[pixelOffset + ch]! & 1);
        ch++;
      }
      out[i] = byteVal;
    }
  } else {
    for (let i = 0; i < byteLength; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0 && signal?.aborted) {
        wipeBytes(out);
        return null;
      }
      let byteVal = 0;
      for (let pair = 0; pair < 4; pair++) {
        if (ch === 3) {
          pixelOffset = seq.nextPixelIndex() * 4;
          ch = 0;
        }
        byteVal = (byteVal << 2) | (rgba[pixelOffset + ch]! & 0x03);
        ch++;
      }
      out[i] = byteVal;
    }
  }

  return out;
}

function buildGes1Header(
  lsbDepth: 1 | 2,
  placement: PlacementMode,
  payloadLength: number,
): Uint8Array {
  const header = new Uint8Array(GES1_HEADER_BYTES);
  header[0] = GES1_MAGIC[0];
  header[1] = GES1_MAGIC[1];
  header[2] = GES1_MAGIC[2];
  header[3] = GES1_MAGIC[3];
  const placementBit = placement === "keyed" ? 1 : 0;
  header[4] = lsbDepth | (placementBit << 2);
  writeU32BE(header, 5, payloadLength);
  const checksum = crc24(header, 0, 9);
  header[9] = (checksum >>> 16) & 0xff;
  header[10] = (checksum >>> 8) & 0xff;
  header[11] = checksum & 0xff;
  return header;
}

function hasValidStandardHeader(rgba: Uint8Array, eligiblePixels: number): boolean {
  if (eligiblePixels < GES1_HEADER_PIXELS) {
    return false;
  }
  const seq = new SequentialPixelSequence(rgba, eligiblePixels);
  let header: Uint8Array | null = null;
  try {
    header = extractBytesFromSequence(rgba, seq, GES1_HEADER_BYTES, 1);
    if (header === null || !hasGes1Magic(header)) {
      return false;
    }
    const storedCrc24 = (header[9]! << 16) | (header[10]! << 8) | header[11]!;
    if (storedCrc24 !== crc24(header, 0, 9)) {
      return false;
    }
    const stegoFlags = header[4]!;
    const lsbDepthRaw = stegoFlags & 0x03;
    if ((stegoFlags & 0xf8) !== 0 || (lsbDepthRaw !== 1 && lsbDepthRaw !== 2)) {
      return false;
    }
    const placementBit = (stegoFlags >>> 2) & 1;
    if (placementBit !== 0) {
      return false;
    }
    const payloadLength = readU32BE(header, 5);
    const maxPayloadBytes = calculateStegoCapacityBytes(eligiblePixels, lsbDepthRaw);
    return payloadLength >= MIN_GENV_V1_BYTES && payloadLength <= maxPayloadBytes;
  } finally {
    wipeBytes(header);
    seq.wipe();
  }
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

  const metaRes = inspectPngMetadata(pngBytes, options?.limits);
  if (!metaRes.ok) {
    return metaRes;
  }

  const decodeRes = decodePngToRgba8(pngBytes, options);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  const { info, rgba } = decodeRes.value;
  try {
    const eligiblePixels = countEligibleOpaquePixels(rgba);
    const capacity1BitBytes = calculateStegoCapacityBytes(eligiblePixels, 1);
    const capacity2BitBytes = calculateStegoCapacityBytes(eligiblePixels, 2);
    const hasStandardStegoHeader = hasValidStandardHeader(rgba, eligiblePixels);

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
      ancillaryChunks: metaRes.value.ancillaryChunks,
    });
  } finally {
    wipeBytes(rgba);
  }
}

export type StegoProgressStage = "decoding" | "embedding" | "verifying" | "extracting";
export type StegoProgressCallback = (percent: number, stage: StegoProgressStage) => void;

/**
 * Extract an embedded `GENV` v1 envelope from a PNG carrier following the exact
 * 10-step fail-closed validation order in docs/STEGANOGRAPHY.md §3.5.
 */
export function extractEnvelopeFromPng(
  pngBytes: Uint8Array,
  extractOpts?: StegoExtractOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoExtractResult> {
  if (extractOpts !== undefined && (extractOpts === null || typeof extractOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }

  const placementCheck = validatePlacementOptions(
    extractOpts?.placement ?? "standard",
    extractOpts?.placementKey,
  );
  if (!placementCheck.ok) {
    return placementCheck;
  }
  const { placement, placementKey } = placementCheck.value;

  onProgress?.(10, "decoding");

  // Step 1: Single-pass bounded RGBA8 decode under APP_PNG_LIMITS.
  const decodeRes = decodePngToRgba8(pngBytes, codecOpts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  onProgress?.(55, "extracting");

  const { width, height, rgba } = decodeRes.value;
  let seq: PixelSequence | undefined;
  let header: Uint8Array | null = null;

  try {
    // Step 2: Require at least 32 eligible opaque pixels for the GES1 header.
    const eligiblePixels = countEligibleOpaquePixels(rgba);
    if (eligiblePixels < GES1_HEADER_PIXELS) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "PNG carrier does not contain enough opaque pixels for an embedded envelope.",
      );
    }

    // Normalize invisible transparent pixels (alpha === 0) to RGB=(0, 0, 0) prior
    // to computing top6Hash for symmetry with embedEnvelopeInPng (Phase 8 L-5).
    if (eligiblePixels < width * height) {
      for (let i = 0; i < rgba.length; i += 4) {
        if (rgba[i + 3] === 0) {
          rgba[i] = 0;
          rgba[i + 1] = 0;
          rgba[i + 2] = 0;
        }
      }
    }

    const seqRes = createPixelSequence(placement, placementKey, width, height, eligiblePixels, rgba);
    if (!seqRes.ok) {
      return seqRes;
    }
    seq = seqRes.value;

    // Step 3: Extract 12-byte header from seq[0, 32) at 1 LSB/channel.
    header = extractBytesFromSequence(rgba, seq, GES1_HEADER_BYTES, 1, codecOpts?.signal);
    if (header === null) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "PNG steganographic extraction cancelled.");
    }

    // Step 4: Check "GES1" magic.
    if (!hasGes1Magic(header)) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "No GhostEnvelope steganographic header found in PNG.",
      );
    }

    // Step 5: Check 24-bit structural header checksum.
    const storedCrc24 = (header[9]! << 16) | (header[10]! << 8) | header[11]!;
    if (storedCrc24 !== crc24(header, 0, 9)) {
      return err(
        "MALFORMED_CARRIER",
        "CARRIER_CORRUPTED",
        "Steganographic carrier header checksum is invalid.",
      );
    }

    // Step 6: Validate stegoFlags reserved bits and lsbDepth in {1, 2}.
    const stegoFlags = header[4]!;
    const lsbDepthRaw = stegoFlags & 0x03;
    if ((stegoFlags & 0xf8) !== 0 || (lsbDepthRaw !== 1 && lsbDepthRaw !== 2)) {
      return err(
        "UNSUPPORTED_VERSION",
        "UNSUPPORTED_STEGO_FLAGS",
        "Unsupported steganographic carrier header flags.",
      );
    }
    const lsbDepth: 1 | 2 = lsbDepthRaw;

    // Step 7: Check placementMode matches requested extraction mode.
    const headerPlacementBit = (stegoFlags >>> 2) & 1;
    const expectedPlacementBit = placement === "keyed" ? 1 : 0;
    if (headerPlacementBit !== expectedPlacementBit) {
      return err(
        "MALFORMED_CARRIER",
        "PLACEMENT_MODE_MISMATCH",
        "Steganographic placement mode does not match carrier header.",
      );
    }

    // Step 8: Validate payloadLength in [MIN_GENV_V1_BYTES, maxPayloadBytes].
    const payloadLength = readU32BE(header, 5);
    const maxPayloadBytes = calculateStegoCapacityBytes(eligiblePixels, lsbDepth);
    if (payloadLength < MIN_GENV_V1_BYTES || payloadLength > maxPayloadBytes) {
      return err(
        "MALFORMED_CARRIER",
        "CARRIER_CORRUPTED",
        "Steganographic payload length is outside valid carrier capacity.",
      );
    }

    // Step 9: Extract payloadLength bytes from seq[32, 32 + bodyPixels) at lsbDepth.
    const envelopeBytes = extractBytesFromSequence(
      rgba,
      seq,
      payloadLength,
      lsbDepth,
      codecOpts?.signal,
    );
    if (envelopeBytes === null) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "PNG steganographic extraction cancelled.");
    }

    // Step 10: Verify extracted bytes pass GENV v1 outer framing inspection.
    const envCheck = inspectEnvelope(envelopeBytes);
    if (!envCheck.ok) {
      wipeBytes(envelopeBytes);
      return err(
        "MALFORMED_ENVELOPE",
        envCheck.error.reason,
        "Extracted steganographic payload is not a valid GhostEnvelope.",
        envCheck.error.offset,
      );
    }

    return ok({
      envelopeBytes,
      lsbDepth,
      placement,
      width,
      height,
    });
  } finally {
    wipeBytes(header, rgba);
    seq?.wipe();
  }
}

/**
 * Embed a structurally valid encrypted `GENV` v1 envelope into a PNG carrier,
 * emit a deterministic metadata-stripped PNG, and perform mandatory local
 * round-trip verification before returning.
 */
export function embedEnvelopeInPng(
  pngBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: StegoEmbedOptions,
  codecOpts?: PngCodecOptions,
  onProgress?: StegoProgressCallback,
): Result<StegoEmbedResult> {
  // Encrypt-first invariant: reject any non-Uint8Array, shared, or non-GENV input.
  if (!isUint8Array(envelopeBytes) || isSharedBuffer(envelopeBytes)) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_ENVELOPE_BUFFER",
      "Envelope input must be a non-shared Uint8Array.",
    );
  }
  const rawEnvelope: ArrayBufferView = envelopeBytes;
  const envelope =
    rawEnvelope instanceof Uint8Array
      ? rawEnvelope
      : new Uint8Array(rawEnvelope.buffer, rawEnvelope.byteOffset, rawEnvelope.byteLength);

  const envCheck = inspectEnvelope(envelope);
  if (!envCheck.ok) {
    if (envCheck.error.code === "RESOURCE_LIMIT") {
      return envCheck;
    }
    return err(
      "MALFORMED_ENVELOPE",
      envCheck.error.reason,
      "Only valid encrypted GhostEnvelope (GENV v1) bytes may be embedded in a PNG.",
      envCheck.error.offset,
    );
  }
  if (envelope.length < MIN_GENV_V1_BYTES) {
    return err(
      "MALFORMED_ENVELOPE",
      "ENVELOPE_TOO_SHORT",
      "Envelope is shorter than the minimum GENV v1 size.",
    );
  }

  // Validate embed options.
  if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }
  const lsbDepthRaw = embedOpts?.lsbDepth ?? 1;
  if (lsbDepthRaw !== 1 && lsbDepthRaw !== 2) {
    return err("UNSUPPORTED_VERSION", "INVALID_LSB_DEPTH", "LSB depth must be 1 or 2.");
  }
  const lsbDepth: 1 | 2 = lsbDepthRaw;

  const placementCheck = validatePlacementOptions(
    embedOpts?.placement ?? "standard",
    embedOpts?.placementKey,
  );
  if (!placementCheck.ok) {
    return placementCheck;
  }
  const { placement, placementKey } = placementCheck.value;

  onProgress?.(10, "decoding");

  // Single-pass bounded RGBA8 decode under APP_PNG_LIMITS.
  const decodeRes = decodePngToRgba8(pngBytes, codecOpts);
  if (!decodeRes.ok) {
    return decodeRes;
  }

  onProgress?.(35, "embedding");

  const { width, height, ancillaryChunkTypes } = decodeRes.value;
  let rgba: Uint8Array | undefined = decodeRes.value.rgba;
  let seq: PixelSequence | undefined;
  let header: Uint8Array | undefined;
  let outputPng: Uint8Array | undefined;

  let eligiblePixels = 0;
  let capacityMaxBytes = 0;
  const metrics: EmbedMetrics = { sse: 0, modifiedChannels: 0 };

  try {
    // Check capacity strictly BEFORE mutating pixels.
    eligiblePixels = countEligibleOpaquePixels(rgba);
    capacityMaxBytes = calculateStegoCapacityBytes(eligiblePixels, lsbDepth);
    if (envelope.length > capacityMaxBytes) {
      return err(
        "CAPACITY_EXCEEDED",
        "CAPACITY_EXCEEDED",
        "Envelope exceeds PNG carrier steganographic capacity.",
      );
    }

    // Normalize invisible transparent pixels (alpha === 0) to RGB=(0, 0, 0) prior
    // to computing top6Hash so keyed placement matches encodeRgba8ToPng's output.
    if (eligiblePixels < width * height) {
      for (let i = 0; i < rgba.length; i += 4) {
        if (rgba[i + 3] === 0) {
          rgba[i] = 0;
          rgba[i + 1] = 0;
          rgba[i + 2] = 0;
        }
      }
    }

    header = buildGes1Header(lsbDepth, placement, envelope.length);

    const seqRes = createPixelSequence(placement, placementKey, width, height, eligiblePixels, rgba);
    if (!seqRes.ok) {
      return seqRes;
    }
    seq = seqRes.value;

    // Embed 12-byte header at 1 LSB/channel into seq[0, 32).
    if (!embedBytesInPlace(rgba, seq, header, 1, metrics, codecOpts?.signal)) {
      return err("CANCELLED", "EMBED_CANCELLED", "PNG steganographic embedding cancelled.");
    }
    // Embed GENV body at lsbDepth bits/channel into seq[32, 32 + bodyPixels).
    if (!embedBytesInPlace(rgba, seq, envelope, lsbDepth, metrics, codecOpts?.signal)) {
      return err("CANCELLED", "EMBED_CANCELLED", "PNG steganographic embedding cancelled.");
    }

    seq.wipe();
    seq = undefined;
    wipeBytes(header);
    header = undefined;

    if (codecOpts?.signal?.aborted) {
      return err("CANCELLED", "EMBED_CANCELLED", "PNG steganographic embedding cancelled.");
    }

    onProgress?.(60, "embedding");

    const encodedRes = encodeRgba8ToPng(width, height, rgba);
    // Release and wipe the decoded RGBA buffer before mandatory round-trip verify.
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
    wipeBytes(header, rgba);
    seq?.wipe();
  }

  onProgress?.(80, "verifying");

  // Mandatory local round-trip verification (docs/STEGANOGRAPHY.md §3.6).
  const verifyExtractOpts: StegoExtractOptions =
    placement === "keyed"
      ? { placement: "keyed", placementKey }
      : { placement: "standard" };
  const verifyRes = extractEnvelopeFromPng(outputPng, verifyExtractOpts, codecOpts);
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

  const totalEligibleChannels = eligiblePixels * 3;
  const mse = metrics.sse / (width * height * 3);
  const psnrDb =
    metrics.sse === 0 ? Number.POSITIVE_INFINITY : 10 * Math.log10((255 * 255) / mse);
  const utilizationPercent = (envelope.length / capacityMaxBytes) * 100;

  return ok({
    outputPng,
    verifiedRoundTrip: true,
    width,
    height,
    eligiblePixels,
    totalEligibleChannels,
    modifiedChannels: metrics.modifiedChannels,
    capacityMaxBytes,
    capacityUsedBytes: envelope.length,
    utilizationPercent,
    psnrDb,
    strippedChunks: ancillaryChunkTypes,
  });
}
