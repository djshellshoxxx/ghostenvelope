/**
 * Shared pixel-domain `GES1` LSB steganography core reused by both PNG and BMP carriers.
 *
 * Strictly conforms to docs/STEGANOGRAPHY.md §3 and docs/CARRIER_FORMATS.md §1, §3, §4:
 * - Encrypt-first invariant: accepts ONLY payloads passing full outer `GENV` v1 or v2
 *   structural framing validation (`inspectEnvelope`).
 * - Supports 1-bit and 2-bit RGB LSB depth on strictly opaque pixels (`alpha === 255`).
 * - Supports Mode 0 (standard sequential) and Mode 1 (keyed upward sparse ChaCha20
 *   Fisher-Yates bound to the cover's LSB-invariant `top6Hash`).
 * - Enforces exact 10-step fail-closed extraction validation order (Steps 2..10 here;
 *   Step 1 is carrier decoding in the PNG/BMP caller).
 * - Zero Canvas / DOM / network / storage dependencies.
 */

import { validatePasswordBytes } from "../crypto/index.js";
import { inspectEnvelope } from "../envelope/index.js";
import {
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
  countEligibleOpaquePixels,
} from "./capacity.js";
import {
  SequentialPixelSequence,
  createKeyedPermutation,
  type PixelSequence,
} from "./permutation.js";

export type PlacementMode = "standard" | "keyed";
export type StegoProgressStage = "decoding" | "embedding" | "verifying" | "extracting";
export type StegoProgressCallback = (percent: number, stage: StegoProgressStage) => void;

export interface Ges1PlacementConfig {
  readonly placement: PlacementMode;
  readonly placementKey?: string;
}

export interface Ges1EmbedPixelResult {
  readonly eligiblePixels: number;
  readonly totalEligibleChannels: number;
  readonly modifiedChannels: number;
  readonly capacityMaxBytes: number;
  readonly capacityUsedBytes: number;
  readonly utilizationPercent: number;
  readonly psnrDb: number;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
}

export interface Ges1ExtractPixelResult {
  readonly envelopeBytes: Uint8Array;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
  readonly width: number;
  readonly height: number;
}

interface EmbedMetrics {
  sse: number;
  modifiedChannels: number;
}

const ABORT_CHECK_BYTE_MASK = 0xfff; // Check AbortSignal / deadline every 4096 bytes.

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

/**
 * Encrypt-first gate: validate that `envelopeBytes` is a non-shared `Uint8Array`
 * passing complete outer `GENV` v1 or v2 framing validation (`inspectEnvelope`).
 */
export function validateGes1Envelope(envelopeBytes: Uint8Array): Result<Uint8Array> {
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
      "Only valid encrypted GhostEnvelope (GENV v1/v2) bytes may be embedded.",
      envCheck.error.offset,
    );
  }
  if (envelope.length < MIN_GENV_V1_BYTES) {
    return err(
      "MALFORMED_ENVELOPE",
      "ENVELOPE_TOO_SHORT",
      "Envelope is shorter than the minimum GENV size.",
    );
  }
  return ok(envelope);
}

/**
 * Validate `lsbDepth` (defaults to `1`; must be `1` or `2`).
 */
export function validateGes1LsbDepth(lsbDepth: unknown): Result<1 | 2> {
  const raw = lsbDepth ?? 1;
  if (raw !== 1 && raw !== 2) {
    return err("UNSUPPORTED_VERSION", "INVALID_LSB_DEPTH", "LSB depth must be 1 or 2.");
  }
  return ok(raw);
}

/**
 * Validate placement mode and optional `placementKey`:
 * - `placement === undefined`: `placementKey === undefined` => Mode 0 (`"standard"`);
 *   any defined `placementKey` is validated (fail-closed `INVALID_KEY` on `""`,
 *   non-string, lone surrogate, or >1024 UTF-8 bytes) => Mode 1 (`"keyed"`).
 * - `placement === "standard"`: rejects defined `placementKey` (`INVALID_KEY`).
 * - `placement === "keyed"`: requires valid non-empty UTF-8 `placementKey` (`INVALID_KEY`).
 */
export function validateGes1PlacementOptions(
  placement: unknown,
  placementKey: unknown,
): Result<Ges1PlacementConfig> {
  if (placement === undefined) {
    if (placementKey === undefined) {
      return ok({ placement: "standard" });
    }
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
  signal?: AbortSignal,
): Result<PixelSequence> {
  if (placement === "standard") {
    return ok(new SequentialPixelSequence(rgba, eligiblePixels));
  }
  // Omit flat eligibleIndices so createKeyedPermutation uses compact <= 1 MiB 64-pixel block prefix sums.
  return createKeyedPermutation({
    width,
    height,
    eligiblePixels,
    rgba,
    placementKey: placementKey!,
    signal,
  });
}

type ByteLoopStopReason = "ok" | "cancelled" | "timeout";

function embedBytesInPlace(
  rgba: Uint8Array,
  seq: PixelSequence,
  data: Uint8Array,
  lsbDepth: 1 | 2,
  metrics: EmbedMetrics,
  signal?: AbortSignal,
  deadlineMs?: number,
): ByteLoopStopReason {
  let ch = 3;
  let pixelOffset = 0;
  let sse = metrics.sse;
  let modifiedChannels = metrics.modifiedChannels;
  const len = data.length;

  if (lsbDepth === 1) {
    for (let i = 0; i < len; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0) {
        if (signal?.aborted) return "cancelled";
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) return "timeout";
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
      if ((i & ABORT_CHECK_BYTE_MASK) === 0) {
        if (signal?.aborted) return "cancelled";
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) return "timeout";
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
  return "ok";
}

function extractBytesFromSequence(
  rgba: Uint8Array,
  seq: PixelSequence,
  byteLength: number,
  lsbDepth: 1 | 2,
  signal?: AbortSignal,
  deadlineMs?: number,
):
  | { readonly status: "ok"; readonly bytes: Uint8Array }
  | { readonly status: "cancelled" }
  | { readonly status: "timeout" } {
  const out = new Uint8Array(byteLength);
  let ch = 3;
  let pixelOffset = 0;

  if (lsbDepth === 1) {
    for (let i = 0; i < byteLength; i++) {
      if ((i & ABORT_CHECK_BYTE_MASK) === 0) {
        if (signal?.aborted) {
          wipeBytes(out);
          return { status: "cancelled" };
        }
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
          wipeBytes(out);
          return { status: "timeout" };
        }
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
      if ((i & ABORT_CHECK_BYTE_MASK) === 0) {
        if (signal?.aborted) {
          wipeBytes(out);
          return { status: "cancelled" };
        }
        if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
          wipeBytes(out);
          return { status: "timeout" };
        }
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

  return { status: "ok", bytes: out };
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

/**
 * Normalize invisible transparent pixels (`alpha === 0`) to `RGB = (0, 0, 0)`
 * in-place so `top6Hash` is 100% invariant across PNG RGBA8 and BMP V4 32-bit
 * encoding/re-encoding (Phase 8 L-5 symmetry).
 */
function normalizeInvisibleTransparentRgbInPlace(
  rgba: Uint8Array,
  totalPixels: number,
  eligiblePixels: number,
): void {
  if (eligiblePixels < totalPixels) {
    for (let i = 0; i < rgba.length; i += 4) {
      if (rgba[i + 3] === 0) {
        rgba[i] = 0;
        rgba[i + 1] = 0;
        rgba[i + 2] = 0;
      }
    }
  }
}

/**
 * Fast read-only probe checking whether `rgba` contains a structurally valid
 * Mode 0 (`standard`) `GES1` header in `seq[0, 32)`.
 */
export function hasValidStandardGes1Header(rgba: Uint8Array, eligiblePixels: number): boolean {
  if (eligiblePixels < GES1_HEADER_PIXELS) {
    return false;
  }
  const seq = new SequentialPixelSequence(rgba, eligiblePixels);
  let header: Uint8Array | null = null;
  try {
    const headerRes = extractBytesFromSequence(rgba, seq, GES1_HEADER_BYTES, 1);
    if (headerRes.status !== "ok") {
      return false;
    }
    header = headerRes.bytes;
    if (!hasGes1Magic(header)) {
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
 * Embed a pre-validated `GENV` v1/v2 `envelope` into an owned RGBA8 buffer IN-PLACE.
 * Checks capacity strictly BEFORE mutating any pixels.
 */
export function embedGes1InRgba8InPlace(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelope: Uint8Array,
  lsbDepth: 1 | 2,
  placement: PlacementMode,
  placementKey: string | undefined,
  signal?: AbortSignal,
  deadlineMs?: number,
): Result<Ges1EmbedPixelResult> {
  if (signal?.aborted) {
    return err("CANCELLED", "EMBED_CANCELLED", "Steganographic embedding cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Steganographic embedding time limit exceeded.");
  }
  if (rgba.length !== width * height * 4) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_BUFFER",
      "RGBA buffer length does not match image dimensions.",
    );
  }

  const eligiblePixels = countEligibleOpaquePixels(rgba);
  const capacityMaxBytes = calculateStegoCapacityBytes(eligiblePixels, lsbDepth);
  if (envelope.length > capacityMaxBytes) {
    return err(
      "CAPACITY_EXCEEDED",
      "CAPACITY_EXCEEDED",
      "Envelope exceeds carrier steganographic capacity.",
    );
  }

  let seq: PixelSequence | undefined;
  let header: Uint8Array | undefined;
  const metrics: EmbedMetrics = { sse: 0, modifiedChannels: 0 };

  try {
    normalizeInvisibleTransparentRgbInPlace(rgba, width * height, eligiblePixels);

    header = buildGes1Header(lsbDepth, placement, envelope.length);
    const seqRes = createPixelSequence(
      placement,
      placementKey,
      width,
      height,
      eligiblePixels,
      rgba,
      signal,
    );
    if (!seqRes.ok) {
      if (seqRes.error.code === "CANCELLED") {
        return err("CANCELLED", "EMBED_CANCELLED", "Steganographic embedding cancelled.");
      }
      return seqRes;
    }
    seq = seqRes.value;

    // Embed 12-byte header at 1 LSB/channel into seq[0, 32).
    const hdrStatus = embedBytesInPlace(rgba, seq, header, 1, metrics, signal, deadlineMs);
    if (hdrStatus === "cancelled") {
      return err("CANCELLED", "EMBED_CANCELLED", "Steganographic embedding cancelled.");
    }
    if (hdrStatus === "timeout") {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Steganographic embedding time limit exceeded.");
    }
    // Embed GENV v1/v2 body at lsbDepth bits/channel into seq[32, 32 + bodyPixels).
    const bodyStatus = embedBytesInPlace(rgba, seq, envelope, lsbDepth, metrics, signal, deadlineMs);
    if (bodyStatus === "cancelled") {
      return err("CANCELLED", "EMBED_CANCELLED", "Steganographic embedding cancelled.");
    }
    if (bodyStatus === "timeout") {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Steganographic embedding time limit exceeded.");
    }

    if (signal?.aborted) {
      return err("CANCELLED", "EMBED_CANCELLED", "Steganographic embedding cancelled.");
    }
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "Steganographic embedding time limit exceeded.");
    }

    const totalEligibleChannels = eligiblePixels * 3;
    const mse = metrics.sse / (width * height * 3);
    const psnrDb =
      metrics.sse === 0 ? Number.POSITIVE_INFINITY : 10 * Math.log10((255 * 255) / mse);
    const utilizationPercent = (envelope.length / capacityMaxBytes) * 100;

    return ok({
      eligiblePixels,
      totalEligibleChannels,
      modifiedChannels: metrics.modifiedChannels,
      capacityMaxBytes,
      capacityUsedBytes: envelope.length,
      utilizationPercent,
      psnrDb,
      lsbDepth,
      placement,
    });
  } finally {
    wipeBytes(header);
    seq?.wipe();
  }
}

/**
 * Extract an embedded `GENV` v1 or v2 envelope from a decoded RGBA8 buffer
 * following exact Steps 2..10 of docs/STEGANOGRAPHY.md §3.5.
 * Note: may normalize invisible `alpha === 0` RGB bytes to `(0, 0, 0)` in-place
 * for keyed `top6Hash` symmetry (callers pass an owned temporary buffer).
 */
export function extractGes1FromRgba8(
  width: number,
  height: number,
  rgba: Uint8Array,
  placement: PlacementMode,
  placementKey: string | undefined,
  signal?: AbortSignal,
  deadlineMs?: number,
): Result<Ges1ExtractPixelResult> {
  if (signal?.aborted) {
    return err("CANCELLED", "EXTRACT_CANCELLED", "Steganographic extraction cancelled.");
  }
  if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Steganographic extraction time limit exceeded.");
  }
  if (rgba.length !== width * height * 4) {
    return err(
      "MALFORMED_CARRIER",
      "INVALID_PIXEL_BUFFER",
      "RGBA buffer length does not match image dimensions.",
    );
  }

  let seq: PixelSequence | undefined;
  let header: Uint8Array | null = null;

  try {
    // Step 2: Require at least 32 eligible opaque pixels for the GES1 header.
    const eligiblePixels = countEligibleOpaquePixels(rgba);
    if (eligiblePixels < GES1_HEADER_PIXELS) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "Carrier does not contain enough opaque pixels for an embedded envelope.",
      );
    }

    normalizeInvisibleTransparentRgbInPlace(rgba, width * height, eligiblePixels);

    const seqRes = createPixelSequence(
      placement,
      placementKey,
      width,
      height,
      eligiblePixels,
      rgba,
      signal,
    );
    if (!seqRes.ok) {
      if (seqRes.error.code === "CANCELLED") {
        return err("CANCELLED", "EXTRACT_CANCELLED", "Steganographic extraction cancelled.");
      }
      return seqRes;
    }
    seq = seqRes.value;

    // Step 3: Extract 12-byte header from seq[0, 32) at 1 LSB/channel.
    const headerRes = extractBytesFromSequence(rgba, seq, GES1_HEADER_BYTES, 1, signal, deadlineMs);
    if (headerRes.status === "cancelled") {
      return err("CANCELLED", "EXTRACT_CANCELLED", "Steganographic extraction cancelled.");
    }
    if (headerRes.status === "timeout") {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Steganographic extraction time limit exceeded.");
    }
    header = headerRes.bytes;

    // Step 4: Check "GES1" magic.
    if (!hasGes1Magic(header)) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "No GhostEnvelope steganographic header found in carrier.",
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
    const bodyRes = extractBytesFromSequence(rgba, seq, payloadLength, lsbDepth, signal, deadlineMs);
    if (bodyRes.status === "cancelled") {
      return err("CANCELLED", "EXTRACT_CANCELLED", "Steganographic extraction cancelled.");
    }
    if (bodyRes.status === "timeout") {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "Steganographic extraction time limit exceeded.");
    }
    const envelopeBytes = bodyRes.bytes;

    // Step 10: Verify extracted bytes pass GENV v1 or v2 outer framing inspection.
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
    wipeBytes(header);
    seq?.wipe();
  }
}
