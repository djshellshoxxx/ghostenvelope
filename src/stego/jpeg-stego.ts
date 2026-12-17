/**
 * GhostEnvelope v2 Lossless Quantized JPEG DCT AC Steganography Engine (`GEJ1`).
 *
 * Strictly conforms to docs/CARRIER_FORMATS.md §1 and §5.2:
 * - Encrypt-first invariant: rejects any payload failing `inspectEnvelope` (GENV v1 or v2).
 * - Lossless Y-channel quantized AC coefficient embedding (`2 <= |c| <= 1023`) in canonical
 *   block raster order (`by = 0..yBlocksH-1, bx = 0..yBlocksW-1, k = 1..63`), invariant across
 *   4:2:0, 4:4:4, grayscale, SOF0, SOF1, and SOF2.
 * - Sign-preserving magnitude-LSB (`mag = |c|; newMag = (mag & ~1) | b; newC = c < 0 ? -newMag : newMag`).
 * - Dual embedding paths:
 *   1. Direct Huffman-domain path (zero re-quantization loss when all §5.2 preconditions hold).
 *   2. Transcode path (RGBA8 + EXIF orientation -> FDCT + Quantize -> GEJ1 -> canonical SOF0).
 * - Standard Mode 0 (sequential) and Keyed Mode 1 (`dctTopHash` + HKDF-SHA256 `GEJ1-PERM\0` +
 *   reused `SparsePixelPermutation`).
 * - Exact 10-step fail-closed extraction validation order.
 * - Mandatory local round-trip verification (`extractEnvelopeFromJpeg` + `constantTimeEqual`).
 *
 * Pure domain module: zero Canvas, DOM, network, storage, or external dependencies.
 */

import {
  constantTimeEqual,
  createSha256Hasher,
  hkdfSha256,
  sha256Concat,
  validatePasswordBytes,
} from "../crypto/index.js";
import { inspectEnvelope } from "../envelope/index.js";
import {
  DEFAULT_JPEG_QUALITY,
  MAX_JPEG_CODEC_DURATION_MS,
  applyExifOrientationRgba8,
  dctToRgba8,
  decodeJpegDct,
  encodeDctToBaselineJpeg,
  encodeRgba8ToDct,
  resolveJpegLimits,
  validateJpegQuality,
  type DecodedJpegDct,
  type JpegColorSpace,
  type JpegDecodeOptions,
  type JpegDctEncodeInput,
  type JpegFrameType,
  type JpegSubsampling,
} from "../jpeg/index.js";
import type { MetadataField } from "../metadata/index.js";
import {
  GEJ1_HEADER_BYTES,
  GEJ1_HEADER_COEFFS,
  GEJ1_MAGIC,
  MAX_JPEG_STEGO_ENVELOPE_BYTES,
  MIN_GENV_V1_BYTES,
  crc24,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  wipeBytes,
  type Result,
} from "../shared/index.js";
import { SparsePixelPermutation } from "./permutation.js";
import type { PlacementMode, StegoProgressCallback } from "./png-stego.js";

const utf8Encoder = new TextEncoder();

export const GEJ1_PERM_SALT_DOMAIN = utf8Encoder.encode("GEJ1-PERM\0");
export const GEJ1_STEGO_KEY_DOMAIN = utf8Encoder.encode("GhostEnvelope-v2-JpegStegoKey\0");
export const GEJ1_CHACHA_PERM_INFO = utf8Encoder.encode("GhostEnvelope-v2-JpegChaChaPerm");

const GEJ1_PERM_SALT_BYTES = 54; // 10 + 4 + 4 + 4 + 32
const DCT_TOP_HASH_SCRATCH_BYTES = 65_532; // <= 64 KiB, exact multiple of 3 bytes
const ABORT_CHECK_BYTE_MASK = 0xfff; // Check AbortSignal every 4096 bytes

export interface JpegCapacityInfo {
  readonly eligibleCoeffs: number;
  readonly capacityBytes: number;
}

export interface JpegDirectPathCheckOptions {
  readonly applyExifOrientation?: boolean;
  readonly hasTransform?: boolean;
  readonly jpegQuality?: number;
  readonly jpegSubsampling?: "4:4:4" | "4:2:0";
}

export interface JpegStegoEmbedOptions {
  readonly placement?: PlacementMode;
  /** `undefined` => Mode 0 (standard); `""` or invalid UTF-8 / >1024 B => `INVALID_KEY`; valid string => Mode 1 (keyed). */
  readonly placementKey?: string;
  /** Apply JPEG EXIF orientation (2..8) before embedding (default `true`; triggers transcode path if orientation in 2..8). */
  readonly applyExifOrientation?: boolean;
  /** Optional target JPEG quality `50..100` (if provided on JPEG input, triggers transcode path; default `92` on transcode). */
  readonly jpegQuality?: number;
  /** Optional target JPEG subsampling (if provided on JPEG input, triggers transcode path; default `"4:2:0"` on transcode). */
  readonly jpegSubsampling?: "4:4:4" | "4:2:0";
  /** Optional DPI written to APP0 JFIF (auto-synced with EXIF when omitted). */
  readonly dpi?: number;
  /** Optional validated EXIF APP1 payload (`"Exif\0\0" + TIFF` or raw TIFF). Default omits APP1 ("strip-all"). */
  readonly exifApp1Bytes?: Uint8Array;
}

export interface JpegRgbaStegoEmbedOptions {
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
  /** JPEG quality `50..100` (default `92`). */
  readonly jpegQuality?: number;
  /** JPEG chroma subsampling (`"4:2:0"` or `"4:4:4"`, default `"4:2:0"`). */
  readonly jpegSubsampling?: "4:4:4" | "4:2:0";
  readonly dpi?: number;
  readonly exifApp1Bytes?: Uint8Array;
}

export interface JpegStegoExtractOptions {
  readonly placement?: PlacementMode;
  readonly placementKey?: string;
}

export interface JpegStegoEmbedResult {
  readonly outputJpeg: Uint8Array;
  readonly verifiedRoundTrip: true;
  readonly pathUsed: "direct" | "transcode";
  readonly width: number;
  readonly height: number;
  readonly eligibleCoeffs: number;
  readonly modifiedCoeffs: number;
  readonly capacityMaxBytes: number;
  readonly capacityUsedBytes: number;
  readonly utilizationPercent: number;
}

export interface JpegStegoExtractResult {
  readonly envelopeBytes: Uint8Array;
  readonly placement: PlacementMode;
  readonly bitsPerCoeff: 1;
  readonly width: number;
  readonly height: number;
  readonly eligibleCoeffs: number;
}

export interface JpegCarrierInspection {
  readonly width: number;
  readonly height: number;
  readonly fileBytes: number;
  readonly frameType: JpegFrameType;
  readonly colorSpace: JpegColorSpace;
  readonly subsampling: JpegSubsampling;
  readonly eligibleCoeffs: number;
  readonly capacityBytes: number;
  readonly hasStandardStegoHeader: boolean;
  readonly directPathEligible: boolean;
  readonly exifOrientation?: number;
  readonly metadataFields: readonly MetadataField[];
}

interface CoeffSequence {
  nextCoeffIndex(): number;
  wipe(): void;
}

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

function hasGej1Magic(header: Uint8Array): boolean {
  return (
    header.length >= 4 &&
    header[0] === GEJ1_MAGIC[0] &&
    header[1] === GEJ1_MAGIC[1] &&
    header[2] === GEJ1_MAGIC[2] &&
    header[3] === GEJ1_MAGIC[3]
  );
}

/**
 * Check whether a quantized Y-channel AC coefficient `c` is eligible for shrinkage-free
 * `GEJ1` magnitude-LSB steganography (`2 <= |c| <= 1023`).
 */
export function isEligibleJpegAcCoeff(c: number): boolean {
  const mag = c < 0 ? -c : c;
  return mag >= 2 && mag <= 1023;
}

/**
 * Sign-preserving magnitude-LSB embedding for an eligible coefficient (`2 <= |c| <= 1023`).
 * Closed over `[2, 1023]` and `[-1023, -2]`: e.g. `-2 <-> -3`, `-1022 <-> -1023`, `2 <-> 3`.
 */
export function embedBitInJpegCoeff(c: number, bit: 0 | 1): number {
  const mag = c < 0 ? -c : c;
  const newMag = (mag & ~1) | (bit & 1);
  return c < 0 ? -newMag : newMag;
}

/**
 * Extract the magnitude LSB (`|c| & 1`) from an eligible Y-channel AC coefficient.
 */
export function extractBitFromJpegCoeff(c: number): 0 | 1 {
  const mag = c < 0 ? -c : c;
  return (mag & 1) as 0 | 1;
}

/**
 * Compute exact maximum embeddable GENV envelope byte length for `eligibleCoeffs`
 * eligible Y-AC coefficients (`2 <= |c| <= 1023`), reserving `96` coefficients for
 * the 12-byte `GEJ1` header and capping at `MAX_JPEG_STEGO_ENVELOPE_BYTES` (4 MiB).
 */
export function calculateJpegStegoCapacityBytes(eligibleCoeffs: number): number {
  if (!Number.isSafeInteger(eligibleCoeffs) || eligibleCoeffs < GEJ1_HEADER_COEFFS) {
    return 0;
  }
  const usable = eligibleCoeffs - GEJ1_HEADER_COEFFS;
  return Math.min(MAX_JPEG_STEGO_ENVELOPE_BYTES, Math.floor(usable / 8));
}

/**
 * Count eligible Y-channel AC coefficients (`2 <= |c| <= 1023`, `k = 1..63` in block
 * raster order) and compute exact `GEJ1` byte capacity directly from quantized Y blocks.
 */
export function computeJpegCapacityFromBlocks(yBlocks: Int16Array): JpegCapacityInfo {
  const numBlocks = Math.floor(yBlocks.length / 64);
  let eligibleCoeffs = 0;
  for (let b = 0; b < numBlocks; b++) {
    const base = b * 64;
    for (let k = 1; k < 64; k++) {
      const c = yBlocks[base + k]!;
      const mag = c < 0 ? -c : c;
      if (mag >= 2 && mag <= 1023) {
        eligibleCoeffs++;
      }
    }
  }
  return {
    eligibleCoeffs,
    capacityBytes: calculateJpegStegoCapacityBytes(eligibleCoeffs),
  };
}

function startJpegDeadline(codecOpts?: JpegDecodeOptions): Result<number | undefined> {
  const maxDurationMs = codecOpts?.maxDurationMs;
  if (maxDurationMs === undefined) return ok(undefined);
  if (
    typeof maxDurationMs !== "number" ||
    !Number.isSafeInteger(maxDurationMs) ||
    maxDurationMs < 1 ||
    maxDurationMs > MAX_JPEG_CODEC_DURATION_MS
  ) {
    return err(
      "RESOURCE_LIMIT",
      "INVALID_LIMITS",
      "JPEG maxDurationMs must be a positive integer within bounds.",
    );
  }
  return ok(performance.now() + maxDurationMs);
}

function remainingJpegDurationMs(deadlineMs: number | undefined): number | undefined {
  if (deadlineMs === undefined) return undefined;
  const rem = Math.floor(deadlineMs - performance.now());
  return rem < 1 ? 0 : Math.min(MAX_JPEG_CODEC_DURATION_MS, rem);
}

function withRemainingJpegCodecOpts(
  codecOpts: JpegDecodeOptions | undefined,
  deadlineMs: number | undefined,
): { readonly opts: JpegDecodeOptions | undefined; readonly timedOut: boolean } {
  const rem = remainingJpegDurationMs(deadlineMs);
  if (rem === undefined) return { opts: codecOpts, timedOut: false };
  if (rem < 1) return { opts: codecOpts, timedOut: true };
  return {
    opts: { ...codecOpts, maxDurationMs: rem },
    timedOut: false,
  };
}

function wipeDecodedJpegBlocks(dct: DecodedJpegDct): void {
  for (const comp of dct.components) {
    comp.blocks.fill(0);
  }
}

/**
 * Compute the 32-byte LSB-invariant cover digest `dctTopHash` for `GEJ1` Mode 1 keyed
 * placement per docs/CARRIER_FORMATS.md §5.2:
 *
 * `SHA-256(u32BE(width) || u32BE(height) || u32BE(E) || [signByte, (maskedMag >> 8), (maskedMag & 0xFF)]...)`
 * streamed through a single `<= 64 KiB` scratch buffer over every Y-AC coefficient in
 * strict block raster order (`by, bx, k = 1..63`). Checks optional `signal?.aborted`
 * every ~64 KiB flush (returning `null` if cancelled).
 */
export function computeJpegDctTopHash(
  width: number,
  height: number,
  eligibleCoeffs: number,
  yBlocks: Int16Array,
): Uint8Array;
export function computeJpegDctTopHash(
  width: number,
  height: number,
  eligibleCoeffs: number,
  yBlocks: Int16Array,
  signal: AbortSignal | undefined,
): Uint8Array | null;
export function computeJpegDctTopHash(
  width: number,
  height: number,
  eligibleCoeffs: number,
  yBlocks: Int16Array,
  signal?: AbortSignal,
): Uint8Array | null {
  if (signal?.aborted) {
    return null;
  }
  const numBlocks = Math.floor(yBlocks.length / 64);
  const prefix = new Uint8Array(12);
  const scratch = new Uint8Array(DCT_TOP_HASH_SCRATCH_BYTES);
  const hasher = createSha256Hasher();

  try {
    writeU32BE(prefix, 0, width);
    writeU32BE(prefix, 4, height);
    writeU32BE(prefix, 8, eligibleCoeffs);
    hasher.update(prefix);

    let cursor = 0;
    for (let b = 0; b < numBlocks; b++) {
      const base = b * 64;
      for (let k = 1; k < 64; k++) {
        const c = yBlocks[base + k]!;
        const signByte = c === 0 ? 0 : c > 0 ? 1 : 2;
        const mag = c < 0 ? -c : c;
        const maskedMag = mag >= 2 && mag <= 1023 ? mag & ~1 : mag;
        scratch[cursor++] = signByte;
        scratch[cursor++] = (maskedMag >>> 8) & 0xff;
        scratch[cursor++] = maskedMag & 0xff;
        if (cursor === DCT_TOP_HASH_SCRATCH_BYTES) {
          if (signal?.aborted) {
            return null;
          }
          hasher.update(scratch);
          cursor = 0;
        }
      }
    }
    if (signal?.aborted) {
      return null;
    }
    if (cursor > 0) {
      hasher.update(scratch.subarray(0, cursor));
    }
    return hasher.digest();
  } finally {
    wipeBytes(prefix, scratch);
    hasher.destroy();
  }
}

/**
 * Mode 0 (Standard Sequential): streams flat `yBlocks` indices (`b * 64 + k`, `k = 1..63`)
 * of eligible Y-AC coefficients (`2 <= |c| <= 1023`) in canonical block raster order
 * with zero index-array allocation.
 */
class SequentialCoeffSequence implements CoeffSequence {
  private readonly yBlocks: Int16Array;
  private readonly numBlocks: number;
  private readonly eligibleCoeffs: number;
  private blockIdx = 0;
  private coeffK = 1;
  private yielded = 0;

  constructor(yBlocks: Int16Array, eligibleCoeffs: number) {
    this.yBlocks = yBlocks;
    this.numBlocks = Math.floor(yBlocks.length / 64);
    this.eligibleCoeffs = eligibleCoeffs;
  }

  nextCoeffIndex(): number {
    if (this.yielded >= this.eligibleCoeffs) {
      throw new RangeError("SequentialCoeffSequence exhausted.");
    }
    const blocks = this.yBlocks;
    const totalBlocks = this.numBlocks;
    while (this.blockIdx < totalBlocks) {
      const base = this.blockIdx * 64;
      while (this.coeffK < 64) {
        const idx = base + this.coeffK;
        this.coeffK++;
        const c = blocks[idx]!;
        const mag = c < 0 ? -c : c;
        if (mag >= 2 && mag <= 1023) {
          this.yielded++;
          return idx;
        }
      }
      this.blockIdx++;
      this.coeffK = 1;
    }
    throw new RangeError("SequentialCoeffSequence exhausted.");
  }

  wipe(): void {
    this.blockIdx = this.numBlocks;
    this.yielded = this.eligibleCoeffs;
  }
}

/**
 * Compact `Uint32Array(numBlocks)` (`<= 1 MiB` at 16 Mpx) per-block prefix-sum
 * lookup for keyed `GEJ1` coefficient selection, replacing a flat 48 MiB
 * `Uint32Array(eligibleCoeffs)` allocation.
 */
function buildEligibleCoeffBlockPrefixSums(yBlocks: Int16Array): Uint32Array {
  const numBlocks = Math.floor(yBlocks.length / 64);
  const prefixSums = new Uint32Array(numBlocks);
  let running = 0;
  for (let b = 0; b < numBlocks; b++) {
    const base = b * 64;
    for (let k = 1; k < 64; k++) {
      const c = yBlocks[base + k]!;
      const mag = c < 0 ? -c : c;
      if (mag >= 2 && mag <= 1023) {
        running++;
      }
    }
    prefixSums[b] = running;
  }
  return prefixSums;
}

class KeyedCoeffSequence implements CoeffSequence {
  private readonly perm: SparsePixelPermutation;
  private readonly yBlocks: Int16Array;
  private readonly blockPrefixSums: Uint32Array;
  private readonly numBlocks: number;

  constructor(
    perm: SparsePixelPermutation,
    yBlocks: Int16Array,
    blockPrefixSums: Uint32Array,
  ) {
    this.perm = perm;
    this.yBlocks = yBlocks;
    this.blockPrefixSums = blockPrefixSums;
    this.numBlocks = blockPrefixSums.length;
  }

  nextCoeffIndex(): number {
    const ord = this.perm.nextEligibleOrdinal();
    let lo = 0;
    let hi = this.numBlocks - 1;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.blockPrefixSums[mid]! > ord) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    const prev = lo > 0 ? this.blockPrefixSums[lo - 1]! : 0;
    let remaining = ord - prev;
    const base = lo * 64;
    const blocks = this.yBlocks;
    for (let k = 1; k < 64; k++) {
      const idx = base + k;
      const c = blocks[idx]!;
      const mag = c < 0 ? -c : c;
      if (mag >= 2 && mag <= 1023) {
        if (remaining === 0) {
          return idx;
        }
        remaining--;
      }
    }
    throw new RangeError("Eligible JPEG coefficient ordinal out of bounds.");
  }

  wipe(): void {
    this.perm.wipe();
    this.blockPrefixSums.fill(0);
  }
}

function resolvePlacementOptions(
  placementInput: unknown,
  placementKeyInput: unknown,
): Result<{ readonly placement: PlacementMode; readonly placementKey?: string }> {
  let placement: PlacementMode;
  if (placementInput === undefined) {
    placement = placementKeyInput !== undefined ? "keyed" : "standard";
  } else if (placementInput === "standard" || placementInput === "keyed") {
    placement = placementInput;
  } else {
    return err(
      "UNSUPPORTED_VERSION",
      "INVALID_PLACEMENT_MODE",
      "Steganographic placement mode must be 'standard' or 'keyed'.",
    );
  }

  if (placement === "keyed") {
    const keyRes = validatePasswordBytes(placementKeyInput);
    if (!keyRes.ok) {
      return err(
        "INVALID_KEY",
        keyRes.error.reason,
        "Placement key must be a non-empty UTF-8 string (1..1024 bytes, no lone surrogates).",
      );
    }
    wipeBytes(keyRes.value);
    return ok({ placement: "keyed", placementKey: placementKeyInput as string });
  }

  if (placementKeyInput !== undefined) {
    return err(
      "INVALID_KEY",
      "UNEXPECTED_PLACEMENT_KEY",
      "Placement key must only be provided when placement mode is 'keyed'.",
    );
  }
  return ok({ placement: "standard" });
}

function createCoeffSequence(
  placement: PlacementMode,
  placementKey: string | undefined,
  width: number,
  height: number,
  eligibleCoeffs: number,
  yBlocks: Int16Array,
  signal?: AbortSignal,
): Result<CoeffSequence> {
  if (placement === "standard") {
    return ok(new SequentialCoeffSequence(yBlocks, eligibleCoeffs));
  }

  if (signal?.aborted) {
    return err("CANCELLED", "PERM_CANCELLED", "JPEG keyed permutation derivation cancelled.");
  }

  const keyRes = validatePasswordBytes(placementKey);
  if (!keyRes.ok) {
    return err(
      "INVALID_KEY",
      keyRes.error.reason,
      "Placement key must be a non-empty UTF-8 string (1..1024 bytes, no lone surrogates).",
    );
  }

  const placementKeyUtf8 = keyRes.value;
  let dctTopHash: Uint8Array | undefined;
  let salt: Uint8Array | undefined;
  let ikm: Uint8Array | undefined;
  let prngSeed: Uint8Array | undefined;

  try {
    const hashRes = computeJpegDctTopHash(width, height, eligibleCoeffs, yBlocks, signal);
    if (hashRes === null) {
      return err("CANCELLED", "PERM_CANCELLED", "JPEG keyed permutation derivation cancelled.");
    }
    dctTopHash = hashRes;

    salt = new Uint8Array(GEJ1_PERM_SALT_BYTES);
    salt.set(GEJ1_PERM_SALT_DOMAIN, 0);
    writeU32BE(salt, 10, width);
    writeU32BE(salt, 14, height);
    writeU32BE(salt, 18, eligibleCoeffs);
    salt.set(dctTopHash, 22);

    ikm = sha256Concat(GEJ1_STEGO_KEY_DOMAIN, placementKeyUtf8);
    prngSeed = hkdfSha256(ikm, salt, GEJ1_CHACHA_PERM_INFO, 44);

    const chachaKey = prngSeed.subarray(0, 32);
    const chachaNonce = prngSeed.subarray(32, 44);
    const blockPrefixSums = buildEligibleCoeffBlockPrefixSums(yBlocks);

    return ok(
      new KeyedCoeffSequence(
        new SparsePixelPermutation(chachaKey, chachaNonce, eligibleCoeffs, null),
        yBlocks,
        blockPrefixSums,
      ),
    );
  } finally {
    wipeBytes(placementKeyUtf8, dctTopHash, salt, ikm, prngSeed);
  }
}

function buildGej1Header(placement: PlacementMode, payloadLength: number): Uint8Array {
  const header = new Uint8Array(GEJ1_HEADER_BYTES);
  header[0] = GEJ1_MAGIC[0];
  header[1] = GEJ1_MAGIC[1];
  header[2] = GEJ1_MAGIC[2];
  header[3] = GEJ1_MAGIC[3];
  const placementBit = placement === "keyed" ? 1 : 0;
  header[4] = 0x01 | (placementBit << 2);
  writeU32BE(header, 5, payloadLength);
  const checksum = crc24(header, 0, 9);
  header[9] = (checksum >>> 16) & 0xff;
  header[10] = (checksum >>> 8) & 0xff;
  header[11] = checksum & 0xff;
  return header;
}

type CoeffLoopStopReason = "ok" | "cancelled" | "timeout";

function embedBytesInCoeffs(
  yBlocks: Int16Array,
  seq: CoeffSequence,
  data: Uint8Array,
  metrics: { modifiedCoeffs: number },
  signal?: AbortSignal,
  deadlineMs?: number,
): CoeffLoopStopReason {
  let modified = metrics.modifiedCoeffs;
  const len = data.length;
  for (let i = 0; i < len; i++) {
    if ((i & ABORT_CHECK_BYTE_MASK) === 0) {
      if (signal?.aborted) return "cancelled";
      if (deadlineMs !== undefined && performance.now() >= deadlineMs) return "timeout";
    }
    const byteVal = data[i]!;
    for (let shift = 7; shift >= 0; shift--) {
      const idx = seq.nextCoeffIndex();
      const oldC = yBlocks[idx]!;
      const bit = ((byteVal >>> shift) & 1) as 0 | 1;
      const newC = embedBitInJpegCoeff(oldC, bit);
      if (newC !== oldC) {
        yBlocks[idx] = newC;
        modified++;
      }
    }
  }
  metrics.modifiedCoeffs = modified;
  return "ok";
}

function extractBytesFromCoeffs(
  yBlocks: Int16Array,
  seq: CoeffSequence,
  byteLength: number,
  signal?: AbortSignal,
  deadlineMs?: number,
):
  | { readonly status: "ok"; readonly bytes: Uint8Array }
  | { readonly status: "cancelled" }
  | { readonly status: "timeout" } {
  const out = new Uint8Array(byteLength);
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
      const idx = seq.nextCoeffIndex();
      byteVal = (byteVal << 1) | extractBitFromJpegCoeff(yBlocks[idx]!);
    }
    out[i] = byteVal;
  }
  return { status: "ok", bytes: out };
}

function hasValidStandardGej1Header(yBlocks: Int16Array, eligibleCoeffs: number): boolean {
  if (eligibleCoeffs < GEJ1_HEADER_COEFFS) {
    return false;
  }
  const seq = new SequentialCoeffSequence(yBlocks, eligibleCoeffs);
  let header: Uint8Array | null = null;
  try {
    const headerRes = extractBytesFromCoeffs(yBlocks, seq, GEJ1_HEADER_BYTES);
    if (headerRes.status !== "ok") {
      return false;
    }
    header = headerRes.bytes;
    if (!hasGej1Magic(header)) {
      return false;
    }
    const storedCrc24 = (header[9]! << 16) | (header[10]! << 8) | header[11]!;
    if (storedCrc24 !== crc24(header, 0, 9)) {
      return false;
    }
    const flags = header[4]!;
    if ((flags & 0xf8) !== 0 || (flags & 0x03) !== 1) {
      return false;
    }
    const placementBit = (flags >>> 2) & 1;
    if (placementBit !== 0) {
      return false;
    }
    const payloadLength = readU32BE(header, 5);
    const maxCap = calculateJpegStegoCapacityBytes(eligibleCoeffs);
    return payloadLength >= MIN_GENV_V1_BYTES && payloadLength <= maxCap;
  } finally {
    wipeBytes(header);
    seq.wipe();
  }
}

/**
 * Evaluate strict Direct Huffman-Domain Path eligibility per docs/CARRIER_FORMATS.md §5.2:
 * Returns `true` ONLY when source is SOF0/SOF1/SOF2, all DQT tables are 8-bit (`Pq === 0`),
 * color space is Y/YCbCr (not Adobe APP14 RGB), all decoded AC coeffs satisfy `|c| <= 1023`,
 * all DC diffs fit Baseline `[-2047, 2047]`, `exifOrientation` is absent or `1` without
 * malformed EXIF (or `applyExifOrientation === false`), and no transform / quality /
 * subsampling change is requested.
 */
export function isDirectJpegPathEligible(
  dct: DecodedJpegDct,
  options?: JpegDirectPathCheckOptions,
): boolean {
  if (dct.frameType !== "SOF0" && dct.frameType !== "SOF1" && dct.frameType !== "SOF2") {
    return false;
  }
  if (!dct.allQuantTables8Bit) {
    return false;
  }
  if (dct.colorSpace === "rgb") {
    return false;
  }
  if (dct.maxAbsAcCoeff > 1023) {
    return false;
  }
  if (!dct.allDcDiffsBaselineValid) {
    return false;
  }
  if (
    options?.applyExifOrientation !== false &&
    (dct.hasMalformedExif === true ||
      (dct.exifOrientation !== undefined && dct.exifOrientation !== 1))
  ) {
    return false;
  }
  if (options?.hasTransform) {
    return false;
  }
  if (options?.jpegQuality !== undefined) {
    return false;
  }
  if (options?.jpegSubsampling !== undefined) {
    return false;
  }
  return true;
}

/**
 * Inspect a JPEG carrier's frame structure, color space, EXIF metadata/orientation,
 * exact `GEJ1` Y-AC steganographic capacity, direct-path eligibility, and whether a
 * standard Mode 0 `GEJ1` header is present.
 */
export function inspectJpegCarrier(
  jpegBytes: Uint8Array,
  options?: JpegDecodeOptions,
): Result<JpegCarrierInspection> {
  if (options?.signal?.aborted) {
    return err("CANCELLED", "INSPECT_CANCELLED", "JPEG carrier inspection cancelled.");
  }

  const dctRes = decodeJpegDct(jpegBytes, {
    ...options,
    tolerantExif: options?.tolerantExif ?? true,
  });
  if (!dctRes.ok) return dctRes;
  const dct = dctRes.value;
  try {
    const yBlocks = dct.components[0]!.blocks;
    const { eligibleCoeffs, capacityBytes } = computeJpegCapacityFromBlocks(yBlocks);
    const hasStandardStegoHeader = hasValidStandardGej1Header(yBlocks, eligibleCoeffs);

    return ok({
      width: dct.width,
      height: dct.height,
      fileBytes: dct.fileBytes,
      frameType: dct.frameType,
      colorSpace: dct.colorSpace,
      subsampling: dct.subsampling,
      eligibleCoeffs,
      capacityBytes,
      hasStandardStegoHeader,
      directPathEligible: isDirectJpegPathEligible(dct),
      exifOrientation: dct.exifOrientation,
      metadataFields: dct.metadataFields,
    });
  } finally {
    wipeDecodedJpegBlocks(dct);
  }
}

function validateEnvelopeForEmbed(envelopeBytes: Uint8Array): Result<Uint8Array> {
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
      "Only valid encrypted GhostEnvelope (GENV v1 or v2) bytes may be embedded in a JPEG.",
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
 * Extract an embedded `GENV` v1 or v2 envelope from a JPEG carrier following the exact
 * 10-step fail-closed validation order in docs/CARRIER_FORMATS.md §5.2.
 */
export function extractEnvelopeFromJpeg(
  jpegBytes: Uint8Array,
  extractOpts?: JpegStegoExtractOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoExtractResult> {
  const deadlineRes = startJpegDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  if (extractOpts !== undefined && (extractOpts === null || typeof extractOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }

  // Step 1: Validate placement & placementKey ("" / invalid UTF-8 / >1024 B -> INVALID_KEY).
  const placementCheck = resolvePlacementOptions(extractOpts?.placement, extractOpts?.placementKey);
  if (!placementCheck.ok) return placementCheck;
  const { placement, placementKey } = placementCheck.value;

  onProgress?.(10, "decoding");

  const decodeBudget = withRemainingJpegCodecOpts(codecOpts, deadlineMs);
  if (decodeBudget.timedOut) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
  }

  // Step 2: Decode JPEG DCT grid under APP_JPEG_LIMITS (tolerantExif defaults to true for extraction).
  const dctRes = decodeJpegDct(jpegBytes, {
    ...decodeBudget.opts,
    tolerantExif: codecOpts?.tolerantExif ?? true,
  });
  if (!dctRes.ok) return dctRes;

  onProgress?.(55, "extracting");

  const dct = dctRes.value;
  const yBlocks = dct.components[0]!.blocks;
  let seq: CoeffSequence | undefined;
  let header: Uint8Array | null = null;

  try {
    if (codecOpts?.signal?.aborted) {
      return err("CANCELLED", "EXTRACT_CANCELLED", "JPEG steganographic extraction cancelled.");
    }
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG extraction time limit exceeded.");
    }

    // Step 3: Count eligible Y-AC coefficients E (2 <= |c| <= 1023); require E >= 96.
    const { eligibleCoeffs, capacityBytes } = computeJpegCapacityFromBlocks(yBlocks);
    if (eligibleCoeffs < GEJ1_HEADER_COEFFS) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "JPEG carrier does not contain enough eligible Y-AC coefficients for an embedded envelope.",
      );
    }

    const seqRes = createCoeffSequence(
      placement,
      placementKey,
      dct.width,
      dct.height,
      eligibleCoeffs,
      yBlocks,
      codecOpts?.signal,
    );
    if (!seqRes.ok) {
      if (seqRes.error.code === "CANCELLED") {
        return err("CANCELLED", "EXTRACT_CANCELLED", "JPEG steganographic extraction cancelled.");
      }
      return seqRes;
    }
    seq = seqRes.value;

    // Step 4: Extract 12-byte header from seq[0, 96) MSB-first and verify "GEJ1" magic.
    const headerRes = extractBytesFromCoeffs(
      yBlocks,
      seq,
      GEJ1_HEADER_BYTES,
      codecOpts?.signal,
      deadlineMs,
    );
    if (headerRes.status === "cancelled") {
      return err("CANCELLED", "EXTRACT_CANCELLED", "JPEG steganographic extraction cancelled.");
    }
    if (headerRes.status === "timeout") {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG extraction time limit exceeded.");
    }
    header = headerRes.bytes;
    if (!hasGej1Magic(header)) {
      return err(
        "MALFORMED_CARRIER",
        "NO_EMBEDDED_ENVELOPE",
        "No GhostEnvelope GEJ1 steganographic header found in JPEG.",
      );
    }

    // Step 5: Verify 24-bit header CRC.
    const storedCrc24 = (header[9]! << 16) | (header[10]! << 8) | header[11]!;
    if (storedCrc24 !== crc24(header, 0, 9)) {
      return err(
        "MALFORMED_CARRIER",
        "CARRIER_CORRUPTED",
        "Steganographic GEJ1 carrier header checksum is invalid.",
      );
    }

    // Step 6: Verify reserved flags === 0 and bits/coeff === 1.
    const flags = header[4]!;
    if ((flags & 0xf8) !== 0 || (flags & 0x03) !== 1) {
      return err(
        "UNSUPPORTED_VERSION",
        "UNSUPPORTED_STEGO_FLAGS",
        "Unsupported GEJ1 steganographic carrier header flags.",
      );
    }

    // Step 7: Verify placementMode matches requested extraction mode.
    const headerPlacementBit = (flags >>> 2) & 1;
    const expectedPlacementBit = placement === "keyed" ? 1 : 0;
    if (headerPlacementBit !== expectedPlacementBit) {
      return err(
        "MALFORMED_CARRIER",
        "PLACEMENT_MODE_MISMATCH",
        "Steganographic placement mode does not match GEJ1 carrier header.",
      );
    }

    // Step 8: Validate payloadLength in [MIN_GENV_V1_BYTES, maxCapacityBytes].
    const payloadLength = readU32BE(header, 5);
    if (payloadLength < MIN_GENV_V1_BYTES || payloadLength > capacityBytes) {
      return err(
        "MALFORMED_CARRIER",
        "CARRIER_CORRUPTED",
        "Steganographic payload length is outside valid JPEG carrier capacity.",
      );
    }

    // Step 9: Extract payloadLength bytes from seq[96, 96 + payloadLength * 8).
    const bodyRes = extractBytesFromCoeffs(
      yBlocks,
      seq,
      payloadLength,
      codecOpts?.signal,
      deadlineMs,
    );
    if (bodyRes.status === "cancelled") {
      return err("CANCELLED", "EXTRACT_CANCELLED", "JPEG steganographic extraction cancelled.");
    }
    if (bodyRes.status === "timeout") {
      return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG extraction time limit exceeded.");
    }
    const envelopeBytes = bodyRes.bytes;

    // Step 10: Verify extracted bytes pass inspectEnvelope outer framing (GENV v1 or v2).
    const envCheck = inspectEnvelope(envelopeBytes);
    if (!envCheck.ok) {
      wipeBytes(envelopeBytes);
      return err(
        "MALFORMED_ENVELOPE",
        envCheck.error.reason,
        "Extracted JPEG steganographic payload is not a valid GhostEnvelope.",
        envCheck.error.offset,
      );
    }

    return ok({
      envelopeBytes,
      placement,
      bitsPerCoeff: 1,
      width: dct.width,
      height: dct.height,
      eligibleCoeffs,
    });
  } finally {
    wipeBytes(header);
    seq?.wipe();
    wipeDecodedJpegBlocks(dct);
  }
}

function wipeJpegDctInputBlocks(dctInput: JpegDctEncodeInput): void {
  for (const comp of dctInput.components) {
    comp.blocks.fill(0);
  }
}

function embedIntoDctAndVerify(
  dctInput: JpegDctEncodeInput,
  envelope: Uint8Array,
  placement: PlacementMode,
  placementKey: string | undefined,
  pathUsed: "direct" | "transcode",
  encodeOpts: {
    readonly dpi?: number;
    readonly exifApp1Bytes?: Uint8Array;
    readonly codecOpts?: JpegDecodeOptions;
    readonly deadlineMs?: number;
    readonly onProgress?: StegoProgressCallback;
    readonly wipeDctBlocks?: boolean;
  },
): Result<JpegStegoEmbedResult> {
  const { width, height } = dctInput;
  const yBlocks = dctInput.components[0]!.blocks;
  const deadlineMs = encodeOpts.deadlineMs;
  let seq: CoeffSequence | undefined;
  let header: Uint8Array | undefined;
  let outputJpeg: Uint8Array | undefined;

  let eligibleCoeffs = 0;
  let capacityMaxBytes = 0;
  const metrics = { modifiedCoeffs: 0 };

  try {
    const signal = encodeOpts.codecOpts?.signal;
    if (signal?.aborted) {
      return err("CANCELLED", "EMBED_CANCELLED", "JPEG steganographic embedding cancelled.");
    }
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }

    const cap = computeJpegCapacityFromBlocks(yBlocks);
    eligibleCoeffs = cap.eligibleCoeffs;
    capacityMaxBytes = cap.capacityBytes;

    if (envelope.length > capacityMaxBytes) {
      return err(
        "CAPACITY_EXCEEDED",
        "CAPACITY_EXCEEDED",
        "Envelope exceeds JPEG carrier steganographic DCT capacity.",
      );
    }

    header = buildGej1Header(placement, envelope.length);
    const seqRes = createCoeffSequence(
      placement,
      placementKey,
      width,
      height,
      eligibleCoeffs,
      yBlocks,
      signal,
    );
    if (!seqRes.ok) {
      if (seqRes.error.code === "CANCELLED") {
        return err("CANCELLED", "EMBED_CANCELLED", "JPEG steganographic embedding cancelled.");
      }
      return seqRes;
    }
    seq = seqRes.value;

    const hdrStatus = embedBytesInCoeffs(yBlocks, seq, header, metrics, signal, deadlineMs);
    if (hdrStatus === "cancelled") {
      return err("CANCELLED", "EMBED_CANCELLED", "JPEG steganographic embedding cancelled.");
    }
    if (hdrStatus === "timeout") {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }
    const bodyStatus = embedBytesInCoeffs(yBlocks, seq, envelope, metrics, signal, deadlineMs);
    if (bodyStatus === "cancelled") {
      return err("CANCELLED", "EMBED_CANCELLED", "JPEG steganographic embedding cancelled.");
    }
    if (bodyStatus === "timeout") {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }

    seq.wipe();
    seq = undefined;
    wipeBytes(header);
    header = undefined;

    encodeOpts.onProgress?.(60, "embedding");

    const limitsRes = resolveJpegLimits(encodeOpts.codecOpts?.limits);
    if (!limitsRes.ok) return limitsRes;

    const encRemaining = remainingJpegDurationMs(deadlineMs);
    if (encRemaining !== undefined && encRemaining < 1) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }

    const encodedRes = encodeDctToBaselineJpeg(dctInput, {
      dpi: encodeOpts.dpi,
      exifApp1Bytes: encodeOpts.exifApp1Bytes,
      maxFileBytes: limitsRes.value.maxFileBytes,
      signal,
      maxDurationMs: encRemaining,
    });
    if (encodeOpts.wipeDctBlocks) {
      wipeJpegDctInputBlocks(dctInput);
    }
    if (!encodedRes.ok) return encodedRes;
    outputJpeg = encodedRes.value;
  } finally {
    if (encodeOpts.wipeDctBlocks) {
      wipeJpegDctInputBlocks(dctInput);
    }
    wipeBytes(header);
    seq?.wipe();
  }

  encodeOpts.onProgress?.(80, "verifying");

  const verifyBudget = withRemainingJpegCodecOpts(encodeOpts.codecOpts, deadlineMs);
  if (verifyBudget.timedOut) {
    wipeBytes(outputJpeg);
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG verification time limit exceeded.");
  }

  // Mandatory local round-trip verification (docs/CARRIER_FORMATS.md §1.4 & §5.2).
  const verifyExtractOpts: JpegStegoExtractOptions =
    placement === "keyed"
      ? { placement: "keyed", placementKey }
      : { placement: "standard" };
  const verifyRes = extractEnvelopeFromJpeg(outputJpeg, verifyExtractOpts, verifyBudget.opts);
  if (!verifyRes.ok) {
    wipeBytes(outputJpeg);
    if (verifyRes.error.code === "CANCELLED" || verifyRes.error.code === "RESOURCE_LIMIT") {
      return verifyRes;
    }
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_VERIFY_FAILED",
      "Embedded JPEG failed mandatory local round-trip verification.",
    );
  }

  const matched =
    verifyRes.value.placement === placement &&
    verifyRes.value.width === width &&
    verifyRes.value.height === height &&
    verifyRes.value.eligibleCoeffs === eligibleCoeffs &&
    constantTimeEqual(verifyRes.value.envelopeBytes, envelope);
  wipeBytes(verifyRes.value.envelopeBytes);

  if (!matched) {
    wipeBytes(outputJpeg);
    return err(
      "MALFORMED_CARRIER",
      "ROUND_TRIP_MISMATCH",
      "Embedded JPEG round-trip verification bytes did not match input envelope.",
    );
  }

  encodeOpts.onProgress?.(100, "verifying");

  const utilizationPercent = (envelope.length / capacityMaxBytes) * 100;

  return ok({
    outputJpeg,
    verifiedRoundTrip: true,
    pathUsed,
    width,
    height,
    eligibleCoeffs,
    modifiedCoeffs: metrics.modifiedCoeffs,
    capacityMaxBytes,
    capacityUsedBytes: envelope.length,
    utilizationPercent,
  });
}

/**
 * Embed directly into a caller-owned `DecodedJpegDct` on the lossless Direct Path
 * (used by unified carrier adapters to avoid re-decoding the source JPEG twice).
 * Zeroes owned DCT component block buffers before returning.
 */
export function embedEnvelopeInOwnedJpegDct(
  dct: DecodedJpegDct,
  envelopeBytes: Uint8Array,
  embedOpts?: JpegStegoEmbedOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoEmbedResult> {
  let completed = false;
  try {
    const deadlineRes = startJpegDeadline(codecOpts);
    if (!deadlineRes.ok) return deadlineRes;
    const deadlineMs = deadlineRes.value;

    const limitsRes = resolveJpegLimits(codecOpts?.limits);
    if (!limitsRes.ok) return limitsRes;

    const envRes = validateEnvelopeForEmbed(envelopeBytes);
    if (!envRes.ok) return envRes;
    const envelope = envRes.value;

    if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
      return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
    }

    const placementCheck = resolvePlacementOptions(embedOpts?.placement, embedOpts?.placementKey);
    if (!placementCheck.ok) return placementCheck;
    const { placement, placementKey } = placementCheck.value;

    if (
      !isDirectJpegPathEligible(dct, {
        applyExifOrientation: embedOpts?.applyExifOrientation,
        jpegQuality: embedOpts?.jpegQuality,
        jpegSubsampling: embedOpts?.jpegSubsampling,
      })
    ) {
      return err(
        "MALFORMED_CARRIER",
        "DIRECT_PATH_INELIGIBLE",
        "Decoded JPEG does not satisfy direct Huffman-domain path preconditions.",
      );
    }

    const canonicalDct: JpegDctEncodeInput = {
      width: dct.width,
      height: dct.height,
      components: dct.components.map((comp, idx) => ({
        ...comp,
        id: idx + 1,
      })),
      quantTables: dct.quantTables,
    };

    completed = true;
    return embedIntoDctAndVerify(canonicalDct, envelope, placement, placementKey, "direct", {
      dpi: embedOpts?.dpi,
      exifApp1Bytes: embedOpts?.exifApp1Bytes,
      codecOpts,
      deadlineMs,
      onProgress,
      wipeDctBlocks: true,
    });
  } finally {
    if (!completed) {
      wipeDecodedJpegBlocks(dct);
    }
  }
}

function runEmbedRgba8ToJpeg(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  takeOwnership: boolean,
  embedOpts?: JpegRgbaStegoEmbedOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoEmbedResult> {
  let ownedWiped = false;
  try {
    const deadlineRes = startJpegDeadline(codecOpts);
    if (!deadlineRes.ok) return deadlineRes;
    const deadlineMs = deadlineRes.value;

    const limitsRes = resolveJpegLimits(codecOpts?.limits);
    if (!limitsRes.ok) return limitsRes;

    const envRes = validateEnvelopeForEmbed(envelopeBytes);
    if (!envRes.ok) return envRes;
    const envelope = envRes.value;

    if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
      return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
    }

    const placementCheck = resolvePlacementOptions(embedOpts?.placement, embedOpts?.placementKey);
    if (!placementCheck.ok) return placementCheck;
    const { placement, placementKey } = placementCheck.value;

    const qualityRes = validateJpegQuality(embedOpts?.jpegQuality ?? DEFAULT_JPEG_QUALITY);
    if (!qualityRes.ok) return qualityRes;

    const subsampling = embedOpts?.jpegSubsampling ?? "4:2:0";
    if (subsampling !== "4:4:4" && subsampling !== "4:2:0") {
      return err(
        "UNSUPPORTED_FORMAT",
        "INVALID_SUBSAMPLING",
        "JPEG chroma subsampling must be '4:2:0' or '4:4:4'.",
      );
    }

    onProgress?.(15, "decoding");

    const fdctRemaining = remainingJpegDurationMs(deadlineMs);
    if (fdctRemaining !== undefined && fdctRemaining < 1) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }

    const dctRes = encodeRgba8ToDct(width, height, rgba, {
      quality: qualityRes.value,
      subsampling,
      signal: codecOpts?.signal,
      maxDurationMs: fdctRemaining,
    });
    // Wipe caller-owned RGBA working buffer immediately after FDCT (-64 MiB peak before JPEG encode + verify).
    if (takeOwnership && isUint8Array(rgba) && !isSharedBuffer(rgba)) {
      wipeBytes(rgba);
      ownedWiped = true;
    }
    if (!dctRes.ok) return dctRes;

    onProgress?.(40, "embedding");

    return embedIntoDctAndVerify(dctRes.value, envelope, placement, placementKey, "transcode", {
      dpi: embedOpts?.dpi,
      exifApp1Bytes: embedOpts?.exifApp1Bytes,
      codecOpts,
      deadlineMs,
      onProgress,
      wipeDctBlocks: true,
    });
  } finally {
    if (takeOwnership && !ownedWiped && isUint8Array(rgba) && !isSharedBuffer(rgba)) {
      wipeBytes(rgba);
    }
  }
}

/**
 * Ownership-taking variant of `embedEnvelopeInRgba8ToJpeg`: wipes and releases
 * `ownedRgba` immediately after `encodeRgba8ToDct` (eliminating up to 64 MiB peak
 * RAM overlap with JPEG Huffman encoding and mandatory round-trip verification).
 */
export function embedEnvelopeInOwnedRgba8ToJpeg(
  width: number,
  height: number,
  ownedRgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: JpegRgbaStegoEmbedOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoEmbedResult> {
  return runEmbedRgba8ToJpeg(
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
 * Transcode non-premultiplied RGBA8 pixels into quantized DCT blocks (`jpegQuality`,
 * `jpegSubsampling`), embed a structurally valid encrypted `GENV` v1/v2 envelope directly
 * into quantized Y-AC coefficients (`GEJ1`, zero post-embed quantization loss), encode as
 * canonical Baseline `SOF0` JPEG, and verify local round-trip before returning.
 * Does not mutate caller's `rgba` buffer.
 */
export function embedEnvelopeInRgba8ToJpeg(
  width: number,
  height: number,
  rgba: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: JpegRgbaStegoEmbedOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoEmbedResult> {
  return runEmbedRgba8ToJpeg(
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

/**
 * Embed a structurally valid encrypted `GENV` v1 or v2 envelope into a JPEG carrier:
 * - Uses the **Direct Huffman-Domain Path** (zero re-quantization loss) whenever all
 *   `CARRIER_FORMATS.md` §5.2 preconditions hold.
 * - Falls back cleanly to the **Transcode Path** (IDCT -> EXIF orientation normalization ->
 *   FDCT + Quantize -> `GEJ1` embed -> canonical `SOF0` encode) whenever EXIF orientation
 *   `2..8`, 16-bit `DQT`, `|AC| > 1023`, Adobe `APP14` RGB, or quality/subsampling changes apply.
 * - Always runs mandatory local round-trip verification before returning.
 */
export function embedEnvelopeInJpeg(
  jpegBytes: Uint8Array,
  envelopeBytes: Uint8Array,
  embedOpts?: JpegStegoEmbedOptions,
  codecOpts?: JpegDecodeOptions,
  onProgress?: StegoProgressCallback,
): Result<JpegStegoEmbedResult> {
  const deadlineRes = startJpegDeadline(codecOpts);
  if (!deadlineRes.ok) return deadlineRes;
  const deadlineMs = deadlineRes.value;

  const limitsRes = resolveJpegLimits(codecOpts?.limits);
  if (!limitsRes.ok) return limitsRes;

  const envRes = validateEnvelopeForEmbed(envelopeBytes);
  if (!envRes.ok) return envRes;
  const envelope = envRes.value;

  if (embedOpts !== undefined && (embedOpts === null || typeof embedOpts !== "object")) {
    return err("MALFORMED_CARRIER", "INVALID_STEGO_OPTIONS", "Steganography options must be an object.");
  }

  const placementCheck = resolvePlacementOptions(embedOpts?.placement, embedOpts?.placementKey);
  if (!placementCheck.ok) return placementCheck;
  const { placement, placementKey } = placementCheck.value;

  if (embedOpts?.jpegQuality !== undefined) {
    const qRes = validateJpegQuality(embedOpts.jpegQuality);
    if (!qRes.ok) return qRes;
  }
  if (
    embedOpts?.jpegSubsampling !== undefined &&
    embedOpts.jpegSubsampling !== "4:4:4" &&
    embedOpts.jpegSubsampling !== "4:2:0"
  ) {
    return err(
      "UNSUPPORTED_FORMAT",
      "INVALID_SUBSAMPLING",
      "JPEG chroma subsampling must be '4:2:0' or '4:4:4'.",
    );
  }

  onProgress?.(10, "decoding");

  const decodeBudget = withRemainingJpegCodecOpts(codecOpts, deadlineMs);
  if (decodeBudget.timedOut) {
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
  }

  // Allow strip-all embedding (no preserved EXIF output) to succeed on real-world smartphone
  // JPEGs with >4 IFDs while conservatively disabling the direct path on malformed EXIF.
  const dctRes = decodeJpegDct(jpegBytes, {
    ...decodeBudget.opts,
    tolerantExif: codecOpts?.tolerantExif ?? (embedOpts?.exifApp1Bytes === undefined),
  });
  if (!dctRes.ok) return dctRes;
  const dct = dctRes.value;

  onProgress?.(35, "embedding");

  const directEligible = isDirectJpegPathEligible(dct, {
    applyExifOrientation: embedOpts?.applyExifOrientation,
    jpegQuality: embedOpts?.jpegQuality,
    jpegSubsampling: embedOpts?.jpegSubsampling,
  });

  if (directEligible) {
    const canonicalDct: JpegDctEncodeInput = {
      width: dct.width,
      height: dct.height,
      components: dct.components.map((comp, idx) => ({
        ...comp,
        id: idx + 1,
      })),
      quantTables: dct.quantTables,
    };
    return embedIntoDctAndVerify(canonicalDct, envelope, placement, placementKey, "direct", {
      dpi: embedOpts?.dpi,
      exifApp1Bytes: embedOpts?.exifApp1Bytes,
      codecOpts,
      deadlineMs,
      onProgress,
      wipeDctBlocks: true,
    });
  }

  const idctRemaining = remainingJpegDurationMs(deadlineMs);
  if (idctRemaining !== undefined && idctRemaining < 1) {
    wipeDecodedJpegBlocks(dct);
    return err("RESOURCE_LIMIT", "DECODE_TIMEOUT", "JPEG decoding time limit exceeded.");
  }

  // Transcode Path: IDCT -> optional EXIF orientation normalization -> FDCT+Quantize -> GEJ1 -> SOF0.
  const rgbaRes = dctToRgba8(dct, {
    signal: codecOpts?.signal,
    maxDurationMs: idctRemaining,
  });
  wipeDecodedJpegBlocks(dct);
  if (!rgbaRes.ok) return rgbaRes;

  let workingRgba: Uint8Array | undefined = rgbaRes.value.rgba;
  let orientedRgba: Uint8Array | undefined;
  try {
    let outW = rgbaRes.value.width;
    let outH = rgbaRes.value.height;
    let targetRgba = workingRgba;

    if (
      embedOpts?.applyExifOrientation !== false &&
      dct.exifOrientation !== undefined &&
      dct.exifOrientation >= 2 &&
      dct.exifOrientation <= 8
    ) {
      if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
        return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
      }
      const oriented = applyExifOrientationRgba8(
        outW,
        outH,
        workingRgba,
        dct.exifOrientation,
        codecOpts?.signal,
      );
      if (oriented === null) {
        return err("CANCELLED", "EMBED_CANCELLED", "JPEG EXIF orientation normalization cancelled.");
      }
      wipeBytes(workingRgba);
      workingRgba = undefined;
      orientedRgba = oriented.rgba;
      outW = oriented.width;
      outH = oriented.height;
      targetRgba = orientedRgba;
    }

    const transcodeBudget = withRemainingJpegCodecOpts(codecOpts, deadlineMs);
    if (transcodeBudget.timedOut) {
      return err("RESOURCE_LIMIT", "ENCODE_TIMEOUT", "JPEG encoding time limit exceeded.");
    }

    // Transfer ownership so targetRgba is wiped immediately after FDCT.
    const owned = targetRgba;
    if (owned === workingRgba) workingRgba = undefined;
    if (owned === orientedRgba) orientedRgba = undefined;

    return embedEnvelopeInOwnedRgba8ToJpeg(
      outW,
      outH,
      owned,
      envelope,
      {
        placement,
        placementKey,
        jpegQuality: embedOpts?.jpegQuality ?? DEFAULT_JPEG_QUALITY,
        jpegSubsampling: embedOpts?.jpegSubsampling ?? "4:2:0",
        dpi: embedOpts?.dpi,
        exifApp1Bytes: embedOpts?.exifApp1Bytes,
      },
      transcodeBudget.opts,
      onProgress,
    );
  } finally {
    wipeBytes(workingRgba, orientedRgba);
  }
}
