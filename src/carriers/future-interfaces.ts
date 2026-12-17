/**
 * Developer-ready future carrier adapter interfaces and security qualification
 * gates for deferred media formats (WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4,
 * WebM, PDF). Specified in `docs/CARRIER_FORMATS.md` §6; NOT shipped as
 * production runtime codecs until each format completes its own bounded
 * pure-TS parser, seeded fuzz harness (>= 5,000 runs), and security gate.
 */

import type { Result } from "../shared/index.js";
import type { MetadataDiffEntry, MetadataField } from "../metadata/index.js";
import type { FutureCarrierFormat } from "./types.js";

export type FutureCarrierQualificationStatus = "specified-deferred";

export interface FutureCarrierDescriptor {
  readonly format: FutureCarrierFormat;
  readonly mimeTypes: readonly string[];
  readonly extensions: readonly string[];
  readonly status: FutureCarrierQualificationStatus;
  readonly proposedEmbeddingDomain: string;
  readonly securityRisks: readonly string[];
  readonly requiredQualificationGate: string;
}

/** Cooperative cancellation and monotonic time budget for future carrier operations. */
export interface FutureCarrierCallOptions {
  readonly signal?: AbortSignal;
  readonly maxDurationMs?: number;
}

/** Common extraction options matching production PNG/BMP/JPEG adapters (keyed placement + abort/budget). */
export interface FutureCarrierExtractOptions extends FutureCarrierCallOptions {
  readonly placementKey?: string;
}

/** Minimum bounded inspection metadata required for any future qualified carrier format. */
export interface FutureCarrierInspectionBase {
  readonly format: FutureCarrierFormat;
  readonly fileBytes: number;
  readonly capacityBytes: {
    readonly primary: number;
    readonly extended?: number;
  };
  readonly metadataSummary: readonly MetadataField[];
  readonly hasStandardStegoHeader?: boolean;
  readonly eligibleUnits?: number;
}

/** Required embed return contract enforcing mandatory local round-trip verification and metadata diffing. */
export interface FutureCarrierEmbedResult {
  readonly format: FutureCarrierFormat;
  readonly outputBytes: Uint8Array;
  readonly maxCapacityBytes: number;
  readonly embeddedBytes: number;
  readonly utilizationPercent: number;
  readonly metadataDiff: readonly MetadataDiffEntry[];
  readonly metadataWarnings: readonly string[];
  readonly roundTripVerified: true;
}

/** Required extract return contract yielding a validated outer `GENV` v1/v2 envelope. */
export interface FutureCarrierExtractResult {
  readonly format: FutureCarrierFormat;
  readonly envelopeBytes: Uint8Array;
  readonly placementMode: "standard" | "keyed";
}

/**
 * Qualification contract that any deferred media format must implement before
 * promotion from `"specified-deferred"` to a production `CarrierAdapter`:
 * - Zero DOM, Canvas, WASM, storage, or network dependencies (Tor Browser Safer compatible).
 * - Rejects non-`Uint8Array` and `SharedArrayBuffer` inputs fail-closed.
 * - Enforces encrypt-first outer `GENV` v1/v2 framing validation prior to mutation.
 * - Performs mandatory local round-trip verification (`constantTimeEqual`) before returning embedded bytes.
 * - Wipes all intermediate working buffers in `finally` on both success and failure paths.
 */
export interface FutureCarrierAdapterContract<
  TInspect = FutureCarrierInspectionBase,
  TOptions = Record<string, unknown>,
  TEmbedResult = FutureCarrierEmbedResult,
  TExtractResult = FutureCarrierExtractResult,
> {
  readonly descriptor: FutureCarrierDescriptor;
  matchesMagic(bytes: Uint8Array): boolean;
  inspect(
    bytes: Uint8Array,
    signalOrOpts?: AbortSignal | FutureCarrierCallOptions,
  ): Result<TInspect>;
  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: TOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<TEmbedResult>;
  extract(
    carrierBytes: Uint8Array,
    options?: FutureCarrierExtractOptions,
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<TExtractResult>;
}

/** Explicit developer-ready specification registry for all 9 deferred carrier formats. */
export const FUTURE_CARRIER_DESCRIPTORS: readonly FutureCarrierDescriptor[] = Object.freeze([
  Object.freeze({
    format: "wav",
    mimeTypes: Object.freeze(["audio/wav", "audio/x-wav"]),
    extensions: Object.freeze([".wav"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "16/24-bit uncompressed PCM sample LSB inside RIFF data chunk",
    securityRisks: Object.freeze([
      "RIFF chunk size integer overflow",
      "INFO/ID3/bext metadata leakage",
      "Non-PCM compressed WAVE_FORMAT_EXTENSIBLE streams",
      "Multi-gigabyte audio buffer exhaustion",
    ]),
    requiredQualificationGate: "Bounded pure-TS RIFF parser (<= 64 MiB), strict PCM-only check, SNR >= 70 dB verification, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "flac",
    mimeTypes: Object.freeze(["audio/flac"]),
    extensions: Object.freeze([".flac"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Decoded 16/24-bit PCM sample LSB with lossless FLAC re-encode and METADATA_BLOCK scrubbing",
    securityRisks: Object.freeze([
      "Rice/LPC residual decompression bombs",
      "VORBIS_COMMENT and PICTURE metadata leaks",
      "Frame CRC-8/CRC-16 mismatch or truncated frames",
    ]),
    requiredQualificationGate: "Bounded pure-TS FLAC decoder/encoder, metadata scrubber, lossless round-trip verify, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "webp",
    mimeTypes: Object.freeze(["image/webp"]),
    extensions: Object.freeze([".webp"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Lossless VP8L RGBA8 pixel LSB (reusing pixel-ges1); reject lossy VP8 or explicitly transcode",
    securityRisks: Object.freeze([
      "RIFF container size bombs",
      "VP8L Huffman/LZ77 color-cache decompression bombs",
      "EXIF/XMP/ICCP ancillary chunk leaks",
      "Animated ANIM/ANMF multi-frame memory exhaustion",
    ]),
    requiredQualificationGate: "Bounded pure-TS VP8L decoder/encoder (zero Canvas, zero WASM), static single-frame enforcement, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "tiff",
    mimeTypes: Object.freeze(["image/tiff"]),
    extensions: Object.freeze([".tif", ".tiff"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Uncompressed or Deflate RGB8/RGBA8 single-page strip pixel LSB (reusing pixel-ges1)",
    securityRisks: Object.freeze([
      "Cyclic IFD pointer infinite loops",
      "BigTIFF 64-bit offset overflows",
      "Multi-page/EXIF/XMP/IPTC metadata leaks",
      "LZW/Deflate strip decompression bombs",
    ]),
    requiredQualificationGate: "Cycle-checked IFD walker (maxIfds = 16), bounded strip decoder, single-page stripped writer, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "avif",
    mimeTypes: Object.freeze(["image/avif"]),
    extensions: Object.freeze([".avif"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Lossless AV1 intra-frame pixel LSB or quantized transform coefficients",
    securityRisks: Object.freeze([
      "ISOBMFF ftyp/meta/mdat nested box bombs",
      "Extreme CPU/RAM cost in pure-JS without WebAssembly on Tor Browser Safer",
    ]),
    requiredQualificationGate: "Pure-JS feasibility review without WASM, bounded ISOBMFF parser, Tor Safer latency gate, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "gif",
    mimeTypes: Object.freeze(["image/gif"]),
    extensions: Object.freeze([".gif"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Single-frame lossless sorted-palette index-pair LSB",
    securityRisks: Object.freeze([
      "LZW clear-code decompression bombs",
      "Animated multi-frame memory bloat",
      "Comment Extension (0xFE) and Application Extension leaks",
    ]),
    requiredQualificationGate: "Bounded LZW decoder (maxPixels = 4 Mpx), static single-frame only, palette-pair distortion check, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "mp4",
    mimeTypes: Object.freeze(["video/mp4"]),
    extensions: Object.freeze([".mp4", ".m4v"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Selected lossless/transform-domain I-frame or bounded PCM audio track",
    securityRisks: Object.freeze([
      "ISOBMFF moov/trak/mdat recursive atom bombs",
      "Browser RAM exhaustion on > 100 MiB video files",
      "Platform video transcoding fragility",
    ]),
    requiredQualificationGate: "Streaming chunked demuxer, mobile RAM qualification (< 256 MiB peak), >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "webm",
    mimeTypes: Object.freeze(["video/webm"]),
    extensions: Object.freeze([".webm"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Selected keyframe or lossless audio track within EBML/Matroska container",
    securityRisks: Object.freeze([
      "EBML variable-length integer overflows",
      "Cluster/Cue pointer bombs",
      "Browser RAM exhaustion",
    ]),
    requiredQualificationGate: "Bounded EBML parser, streaming demuxer, mobile RAM qualification, >= 5,000 seeded fuzz runs",
  }),
  Object.freeze({
    format: "pdf",
    mimeTypes: Object.freeze(["application/pdf"]),
    extensions: Object.freeze([".pdf"]),
    status: "specified-deferred",
    proposedEmbeddingDomain: "Embedded lossless FlateDecode RGB8 Image XObject (NEVER JavaScript, OpenAction, or annotations)",
    securityRisks: Object.freeze([
      "Active PDF JavaScript (/JS, /OpenAction, /Launch, /AA)",
      "Nested /ObjStm /FlateDecode decompression bombs",
      "Incremental-update history leakage",
      "External reader parser differentials",
    ]),
    requiredQualificationGate: "Zero-active-content PDF sanitizer, bounded Flate image XObject parser, external PDF reader compliance test, >= 5,000 seeded fuzz runs",
  }),
]);
