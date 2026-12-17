/**
 * Unified carrier adapter interfaces and image transformation contracts for
 * GhostEnvelope v2 (PNG, BMP, JPEG qualified + future carrier specifications).
 * Zero DOM, zero storage, zero network.
 */

import type { Result } from "../shared/index.js";
import type {
  MetadataDiffEntry,
  MetadataExportPlan,
  MetadataField,
} from "../metadata/index.js";

export type QualifiedCarrierFormat = "png" | "bmp" | "jpeg";
export type FutureCarrierFormat =
  | "wav"
  | "flac"
  | "webp"
  | "tiff"
  | "avif"
  | "gif"
  | "mp4"
  | "webm"
  | "pdf";
export type CarrierFormat = QualifiedCarrierFormat | FutureCarrierFormat;

export interface DecodedRgbaImage {
  readonly width: number;
  readonly height: number;
  /** Non-premultiplied RGBA8 pixels (`width * height * 4` bytes). */
  readonly rgba: Uint8Array;
  readonly hasAlpha: boolean;
  readonly sourceFormat: QualifiedCarrierFormat;
  readonly exifOrientation?: number;
}

export interface ImageCropRect {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface ImageTransformOptions {
  /** Target output width in pixels (`1..8192`). */
  readonly targetWidth?: number;
  /** Target output height in pixels (`1..8192`). */
  readonly targetHeight?: number;
  /** Preserve aspect ratio when both targetWidth & targetHeight or one dimension is set (default true). */
  readonly preserveAspectRatio?: boolean;
  /** Optional crop rectangle applied after EXIF orientation and before resize. */
  readonly crop?: ImageCropRect;
  /** Apply JPEG EXIF orientation (1..8) to canonical orientation 1 (default true). */
  readonly applyExifOrientation?: boolean;
}

export interface CarrierCodecCallOptions {
  readonly signal?: AbortSignal;
  readonly maxDurationMs?: number;
}

export interface CarrierExportOptions {
  readonly format: QualifiedCarrierFormat;
  /** Bits per RGB channel for PNG/BMP (`1` or `2`; default `1`). Ignored for JPEG (`1` bit/AC coeff). */
  readonly lsbDepth?: 1 | 2;
  /** `undefined` => Mode 0 (standard sequential); `""` or invalid UTF-8 / >1024 B => fail-closed `INVALID_KEY`. */
  readonly placementKey?: string;
  /** PNG deflate compression level (default `6`). */
  readonly pngCompressionLevel?: 0 | 3 | 6 | 9;
  /** JPEG quality `50..100` when transcoding/resizing (default `92`). */
  readonly jpegQuality?: number;
  /** JPEG chroma subsampling when transcoding/resizing (default `"4:2:0"`). */
  readonly jpegSubsampling?: "4:4:4" | "4:2:0";
  /** Optional pre-embed orientation / crop / resize transformation. */
  readonly transform?: ImageTransformOptions;
  /** Optional metadata handling & compatibility profile plan (defaults to `"strip-all"`). */
  readonly metadataPlan?: MetadataExportPlan;
  /** Optional cooperative codec time limit in milliseconds. */
  readonly maxDurationMs?: number;
}

export interface CarrierInspection {
  readonly format: QualifiedCarrierFormat;
  readonly width: number;
  readonly height: number;
  readonly fileBytes: number;
  readonly hasAlpha: boolean;
  readonly bitDepth: number;
  readonly colorSummary: string;
  readonly capacityBytes: {
    readonly primary: number;
    readonly extended?: number;
  };
  readonly metadataSummary: readonly MetadataField[];
  readonly exifOrientation?: number;
  /** Whether a structurally valid Mode 0 (`standard`) `GES1`/`GEJ1` stego header was detected. */
  readonly hasStandardStegoHeader?: boolean;
  /** JPEG only: whether the carrier satisfies lossless Direct Huffman-Domain Path preconditions. */
  readonly directPathEligible?: boolean;
  /** Eligible embedding units (opaque pixels for PNG/BMP; eligible Y-AC DCT coeffs for JPEG). */
  readonly eligibleUnits?: number;
}

export interface CarrierEmbedResult {
  readonly format: QualifiedCarrierFormat;
  readonly outputBytes: Uint8Array;
  readonly width: number;
  readonly height: number;
  readonly maxCapacityBytes: number;
  readonly embeddedBytes: number;
  readonly utilizationPercent: number;
  readonly qualityMetric: {
    readonly kind: "psnr-db" | "modified-dct-coeffs";
    readonly value: number;
  };
  readonly metadataDiff: readonly MetadataDiffEntry[];
  readonly metadataWarnings: readonly string[];
  readonly roundTripVerified: true;
}

export interface CarrierExtractResult {
  readonly format: QualifiedCarrierFormat;
  readonly envelopeBytes: Uint8Array;
  readonly placementMode: "standard" | "keyed";
  readonly bitsPerUnit: 1 | 2;
}

export interface CarrierAdapter {
  readonly format: QualifiedCarrierFormat;
  readonly mimeType: string;
  readonly extensions: readonly string[];
  matchesMagic(bytes: Uint8Array): boolean;
  inspect(bytes: Uint8Array, signalOrOpts?: AbortSignal | CarrierCodecCallOptions): Result<CarrierInspection>;
  decodeToRgba8(bytes: Uint8Array, signalOrOpts?: AbortSignal | CarrierCodecCallOptions): Result<DecodedRgbaImage>;
  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<CarrierEmbedResult>;
  extract(
    carrierBytes: Uint8Array,
    options?: {
      readonly placementKey?: string;
      readonly signal?: AbortSignal;
      readonly maxDurationMs?: number;
    },
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<CarrierExtractResult>;
}
