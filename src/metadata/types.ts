/**
 * Canonical GhostEnvelope v2 metadata codec, compatibility profile registry,
 * and field-level Metadata Inspector types.
 *
 * Pure domain module: zero DOM, zero storage, zero network, zero pako.
 */

export type MetadataCarrierFormat = "png" | "jpeg" | "bmp";

export type MetadataHandlingMode =
  | "strip-all"
  | "preserve-safe"
  | "preserve-genuine-raw"
  | "profile-and-user";

export type MetadataFieldStatus =
  | "preserved"
  | "removed"
  | "modified"
  | "user-supplied"
  | "synthetic-preset"
  | "unsupported-by-format";

export type MetadataCategory =
  | "camera"
  | "software"
  | "dimensions"
  | "color"
  | "location-sensitive"
  | "identifier-sensitive"
  | "ai-workflow"
  | "descriptive";

export type MetadataSourceContainer =
  | "exif"
  | "png-text"
  | "png-itxt"
  | "png-ztxt"
  | "png-phys"
  | "png-srgb"
  | "png-gama"
  | "png-ancillary"
  | "bmp-dib"
  | "profile"
  | "user";

export interface MetadataField {
  /** Canonical key, e.g. "EXIF:Make", "EXIF:GPSInfo", "PNG:tEXt:Software", "PNG:pHYs". */
  readonly key: string;
  readonly category: MetadataCategory;
  /** True for GPS, serials, owner, MakerNote, thumbnails, XMP/IPTC PII, compressed text. */
  readonly sensitive: boolean;
  /** Bounded printable display preview (<= 256 chars). */
  readonly value: string;
  /** Optional validated full text value (bounded <= 4096 B) for lossless safe re-emission. */
  readonly rawValue?: string;
  /** Optional EXIF TIFF tag ID (e.g. 0x010F) when parsed from EXIF. */
  readonly tagId?: number;
  /** Source container origin. */
  readonly container: MetadataSourceContainer;
}

export interface MetadataDiffEntry {
  readonly key: string;
  readonly category: MetadataCategory;
  readonly sensitive: boolean;
  /** Bounded printable preview (<= 256 chars). */
  readonly sourceValue?: string;
  /** Bounded printable preview (<= 256 chars). */
  readonly outputValue?: string;
  readonly status: MetadataFieldStatus;
  readonly reason: string;
}

export interface RawPngAncillaryChunk {
  /** 4-character ASCII PNG chunk type (e.g. "sRGB", "gAMA", "pHYs", "eXIf", "tEXt", "iTXt"). */
  readonly type: string;
  /** Raw chunk payload bytes (excluding length, type, and CRC-32). */
  readonly data: Uint8Array;
}

export type MetadataWorkflowCategory =
  | "camera-mobile"
  | "image-editor"
  | "ai-generator"
  | "general-custom";

export type ProfileId =
  // Category A — Camera & Mobile-Device Workflows (10)
  | "cam-canon"
  | "cam-nikon"
  | "cam-sony"
  | "cam-fujifilm"
  | "cam-panasonic"
  | "cam-olympus"
  | "mob-iphone"
  | "mob-samsung"
  | "mob-pixel"
  | "mob-android"
  // Category B — Image-Editing Workflows (9)
  | "edit-photoshop"
  | "edit-lightroom"
  | "edit-gimp"
  | "edit-affinity"
  | "edit-paintnet"
  | "edit-mspaint"
  | "edit-preview"
  | "edit-krita"
  | "edit-imagemagick"
  // Category C — AI-Image Workflows (8)
  | "ai-sd15"
  | "ai-sdxl"
  | "ai-flux"
  | "ai-midjourney"
  | "ai-dalle"
  | "ai-comfyui"
  | "ai-a1111"
  | "ai-other"
  // Category D — Additional & Custom Workflows (8)
  | "gen-desktop-ss"
  | "gen-mobile-ss"
  | "gen-scan"
  | "gen-web"
  | "gen-social"
  | "gen-messaging"
  | "gen-photo"
  | "custom";

export interface ResolutionPreset {
  readonly label: string;
  readonly width: number;
  readonly height: number;
  readonly aspectLabel: string;
}

export interface ProfileMetadataPreset {
  readonly colorSpace?: "sRGB";
  readonly dpi?: number;
  readonly alternateDpi?: number;
  readonly make?: string;
  readonly software?: string;
  readonly suggestedTextKeys?: readonly string[];
  readonly notes: string;
}

export interface CompatibilityProfile {
  readonly id: ProfileId;
  readonly label: string;
  readonly category: MetadataWorkflowCategory;
  readonly defaultFormat: MetadataCarrierFormat;
  readonly supportedFormats: readonly MetadataCarrierFormat[];
  readonly defaultJpegQuality?: number;
  readonly defaultJpegSubsampling?: "4:4:4" | "4:2:0";
  readonly defaultPngCompressionLevel?: 0 | 3 | 6 | 9;
  readonly preserveSourceResolutionDefault?: boolean;
  readonly resolutionPresets: readonly ResolutionPreset[];
  readonly filenamePattern: string;
  readonly metadataPreset: ProfileMetadataPreset;
  readonly publicReference: string;
  /** Mandatory non-fabrication and non-attestation disclosure shown in UI. */
  readonly nonFabricationDisclosure: string;
  /** Optional steganography fragility warning for recompressing platforms. */
  readonly uiWarning?: string;
}

export interface UserMetadataEntry {
  readonly key: string;
  readonly value: string;
}

export interface MetadataExportPlan {
  readonly mode: MetadataHandlingMode;
  readonly profileId?: ProfileId;
  readonly userFields?: readonly UserMetadataEntry[];
  readonly dpi?: number;
  readonly includeColorSpace?: boolean;
  /** Include optional profile Make/Software labels in "profile-and-user" mode (default true). */
  readonly includeProfileIdentityLabels?: boolean;
  /** Explicit user-confirmed sensitive keys (ONLY honored in "preserve-genuine-raw" mode). */
  readonly allowConfirmedSensitiveKeys?: readonly string[];
  readonly customFilename?: string;
}

export interface MetadataPlanOptions extends MetadataExportPlan {
  readonly targetFormat: MetadataCarrierFormat;
  readonly outputWidth: number;
  readonly outputHeight: number;
  readonly preservedOrientation?: number;
}

export interface PlannedMetadataExport {
  readonly mode: MetadataHandlingMode;
  readonly targetFormat: MetadataCarrierFormat;
  readonly outputFields: readonly MetadataField[];
  readonly diff: readonly MetadataDiffEntry[];
  readonly warnings: readonly string[];
  readonly dpi: number | undefined;
  readonly resolutionUnit?: 1 | 2 | 3;
  readonly pixelsPerMeter: number | undefined;
  readonly pixelsPerMeterX?: number;
  readonly pixelsPerMeterY?: number;
  /** Canonical little-endian TIFF payload (for PNG eXIf chunk or JPEG APP1 body). */
  readonly exifTiffBytes?: Uint8Array;
  /** EXIF APP1 payload prefixed with "Exif\\0\\0" (for JPEG APP1 segment). */
  readonly exifApp1Bytes?: Uint8Array;
  /** Validated PNG ancillary chunks ready for insertion after IHDR before IDAT. */
  readonly pngAncillaryChunks?: readonly RawPngAncillaryChunk[];
  readonly disclosureNotice: string;
}
