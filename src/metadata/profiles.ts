/**
 * Versioned GhostEnvelope v2 Compatibility Profile Registry (v2.0.0).
 *
 * Non-negotiable anti-fabrication rules:
 * - Profiles provide convenient resolution, aspect ratio, format, filename pattern,
 *   and explicitly labeled non-attesting interoperability metadata presets ONLY.
 * - ZERO profiles emit GPS coordinates, device serial numbers, unique capture IDs,
 *   MakerNote blobs, C2PA/JUMBF provenance manifests, or cryptographic attestations.
 * - EVERY single preset resolution strictly satisfies width * height <= 16,000,000 pixels.
 */

import { APP_PNG_LIMITS, encodeUtf8Strict, sanitizeFilename } from "../shared/index.js";
import type {
  CompatibilityProfile,
  MetadataCarrierFormat,
  MetadataWorkflowCategory,
  ProfileId,
  ResolutionPreset,
} from "./types.js";

export const METADATA_PROFILE_REGISTRY_VERSION = "2.0.0";

export const NON_FABRICATION_NOTICE =
  "Export profiles provide resolution, format, filename, and optional compatibility fields only. They do NOT authenticate device origin, capture provenance, or AI generation.";

export const MAX_PROFILE_PRESET_PIXELS = APP_PNG_LIMITS.maxPixels; // 16_000_000

function res(width: number, height: number, aspectLabel: string, extra?: string): ResolutionPreset {
  const label = extra ? `${width}×${height} (${aspectLabel}, ${extra})` : `${width}×${height} (${aspectLabel})`;
  return Object.freeze({ label, width, height, aspectLabel });
}

function defineProfile(profile: Omit<CompatibilityProfile, "nonFabricationDisclosure">): CompatibilityProfile {
  return Object.freeze({
    ...profile,
    supportedFormats: Object.freeze([...profile.supportedFormats]),
    resolutionPresets: Object.freeze([...profile.resolutionPresets]),
    metadataPreset: Object.freeze({
      ...profile.metadataPreset,
      ...(profile.metadataPreset.suggestedTextKeys
        ? { suggestedTextKeys: Object.freeze([...profile.metadataPreset.suggestedTextKeys]) }
        : {}),
    }),
    nonFabricationDisclosure: NON_FABRICATION_NOTICE,
  });
}

export const METADATA_PROFILES: readonly CompatibilityProfile[] = Object.freeze([
  // =========================================================================
  // Category A — Camera & Mobile-Device Workflows (10)
  // =========================================================================
  defineProfile({
    id: "cam-canon",
    label: "Canon EOS / PowerShot",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4800, 3200, "3:2", "15.36 Mpx"),
      res(3600, 2400, "3:2"),
      res(1920, 1280, "3:2"),
    ],
    filenamePattern: "IMG_####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      make: "Canon",
      notes: "ColorSpace: sRGB, Resolution: 72 DPI, optional non-attesting label Make: Canon",
    },
    publicReference: "CIPA DCF 2.0 (IMG_####.JPG), Canon 3:2 APS-C/FF",
  }),
  defineProfile({
    id: "cam-nikon",
    label: "Nikon Z / D-Series",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4800, 3200, "3:2", "15.36 Mpx"),
      res(3600, 2400, "3:2"),
      res(1920, 1280, "3:2"),
    ],
    filenamePattern: "DSC_####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 300,
      make: "NIKON CORPORATION",
      notes: "ColorSpace: sRGB, Resolution: 300 DPI, optional non-attesting label Make: NIKON CORPORATION",
    },
    publicReference: "CIPA DCF 2.0 (DSC_####.JPG), Nikon FX/DX 3:2",
  }),
  defineProfile({
    id: "cam-sony",
    label: "Sony Alpha (ILCE)",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4800, 3200, "3:2", "15.36 Mpx"),
      res(4240, 2832, "3:2"),
      res(1920, 1280, "3:2"),
    ],
    filenamePattern: "DSC0####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 350,
      make: "SONY",
      notes: "ColorSpace: sRGB, Resolution: 350 DPI, optional non-attesting label Make: SONY",
    },
    publicReference: "CIPA DCF 2.0 (DSC0####.JPG), Sony Alpha 3:2",
  }),
  defineProfile({
    id: "cam-fujifilm",
    label: "Fujifilm X / GFX",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4800, 3200, "3:2", "15.36 Mpx"),
      res(3600, 2400, "3:2"),
      res(1920, 1280, "3:2"),
    ],
    filenamePattern: "DSCF####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      make: "FUJIFILM",
      notes: "ColorSpace: sRGB, Resolution: 72 DPI, optional non-attesting label Make: FUJIFILM",
    },
    publicReference: "CIPA DCF 2.0 (DSCF####.JPG), X-Trans 3:2",
  }),
  defineProfile({
    id: "cam-panasonic",
    label: "Panasonic Lumix",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4480, 3360, "4:3", "15.05 Mpx"),
      res(3600, 2700, "4:3"),
      res(1920, 1440, "4:3"),
    ],
    filenamePattern: "P101####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 180,
      make: "Panasonic",
      notes: "ColorSpace: sRGB, Resolution: 180 DPI, optional non-attesting label Make: Panasonic",
    },
    publicReference: "CIPA DCF 2.0 (P101####.JPG), Micro Four Thirds 4:3",
  }),
  defineProfile({
    id: "cam-olympus",
    label: "Olympus / OM System",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4480, 3360, "4:3", "15.05 Mpx"),
      res(3600, 2700, "4:3"),
      res(1920, 1440, "4:3"),
    ],
    filenamePattern: "P###0###.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 314,
      make: "OM Digital Solutions",
      notes: "ColorSpace: sRGB, Resolution: 314 DPI, optional non-attesting label Make: OM Digital Solutions",
    },
    publicReference: "CIPA DCF 2.0, Micro Four Thirds 4:3",
  }),
  defineProfile({
    id: "mob-iphone",
    label: "Apple iPhone",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 90,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4032, 3024, "4:3", "12.19 Mpx"),
      res(3024, 4032, "3:4"),
      res(1920, 1440, "4:3"),
    ],
    filenamePattern: "IMG_####.JPG",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      make: "Apple",
      notes: "ColorSpace: sRGB, Resolution: 72 DPI, optional non-attesting label Make: Apple",
    },
    publicReference: "Apple iOS Camera 12 MP 4:3 JPEG export",
  }),
  defineProfile({
    id: "mob-samsung",
    label: "Samsung Galaxy",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 90,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4000, 3000, "4:3", "12.00 Mpx"),
      res(3000, 4000, "3:4"),
      res(1920, 1440, "4:3"),
    ],
    filenamePattern: "YYYYMMDD_HHMMSS.jpg",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      make: "samsung",
      notes: "ColorSpace: sRGB, Resolution: 72 DPI, optional non-attesting label Make: samsung",
    },
    publicReference: "Samsung One UI Camera 4:3 convention",
  }),
  defineProfile({
    id: "mob-pixel",
    label: "Google Pixel",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 90,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4080, 3072, "4:3", "12.53 Mpx"),
      res(3072, 4080, "3:4"),
      res(1920, 1446, "4:3"),
    ],
    filenamePattern: "PXL_YYYYMMDD_HHMMSS###.jpg",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      make: "Google",
      notes: "ColorSpace: sRGB, Resolution: 72 DPI, optional non-attesting label Make: Google",
    },
    publicReference: "Pixel Camera PXL_ UTC filename convention",
  }),
  defineProfile({
    id: "mob-android",
    label: "Other Android Device",
    category: "camera-mobile",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 90,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4000, 3000, "4:3", "12.00 Mpx"),
      res(3264, 2448, "4:3"),
      res(1920, 1440, "4:3"),
    ],
    filenamePattern: "IMG_YYYYMMDD_HHMMSS.jpg",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      notes: "ColorSpace: sRGB, Resolution: 72 DPI",
    },
    publicReference: "Android AOSP Camera2 IMG_ convention",
  }),

  // =========================================================================
  // Category B — Image-Editing Workflows (9)
  // =========================================================================
  defineProfile({
    id: "edit-photoshop",
    label: "Adobe Photoshop",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 95,
    defaultJpegSubsampling: "4:4:4",
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(2048, 1365, "3:2"), res(1920, 1080, "16:9")],
    filenamePattern: "image-export.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      alternateDpi: 300,
      software: "Adobe Photoshop",
      notes: "ColorSpace: sRGB, Resolution: 72/300 DPI, optional non-attesting Software: Adobe Photoshop",
    },
    publicReference: "Adobe Photoshop PNG/JPEG export defaults",
  }),
  defineProfile({
    id: "edit-lightroom",
    label: "Adobe Lightroom",
    category: "image-editor",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [res(4096, 2731, "3:2"), res(2048, 1365, "3:2")],
    filenamePattern: "export-####.jpg",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 240,
      software: "Adobe Photoshop Lightroom",
      notes: "ColorSpace: sRGB, Resolution: 240 DPI, optional non-attesting Software: Adobe Photoshop Lightroom",
    },
    publicReference: "Adobe Lightroom Classic JPEG export defaults",
  }),
  defineProfile({
    id: "edit-gimp",
    label: "GIMP",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg", "bmp"],
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(1920, 1080, "16:9"), res(1280, 720, "16:9")],
    filenamePattern: "exported-image.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      software: "GIMP",
      notes: "ColorSpace: sRGB, pHYs: 72 DPI, optional non-attesting Software: GIMP",
    },
    publicReference: "GIMP PNG export defaults (compression level 6)",
  }),
  defineProfile({
    id: "edit-affinity",
    label: "Affinity Photo",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 94,
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(2560, 1440, "16:9"), res(1920, 1080, "16:9")],
    filenamePattern: "export.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 300,
      software: "Affinity Photo",
      notes: "ColorSpace: sRGB, Resolution: 300 DPI, optional non-attesting Software: Affinity Photo",
    },
    publicReference: "Affinity Photo PNG/JPEG export defaults",
  }),
  defineProfile({
    id: "edit-paintnet",
    label: "Paint.NET",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "bmp"],
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(1920, 1080, "16:9"), res(1280, 720, "16:9")],
    filenamePattern: "image.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 96,
      software: "paint.net",
      notes: "ColorSpace: sRGB, pHYs: 96 DPI, optional non-attesting Software: paint.net",
    },
    publicReference: "Paint.NET PNG/BMP export conventions",
  }),
  defineProfile({
    id: "edit-mspaint",
    label: "Microsoft Paint",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "bmp"],
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(1920, 1080, "16:9"), res(1280, 720, "16:9")],
    filenamePattern: "Untitled.png",
    metadataPreset: {
      dpi: 96,
      notes: "Minimal stripped headers, pHYs: 96 DPI",
    },
    publicReference: "Windows Microsoft Paint PNG/BMP export conventions",
  }),
  defineProfile({
    id: "edit-preview",
    label: "Apple Preview",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 90,
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(2560, 1600, "16:10"), res(1440, 900, "16:10")],
    filenamePattern: "Export.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 144,
      notes: "ColorSpace: sRGB, Resolution: 144 DPI",
    },
    publicReference: "macOS Apple Preview Retina PNG/JPEG export defaults",
  }),
  defineProfile({
    id: "edit-krita",
    label: "Krita",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(2048, 2048, "1:1"), res(1920, 1080, "16:9")],
    filenamePattern: "artwork.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 300,
      software: "Krita",
      notes: "ColorSpace: sRGB, pHYs: 300 DPI, optional non-attesting Software: Krita",
    },
    publicReference: "Krita PNG export defaults (compression level 6)",
  }),
  defineProfile({
    id: "edit-imagemagick",
    label: "ImageMagick",
    category: "image-editor",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg", "bmp"],
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [res(1920, 1080, "16:9"), res(1024, 1024, "1:1")],
    filenamePattern: "output.png",
    metadataPreset: {
      dpi: 72,
      notes: "Minimal stripped headers (-strip compatible), 72 DPI",
    },
    publicReference: "ImageMagick -strip export convention",
  }),

  // =========================================================================
  // Category C — AI-Image Workflows (8)
  // =========================================================================
  defineProfile({
    id: "ai-sd15",
    label: "Stable Diffusion (1.5 / 2.1)",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(512, 512, "1:1"),
      res(768, 512, "3:2"),
      res(512, 768, "2:3"),
      res(768, 768, "1:1"),
    ],
    filenamePattern: "00001-seed.png",
    metadataPreset: {
      suggestedTextKeys: ["parameters"],
      notes: "Optional user-supplied PNG tEXt:parameters (explicitly flagged user-supplied, non-attesting)",
    },
    publicReference: "Public Stable Diffusion 1.5/2.1 native training dimensions & PNG tEXt convention",
  }),
  defineProfile({
    id: "ai-sdxl",
    label: "SDXL",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1152, 896, "9:7"),
      res(896, 1152, "7:9"),
      res(1216, 832, "19:13"),
      res(1344, 768, "7:4"),
    ],
    filenamePattern: "sdxl_00001.png",
    metadataPreset: {
      suggestedTextKeys: ["parameters"],
      notes: "Optional user-supplied PNG tEXt:parameters (non-attesting)",
    },
    publicReference: "Public SDXL native bucket dimensions & PNG tEXt convention",
  }),
  defineProfile({
    id: "ai-flux",
    label: "FLUX",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 92,
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1344, 768, "16:9"),
      res(768, 1344, "9:16"),
      res(1152, 896, "9:7"),
    ],
    filenamePattern: "flux_00001.png",
    metadataPreset: {
      suggestedTextKeys: ["prompt"],
      notes: "Optional user-supplied PNG tEXt:prompt or stripped (non-attesting)",
    },
    publicReference: "Public FLUX native dimensions & PNG/JPEG export documentation",
  }),
  defineProfile({
    id: "ai-midjourney",
    label: "Midjourney",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1456, 816, "16:9"),
      res(816, 1456, "9:16"),
      res(1232, 928, "4:3"),
    ],
    filenamePattern: "render_grid_01.png",
    metadataPreset: {
      suggestedTextKeys: ["Description"],
      notes: "Stripped PNG or optional user-supplied tEXt:Description (strictly no fake UUID or signature)",
    },
    publicReference: "Public Midjourney default output aspect dimensions",
  }),
  defineProfile({
    id: "ai-dalle",
    label: "DALL-E",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1792, 1024, "7:4"),
      res(1024, 1792, "4:7"),
    ],
    filenamePattern: "generated-image.png",
    metadataPreset: {
      suggestedTextKeys: [],
      notes: "Stripped PNG only — explicitly NO fabricated C2PA / JUMBF provenance!",
    },
    publicReference: "Public DALL-E standard output resolutions (stripped, zero C2PA fabrication)",
  }),
  defineProfile({
    id: "ai-comfyui",
    label: "ComfyUI",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1280, 720, "16:9"),
      res(832, 1216, "13:19"),
    ],
    filenamePattern: "ComfyUI_00001_.png",
    metadataPreset: {
      suggestedTextKeys: ["prompt", "workflow"],
      notes: "Optional user-supplied PNG tEXt:prompt / tEXt:workflow JSON (validated safe text only)",
    },
    publicReference: "Public ComfyUI default PNG filename & tEXt workflow convention",
  }),
  defineProfile({
    id: "ai-a1111",
    label: "AUTOMATIC1111",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(512, 512, "1:1"),
      res(768, 512, "3:2"),
      res(1024, 1024, "1:1"),
    ],
    filenamePattern: "00000-0000000000.png",
    metadataPreset: {
      suggestedTextKeys: ["parameters"],
      notes: "Optional user-supplied PNG tEXt:parameters (non-attesting)",
    },
    publicReference: "Public AUTOMATIC1111 WebUI PNG filename & tEXt:parameters convention",
  }),
  defineProfile({
    id: "ai-other",
    label: "Other AI Generator",
    category: "ai-generator",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1024, 1024, "1:1"),
      res(1280, 720, "16:9"),
      res(768, 1024, "3:4"),
    ],
    filenamePattern: "ai-export.png",
    metadataPreset: {
      suggestedTextKeys: ["Description"],
      notes: "Stripped or optional user-supplied Description (non-attesting)",
    },
    publicReference: "Generic AI image export sizing preset",
  }),

  // =========================================================================
  // Category D — Additional & Custom Workflows (8)
  // =========================================================================
  defineProfile({
    id: "gen-desktop-ss",
    label: "Desktop Screenshot",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1920, 1080, "16:9"),
      res(2560, 1440, "16:9"),
      res(2560, 1600, "16:10"),
      res(1440, 900, "16:10"),
    ],
    filenamePattern: "Screenshot-YYYY-MM-DD.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 96,
      alternateDpi: 144,
      notes: "pHYs: 96/144 DPI, sRGB, stripped",
    },
    publicReference: "Standard desktop display screenshot PNG dimensions",
  }),
  defineProfile({
    id: "gen-mobile-ss",
    label: "Mobile Screenshot",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png"],
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1170, 2532, "9:19.5"),
      res(1080, 2400, "9:20"),
      res(1284, 2778, "9:19.5"),
    ],
    filenamePattern: "Screenshot_YYYYMMDD.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      notes: "pHYs: 72 DPI, sRGB, stripped",
    },
    publicReference: "Standard mobile viewport screenshot PNG dimensions",
  }),
  defineProfile({
    id: "gen-scan",
    label: "Scanned Document",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 90,
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(2480, 3508, "A4 300 DPI"),
      res(2550, 3300, "Letter 300 DPI"),
      res(1240, 1754, "A4 150 DPI"),
    ],
    filenamePattern: "scan_0001.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 300,
      notes: "Resolution: 300 DPI, ColorSpace: sRGB, stripped",
    },
    publicReference: "ISO 216 A4 & ANSI Letter 300/150 DPI document scan standards",
  }),
  defineProfile({
    id: "gen-web",
    label: "Web Export",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 88,
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1200, 630, "OG 1.91:1"),
      res(1920, 1080, "16:9"),
      res(1280, 720, "16:9"),
      res(800, 600, "4:3"),
    ],
    filenamePattern: "web-asset.png",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      notes: "72 DPI, sRGB, stripped",
    },
    publicReference: "OpenGraph & standard web asset export dimensions",
  }),
  defineProfile({
    id: "gen-social",
    label: "Social-Media Export (Pre-Embed Sizing Only)",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 90,
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1080, 1080, "1:1"),
      res(1080, 1350, "4:5"),
      res(1200, 675, "16:9"),
    ],
    filenamePattern: "post-image.png",
    metadataPreset: {
      notes: "Stripped. Pre-embed sizing only; social platforms recompress uploaded images.",
    },
    publicReference: "Common social-media aspect ratio presets (pre-embed sizing only)",
    uiWarning:
      "Uploading to social platforms recompresses images and destroys steganography; share as an uncompressed file attachment!",
  }),
  defineProfile({
    id: "gen-messaging",
    label: "Messaging App Export (Document Mode Only)",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg"],
    defaultJpegQuality: 90,
    defaultPngCompressionLevel: 6,
    resolutionPresets: [
      res(1600, 1200, "4:3"),
      res(1280, 960, "4:3"),
      res(1080, 1920, "9:16"),
    ],
    filenamePattern: "photo-share.png",
    metadataPreset: {
      notes: "Stripped. Must be sent as an uncompressed File/Document attachment.",
    },
    publicReference: "Messaging document-share image sizing presets",
    uiWarning:
      'Always send as "File / Document" (uncompressed) in messaging apps; photo compression destroys embedded envelopes!',
  }),
  defineProfile({
    id: "gen-photo",
    label: "Generic Digital Photograph",
    category: "general-custom",
    defaultFormat: "jpeg",
    supportedFormats: ["jpeg", "png", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    resolutionPresets: [
      res(4000, 3000, "4:3"),
      res(3000, 2000, "3:2"),
      res(1920, 1080, "16:9"),
    ],
    filenamePattern: "photo_0001.jpg",
    metadataPreset: {
      colorSpace: "sRGB",
      dpi: 72,
      notes: "72 DPI, sRGB, stripped",
    },
    publicReference: "Standard digital photography 4:3, 3:2, and 16:9 export ratios",
  }),
  defineProfile({
    id: "custom",
    label: "Custom User-Defined Profile",
    category: "general-custom",
    defaultFormat: "png",
    supportedFormats: ["png", "jpeg", "bmp"],
    defaultJpegQuality: 92,
    defaultJpegSubsampling: "4:2:0",
    defaultPngCompressionLevel: 6,
    preserveSourceResolutionDefault: true,
    resolutionPresets: [
      res(1920, 1080, "16:9"),
      res(1280, 720, "16:9"),
      res(1024, 1024, "1:1"),
    ],
    filenamePattern: "export.png",
    metadataPreset: {
      notes:
        "User-defined key/value pairs (<= 16 fields, <= 1024 B each, printable ASCII/UTF-8, validated per format)",
    },
    publicReference: "User-configured dimensions, filename, and validated compatibility fields",
  }),
]);

const PROFILE_MAP: Record<string, CompatibilityProfile> = Object.create(null) as Record<
  string,
  CompatibilityProfile
>;
for (const profile of METADATA_PROFILES) {
  PROFILE_MAP[profile.id] = profile;
}

export const METADATA_PROFILES_BY_ID: Readonly<Record<ProfileId, CompatibilityProfile>> =
  Object.freeze(PROFILE_MAP as Record<ProfileId, CompatibilityProfile>);

export function isProfileId(value: string): value is ProfileId {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(PROFILE_MAP, value);
}

export function findCompatibilityProfile(id: string): CompatibilityProfile | undefined {
  return isProfileId(id) ? PROFILE_MAP[id] : undefined;
}

export function getCompatibilityProfile(id: ProfileId): CompatibilityProfile {
  return METADATA_PROFILES_BY_ID[id];
}

export function getProfilesByCategory(
  category: MetadataWorkflowCategory,
): readonly CompatibilityProfile[] {
  return METADATA_PROFILES.filter((p) => p.category === category);
}

export interface ProfileFilenameOptions {
  /** Deterministic sequence integer for '#' placeholders (default 1). */
  readonly sequenceNumber?: number;
  /** Optional explicit UTC date for YYYY/MM/DD/HHMMSS patterns (neutral default avoids leaking local clock). */
  readonly date?: Date;
}

// Neutral deterministic placeholder timestamp (avoids leaking local wall clock / timezone by default)
const DEFAULT_NEUTRAL_UTC_DATE = new Date(Date.UTC(2026, 0, 1, 12, 0, 0));

function formatExtension(format: MetadataCarrierFormat, preferUppercaseJpg: boolean): string {
  if (format === "png") return ".png";
  if (format === "bmp") return ".bmp";
  return preferUppercaseJpg ? ".JPG" : ".jpg";
}

function hasMatchingExtension(name: string, format: MetadataCarrierFormat): boolean {
  const lower = name.toLowerCase();
  if (format === "png") return lower.endsWith(".png");
  if (format === "bmp") return lower.endsWith(".bmp");
  return lower.endsWith(".jpg") || lower.endsWith(".jpeg");
}

function truncateStemUtf8(stem: string, maxBytes: number): string {
  let out = "";
  let used = 0;
  for (const cp of stem) {
    const encoded = encodeUtf8Strict(cp);
    if (!encoded) continue;
    if (used + encoded.byteLength > maxBytes) break;
    out += cp;
    used += encoded.byteLength;
  }
  return out;
}

function replaceOrAppendExtension(
  base: string,
  format: MetadataCarrierFormat,
  preferUppercaseJpg: boolean,
): string {
  const ext = formatExtension(format, preferUppercaseJpg);
  if (hasMatchingExtension(base, format)) return base;
  const stripped = base.replace(/\.(?:png|jpe?g|bmp)$/i, "");
  const stem = truncateStemUtf8(stripped, 200 - ext.length - 1).replace(/[. ]+$/g, "");
  return `${stem.length > 0 ? stem : "export"}${ext}`;
}

/**
 * Generate a safe, flat, sanitized export basename from a compatibility profile
 * (or user-entered customFilename) matched to the target carrier format.
 * Never throws; always passes output through sanitizeFilename().
 */
export function generateProfileFilename(
  profileOrId: CompatibilityProfile | ProfileId,
  format: MetadataCarrierFormat,
  customFilename?: string,
  options?: ProfileFilenameOptions,
): string {
  const profile =
    typeof profileOrId === "string"
      ? (findCompatibilityProfile(profileOrId) ?? METADATA_PROFILES_BY_ID.custom)
      : profileOrId;

  const fallbackExt = formatExtension(format, false);
  const fallback = `export${fallbackExt}`;

  if (typeof customFilename === "string" && customFilename.trim().length > 0) {
    const firstPass = sanitizeFilename(customFilename, fallback);
    const withExt = replaceOrAppendExtension(firstPass, format, false);
    const finalPass = sanitizeFilename(withExt, fallback);
    if (!hasMatchingExtension(finalPass, format)) {
      const stem = truncateStemUtf8(finalPass, 200 - fallbackExt.length - 1).replace(/[. ]+$/g, "");
      return sanitizeFilename(`${stem.length > 0 ? stem : "export"}${fallbackExt}`, fallback);
    }
    return finalPass;
  }

  const rawDate = options?.date;
  const date =
    rawDate instanceof Date && Number.isFinite(rawDate.getTime())
      ? rawDate
      : DEFAULT_NEUTRAL_UTC_DATE;

  const seqRaw = options?.sequenceNumber;
  const seq =
    typeof seqRaw === "number" && Number.isFinite(seqRaw) ? Math.abs(Math.trunc(seqRaw)) : 1;

  const yyyy = String(date.getUTCFullYear()).padStart(4, "0");
  const mo = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mi = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");

  const preferUppercaseJpg = profile.filenamePattern.endsWith(".JPG");

  let expanded = profile.filenamePattern
    .replace(/YYYY-MM-DD/g, `${yyyy}-${mo}-${dd}`)
    .replace(/YYYYMMDD/g, `${yyyy}${mo}${dd}`)
    .replace(/HHMMSS/g, `${hh}${mi}${ss}`)
    .replace(/#+/g, (hashes) => {
      const width = hashes.length;
      const mod = 10 ** Math.min(width, 9);
      return String(seq % mod).padStart(width, "0");
    });

  expanded = replaceOrAppendExtension(expanded, format, preferUppercaseJpg);
  return sanitizeFilename(expanded, fallback);
}
