# GhostEnvelope Image Customization & Metadata Compatibility Profiles

**Status:** Phase 0 Developer-Ready Metadata & Profile Registry Specification (`REGISTRY_VERSION = "2.0.0"`)  
**Companion Specifications:** [`CARRIER_FORMATS.md`](CARRIER_FORMATS.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## 1. Anti-Fabrication, Privacy Defaults & Honesty Rules (Non-Negotiable)

1. **Safe Privacy Default (`strip-all`):** By default, GhostEnvelope removes **all** sensitive metadata — including GPS latitude/longitude/altitude, camera/device serial numbers (`BodySerialNumber`, `LensSerialNumber`, `ImageUniqueID`), owner/artist/copyright names, embedded thumbnails (`IFD1`), MakerNotes (proprietary binary camera blobs), XMP history/GUIDs, IPTC contact fields, and original timestamps.
2. **Strict Anti-Fabrication Policy:**
   - GhostEnvelope MUST **NEVER** fabricate authenticated provenance, cryptographic capture records, digital signatures, C2PA / Content Credentials manifests, hardware attestation claims, synthetic GPS coordinates, synthetic device serial numbers, or fake unique capture IDs.
   - Compatibility profiles exist exclusively to provide **convenient resolution, aspect ratio, format, filename pattern, and explicitly labeled user-supplied descriptive/interoperability metadata presets**.
   - Every synthetic or user-supplied field is tagged with `status: "synthetic-preset" | "user-supplied"` in the **Metadata Inspector** alongside an explicit UI notice: *"Export profiles provide resolution, format, filename, and optional compatibility fields only. They do NOT authenticate device origin, capture provenance, or AI generation."*
3. **Format Validation:** Metadata fields are validated against the target carrier format before export:
   - **JPEG:** Supports standard EXIF `APP1` (`Exif\0\0` TIFF IFD0/ExifIFD: `Make`, `Model`, `Software`, `Orientation`, `XResolution`, `YResolution`, `ResolutionUnit`, `DateTime`, `ImageDescription`, `ColorSpace`, `PixelXDimension`, `PixelYDimension`) and `APP0` JFIF density. Never emits MakerNote, GPS IFD, or serial tags unless explicitly preserved from genuine source (and GPS/serials remain stripped by safe default!).
   - **PNG:** Supports `pHYs` (DPI/pixel density), `sRGB` (rendering intent), `gAMA`, `tEXt` (printable Latin-1 key/value pairs, e.g. `Software`, `Description`, `parameters`, `prompt`), `iTXt` (UTF-8 uncompressed only `compressionFlag === 0` — never compressed bombs), and standard PNG `eXIf` chunk (raw TIFF header without `Exif\0\0` prefix per PNG 1.5/eXIf spec).
   - **BMP:** Supports only pixel-per-meter density (`biXPelsPerMeter`, `biYPelsPerMeter`) in the DIB header. All EXIF/text metadata fields are automatically excluded and marked `status: "unsupported-by-format"` in the Metadata Inspector.

---

## 2. Metadata Handling Modes & Inspector Contract (`src/metadata/`)

Users select one of four explicit metadata handling modes (safe default = `"strip-all"`):

| Mode | Behavior |
| --- | --- |
| `"strip-all"` *(Default)* | Removes all ancillary EXIF/XMP/IPTC/text/MakerNote/GPS/serial metadata. Emits clean minimal container headers only. |
| `"preserve-safe"` | Retains non-sensitive genuine source fields (`Make`, `Model`, `Software`, `ColorSpace`, `XResolution`/`YResolution`, `ImageDescription`) while **forcibly stripping** GPS tags (`0x8825` GPS IFD), serial numbers (`0xA431`, `0xA435`, `0xA420`), `MakerNote` (`0x927C`), `OwnerName` (`0xA430`), embedded thumbnails, and XMP/IPTC PII. |
| `"preserve-genuine-raw"` | Explicit opt-in with privacy warning banner: preserves parsed genuine source EXIF/PNG-text fields (excluding GPS/serials unless individual sensitive-field toggle is explicitly confirmed by user). |
| `"profile-and-user"` | Strips sensitive source fields and applies the chosen compatibility profile's non-identifying interoperability tags (e.g., `Software`, `ColorSpace`, `pHYs`/`Resolution`, optional user-supplied `ImageDescription` / `parameters`) clearly flagged as `synthetic-preset` / `user-supplied`. |

### 2.1 Field-Level Metadata Inspector Contract (`MetadataDiffEntry`)

```ts
export type MetadataFieldStatus =
  | "preserved"
  | "removed"
  | "modified"
  | "user-supplied"
  | "synthetic-preset"
  | "unsupported-by-format";

export interface MetadataDiffEntry {
  readonly key: string;                  // e.g. "EXIF:Make", "EXIF:GPSInfo", "PNG:tEXt:Software", "PNG:pHYs"
  readonly category: "camera" | "software" | "dimensions" | "color" | "location-sensitive" | "identifier-sensitive" | "ai-workflow" | "descriptive";
  readonly sensitive: boolean;           // true for GPS, serials, owner, MakerNote, thumbnails
  readonly sourceValue?: string;         // bounded printable preview (<= 256 chars)
  readonly outputValue?: string;         // bounded printable preview (<= 256 chars)
  readonly status: MetadataFieldStatus;
  readonly reason: string;               // human-readable explanation
}
```

---

## 3. Versioned Compatibility Profile Registry (`v2.0.0`)

All profiles below are compiled into `src/metadata/profiles.ts` with documented public sources (CIPA DC-002 DCF 2.0 filename conventions, manufacturer sensor aspect ratios, official editor export defaults, and public AI generator PNG/JPEG documentation). Every single preset resolution strictly satisfies **`width * height <= 16,000,000` pixels** (`maxPixels` safety invariant — enforced by automated unit test!). **None** emit fake serial numbers, GPS coordinates, cryptographic attestations, or MakerNote blobs.

### 3.1 Category A — Camera & Mobile-Device Workflows

| Profile ID | Label | Default Format | Preset Resolutions (Aspect, All `<= 16 Mpx`) | Filename Pattern (Public DCF / OS Convention) | Compatibility Metadata Presets (Non-Attesting, Optional) | Public Reference |
| --- | --- | --- | --- | --- | --- | --- |
| `cam-canon` | Canon EOS / PowerShot | `jpeg` (q92, 4:2:0) | `4800×3200` (3:2, 15.36 Mpx), `3600×2400`, `1920×1280` | `IMG_####.JPG` | `ColorSpace: sRGB`, `Resolution: 72 DPI`, optional label `Make: Canon` | CIPA DCF 2.0 (`IMG_####.JPG`), Canon 3:2 APS-C/FF |
| `cam-nikon` | Nikon Z / D-Series | `jpeg` (q92, 4:2:0) | `4800×3200` (3:2, 15.36 Mpx), `3600×2400`, `1920×1280` | `DSC_####.JPG` | `ColorSpace: sRGB`, `Resolution: 300 DPI`, optional label `Make: NIKON CORPORATION` | CIPA DCF 2.0 (`DSC_####.JPG`), Nikon FX/DX 3:2 |
| `cam-sony` | Sony Alpha (ILCE) | `jpeg` (q92, 4:2:0) | `4800×3200` (3:2, 15.36 Mpx), `4240×2832`, `1920×1280` | `DSC0####.JPG` | `ColorSpace: sRGB`, `Resolution: 350 DPI`, optional label `Make: SONY` | CIPA DCF 2.0 (`DSC0####.JPG`), Sony Alpha 3:2 |
| `cam-fujifilm` | Fujifilm X / GFX | `jpeg` (q92, 4:2:0) | `4800×3200` (3:2, 15.36 Mpx), `3600×2400`, `1920×1280` | `DSCF####.JPG` | `ColorSpace: sRGB`, `Resolution: 72 DPI`, optional label `Make: FUJIFILM` | CIPA DCF 2.0 (`DSCF####.JPG`), X-Trans 3:2 |
| `cam-panasonic` | Panasonic Lumix | `jpeg` (q92, 4:2:0) | `4480×3360` (4:3, 15.05 Mpx), `3600×2700`, `1920×1440` | `P101####.JPG` | `ColorSpace: sRGB`, `Resolution: 180 DPI`, optional label `Make: Panasonic` | CIPA DCF 2.0 (`P101####.JPG`), Micro Four Thirds 4:3 |
| `cam-olympus` | Olympus / OM System | `jpeg` (q92, 4:2:0) | `4480×3360` (4:3, 15.05 Mpx), `3600×2700`, `1920×1440` | `P###0###.JPG` | `ColorSpace: sRGB`, `Resolution: 314 DPI`, optional label `Make: OM Digital Solutions` | CIPA DCF 2.0, Micro Four Thirds 4:3 |
| `mob-iphone` | Apple iPhone | `jpeg` (q90, 4:2:0) | `4032×3024` (4:3, 12.19 Mpx), `3024×4032`, `1920×1440` | `IMG_####.JPG` | `ColorSpace: sRGB`, `Resolution: 72 DPI`, optional label `Make: Apple` | Apple iOS Camera 12 MP 4:3 JPEG export |
| `mob-samsung` | Samsung Galaxy | `jpeg` (q90, 4:2:0) | `4000×3000` (4:3, 12.00 Mpx), `3000×4000`, `1920×1440` | `YYYYMMDD_HHMMSS.jpg` | `ColorSpace: sRGB`, `Resolution: 72 DPI`, optional label `Make: samsung` | Samsung One UI Camera 4:3 convention |
| `mob-pixel` | Google Pixel | `jpeg` (q90, 4:2:0) | `4080×3072` (4:3, 12.53 Mpx), `3072×4080`, `1920×1446` | `PXL_YYYYMMDD_HHMMSS###.jpg` | `ColorSpace: sRGB`, `Resolution: 72 DPI`, optional label `Make: Google` | Pixel Camera `PXL_` UTC filename convention |
| `mob-android` | Other Android Device | `jpeg` (q90, 4:2:0) | `4000×3000` (4:3, 12.00 Mpx), `3264×2448`, `1920×1440` | `IMG_YYYYMMDD_HHMMSS.jpg` | `ColorSpace: sRGB`, `Resolution: 72 DPI` | Android AOSP Camera2 `IMG_` convention |

### 3.2 Category B — Image-Editing Workflows

| Profile ID | Label | Default Format | Preset Resolutions | Filename Pattern | Compatibility Metadata Presets |
| --- | --- | --- | --- | --- | --- |
| `edit-photoshop` | Adobe Photoshop | `png` / `jpeg` (q95, 4:4:4) | Preserve or `2048×1365`, `1920×1080` | `image-export.png` / `.jpg` | `ColorSpace: sRGB`, `Resolution: 72/300 DPI`, optional `Software: Adobe Photoshop` |
| `edit-lightroom` | Adobe Lightroom | `jpeg` (q92, 4:2:0) | `4096×2731` (3:2), `2048×1365` | `export-####.jpg` | `ColorSpace: sRGB`, `Resolution: 240 DPI`, optional `Software: Adobe Photoshop Lightroom` |
| `edit-gimp` | GIMP | `png` (lvl 6) | Preserve or `1920×1080`, `1280×720` | `exported-image.png` | `ColorSpace: sRGB`, `pHYs: 72 DPI`, optional `Software: GIMP` |
| `edit-affinity` | Affinity Photo | `png` / `jpeg` (q94) | Preserve or `2560×1440`, `1920×1080` | `export.png` / `.jpg` | `ColorSpace: sRGB`, `Resolution: 300 DPI`, optional `Software: Affinity Photo` |
| `edit-paintnet` | Paint.NET | `png` / `bmp` | Preserve or `1920×1080`, `1280×720` | `image.png` / `.bmp` | `ColorSpace: sRGB`, `pHYs: 96 DPI`, optional `Software: paint.net` |
| `edit-mspaint` | Microsoft Paint | `png` / `bmp` | Preserve or `1920×1080`, `1280×720` | `Untitled.png` / `.bmp` | Minimal stripped headers, `pHYs: 96 DPI` |
| `edit-preview` | Apple Preview | `png` / `jpeg` (q90) | Preserve or `2560×1600`, `1440×900` | `Export.png` / `.jpg` | `ColorSpace: sRGB`, `Resolution: 144 DPI` |
| `edit-krita` | Krita | `png` (lvl 6) | Preserve or `2048×2048`, `1920×1080` | `artwork.png` | `ColorSpace: sRGB`, `pHYs: 300 DPI`, optional `Software: Krita` |
| `edit-imagemagick` | ImageMagick | `png` / `jpeg` / `bmp` | Preserve or `1920×1080`, `1024×1024` | `output.png` / `.jpg` / `.bmp` | Minimal stripped headers (`-strip` compatible), `72 DPI` |

### 3.3 Category C — AI-Image Workflows

| Profile ID | Label | Default Format | Preset Resolutions (Public Native Training Sizes) | Filename Pattern | Compatibility Metadata Notes (Strictly User-Supplied, Non-Attesting) |
| --- | --- | --- | --- | --- | --- |
| `ai-sd15` | Stable Diffusion (1.5 / 2.1) | `png` | `512×512` (1:1), `768×512` (3:2), `512×768` (2:3), `768×768` | `00001-seed.png` | Optional user-supplied PNG `tEXt:parameters` (clearly flagged synthetic/user-supplied) |
| `ai-sdxl` | SDXL | `png` | `1024×1024` (1:1), `1152×896`, `896×1152`, `1216×832`, `1344×768` | `sdxl_00001.png` | Optional user-supplied PNG `tEXt:parameters` |
| `ai-flux` | FLUX | `png` / `jpeg` (q92) | `1024×1024` (1:1), `1344×768` (16:9), `768×1344`, `1152×896` | `flux_00001.png` | Optional user-supplied PNG `tEXt:prompt` or stripped |
| `ai-midjourney` | Midjourney | `png` | `1024×1024` (1:1), `1456×816` (16:9), `816×1456`, `1232×928` (4:3) | `render_grid_01.png` | Stripped PNG or optional user-supplied `tEXt:Description` (no fake UUID/signature) |
| `ai-dalle` | DALL-E | `png` | `1024×1024` (1:1), `1792×1024` (7:4), `1024×1792` | `generated-image.png` | Stripped PNG (explicitly NO fabricated C2PA / JUMBF provenance!) |
| `ai-comfyui` | ComfyUI | `png` | `1024×1024`, `1280×720`, `832×1216` | `ComfyUI_00001_.png` | Optional user-supplied PNG `tEXt:prompt` / `tEXt:workflow` JSON (validated safe text only) |
| `ai-a1111` | AUTOMATIC1111 | `png` | `512×512`, `768×512`, `1024×1024` | `00000-0000000000.png` | Optional user-supplied PNG `tEXt:parameters` |
| `ai-other` | Other AI Generator | `png` / `jpeg` | `1024×1024`, `1280×720`, `768×1024` | `ai-export.png` | Stripped or user-supplied `Description` |

### 3.4 Category D — Additional & Custom Workflows

| Profile ID | Label | Default Format | Preset Resolutions | Filename Pattern | Compatibility Metadata Presets |
| --- | --- | --- | --- | --- | --- |
| `gen-desktop-ss` | Desktop Screenshot | `png` | `1920×1080` (16:9), `2560×1440`, `2560×1600`, `1440×900` | `Screenshot-YYYY-MM-DD.png` | `pHYs: 96/144 DPI`, `sRGB`, stripped |
| `gen-mobile-ss` | Mobile Screenshot | `png` | `1170×2532`, `1080×2400`, `1284×2778` | `Screenshot_YYYYMMDD.png` | `pHYs: 72 DPI`, `sRGB`, stripped |
| `gen-scan` | Scanned Document | `png` / `jpeg` (q90) | `2480×3508` (A4 300 DPI), `2550×3300` (Letter 300 DPI), `1240×1754` (150 DPI) | `scan_0001.png` / `.jpg` | `Resolution: 300 DPI`, `ColorSpace: sRGB`, stripped |
| `gen-web` | Web Export | `png` / `jpeg` (q88) | `1200×630` (OG), `1920×1080`, `1280×720`, `800×600` | `web-asset.png` / `.jpg` | `72 DPI`, `sRGB`, stripped |
| `gen-social` | Social-Media Export *(Pre-Embed Sizing Only)* | `png` / `jpeg` (q90) | `1080×1080` (1:1), `1080×1350` (4:5), `1200×675` (16:9) | `post-image.png` / `.jpg` | Stripped. **UI Warning:** Uploading to social platforms recompresses images and destroys steganography; share as uncompressed file attachment! |
| `gen-messaging` | Messaging App Export *(Document Mode Only)* | `png` / `jpeg` (q90) | `1600×1200`, `1280×960`, `1080×1920` | `photo-share.png` / `.jpg` | Stripped. **UI Warning:** Always send as "File / Document" (uncompressed) in messaging apps; photo compression destroys embedded envelopes! |
| `gen-photo` | Generic Digital Photograph | `jpeg` (q92, 4:2:0) | `4000×3000` (4:3), `3000×2000` (3:2), `1920×1080` | `photo_0001.jpg` | `72 DPI`, `sRGB`, stripped |
| `custom` | Custom User-Defined Profile | Any (`png`/`jpeg`/`bmp`) | Arbitrary `1..8192` (`<= 16 Mpx`) | User-entered sanitized filename | User-defined key/value pairs (`<= 16` fields, `<= 1024` B each, printable ASCII/UTF-8, validated per format) |

---

## 4. Pure-TS EXIF & PNG Metadata Codec Bounds (`src/metadata/`)

- **EXIF TIFF Parser (`src/metadata/exif.ts`):**
  - Strictly capped at `<= 65,536` bytes (`APP1` payload / PNG `eXIf` chunk).
  - Supports little-endian (`II`, `0x4949`) and big-endian (`MM`, `0x4D4D`) TIFF headers (`magic === 42`).
  - Enforces strict IFD offset bounds, visited-offset cycle detection (`maxIfds = 4`, `maxEntriesPerIfd = 128`), and `BigInt`/subtraction overflow checks.
  - Detects and flags GPS IFD (`0x8825`), `MakerNote` (`0x927C`), `BodySerialNumber` (`0xA431`), `LensSerialNumber` (`0xA435`), `CameraOwnerName` (`0xA430`), and `ImageUniqueID` (`0xA420`) as `sensitive: true`.
  - Never executes or evaluates untrusted tag values; sanitizes display previews to printable UTF-8/ASCII (`<= 256` chars).
- **EXIF TIFF Writer (`src/metadata/exif.ts`):**
  - Emits minimal canonical little-endian TIFF (`II`, IFD0 + optional ExifIFD) with strictly sorted ascending tag IDs per TIFF 6.0 / EXIF 2.32 spec, bounded `<= 16,384` bytes.
  - **Post-Transform Consistency Invariant:** Emitted EXIF ALWAYS sets `Orientation = 1` (since decoded pixels are normalized before embed), sets `PixelXDimension` and `PixelYDimension` to the exact post-transform output dimensions, and syncs JPEG `APP0` JFIF density with `XResolution`/`YResolution`.
- **PNG Metadata Codec (`src/metadata/png-meta.ts`):**
  - Reads bounded `pHYs`, `sRGB`, `gAMA`, `eXIf`, `tEXt`, and **uncompressed** `iTXt` (`compressionFlag === 0`, bounded `<= 4096` B/chunk; NEVER inflates `zTXt` or compressed `iTXt` with `compressionFlag !== 0`!).
  - Emits validated `pHYs`, `sRGB`, `gAMA` (`4` B `u32 BE`, e.g. `45455` for sRGB 1/2.2), `eXIf`, `tEXt` (strict printable Latin-1 keyword `1..79` chars, no NUL), and uncompressed `iTXt` (`compressionFlag = 0`) chunks immediately after `IHDR` and before the first `IDAT`, computing exact IEEE 802.3 CRC-32 for every emitted chunk.
