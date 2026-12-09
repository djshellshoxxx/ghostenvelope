# GhostEnvelope Carrier Formats & Steganography Specification (PNG, BMP, JPEG & Future Interfaces)

**Status:** Phase 0 Developer-Ready Carrier Specification  
**Qualified Production Carriers (v2):** PNG (primary), BMP, JPEG  
**Future Carrier Interfaces (Specified, Deferred):** WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4, WebM, PDF  
**Companion Specifications:** [`STEGANOGRAPHY.md`](STEGANOGRAPHY.md) (v1 PNG `GES1` baseline), [`METADATA_PROFILES.md`](METADATA_PROFILES.md), [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md)

---

## 1. Universal Carrier Security Rules

1. **Encrypt-First Gate:** Every carrier adapter MUST reject any payload that fails full outer `GENV` v1 or `GENV` v2 structural framing validation (`inspectEnvelope`). Plaintext embedding is strictly forbidden.
2. **Standards-Compliant Output Only:** Output PNG, BMP, and JPEG files MUST strictly conform to their respective specifications (PNG ISO/IEC 15948, BMP DIB, JPEG ITU-T T.81). GhostEnvelope NEVER embeds executable chunks, never relies on parser bugs or polyglot exploits, and never appends hidden data after `IEND`/`EOI` EOF markers.
3. **Pure-TypeScript Bounded Codecs (Zero Canvas `getImageData`, Zero WASM):** All decoding, resizing, cropping, orientation normalization, steganographic embedding/extraction, metadata handling, and encoding run in pure TypeScript with `SharedArrayBuffer` rejection, cooperative `AbortSignal`/deadline checks, and explicit memory ceilings.
4. **Mandatory Local Round-Trip Verification:** Every `embed()` implementation MUST re-parse and extract from its own encoded output bytes and verify `constantTimeEqual(extracted, envelopeBytes)` BEFORE returning success to the caller.
5. **Honest Detectability & Fragility Disclosures:**
   - Steganography is **not** undetectable against statistical/ML steganalysis (PNG/BMP LSB RS/chi-square analysis; JPEG DCT `(2k, 2k+1)` histogram pair-of-values / calibrated analysis).
   - Steganography does **not** survive lossy recompression, messaging-app optimization, social-media transcoding, post-embed resizing/cropping, or screenshots. All user-requested resizing/cropping/format conversion executes strictly **before** steganographic embedding.

---

## 2. Unified `CarrierAdapter` Interface (`src/carriers/types.ts`)

```ts
export type QualifiedCarrierFormat = "png" | "bmp" | "jpeg";
export type FutureCarrierFormat = "wav" | "flac" | "webp" | "tiff" | "avif" | "gif" | "mp4" | "webm" | "pdf";
export type CarrierFormat = QualifiedCarrierFormat | FutureCarrierFormat;

export interface ImageTransformOptions {
  readonly targetWidth?: number;           // 1..8192, bounded by maxPixels
  readonly targetHeight?: number;          // 1..8192, bounded by maxPixels
  readonly preserveAspectRatio?: boolean;  // default true
  readonly crop?: {
    readonly x: number;
    readonly y: number;
    readonly width: number;
    readonly height: number;
  };
  readonly applyExifOrientation?: boolean; // default true for JPEG inputs
}

export interface CarrierExportOptions {
  readonly format: QualifiedCarrierFormat;
  readonly lsbDepth?: 1 | 2;                  // PNG & BMP only (default 1)
  readonly placementKey?: string;             // undefined => Mode 0 (standard); "" or invalid UTF-8/>1024 B => INVALID_KEY
  readonly pngCompressionLevel?: 0 | 3 | 6 | 9; // PNG deflate level (default 6)
  readonly jpegQuality?: number;              // 50..100 (default 92; used when transcoding/resizing)
  readonly jpegSubsampling?: "4:4:4" | "4:2:0"; // default "4:2:0"
  readonly transform?: ImageTransformOptions;
  readonly metadataPlan?: MetadataExportPlan; // Defined in METADATA_PROFILES.md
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
    readonly primary: number;      // 1-bit LSB (PNG/BMP) or 1-bit AC DCT (JPEG)
    readonly extended?: number;    // 2-bit LSB (PNG/BMP only)
  };
  readonly metadataSummary: readonly MetadataField[];
  readonly exifOrientation?: number; // 1..8 if JPEG APP1 EXIF present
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
  inspect(bytes: Uint8Array, signal?: AbortSignal): Result<CarrierInspection>;
  decodeToRgba8(bytes: Uint8Array, signal?: AbortSignal): Result<DecodedRgbaImage>;
  embed(
    sourceBytes: Uint8Array,
    envelopeBytes: Uint8Array,
    options: CarrierExportOptions,
    onProgress?: (fraction: number, stage: string) => void,
    signal?: AbortSignal,
  ): Result<CarrierEmbedResult>;
  extract(
    carrierBytes: Uint8Array,
    options?: { readonly placementKey?: string; readonly signal?: AbortSignal },
    onProgress?: (fraction: number, stage: string) => void,
  ): Result<CarrierExtractResult>;
}
```

### 2.1 Pure-TS Image Transform Pipeline (`src/carriers/image-ops.ts`)
- Operates strictly on non-premultiplied `RGBA8` (`Uint8Array(width * height * 4)`) — **zero Canvas**.
- **EXIF Orientation (`1..8`):** Losslessly rotates/flips decoded RGBA8 pixels to canonical orientation `1` (top-left) before optional crop/resize.
- **Crop:** Validates `0 <= x`, `0 <= y`, `width >= 1`, `height >= 1`, `x + width <= srcWidth`, `y + height <= srcHeight` (`RESOURCE_LIMIT` / `MALFORMED_CARRIER` on invalid bounds).
- **Resize:** Deterministic area-box averaging for downscaling (prevents aliasing) and bilinear interpolation for upscaling, with integer dimension bounds `1..8192` and `outW * outH <= 16_000_000`. Preserves aspect ratio when `preserveAspectRatio !== false`.

---

## 3. PNG Carrier Specification (Primary — Qualified & Enhanced)

- **Preserved v1 Compatibility:** Retains 100% compatibility with `DEFAULT_PNG_LIMITS`, `validatePngPreflight` (GE05-A), `validatePngDecode` / `validatePngDecodeInWorker` (GE05-B), `decodePngToRgba8`, `encodeRgba8ToPng` (GE05-C), and `GES1` (`docs/STEGANOGRAPHY.md`).
- **Limits (`APP_PNG_LIMITS`):** `maxFileBytes = 48 MiB`, `maxWidth/Height = 8192`, `maxPixels = 16,000,000`, `maxDecodedBytes = 128 MiB`, `maxChunks = 1024`.
- **Stego Format (`GES1`):** 12-byte header (`"GES1" || flags || u32BE(len) || crc24`) in first `32` opaque pixels (`alpha === 255`), followed by `1`-bit or `2`-bit RGB LSB payload in sequential (Mode 0) or upward sparse ChaCha20 Fisher-Yates (Mode 1, `top6Hash` cover-bound). Supports both `GENV` v1 (`>= 182` B) and `GENV` v2 (`>= 1,353` B).
- **v2 Enhancements:**
  1. **Cross-Format Source Input:** Accepts PNG, BMP, or JPEG input decoded to RGBA8, applies optional crop/resize/orientation BEFORE `GES1` embedding, and emits standards-compliant RGB8 (`colorType = 2`, opaque) or RGBA8 (`colorType = 6`, zeroing RGB on `alpha === 0`) PNG.
  2. **Configurable Compression Level:** `pako@3.0.3` `deflate` level `0 | 3 | 6 | 9` (default `6`).
  3. **Metadata Profile Injection:** Default `"strip-all"` emits `IHDR + IDAT + IEND` only. Opt-in metadata profiles (`docs/METADATA_PROFILES.md`) may emit strictly validated ancillary chunks (`sRGB`, `gAMA`, `pHYs`, `tEXt`, uncompressed `iTXt`, `eXIf`) **before `IDAT`** (with exact CRC-32), never touching pixel LSBs and never inflating untrusted compressed `zTXt`/`iTXt` during inspection.

---

## 4. BMP Carrier Specification (`src/bmp/` + `src/stego/bmp-stego.ts`)

### 4.1 Bounded Pure-TS BMP Decoder (`decodeBmpToRgba8`)
- **Limits (`APP_BMP_LIMITS`):** `maxFileBytes = 65 MiB` (`68,157,440` B — accommodates `16 Mpx` 32-bit RGBA BMP `61.04 MiB` without self-rejection!), `maxWidth/Height = 8192`, `maxPixels = 16,000,000`, `maxDecodedBytes = 128 MiB`.
- **Strict Header & Overflow Validation:**
  1. Reject `SharedArrayBuffer` and files `< 54` bytes or `> maxFileBytes`.
  2. Require signature `0x42, 0x4D` (`"BM"`).
  3. Read `bfSize` (`u32 LE` at `2`), `bfReserved1/2` (`u16 LE` at `6, 8`), `bfOffBits` (`u32 LE` at `10`).
  4. Read DIB header size `biSize` (`u32 LE` at `14`): accept `40` (`BITMAPINFOHEADER`), `52` (`V2`), `56` (`V3`), `108` (`BITMAPV4HEADER`), `124` (`BITMAPV5HEADER`). Reject OS/2 `12` or unknown sizes fail-closed (`UNSUPPORTED_FORMAT`).
  5. Read `biWidth` (`i32 LE` at `18`), `biHeight` (`i32 LE` at `22`), `biPlanes` (`u16 LE` at `26`, MUST be `1`), `biBitCount` (`u16 LE` at `28`), `biCompression` (`u32 LE` at `30`), `biClrUsed` (`u32 LE` at `46`).
  6. **Extra Bitfield Mask Bounds:** Compute `extraMaskBytes = (biSize === 40 && biCompression === 3) ? 12 : (biSize === 40 && biCompression === 6) ? 16 : 0`. Reject `biSize === 52 && biCompression === 6` (`MALFORMED_CARRIER`). Validate `bfOffBits >= 14 + biSize + extraMaskBytes` and `bfOffBits <= bytes.length` BEFORE reading masks or palette.
  7. **Integer-Overflow Guards:** Reject `biWidth <= 0`, `biHeight === 0`, `biHeight === -2147483648` (`INT32_MIN`), `absHeight > maxHeight`, `biWidth > maxWidth`, `BigInt(biWidth) * BigInt(absHeight) > BigInt(maxPixels)`. `topDown = biHeight < 0`.
  8. **Supported Bit Depths & Compressions:**
     - `BI_RGB (0)`: `biBitCount in {1, 4, 8, 16, 24, 32}`. For 16-bit `BI_RGB`, use standard `5-5-5` masks (`R=0x7C00, G=0x03E0, B=0x001F, A=0`).
     - `BI_BITFIELDS (3)` / `BI_ALPHABITFIELDS (6)`: `biBitCount in {16, 32}`; read 3 (or 4) `u32 LE` channel masks at file offsets `[54, 66)` / `[54, 70)` (valid for both `biSize === 40` trailing masks and `V2..V5` inline masks!). Reject zero R/G/B masks, non-contiguous masks, masks exceeding `biBitCount` width, or overlapping bitmasks (`MALFORMED_CARRIER`). When `alphaMask === 0`, alpha decodes as `255`.
     - Reject `BI_RLE8 (1)`, `BI_RLE4 (2)`, `BI_JPEG (4)`, `BI_PNG (5)` fail-closed (`UNSUPPORTED_FORMAT`).
  9. **Palette Validation (`biBitCount in {1, 4, 8}`):**
     - `maxEntries = 1 << biBitCount`; `paletteCount = biClrUsed === 0 ? maxEntries : biClrUsed`.
     - Reject `paletteCount === 0 || paletteCount > maxEntries`, or `14 + biSize + paletteCount * 4 > bfOffBits` (`MALFORMED_CARRIER`).
     - Reject any pixel index `>= paletteCount` fail-closed (`BAD_PALETTE_INDEX`).
  10. **Row Stride & Pixel Data Bounds:**
      - `rowStride = Math.floor((width * biBitCount + 31) / 32) * 4` (exact 4-byte padding).
      - Validate `BigInt(bfOffBits) + BigInt(rowStride) * BigInt(height) <= BigInt(bytes.length)` BEFORE allocating RGBA8 output.
  11. **32-bit `BI_RGB` RGBX Heuristic:** Standard 32-bit `BITMAPINFOHEADER` (`BI_RGB`) encoders frequently write `0x00` in the unused 4th byte. If `biCompression === 0 && biBitCount === 32` and **every** pixel's 4th byte is `0`, normalize alpha to `255` so opaque 32-bit BMPs are usable as carriers.

### 4.2 Standards-Compliant BMP Encoder (`encodeRgba8ToBmp`) & `GES1` Embedding
- Reuses `src/stego/pixel-ges1.ts` (`GES1` 1-bit / 2-bit RGB LSB, standard Mode 0 & keyed Mode 1 `top6Hash`) identically to PNG!
- **Canonical Output:**
  - If all pixels are opaque (`alpha === 255`): emit 24-bit `BI_RGB` bottom-up `BITMAPINFOHEADER` (`bfOffBits = 54`, BGR byte order, 4-byte zero-padded rows, optional `biXPelsPerMeter`/`biYPelsPerMeter` from DPI if requested).
  - If any pixel has `alpha < 255`: emit 32-bit `BITMAPV4HEADER` (`biSize = 108`, `BI_BITFIELDS`, BGRA masks `R=0x00FF0000, G=0x0000FF00, B=0x000000FF, A=0xFF000000`, `bV4CSType = 0x73524742` (`LCS_sRGB`), `bfOffBits = 122`), zeroing RGB on `alpha === 0` pixels.
- Mandatory local round-trip check (`extractEnvelopeFromBmp` + `constantTimeEqual`) before returning.
- *Metadata Note:* BMP has no EXIF/tEXt container; `MetadataInspector` explicitly marks non-DPI metadata fields as `"unsupported-by-format"` when exporting to BMP.

---

## 5. JPEG Carrier Specification (`src/jpeg/` + `src/stego/jpeg-stego.ts`)

### 5.1 Bounded Pure-TS JPEG Parser & DCT Codec (`APP_JPEG_LIMITS`)
- **Limits (`APP_JPEG_LIMITS`):** `maxFileBytes = 24 MiB`, `maxWidth/Height = 8192`, `maxPixels = 16,000,000`, `maxTotalDctBlocks = 800_000` (covers `16 Mpx` 4:4:4 = `750,000` 8×8 blocks across Y/Cb/Cr + edge padding), `maxSegments = 256`, `maxScanBytes = 24 MiB`, `maxProgressiveScans = 32`.
- **Supported Markers & Strict Safety Bounds (ITU-T T.81):**
  - Require `SOI (0xFFD8)` at offset `0` and bounded `EOI (0xFFD9)` termination.
  - Validate every segment length `segLen >= 2` and `pos + segLen <= bytes.length`. Reject truncated markers, duplicate `SOF`, zero dimensions, `precision !== 8`, `numComponents not in {1, 3}`, invalid sampling factors (`H, V not in {1, 2}` or `sum(H_i * V_i) > 10`), undefined quantization/Huffman table IDs, and **Kraft inequality violations** in `DHT` (`sum(L_k * 2^(16-k)) > 65536` -> `MALFORMED_CARRIER`).
  - **Supported Frame Types:**
    - `SOF0` (Baseline Sequential DCT) — full decode to quantized `Int16Array` `8×8` DCT blocks AND RGBA8 via separable IDCT.
    - `SOF1` (Extended Sequential DCT, 8-bit) — full decode.
    - `SOF2` (Progressive DCT, 8-bit) — bounded multi-scan spectral-selection & successive-approximation decode into the exact same quantized `Int16Array` `8×8` DCT block grid (capped at `32` scans; rejects invalid `Ss/Se/Ah/Al` ranges fail-closed).
    - Reject Arithmetic (`SOF9/10`), Lossless (`SOF3/7/11/15`), Hierarchical (`SOF5/6/13/14`), and 12-bit precision fail-closed (`UNSUPPORTED_FORMAT`).
  - Handle `DRI` (`0xFFDD`) and `RST0..RST7` (`0xFFD0..0xFFD7`) restart intervals accurately, plus `0xFF00` byte-stuffing unescaping.
  - Parse bounded `APP1` (`Exif\0\0`, `<= 64 KiB`) via `src/metadata/exif.ts` for EXIF orientation (`1..8`) and metadata inspection; detect Adobe `APP14` color transform (`transform === 0` RGB vs `1` YCbCr).
- **Pure-TS RGBA8 ↔ Quantized DCT Transcoder:**
  - **IDCT + YCbCr → RGBA8:** Exact separable 8×8 IDCT + ITU-R BT.601 YCbCr-to-RGB clamped `[0, 255]` (used for carrier preview, resizing/cropping, and converting JPEG -> PNG/BMP).
  - **RGBA8 → YCbCr + FDCT + Quantize:** BT.601 RGB-to-YCbCr (`4:4:4` or `4:2:0` chroma subsampling), separable 8×8 FDCT, Annex K luminance/chrominance quantization scaled by `jpegQuality` (`50..100`, default `92`).

### 5.2 Lossless Quantized DCT AC Embedding (`GEJ1` — `src/stego/jpeg-stego.ts`)

- **Dual Embedding Paths (Strict Direct-Path Eligibility):**
  1. **Direct Huffman-Domain Path (Preferred, Zero Re-Quantization Loss):** Used **ONLY** when ALL of the following hold: source is a valid `SOF0`/`SOF1`/`SOF2` JPEG, all `DQT` tables are 8-bit (`Pq === 0`), color space is Y/YCbCr (not Adobe `APP14` RGB), all decoded Y/Cb/Cr AC coefficients satisfy `|c| <= 1023` (valid Baseline `SOF0` `SSSS <= 10`), `exifOrientation` is absent or `1` (or `applyExifOrientation === false`), and NO resize/crop/quality/subsampling change is requested. Embeds `GEJ1` directly into the quantized `Int16Array` Y-AC blocks and re-encodes as canonical `SOF0` using original `DQT` + fresh frequency-optimal canonical `DHT`.
  2. **Transcode Path:** Used whenever source is PNG/BMP, OR any Direct-Path precondition above is not met (e.g., `exifOrientation in 2..8`, 16-bit `DQT`, `|c| > 1023`, `APP14` RGB, or user resize/crop/quality/subsampling change). Decodes to RGBA8, applies EXIF orientation + optional crop/resize, runs FDCT + Quantize (`jpegQuality`, `jpegSubsampling`, clamping quantized AC to `[-1023, 1023]`), embeds `GEJ1` directly into quantized Y-channel DCT coefficients, and Huffman-encodes as canonical `SOF0` — **zero post-embed quantization loss!**
- **Canonical Traversal Order & Shrinkage-Free Eligible Coefficient Rule (`2 <= |c| <= 1023`):**
  - Visit **Luminance (Component 0, Y) blocks in strict block raster order** (`for by = 0..yBlocksH-1`, `for bx = 0..yBlocksW-1`) — independent of MCU interleaving (`4:2:0` vs `4:4:4` vs `SOF2`)!
  - Within each 8×8 block, visit AC indices in canonical zigzag order `k = 1..63` (DC `k === 0` is NEVER modified; chrominance Cb/Cr blocks are NEVER modified).
  - A coefficient `c` is **eligible** iff **`2 <= Math.abs(c) <= 1023`** (skipping `-1, 0, +1` prevents shrinkage desync; capping at `1023` prevents `Int16Array` `-32768` overflow AND guarantees valid ITU-T T.81 Baseline `SOF0` category `SSSS <= 10`, since `(1022, 1023)` is a closed magnitude-LSB pair!).
  - **Sign-Preserving Magnitude-LSB Rule (CRITICAL):**
    ```ts
    // Embed bit b in {0, 1} into eligible c where 2 <= |c| <= 1023:
    const mag = Math.abs(c);
    const newMag = (mag & ~1) | b; // Closed in [2, 1023]!
    const newC = c < 0 ? -newMag : newMag;

    // Extract bit from eligible c where 2 <= |c| <= 1023:
    const b = Math.abs(c) & 1;
    ```
  - **Bit Packing Order:** Bytes unpack **MSB-first** (`bit 7` down to `bit 0`), matching `GES1`.
- **`GEJ1` Frame Header (`12` bytes = `96` eligible Y-AC coefficients):**
  - `[0, 4)`: `"GEJ1"` (`0x47, 0x45, 0x4A, 0x31`)
  - `[4, 5)`: `flags` (`u8`): Bits `0..1` = `0x01` (1 bit/coeff); Bit `2` = `placementMode` (`0` = sequential, `1` = keyed); Bits `3..7` = `0`.
  - `[5, 9)`: `payloadLength` (`u32 BE`, `>= MIN_GENV_V1_BYTES (182)` and `<= maxCapacityBytes`).
  - `[9, 12)`: `headerCrc24` (`crc32(header[0, 9)) & 0x00FFFFFF`).
  - **Capacity Formula:** `E < 96 ? 0 : Math.min(MAX_JPEG_STEGO_BYTES, Math.floor((E - 96) / 8))` (`MAX_JPEG_STEGO_BYTES = 4 MiB`).
- **Optional Keyed Placement (Mode 1):**
  - Compute LSB-invariant `dctTopHash = SHA-256` over `u32BE(width) || u32BE(height) || u32BE(E)` plus for every Y-AC coefficient in block raster order (`by, bx, k=1..63`): 3 bytes `[signByte, (maskedMag >> 8) & 0xFF, maskedMag & 0xFF]` where `signByte = c === 0 ? 0 : c > 0 ? 1 : 2` and `maskedMag = (Math.abs(c) >= 2 && Math.abs(c) <= 1023) ? (Math.abs(c) & ~1) : Math.abs(c)` (streamed in 64 KiB scratch; 100% invariant under embedding!).
  - Derive ChaCha20 key/nonce via `HKDF-SHA256`:
    - `salt = UTF8("GEJ1-PERM\0") (10 B) || u32BE(width) (4 B) || u32BE(height) (4 B) || u32BE(E) (4 B) || dctTopHash (32 B)` (`54` B)
    - `ikm = SHA-256(UTF8("GhostEnvelope-v2-JpegStegoKey\0") || placementKeyUtf8)` (`32` B)
    - `prngSeed = HKDF-SHA256(ikm, salt, info = UTF8("GhostEnvelope-v2-JpegChaChaPerm"), L = 44)`
  - Reuse exact `SparsePixelPermutation` upward partial Fisher-Yates generator.
- **Exact `GEJ1` Extraction Validation Order (`extractEnvelopeFromJpeg`):**
  1. Validate `placementKey` if provided (`""` or invalid UTF-8 / `> 1024 B` -> `INVALID_KEY`).
  2. Decode JPEG DCT grid under `APP_JPEG_LIMITS` (rejects malformed/oversized JPEGs).
  3. Count eligible Y-AC coefficients `E` (`2 <= |c| <= 1023`); require `E >= 96` (else `MALFORMED_CARRIER`, `NO_EMBEDDED_ENVELOPE`).
  4. Extract 12-byte header from `seq[0, 96)` MSB-first; verify `"GEJ1"` magic (else `MALFORMED_CARRIER`, `NO_EMBEDDED_ENVELOPE`).
  5. Verify `headerCrc24` (else `MALFORMED_CARRIER`, `CARRIER_CORRUPTED`).
  6. Verify `(flags & 0xF8) === 0` and `(flags & 0x03) === 1` (else `UNSUPPORTED_VERSION`).
  7. Verify `((flags >> 2) & 1) === expectedPlacementBit` (else `MALFORMED_CARRIER`, `PLACEMENT_MODE_MISMATCH`).
  8. Verify `MIN_GENV_V1_BYTES (182) <= payloadLength <= maxCapacityBytes` (else `MALFORMED_CARRIER`, `CARRIER_CORRUPTED`).
  9. Extract `payloadLength` bytes from `seq[96, 96 + payloadLength * 8)`.
  10. Verify extracted bytes pass `inspectEnvelope` outer framing for `GENV` v1 or v2 (else `MALFORMED_ENVELOPE`).
- **Canonical JPEG Output & Metadata:**
  - Emits `SOI` -> `APP0 (JFIF 1.01, density synced to EXIF XResolution/YResolution)` -> optional validated `APP1 (Exif\0\0)` from `MetadataExportPlan` (default `"strip-all"` omits `APP1` completely) -> `DQT` -> `SOF0` -> canonical frequency-optimal `DHT` -> `SOS` + entropy-coded bitstream -> `EOI`.
  - Mandatory local round-trip verification (`extractEnvelopeFromJpeg` + `constantTimeEqual`) before returning.
- **Qualified vs Unsupported Transformations:**
  - **Qualified:** Direct Baseline/Extended/Progressive JPEG embed -> Baseline JPEG export; PNG/BMP -> resize/crop -> JPEG export; metadata-profile `APP1` injection prior to final emission.
  - **Unsupported (Destroys Embedded Data):** Any post-export JPEG re-save/recompression, quality change, messaging-app/social-media upload, resizing, rotation, or converting JPEG -> PNG/BMP after embedding.

---

## 6. Future Carrier Formats (Developer-Ready Interfaces & Security Specifications — Deferred)

Interfaces live in [`src/carriers/future-interfaces.ts`](../src/carriers/future-interfaces.ts). Each future carrier MUST complete its own bounded pure-TS parser, fuzz harness (`>= 5,000` seeded runs), threat analysis, and browser qualification BEFORE shipping:

| Format | Proposed Embedding Domain | Primary Parser & Security Risks | Required Qualification Gate |
| --- | --- | --- | --- |
| **WAV** (`audio/wav`) | 16/24-bit uncompressed PCM sample LSB (`GES1`-style header in `data` chunk) | RIFF chunk length overflow, `INFO`/ID3 metadata leaks, huge multi-GB streams, non-PCM (`WAVE_FORMAT_EXTENSIBLE`) | Bounded RIFF parser (`<= 64 MiB`), strict PCM-only check, SNR >= 70 dB check, 5k fuzz |
| **FLAC** (`audio/flac`) | Decoded 16/24-bit PCM sample LSB + lossless FLAC re-encode (`METADATA_BLOCK` scrubbing) | Rice/LPC decoder bombs, `VORBIS_COMMENT`/`PICTURE` metadata leaks, frame CRC mismatches | Bounded pure-TS FLAC decoder/encoder, metadata scrubber, round-trip + 5k fuzz |
| **WebP** (`image/webp`) | Lossless `VP8L` RGBA8 pixel LSB (reusing `pixel-ges1.ts`); reject lossy `VP8` or transcode to `VP8L` | RIFF container bombs, Huffman/LZ77 `VP8L` decompression bombs, `EXIF`/`XMP` chunks, animated `ANIM` frames | Bounded `VP8L` decoder/encoder (zero Canvas), static single-frame enforcement, 5k fuzz |
| **TIFF** (`image/tiff`) | Uncompressed / Deflate RGB8/RGBA8 strip pixel LSB (`pixel-ges1.ts`) | IFD pointer cycles (infinite loop!), BigTIFF 64-bit offsets, multi-page/EXIF/XMP leakage, LZW/Deflate bombs | Cycle-checked IFD walker (`maxIfds = 16`), bounded strip decoder, single-page stripped writer |
| **AVIF** (`image/avif`) | Lossless AV1 intra-frame pixel LSB or quantized transform coeffs (requires pure-TS AV1 codec) | ISOBMFF `ftyp`/`meta`/`mdat` box nesting bombs, high CPU/RAM on Tor Safer without WASM | Feasibility re-eval without WASM; bounded ISOBMFF parser + Tor Safer perf gate |
| **GIF** (`image/gif`) | Palette-sorted or single-frame lossless index-pair LSB (`EzStego`-style sorted luminance pairs) | LZW decompression bombs, animated multi-frame bloat, comment extensions (`0xFE`) | Bounded LZW decoder (`maxPixels = 4 Mpx`), static single-frame only, palette-pair distortion check |
| **MP4** (`video/mp4`) | Selected I-frame lossless/transform-domain or bounded PCM audio track | ISOBMFF `moov`/`trak`/`mdat` atom recursion bombs, browser OOM (> 100 MiB), re-encoding fragility | Streaming chunked demuxer + mobile RAM qualification (< 256 MiB peak) |
| **WebM** (`video/webm`) | Selected keyframe or lossless audio track within EBML/Matroska container | EBML variable-length integer overflows, cluster/cue bombs, browser RAM limits | Bounded EBML parser + streaming demuxer + mobile RAM gate |
| **PDF** (`application/pdf`) | Embedded lossless image XObject (`FlateDecode` RGB8 stream) — **NEVER** JS/OpenAction/annotations | Active PDF JS (`/JS`, `/OpenAction`, `/Launch`), nested object-stream bombs, incremental-update leakage | Zero-active-content PDF sanitizer + bounded Flate image XObject parser + external reader test |
