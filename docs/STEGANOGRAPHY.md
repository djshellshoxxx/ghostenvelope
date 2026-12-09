# GhostEnvelope v1 Steganography Specification

**Status:** Frozen v1 Carrier Specification — Reconciled After Independent Security Review (Gate `G-STEGO`)  
**Production Carrier:** Lossless PNG (`GES1` — GhostEnvelope Stego v1)  
**Builds On:** [`docs/PNG_PREFLIGHT.md`](PNG_PREFLIGHT.md) (GE05-A) and [`docs/PNG_DECODING.md`](PNG_DECODING.md) (GE05-B)

---

## 1. Security and Detectability Disclosures

1. **Steganography Is Not Encryption:** `embedEnvelopeInPng` accepts ONLY bytes that pass full outer `GENV` v1 structural framing validation (`inspectEnvelope`). Plaintext embedding is strictly forbidden.
2. **Not Undetectable:** Pixel-domain LSB embedding (sequential or keyed-permuted) modifies LSB statistics and CAN be detected by steganalysis (chi-square, RS analysis, Sample Pairs Analysis, or ML classifiers). GhostEnvelope MUST NEVER claim undetectability.
3. **Fragile Against Transformations:** Lossy conversion (JPEG/WebP), messaging-app recompression, resizing, cropping, alpha premultiplication, or screenshots WILL destroy embedded bytes.
4. **Zero Canvas `getImageData` Dependency (Tor Browser Requirement):** All PNG parsing, scanline unfiltering, Adam7 deinterlacing, LSB embedding/extraction, and PNG encoding run in pure TypeScript over pinned `pako@3.0.3` — never `HTMLCanvasElement.getImageData()`.

---

## 2. Resource Bounds & Single-Pass PNG Normalization (GE05-C)

### 2.1 Carrier Resource Limits (Backwards-Compatible With GE05-A/B)

- `src/png/preflight.ts` retains `DEFAULT_PNG_LIMITS.maxFileBytes = 16 MiB` unchanged (preserving 100% compatibility with all 190 GE05-A/B tests).
- Application stego/Open/Verify passes `APP_PNG_LIMITS` (within `HARD_PNG_LIMITS`):
  - `maxFileBytes`: **`48 MiB`** (`50,331,648` bytes) — prevents self-rejection when incompressible AEAD ciphertext expands a high-resolution carrier PNG beyond 16 MiB while keeping decoded RAM strictly bounded!
  - `maxWidth` / `maxHeight`: `8192` px
  - `maxPixels`: `16,000,000` px
  - `maxDecodedBytes`: `128 MiB` (`134,217,728` bytes)
  - `maxChunks`: `1024`
- Effective stego payload ceilings under `maxPixels = 16,000,000`:
  - `lsbDepth = 1`: `5,999,988` bytes (`~5.72 MiB`)
  - `lsbDepth = 2`: `11,999,976` bytes (`~11.44 MiB`)
  - `MAX_STEGO_ENVELOPE_BYTES = 11_999_976` bytes.

### 2.2 Single-Pass Bounded RGBA8 Decoder (`decodePngToRgba8`)

To avoid double-inflating large IDAT streams on Tor Browser Safer (no JIT), `decodePngToRgba8` executes in **one** streaming inflate pass enforcing every GE05-A and GE05-B invariant:

1. Reject `SharedArrayBuffer` via intrinsic `ArrayBuffer.prototype.byteLength` brand check (`isSharedPngInput`); check `Uint8Array` via intrinsic brand check.
2. Run `validatePngPreflight(input, limits)` and validate **`tRNS` rules** (not covered by GE05-A):
   - **`tRNS` is a singleton** — reject duplicate `tRNS` chunks (`MALFORMED_CARRIER`).
   - Reject `tRNS` appearing after `IDAT` (`MALFORMED_CARRIER`).
   - Reject `tRNS` on Color Types `4` or `6` (`MALFORMED_CARRIER`).
   - Color Type `0`: `tRNS` length MUST be `2`. Color Type `2`: `tRNS` length MUST be `6`.
   - Color Type `3`: `tRNS` MUST appear **after `PLTE`** (before `IDAT`), and `1 <= tRNS.length <= plteEntryCount` (reject `0`-length or `> plteEntryCount` with `MALFORMED_CARRIER`).
   - Optional `PLTE` chunks on Color Types `2` and `6` (permitted by GE05-A) are ignored during normalization and stripped on output.
3. Inflate contiguous `IDAT` chunks using `pako@3.0.3` low-level `ZStream`/`zlibInflateInit2(15)` with 32 KiB reusable scratch, requiring exactly one complete Adler-32-valid zlib stream, stopping excess inflation at `expectedRawBytes + 1`, and enforcing cooperative deadline/abort checks.
4. Reconstruct scanlines on-the-fly using only 2 row buffers (`prevRow`, `currRow`) per active pass, resetting `prevRow.fill(0)` at the start of every Adam7 pass, checking filter selector `0..4`, and ignoring trailing sub-byte bit padding on `1/2/4`-bit rows.
5. Normalize all 5 PNG color types (`0, 2, 3, 4, 6`) and bit depths (`1, 2, 4, 8, 16`) into canonical non-premultiplied `Uint8Array(width * height * 4)` RGBA8:
   - `depth < 8`: `Math.round(val * 255 / ((1 << depth) - 1))`
   - `depth === 16`: high byte (`sample >> 8`)
   - Color Type `3` (PLTE): reject any sample index `>= plteEntryCount` fail-closed (`MALFORMED_CARRIER`, `BAD_PALETTE_INDEX`).
   - Apply `tRNS` exact raw sample match (types `0`/`2`) or palette alpha lookup (type `3`).

### 2.3 Safe Metadata Inspection & Stripped Deterministic PNG Encoder (`encodeRgba8ToPng`)

- **Ancillary Metadata Inspector (`inspectPngMetadata`):** Enumerates ancillary chunk types and byte lengths without EVER inflating `zTXt` or `iTXt` (bomb protection); extracts bounded printable ASCII preview (`<= 512` bytes per chunk, `<= 32` entries) from uncompressed `tEXt` only.
- **Deterministic Stripped Output PNG:**
  - Strips **ALL** ancillary chunks (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME`, `iCCP`, `gAMA`, `cHRM`, `sRGB`, `pHYs`, `bKGD`, `PLTE`, `tRNS`). Emits ONLY `IHDR`, `IDAT`(s), and `IEND`.
  - **Color Type Selection:**
    - If ALL pixels are opaque (`E === width * height`), emit **`colorType = 2` (`RGB8`, bitDepth=8, interlace=0)** — saves 25% raw scanline bytes and decodes back to identical RGBA8 pixels (`alpha = 255`).
    - If ANY pixel has `alpha < 255`, emit **`colorType = 6` (`RGBA8`, bitDepth=8, interlace=0)**, zeroing `(R, G, B)` to `(0, 0, 0)` on fully transparent pixels (`alpha === 0`) to strip hidden image-editor mask leaks and improve compression.
  - **Deterministic Row Filtering & Compression:** Select per-row filter among `None (0), Sub (1), Up (2), Paeth (4)` minimizing sum of absolute signed byte deviations (ties broken by lowest filter ID); compress via `pako@3.0.3` `deflate(..., { level: 6 })`; split `IDAT` into deterministic `65,536`-byte chunks.

---

## 3. Exact `GES1` Embedding and Extraction Algorithm

All slice ranges `[start, end)` are half-open.

### 3.1 Eligible Pixels & Exact Capacity Formula

- Pixel `p in [0, width * height)` is **eligible** iff `rgba[p * 4 + 3] === 255` (strictly opaque). Alpha is NEVER modified.
- Let `E` be the total count of eligible opaque pixels.
- Header uses the first `32` eligible pixels at `1` LSB/channel (`32 * 3 = 96` bits = `12` bytes).
- For `lsbDepth in {1, 2}`:

```text
if E < 32: maxPayloadBytes = 0
else:      maxPayloadBytes = Math.min(MAX_STEGO_ENVELOPE_BYTES, Math.floor(((E - 32) * 3 * lsbDepth) / 8))
```

- Embed rejects BEFORE mutating pixels if `envelopeBytes.length < MIN_GENV_V1_BYTES` (`182`) or `envelopeBytes.length > maxPayloadBytes` (`CAPACITY_EXCEEDED`). Unused trailing channels/pixels remain unmodified.

### 3.2 Carrier Frame Header (`12` Bytes = `96` Bits)

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `[0, 4)` | `4` | `magic` | bytes | `0x47, 0x45, 0x53, 0x31` (`"GES1"`) |
| `[4, 5)` | `1` | `stegoFlags` | `u8` | Bits `0..1`: `lsbDepth` (`1` or `2`). Bit `2`: `placementMode` (`0` = standard, `1` = keyed). Bits `3..7`: MUST be `0`. |
| `[5, 9)` | `4` | `payloadLength` | `u32 BE` | `MIN_GENV_V1_BYTES (182) <= payloadLength <= maxPayloadBytes` |
| `[9, 12)` | `3` | `headerCrc24` | `u24 BE` | `crc32(header[0, 9)) & 0x00FFFFFF` (fast structural corruption check; NOT cryptographic authentication). |

### 3.3 Bit Packing Order

- Bytes unpack **MSB-first** (`bit 7` down to `bit 0`). Channels per pixel visit `R (+0) → G (+1) → B (+2)`.
- `lsbDepth = 1`: `c = (c & 0xFE) | b`.
- `lsbDepth = 2`: `c = (c & 0xFC) | (bHi << 1) | bLo`.
- Header `[0, 12)` ALWAYS embeds at `1` bit/channel across `seq[0, 32)`. Body `[0, payloadLength)` embeds at `lsbDepth` bits/channel across `seq[32, 32 + bodyPixels)` where `bodyPixels = Math.ceil((payloadLength * 8) / (3 * lsbDepth))`.

### 3.4 Placement Modes (Deterministic & Tor-Safer Bounded)

#### Mode 0: Standard Sequential (`placementMode = 0`, Default)
- `seq[k]` is the `k`-th eligible opaque pixel in row-major order. Enables automatic detection in `Open` and `Verify` without a separate placement key.

#### Mode 1: Optional Keyed Placement (`placementMode = 1`, Advanced Opt-In)
- Input `placementKey`: non-empty UTF-8 string (`1..1024` bytes, no lone surrogates; else `INVALID_KEY`).
- Compute **LSB-invariant cover digest** `top6Hash = SHA-256` over `width * height * 4` masked bytes `[R & 0xFC, G & 0xFC, B & 0xFC, A]` (streamed in 64 KiB scratch — zero extra image allocation; 100% invariant across 1-bit and 2-bit LSB embedding, preventing coordinate reuse across same-dimension cover images!).
- Derive ChaCha20 parameters via `HKDF-SHA256`:
  - `salt = UTF8("GES1-PERM\0") (10 B) || u32_BE(width) (4 B) || u32_BE(height) (4 B) || u32_BE(E) (4 B) || top6Hash (32 B)` (`54` bytes)
  - `ikm = SHA-256(UTF8("GhostEnvelope-v1-StegoKey\0") || placementKeyUtf8)` (`32` bytes)
  - `prngSeed = HKDF-SHA256(ikm, salt, info=UTF8("GhostEnvelope-v1-ChaChaPerm"), L=44)`
  - `chachaKey = prngSeed[0, 32)` (`32` B), `chachaNonce = prngSeed[32, 44)` (`12` B)
- **Frozen Upward Partial Fisher-Yates Algorithm (Sparse Swap Table):**
  - Generate RFC 8439 ChaCha20 keystream starting at `counter = 0` in `4096`-byte (`64`-block) slices advancing `counter += 64` per slice (`chacha20(chachaKey, chachaNonce, zero4096, undefined, counter)`).
  - Read each 4-byte draw as **`u32 BE`**.
  - Maintain sparse swap map `swaps: Map<number, number>` (representing virtual array `A[idx] = swaps.get(idx) ?? idx`).
  - For `k = 0 .. needed - 1`:
    - `range = E - k`
    - `limit = 0x100000000 - (0x100000000 % range)` (exact top-threshold unbiased rejection sampling)
    - Draw `x` (`u32 BE`) until `x < limit`; `r = k + (x % range)`
    - Let `vk = swaps.get(k) ?? k`, `vr = swaps.get(r) ?? r`; if `r !== k`, set `swaps.set(r, vk)`; delete `swaps.delete(k)` (never visited again!).
    - Yield eligible pixel index `vr` (when `E === width * height`, pixel index is directly `vr` with zero `eligiblePixels` array allocation!).
  - **Performance & Security:** Header probe runs ONLY `k = 0..31` (`< 2 KiB` RAM, `< 0.1 ms` on wrong `placementKey` even for 16 Mpx PNGs!). Security notice: `placementKey` uses fast SHA-256/HKDF and requires high entropy; it does NOT replace `GENV` encryption or guarantee steganalysis undetectability.

### 3.5 Exact Extraction Validation Order

`extractEnvelopeFromPng(pngBytes, options)` MUST check in this exact order:
1. Single-pass `decodePngToRgba8(pngBytes, APP_PNG_LIMITS)` (rejects malformed/oversized PNGs).
2. `E >= 32` (else `MALFORMED_CARRIER`, `NO_EMBEDDED_ENVELOPE`).
3. Extract 12-byte header from `seq[0, 32)` at 1 LSB/channel.
4. Check `header[0, 4) === "GES1"` (else `MALFORMED_CARRIER`, `NO_EMBEDDED_ENVELOPE`).
5. Check `headerCrc24 === (crc32(header[0, 9)) & 0x00FFFFFF)` (else `MALFORMED_CARRIER`, `CARRIER_CORRUPTED`).
6. Check `(stegoFlags & 0xF8) === 0` and `(stegoFlags & 0x03) in {1, 2}` (else `UNSUPPORTED_VERSION`).
7. Check `((stegoFlags >> 2) & 1) === expectedPlacementBit` (else `MALFORMED_CARRIER`, `PLACEMENT_MODE_MISMATCH`).
8. Check `MIN_GENV_V1_BYTES (182) <= payloadLength <= maxPayloadBytes` (else `MALFORMED_CARRIER`, `CARRIER_CORRUPTED`).
9. Extract `payloadLength` bytes from `seq[32, 32 + bodyPixels)` at `lsbDepth` bits/channel.
10. Verify extracted bytes begin with `"GENV"` and pass `inspectEnvelope` outer framing (else `MALFORMED_ENVELOPE`).

### 3.6 Mandatory Local Round-Trip Verification & PSNR Formula

During `embedEnvelopeInPng`:
1. Accumulate `sse` (`sum of (oldVal - newVal)^2`) and `modifiedChannels` **in-place** while writing header & body bits (zero duplicate 64 MiB RGBA buffer!).
2. Encode modified pixels to `outputPng` via `encodeRgba8ToPng`; assert `outputPng.length <= APP_PNG_LIMITS.maxFileBytes` (else `RESOURCE_LIMIT`).
3. Release source pixel reference, then run `extractEnvelopeFromPng(outputPng, options)` and assert exact byte-for-byte equality with `envelopeBytes`.
4. Compute `mse = sse / (width * height * 3)` and `psnrDb = sse === 0 ? Infinity : 10 * Math.log10((255 * 255) / mse)`, plus `utilizationPercent = (envelopeBytes.length / maxPayloadBytes) * 100`.

---

## 4. Deferred Carrier Research Matrix (NOT Shipped in v1)

| Carrier | Feasibility | Key Risks | Required Gate |
| --- | --- | --- | --- |
| **WAV / FLAC** | High | Large files, RIFF/ID3 metadata leaks, chunk bombs | Bounded pure-JS parser + fuzz + SNR eval |
| **WebP (Lossless)** | Medium | Lossy/lossless confusion, VP8L attack surface | Bounded pure-JS VP8L codec + Tor check |
| **JPEG (DCT)** | Low-Medium | DCT quantization detectability, recompression loss | Bounded DCT codec + fragility benchmark |
| **Video (MP4/WebM)** | Low | Browser RAM/CPU exhaustion, transcoding | Streaming demuxer + mobile RAM qualification |
