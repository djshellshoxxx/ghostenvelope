# Open-Source Foundation & Component Evaluation Register

**Date:** 2026-12-08  
**Purpose:** Evaluate candidate GitHub repositories and libraries against GhostEnvelope's security, license, cryptographic, Tor Browser, and static-hosting requirements before implementation.

---

## 1. Build-vs-Adopt Architectural Decision

**Decision:** **Extend GhostEnvelope's existing TypeScript foundation (`main` at `2805572`, incorporating GE05-A & GE05-B) using minimal, audited pure-JS cryptographic and zlib dependencies (`@noble/hashes`, `@noble/ciphers`, `@noble/curves`, `pako`), rather than adopting an existing steganography web application wholesale.**

### Rationale

1. **Tor Browser Disqualification of Canvas-Based Apps:** Every inspected browser steganography application (`StegoLab`, `SteganoGuard`, `steganography-js`) extracts and embeds pixels via `HTMLCanvasElement.getImageData()` / `canvas.toBlob()`. Tor Browser poisons `getImageData()` output as an anti-fingerprinting control, causing silent extraction failure or corruption. GhostEnvelope's existing GE05-A/B bounded pure-JS `pako@3.0.3` pipeline avoids Canvas readback completely.
2. **Cryptographic & License Gaps:** Two candidates (`stegano-rs-webapp`, `steganography-js`) are GPL-3.0 copyleft; the two MIT apps (`StegoLab`, `SteganoGuard`) use PBKDF2 instead of Argon2id, expose plaintext headers without AAD, permit unencrypted embedding, lack recipient public-key encryption, lack chunked streaming, and run on the main thread without decompression-bomb guards.
3. **Preserving Qualified Work:** Extending GhostEnvelope preserves 190/190 passing tests, 3-browser worker CI qualification (Chromium, Firefox, WebKit), and zero-dependency UI control needed for strict CSP and WCAG 2.2 AA.

---

## 2. Candidate Application & Reference Evaluations

| Repository | Commit SHA | License | Maint. / Stars | Crypto & Security Assessment | Tor / Static Fit | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `KairosBuilds/StegoLab` | `35b5e4b8aabe88aad4c008a29c83af381e9fe1cc` | MIT | Active 2026 / 1 star | PBKDF2 + AES-GCM (no AAD); filename/MIME/timestamp stored in XOR-obfuscated header; non-crypto seeded PRNG; allows unencrypted mode; uses Canvas `getImageData`; no bounded PNG parser; bundles desktop `.exe`. | Fails Tor (Canvas readback) & lacks worker/bomb bounds. | **Reject for code import.** Inspected UX patterns (capacity stats, drag-drop) only. |
| `HeheYash/SteganoGuard` | `0a5101bb1ebff327fc12dc2d933bc3f46e3a2896` | MIT | Active 2026 / 2 stars | Text-only; PBKDF2 100k + AES-GCM + optional separate HMAC; allows plaintext mode; uses Canvas `getImageData`; main-thread processing; verbose `console.log` debug traces; no recipient keys. | Fails Tor (Canvas readback); no arbitrary files. | **Reject for code import.** |
| `Mage-Enderman/stegano-rs-webapp` | `2d93041b325065119eda99151d56d855b6b12d1a` | **GPL-3.0** | Active 2026 / 1 star | Rust/WASM steganography web app. Strong copyleft license incompatible with permissive preference; WASM requirement breaks Tor Browser Safer (`wasm = false`). | Fails license preference & Tor Safer (WASM disabled). | **Reject.** Zero code imported. |
| `imprologic/steganography-js` | `1e60e796525d3d82e36b0769fe390668f06188a1` | **GPL-3.0** | Active 2026 / 3 stars | Text-only PNG embedding; GPL-3.0 copyleft; lacks recipient keys, Argon2id, chunked binary envelopes, and bounded worker decoding. | Fails license preference & feature/security gates. | **Reject.** Zero code imported. |
| `OWASP/CheatSheetSeries` | `560f4909c65fd272ee04b6c4e4b4c0c94e87f108` | CC-BY-SA-4.0 | Active 2026 / 34k+ stars | Authoritative reference guidance for Password Storage (`Argon2id` min `19 MiB, t=2, p=1`), Cryptographic Storage, File Upload, XSS Prevention, CSP, and Input Validation. | Reference documentation only (no code). | **Reference only.** Applied to KDF floors, CSP, XSS, and filename sanitization specs. |
| `djshellshoxxx/GhostPay` | `79389d42ad60d58017e002f5ce031f0ebdddaf4c` | Project sibling | Active 2026 | Authoritative source of `ghostpay-request.gpr.json`, `#gpi=v1.`, `Invoice` v1/v2, `SignedReceipt` v1, S3-12 text hygiene, `CHAINS`/`TOKENS`, and Circuit Drift Labs visual palette (`appearance.css`, `cdl-mark.svg`). | Static/offline compatible. | **Interop spec & branding reference.** Clean-room strict data-only adapter in `src/ghostpay/`; zero modification to GhostPay. |

---

## 3. Cryptographic & Codec Library Evaluations

| Package / Repo | Version / SHA | License | Footprint & Deps | Security / Audit Status | Tor Browser Compatibility | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `@noble/hashes` (`paulmillr/noble-hashes`) | `2.5.0` / `494876cb` | MIT | 0 deps, tree-shakable pure TS | Independently audited (Cure53/Trail of Bits); RFC 9106 `argon2id`/`argon2idAsync`, `hkdf`, `sha256`, `keccak_256`, `scryptAsync`. | **Excellent:** Pure JS, works in Tor Standard & Safer (no WASM). | **ADOPT (pinned `2.5.0`).** |
| `@noble/ciphers` (`paulmillr/noble-ciphers`) | `2.5.0` / `32885b0c` | MIT | 0 deps, tree-shakable pure TS | Independently audited; `xchacha20poly1305`, `chacha20poly1305`, `chacha20`, `gcm` (AES-256-GCM). | **Excellent:** Pure JS, constant-time ARX, no WASM. | **ADOPT (pinned `2.5.0`).** |
| `@noble/curves` (`paulmillr/noble-curves`) | `2.5.0` / `e7cbec65` | MIT | Depends only on `@noble/hashes@2.5.0` | Independently audited; `x25519` (RFC 7748) & `secp256k1` (GhostPay signature verify). | **Excellent:** Pure JS, no WASM, works even where WebCrypto X25519 is absent. | **ADOPT (pinned `2.5.0`).** |
| `pako` (`nodeca/pako`) | `3.0.3` / `23c04ddd` | MIT AND Zlib | 0 deps, pure JS | Already pinned & qualified in GE05-B (PR #3) with low-level bounded `ZStream` / `zlibInflate` / `deflate`. | **Excellent:** Pure JS, verified in Chromium/Firefox/WebKit workers. | **KEEP (pinned `3.0.3`).** |
| `libsodium-wrappers` (`jedisct1/libsodium.js`) | `0.8.4` | ISC | ~300 KB gzipped WASM + JS fallback | High-assurance C library, but Emscripten WASM bundling triggers CSP `wasm-unsafe-eval` or fallback complexity under Tor Browser Safer (`wasm=false`) and offline `file://`. | **Degraded under Tor Safer** (WASM disabled). | **Defer / Not adopted.** `@noble/*` gives audited pure-JS Argon2id + XChaCha20-Poly1305 + X25519 with 1/4 bundle size and zero WASM CSP friction. |
| `@hpke/core` + `@hpke/dhkem-x25519` (`dajiaji/hpke-js`) | `1.10.1` / `1.8.1` | MIT | Multiple packages + `@hpke/common`; wraps WebCrypto | Modular RFC 9180 HPKE, but adds extra un-audited wrapper deps and depends on WebCrypto X25519/HKDF runtime quirks. | Mixed WebCrypto X25519 coverage on older Tor ESR. | **Not adopted.** Implement compact RFC 9180 HPKE Base (`0x0020/0x0001/0x0003`) directly over audited `@noble/curves` + `@noble/hashes` + `@noble/ciphers` and verify bit-for-bit against RFC 9180 Appendix A.2 KAT vectors. |
| `age-encryption` (`FiloSottile/typage`) | `0.3.1` | BSD-3-Clause | Pulls `@noble/post-quantum` (explicitly unaudited) + `@scure/base` | Clean age format, but uses `scrypt` (not Argon2id), omits authenticated filename/kind/GhostPay inner metadata, and pulls unaudited PQ package. | Good JS portability. | **Reference design only** (inspired chunked STREAM finality and Bech32m key UX). |
| `fast-png` / `upng-js` | `8.0.0` / `2.1.0` | MIT | Adds `fflate`/`iobuffer` or legacy `pako@1.0.5` | Neither enforces GE05-A/B bounded 32 KiB inflate scratch, Adam7 bomb caps, or `zTXt` non-inflation guarantees. | Pure JS, but unbounded decode risk. | **Not adopted for runtime.** Implement bounded GE05-C unfilter/Adam7/RGBA8 codec directly on pinned `pako@3.0.3`; may use independent reference checks in dev/test only. |

---

## 4. Runtime Dependency Footprint & Attribution Register

Production runtime dependencies (`dependencies` in `package.json`) are strictly capped at **4 audited, permissive-licensed packages**:

| Package | Pinned Version | License | Role | Notice Requirement |
| --- | --- | --- | --- | --- |
| `pako` | `3.0.3` | `(MIT AND Zlib)` | Bounded PNG zlib inflate/deflate | Retain MIT & Zlib copyright notices in offline/release `THIRD_PARTY_LICENSES.txt`. |
| `@noble/hashes` | `2.5.0` | `MIT` | Argon2id, HKDF-SHA256, SHA-256, Keccak-256, Scrypt (GhostPay PW inspect) | Retain MIT license notice. |
| `@noble/ciphers` | `2.5.0` | `MIT` | XChaCha20-Poly1305, ChaCha20-Poly1305, ChaCha20, AES-256-GCM | Retain MIT license notice. |
| `@noble/curves` | `2.5.0` | `MIT` | X25519 (RFC 9180 HPKE), secp256k1 (GhostPay ECDSA verify) | Retain MIT license notice. |

Zero UI frameworks, zero telemetry SDKs, zero icon/font CDNs, and zero GPL dependencies are included in the production bundle.

---

## 5. Phase 0 (v2) BMP, JPEG, EXIF & Steganography Library Evaluation

To support BMP and JPEG carriers, pure-TS image resizing/cropping, and EXIF/PNG metadata compatibility profiles without introducing CVEs, Canvas `getImageData` (Tor breakage), or WebAssembly (Tor Safer breakage), candidate npm libraries were evaluated:

| Package | License | Maintenance / Security Risk | Tor / Bounds Assessment | Decision |
| --- | --- | --- | --- | --- |
| `jpeg-js` | BSD-3-Clause | Unmaintained (>12 months stale); historical DoS vulnerabilities (`CVE-2020-8175` infinite loop, `CVE-2022-25851` unbounded allocation) | Decodes directly to RGBA pixels (loses quantized DCT coefficients needed for lossless `GEJ1` embedding); insufficient anti-DoS segment/Kraft bounds | **REJECT.** |
| `piexifjs` | MIT | Unmaintained (last publish ~2019); binary string manipulation (`atob`/`btoa`) | No cyclic-IFD guard, no bounded tag ceiling, brittle string byte handling | **REJECT.** |
| `exif-js` / `exif-parser` | MIT | Archived / inactive (>5 years stale) | Read-only, unmaintained, no fuzz-hardened cyclic-IFD guards | **REJECT.** |
| `exifr` | MIT | Active read-only parser | Read-only (no EXIF writer); adds unnecessary footprint for the small canonical IFD0/ExifIFD subset GhostEnvelope needs | **Not adopted.** |
| `f5stegojs` / `stegcloak` | MIT / Unmaintained | Inactive experimental repos; lack strict ITU-T T.81 marker/Kraft bounds and `AbortSignal` cancellation | Unaudited parser attack surface | **REJECT.** |
| **Clean-room bounded pure-TS modules (`src/bmp/`, `src/jpeg/`, `src/metadata/`, `src/carriers/image-ops.ts`)** | Repo native | Zero transitive dependencies; explicit `APP_BMP_LIMITS`/`APP_JPEG_LIMITS`, Kraft-inequality checks, cyclic-IFD guards, `INT32_MIN` guards, cooperative `AbortSignal`, seeded fuzzing | 100% pure JS (zero WASM, zero Canvas `getImageData`), works in Tor Safer & I2P HTTP | **ADOPT.** Preserves exact 4 audited runtime deps (`0` npm audit vulns). |

