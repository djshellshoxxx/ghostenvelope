# GhostEnvelope v1 Qualification & Security Evidence Report

**Application Version:** `1.0.0-alpha.1`  
**Branch / PR:** `feat/ge-core-wave-a` -> `main` (base `de6e3a8` after Phase 2 `GE01` PR #5)  
**Target Deployment:** GitHub Pages (`https://djshellshoxxx.github.io/ghostenvelope/`) + deterministic offline archive (`offline/ghostenvelope-offline.{tar.gz,zip}` + `offline/SHA256SUMS.txt`)

> [!IMPORTANT]
> **Independent External Professional Security Audit Status (Release Blocker for High-Stakes Production Use):**  
> All cryptographic, protocol, steganographic, worker, GhostPay, and UI code in this release passed internal independent agentic security/bug audits, RFC known-answer test vectors, clean-room differential verification, seeded fuzz campaigns (`14,200+` runs), and multi-browser Playwright E2E qualification. **GhostEnvelope has NOT yet undergone an independent external professional cryptographic security audit by a third-party security firm.** Until an external professional audit is completed and published, treat this release as an **independently un-audited pre-release (`1.0.0-alpha.1`)** and do not rely on it for high-stakes or life-safety secrets.
>
> Steganography **never** guarantees undetectability against statistical steganalysis, and no browser application can defend against a compromised operating system, malicious browser extensions, hardware keyloggers, or compromised hosting unless verified offline via signed/pinned checksums.

---

## 1. Architecture & Supply-Chain Invariants Verified

| Invariant | Verification Mechanism | Status |
| --- | --- | --- |
| 100% client-side, zero backend, zero uploads, zero telemetry | `scripts/check-boundaries.mjs` (59 source files) + `scripts/check-dist.mjs` (13 dist-web artifacts) + Playwright network interception | **PASS** |
| Zero persistent browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies, Service Workers, URL hash/query secrets) | Static AST/regex gate (`check:boundaries`, `check:dist`) + live browser storage/SW/cookie/URL audit in `scripts/e2e-app.mjs` | **PASS** |
| Strict production CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'`) | Fail-closed Vite build plugin (`vite.config.ts`) + parsed `<meta CSP>` verifier in `scripts/check-dist.mjs` (forbids `'unsafe-inline'`, `'unsafe-eval'`, `*`) | **PASS** |
| Zero remote fonts, CDN scripts, WebSockets, or wallet hooks (`window.ethereum`) | `scripts/check-dist.mjs` + Playwright external-origin request trap (`0` external requests) | **PASS** |
| Exact 4 pinned permissive production dependencies (`0` npm audit vulns at moderate+) | `package.json` + `scripts/check-licenses.mjs` (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3` matched verbatim in `THIRD_PARTY_LICENSES.txt`) + `npm audit --audit-level=moderate` | **PASS** |
| Pure-JS Tor Browser Safer compatibility (zero WebAssembly, zero Canvas `getImageData`) | `check:dist` forbids `getImageData` + Playwright Tor Safer context (`globalThis.WebAssembly = undefined`, `CanvasRenderingContext2D.getImageData` throws, `context.setOffline(true)`, `0` HTTP server hits) | **PASS** |
| Offline operation after load & deterministic offline distribution | Same-origin `<link rel="modulepreload">` worker preloads + `scripts/build-offline.mjs` (`--format=gnu --mode=u=rwX,go=rX --sort=name --mtime=@0`, ZIP `create_system=3` + `0o100644`) verified byte-identical across repeated builds (`diff -u` exit `0`) + `sha256sum -c` + extracted standalone boot | **PASS** |
| Fail-closed top-frame clickjacking guard | `src/main.ts` iframe detection + Playwright `<iframe src="/ghostenvelope/">` test asserting `"Embedded Frame Blocked"` | **PASS** |

---

## 2. Automated Unit, KAT, Differential & Seeded Fuzz Test Ledger

**Command:** `npm test` (`vitest run`)  
**Result:** **20/20 test files passed — 387/387 tests passed** (`0` skipped, `0` failed).

| Test Suite | Tests | Scope & Coverage |
| --- | ---: | --- |
| `tests/preflight.test.ts` | 74 | Preserved GE05-A bounded PNG preflight parser & hostile chunk bounds |
| `tests/decode.test.ts` | 66 | Preserved GE05-B bounded IDAT inflate & native zlib differential agreement |
| `tests/png-codec.test.ts` | 62 | Single-pass bounded RGBA8 decoder across all 15 PNG `(colorType, bitDepth)` × Adam7/non-interlaced, filters `0..4`, strict `tRNS`, metadata inspector, stripped RGB8/RGBA8 encoder |
| `tests/workers.test.ts` | 26 | All 9 `GhostEnvelopeWorkerClient` ops, single-job domain slots (`JOB_BUSY`), cross-realm `SharedArrayBuffer` rejection, KDF-scaled timeouts, abort/crash/overdue reply wiping, offline worker startup fallback |
| `tests/decode-worker.test.ts` | 24 | Preserved GE05-B worker lifecycle & cancellation |
| `tests/stego.test.ts` | 20 | Exact opaque-pixel capacity, 1/2-bit LSB, upward partial sparse ChaCha20 Fisher-Yates, 64 KiB streaming `top6Hash`, `alpha===0` symmetry, incremental progress, encrypt-first gate, mandatory local round-trip verify |
| `tests/ghostpay.test.ts` | 15 | `GhostPay@79389d42` `Invoice` v1/v2 (`bufferPolicy`), `gpr.json`, `#gpi=v1.` (`none`, `A256GCM`, `A256GCM-PW` locked zero-KDF + NFKC `scryptAsync` unlocked), `SignedReceipt` v1, low-s secp256k1, 4-state trust badges, S3-12 hygiene |
| `tests/crypto-vectors.test.ts` | 14 | RFC 9106 §5.3 Argon2id KAT, RFC 9180 A.2.1 HPKE X25519 bit-for-bit KAT, XChaCha20-Poly1305 & AES-256-GCM differential parity across Web Crypto / `@noble` / OpenSSL, Argon2id DoS bounds |
| `tests/fuzz.test.ts` | 12 | Preserved GE05-A structure-aware PNG preflight fuzzing |
| `tests/envelope.test.ts` | 9 | `GENV` v1 round-trips, 1–16 recipients + combined password/HPKE, Invisible-Salamander CMT-4 `keyCommit` defense, uniform `AUTHENTICATION_FAILED`, size-bucket padding, `GEAR` v1 archive, clean-room `independent-envelope-decoder.ts` parity |
| `tests/sanitize.test.ts` | 9 | Filename/MIME sanitization, NFC + Windows reserved names + path traversal + lone surrogate/BOM hygiene |
| `tests/keys.test.ts` | 8 | Strict BIP-350 Bech32m (`gepub1`/`gesec1`), 128-bit fingerprints, 256-word CSPRNG passphrases, 103-byte `GEKB` v1 (`.gekey`) backup |
| `tests/qr.test.ts` | 8 | Pure-TS ISO/IEC 18004 v1..v10 ECC-M Alphanumeric + Byte SVG QR encoder verified by independent Reed-Solomon decoder |
| `tests/help.test.ts` | 8 | Frozen 26-topic Help contract, exact anchor IDs, 4 local SVG diagrams, offline interactive demos, explicit security/anonymity limitation text |
| `tests/decode-bounds.test.ts` | 7 | Preserved GE05-B decompression bomb & tight memory ceiling enforcement |
| `tests/stress.test.ts` | 7 | Large 8 MiB valid IDAT bounded-time stress tests |
| `tests/envelope-fuzz.test.ts` | 5 | **6,000+ seeded runs** across `inspectEnvelope`, `openEnvelope`, `unpackArchive`, `importEncryptedKeyBackup` |
| `tests/ghostpay-fuzz.test.ts` | 5 | **3,000 seeded runs** across `inspectGhostPayArtifact`, depth-8 JSON, base64url, receipts |
| `tests/png-codec-fuzz.test.ts` | 4 | **2,500+ seeded runs** across `decodePngToRgba8`, `encodeRgba8ToPng`, `inspectPngMetadata` |
| `tests/stego-fuzz.test.ts` | 4 | **2,700 seeded runs** across pixel bit-flips, header mutations, arbitrary dimensions/alpha |

---

## 3. Independent Internal Audit Findings & Remediation Ledger

### A. Phase 1 Dual Specification & Cryptographic Design Review (PR #4, merged `07fd9df`)
- **Reviewers:** Crypto & Stego Security Reviewer (`5fbc8898`) and Spec Consistency & Architecture Reviewer (`8dbc841d`).
- **Findings:** 10 Blockers, 13 Highs, 13 Mediums, 8 Lows (including CMT-4 `keyCommit`, upward sparse ChaCha20 Fisher-Yates + `top6Hash`, pre-crypto framing pass, Argon2id `m*t <= 393216`, `APP_PNG_LIMITS` 48 MiB, Vite 7 CSP vs `modulePreload`/`assetsInlineLimit`, WCAG AA `5.13:1` accent contrast, frozen 26-topic Help table).
- **Disposition:** **100% reconciled and frozen prior to writing application code.**

### B. Wave A Independent Security & Bug Audit (`dbbfc4c6`, remediated at `e0089a9`)
- **Scope:** `src/shared/**`, `src/crypto/**`, `src/envelope/**`, `src/png/{codec,metadata}.ts`, `src/ghostpay/**`.
- **Findings:** **0 Critical, 0 High, 3 Medium, 5 Low.**
  - `M-1`: Added `ignoreBOM: true` to strict UTF-8 decoder in `src/shared/sanitize.ts`.
  - `M-2`: Replaced quadratic dot/space regex with linear two-pointer trimming and ran Windows reserved-name check after 200-byte truncation in `sanitizeFilename`.
  - `M-3`: Enforced `isOwnBytes` (`isUint8Array && !isSharedBuffer`), zero-copy views, and `try/catch` around Web Crypto `subtle.encrypt` in `src/crypto/aead.ts`.
  - `L-1`–`L-5`: Hardened GhostPay `A256GCM-PW` pre-NFKC length check, `scrypt` `maxmem: 134_234_112`, Web Crypto AES-GCM primary path, `wipeBytes` on intermediate/error paths, BigInt framing order, surrogate-pair preservation, `PLTE`-after-`tRNS` rejection, and receipt `version === 1` precedence.
- **Disposition:** **All 8/8 findings fixed with regression tests.**

### C. Phase 8 Independent Final Security & Bug Audit (`badcae9c`, remediated prior to PR merge)
- **Scope:** `src/stego/**`, `src/workers/**`, `src/main.ts`, `src/ui/**`, `vite.config.ts`, `index.html`, `scripts/**`, `dist-web/`, `dist-offline/`.
- **Findings:** **0 Critical, 4 High, 8 Medium, 5 Low.**
  - `H-1`: Added `AppSession.trackViewUnsubscribe` + `disposeViews()` on `Clear Session` across all 4 stateful views, eliminating detached DOM & zombie listener leaks.
  - `H-2`: Added `AppSession.releaseSecretBuffer` and updated all 4 views (including `create-view.ts` buffer tracking) to release replaced/wiped buffers immediately.
  - `H-3`: Split `create-view.ts` shared `stateGeneration` into independent `clearGeneration`, `payloadReadGen`, and `carrierGen` counters with guaranteed `finally` reset of `carrierInspecting`.
  - `H-4`: Isolated stale aborted async continuations across `open-view.ts`, `verify-view.ts`, and `ghostpay-view.ts` so superseded jobs never clobber active progress controllers, Cancel buttons, or busy flags.
  - `M-1`: Converted `computeLsbInvariantTop6Hash` to 64 KiB streaming via incremental `createSha256Hasher()` (zero 64 MiB temporary allocation).
  - `M-2`: Wiped temporary Blob copies immediately after `new Blob([copy])` and tracked download Blob URLs + timers in `AppSession` for immediate revocation on `Clear Session`.
  - `M-3`: Gated `"Download Decrypted File"` in `open-view.ts` for GhostPay payloads until `inspectGhostPay` finishes and added `invalid-signature` danger confirmation + `GHOSTPAY_TRUST_DISCLOSURE`.
  - `M-4`: Synced pinned-signer trust banners immediately on `input` edits in `ghostpay-view.ts`.
  - `M-5`: Added `wipeOpenedEnvelope` in `ghostpay-view.ts` to wipe `archiveEntries[*].bytes` on all early exits and non-GhostPay rejections.
  - `M-6`: Normalized `tar` (`--format=gnu --mode=u=rwX,go=rX`) and ZIP (`create_system=3`, `0o100644 << 16`) in `scripts/build-offline.mjs` for cross-OS/umask byte-reproducibility.
  - `M-7`: Changed `.gekey` backup export in `create-view.ts` to retain encrypted output in tracked state and offer an explicit synchronous `"Download <file>.gekey"` button after Argon2id completes.
  - `M-8`: Passed `{ maxPayloadBytes: HARD_MAX_PAYLOAD_BYTES }` to `openEnvelope` and `inspectEnvelope` in `src/workers/crypto-worker.ts` to align with the 128 MiB hard protocol limit.
  - `L-1`–`L-5`: Wired incremental stage `onProgress` into `embedEnvelopeInPng`/`extractEnvelopeFromPng`/`stego-worker.ts`, added `.catch()` on `.gekey` file reads, made `vite.config.ts` CSP slot injection fail closed, tightened `check-dist.mjs`/`check-boundaries.mjs`/`check-licenses.mjs`, added reply-buffer wiping in `client.ts`/`crypto-worker.ts`, normalized `alpha===0` RGB symmetrically in `extractEnvelopeFromPng`, switched `#create-generated-privkey` to DOM property assignment + focus restore, separated `"Structurally Verified (GENV v1)"` vs `"Verified Local Round-Trip"` labels, and reset hidden advanced options on Beginner mode toggle in `ghostpay-view.ts`.
- **Disposition:** **All 17/17 findings fixed and verified with regression tests and full E2E.**

---

## 4. Real-Browser E2E, Tor Safer, Offline & Accessibility Qualification

Executed locally against production `dist-web/` served at `/ghostenvelope/` (`scripts/e2e-app.mjs`) and configured in `.github/workflows/ci.yml` across **Chromium, Firefox, and WebKit** (`E2E_BROWSERS=all`) alongside GE05-B `test:browser`:

1. **Standard `.genv` Password Round-Trip & XSS Inertness:** Created password-encrypted note containing `<script>` and `<svg onload>`, confirmed `GENV` magic and zero plaintext leakage, verified on `Verify`, confirmed wrong password returns uniform `"Authentication failed"`, decrypted exact original text on `Open` with `window.__xss === undefined`.
2. **Tor Browser Safer + Full Offline Simulation:** `globalThis.WebAssembly = undefined`, `CanvasRenderingContext2D.getImageData` throwing, X25519 keypair generation + local SVG QR + HPKE encrypt + lossless PNG stego embed + mandatory local round-trip verification + `context.setOffline(true)` -> offline PNG extraction + offline HPKE decryption with **`0` HTTP server hits** and **`0` console/page errors**.
3. **GhostPay Create -> Open -> Pin -> Bit-Exact Export:** Validated signed `ghostpay-request.gpr.json` (`Base Sepolia`, `Valid Self-Signature`, inert `<script>` in line item), sealed into `.genv`, decrypted under out-of-band pinned secp256k1 signer key (`Signature Matches Your Pinned Signer Key`), and confirmed exported file is **bit-for-bit identical** to input bytes.
4. **Offline 26-Topic Help & Privacy Audit:** Network blocked, navigated via `?` context button with `location.hash === ""`, confirmed all 26 `section.help-section[id^="help-"]` topics and 4 local SVG diagrams, verified `About / Security`, ran `Clear Session`, verified `localStorage === 0`, `sessionStorage === 0`, `document.cookie === ""`, `IndexedDB === 0`, `ServiceWorker === 0`, empty URL query/hash, zero console password leakage.
5. **Responsive Mobile (375×812) & WCAG 2.2 AA Landmarks:** Verified `<header>`, `<nav aria-label>`, `<main id="main-content">`, `<footer>`, `.skip-link`, and `<= 2px` horizontal overflow across **all 6 views** (`create`, `open`, `verify`, `ghostpay`, `help`, `about`).
6. **Top-Frame Clickjacking Guard:** Confirmed `/iframe-test.html` embedding `/ghostenvelope/` displays `"Embedded Frame Blocked"`.
7. **Deterministic Offline Distribution:** Verified repeated builds yield identical `SHA256SUMS.txt`, `sha256sum -c SHA256SUMS.txt` exits `0`, and extracted `ghostenvelope-offline.tar.gz` boots cleanly standalone with zero page errors.
