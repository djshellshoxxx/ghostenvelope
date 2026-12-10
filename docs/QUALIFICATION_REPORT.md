# GhostEnvelope v2 Qualification & Security Evidence Report

**Application Version:** `2.0.0-alpha.1`  
**Branch / Target:** `feat/ge-v2-final-hardening-audit` -> `main` (following PR #10 `2708f27` and commits `4619c01`, `3b1304f`, `e52e564`)  
**Target Deployment:** GitHub Pages (`https://djshellshoxxx.github.io/ghostenvelope/`) + deterministic offline archive (`offline/ghostenvelope-offline.{tar.gz,zip}` + `offline/SHA256SUMS.txt` + inner `MANIFEST.sha256`)

> [!IMPORTANT]
> **Independent External Professional Security Audit Status (Release Blocker for High-Stakes Production Use):**  
> All cryptographic, protocol, steganographic, expiration-policy, metadata, worker, GhostPay, standalone extractor, and UI code in GhostEnvelope `2.0.0-alpha.1` passed internal AI-assisted security/bug/red-team/blue-team audits, RFC known-answer test vectors, clean-room differential verification, seeded fuzz campaigns (`78,500` runs across `12` fuzz test files; `82,000` seeded runs repo-wide), `16 Mpx` stress budgets (`8/8` stress tests), AST module boundary enforcement (`89` files), SHA-384 Subresource Integrity verification, and multi-browser Playwright qualification. **GhostEnvelope has NOT undergone an independent external professional cryptographic security audit by a third-party human security firm.** Until an external professional audit is completed and published, treat this release as an **independently un-audited pre-release (`2.0.0-alpha.1`)** and do not rely on it for high-stakes or life-safety secrets.
>
> Steganography **never** guarantees undetectability against statistical steganalysis, offline expiration policies remain bounded to the local browser profile (`src/policy-store/`), and no browser application can defend against a compromised operating system, malicious browser extensions, hardware keyloggers, or compromised hosting unless verified offline via pinned checksums.

---

## 1. Architecture & Supply-Chain Invariants Verified

| Invariant | Verification Mechanism | Status |
| --- | --- | --- |
| 100% client-side, zero backend, zero uploads, zero telemetry | TypeScript AST gate [`scripts/check-boundaries.mjs`](../scripts/check-boundaries.mjs) (`89` source files) + `eslint` `no-restricted-globals` + [`scripts/check-dist.mjs`](../scripts/check-dist.mjs) (`17` dist-web artifacts) + Playwright external-request trap | **PASS** |
| Zero persistent storage default & strictly isolated opt-in policy store | Standard portable modes execute zero storage writes; `localStorage` and `StorageEvent` restricted exclusively to `src/policy-store/` (`assets/policy-store-*.js` manualChunk) verified via AST boundary check + `check:dist`; `sessionStorage`, `IndexedDB`, `document.cookie`, Service Workers, and `navigator.locks` remain forbidden everywhere | **PASS** |
| Strict production CSP + mandatory SHA-384 Subresource Integrity (SRI) | Fail-closed Vite build plugin ([`vite.config.ts`](../vite.config.ts)) + [`scripts/check-dist.mjs`](../scripts/check-dist.mjs) verifying `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'`, zero `'unsafe-inline'`/`'unsafe-eval'`/`*`, zero `.map` sourcemaps, and valid `integrity="sha384-..."` + `crossorigin="anonymous"` on all `<script>`, `<link rel="stylesheet">`, and worker `<link rel="modulepreload">` tags in `index.html` and `extract.html` + Playwright `securitypolicyviolation` listeners | **PASS** |
| Transitive standalone extractor isolation (`extract.html`) | AST BFS reachability check confirming [`src/extract-main.ts`](../src/extract-main.ts) has zero transitive imports from `{create,help,about,verify,ghostpay}-view.ts` | **PASS** |
| Exact-pinned supply chain, permissive licenses & SHA-pinned CI | `.nvmrc` (`22`), `npm ci --ignore-scripts`, exact-pinned `4` runtime packages (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3`) & `8` exact-pinned `devDependencies` verified via [`scripts/check-licenses.mjs`](../scripts/check-licenses.mjs) (`THIRD_PARTY_LICENSES.txt` + lockfile `integrity` digests), and all GitHub Actions pinned to verified 40-char commit SHAs in `ci.yml`, `pages.yml`, and `release.yml` | **PASS** |
| Pure-JS Tor Browser Safer & HTTP-only `.i2p` compatibility | `check:dist` forbids `getImageData`/`navigator.locks`/`randomUUID`; pure-JS `@noble/ciphers` AES-256-GCM fallback (`isSecureContext === false`, timing caveat disclosed); worker-realm Playwright Tor Safer shims (`WebAssembly = undefined`, `getImageData` throwing) & non-secure HTTP subpath `/i2p-subpath/ghostenvelope/` E2E (`0` HTTP errors, `0` external requests) | **PASS** (Simulated — real binaries marked `UNVERIFIED`) |
| Fail-closed top-frame clickjacking guard & bfcache session wipe | `src/main.ts` & `src/extract-main.ts` iframe detection (`Embedded Frame Blocked`) + `pagehide`/`pageshow` persisted bfcache session wipe + reverse-proxy HTTP header guidance in [`SECURITY.md`](../SECURITY.md) | **PASS** |
| Pure-Node deterministic offline distribution & inner `MANIFEST.sha256` | Pure-Node POSIX ustar `.tar.gz` & `.zip` builder ([`scripts/build-offline.mjs`](../scripts/build-offline.mjs), `mtime=0`, `uid=0`, `gid=0`) emitting 14-file `ghostenvelope-offline/MANIFEST.sha256`; verified byte-identical across 2 builds (`diff -u` exit `0`), `sha256sum -c SHA256SUMS.txt`, extracted `.tar.gz`/`.zip` `sha256sum -c MANIFEST.sha256`, and offline standalone boot | **PASS** |

---

## 2. Automated Unit, KAT, Differential, Fuzz & Stress Ledger

- **Command:** `npm test` (`vitest run`)
- **Verified Suite Result:** **`36/36` test files passed — `584/584` tests passed** (`0` skipped, `0` failed; detailed breakdown in [`TEST_RESULTS.md`](TEST_RESULTS.md)).
- **Core Coverage Highlights:**
  - **Cryptographic Standards & KATs:** RFC 9106 §5.3 `Argon2id` KAT, RFC 9180 A.2.1 `HPKE` X25519 bit-for-bit KAT, `XChaCha20-Poly1305` (`0x01`) & `AES-256-GCM` (`0x02`) differential parity across Web Crypto, `@noble/ciphers`, and OpenSSL, CMT-4 `keyCommit` anti-Salamander binding, constant-count HPKE scan, and `Argon2id` `m * t <= 393216` DoS ceiling.
  - **Wire Compatibility (`GENV` v1 & v2, `GEAR` v1, `GEKB` v1):** Dual-compartment deniable envelopes verified against independent clean-room decoders (`tests/independent-envelope-decoder.ts`, `tests/independent-v2-decoder.ts`).
  - **Offline Expiration & Multi-Tab CAS (`src/policy/` + `src/policy-store/`):** All 8 expiration modes, monotonic high-watermark clock guard, 2-tab & 3-tab lease-settle CAS hardening (`BT-01`/`BT-01-R1`/`BT-01-R2`), corrupted-`__hwm` purge recovery, `QuotaExceededError` fail-closed DWK purge, and a `500`-trial seeded async-IPC CAS concurrency fuzzer.
  - **Carriers, ImageOps & 35 Metadata Profiles:** Bounded PNG (`GES1`), BMP (`1/4/8/16/24/32`-bit `BI_RGB`/`BI_BITFIELDS`, `GES1`), JPEG (`SOF0`/`SOF1`/`SOF2` + streaming MCU transcode + `GEJ1` Y-AC DCT magnitude-LSB), duplicate `SOF2` component rejection, multi-`0xFF` padding, `TrailingAfterEOI` & `APP2/11/12/13` flags, 35-profile registry, EXIF/PNG metadata scrubber, and value/key anti-fabrication (`src/metadata/key-guard.ts`).
  - **Phases 1–4 Regression Suites (`tests/audit-regressions.test.ts`):** `6` dedicated regression suites locking codec, GhostPay JSON/container bounds, Help demo bounds, metadata guard, worker lifecycle, and permutation fixes.
  - **Seeded Fuzz Campaigns:** **`78,500` seeded `fast-check` runs across `12` dedicated fuzz files (`82,000` total seeded runs repo-wide including `decode.test.ts` and `sanitize.test.ts`)** covering all parser, wire, stego, policy, metadata, carrier, and worker IPC surfaces (`0` crashes, `0` hangs, `0` auth bypasses).
  - **Stress & Resource Ceilings (`tests/stress.test.ts` & `tests/stress-v2.test.ts`):** **`8/8` stress tests passing**, including `50` consecutive `GENV` v2 round-trips (`0` errors, `-7.37 MiB` net heap delta), `4K` PNG/BMP & `2048×1536` JPEG, `16 Mpx (4000×4000)` PNG+BMP+JPEG+KeyedPerm (`14,329.2 ms`, `236.79 MiB` `peakHeapPlusABDelta`), `20` oversized DoS rejections (`<= 0.74 ms`, `RESOURCE_LIMIT`), worker crash respawns, and `QuotaExceededError` DWK destruction.

---

## 3. Audit Consolidation Ledger

| Audit Stage | Scope | Outcome | Where Documented |
| --- | --- | --- | --- |
| **v1 Wave A & Phase 8** | Core v1 crypto/envelope/PNG + UI/workers (`e0089a9`, `bbb1768`) | `25/25` findings closed | [`SECURITY_FINDINGS.md`](SECURITY_FINDINGS.md) |
| **v2 Phase 0 Spec Gate** | Spec consistency & threat model (`516ec46d`, PR #7 -> `1fee524`) | `16/16` findings resolved | [`SECURITY_FINDINGS.md`](SECURITY_FINDINGS.md) |
| **v2 Phases 9–10 Audit** | Implementation security & bug audit (`d0792e7d`, PR #10) | `14/14` findings closed (`SEC-01..06`, `BUG-01..08`) | [`SECURITY_FINDINGS.md`](SECURITY_FINDINGS.md) |
| **v2 Phase 16 Red-Team** | 7 adversarial surfaces + Surface 12 extension (`92aa7822`, `e52e564`) | `14/14` findings closed (`RT-01..14`) + addendum | [`RED_TEAM_REPORT.md`](RED_TEAM_REPORT.md) |
| **v2 Phase 17 Blue-Team** | Defensive verification loop (`5d25b36e`, `3c3a221a`, `054599c0`) + Phases 1–6 controls | **PASS** (`BT-01`/`R1`/`R2`, `BT-03`, `BT-04` closed) + addendum | [`BLUE_TEAM_REPORT.md`](BLUE_TEAM_REPORT.md) |
| **Final Hardening Wave (Phases 1–6)** | `4619c01` (code), `3b1304f` (supply-chain/AST/SRI/offline/CI SHAs), `e52e564` (fuzz/stress/3-browser E2E) | All checks & regression tests **PASS** | [`SECURITY_FINDINGS.md`](SECURITY_FINDINGS.md) |

---

## 4. Multi-Browser Worker, E2E, CSP, SRI, WCAG & Offline Qualification

Executed via `npm run test:browser` (`12` PNG worker checks × 3 engines) and `E2E_BROWSERS=all npm run test:e2e` against built `dist-web/` across **Linux Playwright Chromium `159.0.8154.6`, Firefox `159.0`, and WebKit `27.2`** (explicitly NOT macOS/iOS Safari):

1. **Zero CSP Violations & Mandatory SRI Enforcement:** Attached live `securitypolicyviolation` listeners on every page/frame (`0` violations) and verified `integrity="sha384-..."` + `crossorigin="anonymous"` across `index.html` and `extract.html` scripts, stylesheets, and worker modulepreloads.
2. **Confidential, Deniable & Cross-Browser Flows:** End-to-end `GENV` v1/v2 round-trips, dual-compartment decryption, XSS inertness (`window.__xss === undefined`), single-use + 2-tab CAS race + cross-tab revocation + session-only reload/bfcache wipe, and Chromium -> Firefox/WebKit PNG/BMP/JPEG interop via `extract.html`.
3. **Worker-Realm Tor Safer & HTTP-Only `.i2p` Shims:** Validated Tor Safer (`WebAssembly = undefined`, `getImageData` blocked across both window & worker scopes) and Safest (`<noscript>`), plus non-secure `/i2p-subpath/ghostenvelope/` (`crypto.subtle`, `clipboard`, `locks`, `caches`, `randomUUID` removed).
4. **GhostPay, Help & WCAG 2.2 AA:** Validated signed GhostPay `.gpr.json`, pinned signer bit-exact export, rejection of tampered `.gpr.json`, offline 26-topic Help, modal keyboard focus trapping (`Tab`, `Escape`, `Clear Session`), dropzone keyboard/a11y attributes, theme toggle `aria-pressed`, `<= 2px` mobile overflow across all `6` views, and iframe clickjacking block (`index.html` & `extract.html`).
5. **Dual Deterministic Offline Boot:** Verified `sha256sum -c SHA256SUMS.txt`, extracted both `ghostenvelope-offline.tar.gz` and `ghostenvelope-offline.zip`, checked `sha256sum -c MANIFEST.sha256` (`14/14` files), and booted extracted standalone `index.html` & `extract.html` cleanly with zero errors.
6. **Honest Environment Gaps:** Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P routers remain explicitly marked `UNVERIFIED (Environment Unavailable)` in [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md).
