# GhostEnvelope Test, Fuzz, Stress & Browser Verification Results Ledger

**Policy:** Every entry records exact branch/commit, exact command executed, exact pass/fail counts, seeds, telemetry, and explicitly unverified environment gaps.

---

## 1. Historical v1 Production Baseline (`main` @ `bbb1768`)
- **Command:** `npm test -- --reporter=dot` -> `20/20` test files, `387/387` tests passed (`14,200+` seeded fuzz runs).
- **CI Run (`48249843718`):** `test-and-audit` PASS + `browser-qualification` (Chromium, Firefox, WebKit) PASS.
- **GitHub Pages Deploy (`48252805106`):** Live CSP and `offline/SHA256SUMS.txt` verified at `https://djshellshoxxx.github.io/ghostenvelope/`.

---

## 2. v2 (`GE-EDE`) Milestone Verification History

| Milestone | Branch / PR | Base -> Head | Verification Result |
| --- | --- | --- | --- |
| **Phase 0 (Design Gate)** | `spec/ge-v2-ede` (PR #7 -> `1fee524`) | `bbb1768` -> `a9e715f` | Independent spec review (`516ec46d`: 16/16 resolved); both CI jobs green |
| **Wave 1 (Phases 1–3 Core)** | `feat/ge-v2-core` (PR #8 -> `9ce6644`) | `a9e715f` -> `8af1e3a` | `GENV` v2 deniable + `src/policy/` + `src/policy-store/` + `src/metadata/` + 35 profiles; both CI jobs green |
| **Wave 2 (Phases 4–6 Carriers & Workers)** | `feat/ge-v2-carriers` (PR #9 -> `d847c77`) | `8af1e3a` -> `a374140` | Pure-TS ImageOps, PNG/BMP/JPEG carriers, 9 future carrier interfaces, v2 worker RPC; both CI jobs green |
| **Wave 3 (Phases 7–8 UI & Standalone Extractor)** | `feat/ge-v2-ui-extract` | `a374140` -> `a595cd7` | Standalone `extract.html` + `src/extract-main.ts`, isolated `policy-store` chunk, full WCAG 2.2 AA v2 UI + 26-topic Help |
| **Wave 4 (Phases 9–17 Qualification, Audits & Remediations)** | `feat/ge-v2-ui-extract` (PR #10) | `a595cd7` -> Wave 4 head | **ALL LOCAL RELEASE GATES PASSED** (`570/570` tests, `70,100` fuzz runs, `7/7` stress, 3-browser + Tor + I2P E2E, Red-Team `14/14` + Security/Bug `14/14` + Blue-Team Final Sign-Off **PASS**) |

---

## 3. Final Local Release Gate Output (Wave 4 — Post-Blue-Team Sign-Off `054599c0`)

**Command Executed:**
```bash
npm run typecheck && npm run lint && npm run check:boundaries && npm run check:licenses \
  && npm run build && npm run build:offline && npm run check:dist \
  && (cd dist-offline && sha256sum -c SHA256SUMS.txt) \
  && cp dist-offline/SHA256SUMS.txt /tmp/ge-final-1.txt && node scripts/build-offline.mjs \
  && diff -u /tmp/ge-final-1.txt dist-offline/SHA256SUMS.txt \
  && npm audit --audit-level=moderate && npm test -- --reporter=dot \
  && E2E_BROWSERS=all npm run test:e2e
```

### 3.1 Build, Static Analysis, Supply-Chain & Reproducibility Gates
- **`npm run typecheck` (`tsc --noEmit`):** PASS (0 errors)
- **`npm run lint` (`eslint src tests scripts`):** PASS (0 errors, 0 warnings)
- **`npm run check:boundaries`:** PASS (`88` source files checked; zero storage leaks outside `src/policy-store/`, zero DOM/network APIs in pure/worker layers, zero unapproved packages)
- **`npm run check:licenses`:** PASS (`4` production runtime packages verified MIT/Zlib & documented in `THIRD_PARTY_LICENSES.txt`: `@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3`)
- **`npm audit --audit-level=moderate`:** PASS (`found 0 vulnerabilities`)
- **`npm run build:offline` & `npm run check:dist`:** PASS (`17` artifacts checked, `2` HTML entrypoints [`index.html`, `extract.html`] CSP-verified, `1` isolated `assets/policy-store-*.js` chunk, zero remote runtime assets)
- **Deterministic Offline Bundle Reproducibility (`diff -u`):** PASS (`0` diff across consecutive builds; `sha256sum -c SHA256SUMS.txt` 4/4 `OK`):
  - `f9960189abcc495ae0ef2d17a426d3ba4427d7f112cfb39dd49f7e9f68e50f6d  ghostenvelope-offline.tar.gz`
  - `765556ebbc44706c929fc5c9e84b8b65f1364f2e86b9fb04ce9f729469678248  ghostenvelope-offline.zip`
  - `d4810e63dafea1479f126f76e0ebfbfb37fe80fc6a972ff48616877aad21413a  OFFLINE_README.txt`
  - `f513f0d52840c4f900ee6a2db9c7ba559ae013506d14f0604b9b144f827221bc  THIRD_PARTY_LICENSES.txt`

### 3.2 Unit, Integration, Property & 13-Surface Fuzz Suite (`npm test`)
- **Result:** **`34/34` test files passed, `570/570` tests passed** (`117.37s`).
- **Fuzz Campaign Inventory (`70,100` total `fast-check` runs across 11 fuzz files covering all 13 Phase 11 target surfaces, 0 crashes, 0 hangs, 0 auth bypasses):**

| Fuzz Harness File | Target Surface(s) | Deterministic Seeds | Runs | Result |
| --- | --- | --- | ---: | --- |
| `tests/fuzz.test.ts` | PNG Preflight Parser & Chunk Framing | `-1885881829` + property generators | `33,000` | **PASS** |
| `tests/png-codec-fuzz.test.ts` | PNG IDAT Inflate / Scanline / Filter Codec | `20261209`–`20261212` | `2,500` | **PASS** |
| `tests/stego-fuzz.test.ts` | PNG `GES1` Steganography Framing & Extraction | `20261221`–`20261224` | `2,700` | **PASS** |
| `tests/envelope-fuzz.test.ts` | `GENV` v1 Wire Decoder & Encrypted Payload | `FUZZ_SEED`..`+4` | `6,000` | **PASS** |
| `tests/ghostpay-fuzz.test.ts` | GhostPay Invoice / Receipt / Signature Parser | `20261209`–`20261216` | `3,000` | **PASS** |
| `tests/deniable-fuzz.test.ts` | `GENV` v2 Dual-Compartment Deniable Envelope & Payload | `FUZZ_SEED`..`+3` | `4,200` | **PASS** |
| `tests/policy-and-input-fuzz.test.ts` | Expiration Policy, Password UTF-8, KDF Bounds, Filenames, Worker RPC | `FUZZ_SEED`..`+4` | `5,000` | **PASS** |
| `tests/metadata-fuzz.test.ts` | EXIF TIFF, PNG Ancillary Metadata, Profile Registry & Inspector | `20262001`–`20262005` | `3,000` | **PASS** |
| `tests/bmp-fuzz.test.ts` | BMP Parser (`1/4/8/16/24/32`-bit, `BI_BITFIELDS`) & `GES1` | `20260401`–`20260404` | `3,100` | **PASS** |
| `tests/jpeg-fuzz.test.ts` | JPEG Parser (`SOF0`/`SOF1`/`SOF2`, DHT/Kraft) & `GEJ1` DCT Stego | `20260101`–`20260107` | `3,600` | **PASS** |
| `tests/carriers-fuzz.test.ts` | Unified Carrier Auto-Detection, ImageOps & Import/Export Boundaries | `20260901`–`20260904` | `4,000` | **PASS** |
| **Total** | **All 13 Phase 11 Fuzz Target Surfaces** | **Seeded + Reproducible** | **`70,100`** | **100% PASS** |

### 3.3 Phase 12 Stress & Resource Budget Telemetry (`tests/stress-v2.test.ts`, 7/7 PASS)

| # | Stress Scenario | Budget | Measured Result | Status |
| --- | --- | --- | --- | --- |
| 1 | 50 consecutive `GENV` v2 encrypt + extract cycles (`PNG=17, BMP=17, JPEG=16`) | `0` errors, `< 64 MiB` net heap retention | `elapsed=25,025.4 ms`, `errors=0`, `netHeapDelta=1.23 MiB`, `peakHeapDelta=4.77 MiB`, `rss=138.08 MiB` | **PASS** |
| 2a | 4K (`3840×2160`, `8.29 Mpx`) PNG embed + extract round-trip | `< 256 MiB` peak heap delta, `< 15 s` | `outBytes=0.12 MiB`, `elapsed=2,248.3 ms`, `peakHeapDelta=0.46 MiB`, `peakHeapPlusABDelta=71.32 MiB` | **PASS** |
| 2b | 4K (`3840×2160`, `8.29 Mpx`) BMP embed + extract round-trip | `< 256 MiB` peak heap delta, `< 15 s` | `outBytes=23.73 MiB`, `elapsed=535.3 ms`, `peakHeapDelta=0.00 MiB`, `peakHeapPlusABDelta=98.99 MiB` | **PASS** |
| 2c | High-Res (`2048×1536`, `3.15 Mpx`) JPEG embed + extract round-trip | `< 256 MiB` peak heap delta, `< 15 s` | `outBytes=2.47 MiB`, `elapsed=1,968.2 ms`, `peakHeapDelta=0.15 MiB`, `peakHeapPlusABDelta=12.08 MiB` | **PASS** |
| 3 | 20 oversized DoS inputs (`49 MiB` PNG, `66 MiB` BMP, `25 MiB` JPEG, `133 MiB` v1 / `69 MiB` v2 `.genv`, `m=131072/t=6` KDF bomb) | `< 50 ms`, `RESOURCE_LIMIT`, `< 8 MiB` heap | All 20 rejected in `0.06–2.06 ms` with `RESOURCE_LIMIT`, `0.00–0.01 MiB` heap delta | **PASS** |
| 4 | 20 consecutive wrong passwords on single-use device-bound `GENV` v2 + valid open + expired retry | Non-destructive, exact 1 open | `wrong20Elapsed=4,848.7 ms`, DWK intact across 20 wrong tries, opens once, 2nd fails closed | **PASS** |
| 5 | 15 rapid cancel & restart cycles on `GhostEnvelopeWorkerClient` | `0` unhandled rejections, `0` stale callbacks | `elapsed=47.0 ms`, `unhandledRejections=0`, `staleCallbacks=0`, clean idle recovery | **PASS** |
| 6 | Synthetic mid-job worker `onerror` crashes on both crypto and stego domains | Clean respawn & recovery | `cryptoSpawns=2`, `stegoSpawns=2`, clean recovery | **PASS** |
| 7 | `QuotaExceededError` fail-closed + `removeItem` DWK destruction fallback | Fail-closed + DWKs destroyed | `removedKeys=2`, fail-closed `STORAGE_UNAVAILABLE` | **PASS** |

### 3.4 Phases 13–15 Multi-Browser, Cross-Browser, Tor & I2P HTTP E2E (`E2E_BROWSERS=all npm run test:e2e`)
- **Verified Linux Playwright Engines:**
  - **Chromium `159.0.8154.6`:** 11/11 E2E scenarios PASSED (0 external requests, 0 console/page errors).
  - **Firefox `159.0`:** 12/12 E2E scenarios PASSED (including Chromium -> Firefox PNG/BMP/JPEG cross-browser interop).
  - **WebKit `27.2` (Linux WPE/GTK — NOT real Safari):** 12/12 E2E scenarios PASSED (including Chromium -> WebKit PNG/BMP/JPEG cross-browser interop).
  - **Deterministic Offline Archive Boot:** `sha256sum -c` 4/4 OK + extracted standalone `index.html` & `extract.html` boot PASSED.
- **Unverified Environment Gaps:** Real Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P router/eepsite proxy remain honestly recorded as `UNVERIFIED (Environment Unavailable)` in [`docs/COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md).
