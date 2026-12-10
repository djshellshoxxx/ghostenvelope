# GhostEnvelope Test, Fuzz, Stress & Browser Verification Results Ledger

**Policy:** Every entry records exact branch/commit, exact command executed, exact pass/fail counts, seeds, telemetry, and explicitly unverified environment gaps. GhostEnvelope has **NOT** yet undergone an independent external third-party human cryptographic firm audit.

---

## 1. Historical v1 & Wave 1–4 Baseline (`main` @ `bbb1768` .. `2708f27`)

| Milestone | Branch / PR | Base -> Head | Verification Result |
| --- | --- | --- | --- |
| **v1 Release** | `main` (PRs #1–#6) | -> `bbb1768` | `20/20` files, `387/387` tests (`14,200+` fuzz runs); CI `48249843718` PASS; Pages `48252805106` live |
| **Phase 0 (Design Gate)** | `spec/ge-v2-ede` (PR #7 -> `1fee524`) | `bbb1768` -> `a9e715f` | Independent spec review (`516ec46d`: 16/16 resolved); CI green |
| **Wave 1 (Phases 1–3 Core)** | `feat/ge-v2-core` (PR #8 -> `9ce6644`) | `a9e715f` -> `8af1e3a` | `GENV` v2 deniable + `src/policy/` + `src/policy-store/` + `src/metadata/` + 35 profiles; CI green |
| **Wave 2 (Phases 4–6 Carriers & Workers)** | `feat/ge-v2-carriers` (PR #9 -> `d847c77`) | `8af1e3a` -> `a374140` | Pure-TS ImageOps, PNG/BMP/JPEG carriers, 9 future carrier interfaces, v2 worker RPC; CI green |
| **Waves 3–4 (Phases 7–17 UI, Extractor, Qualification & Audits)** | `feat/ge-v2-ui-extract` (PR #10 -> `2708f27`) | `d847c77` -> `976973d` | `34/34` files, `570/570` tests, `70,100` fuzz runs, `7/7` stress, 3-browser + Tor + I2P E2E, Red-Team `14/14` + Security/Bug `14/14` + Blue-Team **PASS** (`054599c0`) |

---

## 2. Final Hardening Release Gate (`2.0.0-alpha.1` — Branch `feat/ge-v2-final-hardening-audit`)

**Commits Verified:** `4619c01` (Phases 1–4 hardening) + `3b1304f` (Phase 5 supply chain/AST/SRI/offline/CI) + `e52e564` (Phase 6 fuzz/stress/regression/3-browser E2E) + Phase 7 docs sync.

**Command Executed:**
```bash
npm run typecheck && npm run lint && npm run check:boundaries && npm run check:licenses \
  && npm test -- --reporter=dot && npm run build && npm run build:offline && npm run check:dist \
  && (cd dist-offline && sha256sum -c SHA256SUMS.txt) \
  && cp dist-offline/SHA256SUMS.txt /tmp/ge-final-1.txt && npm run build:offline \
  && diff -u /tmp/ge-final-1.txt dist-offline/SHA256SUMS.txt && rm -f /tmp/ge-final-1.txt \
  && rm -rf /tmp/ge-ver-tar /tmp/ge-ver-zip && mkdir -p /tmp/ge-ver-tar /tmp/ge-ver-zip \
  && tar -xzf dist-offline/ghostenvelope-offline.tar.gz -C /tmp/ge-ver-tar \
  && (cd /tmp/ge-ver-tar/ghostenvelope-offline && sha256sum -c MANIFEST.sha256) \
  && python3 -m zipfile -e dist-offline/ghostenvelope-offline.zip /tmp/ge-ver-zip \
  && (cd /tmp/ge-ver-zip/ghostenvelope-offline && sha256sum -c MANIFEST.sha256) \
  && rm -rf /tmp/ge-ver-tar /tmp/ge-ver-zip \
  && npm run test:browser && E2E_BROWSERS=all npm run test:e2e
```

### 2.1 Build, Static Analysis, Supply-Chain & Reproducibility Gates
- **`npm run typecheck` (`tsc --noEmit`):** PASS (0 errors)
- **`npm run lint` (`eslint src tests scripts vite.config.ts`):** PASS (0 errors, 0 warnings; enforces `no-restricted-globals` banning `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `BroadcastChannel`, `SharedWorker`, `indexedDB`, `sessionStorage` across `src/**/*.ts`)
- **`npm run check:boundaries`:** PASS (`89` source files checked via TypeScript Compiler AST; zero storage leaks outside `src/policy-store/`, zero DOM/network APIs in pure/worker layers, transitive BFS isolation of `src/extract-main.ts` from Create/Help/About/Verify/GhostPay views verified)
- **`npm run check:licenses`:** PASS (`4` exact-pinned production runtime packages verified permissive & documented in `THIRD_PARTY_LICENSES.txt`: `@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3`; all `8` devDependencies exact-pinned in `package.json`/`package-lock.json` under `.nvmrc` Node `22`; lockfile integrity digests verified)
- **`npm run build:offline` & `npm run check:dist`:** PASS (`17` artifacts checked, `2` HTML entrypoints [`index.html`, `extract.html`] CSP + SHA-384 SRI verified across `<script>`, stylesheets, and both worker `<link rel="modulepreload">` tags with `crossorigin="anonymous"`, `1` isolated `assets/policy-store-*.js` chunk, `0` `.map` sourcemaps, `0` remote runtime assets)
- **GitHub Actions Workflow Pinning & Audit Gate:** `.github/workflows/{ci,pages,release}.yml` pin all actions to verified 40-char commit SHAs; `ci.yml` executes `npm ci --ignore-scripts`, `npm audit --audit-level=high`, 2-pass offline determinism, extracted `MANIFEST.sha256`, and 3-browser Playwright qualification.
- **Deterministic Offline Bundle Reproducibility (Pure-Node Packager, `diff -u`):** PASS (`0` diff across consecutive builds; `sha256sum -c SHA256SUMS.txt` 4/4 `OK`; extracted `.tar.gz` and `.zip` `sha256sum -c MANIFEST.sha256` 14/14 `OK`):
  - `5fb4fd303705c46d9df87621ea96c0e3496a7b5b27523fafac41ed8597626836  ghostenvelope-offline.tar.gz`
  - `836d471f5a56db5b153a23ec17d1eab8fd01f19338e5f8d103f0daf115aee317  ghostenvelope-offline.zip`
  - `bbf2c9127c5e4d0e4a932b101b8ebc9458dae59adba3f5ff2a8e7e7b57249862  OFFLINE_README.txt`
  - `f513f0d52840c4f900ee6a2db9c7ba559ae013506d14f0604b9b144f827221bc  THIRD_PARTY_LICENSES.txt`

### 2.2 Unit, Regression, Property & Seeded Fuzz Suite (`npm test`)
- **Result:** **`36/36` test files passed, `584/584` tests passed** (`138.81s` observed in Phase 6 `task-1417`, re-verified after doc edits). Includes `6` regression suites in `tests/audit-regressions.test.ts`.
- **Seeded Fuzz Campaign Inventory (`78,500` runs across `12` dedicated fuzz test files; `82,000` seeded `fast-check` runs repo-wide including `tests/decode.test.ts` [`2,500`] and `tests/sanitize.test.ts` [`1,000`, seed `20260001`]; `0` crashes, `0` hangs, `0` auth bypasses):**

| Fuzz Harness File | Target Surface(s) | Deterministic Seeds | Runs | Result |
| --- | --- | --- | ---: | --- |
| `tests/fuzz.test.ts` | PNG Preflight Parser & Chunk Framing | `-1885881829`, `20261001`–`20261010` | `33,000` | **PASS** |
| `tests/png-codec-fuzz.test.ts` | PNG IDAT Inflate / Scanline / Filter Codec | `20261209`–`20261212` | `2,500` | **PASS** |
| `tests/stego-fuzz.test.ts` | PNG `GES1` Steganography Framing & Extraction | `20261221`–`20261224` | `2,700` | **PASS** |
| `tests/envelope-fuzz.test.ts` | `GENV` v1 Wire Decoder & Encrypted Payload | `FUZZ_SEED`..`+4` | `6,000` | **PASS** |
| `tests/ghostpay-fuzz.test.ts` | GhostPay Invoice / Receipt / Signature Parser | `20261209`–`20261216` | `3,000` | **PASS** |
| `tests/deniable-fuzz.test.ts` | `GENV` v2 Dual-Compartment Deniable Envelope & Payload | `FUZZ_SEED`..`+3` | `4,200` | **PASS** |
| `tests/policy-and-input-fuzz.test.ts` | Expiration Policy, Password UTF-8, KDF Bounds, Filenames + `500`-Trial Async-IPC CAS Concurrency Fuzzer | `FUZZ_SEED`..`+5` | `5,500` | **PASS** |
| `tests/metadata-fuzz.test.ts` | EXIF TIFF, PNG Ancillary Metadata, Profile Registry, Inspector & `key-guard` | `20262001`–`20262007` | `4,600` | **PASS** |
| `tests/bmp-fuzz.test.ts` | BMP Parser (`1/4/8/16/24/32`-bit, `BI_BITFIELDS`) & `GES1` | `20260401`–`20260404` | `3,100` | **PASS** |
| `tests/jpeg-fuzz.test.ts` | JPEG Parser (`SOF0`/`SOF1`/`SOF2`, DHT/Kraft, multi-`0xFF`, dup `SOF2`) & `GEJ1` DCT Stego | `20260101`–`20260108` | `8,200` | **PASS** |
| `tests/carriers-fuzz.test.ts` | Unified Carrier Auto-Detection, ImageOps & Import/Export Boundaries | `20260901`–`20260904` | `4,000` | **PASS** |
| `tests/workers-fuzz.test.ts` | Worker Protocol Validation, Untrusted Replies, Cancel & Offline Fallback Bounds | `20261201`–`20261203` | `1,700` | **PASS** |
| **Fuzz File Subtotal** | **`12` Dedicated Fuzz Files** | **Seeded + Reproducible** | **`78,500`** | **100% PASS** |
| **Repo-Wide Total** | **+ `decode.test.ts` (`2,500`) + `sanitize.test.ts` (`1,000`, seed `20260001`)** | **Seeded + Reproducible** | **`82,000`** | **100% PASS** |

### 2.3 Stress & Resource Budget Telemetry (`tests/stress-v2.test.ts`, `8/8` PASS)

| # | Stress Scenario | Measured Result (`task-1417`) | Status |
| --- | --- | --- | --- |
| 1 | 50 consecutive `GENV` v2 encrypt + extract cycles (`PNG=17, BMP=17, JPEG=16`) | `elapsed=23,615.4 ms`, `errors=0`, `heapStart=29.84 MiB`, `heapEnd=22.47 MiB`, `netHeapDelta=-7.37 MiB`, `peakHeapDelta=0.00 MiB`, `netHeapPlusABDelta=13.14 MiB`, `peakHeapPlusABDelta=13.14 MiB`, `rss=165.34 MiB` | **PASS** |
| 2a | 4K (`3840×2160`, `8.29 Mpx`) PNG embed + extract round-trip | `elapsed=2,198.7 ms`, `peakHeapPlusABDelta=72.06 MiB` | **PASS** |
| 2b | 4K (`3840×2160`, `8.29 Mpx`) BMP embed + extract round-trip | `elapsed=466.5 ms`, `peakHeapPlusABDelta=98.74 MiB` | **PASS** |
| 2c | High-Res (`2048×1536`, `3.15 Mpx`) JPEG embed + extract round-trip | `elapsed=1,668.3 ms`, `peakHeapPlusABDelta=4.29 MiB` | **PASS** |
| 3 | 20 oversized DoS inputs (`49 MiB` PNG, `66 MiB` BMP, `25 MiB` JPEG, `133 MiB` v1 / `69 MiB` v2 `.genv`, KDF bombs) | All 20 rejected in `0.05–0.74 ms`, `RESOURCE_LIMIT`, `0.00–0.01 MiB` `heapPlusABDelta` | **PASS** |
| 4 | 20 consecutive wrong passwords on single-use device-bound `GENV` v2 + valid open + expired retry | `wrong20Elapsed=4,496.7 ms`, DWK preserved across 20 wrong tries, opens once, 2nd fails closed | **PASS** |
| 5 | 15 rapid cancel & restart cycles on `GhostEnvelopeWorkerClient` | `elapsed=36.6 ms`, `0` unhandled rejections, `0` stale callbacks | **PASS** |
| 6 | Synthetic mid-job worker `onerror` crashes on both crypto and stego domains | `cryptoSpawns=2`, `stegoSpawns=2`, clean respawn & recovery | **PASS** |
| 7 | `QuotaExceededError` fail-closed + `removeItem` DWK destruction fallback | `removedKeys=2`, fail-closed `STORAGE_UNAVAILABLE` | **PASS** |
| 8 | `16 Mpx (4000×4000)` PNG + BMP + JPEG + Keyed Permutation stress + combined heap + ArrayBuffer assertion | `elapsed=14,329.2 ms`, `peakHeapPlusABDelta=236.79 MiB` | **PASS** |

### 2.4 Multi-Browser Worker Qualification & Full E2E (`test:browser` + `E2E_BROWSERS=all npm run test:e2e`)
- **`npm run test:browser` (`scripts/check-png-worker.mjs`):** `12` worker qualification checks × 3 engines PASS across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2`.
- **`E2E_BROWSERS=all npm run test:e2e` (`scripts/e2e-app.mjs`):**
  - **Chromium `159.0.8154.6` (`HeadlessChrome/159.0.8154.6`), Firefox `159.0`, WebKit `27.2` (Linux WPE/GTK — NOT real Safari):** **ALL PASSED** (0 external requests, 0 console/page errors, 0 `securitypolicyviolation` events).
  - **Added Hardening Verifications:** Live SHA-384 SRI checks on `<script>`/`<link>` tags, worker-realm Tor Safer (`WebAssembly = undefined`, `getImageData` throwing) & I2P HTTP-only shims, modal keyboard focus trap (`Tab`, `Escape`, `Clear Session`), dropzone keyboard/a11y + theme toggle `aria-pressed`, rejection of tampered GhostPay `.gpr.json`, and dual `.tar.gz` + `.zip` extraction with `MANIFEST.sha256` verification & standalone offline boot.
- **Unverified Environment Gaps:** Real Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P router/eepsite proxy remain honestly recorded as `UNVERIFIED (Environment Unavailable)` in [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md).
