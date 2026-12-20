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

| **Final Hardening (`2.0.0-alpha.1`)** | `main` (PR #11 `059c8729`, PR #12 `99cf89b`) | `2708f27` -> `99cf89b` | `36/36` files, `584/584` tests (`79,500` actual fuzz runs / `83,000` repo-wide; prior docs undercounted `fuzz.test.ts` by `1,000`), `8/8` stress; exact-main hosted CI `48536478255` (Chromium `151.0.7922.34`, Firefox `153.0`, WebKit `26.5`) & Pages `48536478345` PASS |

---

## 2. Wave 2 Deep Security, Performance, Supply-Chain, WCAG & PBT Hardening Gate (PR #13 -> `main` @ `40eee395`)

**Commits Verified:** `daa06f4` (W1 crypto/policy/workers), `5d64054` (W2 carriers/codecs/stego), `344057e` (W3 metadata/GhostPay/help), `7cf9370` (W4 UI/mobile/WCAG), `92586b5` (W5 transitive SRI/supply-chain/CI/E2E), `80d7248` (interface alignment), `fb64685` / `e296a9a` / `fcf1dbb` (post-implementation independent audit repairs -> `205a672`), followed by doc sync + fresh final re-verification.

### 2.1 Build, Static Analysis, Supply-Chain & Reproducibility Gates
- **`npm run typecheck` (`tsc --noEmit`):** PASS (0 errors)
- **`npm run lint` (`eslint src tests scripts vite.config.ts`):** PASS (0 errors, 0 warnings; enforces `no-restricted-globals` banning `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `BroadcastChannel`, `SharedWorker`, `indexedDB`, `sessionStorage`, `WebAssembly`, `caches`, `OffscreenCanvas`, `RTCPeerConnection` across `src/**/*.ts`)
- **`npm run check:boundaries`:** PASS (`89` source files checked via TypeScript Compiler AST; chained receiver & static `new Worker` enforcement; zero storage leaks outside `src/policy-store/`; transitive BFS isolation of `src/extract-main.ts` verified)
- **`npm run check:licenses`:** PASS (`lockfileVersion 3`, `4` exact-pinned runtime packages verified permissive & documented in `THIRD_PARTY_LICENSES.txt`, bidirectional package/lock parity, `https://registry.npmjs.org/` URLs & integrity digests verified, no `meta.link`)
- **`npm run build:offline` & `npm run check:dist`:** PASS (`16` artifacts checked, `2` HTML entrypoints exact-CSP + complete transitive SHA-384 SRI + `crossorigin="anonymous"` verified, `6` reachable JS chunks with `0` orphans [pruned unused `decode-worker-*.js`], `2` SVGs audited, `1` isolated `assets/policy-store-*.js` chunk, `0` `.map` sourcemaps, `0` remote runtime assets)
- **`npm audit --audit-level=high` & Secret-Pattern Scan (`grep` exit `1`):** PASS (0 vulnerabilities, 0 secret matches)
- **Deterministic Offline Bundle Reproducibility (Pure-Node Packager, `diff -u`):** PASS (`0` diff across consecutive builds; `sha256sum -c SHA256SUMS.txt` 4/4 `OK`; extracted `.tar.gz` and `.zip` `sha256sum -c MANIFEST.sha256` 13/13 `OK` with exact directory-entry parity):
  - `7d43019867009e7cd63ecd50829cc909db7af4b8ed1c75cff546df18b3635ca5  ghostenvelope-offline.tar.gz`
  - `72e6a298f6b1ef7cb5fe5403f89680758e2003ff06bd9080014e6f0dffc7e5c7  ghostenvelope-offline.zip`
  - `49e01e685443bd6fefa2d396d61ebf77699e6b3d98fc1475f1d53c96a1557e9b  OFFLINE_README.txt`
  - `f513f0d52840c4f900ee6a2db9c7ba559ae013506d14f0604b9b144f827221bc  THIRD_PARTY_LICENSES.txt`

### 2.2 Unit, Regression, Property-Based & Seeded Fuzz Suite (`npm test`)
- **Result:** **`36/36` test files passed, `627/627` tests passed** (up `+43` tests from `584/584`).
- **Seeded Property-Based & Fuzz Campaign Inventory (`82,840` runs across `12` dedicated fuzz test files; `90,040` seeded `fast-check` runs repo-wide across `16` test files; `0` crashes, `0` hangs, `0` auth bypasses):**

| Test / Fuzz Harness File | Target Surface(s) | Properties | Seeded Runs | Result |
| --- | --- | ---: | ---: | --- |
| `tests/fuzz.test.ts` | PNG Preflight Parser, Chunk Framing & Non-Vacuous Limits Oracle | `11` | `34,000` | **PASS** |
| `tests/png-codec-fuzz.test.ts` | PNG Streaming Deflate / IDAT / Filter Codec (`compressionLevel` 0/3/6/9) | `4` | `2,500` | **PASS** |
| `tests/stego-fuzz.test.ts` | PNG `GES1` Stego, `SparsePixelPermutation` Bijection & 64-Pixel Block Prefix-Sum Oracle | `6` | `3,100` | **PASS** |
| `tests/envelope-fuzz.test.ts` | `GENV` v1, Bech32m Roundtrip/Mutation, `GEAR` Roundtrip & `GEKB` Offsets `14..102` | `8` | `6,770` | **PASS** |
| `tests/ghostpay-fuzz.test.ts` | Algebraic Strict-JSON PBTs & Structure-Aware Invoice/SignedReceipt Tamper Rejection | `10` | `2,700` | **PASS** |
| `tests/deniable-fuzz.test.ts` | Deterministic `GENV` v2 Primary+Decoy Byte-Equality, Independent Oracle & Length Indistinguishability | `5` | `4,270` | **PASS** |
| `tests/policy-and-input-fuzz.test.ts` | Expiration Policy, Record Roundtrip, Password/KDF & `500`-Trial Async-IPC CAS Fuzzer | `7` | `6,000` | **PASS** |
| `tests/metadata-fuzz.test.ts` | EXIF Roundtrip, PNG Metadata, Invisible-Unicode/C2PA Evasion & Plan-vs-Binary Parity | `9` | `5,400` | **PASS** |
| `tests/bmp-fuzz.test.ts` | BMP Parser (`1/4/8/16/24/32`-bit, DPI Roundtrip) & Randomized BMP `GES1` | `5` | `3,400` | **PASS** |
| `tests/jpeg-fuzz.test.ts` | JPEG Parser (`SOF0`/`SOF1`/`SOF2` Scan/Bitplane) & Randomized `GEJ1` DCT Stego | `9` | `8,400` | **PASS** |
| `tests/carriers-fuzz.test.ts` | Exact Magic-Prefix Detection & `transformRgba8` Algebraic Group Laws | `5` | `4,300` | **PASS** |
| `tests/workers-fuzz.test.ts` | Worker Protocol, `sanitizeWorkerError` Idempotence/Canary, Timeout Monotonicity & Malformed Requests | `4` | `2,000` | **PASS** |
| **Fuzz File Subtotal** | **`12` Dedicated Fuzz Files** | **`83`** | **`82,840`** | **100% PASS** |
| **Repo-Wide Total** | **+ `decode.test.ts` (`2,500`), `sanitize.test.ts` (`4,000`), `crypto-vectors.test.ts` (`400`), `qr.test.ts` (`300`)** | **`95`** | **`90,040`** | **100% PASS** |

### 2.3 Stress & Resource Budget Telemetry (`tests/stress-v2.test.ts`, `8/8` PASS)

| # | Stress Scenario | Measured Result (`205a672`) | Status |
| --- | --- | --- | --- |
| 1 | 50 consecutive `GENV` v2 encrypt + extract cycles (`PNG=17, BMP=17, JPEG=16`) | `elapsed=26,342.9 ms`, `errors=0`, `heapStart=31.03 MiB`, `heapEnd=21.89 MiB`, `netHeapDelta=-9.14 MiB`, `peakHeapDelta=0.00 MiB`, `netHeapPlusABDelta=9.48 MiB`, `peakHeapPlusABDelta=11.75 MiB`, `rss=194.05 MiB` | **PASS** |
| 2a | 4K (`3840×2160`, `8.29 Mpx`) PNG embed + extract round-trip (streaming `pako.Deflate`) | `elapsed=2,315.7 ms`, `peakHeapDelta=0.23 MiB`, `peakHeapPlusABDelta=63.24 MiB` | **PASS** |
| 2b | 4K (`3840×2160`, `8.29 Mpx`) BMP embed + extract round-trip | `elapsed=569.8 ms`, `peakHeapDelta=0.00 MiB`, `peakHeapPlusABDelta=98.98 MiB` | **PASS** |
| 2c | High-Res (`2048×1536`, `3.15 Mpx`) JPEG embed + extract round-trip (streaming MCU IDCT + chunked writer) | `elapsed=1,927.7 ms`, `peakHeapDelta=6.26 MiB`, `peakHeapPlusABDelta=0.00 MiB` | **PASS** |
| 3 | 20 oversized DoS inputs (`49 MiB` PNG, `66 MiB` BMP, `25 MiB` JPEG, `133 MiB` v1 / `69 MiB` v2 `.genv`, KDF bombs) | All 20 rejected in `0.06–0.52 ms`, `RESOURCE_LIMIT`, `0.00–0.01 MiB` `heapPlusABDelta` | **PASS** |
| 4 | 20 consecutive wrong passwords on single-use device-bound `GENV` v2 + valid open + expired retry | `wrong20Elapsed=5,264.7 ms`, DWK preserved across 20 wrong tries, opens once, 2nd fails closed | **PASS** |
| 5 | 15 rapid cancel & restart cycles on `GhostEnvelopeWorkerClient` | `elapsed=36.3 ms`, `0` unhandled rejections, `0` stale callbacks | **PASS** |
| 6 | Synthetic mid-job worker `onerror` crashes on both crypto and stego domains | `cryptoSpawns=2`, `stegoSpawns=2`, clean respawn & recovery | **PASS** |
| 7 | `QuotaExceededError` fail-closed + `removeItem` DWK destruction fallback | `removedKeys=2`, fail-closed `STORAGE_UNAVAILABLE` | **PASS** |
| 8 | `16 Mpx (4000×4000)` PNG + BMP + JPEG + Keyed Permutation stress + combined heap + ArrayBuffer assertion | `elapsed=15,295.6 ms`, `peakHeapPlusABDelta=270.89 MiB` | **PASS** |

### 2.4 Multi-Browser Worker Qualification & Full E2E (`test:browser` + `E2E_BROWSERS=all npm run test:e2e`)
- **`npm run test:browser` (`scripts/check-png-worker.mjs`):** `13` worker qualification checks × 3 engines PASS across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` (with real strict `<meta CSP>` + external `tests/browser/harness.js`).
- **`E2E_BROWSERS=all npm run test:e2e` (`scripts/e2e-app.mjs`):**
  - **Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` (Linux WPE/GTK — NOT real Safari):** **ALL 17 SUITES × 3 ENGINES PASSED** (`0` external requests, `0` console/page errors, `0` `securitypolicyviolation` events).
  - **Wave 2 E2E Coverage:** Complete transitive SRI checks (`open-view`, `policy-store`, workers), `.gekey` (`GEKB v1`) export/inspect/recovery/HPKE decrypt, keyed stego wrong-vs-right `placementKey`, multi-file `GEAR v1` archive, H1 orphan policy cleanup, composable expiration (time + count), `Open -> GhostPay` single-use ephemeral handoff, window + worker-realm Tor Safer (`WebAssembly`/`OffscreenCanvas`/Canvas blocked) across PNG/BMP/JPEG/deniable/`extract.html`, I2P HTTP-only across PNG/BMP(`XChaCha20-Poly1305` via one-click switch CTA)/JPEG/clipboard fallback, corrupted-`localStorage` recovery UI, mobile `375px` + `320px` Reflow (empty + populated) + `>= 44px` touch targets, and dual `.tar.gz` + `.zip` `MANIFEST.sha256` verification + standalone Extract/Decrypt functional test.
- **Unverified Environment Gaps:** Real Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P router/eepsite proxy remain honestly recorded as `UNVERIFIED (Environment Unavailable)` in [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md).

### 2.5 Exact-Main Hosted CI, Live Pages & Offline Archive Parity (`40eee395`)
- **PR #13 Merge:** [PR #13](https://github.com/djshellshoxxx/ghostenvelope/pull/13) (`feat/ge-v2-hardening-wave2`, head `eb8c1be92541a4fc65a2e957a55bbb4b2db42cab`) merged into `main` at `40eee39547dd58ca0ac595b09a066c35b57652d5` on `2026-12-17T09:16:00Z` (`0` human reviews/findings; `chatgpt-codex-connector[bot]` posted a usage-limit notice only; only `main` remains on remote; `0` git tags and `0` GitHub Releases exist currently).
- **Hosted `ci` Run [`50018606585`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585) (SUCCESS):**
  - `test-and-audit` ([job `154185975970`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585/job/154185975970)): `36/36` test files (`627/627` tests), `89` source files AST boundaries, `4` pinned runtime packages license check, `16` `dist-web` artifacts (`0` orphans, `2` HTML CSP+transitive SRI, `1` isolated `policy-store` chunk), `13` staged files in `MANIFEST.sha256`, 2-pass determinism, `0` npm audit vulns, `0` secret matches.
  - `browser-qualification` ([job `154185975357`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585/job/154185975357)): `test:browser` (`13 × 3` strict-CSP PNG worker checks) + `E2E_BROWSERS=all npm run test:e2e` (`17` suites × 3 engines + offline `.tar.gz`/`.zip` Extract/Decrypt) across Chromium `151.0.7922.34`, Firefox `153.0`, and Linux WebKit `26.5` (explicitly NOT macOS/iOS Safari).
- **Hosted `deploy-pages` Run [`50018606538`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606538) (SUCCESS):**
  - `build` ([job `154185975748`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606538/job/154185975748)) + `deploy` ([job `154187917575`](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606538/job/154187917575)) deployed live `https://djshellshoxxx.github.io/ghostenvelope/` and verified live `offline/SHA256SUMS.txt` parity, CSP, SHA-384 SRI, and archive SHA-256 digests:
    - `7d43019867009e7cd63ecd50829cc909db7af4b8ed1c75cff546df18b3635ca5  ghostenvelope-offline.tar.gz`
    - `72e6a298f6b1ef7cb5fe5403f89680758e2003ff06bd9080014e6f0dffc7e5c7  ghostenvelope-offline.zip`
    - `49e01e685443bd6fefa2d396d61ebf77699e6b3d98fc1475f1d53c96a1557e9b  OFFLINE_README.txt`
    - `f513f0d52840c4f900ee6a2db9c7ba559ae013506d14f0604b9b144f827221bc  THIRD_PARTY_LICENSES.txt`
- **Independent Live Pages vs Standalone Archive vs Local `40eee395` Build Parity (Verified `2026-12-20`):**
  - Live `offline/SHA256SUMS.txt` matches local `dist-offline/SHA256SUMS.txt` byte-for-byte, and all 4 live `offline/*` artifacts match both `SHA256SUMS.txt` and local `dist-offline/*` byte-for-byte.
  - Live `.tar.gz` and `.zip` contain identical 14 entries (`13` manifest entries + `MANIFEST.sha256`) with byte-identical contents, and all `13/13` entries in `MANIFEST.sha256` match BOTH live GitHub Pages and local `dist-web/` / `dist-offline/` byte-for-byte.
  - Live `index.html` and `extract.html` both enforce exact 9-directive `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'`; no `unsafe-inline`, `unsafe-eval`, `*`, or `upgrade-insecure-requests`), `<noscript>`, `0` external active assets, `0` inline scripts, and valid `sha384-` SRI + `crossorigin="anonymous"` matching fetched bytes (`1` `<script>`, `1` `<link rel="stylesheet">`, `4` `<link rel="modulepreload">` each).

### 2.6 Focused First-Run, Offline Archive, GhostPay & Recovery Closure Check (`2026-12-20`, `40eee395`)
- **Focused Regression Suite (`npx vitest run tests/ghostpay.test.ts tests/deniable.test.ts tests/policy.test.ts tests/carriers.test.ts tests/audit-regressions.test.ts`):** `5/5` files passed, `92/92` tests passed (`policy` `43`, `deniable` `19`, `ghostpay` `15`, `carriers` `9`, `audit-regressions` `6`; `14.28s`).
- **Focused Real-Browser Offline Journey (Playwright Chromium `v159.0.8154.6`, zero repo edits, zero rebuilds):**
  - **Archives:** `sha256sum -c SHA256SUMS.txt` (`4/4 OK`), extracted both `ghostenvelope-offline.tar.gz` and `ghostenvelope-offline.zip`, verified `sha256sum -c MANIFEST.sha256` (`13/13 OK` each).
  - **First-run `dist-web/index.html` Create -> Export:** Booted with exact SHA-384 SRI, `0` external requests, `0` CSP violations, `0` console/page errors, `localStorage.length === 0`; exported `GENV` v2 PNG carrier (`mobile-tor`, `strip-all`), signed GhostPay `ghostpay-request.gpr.json` (`Invoice` v1, `#gpi=v1.` `alg: "none"`, XSS probe inert) -> `ghostpay-envelope.genv`, signed `SignedReceipt` v1 JSON -> `ghostpay-receipt-envelope.genv`, and X25519 keypair + `103`-byte `GEKB` v1 `.gekey` backup + X25519-recipient `GENV` v2 `.genv`.
  - **Offline `.zip` & `.tar.gz` `extract.html` (network severed via `context.setOffline(true)`):** Verified `0` post-offline HTTP hits/requests, decrypted `GENV` v2 PNG carrier (exact plaintext, `localStorage=0`), decrypted GhostPay `.genv` (`GhostPay Cross-View Safety Inspection`, `Valid Self-Signature`, mandatory disclosure, confirmed download bit-exact `.gpr.json`), unlocked X25519 `.genv` via `.gekey` backup (exact plaintext, `localStorage=0`), and injected corrupted `ge_policy_v1:__hwm` -> recovery banner & `#extract-wipe-all-policies-btn` enabled -> Wipe All restored `localStorage.length === 0`.
  - **Offline `.tar.gz` `index.html` GhostPay -> Open (network severed via `context.setOffline(true)`):** Decrypted both payment request and `SignedReceipt` v1 `.genv`, applied out-of-band pinned signer (`Matches Your Pinned Signer Key`), exported unmodified `.gpr.json` and receipt JSON bit-for-bit identical to originals, clicked `Clear Session`, and verified `localStorage=0`, `sessionStorage=0`, `document.cookie=""`, `indexedDB=0`, `serviceWorker=0`, `0` CSP violations, `0` console/page errors, and `0` post-offline HTTP hits.

