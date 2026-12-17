# GhostEnvelope Engineering Handoff Ledger

**Last Updated:** 2026-12-17 (`2.0.0-alpha.1` Wave 2 Security, Performance, Supply-Chain, WCAG & PBT Hardening — Qualified & Ready for PR/CI Merge)  
**Active Branch:** `feat/ge-v2-hardening-wave2` (parent `99cf89b` on `main`; PRs #1–#12 merged; Wave 2 commits `daa06f4`, `5d64054`, `344057e`, `7cf9370`, `92586b5`, `80d7248`, `fb64685`, `e296a9a`, `fcf1dbb`)

## Verified Snapshot (`2.0.0-alpha.1` Wave 2)
- **Supply Chain, Static Analysis & Boundaries:**
  - `.nvmrc` = `22`; `npm ci --ignore-scripts` enforced in CI/Pages/Release.
  - Exact-pinned `4` runtime `dependencies` (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3`) and `8` exact-pinned `devDependencies`, verified by `npm run check:licenses` (`lockfileVersion 3`, no `meta.link`, `https://registry.npmjs.org/` URLs, bidirectional package/lock parity, `THIRD_PARTY_LICENSES.txt`).
  - `npm run check:boundaries` uses TypeScript Compiler AST (`ts.createSourceFile`) across `89` `src/` modules, enforcing chained receiver guards, static relative `new Worker`, zero storage outside `src/policy-store/`, and transitive BFS isolation of `src/extract-main.ts`.
  - `npm run lint` covers `src tests scripts vite.config.ts` and bans `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `BroadcastChannel`, `SharedWorker`, `indexedDB`, `sessionStorage`, `WebAssembly`, `caches`, `OffscreenCanvas`, and `RTCPeerConnection` in `src/**/*.ts`.
  - `.github/workflows/{ci,pages,release}.yml` pin all GitHub Actions to verified 40-char commit SHAs, enforce `persist-credentials: false`, fail on `grep` exit code `2`, verify live Pages `SHA256SUMS.txt` parity + SHA-384 SRI + archive checksums, and require 3-browser Playwright qualification before release publishing.
- **Static & Pure-Node Offline Build (`check:dist` & `build:offline`):**
  - `dist-web/`: `16` artifacts checked, `2` HTML entrypoints (`index.html`, `extract.html`) exact-CSP + complete transitive SHA-384 `integrity` + `crossorigin="anonymous"` verified across `<script>`, `<link rel="stylesheet">`, transitive chunks (`open-view-*.js`, `policy-store-*.js`), and worker `<link rel="modulepreload">` tags, `6` reachable JS chunks with `0` orphans (`decode-worker-*.js` pruned), `2` audited SVGs, `1` isolated `assets/policy-store-*.js` chunk, zero `.map` sourcemaps, and zero remote runtime assets.
  - `dist-offline/`: pure-Node deterministic `.tar.gz` and `.zip` builders (exact directory-entry parity) emitting inner 13-file `ghostenvelope-offline/MANIFEST.sha256`, verified byte-identical across consecutive builds (`diff -u` exit `0`), `sha256sum -c SHA256SUMS.txt` (`4/4 OK`), and `(cd ghostenvelope-offline && sha256sum -c MANIFEST.sha256)` (`13/13 OK`) on extracted `.tar.gz` and `.zip`.
- **Automated Test, PBT/Fuzz, Stress & 3-Browser QA:**
  - `npm test`: `36/36` test files, `627/627` tests PASS, including **`82,840` seeded `fast-check` runs across `12` fuzz files (`90,040` seeded runs repo-wide across `16` test files)** and **`8/8` stress tests** incl. `16 Mpx (4000×4000)` PNG+BMP+JPEG+KeyedPerm (`15,295.6 ms`, `270.89 MiB` `peakHeapPlusABDelta`), `4K` PNG (`63.24 MiB`), and `50` consecutive cycles (`11.75 MiB` `peakHeapPlusABDelta`, `-9.14 MiB` net heap delta).
  - `npm run test:browser` (`13 × 3` strict-CSP worker checks) + `E2E_BROWSERS=all npm run test:e2e` (`17` suites × 3 engines): 100% PASS on Linux Playwright Chromium `159.0.8154.6`, Firefox `159.0`, and WebKit `27.2` (explicitly NOT macOS/iOS Safari), including Tor Safer PNG/BMP/JPEG/Deniable/`extract.html` + `OffscreenCanvas` shim, I2P PNG/BMP(`XChaCha20-Poly1305` one-click switch)/JPEG/Clipboard, `.gekey` recovery, keyed stego, `GEAR`, H1 orphan cleanup, composable expiration, `Open -> GhostPay` single-use handoff, mobile 320px/375px + `>= 44px` touch targets, and dual `.tar.gz`/`.zip` offline Extract/Decrypt.

## Next Release Actions
1. Re-run final local verification after doc sync, push `feat/ge-v2-hardening-wave2`, open PR -> `main`, wait for hosted `ci` (`test-and-audit` + `browser-qualification`) to pass, and merge -> `main`.
2. Watch `deploy-pages` on `main` to completion (including its automated live `SHA256SUMS.txt` build-parity, CSP, SHA-384 SRI, and archive SHA-256 verification).

## Explicit Unverified Gaps & Non-Claims (Preserve Across Future Releases)
- Real Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P routers remain `UNVERIFIED (Environment Unavailable)` in `docs/COMPATIBILITY_MATRIX.md`.
- GhostEnvelope (`2.0.0-alpha.1`) has **NOT** yet undergone an independent external third-party human cryptographic security audit; internal AI-assisted audits and automated tests do not substitute for external human certification.
- All 9 deferred future carrier formats (`wav`, `flac`, `webp`, `tiff`, `avif`, `gif`, `mp4`, `webm`, `pdf`) remain `"specified-deferred"` in `src/carriers/future-interfaces.ts` until each completes its bounded pure-TS codec, `>= 5,000`-run seeded fuzz harness, and security gate.
