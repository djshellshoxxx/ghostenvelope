# GhostEnvelope Engineering Handoff Ledger

**Last Updated:** 2026-12-10 (`2.0.0-alpha.1` Final Hardening Audit Complete — Entering Final Release PR & Live Pages Verification)  
**Active Branch:** `feat/ge-v2-final-hardening-audit` (parent `2708f27` on `main`; commits `4619c01`, `3b1304f`, `e52e564`)

## Verified Release Snapshot (`2.0.0-alpha.1`)
- **Supply Chain, Static Analysis & Boundaries (`3b1304f`):**
  - `.nvmrc` = `22`; `npm ci --ignore-scripts` enforced in CI/Pages/Release.
  - Exact-pinned `4` runtime `dependencies` (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3`) and `8` exact-pinned `devDependencies` (`@types/node@22.20.7`, `eslint@10.16.0`, `fast-check@3.23.2`, `playwright@1.62.1`, `typescript@5.9.3`, `typescript-eslint@8.75.0`, `vite@7.3.8`, `vitest@5.1.2`), verified by `npm run check:licenses` + lockfile integrity digests + `THIRD_PARTY_LICENSES.txt`.
  - `npm run check:boundaries` uses TypeScript Compiler AST (`ts.createSourceFile`) across `89` `src/` modules, banning network/storage APIs outside `src/policy-store/` and verifying transitive BFS isolation of `src/extract-main.ts` from Create/Help/About/Verify/GhostPay views.
  - `npm run lint` covers `src tests scripts vite.config.ts` and enforces ESLint `no-restricted-globals` banning `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `BroadcastChannel`, `SharedWorker`, `indexedDB`, and `sessionStorage` in `src/**/*.ts`.
  - `.github/workflows/{ci,pages,release}.yml` pin all GitHub Actions to verified 40-char commit SHAs.
- **Static & Pure-Node Offline Build (`check:dist` & `build:offline`):**
  - `dist-web/`: `17` artifacts checked, `2` HTML entrypoints (`index.html`, `extract.html`) with strict `<meta CSP>`, mandatory SHA-384 `integrity` + `crossorigin="anonymous"` on `<script>`, `<link rel="stylesheet">`, and both worker `<link rel="modulepreload">` tags, `1` isolated `assets/policy-store-*.js` chunk, zero `.map` sourcemaps, and zero remote runtime assets.
  - `dist-offline/`: pure-Node deterministic `.tar.gz` and `.zip` builders emitting inner 14-file `ghostenvelope-offline/MANIFEST.sha256`, verified byte-identical across consecutive builds (`diff -u` exit `0`), `sha256sum -c SHA256SUMS.txt` (`4/4 OK`), and `(cd ghostenvelope-offline && sha256sum -c MANIFEST.sha256)` (`14/14 OK`) on extracted `.tar.gz` and `.zip`.
- **Automated Test, Fuzz, Stress & 3-Browser QA (`e52e564`):**
  - `npm test`: `36/36` test files, `584/584` tests PASS, including `6` `tests/audit-regressions.test.ts` suites, **`78,500` seeded fuzz runs across `12` fuzz files (`82,000` seeded runs repo-wide)** (incl. `tests/workers-fuzz.test.ts` `1,700` runs & `500`-trial async CAS concurrency fuzzer), and **`8/8` stress tests** incl. `16 Mpx (4000×4000)` PNG+BMP+JPEG+KeyedPerm (`14,329.2 ms`, `236.79 MiB` `peakHeapPlusABDelta`).
  - `npm run test:browser` (`12 × 3` worker checks) + `E2E_BROWSERS=all npm run test:e2e`: 100% PASS on Linux Playwright Chromium `159.0.8154.6`, Firefox `159.0`, and WebKit `27.2` (explicitly NOT macOS/iOS Safari), including live CSP `securitypolicyviolation` listeners, SRI checks, worker-realm Tor Safer & I2P HTTP-only shims, modal/dropzone/theme WCAG 2.2 AA, tampered GhostPay `.gpr.json` rejection, and dual `.tar.gz`/`.zip` offline boot.

## Final Release Actions (Phase 7)
1. Re-run the complete post-doc release verification gate locally after committing doc updates (`typecheck`, `lint`, `check:boundaries`, `check:licenses`, `test`, `build`, `build:offline`, `check:dist`, offline 2-pass determinism + `MANIFEST.sha256`, `test:browser`, `E2E_BROWSERS=all test:e2e`).
2. Push `feat/ge-v2-final-hardening-audit`, open PR -> `main`, watch both `test-and-audit` (incl. `npm audit --audit-level=high`) and `browser-qualification` CI checks until green, then merge PR -> `main`.
3. Watch `deploy-pages` on `main` to completion and verify live `https://djshellshoxxx.github.io/ghostenvelope/` (`index.html`, `extract.html`, CSP, live asset SHA-384 SRI digests, and `offline/SHA256SUMS.txt`).

## Explicit Unverified Gaps & Non-Claims (Preserve Across Future Releases)
- Real Windows, macOS Safari, iOS/iPadOS, Android, real Tor Browser binaries, and live I2P routers remain `UNVERIFIED (Environment Unavailable)` in `docs/COMPATIBILITY_MATRIX.md`.
- GhostEnvelope (`2.0.0-alpha.1`) has **NOT** yet undergone an independent external third-party human cryptographic security audit; internal AI-assisted red-team/blue-team audits and automated tests do not substitute for external human certification.
