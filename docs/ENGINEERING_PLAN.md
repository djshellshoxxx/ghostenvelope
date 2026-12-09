# GhostEnvelope Engineering Implementation Plan & Qualification Roadmap

**Status:** Frozen Phase 1 Implementation Plan — Reconciled After Independent Design Review (Design Gate)  
**Base Main SHA (after Phase 0 PR #3 reconciliation):** `2805572` (190/190 tests passing; GE05-A + GE05-B merged)

---

## 1. Execution Phases & Delivery Order

| Phase | Milestone(s) | Scope | Exit Gate |
| --- | --- | --- | --- |
| **Phase 0** | `GE05-A`, `GE05-B` (Completed) | Repo audit, `GhostPay@79389d42` schema audit, OSS research, merge qualified PR #3 (`2805572`). | 190/190 tests pass locally on `main`. |
| **Phase 1** | `GE00` (Current) | Complete developer-ready specs (`PRODUCT_SPEC`, `ARCHITECTURE`, `PROTOCOL`, `STEGANOGRAPHY`, `GHOSTPAY_INTEROP`, `THREAT_MODEL`, `OSS_RESEARCH`, `ENGINEERING_PLAN`) + independent dual-reviewer audit + full reconciliation. | **DESIGN GATE:** Zero unresolved blockers/highs; spec PR committed, pushed, CI green, and merged before app code. |
| **Phase 2** | `GE01` | Foundation: `src/shared/**`, `vite.config.ts` (`base: "./"`, `modulePreload: false`, `assetsInlineLimit: 0`, production CSP injection), `index.html` (`<noscript>` Tor Safest + `file://` static fallback), ESLint, `scripts/check-boundaries.mjs`, `scripts/check-dist.mjs`, `src/main.ts` (top-frame guard), `src/ui/dom.ts`, `src/ui/state.ts`, Circuit Drift Labs `src/ui/styles/app.css`. | `typecheck`, `lint`, boundary check, `npm test` (190 existing tests green), `vite build`, dist CSP/network audit pass. |
| **Phase 3** | `GE02`, `GE03`, `GE04` | Audited `@noble/*@2.5.0` crypto adapter (`Argon2id` + `m * t <= 393216`, `XChaCha20-Poly1305`, `AES-256-GCM`, `RFC 9180 HPKE Base`, strict BIP-350 Bech32m `gepub1`/`gesec1`, `.gekey`), `GENV` v1 with 32-byte CMT-4 `keyCommit`, pre-crypto framing, canonical non-empty chunks, size-bucket padding, `GEAR` v1 multi-file archive, and `crypto-worker.ts`. | RFC 9106 & RFC 9180 A.2.1 KATs pass; key-commitment substitution test passes; independent reference decoder agrees; 5,000+ seeded fuzz runs pass; independent crypto review clean. |
| **Phase 4** | `GE05-C`, `GE06` | Single-pass bounded pure-JS RGBA8 PNG decoder (unfilter, Adam7, PLTE bounds, singleton/order `tRNS`), stripped deterministic RGB8/RGBA8 PNG encoder (`pako@3.0.3`), non-inflating ancillary metadata inspector, `GES1` LSB stego (1/2-bit, standard & ChaCha20 upward sparse Fisher-Yates + `top6Hash`), exact capacity & in-place PSNR, mandatory local round-trip verification, `stego-worker.ts`. | All 190 GE05-A/B tests + all 15 color/depth combos + Adam7 + PLTE/tRNS + differential PNG checks + capacity/corruption/fuzz suites pass. |
| **Phase 5** | `GE07` | Full interactive UI: `create-view.ts`, `open-view.ts`, `verify-view.ts`, `about-view.ts`, `help-view.ts`, and 26-topic offline `src/help/**` (local SVG diagrams, interactive local demos, in-memory `?` context jumps with zero URL hash change), WCAG 2.2 AA (`#0E1116` on `#E8532A` buttons), mobile responsive. | Keyboard-only, 375px mobile, a11y, and full Create/Open/Verify/Help Playwright E2E pass. |
| **Phase 6** | `GE08` | Strict data-only GhostPay adapter (`src/ghostpay/**` per `GHOSTPAY_INTEROP.md`: `gpr.json`, `#gpi=v1.` `none`/`A256GCM`/`A256GCM-PW`, `Invoice` v1/v2, `SignedReceipt` v1, secp256k1 low-s verification, S3-12 text hygiene, `CHAINS`/`TOKENS`) + `src/ui/views/ghostpay-view.ts`. | Exact byte-preservation, tamper/spoof/pinning tests, `A256GCM-PW` worker tests, zero wallet/RPC/URL-leak assertions pass. |
| **Phase 7** | `GE07-P` | Privacy & usability polish: local pure-TS SVG QR export (`src/ui/qr.ts`), safe metadata & hex inspector, `.gekey` backup UI, Beginner/Advanced toggle, deterministic offline archive builder (`scripts/build-offline.mjs` emitting `.tar.gz`, `.zip`, `SHA256SUMS.txt`, `OFFLINE_README.txt`, `THIRD_PARTY_LICENSES.txt`). | Offline bundle builds deterministically and passes standalone offline HTTP smoke test. |
| **Phase 8** | `GE10` | Full qualification campaign: independent bug audit, independent advanced-model security audit, seeded fuzz campaigns across all parsers/codecs, Playwright E2E (network-denied offline, Tor Safer simulation: `WebAssembly = undefined` + Canvas readback blocked, XSS, iframe guard, storage=0, SW=0, a11y, mobile 375px, Chromium/Firefox/WebKit CI). | Zero unresolved critical/high findings; all evidence logged in `docs/QUALIFICATION_REPORT.md`. |
| **Phase 9** | `GE09` | Production CI + GitHub Pages deployment workflow (`.github/workflows/pages.yml`), merge qualified work to `main`, verify live deployment at `https://djshellshoxxx.github.io/ghostenvelope/`, verify offline archive, finalize docs & milestone handoff. | Live Pages smoke check passes; offline checksums verified; docs accurately distinguish implemented/qualified/unaudited status. |

---

## 2. Task Dependency Graph

```mermaid
flowchart TD
  P0["Phase 0: Merge PR #3 (2805572)"] --> P1["Phase 1: GE00 Specs & Dual-Audit Design Gate"]
  P1 --> T1["T-01: GE01 Foundation (shared, Vite/CSP, lint, boundary gate, shell/state/CSS)"]

  %% Parallel Implementation Wave A (3 independent streams)
  T1 --> T2["Stream 1: T-02 Crypto Adapter (GE03/GE04)"]
  T1 --> T4["Stream 2: T-04 PNG Single-Pass Codec & Metadata (GE05-C)"]
  T1 --> T6["Stream 3: T-06 GhostPay Data-Only Adapter (GE08 Core)"]

  T2 --> T3["Stream 1: T-03 GENV v1, keyCommit, GEAR v1, Padding (GE02)"]
  T4 --> T5["Stream 2: T-05 GES1 PNG Stego Engine (GE06)"]
  T2 --> T5

  %% Wave B: Workers & Help (parallel)
  T3 --> T7["T-07: Crypto & Stego Web Workers + Client Lifecycle"]
  T5 --> T7
  T6 --> T7
  T1 --> T8["T-08: 26-Topic Offline Help, Local SVGs & Demos"]

  %% Wave C: UI Integration
  T7 --> T9["T-09: Core Views (Create, Open, Verify, Help, About, QR, .gekey)"]
  T8 --> T9
  T6 --> T10["T-10: GhostPay View (ghostpay-view.ts)"]
  T7 --> T10
  T9 --> T11["T-11: Deterministic Offline Release Builder + CI & Pages Workflows"]
  T10 --> T11

  %% Qualification & Release
  T11 --> T12["T-12: Independent Bug Audit, Security Audit, Fuzz & Multi-Browser/Tor QA"]
  T12 --> T13["T-13: Merge, Deploy GitHub Pages & Verify Live Site"]
```

---

## 3. Granular Developer Task Breakdown & Non-Overlapping Ownership

| Task ID | Wave | Owner Stream | Owned Paths | Inputs / Interfaces | Mandatory Verification & Security Gate |
| --- | --- | --- | --- | --- | --- |
| `T-01` | Foundation | Coordinator | `package.json`, `vite.config.ts`, `index.html`, `eslint.config.mjs`, `scripts/check-boundaries.mjs`, `scripts/check-dist.mjs`, `src/shared/**`, `src/main.ts`, `src/ui/dom.ts`, `src/ui/state.ts`, `src/ui/styles/**`, `tests/sanitize.test.ts` | `ARCHITECTURE.md` §3 & §6 | `npm ci --ignore-scripts`, `typecheck`, `lint`, boundary check, 190 existing tests + sanitizer tests, `vite build`, dist CSP/network check. |
| `T-02` | Wave A | Stream 1 (Crypto) | `src/crypto/**`, `tests/crypto-vectors.test.ts`, `tests/keys.test.ts` | `PROTOCOL.md` §2, §4.2, §7 | RFC 9106 Argon2id KATs, RFC 9180 Appendix A.2.1 HPKE KATs, XChaCha20/AES-GCM differential tests, 12 small-order & non-canonical X25519 rejections, KDF `m * t` DoS tests (`< 5 ms`), strict BIP-350 Bech32m & `.gekey` tests. |
| `T-03` | Wave A | Stream 1 (Envelope) | `src/envelope/**`, `tests/envelope.test.ts`, `tests/envelope-fuzz.test.ts`, `tests/independent-envelope-decoder.ts` | `T-02` + `PROTOCOL.md` §4–§6 | CMT-4 `keyCommit` Invisible-Salamander test, pre-crypto framing oracle test, no empty chunks, exact 64 MiB ceiling math, multi-recipient, padding, `GEAR` v1 case-insensitive dedup, independent decoder match, 5,000+ seeded fuzz runs. |
| `T-04` | Wave A | Stream 2 (PNG Codec) | `src/png/codec.ts`, `src/png/metadata.ts`, `src/png/index.ts`, `tests/png-codec.test.ts`, `tests/png-codec-fuzz.test.ts` | GE05-A/B + `STEGANOGRAPHY.md` §2 | All 190 GE05-A/B tests + all 15 color/depth combos + Adam7 + PLTE index bounds + singleton/order `tRNS` + `zTXt` non-inflation + stripped RGB8/RGBA8 output + differential PNG check + seeded fuzz. |
| `T-05` | Wave A | Stream 2 (Stego) | `src/stego/**`, `tests/stego.test.ts`, `tests/stego-fuzz.test.ts` | `T-04`, `T-02`, `T-03` + `STEGANOGRAPHY.md` §3 | Exact capacity (`max` pass, `max + 1` fail), 1/2-bit LSB, standard & ChaCha20 upward sparse keyed placement + `top6Hash`, extraction order & `placementMode` check, mandatory round-trip verify, in-place PSNR, seeded fuzz. |
| `T-06` | Wave A | Stream 3 (GhostPay) | `src/ghostpay/**`, `tests/ghostpay.test.ts`, `tests/ghostpay-fuzz.test.ts` | `GHOSTPAY_INTEROP.md` (`GhostPay@79389d42`) | Exact `gpr.json`, `#gpi=v1.` (`none`, `A256GCM`, `A256GCM-PW`), `Invoice` v1/v2, `SignedReceipt` v1, secp256k1 low-s verification, S3-12 forbidden-char rejections, 4-state trust union, byte-exact preservation, seeded fuzz. |
| `T-07` | Wave B | Stream 1 (Workers) | `src/workers/**`, `tests/workers.test.ts` | `T-03`, `T-05`, `T-06` + `ARCHITECTURE.md` §4–§5 | Single active job per domain (`JOB_BUSY`), `SharedArrayBuffer` rejection, `AbortSignal`, KDF-scaled timeouts, `onProgress`, terminate-on-exit, GhostPay `A256GCM-PW` off-thread execution. |
| `T-08` | Wave B | Stream 3 (Help) | `src/help/**`, `tests/help.test.ts` | `PRODUCT_SPEC.md` `PR-030` & §5 | All 26 exact anchor IDs present, zero external URLs in copy/SVGs, interactive local demos pass without network. |
| `T-09` | Wave C | Stream 2 (Core UI) | `src/ui/qr.ts`, `src/ui/components/**`, `src/ui/views/create-view.ts`, `open-view.ts`, `verify-view.ts`, `help-view.ts`, `about-view.ts` | `T-07`, `T-08` + `PRODUCT_SPEC.md` | Full Create/Open/Verify/Help/About workflows, local SVG QR, `.gekey` backup UI, metadata/hex inspector, Clear Session, zero `innerHTML`, zero inline `style=`, `spellcheck="false"`, `#0E1116` on `#E8532A`, WCAG 2.2 AA. |
| `T-10` | Wave C | Stream 3 (GhostPay UI) | `src/ui/views/ghostpay-view.ts` | `T-06`, `T-07`, `T-09` | Create & Open GhostPay envelope tabs, 4-state trust badges, out-of-band pin input, unmodified file export, zero wallet/RPC/URL leakage. |
| `T-11` | Release Prep | Coordinator | `scripts/build-offline.mjs`, `.github/workflows/ci.yml`, `.github/workflows/pages.yml`, `THIRD_PARTY_LICENSES.txt` | `T-09`, `T-10` | Deterministic `dist-offline/` (`.tar.gz`, `.zip`, `SHA256SUMS.txt`, `OFFLINE_README.txt`, `THIRD_PARTY_LICENSES.txt`), CI & Pages workflows passing. |
| `T-12` | Qualification | Independent Agents | `tests/e2e/**`, `docs/QUALIFICATION_REPORT.md` | `T-11` | Independent bug audit, independent advanced-model security audit, Playwright E2E (offline/network-deny, Tor Safer `WebAssembly=undefined` + Canvas blocked, XSS, iframe guard, storage=0, SW=0, a11y, mobile 375px, 3-browser CI). |
| `T-13` | Deployment | Coordinator | `README.md`, `docs/ai/ACTIVE_WORK.md`, GitHub Pages | `T-12` | Merge qualified PR(s), verify live GitHub Pages (`https://djshellshoxxx.github.io/ghostenvelope/`), verify offline archive checksums, finalize release handoff. |

---

## 4. Mandatory Qualification Protocol Per Completed Feature

Every feature milestone MUST satisfy all five gates before advancing or merging:
1. **Independent Bug Audit** (logic, bounds, concurrency, cancellation, memory cleanup, error paths).
2. **Deterministic Seeded Fuzz Testing** (fixed CI regression seeds + extended local campaigns).
3. **Independent Advanced-Model Security Audit** (crypto composition, key commitment, timing/oracle uniformity, XSS/CSP/storage hygiene, metadata stripping, dependency audit).
4. **QA Testing** (unit, property, integration, Playwright E2E, offline/network-denial, Tor Safer simulation, mobile, accessibility, corruption/tamper, cancellation).
5. **Integration Verification** (exact candidate SHA, green CI, `npm audit --audit-level=high`, license & boundary checks, updated docs).
