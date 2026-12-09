# Active Work, Ownership & Milestone Ledger

## Current Mission Status
- **Active Mission:** **GhostEnvelope v2 — Ephemeral Deniable Envelopes (`GE-EDE`)**
- **v1 Baseline (`GE-MASTER`):** **100% COMPLETED, MERGED & LIVE** (`main` @ `bbb1768`, PRs #1–#6 merged, `ci` run `48249843718` green across Chromium/Firefox/WebKit, live GitHub Pages deployed via `deploy-pages` run `48252805106` at `https://djshellshoxxx.github.io/ghostenvelope/`).
- **Current Phase:** **Phase 0 — Repository Reconciliation & Developer-Ready Specifications** (branch `spec/ge-v2-ede` from `bbb1768`).
- **External Professional Audit Status:** Internal automated & independent agentic red-team/blue-team audits are part of this mission; independent third-party external professional cryptographic audit remains an explicit release blocker for life-safety / nation-state high-stakes claims.

---

## v2 Phased Execution Roadmap & Parallel Worker Ownership Plan

| Wave / Phase | Branch / PR | Workstream & Exclusive File Ownership | Status |
| --- | --- | --- | --- |
| **Phase 0** | `spec/ge-v2-ede` (PR #7) | Specs (`ARCHITECTURE`, `CRYPTOGRAPHIC_SPEC`, `ENVELOPE_FORMAT`, `EXPIRATION_POLICY`, `CARRIER_FORMATS`, `METADATA_PROFILES`, `THREAT_MODEL`, `TEST_PLAN`, `COMPATIBILITY_MATRIX`, `OSS_RESEARCH`, `SECURITY.md`, ledgers) + Independent Spec/Security Review (`516ec46d`: 16/16 resolved) | **COMPLETE (Design Gate PASSED)** |
| **Wave 1 (Phases 1–3)** | `feat/ge-v2-core` (PR #8) | **Agent A (Crypto/Deniable):** `src/shared/*`, `src/envelope/deniable.ts`, `src/envelope/{format,seal,open,index}.ts`, `tests/deniable*.test.ts`, `tests/independent-v2-decoder.ts`<br>**Agent B (Policy Core & Store):** `src/policy/*`, `src/policy-store/*`, `tests/policy*.test.ts`<br>**Agent C (Metadata & Profiles):** `src/metadata/*`, `tests/metadata*.test.ts` | **READY TO START** |
| **Wave 2 (Phases 4–6)** | `feat/ge-v2-carriers` (PR #9) | **Agent D (ImageOps & PNG/BMP):** `src/carriers/image-ops.ts`, `src/bmp/*`, `src/stego/{pixel-ges1,png-stego,bmp-stego}.ts`, `src/png/codec.ts`, `tests/bmp*.test.ts`<br>**Agent E (JPEG & DCT Stego):** `src/jpeg/*`, `src/stego/jpeg-stego.ts`, `tests/jpeg*.test.ts`<br>**Agent F (Unified Carriers & Workers):** `src/carriers/{types,adapters,future-interfaces,index}.ts`, `src/workers/*`, `tests/carriers*.test.ts` | Queued (after Wave 1) |
| **Wave 3 (Phases 7–8)** | `feat/ge-v2-ui-extract` (PR #10) | **Agent G (Standalone Extractor & Multi-Page Build):** `extract.html`, `src/extract-main.ts`, `vite.config.ts`, `scripts/{check-boundaries,check-dist,build-offline}.mjs`, `tsconfig.build.json`<br>**Agent H (Create/Open/Profiles/Metadata/Policy UI & Help):** `src/ui/**`, `src/help/**`, `src/main.ts` | Queued (after Wave 2) |
| **Wave 4 (Phases 9–18)** | `feat/ge-v2-qualification` (PR #11) | Security & Bug Audits (Phases 9–10), 13-Harness Fuzz Campaign (Phase 11), Stress Suite (Phase 12), Multi-Browser + Tor + I2P HTTP E2E (Phases 13–15), Independent Red-Team Audit (Phase 16), Independent Blue-Team Audit & Remediation Loop (Phase 17), GitHub Pages & Offline Release Verification (Phase 18) | Queued (after Wave 3) |

---

## Completed Milestones Ledger

| Milestone | PR / SHA | Summary | Verification Evidence |
| --- | --- | --- | --- |
| `GE05-A` | PR #1 (`59c0f26`), PR #2 (`95f6c7c`) | Bounded PNG preflight validator, ESM packaging, structure-aware fuzzing | 92 tests passing, CI green |
| `GE05-B` | PR #3 (`022e7b6`, merged `2805572`) | Bounded IDAT/scanline inflate (`pako@3.0.3`, 32 KiB scratch), cancellable module worker lifecycle | 190/190 tests, 3-browser Playwright 11/11 each |
| `v1 Phase 1 (GE00)` | PR #4 (`77d6ccb`, merged `07fd9df`) | Frozen v1 specifications & dual independent design review reconciliation | CI green, Design Gate passed |
| `v1 Phase 2 (GE01)` | PR #5 (`de6e3a8`) | Static Vite 7 foundation, strict `<meta CSP>`, CDL WCAG 2.2 AA shell, `check:boundaries`, `check:dist` | CI green, 0 npm audit vulns |
| `v1 Phases 3–9` | PR #6 (merged `bbb1768`) | Complete v1 app (`GENV` v1, RFC 9106/9180 KATs, PNG `GES1`, `GhostPay@79389d42`, 26-topic Help, 6 WCAG AA views, offline bundles, live GitHub Pages) | `387/387` tests, `14,200+` fuzz runs, 3-browser CI (`48249843718`), live Pages (`48252805106`) |
| `v2 Phase 0 (Start)` | `spec/ge-v2-ede` (base `bbb1768`) | Architecture reconciliation (opt-in storage isolation, `GENV` v2 dual-compartment deniable spec, PNG/BMP/JPEG carriers, metadata profiles, I2P non-secure HTTP audit, standalone `extract.html`) | Clean `main` baseline verified (`387/387` passing); independent spec review pending |
