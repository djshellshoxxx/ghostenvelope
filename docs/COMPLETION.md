# GhostEnvelope v2 — Mission Completion Checklist

**Mission:** GhostEnvelope: Ephemeral Deniable Envelopes (`GE-EDE`)  
**Baseline:** `main` @ `bbb1768` (`1.0.0-alpha.1` live on GitHub Pages)  
**Policy:** No item may be checked `[x]` without verified command output or artifact evidence recorded in [`TEST_RESULTS.md`](TEST_RESULTS.md).

## Phase 0 — Reconciliation & Specifications
- [x] All developer-ready specifications updated/created (`ARCHITECTURE.md`, `THREAT_MODEL.md`, `CRYPTOGRAPHIC_SPEC.md`, `ENVELOPE_FORMAT.md`, `CARRIER_FORMATS.md`, `METADATA_PROFILES.md`, `EXPIRATION_POLICY.md`, `SECURITY.md`, `TEST_PLAN.md`, `COMPATIBILITY_MATRIX.md`, `OSS_RESEARCH.md`, `ACTIVE_WORK.md`, `COMPLETION.md`, `HANDOFF.md`)
- [x] Independent Spec & Security Consistency Review completed (`516ec46d`: 5 Blocker, 5 High, 3 Medium, 3 Low — 16/16 reconciled before coding)

## Phases 1–3 — Cryptographic Foundation, Deniable Envelopes & Offline Expiration
- [ ] AES-256-GCM primary (`0x02`, Web Crypto + `@noble/ciphers` fallback) & XChaCha20-Poly1305 (`0x01`) verified with KATs & 3-way parity
- [ ] Argon2id strict bounds (`19 MiB..128 MiB`, `t=2..6`, `m*t <= 393216`) & UTF-8 password rules verified
- [ ] `GENV` v2 fixed dual-compartment deniable envelopes implemented with 100% `GENV` v1 compatibility preserved
- [ ] Independent confidential & decoy message authentication + uniform `AUTHENTICATION_FAILED` + non-destructive wrong-password behavior verified
- [ ] All 8 expiration modes + 10 duration presets + isolated `src/policy/store.ts` (`assets/policy-store-*.js`) + password-portable vs device-bound enforcement + 14-scenario test matrix verified

## Phases 4–6 — PNG, BMP & JPEG Carriers + Metadata Compatibility Profiles
- [ ] PNG carrier enhanced with pure-TS resize/crop, compression settings, clipboard import, and metadata profile injection (190 GE05-A/B tests preserved)
- [ ] Versioned Metadata Compatibility Profile Registry covering all Camera/Mobile, Editor, AI, and Generic/Custom workflows + Metadata Inspector + safe-default GPS/serial scrubber + anti-fabrication guard implemented and verified
- [ ] BMP carrier (`1/4/8/16/24/32`-bit, `BI_RGB`/`BI_BITFIELDS`, top-down/bottom-up, `GES1` LSB) implemented and qualified
- [ ] JPEG carrier (Baseline `SOF0` / Extended `SOF1` / Progressive `SOF2`, EXIF orientation/metadata, `GEJ1` quantized Y-channel AC DCT `|c| >= 2` magnitude-LSB + RGBA8↔DCT transcoder) implemented and qualified
- [ ] Developer-ready future carrier interfaces defined for WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4, WebM, PDF

## Phases 7–8 — Standalone Extractor & Accessible UI
- [ ] Standalone `extract.html` + `src/extract-main.ts` built with strict CSP, top-frame guard, offline bundle inclusion, and zero Create-workflow bloat
- [ ] Full responsive WCAG 2.2 AA Circuit Drift Labs UI upgraded with Decoy Settings, Expiration Settings, Local Policy/Key Manager, Carrier Format/Resize/Crop controls, Image Export Profiles, Metadata Inspector, and Clipboard Import

## Phases 9–18 — Qualification, Audits & Publication
- [ ] Phase 9 Comprehensive Security Audit complete (`SECURITY_FINDINGS.md`)
- [ ] Phase 10 Comprehensive Bug Audit complete (`SECURITY_FINDINGS.md`)
- [ ] Phase 11 Comprehensive Fuzz Testing complete across all 13 harnesses (`>= 25,000` seeded runs)
- [ ] Phase 12 Stress Testing complete against documented resource budgets
- [ ] Phase 13 Multi-Browser QA/QC & Cross-Browser Interop complete (`COMPATIBILITY_MATRIX.md` updated with verified vs unverified environments)
- [ ] Phase 14 Tor Browser Standard/Safer/Safest qualification complete
- [ ] Phase 15 I2P HTTP-only non-secure-context qualification complete
- [ ] Phase 16 Independent Red-Team Audit complete (`RED_TEAM_REPORT.md`)
- [ ] Phase 17 Independent Blue-Team Audit & Remediation Loop complete (`BLUE_TEAM_REPORT.md`)
- [ ] Phase 18 CI checks green across Chromium/Firefox/WebKit, PR merged to `main`, live GitHub Pages (`index.html`, `extract.html`, `offline/SHA256SUMS.txt`) verified
