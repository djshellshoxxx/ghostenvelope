# GhostEnvelope Security & Bug Findings Ledger

**Policy:** Every confirmed security or bug finding (from Phase 0 review, Phase 9 Security Audit, Phase 10 Bug Audit, Phase 16 Red-Team, and Phase 17 Blue-Team) MUST record: ID, Severity, Component, Reproduction/Evidence, Impact, Remediation, Regression Test, and Verification Status. No finding may be dismissed without documented justification.

---

## Historical v1 Audits (Merged @ `bbb1768`)
- **v1 Phase 1 Design Review:** 10 Blockers, 13 Highs, 13 Mediums, 8 Lows -> **100% resolved before v1 coding.**
- **v1 Wave A Independent Audit:** 0 Critical, 0 High, 3 Medium, 5 Low -> **8/8 remediated with regression tests (`e0089a9`).**
- **v1 Phase 8 Independent Audit:** 0 Critical, 4 High, 8 Medium, 5 Low -> **17/17 remediated with regression tests (`bbb1768`).**

---

## v2 (`GE-EDE`) Findings Log

### Phase 0 Independent Design Gate Review (`516ec46d`, Branch `spec/ge-v2-ede`)
**Verdict:** 5 Blocker, 5 High, 3 Medium, 3 Low -> **16/16 Reconciled & Closed Before Writing v2 Application Code.**

| ID | Severity | Component | Finding Summary | Resolution | Status |
| --- | --- | --- | --- | --- | --- |
| `P0-B1` | BLOCKER | `ARCHITECTURE.md`, `CRYPTOGRAPHIC_SPEC.md`, `EXPIRATION_POLICY.md` | Workers lack `localStorage` and importing `src/policy/` would leak `store.ts` into worker chunks. | Split pure `src/policy/` from top-level `src/policy-store/` (`assets/policy-store-*.js`); specified two-phase `crypto-worker.ts` ↔ `client.ts` RPC (`resolveDeviceKey`, `claimPolicy`) checking `AppSession` RAM then `PolicyStore`. | **RESOLVED** |
| `P0-B2` | BLOCKER | `CRYPTOGRAPHIC_SPEC.md` | Device-bound slots lacked mandatory `keyCommit` check; multi-match unwrap, overlapping X25519 keys, HPKE constant-count shuffle, and `sharedArgon2` in `hpkeAad` underspecified. | Mandated `keyCommit` on BOTH portable & device-bound slots, constant-count scan across both slots / all `2*H` shuffled HPKE slots, uniform fail-closed on multi-match, duplicate/overlapping X25519 rejection, and `sharedArgon2` in `hpkeAad`. | **RESOLVED** |
| `P0-B3` | BLOCKER | `EXPIRATION_POLICY.md`, `ENVELOPE_FORMAT.md` | Separate `policyId`/`deviceKeyId` broke single-key CAS; base64url length 44 vs 43 off-by-one; cross-compartment key sharing not forbidden. | Unified `policyId === deviceKeyId` (verified in `innerHeader` v2), switched to 64-char hex `deviceKeyHex`, mandated independent per-compartment `policyId`/`DWK`. | **RESOLVED** |
| `P0-B4` | BLOCKER | `METADATA_PROFILES.md` | 6 camera presets (`20–26 Mpx`) exceeded `maxPixels = 16,000,000`. | Capped all presets `<= 16 Mpx` (`4800×3200` 3:2, `4480×3360` 4:3) while preserving exact sensor aspect ratios. | **RESOLVED** |
| `P0-B5` | BLOCKER | `ENVELOPE_FORMAT.md` | Pre-crypto error code `MALFORMED_ENVELOPE` contradicted v1 frozen `UNSUPPORTED_FORMAT` before `"GENV"`. | Aligned §5 Steps 1–3 with frozen `GENV` v1 (`UNSUPPORTED_FORMAT` for non-`Uint8Array`, `SharedArrayBuffer`, `<4` B, or non-`"GENV"`). | **RESOLVED** |
| `P0-H1` | HIGH | `EXPIRATION_POLICY.md` | Synchronous immediate re-read in CAS is a same-turn no-op across tabs. | Replaced with bounded `50 ms` async lease-settle window + live `window "storage"` listener + deterministic tie-break. | **RESOLVED** |
| `P0-H2` | HIGH | `EXPIRATION_POLICY.md`, `ENVELOPE_FORMAT.md`, `ARCHITECTURE.md`, `SECURITY.md` | Zero-storage vs manual revocation contradiction; missing `R===null` init, `__hwm` write-back/corruption check, and `expireOnSessionEnd => isDeviceBound` wire invariant. | Reconciled to zero-write default with fail-open read-only revocation check; specified `R===null` init, `__hwm` write-back/corruption fail-closed, `(policyFlags & 0x08) => (policyFlags & 0x04)`, and single-tab volatile RAM scope. | **RESOLVED** |
| `P0-H3` | HIGH | `CRYPTOGRAPHIC_SPEC.md`, `EXPIRATION_POLICY.md`, `THREAT_MODEL.md` | Undisclosed offline password-verification oracle on deleted device-bound / reloaded session-only `wrappedSlotSecret`. | Explicitly documented trade-off across Crypto Spec, Expiration Policy, and Threat Model (`TM-27`). | **RESOLVED** |
| `P0-H4` | HIGH | `CARRIER_FORMATS.md`, `TEST_PLAN.md` | BMP `BI_BITFIELDS` mask offset bounds & `48 MiB` cap < `16 Mpx` 32-bit BMP (`61 MiB`). | Enforced `bfOffBits >= 14 + biSize + extraMaskBytes`, 16-bit 5-5-5 / contiguous masks / `LCS_sRGB`, raised `APP_BMP_LIMITS.maxFileBytes = 65 MiB` (`TEST_PLAN` `66 MiB`). | **RESOLVED** |
| `P0-H5` | HIGH | `CARRIER_FORMATS.md` | JPEG `maxMcuBlocks=400k` < `16 Mpx` 4:4:4 (`750k`); `|c|>=2` lacked `<=1023` Baseline cap; `GEJ1` traversal/salt/validation underspecified. | Raised `maxTotalDctBlocks = 800_000`, capped eligible Y-AC `2 <= |c| <= 1023`, pinned Direct-vs-Transcode criteria, block raster order, `GEJ1-PERM\0` salt, and 10-step extraction validation. | **RESOLVED** |
| `P0-M1` | MEDIUM | `ENVELOPE_FORMAT.md`, `ARCHITECTURE.md` | Missing HPKE-only v2 seal, `MAX_GENV_V2_ENVELOPE_BYTES`, v2 `paddingLength` uncapped rule, `2×` seal timeout, and v2 API shapes. | Added `ENVELOPE_FORMAT.md` §6 and updated `ARCHITECTURE.md` §1 #5. | **RESOLVED** |
| `P0-M2` | MEDIUM | `ARCHITECTURE.md` | Missing explicit existence assertions for `extract.html` and `assets/policy-store-*.js` in `check-dist.mjs` / `build-offline.mjs`. | Added explicit fail-closed existence checks and `extract-main` boundary rules in `ARCHITECTURE.md` §3.1. | **RESOLVED** |
| `P0-M3` | MEDIUM | `METADATA_PROFILES.md` | `origin` vs `status` field mismatch, `gAMA` omission, uncompressed `iTXt` reading, post-transform EXIF consistency. | Reconciled `status`, added `gAMA` & uncompressed `iTXt` (`compressionFlag===0`), mandated `Orientation=1` & synced dims/DPI. | **RESOLVED** |
| `P0-L1` | LOW | `ARCHITECTURE.md` | Mermaid DAG edges out of sync with §3.1 boundary table. | Synced Mermaid DAG and kept `src/png/` decoupled from `src/metadata/`. | **RESOLVED** |
| `P0-L2` | LOW | `TEST_PLAN.md`, `ARCHITECTURE.md` | Oversized envelope/BMP stress numbers & carrier-neutral worker error text. | Updated to `66 MiB` BMP / `133 MiB` envelope and added carrier-neutral worker error guidance. | **RESOLVED** |
| `P0-L3` | LOW | `CARRIER_FORMATS.md` | Empty-string `placementKey: ""` ambiguity. | Specified `undefined` -> Mode 0; `""` or invalid UTF-8 -> fail-closed `INVALID_KEY`. | **RESOLVED** |
