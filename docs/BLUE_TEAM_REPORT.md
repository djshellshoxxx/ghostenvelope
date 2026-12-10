# GhostEnvelope v2 — Independent Blue-Team Defensive Verification Report

**Phase:** Phase 17 — Independent Defensive Blue-Team Verification & Remediation Loop  
**Target Repository:** `/home/antigravity/djshellshoxxx/ghostenvelope`  
**Branch:** `feat/ge-v2-ui-extract` (Wave 4 remediations applied on top of `a595cd7`)  
**Reviewers (Independent AI-Assisted Defensive Verification Chain):**
1. Initial Full Defensive Verification Reviewer (`5d25b36e`, zero v2 code authored)
2. First Sign-Off Verifier (`3c3a221a`, zero v2 code authored — identified `BT-01-R1` & `BT-01-R2`)
3. Final Sign-Off Verifier (`054599c0`, zero v2 code authored — identified 1-step shadowed regression Counterexamples A/B and verified final closure -> **PASS**)

**Final Verdict:** **PASS** — **0 release-blocking findings remaining** (28/28 Phase 9–16 security/bug/red-team remediations + 4/4 Blue-Team defensive findings `BT-01` [incl. `BT-01-R1`/`BT-01-R2`], `BT-02`, `BT-03`, `BT-04` verified closed with automated regression tests).

> [!IMPORTANT]
> **Mandatory AI-Assisted Review Disclaimer:**  
> This report documents an **internal, AI-assisted defensive blue-team verification** performed via independent code review, concurrency interleaving proofs, and automated test/fuzz/E2E verification. It is **NOT** a third-party external professional cryptographic audit or formal security certification. Users requiring certification for high-stakes or life-safety workloads must await an independent external human cryptographic audit.

---

## 1. Scope & Verification Summary

The Phase 17 Blue-Team review independently audited every remediation from:
- **Phase 9–10 Security & Bug Audit (`d0792e7d`):** `SEC-01..06`, `BUG-01..08` (14 findings)
- **Phase 16 Independent Red-Team Assessment (`92aa7822`):** `RT-01..14` (14 findings)
- **Blue-Team Root-Cause & Defensive Architecture Audit:** Cross-tab lease-settle CAS monotonicity & crash/quota recovery, metadata provenance sensitivity, reverse-proxy clickjacking defense-in-depth, dependency pinning, CSP & bundle isolation, and regression test fidelity.

| Review Cycle | Outcome | Findings / Residual Gaps Identified | Disposition |
| --- | --- | --- | --- |
| **Pass 1 (`5d25b36e`)** | `CONDITIONAL` (27/28 PASS) | `BT-01` (High: losing multi-use CAS writer resurrecting concurrently revoked/deleted DWK or regressing `usedCount`), `BT-02` (Info/Note: single-use RT-01 confirmed strong), `BT-03` (Low: 8 additional provenance/watermark PNG text keywords in `SENSITIVE_TEXT_KEY_RE`), `BT-04` (Info: explicit reverse-proxy `frame-ancestors 'none'` & `X-Frame-Options: DENY` headers in `SECURITY.md`) | Remediated `BT-01`, `BT-03`, `BT-04` + added tests |
| **Pass 2 (`3c3a221a`)** | `FAIL` on `BT-01` only (`BT-03`/`BT-04` PASS) | `BT-01-R1` (3-tab settle-window race where `evaluateCasVerification` returned early on `observed` mismatch and `store.ts` gated reconciliation on `observed.leaseTabId === this.tabId`), `BT-01-R2` (`stillOurWrite` colliding with same-tab `revokePolicy` portable tombstone and `[removed, revoked]` deleting portable tombstone) | Fixed `evaluateCasVerification` scan order, tightened `stillOurWrite` to exact `serializedNext` equality, removed `leaseTabId` gate, guarded `purgePersistentDeviceKey` `removeItem` fallback for portable ledgers, added tests |
| **Pass 3 (`054599c0` Round 1)** | `FAIL` on 1 narrow edge (`BT-01-R1` 1-step) | 1-step `usedCount` regression (`k -> k-1`, Tab D writes `k`) when `!stillOurWrite` skipped Branch 3 (`k > k` false), permitting `maxExtractions + 1` in Counterexamples A (`t_B < t_D`) & B (`t_D < t_B`); plus minor `!sawRemoved` stale-skip note and `deleteDeviceKey()` portable quota guard consistency | Added `maxForeignUsedCountBeforeWrite`, `nonStaleForeignRecords`, `shadowedRegression` fail-closed `+1` charging, `!sawRemoved &&` stale-skip guard, `deleteDeviceKey()` quota guard, and Counterexamples A/B + `[revoked, removed]` + portable quota tests |
| **Pass 4 (`054599c0` Final Sign-Off)** | **PASS** | **0 release-blocking residual gaps** across all 28 Phase 9–16 findings and all Blue-Team findings (`BT-01`/`R1`/`R2`, `BT-03`, `BT-04`) | **VERIFIED CLOSED** |

---

## 2. Independent Verification Matrix

### 2.1 Phase 16 Red-Team Remediations (`RT-01` – `RT-14`)

| ID | Original Severity | Blue-Team Verification | Verified Files & Regression Coverage |
| --- | --- | --- | --- |
| `RT-01` | HIGH | **PASS** (hardened further via `BT-01`/`BT-01-R1`/`BT-01-R2`) | `src/policy/evaluate.ts`, `src/policy-store/store.ts`, `tests/policy.test.ts` (`RT-01`, `BT-01` Variants A/B, `BT-01-R1` 3-tab revoke/remove + 2-step + 1-step Counterexamples A/B, `BT-01-R2`) |
| `RT-02` | MEDIUM | **PASS** | `src/ui/views/create-view.ts` (`Minimum Compartment Bucket Size` selector + World 0/1 size-mismatch warning) |
| `RT-03` | MEDIUM | **PASS** | `src/ui/views/create-view.ts` (prominent warning when Primary X25519 recipients paired with password-only decoy) |
| `RT-04` | MEDIUM | **PASS** | `src/metadata/inspector.ts` (strict 7-bit printable ASCII custom keywords + NFKD `compactKey()` + expanded fabrication denylist), `src/metadata/png-meta.ts`, `tests/metadata.test.ts` (`RT-04`) |
| `RT-05` | MEDIUM | **PASS** | `src/policy-store/store.ts` (`purgeIfRecordDeadUnderCorruptedHwm`, skip `__hwm` on `expiresAtMs === 0`), `tests/policy.test.ts` (`RT-05`) |
| `RT-06` | MEDIUM | **PASS** | `src/jpeg/encoder.ts` (streaming `8×8`/`16×16` MCU RGB -> YCbCr -> FDCT -> quantize eliminating 384 MiB temp `Float64Array` planes), `tests/jpeg.test.ts` (`RT-06` bit-for-bit parity) |
| `RT-07` | MEDIUM | **PASS** | `src/metadata/inspector.ts` (`\r\n`/`\r` -> `\n` normalization; graceful drop of forbidden control/oversized/excess chunks), `tests/metadata.test.ts` (`RT-07 + BUG-01`) |
| `RT-08` | MEDIUM | **PASS** | `src/help/diagrams.ts`, `README.md`, `tests/help.test.ts` (`RT-08`) |
| `RT-09` | LOW | **PASS** | `src/policy-store/store.ts` (`resolveDeviceKey` zero `__hwm` write side effects), `tests/policy.test.ts` (`RT-09`) |
| `RT-10` | LOW | **PASS** | `src/envelope/deniable.ts` (`finally` zeroing of `resolvedDeviceKey`), `tests/deniable.test.ts` (`RT-10`) |
| `RT-11` | LOW | **PASS** | `src/ui/state.ts` (`pagehide` + `pageshow` persisted bfcache wipe), `src/policy-store/store.ts` (`isPolicyExpiredNow`), `src/ui/views/{open,ghostpay}-view.ts`, `src/extract-main.ts`, `tests/policy.test.ts` (`RT-11`) |
| `RT-12` | LOW | **PASS** | `src/ui/views/verify-view.ts` (explicit warning before consuming single-use/limited envelopes) |
| `RT-13` | LOW | **PASS** | `src/metadata/png-meta.ts` (`truncatedFieldCount` + post-cap `hasSensitiveFields`), `src/jpeg/decoder.ts` (duplicate `APP1 Exif` & `COM` warnings), `tests/metadata.test.ts` & `tests/jpeg.test.ts` (`RT-13`) |
| `RT-14` | INFO | **PASS** (expanded via `BT-04`) | `src/envelope/deniable.ts` JSDoc, `SECURITY.md` reverse-proxy `frame-ancestors 'none'` / `X-Frame-Options: DENY` guidance |

### 2.2 Phase 9–10 Security & Bug Audit Remediations (`SEC-01..06`, `BUG-01..08`)

All 14 remediations were independently verified closed (`SEC-01` mid-Argon2id cancellation race in `crypto-worker.ts`, `SEC-02` `handleLookupDeviceKeyRpc` DWK zeroization, `SEC-03` pre-baseline delayed storage event filtering, `SEC-04` JS/TS lexer upgrade in `scripts/check-boundaries.mjs`, `SEC-05` `inspectStorageHealth()` corrupted-storage recovery UI, `SEC-06` `verifyConfirmOpen` re-entrancy lock, `BUG-01..08` across PNG/EXIF/JPEG/UI/Policy rollback).

### 2.3 Blue-Team Newly Identified & Closed Defensive Hardening (`BT-01` – `BT-04`)

| ID | Severity | Root Cause & Defensive Control Implemented | Verification Status |
| --- | --- | --- | --- |
| `BT-01` (+ `BT-01-R1`, `BT-01-R2`) | HIGH | **Root Cause:** Under multi-use (`maxExtractions > 1`) cross-tab CAS contention without `navigator.locks` (required for HTTP-only `.i2p`), a stalled losing writer could overwrite a concurrent revocation/deletion/increment with a stale record; and a 3rd tab reading that regressed/resurrected record during the 50 ms settle window could escape reconciliation or cause a 1-step `usedCount` regression permitting `maxExtractions + 1`. Separately, loose `stillOurWrite` matching risked colliding with a same-tab portable revocation tombstone.<br>**Defensive Control:** (1) `evaluateCasVerification` unconditionally scans all `foreignEvents` before `observed` mismatch returns; (2) `executePersistentClaimAttempt` snapshots `maxForeignUsedCountBeforeWrite`, matches `stillOurWrite` via exact serialized string equality, guards pre-baseline stale skips with `!sawRemoved`, purges resurrected DWKs even across 3-tab settle-window handoffs, preserves portable tombstones across same-tab `revokePolicy` / `[removed, revoked]` / `[revoked, removed]`, and detects 1-step & multi-step `shadowedRegression` charging fail-closed `Math.min(maxExtractions, baseWatermark + 1)` with DWK purge; (3) `revokePolicy`, `deleteDeviceKey`, and `purgePersistentDeviceKey` uniformly guard quota `removeItem` fallbacks to device-bound/DWK-bearing records. | **PASS** (`054599c0` Final Sign-Off; `tests/policy.test.ts` `BT-01` Variants A/B, `BT-01-R1` 3-tab revoke/remove + 2-step + 1-step Counterexamples A/B, `BT-01-R2`) |
| `BT-03` | LOW | **Root Cause:** `SENSITIVE_TEXT_KEY_RE` in `src/metadata/png-meta.ts` omitted 8 provenance/attestation/watermark keywords compared to `inspector.ts`.<br>**Defensive Control:** Unified all 10 provenance/watermark keywords (`C2PA`, `JUMBF`, `SynthID`, `Content-Authenticity`, `Content_Credential`, `Provenance`, `Attestation`, `Notary`, `Signature`, `Watermark`) into `SENSITIVE_TEXT_KEY_RE` so safe defaults strip them automatically. | **PASS** (`3c3a221a` & `054599c0`; `tests/metadata.test.ts` `BT-03`) |
| `BT-04` | INFO | **Root Cause:** Static GitHub Pages `<meta CSP>` cannot enforce HTTP-only `frame-ancestors 'none'`, relying on JS top-frame busting when JS is enabled.<br>**Defensive Control:** Added explicit reverse-proxy deployment guidance in `SECURITY.md` recommending HTTP `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` for self-hosted and I2P eepsite deployments. | **PASS** (`3c3a221a`) |

---

## 3. Residual Risks & Explicit Non-Claims (Carried Transparently to Release)

1. **Offline Expiration Threat Boundary:** Offline expiration timestamps, extraction counts, and local revocation are **best-effort local controls** enforced inside the honest browser profile; a recipient controlling the OS clock, filesystem backups, or browser profile can bypass portable policies or restore backed-up device keys.
2. **Deniability Scope:** `GENV` v2 provides single-snapshot wire indistinguishability between World 0 and World 1 (when matching bucket size and protection modes are used) — NOT VeraCrypt-equivalent multi-snapshot deniability or protection against endpoint forensics on the creator's device.
3. **HTTP-Only `.i2p` Pure-JS AES Timing Caveat:** When `crypto.subtle` is absent in non-secure HTTP contexts, `@noble/ciphers/aes.js` software AES-256-GCM lacks constant-time hardware AES-NI guarantees (disclosed in UI & docs; `XChaCha20-Poly1305` is offered as a software constant-time option).
4. **Steganography Limits:** PNG (`GES1`), BMP (`GES1`), and JPEG (`GEJ1`) steganography are NOT forensically undetectable against statistical steganalysis and do NOT survive lossy recompression, resizing, or social-media transcoding.
5. **Qualification Environment Gaps:** Real Windows/macOS/iOS/Android devices, real Safari, real Tor Browser binaries, and live I2P routers remain honestly marked `UNVERIFIED (Environment Unavailable)` in [`docs/COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md).
6. **External Audit Blocker:** Independent third-party human cryptographic certification remains an explicit prerequisite before high-stakes / life-safety use.

---

## 4. Final Hardening Audit Addendum (Phases 1–6: `4619c01`, `3b1304f`, `e52e564`)

Following PR #10 merge (`2708f27`), branch `feat/ge-v2-final-hardening-audit` (`2.0.0-alpha.1`) added structural defensive and supply-chain controls verified across CI and 3-browser Playwright runs:

- **Compiler-AST Module & Global Boundary Gate (`scripts/check-boundaries.mjs`):** Replaced lexer-only scanning with TypeScript `ts.createSourceFile` AST traversal across all `89` modules under `src/`, checking static/dynamic/type/`new Worker(...)` specifiers, dot/bracket property accesses, and transitive BFS isolation confirming `src/extract-main.ts` never pulls in `{create,help,about,verify,ghostpay}-view.ts`. Paired with `eslint.config.mjs` `no-restricted-globals` banning `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `BroadcastChannel`, `SharedWorker`, `indexedDB`, and `sessionStorage` across `src/**/*.ts`.
- **Mandatory SHA-384 Subresource Integrity (`vite.config.ts` & `scripts/check-dist.mjs`):** Build-time injection + verification of `integrity="sha384-..."` and `crossorigin="anonymous"` on all `<script>`, `<link rel="stylesheet">`, and worker `<link rel="modulepreload">` tags across both `index.html` and `extract.html`, plus zero-sourcemap enforcement.
- **Exact Supply-Chain Pinning & Action SHA Pinning (`package.json`, `scripts/check-licenses.mjs`, `.nvmrc`, `.github/workflows/{ci,pages,release}.yml`):** Exact-pinned all `4` production dependencies and all `8` devDependencies (`npm ci --ignore-scripts` + lockfile `integrity` enforcement + Node `22` `.nvmrc`), and pinned all GitHub Actions in `ci.yml`, `pages.yml`, and `release.yml` to verified 40-char commit SHAs.
- **Pure-Node Deterministic Offline Packager (`scripts/build-offline.mjs`):** Replaced OS `tar`/Python helpers with pure-Node POSIX ustar `.tar.gz` and `.zip` builders plus an inner 14-file `ghostenvelope-offline/MANIFEST.sha256`, verified byte-identical across consecutive builds (`diff -u` exit `0`) and boot-tested in Playwright after extracting both `.tar.gz` and `.zip`.
- **AI-Assisted Engineering Boundary:** All Phase 1–7 defensive verifications remain internal AI-assisted reviews and automated harnesses; GhostEnvelope has **NOT** yet undergone an independent external third-party human cryptographic firm audit.

