# GhostEnvelope v2 — Independent Red-Team Adversarial Assessment Report

**Phase:** Phase 16 — Independent Adversarial Red-Team Review  
**Target Repository:** `/home/antigravity/djshellshoxxx/ghostenvelope`  
**Branch / Commit Audited:** `feat/ge-v2-ui-extract` @ `a595cd7`  
**Assessor Role:** Independent AI-Assisted Red-Team Reviewer (`92aa7822`, zero v2 code authored by assessor)  
**Assessment Methodology:** White-box adversarial code inspection, protocol/cryptographic proof checking, concurrency interleaving analysis, parser/codec edge-case modeling, DOM/worker-RPC boundary auditing, and security-claim verification across all 7 Phase 16 red-team surfaces.

> [!IMPORTANT]
> **Mandatory AI-Assisted Review Disclaimer:**  
> This report documents an **internal, AI-assisted adversarial red-team review** conducted via static code inspection and threat modeling. It is **NOT** a third-party professional cryptographic audit, penetration test, or formal security certification. Passing internal AI-assisted red-team/blue-team reviews does not substitute for an independent external professional audit prior to protecting high-stakes or life-safety secrets.

---

## 1. Executive Summary

GhostEnvelope v2's core cryptographic wire protocol (`GENV` v1/v2), bounded PNG/BMP/JPEG/EXIF parsers, GhostPay schema/signature validation, and DOM/CSP isolation (`textContent`-only rendering, zero `innerHTML`, `connect-src 'none'`, strict worker reply validators) demonstrate strong defensive engineering. **No `CRITICAL` vulnerabilities** (such as AEAD forgery, `keyCommit` bypass, partial plaintext release prior to authentication, XSS, or remote network escape) were found.

Adversarial analysis identified **1 `HIGH`**, **7 `MEDIUM`**, **5 `LOW`**, and **1 `INFO`** concrete findings across the 7 red-team surfaces:

| Severity | Count | Finding IDs |
| --- | ---: | --- |
| **CRITICAL** | 0 | — |
| **HIGH** | 1 | `RT-01` |
| **MEDIUM** | 7 | `RT-02`, `RT-03`, `RT-04`, `RT-05`, `RT-06`, `RT-07`, `RT-08` |
| **LOW** | 5 | `RT-09`, `RT-10`, `RT-11`, `RT-12`, `RT-13` |
| **INFO** | 1 | `RT-14` |
| **Total** | **14** | `RT-01` – `RT-14` |

### Attack Surface Coverage Matrix

| # | Red-Team Surface | Findings | Overall Assessment |
| --- | --- | --- | --- |
| 1 | **Confidentiality & Authentication Bypass** | `RT-09` (Low), `RT-10` (Low), `RT-14` (Info) | Strong core crypto; no forgery/bypass/partial plaintext leak; minor pre-`keyCommit` DWK lookup side effects & direct-caller DWK wipe omission. |
| 2 | **Deniable-Encryption Distinguishing Attacks** | `RT-02` (Med), `RT-03` (Med) | Wire crypto & slot shuffling are solid, **but** UI workflows break World 0 vs World 1 indistinguishability via exposed `slotCapacityBytes` mismatch and password-only decoy + primary HPKE slot mismatch. |
| 3 | **Expiration-Policy Bypass & Local State Manipulation** | `RT-01` (High), `RT-05` (Med), `RT-11` (Low), `RT-12` (Low) | Logic flaw in cross-tab CAS tie-break allows dual extraction on `maxExtractions = 1`; corrupted `__hwm` blocks expired DWK purge & DoSes `never`-expiring portable files; bfcache & GhostPay post-unlock expiry gaps. |
| 4 | **Malicious Carrier Crafting & Parser Exploitation** | `RT-06` (Med), `RT-07` (Med) | Parsers resist OOB, cyclic IFDs, `INT32_MIN`, Huffman Kraft violations, and PNG zip bombs; **but** 16 Mpx JPEG `4:4:4` transcode allocates ~544 MiB peak worker RAM (OOM DoS), and CRLF in valid PNG `tEXt` fails `preserve-safe`. |
| 5 | **Metadata Privacy Bypass & Provenance Abuse** | `RT-04` (Med), `RT-07` (Med), `RT-13` (Low) | Stripped/`preserve-safe` headers rebuild cleanly (zero GPS/MakerNote/serial/thumbnail/XMP/IPTC leak), **but** anti-fabrication guard is bypassable via Latin-1 diacritics/superscripts & uncovered ASCII variants, and inspector truncates >64 PNG fields / secondary JPEG `APP1`/`COM`. |
| 6 | **Browser Isolation, XSS, Worker RPC & Network Escape** | `RT-11` (Low), `RT-14` (Info) | **Zero XSS, zero prototype pollution, zero auto-downloads, zero external network calls** across `index.html`, `extract.html`, workers, and built `dist-web/`. Minor `pagehide` bfcache DOM retention and `<meta CSP>` clickjacking caveat. |
| 7 | **Misleading Security Claims** | `RT-08` (Med) | `SECURITY.md`, `THREAT_MODEL.md`, `COMPATIBILITY_MATRIX.md`, `about-view.ts`, and `help/topics.ts` are candid; **but** rendered Help SVG diagram (`diagrams.ts`) and root `README.md` still state outdated v1 *"Zero persistent browser storage"* claims. |

---

## 2. Detailed Findings

### `RT-01` — Cross-Tab Async Lease-Settle CAS Tie-Break Allows Dual Extraction on `maxExtractions = 1` Envelopes
- **Severity:** `HIGH`
- **Attack Surface:** Surface 3 — Expiration-Policy Bypass & Local State Manipulation
- **Location:** `src/policy/evaluate.ts:1291-1339`, `src/policy-store/store.ts:1325-1476`
- **Exploit Path:** When lexically larger Tab B stalls > 50 ms between `getItem` (`store.ts:1346`) and `setItem` (`store.ts:1421`), Tab A completes its 50 ms settle window and wins (`won: true`). When Tab B resumes, writes `{ usedCount: 1, revSeq: 1, leaseTabId: B }`, and sees Tab A's queued `storage` event (`revSeq: 1, leaseTabId: A`), `currentTabId <= foreign.leaseTabId` evaluates to `false` -> Tab B ALSO returns `{ won: true }` and releases plaintext on a `maxExtractions = 1` envelope.
- **Recommended Defensive Control:** Fail closed (`won: false`) whenever ANY foreign `storage` event arrives during a CAS attempt (`if (foreignEvents.length > 0)`), removing the identical-`revSeq` lexical tie-break winner allowance while preserving 100% HTTP-only `.i2p` compatibility (no `navigator.locks` dependency).

### `RT-02` — Wire `slotCapacityBytes` Size-Bucket Discrepancy Exposes Hidden Compartment Under Coerced Decoy Reveal
- **Severity:** `MEDIUM`
- **Location:** `src/envelope/deniable.ts:1240-1247`, `src/ui/views/create-view.ts:1091-1106, 4932-4938`
- **Exploit Path:** `create-view.ts` never exposes `minSlotCapacityBytes` and does not warn when `computeV2BucketSize(primary) > computeV2BucketSize(decoy)`. Revealing a 120-byte decoy inside a `131,072`-byte bucket reveals World 1 because the UI cannot produce a `131,072`-byte World 0 envelope for a 120-byte note.
- **Recommended Defensive Control:** Add optional `"Minimum Compartment Bucket Size"` selector in `create-view.ts` (available in both World 0 and World 1, passed as `minSlotCapacityBytes`) and display a prominent warning whenever `decoyEnabled` and `primaryBucket > decoyBucket`.

### `RT-03` — Unencrypted `hpkeSlotsPerCompartment` Leaks Hidden X25519 Recipients When Decoy Is Password-Only
- **Severity:** `MEDIUM`
- **Location:** `src/envelope/deniable.ts:1249-1252`, `src/ui/views/create-view.ts:4841-4938`, `src/ui/views/open-view.ts:878-881`
- **Exploit Path:** Creating a World 1 envelope in `create-view.ts` with Primary = X25519/Combined and Decoy = Password-only emits cleartext `hpkeSlotsPerCompartment > 0`, which World 0 password-only UI envelopes never emit.
- **Recommended Defensive Control:** Add a prominent distinguishing warning when combining Primary X25519 recipients with a password-only decoy (or require matching decoy protection mode / warn clearly before sealing).

### `RT-04` — Metadata Anti-Fabrication Guard Bypassable via Latin-1 Diacritics/Superscripts and Uncovered Keyword Variants
- **Severity:** `MEDIUM`
- **Location:** `src/metadata/inspector.ts:72-127, 183-268, 1416-1425, 1458-1479`, `src/metadata/png-meta.ts:65-66, 162-176`
- **Exploit Path:** Latin-1 bytes `0xA1..0xFF` (`"c²pa"`, `"c2pà"`, `"signáture"`) bypass `compactKey()` stripping without NFKD folding; exact-only keys allow `"SerialNo"`, `"DeviceOwner"`, `"LocationName"`, `"GeoTagInfo"`, `"DeviceIMEI"`, `"CaptureUUID"`, `"CAI_Claim"`, `"ContentAuthenticity"`, `"SynthID"`, `"NotaryStamp"`, `"Raw Profile Type exif"`, `"Author"`, `"Artist"`, `"Copyright"`, `"DateTimeOriginal"`; `png-meta.ts` `SENSITIVE_TEXT_KEY_RE` omits several of these identifiers.
- **Recommended Defensive Control:** Restrict custom user metadata keywords to strict 7-bit printable ASCII (`0x20..0x7E`) + NFKD folding in `compactKey()`; expand substring/prefix denylist rules; unify `SENSITIVE_TEXT_KEY_RE` in `png-meta.ts`.

### `RT-05` — Corrupted `ge_policy_v1:__hwm` Prevents Expired `DWK` Purging and Breaks `never`-Expiring Portable Envelopes
- **Severity:** `MEDIUM`
- **Location:** `src/policy-store/store.ts:782-790, 1266-1272, 1352-1359`
- **Exploit Path:** Corrupting `ge_policy_v1:__hwm` causes `resolveDeviceKey` and `executePersistentClaimAttempt` to exit before purging already-expired/revoked `deviceKeyHex`, and blocks `claimReadOnlyPortablePolicy` on `never`-expiring portable files (`expiresAtMs === 0`).
- **Recommended Defensive Control:** Purge expired/exhausted/revoked `deviceKeyHex` against `Date.now()` before returning `POLICY_RECORD_CORRUPTED` when `__hwm` is corrupt; skip `__hwm` read in `claimReadOnlyPortablePolicy` when `policy.expiresAtMs === 0`.

### `RT-06` — Asymmetric Peak RAM Amplification (~544+ MiB) During 16 Mpx JPEG Transcode / FDCT
- **Severity:** `MEDIUM`
- **Location:** `src/jpeg/dct.ts:325-446`, `src/jpeg/encoder.ts:838-886`
- **Exploit Path:** A tiny (< 10 KiB) 1-bit `4000×4000` PNG transcoded to `4:4:4` JPEG allocates three full-image `Float64Array` planes (`384 MiB`) concurrently with RGBA8 (`64 MiB`) and DCT `Int16Array` blocks (`96 MiB`) -> ~544 MiB peak worker RAM.
- **Recommended Defensive Control:** Stream RGB -> YCbCr -> FDCT -> quantize directly in `8×8` (`4:4:4`) or `16×16` (`4:2:0`) MCU strips using reusable 64-element scratch buffers (reducing temporary plane RAM from `384 MiB` to `< 2 KiB`).

### `RT-07` — `preserve-safe` and `preserve-genuine-raw` Fail Export on Valid PNGs Containing CRLF (`\r\n`) or C1 Control Bytes in `tEXt`/`iTXt`
- **Severity:** `MEDIUM`
- **Location:** `src/metadata/png-meta.ts:68-69, 417-425, 684-690`, `src/metadata/inspector.ts:983-1026`
- **Exploit Path:** Windows AUTOMATIC1111/ComfyUI/Photoshop PNGs with `\r\n` newlines in `tEXt` pass inspection and then fail `buildPngAncillaryChunks` (`INVALID_PNG_TEXT`) because `\r` is rejected without normalization.
- **Recommended Defensive Control:** Normalize `\r\n` and `\r` to `\n` in `planMetadataExport()`; strip any field that still contains forbidden control/BiDi bytes (`status: "removed"`) instead of aborting export.

### `RT-08` — Outdated v1 "Zero Persistent Browser Storage" Claims Persist in Rendered v2 Help Diagram and Root `README.md`
- **Severity:** `MEDIUM`
- **Location:** `src/help/diagrams.ts:95, 157, 180, 197, 268, 282`, `README.md:8-16`
- **Exploit Path:** Live Help SVG `TOR_OFFLINE_TRUST_DIAGRAM` states `"Zero persistent browser storage or cookies"`, contradicting v2's opt-in `src/policy-store/` `localStorage` adapter; `README.md` still reflects v1-only capabilities.
- **Recommended Defensive Control:** Update `src/help/diagrams.ts` SVGs and root `README.md` for accurate v2 disclosures.

### `RT-09` — `resolveDeviceKey` Executes Storage Mutations Prior to `keyCommit` Verification
- **Severity:** `LOW`
- **Location:** `src/envelope/deniable.ts:1758-1804`, `src/policy-store/store.ts:807-842`
- **Recommended Defensive Control:** Keep `resolveDeviceKey` free of `__hwm` advancement side effects until full envelope authentication succeeds in `claimPolicy`.

### `RT-10` — Direct Library `openDeniableEnvelope` Does Not Wipe Returned `lookup.deviceKey` Copy
- **Severity:** `LOW`
- **Location:** `src/envelope/deniable.ts:1767-1791, 1924`
- **Recommended Defensive Control:** Wipe `resolvedDeviceKey` inside `openDeniableEnvelope()`'s `finally` block.

### `RT-11` — `pagehide`/bfcache Retains Rendered Plaintext in DOM; `ghostpay-view.ts`/`open-view.ts` Post-Unlock Expiry Gaps
- **Severity:** `LOW`
- **Location:** `src/ui/state.ts:41-50`, `src/ui/views/ghostpay-view.ts:3023-3052, 3424-3451`, `src/ui/views/open-view.ts:827-837, 2313-2336`
- **Recommended Defensive Control:** Call `this.clearSession()` on `pagehide` and `pageshow` (`event.persisted === true`); enforce HWM-aware `isPolicyExpiredNow(expiresAtMs)` before downloads in BOTH `open-view.ts` and `ghostpay-view.ts`, and react to `event.kind === "hwm"`.

### `RT-12` — `verify-view.ts` Silently Consumes Single-Use Extractions (`maxExtractions = 1`) & `session-only` Fallthrough
- **Severity:** `LOW`
- **Location:** `src/ui/views/verify-view.ts:556-585, 1837-1843`, `src/policy-store/store.ts:761-770`
- **Recommended Defensive Control:** Add explicit warning notice in `verify-view.ts` that authenticated verification counts toward local extraction limits and consumes single-use envelopes.

### `RT-13` — Metadata Inspector Truncates Beyond 64 PNG Fields and Ignores Secondary JPEG `APP1`/`COM` Segments
- **Severity:** `LOW`
- **Location:** `src/metadata/png-meta.ts:39, 261-266, 557-560`, `src/jpeg/decoder.ts:1221-1225, 1601-1608, 1644-1660`
- **Recommended Defensive Control:** Track `hasSensitiveFields` and `truncatedFieldCount` beyond the 64-field display cap in `png-meta.ts`, and emit a warning metadata field when duplicate JPEG `APP1 Exif` or `COM` segments exist.

### `RT-14` — Defense-in-Depth Info: Direct Library `openDeniableEnvelope` Unmanaged `maxExtractions` & `<meta CSP>` Clickjacking Reliance on JS
- **Severity:** `INFO`
- **Location:** `src/envelope/deniable.ts:1869-1892`, `vite.config.ts:7-17`, `src/main.ts`, `src/extract-main.ts`
- **Note:** Documented explicitly on `openDeniableEnvelope` JSDoc and in `about-view.ts` / `SECURITY.md` (self-hosted/I2P reverse proxies should additionally send HTTP `frame-ancestors 'none'` and `X-Frame-Options: DENY`).

---

## 3. Verified Strong Defenses & Expected Inherent Offline Limitations

- **Verified Defeated Attacks:** AEAD downgrade/switching, Invisible-Salamander `keyCommit` bypass, chunk truncation/reordering/nonce reuse, partial plaintext release before auth/claim, dummy HPKE `enc` distinguishing, slot-index timing oracles, `QuotaExceededError` DWK retention bypass, prototype pollution in flat JSON policy parser, PNG/BMP/JPEG/EXIF OOB/cyclic-IFD/Kraft/zip-bomb exploits, GPS/MakerNote/serial leakage in `strip-all`/`preserve-safe`, DOM XSS, auto-downloads, and network escape.
- **Expected Inherent Offline Limitations (NOT Bugs):** Offline OS clock/storage/profile rollback on password-portable files; post-deletion offline password-verification oracle on `wrappedSlotSecret`; endpoint forensics on creator device; statistical steganalysis detectability & recompression fragility; JS RAM/clipboard lifetime; HTTP-only `.i2p` pure-JS AES timing caveat; compromised extensions/OS/hosting; and unverified unavailable OS/device environments (`docs/COMPATIBILITY_MATRIX.md`).

---

## 4. Final Hardening Audit Verification Addendum (`4619c01`, `3b1304f`, `e52e564`)

Subsequent to PR #10 (`2708f27`), branch `feat/ge-v2-final-hardening-audit` (`2.0.0-alpha.1`) expanded adversarial red-team surface coverage prior to final release:

- **Surface 12 — Worker IPC & Fallback Boundary (`tests/workers-fuzz.test.ts`):** `1,700` seeded runs (`20261201`–`20261203`) exercising worker protocol frame validation, malformed/untrusted message handling, crash recovery, and offline worker fallback bounds.
- **500-Trial Seeded Async-IPC CAS Concurrency Fuzzer (`tests/policy-and-input-fuzz.test.ts`, seed `FUZZ_SEED + 5`):** Exhaustively interleaves concurrent multi-tab claims, deletions, revocations, and `__hwm` updates across `5,500` policy/input fuzz runs without exceeding `maxExtractions` or resurrecting tombstones.
- **Expanded Parser, Metadata & Value-Level Anti-Fabrication Fuzzing:** Raised JPEG codec/DCT stego fuzzing to `8,200` runs (`20260101`–`20260108`), metadata/EXIF/PNG/key-guard fuzzing to `4,600` runs (`20262001`–`20262007`, covering [`src/metadata/key-guard.ts`](../src/metadata/key-guard.ts)), and deterministic seeding in `fuzz.test.ts` (`33,000` runs) and `sanitize.test.ts` (`1,000` runs) -> **`78,500` runs across 12 dedicated fuzz files (`82,000` total seeded runs repo-wide)**.
- **Regression & Live Browser Adversarial Suites:** Added `tests/audit-regressions.test.ts` (`6` hardening suites covering duplicate `SOF2` component scans, multi-`0xFF` padding, decode timeout bounds, `TrailingAfterEOI`, `APP2/11/12/13` detection, GhostPay container limits, and `key-guard`), and upgraded `scripts/e2e-app.mjs` across Chromium, Firefox, and WebKit to actively fail on any `securitypolicyviolation`, missing/mismatched SHA-384 SRI attribute, accepted tampered GhostPay `.gpr.json`, or broken worker-realm Tor Safer / I2P shim.
- **Non-External-Audit Reiteration:** As before, these internal AI-assisted red-team checks and automated harnesses do **not** replace an independent external third-party human cryptographic security audit.

