# GhostEnvelope Offline Expiration & Local Key Lifecycle Policy

**Status:** Phase 0 Developer-Ready Policy & Storage Specification  
**Companion Specifications:** [`CRYPTOGRAPHIC_SPEC.md`](CRYPTOGRAPHIC_SPEC.md), [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## 1. Fundamental Security Honesty Statement

> [!WARNING]
> **Offline expiration and extraction-count limits are BEST-EFFORT local controls.**
>
> Without a trusted remote server or hardware monotonic counter, **no client-side application can mathematically enforce expiration, single-use extraction, or revocation against an adversary who controls the device, system clock, browser storage, backups, or file copies.** GhostEnvelope NEVER introduces an external server or relayer to overcome this physics boundary, and NEVER claims irreversible cryptographic erasure for password-portable files whose key remains derivable from the password and file bytes.

---

## 2. Two Distinct Cryptographic Enforcement Classes

GhostEnvelope explicitly distinguishes and labels two fundamentally different envelope classes in both specification and UI:

| Property | Class A: **Password-Portable Envelope** (`deviceKeyId = 0^16`) | Class B: **Device-Bound Envelope** (`deviceKeyId != 0^16`) |
| --- | --- | --- |
| **Where can it be opened?** | Any browser / device running GhostEnvelope with the password (and optional X25519 key). | **Only** in the same browser origin/profile where the 32-byte local Device Wrapping Key (`DWK`) is retained in `PolicyStore`. |
| **Effect of Time Expiration (`expiresAtMs`)** | Authenticated inside encrypted `innerHeader` v2. Compliant GhostEnvelope refuses display/export once local wall clock `>= expiresAtMs` (or high-water clock detects rollback). **Bypassable** if recipient sets clock back on a fresh device or uses a modified decoder. | Same authenticated check PLUS automatic deletion of local `DWK` once expired is detected locally. After `DWK` deletion (assuming no storage backup exists), ciphertext is cryptographically unrecoverable even with the password. |
| **Effect of Extraction Limit (`maxExtractions = 1` or `N`)** | Best-effort local counter stored by opaque `policyId` in `PolicyStore`. Resets if user opens file in another browser or clears storage. | Local counter tracked in `PolicyStore`; upon reaching `maxExtractions`, local `DWK` is **immediately deleted** (fail-closed cryptographic destruction within that browser profile, subject to OS/profile backup limits). |
| **Effect of Manual Revocation / Manual Key Deletion** | Writes non-secret `{ revoked: true }` tombstone to `PolicyStore`. Blocks opening in this browser profile only; **NOT cryptographic erasure** (disclosed explicitly!). | Deletes `localDWK` immediately AND writes `{ revoked: true }` tombstone. Without an external backup of `localStorage`, the ciphertext cannot be decrypted again even with the password *(note: `wrappedSlotSecret` remains password-verifiable offline, so post-deletion coerced-password deniability requires withholding the password)*. |
| **Effect of Clearing Browser Storage / Tor New Identity** | Counter/revocation ledger resets; envelope remains decryptable with password (if not wall-clock expired). | Local `DWK` is wiped -> envelope becomes **permanently unopenable** (fail-closed). |
| **Browser Storage Touched When `never` or `timestamp-only`?** | **ZERO storage writes.** Open performs a fail-open read-only revocation/`__hwm` check ONLY if `localStorage` is readable (never creates keys or throws on `SecurityError`, but still fails closed if an existing `ge_policy_v1:*` record is corrupted). | Requires opt-in `PolicyStore` write at creation to retain `localDWK` (except `session-only`, which keeps `DWK` strictly in volatile `AppSession` RAM with zero `localStorage` writes); fails closed (`STORAGE_UNAVAILABLE`) if persistent storage is blocked. |

---

## 3. Supported Expiration Modes & Duration Presets

All policy fields are authenticated inside encrypted `innerHeader` v2 (`docs/ENVELOPE_FORMAT.md` §4.1) — tampering with policy bits or timestamps invalidates AEAD authentication.

### 3.1 Supported Modes (Composable)
1. **Never Expire (`never`):** `policyFlags = 0x00`, `expiresAtMs = 0`, `maxExtractions = 0`. Zero browser storage writes.
2. **Expire After Duration (`duration`):** Computes `expiresAtMs = Date.now() + durationMs` at seal time and authenticates `expiresAtMs` in `innerHeader` v2 (`policyFlags |= 0x01`).
   - **Required Duration Presets:**
     - `5 minutes` (`300,000` ms)
     - `15 minutes` (`900,000` ms)
     - `30 minutes` (`1,800,000` ms)
     - `1 hour` (`3,600,000` ms)
     - `6 hours` (`21,600,000` ms)
     - `24 hours` (`86,400,000` ms)
     - `3 days` (`259,200,000` ms)
     - `7 days` (`604,800,000` ms)
     - `30 days` (`2,592,000,000` ms)
     - `Custom duration` (user-entered minutes/hours/days, bounded `1 minute .. 3650 days`)
3. **Expire at Specified UTC Timestamp (`utc-timestamp`):** User selects an explicit UTC date & time (`YYYY-MM-DDTHH:MMZ`); must be strictly in the future at creation time (`expiresAtMs > Date.now()`).
4. **Expire After First Successful Extraction (`single-use`):** `maxExtractions = 1`, `policyFlags |= 0x02`.
5. **Expire After Configurable Number of Local Extractions (`max-extractions`):** `maxExtractions = N` (`1..1,000,000`), `policyFlags |= 0x02`.
6. **Expire on Application-Session Termination (`session-only`):** `policyFlags |= 0x08` + `isDeviceBound = true` (`policyFlags |= 0x04`): retains `DWK`, extraction counters, and revocation state **strictly in volatile main-thread `AppSession` RAM** (zero `localStorage` writes!). Wiped automatically on `Clear Session`, `pagehide`/`beforeunload`, or tab close. **Single-tab scope disclosure:** Because `session-only` keys never touch `localStorage`, a `session-only` envelope can only be reopened inside the same active tab before reload/close (not in a separate `extract.html` tab).
7. **Manual Local Revocation (`revoke`):** User explicitly revokes a `policyId` in the Local Policy Manager (requires explicit confirmation dialog). Sets `revoked = true` and deletes any retained `localDWK`.
8. **Manual Local Key Deletion (`delete-key`):** User explicitly deletes a retained `policyId` key (or wipes all retained local policy/keys) via confirmation modal. Immediately removes `deviceKeyHex` from `PolicyStore` and triggers cross-tab revocation notification.

---

## 4. Isolated Local Storage Schema (`src/policy-store/store.ts`)

- **Sole Storage Adapter:** ONLY `src/policy-store/` (bundled into dedicated chunk `assets/policy-store-[hash].js`) may access `localStorage` and `window.addEventListener("storage", ...)`. Pure validation/evaluation logic lives separately in DOM-free `src/policy/`.
- **Canonical Single-Key Identity (`policyId === deviceKeyId`):** Whenever `isDeviceBound === true`, the 128-bit CSPRNG `deviceKeyId` encrypted in `wrappedSlotSecret` MUST equal `innerHeader.policyId`. Compartment 0 and Compartment 1 MUST always have strictly independent `policyId` and `localDWK` values. Every persistent record is stored under one single atomic key `ge_policy_v1:<32-lowercase-hex-policyId>`.
- **Zero Plaintext Rule:** Records store ONLY opaque random 128-bit hex IDs, numeric counters/timestamps, booleans, and (for opt-in persistent device-bound envelopes only) the random 32-byte `deviceKeyHex` (`64` lowercase hex chars). Never stores passwords, plaintext payloads, filenames, MIME types, notes, GhostPay invoices, or carrier bytes.
- **Key Namespace:**
  - Policy/key record: `ge_policy_v1:<32-hex-char-policyId>`.
  - Monotonic origin high-water clock: `ge_policy_v1:__hwm` (stores `{ v: 1, maxSeenUtcMs: number }`, written/updated whenever any opt-in persistent policy record is created, claimed, or revoked).
- **Record Schema (JSON, strictly validated on read with `Object.hasOwn` / null-prototype safety):**
  ```ts
  export interface StoredPolicyRecord {
    readonly v: 1;
    readonly mode: "ledger" | "device-bound";
    readonly policyIdHex: string;          // 32 lowercase hex chars (= deviceKeyIdHex when device-bound)
    readonly deviceKeyHex?: string;        // 64 lowercase hex chars of 32-byte DWK (deleted on expiry/revocation)
    readonly usedCount: number;            // integer >= 0
    readonly maxCount: number;             // 0 = unlimited, >= 1 = capped
    readonly expiresAtMs: number;          // 0 = no timestamp expiry
    readonly revoked: boolean;
    readonly revSeq: number;               // monotonic local CAS revision counter
    readonly leaseTabId: string;           // opaque ephemeral per-tab CSPRNG hex ID
    readonly updatedAtMs: number;
  }
  ```
- **Corruption Fail-Closed Rule:** If `ge_policy_v1:<policyIdHex>` exists in `localStorage` and fails strict JSON/schema validation (truncated write, wrong types, prototype-pollution keys, or manual tampering), `PolicyStore` MUST return `STORAGE_UNAVAILABLE` (`POLICY_RECORD_CORRUPTED`) and refuse extraction — NEVER silently reset `usedCount` to `0`. If `ge_policy_v1:__hwm` is corrupted, all time-limited, extraction-capped, or device-bound opens fail closed with `STORAGE_UNAVAILABLE` (`POLICY_RECORD_CORRUPTED`) (first purging dead DWKs when safe), while read-only `never`-expiring portable opens (`expiresAtMs === 0 && maxExtractions === 0 && !isDeviceBound`) skip `__hwm` so a corrupted clock watermark cannot DoS portable non-expiring envelopes, and `revokePolicy()` still permits writing a portable revocation tombstone without touching `__hwm`.
- **Clear Session Separation:** Clicking `"Clear Session"` wipes volatile RAM secrets, open previews, password fields, and in-memory `session-only` keys, while **preserving** persistent revocation tombstones and active persistent device-bound keys unless the user explicitly invokes `"Wipe All Local Policy & Keys"` with a destructive confirmation modal.

---

## 5. Concurrent-Tab Extraction & Clock-Rollback Protection (Async Lease-Settle CAS)

Because `navigator.locks` is unavailable on HTTP-only I2P (`http://*.i2p/`), `src/policy-store/store.ts` executes an async lease-settle Compare-And-Swap (CAS) commit protocol BEFORE `crypto-worker.ts` releases plaintext to the UI:
1. **Pre-Release Check:**
   - For `expireOnSessionEnd === true`: evaluate & increment strictly in volatile main-thread `AppSession` RAM (zero `localStorage` access).
   - For persistent / portable envelopes: read `ge_policy_v1:<policyIdHex>` (may be `null` on first open of a portable envelope) and, unless `expiresAtMs === 0 && maxExtractions === 0 && !isDeviceBound`, read `ge_policy_v1:__hwm` (fail closed on corrupted JSON!).
   - If `maxExtractions === 0 && !isDeviceBound` (`never` or `timestamp-only` portable): if `localStorage` throws `SecurityError`, treat `R = null, storedHwm = 0` (fail-open read-only). If `R?.revoked === true`, return `ENVELOPE_EXPIRED (REVOKED_LOCALLY)`. If `expiresAtMs > 0 && Math.max(Date.now(), storedHwm) >= expiresAtMs`, return `ENVELOPE_EXPIRED (TIMESTAMP_EXPIRED)`. Perform **zero** storage writes and approve release!
   - If `maxExtractions > 0 || isDeviceBound`: `localStorage` MUST be readable & writable (else fail closed `STORAGE_UNAVAILABLE`). Initialize `R` baseline to `{ v: 1, mode: "ledger", policyIdHex, usedCount: 0, maxCount: maxExtractions, expiresAtMs, revoked: false, revSeq: 0, leaseTabId: "", updatedAtMs: now }` when opening a fresh portable `maxExtractions > 0` envelope (`R === null`).
   - Advance & persist `hwm = Math.max(Date.now(), storedHwm)` into `ge_policy_v1:__hwm` (when `hwm > storedHwm`).
   - Evaluate exhaustion/expiry/revocation in specificity order so exhausted or expired tombstones (which also set `revoked: true`) report accurate reasons:
     1. If `maxExtractions > 0 && R.usedCount >= maxExtractions` -> delete `deviceKeyHex` if present; return `ENVELOPE_EXPIRED (EXTRACTION_LIMIT_REACHED)`.
     2. If `expiresAtMs > 0 && hwm >= expiresAtMs` -> immediately delete `deviceKeyHex` (falling back to `removeItem` on quota error) and persist `{ ...R, revoked: true, deviceKeyHex: undefined, revSeq: R.revSeq + 1 }`; return `ENVELOPE_EXPIRED (TIMESTAMP_EXPIRED)`.
     3. If `R.revoked === true` -> return `ENVELOPE_EXPIRED (REVOKED_LOCALLY)`.
2. **Async Lease-Settle Claim (for `maxExtractions > 0`):**
   - Compute `nextUsed = R.usedCount + 1`, `nextSeq = R.revSeq + 1`, `exhausted = nextUsed >= maxExtractions`.
   - Attach a temporary `window "storage"` watcher for `ge_policy_v1:<policyIdHex>`, write `R_next` with `leaseTabId = currentTabId`, `revSeq = nextSeq`, `usedCount = nextUsed` (deleting `deviceKeyHex` and setting `revoked = true` if `exhausted`).
   - Yield for a bounded **`50 ms` lease-settle window** (`0 ms` configurable in single-thread unit tests with injected fake storage) so cross-process browser IPC delivers any concurrent tab's write.
   - Re-read `R_verify` after the settle window and inspect all foreign `storage` events received for this key, ignoring strictly pre-baseline non-destructive stale events (`revSeq <= baselineRevSeq && usedCount <= baselineUsedCount && !revoked`) while treating every destructive or non-stale foreign event as fail-closed.
   - **Strict Fail-Closed Zero-Winner Collision Policy:** If any non-stale foreign `storage` event arrived OR the observed serialized record no longer matches `R_next` (including identical-`revSeq` collisions — there is **no** lexical tie-break winner), abort release, reconcile/purge shadowed regressions or revoked DWKs without resurrecting deleted keys, signal `crypto-worker.ts` to wipe plaintext immediately, and return `ENVELOPE_EXPIRED (CONCURRENT_EXTRACTION_CONFLICT)` (retrying at most once only when post-conflict reconciliation was not required and `R_verify.usedCount < maxExtractions && !R_verify.revoked`). Under simultaneous multi-tab contention on `maxExtractions = 1`, both tabs may fail closed (`0` deliveries rather than risking `2` deliveries) — a deliberate safety-first trade-off.
   - *Honesty Note:* Without browser Web Locks (`navigator.locks`, unavailable on HTTP-only I2P), a `50 ms` async lease-settle window strongly mitigates concurrent multi-tab double-opens in practice but remains best-effort against extreme scheduler pauses > 50 ms.
3. **Cross-Tab Live Sync:** `PolicyStore.subscribe(onChange)` listens to `window.addEventListener("storage", ...)` so that revoking an envelope, exhausting `maxExtractions`, or deleting a local key in Tab A immediately clears any matching open view / download button in Tab B!

---

## 6. Mandatory 14-Scenario Threat & Failure Mode Evaluation Matrix

| # | Scenario | Portable Envelope Behavior | Device-Bound Envelope Behavior | Verification Test |
| --- | --- | --- | --- | --- |
| 1 | **System-clock rollback** | Origin high-water clock (`__hwm`, when storage active) blocks rollback below last observed timestamp in same browser profile; fresh device/profile rollback cannot be detected offline (disclosed). | Same `__hwm` protection; once expiry triggers once, `DWK` is permanently deleted so rolling clock back later cannot reopen. | Unit + E2E simulated clock jump & rollback test. |
| 2 | **Browser reload** | In-memory decrypted data wiped; `localStorage` counter/revocation tombstones survive reload. | In-memory plaintext wiped; `localStorage` `DWK` & counters survive reload; `session-only` `DWK` is lost on reload (by design). | Playwright reload test across all modes. |
| 3 | **Browser suspension / tab discard** | Volatile session state discarded; active worker aborted; ledger intact. | Same; `session-only` keys discarded on tab discard. | Worker abort & state recovery test. |
| 4 | **Device sleep & wake** | Wall clock advances past `expiresAtMs`; next extraction fails closed with `ENVELOPE_EXPIRED`; open UI checks clock before download. | Same, plus automatic `DWK` deletion on next check. | Synthetic clock-advance across sleep boundary test. |
| 5 | **Browser crash** | No partial write committed unless full JSON record persisted atomically via `setItem`; corrupted record fails closed. | `setItem` is atomic per key in browsers; corrupted record fails closed (`STORAGE_UNAVAILABLE`). | Corrupted JSON record fail-closed unit test. |
| 6 | **Concurrent tabs (`maxExtractions = 1`)** | Optimistic CAS claim+verify + `storage` event blocks simultaneous double-release in same profile (best-effort; synchronous JS `localStorage` makes cross-tab race window sub-millisecond). | Same CAS + immediate `DWK` deletion + `storage` event wipes Tab B. | Dual-context / dual-tab Playwright concurrency stress test. |
| 7 | **Private browsing / Tor New Identity** | Private window storage is ephemeral and isolated; creating counter-only envelope warns user or fails closed if `localStorage` throws `SecurityError`. | Creating device-bound envelope fails closed (`STORAGE_UNAVAILABLE`) if `localStorage` throws; closing Private Window / Tor New Identity wipes `DWK` (fail-closed destruction). | Throwing-storage mock + Tor Private test. |
| 8 | **Cleared application storage** | Local extraction counter and revocation tombstones are erased; password-portable file remains decryptable if not wall-clock expired (**explicitly disclosed**). | `DWK` is permanently erased; envelope cannot be decrypted again (**fail-closed**). | E2E clear-storage test verifying both behaviors accurately. |
| 9 | **OS / browser-profile storage rollback** | Restoring older `localStorage` snapshot resets `usedCount` and removes tombstones (**impossible to prevent purely offline; explicitly disclosed**). | Restoring older `localStorage` snapshot restores old `DWK` (**explicitly disclosed** in Threat Model & UI). | Documented residual risk + UI disclosure check. |
| 10 | **File duplication (copied PNG/GENV)** | Same authenticated `policyId` is embedded inside the envelope, so copies opened in the same browser profile share the same local counter/revocation tombstone; copies moved to another device have an independent counter. | Copies share the same `deviceKeyId`; exhausting or deleting `DWK` invalidates all copies on that browser profile. | Duplicate-file extraction test confirming shared `policyId` enforcement. |
| 11 | **Backup restoration (disk/cloud backup)** | Restoring file + browser profile bypasses local counters (**explicitly disclosed**). | Restoring browser profile backup restores `DWK` (**explicitly disclosed**). | Documented residual risk. |
| 12 | **Browser-profile duplication** | Cloned profile gets an independent copy of `localStorage` (**explicitly disclosed**). | Cloned profile gets a copy of `DWK` (**explicitly disclosed**). | Documented residual risk. |
| 13 | **Interrupted extraction (cancel/error mid-decrypt)** | Counter is incremented **ONLY AFTER** full AEAD authentication & inner-header validation succeed — failed passwords or cancelled jobs NEVER consume an extraction! | Same: wrong password or cancelled decrypt never deletes `DWK` or consumes an extraction. | Wrong-password & mid-operation cancel tests verifying `usedCount` stays `0` and `DWK` remains intact. |
| 14 | **Interrupted key deletion / quota error** | `localStorage.setItem` throws `QuotaExceededError` -> fails closed (`STORAGE_UNAVAILABLE`) without releasing plaintext for capped envelopes. | Deleting key uses `removeItem` fallback if writing tombstone hits quota — **deletion of `deviceKeyHex` ALWAYS takes priority over tombstone write!** | Quota-exhausted storage mock test verifying `DWK` is still removed! |
