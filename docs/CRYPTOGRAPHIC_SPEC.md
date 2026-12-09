# GhostEnvelope Cryptographic Specification (v1 & v2)

**Status:** Phase 0 Developer-Ready Cryptographic Specification  
**Protocol Versions:** `GENV` v1 (`0x01`, frozen/preserved) and `GENV` v2 (`0x02`, Ephemeral Deniable Envelopes)  
**Companion Specifications:** [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md), [`EXPIRATION_POLICY.md`](EXPIRATION_POLICY.md), [`PROTOCOL.md`](PROTOCOL.md) (frozen v1 reference), [`THREAT_MODEL.md`](THREAT_MODEL.md)

---

## 1. Security Objectives & Cryptographic Non-Negotiables

1. **No Custom Primitives:** Every cryptographic primitive is an established, standardized construction sourced from audited pure-TypeScript libraries (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`) and standard browser Web Crypto (`crypto.getRandomValues`, `crypto.subtle` AES-GCM when available).
2. **AES-256 Authenticated Encryption First-Class:** `AES-256-GCM` (`0x02`, NIST SP 800-38D, 256-bit key, 96-bit unique nonce, 128-bit authentication tag) is the **primary default AEAD suite for `GENV` v2** (hardware-accelerated via Web Crypto `crypto.subtle` in Secure Contexts, with bit-identical pure-JS `@noble/ciphers/aes.js` fallback in non-secure contexts such as HTTP-only `http://*.i2p/`). `XChaCha20-Poly1305` (`0x01`, draft-irtf-cfrg-xchacha + RFC 8439) remains fully supported as a selectable constant-time ARX cipher suite and remains the frozen default for legacy `GENV` v1.
3. **Strict Password KDF (`Argon2id`):** RFC 9106 `Argon2id` (version `0x13`) via `@noble/hashes/argon2.js` (`argon2idAsync`) with 128-bit CSPRNG salts and strict memory/iteration/work-product ceilings (`19 MiB <= m <= 128 MiB`, `2 <= t <= 6`, `p = 1`, `m * t <= 393,216`).
4. **Domain Separation & CMT-4 Key Commitment:** Every derived key, nonce prefix, AAD prefix, and commitment tag uses an explicit ASCII domain separation string including protocol version and role. Both `GENV` v1 and `GENV` v2 enforce an explicit 32-byte `keyCommit` tag verified in constant time before decrypting any payload chunk, preventing Invisible-Salamander key-substitution attacks against both `AES-256-GCM` and `XChaCha20-Poly1305`.
5. **Fail-Closed Verification & Zero Partial Release:** No plaintext byte is emitted, rendered, or made downloadable until outer framing, `keyCommit`, every chunk AEAD tag through the final chunk, inner-header parsing, and expiration-policy checks all succeed. All error paths wipe allocated secret and plaintext scratch buffers (`.fill(0)` best-effort) in `finally`.
6. **Honest Limitations:** This specification does **not** claim VeraCrypt-equivalent deniability, resistance to endpoint forensics/malicious extensions, guaranteed physical RAM erasure in JavaScript, or external professional cryptographic certification.

---

## 2. Cryptographic Primitives Registry

| Role | Algorithm | Wire ID | Standard / Implementation | Environment & Timing Notes |
| --- | --- | --- | --- | --- |
| **Primary AEAD (`GENV` v2 Default)** | `AES-256-GCM` | `0x02` | NIST SP 800-38D (`crypto.subtle` `AES-GCM` `tagLength: 128`, fallback `@noble/ciphers/aes.js` `gcm`) | Hardware AES-NI/ARMv8 via Web Crypto in Secure Contexts (`https://`, `http://127.0.0.1`). In non-secure HTTP contexts (`http://*.i2p/`), transparently falls back to bit-identical pure-JS `@noble/ciphers/aes.js`; pure-JS AES is **not** hardware constant-time (explicitly disclosed). |
| **Alternate AEAD (`GENV` v1 Default)** | `XChaCha20-Poly1305` | `0x01` | draft-irtf-cfrg-xchacha + RFC 8439 (`@noble/ciphers/chacha.js`) | 256-bit key, 192-bit nonce, 128-bit tag. Constant-time ARX in pure JS across all environments including non-secure HTTP I2P and Tor Browser Safer. |
| **Password KDF** | `Argon2id` (v0x13) | — | RFC 9106 (`@noble/hashes/argon2.js` `argon2idAsync`) | Zero WASM (Tor Safer compatible), cooperative `onProgress` yielding inside `crypto-worker.ts`. |
| **Recipient KEM + Wrap** | `HPKE Base` (`0x0020/0x0001/0x0003`) | Slot `0x02` | RFC 9180 (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`) | Bit-exact verified against RFC 9180 Appendix A.2.1 KATs. Rejects non-canonical (`>= 2^255 - 19`) and low-order public keys. |
| **Hash & Subkey KDF** | `SHA-256` & `HKDF-SHA256` | Fixed | FIPS 180-4 & RFC 5869 (`@noble/hashes/sha2.js`, `hkdf.js`) | Used for `headerHash`, `slotKek`, `deviceBoundFk`, `keyCommit`, `payloadKey`, `noncePrefix`, and key fingerprints. |
| **CSPRNG** | `crypto.getRandomValues` | Fixed | W3C Web Crypto CSPRNG | Available in both Secure Contexts and HTTP-only non-secure contexts; chunked at `<= 65,536` bytes per call. `Math.random()` is strictly forbidden. |
| **Constant-Time Compare** | Bytewise XOR-OR fold | Fixed | `src/crypto/kdf.ts` `constantTimeEqual` | Used for `keyCommit` verification and local round-trip checks. |

---

## 3. Password Handling & Argon2id Parameter Governance

### 3.1 Unicode Password Encoding Semantics (Explicitly Documented)
- Passwords are encoded directly to UTF-8 bytes via `new TextEncoder().encode(password)` with **NO Unicode normalization (no NFC/NFKC)** and **NO whitespace trimming**.
- Rationale: Preserves exact user-typed entropy across platforms, prevents invisible collision of distinct strings, and maintains 100% compatibility with `GENV` v1.
- Validation before KDF execution (returns `INVALID_KEY` immediately):
  - Reject non-strings and strings containing lone UTF-16 surrogates (`[\uD800-\uDFFF]` unpaired).
  - Reject empty (`0` bytes) or oversized (`> 1024` UTF-8 bytes) passwords.
  - Creation UI enforces a minimum of `8` Unicode code points (`[...password].length >= 8`) for both confidential and optional decoy passwords, provides local entropy guidance, and offers a CSPRNG passphrase generator. Decryption accepts `1..1024` UTF-8 bytes.
  - In `GENV` v2 dual-password mode, **reject identical confidential and decoy passwords** (`constantTimeEqual(pwPrimaryUtf8, pwDecoyUtf8)`) with `INVALID_KEY` prior to KDF execution.
  - When sealing `GENV` v2 with X25519 recipient public keys, **reject duplicate or overlapping public keys** both within a compartment and across Compartment 0 and Compartment 1 (`INVALID_KEY`), and CSPRNG-shuffle `[0..H-1]` HPKE slots per compartment so real vs. dummy slot indices are uniformly random.

### 3.2 Bounded KDF Parameters & Device Calibration

| Preset | `memoryKiB` (`m`) | `iterations` (`t`) | `parallelism` (`p`) | Work Product (`m * t`) | Target Environment |
| --- | ---: | ---: | ---: | ---: | --- |
| `mobile-tor` | `19,456` (19 MiB) | `2` | `1` | `38,912` | Mobile devices, Tor Browser Safer (JIT disabled) |
| `standard` (Default) | `32,768` (32 MiB) | `2` | `1` | `65,536` | Desktop & modern mobile browsers |
| `high` | `65,536` (64 MiB) | `3` | `1` | `196,608` | High-security desktop sessions |

**Hard Protocol Bounds (Enforced Pre-Allocation on Both Seal and Open):**
- `19_456 <= m <= 131_072` KiB (`19 MiB` OWASP floor .. `128 MiB` hard cap)
- `2 <= t <= 6`
- `p === 1`
- `m * t <= 393_216` (blocks malicious `128 MiB × 6` DoS envelopes)
- Out-of-ceiling (`m > 131072`, `t > 6`, `m * t > 393216`) rejects fail-closed with `RESOURCE_LIMIT` in `< 5 ms` before any allocation. Out-of-floor (`m < 19456`, `t < 2`, `p !== 1`) rejects with `MALFORMED_ENVELOPE` (downgrade prevention).

---

## 4. `GENV` v2 Deniable Encryption Construction

### 4.1 Design Evaluation & Honest Security Claims

Before selecting `GENV` v2's construction, we evaluated three established deniable-encryption paradigms:
1. **TrueCrypt / VeraCrypt Hidden Volume Model:** Places a fixed-size encrypted hidden volume at an offset inside the unused random-looking free space of an outer volume. Provides strong single-snapshot deniability against passive inspection, **but** requires block-device semantics, leaks existence across dual snapshots, and can suffer accidental overwrite if the outer volume grows.
2. **Format-Transforming / Arbitrary Plausible-Message Generation:** Generates a synthetic plausible message for arbitrary wrong passwords. **Rejected** per security requirements: without a formally reviewed domain-specific language distribution, synthetic messages fail semantic inspection for arbitrary binary files/invoices and create catastrophic confusion between genuine typos and real data.
3. **Selected Construction — Fixed Dual-Compartment Indistinguishable Envelope (`GENV` v2):**
   - Every `GENV` v2 envelope ALWAYS contains **exactly two fixed-capacity compartments** (`Compartment 0` and `Compartment 1`), each of identical wire length derived from a discrete `slotCapacityBytes` bucket.
   - **World 0 (Single-Message `GENV` v2, no decoy):** One compartment (chosen uniformly at random via CSPRNG coin flip `activeIdx in {0, 1}`) holds the authenticated confidential payload; the unused compartment's slot wrap, dummy HPKE slot(s), `keyCommit`, and entire compartment ciphertext body are populated with fresh CSPRNG bytes of identical exact length.
   - **World 1 (Dual-Message Deniable `GENV` v2: Confidential + Decoy):** One compartment (chosen via CSPRNG coin flip) holds the confidential payload under `password_confidential`; the other holds the independently authenticated decoy payload under `password_decoy`.
   - **Computational Indistinguishability Claim (Single Snapshot, Passive Adversary):** Under the IND$-CPA security of `AES-256-GCM` / `XChaCha20-Poly1305` and the PRF security of `HKDF-SHA256`, a single `GENV` v2 artifact produced in World 0 is computationally indistinguishable from a `GENV` v2 artifact produced in World 1 — even after the user discloses ONE valid password (the decoy password) and opens its compartment!
   - **What `GENV` v2 Does NOT Claim (Explicit Non-Guarantees):**
     - Does **not** claim VeraCrypt-equivalent disk-volume deniability.
     - Does **not** hide the existence of a second compartment against an adversary who possesses two snapshots of the same carrier, the unmodified original cover image, endpoint RAM/browser forensics, or a coerced user who reveals a second password for a deleted device-bound compartment.
     - **Offline Password-Verification Oracle Caveat on Deleted Device-Bound / Reloaded Session-Only Compartments:** Because `wrappedSlotSecret` is authenticated under `slotKek[c]` (derived from password/HPKE alone, before `localDWK` lookup), deleting `localDWK` or reloading a `session-only` tab permanently destroys **payload recoverability**, NOT offline password verifiability against `wrappedSlotSecret`'s AEAD tag. Furthermore, returning `ENVELOPE_EXPIRED (DEVICE_KEY_MISSING_OR_DELETED)` when the valid password unlocks a deleted device-bound slot reveals that a device-bound compartment existed. Users requiring post-deletion coerced-password deniability MUST NOT combine hidden compartments with device-bound expiration or MUST withhold the hidden password.
     - Does **not** hide the `GENV` v2 outer container header itself (unless embedded in a carrier, where steganographic detectability limitations still apply).
     - Does **not** erase or destroy the confidential compartment when an unrecognized password is entered.

### 4.2 `GENV` v2 Key Hierarchy & Domain Separation

Let `publicHeader = headerBase (32 B) || sharedArgon2 (25 B) || slotWrap[0] || slotWrap[1]`.  
Let `headerHash = SHA-256(publicHeader)` (`32` bytes).

#### Step 1: Shared Outer Password Derivation (Single Argon2id Call on Open)
To maintain responsive UX on Tor Browser Safer (no JIT) while eliminating any observable timing difference between 1-password and 2-password envelopes on open, `GENV` v2 derives ONE outer password KEK per unlock attempt using the shared header salt:
```text
outerKek    = Argon2id(passwordUtf8, sharedSalt, { m, t, p: 1, dkLen: 32 })
slotKek[c]  = HKDF-SHA256(ikm = outerKek, salt = headerBase,
                          info = "GhostEnvelope-v2-SlotKEK-" || ascii(c), L = 32)   // c in {0, 1}
```
Security analysis: Given decoy password `pw_A`, the adversary can compute `outerKek_A` and `slotKek_A[0..1]`, which decrypts only compartment `A`. Because `pw_B != pw_A`, `outerKek_B` is cryptographically independent of `outerKek_A` under Argon2id's collision/preimage resistance; the shared salt merely prevents cross-envelope rainbow tables without weakening per-envelope brute-force resistance (each guess of `pw_B` still pays full Argon2id cost!). When sealing an HPKE-only `GENV` v2 envelope with no password, `sharedArgon2` uses standard bounded params + CSPRNG salt and both 88-byte password wraps (`wrapNonce || wrappedSlotSecret`) are filled with fresh CSPRNG bytes.

#### Step 2: Per-Compartment Secret Unwrap & Two-Stage Device Binding
Each compartment `c in {0, 1}` stores a fixed-size password wrap (`wrapNonce[24] || wrappedSlotSecret[64]`, where plaintext is `stageKey[32] || deviceKeyId[16]` = `48` bytes + `16`-byte AEAD tag = `64` bytes):
```text
slotWrapAad[c] = SHA-256(
  UTF8("GhostEnvelope-v2-Wrap-PW\0") || headerBase || sharedArgon2 || u8(c) || wrapNonce[c]
)
```
- When `aeadId === 0x02` (`AES-256-GCM`): AEAD encrypts/decrypts `48`-byte plaintext with key `slotKek[c]`, 12-byte IV `wrapNonce[c][0..12)`, and `aad = slotWrapAad[c]` (binding all 24 random bytes of `wrapNonce[c]` into AAD!).
- When `aeadId === 0x01` (`XChaCha20-Poly1305`): AEAD encrypts/decrypts `48`-byte plaintext with key `slotKek[c]`, 24-byte nonce `wrapNonce[c]`, and `aad = slotWrapAad[c]`.
- Optional symmetric HPKE slots (`0..8` per compartment, identical count on both compartments, CSPRNG-shuffled across `[0..H-1]`):
  - `hpkeInfo = UTF8("GhostEnvelope-v2-HPKE-X25519-" || ascii(c))`
  - `hpkeAad  = SHA-256(UTF8("GhostEnvelope-v2-Wrap-HPKE\0") || headerBase || sharedArgon2 || u8(c))`
  - Wraps the same `48`-byte `stageKey[32] || deviceKeyId[16]` into `64`-byte ciphertext.
  - For an unused compartment in World 0 (or unused symmetric HPKE padding slots), `enc` MUST be generated as a genuine random Curve25519 public key `x25519.getPublicKey(randomBytes(32))` (not arbitrary random bytes that might fail curve/clamp inspection) and `wrappedSlotSecret` filled with 64 CSPRNG bytes.

**Two-Stage Device Binding (Encrypted `deviceKeyId`, Strictly Per-Compartment):**
- Because `deviceKeyId[16]` is encrypted inside `wrappedSlotSecret`, neither a passive observer nor a decoy-password holder can observe whether the other compartment is device-bound.
- Each compartment MUST use a strictly independent CSPRNG `policyId`, `deviceKeyId`, and `localDWK` (never shared across Compartment 0 and Compartment 1). When `isDeviceBound === true`, `deviceKeyId === innerHeader.policyId` (non-zero 128-bit CSPRNG).
- If `deviceKeyId` is 16 zero bytes (`0x00 * 16`, **password-portable mode**):
  ```text
  FK[c] = stageKey[c]
  ```
- If `deviceKeyId` is non-zero (**device-bound mode**):
  - Resolve the 32-byte `localDWK` via `openEnvelope`'s async `resolveDeviceKey(hex(deviceKeyId))` callback (bridged via `crypto-worker.ts` ↔ `client.ts` RPC). Main thread checks volatile `AppSession` session-only map first, then persistent `PolicyStore` (`src/policy-store/`).
  - If missing, revoked, or deleted, fail closed with `ENVELOPE_EXPIRED` (`DEVICE_KEY_MISSING_OR_DELETED`). If the matching `PolicyStore` record is corrupted JSON, fail closed with `STORAGE_UNAVAILABLE` (`POLICY_RECORD_CORRUPTED`).
  - Otherwise derive the effective File Key:
    ```text
    FK[c] = HKDF-SHA256(ikm = stageKey[c] || localDWK, salt = headerHash,
                        info = "GhostEnvelope-v2-DeviceBoundFK-" || ascii(c), L = 32)
    ```

#### Step 3: CMT-4 Key Commitment & Per-Compartment Payload Subkeys
```text
keyCommit[c]   = HKDF-SHA256(ikm = FK[c], salt = headerHash, info = "GhostEnvelope-v2-KeyCommit-"   || ascii(c), L = 32)
payloadKey[c]  = HKDF-SHA256(ikm = FK[c], salt = headerHash, info = "GhostEnvelope-v2-PayloadKey-"  || ascii(c), L = 32)
noncePrefix[c] = HKDF-SHA256(ikm = FK[c], salt = headerHash, info = "GhostEnvelope-v2-NoncePrefix-" || ascii(c), L = N_nonce)
```
where `N_nonce = 12` for `AES-256-GCM` (`0x02`) and `N_nonce = 24` for `XChaCha20-Poly1305` (`0x01`).

#### Step 4: Deterministic Chunk Nonces & AAD (Zero Plaintext Chunk Headers)
Because `slotCapacityBytes` and `chunkSizeBytes = 2^chunkSizeExp` are fixed in `headerBase`, `chunksPerSlot = Math.ceil(slotCapacityBytes / chunkSizeBytes)` is fixed for both compartments:
- For chunk `i` (`0 <= i < chunksPerSlot`):
  - `isFinal = (i === chunksPerSlot - 1) ? 1 : 0`
  - `plaintextLen = isFinal ? (slotCapacityBytes - i * chunkSizeBytes) : chunkSizeBytes`
  - `chunkNonce`: `noncePrefix[c]` XORed with `[0.., u8(c), u64_BE(i), u8(isFinal)]` placed in the last `10` bytes (`[N_nonce - 10, N_nonce)`).
  - `chunkAad` (`56` bytes):
    ```text
    UTF8("GENV2-CHK\0") (10 B) || headerHash (32 B) || u8(c) (1 B) || u64_BE(i) (8 B) || u8(isFinal) (1 B) || u32_BE(plaintextLen) (4 B)
    ```

#### Step 5: Constant-Count Compartment Evaluation, Mandatory `keyCommit`, & Uniform Failure
- `openEnvelope` on a `GENV` v2 input ALWAYS executes constant-count slot unwrap across **both** compartments (`c = 0` and `c = 1` for password unlock, or all `2 * H` HPKE slots across `c in {0, 1}, j in [0, H)` for X25519 unlock) without early exit upon first match.
- **Ambiguity Fail-Closed Rule:** If **both** `c = 0` and `c = 1` unwrap cleanly, OR if `> 1` HPKE slot within the same compartment unwraps to differing `stageKey || deviceKeyId` bytes, wipe all unwrapped keys immediately and return uniform `AUTHENTICATION_FAILED`.
- If neither compartment unwraps cleanly, return uniform `AUTHENTICATION_FAILED` (`"Authentication failed: wrong secret or tampered data."`).
- Once the unique matching compartment `c` derives `FK[c]` (for **BOTH** portable `deviceKeyId === 0^16` **AND** device-bound `deviceKeyId !== 0^16` once `localDWK` is resolved!), verify `constantTimeEqual(computedKeyCommit, wireKeyCommit[c])` before decrypting any chunk; mismatch returns uniform `AUTHENTICATION_FAILED`.
- Decrypt all `K` chunks in Compartment `c`, parse and validate encrypted `innerHeader` v2 (including verifying `constantTimeEqual(innerHeader.policyId, slot.deviceKeyId)` when `isDeviceBound`), and invoke async `claimPolicy(innerPolicy)` (bridged to main thread before returning plaintext!). On any policy failure, wipe all decrypted plaintext buffers inside the worker and return `ENVELOPE_EXPIRED` or `STORAGE_UNAVAILABLE`.
- **CRITICAL PRIVACY RULE:** The `OpenedEnvelope` return value and UI MUST NOT expose `compartmentIndex` (`0` vs `1`) or label a decrypted message as `"Decoy"` vs `"Real"` (the caller only sees an ordinary authenticated envelope!).

---

## 5. Complete Domain Separation String Registry

| Domain String | Version | Purpose |
| --- | --- | --- |
| `GhostEnvelope-v1-Wrap-PW\0` | v1 | `GENV` v1 password slot AAD |
| `GhostEnvelope-v1-HPKE-X25519` | v1 | `GENV` v1 HPKE info |
| `GhostEnvelope-v1-Wrap-HPKE-X25519\0` | v1 | `GENV` v1 HPKE slot AAD |
| `GhostEnvelope-v1-KeyCommit` | v1 | `GENV` v1 CMT-4 `keyCommit` |
| `GhostEnvelope-v1-PayloadKey` | v1 | `GENV` v1 payload AEAD key |
| `GhostEnvelope-v1-NoncePrefix` | v1 | `GENV` v1 deterministic chunk nonce prefix |
| `GENV1-CHK\0` | v1 | `GENV` v1 chunk AAD prefix |
| `GhostEnvelope-v1-KeyFingerprint\0` | v1/v2 | 128-bit X25519 public key fingerprint |
| `GhostEnvelope-v1-KeyBackup\0` | v1/v2 | `GEKB` v1 encrypted `.gekey` AAD |
| `GhostEnvelope-v1-StegoKey\0` | v1/v2 | `GES1` pixel keyed placement IKM prefix |
| `GhostEnvelope-v1-ChaChaPerm` | v1/v2 | `GES1` ChaCha20 permutation PRNG info |
| `GhostEnvelope-v2-SlotKEK-0` / `-1` | v2 | `GENV` v2 per-compartment password KEK |
| `GhostEnvelope-v2-Wrap-PW\0` | v2 | `GENV` v2 password wrap AAD |
| `GhostEnvelope-v2-HPKE-X25519-0` / `-1` | v2 | `GENV` v2 per-compartment HPKE info |
| `GhostEnvelope-v2-Wrap-HPKE\0` | v2 | `GENV` v2 HPKE wrap AAD |
| `GhostEnvelope-v2-DeviceBoundFK-0` / `-1` | v2 | `GENV` v2 two-stage device-bound `FK` |
| `GhostEnvelope-v2-KeyCommit-0` / `-1` | v2 | `GENV` v2 per-compartment CMT-4 `keyCommit` |
| `GhostEnvelope-v2-PayloadKey-0` / `-1` | v2 | `GENV` v2 per-compartment payload AEAD key |
| `GhostEnvelope-v2-NoncePrefix-0` / `-1` | v2 | `GENV` v2 per-compartment chunk nonce prefix |
| `GENV2-CHK\0` | v2 | `GENV` v2 chunk AAD prefix |
| `GhostEnvelope-v2-JpegStegoKey\0` | v2 | `GEJ1` JPEG DCT keyed placement IKM prefix |
| `GhostEnvelope-v2-JpegChaChaPerm` | v2 | `GEJ1` ChaCha20 permutation PRNG info |

---

## 6. Known-Answer & Differential Verification Requirements

1. **RFC 9106 §5.3 Argon2id KAT** and **RFC 9180 Appendix A.2.1 HPKE X25519 KAT** (preserved in `tests/crypto-vectors.test.ts`).
2. **AES-256-GCM 3-Way Parity:** Web Crypto `crypto.subtle` == `@noble/ciphers/aes.js` == Node.js OpenSSL `node:crypto` across NIST SP 800-38D vectors and random AAD/lengths, including forced `crypto.subtle = undefined` non-secure-context parity tests.
3. **`GENV` v2 Indistinguishability & Isolation Tests:**
   - World 0 (single password) vs World 1 (confidential + decoy) produce identical byte length, identical header structure, and indistinguishable outer byte entropy distributions.
   - Decoy password reveals ONLY decoy payload + decoy policy; confidential password reveals ONLY confidential payload + confidential policy; wrong password returns uniform `AUTHENTICATION_FAILED` without mutating or destroying either compartment.
   - Tampering any single bit in `headerBase`, `sharedArgon2`, `slotWrap[0]`, `slotWrap[1]`, `keyCommit[0]`, `keyCommit[1]`, or any chunk ciphertext rejects fail-closed with zero plaintext release.
   - Device-bound compartment opens strictly when matching `localDWK` is present and fails closed with `ENVELOPE_EXPIRED` after local key deletion without affecting the other compartment.
   - Independent clean-room `GENV` v2 decoder verifies wire-format self-consistency.
