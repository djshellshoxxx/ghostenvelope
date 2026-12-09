# GhostEnvelope v1 Cryptographic Protocol Specification

**Status:** Frozen v1 Wire Protocol Specification — Reconciled After Independent Security Review (Gate `G-CRYPTO`)  
**Version:** `1` (`GENV` v1, `GEKB` v1, `GEAR` v1)  
**Companion Specifications:** [`docs/STEGANOGRAPHY.md`](STEGANOGRAPHY.md), [`docs/GHOSTPAY_INTEROP.md`](GHOSTPAY_INTEROP.md), [`docs/ARCHITECTURE.md`](ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](THREAT_MODEL.md)

---

## 1. Security Invariants

1. **Encrypt First, Always:** Plaintext is never written unencrypted to an envelope or steganographic carrier.
2. **Reviewed Primitives Only:** All cryptography uses standardized algorithms from audited, zero-WASM, pure-TypeScript libraries (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, plus standard Web Crypto `crypto.getRandomValues` and optional Web Crypto `AES-GCM` with `tagLength: 128`). No custom ciphers, custom KDFs, or unreviewed public-key constructions.
3. **CSPRNG Only:** Every File Key (`FK`), File ID (`FID`), Argon2id salt, key-wrap nonce, HPKE ephemeral key, and padding byte is generated via `crypto.getRandomValues`. Never `Math.random()`.
4. **Full Header Authentication & CMT-4 Key Commitment:** Every byte of `publicHeader` is hashed into `headerHash = SHA-256(publicHeader)`, which feeds HKDF salt AND every chunk AAD. In addition, an explicit 32-byte `keyCommit = HKDF-SHA256(ikm=FK, salt=headerHash, info="GhostEnvelope-v1-KeyCommit", L=32)` is verified in constant time immediately after unwrapping `FK`, providing CMT-4 key commitment ($2^{128}$ collision resistance) and preventing Invisible-Salamander multi-recipient or password key-substitution attacks across both `XChaCha20-Poly1305` and `AES-256-GCM`.
5. **Deterministic Nonce Uniqueness:** Every chunk nonce is deterministically derived from `noncePrefix` XORed with `u64_BE(i) || isFinal`. Nonce reuse under the same key is structurally impossible.
6. **Authenticated Streaming Completion & Canonical Chunking:** Chunk index, plaintext length (`>= 1`), `headerHash`, and `isFinal` flag are authenticated in every chunk's AAD and nonce. Empty chunks are forbidden (`ciphertextLen >= 17`). Truncation, extension, reordering, duplication, and cross-file splicing all fail verification.
7. **Pre-Crypto Outer Framing Validation & Uniform Failure:** Decoders MUST validate the complete outer binary structure (header, slots, `keyCommit` presence, and every chunk frame length/flag through exact EOF at `isFinal = 1`) **before** executing Argon2id, HPKE, or AEAD. Once structural framing passes, **every** secret/authentication failure (missing matching slot type, wrong password/key, low-order `enc`, `keyCommit` mismatch, chunk AEAD tag failure) MUST return a single uniform `AUTHENTICATION_FAILED` error.
8. **Zero Unauthenticated Plaintext Release:** Decoders MUST NOT emit, render, or export plaintext until `keyCommit` AND all chunks through `isFinal = 1` authenticate and inner-stream validation succeeds. On error, allocated plaintext scratch buffers are wiped (`.fill(0)`) in `finally`.
9. **No Plaintext Metadata Leakage:** Filename, MIME type, payload kind, note text, GhostPay classification, and unpadded length live exclusively inside the encrypted `innerHeader`. Zero recipient key IDs or fingerprints appear in `publicHeader`.
10. **Strict Downgrade & Resource-Bomb Rejection:** Unknown versions, unknown AEAD/slot IDs, out-of-bounds Argon2id parameters (`m`, `t`, `p`, and `m * t`), >1 password slot, >16 total slots, and oversized payloads reject fail-closed before cryptographic allocation.

---

## 2. Cryptographic Primitives Registry (Frozen v1)

| Role | Algorithm | Wire ID | Standard / Library | Notes |
| --- | --- | --- | --- | --- |
| **Default Payload AEAD** | `XChaCha20-Poly1305` | `0x01` | draft-irtf-cfrg-xchacha + RFC 8439 (`@noble/ciphers/chacha.js`) | 256-bit key, 192-bit nonce, 128-bit tag. Constant-time ARX in JS; default for all modes. |
| **Alternate Payload AEAD** | `AES-256-GCM` | `0x02` | NIST SP 800-38D (Web Crypto `AES-GCM` `tagLength: 128`, fallback `@noble/ciphers/aes.js`) | 256-bit key, 96-bit deterministic chunk nonce, 128-bit tag. Pure-JS fallback is non-constant-time when `crypto.subtle` is absent; prefer `0x01`. |
| **Password KDF** | `Argon2id` (v0x13) | Slot `0x01` | RFC 9106 (`@noble/hashes/argon2.js` `argon2idAsync`) | Memory-hard, runs in Web Worker with `onProgress`, zero WASM (Tor Safer compatible). |
| **Password Slot Wrap AEAD** | `XChaCha20-Poly1305` | Slot `0x01` | `@noble/ciphers/chacha.js` | Wraps 32-byte `FK` under 32-byte Argon2id KEK with 24-byte CSPRNG nonce and slot AAD. |
| **Recipient KEM + Wrap** | `HPKE Base` (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`) | Slot `0x02` | RFC 9180 (`@noble/curves/ed25519.js` `x25519` + `@noble/hashes` + `@noble/ciphers/chacha.js`) | Verified bit-for-bit against RFC 9180 Appendix A.2.1 vectors. Rejects all-zero DH shared secrets. |
| **Future PQ Slot (Reserved)** | `HPKE Base X-Wing` (ML-KEM-768 + X25519) | Slot `0x03` | Reserved (NOT implemented in v1) | v1 parsers MUST reject slot type `0x03` with `UNSUPPORTED_VERSION`. |
| **Hash & Subkey KDF** | `SHA-256` & `HKDF-SHA256` | Fixed | FIPS 180-4 & RFC 5869 (`@noble/hashes/sha2.js`, `hkdf.js`) | Used for `headerHash`, `keyCommit`, subkey derivation, and key fingerprints. |

---

## 3. Canonical Binary Serialization & Slice Conventions

- **Byte Order:** All multi-byte unsigned integers (`u16`, `u32`, `u64`) are **big-endian**.
- **Slice Notation:** Every range `[start, end)` in this specification is **half-open** (inclusive `start`, exclusive `end`, length `end - start`, matching JavaScript `Uint8Array.subarray(start, end)`).
- **Overflow-Safe Bounds:** Compare remaining bytes in subtraction form (`end - pos < needed`). Compare `u64` values as `BigInt` against `BigInt(remaining)` and `BigInt(maxAllowed)` **before** narrowing to JS `Number`.
- **Reserved Bits:** All reserved bytes and unused flag bits MUST be `0`. Non-zero reserved fields reject fail-closed.

---

## 4. `GENV` v1 Envelope Binary Layout

```text
+--------------------------------------------------+
| Public Header (variable length, fully hashed)    |
|   - Header Base (28 bytes)                       |
|   - Recipient Slots[0 .. recipientCount - 1]     |
+--------------------------------------------------+
| Key Commitment Tag (exact 32 bytes)              |
|   - keyCommit = HKDF-SHA256(FK, headerHash, ...) |
+--------------------------------------------------+
| Encrypted Chunk Stream (1 .. 2^32 chunks)        |
|   - Chunk[0]   (flags = 0x00 or 0x01)            |
|   - ...                                          |
|   - Chunk[K-1] (flags = 0x01, MUST end at EOF)   |
+--------------------------------------------------+
```

**Minimum Valid `GENV` v1 Envelope Size:** `MIN_GENV_V1_BYTES = 182` bytes (`28` headerBase + `83` minimum HPKE slot + `32` keyCommit + `5` chunk header + `18` minimum innerHeader + `16` AEAD tag).

### 4.1 Header Base (Exact 28 Bytes, `[0, 28)`)

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `0` | `4` | `magic` | bytes | `0x47, 0x45, 0x4E, 0x56` (`"GENV"`) |
| `4` | `1` | `version` | `u8` | `0x01` (any other value -> `UNSUPPORTED_VERSION`) |
| `5` | `1` | `aeadId` | `u8` | `0x01` (`XChaCha20-Poly1305`) or `0x02` (`AES-256-GCM`); any other -> `UNSUPPORTED_VERSION` |
| `6` | `1` | `flags` | `u8` | Bit 0: `1` = size-bucket padded, `0` = unpadded. Bits `1..7` MUST be `0` (else `UNSUPPORTED_VERSION`). |
| `7` | `1` | `chunkSizeExp` | `u8` | Integer in `[14, 20]` (`chunkPlaintextSize = 2^chunkSizeExp`, `16 KiB`..`1 MiB`; default `16` = `64 KiB`). |
| `8` | `16` | `fileId` | bytes | 128-bit CSPRNG random envelope ID (fresh per encryption). |
| `24` | `1` | `recipientCount` | `u8` | Integer in `[1, 16]`. |
| `25` | `3` | `reserved` | bytes | MUST be `0x00, 0x00, 0x00` (else `UNSUPPORTED_VERSION`). |

### 4.2 Recipient Slots (`recipientCount` Entries)

Each slot begins with 3 bytes:

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `+0` | `1` | `slotType` | `u8` | `0x01` (`ARGON2ID_PW`) or `0x02` (`HPKE_X25519_BASE`). `0x03` or unknown -> `UNSUPPORTED_VERSION`. |
| `+1` | `2` | `slotBodyLen` | `u16 BE` | MUST equal exact canonical body length (`97` for `0x01`, `80` for `0x02`). |
| `+3` | `slotBodyLen` | `slotBody` | bytes | Fixed-layout slot payload below. |

#### Slot Type `0x01` — `ARGON2ID_PW` (`slotBodyLen = 97` bytes; total slot = `100` bytes)

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `0` | `4` | `memoryKiB` (`m`) | `u32 BE` | Strictly `19456 <= m <= 131072` (19 MiB..128 MiB). |
| `4` | `4` | `iterations` (`t`) | `u32 BE` | Strictly `2 <= t <= 6`. |
| `8` | `1` | `parallelism` (`p`) | `u8` | Strictly `1` in v1. |
| `9` | `16` | `salt` | bytes | 128-bit CSPRNG random salt. |
| `25` | `24` | `wrapNonce` | bytes | 192-bit CSPRNG random nonce for `XChaCha20-Poly1305`. |
| `49` | `48` | `wrappedFk` | bytes | `XChaCha20-Poly1305` ciphertext (`32` B `FK` + `16` B Poly1305 tag). |

- **Work-Product DoS Ceiling:** Enforce **`m * t <= 393216`** BEFORE allocation (allows up to `128 MiB × 3` or `64 MiB × 6`, 2× above `high`, blocking `128 MiB × 10` DoS!). Violating `m > 131072`, `t > 6`, or `m * t > 393216` returns `RESOURCE_LIMIT`; violating `m < 19456`, `t < 2`, or `p !== 1` returns `MALFORMED_ENVELOPE`.
- **Anti-DoS Slot Count Rule:** At most **1** `ARGON2ID_PW` slot per envelope (`> 1` -> `MALFORMED_ENVELOPE` before any KDF work).
- **Password Encoding Policy:** Exact UTF-8 bytes (`new TextEncoder().encode(password)`), **NO Unicode normalization, NO whitespace trimming**. Reject non-string, lone UTF-16 surrogates, `0` bytes, or `> 1024` UTF-8 bytes with `INVALID_KEY` (before KDF). Creation UI additionally enforces `>= 8` Unicode code points (`[...password].length >= 8`) and warns on weak entropy; decryption accepts `1..1024` UTF-8 bytes.
- **Argon2id Presets (Creation):**
  - `mobile-tor`: `m = 19456` KiB (`19 MiB`), `t = 2`, `p = 1` (OWASP minimum; fast on mobile & Tor Safer).
  - `standard` (Default): `m = 32768` KiB (`32 MiB`), `t = 2`, `p = 1`.
  - `high`: `m = 65536` KiB (`64 MiB`), `t = 3`, `p = 1`.
- **Key Wrapping:**
  - `kek = Argon2id(passwordUtf8, salt, { m: memoryKiB, t: iterations, p: 1, dkLen: 32 })`
  - `slotAad = SHA-256(UTF8("GhostEnvelope-v1-Wrap-PW\0") || headerBase || u32_BE(m) || u32_BE(t) || u8(p) || salt || wrapNonce)`
  - `wrappedFk = XChaCha20-Poly1305.encrypt(key=kek, nonce=wrapNonce, plaintext=FK, aad=slotAad)`
  - Wipe `passwordUtf8` and `kek` (`.fill(0)`) in `finally`.

#### Slot Type `0x02` — `HPKE_X25519_BASE` (`slotBodyLen = 80` bytes; total slot = `83` bytes)

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `0` | `32` | `enc` | bytes | Ephemeral X25519 encapsulated public key from RFC 9180 `Encap`. |
| `32` | `48` | `wrappedFk` | bytes | RFC 9180 HPKE `SealBase` ciphertext (`32` B `FK` + `16` B Poly1305 tag). |

- **HPKE Construction (Exact RFC 9180 §4.1 & §5.1):**
  - Suite: `KEM = 0x0020` (`DHKEM(X25519, HKDF-SHA256)`), `KDF = 0x0001` (`HKDF-SHA256`), `AEAD = 0x0003` (`ChaCha20Poly1305`), `mode = 0x00` (`mode_base`).
  - `info = UTF8("GhostEnvelope-v1-HPKE-X25519")` (`28` bytes).
  - `slotAad = SHA-256(UTF8("GhostEnvelope-v1-Wrap-HPKE-X25519\0") || headerBase)`.
  - **Key Hygiene on Import / Seal:** Reject non-canonical X25519 public keys (`LE(pk32) >= 2^255 - 19`), low-order public keys (all-zero DH output), and all-zero private keys with `INVALID_KEY`.
  - **Constant-Count Slot Scan on Open:** Iterate through **ALL** `0x02` slots (at most 16) without early exit upon first match (eliminates slot-index timing leakage). For each slot, check all-zero DH output in constant time (OR-fold all 32 bytes); on failure, continue scanning; if no slot unwraps `FK` matching `keyCommit`, return uniform `AUTHENTICATION_FAILED` (NEVER `INVALID_KEY` for untrusted `slot.enc`).

---

## 5. Key Commitment, Subkey Derivation, and Chunked Stream

### 5.1 Header Hash, Key Commitment, and Subkeys

Let `publicHeader` be `headerBase || slot[0] || ... || slot[recipientCount - 1]`.

```text
headerHash  = SHA-256(publicHeader)                                                     // 32 bytes
keyCommit   = HKDF-SHA256(ikm=FK, salt=headerHash, info="GhostEnvelope-v1-KeyCommit",   L=32)
payloadKey  = HKDF-SHA256(ikm=FK, salt=headerHash, info="GhostEnvelope-v1-PayloadKey",  L=32)
noncePrefix = HKDF-SHA256(ikm=FK, salt=headerHash, info="GhostEnvelope-v1-NoncePrefix", L=N_nonce)
```

where `N_nonce = 24` for `aeadId = 0x01` and `N_nonce = 12` for `aeadId = 0x02`.

**Key Commitment Verification:** Immediately after unwrapping `FK`, compute `expectedCommit` and verify constant-time byte equality with the 32-byte wire `keyCommit` at `[publicHeader.length, publicHeader.length + 32)`. Mismatch returns `AUTHENTICATION_FAILED` immediately without decrypting chunks.

### 5.2 Per-Chunk Wire Frame (Strict Canonical, No Empty Chunks)

Each chunk `i` (`0 <= i <= 0xFFFFFFFF`, total `1 .. 2^32` chunks) is framed as:

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `0` | `1` | `chunkFlags` | `u8` | `0x00` (non-final) or `0x01` (final). Any other value -> `MALFORMED_ENVELOPE`. |
| `1` | `4` | `ciphertextLen` | `u32 BE` | Strictly `17 <= ciphertextLen <= chunkPlaintextSize + 16` (`plaintextLen >= 1`, **empty chunks forbidden**). Non-final chunks (`0x00`) MUST have `ciphertextLen === chunkPlaintextSize + 16`. |
| `5` | `ciphertextLen` | `ciphertext` | bytes | AEAD ciphertext including trailing 16-byte tag. |

### 5.3 Per-Chunk Nonce and AAD

Let `plaintextLen = ciphertextLen - 16`, `isFinal = chunkFlags` (`0x00` or `0x01`).

- **Chunk Nonce (`N_nonce` bytes):**
  - Allocate `counterMask` of length `N_nonce` zero-initialized; write `u64_BE(i)` at `[N_nonce - 9, N_nonce - 1)` (8 bytes) and `isFinal` at `[N_nonce - 1]` (1 byte).
  - `chunkNonce[k] = noncePrefix[k] ^ counterMask[k]` for `k in [0, N_nonce)`.
- **Chunk AAD (`55` bytes):**
  `chunkAad = UTF8("GENV1-CHK\0") (10 B) || headerHash (32 B) || u64_BE(i) (8 B) || u8(isFinal) (1 B) || u32_BE(plaintextLen) (4 B)`
- **Pre-Crypto Framing & Resource Ceilings:**
  - `MAX_PAYLOAD_BYTES`: `64 MiB` (`67,108,864` B) default / `128 MiB` (`134,217,728` B) hard ceiling.
  - Per-`PayloadKind` payload ceilings (enforced on both `seal` and `open`):
    - `0x01` (`file`) & `0x03` (`archive`): `<= maxPayloadBytes` (`64 MiB` default / `128 MiB` hard)
    - `0x02` (`note`): `<= 4 MiB` (`4,194,304` B)
    - `0x04` (`ghostpay-payment-request`): `<= 24,576` B (`24 KiB`)
    - `0x05` (`ghostpay-receipt`): `<= 65,536` B (`64 KiB`)
  - `MAX_INNER_OVERHEAD_BYTES = 1_048_576 + 512` (`1 MiB` max padding + `512 B` max inner header).
  - `MAX_DECRYPTED_STREAM_BYTES = maxPayloadBytes + MAX_INNER_OVERHEAD_BYTES`.
  - `MAX_ENVELOPE_FILE_BYTES = maxPayloadBytes + 4 * 1024 * 1024` (`68 MiB` default / `132 MiB` hard).
  - Pre-crypto framing pass walks every chunk frame, verifies `isFinal = 1` at exact EOF, rejects trailing bytes or missing final chunk (`MALFORMED_ENVELOPE`), sums `totalPlaintextBytes <= MAX_DECRYPTED_STREAM_BYTES` (`RESOURCE_LIMIT`), and allows single-allocation decryption.

---

## 6. Encrypted Inner Stream Format

```text
+----------------------------------------------+
| Inner Header (18 .. 400 bytes, encrypted)    |
+----------------------------------------------+
| Payload Bytes (exact payloadLength bytes)    |
+----------------------------------------------+
| Random Padding (exact paddingLength bytes)   |
+----------------------------------------------+
```

### 6.1 Inner Header Layout

| Offset | Size | Field | Type | Constraints |
| --- | --- | --- | --- | --- |
| `0` | `1` | `innerVersion` | `u8` | `0x01` (else `UNSUPPORTED_VERSION`) |
| `1` | `1` | `payloadKind` | `u8` | `0x01`=file, `0x02`=note, `0x03`=archive (`GEAR` v1), `0x04`=ghostpay-payment-request, `0x05`=ghostpay-receipt (else `UNSUPPORTED_VERSION`) |
| `2` | `2` | `nameLen` | `u16 BE` | `0..255` UTF-8 bytes |
| `4` | `nameLen` | `nameUtf8` | bytes | Fatal UTF-8 sanitized filename (rejects `/`, `\`, NUL, C0/C1 controls, BiDi controls `U+202A..202E`/`U+2066..2069`/`U+200E`/`U+200F`/`U+061C`, `.` or `..` segments; empty allowed for anonymous/note) |
| `+0` | `2` | `mimeLen` | `u16 BE` | `0..127` bytes |
| `+2` | `mimeLen` | `mimeAscii` | bytes | Printable ASCII `0x20..0x7E` (informational only; never trusted for active rendering) |
| `+0` | `8` | `payloadLength` | `u64 BE` | Checked as `BigInt` against `remaining` and per-`payloadKind` ceiling before narrowing to `Number` |
| `+8` | `4` | `paddingLength` | `u32 BE` | `0` when `(header.flags & 1) === 0`; `0..1_048_576` when `(header.flags & 1) === 1` |

- **Exact Length Invariant:** `innerHeaderByteLength + payloadLength + paddingLength === totalDecryptedStreamBytes` (else `MALFORMED_ENVELOPE`).
- **Note UTF-8 Validation:** When `payloadKind === 0x02`, payload bytes MUST decode with `new TextDecoder("utf-8", { fatal: true })` (else `MALFORMED_PAYLOAD`).
- **Export Filename Defense-in-Depth (`src/shared/sanitize.ts`):** Even after strict `innerHeader` validation, UI export applies `sanitizeFilename()` stripping any Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), leading/trailing dots/spaces, and falling back to safe neutral basenames (`decrypted-file.bin`, `note.txt`, `ghostpay-request.gpr.json`, `ghostpay-receipt.json`).

### 6.2 Size-Bucket Padding Policy

When `padding === true` (`header.flags & 1 === 1`):
- Buckets: `[256, 1024, 4096, 16384, 65536, 262144, 1048576]` bytes; for `unpaddedTotal > 1048576`, next multiple of `65536` (`Math.ceil(unpaddedTotal / 65536) * 65536`).
- `targetBucket = smallest bucket >= unpaddedTotal`; `paddingLength = targetBucket - unpaddedTotal` (`0` on exact bucket hit), filled with CSPRNG bytes.
- Decoders accept any `0 <= paddingLength <= 1_048_576` when `(header.flags & 1) === 1`, and require `paddingLength === 0` when `(header.flags & 1) === 0`.

### 6.3 Local Multi-File Archive (`GEAR` v1, `payloadKind = 0x03`)

- Header (`7` bytes): `magic = "GEAR"` (`4` B) `|| version = 0x01` (`1` B) `|| fileCount` (`u16 BE`, `1..64`).
- Each entry: `nameLen` (`u16 BE`, `1..255`) `|| sanitizedBasenameUtf8` `|| mimeLen` (`u16 BE`, `0..127`) `|| mimeAscii` `|| dataLen` (`u64 BE`, checked via `BigInt` against remaining bytes) `|| rawFileBytes`.
- Reject duplicate filenames compared **case-insensitively after Unicode NFC** (`name.normalize("NFC").toLowerCase()`), reject invalid filename/MIME rules per §6.1, and reject any trailing bytes after the last entry (`MALFORMED_PAYLOAD`).

---

## 7. Key Encoding, Fingerprints, and Optional Encrypted Key Backup (`GEKB` v1)

### 7.1 Strict BIP-350 Bech32m Encoding

- **Public Key:** HRP `"gepub"`, data = 33 bytes `[0x01, ...pk32]`.
- **Private Key:** HRP `"gesec"`, data = 33 bytes `[0x01, ...sk32]`.
- **Strict BIP-350 Rules (no `@scure/base` needed):**
  - Bech32m checksum constant `0x2bc830a3` ONLY; reject Bech32 v1 (`1`), reject mixed-case input, require exact 5-bit-to-8-bit conversion with strictly zero trailing padding bits (`53 * 5 - 33 * 8 = 1` zero padding bit), require decoded payload length `=== 33`, require version byte `=== 0x01` (reject `0x02` or unknown with `UNSUPPORTED_VERSION` / `INVALID_KEY`).
  - Public key check: reject `LE(pk32) >= 2^255 - 19` and all-zero / small-order keys. Private key check: reject all-zero `sk32`.
- **Fingerprint:** `SHA-256(UTF8("GhostEnvelope-v1-KeyFingerprint\0") || 0x01 || pk32)[0, 16)` displayed as 8 uppercase 4-hex-char groups (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).

### 7.2 Optional Encrypted Private Key Backup (`GEKB` v1, `.gekey`)

Explicit opt-in only (never automatic, never written to browser storage). Fixed length: **exact `103` bytes**.

| Offset | Size | Field | Constraints |
| --- | --- | --- | --- |
| `[0, 4)` | `4` | `magic` | `"GEKB"` (`0x47, 0x45, 0x4B, 0x42`) |
| `[4, 5)` | `1` | `version` | `0x01` (else `UNSUPPORTED_VERSION`) |
| `[5, 9)` | `4` | `memoryKiB` (`m`) | `u32 BE`, `[19456, 131072]` |
| `[9, 13)` | `4` | `iterations` (`t`) | `u32 BE`, `[2, 6]`, and `m * t <= 393216` |
| `[13, 14)` | `1` | `parallelism` (`p`) | `u8`, `1` |
| `[14, 30)` | `16` | `salt` | CSPRNG salt |
| `[30, 54)` | `24` | `nonce` | CSPRNG nonce (`XChaCha20-Poly1305`) |
| `[54, 103)` | `49` | `ciphertext` | `XChaCha20-Poly1305(kek, nonce, pt = 0x01 \|\| sk32, aad = UTF8("GhostEnvelope-v1-KeyBackup\0") \|\| bytes[0, 54))` |

- **KDF:** `kek = Argon2id(passwordUtf8, salt, { m: memoryKiB, t: iterations, p: 1, dkLen: 32 })` using the exact same password validation rules as §4.2 (`INVALID_KEY` on empty/lone-surrogate/>1024 B).
- **Decryption Validation:** Verify `bytes.length === 103` before KDF; verify AEAD tag (failure -> `AUTHENTICATION_FAILED`); verify decrypted `pt.length === 33 && pt[0] === 0x01` and non-zero `sk32`; recompute `pk32 = x25519.getPublicKey(sk32)`; wipe `passwordUtf8`, `kek`, and temporary buffers in `finally`.

---

## 8. Canonical Protocol Error Code Mapping

| Condition | Exact Error Code |
| --- | --- |
| Non-`Uint8Array`, wrong magic (`!= "GENV"`/`"GEKB"`) | `UNSUPPORTED_FORMAT` |
| Unknown `version`, unknown `aeadId`, unknown `slotType` (incl. reserved `0x03`), non-zero reserved/flag bits, unknown `innerVersion`, unknown `payloadKind` | `UNSUPPORTED_VERSION` |
| Truncated header/slot/chunk, wrong `slotBodyLen`, `recipientCount` not in `1..16`, `> 1` password slot, `chunkSizeExp` not in `14..20`, `m < 19456`, `t < 2`, `p !== 1`, empty chunk (`ciphertextLen === 16`), non-canonical non-final chunk length, bad `chunkFlags`, missing `isFinal = 1`, trailing bytes after `isFinal = 1`, inner length/padding mismatch | `MALFORMED_ENVELOPE` |
| `m > 131072`, `t > 6`, `m * t > 393216`, file `> MAX_ENVELOPE_FILE_BYTES`, decrypted stream `> MAX_DECRYPTED_STREAM_BYTES`, payload `> per-kind limit` | `RESOURCE_LIMIT` |
| Invalid note UTF-8, malformed `GEAR` v1 archive (bad header, duplicate case-insensitive name, trailing bytes) | `MALFORMED_PAYLOAD` |
| Invalid Bech32m key, non-canonical or low-order public key on import/seal, all-zero private key, empty/overlong/lone-surrogate password | `INVALID_KEY` |
| Wrong password, wrong private key, credential slot-type absent after valid framing, low-order `slot.enc` on open, `keyCommit` mismatch, any chunk AEAD verification failure | `AUTHENTICATION_FAILED` |

---

## 9. Known-Answer Test Vectors & Cross-Runtime Verification

Before `GE03`/`GE04` qualify, tests MUST verify:
1. **RFC 9106 Argon2id** vectors.
2. **RFC 9180 Appendix A.2.1** (`mode_base`, `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`) bit-for-bit (`DeriveKeyPair` exposed strictly for KAT testing; production keygen uses CSPRNG).
3. **XChaCha20-Poly1305** & **AES-256-GCM** vectors + Web Crypto vs `@noble/ciphers` differential byte identity.
4. **Bech32m BIP-350** valid/invalid vectors (including Bech32 v1 rejection, non-zero padding bit rejection, mixed-case rejection).
5. **Golden `GENV` v1 / `GEKB` v1 / `GEAR` v1** vectors verified by an **independent reference decoder** (`tests/independent-envelope-decoder.ts`) sharing zero parser code with `src/envelope/`.
6. **Negative & Key-Commitment Vectors:** Multi-recipient Invisible-Salamander `FK_1 != FK_2` substitution rejected by `keyCommit`; 12 small-order X25519 points rejected; KDF DoS (`m * t > 393216`, `m > 131072`, `t > 6`) rejected in `< 5 ms`; empty chunk rejected; trailing byte rejected pre-KDF; uniform `AUTHENTICATION_FAILED` across wrong password/key/header/tag/ciphertext mutations.
