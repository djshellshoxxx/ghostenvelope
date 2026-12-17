# GhostEnvelope Binary Wire Format Specification (`GENV` v1 & `GENV` v2)

**Status:** Phase 0 Developer-Ready Wire Format Specification  
**Companion Specifications:** [`CRYPTOGRAPHIC_SPEC.md`](CRYPTOGRAPHIC_SPEC.md), [`EXPIRATION_POLICY.md`](EXPIRATION_POLICY.md), [`PROTOCOL.md`](PROTOCOL.md)

---

## 1. Canonical Serialization Conventions

- **Endianness:** All multi-byte unsigned integers (`u16`, `u32`, `u64`) are **big-endian**.
- **Half-Open Ranges:** All byte slices `[start, end)` are inclusive of `start` and exclusive of `end` (length `end - start`).
- **Overflow-Safe Bounds:** Decoders MUST compare remaining bytes via subtraction (`end - pos < needed`) and compare `u64` fields as `BigInt` against `BigInt(remaining)` and `BigInt(maxAllowed)` before narrowing to JS `Number`.
- **Reserved Fields:** All reserved bytes and unused flag bits MUST be `0`. Non-zero values MUST fail closed with `UNSUPPORTED_VERSION`.
- **Version Dispatch:** All envelopes begin with `magic = "GENV"` (`0x47, 0x45, 0x4E, 0x56`) at `[0, 4)` and `version` at `[4, 5)`:
  - `version === 0x01`: Dispatches to frozen `GENV` v1 parser/opener (`docs/PROTOCOL.md`, preserved 100% unchanged).
  - `version === 0x02`: Dispatches to `GENV` v2 Ephemeral Deniable Envelope parser/opener (defined below).
  - Any other `version`: Fails closed with `UNSUPPORTED_VERSION`.

---

## 2. `GENV` v1 Wire Format (Frozen — Preserved Unchanged)

See [`docs/PROTOCOL.md`](PROTOCOL.md) §4–§7 for the exact frozen byte layout:
- `magic ("GENV")` + `version (0x01)` + `headerBase (28 B)` + `1..16` recipient slots (`0x01` Argon2id PW `100 B` max 1; `0x02` HPKE X25519 `83 B`) + `keyCommit (32 B)` + framed chunk stream (`chunkFlags[1] || ctLen[4] || ct`) + encrypted `innerHeader` v1 (`18..400 B`) + payload + optional size-bucket padding.
- Minimum valid `GENV` v1 envelope size: `MIN_GENV_V1_BYTES = 182` bytes.
- Associated auxiliary formats preserved unchanged:
  - **`GEAR` v1** (`payloadKind = 0x03`): Local multi-file archive (`1..64` files, case-insensitive NFC deduplication, strict filename/MIME checks).
  - **`GEKB` v1** (`.gekey`): Exact `103`-byte optional password-encrypted X25519 private key backup.

---

## 3. `GENV` v2 Wire Format (`version = 0x02` — Fixed Dual-Compartment Deniable Envelope)

```text
+-------------------------------------------------------------------+
| Public Header (fully hashed into headerHash = SHA-256(...))       |
|   [0, 32)           Header Base (exact 32 bytes)                  |
|   [32, 57)          Shared Argon2id Block (exact 25 bytes)        |
|   [57, 57+S)        Compartment 0 Slot Wrap (S = 88 + H*96 bytes) |
|   [57+S, 57+2*S)    Compartment 1 Slot Wrap (S = 88 + H*96 bytes) |
+-------------------------------------------------------------------+
| Key Commitment Block (exact 64 bytes)                             |
|   [pubEnd, pubEnd+32)      keyCommit[0] (32 bytes)                |
|   [pubEnd+32, pubEnd+64)   keyCommit[1] (32 bytes)                |
+-------------------------------------------------------------------+
| Encrypted Compartment 0 Stream (exact C_wire bytes, no framing)   |
|   Chunk[0] || Chunk[1] || ... || Chunk[K-1]                       |
+-------------------------------------------------------------------+
| Encrypted Compartment 1 Stream (exact C_wire bytes, ends at EOF)  |
|   Chunk[0] || Chunk[1] || ... || Chunk[K-1]                       |
+-------------------------------------------------------------------+
```

Where:
- `H = hpkeSlotsPerCompartment` (`0..8`)
- `S = 88 + H * 96`
- `pubEnd = 57 + 2 * S`
- `chunkSizeBytes = 1 << chunkSizeExp` (`16 KiB .. 1 MiB`)
- `K = Math.ceil(slotCapacityBytes / chunkSizeBytes)` (strictly `>= 1`)
- `C_wire = slotCapacityBytes + K * 16` (each chunk contributes its plaintext bytes + 16-byte AEAD tag)
- **Exact Total Wire Length Invariant:** `envelope.length === pubEnd + 64 + 2 * C_wire` (checked pre-crypto! Any mismatch -> `MALFORMED_ENVELOPE`).
- **Minimum Valid `GENV` v2 Envelope Size:** `MIN_GENV_V2_BYTES = 297 + 2 * (512 + 16) = 1,353` bytes (`H = 0`, `slotCapacityBytes = 512`, `K = 1`).

### 3.1 `GENV` v2 Header Base (Exact 32 Bytes, `[0, 32)`)

| Offset | Size | Field | Type | Constraints |
| --- | ---: | --- | --- | --- |
| `0` | `4` | `magic` | bytes | `0x47, 0x45, 0x4E, 0x56` (`"GENV"`) |
| `4` | `1` | `version` | `u8` | `0x02` |
| `5` | `1` | `aeadId` | `u8` | `0x02` (`AES-256-GCM`, v2 default) or `0x01` (`XChaCha20-Poly1305`); any other -> `UNSUPPORTED_VERSION` |
| `6` | `1` | `flags` | `u8` | Reserved `0x00` in v2 (all bits MUST be `0`, else `UNSUPPORTED_VERSION`) |
| `7` | `1` | `chunkSizeExp` | `u8` | Integer in `[14, 20]` (`16 KiB .. 1 MiB`; default `16` = `64 KiB`) |
| `8` | `16` | `fileId` | bytes | 128-bit CSPRNG random envelope ID (fresh per seal) |
| `24` | `4` | `slotCapacityBytes` | `u32 BE` | Strictly `512 <= slotCapacityBytes <= 33_554_432` (`32 MiB` per compartment, `64 MiB` combined plaintext ceiling) |
| `28` | `1` | `hpkeSlotsPerCompartment` | `u8` | Integer in `[0, 8]` (identical symmetric slot count on both compartments) |
| `29` | `3` | `reserved` | bytes | MUST be `0x00, 0x00, 0x00` (else `UNSUPPORTED_VERSION`) |

### 3.2 `GENV` v2 Shared Argon2id Block (Exact 25 Bytes, `[32, 57)`)

| Offset | Size | Field | Type | Constraints |
| --- | ---: | --- | --- | --- |
| `32` | `4` | `memoryKiB` (`m`) | `u32 BE` | Strictly `19456 <= m <= 131072` |
| `36` | `4` | `iterations` (`t`) | `u32 BE` | Strictly `2 <= t <= 6` and `m * t <= 393216` |
| `40` | `1` | `parallelism` (`p`) | `u8` | Strictly `1` |
| `41` | `16` | `sharedSalt` | bytes | 128-bit CSPRNG random salt |

### 3.3 Per-Compartment Slot Wrap (`S = 88 + H * 96` Bytes, Twice: `c = 0` then `c = 1`)

| Relative Offset | Size | Field | Type | Constraints |
| --- | ---: | --- | --- | --- |
| `+0` | `24` | `wrapNonce` | bytes | 24 CSPRNG bytes (`AES-256-GCM` uses `[0, 12)` as IV and binds all 24 B in AAD; `XChaCha20` uses all 24 B) |
| `+24` | `64` | `wrappedSlotSecret` | bytes | AEAD ciphertext over `stageKey (32 B) || deviceKeyId (16 B)` + 16-byte tag (or 64 CSPRNG bytes if compartment unused) |
| `+88` | `H * 96` | `hpkeSlots[0..H-1]` | bytes | Each entry: `enc (32 B)` + `wrappedSlotSecret (64 B)`. Unused slots MUST populate `enc` with a genuine random Curve25519 public key and `wrappedSlotSecret` with 64 CSPRNG bytes. |

### 3.4 Discrete `slotCapacityBytes` Buckets (Creation Side)

To avoid revealing exact secret/decoy lengths through `slotCapacityBytes`:
- Standard buckets: `[512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576]` bytes.
- Above `1 MiB` (`1,048,576` B): next multiple of `262,144` bytes (`256 KiB`), up to `33,554,432` bytes (`32 MiB`).
- When creating a dual-compartment envelope, select the smallest bucket `>= max(unpaddedCompartment0Bytes, unpaddedCompartment1Bytes)`.
- Decoders accept any `slotCapacityBytes` in `[512, 33_554_432]` whose exact total file length matches `pubEnd + 64 + 2 * C_wire`.

---

## 4. `GENV` v2 Encrypted Inner Stream & Authenticated Expiration Header (`innerVersion = 0x02`)

Every decrypted compartment stream has exact length `slotCapacityBytes`:

```text
+-------------------------------------------------------+
| Inner Header v2 (47 .. 429 bytes, fully encrypted)    |
+-------------------------------------------------------+
| Payload Bytes (exact payloadLength bytes)             |
+-------------------------------------------------------+
| CSPRNG Padding (exact paddingLength bytes)            |
+-------------------------------------------------------+
```

### 4.1 Inner Header v2 Binary Layout

| Offset | Size | Field | Type | Constraints |
| --- | ---: | --- | --- | --- |
| `0` | `1` | `innerVersion` | `u8` | `0x02` (else `UNSUPPORTED_VERSION`) |
| `1` | `1` | `payloadKind` | `u8` | `0x01`=file, `0x02`=note, `0x03`=archive (`GEAR` v1), `0x04`=ghostpay-payment-request, `0x05`=ghostpay-receipt |
| `2` | `1` | `policyFlags` | `u8` | Bit 0: `hasExpiresAtMs`; Bit 1: `hasMaxExtractions`; Bit 2: `isDeviceBound` (MUST match `deviceKeyId !== 0^16`!); Bit 3: `expireOnSessionEnd`; Bits `4..7`: MUST be `0` (`UNSUPPORTED_VERSION`) |
| `3` | `16` | `policyId` | bytes | 128-bit CSPRNG opaque policy identifier (used only when local policy ledger is enabled) |
| `19` | `8` | `expiresAtMs` | `u64 BE` | Unix epoch milliseconds UTC. MUST be `0` when Bit 0 = `0`; MUST be `> 0` and `<= 8_640_000_000_000_000` (valid JS Date range) when Bit 0 = `1` |
| `27` | `4` | `maxExtractions` | `u32 BE` | MUST be `0` when Bit 1 = `0`; MUST be `1..1_000_000` when Bit 1 = `1` |
| `31` | `2` | `nameLen` | `u16 BE` | `0..255` UTF-8 bytes |
| `33` | `nameLen` | `nameUtf8` | bytes | Fatal UTF-8 sanitized filename (rejects paths, `.`/`..`, C0/C1/BiDi controls; empty allowed) |
| `+0` | `2` | `mimeLen` | `u16 BE` | `0..127` bytes |
| `+2` | `mimeLen` | `mimeAscii` | bytes | Printable ASCII `0x20..0x7E` |
| `+0` | `8` | `payloadLength` | `u64 BE` | Checked as `BigInt` against remaining bytes and per-`payloadKind` ceiling before narrowing |
| `+8` | `4` | `paddingLength` | `u32 BE` | MUST equal exact remaining bytes: `innerHeaderLen + payloadLength + paddingLength === slotCapacityBytes` |

**Cross-Field Authentication Invariants:**
1. **`isDeviceBound` & `policyId === deviceKeyId` Check:** `(policyFlags & 0x04) !== 0` MUST equal `(deviceKeyId !== 0^16)`. When `isDeviceBound === true`, `constantTimeEqual(innerHeader.policyId, slot.deviceKeyId)` MUST hold! Whenever `(policyFlags & 0x06) !== 0` (`hasMaxExtractions` or `isDeviceBound`), `innerHeader.policyId` MUST NOT be all-zero (`0^16`). Any mismatch rejects fail-closed with `MALFORMED_ENVELOPE`.
2. **`expireOnSessionEnd` Requires Device Binding:** `(policyFlags & 0x08) !== 0` MUST imply `(policyFlags & 0x04) !== 0` (`isDeviceBound === true`), else `MALFORMED_ENVELOPE`.
3. **Exact Padding Accounting (v2 Uncapped by v1 `1 MiB` Ceiling):** `innerHeaderLen + payloadLength + paddingLength === slotCapacityBytes` (else `MALFORMED_ENVELOPE`). Note: v1's `MAX_PADDING_BYTES = 1 MiB` applies ONLY to `GENV` v1; in `GENV` v2, `0 <= paddingLength <= slotCapacityBytes - innerHeaderLen` (up to `33,554,385` bytes when pairing a small decoy with a `32 MiB` confidential payload).
4. **Note UTF-8 Strictness:** When `payloadKind === 0x02`, payload bytes MUST decode strictly via `new TextDecoder("utf-8", { fatal: true })` (else `MALFORMED_PAYLOAD`).

---

## 5. Pre-Crypto Outer Framing Validation Order (`inspectEnvelope` / `openEnvelope`)

Decoders MUST execute all structural checks **before** running Argon2id, HPKE, or AEAD (preserving 100% frozen v1 error codes):
1. Reject non-`Uint8Array` or `SharedArrayBuffer` -> **`UNSUPPORTED_FORMAT`**.
2. Check `bytes.length < 4` or `bytes[0..4) !== "GENV"` -> **`UNSUPPORTED_FORMAT`**.
3. Check `bytes.length < 5` -> **`MALFORMED_ENVELOPE`**.
4. Dispatch on `version = bytes[4]`:
   - `0x01` -> frozen v1 validator (`docs/PROTOCOL.md`).
   - `0x02` -> validate `headerBase` (`aeadId`, `flags === 0`, `chunkSizeExp in [14, 20]`, `slotCapacityBytes in [512, 33_554_432]`, `hpkeSlotsPerCompartment in [0, 8]`, `reserved === 0`), validate `sharedArgon2` (`m`, `t`, `p`, `m * t <= 393_216`), check `bytes.length <= MAX_GENV_V2_ENVELOPE_BYTES` (`68 MiB` = `71,303,168` B; max valid v2 with `H=8, 32 MiB, chunkSizeExp=14` is `67,176,233` B -> `RESOURCE_LIMIT` if exceeded), and check exact total length `bytes.length === pubEnd + 64 + 2 * C_wire` (`MALFORMED_ENVELOPE`).
   - Any other -> **`UNSUPPORTED_VERSION`**.
5. Only after Step 4 passes may `openEnvelope` invoke Argon2id / HPKE / AEAD. Once Step 4 passes, any secret/key/tag/commit/multi-match failure MUST return uniform `AUTHENTICATION_FAILED` (never revealing whether a password failed slot 0, slot 1, or `keyCommit`).

---

## 6. `GENV` v2 Inspection & Opened Envelope API Shapes (`src/envelope/`)

- **`EnvelopeInspection` (Union across v1 & v2):**
  - `version: 1 | 2`
  - `aead: AeadSuite`
  - `padded: boolean` (always `true` for v2)
  - `chunkSizeBytes: number`
  - `chunkCount: number` (chunks per compartment for v2)
  - `totalBytes: number`
  - `headerBytes: number`
  - `hasPasswordSlot: boolean` (always `true` structurally for v2)
  - `passwordKdf?: Argon2Params` (always populated for v2 from `[32, 41)` — used by `peekEnvelopeKdfHint` for Tor Safer timeout scaling!)
  - `recipientKeySlotCount: number` (`hpkeSlotsPerCompartment` for v2)
  - `slotCapacityBytes?: number` (populated for v2)
  - `deniableFormat?: boolean` (`true` for v2)
- **`OpenedEnvelope` (Strict Privacy Contract):**
  - Retains all v1 fields (`kind`, `payload`, `archiveEntries?`, `filename`, `mimeType`, `aead`, `padded`, `authenticated: true`).
  - Adds optional `envelopeVersion: 1 | 2` and optional `policy?: OpenedPolicySummary` (`policyIdHex`, `expiresAtMs`, `maxExtractions`, `usedExtractions`, `remainingExtractions`, `isDeviceBound`, `expireOnSessionEnd`).
  - **NEVER** exposes `compartmentIndex` (`0` vs `1`) or any `"decoy"` / `"real"` classification.
- **HPKE-Only `GENV` v2 Seal:** Sealing with X25519 recipients and no password populates `sharedArgon2` with `standard` params + CSPRNG salt and fills both 88-byte password wrap fields with CSPRNG bytes, preserving identical outer structure.
- **Dual-KDF Seal Timeout:** Sealing a dual-password `GENV` v2 envelope runs Argon2id twice (`2 * m * t`), so `computeCryptoTimeoutMs` scales seal timeouts by `2×` when sealing v2 dual-password envelopes.
