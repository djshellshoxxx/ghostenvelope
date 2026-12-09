# GhostPay Data-Only Interoperability Specification

**Status:** Frozen v1 Interoperability Specification (Gate `G-INTEROP`)  
**Upstream Reference:** `djshellshoxxx/GhostPay` commit `79389d42ad60d58017e002f5ce031f0ebdddaf4c` (`packages/invoice-schema`, `packages/chain-adapters`)  
**Boundary Rule:** Strictly **data-only** file parsing, validation, local secp256k1 signature verification, and byte-exact re-export. GhostEnvelope NEVER accesses GhostPay wallets, keys, IndexedDB stores, sessions, RPCs, or transaction signing.

---

## 1. Supported GhostPay Artifacts & Hard Size Caps

| Artifact | Canonical Filename | Payload Kind ID | Max UTF-8 Size | Decoded Limit |
| --- | --- | --- | --- | --- |
| **GhostPay Payment Request File** | `ghostpay-request.gpr.json` | `0x04` (`ghostpay-payment-request`) | `24,576` bytes (`24 KiB`) | Decoded `#gpi=v1.` JSON `<= 16,384` bytes (`16 KiB`) |
| **GhostPay Signed Receipt** | `ghostpay-receipt.json` | `0x05` (`ghostpay-receipt`) | `65,536` bytes (`64 KiB`) | Closed 10-field JSON object |

Raw `#gpi=v1.<base64url>` fragment text MAY also be pasted in the GhostPay Create UI; GhostEnvelope validates the fragment strictly and wraps it unmodified into canonical `ghostpay-request.gpr.json` bytes before encrypting.

**Byte-Preservation Invariant:** When sealing and opening `0x04` or `0x05` payloads, GhostEnvelope encrypts and re-exports the **exact original bytes** (`rawCanonicalBytes`) without trimming, normalizing, re-signing, or altering any payment field.

---

## 2. Strict JSON & Base64url Encoding Rules

### 2.1 Strict Canonical JSON (`src/ghostpay/json.ts`)

Mirroring `GhostPay/packages/invoice-schema/src/json.ts`:
- Input MUST be valid UTF-8 decoded with `new TextDecoder("utf-8", { fatal: true })` and MUST contain no unpaired UTF-16 surrogates.
- Maximum nesting depth: `MAX_DEPTH = 8`.
- Numbers: safe non-negative integers ONLY (`/^(?:0|[1-9][0-9]{0,15})$/` and `Number.isSafeInteger(n)`). Reject negative numbers, floats, exponents, leading zeros, `NaN`, `Infinity`, and numbers `> 2^53 - 1`.
- Objects: reject duplicate keys; reject prototype-pollution keys (`__proto__`, `constructor`, `prototype`); plain objects only (`Object.create(null)` or `Object.prototype`).
- Canonical serialization (`canonicalize`): recursively sort object keys lexicographically (UTF-16 code unit order), emit zero whitespace, deterministic JSON string escaping.
- For canonical-byte verification (`#gpi=v1.` decoded payload), verify the input UTF-8 bytes equal `canonicalize(parsed)` byte-for-byte.

### 2.2 Strict Unpadded Base64url (`src/ghostpay/base64url.ts`)

- Alphabet: `[A-Za-z0-9_-]` only; NO `=` padding, NO whitespace, NO `+` or `/`.
- Length `mod 4 !== 1`.
- Non-canonical trailing bits in the final 6-bit character MUST be zero (reject any non-canonical encoding).

### 2.3 Text Hygiene (GhostPay S3-12)

Every free-text field (`lineItems[i].description`, `memo`) MUST satisfy:
- Non-empty string, valid UTF-16 (no lone surrogates), already in Unicode **NFC** (`s === s.normalize("NFC")`).
- Code-point count (`for (const _ of s)`) in `1 .. max` (`MAX_DESCRIPTION_LENGTH = 200`, `MAX_MEMO_LENGTH = 500`).
- Reject all forbidden characters:
  - Bidirectional controls: `U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`, `U+061C`
  - Zero-width / invisible / line separators: `U+200B–U+200D`, `U+2060`, `U+FEFF`, `U+00AD`, `U+180E`, `U+2028`, `U+2029`
  - Unicode tag characters: `U+E0000–U+E007F`
  - C0/C1 control characters: `U+0000–U+001F`, `U+007F–U+009F`, **except** `U+000A` (`\n`) is allowed in `memo` ONLY.
- Error messages MUST NEVER echo offending text or characters.

---

## 3. Payment Request File (`ghostpay-request.gpr.json`) & `#gpi=v1.` Envelopes

### 3.1 Request File Wrapper

Closed 3-key JSON object (outer JSON whitespace permitted, UTF-8 byte length `<= 24,576`):

```json
{"format":"ghostpay-payment-request","version":1,"fragment":"#gpi=v1.<unpadded-base64url>"}
```

- `format` MUST strictly equal `"ghostpay-payment-request"`.
- `version` MUST strictly equal `1`.
- `fragment` MUST start with `"#gpi=v1."`, have encoded payload length `<= Math.ceil((16384 * 4) / 3)` (`21,846` chars), decode via strict unpadded base64url to `<= 16,384` bytes, decode as fatal UTF-8, and parse as canonical strict JSON.

### 3.2 `#gpi=v1.` Envelope Modes

| `alg` | Closed Keys | Cryptography & Validation |
| --- | --- | --- |
| `"none"` | `alg`, `inv`, `sig` | Validate `inv` (`Invoice` v1/v2) and verify `sig` (`128` lowercase hex chars). |
| `"A256GCM"` | `alg`, `pub`, `enc`, `sig` | Bearer-encrypted private part (`{lineItems, memo?}`). `enc = {k, n, c}` (`k`: 64 hex, `n`: 24 hex, `c`: hex `>= 32` chars). `AAD = UTF8("GPI1") \|\| u64_BE(pub.chainId) \|\| hexToBytes(pub.signer)` (`4 + 8 + 33 = 45` B). Decrypt with `AES-256-GCM`, parse strict canonical JSON `{lineItems, memo?}`, merge with `pub`, validate full `Invoice`, verify `sig`. |
| `"A256GCM-PW"` | `alg`, `chainId`, `signer`, `kdf`, `enc` | Passphrase-encrypted whole `{inv, sig}` (ADR-0020). `kdf = {N, r, p, s}` where **`N in {32768, 65536, 131072}` (`2^15, 2^16, 2^17`), `r === 8`, `p === 1`**, `s` is 22-char base64url (`16` B); `enc = {n, c}` (`n`: 16-char base64url `12` B, `c`: base64url `>= 23` chars). Without GhostPay passphrase, return `trustStatus: "encrypted-passphrase-locked"` with unauthenticated claimed header `{chainId, signer, kdf}` (zero KDF work!). When user explicitly provides GhostPay passphrase: run `scryptAsync(NFKC(pw) UTF-8, s, {N, r: 8, p: 1, dkLen: 32})` **inside `crypto-worker.ts`**, `AAD = UTF8("GPI1-PW\0") \|\| u64_BE(chainId) \|\| hexToBytes(signer) \|\| u32_BE(N) \|\| u32_BE(r) \|\| u32_BE(p) \|\| s` (`8 + 8 + 33 + 12 + 16 = 77` B), decrypt `AES-256-GCM`, parse canonical `{inv, sig}`, verify `inv.chainId === header.chainId && inv.signer === header.signer`, validate `Invoice`, verify `sig`. |

Reject any other `alg` value fail-closed with `GHOSTPAY_VALIDATION_FAILED`.

---

## 4. `Invoice` v1 / v2 Schema & Signature Verification

### 4.1 Closed Field Schema

Allowed keys: `v`, `chainId`, `schemeId`, `metaAddress`, `nonce`, `fiat`, `token`, `amountPolicy`, `quote`, `expiresAt`, `lineItems`, `tax`, `feePolicy`, `signer`, optional `memo`, and `bufferPolicy` (REQUIRED iff `v === 2`, FORBIDDEN iff `v === 1`):

- `v`: `1` or `2`
- `chainId`: safe integer `>= 1`
- `schemeId`: `1`
- `metaAddress`: `/^st:eth:0x([0-9a-f]{132})$/` — two 33-byte compressed secp256k1 points (`spendPub` = chars `0..66`, `viewPub` = chars `66..132`), both valid curve points (`secp256k1.Point.fromHex`), and `spendPub !== viewPub`.
- `nonce`: `/^[0-9a-f]{32}$/`
- `fiat`: `{ currency: /^[A-Z]{3}$/, minorUnits: /^(?:0|[1-9][0-9]{0,29})$/ }`
- `token`: `"native"` or `/^0x[0-9a-f]{40}$/`
- `amountPolicy`: `{ mode: "fiat_quote" }` (no `tokenAmount`) OR `{ mode: "fixed_token", tokenAmount: /^[1-9][0-9]{0,77}$/ }` with `BigInt(tokenAmount) <= (1n << 256n) - 1n`
- `quote`: `{ source: /^[a-z0-9][a-z0-9._:-]{0,63}$/, timestamp: int[0..253402300799], expiresAt: int[0..253402300799], maxSlippageBps: int[0..10000] }` with `quote.expiresAt >= quote.timestamp`
- `expiresAt`: safe integer in `[0, 253_402_300_799]` (exclusive expiry: expired when `nowSec >= expiresAt`)
- `lineItems`: array of `0..50` items `{ description: text(1..200), quantity: /^[1-9][0-9]{0,8}$/, unitMinorUnits: /^(?:0|[1-9][0-9]{0,29})$/ }`
- `tax`: `{ rateBps: int[0..10000], minorUnits: /^(?:0|[1-9][0-9]{0,29})$/ }`
- `feePolicy`: `"payer_pays"` or `"seller_pays"`
- `memo` (optional): `text(1..500, allowLf=true)`
- `signer`: `/^(?:02|03)[0-9a-f]{64}$/` and valid `secp256k1.Point.fromHex(signer)`
- `bufferPolicy` (`v === 2` only): `{ accepted: boolean, minWei: /^(?:0|[1-9][0-9]{0,77})$/, maxWei: /^(?:0|[1-9][0-9]{0,77})$/, refund: "none" }`, values `<= 2^256 - 1`; if `!accepted` then `minWei === 0n && maxWei === 0n`; if `accepted` then `token !== "native"` and `1n <= minWei <= maxWei`.

### 4.2 Invoice Signature Verification

```text
canonicalInvoiceBytes = UTF8(canonicalize(validatedInvoice))
invoiceDigest         = keccak_256(UTF8("GhostPay.Invoice.v1\0") || canonicalInvoiceBytes)
signatureValid        = secp256k1.verify(hexToBytes(sig), invoiceDigest, hexToBytes(invoice.signer), { prehash: false, lowS: true })
```

- `sig` MUST match `/^[0-9a-f]{128}$/` (64-byte compact `r || s`, strictly low-s).
- High-s signatures MUST be rejected.

---

## 5. `SignedReceipt` v1 Schema & Signature Verification

Closed 10-key JSON object (UTF-8 `<= 65,536` bytes):
- `version`: `1`
- `invoiceDigest`: `/^0x[0-9a-f]{64}$/` (lowercase)
- `chainId`: safe integer `> 0`
- `txHash`: `/^0x[0-9a-f]{64}$/` (lowercase)
- `stealthAddress`: `/^0x[0-9a-f]{40}$/` (lowercase)
- `asset`: `"native"` or `/^0x[0-9a-f]{40}$/` (lowercase)
- `amountMinorUnits`: `/^[1-9][0-9]{0,77}$/` and `BigInt <= (1n << 256n) - 1n`
- `issuedAt`: safe integer `> 0` (Unix seconds)
- `signerPublicKey`: `/^(?:02|03)[0-9a-f]{64}$/` (lowercase valid `secp256k1` compressed point)
- `signature`: `/^[0-9a-f]{128}$/` (64-byte compact low-s ECDSA)

Signature verification over the 9 payload keys (excluding `signature`):

```text
canonicalReceiptPayload = canonicalize(receiptPayload)
receiptDigest           = keccak_256(UTF8("GhostPay/receipt/v1\n") || UTF8(canonicalReceiptPayload))
signatureValid          = secp256k1.verify(hexToBytes(signature), receiptDigest, hexToBytes(signerPublicKey), { prehash: false, lowS: true })
```

---

## 6. Trust Classification & Out-of-Band Signer Pinning

Pinned signer input format: 66 hex characters (no `0x` prefix, compared case-insensitively after validating `secp256k1.Point.fromHex`).

| `GhostPayTrustStatus` | Condition | Mandatory UI Badge & Disclosure |
| --- | --- | --- |
| `"invalid-signature"` | ECDSA verification fails | RED — `"Invalid Signature — Do NOT trust or pay"` |
| `"valid-signature-unpinned"` | ECDSA valid; no matching user-supplied pin | AMBER — `"Valid Self-Signature (Integrity Only — Seller Identity NOT Verified)"` |
| `"trusted-pinned-signer"` | ECDSA valid AND signer matches user-supplied out-of-band pinned key | GREEN — `"Signature Matches Your Pinned Signer Key"` |
| `"encrypted-passphrase-locked"` | `A256GCM-PW` fragment before GhostPay passphrase is provided | NEUTRAL/AMBER — `"GhostPay Passphrase Locked — Claimed Header Unauthenticated"` |

Every GhostPay Open view MUST prominently display: *"Successful GhostEnvelope decryption does NOT prove seller identity or authorize a payment. Export the unmodified file and complete verification inside GhostPay."*

---

## 7. Static Chain & Token Allowlist (`src/ghostpay/registry.ts`)

Mirrored verbatim from `djshellshoxxx/GhostPay@79389d42` (`packages/chain-adapters/src/config/chains.ts` & `tokens.ts`):

### 7.1 Chains

| Chain ID | Name | Native Symbol | Decimals | Testnet | GhostPay Enabled |
| --- | --- | --- | --- | --- | --- |
| `11155111` | Ethereum Sepolia | `ETH` | `18` | Yes | Yes |
| `84532` | Base Sepolia | `ETH` | `18` | Yes | Yes |
| `11155420` | OP Sepolia | `ETH` | `18` | Yes | Yes |
| `421614` | Arbitrum Sepolia | `ETH` | `18` | Yes | Yes |
| `80002` | Polygon Amoy | `POL` | `18` | Yes | Yes |
| `97` | BNB Smart Chain Testnet | `tBNB` | `18` | Yes | Yes |
| `43113` | Avalanche Fuji | `AVAX` | `18` | Yes | Yes |
| `1` | Ethereum | `ETH` | `18` | No | No (Mainnet disabled) |
| `8453` | Base | `ETH` | `18` | No | No (Mainnet disabled) |
| `10` | OP Mainnet | `ETH` | `18` | No | No (Mainnet disabled) |
| `42161` | Arbitrum One | `ETH` | `18` | No | No (Mainnet disabled) |
| `137` | Polygon PoS | `POL` | `18` | No | No (Mainnet disabled) |
| `56` | BNB Smart Chain | `BNB` | `18` | No | No (Mainnet disabled) |
| `43114` | Avalanche C-Chain | `AVAX` | `18` | No | No (Mainnet disabled) |

### 7.2 Allowlisted Testnet ERC-20 Tokens (All 6 Decimals)

| Chain ID | Symbol | Canonical Address (compared lowercase) |
| --- | --- | --- |
| `11155111` | `USDC` | `0x1c7d4b196cb0c7b01d743fbc6116a902379c7238` |
| `84532` | `USDC` | `0x036cbd53842c5426634e7929541ec2318f3dcf7e` |
| `11155420` | `USDC` | `0x5fd84259d66cd46123540766be93dfe6d43130d7` |
| `421614` | `USDC` | `0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d` |
| `80002` | `USDC` | `0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582` |
| `43113` | `USDC` | `0x5425890298aed601595a70ab815c96711a31bc65` |
| `11155111` | `EURC` | `0x08210f9170f89ab7658f0b5e3ff39b0e03c594d4` |
| `84532` | `EURC` | `0x808456652fdb597867f38412077a9182bf77359f` |
| `43113` | `EURC` | `0x5e44db7996c682e92a960b65ac713a54ad815c6b` |

Any chain ID or token contract not listed above MUST be clearly flagged as **Unrecognized Chain / Unrecognized Token** with raw chain ID / lowercase contract address displayed verbatim (never auto-formatted with guessed decimals).
