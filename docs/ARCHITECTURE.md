# Architecture and module boundaries

**Status:** proposed implementation architecture, not existing code.

## Data flow

```mermaid
flowchart LR
  A[Local typed payload] --> V[Schema validator]
  V --> E[Authenticated envelope encryption]
  E --> C[PNG steganographic carrier encoder]
  I[Local PNG image] --> C
  C --> Q[Independent local round-trip verifier]
  Q --> O[Download PNG]
  O --> D[Recipient local PNG decoder]
  D --> X[Authenticated decryptor]
  X --> S[Strict type validator]
  S --> U[Safe preview and explicit export]
```

All operations occur in the client. The browser build must function after loading with its network disabled. Hosting via GitHub Pages is a distribution choice, not a relay. An offline, integrity-verified release is preferred for higher threat models.

## Suggested monorepo layout

```text
apps/web/                      UI, accessibility, CSP, downloads
packages/envelope/             versions, canonical encoding, limits, parser
packages/crypto/               small reviewed crypto adapters and KDF
packages/carrier-png/          decoded pixel representation; capacity; encoder/decoder
packages/integrations-ghostpay/ strict import/export validators (no wallet code)
packages/test-vectors/         public synthetic fixtures, negative vectors
docs/                          design, threat model, release evidence
```

Keep dependencies directed inward: UI → integration / envelope / carrier → crypto primitives. Crypto and codec packages must not import UI, external request code, GhostPay wallet/signing libraries, or each other cyclically. Browser file I/O remains at application boundary.

## Typed interfaces (illustrative, subject to specification freeze)

```ts
type PayloadKind = "ghostpay-invoice" | "ghostpay-receipt" | "text";
type EncryptionMode = "recipient-x25519" | "password-argon2id";
type EnvelopeV1 = Uint8Array; // opaque authenticated ciphertext framing
type CarrierPng = Uint8Array;

interface EncodeInput {
  kind: PayloadKind;
  payload: Uint8Array;
  carrier: CarrierPng;
  protection:
    | { mode: "recipient-x25519"; recipientPublicKey: Uint8Array }
    | { mode: "password-argon2id"; password: string };
}
interface EncodeResult {
  outputPng: CarrierPng;
  formatVersion: 1;
  verifiedRoundTrip: true;
}
interface DecodeResult {
  kind: PayloadKind;
  payload: Uint8Array;
  authenticated: true; // content authentication; not identity assurance
}
```

API contracts must use explicit typed errors; passwords/private keys must never appear in serializable logs or analytics. Public key provenance must be shown and verified out of band when sender authenticity matters.

## Runtime and isolation

- Parse image headers and pixel counts before allocating. Bound width, height, decoded memory, time, and payload bytes. Use tested PNG codecs.
- Perform large operations in dedicated Web Workers with cancellation, timeouts and bounded memory; workers must not persist secrets.
- Use memory-only secrets by default; do not place decrypted payloads or keys in IndexedDB, localStorage, Service Worker caches, URLs, or logs.
- Apply restrictive CSP; no remote dependencies; pinned offline assets; sanitize displayed strings and downloads; do not render untrusted active HTML/SVG.
- File download creates a new Blob and uses a neutral suggested filename, not source-provided untrusted path elements.
- If a higher-trust desktop app is developed, it uses the same frozen wire spec and golden test vectors as the web client.

## GhostPay integration boundary

Define a **data-only** interoperability adapter. Require an explicitly supported version of GhostPay invoice/receipt schema, strict limits, recognized EVM testnet chain ID and allowlisted asset where relevant, string/number normalization, binding between invoice fields and any cryptographic signature. Mark signature/provenance as **unverified** if it cannot be independently established. Never silently rewrite recipient, amount, chain, expiration or fee fields. Importing a recovered object in GhostPay must trigger GhostPay's normal review, signing, payment, network, and recovery gates.

Do not depend on live GhostPay APIs or assume existing JSON schemas until inspected and verified; align with their documented import/export contract in a separate integration milestone.

## Design decisions requiring review

1. Cryptographic runtime: evaluated libsodium/WASM vs a vetted browser-native composition; confirm algorithm availability, offline reproducibility, audit evidence and compatibility.
2. Precise authenticated framing and canonical encoding format.
3. Supported PNG bit depth/color types, transparency and color conversions.
4. Whether key mode and password mode both ship in MVP; never substitute unreviewed custom public-key sealed-box composition.
5. Hard size/memory/time limits after measurements on low-memory mobile and Tor Browser.
