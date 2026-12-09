# GhostEnvelope System Architecture & Module Contracts

**Status:** Frozen v1 Architecture Specification — Reconciled After Independent Design Review (Phase 1 Design Gate)  
**Companion Documents:** [`PRODUCT_SPEC.md`](PRODUCT_SPEC.md), [`PROTOCOL.md`](PROTOCOL.md), [`STEGANOGRAPHY.md`](STEGANOGRAPHY.md), [`GHOSTPAY_INTEROP.md`](GHOSTPAY_INTEROP.md), [`THREAT_MODEL.md`](THREAT_MODEL.md)

---

## 1. Architectural Principles

1. **Zero Backend:** Compiles to static HTML, CSS, and ES module JS served via GitHub Pages (`/ghostenvelope/`) or a verified local offline archive. No backend API, relay, database, telemetry, or remote runtime asset exists.
2. **Inward-Directed Module DAG:** Core modules (`src/shared/`, `src/crypto/`, `src/envelope/`, `src/png/` core, `src/stego/`, `src/ghostpay/`, `src/help/`) are DOM-free, network-free, storage-free TypeScript libraries testable under Node.js and Web Workers. All browser DOM/File/Blob I/O stays exclusively in `src/ui/` and `src/main.ts`.
3. **Hostile-Input Worker Isolation:** All heavy or untrusted binary operations (PNG single-pass decode/encode, `GES1` stego embed/extract/round-trip, `Argon2id` + `GENV` seal/open/verify, `.gekey` backup, `GEAR` v1 archive pack/unpack, and GhostPay `A256GCM-PW` `scrypt` inspection) run in dedicated module Web Workers with `AbortSignal` cancellation, KDF-scaled timeouts, and termination on every exit path.
4. **Tor Browser Compatibility:** Zero WebAssembly, zero Canvas `getImageData`, zero WebSockets, zero remote assets, zero fingerprinting APIs. Static HTML in `index.html` provides an accessible `<noscript>` notice (Tor Safest) and an initial `file://` local-server instruction banner that is hidden once the ES module boots over HTTP(S).
5. **Clickjacking & Cloud-Exfiltration Defense-in-Depth:** `src/main.ts` refuses to mount the interactive app if `window.top !== window.self` (frame-busting guard for GitHub Pages where HTTP `frame-ancestors` cannot be set), and all secret inputs/textareas enforce `autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="off"`.

---

## 2. System Data Flow & Module Dependency Graph

```mermaid
flowchart TD
  subgraph Entry["Application Entry & UI (src/main.ts, src/ui/ - Zero Untrusted innerHTML)"]
    Main["src/main.ts (Frame Guard + Boot)"]
    Nav["Views: Create | Open | Verify | GhostPay | Help | About"]
    Session["Ephemeral In-Memory Session Store (Clear Session)"]
    DL["Explicit Download Confirmation (Sanitized Basename)"]
  end

  subgraph Workers["Worker Isolation Layer (src/workers/ - Transfer, Abort, Timeout, Terminate)"]
    CryptoW["crypto-worker.ts (GENV, GEAR, GEKB, GhostPay PW)"]
    StegoW["stego-worker.ts (PNG Single-Pass Codec, Metadata, GES1)"]
  end

  subgraph Core["Pure Domain Modules (Zero DOM, Zero Network, Zero Storage)"]
    Shared["src/shared/ (Errors, Constants, Sanitizer, CRC-32, Zeroize)"]
    Crypto["src/crypto/ (@noble/*: Argon2id, AEAD, HPKE, ChaCha20, Keys, Passphrase Gen)"]
    Env["src/envelope/ (GENV v1, keyCommit, Chunks, Padding, GEAR v1)"]
    Png["src/png/ (GE05-A Preflight, GE05-B IDAT, GE05-C RGBA8 Codec, Metadata)"]
    Stego["src/stego/ (GES1 LSB, Upward Sparse ChaCha20 Perm, Capacity, Round-Trip)"]
    GP["src/ghostpay/ (gpr.json, #gpi=v1., Invoice v1/v2, SignedReceipt v1, secp256k1)"]
    Help["src/help/ (26 Offline Topics, Inline Safe SVGs, Interactive Demos)"]
  end

  Main --> Nav
  Nav --> Session
  Nav --> CryptoW
  Nav --> StegoW
  Nav --> GP
  Nav --> Help
  Nav --> DL
  CryptoW --> Env
  CryptoW --> Crypto
  CryptoW --> GP
  StegoW --> Stego
  StegoW --> Png
  Env --> Crypto
  Env --> Shared
  Stego --> Png
  Stego --> Crypto
  Stego --> Shared
  Png --> Shared
  Crypto --> Shared
  GP --> Shared
  Help --> Shared
```

---

## 3. Exact Directory Layout & Enforced Boundary Matrix

```text
src/
├── main.ts                        # Bootstraps app, hides static file:// banner, enforces top-frame guard
├── shared/                        # Zero-dep constants, typed errors, filename sanitizer, CRC-32, zeroize
│   ├── constants.ts
│   ├── errors.ts
│   ├── crc32.ts
│   ├── sanitize.ts
│   └── index.ts
├── crypto/                        # Audited pure-JS crypto (@noble/hashes, @noble/ciphers, @noble/curves)
│   ├── random.ts                  # CSPRNG + diceware/random passphrase generator
│   ├── aead.ts                    # XChaCha20-Poly1305, AES-256-GCM (async WebCrypto + @noble fallback), raw ChaCha20 keystream
│   ├── kdf.ts                     # Argon2id (strict bounds + onProgress), HKDF-SHA256, SHA-256, constantTimeEqual
│   ├── hpke.ts                    # RFC 9180 HPKE Base (0x0020/0x0001/0x0003) + DeriveKeyPair for KATs
│   ├── keys.ts                    # X25519 keygen/validation, strict BIP-350 Bech32m (gepub1/gesec1), fingerprints, GEKB .gekey
│   └── index.ts
├── envelope/                      # GENV v1 binary format, keyCommit, chunked stream, padding, GEAR v1
│   ├── format.ts
│   ├── archive.ts
│   ├── padding.ts
│   ├── seal.ts
│   ├── open.ts
│   └── index.ts
├── png/                           # Preserved GE05-A/B + new GE05-C single-pass RGBA8 codec & metadata inspector
│   ├── preflight.ts               # (PRESERVED GE05-A)
│   ├── decode.ts                  # (PRESERVED GE05-B)
│   ├── decode-worker.ts           # (PRESERVED GE05-B worker carve-out)
│   ├── decode-client.ts           # (PRESERVED GE05-B worker client carve-out)
│   ├── codec.ts                   # (NEW GE05-C) Single-pass bounded RGBA8 decoder + stripped RGB8/RGBA8 PNG encoder
│   ├── metadata.ts                # (NEW GE05-C) Non-inflating ancillary chunk inspector
│   └── index.ts
├── stego/                         # GES1 PNG LSB steganography engine
│   ├── capacity.ts
│   ├── permutation.ts             # Upward partial sparse Fisher-Yates (ChaCha20 counter=0, u32 BE, top6Hash)
│   ├── png-stego.ts               # Embed, extract, in-place PSNR, mandatory local round-trip verify
│   └── index.ts
├── ghostpay/                      # Clean-room data-only GhostPay adapter (mirrors GhostPay@79389d42)
│   ├── json.ts
│   ├── base64url.ts
│   ├── registry.ts
│   ├── invoice.ts
│   ├── receipt.ts
│   └── index.ts
├── workers/                       # Browser Web Worker orchestration (single active job per domain)
│   ├── protocol.ts
│   ├── crypto-worker.ts
│   ├── stego-worker.ts
│   ├── client.ts
│   └── index.ts
├── help/                          # 26 offline Help topics, inline SVG builders, local interactive demos
│   ├── topics.ts
│   ├── diagrams.ts
│   ├── demos.ts
│   └── index.ts
└── ui/                            # Zero-framework accessible DOM application
    ├── dom.ts                     # Safe DOM factory (textContent only; zero untrusted innerHTML)
    ├── state.ts                   # Ephemeral in-memory session state + Clear Session
    ├── qr.ts                      # Pure-TS local SVG QR generator (uppercase Bech32m Alphanumeric & byte <= 213 B)
    ├── styles/
    │   └── app.css                # Circuit Drift Labs dark-mode + light/system/forced-colors CSS
    ├── components/                # dropzone.ts, progress.ts, modal.ts, notices.ts, password-field.ts
    └── views/                     # create-view.ts, open-view.ts, verify-view.ts, ghostpay-view.ts, help-view.ts, about-view.ts
```

### 3.1 Automated Import-Boundary Enforcement (`scripts/check-boundaries.mjs`)

| Module | Allowed Internal Imports | Allowed External Deps | Explicitly Forbidden |
| --- | --- | --- | --- |
| `src/shared/` | None | None | DOM, Node builtins, external pkgs |
| `src/crypto/` | `src/shared/` | `@noble/hashes`, `@noble/ciphers`, `@noble/curves` | DOM, `fetch`, storage, `pako`, `png`, `ui` |
| `src/envelope/` | `src/shared/`, `src/crypto/` | None | DOM, `fetch`, storage, `png`, `stego`, `ui` |
| `src/png/` (core) | `src/shared/` | `pako` | DOM, canvas, `fetch`, storage, `crypto`, `ui` *(carve-out: preserved `decode-client.ts` & `decode-worker.ts` retain their GE05-B Worker APIs)* |
| `src/stego/` | `src/shared/`, `src/png/`, `src/crypto/`, `src/envelope/` | None | DOM, canvas, `fetch`, storage, `ghostpay`, `ui` |
| `src/ghostpay/` | `src/shared/` | `@noble/curves`, `@noble/hashes`, `@noble/ciphers` | DOM, `fetch`, wallet, RPC, storage, `png`, `ui` |
| `src/workers/` | `src/shared/`, `src/crypto/`, `src/envelope/`, `src/png/`, `src/stego/`, `src/ghostpay/` | None | DOM `document`, `fetch`, storage |
| `src/help/` | `src/shared/`, `src/crypto/` (fingerprint/key demo helpers), `src/stego/capacity` | None | `fetch`, storage, external URLs |
| `src/ui/` | `src/shared/`, `src/workers/`, `src/ghostpay/`, `src/help/`, `src/crypto/` (keygen/fingerprint/passphrase only) | None | `fetch`, `XMLHttpRequest`, `WebSocket`, `localStorage`, `sessionStorage`, `indexedDB`, `serviceWorker`, `innerHTML` |
| `src/main.ts` | `src/ui/` | None | `fetch`, storage, `innerHTML` |

---

## 4. Frozen TypeScript Contracts

```ts
// --- Shared Errors (src/shared/errors.ts) ---
export type GhostEnvelopeErrorCode =
  | "UNSUPPORTED_FORMAT"
  | "UNSUPPORTED_VERSION"
  | "MALFORMED_CARRIER"
  | "MALFORMED_ENVELOPE"
  | "MALFORMED_PAYLOAD"
  | "CAPACITY_EXCEEDED"
  | "AUTHENTICATION_FAILED"
  | "RESOURCE_LIMIT"
  | "CANCELLED"
  | "INVALID_KEY"
  | "GHOSTPAY_VALIDATION_FAILED";

export interface GhostEnvelopeError {
  readonly code: GhostEnvelopeErrorCode;
  readonly reason: string;
  readonly message: string;
  readonly offset?: number;
}

export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: GhostEnvelopeError };

// --- Crypto & Keys (src/crypto/) ---
export type AeadSuite = "xchacha20-poly1305" | "aes-256-gcm";
export type Argon2Preset = "mobile-tor" | "standard" | "high";

export interface Argon2Params {
  readonly memoryKiB: number; // [19456, 131072]
  readonly iterations: number; // [2, 6]; m * t <= 393216
  readonly parallelism: 1;
}

export interface KeyPair {
  readonly publicKey: Uint8Array;      // 32 bytes
  readonly privateKey: Uint8Array;     // 32 bytes (caller wipes on session clear)
  readonly publicKeyEncoded: string;   // gepub1...
  readonly privateKeyEncoded: string;  // gesec1...
  readonly fingerprint: string;        // XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
}

// --- Envelope & Archive (src/envelope/) ---
export type PayloadKind =
  | "file"
  | "note"
  | "archive"
  | "ghostpay-payment-request"
  | "ghostpay-receipt";

export interface ArchiveFileEntry {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

export type RecipientSpec =
  | { readonly type: "password"; readonly password: string; readonly preset?: Argon2Preset; readonly params?: Argon2Params }
  | { readonly type: "x25519"; readonly publicKey: Uint8Array };

export interface SealRequest {
  readonly kind: PayloadKind;
  readonly payload?: Uint8Array;                 // required unless kind === "archive" with archiveEntries
  readonly archiveEntries?: readonly ArchiveFileEntry[];
  readonly filename?: string;
  readonly mimeType?: string;
  readonly aead?: AeadSuite;                     // default "xchacha20-poly1305"
  readonly recipients: readonly RecipientSpec[]; // 1..16; max 1 password slot; params overrides preset if both set
  readonly padding?: boolean;                    // default true for <= 1 MiB in Standard mode
  readonly chunkSizeExp?: number;                // 14..20, default 16 (64 KiB)
}

export type UnlockCredential =
  | { readonly type: "password"; readonly password: string }
  | { readonly type: "x25519"; readonly privateKey: Uint8Array };

export interface EnvelopeInspection {
  readonly version: 1;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly chunkSizeBytes: number;
  readonly chunkCount: number;
  readonly totalBytes: number;
  readonly headerBytes: number;
  readonly hasPasswordSlot: boolean;
  readonly passwordKdf?: Argon2Params;
  readonly recipientKeySlotCount: number;
}

export interface OpenedEnvelope {
  readonly kind: PayloadKind;
  readonly payload: Uint8Array;
  readonly archiveEntries?: readonly ArchiveFileEntry[]; // populated when kind === "archive"
  readonly filename: string;
  readonly mimeType: string;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly authenticated: true;
}

// --- Steganography (src/stego/) ---
export type PlacementMode = "standard" | "keyed";

export interface StegoEmbedOptions {
  readonly lsbDepth?: 1 | 2;           // default 1
  readonly placement?: PlacementMode;  // default "standard"
  readonly placementKey?: string;      // required iff placement === "keyed"
}

export interface StegoExtractOptions {
  readonly placement?: PlacementMode;  // default "standard"
  readonly placementKey?: string;      // required iff placement === "keyed"
}

export interface StegoEmbedResult {
  readonly outputPng: Uint8Array;
  readonly verifiedRoundTrip: true;
  readonly width: number;
  readonly height: number;
  readonly eligiblePixels: number;
  readonly totalEligibleChannels: number;
  readonly modifiedChannels: number;
  readonly capacityMaxBytes: number;
  readonly capacityUsedBytes: number;
  readonly utilizationPercent: number;
  readonly psnrDb: number;             // Infinity if modifiedChannels === 0
  readonly strippedChunks: readonly string[];
}

export interface StegoExtractResult {
  readonly envelopeBytes: Uint8Array;
  readonly lsbDepth: 1 | 2;
  readonly placement: PlacementMode;
  readonly width: number;
  readonly height: number;
}

export interface PngCarrierInspection {
  readonly width: number;
  readonly height: number;
  readonly bitDepth: 1 | 2 | 4 | 8 | 16;
  readonly colorType: 0 | 2 | 3 | 4 | 6;
  readonly interlaced: boolean;
  readonly eligiblePixels: number;
  readonly capacity1BitBytes: number;
  readonly capacity2BitBytes: number;
  readonly hasStandardStegoHeader: boolean;
  readonly ancillaryChunks: readonly { readonly type: string; readonly byteLength: number; readonly preview?: string }[];
}

// --- GhostPay Data-Only Adapter (src/ghostpay/) ---
export type GhostPayTrustStatus =
  | "invalid-signature"
  | "valid-signature-unpinned"
  | "trusted-pinned-signer"
  | "encrypted-passphrase-locked";

export interface GhostPayLockedInspection {
  readonly artifactType: "payment-request";
  readonly trustStatus: "encrypted-passphrase-locked";
  readonly claimedChainId: number;
  readonly claimedChainName: string;
  readonly chainRecognized: boolean;
  readonly isTestnet: boolean;
  readonly claimedSignerPublicKey: string;
  readonly kdf: { readonly N: number; readonly r: number; readonly p: number };
  readonly rawCanonicalBytes: Uint8Array;
}

export interface GhostPayUnlockedInspection {
  readonly artifactType: "payment-request" | "signed-receipt";
  readonly trustStatus: "invalid-signature" | "valid-signature-unpinned" | "trusted-pinned-signer";
  readonly chainId: number;
  readonly chainName: string;
  readonly chainRecognized: boolean;
  readonly isTestnet: boolean;
  readonly assetSymbol: string;
  readonly assetAddress: string;
  readonly assetRecognized: boolean;
  readonly amountMinorUnits?: string;
  readonly formattedAmount?: string;
  readonly fiatDisplay?: string;
  readonly recipientAddress: string;
  readonly signerPublicKey: string;
  readonly invoiceDigest?: string;
  readonly txHash?: string;
  readonly expiresAt?: number;
  readonly isExpired?: boolean;
  readonly memo?: string;
  readonly lineItemCount?: number;
  readonly rawCanonicalBytes: Uint8Array;
}

export type GhostPayInspection = GhostPayLockedInspection | GhostPayUnlockedInspection;

// --- Frozen Worker Client Contract (src/workers/client.ts) ---
export interface WorkerCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly onProgress?: (percent: number, stage: string) => void;
}

export interface GhostEnvelopeWorkerClient {
  sealEnvelope(req: SealRequest, opts?: WorkerCallOptions): Promise<Result<Uint8Array>>;
  openEnvelope(bytes: Uint8Array, cred: UnlockCredential, opts?: WorkerCallOptions): Promise<Result<OpenedEnvelope>>;
  inspectEnvelope(bytes: Uint8Array, opts?: WorkerCallOptions): Promise<Result<EnvelopeInspection>>;
  exportKeyBackup(privateKey: Uint8Array, password: string, preset?: Argon2Preset, opts?: WorkerCallOptions): Promise<Result<Uint8Array>>;
  importKeyBackup(backupBytes: Uint8Array, password: string, opts?: WorkerCallOptions): Promise<Result<KeyPair>>;
  inspectGhostPay(bytes: Uint8Array, opts?: { pinnedSigner?: string; passphrase?: string } & WorkerCallOptions): Promise<Result<GhostPayInspection>>;
  inspectPngCarrier(pngBytes: Uint8Array, opts?: WorkerCallOptions): Promise<Result<PngCarrierInspection>>;
  embedInPng(pngBytes: Uint8Array, envelopeBytes: Uint8Array, embedOpts?: StegoEmbedOptions, opts?: WorkerCallOptions): Promise<Result<StegoEmbedResult>>;
  extractFromPng(pngBytes: Uint8Array, extractOpts?: StegoExtractOptions, opts?: WorkerCallOptions): Promise<Result<StegoExtractResult>>;
}
```

---

## 5. Worker Lifecycle, KDF-Scaled Timeouts, and GE05-A/B Compatibility

- Preserved GE05-A/B functions (`validatePngPreflight`, `validatePngDecode`, `validatePngDecodeInWorker`) keep their existing return types (`{ ok: true; info }`), `DEFAULT_PNG_LIMITS.maxFileBytes = 16 MiB`, `5_000 ms` default timeout, and `DECODE_BUSY` reason so all 190 existing tests remain 100% green without breakage.
- New `src/workers/client.ts` enforces one active job per domain slot (`crypto` slot and `stego` slot; concurrent call returns `RESOURCE_LIMIT` / `JOB_BUSY` without copying), rejects cross-realm `SharedArrayBuffer`, transfers bounded buffer snapshots, wires `@noble/hashes` `argon2idAsync` `onProgress` to UI progress bars, and terminates workers on every exit (success, abort, timeout, error).
- **KDF-Scaled Timeouts (Tor Browser Safer Support):**
  - PNG inspect / extract: `15,000 ms` default (`45,000 ms` max).
  - PNG embed + round-trip verify: `45,000 ms` default (`90,000 ms` max).
  - Crypto / Argon2id / GhostPay `A256GCM-PW`: `60,000 ms` base, scaling up to `180,000 ms` for valid high `m * t` headers so pure-JS no-JIT Tor Browser Safer can always unlock legitimate envelopes while `AbortSignal` allows instant user cancellation.

---

## 6. Vite 7 Production Build, CSP, QR Code, and Offline Distribution

### 6.1 Required `vite.config.ts` & Build Separation

- **Library build (`tsconfig.build.json` -> `dist/`):** Compiles library modules (`src/png`, `src/crypto`, `src/envelope`, `src/stego`, `src/ghostpay`, `src/shared`) to Node-ESM-loadable `.js` + `.d.ts` (preserving `import('./dist/png/index.js')` CI smoke check).
- **Web app build (`vite build` -> `dist-web/`):**
  - `base: "./"` (relative paths work identically at `/ghostenvelope/` on GitHub Pages and local offline servers).
  - `worker: { format: "es" }` (emits external same-origin ES module worker files compatible with `worker-src 'self'`).
  - `build: { outDir: "dist-web", modulePreload: false, assetsInlineLimit: 0, target: "es2022" }` — disables Vite's `modulePreload` polyfill (which otherwise injects `fetch()`, violating `connect-src 'none'`) and prevents inlining assets/workers as `data:`/`blob:` URIs.
  - Styles loaded via `<link rel="stylesheet" href="./src/ui/styles/app.css">` in `index.html` (zero CSS-in-JS imports breaking `tsc`).
  - **Production CSP Injection:** A tiny Vite build plugin injects the strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'">` into `dist-web/index.html` (avoiding `vite dev` HMR breakage while guaranteeing strict production CSP). UI uses native `<progress>` and CSS classes — **zero** inline `style="..."` attributes!

### 6.2 `file://` & Tor Safest Static Fallback

- `index.html` includes:
  1. A `<noscript>` block informing Tor Browser Safest users that local cryptography requires JavaScript and providing safe offline instructions without telling them to weaken global Tor settings blindly.
  2. A static `#boot-fallback` banner visible before JS executes, explaining that browsers block ES modules over raw `file://` and giving exact local offline commands (`python3 -m http.server 8080 --bind 127.0.0.1`). `src/main.ts` hides `#boot-fallback` immediately on boot over HTTP(S).

### 6.3 Local SVG QR Generator (`src/ui/qr.ts`)

- Zero-dependency pure-TypeScript QR encoder rendering inline DOM `<svg>` (no `data:` URL or canvas needed):
  - `gepub1...` public keys (uppercase Bech32m, 65 chars) encoded in QR Alphanumeric mode (ECC-M, Version 4).
  - Small payloads / compact `.genv` base64url exports (`<= 213` raw bytes -> Version 10 ECC-M Byte mode).
  - Private keys (`gesec1...`) are **NEVER** auto-rendered as QR codes; hidden behind explicit warning toggle if ever inspected.

### 6.4 Deterministic Offline Distribution (`scripts/build-offline.mjs`)

- Builds `dist-offline/` containing `ghostenvelope-offline.tar.gz` (using deterministic `--sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner`, `gzip -n`), `ghostenvelope-offline.zip` (fixed DOS timestamp), `SHA256SUMS.txt`, `OFFLINE_README.txt`, and `THIRD_PARTY_LICENSES.txt` (retaining full MIT/Zlib notices for `pako`, `@noble/hashes`, `@noble/ciphers`, `@noble/curves`).
- `scripts/check-dist.mjs` scans `dist-web/` failing CI on any active external URL, `fetch(`, `XMLHttpRequest`, `WebSocket`, `localStorage`, `sessionStorage`, `indexedDB`, `serviceWorker`, or inline `<script>` / `style=`, while explicitly permitting passive informational `<a href="https://github.com/djshellshoxxx/ghostenvelope" rel="noopener noreferrer">` documentation links in `About / Security`.
