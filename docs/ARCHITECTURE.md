# GhostEnvelope System Architecture & Module Contracts (v2 — Ephemeral Deniable Envelopes)

**Status:** Phase 0 Developer-Ready Architecture Specification (v2 / GE-EDE) — Backwards-Compatible with Frozen v1 (`GENV` v1, `GE05-A/B/C`, `GES1`, `GhostPay@79389d42`)  
**Companion Specifications:** [`CRYPTOGRAPHIC_SPEC.md`](CRYPTOGRAPHIC_SPEC.md), [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md), [`EXPIRATION_POLICY.md`](EXPIRATION_POLICY.md), [`CARRIER_FORMATS.md`](CARRIER_FORMATS.md), [`METADATA_PROFILES.md`](METADATA_PROFILES.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`TEST_PLAN.md`](TEST_PLAN.md), [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md), [`../SECURITY.md`](../SECURITY.md)

---

## 1. Non-Negotiable Architectural Principles

1. **100% Client-Side Static Application:** Compiles to static HTML, CSS, and ES module JavaScript served via GitHub Pages (`/ghostenvelope/`), any static HTTP/HTTPS/I2P server, or a deterministic downloadable offline archive (`ghostenvelope-offline.{tar.gz,zip}` + `SHA256SUMS.txt`). Zero backend, zero database, zero relayer, zero remote KMS, zero telemetry, zero analytics, zero remote fonts, zero third-party runtime CDNs.
2. **Offline & Restrictive-Network Operation:** Once static assets load, all encryption, decryption, carrier decoding/resizing/embedding/extraction, metadata inspection/emission, and GhostPay inspection run offline with `connect-src 'none'`. All asset paths are strictly relative (`base: "./"`), with zero `upgrade-insecure-requests` so both `https://` clearnet, `http://127.0.0.1`, Tor Browser, and `http://*.i2p/` static hosts work without modification.
3. **Pure-TS Codecs & Cryptography (Zero WASM, Zero Canvas `getImageData`):** Production runtime dependencies stay strictly pinned to the **4 audited permissive packages** (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3` — MIT/Zlib only, `0` known vulnerabilities). All PNG, BMP, JPEG, EXIF/metadata, RGBA8 resize/crop, and QR codecs are bounded pure-TypeScript implementations — guaranteeing Tor Browser Standard & Safer compatibility (where WASM is disabled and Canvas `getImageData()` is poisoned).
4. **Zero-Storage Default & Strictly Isolated Opt-In Policy Store:**
   - Default portable envelopes (`expiration = "never"` or wall-clock `timestamp` only) perform **zero** browser storage writes (and only fail-open read-only revocation checks if `localStorage` already contains opt-in policy tombstones; zero writes occur when no opt-in policy is active).
   - Browser storage (`localStorage` ONLY) and cross-tab `window.addEventListener("storage", ...)` listeners are confined exclusively to a dedicated top-level module [`src/policy-store/`](../src/policy-store/) emitted into a dedicated Rollup chunk (`assets/policy-store-[hash].js`), activated **only** when the user explicitly selects local extraction-count limits, manual local revocation, or persistent device-bound key retention. Pure policy validation and evaluation logic lives separately in DOM-free, storage-free `src/policy/` so Web Workers (`crypto-worker.ts`) NEVER import `localStorage`.
   - Because Web Workers have no `localStorage` and `session-only` keys live in main-thread `AppSession` RAM, `openEnvelope` uses async injectable callbacks (`resolveDeviceKey`, `claimPolicy`) bridged over two-phase `crypto-worker.ts` ↔ `client.ts` RPC messages (`lookupDeviceKey`/`deviceKeyReply`, `claimPolicy`/`claimPolicyReply`). Decrypted plaintext remains strictly inside `crypto-worker.ts` and is wiped in `finally` if `claimPolicy` fails, never transferring unapproved plaintext to the UI.
   - `sessionStorage`, `indexedDB`, `serviceWorker`, `BroadcastChannel`, `SharedWorker`, and `document.cookie` remain **100% globally forbidden** across the entire codebase and built `dist-web/` bundle.
   - Plaintext passwords, plaintext messages/files, filenames, MIME types, carrier images, and GhostPay secrets are **never** written to persistent storage.
5. **Hostile-Input Worker Isolation & Cancellation:** Every heavy or untrusted binary operation (envelope seal/open/verify, Argon2id, PNG/BMP/JPEG decode/resize/crop/embed/extract, EXIF/metadata parsing, GhostPay `A256GCM-PW`) runs in dedicated ES module Web Workers (`crypto-worker.ts`, `stego-worker.ts`) with single-active-job domain slots, cooperative `AbortSignal` cancellation, KDF-scaled timeouts (accounting for 2× Argon2id cost when sealing dual-password `GENV` v2 envelopes on Tor Safer), cross-realm `SharedArrayBuffer` rejection, stale-generation UI guards, and best-effort `.fill(0)` buffer wiping.
6. **Fail-Closed Framing & Clickjacking Defense:** Both `index.html` (`src/main.ts`) and standalone `extract.html` (`src/extract-main.ts`) inject strict `<meta http-equiv="Content-Security-Policy">` at build time, provide accessible `<noscript>` Tor Safest guidance and `file://` loopback guidance, enforce a fail-closed top-frame guard (`window.top !== window.self`), disable browser spellcheck/autofill on secret fields, and forbid untrusted `innerHTML` / active-content previews.

---

## 2. System Data Flow & Module Dependency Graph

```mermaid
flowchart TD
  subgraph Entries["Multi-Page Static Entrypoints (Zero Untrusted innerHTML)"]
    Main["index.html -> src/main.ts\n(Full App: Create | Open | Verify | GhostPay | Help | About)"]
    Extract["extract.html -> src/extract-main.ts\n(Standalone Extractor: Drop/Pick/Paste -> PNG/JPEG/BMP/GENV)"]
  end

  subgraph UI["UI & Session Layer (src/ui/)"]
    Views["Views + Metadata Inspector + Export Profiles + Policy Manager"]
    Session["Ephemeral In-Memory Session Store (Clear Session != Persistent Policy Wipe)"]
    DL["Explicit Download Confirmation (Sanitized Basename)"]
  end

  subgraph OptInStore["Isolated Opt-In Storage Boundary (Top-Level Module)"]
    PolicyStore["src/policy-store/ -> assets/policy-store-[hash].js\n(Sole localStorage + storage-event adapter; zero plaintext)"]
  end

  subgraph Workers["Worker Isolation Layer (src/workers/)"]
    Client["client.ts (Main-Thread Bridge: Session RAM + PolicyStore RPC)"]
    CryptoW["crypto-worker.ts\n(GENV v1 & v2 Deniable, GEAR v1, GEKB v1, GhostPay PW)"]
    StegoW["stego-worker.ts\n(Unified CarrierAdapter: PNG/BMP/JPEG, ImageOps, Metadata)"]
  end

  subgraph PureCore["Pure Domain Modules (Zero DOM, Zero Network, Zero Storage)"]
    Shared["src/shared/ (Constants, Errors, Sanitizer, CRC-32, Wipe)"]
    Crypto["src/crypto/ (@noble/*: AES-256-GCM + fallback, XChaCha20, Argon2id, HPKE)"]
    Env["src/envelope/ (GENV v1 frozen + GENV v2 Deniable Dual-Compartment + GEAR)"]
    PolicyCore["src/policy/ (Pure Policy Types, Validation & CAS Transitions)"]
    Meta["src/metadata/ (EXIF TIFF + PNG Text/eXIf Codec + Profile Registry + Inspector)"]
    Png["src/png/ (Preserved GE05-A/B + GE05-C RGBA8 Codec & Metadata)"]
    Bmp["src/bmp/ (Bounded 1/4/8/16/24/32-bit Pure-TS BMP Codec)"]
    Jpeg["src/jpeg/ (Bounded Baseline/Extended/Progressive JPEG & DCT Codec)"]
    Stego["src/stego/ (GES1 Pixel LSB + GEJ1 JPEG DCT AC 2<=|c|<=1023 LSB + Sparse Perm)"]
    Carriers["src/carriers/ (Unified CarrierAdapter + Pure-TS ImageOps + Future Interfaces)"]
    GP["src/ghostpay/ (Strict Data-Only GhostPay@79389d42 Interop)"]
    Help["src/help/ (26+ Offline Topics, Diagrams, Demos)"]
  end

  Main --> Views
  Main --> PolicyStore
  Extract --> Views
  Extract --> PolicyStore
  Views --> Session
  Views --> PolicyStore
  Views --> PolicyCore
  Views --> Client
  Views --> Carriers
  Views --> Meta
  Views --> Crypto
  Views --> GP
  Views --> Help
  Views --> DL
  Client --> PolicyStore
  Client --> CryptoW
  Client --> StegoW
  PolicyStore --> PolicyCore
  PolicyStore --> Shared
  CryptoW --> Env
  CryptoW --> Crypto
  CryptoW --> PolicyCore
  CryptoW --> GP
  StegoW --> Carriers
  StegoW --> Stego
  StegoW --> Meta
  Carriers --> Png
  Carriers --> Bmp
  Carriers --> Jpeg
  Carriers --> Stego
  Carriers --> Meta
  Stego --> Png
  Stego --> Bmp
  Stego --> Jpeg
  Stego --> Meta
  Stego --> Crypto
  Stego --> Env
  Env --> Crypto
  Env --> PolicyCore
  Env --> Shared
  Png --> Shared
  Bmp --> Shared
  Jpeg --> Meta
  Jpeg --> Shared
  Meta --> Shared
  Crypto --> Shared
  GP --> Shared
  Help --> Crypto
  Help --> Stego
  Help --> Meta
  Help --> Shared
```

---

## 3. Exact Directory Layout & Automated Boundary Matrix

```text
index.html                         # Main application HTML entrypoint (PRODUCTION_CSP_SLOT)
extract.html                       # Standalone extractor HTML entrypoint (PRODUCTION_CSP_SLOT)
src/
├── main.ts                        # Full app bootstrap, top-frame guard, navigation shell
├── extract-main.ts                # Standalone extractor bootstrap (minimal extraction-only shell)
├── shared/                        # Zero-dep constants, typed errors, sanitizer, CRC-32, wipeBytes
├── crypto/                        # Audited pure-JS crypto (@noble/hashes, ciphers, curves)
├── policy/                        # 100% pure, DOM-free, storage-free policy types & CAS evaluator
│   ├── types.ts                   # ExpirationPolicy, PolicyRecord, PolicyEvaluation types
│   ├── evaluate.ts                # Policy validation, clock-skew checks, CAS transition logic
│   └── index.ts
├── policy-store/                  # SOLE browser localStorage & window "storage" adapter
│   ├── store.ts                   # Injectable StorageLike + async lease-settle CAS + cross-tab sync
│   └── index.ts
├── envelope/
│   ├── format.ts                  # GENV v1 framing + v1/v2 version dispatcher
│   ├── deniable.ts                # GENV v2 fixed dual-compartment deniable format, seal, open
│   ├── archive.ts                 # GEAR v1 multi-file archive
│   ├── padding.ts                 # Size-bucket & fixed-compartment padding
│   ├── seal.ts                    # GENV v1 & unified seal facade
│   ├── open.ts                    # GENV v1 & unified open/inspect facade
│   └── index.ts
├── metadata/
│   ├── types.ts                   # MetadataField, MetadataDiffEntry, ProfileId, WorkflowCategory
│   ├── exif.ts                    # Bounded pure-TS TIFF/EXIF parser & writer (APP1 / PNG eXIf)
│   ├── png-meta.ts                # PNG tEXt / uncompressed iTXt / pHYs / sRGB / gAMA / eXIf codec
│   ├── profiles.ts                # Versioned compatibility profile registry (Camera/Editor/AI/Generic)
│   ├── inspector.ts               # Safe-default scrubber, format validator, MetadataDiff inspector
│   └── index.ts
├── png/                           # Preserved GE05-A/B + GE05-C single-pass RGBA8 codec + metadata
├── bmp/                           # Bounded pure-TS BMP decoder (1..32-bit) & 24/32-bit encoder
├── jpeg/                          # Bounded pure-TS Baseline/Extended/Progressive JPEG & DCT codec
├── stego/
│   ├── capacity.ts                # PNG, BMP, JPEG capacity helpers
│   ├── permutation.ts             # Upward partial sparse ChaCha20 Fisher-Yates permutation
│   ├── pixel-ges1.ts              # Shared GES1 pixel-domain LSB engine (reused by PNG & BMP)
│   ├── png-stego.ts               # PNG GES1 embed/extract/round-trip (preserves v1 public API)
│   ├── bmp-stego.ts               # BMP GES1 embed/extract/round-trip
│   ├── jpeg-stego.ts              # JPEG GEJ1 quantized luminance AC DCT 2<=|c|<=1023 magnitude-LSB
│   └── index.ts
├── carriers/
│   ├── types.ts                   # Unified CarrierAdapter interface + FutureCarrierSpec interfaces
│   ├── image-ops.ts               # Pure-TS RGBA8 resize (bilinear/area), crop, EXIF orientation
│   ├── adapters.ts                # Concrete PNG, BMP, JPEG CarrierAdapter registry & magic detector
│   ├── future-interfaces.ts       # Typed interfaces for WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4, WebM, PDF
│   └── index.ts
├── ghostpay/                      # Preserved strict data-only GhostPay@79389d42 adapter
├── workers/                       # protocol.ts, crypto-worker.ts, stego-worker.ts, client.ts
├── help/                          # 26+ offline Help topics, diagrams, interactive local demos
└── ui/                            # Zero-framework WCAG 2.2 AA DOM app + standalone extractor view
```

### 3.1 Automated Import & Runtime Boundary Rules (`scripts/check-boundaries.mjs` & `scripts/check-dist.mjs`)

| Module | Allowed Internal Imports | Allowed External Deps | Forbidden APIs / Invariants |
| --- | --- | --- | --- |
| `src/shared/` | `shared` | None | DOM, storage, network, external packages |
| `src/crypto/` | `crypto`, `shared` | `@noble/hashes`, `@noble/ciphers`, `@noble/curves` | DOM, storage, network, `pako`, `getImageData` |
| `src/policy/` | `policy`, `shared` | None | **ZERO DOM, ZERO storage, ZERO network** (safe for workers & Node) |
| `src/policy-store/` | `policy-store`, `policy`, `shared` | None | Network, `indexedDB`, `sessionStorage`, `BroadcastChannel`, `SharedWorker`, `serviceWorker`, cookies, `innerHTML`. **Sole module** permitted to use `localStorage` and `window.addEventListener("storage", ...)`. |
| `src/envelope/` | `envelope`, `crypto`, `policy`, `shared` | None | DOM, storage, `policy-store`, network, carriers |
| `src/metadata/` | `metadata`, `shared` | None | DOM, storage, network, `pako` |
| `src/png/` | `png`, `shared` | `pako` | DOM/Canvas/storage/network (preserved GE05-B carve-out for `decode-client.ts`/`decode-worker.ts`); ancillary chunks passed in as raw `{ type, data }[]` from `carriers`/`metadata` |
| `src/bmp/` | `bmp`, `shared` | None | DOM, Canvas, storage, network |
| `src/jpeg/` | `jpeg`, `metadata`, `shared` | None | DOM, Canvas, storage, network |
| `src/stego/` | `stego`, `png`, `bmp`, `jpeg`, `metadata`, `crypto`, `envelope`, `shared` | None | DOM, Canvas, storage, network |
| `src/carriers/` | `carriers`, `png`, `bmp`, `jpeg`, `stego`, `metadata`, `shared` | None | DOM, Canvas, storage, network |
| `src/ghostpay/` | `ghostpay`, `shared` | `@noble/curves`, `@noble/hashes`, `@noble/ciphers` | DOM, storage, network, wallet/RPC |
| `src/workers/` | `workers`, `shared`, `crypto`, `policy`, `envelope`, `metadata`, `png`, `bmp`, `jpeg`, `stego`, `carriers`, `ghostpay` *(+ `policy-store` ONLY in `src/workers/client.ts`!)* | None | `document`, network; `crypto-worker.ts` & `stego-worker.ts` strictly forbid `policy-store`, `localStorage`, and DOM |
| `src/help/` | `help`, `shared`, `crypto`, `stego`, `metadata` | None | Network, storage, external URLs |
| `src/ui/` | `ui`, `shared`, `policy`, `policy-store`, `metadata`, `carriers`, `workers`, `ghostpay`, `help`, `crypto` | None | Network, `innerHTML`, `getImageData`, direct `localStorage` |
| `src/main.ts` | `ui`, `shared`, `policy`, `policy-store` | None | Network, `innerHTML`, direct `localStorage` |
| `src/extract-main.ts` | `ui`, `shared`, `policy`, `policy-store` | None | Network, `innerHTML`, direct `localStorage`, create-only views (`create-view.ts`, `help-view.ts`, `about-view.ts`) |

**Built Artifact Verification (`scripts/check-dist.mjs`):**
- Explicitly asserts that **BOTH `dist-web/index.html` AND `dist-web/extract.html` exist**, and validates strict CSP, zero inline `<script>`/`<style>`/`style=`, and zero remote asset URLs on **every** `*.html` file in `dist-web/`.
- `vite.config.ts` isolates `src/policy-store/**` via Rollup `manualChunks` into `assets/policy-store-[hash].js`.
- `scripts/check-dist.mjs` explicitly asserts that **`assets/policy-store-*.js` exists** (preventing silent chunk-name drift), forbids `localStorage` and `StorageEvent`/`addEventListener("storage"` in **every** JS/MJS artifact in `dist-web/` **except** `assets/policy-store-*.js`, and globally forbids `fetch(`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`, `BroadcastChannel`, `SharedWorker`, `sessionStorage`, `indexedDB`, `serviceWorker`, `document.cookie`, `getImageData`, `eval(`, `new Function`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, and `window.ethereum` across **all** artifacts including `policy-store-*.js`.
- `scripts/build-offline.mjs` explicitly asserts both `dist-web/index.html` and `dist-web/extract.html` exist and documents both URLs in `OFFLINE_README.txt`.

---

## 4. Static Deployment, Multi-Page Build & I2P Compatibility

1. **Multi-Page Vite Configuration (`vite.config.ts`):**
   - `base: "./"`, `modulePreload: false`, `assetsInlineLimit: 0`, `sourcemap: false`, `worker: { format: "es" }`.
   - `build.rollupOptions.input`: `{ main: resolve(__dirname, "index.html"), extract: resolve(__dirname, "extract.html") }`.
   - Production CSP injected into BOTH `index.html` and `extract.html`:
     ```text
     default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'
     ```
   - Deliberately omits `upgrade-insecure-requests` so `http://127.0.0.1` offline loopback and `http://*.i2p/` eepsites load without browser HTTPS upgrades.
2. **I2P Non-Secure Context Resilience (`http://*.i2p/`):**
   - On HTTP-only `.i2p` origins, `window.isSecureContext === false`: `crypto.subtle`, `navigator.clipboard`, `navigator.locks`, `caches`, and `crypto.randomUUID` are absent, while `crypto.getRandomValues` and Web Workers remain available.
   - All cryptography runs with zero hard dependency on `crypto.subtle` (`AES-256-GCM` transparently uses bit-identical `@noble/ciphers/aes.js`; `XChaCha20-Poly1305`, `Argon2id`, `HKDF-SHA256`, `HPKE X25519` are 100% pure JS).
   - `src/workers/client.ts` increases the online worker boot watchdog from `2.5s` to `10s` to accommodate high-latency multi-hop I2P tunnels while preserving immediate fallback when `navigator.onLine === false` or `worker.onerror` fires.
   - `src/ui/dom.ts` centralizes clipboard copy fallback (`navigator.clipboard.writeText` -> user-gesture `execCommand("copy")` fallback -> selectable text status notice) and clipboard image import (`paste` event `clipboardData.items` works even on non-secure HTTP, supplemented by `navigator.clipboard.read` when available).
   - Zero Secure-Context-only APIs (`navigator.locks`, `crypto.randomUUID`, `showSaveFilePicker`, `navigator.storage.persist`) are ever used.
3. **Deterministic Offline Packaging (`scripts/build-offline.mjs`):**
   - Packages both `index.html` and `extract.html` plus all `./assets/*`, `OFFLINE_README.txt`, and `THIRD_PARTY_LICENSES.txt` into byte-reproducible `ghostenvelope-offline.tar.gz` and `ghostenvelope-offline.zip` with `SHA256SUMS.txt` mirrored to `dist-web/offline/`.
4. **Carrier-Neutral Worker Error Messages (`src/workers/protocol.ts`):**
   - Static error prose in `STATIC_CODE_MESSAGES` / `STATIC_REASON_MESSAGES` uses carrier-neutral terminology (e.g., `"The selected carrier file is invalid or unsupported."`) so PNG, BMP, and JPEG errors remain accurate while keeping every `code` and `reason` identifier 100% backwards-compatible.

---

## 5. Core v2 Error Codes & Unified Interfaces

### 5.1 Extended Error Codes (`src/shared/errors.ts` & `src/workers/protocol.ts`)

Preserves all 11 v1 error codes unchanged and adds 2 explicit v2 policy codes (registered in `VALID_ERROR_CODES`, `STATIC_CODE_MESSAGES`, and `STATIC_REASON_MESSAGES`):

```ts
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
  | "GHOSTPAY_VALIDATION_FAILED"
  | "ENVELOPE_EXPIRED"       // v2: expired by timestamp, extraction limit, local revocation, or deleted device key
  | "STORAGE_UNAVAILABLE";   // v2: fail-closed when opt-in local policy/device-bound storage is unavailable or corrupted
```

### 5.2 Key Module Interfaces

Detailed binary/algorithm contracts live in their dedicated companion specifications:
- Cryptographic suites, Argon2id bounds, domain separation, and deniable construction: [`CRYPTOGRAPHIC_SPEC.md`](CRYPTOGRAPHIC_SPEC.md)
- Wire formats (`GENV` v1, `GENV` v2, `GEAR` v1, `GEKB` v1): [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md)
- Offline expiration policies, storage schema, and CAS state machine: [`EXPIRATION_POLICY.md`](EXPIRATION_POLICY.md)
- Unified `CarrierAdapter`, PNG/BMP/JPEG codecs, pure-TS resize/crop, and future carrier interfaces: [`CARRIER_FORMATS.md`](CARRIER_FORMATS.md)
- Versioned metadata compatibility profiles, EXIF/PNG codecs, and field-level inspector: [`METADATA_PROFILES.md`](METADATA_PROFILES.md)
