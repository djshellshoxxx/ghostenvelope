# GhostEnvelope — Ephemeral Deniable Envelopes (v2)

**100% client-side authenticated file encryption (`GENV` v1 & v2), deniable dual-compartment envelopes, offline expiration policies, pure-TypeScript PNG/BMP/JPEG steganography, metadata compatibility profiles, standalone extraction (`extract.html`), and strict data-only GhostPay interoperability.**

- **Live Full App (GitHub Pages):** https://djshellshoxxx.github.io/ghostenvelope/
- **Live Standalone Extractor:** https://djshellshoxxx.github.io/ghostenvelope/extract.html
- **Offline Distribution & Checksums:** `https://djshellshoxxx.github.io/ghostenvelope/offline/SHA256SUMS.txt` (`ghostenvelope-offline.tar.gz`, `ghostenvelope-offline.zip`)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](SECURITY.md)

> [!IMPORTANT]
> **Independent External Professional Audit Status:**  
> GhostEnvelope undergoes automated unit tests, known-answer cryptographic vector verification (RFC 9106, RFC 9180, NIST SP 800-38D), differential checks, seeded fuzz campaigns, stress testing, multi-browser qualification, and internal AI-assisted red-team/blue-team security reviews. **GhostEnvelope has NOT yet completed an independent external professional cryptographic audit by a third-party security firm.** Do not rely on it as certified software for life-safety or nation-state-critical secrets until an independent external professional audit is completed and published. Steganography is never a guarantee of anonymity or undetectability.

GhostEnvelope is an independent, open-source Circuit Drift Labs project that executes **100% locally inside the user's browser** with zero backend, zero accounts, zero uploads, zero telemetry, zero remote fonts or CDN scripts, and zero wallet access. It protects arbitrary binary files, notes, multi-file bundles (`GEAR` v1), and GhostPay payment artifacts either as portable encrypted containers (`.genv` v1/v2) or concealed inside PNG, BMP, or JPEG image carriers (`GES1` / `GEJ1`), while operating offline, under Tor Browser Standard/Safer, and on plain-HTTP I2P eepsites (`http://*.i2p/`).

---

## Core Capabilities & Honest Security Boundaries

### 1. Authenticated Encryption (`GENV` v1 & `GENV` v2)
- **Standardized primitives only:** `GENV` v2 uses `AES-256-GCM` (`0x02`) as its primary AEAD suite (Web Crypto with bit-identical pure-JS `@noble/ciphers` fallback) alongside `XChaCha20-Poly1305` (`0x01`, default in v1 and selectable constant-time pure-JS ARX option in v2), explicit 32-byte CMT-4 `keyCommit` tags, bounded RFC 9106 `Argon2id` password KDF (`19 MiB–128 MiB`, `t=2–6`), and RFC 9180 `HPKE Base (DHKEM(X25519, HKDF-SHA256))`.
- **100% backwards compatibility:** All frozen `GENV` v1 envelopes, `GEKB` v1 encrypted private key backups (`.gekey`), and `GEAR` v1 multi-file archives remain fully supported.
- **Verify-before-release:** `keyCommit` and every 64 KiB AEAD chunk through `isFinal = 1` + EOF are authenticated inside a dedicated Web Worker before any plaintext byte is released to the UI.

### 2. Deniable Dual-Compartment Envelopes (`GENV` v2)
- **Uniform two-compartment wire format:** Every `GENV` v2 envelope emits two equal-capacity CSPRNG-padded compartments in 50/50 randomized order, a shared outer Argon2id salt (single KDF call on open), an optional **Minimum Compartment Bucket Size** floor selectable in both single-message (World 0) and decoy (World 1) modes, and uniform `AUTHENTICATION_FAILED` errors on invalid credentials.
- **Honest deniability caveats:** `GENV` v2 provides single-snapshot computational indistinguishability between 1-message and 2-message envelopes, **NOT VeraCrypt-equivalent plausible deniability** against multiple file snapshots, comparison with an original cover image, or compromised endpoint RAM/storage forensics. Revealing a much smaller decoy inside a larger bucket or mixing primary X25519 recipients (`hpkeSlotsPerCompartment > 0`) with a password-only decoy can distinguish World 1 from a World 0 password-only envelope; the UI warns explicitly when either discrepancy occurs.

### 3. Offline Expiration Policies & Zero-Write Default (`src/policy-store/`)
- **Zero storage writes by default:** Standard password-portable (`never` and `timestamp-only`) envelopes perform **zero browser storage writes**.
- **Strictly isolated opt-in policy store:** Opt-in local extraction limits, local revocation tombstones, and persistent Device Wrapping Keys (`DWK`) are confined to a single audited module ([`src/policy-store/`](src/policy-store/index.ts), emitted into dedicated Rollup chunk `assets/policy-store-*.js` and verified by `npm run check:dist`). It stores **only** opaque 128-bit Policy IDs, numeric counters/timestamps, booleans, and random 32-byte wrapping keys — never plaintext payloads, passwords, or filenames.
- **Honest offline tradeoffs:**
  - *Password-portable expiration / extraction counts* are **best-effort offline** in the current browser profile; anyone controlling another device, system clock, or browser storage can reopen copies.
  - *Device-bound mode* retains a local 32-byte DWK in the browser profile; deleting the DWK, exhausting extraction limits, or clearing browser storage destroys local decodability (subject to OS/profile backups), while noting an inherent offline password-verification oracle against `wrappedSlotSecret` ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)).
  - *Session-only mode* retains the 32-byte DWK strictly in volatile single-tab RAM (zero browser storage writes) and wipes it on `Clear Session`, `pagehide`, reload, or tab close.

### 4. Pure-TypeScript Multi-Carrier Steganography (PNG, BMP, JPEG)
- **Zero Canvas pixel readback:** Bounded pure-TypeScript codecs decode, resize/crop, embed, and round-trip verify **PNG** (`GES1` 1-bit/2-bit opaque RGB LSB, `pako@3.0.3`), **BMP** (`GES1` 1-bit/2-bit RGB LSB; 1/4/8/16/24/32-bit `BI_RGB`/`BI_BITFIELDS` input), and **JPEG** (`GEJ1` 1-bit quantized Y-channel AC DCT coefficients `2 <= |c| <= 1023`; Baseline `SOF0` / Extended `SOF1` / Progressive `SOF2` decode + RGBA8↔DCT transcoding) with optional keyed placement and clipboard image import.
- **Honest steganography caveats:** Steganography adds casual visual concealment on top of mandatory AEAD encryption — it is **NOT undetectable** against statistical steganalysis and is **fragile to recompression, resizing, screenshots, or chat/social-media image optimization**. Always transmit concealed carriers as unmodified files/documents.

### 5. 35 Metadata Compatibility Profiles & Anti-Fabrication Policy
- **Safe privacy default (`strip-all`):** Strips GPS coordinates, device serial numbers, MakerNotes, embedded thumbnails, XMP, and IPTC by default.
- **35 opt-in workflow profiles & live Metadata Inspector:** Supports safe compatibility presets across Camera & Mobile, Image Editors, AI Workflows, and General & Custom workflows with real-time per-field status inspection (`preserved`, `synthetic-preset`, `user-added`, `removed`, `unsupported-by-format`).
- **Strict anti-fabrication guard:** GhostEnvelope **never fabricates cryptographic provenance** (`C2PA`, Content Credentials, digital signatures) or hardware/camera attestations, rejects spoofed provenance/identity metadata keys, and clearly distinguishes synthetic preset fields from genuine preserved source fields.

### 6. Standalone Extractor (`extract.html`)
- Ships a dedicated, lightweight standalone extractor ([`extract.html`](extract.html) / [`src/extract-main.ts`](src/extract-main.ts)) with the same strict `<meta>` CSP (`default-src 'none'; connect-src 'none'; worker-src 'self'`), complete SHA-384 Subresource Integrity (`integrity="sha384-..."` + `crossorigin="anonymous"`) across entry and all statically imported transitive ES module chunks, fail-closed top-frame clickjacking guard, full `GENV` v1/v2 & PNG/BMP/JPEG extraction/decryption support, and a compact Local Policy & Key Revocation panel — verified via TypeScript AST BFS isolation not to bundle Create/Help/About/Verify/GhostPay UI views. Included in both GitHub Pages and the deterministic offline archive.

### 7. Strict Data-Only GhostPay Interoperability
- Validates and inspects `ghostpay-request.gpr.json` (`#gpi=v1.`, `Invoice` v1/v2), `A256GCM-PW` passphrase-locked requests, and `SignedReceipt` v1 with local `secp256k1` low-s self-signature verification, optional out-of-band pinned signer comparison, mandatory trust-boundary disclosure, ephemeral single-use `Open -> GhostPay` handoff, and bit-exact unmodified export. **Zero wallet access, zero transaction signing, and zero RPC calls.**

### 8. Tor Browser (Standard / Safer / Safest) & I2P HTTP-Only Compatibility
- **Tor Browser Standard & Safer:** Zero WebAssembly, zero Canvas/OffscreenCanvas pixel readback, zero remote assets, pure-JS `@noble/*` + `pako`, and generous non-JIT worker KDF timeouts.
- **Tor Browser Safest (JavaScript disabled):** Client-side cryptography cannot execute without JavaScript (zero backend fallback). Both `index.html` and `extract.html` render accessible `<noscript>` guidance explaining how to run the verified offline archive over loopback `127.0.0.1` in a standard offline/air-gapped browser (Tor Browser Safer disables JS on plain-HTTP `127.0.0.1` and routes HTTP through Tor SOCKS; use HTTPS or `.onion` under Tor Safer).
- **I2P plain-HTTP static hosting (`http://*.i2p/`):** Relative asset paths (`./`), zero `navigator.locks` or `crypto.randomUUID` dependencies, and transparent pure-JS `@noble/ciphers/aes.js` fallback when `crypto.subtle` is absent on non-secure HTTP origins, paired with an in-UI Create warning and one-click switch to constant-time pure-JS `XChaCha20-Poly1305`.
- **Honest environment coverage:** Automated qualification verifies Linux Playwright Chromium (`159.0.8154.6`), Firefox (`159.0`), and Linux WebKit (`27.2`, explicitly NOT macOS/iOS Safari), including window + worker-realm Tor Safer shims (`WebAssembly` + `OffscreenCanvas` + Canvas readback blocked) and simulated HTTP-only I2P. Real Windows, macOS/iOS Safari, Android devices, real Tor Browser binaries, and live I2P routers remain explicitly tracked as `UNVERIFIED (Environment Unavailable)` in [`docs/COMPATIBILITY_MATRIX.md`](docs/COMPATIBILITY_MATRIX.md).

---

## Verified Offline Usage

For stronger protection against compromised static hosting or unexpected online updates:

1. Download `ghostenvelope-offline.tar.gz` (or `.zip`), `SHA256SUMS.txt`, and `OFFLINE_README.txt` from the GitHub Pages `/offline/` path or a verified release channel (`release.yml`).
2. Verify archive checksums locally, extract, and verify the inner 13-file `MANIFEST.sha256`:
   ```sh
   sha256sum -c SHA256SUMS.txt
   tar -xzf ghostenvelope-offline.tar.gz
   (cd ghostenvelope-offline && sha256sum -c MANIFEST.sha256)
   cd ghostenvelope-offline
   ```
   *(Or extract `ghostenvelope-offline.zip` and verify `(cd ghostenvelope-offline && sha256sum -c MANIFEST.sha256)`.)*
3. Serve strictly on loopback (browsers block ES module workers over raw `file://`):
   ```sh
   python3 -m http.server 8080 --bind 127.0.0.1
   ```
4. Disconnect network if desired and open in a standard offline/air-gapped browser (Tor Browser Safer blocks JS on plain-HTTP `127.0.0.1` and routes via Tor SOCKS; use HTTPS or `.onion` in Tor Safer):
   - Full application: `http://127.0.0.1:8080/`
   - Standalone extractor: `http://127.0.0.1:8080/extract.html`

---

## Specification, Architecture, Security & Qualification Index

### Security & Governance
- [Security policy, non-guarantees, audit status & vulnerability reporting](SECURITY.md)
- [Threat model and security controls (`TM-01`–`TM-36`)](docs/THREAT_MODEL.md)
- [Security & bug findings ledger](docs/SECURITY_FINDINGS.md)
- [Independent AI-assisted Red-Team assessment report](docs/RED_TEAM_REPORT.md)
- [Blue-Team remediation & verification report](docs/BLUE_TEAM_REPORT.md)

### v2 Ephemeral Deniable Envelopes Specifications
- [Cryptographic specification (`GENV` v1/v2, `AES-256-GCM`, `XChaCha20-Poly1305`, `Argon2id`, `HPKE`, CMT-4)](docs/CRYPTOGRAPHIC_SPEC.md)
- [Envelope binary wire format (`GENV` v2 dual-compartment + v1 coexistence)](docs/ENVELOPE_FORMAT.md)
- [Offline expiration policy & isolated `src/policy-store/` design](docs/EXPIRATION_POLICY.md)
- [Multi-carrier steganography specification (`PNG`/`BMP` `GES1` & `JPEG` `GEJ1` DCT)](docs/CARRIER_FORMATS.md)
- [35 Metadata compatibility profiles & anti-fabrication guard](docs/METADATA_PROFILES.md)
- [System architecture, module boundaries, Vite multi-page CSP & worker contracts](docs/ARCHITECTURE.md)

### Frozen v1 Specifications & Interoperability
- [Product specification & 26-topic offline Help contract](docs/PRODUCT_SPEC.md)
- [Frozen v1 cryptographic wire protocol (`GENV` v1, `GEKB` v1, `GEAR` v1)](docs/PROTOCOL.md)
- [Frozen v1 PNG steganography specification (`GES1`)](docs/STEGANOGRAPHY.md)
- [Frozen GhostPay data-only interoperability specification (`GhostPay@79389d42`)](docs/GHOSTPAY_INTEROP.md)
- [PNG preflight validator (`GE05-A`)](docs/PNG_PREFLIGHT.md)
- [Bounded PNG image-data validation (`GE05-B`)](docs/PNG_DECODING.md)
- [Open-source foundation and dependency research register](docs/OSS_RESEARCH.md)

### Testing, Qualification & Operations
- [Browser, OS, Tor & I2P compatibility qualification matrix](docs/COMPATIBILITY_MATRIX.md)
- [Qualification & security evidence report](docs/QUALIFICATION_REPORT.md)
- [Test, fuzz & stress verification plan](docs/TEST_PLAN.md)
- [Test, fuzz & browser verification results ledger](docs/TEST_RESULTS.md)
- [Engineering implementation plan & release gates](docs/ENGINEERING_PLAN.md)
- [Mission completion checklist](docs/COMPLETION.md)
- [Engineering handoff ledger](docs/HANDOFF.md)
- [Active work ledger](docs/ai/ACTIVE_WORK.md)

---

## Development, Supply Chain & Qualification Commands

Requires Node.js `22` ([`.nvmrc`](.nvmrc)). Current `2.0.0-alpha.1` Wave 2 qualification covers `36/36` test files (`627/627` tests), `82,840` seeded `fast-check` runs across `12` fuzz files (`90,040` seeded runs repo-wide across `16` test files), `8/8` stress tests (up to `16 Mpx`), AST module boundary enforcement (`89` source files), strict CSP + complete transitive SHA-384 SRI verification (`16` `dist-web` artifacts, `0` orphaned JS chunks, `2` audited SVGs), SHA-pinned GitHub Actions workflows ([`ci.yml`](.github/workflows/ci.yml), [`pages.yml`](.github/workflows/pages.yml), [`release.yml`](.github/workflows/release.yml)), and 3-browser Playwright worker (`13 × 3` with real strict CSP) & E2E (`17` suites × 3 engines) verification (`Chromium`, `Firefox`, Linux `WebKit`).

```sh
npm ci --ignore-scripts
npm run typecheck
npm run lint              # ESLint + no-restricted-globals across src/, tests/, scripts/, vite.config.ts
npm run check:boundaries  # TypeScript AST isolation + chained receiver & transitive extract-main check (89 source files)
npm run check:licenses    # lockfileVersion 3, exact-pin check (4 runtime + 8 dev), registry URLs, bidirectional parity & THIRD_PARTY_LICENSES.txt
npm test                  # 36/36 files (627/627 tests): unit, KAT, differential, property-based, regressions, fuzz & stress
npm run build             # Library ESM build -> dist/
npm run build:offline     # Multi-page web app -> dist-web/ + pure-Node deterministic bundles -> dist-offline/ (13 staged files)
npm run check:dist        # Exact CSP allowlist, complete transitive SHA-384 SRI + crossorigin, 0 orphan JS chunks, SVG audit, 1 policy-store chunk
npm run test:browser      # GE05-B 3-browser PNG worker suite (13 checks x 3 engines with real strict <meta CSP>)
npm run test:e2e          # Multi-browser Playwright E2E (17 suites: CSP, SRI, Tor Safer/Safest, I2P HTTP, .gekey, keyed stego, GEAR, GhostPay handoff, WCAG 320px/44px, offline extract)
```

## Licensing & Supply Chain

Runtime dependencies are restricted to exactly four exact-pinned, permissive-licensed packages (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3` — `MIT` and `MIT AND Zlib`), all `8` development dependencies are exact-pinned in [`package.json`](package.json) and [`package-lock.json`](package-lock.json), and full third-party notices are bundled in [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) and verified by `npm run check:licenses`.

