# GhostEnvelope

**Client-side universal file encryption and lossless PNG steganography with strict, data-only GhostPay interoperability.**

**Live Static App (GitHub Pages):** https://djshellshoxxx.github.io/ghostenvelope/  
**Offline Distribution:** `https://djshellshoxxx.github.io/ghostenvelope/offline/SHA256SUMS.txt` (`ghostenvelope-offline.tar.gz`, `ghostenvelope-offline.zip`)

> **Status: `1.0.0-alpha.1` full v1 implementation complete, fuzzed, internally audited, and multi-browser qualified — NOT yet independently audited by an external professional cryptography firm.** See [`docs/QUALIFICATION_REPORT.md`](docs/QUALIFICATION_REPORT.md) for full verification evidence and remaining external-audit release gates. Steganography is never a guarantee of anonymity or undetectability.

GhostEnvelope is an independent, open-source Circuit Drift Labs project that operates **100% locally inside the user's browser** with no backend, no database, no accounts, no uploads, no telemetry, no third-party scripts, no remote fonts, and no wallet access. It protects arbitrary binary files, notes, multi-file bundles (`GEAR` v1), and GhostPay payment artifacts either as portable encrypted containers (`.genv`) or concealed inside metadata-stripped lossless PNG images (`GES1`), while functioning offline and under Tor Browser Standard and Safer security levels.

## Core Principles

- **Zero backend, zero network after load.** Static HTML/CSS/ES modules distributed via GitHub Pages (`/ghostenvelope/`) with strict `<meta>` CSP (`default-src 'none'; connect-src 'none'; worker-src 'self'`), same-origin worker preloads, and a byte-reproducible, SHA-256-verified downloadable offline archive.
- **Encrypt first, always.** Vetted authenticated encryption (`XChaCha20-Poly1305` default or `AES-256-GCM`), CMT-4 key commitment (`keyCommit`), RFC 9106 `Argon2id` password KDF, and RFC 9180 HPKE Base (`DHKEM(X25519, HKDF-SHA256)`) for 1–16 recipients using audited pure-JS `@noble/*@2.5.0` libraries (zero WebAssembly required).
- **Tor Browser compatible.** Single-pass pure-JS bounded PNG codec (`pako@3.0.3`, zero Canvas `getImageData` readback), zero WebAssembly dependency, zero fingerprinting APIs, zero persistent browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies, Service Workers).
- **Strict GhostPay separation.** Data-only interoperability for `ghostpay-request.gpr.json` (`#gpi=v1.`, `Invoice` v1/v2) and `SignedReceipt` v1 with local secp256k1 low-s signature verification, out-of-band signer pinning, and bit-exact unmodified export. Zero wallet keys, zero signing, zero RPC calls.
- **No security theater.** Clearly separates confidentiality (encryption), concealment (detectable by steganalysis; fragile to recompression), and network anonymity (external to a file encoder). Includes an offline 26-topic Help center with 4 local SVG diagrams and interactive local demos.
- **Fail closed.** Pre-crypto bounded parsers, decompression-bomb protection, uniform authentication errors, sanitized filenames, zero active HTML/SVG previews, explicit download confirmations, and fail-closed top-frame clickjacking protection.

## Verified Offline Usage

For stronger protection against compromised static hosting or unexpected site updates:

1. Download `ghostenvelope-offline.tar.gz` (or `.zip`) and `SHA256SUMS.txt` from the GitHub Pages `/offline/` path or a signed release channel.
2. Verify integrity before extracting:
   ```sh
   sha256sum -c SHA256SUMS.txt
   tar -xzf ghostenvelope-offline.tar.gz
   cd ghostenvelope-offline
   ```
3. Serve strictly on loopback (browsers block ES module workers over raw `file://`):
   ```sh
   python3 -m http.server 8080 --bind 127.0.0.1
   ```
4. Disconnect network if desired and open `http://127.0.0.1:8080/` in your browser or Tor Browser (Standard or Safer).

## Specification, Architecture & Qualification Index

- [Qualification & security evidence report (audits, tests, fuzzing, E2E, external audit status)](docs/QUALIFICATION_REPORT.md)
- [Product specification, measurable requirements (`PR-001`–`PR-033`) & 26-topic Help contract](docs/PRODUCT_SPEC.md)
- [System architecture, module boundaries, Vite CSP config & TypeScript contracts](docs/ARCHITECTURE.md)
- [Frozen v1 cryptographic wire protocol (`GENV` v1, `GEKB` v1, `GEAR` v1)](docs/PROTOCOL.md)
- [Frozen PNG v1 steganography specification (`GES1`)](docs/STEGANOGRAPHY.md)
- [Frozen GhostPay data-only interoperability specification (`GhostPay@79389d42`)](docs/GHOSTPAY_INTEROP.md)
- [Threat model and security controls (`TM-01`–`TM-26`)](docs/THREAT_MODEL.md)
- [Open-source foundation and dependency research register](docs/OSS_RESEARCH.md)
- [Engineering implementation plan, dependency graph, and release gates](docs/ENGINEERING_PLAN.md)
- [PNG preflight validator (`GE05-A`)](docs/PNG_PREFLIGHT.md)
- [Bounded PNG image-data validation (`GE05-B`)](docs/PNG_DECODING.md)
- [Active work and milestone ledger](docs/ai/ACTIVE_WORK.md)

## Development & Qualification Commands

```sh
npm ci --ignore-scripts
npm run typecheck
npm run lint
npm run check:boundaries
npm run check:licenses
npm test                  # 386 tests across 20 files (unit, KAT, differential, 14,200+ fuzz runs)
npm run build             # Library ESM build -> dist/
npm run build:offline     # Production static web app -> dist-web/ + deterministic offline bundles -> dist-offline/
npm run check:dist        # Verify strict CSP, zero remote assets, zero forbidden network/storage symbols
npm run test:browser      # GE05-B 3-browser PNG worker suite
npm run test:e2e          # Full Playwright E2E (Tor Safer, offline, GhostPay, 26-topic Help, mobile, iframe guard)
```

## Licensing

Runtime dependencies are restricted to exactly four pinned, permissive-licensed packages (`@noble/hashes@2.5.0`, `@noble/ciphers@2.5.0`, `@noble/curves@2.5.0`, `pako@3.0.3` — `MIT` and `MIT AND Zlib`); full notices are bundled in [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) and verified by `npm run check:licenses`.
