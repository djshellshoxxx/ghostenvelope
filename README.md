# GhostEnvelope

**Client-side universal file encryption and lossless PNG steganography with strict, data-only GhostPay interoperability.**

> **Status: Phase 1 specification frozen & independently reviewed (pre-alpha implementation starting).** Bounded PNG preflight (`GE05-A`) and bounded IDAT/worker validation (`GE05-B`) are merged and CI-qualified. Application encryption, steganography, GhostPay workflows, and static UI are entering implementation against the frozen v1 specifications below. **Not independently professionally audited.** Steganography is never a guarantee of anonymity or undetectability.

GhostEnvelope is an independent, open-source Circuit Drift Labs project that operates **100% locally inside the user's browser** with no backend, no database, no accounts, no uploads, no telemetry, no third-party scripts, no remote fonts, and no wallet access. It protects arbitrary binary files, notes, multi-file bundles, and GhostPay payment artifacts either as portable encrypted containers (`.genv`) or concealed inside metadata-stripped lossless PNG images (`GES1`), while functioning offline and under Tor Browser Standard and Safer security levels.

## Core Principles

- **Zero backend, zero network after load.** Static HTML/CSS/ES modules distributed via GitHub Pages (`/ghostenvelope/`) plus a SHA-256-verified downloadable offline archive.
- **Encrypt first, always.** Vetted authenticated encryption (`XChaCha20-Poly1305` default or `AES-256-GCM`), CMT-4 key commitment (`keyCommit`), RFC 9106 `Argon2id` password KDF, and RFC 9180 HPKE Base (`DHKEM(X25519, HKDF-SHA256)`) for 1–16 recipients using audited pure-JS `@noble/*` libraries (zero WebAssembly required).
- **Tor Browser compatible.** Single-pass pure-JS bounded PNG codec (`pako@3.0.3`, zero Canvas `getImageData` readback), zero WebAssembly dependency, zero fingerprinting APIs, zero persistent browser storage.
- **Strict GhostPay separation.** Data-only interoperability for `ghostpay-request.gpr.json` (`#gpi=v1.`, `Invoice` v1/v2) and `SignedReceipt` v1 with local secp256k1 low-s signature verification and out-of-band signer pinning. Zero wallet keys, zero signing, zero RPC calls.
- **No security theater.** Clearly separates confidentiality (encryption), concealment (detectable by steganalysis; fragile to recompression), and network anonymity (external to a file encoder).
- **Fail closed.** Pre-crypto bounded parsers, decompression-bomb protection, uniform authentication errors, sanitized filenames, zero active HTML/SVG previews.

## Specification & Architecture Index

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

## Development Commands

```sh
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build
```

## Licensing

Runtime dependencies are restricted to permissive audited packages (`MIT`, `MIT AND Zlib`); see [`docs/OSS_RESEARCH.md`](docs/OSS_RESEARCH.md).
