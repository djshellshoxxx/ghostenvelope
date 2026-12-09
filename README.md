# GhostEnvelope

**Client-side encrypted steganography for discreet exchange of payment requests, receipts, and small private documents.**

> **Status: pre-alpha.** Isolated PNG preflight and bounded image-data validation modules exist. The application, cryptography and steganographic workflow are not implemented or audited, and the project is not suitable for protecting valuable transactions yet. Steganography is not a guarantee of anonymity or undetectability.

GhostEnvelope is an independent, open-source Circuit Drift Labs project that lets a sender encrypt a payload locally, embed the ciphertext into an ordinary-looking media file, and give the resulting file to a recipient through any channel they choose. The recipient loads the file into GhostEnvelope, extracts and authenticates the encrypted envelope locally, and explicitly reviews the recovered content. Neither party needs an account, a relay, or a hosted database. The web application should be deployable as static files and also work offline.

**Primary use case:** privately convey a GhostPay invoice or payment request in a PNG image without disclosing its content to the transport provider. Later versions may support receipts, text, other media, and additional interoperable document formats. GhostEnvelope does not move funds, sign transactions, possess wallet secrets, or operate a blockchain.

## Principles

- **Encrypt first, embed second.** Use vetted authenticated cryptography; concealed bytes without encryption do not provide confidentiality.
- **Local by default.** No backend, telemetry, analytics, remote fonts, third-party scripts, uploads, or mandatory network access after the app loads.
- **Separate from GhostPay.** No shared wallet keys, seed phrases, sessions, IndexedDB stores, origins, or runtime dependencies. Exchange versioned, validated files only.
- **No security theater.** The carrier may be detected by steganalysis; re-encoding, resizing, screenshotting, and messaging-platform transformations may destroy the payload. Transferring the carrier may reveal sender/recipient metadata. Blockchain settlement may remain linkable.
- **Fail closed.** Reject corrupt, unsupported, oversized, unauthenticated, or ambiguous content. Never automatically execute a payment or navigate to attacker-controlled links.
- **Usable by non-experts.** Offer Create / Open / Verify, with explicit capability warnings, local previews, and clear export/import choices.
- **Portable and auditable.** Versioned formats, deterministic test fixtures, reproducible builds, dependency review, and independent security qualification before release.

## Illustrative workflow

1. **Create:** load a GhostPay invoice file (or supported text), choose a lossless PNG carrier, and choose a recipient public key or a strong shared password.
2. **Protect:** GhostEnvelope validates the input, builds a versioned envelope, encrypts it using an authenticated scheme, and embeds the ciphertext into the PNG locally.
3. **Share:** download the resulting image and send it through a channel of your choice. Never assume third-party platforms preserve embedded content.
4. **Open:** the recipient loads the exact preserved file and supplies the matching private key/password. GhostEnvelope extracts, authenticates, and validates the payload.
5. **Review:** show the invoice and source/trust information; export a validated invoice for explicit review in GhostPay. GhostPay remains responsible for payment confirmation, signature and authorization checks, and network settlement.

## Intended scope

| Stage | Scope |
| --- | --- |
| MVP | PNG lossless carrier; single authenticated encrypted payload; local Create/Open/Verify; password mode and recipient-key mode after cryptographic qualification; safe file handling; documented GhostPay invoice interoperability |
| Next | Encrypted receipts, generic short messages, batch fixtures, accessibility, offline packaging, expanded metadata and content inspection |
| Research | Robust JPEG/WebP, WAV/FLAC, video, adaptive embedding and optional transport integrations; ship only with published interoperability and privacy evaluation |
| Explicitly excluded | Wallet custody, payments/signing, blockchain backend, relay service, user accounts, automatic expiration/revocation of already exported files, undetectability/anonymity promises, secret-key/seed export |

**Important:** PNG v1 uses lossless pixel-channel steganography, not an appended ZIP, PNG text chunk, or claim of resilience to recompression. The actual algorithm and output encoding must be documented and versioned. Sensitive documents may contain identifying metadata before embedding; users must be informed, and any sanitization must be opt-in and reviewable.

## Repository specification index

- [Product requirements and acceptance criteria](docs/PRODUCT_SPEC.md)
- [Architecture and module boundaries](docs/ARCHITECTURE.md)
- [Envelope, cryptography, and PNG carrier design](docs/PROTOCOL.md)
- [Threat model and security controls](docs/THREAT_MODEL.md)
- [Test plan, CI gates, and engineering milestones](docs/ENGINEERING_PLAN.md)
- [PNG preflight validator](docs/PNG_PREFLIGHT.md)
- [Bounded PNG image-data checks and qualification limits](docs/PNG_DECODING.md)

The product and protocol documents define proposed interfaces and security
decisions; the PNG module documents separately record implemented validation
stages and their qualification limits. **Planning documents are not completion
evidence.** Security-sensitive protocol choices must be resolved through review
and versioned test vectors before implementation.

## Development rules

- Keep the project separately deployable; do not modify GhostPay or P2P-Offramp as part of this repository's work.
- Prefer TypeScript with a small, isolated, audited crypto dependency; use Web Workers for bounded media processing. Pin versions and commit lockfiles.
- Never log plaintext, passwords, secret keys, file contents, filenames, invoice details, or derived keys.
- Add negative tests for each parser/codec path and require round-trip, fuzz, mutation, and browser acceptance tests before declaring a module complete.
- Validate the full decrypted invoice; never trust outer labels, filenames, or MIME headers for authorization.

## Project phase

Early implementation of isolated PNG validation stages. No published application,
completed security audit, or production release is claimed.

Copyright / licensing: choose and commit an explicit open-source license after dependency/license review. No license is implied by this README.
