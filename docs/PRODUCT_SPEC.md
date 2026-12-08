# Product specification — GhostEnvelope

**Status:** design proposal, 2026-12-08. **Owner:** Circuit Drift Labs. **Release target:** standalone static/offline client, pre-alpha → security-qualified beta.

## Problem and outcome

Users need to privately exchange GhostPay invoices, payment requests, receipts, and small messages as media files, without a GhostEnvelope account or relay. A sender creates a concealed, encrypted payload; a recipient opens it locally. The application must clearly distinguish **confidentiality** (encrypted content), **concealment** (embedded presence may be detectable), and **network anonymity** (not provided by a file encoder).

## Personas and journeys

- **Invoice sender:** imports a locally generated GhostPay invoice, chooses a carrier and recipient protection method, exports a valid PNG, and confirms extraction locally.
- **Invoice recipient:** selects the unmodified PNG, unlocks and validates the envelope, inspects the invoice and its claimed provenance, exports to GhostPay for explicit authorization.
- **General user:** exchanges small text/attachments without GhostPay or accounts, via a common file-transfer channel.
- **Security reviewer:** reproduces formats with fixtures and verifies failure cases without relying on UI status messages.

## Requirements

| ID | Priority | Requirement | Acceptance evidence |
| --- | --- | --- | --- |
| P01 | P0 | Standalone static client; no application backend | Network-off E2E; CSP/network inspection |
| P02 | P0 | Authenticated encrypt-before-embed | Tamper/wrong-secret vectors reject |
| P03 | P0 | Lossless PNG carrier with independent encode/decode | Golden and cross-runtime fixtures |
| P04 | P0 | Validate carrier capacity before writing | Boundary/property tests; never partially export |
| P05 | P0 | Strict versioned envelope parser | Fuzz/mutation and unknown-version rejects |
| P06 | P0 | Recipient key mode with explicit key authenticity UX | Key mismatch and impersonation tests |
| P07 | P0 | Password mode with memory-hard KDF and strong-password UX | Parameter bounds and password tests |
| P08 | P0 | Safe GhostPay import/export contract | Schema, chain, asset, expiry, signature state tests |
| P09 | P0 | No auto-payment, wallet signing, or key access | Contract/security integration tests |
| P10 | P0 | Local secret hygiene and bounded processing | Browser lifecycle and memory/DoS checks |
| P11 | P0 | Accessibility and mobile-first workflows | WCAG 2.2 AA checks and keyboard/mobile E2E |
| P12 | P0 | Clear transport and steganalysis warnings | UX content checklist |
| P13 | P1 | Local round-trip verification before offering export | End-to-end artifacts checked |
| P14 | P1 | Optional encrypted receipts and messages | Type-specific schema tests |
| P15 | P1 | Offline installation/package, signed releases | Reproducibility and artifact qualification |
| P16 | P2 | Audio/video and lossy carriers | Separate evaluated research gates |

## UX contract

**Create:** input payload → validate and redact preview of sensitive details → choose PNG → capacity/privacy estimate → select key or password → locally encrypt/embed → decode/verify the generated result → export. Never overwrite the source. Keep the action blocked on error.

**Open:** select file → bounded parse → extract encrypted envelope → choose matching unlock method → authenticate/decrypt → validate typed content → show provenance and warnings → save/export only after user action.

**Verify:** test an exported file for structural presence, version support, capacity and optionally authenticated content if keys supplied; no assertion of author authenticity without a separately validated signature or verified public key.

Error states should distinguish unsupported file, altered carrier, wrong secret/authentication failure (without an oracle), unsupported format, insufficient capacity, oversized payload, and malformed invoice. Do not reveal decrypted content in browser titles, URL/query strings, notifications, clipboard automatically, or console messages.

## Non-goals

- No promise that an ordinary observer or forensic analyst cannot identify the carrier.
- No preservation across photo filters, social media recompression, transcoding, resizing or screenshots.
- No guaranteed anonymous delivery: transport channels can expose metadata.
- No ephemeral deletion of copies recipients have already saved.
- No reliance on FHE/ZK for the carrier encryption; those may exist within an imported GhostPay payload.
- No browser wallet connection or ability to approve a payment.

## Release acceptance

MVP requires satisfied P0 checks, an interoperable protocol with fixed known-answer vectors, release-blocking fuzz and corruption cases, mobile and Tor Browser smoke tests, dependency/license review, no unsafe external requests, and independent security review of all cryptographic composition and parsing. Beta must not be labelled anonymous, undetectable, or independently audited without specific supporting evidence.
