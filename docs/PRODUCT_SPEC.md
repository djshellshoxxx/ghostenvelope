# Product Specification — GhostEnvelope

**Status:** Frozen v1 Baseline Specification — Reconciled After Independent Design Review (Phase 1 Design Gate)  
**Owner:** Circuit Drift Labs  
**Repository:** `https://github.com/djshellshoxxx/ghostenvelope`  
**Distribution:** GitHub Pages (`https://djshellshoxxx.github.io/ghostenvelope/`) + Verified Offline Archive

---

## 1. Product Vision, Goals, and Non-Goals

GhostEnvelope is a standalone, open-source, privacy-first, 100% client-side file-encryption and steganography web application. It enables users to authenticate-encrypt any arbitrary file, note, multi-file bundle, or GhostPay payment artifact locally inside their browser—either as a portable encrypted container (`.genv`) or concealed inside a lossless PNG image carrier (`GES1`)—without accounts, servers, relays, cloud processing, telemetry, or third-party runtime requests.

GhostEnvelope explicitly separates three security concepts in its design and user interface:

1. **Confidentiality and Integrity (Encryption):** Protected by vetted authenticated cryptography (`XChaCha20-Poly1305` / `AES-256-GCM`, `Argon2id`, `RFC 9180 HPKE X25519`, CMT-4 key commitment), bounded by password entropy or recipient private-key secrecy.
2. **Concealment (Steganography):** Embedding ciphertext into a PNG hides the envelope from casual inspection only. It is **not** a guarantee of undetectability against forensic or statistical steganalysis, and image recompression/resizing destroys embedded bytes.
3. **Network Anonymity:** A local file encoder does **not** anonymize network transport, sender/recipient metadata, or blockchain settlement.

### 1.1 Primary Goals

- **Universal File Protection:** Encrypt arbitrary binary payloads (documents, PDFs, archives, images, audio, video, text, JSON, GhostPay payment requests/receipts) with exact byte-for-byte round-trip recovery.
- **Zero-Backend Architecture:** Execute all parsing, validation, encryption, decryption, PNG decoding/encoding, steganography, and GhostPay verification locally; function completely offline once loaded.
- **Strong Modern Cryptography:** Encrypt-before-embed always; password mode (`Argon2id`), recipient public-key mode (`RFC 9180 HPKE X25519` for 1–16 recipients), authenticated metadata, key commitment, and chunked authenticated streaming.
- **Tor Browser Compatibility:** Operate cleanly under Tor Browser Standard and Safer security levels (zero WebAssembly requirement, zero Canvas `getImageData` dependency, zero fingerprinting APIs, zero remote assets; clear `<noscript>` guidance under Tor Safest).
- **Streamlined GhostPay Interoperability:** Strictly data-only import/validation/export for real GhostPay payment request files (`ghostpay-request.gpr.json`) and signed receipts (`SignedReceipt` v1) per [`docs/GHOSTPAY_INTEROP.md`](GHOSTPAY_INTEROP.md), with zero wallet access or signing capability.
- **Accessible, Non-Expert Usability:** Circuit Drift Labs dark-mode UI targeting WCAG 2.2 AA (`#0E1116` dark text on `#E8532A` accent buttons for `5.13:1` AA contrast), mobile responsive, with comprehensive 26-topic offline Help documentation and context-sensitive `?` links.

### 1.2 Explicit Non-Goals

- No backend, relay, database, accounts, or remote key directory.
- No undetectability promises against steganalysis.
- No survival promises across social-media recompression, JPEG/WebP conversion, resizing, or screenshots.
- No anonymity, self-destruct, or compromised-endpoint/extension/OS protection claims.
- No browser wallet connection, GhostPay secret access, transaction signing, RPC calls, or auto-payment.
- No plaintext ("unencrypted") steganographic embedding mode.

---

## 2. Target Users and Core User Journeys

### 2.1 Personas

| Persona | Primary Need | Key Threat Concerns |
| --- | --- | --- |
| **General Privacy User** | Encrypt arbitrary files or notes locally with a password or recipient key. | Cloud interception, metadata leaks, weak passwords, silent corruption. |
| **Steganography User** | Conceal an encrypted file inside a metadata-stripped lossless PNG. | Casual content inspection, recompression loss, hostile image bombs. |
| **GhostPay Sender & Recipient** | Protect and inspect `ghostpay-request.gpr.json` / `SignedReceipt` v1 locally and export unmodified files to GhostPay. | Invoice interception, tampered payment fields, signer impersonation, XSS in memo/line items. |
| **Tor / Offline User** | Run via Tor Browser (Standard/Safer) or SHA-256-verified offline archive with zero network traffic. | Compromised static hosting, WASM/Canvas breakage in Tor Safer, storage leaks. |
| **Security Reviewer** | Reproduce binary wire formats and negative test vectors deterministically across runtimes. | Ambiguous framing, key-substitution, downgrade vectors, parser crashes. |

### 2.2 Core User Journeys

1. **Create Standard Encrypted Envelope (`.genv`):** Select file(s) or enter note → inspect size & safe summary → choose Standard `.genv` → choose password (`Argon2id`, min 8 code points, strength meter + CSPRNG generator) and/or 1–15 recipient public keys (`gepub1...` with SHA-256 fingerprint confirmation; max 16 total slots, max 1 password slot) → optional AEAD suite, KDF preset, and size-bucket padding → worker seals with progress & cancel → verify local structure → confirm explicit download with neutral filename (`envelope.genv`).
2. **Create Concealed Encrypted Envelope (`.png`):** Select payload → select lossless PNG carrier → pure-JS single-pass decode verifies safety and shows exact opaque-pixel capacity (accounting for `.genv` overhead + optional padding) → reject immediately if insufficient (`CAPACITY_EXCEEDED`) → choose 1-bit (default) or 2-bit LSB & standard or keyed placement → encrypt first → embed into metadata-stripped PNG → mandatory independent round-trip re-decode + byte equality check → safe original/output preview (`<img>` blob URL, zero `getImageData`) with PSNR & recompression warning → explicit download confirmation (`carrier.png`).
3. **Open Envelope (`.genv` or `.png`):** Drop/select file → magic-byte auto-detection (`GENV`, PNG `GES1`, actionable `UNSUPPORTED_FORMAT` guidance for JPEG/WebP or `.gekey`) → pre-crypto bounded inspection shows non-sensitive header info only → user provides password or memory-only `gesec1...` private key (plus optional placement key for keyed PNG) → worker authenticates `keyCommit` and all chunks through `isFinal=1` → if payload is `0x04`/`0x05` GhostPay, auto-validates and displays GhostPay trust banner → safe inert preview (escaped `<pre>` for text/notes, metadata + hex summary for binaries, zero active HTML/SVG) → explicit download confirmation with sanitized filename.
4. **Verify Envelope:** Load `.genv` or `.png` → inspect structure, version, AEAD, chunk count, recipient slot summary, PNG ancillary metadata, and capacity utilization → optional full authenticated verification without exporting plaintext → out-of-band public-key fingerprint comparison tool.
5. **GhostPay Create & Open:**
   - **Create:** Import `ghostpay-request.gpr.json`, `#gpi=v1.` fragment, or `SignedReceipt` JSON → strict closed-schema validation & secp256k1 low-s verification → safe summary → protect into `.genv` or PNG → round-trip verify → export.
   - **Open:** Import `.genv` or PNG → extract & authenticate locally → validate GhostPay schema & signature (with optional out-of-band pinned signer input and optional worker-isolated `A256GCM-PW` passphrase preview) → display chain, asset, amount, recipient, expiry, and exact 4-state provenance badge (`invalid-signature`, `valid-signature-unpinned`, `trusted-pinned-signer`, `encrypted-passphrase-locked`) → export bit-for-bit unmodified `ghostpay-request.gpr.json` / `ghostpay-receipt.json` for explicit GhostPay review.
6. **Offline Help & Session Hygiene:** Open 26-topic offline Help directly or via in-memory `?` context buttons (zero URL hash mutation); wipe all in-memory state, keys, buffers, and blob URLs via **Clear Session**.

---

## 3. Supported Formats, Limits, and Protection Modes

### 3.1 Payload & Carrier Size Limits

| Mode / Input | Default Soft Limit | Hard Ceiling | Notes |
| --- | --- | --- | --- |
| **Standard `.genv` File / Multi-File `GEAR` Archive** | `64 MiB` payload (`68 MiB` `.genv` file) | `128 MiB` payload (`132 MiB` `.genv` file) | Chunked streaming (`64 KiB` default chunks); inner overhead (`<= 1 MiB` padding + `512 B` header) accounted separately so exact `64 MiB` / `128 MiB` payloads always succeed. |
| **Encrypted Note (`0x02`)** | `1 MiB` | `4 MiB` | Fatal UTF-8 validated; rendered strictly via `textContent`. |
| **GhostPay Payment Request (`0x04`)** | `24 KiB` (`24,576 B`) | `24 KiB` (`24,576 B`) | Decoded `#gpi=v1.` envelope `<= 16,384 B` (per `GHOSTPAY_INTEROP.md`). |
| **GhostPay Signed Receipt (`0x05`)** | `64 KiB` (`65,536 B`) | `64 KiB` (`65,536 B`) | Mirrors GhostPay `MAX_RECEIPT_JSON_BYTES`. |
| **PNG Carrier Input/Output (`APP_PNG_LIMITS`)** | `48 MiB` file, `8192×8192`, `16 Mpx`, `128 MiB` decoded RAM, `1024` chunks | `256 MiB` hard preflight ceiling | Preserves `DEFAULT_PNG_LIMITS.maxFileBytes = 16 MiB` in `src/png/preflight.ts`; app layer uses `48 MiB` so high-res ciphertext-filled PNGs pass round-trip and Open safely. |
| **Concealed PNG Payload (`GES1`)** | Carrier capacity | `5,999,988 B` (`1-bit`) / `11,999,976 B` (`2-bit`) | Exact formula: `floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8)`. Never truncates. |

### 3.2 Encryption & Decryption Modes

- **Password Mode (`0x01`):** RFC 9106 `Argon2id` (`m in [19456, 131072]` KiB, `t in [2, 6]`, `p = 1`, `m * t <= 393216`) in Web Worker + `XChaCha20-Poly1305` key wrap. Exact UTF-8 (no normalization, no trimming), creation floor `>= 8` code points.
- **Recipient Public-Key Mode (`0x02`):** RFC 9180 HPKE Base (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`) wrapping the 256-bit File Key for `1..16` recipients with zero wire key identifiers. Bech32m keys (`gepub1...` / `gesec1...`), 128-bit SHA-256 fingerprints, optional `.gekey` (`GEKB` v1) encrypted backup.
- **Combined Mode (Advanced):** At most **1** password slot and `1..15` recipient public-key slots (`16` total slots maximum).
- **Payload AEAD:** `XChaCha20-Poly1305` (`0x01`, default) or `AES-256-GCM` (`0x02`, optional).

---

## 4. Prioritized Requirements & Measurable Acceptance Criteria

| ID | Legacy | Priority | Requirement | Measurable Acceptance Criteria |
| --- | --- | --- | --- | --- |
| `PR-001` | P01 | P0 | 100% client-side; zero backend, database, account, or file upload. | Playwright network-deny test blocks all requests after load and passes full Create/Open/Verify/GhostPay/Help flows. |
| `PR-002` | P01 | P0 | Zero analytics, telemetry, remote fonts, CDN assets, or third-party scripts. | `scripts/check-dist.mjs` fails CI if any external script, stylesheet, font, image, beacon, `fetch`, or WebSocket URL appears in `dist-web/`. |
| `PR-003` | P10 | P0 | Strict production `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; worker-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'`). | Built `dist-web/index.html` contains exact policy; zero CSP violations in Playwright; zero inline `<script>` or inline `style="..."` attributes. |
| `PR-004` | P10 | P0 | Zero persistent browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies, Service Worker Cache) and zero secrets/navigation state in URL query/hash or `document.title`. | Static grep + Playwright audit asserts 0 storage keys, 0 IndexedDB DBs, 0 Service Workers, unchanged `location.href` (empty search/hash), and 0 secret substrings in console. |
| `PR-005` | P10 | P0 | One-click **Clear Session** revokes object URLs, zeroes owned secret typed arrays best-effort, and resets all views/inputs. | E2E verifies Clear Session empties keys, passwords, previews, and revokes blob URLs. |
| `PR-006` | P15 | P0 | Tor Browser Standard & Safer compatible (zero WebAssembly, zero Canvas `getImageData`, zero fingerprinting APIs; clear `<noscript>` notice for Tor Safest). | Playwright test passes with `WebAssembly = undefined` and Canvas `getContext` readback poisoned/blocked across full crypto + PNG stego round-trip. |
| `PR-007` | P15 | P0 | Verified downloadable offline archive (`.tar.gz` & `.zip`) containing `dist-web/`, `OFFLINE_README.txt`, `THIRD_PARTY_LICENSES.txt`, and `SHA256SUMS.txt` built deterministically. | `npm run build:offline` produces reproducible archives; extracted bundle passes standalone offline HTTP smoke test with zero external calls. |
| `PR-008` | P02 | P0 | Universal arbitrary-file, note, and multi-file `GEAR` v1 encryption into `.genv` with byte-exact recovery. | Property/unit tests pass for 0 B, 1 B, exact 64 KiB/multi-chunk, binary, PDF, PNG, and multi-file archive payloads across both AEADs. |
| `PR-009` | P02 | P0 | Enforce encrypt-before-embed; reject any unencrypted embedding path. | `embedEnvelopeInPng` validates full outer `GENV` v1 structure; zero plaintext stego path exists. |
| `PR-010` | P05 | P0 | Strict canonical `GENV` v1 parser rejecting unknown versions/AEAD/slots, empty chunks, trailing bytes, truncation, reordering, and key-substitution. | KATs, CMT-4 key-commitment substitution test, independent reference decoder, and >= 5,000 seeded fuzz runs pass. |
| `PR-011` | P07 | P0 | `Argon2id` password KDF with pre-allocation bounds (`m in [19456, 131072]`, `t in [2, 6]`, `p = 1`, `m * t <= 393216`), exact UTF-8, creation floor `>= 8` code points, strength meter & generator. | Out-of-bounds KDF headers reject in `< 5 ms`; RFC 9106 KATs pass; UI enforces `>= 8` code points on creation and warns on weak passphrases. |
| `PR-012` | P06 | P0 | RFC 9180 HPKE Base (`X25519`/`HKDF-SHA256`/`ChaCha20Poly1305`) for 1–16 recipients, zero wire key IDs, constant-count slot scan, SHA-256 fingerprint UX. | RFC 9180 Appendix A.2.1 KATs pass; multi-recipient tests pass; 12 small-order & non-canonical keys rejected; zero pubkey/fingerprint bytes in header. |
| `PR-013` | P02 | P0 | Uniform `AUTHENTICATION_FAILED` across wrong password, wrong private key, and syntactically valid header/slot/tag/ciphertext mutations (after pre-crypto framing). | Differential test asserts identical code and static message across all auth failures. |
| `PR-014` | P02 | P0 | Zero unauthenticated plaintext release; validate `keyCommit` and every chunk through `isFinal = 1` + EOF before returning output. | Truncated/corrupted multi-chunk tests confirm 0 plaintext bytes returned or downloadable. |
| `PR-015` | P06 | P1 | Optional explicit opt-in `.gekey` (`GEKB` v1) encrypted private key backup/restore. | Round-trip, wrong-password, and fixed-103-byte negative tests pass; keys stay memory-only by default. |
| `PR-016` | P10 | P1 | Optional CSPRNG size-bucket padding inside encrypted stream. | Unit tests confirm equal ciphertext lengths within bucket and exact unpadded plaintext recovery. |
| `PR-017` | P03 | P0 | Preserve all 190 GE05-A/B tests and complete GE05-C single-pass bounded pure-JS RGBA8 PNG decoder & stripped lossless PNG encoder (`pako@3.0.3`). | All 190 existing tests + all 15 color/depth combos + Adam7 + PLTE/tRNS + differential PNG checks pass. |
| `PR-018` | P04 | P0 | Exact opaque-pixel capacity check before embedding; reject insufficient carriers (`CAPACITY_EXCEEDED`), never silently truncate. | Boundary tests verify `maxPayloadBytes` succeeds and `maxPayloadBytes + 1` rejects cleanly. |
| `PR-019` | P03 | P0 | `GES1` LSB steganography (`1-bit`/`2-bit`, standard & ChaCha20 upward sparse keyed placement with top-6-bit image hash) stripping all ancillary metadata. | Round-trip tests pass across modes/depths; output PNG contains ONLY `IHDR`, `IDAT`, `IEND` chunks. |
| `PR-020` | P13 | P0 | Mandatory local round-trip verification (`encode -> decode -> extract -> byte-compare`) before offering PNG export. | Integration tests verify `verifiedRoundTrip: true` and export refusal on simulated corruption. |
| `PR-021` | P10 | P0 | Dedicated Web Workers for PNG/stego, crypto/Argon2id, and GhostPay `A256GCM-PW` with single-job slot, `AbortSignal` cancel, KDF-scaled timeouts, and terminate-on-exit. | Browser worker lifecycle tests pass in Chromium, Firefox, WebKit. |
| `PR-022` | P10 | P0 | Hostile-file safety: strict caps, zero `zTXt` inflation, zero active HTML/SVG rendering, sanitized download filenames (BiDi/Windows reserved/traversal stripped), `spellcheck="false"` on secrets, JS frame-bust guard. | Bomb, fuzz, XSS (`<svg onload>`, `<script>`), filename traversal, and iframe-guard Playwright tests pass. |
| `PR-023` | P08 | P0 | Strict GhostPay `gpr.json`, `#gpi=v1.` (`none`/`A256GCM`/`A256GCM-PW`), `Invoice` v1/v2, `SignedReceipt` v1, and S3-12 hygiene validation per `GHOSTPAY_INTEROP.md`. | Positive, negative, and seeded fuzz suites match `GhostPay@79389d42`. |
| `PR-024` | P08 | P0 | Local secp256k1 low-s signature verification with exact 4-state `GhostPayTrustStatus` (`invalid-signature`, `valid-signature-unpinned`, `trusted-pinned-signer`, `encrypted-passphrase-locked`). | Tampered amount/recipient/chain/expiry flips to `invalid-signature`; unpinned never displays "verified seller". |
| `PR-025` | P08 | P0 | Byte-exact unmodified preservation of imported GhostPay files across encrypt/embed/extract/decrypt/export. | Byte-equality test passes for both `gpr.json` and `SignedReceipt`. |
| `PR-026` | P09 | P0 | Zero GhostPay wallet access, signing, transaction submission, RPC calls, or URL exposure. | Static scan & E2E assert zero wallet/network calls and unchanged URL. |
| `PR-027` | P11 | P0 | Circuit Drift Labs dark-mode UI (`#0E1116` bg, `#171B22` surface, `#E6E8EC` text, `#E8532A` accent with `#0E1116` dark button text, `#4FB6C4` brand teal; light/system/forced-colors) with 6 views (`Create`, `Open`, `Verify`, `GhostPay`, `Help`, `About / Security`). | E2E verifies all 6 views, dark/light/forced-colors contrast >= 4.5:1, mobile reflow. |
| `PR-028` | P11 | P0 | WCAG 2.2 AA accessibility (keyboard-only navigation, skip link, semantic landmarks, ARIA live regions, visible focus rings, >= 44px touch targets). | Automated a11y checks + keyboard-only E2E + 375px mobile viewport E2E pass. |
| `PR-029` | P12 | P0 | Clear status badges, stego/recompression warnings, password meter/generator, live capacity meter, safe before/after preview, progress + cancel, explicit download confirmation. | UX checklist verified in Playwright E2E. |
| `PR-030` | P12 | P0 | Comprehensive offline, Tor-compatible **Help** page covering all **26 frozen topics** (§5 below), local SVG illustrations, interactive local demos, in-memory `?` context links, and explicit security/anonymity limitation statements. | E2E verifies all 26 topic anchors render offline with 0 network calls, interactive demos run locally, and `?` buttons jump without mutating `location.hash`. |
| `PR-031` | P14 | P1 | Safe metadata inspector, hex preview, local SVG QR export (uppercase Bech32m `gepub1...` & small payloads `<= 213 B`), and Beginner/Advanced toggle. | Unit & E2E verify zero remote QR calls, zero `zTXt` bomb inflation, and safe toggle behavior. |
| `PR-032` | P16 | P2 | Deferred carriers (WAV/FLAC, WebP, JPEG, Video). | Separate carrier-specific specification, fuzz, and security gates. |
| `PR-033` | P16 | P2 | Future hybrid PQ recipient slot (`0x03` X-Wing). | Audited pure-JS ML-KEM-768 + X25519 standard & vectors. |

---

## 5. Frozen 26-Topic Offline Help Architecture (`PR-030`)

Every `?` help button in the UI calls `navigateToHelp(anchorId)` (in-memory view switch + `scrollIntoView` + `focus()`, zero URL hash change):

| # | Anchor ID | Topic Title | Mapped UI Context (`?` Links) |
| --- | --- | --- | --- |
| 1 | `help-what-is` | What GhostEnvelope Does | Header / Create intro |
| 2 | `help-encryption` | What Encryption Protects | Create protection section |
| 3 | `help-steganography` | What Steganography Does and Does Not Protect | Create PNG mode toggle |
| 4 | `help-encrypt-file` | How to Encrypt Any File (`.genv`) | Create Standard mode |
| 5 | `help-decrypt-envelope` | How to Decrypt an Encrypted Envelope | Open intro |
| 6 | `help-hide-in-image` | How to Hide an Encrypted File Inside a PNG Image | Create PNG carrier panel |
| 7 | `help-extract-image` | How to Extract an Embedded File from a PNG | Open PNG panel |
| 8 | `help-ghostpay-create` | How to Create a GhostPay Invoice Envelope | GhostPay Create panel |
| 9 | `help-ghostpay-open` | How to Open and Verify a GhostPay Envelope | GhostPay Open panel |
| 10 | `help-verify` | How to Verify Envelope Integrity & Structure | Verify view |
| 11 | `help-passwords` | Password Security & Argon2id Presets | Password input & preset picker |
| 12 | `help-recipient-keys` | Recipient Public Keys (`gepub1` / `gesec1`) | Recipient key panel |
| 13 | `help-fingerprints` | Key Fingerprints & Out-of-Band Identity Verification | Fingerprint card & Verify view |
| 14 | `help-size-capacity` | File-Size and PNG Carrier Capacity Limits | Capacity meter |
| 15 | `help-formats` | Compatible File & Carrier Formats | File dropzones |
| 16 | `help-recompression` | Why Image Recompression Destroys Embedded Data | PNG export warning banner |
| 17 | `help-metadata` | Sharing Files Without Exposing Unnecessary Metadata | Metadata inspector & Padding toggle |
| 18 | `help-tor` | Using GhostEnvelope with Tor Browser (Standard, Safer, Safest) | About / Security & offline banner |
| 19 | `help-offline` | Offline Operation & Verifying the Offline Release | About / Security offline card |
| 20 | `help-session-clear` | Session Clearing, Memory Limits & Local Privacy | Clear Session button |
| 21 | `help-recovery` | Recovery Limitations (Lost Passwords / Keys) | `.gekey` backup & Create summary |
| 22 | `help-errors` | Common Error Codes and What They Mean | Error notice help link |
| 23 | `help-troubleshooting` | Troubleshooting Failed Extraction or Decryption | Open error panel |
| 24 | `help-browsers` | Browser Compatibility & Worker Requirements | About / Security |
| 25 | `help-limitations` | Explicit Security & Anonymity Limitations | Footer & About / Security |
| 26 | `help-faq` | Frequently Asked Questions | Help top bar |

Every Help page MUST open with a prominent explicit disclosure: **GhostEnvelope does not guarantee anonymity, undetectability, or protection against a compromised browser, malicious extension, compromised operating system, or maliciously served website.**
