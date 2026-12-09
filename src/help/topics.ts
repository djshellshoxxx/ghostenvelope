/**
 * Complete 26-topic offline Help knowledge base for GhostEnvelope (PR-030 &
 * docs/PRODUCT_SPEC.md §5).
 *
 * Security invariants:
 * - Zero external http(s):// URLs or remote media.
 * - Zero DOM globals, zero HTML strings, zero storage/network references.
 * - Preserves all 26 exact anchor IDs in frozen specification order.
 */

import type { HelpDemoId } from "./demos.js";
import type { HelpDiagramId } from "./diagrams.js";

export type HelpTopicId =
  | "help-what-is"
  | "help-encryption"
  | "help-steganography"
  | "help-encrypt-file"
  | "help-decrypt-envelope"
  | "help-hide-in-image"
  | "help-extract-image"
  | "help-ghostpay-create"
  | "help-ghostpay-open"
  | "help-verify"
  | "help-passwords"
  | "help-recipient-keys"
  | "help-fingerprints"
  | "help-size-capacity"
  | "help-formats"
  | "help-recompression"
  | "help-metadata"
  | "help-tor"
  | "help-offline"
  | "help-session-clear"
  | "help-recovery"
  | "help-errors"
  | "help-troubleshooting"
  | "help-browsers"
  | "help-limitations"
  | "help-faq";

export type HelpCategory =
  | "basics"
  | "workflows"
  | "ghostpay"
  | "keys-security"
  | "carriers-privacy"
  | "tor-offline"
  | "reference";

export interface HelpTopic {
  readonly id: HelpTopicId;
  readonly number: number;
  readonly category: HelpCategory;
  readonly title: string;
  readonly summary: string;
  readonly uiContext: string;
  readonly paragraphs: readonly string[];
  readonly steps: readonly string[];
  readonly takeaways: readonly string[];
  readonly diagramId?: HelpDiagramId;
  readonly demoId?: HelpDemoId;
  readonly relatedIds?: readonly HelpTopicId[];
}

/**
 * Mandatory top-level security and anonymity limitation disclosure required by
 * docs/PRODUCT_SPEC.md §5 (line 160).
 */
export const HELP_LIMITATIONS_STATEMENT =
  "GhostEnvelope does not guarantee anonymity, undetectability, or protection against a compromised browser, malicious extension, compromised operating system, or maliciously served website.";

export const HELP_TOPICS: readonly HelpTopic[] = Object.freeze([
  Object.freeze({
    id: "help-what-is",
    number: 1,
    category: "basics",
    title: "What GhostEnvelope Does",
    summary:
      "A 100% client-side tool for authenticated file encryption (.genv), lossless PNG concealment (GES1), and data-only GhostPay artifact inspection.",
    uiContext: "Header / Create intro",
    paragraphs: Object.freeze([
      "GhostEnvelope lets you encrypt any file, text note, multi-file bundle, or GhostPay payment artifact directly inside your browser without uploading anything to a server.",
      "You can save the encrypted output either as a portable .genv container file or concealed inside a lossless PNG image carrier. Every cryptographic operation, PNG codec step, and GhostPay signature check runs strictly on your own device.",
      "GhostEnvelope deliberately separates three ideas so you always know what is protected: encryption provides confidentiality and tamper detection, PNG steganography adds casual visual concealment only, and network anonymity is outside the scope of a local file tool.",
    ]),
    steps: Object.freeze([
      "Open Create to protect a file, text note, or multi-file archive using a password, one or more recipient public keys, or both.",
      "Open the Open view to unlock a .genv container or extract and decrypt a concealed PNG carrier.",
      "Open Verify to inspect envelope structure, check carrier capacity, or verify integrity without exporting decrypted plaintext.",
      "Open GhostPay to validate, seal, open, and byte-exact export GhostPay payment request files or signed receipts.",
    ]),
    takeaways: Object.freeze([
      "Zero accounts, zero backends, zero cloud uploads, and zero telemetry.",
      "Works completely offline once loaded or from the verified offline archive.",
      "Always clears in-memory secrets when you click Clear Session or close the tab.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encryption", "help-steganography", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-encryption",
    number: 2,
    category: "basics",
    title: "What Encryption Protects",
    summary:
      "Authenticated encryption protects confidentiality and detects any single-bit modification before any plaintext is released.",
    uiContext: "Create protection section",
    paragraphs: Object.freeze([
      "When you seal an envelope, GhostEnvelope generates a fresh random 256-bit File Key and encrypts your payload in 64 KiB authenticated chunks using XChaCha20-Poly1305 (default) or AES-256-GCM (optional).",
      "The envelope binds its header, recipient slots, chunk sequence numbers, final-chunk marker, and CMT-4 key commitment together cryptographically. That means anyone without the correct password or recipient private key cannot read your file, and any modification, truncation, or chunk reordering causes decryption to fail cleanly.",
      "Your original filename, MIME type, payload kind, and optional random size-bucket padding live inside the encrypted stream so they are not exposed in the outer header.",
    ]),
    steps: Object.freeze([
      "Choose a strong unique password (at least 8 characters, ideally a generated multi-word passphrase) or add verified recipient public keys.",
      "Keep XChaCha20-Poly1305 selected unless you specifically need AES-256-GCM.",
      "Leave optional size-bucket padding enabled for small files and notes to obscure exact byte length.",
      "Wait for the local worker to finish sealing and confirm your download.",
    ]),
    takeaways: Object.freeze([
      "Encryption security depends on strong password entropy or keeping recipient private keys secret.",
      "Zero plaintext bytes are released until the key commitment and every chunk through EOF verify.",
      "Wrong password, wrong private key, and tampered ciphertext all produce the same uniform authentication failure.",
    ]),
    diagramId: "encryption-flow",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-passwords", "help-recipient-keys", "help-verify"]),
  }),

  Object.freeze({
    id: "help-steganography",
    number: 3,
    category: "basics",
    title: "What Steganography Does and Does Not Protect",
    summary:
      "PNG least-significant-bit embedding hides ciphertext from casual visual inspection only; it is never undetectable or resistant to recompression.",
    uiContext: "Create PNG mode toggle",
    paragraphs: Object.freeze([
      "In Concealed PNG mode, GhostEnvelope ALWAYS encrypts your payload into a full .genv envelope first, strips all ancillary PNG metadata chunks, and embeds the ciphertext bits into the least-significant RGB bits of fully opaque pixels (alpha = 255).",
      "Because the embedded bytes are already strongly encrypted, visual steganography only hides the obvious appearance of a .genv file from casual observation. There is no plaintext steganography mode in GhostEnvelope.",
      "LSB steganography is NOT invisible to statistical or forensic steganalysis, and any image recompression, resizing, screenshot, or conversion to JPEG/WebP will immediately destroy the hidden envelope.",
    ]),
    steps: Object.freeze([
      "Use Standard .genv mode whenever you do not specifically need a PNG carrier.",
      "When choosing PNG mode, start from a clean lossless PNG with enough fully opaque pixels for your encrypted envelope.",
      "Prefer 1-bit LSB (default) for lower visual change; use 2-bit LSB only when you need extra capacity and accept slightly more pixel noise.",
      "Send the output PNG strictly as an unmodified file or document attachment so platforms do not re-encode it.",
    ]),
    takeaways: Object.freeze([
      "Encrypt-before-embed is enforced everywhere; encryption provides the real confidentiality.",
      "Never treat LSB steganography as guaranteed undetectability against forensic analysis.",
      "Always share carrier PNGs without recompression or resizing.",
    ]),
    diagramId: "stego-layers",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-recompression", "help-size-capacity"]),
  }),

  Object.freeze({
    id: "help-encrypt-file",
    number: 4,
    category: "workflows",
    title: "How to Encrypt Any File (.genv)",
    summary:
      "Step-by-step guide to encrypting single files, text notes, or multi-file archives into a portable .genv envelope.",
    uiContext: "Create Standard mode",
    paragraphs: Object.freeze([
      "Standard .genv mode supports arbitrary binary files (PDFs, documents, archives, photos, audio, video, spreadsheets), encrypted notes, and multi-file bundles up to 64 MiB default (128 MiB hard ceiling).",
      "Multiple selected files are packed locally into an authenticated GEAR v1 inner archive before encryption so their names and exact bytes are preserved without relying on external ZIP tools.",
    ]),
    steps: Object.freeze([
      "Go to the Create view and select Standard Encrypted Envelope (.genv).",
      "Drop or choose one or more files, or switch to Encrypted Note and type your note.",
      "Add a Password (Argon2id) and/or 1 to 15 recipient public keys (gepub1...), up to 16 total slots.",
      "Optional: open Advanced settings to pick an Argon2id preset, switch AEAD suite, or toggle size-bucket padding.",
      "Click Seal Envelope and wait for the local worker progress bar to finish (you can click Cancel at any time).",
      "Review the structural summary and click Download to save the neutral envelope.genv file.",
    ]),
    takeaways: Object.freeze([
      "Original file bytes round-trip bit-for-bit with zero alteration.",
      "Downloaded containers use neutral default filenames (envelope.genv) to avoid leaking the original filename.",
      "Share the password or unlock instructions through a separate secure channel.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-decrypt-envelope", "help-passwords", "help-metadata"]),
  }),

  Object.freeze({
    id: "help-decrypt-envelope",
    number: 5,
    category: "workflows",
    title: "How to Decrypt an Encrypted Envelope",
    summary:
      "How to open a .genv file, authenticate every chunk locally, inspect the safe preview, and save the decrypted file.",
    uiContext: "Open intro",
    paragraphs: Object.freeze([
      "The Open view inspects your dropped file's magic bytes first to confirm whether it is a GENV v1 container or a PNG carrier. Pre-decryption inspection displays only non-sensitive structural facts such as version, AEAD suite, chunk count, and slot counts.",
      "After you supply the password or your memory-only recipient private key (gesec1...), a dedicated local Web Worker authenticates the key commitment and every encrypted chunk through the final EOF frame before returning any decrypted bytes.",
      "Decrypted notes appear as escaped plain text, and binary files display safe metadata and a hex summary—active HTML or SVG payloads are never executed inside the app.",
    ]),
    steps: Object.freeze([
      "Go to the Open view and select or drop your .genv file.",
      "Check the pre-decryption summary to see whether the envelope expects a password, a recipient private key, or either.",
      "Enter the password or paste/restore your gesec1... private key (or unlock a .gekey backup).",
      "Click Open & Decrypt and wait for full authentication to complete.",
      "Inspect the safe preview and click Download to save the file with a sanitized basename.",
      "Click Clear Session when finished to wipe keys and decrypted buffers from memory.",
    ]),
    takeaways: Object.freeze([
      "If authentication fails, zero bytes are released or offered for download.",
      "Filenames inside envelopes are sanitized before download to block path traversal and BiDi spoofing.",
      "If the decrypted payload is a GhostPay artifact, GhostEnvelope automatically runs local GhostPay validation.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encrypt-file", "help-troubleshooting", "help-session-clear"]),
  }),

  Object.freeze({
    id: "help-hide-in-image",
    number: 6,
    category: "workflows",
    title: "How to Hide an Encrypted File Inside a PNG Image",
    summary:
      "How to encrypt a payload and conceal the resulting .genv bytes inside a metadata-stripped lossless PNG carrier.",
    uiContext: "Create PNG carrier panel",
    paragraphs: Object.freeze([
      "Concealed PNG mode first checks your selected carrier PNG in a bounded pure-JavaScript decoder (without using Canvas pixel readback) and calculates exact opaque-pixel capacity.",
      "After encrypting your payload into .genv bytes, GhostEnvelope embeds the GES1 header and envelope into opaque RGB channels, strips all ancillary PNG chunks so only IHDR, IDAT, and IEND remain, and performs a mandatory local round-trip re-decode and byte-for-byte comparison before allowing export.",
    ]),
    steps: Object.freeze([
      "Go to Create and switch output mode to Concealed in PNG Image.",
      "Select the file, note, or GhostPay artifact you want to protect.",
      "Drop a lossless PNG carrier image and check the live Capacity Meter to confirm the encrypted envelope fits.",
      "Choose 1-bit LSB (default) or 2-bit LSB, and choose Standard placement or Keyed placement (with a shared placement key).",
      "Add your encryption password and/or recipient public keys, then click Seal & Embed.",
      "Confirm the Verified Round-Trip badge and PSNR summary, review the recompression warning, and download carrier.png.",
    ]),
    takeaways: Object.freeze([
      "If the payload does not fit, GhostEnvelope rejects with CAPACITY_EXCEEDED rather than truncating.",
      "Every output PNG is automatically verified by decoding and extracting before download is enabled.",
      "Remember to share the placement key separately if you selected Keyed placement.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-extract-image", "help-size-capacity", "help-recompression"]),
  }),

  Object.freeze({
    id: "help-extract-image",
    number: 7,
    category: "workflows",
    title: "How to Extract an Embedded File from a PNG",
    summary:
      "How to extract concealed GES1 bytes from a carrier PNG and decrypt the embedded .genv envelope locally.",
    uiContext: "Open PNG panel",
    paragraphs: Object.freeze([
      "When you drop a PNG file into the Open view, GhostEnvelope parses it in a dedicated worker using the pure-JavaScript PNG decoder and checks for a valid GES1 steganography header.",
      "If the carrier was created with Keyed placement, you must select Keyed placement and enter the matching placement key so the worker can reconstruct the exact pixel permutation before extracting the encrypted envelope.",
    ]),
    steps: Object.freeze([
      "Go to the Open view and drop the carrier PNG file.",
      "If the PNG uses Standard placement, GhostEnvelope detects the GES1 header automatically; if it uses Keyed placement, toggle Keyed placement and enter the placement key.",
      "Enter the envelope password or your recipient private key (gesec1...).",
      "Click Extract & Decrypt to extract the .genv bytes and authenticate all chunks.",
      "Review the safe preview and confirm download of the recovered payload.",
    ]),
    takeaways: Object.freeze([
      "JPEG or WebP files cannot contain a surviving GES1 payload and are rejected with actionable guidance.",
      "A wrong placement key looks indistinguishable from a carrier without a valid GES1 header.",
      "Extracted bytes still undergo full GENV v1 AEAD authentication before release.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-recompression", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-ghostpay-create",
    number: 8,
    category: "ghostpay",
    title: "How to Create a GhostPay Invoice Envelope",
    summary:
      "How to validate a GhostPay payment request or signed receipt and protect it unmodified inside a .genv file or PNG carrier.",
    uiContext: "GhostPay Create panel",
    paragraphs: Object.freeze([
      "GhostEnvelope's GhostPay Create panel accepts an exported ghostpay-request.gpr.json file (up to 24 KiB), a raw #gpi=v1. payment fragment, or a GhostPay SignedReceipt v1 JSON file (up to 64 KiB).",
      "Before encrypting, GhostEnvelope validates the strict canonical JSON, closed field schema, S3-12 text hygiene rules, chain and Circle testnet token allowlist, and local low-s secp256k1 signature. Raw #gpi=v1. fragments are wrapped unmodified into ghostpay-request.gpr.json format.",
      "The exact original canonical bytes are encrypted without normalizing, re-signing, or editing any payment field.",
    ]),
    steps: Object.freeze([
      "Export ghostpay-request.gpr.json (or copy a #gpi=v1. fragment or SignedReceipt JSON) from GhostPay.",
      "In GhostEnvelope, open GhostPay -> Create and import the file or paste the fragment.",
      "Inspect the local validation summary: chain, token, amount, stealth recipient, expiry, and signature status.",
      "Choose Standard .genv or Concealed PNG output and configure your encryption password or recipient public key.",
      "Seal the envelope and download the resulting protected file to share with your counterparty.",
    ]),
    takeaways: Object.freeze([
      "GhostEnvelope is strictly verify-only and data-only: it never signs invoices or accesses GhostPay keys.",
      "Artifacts with invalid schemas, oversized inputs, or forbidden BiDi/control characters are rejected fail-closed.",
      "Passphrase-locked A256GCM-PW fragments can be sealed without unlocking their GhostPay passphrase.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-ghostpay-open", "help-fingerprints", "help-formats"]),
  }),

  Object.freeze({
    id: "help-ghostpay-open",
    number: 9,
    category: "ghostpay",
    title: "How to Open and Verify a GhostPay Envelope",
    summary:
      "How to unlock a GhostPay envelope, interpret the 4-state trust badge, optionally check a pinned signer, and export unmodified bytes to GhostPay.",
    uiContext: "GhostPay Open panel",
    paragraphs: Object.freeze([
      "When you open a GhostPay envelope (or inspect an extracted GhostPay file directly), GhostEnvelope verifies the closed schema and secp256k1 low-s ECDSA signature locally and classifies trust into one of four explicit states:",
      "1) Invalid Signature (RED): signature failed — do NOT trust or pay. 2) Valid Self-Signature Unpinned (AMBER): data matches its embedded key, but seller identity is NOT verified. 3) Signature Matches Your Pinned Signer Key (GREEN): signature is valid AND matches the 66-hex compressed public key you obtained out of band. 4) GhostPay Passphrase Locked (NEUTRAL/AMBER): A256GCM-PW header is unauthenticated until you enter the separate GhostPay passphrase.",
      "Successful GhostEnvelope decryption does NOT prove seller identity or authorize a payment. Export the unmodified file and complete verification inside GhostPay.",
    ]),
    steps: Object.freeze([
      "Open GhostPay -> Open (or drop the .genv / PNG directly in the Open view) and decrypt the envelope.",
      "Read the trust status badge carefully; never treat an amber unpinned self-signature as seller verification.",
      "Optional: paste the seller's out-of-band 66-hex compressed secp256k1 public key into Pinned Signer to verify identity match.",
      "If the payment request is A256GCM-PW locked and you want a local preview, enter the GhostPay passphrase (derived inside an isolated worker).",
      "Confirm chain, token recognition (watch for Unrecognized Chain/Token warnings), amount, stealth address, and expiry.",
      "Click Export Unmodified File to save the byte-exact ghostpay-request.gpr.json or ghostpay-receipt.json for GhostPay.",
    ]),
    takeaways: Object.freeze([
      "GhostEnvelope never connects to wallets, never makes RPC calls, and never submits transactions.",
      "Exported files are bit-for-bit identical to the original imported GhostPay bytes.",
      "Unrecognized chains or ERC-20 contracts are clearly flagged with raw addresses and never auto-formatted with guessed decimals.",
    ]),
    diagramId: "ghostpay-boundary",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-ghostpay-create", "help-fingerprints", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-verify",
    number: 10,
    category: "workflows",
    title: "How to Verify Envelope Integrity & Structure",
    summary:
      "Inspect .genv headers, PNG carrier metadata, and run full authenticated verification without exporting plaintext.",
    uiContext: "Verify view",
    paragraphs: Object.freeze([
      "The Verify view lets you inspect any .genv container or PNG carrier before risking decryption or sharing. Structural inspection checks magic bytes, version, AEAD suite, chunk count, padding flag, recipient slot counts, and PNG ancillary chunks without running expensive KDFs.",
      "You can also run an optional full cryptographic verification by providing the password or private key: GhostEnvelope checks the key commitment and every single chunk through isFinal = 1 + EOF, reporting PASS or FAIL without writing or displaying plaintext.",
    ]),
    steps: Object.freeze([
      "Open the Verify view and drop a .genv file or PNG image.",
      "Review the structural table (version, AEAD, chunks, slots, or PNG dimensions, opaque pixels, capacity, and ancillary chunks).",
      "Optional: supply the password or recipient private key and click Verify Full Integrity to authenticate every chunk locally.",
      "Use the interactive tamper demo below to see why even a 1-bit change invalidates integrity.",
    ]),
    takeaways: Object.freeze([
      "PNG metadata inspection never inflates compressed zTXt chunks, protecting against decompression bombs.",
      "Full verification proves the entire file is intact without exposing decrypted contents on screen.",
      "Try the local bit-flip simulator below to test tamper detection behavior.",
    ]),
    demoId: "tamper-demo",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encryption", "help-metadata", "help-errors"]),
  }),

  Object.freeze({
    id: "help-passwords",
    number: 11,
    category: "keys-security",
    title: "Password Security & Argon2id Presets",
    summary:
      "How GhostEnvelope derives encryption keys with RFC 9106 Argon2id and how to choose a strong password and preset.",
    uiContext: "Password input & preset picker",
    paragraphs: Object.freeze([
      "Password-protected envelopes derive their wrapping key using RFC 9106 Argon2id with a fresh 16-byte random salt per envelope. Passwords are encoded as exact UTF-8 bytes without trimming or Unicode normalization, and creation enforces a minimum of 8 Unicode code points.",
      "Three bounded presets balance security and browser responsiveness: Mobile / Tor Safer (19 MiB, 2 iterations), Standard (32 MiB, 2 iterations — default), and High (64 MiB, 3 iterations). All incoming envelope headers are strictly bounds-checked (19–128 MiB, 2–6 iterations, p = 1, m * t <= 393,216) before allocating memory to block denial-of-service headers.",
    ]),
    steps: Object.freeze([
      "Use the built-in CSPRNG passphrase generator (6+ random words or high-entropy random characters) instead of reusing memorized passwords.",
      "Choose Standard for everyday desktop/mobile use, Mobile / Tor Safer for slower no-JIT Tor Browser Safer sessions, or High for long-term archival on desktop.",
      "Never put the password inside the same email or chat message as the envelope file; share it over an independent channel.",
    ]),
    takeaways: Object.freeze([
      "A weak password can still be guessed offline if an attacker obtains the .genv or carrier PNG.",
      "Argon2id runs inside a dedicated Web Worker with progress reporting and instant Cancel support.",
      "GhostEnvelope never saves, logs, or transmits your password.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-recovery", "help-tor", "help-recipient-keys"]),
  }),

  Object.freeze({
    id: "help-recipient-keys",
    number: 12,
    category: "keys-security",
    title: "Recipient Public Keys (gepub1 / gesec1)",
    summary:
      "Send envelopes to 1–16 recipients using RFC 9180 HPKE X25519 without sharing a common password, with optional encrypted .gekey backups.",
    uiContext: "Recipient key panel",
    paragraphs: Object.freeze([
      "Recipient key mode uses RFC 9180 HPKE Base (X25519, HKDF-SHA256, ChaCha20Poly1305) to wrap the File Key separately for each recipient. Public keys use Bech32m encoding starting with gepub1..., and private keys start with gesec1....",
      "Envelope headers store NO recipient key identifiers or public keys on the wire: each recipient slot contains only an ephemeral X25519 key and wrapped File Key, and unlocking performs a constant-count scan across slots.",
      "Private keys remain strictly in memory by default and disappear on Clear Session or tab close. If you explicitly opt in to save a key pair, export an Argon2id-encrypted .gekey (GEKB v1) backup file.",
    ]),
    steps: Object.freeze([
      "Generate a fresh X25519 key pair in GhostEnvelope and share ONLY your gepub1... public key and its fingerprint.",
      "Keep your gesec1... private key secret; optionally export a password-protected .gekey backup if you need to reuse it later.",
      "When creating an envelope, paste up to 16 recipient gepub1... keys (or 1 password slot + up to 15 recipient keys).",
      "Always verify each recipient's key fingerprint out of band before trusting their public key.",
    ]),
    takeaways: Object.freeze([
      "Never share your gesec1... private key; private keys are never auto-rendered as QR codes.",
      "Small-order and non-canonical X25519 keys are rejected automatically.",
      "Up to 16 total slots (at most 1 password slot) can unlock the same envelope.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-fingerprints", "help-recovery", "help-session-clear"]),
  }),

  Object.freeze({
    id: "help-fingerprints",
    number: 13,
    category: "keys-security",
    title: "Key Fingerprints & Out-of-Band Identity Verification",
    summary:
      "Why verifying a recipient's 128-bit key fingerprint or a GhostPay seller's 66-hex signer key over a separate channel stops impersonation.",
    uiContext: "Fingerprint card & Verify view",
    paragraphs: Object.freeze([
      "Public-key encryption and digital signatures only prove mathematical consistency with a key—they cannot tell you who owns that key unless you verify it out of band. If an attacker swaps a gepub1... key or GhostPay signer key in transit, the math still succeeds for the attacker's key.",
      "GhostEnvelope displays every gepub1... key with a 128-bit SHA-256 fingerprint formatted as eight 4-character hex groups (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX). For GhostPay artifacts, you can pin the seller's 66-hex compressed secp256k1 public key.",
    ]),
    steps: Object.freeze([
      "Ask the recipient or seller to read or send their fingerprint over a second independent channel (voice call, in person, or a previously authenticated messenger).",
      "Compare every single character—do not check only the first or last group.",
      "For GhostPay Open, paste the verified 66-hex signer key into Pinned Signer and confirm the GREEN match badge.",
      "Use the interactive comparator below to see how a single-character change is flagged immediately.",
    ]),
    takeaways: Object.freeze([
      "Even one differing character means a completely different key.",
      "In GhostPay, an unpinned valid self-signature proves integrity only, never seller identity.",
      "Fingerprint comparisons run 100% locally with zero network lookups.",
    ]),
    demoId: "fingerprint-demo",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-recipient-keys", "help-ghostpay-open", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-size-capacity",
    number: 14,
    category: "carriers-privacy",
    title: "File-Size and PNG Carrier Capacity Limits",
    summary:
      "Exact payload ceilings for .genv files, notes, GhostPay artifacts, and the GES1 opaque-pixel capacity formula for PNG carriers.",
    uiContext: "Capacity meter",
    paragraphs: Object.freeze([
      "Standard .genv files and multi-file archives support up to 64 MiB default (128 MiB hard ceiling). Encrypted notes support up to 1 MiB default (4 MiB hard ceiling). GhostPay payment requests cap at 24 KiB (24,576 bytes) and SignedReceipts cap at 64 KiB (65,536 bytes).",
      "For PNG carriers, GhostEnvelope allows PNG inputs up to 48 MiB, 8192×8192 pixels, and 16,000,000 total pixels. Only fully opaque pixels (alpha = 255) are eligible to carry data; 32 opaque pixels are reserved for the 12-byte GES1 structural header.",
      "The exact maximum embedded envelope size is floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8) bytes—roughly 0.375 bytes per opaque pixel at 1-bit LSB (up to ~6.0 MiB for a 16 Mpx image) or 0.75 bytes per opaque pixel at 2-bit LSB (up to ~12.0 MiB).",
    ]),
    steps: Object.freeze([
      "Remember that PNG capacity must hold the full encrypted .genv envelope (payload + header + AEAD tags + optional padding).",
      "If your carrier has transparent regions, only the fully opaque pixels count toward capacity.",
      "Use the interactive calculator below to estimate capacity before choosing a carrier PNG.",
      "If a file is too large for a PNG carrier, switch to Standard .genv mode instead of compressing away quality.",
    ]),
    takeaways: Object.freeze([
      "Exact GES1 formula: floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8).",
      "GhostEnvelope never truncates a payload to fit a carrier; insufficient carriers fail with CAPACITY_EXCEEDED.",
      "Large payloads (> 5–10 MiB) are usually faster and safer in Standard .genv mode.",
    ]),
    demoId: "capacity-calc",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-formats", "help-errors"]),
  }),

  Object.freeze({
    id: "help-formats",
    number: 15,
    category: "carriers-privacy",
    title: "Compatible File & Carrier Formats",
    summary:
      "Which payload file types can be encrypted, which PNG variants work as carriers, and which formats are intentionally unsupported.",
    uiContext: "File dropzones",
    paragraphs: Object.freeze([
      "Any arbitrary binary file format can be encrypted as a payload inside GhostEnvelope: PDFs, office documents, archives, images, audio, video, source code, JSON, or GhostPay artifacts. Byte-for-byte recovery is guaranteed regardless of file type.",
      "For Concealed PNG carriers, GhostEnvelope's pure-JavaScript PNG decoder supports all 15 valid PNG color-type and bit-depth combinations (grayscale, RGB, palette PLTE, grayscale+alpha, RGBA, tRNS transparency, and Adam7 interlacing) and writes clean metadata-stripped 8-bit lossless RGB/RGBA PNGs.",
      "Lossy formats such as JPEG and WebP are NOT supported as steganography carriers because lossy compression destroys LSB data. Audio/video carriers (WAV/FLAC/MP4) are not part of v1.",
    ]),
    steps: Object.freeze([
      "Select any file format as the secret payload you want to protect.",
      "Select only a true lossless .png file (starting with the 8-byte PNG signature) as an image carrier.",
      "For GhostPay Create, provide ghostpay-request.gpr.json, a #gpi=v1. fragment, or a SignedReceipt v1 JSON file.",
      "For private key backup restore, provide a 103-byte .gekey (GEKB v1) file.",
    ]),
    takeaways: Object.freeze([
      "Payload input: any file type. Carrier input: lossless PNG only.",
      "Dropping a JPEG, WebP, or .gekey file in the wrong slot shows clear format-specific guidance.",
      "All 15 standard PNG color/depth modes decode safely without Canvas APIs.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-size-capacity", "help-recompression", "help-errors"]),
  }),

  Object.freeze({
    id: "help-recompression",
    number: 16,
    category: "carriers-privacy",
    title: "Why Image Recompression Destroys Embedded Data",
    summary:
      "Why messaging apps, social networks, screenshots, and JPEG/WebP converters ruin concealed PNG carriers—and how to share them safely.",
    uiContext: "PNG export warning banner",
    paragraphs: Object.freeze([
      "GhostEnvelope embeds encrypted bytes into the least-significant bits of exact RGB pixel values inside a lossless PNG. Those lowest bits are mathematically fragile by design: changing even a few pixels alters the GES1 header or ciphertext chunks.",
      "Social media platforms, SMS/MMS, and most chat apps automatically re-encode uploaded 'photos' into JPEG or WebP, resize dimensions, or apply color-profile conversions. Screenshots also re-sample pixels through your display compositor.",
      "When that happens, the image still looks fine to your eyes, but every embedded bit is scrambled beyond recovery.",
    ]),
    steps: Object.freeze([
      "In chat apps (Signal, Telegram, WhatsApp, Element), attach the PNG using 'Send as File' or 'Document' rather than 'Photo / Gallery'.",
      "Verify the exact byte size or SHA-256 hash before and after transfer if you suspect a platform modifies images.",
      "Never take a screenshot of a carrier PNG or save it through an online image converter.",
      "If your delivery channel always recompresses images, use a Standard .genv file (or place the PNG inside a standard archive) instead.",
    ]),
    takeaways: Object.freeze([
      "Any lossy re-encoding, resizing, or screenshot permanently destroys embedded data.",
      "GhostEnvelope cannot recover data from a recompressed carrier—only the original unmodified PNG works.",
      "Always test or send carrier PNGs as raw files/documents.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-steganography", "help-extract-image", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-metadata",
    number: 17,
    category: "carriers-privacy",
    title: "Sharing Files Without Exposing Unnecessary Metadata",
    summary:
      "How GhostEnvelope hides inner filenames, strips PNG EXIF/text chunks, applies optional size-bucket padding, and leaves network metadata to your transport.",
    uiContext: "Metadata inspector & Padding toggle",
    paragraphs: Object.freeze([
      "GhostEnvelope reduces accidental file metadata leakage in three local ways: (1) original filenames and MIME types are encrypted inside the GENV inner header while downloads default to neutral names like envelope.genv or carrier.png; (2) optional CSPRNG size-bucket padding rounds smaller payloads up to standard bucket sizes (256 B up to 1 MiB) so exact plaintext length is obscured; and (3) PNG steganography strips all ancillary chunks (EXIF, tEXt, iTXt, zTXt, tIME, pHYs, iCCP), emitting only IHDR, IDAT, and IEND.",
      "Remember that GhostEnvelope does not strip metadata inside the secret file you encrypt (for example, EXIF data inside a secret PDF or photo you place inside the envelope) and does not hide transport metadata such as who emailed whom or when.",
    ]),
    steps: Object.freeze([
      "Keep Size-Bucket Padding enabled for notes and small files (<= 1 MiB) in Standard mode.",
      "Keep the neutral exported filename (envelope.genv or carrier.png) instead of renaming it to reveal the contents.",
      "Inspect any PNG in the Verify view to see what ancillary metadata chunks existed before stripping.",
      "Scrub sensitive internal metadata (document author fields or camera EXIF) from your source files before encrypting if needed.",
    ]),
    takeaways: Object.freeze([
      "Output carrier PNGs contain strictly IHDR, IDAT, and IEND chunks—zero EXIF or text chunks.",
      "Inner filenames are encrypted in GENV and sanitized on extraction.",
      "Local file encryption never hides network, email, or filesystem timestamps.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-verify", "help-encryption", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-tor",
    number: 18,
    category: "tor-offline",
    title: "Using GhostEnvelope with Tor Browser (Standard, Safer, Safest)",
    summary:
      "How GhostEnvelope runs cleanly in Tor Browser Standard and Safer without WebAssembly or Canvas readback, and what to expect under Tor Safest.",
    uiContext: "About / Security & offline banner",
    paragraphs: Object.freeze([
      "GhostEnvelope is engineered specifically to work cleanly in Tor Browser at both Standard and Safer security levels. It uses zero WebAssembly (which Tor Safer disables), zero Canvas pixel readback (which Tor spoofs or prompts to block), zero remote fonts or scripts, and zero persistent browser storage.",
      "Because Tor Browser Safer disables JavaScript JIT compilation, Argon2id key derivation and large PNG operations run slower than on standard browsers. GhostEnvelope automatically scales worker timeouts (60–180 seconds for Argon2id) and provides the Mobile / Tor Safer Argon2id preset (19 MiB, 2 iterations) plus instant Cancel.",
      "Under Tor Browser Safest, JavaScript is completely disabled, so client-side cryptography cannot run in the browser; GhostEnvelope displays a clear static notice explaining your options without urging you to weaken global Tor settings.",
    ]),
    steps: Object.freeze([
      "In Tor Browser Standard or Safer, open GhostEnvelope normally (or serve the SHA-256-verified offline archive over 127.0.0.1).",
      "For faster unlocking on Tor Browser Safer, choose the Mobile / Tor Safer Argon2id preset when creating envelopes.",
      "Wait patiently while Argon2id or large PNG encoding completes in the local worker, or click Cancel to stop immediately.",
      "If using Tor Browser Safest, keep Safest enabled for general browsing and use a verified offline local session or dedicated Safer profile only when needed.",
    ]),
    takeaways: Object.freeze([
      "Zero WebAssembly, zero Canvas pixel readback, and zero third-party requests.",
      "Tor Browser hides network IP/routing, while GhostEnvelope protects file confidentiality—neither replaces the other.",
      "Remember that even over Tor, a compromised device or maliciously served page remains out of scope.",
    ]),
    diagramId: "tor-offline-trust",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-offline", "help-passwords", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-offline",
    number: 19,
    category: "tor-offline",
    title: "Offline Operation & Verifying the Offline Release",
    summary:
      "How to verify SHA-256 checksums and run the standalone GhostEnvelope offline archive locally with zero network connectivity.",
    uiContext: "About / Security offline card",
    paragraphs: Object.freeze([
      "GhostEnvelope ships as a deterministic downloadable offline archive (.tar.gz and .zip) published alongside SHA256SUMS.txt on github.com/djshellshoxxx/ghostenvelope. Running a verified local copy reduces your ongoing reliance on live static hosting.",
      "Modern browsers restrict ES module scripts and Web Workers when opened directly via raw file:// URLs. To run the offline bundle cleanly, start a loopback-only local HTTP server bound strictly to 127.0.0.1 after verifying the archive checksum.",
    ]),
    steps: Object.freeze([
      "Download the offline release archive and SHA256SUMS.txt from github.com/djshellshoxxx/ghostenvelope.",
      "Verify the archive integrity locally using sha256sum -c SHA256SUMS.txt (Linux) or shasum -a 256 -c SHA256SUMS.txt (macOS).",
      "Extract the archive and verify that OFFLINE_README.txt and THIRD_PARTY_LICENSES.txt are present alongside dist-web/.",
      "Serve dist-web/ locally bound to loopback only: python3 -m http.server 8080 --bind 127.0.0.1 --directory dist-web.",
      "Open 127.0.0.1:8080 in your browser (even with Wi-Fi and Ethernet completely disconnected).",
    ]),
    takeaways: Object.freeze([
      "Once loaded, GhostEnvelope makes zero network requests for any feature including Help and QR codes.",
      "Always bind local static servers to 127.0.0.1 (never 0.0.0.0) so other devices on your LAN cannot reach it.",
      "Verifying SHA256SUMS.txt ensures the offline bundle matches the signed release build.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-tor", "help-browsers", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-session-clear",
    number: 20,
    category: "keys-security",
    title: "Session Clearing, Memory Limits & Local Privacy",
    summary:
      "What Clear Session wipes immediately, what GhostEnvelope never writes to disk, and realistic JavaScript memory-clearing caveats.",
    uiContext: "Clear Session button",
    paragraphs: Object.freeze([
      "GhostEnvelope never writes secrets, keys, files, or navigation state to browser local storage, browser session storage, IndexedDB, cookies, Service Workers, URL hashes, or page titles. All inputs, generated keys, passwords, and decrypted buffers live only in volatile tab memory.",
      "Clicking Clear Session immediately cancels any running worker, revokes all temporary blob preview URLs, best-effort overwrites owned secret Uint8Array buffers with zeros, and resets every view and form field.",
      "Be realistic about browser memory: JavaScript strings are immutable and browser garbage collectors or OS swap files may retain copies temporarily until memory is reclaimed or the browser process exits.",
    ]),
    steps: Object.freeze([
      "Click Clear Session in the top bar as soon as you finish encrypting, decrypting, or inspecting sensitive files.",
      "Close the browser tab (or restart Tor Browser) after handling high-sensitivity secrets to release process memory.",
      "Delete temporary decrypted downloads from your Downloads folder if you no longer need them on disk.",
    ]),
    takeaways: Object.freeze([
      "Zero persistent browser storage is used anywhere in GhostEnvelope.",
      "Secret inputs disable autocomplete and spellcheck to reduce OS/browser leakage.",
      "Best-effort zeroing reduces exposure in RAM, but closing the browser provides stronger process cleanup.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-recipient-keys", "help-limitations", "help-decrypt-envelope"]),
  }),

  Object.freeze({
    id: "help-recovery",
    number: 21,
    category: "keys-security",
    title: "Recovery Limitations (Lost Passwords / Keys)",
    summary:
      "There is no password reset, backdoor, or recovery service—if you lose the password, private key, or placement key, the envelope is permanently unreadable.",
    uiContext: ".gekey backup & Create summary",
    paragraphs: Object.freeze([
      "Because GhostEnvelope has no server, no account system, and no escrow backdoor, nobody—including Circuit Drift Labs—can reset a forgotten password or recover a lost gesec1... private key.",
      "Similarly, if you seal a concealed PNG with Keyed placement and lose the placement key, or if the carrier PNG is recompressed or cropped, the concealed envelope cannot be recovered.",
    ]),
    steps: Object.freeze([
      "Store generated passphrases in an offline or reputable password manager immediately after creation.",
      "If you use X25519 recipient keys repeatedly, export an Argon2id-encrypted .gekey backup and store it safely offline.",
      "Verify you can unlock a newly created envelope in Open or Verify before deleting your only plaintext original.",
    ]),
    takeaways: Object.freeze([
      "Lost password or lost private key = permanent data loss.",
      "Always keep a backup of critical files until you verify decryption succeeds.",
      "Encrypted .gekey backups protect private keys at rest while keeping default sessions memory-only.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-passwords", "help-recipient-keys", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-errors",
    number: 22,
    category: "reference",
    title: "Common Error Codes and What They Mean",
    summary:
      "Plain-language reference for all 11 canonical GhostEnvelope error codes and the exact next action for each.",
    uiContext: "Error notice help link",
    paragraphs: Object.freeze([
      "Every failure in GhostEnvelope returns a structured, static error code without echoing untrusted input or leaking cryptographic details. Understanding the code helps you fix the cause quickly:",
      "UNSUPPORTED_FORMAT: file is not a .genv container, lossless PNG, or recognized GhostPay artifact (for example, a JPEG/WebP or a .gekey dropped in Open). UNSUPPORTED_VERSION: unknown envelope, archive, key backup, or GhostPay schema version.",
      "MALFORMED_CARRIER: PNG is corrupted, fails preflight/CRC checks, or has no valid GES1 steganography header (including wrong keyed placement key or recompressed image). MALFORMED_ENVELOPE / MALFORMED_PAYLOAD: truncated, trailing bytes, or invalid inner header/archive framing.",
      "CAPACITY_EXCEEDED: encrypted .genv envelope does not fit inside the PNG carrier's opaque pixels. AUTHENTICATION_FAILED: wrong password, wrong private key, or tampered header/ciphertext (deliberately uniform across all auth failures).",
      "RESOURCE_LIMIT: file size, pixel count, chunk count, KDF work factor, or worker timeout exceeded safe ceilings (or another worker job is already running). CANCELLED: operation stopped by user or session clear. INVALID_KEY: malformed gepub1/gesec1 Bech32m key, weak X25519 key, or invalid 66-hex GhostPay pinned signer. GHOSTPAY_VALIDATION_FAILED: GhostPay JSON, base64url, S3-12 text hygiene, or closed schema check failed.",
    ]),
    steps: Object.freeze([
      "Match the displayed error code against the list above.",
      "For AUTHENTICATION_FAILED, verify your password (exact case and spaces, no extra trailing newline) or ensure you selected the matching recipient private key.",
      "For CAPACITY_EXCEEDED, choose a larger lossless PNG, switch to 2-bit LSB, or use Standard .genv mode.",
      "For MALFORMED_CARRIER, check whether the PNG was recompressed by a chat app or requires Keyed placement.",
    ]),
    takeaways: Object.freeze([
      "AUTHENTICATION_FAILED is intentionally uniform to prevent oracle leaks.",
      "RESOURCE_LIMIT protects your browser against memory and decompression bombs.",
      "Error messages never include secrets, passwords, or untrusted file text.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-troubleshooting", "help-size-capacity", "help-formats"]),
  }),

  Object.freeze({
    id: "help-troubleshooting",
    number: 23,
    category: "reference",
    title: "Troubleshooting Failed Extraction or Decryption",
    summary:
      "Diagnostic checklist for resolving common decryption, PNG extraction, timeout, and GhostPay verification failures.",
    uiContext: "Open error panel",
    paragraphs: Object.freeze([
      "Most decryption and extraction failures come from one of five causes: an extra space or wrong keyboard layout in a password, a PNG that was silently recompressed in transit, a missing or mismatched Keyed placement key, a truncated download, or a Tor Browser Safer worker timeout on a High Argon2id preset.",
      "Because GhostEnvelope uses exact UTF-8 password encoding (no trimming and no normalization), copy-pasting a password with an invisible leading/trailing space produces AUTHENTICATION_FAILED.",
    ]),
    steps: Object.freeze([
      "Step 1 — Check file type & size: confirm the file still ends in .genv or .png and its exact byte size matches the sender's file (a smaller PNG almost always indicates recompression).",
      "Step 2 — Run Verify first: drop the file into Verify to confirm whether the outer GENV header or PNG GES1 header is structurally intact.",
      "Step 3 — Check placement mode: if the sender used Keyed PNG placement, select Keyed placement and re-enter the exact placement key.",
      "Step 4 — Check credentials: re-type the password carefully (mind Caps Lock and stray whitespace) or confirm your gesec1... fingerprint matches the gepub1... key the sender used.",
      "Step 5 — For GhostPay A256GCM-PW: remember there are TWO separate secrets—the outer GhostEnvelope password/key and the inner GhostPay passphrase.",
    ]),
    takeaways: Object.freeze([
      "If a PNG was converted to JPEG/WebP or compressed by a messenger, ask the sender to resend it as an unmodified file.",
      "Passwords are exact UTF-8; leading or trailing spaces matter.",
      "Use Verify to separate framing/recompression damage from wrong-password errors.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-errors", "help-recompression", "help-verify"]),
  }),

  Object.freeze({
    id: "help-browsers",
    number: 24,
    category: "tor-offline",
    title: "Browser Compatibility & Worker Requirements",
    summary:
      "Supported modern desktop/mobile browsers, module Web Worker requirements, and why raw file:// mode needs a loopback server.",
    uiContext: "About / Security",
    paragraphs: Object.freeze([
      "GhostEnvelope targets modern ES2022 browsers supporting module Web Workers and Web Crypto CSPRNG (crypto.getRandomValues): Chromium/Chrome, Firefox, Safari/WebKit, and Tor Browser (Standard and Safer).",
      "All heavy cryptographic derivation, PNG decoding/encoding, and steganography run inside dedicated same-origin module Web Workers so the interface stays responsive and cancelable. Zero WebAssembly and zero SharedArrayBuffer headers are required.",
      "If you open dist-web/index.html directly over file://, browsers block ES modules and workers for origin-isolation security; serve the folder locally on 127.0.0.1 instead.",
    ]),
    steps: Object.freeze([
      "Use an up-to-date Firefox, Chromium, Safari, or Tor Browser (Standard or Safer).",
      "Avoid browser extensions that inject scripts or alter page memory when handling sensitive files.",
      "For offline archives, serve over 127.0.0.1 rather than double-clicking index.html via file://.",
    ]),
    takeaways: Object.freeze([
      "Works across Chromium, Firefox, Safari/WebKit, and Tor Browser Standard/Safer.",
      "No WebAssembly, no cross-origin isolation headers, and no browser plugins required.",
      "Responsive layout supports mobile viewports (375px+) with keyboard-only accessibility.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-tor", "help-offline", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-limitations",
    number: 25,
    category: "reference",
    title: "Explicit Security & Anonymity Limitations",
    summary:
      "Honest threat-model boundaries: what GhostEnvelope cannot protect against and why operational security still matters.",
    uiContext: "Footer & About / Security",
    paragraphs: Object.freeze([
      HELP_LIMITATIONS_STATEMENT,
      "Specifically: (1) Encryption protects file confidentiality and integrity only up to the strength of your password or private-key secrecy; weak passwords can be brute-forced offline. (2) LSB PNG steganography hides envelopes from casual glances only and can be detected by statistical steganalysis or destroyed by recompression. (3) GhostEnvelope does not anonymize IP addresses, email/chat metadata, or blockchain transactions.",
      "(4) Any browser web app relies on the integrity of the code loaded into the browser and the trustworthiness of the device running it. Malware, keyloggers, malicious browser extensions, screen capture tools, or a compromised hosting server can capture plaintext or secrets before encryption or after decryption.",
      "(5) GhostEnvelope's GhostPay integration is strictly data-only verification. Decryption never proves seller identity and never inspects on-chain settlement state.",
    ]),
    steps: Object.freeze([
      "Use a trusted, updated operating system and a clean browser profile free of untrusted extensions.",
      "Prefer the SHA-256-verified offline archive for sensitive workflows instead of relying solely on live web hosting.",
      "Pair GhostEnvelope with Tor or another appropriate transport if you need network anonymity.",
      "Verify recipient key fingerprints and GhostPay signer keys out of band before trusting them.",
    ]),
    takeaways: Object.freeze([
      "Encryption != anonymity; steganography != undetectability.",
      "A compromised endpoint or malicious browser extension defeats any client-side web app.",
      "No self-destruct, no cloud recovery, and no wallet signing exist in GhostEnvelope.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-what-is", "help-steganography", "help-tor", "help-offline"]),
  }),

  Object.freeze({
    id: "help-faq",
    number: 26,
    category: "reference",
    title: "Frequently Asked Questions",
    summary:
      "Quick answers to the most common questions about privacy, offline use, PNG carriers, passwords, and GhostPay.",
    uiContext: "Help top bar",
    paragraphs: Object.freeze([
      "Q: Does GhostEnvelope ever upload my files, keys, or passwords? A: No. Every byte stays in your local browser memory and workers; strict Content-Security-Policy blocks outbound network connections.",
      "Q: Can someone tell if a PNG contains a GhostEnvelope file? A: Casual viewers will just see a normal PNG image, and ancillary metadata is stripped, but forensic or statistical steganalysis can often detect LSB embedding. Always rely on encryption for secrecy.",
      "Q: Why did my concealed PNG stop working after I sent it over a messenger? A: Most chat apps recompress photos into JPEG/WebP or resize them. Always send carrier PNGs as unmodified files/documents, or use a Standard .genv file.",
      "Q: Does GhostEnvelope connect to my GhostPay wallet or send payments? A: Never. GhostEnvelope is strictly data-only: it validates schemas and signatures locally and exports unmodified files so you can review and act inside GhostPay.",
      "Q: What happens if I forget my password or lose my gesec1... private key? A: The envelope cannot be recovered. There is no backdoor, server, or password reset.",
      "Q: Why does a valid GhostPay signature show an amber warning instead of green? A: A valid self-signature only proves the file was not modified since it was signed by its embedded key. To confirm the seller's identity, paste the seller's out-of-band 66-hex signer key into Pinned Signer.",
    ]),
    steps: Object.freeze([
      "Use the topic search box or jump links in Help to jump straight to detailed walkthroughs.",
      "Click any ? button next to a control in Create, Open, Verify, or GhostPay to jump directly to its matching Help topic without changing the browser URL.",
    ]),
    takeaways: Object.freeze([
      "100% local, zero storage, zero network calls.",
      "Send PNG carriers as raw files, never compressed photos.",
      "Verify fingerprints and GhostPay signers out of band.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-what-is", "help-troubleshooting", "help-limitations"]),
  }),
]);

export const HELP_TOPIC_IDS: readonly HelpTopicId[] = Object.freeze(HELP_TOPICS.map((t) => t.id));

const TOPIC_MAP = new Map<string, HelpTopic>(HELP_TOPICS.map((t) => [t.id, t]));

export function findHelpTopic(id: string): HelpTopic | undefined {
  return TOPIC_MAP.get(id);
}

/**
 * Pure offline case-insensitive search across all 26 Help topics.
 */
export function searchHelpTopics(query: string): readonly HelpTopic[] {
  if (typeof query !== "string") return HELP_TOPICS;
  const normalized = query.trim().toLowerCase();
  if (normalized.length === 0) return HELP_TOPICS;

  const terms = normalized.split(/\s+/).filter((t) => t.length > 0);
  return HELP_TOPICS.filter((topic) => {
    const haystack = [
      topic.id,
      topic.title,
      topic.summary,
      topic.uiContext,
      ...topic.paragraphs,
      ...topic.steps,
      ...topic.takeaways,
    ]
      .join("\n")
      .toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}
