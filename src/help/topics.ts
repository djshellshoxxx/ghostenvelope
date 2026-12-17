/**
 * Complete 26-topic offline Help knowledge base for GhostEnvelope (v1 & v2
 * Ephemeral Deniable Envelopes).
 *
 * Security invariants:
 * - Zero external http(s):// URLs or remote media.
 * - Zero DOM globals, zero HTML strings, zero storage/network references.
 * - Preserves all 26 exact frozen anchor IDs in specification order.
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
      "A 100% client-side tool for Ephemeral Deniable Envelopes (GENV v2 & v1), PNG/BMP/JPEG steganography, metadata inspection, standalone extraction, and data-only GhostPay verification.",
    uiContext: "Header / Create intro",
    paragraphs: Object.freeze([
      "GhostEnvelope lets you encrypt any file, text note, multi-file bundle, or GhostPay payment artifact directly inside your browser with zero backend servers. In v2 (Ephemeral Deniable Envelopes), you can create fixed dual-compartment GENV v2 envelopes (with an optional decoy compartment and optional best-effort offline expiration policies) while maintaining 100% backwards compatibility with frozen GENV v1 envelopes.",
      "You can save encrypted output as a portable .genv file or conceal it inside a PNG, BMP, or JPEG image carrier using bounded pure-TypeScript codecs, pre-embed image resize/crop, and a field-level Metadata Inspector with 35 compatibility profiles. A minimal Standalone Extractor (extract.html) is also included for quick offline decryption and image extraction.",
      "GhostEnvelope keeps security properties distinct and honest: authenticated encryption protects confidentiality and integrity, image steganography provides casual visual concealment only, offline expiration is a best-effort local control, and network anonymity belongs to your transport (such as Tor or I2P).",
    ]),
    steps: Object.freeze([
      "Open Create to seal a file, text note, or multi-file archive into .genv or a PNG, BMP, or JPEG carrier — with optional decoy compartment, offline expiration policy, image resize/crop, and metadata profile.",
      "Open the Open view — or launch Standalone Extractor (extract.html) from the header — to unlock .genv containers or extract concealed PNG, BMP, and JPEG carriers (including clipboard paste).",
      "Open Verify to inspect GENV v1/v2 headers, carrier capacity, and EXIF/PNG metadata fields or run full authenticated integrity checks without exporting plaintext.",
      "Open GhostPay to validate, seal, open, and byte-exact export GhostPay payment request files or signed receipts.",
    ]),
    takeaways: Object.freeze([
      "Zero accounts, zero backends, zero cloud uploads, and zero telemetry.",
      "Standard portable envelopes perform zero browser storage writes; opt-in local expiration/device-bound keys live in one isolated policy-store module.",
      "Works completely offline once loaded, from the verified offline archive, on Tor Browser Standard/Safer, and on plain-HTTP .i2p static hosts.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encryption", "help-steganography", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-encryption",
    number: 2,
    category: "basics",
    title: "What Encryption Protects (Including GENV v2 Deniable Envelopes)",
    summary:
      "Authenticated encryption (AES-256-GCM / XChaCha20-Poly1305), Argon2id, HPKE X25519, CMT-4 key commitment, and how fixed dual-compartment GENV v2 deniable envelopes work — plus honest limitations.",
    uiContext: "Create protection section",
    paragraphs: Object.freeze([
      "GhostEnvelope uses only established, standardized cryptographic primitives: AES-256-GCM (NIST SP 800-38D — primary default for GENV v2, hardware-accelerated via Web Crypto in Secure Contexts with bit-identical pure-JS @noble/ciphers fallback on plain-HTTP .i2p origins) and XChaCha20-Poly1305 (RFC 8439 / draft-irtf-cfrg-xchacha — constant-time pure-JS ARX alternative and frozen default for GENV v1). Passwords use RFC 9106 Argon2id and recipient public keys use RFC 9180 HPKE Base (X25519). Every envelope verifies a 32-byte CMT-4 keyCommit tag in constant time before any chunk decrypts.",
      "GENV v2 Deniable Envelopes always allocate exactly two fixed-capacity compartments (Compartment 0 and Compartment 1) of identical wire length chosen from discrete capacity buckets. For a single-message envelope, GhostEnvelope randomly flips a coin to pick the active compartment and fills the unused compartment (and any dummy symmetric HPKE slots with genuine random Curve25519 public keys) with fresh CSPRNG bytes. When you enable an optional Decoy Compartment with a distinct decoy password, each password independently unlocks only its own compartment, and the UI never reveals compartment index or labels a result as 'Decoy' vs 'Real'.",
      "Honest deniability boundaries: Under a single snapshot, a passive observer cannot distinguish a 1-message GENV v2 file from a 2-message confidential+decoy file even after one compartment is opened. However, GENV v2 is NOT VeraCrypt-equivalent disk-volume deniability: it cannot defend against two snapshots of the same carrier, comparison with the original unmodified cover image, or endpoint RAM/browser forensics. In addition, deleting a local Device Wrapping Key destroys payload recoverability, not offline password verifiability against the outer slot wrap tag — do not combine hidden compartments with device-bound expiration if you need post-deletion coerced-password deniability.",
    ]),
    steps: Object.freeze([
      "Choose a strong unique password (at least 8 characters, ideally a generated multi-word passphrase) and/or verified recipient public keys.",
      "Keep AES-256-GCM (GENV v2 default) in Secure Contexts, or select XChaCha20-Poly1305 for constant-time pure-JS execution on plain-HTTP .i2p origins or GENV v1 compatibility.",
      "Optional: enable Decoy Compartment in GENV v2 and supply a distinct decoy password plus realistic decoy content so single-snapshot inspection looks identical to a single-message GENV v2 file.",
      "Wait for the local worker to finish sealing and confirm your download — zero plaintext is ever released on authentication failure.",
    ]),
    takeaways: Object.freeze([
      "Zero custom cryptographic primitives; zero plaintext bytes are released until keyCommit, every chunk AEAD tag, and expiration checks all succeed.",
      "Wrong password, wrong private key, and tampered ciphertext return uniform AUTHENTICATION_FAILED without mutating or erasing any compartment.",
      "GENV v2 deniability applies to passive single-snapshot inspection only — never against original cover comparison, dual snapshots, or endpoint forensics.",
    ]),
    diagramId: "encryption-flow",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-passwords", "help-recipient-keys", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-steganography",
    number: 3,
    category: "basics",
    title: "What Steganography Does and Does Not Protect",
    summary:
      "Pure-TS PNG (GES1), BMP (GES1), and JPEG DCT (GEJ1) steganography conceal ciphertext from casual visual inspection only; never undetectable or resistant to post-export recompression.",
    uiContext: "Create carrier mode toggle",
    paragraphs: Object.freeze([
      "In image carrier mode, GhostEnvelope ALWAYS encrypts your payload into a full authenticated .genv envelope first (encrypt-before-embed is enforced everywhere; plaintext steganography is strictly forbidden). It supports three qualified pure-TypeScript carriers with zero Canvas pixel readback and zero WebAssembly: PNG (primary, GES1 1-bit/2-bit opaque RGB LSB), BMP (GES1 1-bit/2-bit RGB LSB), and JPEG (GEJ1 lossless quantized luminance AC DCT magnitude-LSB on eligible coefficients 2 <= |c| <= 1023, leaving DC and Cb/Cr untouched).",
      "All user-requested EXIF orientation normalization, cropping, resizing, or cross-format transcoding executes strictly BEFORE steganographic embedding. Before offering a download, GhostEnvelope runs a mandatory local round-trip extraction and constant-time byte-for-byte check against the encrypted envelope.",
      "Honest limitations: Neither pixel-domain LSB (PNG/BMP) nor DCT magnitude-LSB (JPEG) is undetectable against statistical or machine-learning steganalysis (such as RS/chi-square or DCT pair-of-values analysis). Furthermore, any post-export recompression, resizing, messaging-app photo compression, social-media upload, or screenshot permanently destroys the hidden envelope.",
    ]),
    steps: Object.freeze([
      "Use Standard .genv mode whenever you do not specifically need an image carrier.",
      "Choose PNG (primary lossless), BMP (uncompressed lossless), or JPEG (quantized luminance AC DCT) and verify that the live Capacity Meter fits your encrypted envelope.",
      "Configure any resize, crop, or metadata compatibility profile BEFORE clicking Seal & Embed — never resize or re-save the image afterward.",
      "Send the exported carrier strictly as an unmodified file or document attachment so platforms do not re-encode it.",
    ]),
    takeaways: Object.freeze([
      "Encrypt-before-embed is mandatory across PNG, BMP, and JPEG; encryption supplies the real confidentiality.",
      "Every exported carrier passes an automatic local round-trip extraction check before download.",
      "Never treat LSB or JPEG DCT steganography as guaranteed undetectability against forensic analysis.",
    ]),
    diagramId: "stego-layers",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-recompression", "help-size-capacity"]),
  }),

  Object.freeze({
    id: "help-encrypt-file",
    number: 4,
    category: "workflows",
    title: "How to Encrypt Any File (.genv), Decoys & Offline Expiration",
    summary:
      "Step-by-step guide to creating GENV v2 (or legacy v1) containers with optional decoy compartments and best-effort offline expiration policies.",
    uiContext: "Create Standard mode",
    paragraphs: Object.freeze([
      "Standard .genv mode supports arbitrary binary files (PDFs, documents, archives, photos, audio, video, spreadsheets), encrypted notes, and multi-file GEAR v1 bundles. GENV v2 supports up to 32 MiB per compartment (64 MiB combined) with fixed discrete capacity buckets; legacy GENV v1 supports up to 64 MiB default (128 MiB hard ceiling).",
      "In GENV v2, you can attach authenticated offline expiration controls inside the encrypted inner header: Never Expire (zero browser storage writes), Expire After Duration (presets from 5 minutes to 30 days or custom 1 minute to 3,650 days), Expire at UTC Timestamp, Single-Use (1 extraction) or Configurable Max Extractions, and Session-Only (volatile RAM-only, wiped on Clear Session or tab close). You can also enable an optional Decoy Compartment with its own distinct password, payload, and independent expiration policy.",
      "Understand the two enforcement classes before choosing expiration: Class A (Password-Portable) opens on any device with the password, performs zero storage writes for never/timestamp-only envelopes, and treats local extraction counters and manual revocations as best-effort local ledgers only (clearing browser storage resets them; manual revoke is NOT cryptographic erasure). Class B (Device-Bound, opt-in) binds decryption to a random 32-byte Device Wrapping Key (DWK) held in isolated browser local storage (or volatile RAM for session-only); once expired, exhausted, revoked, or cleared, local decryption fails closed permanently unless an OS/profile backup restores old storage.",
    ]),
    steps: Object.freeze([
      "Go to the Create view and select Standard Encrypted Envelope (.genv) — or choose a PNG, BMP, or JPEG carrier.",
      "Drop or choose one or more files, or switch to Encrypted Note and type your confidential message.",
      "Configure protection: enter a strong Password (Argon2id) and/or recipient public keys (gepub1...; up to 8 symmetric HPKE slots per compartment in GENV v2, or up to 16 total slots in GENV v1).",
      "Optional (GENV v2): configure Offline Expiration (Never, Duration preset/custom, UTC timestamp, Single-Use / Max Extractions, or Session-Only) and explicitly pick Password-Portable vs Device-Bound after reading the trade-off notice.",
      "Optional (GENV v2): toggle Add Decoy Compartment, provide a distinct decoy password (must differ from the confidential password), and enter a plausible decoy note or file.",
      "Click Encrypt & Create Envelope, wait for the local worker to finish (Cancel is always available), review the structural summary, and confirm Download.",
    ]),
    takeaways: Object.freeze([
      "Original file bytes round-trip bit-for-bit with zero alteration.",
      "Offline expiration is strictly best-effort on password-portable files; device-bound mode trades multi-device portability for local key deletion.",
      "Session-only keys live strictly in volatile tab RAM (zero persistent writes) and only reopen inside the same active tab before reload or Clear Session.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-decrypt-envelope", "help-passwords", "help-session-clear"]),
  }),

  Object.freeze({
    id: "help-decrypt-envelope",
    number: 5,
    category: "workflows",
    title: "How to Decrypt an Encrypted Envelope (Open & Standalone Extractor)",
    summary:
      "How to unlock GENV v1/v2 containers in the Open view or Standalone Extractor (extract.html), verify expiration policies before plaintext release, and save safely.",
    uiContext: "Open intro & extract.html",
    paragraphs: Object.freeze([
      "Both the Open view and the minimal Standalone Extractor (extract.html, accessible from the header) inspect dropped, picked, or clipboard-pasted inputs by magic bytes first to recognize GENV v1/v2 containers as well as PNG, BMP, and JPEG carriers. Pre-decryption inspection displays only non-sensitive outer structural metadata.",
      "For GENV v2 envelopes, the isolated crypto worker evaluates both compartments in constant count without early exit, resolves any device-bound key via main-thread RPC, checks the 32-byte CMT-4 keyCommit, decrypts every chunk, and enforces authenticated expiration and extraction limits (using a 50 ms async lease-settle CAS check and cross-tab storage sync for capped envelopes) BEFORE releasing a single plaintext byte to the UI. If a policy fails, plaintext is wiped inside the worker and ENVELOPE_EXPIRED or STORAGE_UNAVAILABLE is returned.",
      "The UI never labels an opened compartment as 'Decoy' or 'Real' and never leaks compartment index. Decrypted notes render as escaped plain text, binary files show safe metadata and a hex preview, and active HTML/SVG payloads are never executed.",
    ]),
    steps: Object.freeze([
      "Open the Open view — or click Standalone Extractor in the top header to open extract.html.",
      "Drop, pick, or paste (Ctrl+V / Cmd+V for images) your .genv, PNG, BMP, or JPEG file.",
      "Enter the password or supply your memory-only recipient private key (gesec1... or unlocked .gekey backup); if using a keyed image carrier, also supply the placement key.",
      "Click Authenticate & Decrypt Locally and wait for full authentication and policy verification to finish.",
      "Inspect the safe preview (and remaining local extraction/expiration status if applicable), then click Download to save with a sanitized basename.",
      "Click Clear Session when finished to wipe volatile keys and previews from memory (or manage/revoke active local policies in the Local Policy Manager).",
    ]),
    takeaways: Object.freeze([
      "Failed passwords or cancelled operations never consume a local extraction count or delete a device-bound key.",
      "Session-only envelopes live in volatile tab RAM and can only reopen inside the same active tab (not in a separate extract.html tab).",
      "Revoking or exhausting an envelope in one tab propagates live to other open tabs via cross-tab storage synchronization.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encrypt-file", "help-extract-image", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-hide-in-image",
    number: 6,
    category: "workflows",
    title: "How to Hide an Encrypted File Inside a PNG, BMP, or JPEG Image",
    summary:
      "How to optionally crop/resize an image, choose PNG, BMP, or JPEG output with a metadata profile, embed an authenticated .genv envelope, and verify the round-trip locally.",
    uiContext: "Create image carrier panel",
    paragraphs: Object.freeze([
      "GhostEnvelope lets you import a PNG, BMP, or JPEG cover image, normalize EXIF orientation, optionally crop or resize it in pure TypeScript (bounded <= 8192×8192 and <= 16,000,000 pixels), and export the concealed carrier as PNG (GES1 1/2-bit opaque RGB LSB, configurable deflate level 0/3/6/9), BMP (GES1 1/2-bit RGB LSB, canonical 24/32-bit), or JPEG (GEJ1 lossless quantized luminance AC DCT magnitude-LSB on 2 <= |c| <= 1023).",
      "For JPEG output, GhostEnvelope prefers the Direct Huffman-domain path (zero re-quantization loss) whenever the source is a compatible 8-bit Baseline/Extended/Progressive YCbCr JPEG with orientation 1 and no resize, crop, quality, or subsampling changes; otherwise it uses the pure-TS Transcode path (FDCT + quantization at your chosen quality 50..100 and 4:2:0 or 4:4:4 subsampling) and embeds GEJ1 directly into the quantized coefficients before canonical Huffman encoding.",
      "Before export, GhostEnvelope applies your chosen metadata mode (default: strip-all, removing GPS, serials, MakerNotes, thumbnails, and timestamps) or compatibility profile, displays every field in the Metadata Inspector, and executes a mandatory local round-trip extraction and constant-time byte check.",
    ]),
    steps: Object.freeze([
      "Go to Create and choose Concealed in Image (PNG, BMP, or JPEG).",
      "Select the secret file, note, or GhostPay artifact (and optional GENV v2 decoy compartment or expiration policy).",
      "Drop or choose a source PNG, BMP, or JPEG image and inspect its dimensions, detected metadata, and live Capacity Meter.",
      "Optional: adjust output format (PNG, BMP, or JPEG), apply pre-embed resize/crop or a compatibility profile preset (all presets stay <= 16 Mpx), and review the Metadata Inspector diff.",
      "Choose 1-bit or 2-bit LSB (PNG/BMP) or JPEG quality/subsampling, plus Standard placement or Keyed placement (with a shared placement key).",
      "Add your encryption password and/or recipient public keys, click Seal & Embed, confirm the Verified Local Round-Trip badge and quality metric (PSNR or modified DCT count), and download your carrier.",
    ]),
    takeaways: Object.freeze([
      "All resizing, cropping, and format conversion happens strictly BEFORE embedding so stego bits are intact.",
      "Insufficient carrier capacity rejects fail-closed with CAPACITY_EXCEEDED rather than truncating data.",
      "Share any Keyed placement key separately from the carrier image and encryption password.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-extract-image", "help-metadata", "help-recompression"]),
  }),

  Object.freeze({
    id: "help-extract-image",
    number: 7,
    category: "workflows",
    title: "How to Extract an Embedded File from PNG, BMP, or JPEG",
    summary:
      "How to extract concealed GES1 (PNG/BMP) or GEJ1 (JPEG DCT) envelopes in the Open view or Standalone Extractor (extract.html), including clipboard paste.",
    uiContext: "Open carrier panel & extract.html",
    paragraphs: Object.freeze([
      "When you drop, pick, or paste (Ctrl+V / Cmd+V) an image into the Open view or Standalone Extractor (extract.html), GhostEnvelope inspects magic bytes in a dedicated worker using pure-TypeScript codecs (zero Canvas pixel readback) and detects GES1 headers inside PNG/BMP opaque pixels or GEJ1 headers inside JPEG luminance AC DCT coefficients.",
      "Both GES1 (PNG/BMP, cover-bound top6Hash) and GEJ1 (JPEG, cover-bound dctTopHash) support optional Keyed placement. If the sender enabled Keyed placement, toggle Keyed placement and enter the exact placement key so the worker can reconstruct the ChaCha20 permutation before extracting the encrypted GENV v1 or GENV v2 bytes.",
      "Clipboard paste via Ctrl+V / Cmd+V works even on plain-HTTP non-secure origins (such as .i2p eepsites) where the async Clipboard read API is unavailable. Be aware that some OS clipboard managers re-encode copied images as PNG or alter pixel values — whenever possible, transfer the original unmodified file.",
    ]),
    steps: Object.freeze([
      "Open the Open view or Standalone Extractor (extract.html).",
      "Drop the carrier PNG, BMP, or JPEG file, use the file picker, or press Ctrl+V / Cmd+V to paste an unmodified image.",
      "If the carrier uses Standard placement, GhostEnvelope locates GES1 or GEJ1 automatically; if it uses Keyed placement, toggle Keyed placement and enter the matching placement key.",
      "Enter the envelope password or your recipient private key (gesec1...) and click Authenticate & Decrypt Locally.",
      "Review the safe preview and confirm download of the recovered payload.",
    ]),
    takeaways: Object.freeze([
      "Extracted bytes always pass full GENV v1/v2 framing, keyCommit, AEAD chunk authentication, and expiration policy checks before release.",
      "A wrong placement key or a post-export recompressed image produces MALFORMED_CARRIER without leaking secrets.",
      "WebP, AVIF, GIF, and other unsupported image formats are rejected with actionable guidance.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-recompression", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-ghostpay-create",
    number: 8,
    category: "ghostpay",
    title: "How to Create a GhostPay Invoice Envelope",
    summary:
      "How to validate a GhostPay payment request or signed receipt and protect it unmodified inside a .genv file or lossless Concealed PNG carrier (with BMP/JPEG available via the main Create view and supported in GhostPay Open).",
    uiContext: "GhostPay Create panel",
    paragraphs: Object.freeze([
      "GhostEnvelope's GhostPay Create panel accepts an exported ghostpay-request.gpr.json file (up to 24 KiB), a raw #gpi=v1. payment fragment, or a GhostPay SignedReceipt v1 JSON file (up to 64 KiB).",
      "Before encrypting, GhostEnvelope validates the strict canonical JSON, closed field schema, S3-12 text hygiene rules, chain and Circle testnet token allowlist, and local low-s secp256k1 signature. Raw #gpi=v1. fragments are wrapped unmodified into ghostpay-request.gpr.json format.",
      "The exact original canonical bytes are encrypted without normalizing, re-signing, or editing any payment field. GhostPay Create outputs either a Standard Encrypted Envelope (.genv) or a lossless Concealed PNG Image (.png, GES1, stripping ancillary metadata). If you prefer a BMP or JPEG image carrier, encrypt the exported GhostPay file from the main Create view — GhostPay Open accepts .genv as well as PNG, BMP, and JPEG carriers.",
    ]),
    steps: Object.freeze([
      "Export ghostpay-request.gpr.json (or copy a #gpi=v1. fragment or SignedReceipt JSON) from GhostPay.",
      "In GhostEnvelope, open GhostPay -> Create and import the file or paste the fragment.",
      "Inspect the local validation summary: chain, token, amount, stealth recipient, expiry, and signature status.",
      "Choose Standard .genv or Concealed PNG Image (.png) output and configure your encryption password or recipient public key (use the main Create view if you specifically need a BMP or JPEG image carrier).",
      "Seal the envelope and download the resulting protected file to share with your counterparty.",
    ]),
    takeaways: Object.freeze([
      "GhostEnvelope is strictly verify-only and data-only: it never signs invoices or accesses GhostPay keys.",
      "GhostPay Create supports .genv and lossless Concealed PNG (.png); GhostPay Open and the main Open view accept .genv, PNG, BMP, and JPEG carriers.",
      "Artifacts with invalid schemas, oversized inputs, or forbidden BiDi/control characters are rejected fail-closed; passphrase-locked A256GCM-PW fragments can be sealed without unlocking their GhostPay passphrase.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-ghostpay-open", "help-fingerprints", "help-formats"]),
  }),

  Object.freeze({
    id: "help-ghostpay-open",
    number: 9,
    category: "ghostpay",
    title: "How to Open and Verify a GhostPay Envelope",
    summary:
      "How to unlock a GhostPay .genv or PNG/BMP/JPEG carrier envelope, interpret the 4-state trust badge, optionally check a pinned signer, and export unmodified bytes to GhostPay.",
    uiContext: "GhostPay Open panel",
    paragraphs: Object.freeze([
      "When you open a GhostPay envelope — from a .genv file or a concealed PNG, BMP, or JPEG carrier (or when inspecting an extracted GhostPay file directly) — GhostEnvelope verifies the closed schema and secp256k1 low-s ECDSA signature locally and classifies trust into one of four explicit states:",
      "1) Invalid Signature (RED): signature failed — do NOT trust or pay. 2) Valid Self-Signature Unpinned (AMBER): data matches its embedded key, but seller identity is NOT verified. 3) Signature Matches Your Pinned Signer Key (GREEN): signature is valid AND matches the 66-hex compressed public key you obtained out of band. 4) GhostPay Passphrase Locked (NEUTRAL/AMBER): A256GCM-PW header is unauthenticated until you enter the separate GhostPay passphrase.",
      "Successful GhostEnvelope decryption does NOT prove seller identity or authorize a payment. Export the unmodified file and complete verification inside GhostPay.",
    ]),
    steps: Object.freeze([
      "Open GhostPay -> Open (or drop the .genv or PNG, BMP, or JPEG image carrier directly in Open or extract.html) and decrypt the envelope.",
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
      "Inspect GENV v1/v2 headers, PNG/BMP/JPEG carrier capacity and EXIF/PNG metadata, and run full authenticated verification without exporting plaintext.",
    uiContext: "Verify view",
    paragraphs: Object.freeze([
      "The Verify view lets you inspect any GENV v1 or GENV v2 container as well as any PNG, BMP, or JPEG carrier before risking decryption or sharing. Structural inspection checks magic bytes, version, AEAD suite, chunk parameters, slot counts (or v2 fixed compartment capacity), image dimensions, carrier capacity, and detected EXIF/PNG metadata fields without running expensive KDFs.",
      "You can also run an optional full cryptographic verification by providing the password or recipient private key: GhostEnvelope checks keyCommit, authenticates every chunk through EOF, and validates framing, reporting PASS or FAIL without displaying or exporting plaintext (and without revealing GENV v2 compartment indices).",
    ]),
    steps: Object.freeze([
      "Open the Verify view and drop a .genv file or a PNG, BMP, or JPEG image.",
      "Review the structural summary (GENV v1/v2 version, AEAD suite, chunks, slots, or image format, dimensions, capacity, and detected sensitive metadata fields such as GPS or serial tags).",
      "Optional: supply the password or recipient private key (and placement key for keyed carriers) and click Verify Full Integrity to authenticate every chunk locally.",
      "Use the interactive tamper demo below to see why even a 1-bit change invalidates integrity.",
    ]),
    takeaways: Object.freeze([
      "PNG metadata inspection never inflates compressed zTXt or compressed iTXt chunks, protecting against decompression bombs.",
      "EXIF TIFF parsing enforces cycle detection and a 64 KiB cap while flagging GPS, serial numbers, MakerNotes, and thumbnails.",
      "Full verification proves the entire file is intact without exposing decrypted contents on screen.",
    ]),
    demoId: "tamper-demo",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encryption", "help-metadata", "help-errors"]),
  }),

  Object.freeze({
    id: "help-passwords",
    number: 11,
    category: "keys-security",
    title: "Password Security, Argon2id Presets & Dual-Password Rules",
    summary:
      "How GhostEnvelope derives keys with RFC 9106 Argon2id, chooses bounded presets, and enforces distinct passwords in GENV v2 deniable mode.",
    uiContext: "Password input & preset picker",
    paragraphs: Object.freeze([
      "Password-protected envelopes derive their wrapping key using RFC 9106 Argon2id (version 0x13) with a fresh 16-byte CSPRNG salt per envelope. Passwords are encoded as exact UTF-8 bytes without trimming or Unicode normalization, and creation enforces a minimum of 8 Unicode code points (maximum 1,024 UTF-8 bytes).",
      "Three bounded presets balance security and browser responsiveness: Mobile / Tor Safer (19 MiB, 2 iterations), Standard (32 MiB, 2 iterations — default), and High (64 MiB, 3 iterations). Incoming headers are strictly bounds-checked (19–128 MiB, 2–6 iterations, p = 1, m * t <= 393,216) pre-allocation to block DoS headers.",
      "In GENV v2 deniable dual-password mode, your confidential password and decoy password MUST be distinct — identical passwords are rejected immediately before KDF execution. Unlocking GENV v2 executes a single Argon2id derivation using the shared header salt and derives independent compartment keys via HKDF-SHA256, eliminating any 1-password vs 2-password unlock timing difference while keeping full Argon2id cost per guess. Sealing a dual-password GENV v2 envelope runs two Argon2id calls, so worker timeouts scale up to 180 seconds on no-JIT Tor Browser Safer.",
    ]),
    steps: Object.freeze([
      "Use the built-in CSPRNG passphrase generator (6+ random words or high-entropy characters) instead of reusing memorized passwords.",
      "When creating a GENV v2 decoy compartment, choose two completely unrelated strong passphrases.",
      "Choose Standard for everyday desktop/mobile use, Mobile / Tor Safer for slower no-JIT Tor Browser Safer sessions, or High for long-term archival on desktop.",
      "Never put the password inside the same email or chat message as the envelope file; share it over an independent channel.",
    ]),
    takeaways: Object.freeze([
      "A weak password can still be guessed offline if an attacker obtains the .genv or carrier image.",
      "Argon2id runs inside a dedicated Web Worker with progress reporting and instant Cancel support.",
      "GhostEnvelope never saves, logs, or transmits your passwords.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-recovery", "help-tor", "help-recipient-keys"]),
  }),

  Object.freeze({
    id: "help-recipient-keys",
    number: 12,
    category: "keys-security",
    title: "Recipient Public Keys (gepub1 / gesec1)",
    summary:
      "Send envelopes using RFC 9180 HPKE X25519 without sharing a common password, with symmetric GENV v2 slots and optional encrypted .gekey backups.",
    uiContext: "Recipient key panel",
    paragraphs: Object.freeze([
      "Recipient key mode uses RFC 9180 HPKE Base (X25519, HKDF-SHA256, ChaCha20-Poly1305) to wrap the key separately for each recipient. Public keys use Bech32m encoding starting with gepub1..., and private keys start with gesec1....",
      "Envelope headers store NO recipient key identifiers or public keys on the wire, and unlocking performs a constant-count scan across slots. Legacy GENV v1 supports up to 16 total slots (at most 1 password slot + 15 recipient keys). GENV v2 supports 0 to 8 symmetric HPKE slots per compartment (identical slot count on both compartments, CSPRNG-shuffled order, genuine random Curve25519 dummy ephemeral keys in unused slots, and strict rejection of duplicate or overlapping public keys across compartments).",
      "Private keys remain strictly in memory by default and disappear on Clear Session or tab close. If you explicitly opt in to save a key pair, export an Argon2id-encrypted .gekey (GEKB v1) backup file.",
    ]),
    steps: Object.freeze([
      "Generate a fresh X25519 key pair in GhostEnvelope and share ONLY your gepub1... public key and its fingerprint.",
      "Keep your gesec1... private key secret; optionally export a password-protected .gekey backup if you need to reuse it later.",
      "When creating an envelope, add recipient gepub1... keys (up to 8 per compartment in GENV v2, or up to 16 slots in GENV v1); never reuse the same public key across confidential and decoy compartments.",
      "Always verify each recipient's key fingerprint out of band before trusting their public key.",
    ]),
    takeaways: Object.freeze([
      "Never share your gesec1... private key; private keys are never auto-rendered as QR codes.",
      "Small-order, non-canonical, and duplicate/overlapping X25519 keys are rejected automatically.",
      "GENV v2 dummy HPKE slots use genuine random Curve25519 public keys so unused compartments remain indistinguishable.",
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
    title: "File-Size and PNG, BMP & JPEG Carrier Capacity Limits",
    summary:
      "Exact payload ceilings for GENV v1/v2 envelopes and the capacity formulas for PNG/BMP (GES1) and JPEG DCT (GEJ1) carriers.",
    uiContext: "Capacity meter",
    paragraphs: Object.freeze([
      "Envelope ceilings: GENV v2 fixed dual-compartment envelopes support 512 B to 32 MiB per compartment (64 MiB combined plaintext ceiling, minimum envelope size 1,353 bytes; both compartments share the same discrete capacity bucket). Legacy GENV v1 supports up to 64 MiB default (128 MiB hard ceiling, minimum 182 bytes). Encrypted notes cap at 1 MiB default (4 MiB hard ceiling); GhostPay requests cap at 24 KiB and SignedReceipts at 64 KiB.",
      "PNG & BMP (GES1 pixel-domain LSB): PNG inputs cap at 48 MiB and BMP inputs cap at 65 MiB (accommodating 16 Mpx 32-bit RGBA BMP), both bounded to 8192×8192 and 16,000,000 pixels. Only fully opaque pixels (alpha = 255) carry data, with 32 pixels reserved for the 12-byte GES1 header. Exact max envelope size = floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8) bytes (~0.375 B/pixel at 1-bit LSB or ~0.75 B/pixel at 2-bit LSB).",
      "JPEG (GEJ1 luminance AC DCT): JPEG inputs cap at 24 MiB, 8192×8192, 16,000,000 pixels, and 800,000 DCT blocks. Capacity depends on image texture — specifically E, the count of quantized luminance (Y) AC coefficients satisfying 2 <= |c| <= 1023 (excluding DC, -1, 0, +1, and Cb/Cr). 96 eligible coefficients hold the 12-byte GEJ1 header, yielding floor((max(0, E - 96)) / 8) bytes (capped at 4 MiB). Smooth images have far fewer eligible DCT coefficients than textured photos!",
    ]),
    steps: Object.freeze([
      "Remember that image capacity must fit the full encrypted .genv envelope (note that GENV v2 allocates two equal-size compartments, so a small note starts at 1,353 bytes).",
      "Use the interactive PNG/BMP pixel calculator below to estimate lossless carrier capacity, or drop a JPEG into Create/Verify to measure its exact GEJ1 coefficient capacity.",
      "If your cover image is too small, pick a higher-resolution or more detailed image, switch from JPEG to lossless PNG/BMP, or use Standard .genv mode.",
      "If you resize an image to a compatibility profile preset before embedding, check the updated post-resize capacity meter.",
    ]),
    takeaways: Object.freeze([
      "GES1 (PNG/BMP) formula: floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8).",
      "GEJ1 (JPEG) formula: min(4 MiB, floor((max(0, eligibleYAcCoeffs - 96)) / 8)) where 2 <= |c| <= 1023.",
      "GhostEnvelope never truncates a payload; insufficient carriers fail closed with CAPACITY_EXCEEDED.",
    ]),
    demoId: "capacity-calc",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-formats", "help-errors"]),
  }),

  Object.freeze({
    id: "help-formats",
    number: 15,
    category: "carriers-privacy",
    title: "Compatible File & Carrier Formats (PNG, BMP, JPEG & Deferred Formats)",
    summary:
      "Which payload files can be encrypted, which PNG, BMP, and JPEG variants work as qualified carriers, and which formats remain deferred or unsupported.",
    uiContext: "File dropzones",
    paragraphs: Object.freeze([
      "Any arbitrary binary file format can be encrypted as a secret payload inside GhostEnvelope: PDFs, office documents, archives, images, audio, video, source code, JSON, or GhostPay artifacts. Byte-for-byte recovery is guaranteed regardless of file type.",
      "Qualified pure-TypeScript production carriers (zero Canvas, zero WASM): (1) PNG — primary lossless carrier supporting all 15 standard color/bit-depth modes (including palette, tRNS, and Adam7 interlace), outputting clean 8-bit RGB/RGBA PNGs; (2) BMP — bounded 1/4/8/16/24/32-bit BI_RGB and BI_BITFIELDS decode (RLE and OS/2 rejected fail-closed), outputting canonical 24-bit BI_RGB or 32-bit BITMAPV4HEADER BMPs; (3) JPEG — bounded 8-bit Baseline (SOF0), Extended (SOF1), and Progressive (SOF2) decode (Arithmetic, Lossless, Hierarchical, and 12-bit rejected fail-closed), outputting canonical Baseline SOF0 JPEGs.",
      "Cross-format source conversion is supported across PNG, BMP, and JPEG before embedding. Additional carrier formats (WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4, WebM, PDF) have developer interfaces specified in architecture docs only and are intentionally deferred until each receives its own bounded pure-TS codec and fuzz qualification.",
    ]),
    steps: Object.freeze([
      "Select any file format as the secret payload you want to protect.",
      "Select a valid PNG, BMP, or JPEG image as your carrier source (or convert among PNG/BMP/JPEG during pre-embed export).",
      "For GhostPay Create, provide ghostpay-request.gpr.json, a #gpi=v1. fragment, or a SignedReceipt v1 JSON file.",
      "For private key backup restore, provide a 103-byte .gekey (GEKB v1) file.",
    ]),
    takeaways: Object.freeze([
      "Payload input: any file type. Qualified image carriers: PNG (primary), BMP, and JPEG.",
      "Unsupported formats (WebP, AVIF, GIF, TIFF, audio/video, 12-bit/Arithmetic JPEG, RLE BMP) fail closed with clear guidance.",
      "Every qualified carrier uses strict bounds checking and zero Canvas pixel readback.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-size-capacity", "help-recompression", "help-errors"]),
  }),

  Object.freeze({
    id: "help-recompression",
    number: 16,
    category: "carriers-privacy",
    title: "Why Image Recompression & Post-Export Edits Destroy Embedded Data",
    summary:
      "Why messaging apps, social networks, screenshots, resizing, and JPEG re-saves ruin BOTH PNG/BMP (GES1) and JPEG (GEJ1) carriers — and how to share safely.",
    uiContext: "Carrier export warning banner",
    paragraphs: Object.freeze([
      "GhostEnvelope embeds encrypted envelopes into exact pixel least-significant bits (GES1 for PNG and BMP) or exact quantized luminance AC DCT coefficient LSBs (GEJ1 for JPEG). Those bits are mathematically fragile by design: altering even a small set of pixels or re-quantizing DCT blocks corrupts the GES1/GEJ1 header or AEAD ciphertext.",
      "Social media platforms, SMS/MMS, and most chat apps automatically re-encode uploaded 'photos', strip/re-quantize JPEGs, resize dimensions, or convert PNG/BMP to WebP/JPEG. Screenshots also re-sample pixels through your display compositor. Even opening an exported GEJ1 JPEG in an image editor and clicking 'Save' again re-runs FDCT and quantization, destroying every embedded bit!",
      "GhostEnvelope's built-in resize, crop, orientation, and format-conversion tools always run strictly BEFORE embedding. Once the carrier is exported, treat its exact bytes as immutable.",
    ]),
    steps: Object.freeze([
      "Apply any desired crop, resize, or compatibility profile inside GhostEnvelope BEFORE clicking Seal & Embed.",
      "In chat apps (Signal, Telegram, WhatsApp, Element), attach the PNG, BMP, or JPEG strictly using 'Send as File' or 'Document' rather than 'Photo / Gallery'.",
      "Verify the exact byte size or SHA-256 hash before and after transfer if you suspect a platform modifies images.",
      "Never take a screenshot, edit/re-save a GEJ1 JPEG, convert JPEG to PNG/BMP after embedding, or upload to social-media feeds. If your channel always recompresses images, share a Standard .genv file instead.",
    ]),
    takeaways: Object.freeze([
      "Post-export recompression, re-saving, resizing, cropping, format conversion, or screenshots permanently destroy both GES1 and GEJ1 data.",
      "GhostEnvelope cannot recover data from a modified carrier — only the exact unmodified output file works.",
      "Always send carrier images as raw file/document attachments.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-steganography", "help-extract-image", "help-troubleshooting"]),
  }),

  Object.freeze({
    id: "help-metadata",
    number: 17,
    category: "carriers-privacy",
    title: "Metadata Privacy, 35 Compatibility Profiles & Anti-Fabrication Policy",
    summary:
      "Safe strip-all defaults, 4 explicit metadata modes, 35 versioned workflow profiles, field-level Metadata Inspector statuses, and our strict anti-fabrication rule.",
    uiContext: "Metadata Inspector & Profile picker",
    paragraphs: Object.freeze([
      "By default (strip-all), GhostEnvelope removes ALL sensitive carrier metadata — including GPS coordinates, camera/lens serial numbers, owner/artist names, MakerNotes, embedded thumbnails, XMP/IPTC PII, and original timestamps — while encrypting inner payload filenames and MIME types inside the GENV inner header.",
      "When you customize image exports, you choose among four explicit metadata modes: (1) strip-all (safe default), (2) preserve-safe (retains non-sensitive genuine fields like Make/Model/Software/ColorSpace/DPI while forcibly stripping GPS, serials, MakerNote, owner, thumbnails, and XMP/IPTC), (3) preserve-genuine-raw (explicit opt-in with privacy warning banner), and (4) profile-and-user (applies a compatibility profile's non-identifying tags and optional user-supplied text fields). GhostEnvelope ships 35 versioned compatibility profiles (v2.0.0) across Camera/Mobile (10), Image Editors (9), AI Generators (8), and General/Custom (8) — every preset resolution satisfies width * height <= 16,000,000 pixels.",
      "Strict Anti-Fabrication Policy: Compatibility profiles supply resolution, aspect ratio, format, filename patterns, and explicitly labeled interoperability fields ONLY. Every field is audited in the Metadata Inspector with explicit status badges (preserved, removed, modified, user-supplied, synthetic-preset, unsupported-by-format — for example, BMP supports DPI density only and excludes EXIF/text tags). GhostEnvelope NEVER fabricates C2PA / Content Credentials manifests, digital signatures, hardware attestations, synthetic GPS coordinates, synthetic device serial numbers, or fake unique capture IDs.",
    ]),
    steps: Object.freeze([
      "Keep strip-all selected (default) whenever you want minimal, clean carrier headers with zero EXIF or text chunks.",
      "If selecting a compatibility profile (Camera, Editor, AI, or General/Custom), use it for convenient pre-embed dimensions, format, filename convention, and optional clearly labeled interoperability fields.",
      "Review every row in the Metadata Inspector before downloading — verify that sensitive tags (GPS, serials, MakerNote, thumbnails) show removed and note any synthetic-preset or user-supplied tags.",
      "Scrub sensitive internal metadata inside your secret payload file (such as PDF author fields) before encrypting if needed; GhostEnvelope preserves payload bytes unmodified.",
    ]),
    takeaways: Object.freeze([
      "Default strip-all removes GPS, serial numbers, MakerNotes, thumbnails, and timestamps automatically.",
      "Export profiles NEVER authenticate device origin, capture provenance, C2PA credentials, or AI generation.",
      "Format rules are strictly enforced: JPEG APP1 EXIF/APP0 JFIF, PNG pHYs/sRGB/gAMA/tEXt/uncompressed iTXt/eXIf, and BMP DPI only.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-hide-in-image", "help-verify", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-tor",
    number: 18,
    category: "tor-offline",
    title: "Using GhostEnvelope with Tor Browser & I2P Static Hosting",
    summary:
      "How GhostEnvelope runs cleanly on Tor Browser Standard/Safer (over HTTPS or .onion) and plain-HTTP .i2p eepsites without WebAssembly, Canvas readback, or clearnet calls — plus the Tor Safer loopback and I2P pure-JS AES caveats.",
    uiContext: "About / Security & offline banner",
    paragraphs: Object.freeze([
      "Tor Browser Standard & Safer: GhostEnvelope runs with full functionality using zero WebAssembly (disabled in Tor Safer), zero Canvas pixel readback (spoofed/prompted in Tor), zero remote fonts or scripts, and zero default browser storage writes. Because Tor Safer disables JavaScript JIT compilation, dedicated Web Workers scale KDF timeouts up to 180 seconds (covering 2× Argon2id cost for dual-password GENV v2 sealing) and offer the Mobile / Tor Safer Argon2id preset (19 MiB, 2 iterations) with instant Cancel. IMPORTANT Tor Safer Loopback Caveat: Tor Browser Safer disables JavaScript on plain-HTTP (non-HTTPS) origins — including plain-HTTP 127.0.0.1 — and routes HTTP requests through the Tor SOCKS proxy by default. In Tor Browser Safer, open GhostEnvelope over HTTPS or a .onion address; to run the SHA-256-verified offline archive locally over plain-HTTP loopback (127.0.0.1:8080/), use a standard air-gapped browser instead. Under Tor Browser Safest (JavaScript disabled), client-side cryptography cannot run; both index.html and extract.html show a static fallback banner without urging you to weaken global Tor settings.",
      "I2P Static Hosting (plain-HTTP .i2p eepsites): All asset paths are strictly relative (./), Content-Security-Policy enforces connect-src 'none' (zero clearnet requests) and omits upgrade-insecure-requests, the online worker boot watchdog waits up to 10 seconds for high-latency multi-hop I2P tunnels, and zero Secure-Context-only APIs are required (copy/paste fallbacks work even without the async Clipboard API).",
      "Important I2P / Non-Secure HTTP Pure-JS AES Timing Caveat: On plain-HTTP non-secure origins (such as .i2p eepsites) where browser Web Crypto SubtleCrypto is absent, AES-256-GCM transparently falls back to bit-identical pure-JavaScript @noble/ciphers AES. Pure-JS AES is NOT hardware constant-time. If you operate in a non-secure HTTP context and want constant-time pure-JS encryption, select XChaCha20-Poly1305.",
    ]),
    steps: Object.freeze([
      "In Tor Browser Safer, open GhostEnvelope over HTTPS or a .onion service (Tor Safer disables JavaScript on plain-HTTP 127.0.0.1 and routes HTTP through Tor SOCKS by default). For the SHA-256-verified offline archive on plain-HTTP loopback (127.0.0.1:8080/), use a standard air-gapped browser.",
      "For faster sealing and unlocking on Tor Browser Safer (especially with dual-password GENV v2 envelopes), select the Mobile / Tor Safer Argon2id preset.",
      "On plain-HTTP .i2p eepsites, use Ctrl+V / Cmd+V for clipboard image pasting if the async Clipboard button reports unavailable, and consider choosing XChaCha20-Poly1305 for constant-time pure-JS encryption.",
      "Remember that Tor Browser New Identity or Private Browsing clears browser local storage — any opt-in device-bound Device Wrapping Key stored in that session will be permanently lost when the session resets.",
    ]),
    takeaways: Object.freeze([
      "Zero WebAssembly, zero Canvas pixel readback, zero clearnet calls, and zero Secure-Context-only API dependencies.",
      "Use HTTPS or .onion in Tor Browser Safer; use a standard air-gapped browser for plain-HTTP loopback (127.0.0.1:8080/) offline archives.",
      "On plain-HTTP .i2p origins without SubtleCrypto, pure-JS AES-256-GCM is not hardware constant-time — XChaCha20-Poly1305 is available as a constant-time pure-JS alternative. Tor and I2P hide network routing, while GhostEnvelope protects file confidentiality — neither replaces the other.",
    ]),
    diagramId: "tor-offline-trust",
    relatedIds: Object.freeze<HelpTopicId[]>(["help-offline", "help-passwords", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-offline",
    number: 19,
    category: "tor-offline",
    title: "Offline Operation, Standalone Extractor & Release Verification",
    summary:
      "How to verify SHA-256 checksums, run both index.html and standalone extract.html over 127.0.0.1 in a standard air-gapped browser with zero network connectivity, or host statically on I2P.",
    uiContext: "About / Security offline card",
    paragraphs: Object.freeze([
      "GhostEnvelope ships as deterministic downloadable offline archives (ghostenvelope-offline.tar.gz and .zip) published alongside SHA256SUMS.txt on github.com/djshellshoxxx/ghostenvelope. Running a verified local copy reduces your ongoing reliance on live static hosting.",
      "The offline archive bundles BOTH entrypoints — index.html (full application) and extract.html (minimal Standalone Extractor for .genv, PNG, BMP, and JPEG) — plus all relative ./assets/* bundles, OFFLINE_README.txt, and THIRD_PARTY_LICENSES.txt. Because all paths are strictly relative (./) with no clearnet URLs, the exact same build directory can also be served from a subpath or a plain-HTTP .i2p static eepsite.",
      "Modern browsers restrict ES module scripts and Web Workers when opened directly via raw file:// URLs. Always start a loopback-only local HTTP server bound strictly to 127.0.0.1 after verifying SHA256SUMS.txt. Note that Tor Browser Safer disables JavaScript on plain-HTTP 127.0.0.1 and routes HTTP traffic through Tor SOCKS by default — open your local 127.0.0.1:8080/ server in a standard air-gapped browser (with Wi-Fi/Ethernet disconnected), or use an HTTPS or .onion deployment when browsing with Tor Safer.",
    ]),
    steps: Object.freeze([
      "Download ghostenvelope-offline.tar.gz (or .zip) and SHA256SUMS.txt from github.com/djshellshoxxx/ghostenvelope.",
      "Verify archive integrity locally using sha256sum -c SHA256SUMS.txt (Linux) or shasum -a 256 -c SHA256SUMS.txt (macOS).",
      "Extract the archive and confirm index.html, extract.html, OFFLINE_README.txt, and THIRD_PARTY_LICENSES.txt are present.",
      "Serve the extracted folder strictly on loopback: python3 -m http.server 8080 --bind 127.0.0.1 --directory ghostenvelope-offline.",
      "Open 127.0.0.1:8080/ (full app) or 127.0.0.1:8080/extract.html (standalone extractor) in a standard air-gapped browser — even with Wi-Fi and Ethernet completely disconnected (in Tor Browser Safer, use HTTPS or .onion instead of plain-HTTP 127.0.0.1).",
    ]),
    takeaways: Object.freeze([
      "Once loaded, both index.html and extract.html make zero network requests for any feature including Help and QR codes.",
      "Always bind local static servers to 127.0.0.1 (never 0.0.0.0) and open plain-HTTP loopback 127.0.0.1:8080/ in a standard air-gapped browser (not Tor Browser Safer).",
      "Verifying SHA256SUMS.txt ensures the offline bundle matches the deterministic release build.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-tor", "help-browsers", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-session-clear",
    number: 20,
    category: "keys-security",
    title: "Session Clearing, Opt-In Policy Storage & Local Privacy",
    summary:
      "Zero-write default vs isolated opt-in policy storage, what Clear Session wipes vs preserves, and realistic JavaScript memory-clearing caveats.",
    uiContext: "Clear Session button & Local Policy Manager",
    paragraphs: Object.freeze([
      "Default Zero-Storage-Write Guarantee: Standard password-portable envelopes (never expire or wall-clock timestamp only) perform ZERO browser storage writes. Browser session storage, IndexedDB, cookies, Service Workers, broadcast channels, shared workers, URL hashes, and page titles are NEVER used anywhere in GhostEnvelope.",
      "Isolated Opt-In Policy Storage: Only when you explicitly enable local extraction limits, manual local revocation, or persistent device-bound expiration does the isolated policy-store module (src/policy-store/, bundled into assets/policy-store-*.js) write to browser local storage. Stored records contain ONLY opaque random 128-bit IDs, numeric counters/timestamps, booleans, and (for persistent device-bound envelopes) a random 32-byte Device Wrapping Key — NEVER passwords, plaintext payloads, filenames, MIME types, carrier images, or GhostPay secrets.",
      "Clear Session vs. Local Policy Wipe: Clicking Clear Session immediately cancels running workers, revokes all preview and download blob URLs, best-effort overwrites tracked secret Uint8Array buffers with zeros, resets every form field, and destroys volatile session-only keys. Clear Session intentionally PRESERVES persistent revocation tombstones and active persistent device-bound keys so clearing your screen does not accidentally un-revoke an envelope or erase retained keys. To revoke an envelope, delete a specific key, or erase all local policy data, use the Local Policy Manager's explicit confirmation actions. Note that JavaScript string immutability and garbage collection prevent guaranteed physical RAM erasure until the browser process exits.",
    ]),
    steps: Object.freeze([
      "Click Clear Session in the top bar as soon as you finish encrypting, decrypting, or inspecting sensitive files.",
      "Use the Local Policy Manager in the Open/Verify tools whenever you want to revoke a policyId, delete a retained Device Wrapping Key, or invoke 'Wipe All Local Policy & Keys'.",
      "Close the browser tab (or restart Tor Browser) after handling high-sensitivity secrets to release process memory.",
      "Delete temporary decrypted downloads from your Downloads folder if you no longer need them on disk.",
    ]),
    takeaways: Object.freeze([
      "Zero storage writes by default; opt-in local policy data is strictly isolated to src/policy-store/ and stores zero plaintext.",
      "Clear Session wipes volatile RAM and session-only keys while preserving persistent revocation tombstones and persistent device-bound keys.",
      "Secret inputs disable autocomplete and spellcheck; closing the browser provides stronger RAM cleanup than JS zeroing alone.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-encrypt-file", "help-recovery", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-recovery",
    number: 21,
    category: "keys-security",
    title: "Recovery Limitations (Lost Passwords, Keys & Deleted Device Keys)",
    summary:
      "There is no password reset, escrow, or backdoor — losing the password, private key, placement key, or a device-bound local key makes the envelope permanently unreadable.",
    uiContext: ".gekey backup, Device-Bound notice & Create summary",
    paragraphs: Object.freeze([
      "Because GhostEnvelope has no server, no account system, and no escrow backdoor, nobody—including Circuit Drift Labs—can reset a forgotten password or recover a lost gesec1... private key.",
      "In v2, Device-Bound and Session-Only envelopes add a second local key requirement: the 32-byte Device Wrapping Key (DWK). If you delete that local key, clear browser site storage, trigger Tor Browser New Identity, open the file on a different browser/device, or reload/close the tab for a session-only envelope, the ciphertext is permanently unrecoverable even if you still know the password.",
      "Similarly, if you seal an image carrier with Keyed placement and lose the placement key, or if the carrier PNG, BMP, or JPEG is recompressed, re-saved, or cropped after export, the concealed envelope cannot be recovered.",
    ]),
    steps: Object.freeze([
      "Store generated passphrases in an offline or reputable password manager immediately after creation.",
      "Use Password-Portable mode whenever you need to decrypt an envelope on another device or after clearing browser data.",
      "If you use X25519 recipient keys repeatedly, export an Argon2id-encrypted .gekey backup and store it safely offline.",
      "Verify you can unlock a newly created envelope in Open or Verify before deleting your only plaintext original (remembering that testing a single-use envelope will consume its extraction!).",
    ]),
    takeaways: Object.freeze([
      "Lost password, lost private key, or deleted device-bound key = permanent local data loss.",
      "Clearing browser storage or Tor New Identity permanently wipes persistent device-bound keys in that browser profile.",
      "Encrypted .gekey backups protect X25519 private keys at rest while keeping default sessions memory-only.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-passwords", "help-recipient-keys", "help-session-clear"]),
  }),

  Object.freeze({
    id: "help-errors",
    number: 22,
    category: "reference",
    title: "Common Error Codes and What They Mean",
    summary:
      "Plain-language reference for all 13 canonical GhostEnvelope v1/v2 error codes and the exact next action for each.",
    uiContext: "Error notice help link",
    paragraphs: Object.freeze([
      "Every failure in GhostEnvelope returns one of 13 structured, static error codes without echoing untrusted input or leaking cryptographic details:",
      "UNSUPPORTED_FORMAT: file is not a .genv container, supported PNG/BMP/JPEG image carrier, or recognized GhostPay artifact (for example, WebP/AVIF/RLE BMP/12-bit JPEG, or a .gekey dropped in Open). UNSUPPORTED_VERSION: unknown envelope, archive, key backup, stego flags, or GhostPay schema version.",
      "MALFORMED_CARRIER: PNG, BMP, or JPEG is corrupted, fails header/CRC/Huffman checks, or has no valid GES1/GEJ1 steganography header (including wrong keyed placement key or post-export recompressed image). MALFORMED_ENVELOPE / MALFORMED_PAYLOAD: truncated, trailing bytes, length mismatch, or invalid inner header/archive framing.",
      "CAPACITY_EXCEEDED: encrypted .genv envelope does not fit inside the carrier's opaque pixels (PNG/BMP) or eligible luminance AC DCT coefficients (JPEG). AUTHENTICATION_FAILED: wrong password, wrong private key, or tampered header/ciphertext (deliberately uniform across all auth failures).",
      "ENVELOPE_EXPIRED: authenticated offline expiration policy blocked release — wall-clock timestamp passed (or origin high-water clock detected rollback), local extraction limit reached, manually revoked locally, concurrent-tab extraction conflict detected, or required local device-bound / session-only key is missing or deleted. STORAGE_UNAVAILABLE: fail-closed error when opt-in browser local storage is blocked, quota-full, or an existing policy record is corrupted (never silently resets counters).",
      "RESOURCE_LIMIT: file size, pixel/DCT block count, chunk count, KDF work factor, or worker timeout exceeded safe ceilings (or another job is running). CANCELLED: operation stopped by user or Clear Session. INVALID_KEY: malformed gepub1/gesec1 key, duplicate/weak X25519 key, empty/identical dual passwords, or invalid 66-hex GhostPay signer. GHOSTPAY_VALIDATION_FAILED: GhostPay JSON, base64url, S3-12 text hygiene, or closed schema check failed.",
    ]),
    steps: Object.freeze([
      "Match the displayed error code against the 13 canonical codes above.",
      "For AUTHENTICATION_FAILED, verify your password (exact case and spaces, no extra trailing newline) or confirm your matching gesec1... private key.",
      "For ENVELOPE_EXPIRED, check whether the envelope's UTC expiry passed, its local extraction limit was exhausted, it was revoked, or its device-bound/session-only key is absent in this browser tab/profile.",
      "For STORAGE_UNAVAILABLE, verify browser site storage is permitted (not blocked in strict private mode) or inspect/wipe corrupted policy entries in the Local Policy Manager.",
      "For CAPACITY_EXCEEDED or MALFORMED_CARRIER, use a larger/more textured carrier (or Standard .genv) and confirm the image was not recompressed or missing its Keyed placement key.",
    ]),
    takeaways: Object.freeze([
      "AUTHENTICATION_FAILED is intentionally uniform to prevent cryptographic oracle leaks.",
      "STORAGE_UNAVAILABLE fails closed on corrupted records — GhostEnvelope never resets counters silently.",
      "Error messages never include secrets, passwords, or untrusted file text.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-troubleshooting", "help-size-capacity", "help-formats"]),
  }),

  Object.freeze({
    id: "help-troubleshooting",
    number: 23,
    category: "reference",
    title: "Troubleshooting Failed Extraction, Expiration or Decryption",
    summary:
      "Diagnostic checklist for resolving decryption, PNG/BMP/JPEG extraction, expiration/device-key, timeout, I2P clipboard, and GhostPay verification failures.",
    uiContext: "Open error panel",
    paragraphs: Object.freeze([
      "Most extraction and decryption failures come from a handful of common causes: an extra space or wrong keyboard layout in a password, a PNG/BMP/JPEG carrier that was recompressed or re-saved in transit, a missing Keyed placement key, an expired or device-bound envelope opened in a different browser profile/tab, or a Tor Browser Safer timeout on a High Argon2id preset.",
      "Because GhostEnvelope uses exact UTF-8 password encoding (no trimming and no normalization), copy-pasting a password with an invisible leading or trailing space returns AUTHENTICATION_FAILED. Similarly, opening a session-only envelope in a new tab (such as extract.html) or after reloading returns ENVELOPE_EXPIRED because volatile session-only keys never leave the creating tab's RAM.",
    ]),
    steps: Object.freeze([
      "Step 1 — Check file type & exact bytes: confirm the file still ends in .genv, .png, .bmp, or .jpg/.jpeg and its exact byte size matches the sender's file (a changed image byte size indicates recompression or re-saving).",
      "Step 2 — Run Verify first: drop the file into Verify to separate outer framing/carrier damage from credential or expiration issues.",
      "Step 3 — Check placement mode: if the sender used Keyed placement on PNG, BMP, or JPEG, toggle Keyed placement and enter the exact placement key.",
      "Step 4 — Check expiration & device binding: if you see ENVELOPE_EXPIRED, check system clock, remaining local extractions, Local Policy Manager revocation status, and whether the envelope was created as Device-Bound or Session-Only in another browser profile/tab.",
      "Step 5 — Check credentials & I2P clipboard: re-type passwords carefully (exact UTF-8); on plain-HTTP .i2p origins where the async clipboard button is unavailable, press Ctrl+V / Cmd+V or use the file picker. For GhostPay A256GCM-PW, remember there are TWO separate secrets.",
    ]),
    takeaways: Object.freeze([
      "If a PNG, BMP, or JPEG carrier was re-saved or recompressed by a messenger or editor, ask the sender to resend the original unmodified file as a Document/File.",
      "Failed passwords never decrement local extraction counters or delete device-bound keys.",
      "Use Verify to separate framing/recompression damage from wrong-password or expiration errors.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-errors", "help-recompression", "help-verify"]),
  }),

  Object.freeze({
    id: "help-browsers",
    number: 24,
    category: "tor-offline",
    title: "Browser Compatibility, Worker Requirements & Qualification Honesty",
    summary:
      "Supported modern desktop/mobile browsers, Tor Browser & I2P plain-HTTP compatibility, module Web Workers, and transparent environment verification status.",
    uiContext: "About / Security",
    paragraphs: Object.freeze([
      "GhostEnvelope targets modern ES2022 browsers supporting module Web Workers and Web Crypto CSPRNG (crypto.getRandomValues): Chromium/Chrome, Firefox, Safari/WebKit, Tor Browser (Standard and Safer), and browsers accessing plain-HTTP .i2p eepsites. Zero WebAssembly, zero Canvas pixel readback, zero cross-origin isolation headers, and zero Secure-Context-only APIs are required.",
      "All heavy cryptographic derivation, GENV v1/v2 sealing/opening, PNG/BMP/JPEG decoding/encoding, RGBA8 resize/crop, and EXIF/PNG metadata parsing run inside dedicated same-origin module Web Workers so the UI stays responsive and cancelable. Opening index.html or extract.html directly over raw file:// is blocked by browser module security — serve locally on 127.0.0.1 instead.",
      "Honest Qualification Transparency: Automated CI qualification runs on Linux Playwright (Chromium, Firefox, and Linux WPE/GTK WebKit — NOT real macOS/iOS Safari) plus simulated Tor Safer/Safest and simulated non-secure HTTP I2P environments. Real Windows, macOS/iOS Safari, Android devices, real Tor Browser binaries, and live I2P routers are tracked explicitly as UNVERIFIED (Environment Unavailable) in docs/COMPATIBILITY_MATRIX.md unless tested externally.",
    ]),
    steps: Object.freeze([
      "Use an up-to-date Firefox, Chromium/Chrome, Safari, or Tor Browser (Standard or Safer over HTTPS/.onion).",
      "Avoid untrusted browser extensions that inject scripts or inspect page memory when handling sensitive files.",
      "For offline archives, serve over 127.0.0.1 in a standard air-gapped browser rather than double-clicking index.html or extract.html via file:// (Tor Browser Safer disables JavaScript on plain-HTTP 127.0.0.1 and routes HTTP through Tor SOCKS).",
    ]),
    takeaways: Object.freeze([
      "Zero WebAssembly, zero Canvas pixel readback, and zero Secure-Context-only API requirements.",
      "Responsive layout supports mobile viewports (375px+) and keyboard/forced-colors accessibility.",
      "Linux Playwright WebKit tests engine parity only and is never misrepresented as real macOS or iOS Safari.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-tor", "help-offline", "help-limitations"]),
  }),

  Object.freeze({
    id: "help-limitations",
    number: 25,
    category: "reference",
    title: "Explicit Security, Deniability, Expiration & Audit Limitations",
    summary:
      "Honest threat-model boundaries: what GhostEnvelope cannot protect against, why offline expiration and deniability have hard limits, and independent audit status.",
    uiContext: "Footer & About / Security",
    paragraphs: Object.freeze([
      HELP_LIMITATIONS_STATEMENT,
      "Specifically: (1) Encryption protects file confidentiality and integrity only up to the strength of your password or private-key secrecy; weak passwords can be brute-forced offline. (2) PNG/BMP LSB and JPEG DCT steganography conceal ciphertext from casual glances only and can be detected by statistical/ML steganalysis or destroyed by recompression. (3) GhostEnvelope does not anonymize IP addresses, email/chat metadata, or blockchain transactions.",
      "(4) GENV v2 deniability is NOT VeraCrypt-equivalent disk deniability: it does not defend against original cover comparison, two file snapshots, endpoint forensics, or offline password verification against a deleted device-bound compartment's slot tag. (5) Offline expiration, single-use limits, and manual local revocation are best-effort local controls: no client-side app without a remote server can stop clock rollback on a fresh device, OS/profile storage backups, cloned browser profiles, or file copies of password-portable files.",
      "(6) Any web app relies on endpoint and hosting integrity: malware, keyloggers, malicious browser extensions, screen capture, or a compromised web host serving altered JavaScript can capture plaintext or secrets; JavaScript string immutability prevents guaranteed physical RAM erasure; and on plain-HTTP non-secure origins (such as .i2p), pure-JS AES-256-GCM fallback is not hardware constant-time. (7) Compatibility profiles NEVER authenticate device origin or C2PA provenance, and GhostPay verification is strictly data-only.",
      "(8) Independent External Professional Audit Blocker: While GhostEnvelope passes automated CI gates, RFC 9106 / RFC 9180 / NIST SP 800-38D known-answer tests, differential codec checks, seeded fuzz testing, and internal reviews, it has NOT yet completed an independent external professional cryptographic audit by a third-party firm. Do not treat it as certified software for life-safety or nation-state-critical secrets until an independent external audit is completed and published.",
    ]),
    steps: Object.freeze([
      "Use a trusted, updated operating system and a clean browser profile free of untrusted extensions.",
      "Prefer the SHA-256-verified offline archive over 127.0.0.1 for sensitive workflows instead of relying solely on live hosting.",
      "Pair GhostEnvelope with Tor or I2P if you need network anonymity, and select XChaCha20-Poly1305 on plain-HTTP .i2p origins if you want constant-time pure-JS encryption.",
      "Verify recipient key fingerprints and GhostPay signer keys out of band, and never rely on offline expiration or steganography as mathematical guarantees.",
    ]),
    takeaways: Object.freeze([
      "Encryption != anonymity; steganography != undetectability; offline expiration != remote DRM.",
      "GENV v2 deniability covers single-snapshot passive inspection only, not forensics or cover comparison.",
      "Not yet independently audited by an external professional third-party security firm.",
    ]),
    relatedIds: Object.freeze<HelpTopicId[]>(["help-what-is", "help-encryption", "help-tor", "help-offline"]),
  }),

  Object.freeze({
    id: "help-faq",
    number: 26,
    category: "reference",
    title: "Frequently Asked Questions",
    summary:
      "Quick answers to common questions about privacy, GENV v2 decoys, offline expiration, PNG/BMP/JPEG carriers, metadata profiles, extract.html, I2P, and GhostPay.",
    uiContext: "Help top bar",
    paragraphs: Object.freeze([
      "Q: Does GhostEnvelope ever upload my files, keys, or passwords? A: No. Every byte stays in your local browser workers and memory; strict Content-Security-Policy (connect-src 'none') blocks outbound runtime connections. Standard portable envelopes also perform zero browser storage writes.",
      "Q: How do Deniable Decoy Envelopes (GENV v2) work, and what are their limits? A: Every GENV v2 file has two fixed-size compartments of identical bucket size. A single-message file fills the unused slot with random bytes, while a dual-message file places a decoy payload under a separate password. Under a single snapshot they are computationally indistinguishable, and the UI never says 'Decoy' or 'Real' — but it cannot defeat comparison with the original cover image, two snapshots, or device forensics.",
      "Q: Can offline expiration or single-use limits truly self-destruct a file I send someone? A: No purely offline tool can mathematically stop a recipient who controls their clock, copies, or backups from reopening a Password-Portable file. Opt-in Device-Bound mode locks decryption to a local 32-byte Device Wrapping Key inside your browser profile (deleting it permanently on expiry/exhaustion/revocation, subject to OS backups), at the cost of not being portable to other devices.",
      "Q: Which image formats work as carriers, and why did my image break in chat? A: PNG (primary, GES1 LSB), BMP (GES1 LSB), and JPEG (GEJ1 quantized luminance AC DCT) are supported. Any post-export recompression, JPEG re-save, resizing, screenshot, or chat-app 'Photo' upload destroys hidden bits. Always apply resize/crop inside GhostEnvelope BEFORE embedding and send carriers as unmodified Files/Documents.",
      "Q: Do the 35 Metadata Compatibility Profiles fake real camera provenance or C2PA signatures? A: Never. Profiles only set convenient resolution, format, filename patterns, and explicitly labeled interoperability fields (tagged synthetic-preset or user-supplied in the Metadata Inspector). Sensitive GPS, serials, MakerNotes, and thumbnails are stripped by default.",
      "Q: What is the Standalone Extractor (extract.html), and does GhostEnvelope work on plain-HTTP .i2p hosts? A: extract.html is a lightweight extraction-only page linked in the header and included in the offline archive supporting drag-and-drop, file picking, and Ctrl+V / Cmd+V image paste. Both pages work on plain-HTTP .i2p static hosts with relative ./ paths and zero clearnet requests; because hardware Web Crypto SubtleCrypto is unavailable on plain HTTP, XChaCha20-Poly1305 is recommended there if you want constant-time pure-JS encryption.",
      "Q: Does GhostEnvelope connect to my GhostPay wallet or recover lost passwords? A: Never. GhostPay integration is strictly data-only and verify-only, and there is no password reset, escrow, or backdoor for lost passwords, private keys, or deleted device-bound keys.",
    ]),
    steps: Object.freeze([
      "Use the topic search box or jump links in Help to search all 26 offline topics by keyword (for example: decoy, expiration, jpeg, metadata, i2p, extract).",
      "Click any ? button next to a control in Create, Open, Verify, or GhostPay to jump straight to its matching Help topic without mutating the browser URL.",
    ]),
    takeaways: Object.freeze([
      "100% local, zero backend, zero storage writes by default (opt-in policy storage isolated to src/policy-store/).",
      "Resize/crop BEFORE embedding; send PNG, BMP, and JPEG carriers as raw unmodified files.",
      "Verify fingerprints and GhostPay signers out of band; treat offline expiration and steganography honestly.",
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
