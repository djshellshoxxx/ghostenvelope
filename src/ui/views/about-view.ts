/**
 * About / Security Model view (v2 — Ephemeral Deniable Envelopes).
 * Documents zero-backend architecture, v1/v2 cryptographic primitives,
 * honest GENV v2 deniable limitations, offline expiration & device-bound vs
 * password-portable tradeoffs, opt-in isolated policy-store storage boundary,
 * PNG/BMP/JPEG carriers & metadata anti-fabrication policy, Tor Browser &
 * I2P plain-HTTP compatibility (including pure-JS AES timing caveat),
 * independent external audit status, standalone extract.html, offline release
 * verification, and pinned third-party runtime dependencies.
 */

import { HELP_LIMITATIONS_STATEMENT } from "../../help/index.js";
import { createBadge, createNotice } from "../components/notices.js";
import { el, helpButton } from "../dom.js";
import type { AppSession } from "../state.js";

const REPO_URL = "https://github.com/djshellshoxxx/ghostenvelope";

const RUNTIME_DEPS: ReadonlyArray<{
  readonly pkg: string;
  readonly license: string;
  readonly purpose: string;
}> = [
  {
    pkg: "pako@3.0.3",
    license: "MIT / Zlib",
    purpose:
      "Bounded streaming zlib inflate/deflate for the pure-JavaScript PNG codec (BMP, JPEG DCT, EXIF, and RGBA8 image ops require zero third-party packages; zero WebAssembly or Canvas pixel readback).",
  },
  {
    pkg: "@noble/hashes@2.5.0",
    license: "MIT",
    purpose: "Audited pure-JavaScript RFC 9106 Argon2id, SHA-256, HKDF-SHA256, and scrypt.",
  },
  {
    pkg: "@noble/ciphers@2.5.0",
    license: "MIT",
    purpose:
      "Audited pure-JavaScript AES-256-GCM (non-secure HTTP fallback), XChaCha20-Poly1305, ChaCha20-Poly1305, and raw ChaCha20 keystream.",
  },
  {
    pkg: "@noble/curves@2.5.0",
    license: "MIT",
    purpose: "Audited pure-JavaScript X25519 (RFC 9180 HPKE) and secp256k1 low-s verification (GhostPay).",
  },
];

export function renderAboutView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  const header = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "About & Security Model"),
      el(
        "p",
        { class: "muted small" },
        "Circuit Drift Labs — Honest threat boundaries, Ephemeral Deniable Envelopes (v2), zero-backend architecture, and offline verification.",
      ),
    ),
    el(
      "div",
      { class: "row" },
      createBadge("ok", "Zero Backend"),
      createBadge("info", "Pure-JS • Tor Safer & I2P Ready"),
    ),
  );

  // 1. Architecture, Zero-Storage Default & Isolated Policy Store
  const archCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Architecture, Zero-Backend & Isolated Opt-In Storage"),
      helpButton("help-what-is", "What GhostEnvelope does", onHelp),
    ),
    el(
      "p",
      undefined,
      "GhostEnvelope compiles to static HTML, CSS, and ES module JavaScript across two entrypoints: the full application (index.html) and the minimal standalone extractor (extract.html). Every cryptographic operation, pure-TypeScript PNG/BMP/JPEG codec, RGBA8 resize/crop pass, EXIF/PNG metadata inspection, and GhostPay verification runs 100% locally inside isolated Web Workers.",
    ),
    el(
      "ul",
      undefined,
      el(
        "li",
        undefined,
        "Zero backend servers, accounts, relayers, remote KMS, telemetry, analytics, remote fonts, or third-party runtime CDNs.",
      ),
      el(
        "li",
        undefined,
        "Strict production Content-Security-Policy (default-src 'none', script-src 'self', style-src 'self', worker-src 'self', connect-src 'none') blocks all outbound runtime network traffic, while omitting upgrade-insecure-requests so loopback 127.0.0.1 and plain-HTTP .i2p hosts work unmodified.",
      ),
      el(
        "li",
        undefined,
        "Zero-storage-write default: Standard password-portable envelopes (never expire or wall-clock timestamp only) perform zero browser storage writes. Opt-in persistent extraction counters, local revocation tombstones, and persistent device-bound Device Wrapping Keys (DWKs) are strictly isolated inside a single audited module (src/policy-store/, bundled into assets/policy-store-*.js) using browser local storage only — storing opaque 128-bit IDs, numeric counters/timestamps, booleans, and random 32-byte wrapping keys, and NEVER storing passwords, plaintext payloads, filenames, MIME types, carrier images, or GhostPay secrets.",
      ),
      el(
        "li",
        undefined,
        "Globally forbidden storage & networking APIs: Browser session storage, IndexedDB, cookies, Service Workers, broadcast channels, shared workers, wallet providers, and network clients are strictly forbidden across the entire built application.",
      ),
      el(
        "li",
        undefined,
        "Clear Session vs. persistent policy state: Clicking Clear Session immediately aborts running workers, revokes preview URLs, best-effort wipes volatile typed-array buffers, and clears session-only keys from RAM, while intentionally preserving persistent revocation tombstones and active persistent device-bound keys until you explicitly revoke or wipe them in the Local Policy Manager.",
      ),
    ),
  );

  // 2. Cryptographic Primitives & Wire Compatibility
  const cryptoCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Cryptographic Primitives & GENV v1/v2 Compatibility"),
      helpButton("help-encryption", "What encryption protects", onHelp),
    ),
    el(
      "p",
      undefined,
      "GhostEnvelope uses zero custom cryptographic primitives. GENV v2 (Ephemeral Deniable Envelopes) ships alongside full backwards-compatible support for frozen GENV v1 envelopes, GEAR v1 multi-file archives, GEKB v1 encrypted .gekey backups, and data-only GhostPay verification.",
    ),
    el(
      "div",
      { class: "metadata-table-wrap" },
      el(
        "table",
        { class: "kv-table" },
        el(
          "thead",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "col" }, "Role"),
            el("th", { scope: "col" }, "Standard Primitive"),
            el("th", { scope: "col" }, "Implementation & Security Notes"),
          ),
        ),
        el(
          "tbody",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Primary AEAD (GENV v2 Default)"),
            el("td", undefined, "AES-256-GCM (NIST SP 800-38D, 256-bit key, 96-bit nonce, 128-bit tag)"),
            el(
              "td",
              undefined,
              "Hardware-accelerated Web Crypto SubtleCrypto in Secure Contexts, with bit-identical pure-JS @noble/ciphers fallback in non-secure HTTP contexts (pure-JS AES timing caveat disclosed below).",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Alternate AEAD (GENV v1 Default)"),
            el("td", undefined, "XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha + RFC 8439, 192-bit nonce)"),
            el(
              "td",
              undefined,
              "Constant-time pure-JS ARX cipher via @noble/ciphers across all browsers, Tor Browser Safer, and plain-HTTP .i2p origins.",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Password KDF"),
            el("td", undefined, "Argon2id v0x13 (RFC 9106, 128-bit CSPRNG salt, exact UTF-8 password bytes)"),
            el(
              "td",
              undefined,
              "Pure-JS @noble/hashes (zero WASM) with pre-allocation DoS ceilings: 19–128 MiB memory, 2–6 iterations, p = 1, m × t <= 393,216. Presets: Mobile/Tor Safer (19 MiB, t=2), Standard (32 MiB, t=2), High (64 MiB, t=3).",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Recipient Public-Key KEM"),
            el("td", undefined, "HPKE Base (RFC 9180: DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305)"),
            el(
              "td",
              undefined,
              "Verified against RFC 9180 Appendix A.2.1 vectors. Rejects non-canonical and low-order keys; uses constant-count slot evaluation and CSPRNG slot shuffling.",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Key Commitment & Domain Separation"),
            el("td", undefined, "SHA-256 + HKDF-SHA256 + 32-byte CMT-4 keyCommit"),
            el(
              "td",
              undefined,
              "Explicit ASCII protocol/compartment domain strings for every derived key, nonce prefix, and AAD. Constant-time keyCommit verification prevents key-substitution attacks before any chunk decrypts.",
            ),
          ),
        ),
      ),
    ),
  );

  // 3. Honest Deniable Encryption (GENV v2) & Offline Expiration Tradeoffs
  const deniablePolicyCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "3. Honest GENV v2 Deniability & Offline Expiration Tradeoffs"),
      helpButton("help-limitations", "Explicit security, deniability, and expiration limitations", onHelp),
    ),
    el(
      "p",
      undefined,
      "Every GENV v2 envelope contains exactly two fixed-capacity compartments (Compartment 0 and Compartment 1) sized to identical discrete capacity buckets. Single-message envelopes populate the unused compartment (and any symmetric dummy HPKE slots with genuine random Curve25519 public keys) with CSPRNG bytes after randomly selecting the active slot. Under a single snapshot, a passive observer cannot distinguish a 1-message envelope from a 2-message confidential+decoy envelope even after opening one compartment — and the UI never exposes compartment index or labels a message as 'Decoy' vs 'Real'.",
    ),
    createNotice(
      "warn",
      "Explicit Deniability Non-Guarantees",
      "GENV v2 does NOT claim VeraCrypt-equivalent disk-volume deniability. It cannot hide a second compartment against an adversary who possesses two snapshots of the same carrier, the unmodified original cover image, or endpoint RAM/browser forensics. In addition, deleting a local Device Wrapping Key destroys payload recoverability, NOT offline password verifiability against the outer slot wrap tag — and returning ENVELOPE_EXPIRED when a valid password unlocks a deleted device-bound slot reveals that a device-bound compartment existed. Do not combine hidden compartments with device-bound expiration if you need post-deletion coerced-password deniability.",
      { live: false },
    ),
    createNotice(
      "warn",
      "Offline Expiration & Extraction Limits Are Best-Effort Local Controls",
      "Without a trusted remote server or hardware monotonic counter, no client-side web app can mathematically enforce expiration, single-use extraction, or revocation against someone who controls the device, system clock, OS/browser-profile backups, or file copies. GhostEnvelope never adds a remote server to work around this physics boundary.",
      { live: false },
    ),
    el(
      "div",
      { class: "metadata-table-wrap" },
      el(
        "table",
        { class: "kv-table" },
        el(
          "thead",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "col" }, "Property"),
            el("th", { scope: "col" }, "Class A: Password-Portable"),
            el("th", { scope: "col" }, "Class B: Device-Bound (Opt-In)"),
          ),
        ),
        el(
          "tbody",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Where It Opens"),
            el("td", undefined, "Any browser or device running GhostEnvelope with the password / X25519 private key."),
            el(
              "td",
              undefined,
              "Only in the exact browser origin/profile retaining the 32-byte local Device Wrapping Key (DWK) in src/policy-store/ (or only the active tab for volatile session-only mode).",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Time Expiration & Clock Rollback"),
            el(
              "td",
              undefined,
              "Authenticated inside encrypted innerHeader v2; origin high-water clock blocks rollback in the same profile once active, but a fresh device with a rolled-back clock or modified decoder can bypass it.",
            ),
            el(
              "td",
              undefined,
              "Same authenticated check plus automatic deletion of the local DWK once expiration is observed locally, preventing local reopening even if the clock is rolled back afterward.",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Extraction Limits & Concurrent Tabs"),
            el(
              "td",
              undefined,
              "Best-effort local counter by opaque policyId using a 50 ms async lease-settle CAS check and cross-tab storage synchronization (best-effort without Web Locks). Resets on another device or cleared storage.",
            ),
            el(
              "td",
              undefined,
              "Same lease-settle CAS check; upon reaching the extraction cap, the local DWK is deleted immediately (fail-closed within that profile, subject to OS/profile backups).",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Manual Revocation / Clearing Browser Storage"),
            el(
              "td",
              undefined,
              "Manual revocation writes a local tombstone only (NOT cryptographic erasure). Clearing browser storage or Tor New Identity resets counters/tombstones; the file remains decryptable with the password.",
            ),
            el(
              "td",
              undefined,
              "Manual revocation or clearing browser storage / Tor New Identity deletes the DWK, making the ciphertext unrecoverable locally unless an external OS/profile backup restores old storage.",
            ),
          ),
        ),
      ),
    ),
  );

  // 4. Carriers (PNG, BMP, JPEG) & Metadata Anti-Fabrication Policy
  const carrierMetaCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "4. PNG, BMP & JPEG Carriers and Metadata Anti-Fabrication Policy"),
      helpButton("help-metadata", "Metadata handling, 35 compatibility profiles, and anti-fabrication", onHelp),
    ),
    el(
      "ul",
      undefined,
      el(
        "li",
        undefined,
        "Qualified pure-TS carriers (zero Canvas, zero WASM): PNG (primary — GES1 1-bit/2-bit opaque RGB LSB, configurable deflate level 0/3/6/9), BMP (GES1 1-bit/2-bit RGB LSB, bounded 1..32-bit decode up to 65 MiB, canonical 24/32-bit encode), and JPEG (GEJ1 lossless quantized luminance AC DCT magnitude-LSB on 2 <= |c| <= 1023, Direct Huffman-domain or Transcode path, DC & Cb/Cr untouched). Every export runs mandatory local round-trip extraction and constant-time byte verification.",
      ),
      el(
        "li",
        undefined,
        "Pre-embed image transforms: Pure-TS RGBA8 EXIF-orientation normalization, crop, and area-box/bilinear resize (bounded <= 8192×8192 and <= 16,000,000 pixels) always execute BEFORE steganographic embedding. Any post-export recompression, resizing, messaging-app photo upload, or screenshot destroys both GES1 and GEJ1 data. Future carrier interfaces (WAV, FLAC, WebP, TIFF, AVIF, GIF, MP4, WebM, PDF) are architecturally specified and deferred until individually qualified.",
      ),
      el(
        "li",
        undefined,
        "Safe privacy default (strip-all): Removes GPS coordinates, camera/lens serial numbers, owner names, MakerNotes, embedded thumbnails, XMP/IPTC PII, and original timestamps by default. Four explicit modes (strip-all, preserve-safe, preserve-genuine-raw with warning, profile-and-user) are inspected field-by-field before export.",
      ),
      el(
        "li",
        undefined,
        "Strict anti-fabrication policy: The 35 versioned compatibility profiles (v2.0.0 across Camera/Mobile, Image Editors, AI Generators, and General/Custom workflows) provide resolution, aspect ratio, format, filename patterns, and explicitly labeled non-attesting interoperability fields only (synthetic-preset / user-supplied). GhostEnvelope NEVER fabricates C2PA / Content Credentials, cryptographic provenance, digital signatures, hardware attestations, synthetic GPS coordinates, synthetic device serial numbers, or fake unique capture IDs.",
      ),
    ),
  );

  // 5. Threat Boundaries & Independent External Audit Blocker Disclosure
  const threatCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "5. Threat Boundaries & External Audit Status"),
      helpButton("help-limitations", "Explicit security and anonymity limitations", onHelp),
    ),
    createNotice("warn", "Explicit Limitations", HELP_LIMITATIONS_STATEMENT, { live: false }),
    createNotice(
      "warn",
      "Independent External Professional Audit Status (Important Blocker Disclosure)",
      "GhostEnvelope undergoes automated CI checks, known-answer cryptographic vector testing (RFC 9106 Argon2id, RFC 9180 HPKE, NIST SP 800-38D AES-256-GCM 3-way parity), differential codec verification, seeded fuzz campaigns, and internal security reviews. GhostEnvelope has NOT yet completed an independent external professional cryptographic security audit by a third-party security firm. Do not rely on it as externally audited or certified software for life-safety or nation-state-critical secrets until an independent external audit is completed and published.",
      { live: false },
    ),
    el(
      "div",
      { class: "metadata-table-wrap" },
      el(
        "table",
        { class: "kv-table" },
        el(
          "thead",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "col" }, "Threat Boundary"),
            el("th", { scope: "col" }, "What GhostEnvelope Protects"),
            el("th", { scope: "col" }, "What GhostEnvelope Cannot Protect"),
          ),
        ),
        el(
          "tbody",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Network Observer / Transport"),
            el(
              "td",
              undefined,
              "Confidentiality and authenticated integrity of files, notes, deniable compartments, and GhostPay artifacts (AES-256-GCM / XChaCha20-Poly1305, Argon2id, RFC 9180 HPKE X25519, CMT-4 key commitment), plus zero outbound runtime network calls.",
            ),
            el(
              "td",
              undefined,
              "Does not provide network anonymity, IP hiding, or traffic-analysis protection. Neither PNG/BMP LSB nor JPEG DCT steganography is undetectable against statistical or ML steganalysis.",
            ),
          ),
          el(
            "tr",
            undefined,
            el("th", { scope: "row" }, "Compromised Browser, Extension, OS, or Host"),
            el(
              "td",
              undefined,
              "Hardened secret inputs (autocomplete and spellcheck disabled), zero-write default storage, best-effort typed-array zeroing, fail-closed top-frame clickjacking guard, and a SHA-256 verifiable offline bundle.",
            ),
            el(
              "td",
              undefined,
              "Cannot defend against malicious browser extensions, OS malware/keyloggers, screen capture, RAM dumps, OS/profile backup rollbacks, or a compromised live static web host serving altered JavaScript. JavaScript string immutability prevents guaranteed physical RAM erasure.",
            ),
          ),
        ),
      ),
    ),
  );

  // 6. Tor Browser & I2P Plain-HTTP Static Hosting Compatibility
  const torI2pCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "6. Tor Browser & I2P Static Hosting Compatibility"),
      helpButton("help-tor", "Using GhostEnvelope with Tor Browser and I2P", onHelp),
    ),
    el(
      "ul",
      undefined,
      el(
        "li",
        undefined,
        "Tor Browser Standard & Safer (HTTPS / .onion): Fully supported over HTTPS and .onion origins without WebAssembly and without HTML Canvas pixel readback (zero Tor canvas-readback prompts or poisoned pixel extraction). Dedicated Web Workers scale KDF timeouts up to 180 seconds for non-JIT dual-password sealing and provide the Mobile / Tor Safer Argon2id preset (19 MiB, 2 iterations) with instant Cancel. Note: Tor Browser Safer disables JavaScript on plain-HTTP origins (including http://127.0.0.1) and Tor Browser routes requests through Tor SOCKS by default — use HTTPS/.onion in Tor Safer, or open local http://127.0.0.1:8080/ offline archives in a standard offline/air-gapped browser.",
      ),
      el(
        "li",
        undefined,
        "Tor Browser Safest: Completely disables JavaScript, so client-side cryptography cannot run in the browser. Both index.html and extract.html render an accessible static fallback banner explaining offline 127.0.0.1 options in a standard offline/air-gapped browser without urging you to weaken global Tor Browser security settings.",
      ),
      el(
        "li",
        undefined,
        "I2P static eepsite hosting (plain-HTTP .i2p origins): Strictly relative ./ asset paths, zero clearnet external requests (connect-src 'none'), zero upgrade-insecure-requests, 10-second online worker boot watchdog for high-latency multi-hop tunnels, zero Secure-Context-only APIs, and clipboard copy/paste fallbacks when the async Clipboard API is unavailable.",
      ),
      el(
        "li",
        undefined,
        "Qualification honesty: Automated CI tests run on Linux Playwright (Chromium, Firefox, WebKit) plus simulated Tor Safer/Safest and simulated non-secure HTTP I2P environments. Real Tor Browser binaries, live I2P routers, Windows, macOS/iOS Safari, and Android devices are explicitly tracked as unverified in docs/COMPATIBILITY_MATRIX.md unless externally tested.",
      ),
    ),
    createNotice(
      "warn",
      "I2P / Non-Secure HTTP Pure-JS AES-256-GCM Timing Caveat",
      "On plain-HTTP non-secure origins (such as .i2p eepsites) where browser Web Crypto SubtleCrypto is unavailable, AES-256-GCM transparently falls back to bit-identical pure-JavaScript @noble/ciphers AES. Pure-JS AES is NOT hardware constant-time (no AES-NI/ARMv8 instructions). Users operating in non-secure HTTP contexts who prefer constant-time pure-JS encryption should select XChaCha20-Poly1305.",
      { live: false },
    ),
  );

  // 7. Offline Release, Standalone Extractor & Verification
  const verifyCommands = [
    "# 1. Verify archive integrity against published checksums",
    "sha256sum -c SHA256SUMS.txt",
    "",
    "# 2. Extract and serve strictly on loopback (never 0.0.0.0)",
    "tar -xzf ghostenvelope-offline.tar.gz",
    "python3 -m http.server 8080 --bind 127.0.0.1 --directory ghostenvelope-offline",
    "",
    "# 3. Open locally in a standard offline / air-gapped browser:",
    "#    Full app:             http://127.0.0.1:8080/",
    "#    Standalone extractor: http://127.0.0.1:8080/extract.html",
  ].join("\n");

  const offlineCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "7. Offline Release, Standalone Extractor & Verification"),
      helpButton("help-offline", "Offline release verification and standalone extractor", onHelp),
    ),
    el(
      "p",
      undefined,
      "GitHub Pages static hosting cannot set custom HTTP response headers (such as frame-ancestors, X-Frame-Options, COOP, or CORP). Both index.html and standalone extract.html enforce a fail-closed JavaScript top-frame clickjacking guard (refusing to mount inside any iframe) and ship inside deterministic offline archives with SHA256SUMS.txt.",
    ),
    el(
      "p",
      undefined,
      "The Standalone Extractor (extract.html) provides a minimal, extraction-only workflow accepting drag-and-drop, file selection, or clipboard image paste (Ctrl+V / Cmd+V) for .genv, PNG, BMP, and JPEG files without loading creation, help, or documentation views.",
    ),
    el(
      "div",
      { class: "row" },
      el("a", { class: "btn btn-primary", href: "./offline/ghostenvelope-offline.tar.gz", download: "ghostenvelope-offline.tar.gz" }, "Download Offline (.tar.gz)"),
      el("a", { class: "btn", href: "./offline/ghostenvelope-offline.zip", download: "ghostenvelope-offline.zip" }, "Download Offline (.zip)"),
      el("a", { class: "btn", href: "./offline/SHA256SUMS.txt", download: "SHA256SUMS.txt" }, "Download SHA256SUMS.txt"),
      el("a", { class: "btn", href: "./extract.html" }, "Open Standalone Extractor (extract.html)"),
    ),
    el(
      "p",
      { class: "small muted" },
      "Hosted-release note: The relative ./offline/ archive download buttons above are served on hosted deployments (such as GitHub Pages) and are not duplicated inside an already-extracted offline archive folder.",
    ),
    el(
      "p",
      { class: "small muted" },
      "Browsers restrict ES modules and Web Workers over raw file:// URLs. After checking SHA256SUMS.txt, serve the extracted ghostenvelope-offline/ directory strictly on 127.0.0.1 and open it in a standard offline or air-gapped browser (Tor Browser Safer disables JavaScript on plain-HTTP 127.0.0.1 and routes traffic through Tor SOCKS):",
    ),
    el("pre", { class: "code-block" }, verifyCommands),
    el(
      "p",
      undefined,
      "Source code and release provenance (external clearnet GitHub link — opens in a new tab; avoid opening from air-gapped or isolated Tor/I2P sessions): ",
      el(
        "a",
        { href: REPO_URL, target: "_blank", rel: "noopener noreferrer" },
        `${REPO_URL} (external clearnet)`,
      ),
    ),
  );

  // 8. Runtime Dependencies & Licenses + Quick Help Links
  const depRows = RUNTIME_DEPS.map((dep) =>
    el(
      "tr",
      undefined,
      el("th", { scope: "row", class: "mono" }, dep.pkg),
      el("td", undefined, dep.license),
      el("td", undefined, dep.purpose),
    ),
  );

  const depsCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "8. Pinned Runtime Dependencies & Licenses"),
      el(
        "div",
        { class: "row" },
        helpButton("help-tor", "Tor Browser & I2P guidance", onHelp),
        helpButton("help-offline", "Offline release verification", onHelp),
        helpButton("help-limitations", "Security & anonymity limitations", onHelp),
      ),
    ),
    el(
      "p",
      { class: "small muted" },
      "GhostEnvelope depends on only four pinned pure-JavaScript packages at runtime (full license notices ship in THIRD_PARTY_LICENSES.txt):",
    ),
    el(
      "div",
      { class: "metadata-table-wrap" },
      el(
        "table",
        { class: "kv-table" },
        el(
          "thead",
          undefined,
          el(
            "tr",
            undefined,
            el("th", { scope: "col" }, "Package"),
            el("th", { scope: "col" }, "License"),
            el("th", { scope: "col" }, "Role"),
          ),
        ),
        el("tbody", undefined, ...depRows),
      ),
    ),
    el(
      "div",
      { class: "row" },
      el("span", { class: "small muted" }, "Quick Help topics:"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-encryption" }, "Encryption & Deniability"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-metadata" }, "Metadata & Profiles"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-tor" }, "Tor & I2P Guide"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-offline" }, "Offline Verification"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-limitations" }, "Security Limitations"),
    ),
  );

  // Wire the quick topic buttons
  const quickButtons = depsCard.querySelectorAll<HTMLButtonElement>("button.btn[data-help-anchor]");
  for (const btn of quickButtons) {
    const anchor = btn.getAttribute("data-help-anchor");
    if (anchor) {
      btn.addEventListener("click", () => onHelp(anchor));
    }
  }

  return el(
    "div",
    { class: "stack" },
    header,
    archCard,
    cryptoCard,
    deniablePolicyCard,
    carrierMetaCard,
    threatCard,
    torI2pCard,
    offlineCard,
    depsCard,
  );
}
