# Security Policy — GhostEnvelope

## Supported Versions

| Version | Status | Notes |
| --- | --- | --- |
| `2.x` (`main`, active development) | Active | `GENV` v1 + `GENV` v2 Ephemeral Deniable Envelopes, PNG/BMP/JPEG carriers, standalone extractor |
| `1.0.0-alpha.1` | Maintenance (wire-compatible) | `GENV` v1 envelopes remain 100% supported by `2.x` |

> [!IMPORTANT]
> **Independent External Professional Security Audit Status:**  
> GhostEnvelope undergoes automated CI checks, known-answer cryptographic vector testing (RFC 9106, RFC 9180, NIST SP 800-38D), differential verification, seeded fuzz campaigns, stress testing, and internal AI-assisted red-team/blue-team security reviews. **GhostEnvelope has NOT yet completed an independent external professional cryptographic audit by a third-party security firm.** Do not rely on it as certified software for life-safety or nation-state-critical secrets until an independent external professional audit is completed and published.

---

## Security Properties vs. Explicit Non-Guarantees

### Verified Design Properties
- **100% Client-Side, Zero Backend:** All encryption, decryption, steganography, image resizing/cropping, metadata inspection, and GhostPay verification run locally inside the browser with `connect-src 'none'`.
- **Standardized Primitives:** Uses `AES-256-GCM` (Web Crypto + bit-identical `@noble/ciphers` fallback), `XChaCha20-Poly1305`, RFC 9106 `Argon2id` (bounded parameters), RFC 9180 `HPKE Base (X25519)`, and explicit 32-byte CMT-4 `keyCommit` tags. Zero custom cryptographic primitives.
- **Zero-Storage-Write Default:** Standard password-portable and timestamp-only envelopes perform zero browser storage writes. Opt-in local expiration counters and persistent device-bound key retention are strictly isolated to a single audited module (`src/policy-store/`, emitted into `assets/policy-store-*.js`) storing only opaque IDs, counters, and random wrapping keys — never plaintext payloads, passwords, or filenames.
- **Tor Browser & I2P Friendly:** Zero WebAssembly, zero Canvas `getImageData()`, zero remote fonts or CDN scripts, strictly relative asset paths (`./`), and full fallback when `crypto.subtle` is absent on HTTP-only `.i2p` origins.
- **Safe Metadata Defaults:** Strips GPS coordinates, device serial numbers, MakerNotes, and embedded thumbnails by default, and never fabricates cryptographic provenance or device attestations.

### Explicit Non-Guarantees (Read Carefully)
1. **Steganography Is NOT Undetectable:** Pixel-domain LSB (PNG/BMP) and DCT AC magnitude-LSB (JPEG) leave statistical signatures detectable by steganalysis, and platform recompression/resizing destroys embedded data.
2. **Deniability Is NOT VeraCrypt-Equivalent Against Forensics or Multiple Snapshots:** `GENV` v2 provides single-snapshot computational indistinguishability between 1-message and 2-message envelopes, but cannot defend against comparison with original cover images, two file snapshots, or compromised endpoint RAM/storage forensics.
3. **Offline Expiration Is Best-Effort:** No offline client-side app can prevent a recipient who controls the device, system clock, OS backups, or file copies from reopening a password-portable file. Device-bound mode destroys local decodability when the local Device Wrapping Key (`DWK`) is deleted (subject to OS/profile backup limits).
4. **No Protection Against Compromised Endpoints or Hosting:** No web app can protect against malicious browser extensions, OS keyloggers, rootkits, or a compromised web host serving backdoored JavaScript. High-risk users should download, verify `SHA256SUMS.txt`, and run the deterministic offline distribution archive locally over `127.0.0.1`.
5. **Best-Effort JavaScript Memory Clearing:** GhostEnvelope wipes typed-array buffers with `.fill(0)` on exit and session clear, but JavaScript string immutability and garbage collection prevent guaranteed physical RAM erasure.
6. **Non-Secure HTTP AES Timing Caveat:** On HTTP-only origins (such as `http://*.i2p/`) where `crypto.subtle` is unavailable, `AES-256-GCM` uses pure-JS `@noble/ciphers/aes.js`, which is not hardware constant-time; `XChaCha20-Poly1305` is available as a constant-time pure-JS alternative.

---

## Verifying Offline Releases

1. Download `ghostenvelope-offline.tar.gz` (or `.zip`) and `SHA256SUMS.txt`.
2. Verify checksums locally before extracting:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
3. Serve locally on loopback without external network access:
   ```bash
   python3 -m http.server 8080 --bind 127.0.0.1
   ```
4. Open `http://127.0.0.1:8080/` (full app) or `http://127.0.0.1:8080/extract.html` (standalone extractor).

> [!TIP]
> **Self-Hosted & I2P Reverse-Proxy Framing Headers:** Because static `<meta http-equiv="Content-Security-Policy">` cannot enforce `frame-ancestors` per W3C CSP3 (and GitHub Pages does not allow custom HTTP response headers), GhostEnvelope enforces a fail-closed JavaScript top-frame clickjacking guard on both `index.html` and `extract.html`. Operators self-hosting GhostEnvelope (including behind an I2P eepsite reverse proxy) should additionally configure HTTP response headers `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`.

---

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on `https://github.com/djshellshoxxx/ghostenvelope/security/advisories/new` (do **not** open public issues containing unpatched exploit PoCs).

Include:
- Affected component, commit SHA, and browser/OS version.
- Minimal synthetic reproduction steps or test vector (never include real user secrets).
- Observed vs. expected security invariant violation.
