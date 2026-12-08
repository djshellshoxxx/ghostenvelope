# Threat model and security controls

**Status:** initial security review baseline. Not a penetration test or independent audit.

## Assets and actors

Assets: private invoice/payment data, messages, passwords, recipient secret keys, encrypted packets, safe carrier rendering, and correct invoice import. Actors: sender, intended recipient, external media/file-transfer platform, malicious file supplier, compromised host/client, compromised static website distribution, network observer and steganalysis analyst.

## Security goals

- Preserve payload confidentiality against someone possessing only the exported carrier, subject to password entropy / recipient private-key security.
- Detect wrong-key, modified encrypted packet and authenticated-header manipulation.
- Prevent code execution, XSS, decompression bombs, excessive CPU/RAM, zip-slip/path traversal and dangerous file previews from untrusted media or decrypted payloads.
- Prevent embedded payment requests from bypassing GhostPay's payment approval and signing process.
- Minimize browser-side metadata storage and unintentional network requests.

## Threat/mitigation matrix

| Threat | Control | Required qualification |
| --- | --- | --- |
| Carrier seized | Independently vetted AEAD; strong password/key mode | Known-answer vectors, misuse analysis |
| Detectable stego pattern | Evaluate distortion/steganalysis; make no undetectability claim | Baseline classifier evaluation; report failure |
| Media recompression | Warn before export; local verification; preserve exact bytes | Transform/corruption tests |
| Phishing invoice | Trust labels + explicit review + GhostPay native checks | Tampered recipient/chain/amount fixture |
| Untrusted PNG | Bounded parser and decoder; strict supported subset | Fuzz, differential parser, resource bombs |
| Hostile decrypted content | Treat as bytes, escape text, disallow active previews | XSS/SVG/HTML and filename cases |
| Wrong password oracle | Uniform authenticated-failure response | Negative/side-channel review |
| KDF resource exhaustion | Bound public parameters before KDF allocation | Property/fuzz limit tests |
| Secret leakage | No telemetry/logs/history by default; CSP | Automated network and storage inspection |
| Supply-chain compromise | Pinned deps, SBOM, lockfiles, audit, signed releases | Reproducible release CI |
| Malicious web delivery | Reproducible downloaded/offline build; CSP; integrity checks | Release provenance review |
| Recipient key substitution | Out-of-band key fingerprint verification UI | Key authenticity UX and red-team tests |
| Replay/re-shared file | Explicit user review, duplicates advisory; no auto-pay | Duplicate/replay tests |
| Browser memory remnants | Scoped lifetime and best-effort wiping; no guarantee of GC erasure | Memory/lifecycle review |
| Network correlation | Offline use and Tor-compatible distribution; external transfer risk warning | Tor Browser leakage smoke tests |

## Trust boundaries

1. Uploaded media and payload files are completely untrusted.
2. The static distribution origin is part of the trust base; a malicious update may read input before encryption.
3. A password or recipient public key provided by a third party is untrusted until confirmed.
4. Authenticated ciphertext may carry malicious *plaintext* once opened; decryption does not make attachments safe.
5. GhostPay validates its own imports and authorizes its own transactions.
6. Third-party delivery channels may retain files and metadata; GhostEnvelope cannot delete them or make them anonymous.

## Privacy defaults

- No analytics, tracking pixels, external requests, public user identifiers, remote assets, cloud backups, or unrequested clipboard writes.
- No persistence of secrets or decrypted payloads by default; no service-worker caching of user content.
- No hidden collection of EXIF/metadata. Offer explicit local inspection and user-controlled sanitization; clearly distinguish lossy re-encoding and unsupported preservation guarantees.
- Never label a file anonymous, invisible, untraceable, self-destructing or unbreakable.

## Security release gate

Required: reviewed crypto composition, specification freeze, red-team review, static analysis, dependency/licenses/SBOM, fuzzing with seeded corpus and hard resource caps, browser CSP/network audits, documented limitations and remediation of critical/high findings. Release notes must separate implemented, tested, independent-review-pending, and production-qualified claims.
