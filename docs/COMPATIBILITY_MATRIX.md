# GhostEnvelope Browser, OS, Tor & I2P Compatibility Qualification Matrix

**Status:** `2.0.0-alpha.1` passed automated Linux browser qualification on `main` (`40eee395`, PR #13); physical OS/device tests and real Tor/I2P remain unverified.
**Strict Honesty Policy:** Unavailable OS/device/browser combinations are explicitly marked **`UNVERIFIED (Environment Unavailable)`** — never fabricated or marked passed. Playwright WebKit on Linux is explicitly distinguished from real macOS/iOS Safari. Invalid combinations (Safari on Windows/Android, official Tor Browser on iOS) are marked **`N/A (Not Officially Supported by Vendor)`**. GhostEnvelope has **NOT** undergone an independent external third-party human cryptographic firm audit.

---

## 1. Environment Inventory Available in Automated CI / Sandbox

| Runner Environment | OS | Available Engines / Simulators | Unavailable Real Environments (Must Remain Unverified) |
| --- | --- | --- | --- |
| Historical local devbox (Phases 1–6 & Wave 2) | Linux (`Ubuntu 24.04 x86_64`) | Playwright (`Chromium 159.0.8154.6`, `Firefox 159.0`, `WebKit 27.2` Linux WPE/GTK); Node.js `22` (`.nvmrc`); Python `3.12` loopback server; ordinary Playwright E2E plus selected Tor-related test shims (see section 3); simulated I2P non-secure HTTP (`http://127.0.0.1:<port>/i2p-subpath/ghostenvelope/`, `crypto.subtle`, `caches`, and `crypto.randomUUID` removed in both window and worker realms; `navigator.clipboard` and `navigator.locks` removed in the window; zero external requests) | Real Windows hosts, real macOS Safari, real iOS/iPadOS devices, real Android devices, real Tor Browser desktop/Android binaries, live I2P router + eepsite HTTP proxy |
| GitHub Actions `ubuntu-latest` (Dec 17, 2026; exact `main` `40eee395`, PR #13; supersedes Dec 10 `059c8729` / `48536478255` alpha baseline) | Ubuntu `26.04.1` LTS x86_64, image `ubuntu-26.04` | Playwright Chromium `151.0.7922.34`, Firefox `153.0`, WebKit `26.5` (Linux, not Safari); Node.js `22`; selected Tor-related test shims (see section 3) and simulated I2P HTTP | Same physical OS/device and real Tor/I2P gaps as above |

The [exact-main hosted browser job (`50018606585`)](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585/job/154185975357) recorded `13/13` strict-CSP PNG worker checks × 3 engines (`test:browser`) and `17` E2E suites × 3 engines (`E2E_BROWSERS=all npm run test:e2e`), including Chromium-created PNG/BMP/JPEG extracted by Firefox and WebKit, and both `.tar.gz`/`.zip` offline archives booting and running Extract/Decrypt across Chromium `151.0.7922.34`, Firefox `153.0`, and Linux WebKit `26.5`. The older engine versions above describe the historical local lane, not this hosted run (and the Dec 10, 2026 `059c8729` / `48536478255` run is the superseded alpha baseline). The [exact-main Node job (`50018606585`)](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585/job/154185975970) recorded `627/627` tests in `36/36` files, including `8/8` v2 stress cases, AST boundaries (`89` files), `check:licenses` (`4` pinned runtime packages), `check:dist` (`16` artifacts, `0` orphans, `2` HTML CSP+transitive SRI, `1` isolated `policy-store` chunk), `13` staged files in `MANIFEST.sha256`, 2-pass determinism, `0` npm audit vulns, and `0` secret matches.

---

## 2. Operating System × Browser Matrix

### 2.1 Linux

| Browser | Engine / Version Verified | Target Status | v1 Baseline (`bbb1768`) | v2 Qualification Status (`2.0.0-alpha.1`) | Verified Coverage & Notes |
| --- | --- | --- | --- | --- | --- |
| **Chromium** | Playwright Linux Chromium `159.0.8154.6` (historical), `151.0.7922.34` (hosted) | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 13/13 strict-CSP worker + `17` E2E suites) | Full v2 E2E: PNG/BMP/JPEG Create/Extract, deniable dual-compartment, resize + export profiles + GPS/`key-guard` inspector, `.gekey` recovery, keyed stego, `GEAR`, H1 orphan cleanup, composable expiration, `Open -> GhostPay` handoff, standalone `extract.html` + paste import, single-use + 2-tab CAS race + cross-tab revocation + session-only reload/bfcache wipe, selected Tor-related shims (see section 3), window + worker-realm I2P HTTP subpath sim (incl. `XChaCha20-Poly1305` switch), live `securitypolicyviolation` (`0` violations) & transitive SHA-384 SRI tag checks, modal Tab/Escape/Clear-Session + dropzone + theme `aria-pressed` WCAG 2.2 AA, tampered `.gpr.json` rejection, 320px/375px mobile layout (`<= 2px` overflow) + `>= 44px` touch targets, iframe clickjacking guard (`index.html` & `extract.html`), dual `.tar.gz`/`.zip` offline boot (`MANIFEST.sha256`) + Extract/Decrypt, 0 external requests |
| **Google Chrome** | Real branded Chrome binary | Unverified in sandbox | `UNVERIFIED (Environment Unavailable)` | `UNVERIFIED (Environment Unavailable)` | Shares Blink/V8 with Chromium, but branded Google Chrome binary is not installed in sandbox/CI |
| **Mozilla Firefox** | Playwright Linux Firefox `159.0` (historical), `153.0` (hosted) | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 13/13 strict-CSP worker + `17` E2E suites) | Full v2 E2E suite (`17` suites) + cross-browser PNG/BMP/JPEG interop (Chromium <-> Firefox) + live CSP/transitive SRI + modal/dropzone/theme/320px WCAG + selected Tor-related shims (see section 3) + worker-realm I2P HTTP sim + offline `.tar.gz`/`.zip` Extract/Decrypt + 0 external requests |
| **WebKit (Linux WPE/GTK)** | Playwright Linux WebKit `27.2` (historical), `26.5` (hosted) | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 13/13 strict-CSP worker + `17` E2E suites) | **NOT real macOS/iOS Safari** — verifies WebKit engine parity on Linux, full v2 E2E (`17` suites), cross-browser PNG/BMP/JPEG interop, live CSP/transitive SRI, WCAG modal/dropzone/theme, worker-realm Tor & I2P HTTP sim, 320px/375px layout + `>= 44px` touch targets, offline `.tar.gz`/`.zip` Extract/Decrypt, 0 external requests |
| **Tor Browser (Linux)** | Real Tor Browser binary | Manual / External QA | `UNVERIFIED (Real Binary Unavailable)` | **Selected Playwright shims passed**; real binary `UNVERIFIED (Environment Unavailable)` | Real Tor Browser settings and routing were not exercised. See section 3 for the exact shim coverage |

### 2.2 Cross-Browser Interoperability Matrix (Verified in `scripts/e2e-app.mjs`)

Historical local runs are listed first. The hosted run was checked separately from its own logs.

| Creator Browser (Linux Playwright) | Extractor Browser (Linux Playwright) | Carrier Formats Verified | Envelope Features Verified | Result |
| --- | --- | --- | --- | --- |
| Chromium `159.0.8154.6` | Firefox `159.0` | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`) | `GENV` v2 AES-256-GCM deniable dual-compartment, custom resize (`320×240`) + metadata profile + standalone `extract.html` | **PASSED** |
| Chromium `159.0.8154.6` | WebKit `27.2` (Linux) | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`) | `GENV` v2 AES-256-GCM deniable dual-compartment, custom resize (`320×240`) + metadata profile + standalone `extract.html` | **PASSED** |
| Firefox `159.0` & WebKit `27.2` | Self-engine round-trip + Node KATs | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`), `.genv` v1/v2 | Ordinary self-engine Create/Extract; separate Tor-related and simulated I2P scenarios have narrower coverage (sections 3–4) | **PASSED** |
| Chromium `151.0.7922.34` (hosted) | Firefox `153.0` and WebKit `26.5` (Linux, hosted) | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`) | Chromium-created v2 carriers opened by both other engines in [exact-main hosted E2E](https://github.com/djshellshoxxx/ghostenvelope/actions/runs/50018606585/job/154185975357) | **PASSED** |


### 2.3 Windows

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner in sandbox/CI |
| **Chromium (Windows)** | `UNVERIFIED (Environment Unavailable)` | Windows reserved filename protection (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`) & CRLF PNG metadata normalization unit-tested in Node |
| **Mozilla Firefox (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner |
| **Safari (Windows)** | `N/A (Not Officially Supported by Vendor)` | Apple discontinued Safari for Windows; not applicable |
| **Tor Browser (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner |

### 2.4 macOS

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Chromium (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Mozilla Firefox (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Safari (macOS)** | `UNVERIFIED (Environment Unavailable)` | Playwright Linux WebKit tests engine parity only (historical `27.2`; hosted `26.5`) and is **NOT** counted as real macOS Safari |
| **Tor Browser (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |

### 2.5 iOS & iPadOS

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Safari (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Responsive 375×812 layout & touch targets verified in Playwright WebKit; real iOS WebKit unverified |
| **Chrome (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Uses iOS WebKit; unverified on real device |
| **Firefox (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Uses iOS WebKit; unverified on real device |
| **Official Tor Browser (iOS / iPadOS)** | `N/A (Not Officially Supported by Vendor)` | Tor Project does not ship official Tor Browser on iOS (Onion Browser is third-party) |

### 2.6 Android

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (Android)** | `UNVERIFIED (Environment Unavailable)` | Mobile 375×812 viewport verified in Chromium; real Android unverified |
| **Chromium-based browsers (Android)** | `UNVERIFIED (Environment Unavailable)` | No Android device/emulator in sandbox |
| **Mozilla Firefox (Android)** | `UNVERIFIED (Environment Unavailable)` | No Android device/emulator in sandbox |
| **Safari (Android)** | `N/A (Not Officially Supported by Vendor)` | Apple Safari does not exist on Android |
| **Tor Browser (Android)** | `UNVERIFIED (Environment Unavailable)` | Pure-JS `mobile-tor` Argon2id preset (`19 MiB, t=2`) designed for mobile Tor without WASM; real Android Tor binary unverified |

---

## 3. Tor Browser Security Levels Matrix (Phase 14 & Wave 2)

The [Tor Project security-level descriptions](https://support.torproject.org/tor-browser/features/security-levels/) describe the real browser. Automated Playwright runs use Linux Chromium, Firefox, and Linux WebKit, not Tor Browser or the Tor network. Their tests cover the behaviors listed below, not the complete Tor Browser security profile.

| Tor Browser level | Tor Project description (summary) | Automated Playwright evidence | Real Tor Browser |
| --- | --- | --- | --- |
| **Standard** | Default level; JavaScript is enabled. | **Baseline only:** ordinary Playwright full E2E (`17` suites × 3 engines), including PNG/BMP/JPEG Create/Extract, deniable dual-compartment, `.gekey`, keyed stego, `GEAR`, composable expiration, GhostPay handoff, and mobile 320px/375px + `>= 44px` touch targets. No Tor-specific Standard profile or routing was tested. | `UNVERIFIED` |
| **Safer** | Restricts some web features; notably blocks JavaScript on non-HTTPS sites. | **Expanded shim passed (all 3 engines):** removed `WebAssembly` and `OffscreenCanvas` in both window and worker realms and blocked Canvas `getImageData()`/`toDataURL()`/`toBlob()` in the page. Verified offline `GENV` v2 **PNG (X25519 HPKE)**, **BMP (deniable dual-compartment `mobile-tor` Argon2id)**, **JPEG (`mobile-tor` Argon2id)**, and standalone `extract.html` extraction with zero new HTTP hits and zero external requests. JIT settings and actual Tor Safer/NoScript non-HTTPS blocking were not exercised by this shim (note: offline loopback `http://127.0.0.1:8080/` requires a standard offline/air-gapped browser because Tor Safer blocks JS on plain-HTTP and Tor routes via SOCKS). | `UNVERIFIED` |
| **Safest** | Disables JavaScript by default on all sites and restricts additional features. | **JS-disabled check passed (all 3 engines):** Playwright disabled JavaScript and confirmed the `<noscript>` guidance on both `index.html` and `extract.html`. Client-side cryptography cannot execute when scripts are disabled. This was not a full Safest profile test. | `UNVERIFIED` |

---

## 4. I2P Static Hosting Compatibility Matrix (`http://*.i2p/`, Phase 15 & Wave 2)

| Requirement | Architecture & Code Guarantee | Automated Simulation Result (`scripts/e2e-app.mjs`) | Live I2P Router / Eepsite Status |
| --- | --- | --- | --- |
| Zero clearnet / external runtime requests | `connect-src 'none'`, all JS/CSS/SVG assets bundled locally, zero CDNs/fonts/analytics | **PASSED** (`check:dist` + 0 external requests across all 3 browsers) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| Relative asset paths & configurable base path | Vite `base: "./"` across `index.html` and `extract.html`; exact CSP parser explicitly forbids `upgrade-insecure-requests` | **PASSED** — served from nested plain HTTP subpath `/i2p-subpath/ghostenvelope/` across Chromium, Firefox, WebKit | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| HTTP-only non-secure context (`isSecureContext === false`) | `crypto.subtle` absent -> bit-identical pure-JS `@noble/ciphers/aes.js` AES-256-GCM fallback with prominent Create-view timing notice & one-click `Switch to XChaCha20-Poly1305` CTA; `navigator.clipboard` absent -> fallback copy (`focus({ preventScroll: true })` + `setSelectionRange`) + `paste` image import; `navigator.locks`, `caches`, `crypto.randomUUID` never required; single-snapshot worker boot watchdog -> in-process fallback | **PASSED** across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` with `crypto.subtle`, `caches`, and `crypto.randomUUID` removed in window + worker realms and `navigator.clipboard`/`navigator.locks` removed in window: verified full `GENV` v2 Create + Extract across **PNG (AES-256-GCM device-bound single-use)**, **BMP (`XChaCha20-Poly1305` via one-click switch CTA)**, **JPEG**, and clipboard copy fallback (`document.execCommand('copy')` exact plaintext capture) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| `localStorage` on HTTP-only I2P | Works identically on `http://*.i2p/` origins; fails closed (`STORAGE_UNAVAILABLE`) if blocked by browser privacy settings | **PASSED** in non-secure-context E2E + throwing-storage unit tests | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| Reverse-proxy framing protection | Client-side top-frame JS guard in `index.html` & `extract.html` (active when JS runs); self-hosted/I2P proxies advised in `SECURITY.md` to emit HTTP `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` | **PASSED** (iframe clickjacking guard verified on BOTH `index.html` and `extract.html` across all 3 browsers) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
