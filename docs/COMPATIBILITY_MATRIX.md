# GhostEnvelope Browser, OS, Tor & I2P Compatibility Qualification Matrix

**Status:** `2.0.0-alpha.1` Qualified (`feat/ge-v2-final-hardening-audit` Phases 1–6 — Automated Multi-Browser, Cross-Browser, Worker-Realm Tor/I2P Shims, CSP/SRI & WCAG 2.2 AA Complete; Real Unavailable OS/Device/Binary Environments Explicitly Marked `UNVERIFIED`)  
**Strict Honesty Policy:** Unavailable OS/device/browser combinations are explicitly marked **`UNVERIFIED (Environment Unavailable)`** — never fabricated or marked passed. Playwright WebKit on Linux is explicitly distinguished from real macOS/iOS Safari. Invalid combinations (Safari on Windows/Android, official Tor Browser on iOS) are marked **`N/A (Not Officially Supported by Vendor)`**. GhostEnvelope has **NOT** undergone an independent external third-party human cryptographic firm audit.

---

## 1. Environment Inventory Available in Automated CI / Sandbox

| Runner Environment | OS | Available Engines / Simulators | Unavailable Real Environments (Must Remain Unverified) |
| --- | --- | --- | --- |
| Local Devbox & GitHub Actions `ubuntu-latest` | Linux (`Ubuntu 24.04 x86_64`) | Playwright (`Chromium 159.0.8154.6`, `Firefox 159.0`, `WebKit 27.2` Linux WPE/GTK); Node.js `22` (`.nvmrc`); Python `3.12` loopback server; window **and worker-realm** simulated Tor Standard / Safer (`WebAssembly=undefined`, Canvas `getImageData` blocked, offline) / Safest (`javaScriptEnabled=false`); simulated I2P non-secure HTTP (`http://127.0.0.1:<port>/i2p-subpath/ghostenvelope/`, `crypto.subtle`, `navigator.clipboard`, `navigator.locks`, `caches`, `crypto.randomUUID` removed in window & worker realms, zero external requests) | Real Windows hosts, real macOS Safari, real iOS/iPadOS devices, real Android devices, real Tor Browser desktop/Android binaries, live I2P router + eepsite HTTP proxy |

---

## 2. Operating System × Browser Matrix

### 2.1 Linux

| Browser | Engine / Version Verified | Target Status | v1 Baseline (`bbb1768`) | v2 Qualification Status (`2.0.0-alpha.1`) | Verified Coverage & Notes |
| --- | --- | --- | --- | --- | --- |
| **Chromium** | Playwright Linux Chromium `159.0.8154.6` | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 12/12 + `scripts/e2e-app.mjs`) | Full v2 E2E: PNG/BMP/JPEG Create/Extract, deniable dual-compartment, resize + export profiles + GPS/`key-guard` inspector, standalone `extract.html` + paste import, single-use + 2-tab CAS race + cross-tab revocation + session-only reload/bfcache wipe, window + worker-realm Tor Standard/Safer/Safest sim, window + worker-realm I2P HTTP subpath sim, live `securitypolicyviolation` (`0` violations) & SHA-384 SRI tag checks, modal Tab/Escape/Clear-Session + dropzone + theme `aria-pressed` WCAG 2.2 AA, tampered `.gpr.json` rejection, 375×812 mobile layout (`<= 2px` overflow), iframe clickjacking guard (`index.html` & `extract.html`), dual `.tar.gz`/`.zip` offline boot (`MANIFEST.sha256`), 0 external requests |
| **Google Chrome** | Real branded Chrome binary | Unverified in sandbox | `UNVERIFIED (Environment Unavailable)` | `UNVERIFIED (Environment Unavailable)` | Shares Blink/V8 with Chromium, but branded Google Chrome binary is not installed in sandbox/CI |
| **Mozilla Firefox** | Playwright Linux Firefox `159.0` | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 12/12 + `scripts/e2e-app.mjs`) | Full v2 E2E suite + cross-browser PNG/BMP/JPEG interop (Chromium <-> Firefox) + live CSP/SRI + modal/dropzone/theme WCAG + worker-realm Tor Standard/Safer/Safest sim + worker-realm I2P HTTP sim + 0 external requests |
| **WebKit (Linux WPE/GTK)** | Playwright Linux WebKit `27.2` | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | **PASSED** (`test:browser` 12/12 + `scripts/e2e-app.mjs`) | **NOT real macOS/iOS Safari** — verifies WebKit engine parity (`Version/27.2 Safari/605.1.15` WPE/GTK), full v2 E2E, cross-browser PNG/BMP/JPEG interop, live CSP/SRI, WCAG modal/dropzone/theme, worker-realm Tor & I2P HTTP sim, 375×812 layout, 0 external requests |
| **Tor Browser (Linux)** | Real Tor Browser binary | Manual / External QA | `UNVERIFIED (Real Binary Unavailable)` | **Simulated Standard/Safer/Safest PASSED**; Real binary `UNVERIFIED (Environment Unavailable)` | Zero WASM, zero Canvas `getImageData` (enforced across window + worker scopes), `<noscript>` Safest notice verified across Chromium/Firefox/WebKit; real Tor Browser binary must be verified externally |

### 2.2 Cross-Browser Interoperability Matrix (Verified in `scripts/e2e-app.mjs`)

| Creator Browser (Linux Playwright) | Extractor Browser (Linux Playwright) | Carrier Formats Verified | Envelope Features Verified | Result |
| --- | --- | --- | --- | --- |
| Chromium `159.0.8154.6` | Firefox `159.0` | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`) | `GENV` v2 AES-256-GCM deniable dual-compartment, custom resize (`320×240`) + metadata profile + standalone `extract.html` | **PASSED** |
| Chromium `159.0.8154.6` | WebKit `27.2` (Linux) | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`) | `GENV` v2 AES-256-GCM deniable dual-compartment, custom resize (`320×240`) + metadata profile + standalone `extract.html` | **PASSED** |
| Firefox `159.0` & WebKit `27.2` | Self-engine round-trip + Node KATs | PNG (`GES1`), BMP (`GES1`), JPEG (`GEJ1`), `.genv` v1/v2 | Full self-engine Create/Extract across Standard, worker-realm Tor Safer, and worker-realm I2P HTTP non-secure-context modes | **PASSED** |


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
| **Safari (macOS)** | `UNVERIFIED (Environment Unavailable)` | Playwright Linux WebKit `27.2` tests engine parity only and is **NOT** counted as real macOS Safari |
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

## 3. Tor Browser Security Levels Matrix (Phase 14)

| Tor Security Level | Functionality & Honest Constraints | Automated Simulation Result (`scripts/e2e-app.mjs`) | Real Tor Browser Binary Status |
| --- | --- | --- | --- |
| **Standard** | Full functionality (Create, Standalone Extract, PNG/BMP/JPEG, Deniable v2, Offline Expiration, Metadata Profiles/Inspector, GhostPay, Help, Offline) | **PASSED** across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` (0 external requests, offline route-abort after boot) | `UNVERIFIED (Real Binary Unavailable)` |
| **Safer** (WASM disabled, JIT disabled, Canvas `getImageData` blocked/poisoned) | **Full functionality preserved** — zero WASM, zero Canvas `getImageData`, pure-JS `@noble/*` + `pako` + pure-TS PNG/BMP/JPEG/EXIF; KDF timeout scaled for non-JIT execution | **PASSED** across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` with `WebAssembly = undefined` and `CanvasRenderingContext2D.prototype.getImageData` throwing (full Create + Extract + PNG/BMP/JPEG round-trip, 0 external requests) | `UNVERIFIED (Real Binary Unavailable)` |
| **Safest** (JavaScript completely disabled) | **No local crypto execution possible** (100% client-side app requires JS; zero backend fallback). Displays accessible `<noscript>` banner explaining local/offline options without pressuring users to weaken global Tor settings | **PASSED** across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` with `javaScriptEnabled: false` on BOTH `index.html` and `extract.html` (accessible `<noscript>` notice rendered, 0 remote requests) | `UNVERIFIED (Real Binary Unavailable)` |

---

## 4. I2P Static Hosting Compatibility Matrix (`http://*.i2p/`, Phase 15)

| Requirement | Architecture & Code Guarantee | Automated Simulation Result (`scripts/e2e-app.mjs`) | Live I2P Router / Eepsite Status |
| --- | --- | --- | --- |
| Zero clearnet / external runtime requests | `connect-src 'none'`, all JS/CSS/SVG assets bundled locally, zero CDNs/fonts/analytics | **PASSED** (`check:dist` + 0 external requests across all 3 browsers) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| Relative asset paths & configurable base path | Vite `base: "./"` across `index.html` and `extract.html`; no `upgrade-insecure-requests` | **PASSED** — served from nested plain HTTP subpath `/i2p-subpath/ghostenvelope/` across Chromium, Firefox, WebKit | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| HTTP-only non-secure context (`isSecureContext === false`) | `crypto.subtle` absent -> bit-identical pure-JS `@noble/ciphers/aes.js` AES-256-GCM fallback (pure-JS AES timing caveat explicitly disclosed; `XChaCha20-Poly1305` available); `navigator.clipboard` absent -> fallback copy + `paste` image import; `navigator.locks`, `caches`, `crypto.randomUUID` never required; `10 s` worker boot watchdog -> in-process fallback | **PASSED** across Chromium `159.0.8154.6`, Firefox `159.0`, WebKit `27.2` with `crypto.subtle`, `navigator.clipboard`, `navigator.locks`, `caches`, and `crypto.randomUUID` deleted before page load (full `GENV` v2 Create + Extract + PNG/BMP/JPEG + Device-Bound Policy round-trip) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| `localStorage` on HTTP-only I2P | Works identically on `http://*.i2p/` origins; fails closed (`STORAGE_UNAVAILABLE`) if blocked by browser privacy settings | **PASSED** in non-secure-context E2E + throwing-storage unit tests | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| Reverse-proxy framing protection | Client-side top-frame JS guard in `index.html` & `extract.html` (active when JS runs); self-hosted/I2P proxies advised in `SECURITY.md` to emit HTTP `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` | **PASSED** (iframe clickjacking guard verified on BOTH `index.html` and `extract.html` across all 3 browsers) | `UNVERIFIED (No Live I2P Router in Sandbox)` |
