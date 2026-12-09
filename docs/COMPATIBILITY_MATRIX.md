# GhostEnvelope Browser, OS, Tor & I2P Compatibility Qualification Matrix

**Status:** Living Qualification Ledger (Updated at Phase 0; Populated with Exact Verified Results in Phases 13–15 & 18)  
**Strict Honesty Policy:** Unavailable OS/device/browser combinations are explicitly marked **`UNVERIFIED (Environment Unavailable)`** — never fabricated or marked passed. Playwright WebKit on Linux is explicitly distinguished from real macOS/iOS Safari. Invalid combinations (Safari on Windows/Android, official Tor Browser on iOS) are marked **`N/A (Not Officially Supported by Vendor)`**.

---

## 1. Environment Inventory Available in Automated CI / Sandbox

| Runner Environment | OS | Available Engines / Simulators | Unavailable Real Environments (Must Remain Unverified) |
| --- | --- | --- | --- |
| Local Devbox & GitHub Actions `ubuntu-latest` | Linux (`Ubuntu 24.04 x86_64`) | Playwright `1.62.1`: Chromium, Firefox, WebKit (WPE/GTK Linux); Node.js `22`; Python `3.12` loopback server; simulated Tor Safer (`WebAssembly=undefined`, Canvas readback blocked, offline); simulated Tor Safest (JS disabled); simulated I2P non-secure HTTP (`crypto.subtle=undefined`, `navigator.clipboard=undefined`, `navigator.locks=undefined`, zero external requests) | Real Windows hosts, real macOS Safari, real iOS/iPadOS devices, real Android devices, real Tor Browser desktop/Android binaries, live I2P router + eepsite proxy |

---

## 2. Operating System × Browser Matrix

*(v1 baseline passed across Linux Playwright Chromium, Firefox, and WebKit at `bbb1768`; v2 entries will be updated with exact version strings, commit SHAs, and pass/fail logs during Phases 13–15.)*

### 2.1 Linux

| Browser | Engine / Harness | Target Status | v1 Baseline (`bbb1768`) | v2 Qualification Status | Notes |
| --- | --- | --- | --- | --- | --- |
| **Chromium** | Playwright Linux Chromium | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | *Pending Phase 13–15* | Full E2E, PNG/BMP/JPEG, v1/v2 deniable, `extract.html`, offline, Tor Safer sim, I2P HTTP sim, mobile 375×812 |
| **Google Chrome** | Real branded Chrome binary | Unverified in sandbox | `UNVERIFIED (Environment Unavailable)` | `UNVERIFIED (Environment Unavailable)` | Shares Blink/V8 with Chromium, but branded Chrome binary not installed in sandbox |
| **Mozilla Firefox** | Playwright Linux Firefox | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | *Pending Phase 13–15* | Full E2E + cross-browser interop against Chromium & WebKit |
| **WebKit (Linux WPE/GTK)** | Playwright Linux WebKit | Automated CI Gate | **PASSED** (`ci` run `48249843718`) | *Pending Phase 13–15* | **NOT real Safari** — tests WebKit engine parity, layout, `FileReader` fallback, offline route-abort |
| **Tor Browser (Linux)** | Real Tor Browser binary | Manual / External QA | `UNVERIFIED (Real Binary Unavailable)` | *Simulated Standard/Safer/Safest automated; Real binary `UNVERIFIED`* | Zero WASM, zero Canvas `getImageData`, `<noscript>` Safest notice verified in Playwright |

### 2.2 Windows

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner in sandbox/CI |
| **Chromium (Windows)** | `UNVERIFIED (Environment Unavailable)` | Windows reserved filename protection (`CON`, `NUL`, `COM1..9`, `LPT1..9`) unit-tested in Node |
| **Mozilla Firefox (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner |
| **Safari (Windows)** | `N/A (Not Officially Supported by Vendor)` | Apple discontinued Safari for Windows; not applicable |
| **Tor Browser (Windows)** | `UNVERIFIED (Environment Unavailable)` | No Windows runner |

### 2.3 macOS

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Chromium (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Mozilla Firefox (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |
| **Safari (macOS)** | `UNVERIFIED (Environment Unavailable)` | Playwright Linux WebKit tests engine parity only and is NOT counted as real macOS Safari |
| **Tor Browser (macOS)** | `UNVERIFIED (Environment Unavailable)` | No macOS runner |

### 2.4 iOS & iPadOS

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Safari (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Responsive 375×812 layout & touch targets checked in Playwright WebKit; real iOS WebKit unverified |
| **Chrome (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Uses iOS WebKit; unverified on real device |
| **Firefox (iOS / iPadOS)** | `UNVERIFIED (Environment Unavailable)` | Uses iOS WebKit; unverified on real device |
| **Official Tor Browser (iOS / iPadOS)** | `N/A (Not Officially Supported by Vendor)` | Tor Project does not ship official Tor Browser on iOS (Onion Browser is third-party) |

### 2.5 Android

| Browser | Qualification Status | Notes |
| --- | --- | --- |
| **Google Chrome (Android)** | `UNVERIFIED (Environment Unavailable)` | Mobile 375×812 viewport checked in Chromium; real Android unverified |
| **Chromium-based browsers (Android)** | `UNVERIFIED (Environment Unavailable)` | No Android device/emulator in sandbox |
| **Mozilla Firefox (Android)** | `UNVERIFIED (Environment Unavailable)` | No Android device/emulator in sandbox |
| **Safari (Android)** | `N/A (Not Officially Supported by Vendor)` | Apple Safari does not exist on Android |
| **Tor Browser (Android)** | `UNVERIFIED (Environment Unavailable)` | Pure-JS `mobile-tor` Argon2id preset (`19 MiB, t=2`) designed for mobile Tor without WASM |

---

## 3. Tor Browser Security Levels Matrix

| Tor Security Level | Expected Functionality | Automated Verification Strategy | Real Tor Binary Status |
| --- | --- | --- | --- |
| **Standard** | Full functionality (Create, Extract, PNG/BMP/JPEG, Deniable v2, Expiration, GhostPay, Help, Offline) | Playwright Firefox & Chromium default profile + 0 external network requests + offline mode | `UNVERIFIED (Real Binary Unavailable)` |
| **Safer** (WASM disabled, JIT disabled, Canvas `getImageData` poisoned) | **Full functionality preserved** — zero WASM, zero Canvas `getImageData`, pure-JS `@noble/*` + `pako` + pure-TS PNG/BMP/JPEG/EXIF; KDF timeout scaled to 180s for non-JIT execution | Playwright simulation: `globalThis.WebAssembly = undefined`, `CanvasRenderingContext2D.prototype.getImageData` throws, zero network requests, full Create/Extract/PNG/BMP/JPEG round-trip | `UNVERIFIED (Real Binary Unavailable)` |
| **Safest** (JavaScript completely disabled) | **No local crypto execution possible** (client-side app requires JS; no backend fallback). Displays accessible `<noscript>` guidance explaining offline `127.0.0.1` option without pressuring user to lower global security | Playwright `javaScriptEnabled: false` verification on BOTH `index.html` and `extract.html` confirming visible accessible `<noscript>` banner & zero remote requests | `UNVERIFIED (Real Binary Unavailable)` |

---

## 4. I2P Static Hosting Compatibility Matrix (`http://*.i2p/`)

| Requirement | Architecture & Code Guarantee | Automated Verification Strategy | Live I2P Router Status |
| --- | --- | --- | --- |
| Zero clearnet / external runtime requests | `connect-src 'none'`, all assets bundled locally, zero CDNs/fonts/analytics | `check:dist` + Playwright 0 external requests | `UNVERIFIED (No Live I2P Router in Sandbox)` |
| Relative asset paths & configurable base path | Vite `base: "./"` across `index.html` and `extract.html`; no `upgrade-insecure-requests` | Serve from nested path `/i2p-subpath/ghostenvelope/` over plain HTTP | Simulated in Phase 15 |
| HTTP-only non-secure context (`isSecureContext === false`) | `crypto.subtle` absent -> transparent bit-identical `@noble/ciphers/aes.js` AES-256-GCM fallback (pure-JS timing caveat explicitly disclosed; `XChaCha20-Poly1305` recommended option); `navigator.clipboard` absent -> fallback copy + `paste` image import; `navigator.locks` & `crypto.randomUUID` never used; 10s online worker boot watchdog | Playwright E2E explicitly deleting `crypto.subtle`, `navigator.clipboard`, `navigator.locks`, `caches`, `crypto.randomUUID` and executing full v2 Create + Extract + PNG/BMP/JPEG + Device-Bound Policy round-trip | Simulated in Phase 15 |
| `localStorage` on HTTP-only I2P | Works identically on `http://*.i2p/` origins; fails closed (`STORAGE_UNAVAILABLE`) if blocked by privacy settings | Verified in non-secure-context E2E + throwing-storage tests | Simulated in Phase 15 |
