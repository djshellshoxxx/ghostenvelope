# GhostEnvelope v2 Test, Fuzz, Stress & Qualification Plan

**Status:** Phase 0 Master Qualification Strategy (Phases 9–18)  
**Companion Specifications:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`CRYPTOGRAPHIC_SPEC.md`](CRYPTOGRAPHIC_SPEC.md), [`ENVELOPE_FORMAT.md`](ENVELOPE_FORMAT.md), [`EXPIRATION_POLICY.md`](EXPIRATION_POLICY.md), [`CARRIER_FORMATS.md`](CARRIER_FORMATS.md), [`METADATA_PROFILES.md`](METADATA_PROFILES.md), [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)

---

## 1. Automated Verification Pyramid

| Layer | Runner / Script | Minimum Release Gate |
| --- | --- | --- |
| **Static Hygiene & Boundaries** | `npm run typecheck`, `npm run lint`, `npm run check:boundaries`, `npm run check:licenses`, `npm run check:dist`, `npm audit --audit-level=moderate` | 0 TS errors, 0 ESLint errors, 0 boundary violations, exact 4 MIT/Zlib deps (`0` moderate+ vulns), strict CSP on ALL `dist-web/*.html`, `localStorage` isolated strictly to `assets/policy-store-*.js` |
| **Unit, KAT & Differential Tests** | `npm test` (`vitest run`) | 100% pass across all v1 (387 preserved) + v2 crypto/deniable/policy/metadata/PNG/BMP/JPEG/worker/UI suites |
| **Fuzz Testing (13 Harnesses)** | `npm test` (seeded `fast-check` + deterministic PRNG + minimized regression corpora) | `>= 25,000` seeded executions total across all 13 parser/codec/protocol surfaces; `0` crashes, `0` hangs, `0` OOM, `0` auth bypasses, `0` plaintext leaks |
| **Stress & Resource Budget Suite** | `tests/stress-v2.test.ts` + Playwright stress pass | Meets documented peak RAM, latency, cancellation, concurrency, storage-exhaustion, and worker-crash budgets below |
| **Multi-Browser & Interop E2E** | `E2E_BROWSERS=all npm run test:e2e` + `npm run test:browser` | Chromium, Firefox, WebKit: Create/Extract/Verify/GhostPay/Standalone `extract.html`, cross-browser create-in-A/extract-in-B across PNG/BMP/JPEG & `GENV` v1/v2, Tor Safer simulation, I2P HTTP non-secure-context simulation, 375×812 mobile & WCAG 2.2 AA |
| **Independent Security Audits** | Phase 9–10 Security/Bug Audit, Phase 16 Red-Team Audit, Phase 17 Blue-Team Verification | All release-blocking findings remediated with regression tests and independently verified; AI-assisted nature honestly disclosed |
| **Deployment & Offline Release** | `.github/workflows/ci.yml` + `.github/workflows/pages.yml` + `npm run build:offline` | Byte-reproducible `tar.gz`/`zip`, `sha256sum -c` pass, live GitHub Pages smoke checks on BOTH `index.html` and `extract.html` + `offline/SHA256SUMS.txt` |

---

## 2. Cryptographic & Protocol Verification Matrix

1. **Known-Answer Vectors:** RFC 9106 §5.3 Argon2id, RFC 9180 Appendix A.2.1 HPKE X25519, NIST SP 800-38D AES-256-GCM.
2. **3-Way Differential Parity:** Web Crypto `crypto.subtle` == `@noble/ciphers/aes.js` == Node.js OpenSSL `node:crypto` (including forced `crypto.subtle = undefined`).
3. **Clean-Room Independent Decoders:** Independent reference decoders for BOTH `GENV` v1 (`tests/independent-envelope-decoder.ts`) and `GENV` v2 (`tests/independent-v2-decoder.ts`).
4. **Deniability & Isolation Tests:**
   - World 0 (1-message) vs World 1 (confidential + decoy) produce identical byte sizes for the same bucket and statistically indistinguishable outer byte distributions.
   - Confidential password opens ONLY confidential message; decoy password opens ONLY decoy message; wrong password returns uniform `AUTHENTICATION_FAILED` without mutating or destroying either compartment or local policy state.
   - Identical confidential and decoy passwords rejected at seal time (`INVALID_KEY`).
   - Bit-flip tamper test on every header field, slot wrap byte, `keyCommit` byte, and chunk ciphertext byte confirms fail-closed rejection with zero plaintext release.
5. **Expiration & Policy Tests (All 14 Scenarios from `EXPIRATION_POLICY.md`):**
   - Duration presets (`5m`, `15m`, `30m`, `1h`, `6h`, `24h`, `3d`, `7d`, `30d`, custom), UTC timestamps, single-use (`maxExtractions = 1`), N-extractions, session-only, manual local revocation, manual local key deletion, clock rollback (`__hwm`), corrupted `localStorage` JSON fail-closed, quota-exhausted `DWK` deletion via `removeItem` fallback, concurrent-tab CAS conflict, cleared storage (portable vs device-bound contrast), interrupted/wrong-password non-consumption.

---

## 3. Comprehensive Fuzz Testing Plan (Phase 11 — All 13 Harnesses)

Every fuzz suite uses fixed deterministic seeds logged in `docs/TEST_RESULTS.md`, asserts strict bounded execution time (`< 50 ms` per malformed input), catches zero uncaught exceptions (all errors returned via `Result<T>`), and maintains a minimized regression corpus for every boundary edge case:

| # | Target Surface | File | Min Runs | Mutations & Properties |
| --- | --- | --- | ---: | --- |
| 1 | PNG parser & codec | `tests/fuzz.test.ts` + `tests/png-codec-fuzz.test.ts` | 4,000 | Truncated/corrupt chunks, CRC errors, filter bytes, bad PLTE indices, duplicate/misordered `tRNS`, Adam7 dimensions, decompression bombs |
| 2 | JPEG parser & DCT codec | `tests/jpeg-fuzz.test.ts` | 3,000 | Malformed markers, invalid segment lengths, Kraft-violating `DHT`, `H*V > 10`, progressive scan bombs, missing `EOI`, byte-stuffing glitches, DCT bit-flips |
| 3 | BMP parser & codec | `tests/bmp-fuzz.test.ts` | 3,000 | `INT32_MIN` height, huge `bfOffBits`, invalid `biSize`, overlapping `BI_BITFIELDS`, out-of-range palette indices, truncated rows |
| 4 | Metadata & EXIF parser | `tests/metadata-fuzz.test.ts` | 2,500 | Cyclic TIFF IFD pointers, huge tag counts, invalid endianness/type sizes, malicious UTF-8/XSS strings, oversized `APP1`/`tEXt` |
| 5 | `GENV` v1 & v2 envelope decoder | `tests/envelope-fuzz.test.ts` + `tests/deniable-fuzz.test.ts` | 8,000 | Header mutations, version/flag/reserved bits, truncated/extended lengths, bit-flips across slots/`keyCommit`/chunks, decoy isolation |
| 6 | Encrypted inner payload & `GEAR` archive | `tests/envelope-fuzz.test.ts` | 2,000 | Malformed `innerHeader` v1/v2, `u64` length overflows, invalid `payloadKind`, duplicate NFC filenames, trailing bytes |
| 7 | Password & Unicode input validation | `tests/policy-and-input-fuzz.test.ts` | 1,500 | Arbitrary Unicode, emoji, RTL, NUL, lone surrogates, 0 B and > 1024 B boundaries, no-normalization round-trip parity |
| 8 | KDF parameter validation | `tests/policy-and-input-fuzz.test.ts` | 1,000 | Boundary `m`, `t`, `p`, and `m * t > 393216` DoS attempts rejected `< 5 ms` |
| 9 | Expiration-policy parser & store | `tests/policy-and-input-fuzz.test.ts` | 2,000 | Corrupt JSON, prototype-pollution keys (`__proto__`/`constructor`), negative/NaN/Infinity counters, clock jumps |
| 10 | Filename sanitization | `tests/sanitize.test.ts` + fuzz | 1,500 | Traversal (`../`, `..\\`), BiDi overrides, C0/C1 controls, Windows reserved names (`CON`, `NUL`, `COM1`), > 255 UTF-8 bytes |
| 11 | GhostPay invoice & receipt parser | `tests/ghostpay-fuzz.test.ts` | 3,000 | Deep JSON nesting, malformed `#gpi=v1.`, bad secp256k1 signatures/high-s, schema extras |
| 12 | Worker message protocol | `tests/workers.test.ts` + fuzz | 1,000 | Unknown op kinds, missing/invalid fields, `SharedArrayBuffer` payloads, unknown error codes sanitized fail-closed |
| 13 | Carrier import/export & stego framing | `tests/stego-fuzz.test.ts` + `tests/carriers-fuzz.test.ts` | 3,500 | Cross-format magic confusion, `GES1`/`GEJ1` header mutations, capacity boundary `cap` vs `cap + 1`, resize/crop boundary values |

---

## 4. Stress Testing Plan & Documented Resource Budgets (Phase 12)

Executed in `tests/stress-v2.test.ts` (Node.js RSS/heap + timing telemetry) and `scripts/e2e-app.mjs` (browser concurrency/reload/cancellation):

| Stress Scenario | Workload | Documented Resource / Latency Budget |
| --- | --- | --- |
| Repeated encrypt + extract cycles | 50 consecutive `GENV` v2 + PNG/BMP/JPEG embed/extract cycles (`mobile-tor` KDF) | 0 errors; heap growth bounded (`< 64 MiB` net retention after cycles) |
| Large carrier image decode/embed/extract | 4K (`3840×2160`, `8.29 Mpx`) PNG/BMP & high-res JPEG (`2048×1536`) | Peak heap delta `< 256 MiB`; embed + round-trip `< 15s` in Node |
| Oversized rejected inputs | 49 MiB PNG, 66 MiB BMP, 25 MiB JPEG, 133 MiB envelope, `m=131072, t=6` KDF bomb | Rejected `< 50 ms` with `RESOURCE_LIMIT` and `< 8 MiB` delta |
| Repeated wrong password attempts | 20 consecutive wrong passwords on single-use device-bound envelope | `usedCount` stays `0`, `DWK` intact, uniform `AUTHENTICATION_FAILED` |
| Rapid cancellation & restart | 15 rapid start -> abort -> restart worker cycles | 0 unhandled rejections, 0 stale callbacks, worker cleanly resets to idle |
| Concurrent tabs & concurrent extractions | 2 Playwright pages racing on `maxExtractions = 1` envelope + cross-tab revocation | At most 1 extraction succeeds; Tab B notified/cleared on revocation |
| Reload & worker crash recovery | Mid-session reload + synthetic worker crash (`onerror`) | Clean error return, next operation recovers with fresh worker |
| Storage exhaustion | Mocked `QuotaExceededError` on `setItem` | Counter-capped open fails closed (`STORAGE_UNAVAILABLE`); `DWK` deletion still succeeds via `removeItem` |
