# Engineering implementation plan and qualification gates

**Status:** work breakdown. No tasks below are marked complete.

## Delivery methodology

One independently reviewable PR per milestone, with design notes, source/test references, versioned fixtures, exact commands/results and known risks. Favor small nonoverlapping worktrees; merge only after required checks, code review and evidence. Never merge a failed or unreviewed security-critical crypto change. Preserve main as releasable and maintain a concise handoff. Document every changed assumption in a decision record.

## Milestone backlog

| ID | Deliverable | Dependencies | Acceptance |
| --- | --- | --- | --- |
| GE00 | Threat model, format decision records, scope boundaries | None | Owner sign-off on crypto, payload limits, release claims |
| GE01 | TS monorepo, offline/static web shell, lint/typecheck/test/CI | GE00 | No external runtime calls; reproducible install |
| GE02 | Strict typed payload parser and canonical serialization | GE01 | Positive, negative, property/mutation tests |
| GE03 | Crypto adapter and password mode | GE00, GE02 | Reviewed design, KAT vectors, KDF DoS tests |
| GE04 | Recipient public-key mode | GE03 | Cross-runtime key agreement and impersonation UX tests |
| GE05 | Safe bounded PNG normalization/codec | GE01 | Differential/fuzz tests for hostile PNGs |
| GE06 | PNG stego engine and capacity calculation | GE05, GE03 | Exact round trips, golden fixtures, zero/truncation tests |
| GE07 | UI Create/Open/Verify and privacy copy | GE02–GE06 | Keyboard/mobile/browser negative paths |
| GE08 | GhostPay invoice/receipt validation and data-only export | GE02, verified GhostPay spec | Explicit review, no auto-pay, spoof/tamper tests |
| GE09 | Offline build, Tor smoke qualification, release packaging | GE07 | No remote assets, cache leakage, CSP smoke |
| GE10 | Security hardening, fuzz/stress/QA and independent audit | All | Evidence ledger, zero unresolved critical/high issues |

**Future-only:** WAV/FLAC, robust JPEG/WebP, video, envelope batches, I2P and private networking. Each requires new carrier-specific qualification; do not label research as supported.

## Minimum test matrix

- **Unit:** canonical lengths, encoding, mode/algorithm/version validation, wrong secret, tampering, unsupported schemas, metadata sanitization, png capacity, cancellation/zero-length inputs.
- **Property:** arbitrary byte round trips up to limits; byte changes never silently mutate authenticated content; cap calculations match actual capacity.
- **Fuzz:** PNG decoder/parser, encrypted envelope parser, KDF parameter parser, typed GhostPay invoice importer, hostile filenames and SVG/HTML payload preview.
- **Differential:** at least two independently implemented decoders for frozen vectors; alternate PNG library or runtime for normalization.
- **Stress:** concurrent creates/decrypts, repeated import/export, high-pixel carriers, max payload/KDF budget, cancellation and memory pressure; no unbounded allocations.
- **Security:** CSP/network deny-all after load, no storage/log leakage, XSS, supply-chain review, no wallet/session access, safe downloads.
- **Browsers:** current Chromium, Firefox, WebKit; Tor Browser smoke on supported OS; mobile low-memory and accessibility WCAG 2.2 AA.
- **Interop:** exact GhostPay invoice/receipt schema versions, chain/asset allowlist, signature/provenance classification; duplicates and malformed payment artifacts.
- **Steganalysis:** reference carriers vs output, distortion and statistical detectability; document measured properties, do not treat high PSNR as invisibility.

## CI and release gates

PR checks: install reproducibly, lint/format, typecheck, unit and property tests, synthetic codec vectors, build, browser smoke, Semgrep/CodeQL where configured, dependency/secret scanners. Periodic and pre-release jobs: dedicated fuzzing, stress, browser matrix, Tor smoke, accessibility and reproducible-build comparisons. Pin toolchains and browser versions; publish non-sensitive evidence with exact SHAs and fixture provenance. Never use continue-on-error for a required release gate.

A feature is **implemented** only after source and acceptance tests exist; **qualified** only when all required tests pass against its candidate SHA; **audited** only after independent review evidence. Block release if critical/high issues remain or required checks were skipped.

## Initial issue sequence

1. GE00 finalize wire-format ADRs / security model and conservative limits.
2. GE01 create CI and CSP-secure static skeleton.
3. GE02 introduce canonical typed payload schema and validation.
4. GE03/04 qualify approved encryption modes before stego integration.
5. GE05/06 implement and independently verify PNG embedding.
6. GE07/08 UX and GhostPay integration.
7. GE09/10 offline distribution and full release qualification.

## Engineering handoff template

```
Milestone:
Base SHA / head SHA:
Changed paths:
Acceptance tests (command, environment, result):
Fuzz corpus and duration / stress metrics:
Security assumptions / open findings:
CI and review links:
Ready for merge? (yes/no, evidence):
Next nonoverlapping task:
```
