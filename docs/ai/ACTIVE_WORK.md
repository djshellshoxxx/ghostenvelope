# Active work

- Milestone: GE05-B bounded IDAT/scanline checks and worker lifetime.
- Branch: ge05b-bounded-decode.
- Base: 95f6c7c135ed04f994bb3067d75a5f6b97221bc0 (main after PR #2's ESM packaging/fuzz fix).
- Prior GE05-A work: merged in PR #1 at 59c0f2605ae2bfe3573f9b4b02bd1e9a9f700e2e;
  its old ownership entry is historical, not an active reservation.
- Scope: new decode.ts/decode-client.ts/decode-worker.ts modules, their tests,
  browser qualification runner, dependency pins, CI and documentation.
- Evidence and remaining work: [PNG_DECODING.md](../PNG_DECODING.md).
- Acceptance: exact bounded zlib/scanline checks, malformed/bomb tests,
  cancellation/timeouts with worker termination, focused review, and CI.
- PR #2 merged while this work was underway. This branch reuses that existing
  work and targets main; its patch contains only GE05-B changes.
- No pixel normalization, crypto, steganography, wallet code or GhostPay changes.
- No claim that full GE05 or production security qualification is complete.
