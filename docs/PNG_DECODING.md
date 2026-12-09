# Bounded PNG image-data checks (GE05-B)

This stage follows [PNG preflight](PNG_PREFLIGHT.md). It actually decompresses
the IDAT data and checks its zlib framing and filtered scanline structure. A
successful result is **not** complete PNG pixel validation, a normalized image,
an authenticated envelope, or full GE05 qualification.

## API

```ts
import { validatePngDecodeInWorker } from "./png/index.js";

const controller = new AbortController();
const result = await validatePngDecodeInWorker(bytes, {
  limits: { maxFileBytes: 16 * 1024 * 1024 },
  maxDurationMs: 5_000,
  signal: controller.signal,
});
// controller.abort() terminates an in-flight worker.
if (result.ok) {
  // result.info, result.decodedBytes, result.scanlineCount only; no pixels.
}
```

`validatePngDecode(bytes, options?)` is the synchronous core. It is useful in an
already isolated worker or tests. Its deadline is cooperative, checked before
and after preflight and between bounded inflater calls. JavaScript cannot
deliver a new abort event to a synchronous call occupying the same thread. Use
the worker API for untrusted browser input.

Build consumers must bundle the ESM module and its relative worker entry with
local dependencies. `scripts/check-png-worker.mjs` demonstrates a Vite production
bundle of the emitted `dist` modules; it uses no runtime CDN. The project still
has no application UI or PNG pixel normalization implementation.

Invalid caller configuration throws `RangeError` (rejects the worker promise).
Malformed input returns a typed failure. Messages never include file bytes,
metadata, filenames, cancellation reasons or underlying exception text.

## What is checked

- Every call reruns preflight on the bytes it actually uses. No caller-supplied
  header result or decoded-size estimate can skip it.
- All preflight limits remain in force: file bytes, dimensions, pixels,
  estimated decoded memory and chunk count.
- IDAT chunks form exactly one zlib stream. Arbitrary boundaries, including
  one-byte and empty IDAT chunks, preserve the inflater state.
- The zlib header, compression method, window size, final marker and Adler-32
  checksum must be valid. Raw DEFLATE, gzip and preset dictionaries fail.
- Extra compressed data, including another zlib stream or trailing zero, fails.
  This is a deliberately strict carrier policy.
- Actual inflated bytes must exactly match the IHDR-derived scanline size.
  Short output fails. Excess output stops at the expected count plus one byte.
- Every scanline filter selector must be 0–4, including across buffer and Adam7
  pass boundaries. Empty Adam7 passes contribute no scanlines. All bit depths
  and color types supported by preflight are covered at this structural stage.
- Shared backing memory is refused with an intrinsic ArrayBuffer brand check,
  including buffers created in another JavaScript realm.

These rules follow the [PNG compression](https://www.w3.org/TR/png-3/#10Compression),
[filter](https://www.w3.org/TR/png-3/#9Filters) and
[interlace](https://www.w3.org/TR/png-3/#8Interlace) structure. The actual inflater
is pinned `pako@3.0.3`, using its public low-level zlib API in zlib-only mode:
`ZStream`, `zlibInflateInit2(..., 15)`, `zlibInflate`, `zlibInflateEnd`.
The dependency declares MIT and Zlib licenses. Release packaging must retain
the applicable dependency notices.

## Resource and lifetime bounds

| Resource | Enforced bound |
| --- | --- |
| Encoded file | Existing preflight defaults: 16 MiB; validated overrides cannot exceed preflight hard ceilings |
| Inflated data | Exact IHDR-derived scanline length; one additional byte is allowed only to detect and reject overflow |
| Inflater output storage | One reusable 32 KiB buffer; no output-sized accumulation or pixel allocation |
| Input per inflater call | At most 32 KiB; no concatenated IDAT copy |
| Inflater internal state | Pinned pako zlib window at most 32 KiB plus fixed Huffman/state tables |
| Geometry bookkeeping | At most seven Adam7 passes; counters rather than a row or pixel array |
| Worker input | One copy of the selected view, bounded by maxFileBytes, transferred to the worker |
| Active jobs | One through this loaded client module; extra calls return DECODE_BUSY without allocating another snapshot or queuing work |
| Duration | 5,000 ms default, positive integer up to 30,000 ms; outer worker deadline includes copying and startup |

The memory bound describes owned buffers, not a process RSS guarantee. The
caller already owns its input, and browser/module/JIT/GC overhead is additional.
The preflight `estimatedDecodedBytes` limit remains conservative (raw scanlines
plus a hypothetical RGBA8 copy); this stage does not allocate that image copy.
Concurrency across tabs or separately instantiated copies of the client module
is outside this module's scheduler.

The client requests worker termination on success, abort, timeout, error,
message-deserialization failure and post failure. It removes handlers/timers,
releases its job slot and ignores late replies. The worker clears its transferred
input and the core clears its output scratch on normal completion/failure;
termination and garbage collection do not promise secure memory erasure.

An inactive browser may defer timers and scheduling. An overdue result is
rejected even when the timer callback has not run; JavaScript does not provide
a real-time wall-clock kill guarantee while the host itself is suspended.

## Meaningful failure reasons

Preflight failures retain their existing code/reason. Additional failures are:

| Code | Reasons |
| --- | --- |
| MALFORMED_CARRIER | INVALID_ZLIB_STREAM, TRUNCATED_ZLIB_STREAM, TRAILING_COMPRESSED_DATA, DECODED_LENGTH_MISMATCH, BAD_FILTER, DECODE_FAILED |
| RESOURCE_LIMIT | INFLATED_DATA_EXCEEDED, DECODE_TIMEOUT, DECODE_BUSY |
| CANCELLED | DECODE_CANCELLED |
| UNSUPPORTED_FORMAT | SHARED_INPUT, DECODER_UNAVAILABLE |

The browser client rebuilds the small response, discarding extra fields and
arbitrary messages. It never returns inflated data, partial pixels or metadata.

## Qualification and reproduction

```sh
npm ci
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
npx playwright install --with-deps chromium firefox webkit
npm run test:browser
```

New test files:

- `tests/decode.test.ts`: valid and hostile zlib streams; an independent Adam7
  tile-based fixture oracle; all 15 color/depth combinations with and without
  interlacing over dimensions 1–8 (1,920 combinations); 2,500 seeded differential
  and adversarial cases against Node's native zlib.
- `tests/decode-bounds.test.ts`: observe the real inflater's buffer sizes and
  byte counts, reject a 16 MiB expansion after five emitted bytes for a 1x1 RGB
  declaration, cross-realm shared input, empty-DEFLATE-block work, output-buffer
  reuse, and refusal to inflate ancillary metadata.
- `tests/decode-worker.test.ts`: deterministic worker lifecycle tests using a
  controlled Worker double with real structured cloning/transfer, covering
  cancellation, timeout, concurrency, input ownership, failures and stale replies.
- `scripts/check-png-worker.mjs`: production-bundled real module workers in
  Chromium, Firefox and WebKit. Eleven checks per browser include malformed
  streams, overflow, view mutation, concurrent jobs, abort, timeout, twenty
  sequential reuse jobs and refusal of external network requests.

### Evidence snapshot, 2026-12-08

Base: PR #1 merged at `59c0f2605ae2bfe3573f9b4b02bd1e9a9f700e2e`;
PR #2's existing ESM build/fuzz fix merged while this work was underway.
This change uses the resulting main `95f6c7c135ed04f994bb3067d75a5f6b97221bc0`.

Local Node 24.22.3: reproducible install, typecheck, all 189 initial tests, build, built
ESM export smoke, and npm audit (zero reported vulnerabilities) passed. The
exact candidate commit and CI evidence are recorded in the PR.
CI then exposed an existing preflight fuzz-oracle error: truncating a PNG's
last byte and appending that same byte reconstructs a valid file. The former
test incorrectly required rejection. Seed `-1885881829`, path `802`, reproduced
the failure locally. The corrected property separately checks true truncation,
true trailing data and arbitrary suffix replacements; a deterministic reassembly
regression preserves that counterexample. No production preflight behavior was
changed. The final suite contains 190 tests.
The cross-realm shared-memory regression was first observed failing (accepted
the shared input) and then passing after replacing the instanceof check.
An independent agent review also exercised 2,430 format/geometry cases,
20 large boundary cases and 6,000 seeded differential mutations; this is code
review/test evidence, not a professional security audit.

Local Vite production bundling succeeded, but local browser execution could
not start: the environment denied the Playwright browser download with HTTP
403. Browser checks are a separate failing-on-error CI job; do not count them
as passed without a successful run for the candidate commit. The PR records
their live disposition.

## Remaining GE05 work

This check does not unfilter scanlines, reconstruct samples, validate palette
sample indices, apply transparency or ICC/gamma policy, decode ancillary
metadata, normalize colors, or implement a PNG encoder. It must not be used as
permission to pass the original input to an unbounded codec. Any later codec
still needs equivalent limits and a frozen pixel/metadata policy.

Full GE05 additionally needs independent complete-PNG differential tests,
normalization/encode/decode round trips, hostile-pixel fixtures, low-memory
mobile qualification and Tor Browser checks. No crypto, steganography,
GhostPay integration or release activation is included here.
