import { crc32 as nodeCrc32 } from "node:zlib";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  crc24,
  crc32,
  decodeUtf8Strict,
  encodeUtf8Strict,
  formatBytes,
  formatHexPreview,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  isValidEnvelopeFilename,
  isValidMimeAscii,
  MIN_GENV_V1_BYTES,
  sanitizeFilename,
  sanitizeMimeType,
  wipeBytes,
} from "../src/shared/index.js";

const WINDOWS_RESERVED_CHECK_RE =
  /^(?:con|prn|aux|nul|com[1-9\u00b2\u00b3\u00b9]|lpt[1-9\u00b2\u00b3\u00b9])(?:\s*(?:\..*)?)?$/i;
const utf8Encoder = new TextEncoder();

describe("shared constants & crc32", () => {
  it("MIN_GENV_V1_BYTES equals exact frozen 182 bytes", () => {
    expect(MIN_GENV_V1_BYTES).toBe(182);
  });

  it("matches IEEE 802.3 CRC-32 standard check value ('123456789' -> 0xCBF43926)", () => {
    const bytes = new TextEncoder().encode("123456789");
    expect(crc32(bytes)).toBe(0xcbf43926);
    expect(crc24(bytes)).toBe(0xf43926);
  });

  it("property: crc32 matches node:zlib.crc32 differential oracle across arbitrary slices and out-of-range bounds", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 0, maxLength: 512 }),
        fc.oneof(fc.integer({ min: -32, max: 600 }), fc.constant(Number.NaN)),
        fc.oneof(fc.integer({ min: -32, max: 600 }), fc.constant(Number.NaN)),
        (bytes, start, end) => {
          const clampedStart = Number.isNaN(start)
            ? 0
            : Math.max(0, Math.min(bytes.length, Math.trunc(start)));
          const clampedEnd = Number.isNaN(end)
            ? bytes.length
            : Math.max(clampedStart, Math.min(bytes.length, Math.trunc(end)));
          const expected = nodeCrc32(bytes.subarray(clampedStart, clampedEnd)) >>> 0;

          expect(crc32(bytes, start, end)).toBe(expected);
          expect(crc24(bytes, start, end)).toBe(expected & 0x00ffffff);
        },
      ),
      { seed: 20260002, numRuns: 1_000 },
    );

    // Explicit out-of-bounds slice regression (LOW 1.6)
    const sample = utf8Encoder.encode("123456789");
    expect(crc32(sample, -100, 1_000)).toBe(0xcbf43926);
    expect(crc32(sample, 50, 100)).toBe(0);
    expect(crc32(sample, 6, 2)).toBe(0);
  });
});

describe("shared cross-realm & memory helpers", () => {
  it("recognizes Uint8Array and rejects SharedArrayBuffer", () => {
    const normal = new Uint8Array([1, 2, 3]);
    expect(isUint8Array(normal)).toBe(true);
    expect(isSharedBuffer(normal)).toBe(false);
    expect(isUint8Array("nope")).toBe(false);
    expect(isUint8Array(new Uint16Array(2))).toBe(false);

    const shared = new Uint8Array(new SharedArrayBuffer(4));
    expect(isUint8Array(shared)).toBe(true);
    expect(isSharedBuffer(shared)).toBe(true);
  });

  it("wipes Uint8Array buffers in-place without touching SharedArrayBuffer", () => {
    const secret = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
    wipeBytes(secret, null, undefined);
    expect(Array.from(secret)).toEqual([0, 0, 0, 0]);
  });
});

describe("filename & MIME hygiene", () => {
  it("strips path traversal, BiDi controls, control chars, and Windows reserved names", () => {
    expect(sanitizeFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeFilename("C:\\Windows\\System32\\evil.exe")).toBe("evil.exe");
    expect(sanitizeFilename("..")).toBe("decrypted-file.bin");
    expect(sanitizeFilename(".")).toBe("decrypted-file.bin");
    expect(sanitizeFilename("CON.txt")).toBe("_CON.txt");
    expect(sanitizeFilename("nul")).toBe("_nul");
    expect(sanitizeFilename("invoice\u202Egpj.exe")).toBe("invoicegpj.exe");
    expect(sanitizeFilename("bad\x00name\x1f.pdf")).toBe("badname.pdf");
    expect(sanitizeFilename("   ...   ")).toBe("decrypted-file.bin");
  });

  it("validates envelope filenames strictly", () => {
    expect(isValidEnvelopeFilename("report.pdf")).toBe(true);
    expect(isValidEnvelopeFilename("a..b.txt")).toBe(true);
    expect(isValidEnvelopeFilename("", true)).toBe(true);
    expect(isValidEnvelopeFilename("", false)).toBe(false);
    expect(isValidEnvelopeFilename("..")).toBe(false);
    expect(isValidEnvelopeFilename("a/b.txt")).toBe(false);
    expect(isValidEnvelopeFilename("a\\b.txt")).toBe(false);
    expect(isValidEnvelopeFilename("evil\u202Etxt")).toBe(false);
    expect(isValidEnvelopeFilename("a".repeat(256))).toBe(false);
  });

  it("property: sanitizeFilename is strictly idempotent, <= 200 UTF-8 bytes, never ends with dot/space, and excludes Windows reserved names", () => {
    const reservedBoundaryArb = fc
      .tuple(
        fc.constantFrom("con", "CON", "prn", "aux", "nul", "com1", "com\u00b2", "lpt9"),
        fc.constantFrom(".", " ", " .", ".."),
        fc.string({ minLength: 185, maxLength: 205 }),
        fc.constantFrom(".z", " z", "...a", "   x"),
      )
      .map(([prefix, sep, mid, tail]) => `${prefix}${sep}${mid}${tail}`);

    const rawFilenameArb = fc.oneof(
      fc.string({ maxLength: 300 }),
      fc.fullUnicodeString({ maxLength: 260 }),
      reservedBoundaryArb,
    );

    fc.assert(
      fc.property(rawFilenameArb, (raw) => {
        const clean = sanitizeFilename(raw);
        expect(clean.length).toBeGreaterThan(0);
        expect(isValidEnvelopeFilename(clean, false)).toBe(true);
        expect(utf8Encoder.encode(clean).byteLength).toBeLessThanOrEqual(200);
        expect(clean.includes("/")).toBe(false);
        expect(clean.includes("\\")).toBe(false);
        expect(/^[.\s]|[.\s]$/.test(clean)).toBe(false);
        expect(WINDOWS_RESERVED_CHECK_RE.test(clean)).toBe(false);
        // Strict idempotence invariant:
        expect(sanitizeFilename(clean)).toBe(clean);
      }),
      { seed: 20260001, numRuns: 1500 },
    );

    // Explicit MEDIUM 1.3 regression: Windows-reserved 200-byte name truncated to 199 exposing trailing dot
    const tricky = "con." + "a".repeat(194) + ".z";
    const cleaned = sanitizeFilename(tricky);
    expect(cleaned).toBe("_con." + "a".repeat(194));
    expect(cleaned.endsWith(".")).toBe(false);
    expect(utf8Encoder.encode(cleaned).byteLength).toBeLessThanOrEqual(200);
    expect(sanitizeFilename(cleaned)).toBe(cleaned);
  });

  it("property: encodeUtf8Strict and decodeUtf8Strict round-trip valid Unicode and reject lone surrogates", () => {
    fc.assert(
      fc.property(fc.fullUnicodeString({ maxLength: 256 }), (text) => {
        const encoded = encodeUtf8Strict(text);
        expect(encoded).not.toBeNull();
        if (encoded === null) return;
        expect(decodeUtf8Strict(encoded)).toBe(text);
      }),
      { seed: 20260003, numRuns: 1_000 },
    );

    fc.assert(
      fc.property(
        fc.fullUnicodeString({ maxLength: 32 }),
        fc.integer({ min: 0xd800, max: 0xdfff }),
        fc.fullUnicodeString({ maxLength: 32 }),
        (prefix, loneCode, suffix) => {
          const broken = `${prefix}${String.fromCharCode(loneCode)}${suffix}`;
          expect(hasLoneSurrogate(broken)).toBe(true);
          expect(encodeUtf8Strict(broken)).toBeNull();
        },
      ),
      { seed: 20260004, numRuns: 500 },
    );
  });

  it("validates UTF-8 & lone surrogates and sanitizes MIME", () => {
    expect(hasLoneSurrogate("hello")).toBe(false);
    expect(hasLoneSurrogate("\ud800")).toBe(true);
    expect(encodeUtf8Strict("\ud800")).toBeNull();
    expect(decodeUtf8Strict(Uint8Array.from([0xff, 0xfe]))).toBeNull();
    expect(decodeUtf8Strict(new TextEncoder().encode("ok"))).toBe("ok");
    expect(isValidMimeAscii("application/pdf")).toBe(true);
    expect(isValidMimeAscii("text/plain\nEvil")).toBe(false);
    expect(sanitizeMimeType("IMAGE/PNG")).toBe("image/png");
    expect(sanitizeMimeType("text/html; <script>")).toBe("application/octet-stream");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatHexPreview(Uint8Array.from([0x47, 0x45, 0x4e, 0x56]))).toContain("47 45 4e 56");
  });

  it("audit regressions (M-1, M-2, L-4): preserves UTF-8 BOM for rejection, blocks post-truncation Windows reserved & ReDoS, preserves valid non-BMP", () => {
    // M-1: ignoreBOM: true preserves U+FEFF so filename & MIME validators catch it
    const bomBytes = Uint8Array.from([0xef, 0xbb, 0xbf, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e]);
    const decoded = decodeUtf8Strict(bomBytes);
    expect(decoded).not.toBeNull();
    expect(decoded!.charCodeAt(0)).toBe(0xfeff);
    expect(isValidEnvelopeFilename(decoded!, true)).toBe(false);
    expect(isValidMimeAscii(decoded!)).toBe(false);

    // M-2: post-truncation Windows reserved device bypass & space-before-dot
    expect(sanitizeFilename("con" + " ".repeat(200) + "a")).toBe("_con");
    expect(sanitizeFilename("con .txt")).toBe("_con .txt");
    const t0 = performance.now();
    const fast = sanitizeFilename("a" + " ".repeat(50_000) + "b");
    expect(performance.now() - t0).toBeLessThan(100);
    expect(fast.length).toBeGreaterThan(0);

    // L-4: valid non-BMP emoji preserved while lone surrogates and Unicode tags stripped
    expect(sanitizeFilename("report-🔐.pdf")).toBe("report-🔐.pdf");
    expect(sanitizeFilename("bad-\ud800-name.txt")).toBe("bad--name.txt");
  });
});
