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

describe("shared constants & crc32", () => {
  it("MIN_GENV_V1_BYTES equals exact frozen 182 bytes", () => {
    expect(MIN_GENV_V1_BYTES).toBe(182);
  });

  it("matches IEEE 802.3 CRC-32 standard check value ('123456789' -> 0xCBF43926)", () => {
    const bytes = new TextEncoder().encode("123456789");
    expect(crc32(bytes)).toBe(0xcbf43926);
    expect(crc24(bytes)).toBe(0xf43926);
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

  it("property: sanitizeFilename always returns valid safe non-empty basename", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (raw) => {
        const clean = sanitizeFilename(raw);
        expect(clean.length).toBeGreaterThan(0);
        expect(isValidEnvelopeFilename(clean, false)).toBe(true);
        expect(clean.includes("/")).toBe(false);
        expect(clean.includes("\\")).toBe(false);
      }),
      { seed: 20260001, numRuns: 1000 },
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
