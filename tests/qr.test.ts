import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { generateKeyPair } from "../src/crypto/index.js";
import { encodeQrMatrix, renderQrSvg, type QrMatrix } from "../src/ui/qr.js";

// --- Independent ISO/IEC 18004 structural & Reed-Solomon verification helpers ---

const ALNUM_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

interface ExpectedVersionM {
  version: number;
  size: number;
  totalCodewords: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
  align: number[];
}

const VERSIONS_M: ExpectedVersionM[] = [
  { version: 1, size: 21, totalCodewords: 26, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, g2Blocks: 0, g2Data: 0, align: [] },
  { version: 2, size: 25, totalCodewords: 44, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, g2Blocks: 0, g2Data: 0, align: [6, 18] },
  { version: 3, size: 29, totalCodewords: 70, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, g2Blocks: 0, g2Data: 0, align: [6, 22] },
  { version: 4, size: 33, totalCodewords: 100, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, g2Blocks: 0, g2Data: 0, align: [6, 26] },
  { version: 5, size: 37, totalCodewords: 134, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, g2Blocks: 0, g2Data: 0, align: [6, 30] },
  { version: 6, size: 41, totalCodewords: 172, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, g2Blocks: 0, g2Data: 0, align: [6, 34] },
  { version: 7, size: 45, totalCodewords: 196, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, g2Blocks: 0, g2Data: 0, align: [6, 22, 38] },
  { version: 8, size: 49, totalCodewords: 242, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, align: [6, 24, 42] },
  { version: 9, size: 53, totalCodewords: 292, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, align: [6, 26, 46] },
  { version: 10, size: 57, totalCodewords: 346, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, align: [6, 28, 50] },
];

function gfMulSlow(a: number, b: number): number {
  let acc = 0;
  let x = a;
  let y = b;
  for (let i = 0; i < 8; i++) {
    if ((y & 1) !== 0) acc ^= x;
    const carry = (x & 0x80) !== 0;
    x = (x << 1) & 0xff;
    if (carry) x ^= 0x1d;
    y >>>= 1;
  }
  return acc;
}

function gfPowAlpha(exp: number): number {
  let v = 1;
  for (let i = 0; i < exp; i++) {
    v = gfMulSlow(v, 2);
  }
  return v;
}

/** Verify Reed-Solomon block codeword satisfies C(alpha^j) == 0 for j = 0..ecCount-1. */
function verifyRsBlockSyndromes(codeword: Uint8Array, ecCount: number): void {
  for (let j = 0; j < ecCount; j++) {
    const root = gfPowAlpha(j);
    let evalVal = 0;
    for (let i = 0; i < codeword.length; i++) {
      evalVal = gfMulSlow(evalVal, root) ^ codeword[i]!;
    }
    expect(evalVal).toBe(0);
  }
}

function checkFinderPattern(qr: QrMatrix, topRow: number, leftCol: number): void {
  const { size, modules } = qr;
  for (let dr = 0; dr < 7; dr++) {
    for (let dc = 0; dc < 7; dc++) {
      const expected =
        dr === 0 ||
        dr === 6 ||
        dc === 0 ||
        dc === 6 ||
        (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
          ? 1
          : 0;
      expect(modules[(topRow + dr) * size + (leftCol + dc)]).toBe(expected);
    }
  }
  // Check 1-module white separator ring around finder pattern
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      if (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6) continue;
      const r = topRow + dr;
      const c = leftCol + dc;
      if (r >= 0 && r < size && c >= 0 && c < size) {
        expect(modules[r * size + c]).toBe(0);
      }
    }
  }
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      throw new Error(`Unexpected mask ${mask}`);
  }
}

/**
 * Full independent ISO/IEC 18004 decoder verifying finder, timing, alignment,
 * dark module, format BCH, version BCH, unmasking, de-interleaving, RS syndromes,
 * and exact round-trip text recovery.
 */
function decodeAndVerifyQrMatrix(qr: QrMatrix): { mode: "alnum" | "byte"; mask: number; text: string } {
  const spec = VERSIONS_M[qr.version - 1]!;
  expect(qr.size).toBe(spec.size);
  expect(qr.modules.length).toBe(spec.size * spec.size);

  const { size, modules } = qr;
  const get = (r: number, c: number): number => modules[r * size + c]!;

  // 1. Finder patterns & separators
  checkFinderPattern(qr, 0, 0);
  checkFinderPattern(qr, 0, size - 7);
  checkFinderPattern(qr, size - 7, 0);

  // 2. Timing patterns
  for (let i = 8; i <= size - 9; i++) {
    expect(get(6, i)).toBe(i % 2 === 0 ? 1 : 0);
    expect(get(i, 6)).toBe(i % 2 === 0 ? 1 : 0);
  }

  // 3. Dark module
  expect(get(4 * qr.version + 9, 8)).toBe(1);

  // 4. Format info copies 1 and 2 must match & pass BCH(15,5) with EC level M (00)
  const copy1Coords: ReadonlyArray<readonly [number, number]> = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5],
    [8, 7], [8, 8], [7, 8],
    [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  let fmt1 = 0;
  for (const [r, c] of copy1Coords) {
    fmt1 = (fmt1 << 1) | get(r, c);
  }
  let fmt2 = 0;
  for (let i = 0; i < 7; i++) {
    fmt2 = (fmt2 << 1) | get(size - 1 - i, 8);
  }
  for (let i = 0; i < 8; i++) {
    fmt2 = (fmt2 << 1) | get(8, size - 8 + i);
  }
  expect(fmt1).toBe(fmt2);

  const unmaskedFmt = fmt1 ^ 0x5412;
  // BCH remainder mod 0x537 must be 0
  let fmtRem = unmaskedFmt;
  for (let bit = 14; bit >= 10; bit--) {
    if (((fmtRem >>> bit) & 1) !== 0) fmtRem ^= 0x537 << (bit - 10);
  }
  expect(fmtRem).toBe(0);

  const ecLevelIndicator = (unmaskedFmt >>> 13) & 0x03;
  const mask = (unmaskedFmt >>> 10) & 0x07;
  expect(ecLevelIndicator).toBe(0b00); // Level M

  // 5. Version info for v7..v10
  if (qr.version >= 7) {
    let ver1 = 0;
    let ver2 = 0;
    for (let i = 17; i >= 0; i--) {
      const a = Math.floor(i / 3);
      const b = i % 3;
      ver1 = (ver1 << 1) | get(a, size - 11 + b);
      ver2 = (ver2 << 1) | get(size - 11 + b, a);
    }
    expect(ver1).toBe(ver2);
    expect(ver1 >>> 12).toBe(qr.version);
    let verRem = ver1;
    for (let bit = 17; bit >= 12; bit--) {
      if (((verRem >>> bit) & 1) !== 0) verRem ^= 0x1f25 << (bit - 12);
    }
    expect(verRem).toBe(0);
  }

  // 6. Build independent function-module bitmap
  const isFn = new Uint8Array(size * size);
  const mark = (r: number, c: number): void => {
    if (r >= 0 && r < size && c >= 0 && c < size) isFn[r * size + c] = 1;
  };
  for (const [r0, c0] of [[0, 0], [0, size - 7], [size - 7, 0]] as const) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) mark(r0 + dr, c0 + dc);
    }
  }
  for (let i = 0; i < size; i++) {
    mark(6, i);
    mark(i, 6);
  }
  for (let ri = 0; ri < spec.align.length; ri++) {
    for (let ci = 0; ci < spec.align.length; ci++) {
      if (
        (ri === 0 && ci === 0) ||
        (ri === 0 && ci === spec.align.length - 1) ||
        (ri === spec.align.length - 1 && ci === 0)
      ) {
        continue;
      }
      const cr = spec.align[ri]!;
      const cc = spec.align[ci]!;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const expected = Math.max(Math.abs(dr), Math.abs(dc)) !== 1 ? 1 : 0;
          expect(get(cr + dr, cc + dc)).toBe(expected);
          mark(cr + dr, cc + dc);
        }
      }
    }
  }
  for (const [r, c] of copy1Coords) mark(r, c);
  for (let i = 0; i < 8; i++) {
    mark(size - 1 - i, 8);
    mark(8, size - 8 + i);
  }
  if (qr.version >= 7) {
    for (let i = 0; i < 18; i++) {
      const a = Math.floor(i / 3);
      const b = i % 3;
      mark(a, size - 11 + b);
      mark(size - 11 + b, a);
    }
  }

  // 7. Read codewords in zigzag order and unmask
  const codewords = new Uint8Array(spec.totalCodewords);
  let bitIdx = 0;
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = rightCol - dx;
        if (isFn[r * size + c] !== 0) continue;
        const bit = get(r, c) ^ (maskBit(mask, r, c) ? 1 : 0);
        if (bitIdx < spec.totalCodewords * 8) {
          codewords[bitIdx >>> 3] = (codewords[bitIdx >>> 3]! << 1) | bit;
          bitIdx++;
        } else {
          // Remainder bits must be 0
          expect(bit).toBe(0);
        }
      }
    }
    upward = !upward;
  }
  expect(bitIdx).toBe(spec.totalCodewords * 8);

  // 8. De-interleave RS blocks and verify zero syndrome on every block
  const blockLengths: number[] = [];
  for (let i = 0; i < spec.g1Blocks; i++) blockLengths.push(spec.g1Data);
  for (let i = 0; i < spec.g2Blocks; i++) blockLengths.push(spec.g2Data);

  const dataBlocks = blockLengths.map((len) => new Uint8Array(len));
  const ecBlocks = blockLengths.map(() => new Uint8Array(spec.ecPerBlock));
  let pos = 0;
  const maxDataLen = Math.max(spec.g1Data, spec.g2Data);
  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      if (col < dataBlocks[b]!.length) {
        dataBlocks[b]![col] = codewords[pos++]!;
      }
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (let b = 0; b < ecBlocks.length; b++) {
      ecBlocks[b]![col] = codewords[pos++]!;
    }
  }
  expect(pos).toBe(spec.totalCodewords);

  for (let b = 0; b < dataBlocks.length; b++) {
    const combined = new Uint8Array(dataBlocks[b]!.length + spec.ecPerBlock);
    combined.set(dataBlocks[b]!, 0);
    combined.set(ecBlocks[b]!, dataBlocks[b]!.length);
    verifyRsBlockSyndromes(combined, spec.ecPerBlock);
  }

  // 9. Concatenate data blocks and decode bitstream
  const totalData = blockLengths.reduce((acc, n) => acc + n, 0);
  const data = new Uint8Array(totalData);
  let dOff = 0;
  for (const blk of dataBlocks) {
    data.set(blk, dOff);
    dOff += blk.length;
  }

  let rBit = 0;
  const readBits = (n: number): number => {
    let val = 0;
    for (let i = 0; i < n; i++) {
      const bit = (data[rBit >>> 3]! >>> (7 - (rBit & 7))) & 1;
      val = (val << 1) | bit;
      rBit++;
    }
    return val;
  };

  const modeBits = readBits(4);
  if (modeBits === 0b0010) {
    const count = readBits(qr.version <= 9 ? 9 : 11);
    let out = "";
    let rem = count;
    while (rem >= 2) {
      const pair = readBits(11);
      out += ALNUM_CHARSET[Math.floor(pair / 45)]!;
      out += ALNUM_CHARSET[pair % 45]!;
      rem -= 2;
    }
    if (rem === 1) {
      out += ALNUM_CHARSET[readBits(6)]!;
    }
    return { mode: "alnum", mask, text: out };
  }
  if (modeBits === 0b0100) {
    const count = readBits(qr.version <= 9 ? 8 : 16);
    const bytes = new Uint8Array(count);
    for (let i = 0; i < count; i++) {
      bytes[i] = readBits(8);
    }
    return { mode: "byte", mask, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  }
  throw new Error(`Unexpected QR mode indicator: ${modeBits}`);
}

describe("Pure-TS ISO/IEC 18004 QR Code Generator (src/ui/qr.ts)", () => {
  it("encodes short alphanumeric and byte strings with valid ISO/IEC 18004 matrices", () => {
    const alnumRes = encodeQrMatrix("HELLO WORLD");
    expect(alnumRes.ok).toBe(true);
    if (!alnumRes.ok) return;
    expect(alnumRes.value.version).toBe(1);
    expect(alnumRes.value.size).toBe(21);
    const decodedAlnum = decodeAndVerifyQrMatrix(alnumRes.value);
    expect(decodedAlnum.mode).toBe("alnum");
    expect(decodedAlnum.text).toBe("HELLO WORLD");

    const byteRes = encodeQrMatrix("hello world");
    expect(byteRes.ok).toBe(true);
    if (!byteRes.ok) return;
    expect(byteRes.value.version).toBe(1);
    const decodedByte = decodeAndVerifyQrMatrix(byteRes.value);
    expect(decodedByte.mode).toBe("byte");
    expect(decodedByte.text).toBe("hello world");

    const utf8Res = encodeQrMatrix("GhostEnvelope 🔒 UTF-8");
    expect(utf8Res.ok).toBe(true);
    if (!utf8Res.ok) return;
    const decodedUtf8 = decodeAndVerifyQrMatrix(utf8Res.value);
    expect(decodedUtf8.mode).toBe("byte");
    expect(decodedUtf8.text).toBe("GhostEnvelope 🔒 UTF-8");

    const emptyRes = encodeQrMatrix("");
    expect(emptyRes.ok).toBe(true);
    if (!emptyRes.ok) return;
    expect(emptyRes.value.version).toBe(1);
    expect(decodeAndVerifyQrMatrix(emptyRes.value).text).toBe("");
  });

  it("encodes a real 65-char uppercase GEPUB1... Bech32m public key as compact Version 4 Alphanumeric", () => {
    const kp = generateKeyPair();
    const upperPub = kp.publicKeyEncoded.toUpperCase();
    expect(upperPub.startsWith("GEPUB1")).toBe(true);
    expect(upperPub.length).toBe(65);

    const res = encodeQrMatrix(upperPub);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.version).toBe(4);
    expect(res.value.size).toBe(33);
    const decoded = decodeAndVerifyQrMatrix(res.value);
    expect(decoded.mode).toBe("alnum");
    expect(decoded.text).toBe(upperPub);
  });

  it("encodes all 45 ISO/IEC 18004 alphanumeric characters and odd/even lengths across versions 1..8", () => {
    const all45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    const r45 = encodeQrMatrix(all45);
    expect(r45.ok).toBe(true);
    if (r45.ok) {
      expect(r45.value.version).toBe(3); // 45 chars > 38 (v2) and <= 61 (v3)
      const decoded = decodeAndVerifyQrMatrix(r45.value);
      expect(decoded.mode).toBe("alnum");
      expect(decoded.text).toBe(all45);
    }

    const alnumLengths: ReadonlyArray<readonly [number, number]> = [
      [1, 1],
      [20, 1],
      [21, 2],
      [38, 2],
      [61, 3],
      [90, 4],
      [122, 5],
      [154, 6],
      [178, 7],
      [213, 8],
    ];
    for (const [len, expectedVersion] of alnumLengths) {
      const payload = Array.from({ length: len }, (_, idx) => all45[idx % all45.length]!).join("");
      const res = encodeQrMatrix(payload);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;
      expect(res.value.version).toBe(expectedVersion);
      const decoded = decodeAndVerifyQrMatrix(res.value);
      expect(decoded.mode).toBe("alnum");
      expect(decoded.text).toBe(payload);
    }
  });

  it("encodes every Version 1..10-M boundary payload cleanly and passes full RS syndrome decoding", () => {
    // Byte-mode exact maximum lengths for Versions 1..10 at EC-M:
    const byteBoundaryLengths = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213];
    for (let i = 0; i < byteBoundaryLengths.length; i++) {
      const expectedVersion = i + 1;
      const len = byteBoundaryLengths[i]!;
      // Lowercase forces Byte mode
      const payload = Array.from({ length: len }, (_, idx) =>
        String.fromCharCode(97 + (idx % 26)),
      ).join("");

      const res = encodeQrMatrix(payload);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;

      expect(res.value.version).toBe(expectedVersion);
      expect(res.value.size).toBe(4 * expectedVersion + 17);
      const decoded = decodeAndVerifyQrMatrix(res.value);
      expect(decoded.mode).toBe("byte");
      expect(decoded.text).toBe(payload);
    }
  });

  it("encodes a 213-byte payload as Version 10-M and rejects 214 bytes with RESOURCE_LIMIT", () => {
    const payload213 = "a".repeat(213);
    const okRes = encodeQrMatrix(payload213);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.value.version).toBe(10);
      expect(okRes.value.size).toBe(57);
      expect(decodeAndVerifyQrMatrix(okRes.value).text).toBe(payload213);
    }

    const failLower = encodeQrMatrix("a".repeat(214));
    expect(failLower.ok).toBe(false);
    if (!failLower.ok) {
      expect(failLower.error.code).toBe("RESOURCE_LIMIT");
    }

    const failUpper = encodeQrMatrix("A".repeat(214));
    expect(failUpper.ok).toBe(false);
    if (!failUpper.ok) {
      expect(failUpper.error.code).toBe("RESOURCE_LIMIT");
    }

    // Multi-byte UTF-8 exceeding 213 bytes (72 x 3-byte chars = 216 bytes)
    const failUtf8 = encodeQrMatrix("€".repeat(72));
    expect(failUtf8.ok).toBe(false);
    if (!failUtf8.ok) {
      expect(failUtf8.error.code).toBe("RESOURCE_LIMIT");
    }
  });

  it("rejects invalid UTF-16 lone surrogates cleanly", () => {
    const res = encodeQrMatrix("\uD800");
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("MALFORMED_PAYLOAD");
    }
  });

  it("is strictly deterministic across repeated invocations", () => {
    const input = "GEPUB1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ2A3B4C";
    const r1 = encodeQrMatrix(input);
    const r2 = encodeQrMatrix(input);
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    if (!r1.ok || !r2.ok) return;
    expect(r1.value.version).toBe(r2.value.version);
    expect(r1.value.size).toBe(r2.value.size);
    expect(r1.value.modules).toEqual(r2.value.modules);
  });

  it("renders a single-path SVG with 4-module quiet zone, accessible attributes, and zero inline styles", () => {
    interface MockSvgNode {
      ns: string;
      tag: string;
      attrs: Record<string, string>;
      children: MockSvgNode[];
      setAttribute(name: string, value: string): void;
      appendChild(child: MockSvgNode): MockSvgNode;
    }

    const prevDocument = globalThis.document;
    try {
      const mockDoc = {
        createElementNS(ns: string, tag: string): MockSvgNode {
          const node: MockSvgNode = {
            ns,
            tag,
            attrs: {},
            children: [],
            setAttribute(name: string, value: string): void {
              this.attrs[name] = value;
            },
            appendChild(child: MockSvgNode): MockSvgNode {
              this.children.push(child);
              return child;
            },
          };
          return node;
        },
      };
      (globalThis as unknown as { document: typeof mockDoc }).document = mockDoc;

      const svgRes = renderQrSvg("HELLO WORLD", "Recipient key QR");
      expect(svgRes.ok).toBe(true);
      if (!svgRes.ok) return;

      const svg = svgRes.value as unknown as MockSvgNode;
      expect(svg.ns).toBe("http://www.w3.org/2000/svg");
      expect(svg.tag).toBe("svg");
      // Version 1 size = 21; quiet zone = 4 on each side => 29x29 viewBox
      expect(svg.attrs["viewBox"]).toBe("0 0 29 29");
      expect(svg.attrs["role"]).toBe("img");
      expect(svg.attrs["aria-label"]).toBe("Recipient key QR");
      expect(svg.attrs["style"]).toBeUndefined();

      expect(svg.children.length).toBe(2);
      const [bg, path] = svg.children;
      expect(bg?.tag).toBe("rect");
      expect(bg?.attrs["width"]).toBe("29");
      expect(bg?.attrs["height"]).toBe("29");
      expect(bg?.attrs["style"]).toBeUndefined();

      expect(path?.tag).toBe("path");
      expect(path?.attrs["style"]).toBeUndefined();
      // Top-left finder dark module starts at (quietZone=4, quietZone=4) with 7-module run
      expect(path?.attrs["d"]).toContain("M4 4h7v1h-7z");
    } finally {
      (globalThis as unknown as { document: Document | undefined }).document = prevDocument;
    }
  });

  it("PBT: ISO/IEC 18004 roundtrip over arbitrary 0..213-byte alphanumeric, ASCII, and UTF-8 payloads (250 runs)", () => {
    const encoder = new TextEncoder();
    const alnumRe = /^[0-9A-Z $%*+\-./:]+$/;
    const alnumCharArb = fc.constantFrom(...Array.from(ALNUM_CHARSET));
    const unicodeCharArb = fc.constantFrom(
      ...Array.from("abcdefghijklmnopqrstuvwxyz0123456789!@#&*()_=[]{}|;?',<>~`éñüΩЖ中日🔒🌿🚀"),
    );

    const truncateToUtf8ByteCap = (s: string, maxBytes: number): string => {
      let out = "";
      let used = 0;
      for (const cp of s) {
        const len = encoder.encode(cp).byteLength;
        if (used + len > maxBytes) break;
        out += cp;
        used += len;
      }
      return out;
    };

    const payloadArb = fc.oneof(
      fc.stringOf(alnumCharArb, { minLength: 0, maxLength: 213 }),
      fc.string({ minLength: 0, maxLength: 213 }).map((s) =>
        truncateToUtf8ByteCap(
          s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, ""),
          213,
        ),
      ),
      fc.stringOf(unicodeCharArb, { minLength: 0, maxLength: 120 }).map((s) => truncateToUtf8ByteCap(s, 213)),
    );

    fc.assert(
      fc.property(payloadArb, (payload) => {
        const byteLen = encoder.encode(payload).byteLength;
        expect(byteLen).toBeLessThanOrEqual(213);

        const res = encodeQrMatrix(payload);
        expect(res.ok).toBe(true);
        if (!res.ok) return;

        expect(res.value.version).toBeGreaterThanOrEqual(1);
        expect(res.value.version).toBeLessThanOrEqual(10);
        expect(res.value.size).toBe(4 * res.value.version + 17);

        // Full independent ISO/IEC 18004 structural + BCH + Reed-Solomon syndrome decode
        const decoded = decodeAndVerifyQrMatrix(res.value);
        expect(decoded.text).toBe(payload);
        const expectedMode = payload.length > 0 && alnumRe.test(payload) ? "alnum" : "byte";
        expect(decoded.mode).toBe(expectedMode);

        // Determinism check
        const res2 = encodeQrMatrix(payload);
        expect(res2.ok).toBe(true);
        if (res2.ok) {
          expect(res2.value.version).toBe(res.value.version);
          expect(res2.value.modules).toEqual(res.value.modules);
        }
      }),
      { seed: 20261804, numRuns: 250 },
    );

    // Payloads exceeding 213 UTF-8 bytes ALWAYS reject fail-closed with RESOURCE_LIMIT
    fc.assert(
      fc.property(
        fc.integer({ min: 214, max: 300 }),
        fc.constantFrom("a", "A", "0", "x"),
        (len, ch) => {
          const res = encodeQrMatrix(ch.repeat(len));
          expect(res.ok).toBe(false);
          if (!res.ok) {
            expect(res.error.code).toBe("RESOURCE_LIMIT");
          }
        },
      ),
      { seed: 20261805, numRuns: 50 },
    );
  });
});
