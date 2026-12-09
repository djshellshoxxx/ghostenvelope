/**
 * Zero-dependency pure-TypeScript QR Code generator (ISO/IEC 18004).
 * Supports Versions 1..10, Error Correction Level M (15% recovery),
 * Alphanumeric mode (compact Version 4 for uppercase Bech32m GEPUB1... keys),
 * and Byte mode (up to 213 UTF-8 bytes at Version 10-M).
 *
 * Security invariants:
 * - Zero network calls, zero Canvas APIs, zero inline style attributes.
 * - Renders strictly via document.createElementNS for inline SVG output.
 */

import { encodeUtf8Strict, err, ok, type Result } from "../shared/index.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const ALNUM_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
const ALNUM_RE = /^[0-9A-Z $%*+\-./:]+$/;
const MAX_QR_BYTES = 213;
const QUIET_ZONE_MODULES = 4;

export interface QrMatrix {
  readonly size: number;
  readonly version: number;
  readonly modules: Uint8Array;
}

interface VersionSpecM {
  readonly version: number;
  readonly totalCodewords: number;
  readonly totalDataCodewords: number;
  readonly ecPerBlock: number;
  readonly g1Blocks: number;
  readonly g1Data: number;
  readonly g2Blocks: number;
  readonly g2Data: number;
  readonly alignmentCoords: readonly number[];
}

/**
 * Exact ISO/IEC 18004 Tables 9 & E.1 parameters for Versions 1..10 at EC Level M.
 */
const VERSION_SPECS_M: readonly VersionSpecM[] = Object.freeze([
  { version: 1, totalCodewords: 26, totalDataCodewords: 16, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, g2Blocks: 0, g2Data: 0, alignmentCoords: [] },
  { version: 2, totalCodewords: 44, totalDataCodewords: 28, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 18] },
  { version: 3, totalCodewords: 70, totalDataCodewords: 44, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 22] },
  { version: 4, totalCodewords: 100, totalDataCodewords: 64, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 26] },
  { version: 5, totalCodewords: 134, totalDataCodewords: 86, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 30] },
  { version: 6, totalCodewords: 172, totalDataCodewords: 108, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 34] },
  { version: 7, totalCodewords: 196, totalDataCodewords: 124, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, g2Blocks: 0, g2Data: 0, alignmentCoords: [6, 22, 38] },
  { version: 8, totalCodewords: 242, totalDataCodewords: 154, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, alignmentCoords: [6, 24, 42] },
  { version: 9, totalCodewords: 292, totalDataCodewords: 182, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, alignmentCoords: [6, 26, 46] },
  { version: 10, totalCodewords: 346, totalDataCodewords: 216, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, alignmentCoords: [6, 28, 50] },
]);

// --- GF(256) arithmetic with primitive polynomial 0x11D ---
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if ((x & 0x100) !== 0) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

const RS_GEN_CACHE = new Map<number, Uint8Array>();

function rsGeneratorPoly(degree: number): Uint8Array {
  const cached = RS_GEN_CACHE.get(degree);
  if (cached) return cached;

  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j++) {
      const coeff = poly[j]!;
      next[j] = next[j]! ^ coeff;
      next[j + 1] = next[j + 1]! ^ gfMul(coeff, factor);
    }
    poly = next;
  }
  RS_GEN_CACHE.set(degree, poly);
  return poly;
}

function rsComputeEcc(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i]! ^ rem[0]!;
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1]!;
    }
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] = rem[j]! ^ gfMul(gen[j + 1]!, factor);
      }
    }
  }
  return rem;
}

// --- Bit buffer helper ---
class BitBuffer {
  private readonly bits: number[] = [];

  public append(value: number, bitLength: number): void {
    for (let i = bitLength - 1; i >= 0; i--) {
      this.bits.push((value >>> i) & 1);
    }
  }

  public get length(): number {
    return this.bits.length;
  }

  public toPaddedCodewords(targetBytes: number): Uint8Array {
    const targetBits = targetBytes * 8;
    const terminatorLen = Math.min(4, targetBits - this.bits.length);
    for (let i = 0; i < terminatorLen; i++) {
      this.bits.push(0);
    }
    while (this.bits.length % 8 !== 0) {
      this.bits.push(0);
    }
    const out = new Uint8Array(targetBytes);
    const dataBytes = this.bits.length / 8;
    for (let b = 0; b < dataBytes; b++) {
      let byte = 0;
      for (let k = 0; k < 8; k++) {
        byte = (byte << 1) | this.bits[b * 8 + k]!;
      }
      out[b] = byte;
    }
    let padToggle = false;
    for (let b = dataBytes; b < targetBytes; b++) {
      out[b] = padToggle ? 0x11 : 0xec;
      padToggle = !padToggle;
    }
    return out;
  }
}

function selectVersionM(isAlnum: boolean, length: number): VersionSpecM | null {
  for (const spec of VERSION_SPECS_M) {
    const capacityBits = spec.totalDataCodewords * 8;
    let neededBits: number;
    if (isAlnum) {
      const countBits = spec.version <= 9 ? 9 : 11;
      const dataBits = Math.floor(length / 2) * 11 + (length % 2) * 6;
      neededBits = 4 + countBits + dataBits;
    } else {
      const countBits = spec.version <= 9 ? 8 : 16;
      neededBits = 4 + countBits + length * 8;
    }
    if (neededBits <= capacityBits) {
      return spec;
    }
  }
  return null;
}

function buildDataCodewords(
  text: string,
  utf8Bytes: Uint8Array,
  isAlnum: boolean,
  spec: VersionSpecM,
): Uint8Array {
  const buf = new BitBuffer();
  if (isAlnum) {
    buf.append(0b0010, 4);
    buf.append(text.length, spec.version <= 9 ? 9 : 11);
    let i = 0;
    while (i + 1 < text.length) {
      const v1 = ALNUM_CHARSET.indexOf(text[i]!);
      const v2 = ALNUM_CHARSET.indexOf(text[i + 1]!);
      buf.append(v1 * 45 + v2, 11);
      i += 2;
    }
    if (i < text.length) {
      buf.append(ALNUM_CHARSET.indexOf(text[i]!), 6);
    }
  } else {
    buf.append(0b0100, 4);
    buf.append(utf8Bytes.byteLength, spec.version <= 9 ? 8 : 16);
    for (let i = 0; i < utf8Bytes.byteLength; i++) {
      buf.append(utf8Bytes[i]!, 8);
    }
  }
  return buf.toPaddedCodewords(spec.totalDataCodewords);
}

function interleaveBlocks(dataCodewords: Uint8Array, spec: VersionSpecM): Uint8Array {
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;

  for (let i = 0; i < spec.g1Blocks; i++) {
    const block = dataCodewords.subarray(offset, offset + spec.g1Data);
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEcc(block, spec.ecPerBlock));
    offset += spec.g1Data;
  }
  for (let i = 0; i < spec.g2Blocks; i++) {
    const block = dataCodewords.subarray(offset, offset + spec.g2Data);
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEcc(block, spec.ecPerBlock));
    offset += spec.g2Data;
  }

  const out = new Uint8Array(spec.totalCodewords);
  let outPos = 0;
  const maxDataLen = Math.max(spec.g1Data, spec.g2Data);

  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      const blk = dataBlocks[b]!;
      if (col < blk.length) {
        out[outPos++] = blk[col]!;
      }
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (let b = 0; b < ecBlocks.length; b++) {
      out[outPos++] = ecBlocks[b]![col]!;
    }
  }

  return out;
}

// --- Matrix construction ---
function computeFormatBitsM(mask: number): number {
  // EC Level M indicator = 00; 5-bit data = (0b00 << 3) | mask
  const data5 = mask & 0x07;
  let rem = data5 << 10;
  for (let bit = 14; bit >= 10; bit--) {
    if (((rem >>> bit) & 1) !== 0) {
      rem ^= 0x537 << (bit - 10);
    }
  }
  return ((data5 << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version: number): number {
  let rem = version << 12;
  for (let bit = 17; bit >= 12; bit--) {
    if (((rem >>> bit) & 1) !== 0) {
      rem ^= 0x1f25 << (bit - 12);
    }
  }
  return (version << 12) | rem;
}

function setFunctionModule(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  row: number,
  col: number,
  dark: boolean,
): void {
  const idx = row * size + col;
  modules[idx] = dark ? 1 : 0;
  isFunction[idx] = 1;
}

function drawFinderWithSeparator(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  topRow: number,
  leftCol: number,
): void {
  for (let dr = -1; dr <= 7; dr++) {
    const r = topRow + dr;
    if (r < 0 || r >= size) continue;
    for (let dc = -1; dc <= 7; dc++) {
      const c = leftCol + dc;
      if (c < 0 || c >= size) continue;
      const inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const dark =
        inFinder &&
        (dr === 0 ||
          dr === 6 ||
          dc === 0 ||
          dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setFunctionModule(modules, isFunction, size, r, c, dark);
    }
  }
}

function drawAlignmentPattern(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  centerRow: number,
  centerCol: number,
): void {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunctionModule(modules, isFunction, size, centerRow + dr, centerCol + dc, dist !== 1);
    }
  }
}

function drawFormatInfo(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  formatBits: number,
): void {
  // Copy 1: around top-left finder (bits 14..0)
  const copy1Coords: ReadonlyArray<readonly [number, number]> = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5],
    [8, 7], [8, 8], [7, 8],
    [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    const [r, c] = copy1Coords[i]!;
    const dark = ((formatBits >>> (14 - i)) & 1) !== 0;
    setFunctionModule(modules, isFunction, size, r, c, dark);
  }

  // Copy 2: bottom-left vertical (bits 14..8) + top-right horizontal (bits 7..0)
  for (let i = 0; i < 7; i++) {
    const dark = ((formatBits >>> (14 - i)) & 1) !== 0;
    setFunctionModule(modules, isFunction, size, size - 1 - i, 8, dark);
  }
  for (let i = 0; i < 8; i++) {
    const dark = ((formatBits >>> (7 - i)) & 1) !== 0;
    setFunctionModule(modules, isFunction, size, 8, size - 8 + i, dark);
  }
}

function drawVersionInfo(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  version: number,
): void {
  if (version < 7) return;
  const bits = computeVersionBits(version);
  for (let i = 0; i < 18; i++) {
    const dark = ((bits >>> i) & 1) !== 0;
    const a = Math.floor(i / 3);
    const b = i % 3;
    // Top-right 6x3 block
    setFunctionModule(modules, isFunction, size, a, size - 11 + b, dark);
    // Bottom-left 3x6 block
    setFunctionModule(modules, isFunction, size, size - 11 + b, a, dark);
  }
}

function placeDataCodewords(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  codewords: Uint8Array,
): void {
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  let upward = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) {
      rightCol = 5;
    }
    for (let step = 0; step < size; step++) {
      const row = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const col = rightCol - dx;
        const idx = row * size + col;
        if (isFunction[idx] !== 0) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3]! >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[idx] = dark;
      }
    }
    upward = !upward;
  }
}

function maskCondition(mask: number, row: number, col: number): boolean {
  switch (mask) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function applyMask(
  baseModules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  mask: number,
): Uint8Array {
  const out = new Uint8Array(baseModules);
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      const idx = r * size + c;
      if (isFunction[idx] === 0 && maskCondition(mask, r, c)) {
        out[idx] = out[idx]! ^ 1;
      }
    }
  }
  drawFormatInfo(out, isFunction, size, computeFormatBitsM(mask));
  return out;
}

function evaluatePenalty(modules: Uint8Array, size: number): number {
  let penalty = 0;

  // Rule N1: adjacent same-color runs >= 5 in rows and columns
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    let runColor = modules[rowOff]!;
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      const v = modules[rowOff + c]!;
      if (v === runColor) {
        runLen++;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = v;
        runLen = 1;
      }
    }
  }

  for (let c = 0; c < size; c++) {
    let runColor = modules[c]!;
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      const v = modules[r * size + c]!;
      if (v === runColor) {
        runLen++;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = v;
        runLen = 1;
      }
    }
  }

  // Rule N2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r++) {
    const rowOff = r * size;
    const nextOff = (r + 1) * size;
    for (let c = 0; c < size - 1; c++) {
      const v = modules[rowOff + c]!;
      if (
        v === modules[rowOff + c + 1]! &&
        v === modules[nextOff + c]! &&
        v === modules[nextOff + c + 1]!
      ) {
        penalty += 3;
      }
    }
  }

  // Rule N3: 1:1:3:1:1 finder-like patterns preceded or followed by 4 light modules
  const isPattern1 = (get: (i: number) => number, start: number): boolean =>
    get(start) === 1 &&
    get(start + 1) === 0 &&
    get(start + 2) === 1 &&
    get(start + 3) === 1 &&
    get(start + 4) === 1 &&
    get(start + 5) === 0 &&
    get(start + 6) === 1 &&
    get(start + 7) === 0 &&
    get(start + 8) === 0 &&
    get(start + 9) === 0 &&
    get(start + 10) === 0;

  const isPattern2 = (get: (i: number) => number, start: number): boolean =>
    get(start) === 0 &&
    get(start + 1) === 0 &&
    get(start + 2) === 0 &&
    get(start + 3) === 0 &&
    get(start + 4) === 1 &&
    get(start + 5) === 0 &&
    get(start + 6) === 1 &&
    get(start + 7) === 1 &&
    get(start + 8) === 1 &&
    get(start + 9) === 0 &&
    get(start + 10) === 1;

  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    const getRow = (i: number): number => modules[rowOff + i]!;
    for (let c = 0; c <= size - 11; c++) {
      if (isPattern1(getRow, c) || isPattern2(getRow, c)) {
        penalty += 40;
      }
    }
  }

  for (let c = 0; c < size; c++) {
    const getCol = (i: number): number => modules[i * size + c]!;
    for (let r = 0; r <= size - 11; r++) {
      if (isPattern1(getCol, r) || isPattern2(getCol, r)) {
        penalty += 40;
      }
    }
  }

  // Rule N4: balance of dark vs light modules
  let darkCount = 0;
  const totalModules = size * size;
  for (let i = 0; i < totalModules; i++) {
    darkCount += modules[i]!;
  }
  const deviationSteps = Math.floor(Math.abs(darkCount * 20 - totalModules * 10) / totalModules);
  penalty += deviationSteps * 10;

  return penalty;
}

/**
 * Encode a string into an ISO/IEC 18004 QR Code matrix (Versions 1..10, EC Level M).
 * Rejects payloads exceeding 213 UTF-8 bytes with RESOURCE_LIMIT.
 */
export function encodeQrMatrix(text: string): Result<QrMatrix> {
  const utf8Bytes = encodeUtf8Strict(text);
  if (utf8Bytes === null) {
    return err("MALFORMED_PAYLOAD", "INVALID_QR_TEXT", "QR input must be valid UTF-8 text.");
  }
  if (utf8Bytes.byteLength > MAX_QR_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "QR_CAPACITY_EXCEEDED",
      `QR input exceeds the ${MAX_QR_BYTES}-byte local QR capacity limit.`,
    );
  }

  const isAlnum = text.length > 0 && ALNUM_RE.test(text);
  const spec = selectVersionM(isAlnum, isAlnum ? text.length : utf8Bytes.byteLength);
  if (!spec) {
    return err(
      "RESOURCE_LIMIT",
      "QR_CAPACITY_EXCEEDED",
      `QR input exceeds the ${MAX_QR_BYTES}-byte local QR capacity limit.`,
    );
  }

  const size = 4 * spec.version + 17;
  const baseModules = new Uint8Array(size * size);
  const isFunction = new Uint8Array(size * size);

  // 1. Finder patterns + separators
  drawFinderWithSeparator(baseModules, isFunction, size, 0, 0);
  drawFinderWithSeparator(baseModules, isFunction, size, 0, size - 7);
  drawFinderWithSeparator(baseModules, isFunction, size, size - 7, 0);

  // 2. Timing patterns
  for (let i = 8; i <= size - 9; i++) {
    const dark = i % 2 === 0;
    setFunctionModule(baseModules, isFunction, size, 6, i, dark);
    setFunctionModule(baseModules, isFunction, size, i, 6, dark);
  }

  // 3. Alignment patterns (v2..v10)
  const coords = spec.alignmentCoords;
  for (let ri = 0; ri < coords.length; ri++) {
    for (let ci = 0; ci < coords.length; ci++) {
      if (
        (ri === 0 && ci === 0) ||
        (ri === 0 && ci === coords.length - 1) ||
        (ri === coords.length - 1 && ci === 0)
      ) {
        continue;
      }
      drawAlignmentPattern(baseModules, isFunction, size, coords[ri]!, coords[ci]!);
    }
  }

  // 4. Dark module at (4*version + 9, 8)
  setFunctionModule(baseModules, isFunction, size, 4 * spec.version + 9, 8, true);

  // 5. Reserve format info areas (filled per mask below)
  drawFormatInfo(baseModules, isFunction, size, computeFormatBitsM(0));

  // 6. Version info (v7..v10)
  drawVersionInfo(baseModules, isFunction, size, spec.version);

  // 7. Encode data, compute RS blocks, interleave, and place in zigzag order
  const dataCodewords = buildDataCodewords(text, utf8Bytes, isAlnum, spec);
  const interleaved = interleaveBlocks(dataCodewords, spec);
  placeDataCodewords(baseModules, isFunction, size, interleaved);

  // 8. Evaluate masks 0..7 and choose minimum penalty score
  let bestModules: Uint8Array = applyMask(baseModules, isFunction, size, 0);
  let bestPenalty = evaluatePenalty(bestModules, size);

  for (let mask = 1; mask < 8; mask++) {
    const candidate = applyMask(baseModules, isFunction, size, mask);
    const penalty = evaluatePenalty(candidate, size);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = candidate;
    }
  }

  return ok({
    size,
    version: spec.version,
    modules: bestModules,
  });
}

/**
 * Render a pure local inline SVG QR code with a 4-module quiet zone,
 * single compact <path> for dark modules, and zero inline style attributes.
 */
export function renderQrSvg(text: string, ariaLabel: string): Result<SVGSVGElement> {
  const encoded = encodeQrMatrix(text);
  if (!encoded.ok) return encoded;

  const { size, modules } = encoded.value;
  const total = size + QUIET_ZONE_MODULES * 2;

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", ariaLabel);
  svg.setAttribute("shape-rendering", "crispEdges");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("x", "0");
  bg.setAttribute("y", "0");
  bg.setAttribute("width", String(total));
  bg.setAttribute("height", String(total));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  const pathParts: string[] = [];
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    const y = r + QUIET_ZONE_MODULES;
    let c = 0;
    while (c < size) {
      if (modules[rowOff + c] === 0) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[rowOff + c] === 1) {
        c++;
      }
      const runLen = c - start;
      pathParts.push(`M${start + QUIET_ZONE_MODULES} ${y}h${runLen}v1h-${runLen}z`);
    }
  }

  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", pathParts.join(""));
  path.setAttribute("fill", "#000000");
  svg.appendChild(path);

  return ok(svg);
}
