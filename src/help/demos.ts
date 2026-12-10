/**
 * Pure local interactive Help demo calculators and simulators.
 *
 * Security invariants:
 * - Zero DOM, zero network, zero storage.
 * - Imports ONLY ../shared/index.js so Stream 3 compiles independently.
 */

import {
  APP_PNG_LIMITS,
  crc32,
  formatBytes,
  GES1_HEADER_PIXELS,
  MIN_GENV_V1_BYTES,
} from "../shared/index.js";

export type HelpDemoId = "capacity-calc" | "tamper-demo" | "fingerprint-demo";

export interface CapacityDemoResult {
  readonly width: number;
  readonly height: number;
  readonly opaquePercent: number;
  readonly lsbDepth: 1 | 2;
  readonly totalPixels: number;
  readonly opaquePixels: number;
  readonly maxPayloadBytes: number;
  readonly maxPayloadFormatted: string;
  readonly estimatedPayloadAfterHeaderBytes: number;
  readonly exceedsAppPixelCap: boolean;
  readonly guidance: string;
}

export interface TamperDemoResult {
  readonly originalLength: number;
  readonly bitFlipped: boolean;
  readonly flippedByteIndex: number;
  readonly originalByteHex: string;
  readonly mutatedByteHex: string;
  readonly originalChecksumHex: string;
  readonly mutatedChecksumHex: string;
  readonly checksumMatches: boolean;
  readonly plaintextReleased: boolean;
  readonly errorCode: "NONE" | "AUTHENTICATION_FAILED";
  readonly explanation: string;
}

export interface FingerprintDemoResult {
  readonly normalizedA: string;
  readonly normalizedB: string;
  readonly isValidFormatA: boolean;
  readonly isValidFormatB: boolean;
  readonly exactMatch: boolean;
  readonly diffIndices: readonly number[];
  readonly diffCount: number;
  readonly verdict: "match" | "mismatch" | "incomplete";
  readonly explanation: string;
}

export const MAX_TAMPER_DEMO_CHARS = 4_096;
export const MAX_FINGERPRINT_DEMO_CHARS = 256;

const utf8Encoder = new TextEncoder();
const FINGERPRINT_FORMAT_RE = /^[0-9A-F]{4}(?:-[0-9A-F]{4}){7}$/;

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const floored = Math.floor(value);
  if (floored < min) return min;
  if (floored > max) return max;
  return floored;
}

/**
 * Interactive PNG carrier capacity simulator using the exact GES1 formula:
 * floor((max(0, opaquePixels - 32) * 3 * lsbDepth) / 8).
 */
export function calculateCarrierCapacityDemo(
  width: number,
  height: number,
  opaquePercent: number,
  lsbDepth: 1 | 2,
): CapacityDemoResult {
  const safeWidth = clampInt(width, 0, APP_PNG_LIMITS.maxWidth);
  const safeHeight = clampInt(height, 0, APP_PNG_LIMITS.maxHeight);
  const safeOpaquePct = clampInt(opaquePercent, 0, 100);
  const safeDepth: 1 | 2 = lsbDepth === 2 ? 2 : 1;

  const totalPixels = safeWidth * safeHeight;
  const opaquePixels = Math.floor((totalPixels * safeOpaquePct) / 100);
  const usablePixels = Math.max(0, opaquePixels - GES1_HEADER_PIXELS);
  const maxPayloadBytes = Math.floor((usablePixels * 3 * safeDepth) / 8);
  const estimatedPayloadAfterHeaderBytes = Math.max(0, maxPayloadBytes - MIN_GENV_V1_BYTES);
  const exceedsAppPixelCap = totalPixels > APP_PNG_LIMITS.maxPixels;

  let guidance: string;
  if (exceedsAppPixelCap) {
    guidance =
      "Image exceeds the 16,000,000 pixel application limit. Choose a smaller PNG (up to 16 megapixels and 8192x8192).";
  } else if (maxPayloadBytes < MIN_GENV_V1_BYTES) {
    guidance =
      "Carrier has too few fully opaque pixels (alpha = 255) to hold even a minimal GENV v1 envelope header.";
  } else if (safeDepth === 2) {
    guidance =
      "2-bit LSB doubles capacity compared to 1-bit LSB, with slightly more pixel modification. Never rely on LSB hiding alone for undetectability.";
  } else {
    guidance =
      "1-bit LSB is the default mode: it keeps visual distortion minimal while concealing the encrypted .genv bytes inside opaque RGB channels.";
  }

  return {
    width: safeWidth,
    height: safeHeight,
    opaquePercent: safeOpaquePct,
    lsbDepth: safeDepth,
    totalPixels,
    opaquePixels,
    maxPayloadBytes,
    maxPayloadFormatted: formatBytes(maxPayloadBytes),
    estimatedPayloadAfterHeaderBytes,
    exceedsAppPixelCap,
    guidance,
  };
}

/**
 * Interactive single-bit tamper simulator demonstrating why a 1-bit flip
 * invalidates integrity verification and prevents plaintext release.
 */
export function simulateBitFlipDemo(message: string, flipByteIndex: number): TamperDemoResult {
  const safeText =
    typeof message === "string"
      ? message.length > MAX_TAMPER_DEMO_CHARS
        ? message.slice(0, MAX_TAMPER_DEMO_CHARS)
        : message
      : "";
  const originalBytes = utf8Encoder.encode(safeText);
  const origCrc = crc32(originalBytes).toString(16).padStart(8, "0").toUpperCase();

  if (originalBytes.length === 0) {
    return {
      originalLength: 0,
      bitFlipped: false,
      flippedByteIndex: -1,
      originalByteHex: "--",
      mutatedByteHex: "--",
      originalChecksumHex: origCrc,
      mutatedChecksumHex: origCrc,
      checksumMatches: true,
      plaintextReleased: true,
      errorCode: "NONE",
      explanation: "Enter at least one character to simulate a 1-bit modification.",
    };
  }

  const rawIdx = Number.isFinite(flipByteIndex) ? Math.floor(flipByteIndex) : 0;
  const safeIdx = ((rawIdx % originalBytes.length) + originalBytes.length) % originalBytes.length;

  const mutatedBytes = new Uint8Array(originalBytes);
  const origByte = originalBytes[safeIdx]!;
  const mutatedByte = origByte ^ 0x01;
  mutatedBytes[safeIdx] = mutatedByte;

  const mutatedCrc = crc32(mutatedBytes).toString(16).padStart(8, "0").toUpperCase();
  const checksumMatches = origCrc === mutatedCrc;

  return {
    originalLength: originalBytes.length,
    bitFlipped: true,
    flippedByteIndex: safeIdx,
    originalByteHex: origByte.toString(16).padStart(2, "0").toUpperCase(),
    mutatedByteHex: mutatedByte.toString(16).padStart(2, "0").toUpperCase(),
    originalChecksumHex: origCrc,
    mutatedChecksumHex: mutatedCrc,
    checksumMatches,
    plaintextReleased: false,
    errorCode: "AUTHENTICATION_FAILED",
    explanation:
      "Flipping just 1 bit changes the integrity tag completely. GhostEnvelope refuses to release any plaintext bytes when authentication fails.",
  };
}

/**
 * Interactive out-of-band fingerprint comparison simulator demonstrating strict
 * character-by-character verification.
 */
export function simulateFingerprintComparisonDemo(fpA: string, fpB: string): FingerprintDemoResult {
  const normalizedA =
    typeof fpA === "string"
      ? (fpA.length > MAX_FINGERPRINT_DEMO_CHARS ? fpA.slice(0, MAX_FINGERPRINT_DEMO_CHARS) : fpA)
          .trim()
          .toUpperCase()
      : "";
  const normalizedB =
    typeof fpB === "string"
      ? (fpB.length > MAX_FINGERPRINT_DEMO_CHARS ? fpB.slice(0, MAX_FINGERPRINT_DEMO_CHARS) : fpB)
          .trim()
          .toUpperCase()
      : "";
  const isValidFormatA = FINGERPRINT_FORMAT_RE.test(normalizedA);
  const isValidFormatB = FINGERPRINT_FORMAT_RE.test(normalizedB);

  if (normalizedA.length === 0 || normalizedB.length === 0) {
    return {
      normalizedA,
      normalizedB,
      isValidFormatA,
      isValidFormatB,
      exactMatch: false,
      diffIndices: [],
      diffCount: 0,
      verdict: "incomplete",
      explanation:
        "Paste both key fingerprints (for example, XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX) to compare every character.",
    };
  }

  const maxLen = Math.max(normalizedA.length, normalizedB.length);
  const diffIndices: number[] = [];
  for (let i = 0; i < maxLen; i++) {
    if (normalizedA[i] !== normalizedB[i]) {
      diffIndices.push(i);
    }
  }

  const exactMatch = diffIndices.length === 0 && normalizedA.length === normalizedB.length;
  if (exactMatch) {
    return {
      normalizedA,
      normalizedB,
      isValidFormatA,
      isValidFormatB,
      exactMatch: true,
      diffIndices,
      diffCount: 0,
      verdict: "match",
      explanation: isValidFormatA
        ? "All 32 hex characters match exactly. When confirmed over an independent channel, this verifies you hold the recipient's genuine public key."
        : "Both strings match character-for-character, though they do not match the standard 8-group GhostEnvelope fingerprint format.",
    };
  }

  return {
    normalizedA,
    normalizedB,
    isValidFormatA,
    isValidFormatB,
    exactMatch: false,
    diffIndices,
    diffCount: diffIndices.length,
    verdict: "mismatch",
    explanation: `Mismatch detected at ${diffIndices.length} position(s). Even a single differing character means a different key or a possible key-substitution attack — do NOT proceed until resolved out of band.`,
  };
}
