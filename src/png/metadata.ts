/**
 * Safe bounded PNG ancillary metadata inspector (GE05-C).
 *
 * Enumerates ancillary chunks (everything except IHDR, PLTE, IDAT, IEND)
 * without EVER inflating zTXt or iTXt chunks (anti-compression-bomb invariant).
 * Extracts bounded printable ASCII previews from uncompressed tEXt chunks only.
 */

import {
  APP_PNG_LIMITS,
  err,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";
import { resolveLimits, validatePngPreflight, type PngLimits } from "./preflight.js";

export interface AncillaryChunkInfo {
  readonly type: string;
  readonly byteLength: number;
  readonly preview?: string;
}

export interface PngMetadataReport {
  readonly chunkCount: number;
  readonly ancillaryChunks: readonly AncillaryChunkInfo[];
  readonly hasCompressedText: boolean;
  readonly hasExif: boolean;
}

const CRITICAL_CHUNKS = new Set<string>(["IHDR", "PLTE", "IDAT", "IEND"]);
const MAX_TEXT_PREVIEW_BYTES = 512;
const MAX_TEXT_PREVIEWS = 32;

function resolveAppLimits(overrides?: Partial<PngLimits>): PngLimits {
  if (!overrides) return resolveLimits(APP_PNG_LIMITS);
  const merged: Partial<PngLimits> = { ...APP_PNG_LIMITS };
  for (const key of Object.keys(APP_PNG_LIMITS) as (keyof PngLimits)[]) {
    const val = overrides[key];
    if (val !== undefined) {
      merged[key] = val;
    }
  }
  return resolveLimits(merged);
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

function toPrintableAscii(bytes: Uint8Array, start: number, end: number): string {
  let out = "";
  for (let i = start; i < end; i++) {
    const b = bytes[i]!;
    out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
  }
  return out;
}

function extractTextPreview(bytes: Uint8Array, dataStart: number, byteLength: number): string {
  const inspectLen = Math.min(byteLength, MAX_TEXT_PREVIEW_BYTES);
  const inspectEnd = dataStart + inspectLen;
  let nulPos = -1;
  for (let i = dataStart; i < inspectEnd; i++) {
    if (bytes[i] === 0) {
      nulPos = i;
      break;
    }
  }
  if (nulPos === -1) {
    return toPrintableAscii(bytes, dataStart, inspectEnd);
  }
  const keyword = toPrintableAscii(bytes, dataStart, nulPos);
  const value = toPrintableAscii(bytes, nulPos + 1, inspectEnd);
  const formatted = `${keyword}: ${value}`;
  return formatted.length > MAX_TEXT_PREVIEW_BYTES
    ? formatted.slice(0, MAX_TEXT_PREVIEW_BYTES)
    : formatted;
}

/**
 * Inspect PNG ancillary metadata without inflating IDAT, zTXt, or iTXt chunks.
 * Invalid caller limit configuration throws RangeError; untrusted input returns
 * a typed Result failure and never throws.
 */
export function inspectPngMetadata(
  input: Uint8Array,
  limits?: Partial<PngLimits>,
  options?: { readonly skipCrc?: boolean },
): Result<PngMetadataReport> {
  const effectiveLimits = resolveAppLimits(limits);

  if (!isUint8Array(input)) {
    return err("UNSUPPORTED_FORMAT", "NOT_BYTES", "input is not a Uint8Array");
  }
  if (isSharedBuffer(input)) {
    return err("UNSUPPORTED_FORMAT", "SHARED_INPUT", "shared input memory is not supported");
  }

  const raw: ArrayBufferView = input;
  const bytes =
    raw instanceof Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  const preflight = validatePngPreflight(bytes, effectiveLimits, options);
  if (!preflight.ok) {
    return err(
      preflight.error.code,
      preflight.error.reason,
      preflight.error.message,
      preflight.error.offset,
    );
  }

  const ancillaryChunks: AncillaryChunkInfo[] = [];
  let hasCompressedText = false;
  let hasExif = false;
  let previewCount = 0;

  let pos = 8;
  const len = bytes.length;
  while (pos < len) {
    const chunkLen = readU32BE(bytes, pos);
    const type = String.fromCharCode(
      bytes[pos + 4]!,
      bytes[pos + 5]!,
      bytes[pos + 6]!,
      bytes[pos + 7]!,
    );
    const dataStart = pos + 8;

    if (!CRITICAL_CHUNKS.has(type)) {
      if (type === "zTXt" || type === "iTXt") {
        hasCompressedText = true;
        ancillaryChunks.push({ type, byteLength: chunkLen });
      } else if (type === "eXIf") {
        hasExif = true;
        ancillaryChunks.push({ type, byteLength: chunkLen });
      } else if (type === "tEXt" && previewCount < MAX_TEXT_PREVIEWS) {
        previewCount++;
        ancillaryChunks.push({
          type,
          byteLength: chunkLen,
          preview: extractTextPreview(bytes, dataStart, chunkLen),
        });
      } else {
        ancillaryChunks.push({ type, byteLength: chunkLen });
      }
    }

    pos = dataStart + chunkLen + 4;
  }

  return ok({
    chunkCount: preflight.info.chunkCount,
    ancillaryChunks,
    hasCompressedText,
    hasExif,
  });
}
