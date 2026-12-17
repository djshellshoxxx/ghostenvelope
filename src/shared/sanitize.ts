/**
 * Strict filename, MIME, UTF-8, and display formatting utilities.
 * Strips path traversal, C0/C1/BiDi control characters, and Windows reserved
 * device names. Pure functions, zero DOM/network dependencies.
 */

const FORBIDDEN_FILENAME_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
const FORBIDDEN_FILENAME_GLOBAL_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9\u00b2\u00b3\u00b9]|lpt[1-9\u00b2\u00b3\u00b9])(?:\s*(?:\..*)?)?$/i;
const PRINTABLE_ASCII_RE = /^[\x20-\x7e]*$/;
const MIME_SAFE_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$/i;

const utf8Encoder = new TextEncoder();
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i++;
      else return true;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function stripLoneSurrogates(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += s[i]! + s[i + 1]!;
        i++;
      }
    } else if (c < 0xdc00 || c > 0xdfff) {
      out += s[i]!;
    }
  }
  return out;
}

function isDotOrWhitespace(ch: string): boolean {
  return ch === "." || /\s/.test(ch);
}

function trimDotsAndSpaces(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && isDotOrWhitespace(s[start]!)) start++;
  while (end > start && isDotOrWhitespace(s[end - 1]!)) end--;
  return s.slice(start, end);
}

function truncateUtf8Bytes(s: string, maxBytes: number): string {
  let out = "";
  let bytes = 0;
  for (const cp of s) {
    const cpLen = utf8Encoder.encode(cp).byteLength;
    if (bytes + cpLen > maxBytes) break;
    out += cp;
    bytes += cpLen;
  }
  return out;
}

export function decodeUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return fatalUtf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

export function encodeUtf8Strict(text: string): Uint8Array | null {
  if (typeof text !== "string" || hasLoneSurrogate(text)) return null;
  return utf8Encoder.encode(text);
}

/**
 * Validate a filename stored inside an envelope innerHeader or GEAR archive.
 * Rejects slashes, path-segment traversal (. or ..), control/BiDi chars,
 * lone surrogates, and >255 UTF-8 bytes. Empty string allowed only when
 * `allowEmpty` is true.
 */
export function isValidEnvelopeFilename(name: string, allowEmpty = false): boolean {
  if (typeof name !== "string" || hasLoneSurrogate(name)) return false;
  if (name.length === 0) return allowEmpty;
  if (name === "." || name === "..") return false;
  if (name.includes("/") || name.includes("\\")) return false;
  if (FORBIDDEN_FILENAME_RE.test(name)) return false;
  if (utf8Encoder.encode(name).byteLength > 255) return false;
  return true;
}

/**
 * Sanitize any untrusted filename into a safe flat download basename.
 * Never throws; always returns a safe non-empty filename <= 200 UTF-8 bytes.
 */
export function sanitizeFilename(raw: string | undefined | null, fallback = "decrypted-file.bin"): string {
  if (typeof raw !== "string" || raw.length === 0) return fallback;
  const segments = raw.split(/[\\/]/);
  let base = segments[segments.length - 1] ?? "";
  // Strip forbidden Unicode ranges first (preserving valid non-BMP chars), then lone surrogates.
  base = stripLoneSurrogates(base.replace(FORBIDDEN_FILENAME_GLOBAL_RE, "")).replace(/[<>:"|?*]/g, "_");
  base = trimDotsAndSpaces(base);
  if (base.length === 0 || base === "." || base === "..") return fallback;

  let out = trimDotsAndSpaces(truncateUtf8Bytes(base, 200));
  if (out.length === 0 || out === "." || out === "..") return fallback;
  if (WINDOWS_RESERVED_RE.test(out)) {
    const truncated = trimDotsAndSpaces(truncateUtf8Bytes(out, 199));
    if (truncated.length === 0 || truncated === "." || truncated === "..") return fallback;
    out = `_${truncated}`;
  }
  return out.length > 0 && out !== "." && out !== ".." ? out : fallback;
}

export function isValidMimeAscii(mime: string): boolean {
  if (typeof mime !== "string") return false;
  if (mime.length > 127) return false;
  return PRINTABLE_ASCII_RE.test(mime);
}

export function sanitizeMimeType(raw: string | undefined | null): string {
  if (typeof raw !== "string") return "application/octet-stream";
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length <= 127 && MIME_SAFE_RE.test(trimmed)) return trimmed;
  return "application/octet-stream";
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.floor(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatHexPreview(bytes: Uint8Array, maxBytes = 256): string {
  const limit = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let offset = 0; offset < limit; offset += 16) {
    const addr = offset.toString(16).padStart(6, "0");
    const hexParts: string[] = [];
    let ascii = "";
    for (let i = 0; i < 16; i++) {
      if (offset + i < limit) {
        const b = bytes[offset + i]!;
        hexParts.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
    }
    lines.push(`${addr}  ${hexParts.slice(0, 8).join(" ")}  ${hexParts.slice(8).join(" ")}  |${ascii}|`);
  }
  if (bytes.length > limit) {
    lines.push(`... (${bytes.length - limit} additional bytes omitted)`);
  }
  return lines.join("\n");
}
