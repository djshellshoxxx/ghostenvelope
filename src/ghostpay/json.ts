/**
 * Strict recursive-descent JSON parser and canonical serializer for GhostPay
 * interoperability (docs/GHOSTPAY_INTEROP.md §2.1).
 *
 * Security invariants:
 * - Fatal UTF-8 decoding with ignoreBOM: true (no silent BOM stripping).
 * - Maximum nesting depth of 8.
 * - Safe non-negative integers only (/^(?:0|[1-9][0-9]{0,15})$/ + Number.isSafeInteger).
 * - Rejects duplicate object keys and prototype-pollution keys (__proto__, constructor, prototype).
 * - Rejects unpaired UTF-16 surrogates (raw or \uXXXX-escaped) and unescaped control chars < 0x20.
 * - Plain objects only (Object.create(null) or Object.prototype).
 * - Static safe error messages that never echo untrusted input.
 */

import {
  err,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  ok,
  type Result,
} from "../shared/index.js";

export const MAX_JSON_DEPTH = 8;
export const MAX_JSON_INPUT_CHARS = 131_072;
export const MAX_JSON_CONTAINER_ENTRIES = 2_048;

export type JsonPrimitive = string | number | boolean | null;
export type JsonArray = JsonValue[];
export type JsonObject = { [key: string]: JsonValue };
export type JsonValue = JsonPrimitive | JsonArray | JsonObject;

const SAFE_UINT_RE = /^(?:0|[1-9][0-9]{0,15})$/;
const KEY_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const fatalUtf8NoBomDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class StrictJsonError extends Error {
  readonly reason: string;
  readonly offset: number;

  constructor(reason: string, message: string, offset: number) {
    super(message);
    this.reason = reason;
    this.offset = offset;
  }
}

export function isPlainObject(value: unknown): value is JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === null || proto === Object.prototype;
}

function isJsonWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function parseHex4(src: string, pos: number): number {
  if (pos + 4 > src.length) {
    throw new StrictJsonError("INVALID_UNICODE_ESCAPE", "Incomplete unicode escape in JSON string.", pos);
  }
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const c = src.charCodeAt(pos + i);
    let digit = -1;
    if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
    else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
    else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
    if (digit < 0) {
      throw new StrictJsonError("INVALID_UNICODE_ESCAPE", "Invalid hex digit in unicode escape.", pos + i);
    }
    value = (value << 4) | digit;
  }
  return value;
}

class StrictJsonParser {
  private readonly src: string;
  private readonly maxDepth: number;
  private pos = 0;
  private entryCount = 0;

  constructor(src: string, maxDepth: number) {
    this.src = src;
    this.maxDepth = maxDepth;
  }

  parse(): JsonValue {
    this.skipWhitespace();
    if (this.pos >= this.src.length) {
      throw new StrictJsonError("EMPTY_JSON", "JSON input is empty.", this.pos);
    }
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.pos !== this.src.length) {
      throw new StrictJsonError("TRAILING_DATA", "Unexpected trailing characters after JSON value.", this.pos);
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.src.length && isJsonWhitespace(this.src.charCodeAt(this.pos))) {
      this.pos++;
    }
  }

  private parseValue(depth: number): JsonValue {
    this.skipWhitespace();
    if (this.pos >= this.src.length) {
      throw new StrictJsonError("UNEXPECTED_EOF", "Unexpected end of JSON input.", this.pos);
    }
    const ch = this.src.charCodeAt(this.pos);
    if (ch === 0x7b) return this.parseObject(depth + 1); // '{'
    if (ch === 0x5b) return this.parseArray(depth + 1); // '['
    if (ch === 0x22) return this.parseString(); // '"'
    if (ch === 0x74) return this.parseLiteral("true", true); // 't'
    if (ch === 0x66) return this.parseLiteral("false", false); // 'f'
    if (ch === 0x6e) return this.parseLiteral("null", null); // 'n'
    if ((ch >= 0x30 && ch <= 0x39) || ch === 0x2d) return this.parseNumber(); // 0-9 or '-'
    throw new StrictJsonError("UNEXPECTED_TOKEN", "Unexpected token in JSON input.", this.pos);
  }

  private parseLiteral<T extends boolean | null>(lit: string, value: T): T {
    if (!this.src.startsWith(lit, this.pos)) {
      throw new StrictJsonError("INVALID_LITERAL", "Invalid JSON literal.", this.pos);
    }
    this.pos += lit.length;
    return value;
  }

  private parseNumber(): number {
    const start = this.pos;
    while (this.pos < this.src.length) {
      const c = this.src.charCodeAt(this.pos);
      if (
        (c >= 0x30 && c <= 0x39) ||
        c === 0x2d ||
        c === 0x2b ||
        c === 0x2e ||
        c === 0x65 ||
        c === 0x45
      ) {
        this.pos++;
      } else {
        break;
      }
    }
    const raw = this.src.slice(start, this.pos);
    if (!SAFE_UINT_RE.test(raw)) {
      throw new StrictJsonError(
        "INVALID_NUMBER",
        "JSON number must be a safe non-negative integer.",
        start,
      );
    }
    const num = Number(raw);
    if (!Number.isSafeInteger(num) || num < 0 || String(num) !== raw) {
      throw new StrictJsonError(
        "UNSAFE_INTEGER",
        "JSON integer exceeds safe non-negative range.",
        start,
      );
    }
    return num;
  }

  private parseString(): string {
    const start = this.pos;
    if (this.src.charCodeAt(this.pos) !== 0x22) {
      throw new StrictJsonError("EXPECTED_STRING", "Expected opening quote for JSON string.", this.pos);
    }
    this.pos++;
    let out = "";
    while (this.pos < this.src.length) {
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x22) {
        this.pos++;
        return out;
      }
      if (c < 0x20) {
        throw new StrictJsonError(
          "UNESCAPED_CONTROL_CHAR",
          "Unescaped control character in JSON string.",
          this.pos,
        );
      }
      if (c === 0x5c) {
        this.pos++;
        if (this.pos >= this.src.length) {
          throw new StrictJsonError("UNTERMINATED_ESCAPE", "Unterminated escape sequence in JSON string.", this.pos);
        }
        const esc = this.src.charCodeAt(this.pos);
        this.pos++;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHex4(this.src, this.pos);
            this.pos += 4;
            if (unit >= 0xd800 && unit <= 0xdbff) {
              // High surrogate MUST be followed immediately by \uXXXX low surrogate.
              if (
                this.pos + 6 > this.src.length ||
                this.src.charCodeAt(this.pos) !== 0x5c ||
                this.src.charCodeAt(this.pos + 1) !== 0x75
              ) {
                throw new StrictJsonError(
                  "LONE_SURROGATE",
                  "Unpaired high surrogate in JSON unicode escape.",
                  this.pos,
                );
              }
              const low = parseHex4(this.src, this.pos + 2);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new StrictJsonError(
                  "LONE_SURROGATE",
                  "Invalid low surrogate following high surrogate in JSON string.",
                  this.pos,
                );
              }
              this.pos += 6;
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new StrictJsonError(
                "LONE_SURROGATE",
                "Unpaired low surrogate in JSON unicode escape.",
                this.pos - 4,
              );
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new StrictJsonError("INVALID_ESCAPE", "Unsupported escape sequence in JSON string.", this.pos - 1);
        }
        continue;
      }
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = this.src.charCodeAt(this.pos + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += this.src.slice(this.pos, this.pos + 2);
          this.pos += 2;
          continue;
        }
        throw new StrictJsonError("LONE_SURROGATE", "Unpaired high surrogate in JSON string.", this.pos);
      }
      if (c >= 0xdc00 && c <= 0xdfff) {
        throw new StrictJsonError("LONE_SURROGATE", "Unpaired low surrogate in JSON string.", this.pos);
      }
      out += String.fromCharCode(c);
      this.pos++;
    }
    throw new StrictJsonError("UNTERMINATED_STRING", "Unterminated JSON string.", start);
  }

  private parseArray(depth: number): JsonArray {
    if (depth > this.maxDepth) {
      throw new StrictJsonError("MAX_DEPTH_EXCEEDED", "JSON nesting depth exceeds maximum allowed.", this.pos);
    }
    this.pos++; // skip '['
    this.skipWhitespace();
    const arr: JsonArray = [];
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x5d) {
      this.pos++;
      return arr;
    }
    while (this.pos < this.src.length) {
      if (++this.entryCount > MAX_JSON_CONTAINER_ENTRIES) {
        throw new StrictJsonError(
          "TOO_MANY_JSON_ENTRIES",
          "JSON container entry count exceeds maximum allowed.",
          this.pos,
        );
      }
      arr.push(this.parseValue(depth));
      this.skipWhitespace();
      if (this.pos >= this.src.length) {
        throw new StrictJsonError("UNTERMINATED_ARRAY", "Unterminated JSON array.", this.pos);
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos++;
        return arr;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonError("EXPECTED_COMMA", "Expected comma or closing bracket in JSON array.", this.pos);
      }
      this.pos++;
    }
    throw new StrictJsonError("UNTERMINATED_ARRAY", "Unterminated JSON array.", this.pos);
  }

  private parseObject(depth: number): JsonObject {
    if (depth > this.maxDepth) {
      throw new StrictJsonError("MAX_DEPTH_EXCEEDED", "JSON nesting depth exceeds maximum allowed.", this.pos);
    }
    this.pos++; // skip '{'
    this.skipWhitespace();
    const obj = Object.create(null) as JsonObject;
    const seen = new Set<string>();
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x7d) {
      this.pos++;
      return obj;
    }
    while (this.pos < this.src.length) {
      if (++this.entryCount > MAX_JSON_CONTAINER_ENTRIES) {
        throw new StrictJsonError(
          "TOO_MANY_JSON_ENTRIES",
          "JSON container entry count exceeds maximum allowed.",
          this.pos,
        );
      }
      this.skipWhitespace();
      if (this.pos >= this.src.length || this.src.charCodeAt(this.pos) !== 0x22) {
        throw new StrictJsonError("EXPECTED_KEY", "Expected string key in JSON object.", this.pos);
      }
      const keyOffset = this.pos;
      const key = this.parseString();
      if (KEY_CONTROL_RE.test(key)) {
        throw new StrictJsonError("FORBIDDEN_CONTROL_KEY", "Control characters are not allowed in JSON object keys.", keyOffset);
      }
      if (FORBIDDEN_KEYS.has(key)) {
        throw new StrictJsonError("FORBIDDEN_KEY", "Forbidden prototype-related key in JSON object.", keyOffset);
      }
      if (seen.has(key)) {
        throw new StrictJsonError("DUPLICATE_KEY", "Duplicate key in JSON object.", keyOffset);
      }
      seen.add(key);

      this.skipWhitespace();
      if (this.pos >= this.src.length || this.src.charCodeAt(this.pos) !== 0x3a) {
        throw new StrictJsonError("EXPECTED_COLON", "Expected colon after JSON object key.", this.pos);
      }
      this.pos++;
      obj[key] = this.parseValue(depth);

      this.skipWhitespace();
      if (this.pos >= this.src.length) {
        throw new StrictJsonError("UNTERMINATED_OBJECT", "Unterminated JSON object.", this.pos);
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos++;
        return obj;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonError("EXPECTED_COMMA", "Expected comma or closing brace in JSON object.", this.pos);
      }
      this.pos++;
    }
    throw new StrictJsonError("UNTERMINATED_OBJECT", "Unterminated JSON object.", this.pos);
  }
}

/**
 * Parse a JSON string strictly according to GhostPay canonical rules.
 */
export function parseStrictJson(input: string, maxDepth = MAX_JSON_DEPTH): Result<JsonValue> {
  if (typeof input !== "string") {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_JSON_INPUT", "JSON input must be a string.");
  }
  if (input.length > MAX_JSON_INPUT_CHARS) {
    return err(
      "RESOURCE_LIMIT",
      "JSON_TOO_LARGE",
      "JSON input exceeds maximum allowed character length.",
    );
  }
  if (hasLoneSurrogate(input)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "LONE_SURROGATE", "JSON input contains an unpaired UTF-16 surrogate.");
  }
  try {
    const parser = new StrictJsonParser(input, maxDepth);
    return ok(parser.parse());
  } catch (caught) {
    if (caught instanceof StrictJsonError) {
      const code =
        caught.reason === "TOO_MANY_JSON_ENTRIES" ? "RESOURCE_LIMIT" : "GHOSTPAY_VALIDATION_FAILED";
      return err(code, caught.reason, caught.message, caught.offset);
    }
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_JSON", "Failed to parse strict JSON.");
  }
}

/**
 * Decode fatal UTF-8 bytes (rejecting BOM and invalid sequences) within maxBytes.
 */
export function decodeStrictUtf8NoBom(bytes: Uint8Array, maxBytes: number): Result<string> {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_BUFFER", "Input must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "Input is empty.");
  }
  if (bytes.byteLength > maxBytes) {
    return err("RESOURCE_LIMIT", "INPUT_TOO_LARGE", "Input exceeds maximum allowed GhostPay byte size.");
  }
  try {
    const text = fatalUtf8NoBomDecoder.decode(bytes);
    if (hasLoneSurrogate(text)) {
      return err("GHOSTPAY_VALIDATION_FAILED", "LONE_SURROGATE", "Input contains an unpaired UTF-16 surrogate.");
    }
    return ok(text);
  } catch {
    return err("GHOSTPAY_VALIDATION_FAILED", "INVALID_UTF8", "Input is not valid UTF-8.");
  }
}

function serializeCanonical(value: unknown, depth: number, maxDepth: number): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0 || Object.is(value, -0)) {
      throw new TypeError("Canonical JSON only supports safe non-negative integers.");
    }
    return String(value);
  }
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) {
      throw new TypeError("Canonical JSON rejects unpaired UTF-16 surrogates.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (depth + 1 > maxDepth) {
      throw new RangeError("Canonical JSON nesting depth exceeded.");
    }
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      parts.push(serializeCanonical(value[i], depth + 1, maxDepth));
    }
    return `[${parts.join(",")}]`;
  }
  if (isPlainObject(value)) {
    if (depth + 1 > maxDepth) {
      throw new RangeError("Canonical JSON nesting depth exceeded.");
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new TypeError("Canonical JSON rejects prototype-related object keys.");
      }
      if (hasLoneSurrogate(key)) {
        throw new TypeError("Canonical JSON rejects unpaired UTF-16 surrogates in keys.");
      }
      const prop = value[key];
      if (prop === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${serializeCanonical(prop, depth + 1, maxDepth)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError("Unsupported value in canonical JSON serialization.");
}

/**
 * Deterministic canonical JSON serialization: UTF-16 lexicographically sorted keys,
 * zero whitespace, safe non-negative integers only, plain objects only.
 */
export function canonicalize(value: unknown, maxDepth = MAX_JSON_DEPTH): string {
  return serializeCanonical(value, 0, maxDepth);
}

/**
 * Parse UTF-8 bytes as strict JSON AND verify that the input bytes are already
 * byte-for-byte identical to canonicalize(parsed).
 */
export function parseStrictCanonicalJsonBytes(
  bytes: Uint8Array,
  maxBytes: number,
  maxDepth = MAX_JSON_DEPTH,
): Result<JsonValue> {
  const decoded = decodeStrictUtf8NoBom(bytes, maxBytes);
  if (!decoded.ok) return decoded;
  const parsed = parseStrictJson(decoded.value, maxDepth);
  if (!parsed.ok) return parsed;
  let canonical: string;
  try {
    canonical = canonicalize(parsed.value, maxDepth);
  } catch {
    return err("GHOSTPAY_VALIDATION_FAILED", "NON_CANONICAL_JSON", "Payload cannot be canonicalized.");
  }
  if (canonical !== decoded.value) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "NON_CANONICAL_JSON",
      "JSON payload is not in canonical byte form.",
    );
  }
  return parsed;
}
