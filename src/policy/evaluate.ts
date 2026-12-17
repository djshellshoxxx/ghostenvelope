/**
 * Pure, DOM-free, storage-free GhostEnvelope v2 expiration-policy validation,
 * strict null-prototype JSON record parsing, clock-rollback math, and CAS
 * transition helpers (docs/EXPIRATION_POLICY.md §§3–5).
 *
 * Safe to import from `src/envelope/`, Web Workers, and Node.js.
 */

import {
  EXPIRATION_DURATION_PRESETS_MS,
  MAX_EXPIRY_TIMESTAMP_MS,
  MAX_EXTRACTION_LIMIT,
  POLICY_FLAGS,
  err,
  hasLoneSurrogate,
  isSharedBuffer,
  isUint8Array,
  ok,
  type ExpirationDurationPreset,
  type Result,
} from "../shared/index.js";
import type {
  AuthenticatedEnvelopePolicy,
  ExpirationPolicyConfig,
  HighWaterClockRecord,
  OpenedPolicySummary,
  StoredPolicyRecord,
} from "./types.js";

// --- Canonical Policy & Storage Constants ---

export const POLICY_STORAGE_PREFIX = "ge_policy_v1:";
export const POLICY_HWM_STORAGE_KEY = "ge_policy_v1:__hwm";

export const POLICY_ID_BYTES = 16;
export const POLICY_ID_HEX_LENGTH = 32;
export const DEVICE_KEY_BYTES = 32;
export const DEVICE_KEY_HEX_LENGTH = 64;
export const ZERO_POLICY_ID_HEX = "00000000000000000000000000000000";

export const MIN_CUSTOM_DURATION_MS = 60_000; // 1 minute
export const MAX_CUSTOM_DURATION_MS = 3_650 * 86_400_000; // 3,650 days
export const DEFAULT_LEASE_SETTLE_WINDOW_MS = 50;
export const MAX_LEASE_SETTLE_WINDOW_MS = 5_000;
export const MAX_POLICY_RECORD_JSON_CHARS = 4_096;

const POLICY_ID_HEX_RE = /^[0-9a-f]{32}$/;
const LEASE_TAB_ID_RE = /^[A-Za-z0-9_-]{0,64}$/;
const SAFE_NON_NEG_INT_RE = /^(?:0|[1-9][0-9]{0,15})$/;
const UTC_ISO_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?Z$/;

const FORBIDDEN_JSON_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const STORED_POLICY_RECORD_KEYS: ReadonlySet<string> = new Set([
  "v",
  "mode",
  "policyIdHex",
  "deviceKeyHex",
  "usedCount",
  "maxCount",
  "expiresAtMs",
  "revoked",
  "revSeq",
  "leaseTabId",
  "updatedAtMs",
]);

const HWM_RECORD_KEYS: ReadonlySet<string> = new Set(["v", "maxSeenUtcMs"]);

const CORRUPTED_RECORD_MESSAGE =
  "Local policy storage record is corrupted and cannot be trusted.";

// --- Hex & Key Helpers ---

function nibbleToLowerHexCode(n: number): number {
  return n + 0x30 + (((9 - n) >> 31) & 0x27);
}

/** Encode raw bytes as strict lowercase hexadecimal using branchless arithmetic. */
export function bytesToLowerHex(bytes: Uint8Array): string {
  if (!isUint8Array(bytes) || isSharedBuffer(bytes)) {
    throw new TypeError("Expected a non-shared Uint8Array.");
  }
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i]!;
    out += String.fromCharCode(
      nibbleToLowerHexCode((b >>> 4) & 0x0f),
      nibbleToLowerHexCode(b & 0x0f),
    );
  }
  return out;
}

/**
 * Decode strict lowercase hexadecimal into bytes without secret-dependent branches
 * or early exits across the input string.
 * Returns `null` on uppercase hex, odd lengths, non-hex characters, or length mismatch.
 */
export function lowerHexToBytes(hex: unknown, expectedByteLength?: number): Uint8Array | null {
  if (typeof hex !== "string") return null;
  if (expectedByteLength !== undefined) {
    if (!Number.isInteger(expectedByteLength) || expectedByteLength < 0) return null;
    if (hex.length !== expectedByteLength * 2) return null;
  } else if ((hex.length & 1) !== 0) {
    return null;
  }

  const byteLen = hex.length >>> 1;
  const out = new Uint8Array(byteLen);
  let invalidAcc = 0;
  for (let i = 0; i < byteLen; i++) {
    const hi = parseHexNibble(hex.charCodeAt(i * 2));
    const lo = parseHexNibble(hex.charCodeAt(i * 2 + 1));
    invalidAcc |= hi | lo;
    out[i] = ((hi & 0x0f) << 4) | (lo & 0x0f);
  }
  if ((invalidAcc >> 31) !== 0) {
    out.fill(0);
    return null;
  }
  return out;
}

function parseHexNibble(code: number): number {
  const isDigitMask = ~((code - 0x30) | (0x39 - code)) >> 31;
  const isLowerHexMask = ~((code - 0x61) | (0x66 - code)) >> 31;
  const validMask = isDigitMask | isLowerHexMask;
  const val = (isDigitMask & (code - 0x30)) | (isLowerHexMask & (code - 0x57));
  return (val & validMask) | ~validMask;
}

/** Check whether a value is a syntactically valid 32-char lowercase hex policy ID. */
export function isValidPolicyIdHex(value: unknown): value is string {
  return typeof value === "string" && POLICY_ID_HEX_RE.test(value);
}

/** Check whether a value is a valid non-zero 32-char lowercase hex policy ID. */
export function isNonZeroPolicyIdHex(value: unknown): value is string {
  return isValidPolicyIdHex(value) && value !== ZERO_POLICY_ID_HEX;
}

/**
 * Check whether a value is a syntactically valid non-zero 64-char lowercase hex
 * 32-byte DWK using constant-time branchless nibble validation and OR-fold non-zero check.
 */
export function isValidDeviceKeyHex(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== DEVICE_KEY_HEX_LENGTH) {
    return false;
  }
  let invalidAcc = 0;
  let nonZeroAcc = 0;
  for (let i = 0; i < DEVICE_KEY_HEX_LENGTH; i++) {
    const nibble = parseHexNibble(value.charCodeAt(i));
    invalidAcc |= nibble;
    nonZeroAcc |= nibble & 0x0f;
  }
  return (invalidAcc >> 31) === 0 && nonZeroAcc !== 0;
}

/** Check whether a value is a safe opaque tab lease identifier. */
export function isValidLeaseTabId(value: unknown): value is string {
  return typeof value === "string" && LEASE_TAB_ID_RE.test(value);
}

/** Build the canonical `localStorage` key for a policy record. */
export function policyStorageKey(policyIdHex: string): string {
  return `${POLICY_STORAGE_PREFIX}${policyIdHex}`;
}

/** Extract a valid 32-char lowercase hex policyId from a `ge_policy_v1:<id>` storage key. */
export function parsePolicyIdFromStorageKey(storageKey: unknown): string | null {
  if (typeof storageKey !== "string" || !storageKey.startsWith(POLICY_STORAGE_PREFIX)) {
    return null;
  }
  const suffix = storageKey.slice(POLICY_STORAGE_PREFIX.length);
  return isNonZeroPolicyIdHex(suffix) ? suffix : null;
}

/** Check whether a string is one of the 9 named duration presets. */
export function isExpirationDurationPreset(value: unknown): value is ExpirationDurationPreset {
  return typeof value === "string" && Object.hasOwn(EXPIRATION_DURATION_PRESETS_MS, value);
}

/**
 * Parse a strict UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MMZ`, with optional
 * seconds and milliseconds) into epoch milliseconds.
 */
export function parseUtcTimestampMs(isoUtc: unknown): Result<number> {
  if (typeof isoUtc !== "string") {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "UTC expiration timestamp must be a string.");
  }
  const match = UTC_ISO_TIMESTAMP_RE.exec(isoUtc);
  if (!match) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRY_TIMESTAMP",
      "UTC expiration timestamp must use YYYY-MM-DDTHH:MMZ format.",
    );
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = match[6] !== undefined ? Number(match[6]) : 0;
  const msStr = match[7] !== undefined ? match[7].padEnd(3, "0") : "000";
  const ms = Number(msStr);

  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "UTC expiration timestamp contains out-of-range fields.");
  }

  const epochMs = Date.UTC(year, month - 1, day, hour, minute, second, ms);
  if (!Number.isSafeInteger(epochMs) || epochMs <= 0 || epochMs > MAX_EXPIRY_TIMESTAMP_MS) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "UTC expiration timestamp is out of supported range.");
  }

  // Reject calendar rollovers like 2026-02-31T00:00Z.
  const verify = new Date(epochMs);
  if (
    verify.getUTCFullYear() !== year ||
    verify.getUTCMonth() + 1 !== month ||
    verify.getUTCDate() !== day ||
    verify.getUTCHours() !== hour ||
    verify.getUTCMinutes() !== minute ||
    verify.getUTCSeconds() !== second ||
    verify.getUTCMilliseconds() !== ms
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "UTC expiration timestamp is not a valid calendar date.");
  }

  return ok(epochMs);
}

// --- Expiration Policy Config Resolution ---

export interface ResolvedExpirationPolicy {
  readonly policyFlags: number;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
  /** True whenever `isDeviceBound` or `maxExtractions > 0` requires local policy state. */
  readonly requiresLocalPolicyRecord: boolean;
  /** True whenever local policy state must be persisted to `localStorage` (not volatile RAM). */
  readonly requiresPersistentStorage: boolean;
}

/**
 * Validate and resolve a creation-time `ExpirationPolicyConfig` into concrete
 * authenticated policy fields and flag bits (`EXPIRATION_POLICY.md` §3).
 *
 * - Supports all 9 named presets (`5m`..`30d`), `customDurationMs` in
 *   `[60_000, 3650 * 86_400_000]`, and explicit future UTC `expiresAtMs`.
 * - Validates `maxExtractions` (`0` or integer in `[1, 1_000_000]`).
 * - Enforces `expireOnSessionEnd => isDeviceBound = true`.
 */
export function resolveExpirationPolicyConfig(
  config: ExpirationPolicyConfig | undefined,
  nowMs: number = Date.now(),
): Result<ResolvedExpirationPolicy> {
  if (
    typeof nowMs !== "number" ||
    !Number.isFinite(nowMs) ||
    nowMs < 0 ||
    nowMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_SYSTEM_CLOCK",
      "Current timestamp is outside the valid clock range.",
    );
  }
  const effectiveNow = Math.trunc(nowMs);

  if (config === undefined) {
    return ok({
      policyFlags: 0,
      expiresAtMs: 0,
      maxExtractions: 0,
      isDeviceBound: false,
      expireOnSessionEnd: false,
      requiresLocalPolicyRecord: false,
      requiresPersistentStorage: false,
    });
  }

  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRATION_POLICY",
      "Expiration policy configuration must be an object.",
    );
  }

  const hasExplicitTimestamp = config.expiresAtMs !== undefined && config.expiresAtMs !== 0;
  const hasPreset = config.durationPreset !== undefined;
  const hasCustomDuration = config.customDurationMs !== undefined;
  const timeSpecCount =
    (hasExplicitTimestamp ? 1 : 0) + (hasPreset ? 1 : 0) + (hasCustomDuration ? 1 : 0);

  if (timeSpecCount > 1) {
    return err(
      "MALFORMED_ENVELOPE",
      "CONFLICTING_EXPIRATION_TIME",
      "Specify at most one of durationPreset, customDurationMs, or expiresAtMs.",
    );
  }

  let expiresAtMs = 0;

  if (config.expiresAtMs !== undefined) {
    if (
      typeof config.expiresAtMs !== "number" ||
      !Number.isSafeInteger(config.expiresAtMs) ||
      config.expiresAtMs < 0
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_EXPIRY_TIMESTAMP",
        "Expiration timestamp must be a non-negative integer epoch millisecond value.",
      );
    }
    if (config.expiresAtMs > 0) {
      if (config.expiresAtMs <= effectiveNow) {
        return err(
          "MALFORMED_ENVELOPE",
          "EXPIRY_TIMESTAMP_IN_PAST",
          "Expiration timestamp must be strictly in the future.",
        );
      }
      if (config.expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS) {
        return err(
          "MALFORMED_ENVELOPE",
          "INVALID_EXPIRY_TIMESTAMP",
          "Expiration timestamp exceeds the maximum supported date.",
        );
      }
      expiresAtMs = config.expiresAtMs;
    }
  }

  if (hasPreset) {
    if (!isExpirationDurationPreset(config.durationPreset)) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_DURATION_PRESET",
        "Unrecognized expiration duration preset.",
      );
    }
    const durationMs = EXPIRATION_DURATION_PRESETS_MS[config.durationPreset];
    const computed = effectiveNow + durationMs;
    if (!Number.isSafeInteger(computed) || computed <= effectiveNow || computed > MAX_EXPIRY_TIMESTAMP_MS) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_EXPIRY_TIMESTAMP",
        "Computed expiration timestamp exceeds the maximum supported date.",
      );
    }
    expiresAtMs = computed;
  }

  if (hasCustomDuration) {
    const customMs = config.customDurationMs;
    if (
      typeof customMs !== "number" ||
      !Number.isSafeInteger(customMs) ||
      customMs < MIN_CUSTOM_DURATION_MS ||
      customMs > MAX_CUSTOM_DURATION_MS
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_CUSTOM_DURATION",
        "Custom expiration duration must be between 1 minute and 3,650 days.",
      );
    }
    const computed = effectiveNow + customMs;
    if (!Number.isSafeInteger(computed) || computed <= effectiveNow || computed > MAX_EXPIRY_TIMESTAMP_MS) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_EXPIRY_TIMESTAMP",
        "Computed expiration timestamp exceeds the maximum supported date.",
      );
    }
    expiresAtMs = computed;
  }

  let maxExtractions = 0;
  if (config.maxExtractions !== undefined) {
    if (
      typeof config.maxExtractions !== "number" ||
      !Number.isSafeInteger(config.maxExtractions) ||
      config.maxExtractions < 0 ||
      config.maxExtractions > MAX_EXTRACTION_LIMIT
    ) {
      return err(
        "MALFORMED_ENVELOPE",
        "INVALID_MAX_EXTRACTIONS",
        "Maximum extraction count must be 0 or an integer between 1 and 1,000,000.",
      );
    }
    maxExtractions = config.maxExtractions;
  }

  if (config.isDeviceBound !== undefined && typeof config.isDeviceBound !== "boolean") {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRATION_POLICY",
      "isDeviceBound must be a boolean.",
    );
  }
  if (config.expireOnSessionEnd !== undefined && typeof config.expireOnSessionEnd !== "boolean") {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRATION_POLICY",
      "expireOnSessionEnd must be a boolean.",
    );
  }

  const expireOnSessionEnd = config.expireOnSessionEnd === true;
  if (expireOnSessionEnd && config.isDeviceBound === false) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_EXPIRATION_POLICY",
      "expireOnSessionEnd cannot be combined with explicit isDeviceBound: false.",
    );
  }
  const isDeviceBound = config.isDeviceBound === true || expireOnSessionEnd;

  let policyFlags = 0;
  if (expiresAtMs > 0) policyFlags |= POLICY_FLAGS.HAS_EXPIRES_AT_MS;
  if (maxExtractions > 0) policyFlags |= POLICY_FLAGS.HAS_MAX_EXTRACTIONS;
  if (isDeviceBound) policyFlags |= POLICY_FLAGS.IS_DEVICE_BOUND;
  if (expireOnSessionEnd) policyFlags |= POLICY_FLAGS.EXPIRE_ON_SESSION_END;

  const requiresLocalPolicyRecord = isDeviceBound || maxExtractions > 0;
  const requiresPersistentStorage = !expireOnSessionEnd && requiresLocalPolicyRecord;

  return ok({
    policyFlags,
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
    requiresLocalPolicyRecord,
    requiresPersistentStorage,
  });
}

/**
 * Validate an `AuthenticatedEnvelopePolicy` parsed from encrypted `innerHeader` v2
 * against all cross-field invariants in `docs/ENVELOPE_FORMAT.md` §4.1.
 */
export function validateAuthenticatedEnvelopePolicy(
  policy: AuthenticatedEnvelopePolicy,
): Result<AuthenticatedEnvelopePolicy> {
  if (policy === null || typeof policy !== "object") {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Authenticated policy metadata is missing.");
  }

  const {
    policyFlags,
    policyIdHex,
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
  } = policy;

  if (typeof policyFlags !== "number" || !Number.isInteger(policyFlags) || policyFlags < 0 || policyFlags > 0xff) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Policy flags byte is invalid.");
  }
  if ((policyFlags & ~0x0f) !== 0) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_POLICY_FLAGS", "Envelope uses unsupported policy flags.");
  }
  if (!isValidPolicyIdHex(policyIdHex)) {
    return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Envelope policy identifier is malformed.");
  }
  if (typeof isDeviceBound !== "boolean" || typeof expireOnSessionEnd !== "boolean") {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Policy boolean flags are invalid.");
  }

  const hasExpiresBit = (policyFlags & POLICY_FLAGS.HAS_EXPIRES_AT_MS) !== 0;
  const hasMaxBit = (policyFlags & POLICY_FLAGS.HAS_MAX_EXTRACTIONS) !== 0;
  const isDeviceBoundBit = (policyFlags & POLICY_FLAGS.IS_DEVICE_BOUND) !== 0;
  const sessionEndBit = (policyFlags & POLICY_FLAGS.EXPIRE_ON_SESSION_END) !== 0;

  if (isDeviceBound !== isDeviceBoundBit || expireOnSessionEnd !== sessionEndBit) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Policy flags disagree with policy fields.");
  }
  if (expireOnSessionEnd && !isDeviceBound) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Session-only expiration requires device binding.");
  }
  if (typeof expiresAtMs !== "number" || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 0) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "Policy expiration timestamp is invalid.");
  }
  if (hasExpiresBit) {
    if (expiresAtMs === 0 || expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS) {
      return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "Policy expiration timestamp is out of range.");
    }
  } else if (expiresAtMs !== 0) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "Unexpected expiration timestamp when flag is unset.");
  }

  if (typeof maxExtractions !== "number" || !Number.isSafeInteger(maxExtractions) || maxExtractions < 0) {
    return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "Policy extraction limit is invalid.");
  }
  if (hasMaxBit) {
    if (maxExtractions < 1 || maxExtractions > MAX_EXTRACTION_LIMIT) {
      return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "Policy extraction limit is out of range.");
    }
  } else if (maxExtractions !== 0) {
    return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "Unexpected extraction limit when flag is unset.");
  }

  if ((hasMaxBit || isDeviceBound) && policyIdHex === ZERO_POLICY_ID_HEX) {
    return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Policy identifier must be non-zero for stateful policies.");
  }

  return ok({
    policyFlags,
    policyIdHex,
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
  });
}

// --- Strict Null-Prototype Flat JSON Parser (Zero Recursion, Zero Prototype Access) ---

type FlatJsonPrimitive = string | number | boolean;

function isJsonWs(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function parseHex4Strict(src: string, pos: number): number {
  if (pos + 4 > src.length) return -1;
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const c = src.charCodeAt(pos + i);
    let digit = -1;
    if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
    else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
    else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
    if (digit < 0) return -1;
    value = (value << 4) | digit;
  }
  return value;
}

/**
 * Parse a strict flat JSON object whose values are strictly strings, booleans,
 * or non-negative safe integers.
 *
 * Security invariants:
 * - Zero recursion (rejects nested `{` / `[` and `null` immediately).
 * - Returns a null-prototype dictionary (`Object.create(null)`).
 * - Rejects duplicate keys, unknown keys, and `__proto__`/`constructor`/`prototype`
 *   (including `\uXXXX`-escaped forms).
 * - Rejects lone UTF-16 surrogates, unescaped control chars `< 0x20`, floats,
 *   negative numbers, `-0`, scientific notation, and trailing tokens.
 */
function parseStrictFlatJsonObject(
  rawJson: unknown,
  allowedKeys: ReadonlySet<string>,
): Record<string, FlatJsonPrimitive> | null {
  if (
    typeof rawJson !== "string" ||
    rawJson.length === 0 ||
    rawJson.length > MAX_POLICY_RECORD_JSON_CHARS ||
    hasLoneSurrogate(rawJson)
  ) {
    return null;
  }

  const n = rawJson.length;
  let pos = 0;

  const skipWs = (): void => {
    while (pos < n && isJsonWs(rawJson.charCodeAt(pos))) {
      pos++;
    }
  };

  const parseString = (): string | null => {
    if (pos >= n || rawJson.charCodeAt(pos) !== 0x22) return null;
    pos++;
    let out = "";
    while (pos < n) {
      const ch = rawJson.charCodeAt(pos);
      if (ch === 0x22) {
        pos++;
        return out;
      }
      if (ch < 0x20) {
        return null;
      }
      if (ch === 0x5c) {
        pos++;
        if (pos >= n) return null;
        const esc = rawJson.charCodeAt(pos);
        pos++;
        switch (esc) {
          case 0x22:
            out += "\"";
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
            const codeUnit = parseHex4Strict(rawJson, pos);
            if (codeUnit < 0) return null;
            pos += 4;
            if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
              if (
                pos + 6 > n ||
                rawJson.charCodeAt(pos) !== 0x5c ||
                rawJson.charCodeAt(pos + 1) !== 0x75
              ) {
                return null;
              }
              const low = parseHex4Strict(rawJson, pos + 2);
              if (low < 0xdc00 || low > 0xdfff) return null;
              pos += 6;
              out += String.fromCharCode(codeUnit, low);
            } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
              return null;
            } else {
              out += String.fromCharCode(codeUnit);
            }
            break;
          }
          default:
            return null;
        }
        continue;
      }
      out += rawJson[pos]!;
      pos++;
    }
    return null;
  };

  const parseNonNegSafeInt = (): number | null => {
    const start = pos;
    while (pos < n) {
      const c = rawJson.charCodeAt(pos);
      if (c >= 0x30 && c <= 0x39) {
        pos++;
      } else {
        break;
      }
    }
    if (pos === start) return null;
    // Reject fractional, exponent, or unexpected number suffixes immediately.
    if (pos < n) {
      const next = rawJson.charCodeAt(pos);
      if (
        next === 0x2e || // '.'
        next === 0x65 || // 'e'
        next === 0x45 || // 'E'
        next === 0x2b || // '+'
        next === 0x2d // '-'
      ) {
        return null;
      }
    }
    const slice = rawJson.slice(start, pos);
    if (!SAFE_NON_NEG_INT_RE.test(slice)) return null;
    const value = Number(slice);
    return Number.isSafeInteger(value) ? value : null;
  };

  skipWs();
  if (pos >= n || rawJson.charCodeAt(pos) !== 0x7b) return null; // '{'
  pos++;

  const obj = Object.create(null) as Record<string, FlatJsonPrimitive>;
  skipWs();
  if (pos < n && rawJson.charCodeAt(pos) === 0x7d) {
    pos++;
    skipWs();
    return pos === n ? obj : null;
  }

  let fieldCount = 0;
  let closed = false;
  while (pos < n) {
    skipWs();
    const key = parseString();
    if (key === null) return null;
    if (FORBIDDEN_JSON_KEYS.has(key) || !allowedKeys.has(key)) return null;
    if (Object.hasOwn(obj, key)) return null; // Reject duplicate keys.

    skipWs();
    if (pos >= n || rawJson.charCodeAt(pos) !== 0x3a) return null; // ':'
    pos++;
    skipWs();
    if (pos >= n) return null;

    const ch = rawJson.charCodeAt(pos);
    let val: FlatJsonPrimitive | null = null;
    if (ch === 0x22) {
      val = parseString();
    } else if (ch === 0x74 && rawJson.startsWith("true", pos)) {
      pos += 4;
      val = true;
    } else if (ch === 0x66 && rawJson.startsWith("false", pos)) {
      pos += 5;
      val = false;
    } else if (ch >= 0x30 && ch <= 0x39) {
      val = parseNonNegSafeInt();
    } else {
      // Reject negative numbers, floats, null, arrays, nested objects, etc.
      return null;
    }

    if (val === null) return null;
    obj[key] = val;
    fieldCount++;
    if (fieldCount > allowedKeys.size) return null;

    skipWs();
    if (pos >= n) return null;
    const sep = rawJson.charCodeAt(pos);
    if (sep === 0x2c) {
      pos++;
      continue;
    }
    if (sep === 0x7d) {
      pos++;
      closed = true;
      break;
    }
    return null;
  }

  if (!closed) return null;
  skipWs();
  return pos === n ? obj : null;
}

function corruptedRecordError<T = never>(): Result<T> {
  return err("STORAGE_UNAVAILABLE", "POLICY_RECORD_CORRUPTED", CORRUPTED_RECORD_MESSAGE);
}

// --- Stored Policy & High-Water Clock Parsers / Serializers ---

/**
 * Strictly parse and validate a persisted `StoredPolicyRecord` JSON string.
 * Fails closed with `STORAGE_UNAVAILABLE` (`POLICY_RECORD_CORRUPTED`) on any
 * syntax error, prototype-pollution key, duplicate key, wrong type, invalid
 * hex format, out-of-range integer, or `expectedPolicyIdHex` mismatch.
 */
export function parseStoredPolicyRecord(
  rawJson: unknown,
  expectedPolicyIdHex?: string,
): Result<StoredPolicyRecord> {
  if (expectedPolicyIdHex !== undefined && !isNonZeroPolicyIdHex(expectedPolicyIdHex)) {
    return corruptedRecordError();
  }

  const obj = parseStrictFlatJsonObject(rawJson, STORED_POLICY_RECORD_KEYS);
  if (obj === null) {
    return corruptedRecordError();
  }

  const v = Object.hasOwn(obj, "v") ? obj["v"] : undefined;
  const mode = Object.hasOwn(obj, "mode") ? obj["mode"] : undefined;
  const policyIdHex = Object.hasOwn(obj, "policyIdHex") ? obj["policyIdHex"] : undefined;
  const hasDeviceKey = Object.hasOwn(obj, "deviceKeyHex");
  const deviceKeyHex = hasDeviceKey ? obj["deviceKeyHex"] : undefined;
  const usedCount = Object.hasOwn(obj, "usedCount") ? obj["usedCount"] : undefined;
  const maxCount = Object.hasOwn(obj, "maxCount") ? obj["maxCount"] : undefined;
  const expiresAtMs = Object.hasOwn(obj, "expiresAtMs") ? obj["expiresAtMs"] : undefined;
  const revoked = Object.hasOwn(obj, "revoked") ? obj["revoked"] : undefined;
  const revSeq = Object.hasOwn(obj, "revSeq") ? obj["revSeq"] : undefined;
  const leaseTabId = Object.hasOwn(obj, "leaseTabId") ? obj["leaseTabId"] : undefined;
  const updatedAtMs = Object.hasOwn(obj, "updatedAtMs") ? obj["updatedAtMs"] : undefined;

  if (v !== 1) return corruptedRecordError();
  if (mode !== "ledger" && mode !== "device-bound") return corruptedRecordError();
  if (!isNonZeroPolicyIdHex(policyIdHex)) return corruptedRecordError();
  if (expectedPolicyIdHex !== undefined && policyIdHex !== expectedPolicyIdHex) {
    return corruptedRecordError();
  }

  if (hasDeviceKey) {
    if (mode !== "device-bound" || !isValidDeviceKeyHex(deviceKeyHex)) {
      return corruptedRecordError();
    }
  }

  if (
    typeof usedCount !== "number" ||
    !Number.isSafeInteger(usedCount) ||
    usedCount < 0 ||
    usedCount > MAX_EXTRACTION_LIMIT
  ) {
    return corruptedRecordError();
  }
  if (
    typeof maxCount !== "number" ||
    !Number.isSafeInteger(maxCount) ||
    maxCount < 0 ||
    maxCount > MAX_EXTRACTION_LIMIT
  ) {
    return corruptedRecordError();
  }
  if (
    typeof expiresAtMs !== "number" ||
    !Number.isSafeInteger(expiresAtMs) ||
    expiresAtMs < 0 ||
    expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return corruptedRecordError();
  }
  if (typeof revoked !== "boolean") return corruptedRecordError();
  if (
    typeof revSeq !== "number" ||
    !Number.isSafeInteger(revSeq) ||
    revSeq < 0 ||
    revSeq >= Number.MAX_SAFE_INTEGER
  ) {
    return corruptedRecordError();
  }
  if (!isValidLeaseTabId(leaseTabId)) return corruptedRecordError();
  if (
    typeof updatedAtMs !== "number" ||
    !Number.isSafeInteger(updatedAtMs) ||
    updatedAtMs < 0 ||
    updatedAtMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return corruptedRecordError();
  }

  if (hasDeviceKey && typeof deviceKeyHex === "string") {
    return ok({
      v: 1,
      mode,
      policyIdHex,
      deviceKeyHex,
      usedCount,
      maxCount,
      expiresAtMs,
      revoked,
      revSeq,
      leaseTabId,
      updatedAtMs,
    });
  }

  return ok({
    v: 1,
    mode,
    policyIdHex,
    usedCount,
    maxCount,
    expiresAtMs,
    revoked,
    revSeq,
    leaseTabId,
    updatedAtMs,
  });
}

/**
 * Strictly parse and validate the monotonic origin high-water clock record
 * stored under `ge_policy_v1:__hwm`.
 */
export function parseHighWaterClockRecord(rawJson: unknown): Result<HighWaterClockRecord> {
  const obj = parseStrictFlatJsonObject(rawJson, HWM_RECORD_KEYS);
  if (obj === null) {
    return corruptedRecordError();
  }

  const v = Object.hasOwn(obj, "v") ? obj["v"] : undefined;
  const maxSeenUtcMs = Object.hasOwn(obj, "maxSeenUtcMs") ? obj["maxSeenUtcMs"] : undefined;

  if (v !== 1) return corruptedRecordError();
  if (
    typeof maxSeenUtcMs !== "number" ||
    !Number.isSafeInteger(maxSeenUtcMs) ||
    maxSeenUtcMs < 0 ||
    maxSeenUtcMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return corruptedRecordError();
  }

  return ok({ v: 1, maxSeenUtcMs });
}

/** Serialize a validated `StoredPolicyRecord` with canonical non-secret fields only. */
export function serializeStoredPolicyRecord(record: StoredPolicyRecord): string {
  const out: Record<string, string | number | boolean> = {
    v: 1,
    mode: record.mode,
    policyIdHex: record.policyIdHex,
    usedCount: record.usedCount,
    maxCount: record.maxCount,
    expiresAtMs: record.expiresAtMs,
    revoked: record.revoked,
    revSeq: record.revSeq,
    leaseTabId: record.leaseTabId,
    updatedAtMs: record.updatedAtMs,
  };
  if (record.mode === "device-bound" && record.deviceKeyHex !== undefined) {
    out["deviceKeyHex"] = record.deviceKeyHex;
  }
  return JSON.stringify(out);
}

/** Serialize a `HighWaterClockRecord` into canonical JSON. */
export function serializeHighWaterClockRecord(record: HighWaterClockRecord): string {
  return JSON.stringify({
    v: 1,
    maxSeenUtcMs: record.maxSeenUtcMs,
  });
}

// --- Pure Clock Rollback, Expiry, & CAS Evaluation Helpers ---

export interface EffectiveClockEvaluation {
  readonly effectiveNowMs: number;
  readonly hwmAdvanced: boolean;
  readonly rollbackDetected: boolean;
}

/**
 * Evaluate monotonic effective clock `hwm = Math.max(nowMs, storedHwmMs)`.
 * Fails closed if either timestamp is non-finite or outside `[0, MAX_EXPIRY_TIMESTAMP_MS]`.
 */
export function evaluateEffectiveClock(
  nowMs: number,
  storedHwmMs: number = 0,
): Result<EffectiveClockEvaluation> {
  if (
    typeof nowMs !== "number" ||
    !Number.isFinite(nowMs) ||
    nowMs < 0 ||
    nowMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err(
      "ENVELOPE_EXPIRED",
      "INVALID_SYSTEM_CLOCK",
      "System clock returned an invalid timestamp.",
    );
  }
  if (
    typeof storedHwmMs !== "number" ||
    !Number.isSafeInteger(storedHwmMs) ||
    storedHwmMs < 0 ||
    storedHwmMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return corruptedRecordError();
  }

  const normalizedNow = Math.trunc(nowMs);
  const effectiveNowMs = Math.max(normalizedNow, storedHwmMs);
  return ok({
    effectiveNowMs,
    hwmAdvanced: effectiveNowMs > storedHwmMs,
    rollbackDetected: normalizedNow < storedHwmMs,
  });
}

/**
 * Pure timestamp expiration check (fails closed on non-finite or out-of-range inputs).
 */
export function isTimestampExpired(expiresAtMs: number, effectiveNowMs: number): boolean {
  if (
    typeof expiresAtMs !== "number" ||
    !Number.isFinite(expiresAtMs) ||
    expiresAtMs < 0 ||
    expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return true;
  }
  if (expiresAtMs === 0) return false;
  if (
    typeof effectiveNowMs !== "number" ||
    !Number.isFinite(effectiveNowMs) ||
    effectiveNowMs < 0 ||
    effectiveNowMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return true;
  }
  return effectiveNowMs >= expiresAtMs;
}

/**
 * Compute the effective expiration deadline across authenticated policy metadata
 * and any local record (taking the stricter non-zero timestamp).
 */
export function resolveEffectiveExpiryMs(
  policyExpiresAtMs: number,
  recordExpiresAtMs: number = 0,
): number {
  if (policyExpiresAtMs > 0 && recordExpiresAtMs > 0) {
    return Math.min(policyExpiresAtMs, recordExpiresAtMs);
  }
  return policyExpiresAtMs > 0 ? policyExpiresAtMs : recordExpiresAtMs;
}

/** Build the user-facing `OpenedPolicySummary` (never leaks compartment index). */
export function buildOpenedPolicySummary(
  policy: AuthenticatedEnvelopePolicy,
  usedExtractions: number,
): OpenedPolicySummary {
  const safeUsed = Number.isSafeInteger(usedExtractions) && usedExtractions >= 0 ? usedExtractions : 0;
  return {
    policyIdHex: policy.policyIdHex,
    expiresAtMs: policy.expiresAtMs,
    maxExtractions: policy.maxExtractions,
    usedExtractions: safeUsed,
    remainingExtractions:
      policy.maxExtractions > 0 ? Math.max(0, policy.maxExtractions - safeUsed) : null,
    isDeviceBound: policy.isDeviceBound,
    expireOnSessionEnd: policy.expireOnSessionEnd,
  };
}

/** Create the baseline ledger record for a fresh portable `maxExtractions > 0` envelope. */
export function createBaselineLedgerRecord(
  policy: AuthenticatedEnvelopePolicy,
  nowMs: number,
): StoredPolicyRecord {
  return {
    v: 1,
    mode: "ledger",
    policyIdHex: policy.policyIdHex,
    usedCount: 0,
    maxCount: policy.maxExtractions,
    expiresAtMs: policy.expiresAtMs,
    revoked: false,
    revSeq: 0,
    leaseTabId: "",
    updatedAtMs: Math.trunc(nowMs),
  };
}

export interface InitialStoredRecordInput {
  readonly policyIdHex: string;
  readonly isDeviceBound: boolean;
  readonly deviceKeyHex?: string;
  readonly maxExtractions: number;
  readonly expiresAtMs: number;
  readonly nowMs: number;
  readonly leaseTabId?: string;
}

/** Construct a validated initial `StoredPolicyRecord` at seal registration time. */
export function createInitialStoredRecord(
  input: InitialStoredRecordInput,
): Result<StoredPolicyRecord> {
  if (!isNonZeroPolicyIdHex(input.policyIdHex)) {
    return err("MALFORMED_ENVELOPE", "INVALID_POLICY_ID", "Policy identifier must be 32 non-zero lowercase hex characters.");
  }
  if (
    typeof input.maxExtractions !== "number" ||
    !Number.isSafeInteger(input.maxExtractions) ||
    input.maxExtractions < 0 ||
    input.maxExtractions > MAX_EXTRACTION_LIMIT
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_MAX_EXTRACTIONS", "Maximum extraction count is out of bounds.");
  }
  if (
    typeof input.expiresAtMs !== "number" ||
    !Number.isSafeInteger(input.expiresAtMs) ||
    input.expiresAtMs < 0 ||
    input.expiresAtMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRY_TIMESTAMP", "Expiration timestamp is out of bounds.");
  }
  if (
    typeof input.nowMs !== "number" ||
    !Number.isFinite(input.nowMs) ||
    input.nowMs < 0 ||
    input.nowMs > MAX_EXPIRY_TIMESTAMP_MS
  ) {
    return err("MALFORMED_ENVELOPE", "INVALID_SYSTEM_CLOCK", "System clock timestamp is out of bounds.");
  }
  const leaseTabId = input.leaseTabId ?? "";
  if (!isValidLeaseTabId(leaseTabId)) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Lease tab identifier is invalid.");
  }

  if (input.isDeviceBound) {
    if (!isValidDeviceKeyHex(input.deviceKeyHex)) {
      return err("INVALID_KEY", "INVALID_DEVICE_KEY", "Device wrapping key must be 32 bytes (64 lowercase hex characters).");
    }
    return ok({
      v: 1,
      mode: "device-bound",
      policyIdHex: input.policyIdHex,
      deviceKeyHex: input.deviceKeyHex,
      usedCount: 0,
      maxCount: input.maxExtractions,
      expiresAtMs: input.expiresAtMs,
      revoked: false,
      revSeq: 0,
      leaseTabId,
      updatedAtMs: Math.trunc(input.nowMs),
    });
  }

  if (input.deviceKeyHex !== undefined) {
    return err("MALFORMED_ENVELOPE", "INVALID_EXPIRATION_POLICY", "Portable policy records must not store a device key.");
  }

  return ok({
    v: 1,
    mode: "ledger",
    policyIdHex: input.policyIdHex,
    usedCount: 0,
    maxCount: input.maxExtractions,
    expiresAtMs: input.expiresAtMs,
    revoked: false,
    revSeq: 0,
    leaseTabId,
    updatedAtMs: Math.trunc(input.nowMs),
  });
}

export type PreClaimDecision =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly reason:
        | "REVOKED_LOCALLY"
        | "TIMESTAMP_EXPIRED"
        | "EXTRACTION_LIMIT_REACHED"
        | "DEVICE_KEY_MISSING_OR_DELETED";
      readonly message: string;
      /** True when any retained `deviceKeyHex` must be purged immediately. */
      readonly shouldPurgeRecord: boolean;
    };

/**
 * Pure pre-claim state check for revocation, wall-clock/HWM expiry, extraction
 * limit exhaustion, and device-key presence (`EXPIRATION_POLICY.md` §5 step 1).
 */
export function evaluatePreClaimPolicy(
  policy: AuthenticatedEnvelopePolicy,
  record: StoredPolicyRecord | null,
  effectiveNowMs: number,
): PreClaimDecision {
  if (policy.maxExtractions > 0) {
    const used = record ? record.usedCount : 0;
    if (used >= policy.maxExtractions) {
      return {
        allowed: false,
        reason: "EXTRACTION_LIMIT_REACHED",
        message: "This envelope has reached its local extraction limit.",
        shouldPurgeRecord: record !== null && (record.deviceKeyHex !== undefined || !record.revoked),
      };
    }
  }

  const effectiveExpiry = resolveEffectiveExpiryMs(
    policy.expiresAtMs,
    record ? record.expiresAtMs : 0,
  );
  if (isTimestampExpired(effectiveExpiry, effectiveNowMs)) {
    return {
      allowed: false,
      reason: "TIMESTAMP_EXPIRED",
      message: "This envelope has expired.",
      shouldPurgeRecord: record !== null && (record.deviceKeyHex !== undefined || !record.revoked),
    };
  }

  if (record !== null && record.revoked) {
    return {
      allowed: false,
      reason: "REVOKED_LOCALLY",
      message: "This envelope has been revoked in this browser profile.",
      shouldPurgeRecord: record.deviceKeyHex !== undefined,
    };
  }

  if (policy.isDeviceBound) {
    if (record === null || record.mode !== "device-bound" || record.deviceKeyHex === undefined) {
      return {
        allowed: false,
        reason: "DEVICE_KEY_MISSING_OR_DELETED",
        message: "The local device key for this envelope is missing or has been deleted.",
        shouldPurgeRecord: false,
      };
    }
  }

  return { allowed: true };
}

/**
 * Build the next optimistic CAS record when claiming an extraction slot.
 * Immediately strips `deviceKeyHex` and sets `revoked = true` upon reaching `maxExtractions`.
 */
export function buildCasClaimRecord(
  current: StoredPolicyRecord,
  policy: AuthenticatedEnvelopePolicy,
  leaseTabId: string,
  nowMs: number,
): StoredPolicyRecord {
  const nextUsed = current.usedCount + 1;
  const nextSeq = current.revSeq + 1;
  const exhausted = policy.maxExtractions > 0 && nextUsed >= policy.maxExtractions;
  const effectiveExpiry = resolveEffectiveExpiryMs(policy.expiresAtMs, current.expiresAtMs);

  if (!exhausted && current.mode === "device-bound" && current.deviceKeyHex !== undefined) {
    return {
      v: 1,
      mode: "device-bound",
      policyIdHex: current.policyIdHex,
      deviceKeyHex: current.deviceKeyHex,
      usedCount: nextUsed,
      maxCount: policy.maxExtractions,
      expiresAtMs: effectiveExpiry,
      revoked: false,
      revSeq: nextSeq,
      leaseTabId,
      updatedAtMs: Math.trunc(nowMs),
    };
  }

  return {
    v: 1,
    mode: current.mode,
    policyIdHex: current.policyIdHex,
    usedCount: nextUsed,
    maxCount: policy.maxExtractions,
    expiresAtMs: effectiveExpiry,
    revoked: exhausted,
    revSeq: nextSeq,
    leaseTabId,
    updatedAtMs: Math.trunc(nowMs),
  };
}

/**
 * Build a revoked/expired tombstone record with `deviceKeyHex` always omitted.
 */
export function buildRevokedPolicyRecord(
  current: StoredPolicyRecord,
  leaseTabId: string,
  nowMs: number,
): StoredPolicyRecord {
  return {
    v: 1,
    mode: current.mode,
    policyIdHex: current.policyIdHex,
    usedCount: current.usedCount,
    maxCount: current.maxCount,
    expiresAtMs: current.expiresAtMs,
    revoked: true,
    revSeq: current.revSeq + 1,
    leaseTabId,
    updatedAtMs: Math.trunc(nowMs),
  };
}

/** Build a brand-new revocation tombstone for a portable policy ID not yet in storage. */
export function buildPortableRevocationTombstone(
  policyIdHex: string,
  leaseTabId: string,
  nowMs: number,
): StoredPolicyRecord {
  return {
    v: 1,
    mode: "ledger",
    policyIdHex,
    usedCount: 0,
    maxCount: 0,
    expiresAtMs: 0,
    revoked: true,
    revSeq: 1,
    leaseTabId,
    updatedAtMs: Math.trunc(nowMs),
  };
}

export interface CasForeignEventSample {
  readonly removed: boolean;
  readonly corrupted: boolean;
  readonly record: StoredPolicyRecord | null;
}

export interface CasVerificationInput {
  readonly written: StoredPolicyRecord;
  readonly observed: StoredPolicyRecord | null;
  readonly currentTabId: string;
  readonly foreignEvents: readonly CasForeignEventSample[];
  readonly maxExtractions: number;
  readonly isDeviceBound: boolean;
  readonly baselineRevSeq?: number;
  readonly baselineUsedCount?: number;
}

export interface CasVerificationOutcome {
  readonly won: boolean;
  readonly canRetry: boolean;
}

/**
 * Verify whether our optimistic lease-settle CAS write won (`EXPIRATION_POLICY.md` §5 step 2).
 *
 * Fail-closed verification rules (100% non-secure-context / I2P compatible; zero `navigator.locks`):
 * - If storage no longer holds our exact `leaseTabId` / `revSeq` / `usedCount` / `revoked`, we lost.
 * - If foreign `storage` events arrived during the watcher window:
 *   - Strictly stale pre-baseline non-destructive events (already folded into our baseline read:
 *     `!removed && !corrupted && record !== null && !record.revoked && revSeq <= baselineRevSeq &&
 *     usedCount <= baselineUsedCount`) are ignored so delayed IPC cannot drop final-use plaintext
 *     or double-burn counters.
 *   - ANY remaining non-stale foreign event — including an identical-`revSeq` collision regardless
 *     of lexical `leaseTabId` order — fails closed (`won: false`), guaranteeing at most 1 winner
 *     even when a lexically larger tab stalls past the settle window.
 */
export function evaluateCasVerification(input: CasVerificationInput): CasVerificationOutcome {
  const { written, observed, currentTabId, foreignEvents, maxExtractions, isDeviceBound } = input;
  const baselineRevSeq = input.baselineRevSeq ?? -1;
  const baselineUsedCount = input.baselineUsedCount ?? -1;

  let hasNonStaleForeign = false;
  let hasDestructiveOrExhaustedForeign = false;

  for (const evt of foreignEvents) {
    if (
      !evt.removed &&
      !evt.corrupted &&
      evt.record !== null &&
      !evt.record.revoked &&
      evt.record.usedCount < maxExtractions &&
      (!isDeviceBound || evt.record.deviceKeyHex !== undefined) &&
      evt.record.revSeq <= baselineRevSeq &&
      evt.record.usedCount <= baselineUsedCount
    ) {
      continue;
    }
    hasNonStaleForeign = true;
    if (
      evt.removed ||
      evt.corrupted ||
      evt.record === null ||
      evt.record.revoked ||
      evt.record.usedCount >= maxExtractions ||
      (isDeviceBound && evt.record.deviceKeyHex === undefined)
    ) {
      hasDestructiveOrExhaustedForeign = true;
    }
  }

  const canRetry =
    !hasDestructiveOrExhaustedForeign &&
    observed !== null &&
    !observed.revoked &&
    observed.usedCount < maxExtractions &&
    (!isDeviceBound || (observed.mode === "device-bound" && observed.deviceKeyHex !== undefined));

  if (
    observed === null ||
    observed.leaseTabId !== currentTabId ||
    observed.revSeq !== written.revSeq ||
    observed.usedCount !== written.usedCount ||
    observed.revoked !== written.revoked
  ) {
    return { won: false, canRetry };
  }

  if (hasNonStaleForeign) {
    return { won: false, canRetry };
  }

  return { won: true, canRetry: false };
}
