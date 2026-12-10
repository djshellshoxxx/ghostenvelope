/**
 * Canonical GhostEnvelope error types, Result helpers, cross-realm typed-array
 * checks, and best-effort byte wiping.
 */

export type GhostEnvelopeErrorCode =
  | "UNSUPPORTED_FORMAT"
  | "UNSUPPORTED_VERSION"
  | "MALFORMED_CARRIER"
  | "MALFORMED_ENVELOPE"
  | "MALFORMED_PAYLOAD"
  | "CAPACITY_EXCEEDED"
  | "AUTHENTICATION_FAILED"
  | "RESOURCE_LIMIT"
  | "CANCELLED"
  | "INVALID_KEY"
  | "GHOSTPAY_VALIDATION_FAILED"
  | "ENVELOPE_EXPIRED"
  | "STORAGE_UNAVAILABLE";

export interface GhostEnvelopeError {
  readonly code: GhostEnvelopeErrorCode;
  readonly reason: string;
  /** Static safe message: never includes secrets, filenames, or untrusted input. */
  readonly message: string;
  readonly offset?: number;
}

export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: GhostEnvelopeError };

export function ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function err<T = never>(
  code: GhostEnvelopeErrorCode,
  reason: string,
  message: string,
  offset?: number,
): Result<T> {
  const error: GhostEnvelopeError =
    offset === undefined ? { code, reason, message } : { code, reason, message, offset };
  return { ok: false, error };
}

export const AUTH_FAILED_MESSAGE = "Authentication failed: wrong secret or tampered data.";

export function authFailed<T = never>(): Result<T> {
  return err("AUTHENTICATION_FAILED", "AUTHENTICATION_FAILED", AUTH_FAILED_MESSAGE);
}

const arrayBufferByteLengthGetter = Object.getOwnPropertyDescriptor(
  ArrayBuffer.prototype,
  "byteLength",
)?.get;
const arrayBufferDetachedGetter = Object.getOwnPropertyDescriptor(
  ArrayBuffer.prototype,
  "detached",
)?.get;

const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object | null;
const typedArrayTagGetter = typedArrayPrototype
  ? Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag)?.get
  : undefined;
const typedArrayBufferGetter = typedArrayPrototype
  ? Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get
  : undefined;

function getUint8ArrayBackingBuffer(input: Uint8Array): ArrayBufferLike | undefined {
  if (!typedArrayBufferGetter) {
    return input.buffer;
  }
  try {
    return typedArrayBufferGetter.call(input) as ArrayBufferLike;
  } catch {
    return undefined;
  }
}

/**
 * Cross-realm safe Uint8Array brand check. Callers refusing SharedArrayBuffer
 * backing stores must also check `isSharedBuffer(value)`.
 */
export function isUint8Array(value: unknown): value is Uint8Array {
  if (!ArrayBuffer.isView(value)) return false;
  try {
    return typedArrayTagGetter?.call(value) === "Uint8Array";
  } catch {
    return false;
  }
}

/**
 * Returns `true` when `input` wraps a detached `ArrayBuffer` (or invalid backing buffer).
 */
export function isDetachedBuffer(input: Uint8Array): boolean {
  if (!isUint8Array(input)) {
    return true;
  }
  const backing = getUint8ArrayBackingBuffer(input);
  if (!backing) {
    return true;
  }
  if (!arrayBufferDetachedGetter || !arrayBufferByteLengthGetter) {
    return false;
  }
  try {
    arrayBufferByteLengthGetter.call(backing);
    return Boolean(arrayBufferDetachedGetter.call(backing));
  } catch {
    return false;
  }
}

/**
 * Cross-realm safe SharedArrayBuffer check using intrinsic TypedArray & ArrayBuffer getters.
 */
export function isSharedBuffer(input: Uint8Array): boolean {
  const backing = getUint8ArrayBackingBuffer(input);
  if (!backing || !arrayBufferByteLengthGetter) {
    return true;
  }
  try {
    arrayBufferByteLengthGetter.call(backing);
    return false;
  } catch {
    return true;
  }
}

/**
 * Best-effort buffer zeroization. JavaScript runtimes and garbage collection
 * do not guarantee physical RAM erasure, but zeroing reduces residual exposure.
 * Skips SharedArrayBuffer and detached views and never aborts wiping later buffers.
 */
export function wipeBytes(...buffers: Array<Uint8Array | undefined | null>): void {
  for (const buf of buffers) {
    if (buf && isUint8Array(buf) && !isSharedBuffer(buf) && !isDetachedBuffer(buf)) {
      try {
        buf.fill(0);
      } catch {
        // Ignore unexpected post-transfer detached/read-only views so subsequent wipes proceed.
      }
    }
  }
}
