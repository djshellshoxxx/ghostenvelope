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

const typedArrayTagGetter = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)?.get;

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
 * Cross-realm safe SharedArrayBuffer check using intrinsic ArrayBuffer getter.
 */
export function isSharedBuffer(input: Uint8Array): boolean {
  try {
    arrayBufferByteLengthGetter!.call(input.buffer);
    return false;
  } catch {
    return true;
  }
}

/**
 * Best-effort buffer zeroization. JavaScript runtimes and garbage collection
 * do not guarantee physical RAM erasure, but zeroing reduces residual exposure.
 */
export function wipeBytes(...buffers: Array<Uint8Array | undefined | null>): void {
  for (const buf of buffers) {
    if (buf && isUint8Array(buf) && !isSharedBuffer(buf)) {
      buf.fill(0);
    }
  }
}
