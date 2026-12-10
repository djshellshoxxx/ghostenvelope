/**
 * Pure, DOM-free, storage-free GhostEnvelope v2 expiration-policy contracts.
 * Safe to import from `src/envelope/`, Web Workers, and Node.js.
 */

import type { ExpirationDurationPreset } from "../shared/index.js";

export type ExpirationMode =
  | "never"
  | "duration"
  | "utc-timestamp"
  | "single-use"
  | "max-extractions"
  | "session-only";

export interface ExpirationPolicyConfig {
  /** Absolute UTC expiry timestamp in epoch milliseconds (0 = none). */
  readonly expiresAtMs?: number;
  /** Convenience duration preset (computed relative to `nowMs` at seal time). */
  readonly durationPreset?: ExpirationDurationPreset;
  /** Custom duration in milliseconds (bounded 60_000 .. 3650 days). */
  readonly customDurationMs?: number;
  /** Best-effort local extraction count cap (0 or omitted = unlimited; 1 = single-use; max 1_000_000). */
  readonly maxExtractions?: number;
  /** Require a retained local 32-byte Device Wrapping Key (`DWK`) in PolicyStore or volatile AppSession. */
  readonly isDeviceBound?: boolean;
  /** Retain `DWK` + counters strictly in volatile single-tab RAM (implies `isDeviceBound: true`). */
  readonly expireOnSessionEnd?: boolean;
}

/** Authenticated policy metadata embedded inside encrypted `innerHeader` v2. */
export interface AuthenticatedEnvelopePolicy {
  readonly policyFlags: number;
  readonly policyIdHex: string; // 32 lowercase hex chars
  readonly expiresAtMs: number; // 0 = no expiry
  readonly maxExtractions: number; // 0 = unlimited
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
}

/** User-facing policy summary returned on `OpenedEnvelope` (never leaks compartment index). */
export interface OpenedPolicySummary {
  readonly policyIdHex: string;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly usedExtractions: number;
  readonly remainingExtractions: number | null; // null = unlimited
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
}

/** Persistent JSON record stored under `ge_policy_v1:<policyIdHex>` (zero plaintext!). */
export interface StoredPolicyRecord {
  readonly v: 1;
  readonly mode: "ledger" | "device-bound";
  readonly policyIdHex: string; // 32 lowercase hex chars
  readonly deviceKeyHex?: string; // 64 lowercase hex chars of 32-byte DWK (deleted on expiry/revocation)
  readonly usedCount: number;
  readonly maxCount: number; // 0 = unlimited
  readonly expiresAtMs: number; // 0 = none
  readonly revoked: boolean;
  readonly revSeq: number;
  readonly leaseTabId: string;
  readonly updatedAtMs: number;
}

/** Monotonic origin high-water clock record stored under `ge_policy_v1:__hwm`. */
export interface HighWaterClockRecord {
  readonly v: 1;
  readonly maxSeenUtcMs: number;
}

/** Result of resolving a device-bound key during `GENV` v2 open. */
export type DeviceKeyLookupResult =
  | { readonly ok: true; readonly deviceKey: Uint8Array }
  | { readonly ok: false; readonly code: "ENVELOPE_EXPIRED" | "STORAGE_UNAVAILABLE"; readonly reason: string; readonly message: string };

/** Result of evaluating & claiming an authenticated policy BEFORE releasing plaintext. */
export type PolicyClaimResult =
  | { readonly ok: true; readonly summary: OpenedPolicySummary }
  | { readonly ok: false; readonly code: "ENVELOPE_EXPIRED" | "STORAGE_UNAVAILABLE"; readonly reason: string; readonly message: string };

/** Async callbacks injected into `openEnvelope` so Web Workers stay 100% storage-free. */
export interface EnvelopePolicyHooks {
  readonly resolveDeviceKey?: (policyIdHex: string) => Promise<DeviceKeyLookupResult> | DeviceKeyLookupResult;
  readonly claimPolicy?: (
    policy: AuthenticatedEnvelopePolicy,
    signal?: AbortSignal,
  ) => Promise<PolicyClaimResult> | PolicyClaimResult;
  readonly nowMs?: () => number;
}
