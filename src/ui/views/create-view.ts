/**
 * Create Protected Envelope view (v1 preserved + v2 Ephemeral Deniable Envelopes,
 * Offline Expiration Policies, Multi-Carrier PNG/JPEG/BMP, 35 Export Compatibility
 * Profiles, Image Customization & Live Metadata Inspector).
 *
 * Security invariants:
 * - Zero persistent storage writes in default portable ("never" / timestamp-only) mode;
 *   opt-in local policy/DWK registration strictly routed through `session.policyManager`
 *   (never touches `localStorage` directly from `src/ui/`).
 * - Zero network calls, zero Canvas pixel readback, zero inline `style=` attributes,
 *   zero `innerHTML` / dynamic HTML insertion.
 * - All secret inputs hardened with `secretInputAttrs()`.
 * - All sensitive buffers tracked & zeroized via `session.trackSecretBuffer` / `releaseSecretBuffer`.
 * - Separate generation counters prevent stale async jobs from clobbering UI.
 * - All view-scoped subscriptions and window listeners cleaned up via `session.trackViewUnsubscribe`.
 */

import {
  constantTimeEqual,
  generateKeyPair,
  parsePublicKey,
  validatePasswordBytes,
  type KeyPair,
  type ParsedPublicKey,
} from "../../crypto/index.js";
import {
  IMAGE_OPS_MAX_DIMENSION,
  IMAGE_OPS_MAX_PIXELS,
  detectCarrierFormat,
  resolveTargetDimensions,
  type CarrierEmbedResult,
  type CarrierExportOptions,
  type CarrierInspection,
  type ImageTransformOptions,
  type QualifiedCarrierFormat,
} from "../../carriers/index.js";
import {
  MAX_CUSTOM_METADATA_FIELDS,
  METADATA_PROFILES,
  NON_FABRICATION_NOTICE,
  generateProfileFilename,
  getCompatibilityProfile,
  getProfilesByCategory,
  planMetadataExport,
  validateCustomMetadataEntry,
  type CompatibilityProfile,
  type MetadataExportPlan,
  type MetadataField,
  type MetadataHandlingMode,
  type MetadataWorkflowCategory,
  type ProfileId,
  type UserMetadataEntry,
} from "../../metadata/index.js";
import {
  MAX_CUSTOM_DURATION_MS,
  MIN_CUSTOM_DURATION_MS,
  parseUtcTimestampMs,
  resolveExpirationPolicyConfig,
  type AuthenticatedEnvelopePolicy,
  type ExpirationMode,
  type ExpirationPolicyConfig,
} from "../../policy/index.js";
import {
  AEAD_TAG_BYTES,
  APP_BMP_LIMITS,
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  ARGON2_BOUNDS,
  ARGON2_PRESETS,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_CHUNK_SIZE_EXP,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GENV_HEADER_BASE_BYTES,
  GENV_V2_HEADER_BASE_BYTES,
  GENV_V2_HPKE_SLOT_BYTES,
  GENV_V2_LARGE_BUCKET_STEP_BYTES,
  GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT,
  GENV_V2_MAX_SLOT_CAPACITY_BYTES,
  GENV_V2_MIN_INNER_HEADER_BYTES,
  GENV_V2_PW_WRAP_BYTES,
  GENV_V2_SHARED_ARGON2_BYTES,
  GENV_V2_SLOT_CAPACITY_BUCKETS,
  KEY_COMMIT_BYTES,
  MAX_ARCHIVE_FILES,
  MAX_EXTRACTION_LIMIT,
  MAX_RECIPIENT_SLOTS,
  MAX_STEGO_ENVELOPE_BYTES,
  MIN_INNER_HEADER_BYTES,
  PADDING_BUCKETS,
  PER_KIND_MAX_PAYLOAD_BYTES,
  SLOT_HPKE_BODY_BYTES,
  SLOT_PW_BODY_BYTES,
  encodeUtf8Strict,
  formatBytes,
  isValidEnvelopeFilename,
  sanitizeFilename,
  sanitizeMimeType,
  wipeBytes,
  type AeadSuite,
  type Argon2Preset,
  type ExpirationDurationPreset,
  type GhostEnvelopeError,
  type Result,
} from "../../shared/index.js";
import { workerClient, type GhostEnvelopeWorkerClient } from "../../workers/index.js";
import {
  createBadge,
  createDropzone,
  createErrorNotice,
  createNotice,
  createPasswordField,
  createProgressController,
  renderMetadataInspector,
  showConfirmDialog,
} from "../components/index.js";
import {
  clearChildren,
  copyTextWithFallback,
  el,
  extractImageFileFromClipboardEvent,
  helpButton,
  readFileAsBytes,
  readImageFromClipboardApi,
  secretInputAttrs,
  triggerLocalDownload,
} from "../dom.js";
import { renderQrSvg } from "../qr.js";
import type { AppSession } from "../state.js";

// --- Domain types inferred cleanly from worker client contract (zero src/envelope import) ---

type UnwrapResult<R> = Extract<R, { readonly ok: true }> extends { readonly value: infer T } ? T : never;
type SealRequest = Parameters<GhostEnvelopeWorkerClient["sealEnvelope"]>[0];
type SealDeniableRequest = Parameters<GhostEnvelopeWorkerClient["sealDeniable"]>[0];
type DeniableCompartmentRequest = SealDeniableRequest["primary"];
type SealedDeniableEnvelope = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["sealDeniable"]>>>;
type RecipientSpec = SealRequest["recipients"][number];
type ArchiveFileEntry = NonNullable<SealRequest["archiveEntries"]>[number];
type EnvelopeInspection = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>>;

type ProtocolVersion = "v2" | "v1";
type PayloadMode = "file" | "archive" | "note";
type DecoyPayloadMode = "note" | "file";
type OutputMode = "genv" | "png";
type ProtectionMode = "password" | "recipients" | "combined";
type PlacementMode = "standard" | "keyed";
type DurationPresetOrCustom = ExpirationDurationPreset | "custom";
type CustomDurationUnit = "minutes" | "hours" | "days";
type DeviceBindingChoice = "portable" | "device-bound";

interface LoadedFile {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

interface RegisteredPolicySummary {
  readonly count: number;
  readonly persistentDeviceKeys: number;
  readonly sessionOnlyKeys: number;
  readonly portableLedgers: number;
  readonly policyIds: readonly string[];
}

type VerifiedOutput =
  | {
      readonly kind: "genv";
      readonly bytes: Uint8Array;
      readonly inspection: EnvelopeInspection;
      readonly defaultFilename: string;
      readonly decoyIncluded: boolean;
      readonly policySummary: RegisteredPolicySummary | null;
      downloaded: boolean;
    }
  | {
      readonly kind: "carrier";
      readonly format: QualifiedCarrierFormat;
      readonly envelopeVersion: 1 | 2;
      readonly bytes: Uint8Array;
      readonly embedResult: CarrierEmbedResult;
      readonly lsbDepth: 1 | 2;
      readonly placement: PlacementMode;
      readonly defaultFilename: string;
      readonly decoyIncluded: boolean;
      readonly profileWarning?: string;
      readonly policySummary: RegisteredPolicySummary | null;
      downloaded: boolean;
    };

interface Utf8StringMetrics {
  readonly valid: boolean;
  readonly byteLength: number;
  readonly codePoints: number;
}

function measureUtf8String(text: string): Utf8StringMetrics {
  let valid = true;
  let byteLength = 0;
  let codePoints = 0;
  for (let i = 0; i < text.length; i++) {
    const cu = text.charCodeAt(i);
    codePoints++;
    if (cu < 0x80) {
      byteLength += 1;
    } else if (cu < 0x800) {
      byteLength += 2;
    } else if (cu >= 0xd800 && cu <= 0xdbff) {
      if (i + 1 < text.length) {
        const low = text.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          byteLength += 4;
          i++;
          continue;
        }
      }
      valid = false;
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      valid = false;
    } else {
      byteLength += 3;
    }
  }
  return { valid, byteLength: valid ? byteLength : 0, codePoints };
}

const GEAR_HEADER_BYTES = 7;
const LARGE_PADDING_STEP = 65_536;
const SMALL_PADDING_DEFAULT_LIMIT_BYTES = 1_048_576; // 1 MiB
const NOTE_SOFT_LIMIT_BYTES = 1_048_576; // 1 MiB
const MAX_QR_CHAR_LENGTH = 213;
const MAX_ANY_CARRIER_FILE_BYTES = Math.max(
  APP_PNG_LIMITS.maxFileBytes,
  APP_BMP_LIMITS.maxFileBytes,
  APP_JPEG_LIMITS.maxFileBytes,
);

const EXPIRATION_PRESET_OPTIONS: ReadonlyArray<{
  readonly value: DurationPresetOrCustom;
  readonly label: string;
}> = [
  { value: "5m", label: "5 minutes" },
  { value: "15m", label: "15 minutes" },
  { value: "30m", label: "30 minutes" },
  { value: "1h", label: "1 hour" },
  { value: "6h", label: "6 hours" },
  { value: "24h", label: "24 hours" },
  { value: "3d", label: "3 days" },
  { value: "7d", label: "7 days" },
  { value: "30d", label: "30 days" },
  { value: "custom", label: "Custom duration..." },
];

const PROFILE_GROUP_ORDER: ReadonlyArray<{
  readonly category: MetadataWorkflowCategory;
  readonly label: string;
}> = [
  { category: "camera-mobile", label: "Camera & Mobile" },
  { category: "image-editor", label: "Image Editors" },
  { category: "ai-generator", label: "AI Workflows" },
  { category: "general-custom", label: "General & Custom" },
];

const SHORT_PROFILE_LABELS: Readonly<Partial<Record<ProfileId, string>>> = {
  "gen-social": "Social-Media (Pre-Embed)",
  "gen-messaging": "Messaging App (Document)",
};

const CONFIRMED_SENSITIVE_EMITTABLE_KEYS = new Set<string>([
  "EXIF:Artist",
  "EXIF:Copyright",
  "PNG:tEXt:Author",
  "PNG:tEXt:Copyright",
  "PNG:iTXt:Author",
  "PNG:iTXt:Copyright",
]);

function shortOptionLabel(text: string, maxLen = 30): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1).trimEnd()}…`;
}

function getProfileOptionLabel(profile: CompatibilityProfile): string {
  const override = SHORT_PROFILE_LABELS[profile.id];
  return shortOptionLabel(override ?? profile.label, 30);
}

function formatToMime(format: QualifiedCarrierFormat): string {
  if (format === "png") return "image/png";
  if (format === "jpeg") return "image/jpeg";
  return "image/bmp";
}

function formatToExt(format: QualifiedCarrierFormat): string {
  if (format === "png") return ".png";
  if (format === "jpeg") return ".jpg";
  return ".bmp";
}

function formatToMaxFileBytes(format: QualifiedCarrierFormat): number {
  if (format === "png") return APP_PNG_LIMITS.maxFileBytes;
  if (format === "jpeg") return APP_JPEG_LIMITS.maxFileBytes;
  return APP_BMP_LIMITS.maxFileBytes;
}

function computeTargetPaddedSize(unpaddedBytes: number): number {
  for (let i = 0; i < PADDING_BUCKETS.length; i++) {
    const bucket = PADDING_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) return bucket;
  }
  return Math.ceil(unpaddedBytes / LARGE_PADDING_STEP) * LARGE_PADDING_STEP;
}

function computeV2BucketSize(unpaddedBytes: number): number {
  for (let i = 0; i < GENV_V2_SLOT_CAPACITY_BUCKETS.length; i++) {
    const bucket = GENV_V2_SLOT_CAPACITY_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) return bucket;
  }
  return (
    Math.ceil(unpaddedBytes / GENV_V2_LARGE_BUCKET_STEP_BYTES) * GENV_V2_LARGE_BUCKET_STEP_BYTES
  );
}

function utf8Length(text: string): number {
  const m = measureUtf8String(text);
  return m.valid ? m.byteLength : text.length * 3;
}

function canonicalArchiveKey(filename: string): string {
  return filename.normalize("NFC").toLowerCase();
}

function bytesToBase64Url(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      alphabet[(n >>> 18) & 63]! +
      alphabet[(n >>> 12) & 63]! +
      alphabet[(n >>> 6) & 63]! +
      alphabet[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += alphabet[(n >>> 18) & 63]! + alphabet[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += alphabet[(n >>> 18) & 63]! + alphabet[(n >>> 12) & 63]! + alphabet[(n >>> 6) & 63]!;
  }
  return out;
}

function formatAeadName(aead: AeadSuite): string {
  return aead === "xchacha20-poly1305" ? "XChaCha20-Poly1305" : "AES-256-GCM";
}

function formatArgon2Summary(memoryKiB: number, iterations: number): string {
  const mib = Math.round(memoryKiB / 1024);
  return `Argon2id (${mib} MiB, ${iterations} iterations, p=1)`;
}

function formatUtcInput(epochMs: number): string {
  const d = new Date(epochMs);
  const yyyy = String(d.getUTCFullYear()).padStart(4, "0");
  const mo = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mi = String(d.getUTCMinutes()).padStart(2, "0");
  return `${yyyy}-${mo}-${dd}T${hh}:${mi}Z`;
}

function friendlySealStage(stage: string, prefix: string): string {
  if (stage === "kdf") return `${prefix}Deriving encryption key with Argon2id...`;
  if (stage === "encrypt") return `${prefix}Encrypting authenticated chunks...`;
  if (stage === "inspect") return `${prefix}Verifying envelope structure...`;
  return `${prefix}Working locally...`;
}

function friendlyCarrierStage(stage: string, format: QualifiedCarrierFormat): string {
  const fmt = format.toUpperCase();
  if (stage === "decoding") return `Step 2/2 — Decoding & transforming carrier image locally...`;
  if (stage === "embedding") return `Step 2/2 — Embedding ciphertext into ${fmt} carrier...`;
  if (stage === "verifying") return `Step 2/2 — Running mandatory ${fmt} round-trip verification...`;
  return `Step 2/2 — Processing ${fmt} carrier locally...`;
}

function buildKvRow(label: string, value: string | Node, monoValue = false): HTMLTableRowElement {
  return el(
    "tr",
    undefined,
    el("th", { scope: "row" }, label),
    el("td", monoValue ? { class: "mono" } : undefined, value),
  );
}

function parseOptionalPosInt(raw: string): { readonly empty: true } | { readonly empty: false; readonly value: number | null } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { empty: true };
  if (!/^\d+$/.test(trimmed)) return { empty: false, value: null };
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1) return { empty: false, value: null };
  return { empty: false, value: n };
}

function parseNonNegInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

// --- Reusable Expiration Policy Controls Builder ---

interface ExpirationPolicyControlHandle {
  readonly element: HTMLElement;
  getMode(): ExpirationMode;
  isDeviceBoundSelected(): boolean;
  buildConfig(nowMs?: number): Result<ExpirationPolicyConfig | undefined>;
  reset(): void;
}

function createExpirationPolicyControl(options: {
  readonly prefix: string;
  readonly title: string;
  readonly compact?: boolean;
  readonly onChange: () => void;
}): ExpirationPolicyControlHandle {
  const p = options.prefix;
  let mode: ExpirationMode = "never";
  let preset: DurationPresetOrCustom = "1h";
  let customUnit: CustomDurationUnit = "hours";
  let deviceChoice: DeviceBindingChoice = "portable";
  let companionMaxEnabled = false;
  let companionTimeEnabled = false;
  let companionTimeMode: "duration" | "utc-timestamp" = "duration";

  const modeSelect = el(
    "select",
    { id: `${p}-expiration-mode`, class: "select" },
    el("option", { value: "never", selected: true }, "Never expire (zero storage)"),
    el("option", { value: "duration" }, "Expire after duration"),
    el("option", { value: "utc-timestamp" }, "Expire at UTC timestamp"),
    el("option", { value: "single-use" }, "Single-use (1 local open)"),
    el("option", { value: "max-extractions" }, "Max local extractions"),
    el("option", { value: "session-only" }, "Session end (single-tab RAM)"),
  );

  const presetSelect = el(
    "select",
    { id: `${p}-expiration-preset`, class: "select" },
    ...EXPIRATION_PRESET_OPTIONS.map((opt) =>
      el("option", { value: opt.value, selected: opt.value === "1h" }, opt.label),
    ),
  );

  const customValInput = el("input", {
    id: `${p}-expiration-custom-value`,
    type: "number",
    class: "input",
    min: "1",
    max: "5256000",
    step: "1",
    value: "2",
    autocomplete: "off",
  });

  const customUnitSelect = el(
    "select",
    { id: `${p}-expiration-custom-unit`, class: "select" },
    el("option", { value: "minutes" }, "Minutes"),
    el("option", { value: "hours", selected: true }, "Hours"),
    el("option", { value: "days" }, "Days"),
  );

  const customDurationWrap = el(
    "div",
    { class: "grid-2", hidden: true },
    el("div", { class: "field" }, el("label", { for: `${p}-expiration-custom-value` }, "Custom Amount"), customValInput),
    el("div", { class: "field" }, el("label", { for: `${p}-expiration-custom-unit` }, "Unit"), customUnitSelect),
  );

  const durationWrap = el(
    "div",
    { class: "stack", hidden: true },
    el("div", { class: "field" }, el("label", { for: `${p}-expiration-preset` }, "Duration Preset"), presetSelect),
    customDurationWrap,
  );

  const utcInput = el("input", {
    id: `${p}-expiration-utc`,
    type: "text",
    class: "input mono",
    placeholder: "YYYY-MM-DDTHH:MMZ",
    autocomplete: "off",
    spellcheck: "false",
  });

  const utcWrap = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: `${p}-expiration-utc` }, "Expiration Timestamp (UTC ISO-8601)"),
    utcInput,
    el("div", { class: "small muted" }, "Example: 2027-01-15T18:30Z (must be strictly in the future)."),
  );

  const maxCountInput = el("input", {
    id: `${p}-expiration-max-count`,
    type: "number",
    class: "input",
    min: "1",
    max: String(MAX_EXTRACTION_LIMIT),
    step: "1",
    value: "3",
    autocomplete: "off",
  });

  const maxCountWrap = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: `${p}-expiration-max-count` }, `Max Local Extractions (1–${MAX_EXTRACTION_LIMIT.toLocaleString()})`),
    maxCountInput,
  );

  // Composable companion controls (combine time expiry + extraction limit per EXPIRATION_POLICY.md §3.1)
  const companionMaxCheckbox = el("input", {
    id: `${p}-companion-max-enabled`,
    type: "checkbox",
  });
  const companionMaxInput = el("input", {
    id: `${p}-companion-max-count`,
    type: "number",
    class: "input",
    min: "1",
    max: String(MAX_EXTRACTION_LIMIT),
    step: "1",
    value: "1",
    autocomplete: "off",
  });
  const companionMaxFieldWrap = el(
    "div",
    { class: "field", hidden: true },
    el(
      "label",
      { for: `${p}-companion-max-count` },
      `Companion Max Local Extractions (1–${MAX_EXTRACTION_LIMIT.toLocaleString()})`,
    ),
    companionMaxInput,
  );
  const companionMaxSection = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "label",
      { class: "checkbox-row", for: `${p}-companion-max-enabled` },
      companionMaxCheckbox,
      "Also limit local extraction count (combine time + extraction limit)",
    ),
    companionMaxFieldWrap,
  );

  const companionTimeCheckbox = el("input", {
    id: `${p}-companion-time-enabled`,
    type: "checkbox",
  });
  const companionTimeModeSelect = el(
    "select",
    { id: `${p}-companion-time-mode`, class: "select" },
    el("option", { value: "duration", selected: true }, "Expire after duration"),
    el("option", { value: "utc-timestamp" }, "Expire at UTC timestamp"),
  );
  const companionTimeModeWrap = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: `${p}-companion-time-mode` }, "Companion Time Expiration Mode"),
    companionTimeModeSelect,
  );
  const companionTimeSection = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "label",
      { class: "checkbox-row", for: `${p}-companion-time-enabled` },
      companionTimeCheckbox,
      "Also expire by time (combine extraction limit + time expiry)",
    ),
    companionTimeModeWrap,
  );

  const deviceBoundSelect = el(
    "select",
    { id: `${p}-device-bound`, class: "select" },
    el("option", { value: "portable", selected: true }, "Password-portable"),
    el("option", { value: "device-bound" }, "Device-bound (local DWK)"),
  );

  const policyNoticeWrap = el("div", { class: "stack" });
  const policyErrorWrap = el("div", { class: "stack", role: "status", "aria-live": "polite" });

  const computeCustomDurationMs = (): number | null => {
    const raw = customValInput.value.trim();
    if (!/^\d+$/.test(raw)) return null;
    const count = Number(raw);
    if (!Number.isSafeInteger(count) || count < 1) return null;
    const mult =
      customUnit === "minutes" ? 60_000 : customUnit === "hours" ? 3_600_000 : 86_400_000;
    const ms = count * mult;
    if (!Number.isSafeInteger(ms) || ms < MIN_CUSTOM_DURATION_MS || ms > MAX_CUSTOM_DURATION_MS) {
      return null;
    }
    return ms;
  };

  const parseMaxCountValue = (rawVal: string): Result<number> => {
    const raw = rawVal.trim();
    if (!/^\d+$/.test(raw)) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_ENVELOPE",
          reason: "INVALID_MAX_EXTRACTIONS",
          message: `Max extractions must be an integer between 1 and ${MAX_EXTRACTION_LIMIT.toLocaleString()}.`,
        },
      };
    }
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n < 1 || n > MAX_EXTRACTION_LIMIT) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_ENVELOPE",
          reason: "INVALID_MAX_EXTRACTIONS",
          message: `Max extractions must be an integer between 1 and ${MAX_EXTRACTION_LIMIT.toLocaleString()}.`,
        },
      };
    }
    return { ok: true, value: n };
  };

  const resolveTimeFields = (
    timeMode: "duration" | "utc-timestamp",
    nowMs: number,
  ): Result<{
    readonly expiresAtMs?: number;
    readonly durationPreset?: ExpirationDurationPreset;
    readonly customDurationMs?: number;
  }> => {
    if (timeMode === "duration") {
      if (preset === "custom") {
        const ms = computeCustomDurationMs();
        if (ms === null) {
          return {
            ok: false,
            error: {
              code: "MALFORMED_ENVELOPE",
              reason: "INVALID_CUSTOM_DURATION",
              message: "Custom duration must be between 1 minute and 3,650 days.",
            },
          };
        }
        return { ok: true, value: { customDurationMs: ms } };
      }
      return { ok: true, value: { durationPreset: preset } };
    }
    const parsed = parseUtcTimestampMs(utcInput.value.trim());
    if (!parsed.ok) return parsed;
    if (parsed.value <= nowMs) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_ENVELOPE",
          reason: "EXPIRY_TIMESTAMP_IN_PAST",
          message: "UTC expiration timestamp must be strictly in the future.",
        },
      };
    }
    return { ok: true, value: { expiresAtMs: parsed.value } };
  };

  const buildConfig = (nowMs: number = Date.now()): Result<ExpirationPolicyConfig | undefined> => {
    const effectiveDeviceBound = mode === "session-only" || deviceChoice === "device-bound";

    if (mode === "never" && !effectiveDeviceBound) {
      return { ok: true, value: undefined };
    }

    let expiresAtMs: number | undefined;
    let durationPreset: ExpirationDurationPreset | undefined;
    let customDurationMs: number | undefined;
    let maxExtractions: number | undefined;
    let expireOnSessionEnd: boolean | undefined;

    if (mode === "duration" || mode === "utc-timestamp") {
      const timeRes = resolveTimeFields(mode, nowMs);
      if (!timeRes.ok) return timeRes;
      expiresAtMs = timeRes.value.expiresAtMs;
      durationPreset = timeRes.value.durationPreset;
      customDurationMs = timeRes.value.customDurationMs;

      if (companionMaxEnabled) {
        const countRes = parseMaxCountValue(companionMaxInput.value);
        if (!countRes.ok) return countRes;
        maxExtractions = countRes.value;
      }
    } else if (mode === "single-use") {
      maxExtractions = 1;
      if (companionTimeEnabled) {
        const timeRes = resolveTimeFields(companionTimeMode, nowMs);
        if (!timeRes.ok) return timeRes;
        expiresAtMs = timeRes.value.expiresAtMs;
        durationPreset = timeRes.value.durationPreset;
        customDurationMs = timeRes.value.customDurationMs;
      }
    } else if (mode === "max-extractions") {
      const countRes = parseMaxCountValue(maxCountInput.value);
      if (!countRes.ok) return countRes;
      maxExtractions = countRes.value;
      if (companionTimeEnabled) {
        const timeRes = resolveTimeFields(companionTimeMode, nowMs);
        if (!timeRes.ok) return timeRes;
        expiresAtMs = timeRes.value.expiresAtMs;
        durationPreset = timeRes.value.durationPreset;
        customDurationMs = timeRes.value.customDurationMs;
      }
    } else if (mode === "session-only") {
      expireOnSessionEnd = true;
      if (companionTimeEnabled) {
        const timeRes = resolveTimeFields(companionTimeMode, nowMs);
        if (!timeRes.ok) return timeRes;
        expiresAtMs = timeRes.value.expiresAtMs;
        durationPreset = timeRes.value.durationPreset;
        customDurationMs = timeRes.value.customDurationMs;
      }
      if (companionMaxEnabled) {
        const countRes = parseMaxCountValue(companionMaxInput.value);
        if (!countRes.ok) return countRes;
        maxExtractions = countRes.value;
      }
    }

    const cfg: ExpirationPolicyConfig = {
      ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      ...(durationPreset !== undefined ? { durationPreset } : {}),
      ...(customDurationMs !== undefined ? { customDurationMs } : {}),
      ...(maxExtractions !== undefined ? { maxExtractions } : {}),
      ...(effectiveDeviceBound ? { isDeviceBound: true } : {}),
      ...(expireOnSessionEnd ? { expireOnSessionEnd: true } : {}),
    };

    const resolved = resolveExpirationPolicyConfig(cfg, nowMs);
    if (!resolved.ok) return resolved;
    return { ok: true, value: cfg };
  };

  const syncPolicyUi = (): void => {
    const canComposeMax =
      mode === "duration" || mode === "utc-timestamp" || mode === "session-only";
    const canComposeTime =
      mode === "single-use" || mode === "max-extractions" || mode === "session-only";

    if (!canComposeMax && companionMaxEnabled) {
      companionMaxEnabled = false;
      companionMaxCheckbox.checked = false;
    }
    if (!canComposeTime && companionTimeEnabled) {
      companionTimeEnabled = false;
      companionTimeCheckbox.checked = false;
    }

    const activeTimeMode: "duration" | "utc-timestamp" | null =
      mode === "duration" || mode === "utc-timestamp"
        ? mode
        : canComposeTime && companionTimeEnabled
          ? companionTimeMode
          : null;

    durationWrap.hidden = activeTimeMode !== "duration";
    customDurationWrap.hidden = activeTimeMode !== "duration" || preset !== "custom";
    utcWrap.hidden = activeTimeMode !== "utc-timestamp";
    maxCountWrap.hidden = mode !== "max-extractions";

    companionMaxSection.hidden = !canComposeMax;
    companionMaxFieldWrap.hidden = !canComposeMax || !companionMaxEnabled;
    companionTimeSection.hidden = !canComposeTime;
    companionTimeModeWrap.hidden = !canComposeTime || !companionTimeEnabled;

    if (mode === "session-only") {
      deviceBoundSelect.value = "device-bound";
      deviceBoundSelect.disabled = true;
    } else {
      deviceBoundSelect.disabled = false;
      deviceBoundSelect.value = deviceChoice;
    }

    clearChildren(policyNoticeWrap);
    clearChildren(policyErrorWrap);

    if (mode === "session-only") {
      policyNoticeWrap.appendChild(
        createNotice(
          "info",
          "Session-Only Mode (Single-Tab Volatile RAM)",
          "Retains the random 32-byte Device Wrapping Key strictly in volatile RAM for this tab only (zero browser storage writes). Reloading, closing this tab, or clicking Clear Session destroys decodability. Cannot be opened in another tab.",
          { live: false },
        ),
      );
    } else if (deviceChoice === "device-bound") {
      policyNoticeWrap.appendChild(
        createNotice(
          "warn",
          "Device-Bound Key Class (Opt-In Local DWK)",
          "Retains a random 32-byte Device Wrapping Key (DWK) in this browser profile's local storage (zero plaintext). Deleting the DWK or clearing browser storage destroys local decodability — subject to OS/profile backups. Cannot be opened on other devices.",
          { live: false },
        ),
      );
    } else if (mode === "never") {
      policyNoticeWrap.appendChild(
        createNotice(
          "info",
          "Zero-Storage Portable Default",
          "No expiration or local storage writes occur in this mode. Anyone with the envelope and valid credentials can open it offline.",
          { live: false },
        ),
      );
    } else if (mode === "single-use" || mode === "max-extractions" || companionMaxEnabled) {
      policyNoticeWrap.appendChild(
        createNotice(
          "warn",
          "Best-Effort Local Extraction Ledger (Password-Portable)",
          "Offline extraction counts are tracked locally by opaque Policy ID in this browser profile. Clearing browser storage or opening the file on another device resets local counters. Choose Device-bound above for local DWK deletion on exhaustion.",
          { live: false },
        ),
      );
    } else {
      policyNoticeWrap.appendChild(
        createNotice(
          "warn",
          "Best-Effort Offline Time Expiration (Password-Portable)",
          "Expiration timestamps are authenticated inside the encrypted innerHeader (zero storage writes on creation). Without a server, someone controlling another device's system clock can bypass wall-clock checks. Choose Device-bound above to auto-delete a local DWK on expiry.",
          { live: false },
        ),
      );
    }

    const check = buildConfig();
    if (!check.ok) {
      policyErrorWrap.appendChild(createNotice("error", "Invalid Expiration Policy", check.error.message));
    }
  };

  modeSelect.addEventListener("change", () => {
    mode = modeSelect.value as ExpirationMode;
    if (mode === "never") {
      companionMaxEnabled = false;
      companionTimeEnabled = false;
      companionMaxCheckbox.checked = false;
      companionTimeCheckbox.checked = false;
    }
    if (mode === "utc-timestamp" && utcInput.value.trim().length === 0) {
      utcInput.value = formatUtcInput(Date.now() + 24 * 60 * 60 * 1000);
    }
    syncPolicyUi();
    options.onChange();
  });

  presetSelect.addEventListener("change", () => {
    preset = presetSelect.value as DurationPresetOrCustom;
    syncPolicyUi();
    options.onChange();
  });

  customValInput.addEventListener("input", () => {
    syncPolicyUi();
    options.onChange();
  });

  customUnitSelect.addEventListener("change", () => {
    customUnit = customUnitSelect.value as CustomDurationUnit;
    syncPolicyUi();
    options.onChange();
  });

  utcInput.addEventListener("input", () => {
    syncPolicyUi();
    options.onChange();
  });

  maxCountInput.addEventListener("input", () => {
    syncPolicyUi();
    options.onChange();
  });

  companionMaxCheckbox.addEventListener("change", () => {
    companionMaxEnabled = companionMaxCheckbox.checked;
    syncPolicyUi();
    options.onChange();
  });

  companionMaxInput.addEventListener("input", () => {
    syncPolicyUi();
    options.onChange();
  });

  companionTimeCheckbox.addEventListener("change", () => {
    companionTimeEnabled = companionTimeCheckbox.checked;
    if (
      companionTimeEnabled &&
      companionTimeMode === "utc-timestamp" &&
      utcInput.value.trim().length === 0
    ) {
      utcInput.value = formatUtcInput(Date.now() + 24 * 60 * 60 * 1000);
    }
    syncPolicyUi();
    options.onChange();
  });

  companionTimeModeSelect.addEventListener("change", () => {
    companionTimeMode =
      companionTimeModeSelect.value === "utc-timestamp" ? "utc-timestamp" : "duration";
    if (companionTimeMode === "utc-timestamp" && utcInput.value.trim().length === 0) {
      utcInput.value = formatUtcInput(Date.now() + 24 * 60 * 60 * 1000);
    }
    syncPolicyUi();
    options.onChange();
  });

  deviceBoundSelect.addEventListener("change", () => {
    deviceChoice = deviceBoundSelect.value === "device-bound" ? "device-bound" : "portable";
    syncPolicyUi();
    options.onChange();
  });

  syncPolicyUi();

  const element = el(
    "div",
    { class: options.compact ? "stack" : "card stack" },
    options.title.length > 0 ? el("strong", undefined, options.title) : null,
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: `${p}-expiration-mode` }, "Expiration Policy"), modeSelect),
      el("div", { class: "field" }, el("label", { for: `${p}-device-bound` }, "Key Binding / Storage Class"), deviceBoundSelect),
    ),
    maxCountWrap,
    companionTimeSection,
    durationWrap,
    utcWrap,
    companionMaxSection,
    policyErrorWrap,
    policyNoticeWrap,
  );

  return {
    element,
    getMode: () => mode,
    isDeviceBoundSelected: () => mode === "session-only" || deviceChoice === "device-bound",
    buildConfig,
    reset(): void {
      mode = "never";
      preset = "1h";
      customUnit = "hours";
      deviceChoice = "portable";
      companionMaxEnabled = false;
      companionTimeEnabled = false;
      companionTimeMode = "duration";
      modeSelect.value = "never";
      presetSelect.value = "1h";
      customValInput.value = "2";
      customUnitSelect.value = "hours";
      utcInput.value = "";
      maxCountInput.value = "3";
      companionMaxCheckbox.checked = false;
      companionMaxInput.value = "1";
      companionTimeCheckbox.checked = false;
      companionTimeModeSelect.value = "duration";
      deviceBoundSelect.value = "portable";
      deviceBoundSelect.disabled = false;
      syncPolicyUi();
    },
  };
}

// =========================================================================
// MAIN VIEW FACTORY
// =========================================================================

export function renderCreateView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  // --- Mutable view-scoped state (ephemeral, zero persistence) ---
  let clearGeneration = 0;
  let createJobSeq = 0;
  let payloadReadGen = 0;
  let decoyReadGen = 0;
  let carrierGen = 0;
  let lastAdvancedMode = session.getState().advancedMode;

  let protocolVersion: ProtocolVersion = "v2";
  let payloadMode: PayloadMode = "file";
  let outputMode: OutputMode = "genv";
  let protectionMode: ProtectionMode = "password";
  let aeadSuite: AeadSuite = "aes-256-gcm";
  let aeadUserSelected = false;
  let argon2Preset: Argon2Preset = "standard";
  let usePadding = true;
  let paddingAutoNoticeText: string | null = null;

  // Primary payload state
  let singleFile: LoadedFile | null = null;
  let archiveFiles: LoadedFile[] = [];
  let noteText = "";
  let noteMetrics: Utf8StringMetrics = measureUtf8String("");

  // Deniable Decoy & V2 Bucket state (GENV v2)
  let decoyEnabled = false;
  let decoyPayloadMode: DecoyPayloadMode = "note";
  let decoyNoteText = "";
  let decoyNoteMetrics: Utf8StringMetrics = measureUtf8String("");
  let decoyFile: LoadedFile | null = null;
  let minSlotCapacityBytes: number | undefined = undefined;

  // Multi-carrier & image customization state
  let carrierBytes: Uint8Array | null = null;
  let carrierInspection: CarrierInspection | null = null;
  let carrierInspectError: GhostEnvelopeError | null = null;
  let carrierInspecting = false;
  let carrierInspectAbort: AbortController | null = null;
  let carrierPreviewUrl: string | null = null;

  let carrierOutputFormat: QualifiedCarrierFormat = "png";
  let selectedProfileId: ProfileId | "" = "";
  let customOutputFilename = "";
  let outputFilenameUserEdited = false;
  let lsbDepth: 1 | 2 = 1;
  let placementMode: PlacementMode = "standard";
  let pngCompressionLevel: 0 | 3 | 6 | 9 = 6;
  let jpegQuality = 92;
  let jpegSubsampling: "4:2:0" | "4:4:4" = "4:2:0";
  let jpegEncodingCustomized = false;
  let preserveAspectRatio = true;
  let cropEnabled = false;

  // Metadata handling & custom user fields state
  let metadataMode: MetadataHandlingMode = "strip-all";
  let userMetadataFields: UserMetadataEntry[] = [];
  let confirmedSensitiveKeys = new Set<string>();
  let lastMetadataPlanError: GhostEnvelopeError | null = null;
  let lastAeadCompatShown = false;

  // Recipients & local keypair utility state
  let addedRecipients: ParsedPublicKey[] = [];
  let generatedKeyPair: KeyPair | null = null;
  let privateKeyRevealed = false;
  let backupBusy = false;
  let pendingKeyBackupBytes: Uint8Array | null = null;
  let pendingKeyBackupFilename = "ghost-key-backup.gekey";

  // Verified output state
  let verifiedOutput: VerifiedOutput | null = null;
  let outputPreviewUrl: string | null = null;
  let qrOutputVisible = false;

  // --- Cleanup helpers ---
  const revokeOutputPreviews = (): void => {
    session.revokeTrackedObjectUrl(outputPreviewUrl);
    outputPreviewUrl = null;
  };

  const revokeCarrierPreview = (): void => {
    session.revokeTrackedObjectUrl(carrierPreviewUrl);
    carrierPreviewUrl = null;
  };

  const clearVerifiedOutput = (): void => {
    if (verifiedOutput) {
      if (!verifiedOutput.downloaded && verifiedOutput.policySummary) {
        for (const id of verifiedOutput.policySummary.policyIds) {
          session.policyManager.removeUnpublishedPolicy(id);
        }
      }
      session.releaseSecretBuffer(verifiedOutput.bytes);
      verifiedOutput = null;
    }
    revokeOutputPreviews();
    qrOutputVisible = false;
    clearChildren(resultWrap);
    resultWrap.hidden = true;
  };

  const wipeSingleFile = (): void => {
    payloadReadGen++;
    if (singleFile) {
      session.releaseSecretBuffer(singleFile.bytes);
      singleFile = null;
    }
  };

  const wipeArchiveFiles = (): void => {
    payloadReadGen++;
    for (const f of archiveFiles) {
      session.releaseSecretBuffer(f.bytes);
    }
    archiveFiles = [];
  };

  const wipeDecoyFile = (): void => {
    decoyReadGen++;
    if (decoyFile) {
      session.releaseSecretBuffer(decoyFile.bytes);
      decoyFile = null;
    }
  };

  const wipeCarrier = (): void => {
    carrierGen++;
    if (carrierInspectAbort) {
      carrierInspectAbort.abort();
      carrierInspectAbort = null;
    }
    carrierInspectProgress.reset();
    carrierInspecting = false;
    revokeCarrierPreview();
    if (carrierBytes) {
      session.releaseSecretBuffer(carrierBytes);
      carrierBytes = null;
    }
    carrierInspection = null;
    carrierInspectError = null;
    confirmedSensitiveKeys = new Set<string>();
  };

  const wipePendingKeyBackup = (): void => {
    if (pendingKeyBackupBytes) {
      session.releaseSecretBuffer(pendingKeyBackupBytes);
      pendingKeyBackupBytes = null;
    }
  };

  const wipeGeneratedKeyPair = (): void => {
    wipePendingKeyBackup();
    if (generatedKeyPair) {
      session.releaseSecretBuffer(generatedKeyPair.privateKey);
      generatedKeyPair = null;
    }
    privateKeyRevealed = false;
  };

  // --- Exact GENV v1 & v2 size estimators ---
  const getActivePayloadCeiling = (): number =>
    protocolVersion === "v2" ? GENV_V2_MAX_SLOT_CAPACITY_BYTES : DEFAULT_MAX_PAYLOAD_BYTES;

  const computePayloadEstimate = (): {
    readonly hasPayload: boolean;
    readonly rawPayloadBytes: number;
    readonly innerHeaderBytes: number;
    readonly unpaddedInnerBytes: number;
    readonly payloadError: string | null;
    readonly payloadWarning: string | null;
  } => {
    const baseInner =
      protocolVersion === "v2" ? GENV_V2_MIN_INNER_HEADER_BYTES : MIN_INNER_HEADER_BYTES;
    const maxAllowed = getActivePayloadCeiling();

    if (payloadMode === "file") {
      if (!singleFile) {
        return {
          hasPayload: false,
          rawPayloadBytes: 0,
          innerHeaderBytes: baseInner,
          unpaddedInnerBytes: baseInner,
          payloadError: null,
          payloadWarning: null,
        };
      }
      const rawLen = singleFile.bytes.byteLength;
      const innerHeaderBytes =
        baseInner + utf8Length(singleFile.filename) + utf8Length(singleFile.mimeType);
      const unpadded = innerHeaderBytes + rawLen;
      let errMsg: string | null = null;
      if (protocolVersion === "v2" && unpadded > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
        errMsg =
          `File (${formatBytes(rawLen)}) exceeds the 32 MiB GENV v2 per-compartment ceiling. ` +
          "Switch to GENV v1 (Legacy Portable) for single files up to 64 MiB.";
      } else if (rawLen > maxAllowed) {
        errMsg = `File exceeds the ${formatBytes(maxAllowed)} browser payload limit.`;
      }
      return {
        hasPayload: true,
        rawPayloadBytes: rawLen,
        innerHeaderBytes,
        unpaddedInnerBytes: unpadded,
        payloadError: errMsg,
        payloadWarning: null,
      };
    }

    if (payloadMode === "archive") {
      if (archiveFiles.length === 0) {
        return {
          hasPayload: false,
          rawPayloadBytes: 0,
          innerHeaderBytes: baseInner,
          unpaddedInnerBytes: baseInner,
          payloadError: null,
          payloadWarning: null,
        };
      }
      let gearBytes = GEAR_HEADER_BYTES;
      for (const entry of archiveFiles) {
        gearBytes +=
          2 + utf8Length(entry.filename) + 2 + utf8Length(entry.mimeType) + 8 + entry.bytes.byteLength;
      }
      const unpadded = baseInner + gearBytes;
      let errMsg: string | null = null;
      if (archiveFiles.length > MAX_ARCHIVE_FILES) {
        errMsg = `Archive exceeds the maximum limit of ${MAX_ARCHIVE_FILES} files.`;
      } else if (protocolVersion === "v2" && unpadded > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
        errMsg =
          `Multi-file archive (${formatBytes(gearBytes)}) exceeds the 32 MiB GENV v2 per-compartment ceiling. ` +
          "Switch to GENV v1 (Legacy Portable) for archives up to 64 MiB.";
      } else if (gearBytes > maxAllowed) {
        errMsg = `Multi-file archive (${formatBytes(gearBytes)}) exceeds the ${formatBytes(maxAllowed)} browser payload limit.`;
      }
      return {
        hasPayload: true,
        rawPayloadBytes: gearBytes,
        innerHeaderBytes: baseInner,
        unpaddedInnerBytes: unpadded,
        payloadError: errMsg,
        payloadWarning: null,
      };
    }

    // Encrypted Note mode (uses cached zero-allocation UTF-8 metrics)
    const noteInner = baseInner + utf8Length("note.txt") + utf8Length("text/plain");
    if (noteText.length === 0) {
      return {
        hasPayload: false,
        rawPayloadBytes: 0,
        innerHeaderBytes: noteInner,
        unpaddedInnerBytes: noteInner,
        payloadError: null,
        payloadWarning: null,
      };
    }
    if (!noteMetrics.valid) {
      return {
        hasPayload: true,
        rawPayloadBytes: 0,
        innerHeaderBytes: noteInner,
        unpaddedInnerBytes: noteInner,
        payloadError: "Encrypted note contains invalid Unicode surrogate code units.",
        payloadWarning: null,
      };
    }
    const rawLen = noteMetrics.byteLength;
    const maxNoteBytes = PER_KIND_MAX_PAYLOAD_BYTES.note;
    const errMsg =
      rawLen > maxNoteBytes
        ? `Encrypted note (${formatBytes(rawLen)}) exceeds the ${formatBytes(maxNoteBytes)} hard limit.`
        : null;
    const warnMsg =
      errMsg === null && rawLen > NOTE_SOFT_LIMIT_BYTES
        ? `Large note (${formatBytes(rawLen)}) exceeds the 1 MiB soft guidance. Consider attaching a text file instead.`
        : null;
    return {
      hasPayload: true,
      rawPayloadBytes: rawLen,
      innerHeaderBytes: noteInner,
      unpaddedInnerBytes: noteInner + rawLen,
      payloadError: errMsg,
      payloadWarning: warnMsg,
    };
  };

  const computeDecoyPayloadEstimate = (): {
    readonly hasPayload: boolean;
    readonly rawPayloadBytes: number;
    readonly unpaddedInnerBytes: number;
    readonly payloadError: string | null;
  } => {
    const baseInner = GENV_V2_MIN_INNER_HEADER_BYTES;
    if (!decoyEnabled || protocolVersion !== "v2") {
      return { hasPayload: false, rawPayloadBytes: 0, unpaddedInnerBytes: 0, payloadError: null };
    }
    if (decoyPayloadMode === "file") {
      if (!decoyFile) {
        return { hasPayload: false, rawPayloadBytes: 0, unpaddedInnerBytes: baseInner, payloadError: null };
      }
      const rawLen = decoyFile.bytes.byteLength;
      const unpadded =
        baseInner + utf8Length(decoyFile.filename) + utf8Length(decoyFile.mimeType) + rawLen;
      const errMsg =
        unpadded > GENV_V2_MAX_SLOT_CAPACITY_BYTES
          ? `Decoy file (${formatBytes(rawLen)}) exceeds the 32 MiB GENV v2 per-compartment ceiling.`
          : null;
      return { hasPayload: true, rawPayloadBytes: rawLen, unpaddedInnerBytes: unpadded, payloadError: errMsg };
    }
    const noteInner = baseInner + utf8Length("note.txt") + utf8Length("text/plain");
    if (decoyNoteText.length === 0) {
      return { hasPayload: false, rawPayloadBytes: 0, unpaddedInnerBytes: noteInner, payloadError: null };
    }
    if (!decoyNoteMetrics.valid) {
      return {
        hasPayload: true,
        rawPayloadBytes: 0,
        unpaddedInnerBytes: noteInner,
        payloadError: "Decoy note contains invalid Unicode surrogate code units.",
      };
    }
    const rawLen = decoyNoteMetrics.byteLength;
    const errMsg =
      rawLen > PER_KIND_MAX_PAYLOAD_BYTES.note
        ? `Decoy note (${formatBytes(rawLen)}) exceeds the ${formatBytes(PER_KIND_MAX_PAYLOAD_BYTES.note)} hard limit.`
        : null;
    return {
      hasPayload: true,
      rawPayloadBytes: rawLen,
      unpaddedInnerBytes: noteInner + rawLen,
      payloadError: errMsg,
    };
  };

  const estimateEnvelopeBytes = (paddedFlag: boolean): {
    readonly totalBytes: number;
    readonly paddingBytes: number;
    readonly slotCapacityBytes: number;
    readonly rawPayloadBytes: number;
    readonly hasPayload: boolean;
  } => {
    const payloadEst = computePayloadEstimate();

    if (protocolVersion === "v2") {
      const decoyEst = computeDecoyPayloadEstimate();
      const maxUnpadded = Math.max(
        payloadEst.unpaddedInnerBytes,
        decoyEnabled ? decoyEst.unpaddedInnerBytes : 0,
        minSlotCapacityBytes ?? 0,
      );
      const slotCapacityBytes = computeV2BucketSize(maxUnpadded);
      const hpkeSlots =
        protectionMode === "password" ? 0 : Math.min(GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT, Math.max(1, addedRecipients.length));
      const slotWrapBytes = GENV_V2_PW_WRAP_BYTES + hpkeSlots * GENV_V2_HPKE_SLOT_BYTES;
      const pubEnd = GENV_V2_HEADER_BASE_BYTES + GENV_V2_SHARED_ARGON2_BYTES + 2 * slotWrapBytes;
      const chunkSizeBytes = 1 << DEFAULT_CHUNK_SIZE_EXP;
      const chunkCount = Math.max(1, Math.ceil(slotCapacityBytes / chunkSizeBytes));
      const compWire = slotCapacityBytes + chunkCount * AEAD_TAG_BYTES;
      const totalBytes = pubEnd + 2 * KEY_COMMIT_BYTES + 2 * compWire;
      const paddingBytes = Math.max(0, slotCapacityBytes - payloadEst.unpaddedInnerBytes);
      return {
        totalBytes,
        paddingBytes,
        slotCapacityBytes,
        rawPayloadBytes: payloadEst.rawPayloadBytes,
        hasPayload: payloadEst.hasPayload,
      };
    }

    // Frozen GENV v1 estimator
    const paddingBytes = paddedFlag
      ? computeTargetPaddedSize(payloadEst.unpaddedInnerBytes) - payloadEst.unpaddedInnerBytes
      : 0;
    const totalInnerBytes = payloadEst.unpaddedInnerBytes + paddingBytes;
    const chunkSizeBytes = 1 << DEFAULT_CHUNK_SIZE_EXP;
    const chunkCount = Math.max(1, Math.ceil(totalInnerBytes / chunkSizeBytes));

    const hasPw = protectionMode === "password" || protectionMode === "combined";
    const hpkeSlots =
      protectionMode === "password" ? 0 : Math.max(1, addedRecipients.length);
    const slotsBytes =
      (hasPw ? 3 + SLOT_PW_BODY_BYTES : 0) + hpkeSlots * (3 + SLOT_HPKE_BODY_BYTES);

    const totalBytes =
      GENV_HEADER_BASE_BYTES +
      slotsBytes +
      KEY_COMMIT_BYTES +
      totalInnerBytes +
      chunkCount * (CHUNK_FRAME_HEADER_BYTES + AEAD_TAG_BYTES);

    return {
      totalBytes,
      paddingBytes,
      slotCapacityBytes: totalInnerBytes,
      rawPayloadBytes: payloadEst.rawPayloadBytes,
      hasPayload: payloadEst.hasPayload,
    };
  };

  // --- Pre-embed Image Transform & Capacity Resolution ---
  const resolvePreEmbedTransform = (): Result<{
    readonly transform: ImageTransformOptions | undefined;
    readonly outWidth: number;
    readonly outHeight: number;
    readonly hasCropOrResize: boolean;
  }> => {
    if (!carrierInspection) {
      return {
        ok: true,
        value: { transform: undefined, outWidth: 1, outHeight: 1, hasCropOrResize: false },
      };
    }

    const orient = carrierInspection.exifOrientation ?? 1;
    const swap = orient >= 5 && orient <= 8;
    let curW = swap ? carrierInspection.height : carrierInspection.width;
    let curH = swap ? carrierInspection.width : carrierInspection.height;
    let cropObj: ImageTransformOptions["crop"];

    if (cropEnabled) {
      const cx = parseNonNegInt(cropXInput.value);
      const cy = parseNonNegInt(cropYInput.value);
      const cwRes = parseOptionalPosInt(cropWInput.value);
      const chRes = parseOptionalPosInt(cropHInput.value);
      const cw = cwRes.empty ? null : cwRes.value;
      const ch = chRes.empty ? null : chRes.value;
      if (cx === null || cy === null || cw === null || ch === null) {
        return {
          ok: false,
          error: {
            code: "MALFORMED_CARRIER",
            reason: "INVALID_CROP_BOUNDS",
            message: "Crop coordinates must be valid non-negative X/Y and positive Width/Height integers.",
          },
        };
      }
      if (cx + cw > curW || cy + ch > curH) {
        return {
          ok: false,
          error: {
            code: "MALFORMED_CARRIER",
            reason: "INVALID_CROP_BOUNDS",
            message: `Crop rectangle (${cx},${cy} ${cw}×${ch}) exceeds oriented image bounds (${curW}×${curH}).`,
          },
        };
      }
      cropObj = { x: cx, y: cy, width: cw, height: ch };
      curW = cw;
      curH = ch;
    }

    const twRes = parseOptionalPosInt(resizeWidthInput.value);
    const thRes = parseOptionalPosInt(resizeHeightInput.value);
    if (!twRes.empty && twRes.value === null) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_CARRIER",
          reason: "INVALID_DIMENSIONS",
          message: `Target width must be a positive integer between 1 and ${IMAGE_OPS_MAX_DIMENSION}.`,
        },
      };
    }
    if (!thRes.empty && thRes.value === null) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_CARRIER",
          reason: "INVALID_DIMENSIONS",
          message: `Target height must be a positive integer between 1 and ${IMAGE_OPS_MAX_DIMENSION}.`,
        },
      };
    }

    const targetWidth = twRes.empty ? undefined : twRes.value!;
    const targetHeight = thRes.empty ? undefined : thRes.value!;
    let outWidth = curW;
    let outHeight = curH;

    if (targetWidth !== undefined || targetHeight !== undefined) {
      const dimRes = resolveTargetDimensions(
        curW,
        curH,
        targetWidth,
        targetHeight,
        preserveAspectRatio,
      );
      if (!dimRes.ok) return dimRes;
      outWidth = dimRes.value.width;
      outHeight = dimRes.value.height;
    }

    const hasCropOrResize = cropObj !== undefined || targetWidth !== undefined || targetHeight !== undefined;
    const transform: ImageTransformOptions | undefined = hasCropOrResize
      ? {
          ...(targetWidth !== undefined ? { targetWidth } : {}),
          ...(targetHeight !== undefined ? { targetHeight } : {}),
          preserveAspectRatio,
          ...(cropObj !== undefined ? { crop: cropObj } : {}),
          applyExifOrientation: true,
        }
      : undefined;

    return { ok: true, value: { transform, outWidth, outHeight, hasCropOrResize } };
  };

  const getEstimatedCarrierCapacity = (): {
    readonly exact: boolean;
    readonly bytes: number | null;
    readonly label: string;
  } => {
    if (!carrierInspection) return { exact: false, bytes: null, label: "" };
    const txRes = resolvePreEmbedTransform();
    if (!txRes.ok) return { exact: false, bytes: null, label: "Invalid transform" };
    const { outWidth, outHeight, hasCropOrResize } = txRes.value;
    const sameFormat = carrierOutputFormat === carrierInspection.format;
    const directPathEligible = carrierInspection.directPathEligible;
    const unchanged =
      sameFormat &&
      !hasCropOrResize &&
      (carrierInspection.exifOrientation ?? 1) === 1 &&
      (carrierOutputFormat !== "jpeg" || !jpegEncodingCustomized);

    if (unchanged) {
      if (carrierOutputFormat === "jpeg") {
        if (directPathEligible === false) {
          return {
            exact: false,
            bytes: null,
            label: "1-bit Y-AC DCT (transcode required — computed before embed)",
          };
        }
        return {
          exact: true,
          bytes: carrierInspection.capacityBytes.primary,
          label: "1-bit Y-AC DCT (direct lossless path)",
        };
      }
      const cap =
        lsbDepth === 2 && carrierInspection.capacityBytes.extended !== undefined
          ? carrierInspection.capacityBytes.extended
          : carrierInspection.capacityBytes.primary;
      return {
        exact: true,
        bytes: cap,
        label: `${lsbDepth}-bit RGB LSB (${carrierOutputFormat.toUpperCase()})`,
      };
    }

    if (carrierOutputFormat === "jpeg") {
      return {
        exact: false,
        bytes: null,
        label: "1-bit Y-AC DCT (computed after transcode/transform)",
      };
    }

    const totalPx = outWidth * outHeight;
    const estBytes =
      totalPx <= 32
        ? 0
        : Math.min(MAX_STEGO_ENVELOPE_BYTES, Math.floor(((totalPx - 32) * 3 * lsbDepth) / 8));
    return {
      exact: false,
      bytes: estBytes,
      label: `Est. max ${lsbDepth}-bit LSB for ${outWidth}×${outHeight} ${carrierOutputFormat.toUpperCase()}`,
    };
  };

  const maybeAutoAdjustPadding = (reason: "payload-changed" | "carrier-or-mode-changed"): void => {
    paddingAutoNoticeText = null;
    if (protocolVersion === "v2") return; // v2 always uses fixed dual-compartment buckets

    const payloadEst = computePayloadEstimate();
    if (reason === "payload-changed" && outputMode === "genv") {
      if (payloadEst.hasPayload && payloadEst.rawPayloadBytes <= SMALL_PADDING_DEFAULT_LIMIT_BYTES) {
        usePadding = true;
        paddingCheckbox.checked = true;
      } else if (payloadEst.hasPayload && payloadEst.rawPayloadBytes > SMALL_PADDING_DEFAULT_LIMIT_BYTES) {
        usePadding = false;
        paddingCheckbox.checked = false;
      }
    }

    if (outputMode === "png" && carrierInspection && usePadding) {
      const capInfo = getEstimatedCarrierCapacity();
      if (capInfo.bytes !== null && capInfo.bytes > 0) {
        const paddedEst = estimateEnvelopeBytes(true).totalBytes;
        const unpaddedEst = estimateEnvelopeBytes(false).totalBytes;
        if (paddedEst > capInfo.bytes && unpaddedEst <= capInfo.bytes) {
          usePadding = false;
          paddingCheckbox.checked = false;
          paddingAutoNoticeText =
            `Size-bucket padding was automatically unchecked because the padded GENV v1 envelope ` +
            `(${formatBytes(paddedEst)}) exceeds this carrier's capacity (${formatBytes(capInfo.bytes)}), ` +
            `while the unpadded envelope (${formatBytes(unpaddedEst)}) fits.`;
        }
      }
    }
  };

  const buildMetadataExportPlan = (): Result<MetadataExportPlan> => {
    let dpi: number | undefined;
    if (metadataMode === "profile-and-user") {
      const rawDpi = metadataDpiInput.value.trim();
      if (rawDpi.length > 0) {
        const parsedDpi = Number(rawDpi);
        if (!Number.isFinite(parsedDpi) || parsedDpi < 1 || parsedDpi > 65_535) {
          return {
            ok: false,
            error: {
              code: "MALFORMED_PAYLOAD",
              reason: "INVALID_DPI",
              message: "DPI must be a finite number between 1 and 65,535.",
            },
          };
        }
        dpi = Math.round(parsedDpi);
      }
    }

    return {
      ok: true,
      value: {
        mode: metadataMode,
        ...(selectedProfileId !== "" ? { profileId: selectedProfileId } : {}),
        ...(metadataMode === "profile-and-user" && userMetadataFields.length > 0
          ? { userFields: [...userMetadataFields] }
          : {}),
        ...(dpi !== undefined ? { dpi } : {}),
        ...(metadataMode === "profile-and-user"
          ? {
              includeColorSpace: metadataSrgbCheckbox.checked,
              includeProfileIdentityLabels: metadataIdentityCheckbox.checked,
            }
          : {}),
        ...(metadataMode === "preserve-genuine-raw" && confirmedSensitiveKeys.size > 0
          ? { allowConfirmedSensitiveKeys: [...confirmedSensitiveKeys] }
          : {}),
        ...(customOutputFilename.trim().length > 0
          ? { customFilename: customOutputFilename.trim() }
          : {}),
      },
    };
  };

  const resolvePlannedCarrierFilename = (): string => {
    const profileOrId: ProfileId = selectedProfileId !== "" ? selectedProfileId : "custom";
    if (customOutputFilename.trim().length > 0) {
      return generateProfileFilename(profileOrId, carrierOutputFormat, customOutputFilename.trim());
    }
    if (selectedProfileId !== "") {
      return generateProfileFilename(selectedProfileId, carrierOutputFormat);
    }
    return `carrier${formatToExt(carrierOutputFormat)}`;
  };

  // =========================================================================
  // VIEW HEADER
  // =========================================================================
  const header = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "Create Protected Envelope"),
      el(
        "p",
        { class: "muted small" },
        "Create ephemeral deniable GENV v2 (or legacy v1) encrypted envelopes 100% locally — standalone .genv or embedded in PNG, JPEG, or BMP carriers.",
      ),
    ),
    el(
      "div",
      { class: "row" },
      createBadge("ok", "Encrypt-Before-Embed"),
      helpButton("help-what-is", "What GhostEnvelope does", onHelp),
    ),
  );

  // =========================================================================
  // CARD 1: PAYLOAD INPUT CARD
  // =========================================================================
  const payloadModeLabelId = "create-payload-mode-label";
  const radioPayloadFile = el("input", {
    id: "create-input-file",
    type: "radio",
    name: "create-payload-mode",
    value: "file",
    checked: true,
  });
  const radioPayloadArchive = el("input", {
    id: "create-input-archive",
    type: "radio",
    name: "create-payload-mode",
    value: "archive",
  });
  const radioPayloadNote = el("input", {
    id: "create-input-note",
    type: "radio",
    name: "create-payload-mode",
    value: "note",
  });

  const payloadModeGroup = el(
    "div",
    {
      class: "row",
      role: "radiogroup",
      "aria-labelledby": payloadModeLabelId,
    },
    el("label", { class: "radio-row", for: "create-input-file" }, radioPayloadFile, "Single File"),
    el("label", { class: "radio-row", for: "create-input-archive" }, radioPayloadArchive, "Multi-File Archive (GEAR)"),
    el("label", { class: "radio-row", for: "create-input-note" }, radioPayloadNote, "Encrypted Note"),
  );

  const payloadFeedbackWrap = el("div", { class: "stack" });
  const payloadEventNoticeWrap = el("div", { class: "stack" });

  // Single File panel
  const singleFileSummaryWrap = el("div", { class: "stack" });
  const singleDropzone = createDropzone({
    id: "create-single-file",
    label: "Choose a file to protect",
    hint: "Up to 32 MiB per compartment in GENV v2 (up to 64 MiB in GENV v1). Filenames remain encrypted inside innerHeader.",
    multiple: false,
    onFiles: (files) => {
      void handleSingleFilePicked(files);
    },
  });
  const singleFilePanel = el("div", { class: "stack" }, singleDropzone.element, singleFileSummaryWrap);

  // Multi-File Archive panel
  const archiveListWrap = el("div", { class: "stack" });
  const archiveDropzone = createDropzone({
    id: "create-archive-files",
    label: "Add files to multi-file archive (GEAR v1)",
    hint: `Select up to ${MAX_ARCHIVE_FILES} files (32 MiB GENV v2 / 64 MiB GENV v1). Filenames must be unique (case-insensitive) and remain encrypted.`,
    multiple: true,
    onFiles: (files) => {
      void handleArchiveFilesPicked(files);
    },
  });
  const archivePanel = el("div", { class: "stack", hidden: true }, archiveDropzone.element, archiveListWrap);

  // Encrypted Note panel (FIRST <textarea> in DOM for v1 E2E compatibility!)
  const noteTextarea = el(
    "textarea",
    secretInputAttrs({
      id: "create-note-text",
      class: "textarea",
      rows: "6",
      placeholder: "Write or paste a confidential note (UTF-8). Autocomplete and spellcheck are disabled.",
    }),
  );
  const noteMetaStatus = el(
    "div",
    {
      class: "small muted",
      role: "status",
      "aria-live": "polite",
    },
    "0 characters (0 B) — Soft limit: 1 MiB, hard limit: 4 MiB.",
  );
  const notePanel = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: "create-note-text" }, "Encrypted Note Content"),
    noteTextarea,
    noteMetaStatus,
  );

  const safeMetadataNotice = createNotice(
    "info",
    "Private Metadata Handling",
    "Original filenames and MIME types are stored exclusively inside the encrypted innerHeader and are never exposed in plaintext in the .genv outer header or image carrier.",
    { live: false },
  );

  const payloadCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Payload Input"),
      el(
        "div",
        { class: "row" },
        helpButton("help-encrypt-file", "How to encrypt any file (.genv)", onHelp),
        helpButton("help-formats", "Compatible file and carrier formats", onHelp),
      ),
    ),
    el("div", { id: payloadModeLabelId, class: "small muted" }, "Select what you want to protect:"),
    payloadModeGroup,
    singleFilePanel,
    archivePanel,
    notePanel,
    payloadEventNoticeWrap,
    payloadFeedbackWrap,
    safeMetadataNotice,
  );

  // =========================================================================
  // CARD 2: OUTPUT MODE & MULTI-CARRIER CUSTOMIZATION CARD
  // =========================================================================
  const outputModeLabelId = "create-output-mode-label";
  const radioOutputGenv = el("input", {
    id: "create-mode-standard",
    type: "radio",
    name: "create-output-mode",
    value: "genv",
    checked: true,
  });
  const radioOutputPng = el("input", {
    id: "create-mode-stego",
    type: "radio",
    name: "create-output-mode",
    value: "png",
  });

  const outputModeGroup = el(
    "div",
    {
      class: "stack",
      role: "radiogroup",
      "aria-labelledby": outputModeLabelId,
    },
    el(
      "label",
      { class: "radio-row", for: "create-mode-standard" },
      radioOutputGenv,
      el(
        "span",
        undefined,
        el("strong", undefined, "Standard Encrypted Envelope (.genv)"),
        " — Portable encrypted file; supports large files and archives.",
      ),
    ),
    el(
      "label",
      { class: "radio-row", for: "create-mode-stego" },
      radioOutputPng,
      el(
        "span",
        undefined,
        el("strong", undefined, "Concealed Inside Image Carrier (PNG / JPEG / BMP)"),
        " — Encrypts first, then embeds ciphertext into PNG (GES1), JPEG (GEJ1 DCT), or BMP (GES1) with metadata scrubbing & export profiles.",
      ),
    ),
  );

  // Carrier dropzone (preserves #create-png-carrier ID for v1 E2E!)
  const carrierDropzone = createDropzone({
    id: "create-png-carrier",
    label: "Select carrier image (PNG, JPEG, or BMP)",
    hint: `PNG (≤${formatBytes(APP_PNG_LIMITS.maxFileBytes)}), JPEG (≤${formatBytes(APP_JPEG_LIMITS.maxFileBytes)}), or BMP (≤${formatBytes(APP_BMP_LIMITS.maxFileBytes)}), up to ${APP_PNG_LIMITS.maxWidth}×${APP_PNG_LIMITS.maxHeight} (16 Mpx). Drag-drop, browse, or paste (Ctrl+V / Cmd+V).`,
    accept: "image/png,image/jpeg,image/bmp,.png,.jpg,.jpeg,.bmp",
    multiple: false,
    onFiles: (files) => {
      void handleCarrierPicked(files);
    },
  });

  const pasteCarrierBtn = el(
    "button",
    { type: "button", id: "create-paste-carrier-btn", class: "btn" },
    "Paste Carrier Image",
  );
  const pasteCarrierStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const carrierInspectProgress = createProgressController();
  const carrierStatusWrap = el("div", { class: "stack" });

  // Live capacity meter
  const capacityMeter = el("meter", {
    class: "ge-meter",
    min: "0",
    max: "100",
    low: "75",
    high: "90",
    optimum: "25",
    value: "0",
    "aria-label": "Estimated carrier capacity utilization",
  });
  const capacityBadgeWrap = el("div", { class: "row" });
  const capacityDetailText = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });
  const capacityWarningWrap = el("div", { class: "stack" });

  const capacityBox = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("strong", undefined, "Carrier Capacity Estimate"),
      el(
        "div",
        { class: "row" },
        capacityBadgeWrap,
        helpButton("help-size-capacity", "File-size and carrier capacity limits", onHelp),
      ),
    ),
    capacityMeter,
    capacityDetailText,
    capacityWarningWrap,
  );

  // --- Output Format & 35 Export Compatibility Profiles ---
  const carrierFormatSelect = el(
    "select",
    { id: "create-carrier-format", class: "select" },
    el("option", { value: "png", selected: true }, "PNG (Lossless, GES1)"),
    el("option", { value: "jpeg" }, "JPEG (DCT AC, GEJ1)"),
    el("option", { value: "bmp" }, "BMP (Lossless, GES1)"),
  );

  const exportProfileSelect = el(
    "select",
    { id: "create-export-profile", class: "select" },
    el("option", { value: "", selected: true }, "None (Source defaults)"),
    ...PROFILE_GROUP_ORDER.map((group) =>
      el(
        "optgroup",
        { label: group.label },
        ...getProfilesByCategory(group.category).map((prof) =>
          el("option", { value: prof.id }, getProfileOptionLabel(prof)),
        ),
      ),
    ),
  );

  const resolutionPresetSelect = el(
    "select",
    { id: "create-resolution-preset", class: "select" },
    el("option", { value: "", selected: true }, "Keep current dimensions"),
  );

  const outputFilenameInput = el("input", {
    id: "create-output-filename",
    type: "text",
    class: "input mono",
    placeholder: "carrier.png (or profile pattern)",
    autocomplete: "off",
    spellcheck: "false",
  });

  const outputFilenamePreview = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const profileInfoWrap = el("div", { class: "stack" });

  // --- Resize, Crop & Encoding Controls ---
  const resizeWidthInput = el("input", {
    id: "create-resize-width",
    type: "number",
    class: "input",
    min: "1",
    max: String(IMAGE_OPS_MAX_DIMENSION),
    step: "1",
    placeholder: "Auto / source width",
    autocomplete: "off",
  });
  const resizeHeightInput = el("input", {
    id: "create-resize-height",
    type: "number",
    class: "input",
    min: "1",
    max: String(IMAGE_OPS_MAX_DIMENSION),
    step: "1",
    placeholder: "Auto / source height",
    autocomplete: "off",
  });
  const preserveAspectCheckbox = el("input", {
    id: "create-preserve-aspect",
    type: "checkbox",
    checked: true,
  });

  const cropEnabledCheckbox = el("input", {
    id: "create-crop-enabled",
    type: "checkbox",
  });
  const cropXInput = el("input", {
    id: "create-crop-x",
    type: "number",
    class: "input",
    min: "0",
    step: "1",
    value: "0",
    autocomplete: "off",
  });
  const cropYInput = el("input", {
    id: "create-crop-y",
    type: "number",
    class: "input",
    min: "0",
    step: "1",
    value: "0",
    autocomplete: "off",
  });
  const cropWInput = el("input", {
    id: "create-crop-width",
    type: "number",
    class: "input",
    min: "1",
    max: String(IMAGE_OPS_MAX_DIMENSION),
    step: "1",
    placeholder: "Crop width",
    autocomplete: "off",
  });
  const cropHInput = el("input", {
    id: "create-crop-height",
    type: "number",
    class: "input",
    min: "1",
    max: String(IMAGE_OPS_MAX_DIMENSION),
    step: "1",
    placeholder: "Crop height",
    autocomplete: "off",
  });

  const cropFieldsWrap = el(
    "div",
    { class: "grid-2", hidden: true },
    el("div", { class: "field" }, el("label", { for: "create-crop-x" }, "Crop X (px)"), cropXInput),
    el("div", { class: "field" }, el("label", { for: "create-crop-y" }, "Crop Y (px)"), cropYInput),
    el("div", { class: "field" }, el("label", { for: "create-crop-width" }, "Crop Width (px)"), cropWInput),
    el("div", { class: "field" }, el("label", { for: "create-crop-height" }, "Crop Height (px)"), cropHInput),
  );

  const transformStatusWrap = el("div", { class: "stack", role: "status", "aria-live": "polite" });

  // Format-specific encoding controls
  const pngCompressionSelect = el(
    "select",
    { id: "create-png-compression", class: "select" },
    el("option", { value: "0" }, "Level 0 (No compress)"),
    el("option", { value: "3" }, "Level 3 (Fast)"),
    el("option", { value: "6", selected: true }, "Level 6 (Default)"),
    el("option", { value: "9" }, "Level 9 (Maximum)"),
  );
  const pngEncodingWrap = el(
    "div",
    { class: "field" },
    el("label", { for: "create-png-compression" }, "PNG Compression Level"),
    pngCompressionSelect,
  );

  const jpegQualityInput = el("input", {
    id: "create-jpeg-quality",
    type: "number",
    class: "input",
    min: "50",
    max: "100",
    step: "1",
    value: "92",
    autocomplete: "off",
  });
  const jpegSubsamplingSelect = el(
    "select",
    { id: "create-jpeg-subsampling", class: "select" },
    el("option", { value: "4:2:0", selected: true }, "4:2:0 (Standard)"),
    el("option", { value: "4:4:4" }, "4:4:4 (High detail)"),
  );
  const jpegEncodingWrap = el(
    "div",
    { class: "grid-2", hidden: true },
    el("div", { class: "field" }, el("label", { for: "create-jpeg-quality" }, "JPEG Quality (50–100)"), jpegQualityInput),
    el("div", { class: "field" }, el("label", { for: "create-jpeg-subsampling" }, "Chroma Subsampling"), jpegSubsamplingSelect),
  );

  const imageCustomizationBox = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("strong", undefined, "Image Customization & Export Profiles"),
      createBadge("info", `${METADATA_PROFILES.length} Profiles`),
    ),
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "create-carrier-format" }, "Output Image Format"), carrierFormatSelect),
      el("div", { class: "field" }, el("label", { for: "create-export-profile" }, "Export Compatibility Profile"), exportProfileSelect),
    ),
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "create-resolution-preset" }, "Resolution Preset"), resolutionPresetSelect),
      el("div", { class: "field" }, el("label", { for: "create-output-filename" }, "Sanitized Output Filename"), outputFilenameInput, outputFilenamePreview),
    ),
    profileInfoWrap,
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "create-resize-width" }, "Target Width (px, optional)"), resizeWidthInput),
      el("div", { class: "field" }, el("label", { for: "create-resize-height" }, "Target Height (px, optional)"), resizeHeightInput),
    ),
    el(
      "div",
      { class: "row" },
      el("label", { class: "checkbox-row", for: "create-preserve-aspect" }, preserveAspectCheckbox, "Preserve aspect ratio"),
      el("label", { class: "checkbox-row", for: "create-crop-enabled" }, cropEnabledCheckbox, "Crop before embed"),
    ),
    cropFieldsWrap,
    transformStatusWrap,
    pngEncodingWrap,
    jpegEncodingWrap,
  );

  // --- Metadata Mode, Custom User Fields & Live Metadata Inspector ---
  const metadataModeSelect = el(
    "select",
    { id: "create-metadata-mode", class: "select" },
    el("option", { value: "strip-all", selected: true }, "Strip all (Safe Default)"),
    el("option", { value: "preserve-safe" }, "Preserve safe (No GPS/IDs)"),
    el("option", { value: "preserve-genuine-raw" }, "Preserve genuine (Warning)"),
    el("option", { value: "profile-and-user" }, "Profile + User-Supplied"),
  );

  const metadataDpiInput = el("input", {
    id: "create-metadata-dpi",
    type: "number",
    class: "input",
    min: "1",
    max: "65535",
    step: "1",
    placeholder: "Profile default / omit",
    autocomplete: "off",
  });
  const metadataSrgbCheckbox = el("input", {
    id: "create-metadata-srgb",
    type: "checkbox",
    checked: true,
  });
  const metadataIdentityCheckbox = el("input", {
    id: "create-metadata-identity",
    type: "checkbox",
    checked: true,
  });

  const metaKeyInput = el("input", {
    id: "create-meta-key",
    type: "text",
    class: "input mono",
    placeholder: "e.g. Description, parameters, prompt",
    autocomplete: "off",
    spellcheck: "false",
  });
  const metaValueInput = el("input", {
    id: "create-meta-value",
    type: "text",
    class: "input",
    placeholder: "User-supplied text (<= 1,024 B)",
    autocomplete: "off",
    spellcheck: "false",
  });
  const metaAddBtn = el("button", { type: "button", id: "create-meta-add-btn", class: "btn" }, "Add Metadata Field");
  const metaSuggestionsWrap = el("div", { class: "row" });
  const metaValidationWrap = el("div", { class: "stack", role: "status", "aria-live": "polite" });
  const metaListWrap = el("div", { class: "stack" });

  const profileUserMetaWrap = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "create-metadata-dpi" }, "Resolution DPI (optional)"), metadataDpiInput),
      el(
        "div",
        { class: "stack" },
        el("label", { class: "checkbox-row", for: "create-metadata-srgb" }, metadataSrgbCheckbox, "Include sRGB color space tag"),
        el(
          "label",
          { class: "checkbox-row", for: "create-metadata-identity" },
          metadataIdentityCheckbox,
          "Include non-attesting Make/Software label",
        ),
      ),
    ),
    el("strong", { class: "small" }, `Custom User-Supplied Metadata Fields (max ${MAX_CUSTOM_METADATA_FIELDS})`),
    metaSuggestionsWrap,
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "create-meta-key" }, "Field Key"), metaKeyInput),
      el("div", { class: "field" }, el("label", { for: "create-meta-value" }, "Field Value"), metaValueInput),
    ),
    el("div", { class: "row" }, metaAddBtn),
    metaValidationWrap,
    metaListWrap,
  );

  const genuineRawConfirmWrap = el("div", { class: "stack", hidden: true });
  const metadataInspectorWrap = el("div", { class: "stack" });

  const metadataBox = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("strong", undefined, "Metadata Handling & Live Inspector"),
      helpButton("help-metadata", "Metadata scrubbing and compatibility profiles", onHelp),
    ),
    el("div", { class: "field" }, el("label", { for: "create-metadata-mode" }, "Metadata Handling Mode"), metadataModeSelect),
    genuineRawConfirmWrap,
    profileUserMetaWrap,
    metadataInspectorWrap,
  );

  // Advanced stego options (visible in Advanced Mode)
  const lsbDepthSelect = el(
    "select",
    { id: "create-lsb-depth", class: "select" },
    el("option", { value: "1", selected: true }, "1-bit LSB (Default)"),
    el("option", { value: "2" }, "2-bit LSB (2x capacity)"),
  );
  const lsbDepthField = el(
    "div",
    { class: "field" },
    el("label", { for: "create-lsb-depth" }, "LSB Embedding Depth (PNG/BMP)"),
    lsbDepthSelect,
  );
  const placementModeSelect = el(
    "select",
    { id: "create-placement-mode", class: "select" },
    el("option", { value: "standard", selected: true }, "Standard Sequential"),
    el("option", { value: "keyed" }, "Keyed (ChaCha20 sparse)"),
  );
  const placementKeyInput = el(
    "input",
    secretInputAttrs({
      id: "create-placement-key",
      type: "password",
      class: "input",
      placeholder: "Enter steganographic placement key...",
    }),
  );
  const placementKeyToggleBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "create-placement-key",
    },
    "Show",
  );
  const placementKeyWrap = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: "create-placement-key" }, "Steganographic Placement Key"),
    placementKeyInput,
    el("div", { class: "row" }, placementKeyToggleBtn),
    el(
      "div",
      { class: "small muted" },
      "Required during extraction in addition to your encryption password or private key. Share separately out-of-band.",
    ),
  );

  const advancedStegoWrap = el(
    "div",
    { class: "card stack", hidden: !session.getState().advancedMode },
    el("strong", undefined, "Advanced Steganography Settings"),
    el(
      "div",
      { class: "grid-2" },
      lsbDepthField,
      el("div", { class: "field" }, el("label", { for: "create-placement-mode" }, "Placement Mode"), placementModeSelect),
    ),
    placementKeyWrap,
  );

  const recompressionNotice = createNotice(
    "warn",
    "Recompression & Messaging-App Warning",
    [
      el(
        "p",
        undefined,
        "Steganography hides ciphertext from casual inspection only — it does not guarantee undetectability against statistical or forensic steganalysis. Sharing the output image through social media, photo-compressing chat apps, resizing, format re-saving, or screenshots will permanently destroy the embedded envelope.",
      ),
      el(
        "div",
        { class: "row" },
        helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
        el("span", { class: "small" }, "Learn why image recompression destroys embedded data"),
      ),
    ],
    { live: false },
  );

  const pngModePanel = el(
    "div",
    { class: "stack", hidden: true },
    carrierDropzone.element,
    el("div", { class: "row" }, pasteCarrierBtn, pasteCarrierStatus),
    carrierInspectProgress.element,
    carrierStatusWrap,
    capacityBox,
    imageCustomizationBox,
    metadataBox,
    advancedStegoWrap,
    recompressionNotice,
  );

  const outputCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Output Mode & Carrier"),
      el(
        "div",
        { class: "row" },
        helpButton("help-steganography", "What steganography does and does not protect", onHelp),
        helpButton("help-hide-in-image", "How to hide an encrypted file inside an image", onHelp),
        helpButton("help-size-capacity", "File-size and carrier capacity limits", onHelp),
      ),
    ),
    el("div", { id: outputModeLabelId, class: "small muted" }, "Choose the output container format:"),
    outputModeGroup,
    pngModePanel,
  );

  // =========================================================================
  // CARD 3: PROTECTION, DENIABLE DECOY & EXPIRATION CARD
  // =========================================================================
  const protocolVersionSelect = el(
    "select",
    { id: "create-protocol-version", class: "select" },
    el("option", { value: "v2", selected: true }, "GENV v2 (Deniable/Ephemeral)"),
    el("option", { value: "v1" }, "GENV v1 (Legacy Portable)"),
  );
  const protocolLegacyNotice = createNotice(
    "info",
    "GENV v1 Legacy Portable Mode",
    "Single-compartment portable container (no decoy compartment or expiration policy). Offers maximum single-volume carrier capacity and up to 64 MiB payloads.",
    { live: false },
  );
  protocolLegacyNotice.hidden = true;

  const protModeLabelId = "create-prot-mode-label";
  const radioProtPassword = el("input", {
    id: "create-prot-password",
    type: "radio",
    name: "create-prot-mode",
    value: "password",
    checked: true,
  });
  const radioProtRecipients = el("input", {
    id: "create-prot-recipients",
    type: "radio",
    name: "create-prot-mode",
    value: "recipients",
  });
  const radioProtCombined = el("input", {
    id: "create-prot-combined",
    type: "radio",
    name: "create-prot-mode",
    value: "combined",
  });
  const radioProtCombinedLabel = el(
    "label",
    { class: "radio-row", for: "create-prot-combined", hidden: !session.getState().advancedMode },
    radioProtCombined,
    "Password + Recipient Key(s) (Combined)",
  );

  const protModeGroup = el(
    "div",
    {
      class: "row",
      role: "radiogroup",
      "aria-labelledby": protModeLabelId,
    },
    el("label", { class: "radio-row", for: "create-prot-password" }, radioProtPassword, "Password (Argon2id)"),
    el("label", { class: "radio-row", for: "create-prot-recipients" }, radioProtRecipients, "Recipient Public Key(s) (HPKE X25519)"),
    radioProtCombinedLabel,
  );

  // Primary Password section (preserves #create-pw & #create-pw-confirm for v1 E2E!)
  const pwField = createPasswordField({
    id: "create-pw",
    label: "Encryption Password",
    placeholder: "At least 8 characters, or click Generate Strong Passphrase...",
    showStrength: true,
    showGenerator: true,
    helpAnchor: "help-passwords",
    onHelp,
    onChange: () => {
      syncValidationState();
    },
  });

  const pwConfirmField = createPasswordField({
    id: "create-pw-confirm",
    label: "Confirm Encryption Password",
    placeholder: "Re-enter encryption password to confirm...",
    showStrength: false,
    showGenerator: false,
    onChange: () => {
      syncValidationState();
    },
  });

  const pwValidationWrap = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });

  const argon2PresetSelect = el(
    "select",
    { id: "create-argon2-preset", class: "select" },
    el(
      "option",
      { value: "mobile-tor" },
      `Mobile / Tor (${Math.round(ARGON2_PRESETS["mobile-tor"].memoryKiB / 1024)} MiB, t=${ARGON2_PRESETS["mobile-tor"].iterations})`,
    ),
    el(
      "option",
      { value: "standard", selected: true },
      `Standard (${Math.round(ARGON2_PRESETS.standard.memoryKiB / 1024)} MiB, t=${ARGON2_PRESETS.standard.iterations})`,
    ),
    el(
      "option",
      { value: "high" },
      `High (${Math.round(ARGON2_PRESETS.high.memoryKiB / 1024)} MiB, t=${ARGON2_PRESETS.high.iterations})`,
    ),
  );

  const argon2PresetWrap = el(
    "div",
    { class: "field" },
    el(
      "div",
      { class: "row" },
      el("label", { for: "create-argon2-preset" }, "Argon2id KDF Preset"),
      helpButton("help-passwords", "Password security and Argon2id presets", onHelp),
    ),
    argon2PresetSelect,
  );

  const passwordSection = el(
    "div",
    { class: "stack" },
    pwField.element,
    pwConfirmField.element,
    pwValidationWrap,
    argon2PresetWrap,
  );

  // Recipient Key(s) section
  const recipientInput = el(
    "textarea",
    secretInputAttrs({
      id: "create-recipient-input",
      class: "textarea mono",
      rows: "2",
      placeholder: "Paste one or more gepub1... recipient public keys (separated by spaces or newlines)...",
    }),
  );
  const addRecipientBtn = el("button", { type: "button", class: "btn" }, "Add Recipient Key(s)");
  const recipientInputStatus = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });
  const recipientListWrap = el("div", { class: "stack" });

  // Collapsible Local Keypair Utility (accessible from both Password and Recipient modes)
  const generateKeypairBtn = el("button", { type: "button", class: "btn" }, "Generate New X25519 Keypair");
  const keypairOutputWrap = el("div", { class: "stack", hidden: true });
  const keypairCopyStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const gekeyPwField = createPasswordField({
    id: "create-gekey-pw",
    label: "Encrypted Backup Password (.gekey)",
    placeholder: "Enter password to protect .gekey backup (min 8 characters)...",
    showStrength: true,
    showGenerator: true,
    helpAnchor: "help-recovery",
    onHelp,
    onChange: () => {
      syncBackupButtonState();
    },
  });
  const gekeyPwConfirmField = createPasswordField({
    id: "create-gekey-pw-confirm",
    label: "Confirm Backup Password",
    placeholder: "Re-enter backup password...",
    showStrength: false,
    showGenerator: false,
    onChange: () => {
      syncBackupButtonState();
    },
  });
  const exportGekeyBtn = el(
    "button",
    { type: "button", class: "btn", disabled: true },
    "Export Encrypted Key Backup (.gekey)",
  );
  const backupProgress = createProgressController();
  const backupStatusWrap = el("div", { class: "stack" });

  const keypairDetails = el(
    "details",
    { class: "card stack" },
    el("summary", undefined, "Local Keypair Utility — Generate X25519 Keypair & Encrypted Backup (.gekey)"),
    el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        el(
          "span",
          { class: "small muted" },
          "Generated keys stay in volatile tab memory only and are wiped on Clear Session or tab close.",
        ),
        helpButton("help-recovery", "Recovery limitations for lost keys", onHelp),
      ),
      el("div", { class: "row" }, generateKeypairBtn),
      keypairOutputWrap,
      keypairCopyStatus,
    ),
  );

  const recipientSection = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "create-recipient-input" }, "Recipient Public Key(s) (gepub1...)"),
        helpButton("help-recipient-keys", "Recipient public keys (gepub1 / gesec1)", onHelp),
      ),
      recipientInput,
      el("div", { class: "row" }, addRecipientBtn),
      recipientInputStatus,
    ),
    recipientListWrap,
  );

  // --- GENV v2 Optional Deniable Decoy Compartment ---
  const decoyEnabledCheckbox = el("input", {
    id: "create-decoy-enabled",
    type: "checkbox",
  });

  const decoyHonestNotice = createNotice(
    "info",
    "Deniable Dual-Compartment Design & Honest Limits",
    "GENV v2 produces identical fixed-size 2-compartment envelopes in single-message and decoy modes. It is NOT VeraCrypt-equivalent against two snapshots, original-cover comparison, or endpoint forensics.",
    { live: false },
  );

  const radioDecoyNote = el("input", {
    id: "create-decoy-mode-note",
    type: "radio",
    name: "create-decoy-payload-mode",
    value: "decoy-note",
    checked: true,
  });
  const radioDecoyFile = el("input", {
    id: "create-decoy-mode-file",
    type: "radio",
    name: "create-decoy-payload-mode",
    value: "decoy-file",
  });

  const decoyNoteTextarea = el(
    "textarea",
    secretInputAttrs({
      id: "create-decoy-note-input",
      class: "textarea",
      rows: "4",
      placeholder: "Write an independent decoy message revealed only when unlocked with the decoy password...",
    }),
  );
  const decoyNotePanel = el(
    "div",
    { class: "field" },
    el("label", { for: "create-decoy-note-input" }, "Decoy Note Content"),
    decoyNoteTextarea,
  );

  const decoyFileSummaryWrap = el("div", { class: "stack" });
  const decoyEventNoticeWrap = el("div", { class: "stack" });
  const decoyDropzone = createDropzone({
    id: "create-decoy-file-input",
    label: "Choose a decoy file (up to 32 MiB)",
    hint: "Stored in the second independent compartment of the GENV v2 envelope.",
    multiple: false,
    onFiles: (files) => {
      void handleDecoyFilePicked(files);
    },
  });
  const decoyFilePanel = el("div", { class: "stack", hidden: true }, decoyDropzone.element, decoyFileSummaryWrap);

  const decoyPwField = createPasswordField({
    id: "create-decoy-password",
    label: "Independent Decoy Password",
    placeholder: "At least 8 characters, MUST differ from primary password...",
    showStrength: true,
    showGenerator: true,
    helpAnchor: "help-passwords",
    onHelp,
    onChange: () => {
      syncValidationState();
    },
  });
  const decoyPwConfirmField = createPasswordField({
    id: "create-decoy-password-confirm",
    label: "Confirm Decoy Password",
    placeholder: "Re-enter decoy password to confirm...",
    showStrength: false,
    showGenerator: false,
    onChange: () => {
      syncValidationState();
    },
  });

  const decoyValidationWrap = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });

  const decoyPolicyControl = createExpirationPolicyControl({
    prefix: "create-decoy",
    title: "",
    compact: true,
    onChange: () => {
      clearVerifiedOutput();
      syncValidationState();
    },
  });

  const decoyPolicyDetails = el(
    "details",
    { class: "card stack" },
    el("summary", undefined, "Optional Decoy Compartment Expiration Policy (Independent)"),
    decoyPolicyControl.element,
  );

  const decoyBodyWrap = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "row", role: "radiogroup", "aria-label": "Decoy payload type" },
      el("label", { class: "radio-row", for: "create-decoy-mode-note" }, radioDecoyNote, "Decoy Note"),
      el("label", { class: "radio-row", for: "create-decoy-mode-file" }, radioDecoyFile, "Decoy File"),
    ),
    decoyNotePanel,
    decoyFilePanel,
    decoyEventNoticeWrap,
    decoyPwField.element,
    decoyPwConfirmField.element,
    decoyValidationWrap,
    decoyPolicyDetails,
  );

  const minBucketSelect = el(
    "select",
    { id: "create-min-bucket", class: "select" },
    el("option", { value: "0", selected: true }, "Auto"),
    el("option", { value: "4096" }, "4 KiB (4096)"),
    el("option", { value: "16384" }, "16 KiB (16384)"),
    el("option", { value: "65536" }, "64 KiB (65536)"),
    el("option", { value: "262144" }, "256 KiB (262144)"),
    el("option", { value: "1048576" }, "1 MiB (1048576)"),
  );

  const minBucketFieldWrap = el(
    "div",
    { class: "field" },
    el("label", { for: "create-min-bucket" }, "Minimum Compartment Bucket Size"),
    minBucketSelect,
    el(
      "div",
      { class: "small muted" },
      "Optional floor applied to both compartments in single-message (World 0) and decoy (World 1) GENV v2 envelopes so wire bucket sizes match.",
    ),
  );

  const deniabilityWarningsWrap = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });

  const decoySection = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("strong", undefined, "Optional Deniable Decoy Compartment (GENV v2)"),
      createBadge("info", "2-Compartment Fixed Size"),
    ),
    decoyHonestNotice,
    minBucketFieldWrap,
    el(
      "label",
      { class: "checkbox-row", for: "create-decoy-enabled" },
      decoyEnabledCheckbox,
      "Include an independent decoy message or file with a separate password",
    ),
    decoyBodyWrap,
    deniabilityWarningsWrap,
  );

  // --- GENV v2 Offline Expiration & Key-Binding Controls ---
  const primaryPolicyControl = createExpirationPolicyControl({
    prefix: "create",
    title: "Offline Expiration & Local Key-Binding (GENV v2)",
    onChange: () => {
      clearVerifiedOutput();
      syncValidationState();
    },
  });

  const decoyDeviceBoundCaveatWrap = el("div", { class: "stack" });
  const aeadCompatNoticeWrap = el("div", { class: "stack" });

  // Advanced Encryption Options (AEAD suite + Size-bucket padding)
  const aeadSelect = el(
    "select",
    { id: "create-aead", class: "select" },
    el("option", { value: "aes-256-gcm", selected: true }, "AES-256-GCM (v2 Default)"),
    el("option", { value: "xchacha20-poly1305" }, "XChaCha20-Poly1305 (ARX)"),
  );
  const paddingCheckbox = el("input", {
    id: "create-padding",
    type: "checkbox",
    checked: true,
  });
  const paddingStatusText = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const advancedEncryptionDetails = el(
    "details",
    { class: "card stack", open: session.getState().advancedMode },
    el("summary", undefined, "Advanced Encryption Options (AEAD Cipher & Size-Bucket Padding)"),
    el(
      "div",
      { class: "stack" },
      el("div", { class: "field" }, el("label", { for: "create-aead" }, "Payload AEAD Cipher Suite"), aeadSelect),
      el(
        "div",
        { class: "stack" },
        el(
          "div",
          { class: "row" },
          el(
            "label",
            { class: "checkbox-row", for: "create-padding" },
            paddingCheckbox,
            "Enable CSPRNG size-bucket padding (always active in GENV v2)",
          ),
          helpButton("help-metadata", "Sharing files without exposing unnecessary metadata", onHelp),
        ),
        paddingStatusText,
      ),
    ),
  );

  const protectionCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "3. Protection, Deniability & Expiration"),
      el(
        "div",
        { class: "row" },
        helpButton("help-encryption", "What encryption protects", onHelp),
        helpButton("help-passwords", "Password security and Argon2id presets", onHelp),
        helpButton("help-recipient-keys", "Recipient public keys (gepub1 / gesec1)", onHelp),
        helpButton("help-fingerprints", "Key fingerprints and out-of-band verification", onHelp),
      ),
    ),
    el("div", { class: "field" }, el("label", { for: "create-protocol-version" }, "Envelope Protocol Version"), protocolVersionSelect),
    protocolLegacyNotice,
    el("div", { id: protModeLabelId, class: "small muted" }, "Choose how this envelope can be unlocked:"),
    protModeGroup,
    passwordSection,
    recipientSection,
    keypairDetails,
    decoySection,
    primaryPolicyControl.element,
    decoyDeviceBoundCaveatWrap,
    aeadCompatNoticeWrap,
    advancedEncryptionDetails,
  );

  // =========================================================================
  // CARD 4: PROCESSING & VERIFIED RESULT CARD
  // =========================================================================
  const readinessStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });
  const submitBtn = el(
    "button",
    { type: "button", id: "create-submit-btn", class: "btn btn-primary", disabled: true },
    "Encrypt & Create Envelope",
  );
  const progress = createProgressController();
  const actionErrorWrap = el("div", { class: "stack" });
  const resultWrap = el("div", { class: "stack", hidden: true });

  const actionCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "4. Encrypt, Verify & Export"),
      el(
        "div",
        { class: "row" },
        helpButton("help-recovery", "Recovery limitations", onHelp),
        helpButton("help-session-clear", "Session clearing and local privacy", onHelp),
      ),
    ),
    readinessStatus,
    el("div", { class: "row" }, submitBtn),
    progress.element,
    actionErrorWrap,
    resultWrap,
  );

  // =========================================================================
  // RENDERING & SYNC FUNCTIONS
  // =========================================================================

  const maxAllowedRecipients = (): number => {
    if (protocolVersion === "v2") return GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT;
    return protectionMode === "combined" ? MAX_RECIPIENT_SLOTS - 1 : MAX_RECIPIENT_SLOTS;
  };

  const renderSingleFileSummary = (): void => {
    clearChildren(singleFileSummaryWrap);
    if (!singleFile) return;

    const removeBtn = el("button", { type: "button", class: "btn btn-danger" }, "Remove File");
    removeBtn.addEventListener("click", () => {
      wipeSingleFile();
      singleDropzone.reset();
      clearVerifiedOutput();
      renderSingleFileSummary();
      syncAll();
    });

    singleFileSummaryWrap.appendChild(
      el(
        "div",
        { class: "notice notice-ok row" },
        el(
          "span",
          undefined,
          "Selected: ",
          el("strong", { class: "mono" }, singleFile.filename),
          ` (${formatBytes(singleFile.bytes.byteLength)}, ${singleFile.mimeType})`,
        ),
        removeBtn,
      ),
    );
  };

  const renderDecoyFileSummary = (): void => {
    clearChildren(decoyFileSummaryWrap);
    if (!decoyFile) return;

    const removeBtn = el("button", { type: "button", class: "btn btn-danger" }, "Remove Decoy File");
    removeBtn.addEventListener("click", () => {
      wipeDecoyFile();
      decoyDropzone.reset();
      clearChildren(decoyEventNoticeWrap);
      clearVerifiedOutput();
      renderDecoyFileSummary();
      syncAll();
    });

    decoyFileSummaryWrap.appendChild(
      el(
        "div",
        { class: "notice notice-ok row" },
        el(
          "span",
          undefined,
          "Decoy file: ",
          el("strong", { class: "mono" }, decoyFile.filename),
          ` (${formatBytes(decoyFile.bytes.byteLength)}, ${decoyFile.mimeType})`,
        ),
        removeBtn,
      ),
    );
  };

  const renderArchiveList = (): void => {
    clearChildren(archiveListWrap);
    if (archiveFiles.length === 0) return;

    let totalBytes = 0;
    for (const f of archiveFiles) totalBytes += f.bytes.byteLength;

    const clearAllBtn = el("button", { type: "button", class: "btn btn-danger" }, "Clear Archive Files");
    clearAllBtn.addEventListener("click", () => {
      wipeArchiveFiles();
      archiveDropzone.reset();
      clearVerifiedOutput();
      renderArchiveList();
      syncAll();
      archiveDropzone.element.querySelector<HTMLElement>('[role="button"]')?.focus();
    });

    const summaryRow = el(
      "div",
      { class: "row" },
      createBadge("info", `${archiveFiles.length} / ${MAX_ARCHIVE_FILES} files`),
      el("span", { class: "small" }, `Raw total: ${formatBytes(totalBytes)}`),
      clearAllBtn,
    );

    const tbody = el("tbody");
    archiveFiles.forEach((entry, idx) => {
      const rmBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-danger",
          "aria-label": `Remove ${entry.filename} from archive`,
        },
        "Remove",
      );
      rmBtn.addEventListener("click", () => {
        const removed = archiveFiles.splice(idx, 1);
        for (const r of removed) session.releaseSecretBuffer(r.bytes);
        archiveDropzone.setSelectedFiles(
          archiveFiles.map((f) => ({ name: f.filename, size: f.bytes.byteLength })),
        );
        clearVerifiedOutput();
        renderArchiveList();
        maybeAutoAdjustPadding("payload-changed");
        syncAll();
        const remainingBtns = archiveListWrap.querySelectorAll<HTMLButtonElement>("tbody button");
        const nextFocus =
          remainingBtns[Math.min(idx, remainingBtns.length - 1)] ??
          archiveDropzone.element.querySelector<HTMLElement>('[role="button"]');
        nextFocus?.focus();
      });

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", { scope: "row" }, el("span", { class: "mono" }, entry.filename)),
          el(
            "td",
            undefined,
            el(
              "div",
              { class: "row" },
              el("span", { class: "small muted" }, `${formatBytes(entry.bytes.byteLength)} (${entry.mimeType})`),
              rmBtn,
            ),
          ),
        ),
      );
    });

    archiveListWrap.appendChild(summaryRow);
    archiveListWrap.appendChild(el("table", { class: "kv-table" }, tbody));
  };

  const populateResolutionPresetsForProfile = (profile: CompatibilityProfile | undefined): void => {
    clearChildren(resolutionPresetSelect);
    resolutionPresetSelect.appendChild(
      el("option", { value: "", selected: true }, "Keep current dimensions"),
    );
    if (!profile) return;
    for (const preset of profile.resolutionPresets) {
      resolutionPresetSelect.appendChild(
        el("option", { value: `${preset.width}x${preset.height}` }, shortOptionLabel(preset.label, 30)),
      );
    }
  };

  const renderProfileInfo = (): void => {
    clearChildren(profileInfoWrap);
    clearChildren(metaSuggestionsWrap);

    const plannedName = resolvePlannedCarrierFilename();
    outputFilenamePreview.textContent = `Sanitized export filename: ${plannedName}`;

    if (selectedProfileId === "") return;
    const profile = getCompatibilityProfile(selectedProfileId);

    if (profile.uiWarning) {
      profileInfoWrap.appendChild(
        createNotice("warn", "Platform Recompression Warning", profile.uiWarning, { live: false }),
      );
    }

    profileInfoWrap.appendChild(
      createNotice(
        "info",
        `${profile.label} Profile`,
        [
          el("p", undefined, `${profile.metadataPreset.notes}. Reference: ${profile.publicReference}.`),
          el("p", { class: "small muted" }, profile.nonFabricationDisclosure),
        ],
        { live: false },
      ),
    );

    const suggested = profile.metadataPreset.suggestedTextKeys ?? [];
    if (suggested.length > 0) {
      metaSuggestionsWrap.appendChild(el("span", { class: "small muted" }, "Suggested keys:"));
      for (const keyName of suggested) {
        const chipBtn = el("button", { type: "button", class: "btn" }, `+ ${keyName}`);
        chipBtn.addEventListener("click", () => {
          metaKeyInput.value = keyName;
          metaValueInput.focus();
        });
        metaSuggestionsWrap.appendChild(chipBtn);
      }
    }
  };

  const renderUserMetadataList = (): void => {
    clearChildren(metaListWrap);
    if (userMetadataFields.length === 0) {
      metaListWrap.appendChild(el("div", { class: "small muted" }, "No custom user metadata fields added."));
      return;
    }

    const tbody = el("tbody");
    userMetadataFields.forEach((entry, idx) => {
      const rmBtn = el(
        "button",
        { type: "button", class: "btn btn-danger", "aria-label": `Remove metadata field ${entry.key}` },
        "Remove",
      );
      rmBtn.addEventListener("click", () => {
        userMetadataFields.splice(idx, 1);
        clearVerifiedOutput();
        renderUserMetadataList();
        refreshMetadataInspector();
        syncValidationState();
        const remainingBtns = metaListWrap.querySelectorAll<HTMLButtonElement>("tbody button");
        const nextFocus =
          remainingBtns[Math.min(idx, remainingBtns.length - 1)] ?? metaKeyInput;
        nextFocus.focus();
      });
      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", { scope: "row" }, el("span", { class: "mono" }, entry.key)),
          el(
            "td",
            undefined,
            el("div", { class: "row" }, el("span", { class: "mono small" }, entry.value), rmBtn),
          ),
        ),
      );
    });
    metaListWrap.appendChild(el("table", { class: "kv-table" }, tbody));
  };

  const renderGenuineRawSensitiveToggles = (): void => {
    clearChildren(genuineRawConfirmWrap);
    if (metadataMode !== "preserve-genuine-raw") {
      genuineRawConfirmWrap.hidden = true;
      return;
    }
    genuineRawConfirmWrap.hidden = false;

    genuineRawConfirmWrap.appendChild(
      createNotice(
        "warn",
        "Privacy Warning — Preserve Genuine Metadata",
        "Preserving genuine source metadata can expose camera models, software, and workflow details. GPS coordinates, serial numbers, MakerNotes, and thumbnails remain stripped unless an emittable text field (Author/Artist/Copyright) is individually confirmed below.",
        { live: false },
      ),
    );

    if (!carrierInspection) return;
    const emittableSensitive = carrierInspection.metadataSummary.filter(
      (f) => f.sensitive && CONFIRMED_SENSITIVE_EMITTABLE_KEYS.has(f.key),
    );
    if (emittableSensitive.length === 0) return;

    const listWrap = el("div", { class: "stack" }, el("strong", { class: "small" }, "Confirm Individual Sensitive Text Fields:"));
    for (const field of emittableSensitive) {
      const cb = el("input", {
        type: "checkbox",
        checked: confirmedSensitiveKeys.has(field.key),
      });
      cb.addEventListener("change", () => {
        if (cb.checked) confirmedSensitiveKeys.add(field.key);
        else confirmedSensitiveKeys.delete(field.key);
        clearVerifiedOutput();
        refreshMetadataInspector();
        syncValidationState();
      });
      listWrap.appendChild(
        el("label", { class: "checkbox-row" }, cb, el("span", { class: "mono small" }, `${field.key}: ${field.value}`)),
      );
    }
    genuineRawConfirmWrap.appendChild(listWrap);
  };

  const renderLiveMetadataInspector = (): { readonly planError: GhostEnvelopeError | null } => {
    clearChildren(metadataInspectorWrap);

    const planOptRes = buildMetadataExportPlan();
    if (!planOptRes.ok) {
      metadataInspectorWrap.appendChild(createErrorNotice(planOptRes.error, onHelp));
      return { planError: planOptRes.error };
    }

    const txRes = resolvePreEmbedTransform();
    const outW = txRes.ok ? txRes.value.outWidth : (carrierInspection?.width ?? 1024);
    const outH = txRes.ok ? txRes.value.outHeight : (carrierInspection?.height ?? 1024);
    const sourceFields: readonly MetadataField[] = carrierInspection?.metadataSummary ?? [];

    const planned = planMetadataExport(sourceFields, {
      ...planOptRes.value,
      targetFormat: carrierOutputFormat,
      outputWidth: outW,
      outputHeight: outH,
    });
    if (!planned.ok) {
      metadataInspectorWrap.appendChild(createErrorNotice(planned.error, onHelp));
      return { planError: planned.error };
    }

    metadataInspectorWrap.appendChild(
      renderMetadataInspector(planned.value.diff, planned.value.warnings, {
        title: "Pre-Embed Metadata Inspector",
        subtitle: carrierInspection
          ? `Live preview for ${carrierOutputFormat.toUpperCase()} export (${outW} × ${outH} px).`
          : `Live preview for ${carrierOutputFormat.toUpperCase()} export (select a carrier to inspect source fields).`,
        disclosureNotice: planned.value.disclosureNotice,
      }),
    );
    return { planError: null };
  };

  const refreshMetadataInspector = (): void => {
    if (outputMode !== "png") {
      lastMetadataPlanError = null;
      return;
    }
    lastMetadataPlanError = renderLiveMetadataInspector().planError;
  };

  const renderCarrierStatus = (): void => {
    clearChildren(carrierStatusWrap);

    if (carrierInspecting) {
      carrierStatusWrap.appendChild(
        createNotice(
          "info",
          "Inspecting Carrier Image",
          "Decoding and checking image structure, capacity, and source metadata locally in Web Worker...",
        ),
      );
      return;
    }

    if (carrierInspectError) {
      if (carrierInspectError.code === "CANCELLED") {
        carrierStatusWrap.appendChild(
          createNotice(
            "info",
            "Carrier Inspection Cancelled",
            "Carrier inspection was cancelled locally. Select another image or retry when ready.",
          ),
        );
      } else {
        carrierStatusWrap.appendChild(createErrorNotice(carrierInspectError, onHelp));
      }
      return;
    }

    if (!carrierInspection) return;

    const info = carrierInspection;
    const fmtUpper = info.format.toUpperCase();
    const sensitiveCount = info.metadataSummary.filter((f) => f.sensitive).length;
    const metaSummaryText =
      info.metadataSummary.length === 0
        ? "None detected"
        : `${info.metadataSummary.length} field${info.metadataSummary.length === 1 ? "" : "s"}${sensitiveCount > 0 ? ` (${sensitiveCount} sensitive)` : ""}`;

    const rows: HTMLTableRowElement[] = [
      buildKvRow(
        "Carrier Dimensions",
        `${info.width} × ${info.height} px (${info.colorSummary}, ${info.bitDepth}-bit)`,
      ),
      buildKvRow("Source Format & Size", `${fmtUpper} (${formatBytes(info.fileBytes)})`),
    ];

    if (info.exifOrientation !== undefined && info.exifOrientation !== 1) {
      rows.push(
        buildKvRow(
          "EXIF Orientation",
          `Orientation ${info.exifOrientation} (normalized to 1 before embed)`,
        ),
      );
    }

    if (info.format === "jpeg") {
      const directPathEligible = info.directPathEligible;
      rows.push(
        buildKvRow(
          "JPEG DCT AC Capacity (GEJ1)",
          `${formatBytes(info.capacityBytes.primary)} (${info.capacityBytes.primary.toLocaleString()} B)`,
        ),
      );
      if (directPathEligible !== undefined) {
        rows.push(
          buildKvRow(
            "JPEG Embed Path",
            directPathEligible
              ? "Direct lossless AC DCT path eligible"
              : "Baseline transcode required before embed (non-baseline or incompatible source scan)",
          ),
        );
      }
    } else {
      rows.push(
        buildKvRow(
          "1-bit LSB Capacity (Default)",
          `${formatBytes(info.capacityBytes.primary)} (${info.capacityBytes.primary.toLocaleString()} B)`,
        ),
      );
      if (info.capacityBytes.extended !== undefined) {
        rows.push(
          buildKvRow(
            "2-bit LSB Capacity (High)",
            `${formatBytes(info.capacityBytes.extended)} (${info.capacityBytes.extended.toLocaleString()} B)`,
          ),
        );
      }
    }

    rows.push(buildKvRow("Source Metadata Detected", metaSummaryText));

    const removeCarrierBtn = el("button", { type: "button", class: "btn btn-danger" }, "Remove Carrier");
    removeCarrierBtn.addEventListener("click", () => {
      wipeCarrier();
      carrierDropzone.reset();
      clearVerifiedOutput();
      renderCarrierStatus();
      renderGenuineRawSensitiveToggles();
      refreshMetadataInspector();
      syncAll();
      carrierDropzone.element.querySelector<HTMLElement>('[role="button"]')?.focus();
    });

    const cardChildren: (HTMLElement | null)[] = [
      el(
        "div",
        { class: "card-title-row" },
        el("div", { class: "row" }, createBadge("ok", `Valid ${fmtUpper} Carrier`), el("strong", undefined, "Carrier Inspection")),
        removeCarrierBtn,
      ),
      carrierPreviewUrl
        ? el("img", {
            class: "preview-img",
            src: carrierPreviewUrl,
            alt: `Selected ${fmtUpper} carrier preview`,
            decoding: "async",
          })
        : null,
      el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
    ];

    carrierStatusWrap.appendChild(el("div", { class: "card stack" }, ...cardChildren));
  };

  const renderCapacityMeter = (): { readonly capacityExceeded: boolean } => {
    clearChildren(capacityBadgeWrap);
    clearChildren(capacityWarningWrap);

    const est = estimateEnvelopeBytes(usePadding);
    const capInfo = getEstimatedCarrierCapacity();

    if (!carrierInspection) {
      capacityMeter.value = 0;
      capacityBadgeWrap.appendChild(createBadge("info", "Awaiting Image"));
      capacityDetailText.textContent =
        `Estimated ${protocolVersion.toUpperCase()} envelope size: ${formatBytes(est.totalBytes)} ` +
        `(${est.totalBytes.toLocaleString()} B). Select a PNG, JPEG, or BMP carrier to compute capacity.`;
      return { capacityExceeded: false };
    }

    if (capInfo.bytes === null) {
      capacityMeter.value = 0;
      capacityBadgeWrap.appendChild(createBadge("info", "Transcode Estimate"));
      capacityDetailText.textContent =
        `Estimated ${protocolVersion.toUpperCase()} envelope: ${formatBytes(est.totalBytes)} ` +
        `(${est.totalBytes.toLocaleString()} B). ${capInfo.label}. Exact fit is verified before export.`;
      return { capacityExceeded: false };
    }

    const activeCap = capInfo.bytes;
    if (activeCap <= 0) {
      capacityMeter.value = 100;
      capacityBadgeWrap.appendChild(createBadge("error", "No Usable Capacity"));
      capacityDetailText.textContent = `Carrier has 0 usable payload bytes (${capInfo.label}).`;
      capacityWarningWrap.appendChild(
        createNotice(
          "error",
          "CAPACITY_EXCEEDED — No Usable Capacity",
          "This carrier image has insufficient eligible pixels or DCT coefficients to hold a GhostEnvelope. Select a larger image or switch to Standard (.genv) mode.",
        ),
      );
      return { capacityExceeded: true };
    }

    const pct = (est.totalBytes / activeCap) * 100;
    capacityMeter.value = Math.min(100, Math.max(0, pct));

    if (est.totalBytes > activeCap) {
      capacityBadgeWrap.appendChild(createBadge("error", `CAPACITY_EXCEEDED (${pct.toFixed(1)}%)`));
      capacityDetailText.textContent =
        `Estimated envelope: ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B) exceeds ` +
        `${capInfo.label}: ${formatBytes(activeCap)} (${activeCap.toLocaleString()} B).`;

      const hints: string[] = [
        `Required: ${est.totalBytes.toLocaleString()} B; available: ${activeCap.toLocaleString()} B. GhostEnvelope never truncates encrypted payloads.`,
      ];
      if (protocolVersion === "v2") {
        hints.push(
          "GENV v2 reserves 2 equal compartments; try a larger carrier, 2-bit LSB (PNG/BMP), GENV v1 Legacy mode for single-volume capacity, or Standard (.genv).",
        );
      } else {
        const unpaddedEst = estimateEnvelopeBytes(false).totalBytes;
        if (usePadding && unpaddedEst <= activeCap) {
          hints.push("Unchecking size-bucket padding will allow this payload to fit.");
        }
        if (
          carrierOutputFormat !== "jpeg" &&
          lsbDepth === 1 &&
          carrierInspection.capacityBytes.extended !== undefined &&
          est.totalBytes <= carrierInspection.capacityBytes.extended
        ) {
          hints.push(
            `Switching to 2-bit LSB in Advanced mode provides ${formatBytes(carrierInspection.capacityBytes.extended)}, which fits this envelope.`,
          );
        }
        hints.push("Or choose a larger carrier or switch to Standard Encrypted Envelope (.genv).");
      }

      capacityWarningWrap.appendChild(
        createNotice("error", "CAPACITY_EXCEEDED — Carrier Too Small", hints.join(" ")),
      );
      return { capacityExceeded: true };
    }

    if (pct >= 80) {
      capacityBadgeWrap.appendChild(createBadge("warn", `${pct.toFixed(1)}% Used (High)`));
    } else {
      capacityBadgeWrap.appendChild(createBadge("ok", `${pct.toFixed(1)}% Used`));
    }

    capacityDetailText.textContent =
      `Estimated envelope: ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B) ` +
      `of ${formatBytes(activeCap)} (${activeCap.toLocaleString()} B) — ${capInfo.label}.`;

    if (paddingAutoNoticeText) {
      capacityWarningWrap.appendChild(
        createNotice("info", "Size-Bucket Padding Adjusted", paddingAutoNoticeText),
      );
    }

    return { capacityExceeded: false };
  };

  const renderRecipientList = (): void => {
    clearChildren(recipientListWrap);
    const maxSlots = maxAllowedRecipients();

    if (addedRecipients.length === 0) {
      recipientListWrap.appendChild(
        el("div", { class: "small muted" }, `No recipients added yet (0 / ${maxSlots} max).`),
      );
      return;
    }

    const headerRow = el(
      "div",
      { class: "row" },
      createBadge(
        addedRecipients.length > maxSlots ? "error" : "ok",
        `${addedRecipients.length} / ${maxSlots} recipient${addedRecipients.length === 1 ? "" : "s"}`,
      ),
      el("span", { class: "small muted" }, "Confirm each 128-bit SHA-256 fingerprint out-of-band."),
      helpButton("help-fingerprints", "Key fingerprints and out-of-band verification", onHelp),
    );
    recipientListWrap.appendChild(headerRow);

    if (addedRecipients.length > maxSlots) {
      recipientListWrap.appendChild(
        createNotice(
          "error",
          "Too Many Recipient Slots",
          `${protocolVersion === "v2" ? "GENV v2 supports" : "This mode allows"} at most ${maxSlots} recipient public keys. Remove ${addedRecipients.length - maxSlots} key(s) to continue.`,
        ),
      );
    }

    recipientListWrap.appendChild(
      createNotice(
        "info",
        "Out-of-Band Fingerprint Verification",
        "Verify every recipient's 128-bit fingerprint over an independent trusted channel before encrypting. Envelope headers contain zero wire key identifiers.",
        { live: false },
      ),
    );

    const tbody = el("tbody");
    addedRecipients.forEach((rec, idx) => {
      const rmBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-danger",
          "aria-label": `Remove recipient ${idx + 1}`,
        },
        "Remove",
      );
      rmBtn.addEventListener("click", () => {
        addedRecipients.splice(idx, 1);
        clearVerifiedOutput();
        renderRecipientList();
        syncAll();
        const remainingBtns = recipientListWrap.querySelectorAll<HTMLButtonElement>("tbody button");
        const nextFocus =
          remainingBtns[Math.min(idx, remainingBtns.length - 1)] ?? recipientInput;
        nextFocus.focus();
      });

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", { scope: "row" }, `Recipient #${idx + 1}`),
          el(
            "td",
            undefined,
            el("div", { class: "mono" }, rec.fingerprint),
            el("div", { class: "mono small muted" }, rec.encoded),
            el("div", { class: "row" }, rmBtn),
          ),
        ),
      );
    });

    recipientListWrap.appendChild(el("table", { class: "kv-table" }, tbody));
  };

  const syncBackupButtonState = (): void => {
    const pw = gekeyPwField.getValue();
    const confirm = gekeyPwConfirmField.getValue();
    const pwRes = validatePasswordBytes(pw, { enforceCreateMinimum: true });
    if (pwRes.ok) wipeBytes(pwRes.value);
    const valid =
      generatedKeyPair !== null &&
      !backupBusy &&
      !progress.isRunning() &&
      pwRes.ok &&
      pw === confirm;
    exportGekeyBtn.disabled = !valid;
  };

  const renderPendingKeyBackup = (): void => {
    clearChildren(backupStatusWrap);
    if (!pendingKeyBackupBytes) return;

    const safeName = pendingKeyBackupFilename;
    const downloadStatus = el("div", {
      class: "small muted",
      role: "status",
      "aria-live": "polite",
    });

    const downloadBackupBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      `Download ${safeName}`,
    );
    downloadBackupBtn.addEventListener("click", () => {
      if (!pendingKeyBackupBytes) return;
      triggerLocalDownload(
        pendingKeyBackupBytes,
        safeName,
        "application/octet-stream",
        session,
      );
      downloadStatus.textContent =
        `Download triggered for ${safeName} (${pendingKeyBackupBytes.byteLength} B). ` +
        "Click Wipe Backup from Memory or Clear Session once saved safely.";
    });

    const wipeBackupBtn = el(
      "button",
      { type: "button", class: "btn btn-danger" },
      "Wipe Backup from Memory",
    );
    wipeBackupBtn.addEventListener("click", () => {
      wipePendingKeyBackup();
      clearChildren(backupStatusWrap);
      backupStatusWrap.appendChild(
        createNotice(
          "info",
          "Key Backup Wiped",
          "The encrypted .gekey backup buffer was wiped from volatile memory.",
        ),
      );
    });

    backupStatusWrap.appendChild(
      createNotice("ok", "Encrypted Key Backup Ready", [
        el(
          "p",
          undefined,
          `Encrypted ${safeName} (${pendingKeyBackupBytes.byteLength} B, GEKB v1) is ready in volatile memory. Backup password inputs were cleared. Click below to download.`,
        ),
        el("div", { class: "row" }, downloadBackupBtn, wipeBackupBtn),
        downloadStatus,
      ]),
    );
  };

  const renderGeneratedKeyPair = (focusRevealBtn = false): void => {
    clearChildren(keypairOutputWrap);

    if (!generatedKeyPair) {
      clearChildren(backupStatusWrap);
      keypairOutputWrap.hidden = true;
      syncBackupButtonState();
      return;
    }

    keypairOutputWrap.hidden = false;
    const kp = generatedKeyPair;

    const copyPubBtn = el("button", { type: "button", class: "btn" }, "Copy Public Key");
    copyPubBtn.addEventListener("click", () => {
      void copyTextWithFallback(kp.publicKeyEncoded).then((copied) => {
        keypairCopyStatus.textContent = copied
          ? "Public key (gepub1...) copied to clipboard."
          : "Clipboard unavailable — select and copy the public key manually.";
      });
    });

    const addSelfBtn = el("button", { type: "button", class: "btn" }, "Add to Recipients");
    addSelfBtn.addEventListener("click", () => {
      const parsed = parsePublicKey(kp.publicKeyEncoded);
      if (!parsed.ok) return;
      const switchedMode = protectionMode === "password";
      if (switchedMode) {
        protectionMode = "recipients";
        radioProtRecipients.checked = true;
      }
      addParsedRecipients([parsed.value]);
      if (switchedMode && recipientSection.hidden) {
        clearVerifiedOutput();
        renderRecipientList();
        maybeAutoAdjustPadding("carrier-or-mode-changed");
        syncAll();
      }
    });

    const qrWrap = el("div", { class: "qr-container" });
    const qrRes = renderQrSvg(kp.publicKeyEncoded.toUpperCase(), "Generated X25519 public key QR code");
    if (qrRes.ok) {
      qrWrap.appendChild(qrRes.value);
    }

    const revealBtn = el(
      "button",
      {
        type: "button",
        class: "btn",
        "aria-pressed": privateKeyRevealed ? "true" : "false",
      },
      privateKeyRevealed ? "Hide Private Key" : "Reveal Private Key",
    );
    revealBtn.addEventListener("click", () => {
      privateKeyRevealed = !privateKeyRevealed;
      renderGeneratedKeyPair(true);
    });

    const privateKeySection = el("div", { class: "stack" });
    if (privateKeyRevealed) {
      const privInput = el(
        "input",
        secretInputAttrs({
          id: "create-generated-privkey",
          type: "text",
          class: "input mono",
          readonly: true,
          "aria-label": "Generated private key (gesec1)",
        }),
      );
      privInput.value = kp.privateKeyEncoded;
      const copyPrivBtn = el("button", { type: "button", class: "btn btn-danger" }, "Copy Private Key");
      copyPrivBtn.addEventListener("click", () => {
        void copyTextWithFallback(kp.privateKeyEncoded).then((copied) => {
          keypairCopyStatus.textContent = copied
            ? "Private key (gesec1...) copied to clipboard. Clear your clipboard after saving it safely."
            : "Clipboard unavailable — select and copy the private key manually.";
        });
      });
      privateKeySection.appendChild(
        createNotice(
          "warn",
          "Private Key Visible — Never Share or Screenshot",
          "Private keys are never auto-rendered as QR codes. Store securely offline or export an encrypted .gekey backup below.",
        ),
      );
      privateKeySection.appendChild(privInput);
      privateKeySection.appendChild(el("div", { class: "row" }, revealBtn, copyPrivBtn));
    } else {
      privateKeySection.appendChild(
        el(
          "div",
          { class: "row" },
          el("span", { class: "small muted" }, "Private key (gesec1...) is hidden in memory."),
          revealBtn,
        ),
      );
    }

    const backupCard = el(
      "div",
      { class: "card stack" },
      el("strong", undefined, "Optional Encrypted Key Backup (.gekey)"),
      el(
        "p",
        { class: "small muted" },
        "Explicit opt-in: encrypts your X25519 private key into a 103-byte GEKB v1 file protected with Argon2id + XChaCha20-Poly1305.",
      ),
      gekeyPwField.element,
      gekeyPwConfirmField.element,
      el("div", { class: "row" }, exportGekeyBtn),
      backupProgress.element,
      backupStatusWrap,
    );

    keypairOutputWrap.appendChild(
      el(
        "div",
        { class: "grid-2" },
        el(
          "div",
          { class: "stack" },
          el("strong", undefined, "Public Key (Share Safely)"),
          el("pre", { class: "code-block mono" }, kp.publicKeyEncoded),
          el("div", { class: "small" }, "128-bit SHA-256 Fingerprint: ", el("strong", { class: "mono" }, kp.fingerprint)),
          el("div", { class: "row" }, copyPubBtn, addSelfBtn),
        ),
        el(
          "div",
          { class: "stack" },
          el("strong", undefined, "Public Key QR (Local SVG)"),
          qrWrap,
          el("span", { class: "small muted" }, "Generated 100% locally in uppercase Bech32m Alphanumeric QR mode."),
        ),
      ),
    );
    keypairOutputWrap.appendChild(privateKeySection);
    keypairOutputWrap.appendChild(backupCard);

    if (pendingKeyBackupBytes) {
      renderPendingKeyBackup();
    }
    if (focusRevealBtn) {
      revealBtn.focus();
    }
    syncBackupButtonState();
  };

  const isNonSecurePureJsAesContext = (): boolean =>
    !globalThis.crypto?.subtle ||
    (typeof window !== "undefined" && window.isSecureContext === false);

  const syncAeadCompatNotice = (): void => {
    const shouldShow = isNonSecurePureJsAesContext() && aeadSuite === "aes-256-gcm";
    if (shouldShow === lastAeadCompatShown) return;
    lastAeadCompatShown = shouldShow;
    clearChildren(aeadCompatNoticeWrap);
    if (!shouldShow) return;

    const switchXChaChaBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      "Switch to XChaCha20-Poly1305",
    );
    switchXChaChaBtn.addEventListener("click", () => {
      aeadUserSelected = true;
      aeadSuite = "xchacha20-poly1305";
      aeadSelect.value = "xchacha20-poly1305";
      clearVerifiedOutput();
      syncValidationState();
      const nextFocus = advancedEncryptionDetails.open
        ? aeadSelect
        : advancedEncryptionDetails.querySelector<HTMLElement>("summary");
      nextFocus?.focus();
    });

    aeadCompatNoticeWrap.appendChild(
      createNotice(
        "warn",
        "Plain-HTTP Context — Pure-JS AES-256-GCM Active",
        [
          el(
            "p",
            undefined,
            "WebCrypto (crypto.subtle) is unavailable in this non-secure HTTP context (for example plain-HTTP .i2p or loopback). AES-256-GCM still works via a pure-JavaScript fallback, but XChaCha20-Poly1305 (constant-time ARX) is significantly faster in software.",
          ),
          el("div", { class: "row" }, switchXChaChaBtn),
        ],
        { live: false },
      ),
    );
  };

  const syncValidationState = (): void => {
    clearChildren(payloadFeedbackWrap);
    clearChildren(pwValidationWrap);
    clearChildren(decoyValidationWrap);
    clearChildren(deniabilityWarningsWrap);
    clearChildren(decoyDeviceBoundCaveatWrap);
    clearChildren(transformStatusWrap);

    syncAeadCompatNotice();

    const blockers: string[] = [];

    // 1. Primary Payload checks
    const payloadEst = computePayloadEstimate();
    if (!payloadEst.hasPayload) {
      if (payloadMode === "file") blockers.push("Select a file to encrypt.");
      else if (payloadMode === "archive") blockers.push("Add at least one file to the archive.");
      else blockers.push("Enter text for the encrypted note.");
    }
    if (payloadEst.payloadError) {
      payloadFeedbackWrap.appendChild(createNotice("error", "Payload Limit / Validation Error", payloadEst.payloadError));
      blockers.push(payloadEst.payloadError);
    } else if (payloadEst.payloadWarning) {
      payloadFeedbackWrap.appendChild(createNotice("warn", "Large Note Notice", payloadEst.payloadWarning));
    }

    // 2. Envelope size & padding summary
    const est = estimateEnvelopeBytes(usePadding);
    if (protocolVersion === "v2") {
      paddingStatusText.textContent =
        `GENV v2 always uses fixed dual-compartment CSPRNG buckets (${formatBytes(est.slotCapacityBytes)}/compartment → est. total ${formatBytes(est.totalBytes)}).`;
    } else {
      paddingStatusText.textContent = usePadding
        ? `Active: adds ${formatBytes(est.paddingBytes)} (${est.paddingBytes.toLocaleString()} B) CSPRNG padding → estimated .genv size ${formatBytes(est.totalBytes)}.`
        : `Disabled: estimated .genv size ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B).`;
    }

    // 3. Multi-Carrier checks (when carrier output mode is active)
    if (outputMode === "png") {
      const txRes = resolvePreEmbedTransform();
      if (!txRes.ok) {
        transformStatusWrap.appendChild(createErrorNotice(txRes.error, onHelp));
        blockers.push(txRes.error.message);
      } else if (carrierInspection && txRes.value.hasCropOrResize) {
        transformStatusWrap.appendChild(
          el(
            "div",
            { class: "small muted" },
            `Post-transform output dimensions: ${txRes.value.outWidth} × ${txRes.value.outHeight} px (${(
              (txRes.value.outWidth * txRes.value.outHeight) /
              1_000_000
            ).toFixed(2)} Mpx / ${(IMAGE_OPS_MAX_PIXELS / 1_000_000).toFixed(0)} Mpx max).`,
          ),
        );
      }

      if (carrierOutputFormat === "jpeg") {
        const q = Number(jpegQualityInput.value);
        if (!Number.isSafeInteger(q) || q < 50 || q > 100) {
          transformStatusWrap.appendChild(
            createNotice("error", "Invalid JPEG Quality", "JPEG quality must be an integer between 50 and 100."),
          );
          blockers.push("JPEG quality must be an integer between 50 and 100.");
        }
      }

      if (lastMetadataPlanError) {
        blockers.push(lastMetadataPlanError.message);
      }

      const capState = renderCapacityMeter();
      if (carrierInspecting) {
        blockers.push("Wait for carrier image inspection to finish.");
      } else if (!carrierBytes || !carrierInspection || carrierInspectError) {
        blockers.push("Select or paste a valid PNG, JPEG, or BMP carrier image.");
      } else if (capState.capacityExceeded) {
        blockers.push("Envelope exceeds carrier capacity (CAPACITY_EXCEEDED).");
      }

      if (placementMode === "keyed") {
        const keyCheck = validatePasswordBytes(placementKeyInput.value);
        if (!keyCheck.ok) {
          blockers.push("Enter a valid steganographic placement key (1–1024 UTF-8 bytes).");
        } else {
          wipeBytes(keyCheck.value);
        }
      }

      outputFilenamePreview.textContent = `Sanitized export filename: ${resolvePlannedCarrierFilename()}`;
    }

    // 4. Primary Protection checks
    let primaryPwBytesForCompare: Uint8Array | null = null;
    if (protectionMode === "password" || protectionMode === "combined") {
      const pw = pwField.getValue();
      const pwConfirm = pwConfirmField.getValue();
      const pwRes = validatePasswordBytes(pw, { enforceCreateMinimum: true });
      if (pwRes.ok) {
        primaryPwBytesForCompare = pwRes.value;
      }

      if (pw.length === 0) {
        blockers.push(`Enter an encryption password (at least ${ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS} characters).`);
      } else if (!pwRes.ok) {
        pwValidationWrap.appendChild(createNotice("error", "Password Too Short / Invalid", pwRes.error.message));
        blockers.push(pwRes.error.message);
      } else if (pwConfirm.length === 0) {
        pwValidationWrap.appendChild(el("div", { class: "small muted" }, "Re-enter your password in the confirmation field."));
        blockers.push("Confirm your encryption password.");
      } else if (pw !== pwConfirm) {
        pwValidationWrap.appendChild(
          createNotice("error", "Password Mismatch", "Confirmation password does not match the encryption password."),
        );
        blockers.push("Encryption passwords do not match.");
      } else {
        const strength = pwField.getStrength();
        if (strength.score <= 1) {
          pwValidationWrap.appendChild(
            createNotice(
              "warn",
              "Weak Password Warning",
              `Your password meets the 8-character minimum, but estimated strength is "${strength.label}" (~${strength.entropyBits.toFixed(1)} bits). Consider generating an 8-word passphrase for strong offline resistance.`,
            ),
          );
        } else {
          pwValidationWrap.appendChild(
            el("div", { class: "small" }, createBadge("ok", "Password Confirmed"), " Passwords match."),
          );
        }
      }
    }

    if (protectionMode === "recipients" || protectionMode === "combined") {
      const maxSlots = maxAllowedRecipients();
      if (addedRecipients.length === 0) {
        blockers.push("Add at least one valid gepub1... recipient public key.");
      } else if (addedRecipients.length > maxSlots) {
        blockers.push(`At most ${maxSlots} recipient public keys allowed in this mode.`);
      }
    }

    // 5. GENV v2 Decoy & Expiration checks
    if (protocolVersion === "v2") {
      const primaryPolicyRes = primaryPolicyControl.buildConfig();
      if (!primaryPolicyRes.ok) {
        blockers.push(primaryPolicyRes.error.message);
      }

      if (decoyEnabled) {
        const decoyEst = computeDecoyPayloadEstimate();
        if (!decoyEst.hasPayload) {
          blockers.push(decoyPayloadMode === "note" ? "Enter text for the decoy note." : "Select a decoy file.");
        } else if (decoyEst.payloadError) {
          decoyValidationWrap.appendChild(createNotice("error", "Decoy Payload Error", decoyEst.payloadError));
          blockers.push(decoyEst.payloadError);
        }

        const dpw = decoyPwField.getValue();
        const dpwConfirm = decoyPwConfirmField.getValue();
        const dpwRes = validatePasswordBytes(dpw, { enforceCreateMinimum: true });

        if (dpw.length === 0) {
          blockers.push(`Enter an independent decoy password (at least ${ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS} characters).`);
        } else if (!dpwRes.ok) {
          decoyValidationWrap.appendChild(createNotice("error", "Decoy Password Invalid", dpwRes.error.message));
          blockers.push(dpwRes.error.message);
        } else {
          const sameAsPrimary =
            primaryPwBytesForCompare !== null &&
            primaryPwBytesForCompare.byteLength === dpwRes.value.byteLength &&
            constantTimeEqual(primaryPwBytesForCompare, dpwRes.value);
          wipeBytes(dpwRes.value);

          if (sameAsPrimary) {
            decoyValidationWrap.appendChild(
              createNotice(
                "error",
                "Identical Passwords Forbidden",
                "The decoy password MUST be distinct from the primary encryption password.",
              ),
            );
            blockers.push("Decoy password must differ from primary password.");
          } else if (dpwConfirm.length === 0) {
            decoyValidationWrap.appendChild(el("div", { class: "small muted" }, "Re-enter your decoy password to confirm."));
            blockers.push("Confirm your decoy password.");
          } else if (dpw !== dpwConfirm) {
            decoyValidationWrap.appendChild(
              createNotice("error", "Decoy Password Mismatch", "Confirmation decoy password does not match."),
            );
            blockers.push("Decoy passwords do not match.");
          } else {
            decoyValidationWrap.appendChild(
              el("div", { class: "small" }, createBadge("ok", "Decoy Password Distinct & Confirmed")),
            );
          }
        }

        const decoyPolicyRes = decoyPolicyControl.buildConfig();
        if (!decoyPolicyRes.ok) {
          blockers.push(`Decoy policy: ${decoyPolicyRes.error.message}`);
        }

        const primaryBucket = computeV2BucketSize(payloadEst.unpaddedInnerBytes);
        const decoyBucket = computeV2BucketSize(decoyEst.unpaddedInnerBytes);
        if (primaryBucket > decoyBucket) {
          deniabilityWarningsWrap.appendChild(
            createNotice(
              "warn",
              "Compartment Bucket Size Discrepancy Warning",
              `Your primary payload requires a ${formatBytes(primaryBucket)} bucket, while the decoy payload only requires ${formatBytes(decoyBucket)}. Revealing a much smaller decoy inside a ${formatBytes(primaryBucket)} compartment bucket can expose a hidden compartment. Provide a larger decoy payload or consistently select a matching Minimum Compartment Bucket Size (${formatBytes(primaryBucket)}) on single-message envelopes too.`,
            ),
          );
        }

        if (protectionMode !== "password") {
          deniabilityWarningsWrap.appendChild(
            createNotice(
              "warn",
              "Deniability Distinguishing Warning (Cleartext HPKE Slot Count)",
              "Primary recipient X25519 keys emit cleartext hpkeSlotsPerCompartment > 0 in the outer header, whereas this decoy compartment is password-only. An observer can distinguish a primary-HPKE + password-only decoy from a World 0 password-only envelope. Use Password protection for both compartments if you need World 0 vs World 1 indistinguishability.",
            ),
          );
        }

        if (primaryPolicyControl.isDeviceBoundSelected() || decoyPolicyControl.isDeviceBoundSelected()) {
          decoyDeviceBoundCaveatWrap.appendChild(
            createNotice(
              "warn",
              "Deniability + Device-Binding Caveat",
              "Deleting a local DWK destroys payload recoverability, not offline password verification of the slot wrap. For post-deletion coerced-password deniability, keep hidden compartments password-portable or withhold the hidden password.",
            ),
          );
        }
      }
    }

    if (primaryPwBytesForCompare) {
      wipeBytes(primaryPwBytesForCompare);
    }

    // 6. Action button state & label
    submitBtn.textContent =
      outputMode === "png"
        ? `Encrypt & Embed in ${carrierOutputFormat.toUpperCase()}`
        : "Encrypt & Create Envelope";

    const busy = progress.isRunning() || backupBusy;
    submitBtn.disabled = busy || blockers.length > 0;

    if (busy) {
      readinessStatus.textContent = "Local worker operation in progress...";
    } else if (blockers.length > 0) {
      readinessStatus.textContent = `Ready check: ${blockers[0]}`;
    } else {
      const modeSummary =
        outputMode === "png"
          ? `Concealed ${carrierOutputFormat.toUpperCase()} (${carrierOutputFormat === "jpeg" ? "GEJ1 DCT" : `${lsbDepth}-bit LSB`}, ${placementMode})`
          : `Standard ${protocolVersion.toUpperCase()} .genv envelope`;
      const decoyTag = protocolVersion === "v2" && decoyEnabled ? " + Decoy" : "";
      readinessStatus.textContent =
        `Ready to create ${modeSummary}${decoyTag} (~${formatBytes(est.totalBytes)}) using ${formatAeadName(aeadSuite)}.`;
    }

    syncBackupButtonState();
  };

  const syncModeVisibility = (): void => {
    singleFilePanel.hidden = payloadMode !== "file";
    archivePanel.hidden = payloadMode !== "archive";
    notePanel.hidden = payloadMode !== "note";

    pngModePanel.hidden = outputMode !== "png";
    pngEncodingWrap.hidden = carrierOutputFormat !== "png";
    jpegEncodingWrap.hidden = carrierOutputFormat !== "jpeg";
    lsbDepthField.hidden = carrierOutputFormat === "jpeg";
    cropFieldsWrap.hidden = !cropEnabled;
    profileUserMetaWrap.hidden = metadataMode !== "profile-and-user";
    genuineRawConfirmWrap.hidden = metadataMode !== "preserve-genuine-raw";

    const isV2 = protocolVersion === "v2";
    protocolLegacyNotice.hidden = isV2;
    decoySection.hidden = !isV2;
    primaryPolicyControl.element.hidden = !isV2;
    decoyBodyWrap.hidden = !isV2 || !decoyEnabled;
    decoyNotePanel.hidden = decoyPayloadMode !== "note";
    decoyFilePanel.hidden = decoyPayloadMode !== "file";

    paddingCheckbox.disabled = isV2;
    if (isV2) {
      paddingCheckbox.checked = true;
    }

    passwordSection.hidden = protectionMode === "recipients";
    recipientSection.hidden = protectionMode === "password";

    // Keep Argon2id preset visible in Beginner mode (so Tor/Mobile users can select Mobile/Tor directly)
    argon2PresetSelect.value = argon2Preset;

    const adv = session.getState().advancedMode;
    advancedStegoWrap.hidden = !adv;
    radioProtCombinedLabel.hidden = !adv;
    placementKeyWrap.hidden = !adv || placementMode !== "keyed";

    // Prevent hidden Advanced-only modes from silently trapping Beginner users.
    if (!adv) {
      if (protectionMode === "combined") {
        protectionMode = "password";
        radioProtPassword.checked = true;
        passwordSection.hidden = false;
        recipientSection.hidden = true;
      }
      if (placementMode === "keyed") {
        placementMode = "standard";
        placementModeSelect.value = "standard";
        placementKeyInput.value = "";
        placementKeyInput.type = "password";
        placementKeyToggleBtn.setAttribute("aria-pressed", "false");
        placementKeyToggleBtn.textContent = "Show";
        placementKeyWrap.hidden = true;
      }
      if (lsbDepth !== 1) {
        lsbDepth = 1;
        lsbDepthSelect.value = "1";
      }
    } else if (!lastAdvancedMode) {
      advancedEncryptionDetails.open = true;
    }
    lastAdvancedMode = adv;
  };

  const syncAll = (): void => {
    syncModeVisibility();
    syncValidationState();
  };

  // =========================================================================
  // FILE & CLIPBOARD EVENT HANDLERS
  // =========================================================================

  const handleSingleFilePicked = async (files: File[]): Promise<void> => {
    const file = files[0];
    if (!file) return;

    clearChildren(actionErrorWrap);
    clearChildren(payloadEventNoticeWrap);
    clearVerifiedOutput();

    const maxAllowed = DEFAULT_MAX_PAYLOAD_BYTES;
    if (file.size > maxAllowed) {
      wipeSingleFile();
      singleDropzone.reset();
      renderSingleFileSummary();
      payloadEventNoticeWrap.appendChild(
        createNotice(
          "error",
          "File Too Large",
          `Selected file (${formatBytes(file.size)}) exceeds the ${formatBytes(maxAllowed)} browser payload limit.`,
        ),
      );
      syncValidationState();
      return;
    }

    const myPayloadGen = ++payloadReadGen;
    const myClearGen = clearGeneration;
    try {
      const bytes = await readFileAsBytes(file, maxAllowed);
      if (myPayloadGen !== payloadReadGen || myClearGen !== clearGeneration || payloadMode !== "file") {
        wipeBytes(bytes);
        return;
      }
      if (singleFile) {
        session.releaseSecretBuffer(singleFile.bytes);
        singleFile = null;
      }
      session.trackSecretBuffer(bytes);
      const safeName = isValidEnvelopeFilename(file.name, false)
        ? file.name
        : sanitizeFilename(file.name, "file.bin");
      singleFile = {
        filename: safeName,
        mimeType: sanitizeMimeType(file.type),
        bytes,
      };
      singleDropzone.setSelectedFiles([{ name: singleFile.filename, size: singleFile.bytes.byteLength }]);
      renderSingleFileSummary();
      maybeAutoAdjustPadding("payload-changed");
      syncAll();
    } catch {
      if (myPayloadGen !== payloadReadGen || myClearGen !== clearGeneration) return;
      clearChildren(payloadEventNoticeWrap);
      payloadEventNoticeWrap.appendChild(
        createNotice("error", "File Read Failed", "Could not read the selected file locally."),
      );
    }
  };

  const handleDecoyFilePicked = async (files: File[]): Promise<void> => {
    const file = files[0];
    if (!file) return;

    clearChildren(actionErrorWrap);
    clearChildren(decoyEventNoticeWrap);
    clearVerifiedOutput();

    if (file.size > GENV_V2_MAX_SLOT_CAPACITY_BYTES) {
      wipeDecoyFile();
      decoyDropzone.reset();
      renderDecoyFileSummary();
      decoyEventNoticeWrap.appendChild(
        createNotice(
          "error",
          "Decoy File Too Large",
          `Selected decoy file (${formatBytes(file.size)}) exceeds the 32 MiB GENV v2 compartment ceiling.`,
        ),
      );
      syncValidationState();
      return;
    }

    const myDecoyGen = ++decoyReadGen;
    const myClearGen = clearGeneration;
    try {
      const bytes = await readFileAsBytes(file, GENV_V2_MAX_SLOT_CAPACITY_BYTES);
      if (myDecoyGen !== decoyReadGen || myClearGen !== clearGeneration || !decoyEnabled || decoyPayloadMode !== "file") {
        wipeBytes(bytes);
        return;
      }
      if (decoyFile) {
        session.releaseSecretBuffer(decoyFile.bytes);
        decoyFile = null;
      }
      session.trackSecretBuffer(bytes);
      const safeName = isValidEnvelopeFilename(file.name, false)
        ? file.name
        : sanitizeFilename(file.name, "decoy.bin");
      decoyFile = {
        filename: safeName,
        mimeType: sanitizeMimeType(file.type),
        bytes,
      };
      decoyDropzone.setSelectedFiles([{ name: decoyFile.filename, size: decoyFile.bytes.byteLength }]);
      renderDecoyFileSummary();
      syncAll();
    } catch {
      if (myDecoyGen !== decoyReadGen || myClearGen !== clearGeneration) return;
      clearChildren(decoyEventNoticeWrap);
      decoyEventNoticeWrap.appendChild(
        createNotice("error", "Decoy File Read Failed", "Could not read the selected decoy file locally."),
      );
    }
  };

  const handleArchiveFilesPicked = async (files: File[]): Promise<void> => {
    if (files.length === 0) return;

    clearChildren(actionErrorWrap);
    clearVerifiedOutput();
    clearChildren(payloadEventNoticeWrap);

    if (archiveFiles.length + files.length > MAX_ARCHIVE_FILES) {
      payloadEventNoticeWrap.appendChild(
        createNotice(
          "error",
          "Too Many Archive Files",
          `Multi-file archives support at most ${MAX_ARCHIVE_FILES} files.`,
        ),
      );
      archiveDropzone.setSelectedFiles(
        archiveFiles.map((f) => ({ name: f.filename, size: f.bytes.byteLength })),
      );
      return;
    }

    let existingTotal = 0;
    const seen = new Set<string>();
    for (const f of archiveFiles) {
      existingTotal += f.bytes.byteLength;
      seen.add(canonicalArchiveKey(f.filename));
    }

    let incomingTotal = 0;
    const preparedMeta: Array<{ readonly file: File; readonly safeName: string; readonly safeMime: string }> = [];
    const duplicateNames: string[] = [];

    for (const file of files) {
      const safeName = isValidEnvelopeFilename(file.name, false)
        ? file.name
        : sanitizeFilename(file.name, "file.bin");
      const key = canonicalArchiveKey(safeName);
      if (seen.has(key)) {
        duplicateNames.push(safeName);
        continue;
      }
      seen.add(key);
      incomingTotal += file.size;
      preparedMeta.push({
        file,
        safeName,
        safeMime: sanitizeMimeType(file.type),
      });
    }

    if (existingTotal + incomingTotal > DEFAULT_MAX_PAYLOAD_BYTES) {
      payloadEventNoticeWrap.appendChild(
        createNotice(
          "error",
          "Archive Too Large",
          `Combined files (${formatBytes(existingTotal + incomingTotal)}) exceed the ${formatBytes(DEFAULT_MAX_PAYLOAD_BYTES)} browser payload limit.`,
        ),
      );
      archiveDropzone.setSelectedFiles(
        archiveFiles.map((f) => ({ name: f.filename, size: f.bytes.byteLength })),
      );
      return;
    }

    const myPayloadGen = ++payloadReadGen;
    const myClearGen = clearGeneration;
    const newlyLoaded: LoadedFile[] = [];
    try {
      for (const item of preparedMeta) {
        const bytes = await readFileAsBytes(item.file, DEFAULT_MAX_PAYLOAD_BYTES);
        if (myPayloadGen !== payloadReadGen || myClearGen !== clearGeneration || payloadMode !== "archive") {
          wipeBytes(bytes);
          for (const loaded of newlyLoaded) wipeBytes(loaded.bytes);
          return;
        }
        newlyLoaded.push({
          filename: item.safeName,
          mimeType: item.safeMime,
          bytes,
        });
      }
    } catch {
      for (const loaded of newlyLoaded) wipeBytes(loaded.bytes);
      if (myPayloadGen !== payloadReadGen || myClearGen !== clearGeneration) return;
      payloadEventNoticeWrap.appendChild(
        createNotice("error", "File Read Failed", "Could not read one or more selected archive files."),
      );
      return;
    }

    for (const loaded of newlyLoaded) {
      session.trackSecretBuffer(loaded.bytes);
    }
    archiveFiles.push(...newlyLoaded);
    archiveDropzone.setSelectedFiles(
      archiveFiles.map((f) => ({ name: f.filename, size: f.bytes.byteLength })),
    );
    renderArchiveList();
    maybeAutoAdjustPadding("payload-changed");
    syncAll();

    if (duplicateNames.length > 0) {
      payloadEventNoticeWrap.appendChild(
        createNotice(
          "warn",
          "Duplicate Filenames Skipped",
          `Skipped ${duplicateNames.length} duplicate filename(s) (case-insensitive NFC collision): ${duplicateNames.join(", ")}.`,
        ),
      );
    }
  };

  const handleCarrierPicked = async (files: File[]): Promise<void> => {
    const file = files[0];
    if (!file) return;

    clearChildren(actionErrorWrap);
    clearVerifiedOutput();
    wipeCarrier();

    if (file.size > MAX_ANY_CARRIER_FILE_BYTES) {
      carrierDropzone.reset();
      carrierInspectError = {
        code: "RESOURCE_LIMIT",
        reason: "FILE_TOO_LARGE",
        message: `Carrier file (${formatBytes(file.size)}) exceeds the ${formatBytes(MAX_ANY_CARRIER_FILE_BYTES)} maximum carrier limit.`,
      };
      renderCarrierStatus();
      refreshMetadataInspector();
      syncAll();
      return;
    }

    const myCarrierGen = ++carrierGen;
    const myClearGen = clearGeneration;
    carrierInspecting = true;
    const abortCtrl = new AbortController();
    carrierInspectAbort = abortCtrl;
    const progressSignal = carrierInspectProgress.start("Inspecting carrier image locally...");
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });
    renderCarrierStatus();
    syncValidationState();

    try {
      let rawBytes: Uint8Array;
      try {
        rawBytes = await readFileAsBytes(file, MAX_ANY_CARRIER_FILE_BYTES);
      } catch {
        if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration) return;
        carrierInspecting = false;
        carrierInspectAbort = null;
        carrierInspectProgress.finish();
        carrierInspectError = {
          code: "MALFORMED_CARRIER",
          reason: "CARRIER_READ_FAILED",
          message: "Could not read the selected carrier file locally.",
        };
        renderCarrierStatus();
        refreshMetadataInspector();
        syncAll();
        return;
      }

      if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration || abortCtrl.signal.aborted) {
        wipeBytes(rawBytes);
        if (myCarrierGen === carrierGen && myClearGen === clearGeneration && abortCtrl.signal.aborted) {
          carrierInspecting = false;
          carrierInspectAbort = null;
          carrierInspectProgress.finish();
          carrierInspectError = {
            code: "CANCELLED",
            reason: "USER_CANCELLED",
            message: "Carrier inspection was cancelled.",
          };
          renderCarrierStatus();
          refreshMetadataInspector();
          syncAll();
        }
        return;
      }

      if (outputMode !== "png") {
        wipeBytes(rawBytes);
        carrierDropzone.reset();
        carrierInspectProgress.reset();
        return;
      }

      const detectedFmt = detectCarrierFormat(rawBytes);
      if (detectedFmt !== null && rawBytes.byteLength > formatToMaxFileBytes(detectedFmt)) {
        wipeBytes(rawBytes);
        carrierDropzone.reset();
        carrierInspecting = false;
        carrierInspectAbort = null;
        carrierInspectProgress.finish();
        carrierInspectError = {
          code: "RESOURCE_LIMIT",
          reason: "FILE_TOO_LARGE",
          message: `${detectedFmt.toUpperCase()} carrier (${formatBytes(rawBytes.byteLength)}) exceeds the ${formatBytes(formatToMaxFileBytes(detectedFmt))} format limit.`,
        };
        renderCarrierStatus();
        refreshMetadataInspector();
        syncAll();
        return;
      }

      session.trackSecretBuffer(rawBytes);
      carrierBytes = rawBytes;

      const res = await workerClient.inspectCarrier(rawBytes, {
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (myCarrierGen === carrierGen && myClearGen === clearGeneration) {
            const label =
              stage === "decoding"
                ? "Decoding carrier image locally..."
                : "Inspecting carrier structure and metadata...";
            carrierInspectProgress.update(pct, `${label} (${Math.round(pct)}%)`);
          }
        },
      });

      if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration) {
        if (carrierBytes === rawBytes) {
          session.releaseSecretBuffer(carrierBytes);
          carrierBytes = null;
        } else {
          wipeBytes(rawBytes);
        }
        return;
      }

      carrierInspectAbort = null;
      carrierInspecting = false;
      carrierInspectProgress.finish();

      if (abortCtrl.signal.aborted || (!res.ok && res.error.code === "CANCELLED")) {
        if (carrierBytes === rawBytes) {
          session.releaseSecretBuffer(carrierBytes);
          carrierBytes = null;
        }
        carrierInspection = null;
        carrierInspectError = {
          code: "CANCELLED",
          reason: "USER_CANCELLED",
          message: "Carrier inspection was cancelled.",
        };
        renderCarrierStatus();
        refreshMetadataInspector();
        syncAll();
        return;
      }

      if (!res.ok) {
        session.releaseSecretBuffer(carrierBytes);
        carrierBytes = null;
        carrierInspection = null;
        carrierInspectError = res.error;
        renderCarrierStatus();
        refreshMetadataInspector();
        syncAll();
        return;
      }

      carrierInspection = res.value;
      carrierInspectError = null;
      confirmedSensitiveKeys = new Set<string>();
      revokeCarrierPreview();
      carrierPreviewUrl = session.createTrackedObjectUrl(rawBytes, formatToMime(res.value.format));

      // Default output format to the loaded carrier's format when no profile is overriding it.
      if (selectedProfileId === "") {
        carrierOutputFormat = res.value.format;
        carrierFormatSelect.value = res.value.format;
        jpegEncodingCustomized = false;
      }

      carrierDropzone.setSelectedFiles([
        { name: sanitizeFilename(file.name, `carrier${formatToExt(res.value.format)}`), size: rawBytes.byteLength },
      ]);
      renderCarrierStatus();
      renderGenuineRawSensitiveToggles();
      refreshMetadataInspector();
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (myCarrierGen === carrierGen) {
        const wasInspecting = carrierInspecting;
        carrierInspecting = false;
        carrierInspectAbort = null;
        carrierInspectProgress.finish();
        if (wasInspecting && myClearGen === clearGeneration) {
          renderCarrierStatus();
          refreshMetadataInspector();
          syncValidationState();
        }
      }
    }
  };

  const addParsedRecipients = (keys: readonly ParsedPublicKey[]): void => {
    clearChildren(recipientInputStatus);
    const maxSlots = maxAllowedRecipients();
    let addedCount = 0;
    let dupCount = 0;
    let overflowCount = 0;

    for (const parsed of keys) {
      const exists = addedRecipients.some((r) => r.encoded === parsed.encoded);
      if (exists) {
        dupCount++;
        continue;
      }
      if (addedRecipients.length >= maxSlots) {
        overflowCount++;
        continue;
      }
      addedRecipients.push(parsed);
      addedCount++;
    }

    if (addedCount > 0) {
      clearVerifiedOutput();
      renderRecipientList();
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    }

    const parts: string[] = [];
    if (addedCount > 0) parts.push(`Added ${addedCount} recipient key${addedCount === 1 ? "" : "s"}.`);
    if (dupCount > 0) parts.push(`Skipped ${dupCount} duplicate key${dupCount === 1 ? "" : "s"}.`);
    if (overflowCount > 0) parts.push(`Ignored ${overflowCount} key(s) exceeding the ${maxSlots}-recipient limit.`);

    if (parts.length > 0) {
      recipientInputStatus.appendChild(
        createNotice(overflowCount > 0 ? "warn" : "ok", "", parts.join(" ")),
      );
    }
  };

  const handleAddRecipientsFromInput = (): void => {
    clearChildren(recipientInputStatus);
    const raw = recipientInput.value.trim();
    if (raw.length === 0) {
      recipientInputStatus.appendChild(
        createNotice("warn", "No Public Key Entered", "Paste one or more gepub1... recipient public keys first."),
      );
      return;
    }

    const tokens = raw.split(/[\s,;]+/).filter((t) => t.length > 0);
    const validKeys: ParsedPublicKey[] = [];
    let firstError: GhostEnvelopeError | null = null;
    let invalidCount = 0;

    for (const token of tokens) {
      const res = parsePublicKey(token);
      if (res.ok) {
        validKeys.push(res.value);
      } else {
        invalidCount++;
        if (!firstError) firstError = res.error;
      }
    }

    if (invalidCount > 0 && firstError) {
      recipientInputStatus.appendChild(createErrorNotice(firstError, onHelp));
    }

    if (validKeys.length > 0) {
      addParsedRecipients(validKeys);
      if (invalidCount === 0) {
        recipientInput.value = "";
      }
    }
  };

  // --- Clipboard image paste listener (window-scoped, cleanly unsubscribed on Clear Session) ---
  const onWindowPaste = (event: ClipboardEvent): void => {
    if (session.getState().activeView !== "create" || outputMode !== "png") return;
    if (document.querySelector("dialog.ge-dialog[open]")) return;
    const imgFile = extractImageFileFromClipboardEvent(event);
    if (!imgFile) return;
    event.preventDefault();
    pasteCarrierStatus.textContent = `Pasted carrier image (${formatBytes(imgFile.size)}) from clipboard.`;
    void handleCarrierPicked([imgFile]);
  };
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("paste", onWindowPaste);
    session.trackViewUnsubscribe(() => {
      window.removeEventListener("paste", onWindowPaste);
    });
  }

  pasteCarrierBtn.addEventListener("click", () => {
    void readImageFromClipboardApi().then((res) => {
      if ("error" in res) {
        pasteCarrierStatus.textContent = res.error;
        return;
      }
      pasteCarrierStatus.textContent = `Loaded ${res.file.name} (${formatBytes(res.file.size)}) from clipboard.`;
      void handleCarrierPicked([res.file]);
    });
  });

  // --- Wire input & control events ---
  for (const radio of [radioPayloadFile, radioPayloadArchive, radioPayloadNote]) {
    radio.addEventListener("change", () => {
      if (!radio.checked) return;
      payloadReadGen++;
      payloadMode = radio.value as PayloadMode;
      clearChildren(actionErrorWrap);
      clearChildren(payloadEventNoticeWrap);
      clearVerifiedOutput();
      maybeAutoAdjustPadding("payload-changed");
      syncAll();
    });
  }

  noteTextarea.addEventListener("input", () => {
    noteText = noteTextarea.value;
    noteMetrics = measureUtf8String(noteText);
    clearVerifiedOutput();
    if (!noteMetrics.valid) {
      noteMetaStatus.textContent = `${noteMetrics.codePoints.toLocaleString()} characters — invalid Unicode surrogate detected.`;
    } else {
      noteMetaStatus.textContent =
        `${noteMetrics.codePoints.toLocaleString()} characters (${formatBytes(noteMetrics.byteLength)}) — Soft limit: 1 MiB, hard limit: 4 MiB.`;
    }
    maybeAutoAdjustPadding("payload-changed");
    syncValidationState();
  });

  for (const radio of [radioOutputGenv, radioOutputPng]) {
    radio.addEventListener("change", () => {
      if (!radio.checked) return;
      outputMode = radio.value as OutputMode;
      clearChildren(actionErrorWrap);
      clearVerifiedOutput();
      refreshMetadataInspector();
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    });
  }

  carrierFormatSelect.addEventListener("change", () => {
    const val = carrierFormatSelect.value;
    if (val === "png" || val === "jpeg" || val === "bmp") {
      carrierOutputFormat = val;
    }
    if (selectedProfileId !== "" && !outputFilenameUserEdited) {
      const generated = generateProfileFilename(selectedProfileId, carrierOutputFormat);
      customOutputFilename = generated;
      outputFilenameInput.value = generated;
    }
    clearVerifiedOutput();
    refreshMetadataInspector();
    maybeAutoAdjustPadding("carrier-or-mode-changed");
    syncAll();
  });

  exportProfileSelect.addEventListener("change", () => {
    const val = exportProfileSelect.value;
    selectedProfileId = val === "" ? "" : (val as ProfileId);
    if (selectedProfileId === "") {
      populateResolutionPresetsForProfile(undefined);
      if (!outputFilenameUserEdited) {
        customOutputFilename = "";
        outputFilenameInput.value = "";
      }
      metadataDpiInput.value = "";
      renderProfileInfo();
      clearVerifiedOutput();
      refreshMetadataInspector();
      syncAll();
      return;
    }

    const profile = getCompatibilityProfile(selectedProfileId);
    carrierOutputFormat = profile.defaultFormat;
    carrierFormatSelect.value = profile.defaultFormat;

    if (profile.defaultJpegQuality !== undefined) {
      jpegQuality = profile.defaultJpegQuality;
      jpegQualityInput.value = String(profile.defaultJpegQuality);
      jpegEncodingCustomized = true;
    }
    if (profile.defaultJpegSubsampling !== undefined) {
      jpegSubsampling = profile.defaultJpegSubsampling;
      jpegSubsamplingSelect.value = profile.defaultJpegSubsampling;
      jpegEncodingCustomized = true;
    }
    if (profile.defaultPngCompressionLevel !== undefined) {
      pngCompressionLevel = profile.defaultPngCompressionLevel;
      pngCompressionSelect.value = String(profile.defaultPngCompressionLevel);
    }

    populateResolutionPresetsForProfile(profile);
    metadataDpiInput.value = profile.metadataPreset.dpi !== undefined ? String(profile.metadataPreset.dpi) : "";
    metadataSrgbCheckbox.checked = profile.metadataPreset.colorSpace === "sRGB";
    const generatedName = generateProfileFilename(profile, carrierOutputFormat);
    customOutputFilename = generatedName;
    outputFilenameInput.value = generatedName;
    outputFilenameUserEdited = false;

    renderProfileInfo();
    clearVerifiedOutput();
    refreshMetadataInspector();
    maybeAutoAdjustPadding("carrier-or-mode-changed");
    syncAll();
  });

  resolutionPresetSelect.addEventListener("change", () => {
    const val = resolutionPresetSelect.value;
    if (val === "") {
      resizeWidthInput.value = "";
      resizeHeightInput.value = "";
    } else {
      const [wStr, hStr] = val.split("x");
      if (wStr && hStr) {
        resizeWidthInput.value = wStr;
        resizeHeightInput.value = hStr;
      }
    }
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });

  outputFilenameInput.addEventListener("input", () => {
    customOutputFilename = outputFilenameInput.value;
    outputFilenameUserEdited = customOutputFilename.trim().length > 0;
    outputFilenamePreview.textContent = `Sanitized export filename: ${resolvePlannedCarrierFilename()}`;
    refreshMetadataInspector();
  });

  resizeWidthInput.addEventListener("input", () => {
    resolutionPresetSelect.value = "";
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });
  resizeHeightInput.addEventListener("input", () => {
    resolutionPresetSelect.value = "";
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });
  preserveAspectCheckbox.addEventListener("change", () => {
    preserveAspectRatio = preserveAspectCheckbox.checked;
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });
  cropEnabledCheckbox.addEventListener("change", () => {
    cropEnabled = cropEnabledCheckbox.checked;
    if (cropEnabled && carrierInspection && cropWInput.value.trim().length === 0) {
      const orient = carrierInspection.exifOrientation ?? 1;
      const swap = orient >= 5 && orient <= 8;
      cropWInput.value = String(swap ? carrierInspection.height : carrierInspection.width);
      cropHInput.value = String(swap ? carrierInspection.width : carrierInspection.height);
    }
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncAll();
  });
  for (const inp of [cropXInput, cropYInput, cropWInput, cropHInput]) {
    inp.addEventListener("input", () => {
      clearVerifiedOutput();
      refreshMetadataInspector();
      syncValidationState();
    });
  }

  pngCompressionSelect.addEventListener("change", () => {
    const n = Number(pngCompressionSelect.value);
    if (n === 0 || n === 3 || n === 6 || n === 9) {
      pngCompressionLevel = n;
    }
    clearVerifiedOutput();
  });

  jpegQualityInput.addEventListener("input", () => {
    jpegEncodingCustomized = true;
    const n = Number(jpegQualityInput.value);
    if (Number.isSafeInteger(n) && n >= 50 && n <= 100) {
      jpegQuality = n;
    }
    clearVerifiedOutput();
    syncValidationState();
  });

  jpegSubsamplingSelect.addEventListener("change", () => {
    jpegEncodingCustomized = true;
    jpegSubsampling = jpegSubsamplingSelect.value === "4:4:4" ? "4:4:4" : "4:2:0";
    clearVerifiedOutput();
    syncValidationState();
  });

  metadataModeSelect.addEventListener("change", () => {
    metadataMode = metadataModeSelect.value as MetadataHandlingMode;
    clearVerifiedOutput();
    renderGenuineRawSensitiveToggles();
    refreshMetadataInspector();
    syncAll();
  });

  metadataDpiInput.addEventListener("input", () => {
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });
  metadataSrgbCheckbox.addEventListener("change", () => {
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });
  metadataIdentityCheckbox.addEventListener("change", () => {
    clearVerifiedOutput();
    refreshMetadataInspector();
    syncValidationState();
  });

  metaAddBtn.addEventListener("click", () => {
    clearChildren(metaValidationWrap);
    if (userMetadataFields.length >= MAX_CUSTOM_METADATA_FIELDS) {
      metaValidationWrap.appendChild(
        createNotice("error", "Field Limit Reached", `At most ${MAX_CUSTOM_METADATA_FIELDS} custom metadata fields are allowed.`),
      );
      return;
    }
    const candidate: UserMetadataEntry = {
      key: metaKeyInput.value,
      value: metaValueInput.value,
    };
    const res = validateCustomMetadataEntry(candidate);
    if (!res.ok) {
      metaValidationWrap.appendChild(createErrorNotice(res.error, onHelp));
      return;
    }
    const norm = res.value.key.toLowerCase();
    if (userMetadataFields.some((f) => f.key.toLowerCase() === norm)) {
      metaValidationWrap.appendChild(
        createNotice("error", "Duplicate Key", `Metadata key "${res.value.key}" is already added.`),
      );
      return;
    }
    userMetadataFields.push(res.value);
    metaKeyInput.value = "";
    metaValueInput.value = "";
    clearVerifiedOutput();
    renderUserMetadataList();
    refreshMetadataInspector();
    syncValidationState();
  });

  lsbDepthSelect.addEventListener("change", () => {
    lsbDepth = lsbDepthSelect.value === "2" ? 2 : 1;
    clearVerifiedOutput();
    maybeAutoAdjustPadding("carrier-or-mode-changed");
    syncAll();
  });

  placementModeSelect.addEventListener("change", () => {
    placementMode = placementModeSelect.value === "keyed" ? "keyed" : "standard";
    if (placementMode === "standard") {
      placementKeyInput.value = "";
    }
    clearVerifiedOutput();
    syncAll();
  });

  placementKeyInput.addEventListener("input", () => {
    clearVerifiedOutput();
    syncValidationState();
  });

  placementKeyToggleBtn.addEventListener("click", () => {
    const reveal = placementKeyInput.type === "password";
    placementKeyInput.type = reveal ? "text" : "password";
    placementKeyToggleBtn.setAttribute("aria-pressed", reveal ? "true" : "false");
    placementKeyToggleBtn.textContent = reveal ? "Hide" : "Show";
  });

  protocolVersionSelect.addEventListener("change", () => {
    protocolVersion = protocolVersionSelect.value === "v1" ? "v1" : "v2";
    if (!aeadUserSelected) {
      aeadSuite = protocolVersion === "v2" ? "aes-256-gcm" : "xchacha20-poly1305";
      aeadSelect.value = aeadSuite;
    }
    clearChildren(actionErrorWrap);
    clearVerifiedOutput();
    renderRecipientList();
    maybeAutoAdjustPadding("carrier-or-mode-changed");
    syncAll();
  });

  decoyEnabledCheckbox.addEventListener("change", () => {
    decoyEnabled = decoyEnabledCheckbox.checked;
    clearChildren(actionErrorWrap);
    clearChildren(decoyEventNoticeWrap);
    clearVerifiedOutput();
    syncAll();
  });

  minBucketSelect.addEventListener("change", () => {
    const parsed = Number(minBucketSelect.value);
    minSlotCapacityBytes = Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
    clearChildren(actionErrorWrap);
    clearVerifiedOutput();
    syncValidationState();
  });

  for (const radio of [radioDecoyNote, radioDecoyFile]) {
    radio.addEventListener("change", () => {
      if (!radio.checked) return;
      decoyReadGen++;
      decoyPayloadMode = radio.value === "decoy-file" ? "file" : "note";
      clearChildren(decoyEventNoticeWrap);
      clearVerifiedOutput();
      syncAll();
    });
  }

  decoyNoteTextarea.addEventListener("input", () => {
    decoyNoteText = decoyNoteTextarea.value;
    decoyNoteMetrics = measureUtf8String(decoyNoteText);
    clearVerifiedOutput();
    syncValidationState();
  });

  for (const radio of [radioProtPassword, radioProtRecipients, radioProtCombined]) {
    radio.addEventListener("change", () => {
      if (!radio.checked) return;
      protectionMode = radio.value as ProtectionMode;
      clearChildren(actionErrorWrap);
      clearVerifiedOutput();
      renderRecipientList();
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    });
  }

  argon2PresetSelect.addEventListener("change", () => {
    const val = argon2PresetSelect.value;
    if (val === "mobile-tor" || val === "standard" || val === "high") {
      argon2Preset = val;
    }
    clearVerifiedOutput();
    syncValidationState();
  });

  aeadSelect.addEventListener("change", () => {
    aeadUserSelected = true;
    aeadSuite = aeadSelect.value === "aes-256-gcm" ? "aes-256-gcm" : "xchacha20-poly1305";
    clearVerifiedOutput();
    syncValidationState();
  });

  paddingCheckbox.addEventListener("change", () => {
    if (protocolVersion === "v2") {
      paddingCheckbox.checked = true;
      return;
    }
    usePadding = paddingCheckbox.checked;
    paddingAutoNoticeText = null;
    clearVerifiedOutput();
    syncValidationState();
  });

  addRecipientBtn.addEventListener("click", () => {
    handleAddRecipientsFromInput();
  });

  recipientInput.addEventListener("input", () => {
    const trimmed = recipientInput.value.trim();
    clearChildren(recipientInputStatus);
    if (trimmed.length === 0) return;
    if (!trimmed.includes("\n") && !trimmed.includes(" ")) {
      const parsed = parsePublicKey(trimmed);
      if (parsed.ok) {
        recipientInputStatus.appendChild(
          el(
            "div",
            { class: "small" },
            createBadge("ok", "Valid Key"),
            " Fingerprint: ",
            el("span", { class: "mono" }, parsed.value.fingerprint),
            " — click Add Recipient Key(s) to include.",
          ),
        );
      }
    }
  });

  generateKeypairBtn.addEventListener("click", () => {
    wipeGeneratedKeyPair();
    clearChildren(backupStatusWrap);
    const kp = generateKeyPair();
    session.trackSecretBuffer(kp.privateKey);
    generatedKeyPair = kp;
    privateKeyRevealed = false;
    keypairCopyStatus.textContent = "New X25519 keypair generated locally in memory.";
    renderGeneratedKeyPair();
  });

  exportGekeyBtn.addEventListener("click", () => {
    void handleExportKeyBackup();
  });

  submitBtn.addEventListener("click", () => {
    void handleCreateEnvelope();
  });

  // =========================================================================
  // ENCRYPTED KEY BACKUP (.gekey) EXPORT FLOW
  // =========================================================================
  const handleExportKeyBackup = async (): Promise<void> => {
    if (!generatedKeyPair || backupBusy || progress.isRunning()) return;
    clearChildren(backupStatusWrap);

    const backupPw = gekeyPwField.getValue();
    const confirmPw = gekeyPwConfirmField.getValue();
    const pwRes = validatePasswordBytes(backupPw, { enforceCreateMinimum: true });
    if (!pwRes.ok) {
      backupStatusWrap.appendChild(createErrorNotice(pwRes.error, onHelp));
      return;
    }
    wipeBytes(pwRes.value);

    if (backupPw !== confirmPw) {
      backupStatusWrap.appendChild(
        createNotice("error", "Backup Password Mismatch", "Confirmation backup password does not match."),
      );
      return;
    }

    const targetKeyPair = generatedKeyPair;
    const myClearGen = clearGeneration;
    const activePreset: Argon2Preset = argon2Preset;
    const confirmed = await showConfirmDialog({
      title: "Encrypt Key Backup (.gekey)",
      message: "Encrypt your generated X25519 private key locally into a 103-byte GEKB v1 backup ready for download?",
      details: [
        `Public Key Fingerprint: ${targetKeyPair.fingerprint}`,
        `KDF Protection: ${formatArgon2Summary(ARGON2_PRESETS[activePreset].memoryKiB, ARGON2_PRESETS[activePreset].iterations)}`,
        "Filename: ghost-key-backup.gekey (103 B)",
        "Warning: Losing the backup password makes this .gekey file permanently unrecoverable.",
      ],
      confirmLabel: "Encrypt .gekey Backup",
      cancelLabel: "Cancel",
    });

    if (
      !confirmed ||
      generatedKeyPair !== targetKeyPair ||
      myClearGen !== clearGeneration ||
      backupBusy ||
      progress.isRunning()
    ) {
      return;
    }

    wipePendingKeyBackup();
    backupBusy = true;
    syncValidationState();
    const signal = backupProgress.start("Deriving key backup key with Argon2id...");

    try {
      const res = await workerClient.exportKeyBackup(
        targetKeyPair.privateKey,
        backupPw,
        activePreset,
        {
          signal,
          onProgress: (pct, stage) => {
            backupProgress.update(
              pct,
              stage === "kdf" ? "Deriving backup key with Argon2id..." : "Encrypting private key backup...",
            );
          },
        },
      );

      if (myClearGen !== clearGeneration || generatedKeyPair !== targetKeyPair) {
        if (res.ok) wipeBytes(res.value);
        return;
      }

      if (!res.ok) {
        backupProgress.finish();
        if (res.error.code === "CANCELLED") {
          backupStatusWrap.appendChild(
            createNotice("info", "Backup Cancelled", "Key backup export cancelled and local worker terminated."),
          );
        } else {
          backupStatusWrap.appendChild(createErrorNotice(res.error, onHelp));
        }
        return;
      }

      backupProgress.finish("Encrypted backup ready.");
      pendingKeyBackupFilename = sanitizeFilename("ghost-key-backup.gekey", "ghost-key-backup.gekey");
      session.trackSecretBuffer(res.value);
      pendingKeyBackupBytes = res.value;
      gekeyPwField.clear();
      gekeyPwConfirmField.clear();
      renderPendingKeyBackup();
    } finally {
      backupBusy = false;
      backupProgress.finish();
      syncValidationState();
    }
  };

  // =========================================================================
  // REQUEST BUILDERS (GENV v1 & GENV v2 DENIABLE)
  // =========================================================================
  const buildV1SealRequest = (): Result<{ readonly req: SealRequest; readonly ownedBuffers: Uint8Array[] }> => {
    const recipients: RecipientSpec[] = [];
    const ownedBuffers: Uint8Array[] = [];
    const activePreset: Argon2Preset = argon2Preset;

    if (protectionMode === "password" || protectionMode === "combined") {
      const pw = pwField.getValue();
      const pwConfirm = pwConfirmField.getValue();
      const pwRes = validatePasswordBytes(pw, { enforceCreateMinimum: true });
      if (!pwRes.ok) return pwRes;
      wipeBytes(pwRes.value);
      if (pw !== pwConfirm) {
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "PASSWORD_MISMATCH",
            message: "Confirmation password does not match encryption password.",
          },
        };
      }
      recipients.push({ type: "password", password: pw, preset: activePreset });
    }

    if (protectionMode === "recipients" || protectionMode === "combined") {
      const maxSlots = maxAllowedRecipients();
      if (addedRecipients.length === 0 || addedRecipients.length > maxSlots) {
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "INVALID_RECIPIENT_COUNT",
            message: `Provide between 1 and ${maxSlots} valid recipient public keys.`,
          },
        };
      }
      for (const rec of addedRecipients) {
        recipients.push({ type: "x25519", publicKey: rec.publicKey });
      }
    }

    if (payloadMode === "file") {
      if (!singleFile) {
        return {
          ok: false,
          error: { code: "MALFORMED_PAYLOAD", reason: "MISSING_FILE", message: "Select a file to encrypt first." },
        };
      }
      return {
        ok: true,
        value: {
          req: {
            kind: "file",
            payload: singleFile.bytes,
            filename: singleFile.filename,
            mimeType: singleFile.mimeType,
            aead: aeadSuite,
            padding: usePadding,
            recipients,
          },
          ownedBuffers,
        },
      };
    }

    if (payloadMode === "archive") {
      if (archiveFiles.length === 0) {
        return {
          ok: false,
          error: { code: "MALFORMED_PAYLOAD", reason: "EMPTY_ARCHIVE", message: "Add at least one file to the archive." },
        };
      }
      const entries: ArchiveFileEntry[] = archiveFiles.map((f) => ({
        filename: f.filename,
        mimeType: f.mimeType,
        bytes: f.bytes,
      }));
      return {
        ok: true,
        value: {
          req: {
            kind: "archive",
            archiveEntries: entries,
            aead: aeadSuite,
            padding: usePadding,
            recipients,
          },
          ownedBuffers,
        },
      };
    }

    const noteBytes = encodeUtf8Strict(noteText);
    if (noteBytes === null || noteBytes.byteLength === 0) {
      return {
        ok: false,
        error: { code: "MALFORMED_PAYLOAD", reason: "INVALID_NOTE_UTF8", message: "Enter a non-empty valid UTF-8 note." },
      };
    }
    ownedBuffers.push(noteBytes);
    return {
      ok: true,
      value: {
        req: {
          kind: "note",
          payload: noteBytes,
          filename: "note.txt",
          mimeType: "text/plain",
          aead: aeadSuite,
          padding: usePadding,
          recipients,
        },
        ownedBuffers,
      },
    };
  };

  const buildV2DeniableRequest = (): Result<{ readonly req: SealDeniableRequest; readonly ownedBuffers: Uint8Array[] }> => {
    const ownedBuffers: Uint8Array[] = [];
    const activePreset: Argon2Preset = argon2Preset;
    const nowMs = Date.now();

    let primaryPw: string | undefined;
    let primaryPwBytes: Uint8Array | null = null;
    if (protectionMode === "password" || protectionMode === "combined") {
      const pw = pwField.getValue();
      const pwConfirm = pwConfirmField.getValue();
      const pwRes = validatePasswordBytes(pw, { enforceCreateMinimum: true });
      if (!pwRes.ok) return pwRes;
      primaryPwBytes = pwRes.value;
      if (pw !== pwConfirm) {
        wipeBytes(primaryPwBytes);
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "PASSWORD_MISMATCH",
            message: "Confirmation password does not match encryption password.",
          },
        };
      }
      primaryPw = pw;
    }

    let primaryPubKeys: Uint8Array[] | undefined;
    if (protectionMode === "recipients" || protectionMode === "combined") {
      if (addedRecipients.length === 0 || addedRecipients.length > GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT) {
        wipeBytes(primaryPwBytes ?? undefined);
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "INVALID_RECIPIENT_COUNT",
            message: `GENV v2 supports between 1 and ${GENV_V2_MAX_HPKE_SLOTS_PER_COMPARTMENT} recipient public keys.`,
          },
        };
      }
      primaryPubKeys = addedRecipients.map((r) => r.publicKey);
    }

    const primaryPolicyRes = primaryPolicyControl.buildConfig(nowMs);
    if (!primaryPolicyRes.ok) {
      wipeBytes(primaryPwBytes ?? undefined);
      return primaryPolicyRes;
    }

    let primaryComp: DeniableCompartmentRequest;
    if (payloadMode === "file") {
      if (!singleFile) {
        wipeBytes(primaryPwBytes ?? undefined);
        return {
          ok: false,
          error: { code: "MALFORMED_PAYLOAD", reason: "MISSING_FILE", message: "Select a file to encrypt first." },
        };
      }
      primaryComp = {
        kind: "file",
        payload: singleFile.bytes,
        filename: singleFile.filename,
        mimeType: singleFile.mimeType,
        ...(primaryPw !== undefined ? { password: primaryPw } : {}),
        ...(primaryPubKeys !== undefined ? { x25519PublicKeys: primaryPubKeys } : {}),
        ...(primaryPolicyRes.value !== undefined ? { policy: primaryPolicyRes.value } : {}),
      };
    } else if (payloadMode === "archive") {
      if (archiveFiles.length === 0) {
        wipeBytes(primaryPwBytes ?? undefined);
        return {
          ok: false,
          error: { code: "MALFORMED_PAYLOAD", reason: "EMPTY_ARCHIVE", message: "Add at least one file to the archive." },
        };
      }
      primaryComp = {
        kind: "archive",
        archiveEntries: archiveFiles.map((f) => ({
          filename: f.filename,
          mimeType: f.mimeType,
          bytes: f.bytes,
        })),
        ...(primaryPw !== undefined ? { password: primaryPw } : {}),
        ...(primaryPubKeys !== undefined ? { x25519PublicKeys: primaryPubKeys } : {}),
        ...(primaryPolicyRes.value !== undefined ? { policy: primaryPolicyRes.value } : {}),
      };
    } else {
      const noteBytes = encodeUtf8Strict(noteText);
      if (noteBytes === null || noteBytes.byteLength === 0) {
        wipeBytes(primaryPwBytes ?? undefined);
        return {
          ok: false,
          error: { code: "MALFORMED_PAYLOAD", reason: "INVALID_NOTE_UTF8", message: "Enter a non-empty valid UTF-8 note." },
        };
      }
      ownedBuffers.push(noteBytes);
      primaryComp = {
        kind: "note",
        payload: noteBytes,
        filename: "note.txt",
        mimeType: "text/plain",
        ...(primaryPw !== undefined ? { password: primaryPw } : {}),
        ...(primaryPubKeys !== undefined ? { x25519PublicKeys: primaryPubKeys } : {}),
        ...(primaryPolicyRes.value !== undefined ? { policy: primaryPolicyRes.value } : {}),
      };
    }

    let decoyComp: DeniableCompartmentRequest | undefined;
    if (decoyEnabled) {
      const dpw = decoyPwField.getValue();
      const dpwConfirm = decoyPwConfirmField.getValue();
      const dpwRes = validatePasswordBytes(dpw, { enforceCreateMinimum: true });
      if (!dpwRes.ok) {
        wipeBytes(primaryPwBytes ?? undefined);
        for (const b of ownedBuffers) wipeBytes(b);
        return dpwRes;
      }
      const samePw =
        primaryPwBytes !== null &&
        primaryPwBytes.byteLength === dpwRes.value.byteLength &&
        constantTimeEqual(primaryPwBytes, dpwRes.value);
      wipeBytes(dpwRes.value);
      if (samePw) {
        wipeBytes(primaryPwBytes ?? undefined);
        for (const b of ownedBuffers) wipeBytes(b);
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "IDENTICAL_COMPARTMENT_PASSWORDS",
            message: "Primary and decoy passwords must be distinct.",
          },
        };
      }
      if (dpw !== dpwConfirm) {
        wipeBytes(primaryPwBytes ?? undefined);
        for (const b of ownedBuffers) wipeBytes(b);
        return {
          ok: false,
          error: {
            code: "INVALID_KEY",
            reason: "PASSWORD_MISMATCH",
            message: "Confirmation decoy password does not match.",
          },
        };
      }

      const decoyPolicyRes = decoyPolicyControl.buildConfig(nowMs);
      if (!decoyPolicyRes.ok) {
        wipeBytes(primaryPwBytes ?? undefined);
        for (const b of ownedBuffers) wipeBytes(b);
        return decoyPolicyRes;
      }

      if (decoyPayloadMode === "file") {
        if (!decoyFile) {
          wipeBytes(primaryPwBytes ?? undefined);
          for (const b of ownedBuffers) wipeBytes(b);
          return {
            ok: false,
            error: { code: "MALFORMED_PAYLOAD", reason: "MISSING_FILE", message: "Select a decoy file first." },
          };
        }
        decoyComp = {
          kind: "file",
          payload: decoyFile.bytes,
          filename: decoyFile.filename,
          mimeType: decoyFile.mimeType,
          password: dpw,
          ...(decoyPolicyRes.value !== undefined ? { policy: decoyPolicyRes.value } : {}),
        };
      } else {
        const dNoteBytes = encodeUtf8Strict(decoyNoteText);
        if (dNoteBytes === null || dNoteBytes.byteLength === 0) {
          wipeBytes(primaryPwBytes ?? undefined);
          for (const b of ownedBuffers) wipeBytes(b);
          return {
            ok: false,
            error: { code: "MALFORMED_PAYLOAD", reason: "INVALID_NOTE_UTF8", message: "Enter a non-empty valid UTF-8 decoy note." },
          };
        }
        ownedBuffers.push(dNoteBytes);
        decoyComp = {
          kind: "note",
          payload: dNoteBytes,
          filename: "note.txt",
          mimeType: "text/plain",
          password: dpw,
          ...(decoyPolicyRes.value !== undefined ? { policy: decoyPolicyRes.value } : {}),
        };
      }
    }

    wipeBytes(primaryPwBytes ?? undefined);

    return {
      ok: true,
      value: {
        req: {
          primary: primaryComp,
          ...(decoyComp !== undefined ? { decoy: decoyComp } : {}),
          ...(minSlotCapacityBytes !== undefined ? { minSlotCapacityBytes } : {}),
          aead: aeadSuite,
          kdfPreset: activePreset,
          nowMs,
        },
        ownedBuffers,
      },
    };
  };

  // --- Local Policy Registration (fail-closed, zero storage writes when never/timestamp-only) ---
  const commitSealedPolicies = (
    sealed: SealedDeniableEnvelope,
  ): Result<RegisteredPolicySummary | null> => {
    const registeredIds: string[] = [];
    let persistentDeviceKeys = 0;
    let sessionOnlyKeys = 0;
    let portableLedgers = 0;

    const rollback = (): void => {
      for (const id of registeredIds) {
        session.policyManager.removeUnpublishedPolicy(id);
      }
    };

    try {
      // 1. Register every device-bound (persistent or session-only) compartment DWK
      for (const reg of sealed.deviceKeyRegistrations) {
        const res = session.policyManager.registerSealedPolicy({
          policyIdHex: reg.policyIdHex,
          deviceKey: reg.deviceKey,
          expiresAtMs: reg.expiresAtMs,
          maxExtractions: reg.maxExtractions,
          isDeviceBound: true,
          expireOnSessionEnd: reg.expireOnSessionEnd,
        });
        if (!res.ok) {
          rollback();
          return res;
        }
        registeredIds.push(reg.policyIdHex);
        if (reg.expireOnSessionEnd) sessionOnlyKeys++;
        else persistentDeviceKeys++;
      }

      // 2. Register any portable policy with maxExtractions > 0 (zero storage access for never/timestamp-only!)
      const deviceBoundIdSet = new Set(sealed.deviceKeyRegistrations.map((r) => r.policyIdHex));
      for (const pol of sealed.createdPolicies as readonly AuthenticatedEnvelopePolicy[]) {
        if (pol.isDeviceBound || deviceBoundIdSet.has(pol.policyIdHex)) continue;
        if (pol.maxExtractions <= 0) continue;
        const res = session.policyManager.registerSealedPolicy({
          policyIdHex: pol.policyIdHex,
          expiresAtMs: pol.expiresAtMs,
          maxExtractions: pol.maxExtractions,
          isDeviceBound: false,
          expireOnSessionEnd: false,
        });
        if (!res.ok) {
          rollback();
          return res;
        }
        registeredIds.push(pol.policyIdHex);
        portableLedgers++;
      }

      if (registeredIds.length === 0) {
        return { ok: true, value: null };
      }

      return {
        ok: true,
        value: {
          count: registeredIds.length,
          persistentDeviceKeys,
          sessionOnlyKeys,
          portableLedgers,
          policyIds: registeredIds,
        },
      };
    } finally {
      for (const reg of sealed.deviceKeyRegistrations) {
        wipeBytes(reg.deviceKey);
      }
    }
  };

  // =========================================================================
  // VERIFIED OUTPUT RESULT RENDERING
  // =========================================================================
  const renderPolicyRegistrationRow = (summary: RegisteredPolicySummary | null): HTMLTableRowElement | null => {
    if (!summary) return null;
    const parts: string[] = [];
    if (summary.persistentDeviceKeys > 0) {
      parts.push(`${summary.persistentDeviceKeys} persistent local DWK${summary.persistentDeviceKeys === 1 ? "" : "s"}`);
    }
    if (summary.sessionOnlyKeys > 0) {
      parts.push(`${summary.sessionOnlyKeys} session-only RAM key${summary.sessionOnlyKeys === 1 ? "" : "s"}`);
    }
    if (summary.portableLedgers > 0) {
      parts.push(`${summary.portableLedgers} local extraction ledger${summary.portableLedgers === 1 ? "" : "s"}`);
    }

    const fullIdsText = summary.policyIds.join(", ");
    const copyIdStatus = el("span", {
      class: "small muted",
      role: "status",
      "aria-live": "polite",
    });
    const copyIdBtn = el(
      "button",
      { type: "button", class: "btn" },
      summary.policyIds.length === 1 ? "Copy Policy ID" : "Copy Policy IDs",
    );
    copyIdBtn.addEventListener("click", () => {
      void copyTextWithFallback(fullIdsText).then((copied) => {
        copyIdStatus.textContent = copied
          ? "Opaque Policy ID copied to clipboard."
          : "Clipboard unavailable — select and copy the Policy ID manually.";
      });
    });

    return buildKvRow(
      "Local Policy State",
      el(
        "div",
        { class: "stack" },
        el("div", undefined, parts.join(", ")),
        el(
          "div",
          { class: "row" },
          el("span", { class: "small muted" }, summary.policyIds.length === 1 ? "Policy ID:" : "Policy IDs:"),
          el("span", { class: "mono small" }, fullIdsText),
          copyIdBtn,
          copyIdStatus,
        ),
      ),
    );
  };

  const renderVerifiedResult = (): void => {
    clearChildren(resultWrap);
    if (!verifiedOutput) {
      resultWrap.hidden = true;
      return;
    }

    resultWrap.hidden = false;
    const output = verifiedOutput;

    const badgesRow = el(
      "div",
      { class: "row" },
      createBadge(
        "ok",
        output.kind === "carrier"
          ? "Verified Local Round-Trip"
          : `Structurally Verified (GENV v${output.inspection.version})`,
      ),
      createBadge(
        "info",
        output.kind === "carrier"
          ? `${output.format.toUpperCase()} (${output.format === "jpeg" ? "GEJ1" : "GES1"}) Carrier`
          : output.inspection.version === 2
            ? "GENV v2 Deniable"
            : "GENV v1 Envelope",
      ),
      output.kind === "carrier"
        ? createBadge("info", `GENV v${output.envelopeVersion}`)
        : null,
    );

    const card = el("div", { class: "card stack" }, badgesRow);

    if (output.kind === "genv") {
      const insp = output.inspection;
      const slotDescParts: string[] = [];
      if (insp.hasPasswordSlot) {
        slotDescParts.push(
          insp.passwordKdf
            ? formatArgon2Summary(insp.passwordKdf.memoryKiB, insp.passwordKdf.iterations)
            : "Password (Argon2id)",
        );
      }
      if (insp.recipientKeySlotCount > 0) {
        slotDescParts.push(
          `${insp.recipientKeySlotCount} X25519 HPKE slot${insp.recipientKeySlotCount === 1 ? "" : "s"}${insp.version === 2 ? "/compartment" : ""}`,
        );
      }

      card.appendChild(
        createNotice(
          "ok",
          "Envelope Created & Structurally Verified Locally",
          `The sealed GENV v${insp.version} container passed full local framing verification in the Web Worker and is ready for explicit download.`,
        ),
      );

      const policyRow = renderPolicyRegistrationRow(output.policySummary);
      const rows: (HTMLTableRowElement | null)[] = [
        buildKvRow("Format Version", `GENV v${insp.version}${insp.deniableFormat ? " (Fixed 2-Compartment)" : ""}`),
        buildKvRow("AEAD Cipher Suite", formatAeadName(insp.aead)),
        buildKvRow("Protection Slots", slotDescParts.join(" + ")),
        insp.slotCapacityBytes !== undefined
          ? buildKvRow("Compartment Bucket", `${formatBytes(insp.slotCapacityBytes)} per compartment (CSPRNG padded)`)
          : buildKvRow("Size-Bucket Padding", insp.padded ? "Enabled (CSPRNG)" : "Disabled"),
        buildKvRow(
          "Authenticated Chunks",
          `${insp.chunkCount} chunk${insp.chunkCount === 1 ? "" : "s"}${insp.version === 2 ? "/compartment" : ""} (${formatBytes(insp.chunkSizeBytes)} chunk size)`,
        ),
        policyRow,
        buildKvRow(
          "Total Output Size",
          `${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
        ),
      ];

      card.appendChild(el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)));

      // Optional local SVG QR export toggle for compact .genv outputs
      const compactB64 = bytesToBase64Url(output.bytes);
      if (compactB64.length <= MAX_QR_CHAR_LENGTH) {
        const qrPanel = el("div", { class: "stack", hidden: !qrOutputVisible });
        const qrToggleBtn = el(
          "button",
          {
            type: "button",
            class: "btn",
            "aria-pressed": qrOutputVisible ? "true" : "false",
          },
          qrOutputVisible ? "Hide Local SVG QR Code" : "Show Local SVG QR Code",
        );

        const syncQrPanel = (): void => {
          clearChildren(qrPanel);
          qrPanel.hidden = !qrOutputVisible;
          qrToggleBtn.setAttribute("aria-pressed", qrOutputVisible ? "true" : "false");
          qrToggleBtn.textContent = qrOutputVisible ? "Hide Local SVG QR Code" : "Show Local SVG QR Code";
          if (!qrOutputVisible) return;
          const qrRes = renderQrSvg(compactB64, "Compact encrypted GhostEnvelope QR code");
          if (qrRes.ok) {
            qrPanel.appendChild(el("div", { class: "qr-container" }, qrRes.value));
            qrPanel.appendChild(
              el(
                "span",
                { class: "small muted" },
                `Local SVG QR (${compactB64.length} base64url chars, generated offline with zero network calls).`,
              ),
            );
          }
        };

        qrToggleBtn.addEventListener("click", () => {
          qrOutputVisible = !qrOutputVisible;
          syncQrPanel();
        });
        syncQrPanel();
        card.appendChild(el("div", { class: "stack" }, el("div", { class: "row" }, qrToggleBtn), qrPanel));
      } else if (output.bytes.byteLength <= MAX_QR_CHAR_LENGTH) {
        card.appendChild(
          el(
            "p",
            { class: "small muted" },
            `Envelope is ${output.bytes.byteLength} B (${compactB64.length} base64url chars, above the ${MAX_QR_CHAR_LENGTH}-char local QR capacity). Download the .genv file below.`,
          ),
        );
      }
    } else {
      const res = output.embedResult;
      const fmtUpper = output.format.toUpperCase();
      const qualityLabel =
        res.qualityMetric.kind === "psnr-db" ? "PSNR (Visual Fidelity)" : "Modified DCT Coefficients";
      const qualityValue =
        res.qualityMetric.kind === "psnr-db"
          ? Number.isFinite(res.qualityMetric.value)
            ? `${res.qualityMetric.value.toFixed(2)} dB`
            : "∞ dB (no channel values altered)"
          : `${res.qualityMetric.value.toLocaleString()} luminance AC coefficients`;

      if (output.profileWarning) {
        card.appendChild(
          createNotice("warn", "Platform Recompression Warning", output.profileWarning, { live: false }),
        );
      }

      card.appendChild(
        createNotice(
          "warn",
          "Do Not Send Through Recompressing Platforms",
          [
            el(
              "p",
              undefined,
              `Share this ${fmtUpper} only as an unmodified file/document attachment (e.g., email attachment, archive, USB, or lossless file transfer). Messaging apps, social media, resizing, or format re-saving will destroy the hidden envelope.`,
            ),
            el(
              "div",
              { class: "row" },
              helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
              el("span", { class: "small" }, "Read recompression safety guidance"),
            ),
          ],
          { live: false },
        ),
      );

      // Safe before/after <img> previews (reuses carrierPreviewUrl; zero Canvas readback)
      if (carrierPreviewUrl && outputPreviewUrl) {
        const concealedPreviewHintId = "create-concealed-preview-hint";
        const concealedPreviewImg = el("img", {
          class: "preview-img",
          src: outputPreviewUrl,
          alt: `Concealed output ${fmtUpper} preview`,
          decoding: "async",
          draggable: "false",
          "aria-describedby": concealedPreviewHintId,
        });
        const markConservativelyDownloaded = (): void => {
          if (verifiedOutput === output) {
            output.downloaded = true;
          }
        };
        concealedPreviewImg.addEventListener("contextmenu", markConservativelyDownloaded);
        concealedPreviewImg.addEventListener("dragstart", markConservativelyDownloaded);

        card.appendChild(
          el(
            "div",
            { class: "grid-2" },
            el(
              "figure",
              { class: "stack" },
              el("figcaption", { class: "small muted" }, "Original Source Carrier"),
              el("img", {
                class: "preview-img",
                src: carrierPreviewUrl,
                alt: "Original source carrier preview",
                decoding: "async",
              }),
            ),
            el(
              "figure",
              { class: "stack" },
              el("figcaption", { class: "small muted" }, `Concealed Output ${fmtUpper}`),
              concealedPreviewImg,
              el(
                "span",
                { id: concealedPreviewHintId, class: "small muted" },
                "Preview only — use ",
                el("strong", undefined, "Download Protected File"),
                " below to save.",
              ),
            ),
          ),
        );
      }

      const policyRow = renderPolicyRegistrationRow(output.policySummary);
      const stegoSummary =
        output.format === "jpeg"
          ? `GEJ1 1-bit Y-AC DCT • ${output.placement === "keyed" ? "Keyed placement (placement key required to open)" : "Standard placement"}`
          : `GES1 ${output.lsbDepth}-bit RGB LSB • ${output.placement === "keyed" ? "Keyed placement (placement key required to open)" : "Standard placement"}`;

      const rows: (HTMLTableRowElement | null)[] = [
        buildKvRow("Local Round-Trip Verification", "Passed (re-decoded, extracted, and constant-time verified)"),
        buildKvRow("Output Format & Dimensions", `${fmtUpper} • ${res.width} × ${res.height} px`),
        buildKvRow(qualityLabel, qualityValue),
        buildKvRow(
          "Capacity Utilization",
          `${res.utilizationPercent.toFixed(2)}% (${formatBytes(res.embeddedBytes)} / ${formatBytes(res.maxCapacityBytes)})`,
        ),
        buildKvRow("Stego Settings", stegoSummary),
        policyRow,
        buildKvRow(
          `Output ${fmtUpper} File Size`,
          `${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
        ),
      ];

      card.appendChild(el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)));

      // Post-embed Metadata Inspector showing verified output metadata diff & warnings
      card.appendChild(
        renderMetadataInspector(res.metadataDiff, res.metadataWarnings, {
          title: "Verified Output Metadata Diff",
          subtitle: `Exact field-level metadata audit applied to the exported ${fmtUpper} file.`,
          disclosureNotice: NON_FABRICATION_NOTICE,
        }),
      );
    }

    // Explicit sanitized filename & confirmation-gated download
    const filenameInput = el("input", {
      id: "create-download-filename",
      type: "text",
      class: "input mono",
      value: output.defaultFilename,
      autocomplete: "off",
      spellcheck: "false",
    });
    const sanitizedPreview = el(
      "div",
      { class: "small muted", role: "status", "aria-live": "polite" },
      `Sanitized download filename: ${output.defaultFilename}`,
    );

    const resolveDownloadName = (): string => {
      if (output.kind === "carrier") {
        const profId: ProfileId = selectedProfileId !== "" ? selectedProfileId : "custom";
        return generateProfileFilename(profId, output.format, filenameInput.value.trim() || output.defaultFilename);
      }
      const sanitized = sanitizeFilename(filenameInput.value, output.defaultFilename);
      if (!sanitized.toLowerCase().endsWith(".genv")) {
        return sanitizeFilename(`${sanitized}.genv`, output.defaultFilename);
      }
      return sanitized;
    };

    filenameInput.addEventListener("input", () => {
      sanitizedPreview.textContent = `Sanitized download filename: ${resolveDownloadName()}`;
    });

    const downloadBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      "Download Protected File",
    );

    downloadBtn.addEventListener("click", () => {
      void (async () => {
        if (!verifiedOutput || verifiedOutput !== output) return;
        const myClearGen = clearGeneration;
        const safeName = resolveDownloadName();
        const details: string[] = [
          `Filename: ${safeName}`,
          `File Size: ${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
          "Recovery Notice: GhostEnvelope cannot recover lost passwords, private keys, deleted local device keys, or placement keys.",
        ];
        if (output.kind === "carrier") {
          details.push(
            "Carrier Notice: Share as an unmodified file/document — recompression or resizing destroys embedded data.",
          );
        }

        const confirmed = await showConfirmDialog({
          title: "Confirm Local File Download",
          message: "Save this locally verified protected file to your device?",
          details,
          confirmLabel: "Download File",
          cancelLabel: "Cancel",
        });

        if (!confirmed || myClearGen !== clearGeneration || verifiedOutput !== output) return;

        const mime =
          output.kind === "carrier" ? formatToMime(output.format) : "application/octet-stream";
        triggerLocalDownload(output.bytes, safeName, mime, session);
        output.downloaded = true;
      })();
    });

    card.appendChild(
      el(
        "div",
        { class: "field" },
        el("label", { for: "create-download-filename" }, "Download Filename (Sanitized)"),
        filenameInput,
        sanitizedPreview,
      ),
    );
    card.appendChild(el("div", { class: "row" }, downloadBtn));

    resultWrap.appendChild(card);
  };

  // =========================================================================
  // MAIN SEAL + VERIFY (+ OPTIONAL MULTI-CARRIER EMBED) + POLICY COMMIT
  // =========================================================================
  const appendPolicyCommitError = (error: GhostEnvelopeError): void => {
    actionErrorWrap.appendChild(createErrorNotice(error, onHelp));
    if (error.code === "STORAGE_UNAVAILABLE" || error.reason === "POLICY_RECORD_CORRUPTED") {
      const jumpBtn = el(
        "button",
        { type: "button", class: "btn btn-primary" },
        "Open Local Policy Manager",
      );
      jumpBtn.addEventListener("click", () => {
        session.navigateToPolicyManager();
      });
      actionErrorWrap.appendChild(el("div", { class: "row" }, jumpBtn));
    }
  };

  const handleCreateEnvelope = async (): Promise<void> => {
    if (progress.isRunning() || backupBusy) return;
    const myJobSeq = ++createJobSeq;
    clearChildren(actionErrorWrap);
    clearVerifiedOutput();

    const targetProtocol = protocolVersion;
    const targetOutputMode = outputMode;
    const targetCarrierFormat = carrierOutputFormat;
    const targetLsbDepth = lsbDepth;
    const targetPlacement = placementMode;
    const targetPlacementKey = placementMode === "keyed" ? placementKeyInput.value : undefined;
    const targetDecoyIncluded = targetProtocol === "v2" && decoyEnabled;
    const targetProfileWarning =
      selectedProfileId !== "" ? getCompatibilityProfile(selectedProfileId).uiWarning : undefined;
    const targetDefaultCarrierFilename = resolvePlannedCarrierFilename();

    // Pre-validate carrier options before paying Argon2id cost
    let carrierExportOpts: CarrierExportOptions | undefined;
    if (targetOutputMode === "png") {
      if (!carrierBytes || !carrierInspection) {
        actionErrorWrap.appendChild(
          createNotice("error", "Carrier Required", "Select or paste a valid PNG, JPEG, or BMP carrier image first."),
        );
        return;
      }
      const txRes = resolvePreEmbedTransform();
      if (!txRes.ok) {
        actionErrorWrap.appendChild(createErrorNotice(txRes.error, onHelp));
        return;
      }
      const metaPlanRes = buildMetadataExportPlan();
      if (!metaPlanRes.ok) {
        actionErrorWrap.appendChild(createErrorNotice(metaPlanRes.error, onHelp));
        return;
      }
      if (targetCarrierFormat === "jpeg") {
        const parsedQ = Number(jpegQualityInput.value);
        if (!Number.isSafeInteger(parsedQ) || parsedQ < 50 || parsedQ > 100) {
          actionErrorWrap.appendChild(
            createNotice("error", "Invalid JPEG Quality", "JPEG quality must be an integer between 50 and 100."),
          );
          return;
        }
        jpegQuality = parsedQ;
      }
      const includeJpegParams =
        targetCarrierFormat === "jpeg" &&
        (carrierInspection.format !== "jpeg" || txRes.value.hasCropOrResize || jpegEncodingCustomized);

      carrierExportOpts = {
        format: targetCarrierFormat,
        ...(targetCarrierFormat !== "jpeg" ? { lsbDepth: targetLsbDepth } : {}),
        ...(targetPlacement === "keyed" ? { placementKey: targetPlacementKey } : {}),
        ...(targetCarrierFormat === "png" ? { pngCompressionLevel } : {}),
        ...(includeJpegParams ? { jpegQuality, jpegSubsampling } : {}),
        ...(txRes.value.transform !== undefined ? { transform: txRes.value.transform } : {}),
        metadataPlan: metaPlanRes.value,
      };
    }

    const ownedNoteBuffers: Uint8Array[] = [];
    let v1Req: SealRequest | undefined;
    let v2Req: SealDeniableRequest | undefined;

    if (targetProtocol === "v2") {
      const reqRes = buildV2DeniableRequest();
      if (!reqRes.ok) {
        actionErrorWrap.appendChild(createErrorNotice(reqRes.error, onHelp));
        return;
      }
      v2Req = reqRes.value.req;
      ownedNoteBuffers.push(...reqRes.value.ownedBuffers);
    } else {
      const reqRes = buildV1SealRequest();
      if (!reqRes.ok) {
        actionErrorWrap.appendChild(createErrorNotice(reqRes.error, onHelp));
        return;
      }
      v1Req = reqRes.value.req;
      ownedNoteBuffers.push(...reqRes.value.ownedBuffers);
    }

    const myClearGen = clearGeneration;
    const myPayloadGen = payloadReadGen;
    const myDecoyGen = decoyReadGen;
    const myCarrierGen = carrierGen;
    const isStale = (): boolean =>
      myJobSeq !== createJobSeq ||
      myClearGen !== clearGeneration ||
      myPayloadGen !== payloadReadGen ||
      (targetDecoyIncluded && myDecoyGen !== decoyReadGen) ||
      (targetOutputMode === "png" && myCarrierGen !== carrierGen);

    const signal = progress.start(
      targetOutputMode === "png"
        ? `Step 1/2 — Encrypting ${targetProtocol.toUpperCase()} payload locally...`
        : `Encrypting ${targetProtocol.toUpperCase()} payload locally...`,
    );
    syncValidationState();

    let sealedBytes: Uint8Array | undefined;
    let sealedDeniableResult: SealedDeniableEnvelope | undefined;

    const wipePendingDeviceKeys = (): void => {
      if (!sealedDeniableResult) return;
      for (const reg of sealedDeniableResult.deviceKeyRegistrations) {
        wipeBytes(reg.deviceKey);
      }
    };

    try {
      // Step 1: Seal envelope in dedicated crypto Web Worker
      if (targetProtocol === "v2" && v2Req) {
        const sealRes = await workerClient.sealDeniable(v2Req, {
          signal,
          onProgress: (pct, stage) => {
            if (myJobSeq !== createJobSeq) return;
            if (targetOutputMode === "png") {
              progress.update(Math.round(pct * 0.55), friendlySealStage(stage, "Step 1/2 — "));
            } else {
              progress.update(Math.round(pct * 0.9), friendlySealStage(stage, ""));
            }
          },
        });

        for (const buf of ownedNoteBuffers) wipeBytes(buf);
        ownedNoteBuffers.length = 0;

        if (isStale()) {
          if (sealRes.ok) {
            wipeBytes(sealRes.value.bytes);
            for (const reg of sealRes.value.deviceKeyRegistrations) wipeBytes(reg.deviceKey);
          }
          return;
        }

        if (!sealRes.ok) {
          progress.finish();
          if (sealRes.error.code === "CANCELLED") {
            actionErrorWrap.appendChild(
              createNotice("info", "Operation Cancelled", "Encryption was cancelled and the local worker was terminated."),
            );
          } else {
            actionErrorWrap.appendChild(createErrorNotice(sealRes.error, onHelp));
          }
          return;
        }

        sealedDeniableResult = sealRes.value;
        sealedBytes = sealRes.value.bytes;
      } else if (v1Req) {
        const sealRes = await workerClient.sealEnvelope(v1Req, {
          signal,
          onProgress: (pct, stage) => {
            if (myJobSeq !== createJobSeq) return;
            if (targetOutputMode === "png") {
              progress.update(Math.round(pct * 0.55), friendlySealStage(stage, "Step 1/2 — "));
            } else {
              progress.update(Math.round(pct * 0.9), friendlySealStage(stage, ""));
            }
          },
        });

        for (const buf of ownedNoteBuffers) wipeBytes(buf);
        ownedNoteBuffers.length = 0;

        if (isStale()) {
          if (sealRes.ok) wipeBytes(sealRes.value);
          return;
        }

        if (!sealRes.ok) {
          progress.finish();
          if (sealRes.error.code === "CANCELLED") {
            actionErrorWrap.appendChild(
              createNotice("info", "Operation Cancelled", "Encryption was cancelled and the local worker was terminated."),
            );
          } else {
            actionErrorWrap.appendChild(createErrorNotice(sealRes.error, onHelp));
          }
          return;
        }

        sealedBytes = sealRes.value;
      }

      if (!sealedBytes || signal.aborted) {
        if (sealedBytes) wipeBytes(sealedBytes);
        sealedBytes = undefined;
        wipePendingDeviceKeys();
        if (myJobSeq === createJobSeq) {
          progress.finish();
        }
        return;
      }

      // Step 2a: Standard .genv mode -> verify outer framing in worker, then commit opt-in local policies
      if (targetOutputMode === "genv") {
        if (myJobSeq === createJobSeq) {
          progress.update(95, "Verifying sealed envelope structure locally...");
        }
        const inspectRes = await workerClient.inspectEnvelope(sealedBytes, { signal });

        if (isStale()) {
          wipeBytes(sealedBytes);
          sealedBytes = undefined;
          wipePendingDeviceKeys();
          return;
        }

        if (!inspectRes.ok) {
          wipeBytes(sealedBytes);
          sealedBytes = undefined;
          wipePendingDeviceKeys();
          progress.finish();
          if (inspectRes.error.code === "CANCELLED") {
            actionErrorWrap.appendChild(
              createNotice("info", "Operation Cancelled", "Verification was cancelled and temporary output was wiped."),
            );
          } else {
            actionErrorWrap.appendChild(createErrorNotice(inspectRes.error, onHelp));
          }
          return;
        }

        // Fail-closed local policy registration (never exposes download if STORAGE_UNAVAILABLE!)
        let policySummary: RegisteredPolicySummary | null = null;
        if (sealedDeniableResult) {
          const commitRes = commitSealedPolicies(sealedDeniableResult);
          sealedDeniableResult = undefined;
          if (!commitRes.ok) {
            wipeBytes(sealedBytes);
            sealedBytes = undefined;
            progress.finish();
            appendPolicyCommitError(commitRes.error);
            return;
          }
          policySummary = commitRes.value;
        }

        progress.finish("Envelope encrypted and verified.");
        session.trackSecretBuffer(sealedBytes);
        verifiedOutput = {
          kind: "genv",
          bytes: sealedBytes,
          inspection: inspectRes.value,
          defaultFilename: "envelope.genv",
          decoyIncluded: targetDecoyIncluded,
          policySummary,
          downloaded: false,
        };
        sealedBytes = undefined;
        renderVerifiedResult();
        return;
      }

      // Step 2b: Multi-Carrier mode -> embed sealed envelope via workerClient.embedCarrier + round-trip verify
      if (!carrierBytes || !carrierInspection || !carrierExportOpts) {
        wipeBytes(sealedBytes);
        sealedBytes = undefined;
        wipePendingDeviceKeys();
        if (myJobSeq === createJobSeq) {
          progress.finish();
        }
        actionErrorWrap.appendChild(
          createNotice("error", "Carrier Missing", "Carrier image is no longer loaded."),
        );
        return;
      }

      if (myJobSeq === createJobSeq) {
        progress.update(58, `Step 2/2 — Embedding encrypted envelope into ${targetCarrierFormat.toUpperCase()} carrier...`);
      }

      const embedRes = await workerClient.embedCarrier(carrierBytes, sealedBytes, carrierExportOpts, {
        signal,
        onProgress: (pct, stage) => {
          if (myJobSeq !== createJobSeq) return;
          progress.update(55 + Math.round(pct * 0.45), friendlyCarrierStage(stage, targetCarrierFormat));
        },
      });

      // Intermediate raw .genv bytes are no longer needed once embedding finishes
      wipeBytes(sealedBytes);
      sealedBytes = undefined;

      if (isStale()) {
        if (embedRes.ok) wipeBytes(embedRes.value.outputBytes);
        wipePendingDeviceKeys();
        return;
      }

      if (!embedRes.ok) {
        wipePendingDeviceKeys();
        progress.finish();
        if (embedRes.error.code === "CANCELLED") {
          actionErrorWrap.appendChild(
            createNotice("info", "Operation Cancelled", "Carrier embedding was cancelled and the local worker was terminated."),
          );
        } else {
          actionErrorWrap.appendChild(createErrorNotice(embedRes.error, onHelp));
        }
        return;
      }

      // Fail-closed local policy registration AFTER carrier embed succeeds (zero orphan keys!)
      let policySummary: RegisteredPolicySummary | null = null;
      if (sealedDeniableResult) {
        const commitRes = commitSealedPolicies(sealedDeniableResult);
        sealedDeniableResult = undefined;
        if (!commitRes.ok) {
          wipeBytes(embedRes.value.outputBytes);
          progress.finish();
          appendPolicyCommitError(commitRes.error);
          return;
        }
        policySummary = commitRes.value;
      }

      progress.finish(`${targetCarrierFormat.toUpperCase()} embedded and round-trip verified.`);
      revokeOutputPreviews();
      outputPreviewUrl = session.createTrackedObjectUrl(
        embedRes.value.outputBytes,
        formatToMime(embedRes.value.format),
      );

      session.trackSecretBuffer(embedRes.value.outputBytes);
      verifiedOutput = {
        kind: "carrier",
        format: embedRes.value.format,
        envelopeVersion: targetProtocol === "v2" ? 2 : 1,
        bytes: embedRes.value.outputBytes,
        embedResult: embedRes.value,
        lsbDepth: targetLsbDepth,
        placement: targetPlacement,
        defaultFilename: targetDefaultCarrierFilename,
        decoyIncluded: targetDecoyIncluded,
        profileWarning: targetProfileWarning,
        policySummary,
        downloaded: false,
      };
      renderVerifiedResult();
    } finally {
      if (sealedBytes) {
        wipeBytes(sealedBytes);
      }
      wipePendingDeviceKeys();
      for (const buf of ownedNoteBuffers) {
        wipeBytes(buf);
      }
      if (myJobSeq === createJobSeq) {
        progress.finish();
        syncValidationState();
      }
    }
  };

  // =========================================================================
  // SESSION SUBSCRIPTIONS (ADVANCED MODE + CLEAR SESSION)
  // =========================================================================
  session.trackViewUnsubscribe(
    session.subscribe(() => {
      if (session.getState().advancedMode === lastAdvancedMode) return;
      syncModeVisibility();
      if (outputMode === "png") {
        maybeAutoAdjustPadding("carrier-or-mode-changed");
      }
      syncValidationState();
    }),
  );

  session.trackViewUnsubscribe(
    session.onClear(() => {
      clearGeneration++;
      createJobSeq++;
      progress.reset();
      carrierInspectProgress.reset();
      backupProgress.reset();
      backupBusy = false;

      wipeSingleFile();
      wipeArchiveFiles();
      wipeDecoyFile();
      wipeCarrier();
      wipeGeneratedKeyPair();
      clearVerifiedOutput();

      // Reset modes and form controls
      protocolVersion = "v2";
      payloadMode = "file";
      outputMode = "genv";
      protectionMode = "password";
      aeadSuite = "aes-256-gcm";
      aeadUserSelected = false;
      argon2Preset = "standard";
      usePadding = true;
      paddingAutoNoticeText = null;

      decoyEnabled = false;
      decoyPayloadMode = "note";
      decoyNoteText = "";
      decoyNoteMetrics = measureUtf8String("");
      minSlotCapacityBytes = undefined;

      carrierOutputFormat = "png";
      selectedProfileId = "";
      customOutputFilename = "";
      outputFilenameUserEdited = false;
      lsbDepth = 1;
      placementMode = "standard";
      pngCompressionLevel = 6;
      jpegQuality = 92;
      jpegSubsampling = "4:2:0";
      jpegEncodingCustomized = false;
      preserveAspectRatio = true;
      cropEnabled = false;

      metadataMode = "strip-all";
      userMetadataFields = [];
      confirmedSensitiveKeys = new Set<string>();
      lastMetadataPlanError = null;
      lastAeadCompatShown = false;
      clearChildren(aeadCompatNoticeWrap);

      noteText = "";
      noteMetrics = measureUtf8String("");
      addedRecipients = [];

      protocolVersionSelect.value = "v2";
      radioPayloadFile.checked = true;
      radioPayloadArchive.checked = false;
      radioPayloadNote.checked = false;
      radioOutputGenv.checked = true;
      radioOutputPng.checked = false;
      radioProtPassword.checked = true;
      radioProtRecipients.checked = false;
      radioProtCombined.checked = false;
      decoyEnabledCheckbox.checked = false;
      minBucketSelect.value = "0";
      radioDecoyNote.checked = true;
      radioDecoyFile.checked = false;

      singleDropzone.reset();
      archiveDropzone.reset();
      decoyDropzone.reset();
      carrierDropzone.reset();
      noteTextarea.value = "";
      decoyNoteTextarea.value = "";
      noteMetaStatus.textContent = "0 characters (0 B) — Soft limit: 1 MiB, hard limit: 4 MiB.";
      pasteCarrierStatus.textContent = "";

      carrierFormatSelect.value = "png";
      exportProfileSelect.value = "";
      populateResolutionPresetsForProfile(undefined);
      outputFilenameInput.value = "";
      resizeWidthInput.value = "";
      resizeHeightInput.value = "";
      preserveAspectCheckbox.checked = true;
      cropEnabledCheckbox.checked = false;
      cropXInput.value = "0";
      cropYInput.value = "0";
      cropWInput.value = "";
      cropHInput.value = "";
      pngCompressionSelect.value = "6";
      jpegQualityInput.value = "92";
      jpegSubsamplingSelect.value = "4:2:0";

      metadataModeSelect.value = "strip-all";
      metadataDpiInput.value = "";
      metadataSrgbCheckbox.checked = true;
      metadataIdentityCheckbox.checked = true;
      metaKeyInput.value = "";
      metaValueInput.value = "";
      clearChildren(metaValidationWrap);
      clearChildren(profileInfoWrap);
      clearChildren(metaSuggestionsWrap);

      pwField.clear();
      pwConfirmField.clear();
      decoyPwField.clear();
      decoyPwConfirmField.clear();
      primaryPolicyControl.reset();
      decoyPolicyControl.reset();
      decoyPolicyDetails.open = false;

      recipientInput.value = "";
      clearChildren(recipientInputStatus);

      gekeyPwField.clear();
      gekeyPwConfirmField.clear();
      clearChildren(backupStatusWrap);
      keypairCopyStatus.textContent = "";
      keypairDetails.open = false;

      lsbDepthSelect.value = "1";
      placementModeSelect.value = "standard";
      placementKeyInput.value = "";
      placementKeyInput.type = "password";
      placementKeyToggleBtn.setAttribute("aria-pressed", "false");
      placementKeyToggleBtn.textContent = "Show";

      argon2PresetSelect.value = "standard";
      aeadSelect.value = "aes-256-gcm";
      paddingCheckbox.checked = true;
      advancedEncryptionDetails.open = session.getState().advancedMode;

      clearChildren(singleFileSummaryWrap);
      clearChildren(decoyFileSummaryWrap);
      clearChildren(decoyEventNoticeWrap);
      clearChildren(archiveListWrap);
      clearChildren(carrierStatusWrap);
      clearChildren(actionErrorWrap);
      clearChildren(payloadEventNoticeWrap);
      clearChildren(payloadFeedbackWrap);
      clearChildren(deniabilityWarningsWrap);
      renderUserMetadataList();
      renderGenuineRawSensitiveToggles();
      renderRecipientList();
      renderGeneratedKeyPair();
      refreshMetadataInspector();
      syncAll();
    }),
  );

  // Initial render pass
  renderProfileInfo();
  renderUserMetadataList();
  renderRecipientList();
  renderGeneratedKeyPair();
  refreshMetadataInspector();
  syncAll();

  return el(
    "div",
    { class: "stack" },
    header,
    payloadCard,
    outputCard,
    protectionCard,
    actionCard,
  );
}
