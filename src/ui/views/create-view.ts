/**
 * Create Protected Envelope view (Stream C1 / T-09).
 *
 * Supports:
 * - Payload Input: Single File, Multi-File Archive (GEAR v1), or Encrypted Note.
 * - Output Mode: Standard Encrypted Envelope (.genv) or Concealed PNG Carrier (GES1 .png).
 * - Protection Mode: Password (Argon2id), Recipient Public Key(s) (HPKE X25519),
 *   or Combined (Advanced mode), plus local X25519 Keypair Utility & .gekey backup.
 * - Worker-isolated sealing, mandatory local verification, safe before/after PNG previews,
 *   local SVG QR export, and explicit user-confirmed local download.
 *
 * Security invariants:
 * - Zero persistent storage, zero network calls, zero Canvas pixel readback,
 *   zero inline style attributes, zero dynamic HTML insertion.
 * - All secret inputs hardened with secretInputAttrs.
 * - Full wipe & URL revocation registered via session.onClear(...).
 */

import {
  generateKeyPair,
  parsePublicKey,
  validatePasswordBytes,
  type KeyPair,
  type ParsedPublicKey,
} from "../../crypto/index.js";
import {
  AEAD_TAG_BYTES,
  APP_PNG_LIMITS,
  ARGON2_BOUNDS,
  ARGON2_PRESETS,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_CHUNK_SIZE_EXP,
  DEFAULT_MAX_PAYLOAD_BYTES,
  GENV_HEADER_BASE_BYTES,
  KEY_COMMIT_BYTES,
  MAX_ARCHIVE_FILES,
  MAX_RECIPIENT_SLOTS,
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
  showConfirmDialog,
} from "../components/index.js";
import {
  clearChildren,
  el,
  helpButton,
  secretInputAttrs,
  triggerLocalDownload,
} from "../dom.js";
import { renderQrSvg } from "../qr.js";
import type { AppSession } from "../state.js";

// --- Domain types inferred cleanly from frozen worker client contract ---

type UnwrapResult<R> = Extract<R, { readonly ok: true }> extends { readonly value: infer T } ? T : never;
type SealRequest = Parameters<GhostEnvelopeWorkerClient["sealEnvelope"]>[0];
type RecipientSpec = SealRequest["recipients"][number];
type ArchiveFileEntry = NonNullable<SealRequest["archiveEntries"]>[number];
type EnvelopeInspection = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>>;
type PngCarrierInspection = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["inspectPngCarrier"]>>>;
type StegoEmbedOptions = NonNullable<Parameters<GhostEnvelopeWorkerClient["embedInPng"]>[2]>;
type StegoEmbedResult = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["embedInPng"]>>>;

type PayloadMode = "file" | "archive" | "note";
type OutputMode = "genv" | "png";
type ProtectionMode = "password" | "recipients" | "combined";
type PlacementMode = "standard" | "keyed";

interface LoadedFile {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

type VerifiedOutput =
  | {
      readonly kind: "genv";
      readonly bytes: Uint8Array;
      readonly inspection: EnvelopeInspection;
      readonly defaultFilename: string;
    }
  | {
      readonly kind: "png";
      readonly bytes: Uint8Array;
      readonly embedResult: StegoEmbedResult;
      readonly lsbDepth: 1 | 2;
      readonly placement: PlacementMode;
      readonly defaultFilename: string;
    };

const GEAR_HEADER_BYTES = 7;
const LARGE_PADDING_STEP = 65_536;
const SMALL_PADDING_DEFAULT_LIMIT_BYTES = 1_048_576; // 1 MiB
const NOTE_SOFT_LIMIT_BYTES = 1_048_576; // 1 MiB
const MAX_QR_CHAR_LENGTH = 213;

const PNG_COLOR_TYPE_LABELS: Readonly<Record<PngCarrierInspection["colorType"], string>> = {
  0: "Grayscale",
  2: "Truecolor (RGB)",
  3: "Indexed Palette",
  4: "Grayscale + Alpha",
  6: "Truecolor + Alpha (RGBA)",
};

function computeTargetPaddedSize(unpaddedBytes: number): number {
  for (let i = 0; i < PADDING_BUCKETS.length; i++) {
    const bucket = PADDING_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) return bucket;
  }
  return Math.ceil(unpaddedBytes / LARGE_PADDING_STEP) * LARGE_PADDING_STEP;
}

function utf8Length(text: string): number {
  const bytes = encodeUtf8Strict(text);
  return bytes ? bytes.byteLength : text.length * 3;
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

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function formatAeadName(aead: AeadSuite): string {
  return aead === "xchacha20-poly1305" ? "XChaCha20-Poly1305" : "AES-256-GCM";
}

function formatArgon2Summary(memoryKiB: number, iterations: number): string {
  const mib = Math.round(memoryKiB / 1024);
  return `Argon2id (${mib} MiB, ${iterations} iterations, p=1)`;
}

function friendlySealStage(stage: string, prefix: string): string {
  if (stage === "kdf") return `${prefix}Deriving encryption key with Argon2id...`;
  if (stage === "encrypt") return `${prefix}Encrypting authenticated chunks...`;
  if (stage === "inspect") return `${prefix}Verifying envelope structure...`;
  return `${prefix}Working locally...`;
}

function friendlyStegoStage(stage: string): string {
  if (stage === "decoding") return "Step 2/2 — Decoding PNG carrier locally...";
  if (stage === "embedding") return "Step 2/2 — Embedding encrypted envelope & stripping metadata...";
  if (stage === "verifying") return "Step 2/2 — Running mandatory local round-trip verification...";
  return "Step 2/2 — Processing PNG carrier...";
}

function buildKvRow(label: string, value: string | Node, monoValue = false): HTMLTableRowElement {
  return el(
    "tr",
    undefined,
    el("th", undefined, label),
    el("td", monoValue ? { class: "mono" } : undefined, value),
  );
}

export function renderCreateView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  // --- Mutable view-scoped state (ephemeral, zero persistence) ---
  let clearGeneration = 0;
  let payloadReadGen = 0;
  let carrierGen = 0;
  let lastAdvancedMode = session.getState().advancedMode;
  let payloadMode: PayloadMode = "file";
  let outputMode: OutputMode = "genv";
  let protectionMode: ProtectionMode = "password";
  let aeadSuite: AeadSuite = "xchacha20-poly1305";
  let argon2Preset: Argon2Preset = "standard";
  let usePadding = true;
  let paddingAutoNoticeText: string | null = null;
  let lsbDepth: 1 | 2 = 1;
  let placementMode: PlacementMode = "standard";

  let singleFile: LoadedFile | null = null;
  let archiveFiles: LoadedFile[] = [];
  let noteText = "";

  let carrierPngBytes: Uint8Array | null = null;
  let carrierInspection: PngCarrierInspection | null = null;
  let carrierInspectError: GhostEnvelopeError | null = null;
  let carrierInspecting = false;
  let carrierInspectAbort: AbortController | null = null;

  let addedRecipients: ParsedPublicKey[] = [];
  let generatedKeyPair: KeyPair | null = null;
  let privateKeyRevealed = false;
  let backupBusy = false;
  let pendingKeyBackupBytes: Uint8Array | null = null;
  let pendingKeyBackupFilename = "ghost-key-backup.gekey";

  let verifiedOutput: VerifiedOutput | null = null;
  let originalPreviewUrl: string | null = null;
  let outputPreviewUrl: string | null = null;
  let qrOutputVisible = false;

  // --- Cleanup helpers ---
  const revokePreviews = (): void => {
    session.revokeTrackedObjectUrl(originalPreviewUrl);
    originalPreviewUrl = null;
    session.revokeTrackedObjectUrl(outputPreviewUrl);
    outputPreviewUrl = null;
  };

  const clearVerifiedOutput = (): void => {
    if (verifiedOutput) {
      session.releaseSecretBuffer(verifiedOutput.bytes);
      verifiedOutput = null;
    }
    revokePreviews();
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

  const wipeCarrier = (): void => {
    carrierGen++;
    if (carrierInspectAbort) {
      carrierInspectAbort.abort();
      carrierInspectAbort = null;
    }
    carrierInspecting = false;
    if (carrierPngBytes) {
      session.releaseSecretBuffer(carrierPngBytes);
      carrierPngBytes = null;
    }
    carrierInspection = null;
    carrierInspectError = null;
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

  // --- Exact GENV v1 size estimator (matches src/envelope/seal.ts) ---
  const computePayloadEstimate = (): {
    readonly hasPayload: boolean;
    readonly rawPayloadBytes: number;
    readonly innerHeaderBytes: number;
    readonly unpaddedInnerBytes: number;
    readonly payloadError: string | null;
    readonly payloadWarning: string | null;
  } => {
    if (payloadMode === "file") {
      if (!singleFile) {
        return {
          hasPayload: false,
          rawPayloadBytes: 0,
          innerHeaderBytes: MIN_INNER_HEADER_BYTES,
          unpaddedInnerBytes: MIN_INNER_HEADER_BYTES,
          payloadError: null,
          payloadWarning: null,
        };
      }
      const rawLen = singleFile.bytes.byteLength;
      const innerHeaderBytes =
        MIN_INNER_HEADER_BYTES + utf8Length(singleFile.filename) + utf8Length(singleFile.mimeType);
      const errMsg =
        rawLen > DEFAULT_MAX_PAYLOAD_BYTES
          ? `File exceeds the ${formatBytes(DEFAULT_MAX_PAYLOAD_BYTES)} browser payload limit.`
          : null;
      return {
        hasPayload: true,
        rawPayloadBytes: rawLen,
        innerHeaderBytes,
        unpaddedInnerBytes: innerHeaderBytes + rawLen,
        payloadError: errMsg,
        payloadWarning: null,
      };
    }

    if (payloadMode === "archive") {
      if (archiveFiles.length === 0) {
        return {
          hasPayload: false,
          rawPayloadBytes: 0,
          innerHeaderBytes: MIN_INNER_HEADER_BYTES,
          unpaddedInnerBytes: MIN_INNER_HEADER_BYTES,
          payloadError: null,
          payloadWarning: null,
        };
      }
      let gearBytes = GEAR_HEADER_BYTES;
      for (const entry of archiveFiles) {
        gearBytes +=
          2 + utf8Length(entry.filename) + 2 + utf8Length(entry.mimeType) + 8 + entry.bytes.byteLength;
      }
      const innerHeaderBytes = MIN_INNER_HEADER_BYTES;
      let errMsg: string | null = null;
      if (archiveFiles.length > MAX_ARCHIVE_FILES) {
        errMsg = `Archive exceeds the maximum limit of ${MAX_ARCHIVE_FILES} files.`;
      } else if (gearBytes > DEFAULT_MAX_PAYLOAD_BYTES) {
        errMsg = `Multi-file archive (${formatBytes(gearBytes)}) exceeds the ${formatBytes(DEFAULT_MAX_PAYLOAD_BYTES)} browser payload limit.`;
      }
      return {
        hasPayload: true,
        rawPayloadBytes: gearBytes,
        innerHeaderBytes,
        unpaddedInnerBytes: innerHeaderBytes + gearBytes,
        payloadError: errMsg,
        payloadWarning: null,
      };
    }

    // Encrypted Note mode
    if (noteText.length === 0) {
      return {
        hasPayload: false,
        rawPayloadBytes: 0,
        innerHeaderBytes: MIN_INNER_HEADER_BYTES + utf8Length("note.txt") + utf8Length("text/plain"),
        unpaddedInnerBytes: MIN_INNER_HEADER_BYTES + utf8Length("note.txt") + utf8Length("text/plain"),
        payloadError: null,
        payloadWarning: null,
      };
    }
    const encoded = encodeUtf8Strict(noteText);
    if (encoded === null) {
      return {
        hasPayload: true,
        rawPayloadBytes: 0,
        innerHeaderBytes: MIN_INNER_HEADER_BYTES + utf8Length("note.txt") + utf8Length("text/plain"),
        unpaddedInnerBytes: MIN_INNER_HEADER_BYTES + utf8Length("note.txt") + utf8Length("text/plain"),
        payloadError: "Encrypted note contains invalid Unicode surrogate code units.",
        payloadWarning: null,
      };
    }
    const rawLen = encoded.byteLength;
    wipeBytes(encoded);
    const innerHeaderBytes =
      MIN_INNER_HEADER_BYTES + utf8Length("note.txt") + utf8Length("text/plain");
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
      innerHeaderBytes,
      unpaddedInnerBytes: innerHeaderBytes + rawLen,
      payloadError: errMsg,
      payloadWarning: warnMsg,
    };
  };

  const estimateEnvelopeBytes = (paddedFlag: boolean): {
    readonly totalBytes: number;
    readonly paddingBytes: number;
    readonly rawPayloadBytes: number;
    readonly hasPayload: boolean;
  } => {
    const payloadEst = computePayloadEstimate();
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
      rawPayloadBytes: payloadEst.rawPayloadBytes,
      hasPayload: payloadEst.hasPayload,
    };
  };

  const getActiveCarrierCapacity = (): number => {
    if (!carrierInspection) return 0;
    return lsbDepth === 2 ? carrierInspection.capacity2BitBytes : carrierInspection.capacity1BitBytes;
  };

  const maybeAutoAdjustPadding = (reason: "payload-changed" | "carrier-or-mode-changed"): void => {
    paddingAutoNoticeText = null;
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
      const cap = getActiveCarrierCapacity();
      const paddedEst = estimateEnvelopeBytes(true).totalBytes;
      const unpaddedEst = estimateEnvelopeBytes(false).totalBytes;
      if (paddedEst > cap && unpaddedEst <= cap) {
        usePadding = false;
        paddingCheckbox.checked = false;
        paddingAutoNoticeText =
          `Size-bucket padding was automatically unchecked because the padded envelope ` +
          `(${formatBytes(paddedEst)}) exceeds this PNG carrier's capacity (${formatBytes(cap)}), ` +
          `while the unpadded envelope (${formatBytes(unpaddedEst)}) fits.`;
      }
    }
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
        "Encrypt any file, multi-file archive, or secret note 100% locally — as a portable .genv container or concealed inside a lossless PNG carrier.",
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
    type: "radio",
    name: "create-payload-mode",
    value: "file",
    checked: true,
  });
  const radioPayloadArchive = el("input", {
    type: "radio",
    name: "create-payload-mode",
    value: "archive",
  });
  const radioPayloadNote = el("input", {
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
    el("label", { class: "radio-row" }, radioPayloadFile, "Single File"),
    el("label", { class: "radio-row" }, radioPayloadArchive, "Multi-File Archive (GEAR)"),
    el("label", { class: "radio-row" }, radioPayloadNote, "Encrypted Note"),
  );

  const payloadFeedbackWrap = el("div", { class: "stack" });
  const payloadEventNoticeWrap = el("div", { class: "stack" });

  // Single File panel
  const singleFileSummaryWrap = el("div", { class: "stack" });
  const singleDropzone = createDropzone({
    id: "create-single-file",
    label: "Choose a file to protect",
    hint: "Any file type up to 64 MiB default (128 MiB protocol hard ceiling). Filenames stay encrypted inside the authenticated innerHeader.",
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
    hint: `Select up to ${MAX_ARCHIVE_FILES} files (${formatBytes(DEFAULT_MAX_PAYLOAD_BYTES)} total). Filenames must be unique (case-insensitive) and remain encrypted inside the envelope.`,
    multiple: true,
    onFiles: (files) => {
      void handleArchiveFilesPicked(files);
    },
  });
  const archivePanel = el("div", { class: "stack", hidden: true }, archiveDropzone.element, archiveListWrap);

  // Encrypted Note panel
  const noteTextarea = el(
    "textarea",
    secretInputAttrs({
      id: "create-note-text",
      class: "textarea",
      rows: "6",
      placeholder: "Write or paste a confidential note (UTF-8). Autocomplete and spellcheck are disabled.",
    }),
  );
  const noteMetaStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  }, "0 characters (0 B) — Soft limit: 1 MiB, hard limit: 4 MiB.");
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
    "Original filenames and MIME types are stored exclusively inside the encrypted innerHeader and are never exposed in plaintext in the .genv outer header or PNG carrier.",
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
  // CARD 2: OUTPUT MODE CARD
  // =========================================================================
  const outputModeLabelId = "create-output-mode-label";
  const radioOutputGenv = el("input", {
    type: "radio",
    name: "create-output-mode",
    value: "genv",
    checked: true,
  });
  const radioOutputPng = el("input", {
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
      { class: "radio-row" },
      radioOutputGenv,
      el(
        "span",
        undefined,
        el("strong", undefined, "Standard Encrypted Envelope (.genv)"),
        " — Portable encrypted file; supports large files and archives up to 64 MiB.",
      ),
    ),
    el(
      "label",
      { class: "radio-row" },
      radioOutputPng,
      el(
        "span",
        undefined,
        el("strong", undefined, "Concealed Inside PNG Image (.png)"),
        " — Encrypts first, then embeds ciphertext into a lossless metadata-stripped PNG carrier (GES1).",
      ),
    ),
  );

  const carrierDropzone = createDropzone({
    id: "create-png-carrier",
    label: "Select lossless PNG carrier image",
    hint: `PNG images only (up to ${formatBytes(APP_PNG_LIMITS.maxFileBytes)}, ${APP_PNG_LIMITS.maxWidth}×${APP_PNG_LIMITS.maxHeight}, 16 Mpx). All ancillary metadata chunks are stripped on export.`,
    accept: "image/png,.png",
    multiple: false,
    onFiles: (files) => {
      void handleCarrierPicked(files);
    },
  });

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
    "aria-label": "Estimated PNG carrier capacity utilization",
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
        helpButton("help-size-capacity", "File-size and PNG carrier capacity limits", onHelp),
      ),
    ),
    capacityMeter,
    capacityDetailText,
    capacityWarningWrap,
  );

  // Advanced PNG stego options (visible in Advanced Mode)
  const lsbDepthSelect = el(
    "select",
    { id: "create-lsb-depth", class: "select" },
    el("option", { value: "1", selected: true }, "1-bit LSB (Default — lowest visual distortion)"),
    el("option", { value: "2" }, "2-bit LSB (High capacity — 2× payload space)"),
  );
  const placementModeSelect = el(
    "select",
    { id: "create-placement-mode", class: "select" },
    el("option", { value: "standard", selected: true }, "Standard Sequential Placement"),
    el("option", { value: "keyed" }, "Keyed Placement (ChaCha20 sparse pixel permutation)"),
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
      el("div", { class: "field" }, el("label", { for: "create-lsb-depth" }, "LSB Embedding Depth"), lsbDepthSelect),
      el("div", { class: "field" }, el("label", { for: "create-placement-mode" }, "Pixel Placement Mode"), placementModeSelect),
    ),
    placementKeyWrap,
  );

  const recompressionNotice = createNotice("warn", "Recompression & Messaging-App Warning", [
    el(
      "p",
      undefined,
      "Steganography hides ciphertext from casual inspection only — it does not guarantee undetectability against forensic steganalysis. Sharing the output PNG through social media, photo-compressing chat apps, resizing, JPEG/WebP conversion, or screenshots will permanently destroy the embedded envelope.",
    ),
    el(
      "div",
      { class: "row" },
      helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
      el("span", { class: "small" }, "Learn why image recompression destroys embedded data"),
    ),
  ]);

  const pngModePanel = el(
    "div",
    { class: "stack", hidden: true },
    carrierDropzone.element,
    carrierStatusWrap,
    capacityBox,
    advancedStegoWrap,
    recompressionNotice,
  );

  const outputCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Output Mode"),
      el(
        "div",
        { class: "row" },
        helpButton("help-steganography", "What steganography does and does not protect", onHelp),
        helpButton("help-hide-in-image", "How to hide an encrypted file inside a PNG image", onHelp),
        helpButton("help-size-capacity", "File-size and PNG carrier capacity limits", onHelp),
      ),
    ),
    el("div", { id: outputModeLabelId, class: "small muted" }, "Choose the output container format:"),
    outputModeGroup,
    pngModePanel,
  );

  // =========================================================================
  // CARD 3: PROTECTION MODE CARD
  // =========================================================================
  const protModeLabelId = "create-prot-mode-label";
  const radioProtPassword = el("input", {
    type: "radio",
    name: "create-prot-mode",
    value: "password",
    checked: true,
  });
  const radioProtRecipients = el("input", {
    type: "radio",
    name: "create-prot-mode",
    value: "recipients",
  });
  const radioProtCombined = el("input", {
    type: "radio",
    name: "create-prot-mode",
    value: "combined",
  });
  const radioProtCombinedLabel = el(
    "label",
    { class: "radio-row", hidden: !session.getState().advancedMode },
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
    el("label", { class: "radio-row" }, radioProtPassword, "Password (Argon2id)"),
    el("label", { class: "radio-row" }, radioProtRecipients, "Recipient Public Key(s) (HPKE X25519)"),
    radioProtCombinedLabel,
  );

  // Password section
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
      `Mobile / Tor Safer (${Math.round(ARGON2_PRESETS["mobile-tor"].memoryKiB / 1024)} MiB, ${ARGON2_PRESETS["mobile-tor"].iterations} iterations — faster without JIT)`,
    ),
    el(
      "option",
      { value: "standard", selected: true },
      `Standard (${Math.round(ARGON2_PRESETS.standard.memoryKiB / 1024)} MiB, ${ARGON2_PRESETS.standard.iterations} iterations — default)`,
    ),
    el(
      "option",
      { value: "high" },
      `High Security (${Math.round(ARGON2_PRESETS.high.memoryKiB / 1024)} MiB, ${ARGON2_PRESETS.high.iterations} iterations — stronger offline resistance)`,
    ),
  );

  const argon2PresetWrap = el(
    "div",
    { class: "field", hidden: !session.getState().advancedMode },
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
    {
      id: "create-recipient-input",
      class: "textarea mono",
      rows: "2",
      autocomplete: "off",
      spellcheck: "false",
      autocorrect: "off",
      autocapitalize: "off",
      placeholder: "Paste one or more gepub1... recipient public keys (separated by spaces or newlines)...",
    },
  );
  const addRecipientBtn = el("button", { type: "button", class: "btn" }, "Add Recipient Key(s)");
  const recipientInputStatus = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });
  const recipientListWrap = el("div", { class: "stack" });

  // Collapsible Local Keypair Utility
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
    keypairDetails,
  );

  // Advanced Encryption Options (AEAD suite + Size-bucket padding)
  const aeadSelect = el(
    "select",
    { id: "create-aead", class: "select" },
    el("option", { value: "xchacha20-poly1305", selected: true }, "XChaCha20-Poly1305 (Default — 192-bit nonce, constant-time pure-JS)"),
    el("option", { value: "aes-256-gcm" }, "AES-256-GCM (NIST standard AEAD)"),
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
      el(
        "div",
        { class: "field" },
        el("label", { for: "create-aead" }, "Payload AEAD Cipher Suite"),
        aeadSelect,
      ),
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
            "Enable CSPRNG size-bucket padding (obscures exact plaintext size)",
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
      el("h3", undefined, "3. Protection Mode"),
      el(
        "div",
        { class: "row" },
        helpButton("help-encryption", "What encryption protects", onHelp),
        helpButton("help-passwords", "Password security and Argon2id presets", onHelp),
        helpButton("help-recipient-keys", "Recipient public keys (gepub1 / gesec1)", onHelp),
        helpButton("help-fingerprints", "Key fingerprints and out-of-band verification", onHelp),
      ),
    ),
    el("div", { id: protModeLabelId, class: "small muted" }, "Choose how this envelope can be unlocked:"),
    protModeGroup,
    passwordSection,
    recipientSection,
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

  const maxAllowedRecipients = (): number =>
    protectionMode === "combined" ? MAX_RECIPIENT_SLOTS - 1 : MAX_RECIPIENT_SLOTS;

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
      });

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("td", { class: "mono" }, entry.filename),
          el("td", { class: "small muted" }, `${formatBytes(entry.bytes.byteLength)} (${entry.mimeType})`),
          el("td", undefined, rmBtn),
        ),
      );
    });

    archiveListWrap.appendChild(summaryRow);
    archiveListWrap.appendChild(
      el(
        "table",
        { class: "kv-table" },
        el(
          "thead",
          undefined,
          el("tr", undefined, el("th", undefined, "Encrypted Filename"), el("th", undefined, "Size / Type"), el("th", undefined, "Action")),
        ),
        tbody,
      ),
    );
  };

  const renderCarrierStatus = (): void => {
    clearChildren(carrierStatusWrap);

    if (carrierInspecting) {
      carrierStatusWrap.appendChild(
        createNotice("info", "Inspecting PNG Carrier", "Decoding and checking PNG structure & opaque-pixel capacity locally in Web Worker..."),
      );
      return;
    }

    if (carrierInspectError) {
      carrierStatusWrap.appendChild(createErrorNotice(carrierInspectError, onHelp));
      return;
    }

    if (!carrierInspection) return;

    const info = carrierInspection;
    const totalPixels = info.width * info.height;
    const opaquePct = totalPixels > 0 ? ((info.eligiblePixels / totalPixels) * 100).toFixed(1) : "0.0";
    const chunkSummary =
      info.ancillaryChunks.length === 0
        ? "None detected (clean PNG)"
        : info.ancillaryChunks
            .map((c) => `${c.type} (${formatBytes(c.byteLength)})`)
            .join(", ");

    const table = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        buildKvRow(
          "Carrier Dimensions",
          `${info.width} × ${info.height} px (${PNG_COLOR_TYPE_LABELS[info.colorType]}, ${info.bitDepth}-bit${info.interlaced ? ", Adam7 interlaced" : ""})`,
        ),
        buildKvRow(
          "Eligible Opaque Pixels",
          `${info.eligiblePixels.toLocaleString()} / ${totalPixels.toLocaleString()} (${opaquePct}%) — transparent pixels untouched`,
        ),
        buildKvRow(
          "1-bit LSB Capacity (Default)",
          `${formatBytes(info.capacity1BitBytes)} (${info.capacity1BitBytes.toLocaleString()} B)`,
        ),
        buildKvRow(
          "2-bit LSB Capacity (High)",
          `${formatBytes(info.capacity2BitBytes)} (${info.capacity2BitBytes.toLocaleString()} B)`,
        ),
        buildKvRow("Ancillary Chunks to Strip", chunkSummary),
      ),
    );

    const removeCarrierBtn = el("button", { type: "button", class: "btn btn-danger" }, "Remove Carrier");
    removeCarrierBtn.addEventListener("click", () => {
      wipeCarrier();
      carrierDropzone.reset();
      clearVerifiedOutput();
      renderCarrierStatus();
      syncAll();
    });

    carrierStatusWrap.appendChild(
      el(
        "div",
        { class: "card stack" },
        el(
          "div",
          { class: "card-title-row" },
          el("div", { class: "row" }, createBadge("ok", "Valid PNG Carrier"), el("strong", undefined, "Carrier Inspection")),
          removeCarrierBtn,
        ),
        table,
      ),
    );

    if (info.hasStandardStegoHeader) {
      carrierStatusWrap.appendChild(
        createNotice(
          "warn",
          "Existing Embedded Header Detected",
          "This PNG already appears to contain a GES1 steganographic header. Embedding a new envelope will overwrite its least-significant bits.",
        ),
      );
    }
  };

  const renderCapacityMeter = (): { readonly capacityExceeded: boolean } => {
    clearChildren(capacityBadgeWrap);
    clearChildren(capacityWarningWrap);

    const est = estimateEnvelopeBytes(usePadding);
    const activeCap = getActiveCarrierCapacity();

    if (!carrierInspection) {
      capacityMeter.value = 0;
      capacityBadgeWrap.appendChild(createBadge("info", "Awaiting PNG"));
      capacityDetailText.textContent =
        `Estimated encrypted envelope size: ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B` +
        `${est.paddingBytes > 0 ? `, includes ${formatBytes(est.paddingBytes)} padding` : ", unpadded"}). Select a PNG carrier to compute exact capacity.`;
      return { capacityExceeded: false };
    }

    if (activeCap <= 0) {
      capacityMeter.value = 100;
      capacityBadgeWrap.appendChild(createBadge("error", "No Opaque Capacity"));
      capacityDetailText.textContent =
        `Carrier has 0 usable payload bytes at ${lsbDepth}-bit LSB (requires > 32 opaque pixels).`;
      capacityWarningWrap.appendChild(
        createNotice(
          "error",
          "CAPACITY_EXCEEDED — No Usable Opaque Pixels",
          "This PNG carrier does not have enough fully opaque pixels (alpha = 255) to hold a GhostEnvelope. Select a larger opaque PNG or switch to Standard (.genv) mode.",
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
        `${lsbDepth}-bit carrier capacity: ${formatBytes(activeCap)} (${activeCap.toLocaleString()} B).`;

      const hints: string[] = [
        `Required: ${est.totalBytes.toLocaleString()} B; available at ${lsbDepth}-bit LSB: ${activeCap.toLocaleString()} B. GhostEnvelope never truncates encrypted payloads.`,
      ];
      const unpaddedEst = estimateEnvelopeBytes(false).totalBytes;
      if (usePadding && unpaddedEst <= activeCap) {
        hints.push("Unchecking size-bucket padding will allow this payload to fit.");
      }
      if (lsbDepth === 1 && est.totalBytes <= carrierInspection.capacity2BitBytes) {
        hints.push(
          `Switching to 2-bit LSB in Advanced mode provides ${formatBytes(carrierInspection.capacity2BitBytes)}, which fits this envelope.`,
        );
      }
      hints.push("Or choose a larger PNG carrier or switch to Standard Encrypted Envelope (.genv).");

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
      `Estimated envelope: ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B` +
      `${est.paddingBytes > 0 ? `, includes ${formatBytes(est.paddingBytes)} padding` : ", unpadded"}) ` +
      `of ${formatBytes(activeCap)} (${activeCap.toLocaleString()} B) at ${lsbDepth}-bit LSB.`;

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
          `Combined Password + Recipient mode allows at most ${maxSlots} recipient public keys (16 total slots including the password slot). Remove ${addedRecipients.length - maxSlots} key(s) to continue.`,
        ),
      );
    }

    recipientListWrap.appendChild(
      createNotice(
        "info",
        "Out-of-Band Fingerprint Verification",
        "Verify every recipient's 128-bit fingerprint over an independent trusted channel before encrypting. Envelope headers contain zero wire key identifiers.",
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
      });

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", undefined, `Recipient #${idx + 1}`),
          el(
            "td",
            undefined,
            el("div", { class: "mono" }, rec.fingerprint),
            el("div", { class: "mono small muted" }, rec.encoded),
          ),
          el("td", undefined, rmBtn),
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
      void copyTextToClipboard(kp.publicKeyEncoded).then((copied) => {
        keypairCopyStatus.textContent = copied
          ? "Public key (gepub1...) copied to clipboard."
          : "Clipboard unavailable — select and copy the public key manually.";
      });
    });

    const addSelfBtn = el("button", { type: "button", class: "btn" }, "Add to Recipients");
    addSelfBtn.addEventListener("click", () => {
      const parsed = parsePublicKey(kp.publicKeyEncoded);
      if (!parsed.ok) return;
      addParsedRecipients([parsed.value]);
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
        void copyTextToClipboard(kp.privateKeyEncoded).then((copied) => {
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

  const syncValidationState = (): void => {
    clearChildren(payloadFeedbackWrap);
    clearChildren(pwValidationWrap);

    const blockers: string[] = [];

    // 1. Payload checks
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

    // 2. Output / PNG carrier checks
    const est = estimateEnvelopeBytes(usePadding);
    paddingStatusText.textContent = usePadding
      ? `Active: adds ${formatBytes(est.paddingBytes)} (${est.paddingBytes.toLocaleString()} B) CSPRNG padding → estimated .genv size ${formatBytes(est.totalBytes)}.`
      : `Disabled: estimated .genv size ${formatBytes(est.totalBytes)} (${est.totalBytes.toLocaleString()} B).`;

    if (outputMode === "png") {
      const capState = renderCapacityMeter();
      if (carrierInspecting) {
        blockers.push("Wait for PNG carrier inspection to finish.");
      } else if (!carrierPngBytes || !carrierInspection || carrierInspectError) {
        blockers.push("Select a valid lossless PNG carrier image.");
      } else if (capState.capacityExceeded) {
        blockers.push("Envelope exceeds PNG carrier capacity (CAPACITY_EXCEEDED).");
      }

      if (placementMode === "keyed") {
        const keyCheck = validatePasswordBytes(placementKeyInput.value);
        if (!keyCheck.ok) {
          blockers.push("Enter a valid steganographic placement key (1–1024 UTF-8 bytes).");
        } else {
          wipeBytes(keyCheck.value);
        }
      }
    }

    // 3. Protection checks
    if (protectionMode === "password" || protectionMode === "combined") {
      const pw = pwField.getValue();
      const pwConfirm = pwConfirmField.getValue();
      const pwRes = validatePasswordBytes(pw, { enforceCreateMinimum: true });
      if (pwRes.ok) {
        wipeBytes(pwRes.value);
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

    // 4. Action button state & label
    submitBtn.textContent =
      outputMode === "png" ? "Encrypt & Embed in PNG" : "Encrypt & Create Envelope";

    const busy = progress.isRunning() || backupBusy;
    submitBtn.disabled = busy || blockers.length > 0;

    if (busy) {
      readinessStatus.textContent = "Local worker operation in progress...";
    } else if (blockers.length > 0) {
      readinessStatus.textContent = `Ready check: ${blockers[0]}`;
    } else {
      const modeSummary =
        outputMode === "png"
          ? `Concealed PNG (${lsbDepth}-bit LSB, ${placementMode})`
          : "Standard .genv envelope";
      readinessStatus.textContent =
        `Ready to create ${modeSummary} (~${formatBytes(est.totalBytes)}) using ${formatAeadName(aeadSuite)}.`;
    }

    syncBackupButtonState();
  };

  const syncModeVisibility = (): void => {
    singleFilePanel.hidden = payloadMode !== "file";
    archivePanel.hidden = payloadMode !== "archive";
    notePanel.hidden = payloadMode !== "note";

    pngModePanel.hidden = outputMode !== "png";

    passwordSection.hidden = protectionMode === "recipients";
    recipientSection.hidden = protectionMode === "password";

    const adv = session.getState().advancedMode;
    advancedStegoWrap.hidden = !adv;
    argon2PresetWrap.hidden = !adv;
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
  // EVENT HANDLERS
  // =========================================================================

  const handleSingleFilePicked = async (files: File[]): Promise<void> => {
    const file = files[0];
    if (!file) return;

    clearChildren(actionErrorWrap);
    clearChildren(payloadEventNoticeWrap);
    clearVerifiedOutput();

    if (file.size > DEFAULT_MAX_PAYLOAD_BYTES) {
      wipeSingleFile();
      singleDropzone.reset();
      renderSingleFileSummary();
      payloadEventNoticeWrap.appendChild(
        createNotice(
          "error",
          "File Too Large",
          `Selected file (${formatBytes(file.size)}) exceeds the ${formatBytes(DEFAULT_MAX_PAYLOAD_BYTES)} browser payload limit (128 MiB protocol hard ceiling).`,
        ),
      );
      syncValidationState();
      return;
    }

    const myPayloadGen = ++payloadReadGen;
    const myClearGen = clearGeneration;
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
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
        const buf = await item.file.arrayBuffer();
        const bytes = new Uint8Array(buf);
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

    if (file.size > APP_PNG_LIMITS.maxFileBytes) {
      carrierDropzone.reset();
      carrierInspectError = {
        code: "RESOURCE_LIMIT",
        reason: "FILE_TOO_LARGE",
        message: `PNG carrier (${formatBytes(file.size)}) exceeds the ${formatBytes(APP_PNG_LIMITS.maxFileBytes)} maximum file size limit.`,
      };
      renderCarrierStatus();
      syncAll();
      return;
    }

    const myCarrierGen = ++carrierGen;
    const myClearGen = clearGeneration;
    carrierInspecting = true;
    renderCarrierStatus();
    syncValidationState();

    try {
      let rawBytes: Uint8Array;
      try {
        const buf = await file.arrayBuffer();
        rawBytes = new Uint8Array(buf);
      } catch {
        if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration) return;
        carrierInspecting = false;
        carrierInspectAbort = null;
        carrierInspectError = {
          code: "MALFORMED_CARRIER",
          reason: "CARRIER_READ_FAILED",
          message: "Could not read the selected PNG carrier file locally.",
        };
        renderCarrierStatus();
        syncAll();
        return;
      }

      if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration) {
        wipeBytes(rawBytes);
        return;
      }

      if (outputMode !== "png") {
        wipeBytes(rawBytes);
        carrierDropzone.reset();
        return;
      }

      session.trackSecretBuffer(rawBytes);
      carrierPngBytes = rawBytes;
      const abortCtrl = new AbortController();
      carrierInspectAbort = abortCtrl;

      const res = await workerClient.inspectPngCarrier(rawBytes, {
        signal: abortCtrl.signal,
      });

      if (myCarrierGen !== carrierGen || myClearGen !== clearGeneration || abortCtrl.signal.aborted) {
        if (carrierPngBytes === rawBytes) {
          session.releaseSecretBuffer(carrierPngBytes);
          carrierPngBytes = null;
        } else {
          wipeBytes(rawBytes);
        }
        return;
      }

      carrierInspectAbort = null;
      carrierInspecting = false;

      if (!res.ok) {
        session.releaseSecretBuffer(carrierPngBytes);
        carrierPngBytes = null;
        carrierInspection = null;
        carrierInspectError = res.error;
        renderCarrierStatus();
        syncAll();
        return;
      }

      carrierInspection = res.value;
      carrierInspectError = null;
      renderCarrierStatus();
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    } finally {
      if (myCarrierGen === carrierGen) {
        const wasInspecting = carrierInspecting;
        carrierInspecting = false;
        carrierInspectAbort = null;
        if (wasInspecting && myClearGen === clearGeneration) {
          renderCarrierStatus();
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
    clearVerifiedOutput();
    const encoded = encodeUtf8Strict(noteText);
    const cpCount = Array.from(noteText).length;
    if (encoded === null) {
      noteMetaStatus.textContent = `${cpCount.toLocaleString()} characters — invalid Unicode surrogate detected.`;
    } else {
      const len = encoded.byteLength;
      wipeBytes(encoded);
      noteMetaStatus.textContent =
        `${cpCount.toLocaleString()} characters (${formatBytes(len)}) — Soft limit: 1 MiB, hard limit: 4 MiB.`;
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
      maybeAutoAdjustPadding("carrier-or-mode-changed");
      syncAll();
    });
  }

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
    aeadSuite = aeadSelect.value === "aes-256-gcm" ? "aes-256-gcm" : "xchacha20-poly1305";
    clearVerifiedOutput();
    syncValidationState();
  });

  paddingCheckbox.addEventListener("change", () => {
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
    const activePreset: Argon2Preset = session.getState().advancedMode ? argon2Preset : "standard";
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
  // MAIN SEAL + VERIFY (+ OPTIONAL PNG EMBED) WORKFLOW
  // =========================================================================
  const buildSealRequest = (): Result<SealRequest> => {
    const recipients: RecipientSpec[] = [];
    const activePreset: Argon2Preset = session.getState().advancedMode ? argon2Preset : "standard";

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
          error: {
            code: "MALFORMED_PAYLOAD",
            reason: "MISSING_FILE",
            message: "Select a file to encrypt first.",
          },
        };
      }
      return {
        ok: true,
        value: {
          kind: "file",
          payload: singleFile.bytes,
          filename: singleFile.filename,
          mimeType: singleFile.mimeType,
          aead: aeadSuite,
          padding: usePadding,
          recipients,
        },
      };
    }

    if (payloadMode === "archive") {
      if (archiveFiles.length === 0) {
        return {
          ok: false,
          error: {
            code: "MALFORMED_PAYLOAD",
            reason: "EMPTY_ARCHIVE",
            message: "Add at least one file to the multi-file archive.",
          },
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
          kind: "archive",
          archiveEntries: entries,
          aead: aeadSuite,
          padding: usePadding,
          recipients,
        },
      };
    }

    // Encrypted note
    const noteBytes = encodeUtf8Strict(noteText);
    if (noteBytes === null || noteBytes.byteLength === 0) {
      return {
        ok: false,
        error: {
          code: "MALFORMED_PAYLOAD",
          reason: "INVALID_NOTE_UTF8",
          message: "Enter a non-empty valid UTF-8 note.",
        },
      };
    }
    return {
      ok: true,
      value: {
        kind: "note",
        payload: noteBytes,
        filename: "note.txt",
        mimeType: "text/plain",
        aead: aeadSuite,
        padding: usePadding,
        recipients,
      },
    };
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
        output.kind === "png" ? "Verified Local Round-Trip" : "Structurally Verified (GENV v1)",
      ),
      createBadge("info", output.kind === "png" ? "GES1 PNG Carrier" : "GENV v1 Envelope"),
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
          `${insp.recipientKeySlotCount} X25519 HPKE recipient slot${insp.recipientKeySlotCount === 1 ? "" : "s"}`,
        );
      }

      card.appendChild(
        createNotice(
          "ok",
          "Envelope Created & Structurally Verified Locally",
          "The sealed GENV v1 container passed full local framing verification in the Web Worker and is ready for explicit download.",
        ),
      );

      card.appendChild(
        el(
          "table",
          { class: "kv-table" },
          el(
            "tbody",
            undefined,
            buildKvRow("Format Version", `GENV v${insp.version}`),
            buildKvRow("AEAD Cipher Suite", formatAeadName(insp.aead)),
            buildKvRow("Protection Slots", slotDescParts.join(" + ")),
            buildKvRow("Size-Bucket Padding", insp.padded ? "Enabled (CSPRNG)" : "Disabled"),
            buildKvRow(
              "Authenticated Chunks",
              `${insp.chunkCount} chunk${insp.chunkCount === 1 ? "" : "s"} (${formatBytes(insp.chunkSizeBytes)} chunk size)`,
            ),
            buildKvRow(
              "Total Output Size",
              `${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
            ),
          ),
        ),
      );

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
            `Envelope is ${output.bytes.byteLength} B (${compactB64.length} base64url chars, above the ${MAX_QR_CHAR_LENGTH}-byte local QR capacity). Download the .genv file below.`,
          ),
        );
      }
    } else {
      const res = output.embedResult;
      const psnrText = Number.isFinite(res.psnrDb)
        ? `${res.psnrDb.toFixed(2)} dB`
        : "∞ dB (no channel values altered)";
      const strippedText =
        res.strippedChunks.length > 0
          ? res.strippedChunks.join(", ")
          : "None (source PNG had no ancillary chunks)";

      card.appendChild(
        createNotice("warn", "Do Not Send Through Recompressing Platforms", [
          el(
            "p",
            undefined,
            "Share this PNG only as an unmodified file/document attachment (e.g., email attachment, archive, USB, or lossless file transfer). Messaging apps, social media, resizing, or JPEG/WebP conversion will destroy the hidden envelope.",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
            el("span", { class: "small" }, "Read recompression safety guidance"),
          ),
        ]),
      );

      // Safe before/after <img> previews (blob URLs tracked in session; zero Canvas readback)
      if (originalPreviewUrl && outputPreviewUrl) {
        card.appendChild(
          el(
            "div",
            { class: "grid-2" },
            el(
              "figure",
              { class: "stack" },
              el("figcaption", { class: "small muted" }, "Original Carrier PNG"),
              el("img", {
                class: "preview-img",
                src: originalPreviewUrl,
                alt: "Original PNG carrier preview",
              }),
            ),
            el(
              "figure",
              { class: "stack" },
              el("figcaption", { class: "small muted" }, "Concealed Output PNG (Metadata Stripped)"),
              el("img", {
                class: "preview-img",
                src: outputPreviewUrl,
                alt: "Concealed output PNG preview",
              }),
            ),
          ),
        );
      }

      card.appendChild(
        el(
          "table",
          { class: "kv-table" },
          el(
            "tbody",
            undefined,
            buildKvRow("Local Round-Trip Verification", "Passed (re-decoded, extracted, and byte-compared)"),
            buildKvRow(
              "Dimensions & Eligible Pixels",
              `${res.width} × ${res.height} px (${res.eligiblePixels.toLocaleString()} opaque pixels)`,
            ),
            buildKvRow("PSNR (Visual Fidelity)", psnrText),
            buildKvRow(
              "Capacity Utilization",
              `${res.utilizationPercent.toFixed(2)}% (${formatBytes(res.capacityUsedBytes)} / ${formatBytes(res.capacityMaxBytes)})`,
            ),
            buildKvRow(
              "Modified RGB Channels",
              `${res.modifiedChannels.toLocaleString()} / ${res.totalEligibleChannels.toLocaleString()}`,
            ),
            buildKvRow(
              "Stego Settings",
              `${output.lsbDepth}-bit LSB • ${output.placement === "keyed" ? "Keyed placement (placement key required to open)" : "Standard placement"}`,
            ),
            buildKvRow("Stripped Ancillary Chunks", strippedText),
            buildKvRow(
              "Output PNG File Size",
              `${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
            ),
          ),
        ),
      );
    }

    // Explicit neutral filename & confirmation-gated download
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
      const sanitized = sanitizeFilename(filenameInput.value, output.defaultFilename);
      const expectedExt = output.kind === "png" ? ".png" : ".genv";
      if (!sanitized.toLowerCase().endsWith(expectedExt)) {
        return sanitizeFilename(`${sanitized}${expectedExt}`, output.defaultFilename);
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
        const safeName = resolveDownloadName();
        const details: string[] = [
          `Filename: ${safeName}`,
          `File Size: ${formatBytes(output.bytes.byteLength)} (${output.bytes.byteLength.toLocaleString()} B)`,
          "Recovery Notice: GhostEnvelope cannot recover lost passwords, private keys, or placement keys.",
        ];
        if (output.kind === "png") {
          details.push(
            "Carrier Notice: Share as an unmodified file — recompression or resizing destroys embedded data.",
          );
        }

        const confirmed = await showConfirmDialog({
          title: "Confirm Local File Download",
          message: "Save this locally verified protected file to your device?",
          details,
          confirmLabel: "Download File",
          cancelLabel: "Cancel",
        });

        if (!confirmed || verifiedOutput !== output) return;

        const mime = output.kind === "png" ? "image/png" : "application/octet-stream";
        triggerLocalDownload(output.bytes, safeName, mime, session);
      })();
    });

    card.appendChild(
      el(
        "div",
        { class: "field" },
        el("label", { for: "create-download-filename" }, "Download Filename (Neutral Default)"),
        filenameInput,
        sanitizedPreview,
      ),
    );
    card.appendChild(el("div", { class: "row" }, downloadBtn));

    resultWrap.appendChild(card);
  };

  const handleCreateEnvelope = async (): Promise<void> => {
    if (progress.isRunning() || backupBusy) return;
    clearChildren(actionErrorWrap);
    clearVerifiedOutput();

    const reqRes = buildSealRequest();
    if (!reqRes.ok) {
      actionErrorWrap.appendChild(createErrorNotice(reqRes.error, onHelp));
      return;
    }

    const sealReq = reqRes.value;
    const ownsNoteBuffer = payloadMode === "note" && sealReq.payload !== undefined;
    const targetOutputMode = outputMode;
    const targetLsbDepth = lsbDepth;
    const targetPlacement = placementMode;
    const targetPlacementKey = placementMode === "keyed" ? placementKeyInput.value : undefined;

    if (targetOutputMode === "png" && (!carrierPngBytes || !carrierInspection)) {
      if (ownsNoteBuffer) wipeBytes(sealReq.payload);
      actionErrorWrap.appendChild(
        createNotice("error", "PNG Carrier Required", "Select a valid lossless PNG carrier image first."),
      );
      return;
    }

    const myClearGen = clearGeneration;
    const myPayloadGen = payloadReadGen;
    const myCarrierGen = carrierGen;
    const isStale = (): boolean =>
      myClearGen !== clearGeneration ||
      myPayloadGen !== payloadReadGen ||
      (targetOutputMode === "png" && myCarrierGen !== carrierGen);

    const signal = progress.start(
      targetOutputMode === "png"
        ? "Step 1/2 — Encrypting payload locally..."
        : "Encrypting payload locally...",
    );
    syncValidationState();

    let sealedBytes: Uint8Array | undefined;
    try {
      // Step 1: Seal GENV v1 envelope in dedicated crypto Web Worker.
      const sealRes = await workerClient.sealEnvelope(sealReq, {
        signal,
        onProgress: (pct, stage) => {
          if (targetOutputMode === "png") {
            progress.update(Math.round(pct * 0.55), friendlySealStage(stage, "Step 1/2 — "));
          } else {
            progress.update(Math.round(pct * 0.9), friendlySealStage(stage, ""));
          }
        },
      });

      if (ownsNoteBuffer) {
        wipeBytes(sealReq.payload);
      }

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
      if (signal.aborted) {
        wipeBytes(sealedBytes);
        progress.finish();
        return;
      }

      // Step 2a: Standard .genv mode -> verify envelope framing in worker.
      if (targetOutputMode === "genv") {
        progress.update(95, "Verifying sealed envelope structure locally...");
        const inspectRes = await workerClient.inspectEnvelope(sealedBytes, { signal });

        if (isStale()) {
          wipeBytes(sealedBytes);
          return;
        }

        if (!inspectRes.ok) {
          wipeBytes(sealedBytes);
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

        progress.finish("Envelope encrypted and verified.");
        session.trackSecretBuffer(sealedBytes);
        verifiedOutput = {
          kind: "genv",
          bytes: sealedBytes,
          inspection: inspectRes.value,
          defaultFilename: "envelope.genv",
        };
        sealedBytes = undefined;
        renderVerifiedResult();
        return;
      }

      // Step 2b: Concealed PNG mode -> embed sealed GENV into carrier + mandatory round-trip verify.
      if (!carrierPngBytes) {
        wipeBytes(sealedBytes);
        progress.finish();
        actionErrorWrap.appendChild(
          createNotice("error", "Carrier Missing", "PNG carrier is no longer loaded."),
        );
        return;
      }

      progress.update(58, "Step 2/2 — Embedding encrypted envelope into PNG carrier...");
      const embedOpts: StegoEmbedOptions =
        targetPlacement === "keyed"
          ? { lsbDepth: targetLsbDepth, placement: "keyed", placementKey: targetPlacementKey }
          : { lsbDepth: targetLsbDepth, placement: "standard" };

      const embedRes = await workerClient.embedInPng(carrierPngBytes, sealedBytes, embedOpts, {
        signal,
        onProgress: (pct, stage) => {
          progress.update(55 + Math.round(pct * 0.45), friendlyStegoStage(stage));
        },
      });

      // Sealed intermediate envelope is no longer needed once embedding completes.
      wipeBytes(sealedBytes);
      sealedBytes = undefined;

      if (isStale()) {
        if (embedRes.ok) wipeBytes(embedRes.value.outputPng);
        return;
      }

      if (!embedRes.ok) {
        progress.finish();
        if (embedRes.error.code === "CANCELLED") {
          actionErrorWrap.appendChild(
            createNotice("info", "Operation Cancelled", "PNG embedding was cancelled and the local worker was terminated."),
          );
        } else {
          actionErrorWrap.appendChild(createErrorNotice(embedRes.error, onHelp));
        }
        return;
      }

      progress.finish("PNG embedded and round-trip verified.");
      revokePreviews();
      if (carrierPngBytes) {
        originalPreviewUrl = session.createTrackedObjectUrl(carrierPngBytes, "image/png");
      }
      outputPreviewUrl = session.createTrackedObjectUrl(embedRes.value.outputPng, "image/png");

      session.trackSecretBuffer(embedRes.value.outputPng);
      verifiedOutput = {
        kind: "png",
        bytes: embedRes.value.outputPng,
        embedResult: embedRes.value,
        lsbDepth: targetLsbDepth,
        placement: targetPlacement,
        defaultFilename: "carrier.png",
      };
      renderVerifiedResult();
    } finally {
      if (sealedBytes) {
        wipeBytes(sealedBytes);
      }
      if (ownsNoteBuffer) {
        wipeBytes(sealReq.payload);
      }
      progress.finish();
      syncValidationState();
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
      progress.reset();
      backupProgress.reset();
      backupBusy = false;

      wipeSingleFile();
      wipeArchiveFiles();
      wipeCarrier();
      wipeGeneratedKeyPair();
      clearVerifiedOutput();

      // Reset modes and form controls
      payloadMode = "file";
      outputMode = "genv";
      protectionMode = "password";
      aeadSuite = "xchacha20-poly1305";
      argon2Preset = "standard";
      usePadding = true;
      paddingAutoNoticeText = null;
      lsbDepth = 1;
      placementMode = "standard";
      noteText = "";
      addedRecipients = [];

      radioPayloadFile.checked = true;
      radioPayloadArchive.checked = false;
      radioPayloadNote.checked = false;
      radioOutputGenv.checked = true;
      radioOutputPng.checked = false;
      radioProtPassword.checked = true;
      radioProtRecipients.checked = false;
      radioProtCombined.checked = false;

      singleDropzone.reset();
      archiveDropzone.reset();
      carrierDropzone.reset();
      noteTextarea.value = "";
      noteMetaStatus.textContent = "0 characters (0 B) — Soft limit: 1 MiB, hard limit: 4 MiB.";

      pwField.clear();
      pwConfirmField.clear();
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
      aeadSelect.value = "xchacha20-poly1305";
      paddingCheckbox.checked = true;
      advancedEncryptionDetails.open = session.getState().advancedMode;

      clearChildren(singleFileSummaryWrap);
      clearChildren(archiveListWrap);
      clearChildren(carrierStatusWrap);
      clearChildren(actionErrorWrap);
      clearChildren(payloadEventNoticeWrap);
      clearChildren(payloadFeedbackWrap);
      renderRecipientList();
      renderGeneratedKeyPair();
      syncAll();
    }),
  );

  // Initial render pass
  renderRecipientList();
  renderGeneratedKeyPair();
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
