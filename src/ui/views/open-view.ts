/**
 * Open Encrypted Envelope view (`.genv` v1/v2 containers and concealed PNG, JPEG, or BMP carriers).
 *
 * Security invariants:
 * - Magic-byte auto-detection (`GENV` v1/v2, PNG/BMP/JPEG via `detectCarrierFormat`, `GEKB`, WebP guidance).
 * - Pre-crypto outer inspection before credential entry; all crypto/carrier work in Web Workers.
 * - Zero unauthenticated plaintext release (`authenticated === true` required).
 * - Evaluates v2 expiration & device-bound policy hooks inside the worker RPC before releasing plaintext.
 * - Never labels a decrypted message as "Decoy" or reveals any compartment index.
 * - Live cross-tab revocation/key-deletion listener immediately wipes unlocked plaintext and previews.
 * - Zero active content rendering (no HTML/SVG/PDF/script execution; text strictly via textContent).
 * - Zero automatic downloads; every export requires explicit click + `showConfirmDialog` + `sanitizeFilename`.
 * - Zero automatic clipboard access; clipboard paste/copy runs only on explicit user gesture.
 * - Auto-GhostPay cross-view safety inspection with mandatory trust disclosure (M-08).
 * - Full memory zeroization, active job cancellation, and UI reset on `session.onClear`.
 */

import {
  detectCarrierFormat,
  type CarrierExtractResult,
  type CarrierInspection,
  type QualifiedCarrierFormat,
} from "../../carriers/index.js";
import { parsePrivateKey, type KeyPair } from "../../crypto/index.js";
import {
  GHOSTPAY_TRUST_BADGES,
  GHOSTPAY_TRUST_DISCLOSURE,
  type GhostPayInspection,
} from "../../ghostpay/index.js";
import { isNonZeroPolicyIdHex, type OpenedPolicySummary } from "../../policy/index.js";
import {
  APP_BMP_LIMITS,
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  GEKB_MAGIC,
  GENV_MAGIC,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  decodeUtf8Strict,
  formatBytes,
  formatHexPreview,
  sanitizeFilename,
  sanitizeMimeType,
  wipeBytes,
  type PayloadKind,
  type Result,
} from "../../shared/index.js";
import {
  workerClient,
  type GhostEnvelopeWorkerClient,
} from "../../workers/index.js";
import {
  createBadge,
  createDropzone,
  createErrorNotice,
  createNotice,
  createPasswordField,
  createProgressController,
  showConfirmDialog,
  type NoticeKind,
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
import type { AppSession } from "../state.js";

export interface OpenViewOptions {
  readonly standalone?: boolean;
}

type UnwrapOk<T> = T extends Promise<Result<infer U>> ? U : never;
type EnvelopeInspection = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>;
type OpenedEnvelope = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["openEnvelope"]>>;
type UnlockCredential = Parameters<GhostEnvelopeWorkerClient["openEnvelope"]>[1];

type DetectedFileKind = "genv" | QualifiedCarrierFormat | "gekb" | "webp" | "unknown";
type UnlockMethod = "password" | "x25519";

const MAX_INPUT_FILE_BYTES = HARD_MAX_PAYLOAD_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES;
const MAX_SAFE_TEXT_PREVIEW_BYTES = 65_536; // 64 KiB cap for inert plain-text preview
const MAX_KEY_BACKUP_BYTES = 65_536;

const CARRIER_FORMAT_LABELS: Readonly<Record<QualifiedCarrierFormat, string>> = {
  png: "PNG",
  bmp: "BMP",
  jpeg: "JPEG",
};

const CARRIER_MAX_FILE_BYTES: Readonly<Record<QualifiedCarrierFormat, number>> = {
  png: APP_PNG_LIMITS.maxFileBytes,
  bmp: APP_BMP_LIMITS.maxFileBytes,
  jpeg: APP_JPEG_LIMITS.maxFileBytes,
};

const PAYLOAD_KIND_LABELS: Readonly<Record<PayloadKind, string>> = {
  file: "File (0x01)",
  note: "Encrypted Note (0x02)",
  archive: "Multi-File Archive — GEAR v1 (0x03)",
  "ghostpay-payment-request": "GhostPay Payment Request (0x04)",
  "ghostpay-receipt": "GhostPay Signed Receipt (0x05)",
};

const WORKER_STAGE_LABELS: Readonly<Record<string, string>> = {
  kdf: "Deriving key with Argon2id...",
  decrypt: "Authenticating and decrypting chunks...",
  inspect: "Inspecting envelope structure...",
  verify: "Verifying integrity...",
  decoding: "Decoding image carrier...",
  extracting: "Extracting embedded envelope from carrier...",
};

function matchesPrefix(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.byteLength < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function detectFileMagic(bytes: Uint8Array): DetectedFileKind {
  if (matchesPrefix(bytes, GENV_MAGIC)) return "genv";
  if (matchesPrefix(bytes, GEKB_MAGIC)) return "gekb";
  const carrier = detectCarrierFormat(bytes);
  if (carrier !== null) return carrier;
  if (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "webp";
  }
  return "unknown";
}

function formatWorkerStage(stage: string, percent: number): string {
  const label = WORKER_STAGE_LABELS[stage] ?? "Processing locally...";
  return `${label} (${Math.round(percent)}%)`;
}

function formatAeadLabel(aead: EnvelopeInspection["aead"]): string {
  return aead === "xchacha20-poly1305" ? "XChaCha20-Poly1305 (0x01)" : "AES-256-GCM (0x02)";
}

function defaultFallbackFilename(kind: PayloadKind): string {
  switch (kind) {
    case "note":
      return "decrypted-note.txt";
    case "ghostpay-payment-request":
      return "ghostpay-request.gpr.json";
    case "ghostpay-receipt":
      return "ghostpay-receipt.json";
    case "archive":
      return "decrypted-archive.gear";
    case "file":
    default:
      return "decrypted-file.bin";
  }
}

function buildKvRow(key: string, value: string | Node, mono = false): HTMLTableRowElement {
  const td = el("td", mono ? { class: "mono" } : undefined, value);
  return el("tr", undefined, el("th", { scope: "row" }, key), td);
}

function mapGhostPaySeverity(severity: "danger" | "warning" | "success" | "neutral"): NoticeKind {
  switch (severity) {
    case "danger":
      return "error";
    case "warning":
      return "warn";
    case "success":
      return "ok";
    case "neutral":
      return "info";
  }
}

function formatUtcTimestamp(unixSeconds: number): string {
  const d = new Date(unixSeconds * 1000);
  if (Number.isNaN(d.getTime())) return String(unixSeconds);
  return d.toISOString().replace("T", " ").replace(".000Z", " UTC");
}

function formatUtcMillis(epochMs: number): string {
  const d = new Date(epochMs);
  if (Number.isNaN(d.getTime())) return String(epochMs);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function formatCarrierExtractionScheme(meta: Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode">): string {
  const modeLabel = meta.placementMode === "keyed" ? "Keyed placement" : "Standard placement";
  const unitLabel = meta.format === "jpeg" ? "1-bit AC DCT (GEJ1)" : `${meta.bitsPerUnit}-bit LSB (GES1)`;
  return `${modeLabel} (${unitLabel})`;
}

function summarizeCarrierMetadata(info: CarrierInspection): string {
  if (info.metadataSummary.length === 0) {
    return "None (metadata stripped)";
  }
  const sensitiveCount = info.metadataSummary.filter((f) => f.sensitive).length;
  return sensitiveCount > 0
    ? `${info.metadataSummary.length} field(s) detected (${sensitiveCount} privacy-sensitive)`
    : `${info.metadataSummary.length} field(s) detected`;
}

function sliceUtf8Prefix(bytes: Uint8Array, maxBytes: number): Uint8Array {
  if (bytes.byteLength <= maxBytes) return bytes;
  let end = maxBytes;
  // Walk back past any UTF-8 continuation bytes (10xxxxxx) so we land on a character boundary
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) {
    end--;
  }
  return bytes.subarray(0, end);
}

export function renderOpenView(session: AppSession, options: OpenViewOptions = {}): HTMLElement {
  const standalone = options.standalone === true;
  const onHelp: ((anchor: string) => void) | undefined = standalone
    ? undefined
    : (anchor: string): void => {
        session.navigateToHelp(anchor);
      };

  // --- Ephemeral local view state (all wiped on Clear Session or file replacement) ---
  let jobSeq = 0;
  let activeBackgroundAbort: AbortController | null = null;
  let carrierBytes: Uint8Array | null = null;
  let carrierFormat: QualifiedCarrierFormat | null = null;
  let extractedMeta: Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode"> | null = null;
  let envelopeBytes: Uint8Array | null = null;
  let envelopeInspection: EnvelopeInspection | null = null;
  let parsedKeyPair: KeyPair | null = null;
  let keyBackupBytes: Uint8Array | null = null;
  let keyBackupName = "";
  let currentOpened: OpenedEnvelope | null = null;
  let currentGhostPayRaw: Uint8Array | null = null;
  let unlockMethod: UnlockMethod = "password";
  let handlingOwnPolicyAction = false;

  const abortBackgroundJobs = (): void => {
    if (activeBackgroundAbort) {
      activeBackgroundAbort.abort();
      activeBackgroundAbort = null;
    }
  };

  const wipeOpenedState = (): void => {
    if (currentOpened) {
      session.releaseSecretBuffer(currentOpened.payload);
      if (currentOpened.archiveEntries) {
        for (const entry of currentOpened.archiveEntries) {
          session.releaseSecretBuffer(entry.bytes);
        }
      }
      currentOpened = null;
    }
    if (currentGhostPayRaw) {
      session.releaseSecretBuffer(currentGhostPayRaw);
      currentGhostPayRaw = null;
    }
  };

  const wipeCarrierAndEnvelopeState = (): void => {
    if (envelopeBytes) {
      session.releaseSecretBuffer(envelopeBytes);
      envelopeBytes = null;
    }
    if (carrierBytes) {
      session.releaseSecretBuffer(carrierBytes);
      carrierBytes = null;
    }
    carrierFormat = null;
    extractedMeta = null;
    envelopeInspection = null;
  };

  const wipeParsedPrivateKey = (): void => {
    if (parsedKeyPair) {
      session.releaseSecretBuffer(parsedKeyPair.privateKey);
      parsedKeyPair = null;
    }
  };

  const wipeKeyBackupState = (): void => {
    if (keyBackupBytes) {
      session.releaseSecretBuffer(keyBackupBytes);
      keyBackupBytes = null;
    }
    keyBackupName = "";
  };

  // --- View Header ---
  const viewHeader = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, standalone ? "Extract & Decrypt Envelope" : "Open Encrypted Envelope"),
      el(
        "p",
        { class: "muted small" },
        "Inspect and decrypt a .genv (v1/v2) container or extract and decrypt a concealed PNG, JPEG, or BMP carrier locally.",
      ),
    ),
    onHelp
      ? el(
          "div",
          { class: "row" },
          helpButton("help-decrypt-envelope", "How to decrypt an encrypted envelope", onHelp),
          helpButton("help-extract-image", "How to extract an embedded file from an image carrier", onHelp),
          helpButton("help-troubleshooting", "Troubleshooting failed extraction or decryption", onHelp),
        )
      : null,
  );

  // =========================================================================
  // Card 1: Import Protected File
  // =========================================================================
  const importStatusArea = el("div", { class: "stack" });
  const carrierSummaryArea = el("div", { class: "stack", hidden: true });

  // Optional Keyed Carrier Placement controls (PNG/BMP GES1 & JPEG GEJ1)
  const keyedToggle = el("input", {
    id: "open-keyed-toggle",
    type: "checkbox",
  });
  const keyedToggleRow = el(
    "label",
    { class: "checkbox-row", for: "open-keyed-toggle" },
    keyedToggle,
    "Use Keyed Carrier Placement (hidden GES1 / GEJ1 header)",
  );

  const placementKeyInput = el(
    "input",
    secretInputAttrs({
      id: "open-placement-key",
      type: "password",
      class: "input",
      placeholder: "Enter carrier placement key...",
    }),
  );

  const placementToggleVisibilityBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "open-placement-key",
    },
    "Show",
  );
  const setPlacementKeyVisible = (visible: boolean): void => {
    placementKeyInput.type = visible ? "text" : "password";
    placementToggleVisibilityBtn.setAttribute("aria-pressed", visible ? "true" : "false");
    placementToggleVisibilityBtn.textContent = visible ? "Hide" : "Show";
  };
  placementToggleVisibilityBtn.addEventListener("click", () => {
    setPlacementKeyVisible(placementKeyInput.type === "password");
  });

  const extractKeyedBtn = el(
    "button",
    { type: "button", class: "btn btn-primary", disabled: true },
    "Extract With Placement Key",
  );

  const keyedControlsWrap = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el("label", { for: "open-placement-key" }, "Carrier Placement Key"),
      placementKeyInput,
      el("div", { class: "row" }, placementToggleVisibilityBtn, extractKeyedBtn),
      el(
        "span",
        { class: "small muted" },
        "Required only when the sender embedded the envelope with Keyed Placement (PNG/BMP GES1 or JPEG GEJ1).",
      ),
    ),
  );

  const syncKeyedControls = (): void => {
    keyedControlsWrap.hidden = !keyedToggle.checked;
    extractKeyedBtn.disabled = carrierBytes === null || placementKeyInput.value.length === 0;
  };

  keyedToggle.addEventListener("change", syncKeyedControls);
  placementKeyInput.addEventListener("input", syncKeyedControls);
  placementKeyInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing && !extractKeyedBtn.disabled) {
      event.preventDefault();
      extractKeyedBtn.click();
    }
  });

  const importProgress = createProgressController();

  const pasteStatusText = el("span", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const pasteImageBtn = el(
    "button",
    {
      id: "open-paste-image-btn",
      type: "button",
      class: "btn",
    },
    "Paste image",
  );

  pasteImageBtn.addEventListener("click", () => {
    pasteStatusText.textContent = "Reading image from clipboard...";
    void readImageFromClipboardApi().then((res) => {
      if ("error" in res) {
        pasteStatusText.textContent = res.error;
        return;
      }
      const safeName = sanitizeFilename(res.file.name, "clipboard-image.png");
      pasteStatusText.textContent = `Loaded clipboard image: ${safeName} (${formatBytes(res.file.size)}).`;
      fileDropzone.setSelectedFiles([{ name: safeName, size: res.file.size }]);
      void handleSelectedInputFile(res.file);
    });
  });

  const fileDropzone = createDropzone({
    id: "open-file-dropzone",
    label: "Select .genv envelope or concealed .png / .jpg / .bmp carrier",
    hint: "Supports .genv (v1/v2) containers and PNG, JPEG, or BMP carriers. You can also press Ctrl+V / Cmd+V to paste a carrier image.",
    accept: ".genv,.png,.jpg,.jpeg,.bmp,image/png,image/jpeg,image/bmp,*/*",
    onFiles: (files) => {
      const file = files[0];
      if (file) {
        pasteStatusText.textContent = "";
        void handleSelectedInputFile(file);
      }
    },
  });

  const importCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Import Protected File"),
      onHelp
        ? el(
            "div",
            { class: "row" },
            helpButton("help-formats", "Compatible file and carrier formats", onHelp),
            helpButton("help-extract-image", "Extracting embedded files from image carriers", onHelp),
          )
        : null,
    ),
    fileDropzone.element,
    el("div", { class: "row" }, pasteImageBtn, pasteStatusText),
    importProgress.element,
    importStatusArea,
    carrierSummaryArea,
    el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        keyedToggleRow,
        onHelp ? helpButton("help-extract-image", "Keyed carrier placement help", onHelp) : null,
      ),
      keyedControlsWrap,
    ),
  );

  // =========================================================================
  // Card 2: Envelope Structure & Unlock
  // =========================================================================
  const structureSummaryWrap = el("div", { class: "stack" });

  // Unlock method radios
  const pwRadio = el("input", {
    id: "open-method-password",
    type: "radio",
    name: "open-unlock-method",
    value: "password",
    checked: true,
  });
  const pwRadioLabel = el(
    "label",
    { class: "radio-row", for: "open-method-password" },
    pwRadio,
    "Password",
  );

  const keyRadio = el("input", {
    id: "open-method-x25519",
    type: "radio",
    name: "open-unlock-method",
    value: "x25519",
  });
  const keyRadioLabel = el(
    "label",
    { class: "radio-row", for: "open-method-x25519" },
    keyRadio,
    "Private Key (gesec1...)",
  );

  const unlockMethodRow = el("div", { class: "row" }, pwRadioLabel, keyRadioLabel);

  // Password panel (no creation min-length enforcement; accepts any valid 1..1024 B password)
  const passwordField = createPasswordField({
    id: "open-envelope-password",
    label: "Envelope Password",
    placeholder: "Enter the exact password used to seal this envelope...",
    showStrength: false,
    showGenerator: false,
    ...(onHelp ? { helpAnchor: "help-passwords", onHelp } : {}),
    onSubmit: () => {
      if (!decryptBtn.disabled) decryptBtn.click();
    },
  });
  const passwordPanel = el(
    "div",
    { class: "stack" },
    passwordField.element,
    el(
      "p",
      { class: "small muted" },
      "Exact UTF-8 bytes are used (no trimming or normalization). Accepts any valid 1–1024 byte password.",
    ),
  );

  // Private Key (gesec1...) panel
  const privKeyInput = el(
    "input",
    secretInputAttrs({
      id: "open-private-key",
      type: "password",
      class: "input mono",
      placeholder: "gesec1...",
    }),
  );
  const privKeyShowBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "open-private-key",
    },
    "Show",
  );
  const setPrivKeyVisible = (visible: boolean): void => {
    privKeyInput.type = visible ? "text" : "password";
    privKeyShowBtn.setAttribute("aria-pressed", visible ? "true" : "false");
    privKeyShowBtn.textContent = visible ? "Hide" : "Show";
  };
  privKeyShowBtn.addEventListener("click", () => {
    setPrivKeyVisible(privKeyInput.type === "password");
  });

  const privKeyPreviewArea = el("div", { class: "stack" });

  const syncPrivateKeyPreview = (): void => {
    wipeParsedPrivateKey();
    clearChildren(privKeyPreviewArea);
    const raw = privKeyInput.value.trim();
    if (raw.length === 0) return;

    const parsed = parsePrivateKey(raw);
    if (!parsed.ok) {
      privKeyPreviewArea.appendChild(
        createNotice("warn", "Private Key Not Valid Yet", parsed.error.message),
      );
      return;
    }

    parsedKeyPair = parsed.value;
    session.trackSecretBuffer(parsedKeyPair.privateKey);
    privKeyPreviewArea.appendChild(
      createNotice("ok", "Private Key Ready in Volatile Memory", [
        el(
          "div",
          { class: "small" },
          "Derived Public Fingerprint: ",
          el("span", { class: "mono" }, parsedKeyPair.fingerprint),
        ),
        el(
          "div",
          { class: "small muted mono" },
          `Public Key: ${parsedKeyPair.publicKeyEncoded}`,
        ),
      ]),
    );
  };

  privKeyInput.addEventListener("input", syncPrivateKeyPreview);
  privKeyInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing && !decryptBtn.disabled) {
      event.preventDefault();
      decryptBtn.click();
    }
  });

  // Encrypted Key Backup (.gekey) sub-panel inside Private Key panel
  const gekeyFileInput = el("input", {
    id: "open-gekey-file",
    type: "file",
    class: "dropzone-input",
    accept: ".gekey,*/*",
    tabindex: "-1",
    "aria-hidden": "true",
  });
  const gekeyPickBtn = el(
    "button",
    { type: "button", class: "btn" },
    "Load Encrypted Key Backup (.gekey)",
  );
  gekeyPickBtn.addEventListener("click", () => {
    gekeyFileInput.click();
  });

  const gekeySelectedText = el(
    "span",
    { class: "small muted", role: "status", "aria-live": "polite" },
    "No .gekey backup loaded.",
  );

  const gekeyPasswordField = createPasswordField({
    id: "open-gekey-password",
    label: "Key Backup Password (.gekey)",
    placeholder: "Enter password that protects this .gekey backup...",
    showStrength: false,
    showGenerator: false,
    onSubmit: () => {
      if (!unlockBackupBtn.disabled) unlockBackupBtn.click();
    },
  });

  const unlockBackupBtn = el(
    "button",
    { type: "button", class: "btn", disabled: true },
    "Unlock Key Backup Into Memory",
  );
  const gekeyStatusArea = el("div", { class: "stack" });
  const gekeyUnlockArea = el(
    "div",
    { class: "stack", hidden: true },
    gekeyPasswordField.element,
    el("div", { class: "row" }, unlockBackupBtn),
  );

  const stageKeyBackupBytes = (bytes: Uint8Array, filename: string): void => {
    wipeKeyBackupState();
    clearChildren(gekeyStatusArea);

    if (!matchesPrefix(bytes, GEKB_MAGIC)) {
      wipeBytes(bytes);
      gekeySelectedText.textContent = "No .gekey backup loaded.";
      gekeyUnlockArea.hidden = true;
      unlockBackupBtn.disabled = true;
      gekeyStatusArea.appendChild(
        createNotice(
          "error",
          "Invalid Key Backup File",
          "Selected file does not start with the GEKB v1 header required for encrypted .gekey backups.",
        ),
      );
      return;
    }

    keyBackupBytes = bytes;
    session.trackSecretBuffer(keyBackupBytes);
    keyBackupName = sanitizeFilename(filename, "key-backup.gekey");
    gekeySelectedText.textContent = `${keyBackupName} (${formatBytes(bytes.byteLength)}) ready to unlock.`;
    gekeyUnlockArea.hidden = false;
    unlockBackupBtn.disabled = false;
  };

  gekeyFileInput.addEventListener("change", () => {
    const file = gekeyFileInput.files?.[0];
    gekeyFileInput.value = "";
    if (!file) return;
    if (file.size === 0 || file.size > MAX_KEY_BACKUP_BYTES) {
      clearChildren(gekeyStatusArea);
      gekeyStatusArea.appendChild(
        createNotice(
          "error",
          "Invalid Key Backup Size",
          "A valid GEKB v1 .gekey backup is exactly 103 bytes.",
        ),
      );
      return;
    }
    const seq = jobSeq;
    void readFileAsBytes(file, MAX_KEY_BACKUP_BYTES)
      .then((bytes) => {
        if (seq !== jobSeq) {
          wipeBytes(bytes);
          return;
        }
        stageKeyBackupBytes(bytes, file.name);
      })
      .catch(() => {
        if (seq !== jobSeq) return;
        clearChildren(gekeyStatusArea);
        gekeyStatusArea.appendChild(
          createNotice(
            "error",
            "Key Backup Read Failed",
            "Could not read the selected .gekey file locally.",
          ),
        );
      });
  });

  const gekeySection = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "row" },
      el("strong", undefined, "Encrypted Private Key Backup (.gekey)"),
      onHelp ? helpButton("help-recovery", "Encrypted private key backups and recovery", onHelp) : null,
    ),
    el("div", { class: "row" }, gekeyFileInput, gekeyPickBtn, gekeySelectedText),
    gekeyUnlockArea,
    gekeyStatusArea,
  );

  const privateKeyPanel = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "open-private-key" }, "Recipient Private Key (gesec1...)"),
        onHelp ? helpButton("help-recipient-keys", "Recipient public and private keys", onHelp) : null,
      ),
      privKeyInput,
      el("div", { class: "row" }, privKeyShowBtn),
      el(
        "span",
        { class: "small muted" },
        "Keys remain strictly in tab memory and are never persisted. Click Clear Session when done.",
      ),
    ),
    privKeyPreviewArea,
    gekeySection,
  );

  const syncUnlockMethodVisibility = (): void => {
    passwordPanel.hidden = unlockMethod !== "password";
    privateKeyPanel.hidden = unlockMethod !== "x25519";
    pwRadio.checked = unlockMethod === "password";
    keyRadio.checked = unlockMethod === "x25519";
  };

  pwRadio.addEventListener("change", () => {
    if (pwRadio.checked) {
      unlockMethod = "password";
      syncUnlockMethodVisibility();
    }
  });
  keyRadio.addEventListener("change", () => {
    if (keyRadio.checked) {
      unlockMethod = "x25519";
      syncUnlockMethodVisibility();
    }
  });

  const decryptBtn = el(
    "button",
    { type: "button", class: "btn btn-primary" },
    "Authenticate & Decrypt Locally",
  );
  const decryptProgress = createProgressController();
  const decryptErrorArea = el("div", { class: "stack" });

  const unlockCard = el(
    "section",
    { class: "card stack", hidden: true },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Envelope Structure & Unlock"),
      onHelp ? helpButton("help-decrypt-envelope", "Unlocking a GhostEnvelope", onHelp) : null,
    ),
    structureSummaryWrap,
    el(
      "div",
      { class: "stack" },
      el("strong", undefined, "Choose Unlock Method"),
      unlockMethodRow,
      passwordPanel,
      privateKeyPanel,
    ),
    el("div", { class: "row" }, decryptBtn),
    decryptProgress.element,
    decryptErrorArea,
  );

  // =========================================================================
  // Card 3: Authenticated Decrypted Output
  // =========================================================================
  const outputBody = el("div", { class: "stack" });
  const outputCard = el(
    "section",
    { class: "card stack", hidden: true },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "3. Authenticated Decrypted Output"),
      createBadge("ok", "Verified Locally"),
    ),
    outputBody,
  );

  // =========================================================================
  // Render Helpers
  // =========================================================================

  const wipeUnlockedOutputForPolicyNotice = (title: string, message: string): void => {
    jobSeq++;
    abortBackgroundJobs();
    wipeOpenedState();
    clearChildren(outputBody);
    outputCard.hidden = false;
    const notice = createNotice("warn", title, message);
    notice.id = "open-revoked-notice";
    outputBody.appendChild(notice);
  };

  const checkNotExpiredBeforeDownload = (opened: OpenedEnvelope): boolean => {
    const policy = opened.policy;
    if (policy && policy.expiresAtMs > 0 && session.policyManager.isPolicyExpiredNow(policy.expiresAtMs)) {
      wipeUnlockedOutputForPolicyNotice(
        "Envelope Expired Locally",
        "This envelope's authenticated expiration timestamp has now passed. Decrypted plaintext and export controls were immediately wiped from memory.",
      );
      return false;
    }
    return true;
  };

  const renderCarrierSummary = (info: CarrierInspection): void => {
    clearChildren(carrierSummaryArea);
    carrierSummaryArea.hidden = false;

    const fmtLabel = CARRIER_FORMAT_LABELS[info.format];
    const schemeLabel = info.format === "jpeg" ? "GEJ1 Quantized AC DCT" : "GES1 Pixel RGB LSB";
    const capacityDesc =
      info.capacityBytes.extended !== undefined
        ? `1-bit: ${formatBytes(info.capacityBytes.primary)} • 2-bit: ${formatBytes(info.capacityBytes.extended)}`
        : `1-bit AC DCT: ${formatBytes(info.capacityBytes.primary)}`;

    const rows: HTMLTableRowElement[] = [
      buildKvRow("Carrier Format", `${fmtLabel} (${schemeLabel})`),
      buildKvRow("Dimensions", `${info.width} × ${info.height} px`),
      buildKvRow("Color / Encoding", info.colorSummary),
      buildKvRow("File Size", formatBytes(info.fileBytes)),
      buildKvRow("Carrier Capacity", capacityDesc),
      buildKvRow("Metadata", summarizeCarrierMetadata(info)),
    ];

    if (info.exifOrientation !== undefined) {
      rows.push(buildKvRow("EXIF Orientation", String(info.exifOrientation)));
    }

    carrierSummaryArea.appendChild(
      el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
    );
  };

  const renderEnvelopeInspectionCard = (inspection: EnvelopeInspection): void => {
    clearChildren(structureSummaryWrap);
    clearChildren(decryptErrorArea);
    unlockCard.hidden = false;

    const pwSlotDesc =
      inspection.hasPasswordSlot && inspection.passwordKdf
        ? `Present — Argon2id (m=${inspection.passwordKdf.memoryKiB.toLocaleString()} KiB, t=${inspection.passwordKdf.iterations}, p=${inspection.passwordKdf.parallelism})`
        : "Not present";

    const keySlotDesc =
      inspection.recipientKeySlotCount > 0
        ? `${inspection.recipientKeySlotCount} X25519 HPKE slot(s) (anonymous — zero key IDs on wire)`
        : "None";

    const rows: HTMLTableRowElement[] = [
      buildKvRow("Format Version", `GENV v${inspection.version}`),
      buildKvRow("AEAD Suite", formatAeadLabel(inspection.aead)),
      buildKvRow(
        "Chunks",
        `${inspection.chunkCount} chunk(s) × ${formatBytes(inspection.chunkSizeBytes)} (${formatBytes(inspection.totalBytes)} total)`,
      ),
      buildKvRow("Size-Bucket Padding", inspection.padded ? "Enabled (CSPRNG padded)" : "Disabled"),
      buildKvRow("Password Slot", pwSlotDesc),
      buildKvRow("Recipient Key Slots", keySlotDesc),
    ];

    if (inspection.version === 2 && inspection.slotCapacityBytes !== undefined) {
      rows.push(
        buildKvRow(
          "Fixed Slot Capacity",
          `${formatBytes(inspection.slotCapacityBytes)} (${inspection.slotCapacityBytes.toLocaleString()} bytes)`,
        ),
      );
    }

    if (extractedMeta) {
      rows.push(
        buildKvRow(
          `Extracted From ${CARRIER_FORMAT_LABELS[extractedMeta.format]}`,
          formatCarrierExtractionScheme(extractedMeta),
        ),
      );
    }

    structureSummaryWrap.appendChild(
      el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
    );

    // Enable/disable unlock method radios to match available envelope slots
    pwRadio.disabled = !inspection.hasPasswordSlot;
    keyRadio.disabled = inspection.recipientKeySlotCount === 0;

    if (inspection.hasPasswordSlot && inspection.recipientKeySlotCount === 0) {
      unlockMethod = "password";
    } else if (!inspection.hasPasswordSlot && inspection.recipientKeySlotCount > 0) {
      unlockMethod = "x25519";
    } else if (unlockMethod === "password" && !inspection.hasPasswordSlot) {
      unlockMethod = "x25519";
    } else if (unlockMethod === "x25519" && inspection.recipientKeySlotCount === 0) {
      unlockMethod = "password";
    }
    syncUnlockMethodVisibility();
  };

  const renderPolicySummarySection = (
    policy: OpenedPolicySummary,
    expectedSeq: number,
    opened: OpenedEnvelope,
  ): HTMLElement => {
    const policyActionFeedback = el("div", { class: "stack" });

    const enforcementClassLabel = policy.expireOnSessionEnd
      ? "Session-Only (Device-Bound in Volatile Tab RAM — expires on Clear Session or tab close)"
      : policy.isDeviceBound
        ? "Device-Bound (Local Key Retained in This Browser Profile)"
        : "Password-Portable (Best-Effort Local Policy — portable across devices unless expired)";

    const expiryDesc =
      policy.expiresAtMs > 0
        ? `${formatUtcMillis(policy.expiresAtMs)} (evaluated locally against wall clock & high-water clock)`
        : "No time expiration";

    const extractionDesc =
      policy.maxExtractions > 0
        ? `${policy.usedExtractions} of ${policy.maxExtractions} used (${policy.remainingExtractions ?? 0} remaining in this browser profile)`
        : "Unlimited";

    const rows: HTMLTableRowElement[] = [
      buildKvRow("Enforcement Class", enforcementClassLabel),
      buildKvRow("Expiration Time (UTC)", expiryDesc),
      buildKvRow("Local Extraction Limit", extractionDesc),
    ];

    const hasManageableId = isNonZeroPolicyIdHex(policy.policyIdHex);
    if (hasManageableId) {
      rows.push(buildKvRow("Opaque Policy ID", policy.policyIdHex, true));
    }

    const section = el(
      "div",
      { id: "open-policy-summary", class: "card stack" },
      el(
        "div",
        { class: "card-title-row" },
        el("h4", undefined, "Expiration & Local Enforcement Policy"),
        createBadge(
          policy.expireOnSessionEnd || policy.isDeviceBound ? "info" : "ok",
          policy.expireOnSessionEnd
            ? "Session-Only"
            : policy.isDeviceBound
              ? "Device-Bound"
              : "Password-Portable",
        ),
      ),
      el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
    );

    if (policy.remainingExtractions === 0) {
      section.appendChild(
        createNotice(
          "warn",
          "Final Allowed Extraction Reached",
          policy.isDeviceBound
            ? "This was the final allowed extraction in this browser profile. Its local device key has been deleted so subsequent openings are blocked."
            : "This was the final allowed extraction tracked in this browser profile. Subsequent openings in this browser profile are blocked (password-portable copies on other devices keep independent local counters).",
        ),
      );
    }

    if (hasManageableId) {
      const actionButtons: HTMLElement[] = [];

      const revokeBtn = el(
        "button",
        {
          id: "open-revoke-locally-btn",
          type: "button",
          class: "btn btn-danger",
        },
        "Revoke Locally",
      );
      revokeBtn.addEventListener("click", () => {
        const details: string[] = [
          `Opaque Policy ID: ${policy.policyIdHex}`,
          policy.isDeviceBound
            ? "Deletes any retained local device key AND marks this envelope revoked in this browser profile (assuming no external profile backup exists)."
            : "Writes a non-secret local revocation tombstone to block opening in this browser profile only. This is NOT cryptographic erasure of password-portable file copies.",
          "Currently displayed plaintext will be wiped immediately from memory.",
        ];
        void showConfirmDialog({
          title: "Revoke Envelope Locally?",
          message: "Block future openings of this envelope in this browser profile and wipe the currently displayed plaintext?",
          details,
          confirmLabel: "Revoke Locally",
          danger: true,
        }).then((confirmed) => {
          if (!confirmed || expectedSeq !== jobSeq || currentOpened !== opened) return;
          clearChildren(policyActionFeedback);
          let res: ReturnType<typeof session.policyManager.revokePolicy>;
          handlingOwnPolicyAction = true;
          try {
            res = session.policyManager.revokePolicy(policy.policyIdHex);
          } finally {
            handlingOwnPolicyAction = false;
          }
          if (!res.ok) {
            policyActionFeedback.appendChild(createErrorNotice(res.error, onHelp));
            return;
          }
          if (currentOpened === opened) {
            wipeUnlockedOutputForPolicyNotice(
              "Envelope Revoked Locally",
              policy.isDeviceBound
                ? "This envelope was revoked locally and its local device key was deleted. Decrypted plaintext has been wiped from memory."
                : "A local revocation tombstone was saved for this browser profile (best-effort; not cryptographic erasure of external copies). Decrypted plaintext has been wiped from memory.",
            );
          }
        });
      });
      actionButtons.push(revokeBtn);

      if (policy.isDeviceBound && policy.remainingExtractions !== 0) {
        const deleteKeyBtn = el(
          "button",
          {
            id: "open-delete-local-key-btn",
            type: "button",
            class: "btn btn-danger",
          },
          "Delete Local Key",
        );
        deleteKeyBtn.addEventListener("click", () => {
          void showConfirmDialog({
            title: "Delete Local Device Key?",
            message: "Permanently delete the retained local device key for this envelope and wipe the currently displayed plaintext?",
            details: [
              `Opaque Policy ID: ${policy.policyIdHex}`,
              policy.expireOnSessionEnd
                ? "Zeros and removes the volatile session RAM key immediately."
                : "Deletes the retained 32-byte device wrapping key from this browser profile immediately (subject to OS/profile backups).",
              "Once deleted, this device-bound envelope cannot be reopened even with the password.",
            ],
            confirmLabel: "Delete Local Key",
            danger: true,
          }).then((confirmed) => {
            if (!confirmed || expectedSeq !== jobSeq || currentOpened !== opened) return;
            clearChildren(policyActionFeedback);
            let res: ReturnType<typeof session.policyManager.deleteDeviceKey>;
            handlingOwnPolicyAction = true;
            try {
              res = session.policyManager.deleteDeviceKey(policy.policyIdHex);
            } finally {
              handlingOwnPolicyAction = false;
            }
            if (!res.ok) {
              policyActionFeedback.appendChild(createErrorNotice(res.error, onHelp));
              return;
            }
            if (currentOpened === opened) {
              wipeUnlockedOutputForPolicyNotice(
                "Local Device Key Deleted",
                "The local device key for this envelope has been deleted and decrypted plaintext was immediately wiped from memory.",
              );
            }
          });
        });
        actionButtons.push(deleteKeyBtn);
      }

      section.appendChild(el("div", { class: "row" }, ...actionButtons));
      section.appendChild(policyActionFeedback);
    }

    return section;
  };

  const createGhostPaySwitchAction = (
    opened: OpenedEnvelope,
    safeFilename: string,
    primary: boolean,
  ): HTMLElement => {
    if (standalone) {
      return el(
        "a",
        { href: "./index.html", class: primary ? "btn btn-primary" : "btn" },
        "Open Full App (GhostPay Tab)",
      );
    }
    const btn = el(
      "button",
      { type: "button", class: primary ? "btn btn-primary" : "btn" },
      "Switch to GhostPay Tab",
    );
    btn.addEventListener("click", () => {
      if (!checkNotExpiredBeforeDownload(opened)) return;
      if (
        opened.kind === "ghostpay-payment-request" ||
        opened.kind === "ghostpay-receipt"
      ) {
        session.handoffToGhostPay({
          payloadBytes: opened.payload,
          kind: opened.kind,
          filename: safeFilename,
          aead: opened.aead,
          padded: opened.padded,
          ...(opened.envelopeVersion !== undefined
            ? { envelopeVersion: opened.envelopeVersion }
            : {}),
          ...(opened.policy ? { policy: opened.policy } : {}),
          ...(extractedMeta ? { extractedFromCarrier: extractedMeta } : {}),
        });
      } else {
        session.setView("ghostpay");
      }
    });
    return btn;
  };

  const renderGhostPaySummary = (
    container: HTMLElement,
    gp: GhostPayInspection,
    opened: OpenedEnvelope,
    safeFilename: string,
  ): void => {
    clearChildren(container);
    const badgeSpec = GHOSTPAY_TRUST_BADGES[gp.trustStatus];
    const badgeKind = mapGhostPaySeverity(badgeSpec.severity);

    const headerRow = el(
      "div",
      { class: "row" },
      createBadge(badgeKind, badgeSpec.label),
      onHelp ? helpButton("help-ghostpay-open", "GhostPay envelope verification", onHelp) : null,
    );

    const disclosure = createNotice(
      "warn",
      "Mandatory GhostPay Trust Disclosure",
      GHOSTPAY_TRUST_DISCLOSURE,
      { live: false },
    );

    const rows: HTMLTableRowElement[] = [];
    if (gp.trustStatus === "encrypted-passphrase-locked") {
      rows.push(
        buildKvRow("Artifact Type", "GhostPay Payment Request (Passphrase-Locked A256GCM-PW)"),
        buildKvRow(
          "Claimed Chain (Unauthenticated)",
          `${gp.claimedChainName} (Chain ID ${gp.claimedChainId})${gp.isTestnet ? " [Testnet]" : ""}${gp.chainRecognized ? "" : " [Unrecognized]"}`,
        ),
        buildKvRow("Claimed Signer Key (Unauthenticated)", gp.claimedSignerPublicKey, true),
        buildKvRow("Scrypt KDF", `N=${gp.kdf.N}, r=${gp.kdf.r}, p=${gp.kdf.p}`),
      );
    } else {
      rows.push(
        buildKvRow(
          "Artifact Type",
          gp.artifactType === "payment-request"
            ? "GhostPay Payment Request"
            : "GhostPay Signed Receipt",
        ),
        buildKvRow(
          "Chain",
          `${gp.chainName} (Chain ID ${gp.chainId})${gp.isTestnet ? " [Testnet]" : ""}${gp.chainRecognized ? "" : " [Unrecognized]"}`,
        ),
        buildKvRow(
          "Asset",
          `${gp.assetSymbol} (${gp.assetAddress})${gp.assetRecognized ? "" : " [Unrecognized]"}`,
          true,
        ),
        buildKvRow(
          "Amount",
          `${gp.formattedAmount ?? gp.amountMinorUnits ?? "Not specified"}${gp.fiatDisplay ? ` (${gp.fiatDisplay})` : ""}`,
        ),
        buildKvRow("Recipient", gp.recipientAddress, true),
        buildKvRow("Signer Public Key", gp.signerPublicKey, true),
      );
      if (gp.expiresAt !== undefined) {
        rows.push(
          buildKvRow(
            "Expiry",
            `${formatUtcTimestamp(gp.expiresAt)}${gp.isExpired ? " — EXPIRED" : ""}`,
          ),
        );
      }
      if (gp.invoiceDigest !== undefined) {
        rows.push(buildKvRow("Invoice Digest", gp.invoiceDigest, true));
      }
      if (gp.txHash !== undefined) {
        rows.push(buildKvRow("Transaction Hash", gp.txHash, true));
      }
      if (gp.memo !== undefined) {
        rows.push(buildKvRow("Memo (Plain Text)", gp.memo));
      }
      if (gp.lineItemCount !== undefined) {
        rows.push(buildKvRow("Line Items", String(gp.lineItemCount)));
      }
    }

    const switchAction = createGhostPaySwitchAction(opened, safeFilename, true);

    container.appendChild(
      el(
        "div",
        { class: "card stack" },
        el("h4", undefined, "GhostPay Cross-View Safety Inspection"),
        headerRow,
        disclosure,
        el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
        el("div", { class: "row" }, switchAction),
      ),
    );
  };

  const renderDecryptedOutput = (opened: OpenedEnvelope, expectedSeq: number): void => {
    clearChildren(outputBody);
    outputCard.hidden = false;

    const safeFilename = sanitizeFilename(opened.filename, defaultFallbackFilename(opened.kind));
    const safeMime = sanitizeMimeType(opened.mimeType);

    outputBody.appendChild(
      createNotice(
        "ok",
        "Authenticated & Decrypted Locally",
        "Authenticated & Decrypted Locally — Integrity verified under your secret. Decryption alone does NOT prove sender identity.",
      ),
    );

    const metaRows: HTMLTableRowElement[] = [
      buildKvRow("Payload Kind", PAYLOAD_KIND_LABELS[opened.kind]),
      buildKvRow("Sanitized Filename", safeFilename, true),
      buildKvRow(
        "Informational MIME",
        `${safeMime} (informational only — never executed or rendered as active content)`,
        true,
      ),
      buildKvRow(
        "Exact Size",
        `${formatBytes(opened.payload.byteLength)} (${opened.payload.byteLength.toLocaleString()} bytes)`,
      ),
      buildKvRow(
        "Envelope Protection",
        `GENV v${opened.envelopeVersion ?? 1} • ${formatAeadLabel(opened.aead)}${opened.padded ? " • Size-bucket padded" : ""}`,
      ),
    ];

    const metaTable = el("table", { class: "kv-table" }, el("tbody", undefined, ...metaRows));
    outputBody.appendChild(metaTable);

    if (opened.policy) {
      outputBody.appendChild(renderPolicySummarySection(opened.policy, expectedSeq, opened));
    }

    const isGhostPay =
      opened.kind === "ghostpay-payment-request" || opened.kind === "ghostpay-receipt";

    type GhostPayResolution =
      | { readonly status: "pending" }
      | { readonly status: "ok"; readonly inspection: GhostPayInspection }
      | { readonly status: "failed"; readonly errorCode: string; readonly errorMessage: string };

    let ghostPayResolution: GhostPayResolution = { status: "pending" };
    let onGhostPayResolved: ((resolution: GhostPayResolution) => void) | null = null;

    // Auto-GhostPay Cross-View Safety (M-08 & M-3)
    if (isGhostPay) {
      const gpContainer = el(
        "div",
        { class: "stack" },
        createNotice(
          "info",
          "Inspecting GhostPay Artifact...",
          "Running strict schema and secp256k1 signature checks locally in worker.",
        ),
      );
      outputBody.appendChild(gpContainer);

      abortBackgroundJobs();
      const gpAbort = new AbortController();
      activeBackgroundAbort = gpAbort;

      const applyGhostPayFailure = (code: string, message: string, noticeNode: HTMLElement): void => {
        clearChildren(gpContainer);
        const switchAction = createGhostPaySwitchAction(opened, safeFilename, false);
        gpContainer.appendChild(
          el(
            "div",
            { class: "card stack" },
            noticeNode,
            createNotice("warn", "Mandatory GhostPay Trust Disclosure", GHOSTPAY_TRUST_DISCLOSURE, {
              live: false,
            }),
            el("div", { class: "row" }, switchAction),
          ),
        );
        ghostPayResolution = { status: "failed", errorCode: code, errorMessage: message };
        onGhostPayResolved?.(ghostPayResolution);
      };

      void workerClient
        .inspectGhostPay(opened.payload, { signal: gpAbort.signal })
        .then((gpRes) => {
          if (activeBackgroundAbort === gpAbort) {
            activeBackgroundAbort = null;
          }
          if (expectedSeq !== jobSeq || currentOpened !== opened) {
            if (gpRes.ok) wipeBytes(gpRes.value.rawCanonicalBytes);
            return;
          }
          if (!gpRes.ok) {
            applyGhostPayFailure(
              gpRes.error.code,
              gpRes.error.message,
              createErrorNotice(gpRes.error, onHelp),
            );
            return;
          }

          if (currentGhostPayRaw) session.releaseSecretBuffer(currentGhostPayRaw);
          currentGhostPayRaw = gpRes.value.rawCanonicalBytes;
          session.trackSecretBuffer(currentGhostPayRaw);
          renderGhostPaySummary(gpContainer, gpRes.value, opened, safeFilename);
          ghostPayResolution = { status: "ok", inspection: gpRes.value };
          onGhostPayResolved?.(ghostPayResolution);
        })
        .catch(() => {
          if (activeBackgroundAbort === gpAbort) {
            activeBackgroundAbort = null;
          }
          if (expectedSeq !== jobSeq || currentOpened !== opened) return;
          applyGhostPayFailure(
            "GHOSTPAY_VALIDATION_FAILED",
            "GhostPay inspection failed unexpectedly.",
            createNotice(
              "error",
              "GhostPay Inspection Failed",
              "Could not verify this GhostPay artifact locally. Do NOT trust or pay it.",
            ),
          );
        });
    }

    // Safe Content Inspector per payload kind
    if (opened.kind === "note") {
      const noteText = decodeUtf8Strict(opened.payload);
      const copyStatus = el("span", {
        class: "small muted",
        role: "status",
        "aria-live": "polite",
      });

      if (noteText !== null) {
        const isLargeNote = opened.payload.byteLength > MAX_SAFE_TEXT_PREVIEW_BYTES;
        const previewText = isLargeNote
          ? (decodeUtf8Strict(sliceUtf8Prefix(opened.payload, MAX_SAFE_TEXT_PREVIEW_BYTES)) ??
            noteText.slice(0, MAX_SAFE_TEXT_PREVIEW_BYTES))
          : noteText;

        const notePre = el("pre", { class: "code-block" });
        notePre.textContent = previewText;

        let showingFullNote = !isLargeNote;
        const toggleFullNoteBtn = isLargeNote
          ? el(
              "button",
              { type: "button", class: "btn", "aria-expanded": "false" },
              "Show Full Note",
            )
          : null;

        if (toggleFullNoteBtn) {
          toggleFullNoteBtn.addEventListener("click", () => {
            if (!checkNotExpiredBeforeDownload(opened)) return;
            showingFullNote = !showingFullNote;
            notePre.textContent = showingFullNote ? noteText : previewText;
            toggleFullNoteBtn.setAttribute("aria-expanded", showingFullNote ? "true" : "false");
            toggleFullNoteBtn.textContent = showingFullNote
              ? "Collapse to 64 KiB Preview"
              : "Show Full Note";
          });
        }

        const copyBtn = el("button", { type: "button", class: "btn" }, "Copy Text");
        copyBtn.addEventListener("click", () => {
          if (!checkNotExpiredBeforeDownload(opened)) return;
          void copyTextWithFallback(noteText).then((copied) => {
            if (expectedSeq !== jobSeq || currentOpened !== opened) return;
            copyStatus.textContent = copied
              ? "Copied note text to clipboard. Remember to clear your clipboard when finished."
              : "Clipboard copy was unavailable. Select and copy text manually from the box above.";
          });
        });

        const rawTxtName = safeFilename.toLowerCase().endsWith(".txt")
          ? safeFilename
          : sanitizeFilename(`${safeFilename}.txt`, "decrypted-note.txt");

        const saveTxtBtn = el(
          "button",
          { type: "button", class: "btn btn-primary" },
          "Save .txt",
        );
        saveTxtBtn.addEventListener("click", () => {
          if (!checkNotExpiredBeforeDownload(opened)) return;
          void showConfirmDialog({
            title: "Confirm Local Note Download",
            message: "Save this decrypted plain-text note to your device?",
            details: [
              `Sanitized filename: ${rawTxtName}`,
              `Exact size: ${formatBytes(opened.payload.byteLength)} (${opened.payload.byteLength.toLocaleString()} bytes)`,
              "The saved file will be unencrypted on disk.",
            ],
            confirmLabel: "Save .txt Locally",
          }).then((confirmed) => {
            if (!confirmed || expectedSeq !== jobSeq || currentOpened !== opened) return;
            if (!checkNotExpiredBeforeDownload(opened)) return;
            triggerLocalDownload(opened.payload, rawTxtName, "text/plain;charset=utf-8", session);
          });
        });

        outputBody.appendChild(
          el(
            "div",
            { class: "stack" },
            el("strong", undefined, "Decrypted Note (Inert Plain Text)"),
            isLargeNote
              ? createNotice(
                  "info",
                  "Large Note Preview Capped at 64 KiB",
                  `Showing the first 64 KiB of ${formatBytes(opened.payload.byteLength)} to keep rendering fast on mobile and low-memory devices. Use "Show Full Note" or "Save .txt" for the complete text.`,
                  { live: false },
                )
              : null,
            notePre,
            el("div", { class: "row" }, toggleFullNoteBtn, copyBtn, saveTxtBtn, copyStatus),
          ),
        );
      } else {
        const hexPre = el("pre", { class: "code-block" });
        hexPre.textContent = formatHexPreview(opened.payload, 256);
        outputBody.appendChild(
          el(
            "div",
            { class: "stack" },
            createNotice(
              "warn",
              "Non-UTF-8 Note Payload",
              "This note payload contains invalid UTF-8 bytes; displaying a safe hex preview instead.",
            ),
            hexPre,
          ),
        );
      }
      return;
    }

    if (opened.kind === "archive") {
      const entries = opened.archiveEntries ?? [];
      const listWrap = el(
        "div",
        { class: "stack" },
        el("strong", undefined, `Archive Contents (${entries.length} file${entries.length === 1 ? "" : "s"} — GEAR v1)`),
        el(
          "p",
          { class: "small muted" },
          "Each archive entry is sanitized and never rendered actively. Confirm individually before saving any file to disk.",
        ),
      );

      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i]!;
        const safeEntryName = sanitizeFilename(entry.filename, `archive-file-${i + 1}.bin`);
        const safeEntryMime = sanitizeMimeType(entry.mimeType);

        const entryHexPre = el("pre", { class: "code-block", hidden: true });
        entryHexPre.textContent = formatHexPreview(entry.bytes, 256);

        const toggleHexBtn = el(
          "button",
          { type: "button", class: "btn", "aria-expanded": "false" },
          "Show Hex Preview",
        );
        toggleHexBtn.addEventListener("click", () => {
          const showing = !entryHexPre.hidden;
          entryHexPre.hidden = showing;
          toggleHexBtn.setAttribute("aria-expanded", showing ? "false" : "true");
          toggleHexBtn.textContent = showing ? "Show Hex Preview" : "Hide Hex Preview";
        });

        const downloadEntryBtn = el(
          "button",
          { type: "button", class: "btn btn-primary" },
          "Download",
        );
        downloadEntryBtn.addEventListener("click", () => {
          if (!checkNotExpiredBeforeDownload(opened)) return;
          void showConfirmDialog({
            title: "Confirm Decrypted Archive File Download",
            message: `Save "${safeEntryName}" to your local device?`,
            details: [
              `Sanitized filename: ${safeEntryName}`,
              `Informational MIME: ${safeEntryMime}`,
              `Exact size: ${formatBytes(entry.bytes.byteLength)} (${entry.bytes.byteLength.toLocaleString()} bytes)`,
              "Only open decrypted files from sources you trust. Saved files are unencrypted on disk.",
            ],
            confirmLabel: "Download Locally",
          }).then((confirmed) => {
            if (!confirmed || expectedSeq !== jobSeq || currentOpened !== opened) return;
            if (!checkNotExpiredBeforeDownload(opened)) return;
            triggerLocalDownload(entry.bytes, safeEntryName, "application/octet-stream", session);
          });
        });

        listWrap.appendChild(
          el(
            "div",
            { class: "card stack" },
            el(
              "div",
              { class: "row" },
              el("strong", { class: "mono" }, safeEntryName),
              createBadge("info", formatBytes(entry.bytes.byteLength)),
              el("span", { class: "small muted mono" }, safeEntryMime),
            ),
            el("div", { class: "row" }, toggleHexBtn, downloadEntryBtn),
            entryHexPre,
          ),
        );
      }

      outputBody.appendChild(listWrap);
      return;
    }

    // Standard file or GhostPay artifact: safe hex preview + optional inert UTF-8 text preview (<= 64 KiB) + confirmed download
    const inspectorWrap = el("div", { class: "stack" });
    const actionsRow = el("div", { class: "row" });

    let utf8TextPre: HTMLPreElement | null = null;
    if (opened.payload.byteLength <= MAX_SAFE_TEXT_PREVIEW_BYTES) {
      const strictUtf8 = decodeUtf8Strict(opened.payload);
      if (strictUtf8 !== null) {
        utf8TextPre = el("pre", { class: "code-block", hidden: true });
        utf8TextPre.textContent = strictUtf8;

        const toggleTextBtn = el(
          "button",
          { type: "button", class: "btn", "aria-expanded": "false" },
          "Show Plain-Text UTF-8 Preview",
        );
        toggleTextBtn.addEventListener("click", () => {
          if (!utf8TextPre) return;
          const showing = !utf8TextPre.hidden;
          utf8TextPre.hidden = showing;
          toggleTextBtn.setAttribute("aria-expanded", showing ? "false" : "true");
          toggleTextBtn.textContent = showing
            ? "Show Plain-Text UTF-8 Preview"
            : "Hide Plain-Text UTF-8 Preview";
        });
        actionsRow.appendChild(toggleTextBtn);
      }
    }

    const downloadFileBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-primary",
        disabled: isGhostPay,
      },
      "Download Decrypted File",
    );

    const gpDownloadStatus = isGhostPay
      ? el(
          "span",
          { class: "small muted", role: "status", "aria-live": "polite" },
          "Inspecting GhostPay signature...",
        )
      : null;

    if (isGhostPay) {
      const syncGhostPayExportGate = (res: GhostPayResolution): void => {
        if (res.status === "pending") {
          downloadFileBtn.disabled = true;
          if (gpDownloadStatus) gpDownloadStatus.textContent = "Inspecting GhostPay signature...";
          return;
        }
        downloadFileBtn.disabled = false;
        if (res.status === "failed") {
          downloadFileBtn.className = "btn btn-danger";
          if (gpDownloadStatus) {
            gpDownloadStatus.textContent =
              "GhostPay validation failed — review warnings carefully before exporting.";
          }
          return;
        }
        const badge = GHOSTPAY_TRUST_BADGES[res.inspection.trustStatus];
        if (res.inspection.trustStatus === "invalid-signature") {
          downloadFileBtn.className = "btn btn-danger";
        }
        if (gpDownloadStatus) {
          gpDownloadStatus.textContent = badge.label;
        }
      };

      onGhostPayResolved = syncGhostPayExportGate;
      if (ghostPayResolution.status !== "pending") {
        syncGhostPayExportGate(ghostPayResolution);
      }
    }

    downloadFileBtn.addEventListener("click", () => {
      if (isGhostPay && ghostPayResolution.status === "pending") return;
      if (!checkNotExpiredBeforeDownload(opened)) return;

      const baseDetails: string[] = [
        `Sanitized filename: ${safeFilename}`,
        `Informational MIME: ${safeMime}`,
        `Exact size: ${formatBytes(opened.payload.byteLength)} (${opened.payload.byteLength.toLocaleString()} bytes)`,
      ];

      let title = "Confirm Local File Download";
      let message = `Save "${safeFilename}" to your device?`;
      let confirmLabel = "Download Locally";
      let danger = false;
      let details: string[];

      if (isGhostPay) {
        if (ghostPayResolution.status === "ok") {
          const trustStatus = ghostPayResolution.inspection.trustStatus;
          const trustLabel = GHOSTPAY_TRUST_BADGES[trustStatus].label;
          danger = trustStatus === "invalid-signature";
          title = danger
            ? "Danger: Invalid GhostPay Signature"
            : "Confirm GhostPay File Export";
          message = danger
            ? `WARNING: This GhostPay artifact failed signature verification (${trustLabel}). Do NOT trust or pay it. Export "${safeFilename}" anyway?`
            : `Export unmodified GhostPay file "${safeFilename}" to your device?`;
          confirmLabel = danger ? "Export Invalid Artifact Anyway" : "Download Locally";
          details = [
            `GhostPay Trust Status: ${trustLabel}`,
            GHOSTPAY_TRUST_DISCLOSURE,
            ...baseDetails,
            "Exported bit-for-bit unmodified for explicit verification inside GhostPay.",
          ];
        } else {
          danger = true;
          const failCode =
            ghostPayResolution.status === "failed"
              ? ghostPayResolution.errorCode
              : "GHOSTPAY_VALIDATION_FAILED";
          const failMsg =
            ghostPayResolution.status === "failed"
              ? ghostPayResolution.errorMessage
              : "GhostPay verification did not complete.";
          title = "Danger: GhostPay Validation Failed";
          message = `WARNING: Local GhostPay validation failed. Do NOT trust or pay this file. Export "${safeFilename}" anyway?`;
          confirmLabel = "Export Unverified File Anyway";
          details = [
            `GhostPay Validation Error (${failCode}): ${failMsg}`,
            GHOSTPAY_TRUST_DISCLOSURE,
            ...baseDetails,
          ];
        }
      } else {
        details = [
          ...baseDetails,
          "Saved files are unencrypted on disk. Never execute untrusted binaries, HTML, SVG, or scripts.",
        ];
      }

      void showConfirmDialog({
        title,
        message,
        details,
        confirmLabel,
        danger,
      }).then((confirmed) => {
        if (!confirmed || expectedSeq !== jobSeq || currentOpened !== opened) return;
        if (!checkNotExpiredBeforeDownload(opened)) return;
        triggerLocalDownload(opened.payload, safeFilename, "application/octet-stream", session);
      });
    });

    actionsRow.appendChild(downloadFileBtn);
    if (gpDownloadStatus) {
      actionsRow.appendChild(gpDownloadStatus);
    }

    const hexPre = el("pre", { class: "code-block" });
    hexPre.textContent = formatHexPreview(opened.payload, 256);

    inspectorWrap.appendChild(actionsRow);
    if (utf8TextPre) {
      inspectorWrap.appendChild(
        el(
          "p",
          { class: "small muted" },
          "Valid UTF-8 payload (<= 64 KiB): optional preview renders strictly as inert plain text (never HTML, SVG, or script).",
        ),
      );
      inspectorWrap.appendChild(utf8TextPre);
    }
    inspectorWrap.appendChild(el("strong", undefined, "Safe Hex Byte Preview (First 256 Bytes)"));
    inspectorWrap.appendChild(hexPre);

    outputBody.appendChild(inspectorWrap);
  };

  // =========================================================================
  // Async Workflows
  // =========================================================================

  const handleSelectedInputFile = async (file: File): Promise<void> => {
    const seq = ++jobSeq;
    abortBackgroundJobs();
    importProgress.reset();
    decryptProgress.reset();
    decryptBtn.disabled = false;
    unlockBackupBtn.disabled = keyBackupBytes === null;
    clearChildren(importStatusArea);
    clearChildren(decryptErrorArea);

    if (file.size === 0) {
      wipeOpenedState();
      wipeCarrierAndEnvelopeState();
      carrierSummaryArea.hidden = true;
      unlockCard.hidden = true;
      outputCard.hidden = true;
      syncKeyedControls();
      importStatusArea.appendChild(
        createNotice("error", "Empty File", "The selected file is 0 bytes and cannot be a valid GhostEnvelope or image carrier."),
      );
      return;
    }

    if (file.size > MAX_INPUT_FILE_BYTES) {
      wipeOpenedState();
      wipeCarrierAndEnvelopeState();
      carrierSummaryArea.hidden = true;
      unlockCard.hidden = true;
      outputCard.hidden = true;
      syncKeyedControls();
      importStatusArea.appendChild(
        createNotice(
          "error",
          "File Exceeds Size Ceiling",
          `Selected file (${formatBytes(file.size)}) exceeds the 132 MiB GhostEnvelope hard limit.`,
        ),
      );
      return;
    }

    let bytes: Uint8Array;
    try {
      bytes = await readFileAsBytes(file, MAX_INPUT_FILE_BYTES);
    } catch {
      if (seq !== jobSeq) return;
      importStatusArea.appendChild(
        createNotice("error", "File Read Failed", "Could not read the selected file locally."),
      );
      return;
    }

    if (seq !== jobSeq) {
      wipeBytes(bytes);
      return;
    }

    const detected = detectFileMagic(bytes);

    // Special friendly handling for .gekey encrypted private key backups (GEKB)
    if (detected === "gekb") {
      stageKeyBackupBytes(bytes, file.name);
      if (envelopeInspection && envelopeInspection.recipientKeySlotCount > 0) {
        unlockMethod = "x25519";
        syncUnlockMethodVisibility();
      }
      importStatusArea.appendChild(
        createNotice("info", "Encrypted Private Key Backup (.gekey) Detected", [
          el(
            "p",
            undefined,
            "This file is a GEKB v1 encrypted private-key backup, not a .genv data envelope. It has been staged in the Private Key section below.",
          ),
          el(
            "p",
            { class: "small muted" },
            envelopeInspection
              ? "Enter your backup password in the Private Key section below to unlock your gesec1... key into memory."
              : "Select your .genv or image carrier above first, then unlock this staged .gekey backup in the Private Key section below.",
          ),
          ...(onHelp
            ? [el("div", { class: "row" }, helpButton("help-recovery", "Encrypted key backup help", onHelp))]
            : []),
        ]),
      );
      return;
    }

    // Any other selection replaces previous envelope/carrier/decrypted output
    wipeOpenedState();
    wipeCarrierAndEnvelopeState();
    carrierSummaryArea.hidden = true;
    clearChildren(carrierSummaryArea);
    unlockCard.hidden = true;
    outputCard.hidden = true;
    clearChildren(outputBody);
    syncKeyedControls();

    if (detected === "webp") {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — WebP Image Detected", [
          el(
            "p",
            undefined,
            "WebP images (RIFF...WEBP) are not supported as GhostEnvelope carriers, and lossy WebP conversion destroys embedded steganographic data. Use the original unmodified PNG, JPEG, or BMP carrier or .genv container.",
          ),
          ...(onHelp
            ? [
                el(
                  "div",
                  { class: "row" },
                  helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
                  helpButton("help-formats", "Compatible file and carrier formats", onHelp),
                ),
              ]
            : []),
        ]),
      );
      return;
    }

    if (detected === "unknown") {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — Unrecognized File Signature", [
          el(
            "p",
            undefined,
            "Expected a GhostEnvelope container (.genv starting with GENV) or a supported image carrier (PNG, JPEG, or BMP).",
          ),
          ...(onHelp
            ? [
                el(
                  "div",
                  { class: "row" },
                  helpButton("help-formats", "Compatible formats", onHelp),
                  helpButton("help-troubleshooting", "Troubleshooting failed open", onHelp),
                ),
              ]
            : []),
        ]),
      );
      return;
    }

    if (detected === "genv") {
      const signal = importProgress.start("Inspecting .genv outer structure...");
      const res = await workerClient.inspectEnvelope(bytes, {
        signal,
        onProgress: (pct, stage) => {
          if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
        },
      });

      if (seq !== jobSeq) {
        wipeBytes(bytes);
        return;
      }

      importProgress.finish();

      if (!res.ok) {
        wipeBytes(bytes);
        importStatusArea.appendChild(createErrorNotice(res.error, onHelp));
        if (onHelp) {
          importStatusArea.appendChild(
            el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
          );
        }
        return;
      }

      envelopeBytes = bytes;
      session.trackSecretBuffer(envelopeBytes);
      envelopeInspection = res.value;
      importStatusArea.appendChild(
        createNotice(
          "ok",
          `GhostEnvelope (.genv v${res.value.version}) Detected`,
          `Outer GENV v${res.value.version} framing verified locally. Enter your secret below to authenticate and decrypt.`,
        ),
      );
      renderEnvelopeInspectionCard(res.value);
      return;
    }

    // detected is a qualified image carrier: "png" | "bmp" | "jpeg"
    const fmtLabel = CARRIER_FORMAT_LABELS[detected];
    const maxCarrierBytes = CARRIER_MAX_FILE_BYTES[detected];
    if (bytes.byteLength > maxCarrierBytes) {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice(
          "error",
          `RESOURCE_LIMIT — ${fmtLabel} Too Large`,
          `${fmtLabel} carrier exceeds the ${formatBytes(maxCarrierBytes)} application ${fmtLabel} limit.`,
        ),
      );
      return;
    }

    const signal = importProgress.start(`Inspecting ${fmtLabel} carrier...`);
    const carrierRes = await workerClient.inspectCarrier(bytes, {
      signal,
      onProgress: (pct, stage) => {
        if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
      },
    });

    if (seq !== jobSeq) {
      wipeBytes(bytes);
      return;
    }

    if (!carrierRes.ok) {
      importProgress.finish();
      wipeBytes(bytes);
      importStatusArea.appendChild(createErrorNotice(carrierRes.error, onHelp));
      if (onHelp) {
        importStatusArea.appendChild(
          el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
        );
      }
      return;
    }

    carrierBytes = bytes;
    carrierFormat = detected;
    session.trackSecretBuffer(carrierBytes);
    renderCarrierSummary(carrierRes.value);
    syncKeyedControls();

    const headerTag = detected === "jpeg" ? "GEJ1" : "GES1";
    const renderNoStandardHeaderNotice = (): void => {
      importStatusArea.appendChild(
        createNotice("info", `${fmtLabel} Inspected — No Standard ${headerTag} Header Found`, [
          el(
            "p",
            undefined,
            `No standard ${headerTag} embedded header was found. This image may be a plain ${fmtLabel}, may have been recompressed/resized, or may use Keyed Carrier Placement.`,
          ),
          el(
            "p",
            { class: "small muted" },
            "If this carrier was created with Keyed Placement, check \"Use Keyed Carrier Placement\" below, enter your placement key, and click Extract With Placement Key.",
          ),
          ...(onHelp
            ? [
                el(
                  "div",
                  { class: "row" },
                  helpButton("help-extract-image", "Keyed carrier extraction help", onHelp),
                  helpButton("help-recompression", "Recompression warning", onHelp),
                ),
              ]
            : []),
        ]),
      );
    };

    // Skip redundant full-image extractCarrier decode if inspection already proved no standard header exists
    const hasStandardHeader = carrierRes.value.hasStandardStegoHeader;
    if (hasStandardHeader === false) {
      importProgress.finish();
      renderNoStandardHeaderNotice();
      return;
    }

    // Attempt standard extraction across PNG/BMP (GES1) or JPEG (GEJ1)
    importProgress.update(45, `Checking ${fmtLabel} carrier for standard embedded envelope...`);
    const extractRes = await workerClient.extractCarrier(carrierBytes, undefined, {
      signal,
      onProgress: (pct, stage) => {
        if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
      },
    });

    if (seq !== jobSeq) {
      if (extractRes.ok) wipeBytes(extractRes.value.envelopeBytes);
      return;
    }

    if (!extractRes.ok) {
      importProgress.finish();
      if (
        extractRes.error.reason === "NO_EMBEDDED_ENVELOPE" ||
        extractRes.error.reason === "PLACEMENT_MODE_MISMATCH"
      ) {
        renderNoStandardHeaderNotice();
        return;
      }

      importStatusArea.appendChild(createErrorNotice(extractRes.error, onHelp));
      if (onHelp) {
        importStatusArea.appendChild(
          el(
            "div",
            { class: "row" },
            helpButton("help-recompression", "Why recompression breaks extraction", onHelp),
            helpButton("help-troubleshooting", "Troubleshooting extraction", onHelp),
          ),
        );
      }
      return;
    }

    importProgress.update(80, "Inspecting extracted GENV header...");
    const inspectRes = await workerClient.inspectEnvelope(extractRes.value.envelopeBytes, {
      signal,
      onProgress: (pct, stage) => {
        if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
      },
    });

    if (seq !== jobSeq) {
      wipeBytes(extractRes.value.envelopeBytes);
      return;
    }

    importProgress.finish();

    if (!inspectRes.ok) {
      wipeBytes(extractRes.value.envelopeBytes);
      importStatusArea.appendChild(createErrorNotice(inspectRes.error, onHelp));
      return;
    }

    envelopeBytes = extractRes.value.envelopeBytes;
    session.trackSecretBuffer(envelopeBytes);
    extractedMeta = {
      format: extractRes.value.format,
      bitsPerUnit: extractRes.value.bitsPerUnit,
      placementMode: extractRes.value.placementMode,
    };
    envelopeInspection = inspectRes.value;

    importStatusArea.appendChild(
      createNotice(
        "ok",
        `Embedded Envelope Extracted From ${fmtLabel}`,
        `Extracted ${formatBytes(envelopeBytes.byteLength)} (GENV v${inspectRes.value.version}, ${formatCarrierExtractionScheme(extractedMeta)}). Enter your secret below to authenticate and decrypt.`,
      ),
    );
    renderEnvelopeInspectionCard(inspectRes.value);
  };

  // Keyed Carrier Extraction handler (PNG, BMP, JPEG)
  extractKeyedBtn.addEventListener("click", () => {
    if (!carrierBytes || !carrierFormat || importProgress.isRunning() || decryptProgress.isRunning()) {
      return;
    }
    const placementKey = placementKeyInput.value;
    if (placementKey.length === 0) return;

    const currentCarrier = carrierBytes;
    const currentFormat = carrierFormat;
    const fmtLabel = CARRIER_FORMAT_LABELS[currentFormat];
    const seq = ++jobSeq;
    abortBackgroundJobs();
    wipeOpenedState();
    outputCard.hidden = true;
    clearChildren(outputBody);
    clearChildren(importStatusArea);
    clearChildren(decryptErrorArea);

    extractKeyedBtn.disabled = true;
    const signal = importProgress.start(`Extracting keyed ${fmtLabel} carrier...`);

    void (async () => {
      try {
        const extractRes = await workerClient.extractCarrier(
          currentCarrier,
          { placementKey },
          {
            signal,
            onProgress: (pct, stage) => {
              if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
            },
          },
        );

        if (seq !== jobSeq) {
          if (extractRes.ok) wipeBytes(extractRes.value.envelopeBytes);
          return;
        }

        if (!extractRes.ok) {
          importProgress.finish();
          importStatusArea.appendChild(createErrorNotice(extractRes.error, onHelp));
          if (onHelp) {
            importStatusArea.appendChild(
              el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
            );
          }
          return;
        }

        importProgress.update(80, "Inspecting extracted GENV header...");
        const inspectRes = await workerClient.inspectEnvelope(extractRes.value.envelopeBytes, {
          signal,
          onProgress: (pct, stage) => {
            if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
          },
        });

        if (seq !== jobSeq) {
          wipeBytes(extractRes.value.envelopeBytes);
          return;
        }

        importProgress.finish();

        if (!inspectRes.ok) {
          wipeBytes(extractRes.value.envelopeBytes);
          importStatusArea.appendChild(createErrorNotice(inspectRes.error, onHelp));
          return;
        }

        if (envelopeBytes) session.releaseSecretBuffer(envelopeBytes);
        envelopeBytes = extractRes.value.envelopeBytes;
        session.trackSecretBuffer(envelopeBytes);
        extractedMeta = {
          format: extractRes.value.format,
          bitsPerUnit: extractRes.value.bitsPerUnit,
          placementMode: extractRes.value.placementMode,
        };
        envelopeInspection = inspectRes.value;

        importStatusArea.appendChild(
          createNotice(
            "ok",
            `Keyed ${CARRIER_FORMAT_LABELS[extractRes.value.format]} Envelope Extracted`,
            `Extracted ${formatBytes(envelopeBytes.byteLength)} (GENV v${inspectRes.value.version}, ${formatCarrierExtractionScheme(extractedMeta)}). Enter your envelope secret below to authenticate and decrypt.`,
          ),
        );
        renderEnvelopeInspectionCard(inspectRes.value);
      } finally {
        if (seq === jobSeq) {
          syncKeyedControls();
        }
      }
    })();
  });

  // Unlock Encrypted Key Backup (.gekey) handler
  unlockBackupBtn.addEventListener("click", () => {
    if (!keyBackupBytes || decryptProgress.isRunning() || importProgress.isRunning()) return;
    const backupPw = gekeyPasswordField.getValue();
    clearChildren(gekeyStatusArea);

    if (backupPw.length === 0) {
      gekeyStatusArea.appendChild(
        createNotice("warn", "Backup Password Required", "Enter the password that protects this .gekey backup."),
      );
      return;
    }

    const backupSnapshot = keyBackupBytes;
    const seq = ++jobSeq;
    abortBackgroundJobs();
    unlockBackupBtn.disabled = true;
    decryptBtn.disabled = true;
    const signal = decryptProgress.start("Unlocking encrypted .gekey backup via Argon2id...");

    void workerClient
      .importKeyBackup(backupSnapshot, backupPw, {
        signal,
        onProgress: (pct, stage) => {
          if (seq === jobSeq) decryptProgress.update(pct, formatWorkerStage(stage, pct));
        },
      })
      .then((res) => {
        if (seq !== jobSeq) {
          if (res.ok) wipeBytes(res.value.privateKey);
          return;
        }

        decryptProgress.finish();
        decryptBtn.disabled = false;

        if (!res.ok) {
          unlockBackupBtn.disabled = keyBackupBytes === null;
          gekeyStatusArea.appendChild(createErrorNotice(res.error, onHelp));
          return;
        }

        const kp = res.value;
        try {
          privKeyInput.value = kp.privateKeyEncoded;
          setPrivKeyVisible(false);
          syncPrivateKeyPreview();
        } finally {
          // syncPrivateKeyPreview parses and tracks a fresh copy; wipe worker KeyPair buffer cleanly
          wipeBytes(kp.privateKey);
        }

        gekeyPasswordField.clear();
        wipeKeyBackupState();
        gekeySelectedText.textContent = "Key backup unlocked into volatile memory.";
        gekeyUnlockArea.hidden = true;
        unlockBackupBtn.disabled = true;

        gekeyStatusArea.appendChild(
          createNotice(
            "ok",
            "Key Backup Unlocked",
            `Private key loaded into volatile memory only (fingerprint ${kp.fingerprint}). Click Authenticate & Decrypt Locally below.`,
          ),
        );
      });
  });

  // Authenticate & Decrypt Locally handler
  decryptBtn.addEventListener("click", () => {
    if (!envelopeBytes || !envelopeInspection || decryptProgress.isRunning() || importProgress.isRunning()) {
      return;
    }
    clearChildren(decryptErrorArea);

    let cred: UnlockCredential;
    let tempPrivateKeyCopy: Uint8Array | null = null;

    if (unlockMethod === "password") {
      const pw = passwordField.getValue();
      if (pw.length === 0) {
        decryptErrorArea.appendChild(
          createNotice("warn", "Password Required", "Enter the envelope password before decrypting."),
        );
        return;
      }
      cred = { type: "password", password: pw };
    } else {
      if (!parsedKeyPair) {
        syncPrivateKeyPreview();
      }
      if (!parsedKeyPair) {
        decryptErrorArea.appendChild(
          createNotice(
            "warn",
            "Valid Private Key Required",
            "Paste a valid gesec1... private key or unlock a .gekey backup above.",
          ),
        );
        return;
      }
      tempPrivateKeyCopy = new Uint8Array(parsedKeyPair.privateKey);
      cred = { type: "x25519", privateKey: tempPrivateKeyCopy };
    }

    // Clear previous decrypted output before attempting new open so stale plaintext never persists
    wipeOpenedState();
    outputCard.hidden = true;
    clearChildren(outputBody);
    abortBackgroundJobs();

    const targetBytes = envelopeBytes;
    const seq = ++jobSeq;
    decryptBtn.disabled = true;
    const signal = decryptProgress.start("Authenticating and decrypting locally...");

    void (async () => {
      try {
        const res = await workerClient.openEnvelope(targetBytes, cred, {
          signal,
          policyHooks: session.policyManager.createEnvelopePolicyHooks(),
          onProgress: (pct, stage) => {
            if (seq === jobSeq) decryptProgress.update(pct, formatWorkerStage(stage, pct));
          },
        });

        if (seq !== jobSeq) {
          if (res.ok) {
            wipeBytes(res.value.payload);
            if (res.value.archiveEntries) {
              for (const entry of res.value.archiveEntries) wipeBytes(entry.bytes);
            }
          }
          return;
        }

        decryptProgress.finish();
        decryptBtn.disabled = false;

        if (!res.ok) {
          decryptErrorArea.appendChild(createErrorNotice(res.error, onHelp));
          const isPolicyRecoveryError =
            res.error.code === "STORAGE_UNAVAILABLE" ||
            res.error.reason === "POLICY_RECORD_CORRUPTED";
          const actionRowChildren: (HTMLElement | null)[] = [];
          if (isPolicyRecoveryError) {
            if (standalone) {
              const jumpBtn = el(
                "button",
                { type: "button", class: "btn btn-primary" },
                "Go to Local Policy & Key Revocation",
              );
              jumpBtn.addEventListener("click", () => {
                const panel = document.getElementById("extract-policy-panel");
                if (panel) {
                  const reducedMotion = Boolean(
                    globalThis.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches,
                  );
                  panel.scrollIntoView({
                    behavior: reducedMotion ? "auto" : "smooth",
                    block: "start",
                  });
                  panel.focus({ preventScroll: true });
                }
              });
              actionRowChildren.push(jumpBtn);
            } else {
              const jumpBtn = el(
                "button",
                { type: "button", class: "btn btn-primary" },
                "Open Local Policy Manager",
              );
              jumpBtn.addEventListener("click", () => {
                session.navigateToPolicyManager();
              });
              actionRowChildren.push(jumpBtn);
            }
          }
          if (onHelp) {
            actionRowChildren.push(
              helpButton("help-troubleshooting", "Troubleshooting failed decryption", onHelp),
            );
          }
          if (actionRowChildren.length > 0) {
            decryptErrorArea.appendChild(el("div", { class: "row" }, ...actionRowChildren));
          }
          return;
        }

        if (res.value.authenticated !== true) {
          wipeBytes(res.value.payload);
          decryptErrorArea.appendChild(
            createNotice(
              "error",
              "Authentication Incomplete",
              "Refusing to display unauthenticated plaintext.",
            ),
          );
          return;
        }

        currentOpened = res.value;
        session.trackSecretBuffer(currentOpened.payload);
        if (currentOpened.archiveEntries) {
          for (const entry of currentOpened.archiveEntries) {
            session.trackSecretBuffer(entry.bytes);
          }
        }

        renderDecryptedOutput(currentOpened, seq);
      } finally {
        if (tempPrivateKeyCopy) {
          wipeBytes(tempPrivateKeyCopy);
        }
      }
    })();
  });

  const viewRoot = el("div", { class: "stack" }, viewHeader, importCard, unlockCard, outputCard);

  // =========================================================================
  // Clipboard Image Paste Event (User-Gesture Ctrl+V / Cmd+V, works over HTTP/I2P)
  // =========================================================================
  const isViewVisible = (): boolean => {
    if (!viewRoot.isConnected) return false;
    let cur: HTMLElement | null = viewRoot;
    while (cur) {
      if (cur.hidden) return false;
      cur = cur.parentElement;
    }
    return true;
  };

  const onDocumentPaste = (event: ClipboardEvent): void => {
    if (!isViewVisible()) return;
    if (document.querySelector("dialog.ge-dialog[open]")) return;
    const imageFile = extractImageFileFromClipboardEvent(event);
    if (!imageFile) return;
    event.preventDefault();
    const safeName = sanitizeFilename(imageFile.name, "clipboard-image.png");
    pasteStatusText.textContent = `Pasted image: ${safeName} (${formatBytes(imageFile.size)}).`;
    fileDropzone.setSelectedFiles([{ name: safeName, size: imageFile.size }]);
    void handleSelectedInputFile(imageFile);
  };

  document.addEventListener("paste", onDocumentPaste);
  session.trackViewUnsubscribe(() => {
    document.removeEventListener("paste", onDocumentPaste);
  });

  // =========================================================================
  // Live Cross-Tab & Local Policy Revocation Listener
  // =========================================================================
  session.trackViewUnsubscribe(
    session.policyManager.subscribe((event) => {
      if (handlingOwnPolicyAction) return;
      const opened = currentOpened;
      if (!opened || !opened.policy) return;

      if (
        event.kind === "hwm" &&
        opened.policy.expiresAtMs > 0 &&
        session.policyManager.isPolicyExpiredNow(opened.policy.expiresAtMs)
      ) {
        wipeUnlockedOutputForPolicyNotice(
          "Envelope Expired Locally",
          "This envelope's authenticated expiration timestamp has now passed according to the local high-water clock. Decrypted plaintext and export controls were immediately wiped from memory.",
        );
        return;
      }

      const activePolicyId = opened.policy.policyIdHex;
      if (!isNonZeroPolicyIdHex(activePolicyId)) return;

      const affectsActiveCleared = event.kind === "cleared" && opened.policy.isDeviceBound;
      const affectsActivePolicy =
        event.policyIdHex === activePolicyId &&
        (event.revoked === true ||
          event.deviceKeyDeleted === true ||
          event.kind === "removed" ||
          event.kind === "corrupted");

      if (affectsActiveCleared || affectsActivePolicy) {
        const message =
          event.source === "remote"
            ? "This envelope was revoked, exhausted, or its local device key was deleted in another browser tab. Decrypted plaintext and previews were immediately wiped from memory."
            : "This envelope was revoked or its local device key was deleted. Decrypted plaintext and previews were immediately wiped from memory.";
        wipeUnlockedOutputForPolicyNotice("Envelope Revoked or Local Key Deleted", message);
      }
    }),
  );

  // =========================================================================
  // Session Clear Lifecycle Hook
  // =========================================================================
  session.trackViewUnsubscribe(
    session.onClear(() => {
      jobSeq++;
      handlingOwnPolicyAction = false;
      abortBackgroundJobs();
      importProgress.reset();
      decryptProgress.reset();

      wipeOpenedState();
      wipeCarrierAndEnvelopeState();
      wipeParsedPrivateKey();
      wipeKeyBackupState();

      fileDropzone.reset();
      pasteStatusText.textContent = "";
      keyedToggle.checked = false;
      placementKeyInput.value = "";
      setPlacementKeyVisible(false);
      syncKeyedControls();

      passwordField.clear();
      privKeyInput.value = "";
      setPrivKeyVisible(false);
      clearChildren(privKeyPreviewArea);

      gekeyFileInput.value = "";
      gekeyPasswordField.clear();
      gekeySelectedText.textContent = "No .gekey backup loaded.";
      gekeyUnlockArea.hidden = true;
      unlockBackupBtn.disabled = true;
      clearChildren(gekeyStatusArea);

      clearChildren(importStatusArea);
      clearChildren(carrierSummaryArea);
      carrierSummaryArea.hidden = true;

      clearChildren(structureSummaryWrap);
      clearChildren(decryptErrorArea);
      decryptBtn.disabled = false;
      unlockCard.hidden = true;

      clearChildren(outputBody);
      outputCard.hidden = true;

      unlockMethod = "password";
      pwRadio.disabled = false;
      keyRadio.disabled = false;
      syncUnlockMethodVisibility();
    }),
  );

  return viewRoot;
}
