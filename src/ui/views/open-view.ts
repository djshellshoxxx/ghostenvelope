/**
 * Open Encrypted Envelope view (`.genv` containers and concealed `.png` carriers).
 *
 * Security invariants:
 * - Magic-byte auto-detection (`GENV`, PNG `GES1`, `GEKB`, JPEG/WebP actionable guidance).
 * - Pre-crypto outer inspection before credential entry; all crypto/PNG work in Web Workers.
 * - Zero unauthenticated plaintext release (`authenticated === true` required).
 * - Zero active content rendering (no HTML/SVG/PDF/script execution; text strictly via textContent).
 * - Zero automatic downloads; every export requires explicit click + `showConfirmDialog` + `sanitizeFilename`.
 * - Auto-GhostPay cross-view safety inspection with mandatory trust disclosure (M-08).
 * - Full memory zeroization, active job cancellation, and UI reset on `session.onClear`.
 */

import { parsePrivateKey, type KeyPair } from "../../crypto/index.js";
import {
  GHOSTPAY_TRUST_BADGES,
  GHOSTPAY_TRUST_DISCLOSURE,
  type GhostPayInspection,
} from "../../ghostpay/index.js";
import {
  APP_PNG_LIMITS,
  GEKB_MAGIC,
  GENV_MAGIC,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  PNG_MAGIC,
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
  el,
  helpButton,
  readFileAsBytes,
  secretInputAttrs,
  triggerLocalDownload,
} from "../dom.js";
import type { AppSession } from "../state.js";

type UnwrapOk<T> = T extends Promise<Result<infer U>> ? U : never;
type EnvelopeInspection = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>;
type OpenedEnvelope = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["openEnvelope"]>>;
type PngCarrierInspection = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["inspectPngCarrier"]>>;
type StegoExtractResult = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["extractFromPng"]>>;
type UnlockCredential = Parameters<GhostEnvelopeWorkerClient["openEnvelope"]>[1];

type DetectedFileKind = "genv" | "png" | "gekb" | "jpeg" | "webp" | "unknown";
type UnlockMethod = "password" | "x25519";

const MAX_INPUT_FILE_BYTES = HARD_MAX_PAYLOAD_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES;
const MAX_SAFE_TEXT_PREVIEW_BYTES = 65_536; // 64 KiB cap for inert plain-text preview
const MAX_KEY_BACKUP_BYTES = 65_536;

const PNG_COLOR_TYPE_LABELS: Readonly<Record<number, string>> = {
  0: "Grayscale (0)",
  2: "Truecolor RGB (2)",
  3: "Indexed Palette (3)",
  4: "Grayscale + Alpha (4)",
  6: "Truecolor RGBA (6)",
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
  decoding: "Decoding lossless PNG carrier...",
  extracting: "Extracting embedded envelope from PNG...",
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
  if (matchesPrefix(bytes, PNG_MAGIC)) return "png";
  if (matchesPrefix(bytes, GEKB_MAGIC)) return "gekb";
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "jpeg";
  }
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

function summarizeAncillaryChunks(png: PngCarrierInspection): string {
  if (png.ancillaryChunks.length === 0) {
    return "None (metadata stripped)";
  }
  const counts = new Map<string, number>();
  for (const chunk of png.ancillaryChunks) {
    counts.set(chunk.type, (counts.get(chunk.type) ?? 0) + 1);
  }
  const parts: string[] = [];
  for (const [type, count] of counts.entries()) {
    parts.push(count > 1 ? `${type} ×${count}` : type);
  }
  return `${png.ancillaryChunks.length} chunk(s): ${parts.join(", ")}`;
}

export function renderOpenView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  // --- Ephemeral local view state (all wiped on Clear Session or file replacement) ---
  let jobSeq = 0;
  let activeBackgroundAbort: AbortController | null = null;
  let pngBytes: Uint8Array | null = null;
  let extractedMeta: Pick<StegoExtractResult, "lsbDepth" | "placement"> | null = null;
  let envelopeBytes: Uint8Array | null = null;
  let envelopeInspection: EnvelopeInspection | null = null;
  let parsedKeyPair: KeyPair | null = null;
  let keyBackupBytes: Uint8Array | null = null;
  let keyBackupName = "";
  let currentOpened: OpenedEnvelope | null = null;
  let currentGhostPayRaw: Uint8Array | null = null;
  let unlockMethod: UnlockMethod = "password";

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
    if (pngBytes) {
      session.releaseSecretBuffer(pngBytes);
      pngBytes = null;
    }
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
      el("h2", undefined, "Open Encrypted Envelope"),
      el(
        "p",
        { class: "muted small" },
        "Inspect and decrypt a .genv container or extract and decrypt a concealed lossless .png carrier locally.",
      ),
    ),
    el(
      "div",
      { class: "row" },
      helpButton("help-decrypt-envelope", "How to decrypt an encrypted envelope", onHelp),
      helpButton("help-extract-image", "How to extract an embedded file from a PNG", onHelp),
      helpButton("help-troubleshooting", "Troubleshooting failed extraction or decryption", onHelp),
    ),
  );

  // =========================================================================
  // Card 1: Import Protected File
  // =========================================================================
  const importStatusArea = el("div", { class: "stack" });
  const pngSummaryArea = el("div", { class: "stack", hidden: true });

  // Optional Keyed PNG Placement controls
  const keyedToggle = el("input", {
    id: "open-keyed-toggle",
    type: "checkbox",
  });
  const keyedToggleRow = el(
    "label",
    { class: "checkbox-row", for: "open-keyed-toggle" },
    keyedToggle,
    "Use Keyed PNG Placement (hidden GES1 header)",
  );

  const placementKeyInput = el(
    "input",
    secretInputAttrs({
      id: "open-placement-key",
      type: "password",
      class: "input",
      placeholder: "Enter PNG placement key...",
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
      el("label", { for: "open-placement-key" }, "PNG Placement Key"),
      placementKeyInput,
      el("div", { class: "row" }, placementToggleVisibilityBtn, extractKeyedBtn),
      el(
        "span",
        { class: "small muted" },
        "Required only when the sender embedded the envelope with Keyed Placement (no standard GES1 header appears at pixels 0..31).",
      ),
    ),
  );

  const syncKeyedControls = (): void => {
    keyedControlsWrap.hidden = !keyedToggle.checked;
    extractKeyedBtn.disabled = pngBytes === null || placementKeyInput.value.length === 0;
  };

  keyedToggle.addEventListener("change", syncKeyedControls);
  placementKeyInput.addEventListener("input", syncKeyedControls);

  const importProgress = createProgressController();

  const fileDropzone = createDropzone({
    id: "open-file-dropzone",
    label: "Select .genv envelope or concealed .png carrier",
    hint: "Supports .genv containers and lossless .png carriers. Other files are checked by magic bytes locally for actionable errors.",
    accept: ".genv,.png,*/*",
    onFiles: (files) => {
      const file = files[0];
      if (file) {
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
      el(
        "div",
        { class: "row" },
        helpButton("help-formats", "Compatible file and carrier formats", onHelp),
        helpButton("help-extract-image", "Extracting embedded files from PNG", onHelp),
      ),
    ),
    fileDropzone.element,
    importProgress.element,
    importStatusArea,
    pngSummaryArea,
    el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        keyedToggleRow,
        helpButton("help-extract-image", "Keyed PNG placement help", onHelp),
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
    helpAnchor: "help-passwords",
    onHelp,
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

  // Encrypted Key Backup (.gekey) sub-panel inside Private Key panel
  const gekeyFileInput = el("input", {
    id: "open-gekey-file",
    type: "file",
    class: "dropzone-input",
    accept: ".gekey,*/*",
    tabindex: "-1",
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
    void file
      .arrayBuffer()
      .then((buf) => {
        const bytes = new Uint8Array(buf);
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
      helpButton("help-recovery", "Encrypted private key backups and recovery", onHelp),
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
        helpButton("help-recipient-keys", "Recipient public and private keys", onHelp),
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
      helpButton("help-decrypt-envelope", "Unlocking a GhostEnvelope", onHelp),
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

  const renderPngSummary = (png: PngCarrierInspection): void => {
    clearChildren(pngSummaryArea);
    pngSummaryArea.hidden = false;

    const statusBadge = png.hasStandardStegoHeader
      ? createBadge("ok", "Standard GES1 Header Detected")
      : createBadge("info", "No Standard GES1 Header (Pixels 0..31)");

    const table = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        buildKvRow("PNG Dimensions", `${png.width} × ${png.height} px`),
        buildKvRow(
          "Format",
          `${png.bitDepth}-bit ${PNG_COLOR_TYPE_LABELS[png.colorType] ?? `Color Type ${png.colorType}`}${png.interlaced ? " (Adam7 interlaced)" : ""}`,
        ),
        buildKvRow("Eligible Opaque Pixels", png.eligiblePixels.toLocaleString()),
        buildKvRow(
          "Carrier Capacity",
          `1-bit: ${formatBytes(png.capacity1BitBytes)} • 2-bit: ${formatBytes(png.capacity2BitBytes)}`,
        ),
        buildKvRow("Ancillary Chunks", summarizeAncillaryChunks(png)),
        buildKvRow("Standard GES1 Header", statusBadge),
      ),
    );

    pngSummaryArea.appendChild(table);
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

    if (extractedMeta) {
      rows.push(
        buildKvRow(
          "Extracted From PNG",
          `${extractedMeta.placement === "keyed" ? "Keyed placement" : "Standard placement"} (${extractedMeta.lsbDepth}-bit LSB)`,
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

  const renderGhostPaySummary = (
    container: HTMLElement,
    gp: GhostPayInspection,
  ): void => {
    clearChildren(container);
    const badgeSpec = GHOSTPAY_TRUST_BADGES[gp.trustStatus];
    const badgeKind = mapGhostPaySeverity(badgeSpec.severity);

    const headerRow = el(
      "div",
      { class: "row" },
      createBadge(badgeKind, badgeSpec.label),
      helpButton("help-ghostpay-open", "GhostPay envelope verification", onHelp),
    );

    const disclosure = createNotice(
      "warn",
      "Mandatory GhostPay Trust Disclosure",
      GHOSTPAY_TRUST_DISCLOSURE,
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

    const switchBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      "Switch to GhostPay Tab",
    );
    switchBtn.addEventListener("click", () => {
      session.setView("ghostpay");
    });

    container.appendChild(
      el(
        "div",
        { class: "card stack" },
        el("h4", undefined, "GhostPay Cross-View Safety Inspection"),
        headerRow,
        disclosure,
        el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
        el("div", { class: "row" }, switchBtn),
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

    const metaTable = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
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
          `${formatAeadLabel(opened.aead)}${opened.padded ? " • Size-bucket padded" : ""}`,
        ),
      ),
    );
    outputBody.appendChild(metaTable);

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
        const switchBtn = el(
          "button",
          { type: "button", class: "btn" },
          "Switch to GhostPay Tab",
        );
        switchBtn.addEventListener("click", () => session.setView("ghostpay"));
        gpContainer.appendChild(
          el(
            "div",
            { class: "card stack" },
            noticeNode,
            createNotice("warn", "Mandatory GhostPay Trust Disclosure", GHOSTPAY_TRUST_DISCLOSURE),
            el("div", { class: "row" }, switchBtn),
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
          renderGhostPaySummary(gpContainer, gpRes.value);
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
        const notePre = el("pre", { class: "code-block" });
        notePre.textContent = noteText;

        const copyBtn = el("button", { type: "button", class: "btn" }, "Copy Text");
        copyBtn.addEventListener("click", () => {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            void navigator.clipboard.writeText(noteText).then(
              () => {
                copyStatus.textContent =
                  "Copied note text to clipboard. Remember to clear your clipboard when finished.";
              },
              () => {
                copyStatus.textContent =
                  "Clipboard write was blocked by the browser. Select and copy text manually from the box above.";
              },
            );
          } else {
            copyStatus.textContent =
              "Clipboard API unavailable. Select and copy text manually from the box above.";
          }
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
            triggerLocalDownload(opened.payload, rawTxtName, "text/plain;charset=utf-8", session);
          });
        });

        outputBody.appendChild(
          el(
            "div",
            { class: "stack" },
            el("strong", undefined, "Decrypted Note (Inert Plain Text)"),
            notePre,
            el("div", { class: "row" }, copyBtn, saveTxtBtn, copyStatus),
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
      pngSummaryArea.hidden = true;
      unlockCard.hidden = true;
      outputCard.hidden = true;
      syncKeyedControls();
      importStatusArea.appendChild(
        createNotice("error", "Empty File", "The selected file is 0 bytes and cannot be a valid GhostEnvelope or PNG."),
      );
      return;
    }

    if (file.size > MAX_INPUT_FILE_BYTES) {
      wipeOpenedState();
      wipeCarrierAndEnvelopeState();
      pngSummaryArea.hidden = true;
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
      bytes = await readFileAsBytes(file);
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
              : "Select your .genv or .png envelope above first, then unlock this staged .gekey backup in the Private Key section below.",
          ),
          el("div", { class: "row" }, helpButton("help-recovery", "Encrypted key backup help", onHelp)),
        ]),
      );
      return;
    }

    // Any other selection replaces previous envelope/carrier/decrypted output
    wipeOpenedState();
    wipeCarrierAndEnvelopeState();
    pngSummaryArea.hidden = true;
    clearChildren(pngSummaryArea);
    unlockCard.hidden = true;
    outputCard.hidden = true;
    clearChildren(outputBody);
    syncKeyedControls();

    if (detected === "jpeg") {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — JPEG Image Detected", [
          el(
            "p",
            undefined,
            "JPEG uses lossy compression (FF D8 FF) and CANNOT contain GhostEnvelope steganographic data. If a concealed PNG was converted to JPEG by a chat app or social platform, the embedded bytes were permanently destroyed.",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
            helpButton("help-formats", "Compatible file and carrier formats", onHelp),
          ),
        ]),
      );
      return;
    }

    if (detected === "webp") {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — WebP Image Detected", [
          el(
            "p",
            undefined,
            "WebP images (RIFF...WEBP) are not supported as GhostEnvelope carriers, and lossy WebP conversion destroys PNG LSB steganography. Use the original unmodified lossless .png carrier or .genv container.",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
            helpButton("help-formats", "Compatible file and carrier formats", onHelp),
          ),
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
            "Expected a GhostEnvelope container (.genv starting with GENV) or a lossless PNG image carrier (.png).",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-formats", "Compatible formats", onHelp),
            helpButton("help-troubleshooting", "Troubleshooting failed open", onHelp),
          ),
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
        importStatusArea.appendChild(
          el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
        );
        return;
      }

      envelopeBytes = bytes;
      session.trackSecretBuffer(envelopeBytes);
      envelopeInspection = res.value;
      importStatusArea.appendChild(
        createNotice(
          "ok",
          "GhostEnvelope (.genv) Detected",
          "Outer GENV v1 framing verified locally. Enter your secret below to authenticate and decrypt.",
        ),
      );
      renderEnvelopeInspectionCard(res.value);
      return;
    }

    // detected === "png"
    if (bytes.byteLength > APP_PNG_LIMITS.maxFileBytes) {
      wipeBytes(bytes);
      importStatusArea.appendChild(
        createNotice(
          "error",
          "RESOURCE_LIMIT — PNG Too Large",
          `PNG carrier exceeds the ${formatBytes(APP_PNG_LIMITS.maxFileBytes)} application PNG limit.`,
        ),
      );
      return;
    }

    const signal = importProgress.start("Inspecting lossless PNG carrier...");
    const pngRes = await workerClient.inspectPngCarrier(bytes, {
      signal,
      onProgress: (pct, stage) => {
        if (seq === jobSeq) importProgress.update(pct, formatWorkerStage(stage, pct));
      },
    });

    if (seq !== jobSeq) {
      wipeBytes(bytes);
      return;
    }

    if (!pngRes.ok) {
      importProgress.finish();
      wipeBytes(bytes);
      importStatusArea.appendChild(createErrorNotice(pngRes.error, onHelp));
      importStatusArea.appendChild(
        el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
      );
      return;
    }

    pngBytes = bytes;
    session.trackSecretBuffer(pngBytes);
    renderPngSummary(pngRes.value);
    syncKeyedControls();

    if (!pngRes.value.hasStandardStegoHeader) {
      importProgress.finish();
      importStatusArea.appendChild(
        createNotice("info", "PNG Inspected — No Standard GES1 Header Found", [
          el(
            "p",
            undefined,
            "No standard GES1 header appears at opaque pixels 0..31. This image may be a plain PNG, may have been recompressed/resized, or may use Keyed PNG Placement.",
          ),
          el(
            "p",
            { class: "small muted" },
            "If this carrier was created with Keyed Placement, check \"Use Keyed PNG Placement\" below, enter your placement key, and click Extract With Placement Key.",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-extract-image", "Keyed PNG extraction help", onHelp),
            helpButton("help-recompression", "Recompression warning", onHelp),
          ),
        ]),
      );
      return;
    }

    // Standard GES1 header present -> auto-extract ciphertext and inspect outer GENV header
    importProgress.update(45, "Standard GES1 header found — extracting ciphertext...");
    const extractRes = await workerClient.extractFromPng(
      pngBytes,
      { placement: "standard" },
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
      importStatusArea.appendChild(
        el(
          "div",
          { class: "row" },
          helpButton("help-recompression", "Why recompression breaks extraction", onHelp),
          helpButton("help-troubleshooting", "Troubleshooting extraction", onHelp),
        ),
      );
      return;
    }

    importProgress.update(80, "Inspecting extracted GENV v1 header...");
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
      lsbDepth: extractRes.value.lsbDepth,
      placement: extractRes.value.placement,
    };
    envelopeInspection = inspectRes.value;

    importStatusArea.appendChild(
      createNotice(
        "ok",
        "Embedded Envelope Extracted From PNG",
        `Extracted ${formatBytes(envelopeBytes.byteLength)} (${extractRes.value.lsbDepth}-bit LSB, standard placement). Enter your secret below to authenticate and decrypt.`,
      ),
    );
    renderEnvelopeInspectionCard(inspectRes.value);
  };

  // Keyed PNG Extraction handler
  extractKeyedBtn.addEventListener("click", () => {
    if (!pngBytes || importProgress.isRunning() || decryptProgress.isRunning()) return;
    const placementKey = placementKeyInput.value;
    if (placementKey.length === 0) return;

    const currentPng = pngBytes;
    const seq = ++jobSeq;
    abortBackgroundJobs();
    wipeOpenedState();
    outputCard.hidden = true;
    clearChildren(outputBody);
    clearChildren(importStatusArea);
    clearChildren(decryptErrorArea);

    extractKeyedBtn.disabled = true;
    const signal = importProgress.start("Extracting keyed PNG carrier...");

    void (async () => {
      try {
        const extractRes = await workerClient.extractFromPng(
          currentPng,
          { placement: "keyed", placementKey },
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
          importStatusArea.appendChild(
            el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
          );
          return;
        }

        importProgress.update(80, "Inspecting extracted GENV v1 header...");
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
          lsbDepth: extractRes.value.lsbDepth,
          placement: extractRes.value.placement,
        };
        envelopeInspection = inspectRes.value;

        importStatusArea.appendChild(
          createNotice(
            "ok",
            "Keyed PNG Envelope Extracted",
            `Extracted ${formatBytes(envelopeBytes.byteLength)} (${extractRes.value.lsbDepth}-bit LSB, keyed placement). Enter your envelope secret below to authenticate and decrypt.`,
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
          decryptErrorArea.appendChild(
            el(
              "div",
              { class: "row" },
              helpButton("help-troubleshooting", "Troubleshooting failed decryption", onHelp),
            ),
          );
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

  // =========================================================================
  // Session Clear Lifecycle Hook
  // =========================================================================
  session.trackViewUnsubscribe(
    session.onClear(() => {
      jobSeq++;
      abortBackgroundJobs();
      importProgress.reset();
      decryptProgress.reset();

      wipeOpenedState();
      wipeCarrierAndEnvelopeState();
      wipeParsedPrivateKey();
      wipeKeyBackupState();

      fileDropzone.reset();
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
      clearChildren(pngSummaryArea);
      pngSummaryArea.hidden = true;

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

  return el("div", { class: "stack" }, viewHeader, importCard, unlockCard, outputCard);
}
