/**
 * Verify Envelope, Carrier, Fingerprints & Local Policy Manager view.
 *
 * Security invariants:
 * - Pre-crypto structural & carrier metadata inspection (GENV v1/v2, PNG, BMP, JPEG) in dedicated Web Workers.
 * - Compressed PNG text chunks (`zTXt` / `iTXt`) are NEVER inflated (compression-bomb protection).
 * - Optional authenticated cryptographic verification (`keyCommit` + every chunk through `isFinal = 1`)
 *   immediately zeroes decrypted plaintext buffers and NEVER displays or exports plaintext.
 * - Out-of-band `gepub1...` key fingerprint verification + pure-local inline SVG QR code (`renderQrSvg`).
 * - Local Expiration & Key Manager displays only opaque policy IDs and non-secret counters/flags,
 *   requiring explicit destructive confirmation modals for Revoke, Delete Key, and Wipe All.
 * - Zero network calls, zero writes on default flows, zero inline styles, zero active content rendering.
 */

import {
  detectCarrierFormat,
  type CarrierExtractResult,
  type CarrierInspection,
  type QualifiedCarrierFormat,
} from "../../carriers/index.js";
import {
  parsePrivateKey,
  parsePublicKey,
  type KeyPair,
  type ParsedPublicKey,
} from "../../crypto/index.js";
import type { ManagedPolicySummary } from "../../policy-store/index.js";
import {
  APP_BMP_LIMITS,
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  GEKB_MAGIC,
  GENV_MAGIC,
  HARD_MAX_PAYLOAD_BYTES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  formatBytes,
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
} from "../components/index.js";
import {
  clearChildren,
  copyTextWithFallback,
  el,
  helpButton,
  readFileAsBytes,
  secretInputAttrs,
} from "../dom.js";
import { renderQrSvg } from "../qr.js";
import type { AppSession } from "../state.js";

type UnwrapOk<T> = T extends Promise<Result<infer U>> ? U : never;
type EnvelopeInspection = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>;
type PngCarrierInspection = UnwrapOk<ReturnType<GhostEnvelopeWorkerClient["inspectPngCarrier"]>>;
type UnlockCredential = Parameters<GhostEnvelopeWorkerClient["openEnvelope"]>[1];

type DetectedFileKind = "genv" | QualifiedCarrierFormat | "gekb" | "webp" | "unknown";
type LoadedKind = "none" | "genv" | QualifiedCarrierFormat;
type VerifyMethod = "password" | "x25519";

const MAX_INPUT_FILE_BYTES = HARD_MAX_PAYLOAD_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES;
const FINGERPRINT_ALLOWED_CHARS_RE = /^[0-9A-F\s:-]+$/;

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
  decrypt: "Authenticating chunks through isFinal = 1...",
  inspect: "Inspecting envelope framing...",
  verify: "Verifying integrity...",
  decoding: "Decoding image carrier...",
  extracting: "Extracting embedded envelope from carrier...",
};

interface FingerprintComparison {
  readonly matched: boolean;
  readonly firstDiffPos?: number;
  readonly diffGroup?: number;
  readonly detail: string;
}

function isCarrierLoaded(kind: LoadedKind): kind is QualifiedCarrierFormat {
  return kind === "png" || kind === "bmp" || kind === "jpeg";
}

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

function formatUtcMillis(epochMs: number): string {
  const d = new Date(epochMs);
  if (Number.isNaN(d.getTime())) return String(epochMs);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function formatCarrierExtractionScheme(
  meta: Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode">,
): string {
  const placementLabel = meta.placementMode === "keyed" ? "Keyed placement" : "Standard placement";
  const unitLabel = meta.format === "jpeg" ? "1-bit AC DCT (GEJ1)" : `${meta.bitsPerUnit}-bit LSB (GES1)`;
  return `${placementLabel} (${unitLabel})`;
}

function formatSlotSummary(info: EnvelopeInspection): string {
  if (info.version === 2) {
    const parts: string[] = ["Shared Argon2id Password Slot"];
    if (info.recipientKeySlotCount > 0) {
      parts.push(`${info.recipientKeySlotCount} × X25519 HPKE Slot(s) per compartment`);
    }
    return parts.join(" + ");
  }
  const parts: string[] = [];
  if (info.hasPasswordSlot) {
    parts.push("1 × Password Slot (0x01 Argon2id)");
  }
  if (info.recipientKeySlotCount > 0) {
    parts.push(`${info.recipientKeySlotCount} × Recipient Key Slot (0x02 HPKE X25519)`);
  }
  return parts.length > 0 ? parts.join(" + ") : "None";
}

function buildKvRow(key: string, value: string | Node, mono = false): HTMLTableRowElement {
  const td = el("td", mono ? { class: "mono" } : undefined, value);
  return el("tr", undefined, el("th", { scope: "row" }, key), td);
}

function compareOutOfBandFingerprint(
  actualFormatted: string,
  expectedRaw: string,
): FingerprintComparison {
  const expectedUpper = expectedRaw.trim().toUpperCase();
  const actualHex = actualFormatted.replace(/-/g, "");
  const expectedHex = expectedUpper.replace(/[\s:-]/g, "");

  if (
    FINGERPRINT_ALLOWED_CHARS_RE.test(expectedUpper) &&
    expectedHex.length === actualHex.length &&
    expectedHex === actualHex
  ) {
    const exactCanonical = expectedUpper === actualFormatted;
    return {
      matched: true,
      detail: exactCanonical
        ? "All 128 bits (32 hex characters across 8 groups) match exactly."
        : "All 128 bits (32 hex characters) match identically (normalized separators/casing).",
    };
  }

  // Highlight first differing character position clearly without echoing arbitrary untrusted text
  const useFormatted = expectedUpper.includes("-");
  const left = useFormatted ? actualFormatted : actualHex;
  const right = useFormatted ? expectedUpper : expectedHex;
  const maxLen = Math.max(left.length, right.length);
  let diffIdx = 0;
  while (diffIdx < maxLen && left[diffIdx] === right[diffIdx]) {
    diffIdx++;
  }
  const pos1Based = diffIdx + 1;
  const groupNum = useFormatted
    ? Math.min(8, Math.floor(diffIdx / 5) + 1)
    : Math.min(8, Math.floor(diffIdx / 4) + 1);

  return {
    matched: false,
    firstDiffPos: pos1Based,
    diffGroup: groupNum,
    detail:
      `First difference at ${useFormatted ? "character" : "hex character"} position ${pos1Based} ` +
      `(group ${groupNum} of 8; expected ${left.length} ${useFormatted ? "chars" : "hex chars"}, received ${right.length}). ` +
      "Do NOT trust this public key until the discrepancy is resolved over an independent channel.",
  };
}

export function renderVerifyView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  // --- Ephemeral local state (wiped on Clear Session or new file load) ---
  let jobSeq = 0;
  let loadedKind: LoadedKind = "none";
  let carrierBytes: Uint8Array | null = null;
  let envelopeBytes: Uint8Array | null = null;
  let envelopeInspection: EnvelopeInspection | null = null;
  let extractedMeta: Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode"> | null = null;
  let parsedKeyPair: KeyPair | null = null;
  let parsedPublicKey: ParsedPublicKey | null = null;
  let verifyMethod: VerifyMethod = "password";
  let verifyConfirmOpen = false;

  const wipeLoadedBuffers = (): void => {
    if (envelopeBytes) {
      session.releaseSecretBuffer(envelopeBytes);
      envelopeBytes = null;
    }
    if (carrierBytes) {
      session.releaseSecretBuffer(carrierBytes);
      carrierBytes = null;
    }
    loadedKind = "none";
    envelopeInspection = null;
    extractedMeta = null;
  };

  const wipeParsedPrivateKey = (): void => {
    if (parsedKeyPair) {
      session.releaseSecretBuffer(parsedKeyPair.privateKey);
      parsedKeyPair = null;
    }
  };

  // --- View Header ---
  const viewHeader = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "Verify Envelope, Carrier & Fingerprints"),
      el(
        "p",
        { class: "muted small" },
        "Inspect .genv (v1/v2) or PNG/JPEG/BMP carrier structure and metadata, optionally verify cryptographic authenticity without exporting plaintext, compare key fingerprints, and manage local expiration policies.",
      ),
    ),
    el(
      "div",
      { class: "row" },
      helpButton("help-verify", "How to verify envelope integrity and structure", onHelp),
      helpButton("help-metadata", "Carrier metadata inspection", onHelp),
      helpButton("help-fingerprints", "Out-of-band key fingerprint verification", onHelp),
    ),
  );

  // =========================================================================
  // Card 1: Structural & Metadata Inspector
  // =========================================================================
  const inspectProgress = createProgressController();
  const inspectResultArea = el("div", { class: "stack" });

  const inspectDropzone = createDropzone({
    id: "verify-file-dropzone",
    label: "Select .genv envelope or .png / .jpg / .bmp carrier to inspect",
    hint: "Performs non-destructive pre-crypto structural inspection (GENV v1/v2) and safe PNG, JPEG, or BMP metadata analysis locally.",
    accept: ".genv,.png,.jpg,.jpeg,.bmp,image/png,image/jpeg,image/bmp,*/*",
    onFiles: (files) => {
      const file = files[0];
      if (file) {
        void handleInspectFile(file);
      }
    },
  });

  const inspectorCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Structural & Metadata Inspector"),
      el(
        "div",
        { class: "row" },
        helpButton("help-verify", "Envelope structural verification", onHelp),
        helpButton("help-metadata", "Metadata privacy and carrier chunks", onHelp),
      ),
    ),
    inspectDropzone.element,
    inspectProgress.element,
    inspectResultArea,
  );

  // =========================================================================
  // Card 2: Optional Authenticated Integrity Verification (No Export)
  // =========================================================================
  const verifyKeyedToggle = el("input", {
    id: "verify-keyed-toggle",
    type: "checkbox",
  });
  const verifyKeyedToggleLabel = el(
    "label",
    { class: "checkbox-row", for: "verify-keyed-toggle" },
    verifyKeyedToggle,
    "Extract Carrier Using Keyed Placement",
  );

  const verifyPlacementInput = el(
    "input",
    secretInputAttrs({
      id: "verify-placement-key",
      type: "password",
      class: "input",
      placeholder: "Enter carrier placement key...",
    }),
  );
  const verifyPlacementToggleBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "verify-placement-key",
    },
    "Show",
  );
  const setVerifyPlacementVisible = (visible: boolean): void => {
    verifyPlacementInput.type = visible ? "text" : "password";
    verifyPlacementToggleBtn.setAttribute("aria-pressed", visible ? "true" : "false");
    verifyPlacementToggleBtn.textContent = visible ? "Hide" : "Show";
  };
  verifyPlacementToggleBtn.addEventListener("click", () => {
    setVerifyPlacementVisible(verifyPlacementInput.type === "password");
  });

  const verifyPlacementFieldWrap = el(
    "div",
    { class: "field", hidden: true },
    el("label", { for: "verify-placement-key" }, "Carrier Placement Key"),
    verifyPlacementInput,
    el("div", { class: "row" }, verifyPlacementToggleBtn),
  );

  const verifyCarrierKeyedSection = el(
    "div",
    { class: "stack", hidden: true },
    verifyKeyedToggleLabel,
    verifyPlacementFieldWrap,
  );

  verifyKeyedToggle.addEventListener("change", () => {
    verifyPlacementFieldWrap.hidden = !verifyKeyedToggle.checked;
    syncVerifyMethodAvailability();
  });

  // Credential switcher
  const verifyPwRadio = el("input", {
    id: "verify-method-password",
    type: "radio",
    name: "verify-cred-method",
    value: "password",
    checked: true,
  });
  const verifyPwRadioLabel = el(
    "label",
    { class: "radio-row", for: "verify-method-password" },
    verifyPwRadio,
    "Password",
  );

  const verifyKeyRadio = el("input", {
    id: "verify-method-x25519",
    type: "radio",
    name: "verify-cred-method",
    value: "x25519",
  });
  const verifyKeyRadioLabel = el(
    "label",
    { class: "radio-row", for: "verify-method-x25519" },
    verifyKeyRadio,
    "Private Key (gesec1...)",
  );

  const triggerVerifySubmit = (): void => {
    if (!runVerifyBtn.disabled) {
      runVerifyBtn.click();
    }
  };

  verifyPlacementInput.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      triggerVerifySubmit();
    }
  });

  const verifyPasswordField = createPasswordField({
    id: "verify-envelope-password",
    label: "Envelope Password",
    placeholder: "Enter password to verify authenticity (plaintext is never displayed)...",
    showStrength: false,
    showGenerator: false,
    helpAnchor: "help-passwords",
    onHelp,
    onSubmit: triggerVerifySubmit,
  });
  const verifyPwPanel = el("div", { class: "stack" }, verifyPasswordField.element);

  const verifyPrivKeyInput = el(
    "input",
    secretInputAttrs({
      id: "verify-private-key",
      type: "password",
      class: "input mono",
      placeholder: "gesec1...",
    }),
  );
  verifyPrivKeyInput.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      triggerVerifySubmit();
    }
  });
  const verifyPrivKeyToggleBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "verify-private-key",
    },
    "Show",
  );
  const setVerifyPrivKeyVisible = (visible: boolean): void => {
    verifyPrivKeyInput.type = visible ? "text" : "password";
    verifyPrivKeyToggleBtn.setAttribute("aria-pressed", visible ? "true" : "false");
    verifyPrivKeyToggleBtn.textContent = visible ? "Hide" : "Show";
  };
  verifyPrivKeyToggleBtn.addEventListener("click", () => {
    setVerifyPrivKeyVisible(verifyPrivKeyInput.type === "password");
  });

  const verifyPrivKeyPreview = el("div", { class: "stack" });
  const syncVerifyPrivateKey = (): void => {
    wipeParsedPrivateKey();
    clearChildren(verifyPrivKeyPreview);
    const raw = verifyPrivKeyInput.value.trim();
    if (raw.length === 0) return;

    const parsed = parsePrivateKey(raw);
    if (!parsed.ok) {
      verifyPrivKeyPreview.appendChild(
        createNotice("warn", "Private Key Not Valid Yet", parsed.error.message),
      );
      return;
    }

    parsedKeyPair = parsed.value;
    session.trackSecretBuffer(parsedKeyPair.privateKey);
    verifyPrivKeyPreview.appendChild(
      createNotice(
        "ok",
        "Private Key Ready in Volatile Memory",
        `Derived Public Fingerprint: ${parsedKeyPair.fingerprint}`,
      ),
    );
  };
  verifyPrivKeyInput.addEventListener("input", syncVerifyPrivateKey);

  const verifyKeyPanel = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el("label", { for: "verify-private-key" }, "Recipient Private Key (gesec1...)"),
      verifyPrivKeyInput,
      el("div", { class: "row" }, verifyPrivKeyToggleBtn),
    ),
    verifyPrivKeyPreview,
  );

  const syncVerifyMethodVisibility = (): void => {
    verifyPwPanel.hidden = verifyMethod !== "password";
    verifyKeyPanel.hidden = verifyMethod !== "x25519";
    verifyPwRadio.checked = verifyMethod === "password";
    verifyKeyRadio.checked = verifyMethod === "x25519";
  };

  const syncVerifyMethodAvailability = (): void => {
    // If keyed carrier extraction hasn't run yet, allow either method since outer slots aren't known yet.
    const insp = envelopeInspection;
    if (insp === null || (isCarrierLoaded(loadedKind) && verifyKeyedToggle.checked)) {
      verifyPwRadio.disabled = false;
      verifyKeyRadio.disabled = false;
      syncVerifyMethodVisibility();
      return;
    }

    verifyPwRadio.disabled = !insp.hasPasswordSlot;
    verifyKeyRadio.disabled = insp.recipientKeySlotCount === 0;
    if (insp.hasPasswordSlot && insp.recipientKeySlotCount === 0) {
      verifyMethod = "password";
    } else if (!insp.hasPasswordSlot && insp.recipientKeySlotCount > 0) {
      verifyMethod = "x25519";
    } else if (verifyMethod === "password" && !insp.hasPasswordSlot) {
      verifyMethod = "x25519";
    } else if (verifyMethod === "x25519" && insp.recipientKeySlotCount === 0) {
      verifyMethod = "password";
    }
    syncVerifyMethodVisibility();
  };

  verifyPwRadio.addEventListener("change", () => {
    if (verifyPwRadio.checked) {
      verifyMethod = "password";
      syncVerifyMethodVisibility();
    }
  });
  verifyKeyRadio.addEventListener("change", () => {
    if (verifyKeyRadio.checked) {
      verifyMethod = "x25519";
      syncVerifyMethodVisibility();
    }
  });

  const runVerifyBtn = el(
    "button",
    { type: "button", class: "btn btn-primary" },
    "Verify Cryptographic Authenticity (No Export)",
  );
  const verifyProgress = createProgressController();
  const verifyResultArea = el("div", { class: "stack" });

  const authVerifyCard = el(
    "section",
    { class: "card stack", hidden: true },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Optional Authenticated Integrity Verification (No Export)"),
      helpButton("help-verify", "Authenticated integrity verification without export", onHelp),
    ),
    el(
      "p",
      { class: "small muted" },
      "Verify key commitment and every AEAD chunk through isFinal = 1 inside the Web Worker. Plaintext is immediately wiped in memory and NEVER displayed or written to disk.",
    ),
    createNotice(
      "warn",
      "GENV v2 Verification Counts Toward Local Extraction Limits",
      "Full authenticated verification decrypts and verifies the envelope locally before immediately wiping plaintext. For GENV v2 envelopes with extraction limits, verification counts as a local extraction and will consume a single-use envelope (and permanently delete a 1-use local Device Wrapping Key) without showing plaintext.",
      { live: false },
    ),
    verifyCarrierKeyedSection,
    el("div", { class: "row" }, verifyPwRadioLabel, verifyKeyRadioLabel),
    verifyPwPanel,
    verifyKeyPanel,
    el("div", { class: "row" }, runVerifyBtn),
    verifyProgress.element,
    verifyResultArea,
  );

  // =========================================================================
  // Card 3: Out-of-Band Key Fingerprint Verifier
  // =========================================================================
  const pubKeyInput = el("input", {
    id: "verify-pubkey-input",
    type: "text",
    class: "input mono",
    placeholder: "gepub1...",
    autocomplete: "off",
    spellcheck: "false",
    autocorrect: "off",
    autocapitalize: "off",
  });

  const oobFingerprintInput = el("input", {
    id: "verify-oob-fingerprint",
    type: "text",
    class: "input mono",
    placeholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
    autocomplete: "off",
    spellcheck: "false",
    autocorrect: "off",
    autocapitalize: "off",
  });

  const fingerprintOutputArea = el("div", { class: "stack" });
  const comparisonOutputArea = el("div", { class: "stack" });

  const renderFingerprintComparison = (): void => {
    clearChildren(comparisonOutputArea);
    const expectedRaw = oobFingerprintInput.value.trim();
    if (expectedRaw.length === 0 || !parsedPublicKey) {
      return;
    }

    const cmp = compareOutOfBandFingerprint(parsedPublicKey.fingerprint, expectedRaw);
    if (cmp.matched) {
      comparisonOutputArea.appendChild(
        createNotice("ok", "", [
          el(
            "div",
            { class: "row" },
            createBadge("ok", "EXACT MATCH"),
            el("strong", undefined, "Out-of-Band Fingerprint Matches"),
          ),
          el("p", undefined, cmp.detail),
        ]),
      );
    } else {
      comparisonOutputArea.appendChild(
        createNotice("error", "", [
          el(
            "div",
            { class: "row" },
            createBadge("error", "MISMATCH"),
            el("strong", undefined, "Out-of-Band Fingerprint Does NOT Match"),
          ),
          el("p", undefined, cmp.detail),
        ]),
      );
    }
  };

  const renderPublicKeyFingerprint = (): void => {
    parsedPublicKey = null;
    clearChildren(fingerprintOutputArea);
    clearChildren(comparisonOutputArea);

    const raw = pubKeyInput.value.trim();
    if (raw.length === 0) {
      fingerprintOutputArea.appendChild(
        el(
          "p",
          { class: "small muted" },
          "Paste a recipient's gepub1... public key to compute its 128-bit SHA-256 fingerprint and offline SVG QR code.",
        ),
      );
      return;
    }

    const parsed = parsePublicKey(raw);
    if (!parsed.ok) {
      fingerprintOutputArea.appendChild(
        createNotice("error", "Invalid Public Key", parsed.error.message),
      );
      return;
    }

    parsedPublicKey = parsed.value;
    const fpPre = el("pre", { class: "code-block" });
    fpPre.textContent = parsed.value.fingerprint;

    const copyStatus = el("span", {
      class: "small muted",
      role: "status",
      "aria-live": "polite",
    });
    const copyFpBtn = el("button", { type: "button", class: "btn" }, "Copy Fingerprint");
    copyFpBtn.addEventListener("click", () => {
      const fpText = parsed.value.fingerprint;
      void copyTextWithFallback(fpText).then((copied) => {
        copyStatus.textContent = copied
          ? "Fingerprint copied to clipboard."
          : "Clipboard copy unavailable. Copy the fingerprint manually above.";
      });
    });

    // Uppercase Bech32m encodes in compact QR Alphanumeric mode Version 4
    const qrRes = renderQrSvg(
      parsed.value.encoded.toUpperCase(),
      `QR code for GhostEnvelope public key fingerprint ${parsed.value.fingerprint}`,
    );

    const qrWrap = el("div", { class: "stack" });
    if (qrRes.ok) {
      qrWrap.appendChild(el("strong", undefined, "Offline Public Key QR Code (SVG)"));
      qrWrap.appendChild(el("div", { class: "qr-container" }, qrRes.value));
      qrWrap.appendChild(
        el(
          "span",
          { class: "small muted" },
          "Generated 100% locally as inline SVG — zero network calls.",
        ),
      );
    } else {
      qrWrap.appendChild(createNotice("warn", "QR Unavailable", qrRes.error.message));
    }

    fingerprintOutputArea.appendChild(
      el(
        "div",
        { class: "grid-2" },
        el(
          "div",
          { class: "stack" },
          el(
            "div",
            { class: "row" },
            createBadge("ok", "Valid X25519 Public Key"),
            el("span", { class: "small muted" }, "128-bit SHA-256 Fingerprint"),
          ),
          fpPre,
          el("div", { class: "row" }, copyFpBtn, copyStatus),
          el("div", { class: "small muted mono" }, `Canonical Key: ${parsed.value.encoded}`),
        ),
        qrWrap,
      ),
    );

    renderFingerprintComparison();
  };

  pubKeyInput.addEventListener("input", renderPublicKeyFingerprint);
  oobFingerprintInput.addEventListener("input", renderFingerprintComparison);
  renderPublicKeyFingerprint();

  const fingerprintCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "3. Out-of-Band Key Fingerprint Verifier"),
      helpButton("help-fingerprints", "Key fingerprints and out-of-band identity verification", onHelp),
    ),
    el(
      "div",
      { class: "field" },
      el("label", { for: "verify-pubkey-input" }, "Public Key (gepub1...)"),
      pubKeyInput,
    ),
    fingerprintOutputArea,
    el(
      "div",
      { class: "field" },
      el(
        "label",
        { for: "verify-oob-fingerprint" },
        "Compare Against Fingerprint Received Out-of-Band (Optional)",
      ),
      oobFingerprintInput,
      el(
        "span",
        { class: "small muted" },
        "Verify over an independent channel (voice call, in person, or separate trusted chat) to detect key substitution.",
      ),
    ),
    comparisonOutputArea,
  );

  // =========================================================================
  // Card 4: Local Expiration & Key Manager
  // =========================================================================
  const policyListWrap = el("div", { class: "stack" });
  const policyActionStatus = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });

  const wipeAllPoliciesBtn = el(
    "button",
    {
      id: "verify-wipe-all-policies-btn",
      type: "button",
      class: "btn btn-danger",
    },
    "Wipe All Local Policy & Keys",
  );

  const policyManagerCard = el("section", {
    id: "verify-policy-manager-card",
    class: "card stack",
    tabindex: "-1",
  });

  const restorePolicyFocus = (preferredPolicyId?: string): void => {
    if (preferredPolicyId !== undefined) {
      const cards = policyListWrap.querySelectorAll<HTMLElement>("[data-policy-id]");
      for (const card of cards) {
        if (card.dataset.policyId === preferredPolicyId) {
          const btn = card.querySelector<HTMLButtonElement>("button:not(:disabled)");
          if (btn) {
            btn.focus();
            return;
          }
        }
      }
    }
    const fallbackBtn = policyListWrap.querySelector<HTMLButtonElement>("button:not(:disabled)");
    if (fallbackBtn) {
      fallbackBtn.focus();
      return;
    }
    if (!wipeAllPoliciesBtn.disabled) {
      wipeAllPoliciesBtn.focus();
      return;
    }
    policyManagerCard.focus();
  };

  const renderManagedPolicies = (): void => {
    clearChildren(policyListWrap);
    const policies: readonly ManagedPolicySummary[] = session.policyManager.listManagedPolicies();
    const health = session.policyManager.inspectStorageHealth();
    wipeAllPoliciesBtn.disabled = policies.length === 0 && health.totalPrefixedKeys === 0;

    if (health.corruptedRecordCount > 0 || health.corruptedHwm) {
      const issues: string[] = [];
      if (health.corruptedRecordCount > 0) {
        issues.push(`${health.corruptedRecordCount} corrupted policy record(s)`);
      }
      if (health.corruptedHwm) {
        issues.push("a corrupted high-water clock record");
      }
      policyListWrap.appendChild(
        createNotice(
          "error",
          "Corrupted Local Policy Storage Detected — Recovery Action Required",
          `Detected ${issues.join(" and ")} in this browser profile (${health.totalPrefixedKeys} total prefixed key(s)). Affected envelopes fail closed until corrupted state is cleared. Click "Wipe All Local Policy & Keys" below to recover (warning: wiping permanently removes any retained local device keys).`,
        ),
      );
    }

    if (policies.length === 0) {
      policyListWrap.appendChild(
        el(
          "p",
          { class: "small muted" },
          "No local extraction counters, revocation tombstones, or retained device-bound keys are currently stored in this browser profile.",
        ),
      );
      return;
    }

    for (const item of policies) {
      const isExpired =
        item.expiresAtMs > 0 && session.policyManager.isPolicyExpiredNow(item.expiresAtMs);
      const isExhausted = item.maxCount > 0 && item.usedCount >= item.maxCount;

      const stateBadge = item.revoked
        ? createBadge("error", "Revoked")
        : isExpired
          ? createBadge("warn", "Expired")
          : isExhausted
            ? createBadge("warn", "Exhausted")
            : createBadge("ok", "Active");

      const modeLabel = item.expireOnSessionEnd
        ? "Session-Only (Volatile Tab RAM)"
        : item.mode === "device-bound"
          ? "Device-Bound (Persistent Local)"
          : "Password-Portable Ledger (Persistent Local)";

      const keyBadge =
        item.mode === "device-bound"
          ? item.hasDeviceKey
            ? createBadge("info", "Local Key Retained")
            : createBadge("warn", "Local Key Deleted")
          : createBadge("info", "No Local Key (Portable)");

      const usageText =
        item.maxCount > 0
          ? `${item.usedCount} / ${item.maxCount} (${item.remainingCount ?? 0} remaining)`
          : `${item.usedCount} used (unlimited)`;

      const expiryText = item.expiresAtMs > 0 ? formatUtcMillis(item.expiresAtMs) : "No timestamp expiry";
      const updatedText = item.updatedAtMs > 0 ? formatUtcMillis(item.updatedAtMs) : "Unknown";

      const actionButtons: HTMLButtonElement[] = [];

      const revokeBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-danger",
          disabled: item.revoked && !item.hasDeviceKey,
        },
        "Revoke",
      );
      revokeBtn.addEventListener("click", () => {
        const gen = session.getState().sessionGeneration;
        void showConfirmDialog({
          title: "Revoke Local Policy?",
          message: "Mark this opaque policy ID revoked in this browser profile?",
          details: [
            `Opaque Policy ID: ${item.policyIdHex}`,
            item.mode === "device-bound"
              ? "Deletes any retained 32-byte local device key immediately and blocks reopening in this browser profile (subject to OS/profile backups)."
              : "Writes a non-secret local revocation tombstone blocking opening in this browser profile only (NOT cryptographic erasure of password-portable file copies).",
          ],
          confirmLabel: "Revoke",
          danger: true,
        }).then((confirmed) => {
          if (!confirmed || session.getState().sessionGeneration !== gen) return;
          clearChildren(policyActionStatus);
          const res = session.policyManager.revokePolicy(item.policyIdHex);
          if (!res.ok) {
            policyActionStatus.appendChild(createErrorNotice(res.error, onHelp));
          } else {
            policyActionStatus.appendChild(
              createNotice(
                "ok",
                "Policy Revoked Locally",
                `Opaque policy ${item.policyIdHex} is now marked revoked in this browser profile.`,
              ),
            );
          }
          renderManagedPolicies();
          restorePolicyFocus(item.policyIdHex);
        });
      });
      actionButtons.push(revokeBtn);

      if (item.hasDeviceKey) {
        const deleteKeyBtn = el(
          "button",
          {
            type: "button",
            class: "btn btn-danger",
          },
          "Delete Key",
        );
        deleteKeyBtn.addEventListener("click", () => {
          const gen = session.getState().sessionGeneration;
          void showConfirmDialog({
            title: "Delete Retained Local Device Key?",
            message: "Permanently delete the retained 32-byte local device key for this policy ID?",
            details: [
              `Opaque Policy ID: ${item.policyIdHex}`,
              item.expireOnSessionEnd
                ? "Zeros and removes the volatile session RAM key immediately."
                : "Deletes the retained device wrapping key from this browser profile immediately (subject to external backups).",
              "Once deleted, this device-bound envelope cannot be reopened even with the password.",
            ],
            confirmLabel: "Delete Key",
            danger: true,
          }).then((confirmed) => {
            if (!confirmed || session.getState().sessionGeneration !== gen) return;
            clearChildren(policyActionStatus);
            const res = session.policyManager.deleteDeviceKey(item.policyIdHex);
            if (!res.ok) {
              policyActionStatus.appendChild(createErrorNotice(res.error, onHelp));
            } else {
              policyActionStatus.appendChild(
                createNotice(
                  "ok",
                  "Local Device Key Deleted",
                  `Deleted retained local key for opaque policy ${item.policyIdHex}.`,
                ),
              );
            }
            renderManagedPolicies();
            restorePolicyFocus(item.policyIdHex);
          });
        });
        actionButtons.push(deleteKeyBtn);
      }

      const policyCard = el(
        "div",
        { class: "card stack", "data-policy-id": item.policyIdHex },
        el("div", { class: "row" }, stateBadge, keyBadge),
        el(
          "table",
          { class: "kv-table" },
          el(
            "tbody",
            undefined,
            buildKvRow("Opaque Policy ID", item.policyIdHex, true),
            buildKvRow("Mode & Scope", modeLabel),
            buildKvRow("Local Extractions", usageText),
            buildKvRow("Expiry (UTC)", expiryText),
            buildKvRow("Updated (UTC)", updatedText),
            buildKvRow("Revoked", item.revoked ? "Yes" : "No"),
          ),
        ),
        el("div", { class: "row" }, ...actionButtons),
      );
      policyListWrap.appendChild(policyCard);
    }
  };

  wipeAllPoliciesBtn.addEventListener("click", () => {
    const gen = session.getState().sessionGeneration;
    void showConfirmDialog({
      title: "Wipe All Local Policy & Keys?",
      message: "Delete ALL GhostEnvelope local extraction counters, revocation tombstones, and retained device keys in this browser profile?",
      details: [
        "All retained device-bound keys will be permanently removed (making those envelopes unopenable unless an external browser-profile backup exists).",
        "All local extraction counters and revocation tombstones for password-portable envelopes will be removed.",
        "Unrelated data for other applications on this origin is never touched.",
      ],
      confirmLabel: "Wipe All Local Policy & Keys",
      danger: true,
    }).then((confirmed) => {
      if (!confirmed || session.getState().sessionGeneration !== gen) return;
      clearChildren(policyActionStatus);
      session.policyManager.clearVolatileSession();
      const res = session.policyManager.wipeAllPersistentPolicies();
      if (!res.ok) {
        policyActionStatus.appendChild(createErrorNotice(res.error, onHelp));
      } else {
        policyActionStatus.appendChild(
          createNotice(
            "ok",
            "All Local Policy & Keys Wiped",
            `Removed ${res.value} persistent policy record(s) and wiped volatile session RAM keys.`,
          ),
        );
      }
      renderManagedPolicies();
      restorePolicyFocus();
    });
  });

  renderManagedPolicies();
  session.trackViewUnsubscribe(
    session.policyManager.subscribe(() => {
      renderManagedPolicies();
    }),
  );

  policyManagerCard.append(
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "4. Local Expiration & Key Manager"),
      createBadge("info", "Opaque IDs Only • Zero Plaintext"),
    ),
    createNotice(
      "info",
      "Local Policy Storage Boundary",
      "Displays only opaque 128-bit policy IDs, mode, counters, expiry, and revocation status stored locally in this browser profile (never passwords, messages, or filenames). Password-portable revocation and extraction limits are best-effort for this browser profile only; deleting a device-bound key destroys local decryption access (assuming no profile backup exists). Clear Session wipes session-only RAM keys while preserving persistent tombstones and persistent device keys.",
      { live: false },
    ),
    policyListWrap,
    el("div", { class: "row" }, wipeAllPoliciesBtn),
    policyActionStatus,
  );

  const handlePendingVerifyAnchor = (): void => {
    if (session.getState().activeView !== "verify") return;
    const anchor = session.consumeVerifyAnchor();
    if (anchor === "verify-policy-manager-card") {
      renderManagedPolicies();
      queueMicrotask(() => {
        const reducedMotion = Boolean(
          globalThis.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches,
        );
        policyManagerCard.scrollIntoView({
          behavior: reducedMotion ? "auto" : "smooth",
          block: "start",
        });
        policyManagerCard.focus({ preventScroll: true });
      });
    }
  };
  session.trackViewUnsubscribe(session.subscribe(handlePendingVerifyAnchor));
  handlePendingVerifyAnchor();

  // =========================================================================
  // Structural Inspection Render Helpers
  // =========================================================================

  const buildEnvelopeDetailsBlock = (
    info: EnvelopeInspection,
    heading: string,
    extraRows: readonly HTMLTableRowElement[] = [],
  ): HTMLElement => {
    const argonDesc =
      info.hasPasswordSlot && info.passwordKdf
        ? `m = ${info.passwordKdf.memoryKiB.toLocaleString()} KiB (${(info.passwordKdf.memoryKiB / 1024).toFixed(1)} MiB), t = ${info.passwordKdf.iterations}, p = ${info.passwordKdf.parallelism}`
        : "N/A (no password slot)";

    const rows: HTMLTableRowElement[] = [
      buildKvRow("Format Version", `GENV v${info.version}`),
      buildKvRow("AEAD Suite", formatAeadLabel(info.aead)),
    ];

    if (info.version === 2 && info.slotCapacityBytes !== undefined) {
      rows.push(
        buildKvRow(
          "Fixed Slot Capacity",
          `${formatBytes(info.slotCapacityBytes)} (${info.slotCapacityBytes.toLocaleString()} bytes per compartment)`,
        ),
      );
    }

    rows.push(
      buildKvRow(
        "Chunk Size",
        `${formatBytes(info.chunkSizeBytes)} (${info.chunkSizeBytes.toLocaleString()} bytes)`,
      ),
      buildKvRow("Chunk Count", String(info.chunkCount)),
      buildKvRow("Size-Bucket Padding Flag", info.padded ? "Enabled (CSPRNG padded)" : "Disabled"),
      buildKvRow("Slot Types", formatSlotSummary(info)),
      buildKvRow("Argon2id Parameters", argonDesc),
      buildKvRow("Header Size", `${formatBytes(info.headerBytes)} (${info.headerBytes} bytes)`),
      buildKvRow(
        "Total Envelope Size",
        `${formatBytes(info.totalBytes)} (${info.totalBytes.toLocaleString()} bytes)`,
      ),
      ...extraRows,
    );

    return el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        createBadge("ok", `Valid GENV v${info.version} Structure`),
        el("strong", undefined, heading),
      ),
      el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
      el(
        "p",
        { class: "small muted" },
        `Structural validity confirms canonical GENV v${info.version} outer framing only. Use Section 2 below to verify cryptographic authenticity under your secret.`,
      ),
    );
  };

  const buildPngAncillarySection = (png: PngCarrierInspection): HTMLElement => {
    const section = el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        el("strong", undefined, "Safe PNG Ancillary Metadata Inspector"),
        helpButton("help-metadata", "PNG metadata privacy and safe inspection", onHelp),
      ),
      el(
        "p",
        { class: "small muted" },
        "Compressed PNG text chunks (zTXt / iTXt) are NEVER inflated to prevent compression-bomb attacks.",
      ),
    );

    const hasExif = png.ancillaryChunks.some((c) => c.type === "eXIf");
    const hasZtxt = png.ancillaryChunks.some((c) => c.type === "zTXt");
    const hasItxt = png.ancillaryChunks.some((c) => c.type === "iTXt");

    if (hasExif || hasZtxt || hasItxt) {
      const flagged: string[] = [];
      if (hasExif) flagged.push("eXIf (EXIF camera/device/location metadata)");
      if (hasZtxt) flagged.push("zTXt (compressed text — NOT inflated)");
      if (hasItxt) flagged.push("iTXt (international/compressed text — NOT inflated)");

      section.appendChild(
        createNotice(
          "warn",
          "Sensitive or Compressed PNG Metadata Present",
          `Detected: ${flagged.join("; ")}. Compressed text chunks are NEVER inflated. GhostEnvelope strips all ancillary metadata by default when creating a concealed PNG.`,
        ),
      );
    }

    if (png.ancillaryChunks.length === 0) {
      section.appendChild(
        createNotice(
          "ok",
          "Metadata Stripped / Clean",
          "No ancillary PNG chunks found (critical IHDR / PLTE / IDAT / IEND chunks only).",
        ),
      );
      return section;
    }

    const tbody = el("tbody");
    for (const chunk of png.ancillaryChunks) {
      let previewNode: Node | string;
      if (chunk.type === "zTXt" || chunk.type === "iTXt") {
        previewNode = el(
          "span",
          { class: "small" },
          "Compressed text chunk — NEVER inflated (compression-bomb protection)",
        );
      } else if (chunk.type === "eXIf") {
        previewNode = el(
          "span",
          { class: "small" },
          "EXIF metadata block present (may contain device, timestamp, or GPS data)",
        );
      } else if (chunk.preview !== undefined) {
        previewNode = el("code", { class: "mono small" }, chunk.preview);
      } else {
        previewNode = el("span", { class: "small muted" }, "Binary/non-text ancillary chunk");
      }

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", { scope: "row", class: "mono" }, chunk.type),
          el("td", undefined, `${formatBytes(chunk.byteLength)} (${chunk.byteLength.toLocaleString()} B)`),
          el("td", undefined, previewNode),
        ),
      );
    }

    const table = el(
      "table",
      { class: "kv-table" },
      el(
        "thead",
        undefined,
        el(
          "tr",
          undefined,
          el("th", { scope: "col" }, "Chunk Type"),
          el("th", { scope: "col" }, "Byte Size"),
          el("th", { scope: "col" }, "Bounded Safe Preview / Status"),
        ),
      ),
      tbody,
    );

    section.appendChild(el("div", { class: "metadata-table-wrap" }, table));
    return section;
  };

  const buildCarrierMetadataSection = (info: CarrierInspection): HTMLElement => {
    const fmtLabel = CARRIER_FORMAT_LABELS[info.format];
    const section = el(
      "div",
      { class: "stack" },
      el(
        "div",
        { class: "row" },
        el("strong", undefined, `Safe ${fmtLabel} Metadata Inspector`),
        helpButton("help-metadata", "Carrier metadata privacy and safe inspection", onHelp),
      ),
    );

    if (info.metadataSummary.length === 0) {
      section.appendChild(
        createNotice(
          "ok",
          "Metadata Stripped / Clean",
          `No embedded EXIF or descriptive metadata fields detected in this ${fmtLabel} carrier.`,
        ),
      );
      return section;
    }

    const sensitiveFields = info.metadataSummary.filter((f) => f.sensitive);
    if (sensitiveFields.length > 0) {
      section.appendChild(
        createNotice(
          "warn",
          "Privacy-Sensitive Metadata Present",
          `Detected ${sensitiveFields.length} privacy-sensitive field(s) (such as location, device identifiers, or timestamps). GhostEnvelope strips sensitive metadata by default during carrier export.`,
        ),
      );
    }

    const tbody = el("tbody");
    for (const field of info.metadataSummary) {
      const valueCell = el(
        "td",
        undefined,
        el("span", { class: "mono small" }, field.value),
        field.sensitive ? " " : null,
        field.sensitive ? createBadge("warn", "Sensitive") : null,
      );
      tbody.appendChild(
        el(
          "tr",
          undefined,
          el("th", { scope: "row" }, field.key),
          valueCell,
        ),
      );
    }

    section.appendChild(el("table", { class: "kv-table" }, tbody));
    return section;
  };

  // =========================================================================
  // Async Workflows
  // =========================================================================

  const handleInspectFile = async (file: File): Promise<void> => {
    const seq = ++jobSeq;
    inspectProgress.reset();
    verifyProgress.reset();
    runVerifyBtn.disabled = false;
    wipeLoadedBuffers();
    clearChildren(inspectResultArea);
    clearChildren(verifyResultArea);
    authVerifyCard.hidden = true;
    verifyCarrierKeyedSection.hidden = true;
    verifyKeyedToggle.checked = false;
    verifyPlacementFieldWrap.hidden = true;

    if (file.size === 0) {
      inspectResultArea.appendChild(
        createNotice("error", "Empty File", "The selected file is 0 bytes and cannot be inspected."),
      );
      return;
    }

    if (file.size > MAX_INPUT_FILE_BYTES) {
      inspectResultArea.appendChild(
        createNotice(
          "error",
          "RESOURCE_LIMIT — File Too Large",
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
      inspectResultArea.appendChild(
        createNotice("error", "File Read Failed", "Could not read the selected file locally."),
      );
      return;
    }

    if (seq !== jobSeq) {
      wipeBytes(bytes);
      return;
    }

    const detected = detectFileMagic(bytes);

    if (detected === "gekb") {
      wipeBytes(bytes);
      inspectResultArea.appendChild(
        createNotice("info", "Encrypted Private Key Backup (.gekey / GEKB v1) Detected", [
          el(
            "p",
            undefined,
            `Detected GEKB v1 encrypted key backup (${formatBytes(file.size)}). Use the Open view to unlock a .gekey backup when decrypting an envelope.`,
          ),
          el("div", { class: "row" }, helpButton("help-recovery", "Encrypted key backup help", onHelp)),
        ]),
      );
      return;
    }

    if (detected === "webp") {
      wipeBytes(bytes);
      inspectResultArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — WebP Image Detected", [
          el(
            "p",
            undefined,
            "WebP is not currently a supported carrier format, and lossy WebP conversion destroys steganographic payloads. Use PNG, BMP, JPEG, or .genv files.",
          ),
          el(
            "div",
            { class: "row" },
            helpButton("help-recompression", "Why image recompression destroys data", onHelp),
            helpButton("help-formats", "Supported formats", onHelp),
          ),
        ]),
      );
      return;
    }

    if (detected === "unknown") {
      wipeBytes(bytes);
      inspectResultArea.appendChild(
        createNotice("error", "UNSUPPORTED_FORMAT — Unrecognized File", [
          el(
            "p",
            undefined,
            "Expected a GhostEnvelope container (.genv v1/v2 starting with GENV) or a supported image carrier (PNG, JPEG, or BMP).",
          ),
          el("div", { class: "row" }, helpButton("help-formats", "Compatible formats", onHelp)),
        ]),
      );
      return;
    }

    if (detected === "genv") {
      const signal = inspectProgress.start("Inspecting GENV structure...");
      const res = await workerClient.inspectEnvelope(bytes, {
        signal,
        onProgress: (pct, stage) => {
          if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
        },
      });

      if (seq !== jobSeq) {
        wipeBytes(bytes);
        return;
      }

      inspectProgress.finish();

      if (!res.ok) {
        wipeBytes(bytes);
        inspectResultArea.appendChild(
          el("div", { class: "row" }, createBadge("error", "Invalid GENV Structure")),
        );
        inspectResultArea.appendChild(createErrorNotice(res.error, onHelp));
        return;
      }

      loadedKind = "genv";
      envelopeBytes = bytes;
      session.trackSecretBuffer(envelopeBytes);
      envelopeInspection = res.value;

      inspectResultArea.appendChild(
        buildEnvelopeDetailsBlock(res.value, `GhostEnvelope (.genv v${res.value.version}) Structural Inspection`),
      );

      authVerifyCard.hidden = false;
      verifyCarrierKeyedSection.hidden = true;
      syncVerifyMethodAvailability();
      return;
    }

    // Qualified image carriers: "png" | "bmp" | "jpeg"
    const fmtLabel = CARRIER_FORMAT_LABELS[detected];
    const maxCarrierBytes = CARRIER_MAX_FILE_BYTES[detected];
    if (bytes.byteLength > maxCarrierBytes) {
      wipeBytes(bytes);
      inspectResultArea.appendChild(
        createNotice(
          "error",
          `RESOURCE_LIMIT — ${fmtLabel} Too Large`,
          `${fmtLabel} file exceeds the ${formatBytes(maxCarrierBytes)} application ${fmtLabel} limit.`,
        ),
      );
      return;
    }

    if (detected === "png") {
      const signal = inspectProgress.start("Inspecting PNG carrier and ancillary metadata...");
      const pngRes = await workerClient.inspectPngCarrier(bytes, {
        signal,
        onProgress: (pct, stage) => {
          if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
        },
      });

      if (seq !== jobSeq) {
        wipeBytes(bytes);
        return;
      }

      if (!pngRes.ok) {
        inspectProgress.finish();
        wipeBytes(bytes);
        inspectResultArea.appendChild(
          el("div", { class: "row" }, createBadge("error", "Invalid PNG Carrier")),
        );
        inspectResultArea.appendChild(createErrorNotice(pngRes.error, onHelp));
        return;
      }

      const png = pngRes.value;
      loadedKind = "png";
      carrierBytes = bytes;
      session.trackSecretBuffer(carrierBytes);

      const pngTable = el(
        "table",
        { class: "kv-table" },
        el(
          "tbody",
          undefined,
          buildKvRow("Carrier Format", "PNG (Lossless — GES1 RGB LSB)"),
          buildKvRow(
            "Dimensions",
            `${png.width} × ${png.height} px (${(png.width * png.height).toLocaleString()} total pixels)`,
          ),
          buildKvRow("Bit Depth", `${png.bitDepth}-bit`),
          buildKvRow(
            "Color Type",
            PNG_COLOR_TYPE_LABELS[png.colorType] ?? `Color Type ${png.colorType}`,
          ),
          buildKvRow("Interlace", png.interlaced ? "Adam7 Interlaced" : "None"),
          buildKvRow("Eligible Opaque Pixels (alpha = 255)", png.eligiblePixels.toLocaleString()),
          buildKvRow(
            "1-bit LSB Capacity",
            `${formatBytes(png.capacity1BitBytes)} (${png.capacity1BitBytes.toLocaleString()} bytes)`,
          ),
          buildKvRow(
            "2-bit LSB Capacity",
            `${formatBytes(png.capacity2BitBytes)} (${png.capacity2BitBytes.toLocaleString()} bytes)`,
          ),
          buildKvRow(
            "Standard GES1 Header",
            png.hasStandardStegoHeader
              ? createBadge("ok", "Detected at pixels 0..31")
              : createBadge("info", "Not detected (plain PNG, recompressed, or keyed placement)"),
          ),
        ),
      );

      inspectResultArea.appendChild(
        el(
          "div",
          { class: "stack" },
          el(
            "div",
            { class: "row" },
            createBadge("ok", "Valid Lossless PNG"),
            el("strong", undefined, "PNG Carrier Inspection"),
          ),
          pngTable,
        ),
      );

      if (png.hasStandardStegoHeader) {
        inspectProgress.update(50, "Standard GES1 header found — extracting nested .genv...");
        const extractRes = await workerClient.extractCarrier(carrierBytes, undefined, {
          signal,
          onProgress: (pct, stage) => {
            if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
          },
        });

        if (seq !== jobSeq) {
          if (extractRes.ok) wipeBytes(extractRes.value.envelopeBytes);
          return;
        }

        if (!extractRes.ok) {
          inspectProgress.finish();
          inspectResultArea.appendChild(createErrorNotice(extractRes.error, onHelp));
        } else {
          inspectProgress.update(80, "Inspecting nested GENV header...");
          const nestedRes = await workerClient.inspectEnvelope(extractRes.value.envelopeBytes, {
            signal,
            onProgress: (pct, stage) => {
              if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
            },
          });

          if (seq !== jobSeq) {
            wipeBytes(extractRes.value.envelopeBytes);
            return;
          }

          inspectProgress.finish();

          if (!nestedRes.ok) {
            wipeBytes(extractRes.value.envelopeBytes);
            inspectResultArea.appendChild(createErrorNotice(nestedRes.error, onHelp));
          } else {
            envelopeBytes = extractRes.value.envelopeBytes;
            session.trackSecretBuffer(envelopeBytes);
            envelopeInspection = nestedRes.value;
            extractedMeta = {
              format: extractRes.value.format,
              bitsPerUnit: extractRes.value.bitsPerUnit,
              placementMode: extractRes.value.placementMode,
            };

            const capBytes =
              extractRes.value.bitsPerUnit === 2 ? png.capacity2BitBytes : png.capacity1BitBytes;
            const utilPct =
              capBytes > 0 ? ((envelopeBytes.byteLength / capBytes) * 100).toFixed(1) : "0.0";

            inspectResultArea.appendChild(
              buildEnvelopeDetailsBlock(nestedRes.value, "Nested .genv Envelope Inside PNG", [
                buildKvRow(
                  "Stego Mode & Utilization",
                  `${formatCarrierExtractionScheme(extractedMeta)} • ${utilPct}% of ${formatBytes(capBytes)} capacity`,
                ),
              ]),
            );
          }
        }
      } else {
        inspectProgress.finish();
        inspectResultArea.appendChild(
          createNotice(
            "info",
            "No Standard GES1 Header Found",
            "If this PNG was created with Keyed Carrier Placement, enable \"Extract Carrier Using Keyed Placement\" in Section 2 below and supply your placement key to verify authenticity.",
          ),
        );
      }

      inspectResultArea.appendChild(buildPngAncillarySection(png));

      authVerifyCard.hidden = false;
      verifyCarrierKeyedSection.hidden = false;
      if (!png.hasStandardStegoHeader) {
        verifyKeyedToggle.checked = true;
        verifyPlacementFieldWrap.hidden = false;
      }
      syncVerifyMethodAvailability();
      return;
    }

    // BMP or JPEG carrier inspection via unified CarrierAdapter
    const signal = inspectProgress.start(`Inspecting ${fmtLabel} carrier and metadata...`);
    const carrierRes = await workerClient.inspectCarrier(bytes, {
      signal,
      onProgress: (pct, stage) => {
        if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
      },
    });

    if (seq !== jobSeq) {
      wipeBytes(bytes);
      return;
    }

    if (!carrierRes.ok) {
      inspectProgress.finish();
      wipeBytes(bytes);
      inspectResultArea.appendChild(
        el("div", { class: "row" }, createBadge("error", `Invalid ${fmtLabel} Carrier`)),
      );
      inspectResultArea.appendChild(createErrorNotice(carrierRes.error, onHelp));
      return;
    }

    const carrierInfo = carrierRes.value;
    loadedKind = detected;
    carrierBytes = bytes;
    session.trackSecretBuffer(carrierBytes);

    const carrierRows: HTMLTableRowElement[] = [
      buildKvRow(
        "Carrier Format",
        detected === "jpeg" ? "JPEG (Quantized AC DCT — GEJ1)" : "BMP (Lossless — GES1 RGB LSB)",
      ),
      buildKvRow(
        "Dimensions",
        `${carrierInfo.width} × ${carrierInfo.height} px (${(carrierInfo.width * carrierInfo.height).toLocaleString()} total pixels)`,
      ),
      buildKvRow("Color / Encoding", carrierInfo.colorSummary),
      buildKvRow("Bit Depth", `${carrierInfo.bitDepth}-bit`),
      buildKvRow(
        "File Size",
        `${formatBytes(carrierInfo.fileBytes)} (${carrierInfo.fileBytes.toLocaleString()} bytes)`,
      ),
      buildKvRow(
        detected === "jpeg" ? "1-bit AC DCT Capacity (GEJ1)" : "1-bit LSB Capacity",
        `${formatBytes(carrierInfo.capacityBytes.primary)} (${carrierInfo.capacityBytes.primary.toLocaleString()} bytes)`,
      ),
    ];

    if (carrierInfo.capacityBytes.extended !== undefined) {
      carrierRows.push(
        buildKvRow(
          "2-bit LSB Capacity",
          `${formatBytes(carrierInfo.capacityBytes.extended)} (${carrierInfo.capacityBytes.extended.toLocaleString()} bytes)`,
        ),
      );
    }

    if (carrierInfo.exifOrientation !== undefined) {
      carrierRows.push(buildKvRow("EXIF Orientation", String(carrierInfo.exifOrientation)));
    }

    inspectResultArea.appendChild(
      el(
        "div",
        { class: "stack" },
        el(
          "div",
          { class: "row" },
          createBadge("ok", `Valid ${fmtLabel} Carrier`),
          el("strong", undefined, `${fmtLabel} Carrier Inspection`),
        ),
        el("table", { class: "kv-table" }, el("tbody", undefined, ...carrierRows)),
      ),
    );

    // Attempt standard extraction unless carrier inspection already proved no standard header exists
    const hasStandardHeader = carrierInfo.hasStandardStegoHeader;
    const headerTag = detected === "jpeg" ? "GEJ1" : "GES1";
    let foundStandardEnvelope = false;

    if (hasStandardHeader === false) {
      inspectProgress.finish();
      inspectResultArea.appendChild(
        createNotice(
          "info",
          `No Standard ${headerTag} Header Found`,
          `If this ${fmtLabel} was created with Keyed Carrier Placement, enable "Extract Carrier Using Keyed Placement" in Section 2 below and supply your placement key to verify authenticity.`,
        ),
      );
    } else {
      inspectProgress.update(50, `Checking ${fmtLabel} for standard embedded envelope...`);
      const extractRes = await workerClient.extractCarrier(carrierBytes, undefined, {
        signal,
        onProgress: (pct, stage) => {
          if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
        },
      });

      if (seq !== jobSeq) {
        if (extractRes.ok) wipeBytes(extractRes.value.envelopeBytes);
        return;
      }

      if (!extractRes.ok) {
        inspectProgress.finish();
        if (
          extractRes.error.reason === "NO_EMBEDDED_ENVELOPE" ||
          extractRes.error.reason === "PLACEMENT_MODE_MISMATCH"
        ) {
          inspectResultArea.appendChild(
            createNotice(
              "info",
              `No Standard ${headerTag} Header Found`,
              `If this ${fmtLabel} was created with Keyed Carrier Placement, enable "Extract Carrier Using Keyed Placement" in Section 2 below and supply your placement key to verify authenticity.`,
            ),
          );
        } else {
          inspectResultArea.appendChild(createErrorNotice(extractRes.error, onHelp));
        }
      } else {
        inspectProgress.update(80, "Inspecting nested GENV header...");
        const nestedRes = await workerClient.inspectEnvelope(extractRes.value.envelopeBytes, {
          signal,
          onProgress: (pct, stage) => {
            if (seq === jobSeq) inspectProgress.update(pct, formatWorkerStage(stage, pct));
          },
        });

        if (seq !== jobSeq) {
          wipeBytes(extractRes.value.envelopeBytes);
          return;
        }

        inspectProgress.finish();

        if (!nestedRes.ok) {
          wipeBytes(extractRes.value.envelopeBytes);
          inspectResultArea.appendChild(createErrorNotice(nestedRes.error, onHelp));
        } else {
          foundStandardEnvelope = true;
          envelopeBytes = extractRes.value.envelopeBytes;
          session.trackSecretBuffer(envelopeBytes);
          envelopeInspection = nestedRes.value;
          extractedMeta = {
            format: extractRes.value.format,
            bitsPerUnit: extractRes.value.bitsPerUnit,
            placementMode: extractRes.value.placementMode,
          };

          const capBytes =
            extractRes.value.bitsPerUnit === 2 && carrierInfo.capacityBytes.extended !== undefined
              ? carrierInfo.capacityBytes.extended
              : carrierInfo.capacityBytes.primary;
          const utilPct =
            capBytes > 0 ? ((envelopeBytes.byteLength / capBytes) * 100).toFixed(1) : "0.0";

          inspectResultArea.appendChild(
            buildEnvelopeDetailsBlock(nestedRes.value, `Nested .genv Envelope Inside ${fmtLabel}`, [
              buildKvRow(
                "Stego Mode & Utilization",
                `${formatCarrierExtractionScheme(extractedMeta)} • ${utilPct}% of ${formatBytes(capBytes)} capacity`,
              ),
            ]),
          );
        }
      }
    }

    inspectResultArea.appendChild(buildCarrierMetadataSection(carrierInfo));

    authVerifyCard.hidden = false;
    verifyCarrierKeyedSection.hidden = false;
    if (!foundStandardEnvelope) {
      verifyKeyedToggle.checked = true;
      verifyPlacementFieldWrap.hidden = false;
    }
    syncVerifyMethodAvailability();
  };

  const confirmV2Verification = (): Promise<boolean> =>
    showConfirmDialog({
      title: "Confirm GENV v2 Authenticated Verification",
      message:
        "Full authenticated verification of a GENV v2 envelope counts toward local extraction limits and will consume a single-use envelope without showing plaintext.",
      details: [
        "Authenticated verification decrypts the envelope locally before immediately wiping plaintext, so it counts as 1 local extraction.",
        "If this envelope is single-use (or on its final allowed extraction), verifying it here will exhaust the limit and permanently delete a 1-use local Device Wrapping Key.",
        "Plaintext is NEVER displayed or exported by this tool. Use the Open view instead if you need to read or save the decrypted content.",
      ],
      confirmLabel: "Verify Anyway (Counts as Extraction)",
      cancelLabel: "Cancel",
      danger: true,
    });

  // Authenticated Integrity Verification (No Export) handler
  runVerifyBtn.addEventListener("click", () => {
    if (
      loadedKind === "none" ||
      verifyConfirmOpen ||
      verifyProgress.isRunning() ||
      inspectProgress.isRunning()
    ) {
      return;
    }
    clearChildren(verifyResultArea);

    const needsKeyedExtract =
      isCarrierLoaded(loadedKind) && (verifyKeyedToggle.checked || envelopeBytes === null);

    let placementKey = "";
    if (needsKeyedExtract) {
      placementKey = verifyPlacementInput.value;
      if (placementKey.length === 0) {
        verifyResultArea.appendChild(
          createNotice(
            "warn",
            "Placement Key Required",
            "Enter the carrier placement key to locate and verify a keyed carrier.",
          ),
        );
        return;
      }
    }

    let cred: UnlockCredential;
    let tempPrivKeyCopy: Uint8Array | null = null;

    if (verifyMethod === "password") {
      const pw = verifyPasswordField.getValue();
      if (pw.length === 0) {
        verifyResultArea.appendChild(
          createNotice("warn", "Password Required", "Enter the envelope password to verify authenticity."),
        );
        return;
      }
      cred = { type: "password", password: pw };
    } else {
      if (!parsedKeyPair) syncVerifyPrivateKey();
      if (!parsedKeyPair) {
        verifyResultArea.appendChild(
          createNotice("warn", "Valid Private Key Required", "Paste a valid gesec1... private key above."),
        );
        return;
      }
      tempPrivKeyCopy = new Uint8Array(parsedKeyPair.privateKey);
      cred = { type: "x25519", privateKey: tempPrivKeyCopy };
    }

    const seq = ++jobSeq;
    const myGen = session.getState().sessionGeneration;
    const currentCarrier = carrierBytes;
    const currentEnv = envelopeBytes;
    const isKnownV2 =
      !needsKeyedExtract &&
      (envelopeInspection?.version === 2 ||
        (currentEnv !== null && currentEnv.byteLength >= 5 && currentEnv[4] === 2));

    runVerifyBtn.disabled = true;

    void (async () => {
      let tempExtractedBytes: Uint8Array | null = null;
      try {
        if (isKnownV2) {
          verifyConfirmOpen = true;
          let confirmed = false;
          try {
            confirmed = await confirmV2Verification();
          } finally {
            verifyConfirmOpen = false;
          }
          if (!confirmed || seq !== jobSeq || myGen !== session.getState().sessionGeneration) {
            if (seq === jobSeq && myGen === session.getState().sessionGeneration) {
              runVerifyBtn.disabled = false;
            }
            return;
          }
        }

        let signal = verifyProgress.start(
          needsKeyedExtract
            ? "Extracting keyed carrier in worker..."
            : "Verifying cryptographic authenticity in worker...",
        );

        let targetEnv: Uint8Array | null = currentEnv;
        let usedPlacement: Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode"> | null =
          extractedMeta;

        if (needsKeyedExtract) {
          if (!currentCarrier) {
            if (seq === jobSeq) {
              verifyProgress.finish();
              runVerifyBtn.disabled = false;
            }
            return;
          }
          const extRes = await workerClient.extractCarrier(
            currentCarrier,
            { placementKey },
            {
              signal,
              onProgress: (pct, stage) => {
                if (seq === jobSeq) verifyProgress.update(pct, formatWorkerStage(stage, pct));
              },
            },
          );

          if (seq !== jobSeq) {
            if (extRes.ok) wipeBytes(extRes.value.envelopeBytes);
            return;
          }

          if (!extRes.ok) {
            verifyProgress.finish();
            runVerifyBtn.disabled = false;
            verifyResultArea.appendChild(createErrorNotice(extRes.error, onHelp));
            return;
          }

          tempExtractedBytes = extRes.value.envelopeBytes;
          targetEnv = tempExtractedBytes;
          usedPlacement = {
            format: extRes.value.format,
            bitsPerUnit: extRes.value.bitsPerUnit,
            placementMode: extRes.value.placementMode,
          };

          if (tempExtractedBytes.byteLength >= 5 && tempExtractedBytes[4] === 2) {
            verifyProgress.finish();
            verifyConfirmOpen = true;
            let confirmed = false;
            try {
              confirmed = await confirmV2Verification();
            } finally {
              verifyConfirmOpen = false;
            }
            if (!confirmed || seq !== jobSeq) {
              if (seq === jobSeq) {
                runVerifyBtn.disabled = false;
              }
              return;
            }
            signal = verifyProgress.start("Authenticating key commitment and all chunks...");
          }
        }

        if (!targetEnv) {
          if (seq === jobSeq) {
            verifyProgress.finish();
            runVerifyBtn.disabled = false;
            verifyResultArea.appendChild(
              createNotice("error", "No Envelope Loaded", "Load a valid .genv or concealed image carrier first."),
            );
          }
          return;
        }

        verifyProgress.update(35, "Authenticating key commitment and all chunks...");
        const openRes = await workerClient.openEnvelope(targetEnv, cred, {
          signal,
          policyHooks: session.policyManager.createEnvelopePolicyHooks(),
          onProgress: (pct, stage) => {
            if (seq === jobSeq) verifyProgress.update(pct, formatWorkerStage(stage, pct));
          },
        });

        if (seq !== jobSeq) {
          if (openRes.ok) {
            wipeBytes(openRes.value.payload);
            if (openRes.value.archiveEntries) {
              for (const entry of openRes.value.archiveEntries) {
                wipeBytes(entry.bytes);
              }
            }
          }
          return;
        }

        verifyProgress.finish();
        runVerifyBtn.disabled = false;

        if (!openRes.ok) {
          verifyResultArea.appendChild(createErrorNotice(openRes.error, onHelp));
          verifyResultArea.appendChild(
            el("div", { class: "row" }, helpButton("help-troubleshooting", "Troubleshooting", onHelp)),
          );
          return;
        }

        // Capture ONLY non-sensitive metadata and IMMEDIATELY wipe all plaintext bytes!
        const verifiedKind = openRes.value.kind;
        const verifiedSize = openRes.value.payload.byteLength;
        const verifiedAead = openRes.value.aead;
        const verifiedPadded = openRes.value.padded;
        const verifiedVersion = openRes.value.envelopeVersion ?? 1;
        const verifiedEntryCount = openRes.value.archiveEntries?.length;
        const verifiedPolicy = openRes.value.policy;

        wipeBytes(openRes.value.payload);
        if (openRes.value.archiveEntries) {
          for (const entry of openRes.value.archiveEntries) {
            wipeBytes(entry.bytes);
          }
        }

        const rows: HTMLTableRowElement[] = [
          buildKvRow("Cryptographic Check", "keyCommit + all AEAD chunks verified through isFinal = 1 + EOF"),
          buildKvRow("Verified Envelope Version", `GENV v${verifiedVersion}`),
          buildKvRow("Verified Payload Kind", PAYLOAD_KIND_LABELS[verifiedKind]),
          buildKvRow(
            "Verified Exact Plaintext Size",
            `${formatBytes(verifiedSize)} (${verifiedSize.toLocaleString()} bytes)`,
          ),
          buildKvRow(
            "Envelope Protection",
            `${formatAeadLabel(verifiedAead)}${verifiedPadded ? " • Size-bucket padded" : ""}`,
          ),
        ];

        if (verifiedKind === "archive" && verifiedEntryCount !== undefined) {
          rows.push(buildKvRow("Verified Archive Entries", `${verifiedEntryCount} file(s)`));
        }

        if (usedPlacement) {
          rows.push(
            buildKvRow(
              `${CARRIER_FORMAT_LABELS[usedPlacement.format]} Carrier Mode`,
              formatCarrierExtractionScheme(usedPlacement),
            ),
          );
        }

        if (verifiedPolicy) {
          rows.push(
            buildKvRow(
              "Verified Policy Enforcement",
              verifiedPolicy.expireOnSessionEnd
                ? "Session-Only (Volatile Tab RAM)"
                : verifiedPolicy.isDeviceBound
                  ? "Device-Bound (Local Key Retained)"
                  : "Password-Portable",
            ),
            buildKvRow(
              "Verified Expiry (UTC)",
              verifiedPolicy.expiresAtMs > 0
                ? formatUtcMillis(verifiedPolicy.expiresAtMs)
                : "No time expiration",
            ),
          );
          if (verifiedPolicy.maxExtractions > 0) {
            rows.push(
              buildKvRow(
                "Local Extractions",
                `${verifiedPolicy.usedExtractions} / ${verifiedPolicy.maxExtractions} (${verifiedPolicy.remainingExtractions ?? 0} remaining)`,
              ),
            );
          }
        }

        verifyResultArea.appendChild(
          createNotice("ok", "", [
            el(
              "div",
              { class: "row" },
              createBadge("ok", "AUTHENTICITY VERIFIED — NO PLAINTEXT EXPORTED"),
            ),
            el(
              "p",
              undefined,
              "Full cryptographic integrity succeeded under your secret. All decrypted bytes were immediately zeroized without displaying or saving plaintext to disk. Integrity verification alone does NOT prove sender identity.",
            ),
            el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)),
          ]),
        );
      } finally {
        if (tempExtractedBytes) wipeBytes(tempExtractedBytes);
        if (tempPrivKeyCopy) wipeBytes(tempPrivKeyCopy);
      }
    })();
  });

  // =========================================================================
  // Session Clear Lifecycle Hook
  // =========================================================================
  session.trackViewUnsubscribe(
    session.onClear(() => {
      jobSeq++;
      verifyConfirmOpen = false;
      inspectProgress.reset();
      verifyProgress.reset();

      wipeLoadedBuffers();
      wipeParsedPrivateKey();
      parsedPublicKey = null;

      inspectDropzone.reset();
      clearChildren(inspectResultArea);

      verifyKeyedToggle.checked = false;
      verifyPlacementInput.value = "";
      setVerifyPlacementVisible(false);
      verifyPlacementFieldWrap.hidden = true;
      verifyCarrierKeyedSection.hidden = true;

      verifyPasswordField.clear();
      verifyPrivKeyInput.value = "";
      setVerifyPrivKeyVisible(false);
      clearChildren(verifyPrivKeyPreview);

      verifyMethod = "password";
      verifyPwRadio.disabled = false;
      verifyKeyRadio.disabled = false;
      syncVerifyMethodVisibility();

      runVerifyBtn.disabled = false;
      clearChildren(verifyResultArea);
      authVerifyCard.hidden = true;

      pubKeyInput.value = "";
      oobFingerprintInput.value = "";
      renderPublicKeyFingerprint();

      clearChildren(policyActionStatus);
      renderManagedPolicies();
    }),
  );

  return el(
    "div",
    { class: "stack" },
    viewHeader,
    inspectorCard,
    authVerifyCard,
    fingerprintCard,
    policyManagerCard,
  );
}
