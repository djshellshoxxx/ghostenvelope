/**
 * GhostPay Data-Only Interoperability View (Create & Open GhostPay Envelopes).
 *
 * Security & Isolation Invariants (docs/GHOSTPAY_INTEROP.md, docs/PRODUCT_SPEC.md):
 * - Strictly data-only & verify-only: zero wallet connection, zero transaction signing,
 *   zero RPC/network calls, zero auto-payment, zero URL hash/query mutation.
 * - Zero persistent storage; zero inline style attributes; zero innerHTML/outerHTML.
 * - All untrusted GhostPay text fields (memo, addresses, signer keys, chain/asset labels)
 *   are rendered strictly as inert textContent (never clickable links or HTML).
 * - Exact 4-state trust badges & mandatory disclosure from `../../ghostpay/index.js`.
 * - Preserves and exports bit-for-bit unmodified `rawCanonicalBytes` with explicit confirmation.
 * - Registers `session.onClear(...)` to abort active worker jobs, wipe owned buffers,
 *   revoke blob object URLs, and reset all UI state.
 */

import {
  detectCarrierFormat,
  type CarrierExtractResult,
  type QualifiedCarrierFormat,
} from "../../carriers/index.js";
import {
  parsePrivateKey,
  parsePublicKey,
  type ParsedPublicKey,
} from "../../crypto/index.js";
import {
  GHOSTPAY_TRUST_BADGES,
  GHOSTPAY_TRUST_DISCLOSURE,
  GPI_FRAGMENT_PREFIX,
  MAX_RECEIPT_JSON_BYTES,
  classifyUnlockedTrust,
  findChain,
  validatePinnedSigner,
  wrapFragmentAsRequestFile,
  type GhostPayInspection,
  type GhostPayTrustStatus,
  type GhostPayUnlockedInspection,
} from "../../ghostpay/index.js";
import { isNonZeroPolicyIdHex, type OpenedPolicySummary } from "../../policy/index.js";
import {
  AEAD_TAG_BYTES,
  APP_BMP_LIMITS,
  APP_JPEG_LIMITS,
  APP_PNG_LIMITS,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_CHUNK_SIZE_EXP,
  GEKB_MAGIC,
  GENV_HEADER_BASE_BYTES,
  GENV_MAGIC,
  HARD_MAX_PAYLOAD_BYTES,
  KEY_COMMIT_BYTES,
  MAX_ENVELOPE_OVERHEAD_BYTES,
  MIN_INNER_HEADER_BYTES,
  PADDING_BUCKETS,
  SLOT_HPKE_BODY_BYTES,
  SLOT_PW_BODY_BYTES,
  decodeUtf8Strict,
  encodeUtf8Strict,
  err,
  formatBytes,
  ok,
  sanitizeFilename,
  wipeBytes,
  type AeadSuite,
  type Argon2Preset,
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
  type PasswordFieldHandle,
} from "../components/index.js";
import {
  clearChildren,
  el,
  helpButton,
  readFileAsBytes,
  secretInputAttrs,
  triggerLocalDownload,
  type Child,
} from "../dom.js";
import type { AppSession, GhostPayHandoffPayload } from "../state.js";

// --- Boundary-safe Worker Types (derived without forbidden cross-module imports) ---

type UnwrapResult<T> = T extends { readonly ok: true; readonly value: infer V } ? V : never;
type SealRequestType = Parameters<GhostEnvelopeWorkerClient["sealEnvelope"]>[0];
type RecipientSpecType = SealRequestType["recipients"][number];
type UnlockCredentialType = Parameters<GhostEnvelopeWorkerClient["openEnvelope"]>[1];
type OpenedEnvelopeType = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["openEnvelope"]>>>;
type EnvelopeInspectionType = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["inspectEnvelope"]>>>;
type PngCarrierInspectionType = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["inspectPngCarrier"]>>>;
type StegoEmbedOptionsType = NonNullable<Parameters<GhostEnvelopeWorkerClient["embedInPng"]>[2]>;
type StegoEmbedResultType = UnwrapResult<Awaited<ReturnType<GhostEnvelopeWorkerClient["embedInPng"]>>>;

type SubViewId = "create" | "open";
type CarrierMode = "genv" | "png";
type ProtectionMode = "password" | "pubkey";
type UnlockMode = "password" | "privkey";
type DetectedFileFormat =
  | QualifiedCarrierFormat
  | "genv"
  | "gekb"
  | "webp"
  | "ghostpay-plain"
  | "unknown";
type OpenSourceFormat = QualifiedCarrierFormat | "genv";
type CarrierExtractSummary = Pick<CarrierExtractResult, "format" | "bitsPerUnit" | "placementMode">;

const MAX_ENVELOPE_FILE_BYTES = HARD_MAX_PAYLOAD_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES;
const MAX_KEY_BACKUP_BYTES = 65_536;
const LARGE_PADDING_STEP = 65_536;
const RIFF_MAGIC = [0x52, 0x49, 0x46, 0x46] as const;
const WEBP_MAGIC = [0x57, 0x45, 0x42, 0x50] as const;
const GPI_PREFIX_BYTES = [0x23, 0x67, 0x70, 0x69, 0x3d, 0x76, 0x31, 0x2e] as const; // "#gpi=v1."

const CARRIER_LABELS: Readonly<Record<QualifiedCarrierFormat, string>> = {
  png: "PNG",
  bmp: "BMP",
  jpeg: "JPEG",
};

const CARRIER_LIMITS: Readonly<Record<QualifiedCarrierFormat, number>> = {
  png: APP_PNG_LIMITS.maxFileBytes,
  bmp: APP_BMP_LIMITS.maxFileBytes,
  jpeg: APP_JPEG_LIMITS.maxFileBytes,
};

function isQualifiedCarrierFormat(fmt: OpenSourceFormat | null): fmt is QualifiedCarrierFormat {
  return fmt === "png" || fmt === "bmp" || fmt === "jpeg";
}

// --- Pure Helpers ---

function trustStatusToBadgeKind(status: GhostPayTrustStatus): NoticeKind {
  switch (status) {
    case "invalid-signature":
      return "error";
    case "valid-signature-unpinned":
    case "encrypted-passphrase-locked":
      return "warn";
    case "trusted-pinned-signer":
      return "ok";
  }
}

function canonicalExportFilename(
  artifactType: GhostPayInspection["artifactType"],
): "ghostpay-request.gpr.json" | "ghostpay-receipt.json" {
  return artifactType === "payment-request" ? "ghostpay-request.gpr.json" : "ghostpay-receipt.json";
}

function formatUtcIso(unixSec: number): string {
  const date = new Date(unixSec * 1000);
  if (Number.isNaN(date.getTime())) {
    return `${unixSec} (Unix seconds)`;
  }
  return date.toISOString();
}

function formatUtcMillis(epochMs: number): string {
  const date = new Date(epochMs);
  if (Number.isNaN(date.getTime())) return String(epochMs);
  return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function matchesMagic(bytes: Uint8Array, magic: readonly number[], offset = 0): boolean {
  if (bytes.byteLength < offset + magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (bytes[offset + i] !== magic[i]) return false;
  }
  return true;
}

function detectFileFormat(bytes: Uint8Array): DetectedFileFormat {
  if (matchesMagic(bytes, GENV_MAGIC)) return "genv";
  if (matchesMagic(bytes, GEKB_MAGIC)) return "gekb";
  const carrier = detectCarrierFormat(bytes);
  if (carrier !== null) return carrier;
  if (matchesMagic(bytes, RIFF_MAGIC, 0) && matchesMagic(bytes, WEBP_MAGIC, 8)) return "webp";

  // Check for plain unencrypted GhostPay JSON or #gpi=v1. fragment dropped in Open tab.
  let pos = 0;
  while (pos < bytes.byteLength && pos < 64) {
    const b = bytes[pos]!;
    if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) break;
    pos++;
  }
  if (
    (pos < bytes.byteLength && bytes[pos] === 0x7b) || // '{'
    matchesMagic(bytes, GPI_PREFIX_BYTES, pos)
  ) {
    return "ghostpay-plain";
  }
  return "unknown";
}

function computeTargetPaddedSize(unpaddedBytes: number): number {
  for (let i = 0; i < PADDING_BUCKETS.length; i++) {
    const bucket = PADDING_BUCKETS[i]!;
    if (unpaddedBytes <= bucket) return bucket;
  }
  return Math.ceil(unpaddedBytes / LARGE_PADDING_STEP) * LARGE_PADDING_STEP;
}

function computeExactEnvelopeBytes(
  payloadBytes: number,
  filename: string,
  protection: ProtectionMode,
  padding: boolean,
): number {
  const fnBytes = encodeUtf8Strict(filename)?.byteLength ?? filename.length;
  const mimeBytes = "application/json".length;
  const innerHeaderBytes = MIN_INNER_HEADER_BYTES + fnBytes + mimeBytes;
  const unpaddedInner = innerHeaderBytes + payloadBytes;
  const innerStreamBytes = padding ? computeTargetPaddedSize(unpaddedInner) : unpaddedInner;
  const slotBytes =
    protection === "password" ? 3 + SLOT_PW_BODY_BYTES : 3 + SLOT_HPKE_BODY_BYTES;
  const chunkSize = 1 << DEFAULT_CHUNK_SIZE_EXP;
  const chunkCount = Math.max(1, Math.ceil(innerStreamBytes / chunkSize));
  return (
    GENV_HEADER_BASE_BYTES +
    slotBytes +
    KEY_COMMIT_BYTES +
    innerStreamBytes +
    chunkCount * (CHUNK_FRAME_HEADER_BYTES + AEAD_TAG_BYTES)
  );
}

async function readFileBounded(
  file: File,
  maxBytes: number,
  reason: string,
  message: string,
): Promise<Result<Uint8Array>> {
  if (file.size === 0) {
    return err("MALFORMED_PAYLOAD", "EMPTY_FILE", "Selected file is empty.");
  }
  if (file.size > maxBytes) {
    return err("RESOURCE_LIMIT", reason, message);
  }
  try {
    const bytes = await readFileAsBytes(file, maxBytes);
    if (bytes.byteLength > maxBytes) {
      wipeBytes(bytes);
      return err("RESOURCE_LIMIT", reason, message);
    }
    return ok(bytes);
  } catch {
    return err("MALFORMED_PAYLOAD", "FILE_READ_FAILED", "Could not read the selected file locally.");
  }
}

function prepareGhostPayBytesFromText(rawText: string): Result<Uint8Array> {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "EMPTY_INPUT",
      "Paste a #gpi=v1. fragment or GhostPay JSON, or import a file first.",
    );
  }
  if (trimmed.startsWith(GPI_FRAGMENT_PREFIX)) {
    return wrapFragmentAsRequestFile(trimmed);
  }
  const encoded = encodeUtf8Strict(trimmed);
  if (!encoded) {
    return err(
      "GHOSTPAY_VALIDATION_FAILED",
      "INVALID_UTF8",
      "Pasted text contains invalid Unicode surrogate characters.",
    );
  }
  if (encoded.byteLength > MAX_RECEIPT_JSON_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "ARTIFACT_TOO_LARGE",
      "GhostPay artifact exceeds the 64 KiB maximum size.",
    );
  }
  return ok(encoded);
}

function prepareGhostPayBytesFromFile(rawBytes: Uint8Array): Result<Uint8Array> {
  if (rawBytes.byteLength === 0) {
    return err("GHOSTPAY_VALIDATION_FAILED", "EMPTY_INPUT", "Imported GhostPay file is empty.");
  }
  if (rawBytes.byteLength > MAX_RECEIPT_JSON_BYTES) {
    return err(
      "RESOURCE_LIMIT",
      "ARTIFACT_TOO_LARGE",
      "GhostPay artifact exceeds the 64 KiB maximum size.",
    );
  }
  // If user imported a .txt file containing a raw #gpi=v1. fragment, wrap it unmodified
  // into canonical ghostpay-request.gpr.json bytes. Otherwise keep exact raw file bytes.
  if (matchesMagic(rawBytes, GPI_PREFIX_BYTES)) {
    const decoded = decodeUtf8Strict(rawBytes);
    if (decoded === null) {
      return err(
        "GHOSTPAY_VALIDATION_FAILED",
        "INVALID_UTF8",
        "Imported GhostPay fragment is not valid UTF-8.",
      );
    }
    return wrapFragmentAsRequestFile(decoded.trim());
  }
  const copy = new Uint8Array(rawBytes.byteLength);
  copy.set(rawBytes);
  return ok(copy);
}

function makeKvRow(label: string, ...valueChildren: Child[]): HTMLTableRowElement {
  return el("tr", undefined, el("th", { scope: "row" }, label), el("td", undefined, ...valueChildren));
}

function formatStageLabel(stage: string, percent: number): string {
  const labels: Readonly<Record<string, string>> = {
    kdf: "Deriving key locally (KDF)",
    encrypt: "Encrypting envelope locally",
    decrypt: "Decrypting & authenticating envelope",
    inspect: "Inspecting structure locally",
    verify: "Verifying secp256k1 signature locally",
    decoding: "Decoding image carrier locally",
    embedding: "Embedding encrypted envelope into carrier",
    verifying: "Running mandatory carrier round-trip verification",
    extracting: "Extracting encrypted envelope from carrier",
  };
  const base = labels[stage] ?? "Processing locally";
  return `${base}... (${Math.round(percent)}%)`;
}

// --- Shared GhostPay Summary / Verification Card Renderer ---

interface SummaryCardOptions {
  readonly mode: "create" | "open";
  readonly inspection: GhostPayInspection;
  readonly onHelp: (anchor: string) => void;
  readonly pinnedSignerMismatch?: boolean;
  readonly kindMismatchWarning?: string;
  readonly envelopeInfoRow?: {
    readonly aead: AeadSuite;
    readonly padded: boolean;
    readonly kind: PayloadKind;
    readonly envelopeVersion?: 1 | 2;
    readonly extractedFromCarrier?: CarrierExtractSummary;
  };
  readonly onUnlockPassphrase?: (passphrase: string) => void;
  readonly registerInlinePasswordField?: (handle: PasswordFieldHandle) => void;
}

function renderGhostPaySummaryCard(opts: SummaryCardOptions): HTMLElement {
  const { inspection, mode, onHelp } = opts;
  const badgeMeta = GHOSTPAY_TRUST_BADGES[inspection.trustStatus];
  const badgeKind = trustStatusToBadgeKind(inspection.trustStatus);

  const cardTitle =
    mode === "create"
      ? "Validated GhostPay Summary"
      : "GhostPay Verification & Review";

  const titleRow = el(
    "div",
    { class: "card-title-row" },
    el("h3", undefined, cardTitle),
    el(
      "div",
      { class: "row" },
      createBadge(badgeKind, badgeMeta.label),
      helpButton(
        mode === "create" ? "help-ghostpay-create" : "help-ghostpay-open",
        mode === "create" ? "GhostPay envelope creation" : "GhostPay verification & trust badges",
        onHelp,
      ),
    ),
  );

  const card = el("section", { class: "card stack" }, titleRow);

  // Mandatory trust disclosure notice (especially prominent in Open view).
  card.appendChild(
    createNotice("warn", "Verification & Payment Boundary", GHOSTPAY_TRUST_DISCLOSURE, {
      live: false,
    }),
  );

  // Critical signature / lock / chain / token / expiry warnings.
  if (inspection.trustStatus === "invalid-signature") {
    card.appendChild(
      createNotice(
        "error",
        "Invalid secp256k1 Signature",
        "Cryptographic signature verification FAILED. Do NOT trust payment details, recipient address, or amount, and do NOT pay this invoice or trust this receipt.",
      ),
    );
  } else if (opts.pinnedSignerMismatch) {
    card.appendChild(
      createNotice(
        "warn",
        "Pinned Signer Key Did Not Match",
        "The self-signature is mathematically valid for the signer key embedded in the artifact, but that key does NOT match the out-of-band pinned signer key you entered. Confirm the signer key directly with the seller before trusting or paying.",
      ),
    );
  }

  if (opts.kindMismatchWarning) {
    card.appendChild(
      createNotice("warn", "Envelope Payload Kind Mismatch", opts.kindMismatchWarning),
    );
  }

  const chainId =
    inspection.trustStatus === "encrypted-passphrase-locked"
      ? inspection.claimedChainId
      : inspection.chainId;
  const chainInfo = findChain(chainId);

  if (!inspection.chainRecognized) {
    card.appendChild(
      createNotice(
        "warn",
        "Unrecognized Chain",
        `Chain ID ${chainId} is not in GhostPay's static allowlist. Chain details and token decimals cannot be verified automatically.`,
      ),
    );
  } else if (chainInfo && !chainInfo.enabled) {
    card.appendChild(
      createNotice(
        "warn",
        "Mainnet Chain Disabled in GhostPay",
        `${chainInfo.name} (Chain ID ${chainInfo.chainId}) is a mainnet network currently disabled in GhostPay's allowlist.`,
      ),
    );
  }

  if (inspection.trustStatus === "encrypted-passphrase-locked") {
    card.appendChild(
      createNotice(
        "warn",
        "UNAUTHENTICATED Claimed Header (A256GCM-PW)",
        "This GhostPay payment request is passphrase-encrypted (alg: A256GCM-PW). The claimed Chain ID and claimed Signer Public Key below are UNAUTHENTICATED until decrypted locally with the GhostPay passphrase and verified.",
      ),
    );

    const chainBadge = !inspection.chainRecognized
      ? createBadge("warn", "Unrecognized Chain")
      : inspection.isTestnet
        ? createBadge("info", "Testnet")
        : createBadge("warn", "Mainnet — Disabled");

    const tbody = el(
      "tbody",
      undefined,
      makeKvRow("Artifact Type", "Payment Request (A256GCM-PW — Passphrase Locked)"),
      makeKvRow(
        "Header Authenticity",
        createBadge("warn", "UNAUTHENTICATED"),
        " Claimed header fields are not verified until decrypted.",
      ),
      makeKvRow(
        "Claimed Chain (UNAUTHENTICATED)",
        `${inspection.claimedChainName} (Chain ID: ${inspection.claimedChainId}) `,
        chainBadge,
      ),
      makeKvRow(
        "Claimed Signer Public Key (UNAUTHENTICATED)",
        el("span", { class: "mono" }, inspection.claimedSignerPublicKey),
      ),
      makeKvRow(
        "Claimed KDF Parameters",
        `scrypt (N=${inspection.kdf.N}, r=${inspection.kdf.r}, p=${inspection.kdf.p})`,
      ),
      makeKvRow(
        "Canonical File Size",
        `${formatBytes(inspection.rawCanonicalBytes.byteLength)} (${inspection.rawCanonicalBytes.byteLength} bytes preserved unmodified)`,
      ),
    );

    card.appendChild(el("table", { class: "kv-table" }, tbody));

    if (opts.onUnlockPassphrase) {
      const unlockCallback = opts.onUnlockPassphrase;
      const inlinePwField = createPasswordField({
        id: `gp-${mode}-inline-a256gcm-pw`,
        label: "GhostPay Passphrase (Local Inspection Only)",
        placeholder: "Enter the GhostPay A256GCM-PW passphrase to inspect full fields...",
        showStrength: false,
        showGenerator: false,
        onSubmit: () => {
          unlockCallback(inlinePwField.getValue());
        },
      });
      if (opts.registerInlinePasswordField) {
        opts.registerInlinePasswordField(inlinePwField);
      }

      const unlockBtn = el(
        "button",
        { type: "button", class: "btn btn-primary" },
        "Unlock & Verify GhostPay Invoice Locally",
      );
      unlockBtn.addEventListener("click", () => {
        unlockCallback(inlinePwField.getValue());
      });

      const unlockBox = el(
        "div",
        { class: "card stack" },
        el("h4", undefined, "Inspect Passphrase-Locked GhostPay File Locally"),
        el(
          "p",
          { class: "small muted" },
          "Runs scrypt off-thread in a local Web Worker to verify the inner invoice and secp256k1 signature. Exported .gpr.json bytes remain bit-for-bit unmodified.",
        ),
        inlinePwField.element,
        el("div", { class: "row" }, unlockBtn),
      );
      card.appendChild(unlockBox);
    }
  } else {
    appendUnlockedDetails(card, inspection);
  }

  if (opts.envelopeInfoRow) {
    const envInfo = opts.envelopeInfoRow;
    const carrierSummary = envInfo.extractedFromCarrier
      ? envInfo.extractedFromCarrier.format === "jpeg"
        ? `Concealed JPEG (GEJ1, 1-bit AC DCT, ${envInfo.extractedFromCarrier.placementMode} placement)`
        : `Concealed ${CARRIER_LABELS[envInfo.extractedFromCarrier.format]} (GES1, ${envInfo.extractedFromCarrier.bitsPerUnit}-bit LSB, ${envInfo.extractedFromCarrier.placementMode} placement)`
      : "Standard Encrypted Envelope (.genv)";
    const envTable = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        makeKvRow("Envelope Status", createBadge("ok", `Authenticated GENV v${envInfo.envelopeVersion ?? 1}`)),
        makeKvRow("Source Container", carrierSummary),
        makeKvRow("Inner Payload Kind", el("span", { class: "mono" }, envInfo.kind)),
        makeKvRow("AEAD Cipher Suite", el("span", { class: "mono" }, envInfo.aead)),
        makeKvRow("Size-Bucket Padding", envInfo.padded ? "Enabled" : "Disabled"),
      ),
    );
    card.appendChild(el("div", { class: "stack" }, el("h4", undefined, "Outer Envelope Authentication"), envTable));
  }

  return card;
}

function appendUnlockedDetails(
  card: HTMLElement,
  inspection: GhostPayUnlockedInspection,
): void {
  if (!inspection.assetRecognized) {
    card.appendChild(
      createNotice(
        "warn",
        "Unrecognized Token",
        `Asset contract ${inspection.assetAddress} on chain ${inspection.chainId} is not in GhostPay's allowlist. Raw minor units are displayed verbatim without guessed decimals.`,
      ),
    );
  }

  if (inspection.isExpired === true && inspection.expiresAt !== undefined) {
    card.appendChild(
      createNotice(
        "warn",
        "Expired Payment Request",
        `This payment request expired at ${formatUtcIso(inspection.expiresAt)} according to your device's local clock.`,
      ),
    );
  }

  const artifactLabel =
    inspection.artifactType === "payment-request" ? "Payment Request" : "Signed Receipt";

  const chainBadge = !inspection.chainRecognized
    ? createBadge("warn", "Unrecognized Chain")
    : inspection.isTestnet
      ? createBadge("info", "Testnet")
      : createBadge("warn", "Mainnet — Disabled");

  const assetCellChildren: Child[] = [
    el("strong", undefined, inspection.assetSymbol),
    " — ",
    el("span", { class: "mono" }, inspection.assetAddress),
  ];
  if (!inspection.assetRecognized) {
    assetCellChildren.push(" ", createBadge("warn", "Unrecognized Token"));
  }

  const amountParts: Child[] = [];
  if (inspection.formattedAmount !== undefined) {
    amountParts.push(el("div", undefined, el("strong", undefined, inspection.formattedAmount)));
  }
  if (inspection.amountMinorUnits !== undefined) {
    amountParts.push(
      el(
        "div",
        { class: "small muted" },
        "Raw minor units: ",
        el("span", { class: "mono" }, inspection.amountMinorUnits),
      ),
    );
  }
  if (inspection.fiatDisplay !== undefined) {
    const fiatSuffix =
      inspection.amountMinorUnits === undefined
        ? " (fiat quote mode — token amount resolved in GhostPay)"
        : "";
    amountParts.push(
      el("div", { class: "small" }, `Fiat display: ${inspection.fiatDisplay}${fiatSuffix}`),
    );
  }
  if (amountParts.length === 0) {
    amountParts.push(el("span", { class: "muted" }, "Not specified"));
  }

  const rows: HTMLTableRowElement[] = [
    makeKvRow("Artifact Type", artifactLabel),
    makeKvRow(
      "Chain",
      `${inspection.chainName} (Chain ID: ${inspection.chainId}) `,
      chainBadge,
    ),
    makeKvRow("Asset", ...assetCellChildren),
    makeKvRow("Amount", el("div", { class: "stack" }, ...amountParts)),
    makeKvRow(
      inspection.artifactType === "payment-request"
        ? "Recipient (Stealth Meta-Address)"
        : "Recipient (Stealth Address)",
      el("span", { class: "mono" }, inspection.recipientAddress),
    ),
  ];

  if (inspection.expiresAt !== undefined) {
    const expiryBadge = inspection.isExpired
      ? createBadge("warn", "Expired")
      : createBadge("ok", "Active");
    rows.push(
      makeKvRow(
        "Expiry (UTC)",
        el(
          "div",
          { class: "stack" },
          el("div", { class: "row" }, el("span", { class: "mono" }, formatUtcIso(inspection.expiresAt)), expiryBadge),
          el(
            "div",
            { class: "small muted" },
            "Evaluated using your device's local clock; verify time independently.",
          ),
        ),
      ),
    );
  } else {
    rows.push(makeKvRow("Expiry", "N/A (Signed Receipt)"));
  }

  rows.push(
    makeKvRow("Signer Public Key", el("span", { class: "mono" }, inspection.signerPublicKey)),
  );

  if (inspection.invoiceDigest !== undefined) {
    rows.push(
      makeKvRow("Invoice Digest", el("span", { class: "mono" }, inspection.invoiceDigest)),
    );
  }

  if (inspection.txHash !== undefined) {
    rows.push(
      makeKvRow("Transaction Hash", el("span", { class: "mono" }, inspection.txHash)),
    );
  }

  if (inspection.lineItemCount !== undefined) {
    rows.push(makeKvRow("Line Item Count", String(inspection.lineItemCount)));
  }

  if (inspection.memo !== undefined) {
    rows.push(
      makeKvRow(
        "Memo (Inert Plain Text)",
        el("pre", { class: "code-block" }, inspection.memo),
      ),
    );
  }

  rows.push(
    makeKvRow(
      "Canonical Bytes",
      `${formatBytes(inspection.rawCanonicalBytes.byteLength)} (${inspection.rawCanonicalBytes.byteLength} bytes, bit-for-bit unmodified)`,
    ),
  );

  card.appendChild(el("table", { class: "kv-table" }, el("tbody", undefined, ...rows)));
}

// --- Main View Entrypoint ---

export function renderGhostPayView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  let activeSubView: SubViewId = "create";
  let clearGeneration = 0;

  // --- Top Header & Privacy / Isolation Banner ---
  const viewHeader = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "GhostPay Envelopes"),
      el(
        "p",
        { class: "muted small" },
        "Strictly data-only validation, authenticated encryption, PNG concealment, and byte-exact export for GhostPay payment requests and signed receipts.",
      ),
    ),
    el(
      "div",
      { class: "row" },
      createBadge("info", "Data-Only • Verify-Only"),
      helpButton("help-ghostpay-create", "How to Create a GhostPay Invoice Envelope", onHelp),
      helpButton("help-ghostpay-open", "How to Open and Verify a GhostPay Envelope", onHelp),
    ),
  );

  const isolationBanner = createNotice(
    "info",
    "Strict Privacy & Wallet Isolation",
    [
      el(
        "p",
        undefined,
        "GhostEnvelope is strictly data-only: zero GhostPay wallet access, zero transaction signing, zero RPC or network calls, and zero auto-payment. All secp256k1 signature verification and encryption run 100% locally in Web Workers, and exported files preserve bit-for-bit original bytes for independent review inside GhostPay.",
      ),
      el(
        "div",
        { class: "row" },
        el("span", { class: "small muted" }, "GhostPay guides:"),
        helpButton("help-ghostpay-create", "How to Create a GhostPay Invoice Envelope", onHelp),
        el("span", { class: "small" }, "Create Guide"),
        helpButton("help-ghostpay-open", "How to Open and Verify a GhostPay Envelope", onHelp),
        el("span", { class: "small" }, "Open & Verify Guide"),
      ),
    ],
    { live: false },
  );

  // --- Accessible 2-Tab Sub-View Switcher ---
  const createTabBtn = el(
    "button",
    {
      id: "gp-tab-create",
      type: "button",
      role: "tab",
      class: "btn btn-primary",
      "aria-selected": "true",
      "aria-controls": "gp-panel-create",
      tabindex: "0",
    },
    "Create GhostPay Envelope",
  );

  const openTabBtn = el(
    "button",
    {
      id: "gp-tab-open",
      type: "button",
      role: "tab",
      class: "btn",
      "aria-selected": "false",
      "aria-controls": "gp-panel-open",
      tabindex: "-1",
    },
    "Open GhostPay Envelope",
  );

  const createPanel = el("div", {
    id: "gp-panel-create",
    role: "tabpanel",
    "aria-labelledby": "gp-tab-create",
    class: "stack",
  });

  const openPanel = el("div", {
    id: "gp-panel-open",
    role: "tabpanel",
    "aria-labelledby": "gp-tab-open",
    class: "stack",
    hidden: true,
  });

  const setActiveSubView = (next: SubViewId, focusTab = false): void => {
    activeSubView = next;
    const isCreate = next === "create";

    createTabBtn.setAttribute("aria-selected", isCreate ? "true" : "false");
    createTabBtn.setAttribute("tabindex", isCreate ? "0" : "-1");
    createTabBtn.className = isCreate ? "btn btn-primary" : "btn";

    openTabBtn.setAttribute("aria-selected", isCreate ? "false" : "true");
    openTabBtn.setAttribute("tabindex", isCreate ? "-1" : "0");
    openTabBtn.className = isCreate ? "btn" : "btn btn-primary";

    createPanel.hidden = !isCreate;
    openPanel.hidden = isCreate;

    if (focusTab) {
      (isCreate ? createTabBtn : openTabBtn).focus();
    }
  };

  createTabBtn.addEventListener("click", () => setActiveSubView("create"));
  openTabBtn.addEventListener("click", () => setActiveSubView("open"));

  const tablist = el(
    "div",
    { class: "row", role: "tablist", "aria-label": "GhostPay workflow mode" },
    createTabBtn,
    openTabBtn,
  );

  tablist.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
      event.preventDefault();
      setActiveSubView(activeSubView === "create" ? "open" : "create", true);
    } else if (event.key === "Home") {
      event.preventDefault();
      setActiveSubView("create", true);
    } else if (event.key === "End") {
      event.preventDefault();
      setActiveSubView("open", true);
    }
  });

  // =========================================================================
  // SUB-VIEW 1: CREATE GHOSTPAY ENVELOPE
  // =========================================================================

  let createSourceBytes: Uint8Array | null = null;
  let createInspection: GhostPayInspection | null = null;
  let createCarrierPngBytes: Uint8Array | null = null;
  let createCarrierInspection: PngCarrierInspectionType | null = null;
  let createOutputGenvBytes: Uint8Array | null = null;
  let createOutputPngResult: StegoEmbedResultType | null = null;
  let createOrigPreviewUrl: string | null = null;
  let createOutPreviewUrl: string | null = null;
  let createParsedPubKey: ParsedPublicKey | null = null;
  let createInlinePwHandle: PasswordFieldHandle | null = null;

  let createCarrierMode: CarrierMode = "genv";
  let createProtectionMode: ProtectionMode = "password";
  let createLsbDepth: 1 | 2 = 1;
  let createPlacementMode: "standard" | "keyed" = "standard";
  let createInputSeq = 0;
  let createCarrierSeq = 0;
  let createValidateAbort: AbortController | null = null;
  let createCarrierAbort: AbortController | null = null;
  let createValidating = false;
  let createInspectingCarrier = false;
  let createSealing = false;
  const isCreateBusy = (): boolean =>
    createValidating || createInspectingCarrier || createSealing;

  const createValidateProgress = createProgressController();
  const createCarrierProgress = createProgressController();
  const createSealProgress = createProgressController();

  const createImportErrorBox = el("div", { class: "stack" });
  const createSummaryContainer = el("div", { class: "stack" });
  const createCarrierErrorBox = el("div", { class: "stack" });
  const createCapacityContainer = el("div", { class: "stack" });
  const createSealErrorBox = el("div", { class: "stack" });
  const createOutputContainer = el("div", { class: "stack" });

  const clearCreateOutputs = (): void => {
    if (createOutputGenvBytes) {
      session.releaseSecretBuffer(createOutputGenvBytes);
      createOutputGenvBytes = null;
    }
    if (createOutputPngResult) {
      session.releaseSecretBuffer(createOutputPngResult.outputPng);
      createOutputPngResult = null;
    }
    if (createOrigPreviewUrl) {
      session.revokeTrackedObjectUrl(createOrigPreviewUrl);
      createOrigPreviewUrl = null;
    }
    if (createOutPreviewUrl) {
      session.revokeTrackedObjectUrl(createOutPreviewUrl);
      createOutPreviewUrl = null;
    }
    clearChildren(createOutputContainer);
    clearChildren(createSealErrorBox);
  };

  // --- Step 1: Import & Validate GhostPay Artifact ---
  const createArtifactDropzone = createDropzone({
    id: "gp-create-artifact-file",
    label: "Import GhostPay file (ghostpay-request.gpr.json, SignedReceipt JSON, or .txt fragment)",
    hint: "Accepts .gpr.json, .json, or .txt (#gpi=v1. fragment). Max 24 KiB request / 64 KiB receipt.",
    accept: ".json,.txt,application/json,text/plain,*/*",
    multiple: false,
    onFiles: (files) => {
      const file = files[0];
      if (!file) return;
      void handleCreateArtifactFile(file);
    },
  });

  const fragmentTextarea = el(
    "textarea",
    secretInputAttrs({
      id: "gp-create-fragment-text",
      class: "textarea mono",
      rows: "4",
      placeholder: "Or paste a raw #gpi=v1.<base64url> payment request fragment (or GhostPay JSON)...",
    }),
  );

  const createPinnedSignerInput = el(
    "input",
    secretInputAttrs({
      id: "gp-create-pinned-signer",
      type: "text",
      class: "input mono",
      placeholder: "Optional 66-hex compressed secp256k1 public key (no 0x prefix)",
    }),
  );
  const createPinnedSignerStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  createPinnedSignerInput.addEventListener("input", () => {
    const val = createPinnedSignerInput.value.trim();
    clearChildren(createPinnedSignerStatus);
    let normalizedPin: string | undefined;
    if (val.length > 0) {
      const res = validatePinnedSigner(val);
      if (res.ok) {
        normalizedPin = res.value;
        createPinnedSignerStatus.appendChild(
          createBadge("ok", "Valid compressed secp256k1 pinned key"),
        );
      } else {
        createPinnedSignerStatus.appendChild(createBadge("error", res.error.message));
      }
    }

    if (
      createInspection &&
      createInspection.trustStatus !== "encrypted-passphrase-locked"
    ) {
      const sigWasValid = createInspection.trustStatus !== "invalid-signature";
      const nextTrust = classifyUnlockedTrust(
        sigWasValid,
        createInspection.signerPublicKey,
        normalizedPin,
      );
      createInspection = {
        ...createInspection,
        trustStatus: nextTrust,
      };
      renderCreateSummary(createInspection);
    }
  });

  const createGpPassphraseField = createPasswordField({
    id: "gp-create-gp-passphrase",
    label: "GhostPay Invoice Passphrase (optional — only for A256GCM-PW files)",
    placeholder: "Leave blank unless unlocking an alg: A256GCM-PW payment request...",
    showStrength: false,
    showGenerator: false,
  });

  const validateBtn = el(
    "button",
    { type: "button", class: "btn btn-primary" },
    "Validate GhostPay File / Fragment",
  );
  const clearCreateInputBtn = el(
    "button",
    { type: "button", class: "btn" },
    "Clear Artifact",
  );

  const createImportCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Import & Validate GhostPay Artifact"),
      helpButton("help-ghostpay-create", "How to Create a GhostPay Invoice Envelope", onHelp),
    ),
    createArtifactDropzone.element,
    el(
      "div",
      { class: "field" },
      el("label", { for: "gp-create-fragment-text" }, "Or paste raw #gpi=v1. fragment / GhostPay JSON"),
      fragmentTextarea,
      el(
        "span",
        { class: "small muted" },
        "Raw #gpi=v1. fragments are strictly validated and wrapped unmodified into canonical ghostpay-request.gpr.json bytes before encryption.",
      ),
    ),
    el(
      "div",
      { class: "grid-2" },
      el(
        "div",
        { class: "field" },
        el(
          "label",
          { for: "gp-create-pinned-signer" },
          "Out-of-Band Pinned Signer Key (optional)",
        ),
        createPinnedSignerInput,
        createPinnedSignerStatus,
      ),
      createGpPassphraseField.element,
    ),
    el("div", { class: "row" }, validateBtn, clearCreateInputBtn),
    createValidateProgress.element,
    createImportErrorBox,
  );

  // --- Step 2 (Summary rendered into createSummaryContainer) ---

  // --- Step 3: Protection & Carrier ---
  const carrierGenvRadio = el("input", {
    id: "gp-carrier-genv",
    type: "radio",
    name: "gp-create-carrier",
    value: "genv",
    checked: true,
  });
  const carrierPngRadio = el("input", {
    id: "gp-carrier-png",
    type: "radio",
    name: "gp-create-carrier",
    value: "png",
  });

  const lsb1Radio = el("input", {
    id: "gp-lsb-1",
    type: "radio",
    name: "gp-create-lsb",
    value: "1",
    checked: true,
  });
  const lsb2Radio = el("input", {
    id: "gp-lsb-2",
    type: "radio",
    name: "gp-create-lsb",
    value: "2",
  });

  const placementStdRadio = el("input", {
    id: "gp-place-standard",
    type: "radio",
    name: "gp-create-placement",
    value: "standard",
    checked: true,
  });
  const placementKeyedRadio = el("input", {
    id: "gp-place-keyed",
    type: "radio",
    name: "gp-create-placement",
    value: "keyed",
  });

  const createPlacementKeyField = createPasswordField({
    id: "gp-create-placement-key",
    label: "Keyed Placement Passphrase (separate from envelope encryption secret)",
    placeholder: "Enter placement key for keyed PNG embedding...",
    showStrength: false,
    showGenerator: false,
  });
  const createPlacementKeyWrap = el("div", { hidden: true }, createPlacementKeyField.element);

  const createPngDropzone = createDropzone({
    id: "gp-create-png-carrier",
    label: "Select lossless PNG carrier image",
    hint: "Lossless PNG only (max 48 MiB, 8192×8192, 16 Mpx). Ancillary metadata chunks are stripped.",
    accept: "image/png,.png",
    multiple: false,
    onFiles: (files) => {
      const file = files[0];
      if (!file) return;
      void handleCreateCarrierPngFile(file);
    },
  });

  const pngRecompressionWarning = createNotice(
    "warn",
    "PNG Steganography & Recompression Warning",
    [
      el(
        "p",
        undefined,
        "Concealing an encrypted envelope inside a PNG hides it from casual inspection only — it does NOT guarantee undetectability against forensic steganalysis. Sharing the PNG through recompressing platforms, resizing, screenshots, or JPEG/WebP conversion WILL destroy the embedded envelope.",
      ),
      el(
        "div",
        { class: "row" },
        el("span", { class: "small muted" }, "Learn more:"),
        helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
        helpButton("help-steganography", "What steganography does and does not protect", onHelp),
      ),
    ],
    { live: false },
  );

  const createPngPanel = el(
    "div",
    { class: "card stack", hidden: true },
    el(
      "div",
      { class: "card-title-row" },
      el("h4", undefined, "Concealed PNG Carrier Options (GES1)"),
      helpButton("help-hide-in-image", "How to hide an encrypted file inside a PNG image", onHelp),
    ),
    createPngDropzone.element,
    createCarrierProgress.element,
    createCarrierErrorBox,
    createCapacityContainer,
    el(
      "div",
      { class: "grid-2" },
      el(
        "fieldset",
        { class: "field" },
        el("legend", undefined, "LSB Embedding Depth"),
        el("label", { class: "radio-row", for: "gp-lsb-1" }, lsb1Radio, "1-bit LSB (Default — lower visual distortion)"),
        el("label", { class: "radio-row", for: "gp-lsb-2" }, lsb2Radio, "2-bit LSB (2× capacity)"),
      ),
      el(
        "fieldset",
        { class: "field" },
        el("legend", undefined, "Pixel Placement Mode"),
        el("label", { class: "radio-row", for: "gp-place-standard" }, placementStdRadio, "Standard Sequential Placement"),
        el("label", { class: "radio-row", for: "gp-place-keyed" }, placementKeyedRadio, "Keyed Sparse Placement"),
      ),
    ),
    createPlacementKeyWrap,
    pngRecompressionWarning,
  );

  // Protection mode controls
  const protPwRadio = el("input", {
    id: "gp-prot-password",
    type: "radio",
    name: "gp-create-protection",
    value: "password",
    checked: true,
  });
  const protPubKeyRadio = el("input", {
    id: "gp-prot-pubkey",
    type: "radio",
    name: "gp-create-protection",
    value: "pubkey",
  });

  const createEnvelopePasswordField = createPasswordField({
    id: "gp-create-envelope-password",
    label: "Envelope Password (Argon2id — minimum 8 characters)",
    placeholder: "Enter or generate a strong passphrase...",
    showStrength: true,
    showGenerator: true,
    helpAnchor: "help-passwords",
    onHelp,
    onChange: () => {
      updateCreateSealAvailability();
    },
  });

  const presetSelect = el(
    "select",
    { id: "gp-create-argon2-preset", class: "select" },
    el("option", { value: "standard", selected: true }, "Standard (32 MiB, t=2 — Default)"),
    el("option", { value: "mobile-tor" }, "Mobile / Tor Safer (19 MiB, t=2)"),
    el("option", { value: "high" }, "High (64 MiB, t=3)"),
  );

  const createPasswordPanel = el(
    "div",
    { class: "stack" },
    createEnvelopePasswordField.element,
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "gp-create-argon2-preset" }, "Argon2id Cost Preset"),
        helpButton("help-passwords", "Password security & Argon2id presets", onHelp),
      ),
      presetSelect,
    ),
  );

  const recipientPubKeyInput = el(
    "input",
    secretInputAttrs({
      id: "gp-create-recipient-pubkey",
      type: "text",
      class: "input mono",
      placeholder: "gepub1...",
    }),
  );
  const recipientFingerprintBox = el("div", {
    class: "stack",
    role: "status",
    "aria-live": "polite",
  });

  const createPubKeyPanel = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "gp-create-recipient-pubkey" }, "Recipient Public Key (gepub1...)"),
        helpButton("help-recipient-keys", "Recipient public keys (gepub1 / gesec1)", onHelp),
      ),
      recipientPubKeyInput,
    ),
    recipientFingerprintBox,
  );

  recipientPubKeyInput.addEventListener("input", () => {
    const raw = recipientPubKeyInput.value.trim();
    clearChildren(recipientFingerprintBox);
    createParsedPubKey = null;
    if (raw.length === 0) {
      updateCreateSealAvailability();
      return;
    }
    const parsed = parsePublicKey(raw);
    if (!parsed.ok) {
      recipientFingerprintBox.appendChild(
        createNotice("error", "Invalid Recipient Public Key", parsed.error.message),
      );
      updateCreateSealAvailability();
      return;
    }
    createParsedPubKey = parsed.value;
    recipientFingerprintBox.appendChild(
      createNotice("ok", "Valid X25519 Recipient Public Key (HPKE Base)", [
        el(
          "div",
          { class: "row" },
          el("strong", undefined, "128-bit SHA-256 Fingerprint:"),
          helpButton("help-fingerprints", "Key fingerprints & out-of-band verification", onHelp),
        ),
        el("div", { class: "mono" }, parsed.value.fingerprint),
        el(
          "div",
          { class: "small muted" },
          "Verify this fingerprint with the recipient out-of-band before sending sensitive payment artifacts.",
        ),
      ]),
    );
    updateCreateSealAvailability();
  });

  // Advanced encryption controls (shown when session.getState().advancedMode is true)
  const aeadSelect = el(
    "select",
    { id: "gp-create-aead", class: "select" },
    el("option", { value: "xchacha20-poly1305", selected: true }, "XChaCha20-Poly1305 (Default)"),
    el("option", { value: "aes-256-gcm" }, "AES-256-GCM"),
  );
  const paddingCheckbox = el("input", {
    id: "gp-create-padding",
    type: "checkbox",
  });
  const advancedOptionsBox = el(
    "div",
    { class: "card stack", hidden: !session.getState().advancedMode },
    el("h4", undefined, "Advanced Envelope Options"),
    el(
      "div",
      { class: "grid-2" },
      el(
        "div",
        { class: "field" },
        el("label", { for: "gp-create-aead" }, "Payload AEAD Cipher Suite"),
        aeadSelect,
      ),
      el(
        "div",
        { class: "field" },
        el(
          "label",
          { class: "checkbox-row", for: "gp-create-padding" },
          paddingCheckbox,
          "Enable CSPRNG size-bucket padding",
        ),
        el(
          "span",
          { class: "small muted" },
          "Pads inner encrypted stream to standard power-of-4 size buckets to obscure exact file byte length.",
        ),
      ),
    ),
  );

  const sealBtn = el(
    "button",
    { type: "button", class: "btn btn-primary", disabled: true },
    "Seal GhostPay Envelope",
  );
  const sealReadyHint = el("span", { class: "small muted", role: "status", "aria-live": "polite" });

  const createProtectionCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Choose Output Carrier & Encryption Protection"),
      helpButton("help-encryption", "What encryption protects", onHelp),
    ),
    el(
      "fieldset",
      { class: "field" },
      el("legend", undefined, "Output Carrier Format"),
      el(
        "div",
        { class: "row" },
        el("label", { class: "radio-row", for: "gp-carrier-genv" }, carrierGenvRadio, "Standard Encrypted Envelope (.genv)"),
        el("label", { class: "radio-row", for: "gp-carrier-png" }, carrierPngRadio, "Concealed PNG Image (.png)"),
      ),
    ),
    createPngPanel,
    el(
      "fieldset",
      { class: "field" },
      el("legend", undefined, "Protection Mode"),
      el(
        "div",
        { class: "row" },
        el("label", { class: "radio-row", for: "gp-prot-password" }, protPwRadio, "Password (Argon2id)"),
        el("label", { class: "radio-row", for: "gp-prot-pubkey" }, protPubKeyRadio, "Recipient Public Key (gepub1...)"),
      ),
    ),
    createPasswordPanel,
    createPubKeyPanel,
    advancedOptionsBox,
    el("div", { class: "row" }, sealBtn, sealReadyHint),
    createSealProgress.element,
    createSealErrorBox,
  );

  function computeCurrentRequiredEnvelopeBytes(): number | null {
    if (!createInspection) return null;
    const filename = canonicalExportFilename(createInspection.artifactType);
    return computeExactEnvelopeBytes(
      createInspection.rawCanonicalBytes.byteLength,
      filename,
      createProtectionMode,
      session.getState().advancedMode && paddingCheckbox.checked,
    );
  }

  function hasSufficientPngCapacity(): boolean {
    if (createCarrierMode !== "png") return true;
    if (!createCarrierInspection) return false;
    const required = computeCurrentRequiredEnvelopeBytes();
    if (required === null) return false;
    const available =
      createLsbDepth === 1
        ? createCarrierInspection.capacity1BitBytes
        : createCarrierInspection.capacity2BitBytes;
    return required <= available;
  }

  function renderCarrierCapacityStatus(): void {
    clearChildren(createCapacityContainer);
    if (!createCarrierInspection) return;

    const info = createCarrierInspection;
    const available =
      createLsbDepth === 1 ? info.capacity1BitBytes : info.capacity2BitBytes;
    const required = computeCurrentRequiredEnvelopeBytes();

    const headerRow = el(
      "div",
      { class: "row" },
      el(
        "strong",
        undefined,
        `Carrier: ${info.width}×${info.height} px (${info.eligiblePixels.toLocaleString()} opaque pixels)`,
      ),
      helpButton("help-size-capacity", "File-size and PNG carrier capacity limits", onHelp),
    );

    const detailsRow = el(
      "div",
      { class: "small muted" },
      `Available (${createLsbDepth}-bit LSB): ${formatBytes(available)} (${available.toLocaleString()} B)` +
        (info.ancillaryChunks.length > 0
          ? ` • ${info.ancillaryChunks.length} ancillary chunk(s) will be stripped`
          : " • No ancillary metadata chunks"),
    );

    const statusNodes: Node[] = [headerRow, detailsRow];

    if (required !== null) {
      const fits = required <= available;
      const pct = available > 0 ? Math.min(100, (required / available) * 100) : 100;
      const meter = el("meter", {
        class: "ge-meter",
        min: "0",
        max: "100",
        low: "65",
        high: "90",
        optimum: "25",
        value: String(Math.round(pct)),
        "aria-label": "PNG carrier capacity utilization",
      });
      statusNodes.push(
        meter,
        el(
          "div",
          { class: "row" },
          fits
            ? createBadge("ok", `Fits (${pct.toFixed(1)}% used)`)
            : createBadge("error", "CAPACITY_EXCEEDED"),
          el(
            "span",
            { class: "small" },
            fits
              ? `Exact encrypted envelope: ${formatBytes(required)} (${required.toLocaleString()} B) of ${formatBytes(available)}.`
              : `Encrypted envelope needs ${formatBytes(required)} (${required.toLocaleString()} B), exceeding ${formatBytes(available)} capacity. Use 2-bit LSB or a larger PNG.`,
          ),
        ),
      );
      createCapacityContainer.appendChild(
        createNotice(fits ? "ok" : "error", "Live PNG Carrier Capacity Check", statusNodes),
      );
    } else {
      statusNodes.push(
        el("div", { class: "small muted" }, "Validate a GhostPay artifact above to compare exact encrypted envelope size against carrier capacity."),
      );
      createCapacityContainer.appendChild(
        createNotice("info", "PNG Carrier Ready", statusNodes),
      );
    }
  }

  function updateCreateSealAvailability(): void {
    const label =
      createCarrierMode === "png"
        ? "Seal & Embed GhostPay Envelope in PNG"
        : "Seal GhostPay Envelope (.genv)";
    sealBtn.textContent = label;

    validateBtn.disabled = createSealing;
    clearCreateInputBtn.disabled = createSealing;

    if (isCreateBusy()) {
      sealBtn.disabled = true;
      return;
    }

    if (!createInspection) {
      sealBtn.disabled = true;
      sealReadyHint.textContent = "Validate a GhostPay file or #gpi=v1. fragment first.";
      return;
    }
    if (createCarrierMode === "png") {
      if (!createCarrierInspection) {
        sealBtn.disabled = true;
        sealReadyHint.textContent = "Select a lossless PNG carrier image.";
        return;
      }
      if (!hasSufficientPngCapacity()) {
        sealBtn.disabled = true;
        sealReadyHint.textContent = "Carrier PNG capacity is insufficient for this envelope.";
        return;
      }
      if (createPlacementMode === "keyed" && createPlacementKeyField.getValue().length === 0) {
        sealBtn.disabled = true;
        sealReadyHint.textContent = "Enter a placement key for Keyed Placement mode.";
        return;
      }
    }
    if (createProtectionMode === "password") {
      const strength = createEnvelopePasswordField.getStrength();
      if (!strength.meetsCreateMinimum) {
        sealBtn.disabled = true;
        sealReadyHint.textContent = "Password must be at least 8 characters.";
        return;
      }
    } else if (!createParsedPubKey) {
      sealBtn.disabled = true;
      sealReadyHint.textContent = "Enter a valid recipient gepub1... public key.";
      return;
    }

    sealBtn.disabled = false;
    sealReadyHint.textContent = "Ready to encrypt locally in Web Worker.";
  }

  const syncCarrierMode = (): void => {
    createCarrierMode = carrierPngRadio.checked ? "png" : "genv";
    createPngPanel.hidden = createCarrierMode !== "png";
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();
  };

  const syncLsbDepth = (): void => {
    createLsbDepth = lsb2Radio.checked ? 2 : 1;
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();
  };

  const syncPlacementMode = (): void => {
    createPlacementMode = placementKeyedRadio.checked ? "keyed" : "standard";
    createPlacementKeyWrap.hidden = createPlacementMode !== "keyed";
    updateCreateSealAvailability();
  };

  const syncProtectionMode = (): void => {
    createProtectionMode = protPubKeyRadio.checked ? "pubkey" : "password";
    createPasswordPanel.hidden = createProtectionMode !== "password";
    createPubKeyPanel.hidden = createProtectionMode !== "pubkey";
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();
  };

  carrierGenvRadio.addEventListener("change", syncCarrierMode);
  carrierPngRadio.addEventListener("change", syncCarrierMode);
  lsb1Radio.addEventListener("change", syncLsbDepth);
  lsb2Radio.addEventListener("change", syncLsbDepth);
  placementStdRadio.addEventListener("change", syncPlacementMode);
  placementKeyedRadio.addEventListener("change", syncPlacementMode);
  createPlacementKeyField.input.addEventListener("input", updateCreateSealAvailability);
  protPwRadio.addEventListener("change", syncProtectionMode);
  protPubKeyRadio.addEventListener("change", syncProtectionMode);
  paddingCheckbox.addEventListener("change", () => {
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();
  });

  function renderCreateSummary(inspection: GhostPayInspection): void {
    clearChildren(createSummaryContainer);
    createInlinePwHandle = null;
    const pinVal = createPinnedSignerInput.value.trim();
    const pinnedSignerMismatch =
      pinVal.length > 0 &&
      validatePinnedSigner(pinVal).ok &&
      inspection.trustStatus === "valid-signature-unpinned";
    createSummaryContainer.appendChild(
      renderGhostPaySummaryCard({
        mode: "create",
        inspection,
        onHelp,
        pinnedSignerMismatch,
        registerInlinePasswordField: (handle) => {
          createInlinePwHandle = handle;
        },
        onUnlockPassphrase: (pw) => {
          if (!createSourceBytes) return;
          if (pw.length === 0) {
            clearChildren(createImportErrorBox);
            createImportErrorBox.appendChild(
              createNotice(
                "warn",
                "Passphrase Required",
                "Enter the GhostPay A256GCM-PW passphrase to decrypt and verify locally.",
              ),
            );
            return;
          }
          void runCreateInspection(createSourceBytes, pw);
        },
      }),
    );
  }

  async function runCreateInspection(
    bytes: Uint8Array,
    overridePassphrase?: string,
    existingSeq?: number,
  ): Promise<void> {
    const seq = existingSeq ?? ++createInputSeq;
    const gen = clearGeneration;
    if (existingSeq === undefined) {
      createValidateAbort?.abort();
      createValidateAbort = null;
      createValidateProgress.reset();
      createValidating = false;
    }

    clearChildren(createImportErrorBox);
    clearCreateOutputs();

    const pinRaw = createPinnedSignerInput.value.trim();
    if (pinRaw.length > 0) {
      const pinCheck = validatePinnedSigner(pinRaw);
      if (!pinCheck.ok) {
        createImportErrorBox.appendChild(createErrorNotice(pinCheck.error, onHelp));
        updateCreateSealAvailability();
        return;
      }
    }

    const gpPassphrase =
      overridePassphrase !== undefined
        ? overridePassphrase
        : createGpPassphraseField.getValue();

    if (seq !== createInputSeq || gen !== clearGeneration) return;

    const abortCtrl = new AbortController();
    createValidateAbort = abortCtrl;
    createValidating = true;
    updateCreateSealAvailability();
    const progressSignal = createValidateProgress.start("Validating GhostPay artifact locally...");
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    try {
      const res = await workerClient.inspectGhostPay(bytes, {
        ...(pinRaw.length > 0 ? { pinnedSigner: pinRaw } : {}),
        ...(gpPassphrase.length > 0 ? { passphrase: gpPassphrase } : {}),
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (seq === createInputSeq && gen === clearGeneration) {
            createValidateProgress.update(pct, formatStageLabel(stage, pct));
          }
        },
      });

      if (seq !== createInputSeq || gen !== clearGeneration) {
        if (res.ok) wipeBytes(res.value.rawCanonicalBytes);
        return;
      }

      if (!res.ok) {
        if (res.error.code === "CANCELLED") {
          createImportErrorBox.appendChild(
            createNotice("info", "Validation Cancelled", "GhostPay validation was cancelled locally."),
          );
        } else {
          createImportErrorBox.appendChild(createErrorNotice(res.error, onHelp));
        }
        return;
      }

      if (createInspection) {
        session.releaseSecretBuffer(createInspection.rawCanonicalBytes);
      }
      createInspection = res.value;
      session.trackSecretBuffer(createInspection.rawCanonicalBytes);

      renderCreateSummary(createInspection);
      renderCarrierCapacityStatus();
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (seq === createInputSeq && gen === clearGeneration) {
        if (createValidateAbort === abortCtrl) createValidateAbort = null;
        createValidateProgress.finish();
        createValidating = false;
        updateCreateSealAvailability();
      }
    }
  }

  async function handleCreateArtifactFile(file: File): Promise<void> {
    const seq = ++createInputSeq;
    const gen = clearGeneration;

    // Abort any prior in-flight artifact inspection immediately.
    createValidateAbort?.abort();
    createValidateAbort = null;
    createValidateProgress.reset();
    createValidating = false;

    clearChildren(createImportErrorBox);
    clearChildren(createSummaryContainer);
    createInlinePwHandle?.clear();
    createInlinePwHandle = null;
    if (createSourceBytes) {
      session.releaseSecretBuffer(createSourceBytes);
      createSourceBytes = null;
    }
    if (createInspection) {
      session.releaseSecretBuffer(createInspection.rawCanonicalBytes);
      createInspection = null;
    }
    clearCreateOutputs();
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();

    const readRes = await readFileBounded(
      file,
      MAX_RECEIPT_JSON_BYTES,
      "ARTIFACT_TOO_LARGE",
      "GhostPay artifact exceeds the 64 KiB maximum size.",
    );
    if (seq !== createInputSeq || gen !== clearGeneration) {
      if (readRes.ok) wipeBytes(readRes.value);
      return;
    }
    if (!readRes.ok) {
      createImportErrorBox.appendChild(createErrorNotice(readRes.error, onHelp));
      return;
    }
    const prepared = prepareGhostPayBytesFromFile(readRes.value);
    wipeBytes(readRes.value);
    if (!prepared.ok) {
      createImportErrorBox.appendChild(createErrorNotice(prepared.error, onHelp));
      return;
    }
    if (createSourceBytes) session.releaseSecretBuffer(createSourceBytes);
    createSourceBytes = prepared.value;
    session.trackSecretBuffer(createSourceBytes);
    fragmentTextarea.value = "";
    await runCreateInspection(createSourceBytes, undefined, seq);
  }

  validateBtn.addEventListener("click", () => {
    if (createSealing) return;
    clearChildren(createImportErrorBox);
    const pasted = fragmentTextarea.value.trim();
    if (pasted.length > 0) {
      const seq = ++createInputSeq;
      createValidateAbort?.abort();
      createValidateAbort = null;
      createValidateProgress.reset();
      createValidating = false;

      if (createSourceBytes) {
        session.releaseSecretBuffer(createSourceBytes);
        createSourceBytes = null;
      }
      if (createInspection) {
        session.releaseSecretBuffer(createInspection.rawCanonicalBytes);
        createInspection = null;
      }
      clearChildren(createSummaryContainer);
      createInlinePwHandle?.clear();
      createInlinePwHandle = null;
      clearCreateOutputs();

      const prepared = prepareGhostPayBytesFromText(pasted);
      if (!prepared.ok) {
        createImportErrorBox.appendChild(createErrorNotice(prepared.error, onHelp));
        renderCarrierCapacityStatus();
        updateCreateSealAvailability();
        return;
      }
      createSourceBytes = prepared.value;
      session.trackSecretBuffer(createSourceBytes);
      createArtifactDropzone.reset();
      void runCreateInspection(createSourceBytes, undefined, seq);
      return;
    }
    if (createSourceBytes) {
      void runCreateInspection(createSourceBytes);
      return;
    }
    createImportErrorBox.appendChild(
      createNotice(
        "warn",
        "No GhostPay Input Provided",
        "Import a GhostPay .gpr.json / SignedReceipt file or paste a #gpi=v1. fragment first.",
      ),
    );
  });

  clearCreateInputBtn.addEventListener("click", () => {
    createInputSeq++;
    createValidateAbort?.abort();
    createValidateAbort = null;
    createValidateProgress.reset();
    createValidating = false;

    if (createSourceBytes) {
      session.releaseSecretBuffer(createSourceBytes);
      createSourceBytes = null;
    }
    if (createInspection) {
      session.releaseSecretBuffer(createInspection.rawCanonicalBytes);
      createInspection = null;
    }
    createInlinePwHandle?.clear();
    createInlinePwHandle = null;
    createArtifactDropzone.reset();
    fragmentTextarea.value = "";
    createGpPassphraseField.clear();
    clearChildren(createImportErrorBox);
    clearChildren(createSummaryContainer);
    clearCreateOutputs();
    renderCarrierCapacityStatus();
    updateCreateSealAvailability();
  });

  async function handleCreateCarrierPngFile(file: File): Promise<void> {
    const seq = ++createCarrierSeq;
    const gen = clearGeneration;

    // Abort any prior in-flight carrier PNG inspection immediately.
    createCarrierAbort?.abort();
    createCarrierAbort = null;
    createCarrierProgress.reset();
    createInspectingCarrier = false;

    clearChildren(createCarrierErrorBox);
    clearChildren(createCapacityContainer);
    if (createCarrierPngBytes) {
      session.releaseSecretBuffer(createCarrierPngBytes);
      createCarrierPngBytes = null;
    }
    createCarrierInspection = null;
    clearCreateOutputs();
    updateCreateSealAvailability();

    const readRes = await readFileBounded(
      file,
      APP_PNG_LIMITS.maxFileBytes,
      "FILE_TOO_LARGE",
      "PNG carrier exceeds the 48 MiB application size ceiling.",
    );
    if (seq !== createCarrierSeq || gen !== clearGeneration) {
      if (readRes.ok) wipeBytes(readRes.value);
      return;
    }
    if (!readRes.ok) {
      createCarrierErrorBox.appendChild(createErrorNotice(readRes.error, onHelp));
      return;
    }

    const fmt = detectFileFormat(readRes.value);
    if (fmt !== "png") {
      wipeBytes(readRes.value);
      const msg =
        fmt === "jpeg"
          ? "GhostPay Create currently supports lossless PNG carriers (GES1) only. Select a PNG image here, or seal a JPEG carrier (GEJ1) from the main Create tab."
          : fmt === "bmp"
            ? "GhostPay Create currently supports lossless PNG carriers (GES1) only. Select a PNG image here, or seal a BMP carrier (GES1) from the main Create tab."
            : fmt === "webp"
              ? "Lossy WebP images are not supported as steganographic carriers. Select a lossless PNG image."
              : "Selected carrier file is not a valid PNG image.";
      createCarrierErrorBox.appendChild(
        createErrorNotice({ code: "UNSUPPORTED_FORMAT", reason: "NOT_PNG_CARRIER", message: msg }, onHelp),
      );
      return;
    }

    const abortCtrl = new AbortController();
    createCarrierAbort = abortCtrl;
    createInspectingCarrier = true;
    updateCreateSealAvailability();
    const progressSignal = createCarrierProgress.start("Inspecting PNG carrier locally...");
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    try {
      const inspectRes = await workerClient.inspectPngCarrier(readRes.value, {
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (seq === createCarrierSeq && gen === clearGeneration) {
            createCarrierProgress.update(pct, formatStageLabel(stage, pct));
          }
        },
      });

      if (seq !== createCarrierSeq || gen !== clearGeneration) {
        wipeBytes(readRes.value);
        return;
      }

      if (!inspectRes.ok) {
        wipeBytes(readRes.value);
        if (inspectRes.error.code === "CANCELLED") {
          createCarrierErrorBox.appendChild(
            createNotice("info", "Inspection Cancelled", "PNG carrier inspection was cancelled."),
          );
        } else {
          createCarrierErrorBox.appendChild(createErrorNotice(inspectRes.error, onHelp));
        }
        return;
      }

      if (createCarrierPngBytes) session.releaseSecretBuffer(createCarrierPngBytes);
      createCarrierPngBytes = readRes.value;
      session.trackSecretBuffer(createCarrierPngBytes);
      createCarrierInspection = inspectRes.value;
      renderCarrierCapacityStatus();
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (seq === createCarrierSeq && gen === clearGeneration) {
        if (createCarrierAbort === abortCtrl) createCarrierAbort = null;
        createCarrierProgress.finish();
        createInspectingCarrier = false;
        updateCreateSealAvailability();
      }
    }
  }

  async function handleCreateSeal(): Promise<void> {
    if (!createInspection || isCreateBusy()) return;
    const inputSeq = createInputSeq;
    const carrierSeq = createCarrierSeq;
    const gen = clearGeneration;
    const isCurrentSeal = (): boolean =>
      inputSeq === createInputSeq && carrierSeq === createCarrierSeq && gen === clearGeneration;

    clearCreateOutputs();

    const inspection = createInspection;
    if (inspection.trustStatus === "invalid-signature") {
      const proceed = await showConfirmDialog({
        title: "Seal Artifact with Invalid Signature?",
        message:
          "This GhostPay artifact failed secp256k1 signature verification. Sealing it inside an encrypted envelope does NOT make the signature valid or verify the seller.",
        details: [
          "Trust status: Invalid Signature — Do NOT trust or pay",
          "Continue only if you intentionally need to archive a corrupted or test artifact.",
        ],
        confirmLabel: "Seal Anyway",
        cancelLabel: "Cancel",
        danger: true,
      });
      if (!proceed || !isCurrentSeal()) return;
    }

    // Build recipient list
    let recipients: RecipientSpecType[];
    if (createProtectionMode === "password") {
      const pw = createEnvelopePasswordField.getValue();
      if (!createEnvelopePasswordField.getStrength().meetsCreateMinimum) {
        createSealErrorBox.appendChild(
          createErrorNotice(
            {
              code: "INVALID_KEY",
              reason: "PASSWORD_TOO_SHORT",
              message: "Password must contain at least 8 characters to seal an envelope.",
            },
            onHelp,
          ),
        );
        return;
      }
      const presetVal = presetSelect.value;
      const preset: Argon2Preset =
        presetVal === "mobile-tor" || presetVal === "high" ? presetVal : "standard";
      recipients = [{ type: "password", password: pw, preset }];
    } else {
      if (!createParsedPubKey) {
        createSealErrorBox.appendChild(
          createErrorNotice(
            {
              code: "INVALID_KEY",
              reason: "INVALID_PUBLIC_KEY",
              message: "Enter a valid recipient gepub1... public key.",
            },
            onHelp,
          ),
        );
        return;
      }
      recipients = [{ type: "x25519", publicKey: createParsedPubKey.publicKey }];
    }

    if (createCarrierMode === "png" && (!createCarrierPngBytes || !createCarrierInspection)) {
      createSealErrorBox.appendChild(
        createErrorNotice(
          {
            code: "MALFORMED_CARRIER",
            reason: "MISSING_PNG_CARRIER",
            message: "Select a valid lossless PNG carrier image before embedding.",
          },
          onHelp,
        ),
      );
      return;
    }

    const kind: PayloadKind =
      inspection.artifactType === "payment-request"
        ? "ghostpay-payment-request"
        : "ghostpay-receipt";
    const innerFilename = canonicalExportFilename(inspection.artifactType);
    const adv = session.getState().advancedMode;
    const aead: AeadSuite =
      adv && aeadSelect.value === "aes-256-gcm" ? "aes-256-gcm" : "xchacha20-poly1305";
    const padding = adv && paddingCheckbox.checked;

    createSealing = true;
    updateCreateSealAvailability();
    const signal = createSealProgress.start("Sealing GhostPay artifact locally...");

    let sealedBytes: Uint8Array | null = null;
    try {
      const sealRes = await workerClient.sealEnvelope(
        {
          kind,
          payload: inspection.rawCanonicalBytes,
          filename: innerFilename,
          mimeType: "application/json",
          aead,
          recipients,
          padding,
        },
        {
          signal,
          onProgress: (pct, stage) => {
            if (isCurrentSeal()) {
              const scaled = createCarrierMode === "png" ? Math.round(pct * 0.5) : Math.round(pct * 0.9);
              createSealProgress.update(scaled, formatStageLabel(stage, scaled));
            }
          },
        },
      );

      if (!isCurrentSeal()) {
        if (sealRes.ok) wipeBytes(sealRes.value);
        return;
      }

      if (!sealRes.ok) {
        if (sealRes.error.code === "CANCELLED") {
          createSealErrorBox.appendChild(
            createNotice("info", "Operation Cancelled", "Envelope sealing was cancelled locally."),
          );
        } else {
          createSealErrorBox.appendChild(createErrorNotice(sealRes.error, onHelp));
        }
        return;
      }

      sealedBytes = sealRes.value;
      session.trackSecretBuffer(sealedBytes);

      if (createCarrierMode === "png" && createCarrierPngBytes) {
        createSealProgress.update(55, "Embedding encrypted envelope into PNG & verifying round-trip...");
        const embedOpts: StegoEmbedOptionsType = {
          lsbDepth: createLsbDepth,
          placement: createPlacementMode,
          ...(createPlacementMode === "keyed"
            ? { placementKey: createPlacementKeyField.getValue() }
            : {}),
        };
        const embedRes = await workerClient.embedInPng(
          createCarrierPngBytes,
          sealedBytes,
          embedOpts,
          {
            signal,
            onProgress: (pct, stage) => {
              if (isCurrentSeal()) {
                const scaled = 50 + Math.round(pct * 0.5);
                createSealProgress.update(scaled, formatStageLabel(stage, scaled));
              }
            },
          },
        );

        // Sealed intermediate bytes are no longer needed once PNG embed finishes.
        session.releaseSecretBuffer(sealedBytes);
        sealedBytes = null;

        if (!isCurrentSeal()) {
          if (embedRes.ok) wipeBytes(embedRes.value.outputPng);
          return;
        }

        if (!embedRes.ok) {
          if (embedRes.error.code === "CANCELLED") {
            createSealErrorBox.appendChild(
              createNotice("info", "Operation Cancelled", "PNG embedding was cancelled locally."),
            );
          } else {
            createSealErrorBox.appendChild(createErrorNotice(embedRes.error, onHelp));
          }
          return;
        }

        createOutputPngResult = embedRes.value;
        session.trackSecretBuffer(createOutputPngResult.outputPng);
        renderCreatePngOutputCard(createCarrierPngBytes, createOutputPngResult, innerFilename);
      } else {
        createSealProgress.update(95, "Verifying sealed envelope structure locally...");
        const verifyRes = await workerClient.inspectEnvelope(sealedBytes, { signal });

        if (!isCurrentSeal()) {
          session.releaseSecretBuffer(sealedBytes);
          sealedBytes = null;
          return;
        }

        if (!verifyRes.ok) {
          session.releaseSecretBuffer(sealedBytes);
          sealedBytes = null;
          createSealErrorBox.appendChild(createErrorNotice(verifyRes.error, onHelp));
          return;
        }

        createOutputGenvBytes = sealedBytes;
        sealedBytes = null;
        renderCreateGenvOutputCard(createOutputGenvBytes, verifyRes.value, innerFilename);
      }
    } finally {
      if (sealedBytes) session.releaseSecretBuffer(sealedBytes);
      if (gen === clearGeneration) {
        createSealProgress.finish();
        createSealing = false;
        updateCreateSealAvailability();
      }
    }
  }

  function renderCreateGenvOutputCard(
    envelopeBytes: Uint8Array,
    verified: EnvelopeInspectionType,
    innerFilename: string,
  ): void {
    clearChildren(createOutputContainer);
    const outFilename = "ghostpay-envelope.genv";

    const downloadBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      `Download ${outFilename}`,
    );
    downloadBtn.addEventListener("click", () => {
      const myGen = clearGeneration;
      void (async () => {
        const confirmed = await showConfirmDialog({
          title: "Confirm Local Envelope Download",
          message: `Save the encrypted GhostPay envelope locally as ${outFilename}?`,
          details: [
            `Output filename: ${outFilename}`,
            `Encrypted size: ${formatBytes(envelopeBytes.byteLength)} (${envelopeBytes.byteLength.toLocaleString()} bytes)`,
            `Protected inner artifact: ${innerFilename} (bit-for-bit unmodified)`,
            "Lost passwords or recipient private keys cannot be recovered.",
          ],
          confirmLabel: `Download ${outFilename}`,
        });
        if (confirmed && myGen === clearGeneration && createOutputGenvBytes === envelopeBytes) {
          triggerLocalDownload(envelopeBytes, outFilename, "application/octet-stream", session);
        }
      })();
    });

    const summaryTable = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        makeKvRow("Verification", createBadge("ok", "Sealed & Structure Verified (GENV v1)")),
        makeKvRow("Output File", el("span", { class: "mono" }, outFilename)),
        makeKvRow("Envelope Size", `${formatBytes(envelopeBytes.byteLength)} (${envelopeBytes.byteLength.toLocaleString()} B)`),
        makeKvRow("AEAD Suite", el("span", { class: "mono" }, verified.aead)),
        makeKvRow("Chunks", `${verified.chunkCount} (${formatBytes(verified.chunkSizeBytes)} max chunk)`),
        makeKvRow(
          "Recipient Slots",
          `${verified.hasPasswordSlot ? "1 Password slot" : "0 Password slots"} • ${verified.recipientKeySlotCount} X25519 HPKE slot(s)`,
        ),
        makeKvRow("Size-Bucket Padding", verified.padded ? "Enabled" : "Disabled"),
      ),
    );

    const card = el(
      "section",
      { class: "card stack" },
      el(
        "div",
        { class: "card-title-row" },
        el("h3", undefined, "3. Envelope Ready for Local Download"),
        helpButton("help-recovery", "Recovery limitations for lost passwords and keys", onHelp),
      ),
      createNotice(
        "ok",
        "Encrypted & Verified Locally",
        "Your GhostPay artifact was encrypted without altering a single byte and passed local GENV v1 structural verification.",
      ),
      summaryTable,
      el("div", { class: "row" }, downloadBtn),
    );
    createOutputContainer.appendChild(card);
  }

  function renderCreatePngOutputCard(
    originalPng: Uint8Array,
    embedResult: StegoEmbedResultType,
    innerFilename: string,
  ): void {
    clearChildren(createOutputContainer);
    const outFilename = "ghostpay-carrier.png";

    createOrigPreviewUrl = session.createTrackedObjectUrl(originalPng, "image/png");
    createOutPreviewUrl = session.createTrackedObjectUrl(embedResult.outputPng, "image/png");

    const downloadBtn = el(
      "button",
      { type: "button", class: "btn btn-primary" },
      `Download ${outFilename}`,
    );
    downloadBtn.addEventListener("click", () => {
      const myGen = clearGeneration;
      void (async () => {
        const confirmed = await showConfirmDialog({
          title: "Confirm Local Concealed PNG Download",
          message: `Save the round-trip verified PNG carrier locally as ${outFilename}?`,
          details: [
            `Output filename: ${outFilename}`,
            `PNG size: ${formatBytes(embedResult.outputPng.byteLength)} (${embedResult.outputPng.byteLength.toLocaleString()} bytes)`,
            `Protected inner artifact: ${innerFilename} (bit-for-bit unmodified)`,
            "Send ONLY as an uncompressed file/document — recompressing chat apps or JPEG/WebP conversion will destroy the embedded envelope.",
          ],
          confirmLabel: `Download ${outFilename}`,
        });
        if (confirmed && myGen === clearGeneration && createOutputPngResult === embedResult) {
          triggerLocalDownload(embedResult.outputPng, outFilename, "image/png", session);
        }
      })();
    });

    const psnrText =
      embedResult.psnrDb === Number.POSITIVE_INFINITY
        ? "∞ dB (identical)"
        : `${embedResult.psnrDb.toFixed(2)} dB`;

    const strippedText =
      embedResult.strippedChunks.length > 0
        ? embedResult.strippedChunks.join(", ")
        : "None (carrier had no ancillary chunks)";

    const metricsTable = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        makeKvRow("Round-Trip Check", createBadge("ok", "Verified (Decode → Extract → Byte-Equal)")),
        makeKvRow("Output File", el("span", { class: "mono" }, outFilename)),
        makeKvRow("Output Size", `${formatBytes(embedResult.outputPng.byteLength)} (${embedResult.outputPng.byteLength.toLocaleString()} B)`),
        makeKvRow("Dimensions", `${embedResult.width}×${embedResult.height} px`),
        makeKvRow(
          "Capacity Used",
          `${formatBytes(embedResult.capacityUsedBytes)} / ${formatBytes(embedResult.capacityMaxBytes)} (${embedResult.utilizationPercent.toFixed(2)}%)`,
        ),
        makeKvRow("Visual Fidelity (PSNR)", psnrText),
        makeKvRow("Stripped Metadata Chunks", el("span", { class: "mono" }, strippedText)),
      ),
    );

    const previewGrid = el(
      "div",
      { class: "grid-2" },
      el(
        "figure",
        { class: "stack" },
        el("figcaption", { class: "small muted" }, "Original Carrier PNG"),
        el("img", {
          class: "preview-img",
          src: createOrigPreviewUrl,
          alt: "Original lossless PNG carrier preview",
          decoding: "async",
        }),
      ),
      el(
        "figure",
        { class: "stack" },
        el("figcaption", { class: "small muted" }, "Concealed Output PNG (Metadata Stripped)"),
        el("img", {
          class: "preview-img",
          src: createOutPreviewUrl,
          alt: "Concealed lossless PNG output preview",
          decoding: "async",
        }),
      ),
    );

    const card = el(
      "section",
      { class: "card stack" },
      el(
        "div",
        { class: "card-title-row" },
        el("h3", undefined, "3. Concealed PNG Ready for Local Download"),
        helpButton("help-recompression", "Why image recompression destroys embedded data", onHelp),
      ),
      createNotice(
        "ok",
        "Embedded & Round-Trip Verified Locally",
        "The encrypted GhostPay envelope was embedded into a metadata-stripped PNG and passed mandatory independent decode + extraction + byte-equality verification.",
      ),
      metricsTable,
      previewGrid,
      createNotice(
        "warn",
        "Do Not Recompress This Image",
        "Transfer this PNG strictly as an unmodified file attachment. Messaging image compression, resizing, screenshots, or format conversion will permanently corrupt the hidden envelope.",
        { live: false },
      ),
      el("div", { class: "row" }, downloadBtn),
    );
    createOutputContainer.appendChild(card);
  }

  sealBtn.addEventListener("click", () => {
    void handleCreateSeal();
  });

  createPanel.append(
    createImportCard,
    createSummaryContainer,
    createProtectionCard,
    createOutputContainer,
  );

  // =========================================================================
  // SUB-VIEW 2: OPEN GHOSTPAY ENVELOPE
  // =========================================================================

  let openFileBytes: Uint8Array | null = null;
  let openFileFormat: OpenSourceFormat | null = null;
  let openOpenedEnvelope: OpenedEnvelopeType | null = null;
  let openExtractInfo: CarrierExtractSummary | null = null;
  let openInspection: GhostPayInspection | null = null;
  let openInlinePwHandle: PasswordFieldHandle | null = null;
  let openKeyBackupBytes: Uint8Array | null = null;
  let openKeyBackupName = "";
  let handlingOwnPolicyAction = false;

  let openUnlockMode: UnlockMode = "password";
  let openFileSeq = 0;
  let openUnlockSeq = 0;
  let openKeyBackupSeq = 0;
  let openInspectAbort: AbortController | null = null;
  let openUnlockAbort: AbortController | null = null;
  let openPassphraseAbort: AbortController | null = null;
  let openKeyBackupAbort: AbortController | null = null;
  let openInspecting = false;
  let openUnlocking = false;
  let openKeyBackupUnlocking = false;
  const isOpenBusy = (): boolean =>
    openInspecting || openUnlocking || openKeyBackupUnlocking;

  const openInspectProgress = createProgressController();
  const openUnlockProgress = createProgressController();
  const openPassphraseProgress = createProgressController();

  const openFileErrorBox = el("div", { class: "stack" });
  const openFileMetaBox = el("div", { class: "stack" });
  const openUnlockErrorBox = el("div", { class: "stack" });
  const openResultContainer = el("div", { class: "stack" });

  const trackOpenedEnvelope = (opened: OpenedEnvelopeType): void => {
    session.trackSecretBuffer(opened.payload);
    if (opened.archiveEntries) {
      for (const entry of opened.archiveEntries) {
        session.trackSecretBuffer(entry.bytes);
      }
    }
  };

  const wipeOpenedEnvelope = (opened: OpenedEnvelopeType | null | undefined): void => {
    if (!opened) return;
    session.releaseSecretBuffer(opened.payload);
    if (opened.archiveEntries) {
      for (const entry of opened.archiveEntries) {
        session.releaseSecretBuffer(entry.bytes);
      }
    }
  };

  const wipeOpenKeyBackupState = (): void => {
    if (openKeyBackupBytes) {
      session.releaseSecretBuffer(openKeyBackupBytes);
      openKeyBackupBytes = null;
    }
    openKeyBackupName = "";
  };

  const clearOpenDecryptedState = (): void => {
    if (openOpenedEnvelope) {
      wipeOpenedEnvelope(openOpenedEnvelope);
      openOpenedEnvelope = null;
    }
    if (openInspection) {
      session.releaseSecretBuffer(openInspection.rawCanonicalBytes);
      openInspection = null;
    }
    openExtractInfo = null;
    openInlinePwHandle?.clear();
    openInlinePwHandle = null;
    clearChildren(openResultContainer);
    clearChildren(openUnlockErrorBox);
  };

  // --- Step 1: Load .genv or image carrier (.png / .jpg / .bmp) ---
  const openDropzone = createDropzone({
    id: "gp-open-envelope-file",
    label: "Select an encrypted .genv envelope or concealed .png / .jpg / .bmp carrier",
    hint: "Auto-detects GENV v1/v2 envelopes and PNG, BMP, or JPEG carriers via magic bytes.",
    accept: ".genv,.png,.jpg,.jpeg,.bmp,image/png,image/jpeg,image/bmp,*/*",
    multiple: false,
    onFiles: (files) => {
      const file = files[0];
      if (!file) return;
      void handleOpenFileSelected(file);
    },
  });

  const openKeyedCheckbox = el("input", {
    id: "gp-open-keyed-toggle",
    type: "checkbox",
  });
  const openPlacementKeyField = createPasswordField({
    id: "gp-open-placement-key",
    label: "Keyed Carrier Placement Key",
    placeholder: "Enter the keyed placement passphrase used when embedding...",
    showStrength: false,
    showGenerator: false,
    onSubmit: () => {
      if (!openUnlockBtn.disabled) openUnlockBtn.click();
    },
  });
  const openPlacementKeyWrap = el("div", { hidden: true }, openPlacementKeyField.element);
  const openKeyedSection = el(
    "div",
    { class: "card stack", hidden: true },
    el(
      "div",
      { class: "row" },
      el("label", { class: "checkbox-row", for: "gp-open-keyed-toggle" }, openKeyedCheckbox, "Carrier uses Keyed Placement (separate placement key)"),
      helpButton("help-extract-image", "How to extract an embedded file from a carrier", onHelp),
    ),
    openPlacementKeyWrap,
  );

  openKeyedCheckbox.addEventListener("change", () => {
    openPlacementKeyWrap.hidden = !openKeyedCheckbox.checked;
    updateOpenActionState();
  });
  openPlacementKeyField.input.addEventListener("input", () => updateOpenActionState());

  const openLoadCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Load GhostPay Envelope (.genv, .png, .jpg, or .bmp)"),
      helpButton("help-ghostpay-open", "How to Open and Verify a GhostPay Envelope", onHelp),
    ),
    openDropzone.element,
    openInspectProgress.element,
    openFileErrorBox,
    openFileMetaBox,
    openKeyedSection,
  );

  // --- Step 2: Unlock Credentials & Out-of-Band Signer Pin ---
  const openPwRadio = el("input", {
    id: "gp-open-mode-pw",
    type: "radio",
    name: "gp-open-unlock-mode",
    value: "password",
    checked: true,
  });
  const openKeyRadio = el("input", {
    id: "gp-open-mode-key",
    type: "radio",
    name: "gp-open-unlock-mode",
    value: "privkey",
  });

  const openPasswordField = createPasswordField({
    id: "gp-open-password",
    label: "Envelope Password",
    placeholder: "Enter envelope decryption password...",
    showStrength: false,
    showGenerator: false,
    onChange: () => updateOpenActionState(),
    onSubmit: () => {
      if (!openUnlockBtn.disabled) openUnlockBtn.click();
    },
  });

  const openPrivKeyInput = el(
    "input",
    secretInputAttrs({
      id: "gp-open-private-key",
      type: "password",
      class: "input mono",
      placeholder: "gesec1... (memory-only, never stored)",
    }),
  );
  const openPrivKeyToggle = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": "gp-open-private-key",
    },
    "Show",
  );
  const setPrivKeyRevealed = (revealed: boolean): void => {
    openPrivKeyInput.type = revealed ? "text" : "password";
    openPrivKeyToggle.setAttribute("aria-pressed", revealed ? "true" : "false");
    openPrivKeyToggle.textContent = revealed ? "Hide" : "Show";
  };
  openPrivKeyToggle.addEventListener("click", () => {
    setPrivKeyRevealed(openPrivKeyInput.type === "password");
  });

  const openPrivKeyStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const syncOpenPrivKeyStatus = (): void => {
    const val = openPrivKeyInput.value.trim();
    clearChildren(openPrivKeyStatus);
    if (val.length === 0) {
      updateOpenActionState();
      return;
    }
    const parsed = parsePrivateKey(val);
    if (parsed.ok) {
      const fp = parsed.value.fingerprint;
      wipeBytes(parsed.value.privateKey);
      openPrivKeyStatus.append(
        createBadge("ok", "Valid gesec1 key"),
        " Fingerprint: ",
        el("span", { class: "mono" }, fp),
      );
    } else {
      openPrivKeyStatus.appendChild(createBadge("error", parsed.error.message));
    }
    updateOpenActionState();
  };

  openPrivKeyInput.addEventListener("input", syncOpenPrivKeyStatus);
  openPrivKeyInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing && !openUnlockBtn.disabled) {
      event.preventDefault();
      openUnlockBtn.click();
    }
  });

  // Encrypted Key Backup (.gekey) sub-panel inside Private Key panel
  const openGekeyFileInput = el("input", {
    id: "gp-open-gekey-file",
    type: "file",
    class: "dropzone-input",
    accept: ".gekey,*/*",
    tabindex: "-1",
    "aria-hidden": "true",
  });
  const openGekeyPickBtn = el(
    "button",
    { type: "button", class: "btn" },
    "Load Encrypted Key Backup (.gekey)",
  );
  openGekeyPickBtn.addEventListener("click", () => {
    openGekeyFileInput.click();
  });

  const openGekeySelectedText = el(
    "span",
    { class: "small muted", role: "status", "aria-live": "polite" },
    "No .gekey backup loaded.",
  );

  const openGekeyPasswordField = createPasswordField({
    id: "gp-open-gekey-password",
    label: "Key Backup Password (.gekey)",
    placeholder: "Enter password that protects this .gekey backup...",
    showStrength: false,
    showGenerator: false,
    onSubmit: () => {
      if (!openGekeyUnlockBtn.disabled) openGekeyUnlockBtn.click();
    },
  });

  const openGekeyUnlockBtn = el(
    "button",
    { type: "button", class: "btn", disabled: true },
    "Unlock Key Backup Into Memory",
  );
  const openGekeyStatusArea = el("div", { class: "stack" });
  const openGekeyUnlockArea = el(
    "div",
    { class: "stack", hidden: true },
    openGekeyPasswordField.element,
    el("div", { class: "row" }, openGekeyUnlockBtn),
  );

  const stageOpenKeyBackupBytes = (bytes: Uint8Array, filename: string): void => {
    openKeyBackupSeq++;
    openKeyBackupAbort?.abort();
    openKeyBackupAbort = null;
    const wasUnlocking = openKeyBackupUnlocking;
    if (wasUnlocking) {
      openUnlockProgress.reset();
      openKeyBackupUnlocking = false;
    }
    wipeOpenKeyBackupState();
    clearChildren(openGekeyStatusArea);

    if (!matchesMagic(bytes, GEKB_MAGIC)) {
      wipeBytes(bytes);
      openGekeySelectedText.textContent = "No .gekey backup loaded.";
      openGekeyUnlockArea.hidden = true;
      openGekeyUnlockBtn.disabled = true;
      openGekeyStatusArea.appendChild(
        createNotice(
          "error",
          "Invalid Key Backup File",
          "Selected file does not start with the GEKB v1 header required for encrypted .gekey backups.",
        ),
      );
      if (wasUnlocking) updateOpenActionState();
      return;
    }

    openKeyBackupBytes = bytes;
    session.trackSecretBuffer(openKeyBackupBytes);
    openKeyBackupName = sanitizeFilename(filename, "key-backup.gekey");
    openGekeySelectedText.textContent = `${openKeyBackupName} (${formatBytes(bytes.byteLength)}) ready to unlock.`;
    openGekeyUnlockArea.hidden = false;
    openGekeyUnlockBtn.disabled = isOpenBusy();
    if (wasUnlocking) updateOpenActionState();
  };

  openGekeyFileInput.addEventListener("change", () => {
    const file = openGekeyFileInput.files?.[0];
    openGekeyFileInput.value = "";
    if (!file) return;
    if (file.size === 0 || file.size > MAX_KEY_BACKUP_BYTES) {
      clearChildren(openGekeyStatusArea);
      openGekeyStatusArea.appendChild(
        createNotice(
          "error",
          "Invalid Key Backup Size",
          "A valid GEKB v1 .gekey backup is exactly 103 bytes.",
        ),
      );
      return;
    }
    const gen = clearGeneration;
    void readFileAsBytes(file, MAX_KEY_BACKUP_BYTES)
      .then((bytes) => {
        if (gen !== clearGeneration) {
          wipeBytes(bytes);
          return;
        }
        stageOpenKeyBackupBytes(bytes, file.name);
      })
      .catch(() => {
        if (gen !== clearGeneration) return;
        clearChildren(openGekeyStatusArea);
        openGekeyStatusArea.appendChild(
          createNotice(
            "error",
            "Key Backup Read Failed",
            "Could not read the selected .gekey file locally.",
          ),
        );
      });
  });

  openGekeyUnlockBtn.addEventListener("click", () => {
    if (!openKeyBackupBytes || isOpenBusy()) return;
    const backupPw = openGekeyPasswordField.getValue();
    clearChildren(openGekeyStatusArea);

    if (backupPw.length === 0) {
      openGekeyStatusArea.appendChild(
        createNotice(
          "warn",
          "Backup Password Required",
          "Enter the password that protects this .gekey backup.",
        ),
      );
      return;
    }

    const backupSnapshot = openKeyBackupBytes;
    const gen = clearGeneration;
    const myBackupSeq = ++openKeyBackupSeq;
    const abortCtrl = new AbortController();
    openKeyBackupAbort = abortCtrl;
    openKeyBackupUnlocking = true;
    openGekeyUnlockBtn.disabled = true;
    updateOpenActionState();

    const progressSignal = openUnlockProgress.start(
      "Unlocking encrypted .gekey backup via Argon2id...",
    );
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    void workerClient
      .importKeyBackup(backupSnapshot, backupPw, {
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (myBackupSeq === openKeyBackupSeq && gen === clearGeneration) {
            openUnlockProgress.update(pct, formatStageLabel(stage, pct));
          }
        },
      })
      .then((res) => {
        progressSignal.removeEventListener("abort", onProgressAbort);
        if (myBackupSeq !== openKeyBackupSeq || gen !== clearGeneration) {
          if (res.ok) wipeBytes(res.value.privateKey);
          return;
        }
        if (openKeyBackupAbort === abortCtrl) openKeyBackupAbort = null;
        openUnlockProgress.finish();
        openKeyBackupUnlocking = false;

        if (!res.ok) {
          openGekeyUnlockBtn.disabled = openKeyBackupBytes === null;
          if (res.error.code === "CANCELLED") {
            openGekeyStatusArea.appendChild(
              createNotice("info", "Cancelled", "Encrypted key backup unlock was cancelled."),
            );
          } else {
            openGekeyStatusArea.appendChild(createErrorNotice(res.error, onHelp));
          }
          updateOpenActionState();
          return;
        }

        const kp = res.value;
        try {
          openPrivKeyInput.value = kp.privateKeyEncoded;
          setPrivKeyRevealed(false);
          syncOpenPrivKeyStatus();
        } finally {
          wipeBytes(kp.privateKey);
        }

        openGekeyPasswordField.clear();
        wipeOpenKeyBackupState();
        openGekeySelectedText.textContent = "Key backup unlocked into volatile memory.";
        openGekeyUnlockArea.hidden = true;
        openGekeyUnlockBtn.disabled = true;

        openGekeyStatusArea.appendChild(
          createNotice(
            "ok",
            "Key Backup Unlocked",
            `Private key loaded into volatile memory only (fingerprint ${kp.fingerprint}). Click Extract, Decrypt & Verify GhostPay Artifact below.`,
          ),
        );
        updateOpenActionState();
      });
  });

  const openGekeySection = el(
    "div",
    { class: "card stack" },
    el(
      "div",
      { class: "row" },
      el("strong", undefined, "Encrypted Private Key Backup (.gekey)"),
      helpButton("help-recovery", "Encrypted private key backups and recovery", onHelp),
    ),
    el("div", { class: "row" }, openGekeyFileInput, openGekeyPickBtn, openGekeySelectedText),
    openGekeyUnlockArea,
    openGekeyStatusArea,
  );

  const openPwPanel = el("div", { class: "stack" }, openPasswordField.element);
  const openPrivKeyPanel = el(
    "div",
    { class: "stack", hidden: true },
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "gp-open-private-key" }, "Recipient Private Key (gesec1..., memory-only)"),
        helpButton("help-recipient-keys", "Recipient private keys", onHelp),
      ),
      openPrivKeyInput,
      el("div", { class: "row" }, openPrivKeyToggle),
      openPrivKeyStatus,
    ),
    openGekeySection,
  );

  const openPinnedSignerInput = el(
    "input",
    secretInputAttrs({
      id: "gp-open-pinned-signer",
      type: "text",
      class: "input mono",
      placeholder: "Optional 66-hex compressed secp256k1 seller key obtained out-of-band (no 0x)",
    }),
  );
  const openPinnedSignerStatus = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });
  const applyPinBtn = el(
    "button",
    { type: "button", class: "btn", hidden: true },
    "Re-check Signer Pin",
  );

  openPinnedSignerInput.addEventListener("input", () => {
    const val = openPinnedSignerInput.value.trim();
    clearChildren(openPinnedSignerStatus);
    let normalizedPin: string | undefined;
    if (val.length > 0) {
      const res = validatePinnedSigner(val);
      if (res.ok) {
        normalizedPin = res.value;
        openPinnedSignerStatus.appendChild(createBadge("ok", "Valid compressed secp256k1 pinned key"));
      } else {
        openPinnedSignerStatus.appendChild(createBadge("error", res.error.message));
      }
    }

    if (
      !isOpenBusy() &&
      openInspection &&
      openOpenedEnvelope &&
      openInspection.trustStatus !== "encrypted-passphrase-locked" &&
      checkOpenEnvelopeNotExpired(openOpenedEnvelope)
    ) {
      const sigWasValid = openInspection.trustStatus !== "invalid-signature";
      const nextTrust = classifyUnlockedTrust(
        sigWasValid,
        openInspection.signerPublicKey,
        normalizedPin,
      );
      openInspection = {
        ...openInspection,
        trustStatus: nextTrust,
      };
      renderOpenVerificationAndExport(openOpenedEnvelope, openInspection);
    }
  });

  const openUnlockBtn = el(
    "button",
    { type: "button", class: "btn btn-primary", disabled: true },
    "Extract, Decrypt & Verify GhostPay Artifact",
  );
  const openReadyHint = el("span", { class: "small muted", role: "status", "aria-live": "polite" });

  const openUnlockCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Unlock Envelope & Pin Expected Signer"),
      helpButton("help-decrypt-envelope", "How to decrypt an encrypted envelope", onHelp),
    ),
    el(
      "fieldset",
      { class: "field" },
      el("legend", undefined, "Unlock Credential"),
      el(
        "div",
        { class: "row" },
        el("label", { class: "radio-row", for: "gp-open-mode-pw" }, openPwRadio, "Password"),
        el("label", { class: "radio-row", for: "gp-open-mode-key" }, openKeyRadio, "Private Key (gesec1..., memory-only)"),
      ),
    ),
    openPwPanel,
    openPrivKeyPanel,
    el(
      "div",
      { class: "field" },
      el(
        "div",
        { class: "row" },
        el("label", { for: "gp-open-pinned-signer" }, "Out-of-Band Pinned Signer Public Key (optional)"),
        helpButton("help-fingerprints", "Out-of-band identity verification", onHelp),
      ),
      openPinnedSignerInput,
      el("div", { class: "row" }, openPinnedSignerStatus, applyPinBtn),
    ),
    el("div", { class: "row" }, openUnlockBtn, openReadyHint),
    openUnlockProgress.element,
    openPassphraseProgress.element,
    openUnlockErrorBox,
  );

  const syncOpenUnlockMode = (): void => {
    openUnlockMode = openKeyRadio.checked ? "privkey" : "password";
    openPwPanel.hidden = openUnlockMode !== "password";
    openPrivKeyPanel.hidden = openUnlockMode !== "privkey";
    updateOpenActionState();
  };

  openPwRadio.addEventListener("change", syncOpenUnlockMode);
  openKeyRadio.addEventListener("change", syncOpenUnlockMode);

  function updateOpenActionState(): void {
    const busy = isOpenBusy();
    applyPinBtn.hidden = openInspection === null || busy;
    openGekeyUnlockBtn.disabled = openKeyBackupBytes === null || busy;

    if (busy) {
      openUnlockBtn.disabled = true;
      return;
    }

    if (!openFileBytes || !openFileFormat) {
      openUnlockBtn.disabled = true;
      openReadyHint.textContent =
        openOpenedEnvelope !== null
          ? "Showing handed-off decrypted GhostPay artifact below. Select a new .genv or carrier file above to unlock another envelope."
          : "Select a .genv envelope or concealed PNG, JPEG, or BMP carrier first.";
      return;
    }

    if (
      isQualifiedCarrierFormat(openFileFormat) &&
      openKeyedCheckbox.checked &&
      openPlacementKeyField.getValue().length === 0
    ) {
      openUnlockBtn.disabled = true;
      openReadyHint.textContent = "Enter the keyed carrier placement key.";
      return;
    }

    if (openUnlockMode === "password") {
      if (openPasswordField.getValue().length === 0) {
        openUnlockBtn.disabled = true;
        openReadyHint.textContent = "Enter the envelope password.";
        return;
      }
    } else {
      if (openPrivKeyInput.value.trim().length === 0) {
        openUnlockBtn.disabled = true;
        openReadyHint.textContent = "Enter your memory-only gesec1... private key or unlock a .gekey backup.";
        return;
      }
    }

    openUnlockBtn.disabled = false;
    openReadyHint.textContent = isQualifiedCarrierFormat(openFileFormat)
      ? `Ready to extract from ${CARRIER_LABELS[openFileFormat]}, authenticate, and verify GhostPay signature locally.`
      : "Ready to decrypt, authenticate, and verify GhostPay signature locally.";
  }

  async function handleOpenFileSelected(file: File): Promise<void> {
    const seq = ++openFileSeq;
    const gen = clearGeneration;

    const readRes = await readFileBounded(
      file,
      MAX_ENVELOPE_FILE_BYTES,
      "ENVELOPE_FILE_SIZE_EXCEEDED",
      "Selected file exceeds the maximum supported size ceiling.",
    );
    if (seq !== openFileSeq || gen !== clearGeneration) {
      if (readRes.ok) wipeBytes(readRes.value);
      return;
    }

    if (!readRes.ok) {
      clearChildren(openFileErrorBox);
      openFileErrorBox.appendChild(createErrorNotice(readRes.error, onHelp));
      updateOpenActionState();
      return;
    }

    const bytes = readRes.value;
    const fmt = detectFileFormat(bytes);

    // Friendly handling for .gekey encrypted private key backups without clearing an already-loaded envelope
    if (fmt === "gekb") {
      clearChildren(openFileErrorBox);
      if (bytes.byteLength > MAX_KEY_BACKUP_BYTES) {
        wipeBytes(bytes);
        openFileErrorBox.appendChild(
          createNotice(
            "error",
            "Invalid Key Backup Size",
            "A valid GEKB v1 .gekey backup is exactly 103 bytes.",
          ),
        );
        return;
      }
      stageOpenKeyBackupBytes(bytes, file.name);
      if (!openKeyRadio.disabled) {
        openKeyRadio.checked = true;
        syncOpenUnlockMode();
      }
      openFileErrorBox.appendChild(
        createNotice(
          "info",
          "Encrypted Private Key Backup (.gekey) Staged",
          openFileBytes !== null
            ? "This GEKB v1 .gekey backup has been staged in the Private Key section below. Enter its backup password to unlock your gesec1... key into memory."
            : "This GEKB v1 .gekey backup has been staged in the Private Key section below. Select your .genv or image carrier above, then unlock this backup in Section 2.",
        ),
      );
      updateOpenActionState();
      return;
    }

    openUnlockSeq++;
    openKeyBackupSeq++;

    // Abort any prior in-flight Open inspection, unlock, or key backup unlock immediately.
    openInspectAbort?.abort();
    openInspectAbort = null;
    openUnlockAbort?.abort();
    openUnlockAbort = null;
    openPassphraseAbort?.abort();
    openPassphraseAbort = null;
    openKeyBackupAbort?.abort();
    openKeyBackupAbort = null;
    openInspectProgress.reset();
    openUnlockProgress.reset();
    openPassphraseProgress.reset();
    openInspecting = false;
    openUnlocking = false;
    openKeyBackupUnlocking = false;

    clearChildren(openFileErrorBox);
    clearChildren(openFileMetaBox);
    clearOpenDecryptedState();
    openKeyedSection.hidden = true;
    openKeyedCheckbox.checked = false;
    openPlacementKeyWrap.hidden = true;
    openPlacementKeyField.clear();
    openFileFormat = null;
    openPwRadio.disabled = false;
    openKeyRadio.disabled = false;

    if (openFileBytes) {
      session.releaseSecretBuffer(openFileBytes);
      openFileBytes = null;
    }
    updateOpenActionState();

    if (fmt === "webp") {
      wipeBytes(bytes);
      openFileErrorBox.appendChild(
        createErrorNotice(
          {
            code: "UNSUPPORTED_FORMAT",
            reason: "LOSSY_IMAGE_UNSUPPORTED",
            message:
              "WebP is not currently a supported carrier format, and lossy WebP conversion destroys steganographic data. Use a PNG, BMP, or JPEG carrier or .genv file.",
          },
          onHelp,
        ),
      );
      updateOpenActionState();
      return;
    }

    if (fmt === "ghostpay-plain") {
      wipeBytes(bytes);
      openFileErrorBox.appendChild(
        createErrorNotice(
          {
            code: "UNSUPPORTED_FORMAT",
            reason: "UNENCRYPTED_GHOSTPAY_INPUT",
            message:
              "This looks like an unencrypted GhostPay JSON or #gpi=v1. fragment rather than a sealed .genv or carrier envelope. Use the Create GhostPay Envelope tab to inspect and encrypt it.",
          },
          onHelp,
        ),
      );
      updateOpenActionState();
      return;
    }

    if (fmt === "unknown") {
      wipeBytes(bytes);
      openFileErrorBox.appendChild(
        createErrorNotice(
          {
            code: "UNSUPPORTED_FORMAT",
            reason: "UNKNOWN_FILE_MAGIC",
            message:
              "Unrecognized file format. Select a GhostEnvelope (.genv v1/v2) file or a supported PNG, JPEG, or BMP carrier.",
          },
          onHelp,
        ),
      );
      updateOpenActionState();
      return;
    }

    if (isQualifiedCarrierFormat(fmt)) {
      const limitBytes = CARRIER_LIMITS[fmt];
      if (bytes.byteLength > limitBytes) {
        wipeBytes(bytes);
        openFileErrorBox.appendChild(
          createErrorNotice(
            {
              code: "RESOURCE_LIMIT",
              reason: "FILE_TOO_LARGE",
              message: `${CARRIER_LABELS[fmt]} carrier exceeds the ${formatBytes(limitBytes)} application size ceiling.`,
            },
            onHelp,
          ),
        );
        updateOpenActionState();
        return;
      }
    }

    const abortCtrl = new AbortController();
    openInspectAbort = abortCtrl;
    openInspecting = true;
    updateOpenActionState();
    const progressSignal = openInspectProgress.start(
      isQualifiedCarrierFormat(fmt)
        ? `Inspecting ${CARRIER_LABELS[fmt]} carrier header...`
        : "Inspecting GENV envelope header...",
    );
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    try {
      if (isQualifiedCarrierFormat(fmt)) {
        const fmtLabel = CARRIER_LABELS[fmt];
        const res = await workerClient.inspectCarrier(bytes, {
          signal: abortCtrl.signal,
          onProgress: (pct, stage) => {
            if (seq === openFileSeq && gen === clearGeneration) {
              openInspectProgress.update(pct, formatStageLabel(stage, pct));
            }
          },
        });

        if (seq !== openFileSeq || gen !== clearGeneration) {
          wipeBytes(bytes);
          return;
        }
        if (!res.ok) {
          wipeBytes(bytes);
          if (res.error.code === "CANCELLED") {
            openFileErrorBox.appendChild(
              createNotice("info", "Inspection Cancelled", `${fmtLabel} inspection was cancelled.`),
            );
          } else {
            openFileErrorBox.appendChild(createErrorNotice(res.error, onHelp));
          }
          return;
        }

        openFileBytes = bytes;
        session.trackSecretBuffer(openFileBytes);
        openFileFormat = fmt;
        openKeyedSection.hidden = false;

        const carrierInfo = res.value;
        const schemeLabel = fmt === "jpeg" ? "GEJ1 Quantized AC DCT" : "GES1 Pixel RGB LSB";
        const metaNodes: Node[] = [
          el(
            "div",
            { class: "row" },
            createBadge("ok", `${fmtLabel} (${schemeLabel})`),
          ),
          el(
            "p",
            { class: "small" },
            `${carrierInfo.width}×${carrierInfo.height} px • ${carrierInfo.colorSummary} • ${formatBytes(bytes.byteLength)}`,
          ),
          el(
            "p",
            { class: "small muted" },
            "If this carrier uses Keyed Placement, enable the checkbox below and enter the placement key.",
          ),
        ];
        openFileMetaBox.appendChild(createNotice("info", `${fmtLabel} Carrier Detected`, metaNodes));
      } else {
        const res = await workerClient.inspectEnvelope(bytes, {
          signal: abortCtrl.signal,
          onProgress: (pct, stage) => {
            if (seq === openFileSeq && gen === clearGeneration) {
              openInspectProgress.update(pct, formatStageLabel(stage, pct));
            }
          },
        });

        if (seq !== openFileSeq || gen !== clearGeneration) {
          wipeBytes(bytes);
          return;
        }
        if (!res.ok) {
          wipeBytes(bytes);
          if (res.error.code === "CANCELLED") {
            openFileErrorBox.appendChild(
              createNotice("info", "Inspection Cancelled", "Envelope inspection was cancelled."),
            );
          } else {
            openFileErrorBox.appendChild(createErrorNotice(res.error, onHelp));
          }
          return;
        }

        openFileBytes = bytes;
        session.trackSecretBuffer(openFileBytes);
        openFileFormat = "genv";

        const env = res.value;
        const kdfText = env.passwordKdf
          ? `Argon2id (${Math.round(env.passwordKdf.memoryKiB / 1024)} MiB, t=${env.passwordKdf.iterations})`
          : "No password slot";
        const slotCapPart =
          env.version === 2 && env.slotCapacityBytes !== undefined
            ? ` • Slot capacity: ${formatBytes(env.slotCapacityBytes)}`
            : "";

        openFileMetaBox.appendChild(
          createNotice("info", `GENV v${env.version} Envelope Detected`, [
            el(
              "p",
              { class: "small" },
              `Size: ${formatBytes(env.totalBytes)} • AEAD: ${env.aead} • Chunks: ${env.chunkCount}${slotCapPart} • ${kdfText} • ${env.recipientKeySlotCount} recipient key slot(s)`,
            ),
          ]),
        );

        // Disable unavailable credential slots and auto-select matching unlock mode.
        openPwRadio.disabled = !env.hasPasswordSlot;
        openKeyRadio.disabled = env.recipientKeySlotCount === 0;
        if (env.hasPasswordSlot && env.recipientKeySlotCount === 0) {
          openPwRadio.checked = true;
        } else if (!env.hasPasswordSlot && env.recipientKeySlotCount > 0) {
          openKeyRadio.checked = true;
        } else if (openPwRadio.checked && openPwRadio.disabled && !openKeyRadio.disabled) {
          openKeyRadio.checked = true;
        } else if (openKeyRadio.checked && openKeyRadio.disabled && !openPwRadio.disabled) {
          openPwRadio.checked = true;
        }
        syncOpenUnlockMode();
      }
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (seq === openFileSeq && gen === clearGeneration) {
        if (openInspectAbort === abortCtrl) openInspectAbort = null;
        openInspectProgress.finish();
        openInspecting = false;
        updateOpenActionState();
      }
    }
  }

  function wipeOpenDecryptedForPolicyEvent(title: string, message: string): void {
    openUnlockSeq++;
    openPassphraseAbort?.abort();
    openPassphraseAbort = null;
    openPassphraseProgress.reset();
    openUnlocking = false;
    clearOpenDecryptedState();
    openResultContainer.appendChild(createNotice("warn", title, message));
    updateOpenActionState();
  }

  function checkOpenEnvelopeNotExpired(opened: OpenedEnvelopeType): boolean {
    const policy = opened.policy;
    if (
      policy &&
      policy.expiresAtMs > 0 &&
      session.policyManager.isPolicyExpiredNow(policy.expiresAtMs)
    ) {
      wipeOpenDecryptedForPolicyEvent(
        "GhostPay Envelope Expired Locally",
        "This envelope's authenticated expiration timestamp has now passed. Decrypted GhostPay details and export controls were immediately wiped from memory.",
      );
      return false;
    }
    return true;
  }

  function renderOpenPolicySection(
    policy: OpenedPolicySummary,
    opened: OpenedEnvelopeType,
  ): HTMLElement {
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
      makeKvRow("Enforcement Class", enforcementClassLabel),
      makeKvRow("Expiration Time (UTC)", expiryDesc),
      makeKvRow("Local Extraction Limit", extractionDesc),
    ];

    const hasManageableId = isNonZeroPolicyIdHex(policy.policyIdHex);
    if (hasManageableId) {
      rows.push(makeKvRow("Opaque Policy ID", el("span", { class: "mono" }, policy.policyIdHex)));
    }

    const section = el(
      "section",
      { id: "gp-open-policy-summary", class: "card stack" },
      el(
        "div",
        { class: "card-title-row" },
        el("h3", undefined, "Expiration & Local Enforcement Policy"),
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
          id: "gp-open-revoke-locally-btn",
          type: "button",
          class: "btn btn-danger",
        },
        "Revoke Locally",
      );
      revokeBtn.addEventListener("click", () => {
        const myGen = clearGeneration;
        void showConfirmDialog({
          title: "Revoke Envelope Locally?",
          message:
            "Block future openings of this envelope in this browser profile and wipe the currently displayed GhostPay artifact?",
          details: [
            `Opaque Policy ID: ${policy.policyIdHex}`,
            policy.isDeviceBound
              ? "Deletes any retained local device key AND marks this envelope revoked in this browser profile (assuming no external profile backup exists)."
              : "Writes a non-secret local revocation tombstone to block opening in this browser profile only. This is NOT cryptographic erasure of password-portable file copies.",
            "Currently displayed decrypted GhostPay details will be wiped immediately from memory.",
          ],
          confirmLabel: "Revoke Locally",
          danger: true,
        }).then((confirmed) => {
          if (!confirmed || myGen !== clearGeneration || openOpenedEnvelope !== opened) return;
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
          if (openOpenedEnvelope === opened) {
            wipeOpenDecryptedForPolicyEvent(
              "GhostPay Envelope Revoked Locally",
              policy.isDeviceBound
                ? "This envelope was revoked locally and its local device key was deleted. Decrypted GhostPay details were immediately wiped from memory."
                : "A local revocation tombstone was saved for this browser profile (best-effort; not cryptographic erasure of external copies). Decrypted GhostPay details were immediately wiped from memory.",
            );
          }
        });
      });
      actionButtons.push(revokeBtn);

      if (policy.isDeviceBound && policy.remainingExtractions !== 0) {
        const deleteKeyBtn = el(
          "button",
          {
            id: "gp-open-delete-local-key-btn",
            type: "button",
            class: "btn btn-danger",
          },
          "Delete Local Key",
        );
        deleteKeyBtn.addEventListener("click", () => {
          const myGen = clearGeneration;
          void showConfirmDialog({
            title: "Delete Local Device Key?",
            message:
              "Permanently delete the retained local device key for this envelope and wipe the currently displayed GhostPay artifact?",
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
            if (!confirmed || myGen !== clearGeneration || openOpenedEnvelope !== opened) return;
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
            if (openOpenedEnvelope === opened) {
              wipeOpenDecryptedForPolicyEvent(
                "Local Device Key Deleted",
                "The local device key for this envelope has been deleted and decrypted GhostPay details were immediately wiped from memory.",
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
  }

  function renderOpenVerificationAndExport(
    opened: OpenedEnvelopeType,
    inspection: GhostPayInspection,
  ): void {
    clearChildren(openResultContainer);
    openInlinePwHandle = null;

    let kindMismatchWarning: string | undefined;
    if (
      opened.kind === "ghostpay-payment-request" &&
      inspection.artifactType !== "payment-request"
    ) {
      kindMismatchWarning =
        "Outer envelope declared kind 'ghostpay-payment-request' (0x04), but decrypted bytes parsed as a Signed Receipt. Inspect carefully before exporting.";
    } else if (
      opened.kind === "ghostpay-receipt" &&
      inspection.artifactType !== "signed-receipt"
    ) {
      kindMismatchWarning =
        "Outer envelope declared kind 'ghostpay-receipt' (0x05), but decrypted bytes parsed as a Payment Request. Inspect carefully before exporting.";
    } else if (
      opened.kind !== "ghostpay-payment-request" &&
      opened.kind !== "ghostpay-receipt"
    ) {
      kindMismatchWarning = `Outer envelope payload kind was '${opened.kind}' (generic file/note) rather than a dedicated GhostPay kind, though the decrypted bytes validated as a GhostPay artifact.`;
    }

    const pinVal = openPinnedSignerInput.value.trim();
    const pinnedSignerMismatch =
      pinVal.length > 0 &&
      validatePinnedSigner(pinVal).ok &&
      inspection.trustStatus === "valid-signature-unpinned";

    const summaryCard = renderGhostPaySummaryCard({
      mode: "open",
      inspection,
      onHelp,
      pinnedSignerMismatch,
      ...(kindMismatchWarning !== undefined ? { kindMismatchWarning } : {}),
      envelopeInfoRow: {
        aead: opened.aead,
        padded: opened.padded,
        kind: opened.kind,
        ...(opened.envelopeVersion !== undefined ? { envelopeVersion: opened.envelopeVersion } : {}),
        ...(openExtractInfo ? { extractedFromCarrier: openExtractInfo } : {}),
      },
      registerInlinePasswordField: (handle) => {
        openInlinePwHandle = handle;
      },
      onUnlockPassphrase: (passphrase) => {
        void handleOpenGhostPayPassphraseUnlock(passphrase);
      },
    });

    const policySection = opened.policy ? renderOpenPolicySection(opened.policy, opened) : null;

    const exportFilename = canonicalExportFilename(inspection.artifactType);
    const isInvalidSig = inspection.trustStatus === "invalid-signature";

    const exportBtn = el(
      "button",
      {
        type: "button",
        class: isInvalidSig ? "btn btn-danger" : "btn btn-primary",
      },
      "Export Unmodified File for GhostPay Review",
    );

    exportBtn.addEventListener("click", () => {
      if (!checkOpenEnvelopeNotExpired(opened)) return;
      const myGen = clearGeneration;
      void (async () => {
        const badgeLabel = GHOSTPAY_TRUST_BADGES[inspection.trustStatus].label;
        const confirmed = await showConfirmDialog({
          title: isInvalidSig
            ? "Warning: Export Artifact with Invalid Signature?"
            : "Confirm Unmodified GhostPay Export",
          message:
            `Export the bit-for-bit unmodified GhostPay file as ${exportFilename}? ` +
            "GhostEnvelope never authorizes or executes payments — import this file into GhostPay for final verification and payment authorization.",
          details: [
            `Exact filename: ${exportFilename}`,
            `Exact byte length: ${inspection.rawCanonicalBytes.byteLength.toLocaleString()} bytes (unmodified)`,
            `Local verification badge: ${badgeLabel}`,
            GHOSTPAY_TRUST_DISCLOSURE,
          ],
          confirmLabel: `Export ${exportFilename}`,
          cancelLabel: "Cancel",
          danger: isInvalidSig,
        });
        if (
          !confirmed ||
          myGen !== clearGeneration ||
          openInspection !== inspection ||
          openOpenedEnvelope !== opened
        ) {
          return;
        }
        if (!checkOpenEnvelopeNotExpired(opened)) return;
        triggerLocalDownload(
          inspection.rawCanonicalBytes,
          exportFilename,
          "application/json",
          session,
        );
      })();
    });

    const exportCard = el(
      "section",
      { class: "card stack" },
      el(
        "div",
        { class: "card-title-row" },
        el("h3", undefined, "3. Export Unmodified File for GhostPay"),
        helpButton("help-ghostpay-open", "Exporting unmodified GhostPay files", onHelp),
      ),
      el(
        "p",
        { class: "small muted" },
        `Exports the exact original ${inspection.rawCanonicalBytes.byteLength.toLocaleString()} bytes as `,
        el("span", { class: "mono" }, exportFilename),
        " without reformatting, trimming, or re-signing.",
      ),
      el("div", { class: "row" }, exportBtn),
    );

    if (policySection) {
      openResultContainer.append(summaryCard, policySection, exportCard);
    } else {
      openResultContainer.append(summaryCard, exportCard);
    }
    updateOpenActionState();
  }

  async function handleHandedOffGhostPayArtifact(handoff: GhostPayHandoffPayload): Promise<void> {
    setActiveSubView("open");

    const fileSeq = ++openFileSeq;
    const unlockSeq = ++openUnlockSeq;
    openKeyBackupSeq++;
    const gen = clearGeneration;

    openInspectAbort?.abort();
    openInspectAbort = null;
    openUnlockAbort?.abort();
    openUnlockAbort = null;
    openPassphraseAbort?.abort();
    openPassphraseAbort = null;
    openKeyBackupAbort?.abort();
    openKeyBackupAbort = null;
    openInspectProgress.reset();
    openUnlockProgress.reset();
    openPassphraseProgress.reset();
    openInspecting = false;
    openUnlocking = false;
    openKeyBackupUnlocking = false;

    clearChildren(openFileErrorBox);
    clearChildren(openFileMetaBox);
    clearOpenDecryptedState();
    openDropzone.reset();
    openKeyedSection.hidden = true;
    openKeyedCheckbox.checked = false;
    openPlacementKeyWrap.hidden = true;
    openPlacementKeyField.clear();
    openFileFormat = null;
    openPwRadio.disabled = false;
    openKeyRadio.disabled = false;

    if (openFileBytes) {
      session.releaseSecretBuffer(openFileBytes);
      openFileBytes = null;
    }

    if (
      handoff.policy &&
      handoff.policy.expiresAtMs > 0 &&
      session.policyManager.isPolicyExpiredNow(handoff.policy.expiresAtMs)
    ) {
      session.releaseSecretBuffer(handoff.payloadBytes);
      openResultContainer.appendChild(
        createNotice(
          "warn",
          "GhostPay Envelope Expired Locally",
          "This envelope's authenticated expiration timestamp has now passed. The handed-off GhostPay artifact was immediately wiped from memory.",
        ),
      );
      updateOpenActionState();
      return;
    }

    const opened: OpenedEnvelopeType = {
      authenticated: true,
      kind: handoff.kind,
      filename: handoff.filename,
      mimeType: "application/json",
      payload: handoff.payloadBytes,
      aead: handoff.aead,
      padded: handoff.padded,
      ...(handoff.envelopeVersion !== undefined ? { envelopeVersion: handoff.envelopeVersion } : {}),
      ...(handoff.policy ? { policy: handoff.policy } : {}),
    };
    trackOpenedEnvelope(opened);

    openFileMetaBox.appendChild(
      createNotice(
        "info",
        "Loaded Already-Decrypted GhostPay Artifact From Open Tab",
        `Transferred "${sanitizeFilename(handoff.filename, "ghostpay-artifact.json")}" (${formatBytes(handoff.payloadBytes.byteLength)}) directly in tab memory — no second extraction required (single-use and max-extraction counters are preserved). Clear Session wipes this handoff immediately.`,
      ),
    );

    if (opened.payload.byteLength > MAX_RECEIPT_JSON_BYTES) {
      wipeOpenedEnvelope(opened);
      openUnlockErrorBox.appendChild(
        createErrorNotice(
          {
            code: "GHOSTPAY_VALIDATION_FAILED",
            reason: "PAYLOAD_NOT_GHOSTPAY",
            message:
              "Handed-off payload exceeds GhostPay's 64 KiB artifact ceiling.",
          },
          onHelp,
        ),
      );
      updateOpenActionState();
      return;
    }

    const pinRaw = openPinnedSignerInput.value.trim();
    const validPin = pinRaw.length > 0 && validatePinnedSigner(pinRaw).ok ? pinRaw : undefined;

    const abortCtrl = new AbortController();
    openUnlockAbort = abortCtrl;
    openUnlocking = true;
    updateOpenActionState();
    const progressSignal = openUnlockProgress.start(
      "Validating handed-off GhostPay artifact & secp256k1 signature...",
    );
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    const isCurrentJob = (): boolean =>
      fileSeq === openFileSeq && unlockSeq === openUnlockSeq && gen === clearGeneration;

    try {
      const gpRes = await workerClient.inspectGhostPay(opened.payload, {
        ...(validPin !== undefined ? { pinnedSigner: validPin } : {}),
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (isCurrentJob()) {
            openUnlockProgress.update(pct, formatStageLabel(stage, pct));
          }
        },
      });

      if (!isCurrentJob()) {
        wipeOpenedEnvelope(opened);
        if (gpRes.ok) wipeBytes(gpRes.value.rawCanonicalBytes);
        return;
      }

      if (!gpRes.ok) {
        wipeOpenedEnvelope(opened);
        if (gpRes.error.code === "CANCELLED") {
          openUnlockErrorBox.appendChild(
            createNotice("info", "Operation Cancelled", "GhostPay verification was cancelled."),
          );
        } else {
          openUnlockErrorBox.appendChild(createErrorNotice(gpRes.error, onHelp));
        }
        return;
      }

      openOpenedEnvelope = opened;
      openExtractInfo = handoff.extractedFromCarrier ?? null;
      openInspection = gpRes.value;
      session.trackSecretBuffer(openInspection.rawCanonicalBytes);
      renderOpenVerificationAndExport(openOpenedEnvelope, openInspection);
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (isCurrentJob()) {
        if (openUnlockAbort === abortCtrl) openUnlockAbort = null;
        openUnlockProgress.finish();
        openUnlocking = false;
        updateOpenActionState();
      }
    }
  }

  function consumePendingHandoff(): void {
    if (session.getState().activeView !== "ghostpay") return;
    const handoff = session.consumeGhostPayHandoff();
    if (!handoff) return;
    void handleHandedOffGhostPayArtifact(handoff);
  }

  async function handleOpenUnlock(): Promise<void> {
    if (!openFileBytes || !openFileFormat || isOpenBusy()) return;
    const fileSeq = openFileSeq;
    const unlockSeq = ++openUnlockSeq;
    const gen = clearGeneration;
    clearOpenDecryptedState();

    // Validate optional pinned signer key first.
    const pinRaw = openPinnedSignerInput.value.trim();
    if (pinRaw.length > 0) {
      const pinRes = validatePinnedSigner(pinRaw);
      if (!pinRes.ok) {
        openUnlockErrorBox.appendChild(createErrorNotice(pinRes.error, onHelp));
        return;
      }
    }

    // Build unlock credential.
    let cred: UnlockCredentialType;
    let tempPrivateKey: Uint8Array | null = null;
    if (openUnlockMode === "password") {
      const pw = openPasswordField.getValue();
      if (pw.length === 0) {
        openUnlockErrorBox.appendChild(
          createErrorNotice(
            { code: "INVALID_KEY", reason: "PASSWORD_EMPTY", message: "Password must not be empty." },
            onHelp,
          ),
        );
        return;
      }
      cred = { type: "password", password: pw };
    } else {
      const parsed = parsePrivateKey(openPrivKeyInput.value.trim());
      if (!parsed.ok) {
        openUnlockErrorBox.appendChild(createErrorNotice(parsed.error, onHelp));
        return;
      }
      tempPrivateKey = parsed.value.privateKey;
      cred = { type: "x25519", privateKey: tempPrivateKey };
    }

    const currentOpenFormat = openFileFormat;
    const isCarrier = isQualifiedCarrierFormat(currentOpenFormat);
    const carrierLabel = isQualifiedCarrierFormat(currentOpenFormat)
      ? CARRIER_LABELS[currentOpenFormat]
      : "";

    const abortCtrl = new AbortController();
    openUnlockAbort = abortCtrl;
    openUnlocking = true;
    updateOpenActionState();
    const progressSignal = openUnlockProgress.start(
      isCarrier
        ? `Extracting encrypted envelope from ${carrierLabel}...`
        : "Decrypting & authenticating envelope locally...",
    );
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    const isCurrentJob = (): boolean =>
      fileSeq === openFileSeq && unlockSeq === openUnlockSeq && gen === clearGeneration;

    let extractedEnvelopeBytes: Uint8Array | null = null;
    try {
      let envelopeBytes: Uint8Array = openFileBytes;
      let extractMeta: CarrierExtractSummary | null = null;

      if (isCarrier) {
        const extractOpts = openKeyedCheckbox.checked
          ? { placementKey: openPlacementKeyField.getValue() }
          : undefined;
        const extractRes = await workerClient.extractCarrier(openFileBytes, extractOpts, {
          signal: abortCtrl.signal,
          onProgress: (pct, stage) => {
            if (isCurrentJob()) {
              const scaled = Math.round(pct * 0.3);
              openUnlockProgress.update(scaled, formatStageLabel(stage, scaled));
            }
          },
        });

        if (!isCurrentJob()) {
          if (extractRes.ok) wipeBytes(extractRes.value.envelopeBytes);
          return;
        }
        if (!extractRes.ok) {
          if (extractRes.error.code === "CANCELLED") {
            openUnlockErrorBox.appendChild(
              createNotice("info", "Operation Cancelled", `${carrierLabel} extraction was cancelled locally.`),
            );
          } else {
            openUnlockErrorBox.appendChild(createErrorNotice(extractRes.error, onHelp));
          }
          return;
        }

        extractMeta = {
          format: extractRes.value.format,
          bitsPerUnit: extractRes.value.bitsPerUnit,
          placementMode: extractRes.value.placementMode,
        };
        extractedEnvelopeBytes = extractRes.value.envelopeBytes;
        envelopeBytes = extractedEnvelopeBytes;
        openUnlockProgress.update(35, "Decrypting & authenticating extracted GENV envelope...");
      }

      const openRes = await workerClient.openEnvelope(envelopeBytes, cred, {
        signal: abortCtrl.signal,
        policyHooks: session.policyManager.createEnvelopePolicyHooks(),
        onProgress: (pct, stage) => {
          if (isCurrentJob()) {
            const base = isCarrier ? 35 : 0;
            const span = isCarrier ? 50 : 80;
            const scaled = base + Math.round((pct / 100) * span);
            openUnlockProgress.update(scaled, formatStageLabel(stage, scaled));
          }
        },
      });

      if (extractedEnvelopeBytes) {
        wipeBytes(extractedEnvelopeBytes);
        extractedEnvelopeBytes = null;
      }

      if (!isCurrentJob()) {
        if (openRes.ok) wipeOpenedEnvelope(openRes.value);
        return;
      }

      if (!openRes.ok) {
        if (openRes.error.code === "CANCELLED") {
          openUnlockErrorBox.appendChild(
            createNotice("info", "Operation Cancelled", "Decryption was cancelled locally."),
          );
        } else {
          openUnlockErrorBox.appendChild(createErrorNotice(openRes.error, onHelp));
          if (
            openRes.error.code === "STORAGE_UNAVAILABLE" ||
            openRes.error.reason === "POLICY_RECORD_CORRUPTED"
          ) {
            const jumpBtn = el(
              "button",
              { type: "button", class: "btn btn-primary" },
              "Open Local Policy Manager",
            );
            jumpBtn.addEventListener("click", () => {
              session.navigateToPolicyManager();
            });
            openUnlockErrorBox.appendChild(el("div", { class: "row" }, jumpBtn));
          }
        }
        return;
      }

      const opened = openRes.value;
      trackOpenedEnvelope(opened);

      if (opened.payload.byteLength > MAX_RECEIPT_JSON_BYTES) {
        wipeOpenedEnvelope(opened);
        openUnlockErrorBox.appendChild(
          createErrorNotice(
            {
              code: "GHOSTPAY_VALIDATION_FAILED",
              reason: "PAYLOAD_NOT_GHOSTPAY",
              message:
                "Envelope decrypted cleanly, but its payload exceeds GhostPay's 64 KiB artifact ceiling. Open non-GhostPay files in the general Open Envelope view.",
            },
            onHelp,
          ),
        );
        return;
      }

      openUnlockProgress.update(90, "Validating GhostPay schema & secp256k1 signature...");
      const gpRes = await workerClient.inspectGhostPay(opened.payload, {
        ...(pinRaw.length > 0 ? { pinnedSigner: pinRaw } : {}),
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (isCurrentJob()) {
            const scaled = 90 + Math.round(pct * 0.1);
            openUnlockProgress.update(scaled, formatStageLabel(stage, scaled));
          }
        },
      });

      if (!isCurrentJob()) {
        wipeOpenedEnvelope(opened);
        if (gpRes.ok) wipeBytes(gpRes.value.rawCanonicalBytes);
        return;
      }

      if (!gpRes.ok) {
        wipeOpenedEnvelope(opened);
        if (gpRes.error.code === "CANCELLED") {
          openUnlockErrorBox.appendChild(
            createNotice("info", "Operation Cancelled", "GhostPay verification was cancelled."),
          );
        } else {
          openUnlockErrorBox.appendChild(createErrorNotice(gpRes.error, onHelp));
          if (opened.kind !== "ghostpay-payment-request" && opened.kind !== "ghostpay-receipt") {
            openUnlockErrorBox.appendChild(
              createNotice(
                "info",
                "Non-GhostPay Envelope Detected",
                `This envelope authenticated successfully with payload kind '${opened.kind}', which is not a GhostPay artifact. Use the main Open view to inspect and download regular files or notes.`,
              ),
            );
          }
        }
        return;
      }

      openOpenedEnvelope = opened;
      openExtractInfo = extractMeta;
      openInspection = gpRes.value;
      session.trackSecretBuffer(openInspection.rawCanonicalBytes);

      renderOpenVerificationAndExport(openOpenedEnvelope, openInspection);
    } finally {
      if (tempPrivateKey) wipeBytes(tempPrivateKey);
      if (extractedEnvelopeBytes) wipeBytes(extractedEnvelopeBytes);
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (isCurrentJob()) {
        if (openUnlockAbort === abortCtrl) openUnlockAbort = null;
        openUnlockProgress.finish();
        openUnlocking = false;
        updateOpenActionState();
      }
    }
  }

  async function handleOpenGhostPayPassphraseUnlock(passphrase: string): Promise<void> {
    if (!openOpenedEnvelope || isOpenBusy()) return;
    if (!checkOpenEnvelopeNotExpired(openOpenedEnvelope)) return;
    const fileSeq = openFileSeq;
    const unlockSeq = ++openUnlockSeq;
    const gen = clearGeneration;
    clearChildren(openUnlockErrorBox);

    if (passphrase.length === 0) {
      openUnlockErrorBox.appendChild(
        createNotice(
          "warn",
          "GhostPay Passphrase Required",
          "Enter the GhostPay A256GCM-PW passphrase to decrypt and inspect the inner invoice locally.",
        ),
      );
      return;
    }

    const pinRaw = openPinnedSignerInput.value.trim();
    if (pinRaw.length > 0) {
      const pinRes = validatePinnedSigner(pinRaw);
      if (!pinRes.ok) {
        openUnlockErrorBox.appendChild(createErrorNotice(pinRes.error, onHelp));
        return;
      }
    }

    const abortCtrl = new AbortController();
    openPassphraseAbort = abortCtrl;
    openUnlocking = true;
    updateOpenActionState();
    const progressSignal = openPassphraseProgress.start(
      "Unlocking A256GCM-PW GhostPay invoice (scrypt)...",
    );
    const onProgressAbort = (): void => abortCtrl.abort();
    progressSignal.addEventListener("abort", onProgressAbort, { once: true });

    const isCurrentJob = (): boolean =>
      fileSeq === openFileSeq && unlockSeq === openUnlockSeq && gen === clearGeneration;

    try {
      const res = await workerClient.inspectGhostPay(openOpenedEnvelope.payload, {
        ...(pinRaw.length > 0 ? { pinnedSigner: pinRaw } : {}),
        passphrase,
        signal: abortCtrl.signal,
        onProgress: (pct, stage) => {
          if (isCurrentJob()) {
            openPassphraseProgress.update(pct, formatStageLabel(stage, pct));
          }
        },
      });

      if (!isCurrentJob() || openOpenedEnvelope === null) {
        if (res.ok) wipeBytes(res.value.rawCanonicalBytes);
        return;
      }

      if (!res.ok) {
        if (res.error.code === "CANCELLED") {
          openUnlockErrorBox.appendChild(
            createNotice("info", "Cancelled", "GhostPay passphrase unlock was cancelled locally."),
          );
        } else {
          openUnlockErrorBox.appendChild(createErrorNotice(res.error, onHelp));
        }
        return;
      }

      if (!checkOpenEnvelopeNotExpired(openOpenedEnvelope)) {
        wipeBytes(res.value.rawCanonicalBytes);
        return;
      }

      if (openInspection) {
        session.releaseSecretBuffer(openInspection.rawCanonicalBytes);
      }
      openInspection = res.value;
      session.trackSecretBuffer(openInspection.rawCanonicalBytes);
      renderOpenVerificationAndExport(openOpenedEnvelope, openInspection);
    } finally {
      progressSignal.removeEventListener("abort", onProgressAbort);
      if (isCurrentJob()) {
        if (openPassphraseAbort === abortCtrl) openPassphraseAbort = null;
        openPassphraseProgress.finish();
        openUnlocking = false;
        updateOpenActionState();
      }
    }
  }

  applyPinBtn.addEventListener("click", () => {
    if (!openInspection || !openOpenedEnvelope || isOpenBusy()) return;
    if (!checkOpenEnvelopeNotExpired(openOpenedEnvelope)) return;
    clearChildren(openUnlockErrorBox);

    const pinRaw = openPinnedSignerInput.value.trim();
    let normalizedPin: string | undefined;
    if (pinRaw.length > 0) {
      const pinRes = validatePinnedSigner(pinRaw);
      if (!pinRes.ok) {
        openUnlockErrorBox.appendChild(createErrorNotice(pinRes.error, onHelp));
        return;
      }
      normalizedPin = pinRes.value;
    }

    if (openInspection.trustStatus === "encrypted-passphrase-locked") {
      openUnlockErrorBox.appendChild(
        createNotice(
          "info",
          "Passphrase Required for Signer Verification",
          "Unlock the A256GCM-PW invoice below with its GhostPay passphrase to verify the signature against your pinned signer key.",
        ),
      );
      return;
    }

    // Reclassify trust status without altering rawCanonicalBytes or re-running KDF.
    const sigWasValid = openInspection.trustStatus !== "invalid-signature";
    const nextTrust = classifyUnlockedTrust(
      sigWasValid,
      openInspection.signerPublicKey,
      normalizedPin,
    );
    openInspection = {
      ...openInspection,
      trustStatus: nextTrust,
    };
    renderOpenVerificationAndExport(openOpenedEnvelope, openInspection);
  });

  openUnlockBtn.addEventListener("click", () => {
    void handleOpenUnlock();
  });

  session.trackViewUnsubscribe(
    session.policyManager.subscribe((event) => {
      if (handlingOwnPolicyAction) return;
      const opened = openOpenedEnvelope;
      if (!opened || !opened.policy) return;

      if (
        event.kind === "hwm" &&
        opened.policy.expiresAtMs > 0 &&
        session.policyManager.isPolicyExpiredNow(opened.policy.expiresAtMs)
      ) {
        wipeOpenDecryptedForPolicyEvent(
          "GhostPay Envelope Expired Locally",
          "This envelope's authenticated expiration timestamp has now passed according to the local high-water clock. Decrypted GhostPay details were immediately wiped from memory.",
        );
        return;
      }

      const activeId = opened.policy.policyIdHex;
      if (!isNonZeroPolicyIdHex(activeId)) return;

      const affectsCleared = event.kind === "cleared" && opened.policy.isDeviceBound;
      const affectsActive =
        event.policyIdHex === activeId &&
        (event.revoked === true ||
          event.deviceKeyDeleted === true ||
          event.kind === "removed" ||
          event.kind === "corrupted");

      if (affectsCleared || affectsActive) {
        wipeOpenDecryptedForPolicyEvent(
          "GhostPay Envelope Revoked or Local Key Deleted",
          "This envelope's local policy was revoked or its local device key was deleted. Decrypted GhostPay details were immediately wiped from memory.",
        );
      }
    }),
  );

  openPanel.append(openLoadCard, openUnlockCard, openResultContainer);

  // =========================================================================
  // SESSION LIFECYCLE: ADVANCED MODE SYNC & CLEAR SESSION HYGIENE
  // =========================================================================

  const syncModeVisibility = (): void => {
    const adv = session.getState().advancedMode;
    advancedOptionsBox.hidden = !adv;
    if (!adv) {
      let capacityAffected = false;
      if (aeadSelect.value !== "xchacha20-poly1305") {
        aeadSelect.value = "xchacha20-poly1305";
      }
      if (paddingCheckbox.checked) {
        paddingCheckbox.checked = false;
        capacityAffected = true;
      }
      if (capacityAffected) {
        renderCarrierCapacityStatus();
        updateCreateSealAvailability();
      }
    }
  };

  session.trackViewUnsubscribe(
    session.subscribe(() => {
      syncModeVisibility();
      consumePendingHandoff();
    }),
  );

  session.trackViewUnsubscribe(
    session.onClear(() => {
      clearGeneration++;
      createInputSeq++;
      createCarrierSeq++;
      openFileSeq++;
      openUnlockSeq++;
      openKeyBackupSeq++;
      handlingOwnPolicyAction = false;

      // 1. Abort all active worker operations immediately.
      createValidateAbort?.abort();
      createValidateAbort = null;
      createCarrierAbort?.abort();
      createCarrierAbort = null;
      openInspectAbort?.abort();
      openInspectAbort = null;
      openUnlockAbort?.abort();
      openUnlockAbort = null;
      openPassphraseAbort?.abort();
      openPassphraseAbort = null;
      openKeyBackupAbort?.abort();
      openKeyBackupAbort = null;

      createValidateProgress.reset();
      createCarrierProgress.reset();
      createSealProgress.reset();
      openInspectProgress.reset();
      openUnlockProgress.reset();
      openPassphraseProgress.reset();

      createValidating = false;
      createInspectingCarrier = false;
      createSealing = false;
      openInspecting = false;
      openUnlocking = false;
      openKeyBackupUnlocking = false;

      // 2. Wipe and release all owned byte buffers & revoke tracked object URLs.
      if (createSourceBytes) {
        session.releaseSecretBuffer(createSourceBytes);
        createSourceBytes = null;
      }
      if (createInspection) {
        session.releaseSecretBuffer(createInspection.rawCanonicalBytes);
        createInspection = null;
      }
      if (createCarrierPngBytes) {
        session.releaseSecretBuffer(createCarrierPngBytes);
        createCarrierPngBytes = null;
      }
      createCarrierInspection = null;
      createParsedPubKey = null;
      clearCreateOutputs();

      if (openFileBytes) {
        session.releaseSecretBuffer(openFileBytes);
        openFileBytes = null;
      }
      openFileFormat = null;
      wipeOpenKeyBackupState();
      clearOpenDecryptedState();

      // 3. Reset all form inputs, dropzones, and secret fields.
      createArtifactDropzone.reset();
      fragmentTextarea.value = "";
      createPinnedSignerInput.value = "";
      clearChildren(createPinnedSignerStatus);
      createGpPassphraseField.clear();
      createInlinePwHandle?.clear();
      createInlinePwHandle = null;

      createPngDropzone.reset();
      carrierGenvRadio.checked = true;
      lsb1Radio.checked = true;
      placementStdRadio.checked = true;
      createPlacementKeyField.clear();
      protPwRadio.checked = true;
      createEnvelopePasswordField.clear();
      presetSelect.value = "standard";
      recipientPubKeyInput.value = "";
      clearChildren(recipientFingerprintBox);
      aeadSelect.value = "xchacha20-poly1305";
      paddingCheckbox.checked = false;

      openDropzone.reset();
      openKeyedSection.hidden = true;
      openKeyedCheckbox.checked = false;
      openPlacementKeyWrap.hidden = true;
      openPlacementKeyField.clear();
      openPwRadio.disabled = false;
      openKeyRadio.disabled = false;
      openPwRadio.checked = true;
      openPasswordField.clear();
      openPrivKeyInput.value = "";
      setPrivKeyRevealed(false);
      clearChildren(openPrivKeyStatus);
      openGekeyFileInput.value = "";
      openGekeyPasswordField.clear();
      openGekeySelectedText.textContent = "No .gekey backup loaded.";
      openGekeyUnlockArea.hidden = true;
      openGekeyUnlockBtn.disabled = true;
      clearChildren(openGekeyStatusArea);
      openPinnedSignerInput.value = "";
      clearChildren(openPinnedSignerStatus);

      // 4. Clear rendered notices, summaries, and results.
      clearChildren(createImportErrorBox);
      clearChildren(createSummaryContainer);
      clearChildren(createCarrierErrorBox);
      clearChildren(createCapacityContainer);
      clearChildren(openFileErrorBox);
      clearChildren(openFileMetaBox);

      syncCarrierMode();
      syncLsbDepth();
      syncPlacementMode();
      syncProtectionMode();
      syncOpenUnlockMode();
      syncModeVisibility();
      updateCreateSealAvailability();
      updateOpenActionState();
    }),
  );

  // Initialize default UI hints, Beginner/Advanced visibility & any pending Open -> GhostPay handoff.
  syncModeVisibility();
  updateCreateSealAvailability();
  updateOpenActionState();
  consumePendingHandoff();

  return el("div", { class: "stack" }, viewHeader, isolationBanner, tablist, createPanel, openPanel);
}
