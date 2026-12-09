/**
 * Pure structured SVG descriptor models for offline Help educational diagrams.
 *
 * Security invariants:
 * - Zero DOM globals, zero HTML/SVG markup strings, zero external URLs.
 * - UI layers render these descriptors via document.createElementNS + textContent.
 */

export type HelpDiagramId =
  | "encryption-flow"
  | "stego-layers"
  | "ghostpay-boundary"
  | "tor-offline-trust";

export type SvgNodeDescriptor =
  | {
      readonly tag: "rect";
      readonly x: number;
      readonly y: number;
      readonly width: number;
      readonly height: number;
      readonly rx?: number;
      readonly fill: string;
      readonly stroke?: string;
      readonly strokeWidth?: number;
      readonly strokeDasharray?: string;
    }
  | {
      readonly tag: "line";
      readonly x1: number;
      readonly y1: number;
      readonly x2: number;
      readonly y2: number;
      readonly stroke: string;
      readonly strokeWidth?: number;
      readonly strokeDasharray?: string;
    }
  | {
      readonly tag: "polygon";
      readonly points: string;
      readonly fill: string;
      readonly stroke?: string;
    }
  | {
      readonly tag: "circle";
      readonly cx: number;
      readonly cy: number;
      readonly r: number;
      readonly fill: string;
      readonly stroke?: string;
      readonly strokeWidth?: number;
    }
  | {
      readonly tag: "text";
      readonly x: number;
      readonly y: number;
      readonly text: string;
      readonly fill: string;
      readonly fontSize?: number;
      readonly fontWeight?: "normal" | "bold";
      readonly textAnchor?: "start" | "middle" | "end";
    };

export interface HelpDiagramDescriptor {
  readonly id: HelpDiagramId;
  readonly title: string;
  readonly ariaLabel: string;
  readonly caption: string;
  readonly viewBox: string;
  readonly width: number;
  readonly height: number;
  readonly elements: readonly SvgNodeDescriptor[];
}

const BG = "#0E1116";
const SURFACE = "#171B22";
const BORDER = "#2F3746";
const TEXT = "#E6E8EC";
const MUTED = "#9AA4B2";
const ACCENT = "#E8532A";
const TEAL = "#4FB6C4";
const GREEN = "#3FB950";
const AMBER = "#D29922";
const RED = "#F85149";

function arrowRight(x1: number, y: number, x2: number, color: string): readonly SvgNodeDescriptor[] {
  return [
    { tag: "line", x1, y1: y, x2: x2 - 8, y2: y, stroke: color, strokeWidth: 2 },
    { tag: "polygon", points: `${x2},${y} ${x2 - 9},${y - 5} ${x2 - 9},${y + 5}`, fill: color },
  ];
}

const ENCRYPTION_FLOW_DIAGRAM: HelpDiagramDescriptor = Object.freeze({
  id: "encryption-flow",
  title: "How GhostEnvelope Protects a File (.genv v1/v2)",
  ariaLabel:
    "Diagram showing plaintext file moving through inner metadata and size-bucket padding into AES-256-GCM or XChaCha20-Poly1305 AEAD chunk encryption with Argon2id or HPKE key slots to produce a portable authenticated .genv v1/v2 envelope.",
  caption:
    "Every payload is authenticated-encrypted locally before export or PNG, BMP, or JPEG carrier embedding. Any single-bit tamper fails authentication before any plaintext is released.",
  viewBox: "0 0 720 220",
  width: 720,
  height: 220,
  elements: Object.freeze<SvgNodeDescriptor[]>([
    { tag: "rect", x: 0, y: 0, width: 720, height: 220, rx: 10, fill: BG, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 24, y: 30, text: "LOCAL AUTHENTICATED ENCRYPTION PIPELINE (.GENV V1 / V2)", fill: TEAL, fontSize: 12, fontWeight: "bold" },

    // Step 1: Plaintext
    { tag: "rect", x: 24, y: 52, width: 140, height: 96, rx: 8, fill: SURFACE, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 94, y: 80, text: "1. Input Payload", fill: TEXT, fontSize: 13, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 94, y: 102, text: "File, Note, Archive,", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 94, y: 118, text: "or GhostPay artifact", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 94, y: 136, text: "stays in RAM only", fill: TEAL, fontSize: 10, textAnchor: "middle" },

    ...arrowRight(164, 100, 198, TEAL),

    // Step 2: Inner Header & Padding
    { tag: "rect", x: 198, y: 52, width: 150, height: 96, rx: 8, fill: SURFACE, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 273, y: 80, text: "2. Inner Frame", fill: TEXT, fontSize: 13, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 273, y: 102, text: "Encrypted filename,", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 273, y: 118, text: "MIME, policy, kind,", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 273, y: 136, text: "+ CSPRNG bucket pad", fill: AMBER, fontSize: 10, textAnchor: "middle" },

    ...arrowRight(348, 100, 382, TEAL),

    // Step 3: AEAD + Key Slots
    { tag: "rect", x: 382, y: 52, width: 160, height: 96, rx: 8, fill: SURFACE, stroke: ACCENT, strokeWidth: 1.5 },
    { tag: "text", x: 462, y: 78, text: "3. AEAD + Key Wrap", fill: TEXT, fontSize: 13, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 462, y: 98, text: "AES-256-GCM / XChaCha20", fill: ACCENT, fontSize: 11, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 462, y: 115, text: "v2 2-compartment", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 462, y: 134, text: "Argon2id / HPKE + CMT-4", fill: GREEN, fontSize: 10, textAnchor: "middle" },

    ...arrowRight(542, 100, 576, GREEN),

    // Step 4: Output .genv
    { tag: "rect", x: 576, y: 52, width: 120, height: 96, rx: 8, fill: SURFACE, stroke: GREEN, strokeWidth: 1.5 },
    { tag: "text", x: 636, y: 80, text: "4. .genv v1/v2", fill: TEXT, fontSize: 13, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 636, y: 102, text: "64 KiB chunks", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 636, y: 118, text: "authenticated", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 636, y: 136, text: "to final EOF", fill: GREEN, fontSize: 10, textAnchor: "middle" },

    // Bottom security invariant bar
    { tag: "rect", x: 24, y: 166, width: 672, height: 34, rx: 6, fill: SURFACE, stroke: BORDER, strokeWidth: 1 },
    {
      tag: "text",
      x: 360,
      y: 187,
      text: "Verify-before-release: keyCommit and every chunk tag through isFinal=1 must pass before any byte is shown.",
      fill: MUTED,
      fontSize: 11,
      textAnchor: "middle",
    },
  ]),
});

const STEGO_LAYERS_DIAGRAM: HelpDiagramDescriptor = Object.freeze({
  id: "stego-layers",
  title: "Encrypt-Before-Embed Image Carriers: PNG, BMP & JPEG (GES1 / GEJ1)",
  ariaLabel:
    "Diagram showing plaintext encrypted into .genv v1/v2 first, PNG, BMP, or JPEG carrier decoded in pure TypeScript with default strip-all metadata and opt-in safe profiles, ciphertext embedded via GES1 LSB or GEJ1 AC DCT, verified by round-trip decode, and warning that recompression or resizing destroys embedded bytes.",
  caption:
    "Steganography adds casual visual concealment on top of encryption across PNG, BMP, and JPEG carriers. It never replaces encryption and does not survive platform recompression or resizing.",
  viewBox: "0 0 720 240",
  width: 720,
  height: 240,
  elements: Object.freeze<SvgNodeDescriptor[]>([
    { tag: "rect", x: 0, y: 0, width: 720, height: 240, rx: 10, fill: BG, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 24, y: 30, text: "ENCRYPT-BEFORE-EMBED PNG / BMP / JPEG CARRIER FLOW", fill: TEAL, fontSize: 12, fontWeight: "bold" },

    { tag: "rect", x: 24, y: 48, width: 138, height: 92, rx: 8, fill: SURFACE, stroke: ACCENT, strokeWidth: 1.5 },
    { tag: "text", x: 93, y: 74, text: "1. .genv First", fill: TEXT, fontSize: 12, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 93, y: 95, text: "Mandatory AEAD", fill: ACCENT, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 93, y: 112, text: "Zero plaintext", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 93, y: 128, text: "embedding path", fill: MUTED, fontSize: 11, textAnchor: "middle" },

    ...arrowRight(162, 94, 192, TEAL),

    { tag: "rect", x: 192, y: 48, width: 152, height: 92, rx: 8, fill: SURFACE, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 268, y: 74, text: "2. Prep Carrier", fill: TEXT, fontSize: 12, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 268, y: 95, text: "Pure-TS PNG/BMP/JPEG", fill: MUTED, fontSize: 10, textAnchor: "middle" },
    { tag: "text", x: 268, y: 112, text: "Default strip-all meta", fill: MUTED, fontSize: 10, textAnchor: "middle" },
    { tag: "text", x: 268, y: 128, text: "(opt-in safe profiles)", fill: TEAL, fontSize: 10, textAnchor: "middle" },

    ...arrowRight(344, 94, 374, TEAL),

    { tag: "rect", x: 374, y: 48, width: 152, height: 92, rx: 8, fill: SURFACE, stroke: TEAL, strokeWidth: 1.5 },
    { tag: "text", x: 450, y: 74, text: "3. GES1 / GEJ1", fill: TEXT, fontSize: 12, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 450, y: 95, text: "PNG/BMP 1-2b RGB LSB", fill: TEAL, fontSize: 10, textAnchor: "middle" },
    { tag: "text", x: 450, y: 112, text: "JPEG 1b AC DCT |c|>=2", fill: MUTED, fontSize: 10, textAnchor: "middle" },
    { tag: "text", x: 450, y: 128, text: "Standard or keyed", fill: MUTED, fontSize: 11, textAnchor: "middle" },

    ...arrowRight(526, 94, 556, GREEN),

    { tag: "rect", x: 556, y: 48, width: 140, height: 92, rx: 8, fill: SURFACE, stroke: GREEN, strokeWidth: 1.5 },
    { tag: "text", x: 626, y: 74, text: "4. Round-Trip OK", fill: TEXT, fontSize: 12, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 626, y: 95, text: "Re-decode + extract", fill: GREEN, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 626, y: 112, text: "Exact byte match", fill: MUTED, fontSize: 11, textAnchor: "middle" },
    { tag: "text", x: 626, y: 128, text: "No GPS/serial leaks", fill: MUTED, fontSize: 10, textAnchor: "middle" },

    // Warning strip
    { tag: "rect", x: 24, y: 158, width: 672, height: 60, rx: 6, fill: SURFACE, stroke: AMBER, strokeWidth: 1.5 },
    { tag: "text", x: 40, y: 181, text: "METADATA & RECOMPRESSION:", fill: AMBER, fontSize: 11, fontWeight: "bold" },
    {
      tag: "text",
      x: 225,
      y: 181,
      text: "Default strip-all metadata (opt-in safe profiles). Send unmodified files.",
      fill: TEXT,
      fontSize: 11,
    },
    {
      tag: "text",
      x: 40,
      y: 202,
      text: "Resizing, screenshots, format conversion, or chat/social recompression silently destroys embedded bytes.",
      fill: MUTED,
      fontSize: 11,
    },
  ]),
});

const GHOSTPAY_BOUNDARY_DIAGRAM: HelpDiagramDescriptor = Object.freeze({
  id: "ghostpay-boundary",
  title: "Strict Data-Only Boundary Between GhostEnvelope and GhostPay",
  ariaLabel:
    "Diagram showing GhostEnvelope on the left performing local schema validation, secp256k1 signature checks, and byte-exact export, separated by a strict air-gapped boundary with no wallet or RPC access from GhostPay on the right.",
  caption:
    "GhostEnvelope verifies payment artifact integrity and preserves exact original bytes, but NEVER connects to wallets, RPCs, or transaction signing.",
  viewBox: "0 0 720 230",
  width: 720,
  height: 230,
  elements: Object.freeze<SvgNodeDescriptor[]>([
    { tag: "rect", x: 0, y: 0, width: 720, height: 230, rx: 10, fill: BG, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 24, y: 30, text: "GHOSTPAY DATA-ONLY INTEROPERABILITY BOUNDARY", fill: TEAL, fontSize: 12, fontWeight: "bold" },

    // Left box: GhostEnvelope
    { tag: "rect", x: 24, y: 48, width: 295, height: 158, rx: 8, fill: SURFACE, stroke: TEAL, strokeWidth: 1.5 },
    { tag: "text", x: 40, y: 74, text: "GhostEnvelope (Offline Sandbox)", fill: TEAL, fontSize: 13, fontWeight: "bold" },
    { tag: "text", x: 40, y: 98, text: "• Parse gpr.json, #gpi=v1., SignedReceipt", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 118, text: "• Enforce closed schema & S3-12 hygiene", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 138, text: "• Verify secp256k1 low-s self-signature", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 158, text: "• Compare optional out-of-band pinned key", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 178, text: "• Export byte-for-byte unmodified file", fill: GREEN, fontSize: 11, fontWeight: "bold" },
    { tag: "text", x: 40, y: 196, text: "• Encrypt / conceal in .genv or PNG", fill: MUTED, fontSize: 11 },

    // Center hard boundary
    { tag: "line", x1: 360, y1: 48, x2: 360, y2: 206, stroke: RED, strokeWidth: 2, strokeDasharray: "6 4" },
    { tag: "rect", x: 325, y: 94, width: 70, height: 58, rx: 6, fill: BG, stroke: RED, strokeWidth: 1.5 },
    { tag: "text", x: 360, y: 114, text: "NO WALLET", fill: RED, fontSize: 9, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 360, y: 128, text: "NO RPC", fill: RED, fontSize: 9, fontWeight: "bold", textAnchor: "middle" },
    { tag: "text", x: 360, y: 142, text: "NO SIGN", fill: RED, fontSize: 9, fontWeight: "bold", textAnchor: "middle" },

    // Right box: GhostPay
    { tag: "rect", x: 401, y: 48, width: 295, height: 158, rx: 8, fill: SURFACE, stroke: ACCENT, strokeWidth: 1.5 },
    { tag: "text", x: 417, y: 74, text: "GhostPay (Separate Application)", fill: ACCENT, fontSize: 13, fontWeight: "bold" },
    { tag: "text", x: 417, y: 98, text: "• User imports unmodified exported file", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 417, y: 118, text: "• User verifies seller identity out-of-band", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 417, y: 138, text: "• Wallet connection & chain RPC live here", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 417, y: 158, text: "• Transaction signing & broadcast live here", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 417, y: 184, text: "Decrypting an envelope NEVER proves", fill: AMBER, fontSize: 11, fontWeight: "bold" },
    { tag: "text", x: 417, y: 199, text: "seller identity or authorizes payment.", fill: AMBER, fontSize: 11, fontWeight: "bold" },
  ]),
});

const TOR_OFFLINE_TRUST_DIAGRAM: HelpDiagramDescriptor = Object.freeze({
  id: "tor-offline-trust",
  title: "Tor Browser, Offline Execution & Trust Boundaries",
  ariaLabel:
    "Diagram showing GhostEnvelope running inside local browser workers with zero network requests, zero storage writes by default with opt-in local policy, zero WebAssembly, and zero Canvas pixel readback, while explicitly noting out-of-scope threats such as compromised OS or extensions.",
  caption:
    "GhostEnvelope runs locally in Tor Browser Standard/Safer, I2P HTTP-only origins, and verified offline archives with zero storage writes by default, but cannot protect against a compromised device, browser extension, or operating system.",
  viewBox: "0 0 720 230",
  width: 720,
  height: 230,
  elements: Object.freeze<SvgNodeDescriptor[]>([
    { tag: "rect", x: 0, y: 0, width: 720, height: 230, rx: 10, fill: BG, stroke: BORDER, strokeWidth: 1.5 },
    { tag: "text", x: 24, y: 30, text: "LOCAL EXECUTION MODEL & TRUST BOUNDARIES", fill: TEAL, fontSize: 12, fontWeight: "bold" },

    // Protected inside local runtime
    { tag: "rect", x: 24, y: 48, width: 328, height: 158, rx: 8, fill: SURFACE, stroke: GREEN, strokeWidth: 1.5 },
    { tag: "text", x: 40, y: 74, text: "In-Scope Local Guarantees", fill: GREEN, fontSize: 13, fontWeight: "bold" },
    { tag: "text", x: 40, y: 98, text: "• Zero backend, zero uploads, zero telemetry", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 118, text: "• Zero storage writes by default (opt-in policy)", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 138, text: "• Zero WebAssembly (Tor Safer compatible)", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 158, text: "• Zero Canvas pixel readback (no Tor prompt)", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 178, text: "• Dedicated Workers with cancel & timeout", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 40, y: 196, text: "• SHA-256 verifiable offline release bundle", fill: TEAL, fontSize: 11 },

    // Explicit out-of-scope threats
    { tag: "rect", x: 368, y: 48, width: 328, height: 158, rx: 8, fill: SURFACE, stroke: RED, strokeWidth: 1.5 },
    { tag: "text", x: 384, y: 74, text: "Explicitly NOT Guaranteed", fill: RED, fontSize: 13, fontWeight: "bold" },
    { tag: "text", x: 384, y: 98, text: "• Network anonymity or traffic hiding", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 384, y: 118, text: "• Undetectability against steganalysis", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 384, y: 138, text: "• Safety on a compromised OS or device", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 384, y: 158, text: "• Protection from malicious browser add-ons", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 384, y: 178, text: "• Protection from a compromised web host", fill: TEXT, fontSize: 11 },
    { tag: "text", x: 384, y: 196, text: "• Recovery of forgotten passwords or keys", fill: AMBER, fontSize: 11 },
  ]),
});

export const HELP_DIAGRAMS: Readonly<Record<HelpDiagramId, HelpDiagramDescriptor>> = Object.freeze({
  "encryption-flow": ENCRYPTION_FLOW_DIAGRAM,
  "stego-layers": STEGO_LAYERS_DIAGRAM,
  "ghostpay-boundary": GHOSTPAY_BOUNDARY_DIAGRAM,
  "tor-offline-trust": TOR_OFFLINE_TRUST_DIAGRAM,
});

export const HELP_DIAGRAM_IDS: readonly HelpDiagramId[] = Object.freeze([
  "encryption-flow",
  "stego-layers",
  "ghostpay-boundary",
  "tor-offline-trust",
]);

export function getHelpDiagram(id: HelpDiagramId): HelpDiagramDescriptor {
  return HELP_DIAGRAMS[id];
}
