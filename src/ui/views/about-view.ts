/**
 * About / Security Model view.
 * Documents architecture, zero-backend guarantees, explicit threat boundaries,
 * honest audit status, Tor Browser compatibility, offline verification, and
 * pinned third-party runtime dependencies & licenses.
 */

import { HELP_LIMITATIONS_STATEMENT } from "../../help/index.js";
import { createBadge, createNotice } from "../components/notices.js";
import { el, helpButton } from "../dom.js";
import type { AppSession } from "../state.js";

const REPO_URL = "https://github.com/djshellshoxxx/ghostenvelope";

const RUNTIME_DEPS: ReadonlyArray<{
  readonly pkg: string;
  readonly license: string;
  readonly purpose: string;
}> = [
  {
    pkg: "pako@3.0.3",
    license: "MIT / Zlib",
    purpose: "Bounded streaming zlib inflate/deflate for pure-JavaScript PNG codec (no WebAssembly or Canvas pixel readback).",
  },
  {
    pkg: "@noble/hashes@2.5.0",
    license: "MIT",
    purpose: "Audited pure-JavaScript RFC 9106 Argon2id, SHA-256, HKDF-SHA256, and scrypt.",
  },
  {
    pkg: "@noble/ciphers@2.5.0",
    license: "MIT",
    purpose: "Audited pure-JavaScript XChaCha20-Poly1305, ChaCha20-Poly1305, AES-256-GCM, and raw ChaCha20 keystream.",
  },
  {
    pkg: "@noble/curves@2.5.0",
    license: "MIT",
    purpose: "Audited pure-JavaScript X25519 (RFC 9180 HPKE) and secp256k1 low-s verification (GhostPay).",
  },
];

export function renderAboutView(session: AppSession): HTMLElement {
  const onHelp = (anchor: string): void => session.navigateToHelp(anchor);

  const header = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "About & Security Model"),
      el("p", { class: "muted small" }, "Circuit Drift Labs — Honest threat boundaries, zero-backend architecture, and offline verification."),
    ),
    el(
      "div",
      { class: "row" },
      createBadge("ok", "Zero Backend"),
      createBadge("info", "Pure-JS • Tor Safer Ready"),
    ),
  );

  // 1. Architecture & Zero-Backend Guarantees
  const archCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "1. Architecture & Zero-Backend Guarantees"),
      helpButton("help-what-is", "What GhostEnvelope does", onHelp),
    ),
    el(
      "p",
      undefined,
      "GhostEnvelope compiles to static HTML, CSS, and ES module JavaScript. Every cryptographic primitive, PNG decoder/encoder, GES1 steganography pass, and GhostPay verification runs 100% locally inside your browser using isolated Web Workers.",
    ),
    el(
      "ul",
      undefined,
      el("li", undefined, "Zero backend servers, accounts, relays, telemetry, analytics, remote fonts, or third-party runtime scripts."),
      el("li", undefined, "Strict production Content-Security-Policy (connect-src 'none', script-src 'self', style-src 'self', worker-src 'self') blocks outbound runtime traffic."),
      el("li", undefined, "Zero persistent browser storage: no browser local or session storage, no IndexedDB databases, no cookies, and no Service Worker caches. All secrets remain in volatile tab memory and clear on Clear Session or tab close."),
      el("li", undefined, "Zero wallet access, zero blockchain RPC calls, and zero transaction signing — GhostPay interoperability is strictly data-only and verify-only."),
    ),
  );

  // 2. Threat Boundaries & Honest Audit Status
  const threatCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "2. Threat Boundaries & Audit Status"),
      helpButton("help-limitations", "Explicit security and anonymity limitations", onHelp),
    ),
    createNotice("warn", "Explicit Limitations", HELP_LIMITATIONS_STATEMENT),
    createNotice(
      "info",
      "Audit Status Honesty",
      "GhostEnvelope has undergone internal automated and agent-assisted security reviews, RFC 9106 / RFC 9180 known-answer tests (KATs), differential codec verification, and seeded fuzz testing. It has NOT yet undergone an independent external professional security audit.",
    ),
    el(
      "table",
      { class: "kv-table" },
      el(
        "thead",
        undefined,
        el(
          "tr",
          undefined,
          el("th", undefined, "Threat Boundary"),
          el("th", undefined, "What GhostEnvelope Protects"),
          el("th", undefined, "What GhostEnvelope Cannot Protect"),
        ),
      ),
      el(
        "tbody",
        undefined,
        el(
          "tr",
          undefined,
          el("th", undefined, "Network Observer / Transport"),
          el(
            "td",
            undefined,
            "Confidentiality and authenticated integrity of files, notes, and GhostPay artifacts (XChaCha20-Poly1305 / AES-256-GCM, Argon2id, RFC 9180 HPKE X25519, CMT-4 key commitment), plus zero outbound runtime network calls.",
          ),
          el(
            "td",
            undefined,
            "Does not provide network anonymity, IP hiding, or traffic-analysis protection, and LSB steganography is not guaranteed undetectable against statistical or forensic steganalysis.",
          ),
        ),
        el(
          "tr",
          undefined,
          el("th", undefined, "Compromised Browser, Extension, OS, or Host"),
          el(
            "td",
            undefined,
            "Hardened secret inputs (autocomplete and spellcheck disabled), zero persistent browser storage, best-effort typed-array zeroing, and a SHA-256 verifiable offline bundle.",
          ),
          el(
            "td",
            undefined,
            "Cannot defend against malicious browser extensions, OS malware/keyloggers, screen capture, RAM dumps, or a compromised live static web host serving altered JavaScript.",
          ),
        ),
      ),
    ),
  );

  // 3. Tor Browser Compatibility
  const torCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "3. Tor Browser Compatibility"),
      helpButton("help-tor", "Using GhostEnvelope with Tor Browser", onHelp),
    ),
    el(
      "ul",
      undefined,
      el("li", undefined, "Tor Browser Standard & Safer: Fully supported without WebAssembly and without HTML Canvas pixel readback (zero Tor canvas-readback prompts or poisoned pixel extraction)."),
      el("li", undefined, "No-JIT Timing Resilience: Dedicated Web Workers use KDF-scaled timeouts (60–180 s) and offer the Mobile / Tor Safer Argon2id preset (19 MiB, 2 iterations) with instant Cancel."),
      el("li", undefined, "Tor Browser Safest: Completely disables JavaScript, so client-side cryptography cannot execute in the browser. A static fallback notice explains offline options."),
    ),
    createNotice(
      "warn",
      "Security Hygiene Notice",
      "Never lower your global Tor Browser security level recklessly. Keep Safest enabled for general browsing and use a verified offline archive or a dedicated Safer profile only when needed.",
    ),
  );

  // 4. Offline Release & GitHub Pages Verification
  const verifyCommands = [
    "# 1. Verify archive integrity against published checksums",
    "sha256sum -c SHA256SUMS.txt",
    "",
    "# 2. Extract and serve strictly on loopback (never 0.0.0.0)",
    "tar -xzf ghostenvelope-offline.tar.gz",
    "python3 -m http.server 8080 --bind 127.0.0.1 --directory ghostenvelope-offline",
  ].join("\n");

  const offlineCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "4. Offline Release & GitHub Pages Verification"),
      helpButton("help-offline", "Offline operation and release verification", onHelp),
    ),
    el(
      "p",
      undefined,
      "GitHub Pages static hosting cannot set custom HTTP response headers (such as frame-ancestors, X-Frame-Options, COOP, or CORP). GhostEnvelope enforces a fail-closed JavaScript top-frame clickjacking guard (refusing to mount inside any iframe) and publishes deterministic offline archives for users who want local checksum verification.",
    ),
    el(
      "div",
      { class: "row" },
      el("a", { class: "btn btn-primary", href: "./offline/ghostenvelope-offline.tar.gz", download: "ghostenvelope-offline.tar.gz" }, "Download Offline (.tar.gz)"),
      el("a", { class: "btn", href: "./offline/ghostenvelope-offline.zip", download: "ghostenvelope-offline.zip" }, "Download Offline (.zip)"),
      el("a", { class: "btn", href: "./offline/SHA256SUMS.txt", download: "SHA256SUMS.txt" }, "Download SHA256SUMS.txt"),
    ),
    el(
      "p",
      { class: "small muted" },
      "Browsers restrict ES modules and Web Workers over raw file:// URLs. After checking SHA256SUMS.txt, serve the extracted ghostenvelope-offline/ directory strictly on 127.0.0.1:",
    ),
    el("pre", { class: "code-block" }, verifyCommands),
    el(
      "p",
      undefined,
      "Source code and release provenance: ",
      el(
        "a",
        { href: REPO_URL, target: "_blank", rel: "noopener noreferrer" },
        REPO_URL,
      ),
    ),
  );

  // 5. Runtime Dependencies & Licenses + Quick Help Links
  const depRows = RUNTIME_DEPS.map((dep) =>
    el(
      "tr",
      undefined,
      el("th", { class: "mono" }, dep.pkg),
      el("td", undefined, dep.license),
      el("td", undefined, dep.purpose),
    ),
  );

  const depsCard = el(
    "section",
    { class: "card stack" },
    el(
      "div",
      { class: "card-title-row" },
      el("h3", undefined, "5. Pinned Runtime Dependencies & Licenses"),
      el(
        "div",
        { class: "row" },
        helpButton("help-tor", "Tor Browser guidance", onHelp),
        helpButton("help-offline", "Offline release verification", onHelp),
        helpButton("help-limitations", "Security & anonymity limitations", onHelp),
      ),
    ),
    el(
      "p",
      { class: "small muted" },
      "GhostEnvelope depends on only four pinned pure-JavaScript packages at runtime (full license notices ship in THIRD_PARTY_LICENSES.txt):",
    ),
    el(
      "table",
      { class: "kv-table" },
      el(
        "thead",
        undefined,
        el("tr", undefined, el("th", undefined, "Package"), el("th", undefined, "License"), el("th", undefined, "Role")),
      ),
      el("tbody", undefined, ...depRows),
    ),
    el(
      "div",
      { class: "row" },
      el("span", { class: "small muted" }, "Quick Help topics:"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-tor" }, "Tor Browser Guide"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-offline" }, "Offline Verification"),
      el("button", { type: "button", class: "btn", "data-help-anchor": "help-limitations" }, "Security Limitations"),
    ),
  );

  // Wire the quick topic buttons
  const quickButtons = depsCard.querySelectorAll<HTMLButtonElement>("button.btn[data-help-anchor]");
  for (const btn of quickButtons) {
    const anchor = btn.getAttribute("data-help-anchor");
    if (anchor) {
      btn.addEventListener("click", () => onHelp(anchor));
    }
  }

  return el("div", { class: "stack" }, header, archCard, threatCard, torCard, offlineCard, depsCard);
}
