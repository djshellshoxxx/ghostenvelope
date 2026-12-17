/**
 * GhostEnvelope application entrypoint.
 * Enforces fail-closed top-frame clickjacking guard, hides the static file://
 * fallback banner on ES module boot, and mounts all 6 accessible views.
 */

import { clearChildren, el } from "./ui/dom.js";
import { AppSession, type ViewId } from "./ui/state.js";
import { renderAboutView } from "./ui/views/about-view.js";
import { renderCreateView } from "./ui/views/create-view.js";
import { renderGhostPayView } from "./ui/views/ghostpay-view.js";
import { renderHelpView } from "./ui/views/help-view.js";
import { renderOpenView } from "./ui/views/open-view.js";
import { renderVerifyView } from "./ui/views/verify-view.js";

const NAV_ITEMS: ReadonlyArray<{ id: ViewId; label: string }> = [
  { id: "create", label: "Create" },
  { id: "open", label: "Open" },
  { id: "verify", label: "Verify" },
  { id: "ghostpay", label: "GhostPay" },
  { id: "help", label: "Help" },
  { id: "about", label: "About / Security" },
];

function isFramed(): boolean {
  try {
    return window.top !== window.self;
  } catch {
    return true;
  }
}

function buildView(view: ViewId, session: AppSession): HTMLElement {
  switch (view) {
    case "create":
      return renderCreateView(session);
    case "open":
      return renderOpenView(session);
    case "verify":
      return renderVerifyView(session);
    case "ghostpay":
      return renderGhostPayView(session);
    case "help":
      return renderHelpView(session);
    case "about":
      return renderAboutView(session);
  }
}

export function mountApp(): void {
  const bootFallback = document.getElementById("boot-fallback");
  const root = document.getElementById("app");
  if (!root) return;
  if (bootFallback) bootFallback.hidden = true;
  root.hidden = false;

  if (isFramed()) {
    clearChildren(root);
    root.appendChild(
      el(
        "main",
        { id: "main-content", class: "main-content" },
        el(
          "div",
          { class: "notice notice-error", role: "alert" },
          el("h2", undefined, "Embedded Frame Blocked"),
          el(
            "p",
            undefined,
            "GhostEnvelope refuses to run inside an iframe to protect against clickjacking. Open GhostEnvelope directly in a top-level browser tab or use the verified offline release.",
          ),
        ),
      ),
    );
    return;
  }

  const session = new AppSession();
  const statusRegion = el("div", { class: "sr-only", role: "status", "aria-live": "polite" });
  const navButtons = new Map<ViewId, HTMLButtonElement>();
  const mainEl = el("main", { id: "main-content", class: "main-content", tabindex: "-1" });

  const themeBtn = el("button", { type: "button", class: "btn", "aria-pressed": "false" }, "Light theme");
  themeBtn.addEventListener("click", () => {
    session.toggleTheme();
    const t = session.getState().theme;
    themeBtn.setAttribute("aria-pressed", t === "light" ? "true" : "false");
    themeBtn.textContent = t === "dark" ? "Light theme" : "Dark theme";
    statusRegion.textContent = `Switched to ${t} theme.`;
  });

  const modeBtn = el("button", { type: "button", class: "btn", "aria-pressed": "false" }, "Mode: Beginner");
  modeBtn.addEventListener("click", () => {
    session.toggleAdvancedMode();
    const adv = session.getState().advancedMode;
    modeBtn.setAttribute("aria-pressed", adv ? "true" : "false");
    modeBtn.textContent = adv ? "Mode: Advanced" : "Mode: Beginner";
    statusRegion.textContent = adv ? "Advanced controls enabled." : "Beginner controls enabled.";
  });

  const clearBtn = el("button", { type: "button", class: "btn btn-danger" }, "Clear Session");
  clearBtn.addEventListener("click", () => {
    session.clearSession();
    statusRegion.textContent = "Session cleared. In-memory inputs, keys, previews, and volatile session-only keys wiped.";
  });

  const standaloneLink = el("a", { href: "./extract.html", class: "btn" }, "Standalone Extractor");

  const header = el(
    "header",
    { class: "site-header" },
    el(
      "div",
      { class: "header-inner" },
      el(
        "div",
        { class: "brand-group" },
        el("img", { src: "./favicon.svg", alt: "", class: "brand-mark", width: "36", height: "36" }),
        el(
          "div",
          undefined,
          el("h1", { class: "brand-title" }, "GhostEnvelope"),
          el(
            "p",
            { class: "brand-sub" },
            "Circuit Drift Labs — Ephemeral Deniable Envelopes & PNG/BMP/JPEG Steganography",
          ),
        ),
      ),
      el(
        "div",
        { class: "header-controls" },
        el(
          "span",
          { class: "status-pill", title: "All operations run locally in your browser with zero uploads" },
          "Local Only • Offline Ready",
        ),
        standaloneLink,
        modeBtn,
        themeBtn,
        clearBtn,
      ),
    ),
  );

  const navList = el("ul", { class: "nav-list" });
  for (const item of NAV_ITEMS) {
    const btn = el("button", { type: "button", class: "nav-btn", "data-view": item.id }, item.label);
    btn.addEventListener("click", () => session.setView(item.id));
    navButtons.set(item.id, btn);
    navList.appendChild(el("li", undefined, btn));
  }

  const nav = el("nav", { class: "primary-nav", "aria-label": "Primary navigation" }, navList);

  const footer = el(
    "footer",
    { class: "site-footer" },
    el(
      "div",
      { class: "footer-inner" },
      el(
        "span",
        { class: "cdl-badge" },
        el("img", { src: "./cdl-mark.svg", alt: "", width: "24", height: "24" }),
        "Circuit Drift Labs • GhostEnvelope v2",
      ),
      el(
        "span",
        undefined,
        "Zero backend • Zero telemetry • Offline expiration is best-effort; steganography does not guarantee undetectability or anonymity.",
      ),
    ),
  );

  // Cache mounted views per session generation so switching tabs preserves form state,
  // while Clear Session tears down and rebuilds every view cleanly.
  const viewContainers = new Map<ViewId, HTMLElement>();
  let mountedGeneration = session.getState().sessionGeneration;
  let lastAnnouncedView: ViewId = session.getState().activeView;

  const render = (): void => {
    const state = session.getState();

    if (state.sessionGeneration !== mountedGeneration) {
      mountedGeneration = state.sessionGeneration;
      viewContainers.clear();
      clearChildren(mainEl);
    }

    for (const [id, btn] of navButtons.entries()) {
      if (id === state.activeView) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    }

    if (state.activeView !== lastAnnouncedView) {
      lastAnnouncedView = state.activeView;
      const item = NAV_ITEMS.find((entry) => entry.id === state.activeView);
      if (item) {
        statusRegion.textContent = `Switched to ${item.label} view.`;
      }
    }

    // If jumping to a specific Help anchor while Help is already mounted, rebuild Help
    // so any prior search filter resets and the exact anchor scrolls & focuses cleanly.
    if (state.activeView === "help" && state.pendingHelpAnchor !== null && viewContainers.has("help")) {
      const prev = viewContainers.get("help");
      if (prev && prev.parentElement === mainEl) mainEl.removeChild(prev);
      viewContainers.delete("help");
    }

    let activePanel = viewContainers.get(state.activeView);
    if (!activePanel) {
      activePanel = el("div", { "data-panel": state.activeView }, buildView(state.activeView, session));
      viewContainers.set(state.activeView, activePanel);
      mainEl.appendChild(activePanel);
    }

    for (const [id, panel] of viewContainers.entries()) {
      panel.hidden = id !== state.activeView;
    }
  };

  session.subscribe(render);
  clearChildren(root);
  root.appendChild(header);
  root.appendChild(nav);
  root.appendChild(statusRegion);
  root.appendChild(mainEl);
  root.appendChild(footer);
  render();
}

mountApp();
