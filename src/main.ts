/**
 * GhostEnvelope application entrypoint.
 * Enforces fail-closed top-frame clickjacking guard, hides the static file://
 * fallback banner on ES module boot, and mounts the accessible 6-view shell.
 */

import { clearChildren, el } from "./ui/dom.js";
import { AppSession, type ViewId } from "./ui/state.js";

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

  const themeBtn = el("button", { type: "button", class: "btn" }, "Light theme");
  themeBtn.addEventListener("click", () => {
    session.toggleTheme();
    const t = session.getState().theme;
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
    statusRegion.textContent = "Session cleared. In-memory inputs, keys, and previews wiped.";
  });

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
          el("p", { class: "brand-sub" }, "Circuit Drift Labs — 100% Local Encrypted Files & PNG Steganography"),
        ),
      ),
      el(
        "div",
        { class: "header-controls" },
        el("span", { class: "status-pill", title: "All operations run locally in your browser with zero uploads" }, "Local Only • Offline Ready"),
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
        "Circuit Drift Labs • GhostEnvelope v1",
      ),
      el(
        "span",
        undefined,
        "Zero backend • Zero telemetry • Steganography does not guarantee undetectability or anonymity.",
      ),
    ),
  );

  const render = (): void => {
    const state = session.getState();
    for (const [id, btn] of navButtons.entries()) {
      if (id === state.activeView) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    }
    clearChildren(mainEl);
    mainEl.appendChild(
      el(
        "section",
        { class: "card" },
        el("h2", undefined, NAV_ITEMS.find((n) => n.id === state.activeView)?.label ?? "GhostEnvelope"),
        el("p", { class: "muted" }, "Static local-first shell active (GE01). Interactive workflows mount in Phase 5/6."),
      ),
    );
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
