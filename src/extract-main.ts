/**
 * Standalone GhostEnvelope Extractor entrypoint (`extract.html`).
 *
 * Security & architectural invariants:
 * - Hides the static `file://` loopback fallback on ES module boot.
 * - Enforces fail-closed top-frame clickjacking guard (`window.top !== window.self`).
 * - Mounts ONLY the extraction/decryption view (`renderOpenView(session, { standalone: true })`)
 *   plus a compact local Policy & Key Revocation panel — never imports `create-view`,
 *   `help-view`, or `about-view`.
 * - Zero storage writes on boot; all persistent policy mutations occur strictly on explicit
 *   opt-in user action behind confirmation modals.
 */

import type { ManagedPolicySummary } from "./policy-store/index.js";
import {
  createBadge,
  createNotice,
  showConfirmDialog,
} from "./ui/components/index.js";
import { clearChildren, el } from "./ui/dom.js";
import { AppSession } from "./ui/state.js";
import { renderOpenView } from "./ui/views/open-view.js";

function isFramed(): boolean {
  try {
    return window.top !== window.self;
  } catch {
    return true;
  }
}

function formatUtcMillis(epochMs: number): string {
  const d = new Date(epochMs);
  if (Number.isNaN(d.getTime())) return String(epochMs);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function renderCompactPolicyPanel(session: AppSession): HTMLElement {
  const listWrap = el("div", { class: "stack" });
  const feedbackArea = el("div", {
    class: "stack",
    "aria-live": "polite",
  });

  const wipeAllBtn = el(
    "button",
    {
      id: "extract-wipe-all-policies-btn",
      type: "button",
      class: "btn btn-danger",
    },
    "Wipe All Local Policy & Keys",
  );

  const restorePolicyFocus = (policyPanel: HTMLElement, preferredPolicyId?: string): void => {
    if (preferredPolicyId) {
      const rowBtn = listWrap.querySelector<HTMLButtonElement>(
        `[data-policy-id="${preferredPolicyId}"] button:not([disabled])`,
      );
      if (rowBtn) {
        rowBtn.focus();
        return;
      }
    }
    const anyBtn = listWrap.querySelector<HTMLButtonElement>("button:not([disabled])");
    if (anyBtn) {
      anyBtn.focus();
      return;
    }
    if (!wipeAllBtn.disabled) {
      wipeAllBtn.focus();
      return;
    }
    policyPanel.focus();
  };

  let policyPanelRef: HTMLElement | null = null;

  const renderPolicyList = (): void => {
    clearChildren(listWrap);
    const policies: readonly ManagedPolicySummary[] = session.policyManager.listManagedPolicies();
    const health = session.policyManager.inspectStorageHealth();
    wipeAllBtn.disabled = policies.length === 0 && health.totalPrefixedKeys === 0;

    if (health.corruptedRecordCount > 0 || health.corruptedHwm) {
      const issues: string[] = [];
      if (health.corruptedRecordCount > 0) {
        issues.push(`${health.corruptedRecordCount} corrupted policy record(s)`);
      }
      if (health.corruptedHwm) {
        issues.push("a corrupted high-water clock record");
      }
      listWrap.appendChild(
        createNotice(
          "error",
          "Corrupted Local Policy Storage Detected — Recovery Action Required",
          `Detected ${issues.join(" and ")} in this browser profile (${health.totalPrefixedKeys} total prefixed key(s)). Affected envelopes fail closed until corrupted state is cleared. Click "Wipe All Local Policy & Keys" below to recover (warning: wiping permanently removes any retained local device keys).`,
        ),
      );
    }

    if (policies.length === 0) {
      listWrap.appendChild(
        el(
          "p",
          { class: "small muted" },
          "No active local extraction counters, revocation tombstones, or retained device keys in this browser profile.",
        ),
      );
      return;
    }

    for (const item of policies) {
      const isExpired =
        item.expiresAtMs > 0 && session.policyManager.isPolicyExpiredNow(item.expiresAtMs);
      const isExhausted = item.maxCount > 0 && item.usedCount >= item.maxCount;

      const statusBadge = item.revoked
        ? createBadge("error", "Revoked")
        : isExpired
          ? createBadge("warn", "Expired")
          : isExhausted
            ? createBadge("warn", "Exhausted")
            : createBadge("ok", "Active");

      const modeBadge = item.expireOnSessionEnd
        ? createBadge("info", "Session-Only RAM")
        : item.mode === "device-bound"
          ? createBadge("info", item.hasDeviceKey ? "Device-Bound • Key Retained" : "Device-Bound • Key Deleted")
          : createBadge("info", "Portable Ledger");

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
              ? "Deletes any retained local device key immediately and blocks reopening in this browser profile."
              : "Blocks reopening in this browser profile only (not cryptographic erasure of external password-portable copies).",
          ],
          confirmLabel: "Revoke Locally",
          danger: true,
        }).then((confirmed) => {
          if (!confirmed || session.getState().sessionGeneration !== gen) return;
          clearChildren(feedbackArea);
          const res = session.policyManager.revokePolicy(item.policyIdHex);
          if (!res.ok) {
            feedbackArea.appendChild(createNotice("error", res.error.code, res.error.message));
          } else {
            feedbackArea.appendChild(
              createNotice(
                "ok",
                "Policy Revoked Locally",
                `Opaque policy ${item.policyIdHex} is now marked revoked in this browser profile.`,
              ),
            );
          }
          renderPolicyList();
          if (policyPanelRef) restorePolicyFocus(policyPanelRef, item.policyIdHex);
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
            message: "Permanently delete the local 32-byte device wrapping key for this policy ID?",
            details: [
              `Opaque Policy ID: ${item.policyIdHex}`,
              "Once deleted, this device-bound envelope cannot be reopened in this browser profile (assuming no external backup exists).",
            ],
            confirmLabel: "Delete Key",
            danger: true,
          }).then((confirmed) => {
            if (!confirmed || session.getState().sessionGeneration !== gen) return;
            clearChildren(feedbackArea);
            const res = session.policyManager.deleteDeviceKey(item.policyIdHex);
            if (!res.ok) {
              feedbackArea.appendChild(createNotice("error", res.error.code, res.error.message));
            } else {
              feedbackArea.appendChild(
                createNotice(
                  "ok",
                  "Local Device Key Deleted",
                  `Deleted retained local key for opaque policy ${item.policyIdHex}.`,
                ),
              );
            }
            renderPolicyList();
            if (policyPanelRef) restorePolicyFocus(policyPanelRef, item.policyIdHex);
          });
        });
        actionButtons.push(deleteKeyBtn);
      }

      const rowCard = el(
        "div",
        { class: "card stack", "data-policy-id": item.policyIdHex },
        el("div", { class: "row" }, statusBadge, modeBadge),
        el(
          "table",
          { class: "kv-table" },
          el(
            "tbody",
            undefined,
            el("tr", undefined, el("th", { scope: "row" }, "Policy ID"), el("td", { class: "mono" }, item.policyIdHex)),
            el("tr", undefined, el("th", { scope: "row" }, "Extractions"), el("td", undefined, usageText)),
            el("tr", undefined, el("th", { scope: "row" }, "Expiry (UTC)"), el("td", undefined, expiryText)),
            el("tr", undefined, el("th", { scope: "row" }, "Updated (UTC)"), el("td", undefined, updatedText)),
          ),
        ),
        el("div", { class: "row" }, ...actionButtons),
      );
      listWrap.appendChild(rowCard);
    }
  };

  wipeAllBtn.addEventListener("click", () => {
    const gen = session.getState().sessionGeneration;
    void showConfirmDialog({
      title: "Wipe All Local Policy & Keys?",
      message: "Delete ALL GhostEnvelope local extraction counters, revocation tombstones, and retained device keys in this browser profile?",
      details: [
        "Retained device-bound keys will be permanently destroyed (making those envelopes unopenable unless an external profile backup exists).",
        "Local revocation tombstones and extraction counters for password-portable envelopes will be removed.",
        "Unrelated data for other apps on this origin is never touched.",
      ],
      confirmLabel: "Wipe All Local Policy & Keys",
      danger: true,
    }).then((confirmed) => {
      if (!confirmed || session.getState().sessionGeneration !== gen) return;
      clearChildren(feedbackArea);
      session.policyManager.clearVolatileSession();
      const res = session.policyManager.wipeAllPersistentPolicies();
      if (!res.ok) {
        feedbackArea.appendChild(createNotice("error", res.error.code, res.error.message));
      } else {
        feedbackArea.appendChild(
          createNotice(
            "ok",
            "Local Policy & Keys Wiped",
            `Removed ${res.value} persistent policy record(s) and wiped volatile session keys.`,
          ),
        );
      }
      renderPolicyList();
      if (policyPanelRef) restorePolicyFocus(policyPanelRef);
    });
  });

  renderPolicyList();
  session.trackViewUnsubscribe(
    session.policyManager.subscribe(() => {
      renderPolicyList();
    }),
  );

  const policyPanel = el(
    "section",
    { id: "extract-policy-panel", class: "card stack", tabindex: "-1" },
    el(
      "div",
      { class: "card-title-row" },
      el("h2", undefined, "Local Policy & Key Revocation"),
      createBadge("info", "Opaque IDs Only • Zero Plaintext"),
    ),
    el(
      "p",
      { class: "small muted" },
      "Manage local extraction counters, revocation tombstones, and retained device-bound keys stored in this browser profile. Clear Session wipes volatile RAM keys while preserving persistent tombstones and persistent device keys.",
    ),
    listWrap,
    el("div", { class: "row" }, wipeAllBtn),
    feedbackArea,
  );
  policyPanelRef = policyPanel;
  return policyPanel;
}

export function mountExtractorApp(): void {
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
            "GhostEnvelope Extractor refuses to run inside an iframe to protect against clickjacking. Open GhostEnvelope Extractor directly in a top-level browser tab or use the verified offline release.",
          ),
        ),
      ),
    );
    return;
  }

  const session = new AppSession();
  const statusRegion = el("div", { class: "sr-only", role: "status", "aria-live": "polite" });
  const mainEl = el("main", { id: "main-content", class: "main-content", tabindex: "-1" });

  const themeBtn = el("button", { type: "button", class: "btn", "aria-pressed": "false" }, "Light theme");
  themeBtn.addEventListener("click", () => {
    session.toggleTheme();
    const t = session.getState().theme;
    themeBtn.setAttribute("aria-pressed", t === "light" ? "true" : "false");
    themeBtn.textContent = t === "dark" ? "Light theme" : "Dark theme";
    statusRegion.textContent = `Switched to ${t} theme.`;
  });

  const clearBtn = el("button", { type: "button", class: "btn btn-danger" }, "Clear Session");
  clearBtn.addEventListener("click", () => {
    session.clearSession();
    statusRegion.textContent = "Session cleared. In-memory inputs, keys, and previews wiped.";
  });

  const fullAppLink = el("a", { href: "./index.html", class: "btn" }, "Open Full App");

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
          el("h1", { class: "brand-title" }, "GhostEnvelope Extractor"),
          el("p", { class: "brand-sub" }, "Circuit Drift Labs — 100% Local Envelope & Carrier Extraction"),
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
        el("nav", { "aria-label": "Extractor navigation" }, fullAppLink),
        themeBtn,
        clearBtn,
      ),
    ),
  );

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
        "Circuit Drift Labs • GhostEnvelope Extractor",
      ),
      el(
        "span",
        undefined,
        "Zero backend • Zero telemetry • Standalone local extraction & decryption.",
      ),
    ),
  );

  let mountedGeneration = -1;

  const render = (): void => {
    const state = session.getState();
    if (state.pendingHelpAnchor !== null) {
      session.consumeHelpAnchor();
    }
    if (state.sessionGeneration !== mountedGeneration) {
      mountedGeneration = state.sessionGeneration;
      clearChildren(mainEl);
      const openPanel = el("div", { "data-panel": "open" }, renderOpenView(session, { standalone: true }));
      const policyPanel = renderCompactPolicyPanel(session);
      mainEl.appendChild(el("div", { class: "stack" }, openPanel, policyPanel));
    }
  };

  session.subscribe(render);
  clearChildren(root);
  root.appendChild(header);
  root.appendChild(statusRegion);
  root.appendChild(mainEl);
  root.appendChild(footer);
  render();
}

mountExtractorApp();
