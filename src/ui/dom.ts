/**
 * Safe DOM creation helpers. Uses textContent and explicit attributes only;
 * never assigns innerHTML or outerHTML with dynamic content.
 */

import { wipeBytes } from "../shared/index.js";

export type Child = Node | string | number | false | null | undefined;

export interface DownloadUrlTracker {
  trackDownloadUrl(url: string, delayMs?: number): void;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | undefined>,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === false) continue;
      if (v === true) node.setAttribute(k, "");
      else node.setAttribute(k, v);
    }
  }
  appendChildren(node, children);
  return node;
}

export function appendChildren(parent: Node, children: readonly Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      parent.appendChild(document.createTextNode(String(child)));
    } else {
      parent.appendChild(child);
    }
  }
}

export function clearChildren(node: Element): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

/**
 * Create a secret input/textarea hardened against autocomplete and cloud
 * spellcheck exfiltration (TM-15 / TM-24).
 */
export function secretInputAttrs(
  extra: Record<string, string | boolean | undefined> = {},
): Record<string, string | boolean | undefined> {
  return {
    autocomplete: "off",
    spellcheck: "false",
    autocorrect: "off",
    autocapitalize: "off",
    ...extra,
  };
}

export function helpButton(anchorId: string, label: string, onNavigateHelp: (anchor: string) => void): HTMLButtonElement {
  const btn = el("button", {
    type: "button",
    class: "btn-help",
    "aria-label": `Help: ${label}`,
    title: `Help: ${label}`,
    "data-help-anchor": anchorId,
  }, "?");
  btn.addEventListener("click", () => onNavigateHelp(anchorId));
  return btn;
}

/**
 * Trigger an explicit user-confirmed local file download via Blob URL,
 * wiping the temporary copy immediately and revoking the URL via AppSession
 * (or a bounded timeout fallback) so Clear Session leaves no lingering plaintext URL.
 */
export function triggerLocalDownload(
  bytes: Uint8Array,
  filename: string,
  mimeType = "application/octet-stream",
  tracker?: DownloadUrlTracker,
): void {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const blob = new Blob([copy], { type: mimeType });
  wipeBytes(copy);
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename, rel: "noopener" });
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  if (tracker) {
    tracker.trackDownloadUrl(url, 10_000);
  } else {
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
}
