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
    tracker.trackDownloadUrl(url, 60_000);
  } else {
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

/**
 * Read a local File into a fresh Uint8Array, falling back to FileReader when
 * Blob.prototype.arrayBuffer() fails (e.g. strict/offline WebKit environments).
 */
export async function readFileAsBytes(file: File, maxBytes?: number): Promise<Uint8Array> {
  if (maxBytes !== undefined && Number.isSafeInteger(maxBytes) && file.size > maxBytes) {
    throw new Error(`File size (${file.size} bytes) exceeds limit (${maxBytes} bytes).`);
  }
  let bytes: Uint8Array | undefined;
  if (typeof file.arrayBuffer === "function") {
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
    } catch {
      // Fall through to FileReader fallback.
    }
  }
  if (!bytes) {
    bytes = await new Promise<Uint8Array>((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(reader.error ?? new Error("File read failed"));
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          resolve(new Uint8Array(reader.result));
        } else {
          reject(new Error("Unexpected FileReader result"));
        }
      };
      reader.readAsArrayBuffer(file);
    });
  }
  if (maxBytes !== undefined && Number.isSafeInteger(maxBytes) && bytes.byteLength > maxBytes) {
    wipeBytes(bytes);
    throw new Error(`Read file bytes (${bytes.byteLength}) exceed limit (${maxBytes} bytes).`);
  }
  return bytes;
}

/**
 * Copy text on explicit user gesture with non-secure-context (http://*.i2p/)
 * fallback when `navigator.clipboard` is unavailable.
 */
export async function copyTextWithFallback(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to offscreen textarea fallback.
    }
  }
  const previousFocus =
    typeof document !== "undefined" && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
  let area: HTMLTextAreaElement | null = null;
  try {
    area = el("textarea", {
      class: "sr-only",
      readonly: true,
      "aria-hidden": "true",
      tabindex: "-1",
    });
    area.value = text;
    document.body.appendChild(area);
    area.focus({ preventScroll: true });
    area.select();
    if (typeof area.setSelectionRange === "function") {
      area.setSelectionRange(0, text.length);
    }
    return typeof document.execCommand === "function" ? document.execCommand("copy") : false;
  } catch {
    return false;
  } finally {
    if (area) {
      area.value = "";
      if (area.parentNode) {
        area.parentNode.removeChild(area);
      }
    }
    if (previousFocus && previousFocus.isConnected) {
      previousFocus.focus({ preventScroll: true });
    }
  }
}

/** Extract the first image File from a DOM ClipboardEvent (`paste`), works even on non-secure HTTP. */
export function extractImageFileFromClipboardEvent(event: ClipboardEvent): File | null {
  const dt = event.clipboardData;
  if (!dt) return null;
  if (dt.files && dt.files.length > 0) {
    for (let i = 0; i < dt.files.length; i++) {
      const f = dt.files[i]!;
      if (f.type.startsWith("image/") || /\.(png|jpe?g|bmp)$/i.test(f.name)) {
        return f;
      }
    }
  }
  if (dt.items && dt.items.length > 0) {
    for (let i = 0; i < dt.items.length; i++) {
      const item = dt.items[i]!;
      if (item.kind === "file" && item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) return f;
      }
    }
  }
  return null;
}

/** Read an image from `navigator.clipboard.read()` where supported (user gesture required). */
export async function readImageFromClipboardApi(): Promise<{ file: File } | { error: string }> {
  if (typeof navigator === "undefined" || !navigator.clipboard || typeof navigator.clipboard.read !== "function") {
    return {
      error: "Direct clipboard read API is unavailable in this browser or non-secure HTTP context. Press Ctrl+V / Cmd+V to paste an image instead.",
    };
  }
  try {
    const items = await navigator.clipboard.read();
    const supported = ["image/png", "image/jpeg", "image/bmp"];
    for (const item of items) {
      for (const mime of supported) {
        if (item.types.includes(mime)) {
          const blob = await item.getType(mime);
          const ext = mime === "image/png" ? "png" : mime === "image/jpeg" ? "jpg" : "bmp";
          const file = new File([blob], `clipboard-image.${ext}`, { type: mime });
          return { file };
        }
      }
    }
    return { error: "No PNG, JPEG, or BMP image found in clipboard." };
  } catch {
    return {
      error: "Clipboard image access was denied or unavailable. Press Ctrl+V / Cmd+V or use the file picker instead.",
    };
  }
}

