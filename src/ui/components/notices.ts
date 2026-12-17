/**
 * Accessible notice banners, status badges, and structured GhostEnvelope error notices.
 * Uses textContent / safe DOM nodes exclusively; zero inline style attributes.
 */

import type { GhostEnvelopeError } from "../../shared/index.js";
import { appendChildren, el, helpButton } from "../dom.js";

export type NoticeKind = "info" | "ok" | "warn" | "error";

export function createBadge(kind: NoticeKind, text: string): HTMLSpanElement {
  return el("span", { class: `badge badge-${kind}` }, text);
}

export interface NoticeOptions {
  readonly live?: boolean;
}

export function createNotice(
  kind: NoticeKind,
  title: string,
  body: string | readonly Node[],
  options?: NoticeOptions,
): HTMLElement {
  const role =
    options?.live === false
      ? kind === "info"
        ? "note"
        : undefined
      : kind === "error"
        ? "alert"
        : kind === "info"
          ? "note"
          : "status";
  const box = el("div", { class: `notice notice-${kind} stack`, role });

  if (title.length > 0) {
    box.appendChild(el("strong", undefined, title));
  }

  if (typeof body === "string") {
    box.appendChild(el("p", undefined, body));
  } else {
    appendChildren(box, body);
  }

  return box;
}

export function createErrorNotice(
  error: GhostEnvelopeError,
  onHelp?: (anchor: string) => void,
): HTMLElement {
  const headerRow = el(
    "div",
    { class: "row" },
    createBadge("error", error.code),
    el("strong", undefined, "Operation failed"),
    onHelp ? helpButton("help-errors", `Error code ${error.code}`, onHelp) : null,
  );

  const detail = el("p", undefined, error.message);
  return el("div", { class: "notice notice-error stack", role: "alert" }, headerRow, detail);
}
