/**
 * Accessible confirmation modal built on native <dialog class="ge-dialog">.
 * Provides keyboard Escape dismissal, focus restoration, and explicit user confirmation.
 */

import { el } from "../dom.js";

export interface ConfirmDialogOptions {
  readonly title: string;
  readonly message: string;
  readonly details?: readonly string[];
  readonly confirmLabel: string;
  readonly cancelLabel?: string;
  readonly danger?: boolean;
}

let dialogCounter = 0;

export function showConfirmDialog(options: ConfirmDialogOptions): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const seq = ++dialogCounter;
    const titleId = `ge-dialog-title-${seq}`;
    const descId = `ge-dialog-desc-${seq}`;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const titleEl = el("h3", { id: titleId }, options.title);
    const messageEl = el("p", { id: descId }, options.message);

    let detailsList: HTMLUListElement | null = null;
    if (options.details && options.details.length > 0) {
      detailsList = el("ul", { class: "small muted" });
      for (const item of options.details) {
        detailsList.appendChild(el("li", undefined, item));
      }
    }

    const cancelBtn = el("button", { type: "button", class: "btn" }, options.cancelLabel ?? "Cancel");
    const confirmBtn = el(
      "button",
      { type: "button", class: options.danger ? "btn btn-danger" : "btn btn-primary" },
      options.confirmLabel,
    );

    const actions = el("div", { class: "row" }, cancelBtn, confirmBtn);
    const body = el("div", { class: "stack" }, titleEl, messageEl, detailsList, actions);

    const dialog = el(
      "dialog",
      {
        class: "ge-dialog",
        "aria-labelledby": titleId,
        "aria-describedby": descId,
      },
      body,
    );

    let settled = false;
    const cleanup = (accepted: boolean): void => {
      if (settled) return;
      settled = true;
      if (dialog.open && typeof dialog.close === "function") {
        dialog.close();
      }
      dialog.remove();
      if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus();
      }
      resolve(accepted);
    };

    cancelBtn.addEventListener("click", () => cleanup(false));
    confirmBtn.addEventListener("click", () => cleanup(true));

    dialog.addEventListener("cancel", (event: Event) => {
      event.preventDefault();
      cleanup(false);
    });

    dialog.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        cleanup(false);
      }
    });

    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
      dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }

    // Focus the safer default button for destructive confirmations.
    if (options.danger) {
      cancelBtn.focus();
    } else {
      confirmBtn.focus();
    }
  });
}
