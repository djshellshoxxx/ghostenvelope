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
const activeDialogDismissers = new Set<() => void>();

/**
 * Programmatically dismiss all open confirmation dialogs (resolving `false`),
 * used by `AppSession.clearSession()` so stale modals never linger after wipe.
 */
export function dismissAllConfirmDialogs(): void {
  for (const dismiss of [...activeDialogDismissers]) {
    dismiss();
  }
}

export function showConfirmDialog(options: ConfirmDialogOptions): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const seq = ++dialogCounter;
    const titleId = `ge-dialog-title-${seq}`;
    const descId = `ge-dialog-desc-${seq}`;
    const detailsId = `ge-dialog-details-${seq}`;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const titleEl = el("h3", { id: titleId }, options.title);
    const messageEl = el("p", { id: descId }, options.message);

    let detailsList: HTMLUListElement | null = null;
    if (options.details && options.details.length > 0) {
      detailsList = el("ul", { id: detailsId, class: "small muted" });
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
        "aria-modal": "true",
        "aria-labelledby": titleId,
        "aria-describedby": detailsList ? `${descId} ${detailsId}` : descId,
      },
      body,
    );

    let settled = false;
    const dismissFalse = (): void => cleanup(false);
    const cleanup = (accepted: boolean): void => {
      if (settled) return;
      settled = true;
      activeDialogDismissers.delete(dismissFalse);
      if (dialog.open && typeof dialog.close === "function") {
        dialog.close();
      }
      dialog.remove();
      if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus();
      }
      resolve(accepted);
    };
    activeDialogDismissers.add(dismissFalse);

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
        return;
      }
      if (event.key === "Tab") {
        const focusables = Array.from(
          dialog.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusables.length === 0) return;
        const first = focusables[0]!;
        const last = focusables[focusables.length - 1]!;
        const active = document.activeElement;
        if (event.shiftKey) {
          if (active === first || !dialog.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (active === last || !dialog.contains(active)) {
          event.preventDefault();
          first.focus();
        }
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
