/**
 * Accessible local processing progress bar using native <progress>,
 * polite ARIA live stage text, and AbortController-backed cancellation.
 */

import { el } from "../dom.js";

export interface ProgressController {
  readonly element: HTMLElement;
  start(initialStage?: string): AbortSignal;
  update(percent: number, stage?: string): void;
  finish(finalStage?: string): void;
  cancel(): void;
  reset(): void;
  isRunning(): boolean;
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  if (value < 0) return 0;
  if (value > 100) return 100;
  return Math.round(value);
}

export function createProgressController(): ProgressController {
  let controller: AbortController | null = null;

  const progressBar = el("progress", {
    class: "ge-progress",
    max: "100",
    value: "0",
    "aria-label": "Operation progress",
    hidden: true,
  });

  const stageText = el("span", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const cancelBtn = el(
    "button",
    { type: "button", class: "btn btn-danger", disabled: true, hidden: true },
    "Cancel",
  );

  const headerRow = el("div", { class: "row" }, stageText, cancelBtn);
  const container = el("div", { class: "sr-only" }, headerRow, progressBar);

  const setVisualActive = (active: boolean): void => {
    container.className = active ? "progress-wrap card" : "sr-only";
    progressBar.hidden = !active;
    cancelBtn.hidden = !active;
  };

  const cancel = (): void => {
    if (!controller) return;
    const active = controller;
    controller = null;
    cancelBtn.disabled = true;
    stageText.textContent = "Cancelling local worker...";
    active.abort();
  };

  cancelBtn.addEventListener("click", cancel);

  return {
    element: container,

    start(initialStage = "Working locally..."): AbortSignal {
      if (controller) {
        controller.abort();
      }
      controller = new AbortController();
      progressBar.value = 0;
      stageText.textContent = initialStage;
      cancelBtn.disabled = false;
      setVisualActive(true);
      return controller.signal;
    },

    update(percent: number, stage?: string): void {
      progressBar.value = clampPercent(percent);
      if (stage !== undefined) {
        stageText.textContent = stage;
      }
    },

    finish(finalStage?: string): void {
      controller = null;
      progressBar.value = 100;
      cancelBtn.disabled = true;
      setVisualActive(false);
      if (finalStage !== undefined) {
        stageText.textContent = finalStage;
      }
    },

    cancel,

    reset(): void {
      if (controller) {
        controller.abort();
        controller = null;
      }
      progressBar.value = 0;
      stageText.textContent = "";
      cancelBtn.disabled = true;
      setVisualActive(false);
    },

    isRunning(): boolean {
      return controller !== null && !controller.signal.aborted;
    },
  };
}
