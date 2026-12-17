/**
 * Accessible keyboard, drag-and-drop, and standard file-picker dropzone component.
 * Resets input.value after reading so re-selecting the same file always triggers change.
 */

import { formatBytes } from "../../shared/index.js";
import { clearChildren, el } from "../dom.js";

export interface DropzoneFileSummary {
  readonly name: string;
  readonly size: number;
}

export interface DropzoneOptions {
  readonly id: string;
  readonly label: string;
  readonly hint?: string;
  readonly accept?: string;
  readonly multiple?: boolean;
  readonly onFiles: (files: File[]) => void;
}

export interface DropzoneHandle {
  readonly element: HTMLElement;
  readonly input: HTMLInputElement;
  setSelectedFiles(files: readonly DropzoneFileSummary[]): void;
  reset(): void;
}

export function createDropzone(options: DropzoneOptions): DropzoneHandle {
  const labelId = `${options.id}-label`;
  const hintId = `${options.id}-hint`;
  const statusId = `${options.id}-status`;

  const input = el("input", {
    id: options.id,
    type: "file",
    class: "dropzone-input",
    accept: options.accept,
    multiple: options.multiple ?? false,
    tabindex: "-1",
    "aria-hidden": "true",
  });

  const labelEl = el("span", { id: labelId, class: "field-label" }, options.label);
  const promptEl = el(
    "div",
    undefined,
    options.multiple ? "Drop files here or press Enter / click to browse" : "Drop a file here or press Enter / click to browse",
  );
  const hintEl = options.hint
    ? el("div", { id: hintId, class: "small muted" }, options.hint)
    : null;
  const statusEl = el("div", {
    id: statusId,
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });

  const zone = el(
    "div",
    {
      class: "dropzone stack",
      role: "button",
      tabindex: "0",
      "aria-labelledby": labelId,
      "aria-describedby": hintEl ? `${hintId} ${statusId}` : statusId,
    },
    promptEl,
    hintEl,
  );

  labelEl.addEventListener("click", () => {
    zone.focus();
    input.click();
  });

  const renderSelection = (files: readonly DropzoneFileSummary[]): void => {
    clearChildren(statusEl);
    if (files.length === 0) {
      statusEl.textContent = "No file selected.";
      return;
    }
    if (files.length === 1) {
      const f = files[0]!;
      statusEl.appendChild(
        el("span", { class: "mono" }, `${f.name} (${formatBytes(f.size)})`),
      );
      return;
    }
    let totalBytes = 0;
    for (const f of files) totalBytes += f.size;
    statusEl.appendChild(
      el("div", undefined, `${files.length} files selected (${formatBytes(totalBytes)} total):`),
    );
    const list = el("ul", { class: "small mono" });
    for (const f of files) {
      list.appendChild(el("li", undefined, `${f.name} (${formatBytes(f.size)})`));
    }
    statusEl.appendChild(list);
  };

  renderSelection([]);

  const handleSelectedFiles = (rawList: FileList | null): void => {
    const files = rawList ? Array.from(rawList) : [];
    if (files.length === 0) return;
    const bounded = options.multiple ? files : [files[0]!];
    renderSelection(bounded);
    options.onFiles(bounded);
  };

  zone.addEventListener("click", () => {
    input.click();
  });

  zone.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      input.click();
    }
  });

  zone.addEventListener("dragenter", (event: DragEvent) => {
    event.preventDefault();
    zone.classList.add("is-dragover");
  });

  zone.addEventListener("dragover", (event: DragEvent) => {
    event.preventDefault();
    zone.classList.add("is-dragover");
  });

  zone.addEventListener("dragleave", (event: DragEvent) => {
    if (event.relatedTarget === null || !zone.contains(event.relatedTarget as Node)) {
      zone.classList.remove("is-dragover");
    }
  });

  zone.addEventListener("drop", (event: DragEvent) => {
    event.preventDefault();
    zone.classList.remove("is-dragover");
    handleSelectedFiles(event.dataTransfer?.files ?? null);
  });

  input.addEventListener("change", () => {
    const files = input.files ? Array.from(input.files) : [];
    // Reset immediately so re-selecting the exact same file always triggers change.
    input.value = "";
    if (files.length === 0) return;
    const bounded = options.multiple ? files : [files[0]!];
    renderSelection(bounded);
    options.onFiles(bounded);
  });

  const wrapper = el("div", { class: "field" }, labelEl, input, zone, statusEl);

  return {
    element: wrapper,
    input,
    setSelectedFiles(files: readonly DropzoneFileSummary[]): void {
      renderSelection(files);
    },
    reset(): void {
      input.value = "";
      zone.classList.remove("is-dragover");
      renderSelection([]);
    },
  };
}
