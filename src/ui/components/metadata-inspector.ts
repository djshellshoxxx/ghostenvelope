/**
 * Accessible, zero-innerHTML Metadata Inspector component.
 *
 * Renders field-level `MetadataDiffEntry[]` results with sensitive-field badges,
 * explicit status chips (`preserved`, `removed`, `modified`, `synthetic-preset`,
 * `user-supplied`, `unsupported-by-format`), privacy/format warnings, and the
 * mandatory `NON_FABRICATION_NOTICE`.
 *
 * Security & layout invariants:
 * - Zero `innerHTML`, zero inline `style=` attributes, zero dynamic HTML parsing.
 * - Uses 2-column `.kv-table` layout (`34% / 66%` with `overflow-wrap: anywhere`)
 *   so 375×812 mobile viewports stay at 0px horizontal overflow.
 */

import {
  NON_FABRICATION_NOTICE,
  type MetadataCategory,
  type MetadataDiffEntry,
  type MetadataFieldStatus,
} from "../../metadata/index.js";
import { el } from "../dom.js";
import { createBadge, createNotice, type NoticeKind } from "./notices.js";

export interface MetadataInspectorOptions {
  readonly title?: string;
  readonly subtitle?: string;
  readonly showNonFabricationNotice?: boolean;
  readonly disclosureNotice?: string;
  readonly emptyMessage?: string;
}

const STATUS_BADGE_KIND: Readonly<Record<MetadataFieldStatus, NoticeKind>> = {
  preserved: "ok",
  removed: "info",
  modified: "warn",
  "synthetic-preset": "warn",
  "user-supplied": "info",
  "unsupported-by-format": "error",
};

const CATEGORY_LABELS: Readonly<Record<MetadataCategory, string>> = {
  camera: "Camera",
  software: "Software",
  dimensions: "Dimensions",
  color: "Color",
  "location-sensitive": "Location (Sensitive)",
  "identifier-sensitive": "Identifier (Sensitive)",
  "ai-workflow": "AI Workflow",
  descriptive: "Descriptive",
};

const STATUS_ORDER: readonly MetadataFieldStatus[] = [
  "preserved",
  "removed",
  "modified",
  "synthetic-preset",
  "user-supplied",
  "unsupported-by-format",
];

/** Render a semantic status chip for a metadata diff entry. */
export function createMetadataStatusBadge(status: MetadataFieldStatus): HTMLSpanElement {
  return createBadge(STATUS_BADGE_KIND[status], status);
}

/**
 * Render an accessible field-level Metadata Inspector showing every metadata
 * field's disposition (`preserved`, `removed`, `modified`, `synthetic-preset`,
 * `user-supplied`, `unsupported-by-format`), sensitive-field indicators,
 * warnings, and the explicit non-fabrication disclosure.
 */
export function renderMetadataInspector(
  diff: readonly MetadataDiffEntry[],
  warnings: readonly string[] = [],
  options: MetadataInspectorOptions = {},
): HTMLElement {
  const title = options.title ?? "Metadata Inspector";
  const showNonFabricationNotice = options.showNonFabricationNotice !== false;
  const disclosureNotice = options.disclosureNotice ?? NON_FABRICATION_NOTICE;
  const emptyMessage =
    options.emptyMessage ??
    "No source metadata fields detected and no output metadata fields will be written (clean minimal headers).";

  const root = el("section", {
    class: "card stack",
    "aria-label": title,
  });

  // Header + summary status counts
  const counts: Record<MetadataFieldStatus, number> = {
    preserved: 0,
    removed: 0,
    modified: 0,
    "synthetic-preset": 0,
    "user-supplied": 0,
    "unsupported-by-format": 0,
  };
  let sensitiveRemoved = 0;
  let sensitiveRetained = 0;

  for (const entry of diff) {
    counts[entry.status] += 1;
    if (entry.sensitive) {
      if (entry.status === "removed" || entry.status === "unsupported-by-format") {
        sensitiveRemoved += 1;
      } else {
        sensitiveRetained += 1;
      }
    }
  }

  const headerRow = el(
    "div",
    { class: "card-title-row" },
    el("strong", undefined, title),
    createBadge("info", `${diff.length} field${diff.length === 1 ? "" : "s"}`),
  );
  root.appendChild(headerRow);

  if (options.subtitle) {
    root.appendChild(el("p", { class: "small muted" }, options.subtitle));
  }

  // Summary chips row
  const summaryChips: HTMLElement[] = [];
  for (const st of STATUS_ORDER) {
    const n = counts[st];
    if (n > 0) {
      summaryChips.push(createBadge(STATUS_BADGE_KIND[st], `${st}: ${n}`));
    }
  }
  if (sensitiveRemoved > 0) {
    summaryChips.push(createBadge("ok", `${sensitiveRemoved} sensitive stripped`));
  }
  if (sensitiveRetained > 0) {
    summaryChips.push(createBadge("error", `${sensitiveRetained} sensitive retained`));
  }
  if (summaryChips.length > 0) {
    root.appendChild(el("div", { class: "row" }, ...summaryChips));
  }

  // Warnings list (if any)
  if (warnings.length > 0) {
    const warnList = el("ul", { class: "small" });
    for (const warning of warnings) {
      warnList.appendChild(el("li", undefined, warning));
    }
    root.appendChild(createNotice("warn", "Metadata & Privacy Warnings", [warnList]));
  }

  // Diff table or clean-header notice
  if (diff.length === 0) {
    root.appendChild(createNotice("ok", "Clean Minimal Metadata", emptyMessage));
  } else {
    const tbody = el("tbody");
    for (const entry of diff) {
      const keyBadges: HTMLElement[] = [
        createBadge("info", CATEGORY_LABELS[entry.category] ?? entry.category),
      ];
      if (entry.sensitive) {
        const stripped = entry.status === "removed" || entry.status === "unsupported-by-format";
        keyBadges.push(
          createBadge(stripped ? "warn" : "error", stripped ? "Sensitive · Stripped" : "Sensitive PII"),
        );
      }

      const detailNodes: HTMLElement[] = [
        el("div", { class: "row" }, createMetadataStatusBadge(entry.status)),
      ];
      if (entry.sourceValue !== undefined) {
        detailNodes.push(
          el(
            "div",
            { class: "small" },
            el("span", { class: "muted" }, "Source: "),
            el("span", { class: "mono" }, entry.sourceValue),
          ),
        );
      }
      if (entry.outputValue !== undefined) {
        detailNodes.push(
          el(
            "div",
            { class: "small" },
            el("span", { class: "muted" }, "Output: "),
            el("span", { class: "mono" }, entry.outputValue),
          ),
        );
      }
      detailNodes.push(el("div", { class: "small muted" }, entry.reason));

      tbody.appendChild(
        el(
          "tr",
          undefined,
          el(
            "th",
            { scope: "row" },
            el("div", { class: "mono" }, entry.key),
            el("div", { class: "row" }, ...keyBadges),
          ),
          el("td", undefined, el("div", { class: "stack" }, ...detailNodes)),
        ),
      );
    }

    const table = el(
      "table",
      { class: "kv-table" },
      el("caption", { class: "sr-only" }, `${title} field-level metadata diff`),
      tbody,
    );
    root.appendChild(table);
  }

  // Mandatory explicit non-fabrication & provenance disclosure
  if (showNonFabricationNotice) {
    root.appendChild(
      createNotice("info", "Non-Fabrication & Provenance Notice", disclosureNotice),
    );
  }

  return root;
}
