/**
 * Comprehensive 26-topic offline Help view (PR-030).
 *
 * Security invariants:
 * - 100% offline: zero external URLs, zero network requests, zero location.hash mutations.
 * - Inline SVG diagrams built strictly with document.createElementNS + textContent.
 * - Zero inline style attributes, zero untrusted HTML injection.
 */

import {
  calculateCarrierCapacityDemo,
  getHelpDiagram,
  HELP_LIMITATIONS_STATEMENT,
  HELP_TOPICS,
  searchHelpTopics,
  simulateBitFlipDemo,
  simulateFingerprintComparisonDemo,
  type HelpDemoId,
  type HelpDiagramDescriptor,
  type HelpTopic,
  type SvgNodeDescriptor,
} from "../../help/index.js";
import { formatBytes } from "../../shared/index.js";
import { createBadge, createNotice } from "../components/notices.js";
import { clearChildren, el } from "../dom.js";
import type { AppSession } from "../state.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const CATEGORY_LABELS: Readonly<Record<HelpTopic["category"], string>> = {
  basics: "Basics",
  workflows: "Workflows",
  ghostpay: "GhostPay",
  "keys-security": "Keys & Security",
  "carriers-privacy": "Carriers & Privacy",
  "tor-offline": "Tor & Offline",
  reference: "Reference",
};

function renderDiagramSvg(descriptor: HelpDiagramDescriptor): HTMLElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", descriptor.viewBox);
  svg.setAttribute("width", String(descriptor.width));
  svg.setAttribute("height", String(descriptor.height));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", descriptor.ariaLabel);

  const appendNode = (desc: SvgNodeDescriptor): void => {
    const node = document.createElementNS(SVG_NS, desc.tag);
    switch (desc.tag) {
      case "rect":
        node.setAttribute("x", String(desc.x));
        node.setAttribute("y", String(desc.y));
        node.setAttribute("width", String(desc.width));
        node.setAttribute("height", String(desc.height));
        if (desc.rx !== undefined) node.setAttribute("rx", String(desc.rx));
        node.setAttribute("fill", desc.fill);
        if (desc.stroke !== undefined) node.setAttribute("stroke", desc.stroke);
        if (desc.strokeWidth !== undefined) node.setAttribute("stroke-width", String(desc.strokeWidth));
        if (desc.strokeDasharray !== undefined) node.setAttribute("stroke-dasharray", desc.strokeDasharray);
        break;
      case "line":
        node.setAttribute("x1", String(desc.x1));
        node.setAttribute("y1", String(desc.y1));
        node.setAttribute("x2", String(desc.x2));
        node.setAttribute("y2", String(desc.y2));
        node.setAttribute("stroke", desc.stroke);
        if (desc.strokeWidth !== undefined) node.setAttribute("stroke-width", String(desc.strokeWidth));
        if (desc.strokeDasharray !== undefined) node.setAttribute("stroke-dasharray", desc.strokeDasharray);
        break;
      case "polygon":
        node.setAttribute("points", desc.points);
        node.setAttribute("fill", desc.fill);
        if (desc.stroke !== undefined) node.setAttribute("stroke", desc.stroke);
        break;
      case "circle":
        node.setAttribute("cx", String(desc.cx));
        node.setAttribute("cy", String(desc.cy));
        node.setAttribute("r", String(desc.r));
        node.setAttribute("fill", desc.fill);
        if (desc.stroke !== undefined) node.setAttribute("stroke", desc.stroke);
        if (desc.strokeWidth !== undefined) node.setAttribute("stroke-width", String(desc.strokeWidth));
        break;
      case "text":
        node.setAttribute("x", String(desc.x));
        node.setAttribute("y", String(desc.y));
        node.setAttribute("fill", desc.fill);
        node.setAttribute("font-family", "system-ui, -apple-system, sans-serif");
        if (desc.fontSize !== undefined) node.setAttribute("font-size", String(desc.fontSize));
        if (desc.fontWeight !== undefined) node.setAttribute("font-weight", desc.fontWeight);
        if (desc.textAnchor !== undefined) node.setAttribute("text-anchor", desc.textAnchor);
        node.textContent = desc.text;
        break;
    }
    svg.appendChild(node);
  };

  for (const elem of descriptor.elements) {
    appendNode(elem);
  }

  return el(
    "figure",
    { class: "diagram-wrap stack" },
    svg,
    el("figcaption", { class: "small muted" }, `${descriptor.title} — ${descriptor.caption}`),
  );
}

function renderCapacityCalcWidget(): HTMLElement {
  const widthInput = el("input", {
    id: "help-demo-cap-width",
    type: "number",
    class: "input",
    min: "0",
    max: "8192",
    value: "1920",
  });
  const heightInput = el("input", {
    id: "help-demo-cap-height",
    type: "number",
    class: "input",
    min: "0",
    max: "8192",
    value: "1080",
  });
  const opaqueInput = el("input", {
    id: "help-demo-cap-opaque",
    type: "number",
    class: "input",
    min: "0",
    max: "100",
    value: "100",
  });
  const depthSelect = el(
    "select",
    { id: "help-demo-cap-depth", class: "select" },
    el("option", { value: "1", selected: true }, "1-bit LSB (Default — lowest distortion)"),
    el("option", { value: "2" }, "2-bit LSB (2x capacity — slightly more noise)"),
  );

  const output = el("div", { class: "stack", role: "status", "aria-live": "polite" });

  const update = (): void => {
    const width = Number(widthInput.value);
    const height = Number(heightInput.value);
    const opaquePct = Number(opaqueInput.value);
    const depth: 1 | 2 = depthSelect.value === "2" ? 2 : 1;
    const res = calculateCarrierCapacityDemo(width, height, opaquePct, depth);

    clearChildren(output);
    const table = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        el("tr", undefined, el("th", { scope: "row" }, "Total Pixels"), el("td", { class: "mono" }, `${res.totalPixels.toLocaleString()} (${res.width}×${res.height})`)),
        el("tr", undefined, el("th", { scope: "row" }, "Opaque Pixels (alpha = 255)"), el("td", { class: "mono" }, `${res.opaquePixels.toLocaleString()} (${res.opaquePercent}%)`)),
        el("tr", undefined, el("th", { scope: "row" }, "Max Embedded .genv Size"), el("td", { class: "mono" }, `${res.maxPayloadFormatted} (${res.maxPayloadBytes.toLocaleString()} B)`)),
        el("tr", undefined, el("th", { scope: "row" }, "Est. Payload After Min Header"), el("td", { class: "mono" }, `${formatBytes(res.estimatedPayloadAfterHeaderBytes)} (${res.estimatedPayloadAfterHeaderBytes.toLocaleString()} B)`)),
      ),
    );
    const noticeKind = res.exceedsAppPixelCap || res.maxPayloadBytes === 0 ? "warn" : "ok";
    output.appendChild(table);
    output.appendChild(createNotice(noticeKind, "Capacity Estimate", res.guidance, { live: false }));
  };

  widthInput.addEventListener("input", update);
  heightInput.addEventListener("input", update);
  opaqueInput.addEventListener("input", update);
  depthSelect.addEventListener("change", update);
  update();

  return el(
    "div",
    { class: "card stack", "data-demo": "capacity-calc" },
    el(
      "div",
      { class: "row" },
      el("strong", undefined, "Interactive Local PNG / BMP Pixel Capacity Calculator"),
      createBadge("info", "100% Local"),
    ),
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "help-demo-cap-width" }, "Width (px, max 8192)"), widthInput),
      el("div", { class: "field" }, el("label", { for: "help-demo-cap-height" }, "Height (px, max 8192)"), heightInput),
      el("div", { class: "field" }, el("label", { for: "help-demo-cap-opaque" }, "Fully Opaque Pixels (%)"), opaqueInput),
      el("div", { class: "field" }, el("label", { for: "help-demo-cap-depth" }, "LSB Depth"), depthSelect),
    ),
    output,
    el(
      "p",
      { class: "small muted" },
      "Note: GENV v2 dual-compartment envelopes start at 1,353 bytes (vs. 182 bytes for legacy GENV v1). JPEG (GEJ1) capacity depends on image texture (eligible luminance AC DCT coefficients 2 <= |c| <= 1023, capped at 4 MiB) and is measured directly when you drop a JPEG in Create or Verify.",
    ),
  );
}

function renderTamperDemoWidget(): HTMLElement {
  const textInput = el("input", {
    id: "help-demo-tamper-text",
    type: "text",
    class: "input",
    value: "GhostEnvelope integrity verification demo",
    autocomplete: "off",
    spellcheck: "false",
  });
  const indexInput = el("input", {
    id: "help-demo-tamper-idx",
    type: "number",
    class: "input",
    min: "0",
    value: "0",
  });
  const flipBtn = el("button", { type: "button", class: "btn btn-primary" }, "Flip Next Byte");
  const output = el("div", { class: "stack", role: "status", "aria-live": "polite" });

  const update = (): void => {
    const idx = Number(indexInput.value);
    const res = simulateBitFlipDemo(textInput.value, idx);

    clearChildren(output);
    const verdictRow = el(
      "div",
      { class: "row" },
      createBadge(res.errorCode === "AUTHENTICATION_FAILED" ? "error" : "ok", res.errorCode),
      el("span", { class: "small" }, res.plaintextReleased ? "Plaintext Released: YES" : "Plaintext Released: NO (0 bytes)"),
    );
    const table = el(
      "table",
      { class: "kv-table" },
      el(
        "tbody",
        undefined,
        el("tr", undefined, el("th", { scope: "row" }, "Flipped Byte Index"), el("td", { class: "mono" }, res.bitFlipped ? `${res.flippedByteIndex} of ${res.originalLength} bytes` : "None")),
        el("tr", undefined, el("th", { scope: "row" }, "Byte Mutation (1-bit XOR 0x01)"), el("td", { class: "mono" }, `0x${res.originalByteHex} -> 0x${res.mutatedByteHex}`)),
        el("tr", undefined, el("th", { scope: "row" }, "Original Checksum"), el("td", { class: "mono" }, res.originalChecksumHex)),
        el("tr", undefined, el("th", { scope: "row" }, "Mutated Checksum"), el("td", { class: "mono" }, res.mutatedChecksumHex)),
      ),
    );
    output.appendChild(verdictRow);
    output.appendChild(table);
    output.appendChild(createNotice(res.bitFlipped ? "error" : "info", "Tamper Simulation Result", res.explanation, { live: false }));
  };

  textInput.addEventListener("input", update);
  indexInput.addEventListener("input", update);
  flipBtn.addEventListener("click", () => {
    const cur = Number.isFinite(Number(indexInput.value)) ? Math.floor(Number(indexInput.value)) : 0;
    const len = Math.max(1, textInput.value.length);
    indexInput.value = String((cur + 1) % len);
    update();
  });
  update();

  return el(
    "div",
    { class: "card stack", "data-demo": "tamper-demo" },
    el("div", { class: "row" }, el("strong", undefined, "Interactive 1-Bit Tamper Simulator"), createBadge("info", "100% Local")),
    el(
      "div",
      { class: "grid-2" },
      el("div", { class: "field" }, el("label", { for: "help-demo-tamper-text" }, "Sample Payload Text"), textInput),
      el("div", { class: "field" }, el("label", { for: "help-demo-tamper-idx" }, "Byte Index to Flip"), indexInput),
    ),
    el("div", { class: "row" }, flipBtn),
    output,
  );
}

function renderFingerprintDemoWidget(): HTMLElement {
  const defaultFp = "A1B2-C3D4-E5F6-0123-4567-89AB-CDEF-1122";
  const fpAInput = el("input", {
    id: "help-demo-fp-a",
    type: "text",
    class: "input mono",
    value: defaultFp,
    autocomplete: "off",
    spellcheck: "false",
  });
  const fpBInput = el("input", {
    id: "help-demo-fp-b",
    type: "text",
    class: "input mono",
    value: defaultFp,
    autocomplete: "off",
    spellcheck: "false",
  });

  const swapBtn = el("button", { type: "button", class: "btn" }, "Simulate 1-Char Substitution");
  const resetBtn = el("button", { type: "button", class: "btn" }, "Reset Matching Pair");
  const output = el("div", { class: "stack", role: "status", "aria-live": "polite" });

  const update = (): void => {
    const res = simulateFingerprintComparisonDemo(fpAInput.value, fpBInput.value);
    clearChildren(output);

    const badgeKind = res.verdict === "match" ? "ok" : res.verdict === "mismatch" ? "error" : "warn";
    const badgeLabel =
      res.verdict === "match"
        ? "EXACT MATCH"
        : res.verdict === "mismatch"
          ? `MISMATCH (${res.diffCount} diff)`
          : "INCOMPLETE";

    const detailText =
      res.diffIndices.length > 0
        ? `${res.explanation} Differing character index(es): ${res.diffIndices.join(", ")}.`
        : res.explanation;

    output.appendChild(el("div", { class: "row" }, createBadge(badgeKind, badgeLabel)));
    output.appendChild(createNotice(badgeKind, "Comparison Result", detailText, { live: false }));
  };

  fpAInput.addEventListener("input", update);
  fpBInput.addEventListener("input", update);
  swapBtn.addEventListener("click", () => {
    fpBInput.value = "A1B2-C3D4-E5F6-0123-4567-89AB-CDEF-1123";
    update();
  });
  resetBtn.addEventListener("click", () => {
    fpAInput.value = defaultFp;
    fpBInput.value = defaultFp;
    update();
  });
  update();

  return el(
    "div",
    { class: "card stack", "data-demo": "fingerprint-demo" },
    el("div", { class: "row" }, el("strong", undefined, "Interactive Fingerprint Comparator"), createBadge("info", "100% Local")),
    el("div", { class: "field" }, el("label", { for: "help-demo-fp-a" }, "Expected Out-of-Band Fingerprint"), fpAInput),
    el("div", { class: "field" }, el("label", { for: "help-demo-fp-b" }, "Received Key Fingerprint"), fpBInput),
    el("div", { class: "row" }, swapBtn, resetBtn),
    output,
  );
}

function renderDemoWidget(demoId: HelpDemoId): HTMLElement {
  switch (demoId) {
    case "capacity-calc":
      return renderCapacityCalcWidget();
    case "tamper-demo":
      return renderTamperDemoWidget();
    case "fingerprint-demo":
      return renderFingerprintDemoWidget();
  }
}

export function renderHelpView(session: AppSession): HTMLElement {
  const root = el("div", { class: "stack" });

  const faqJumpBtn = el("button", { type: "button", class: "btn" }, "Jump to FAQ");

  const viewHeader = el(
    "div",
    { class: "view-header" },
    el(
      "div",
      undefined,
      el("h2", undefined, "Offline Help & Documentation"),
      el(
        "p",
        { class: "muted small" },
        "26 offline topics covering GENV v1/v2 deniable envelopes, offline expiration, PNG/BMP/JPEG carriers, metadata profiles, Tor & I2P, local SVG diagrams, and interactive simulators — zero network requests.",
      ),
    ),
    faqJumpBtn,
  );

  // Mandatory prominent limitation disclosure at top of Help view
  const limitationsBanner = createNotice(
    "warn",
    "Important Security & Anonymity Disclosure",
    HELP_LIMITATIONS_STATEMENT,
    { live: false },
  );

  // Search + Collapsible Sticky TOC (collapsed by default on mobile <= 860px)
  const isCompactViewport = (): boolean =>
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(max-width: 860px)").matches;

  const searchInput = el("input", {
    id: "help-topic-search",
    type: "search",
    class: "input",
    placeholder: "Search 26 offline topics (decoy, expiry, jpeg, i2p...)",
    autocomplete: "off",
    spellcheck: "false",
  });
  const searchCountEl = el("div", {
    class: "small muted",
    role: "status",
    "aria-live": "polite",
  });
  const tocList = el("ul", { class: "help-toc-list" });
  const tocSummary = el(
    "summary",
    { class: "help-toc-summary" },
    `Table of Contents (${HELP_TOPICS.length} Topics)`,
  );
  const tocDetails = el(
    "details",
    {
      class: "help-toc-details",
      open: !isCompactViewport(),
    },
    tocSummary,
    tocList,
  );
  const tocAside = el(
    "aside",
    { class: "help-toc stack", "aria-label": "Help table of contents" },
    el("div", { class: "field" }, el("label", { for: "help-topic-search" }, "Search Help Offline"), searchInput),
    searchCountEl,
    tocDetails,
  );

  const topicsContainer = el("div", { class: "stack" });
  const sectionMap = new Map<string, HTMLElement>();
  const emptyNotice = el("div", { class: "card stack", hidden: true });
  const clearSearchBtn = el("button", { type: "button", class: "btn" }, "Show All 26 Topics");
  emptyNotice.appendChild(el("p", undefined, "No help topics matched your search query."));
  emptyNotice.appendChild(el("div", { class: "row" }, clearSearchBtn));

  const renderFilter = (query: string): void => {
    const matches = searchHelpTopics(query);
    const matchIds = new Set<string>(matches.map((t) => t.id));

    searchCountEl.textContent = `Showing ${matches.length} of ${HELP_TOPICS.length} topics`;
    tocSummary.textContent =
      query.trim().length > 0
        ? `Table of Contents (${matches.length} of ${HELP_TOPICS.length} matching)`
        : `Table of Contents (${HELP_TOPICS.length} Topics)`;
    if (query.trim().length > 0) {
      tocDetails.open = true;
    }

    clearChildren(tocList);
    for (const topic of matches) {
      const btn = el(
        "button",
        {
          type: "button",
          class: "help-toc-btn",
          "data-help-jump": topic.id,
        },
        `${topic.number}. ${topic.title}`,
      );
      btn.addEventListener("click", () => {
        if (isCompactViewport()) {
          tocDetails.open = false;
        }
        jumpToTopic(topic.id);
      });
      tocList.appendChild(el("li", undefined, btn));
    }

    for (const [id, section] of sectionMap.entries()) {
      section.hidden = !matchIds.has(id);
    }

    emptyNotice.hidden = matches.length > 0;
  };

  const jumpToTopic = (topicId: string): void => {
    const target = sectionMap.get(topicId);
    if (!target) return;
    if (target.hidden && searchInput.value.length > 0) {
      searchInput.value = "";
      renderFilter("");
    }
    if (typeof target.scrollIntoView === "function") {
      const reducedMotion =
        typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      target.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
    }
    target.focus({ preventScroll: true });
  };

  const topicById = new Map<string, HelpTopic>(HELP_TOPICS.map((t) => [t.id, t]));

  for (const topic of HELP_TOPICS) {
    const headingId = `${topic.id}-heading`;
    const section = el("section", {
      id: topic.id,
      class: "card help-section stack",
      tabindex: "-1",
      "aria-labelledby": headingId,
    });

    section.appendChild(
      el(
        "div",
        { class: "card-title-row" },
        el("h3", { id: headingId }, `${topic.number}. ${topic.title}`),
        createBadge("info", CATEGORY_LABELS[topic.category]),
      ),
    );

    section.appendChild(el("p", { class: "muted" }, topic.summary));

    for (const para of topic.paragraphs) {
      section.appendChild(el("p", undefined, para));
    }

    if (topic.diagramId) {
      section.appendChild(renderDiagramSvg(getHelpDiagram(topic.diagramId)));
    }

    if (topic.steps.length > 0) {
      const ol = el("ol");
      for (const step of topic.steps) {
        ol.appendChild(el("li", undefined, step));
      }
      section.appendChild(el("div", { class: "stack" }, el("strong", undefined, "Step-by-step"), ol));
    }

    if (topic.takeaways.length > 0) {
      const ul = el("ul");
      for (const item of topic.takeaways) {
        ul.appendChild(el("li", undefined, item));
      }
      section.appendChild(el("div", { class: "stack" }, el("strong", undefined, "Key Points"), ul));
    }

    if (topic.demoId) {
      section.appendChild(renderDemoWidget(topic.demoId));
    }

    if (topic.relatedIds && topic.relatedIds.length > 0) {
      const relatedRow = el("div", { class: "row" }, el("span", { class: "small muted" }, "Related:"));
      for (const relId of topic.relatedIds) {
        const relTopic = topicById.get(relId);
        if (!relTopic) continue;
        const btn = el("button", { type: "button", class: "btn" }, `${relTopic.number}. ${relTopic.title}`);
        btn.addEventListener("click", () => jumpToTopic(relTopic.id));
        relatedRow.appendChild(btn);
      }
      section.appendChild(relatedRow);
    }

    sectionMap.set(topic.id, section);
    topicsContainer.appendChild(section);
  }

  topicsContainer.appendChild(emptyNotice);

  searchInput.addEventListener("input", () => {
    renderFilter(searchInput.value);
  });

  clearSearchBtn.addEventListener("click", () => {
    searchInput.value = "";
    renderFilter("");
    searchInput.focus();
  });

  faqJumpBtn.addEventListener("click", () => jumpToTopic("help-faq"));

  renderFilter("");

  const layout = el("div", { class: "help-layout" }, tocAside, topicsContainer);
  root.appendChild(viewHeader);
  root.appendChild(limitationsBanner);
  root.appendChild(layout);

  // Consume any pending in-memory help anchor (zero URL hash mutation) after mount.
  const pendingAnchor = session.consumeHelpAnchor();
  if (pendingAnchor) {
    queueMicrotask(() => {
      if (root.isConnected) {
        jumpToTopic(pendingAnchor);
      } else if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => jumpToTopic(pendingAnchor));
      } else {
        jumpToTopic(pendingAnchor);
      }
    });
  }

  return root;
}
