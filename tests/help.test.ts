import { describe, expect, it } from "vitest";

import {
  calculateCarrierCapacityDemo,
  findHelpTopic,
  getHelpDiagram,
  HELP_DIAGRAM_IDS,
  HELP_DIAGRAMS,
  HELP_LIMITATIONS_STATEMENT,
  HELP_TOPIC_IDS,
  HELP_TOPICS,
  searchHelpTopics,
  simulateBitFlipDemo,
  simulateFingerprintComparisonDemo,
  type HelpTopicId,
} from "../src/help/index.js";

const EXPECTED_FROZEN_TOPIC_IDS: readonly HelpTopicId[] = [
  "help-what-is",
  "help-encryption",
  "help-steganography",
  "help-encrypt-file",
  "help-decrypt-envelope",
  "help-hide-in-image",
  "help-extract-image",
  "help-ghostpay-create",
  "help-ghostpay-open",
  "help-verify",
  "help-passwords",
  "help-recipient-keys",
  "help-fingerprints",
  "help-size-capacity",
  "help-formats",
  "help-recompression",
  "help-metadata",
  "help-tor",
  "help-offline",
  "help-session-clear",
  "help-recovery",
  "help-errors",
  "help-troubleshooting",
  "help-browsers",
  "help-limitations",
  "help-faq",
];

describe("Offline 26-topic Help knowledge base (PR-030)", () => {
  it("contains all 26 frozen anchor IDs in exact specification order with rich offline guidance", () => {
    expect(HELP_TOPICS).toHaveLength(26);
    expect(HELP_TOPIC_IDS).toEqual(EXPECTED_FROZEN_TOPIC_IDS);

    HELP_TOPICS.forEach((topic, idx) => {
      expect(topic.number).toBe(idx + 1);
      expect(topic.title.trim().length).toBeGreaterThan(5);
      expect(topic.summary.trim().length).toBeGreaterThan(20);
      expect(topic.uiContext.trim().length).toBeGreaterThan(3);
      expect(topic.paragraphs.length).toBeGreaterThanOrEqual(2);
      expect(topic.steps.length).toBeGreaterThanOrEqual(2);
      expect(topic.takeaways.length).toBeGreaterThanOrEqual(2);
      expect(findHelpTopic(topic.id)).toBe(topic);

      if (topic.relatedIds) {
        for (const rel of topic.relatedIds) {
          expect(findHelpTopic(rel)).toBeDefined();
        }
      }
    });
  });

  it("exposes mandatory explicit anonymity, undetectability, and compromised-device disclaimer", () => {
    const lower = HELP_LIMITATIONS_STATEMENT.toLowerCase();
    expect(lower).toContain("does not guarantee anonymity");
    expect(lower).toContain("undetectability");
    expect(lower).toContain("compromised browser");
    expect(lower).toContain("malicious extension");
    expect(lower).toContain("compromised operating system");
    expect(lower).toContain("maliciously served website");

    const limitationsTopic = findHelpTopic("help-limitations");
    expect(limitationsTopic).toBeDefined();
    expect(limitationsTopic?.paragraphs.join(" ")).toContain(HELP_LIMITATIONS_STATEMENT);
  });

  it("contains zero external http(s):// URLs or inline HTML tags across all topics and diagrams", () => {
    const httpRe = /https?:\/\//i;
    const htmlTagRe = /<(?:script|iframe|img|svg|a|div|span)\b/i;

    expect(httpRe.test(HELP_LIMITATIONS_STATEMENT)).toBe(false);

    for (const topic of HELP_TOPICS) {
      const allText = [
        topic.title,
        topic.summary,
        topic.uiContext,
        ...topic.paragraphs,
        ...topic.steps,
        ...topic.takeaways,
      ].join("\n");
      expect(httpRe.test(allText)).toBe(false);
      expect(htmlTagRe.test(allText)).toBe(false);
    }

    for (const id of HELP_DIAGRAM_IDS) {
      const diagram = getHelpDiagram(id);
      const serialized = JSON.stringify(diagram);
      expect(httpRe.test(serialized)).toBe(false);
      expect(htmlTagRe.test(serialized)).toBe(false);
    }
  });

  it("supports offline case-insensitive keyword search across topics (v1 & v2)", () => {
    expect(searchHelpTopics("")).toHaveLength(26);
    const torHits = searchHelpTopics("tor safer");
    expect(torHits.some((t) => t.id === "help-tor")).toBe(true);
    const gpHits = searchHelpTopics("ghostpay pinned signer");
    expect(gpHits.some((t) => t.id === "help-ghostpay-open")).toBe(true);
    const decoyHits = searchHelpTopics("decoy compartment");
    expect(decoyHits.some((t) => t.id === "help-encryption")).toBe(true);
    const expiryHits = searchHelpTopics("device-bound");
    expect(expiryHits.some((t) => t.id === "help-encrypt-file")).toBe(true);
    const jpegHits = searchHelpTopics("gej1 dct");
    expect(jpegHits.some((t) => t.id === "help-steganography")).toBe(true);
    const metaHits = searchHelpTopics("anti-fabrication");
    expect(metaHits.some((t) => t.id === "help-metadata")).toBe(true);
    const i2pHits = searchHelpTopics("i2p constant-time");
    expect(i2pHits.some((t) => t.id === "help-tor")).toBe(true);
    const extractHits = searchHelpTopics("extract.html");
    expect(extractHits.some((t) => t.id === "help-offline")).toBe(true);
    expect(searchHelpTopics("xyznonexistenttoken999")).toHaveLength(0);
  });

  it("includes required v2 honesty disclosures across encryption, expiration, carriers, metadata, I2P, errors, and audit status", () => {
    const topicText = (id: HelpTopicId): string => {
      const t = findHelpTopic(id);
      expect(t).toBeDefined();
      return [t!.title, t!.summary, ...t!.paragraphs, ...t!.steps, ...t!.takeaways].join(" ").toLowerCase();
    };

    // Deniable encryption (GENV v2) honest boundaries
    const enc = topicText("help-encryption");
    expect(enc).toContain("aes-256-gcm");
    expect(enc).toContain("xchacha20-poly1305");
    expect(enc).toContain("genv v2");
    expect(enc).toContain("not veracrypt-equivalent");
    expect(enc).toContain("decoy");

    // Offline expiration best-effort & portable vs device-bound tradeoffs
    const encryptFile = topicText("help-encrypt-file");
    expect(encryptFile).toContain("password-portable");
    expect(encryptFile).toContain("device-bound");
    expect(encryptFile).toContain("session-only");
    expect(encryptFile).toContain("best-effort");

    // PNG + BMP + JPEG DCT steganography & pre-embed resize/crop
    const stego = topicText("help-steganography");
    expect(stego).toContain("png");
    expect(stego).toContain("bmp");
    expect(stego).toContain("jpeg");
    expect(stego).toContain("gej1");
    expect(stego).toContain("ges1");

    // 35 Metadata profiles + anti-fabrication policy
    const meta = topicText("help-metadata");
    expect(meta).toContain("35");
    expect(meta).toContain("strip-all");
    expect(meta).toContain("c2pa");
    expect(meta).toContain("synthetic-preset");
    expect(meta).toContain("unsupported-by-format");

    // Tor Browser + I2P plain-HTTP pure-JS AES timing caveat & Tor Safer loopback guidance
    const tor = topicText("help-tor");
    expect(tor).toContain(".i2p");
    expect(tor).toContain("not hardware constant-time");
    expect(tor).toContain("xchacha20-poly1305");
    expect(tor).toContain("socks");
    expect(tor).toContain(".onion");
    expect(tor).toContain("air-gapped browser");

    // Standalone extractor extract.html & air-gapped loopback guidance in offline guide
    const offline = topicText("help-offline");
    expect(offline).toContain("extract.html");
    expect(offline).toContain("sha256sums.txt");
    expect(offline).toContain("air-gapped browser");
    expect(offline).toContain("tor browser safer");

    // Topic 8 GhostPay Create/Open carrier alignment
    const gpCreate = topicText("help-ghostpay-create");
    expect(gpCreate).toContain("concealed png");
    expect(gpCreate).toContain("main create view");
    expect(gpCreate).toContain("ghostpay open");

    // All 13 error codes including v2 ENVELOPE_EXPIRED & STORAGE_UNAVAILABLE
    const errs = topicText("help-errors");
    expect(errs).toContain("envelope_expired");
    expect(errs).toContain("storage_unavailable");

    // Explicit limitations + independent external professional audit blocker
    const lim = topicText("help-limitations");
    expect(lim).toContain("not veracrypt-equivalent");
    expect(lim).toContain("best-effort");
    expect(lim).toContain("not yet completed an independent external professional");

    // Dist-bundle safety: zero forbidden browser-storage/DOM identifiers in prose
    const forbiddenDistRe = /\b(?:localStorage|sessionStorage|indexedDB|serviceWorker|BroadcastChannel|SharedWorker|getImageData|StorageEvent|innerHTML|outerHTML)\b/;
    for (const topic of HELP_TOPICS) {
      const joined = [topic.title, topic.summary, ...topic.paragraphs, ...topic.steps, ...topic.takeaways].join("\n");
      expect(forbiddenDistRe.test(joined)).toBe(false);
    }
  });
});

describe("Offline Help structured SVG diagrams", () => {
  it("provides all 4 well-formed structured SVG descriptors mapped to topics", () => {
    expect(HELP_DIAGRAM_IDS).toEqual([
      "encryption-flow",
      "stego-layers",
      "ghostpay-boundary",
      "tor-offline-trust",
    ]);

    for (const id of HELP_DIAGRAM_IDS) {
      const d = HELP_DIAGRAMS[id];
      expect(d.id).toBe(id);
      expect(d.width).toBeGreaterThan(0);
      expect(d.height).toBeGreaterThan(0);
      expect(d.viewBox).toBe(`0 0 ${d.width} ${d.height}`);
      expect(d.ariaLabel.length).toBeGreaterThan(20);
      expect(d.caption.length).toBeGreaterThan(20);
      expect(d.elements.length).toBeGreaterThan(5);
      expect(HELP_TOPICS.some((t) => t.diagramId === id)).toBe(true);
    }
  });

  it("accurately reflects v2 opt-in storage, GENV v1/v2 AEAD, and PNG/BMP/JPEG carrier defaults (RT-08)", () => {
    const serializeDiagram = (id: (typeof HELP_DIAGRAM_IDS)[number]): string =>
      JSON.stringify(getHelpDiagram(id));

    const torDiagram = serializeDiagram("tor-offline-trust");
    const torLower = torDiagram.toLowerCase();
    expect(torLower).not.toContain("zero persistent browser storage");
    expect(torLower).not.toContain("zero persistent storage");
    expect(torDiagram).toContain("Zero storage writes by default (opt-in policy)");

    const encDiagram = serializeDiagram("encryption-flow");
    expect(encDiagram).toContain(".genv v1/v2");
    expect(encDiagram).toContain("AES-256-GCM / XChaCha20");

    const stegoDiagram = serializeDiagram("stego-layers");
    expect(stegoDiagram).toContain("PNG");
    expect(stegoDiagram).toContain("BMP");
    expect(stegoDiagram).toContain("JPEG");
    expect(stegoDiagram).toContain("Default strip-all metadata (opt-in safe profiles)");

    const forbiddenDistRe = /\b(?:localStorage|sessionStorage|indexedDB|serviceWorker|BroadcastChannel|SharedWorker|getImageData|StorageEvent|innerHTML|outerHTML)\b/;
    for (const id of HELP_DIAGRAM_IDS) {
      expect(forbiddenDistRe.test(serializeDiagram(id))).toBe(false);
    }
  });
});

describe("Offline Help local interactive demos", () => {
  it("calculates exact GES1 PNG carrier capacity", () => {
    // 100 x 100 = 10,000 opaque pixels -> floor((10000 - 32) * 3 * 1 / 8) = 3,738 B
    const c1 = calculateCarrierCapacityDemo(100, 100, 100, 1);
    expect(c1.opaquePixels).toBe(10_000);
    expect(c1.maxPayloadBytes).toBe(3_738);
    expect(c1.exceedsAppPixelCap).toBe(false);

    // 2-bit doubles capacity: floor((10000 - 32) * 3 * 2 / 8) = 7,476 B
    const c2 = calculateCarrierCapacityDemo(100, 100, 100, 2);
    expect(c2.maxPayloadBytes).toBe(7_476);

    // 50% opacity cuts eligible pixels in half: floor((5000 - 32) * 3 * 1 / 8) = 1,863 B
    const half = calculateCarrierCapacityDemo(100, 100, 50, 1);
    expect(half.opaquePixels).toBe(5_000);
    expect(half.maxPayloadBytes).toBe(1_863);

    // Max 16 Mpx ceiling exact numbers from PRODUCT_SPEC.md §3.1
    const max1 = calculateCarrierCapacityDemo(4000, 4000, 100, 1);
    expect(max1.maxPayloadBytes).toBe(5_999_988);
    expect(max1.exceedsAppPixelCap).toBe(false);
    const max2 = calculateCarrierCapacityDemo(4000, 4000, 100, 2);
    expect(max2.maxPayloadBytes).toBe(11_999_976);

    // Tiny image (<= 32 opaque pixels) -> 0 bytes
    expect(calculateCarrierCapacityDemo(4, 8, 100, 1).maxPayloadBytes).toBe(0);

    // Exceeds 16 Mpx cap -> flagged clearly
    expect(calculateCarrierCapacityDemo(8192, 8192, 100, 1).exceedsAppPixelCap).toBe(true);
  });

  it("simulates single-bit tamper detection blocking plaintext release", () => {
    const res = simulateBitFlipDemo("Secret envelope payload", 5);
    expect(res.bitFlipped).toBe(true);
    expect(res.flippedByteIndex).toBe(5);
    expect(res.originalByteHex).not.toBe(res.mutatedByteHex);
    expect(res.originalChecksumHex).not.toBe(res.mutatedChecksumHex);
    expect(res.checksumMatches).toBe(false);
    expect(res.plaintextReleased).toBe(false);
    expect(res.errorCode).toBe("AUTHENTICATION_FAILED");

    // Empty message handled safely without throwing
    const empty = simulateBitFlipDemo("", 0);
    expect(empty.bitFlipped).toBe(false);
    expect(empty.originalLength).toBe(0);
  });

  it("simulates strict out-of-band fingerprint comparison catching single-character substitution", () => {
    const fp = "A1B2-C3D4-E5F6-0123-4567-89AB-CDEF-1357";
    const match = simulateFingerprintComparisonDemo(` ${fp.toLowerCase()} `, fp);
    expect(match.exactMatch).toBe(true);
    expect(match.isValidFormatA).toBe(true);
    expect(match.isValidFormatB).toBe(true);
    expect(match.diffCount).toBe(0);
    expect(match.verdict).toBe("match");

    // Single hex char substitution
    const forged = "A1B2-C3D4-E5F6-0123-4567-89AB-CDEF-1358";
    const mismatch = simulateFingerprintComparisonDemo(fp, forged);
    expect(mismatch.exactMatch).toBe(false);
    expect(mismatch.diffCount).toBe(1);
    expect(mismatch.diffIndices).toEqual([fp.length - 1]);
    expect(mismatch.verdict).toBe("mismatch");

    const incomplete = simulateFingerprintComparisonDemo(fp, "");
    expect(incomplete.verdict).toBe("incomplete");
    expect(incomplete.exactMatch).toBe(false);
  });
});
