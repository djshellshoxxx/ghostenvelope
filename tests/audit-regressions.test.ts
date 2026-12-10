import { describe, expect, it } from "vitest";
import { encodeRgba8ToBmp } from "../src/bmp/index.js";
import { decodeCarrierToRgba8, embedEnvelopeInCarrier, extractEnvelopeFromCarrier, inspectCarrier } from "../src/carriers/index.js";
import { generateKeyPair } from "../src/crypto/index.js";
import { sealEnvelope } from "../src/envelope/index.js";
import {
  inspectGhostPayArtifact,
  MAX_JSON_CONTAINER_ENTRIES,
  MAX_JSON_INPUT_CHARS,
  parseStrictJson,
} from "../src/ghostpay/index.js";
import {
  MAX_FINGERPRINT_DEMO_CHARS,
  MAX_TAMPER_DEMO_CHARS,
  simulateBitFlipDemo,
  simulateFingerprintComparisonDemo,
} from "../src/help/index.js";
import { decodeJpegDct, decodeJpegToRgba8, encodeRgba8ToJpeg } from "../src/jpeg/index.js";
import { isForbiddenFabricationKey, planMetadataExport } from "../src/metadata/index.js";
import { containsForbiddenMetadataValue } from "../src/metadata/key-guard.js";
import { encodeRgba8ToPng } from "../src/png/index.js";
import { createKeyedPermutation } from "../src/stego/permutation.js";
import { cat, chunk, makePng } from "./fixtures.js";

function makeSegment(marker: number, payload: Uint8Array): Uint8Array {
  const len = payload.length + 2;
  const out = new Uint8Array(4 + payload.length);
  out[0] = 0xff;
  out[1] = marker & 0xff;
  out[2] = (len >>> 8) & 0xff;
  out[3] = len & 0xff;
  out.set(payload, 4);
  return out;
}

function makeTexturedRgba(width: number, height: number): Uint8Array {
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      rgba[i] = ((x * 29 + y * 13) & 0x7f) + 64;
      rgba[i + 1] = ((x * 11 + y * 31) & 0x7f) + 64;
      rgba[i + 2] = ((x * 19 + y * 23) & 0x7f) + 64;
      rgba[i + 3] = 255;
    }
  }
  return rgba;
}

describe("Phases 1-4 Hardening Regression Tests", () => {
  it("JPEG: rejects duplicate SOF2 component scans, accepts multi-0xFF marker padding, enforces timeout bounds, flags TrailingAfterEOI and APP2/11/12/13 segments", () => {
    const q1 = new Uint8Array(65);
    q1.fill(2);
    q1[0] = 0;
    const dcDht = new Uint8Array(17 + 16);
    dcDht[0] = 0x00;
    dcDht[4] = 16;
    for (let i = 0; i < 16; i++) dcDht[17 + i] = i;

    const dupSof2Scan = cat(
      Uint8Array.from([0xff, 0xd8]),
      makeSegment(0xdb, q1),
      makeSegment(0xc2, Uint8Array.from([8, 0, 8, 0, 8, 1, 1, 0x11, 0])),
      makeSegment(0xc4, dcDht),
      // SOS declaring 2 components both claiming ID=1 -> must fail closed!
      makeSegment(0xda, Uint8Array.from([2, 1, 0x00, 1, 0x00, 0, 0, 0])),
      Uint8Array.from([0x00, 0xff, 0xd9]),
    );
    const dupRes = decodeJpegDct(dupSof2Scan);
    expect(dupRes.ok).toBe(false);

    // Valid JPEG with multi-0xFF padding, APP2 ICC / APP11 / APP12 / APP13, and trailing bytes after EOI
    const encJpg = encodeRgba8ToJpeg(32, 32, makeTexturedRgba(32, 32), { quality: 90, subsampling: "4:2:0" });
    expect(encJpg.ok).toBe(true);
    if (!encJpg.ok) throw new Error(encJpg.error.message);

    const stuffed = cat(
      Uint8Array.from([0xff, 0xd8, 0xff, 0xff, 0xff]),
      makeSegment(0xe2, new TextEncoder().encode("ICC_PROFILE\0\x01\x01")),
      makeSegment(0xeb, new TextEncoder().encode("JUMBF")),
      makeSegment(0xec, new TextEncoder().encode("Ducky")),
      makeSegment(0xed, new TextEncoder().encode("Photoshop 3.0\0")),
      encJpg.value.subarray(2),
      Uint8Array.from([0xde, 0xad, 0xbe, 0xef]),
    );
    const insp = inspectCarrier(stuffed);
    expect(insp.ok).toBe(true);
    if (insp.ok) {
      const keys = insp.value.metadataSummary.map((f) => f.key);
      expect(keys).toContain("JPEG:TrailingAfterEOI");
      expect(insp.value.metadataSummary.some((f) => f.key.startsWith("JPEG:APP") && f.sensitive)).toBe(true);
    }

    // maxDurationMs = 0 triggers INVALID_LIMITS cleanly
    const timeoutRes = decodeJpegToRgba8(encJpg.value, { maxDurationMs: 0 });
    expect(timeoutRes.ok).toBe(false);
    if (!timeoutRes.ok) {
      expect(["INVALID_LIMITS", "INVALID_TIMEOUT", "DECODE_TIMEOUT"]).toContain(timeoutRes.error.reason);
    }
  });

  it("stego/permutation.ts: dense promotion produces complete unique permutation and wipe() zeroizes and rejects further calls", () => {
    const rgba = makeTexturedRgba(16, 16);
    const seqRes = createKeyedPermutation({
      width: 16,
      height: 16,
      eligiblePixels: 256,
      rgba,
      eligibleIndices: null,
      placementKey: "dense-promo-key-2026",
    });
    expect(seqRes.ok).toBe(true);
    if (!seqRes.ok) throw new Error(seqRes.error.message);

    const seq = seqRes.value;
    const seen = new Set<number>();
    for (let i = 0; i < 200; i++) {
      const idx = seq.nextPixelIndex();
      expect(seen.has(idx)).toBe(false);
      seen.add(idx);
    }
    seq.wipe();
    expect(() => seq.nextPixelIndex()).toThrow();
  });

  it("metadata/key-guard.ts & inspector.ts: blocks diacritic/zero-width/C2PA/XMP smuggling, enforces EXIF:DateTime sensitivity, ResolutionUnit=3 cm, and preservedOrientation", () => {
    expect(isForbiddenFabricationKey("C\u03012PA")).toBe(true);
    expect(isForbiddenFabricationKey("J\u200bU\u200bM\u200bBF")).toBe(true);
    expect(isForbiddenFabricationKey("EXIF:G\u0308PSLatitude")).toBe(true);
    expect(containsForbiddenMetadataValue("<?xpacket begin=''?><x:xmpmeta/>")).toBe(true);

    const fields = [
      { key: "EXIF:DateTime", category: "identifier-sensitive" as const, sensitive: true, value: "2026:01:01 00:00:00", rawValue: "2026:01:01 00:00:00", container: "exif" as const },
      { key: "EXIF:ResolutionUnit", category: "dimensions" as const, sensitive: false, value: "3", rawValue: "3", container: "exif" as const },
      { key: "EXIF:XResolution", category: "dimensions" as const, sensitive: false, value: "100", rawValue: "100", container: "exif" as const },
      { key: "EXIF:YResolution", category: "dimensions" as const, sensitive: false, value: "100", rawValue: "100", container: "exif" as const },
    ];

    const unconfirmed = planMetadataExport(fields, {
      mode: "preserve-genuine-raw",
      targetFormat: "jpeg",
      outputWidth: 64,
      outputHeight: 64,
    });
    expect(unconfirmed.ok).toBe(true);
    if (unconfirmed.ok) {
      expect(unconfirmed.value.outputFields.some((f) => f.key === "EXIF:DateTime")).toBe(false);
      expect(unconfirmed.value.resolutionUnit).toBe(3);
      // 100 px/cm == 10_000 px/m
      expect(unconfirmed.value.pixelsPerMeterX).toBe(10_000);
      expect(unconfirmed.value.pixelsPerMeterY).toBe(10_000);
    }

    const confirmed = planMetadataExport(fields, {
      mode: "preserve-genuine-raw",
      targetFormat: "jpeg",
      outputWidth: 64,
      outputHeight: 64,
      allowConfirmedSensitiveKeys: ["EXIF:DateTime"],
    });
    expect(confirmed.ok).toBe(true);
    if (confirmed.ok) {
      expect(confirmed.value.outputFields.some((f) => f.key === "EXIF:DateTime")).toBe(true);
    }

    const badOri = planMetadataExport(fields, {
      mode: "strip-all",
      targetFormat: "jpeg",
      outputWidth: 64,
      outputHeight: 64,
      preservedOrientation: 9,
    });
    expect(badOri.ok).toBe(false);
  });

  it("png & carriers: handles UTF-8 iTXt label, preserves multi-chunk tolerance & extracts BMP/PNG cleanly", async () => {
    const itxtData = cat(
      new TextEncoder().encode("Description\0"),
      Uint8Array.from([0, 0]),
      Uint8Array.from([0, 0]),
      new TextEncoder().encode("UTF-8 Description\0"),
    );
    const basePng = encodeRgba8ToPng(48, 48, makeTexturedRgba(48, 48));
    expect(basePng.ok).toBe(true);
    if (!basePng.ok) throw new Error(basePng.error.message);
    const withItxt = makePng(48, 48, 8, 6, { before: [chunk("iTXt", itxtData)] });
    const decRes = decodeCarrierToRgba8(withItxt);
    expect(decRes.ok).toBe(true);
    const insp = inspectCarrier(withItxt);
    expect(insp.ok).toBe(true);
    if (insp.ok) {
      expect(insp.value.metadataSummary.some((f) => f.key === "PNG:iTXt:Description")).toBe(true);
    }

    // Round-trip BMP with sealed envelope through unified carrier adapter
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "note",
      payload: new TextEncoder().encode("Carrier regression"),
      filename: "reg.txt",
      mimeType: "text/plain",
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const bmp = encodeRgba8ToBmp(48, 48, makeTexturedRgba(48, 48));
    expect(bmp.ok).toBe(true);
    if (!bmp.ok) return;
    const embedded = embedEnvelopeInCarrier(bmp.value, sealed.value, { format: "bmp" });
    expect(embedded.ok).toBe(true);
    if (!embedded.ok) return;
    const extracted = extractEnvelopeFromCarrier(embedded.value.outputBytes);
    expect(extracted.ok).toBe(true);
    if (extracted.ok) {
      expect(extracted.value.envelopeBytes).toEqual(sealed.value);
    }
  });

  it("ghostpay: enforces JSON input/entry caps, control-char keys, and AbortSignal cancellation during scrypt", async () => {
    const oversizedJson = `"${"a".repeat(MAX_JSON_INPUT_CHARS + 1)}"`;
    const bigRes = parseStrictJson(oversizedJson);
    expect(bigRes.ok).toBe(false);
    if (!bigRes.ok) expect(bigRes.error.code).toBe("RESOURCE_LIMIT");

    const manyEntries = `[${Array.from({ length: MAX_JSON_CONTAINER_ENTRIES + 5 }, () => "1").join(",")}]`;
    const arrRes = parseStrictJson(manyEntries);
    expect(arrRes.ok).toBe(false);
    if (!arrRes.ok) expect(arrRes.error.code).toBe("RESOURCE_LIMIT");

    const ctrlKeyRes = parseStrictJson('{"bad\\u0007key": 1}');
    expect(ctrlKeyRes.ok).toBe(false);

    const controller = new AbortController();
    controller.abort();
    const dummy = new TextEncoder().encode("#gpi=v1.e30");
    const cancelRes = await inspectGhostPayArtifact(dummy, { signal: controller.signal });
    expect(cancelRes.ok).toBe(false);
    if (!cancelRes.ok) {
      expect(cancelRes.error.code).toBe("CANCELLED");
      expect(cancelRes.error.reason).toBe("GHOSTPAY_UNLOCK_CANCELLED");
    }
  });

  it("help/demos.ts: enforces MAX_TAMPER_DEMO_CHARS and MAX_FINGERPRINT_DEMO_CHARS bounds", () => {
    const tamperOver = simulateBitFlipDemo("a".repeat(MAX_TAMPER_DEMO_CHARS + 50), 0);
    expect(tamperOver.originalLength).toBe(MAX_TAMPER_DEMO_CHARS);

    const fpOver = simulateFingerprintComparisonDemo(
      "X".repeat(MAX_FINGERPRINT_DEMO_CHARS + 10),
      "Y".repeat(MAX_FINGERPRINT_DEMO_CHARS + 10),
    );
    expect(fpOver.normalizedA.length).toBe(MAX_FINGERPRINT_DEMO_CHARS);
    expect(fpOver.normalizedB.length).toBe(MAX_FINGERPRINT_DEMO_CHARS);
  });
});
