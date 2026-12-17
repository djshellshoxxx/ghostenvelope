/**
 * Full Playwright Real-Browser Qualification Suite for GhostEnvelope v2 (Phases 13–15).
 *
 * Verifies across Chromium, Firefox, and WebKit (`E2E_BROWSERS=all`):
 *  1. Browser engine & UA telemetry logging for COMPATIBILITY_MATRIX.md & TEST_RESULTS.md
 *  2. Zero external network requests + full offline network-denied workflows
 *  3. Zero CSP violations, complete transitive-chunk + worker SRI, zero storage/IndexedDB/SW/cookie/URL/console secret leaks
 *  4. Default GENV v2 (AES-256-GCM) + Legacy GENV v1 (XChaCha20-Poly1305) round-trips,
 *     XSS (<svg onload>/<script>) inert preview & uniform wrong-password failure
 *  5. Deniable Dual-Compartment E2E (Confidential + Decoy): Decoy reveals decoy only with
 *     zero "Decoy"/compartment label; wrong password destroys neither; Confidential reveals
 *     confidential only; localStorage.length === 0
 *  6. PNG + BMP + JPEG Carriers + Resize + Profile + GPS-bearing Metadata Inspector
 *     (GPS flagged stripped + Non-Fabrication Notice) + Standalone extract.html
 *     (file-picker AND ClipboardEvent paste across PNG, BMP, and JPEG), plus
 *     .gekey (GEKB v1) export/inspect/unlock/HPKE decrypt, Keyed Stego (wrong-vs-right
 *     placementKey), and Multi-File GEAR archive round-trip
 *  7. Offline Expiration Policies: H1 orphan policy cleanup (unpublished purge on field
 *     edit & Clear Session vs. downloaded retention), composable expiration controls
 *     (single-use + companion time expiry), single-use device-bound, concurrent 2-tab race
 *     (at most 1 succeeds), live cross-tab revocation (#open-revoked-notice clears
 *     plaintext immediately), session-only reload expiry, Wipe All Local Policy & Keys,
 *     and Corrupted-localStorage recovery UI on Verify + extract.html
 *  8. Cross-Browser Interoperability: PNG, BMP, and JPEG GENV v2 artifacts created in
 *     Browser #1 (chromium) extracted & decrypted bit-identically in firefox and webkit
 *  9. Tor Browser Standard, Safer (WebAssembly=undefined, OffscreenCanvas=undefined,
 *     Canvas getImageData/toDataURL/toBlob throwing, offline PNG+BMP+JPEG + HPKE +
 *     mobile-tor Argon2id password + deniable dual-compartment + extract.html) & Safest
 *     (javaScriptEnabled=false <noscript> banner on BOTH index.html and extract.html)
 * 10. I2P HTTP-Only Non-Secure Context Simulation (Phase 15): nested subpath
 *     /i2p-subpath/ghostenvelope/, crypto.subtle/clipboard/locks/caches/randomUUID removed,
 *     pure-JS AES-256-GCM timing notice + one-click "Switch to XChaCha20-Poly1305" CTA,
 *     full Create & Extract on PNG + BMP (XChaCha20-Poly1305) + JPEG + device-bound policy
 *     + clipboard copy fallback verification with 0 external requests & 0 errors
 * 11. GhostPay Create -> Open -> Pinned Signer -> Bit-Exact Export, plus Open -> GhostPay
 *     single-use device-bound ephemeral handoff (no 2nd extraction, pin, bit-exact export,
 *     Clear Session wipe)
 * 12. 26-topic Offline Help (4 SVGs, zero hash mutation), Clear Session zero-leak audit,
 *     375x812 & 320x568 WCAG 2.2 AA Reflow + populated-state zero-overflow + >= 44px touch
 *     targets (.btn-help, button.chip, .help-toc-btn) on index.html + extract.html,
 *     Top-Frame clickjacking iframe guard on BOTH index.html + extract.html, and
 *     Deterministic Offline Archive extraction + SHA256SUMS + boot + offline Extract+Decrypt functional test
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

const ROOT = resolve(process.cwd());
const DIST_WEB = join(ROOT, "dist-web");
const DIST_OFFLINE = join(ROOT, "dist-offline");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".bmp": "image/bmp",
  ".txt": "text/plain; charset=utf-8",
  ".gz": "application/gzip",
  ".zip": "application/zip",
};

function startStaticServer(rootDir, mountPrefix = "/ghostenvelope") {
  const resolvedRoot = resolve(rootDir);
  return new Promise((resolvePromise) => {
    let hitCount = 0;
    const server = createServer((req, res) => {
      hitCount++;
      const rawUrl = (req.url || "/").split("?")[0];
      if (rawUrl === "/iframe-test.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(
          `<!doctype html><html><body><iframe id="ge-frame" src="${mountPrefix}/" width="800" height="600"></iframe></body></html>`,
        );
        return;
      }
      if (rawUrl === "/iframe-extract-test.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(
          `<!doctype html><html><body><iframe id="ge-extract-frame" src="${mountPrefix}/extract.html" width="800" height="600"></iframe></body></html>`,
        );
        return;
      }
      let rel = rawUrl;
      if (mountPrefix) {
        if (rel === mountPrefix) {
          rel = "/";
        } else if (rel.startsWith(mountPrefix + "/")) {
          rel = rel.slice(mountPrefix.length);
        } else {
          res.writeHead(404);
          res.end("Not found");
          return;
        }
      }
      if (rel === "/") rel = "/index.html";
      const filePath = resolve(resolvedRoot, "." + rel);
      if (!filePath.startsWith(resolvedRoot + sep) || !existsSync(filePath) || !statSync(filePath).isFile()) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const data = readFileSync(filePath);
      res.writeHead(200, {
        "Content-Type": MIME[extname(filePath)] || "application/octet-stream",
        "Cache-Control": "public, max-age=600",
      });
      res.end(data);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolvePromise({
        server,
        origin: `http://127.0.0.1:${addr.port}`,
        baseUrl: `http://127.0.0.1:${addr.port}${mountPrefix}/`,
        extractUrl: `http://127.0.0.1:${addr.port}${mountPrefix}/extract.html`,
        getHitCount: () => hitCount,
      });
    });
  });
}

function makeRichTexturedRgba(width, height, seed = 0x2468ace1) {
  const rgba = new Uint8Array(width * height * 4);
  let x = seed >>> 0;
  for (let y = 0; y < height; y++) {
    for (let px = 0; px < width; px++) {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      const i = (y * width + px) * 4;
      // Blend 4x4 block pattern (survives resize!) with fine texture for rich JPEG AC DCT coefficients
      const block = (((px >> 2) * 37) ^ ((y >> 2) * 53)) & 0x7f;
      const diag = ((px * 5 + y * 9) & 0x3f);
      rgba[i] = (block + diag + (x & 0x3f)) & 0xff;
      rgba[i + 1] = ((block * 2) + ((x >>> 8) & 0x7f)) & 0xff;
      rgba[i + 2] = ((diag * 3) + ((x >>> 16) & 0x7f)) & 0xff;
      rgba[i + 3] = 255;
    }
  }
  return rgba;
}

async function buildRealSamplePng(width = 128, height = 128) {
  const { encodeRgba8ToPng } = await import("../dist/png/index.js");
  const rgba = makeRichTexturedRgba(width, height, 0x13572468);
  const res = encodeRgba8ToPng(width, height, rgba);
  assert.equal(res.ok, true, "encodeRgba8ToPng fixture failed");
  return res.value;
}

/**
 * Build a compliant JPEG carrying a real little-endian EXIF APP1 block with Make,
 * Model, and a GPSInfo IFD pointer so the Create view Metadata Inspector flags
 * `EXIF:GPSInfo` as sensitive & stripped.
 */
async function buildGpsBearingJpeg(width = 400, height = 300) {
  const { encodeRgba8ToJpeg } = await import("../dist/jpeg/index.js");
  const { EXIF_APP1_PREFIX, EXIF_TAG } = await import("../dist/metadata/index.js");
  const { inspectCarrier } = await import("../dist/carriers/index.js");

  const u16LE = (v) => [v & 0xff, (v >>> 8) & 0xff];
  const u32LE = (v) => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
  const asciiZ = (s) => Uint8Array.from([...s].map((c) => c.charCodeAt(0)).concat([0]));

  const makeBytes = asciiZ("FieldCam Corp");
  const modelBytes = asciiZ("GPS-Pro-1");
  const align2 = (n) => (n + 1) & ~1;

  // IFD0 has 3 ascending tags: Make (0x010F), Model (0x0110), GPSInfo pointer (0x8825)
  const ifd0Offset = 8;
  const ifd0Size = 2 + 3 * 12 + 4;
  const makeOffset = align2(ifd0Offset + ifd0Size);
  const modelOffset = align2(makeOffset + makeBytes.length);
  const gpsIfdOffset = align2(modelOffset + modelBytes.length);
  const gpsIfdSize = 2 + 2 * 12 + 4;
  const totalTiffLen = align2(gpsIfdOffset + gpsIfdSize);

  const tiff = new Uint8Array(totalTiffLen);
  // Little-endian TIFF header ("II", 42, IFD0 @ 8)
  tiff[0] = 0x49;
  tiff[1] = 0x49;
  tiff.set(u16LE(42), 2);
  tiff.set(u32LE(ifd0Offset), 4);

  // IFD0 entries
  tiff.set(u16LE(3), ifd0Offset);
  let p = ifd0Offset + 2;
  // Make
  tiff.set(u16LE(EXIF_TAG.MAKE), p);
  tiff.set(u16LE(2), p + 2);
  tiff.set(u32LE(makeBytes.length), p + 4);
  tiff.set(u32LE(makeOffset), p + 8);
  p += 12;
  // Model
  tiff.set(u16LE(EXIF_TAG.MODEL), p);
  tiff.set(u16LE(2), p + 2);
  tiff.set(u32LE(modelBytes.length), p + 4);
  tiff.set(u32LE(modelOffset), p + 8);
  p += 12;
  // GPSInfo IFD pointer
  tiff.set(u16LE(EXIF_TAG.GPS_INFO_IFD_POINTER), p);
  tiff.set(u16LE(4), p + 2);
  tiff.set(u32LE(1), p + 4);
  tiff.set(u32LE(gpsIfdOffset), p + 8);
  p += 12;
  // Next IFD = 0
  tiff.set(u32LE(0), p);

  tiff.set(makeBytes, makeOffset);
  tiff.set(modelBytes, modelOffset);

  // GPS IFD: GPSVersionID (0x0000) = 2.3.0.0, GPSLatitudeRef (0x0001) = "N\0"
  tiff.set(u16LE(2), gpsIfdOffset);
  let gp = gpsIfdOffset + 2;
  tiff.set(u16LE(0x0000), gp);
  tiff.set(u16LE(1), gp + 2);
  tiff.set(u32LE(4), gp + 4);
  tiff.set([2, 3, 0, 0], gp + 8);
  gp += 12;
  tiff.set(u16LE(0x0001), gp);
  tiff.set(u16LE(2), gp + 2);
  tiff.set(u32LE(2), gp + 4);
  tiff.set([0x4e, 0x00, 0x00, 0x00], gp + 8);
  gp += 12;
  tiff.set(u32LE(0), gp);

  const app1Bytes = new Uint8Array(EXIF_APP1_PREFIX.length + tiff.length);
  app1Bytes.set(EXIF_APP1_PREFIX, 0);
  app1Bytes.set(tiff, EXIF_APP1_PREFIX.length);

  const rgba = makeRichTexturedRgba(width, height, 0x99775533);
  const jpegRes = encodeRgba8ToJpeg(width, height, rgba, {
    quality: 92,
    subsampling: "4:2:0",
    exifApp1Bytes: app1Bytes,
  });
  assert.equal(jpegRes.ok, true, "encodeRgba8ToJpeg GPS fixture failed");

  const check = inspectCarrier(jpegRes.value);
  assert.equal(check.ok, true, "inspectCarrier on GPS JPEG fixture failed");
  assert.ok(
    check.value.metadataSummary.some((f) => f.key === "EXIF:GPSInfo" && f.sensitive),
    "GPS JPEG fixture must report sensitive EXIF:GPSInfo field",
  );
  return jpegRes.value;
}

function buildSignedGhostPayRequestFile() {
  const signerSk = new Uint8Array(32).fill(0x2a);
  const spendSk = new Uint8Array(32).fill(0x11);
  const viewSk = new Uint8Array(32).fill(0x22);
  const signer = bytesToHex(secp256k1.getPublicKey(signerSk, true));
  const spendPub = bytesToHex(secp256k1.getPublicKey(spendSk, true));
  const viewPub = bytesToHex(secp256k1.getPublicKey(viewSk, true));

  const invoice = {
    amountPolicy: { mode: "fixed_token", tokenAmount: "1500000" },
    chainId: 84532,
    expiresAt: Math.floor(Date.now() / 1000) + 86400,
    feePolicy: "payer_pays",
    fiat: { currency: "USD", minorUnits: "150" },
    lineItems: [
      {
        description: "Private consulting <script>window.__gpXss=1</script>",
        quantity: "1",
        unitMinorUnits: "150",
      },
    ],
    memo: "Review inside GhostPay only",
    metaAddress: `st:eth:0x${spendPub}${viewPub}`,
    nonce: "0123456789abcdef0123456789abcdef",
    quote: {
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      maxSlippageBps: 50,
      source: "chainlink:eth-usd",
      timestamp: Math.floor(Date.now() / 1000) - 60,
    },
    schemeId: 1,
    signer,
    tax: { minorUnits: "0", rateBps: 0 },
    token: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
    v: 1,
  };

  const canon = (v) => {
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    if (v && typeof v === "object") {
      return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
    }
    return JSON.stringify(v);
  };
  const canonicalInv = canon(invoice);
  const digest = keccak_256(concatBytes(utf8ToBytes("GhostPay.Invoice.v1\0"), utf8ToBytes(canonicalInv)));
  const sig = bytesToHex(secp256k1.sign(digest, signerSk, { prehash: false, lowS: true }));
  const envJson = canon({ alg: "none", inv: invoice, sig });
  const b64 = Buffer.from(envJson, "utf8").toString("base64url");
  const gpr = JSON.stringify({
    format: "ghostpay-payment-request",
    version: 1,
    fragment: `#gpi=v1.${b64}`,
  });
  return { gprBytes: Buffer.from(gpr, "utf8"), signer };
}

/**
 * Seal a genuine single-use device-bound GENV v2 GhostPay payment request envelope
 * and return its initial `ge_policy_v1:<id>` + `ge_policy_v1:__hwm` storage payloads
 * for exercising the `Open -> GhostPay` ephemeral single-use handoff in real browsers.
 */
async function buildSingleUseDeviceBoundGhostPayEnvelope(gprBytes, password) {
  const { sealDeniableEnvelope } = await import("../dist/envelope/index.js");
  const {
    POLICY_HWM_STORAGE_KEY,
    bytesToLowerHex,
    createInitialStoredRecord,
    policyStorageKey,
    serializeHighWaterClockRecord,
    serializeStoredPolicyRecord,
  } = await import("../dist/policy/index.js");

  const nowMs = Date.now();
  const sealRes = await sealDeniableEnvelope({
    primary: {
      kind: "ghostpay-payment-request",
      payload: new Uint8Array(gprBytes),
      filename: "ghostpay-request.gpr.json",
      mimeType: "application/json",
      password,
      policy: {
        maxExtractions: 1,
        isDeviceBound: true,
      },
    },
    kdfPreset: "mobile-tor",
    nowMs,
  });
  assert.equal(sealRes.ok, true, "sealDeniableEnvelope for single-use GhostPay handoff failed");
  assert.equal(
    sealRes.value.deviceKeyRegistrations.length,
    1,
    "Single-use device-bound GhostPay envelope must emit 1 deviceKeyRegistration",
  );
  const reg = sealRes.value.deviceKeyRegistrations[0];
  const recRes = createInitialStoredRecord({
    policyIdHex: reg.policyIdHex,
    isDeviceBound: true,
    deviceKeyHex: bytesToLowerHex(reg.deviceKey),
    maxExtractions: reg.maxExtractions,
    expiresAtMs: reg.expiresAtMs,
    nowMs,
    leaseTabId: "",
  });
  assert.equal(recRes.ok, true, "createInitialStoredRecord for single-use GhostPay handoff failed");
  return {
    envelopeBytes: Buffer.from(sealRes.value.bytes),
    policyIdHex: reg.policyIdHex,
    storageKey: policyStorageKey(reg.policyIdHex),
    storageValue: serializeStoredPolicyRecord(recRes.value),
    hwmKey: POLICY_HWM_STORAGE_KEY,
    hwmValue: serializeHighWaterClockRecord({ v: 1, maxSeenUtcMs: nowMs }),
  };
}

function hasAllExecutables(pw, names) {
  for (const name of names) {
    try {
      const p = pw[name]?.executablePath?.();
      if (!p || !existsSync(p)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

async function loadPlaywrightRuntime(requiredEngines) {
  const localMod = await import("playwright");
  const localPw = localMod.default ?? localMod;
  if (hasAllExecutables(localPw, requiredEngines)) {
    return localPw;
  }

  // Check Playwright's own .links registry in PLAYWRIGHT_BROWSERS_PATH to match
  // the exact protocol driver that installed the pre-cached browser binaries.
  const roots = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    "/opt/ms-playwright",
    process.env.HOME ? join(process.env.HOME, ".cache", "ms-playwright") : null,
  ].filter(Boolean);

  for (const root of roots) {
    const linksDir = join(root, ".links");
    if (!existsSync(linksDir)) continue;
    let linkFiles;
    try {
      linkFiles = readdirSync(linksDir);
    } catch {
      continue;
    }
    for (const lf of linkFiles) {
      try {
        const driverDir = readFileSync(join(linksDir, lf), "utf8").trim();
        const entry = join(driverDir, "index.js");
        if (!existsSync(entry)) continue;
        const mod = await import(pathToFileURL(entry).href);
        const candidatePw = mod.default ?? mod;
        if (hasAllExecutables(candidatePw, requiredEngines)) {
          return candidatePw;
        }
      } catch {
        // Ignore broken link entries and continue scanning.
      }
    }
  }

  return localPw;
}

async function launchSelectedBrowsers() {
  const mode = process.env.E2E_BROWSERS || "local";
  if (mode === "all") {
    const pw = await loadPlaywrightRuntime(["chromium", "firefox", "webkit"]);
    return [
      { name: "chromium", browser: await pw.chromium.launch() },
      { name: "firefox", browser: await pw.firefox.launch() },
      { name: "webkit", browser: await pw.webkit.launch() },
    ];
  }
  const pw = await loadPlaywrightRuntime(["chromium"]);
  const localChrome = "/usr/bin/google-chrome";
  if (existsSync(localChrome)) {
    return [
      {
        name: "chrome-local",
        browser: await pw.chromium.launch({ executablePath: localChrome, args: ["--no-sandbox"] }),
      },
    ];
  }
  return [{ name: "chromium", browser: await pw.chromium.launch() }];
}

/** Dispatch a cross-browser synthetic clipboard image `paste` event on `document`. */
async function dispatchClipboardImagePaste(page, filePath, filename, mimeType) {
  const b64 = readFileSync(filePath).toString("base64");
  await page.evaluate(
    ({ dataB64, name, type }) => {
      const bin = atob(dataB64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const file = new File([bytes], name, { type });
      const dt = new DataTransfer();
      dt.items.add(file);
      let ev;
      try {
        ev = new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true });
      } catch {
        ev = new Event("paste", { bubbles: true, cancelable: true });
        Object.defineProperty(ev, "clipboardData", { value: dt, configurable: true });
      }
      // WebKit/Safari sometimes constructs ClipboardEvent with an empty clipboardData; fall back safely
      if (!ev.clipboardData || ev.clipboardData.files.length === 0) {
        ev = new Event("paste", { bubbles: true, cancelable: true });
        Object.defineProperty(ev, "clipboardData", { value: dt, configurable: true });
      }
      document.dispatchEvent(ev);
    },
    { dataB64: b64, name: filename, type: mimeType },
  );
}

/** Helper to trigger Download Protected File + confirm modal and save to targetPath. */
async function downloadProtectedCreateOutput(page, targetPath) {
  const [dl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator('[data-panel="create"]').getByRole("button", { name: /Download Protected File/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download/i }).click();
    })(),
  ]);
  await dl.saveAs(targetPath);
  return readFileSync(targetPath);
}

/** Return all non-HWM `ge_policy_v1:<id>` policy record keys in `localStorage`. */
async function getPolicyRecordKeys(page) {
  return page.evaluate(() =>
    Object.keys(localStorage).filter((k) => k.startsWith("ge_policy_v1:") && k !== "ge_policy_v1:__hwm"),
  );
}

/** Verify WCAG 2.2 AA landmarks, zero horizontal overflow, and >= 44px touch targets on mobile viewports. */
async function assertMobileAndA11y(page, label) {
  const a11y = await page.evaluate(() => {
    const offenders = [];
    for (const node of document.querySelectorAll("body *")) {
      const r = node.getBoundingClientRect();
      if (r.width > 0 && r.right > window.innerWidth + 2) {
        offenders.push(
          `${node.tagName.toLowerCase()}${node.id ? "#" + node.id : ""}${
            node.className ? "." + String(node.className).trim().replace(/\s+/g, ".") : ""
          }(right=${Math.round(r.right)})`,
        );
      }
    }

    const undersizedTargets = [];
    const counts = { btnHelp: 0, buttonChip: 0, helpTocBtn: 0 };
    const checkSelector = (selector, countKey) => {
      for (const el of document.querySelectorAll(selector)) {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden") continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 && r.height === 0) continue;
        counts[countKey]++;
        if (r.width < 43.95 || r.height < 43.95) {
          undersizedTargets.push(
            `${selector}(${Math.round(r.width * 10) / 10}x${Math.round(r.height * 10) / 10})`,
          );
        }
      }
    };
    checkSelector(".btn-help", "btnHelp");
    checkSelector("button.chip", "buttonChip");
    checkSelector(".help-toc-btn", "helpTocBtn");

    return {
      hasHeader: !!document.querySelector("header"),
      hasNav: !!document.querySelector("nav[aria-label]"),
      hasMain: !!document.querySelector("main#main-content"),
      hasFooter: !!document.querySelector("footer"),
      hasSkipLink: !!document.querySelector("a.skip-link"),
      overflowPx: document.documentElement.scrollWidth - window.innerWidth,
      offenders: offenders.slice(0, 6),
      undersizedTargets: undersizedTargets.slice(0, 10),
      counts,
    };
  });
  assert.equal(
    a11y.hasHeader && a11y.hasNav && a11y.hasMain && a11y.hasFooter && a11y.hasSkipLink,
    true,
    `Missing WCAG landmarks on [${label}]`,
  );
  assert.ok(
    a11y.overflowPx <= 2,
    `Mobile horizontal overflow on [${label}]: ${a11y.overflowPx}px [${a11y.offenders.join(", ")}]`,
  );
  assert.deepEqual(
    a11y.undersizedTargets,
    [],
    `Undersized (<44px) mobile touch target(s) on [${label}]: ${a11y.undersizedTargets.join(", ")}`,
  );
  return a11y.counts;
}

/**
 * Helper to create a GENV v2 envelope on the currently open `index.html` Create view.
 * Leaves the page clean on Create view after downloading to `targetPath`.
 */
async function createNoteEnvelope(page, opts) {
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-protocol-version").selectOption(opts.version ?? "v2");
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(opts.noteText);
  await page.locator("#create-mode-standard").check();
  await page.locator("#create-prot-password").check();
  await page.locator("#create-pw").fill(opts.password);
  await page.locator("#create-pw-confirm").fill(opts.password);

  if (opts.expirationMode) {
    await page.locator("#create-expiration-mode").selectOption(opts.expirationMode);
    if (opts.expirationMode === "max-extractions" && opts.maxCount !== undefined) {
      await page.locator("#create-expiration-max-count").fill(String(opts.maxCount));
    }
  } else if ((opts.version ?? "v2") === "v2") {
    await page.locator("#create-expiration-mode").selectOption("never");
  }
  if (opts.deviceBound && opts.expirationMode !== "session-only") {
    await page.locator("#create-device-bound").selectOption("device-bound");
  } else if (!opts.deviceBound && opts.expirationMode !== "session-only" && (opts.version ?? "v2") === "v2") {
    await page.locator("#create-device-bound").selectOption("portable");
  }

  await page.locator("#create-submit-btn").click();
  const verRegex =
    (opts.version ?? "v2") === "v2"
      ? /Structurally Verified \(GENV v2\)/i
      : /Structurally Verified \(GENV v1\)/i;
  await page.getByText(verRegex).first().waitFor({ timeout: 45_000 });
  return downloadProtectedCreateOutput(page, opts.targetPath);
}

/** Run standalone `extract.html` extraction & decryption using either file-picker or clipboard paste. */
async function verifyExtractHtmlCarrier(extractPage, opts) {
  // Click Clear Session first so prior state is completely clean
  await extractPage.getByRole("button", { name: "Clear Session" }).click();

  if (opts.method === "paste") {
    await dispatchClipboardImagePaste(extractPage, opts.filePath, opts.filename, opts.mimeType);
  } else {
    await extractPage.locator("#open-file-dropzone").setInputFiles(opts.filePath);
  }

  await extractPage.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 25_000 });
  await extractPage.locator("#open-envelope-password").fill(opts.password);
  await extractPage
    .locator('[data-panel="open"]')
    .getByRole("button", { name: /Authenticate & Decrypt Locally/i })
    .click();
  await extractPage
    .locator('[data-panel="open"]')
    .getByText(/Authenticated & Decrypted Locally/i)
    .first()
    .waitFor({ timeout: 30_000 });

  const preText = await extractPage.locator('[data-panel="open"] pre.code-block').first().textContent();
  assert.equal(
    preText,
    opts.expectedPlaintext,
    `extract.html (${opts.method}, ${opts.filename}) decrypted plaintext mismatch`,
  );
  if (opts.assertZeroStorage) {
    const lsLen = await extractPage.evaluate(() => localStorage.length);
    assert.equal(lsLen, 0, `extract.html (${opts.method}, ${opts.filename}) must keep localStorage.length === 0`);
  }
}

const TOR_WORKER_SHIM =
  `try{Object.defineProperty(globalThis,"WebAssembly",{value:undefined,configurable:true});}catch{}\n` +
  `try{Object.defineProperty(globalThis,"OffscreenCanvas",{value:undefined,configurable:true});}catch{}\n` +
  `try{if(typeof OffscreenCanvasRenderingContext2D!=="undefined"&&OffscreenCanvasRenderingContext2D.prototype){OffscreenCanvasRenderingContext2D.prototype.getImageData=()=>{throw new Error("Tor Worker OffscreenCanvas getImageData blocked");};}}catch{}\n`;
const I2P_WORKER_SHIM =
  `try{if(typeof crypto!=="undefined"){Object.defineProperty(crypto,"subtle",{value:undefined,configurable:true});Object.defineProperty(crypto,"randomUUID",{value:undefined,configurable:true});}Object.defineProperty(globalThis,"caches",{value:undefined,configurable:true});}catch{}\n`;

async function attachCspTracker(context) {
  await context.addInitScript(() => {
    window.__cspViolations = [];
    window.addEventListener("securitypolicyviolation", (e) => {
      window.__cspViolations.push({
        directive: e.violatedDirective,
        blockedURI: e.blockedURI,
      });
    });
  });
}

async function assertZeroCspViolations(page, label) {
  const violations = await page.evaluate(() => window.__cspViolations || []);
  assert.deepEqual(violations, [], `CSP violation(s) on [${label}]: ${JSON.stringify(violations)}`);
}

async function assertProductionSriAndZeroCsp(page, label) {
  await assertZeroCspViolations(page, label);
  const sriReport = await page.evaluate(() => {
    const scripts = Array.from(document.querySelectorAll("script[src]"));
    const styles = Array.from(document.querySelectorAll('link[rel="stylesheet"][href]'));
    const preloads = Array.from(document.querySelectorAll('link[rel="modulepreload"][href]'));
    const all = [...scripts, ...styles, ...preloads];
    return {
      scriptCount: scripts.length,
      styleCount: styles.length,
      preloadCount: preloads.length,
      preloadHrefs: preloads.map((el) => String(el.getAttribute("href") || "")),
      missingIntegrity: all.filter((el) => !String(el.getAttribute("integrity") || "").startsWith("sha384-")).map((el) => el.outerHTML),
      missingCrossorigin: all.filter((el) => el.getAttribute("crossorigin") !== "anonymous").map((el) => el.outerHTML),
    };
  });
  assert.ok(sriReport.scriptCount >= 1, `[${label}] expected >=1 script tag`);
  assert.ok(sriReport.styleCount >= 1, `[${label}] expected >=1 stylesheet link tag`);
  assert.ok(sriReport.preloadCount >= 4, `[${label}] expected >=4 modulepreloads (workers + transitive chunks), got ${sriReport.preloadCount}`);
  assert.ok(
    sriReport.preloadHrefs.some((h) => /crypto-worker-[A-Za-z0-9_-]+\.js$/.test(h)),
    `[${label}] missing crypto-worker modulepreload`,
  );
  assert.ok(
    sriReport.preloadHrefs.some((h) => /stego-worker-[A-Za-z0-9_-]+\.js$/.test(h)),
    `[${label}] missing stego-worker modulepreload`,
  );
  assert.ok(
    sriReport.preloadHrefs.some((h) => /policy-store-[A-Za-z0-9_-]+\.js$/.test(h)),
    `[${label}] missing policy-store transitive chunk modulepreload`,
  );
  assert.ok(
    sriReport.preloadHrefs.some((h) => /open-view-[A-Za-z0-9_-]+\.js$/.test(h)),
    `[${label}] missing open-view transitive chunk modulepreload`,
  );
  assert.deepEqual(sriReport.missingIntegrity, [], `[${label}] tags missing sha384 SRI`);
  assert.deepEqual(sriReport.missingCrossorigin, [], `[${label}] tags missing crossorigin=anonymous`);
}

async function runSuiteForBrowser(
  browserName,
  browser,
  serverInfo,
  i2pServerInfo,
  fixtureDir,
  pngPath,
  gpsJpegPath,
  gprPath,
  gprBytes,
  signerHex,
  interopArtifacts,
) {
  const engineVersion = browser.version();
  console.log(`\n=== Running Full v2 E2E Qualification on [${browserName} v${engineVersion}] ===`);

  const context = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
  await attachCspTracker(context);
  const page = await context.newPage();

  const consoleErrors = [];
  const consoleAll = [];
  const externalRequests = [];
  let blockAllNetwork = false;
  let postOfflineNetworkCount = 0;

  page.on("pageerror", (e) => consoleErrors.push(`pageerror: ${e.message}`));
  page.on("console", (msg) => {
    const text = msg.text();
    consoleAll.push(text);
    if (msg.type() === "error") consoleErrors.push(`console.error: ${text}`);
  });

  await page.route("**/*", (route) => {
    const url = route.request().url();
    if (url.startsWith("blob:") || url.startsWith("data:")) {
      return route.continue();
    }
    if (!url.startsWith(serverInfo.origin)) {
      externalRequests.push(url);
      return route.abort();
    }
    if (blockAllNetwork) {
      postOfflineNetworkCount++;
      return route.abort();
    }
    return route.continue();
  });

  // -------------------------------------------------------------------------
  // 1. Load production GitHub Pages sub-path (/ghostenvelope/), verify SRI, CSP & Theme Toggle
  // -------------------------------------------------------------------------
  await page.goto(serverInfo.baseUrl, { waitUntil: "networkidle" });
  await page.waitForSelector("#app:not([hidden])");
  await assertProductionSriAndZeroCsp(page, `${browserName}:index.html`);
  const userAgent = await page.evaluate(() => navigator.userAgent);
  console.log(`  [${browserName}] Engine Version: ${engineVersion} | UA: ${userAgent}`);
  assert.equal(externalRequests.length, 0, `Unexpected external requests: ${externalRequests.join(", ")}`);
  assert.equal(await page.locator("#boot-fallback").isVisible(), false, "Boot fallback should hide on HTTP boot");

  // Verify Theme toggle updates aria-pressed cleanly and restores default dark theme
  const lightBtn = page.getByRole("button", { name: "Light theme" });
  assert.equal(await lightBtn.getAttribute("aria-pressed"), "false");
  await lightBtn.click();
  const darkBtn = page.getByRole("button", { name: "Dark theme" });
  assert.equal(await darkBtn.getAttribute("aria-pressed"), "true");
  await darkBtn.click();
  assert.equal(await page.getByRole("button", { name: "Light theme" }).getAttribute("aria-pressed"), "false");

  // Verify Dropzone WCAG 2.2 AA structure on Open tab before running flows
  await page.locator('button.nav-btn[data-view="open"]').click();
  const dzA11y = await page.evaluate(() => {
    const input = document.getElementById("open-file-dropzone");
    const status = document.getElementById("open-file-dropzone-status");
    const buttonRole = input?.parentElement?.querySelector('[role="button"]');
    return {
      inputHidden: input?.getAttribute("aria-hidden") === "true",
      statusOutsideButton: !!status && !!buttonRole && !buttonRole.contains(status),
    };
  });
  assert.equal(dzA11y.inputHidden, true, "Hidden file input inside dropzone must set aria-hidden=true");
  assert.equal(dzA11y.statusOutsideButton, true, "Dropzone live status must reside outside [role=button]");
  await page.locator('button.nav-btn[data-view="create"]').click();

  // -------------------------------------------------------------------------
  // 2a. Default GENV v2 (AES-256-GCM) .genv Password Round-Trip + XSS inert preview
  // -------------------------------------------------------------------------
  const secretPw = "correct-horse-battery-e2e-99";
  const xssNote = "<script>window.__xss=1</script><svg onload=\"window.__xss=2\">GhostEnvelope Secret Note</svg>";

  await page.locator('input[type="radio"][value="note"]').check();
  const noteArea = page.locator("#create-note-text");
  assert.equal(await noteArea.getAttribute("spellcheck"), "false", "Secret note textarea must disable spellcheck");
  await noteArea.fill(xssNote);

  const pwInput = page.locator("#create-pw");
  assert.equal(await pwInput.getAttribute("autocomplete"), "off", "Password input must set autocomplete=off");
  assert.equal(await pwInput.getAttribute("spellcheck"), "false", "Password input must set spellcheck=false");
  await pwInput.fill(secretPw);
  await page.locator("#create-pw-confirm").fill(secretPw);

  await page.getByRole("button", { name: /Encrypt & Create Envelope/i }).click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });

  const genvPath = join(fixtureDir, `${browserName}-e2e-note-v2.genv`);
  const genvBytes = await downloadProtectedCreateOutput(page, genvPath);
  assert.equal(genvBytes.subarray(0, 4).toString("ascii"), "GENV", "Downloaded file must have GENV magic");
  assert.equal(genvBytes[4], 2, "Default envelope must be GENV version 2");
  assert.equal(genvBytes.includes(Buffer.from("GhostEnvelope Secret Note")), false, "Ciphertext must not contain plaintext");

  // Verify tab inspects default GENV v2 (AES-256-GCM)
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator('[data-panel="verify"] input[type="file"]').first().setInputFiles(genvPath);
  await page.locator('[data-panel="verify"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator('[data-panel="verify"]').getByText(/AES-256-GCM/i).first().waitFor({ timeout: 15_000 });

  // Open tab inspects AES-256-GCM, uniform wrong password failure, then valid decrypt
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(genvPath);
  await page.locator('[data-panel="open"]').getByText(/AES-256-GCM/i).first().waitFor({ timeout: 15_000 });

  const openPw = page.locator("#open-envelope-password");
  await openPw.fill("wrong-password-12345");
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authentication failed/i).first().waitFor({ timeout: 25_000 });

  await openPw.fill(secretPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 25_000 });
  const decryptedPre = await page.locator('[data-panel="open"] pre.code-block').first().textContent();
  assert.equal(decryptedPre, xssNote, "Decrypted GENV v2 note must match exact original text");
  assert.equal(await page.evaluate(() => window.__xss), undefined, "XSS payload must NEVER execute");
  assert.equal(await page.evaluate(() => localStorage.length), 0, "Default GENV v2 must write zero localStorage");

  // -------------------------------------------------------------------------
  // 2b. Legacy GENV v1 (XChaCha20-Poly1305) Round-Trip Preservation
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const legacyV1Pw = "legacy-v1-compat-passphrase-2026";
  const legacyV1Note = "Legacy GENV v1 XChaCha20-Poly1305 backward-compatibility note";
  const genvV1Path = join(fixtureDir, `${browserName}-legacy-v1.genv`);
  const genvV1Bytes = await createNoteEnvelope(page, {
    version: "v1",
    noteText: legacyV1Note,
    password: legacyV1Pw,
    targetPath: genvV1Path,
  });
  assert.equal(genvV1Bytes[4], 1, "Legacy envelope must be GENV version 1");

  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator('[data-panel="verify"] input[type="file"]').first().setInputFiles(genvV1Path);
  await page.locator('[data-panel="verify"]').getByText(/XChaCha20-Poly1305/i).first().waitFor({ timeout: 15_000 });

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(genvV1Path);
  await page.locator('[data-panel="open"]').getByText(/XChaCha20-Poly1305/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(legacyV1Pw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 25_000 });
  assert.equal(
    await page.locator('[data-panel="open"] pre.code-block').first().textContent(),
    legacyV1Note,
    "Legacy GENV v1 note must decrypt identically",
  );
  console.log(`  [${browserName}] Default GENV v2 (AES-256-GCM) + Legacy GENV v1 (XChaCha20-Poly1305) + XSS Inert Preview PASSED`);

  // -------------------------------------------------------------------------
  // 3. Deniable Dual-Compartment E2E (Confidential + Decoy, Zero Decoy Label, Zero Storage)
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const confPw = "confidential-compartment-alpha-2026";
  const decoyPw = "innocent-travel-itinerary-beta-2026";
  const confNote = "CONFIDENTIAL: Extraction coordinates 47.3769N 8.5417E — eyes only";
  const decoyNote = "Packing list: hiking boots, rain jacket, passport, sunscreen";

  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(confNote);
  await page.locator("#create-pw").fill(confPw);
  await page.locator("#create-pw-confirm").fill(confPw);

  await page.locator("#create-decoy-enabled").check();
  await page.locator("#create-decoy-note-input").fill(decoyNote);
  await page.locator("#create-decoy-password").fill(decoyPw);
  await page.locator("#create-decoy-password-confirm").fill(decoyPw);

  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 60_000 });
  const deniablePath = join(fixtureDir, `${browserName}-deniable.genv`);
  const deniableBytes = await downloadProtectedCreateOutput(page, deniablePath);
  assert.equal(deniableBytes[4], 2, "Deniable envelope must be GENV v2");
  assert.equal(deniableBytes.includes(Buffer.from("CONFIDENTIAL")), false, "Ciphertext must not leak confidential plaintext");
  assert.equal(deniableBytes.includes(Buffer.from("Packing list")), false, "Ciphertext must not leak decoy plaintext");
  assert.equal(await page.evaluate(() => localStorage.length), 0, "Deniable Create must write zero localStorage");

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(deniablePath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });

  // 3a. Open with Decoy password -> decoy only, ZERO "Decoy" or compartment index in Open UI!
  await page.locator("#open-envelope-password").fill(decoyPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  const openPanelDecoyText = await page.locator('[data-panel="open"]').textContent();
  assert.equal(
    await page.locator('[data-panel="open"] pre.code-block').first().textContent(),
    decoyNote,
    "Decoy password must open decoy note identically",
  );
  assert.equal(/decoy/i.test(openPanelDecoyText ?? ""), false, "Open view must NEVER display the word 'Decoy'");
  assert.equal(
    /compartment\s*[01]/i.test(openPanelDecoyText ?? ""),
    false,
    "Open view must NEVER display a compartment index",
  );
  assert.equal((openPanelDecoyText ?? "").includes("CONFIDENTIAL"), false, "Decoy open must NEVER leak confidential text");

  // 3b. Wrong password -> uniform Authentication failed without destroying either compartment
  await page.locator("#open-envelope-password").fill("totally-wrong-third-password-999");
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authentication failed/i).first().waitFor({ timeout: 30_000 });

  // 3c. Open with Confidential password -> confidential only, ZERO "Decoy", ZERO decoy note text
  await page.locator("#open-envelope-password").fill(confPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  const openPanelConfText = await page.locator('[data-panel="open"]').textContent();
  assert.equal(
    await page.locator('[data-panel="open"] pre.code-block').first().textContent(),
    confNote,
    "Confidential password must open confidential note identically",
  );
  assert.equal(/decoy/i.test(openPanelConfText ?? ""), false, "Open view must NEVER display 'Decoy'");
  assert.equal((openPanelConfText ?? "").includes("Packing list"), false, "Confidential open must NEVER leak decoy text");
  assert.equal(await page.evaluate(() => localStorage.length), 0, "Deniable round-trip must leave localStorage.length === 0");
  console.log(`  [${browserName}] Deniable Dual-Compartment E2E (Decoy + Wrong + Confidential + Zero Label/Storage) PASSED`);

  // -------------------------------------------------------------------------
  // 4. PNG + BMP + JPEG Carriers + Resize + Profile + Metadata Inspector + extract.html (File Picker & Paste)
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const carrierPw = `multi-carrier-${browserName}-pw-2026`;
  const carrierNote = `Multi-carrier GENV v2 secret created on ${browserName} (${engineVersion})`;

  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(carrierNote);
  await page.locator("#create-mode-stego").check();
  await page.locator("#create-png-carrier").setInputFiles(gpsJpegPath);
  await page.locator('[data-panel="create"]').getByText(/400 × 300/i).first().waitFor({ timeout: 15_000 });

  // Pick a Camera profile ("cam-canon") + explicit resize (320x240)
  await page.locator("#create-export-profile").selectOption("cam-canon");
  await page.locator("#create-resize-width").fill("320");
  await page.locator("#create-resize-height").fill("240");

  // Confirm live Metadata Inspector flags GPS stripped & displays explicit Non-Fabrication Notice
  const createPanel = page.locator('[data-panel="create"]');
  await createPanel.getByText(/EXIF:GPSInfo/i).first().waitFor({ timeout: 10_000 });
  await createPanel.getByText(/Sensitive · Stripped|sensitive stripped/i).first().waitFor({ timeout: 10_000 });
  await createPanel.getByText(/Non-Fabrication & Provenance Notice/i).first().waitFor({ timeout: 10_000 });

  await page.locator("#create-pw").fill(carrierPw);
  await page.locator("#create-pw-confirm").fill(carrierPw);

  // 4a. Export JPEG concealed carrier (320x240, cam-canon profile)
  await page.locator("#create-carrier-format").selectOption("jpeg");
  await page.locator("#create-submit-btn").click();
  await createPanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  await createPanel.getByText(/JPEG • 320 × 240 px/i).first().waitFor({ timeout: 10_000 });
  const outJpegPath = join(fixtureDir, `${browserName}-carrier.jpg`);
  const outJpegBytes = await downloadProtectedCreateOutput(page, outJpegPath);
  assert.equal(outJpegBytes.subarray(0, 3).toString("hex"), "ffd8ff", "Output JPEG invalid SOI magic");

  // 4b. Export PNG concealed carrier (AI profile "ai-sdxl" + 320x240)
  await page.locator("#create-export-profile").selectOption("ai-sdxl");
  await page.locator("#create-carrier-format").selectOption("png");
  await page.locator("#create-resize-width").fill("320");
  await page.locator("#create-resize-height").fill("240");
  await page.locator("#create-submit-btn").click();
  await createPanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  await createPanel.getByText(/PNG • 320 × 240 px/i).first().waitFor({ timeout: 10_000 });
  const outPngPath = join(fixtureDir, `${browserName}-carrier.png`);
  const outPngBytes = await downloadProtectedCreateOutput(page, outPngPath);
  assert.equal(outPngBytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "Output PNG invalid magic");

  // 4c. Export BMP concealed carrier (320x240)
  await page.locator("#create-carrier-format").selectOption("bmp");
  await page.locator("#create-submit-btn").click();
  await createPanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  await createPanel.getByText(/BMP • 320 × 240 px/i).first().waitFor({ timeout: 10_000 });
  const outBmpPath = join(fixtureDir, `${browserName}-carrier.bmp`);
  const outBmpBytes = await downloadProtectedCreateOutput(page, outBmpPath);
  assert.equal(outBmpBytes.subarray(0, 2).toString("ascii"), "BM", "Output BMP invalid magic");

  // Save Browser #1 artifacts for cross-browser interoperability checks in subsequent engines
  if (!interopArtifacts.ready) {
    interopArtifacts.sourceBrowser = browserName;
    interopArtifacts.password = carrierPw;
    interopArtifacts.expectedPlaintext = carrierNote;
    interopArtifacts.pngPath = outPngPath;
    interopArtifacts.bmpPath = outBmpPath;
    interopArtifacts.jpegPath = outJpegPath;
    interopArtifacts.ready = true;
  }

  // 4d. Standalone `extract.html`: File-picker AND Clipboard Paste across PNG, BMP, and JPEG
  const extractPage = await context.newPage();
  const extractErrors = [];
  const extractExternal = [];
  extractPage.on("pageerror", (e) => extractErrors.push(`pageerror: ${e.message}`));
  extractPage.on("console", (m) => {
    if (m.type() === "error") extractErrors.push(`console.error: ${m.text()}`);
  });
  await extractPage.route("**/*", (route) => {
    const url = route.request().url();
    if (url.startsWith("blob:") || url.startsWith("data:")) return route.continue();
    if (!url.startsWith(serverInfo.origin)) {
      extractExternal.push(url);
      return route.abort();
    }
    return route.continue();
  });

  await extractPage.goto(serverInfo.extractUrl, { waitUntil: "networkidle" });
  await extractPage.waitForSelector("#app:not([hidden])");
  await extractPage.waitForSelector("#extract-policy-panel");
  await assertProductionSriAndZeroCsp(extractPage, `${browserName}:extract.html`);

  const carrierFiles = [
    { path: outPngPath, filename: "carrier.png", mime: "image/png" },
    { path: outBmpPath, filename: "carrier.bmp", mime: "image/bmp" },
    { path: outJpegPath, filename: "carrier.jpg", mime: "image/jpeg" },
  ];
  for (const cf of carrierFiles) {
    await verifyExtractHtmlCarrier(extractPage, {
      method: "file-picker",
      filePath: cf.path,
      filename: cf.filename,
      mimeType: cf.mime,
      password: carrierPw,
      expectedPlaintext: carrierNote,
      assertZeroStorage: true,
    });
    await verifyExtractHtmlCarrier(extractPage, {
      method: "paste",
      filePath: cf.path,
      filename: cf.filename,
      mimeType: cf.mime,
      password: carrierPw,
      expectedPlaintext: carrierNote,
      assertZeroStorage: true,
    });
  }

  // 4e. Cross-Browser Interoperability: extract & decrypt Browser #1's PNG, BMP, JPEG on Browser #2/#3!
  if (interopArtifacts.ready && interopArtifacts.sourceBrowser !== browserName) {
    for (const [fmt, fpath, mime] of [
      ["png", interopArtifacts.pngPath, "image/png"],
      ["bmp", interopArtifacts.bmpPath, "image/bmp"],
      ["jpeg", interopArtifacts.jpegPath, "image/jpeg"],
    ]) {
      await verifyExtractHtmlCarrier(extractPage, {
        method: "file-picker",
        filePath: fpath,
        filename: `interop-${fmt}.${fmt === "jpeg" ? "jpg" : fmt}`,
        mimeType: mime,
        password: interopArtifacts.password,
        expectedPlaintext: interopArtifacts.expectedPlaintext,
        assertZeroStorage: true,
      });
    }
    console.log(
      `  [${browserName}] Cross-Browser Interop (created in ${interopArtifacts.sourceBrowser} -> extracted PNG/BMP/JPEG in ${browserName}) PASSED`,
    );
  }

  assert.equal(extractExternal.length, 0, `extract.html unexpected external requests: ${extractExternal.join(", ")}`);
  assert.equal(extractErrors.length, 0, `extract.html errors: ${extractErrors.join(" | ")}`);
  console.log(
    `  [${browserName}] Multi-Carrier (PNG+BMP+JPEG), Resize (320x240), Profiles, GPS Stripped Inspector & extract.html (Picker + Paste) PASSED`,
  );

  // -------------------------------------------------------------------------
  // 4f. Encrypted Key Backup (.gekey / GEKB v1): Export -> Verify Inspect -> Wrong+Right Unlock -> HPKE Decrypt
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const gekeyPw = "gekey-backup-passphrase-2026";
  const gekeyNote = `HPKE secret unlocked strictly via GEKB v1 .gekey backup (${browserName})`;
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(gekeyNote);
  await page.locator("#create-mode-standard").check();
  await page.locator("#create-prot-recipients").check();
  await page.locator('[data-panel="create"] details summary').filter({ hasText: /Keypair/i }).click();
  await page.locator('[data-panel="create"]').getByRole("button", { name: /Generate New X25519 Keypair/i }).click();
  await page.locator('[data-panel="create"] .qr-container svg').waitFor({ timeout: 10_000 });
  const gekeyPub = (
    await page.locator('[data-panel="create"]').locator("text=/gepub1[0-9a-z]+/").first().textContent()
  ).trim();
  assert.ok(gekeyPub.startsWith("gepub1"), ".gekey flow generated public key must start with gepub1");

  await page.locator("#create-gekey-pw").fill(gekeyPw);
  await page.locator("#create-gekey-pw-confirm").fill(gekeyPw);
  await page.locator('[data-panel="create"]').getByRole("button", { name: /Export Encrypted Key Backup/i }).click();
  await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Encrypt \.gekey Backup/i }).click();
  await page.locator('[data-panel="create"]').getByText(/Encrypted Key Backup Ready/i).first().waitFor({ timeout: 45_000 });

  const gekeyPath = join(fixtureDir, `${browserName}-backup.gekey`);
  const [gekeyDl] = await Promise.all([
    page.waitForEvent("download"),
    page.locator('[data-panel="create"]').getByRole("button", { name: /Download ghost-key-backup\.gekey/i }).click(),
  ]);
  await gekeyDl.saveAs(gekeyPath);
  const gekeyBytes = readFileSync(gekeyPath);
  assert.equal(gekeyBytes.length, 103, "Exported GEKB v1 .gekey backup must be exactly 103 bytes");
  assert.equal(gekeyBytes.subarray(0, 4).toString("ascii"), "GEKB", "Exported .gekey must start with GEKB magic");
  assert.equal(gekeyBytes[4], 1, "Exported .gekey must be GEKB version 1");

  await page.locator("#create-recipient-input").fill(gekeyPub);
  await page.locator('[data-panel="create"]').getByRole("button", { name: /Add Recipient Key/i }).click();
  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });
  const gekeyEnvPath = join(fixtureDir, `${browserName}-gekey-hpke.genv`);
  await downloadProtectedCreateOutput(page, gekeyEnvPath);

  // Clear volatile RAM keypair completely before inspecting & unlocking via .gekey
  await page.getByRole("button", { name: "Clear Session" }).click();

  // Verify view recognizes GEKB v1 .gekey backup
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator("#verify-file-dropzone").setInputFiles(gekeyPath);
  await page.locator('[data-panel="verify"]').getByText(/Encrypted Private Key Backup \(\.gekey \/ GEKB v1\) Detected/i).first().waitFor({ timeout: 15_000 });

  // Open view: stage HPKE envelope + .gekey, verify wrong password fails, right password unlocks & decrypts
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(gekeyEnvPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-method-x25519").check();
  await page.locator("#open-gekey-file").setInputFiles(gekeyPath);
  await page.locator("#open-gekey-password").waitFor({ state: "visible", timeout: 10_000 });

  await page.locator("#open-gekey-password").fill("wrong-gekey-password-999");
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Unlock Key Backup Into Memory/i }).click();
  await page.locator('[data-panel="open"] .notice-error').first().waitFor({ timeout: 30_000 });
  assert.equal(await page.locator("#open-private-key").inputValue(), "", "Failed .gekey unlock must leave private key input empty");

  await page.locator("#open-gekey-password").fill(gekeyPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Unlock Key Backup Into Memory/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Key Backup Unlocked/i).first().waitFor({ timeout: 30_000 });
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 25_000 });
  assert.equal(
    await page.locator('[data-panel="open"] pre.code-block').first().textContent(),
    gekeyNote,
    "HPKE envelope decrypted via unlocked .gekey backup must match original note",
  );
  console.log(`  [${browserName}] Encrypted Key Backup (.gekey / GEKB v1) Export -> Inspect -> Wrong/Right Unlock -> HPKE Decrypt PASSED`);

  // -------------------------------------------------------------------------
  // 4g. Keyed Carrier Steganography (placementKey wrong-vs-right on PNG carrier)
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const placementKey = "sparse-chacha20-placement-secret-2026";
  const keyedEnvPw = "keyed-stego-envelope-pw-2026";
  const keyedNote = `Keyed ChaCha20 sparse-placement PNG carrier payload (${browserName})`;

  await page.getByRole("button", { name: "Mode: Beginner" }).click();
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(keyedNote);
  await page.locator("#create-mode-stego").check();
  await page.locator("#create-png-carrier").setInputFiles(pngPath);
  await page.locator('[data-panel="create"]').getByText(/128 × 128|128x128/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#create-carrier-format").selectOption("png");
  await page.locator("#create-placement-mode").selectOption("keyed");
  await page.locator("#create-placement-key").fill(placementKey);
  await page.locator("#create-pw").fill(keyedEnvPw);
  await page.locator("#create-pw-confirm").fill(keyedEnvPw);
  await page.locator("#create-submit-btn").click();
  await page.locator('[data-panel="create"]').getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  const keyedPngPath = join(fixtureDir, `${browserName}-keyed-carrier.png`);
  await downloadProtectedCreateOutput(page, keyedPngPath);

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(keyedPngPath);
  // Standard sequential extractor must NOT find a standard GES1 header on a keyed carrier
  await page.locator('[data-panel="open"]').getByText(/No Standard GES1 Header Found/i).first().waitFor({ timeout: 20_000 });

  await page.locator("#open-keyed-toggle").check();
  await page.locator("#open-placement-key").fill("wrong-placement-key-999");
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Extract With Placement Key/i }).click();
  await page.locator('[data-panel="open"] .notice-error').first().waitFor({ timeout: 20_000 });

  await page.locator("#open-placement-key").fill(placementKey);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Extract With Placement Key/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Keyed PNG Envelope Extracted/i).first().waitFor({ timeout: 20_000 });
  await page.locator("#open-envelope-password").fill(keyedEnvPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  assert.equal(
    await page.locator('[data-panel="open"] pre.code-block').first().textContent(),
    keyedNote,
    "Keyed stego carrier must decrypt identically with the correct placementKey",
  );
  await page.getByRole("button", { name: "Mode: Advanced" }).click();
  console.log(`  [${browserName}] Keyed Stego (hidden GES1 header + wrong/right placementKey) PASSED`);

  // -------------------------------------------------------------------------
  // 4h. Multi-File GEAR v1 Archive Round-Trip (2 files -> Hex Preview -> Byte-Exact Downloads)
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const archivePw = "gear-multi-file-archive-pw-2026";
  const alphaBytes = Buffer.from(`Alpha archive document for ${browserName}\nLine 2: <script>window.__gearXss=1</script>\n`, "utf8");
  const betaBytes = Buffer.from([0x00, 0x11, 0x22, 0x33, 0xde, 0xad, 0xbe, 0xef, 0x7f, 0x80, 0xff]);
  const alphaPath = join(fixtureDir, "alpha-report.txt");
  const betaPath = join(fixtureDir, "beta-sample.bin");
  writeFileSync(alphaPath, alphaBytes);
  writeFileSync(betaPath, betaBytes);

  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-input-archive").check();
  await page.locator("#create-archive-files").setInputFiles([alphaPath, betaPath]);
  await page.locator('[data-panel="create"]').getByText("alpha-report.txt").first().waitFor({ timeout: 10_000 });
  await page.locator('[data-panel="create"]').getByText("beta-sample.bin").first().waitFor({ timeout: 10_000 });
  await page.locator("#create-pw").fill(archivePw);
  await page.locator("#create-pw-confirm").fill(archivePw);
  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });
  const archiveGenvPath = join(fixtureDir, `${browserName}-multi-file.genv`);
  await downloadProtectedCreateOutput(page, archiveGenvPath);

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(archiveGenvPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(archivePw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Archive Contents \(2 files — GEAR v1\)/i).first().waitFor({ timeout: 30_000 });

  const alphaCard = page.locator('[data-panel="open"] section.card div.card', { hasText: "alpha-report.txt" }).first();
  await alphaCard.getByRole("button", { name: /Show Hex Preview/i }).click();
  await alphaCard.locator("pre.code-block").waitFor({ state: "visible", timeout: 5_000 });

  for (const [fname, expectedBuf] of [
    ["alpha-report.txt", alphaBytes],
    ["beta-sample.bin", betaBytes],
  ]) {
    const entryCard = page.locator('[data-panel="open"] section.card div.card', { hasText: fname }).first();
    const outPath = join(fixtureDir, `${browserName}-gear-out-${fname}`);
    const [entryDl] = await Promise.all([
      page.waitForEvent("download"),
      (async () => {
        await entryCard.getByRole("button", { name: /^Download$/ }).click();
        await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download Locally/i }).click();
      })(),
    ]);
    await entryDl.saveAs(outPath);
    assert.deepEqual(readFileSync(outPath), expectedBuf, `GEAR archive entry "${fname}" must match byte-for-byte`);
  }
  assert.equal(await page.evaluate(() => window.__gearXss), undefined, "GEAR archive entry content must never execute scripts");
  console.log(`  [${browserName}] Multi-File GEAR v1 Archive (2 files + Hex Preview + Byte-Exact Downloads) PASSED`);

  // -------------------------------------------------------------------------
  // 5. Offline Expiration, H1 Orphan Policy Cleanup, Composable Expiration, Single-Use,
  //    Device-Bound, 2-Tab Race, Cross-Tab Revocation, Session-Only Reload Expiry,
  //    Wipe All Local Policy & Keys, and Corrupted-Storage Recovery
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  assert.deepEqual(await getPolicyRecordKeys(page), [], "Section 5 must start with 0 ge_policy_v1:<id> keys");

  // 5a-pre. H1 Orphan Policy Cleanup: sealing without Download purges orphan key on field edit & Clear Session;
  //         sealing WITH Download retains the policy key cleanly across Clear Session.
  const orphanPw = "orphan-policy-cleanup-pw-2026";
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-protocol-version").selectOption("v2");
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill("Unpublished single-use device-bound draft");
  await page.locator("#create-mode-standard").check();
  await page.locator("#create-prot-password").check();
  await page.locator("#create-pw").fill(orphanPw);
  await page.locator("#create-pw-confirm").fill(orphanPw);
  await page.locator("#create-expiration-mode").selectOption("single-use");
  await page.locator("#create-device-bound").selectOption("device-bound");
  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });
  assert.equal(
    (await getPolicyRecordKeys(page)).length,
    1,
    "Sealing a device-bound single-use envelope must register 1 local policy key before download",
  );

  // Do NOT download -> modify a field -> orphan policy key MUST be purged immediately
  await page.locator("#create-note-text").fill("Unpublished single-use device-bound draft — edited");
  assert.equal(
    (await getPolicyRecordKeys(page)).length,
    0,
    "Modifying a Create field without downloading MUST purge orphaned ge_policy_v1:<id> keys",
  );

  // Seal again without downloading -> Clear Session -> orphan policy key MUST also be purged
  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });
  assert.equal((await getPolicyRecordKeys(page)).length, 1, "Re-sealing must register 1 local policy key");
  await page.getByRole("button", { name: "Clear Session" }).click();
  assert.equal(
    (await getPolicyRecordKeys(page)).length,
    0,
    "Clear Session without downloading MUST purge orphaned ge_policy_v1:<id> keys",
  );

  // 5a. Single-use (maxExtractions = 1) device-bound WITH Download -> key retained -> opens once -> 2nd fails closed ENVELOPE_EXPIRED
  const singleUsePw = "single-use-e2e-password-2026";
  const singleUseNote = "Burn-after-1-read device-bound note";
  const singleUsePath = join(fixtureDir, `${browserName}-single-use.genv`);
  await createNoteEnvelope(page, {
    version: "v2",
    noteText: singleUseNote,
    password: singleUsePw,
    expirationMode: "single-use",
    deviceBound: true,
    targetPath: singleUsePath,
  });
  assert.equal(
    (await getPolicyRecordKeys(page)).length,
    1,
    "Downloading a sealed device-bound envelope must retain its ge_policy_v1:<id> key",
  );
  await page.getByRole("button", { name: "Clear Session" }).click();
  assert.equal(
    (await getPolicyRecordKeys(page)).length,
    1,
    "Clear Session AFTER Download must retain the downloaded envelope's ge_policy_v1:<id> key",
  );

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(singleUsePath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(singleUsePw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  assert.equal(await page.locator('[data-panel="open"] pre.code-block').first().textContent(), singleUseNote);
  await page.locator('[data-panel="open"]').getByText(/1 of 1 used/i).first().waitFor({ timeout: 10_000 });

  // 2nd open attempt MUST fail closed with ENVELOPE_EXPIRED
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/ENVELOPE_EXPIRED/i).first().waitFor({ timeout: 25_000 });

  // 5a-bis. Composable Expiration Controls: combine single-use + companion time expiry (and check reverse duration + max UI)
  await page.getByRole("button", { name: "Clear Session" }).click();
  const composablePw = "composable-policy-e2e-pw-2026";
  const composableNote = `Composable single-use + 24h time expiry secret (${browserName})`;
  const composablePath = join(fixtureDir, `${browserName}-composable-policy.genv`);
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-protocol-version").selectOption("v2");
  // Verify duration -> companion max-extractions controls appear cleanly
  await page.locator("#create-expiration-mode").selectOption("duration");
  await page.locator("#create-companion-max-enabled").waitFor({ state: "visible", timeout: 5_000 });
  await page.locator("#create-companion-max-enabled").check();
  await page.locator("#create-companion-max-count").waitFor({ state: "visible", timeout: 5_000 });
  // Combine single-use + companion 24h time expiry + device-bound and seal
  await page.locator("#create-expiration-mode").selectOption("single-use");
  await page.locator("#create-companion-time-enabled").waitFor({ state: "visible", timeout: 5_000 });
  await page.locator("#create-companion-time-enabled").check();
  await page.locator("#create-companion-time-mode").waitFor({ state: "visible", timeout: 5_000 });
  await page.locator("#create-companion-time-mode").selectOption("duration");
  await page.locator("#create-expiration-preset").selectOption("24h");
  await page.locator("#create-device-bound").selectOption("device-bound");
  await page.locator("#create-input-note").check();
  await page.locator("#create-note-text").fill(composableNote);
  await page.locator("#create-mode-standard").check();
  await page.locator("#create-prot-password").check();
  await page.locator("#create-pw").fill(composablePw);
  await page.locator("#create-pw-confirm").fill(composablePw);
  await page.locator("#create-submit-btn").click();
  await page.getByText(/Structurally Verified \(GENV v2\)/i).first().waitFor({ timeout: 45_000 });
  await downloadProtectedCreateOutput(page, composablePath);

  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(composablePath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(composablePw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  assert.equal(await page.locator('[data-panel="open"] pre.code-block').first().textContent(), composableNote);
  const composableExpiryCell = (
    await page.locator("#open-policy-summary tr", { hasText: "Expiration Time (UTC)" }).locator("td").textContent()
  ).trim();
  const composableLimitCell = (
    await page.locator("#open-policy-summary tr", { hasText: "Local Extraction Limit" }).locator("td").textContent()
  ).trim();
  assert.match(
    composableExpiryCell,
    /\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC/,
    `Composable policy summary must show UTC expiration time, got: ${composableExpiryCell}`,
  );
  assert.match(
    composableLimitCell,
    /1 of 1 used/i,
    `Composable policy summary must show extraction count, got: ${composableLimitCell}`,
  );
  console.log(`  [${browserName}] H1 Orphan Policy Cleanup + Composable Expiration (Time + Extraction Limit) PASSED`);

  // 5b. Concurrent 2-tab race on a fresh maxExtractions = 1 device-bound envelope
  await page.getByRole("button", { name: "Clear Session" }).click();
  const racePw = "concurrent-race-pw-2026";
  const raceNote = "Only ONE racing tab may ever read this single-use secret";
  const racePath = join(fixtureDir, `${browserName}-race-single-use.genv`);
  await createNoteEnvelope(page, {
    version: "v2",
    noteText: raceNote,
    password: racePw,
    expirationMode: "single-use",
    deviceBound: true,
    targetPath: racePath,
  });

  const racePageA = await context.newPage();
  const racePageB = await context.newPage();
  const raceErrors = [];
  for (const rp of [racePageA, racePageB]) {
    rp.on("pageerror", (e) => raceErrors.push(e.message));
    await rp.goto(serverInfo.extractUrl, { waitUntil: "networkidle" });
    await rp.waitForSelector("#app:not([hidden])");
    await rp.locator("#open-file-dropzone").setInputFiles(racePath);
    await rp.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
    await rp.locator("#open-envelope-password").fill(racePw);
  }

  const waitOutcome = async (rp) => {
    const okLoc = rp.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first();
    const errLoc = rp.locator('[data-panel="open"] .notice-error').first();
    const winner = await Promise.race([
      okLoc.waitFor({ timeout: 35_000 }).then(() => "ok"),
      errLoc.waitFor({ timeout: 35_000 }).then(() => "err"),
    ]);
    return winner;
  };

  const [raceResA, raceResB] = await Promise.all([
    (async () => {
      await racePageA.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
      return waitOutcome(racePageA);
    })(),
    (async () => {
      await racePageB.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
      return waitOutcome(racePageB);
    })(),
  ]);
  const raceSuccesses = [raceResA, raceResB].filter((r) => r === "ok").length;
  assert.ok(
    raceSuccesses <= 1,
    `Concurrent 2-tab race on maxExtractions=1 MUST allow at most 1 success, got ${raceSuccesses} (${raceResA}, ${raceResB})`,
  );
  assert.equal(raceErrors.length, 0, `Concurrent race page errors: ${raceErrors.join(" | ")}`);
  await racePageA.close();
  await racePageB.close();
  console.log(`  [${browserName}] Concurrent 2-Tab Race on maxExtractions=1 PASSED (outcomes: A=${raceResA}, B=${raceResB}, successes=${raceSuccesses} <= 1)`);

  // 5c. Live Cross-Tab Revocation: Open 2-use envelope in Tab 1 (extract.html), revoke in Tab 2 (index.html Verify)
  await page.getByRole("button", { name: "Clear Session" }).click();
  const revPw = "cross-tab-revoke-pw-2026";
  const revNote = "LIVE_REVOCATION_PLAINTEXT_SENTINEL_789";
  const revPath = join(fixtureDir, `${browserName}-two-use-revoke.genv`);
  await createNoteEnvelope(page, {
    version: "v2",
    noteText: revNote,
    password: revPw,
    expirationMode: "max-extractions",
    maxCount: 2,
    deviceBound: true,
    targetPath: revPath,
  });

  // Open in Tab 1 (extractPage)
  await extractPage.getByRole("button", { name: "Clear Session" }).click();
  await extractPage.locator("#open-file-dropzone").setInputFiles(revPath);
  await extractPage.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await extractPage.locator("#open-envelope-password").fill(revPw);
  await extractPage.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await extractPage.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  assert.equal(
    await extractPage.locator('[data-panel="open"] pre.code-block').first().textContent(),
    revNote,
    "Tab 1 must display unlocked plaintext prior to cross-tab revocation",
  );
  // Extract exact opaque policy ID from Tab 1's #open-policy-summary
  const revPolicyIdHex = (
    await extractPage
      .locator("#open-policy-summary tr", { hasText: "Opaque Policy ID" })
      .locator("td")
      .textContent()
  ).trim();
  assert.match(revPolicyIdHex, /^[0-9a-f]{32}$/, "Opaque policy ID must be 32 lowercase hex chars");

  // Revoke opaque ID in Tab 2 (index.html Verify Policy Manager)
  await page.locator('button.nav-btn[data-view="verify"]').click();
  const policyCard = page.locator("#verify-policy-manager-card .card", { hasText: revPolicyIdHex });
  await policyCard.waitFor({ timeout: 10_000 });
  await policyCard.getByRole("button", { name: /^Revoke$/ }).click();
  await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /^Revoke$/ }).click();

  // Tab 1 (extract.html) MUST immediately wipe plaintext and display #open-revoked-notice!
  await extractPage.locator("#open-revoked-notice").waitFor({ state: "visible", timeout: 10_000 });
  const tab1AfterRevoke = await extractPage.locator('[data-panel="open"]').textContent();
  assert.equal(
    (tab1AfterRevoke ?? "").includes(revNote),
    false,
    "Tab 1 MUST immediately clear decrypted plaintext upon cross-tab revocation",
  );
  console.log(`  [${browserName}] Live Cross-Tab Revocation (Verify -> extract.html #open-revoked-notice + plaintext wipe) PASSED`);

  // 5d. Session-Only Envelope: opens in same tab before reload -> reload destroys RAM key -> fails closed!
  await page.getByRole("button", { name: "Clear Session" }).click();
  const sessPw = "session-only-ram-key-pw-2026";
  const sessNote = "Volatile RAM-only session secret destroyed on page reload";
  const sessPath = join(fixtureDir, `${browserName}-session-only.genv`);
  const lsCountBeforeSession = await page.evaluate(() => localStorage.length);
  await createNoteEnvelope(page, {
    version: "v2",
    noteText: sessNote,
    password: sessPw,
    expirationMode: "session-only",
    deviceBound: true,
    targetPath: sessPath,
  });
  const lsCountAfterSession = await page.evaluate(() => localStorage.length);
  assert.equal(
    lsCountAfterSession,
    lsCountBeforeSession,
    "Session-only creation MUST perform zero localStorage writes",
  );

  // Open in SAME tab before reload -> MUST succeed
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(sessPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(sessPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  assert.equal(await page.locator('[data-panel="open"] pre.code-block').first().textContent(), sessNote);

  // Reload page -> volatile RAM key is destroyed -> MUST fail closed (ENVELOPE_EXPIRED)
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForSelector("#app:not([hidden])");
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(sessPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(sessPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/ENVELOPE_EXPIRED/i).first().waitFor({ timeout: 25_000 });

  // 5e. Modal WCAG (aria-modal, Tab trap, Escape, Clear Session dismissal) & Wipe All Local Policy & Keys
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator("#verify-wipe-all-policies-btn").click();
  await page.locator("dialog.ge-dialog[open]").waitFor({ state: "visible", timeout: 5_000 });
  const modalMeta = await page.evaluate(() => {
    const dlg = document.querySelector("dialog.ge-dialog[open]");
    if (!dlg) return null;
    const desc = (dlg.getAttribute("aria-describedby") || "").trim().split(/\s+/).filter(Boolean);
    const firstBtn = dlg.querySelector("button");
    if (firstBtn instanceof HTMLElement) firstBtn.focus();
    return {
      ariaModal: dlg.getAttribute("aria-modal"),
      descResolved: desc.length >= 2 && desc.every((id) => !!document.getElementById(id)),
    };
  });
  assert.equal(modalMeta?.ariaModal, "true", "Confirm dialog must expose aria-modal=true");
  assert.equal(modalMeta?.descResolved, true, "Confirm dialog aria-describedby must resolve message + details elements");
  await page.keyboard.press("Tab");
  assert.equal(
    await page.evaluate(() => !!document.querySelector("dialog.ge-dialog[open]")?.contains(document.activeElement)),
    true,
    "Tab must stay trapped inside open modal dialog",
  );
  await page.keyboard.press("Shift+Tab");
  assert.equal(
    await page.evaluate(() => !!document.querySelector("dialog.ge-dialog[open]")?.contains(document.activeElement)),
    true,
    "Shift+Tab must stay trapped inside open modal dialog",
  );
  await page.keyboard.press("Escape");
  await page.locator("dialog.ge-dialog[open]").waitFor({ state: "detached", timeout: 5_000 });

  // Verify Clear Session closes an active confirm dialog immediately (dismissAllConfirmDialogs)
  await page.locator("#verify-wipe-all-policies-btn").click();
  await page.locator("dialog.ge-dialog[open]").waitFor({ state: "visible", timeout: 5_000 });
  await page.evaluate(() => {
    const btn = Array.from(document.querySelectorAll("header button")).find((b) =>
      b.textContent?.includes("Clear Session"),
    );
    if (btn instanceof HTMLElement) btn.click();
  });
  await page.locator("dialog.ge-dialog[open]").waitFor({ state: "detached", timeout: 5_000 });

  // Now perform actual Wipe All Local Policy & Keys -> returns localStorage.length === 0!
  await page.locator("#verify-wipe-all-policies-btn").click();
  await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Wipe All Local Policy & Keys/i }).click();
  await page.locator("#verify-policy-manager-card").getByText(/All Local Policy & Keys Wiped/i).first().waitFor({ timeout: 10_000 });
  assert.equal(
    await page.evaluate(() => localStorage.length),
    0,
    "Wipe All Local Policy & Keys MUST leave localStorage.length === 0",
  );
  console.log(`  [${browserName}] Modal A11y/Dismissal, Single-Use, Session-Only Reload Expiry, & Wipe All PASSED`);

  // 5f. Corrupted-localStorage Recovery UI on BOTH Verify Policy Manager and extract.html
  await page.evaluate(() => {
    localStorage.setItem("ge_policy_v1:0123456789abcdef0123456789abcdef", "{corrupted-json");
    localStorage.setItem("ge_policy_v1:__hwm", "corrupted-hwm-record");
  });
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForSelector("#app:not([hidden])");
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page
    .locator("#verify-policy-manager-card")
    .getByText(/Corrupted Local Policy Storage Detected/i)
    .first()
    .waitFor({ timeout: 10_000 });
  assert.equal(
    await page.locator("#verify-wipe-all-policies-btn").isDisabled(),
    false,
    "Verify Wipe All button MUST be enabled when corrupted policy storage is detected",
  );

  await extractPage.reload({ waitUntil: "networkidle" });
  await extractPage.waitForSelector("#app:not([hidden])");
  await extractPage
    .locator("#extract-policy-panel")
    .getByText(/Corrupted Local Policy Storage Detected/i)
    .first()
    .waitFor({ timeout: 10_000 });
  assert.equal(
    await extractPage.locator("#extract-wipe-all-policies-btn").isDisabled(),
    false,
    "extract.html Wipe All button MUST be enabled when corrupted policy storage is detected",
  );

  // Recover cleanly via Wipe All Local Policy & Keys
  await page.locator("#verify-wipe-all-policies-btn").click();
  await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Wipe All Local Policy & Keys/i }).click();
  await page.locator("#verify-policy-manager-card").getByText(/All Local Policy & Keys Wiped/i).first().waitFor({ timeout: 10_000 });
  assert.equal(await page.evaluate(() => localStorage.length), 0, "Recovery wipe must clear corrupted localStorage");
  assert.equal(
    await page.locator("#verify-policy-manager-card").getByText(/Corrupted Local Policy Storage Detected/i).count(),
    0,
    "Corruption warning must clear after recovery wipe",
  );
  console.log(`  [${browserName}] Corrupted-localStorage Recovery UI (Verify + extract.html -> Wipe All) PASSED`);

  // -------------------------------------------------------------------------
  // 6. Tor Browser Safer Simulation (WebAssembly & OffscreenCanvas disabled in Window & Workers,
  //    Canvas getImageData/toDataURL/toBlob blocked, Offline=true)
  //    PNG (HPKE) + BMP (mobile-tor Argon2id + Deniable Dual-Compartment) + JPEG (mobile-tor) + extract.html!
  // -------------------------------------------------------------------------
  const torContext = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
  await attachCspTracker(torContext);
  await torContext.addInitScript(() => {
    try {
      Object.defineProperty(globalThis, "WebAssembly", { value: undefined, configurable: true });
    } catch { /* ignore */ }
    try {
      Object.defineProperty(globalThis, "OffscreenCanvas", { value: undefined, configurable: true });
    } catch { /* ignore */ }
    const origGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (...args) {
      const ctx = origGetContext.apply(this, args);
      if (ctx && typeof ctx.getImageData === "function") {
        ctx.getImageData = () => {
          throw new Error("Tor Browser Canvas getImageData blocked");
        };
      }
      return ctx;
    };
    HTMLCanvasElement.prototype.toDataURL = () => {
      throw new Error("Tor Browser Canvas toDataURL blocked");
    };
    HTMLCanvasElement.prototype.toBlob = () => {
      throw new Error("Tor Browser Canvas toBlob blocked");
    };
  });
  const torErrors = [];
  const torExternal = [];
  let torOffline = false;
  await torContext.route("**/*", async (route) => {
    const url = route.request().url();
    if (url.startsWith("blob:") || url.startsWith("data:")) return route.continue();
    if (!url.startsWith(serverInfo.origin)) {
      torExternal.push(url);
      return route.abort();
    }
    if (torOffline) return route.abort();
    const pathname = new URL(url).pathname;
    if (/\/assets\/(?:crypto-worker|stego-worker|decode-worker)-[^/]+\.js$/.test(pathname)) {
      const resp = await route.fetch();
      const body = await resp.text();
      return route.fulfill({ response: resp, body: `${TOR_WORKER_SHIM}${body}` });
    }
    if (pathname.endsWith("/") || pathname.endsWith(".html")) {
      const resp = await route.fetch();
      let html = await resp.text();
      // Only strip SRI on shimmed worker modulepreloads; transitive chunks stay SRI-verified!
      html = html.replace(/<link\b[^>]*rel="modulepreload"[^>]*>/gi, (tag) =>
        /(?:crypto-worker|stego-worker|decode-worker)-/.test(tag)
          ? tag.replace(/\s+integrity="[^"]*"/gi, "")
          : tag,
      );
      return route.fulfill({ response: resp, body: html });
    }
    return route.continue();
  });
  const torPage = await torContext.newPage();
  torPage.on("pageerror", (e) => torErrors.push(`pageerror: ${e.message}`));
  torPage.on("console", (m) => {
    if (m.type() !== "error") return;
    const txt = m.text();
    if (torOffline && /failed to load resource|offline|net::err_internet_disconnected/i.test(txt)) return;
    torErrors.push(txt);
  });
  await torPage.goto(serverInfo.baseUrl, { waitUntil: "networkidle" });
  await torPage.waitForSelector("#app:not([hidden])");
  assert.equal(await torPage.evaluate(() => typeof globalThis.WebAssembly), "undefined", "Tor simulation must disable WebAssembly");
  assert.equal(await torPage.evaluate(() => typeof globalThis.OffscreenCanvas), "undefined", "Tor simulation must disable OffscreenCanvas");

  // Preload standalone extract.html inside torContext before switching offline
  const torExtractPage = await torContext.newPage();
  torExtractPage.on("pageerror", (e) => torErrors.push(`tor-extract pageerror: ${e.message}`));
  torExtractPage.on("console", (m) => {
    if (m.type() !== "error") return;
    const txt = m.text();
    if (torOffline && /failed to load resource|offline|net::err_internet_disconnected/i.test(txt)) return;
    torErrors.push(`tor-extract: ${txt}`);
  });
  await torExtractPage.goto(serverInfo.extractUrl, { waitUntil: "networkidle" });
  await torExtractPage.waitForSelector("#app:not([hidden])");
  await torExtractPage.waitForSelector("#extract-policy-panel");

  // 6a. Tor Safer HPKE + 128x128 PNG Stego
  await torPage.locator('input[type="radio"][value="note"]').check();
  await torPage.locator("#create-note-text").fill("Tor Safer Pure-JS HPKE + PNG Stego Payload");
  await torPage.locator('input[type="radio"][value="png"]').check();
  await torPage.locator("#create-png-carrier").setInputFiles(pngPath);
  await torPage.locator('[data-panel="create"]').getByText(/128 × 128|128x128/i).first().waitFor({ timeout: 15_000 });

  await torPage.locator('input[type="radio"][value="recipients"]').check();
  await torPage.locator('[data-panel="create"] details summary').filter({ hasText: /Keypair/i }).click();
  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Generate New X25519 Keypair/i }).click();
  await torPage.locator('[data-panel="create"] .qr-container svg').waitFor({ timeout: 10_000 });

  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Reveal Private Key/i }).click();
  const pubKeyText = (
    await torPage.locator('[data-panel="create"]').locator("text=/gepub1[0-9a-z]+/").first().textContent()
  ).trim();
  const secKeyText = (await torPage.locator("#create-generated-privkey").inputValue()).trim();
  assert.ok(pubKeyText.startsWith("gepub1"), "Generated public key must start with gepub1");
  assert.ok(secKeyText.startsWith("gesec1"), "Generated private key must start with gesec1");

  await torPage.locator("#create-recipient-input").fill(pubKeyText);
  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Add Recipient Key/i }).click();
  await torPage.locator("#create-submit-btn").click();
  await torPage.locator('[data-panel="create"]').getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 45_000 });

  const stegoPngPath = join(fixtureDir, `${browserName}-tor-carrier.png`);
  const stegoPngBytes = await downloadProtectedCreateOutput(torPage, stegoPngPath);
  assert.equal(
    stegoPngBytes.subarray(0, 8).toString("hex"),
    "89504e470d0a1a0a",
    `Downloaded stego PNG invalid magic (${stegoPngBytes.length} B)`,
  );

  // 6b. Tor Safer Password (mobile-tor Argon2id) + Deniable Dual-Compartment + BMP carrier
  await torPage.getByRole("button", { name: "Clear Session" }).click();
  await torPage.getByRole("button", { name: "Mode: Beginner" }).click();
  const torConfPw = "tor-safer-conf-mobile-pw-2026";
  const torDecoyPw = "tor-safer-decoy-mobile-pw-2026";
  const torConfNote = `Tor Safer mobile-tor Argon2id confidential note (${browserName})`;
  const torDecoyNote = `Tor Safer weekend hiking gear checklist (${browserName})`;

  await torPage.locator("#create-input-note").check();
  await torPage.locator("#create-note-text").fill(torConfNote);
  await torPage.locator("#create-mode-stego").check();
  await torPage.locator("#create-png-carrier").setInputFiles(gpsJpegPath);
  await torPage.locator('[data-panel="create"]').getByText(/400 × 300/i).first().waitFor({ timeout: 15_000 });
  await torPage.locator("#create-carrier-format").selectOption("bmp");
  await torPage.locator("#create-resize-width").fill("240");
  await torPage.locator("#create-resize-height").fill("180");
  await torPage.locator("#create-prot-password").check();
  await torPage.locator("#create-argon2-preset").selectOption("mobile-tor");
  await torPage.locator("#create-pw").fill(torConfPw);
  await torPage.locator("#create-pw-confirm").fill(torConfPw);
  await torPage.locator("#create-decoy-enabled").check();
  await torPage.locator("#create-decoy-note-input").fill(torDecoyNote);
  await torPage.locator("#create-decoy-password").fill(torDecoyPw);
  await torPage.locator("#create-decoy-password-confirm").fill(torDecoyPw);
  await torPage.locator("#create-submit-btn").click();
  await torPage.locator('[data-panel="create"]').getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });

  const torBmpPath = join(fixtureDir, `${browserName}-tor-deniable.bmp`);
  const torBmpBytes = await downloadProtectedCreateOutput(torPage, torBmpPath);
  assert.equal(torBmpBytes.subarray(0, 2).toString("ascii"), "BM", "Tor Safer BMP carrier invalid magic");

  // 6c. Tor Safer Password (mobile-tor Argon2id) + JPEG carrier (320x240)
  await torPage.locator("#create-decoy-enabled").uncheck();
  await torPage.locator("#create-carrier-format").selectOption("jpeg");
  await torPage.locator("#create-resize-width").fill("320");
  await torPage.locator("#create-resize-height").fill("240");
  await torPage.locator("#create-submit-btn").click();
  await torPage.locator('[data-panel="create"]').getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });

  const torJpegPath = join(fixtureDir, `${browserName}-tor-mobile.jpg`);
  const torJpegBytes = await downloadProtectedCreateOutput(torPage, torJpegPath);
  assert.equal(torJpegBytes.subarray(0, 3).toString("hex"), "ffd8ff", "Tor Safer JPEG carrier invalid magic");

  // 6d. NOW BLOCK ALL NETWORK COMPLETELY on torContext to verify offline PNG/BMP/JPEG extract + decrypt on BOTH index.html and extract.html!
  torOffline = true;
  if (browserName !== "webkit") {
    await torContext.setOffline(true);
  }
  const hitsBeforeOffline = serverInfo.getHitCount();

  // Offline PNG HPKE decrypt on torPage (index.html)
  await torPage.locator('button.nav-btn[data-view="open"]').click();
  await torPage.locator("#open-file-dropzone").setInputFiles(stegoPngPath);
  await torPage.locator('[data-panel="open"]').getByText(/Recipient Key|X25519|Slot/i).first().waitFor({ timeout: 15_000 });
  // GENV v2 always has both shared Argon2id header and HPKE slots for deniability; explicitly select Private Key method
  await torPage.locator("#open-method-x25519").check();
  await torPage.locator("#open-private-key").fill(secKeyText);
  await torPage.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await torPage.locator('[data-panel="open"]').getByText(/Tor Safer Pure-JS HPKE \+ PNG Stego Payload/).first().waitFor({ timeout: 25_000 });

  // Offline BMP deniable dual-compartment (decoy + confidential) AND JPEG (mobile-tor) on torExtractPage (extract.html)
  await verifyExtractHtmlCarrier(torExtractPage, {
    method: "file-picker",
    filePath: torBmpPath,
    filename: "tor-deniable.bmp",
    mimeType: "image/bmp",
    password: torDecoyPw,
    expectedPlaintext: torDecoyNote,
    assertZeroStorage: true,
  });
  const torDecoyPanelText = await torExtractPage.locator('[data-panel="open"]').textContent();
  assert.equal(/decoy/i.test(torDecoyPanelText ?? ""), false, "Tor Safer extract.html must NEVER show 'Decoy'");

  await torExtractPage.locator("#open-envelope-password").fill(torConfPw);
  await torExtractPage.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await torExtractPage.locator('[data-panel="open"]').getByText(torConfNote).first().waitFor({ timeout: 30_000 });
  assert.equal(
    await torExtractPage.locator('[data-panel="open"] pre.code-block').first().textContent(),
    torConfNote,
    "Tor Safer extract.html must open BMP confidential compartment identically",
  );

  await verifyExtractHtmlCarrier(torExtractPage, {
    method: "file-picker",
    filePath: torJpegPath,
    filename: "tor-mobile.jpg",
    mimeType: "image/jpeg",
    password: torConfPw,
    expectedPlaintext: torConfNote,
    assertZeroStorage: true,
  });

  assert.equal(serverInfo.getHitCount(), hitsBeforeOffline, "Zero HTTP server hits permitted while browser is offline");
  assert.deepEqual(torExternal, [], `Tor Safer unexpected external requests: ${torExternal.join(", ")}`);
  await assertZeroCspViolations(torPage, `${browserName}:tor-safer`);
  await assertZeroCspViolations(torExtractPage, `${browserName}:tor-safer-extract`);
  assert.equal(torErrors.length, 0, `Tor Safer E2E console/page errors: ${torErrors.join(" | ")}`);
  await torContext.close();
  console.log(
    `  [${browserName}] Tor Safer (WASM+OffscreenCanvas+Canvas blocked, Offline=true) PNG(HPKE)+BMP(Deniable mobile-tor)+JPEG(mobile-tor) & extract.html PASSED`,
  );

  // -------------------------------------------------------------------------
  // 7. Tor Browser Safest Simulation (javaScriptEnabled: false) on BOTH index.html & extract.html
  // -------------------------------------------------------------------------
  const safestContext = await browser.newContext({ javaScriptEnabled: false });
  const safestPage = await safestContext.newPage();
  const safestExternal = [];
  await safestPage.route("**/*", (route) => {
    const url = route.request().url();
    if (!url.startsWith(serverInfo.origin)) {
      safestExternal.push(url);
      return route.abort();
    }
    return route.continue();
  });
  for (const [label, targetUrl] of [
    ["index.html", serverInfo.baseUrl],
    ["extract.html", serverInfo.extractUrl],
  ]) {
    await safestPage.goto(targetUrl, { waitUntil: "domcontentloaded" });
    await safestPage.locator("noscript").getByText(/JavaScript is Disabled/i).first().waitFor({ state: "visible", timeout: 10_000 });
    const noscriptVisible = await safestPage.locator("noscript .static-banner").isVisible();
    assert.equal(noscriptVisible, true, `Tor Safest <noscript> banner must be visible on ${label}`);
  }
  assert.equal(safestExternal.length, 0, `Tor Safest unexpected external requests: ${safestExternal.join(", ")}`);
  await safestContext.close();
  console.log(`  [${browserName}] Tor Safest (JS disabled) <noscript> Banner on index.html + extract.html PASSED`);

  // -------------------------------------------------------------------------
  // 8. I2P HTTP-Only Non-Secure Context Simulation (Phase 15)
  //    Nested subpath /i2p-subpath/ghostenvelope/, crypto.subtle/clipboard/locks/caches/randomUUID removed in Window+Workers
  // -------------------------------------------------------------------------
  const i2pContext = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
  await attachCspTracker(i2pContext);
  await i2pContext.addInitScript(() => {
    const undefProp = (obj, prop) => {
      if (!obj) return;
      try {
        Object.defineProperty(obj, prop, { value: undefined, configurable: true });
      } catch {
        try {
          delete obj[prop];
        } catch {
          /* ignore */
        }
      }
    };
    if (typeof globalThis.crypto !== "undefined") {
      undefProp(globalThis.crypto, "subtle");
      undefProp(globalThis.crypto, "randomUUID");
      if (typeof Crypto !== "undefined" && Crypto.prototype) {
        undefProp(Crypto.prototype, "subtle");
        undefProp(Crypto.prototype, "randomUUID");
      }
    }
    if (typeof navigator !== "undefined") {
      undefProp(navigator, "clipboard");
      undefProp(navigator, "locks");
      if (typeof Navigator !== "undefined" && Navigator.prototype) {
        undefProp(Navigator.prototype, "clipboard");
        undefProp(Navigator.prototype, "locks");
      }
    }
    undefProp(globalThis, "caches");
  });

  const i2pErrors = [];
  const i2pExternal = [];
  await i2pContext.route("**/*", async (route) => {
    const url = route.request().url();
    if (url.startsWith("blob:") || url.startsWith("data:")) return route.continue();
    if (!url.startsWith(i2pServerInfo.origin)) {
      i2pExternal.push(url);
      return route.abort();
    }
    const pathname = new URL(url).pathname;
    if (/\/assets\/(?:crypto-worker|stego-worker|decode-worker)-[^/]+\.js$/.test(pathname)) {
      const resp = await route.fetch();
      const body = await resp.text();
      return route.fulfill({ response: resp, body: `${I2P_WORKER_SHIM}${body}` });
    }
    if (pathname.endsWith("/") || pathname.endsWith(".html")) {
      const resp = await route.fetch();
      let html = await resp.text();
      // Only strip SRI on shimmed worker modulepreloads; transitive chunks stay SRI-verified!
      html = html.replace(/<link\b[^>]*rel="modulepreload"[^>]*>/gi, (tag) =>
        /(?:crypto-worker|stego-worker|decode-worker)-/.test(tag)
          ? tag.replace(/\s+integrity="[^"]*"/gi, "")
          : tag,
      );
      return route.fulfill({ response: resp, body: html });
    }
    return route.continue();
  });

  const i2pPage = await i2pContext.newPage();
  i2pPage.on("pageerror", (e) => i2pErrors.push(`pageerror: ${e.message}`));
  i2pPage.on("console", (m) => {
    if (m.type() === "error") i2pErrors.push(`console.error: ${m.text()}`);
  });

  await i2pPage.goto(i2pServerInfo.baseUrl, { waitUntil: "networkidle" });
  await i2pPage.waitForSelector("#app:not([hidden])");

  const i2pCaps = await i2pPage.evaluate(() => ({
    subtle: typeof crypto?.subtle,
    randomUUID: typeof crypto?.randomUUID,
    clipboard: typeof navigator?.clipboard,
    locks: typeof navigator?.locks,
    caches: typeof globalThis.caches,
  }));
  assert.equal(i2pCaps.subtle, "undefined", "I2P simulation must remove crypto.subtle");
  assert.equal(i2pCaps.clipboard, "undefined", "I2P simulation must remove navigator.clipboard");
  assert.equal(i2pCaps.locks, "undefined", "I2P simulation must remove navigator.locks");
  assert.equal(i2pCaps.caches, "undefined", "I2P simulation must remove globalThis.caches");
  assert.equal(i2pCaps.randomUUID, "undefined", "I2P simulation must remove crypto.randomUUID");

  // Wave 2: Verify Plain-HTTP pure-JS AES-256-GCM timing notice & one-click switch CTA appear in Create
  const i2pCreatePanel = i2pPage.locator('[data-panel="create"]');
  await i2pCreatePanel
    .getByText(/Plain-HTTP Context — Pure-JS AES-256-GCM Active/i)
    .first()
    .waitFor({ state: "visible", timeout: 10_000 });
  const i2pSwitchXchachaBtn = i2pCreatePanel.getByRole("button", { name: /^Switch to XChaCha20-Poly1305$/ });
  await i2pSwitchXchachaBtn.waitFor({ state: "visible", timeout: 5_000 });

  // Create GENV v2 AES-256-GCM + PNG carrier + device-bound policy over nested HTTP subpath
  const i2pPw = "i2p-eepsite-http-only-pw-2026";
  const i2pNote = `I2P HTTP-only nested subpath GENV v2 AES-256-GCM device-bound payload (${browserName})`;
  const i2pXchachaNote = `I2P HTTP-only pure-JS XChaCha20-Poly1305 BMP carrier payload (${browserName})`;

  await i2pPage.locator("#create-input-note").check();
  await i2pPage.locator("#create-note-text").fill(i2pNote);
  await i2pPage.locator("#create-mode-stego").check();
  await i2pPage.locator("#create-png-carrier").setInputFiles(gpsJpegPath);
  await i2pCreatePanel.getByText(/400 × 300/i).first().waitFor({ timeout: 15_000 });
  await i2pPage.locator("#create-carrier-format").selectOption("png");
  await i2pPage.locator("#create-pw").fill(i2pPw);
  await i2pPage.locator("#create-pw-confirm").fill(i2pPw);
  await i2pPage.locator("#create-expiration-mode").selectOption("single-use");
  await i2pPage.locator("#create-device-bound").selectOption("device-bound");

  await i2pPage.locator("#create-submit-btn").click();
  await i2pCreatePanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  const i2pPngPath = join(fixtureDir, `${browserName}-i2p-device-bound.png`);
  const i2pPngBytes = await downloadProtectedCreateOutput(i2pPage, i2pPngPath);
  assert.equal(i2pPngBytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "I2P PNG carrier invalid magic");

  // Also create a portable JPEG carrier on the same I2P non-secure context
  await i2pPage.locator("#create-expiration-mode").selectOption("never");
  await i2pPage.locator("#create-device-bound").selectOption("portable");
  await i2pPage.locator("#create-carrier-format").selectOption("jpeg");
  await i2pPage.locator("#create-submit-btn").click();
  await i2pCreatePanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  const i2pJpegPath = join(fixtureDir, `${browserName}-i2p-portable.jpg`);
  const i2pJpegBytes = await downloadProtectedCreateOutput(i2pPage, i2pJpegPath);
  assert.equal(i2pJpegBytes.subarray(0, 3).toString("hex"), "ffd8ff", "I2P JPEG carrier invalid magic");

  // Click one-click "Switch to XChaCha20-Poly1305" CTA -> verify #create-aead switches & notice clears,
  // then create a BMP carrier using the switched constant-time pure-JS XChaCha20-Poly1305 AEAD!
  await i2pPage.locator("#create-note-text").fill(i2pXchachaNote);
  await i2pSwitchXchachaBtn.click();
  assert.equal(
    await i2pPage.locator("#create-aead").inputValue(),
    "xchacha20-poly1305",
    'One-click "Switch to XChaCha20-Poly1305" CTA must switch #create-aead to xchacha20-poly1305',
  );
  assert.equal(
    await i2pCreatePanel.getByText(/Plain-HTTP Context — Pure-JS AES-256-GCM Active/i).count(),
    0,
    "Pure-JS AES-256-GCM notice must disappear after switching to XChaCha20-Poly1305",
  );
  await i2pCreatePanel.locator("details summary").filter({ hasText: /Advanced Encryption Options/i }).click();
  assert.equal(
    await i2pPage.locator("#create-aead").inputValue(),
    "xchacha20-poly1305",
    "Visible #create-aead dropdown must reflect xchacha20-poly1305 after one-click CTA switch",
  );
  await i2pPage.locator("#create-carrier-format").selectOption("bmp");
  await i2pPage.locator("#create-resize-width").fill("240");
  await i2pPage.locator("#create-resize-height").fill("180");
  await i2pPage.locator("#create-submit-btn").click();
  await i2pCreatePanel.getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 60_000 });
  const i2pBmpPath = join(fixtureDir, `${browserName}-i2p-xchacha.bmp`);
  const i2pBmpBytes = await downloadProtectedCreateOutput(i2pPage, i2pBmpPath);
  assert.equal(i2pBmpBytes.subarray(0, 2).toString("ascii"), "BM", "I2P BMP carrier invalid magic");

  // Navigate to nested subpath /i2p-subpath/ghostenvelope/extract.html and extract PNG, JPEG, and BMP carriers!
  await i2pPage.goto(i2pServerInfo.extractUrl, { waitUntil: "networkidle" });
  await i2pPage.waitForSelector("#app:not([hidden])");

  // Extract device-bound single-use PNG carrier -> succeeds once, 2nd attempt fails ENVELOPE_EXPIRED
  await verifyExtractHtmlCarrier(i2pPage, {
    method: "file-picker",
    filePath: i2pPngPath,
    filename: "i2p-device-bound.png",
    mimeType: "image/png",
    password: i2pPw,
    expectedPlaintext: i2pNote,
    assertZeroStorage: false,
  });
  await i2pPage.locator('[data-panel="open"]').getByText(/1 of 1 used/i).first().waitFor({ timeout: 10_000 });

  // Verify non-secure-context clipboard fallback captures exact plaintext & cleans up temporary offscreen textarea
  await i2pPage.evaluate(() => {
    window.__i2pCopyCalls = [];
    const origExec = typeof document.execCommand === "function" ? document.execCommand.bind(document) : null;
    document.execCommand = (cmd, ...rest) => {
      const activeVal =
        document.activeElement && "value" in document.activeElement
          ? String(document.activeElement.value)
          : null;
      window.__i2pCopyCalls.push({ cmd, activeVal });
      return origExec ? origExec(cmd, ...rest) : false;
    };
  });
  await i2pPage.locator('[data-panel="open"]').getByRole("button", { name: /Copy Text/i }).click();
  await i2pPage
    .locator('[data-panel="open"]')
    .getByText(/Copied note text to clipboard|Clipboard copy was unavailable/i)
    .first()
    .waitFor({ timeout: 10_000 });
  const i2pCopyAudit = await i2pPage.evaluate(() => ({
    calls: window.__i2pCopyCalls || [],
    strayOffscreenTextareas: document.querySelectorAll("textarea.sr-only").length,
  }));
  assert.equal(i2pCopyAudit.calls.length, 1, "I2P clipboard fallback must invoke document.execCommand('copy') once");
  assert.equal(i2pCopyAudit.calls[0]?.cmd, "copy", "I2P clipboard fallback must invoke copy command");
  assert.equal(i2pCopyAudit.calls[0]?.activeVal, i2pNote, "I2P clipboard fallback must select exact decrypted note text");
  assert.equal(i2pCopyAudit.strayOffscreenTextareas, 0, "I2P clipboard fallback must remove temporary textarea after copy");

  await i2pPage.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await i2pPage.locator('[data-panel="open"]').getByText(/ENVELOPE_EXPIRED/i).first().waitFor({ timeout: 25_000 });

  // Extract portable JPEG carrier via paste event (works without navigator.clipboard!)
  await verifyExtractHtmlCarrier(i2pPage, {
    method: "paste",
    filePath: i2pJpegPath,
    filename: "i2p-portable.jpg",
    mimeType: "image/jpeg",
    password: i2pPw,
    expectedPlaintext: i2pNote,
    assertZeroStorage: false,
  });

  // Extract BMP carrier sealed with XChaCha20-Poly1305 on I2P non-secure context
  await verifyExtractHtmlCarrier(i2pPage, {
    method: "file-picker",
    filePath: i2pBmpPath,
    filename: "i2p-xchacha.bmp",
    mimeType: "image/bmp",
    password: i2pPw,
    expectedPlaintext: i2pXchachaNote,
    assertZeroStorage: false,
  });
  await i2pPage.locator('[data-panel="open"]').getByText(/XChaCha20-Poly1305/i).first().waitFor({ timeout: 10_000 });

  // Wipe All from extract.html compact policy panel
  await i2pPage.locator("#extract-wipe-all-policies-btn").click();
  await i2pPage.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Wipe All Local Policy & Keys/i }).click();
  await i2pPage.locator("#extract-policy-panel").getByText(/Local Policy & Keys Wiped/i).first().waitFor({ timeout: 10_000 });
  assert.equal(await i2pPage.evaluate(() => localStorage.length), 0, "I2P Wipe All must clear localStorage");

  await assertZeroCspViolations(i2pPage, `${browserName}:i2p`);
  assert.equal(i2pExternal.length, 0, `I2P external requests forbidden: ${i2pExternal.join(", ")}`);
  assert.equal(i2pErrors.length, 0, `I2P console/page errors: ${i2pErrors.join(" | ")}`);
  await i2pContext.close();
  console.log(
    `  [${browserName}] I2P HTTP-Only Non-Secure Context (Window+Workers shimmed) Create + Extract (PNG+BMP[XChaCha20]+JPEG+Clipboard+Device-Bound) PASSED`,
  );

  // -------------------------------------------------------------------------
  // 9. GhostPay Create & Open Workflow (tampered gpr.json rejected, valid signed gpr.json, pinned signer, bit-exact export)
  // -------------------------------------------------------------------------
  await page.locator('button.nav-btn[data-view="ghostpay"]').click();

  // First upload a tampered gpr.json and verify role="alert" error notice
  const tamperedGprText = gprBytes.toString("utf8").replace(/#gpi=v1\.([A-Za-z0-9_-]{8})/, (_m, p) => {
    const flipped = (p[0] === "A" ? "B" : "A") + p.slice(1);
    return `#gpi=v1.${flipped}`;
  });
  const tamperedGprPath = join(fixtureDir, `${browserName}-tampered.gpr.json`);
  writeFileSync(tamperedGprPath, tamperedGprText, "utf8");
  await page.locator("#gp-create-artifact-file").setInputFiles(tamperedGprPath);
  await page.locator('#gp-panel-create .notice-error[role="alert"]').first().waitFor({ timeout: 15_000 });

  // Now upload the authentic signed synthetic gpr.json
  await page.locator("#gp-create-artifact-file").setInputFiles(gprPath);
  await page.locator("#gp-panel-create").getByText(/Valid Self-Signature/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#gp-panel-create").getByText(/Base Sepolia/i).first().waitFor({ timeout: 10_000 });
  assert.equal(await page.evaluate(() => window.__gpXss), undefined, "GhostPay line item XSS must NEVER execute");

  const gpPw = "ghostpay-e2e-passphrase-2026";
  await page.locator("#gp-create-envelope-password").fill(gpPw);
  await page.locator("#gp-panel-create").getByRole("button", { name: /Seal GhostPay Envelope/i }).click();
  await page.locator("#gp-panel-create").getByText(/Envelope Ready for Local Download/i).first().waitFor({ timeout: 45_000 });

  const [gpEnvDl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator("#gp-panel-create").getByRole("button", { name: /Download ghostpay-/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download/i }).click();
    })(),
  ]);
  const gpEnvPath = join(fixtureDir, `${browserName}-ghostpay-e2e.genv`);
  await gpEnvDl.saveAs(gpEnvPath);

  await page.locator("#gp-tab-open").click();
  await page.locator("#gp-open-envelope-file").setInputFiles(gpEnvPath);
  await page.locator("#gp-open-pinned-signer").fill(signerHex);
  await page.locator("#gp-open-password").fill(gpPw);
  await page.locator("#gp-panel-open").getByRole("button", { name: /Extract, Decrypt & Verify GhostPay Artifact/i }).click();
  await page.locator("#gp-panel-open").getByText(/Matches Your Pinned Signer Key/i).first().waitFor({ timeout: 30_000 });

  const [gpExportDl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator("#gp-panel-open").getByRole("button", { name: /Export Unmodified File for GhostPay Review/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Export/i }).click();
    })(),
  ]);
  const gpExportPath = join(fixtureDir, `${browserName}-exported-gpr.json`);
  await gpExportDl.saveAs(gpExportPath);
  const exportedBytes = readFileSync(gpExportPath);
  assert.deepEqual(exportedBytes, gprBytes, "Exported GhostPay request file MUST be bit-for-bit unmodified");
  console.log(`  [${browserName}] GhostPay Create -> Open -> Pin -> Bit-Exact Export PASSED`);

  // -------------------------------------------------------------------------
  // 9b. Open -> GhostPay Single-Use Ephemeral Handoff (Wave 2)
  //     Consume single-use device-bound GhostPay .genv in Open -> Switch to GhostPay Tab ->
  //     pre-populated (valid signature, pin, bit-exact export) WITHOUT 2nd extraction -> Clear Session wipes cleanly!
  // -------------------------------------------------------------------------
  await page.getByRole("button", { name: "Clear Session" }).click();
  const gpHandoffPw = "ghostpay-single-use-handoff-pw-2026";
  const gpHandoff = await buildSingleUseDeviceBoundGhostPayEnvelope(gprBytes, gpHandoffPw);
  const gpHandoffEnvPath = join(fixtureDir, `${browserName}-ghostpay-single-use-handoff.genv`);
  writeFileSync(gpHandoffEnvPath, gpHandoff.envelopeBytes);

  // Seed the sealed envelope's local device wrapping key & HWM record in localStorage
  await page.evaluate(
    ({ storageKey, storageValue, hwmKey, hwmValue }) => {
      localStorage.setItem(hwmKey, hwmValue);
      localStorage.setItem(storageKey, storageValue);
    },
    gpHandoff,
  );

  // Open in Open tab (consumes the 1 allowed extraction and deletes local DWK)
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(gpHandoffEnvPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(gpHandoffPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 30_000 });
  await page.locator("#open-policy-summary").getByText(/1 of 1 used/i).first().waitFor({ timeout: 10_000 });
  await page.locator('[data-panel="open"]').getByText(/GhostPay Cross-View Safety Inspection/i).first().waitFor({ timeout: 15_000 });
  await page.locator('[data-panel="open"]').getByText(/Valid Self-Signature/i).first().waitFor({ timeout: 15_000 });

  // Verify the single extraction consumed & deleted the DWK in localStorage
  const consumedRecord = await page.evaluate((k) => {
    const raw = localStorage.getItem(k);
    return raw ? JSON.parse(raw) : null;
  }, gpHandoff.storageKey);
  assert.equal(consumedRecord?.usedCount, 1, "Single-use GhostPay open must consume usedCount=1");
  assert.equal(consumedRecord?.deviceKeyHex, undefined, "Single-use GhostPay open must delete local DWK");

  // Click "Switch to GhostPay Tab" -> GhostPay -> Open MUST be pre-populated WITHOUT a 2nd extraction!
  await page.locator('[data-panel="open"]').getByRole("button", { name: /^Switch to GhostPay Tab$/ }).click();
  await page.locator("#gp-panel-open").waitFor({ state: "visible", timeout: 10_000 });
  await page
    .locator("#gp-panel-open")
    .getByText(/Loaded Already-Decrypted GhostPay Artifact From Open Tab/i)
    .first()
    .waitFor({ timeout: 15_000 });
  await page.locator("#gp-panel-open").getByText(/Valid Self-Signature/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#gp-open-policy-summary").getByText(/1 of 1 used/i).first().waitFor({ timeout: 10_000 });

  // Apply out-of-band pinned signer live & export bit-for-bit unmodified artifact
  await page.locator("#gp-open-pinned-signer").fill(signerHex);
  await page.locator("#gp-panel-open").getByText(/Matches Your Pinned Signer Key/i).first().waitFor({ timeout: 10_000 });
  const [gpHandoffExportDl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator("#gp-panel-open").getByRole("button", { name: /Export Unmodified File for GhostPay Review/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Export/i }).click();
    })(),
  ]);
  const gpHandoffExportPath = join(fixtureDir, `${browserName}-handoff-exported-gpr.json`);
  await gpHandoffExportDl.saveAs(gpHandoffExportPath);
  assert.deepEqual(
    readFileSync(gpHandoffExportPath),
    gprBytes,
    "Handed-off GhostPay export MUST be bit-for-bit unmodified",
  );

  // Clear Session MUST immediately wipe the handed-off artifact & pin from GhostPay -> Open
  await page.getByRole("button", { name: "Clear Session" }).click();
  assert.equal(
    await page.locator("#gp-panel-open").getByText(/Loaded Already-Decrypted GhostPay Artifact From Open Tab/i).count(),
    0,
    "Clear Session must wipe handed-off GhostPay artifact notice",
  );
  assert.equal(
    await page.locator("#gp-panel-open").getByText(/Matches Your Pinned Signer Key/i).count(),
    0,
    "Clear Session must wipe handed-off GhostPay verification card",
  );
  assert.equal(
    await page.locator("#gp-open-policy-summary").count(),
    0,
    "Clear Session must wipe handed-off GhostPay policy summary",
  );
  assert.equal(
    await page.locator("#gp-open-pinned-signer").inputValue(),
    "",
    "Clear Session must clear pinned signer input",
  );

  // Confirm single-use stayed consumed (a 2nd open attempt in Open MUST fail closed ENVELOPE_EXPIRED)
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(gpHandoffEnvPath);
  await page.locator('[data-panel="open"]').getByText(/GENV v2/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#open-envelope-password").fill(gpHandoffPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/ENVELOPE_EXPIRED/i).first().waitFor({ timeout: 25_000 });

  // Wipe local policy storage cleanly prior to Section 10's zero-storage audit
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator("#verify-wipe-all-policies-btn").click();
  await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Wipe All Local Policy & Keys/i }).click();
  await page.locator("#verify-policy-manager-card").getByText(/All Local Policy & Keys Wiped/i).first().waitFor({ timeout: 10_000 });
  assert.equal(await page.evaluate(() => localStorage.length), 0, "Post-handoff policy wipe must clear localStorage");
  console.log(`  [${browserName}] Open -> GhostPay Single-Use Ephemeral Handoff (No 2nd Extraction + Pin + Bit-Exact Export + Clear Session) PASSED`);

  // -------------------------------------------------------------------------
  // 10. Offline Help (26 topics + 4 SVGs + zero hash mutation) & About + Zero-Leak Audit
  // -------------------------------------------------------------------------
  blockAllNetwork = true;
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator('[data-panel="create"] button.btn-help').first().click();
  await page.locator('[data-panel="help"]').waitFor({ state: "visible" });
  const topicCount = await page.locator('[data-panel="help"] section.help-section[id^="help-"]').count();
  assert.equal(topicCount, 26, `Expected 26 Help topics, got ${topicCount}`);
  const svgDiagramCount = await page.locator('[data-panel="help"] .diagram-wrap svg').count();
  assert.equal(svgDiagramCount, 4, `Expected 4 local SVG diagrams, got ${svgDiagramCount}`);
  assert.equal(await page.evaluate(() => location.hash), "", "Help ? navigation must NOT mutate location.hash");

  await page.locator('button.nav-btn[data-view="about"]').click();
  await page.locator('[data-panel="about"]').getByText(/SHA256SUMS\.txt/i).first().waitFor({ timeout: 5_000 });
  assert.equal(postOfflineNetworkCount, 0, "Zero network requests allowed after offline mode enabled");

  await page.getByRole("button", { name: "Clear Session" }).click();
  const audit = await page.evaluate(async () => {
    const idb = typeof indexedDB?.databases === "function" ? await indexedDB.databases() : [];
    const sw = navigator.serviceWorker ? await navigator.serviceWorker.getRegistrations() : [];
    return {
      ls: localStorage.length,
      ss: sessionStorage.length,
      cookie: document.cookie,
      idbCount: idb.length,
      swCount: sw.length,
      hash: location.hash,
      search: location.search,
      title: document.title,
    };
  });
  assert.equal(audit.ls, 0, "localStorage must be empty");
  assert.equal(audit.ss, 0, "sessionStorage must be empty");
  assert.equal(audit.cookie, "", "document.cookie must be empty");
  assert.equal(audit.idbCount, 0, "IndexedDB must have 0 databases");
  assert.equal(audit.swCount, 0, "Service Workers must have 0 registrations");
  assert.equal(audit.hash, "", "URL hash must remain empty");
  assert.equal(audit.search, "", "URL query must remain empty");
  assert.equal(audit.title.includes(secretPw), false, "Title must never contain secrets");
  for (const line of consoleAll) {
    for (const secret of [
      secretPw,
      legacyV1Pw,
      confPw,
      decoyPw,
      carrierPw,
      gekeyPw,
      placementKey,
      keyedEnvPw,
      archivePw,
      orphanPw,
      singleUsePw,
      composablePw,
      racePw,
      revPw,
      sessPw,
      gpPw,
      gpHandoffPw,
    ]) {
      assert.equal(line.includes(secret), false, "Console leaked a secret password!");
    }
  }
  assert.equal(consoleErrors.length, 0, `Console/page errors: ${consoleErrors.join(" | ")}`);

  // -------------------------------------------------------------------------
  // 11. Mobile 375x812 & 320x568 (WCAG 2.2 AA Reflow) Zero-Overflow + Populated-State Overflow
  //     + >= 44px Touch Targets (.btn-help, button.chip, .help-toc-btn) on index.html (6 views) + extract.html
  // -------------------------------------------------------------------------
  blockAllNetwork = false;
  for (const vp of [
    { width: 375, height: 812, label: "375px" },
    { width: 320, height: 568, label: "320px" },
  ]) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    let totalBtnHelp = 0;
    let totalHelpTocBtn = 0;
    for (const viewId of ["create", "open", "verify", "ghostpay", "help", "about"]) {
      await page.locator(`button.nav-btn[data-view="${viewId}"]`).click();
      const counts = await assertMobileAndA11y(page, `index.html:${viewId}@${vp.label}`);
      totalBtnHelp += counts.btnHelp;
      totalHelpTocBtn += counts.helpTocBtn;
    }
    assert.ok(totalBtnHelp >= 1, `Expected >= 1 visible .btn-help target verified at ${vp.label}`);
    assert.ok(totalHelpTocBtn >= 26, `Expected >= 26 visible .help-toc-btn targets verified at ${vp.label}`);

    // Actively verify `button.chip` computed box meets >= 44x44px touch target under this mobile viewport
    const chipRect = await page.evaluate(() => {
      const main = document.querySelector("main#main-content");
      if (!main) return null;
      const probe = document.createElement("button");
      probe.type = "button";
      probe.className = "chip";
      probe.textContent = "X";
      main.appendChild(probe);
      try {
        const r = probe.getBoundingClientRect();
        return { width: r.width, height: r.height };
      } finally {
        probe.remove();
      }
    });
    assert.ok(
      chipRect && chipRect.width >= 43.95 && chipRect.height >= 43.95,
      `button.chip touch target must be >= 44x44px at ${vp.label}, got ${JSON.stringify(chipRect)}`,
    );

    await extractPage.setViewportSize({ width: vp.width, height: vp.height });
    await assertMobileAndA11y(extractPage, `extract.html@${vp.label}`);
  }

  // Populated-state 320px overflow check: Create view with GPS carrier + Metadata Inspector, and Open/extract.html with decrypted output
  await page.locator('button.nav-btn[data-view="create"]').click();
  await page.locator("#create-mode-stego").check();
  await page.locator("#create-png-carrier").setInputFiles(gpsJpegPath);
  await page.locator('[data-panel="create"]').getByText(/EXIF:GPSInfo/i).first().waitFor({ timeout: 15_000 });
  await assertMobileAndA11y(page, "index.html:create-populated@320px");

  await verifyExtractHtmlCarrier(extractPage, {
    method: "file-picker",
    filePath: outPngPath,
    filename: "populated-320.png",
    mimeType: "image/png",
    password: carrierPw,
    expectedPlaintext: carrierNote,
    assertZeroStorage: true,
  });
  await assertMobileAndA11y(extractPage, "extract.html:open-populated@320px");
  await extractPage.close();

  // -------------------------------------------------------------------------
  // 12. Top-Frame Clickjacking Guard (iframe refusal) on BOTH index.html AND extract.html
  // -------------------------------------------------------------------------
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(`${serverInfo.origin}/iframe-test.html`, { waitUntil: "networkidle" });
  await page.frameLocator("#ge-frame").getByText("Embedded Frame Blocked").first().waitFor({ timeout: 10_000 });

  await page.goto(`${serverInfo.origin}/iframe-extract-test.html`, { waitUntil: "networkidle" });
  await page.frameLocator("#ge-extract-frame").getByText("Embedded Frame Blocked").first().waitFor({ timeout: 10_000 });

  console.log(
    `  [${browserName}] Offline Help (26 topics), Zero-Storage/Leak Audit, Mobile 375px+320px Reflow + >=44px Touch Targets, & Iframe Guard PASSED`,
  );

  await assertZeroCspViolations(page, `${browserName}:main`);
  await context.close();
  return { browserName, engineVersion, userAgent };
}

async function verifyOfflineArchive(browser, sampleArtifact) {
  console.log("\n=== Verifying Deterministic Offline Archives (.tar.gz + .zip + MANIFEST.sha256 + SRI + Extract/Decrypt) ===");
  execFileSync("sha256sum", ["-c", "SHA256SUMS.txt"], { cwd: DIST_OFFLINE, stdio: "inherit" });
  const extractDir = mkdtempSync(join(tmpdir(), "ge-offline-e2e-"));
  try {
    const tarRootParent = join(extractDir, "tar");
    const zipRootParent = join(extractDir, "zip");
    execFileSync("mkdir", ["-p", tarRootParent, zipRootParent]);
    execFileSync("tar", ["-xzf", join(DIST_OFFLINE, "ghostenvelope-offline.tar.gz"), "-C", tarRootParent], {
      stdio: "inherit",
    });
    execFileSync("python3", ["-m", "zipfile", "-e", join(DIST_OFFLINE, "ghostenvelope-offline.zip"), zipRootParent], {
      stdio: "inherit",
    });

    for (const [kind, rootParent] of [
      ["tar.gz", tarRootParent],
      ["zip", zipRootParent],
    ]) {
      const offlineRoot = join(rootParent, "ghostenvelope-offline");
      assert.ok(existsSync(join(offlineRoot, "index.html")), `Extracted ${kind} missing index.html`);
      assert.ok(existsSync(join(offlineRoot, "extract.html")), `Extracted ${kind} missing extract.html`);
      assert.ok(existsSync(join(offlineRoot, "MANIFEST.sha256")), `Extracted ${kind} missing MANIFEST.sha256`);
      assert.ok(existsSync(join(offlineRoot, "OFFLINE_README.txt")), `Extracted ${kind} missing OFFLINE_README.txt`);
      assert.ok(
        existsSync(join(offlineRoot, "THIRD_PARTY_LICENSES.txt")),
        `Extracted ${kind} missing THIRD_PARTY_LICENSES.txt`,
      );
      execFileSync("sha256sum", ["-c", "MANIFEST.sha256"], { cwd: offlineRoot, stdio: "inherit" });

      const srv = await startStaticServer(offlineRoot, "");
      const ctx = await browser.newContext();
      await attachCspTracker(ctx);
      const externalReqs = [];
      await ctx.route("**/*", (route) => {
        const url = route.request().url();
        if (url.startsWith("blob:") || url.startsWith("data:") || url.startsWith(srv.origin)) {
          return route.continue();
        }
        externalReqs.push(url);
        return route.abort();
      });
      const page = await ctx.newPage();
      const errs = [];
      page.on("pageerror", (e) => errs.push(e.message));
      page.on("console", (m) => {
        if (m.type() === "error") errs.push(m.text());
      });

      await page.goto(srv.baseUrl, { waitUntil: "networkidle" });
      await page.waitForSelector("#app:not([hidden])");
      await assertProductionSriAndZeroCsp(page, `offline-${kind}:index.html`);

      await page.goto(srv.extractUrl, { waitUntil: "networkidle" });
      await page.waitForSelector("#app:not([hidden])");
      await page.waitForSelector("#extract-policy-panel");
      await assertProductionSriAndZeroCsp(page, `offline-${kind}:extract.html`);

      // Functional offline Extract + Decrypt verification on the extracted archive!
      assert.equal(sampleArtifact?.ready, true, "Sample carrier artifact required for offline archive functional test");
      await verifyExtractHtmlCarrier(page, {
        method: "file-picker",
        filePath: sampleArtifact.pngPath,
        filename: `offline-${kind}-carrier.png`,
        mimeType: "image/png",
        password: sampleArtifact.password,
        expectedPlaintext: sampleArtifact.expectedPlaintext,
        assertZeroStorage: true,
      });

      await assertZeroCspViolations(page, `offline-${kind}:extract-functional`);
      assert.deepEqual(externalReqs, [], `Offline archive (${kind}) unexpected external requests: ${externalReqs.join(", ")}`);
      assert.equal(errs.length, 0, `Offline archive (${kind}) boot/functional error: ${errs.join(", ")}`);
      await ctx.close();
      srv.server.close();
    }
    console.log(
      "  Offline archives (tar.gz + zip) SHA256SUMS + MANIFEST.sha256 + SRI + boot + Extract/Decrypt functional test PASSED",
    );
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
  }
}

async function main() {
  if (!existsSync(join(DIST_WEB, "index.html")) || !existsSync(join(DIST_WEB, "extract.html"))) {
    throw new Error("dist-web/index.html or dist-web/extract.html missing. Run npm run build:offline first.");
  }
  const fixtureDir = mkdtempSync(join(tmpdir(), "ge-e2e-fixtures-"));
  const pngBytes = await buildRealSamplePng(128, 128);
  const pngPath = join(fixtureDir, "cover-128x128.png");
  writeFileSync(pngPath, pngBytes);

  const gpsJpegBytes = await buildGpsBearingJpeg(400, 300);
  const gpsJpegPath = join(fixtureDir, "gps-source-400x300.jpg");
  writeFileSync(gpsJpegPath, gpsJpegBytes);

  const { gprBytes, signer } = buildSignedGhostPayRequestFile();
  const gprPath = join(fixtureDir, "ghostpay-request.gpr.json");
  writeFileSync(gprPath, gprBytes);

  const serverInfo = await startStaticServer(DIST_WEB, "/ghostenvelope");
  const i2pServerInfo = await startStaticServer(DIST_WEB, "/i2p-subpath/ghostenvelope");
  const browsers = await launchSelectedBrowsers();
  const interopArtifacts = { ready: false };
  const engineInventory = [];

  try {
    for (const { name, browser } of browsers) {
      const info = await runSuiteForBrowser(
        name,
        browser,
        serverInfo,
        i2pServerInfo,
        fixtureDir,
        pngPath,
        gpsJpegPath,
        gprPath,
        gprBytes,
        signer,
        interopArtifacts,
      );
      engineInventory.push(info);
    }
    await verifyOfflineArchive(browsers[0].browser, interopArtifacts);
    console.log("\n=== Verified Browser Engine Inventory ===");
    for (const entry of engineInventory) {
      console.log(`  - ${entry.browserName}: v${entry.engineVersion} (${entry.userAgent})`);
    }
    console.log("\nALL V2 MULTI-BROWSER, INTEROP, TOR & I2P E2E QUALIFICATION SUITES PASSED!");
  } finally {
    for (const { browser } of browsers) await browser.close();
    serverInfo.server.close();
    i2pServerInfo.server.close();
    rmSync(fixtureDir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error("E2E qualification FAILED:", e);
  process.exit(1);
});
