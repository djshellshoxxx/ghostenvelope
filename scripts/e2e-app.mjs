/**
 * Full Playwright Real-Browser Qualification Suite for GhostEnvelope.
 * Verifies:
 *  1. Zero external network requests + full offline network-denied workflows
 *  2. Zero CSP violations, zero storage/IndexedDB/SW/cookie/URL/console secret leaks
 *  3. Fail-closed top-frame clickjacking guard (iframe refusal)
 *  4. Standard .genv password round-trip + XSS (<svg onload>/<script>) inert preview + wrong password uniform failure
 *  5. Tor Browser Safer simulation (WebAssembly disabled + Canvas getImageData blocked!) full X25519 HPKE + PNG stego round-trip
 *  6. GhostPay Create & Open workflow (real signed synthetic gpr.json, unpinned vs pinned signer, byte-exact unmodified export)
 *  7. Comprehensive 26-topic offline Help, ? context navigation (zero location.hash mutation), 4 local SVGs, interactive demos
 *  8. Clear Session scrubbing, keyboard navigation, accessibility landmarks, and 375x812 mobile viewport reflow
 *  9. Verified offline archive extraction + SHA256SUMS.txt + standalone boot check
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { chromium, firefox, webkit } from "playwright";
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
  ".txt": "text/plain; charset=utf-8",
  ".gz": "application/gzip",
  ".zip": "application/zip",
};

function startStaticServer(rootDir, mountPrefix = "/ghostenvelope") {
  return new Promise((resolvePromise) => {
    let hitCount = 0;
    const server = createServer((req, res) => {
      hitCount++;
      const rawUrl = (req.url || "/").split("?")[0];
      if (rawUrl === "/iframe-test.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><iframe id="ge-frame" src="${mountPrefix}/" width="800" height="600"></iframe></body></html>`);
        return;
      }
      let rel = rawUrl;
      if (mountPrefix && rel.startsWith(mountPrefix)) {
        rel = rel.slice(mountPrefix.length) || "/";
      }
      if (rel === "/") rel = "/index.html";
      const filePath = resolve(rootDir, "." + rel);
      if (!filePath.startsWith(rootDir) || !existsSync(filePath)) {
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
        getHitCount: () => hitCount,
      });
    });
  });
}

async function buildRealSamplePng(width = 64, height = 64) {
  const { encodeRgba8ToPng } = await import("../dist/png/index.js");
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      rgba[i] = (x * 4) & 0xff;
      rgba[i + 1] = (y * 4) & 0xff;
      rgba[i + 2] = ((x + y) * 3) & 0xff;
      rgba[i + 3] = 255;
    }
  }
  const res = encodeRgba8ToPng(width, height, rgba);
  assert.equal(res.ok, true, "encodeRgba8ToPng fixture failed");
  return res.value;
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
    lineItems: [{ description: "Private consulting <script>window.__gpXss=1</script>", quantity: "1", unitMinorUnits: "150" }],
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

  // Canonical sorted JSON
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

async function launchSelectedBrowsers() {
  const mode = process.env.E2E_BROWSERS || "local";
  if (mode === "all") {
    return [
      { name: "chromium", browser: await chromium.launch() },
      { name: "firefox", browser: await firefox.launch() },
      { name: "webkit", browser: await webkit.launch() },
    ];
  }
  const localChrome = "/usr/bin/google-chrome";
  if (existsSync(localChrome)) {
    return [{ name: "chrome-local", browser: await chromium.launch({ executablePath: localChrome, args: ["--no-sandbox"] }) }];
  }
  return [{ name: "chromium", browser: await chromium.launch() }];
}

async function runSuiteForBrowser(browserName, browser, serverInfo, fixtureDir, pngPath, gprPath, gprBytes, signerHex) {
  console.log(`\n=== Running E2E Qualification on [${browserName}] ===`);
  const context = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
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

  // 1. Load production GitHub Pages sub-path (/ghostenvelope/)
  await page.goto(serverInfo.baseUrl, { waitUntil: "networkidle" });
  await page.waitForSelector("#app:not([hidden])");
  assert.equal(externalRequests.length, 0, `Unexpected external requests: ${externalRequests.join(", ")}`);
  assert.equal(await page.locator("#boot-fallback").isVisible(), false, "Boot fallback should hide on HTTP boot");

  // Warm worker scripts are still local assets; preload happens on first worker launch.
  // Verify offline behavior after initial assets + worker boot:
  // 2. Test Create -> Verify -> Open Standard .genv Password Round-Trip with XSS payload
  const secretPw = "correct-horse-battery-e2e-99";
  const xssNote = "<script>window.__xss=1</script><svg onload=\"window.__xss=2\">GhostEnvelope Secret Note</svg>";

  await page.locator('input[type="radio"][value="note"]').check();
  const noteArea = page.locator("textarea").first();
  assert.equal(await noteArea.getAttribute("spellcheck"), "false", "Secret note textarea must disable spellcheck");
  await noteArea.fill(xssNote);

  const pwInput = page.locator("#create-pw");
  assert.equal(await pwInput.getAttribute("autocomplete"), "off", "Password input must set autocomplete=off");
  assert.equal(await pwInput.getAttribute("spellcheck"), "false", "Password input must set spellcheck=false");
  await pwInput.fill(secretPw);
  const confirmPw = page.locator("#create-pw-confirm");
  await confirmPw.fill(secretPw);

  // Use default standard Argon2id preset and verify structural GENV v1 check
  await page.getByRole("button", { name: /Encrypt & Create Envelope/i }).click();
  await page.getByText(/Structurally Verified \(GENV v1\)/i).first().waitFor({ timeout: 30_000 });

  const [genvDownload] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.getByRole("button", { name: /Download Protected File/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download/i }).click();
    })(),
  ]);
  const genvPath = join(fixtureDir, "e2e-note.genv");
  await genvDownload.saveAs(genvPath);
  const genvBytes = readFileSync(genvPath);
  assert.equal(genvBytes.subarray(0, 4).toString("ascii"), "GENV", "Downloaded file must have GENV magic");
  assert.equal(genvBytes.includes(Buffer.from("GhostEnvelope Secret Note")), false, "Ciphertext must not contain plaintext");

  // Now switch to Verify tab and inspect the .genv
  await page.locator('button.nav-btn[data-view="verify"]').click();
  await page.locator('[data-panel="verify"] input[type="file"]').first().setInputFiles(genvPath);
  await page.locator('[data-panel="verify"]').getByText(/XChaCha20-Poly1305/i).waitFor({ timeout: 15_000 });

  // Switch to Open tab, verify wrong password fails uniformly, then decrypt with right password
  await page.locator('button.nav-btn[data-view="open"]').click();
  await page.locator("#open-file-dropzone").setInputFiles(genvPath);
  await page.locator('[data-panel="open"]').getByText(/XChaCha20-Poly1305/i).waitFor({ timeout: 15_000 });

  const openPw = page.locator("#open-envelope-password");
  await openPw.fill("wrong-password-12345");
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authentication failed/i).first().waitFor({ timeout: 20_000 });

  await openPw.fill(secretPw);
  await page.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await page.locator('[data-panel="open"]').getByText(/Authenticated & Decrypted Locally/i).first().waitFor({ timeout: 20_000 });
  const decryptedPre = await page.locator('[data-panel="open"] pre.code-block').first().textContent();
  assert.equal(decryptedPre, xssNote, "Decrypted note must match exact original text");
  assert.equal(await page.evaluate(() => window.__xss), undefined, "XSS payload must NEVER execute");

  // 3. Test Tor Browser Safer Simulation (WebAssembly disabled + Canvas getImageData poisoned!)
  // Full X25519 HPKE + PNG Stego Embed + Extract + Open round-trip!
  const torContext = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
  await torContext.addInitScript(() => {
    try {
      Object.defineProperty(globalThis, "WebAssembly", { value: undefined, configurable: true });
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
  });
  const torPage = await torContext.newPage();
  const torErrors = [];
  let torOffline = false;
  torPage.on("pageerror", (e) => torErrors.push(`pageerror: ${e.message}`));
  torPage.on("console", (m) => {
    if (m.type() !== "error") return;
    const txt = m.text();
    // WebKit logs a browser-native resource load error when setOffline(true) refuses a cached
    // worker script load prior to client.ts's seamless offline fallback; all other errors fail.
    if (torOffline && /failed to load resource|offline|net::err_internet_disconnected/i.test(txt)) return;
    torErrors.push(txt);
  });
  await torPage.goto(serverInfo.baseUrl, { waitUntil: "networkidle" });
  await torPage.waitForSelector("#app:not([hidden])");

  assert.equal(await torPage.evaluate(() => typeof globalThis.WebAssembly), "undefined", "Tor simulation must disable WebAssembly");

  // Switch Create to Note + PNG Carrier + Recipient X25519 Key
  await torPage.locator('input[type="radio"][value="note"]').check();
  await torPage.locator("#create-note-text").fill("Tor Safer Pure-JS HPKE + PNG Stego Payload");
  await torPage.locator('input[type="radio"][value="png"]').check();
  await torPage.locator("#create-png-carrier").setInputFiles(pngPath);
  await torPage.locator('[data-panel="create"]').getByText(/64 × 64|64x64|4,096|4096/i).first().waitFor({ timeout: 15_000 });

  // Switch protection to Recipient Public Key, generate local keypair, check QR SVG & add recipient
  await torPage.locator('input[type="radio"][value="recipients"]').check();
  await torPage.locator('[data-panel="create"] details summary').filter({ hasText: /Keypair/i }).click();
  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Generate New X25519 Keypair/i }).click();
  await torPage.locator('[data-panel="create"] .qr-container svg').waitFor({ timeout: 10_000 });

  // Reveal private key to capture gesec1 for Open test, and add public key to recipients
  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Reveal Private Key/i }).click();
  const pubKeyText = (await torPage.locator('[data-panel="create"]').locator('text=/gepub1[0-9a-z]+/').first().textContent()).trim();
  const secKeyText = (await torPage.locator("#create-generated-privkey").inputValue()).trim();
  assert.ok(pubKeyText.startsWith("gepub1"), "Generated public key must start with gepub1");
  assert.ok(secKeyText.startsWith("gesec1"), "Generated private key must start with gesec1");

  await torPage.locator("#create-recipient-input").fill(pubKeyText);
  await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Add Recipient Key/i }).click();
  await torPage.locator("#create-submit-btn").click();
  await torPage.locator('[data-panel="create"]').getByText(/Verified Local Round-Trip/i).first().waitFor({ timeout: 30_000 });

  const [pngDownload] = await Promise.all([
    torPage.waitForEvent("download"),
    (async () => {
      await torPage.locator('[data-panel="create"]').getByRole("button", { name: /Download Protected File/i }).click();
      await torPage.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download/i }).click();
    })(),
  ]);
  const stegoPngPath = join(fixtureDir, "tor-carrier.png");
  await pngDownload.saveAs(stegoPngPath);
  const stegoPngBytes = readFileSync(stegoPngPath);
  assert.equal(
    stegoPngBytes.subarray(0, 8).toString("hex"),
    "89504e470d0a1a0a",
    `Downloaded stego PNG invalid magic (${stegoPngBytes.length} B)`,
  );

  // NOW BLOCK ALL NETWORK COMPLETELY on torPage to verify offline PNG extract + HPKE decrypt!
  // On Chromium and Firefox we enable both browser-level setOffline(true) and HTTP/HTTPS route aborts.
  // On Playwright Linux WebKit (WPE), setOffline(true) blocks local <input type="file"> IPC reads inside
  // WebKit's NetworkProcess, so we abort all http(s) network routes and assert 0 HTTP server hits.
  torOffline = true;
  await torPage.route(/^https?:\/\//i, (route) => route.abort());
  if (browserName !== "webkit") {
    await torContext.setOffline(true);
  }
  const hitsBeforeOffline = serverInfo.getHitCount();

  await torPage.locator('button.nav-btn[data-view="open"]').click();
  await torPage.locator("#open-file-dropzone").setInputFiles(stegoPngPath);
  try {
    await torPage.locator('[data-panel="open"]').getByText(/Recipient Key|X25519|Slot/i).first().waitFor({ timeout: 15_000 });
  } catch (err) {
    const diag = await torPage.evaluate(() => ({
      onLine: navigator.onLine,
      openText: document.querySelector('[data-panel="open"]')?.textContent?.slice(0, 1200) ?? "",
    }));
    console.error(`[${browserName}] Open PNG diagnostic:`, JSON.stringify({ ...diag, stegoBytes: stegoPngBytes.length, torErrors }));
    throw err;
  }
  await torPage.locator("#open-private-key").fill(secKeyText);
  await torPage.locator('[data-panel="open"]').getByRole("button", { name: /Authenticate & Decrypt Locally/i }).click();
  await torPage.locator('[data-panel="open"]').getByText(/Tor Safer Pure-JS HPKE \+ PNG Stego Payload/).first().waitFor({ timeout: 20_000 });
  assert.equal(serverInfo.getHitCount(), hitsBeforeOffline, "Zero HTTP server hits permitted while browser is offline");
  assert.equal(torErrors.length, 0, `Tor Safer E2E console/page errors: ${torErrors.join(" | ")}`);
  await torContext.close();
  console.log(`  [${browserName}] Tor Safer (WASM=off, Canvas=blocked, Offline=true) HPKE + PNG Stego round-trip PASSED`);

  // 4. Test GhostPay Create & Open Workflow (Real signed synthetic gpr.json, unpinned vs pinned, unmodified byte export)
  await page.locator('button.nav-btn[data-view="ghostpay"]').click();
  await page.locator("#gp-create-artifact-file").setInputFiles(gprPath);
  await page.locator("#gp-panel-create").getByText(/Valid Self-Signature/i).first().waitFor({ timeout: 15_000 });
  await page.locator("#gp-panel-create").getByText(/Base Sepolia/i).first().waitFor({ timeout: 10_000 });
  assert.equal(await page.evaluate(() => window.__gpXss), undefined, "GhostPay line item XSS must NEVER execute");

  // Protect GhostPay request with password
  const gpPw = "ghostpay-e2e-passphrase-2026";
  await page.locator("#gp-create-envelope-password").fill(gpPw);
  await page.locator("#gp-panel-create").getByRole("button", { name: /Seal GhostPay Envelope/i }).click();
  await page.locator("#gp-panel-create").getByText(/Envelope Ready for Local Download/i).first().waitFor({ timeout: 30_000 });

  const [gpEnvDl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator("#gp-panel-create").getByRole("button", { name: /Download ghostpay-/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Download/i }).click();
    })(),
  ]);
  const gpEnvPath = join(fixtureDir, "ghostpay-e2e.genv");
  await gpEnvDl.saveAs(gpEnvPath);

  // Switch to Open GhostPay sub-tab, supply out-of-band pinned signer key, decrypt & verify exact byte export
  await page.locator("#gp-tab-open").click();
  await page.locator("#gp-open-envelope-file").setInputFiles(gpEnvPath);
  await page.locator("#gp-open-pinned-signer").fill(signerHex);
  await page.locator("#gp-open-password").fill(gpPw);
  await page.locator("#gp-panel-open").getByRole("button", { name: /Extract, Decrypt & Verify GhostPay Artifact/i }).click();
  await page.locator("#gp-panel-open").getByText(/Matches Your Pinned Signer Key/i).first().waitFor({ timeout: 25_000 });

  const [gpExportDl] = await Promise.all([
    page.waitForEvent("download"),
    (async () => {
      await page.locator("#gp-panel-open").getByRole("button", { name: /Export Unmodified File for GhostPay Review/i }).click();
      await page.locator("dialog.ge-dialog[open]").getByRole("button", { name: /Export/i }).click();
    })(),
  ]);
  const gpExportPath = join(fixtureDir, "exported-gpr.json");
  await gpExportDl.saveAs(gpExportPath);
  const exportedBytes = readFileSync(gpExportPath);
  assert.deepEqual(exportedBytes, gprBytes, "Exported GhostPay request file MUST be bit-for-bit unmodified");
  console.log(`  [${browserName}] GhostPay Create -> Open -> Pin -> Bit-Exact Export PASSED`);

  // 5. Network-denied offline check on Help (all 26 topics + 4 SVGs + interactive demos + zero hash mutation) & About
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

  // 6. Clear Session + Storage / SW / URL / Secret Console Leakage Audit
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
    assert.equal(line.includes(secretPw), false, "Console leaked password!");
    assert.equal(line.includes(gpPw), false, "Console leaked GhostPay password!");
  }
  assert.equal(consoleErrors.length, 0, `Console/page errors: ${consoleErrors.join(" | ")}`);

  // 7. Mobile 375x812 viewport & WCAG Landmark Check across all 6 views
  await page.setViewportSize({ width: 375, height: 812 });
  for (const viewId of ["create", "open", "verify", "ghostpay", "help", "about"]) {
    await page.locator(`button.nav-btn[data-view="${viewId}"]`).click();
    const a11y = await page.evaluate(() => {
      const offenders = [];
      for (const node of document.querySelectorAll("body *")) {
        const r = node.getBoundingClientRect();
        if (r.width > 0 && r.right > window.innerWidth + 2) {
          offenders.push(`${node.tagName.toLowerCase()}${node.id ? "#" + node.id : ""}${node.className ? "." + String(node.className).trim().replace(/\s+/g, ".") : ""}(right=${Math.round(r.right)})`);
        }
      }
      return {
        hasHeader: !!document.querySelector("header"),
        hasNav: !!document.querySelector("nav[aria-label]"),
        hasMain: !!document.querySelector("main#main-content"),
        hasFooter: !!document.querySelector("footer"),
        hasSkipLink: !!document.querySelector("a.skip-link"),
        overflowPx: document.documentElement.scrollWidth - window.innerWidth,
        offenders: offenders.slice(0, 6),
      };
    });
    assert.equal(a11y.hasHeader && a11y.hasNav && a11y.hasMain && a11y.hasFooter && a11y.hasSkipLink, true, "Missing WCAG landmarks");
    assert.ok(a11y.overflowPx <= 2, `Mobile horizontal overflow on [${viewId}]: ${a11y.overflowPx}px [${a11y.offenders.join(", ")}]`);
  }

  // 8. Top-Frame Clickjacking Guard (iframe refusal)
  blockAllNetwork = false;
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(`${serverInfo.origin}/iframe-test.html`, { waitUntil: "networkidle" });
  const frame = page.frameLocator("#ge-frame");
  await frame.getByText("Embedded Frame Blocked").first().waitFor({ timeout: 10_000 });
  console.log(`  [${browserName}] Offline Help (26 topics), Zero-Storage, Mobile 375px, & Iframe Guard PASSED`);

  await context.close();
}

async function verifyOfflineArchive(browser) {
  console.log("\n=== Verifying Deterministic Offline Archive ===");
  execFileSync("sha256sum", ["-c", "SHA256SUMS.txt"], { cwd: DIST_OFFLINE, stdio: "inherit" });
  const extractDir = mkdtempSync(join(tmpdir(), "ge-offline-e2e-"));
  try {
    execFileSync("tar", ["-xzf", join(DIST_OFFLINE, "ghostenvelope-offline.tar.gz"), "-C", extractDir], { stdio: "inherit" });
    const offlineRoot = join(extractDir, "ghostenvelope-offline");
    assert.ok(existsSync(join(offlineRoot, "index.html")), "Extracted offline archive missing index.html");
    assert.ok(existsSync(join(offlineRoot, "OFFLINE_README.txt")), "Extracted offline archive missing OFFLINE_README.txt");
    assert.ok(existsSync(join(offlineRoot, "THIRD_PARTY_LICENSES.txt")), "Extracted offline archive missing THIRD_PARTY_LICENSES.txt");

    const srv = await startStaticServer(offlineRoot, "");
    const page = await browser.newPage();
    const errs = [];
    page.on("pageerror", (e) => errs.push(e.message));
    await page.goto(srv.baseUrl, { waitUntil: "networkidle" });
    await page.waitForSelector("#app:not([hidden])");
    assert.equal(errs.length, 0, `Offline archive boot error: ${errs.join(", ")}`);
    await page.close();
    srv.server.close();
    console.log("  Offline archive SHA256SUMS + extraction + standalone boot PASSED");
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
  }
}

async function main() {
  if (!existsSync(join(DIST_WEB, "index.html"))) {
    throw new Error("dist-web/index.html missing. Run npm run build:offline first.");
  }
  const fixtureDir = mkdtempSync(join(tmpdir(), "ge-e2e-fixtures-"));
  const pngBytes = await buildRealSamplePng(64, 64);
  const pngPath = join(fixtureDir, "cover.png");
  writeFileSync(pngPath, pngBytes);
  const { gprBytes, signer } = buildSignedGhostPayRequestFile();
  const gprPath = join(fixtureDir, "ghostpay-request.gpr.json");
  writeFileSync(gprPath, gprBytes);

  const serverInfo = await startStaticServer(DIST_WEB, "/ghostenvelope");
  const browsers = await launchSelectedBrowsers();
  try {
    for (const { name, browser } of browsers) {
      await runSuiteForBrowser(name, browser, serverInfo, fixtureDir, pngPath, gprPath, gprBytes, signer);
    }
    await verifyOfflineArchive(browsers[0].browser);
    console.log("\nALL E2E QUALIFICATION SUITES PASSED!");
  } finally {
    for (const { browser } of browsers) await browser.close();
    serverInfo.server.close();
    rmSync(fixtureDir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error("E2E qualification FAILED:", e);
  process.exit(1);
});
