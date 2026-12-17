// Actual production-bundled Web Workers; synthetic input only, no remote calls.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { deflateSync } from "node:zlib";
import { build, preview } from "vite";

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

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../tests/browser");
const outDir = await mkdtemp(join(tmpdir(), "ghostenvelope-worker-"));
let server;
function chunk(type, data = Buffer.alloc(0)) {
  const result = Buffer.alloc(data.length + 12);
  result.writeUInt32BE(data.length);
  result.write(type, 4, "ascii");
  result.set(data, 8);
  let crc = 0xffffffff;
  for (const byte of result.subarray(4, -4)) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  }
  result.writeUInt32BE((crc ^ 0xffffffff) >>> 0, result.length - 4);
  return result;
}
function png(compressed) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(1, 0); header.writeUInt32BE(1, 4);
  header[8] = 8; header[9] = 2;
  return [...Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", header),
    chunk("IDAT", compressed), chunk("IEND"),
  ])];
}
const compressed = deflateSync(new Uint8Array([0, 24, 89, 201]));
const good = png(compressed);
const cases = [
  ["valid stream", good, undefined],
  ["expansion bomb", png(deflateSync(new Uint8Array(1024 * 1024))), "INFLATED_DATA_EXCEEDED"],
  ["truncated checksum", png(compressed.subarray(0, -1)), "TRUNCATED_ZLIB_STREAM"],
  ["trailing stream", png(Buffer.concat([compressed, compressed])), "TRAILING_COMPRESSED_DATA"],
  ["bad filter", png(deflateSync(new Uint8Array([5, 0, 0, 0]))), "BAD_FILTER"],
];

try {
  await build({ root, configFile: false, logLevel: "error", worker: { format: "es" },
    build: { outDir, emptyOutDir: true, target: "es2022", modulePreload: false } });
  server = await preview({ root, configFile: false, logLevel: "error", build: { outDir },
    preview: { host: "127.0.0.1", port: 0, open: false } });
  const origin = server.resolvedUrls.local[0];
  const { chromium, firefox, webkit } = await loadPlaywrightRuntime(["chromium", "firefox", "webkit"]);
  const requiredCspDirectives = [
    "default-src 'none'",
    "script-src 'self'",
    "img-src 'self'",
    "worker-src 'self'",
    "connect-src 'none'",
    "base-uri 'none'",
    "object-src 'none'",
  ];
  for (const [name, engine] of Object.entries({ chromium, firefox, webkit })) {
    const browser = await engine.launch({ headless: true });
    try {
      const context = await browser.newContext();
      await context.addInitScript(() => {
        window.__cspViolations = [];
        window.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push({ directive: e.violatedDirective, blockedURI: e.blockedURI });
        });
      });
      const externalRequests = [];
      await context.route("**/*", async (route) => {
        if (new URL(route.request().url()).origin !== new URL(origin).origin) {
          externalRequests.push("unexpected external request");
          return route.abort();
        }
        return route.continue();
      });
      const page = await context.newPage();
      await page.goto(origin);
      await page.waitForFunction(() => typeof window.validatePngDecodeInWorker === "function");
      let checks = 0;
      const activeCsp = await page.evaluate(() =>
        document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute("content") ?? "",
      );
      for (const directive of requiredCspDirectives) {
        assert.ok(activeCsp.includes(directive), `${name}: missing enforced CSP directive "${directive}" (got "${activeCsp}")`);
      }
      checks++;
      for (const [label, bytes, reason] of cases) {
        const result = await page.evaluate((input) => window.validatePngDecodeInWorker(new Uint8Array(input)), bytes);
        if (reason) assert.equal(result.error?.reason, reason, `${name}: ${label}`);
        else { assert.equal(result.ok, true, `${name}: ${label}`); assert.equal(result.decodedBytes, 4); }
        checks++;
      }
      const view = await page.evaluate(async (bytes) => {
        const backing = new Uint8Array(2 * 1024 * 1024);
        backing.set(bytes, 37);
        const result = window.validatePngDecodeInWorker(backing.subarray(37, 37 + bytes.length));
        backing.fill(255); // The dispatched view must already be a private snapshot.
        return result;
      }, good);
      assert.equal(view.ok, true, `${name}: view snapshot`); checks++;
      const concurrent = await page.evaluate(async (bytes) => {
        const pending = window.validatePngDecodeInWorker(new Uint8Array(bytes));
        const busy = await window.validatePngDecodeInWorker(new Uint8Array(bytes));
        return [await pending, busy];
      }, good);
      assert.equal(concurrent[0].ok, true);
      assert.equal(concurrent[1].error?.reason, "DECODE_BUSY"); checks++;
      const cancelled = await page.evaluate(async (bytes) => {
        const controller = new AbortController();
        const pending = window.validatePngDecodeInWorker(new Uint8Array(bytes), { signal: controller.signal });
        controller.abort("must never appear in output");
        return pending;
      }, good);
      assert.equal(cancelled.error?.reason, "DECODE_CANCELLED");
      assert.ok(!JSON.stringify(cancelled).includes("must never")); checks++;
      const timeout = await page.evaluate((bytes) => window.validatePngDecodeInWorker(new Uint8Array(bytes), { maxDurationMs: 1 }), good);
      assert.equal(timeout.error?.reason, "DECODE_TIMEOUT"); checks++;
      const reuse = await page.evaluate(async (bytes) => {
        for (let i = 0; i < 20; i++) {
          const result = await window.validatePngDecodeInWorker(new Uint8Array(bytes));
          if (!result.ok) return result;
        }
        return { ok: true };
      }, good);
      assert.equal(reuse.ok, true, `${name}: repeated worker cleanup/reuse`); checks++;
      const cspViolations = await page.evaluate(() => window.__cspViolations || []);
      assert.deepEqual(cspViolations, [], `${name}: zero CSP violations`); checks++;
      assert.deepEqual(externalRequests, [], `${name}: no external requests`); checks++;
      console.log(`${name}: ${checks} worker checks passed (including 20 sequential reuse jobs & strict CSP audit)`);
    } finally { await browser.close(); }
  }
} finally {
  if (server) await new Promise((done, fail) => server.httpServer.close((error) => error ? fail(error) : done()));
  await rm(outDir, { recursive: true, force: true });
}
