import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const ROOT = resolve(process.cwd());
const DIST = join(ROOT, "dist-web");

if (!existsSync(DIST)) {
  console.error("dist-web/ does not exist. Run npm run build:web first.");
  process.exit(1);
}

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

const errors = [];

const REQUIRED_HTML_ENTRYPOINTS = ["index.html", "extract.html"];
const REQUIRED_CSP_FRAGMENTS = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob:",
  "worker-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "object-src 'none'",
];

const POLICY_STORE_CHUNK_RE = /^assets\/policy-store-[A-Za-z0-9_-]+\.js$/;

const ALWAYS_FORBIDDEN_JS = [
  { label: "fetch(", re: /\bfetch\s*\(/ },
  { label: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
  { label: "WebSocket", re: /\bWebSocket\b/ },
  { label: "EventSource", re: /\bEventSource\b/ },
  { label: "sendBeacon", re: /\bsendBeacon\b/ },
  { label: "BroadcastChannel", re: /\bBroadcastChannel\b/ },
  { label: "SharedWorker", re: /\bSharedWorker\b/ },
  { label: "sessionStorage", re: /\bsessionStorage\b/ },
  { label: "indexedDB", re: /\bindexedDB\b/ },
  { label: "serviceWorker", re: /\bserviceWorker\b/ },
  { label: "document.cookie", re: /\bdocument\.cookie\b/ },
  { label: "getImageData", re: /\bgetImageData\b/ },
  { label: "eval(", re: /\beval\s*\(/ },
  { label: "new Function", re: /\bnew\s+Function\s*\(/ },
  { label: "innerHTML", re: /\binnerHTML\b/ },
  { label: "outerHTML", re: /\bouterHTML\b/ },
  { label: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { label: "document.write", re: /\bdocument\.write\b/ },
  { label: "window.ethereum", re: /\bwindow\.ethereum\b|\bglobalThis\.ethereum\b/ },
  { label: "navigator.locks", re: /\bnavigator\.locks\b/ },
  { label: "randomUUID(", re: /\brandomUUID\s*\(/ },
];

const POLICY_STORE_ONLY_JS = [
  { label: "localStorage", re: /\blocalStorage\b/ },
  { label: "StorageEvent", re: /\bStorageEvent\b/ },
  { label: 'addEventListener("storage"', re: /\baddEventListener\s*\(\s*["']storage["']/ },
];

for (const entry of REQUIRED_HTML_ENTRYPOINTS) {
  if (!existsSync(join(DIST, entry))) {
    errors.push(`dist-web/${entry} missing`);
  }
}

function sha384SriForFile(relAssetPath) {
  const cleanRel = relAssetPath.replace(/^\.\//, "");
  const fullPath = resolve(DIST, cleanRel);
  if (!fullPath.startsWith(DIST) || !existsSync(fullPath)) {
    return null;
  }
  const bytes = readFileSync(fullPath);
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

function verifyTagSri(relHtml, tag, assetPath) {
  const intMatch = tag.match(/\bintegrity\s*=\s*["'](sha384-[A-Za-z0-9+/=]+)["']/i);
  if (!intMatch) {
    errors.push(`${relHtml}: asset "${assetPath}" is missing sha384 SRI integrity attribute`);
    return;
  }
  const expected = sha384SriForFile(assetPath);
  if (!expected) {
    errors.push(`${relHtml}: referenced asset "${assetPath}" missing from dist-web/`);
    return;
  }
  if (intMatch[1] !== expected) {
    errors.push(`${relHtml}: SRI mismatch for "${assetPath}" (${intMatch[1]} !== ${expected})`);
  }
}

function validateHtmlArtifact(rel, html) {
  const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
  if (!cspMatch) {
    errors.push(`${rel} missing <meta http-equiv="Content-Security-Policy"> tag`);
  } else {
    const cspContent = cspMatch[1];
    for (const frag of REQUIRED_CSP_FRAGMENTS) {
      if (!cspContent.includes(frag)) errors.push(`${rel} CSP missing directive: ${frag}`);
    }
    if (/'unsafe-inline'|'unsafe-eval'|\*/.test(cspContent)) {
      errors.push(`${rel} CSP contains forbidden unsafe/wildcard directive: ${cspContent}`);
    }
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    errors.push(`${rel} contains inline <script> tag`);
  }
  if (/<style[\s>]/i.test(html) || /\sstyle\s*=/i.test(html)) {
    errors.push(`${rel} contains inline <style> or style= attribute`);
  }
  const activeExternal = html.match(
    /<(?:script|link|img|iframe|source|object|embed)\b[^>]+(?:src|href)\s*=\s*["'](?:https?:)?\/\//gi,
  );
  if (activeExternal) {
    errors.push(`${rel} references external or protocol-relative active asset: ${activeExternal.join(", ")}`);
  }

  let scriptCount = 0;
  let stylesheetCount = 0;
  const workerPreloads = [];

  for (const m of html.matchAll(/<script\b[^>]*>/gi)) {
    const tag = m[0];
    const srcMatch = tag.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (!srcMatch) continue;
    scriptCount++;
    verifyTagSri(rel, tag, srcMatch[1]);
  }

  for (const m of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = m[0];
    const relMatch = tag.match(/\brel\s*=\s*["']([^"']+)["']/i);
    const hrefMatch = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
    if (!relMatch || !hrefMatch) continue;
    const relType = relMatch[1].toLowerCase();
    if (relType === "stylesheet") {
      stylesheetCount++;
      verifyTagSri(rel, tag, hrefMatch[1]);
    } else if (relType === "modulepreload") {
      workerPreloads.push(hrefMatch[1]);
      verifyTagSri(rel, tag, hrefMatch[1]);
    }
  }

  if (scriptCount === 0) {
    errors.push(`${rel}: expected at least 1 external script tag`);
  }
  if (stylesheetCount === 0) {
    errors.push(`${rel}: expected at least 1 stylesheet link tag`);
  }
  if (
    workerPreloads.length !== 2 ||
    !workerPreloads.some((p) => /crypto-worker-[A-Za-z0-9_-]+\.js$/.test(p)) ||
    !workerPreloads.some((p) => /stego-worker-[A-Za-z0-9_-]+\.js$/.test(p))
  ) {
    errors.push(
      `${rel}: expected 2 worker modulepreloads (crypto-worker & stego-worker), got: ${workerPreloads.join(", ") || "none"}`,
    );
  }
}

const files = walk(DIST);
let policyStoreChunkCount = 0;
let htmlFileCount = 0;

for (const file of files) {
  const rel = relative(DIST, file).replace(/\\/g, "/");
  if (rel.endsWith(".map")) {
    errors.push(`${rel}: sourcemap files are forbidden in production dist-web/`);
    continue;
  }
  if (!/\.(js|mjs|css|html|svg)$/.test(rel)) continue;
  const content = readFileSync(file, "utf8");

  if (rel.endsWith(".html")) {
    htmlFileCount++;
    validateHtmlArtifact(rel, content);
  }

  if (/\.(js|mjs)$/.test(rel)) {
    const isPolicyStoreChunk = POLICY_STORE_CHUNK_RE.test(rel);
    if (isPolicyStoreChunk) {
      policyStoreChunkCount++;
    }
    for (const { label, re } of ALWAYS_FORBIDDEN_JS) {
      if (re.test(content)) errors.push(`${rel}: contains forbidden runtime symbol ${label}`);
    }
    if (!isPolicyStoreChunk) {
      for (const { label, re } of POLICY_STORE_ONLY_JS) {
        if (re.test(content)) {
          errors.push(
            `${rel}: contains policy-store-only symbol ${label} outside assets/policy-store-*.js`,
          );
        }
      }
    }
  }

  if (rel.endsWith(".css")) {
    if (
      /@import\s+url\s*\(\s*["']?(?:https?:)?\/\//i.test(content) ||
      /url\s*\(\s*["']?(?:https?:)?\/\//i.test(content)
    ) {
      errors.push(`${rel}: references remote or protocol-relative CSS resource`);
    }
  }
}

if (policyStoreChunkCount === 0) {
  errors.push(
    "dist-web/assets/policy-store-*.js chunk missing (src/policy-store/ must be isolated via manualChunks)",
  );
}

if (errors.length > 0) {
  console.error("Static dist-web verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `Static dist-web verification PASSED (${files.length} artifacts checked, ${htmlFileCount} HTML entrypoints CSP+SRI-verified, ${policyStoreChunkCount} isolated policy-store chunk, zero sourcemaps, zero remote runtime assets).`,
);
