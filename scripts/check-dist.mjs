import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, posix, relative, resolve, sep } from "node:path";
import ts from "typescript";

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
const EXPECTED_CSP_DIRECTIVES = new Map([
  ["default-src", ["'none'"]],
  ["script-src", ["'self'"]],
  ["style-src", ["'self'"]],
  ["img-src", ["'self'", "blob:"]],
  ["worker-src", ["'self'"]],
  ["connect-src", ["'none'"]],
  ["form-action", ["'none'"]],
  ["base-uri", ["'none'"]],
  ["object-src", ["'none'"]],
]);

const POLICY_STORE_CHUNK_RE = /^assets\/policy-store-[A-Za-z0-9_-]+\.js$/;
const CRYPTO_WORKER_RE = /^assets\/crypto-worker-[A-Za-z0-9_-]+\.js$/;
const STEGO_WORKER_RE = /^assets\/stego-worker-[A-Za-z0-9_-]+\.js$/;
const GLOBAL_RECEIVERS = new Set(["window", "globalThis", "self"]);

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
  { label: "WebAssembly runtime API", re: /\bWebAssembly\s*(?:\.|\[)|\bnew\s+WebAssembly\b/ },
  { label: "OffscreenCanvas", re: /\bOffscreenCanvas\b/ },
  { label: "toDataURL(", re: /\btoDataURL\s*\(/ },
  { label: "toBlob(", re: /\btoBlob\s*\(/ },
  { label: "RTCPeerConnection", re: /\bRTCPeerConnection\b/ },
  { label: "caches runtime API", re: /\bcaches\s*(?:\.|\[)/ },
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

function normalizeDistAssetPath(rawPath) {
  const clean = rawPath.replace(/^\.\//, "");
  return posix.normalize(clean);
}

function sha384SriForFile(relAssetPath) {
  const cleanRel = relAssetPath.replace(/^\.\//, "");
  const fullPath = resolve(DIST, cleanRel);
  if (!fullPath.startsWith(DIST + sep) || !existsSync(fullPath) || !statSync(fullPath).isFile()) {
    return null;
  }
  const bytes = readFileSync(fullPath);
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

function verifyTagSri(relHtml, tag, assetPath) {
  const intMatch = tag.match(/\bintegrity\s*=\s*["'](sha384-[A-Za-z0-9+/=]+)["']/i);
  if (!intMatch) {
    errors.push(`${relHtml}: asset "${assetPath}" is missing sha384 SRI integrity attribute`);
  }
  const corsMatch = tag.match(/\bcrossorigin\s*=\s*["']([^"']+)["']/i);
  if (!corsMatch || corsMatch[1].toLowerCase() !== "anonymous") {
    errors.push(`${relHtml}: asset "${assetPath}" is missing crossorigin="anonymous" attribute`);
  }
  if (!intMatch) {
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

function validateCsp(rel, html) {
  const cspMetaTags = [];
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = m[0];
    if (/\bhttp-equiv\s*=\s*["']Content-Security-Policy["']/i.test(tag)) {
      cspMetaTags.push(tag);
    }
  }

  if (cspMetaTags.length === 0) {
    errors.push(`${rel} missing <meta http-equiv="Content-Security-Policy"> tag`);
    return;
  }
  if (cspMetaTags.length > 1) {
    errors.push(`${rel} contains duplicate Content-Security-Policy <meta> tags (${cspMetaTags.length})`);
    return;
  }

  const contentMatch = cspMetaTags[0].match(/\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
  const cspContent = contentMatch?.[1] ?? contentMatch?.[2] ?? "";
  if (!cspContent.trim()) {
    errors.push(`${rel} has empty Content-Security-Policy content attribute`);
    return;
  }

  if (/'unsafe-inline'|'unsafe-eval'|\*/i.test(cspContent)) {
    errors.push(`${rel} CSP contains forbidden unsafe/wildcard directive: ${cspContent}`);
  }

  const parsed = new Map();
  const segments = cspContent.split(";");
  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;
    const tokens = seg.split(/\s+/);
    const directive = tokens[0].toLowerCase();
    const sources = tokens.slice(1);
    if (directive === "upgrade-insecure-requests") {
      errors.push(`${rel} CSP must not include upgrade-insecure-requests (breaks plain-HTTP .i2p eepsites)`);
      continue;
    }
    if (parsed.has(directive)) {
      errors.push(`${rel} CSP contains duplicate directive "${directive}"`);
      continue;
    }
    parsed.set(directive, sources);
  }

  for (const [directive, sources] of parsed.entries()) {
    if (!EXPECTED_CSP_DIRECTIVES.has(directive)) {
      errors.push(`${rel} CSP contains unexpected directive "${directive} ${sources.join(" ")}"`);
      continue;
    }
    const expectedSources = EXPECTED_CSP_DIRECTIVES.get(directive);
    const sameLength = sources.length === expectedSources.length;
    const actualSet = new Set(sources);
    const allAllowed = sources.every((s) => expectedSources.includes(s));
    const allPresent = expectedSources.every((s) => actualSet.has(s));
    if (!sameLength || !allAllowed || !allPresent) {
      errors.push(
        `${rel} CSP directive "${directive}" has disallowed value "${sources.join(" ")}" (expected exact allowlist: "${expectedSources.join(" ")}")`,
      );
    }
  }

  for (const [directive, expectedSources] of EXPECTED_CSP_DIRECTIVES.entries()) {
    if (!parsed.has(directive)) {
      errors.push(`${rel} CSP missing required directive: ${directive} ${expectedSources.join(" ")}`);
    }
  }
}

const htmlArtifacts = new Map();

function validateHtmlArtifact(rel, html) {
  validateCsp(rel, html);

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

  const entryScripts = [];
  let stylesheetCount = 0;
  const modulePreloads = new Set();

  for (const m of html.matchAll(/<script\b[^>]*>/gi)) {
    const tag = m[0];
    const srcMatch = tag.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (!srcMatch) continue;
    entryScripts.push(normalizeDistAssetPath(srcMatch[1]));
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
      const normalized = normalizeDistAssetPath(hrefMatch[1]);
      if (modulePreloads.has(normalized)) {
        errors.push(`${rel}: duplicate modulepreload tag for "${normalized}"`);
      }
      modulePreloads.add(normalized);
      verifyTagSri(rel, tag, hrefMatch[1]);
    }
  }

  if (entryScripts.length === 0) {
    errors.push(`${rel}: expected at least 1 external script tag`);
  }
  if (stylesheetCount === 0) {
    errors.push(`${rel}: expected at least 1 stylesheet link tag`);
  }

  const preloadList = [...modulePreloads];
  if (
    !preloadList.some((p) => CRYPTO_WORKER_RE.test(p)) ||
    !preloadList.some((p) => STEGO_WORKER_RE.test(p))
  ) {
    errors.push(
      `${rel}: missing required worker modulepreloads (crypto-worker & stego-worker), got: ${preloadList.join(", ") || "none"}`,
    );
  }

  htmlArtifacts.set(rel, { entryScripts, modulePreloads });
}

function validateSvgArtifact(rel, content) {
  if (/<script\b/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden <script> element`);
  }
  if (/\son[a-z]+\s*=/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden inline event handler attribute (on*=)`);
  }
  if (/<foreignObject\b/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden <foreignObject> element`);
  }
  if (/(?:xlink:)?href\s*=\s*["']\s*(?:https?:|\/\/|javascript:|data:)/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden external or active href`);
  }
  if (/\bsrc\s*=\s*["']\s*(?:https?:|\/\/|javascript:|data:)/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden external or active src`);
  }
  if (/javascript\s*:/i.test(content)) {
    errors.push(`${rel}: SVG contains forbidden javascript: URI`);
  }
}

function resolveStaticString(node) {
  if (!node) return null;
  if (ts.isStringLiteralLike(node)) return node.text;
  if (ts.isParenthesizedExpression(node)) return resolveStaticString(node.expression);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = resolveStaticString(node.left);
    const right = resolveStaticString(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

function isImportMetaUrl(node) {
  if (!node) return false;
  if (ts.isParenthesizedExpression(node)) return isImportMetaUrl(node.expression);
  return (
    ts.isPropertyAccessExpression(node) &&
    node.name.text === "url" &&
    ts.isMetaProperty(node.expression) &&
    node.expression.keywordToken === ts.SyntaxKind.ImportKeyword &&
    node.expression.name.text === "meta"
  );
}

function resolveReceiverName(expr) {
  if (!expr) return null;
  if (ts.isParenthesizedExpression(expr)) return resolveReceiverName(expr.expression);
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
    const base = resolveReceiverName(expr.expression);
    const prop = ts.isPropertyAccessExpression(expr)
      ? expr.name.text
      : resolveStaticString(expr.argumentExpression);
    if (base && GLOBAL_RECEIVERS.has(base) && prop) {
      return prop;
    }
  }
  return null;
}

function resolveJsAssetSpecifier(fromRel, spec) {
  if (!spec || /^[a-z]+:/i.test(spec) || spec.startsWith("//")) return null;
  const dir = posix.dirname(fromRel);
  const resolved = spec.startsWith("/") ? spec.slice(1) : posix.normalize(posix.join(dir, spec));
  return resolved;
}

function analyzeJsBundleAst(rel, content) {
  const sourceFile = ts.createSourceFile(rel, content, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const staticImports = new Set();
  const dynamicImports = new Set();
  const workerAssetUrls = new Set();
  const astViolations = new Set();

  function visit(node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      const target = resolveJsAssetSpecifier(rel, node.moduleSpecifier.text);
      if (target) staticImports.add(target);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      const target = resolveJsAssetSpecifier(rel, node.moduleSpecifier.text);
      if (target) staticImports.add(target);
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const argSpec = resolveStaticString(node.arguments[0]);
        if (argSpec) {
          const target = resolveJsAssetSpecifier(rel, argSpec);
          if (target) dynamicImports.add(target);
        }
      } else if (ts.isIdentifier(node.expression) && node.expression.text === "Function") {
        astViolations.add("Function(...) constructor call");
      }
    } else if (ts.isNewExpression(node)) {
      const ctorName = resolveReceiverName(node.expression);
      if (ctorName === "URL" && node.arguments && node.arguments.length >= 2) {
        const urlSpec = resolveStaticString(node.arguments[0]);
        if (urlSpec && /\.(?:js|mjs)$/.test(urlSpec) && isImportMetaUrl(node.arguments[1])) {
          const target = resolveJsAssetSpecifier(rel, urlSpec);
          if (target) workerAssetUrls.add(target);
        }
      } else if (
        ctorName === "Function" ||
        ctorName === "OffscreenCanvas" ||
        ctorName === "RTCPeerConnection" ||
        ctorName === "WebAssembly"
      ) {
        astViolations.add(`new ${ctorName}(...)`);
      }
    }

    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const propName = ts.isPropertyAccessExpression(node)
        ? node.name.text
        : resolveStaticString(node.argumentExpression);
      const recvName = resolveReceiverName(node.expression);
      if (propName === "toDataURL" || propName === "toBlob") {
        astViolations.add(`canvas readback property "${propName}"`);
      }
      if (recvName === "WebAssembly" || recvName === "caches") {
        astViolations.add(`runtime member access on ${recvName}`);
      }
      if (
        recvName &&
        GLOBAL_RECEIVERS.has(recvName) &&
        (propName === "WebAssembly" ||
          propName === "OffscreenCanvas" ||
          propName === "RTCPeerConnection" ||
          propName === "caches" ||
          propName === "Function")
      ) {
        astViolations.add(`${recvName}.${propName}`);
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
  return { staticImports, dynamicImports, workerAssetUrls, astViolations };
}

const files = walk(DIST);
const jsGraph = new Map();
const emittedAssetJsFiles = [];
let policyStoreChunkCount = 0;
let htmlFileCount = 0;
let svgFileCount = 0;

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

  if (rel.endsWith(".svg")) {
    svgFileCount++;
    validateSvgArtifact(rel, content);
  }

  if (/\.(js|mjs)$/.test(rel)) {
    if (rel.startsWith("assets/")) {
      emittedAssetJsFiles.push(rel);
    }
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
    const astInfo = analyzeJsBundleAst(rel, content);
    jsGraph.set(rel, astInfo);
    for (const violation of astInfo.astViolations) {
      errors.push(`${rel}: AST detected forbidden runtime API (${violation})`);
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

// Verify every statically imported transitive chunk of every HTML entrypoint has a matching SRI modulepreload
for (const [relHtml, { entryScripts, modulePreloads }] of htmlArtifacts.entries()) {
  const visited = new Set(entryScripts);
  const queue = [...entryScripts];
  const transitiveChunks = new Set();

  while (queue.length > 0) {
    const cur = queue.shift();
    const node = jsGraph.get(cur);
    if (!node) continue;
    for (const dep of node.staticImports) {
      if (!visited.has(dep)) {
        visited.add(dep);
        transitiveChunks.add(dep);
        queue.push(dep);
      }
    }
  }

  for (const chunkRel of transitiveChunks) {
    if (!modulePreloads.has(chunkRel)) {
      errors.push(
        `${relHtml}: transitive statically imported chunk "${chunkRel}" is missing <link rel="modulepreload" integrity="sha384-..." crossorigin="anonymous">`,
      );
    }
  }
}

// Verify ZERO unreferenced/orphaned .js chunks exist in dist-web/assets/
const reachableJsFiles = new Set();
const reachQueue = [];
for (const { entryScripts } of htmlArtifacts.values()) {
  for (const scriptRel of entryScripts) {
    if (!reachableJsFiles.has(scriptRel)) {
      reachableJsFiles.add(scriptRel);
      reachQueue.push(scriptRel);
    }
  }
}
while (reachQueue.length > 0) {
  const cur = reachQueue.shift();
  const node = jsGraph.get(cur);
  if (!node) continue;
  for (const next of [...node.staticImports, ...node.dynamicImports, ...node.workerAssetUrls]) {
    if (!reachableJsFiles.has(next)) {
      reachableJsFiles.add(next);
      reachQueue.push(next);
    }
  }
}

for (const jsRel of emittedAssetJsFiles.sort()) {
  if (!reachableJsFiles.has(jsRel)) {
    errors.push(`${jsRel}: unreferenced/orphaned JS chunk in dist-web/assets/`);
  }
}

if (policyStoreChunkCount !== 1) {
  errors.push(
    `Expected exactly 1 isolated dist-web/assets/policy-store-*.js chunk via manualChunks, found ${policyStoreChunkCount}`,
  );
}

if (errors.length > 0) {
  console.error("Static dist-web verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `Static dist-web verification PASSED (${files.length} artifacts checked, ${htmlFileCount} HTML entrypoints CSP+transitive-SRI verified, ${emittedAssetJsFiles.length} reachable JS chunks with 0 orphans, ${svgFileCount} SVGs audited, ${policyStoreChunkCount} isolated policy-store chunk, zero sourcemaps, zero remote runtime assets).`,
);
