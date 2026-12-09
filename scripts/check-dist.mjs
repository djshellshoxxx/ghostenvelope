import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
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
const indexPath = join(DIST, "index.html");
if (!existsSync(indexPath)) {
  errors.push("dist-web/index.html missing");
} else {
  const html = readFileSync(indexPath, "utf8");
  const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
  if (!cspMatch) {
    errors.push("index.html missing <meta http-equiv=\"Content-Security-Policy\"> tag");
  } else {
    const cspContent = cspMatch[1];
    const requiredCspFragments = [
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
    for (const frag of requiredCspFragments) {
      if (!cspContent.includes(frag)) errors.push(`index.html CSP missing directive: ${frag}`);
    }
    if (/'unsafe-inline'|'unsafe-eval'|\*/.test(cspContent)) {
      errors.push(`index.html CSP contains forbidden unsafe/wildcard directive: ${cspContent}`);
    }
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    errors.push("index.html contains inline <script> tag");
  }
  if (/<style[\s>]/i.test(html) || /\sstyle\s*=/i.test(html)) {
    errors.push("index.html contains inline <style> or style= attribute");
  }
  const activeExternal = html.match(/<(?:script|link|img|iframe|source|object|embed)\b[^>]+(?:src|href)\s*=\s*["'](?:https?:)?\/\//gi);
  if (activeExternal) {
    errors.push(`index.html references external or protocol-relative active asset: ${activeExternal.join(", ")}`);
  }
}

const files = walk(DIST);
for (const file of files) {
  const rel = relative(DIST, file).replace(/\\/g, "/");
  if (!/\.(js|mjs|css|html|svg)$/.test(rel)) continue;
  const content = readFileSync(file, "utf8");

  if (/\.(js|mjs)$/.test(rel)) {
    const forbiddenJs = [
      { label: "fetch(", re: /\bfetch\s*\(/ },
      { label: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
      { label: "WebSocket", re: /\bWebSocket\b/ },
      { label: "EventSource", re: /\bEventSource\b/ },
      { label: "sendBeacon", re: /\bsendBeacon\b/ },
      { label: "BroadcastChannel", re: /\bBroadcastChannel\b/ },
      { label: "SharedWorker", re: /\bSharedWorker\b/ },
      { label: "localStorage", re: /\blocalStorage\b/ },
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
    ];
    for (const { label, re } of forbiddenJs) {
      if (re.test(content)) errors.push(`${rel}: contains forbidden runtime symbol ${label}`);
    }
  }

  if (rel.endsWith(".css")) {
    if (/@import\s+url\s*\(\s*["']?(?:https?:)?\/\//i.test(content) || /url\s*\(\s*["']?(?:https?:)?\/\//i.test(content)) {
      errors.push(`${rel}: references remote or protocol-relative CSS resource`);
    }
  }
}

if (errors.length > 0) {
  console.error("Static dist-web verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Static dist-web verification PASSED (${files.length} artifacts checked, strict CSP verified, zero remote runtime assets).`);
