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
    if (!html.includes(frag)) errors.push(`index.html missing CSP directive: ${frag}`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    errors.push("index.html contains inline <script> tag");
  }
  if (/<style[\s>]/i.test(html) || /\sstyle\s*=/i.test(html)) {
    errors.push("index.html contains inline <style> or style= attribute");
  }
  if (/(?:src|href)\s*=\s*["']https?:\/\//i.test(html)) {
    // Allow only passive anchor links to GitHub repository, never script/link/img/iframe
    const activeExternal = html.match(/<(?:script|link|img|iframe|source|object|embed)\b[^>]+(?:src|href)\s*=\s*["']https?:\/\//gi);
    if (activeExternal) {
      errors.push(`index.html references external active asset: ${activeExternal.join(", ")}`);
    }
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
      { label: "localStorage", re: /\blocalStorage\b/ },
      { label: "sessionStorage", re: /\bsessionStorage\b/ },
      { label: "indexedDB", re: /\bindexedDB\b/ },
      { label: "serviceWorker", re: /\bserviceWorker\b/ },
      { label: "getImageData", re: /\bgetImageData\b/ },
      { label: "eval(", re: /\beval\s*\(/ },
      { label: "innerHTML", re: /\binnerHTML\b/ },
    ];
    for (const { label, re } of forbiddenJs) {
      if (re.test(content)) errors.push(`${rel}: contains forbidden runtime symbol ${label}`);
    }
  }

  if (rel.endsWith(".css")) {
    if (/@import\s+url\s*\(\s*["']?https?:\/\//i.test(content) || /url\s*\(\s*["']?https?:\/\//i.test(content)) {
      errors.push(`${rel}: references remote CSS resource`);
    }
  }
}

if (errors.length > 0) {
  console.error("Static dist-web verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Static dist-web verification PASSED (${files.length} artifacts checked, strict CSP verified, zero remote runtime assets).`);
