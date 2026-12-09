import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";

const ROOT = resolve(process.cwd());
const SRC_DIR = join(ROOT, "src");

const ALLOWED_INTERNAL = {
  shared: new Set(["shared"]),
  crypto: new Set(["crypto", "shared"]),
  policy: new Set(["policy", "shared"]),
  "policy-store": new Set(["policy-store", "policy", "shared"]),
  envelope: new Set(["envelope", "crypto", "policy", "shared"]),
  metadata: new Set(["metadata", "shared"]),
  png: new Set(["png", "shared"]),
  bmp: new Set(["bmp", "shared"]),
  jpeg: new Set(["jpeg", "metadata", "shared"]),
  stego: new Set(["stego", "png", "bmp", "jpeg", "metadata", "crypto", "envelope", "shared"]),
  carriers: new Set(["carriers", "png", "bmp", "jpeg", "stego", "metadata", "shared"]),
  ghostpay: new Set(["ghostpay", "shared"]),
  workers: new Set([
    "workers",
    "shared",
    "crypto",
    "policy",
    "envelope",
    "metadata",
    "png",
    "bmp",
    "jpeg",
    "stego",
    "carriers",
    "ghostpay",
  ]),
  help: new Set(["help", "shared", "crypto", "stego", "metadata"]),
  ui: new Set(["ui", "shared", "policy", "policy-store", "metadata", "carriers", "workers", "ghostpay", "help", "crypto"]),
  main: new Set(["ui", "shared", "policy", "policy-store"]),
  "extract-main": new Set(["ui", "shared", "policy", "policy-store"]),
};

const ALLOWED_EXTERNAL = {
  shared: new Set(),
  crypto: new Set(["@noble/hashes", "@noble/ciphers", "@noble/curves"]),
  policy: new Set(),
  "policy-store": new Set(),
  envelope: new Set(),
  metadata: new Set(),
  png: new Set(["pako"]),
  bmp: new Set(),
  jpeg: new Set(),
  stego: new Set(),
  carriers: new Set(),
  ghostpay: new Set(["@noble/curves", "@noble/hashes", "@noble/ciphers"]),
  workers: new Set(),
  help: new Set(),
  ui: new Set(),
  main: new Set(),
  "extract-main": new Set(),
};

const ALWAYS_FORBIDDEN_PATTERNS = [
  { name: "fetch()", re: /\bfetch\s*\(/ },
  { name: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
  { name: "WebSocket", re: /\bWebSocket\b/ },
  { name: "EventSource", re: /\bEventSource\b/ },
  { name: "navigator.sendBeacon", re: /\bsendBeacon\b/ },
  { name: "sessionStorage", re: /\bsessionStorage\b/ },
  { name: "indexedDB", re: /\bindexedDB\b/ },
  { name: "serviceWorker", re: /\bserviceWorker\b/ },
  { name: "BroadcastChannel", re: /\bBroadcastChannel\b/ },
  { name: "SharedWorker", re: /\bSharedWorker\b/ },
  { name: "document.cookie", re: /\bdocument\.cookie\b/ },
  { name: "innerHTML", re: /\binnerHTML\b/ },
  { name: "outerHTML", re: /\bouterHTML\b/ },
  { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { name: "document.write", re: /\bdocument\.write\b/ },
  { name: "getImageData (Tor Canvas risk)", re: /\bgetImageData\b/ },
  { name: "window.ethereum (wallet forbidden)", re: /\bethereum\b/ },
  { name: "navigator.locks (I2P non-secure-context forbidden)", re: /\bnavigator\.locks\b/ },
  { name: "crypto.randomUUID (I2P non-secure-context forbidden)", re: /\brandomUUID\s*\(/ },
];

const POLICY_STORE_ONLY_PATTERNS = [
  { name: "localStorage (strictly isolated to src/policy-store/)", re: /\blocalStorage\b/ },
  { name: "StorageEvent (strictly isolated to src/policy-store/)", re: /\bStorageEvent\b/ },
];

const PNG_WORKER_CARVEOUT = new Set(["src/png/decode-client.ts", "src/png/decode-worker.ts"]);
const WORKER_POLICY_STORE_CLIENT_CARVEOUT = new Set(["src/workers/client.ts"]);
const PURE_DOM_FREE_MODULES = new Set([
  "shared",
  "crypto",
  "policy",
  "envelope",
  "metadata",
  "png",
  "bmp",
  "jpeg",
  "stego",
  "carriers",
  "ghostpay",
  "workers",
  "help",
]);

function walkTs(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walkTs(full, out);
    else if (entry.endsWith(".ts")) out.push(full);
  }
  return out;
}

function getModule(relPath) {
  const parts = relPath.split("/");
  if (parts[0] === "src" && parts[1] === "main.ts") return "main";
  if (parts[0] === "src" && parts[1] === "extract-main.ts") return "extract-main";
  return parts[1];
}

function externalPkgName(spec) {
  if (spec.startsWith("@")) {
    const [scope, pkg] = spec.split("/");
    return `${scope}/${pkg}`;
  }
  return spec.split("/")[0];
}

const errors = [];
const files = walkTs(SRC_DIR);
const importRe = /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']|import\(["']([^"']+)["']\)/g;

function stripComments(src, blankStrings = false) {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "\"" || ch === "'" || ch === "`") {
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = src[i];
        if (c === "\\" && i + 1 < n) {
          if (!blankStrings) out += c + src[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === quote) {
          out += quote;
          break;
        }
        if (!blankStrings) out += c;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

for (const file of files) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  const mod = getModule(rel);
  if (!(mod in ALLOWED_INTERNAL)) {
    errors.push(`${rel}: unknown top-level module "${mod}"`);
    continue;
  }
  const text = readFileSync(file, "utf8");
  const codeWithStrings = stripComments(text, false);
  const codeOnly = stripComments(text, true);

  for (const { name, re } of ALWAYS_FORBIDDEN_PATTERNS) {
    if (re.test(codeOnly)) {
      errors.push(`${rel}: forbidden API usage (${name})`);
    }
  }

  if (mod !== "policy-store") {
    for (const { name, re } of POLICY_STORE_ONLY_PATTERNS) {
      if (re.test(codeOnly)) {
        errors.push(`${rel}: forbidden API usage (${name})`);
      }
    }
  }

  if (PURE_DOM_FREE_MODULES.has(mod) && !PNG_WORKER_CARVEOUT.has(rel)) {
    if (/\b(document|window|HTMLElement)\b/.test(codeOnly)) {
      errors.push(`${rel}: DOM global used in pure domain module "${mod}"`);
    }
  }

  for (const m of codeWithStrings.matchAll(importRe)) {
    const spec = m[1] ?? m[2];
    if (!spec) continue;
    if (spec.startsWith(".")) {
      const target = resolve(dirname(file), spec.replace(/\.js$/, ".ts"));
      const targetRel = relative(ROOT, target).replace(/\\/g, "/");
      if (!targetRel.startsWith("src/")) {
        errors.push(`${rel}: relative import escapes src/ -> "${spec}"`);
        continue;
      }
      const targetMod = getModule(targetRel);
      const allowedByCarveout =
        WORKER_POLICY_STORE_CLIENT_CARVEOUT.has(rel) && targetMod === "policy-store";
      if (!ALLOWED_INTERNAL[mod].has(targetMod) && !allowedByCarveout) {
        errors.push(`${rel}: forbidden internal import from "${mod}" to "${targetMod}" (${spec})`);
      }
      if (mod === "extract-main" && /create-view|help-view|about-view/.test(targetRel)) {
        errors.push(`${rel}: standalone extract-main must not import non-extractor view "${targetRel}"`);
      }
    } else {
      const pkg = externalPkgName(spec);
      if (!ALLOWED_EXTERNAL[mod].has(pkg)) {
        errors.push(`${rel}: forbidden external import "${pkg}" in module "${mod}" (${spec})`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error("Module boundary verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Module boundary verification PASSED (${files.length} source files checked).`);
