import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";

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
  ui: new Set([
    "ui",
    "shared",
    "policy",
    "policy-store",
    "metadata",
    "carriers",
    "workers",
    "ghostpay",
    "help",
    "crypto",
  ]),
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

const EXTRACT_MAIN_FORBIDDEN_VIEWS = new Set([
  "src/ui/views/create-view.ts",
  "src/ui/views/help-view.ts",
  "src/ui/views/about-view.ts",
  "src/ui/views/verify-view.ts",
  "src/ui/views/ghostpay-view.ts",
]);

const ALWAYS_FORBIDDEN_GLOBALS = new Set([
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "EventSource",
  "BroadcastChannel",
  "SharedWorker",
  "sessionStorage",
  "indexedDB",
  "eval",
  "WebAssembly",
  "caches",
  "OffscreenCanvas",
  "RTCPeerConnection",
]);

const POLICY_STORE_ONLY_GLOBALS = new Set(["localStorage", "StorageEvent"]);
const DOM_GLOBALS = new Set(["document", "window", "HTMLElement"]);
const GLOBAL_RECEIVERS = new Set(["window", "globalThis", "self"]);

const ALWAYS_FORBIDDEN_MEMBER_NAMES = new Set([
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "getImageData",
  "toDataURL",
  "toBlob",
  "sendBeacon",
  "randomUUID",
  "serviceWorker",
  "ethereum",
]);

const SPECIFIC_FORBIDDEN_PAIRS = new Map([
  ["document", new Set(["cookie", "write", "writeln"])],
  ["navigator", new Set(["locks"])],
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

function unwrapExpr(node) {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isSatisfiesExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function resolveReceiverName(expr) {
  const cur = unwrapExpr(expr);
  if (!cur) return null;
  if (ts.isIdentifier(cur)) return cur.text;
  if (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
    const base = resolveReceiverName(cur.expression);
    const prop = ts.isPropertyAccessExpression(cur)
      ? cur.name.text
      : resolveStaticString(cur.argumentExpression);
    if (base && GLOBAL_RECEIVERS.has(base) && prop) {
      return prop;
    }
  }
  return null;
}

function isImportMetaUrl(expr) {
  const cur = unwrapExpr(expr);
  return (
    !!cur &&
    ts.isPropertyAccessExpression(cur) &&
    cur.name.text === "url" &&
    ts.isMetaProperty(cur.expression) &&
    cur.expression.keywordToken === ts.SyntaxKind.ImportKeyword &&
    cur.expression.name.text === "meta"
  );
}

function resolveRelativeTarget(fromFile, spec) {
  const stripped = spec.replace(/\.js$/, "");
  const asTs = resolve(dirname(fromFile), `${stripped}.ts`);
  if (existsSync(asTs) && statSync(asTs).isFile()) {
    return relative(ROOT, asTs).replace(/\\/g, "/");
  }
  const asIndexTs = resolve(dirname(fromFile), stripped, "index.ts");
  if (existsSync(asIndexTs) && statSync(asIndexTs).isFile()) {
    return relative(ROOT, asIndexTs).replace(/\\/g, "/");
  }
  return relative(ROOT, resolve(dirname(fromFile), spec.replace(/\.js$/, ".ts"))).replace(/\\/g, "/");
}

function isPropertyNameNode(node) {
  const p = node.parent;
  if (!p) return false;
  if (ts.isPropertyAccessExpression(p) && p.name === node) return true;
  if (ts.isPropertyAssignment(p) && p.name === node) return true;
  if (ts.isPropertySignature(p) && p.name === node) return true;
  if (ts.isPropertyDeclaration(p) && p.name === node) return true;
  if (ts.isMethodDeclaration(p) && p.name === node) return true;
  if (ts.isMethodSignature(p) && p.name === node) return true;
  if (ts.isGetAccessorDeclaration(p) && p.name === node) return true;
  if (ts.isSetAccessorDeclaration(p) && p.name === node) return true;
  if (ts.isEnumMember(p) && p.name === node) return true;
  if (ts.isImportSpecifier(p) && p.propertyName === node) return true;
  if (ts.isExportSpecifier(p)) return true;
  if (ts.isLabeledStatement(p) && p.label === node) return true;
  if (ts.isBreakOrContinueStatement(p) && p.label === node) return true;
  return false;
}

const errors = [];
const files = walkTs(SRC_DIR).sort();
const internalGraph = new Map();

for (const file of files) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  const mod = getModule(rel);
  if (!(mod in ALLOWED_INTERNAL)) {
    errors.push(`${rel}: unknown top-level module "${mod}"`);
    continue;
  }

  const text = readFileSync(file, "utf8");
  const sourceFile = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const edges = new Set();
  internalGraph.set(rel, edges);
  const reportedInFile = new Set();

  function reportOnce(msg) {
    const key = `${rel}:${msg}`;
    if (!reportedInFile.has(key)) {
      reportedInFile.add(key);
      errors.push(`${rel}: ${msg}`);
    }
  }

  function checkModuleSpecifier(spec) {
    if (spec.startsWith(".")) {
      const targetRel = resolveRelativeTarget(file, spec);
      if (!targetRel.startsWith("src/")) {
        reportOnce(`relative import escapes src/ -> "${spec}"`);
        return;
      }
      edges.add(targetRel);
      const targetMod = getModule(targetRel);
      const allowedByCarveout =
        WORKER_POLICY_STORE_CLIENT_CARVEOUT.has(rel) && targetMod === "policy-store";
      if (!ALLOWED_INTERNAL[mod].has(targetMod) && !allowedByCarveout) {
        reportOnce(`forbidden internal import from "${mod}" to "${targetMod}" (${spec})`);
      }
      if (mod === "extract-main" && EXTRACT_MAIN_FORBIDDEN_VIEWS.has(targetRel)) {
        reportOnce(`standalone extract-main must not import non-extractor view "${targetRel}"`);
      }
    } else {
      const pkg = externalPkgName(spec);
      if (!ALLOWED_EXTERNAL[mod].has(pkg)) {
        reportOnce(`forbidden external import "${pkg}" in module "${mod}" (${spec})`);
      }
    }
  }

  function visit(node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      checkModuleSpecifier(node.moduleSpecifier.text);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      checkModuleSpecifier(node.moduleSpecifier.text);
    } else if (ts.isImportTypeNode(node)) {
      if (ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal)) {
        checkModuleSpecifier(node.argument.literal.text);
      }
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const argSpec = resolveStaticString(node.arguments[0]);
        if (argSpec === null) {
          reportOnce("dynamic import() with non-constant specifier is forbidden");
        } else {
          checkModuleSpecifier(argSpec);
        }
      } else if (resolveReceiverName(node.expression) === "Function") {
        reportOnce("forbidden API usage (Function constructor)");
      } else if (mod !== "policy-store") {
        let methodName = null;
        if (ts.isIdentifier(node.expression)) {
          methodName = node.expression.text;
        } else if (ts.isPropertyAccessExpression(node.expression)) {
          methodName = node.expression.name.text;
        } else if (ts.isElementAccessExpression(node.expression)) {
          methodName = resolveStaticString(node.expression.argumentExpression);
        }
        if (methodName === "addEventListener" && resolveStaticString(node.arguments[0]) === "storage") {
          reportOnce('forbidden API usage (addEventListener("storage") outside src/policy-store/)');
        }
      }
    } else if (ts.isNewExpression(node)) {
      const ctorName = resolveReceiverName(node.expression);
      if (ctorName === "Function") {
        reportOnce("forbidden API usage (new Function)");
      } else if (ctorName === "Worker") {
        const firstArg = node.arguments?.[0] ? unwrapExpr(node.arguments[0]) : null;
        let validWorkerUrl = null;
        if (
          firstArg &&
          ts.isNewExpression(firstArg) &&
          resolveReceiverName(firstArg.expression) === "URL" &&
          firstArg.arguments &&
          firstArg.arguments.length === 2
        ) {
          const urlArg = resolveStaticString(firstArg.arguments[0]);
          if (
            urlArg !== null &&
            (urlArg.startsWith("./") || urlArg.startsWith("../")) &&
            isImportMetaUrl(firstArg.arguments[1])
          ) {
            validWorkerUrl = urlArg;
          }
        }
        if (validWorkerUrl === null) {
          reportOnce('forbidden API usage (new Worker() must use a static relative new URL("./...", import.meta.url))');
        } else {
          checkModuleSpecifier(validWorkerUrl);
        }
      }
    }

    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const propName = ts.isPropertyAccessExpression(node)
        ? node.name.text
        : resolveStaticString(node.argumentExpression);
      const recvName = resolveReceiverName(node.expression);

      if (propName) {
        if (ALWAYS_FORBIDDEN_MEMBER_NAMES.has(propName)) {
          reportOnce(`forbidden API usage (${propName})`);
        }
        if (recvName && SPECIFIC_FORBIDDEN_PAIRS.get(recvName)?.has(propName)) {
          reportOnce(`forbidden API usage (${recvName}.${propName})`);
        }
        if (recvName && GLOBAL_RECEIVERS.has(recvName)) {
          if (ALWAYS_FORBIDDEN_GLOBALS.has(propName) || propName === "Function") {
            reportOnce(`forbidden API usage (${recvName}.${propName})`);
          }
          if (mod !== "policy-store" && POLICY_STORE_ONLY_GLOBALS.has(propName)) {
            reportOnce(`forbidden API usage (${recvName}.${propName} outside src/policy-store/)`);
          }
          if (
            PURE_DOM_FREE_MODULES.has(mod) &&
            !PNG_WORKER_CARVEOUT.has(rel) &&
            DOM_GLOBALS.has(propName)
          ) {
            reportOnce(`DOM global "${propName}" used in pure domain module "${mod}"`);
          }
        }
      }
    }

    if (ts.isIdentifier(node) && !isPropertyNameNode(node)) {
      const name = node.text;
      if (ALWAYS_FORBIDDEN_GLOBALS.has(name)) {
        reportOnce(`forbidden API usage (${name})`);
      }
      if (mod !== "policy-store" && POLICY_STORE_ONLY_GLOBALS.has(name)) {
        reportOnce(`forbidden API usage (${name} strictly isolated to src/policy-store/)`);
      }
      if (PURE_DOM_FREE_MODULES.has(mod) && !PNG_WORKER_CARVEOUT.has(rel) && DOM_GLOBALS.has(name)) {
        reportOnce(`DOM global "${name}" used in pure domain module "${mod}"`);
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

// Verify transitive import closure of src/extract-main.ts never reaches non-extractor views.
if (internalGraph.has("src/extract-main.ts")) {
  const visited = new Set(["src/extract-main.ts"]);
  const queue = ["src/extract-main.ts"];
  while (queue.length > 0) {
    const cur = queue.shift();
    for (const next of internalGraph.get(cur) ?? []) {
      if (EXTRACT_MAIN_FORBIDDEN_VIEWS.has(next)) {
        errors.push(
          `src/extract-main.ts: transitive closure reaches non-extractor view "${next}" (via "${cur}")`,
        );
      }
      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
      }
    }
  }
}

if (errors.length > 0) {
  console.error("Module boundary verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `Module boundary AST verification PASSED (${files.length} source files checked, transitive extract-main isolation verified).`,
);
