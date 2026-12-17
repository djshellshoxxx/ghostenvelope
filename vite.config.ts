import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";

const ROOT_DIR = dirname(fileURLToPath(import.meta.url));

const PRODUCTION_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob:",
  "worker-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "object-src 'none'",
].join("; ");

const COMMON_SECURITY_HEADERS = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

type BundleChunk = {
  type: "chunk";
  code: string;
  imports: string[];
  dynamicImports: string[];
  referencedFiles: string[];
};

type BundleAsset = {
  type: "asset";
  source: string | Uint8Array;
};

type BundleRecord = Record<string, BundleChunk | BundleAsset>;

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function computeSriIntegrity(bundle: BundleRecord, fileName: string): string {
  const item = bundle[fileName];
  if (!item) {
    throw new Error(`Missing bundle artifact "${fileName}" while computing SRI hash.`);
  }
  const data =
    item.type === "chunk"
      ? Buffer.from(item.code, "utf8")
      : typeof item.source === "string"
        ? Buffer.from(item.source, "utf8")
        : Buffer.from(item.source);
  return `sha384-${createHash("sha384").update(data).digest("base64")}`;
}

function withIntegrityAndCrossorigin(tag: string, integrity: string): string {
  let cleaned = tag
    .replace(/\s+integrity\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/\s+crossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?/gi, "");
  if (cleaned.endsWith("/>")) {
    cleaned = `${cleaned.slice(0, -2).trimEnd()} integrity="${integrity}" crossorigin="anonymous" />`;
  } else {
    cleaned = `${cleaned.slice(0, -1).trimEnd()} integrity="${integrity}" crossorigin="anonymous">`;
  }
  return cleaned;
}

function collectTransitiveStaticChunks(bundle: BundleRecord, entryFiles: readonly string[]): string[] {
  const visited = new Set<string>(entryFiles);
  const transitive = new Set<string>();
  const queue = [...entryFiles];

  while (queue.length > 0) {
    const current = queue.shift()!;
    const item = bundle[current];
    if (!item || item.type !== "chunk") continue;
    for (const imported of item.imports) {
      if (!visited.has(imported)) {
        visited.add(imported);
        transitive.add(imported);
        queue.push(imported);
      }
    }
  }

  return [...transitive].sort(asciiCompare);
}

function injectProductionCspAndWorkerPreloads(): Plugin {
  return {
    name: "ghostenvelope-production-csp",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const slot = "<!-- PRODUCTION_CSP_SLOT -->";
        if (!html.includes(slot)) {
          throw new Error(
            `Missing required ${slot} marker in ${ctx.path || "HTML entrypoint"}; refusing to build without CSP.`,
          );
        }
        const metaTag = `  <meta http-equiv="Content-Security-Policy" content="${PRODUCTION_CSP}">`;
        let out = html.replace(slot, metaTag);

        if (!ctx.bundle) {
          throw new Error(`Missing build bundle context for ${ctx.path || "HTML entrypoint"}.`);
        }

        const bundle = ctx.bundle as unknown as BundleRecord;
        const entryScriptFiles: string[] = [];

        // Compute SHA-384 SRI hashes for emitted <script src="./assets/..."> and <link rel="stylesheet" href="./assets/...">
        out = out.replace(/<script\b[^>]*>/gi, (tag) => {
          const srcMatch = tag.match(/\bsrc\s*=\s*["']\.\/(assets\/[^"']+)["']/i);
          if (!srcMatch?.[1]) return tag;
          entryScriptFiles.push(srcMatch[1]);
          const sri = computeSriIntegrity(bundle, srcMatch[1]);
          return withIntegrityAndCrossorigin(tag, sri);
        });

        out = out.replace(/<link\b[^>]*>/gi, (tag) => {
          if (!/\brel\s*=\s*["']stylesheet["']/i.test(tag)) return tag;
          const hrefMatch = tag.match(/\bhref\s*=\s*["']\.\/(assets\/[^"']+)["']/i);
          if (!hrefMatch?.[1]) return tag;
          const sri = computeSriIntegrity(bundle, hrefMatch[1]);
          return withIntegrityAndCrossorigin(tag, sri);
        });

        const transitiveChunks = collectTransitiveStaticChunks(bundle, entryScriptFiles);

        const cryptoWorkers = Object.keys(bundle)
          .filter((f) => /^assets\/crypto-worker-[A-Za-z0-9_-]+\.js$/.test(f))
          .sort(asciiCompare);
        const stegoWorkers = Object.keys(bundle)
          .filter((f) => /^assets\/stego-worker-[A-Za-z0-9_-]+\.js$/.test(f))
          .sort(asciiCompare);
        const workerFiles = [...cryptoWorkers, ...stegoWorkers].sort(asciiCompare);

        if (cryptoWorkers.length !== 1 || stegoWorkers.length !== 1 || workerFiles.length !== 2) {
          throw new Error(
            `Expected exactly 2 worker bundles (crypto-worker & stego-worker), got: ${workerFiles.join(", ") || "none"}`,
          );
        }

        const preloadTargets = [...new Set([...transitiveChunks, ...workerFiles])].sort(asciiCompare);
        const preloadTags = preloadTargets.map((fileName) => {
          const sri = computeSriIntegrity(bundle, fileName);
          return `  <link rel="modulepreload" href="./${fileName}" integrity="${sri}" crossorigin="anonymous">`;
        });
        out = out.replace("</head>", `${preloadTags.join("\n")}\n</head>`);
        return out;
      },
    },
  };
}

function pruneUnreferencedDecodeWorkers(): Plugin {
  return {
    name: "ghostenvelope-prune-unreferenced-decode-worker",
    apply: "build",
    enforce: "post",
    generateBundle(_options, rawBundle) {
      const bundle = rawBundle as unknown as BundleRecord;
      const candidates = Object.keys(bundle).filter((f) =>
        /^assets\/decode-worker-[A-Za-z0-9_-]+\.js$/.test(f),
      );
      for (const candidate of candidates) {
        const baseName = candidate.slice(candidate.lastIndexOf("/") + 1);
        let referenced = false;
        for (const [otherName, item] of Object.entries(bundle)) {
          if (otherName === candidate) continue;
          if (item.type === "chunk") {
            if (
              item.imports.includes(candidate) ||
              item.dynamicImports.includes(candidate) ||
              item.referencedFiles.includes(candidate) ||
              item.code.includes(candidate) ||
              item.code.includes(baseName)
            ) {
              referenced = true;
              break;
            }
          } else {
            const text =
              typeof item.source === "string"
                ? item.source
                : Buffer.from(item.source).toString("utf8");
            if (text.includes(candidate) || text.includes(baseName)) {
              referenced = true;
              break;
            }
          }
        }
        if (!referenced) {
          delete bundle[candidate];
        }
      }
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [injectProductionCspAndWorkerPreloads(), pruneUnreferencedDecodeWorkers()],
  server: {
    headers: COMMON_SECURITY_HEADERS,
  },
  preview: {
    headers: {
      ...COMMON_SECURITY_HEADERS,
      "Content-Security-Policy": PRODUCTION_CSP,
    },
  },
  worker: {
    format: "es",
  },
  build: {
    outDir: "dist-web",
    emptyOutDir: true,
    modulePreload: false,
    assetsInlineLimit: 0,
    target: "es2022",
    sourcemap: false,
    rollupOptions: {
      input: {
        main: resolve(ROOT_DIR, "index.html"),
        extract: resolve(ROOT_DIR, "extract.html"),
      },
      output: {
        manualChunks(id: string) {
          const normalized = id.replace(/\\/g, "/");
          if (normalized.includes("/src/policy-store/")) {
            return "policy-store";
          }
          return undefined;
        },
      },
    },
  },
});
