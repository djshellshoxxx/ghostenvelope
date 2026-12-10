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

function computeSriIntegrity(
  bundle: Record<string, { type: "chunk"; code: string } | { type: "asset"; source: string | Uint8Array }>,
  fileName: string,
): string {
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

        const bundle = ctx.bundle as Record<
          string,
          { type: "chunk"; code: string } | { type: "asset"; source: string | Uint8Array }
        >;

        // Compute SHA-384 SRI hashes for emitted <script src="./assets/..."> and <link rel="stylesheet" href="./assets/...">
        out = out.replace(/<script\b[^>]*>/gi, (tag) => {
          const srcMatch = tag.match(/\bsrc\s*=\s*["']\.\/(assets\/[^"']+)["']/i);
          if (!srcMatch?.[1]) return tag;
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

        const cryptoWorkers = Object.keys(bundle)
          .filter((f) => /^assets\/crypto-worker-[A-Za-z0-9_-]+\.js$/.test(f))
          .sort();
        const stegoWorkers = Object.keys(bundle)
          .filter((f) => /^assets\/stego-worker-[A-Za-z0-9_-]+\.js$/.test(f))
          .sort();
        const workerFiles = [...cryptoWorkers, ...stegoWorkers].sort();

        if (cryptoWorkers.length !== 1 || stegoWorkers.length !== 1 || workerFiles.length !== 2) {
          throw new Error(
            `Expected exactly 2 worker bundles (crypto-worker & stego-worker), got: ${workerFiles.join(", ") || "none"}`,
          );
        }

        const workerPreloads = workerFiles.map((fileName) => {
          const sri = computeSriIntegrity(bundle, fileName);
          return `  <link rel="modulepreload" href="./${fileName}" integrity="${sri}" crossorigin="anonymous">`;
        });
        out = out.replace("</head>", `${workerPreloads.join("\n")}\n</head>`);
        return out;
      },
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [injectProductionCspAndWorkerPreloads()],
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
