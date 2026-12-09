import { defineConfig, type Plugin } from "vite";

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

function injectProductionCspAndWorkerPreloads(): Plugin {
  return {
    name: "ghostenvelope-production-csp",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const slot = "<!-- PRODUCTION_CSP_SLOT -->";
        if (!html.includes(slot)) {
          throw new Error(`Missing required ${slot} marker in index.html; refusing to build without CSP.`);
        }
        const metaTag = `  <meta http-equiv="Content-Security-Policy" content="${PRODUCTION_CSP}">`;
        let out = html.replace(slot, metaTag);
        if (ctx.bundle) {
          const workerPreloads: string[] = [];
          for (const fileName of Object.keys(ctx.bundle).sort()) {
            if (/^assets\/(?:crypto-worker|stego-worker)-[A-Za-z0-9_-]+\.js$/.test(fileName)) {
              workerPreloads.push(`  <link rel="modulepreload" href="./${fileName}">`);
            }
          }
          if (workerPreloads.length > 0) {
            out = out.replace("</head>", `${workerPreloads.join("\n")}\n</head>`);
          }
        }
        return out;
      },
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [injectProductionCspAndWorkerPreloads()],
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
  },
});
