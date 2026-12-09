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

function injectProductionCsp(): Plugin {
  return {
    name: "ghostenvelope-production-csp",
    apply: "build",
    transformIndexHtml(html) {
      const metaTag = `  <meta http-equiv="Content-Security-Policy" content="${PRODUCTION_CSP}">`;
      return html.replace("<!-- PRODUCTION_CSP_SLOT -->", metaTag);
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [injectProductionCsp()],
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
