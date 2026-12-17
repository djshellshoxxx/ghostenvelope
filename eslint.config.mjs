import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: ["dist/**", "dist-web/**", "dist-offline/**", "node_modules/**"],
  },
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-console": "error",
      "prefer-const": ["error", { ignoreReadBeforeAssign: true }],
      "no-restricted-globals": [
        "error",
        {
          name: "fetch",
          message: "Zero-network invariant: fetch() is forbidden in GhostEnvelope source.",
        },
        {
          name: "XMLHttpRequest",
          message: "Zero-network invariant: XMLHttpRequest is forbidden in GhostEnvelope source.",
        },
        {
          name: "WebSocket",
          message: "Zero-network invariant: WebSocket is forbidden in GhostEnvelope source.",
        },
        {
          name: "EventSource",
          message: "Zero-network invariant: EventSource is forbidden in GhostEnvelope source.",
        },
        {
          name: "BroadcastChannel",
          message: "BroadcastChannel is forbidden in GhostEnvelope source.",
        },
        {
          name: "SharedWorker",
          message: "SharedWorker is forbidden in GhostEnvelope source.",
        },
        {
          name: "indexedDB",
          message: "indexedDB is forbidden in GhostEnvelope source.",
        },
        {
          name: "sessionStorage",
          message: "sessionStorage is forbidden in GhostEnvelope source.",
        },
        {
          name: "WebAssembly",
          message: "Tor Safer / zero-WASM invariant: WebAssembly is forbidden in GhostEnvelope source.",
        },
        {
          name: "caches",
          message: "Zero-cache / HTTP-only I2P invariant: caches is forbidden in GhostEnvelope source.",
        },
        {
          name: "OffscreenCanvas",
          message: "Zero-Canvas invariant: OffscreenCanvas is forbidden in GhostEnvelope source.",
        },
        {
          name: "RTCPeerConnection",
          message: "Zero-network invariant: RTCPeerConnection is forbidden in GhostEnvelope source.",
        },
      ],
      "no-restricted-properties": [
        "error",
        {
          property: "toDataURL",
          message: "Zero-Canvas invariant: toDataURL() is forbidden in GhostEnvelope source.",
        },
        {
          property: "toBlob",
          message: "Zero-Canvas invariant: toBlob() is forbidden in GhostEnvelope source.",
        },
        {
          object: "window",
          property: "WebAssembly",
          message: "Tor Safer / zero-WASM invariant: window.WebAssembly is forbidden.",
        },
        {
          object: "globalThis",
          property: "WebAssembly",
          message: "Tor Safer / zero-WASM invariant: globalThis.WebAssembly is forbidden.",
        },
        {
          object: "self",
          property: "WebAssembly",
          message: "Tor Safer / zero-WASM invariant: self.WebAssembly is forbidden.",
        },
        {
          object: "window",
          property: "caches",
          message: "Zero-cache / HTTP-only I2P invariant: window.caches is forbidden.",
        },
        {
          object: "globalThis",
          property: "caches",
          message: "Zero-cache / HTTP-only I2P invariant: globalThis.caches is forbidden.",
        },
        {
          object: "self",
          property: "caches",
          message: "Zero-cache / HTTP-only I2P invariant: self.caches is forbidden.",
        },
        {
          object: "window",
          property: "OffscreenCanvas",
          message: "Zero-Canvas invariant: window.OffscreenCanvas is forbidden.",
        },
        {
          object: "globalThis",
          property: "OffscreenCanvas",
          message: "Zero-Canvas invariant: globalThis.OffscreenCanvas is forbidden.",
        },
        {
          object: "self",
          property: "OffscreenCanvas",
          message: "Zero-Canvas invariant: self.OffscreenCanvas is forbidden.",
        },
        {
          object: "window",
          property: "RTCPeerConnection",
          message: "Zero-network invariant: window.RTCPeerConnection is forbidden.",
        },
        {
          object: "globalThis",
          property: "RTCPeerConnection",
          message: "Zero-network invariant: globalThis.RTCPeerConnection is forbidden.",
        },
        {
          object: "self",
          property: "RTCPeerConnection",
          message: "Zero-network invariant: self.RTCPeerConnection is forbidden.",
        },
      ],
    },
  },
  {
    files: ["tests/**/*.ts", "tests/**/*.js", "scripts/**/*.mjs", "vite.config.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "off",
      "no-console": "off",
    },
  },
);
