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
      ],
    },
  },
  {
    files: ["tests/**/*.ts", "scripts/**/*.mjs", "vite.config.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "off",
      "no-console": "off",
    },
  },
);
