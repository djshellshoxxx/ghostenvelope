/**
 * Public barrel for GhostEnvelope Web Worker protocol and orchestration client.
 * Intentionally excludes worker entrypoints (`crypto-worker.ts`, `stego-worker.ts`)
 * so UI imports stay lean and Vite 7 code-splits both workers into separate ES modules.
 */

export * from "./protocol.js";
export * from "./client.js";
