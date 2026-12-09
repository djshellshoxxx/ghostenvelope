import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const ALLOWED_LICENSES = new Set([
  "MIT",
  "(MIT AND Zlib)",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "Zlib",
]);

const lock = JSON.parse(readFileSync(resolve("package-lock.json"), "utf8"));
const noticeText = readFileSync(resolve("THIRD_PARTY_LICENSES.txt"), "utf8");
const pkgs = lock.packages ?? {};
const errors = [];
let prodCount = 0;

for (const [pkgPath, meta] of Object.entries(pkgs)) {
  if (!pkgPath || pkgPath === "") continue;
  if (meta.dev) continue;
  prodCount++;
  const lic = meta.license;
  if (!lic || !ALLOWED_LICENSES.has(lic)) {
    errors.push(`${pkgPath}: disallowed or missing production license "${String(lic)}"`);
  }
  const pkgName = pkgPath.replace(/^node_modules\//, "");
  const version = meta.version;
  if (!version || !noticeText.includes(`${pkgName}@${version}`)) {
    errors.push(`THIRD_PARTY_LICENSES.txt missing notice header for ${pkgName}@${String(version)}`);
  }
}

if (prodCount === 0) {
  errors.push("No production packages found in package-lock.json");
}

if (errors.length > 0) {
  console.error("Production license check FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Production license check PASSED (${prodCount} production packages verified permissive and documented in THIRD_PARTY_LICENSES.txt).`);
