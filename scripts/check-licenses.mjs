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

const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const INTEGRITY_RE = /^sha(?:512|384|256)-[A-Za-z0-9+/=]+$/;

const pkgJson = JSON.parse(readFileSync(resolve("package.json"), "utf8"));
const lock = JSON.parse(readFileSync(resolve("package-lock.json"), "utf8"));
const noticeText = readFileSync(resolve("THIRD_PARTY_LICENSES.txt"), "utf8");
const pkgs = lock.packages ?? {};
const rootLockEntry = pkgs[""] ?? {};
const errors = [];
let prodCount = 0;

if (lock.version !== pkgJson.version || rootLockEntry.version !== pkgJson.version) {
  errors.push(
    `Version mismatch between package.json (${pkgJson.version}) and package-lock.json (${String(lock.version)} / ${String(rootLockEntry.version)})`,
  );
}

for (const section of ["dependencies", "devDependencies"]) {
  const pkgSpecs = pkgJson[section] ?? {};
  const lockSpecs = rootLockEntry[section] ?? {};
  for (const [name, spec] of Object.entries(pkgSpecs)) {
    if (typeof spec !== "string" || !EXACT_SEMVER_RE.test(spec)) {
      errors.push(`package.json ${section}.${name} must be exact-pinned (got "${String(spec)}")`);
    }
    if (lockSpecs[name] !== spec) {
      errors.push(
        `package-lock.json packages[""].${section}.${name} (${String(lockSpecs[name])}) does not match package.json (${String(spec)})`,
      );
    }
    const installed = pkgs[`node_modules/${name}`];
    if (!installed || installed.version !== spec) {
      errors.push(
        `package-lock.json installed node_modules/${name}@${String(installed?.version)} does not match exact pin ${String(spec)}`,
      );
    }
  }
}

for (const [pkgPath, meta] of Object.entries(pkgs)) {
  if (!pkgPath || pkgPath === "") continue;
  if (!meta.link && (!meta.integrity || !INTEGRITY_RE.test(meta.integrity))) {
    errors.push(`${pkgPath}: missing or malformed lockfile integrity digest`);
  }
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
  console.error("Supply-chain & production license check FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `Supply-chain & license check PASSED (${prodCount} production packages verified permissive & documented, all dependencies exact-pinned, lockfile integrity digests present).`,
);
