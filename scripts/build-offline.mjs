import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(process.cwd());
const DIST_WEB = join(ROOT, "dist-web");
const DIST_OFFLINE = join(ROOT, "dist-offline");
const STAGE_DIR = join(DIST_OFFLINE, "ghostenvelope-offline");

for (const entry of ["index.html", "extract.html"]) {
  if (!existsSync(join(DIST_WEB, entry))) {
    console.error(`dist-web/${entry} missing. Run npm run build:web first.`);
    process.exit(1);
  }
}

rmSync(DIST_OFFLINE, { recursive: true, force: true });
mkdirSync(STAGE_DIR, { recursive: true });

// Copy static app files (excluding any prior offline subdir to avoid recursion).
cpSync(DIST_WEB, STAGE_DIR, {
  recursive: true,
  filter: (src) => !src.replace(/\\/g, "/").includes("/dist-web/offline"),
});

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const offlineReadme = `GhostEnvelope Offline Distribution (v${pkg.version})
====================================================

This archive contains the complete, self-contained GhostEnvelope static web
application (including the standalone GhostEnvelope Extractor) with zero
external runtime dependencies, zero backend servers, zero telemetry, and zero
WebAssembly requirements.

1. Verify Integrity
-------------------
Check the archive checksum against SHA256SUMS.txt obtained from a trusted
release channel before opening:

  sha256sum -c SHA256SUMS.txt

2. Run Locally (Zero External Network Access)
---------------------------------------------
Modern browsers block ES modules and Web Workers over raw file:// URLs.
Serve the extracted folder on loopback (127.0.0.1) using any local static
HTTP server (with network disabled if desired):

  python3 -m http.server 8080 --bind 127.0.0.1

Then open either entrypoint in your browser or Tor Browser (Standard or Safer
security level):

  - Full Application:     http://127.0.0.1:8080/
  - Standalone Extractor: http://127.0.0.1:8080/extract.html

3. Security & Privacy Notes
---------------------------
- All encryption, decryption, PNG/BMP/JPEG decoding/encoding, steganography,
  expiration-policy checks, and GhostPay verification execute strictly locally
  inside your browser.
- Steganography does not guarantee undetectability against steganalysis,
  and recompression destroys embedded data.
- GhostEnvelope cannot protect against malicious browser extensions,
  compromised operating systems, or physical RAM inspection.
- See THIRD_PARTY_LICENSES.txt for bundled MIT/Zlib dependency notices.
`;

writeFileSync(join(STAGE_DIR, "OFFLINE_README.txt"), offlineReadme, "utf8");
copyFileSync(join(ROOT, "THIRD_PARTY_LICENSES.txt"), join(STAGE_DIR, "THIRD_PARTY_LICENSES.txt"));
copyFileSync(join(STAGE_DIR, "OFFLINE_README.txt"), join(DIST_OFFLINE, "OFFLINE_README.txt"));
copyFileSync(join(ROOT, "THIRD_PARTY_LICENSES.txt"), join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"));

// Deterministic tar.gz (--format=gnu --mode=u=rwX,go=rX --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner + gzip -n)
const tarPath = join(DIST_OFFLINE, "ghostenvelope-offline.tar");
const tarGzPath = join(DIST_OFFLINE, "ghostenvelope-offline.tar.gz");
execFileSync(
  "tar",
  [
    "--format=gnu",
    "--mode=u=rwX,go=rX",
    "--sort=name",
    "--mtime=@0",
    "--owner=0",
    "--group=0",
    "--numeric-owner",
    "-cf",
    tarPath,
    "-C",
    DIST_OFFLINE,
    "ghostenvelope-offline",
  ],
  { stdio: "inherit" },
);
execFileSync("gzip", ["-n", "-9", "-f", tarPath], { stdio: "inherit" });

// Deterministic zip with fixed Unix create_system, S_IFREG mode, and DOS timestamps (2026-01-01 00:00:00)
const zipPath = join(DIST_OFFLINE, "ghostenvelope-offline.zip");
execFileSync(
  "python3",
  [
    "-c",
    `
import os, sys, zipfile
root_dir, out_zip = sys.argv[1], sys.argv[2]
base_parent = os.path.dirname(root_dir)
files = []
for cur, dirs, names in os.walk(root_dir):
    dirs.sort()
    names.sort()
    for name in names:
        files.append(os.path.join(cur, name))
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for path in files:
        rel = os.path.relpath(path, base_parent).replace(os.sep, "/")
        zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
        zi.create_system = 3
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100644 << 16
        with open(path, "rb") as f:
            zf.writestr(zi, f.read())
`,
    STAGE_DIR,
    zipPath,
  ],
  { stdio: "inherit" },
);

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

const checksumLines = [
  `${sha256File(tarGzPath)}  ghostenvelope-offline.tar.gz`,
  `${sha256File(zipPath)}  ghostenvelope-offline.zip`,
  `${sha256File(join(DIST_OFFLINE, "OFFLINE_README.txt"))}  OFFLINE_README.txt`,
  `${sha256File(join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"))}  THIRD_PARTY_LICENSES.txt`,
  "",
].join("\n");

writeFileSync(join(DIST_OFFLINE, "SHA256SUMS.txt"), checksumLines, "utf8");

// Mirror downloadable offline artifacts into dist-web/offline/ for GitHub Pages distribution
const webOfflineDir = join(DIST_WEB, "offline");
mkdirSync(webOfflineDir, { recursive: true });
copyFileSync(tarGzPath, join(webOfflineDir, "ghostenvelope-offline.tar.gz"));
copyFileSync(zipPath, join(webOfflineDir, "ghostenvelope-offline.zip"));
copyFileSync(join(DIST_OFFLINE, "SHA256SUMS.txt"), join(webOfflineDir, "SHA256SUMS.txt"));
copyFileSync(join(DIST_OFFLINE, "OFFLINE_README.txt"), join(webOfflineDir, "OFFLINE_README.txt"));
copyFileSync(join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"), join(webOfflineDir, "THIRD_PARTY_LICENSES.txt"));

// Clean extracted staging folder so dist-offline contains release files cleanly
rmSync(STAGE_DIR, { recursive: true, force: true });

console.log("Deterministic offline distribution built:");
console.log(checksumLines.trim());
