import { createHash } from "node:crypto";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve } from "node:path";
import { deflateRawSync, gzipSync } from "node:zlib";

const ROOT = resolve(process.cwd());
const DIST_WEB = join(ROOT, "dist-web");
const DIST_OFFLINE = join(ROOT, "dist-offline");
const STAGE_DIR = join(DIST_OFFLINE, "ghostenvelope-offline");
const WEB_OFFLINE_DIR = join(DIST_WEB, "offline");

for (const entry of ["index.html", "extract.html"]) {
  if (!existsSync(join(DIST_WEB, entry))) {
    console.error(`dist-web/${entry} missing. Run npm run build:web first.`);
    process.exit(1);
  }
}

function asciiCompare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function walkSorted(baseDir, currentDir = baseDir) {
  const dirs = [];
  const files = [];
  for (const name of readdirSync(currentDir).sort(asciiCompare)) {
    const fullPath = join(currentDir, name);
    const st = statSync(fullPath);
    const rel = relative(baseDir, fullPath).replace(/\\/g, "/");
    if (st.isDirectory()) {
      dirs.push(rel);
      const sub = walkSorted(baseDir, fullPath);
      dirs.push(...sub.dirs);
      files.push(...sub.files);
    } else if (st.isFile()) {
      files.push(rel);
    }
  }
  return {
    dirs: dirs.sort(asciiCompare),
    files: files.sort(asciiCompare),
  };
}

function sha256Bytes(data) {
  return createHash("sha256").update(data).digest("hex");
}

function sha256File(filePath) {
  return sha256Bytes(readFileSync(filePath));
}

// ---------------------------------------------------------------------------
// Pure-Node deterministic POSIX ustar .tar + gzip (mtime=0, uid=0, gid=0)
// ---------------------------------------------------------------------------

function writeOctalField(buf, offset, length, value) {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`ustar octal field value must be a non-negative integer (got ${String(value)})`);
  }
  const maxDigits = length - 1;
  const maxValue = 8 ** maxDigits - 1;
  if (value > maxValue) {
    throw new RangeError(
      `ustar octal field value ${value} exceeds ${maxDigits}-digit octal maximum (${maxValue})`,
    );
  }
  const oct = value.toString(8).padStart(maxDigits, "0");
  if (oct.length !== maxDigits) {
    throw new RangeError(`ustar octal field encoding overflow for value ${value}`);
  }
  buf.write(`${oct}\0`, offset, length, "ascii");
}

function splitUstarPath(archivePath) {
  if (archivePath.includes("\0")) {
    throw new RangeError(`Archive path contains NUL byte: ${archivePath}`);
  }
  const fullBytes = Buffer.from(archivePath, "utf8");
  if (fullBytes.length <= 100) {
    return { name: archivePath, prefix: "" };
  }
  const parts = archivePath.split("/");
  for (let split = parts.length - 1; split >= 1; split--) {
    const prefix = parts.slice(0, split).join("/");
    const name = parts.slice(split).join("/");
    if (Buffer.byteLength(name, "utf8") <= 100 && Buffer.byteLength(prefix, "utf8") <= 155) {
      return { name, prefix };
    }
  }
  throw new Error(`Archive path exceeds ustar limits: ${archivePath}`);
}

function createUstarHeader(archivePath, size, isDir) {
  const hdr = Buffer.alloc(512, 0);
  const { name, prefix } = splitUstarPath(archivePath);
  hdr.write(name, 0, Math.min(Buffer.byteLength(name, "utf8"), 100), "utf8");
  writeOctalField(hdr, 100, 8, isDir ? 0o755 : 0o644);
  writeOctalField(hdr, 108, 8, 0); // uid
  writeOctalField(hdr, 116, 8, 0); // gid
  writeOctalField(hdr, 124, 12, isDir ? 0 : size);
  writeOctalField(hdr, 136, 12, 0); // mtime = 0
  hdr.fill(0x20, 148, 156); // checksum placeholder spaces
  hdr[156] = isDir ? 0x35 : 0x30; // '5' dir or '0' file
  hdr.write("ustar\0", 257, 6, "ascii");
  hdr.write("00", 263, 2, "ascii");
  // devmajor / devminor zeroes for plain files/dirs
  writeOctalField(hdr, 329, 8, 0);
  writeOctalField(hdr, 337, 8, 0);
  if (prefix) {
    hdr.write(prefix, 345, Math.min(Buffer.byteLength(prefix, "utf8"), 155), "utf8");
  }
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  if (sum > 0o777777) {
    throw new RangeError(`ustar header checksum ${sum} exceeds 6-digit octal limit`);
  }
  const sumStr = `${sum.toString(8).padStart(6, "0")}\0 `;
  hdr.write(sumStr, 148, 8, "ascii");
  return hdr;
}

function buildDeterministicTarGz(stageRoot, prefixName) {
  const { dirs, files } = walkSorted(stageRoot);
  const entries = [
    { rel: `${prefixName}/`, fullPath: null, isDir: true },
    ...dirs.map((d) => ({ rel: `${prefixName}/${d}/`, fullPath: null, isDir: true })),
    ...files.map((f) => ({ rel: `${prefixName}/${f}`, fullPath: join(stageRoot, f), isDir: false })),
  ].sort((a, b) => asciiCompare(a.rel, b.rel));

  const chunks = [];
  for (const entry of entries) {
    if (entry.isDir) {
      chunks.push(createUstarHeader(entry.rel, 0, true));
    } else {
      const data = readFileSync(entry.fullPath);
      chunks.push(createUstarHeader(entry.rel, data.length, false));
      chunks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        chunks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }
  // Standard two 512-byte EOF blocks
  chunks.push(Buffer.alloc(1024, 0));
  const tarBuf = Buffer.concat(chunks);
  const gzBuf = gzipSync(tarBuf, { level: 9 });
  // Pin gzip header mtime=0 ([4..7]) and OS=3 Unix ([9]) for cross-host byte reproducibility.
  gzBuf[4] = 0;
  gzBuf[5] = 0;
  gzBuf[6] = 0;
  gzBuf[7] = 0;
  gzBuf[9] = 3;
  return gzBuf;
}

// ---------------------------------------------------------------------------
// Pure-Node deterministic ZIP builder (fixed DOS timestamp 2026-01-01 00:00:00)
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32Bytes(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const FIXED_DOS_TIME = 0x0000; // 00:00:00
const FIXED_DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1; // 2026-01-01
const ZIP_MAX_UINT16 = 0xffff;
const ZIP_MAX_UINT32 = 0xffffffff;

function assertZipBound(label, value, max) {
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new RangeError(`ZIP32 ${label} out of range: ${String(value)} (max ${max})`);
  }
}

function buildDeterministicZip(stageRoot, prefixName) {
  const { dirs, files } = walkSorted(stageRoot);
  const entries = [
    { rel: `${prefixName}/`, fullPath: null, isDir: true },
    ...dirs.map((d) => ({ rel: `${prefixName}/${d}/`, fullPath: null, isDir: true })),
    ...files.map((f) => ({ rel: `${prefixName}/${f}`, fullPath: join(stageRoot, f), isDir: false })),
  ].sort((a, b) => asciiCompare(a.rel, b.rel));

  assertZipBound("entry count", entries.length, ZIP_MAX_UINT16);

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const archiveName = entry.rel;
    if (archiveName.includes("\0")) {
      throw new RangeError(`ZIP entry path contains NUL byte: ${archiveName}`);
    }
    const nameBuf = Buffer.from(archiveName, "utf8");
    assertZipBound(`filename length (${archiveName})`, nameBuf.length, ZIP_MAX_UINT16);
    assertZipBound(`local header offset (${archiveName})`, offset, ZIP_MAX_UINT32);

    const rawData = entry.isDir ? Buffer.alloc(0) : readFileSync(entry.fullPath);
    const compressed = entry.isDir ? Buffer.alloc(0) : deflateRawSync(rawData, { level: 9 });
    const compressionMethod = entry.isDir ? 0 : 8; // 0 = STORE (dir), 8 = DEFLATE (file)
    const crc = entry.isDir ? 0 : crc32Bytes(rawData);
    const externalAttrs = entry.isDir
      ? (((0o040755 << 16) | 0x10) >>> 0) // Unix drwxr-xr-x + DOS directory bit
      : ((0o100644 << 16) >>> 0); // Unix regular file rw-r--r--

    assertZipBound(`uncompressed size (${archiveName})`, rawData.length, ZIP_MAX_UINT32);
    assertZipBound(`compressed size (${archiveName})`, compressed.length, ZIP_MAX_UINT32);

    const localHdr = Buffer.alloc(30 + nameBuf.length);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4); // version needed: 2.0
    localHdr.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHdr.writeUInt16LE(compressionMethod, 8);
    localHdr.writeUInt16LE(FIXED_DOS_TIME, 10);
    localHdr.writeUInt16LE(FIXED_DOS_DATE, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(compressed.length, 18);
    localHdr.writeUInt32LE(rawData.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28); // extra length
    nameBuf.copy(localHdr, 30);

    const centralHdr = Buffer.alloc(46 + nameBuf.length);
    centralHdr.writeUInt32LE(0x02014b50, 0);
    centralHdr.writeUInt16LE((3 << 8) | 20, 4); // Unix create system + 2.0
    centralHdr.writeUInt16LE(20, 6); // version needed
    centralHdr.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHdr.writeUInt16LE(compressionMethod, 10);
    centralHdr.writeUInt16LE(FIXED_DOS_TIME, 12);
    centralHdr.writeUInt16LE(FIXED_DOS_DATE, 14);
    centralHdr.writeUInt32LE(crc, 16);
    centralHdr.writeUInt32LE(compressed.length, 20);
    centralHdr.writeUInt32LE(rawData.length, 24);
    centralHdr.writeUInt16LE(nameBuf.length, 28);
    centralHdr.writeUInt16LE(0, 30); // extra length
    centralHdr.writeUInt16LE(0, 32); // comment length
    centralHdr.writeUInt16LE(0, 34); // disk number
    centralHdr.writeUInt16LE(0, 36); // internal attrs
    centralHdr.writeUInt32LE(externalAttrs, 38);
    centralHdr.writeUInt32LE(offset, 42);
    nameBuf.copy(centralHdr, 46);

    localParts.push(localHdr, compressed);
    centralParts.push(centralHdr);
    offset += localHdr.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  assertZipBound("central directory offset", offset, ZIP_MAX_UINT32);
  assertZipBound("central directory size", centralDir.length, ZIP_MAX_UINT32);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

// ---------------------------------------------------------------------------
// Stage, manifest, pack, checksum, and mirror cleanly into dist-web/offline
// ---------------------------------------------------------------------------

rmSync(DIST_OFFLINE, { recursive: true, force: true });
rmSync(WEB_OFFLINE_DIR, { recursive: true, force: true });
mkdirSync(STAGE_DIR, { recursive: true });

// Copy static app files (dist-web/offline was already cleared above, guard defensively anyway).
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

After unpacking, verify every individual extracted file against MANIFEST.sha256:

  cd ghostenvelope-offline
  sha256sum -c MANIFEST.sha256

2. Run Locally (Zero External Network Access)
---------------------------------------------
Modern browsers block ES modules and Web Workers over raw file:// URLs.
Serve the extracted folder on loopback (127.0.0.1) using any local static
HTTP server (with network disabled if desired):

  python3 -m http.server 8080 --bind 127.0.0.1

Then open either entrypoint in a standard offline or air-gapped browser
(Firefox, Chromium, or Safari) on loopback:

  - Full Application:     http://127.0.0.1:8080/
  - Standalone Extractor: http://127.0.0.1:8080/extract.html

Tor Browser Note:
  Tor Browser routes requests through its Tor SOCKS proxy by default (blocking
  direct loopback 127.0.0.1 access) and its Safer security level disables
  JavaScript on plain-HTTP (non-HTTPS) origins such as http://127.0.0.1.
  Use a standard offline/air-gapped browser for local loopback 127.0.0.1, or
  open GhostEnvelope in Tor Browser (Standard or Safer) over HTTPS or a .onion
  address where JavaScript runs without WebAssembly or Canvas pixel readback.

3. Security & Privacy Notes
---------------------------
- All encryption, decryption, PNG/BMP/JPEG decoding/encoding, steganography,
  expiration-policy checks, and GhostPay verification execute strictly locally
  inside your browser.
- Steganography does not guarantee undetectability against steganalysis,
  and recompression destroys embedded data.
- GhostEnvelope cannot protect against malicious browser extensions,
  compromised operating systems, or physical RAM inspection.
- GhostEnvelope has not undergone an independent third-party human audit by
  a professional cryptographic firm.
- See THIRD_PARTY_LICENSES.txt for bundled MIT/Zlib dependency notices.
`;

writeFileSync(join(STAGE_DIR, "OFFLINE_README.txt"), offlineReadme, "utf8");
copyFileSync(join(ROOT, "THIRD_PARTY_LICENSES.txt"), join(STAGE_DIR, "THIRD_PARTY_LICENSES.txt"));
copyFileSync(join(STAGE_DIR, "OFFLINE_README.txt"), join(DIST_OFFLINE, "OFFLINE_README.txt"));
copyFileSync(join(ROOT, "THIRD_PARTY_LICENSES.txt"), join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"));

// Emit per-file SHA-256 MANIFEST inside the offline bundle before compressing
const { files: stagedFiles } = walkSorted(STAGE_DIR);
const manifestLines = stagedFiles
  .filter((rel) => rel !== "MANIFEST.sha256")
  .map((rel) => `${sha256File(join(STAGE_DIR, rel))}  ${rel}`);
writeFileSync(join(STAGE_DIR, "MANIFEST.sha256"), `${manifestLines.join("\n")}\n`, "utf8");

const tarGzPath = join(DIST_OFFLINE, "ghostenvelope-offline.tar.gz");
const zipPath = join(DIST_OFFLINE, "ghostenvelope-offline.zip");
writeFileSync(tarGzPath, buildDeterministicTarGz(STAGE_DIR, "ghostenvelope-offline"));
writeFileSync(zipPath, buildDeterministicZip(STAGE_DIR, "ghostenvelope-offline"));

const checksumLines = [
  `${sha256File(tarGzPath)}  ghostenvelope-offline.tar.gz`,
  `${sha256File(zipPath)}  ghostenvelope-offline.zip`,
  `${sha256File(join(DIST_OFFLINE, "OFFLINE_README.txt"))}  OFFLINE_README.txt`,
  `${sha256File(join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"))}  THIRD_PARTY_LICENSES.txt`,
  "",
].join("\n");

writeFileSync(join(DIST_OFFLINE, "SHA256SUMS.txt"), checksumLines, "utf8");

// Mirror downloadable offline artifacts into dist-web/offline/ cleanly for GitHub Pages
mkdirSync(WEB_OFFLINE_DIR, { recursive: true });
copyFileSync(tarGzPath, join(WEB_OFFLINE_DIR, "ghostenvelope-offline.tar.gz"));
copyFileSync(zipPath, join(WEB_OFFLINE_DIR, "ghostenvelope-offline.zip"));
copyFileSync(join(DIST_OFFLINE, "SHA256SUMS.txt"), join(WEB_OFFLINE_DIR, "SHA256SUMS.txt"));
copyFileSync(join(DIST_OFFLINE, "OFFLINE_README.txt"), join(WEB_OFFLINE_DIR, "OFFLINE_README.txt"));
copyFileSync(join(DIST_OFFLINE, "THIRD_PARTY_LICENSES.txt"), join(WEB_OFFLINE_DIR, "THIRD_PARTY_LICENSES.txt"));

// Remove staging directory so dist-offline contains release files cleanly
rmSync(STAGE_DIR, { recursive: true, force: true });

console.log(`Deterministic pure-Node offline distribution built (${manifestLines.length} staged files in MANIFEST.sha256):`);
console.log(checksumLines.trim());
