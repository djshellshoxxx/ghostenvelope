/**
 * Standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320) used for PNG chunk CRCs
 * and the GES1 24-bit structural header checksum.
 */

let crcTable: Uint32Array | undefined;

function getTable(): Uint32Array {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      }
      crcTable[n] = c >>> 0;
    }
  }
  return crcTable;
}

export function crc32(bytes: Uint8Array, start = 0, end = bytes.length): number {
  const table = getTable();
  const len = bytes.length;
  const s = Number.isNaN(start) ? 0 : Math.max(0, Math.min(len, Math.trunc(start)));
  const e = Number.isNaN(end) ? len : Math.max(s, Math.min(len, Math.trunc(end)));
  let c = 0xffffffff;
  for (let i = s; i < e; i++) {
    c = table[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function crc24(bytes: Uint8Array, start = 0, end = bytes.length): number {
  return crc32(bytes, start, end) & 0x00ffffff;
}
