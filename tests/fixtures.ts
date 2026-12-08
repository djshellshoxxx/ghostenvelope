import { deflateSync } from "node:zlib";

const T = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
export function crc(b: Uint8Array): number {
  let c = 0xffffffff;
  for (const x of b) c = T[(c ^ x) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
export const SIG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export function be32(n: number): number[] {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}
export function chunk(type: string, data: Uint8Array | number[] = [], opts: { len?: number; crc?: number } = {}): Uint8Array {
  const d = Uint8Array.from(data);
  const t = Uint8Array.from([...type].map((c) => c.charCodeAt(0)));
  const body = new Uint8Array(4 + d.length);
  body.set(t); body.set(d, 4);
  return Uint8Array.from([...be32(opts.len ?? d.length), ...body, ...be32(opts.crc ?? crc(body))]);
}
export function ihdr(w: number, h: number, depth = 8, ct = 2, comp = 0, filt = 0, il = 0, opts = {}): Uint8Array {
  return chunk("IHDR", [...be32(w), ...be32(h), depth, ct, comp, filt, il], opts);
}
export function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
/** Synthetic valid PNG (real zlib IDAT of zero pixels). */
export function makePng(w = 4, h = 4, depth = 8, ct = 2, extra: { before?: Uint8Array[]; afterIdat?: Uint8Array[] } = {}): Uint8Array {
  const ch = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ct] ?? 1;
  const row = 1 + Math.ceil((w * ch * depth) / 8);
  const idat = deflateSync(new Uint8Array(row * h));
  const plte = ct === 3 ? [chunk("PLTE", [0, 0, 0, 255, 255, 255])] : [];
  return cat(SIG, ihdr(w, h, depth, ct), ...plte, ...(extra.before ?? []), chunk("IDAT", idat), ...(extra.afterIdat ?? []), chunk("IEND"));
}
