/**
 * Clean-room independent `GENV` v1 + `GEAR` v1 reference decoder for cross-checking
 * `src/envelope/` wire outputs. Shares ZERO parser, framing, or crypto code with
 * `src/envelope/` or `src/crypto/`.
 */

import {
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  timingSafeEqual,
} from "node:crypto";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

export interface IndependentArchiveEntry {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

export interface IndependentDecodedEnvelope {
  readonly version: number;
  readonly aeadId: number;
  readonly padded: boolean;
  readonly chunkSizeBytes: number;
  readonly chunkCount: number;
  readonly recipientCount: number;
  readonly kindId: number;
  readonly filename: string;
  readonly mimeType: string;
  readonly payload: Uint8Array;
  readonly paddingLength: number;
  readonly archiveEntries?: readonly IndependentArchiveEntry[];
}

export type IndependentCredential =
  | { readonly type: "password"; readonly password: string }
  | { readonly type: "x25519"; readonly privateKey: Uint8Array };

function nodeSha256(...parts: Uint8Array[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function nodeHkdfExtract(salt: Uint8Array, ikm: Uint8Array): Buffer {
  const key = salt.byteLength > 0 ? salt : Buffer.alloc(32, 0);
  // RFC 5869 HKDF-Extract is HMAC-SHA256(key=salt, data=ikm).
  const ipad = Buffer.alloc(64, 0x36);
  const opad = Buffer.alloc(64, 0x5c);
  const keyBlock = key.byteLength > 64 ? nodeSha256(key) : Buffer.from(key);
  for (let i = 0; i < keyBlock.length; i++) {
    ipad[i] = ipad[i]! ^ keyBlock[i]!;
    opad[i] = opad[i]! ^ keyBlock[i]!;
  }
  const inner = nodeSha256(ipad, ikm);
  return nodeSha256(opad, inner);
}

function nodeHkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Buffer {
  const blocks: Buffer[] = [];
  let prev: Buffer = Buffer.alloc(0);
  let counter = 1;
  let total = 0;
  while (total < length) {
    prev = nodeSha256(
      ...(() => {
        const ipad = Buffer.alloc(64, 0x36);
        const opad = Buffer.alloc(64, 0x5c);
        for (let i = 0; i < prk.length; i++) {
          ipad[i] = ipad[i]! ^ prk[i]!;
          opad[i] = opad[i]! ^ prk[i]!;
        }
        const inner = nodeSha256(ipad, prev, info, Buffer.of(counter));
        return [opad, inner];
      })(),
    );
    blocks.push(prev);
    total += prev.length;
    counter++;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function hpkeLabeledExtract(suiteId: Buffer, salt: Buffer, label: string, ikm: Buffer): Buffer {
  return nodeHkdfExtract(
    salt,
    Buffer.concat([Buffer.from("HPKE-v1", "ascii"), suiteId, Buffer.from(label, "ascii"), ikm]),
  );
}

function hpkeLabeledExpand(suiteId: Buffer, prk: Buffer, label: string, info: Buffer, len: number): Buffer {
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(len, 0);
  return nodeHkdfExpand(
    prk,
    Buffer.concat([lenBuf, Buffer.from("HPKE-v1", "ascii"), suiteId, Buffer.from(label, "ascii"), info]),
    len,
  );
}

function independentHpkeOpenBase(
  enc: Buffer,
  skR: Uint8Array,
  info: Buffer,
  aad: Buffer,
  ct: Buffer,
): Buffer | null {
  try {
    const privObj = createPrivateKey({
      key: Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(skR)]),
      format: "der",
      type: "pkcs8",
    });
    const pubSelfDer = createPublicKey(privObj).export({ format: "der", type: "spki" });
    const pkRm = pubSelfDer.subarray(pubSelfDer.length - 32);

    const encPubObj = createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, enc]),
      format: "der",
      type: "spki",
    });
    const dh = diffieHellman({ privateKey: privObj, publicKey: encPubObj });
    if (dh.every((b) => b === 0)) return null;

    const kemSuite = Buffer.concat([Buffer.from("KEM", "ascii"), Buffer.of(0x00, 0x20)]);
    const hpkeSuite = Buffer.concat([
      Buffer.from("HPKE", "ascii"),
      Buffer.of(0x00, 0x20, 0x00, 0x01, 0x00, 0x03),
    ]);

    const eaePrk = hpkeLabeledExtract(kemSuite, Buffer.alloc(0), "eae_prk", dh);
    const sharedSecret = hpkeLabeledExpand(
      kemSuite,
      eaePrk,
      "shared_secret",
      Buffer.concat([enc, pkRm]),
      32,
    );

    const pskIdHash = hpkeLabeledExtract(hpkeSuite, Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0));
    const infoHash = hpkeLabeledExtract(hpkeSuite, Buffer.alloc(0), "info_hash", info);
    const ksCtx = Buffer.concat([Buffer.of(0x00), pskIdHash, infoHash]);
    const secret = hpkeLabeledExtract(hpkeSuite, sharedSecret, "secret", Buffer.alloc(0));
    const key = hpkeLabeledExpand(hpkeSuite, secret, "key", ksCtx, 32);
    const baseNonce = hpkeLabeledExpand(hpkeSuite, secret, "base_nonce", ksCtx, 12);

    const tag = ct.subarray(ct.length - 16);
    const body = ct.subarray(0, ct.length - 16);
    const decipher = createDecipheriv("chacha20-poly1305", key, baseNonce, { authTagLength: 16 });
    decipher.setAAD(aad, { plaintextLength: body.length });
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    return null;
  }
}

function independentDecodeGearV1(buf: Buffer): IndependentArchiveEntry[] {
  if (buf.subarray(0, 4).toString("ascii") !== "GEAR") throw new Error("Bad GEAR magic");
  if (buf[4] !== 1) throw new Error("Bad GEAR version");
  const count = buf.readUInt16BE(5);
  let pos = 7;
  const entries: IndependentArchiveEntry[] = [];
  for (let i = 0; i < count; i++) {
    const nameLen = buf.readUInt16BE(pos);
    pos += 2;
    const filename = buf.subarray(pos, pos + nameLen).toString("utf8");
    pos += nameLen;
    const mimeLen = buf.readUInt16BE(pos);
    pos += 2;
    const mimeType = buf.subarray(pos, pos + mimeLen).toString("ascii");
    pos += mimeLen;
    const dataLen = Number(buf.readBigUInt64BE(pos));
    pos += 8;
    const bytes = new Uint8Array(buf.subarray(pos, pos + dataLen));
    pos += dataLen;
    entries.push({ filename, mimeType, bytes });
  }
  if (pos !== buf.length) throw new Error("Trailing GEAR bytes");
  return entries;
}

/**
 * Clean-room independent `GENV` v1 decoder for golden cross-verification tests.
 */
export async function independentDecodeGenvV1(
  rawBytes: Uint8Array,
  cred: IndependentCredential,
): Promise<IndependentDecodedEnvelope> {
  const buf = Buffer.from(rawBytes);
  if (buf.subarray(0, 4).toString("ascii") !== "GENV") {
    throw new Error("Invalid magic");
  }
  const version = buf[4]!;
  if (version !== 1) throw new Error(`Unsupported version ${version}`);
  const aeadId = buf[5]!;
  if (aeadId !== 1 && aeadId !== 2) throw new Error(`Unsupported aeadId ${aeadId}`);
  const flags = buf[6]!;
  if ((flags & 0xfe) !== 0) throw new Error("Reserved flag bit set");
  const padded = (flags & 1) === 1;
  const chunkSizeExp = buf[7]!;
  const chunkSizeBytes = 1 << chunkSizeExp;
  const recipientCount = buf[24]!;
  if (buf[25] !== 0 || buf[26] !== 0 || buf[27] !== 0) throw new Error("Non-zero reserved bytes");

  const headerBase = buf.subarray(0, 28);
  let pos = 28;

  type PwSlot = { m: number; t: number; p: number; salt: Buffer; nonce: Buffer; wrapped: Buffer };
  type HpkeSlot = { enc: Buffer; wrapped: Buffer };
  let pwSlot: PwSlot | null = null;
  const hpkeSlots: HpkeSlot[] = [];

  for (let i = 0; i < recipientCount; i++) {
    const slotType = buf[pos]!;
    const bodyLen = buf.readUInt16BE(pos + 1);
    pos += 3;
    if (slotType === 1) {
      if (bodyLen !== 97) throw new Error("Bad PW slot len");
      pwSlot = {
        m: buf.readUInt32BE(pos),
        t: buf.readUInt32BE(pos + 4),
        p: buf[pos + 8]!,
        salt: buf.subarray(pos + 9, pos + 25),
        nonce: buf.subarray(pos + 25, pos + 49),
        wrapped: buf.subarray(pos + 49, pos + 97),
      };
      pos += 97;
    } else if (slotType === 2) {
      if (bodyLen !== 80) throw new Error("Bad HPKE slot len");
      hpkeSlots.push({
        enc: buf.subarray(pos, pos + 32),
        wrapped: buf.subarray(pos + 32, pos + 80),
      });
      pos += 80;
    } else {
      throw new Error(`Unknown slotType ${slotType}`);
    }
  }

  const publicHeader = buf.subarray(0, pos);
  const headerHash = nodeSha256(publicHeader);
  const wireKeyCommit = buf.subarray(pos, pos + 32);
  pos += 32;

  let fk: Buffer | null = null;
  if (cred.type === "password") {
    if (!pwSlot) throw new Error("No password slot");
    const kek = await argon2idAsync(Buffer.from(cred.password, "utf8"), pwSlot.salt, {
      m: pwSlot.m,
      t: pwSlot.t,
      p: pwSlot.p,
      dkLen: 32,
      version: 0x13,
    });
    const paramBuf = Buffer.alloc(9);
    paramBuf.writeUInt32BE(pwSlot.m, 0);
    paramBuf.writeUInt32BE(pwSlot.t, 4);
    paramBuf[8] = pwSlot.p;
    const slotAad = nodeSha256(
      Buffer.from("GhostEnvelope-v1-Wrap-PW\0", "utf8"),
      headerBase,
      paramBuf,
      pwSlot.salt,
      pwSlot.nonce,
    );
    fk = Buffer.from(xchacha20poly1305(kek, pwSlot.nonce, slotAad).decrypt(pwSlot.wrapped));
  } else {
    const info = Buffer.from("GhostEnvelope-v1-HPKE-X25519", "utf8");
    const slotAad = nodeSha256(
      Buffer.from("GhostEnvelope-v1-Wrap-HPKE-X25519\0", "utf8"),
      headerBase,
    );
    for (const slot of hpkeSlots) {
      const candidate = independentHpkeOpenBase(slot.enc, cred.privateKey, info, slotAad, slot.wrapped);
      if (candidate && candidate.length === 32) {
        const expectedCommit = Buffer.from(
          hkdfSync("sha256", candidate, headerHash, Buffer.from("GhostEnvelope-v1-KeyCommit", "utf8"), 32),
        );
        if (timingSafeEqual(expectedCommit, wireKeyCommit)) {
          fk = candidate;
        }
      }
    }
  }

  if (!fk) throw new Error("Authentication failed");

  const expectedKeyCommit = Buffer.from(
    hkdfSync("sha256", fk, headerHash, Buffer.from("GhostEnvelope-v1-KeyCommit", "utf8"), 32),
  );
  if (!timingSafeEqual(expectedKeyCommit, wireKeyCommit)) {
    throw new Error("Key commitment mismatch");
  }

  const nonceLen = aeadId === 1 ? 24 : 12;
  const payloadKey = Buffer.from(
    hkdfSync("sha256", fk, headerHash, Buffer.from("GhostEnvelope-v1-PayloadKey", "utf8"), 32),
  );
  const noncePrefix = Buffer.from(
    hkdfSync("sha256", fk, headerHash, Buffer.from("GhostEnvelope-v1-NoncePrefix", "utf8"), nonceLen),
  );

  const plainChunks: Buffer[] = [];
  let chunkIndex = 0;
  let sawFinal = false;
  while (pos < buf.length) {
    if (sawFinal) throw new Error("Trailing bytes after final chunk");
    const chunkFlags = buf[pos]!;
    const ctLen = buf.readUInt32BE(pos + 1);
    pos += 5;
    const ct = buf.subarray(pos, pos + ctLen);
    pos += ctLen;

    const isFinal = chunkFlags === 1;
    const ptLen = ctLen - 16;

    const mask = Buffer.alloc(nonceLen, 0);
    mask.writeBigUInt64BE(BigInt(chunkIndex), nonceLen - 9);
    mask[nonceLen - 1] = isFinal ? 1 : 0;
    const nonce = Buffer.alloc(nonceLen);
    for (let k = 0; k < nonceLen; k++) nonce[k] = noncePrefix[k]! ^ mask[k]!;

    const chunkAad = Buffer.alloc(55);
    Buffer.from("GENV1-CHK\0", "utf8").copy(chunkAad, 0);
    headerHash.copy(chunkAad, 10);
    chunkAad.writeBigUInt64BE(BigInt(chunkIndex), 42);
    chunkAad[50] = isFinal ? 1 : 0;
    chunkAad.writeUInt32BE(ptLen, 51);

    let pt: Buffer;
    if (aeadId === 1) {
      pt = Buffer.from(xchacha20poly1305(payloadKey, nonce, chunkAad).decrypt(ct));
    } else {
      const dec = createDecipheriv("aes-256-gcm", payloadKey, nonce, { authTagLength: 16 });
      dec.setAAD(chunkAad);
      dec.setAuthTag(ct.subarray(ct.length - 16));
      pt = Buffer.concat([dec.update(ct.subarray(0, ct.length - 16)), dec.final()]);
    }
    plainChunks.push(pt);
    chunkIndex++;
    if (isFinal) sawFinal = true;
  }

  if (!sawFinal) throw new Error("Missing final chunk");

  const inner = Buffer.concat(plainChunks);
  const innerVer = inner[0]!;
  if (innerVer !== 1) throw new Error(`Bad innerVersion ${innerVer}`);
  const kindId = inner[1]!;
  const nameLen = inner.readUInt16BE(2);
  const filename = inner.subarray(4, 4 + nameLen).toString("utf8");
  let ipos = 4 + nameLen;
  const mimeLen = inner.readUInt16BE(ipos);
  ipos += 2;
  const mimeType = inner.subarray(ipos, ipos + mimeLen).toString("ascii");
  ipos += mimeLen;
  const payloadLen = Number(inner.readBigUInt64BE(ipos));
  ipos += 8;
  const paddingLength = inner.readUInt32BE(ipos);
  ipos += 4;

  if (ipos + payloadLen + paddingLength !== inner.length) {
    throw new Error("Inner stream length mismatch");
  }

  const payloadBuf = inner.subarray(ipos, ipos + payloadLen);
  const archiveEntries = kindId === 3 ? independentDecodeGearV1(payloadBuf) : undefined;

  return {
    version,
    aeadId,
    padded,
    chunkSizeBytes,
    chunkCount: chunkIndex,
    recipientCount,
    kindId,
    filename,
    mimeType,
    payload: new Uint8Array(payloadBuf),
    paddingLength,
    archiveEntries,
  };
}
