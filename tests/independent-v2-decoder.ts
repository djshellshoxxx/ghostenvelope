/**
 * Clean-room independent `GENV` v2 + `GEAR` v1 reference decoder for cross-checking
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

export interface IndependentV2ArchiveEntry {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
}

export interface IndependentDecodedV2Envelope {
  readonly version: number;
  readonly aeadId: number;
  readonly chunkSizeBytes: number;
  readonly chunkCount: number;
  readonly slotCapacityBytes: number;
  readonly hpkeSlotsPerCompartment: number;
  readonly matchedCompartment: 0 | 1;
  readonly kindId: number;
  readonly policyFlags: number;
  readonly policyIdHex: string;
  readonly expiresAtMs: number;
  readonly maxExtractions: number;
  readonly isDeviceBound: boolean;
  readonly expireOnSessionEnd: boolean;
  readonly filename: string;
  readonly mimeType: string;
  readonly payload: Uint8Array;
  readonly paddingLength: number;
  readonly archiveEntries?: readonly IndependentV2ArchiveEntry[];
}

export type IndependentV2Credential =
  | { readonly type: "password"; readonly password: string }
  | { readonly type: "x25519"; readonly privateKey: Uint8Array };

function nodeSha256(...parts: Uint8Array[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function nodeHkdfExtract(salt: Uint8Array, ikm: Uint8Array): Buffer {
  const key = salt.byteLength > 0 ? salt : Buffer.alloc(32, 0);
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
    const ipad = Buffer.alloc(64, 0x36);
    const opad = Buffer.alloc(64, 0x5c);
    for (let i = 0; i < prk.length; i++) {
      ipad[i] = ipad[i]! ^ prk[i]!;
      opad[i] = opad[i]! ^ prk[i]!;
    }
    const inner = nodeSha256(ipad, prev, info, Buffer.of(counter));
    prev = nodeSha256(opad, inner);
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

function hpkeLabeledExpand(
  suiteId: Buffer,
  prk: Buffer,
  label: string,
  info: Buffer,
  len: number,
): Buffer {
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

function decryptAead(
  aeadId: number,
  key: Buffer,
  nonce: Buffer,
  ct: Buffer,
  aad: Buffer,
): Buffer | null {
  try {
    if (aeadId === 1) {
      return Buffer.from(xchacha20poly1305(key, nonce, aad).decrypt(ct));
    }
    const dec = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    dec.setAAD(aad);
    dec.setAuthTag(ct.subarray(ct.length - 16));
    return Buffer.concat([dec.update(ct.subarray(0, ct.length - 16)), dec.final()]);
  } catch {
    return null;
  }
}

function independentDecodeGearV1(buf: Buffer): IndependentV2ArchiveEntry[] {
  if (buf.subarray(0, 4).toString("ascii") !== "GEAR") throw new Error("Bad GEAR magic");
  if (buf[4] !== 1) throw new Error("Bad GEAR version");
  const count = buf.readUInt16BE(5);
  let pos = 7;
  const entries: IndependentV2ArchiveEntry[] = [];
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
 * Clean-room independent `GENV` v2 reference decoder for golden cross-verification.
 */
export async function independentDecodeGenvV2(
  rawBytes: Uint8Array,
  cred: IndependentV2Credential,
  resolveDeviceKey?: (policyIdHex: string) => Uint8Array | undefined,
): Promise<IndependentDecodedV2Envelope> {
  const buf = Buffer.from(rawBytes);
  if (buf.length < 57) throw new Error("Envelope too short");
  if (buf.subarray(0, 4).toString("ascii") !== "GENV") throw new Error("Invalid magic");
  const version = buf[4]!;
  if (version !== 2) throw new Error(`Unsupported version ${version}`);
  const aeadId = buf[5]!;
  if (aeadId !== 1 && aeadId !== 2) throw new Error(`Unsupported aeadId ${aeadId}`);
  if (buf[6] !== 0) throw new Error("Reserved flags non-zero");
  const chunkSizeExp = buf[7]!;
  if (chunkSizeExp < 14 || chunkSizeExp > 20) throw new Error("Invalid chunkSizeExp");
  const chunkSizeBytes = 1 << chunkSizeExp;
  const slotCapacityBytes = buf.readUInt32BE(24);
  if (slotCapacityBytes < 512 || slotCapacityBytes > 33_554_432) {
    throw new Error("Invalid slotCapacityBytes");
  }
  const H = buf[28]!;
  if (H > 8) throw new Error("Invalid hpkeSlotsPerCompartment");
  if (buf[29] !== 0 || buf[30] !== 0 || buf[31] !== 0) throw new Error("Reserved header bytes non-zero");

  const headerBase = buf.subarray(0, 32);
  const sharedArgon2 = buf.subarray(32, 57);
  const m = buf.readUInt32BE(32);
  const t = buf.readUInt32BE(36);
  const p = buf[40]!;
  if (m < 19_456 || m > 131_072 || t < 2 || t > 6 || p !== 1 || m * t > 393_216) {
    throw new Error("Invalid shared Argon2id params");
  }
  const sharedSalt = buf.subarray(41, 57);

  const S = 88 + H * 96;
  const pubEnd = 57 + 2 * S;
  const K = Math.ceil(slotCapacityBytes / chunkSizeBytes);
  const C_wire = slotCapacityBytes + K * 16;
  const expectedTotal = pubEnd + 64 + 2 * C_wire;
  if (buf.length !== expectedTotal) {
    throw new Error(`Exact wire length mismatch: got ${buf.length}, expected ${expectedTotal}`);
  }

  const publicHeader = buf.subarray(0, pubEnd);
  const headerHash = nodeSha256(publicHeader);

  let matchedComp: 0 | 1 | null = null;
  let slotSecret: Buffer | null = null;

  if (cred.type === "password") {
    const outerKek = Buffer.from(
      await argon2idAsync(Buffer.from(cred.password, "utf8"), sharedSalt, {
        m,
        t,
        p,
        dkLen: 32,
        version: 0x13,
      }),
    );
    const matches: Array<{ c: 0 | 1; secret: Buffer }> = [];
    for (const c of [0, 1] as const) {
      const slotBase = 57 + c * S;
      const wrapNonce = buf.subarray(slotBase, slotBase + 24);
      const wrapped = buf.subarray(slotBase + 24, slotBase + 88);
      const slotKek = Buffer.from(
        hkdfSync("sha256", outerKek, headerBase, Buffer.from(`GhostEnvelope-v2-SlotKEK-${c}`, "utf8"), 32),
      );
      const wrapAad = nodeSha256(
        Buffer.from("GhostEnvelope-v2-Wrap-PW\0", "utf8"),
        headerBase,
        sharedArgon2,
        Buffer.of(c),
        wrapNonce,
      );
      const iv = aeadId === 2 ? wrapNonce.subarray(0, 12) : wrapNonce;
      const pt = decryptAead(aeadId, slotKek, iv, wrapped, wrapAad);
      if (pt && pt.length === 48) {
        matches.push({ c, secret: pt });
      }
    }
    if (matches.length !== 1) throw new Error("Authentication failed");
    matchedComp = matches[0]!.c;
    slotSecret = matches[0]!.secret;
  } else {
    if (H === 0) throw new Error("Authentication failed");
    const matches: Array<{ c: 0 | 1; secret: Buffer }> = [];
    for (const c of [0, 1] as const) {
      const slotBase = 57 + c * S;
      const hpkeInfo = Buffer.from(`GhostEnvelope-v2-HPKE-X25519-${c}`, "utf8");
      const hpkeAad = nodeSha256(
        Buffer.from("GhostEnvelope-v2-Wrap-HPKE\0", "utf8"),
        headerBase,
        sharedArgon2,
        Buffer.of(c),
      );
      let compSecret: Buffer | null = null;
      for (let j = 0; j < H; j++) {
        const off = slotBase + 88 + j * 96;
        const enc = buf.subarray(off, off + 32);
        const wrapped = buf.subarray(off + 32, off + 96);
        const pt = independentHpkeOpenBase(enc, cred.privateKey, hpkeInfo, hpkeAad, wrapped);
        if (pt && pt.length === 48) {
          if (compSecret === null) {
            compSecret = pt;
          } else if (!timingSafeEqual(compSecret, pt)) {
            throw new Error("Conflicting HPKE slot secrets");
          }
        }
      }
      if (compSecret !== null) {
        matches.push({ c, secret: compSecret });
      }
    }
    if (matches.length !== 1) throw new Error("Authentication failed");
    matchedComp = matches[0]!.c;
    slotSecret = matches[0]!.secret;
  }

  const stageKey = slotSecret.subarray(0, 32);
  const deviceKeyId = slotSecret.subarray(32, 48);
  const slotIsDeviceBound = !deviceKeyId.every((b) => b === 0);

  let fk: Buffer;
  if (!slotIsDeviceBound) {
    fk = stageKey;
  } else {
    const dwk = resolveDeviceKey?.(deviceKeyId.toString("hex"));
    if (!dwk || dwk.length !== 32) {
      throw new Error("Missing local device wrapping key");
    }
    fk = Buffer.from(
      hkdfSync(
        "sha256",
        Buffer.concat([stageKey, Buffer.from(dwk)]),
        headerHash,
        Buffer.from(`GhostEnvelope-v2-DeviceBoundFK-${matchedComp}`, "utf8"),
        32,
      ),
    );
  }

  const wireKeyCommit = buf.subarray(pubEnd + matchedComp * 32, pubEnd + (matchedComp + 1) * 32);
  const expectedKeyCommit = Buffer.from(
    hkdfSync(
      "sha256",
      fk,
      headerHash,
      Buffer.from(`GhostEnvelope-v2-KeyCommit-${matchedComp}`, "utf8"),
      32,
    ),
  );
  if (!timingSafeEqual(expectedKeyCommit, wireKeyCommit)) {
    throw new Error("Key commitment mismatch");
  }

  const nonceLen = aeadId === 2 ? 12 : 24;
  const payloadKey = Buffer.from(
    hkdfSync(
      "sha256",
      fk,
      headerHash,
      Buffer.from(`GhostEnvelope-v2-PayloadKey-${matchedComp}`, "utf8"),
      32,
    ),
  );
  const noncePrefix = Buffer.from(
    hkdfSync(
      "sha256",
      fk,
      headerHash,
      Buffer.from(`GhostEnvelope-v2-NoncePrefix-${matchedComp}`, "utf8"),
      nonceLen,
    ),
  );

  const plainChunks: Buffer[] = [];
  let pos = pubEnd + 64 + matchedComp * C_wire;
  for (let i = 0; i < K; i++) {
    const isFinal = i === K - 1;
    const ptLen = isFinal ? slotCapacityBytes - i * chunkSizeBytes : chunkSizeBytes;
    const ctLen = ptLen + 16;
    const ct = buf.subarray(pos, pos + ctLen);
    pos += ctLen;

    const mask = Buffer.alloc(nonceLen, 0);
    mask[nonceLen - 10] = matchedComp;
    mask.writeBigUInt64BE(BigInt(i), nonceLen - 9);
    mask[nonceLen - 1] = isFinal ? 1 : 0;
    const nonce = Buffer.alloc(nonceLen);
    for (let k = 0; k < nonceLen; k++) nonce[k] = noncePrefix[k]! ^ mask[k]!;

    const aad = Buffer.alloc(56);
    Buffer.from("GENV2-CHK\0", "utf8").copy(aad, 0);
    headerHash.copy(aad, 10);
    aad[42] = matchedComp;
    aad.writeBigUInt64BE(BigInt(i), 43);
    aad[51] = isFinal ? 1 : 0;
    aad.writeUInt32BE(ptLen, 52);

    const pt = decryptAead(aeadId, payloadKey, nonce, ct, aad);
    if (!pt || pt.length !== ptLen) throw new Error(`Chunk ${i} authentication failed`);
    plainChunks.push(pt);
  }

  const inner = Buffer.concat(plainChunks);
  if (inner.length !== slotCapacityBytes) throw new Error("Decrypted stream size mismatch");
  if (inner[0] !== 2) throw new Error(`Bad innerVersion ${inner[0]}`);
  const kindId = inner[1]!;
  const policyFlags = inner[2]!;
  if ((policyFlags & 0xf0) !== 0) throw new Error("Reserved policyFlags set");
  const policyId = inner.subarray(3, 19);
  const expiresAtMs = Number(inner.readBigUInt64BE(19));
  const maxExtractions = inner.readUInt32BE(27);
  const isDeviceBound = (policyFlags & 0x04) !== 0;
  const expireOnSessionEnd = (policyFlags & 0x08) !== 0;

  if (isDeviceBound !== slotIsDeviceBound) throw new Error("isDeviceBound mismatch");
  if (isDeviceBound && !timingSafeEqual(policyId, deviceKeyId)) {
    throw new Error("policyId !== deviceKeyId");
  }
  if (expireOnSessionEnd && !isDeviceBound) {
    throw new Error("expireOnSessionEnd without isDeviceBound");
  }

  const nameLen = inner.readUInt16BE(31);
  const filename = inner.subarray(33, 33 + nameLen).toString("utf8");
  let ipos = 33 + nameLen;
  const mimeLen = inner.readUInt16BE(ipos);
  ipos += 2;
  const mimeType = inner.subarray(ipos, ipos + mimeLen).toString("ascii");
  ipos += mimeLen;
  const payloadLen = Number(inner.readBigUInt64BE(ipos));
  ipos += 8;
  const paddingLength = inner.readUInt32BE(ipos);
  ipos += 4;

  if (ipos + payloadLen + paddingLength !== slotCapacityBytes) {
    throw new Error("Inner stream length accounting mismatch");
  }

  const payloadBuf = inner.subarray(ipos, ipos + payloadLen);
  const archiveEntries = kindId === 3 ? independentDecodeGearV1(payloadBuf) : undefined;

  return {
    version,
    aeadId,
    chunkSizeBytes,
    chunkCount: K,
    slotCapacityBytes,
    hpkeSlotsPerCompartment: H,
    matchedCompartment: matchedComp,
    kindId,
    policyFlags,
    policyIdHex: policyId.toString("hex"),
    expiresAtMs,
    maxExtractions,
    isDeviceBound,
    expireOnSessionEnd,
    filename,
    mimeType,
    payload: new Uint8Array(payloadBuf),
    paddingLength,
    archiveEntries,
  };
}
