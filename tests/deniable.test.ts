import { describe, it, expect, vi } from "vitest";
import { createCipheriv, createHash, hkdfSync } from "node:crypto";
import {
  AEAD_TAG_BYTES,
  AUTH_FAILED_MESSAGE,
  EXPIRATION_DURATION_PRESETS_MS,
  GENV_V2_HEADER_BASE_BYTES,
  GENV_V2_HPKE_SLOT_BYTES,
  GENV_V2_MAX_ENVELOPE_BYTES,
  GENV_V2_MIN_ENVELOPE_BYTES,
  GENV_V2_PW_WRAP_BYTES,
  GENV_V2_SHARED_ARGON2_BYTES,
  KEY_COMMIT_BYTES,
  POLICY_FLAGS,
} from "../src/shared/index.js";
import {
  aeadEncrypt,
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  aes256GcmEncryptNoble,
  generateKeyPair,
  hpkeSealBase,
  isCanonicalX25519PublicKey,
  randomBytes,
  sha256,
} from "../src/crypto/index.js";
import {
  V2_HPKE_INFO,
  buildV2ChunkAad,
  buildV2ChunkNonce,
  buildV2HpkeWrapAad,
  buildV2PasswordWrapAad,
  computeV2SlotCapacity,
  deriveV2CompartmentSubkeys,
  deriveV2DeviceBoundFk,
  deriveV2SlotKek,
  encodeInnerHeaderV2,
  inspectEnvelope,
  openEnvelope,
  parseOuterEnvelopeV2,
  sealDeniableEnvelope,
  writeU32BE,
} from "../src/envelope/index.js";
import type { EnvelopePolicyHooks } from "../src/policy/types.js";
import { independentDecodeGenvV2 } from "./independent-v2-decoder.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function containsSubsequence(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0) return true;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function shannonEntropyBitsPerByte(bytes: Uint8Array): number {
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]!]!++;
  }
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c === 0) continue;
    const p = c / bytes.length;
    h -= p * Math.log2(p);
  }
  return h;
}

async function withSubtleDisabled<T>(fn: () => Promise<T>): Promise<T> {
  const cryptoObj = globalThis.crypto;
  const origDesc = Object.getOwnPropertyDescriptor(cryptoObj, "subtle");
  const protoDesc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(cryptoObj), "subtle");
  Object.defineProperty(cryptoObj, "subtle", {
    value: undefined,
    configurable: true,
    writable: true,
  });
  try {
    expect(globalThis.crypto.subtle).toBeUndefined();
    return await fn();
  } finally {
    if (origDesc) {
      Object.defineProperty(cryptoObj, "subtle", origDesc);
    } else if (protoDesc) {
      delete (cryptoObj as unknown as Record<string, unknown>)["subtle"];
    }
  }
}

describe("GhostEnvelope GENV v2 Ephemeral Deniable Envelopes", () => {
  describe("Round-Trips, Default AES-256-GCM, Bucket Sizing & Independent Decoder Parity", () => {
    it("defaults to AES-256-GCM (0x02), supports XChaCha20-Poly1305 (0x01), and agrees with clean-room independent decoder", async () => {
      const secretPayload = enc.encode("Confidential operational dossier: alpha-9918");
      const decoyPayload = enc.encode("Grocery list: apples, oat milk, sourdough bread");

      for (const aeadOpt of [undefined, "aes-256-gcm", "xchacha20-poly1305"] as const) {
        const expectedAead = aeadOpt ?? "aes-256-gcm";
        const sealed = await sealDeniableEnvelope({
          aead: aeadOpt,
          kdfPreset: "mobile-tor",
          primary: {
            kind: "note",
            payload: secretPayload,
            filename: "dossier.txt",
            mimeType: "text/plain",
            password: "confidential-passphrase-1",
          },
          decoy: {
            kind: "note",
            payload: decoyPayload,
            filename: "groceries.txt",
            mimeType: "text/plain",
            password: "decoy-passphrase-2",
          },
        });
        expect(sealed.ok).toBe(true);
        if (!sealed.ok) return;

        expect(sealed.value.aead).toBe(expectedAead);
        expect(sealed.value.slotCapacityBytes).toBe(512);
        expect(sealed.value.bytes.byteLength).toBe(GENV_V2_MIN_ENVELOPE_BYTES);
        expect(sealed.value.deviceKeyRegistrations).toHaveLength(0);

        const insp = inspectEnvelope(sealed.value.bytes);
        expect(insp.ok).toBe(true);
        if (!insp.ok) return;
        expect(insp.value.version).toBe(2);
        expect(insp.value.aead).toBe(expectedAead);
        expect(insp.value.padded).toBe(true);
        expect(insp.value.hasPasswordSlot).toBe(true);
        expect(insp.value.deniableFormat).toBe(true);
        expect(insp.value.slotCapacityBytes).toBe(512);
        expect(insp.value.recipientKeySlotCount).toBe(0);
        expect(insp.value.passwordKdf).toEqual({ memoryKiB: 19_456, iterations: 2, parallelism: 1 });

        // Open confidential compartment
        const openPrimary = await openEnvelope(sealed.value.bytes, {
          type: "password",
          password: "confidential-passphrase-1",
        });
        expect(openPrimary.ok).toBe(true);
        if (!openPrimary.ok) return;
        expect(openPrimary.value.envelopeVersion).toBe(2);
        expect(openPrimary.value.authenticated).toBe(true);
        expect(openPrimary.value.aead).toBe(expectedAead);
        expect(openPrimary.value.filename).toBe("dossier.txt");
        expect(dec.decode(openPrimary.value.payload)).toBe(dec.decode(secretPayload));

        // Privacy contract: NEVER expose compartmentIndex or decoy/real labels
        const primaryKeys = Object.keys(openPrimary.value);
        expect(primaryKeys).not.toContain("compartmentIndex");
        expect(primaryKeys).not.toContain("isDecoy");
        expect(primaryKeys).not.toContain("role");
        expect(primaryKeys).not.toContain("decoy");

        // Open decoy compartment
        const openDecoy = await openEnvelope(sealed.value.bytes, {
          type: "password",
          password: "decoy-passphrase-2",
        });
        expect(openDecoy.ok).toBe(true);
        if (!openDecoy.ok) return;
        expect(openDecoy.value.filename).toBe("groceries.txt");
        expect(dec.decode(openDecoy.value.payload)).toBe(dec.decode(decoyPayload));
        expect(Object.keys(openDecoy.value)).not.toContain("compartmentIndex");

        // Independent clean-room decoder agrees on both compartments and confirms opposite slots
        const indiePrimary = await independentDecodeGenvV2(sealed.value.bytes, {
          type: "password",
          password: "confidential-passphrase-1",
        });
        const indieDecoy = await independentDecodeGenvV2(sealed.value.bytes, {
          type: "password",
          password: "decoy-passphrase-2",
        });
        expect(indiePrimary.matchedCompartment).not.toBe(indieDecoy.matchedCompartment);
        expect(indiePrimary.aeadId).toBe(expectedAead === "aes-256-gcm" ? 2 : 1);
        expect(bytesEqual(indiePrimary.payload, secretPayload)).toBe(true);
        expect(bytesEqual(indieDecoy.payload, decoyPayload)).toBe(true);
        expect(indiePrimary.policyIdHex).not.toBe(indieDecoy.policyIdHex);

        // Zero plaintext / filename / MIME leakage on the wire
        expect(containsSubsequence(sealed.value.bytes, secretPayload)).toBe(false);
        expect(containsSubsequence(sealed.value.bytes, decoyPayload)).toBe(false);
        expect(containsSubsequence(sealed.value.bytes, enc.encode("dossier.txt"))).toBe(false);
        expect(containsSubsequence(sealed.value.bytes, enc.encode("groceries.txt"))).toBe(false);
      }
    }, 25_000);

    it("round-trips World 0 (single-message GENV v2, no decoy) with password and rejects wrong password cleanly", async () => {
      const secretPayload = enc.encode("World 0 single-message deniable payload");
      const sealed = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: {
          kind: "note",
          payload: secretPayload,
          filename: "world0.txt",
          mimeType: "text/plain",
          password: "world0-only-password",
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;
      expect(sealed.value.aead).toBe("aes-256-gcm");
      expect(sealed.value.bytes.byteLength).toBe(GENV_V2_MIN_ENVELOPE_BYTES);

      const snapshot = new Uint8Array(sealed.value.bytes);

      const wrong = await openEnvelope(sealed.value.bytes, {
        type: "password",
        password: "not-the-right-password",
      });
      expect(wrong.ok).toBe(false);
      if (!wrong.ok) {
        expect(wrong.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }
      // Wrong password must NEVER mutate the envelope bytes
      expect(bytesEqual(sealed.value.bytes, snapshot)).toBe(true);

      const right = await openEnvelope(sealed.value.bytes, {
        type: "password",
        password: "world0-only-password",
      });
      expect(right.ok).toBe(true);
      if (right.ok) {
        expect(bytesEqual(right.value.payload, secretPayload)).toBe(true);
        expect(right.value.filename).toBe("world0.txt");
      }

      const indie = await independentDecodeGenvV2(sealed.value.bytes, {
        type: "password",
        password: "world0-only-password",
      });
      expect(bytesEqual(indie.payload, secretPayload)).toBe(true);
    }, 15_000);

    it("enforces discrete slotCapacityBytes buckets including > 1 MiB padding uncapped by v1 ceiling", async () => {
      expect(computeV2SlotCapacity(0)).toEqual({ ok: true, value: 512 });
      expect(computeV2SlotCapacity(512)).toEqual({ ok: true, value: 512 });
      expect(computeV2SlotCapacity(513)).toEqual({ ok: true, value: 1_024 });
      expect(computeV2SlotCapacity(1_048_576)).toEqual({ ok: true, value: 1_048_576 });
      expect(computeV2SlotCapacity(1_048_577)).toEqual({ ok: true, value: 1_048_576 + 262_144 });
      expect(computeV2SlotCapacity(33_554_432)).toEqual({ ok: true, value: 33_554_432 });
      expect(computeV2SlotCapacity(33_554_433).ok).toBe(false);

      // Pair a 1.1 MiB primary payload with a tiny 12-byte decoy so decoy paddingLength > 1 MiB!
      const primaryKp = generateKeyPair();
      const decoyKp = generateKeyPair();
      const bigPayload = randomBytes(1_100_000);
      const tinyDecoy = enc.encode("tiny-decoy!!");

      const sealed = await sealDeniableEnvelope({
        aead: "aes-256-gcm",
        chunkSizeExp: 16,
        primary: {
          kind: "file",
          payload: bigPayload,
          filename: "big.bin",
          mimeType: "application/octet-stream",
          x25519PublicKeys: [primaryKp.publicKey],
        },
        decoy: {
          kind: "note",
          payload: tinyDecoy,
          filename: "tiny.txt",
          mimeType: "text/plain",
          x25519PublicKeys: [decoyKp.publicKey],
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      expect(sealed.value.slotCapacityBytes).toBe(1_048_576 + 262_144); // 1,310,720

      const openedBig = await openEnvelope(sealed.value.bytes, {
        type: "x25519",
        privateKey: primaryKp.privateKey,
      });
      const openedTiny = await openEnvelope(sealed.value.bytes, {
        type: "x25519",
        privateKey: decoyKp.privateKey,
      });
      expect(openedBig.ok && openedTiny.ok).toBe(true);
      if (!openedBig.ok || !openedTiny.ok) return;
      expect(bytesEqual(openedBig.value.payload, bigPayload)).toBe(true);
      expect(bytesEqual(openedTiny.value.payload, tinyDecoy)).toBe(true);

      const indieTiny = await independentDecodeGenvV2(sealed.value.bytes, {
        type: "x25519",
        privateKey: decoyKp.privateKey,
      });
      expect(indieTiny.paddingLength).toBeGreaterThan(1_048_576);
      expect(bytesEqual(indieTiny.payload, tinyDecoy)).toBe(true);
    });

    it("round-trips multi-chunk streams, GEAR v1 archives, and GhostPay kinds inside GENV v2", async () => {
      const kp1 = generateKeyPair();
      const kp2 = generateKeyPair();
      const archiveEntries = [
        { filename: "doc.txt", mimeType: "text/plain", bytes: enc.encode("archive text payload") },
        { filename: "data.bin", mimeType: "application/octet-stream", bytes: randomBytes(40_000) },
      ];
      const decoyInvoice = enc.encode('{"v":1,"type":"invoice","amount":"10"}');

      const sealed = await sealDeniableEnvelope({
        aead: "xchacha20-poly1305",
        chunkSizeExp: 14, // 16 KiB chunks -> multi-chunk stream
        primary: {
          kind: "archive",
          archiveEntries,
          filename: "bundle.gear",
          mimeType: "application/octet-stream",
          x25519PublicKeys: [kp1.publicKey],
        },
        decoy: {
          kind: "ghostpay-payment-request",
          payload: decoyInvoice,
          filename: "invoice.gpr.json",
          mimeType: "application/json",
          x25519PublicKeys: [kp2.publicKey],
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      const insp = inspectEnvelope(sealed.value.bytes);
      expect(insp.ok).toBe(true);
      if (insp.ok) {
        expect(insp.value.chunkCount).toBe(4); // 65536 / 16384 = 4 chunks
      }

      const open1 = await openEnvelope(sealed.value.bytes, { type: "x25519", privateKey: kp1.privateKey });
      const open2 = await openEnvelope(sealed.value.bytes, { type: "x25519", privateKey: kp2.privateKey });
      expect(open1.ok && open2.ok).toBe(true);
      if (!open1.ok || !open2.ok) return;
      expect(open1.value.kind).toBe("archive");
      expect(open1.value.archiveEntries).toHaveLength(2);
      expect(bytesEqual(open1.value.archiveEntries![1]!.bytes, archiveEntries[1]!.bytes)).toBe(true);
      expect(open2.value.kind).toBe("ghostpay-payment-request");
      expect(bytesEqual(open2.value.payload, decoyInvoice)).toBe(true);

      const indie1 = await independentDecodeGenvV2(sealed.value.bytes, {
        type: "x25519",
        privateKey: kp1.privateKey,
      });
      expect(indie1.archiveEntries).toHaveLength(2);
      expect(bytesEqual(indie1.archiveEntries![1]!.bytes, archiveEntries[1]!.bytes)).toBe(true);
    });
  });

  describe("AES-256-GCM 3-Way Parity & Non-Secure-Context (crypto.subtle = undefined) Parity", () => {
    it("matches NIST SP 800-38D AES-256-GCM KAT across Web Crypto, @noble fallback, and Node OpenSSL", async () => {
      // NIST SP 800-38D Test Case 16 (256-bit key, 96-bit IV, 60-byte PT, 20-byte AAD)
      const key = hexToBytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
      const iv = hexToBytes("cafebabefacedbaddecaf888");
      const pt = hexToBytes(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
      );
      const aad = hexToBytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
      const expectedCt = hexToBytes(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
      );
      const expectedTag = hexToBytes("76fc6ece0f4e1768cddf8853bb2d551b");
      const expectedFull = new Uint8Array(expectedCt.length + expectedTag.length);
      expectedFull.set(expectedCt, 0);
      expectedFull.set(expectedTag, expectedCt.length);

      // 1. Web Crypto crypto.subtle
      const webRes = await aes256GcmEncrypt(key, iv, pt, aad);
      expect(webRes.ok).toBe(true);
      if (webRes.ok) expect(bytesEqual(webRes.value, expectedFull)).toBe(true);

      // 2. Pure-JS @noble/ciphers/aes.js directly
      const nobleRes = aes256GcmEncryptNoble(key, iv, pt, aad);
      expect(nobleRes.ok).toBe(true);
      if (nobleRes.ok) expect(bytesEqual(nobleRes.value, expectedFull)).toBe(true);

      // 3. Forced non-secure context (crypto.subtle = undefined)
      await withSubtleDisabled(async () => {
        const fallbackEnc = await aes256GcmEncrypt(key, iv, pt, aad);
        expect(fallbackEnc.ok).toBe(true);
        if (fallbackEnc.ok) expect(bytesEqual(fallbackEnc.value, expectedFull)).toBe(true);

        const fallbackDec = await aes256GcmDecrypt(key, iv, expectedFull, aad);
        expect(fallbackDec.ok).toBe(true);
        if (fallbackDec.ok) expect(bytesEqual(fallbackDec.value, pt)).toBe(true);
      });

      // 4. Node.js OpenSSL node:crypto
      const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
      cipher.setAAD(aad);
      const nodeCt = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]);
      expect(bytesEqual(new Uint8Array(nodeCt), expectedFull)).toBe(true);
    });

    it("achieves bit-exact GENV v2 AES-256-GCM interoperability across secure and non-secure contexts", async () => {
      const msgA = enc.encode("Sealed in Secure Context (Web Crypto AES-GCM)");
      const msgB = enc.encode("Sealed in HTTP-only I2P Context (@noble AES-GCM)");

      // Seal with crypto.subtle active, open with crypto.subtle = undefined
      const sealedSecure = await sealDeniableEnvelope({
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
        primary: { kind: "note", payload: msgA, password: "secure-ctx-password" },
        decoy: { kind: "note", payload: enc.encode("decoy-secure"), password: "decoy-secure-pw" },
      });
      expect(sealedSecure.ok).toBe(true);
      if (!sealedSecure.ok) return;

      await withSubtleDisabled(async () => {
        const openedFallback = await openEnvelope(sealedSecure.value.bytes, {
          type: "password",
          password: "secure-ctx-password",
        });
        expect(openedFallback.ok).toBe(true);
        if (openedFallback.ok) {
          expect(bytesEqual(openedFallback.value.payload, msgA)).toBe(true);
        }
      });

      // Seal with crypto.subtle = undefined, open with crypto.subtle active AND Node OpenSSL decoder
      const sealedNonSecure = await withSubtleDisabled(() =>
        sealDeniableEnvelope({
          aead: "aes-256-gcm",
          kdfPreset: "mobile-tor",
          primary: { kind: "note", payload: msgB, password: "nonsecure-i2p-password" },
          decoy: { kind: "note", payload: enc.encode("decoy-i2p"), password: "decoy-i2p-pw" },
        }),
      );
      expect(sealedNonSecure.ok).toBe(true);
      if (!sealedNonSecure.ok) return;

      const openedSecure = await openEnvelope(sealedNonSecure.value.bytes, {
        type: "password",
        password: "nonsecure-i2p-password",
      });
      expect(openedSecure.ok).toBe(true);
      if (openedSecure.ok) {
        expect(bytesEqual(openedSecure.value.payload, msgB)).toBe(true);
      }

      const indie = await independentDecodeGenvV2(sealedNonSecure.value.bytes, {
        type: "password",
        password: "nonsecure-i2p-password",
      });
      expect(bytesEqual(indie.payload, msgB)).toBe(true);
    });
  });

  describe("Deterministic GENV v2 Derivation KATs", () => {
    it("matches independent Node HKDF/SHA-256 outputs for all v2 domain strings, nonces, and AADs", () => {
      const outerKek = new Uint8Array(32).fill(0x11);
      const headerBase = new Uint8Array(32).fill(0x22);
      const sharedArgon2 = new Uint8Array(25).fill(0x33);
      const wrapNonce = new Uint8Array(24).fill(0x44);
      const headerHash = new Uint8Array(32).fill(0x55);
      const stageKey = new Uint8Array(32).fill(0x66);
      const localDwk = new Uint8Array(32).fill(0x77);

      for (const c of [0, 1] as const) {
        const slotKek = deriveV2SlotKek(outerKek, headerBase, c);
        const refSlotKek = new Uint8Array(
          hkdfSync("sha256", outerKek, headerBase, Buffer.from(`GhostEnvelope-v2-SlotKEK-${c}`), 32),
        );
        expect(bytesEqual(slotKek, refSlotKek)).toBe(true);

        const pwAad = buildV2PasswordWrapAad(headerBase, sharedArgon2, c, wrapNonce);
        const refPwAad = createHash("sha256")
          .update(Buffer.from("GhostEnvelope-v2-Wrap-PW\0"))
          .update(headerBase)
          .update(sharedArgon2)
          .update(Buffer.of(c))
          .update(wrapNonce)
          .digest();
        expect(bytesEqual(pwAad, new Uint8Array(refPwAad))).toBe(true);

        const hpkeAad = buildV2HpkeWrapAad(headerBase, sharedArgon2, c);
        const refHpkeAad = createHash("sha256")
          .update(Buffer.from("GhostEnvelope-v2-Wrap-HPKE\0"))
          .update(headerBase)
          .update(sharedArgon2)
          .update(Buffer.of(c))
          .digest();
        expect(bytesEqual(hpkeAad, new Uint8Array(refHpkeAad))).toBe(true);

        const boundFk = deriveV2DeviceBoundFk(stageKey, localDwk, headerHash, c);
        const refBoundFk = new Uint8Array(
          hkdfSync(
            "sha256",
            Buffer.concat([stageKey, localDwk]),
            headerHash,
            Buffer.from(`GhostEnvelope-v2-DeviceBoundFK-${c}`),
            32,
          ),
        );
        expect(bytesEqual(boundFk, refBoundFk)).toBe(true);

        const subAes = deriveV2CompartmentSubkeys(boundFk, headerHash, "aes-256-gcm", c);
        expect(subAes.noncePrefix.byteLength).toBe(12);
        const refCommit = new Uint8Array(
          hkdfSync("sha256", boundFk, headerHash, Buffer.from(`GhostEnvelope-v2-KeyCommit-${c}`), 32),
        );
        expect(bytesEqual(subAes.keyCommit, refCommit)).toBe(true);

        const nonce = buildV2ChunkNonce(subAes.noncePrefix, c, 7, true);
        expect(nonce.byteLength).toBe(12);
        // Verify exact XOR at indices [2..11]
        expect(nonce[2]! ^ subAes.noncePrefix[2]!).toBe(c);
        expect(nonce[10]! ^ subAes.noncePrefix[10]!).toBe(7);
        expect(nonce[11]! ^ subAes.noncePrefix[11]!).toBe(1);

        const chunkAad = buildV2ChunkAad(headerHash, c, 7, true, 512);
        expect(chunkAad.byteLength).toBe(56);
        expect(dec.decode(chunkAad.subarray(0, 10))).toBe("GENV2-CHK\0");
        expect(chunkAad[42]).toBe(c);
        expect(chunkAad[50]).toBe(7);
        expect(chunkAad[51]).toBe(1);
      }

      // Compartment 0 vs 1 keys MUST be strictly domain-separated.
      expect(
        bytesEqual(deriveV2SlotKek(outerKek, headerBase, 0), deriveV2SlotKek(outerKek, headerBase, 1)),
      ).toBe(false);
      expect(
        bytesEqual(
          deriveV2DeviceBoundFk(stageKey, localDwk, headerHash, 0),
          deriveV2DeviceBoundFk(stageKey, localDwk, headerHash, 1),
        ),
      ).toBe(false);
    });
  });

  describe("World 0 vs World 1 Indistinguishability, 50/50 Slot Flip & HPKE Slot Shuffling", () => {
    it("produces identical lengths, structure, and high-entropy byte distributions for World 0 vs World 1", async () => {
      const kp1 = generateKeyPair();
      const kp2 = generateKeyPair();
      const payload = randomBytes(12_000);

      // World 0: 1 message, 1 HPKE key (slotCapacity = 16,384, H = 1)
      const w0 = await sealDeniableEnvelope({
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
        primary: {
          kind: "file",
          payload,
          filename: "secret.dat",
          x25519PublicKeys: [kp1.publicKey],
        },
      });
      // World 1: 2 messages, 1 HPKE key per compartment (slotCapacity = 16,384, H = 1)
      const w1 = await sealDeniableEnvelope({
        aead: "aes-256-gcm",
        kdfPreset: "mobile-tor",
        primary: {
          kind: "file",
          payload,
          filename: "secret.dat",
          x25519PublicKeys: [kp1.publicKey],
        },
        decoy: {
          kind: "note",
          payload: enc.encode("innocent decoy note"),
          filename: "notes.txt",
          x25519PublicKeys: [kp2.publicKey],
        },
      });
      expect(w0.ok && w1.ok).toBe(true);
      if (!w0.ok || !w1.ok) return;

      // Exact wire length parity
      expect(w0.value.bytes.byteLength).toBe(w1.value.bytes.byteLength);

      // Identical public inspection metadata
      const i0 = inspectEnvelope(w0.value.bytes);
      const i1 = inspectEnvelope(w1.value.bytes);
      expect(i0.ok && i1.ok).toBe(true);
      if (!i0.ok || !i1.ok) return;
      expect(i0.value).toEqual(i1.value);

      // Both compartments in World 0 have genuine canonical Curve25519 dummy HPKE `enc` keys
      const p0 = parseOuterEnvelopeV2(w0.value.bytes);
      expect(p0.ok).toBe(true);
      if (!p0.ok) return;
      expect(isCanonicalX25519PublicKey(p0.value.compartments[0].hpkeSlots[0]!.enc)).toBe(true);
      expect(isCanonicalX25519PublicKey(p0.value.compartments[1].hpkeSlots[0]!.enc)).toBe(true);

      // Both World 0 and World 1 ciphertext bodies exhibit near-8-bit Shannon entropy
      const bodyOffset = i0.value.headerBytes;
      const e0 = shannonEntropyBitsPerByte(w0.value.bytes.subarray(bodyOffset));
      const e1 = shannonEntropyBitsPerByte(w1.value.bytes.subarray(bodyOffset));
      expect(e0).toBeGreaterThan(7.9);
      expect(e1).toBeGreaterThan(7.9);
      expect(Math.abs(e0 - e1)).toBeLessThan(0.05);

      // Even opening World 1 with decoy key reveals ONLY decoy & leaves identical structure
      const decoyOpen = await openEnvelope(w1.value.bytes, { type: "x25519", privateKey: kp2.privateKey });
      expect(decoyOpen.ok).toBe(true);
      if (decoyOpen.ok) {
        expect(dec.decode(decoyOpen.value.payload)).toBe("innocent decoy note");
      }
    });

    it("randomizes compartment order (0 vs 1) via CSPRNG and shuffles real vs dummy HPKE slot indices", async () => {
      const kp1 = generateKeyPair();
      const kp2 = generateKeyPair();
      const kp3 = generateKeyPair();
      const kpDecoy = generateKeyPair();

      const seenCompartments = new Set<0 | 1>();
      const seenDecoySlotIndices = new Set<number>();

      // 24 fast HPKE-only trials: P(all same compartment) = 2 * 2^-24 < 1.2e-7
      for (let i = 0; i < 24; i++) {
        const sealed = await sealDeniableEnvelope({
          primary: {
            kind: "note",
            payload: enc.encode("primary"),
            x25519PublicKeys: [kp1.publicKey, kp2.publicKey, kp3.publicKey],
          },
          decoy: {
            kind: "note",
            payload: enc.encode("decoy"),
            x25519PublicKeys: [kpDecoy.publicKey],
          },
        });
        expect(sealed.ok).toBe(true);
        if (!sealed.ok) return;

        const indiePrimary = await independentDecodeGenvV2(sealed.value.bytes, {
          type: "x25519",
          privateKey: kp1.privateKey,
        });
        seenCompartments.add(indiePrimary.matchedCompartment);

        const parsed = parseOuterEnvelopeV2(sealed.value.bytes);
        expect(parsed.ok).toBe(true);
        if (!parsed.ok) return;
        const decoyComp = (indiePrimary.matchedCompartment ^ 1) as 0 | 1;

        // Verify all 3 slots have canonical Curve25519 `enc` values and locate the real decoy slot
        const { hpkeOpenBase } = await import("../src/crypto/index.js");
        const decoyAad = buildV2HpkeWrapAad(
          parsed.value.headerBase,
          parsed.value.sharedArgon2,
          decoyComp,
        );
        for (let j = 0; j < 3; j++) {
          const slot = parsed.value.compartments[decoyComp].hpkeSlots[j]!;
          expect(isCanonicalX25519PublicKey(slot.enc)).toBe(true);
          const res = hpkeOpenBase(
            slot.enc,
            kpDecoy.privateKey,
            V2_HPKE_INFO[decoyComp],
            decoyAad,
            slot.wrappedSlotSecret,
          );
          if (res.ok) seenDecoySlotIndices.add(j);
        }
      }

      expect(seenCompartments.size).toBe(2);
      expect(seenDecoySlotIndices.size).toBeGreaterThanOrEqual(2);
    });
  });

  describe("Credential Validation, HPKE-Only & Hybrid Modes, and Unicode Password Semantics", () => {
    it("rejects identical passwords, duplicate/overlapping X25519 keys, and enforces exact UTF-8 passwords", async () => {
      const kpA = generateKeyPair();
      const kpB = generateKeyPair();

      // Identical passwords rejected immediately before KDF
      let kdfCalls = 0;
      const t0 = performance.now();
      const samePw = await sealDeniableEnvelope(
        {
          kdfPreset: "high",
          primary: { kind: "note", payload: enc.encode("a"), password: "identical-password" },
          decoy: { kind: "note", payload: enc.encode("b"), password: "identical-password" },
        },
        () => {
          kdfCalls++;
        },
      );
      expect(performance.now() - t0).toBeLessThan(20);
      expect(kdfCalls).toBe(0);
      expect(samePw.ok).toBe(false);
      if (!samePw.ok) expect(samePw.error.code).toBe("INVALID_KEY");

      // Duplicate X25519 key within same compartment
      const dupWithin = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("a"),
          x25519PublicKeys: [kpA.publicKey, new Uint8Array(kpA.publicKey)],
        },
      });
      expect(dupWithin.ok).toBe(false);
      if (!dupWithin.ok) expect(dupWithin.error.code).toBe("INVALID_KEY");

      // Overlapping X25519 key across primary & decoy compartments
      const dupAcross = await sealDeniableEnvelope({
        primary: { kind: "note", payload: enc.encode("a"), x25519PublicKeys: [kpA.publicKey] },
        decoy: { kind: "note", payload: enc.encode("b"), x25519PublicKeys: [kpB.publicKey, kpA.publicKey] },
      });
      expect(dupAcross.ok).toBe(false);
      if (!dupAcross.ok) expect(dupAcross.error.code).toBe("INVALID_KEY");

      // > 8 X25519 keys per compartment rejected
      const nineKeys = Array.from({ length: 9 }, () => generateKeyPair().publicKey);
      const tooMany = await sealDeniableEnvelope({
        primary: { kind: "note", payload: enc.encode("a"), x25519PublicKeys: nineKeys },
      });
      expect(tooMany.ok).toBe(false);
      if (!tooMany.ok) expect(tooMany.error.code).toBe("MALFORMED_ENVELOPE");

      // Exact UTF-8 without NFC/NFKC normalization: NFC vs NFD are distinct passwords
      const unicodeSealed = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: { kind: "note", payload: enc.encode("NFC-secret"), password: "caf\u00e9-pass" },
        decoy: { kind: "note", payload: enc.encode("NFD-decoy"), password: "cafe\u0301-pass" },
      });
      expect(unicodeSealed.ok).toBe(true);
      if (!unicodeSealed.ok) return;
      const openNfc = await openEnvelope(unicodeSealed.value.bytes, {
        type: "password",
        password: "caf\u00e9-pass",
      });
      const openNfd = await openEnvelope(unicodeSealed.value.bytes, {
        type: "password",
        password: "cafe\u0301-pass",
      });
      expect(openNfc.ok && openNfd.ok).toBe(true);
      if (openNfc.ok && openNfd.ok) {
        expect(dec.decode(openNfc.value.payload)).toBe("NFC-secret");
        expect(dec.decode(openNfd.value.payload)).toBe("NFD-decoy");
      }
    });

    it("supports 8-per-compartment HPKE-only, hybrid password+HPKE, and uniform failure on mismatched cred types", async () => {
      const primaryKps = Array.from({ length: 8 }, () => generateKeyPair());
      const decoyKps = Array.from({ length: 8 }, () => generateKeyPair());
      const outsider = generateKeyPair();

      // Max 8 HPKE keys on each compartment (16 distinct X25519 recipients total), HPKE-only
      const hpkeOnly = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: {
          kind: "note",
          payload: enc.encode("primary-8-hpke"),
          x25519PublicKeys: primaryKps.map((k) => k.publicKey),
        },
        decoy: {
          kind: "note",
          payload: enc.encode("decoy-8-hpke"),
          x25519PublicKeys: decoyKps.map((k) => k.publicKey),
        },
      });
      expect(hpkeOnly.ok).toBe(true);
      if (!hpkeOnly.ok) return;

      for (const idx of [0, 4, 7]) {
        const r1 = await openEnvelope(hpkeOnly.value.bytes, {
          type: "x25519",
          privateKey: primaryKps[idx]!.privateKey,
        });
        const r2 = await openEnvelope(hpkeOnly.value.bytes, {
          type: "x25519",
          privateKey: decoyKps[idx]!.privateKey,
        });
        expect(r1.ok && r2.ok).toBe(true);
        if (r1.ok && r2.ok) {
          expect(dec.decode(r1.value.payload)).toBe("primary-8-hpke");
          expect(dec.decode(r2.value.payload)).toBe("decoy-8-hpke");
        }
      }

      // Outsider X25519 key -> uniform AUTHENTICATION_FAILED
      const outRes = await openEnvelope(hpkeOnly.value.bytes, {
        type: "x25519",
        privateKey: outsider.privateKey,
      });
      expect(outRes.ok).toBe(false);
      if (!outRes.ok) {
        expect(outRes.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }

      // Trying a password on an HPKE-only v2 envelope -> runs KDF & fails uniformly
      const pwOnHpke = await openEnvelope(hpkeOnly.value.bytes, {
        type: "password",
        password: "some-guessed-password",
      });
      expect(pwOnHpke.ok).toBe(false);
      if (!pwOnHpke.ok) {
        expect(pwOnHpke.error.code).toBe("AUTHENTICATION_FAILED");
      }

      // Hybrid password + HPKE on both compartments
      const hybrid = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: {
          kind: "note",
          payload: enc.encode("hybrid-primary"),
          password: "hybrid-pw-primary",
          x25519PublicKeys: [primaryKps[0]!.publicKey],
        },
        decoy: {
          kind: "note",
          payload: enc.encode("hybrid-decoy"),
          password: "hybrid-pw-decoy",
          x25519PublicKeys: [decoyKps[0]!.publicKey],
        },
      });
      expect(hybrid.ok).toBe(true);
      if (!hybrid.ok) return;

      const h1 = await openEnvelope(hybrid.value.bytes, { type: "password", password: "hybrid-pw-primary" });
      const h2 = await openEnvelope(hybrid.value.bytes, { type: "x25519", privateKey: primaryKps[0]!.privateKey });
      const h3 = await openEnvelope(hybrid.value.bytes, { type: "password", password: "hybrid-pw-decoy" });
      const h4 = await openEnvelope(hybrid.value.bytes, { type: "x25519", privateKey: decoyKps[0]!.privateKey });
      expect(h1.ok && h2.ok && h3.ok && h4.ok).toBe(true);
      if (h1.ok && h2.ok && h3.ok && h4.ok) {
        expect(dec.decode(h1.value.payload)).toBe("hybrid-primary");
        expect(dec.decode(h2.value.payload)).toBe("hybrid-primary");
        expect(dec.decode(h3.value.payload)).toBe("hybrid-decoy");
        expect(dec.decode(h4.value.payload)).toBe("hybrid-decoy");
      }
    });
  });

  describe("Two-Stage Device Binding, Expiration Policies & Pre-Release Policy Hooks", () => {
    it("isolates device-bound primary from portable decoy and enforces DWK deletion & CMT-4 keyCommit", async () => {
      const kpPrimary = generateKeyPair();
      const kpDecoy = generateKeyPair();
      const fixedNow = 1_750_000_000_000;

      const sealed = await sealDeniableEnvelope({
        nowMs: fixedNow,
        primary: {
          kind: "note",
          payload: enc.encode("device-bound-secret"),
          x25519PublicKeys: [kpPrimary.publicKey],
          policy: {
            durationPreset: "15m",
            maxExtractions: 2,
            isDeviceBound: true,
          },
        },
        decoy: {
          kind: "note",
          payload: enc.encode("portable-decoy"),
          x25519PublicKeys: [kpDecoy.publicKey],
          policy: {
            durationPreset: "24h",
            isDeviceBound: false,
          },
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      // Only the device-bound compartment produces a DeviceKeyRegistration
      expect(sealed.value.deviceKeyRegistrations).toHaveLength(1);
      const reg = sealed.value.deviceKeyRegistrations[0]!;
      expect(reg.policyIdHex).toMatch(/^[0-9a-f]{32}$/);
      expect(reg.deviceKey.byteLength).toBe(32);
      expect(reg.expiresAtMs).toBe(fixedNow + EXPIRATION_DURATION_PRESETS_MS["15m"]);
      expect(reg.maxExtractions).toBe(2);
      expect(reg.expireOnSessionEnd).toBe(false);

      const keyMap = new Map<string, Uint8Array>([[reg.policyIdHex, new Uint8Array(reg.deviceKey)]]);
      let claimCalls = 0;

      const hooks: EnvelopePolicyHooks = {
        resolveDeviceKey: (idHex) => {
          const k = keyMap.get(idHex);
          if (!k) {
            return {
              ok: false,
              code: "ENVELOPE_EXPIRED",
              reason: "DEVICE_KEY_MISSING_OR_DELETED",
              message: "Device key deleted.",
            };
          }
          return { ok: true, deviceKey: new Uint8Array(k) };
        },
        claimPolicy: (policy) => {
          claimCalls++;
          return {
            ok: true,
            summary: {
              policyIdHex: policy.policyIdHex,
              expiresAtMs: policy.expiresAtMs,
              maxExtractions: policy.maxExtractions,
              usedExtractions: claimCalls,
              remainingExtractions:
                policy.maxExtractions > 0 ? Math.max(0, policy.maxExtractions - claimCalls) : null,
              isDeviceBound: policy.isDeviceBound,
              expireOnSessionEnd: policy.expireOnSessionEnd,
            },
          };
        },
      };

      // Opening device-bound primary with DWK present succeeds
      const open1 = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpPrimary.privateKey },
        undefined,
        undefined,
        hooks,
      );
      expect(open1.ok).toBe(true);
      if (open1.ok) {
        expect(dec.decode(open1.value.payload)).toBe("device-bound-secret");
        expect(open1.value.policy?.isDeviceBound).toBe(true);
        expect(open1.value.policy?.policyIdHex).toBe(reg.policyIdHex);
        expect(open1.value.policy?.remainingExtractions).toBe(1);
      }

      // Independent decoder agrees on device-bound compartment
      const indieBound = await independentDecodeGenvV2(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpPrimary.privateKey },
        (idHex) => keyMap.get(idHex),
      );
      expect(indieBound.isDeviceBound).toBe(true);
      expect(indieBound.policyIdHex).toBe(reg.policyIdHex);
      expect(dec.decode(indieBound.payload)).toBe("device-bound-secret");

      // Wrong 32-byte DWK fails mandatory CMT-4 keyCommit check with uniform AUTHENTICATION_FAILED!
      const wrongDwk = new Uint8Array(reg.deviceKey);
      wrongDwk[0] = wrongDwk[0]! ^ 0xff;
      const wrongDwkRes = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpPrimary.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: wrongDwk }),
          },
        },
      );
      expect(wrongDwkRes.ok).toBe(false);
      if (!wrongDwkRes.ok) {
        expect(wrongDwkRes.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }

      // Corrupted PolicyStore record propagates STORAGE_UNAVAILABLE
      const corruptStoreRes = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpPrimary.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({
              ok: false,
              code: "STORAGE_UNAVAILABLE",
              reason: "POLICY_RECORD_CORRUPTED",
              message: "Corrupted record.",
            }),
          },
        },
      );
      expect(corruptStoreRes.ok).toBe(false);
      if (!corruptStoreRes.ok) expect(corruptStoreRes.error.code).toBe("STORAGE_UNAVAILABLE");

      // Delete DWK -> device-bound primary fails closed with ENVELOPE_EXPIRED
      keyMap.delete(reg.policyIdHex);
      const afterDelete = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpPrimary.privateKey },
        undefined,
        undefined,
        hooks,
      );
      expect(afterDelete.ok).toBe(false);
      if (!afterDelete.ok) expect(afterDelete.error.code).toBe("ENVELOPE_EXPIRED");

      // Portable decoy compartment is 100% unaffected by primary DWK deletion!
      const decoyStillOpens = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kpDecoy.privateKey },
        undefined,
        { policyHooks: { nowMs: () => fixedNow + 1_000 } },
      );
      expect(decoyStillOpens.ok).toBe(true);
      if (decoyStillOpens.ok) {
        expect(dec.decode(decoyStillOpens.value.payload)).toBe("portable-decoy");
      }

      // Wrong credential NEVER invokes resolveDeviceKey or claimPolicy
      const outsider = generateKeyPair();
      let hookInvoked = false;
      const wrongCred = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: outsider.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => {
              hookInvoked = true;
              return { ok: false, code: "ENVELOPE_EXPIRED", reason: "X", message: "X" };
            },
            claimPolicy: () => {
              hookInvoked = true;
              return { ok: false, code: "ENVELOPE_EXPIRED", reason: "X", message: "X" };
            },
          },
        },
      );
      expect(wrongCred.ok).toBe(false);
      expect(hookInvoked).toBe(false);
    });

    it("enforces local wall-clock expiration without claimPolicy hook, session-only rules, and claimPolicy denial", async () => {
      const kp = generateKeyPair();
      const baseNow = 1_750_000_000_000;

      // Test all 9 duration presets
      for (const preset of Object.keys(EXPIRATION_DURATION_PRESETS_MS) as Array<
        keyof typeof EXPIRATION_DURATION_PRESETS_MS
      >) {
        const res = await sealDeniableEnvelope({
          nowMs: baseNow,
          primary: {
            kind: "note",
            payload: enc.encode(`preset-${preset}`),
            x25519PublicKeys: [kp.publicKey],
            policy: { durationPreset: preset },
          },
        });
        expect(res.ok).toBe(true);
        if (!res.ok) return;
        const expectedExp = baseNow + EXPIRATION_DURATION_PRESETS_MS[preset];

        // 1 ms before expiry -> succeeds via local wall-clock check (no claimPolicy hook)
        const before = await openEnvelope(
          res.value.bytes,
          { type: "x25519", privateKey: kp.privateKey },
          undefined,
          { policyHooks: { nowMs: () => expectedExp - 1 } },
        );
        expect(before.ok).toBe(true);

        // Exact expiry timestamp -> fails closed with ENVELOPE_EXPIRED!
        const atExpiry = await openEnvelope(
          res.value.bytes,
          { type: "x25519", privateKey: kp.privateKey },
          undefined,
          { policyHooks: { nowMs: () => expectedExp } },
        );
        expect(atExpiry.ok).toBe(false);
        if (!atExpiry.ok) expect(atExpiry.error.code).toBe("ENVELOPE_EXPIRED");
      }

      // session-only implies isDeviceBound: true
      const sessionSealed = await sealDeniableEnvelope({
        nowMs: baseNow,
        primary: {
          kind: "note",
          payload: enc.encode("volatile-session-secret"),
          x25519PublicKeys: [kp.publicKey],
          policy: { expireOnSessionEnd: true, maxExtractions: 1 },
        },
      });
      expect(sessionSealed.ok).toBe(true);
      if (!sessionSealed.ok) return;
      expect(sessionSealed.value.deviceKeyRegistrations).toHaveLength(1);
      expect(sessionSealed.value.deviceKeyRegistrations[0]!.expireOnSessionEnd).toBe(true);

      // Explicitly forbidding isDeviceBound while setting expireOnSessionEnd fails closed
      const badSession = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("bad"),
          x25519PublicKeys: [kp.publicKey],
          policy: { isDeviceBound: false, expireOnSessionEnd: true },
        },
      });
      expect(badSession.ok).toBe(false);

      // Past UTC timestamp fails closed at seal time
      const pastTs = await sealDeniableEnvelope({
        nowMs: baseNow,
        primary: {
          kind: "note",
          payload: enc.encode("past"),
          x25519PublicKeys: [kp.publicKey],
          policy: { expiresAtMs: baseNow - 1 },
        },
      });
      expect(pastTs.ok).toBe(false);

      // claimPolicy denial prevents plaintext release & returns exact policy error
      const reg = sessionSealed.value.deviceKeyRegistrations[0]!;
      const deniedByClaim = await openEnvelope(
        sessionSealed.value.bytes,
        { type: "x25519", privateKey: kp.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: new Uint8Array(reg.deviceKey) }),
            claimPolicy: () => ({
              ok: false,
              code: "ENVELOPE_EXPIRED",
              reason: "EXTRACTION_LIMIT_REACHED",
              message: "Single-use limit reached.",
            }),
          },
        },
      );
      expect(deniedByClaim.ok).toBe(false);
      if (!deniedByClaim.ok) {
        expect(deniedByClaim.error.code).toBe("ENVELOPE_EXPIRED");
        expect(deniedByClaim.error.reason).toBe("EXTRACTION_LIMIT_REACHED");
      }

      // Throwing claimPolicy hook fails closed with STORAGE_UNAVAILABLE
      const threwClaim = await openEnvelope(
        sessionSealed.value.bytes,
        { type: "x25519", privateKey: kp.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: new Uint8Array(reg.deviceKey) }),
            claimPolicy: () => {
              throw new Error("QuotaExceededError");
            },
          },
        },
      );
      expect(threwClaim.ok).toBe(false);
      if (!threwClaim.ok) expect(threwClaim.error.code).toBe("STORAGE_UNAVAILABLE");
    });

    it("RT-10: openDeniableEnvelope wipes returned lookup.deviceKey bytes in finally on success, keyCommit failure, and malformed key", async () => {
      const kp = generateKeyPair();
      const sealed = await sealDeniableEnvelope({
        primary: {
          kind: "note",
          payload: enc.encode("RT-10 device key zeroization payload"),
          filename: "rt10.txt",
          mimeType: "text/plain",
          x25519PublicKeys: [kp.publicKey],
          policy: { isDeviceBound: true },
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;
      const reg = sealed.value.deviceKeyRegistrations[0]!;
      expect(reg.deviceKey.some((b) => b !== 0)).toBe(true);

      // 1. Happy path: returned lookup.deviceKey MUST be wiped to all zeros in finally!
      const goodDwkCopy = new Uint8Array(reg.deviceKey);
      const okRes = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kp.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: goodDwkCopy }),
          },
        },
      );
      expect(okRes.ok).toBe(true);
      if (okRes.ok) {
        expect(dec.decode(okRes.value.payload)).toBe("RT-10 device key zeroization payload");
      }
      expect(goodDwkCopy.every((b) => b === 0)).toBe(true);

      // 2. keyCommit failure with wrong 32-byte DWK -> returned lookup.deviceKey MUST be wiped in finally!
      const wrongDwkCopy = new Uint8Array(reg.deviceKey);
      wrongDwkCopy[0] = wrongDwkCopy[0]! ^ 0xff;
      const badCommitRes = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kp.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: wrongDwkCopy }),
          },
        },
      );
      expect(badCommitRes.ok).toBe(false);
      if (!badCommitRes.ok) {
        expect(badCommitRes.error.code).toBe("AUTHENTICATION_FAILED");
      }
      expect(wrongDwkCopy.every((b) => b === 0)).toBe(true);

      // 3. Malformed-length DWK -> fails closed POLICY_RECORD_CORRUPTED & STILL wiped in finally!
      const malformedDwk = new Uint8Array(16).fill(0x5c);
      const malformedRes = await openEnvelope(
        sealed.value.bytes,
        { type: "x25519", privateKey: kp.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: malformedDwk }),
          },
        },
      );
      expect(malformedRes.ok).toBe(false);
      if (!malformedRes.ok) {
        expect(malformedRes.error.code).toBe("STORAGE_UNAVAILABLE");
        expect(malformedRes.error.reason).toBe("POLICY_RECORD_CORRUPTED");
      }
      expect(malformedDwk.every((b) => b === 0)).toBe(true);
    });
  });

  describe("Multi-Match Fail-Closed, Key-Commitment & Crafted Inner-Header Invariants", () => {
    /**
     * Helper to assemble a structurally valid raw GENV v2 envelope for testing
     * adversarial edge cases that honest `sealDeniableEnvelope` refuses to emit.
     */
    async function buildCraftedV2(opts: {
      readonly aead?: "aes-256-gcm" | "xchacha20-poly1305";
      readonly hpkeSlotsPerCompartment: number;
      readonly buildSlotWraps: (
        headerBase: Uint8Array,
        sharedArgon2: Uint8Array,
        c: 0 | 1,
      ) => Promise<{
        wrapNonce: Uint8Array;
        wrappedPw: Uint8Array;
        hpkeSlots: Array<{ enc: Uint8Array; ciphertext: Uint8Array }>;
        stageKey: Uint8Array;
        deviceKeyId: Uint8Array;
        localDwk?: Uint8Array;
        innerStream: Uint8Array;
        corruptCommit?: boolean;
      }>;
    }): Promise<Uint8Array> {
      const aead = opts.aead ?? "aes-256-gcm";
      const H = opts.hpkeSlotsPerCompartment;
      const slotCap = 512;
      const S = GENV_V2_PW_WRAP_BYTES + H * GENV_V2_HPKE_SLOT_BYTES;
      const pubEnd = GENV_V2_HEADER_BASE_BYTES + GENV_V2_SHARED_ARGON2_BYTES + 2 * S;
      const C_wire = slotCap + AEAD_TAG_BYTES;
      const out = new Uint8Array(pubEnd + 2 * KEY_COMMIT_BYTES + 2 * C_wire);

      const headerBase = out.subarray(0, 32);
      headerBase.set([0x47, 0x45, 0x4e, 0x56, 0x02, aead === "aes-256-gcm" ? 0x02 : 0x01, 0x00, 16], 0);
      headerBase.set(randomBytes(16), 8);
      writeU32BE(headerBase, 24, slotCap);
      headerBase[28] = H;

      const sharedArgon2 = out.subarray(32, 57);
      writeU32BE(sharedArgon2, 0, 19_456);
      writeU32BE(sharedArgon2, 4, 2);
      sharedArgon2[8] = 1;
      sharedArgon2.set(randomBytes(16), 9);

      const built: Array<Awaited<ReturnType<typeof opts.buildSlotWraps>>> = [];
      for (const c of [0, 1] as const) {
        const res = await opts.buildSlotWraps(headerBase, sharedArgon2, c);
        built.push(res);
        const slotBase = 57 + c * S;
        out.set(res.wrapNonce, slotBase);
        out.set(res.wrappedPw, slotBase + 24);
        for (let j = 0; j < H; j++) {
          const hpkeOff = slotBase + 88 + j * 96;
          out.set(res.hpkeSlots[j]!.enc, hpkeOff);
          out.set(res.hpkeSlots[j]!.ciphertext, hpkeOff + 32);
        }
      }

      const headerHash = sha256(out.subarray(0, pubEnd));
      for (const c of [0, 1] as const) {
        const b = built[c]!;
        const fk = b.localDwk
          ? deriveV2DeviceBoundFk(b.stageKey, b.localDwk, headerHash, c)
          : b.stageKey;
        const sub = deriveV2CompartmentSubkeys(fk, headerHash, aead, c);
        const commit = new Uint8Array(sub.keyCommit);
        if (b.corruptCommit) commit[0] = commit[0]! ^ 0xff;
        out.set(commit, pubEnd + c * 32);

        const nonce = buildV2ChunkNonce(sub.noncePrefix, c, 0, true);
        const aad = buildV2ChunkAad(headerHash, c, 0, true, slotCap);
        const ct = await aeadEncrypt(aead, sub.payloadKey, nonce, b.innerStream, aad);
        if (!ct.ok) throw new Error("aeadEncrypt failed in test fixture");
        out.set(ct.value, pubEnd + 64 + c * C_wire);
      }

      return out;
    }

    it("fails closed with uniform AUTHENTICATION_FAILED when > 1 compartment or > 1 HPKE slot yields distinct secrets", async () => {
      const alice = generateKeyPair();

      // 1. Both Compartment 0 and Compartment 1 unwrap for Alice's X25519 key!
      const dualCompMatch = await buildCraftedV2({
        hpkeSlotsPerCompartment: 1,
        buildSlotWraps: async (headerBase, sharedArgon2, c) => {
          const stageKey = randomBytes(32);
          const deviceKeyId = new Uint8Array(16);
          const secret48 = new Uint8Array(48);
          secret48.set(stageKey, 0);
          const aad = buildV2HpkeWrapAad(headerBase, sharedArgon2, c);
          const sealed = hpkeSealBase(alice.publicKey, V2_HPKE_INFO[c], aad, secret48);
          if (!sealed.ok) throw new Error("hpkeSealBase failed");
          const innerStream = new Uint8Array(512);
          return {
            wrapNonce: randomBytes(24),
            wrappedPw: randomBytes(64),
            hpkeSlots: [sealed.value],
            stageKey,
            deviceKeyId,
            innerStream,
          };
        },
      });
      const r1 = await openEnvelope(dualCompMatch, { type: "x25519", privateKey: alice.privateKey });
      expect(r1.ok).toBe(false);
      if (!r1.ok) {
        expect(r1.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }

      // 2. Two HPKE slots inside Compartment 0 unwrap for Alice with DISTINCT stageKeys!
      const distinctSlotsSameComp = await buildCraftedV2({
        hpkeSlotsPerCompartment: 2,
        buildSlotWraps: async (headerBase, sharedArgon2, c) => {
          const stageKeyA = randomBytes(32);
          const stageKeyB = new Uint8Array(stageKeyA);
          stageKeyB[0] = stageKeyA[0]! ^ 0xff;
          const deviceKeyId = new Uint8Array(16);
          const aad = buildV2HpkeWrapAad(headerBase, sharedArgon2, c);
          if (c === 0) {
            const secA = new Uint8Array(48);
            secA.set(stageKeyA, 0);
            const secB = new Uint8Array(48);
            secB.set(stageKeyB, 0);
            const sA = hpkeSealBase(alice.publicKey, V2_HPKE_INFO[0], aad, secA);
            const sB = hpkeSealBase(alice.publicKey, V2_HPKE_INFO[0], aad, secB);
            if (!sA.ok || !sB.ok) throw new Error("hpkeSealBase failed");
            return {
              wrapNonce: randomBytes(24),
              wrappedPw: randomBytes(64),
              hpkeSlots: [sA.value, sB.value],
              stageKey: stageKeyA,
              deviceKeyId,
              innerStream: new Uint8Array(512),
            };
          }
          return {
            wrapNonce: randomBytes(24),
            wrappedPw: randomBytes(64),
            hpkeSlots: [
              { enc: generateKeyPair().publicKey, ciphertext: randomBytes(64) },
              { enc: generateKeyPair().publicKey, ciphertext: randomBytes(64) },
            ],
            stageKey: stageKeyA,
            deviceKeyId,
            innerStream: new Uint8Array(512),
          };
        },
      });
      const r2 = await openEnvelope(distinctSlotsSameComp, {
        type: "x25519",
        privateKey: alice.privateKey,
      });
      expect(r2.ok).toBe(false);
      if (!r2.ok) {
        expect(r2.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }

      // 3. Same password unwraps BOTH Compartment 0 and Compartment 1!
      const { deriveArgon2id } = await import("../src/crypto/index.js");
      const dualPwMatch = await buildCraftedV2({
        hpkeSlotsPerCompartment: 0,
        buildSlotWraps: async (headerBase, sharedArgon2, c) => {
          const salt = sharedArgon2.subarray(9, 25);
          const kekRes = await deriveArgon2id(enc.encode("dup-pw-both"), salt, {
            memoryKiB: 19_456,
            iterations: 2,
            parallelism: 1,
          });
          if (!kekRes.ok) throw new Error("argon2 failed");
          const slotKek = deriveV2SlotKek(kekRes.value, headerBase, c);
          const wrapNonce = randomBytes(24);
          const aad = buildV2PasswordWrapAad(headerBase, sharedArgon2, c, wrapNonce);
          const stageKey = randomBytes(32);
          const secret48 = new Uint8Array(48);
          secret48.set(stageKey, 0);
          const wrapped = await aeadEncrypt("aes-256-gcm", slotKek, wrapNonce.subarray(0, 12), secret48, aad);
          if (!wrapped.ok) throw new Error("wrap failed");
          return {
            wrapNonce,
            wrappedPw: wrapped.value,
            hpkeSlots: [],
            stageKey,
            deviceKeyId: new Uint8Array(16),
            innerStream: new Uint8Array(512),
          };
        },
      });
      const r3 = await openEnvelope(dualPwMatch, { type: "password", password: "dup-pw-both" });
      expect(r3.ok).toBe(false);
      if (!r3.ok) {
        expect(r3.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }
    });

    it("rejects forged innerHeader v2 deviceKeyId/policyId mismatch and corrupted keyCommit", async () => {
      const alice = generateKeyPair();
      const dwk = randomBytes(32);
      const slotDeviceId = randomBytes(16);
      slotDeviceId[0] = slotDeviceId[0]! | 1;
      const mismatchedPolicyId = new Uint8Array(slotDeviceId);
      mismatchedPolicyId[0] = mismatchedPolicyId[0]! ^ 0xff;

      // Case A: device-bound slot where innerHeader.policyId != slot.deviceKeyId -> MALFORMED_ENVELOPE
      const idMismatchEnv = await buildCraftedV2({
        hpkeSlotsPerCompartment: 1,
        buildSlotWraps: async (headerBase, sharedArgon2, c) => {
          const stageKey = randomBytes(32);
          if (c === 0) {
            const secret48 = new Uint8Array(48);
            secret48.set(stageKey, 0);
            secret48.set(slotDeviceId, 32);
            const aad = buildV2HpkeWrapAad(headerBase, sharedArgon2, 0);
            const s = hpkeSealBase(alice.publicKey, V2_HPKE_INFO[0], aad, secret48);
            if (!s.ok) throw new Error("hpke failed");
            const ih = encodeInnerHeaderV2({
              kind: "note",
              policyFlags: POLICY_FLAGS.IS_DEVICE_BOUND,
              policyId: mismatchedPolicyId,
              expiresAtMs: 0,
              maxExtractions: 0,
              filename: "",
              mimeType: "",
              payloadLength: 2,
              paddingLength: 512 - 47 - 2,
            });
            if (!ih.ok) throw new Error("ih failed");
            const innerStream = new Uint8Array(512);
            innerStream.set(ih.value, 0);
            innerStream.set(enc.encode("hi"), ih.value.byteLength);
            return {
              wrapNonce: randomBytes(24),
              wrappedPw: randomBytes(64),
              hpkeSlots: [s.value],
              stageKey,
              deviceKeyId: slotDeviceId,
              localDwk: dwk,
              innerStream,
            };
          }
          return {
            wrapNonce: randomBytes(24),
            wrappedPw: randomBytes(64),
            hpkeSlots: [{ enc: generateKeyPair().publicKey, ciphertext: randomBytes(64) }],
            stageKey,
            deviceKeyId: new Uint8Array(16),
            innerStream: new Uint8Array(512),
          };
        },
      });
      const mismatchRes = await openEnvelope(
        idMismatchEnv,
        { type: "x25519", privateKey: alice.privateKey },
        undefined,
        {
          policyHooks: {
            resolveDeviceKey: () => ({ ok: true, deviceKey: dwk }),
          },
        },
      );
      expect(mismatchRes.ok).toBe(false);
      if (!mismatchRes.ok) expect(mismatchRes.error.code).toBe("MALFORMED_ENVELOPE");

      // Case B: Portable slot with corrupted keyCommit[c] -> uniform AUTHENTICATION_FAILED
      const badCommitEnv = await buildCraftedV2({
        hpkeSlotsPerCompartment: 1,
        buildSlotWraps: async (headerBase, sharedArgon2, c) => {
          const stageKey = randomBytes(32);
          if (c === 0) {
            const secret48 = new Uint8Array(48);
            secret48.set(stageKey, 0);
            const aad = buildV2HpkeWrapAad(headerBase, sharedArgon2, 0);
            const s = hpkeSealBase(alice.publicKey, V2_HPKE_INFO[0], aad, secret48);
            if (!s.ok) throw new Error("hpke failed");
            return {
              wrapNonce: randomBytes(24),
              wrappedPw: randomBytes(64),
              hpkeSlots: [s.value],
              stageKey,
              deviceKeyId: new Uint8Array(16),
              innerStream: new Uint8Array(512),
              corruptCommit: true,
            };
          }
          return {
            wrapNonce: randomBytes(24),
            wrappedPw: randomBytes(64),
            hpkeSlots: [{ enc: generateKeyPair().publicKey, ciphertext: randomBytes(64) }],
            stageKey,
            deviceKeyId: new Uint8Array(16),
            innerStream: new Uint8Array(512),
          };
        },
      });
      const badCommitRes = await openEnvelope(badCommitEnv, {
        type: "x25519",
        privateKey: alice.privateKey,
      });
      expect(badCommitRes.ok).toBe(false);
      if (!badCommitRes.ok) {
        expect(badCommitRes.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }
    });
  });

  describe("Exhaustive Bit-Flip Tamper & Pre-KDF Framing Matrix", () => {
    it("rejects single-bit flips in every section of a GENV v2 envelope with zero plaintext release", async () => {
      const kp1 = generateKeyPair();
      const kp2 = generateKeyPair();
      const sealed = await sealDeniableEnvelope({
        aead: "aes-256-gcm",
        chunkSizeExp: 14,
        primary: {
          kind: "note",
          payload: enc.encode("primary-tamper-target"),
          x25519PublicKeys: [kp1.publicKey],
        },
        decoy: {
          kind: "note",
          payload: enc.encode("decoy-tamper-target"),
          x25519PublicKeys: [kp2.publicKey],
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;
      const base = sealed.value.bytes;
      const S = GENV_V2_PW_WRAP_BYTES + GENV_V2_HPKE_SLOT_BYTES;
      const pubEnd = 57 + 2 * S;

      // Offsets spanning: fileId, sharedSalt, slotWrap[0] pwNonce/pwCt/hpkeEnc/hpkeCt,
      // slotWrap[1] pwNonce/pwCt/hpkeEnc/hpkeCt, keyCommit[0], keyCommit[1],
      // compartment 0 body, compartment 1 body
      const tamperOffsets = [
        10, // headerBase.fileId
        45, // sharedArgon2.sharedSalt
        57 + 5, // slotWrap[0].wrapNonce
        57 + 40, // slotWrap[0].wrappedSlotSecret
        57 + 88 + 10, // slotWrap[0].hpke[0].enc
        57 + 88 + 50, // slotWrap[0].hpke[0].wrappedSlotSecret
        57 + S + 5, // slotWrap[1].wrapNonce
        57 + S + 40, // slotWrap[1].wrappedSlotSecret
        57 + S + 88 + 10, // slotWrap[1].hpke[0].enc
        57 + S + 88 + 50, // slotWrap[1].hpke[0].wrappedSlotSecret
        pubEnd + 10, // keyCommit[0]
        pubEnd + 42, // keyCommit[1]
        pubEnd + 64 + 10, // compartment 0 chunk 0 body
        base.length - 1, // compartment 1 final chunk tag
      ];

      for (const offset of tamperOffsets) {
        const tampered = new Uint8Array(base);
        tampered[offset] = tampered[offset]! ^ 0x01;

        const r1 = await openEnvelope(tampered, { type: "x25519", privateKey: kp1.privateKey });
        const r2 = await openEnvelope(tampered, { type: "x25519", privateKey: kp2.privateKey });
        // Note: tampering keyCommit[c] or stream[c] invalidates compartment c (and tampering
        // anything in publicHeader invalidates BOTH compartments via headerHash!).
        if (offset < pubEnd) {
          expect(r1.ok, `publicHeader bit-flip @${offset} must reject primary`).toBe(false);
          expect(r2.ok, `publicHeader bit-flip @${offset} must reject decoy`).toBe(false);
        } else {
          // At least the affected compartment must reject with AUTHENTICATION_FAILED
          expect(r1.ok && r2.ok, `body/commit bit-flip @${offset} must reject affected compartment`).toBe(
            false,
          );
          if (!r1.ok) expect(r1.error.code).toBe("AUTHENTICATION_FAILED");
          if (!r2.ok) expect(r2.error.code).toBe("AUTHENTICATION_FAILED");
        }
      }
    });

    it("rejects malformed/unsupported/DoS GENV v2 framing pre-KDF (< 5 ms, 0 Argon2id calls)", async () => {
      const sealed = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: { kind: "note", payload: enc.encode("pre-kdf-check"), password: "pre-kdf-password" },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;
      const valid = sealed.value.bytes;

      const assertPreKdfReject = async (buf: Uint8Array, expectedCode: string, label: string) => {
        let progressCalls = 0;
        const t0 = performance.now();
        const res = await openEnvelope(
          buf,
          { type: "password", password: "pre-kdf-password" },
          () => {
            progressCalls++;
          },
        );
        const elapsed = performance.now() - t0;
        expect(res.ok, label).toBe(false);
        if (!res.ok) expect(res.error.code, label).toBe(expectedCode);
        expect(progressCalls, `${label} must not invoke Argon2id`).toBe(0);
        expect(elapsed, `${label} must reject in < 5 ms`).toBeLessThan(5);
      };

      // Non-Uint8Array & SharedArrayBuffer -> UNSUPPORTED_FORMAT
      const badType = await openEnvelope("not-bytes" as unknown as Uint8Array, {
        type: "password",
        password: "pw",
      });
      expect(badType.ok).toBe(false);
      if (!badType.ok) expect(badType.error.code).toBe("UNSUPPORTED_FORMAT");

      const sabView = new Uint8Array(new SharedArrayBuffer(valid.length));
      sabView.set(valid);
      const sabInsp = inspectEnvelope(sabView);
      const sabOpen = await openEnvelope(sabView, { type: "password", password: "pw" });
      expect(sabInsp.ok).toBe(false);
      expect(sabOpen.ok).toBe(false);
      if (!sabInsp.ok) expect(sabInsp.error.code).toBe("UNSUPPORTED_FORMAT");
      if (!sabOpen.ok) expect(sabOpen.error.code).toBe("UNSUPPORTED_FORMAT");

      // Bad magic -> UNSUPPORTED_FORMAT
      const badMagic = new Uint8Array(valid);
      badMagic[0] = 0x00;
      await assertPreKdfReject(badMagic, "UNSUPPORTED_FORMAT", "bad magic");

      // Unknown version 0x03 -> UNSUPPORTED_VERSION
      const v3 = new Uint8Array(valid);
      v3[4] = 0x03;
      await assertPreKdfReject(v3, "UNSUPPORTED_VERSION", "version 3");

      // Unknown aeadId -> UNSUPPORTED_VERSION
      const badAead = new Uint8Array(valid);
      badAead[5] = 0x09;
      await assertPreKdfReject(badAead, "UNSUPPORTED_VERSION", "unknown aeadId");

      // Non-zero flags -> UNSUPPORTED_VERSION
      const badFlags = new Uint8Array(valid);
      badFlags[6] = 0x01;
      await assertPreKdfReject(badFlags, "UNSUPPORTED_VERSION", "non-zero v2 flags");

      // Non-zero reserved byte -> UNSUPPORTED_VERSION
      const badRes = new Uint8Array(valid);
      badRes[31] = 0x01;
      await assertPreKdfReject(badRes, "UNSUPPORTED_VERSION", "non-zero v2 reserved");

      // Out-of-range chunkSizeExp -> MALFORMED_ENVELOPE
      const badExp = new Uint8Array(valid);
      badExp[7] = 21;
      await assertPreKdfReject(badExp, "MALFORMED_ENVELOPE", "chunkSizeExp 21");

      // Out-of-range slotCapacityBytes (< 512) -> MALFORMED_ENVELOPE
      const smallCap = new Uint8Array(valid);
      writeU32BE(smallCap, 24, 256);
      await assertPreKdfReject(smallCap, "MALFORMED_ENVELOPE", "slotCapacityBytes 256");

      // Out-of-range H (> 8) -> MALFORMED_ENVELOPE
      const badH = new Uint8Array(valid);
      badH[28] = 9;
      await assertPreKdfReject(badH, "MALFORMED_ENVELOPE", "hpkeSlotsPerCompartment 9");

      // Argon2id DoS work product (m=131072, t=4 -> 524288 > 393216) -> RESOURCE_LIMIT
      const dosKdf = new Uint8Array(valid);
      writeU32BE(dosKdf, 32, 131_072);
      writeU32BE(dosKdf, 36, 4);
      await assertPreKdfReject(dosKdf, "RESOURCE_LIMIT", "Argon2id DoS m*t > 393216");

      // Argon2id below floor (m=8192) -> MALFORMED_ENVELOPE
      const weakKdf = new Uint8Array(valid);
      writeU32BE(weakKdf, 32, 8_192);
      await assertPreKdfReject(weakKdf, "MALFORMED_ENVELOPE", "Argon2id below 19 MiB floor");

      // Truncated by 1 byte -> MALFORMED_ENVELOPE
      await assertPreKdfReject(valid.subarray(0, valid.length - 1), "MALFORMED_ENVELOPE", "truncated -1 B");

      // Extended by 1 byte -> MALFORMED_ENVELOPE
      const ext = new Uint8Array(valid.length + 1);
      ext.set(valid, 0);
      await assertPreKdfReject(ext, "MALFORMED_ENVELOPE", "trailing +1 B");

      // Oversized > GENV_V2_MAX_ENVELOPE_BYTES -> RESOURCE_LIMIT
      const huge = new Uint8Array(GENV_V2_MAX_ENVELOPE_BYTES + 1);
      huge.set(valid.subarray(0, 64), 0);
      const hugeInsp = inspectEnvelope(huge);
      expect(hugeInsp.ok).toBe(false);
      if (!hugeInsp.ok) expect(hugeInsp.error.code).toBe("RESOURCE_LIMIT");
    });

    it("MEDIUM-2 / LOW-1: validates policyHooks before passwordUtf8 allocation and wipes policy secrets on prepareCompartment error paths", async () => {
      const kp = generateKeyPair();
      const sealed = await sealDeniableEnvelope({
        kdfPreset: "mobile-tor",
        primary: {
          kind: "note",
          payload: enc.encode("zeroize-ordering-check"),
          x25519PublicKeys: [kp.publicKey],
        },
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      // 1. Invalid policyHooks (direct or via options) MUST fail BEFORE validatePasswordBytes allocates passwordUtf8.
      // Passing an empty password proves policyHooks validation ran first (STORAGE_UNAVAILABLE vs INVALID_KEY).
      const badDirect = await openEnvelope(
        sealed.value.bytes,
        { type: "password", password: "" },
        undefined,
        { policyHooks: null as unknown as EnvelopePolicyHooks },
      );
      expect(badDirect.ok).toBe(false);
      if (!badDirect.ok) {
        expect(badDirect.error.code).toBe("STORAGE_UNAVAILABLE");
        expect(badDirect.error.reason).toBe("POLICY_HOOK_FAILED");
      }

      // 2. prepareCompartment error path AFTER resolveCompartmentPolicy wipes 16-byte policyId/deviceKeyId and 32-byte localDwk.
      const fillSpy = vi.spyOn(Uint8Array.prototype, "fill");
      try {
        const failedSeal = await sealDeniableEnvelope({
          primary: {
            kind: "note",
            payload: new Uint8Array([0xff, 0xfe]), // invalid UTF-8 triggers error AFTER policy resolution
            x25519PublicKeys: [kp.publicKey],
            policy: { isDeviceBound: true },
          },
        });
        expect(failedSeal.ok).toBe(false);
        if (!failedSeal.ok) {
          expect(failedSeal.error.code).toBe("MALFORMED_PAYLOAD");
          expect(failedSeal.error.reason).toBe("INVALID_NOTE_UTF8");
        }

        const zeroWiped16Count = fillSpy.mock.calls.filter((args, idx) => {
          const inst = fillSpy.mock.instances[idx];
          return args[0] === 0 && inst instanceof Uint8Array && inst.byteLength === 16;
        }).length;
        const zeroWiped32 = fillSpy.mock.calls.some((args, idx) => {
          const inst = fillSpy.mock.instances[idx];
          return args[0] === 0 && inst instanceof Uint8Array && inst.byteLength === 32;
        });
        expect(zeroWiped16Count).toBeGreaterThanOrEqual(2); // policyId & deviceKeyId
        expect(zeroWiped32).toBe(true); // localDwk
      } finally {
        fillSpy.mockRestore();
      }
    });
  });
});
