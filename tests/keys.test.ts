import { describe, it, expect, vi } from "vitest";
import { createHash } from "node:crypto";
import {
  PASSPHRASE_WORDLIST,
  generatePassphrase,
  estimatePasswordStrength,
  encodeBech32m,
  encodeBech32mWords,
  decodeBech32m,
  decodeBech32mRaw,
  computeKeyFingerprint,
  generateKeyPair,
  parsePublicKey,
  parsePrivateKey,
  exportEncryptedKeyBackup,
  importEncryptedKeyBackup,
} from "../src/crypto/index.js";
import { GEKB_V1_BYTES } from "../src/shared/index.js";

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe("Keys, BIP-350 Bech32m, Fingerprints, Passphrases, and GEKB v1 Backup", () => {
  describe("Strict BIP-350 Bech32m Codec", () => {
    it("accepts all official BIP-350 valid Bech32m test vectors", () => {
      const validVectors = [
        "A1LQFN3A",
        "a1lqfn3a",
        "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
        "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        "?1v759aa",
      ];

      for (const vec of validVectors) {
        const res = decodeBech32mRaw(vec);
        expect(res.ok, `Expected valid BIP-350 Bech32m: ${vec}`).toBe(true);
        if (res.ok) {
          const reEncoded = encodeBech32mWords(res.value.hrp, res.value.words);
          expect(reEncoded).toBe(vec.toLowerCase());
        }
      }
    });

    it("rejects all official BIP-350 invalid vectors, Bech32 v1 strings, mixed case, and non-zero padding", () => {
      const invalidVectors = [
        "\x201xj0phk", // HRP char out of range (0x20)
        "\x7f1g6xzxy", // HRP char out of range (0x7F)
        "\x801vctc34", // HRP char out of range (0x80)
        "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4", // > 90 chars
        "qyrz8wqd2c9m", // no separator
        "1qyrz8wqd2c9m", // empty HRP
        "y1b0jsk6g", // invalid data char 'b'
        "lt1igcx5c0", // invalid data char 'i'
        "in1muywd", // checksum too short
        "mm1crxm3i", // invalid checksum char 'i'
        "au1s5cgom", // invalid checksum char 'o'
        "M1VUXWEZ", // checksum calculated with uppercase HRP
        "16plkw9", // empty HRP
        "1p2gdwpf", // empty HRP
        // Valid Bech32 v1 (constant 1) MUST be rejected by strict Bech32m decoder:
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        // Mixed case MUST be rejected:
        "A1lqfn3a",
        "Split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
      ];

      for (const vec of invalidVectors) {
        const res = decodeBech32mRaw(vec);
        expect(res.ok, `Expected invalid Bech32m: ${JSON.stringify(vec)}`).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");
      }

      // Non-zero trailing padding bits: 33 bytes = 264 bits -> 53 5-bit words (1 trailing pad bit).
      // Setting the LSB of word[52] creates a valid Bech32m checksum with non-zero padding!
      const kp = generateKeyPair();
      const raw = decodeBech32mRaw(kp.publicKeyEncoded);
      expect(raw.ok).toBe(true);
      if (!raw.ok) return;
      const badWords = new Uint8Array(raw.value.words);
      badWords[badWords.length - 1] = badWords[badWords.length - 1]! ^ 0x01;
      const nonZeroPadStr = encodeBech32mWords("gepub", badWords);

      // Raw 5-bit Bech32m checksum passes, but 8-bit byte decode MUST reject non-zero padding!
      expect(decodeBech32mRaw(nonZeroPadStr).ok).toBe(true);
      const byteDecode = decodeBech32m(nonZeroPadStr);
      expect(byteDecode.ok).toBe(false);
      if (!byteDecode.ok) {
        expect(byteDecode.error.code).toBe("INVALID_KEY");
        expect(byteDecode.error.reason).toBe("BECH32M_INVALID_PADDING");
      }
    });
  });

  describe("X25519 Key Pairs, Parsing, and Fingerprints", () => {
    it("generates valid key pairs and round-trips gepub1 / gesec1 (lowercase and uppercase)", () => {
      const kp = generateKeyPair();
      expect(kp.publicKey.length).toBe(32);
      expect(kp.privateKey.length).toBe(32);
      expect(kp.publicKeyEncoded.startsWith("gepub1")).toBe(true);
      expect(kp.privateKeyEncoded.startsWith("gesec1")).toBe(true);
      expect(kp.publicKeyEncoded.length).toBe(65);
      expect(kp.privateKeyEncoded.length).toBe(65);
      expect(kp.fingerprint).toMatch(/^([0-9A-F]{4}-){7}[0-9A-F]{4}$/);

      // Independent fingerprint check using Node OpenSSL SHA-256.
      const independentDigest = createHash("sha256")
        .update(Buffer.from("GhostEnvelope-v1-KeyFingerprint\0", "utf8"))
        .update(Buffer.of(0x01))
        .update(kp.publicKey)
        .digest();
      const expectedFp = Array.from({ length: 8 }, (_, idx) =>
        independentDigest.subarray(idx * 2, idx * 2 + 2).toString("hex").toUpperCase(),
      ).join("-");
      expect(kp.fingerprint).toBe(expectedFp);
      expect(computeKeyFingerprint(kp.publicKey)).toBe(expectedFp);

      // Lowercase and uppercase Bech32m parse cleanly (and reject mixed case).
      const pubLower = parsePublicKey(kp.publicKeyEncoded);
      const pubUpper = parsePublicKey(kp.publicKeyEncoded.toUpperCase());
      expect(pubLower.ok && pubUpper.ok).toBe(true);
      if (pubLower.ok && pubUpper.ok) {
        expect(pubLower.value.fingerprint).toBe(kp.fingerprint);
        expect(pubUpper.value.fingerprint).toBe(kp.fingerprint);
        expect(pubUpper.value.encoded).toBe(kp.publicKeyEncoded);
      }

      const secLower = parsePrivateKey(kp.privateKeyEncoded);
      const secUpper = parsePrivateKey(kp.privateKeyEncoded.toUpperCase());
      expect(secLower.ok && secUpper.ok).toBe(true);
      if (secLower.ok && secUpper.ok) {
        expect(secLower.value.publicKeyEncoded).toBe(kp.publicKeyEncoded);
        expect(secUpper.value.fingerprint).toBe(kp.fingerprint);
      }

      // Mixed case rejected.
      const mixed = kp.publicKeyEncoded[0]!.toUpperCase() + kp.publicKeyEncoded.slice(1);
      expect(parsePublicKey(mixed).ok).toBe(false);
    });

    it("rejects wrong HRP, wrong length, unsupported version, all-zero private key, and small-order public keys", () => {
      const kp = generateKeyPair();

      // Swapped HRPs.
      const pubFromSec = parsePublicKey(kp.privateKeyEncoded);
      expect(pubFromSec.ok).toBe(false);
      if (!pubFromSec.ok) expect(pubFromSec.error.code).toBe("INVALID_KEY");

      const secFromPub = parsePrivateKey(kp.publicKeyEncoded);
      expect(secFromPub.ok).toBe(false);
      if (!secFromPub.ok) expect(secFromPub.error.code).toBe("INVALID_KEY");

      // Wrong payload length (32 bytes instead of 33).
      const shortPub = encodeBech32m("gepub", new Uint8Array(32).fill(9));
      const shortRes = parsePublicKey(shortPub);
      expect(shortRes.ok).toBe(false);
      if (!shortRes.ok) expect(shortRes.error.code).toBe("INVALID_KEY");

      // Unsupported version byte 0x02.
      const v2Data = new Uint8Array(33);
      v2Data[0] = 0x02;
      v2Data.set(kp.publicKey, 1);
      const v2Pub = encodeBech32m("gepub", v2Data);
      const v2Res = parsePublicKey(v2Pub);
      expect(v2Res.ok).toBe(false);
      if (!v2Res.ok) expect(v2Res.error.code).toBe("UNSUPPORTED_VERSION");

      // All-zero private key rejected.
      const zeroSecData = new Uint8Array(33);
      zeroSecData[0] = 0x01;
      const zeroSec = encodeBech32m("gesec", zeroSecData);
      const zeroSecRes = parsePrivateKey(zeroSec);
      expect(zeroSecRes.ok).toBe(false);
      if (!zeroSecRes.ok) expect(zeroSecRes.error.code).toBe("INVALID_KEY");

      // Small-order & non-canonical public keys encoded in valid Bech32m rejected.
      const badPks = [
        new Uint8Array(32), // all-zero
        hexToBytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hexToBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // p
      ];
      for (const badPk of badPks) {
        const payload = new Uint8Array(33);
        payload[0] = 0x01;
        payload.set(badPk, 1);
        const encoded = encodeBech32m("gepub", payload);
        const res = parsePublicKey(encoded);
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");
      }
    });
  });

  describe("GEKB v1 (.gekey) Encrypted Key Backup", () => {
    it("round-trips a private key with exact 103-byte GEKB v1 format", async () => {
      const kp = generateKeyPair();
      const backupRes = await exportEncryptedKeyBackup(kp.privateKey, "backup-passphrase-123", "mobile-tor");
      expect(backupRes.ok).toBe(true);
      if (!backupRes.ok) return;

      expect(backupRes.value.byteLength).toBe(GEKB_V1_BYTES);
      expect(new TextDecoder().decode(backupRes.value.subarray(0, 4))).toBe("GEKB");
      expect(backupRes.value[4]).toBe(0x01);

      const imported = await importEncryptedKeyBackup(backupRes.value, "backup-passphrase-123");
      expect(imported.ok).toBe(true);
      if (!imported.ok) return;

      expect(imported.value.privateKeyEncoded).toBe(kp.privateKeyEncoded);
      expect(imported.value.publicKeyEncoded).toBe(kp.publicKeyEncoded);
      expect(imported.value.fingerprint).toBe(kp.fingerprint);
    });

    it("rejects wrong password, tampered bytes, wrong magic/version/length, and DoS KDF params", async () => {
      const kp = generateKeyPair();
      const backupRes = await exportEncryptedKeyBackup(kp.privateKey, "correct-backup-pw", "mobile-tor");
      expect(backupRes.ok).toBe(true);
      if (!backupRes.ok) return;
      const valid = backupRes.value;

      // Wrong password -> AUTHENTICATION_FAILED.
      const wrongPw = await importEncryptedKeyBackup(valid, "wrong-backup-pw");
      expect(wrongPw.ok).toBe(false);
      if (!wrongPw.ok) expect(wrongPw.error.code).toBe("AUTHENTICATION_FAILED");

      // Tamper salt, nonce, ciphertext, and tag -> AUTHENTICATION_FAILED.
      for (const offset of [14, 30, 54, 102]) {
        const mutated = new Uint8Array(valid);
        mutated[offset] = mutated[offset]! ^ 0x01;
        const res = await importEncryptedKeyBackup(mutated, "correct-backup-pw");
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("AUTHENTICATION_FAILED");
      }

      // Wrong magic -> UNSUPPORTED_FORMAT.
      const badMagic = new Uint8Array(valid);
      badMagic[0] = 0x58;
      const rMagic = await importEncryptedKeyBackup(badMagic, "correct-backup-pw");
      expect(rMagic.ok).toBe(false);
      if (!rMagic.ok) expect(rMagic.error.code).toBe("UNSUPPORTED_FORMAT");

      // Unsupported version -> UNSUPPORTED_VERSION.
      const badVer = new Uint8Array(valid);
      badVer[4] = 0x02;
      const rVer = await importEncryptedKeyBackup(badVer, "correct-backup-pw");
      expect(rVer.ok).toBe(false);
      if (!rVer.ok) expect(rVer.error.code).toBe("UNSUPPORTED_VERSION");

      // Truncated / extended length -> MALFORMED_ENVELOPE.
      const truncated = valid.subarray(0, 102);
      const rTrunc = await importEncryptedKeyBackup(truncated, "correct-backup-pw");
      expect(rTrunc.ok).toBe(false);
      if (!rTrunc.ok) expect(rTrunc.error.code).toBe("MALFORMED_ENVELOPE");

      const extended = new Uint8Array(104);
      extended.set(valid, 0);
      const rExt = await importEncryptedKeyBackup(extended, "correct-backup-pw");
      expect(rExt.ok).toBe(false);
      if (!rExt.ok) expect(rExt.error.code).toBe("MALFORMED_ENVELOPE");

      // DoS Argon2id header (m=131072, t=5 -> m*t=655360 > 393216) rejected in < 5 ms!
      const dos = new Uint8Array(valid);
      const dv = new DataView(dos.buffer, dos.byteOffset, dos.byteLength);
      dv.setUint32(5, 131_072, false);
      dv.setUint32(9, 5, false);
      const t0 = performance.now();
      const rDos = await importEncryptedKeyBackup(dos, "correct-backup-pw");
      expect(performance.now() - t0).toBeLessThan(5);
      expect(rDos.ok).toBe(false);
      if (!rDos.ok) expect(rDos.error.code).toBe("RESOURCE_LIMIT");

      // Empty password -> INVALID_KEY.
      const rEmpty = await importEncryptedKeyBackup(valid, "");
      expect(rEmpty.ok).toBe(false);
      if (!rEmpty.ok) expect(rEmpty.error.code).toBe("INVALID_KEY");
    });
  });

  describe("Passphrase Generator & Strength Estimator", () => {
    it("uses a clean 256-word unique wordlist and generates strong passphrases", () => {
      expect(PASSPHRASE_WORDLIST.length).toBe(256);
      expect(new Set(PASSPHRASE_WORDLIST).size).toBe(256);
      for (const word of PASSPHRASE_WORDLIST) {
        expect(word).toMatch(/^[a-z]{4,8}$/);
      }

      const phrase = generatePassphrase();
      const parts = phrase.split("-");
      expect(parts.length).toBe(8);
      for (const part of parts) {
        expect(PASSPHRASE_WORDLIST).toContain(part);
      }

      const est = estimatePasswordStrength(phrase);
      expect(est.score).toBe(4);
      expect(est.entropyBits).toBeGreaterThanOrEqual(64);
      expect(est.meetsCreateMinimum).toBe(true);

      expect(() => generatePassphrase(3)).toThrow(RangeError);
      expect(() => generatePassphrase(25)).toThrow(RangeError);
    });

    it("scores weak, common, repeated, and short passwords accurately", () => {
      expect(estimatePasswordStrength("").score).toBe(0);
      expect(estimatePasswordStrength("short").score).toBe(0);
      expect(estimatePasswordStrength("short").meetsCreateMinimum).toBe(false);
      expect(estimatePasswordStrength("password").score).toBe(0);
      expect(estimatePasswordStrength("12345678").score).toBe(0);
      expect(estimatePasswordStrength("aaaaaaaaaaaa").score).toBe(0);

      const medium = estimatePasswordStrength("BlueRiver42!");
      expect(medium.score).toBeGreaterThanOrEqual(2);
      expect(medium.meetsCreateMinimum).toBe(true);
    });
  });

  describe("Zeroization Hardening (MEDIUM-2)", () => {
    it("wipes decoded 33-byte payload in parsePublicKey even when given a gesec1 private key string", () => {
      const kp = generateKeyPair();
      const fillSpy = vi.spyOn(Uint8Array.prototype, "fill");
      try {
        const res = parsePublicKey(kp.privateKeyEncoded);
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");

        const wiped33ByteBuffer = fillSpy.mock.calls.some((args, idx) => {
          const inst = fillSpy.mock.instances[idx];
          return args[0] === 0 && inst instanceof Uint8Array && inst.byteLength === 33;
        });
        expect(wiped33ByteBuffer).toBe(true);
      } finally {
        fillSpy.mockRestore();
      }
    });

    it("wipes temporary 5-bit word, values, and checksum arrays during encodeBech32m", () => {
      const payload = new Uint8Array(33);
      payload[0] = 0x01;
      payload.fill(0x5a, 1);

      const u8FillSpy = vi.spyOn(Uint8Array.prototype, "fill");
      const arrFillSpy = vi.spyOn(Array.prototype, "fill");
      try {
        const encoded = encodeBech32m("gesec", payload);
        expect(encoded.startsWith("gesec1")).toBe(true);

        const wiped53U8Words = u8FillSpy.mock.calls.some((args, idx) => {
          const inst = u8FillSpy.mock.instances[idx];
          return args[0] === 0 && inst instanceof Uint8Array && inst.byteLength === 53;
        });
        const wiped53ArrWords = arrFillSpy.mock.calls.some((args, idx) => {
          const inst = arrFillSpy.mock.instances[idx];
          return args[0] === 0 && Array.isArray(inst) && inst.length === 53;
        });
        const wipedChecksumArr = arrFillSpy.mock.calls.some((args, idx) => {
          const inst = arrFillSpy.mock.instances[idx];
          return args[0] === 0 && Array.isArray(inst) && inst.length === 6;
        });
        // values in createBech32mChecksum: hrpExpand("gesec")=11 + 53 data words + 6 zero pad = 70
        const wipedValuesArr = arrFillSpy.mock.calls.some((args, idx) => {
          const inst = arrFillSpy.mock.instances[idx];
          return args[0] === 0 && Array.isArray(inst) && inst.length === 70;
        });
        expect(wiped53U8Words).toBe(true);
        expect(wiped53ArrWords).toBe(true);
        expect(wipedChecksumArr).toBe(true);
        expect(wipedValuesArr).toBe(true);
      } finally {
        u8FillSpy.mockRestore();
        arrFillSpy.mockRestore();
      }
    });
  });
});
