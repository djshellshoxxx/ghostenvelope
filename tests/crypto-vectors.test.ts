import { describe, it, expect, vi } from "vitest";
import fc from "fast-check";
import { createCipheriv, createDecipheriv, createHash, hkdfSync } from "node:crypto";
import { argon2id } from "@noble/hashes/argon2.js";
import {
  randomBytes,
  sha256,
  sha256Concat,
  hkdfSha256,
  constantTimeEqual,
  isAllZeroConstantTime,
  validateArgon2Params,
  validatePasswordBytes,
  deriveArgon2id,
  xchachaEncrypt,
  xchachaDecrypt,
  chacha20Poly1305Encrypt,
  chacha20Poly1305Decrypt,
  chacha20Keystream,
  aes256GcmEncrypt,
  aes256GcmDecrypt,
  aes256GcmEncryptNoble,
  aes256GcmDecryptNoble,
  aeadEncrypt,
  aeadDecrypt,
  isCanonicalX25519PublicKey,
  deriveKeyPairX25519,
  hpkeSetupBaseS,
  hpkeSealBase,
  hpkeOpenBase,
} from "../src/crypto/index.js";

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("Odd hex string length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("Cryptographic Known-Answer Vectors & Invariants", () => {
  describe("RFC 9106 §5.3 Argon2id & DoS Bounds", () => {
    it("matches official RFC 9106 §5.3 Argon2id v0x13 test vector", () => {
      const password = new Uint8Array(32).fill(0x01);
      const salt = new Uint8Array(16).fill(0x02);
      const secret = new Uint8Array(8).fill(0x03);
      const ad = new Uint8Array(12).fill(0x04);

      const digest = argon2id(password, salt, {
        t: 3,
        m: 32,
        p: 4,
        dkLen: 32,
        version: 0x13,
        key: secret,
        personalization: ad,
      });

      expect(bytesToHex(digest)).toBe(
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
      );
    });

    it("deriveArgon2id matches sync argon2id at OWASP mobile-tor floor and reports progress", async () => {
      const pw = new TextEncoder().encode("correct-horse-battery-staple");
      const salt = hexToBytes("00112233445566778899aabbccddeeff");
      const progressEvents: number[] = [];

      const res = await deriveArgon2id(
        pw,
        salt,
        { memoryKiB: 19_456, iterations: 2, parallelism: 1 },
        (p) => progressEvents.push(p),
      );
      expect(res.ok).toBe(true);
      if (!res.ok) return;

      const expected = argon2id(pw, salt, {
        m: 19_456,
        t: 2,
        p: 1,
        dkLen: 32,
        version: 0x13,
      });
      expect(bytesToHex(res.value)).toBe(bytesToHex(expected));
      expect(progressEvents.length).toBeGreaterThan(0);
      expect(progressEvents[progressEvents.length - 1]).toBe(1);
    });

    it("rejects Argon2id DoS and under-floor parameters in < 5 ms before allocation", async () => {
      const pw = new TextEncoder().encode("valid-password");
      const salt = new Uint8Array(16).fill(0xaa);

      const overLimitCases = [
        { memoryKiB: 131_073, iterations: 2, parallelism: 1 as const },
        { memoryKiB: 19_456, iterations: 7, parallelism: 1 as const },
        { memoryKiB: 131_072, iterations: 4, parallelism: 1 as const }, // m * t = 524,288 > 393,216
        { memoryKiB: 65_537, iterations: 6, parallelism: 1 as const }, // m * t = 393,222 > 393,216
        { memoryKiB: 1_048_576, iterations: 10, parallelism: 1 as const },
      ];

      for (const params of overLimitCases) {
        const start = performance.now();
        const res = await deriveArgon2id(pw, salt, params);
        const elapsedMs = performance.now() - start;
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("RESOURCE_LIMIT");
        }
        expect(elapsedMs).toBeLessThan(5);
      }

      const malformedCases = [
        { memoryKiB: 19_455, iterations: 2, parallelism: 1 as const },
        { memoryKiB: 19_456, iterations: 1, parallelism: 1 as const },
        { memoryKiB: 32_768, iterations: 2, parallelism: 2 as unknown as 1 },
        { memoryKiB: 0, iterations: 0, parallelism: 1 as const },
        { memoryKiB: 32_768.5, iterations: 2, parallelism: 1 as const },
      ];

      for (const params of malformedCases) {
        const start = performance.now();
        const res = await deriveArgon2id(pw, salt, params);
        const elapsedMs = performance.now() - start;
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe("MALFORMED_ENVELOPE");
        }
        expect(elapsedMs).toBeLessThan(5);
      }

      // Exact boundary ceilings must validate cleanly.
      expect(validateArgon2Params({ memoryKiB: 131_072, iterations: 3, parallelism: 1 }).ok).toBe(true);
      expect(validateArgon2Params({ memoryKiB: 65_536, iterations: 6, parallelism: 1 }).ok).toBe(true);
      expect(validateArgon2Params({ memoryKiB: 19_456, iterations: 2, parallelism: 1 }).ok).toBe(true);
    });

    it("enforces exact UTF-8 password policy (no normalization, no trimming, rejects invalid inputs)", () => {
      // No Unicode normalization: NFC vs NFD yield distinct UTF-8 bytes.
      const nfc = validatePasswordBytes("caf\u00e9");
      const nfd = validatePasswordBytes("cafe\u0301");
      expect(nfc.ok && nfd.ok).toBe(true);
      if (nfc.ok && nfd.ok) {
        expect(bytesToHex(nfc.value)).not.toBe(bytesToHex(nfd.value));
      }

      // No whitespace trimming.
      const padded = validatePasswordBytes("  secret  ");
      expect(padded.ok).toBe(true);
      if (padded.ok) {
        expect(new TextDecoder().decode(padded.value)).toBe("  secret  ");
      }

      // Exact 1024-byte password allowed; 1025-byte rejected.
      expect(validatePasswordBytes("a".repeat(1024)).ok).toBe(true);
      const tooLong = validatePasswordBytes("a".repeat(1025));
      expect(tooLong.ok).toBe(false);
      if (!tooLong.ok) expect(tooLong.error.code).toBe("INVALID_KEY");

      // Multi-byte UTF-8 > 1024 bytes rejected (257 * 4 = 1028 bytes).
      const tooLongEmoji = validatePasswordBytes("\u{1F512}".repeat(257));
      expect(tooLongEmoji.ok).toBe(false);
      if (!tooLongEmoji.ok) expect(tooLongEmoji.error.code).toBe("INVALID_KEY");

      // Empty, non-string, and lone surrogates rejected with INVALID_KEY.
      for (const bad of ["", "\uD800", "\uDC00", "abc\uD800def", null, 12345, undefined]) {
        const res = validatePasswordBytes(bad);
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("INVALID_KEY");
      }
    });
  });

  describe("RFC 9180 Appendix A.2.1 Official HPKE Base KAT (X25519 + HKDF-SHA256 + ChaCha20Poly1305)", () => {
    // Official CFRG / RFC 9180 Appendix A.2.1 vector (mode=0, kem_id=0x0020, kdf_id=0x0001, aead_id=0x0003).
    const INFO = hexToBytes("4f6465206f6e2061204772656369616e2055726e"); // "Ode on a Grecian Urn"
    const IKM_E = hexToBytes("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    const IKM_R = hexToBytes("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
    const EXPECTED_SK_EM = "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600";
    const EXPECTED_SK_RM = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
    const EXPECTED_PK_EM = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
    const EXPECTED_PK_RM = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
    const EXPECTED_ENC = EXPECTED_PK_EM;
    const EXPECTED_SHARED_SECRET = "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7";
    const EXPECTED_KEY = "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91";
    const EXPECTED_BASE_NONCE = "5c4d98150661b848853b547f";
    const EXPECTED_EXPORTER_SECRET = "a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922";

    const PT = hexToBytes("4265617574792069732074727574682c20747275746820626561757479"); // "Beauty is truth, truth beauty"
    const AAD_0 = hexToBytes("436f756e742d30"); // "Count-0"
    const EXPECTED_CT_0 =
      "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

    const AAD_1 = hexToBytes("436f756e742d31"); // "Count-1"
    const EXPECTED_NONCE_1 = "5c4d98150661b848853b547e";
    const EXPECTED_CT_1 =
      "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c";

    it("matches DeriveKeyPair, SetupBaseS, SealBase, and OpenBase bit-for-bit", () => {
      const eph = deriveKeyPairX25519(IKM_E);
      const rec = deriveKeyPairX25519(IKM_R);

      expect(bytesToHex(eph.privateKey)).toBe(EXPECTED_SK_EM);
      expect(bytesToHex(eph.publicKey)).toBe(EXPECTED_PK_EM);
      expect(bytesToHex(rec.privateKey)).toBe(EXPECTED_SK_RM);
      expect(bytesToHex(rec.publicKey)).toBe(EXPECTED_PK_RM);

      const setupRes = hpkeSetupBaseS(rec.publicKey, INFO, eph.privateKey);
      expect(setupRes.ok).toBe(true);
      if (!setupRes.ok) return;

      expect(bytesToHex(setupRes.value.enc)).toBe(EXPECTED_ENC);
      expect(bytesToHex(setupRes.value.sharedSecret)).toBe(EXPECTED_SHARED_SECRET);
      expect(bytesToHex(setupRes.value.key)).toBe(EXPECTED_KEY);
      expect(bytesToHex(setupRes.value.baseNonce)).toBe(EXPECTED_BASE_NONCE);
      expect(bytesToHex(setupRes.value.exporterSecret)).toBe(EXPECTED_EXPORTER_SECRET);

      // Single-shot seq=0 SealBase & OpenBase.
      const sealRes = hpkeSealBase(rec.publicKey, INFO, AAD_0, PT, eph.privateKey);
      expect(sealRes.ok).toBe(true);
      if (!sealRes.ok) return;

      expect(bytesToHex(sealRes.value.enc)).toBe(EXPECTED_ENC);
      expect(bytesToHex(sealRes.value.ciphertext)).toBe(EXPECTED_CT_0);

      const openRes = hpkeOpenBase(
        sealRes.value.enc,
        rec.privateKey,
        INFO,
        AAD_0,
        sealRes.value.ciphertext,
      );
      expect(openRes.ok).toBe(true);
      if (!openRes.ok) return;
      expect(bytesToHex(openRes.value)).toBe(bytesToHex(PT));

      // Verify seq=1 vector from RFC 9180 A.2.1 using base_nonce XOR 1.
      const nonce1 = new Uint8Array(setupRes.value.baseNonce);
      nonce1[11] = nonce1[11]! ^ 0x01;
      expect(bytesToHex(nonce1)).toBe(EXPECTED_NONCE_1);
      const ct1 = chacha20Poly1305Encrypt(setupRes.value.key, nonce1, PT, AAD_1);
      expect(ct1.ok).toBe(true);
      if (ct1.ok) {
        expect(bytesToHex(ct1.value)).toBe(EXPECTED_CT_1);
      }
    });

    it("rejects tampered ciphertext, AAD, info, enc, and wrong skR with AUTHENTICATION_FAILED", () => {
      const rec = deriveKeyPairX25519(IKM_R);
      const wrong = deriveKeyPairX25519(IKM_E);
      const enc = hexToBytes(EXPECTED_ENC);
      const ct = hexToBytes(EXPECTED_CT_0);

      const badCt = new Uint8Array(ct);
      badCt[0] = badCt[0]! ^ 0x01;
      const r1 = hpkeOpenBase(enc, rec.privateKey, INFO, AAD_0, badCt);
      expect(r1.ok).toBe(false);
      if (!r1.ok) expect(r1.error.code).toBe("AUTHENTICATION_FAILED");

      const r2 = hpkeOpenBase(enc, rec.privateKey, INFO, AAD_1, ct);
      expect(r2.ok).toBe(false);
      if (!r2.ok) expect(r2.error.code).toBe("AUTHENTICATION_FAILED");

      const r3 = hpkeOpenBase(enc, rec.privateKey, new Uint8Array([1, 2, 3]), AAD_0, ct);
      expect(r3.ok).toBe(false);
      if (!r3.ok) expect(r3.error.code).toBe("AUTHENTICATION_FAILED");

      const r4 = hpkeOpenBase(enc, wrong.privateKey, INFO, AAD_0, ct);
      expect(r4.ok).toBe(false);
      if (!r4.ok) expect(r4.error.code).toBe("AUTHENTICATION_FAILED");
    });

    it("rejects all 12 classic small-order X25519 points and non-canonical values >= 2^255 - 19", () => {
      // Classic 12 small-order Curve25519/twist points (RFC 7748 / Wycheproof)
      const smallOrderHexes = [
        "0000000000000000000000000000000000000000000000000000000000000000", // 0
        "0100000000000000000000000000000000000000000000000000000000000000", // 1
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8 (1)
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8 (2)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1
        "0000000000000000000000000000000000000000000000000000000000000080", // 0 + 2^255
        "0100000000000000000000000000000000000000000000000000000000000080", // 1 + 2^255
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880", // order 8 (1) + 2^255
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7", // order 8 (2) + 2^255
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // (p - 1) + 2^255
      ];

      // Additional non-canonical values >= 2^255 - 19
      const nonCanonicalHexes = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // exact p = 2^255 - 19
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // 2^255 - 1
        "0900000000000000000000000000000000000000000000000000000000000080", // 9 + 2^255 (basepoint with MSB set)
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // 2^256 - 1
      ];

      const rec = deriveKeyPairX25519(IKM_R);
      const dummyCt = new Uint8Array(48);

      for (const hex of [...smallOrderHexes, ...nonCanonicalHexes]) {
        const badPk = hexToBytes(hex);
        expect(isCanonicalX25519PublicKey(badPk)).toBe(false);

        const sealRes = hpkeSealBase(badPk, INFO, AAD_0, PT);
        expect(sealRes.ok).toBe(false);
        if (!sealRes.ok) {
          expect(sealRes.error.code).toBe("INVALID_KEY");
        }

        // Untrusted wire enc on open MUST yield uniform AUTHENTICATION_FAILED (never INVALID_KEY).
        const openRes = hpkeOpenBase(badPk, rec.privateKey, INFO, AAD_0, dummyCt);
        expect(openRes.ok).toBe(false);
        if (!openRes.ok) {
          expect(openRes.error.code).toBe("AUTHENTICATION_FAILED");
        }
      }

      // Valid canonical basepoint (u = 9) passes canonical check.
      const basepoint = new Uint8Array(32);
      basepoint[0] = 9;
      expect(isCanonicalX25519PublicKey(basepoint)).toBe(true);
    });
  });

  describe("AEAD Vectors & Differential Equivalence", () => {
    it("matches draft-irtf-cfrg-xchacha-03 Appendix A.3.1 XChaCha20-Poly1305 vector", () => {
      const plaintext = hexToBytes(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173" +
          "73206f66202739393a204966204920636f756c64206f6666657220796f75206f" +
          "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73" +
          "637265656e20776f756c642062652069742e",
      );
      const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
      const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
      const nonce = hexToBytes("404142434445464748494a4b4c4d4e4f5051525354555657");
      const expectedCt =
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
        "21f9664c97637da9768812f615c68b13b52e";
      const expectedTag = "c0875924c1c7987947deafd8780acf49";

      const enc = xchachaEncrypt(key, nonce, plaintext, aad);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;
      expect(bytesToHex(enc.value)).toBe(expectedCt + expectedTag);

      const dec = xchachaDecrypt(key, nonce, enc.value, aad);
      expect(dec.ok).toBe(true);
      if (dec.ok) {
        expect(bytesToHex(dec.value)).toBe(bytesToHex(plaintext));
      }

      // 1-bit tag tamper fails with AUTHENTICATION_FAILED.
      const tampered = new Uint8Array(enc.value);
      tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
      const failRes = xchachaDecrypt(key, nonce, tampered, aad);
      expect(failRes.ok).toBe(false);
      if (!failRes.ok) expect(failRes.error.code).toBe("AUTHENTICATION_FAILED");
    });

    it("matches Node OpenSSL chacha20-poly1305 and RFC 8439 ChaCha20 keystream", () => {
      // RFC 8439 §2.4.2 ChaCha20 keystream vector (counter = 1).
      const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
      const nonce = hexToBytes("000000000000004a00000000");
      const pt = new TextEncoder().encode(
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
      );
      const ks = chacha20Keystream(key, nonce, pt.length, 1);
      const xored = new Uint8Array(pt.length);
      for (let i = 0; i < pt.length; i++) xored[i] = pt[i]! ^ ks[i]!;
      expect(bytesToHex(xored.subarray(0, 16))).toBe("6e2e359a2568f98041ba0728dd0d6981");

      // Zero-length keystream returns empty Uint8Array.
      expect(chacha20Keystream(key, nonce, 0, 0).length).toBe(0);

      // Differential test of chacha20Poly1305 against Node OpenSSL.
      const aad = new TextEncoder().encode("test-aad");
      const encRes = chacha20Poly1305Encrypt(key, nonce, pt, aad);
      expect(encRes.ok).toBe(true);
      if (!encRes.ok) return;

      const opensslDec = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
      opensslDec.setAAD(aad, { plaintextLength: pt.length });
      opensslDec.setAuthTag(encRes.value.subarray(encRes.value.length - 16));
      const recovered = Buffer.concat([
        opensslDec.update(encRes.value.subarray(0, encRes.value.length - 16)),
        opensslDec.final(),
      ]);
      expect(bytesToHex(new Uint8Array(recovered))).toBe(bytesToHex(pt));

      const decRes = chacha20Poly1305Decrypt(key, nonce, encRes.value, aad);
      expect(decRes.ok).toBe(true);
    });

    it("produces bit-identical AES-256-GCM ciphertexts across Web Crypto, @noble, and OpenSSL", async () => {
      const key = hexToBytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
      const nonce = hexToBytes("cafebabefacedbaddecaf888");
      const sizes = [0, 1, 16, 1024, 65_536];

      for (const size of sizes) {
        const pt = randomBytes(size);
        for (const aad of [undefined, new Uint8Array(0), new TextEncoder().encode("GENV1-CHK\0aad")]) {
          const webCryptoRes = await aes256GcmEncrypt(key, nonce, pt, aad);
          const nobleRes = aes256GcmEncryptNoble(key, nonce, pt, aad);
          expect(webCryptoRes.ok).toBe(true);
          expect(nobleRes.ok).toBe(true);
          if (!webCryptoRes.ok || !nobleRes.ok) return;

          // Independent OpenSSL AES-256-GCM reference.
          const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
          if (aad && aad.byteLength > 0) cipher.setAAD(aad);
          const osslCt = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]);

          expect(bytesToHex(webCryptoRes.value)).toBe(bytesToHex(nobleRes.value));
          expect(bytesToHex(webCryptoRes.value)).toBe(bytesToHex(new Uint8Array(osslCt)));

          // Cross-decrypt Web Crypto <-> @noble.
          const d1 = await aes256GcmDecrypt(key, nonce, nobleRes.value, aad);
          const d2 = aes256GcmDecryptNoble(key, nonce, webCryptoRes.value, aad);
          expect(d1.ok && d2.ok).toBe(true);
          if (d1.ok && d2.ok) {
            expect(bytesToHex(d1.value)).toBe(bytesToHex(pt));
            expect(bytesToHex(d2.value)).toBe(bytesToHex(pt));
          }
        }
      }

      // Verify transparent fallback when crypto.subtle is unavailable.
      const pt = new TextEncoder().encode("fallback-test");
      const aad = new TextEncoder().encode("fallback-aad");
      const expected = await aes256GcmEncrypt(key, nonce, pt, aad);
      expect(expected.ok).toBe(true);
      if (!expected.ok) return;

      const originalCrypto = globalThis.crypto;
      vi.stubGlobal("crypto", { getRandomValues: originalCrypto.getRandomValues.bind(originalCrypto) });
      try {
        const fallbackEnc = await aes256GcmEncrypt(key, nonce, pt, aad);
        expect(fallbackEnc.ok).toBe(true);
        if (fallbackEnc.ok) {
          expect(bytesToHex(fallbackEnc.value)).toBe(bytesToHex(expected.value));
        }
        const fallbackDec = await aes256GcmDecrypt(key, nonce, expected.value, aad);
        expect(fallbackDec.ok).toBe(true);
        if (fallbackDec.ok) {
          expect(bytesToHex(fallbackDec.value)).toBe(bytesToHex(pt));
        }
      } finally {
        vi.unstubAllGlobals();
      }
    });

    it("unified aeadEncrypt/aeadDecrypt works for both suites and rejects tampered tags", async () => {
      const key = randomBytes(32);
      const pt = new TextEncoder().encode("hello ghostenvelope");
      const aad = new TextEncoder().encode("aad");

      for (const [suite, nonceLen] of [
        ["xchacha20-poly1305", 24],
        ["aes-256-gcm", 12],
      ] as const) {
        const nonce = randomBytes(nonceLen);
        const enc = await aeadEncrypt(suite, key, nonce, pt, aad);
        expect(enc.ok).toBe(true);
        if (!enc.ok) return;

        const dec = await aeadDecrypt(suite, key, nonce, enc.value, aad);
        expect(dec.ok).toBe(true);
        if (dec.ok) expect(bytesToHex(dec.value)).toBe(bytesToHex(pt));

        const bad = new Uint8Array(enc.value);
        bad[0] = bad[0]! ^ 0x80;
        const fail = await aeadDecrypt(suite, key, nonce, bad, aad);
        expect(fail.ok).toBe(false);
        if (!fail.ok) expect(fail.error.code).toBe("AUTHENTICATION_FAILED");
      }
    });
  });

  describe("SHA-256, HKDF-SHA256, Constant-Time Helpers, and Chunked CSPRNG", () => {
    it("matches Node OpenSSL SHA-256 and HKDF-SHA256", () => {
      const a = new TextEncoder().encode("GhostEnvelope");
      const b = new TextEncoder().encode("-v1");
      const full = new Uint8Array(a.length + b.length);
      full.set(a, 0);
      full.set(b, a.length);

      const expectedHash = createHash("sha256").update(full).digest();
      expect(bytesToHex(sha256(full))).toBe(bytesToHex(new Uint8Array(expectedHash)));
      expect(bytesToHex(sha256Concat(a, b))).toBe(bytesToHex(new Uint8Array(expectedHash)));

      const ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
      const salt = hexToBytes("000102030405060708090a0b0c");
      const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
      const expectedHkdf = new Uint8Array(hkdfSync("sha256", ikm, salt, info, 42));
      expect(bytesToHex(hkdfSha256(ikm, salt, info, 42))).toBe(bytesToHex(expectedHkdf));
    });

    it("constantTimeEqual and isAllZeroConstantTime handle equal, unequal, and zero buffers", () => {
      const x = hexToBytes("01020304");
      const y = hexToBytes("01020304");
      const z = hexToBytes("01020305");
      expect(constantTimeEqual(x, y)).toBe(true);
      expect(constantTimeEqual(x, z)).toBe(false);
      expect(constantTimeEqual(x, hexToBytes("010203"))).toBe(false);
      expect(isAllZeroConstantTime(new Uint8Array(32))).toBe(true);
      expect(isAllZeroConstantTime(x)).toBe(false);
    });

    it("randomBytes chunks cleanly above the 65,536-byte getRandomValues limit", () => {
      expect(randomBytes(0).length).toBe(0);
      const large = randomBytes(131_072 + 17);
      expect(large.length).toBe(131_072 + 17);
      expect(isAllZeroConstantTime(large.subarray(0, 64))).toBe(false);
      expect(isAllZeroConstantTime(large.subarray(65_536, 65_600))).toBe(false);
      expect(isAllZeroConstantTime(large.subarray(131_072))).toBe(false);
    });
  });

  describe("Seeded Property-Based Cryptographic Oracles & Tamper Rejection", () => {
    const CRYPTO_PBT_SEED = 20261217;

    it("Web Crypto vs @noble AES-256-GCM produces bit-identical ciphertexts and cross-decrypts (150 runs)", async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.uint8Array({ minLength: 32, maxLength: 32 }),
          fc.uint8Array({ minLength: 12, maxLength: 12 }),
          fc.uint8Array({ minLength: 0, maxLength: 4_096 }),
          fc.option(fc.uint8Array({ minLength: 0, maxLength: 256 }), { nil: undefined }),
          async (key, nonce, plaintext, aad) => {
            const webEnc = await aes256GcmEncrypt(key, nonce, plaintext, aad);
            const nobleEnc = aes256GcmEncryptNoble(key, nonce, plaintext, aad);
            expect(webEnc.ok).toBe(true);
            expect(nobleEnc.ok).toBe(true);
            if (!webEnc.ok || !nobleEnc.ok) return;

            expect(webEnc.value).toEqual(nobleEnc.value);
            expect(webEnc.value.byteLength).toBe(plaintext.byteLength + 16);

            const webDec = await aes256GcmDecrypt(key, nonce, nobleEnc.value, aad);
            const nobleDec = aes256GcmDecryptNoble(key, nonce, webEnc.value, aad);
            expect(webDec.ok).toBe(true);
            expect(nobleDec.ok).toBe(true);
            if (!webDec.ok || !nobleDec.ok) return;

            expect(webDec.value).toEqual(plaintext);
            expect(nobleDec.value).toEqual(plaintext);
          },
        ),
        { seed: CRYPTO_PBT_SEED, numRuns: 150 },
      );
    });

    it("rejects any 1-bit tamper in ciphertext/tag, AAD, nonce, or key across all AEAD suites (150 runs)", async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom<"xchacha20-poly1305" | "aes-256-gcm" | "chacha20-poly1305">(
            "xchacha20-poly1305",
            "aes-256-gcm",
            "chacha20-poly1305",
          ),
          fc.uint8Array({ minLength: 32, maxLength: 32 }),
          fc.uint8Array({ minLength: 24, maxLength: 24 }),
          fc.uint8Array({ minLength: 0, maxLength: 2_048 }),
          fc.uint8Array({ minLength: 0, maxLength: 128 }),
          fc.integer({ min: 0, max: 0x7fff_ffff }),
          fc.integer({ min: 0, max: 7 }),
          async (suite, key, nonce24, plaintext, aad, indexSeed, bitPos) => {
            const bitMask = 1 << bitPos;
            const nonce = suite === "xchacha20-poly1305" ? nonce24 : nonce24.subarray(0, 12);

            const encRes =
              suite === "chacha20-poly1305"
                ? chacha20Poly1305Encrypt(key, nonce, plaintext, aad)
                : await aeadEncrypt(suite, key, nonce, plaintext, aad);
            expect(encRes.ok).toBe(true);
            if (!encRes.ok) return;

            const decrypt = async (
              k: Uint8Array,
              n: Uint8Array,
              ct: Uint8Array,
              a: Uint8Array,
            ) =>
              suite === "chacha20-poly1305"
                ? chacha20Poly1305Decrypt(k, n, ct, a)
                : await aeadDecrypt(suite, k, n, ct, a);

            // Roundtrip exact equality.
            const okDec = await decrypt(key, nonce, encRes.value, aad);
            expect(okDec.ok).toBe(true);
            if (!okDec.ok) return;
            expect(okDec.value).toEqual(plaintext);

            // 1. 1-bit flip in ciphertext or authentication tag.
            const badCt = new Uint8Array(encRes.value);
            const ctPos = indexSeed % badCt.length;
            badCt[ctPos] = badCt[ctPos]! ^ bitMask;
            const rCt = await decrypt(key, nonce, badCt, aad);
            expect(rCt.ok).toBe(false);
            if (!rCt.ok) expect(rCt.error.code).toBe("AUTHENTICATION_FAILED");

            // 2. 1-bit flip in AAD (or append 1 byte if AAD was empty).
            const badAad = aad.length > 0 ? new Uint8Array(aad) : new Uint8Array([bitMask]);
            if (aad.length > 0) {
              const aadPos = indexSeed % badAad.length;
              badAad[aadPos] = badAad[aadPos]! ^ bitMask;
            }
            const rAad = await decrypt(key, nonce, encRes.value, badAad);
            expect(rAad.ok).toBe(false);
            if (!rAad.ok) expect(rAad.error.code).toBe("AUTHENTICATION_FAILED");

            // 3. 1-bit flip in nonce.
            const badNonce = new Uint8Array(nonce);
            const noncePos = indexSeed % badNonce.length;
            badNonce[noncePos] = badNonce[noncePos]! ^ bitMask;
            const rNonce = await decrypt(key, badNonce, encRes.value, aad);
            expect(rNonce.ok).toBe(false);
            if (!rNonce.ok) expect(rNonce.error.code).toBe("AUTHENTICATION_FAILED");

            // 4. 1-bit flip in key.
            const badKey = new Uint8Array(key);
            const keyPos = indexSeed % badKey.length;
            badKey[keyPos] = badKey[keyPos]! ^ bitMask;
            const rKey = await decrypt(badKey, nonce, encRes.value, aad);
            expect(rKey.ok).toBe(false);
            if (!rKey.ok) expect(rKey.error.code).toBe("AUTHENTICATION_FAILED");
          },
        ),
        { seed: CRYPTO_PBT_SEED + 1, numRuns: 150 },
      );
    });

    it("HPKE Base satisfies open(seal(x)) == x and rejects 1-bit ciphertext, AAD, info, and enc tampering (100 runs)", () => {
      fc.assert(
        fc.property(
          fc.uint8Array({ minLength: 32, maxLength: 32 }),
          fc.uint8Array({ minLength: 32, maxLength: 32 }),
          fc.uint8Array({ minLength: 0, maxLength: 128 }),
          fc.uint8Array({ minLength: 0, maxLength: 128 }),
          fc.uint8Array({ minLength: 0, maxLength: 512 }),
          fc.integer({ min: 0, max: 0x7fff_ffff }),
          fc.integer({ min: 0, max: 7 }),
          (ikmR, ikmE, info, aad, plaintext, indexSeed, bitPos) => {
            const bitMask = 1 << bitPos;
            const rec = deriveKeyPairX25519(ikmR);
            const eph = deriveKeyPairX25519(ikmE);

            const sealed = hpkeSealBase(rec.publicKey, info, aad, plaintext, eph.privateKey);
            expect(sealed.ok).toBe(true);
            if (!sealed.ok) return;

            const opened = hpkeOpenBase(
              sealed.value.enc,
              rec.privateKey,
              info,
              aad,
              sealed.value.ciphertext,
            );
            expect(opened.ok).toBe(true);
            if (!opened.ok) return;
            expect(opened.value).toEqual(plaintext);

            // 1-bit ciphertext/tag tamper.
            const badCt = new Uint8Array(sealed.value.ciphertext);
            const ctPos = indexSeed % badCt.length;
            badCt[ctPos] = badCt[ctPos]! ^ bitMask;
            const rCt = hpkeOpenBase(sealed.value.enc, rec.privateKey, info, aad, badCt);
            expect(rCt.ok).toBe(false);
            if (!rCt.ok) expect(rCt.error.code).toBe("AUTHENTICATION_FAILED");

            // 1-bit AAD tamper.
            const badAad = aad.length > 0 ? new Uint8Array(aad) : new Uint8Array([bitMask]);
            if (aad.length > 0) {
              const aadPos = indexSeed % badAad.length;
              badAad[aadPos] = badAad[aadPos]! ^ bitMask;
            }
            const rAad = hpkeOpenBase(
              sealed.value.enc,
              rec.privateKey,
              info,
              badAad,
              sealed.value.ciphertext,
            );
            expect(rAad.ok).toBe(false);
            if (!rAad.ok) expect(rAad.error.code).toBe("AUTHENTICATION_FAILED");

            // 1-bit info tamper.
            const badInfo = info.length > 0 ? new Uint8Array(info) : new Uint8Array([bitMask]);
            if (info.length > 0) {
              const infoPos = indexSeed % badInfo.length;
              badInfo[infoPos] = badInfo[infoPos]! ^ bitMask;
            }
            const rInfo = hpkeOpenBase(
              sealed.value.enc,
              rec.privateKey,
              badInfo,
              aad,
              sealed.value.ciphertext,
            );
            expect(rInfo.ok).toBe(false);
            if (!rInfo.ok) expect(rInfo.error.code).toBe("AUTHENTICATION_FAILED");

            // 1-bit enc tamper.
            const badEnc = new Uint8Array(sealed.value.enc);
            const encPos = indexSeed % badEnc.length;
            badEnc[encPos] = badEnc[encPos]! ^ bitMask;
            const rEnc = hpkeOpenBase(
              badEnc,
              rec.privateKey,
              info,
              aad,
              sealed.value.ciphertext,
            );
            expect(rEnc.ok).toBe(false);
            if (!rEnc.ok) expect(rEnc.error.code).toBe("AUTHENTICATION_FAILED");
          },
        ),
        { seed: CRYPTO_PBT_SEED + 2, numRuns: 100 },
      );
    });
  });
});
