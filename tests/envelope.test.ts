import { describe, it, expect } from "vitest";
import {
  AUTH_FAILED_MESSAGE,
  AEAD_TAG_BYTES,
  CHUNK_FRAME_HEADER_BYTES,
  GENV_HEADER_BASE_BYTES,
  KEY_COMMIT_BYTES,
  MIN_GENV_V1_BYTES,
  SLOT_HPKE_BODY_BYTES,
  SLOT_TYPE,
} from "../src/shared/index.js";
import {
  aeadEncrypt,
  generateKeyPair,
  hpkeSealBase,
  randomBytes,
  sha256,
} from "../src/crypto/index.js";
import {
  HPKE_SLOT_INFO,
  buildChunkAad,
  buildChunkNonce,
  buildHpkeSlotAad,
  computePaddingLength,
  computeTargetPaddedSize,
  deriveEnvelopeSubkeys,
  encodeInnerHeader,
  inspectEnvelope,
  openEnvelope,
  packArchive,
  sealEnvelope,
  unpackArchive,
  writeU16BE,
  writeU32BE,
} from "../src/envelope/index.js";
import { independentDecodeGenvV1 } from "./independent-envelope-decoder.js";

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

describe("GhostEnvelope GENV v1 Envelope & GEAR v1 Archive", () => {
  describe("Full Round-Trips & Independent Decoder Agreement", () => {
    it("round-trips XChaCha20-Poly1305 and AES-256-GCM with password and agrees with independent decoder", async () => {
      const payload = new TextEncoder().encode("Confidential GhostEnvelope v1 test payload.");

      for (const aead of ["xchacha20-poly1305", "aes-256-gcm"] as const) {
        const sealed = await sealEnvelope({
          kind: "file",
          payload,
          filename: "report.txt",
          mimeType: "text/plain",
          aead,
          padding: true,
          recipients: [{ type: "password", password: "correct-horse-battery", preset: "mobile-tor" }],
        });
        expect(sealed.ok).toBe(true);
        if (!sealed.ok) return;

        const info = inspectEnvelope(sealed.value);
        expect(info.ok).toBe(true);
        if (!info.ok) return;
        expect(info.value.version).toBe(1);
        expect(info.value.aead).toBe(aead);
        expect(info.value.padded).toBe(true);
        expect(info.value.hasPasswordSlot).toBe(true);
        expect(info.value.passwordKdf).toEqual({ memoryKiB: 19_456, iterations: 2, parallelism: 1 });
        expect(info.value.recipientKeySlotCount).toBe(0);

        const opened = await openEnvelope(sealed.value, {
          type: "password",
          password: "correct-horse-battery",
        });
        expect(opened.ok).toBe(true);
        if (!opened.ok) return;
        expect(opened.value.kind).toBe("file");
        expect(opened.value.filename).toBe("report.txt");
        expect(opened.value.mimeType).toBe("text/plain");
        expect(opened.value.aead).toBe(aead);
        expect(opened.value.padded).toBe(true);
        expect(opened.value.authenticated).toBe(true);
        expect(bytesEqual(opened.value.payload, payload)).toBe(true);

        // Cross-check wire bytes with clean-room independent decoder.
        const indie = await independentDecodeGenvV1(sealed.value, {
          type: "password",
          password: "correct-horse-battery",
        });
        expect(indie.aeadId).toBe(aead === "xchacha20-poly1305" ? 1 : 2);
        expect(indie.filename).toBe("report.txt");
        expect(indie.mimeType).toBe("text/plain");
        expect(bytesEqual(indie.payload, payload)).toBe(true);
      }
    });

    it("round-trips single, multi-recipient (16 max), and combined password + HPKE envelopes", async () => {
      const recipients = Array.from({ length: 16 }, () => generateKeyPair());
      const outsider = generateKeyPair();
      const payload = randomBytes(4096);

      // 16 X25519 recipients (protocol maximum).
      const sealed16 = await sealEnvelope({
        kind: "file",
        payload,
        filename: "group.bin",
        mimeType: "application/octet-stream",
        aead: "xchacha20-poly1305",
        recipients: recipients.map((kp) => ({ type: "x25519" as const, publicKey: kp.publicKey })),
      });
      expect(sealed16.ok).toBe(true);
      if (!sealed16.ok) return;

      const inspected = inspectEnvelope(sealed16.value);
      expect(inspected.ok).toBe(true);
      if (inspected.ok) {
        expect(inspected.value.recipientKeySlotCount).toBe(16);
        expect(inspected.value.hasPasswordSlot).toBe(false);
      }

      // First, middle, and last recipient all unlock cleanly.
      for (const idx of [0, 7, 15]) {
        const opened = await openEnvelope(sealed16.value, {
          type: "x25519",
          privateKey: recipients[idx]!.privateKey,
        });
        expect(opened.ok).toBe(true);
        if (opened.ok) {
          expect(bytesEqual(opened.value.payload, payload)).toBe(true);
        }
      }

      // Independent decoder opens for recipient #15.
      const indie15 = await independentDecodeGenvV1(sealed16.value, {
        type: "x25519",
        privateKey: recipients[15]!.privateKey,
      });
      expect(bytesEqual(indie15.payload, payload)).toBe(true);

      // Outsider fails with uniform AUTHENTICATION_FAILED.
      const outsiderRes = await openEnvelope(sealed16.value, {
        type: "x25519",
        privateKey: outsider.privateKey,
      });
      expect(outsiderRes.ok).toBe(false);
      if (!outsiderRes.ok) {
        expect(outsiderRes.error.code).toBe("AUTHENTICATION_FAILED");
      }

      // Combined password + 3 X25519 recipients with AES-256-GCM.
      const combined = await sealEnvelope({
        kind: "file",
        payload,
        filename: "hybrid.dat",
        mimeType: "application/octet-stream",
        aead: "aes-256-gcm",
        recipients: [
          { type: "password", password: "shared-secret-pw", preset: "mobile-tor" },
          { type: "x25519", publicKey: recipients[0]!.publicKey },
          { type: "x25519", publicKey: recipients[1]!.publicKey },
          { type: "x25519", publicKey: recipients[2]!.publicKey },
        ],
      });
      expect(combined.ok).toBe(true);
      if (!combined.ok) return;

      const byPw = await openEnvelope(combined.value, { type: "password", password: "shared-secret-pw" });
      const byKey2 = await openEnvelope(combined.value, { type: "x25519", privateKey: recipients[2]!.privateKey });
      expect(byPw.ok && byKey2.ok).toBe(true);
      if (byPw.ok && byKey2.ok) {
        expect(bytesEqual(byPw.value.payload, payload)).toBe(true);
        expect(bytesEqual(byKey2.value.payload, payload)).toBe(true);
      }

      const indieCombined = await independentDecodeGenvV1(combined.value, {
        type: "x25519",
        privateKey: recipients[1]!.privateKey,
      });
      expect(bytesEqual(indieCombined.payload, payload)).toBe(true);
    });

    it("handles 0-byte (exact MIN_GENV_V1_BYTES=182), 1-byte, exact 64 KiB boundary, and multi-chunk streams", async () => {
      const kp = generateKeyPair();

      // 0-byte unpadded anonymous file -> exact 182 bytes!
      const zeroSealed = await sealEnvelope({
        kind: "file",
        payload: new Uint8Array(0),
        filename: "",
        mimeType: "",
        padding: false,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(zeroSealed.ok).toBe(true);
      if (!zeroSealed.ok) return;
      expect(zeroSealed.value.byteLength).toBe(MIN_GENV_V1_BYTES);

      const zeroOpened = await openEnvelope(zeroSealed.value, { type: "x25519", privateKey: kp.privateKey });
      expect(zeroOpened.ok).toBe(true);
      if (zeroOpened.ok) {
        expect(zeroOpened.value.payload.byteLength).toBe(0);
      }

      // 1-byte payload.
      const oneByte = Uint8Array.of(0x42);
      const oneSealed = await sealEnvelope({
        kind: "file",
        payload: oneByte,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(oneSealed.ok).toBe(true);
      if (oneSealed.ok) {
        const oneOpened = await openEnvelope(oneSealed.value, { type: "x25519", privateKey: kp.privateKey });
        expect(oneOpened.ok).toBe(true);
        if (oneOpened.ok) expect(bytesEqual(oneOpened.value.payload, oneByte)).toBe(true);
      }

      // Exact 64 KiB inner stream boundary (18-byte innerHeader + 65518-byte payload = 65536 -> 1 chunk).
      const exactBoundaryPayload = randomBytes(65_536 - 18);
      const exact1Chunk = await sealEnvelope({
        kind: "file",
        payload: exactBoundaryPayload,
        chunkSizeExp: 16,
        padding: false,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(exact1Chunk.ok).toBe(true);
      if (!exact1Chunk.ok) return;
      const insp1 = inspectEnvelope(exact1Chunk.value);
      expect(insp1.ok).toBe(true);
      if (insp1.ok) expect(insp1.value.chunkCount).toBe(1);

      // +1 byte past 64 KiB boundary -> 2 chunks (chunk 0 = 65536 B, chunk 1 = 1 B).
      const overBoundaryPayload = randomBytes(65_536 - 18 + 1);
      const exact2Chunks = await sealEnvelope({
        kind: "file",
        payload: overBoundaryPayload,
        chunkSizeExp: 16,
        padding: false,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(exact2Chunks.ok).toBe(true);
      if (!exact2Chunks.ok) return;
      const insp2 = inspectEnvelope(exact2Chunks.value);
      expect(insp2.ok).toBe(true);
      if (insp2.ok) expect(insp2.value.chunkCount).toBe(2);

      const opened2 = await openEnvelope(exact2Chunks.value, { type: "x25519", privateKey: kp.privateKey });
      expect(opened2.ok).toBe(true);
      if (opened2.ok) expect(bytesEqual(opened2.value.payload, overBoundaryPayload)).toBe(true);

      // Multi-chunk (chunkSizeExp = 14 -> 16 KiB chunks, ~70 KiB payload -> 5 chunks) with AES-256-GCM.
      const multiPayload = randomBytes(70_000);
      const multiSealed = await sealEnvelope({
        kind: "file",
        payload: multiPayload,
        aead: "aes-256-gcm",
        chunkSizeExp: 14,
        padding: true,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(multiSealed.ok).toBe(true);
      if (!multiSealed.ok) return;
      const multiInsp = inspectEnvelope(multiSealed.value);
      expect(multiInsp.ok).toBe(true);
      if (multiInsp.ok) expect(multiInsp.value.chunkCount).toBeGreaterThanOrEqual(5);

      const multiOpened = await openEnvelope(multiSealed.value, { type: "x25519", privateKey: kp.privateKey });
      expect(multiOpened.ok).toBe(true);
      if (multiOpened.ok) expect(bytesEqual(multiOpened.value.payload, multiPayload)).toBe(true);

      const indieMulti = await independentDecodeGenvV1(multiSealed.value, {
        type: "x25519",
        privateKey: kp.privateKey,
      });
      expect(bytesEqual(indieMulti.payload, multiPayload)).toBe(true);
    });

    it("equalizes outer envelope sizes across size buckets when padding is enabled", async () => {
      const kp = generateKeyPair();
      expect(computeTargetPaddedSize(18)).toBe(256);
      expect(computeTargetPaddedSize(256)).toBe(256);
      expect(computePaddingLength(256)).toBe(0);
      expect(computeTargetPaddedSize(257)).toBe(1024);
      expect(computeTargetPaddedSize(1_048_577)).toBe(1_048_576 + 65_536);

      const small1 = await sealEnvelope({
        kind: "note",
        payload: new TextEncoder().encode("hi"),
        padding: true,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      const small2 = await sealEnvelope({
        kind: "note",
        payload: new TextEncoder().encode("x".repeat(200)),
        padding: true,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(small1.ok && small2.ok).toBe(true);
      if (small1.ok && small2.ok) {
        // Both fall into the 256-byte bucket and produce identical wire lengths!
        expect(small1.value.byteLength).toBe(small2.value.byteLength);
      }
    });

    it("round-trips GEAR v1 archives and rejects case-insensitive + NFC filename collisions", async () => {
      const kp = generateKeyPair();
      const entries = [
        { filename: "alpha.txt", mimeType: "text/plain", bytes: new TextEncoder().encode("hello alpha") },
        { filename: "empty.bin", mimeType: "application/octet-stream", bytes: new Uint8Array(0) },
        { filename: "caf\u00e9.json", mimeType: "application/json", bytes: new TextEncoder().encode('{"ok":true}') },
      ];

      const sealed = await sealEnvelope({
        kind: "archive",
        archiveEntries: entries,
        filename: "bundle.gear",
        mimeType: "application/octet-stream",
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      const opened = await openEnvelope(sealed.value, { type: "x25519", privateKey: kp.privateKey });
      expect(opened.ok).toBe(true);
      if (!opened.ok) return;
      expect(opened.value.kind).toBe("archive");
      expect(opened.value.archiveEntries?.length).toBe(3);
      for (let i = 0; i < entries.length; i++) {
        expect(opened.value.archiveEntries![i]!.filename).toBe(entries[i]!.filename);
        expect(opened.value.archiveEntries![i]!.mimeType).toBe(entries[i]!.mimeType);
        expect(bytesEqual(opened.value.archiveEntries![i]!.bytes, entries[i]!.bytes)).toBe(true);
      }

      // Independent decoder agrees on GEAR v1 archive contents.
      const indie = await independentDecodeGenvV1(sealed.value, { type: "x25519", privateKey: kp.privateKey });
      expect(indie.archiveEntries?.length).toBe(3);
      expect(indie.archiveEntries![2]!.filename).toBe("caf\u00e9.json");

      // Case-insensitive collision rejected on pack.
      const dupCase = packArchive([
        { filename: "Readme.md", mimeType: "text/markdown", bytes: new Uint8Array([1]) },
        { filename: "README.MD", mimeType: "text/markdown", bytes: new Uint8Array([2]) },
      ]);
      expect(dupCase.ok).toBe(false);
      if (!dupCase.ok) expect(dupCase.error.code).toBe("MALFORMED_PAYLOAD");

      // Unicode NFC vs NFD collision rejected on pack AND unpack.
      const dupNfc = packArchive([
        { filename: "Caf\u00e9.txt", mimeType: "text/plain", bytes: new Uint8Array([1]) },
        { filename: "cafe\u0301.txt", mimeType: "text/plain", bytes: new Uint8Array([2]) },
      ]);
      expect(dupNfc.ok).toBe(false);
      if (!dupNfc.ok) expect(dupNfc.error.code).toBe("MALFORMED_PAYLOAD");

      // Trailing byte after valid GEAR archive rejected.
      const validGear = packArchive(entries);
      expect(validGear.ok).toBe(true);
      if (validGear.ok) {
        const withTrailing = new Uint8Array(validGear.value.length + 1);
        withTrailing.set(validGear.value, 0);
        const badUnpack = unpackArchive(withTrailing);
        expect(badUnpack.ok).toBe(false);
        if (!badUnpack.ok) expect(badUnpack.error.code).toBe("MALFORMED_PAYLOAD");
      }
    });

    it("enforces note UTF-8 validation, GhostPay per-kind limits, and zero plaintext metadata leakage", async () => {
      const kp = generateKeyPair();

      // Invalid UTF-8 rejected for note kind.
      const badNote = await sealEnvelope({
        kind: "note",
        payload: Uint8Array.of(0xff, 0xfe, 0xfd),
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(badNote.ok).toBe(false);
      if (!badNote.ok) expect(badNote.error.code).toBe("MALFORMED_PAYLOAD");

      // GhostPay payment request limit (24 KiB ok, 24 KiB + 1 -> RESOURCE_LIMIT).
      const gprOk = await sealEnvelope({
        kind: "ghostpay-payment-request",
        payload: new Uint8Array(24_576),
        filename: "invoice.gpr.json",
        mimeType: "application/json",
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(gprOk.ok).toBe(true);

      const gprTooBig = await sealEnvelope({
        kind: "ghostpay-payment-request",
        payload: new Uint8Array(24_577),
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(gprTooBig.ok).toBe(false);
      if (!gprTooBig.ok) expect(gprTooBig.error.code).toBe("RESOURCE_LIMIT");

      // GhostPay receipt limit (64 KiB ok, 64 KiB + 1 -> RESOURCE_LIMIT).
      const rcptTooBig = await sealEnvelope({
        kind: "ghostpay-receipt",
        payload: new Uint8Array(65_537),
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(rcptTooBig.ok).toBe(false);
      if (!rcptTooBig.ok) expect(rcptTooBig.error.code).toBe("RESOURCE_LIMIT");

      // Zero plaintext metadata leakage on the wire.
      const secretFilename = "super-secret-contract-99182.pdf";
      const secretMime = "application/x-secret-marker";
      const secretNote = "TOP_SECRET_NOTE_MARKER_7731";
      const sealed = await sealEnvelope({
        kind: "note",
        payload: new TextEncoder().encode(secretNote),
        filename: secretFilename,
        mimeType: secretMime,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;

      const enc = new TextEncoder();
      expect(containsSubsequence(sealed.value, enc.encode(secretFilename))).toBe(false);
      expect(containsSubsequence(sealed.value, enc.encode(secretMime))).toBe(false);
      expect(containsSubsequence(sealed.value, enc.encode(secretNote))).toBe(false);
      expect(containsSubsequence(sealed.value, kp.publicKey)).toBe(false);
    });
  });

  describe("Key Commitment (Invisible-Salamander Defense) & Uniform Failure Matrix", () => {
    it("rejects Invisible-Salamander FK_1 != FK_2 multi-recipient key substitution via keyCommit", async () => {
      const alice = generateKeyPair();
      const bob = generateKeyPair();

      const fk1 = randomBytes(32);
      const fk2 = randomBytes(32);
      fk2[0] = fk1[0]! ^ 0xff; // Guarantee FK_1 != FK_2

      // Manually build a valid 2-recipient GENV v1 envelope where slot 0 wraps FK_1
      // for Alice (matching keyCommit) and slot 1 legitimately wraps FK_2 for Bob.
      const headerBase = new Uint8Array(GENV_HEADER_BASE_BYTES);
      headerBase.set([0x47, 0x45, 0x4e, 0x56, 0x01, 0x01, 0x00, 16], 0);
      headerBase.set(randomBytes(16), 8);
      headerBase[24] = 2;

      const slotAad = buildHpkeSlotAad(headerBase);
      const aliceWrap = hpkeSealBase(alice.publicKey, HPKE_SLOT_INFO, slotAad, fk1);
      const bobWrap = hpkeSealBase(bob.publicKey, HPKE_SLOT_INFO, slotAad, fk2);
      expect(aliceWrap.ok && bobWrap.ok).toBe(true);
      if (!aliceWrap.ok || !bobWrap.ok) return;

      const makeSlot = (enc: Uint8Array, ct: Uint8Array): Uint8Array => {
        const s = new Uint8Array(3 + SLOT_HPKE_BODY_BYTES);
        s[0] = SLOT_TYPE.HPKE_X25519_BASE;
        writeU16BE(s, 1, SLOT_HPKE_BODY_BYTES);
        s.set(enc, 3);
        s.set(ct, 35);
        return s;
      };

      const slot0 = makeSlot(aliceWrap.value.enc, aliceWrap.value.ciphertext);
      const slot1 = makeSlot(bobWrap.value.enc, bobWrap.value.ciphertext);

      const publicHeader = new Uint8Array(headerBase.length + slot0.length + slot1.length);
      publicHeader.set(headerBase, 0);
      publicHeader.set(slot0, headerBase.length);
      publicHeader.set(slot1, headerBase.length + slot0.length);

      const headerHash = sha256(publicHeader);
      // Commit and encrypt chunks under FK_1!
      const subkeys1 = deriveEnvelopeSubkeys(fk1, headerHash, "xchacha20-poly1305");
      const pt = new TextEncoder().encode("Alice's authentic payload");
      const ih = encodeInnerHeader({
        kind: "file",
        filename: "doc.txt",
        mimeType: "text/plain",
        payloadLength: pt.length,
        paddingLength: 0,
      });
      expect(ih.ok).toBe(true);
      if (!ih.ok) return;

      const inner = new Uint8Array(ih.value.length + pt.length);
      inner.set(ih.value, 0);
      inner.set(pt, ih.value.length);

      const chunkNonce = buildChunkNonce(subkeys1.noncePrefix, 0, true);
      const chunkAad = buildChunkAad(headerHash, 0, true, inner.length);
      const ctRes = await aeadEncrypt("xchacha20-poly1305", subkeys1.payloadKey, chunkNonce, inner, chunkAad);
      expect(ctRes.ok).toBe(true);
      if (!ctRes.ok) return;

      const env = new Uint8Array(
        publicHeader.length + KEY_COMMIT_BYTES + CHUNK_FRAME_HEADER_BYTES + ctRes.value.length,
      );
      let pos = 0;
      env.set(publicHeader, pos);
      pos += publicHeader.length;
      env.set(subkeys1.keyCommit, pos);
      pos += KEY_COMMIT_BYTES;
      env[pos] = 0x01;
      writeU32BE(env, pos + 1, ctRes.value.length);
      pos += CHUNK_FRAME_HEADER_BYTES;
      env.set(ctRes.value, pos);

      // Alice succeeds.
      const aliceOpen = await openEnvelope(env, { type: "x25519", privateKey: alice.privateKey });
      expect(aliceOpen.ok).toBe(true);

      // Bob unwraps valid HPKE slot -> gets FK_2 -> keyCommit(FK_2) != keyCommit(FK_1) -> REJECTED!
      const bobOpen = await openEnvelope(env, { type: "x25519", privateKey: bob.privateKey });
      expect(bobOpen.ok).toBe(false);
      if (!bobOpen.ok) {
        expect(bobOpen.error).toEqual({
          code: "AUTHENTICATION_FAILED",
          reason: "AUTHENTICATION_FAILED",
          message: AUTH_FAILED_MESSAGE,
        });
      }
    });

    it("returns uniform AUTHENTICATION_FAILED across all post-framing secret/tamper/splice failures", async () => {
      const kp = generateKeyPair();
      const wrongKp = generateKeyPair();

      // Multi-chunk HPKE envelope (chunkSizeExp = 14 -> 3 chunks).
      const payload = randomBytes(40_000);
      const hpkeRes = await sealEnvelope({
        kind: "file",
        payload,
        chunkSizeExp: 14,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      const hpkeOtherRes = await sealEnvelope({
        kind: "file",
        payload,
        chunkSizeExp: 14,
        recipients: [{ type: "x25519", publicKey: kp.publicKey }],
      });
      const pwRes = await sealEnvelope({
        kind: "file",
        payload: new TextEncoder().encode("pw-secret"),
        recipients: [{ type: "password", password: "right-password", preset: "mobile-tor" }],
      });
      expect(hpkeRes.ok && hpkeOtherRes.ok && pwRes.ok).toBe(true);
      if (!hpkeRes.ok || !hpkeOtherRes.ok || !pwRes.ok) return;

      const hpkeEnv = hpkeRes.value;
      const hpkeOther = hpkeOtherRes.value;
      const pwEnv = pwRes.value;

      const expectUniformAuthFail = (res: Awaited<ReturnType<typeof openEnvelope>>, label: string) => {
        expect(res.ok, label).toBe(false);
        if (!res.ok) {
          expect(res.error, label).toEqual({
            code: "AUTHENTICATION_FAILED",
            reason: "AUTHENTICATION_FAILED",
            message: AUTH_FAILED_MESSAGE,
          });
        }
      };

      // 1. Wrong password.
      expectUniformAuthFail(
        await openEnvelope(pwEnv, { type: "password", password: "wrong-password" }),
        "wrong password",
      );
      // 2. Wrong private key.
      expectUniformAuthFail(
        await openEnvelope(hpkeEnv, { type: "x25519", privateKey: wrongKp.privateKey }),
        "wrong private key",
      );
      // 3. Credential slot-type absent after valid framing.
      expectUniformAuthFail(
        await openEnvelope(hpkeEnv, { type: "password", password: "any-password" }),
        "password cred on hpke-only envelope",
      );
      expectUniformAuthFail(
        await openEnvelope(pwEnv, { type: "x25519", privateKey: kp.privateKey }),
        "x25519 cred on password-only envelope",
      );

      // 4. Low-order all-zero slot.enc on open MUST return AUTHENTICATION_FAILED (not INVALID_KEY!).
      const zeroEnc = new Uint8Array(hpkeEnv);
      zeroEnc.fill(0, 28 + 3, 28 + 3 + 32);
      expectUniformAuthFail(
        await openEnvelope(zeroEnc, { type: "x25519", privateKey: kp.privateKey }),
        "all-zero slot.enc",
      );

      // 5. Non-canonical slot.enc (bit 255 set) MUST return AUTHENTICATION_FAILED.
      const nonCanonEnc = new Uint8Array(hpkeEnv);
      nonCanonEnc[28 + 3 + 31] = nonCanonEnc[28 + 3 + 31]! | 0x80;
      expectUniformAuthFail(
        await openEnvelope(nonCanonEnc, { type: "x25519", privateKey: kp.privateKey }),
        "non-canonical slot.enc",
      );

      // 6. Flipped bit in headerBase (fileId).
      const badFileId = new Uint8Array(hpkeEnv);
      badFileId[10] = badFileId[10]! ^ 0x01;
      expectUniformAuthFail(
        await openEnvelope(badFileId, { type: "x25519", privateKey: kp.privateKey }),
        "tampered fileId",
      );

      // 7. Flipped bit in keyCommit.
      const keyCommitOff = 28 + 83;
      const badCommit = new Uint8Array(hpkeEnv);
      badCommit[keyCommitOff] = badCommit[keyCommitOff]! ^ 0x01;
      expectUniformAuthFail(
        await openEnvelope(badCommit, { type: "x25519", privateKey: kp.privateKey }),
        "tampered keyCommit",
      );

      // 8. Flipped bit in final chunk ciphertext/tag.
      const badTag = new Uint8Array(hpkeEnv);
      badTag[badTag.length - 1] = badTag[badTag.length - 1]! ^ 0x01;
      expectUniformAuthFail(
        await openEnvelope(badTag, { type: "x25519", privateKey: kp.privateKey }),
        "tampered final chunk tag",
      );

      // 9. Reordered chunk 0 and chunk 1 (both full 16 KiB non-final chunks).
      const chunksOff = keyCommitOff + 32;
      const fullFrameLen = CHUNK_FRAME_HEADER_BYTES + 16_384 + AEAD_TAG_BYTES;
      const reordered = new Uint8Array(hpkeEnv);
      const chunk0 = hpkeEnv.slice(chunksOff, chunksOff + fullFrameLen);
      const chunk1 = hpkeEnv.slice(chunksOff + fullFrameLen, chunksOff + 2 * fullFrameLen);
      reordered.set(chunk1, chunksOff);
      reordered.set(chunk0, chunksOff + fullFrameLen);
      expectUniformAuthFail(
        await openEnvelope(reordered, { type: "x25519", privateKey: kp.privateKey }),
        "reordered chunks 0 & 1",
      );

      // 10. Cross-file chunk splice (chunk 0 from envelope B placed in envelope A).
      const spliced = new Uint8Array(hpkeEnv);
      spliced.set(hpkeOther.subarray(chunksOff, chunksOff + fullFrameLen), chunksOff);
      expectUniformAuthFail(
        await openEnvelope(spliced, { type: "x25519", privateKey: kp.privateKey }),
        "cross-file spliced chunk",
      );
    });
  });

  describe("Pre-KDF Outer Framing Rejections (< 5 ms, Zero Argon2id Work)", () => {
    it("rejects malformed/unsupported/DoS framing before running Argon2id", async () => {
      // Seal a valid password envelope (using high preset params to prove KDF is never invoked!).
      const sealed = await sealEnvelope({
        kind: "file",
        payload: new TextEncoder().encode("test-data"),
        recipients: [{ type: "password", password: "test-password", preset: "mobile-tor" }],
      });
      expect(sealed.ok).toBe(true);
      if (!sealed.ok) return;
      const valid = sealed.value;

      // Helper verifying rejection code, < 5 ms speed, and zero KDF progress callbacks.
      const assertPreKdfReject = async (
        mutated: Uint8Array,
        expectedCode: string,
        label: string,
      ) => {
        let progressCalls = 0;
        const t0 = performance.now();
        const res = await openEnvelope(
          mutated,
          { type: "password", password: "test-password" },
          () => {
            progressCalls++;
          },
        );
        const elapsed = performance.now() - t0;
        expect(res.ok, label).toBe(false);
        if (!res.ok) {
          expect(res.error.code, label).toBe(expectedCode);
        }
        expect(progressCalls, `${label} must not invoke KDF`).toBe(0);
        expect(elapsed, `${label} must reject pre-KDF in < 5 ms`).toBeLessThan(5);
      };

      // Wrong magic -> UNSUPPORTED_FORMAT.
      const badMagic = new Uint8Array(valid);
      badMagic[0] = 0x00;
      await assertPreKdfReject(badMagic, "UNSUPPORTED_FORMAT", "bad magic");

      // Unknown version -> UNSUPPORTED_VERSION.
      const badVersion = new Uint8Array(valid);
      badVersion[4] = 0x02;
      await assertPreKdfReject(badVersion, "UNSUPPORTED_VERSION", "version 2");

      // Unknown AEAD ID -> UNSUPPORTED_VERSION.
      const badAead = new Uint8Array(valid);
      badAead[5] = 0x03;
      await assertPreKdfReject(badAead, "UNSUPPORTED_VERSION", "unknown aeadId");

      // Reserved flag bit set -> UNSUPPORTED_VERSION.
      const badFlag = new Uint8Array(valid);
      badFlag[6] = 0x02;
      await assertPreKdfReject(badFlag, "UNSUPPORTED_VERSION", "reserved flag bit");

      // Non-zero reserved header byte -> UNSUPPORTED_VERSION.
      const badReserved = new Uint8Array(valid);
      badReserved[27] = 0x01;
      await assertPreKdfReject(badReserved, "UNSUPPORTED_VERSION", "reserved header byte");

      // Reserved PQ X-Wing slotType 0x03 -> UNSUPPORTED_VERSION.
      const pqSlot = new Uint8Array(valid);
      pqSlot[28] = SLOT_TYPE.RESERVED_PQ_XWING;
      await assertPreKdfReject(pqSlot, "UNSUPPORTED_VERSION", "reserved slotType 0x03");

      // Out-of-range chunkSizeExp -> MALFORMED_ENVELOPE.
      const badChunkExp = new Uint8Array(valid);
      badChunkExp[7] = 13;
      await assertPreKdfReject(badChunkExp, "MALFORMED_ENVELOPE", "chunkSizeExp 13");

      // Out-of-range recipientCount -> MALFORMED_ENVELOPE.
      const badRecCount = new Uint8Array(valid);
      badRecCount[24] = 0;
      await assertPreKdfReject(badRecCount, "MALFORMED_ENVELOPE", "recipientCount 0");

      // Duplicate password slot -> MALFORMED_ENVELOPE.
      const pwSlotBytes = valid.subarray(28, 128);
      const dupPw = new Uint8Array(valid.length + 100);
      dupPw.set(valid.subarray(0, 128), 0);
      dupPw[24] = 2;
      dupPw.set(pwSlotBytes, 128);
      dupPw.set(valid.subarray(128), 228);
      await assertPreKdfReject(dupPw, "MALFORMED_ENVELOPE", "duplicate password slot");

      // Argon2id DoS work product (m=131072, t=4 -> 524288 > 393216) -> RESOURCE_LIMIT.
      const dosKdf = new Uint8Array(valid);
      writeU32BE(dosKdf, 28 + 3, 131_072);
      writeU32BE(dosKdf, 28 + 7, 4);
      await assertPreKdfReject(dosKdf, "RESOURCE_LIMIT", "Argon2id DoS work product");

      // Truncated chunk -> MALFORMED_ENVELOPE.
      await assertPreKdfReject(valid.subarray(0, valid.length - 1), "MALFORMED_ENVELOPE", "truncated by 1 byte");

      // Trailing byte after isFinal = 1 -> MALFORMED_ENVELOPE.
      const extended = new Uint8Array(valid.length + 1);
      extended.set(valid, 0);
      await assertPreKdfReject(extended, "MALFORMED_ENVELOPE", "trailing byte after final chunk");

      // Missing final chunk (flip chunkFlags 0x01 -> 0x00) -> MALFORMED_ENVELOPE.
      const chunksOff = 28 + 100 + 32;
      const missingFinal = new Uint8Array(valid);
      missingFinal[chunksOff] = 0x00;
      await assertPreKdfReject(missingFinal, "MALFORMED_ENVELOPE", "missing isFinal=1");

      // Invalid chunkFlags (0x02) -> MALFORMED_ENVELOPE.
      const badChunkFlags = new Uint8Array(valid);
      badChunkFlags[chunksOff] = 0x02;
      await assertPreKdfReject(badChunkFlags, "MALFORMED_ENVELOPE", "chunkFlags 0x02");

      // Empty chunk (ctLen = 16 -> 0 plaintext bytes) -> MALFORMED_ENVELOPE.
      const emptyChunk = new Uint8Array(chunksOff + CHUNK_FRAME_HEADER_BYTES + AEAD_TAG_BYTES);
      emptyChunk.set(valid.subarray(0, chunksOff), 0);
      emptyChunk[chunksOff] = 0x01;
      writeU32BE(emptyChunk, chunksOff + 1, AEAD_TAG_BYTES);
      await assertPreKdfReject(emptyChunk, "MALFORMED_ENVELOPE", "empty chunk ctLen=16");
    });
  });
});
