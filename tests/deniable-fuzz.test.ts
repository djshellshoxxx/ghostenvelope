import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { GENV_V2_HPKE_SLOT_BYTES, GENV_V2_PW_WRAP_BYTES } from "../src/shared/index.js";
import { deriveKeyPairX25519 } from "../src/crypto/index.js";
import {
  encodeInnerHeaderV2,
  inspectEnvelope,
  openEnvelope,
  parseInnerStreamV2,
  sealDeniableEnvelope,
} from "../src/envelope/index.js";
import { independentDecodeGenvV2 } from "./independent-v2-decoder.js";

const FUZZ_SEED = 20260420;
const FIXED_IKM_PRIMARY = new Uint8Array(32).fill(0x11);
const FIXED_IKM_DECOY = new Uint8Array(32).fill(0x22);

describe("GENV v2 Seeded Fast-Check Fuzzing (4,200+ Runs)", () => {
  it("inspectEnvelope never throws on 1,500 random and GENV-v2-prefixed hostile inputs", () => {
    const genv2PrefixedArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 512 }),
      fc.uint8Array({ minLength: 0, maxLength: 1_600 }).map((tail) => {
        const out = new Uint8Array(5 + tail.length);
        out.set([0x47, 0x45, 0x4e, 0x56, 0x02], 0);
        out.set(tail, 5);
        return out;
      }),
    );

    fc.assert(
      fc.property(genv2PrefixedArb, (bytes) => {
        const res = inspectEnvelope(bytes);
        expect(typeof res.ok).toBe("boolean");
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
          expect(res.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: FUZZ_SEED, numRuns: 1_500 },
    );
  });

  it("openEnvelope never throws and rejects mutated GENV v2 envelopes (1,500 runs)", async () => {
    const kpPrimary = deriveKeyPairX25519(FIXED_IKM_PRIMARY);
    const kpDecoy = deriveKeyPairX25519(FIXED_IKM_DECOY);

    const sealed = await sealDeniableEnvelope({
      aead: "aes-256-gcm",
      primary: {
        kind: "file",
        payload: new TextEncoder().encode("Fuzz target GENV v2 confidential payload."),
        filename: "primary.bin",
        mimeType: "application/octet-stream",
        x25519PublicKeys: [kpPrimary.publicKey],
      },
      decoy: {
        kind: "note",
        payload: new TextEncoder().encode("Fuzz target GENV v2 decoy note."),
        filename: "decoy.txt",
        mimeType: "text/plain",
        x25519PublicKeys: [kpDecoy.publicKey],
      },
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const base = sealed.value.bytes;
    const S = GENV_V2_PW_WRAP_BYTES + GENV_V2_HPKE_SLOT_BYTES;
    const pubEnd = 57 + 2 * S;

    const mutationArb = fc.oneof(
      fc.record({
        kind: fc.constant("flip" as const),
        index: fc.integer({ min: 0, max: base.length - 1 }),
        mask: fc.integer({ min: 1, max: 255 }),
      }),
      fc.record({
        kind: fc.constant("truncate" as const),
        newLen: fc.integer({ min: 0, max: base.length - 1 }),
      }),
      fc.record({
        kind: fc.constant("append" as const),
        extra: fc.uint8Array({ minLength: 1, maxLength: 32 }),
      }),
      fc.record({
        kind: fc.constant("overwrite" as const),
        index: fc.integer({ min: 0, max: base.length - 1 }),
        patch: fc.uint8Array({ minLength: 1, maxLength: 16 }),
      }),
    );

    await fc.assert(
      fc.asyncProperty(mutationArb, async (mut) => {
        let mutated: Uint8Array;
        let touchesPublicOrLength = true;

        if (mut.kind === "flip") {
          mutated = new Uint8Array(base);
          mutated[mut.index] = mutated[mut.index]! ^ mut.mask;
          touchesPublicOrLength = mut.index < pubEnd;
        } else if (mut.kind === "truncate") {
          mutated = base.slice(0, mut.newLen);
        } else if (mut.kind === "append") {
          mutated = new Uint8Array(base.length + mut.extra.length);
          mutated.set(base, 0);
          mutated.set(mut.extra, base.length);
        } else {
          mutated = new Uint8Array(base);
          const sliceLen = Math.min(mut.patch.length, mutated.length - mut.index);
          let changed = false;
          for (let i = 0; i < sliceLen; i++) {
            if (mutated[mut.index + i] !== mut.patch[i]) changed = true;
            mutated[mut.index + i] = mut.patch[i]!;
          }
          if (!changed) {
            mutated[mut.index] = mutated[mut.index]! ^ 0xff;
          }
          touchesPublicOrLength = mut.index < pubEnd;
        }

        const r1 = await openEnvelope(mutated, { type: "x25519", privateKey: kpPrimary.privateKey });
        const r2 = await openEnvelope(mutated, { type: "x25519", privateKey: kpDecoy.privateKey });

        if (touchesPublicOrLength) {
          expect(r1.ok).toBe(false);
          expect(r2.ok).toBe(false);
        } else {
          // Mutating one compartment's keyCommit or ciphertext MUST reject that compartment
          expect(r1.ok && r2.ok).toBe(false);
        }
        if (!r1.ok) expect(r1.error.message.length).toBeGreaterThan(0);
        if (!r2.ok) expect(r2.error.message.length).toBeGreaterThan(0);
      }),
      { seed: FUZZ_SEED + 1, numRuns: 1_500 },
    );
  }, 60_000);

  it("parseInnerStreamV2 never throws on 1,000 random and mutated innerHeader v2 buffers", () => {
    const policyId = Uint8Array.from([
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    ]);
    const payload = new TextEncoder().encode("inner-fuzz-payload");
    const ihRes = encodeInnerHeaderV2({
      kind: "note",
      policyFlags: 0x05, // hasExpiresAtMs + isDeviceBound
      policyId,
      expiresAtMs: 1_900_000_000_000,
      maxExtractions: 0,
      filename: "note.txt",
      mimeType: "text/plain",
      payloadLength: payload.length,
      paddingLength: 512 - 47 - 8 - 10 - payload.length,
    });
    expect(ihRes.ok).toBe(true);
    if (!ihRes.ok) return;

    const validStream = new Uint8Array(512);
    validStream.set(ihRes.value, 0);
    validStream.set(payload, ihRes.value.length);

    const innerArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 600 }),
      fc
        .record({
          index: fc.integer({ min: 0, max: 511 }),
          mask: fc.integer({ min: 1, max: 255 }),
        })
        .map(({ index, mask }) => {
          const copy = new Uint8Array(validStream);
          copy[index] = copy[index]! ^ mask;
          return copy;
        }),
    );

    fc.assert(
      fc.property(innerArb, fc.boolean(), (stream, zeroDeviceId) => {
        const slotDeviceId = zeroDeviceId ? new Uint8Array(16) : policyId;
        const res = parseInnerStreamV2(stream, slotDeviceId, 64 * 1024 * 1024);
        expect(typeof res.ok).toBe("boolean");
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
          expect(res.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: FUZZ_SEED + 2, numRuns: 1_000 },
    );
  });

  it("constructive valid-request PBT: exact primary+decoy byte equality, independent v2 decoder oracle, and World 0 vs World 1 length indistinguishability (120 runs)", async () => {
    const kp1 = deriveKeyPairX25519(FIXED_IKM_PRIMARY);
    const kp2 = deriveKeyPairX25519(FIXED_IKM_DECOY);
    const fixedNow = 1_750_000_000_000;

    const safeNameArb = fc.constantFrom("", "report.bin", "notes-2026.dat", "dossier_alpha.bin");
    const validPolicyArb = fc.oneof(
      fc.constant(undefined),
      fc.record({
        expiresAtMs: fc.constantFrom(undefined, fixedNow + 60_000, fixedNow + 3_600_000),
        maxExtractions: fc.constantFrom(undefined, 0, 1, 5),
        isDeviceBound: fc.boolean(),
        expireOnSessionEnd: fc.boolean(),
      }).map((p) => ({
        ...(p.expiresAtMs !== undefined ? { expiresAtMs: p.expiresAtMs } : {}),
        ...(p.maxExtractions !== undefined ? { maxExtractions: p.maxExtractions } : {}),
        isDeviceBound: p.expireOnSessionEnd ? true : p.isDeviceBound,
        expireOnSessionEnd: p.expireOnSessionEnd,
      })),
    );

    const validReqArb = fc.record({
      aead: fc.constantFrom("aes-256-gcm" as const, "xchacha20-poly1305" as const),
      chunkSizeExp: fc.integer({ min: 14, max: 20 }),
      primaryPayload: fc.uint8Array({ minLength: 0, maxLength: 2_048 }),
      decoyPayload: fc.uint8Array({ minLength: 0, maxLength: 1_024 }),
      primaryFilename: safeNameArb,
      decoyFilename: safeNameArb,
      primaryPolicy: validPolicyArb,
      decoyPolicy: validPolicyArb,
    });

    await fc.assert(
      fc.asyncProperty(validReqArb, async (cfg) => {
        const sealedDual = await sealDeniableEnvelope({
          aead: cfg.aead,
          chunkSizeExp: cfg.chunkSizeExp,
          nowMs: fixedNow,
          primary: {
            kind: "file",
            payload: cfg.primaryPayload,
            filename: cfg.primaryFilename,
            mimeType: "application/octet-stream",
            x25519PublicKeys: [kp1.publicKey],
            ...(cfg.primaryPolicy !== undefined ? { policy: cfg.primaryPolicy } : {}),
          },
          decoy: {
            kind: "file",
            payload: cfg.decoyPayload,
            filename: cfg.decoyFilename,
            mimeType: "application/octet-stream",
            x25519PublicKeys: [kp2.publicKey],
            ...(cfg.decoyPolicy !== undefined ? { policy: cfg.decoyPolicy } : {}),
          },
        });
        expect(sealedDual.ok).toBe(true);
        if (!sealedDual.ok) return;

        // World 0 (single-compartment) vs World 1 (dual-compartment) exact wire byte-length indistinguishability.
        const sealedSingle = await sealDeniableEnvelope({
          aead: cfg.aead,
          chunkSizeExp: cfg.chunkSizeExp,
          nowMs: fixedNow,
          minSlotCapacityBytes: sealedDual.value.slotCapacityBytes,
          primary: {
            kind: "file",
            payload: cfg.primaryPayload,
            filename: cfg.primaryFilename,
            mimeType: "application/octet-stream",
            x25519PublicKeys: [kp1.publicKey],
            ...(cfg.primaryPolicy !== undefined ? { policy: cfg.primaryPolicy } : {}),
          },
        });
        expect(sealedSingle.ok).toBe(true);
        if (!sealedSingle.ok) return;
        expect(sealedSingle.value.bytes.byteLength).toBe(sealedDual.value.bytes.byteLength);

        const insp = inspectEnvelope(sealedDual.value.bytes);
        expect(insp.ok).toBe(true);
        if (insp.ok) {
          expect(insp.value.version).toBe(2);
          expect(insp.value.aead).toBe(cfg.aead);
          expect(insp.value.slotCapacityBytes).toBe(sealedDual.value.slotCapacityBytes);
        }

        const regMap = new Map(
          sealedDual.value.deviceKeyRegistrations.map((r) => [r.policyIdHex, r.deviceKey]),
        );
        const hooks = {
          nowMs: () => fixedNow + 1,
          resolveDeviceKey: (id: string) => {
            const k = regMap.get(id);
            return k
              ? { ok: true as const, deviceKey: new Uint8Array(k) }
              : {
                  ok: false as const,
                  code: "ENVELOPE_EXPIRED" as const,
                  reason: "DEVICE_KEY_MISSING_OR_DELETED",
                  message: "Missing",
                };
          },
        };

        // Open BOTH primary AND decoy via production openEnvelope and verify exact byte equality.
        const openedPrimary = await openEnvelope(
          sealedDual.value.bytes,
          { type: "x25519", privateKey: kp1.privateKey },
          undefined,
          { policyHooks: hooks },
        );
        expect(openedPrimary.ok).toBe(true);
        if (!openedPrimary.ok) return;
        expect(openedPrimary.value.payload).toEqual(cfg.primaryPayload);
        expect(openedPrimary.value.filename).toBe(cfg.primaryFilename);

        const openedDecoy = await openEnvelope(
          sealedDual.value.bytes,
          { type: "x25519", privateKey: kp2.privateKey },
          undefined,
          { policyHooks: hooks },
        );
        expect(openedDecoy.ok).toBe(true);
        if (!openedDecoy.ok) return;
        expect(openedDecoy.value.payload).toEqual(cfg.decoyPayload);
        expect(openedDecoy.value.filename).toBe(cfg.decoyFilename);

        // Cross-check BOTH compartments against the independent clean-room GENV v2 decoder oracle!
        const indiePrimary = await independentDecodeGenvV2(
          sealedDual.value.bytes,
          { type: "x25519", privateKey: kp1.privateKey },
          (id) => regMap.get(id),
        );
        const indieDecoy = await independentDecodeGenvV2(
          sealedDual.value.bytes,
          { type: "x25519", privateKey: kp2.privateKey },
          (id) => regMap.get(id),
        );
        expect(indiePrimary.matchedCompartment).not.toBe(indieDecoy.matchedCompartment);
        expect(indiePrimary.payload).toEqual(cfg.primaryPayload);
        expect(indiePrimary.filename).toBe(cfg.primaryFilename);
        expect(indieDecoy.payload).toEqual(cfg.decoyPayload);
        expect(indieDecoy.filename).toBe(cfg.decoyFilename);
        expect(indiePrimary.policyIdHex).toBe(openedPrimary.value.policy?.policyIdHex);
        expect(indieDecoy.policyIdHex).toBe(openedDecoy.value.policy?.policyIdHex);
      }),
      { seed: FUZZ_SEED + 3, numRuns: 120 },
    );
  }, 60_000);

  it("hostile/malformed sealDeniableEnvelope requests never throw and fail closed cleanly (150 runs)", async () => {
    const kp1 = deriveKeyPairX25519(FIXED_IKM_PRIMARY);
    const kp2 = deriveKeyPairX25519(FIXED_IKM_DECOY);
    const fixedNow = 1_750_000_000_000;

    const hostileReqArb = fc.record({
      aead: fc.constantFrom("aes-256-gcm" as const, "xchacha20-poly1305" as const),
      chunkSizeExp: fc.constantFrom(13, 14, 16, 21),
      overlappingKeys: fc.boolean(),
      primaryPayload: fc.uint8Array({ minLength: 0, maxLength: 256 }),
      decoyPayload: fc.uint8Array({ minLength: 0, maxLength: 256 }),
      filename: fc.constantFrom("../traversal.txt", "bad\x00name.bin", "safe.bin", "a/b.txt"),
      expiresAtMs: fc.constantFrom(undefined, -1, 0, fixedNow - 10_000, fixedNow + 60_000),
      maxExtractions: fc.constantFrom(undefined, -1, 0, 1_000_001),
      isDeviceBound: fc.boolean(),
      expireOnSessionEnd: fc.boolean(),
    });

    await fc.assert(
      fc.asyncProperty(hostileReqArb, async (cfg) => {
        const sealed = await sealDeniableEnvelope({
          aead: cfg.aead,
          chunkSizeExp: cfg.chunkSizeExp,
          nowMs: fixedNow,
          primary: {
            kind: "file",
            payload: cfg.primaryPayload,
            filename: cfg.filename,
            mimeType: "application/octet-stream",
            x25519PublicKeys: [kp1.publicKey],
            policy: {
              ...(cfg.expiresAtMs !== undefined ? { expiresAtMs: cfg.expiresAtMs } : {}),
              ...(cfg.maxExtractions !== undefined ? { maxExtractions: cfg.maxExtractions } : {}),
              isDeviceBound: cfg.isDeviceBound,
              expireOnSessionEnd: cfg.expireOnSessionEnd,
            },
          },
          decoy: {
            kind: "file",
            payload: cfg.decoyPayload,
            filename: "decoy.bin",
            mimeType: "application/octet-stream",
            x25519PublicKeys: [cfg.overlappingKeys ? kp1.publicKey : kp2.publicKey],
          },
        });
        expect(typeof sealed.ok).toBe("boolean");
        const mustFail =
          cfg.chunkSizeExp < 14 ||
          cfg.chunkSizeExp > 20 ||
          cfg.overlappingKeys ||
          cfg.filename !== "safe.bin" ||
          (cfg.expiresAtMs !== undefined && cfg.expiresAtMs !== 0 && cfg.expiresAtMs <= fixedNow) ||
          (cfg.maxExtractions !== undefined && (cfg.maxExtractions < 0 || cfg.maxExtractions > 1_000_000)) ||
          (cfg.expireOnSessionEnd && !cfg.isDeviceBound);
        if (mustFail) {
          expect(sealed.ok).toBe(false);
        }
        if (!sealed.ok) {
          expect(typeof sealed.error.code).toBe("string");
          expect(sealed.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: FUZZ_SEED + 4, numRuns: 150 },
    );
  });
});
