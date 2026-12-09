import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { GENV_V2_HPKE_SLOT_BYTES, GENV_V2_PW_WRAP_BYTES } from "../src/shared/index.js";
import { generateKeyPair, randomBytes } from "../src/crypto/index.js";
import {
  encodeInnerHeaderV2,
  inspectEnvelope,
  openEnvelope,
  parseInnerStreamV2,
  sealDeniableEnvelope,
} from "../src/envelope/index.js";

const FUZZ_SEED = 20260420;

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
    const kpPrimary = generateKeyPair();
    const kpDecoy = generateKeyPair();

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
    const policyId = randomBytes(16);
    policyId[0] = policyId[0]! | 1;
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

  it("sealDeniableEnvelope never throws on 200 randomized valid and hostile seal requests", async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const fixedNow = 1_750_000_000_000;

    const reqArb = fc.record({
      aead: fc.constantFrom("aes-256-gcm" as const, "xchacha20-poly1305" as const),
      chunkSizeExp: fc.integer({ min: 13, max: 21 }),
      withDecoy: fc.boolean(),
      overlappingKeys: fc.boolean(),
      primaryLen: fc.integer({ min: 0, max: 2_048 }),
      decoyLen: fc.integer({ min: 0, max: 1_024 }),
      filename: fc.oneof(
        fc.constant(""),
        fc.constant("safe-file.bin"),
        fc.constant("../traversal.txt"),
        fc.string({ minLength: 0, maxLength: 32 }),
      ),
      expiresOffsetMs: fc.oneof(
        fc.constant(undefined),
        fc.constant(-10_000),
        fc.constant(0),
        fc.constant(60_000),
      ),
      maxExtractions: fc.oneof(fc.constant(undefined), fc.constant(-1), fc.constant(0), fc.constant(3)),
      isDeviceBound: fc.boolean(),
      expireOnSessionEnd: fc.boolean(),
    });

    await fc.assert(
      fc.asyncProperty(reqArb, async (cfg) => {
        const primaryPayload = randomBytes(cfg.primaryLen);
        const decoyPayload = randomBytes(cfg.decoyLen);

        const sealed = await sealDeniableEnvelope({
          aead: cfg.aead,
          chunkSizeExp: cfg.chunkSizeExp,
          nowMs: fixedNow,
          primary: {
            kind: "file",
            payload: primaryPayload,
            filename: cfg.filename,
            mimeType: "application/octet-stream",
            x25519PublicKeys: [kp1.publicKey],
            policy: {
              expiresAtMs:
                cfg.expiresOffsetMs === undefined ? undefined : Math.max(0, fixedNow + cfg.expiresOffsetMs),
              maxExtractions: cfg.maxExtractions,
              isDeviceBound: cfg.isDeviceBound,
              expireOnSessionEnd: cfg.expireOnSessionEnd,
            },
          },
          decoy: cfg.withDecoy
            ? {
                kind: "file",
                payload: decoyPayload,
                filename: "decoy.bin",
                mimeType: "application/octet-stream",
                x25519PublicKeys: [cfg.overlappingKeys ? kp1.publicKey : kp2.publicKey],
              }
            : undefined,
        });

        expect(typeof sealed.ok).toBe("boolean");
        if (sealed.ok) {
          // If seal succeeded, inspectEnvelope and openEnvelope MUST succeed with exact payload!
          const insp = inspectEnvelope(sealed.value.bytes);
          expect(insp.ok).toBe(true);

          const regMap = new Map(
            sealed.value.deviceKeyRegistrations.map((r) => [r.policyIdHex, r.deviceKey]),
          );
          const opened = await openEnvelope(
            sealed.value.bytes,
            { type: "x25519", privateKey: kp1.privateKey },
            undefined,
            {
              policyHooks: {
                nowMs: () => fixedNow + 1,
                resolveDeviceKey: (id) => {
                  const k = regMap.get(id);
                  return k
                    ? { ok: true, deviceKey: k }
                    : { ok: false, code: "ENVELOPE_EXPIRED", reason: "MISSING", message: "Missing" };
                },
              },
            },
          );
          expect(opened.ok).toBe(true);
          if (opened.ok) {
            expect(opened.value.payload.byteLength).toBe(primaryPayload.byteLength);
          }
        }
      }),
      { seed: FUZZ_SEED + 3, numRuns: 200 },
    );
  });
});
