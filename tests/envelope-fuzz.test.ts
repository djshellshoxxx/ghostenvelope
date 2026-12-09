import { describe, it, expect } from "vitest";
import fc from "fast-check";
import {
  decodeBech32m,
  exportEncryptedKeyBackup,
  generateKeyPair,
  importEncryptedKeyBackup,
  parsePrivateKey,
  parsePublicKey,
} from "../src/crypto/index.js";
import {
  inspectEnvelope,
  openEnvelope,
  packArchive,
  sealEnvelope,
  unpackArchive,
} from "../src/envelope/index.js";

const FUZZ_SEED = 20260410;

describe("Seeded Fast-Check Fuzzing (5,000+ Runs)", () => {
  it("inspectEnvelope never throws on 1,500 arbitrary random inputs", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 512 }), (bytes) => {
        const res = inspectEnvelope(bytes);
        expect(typeof res.ok).toBe("boolean");
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
          expect(typeof res.error.message).toBe("string");
        }
      }),
      { seed: FUZZ_SEED, numRuns: 1_500 },
    );
  });

  it("openEnvelope never throws and rejects every mutated valid GENV v1 envelope (1,500 runs)", async () => {
    const kp = generateKeyPair();
    const sealed = await sealEnvelope({
      kind: "file",
      payload: new TextEncoder().encode("Fuzz target envelope payload with multiple bytes."),
      filename: "fuzz.bin",
      mimeType: "application/octet-stream",
      padding: true,
      recipients: [{ type: "x25519", publicKey: kp.publicKey }],
    });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;
    const base = sealed.value;

    const mutationArb = fc.oneof(
      // Single-bit flip anywhere in header, slot, keyCommit, chunk header, or ciphertext.
      fc.record({
        kind: fc.constant("flip" as const),
        index: fc.integer({ min: 0, max: base.length - 1 }),
        mask: fc.integer({ min: 1, max: 255 }),
      }),
      // Truncation to any strict prefix.
      fc.record({
        kind: fc.constant("truncate" as const),
        newLen: fc.integer({ min: 0, max: base.length - 1 }),
      }),
      // Append 1..32 random trailing bytes.
      fc.record({
        kind: fc.constant("append" as const),
        extra: fc.uint8Array({ minLength: 1, maxLength: 32 }),
      }),
      // Splice random bytes over a slice inside the envelope.
      fc.record({
        kind: fc.constant("overwrite" as const),
        index: fc.integer({ min: 0, max: base.length - 1 }),
        patch: fc.uint8Array({ minLength: 1, maxLength: 16 }),
      }),
    );

    await fc.assert(
      fc.asyncProperty(mutationArb, async (mut) => {
        let mutated: Uint8Array;
        if (mut.kind === "flip") {
          mutated = new Uint8Array(base);
          mutated[mut.index] = mutated[mut.index]! ^ mut.mask;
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
        }

        const res = await openEnvelope(mutated, { type: "x25519", privateKey: kp.privateKey });
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
          expect(res.error.message.length).toBeGreaterThan(0);
        }
      }),
      { seed: FUZZ_SEED + 1, numRuns: 1_500 },
    );
  });

  it("unpackArchive never throws on 1,000 random and mutated GEAR v1 buffers", () => {
    const packed = packArchive([
      { filename: "a.txt", mimeType: "text/plain", bytes: new TextEncoder().encode("alpha") },
      { filename: "b.bin", mimeType: "application/octet-stream", bytes: Uint8Array.of(1, 2, 3, 4) },
    ]);
    expect(packed.ok).toBe(true);
    if (!packed.ok) return;
    const base = packed.value;

    const gearInputArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 256 }),
      fc
        .record({
          index: fc.integer({ min: 0, max: base.length - 1 }),
          mask: fc.integer({ min: 1, max: 255 }),
        })
        .map(({ index, mask }) => {
          const copy = new Uint8Array(base);
          copy[index] = copy[index]! ^ mask;
          return copy;
        }),
      fc.integer({ min: 0, max: base.length - 1 }).map((len) => base.slice(0, len)),
      fc.uint8Array({ minLength: 1, maxLength: 16 }).map((tail) => {
        const out = new Uint8Array(base.length + tail.length);
        out.set(base, 0);
        out.set(tail, base.length);
        return out;
      }),
    );

    fc.assert(
      fc.property(gearInputArb, (bytes) => {
        const res = unpackArchive(bytes);
        expect(typeof res.ok).toBe("boolean");
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
        }
      }),
      { seed: FUZZ_SEED + 2, numRuns: 1_000 },
    );
  });

  it("importEncryptedKeyBackup never throws on 1,000 random and structurally mutated GEKB v1 buffers", async () => {
    const kp = generateKeyPair();
    const validRes = await exportEncryptedKeyBackup(kp.privateKey, "fuzz-backup-pw", "mobile-tor");
    expect(validRes.ok).toBe(true);
    if (!validRes.ok) return;
    const valid = validRes.value;

    // Fuzz random buffers and structural/header/param mutations (fast pre-KDF paths + bounds).
    const gekbInputArb = fc.oneof(
      fc.uint8Array({ minLength: 0, maxLength: 140 }),
      // Mutate magic, version, Argon2id m/t/p bytes (offsets 0..13).
      fc
        .record({
          offset: fc.integer({ min: 0, max: 13 }),
          mask: fc.integer({ min: 1, max: 255 }),
        })
        .map(({ offset, mask }) => {
          const copy = new Uint8Array(valid);
          copy[offset] = copy[offset]! ^ mask;
          // Ensure valid params aren't accidentally kept within slow KDF range when mutating m/t/p;
          // still exercises full parser and bounds checks.
          if (offset >= 5 && offset <= 12) {
            copy[13] = 2; // invalid parallelism guarantees fast deterministic rejection
          }
          return copy;
        }),
      // Truncated or extended lengths.
      fc.integer({ min: 0, max: 102 }).map((len) => valid.slice(0, len)),
      fc.uint8Array({ minLength: 1, maxLength: 16 }).map((extra) => {
        const out = new Uint8Array(valid.length + extra.length);
        out.set(valid, 0);
        out.set(extra, valid.length);
        return out;
      }),
    );

    await fc.assert(
      fc.asyncProperty(gekbInputArb, async (bytes) => {
        const res = await importEncryptedKeyBackup(bytes, "fuzz-backup-pw");
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(typeof res.error.code).toBe("string");
        }
      }),
      { seed: FUZZ_SEED + 3, numRuns: 1_000 },
    );
  });

  it("Bech32m & key parsers never throw on 1,000 arbitrary strings", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 120 }), (str) => {
        const r1 = decodeBech32m(str);
        const r2 = parsePublicKey(str);
        const r3 = parsePrivateKey(str);
        expect(typeof r1.ok).toBe("boolean");
        expect(typeof r2.ok).toBe("boolean");
        expect(typeof r3.ok).toBe("boolean");
      }),
      { seed: FUZZ_SEED + 4, numRuns: 1_000 },
    );
  });
});
