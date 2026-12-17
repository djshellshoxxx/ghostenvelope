import { describe, it, expect } from "vitest";
import fc from "fast-check";
import {
  decodeBech32m,
  encodeBech32m,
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
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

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

  it("GEAR archive property: unpackArchive(packArchive(files)) == files (250 runs)", () => {
    const mimeArb = fc.constantFrom(
      "text/plain",
      "application/octet-stream",
      "application/json",
      "image/png",
      "",
    );
    const fileListArb = fc
      .array(
        fc.record({
          baseName: fc.stringMatching(/^[a-zA-Z0-9_-]{1,24}$/),
          ext: fc.constantFrom(".txt", ".bin", ".json", ""),
          mimeType: mimeArb,
          bytes: fc.uint8Array({ minLength: 0, maxLength: 512 }),
        }),
        { minLength: 1, maxLength: 12 },
      )
      .map((items) =>
        items.map((item, idx) => ({
          filename: `${idx}_${item.baseName}${item.ext}`,
          mimeType: item.mimeType,
          bytes: item.bytes,
        })),
      );

    fc.assert(
      fc.property(fileListArb, (files) => {
        const packed = packArchive(files);
        expect(packed.ok).toBe(true);
        if (!packed.ok) return;

        const unpacked = unpackArchive(packed.value);
        expect(unpacked.ok).toBe(true);
        if (!unpacked.ok) return;

        expect(unpacked.value).toHaveLength(files.length);
        for (let i = 0; i < files.length; i++) {
          expect(unpacked.value[i]!.filename).toBe(files[i]!.filename);
          expect(unpacked.value[i]!.mimeType).toBe(files[i]!.mimeType);
          expect(unpacked.value[i]!.bytes).toEqual(files[i]!.bytes);
        }
      }),
      { seed: FUZZ_SEED + 5, numRuns: 250 },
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

  it("GEKB v1 property: any byte mutation across salt/nonce/ciphertext/tag offsets 14..102 fails with AUTHENTICATION_FAILED (20 runs)", async () => {
    const kp = generateKeyPair();
    const validRes = await exportEncryptedKeyBackup(kp.privateKey, "gekb-body-pw", "mobile-tor");
    expect(validRes.ok).toBe(true);
    if (!validRes.ok) return;
    const valid = validRes.value;

    // Cover every region (salt 14..29, nonce 30..53, ciphertext 54..86, tag 87..102) deterministically.
    await fc.assert(
      fc.asyncProperty(
        fc.oneof(
          fc.integer({ min: 14, max: 29 }),
          fc.integer({ min: 30, max: 53 }),
          fc.integer({ min: 54, max: 86 }),
          fc.integer({ min: 87, max: 102 }),
        ),
        fc.integer({ min: 1, max: 255 }),
        async (offset, mask) => {
          const mutated = new Uint8Array(valid);
          mutated[offset] = mutated[offset]! ^ mask;
          const res = await importEncryptedKeyBackup(mutated, "gekb-body-pw");
          expect(res.ok).toBe(false);
          if (!res.ok) {
            expect(res.error.code).toBe("AUTHENTICATION_FAILED");
          }
        },
      ),
      { seed: FUZZ_SEED + 6, numRuns: 20 },
    );
  }, 30_000);

  it("Bech32m property: roundtrip, mixed-case rejection, and 1..4-char substitution detection (500 runs)", () => {
    const hrpArb = fc.stringMatching(/^[a-z]{1,12}$/);
    const caseArb = hrpArb.chain((hrp) => {
      const maxDataWords = 90 - hrp.length - 1 - 6;
      const maxBytes = Math.floor((maxDataWords * 5) / 8);
      return fc.record({
        hrp: fc.constant(hrp),
        data: fc.uint8Array({ minLength: 0, maxLength: Math.min(40, maxBytes) }),
        errorCount: fc.integer({ min: 1, max: 4 }),
        errorSeed: fc.integer({ min: 0, max: 0x7fffffff }),
      });
    });

    fc.assert(
      fc.property(caseArb, ({ hrp, data, errorCount, errorSeed }) => {
        const encoded = encodeBech32m(hrp, data);
        expect(encoded.length).toBeLessThanOrEqual(90);

        // Exact lowercase & uppercase round-trips.
        const decLower = decodeBech32m(encoded);
        expect(decLower.ok).toBe(true);
        if (!decLower.ok) return;
        expect(decLower.value.hrp).toBe(hrp);
        expect(decLower.value.data).toEqual(data);

        const decUpper = decodeBech32m(encoded.toUpperCase());
        expect(decUpper.ok).toBe(true);
        if (decUpper.ok) {
          expect(decUpper.value.hrp).toBe(hrp);
          expect(decUpper.value.data).toEqual(data);
        }

        // Mixed-case rejection: uppercase the first HRP letter while leaving the rest lowercase.
        const mixed = encoded[0]!.toUpperCase() + encoded.slice(1);
        const decMixed = decodeBech32m(mixed);
        expect(decMixed.ok).toBe(false);
        if (!decMixed.ok) {
          expect(decMixed.error.code).toBe("INVALID_KEY");
          expect(decMixed.error.reason).toBe("BECH32M_MIXED_CASE");
        }

        // BIP-350 guarantees detection of ANY 1..4 character substitutions in the data+checksum part.
        const sep = encoded.lastIndexOf("1");
        const dataChars = encoded.slice(sep + 1).split("");
        const k = Math.min(errorCount, dataChars.length);
        const chosen = new Set<number>();
        let rng = errorSeed >>> 0;
        while (chosen.size < k) {
          rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
          chosen.add(rng % dataChars.length);
        }
        for (const pos of chosen) {
          const origIdx = BECH32_CHARSET.indexOf(dataChars[pos]!);
          rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
          const delta = 1 + (rng % (BECH32_CHARSET.length - 1));
          dataChars[pos] = BECH32_CHARSET[(origIdx + delta) % BECH32_CHARSET.length]!;
        }
        const mutated = `${encoded.slice(0, sep + 1)}${dataChars.join("")}`;
        const decMut = decodeBech32m(mutated);
        expect(decMut.ok).toBe(false);
        if (!decMut.ok) {
          expect(decMut.error.code).toBe("INVALID_KEY");
        }
      }),
      { seed: FUZZ_SEED + 7, numRuns: 500 },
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
