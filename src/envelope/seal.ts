/**
 * `GENV` v1 envelope sealing (`sealEnvelope`) supporting password (Argon2id +
 * XChaCha20-Poly1305) and 1..16 X25519 HPKE Base recipients, CMT-4 key
 * commitment, streaming canonical chunking, and optional size-bucket padding.
 */

import {
  AEAD_TAG_BYTES,
  ARGON2_PRESETS,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_CHUNK_SIZE_EXP,
  GENV_HEADER_BASE_BYTES,
  GENV_MAGIC,
  GENV_VERSION,
  KEY_COMMIT_BYTES,
  MAX_CHUNK_SIZE_EXP,
  MAX_RECIPIENT_SLOTS,
  MIN_CHUNK_SIZE_EXP,
  PER_KIND_MAX_PAYLOAD_BYTES,
  SLOT_HPKE_BODY_BYTES,
  SLOT_PW_BODY_BYTES,
  SLOT_TYPE,
  type AeadSuite,
  type Argon2Params,
  type Argon2Preset,
  type Result,
  ok,
  err,
  isUint8Array,
  isSharedBuffer,
  isPayloadKind,
  decodeUtf8Strict,
  wipeBytes,
} from "../shared/index.js";
import {
  aeadEncrypt,
  deriveArgon2id,
  hpkeSealBase,
  isCanonicalX25519PublicKey,
  randomBytes,
  sha256,
  validateArgon2Params,
  validatePasswordBytes,
  xchachaEncrypt,
} from "../crypto/index.js";
import { packArchive, unpackArchive } from "./archive.js";
import { computePaddingLength } from "./padding.js";
import {
  HPKE_SLOT_INFO,
  type EnvelopeOptions,
  type SealRequest,
  aeadSuiteToId,
  buildChunkAad,
  buildChunkNonce,
  buildHpkeSlotAad,
  buildPasswordSlotAad,
  deriveEnvelopeSubkeys,
  encodeInnerHeader,
  resolveMaxPayloadBytes,
  writeU16BE,
  writeU32BE,
} from "./format.js";

function resolveRecipientArgon2Params(
  preset?: Argon2Preset,
  params?: Argon2Params,
): Result<Argon2Params> {
  if (params !== undefined) {
    return validateArgon2Params(params);
  }
  const chosen = preset ?? "standard";
  if (chosen === "mobile-tor" || chosen === "standard" || chosen === "high") {
    return ok(ARGON2_PRESETS[chosen]);
  }
  return err("MALFORMED_ENVELOPE", "INVALID_ARGON2_PRESET", "Unknown Argon2id preset.");
}

type PreparedRecipient =
  | {
      readonly type: "password";
      readonly passwordUtf8: Uint8Array;
      readonly params: Argon2Params;
    }
  | {
      readonly type: "x25519";
      readonly publicKey: Uint8Array;
    };

/**
 * Seal a plaintext payload or multi-file `GEAR` v1 archive into a `GENV` v1 envelope.
 */
export async function sealEnvelope(
  req: SealRequest,
  onProgress?: (percent: number, stage: string) => void,
  options?: EnvelopeOptions,
): Promise<Result<Uint8Array>> {
  if (req === null || typeof req !== "object") {
    return err("MALFORMED_ENVELOPE", "INVALID_SEAL_REQUEST", "Seal request must be an object.");
  }

  if (!isPayloadKind(req.kind)) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_PAYLOAD_KIND", "Unsupported payload kind.");
  }

  const aead: AeadSuite = req.aead ?? "xchacha20-poly1305";
  const aeadId = aeadSuiteToId(aead);
  if (aeadId === null) {
    return err("UNSUPPORTED_VERSION", "UNSUPPORTED_AEAD_SUITE", "Unsupported AEAD cipher suite.");
  }

  const chunkSizeExp = req.chunkSizeExp ?? DEFAULT_CHUNK_SIZE_EXP;
  if (
    !Number.isInteger(chunkSizeExp) ||
    chunkSizeExp < MIN_CHUNK_SIZE_EXP ||
    chunkSizeExp > MAX_CHUNK_SIZE_EXP
  ) {
    return err(
      "MALFORMED_ENVELOPE",
      "INVALID_CHUNK_SIZE_EXP",
      "Chunk size exponent must be an integer between 14 and 20.",
    );
  }
  const chunkSizeBytes = 1 << chunkSizeExp;

  const padded = req.padding ?? false;
  if (typeof padded !== "boolean") {
    return err("MALFORMED_ENVELOPE", "INVALID_PADDING_FLAG", "Padding option must be a boolean.");
  }

  const filename = req.filename ?? "";
  const mimeType = req.mimeType ?? "";

  if (!Array.isArray(req.recipients) || req.recipients.length === 0) {
    return err("MALFORMED_ENVELOPE", "MISSING_RECIPIENTS", "Envelope requires between 1 and 16 recipients.");
  }
  if (req.recipients.length > MAX_RECIPIENT_SLOTS) {
    return err(
      "MALFORMED_ENVELOPE",
      "TOO_MANY_RECIPIENTS",
      "Envelope supports at most 16 recipient slots.",
    );
  }

  const maxPayloadRes = resolveMaxPayloadBytes(options);
  if (!maxPayloadRes.ok) return maxPayloadRes;
  const maxPayloadBytes = maxPayloadRes.value;
  const perKindLimit = Math.min(maxPayloadBytes, PER_KIND_MAX_PAYLOAD_BYTES[req.kind]);

  // Validate all recipients upfront before doing any expensive work.
  const preparedRecipients: PreparedRecipient[] = [];
  let passwordSlotCount = 0;

  try {
    for (let i = 0; i < req.recipients.length; i++) {
      const spec = req.recipients[i]!;
      if (spec === null || typeof spec !== "object") {
        return err("MALFORMED_ENVELOPE", "INVALID_RECIPIENT", "Recipient specification is malformed.");
      }
      if (spec.type === "password") {
        passwordSlotCount++;
        if (passwordSlotCount > 1) {
          return err(
            "MALFORMED_ENVELOPE",
            "DUPLICATE_PASSWORD_SLOT",
            "Envelope may contain at most one password recipient slot.",
          );
        }
        const pwRes = validatePasswordBytes(spec.password);
        if (!pwRes.ok) return pwRes;
        const paramsRes = resolveRecipientArgon2Params(spec.preset, spec.params);
        if (!paramsRes.ok) {
          wipeBytes(pwRes.value);
          return paramsRes;
        }
        preparedRecipients.push({
          type: "password",
          passwordUtf8: pwRes.value,
          params: paramsRes.value,
        });
      } else if (spec.type === "x25519") {
        if (!isCanonicalX25519PublicKey(spec.publicKey)) {
          return err(
            "INVALID_KEY",
            "INVALID_X25519_PUBLIC_KEY",
            "Recipient X25519 public key is invalid or non-canonical.",
          );
        }
        preparedRecipients.push({ type: "x25519", publicKey: spec.publicKey });
      } else {
        return err(
          "UNSUPPORTED_VERSION",
          "UNSUPPORTED_RECIPIENT_TYPE",
          "Unsupported recipient type.",
        );
      }
    }

    // Resolve and validate payload bytes according to kind.
    let payloadBytes: Uint8Array;
    let ownsPayloadBuffer = false;

    if (req.kind === "archive") {
      if (req.archiveEntries !== undefined) {
        const packed = packArchive(req.archiveEntries, perKindLimit);
        if (!packed.ok) return packed;
        payloadBytes = packed.value;
        ownsPayloadBuffer = true;
      } else if (req.payload !== undefined) {
        if (!isUint8Array(req.payload) || isSharedBuffer(req.payload)) {
          return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
        }
        if (req.payload.byteLength > perKindLimit) {
          return err("RESOURCE_LIMIT", "PAYLOAD_KIND_LIMIT_EXCEEDED", "Archive payload exceeds size limit.");
        }
        const verified = unpackArchive(req.payload, perKindLimit);
        if (!verified.ok) return verified;
        for (const entry of verified.value) wipeBytes(entry.bytes);
        payloadBytes = req.payload;
      } else {
        return err(
          "MALFORMED_PAYLOAD",
          "MISSING_ARCHIVE_PAYLOAD",
          "Archive envelope requires archiveEntries or a valid GEAR payload.",
        );
      }
    } else {
      if (req.payload === undefined || !isUint8Array(req.payload) || isSharedBuffer(req.payload)) {
        return err("MALFORMED_PAYLOAD", "INVALID_PAYLOAD_BUFFER", "Payload must be a non-shared Uint8Array.");
      }
      if (req.payload.byteLength > perKindLimit) {
        return err(
          "RESOURCE_LIMIT",
          "PAYLOAD_KIND_LIMIT_EXCEEDED",
          "Payload exceeds the per-kind protocol size ceiling.",
        );
      }
      if (req.kind === "note" && decodeUtf8Strict(req.payload) === null) {
        return err("MALFORMED_PAYLOAD", "INVALID_NOTE_UTF8", "Note payload must be valid UTF-8.");
      }
      payloadBytes = req.payload;
    }

    // Encode innerHeader to calculate exact unpadded size and optional padding.
    const probeHeaderRes = encodeInnerHeader({
      kind: req.kind,
      filename,
      mimeType,
      payloadLength: payloadBytes.byteLength,
      paddingLength: 0,
    });
    if (!probeHeaderRes.ok) {
      if (ownsPayloadBuffer) wipeBytes(payloadBytes);
      return probeHeaderRes;
    }

    const innerHeaderLen = probeHeaderRes.value.byteLength;
    const unpaddedTotal = innerHeaderLen + payloadBytes.byteLength;
    const paddingLength = padded ? computePaddingLength(unpaddedTotal) : 0;

    let innerHeader: Uint8Array | undefined;
    let fk: Uint8Array | undefined;
    let payloadKey: Uint8Array | undefined;
    let noncePrefix: Uint8Array | undefined;
    let chunkBuf: Uint8Array | undefined;

    try {
      if (paddingLength === 0) {
        innerHeader = probeHeaderRes.value;
      } else {
        wipeBytes(probeHeaderRes.value);
        const innerHeaderRes = encodeInnerHeader({
          kind: req.kind,
          filename,
          mimeType,
          payloadLength: payloadBytes.byteLength,
          paddingLength,
        });
        if (!innerHeaderRes.ok) {
          return innerHeaderRes;
        }
        innerHeader = innerHeaderRes.value;
      }
      const totalInnerBytes = unpaddedTotal + paddingLength;
      const chunkCount = Math.ceil(totalInnerBytes / chunkSizeBytes);

      // Build 28-byte Header Base.
      const headerBase = new Uint8Array(GENV_HEADER_BASE_BYTES);
      headerBase[0] = GENV_MAGIC[0];
      headerBase[1] = GENV_MAGIC[1];
      headerBase[2] = GENV_MAGIC[2];
      headerBase[3] = GENV_MAGIC[3];
      headerBase[4] = GENV_VERSION;
      headerBase[5] = aeadId;
      headerBase[6] = padded ? 0x01 : 0x00;
      headerBase[7] = chunkSizeExp;
      headerBase.set(randomBytes(16), 8);
      headerBase[24] = preparedRecipients.length;
      headerBase[25] = 0x00;
      headerBase[26] = 0x00;
      headerBase[27] = 0x00;

      fk = randomBytes(32);

      const slotBuffers: Uint8Array[] = [];
      let totalSlotBytes = 0;

      for (let i = 0; i < preparedRecipients.length; i++) {
        const rec = preparedRecipients[i]!;
        if (rec.type === "password") {
          const salt = randomBytes(16);
          const wrapNonce = randomBytes(24);
          let kek: Uint8Array | undefined;
          try {
            const kekRes = await deriveArgon2id(
              rec.passwordUtf8,
              salt,
              rec.params,
              onProgress ? (p) => onProgress(Math.round(p * 60), "kdf") : undefined,
            );
            if (!kekRes.ok) return kekRes;
            kek = kekRes.value;

            const slotAad = buildPasswordSlotAad(headerBase, rec.params, salt, wrapNonce);
            const wrappedRes = xchachaEncrypt(kek, wrapNonce, fk, slotAad);
            if (!wrappedRes.ok) return wrappedRes;

            const slot = new Uint8Array(3 + SLOT_PW_BODY_BYTES);
            slot[0] = SLOT_TYPE.ARGON2ID_PW;
            writeU16BE(slot, 1, SLOT_PW_BODY_BYTES);
            writeU32BE(slot, 3, rec.params.memoryKiB);
            writeU32BE(slot, 7, rec.params.iterations);
            slot[11] = rec.params.parallelism;
            slot.set(salt, 12);
            slot.set(wrapNonce, 28);
            slot.set(wrappedRes.value, 52);

            slotBuffers.push(slot);
            totalSlotBytes += slot.byteLength;
          } finally {
            wipeBytes(kek);
          }
        } else {
          const slotAad = buildHpkeSlotAad(headerBase);
          const hpkeRes = hpkeSealBase(rec.publicKey, HPKE_SLOT_INFO, slotAad, fk);
          if (!hpkeRes.ok) return hpkeRes;

          const slot = new Uint8Array(3 + SLOT_HPKE_BODY_BYTES);
          slot[0] = SLOT_TYPE.HPKE_X25519_BASE;
          writeU16BE(slot, 1, SLOT_HPKE_BODY_BYTES);
          slot.set(hpkeRes.value.enc, 3);
          slot.set(hpkeRes.value.ciphertext, 35);

          slotBuffers.push(slot);
          totalSlotBytes += slot.byteLength;
        }
      }

      const publicHeaderLen = GENV_HEADER_BASE_BYTES + totalSlotBytes;
      const totalOutBytes =
        publicHeaderLen +
        KEY_COMMIT_BYTES +
        totalInnerBytes +
        chunkCount * (CHUNK_FRAME_HEADER_BYTES + AEAD_TAG_BYTES);

      const out = new Uint8Array(totalOutBytes);
      out.set(headerBase, 0);
      let outPos = GENV_HEADER_BASE_BYTES;
      for (let i = 0; i < slotBuffers.length; i++) {
        const slot = slotBuffers[i]!;
        out.set(slot, outPos);
        outPos += slot.byteLength;
      }

      const publicHeader = out.subarray(0, publicHeaderLen);
      const headerHash = sha256(publicHeader);
      const subkeys = deriveEnvelopeSubkeys(fk, headerHash, aead);
      payloadKey = subkeys.payloadKey;
      noncePrefix = subkeys.noncePrefix;

      out.set(subkeys.keyCommit, outPos);
      outPos += KEY_COMMIT_BYTES;

      // Stream virtual inner plaintext (innerHeader || payload || CSPRNG padding).
      const innerHeaderEnd = innerHeader.byteLength;
      const payloadEnd = innerHeaderEnd + payloadBytes.byteLength;
      chunkBuf = new Uint8Array(Math.min(chunkSizeBytes, totalInnerBytes));

      const basePercent = passwordSlotCount > 0 ? 60 : 10;
      const encryptSpan = 100 - basePercent;

      let streamPos = 0;
      for (let chunkIdx = 0; chunkIdx < chunkCount; chunkIdx++) {
        const ptLen = Math.min(chunkSizeBytes, totalInnerBytes - streamPos);
        const chunkEnd = streamPos + ptLen;
        let dstOff = 0;
        let cur = streamPos;

        if (cur < innerHeaderEnd) {
          const takeEnd = Math.min(chunkEnd, innerHeaderEnd);
          chunkBuf.set(innerHeader.subarray(cur, takeEnd), dstOff);
          dstOff += takeEnd - cur;
          cur = takeEnd;
        }
        if (cur < payloadEnd && cur < chunkEnd) {
          const takeEnd = Math.min(chunkEnd, payloadEnd);
          chunkBuf.set(
            payloadBytes.subarray(cur - innerHeaderEnd, takeEnd - innerHeaderEnd),
            dstOff,
          );
          dstOff += takeEnd - cur;
          cur = takeEnd;
        }
        if (cur < chunkEnd) {
          const padSliceLen = chunkEnd - cur;
          const padSlice = randomBytes(padSliceLen);
          chunkBuf.set(padSlice, dstOff);
          wipeBytes(padSlice);
          dstOff += padSliceLen;
        }

        const isFinal = chunkIdx === chunkCount - 1;
        const chunkPlaintext = chunkBuf.subarray(0, ptLen);
        const chunkNonce = buildChunkNonce(noncePrefix, chunkIdx, isFinal);
        const chunkAad = buildChunkAad(headerHash, chunkIdx, isFinal, ptLen);

        let ctRes;
        try {
          ctRes = await aeadEncrypt(aead, payloadKey, chunkNonce, chunkPlaintext, chunkAad);
        } finally {
          wipeBytes(chunkNonce);
        }
        if (!ctRes.ok) return ctRes;

        out[outPos] = isFinal ? 0x01 : 0x00;
        writeU32BE(out, outPos + 1, ctRes.value.byteLength);
        outPos += CHUNK_FRAME_HEADER_BYTES;
        out.set(ctRes.value, outPos);
        outPos += ctRes.value.byteLength;

        streamPos = chunkEnd;
        if (onProgress) {
          const pct = Math.min(
            100,
            basePercent + Math.round(((chunkIdx + 1) / chunkCount) * encryptSpan),
          );
          onProgress(pct, "encrypt");
        }
      }

      return ok(out);
    } finally {
      wipeBytes(fk, payloadKey, noncePrefix, chunkBuf, innerHeader);
      if (ownsPayloadBuffer) {
        wipeBytes(payloadBytes);
      }
    }
  } finally {
    for (let i = 0; i < preparedRecipients.length; i++) {
      const rec = preparedRecipients[i]!;
      if (rec.type === "password") {
        wipeBytes(rec.passwordUtf8);
      }
    }
  }
}

export {
  computeV2SlotCapacity,
  sealDeniableEnvelope,
  type DeniableCompartmentRequest,
  type DeviceKeyRegistration,
  type SealDeniableRequest,
  type SealedDeniableEnvelope,
} from "./deniable.js";
