/**
 * `GENV` v1 envelope decryption (`openEnvelope`) with strict pre-crypto outer
 * framing, uniform `AUTHENTICATION_FAILED` post-framing failure handling,
 * constant-count HPKE slot scan, constant-time `keyCommit` verification,
 * single-allocation decryption through `isFinal = 1`, and wipe-on-error.
 */

import {
  AEAD_TAG_BYTES,
  CHUNK_FRAME_HEADER_BYTES,
  DEFAULT_MAX_PAYLOAD_BYTES,
  KEY_COMMIT_BYTES,
  type Result,
  ok,
  err,
  authFailed,
  isUint8Array,
  isSharedBuffer,
  wipeBytes,
} from "../shared/index.js";
import {
  aeadDecrypt,
  constantTimeEqual,
  deriveArgon2id,
  hkdfSha256,
  hpkeOpenBase,
  isAllZeroConstantTime,
  sha256,
  validatePasswordBytes,
  xchachaDecrypt,
} from "../crypto/index.js";
import {
  HPKE_SLOT_INFO,
  KEY_COMMIT_INFO,
  type EnvelopeOptions,
  type OpenedEnvelope,
  type UnlockCredential,
  buildChunkAad,
  buildChunkNonce,
  buildHpkeSlotAad,
  buildPasswordSlotAad,
  deriveEnvelopeSubkeys,
  parseInnerStream,
  parseOuterEnvelope,
  readU32BE,
} from "./format.js";

/**
 * Authenticate and decrypt a `GENV` v1 envelope using a password or X25519 private key.
 * Validates the complete outer framing before executing Argon2id, HPKE, or AEAD.
 */
export async function openEnvelope(
  bytes: Uint8Array,
  cred: UnlockCredential,
  onProgress?: (percent: number, stage: string) => void,
  options?: EnvelopeOptions,
): Promise<Result<OpenedEnvelope>> {
  // Step 1: Complete pre-crypto outer framing validation.
  const parsedRes = parseOuterEnvelope(bytes, options);
  if (!parsedRes.ok) return parsedRes;
  const parsed = parsedRes.value;

  // Step 2: Validate caller credential shape before KDF/DH.
  if (cred === null || typeof cred !== "object") {
    return err("INVALID_KEY", "INVALID_CREDENTIAL", "Unlock credential is missing or invalid.");
  }

  let passwordUtf8: Uint8Array | undefined;
  if (cred.type === "password") {
    const pwRes = validatePasswordBytes(cred.password);
    if (!pwRes.ok) return pwRes;
    passwordUtf8 = pwRes.value;
  } else if (cred.type === "x25519") {
    if (
      !isUint8Array(cred.privateKey) ||
      isSharedBuffer(cred.privateKey) ||
      cred.privateKey.length !== 32 ||
      isAllZeroConstantTime(cred.privateKey)
    ) {
      return err("INVALID_KEY", "INVALID_X25519_PRIVATE_KEY", "X25519 private key must be 32 non-zero bytes.");
    }
  } else {
    return err("INVALID_KEY", "UNSUPPORTED_CREDENTIAL_TYPE", "Unsupported unlock credential type.");
  }

  let fk: Uint8Array | undefined;
  let payloadKey: Uint8Array | undefined;
  let noncePrefix: Uint8Array | undefined;
  let decryptedStream: Uint8Array | undefined;

  try {
    const headerHash = sha256(parsed.publicHeader);

    // Step 3: Unwrap FK and verify keyCommit in constant time.
    // Every post-framing authentication failure returns uniform AUTHENTICATION_FAILED.
    if (cred.type === "password") {
      if (parsed.passwordSlot === null || passwordUtf8 === undefined) {
        return authFailed();
      }
      const slot = parsed.passwordSlot;
      let kek: Uint8Array | undefined;
      try {
        const kekRes = await deriveArgon2id(
          passwordUtf8,
          slot.salt,
          slot.params,
          onProgress ? (p) => onProgress(Math.round(p * 60), "kdf") : undefined,
        );
        if (!kekRes.ok) return authFailed();
        kek = kekRes.value;

        const slotAad = buildPasswordSlotAad(parsed.headerBase, slot.params, slot.salt, slot.wrapNonce);
        const unwrapped = xchachaDecrypt(kek, slot.wrapNonce, slot.wrappedFk, slotAad);
        if (!unwrapped.ok || unwrapped.value.byteLength !== 32) {
          if (unwrapped.ok) wipeBytes(unwrapped.value);
          return authFailed();
        }
        fk = unwrapped.value;
      } finally {
        wipeBytes(kek, passwordUtf8);
        passwordUtf8 = undefined;
      }

      const subkeys = deriveEnvelopeSubkeys(fk, headerHash, parsed.aead);
      payloadKey = subkeys.payloadKey;
      noncePrefix = subkeys.noncePrefix;
      const commitMatches = constantTimeEqual(subkeys.keyCommit, parsed.keyCommit);
      wipeBytes(subkeys.keyCommit);
      if (!commitMatches) {
        return authFailed();
      }
    } else {
      if (parsed.hpkeSlots.length === 0) {
        return authFailed();
      }

      // Constant-count scan over ALL HPKE slots without early exit.
      const slotAad = buildHpkeSlotAad(parsed.headerBase);
      const matchedFk = new Uint8Array(32);
      const dummyFk = new Uint8Array(32);
      let matchedFlag = 0;

      for (let i = 0; i < parsed.hpkeSlots.length; i++) {
        const slot = parsed.hpkeSlots[i]!;
        const unwrapped = hpkeOpenBase(
          slot.enc,
          cred.privateKey,
          HPKE_SLOT_INFO,
          slotAad,
          slot.wrappedFk,
        );

        const unwrappedOk = unwrapped.ok && unwrapped.value.byteLength === 32 ? 1 : 0;
        const candidateFk = unwrappedOk === 1 && unwrapped.ok ? unwrapped.value : dummyFk;
        const candidateCommit = hkdfSha256(
          candidateFk,
          headerHash,
          KEY_COMMIT_INFO,
          KEY_COMMIT_BYTES,
        );
        const commitOk = constantTimeEqual(candidateCommit, parsed.keyCommit) ? 1 : 0;
        const isValid = unwrappedOk & commitOk;

        // Latch first valid FK without data-dependent branching.
        const selectMask = -(isValid & (1 ^ matchedFlag)) & 0xff;
        for (let b = 0; b < 32; b++) {
          matchedFk[b] = (matchedFk[b]! & ~selectMask) | (candidateFk[b]! & selectMask);
        }
        matchedFlag |= isValid;

        wipeBytes(candidateCommit);
        if (unwrapped.ok) {
          wipeBytes(unwrapped.value);
        }
      }

      if (matchedFlag === 0) {
        wipeBytes(matchedFk);
        return authFailed();
      }

      fk = matchedFk;
      const subkeys = deriveEnvelopeSubkeys(fk, headerHash, parsed.aead);
      payloadKey = subkeys.payloadKey;
      noncePrefix = subkeys.noncePrefix;
      wipeBytes(subkeys.keyCommit);
    }

    // Step 4: Decrypt all chunks into a single contiguous buffer through isFinal = 1.
    decryptedStream = new Uint8Array(parsed.totalPlaintextBytes);
    const basePercent = cred.type === "password" ? 60 : 10;
    const decryptSpan = 100 - basePercent;

    let pos = parsed.chunksOffset;
    let outPos = 0;

    for (let chunkIdx = 0; chunkIdx < parsed.chunkCount; chunkIdx++) {
      const chunkFlags = bytes[pos]!;
      const ctLen = readU32BE(bytes, pos + 1);
      pos += CHUNK_FRAME_HEADER_BYTES;

      const isFinal = chunkFlags === 0x01;
      const ptLen = ctLen - AEAD_TAG_BYTES;
      const ciphertext = bytes.subarray(pos, pos + ctLen);
      pos += ctLen;

      const chunkNonce = buildChunkNonce(noncePrefix, chunkIdx, isFinal);
      const chunkAad = buildChunkAad(headerHash, chunkIdx, isFinal, ptLen);
      const ptRes = await aeadDecrypt(parsed.aead, payloadKey, chunkNonce, ciphertext, chunkAad);

      if (!ptRes.ok || ptRes.value.byteLength !== ptLen) {
        if (ptRes.ok) wipeBytes(ptRes.value);
        return authFailed();
      }

      decryptedStream.set(ptRes.value, outPos);
      wipeBytes(ptRes.value);
      outPos += ptLen;

      if (onProgress) {
        const pct = Math.min(
          100,
          basePercent + Math.round(((chunkIdx + 1) / parsed.chunkCount) * decryptSpan),
        );
        onProgress(pct, "decrypt");
      }
    }

    // Step 5: Parse and validate authenticated inner stream.
    const maxPayloadBytes = options?.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    const innerRes = parseInnerStream(decryptedStream, parsed.padded, maxPayloadBytes);
    if (!innerRes.ok) return innerRes;

    const inner = innerRes.value;
    const opened: OpenedEnvelope =
      inner.archiveEntries !== undefined
        ? {
            kind: inner.kind,
            payload: inner.payload,
            archiveEntries: inner.archiveEntries,
            filename: inner.filename,
            mimeType: inner.mimeType,
            aead: parsed.aead,
            padded: parsed.padded,
            authenticated: true,
          }
        : {
            kind: inner.kind,
            payload: inner.payload,
            filename: inner.filename,
            mimeType: inner.mimeType,
            aead: parsed.aead,
            padded: parsed.padded,
            authenticated: true,
          };

    return ok(opened);
  } finally {
    wipeBytes(passwordUtf8, fk, payloadKey, noncePrefix, decryptedStream);
  }
}
