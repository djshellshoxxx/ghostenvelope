# GhostEnvelope v1 protocol design

**Status:** normative requirements and provisional wire-format sketch. **Do not implement a production protocol from this document until the open decisions and test vectors are reviewed.**

## Invariants

1. Plaintext is never embedded directly. The payload is authenticated-encrypted **before** carrier embedding.
2. Cryptographic keys/nonces are generated with a CSPRNG or obtained through a specified vetted KDF. Nonces must not repeat under the same key.
3. Envelope version, algorithms, sender-supplied content type, limits, compression flag (if any), and public derivation parameters are authenticated as AEAD associated data; outer locator data must never authorize behavior.
4. A successful extraction proves at most that the decrypted ciphertext authenticates under the chosen secret. It does **not** prove the identity of the sender.
5. All parsers are length-bounded, unambiguous, deterministic, and reject trailing or duplicate/unknown critical fields.
6. Decoder never blindly executes or renders extracted content as HTML, SVG, JavaScript, URL, or payment instructions.

## Envelope layering

```text
Typed payload (bounded; canonical bytes, schema vN)
  → content envelope: format version + type + length + random padding + payload
  → reviewed authenticated encryption (AEAD + authenticated metadata)
  → protected packet containing public KDF/key-exchange parameters + ciphertext
  → carrier framing: marker/version + embedded packet length + ECC parameters
  → versioned PNG pixel-domain embedding into lossless output PNG
```

An outer marker is necessary for extraction but is a detectable steganographic signature. A fixed marker is simple and robust for MVP, **not a stealth guarantee**. The design should explicitly test both marker-based and key-derived placement proposals before freezing v1; do not claim undetectability either way.

## Provisional encoding contract

- Choose a binary canonical format with fixed byte order and fixed-width lengths or tightly specified canonical varints; publish byte layouts, maximal sizes, parser state machine and unknown-version behavior.
- Public header may contain format/version/algorithm identifiers, public KDF parameters, salt, sender ephemeral public key, ciphertext size and an integrity-protected routing hint. **No plaintext invoice title, amount, addresses, identities, filenames, chain IDs, or message contents.**
- Password mode: Argon2id with measured mobile-safe parameters, unique salt, explicit min/max limits and audited AEAD key derivation. Reject maliciously inflated KDF cost before allocation.
- Recipient mode: use a vetted sealed-box/HPKE-equivalent primitive backed by X25519 and authenticated encryption. Specify sender ephemeral key lifecycle, domain separation and recipient key identification without leaking stable identifiers. Public key authenticity is external to the encryption primitive.
- AEAD: evaluate XChaCha20-Poly1305 via audited libsodium bindings versus a fully specified alternative; define domain separation and strict serialization. No DIY crypto.
- Implement independent known-answer vectors for each mode and a cross-language decoder before declaring the wire format stable.
- Consider padding to size buckets to reduce exact length disclosure. No compression of attacker-controlled mixed-origin secrets.

## PNG v1 carrier

- Input: explicitly restricted, non-animated PNG; validate width, height, decoded pixel format, bit depth, alpha, ICC/gamma metadata, ancillary chunks and resource limits.
- Normalize to a single documented pixel representation; preserve visually important channel properties but warn about stripping metadata. Strip or deliberately regenerate ancillary metadata on output according to a documented privacy policy.
- Calculate capacity from usable pixel channels and embedding rate minus length framing and integrity/ECC overhead. Never truncate ciphertext.
- Proposed baseline: one least-significant bit in eligible RGB channels after deterministic normalization, with an evaluated keyed shuffle of eligible positions where appropriate. Define pixel iteration order, seed derivation, alpha behavior and capacity accounting exactly. Avoid embedding into fully transparent pixels and avoid externally observable format inconsistencies.
- Write a valid lossless PNG, then re-decode and independently extract/decrypt the resulting bytes before offering export.
- Detect image transformation; do not promise robustness to resize, recompression, screenshot, or lossy conversion.
- Output must preserve ordinary viewability. Publish measurable distortion (PSNR/SSIM where justified), error rate, file-size change, and statistical detectability under a reproducible baseline. None alone proves stealth.

## Limits and errors

Set initial conservative tested limits before implementing: carrier bytes, decoded pixels, payload bytes, KDF memory/iterations, max password attempts per UI session (not a substitute for password entropy), processing time and worker concurrency. Define bounded typed errors: UNSUPPORTED_FORMAT, CAPACITY_EXCEEDED, MALFORMED_CARRIER, MALFORMED_ENVELOPE, AUTHENTICATION_FAILED, UNSUPPORTED_VERSION, RESOURCE_LIMIT, CANCELLED. Do not distinguish wrong password from deliberately modified ciphertext in an externally observable way.

## Interoperability and compatibility

Publish canonical synthetic invoice fixtures, round-trip images, exact expected extracted bytes, ciphertext tampering vectors, corrupted PNG/chunk/trailer vectors, unsupported version vectors and a manifest with algorithm and schema versions. Every change to wire encoding requires a version migration strategy and backwards-compatibility decision. Future media formats are separate carrier versions and must not silently reuse incompatible assumptions.

## Open security decisions

**Gate G-CRYPTO:** choose one vetted implementation and precisely specify the encrypted packet, authenticated header and nonce semantics, based on independent review.

**Gate G-STEGO:** freeze pixel representation, placement, framing, limits, and extraction sync; document detectability and transformation failure.

**Gate G-INTEROP:** verify the actual GhostPay invoice/receipt format and signature verification semantics before promising compatibility.
