/**
 * Deterministic steganographic pixel sequences for GES1 Mode 0 (standard
 * sequential) and Mode 1 (keyed upward partial sparse Fisher-Yates over
 * RFC 8439 ChaCha20 keystream bound to an LSB-invariant cover digest).
 *
 * Strictly conforms to docs/STEGANOGRAPHY.md §3.4.
 */

import {
  chacha20Keystream,
  createSha256Hasher,
  hkdfSha256,
  sha256Concat,
  validatePasswordBytes,
} from "../crypto/index.js";
import { err, ok, wipeBytes, type Result } from "../shared/index.js";

const utf8Encoder = new TextEncoder();

export const GES1_PERM_SALT_DOMAIN = utf8Encoder.encode("GES1-PERM\0");
export const GES1_STEGO_KEY_DOMAIN = utf8Encoder.encode("GhostEnvelope-v1-StegoKey\0");
export const GES1_CHACHA_PERM_INFO = utf8Encoder.encode("GhostEnvelope-v1-ChaChaPerm");

const KEYSTREAM_SLICE_BYTES = 4096;
const KEYSTREAM_SLICE_BLOCKS = 64; // 4096 / 64-byte ChaCha20 blocks
const U32_SPACE = 0x1_0000_0000;
const PERM_SALT_BYTES = 54; // 10 + 4 + 4 + 4 + 32

function writeU32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

export interface PixelSequence {
  nextPixelIndex(): number;
  wipe(): void;
}

/**
 * Mode 0 (Standard Sequential): yields row-major opaque pixel indices in [0, width*height)
 * without allocating an index array even on semi-transparent images.
 */
export class SequentialPixelSequence implements PixelSequence {
  private readonly rgba: Uint8Array;
  private readonly totalPixels: number;
  private readonly eligiblePixels: number;
  private readonly allOpaque: boolean;
  private scanPixel = 0;
  private yielded = 0;

  constructor(rgba: Uint8Array, eligiblePixels: number) {
    this.rgba = rgba;
    this.totalPixels = rgba.length >>> 2;
    this.eligiblePixels = eligiblePixels;
    this.allOpaque = eligiblePixels === this.totalPixels && this.totalPixels * 4 === rgba.length;
  }

  nextPixelIndex(): number {
    if (this.yielded >= this.eligiblePixels) {
      throw new RangeError("SequentialPixelSequence exhausted.");
    }
    if (this.allOpaque) {
      this.yielded++;
      return this.scanPixel++;
    }
    const rgba = this.rgba;
    const total = this.totalPixels;
    while (this.scanPixel < total) {
      const p = this.scanPixel++;
      if (rgba[p * 4 + 3] === 255) {
        this.yielded++;
        return p;
      }
    }
    throw new RangeError("SequentialPixelSequence exhausted.");
  }

  wipe(): void {
    this.scanPixel = this.totalPixels;
    this.yielded = this.eligiblePixels;
  }
}

const TOP6_HASH_SCRATCH_BYTES = 65_536; // 64 KiB (multiple of 4)

/**
 * Compute the 32-byte LSB-invariant cover digest:
 * `SHA-256` over `width * height * 4` masked bytes `[R & 0xFC, G & 0xFC, B & 0xFC, A]`.
 *
 * Streams through a single 64 KiB scratch buffer (docs/STEGANOGRAPHY.md §3.4) to avoid
 * duplicating up to 64 MiB RGBA images in memory. 100% invariant across both 1-bit and
 * 2-bit RGB LSB embedding (alpha is never modified), preventing coordinate reuse across
 * distinct same-dimension covers. Scratch buffer and hasher state are wiped in `finally`.
 */
export function computeLsbInvariantTop6Hash(rgba: Uint8Array): Uint8Array {
  const len = rgba.length;
  const scratch = new Uint8Array(Math.min(len, TOP6_HASH_SCRATCH_BYTES));
  const hasher = createSha256Hasher();
  try {
    let offset = 0;
    while (offset < len) {
      const chunkLen = Math.min(scratch.length, len - offset);
      let j = 0;
      for (; j + 3 < chunkLen; j += 4) {
        const src = offset + j;
        scratch[j] = rgba[src]! & 0xfc;
        scratch[j + 1] = rgba[src + 1]! & 0xfc;
        scratch[j + 2] = rgba[src + 2]! & 0xfc;
        scratch[j + 3] = rgba[src + 3]!;
      }
      for (; j < chunkLen; j++) {
        const src = offset + j;
        scratch[j] = (src & 3) === 3 ? rgba[src]! : rgba[src]! & 0xfc;
      }
      hasher.update(chunkLen === scratch.length ? scratch : scratch.subarray(0, chunkLen));
      offset += chunkLen;
    }
    return hasher.digest();
  } finally {
    wipeBytes(scratch);
    hasher.destroy();
  }
}

/**
 * Mode 1 (Keyed Placement): frozen upward partial sparse Fisher-Yates permutation
 * over an RFC 8439 ChaCha20 keystream (4096-byte / 64-block slices starting at
 * counter = 0, u32 BE draws with exact top-threshold unbiased rejection sampling).
 */
export class SparsePixelPermutation implements PixelSequence {
  private readonly chachaKey: Uint8Array;
  private readonly chachaNonce: Uint8Array;
  private readonly eligiblePixels: number;
  private readonly eligibleIndices: Uint32Array | null;
  private readonly swaps = new Map<number, number>();
  private sliceBuf: Uint8Array = new Uint8Array(0);
  private sliceOffset = 0;
  private blockCounter = 0;
  private cursor = 0;
  private wiped = false;

  constructor(
    chachaKey: Uint8Array,
    chachaNonce: Uint8Array,
    eligiblePixels: number,
    eligibleIndices: Uint32Array | null = null,
  ) {
    if (chachaKey.length !== 32) {
      throw new RangeError("ChaCha20 permutation key must be 32 bytes.");
    }
    if (chachaNonce.length !== 12) {
      throw new RangeError("ChaCha20 permutation nonce must be 12 bytes.");
    }
    if (
      !Number.isSafeInteger(eligiblePixels) ||
      eligiblePixels < 0 ||
      eligiblePixels > 0xffffffff
    ) {
      throw new RangeError("eligiblePixels must be an integer in [0, 2^32 - 1].");
    }
    if (eligibleIndices !== null && eligibleIndices.length !== eligiblePixels) {
      throw new RangeError("eligibleIndices length must match eligiblePixels.");
    }
    this.chachaKey = new Uint8Array(chachaKey);
    this.chachaNonce = new Uint8Array(chachaNonce);
    this.eligiblePixels = eligiblePixels;
    this.eligibleIndices = eligibleIndices;
  }

  private nextU32(): number {
    if (this.sliceOffset >= this.sliceBuf.length) {
      wipeBytes(this.sliceBuf);
      this.sliceBuf = chacha20Keystream(
        this.chachaKey,
        this.chachaNonce,
        KEYSTREAM_SLICE_BYTES,
        this.blockCounter,
      );
      this.blockCounter += KEYSTREAM_SLICE_BLOCKS;
      this.sliceOffset = 0;
    }
    const o = this.sliceOffset;
    this.sliceOffset = o + 4;
    return (
      ((this.sliceBuf[o]! << 24) |
        (this.sliceBuf[o + 1]! << 16) |
        (this.sliceBuf[o + 2]! << 8) |
        this.sliceBuf[o + 3]!) >>>
      0
    );
  }

  /**
   * Yield the next permuted eligible-pixel ordinal in `[0, E)`.
   */
  nextEligibleOrdinal(): number {
    if (this.wiped) {
      throw new Error("SparsePixelPermutation has been wiped.");
    }
    const k = this.cursor;
    if (k >= this.eligiblePixels) {
      throw new RangeError("SparsePixelPermutation exhausted.");
    }
    const range = this.eligiblePixels - k;
    const limit = U32_SPACE - (U32_SPACE % range);
    let x = this.nextU32();
    while (x >= limit) {
      x = this.nextU32();
    }
    const r = k + (x % range);

    const vk = this.swaps.get(k) ?? k;
    const vr = this.swaps.get(r) ?? r;
    if (r !== k) {
      this.swaps.set(r, vk);
    }
    this.swaps.delete(k);
    this.cursor = k + 1;
    return vr;
  }

  /**
   * Yield the next permuted RGBA8 pixel index in `[0, width * height)`,
   * using the identity fast-path when `eligibleIndices === null`.
   */
  nextPixelIndex(): number {
    const ord = this.nextEligibleOrdinal();
    return this.eligibleIndices === null ? ord : this.eligibleIndices[ord]!;
  }

  /** Best-effort zeroization of ChaCha20 key, nonce, active keystream slice, and swap table. */
  wipe(): void {
    wipeBytes(this.chachaKey, this.chachaNonce, this.sliceBuf);
    this.sliceBuf = new Uint8Array(0);
    this.sliceOffset = 0;
    this.swaps.clear();
    this.wiped = true;
  }
}

export interface KeyedPermutationParams {
  readonly width: number;
  readonly height: number;
  readonly eligiblePixels: number;
  readonly rgba: Uint8Array;
  readonly eligibleIndices: Uint32Array | null;
  readonly placementKey: string;
}

/**
 * Validate `placementKey` and derive a `SparsePixelPermutation` bound to the
 * cover's dimensions, eligible pixel count `E`, and LSB-invariant `top6Hash`.
 */
export function createKeyedPermutation(
  params: KeyedPermutationParams,
): Result<SparsePixelPermutation> {
  const keyRes = validatePasswordBytes(params.placementKey);
  if (!keyRes.ok) {
    return err(
      "INVALID_KEY",
      keyRes.error.reason,
      "Placement key must be a non-empty UTF-8 string (1..1024 bytes, no lone surrogates).",
    );
  }

  const placementKeyUtf8 = keyRes.value;
  let top6Hash: Uint8Array | undefined;
  let salt: Uint8Array | undefined;
  let ikm: Uint8Array | undefined;
  let prngSeed: Uint8Array | undefined;

  try {
    top6Hash = computeLsbInvariantTop6Hash(params.rgba);

    salt = new Uint8Array(PERM_SALT_BYTES);
    salt.set(GES1_PERM_SALT_DOMAIN, 0);
    writeU32BE(salt, 10, params.width);
    writeU32BE(salt, 14, params.height);
    writeU32BE(salt, 18, params.eligiblePixels);
    salt.set(top6Hash, 22);

    ikm = sha256Concat(GES1_STEGO_KEY_DOMAIN, placementKeyUtf8);
    prngSeed = hkdfSha256(ikm, salt, GES1_CHACHA_PERM_INFO, 44);

    const chachaKey = prngSeed.subarray(0, 32);
    const chachaNonce = prngSeed.subarray(32, 44);

    return ok(
      new SparsePixelPermutation(
        chachaKey,
        chachaNonce,
        params.eligiblePixels,
        params.eligibleIndices,
      ),
    );
  } finally {
    wipeBytes(placementKeyUtf8, top6Hash, salt, ikm, prngSeed);
  }
}
