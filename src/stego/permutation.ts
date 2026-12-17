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
import {
  ELIGIBLE_PIXEL_BLOCK_SIZE,
  buildEligiblePixelBlockPrefixSums,
  resolveEligiblePixelIndexFromBlockPrefixSums,
  type EligiblePixelBlockIndex,
} from "./capacity.js";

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
 * distinct same-dimension covers. Checks optional `signal?.aborted` every 64 KiB chunk
 * (returning `null` if cancelled). Scratch buffer and hasher state are wiped in `finally`.
 */
export function computeLsbInvariantTop6Hash(rgba: Uint8Array): Uint8Array;
export function computeLsbInvariantTop6Hash(
  rgba: Uint8Array,
  signal: AbortSignal | undefined,
): Uint8Array | null;
export function computeLsbInvariantTop6Hash(
  rgba: Uint8Array,
  signal?: AbortSignal,
): Uint8Array | null {
  if (signal?.aborted) {
    return null;
  }
  const len = rgba.length;
  const scratch = new Uint8Array(Math.min(len, TOP6_HASH_SCRATCH_BYTES));
  const hasher = createSha256Hasher();
  try {
    let offset = 0;
    while (offset < len) {
      if (signal?.aborted) {
        return null;
      }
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
  private readonly eligibleBlockIndex: EligiblePixelBlockIndex | null;
  private readonly ownsBlockIndex: boolean;
  private swapKeys: Uint32Array = new Uint32Array(0);
  private swapVals: Uint32Array = new Uint32Array(0);
  private swapUsed: Uint8Array = new Uint8Array(0);
  private swapMask = 0;
  private swapCount = 0;
  private densePerm: Uint32Array | null = null;
  private sliceBuf: Uint8Array = new Uint8Array(0);
  private sliceOffset = 0;
  private blockCounter = 0;
  private cursor = 0;
  private wiped = false;

  constructor(
    chachaKey: Uint8Array,
    chachaNonce: Uint8Array,
    eligiblePixels: number,
    eligibleIndices: Uint32Array | EligiblePixelBlockIndex | null = null,
    ownsBlockIndex = false,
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
    if (eligibleIndices instanceof Uint32Array) {
      if (eligibleIndices.length !== eligiblePixels) {
        throw new RangeError("eligibleIndices length must match eligiblePixels.");
      }
      this.eligibleIndices = eligibleIndices;
      this.eligibleBlockIndex = null;
      this.ownsBlockIndex = false;
    } else if (eligibleIndices !== null) {
      const expectedBlocks = Math.ceil(eligibleIndices.totalPixels / ELIGIBLE_PIXEL_BLOCK_SIZE);
      if (
        eligibleIndices.eligiblePixels !== eligiblePixels ||
        eligibleIndices.blockPrefixSums.length !== expectedBlocks
      ) {
        throw new RangeError("eligibleBlockIndex metadata must match eligiblePixels.");
      }
      this.eligibleIndices = null;
      this.eligibleBlockIndex = eligibleIndices;
      this.ownsBlockIndex = ownsBlockIndex;
    } else {
      this.eligibleIndices = null;
      this.eligibleBlockIndex = null;
      this.ownsBlockIndex = false;
    }
    this.chachaKey = new Uint8Array(chachaKey);
    this.chachaNonce = new Uint8Array(chachaNonce);
    this.eligiblePixels = eligiblePixels;
  }

  private hashKey(k: number, mask: number): number {
    let h = k >>> 0;
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b) >>> 0;
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35) >>> 0;
    h ^= h >>> 16;
    return (h & mask) >>> 0;
  }

  private promoteToDense(): void {
    const E = this.eligiblePixels;
    const dense = new Uint32Array(E);
    for (let i = 0; i < E; i++) {
      dense[i] = i;
    }
    const oldKeys = this.swapKeys;
    const oldVals = this.swapVals;
    const oldUsed = this.swapUsed;
    for (let i = 0; i < oldKeys.length; i++) {
      if (oldUsed[i] !== 0) {
        dense[oldKeys[i]!] = oldVals[i]!;
      }
    }
    oldKeys.fill(0);
    oldVals.fill(0);
    oldUsed.fill(0);
    this.swapKeys = new Uint32Array(0);
    this.swapVals = new Uint32Array(0);
    this.swapUsed = new Uint8Array(0);
    this.swapMask = 0;
    this.swapCount = 0;
    this.densePerm = dense;
  }

  private ensureSwapCapacity(): void {
    if (this.densePerm !== null) return;
    const curCap = this.swapKeys.length;
    if (curCap !== 0 && (this.swapCount + 1) * 10 <= curCap * 7) {
      return;
    }
    const newCap = curCap === 0 ? 256 : curCap * 2;
    // Promote seamlessly to a single flat Uint32Array(E) once sparse table byte size
    // approaches dense table byte size (~4*E vs 9*newCap). Keeps peak RAM <= 64 MiB at 16 Mpx.
    if (this.eligiblePixels > 0 && newCap * 9 >= this.eligiblePixels * 4) {
      this.promoteToDense();
      return;
    }
    const newMask = newCap - 1;
    const oldKeys = this.swapKeys;
    const oldVals = this.swapVals;
    const oldUsed = this.swapUsed;

    const newKeys = new Uint32Array(newCap);
    const newVals = new Uint32Array(newCap);
    const newUsed = new Uint8Array(newCap);

    for (let i = 0; i < curCap; i++) {
      if (oldUsed[i] === 0) continue;
      const k = oldKeys[i]!;
      let slot = this.hashKey(k, newMask);
      while (newUsed[slot] !== 0) {
        slot = (slot + 1) & newMask;
      }
      newUsed[slot] = 1;
      newKeys[slot] = k;
      newVals[slot] = oldVals[i]!;
    }

    oldKeys.fill(0);
    oldVals.fill(0);
    oldUsed.fill(0);

    this.swapKeys = newKeys;
    this.swapVals = newVals;
    this.swapUsed = newUsed;
    this.swapMask = newMask;
  }

  private getSwap(k: number): number {
    if (this.densePerm !== null) {
      return this.densePerm[k]!;
    }
    if (this.swapCount === 0) return k;
    const mask = this.swapMask;
    const used = this.swapUsed;
    const keys = this.swapKeys;
    let slot = this.hashKey(k, mask);
    while (used[slot] !== 0) {
      if (keys[slot] === k) {
        return this.swapVals[slot]!;
      }
      slot = (slot + 1) & mask;
    }
    return k;
  }

  private setSwap(k: number, v: number): void {
    this.ensureSwapCapacity();
    if (this.densePerm !== null) {
      this.densePerm[k] = v;
      return;
    }
    const mask = this.swapMask;
    const used = this.swapUsed;
    const keys = this.swapKeys;
    const vals = this.swapVals;
    let slot = this.hashKey(k, mask);
    while (used[slot] !== 0) {
      if (keys[slot] === k) {
        vals[slot] = v;
        return;
      }
      slot = (slot + 1) & mask;
    }
    used[slot] = 1;
    keys[slot] = k;
    vals[slot] = v;
    this.swapCount++;
  }

  private deleteSwap(k: number): void {
    if (this.densePerm !== null) {
      this.densePerm[k] = 0;
      return;
    }
    if (this.swapCount === 0) return;
    const mask = this.swapMask;
    const used = this.swapUsed;
    const keys = this.swapKeys;
    const vals = this.swapVals;
    let i = this.hashKey(k, mask);
    while (used[i] !== 0) {
      if (keys[i] === k) {
        let j = (i + 1) & mask;
        while (used[j] !== 0) {
          const nat = this.hashKey(keys[j]!, mask);
          const canShift = i < j ? nat <= i || nat > j : nat <= i && nat > j;
          if (canShift) {
            keys[i] = keys[j]!;
            vals[i] = vals[j]!;
            i = j;
          }
          j = (j + 1) & mask;
        }
        used[i] = 0;
        keys[i] = 0;
        vals[i] = 0;
        this.swapCount--;
        return;
      }
      i = (i + 1) & mask;
    }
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

    const vk = this.getSwap(k);
    const vr = this.getSwap(r);
    if (r !== k) {
      this.setSwap(r, vk);
    }
    this.deleteSwap(k);
    this.cursor = k + 1;
    return vr;
  }

  /**
   * Yield the next permuted RGBA8 pixel index in `[0, width * height)`,
   * using the identity fast-path when `eligibleIndices === null` and
   * `eligibleBlockIndex === null`, or compact 64-pixel block prefix-sum binary search.
   */
  nextPixelIndex(): number {
    const ord = this.nextEligibleOrdinal();
    if (this.eligibleIndices !== null) {
      return this.eligibleIndices[ord]!;
    }
    if (this.eligibleBlockIndex !== null) {
      return resolveEligiblePixelIndexFromBlockPrefixSums(this.eligibleBlockIndex, ord);
    }
    return ord;
  }

  /** Best-effort zeroization of ChaCha20 key, nonce, active keystream slice, and swap table. */
  wipe(): void {
    wipeBytes(this.chachaKey, this.chachaNonce, this.sliceBuf);
    this.sliceBuf = new Uint8Array(0);
    this.sliceOffset = 0;
    this.swapKeys.fill(0);
    this.swapVals.fill(0);
    this.swapUsed.fill(0);
    this.swapKeys = new Uint32Array(0);
    this.swapVals = new Uint32Array(0);
    this.swapUsed = new Uint8Array(0);
    this.swapMask = 0;
    this.swapCount = 0;
    this.densePerm?.fill(0);
    this.densePerm = null;
    if (this.ownsBlockIndex && this.eligibleBlockIndex !== null) {
      this.eligibleBlockIndex.blockPrefixSums.fill(0);
    }
    this.wiped = true;
  }
}

export interface KeyedPermutationParams {
  readonly width: number;
  readonly height: number;
  readonly eligiblePixels: number;
  readonly rgba: Uint8Array;
  readonly eligibleIndices?: Uint32Array | EligiblePixelBlockIndex | null;
  readonly placementKey: string;
  readonly signal?: AbortSignal;
}

/**
 * Validate `placementKey` and derive a `SparsePixelPermutation` bound to the
 * cover's dimensions, eligible pixel count `E`, and LSB-invariant `top6Hash`.
 * When `eligibleIndices` is omitted, builds a compact `Uint32Array(Math.ceil(totalPixels / 64))`
 * (`<= 1 MiB` at 16 Mpx) 64-pixel block prefix-sum table (or `null` identity fast-path when all opaque).
 */
export function createKeyedPermutation(
  params: KeyedPermutationParams,
): Result<SparsePixelPermutation> {
  if (params.signal?.aborted) {
    return err("CANCELLED", "PERM_CANCELLED", "Keyed permutation derivation cancelled.");
  }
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
    const hashRes = computeLsbInvariantTop6Hash(params.rgba, params.signal);
    if (hashRes === null) {
      return err("CANCELLED", "PERM_CANCELLED", "Keyed permutation derivation cancelled.");
    }
    top6Hash = hashRes;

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

    let indexMap: Uint32Array | EligiblePixelBlockIndex | null;
    let ownsBlockIndex = false;
    if (params.eligibleIndices !== undefined) {
      indexMap = params.eligibleIndices;
    } else {
      indexMap = buildEligiblePixelBlockPrefixSums(params.rgba, params.eligiblePixels);
      ownsBlockIndex = indexMap !== null;
    }

    return ok(
      new SparsePixelPermutation(
        chachaKey,
        chachaNonce,
        params.eligiblePixels,
        indexMap,
        ownsBlockIndex,
      ),
    );
  } finally {
    wipeBytes(placementKeyUtf8, top6Hash, salt, ikm, prngSeed);
  }
}
