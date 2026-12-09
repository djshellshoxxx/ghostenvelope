/**
 * Frozen GhostEnvelope v1 protocol, carrier, and resource limit constants.
 * Zero runtime dependencies.
 */

export const GENV_MAGIC = Object.freeze([0x47, 0x45, 0x4e, 0x56] as const); // "GENV"
export const GEKB_MAGIC = Object.freeze([0x47, 0x45, 0x4b, 0x42] as const); // "GEKB"
export const GEAR_MAGIC = Object.freeze([0x47, 0x45, 0x41, 0x52] as const); // "GEAR"
export const GES1_MAGIC = Object.freeze([0x47, 0x45, 0x53, 0x31] as const); // "GES1"
export const PNG_MAGIC = Object.freeze([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const);

export const GENV_VERSION = 1;
export const GEKB_VERSION = 1;
export const GEAR_VERSION = 1;
export const INNER_HEADER_VERSION = 1;
export const KEY_VERSION_X25519 = 1;

export const AEAD_ID = Object.freeze({
  XCHACHA20_POLY1305: 0x01,
  AES_256_GCM: 0x02,
} as const);

export const SLOT_TYPE = Object.freeze({
  ARGON2ID_PW: 0x01,
  HPKE_X25519_BASE: 0x02,
  RESERVED_PQ_XWING: 0x03,
} as const);

export const PAYLOAD_KIND_ID = Object.freeze({
  file: 0x01,
  note: 0x02,
  archive: 0x03,
  "ghostpay-payment-request": 0x04,
  "ghostpay-receipt": 0x05,
} as const);

export type PayloadKind = keyof typeof PAYLOAD_KIND_ID;
export type AeadSuite = "xchacha20-poly1305" | "aes-256-gcm";
export type Argon2Preset = "mobile-tor" | "standard" | "high";

export interface Argon2Params {
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: 1;
}

export const ARGON2_BOUNDS = Object.freeze({
  MIN_MEMORY_KIB: 19_456, // 19 MiB OWASP floor
  MAX_MEMORY_KIB: 131_072, // 128 MiB ceiling
  MIN_ITERATIONS: 2,
  MAX_ITERATIONS: 6,
  PARALLELISM: 1 as const,
  MAX_WORK_PRODUCT: 393_216, // m * t <= 393,216 (2x high preset)
  SALT_BYTES: 16,
  MAX_PASSWORD_UTF8_BYTES: 1024,
  MIN_CREATE_PASSWORD_CODE_POINTS: 8,
} as const);

export const ARGON2_PRESETS: Readonly<Record<Argon2Preset, Argon2Params>> = Object.freeze({
  "mobile-tor": Object.freeze({ memoryKiB: 19_456, iterations: 2, parallelism: 1 }),
  standard: Object.freeze({ memoryKiB: 32_768, iterations: 2, parallelism: 1 }),
  high: Object.freeze({ memoryKiB: 65_536, iterations: 3, parallelism: 1 }),
});

export const GENV_HEADER_BASE_BYTES = 28;
export const SLOT_PW_BODY_BYTES = 97;
export const SLOT_HPKE_BODY_BYTES = 80;
export const KEY_COMMIT_BYTES = 32;
export const AEAD_TAG_BYTES = 16;
export const CHUNK_FRAME_HEADER_BYTES = 5;
export const MIN_INNER_HEADER_BYTES = 18;
export const MIN_GENV_V1_BYTES =
  GENV_HEADER_BASE_BYTES + (3 + SLOT_HPKE_BODY_BYTES) + KEY_COMMIT_BYTES + CHUNK_FRAME_HEADER_BYTES + MIN_INNER_HEADER_BYTES + AEAD_TAG_BYTES; // 182
export const GEKB_V1_BYTES = 103;

export const MIN_CHUNK_SIZE_EXP = 14; // 16 KiB
export const MAX_CHUNK_SIZE_EXP = 20; // 1 MiB
export const DEFAULT_CHUNK_SIZE_EXP = 16; // 64 KiB
export const MAX_RECIPIENT_SLOTS = 16;
export const MAX_ARCHIVE_FILES = 64;

export const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB
export const HARD_MAX_PAYLOAD_BYTES = 128 * 1024 * 1024; // 128 MiB
export const MAX_PADDING_BYTES = 1_048_576; // 1 MiB
export const MAX_INNER_HEADER_BYTES = 512;
export const MAX_INNER_OVERHEAD_BYTES = MAX_PADDING_BYTES + MAX_INNER_HEADER_BYTES;
export const MAX_ENVELOPE_OVERHEAD_BYTES = 4 * 1024 * 1024; // 4 MiB framing/padding headroom

export const PER_KIND_MAX_PAYLOAD_BYTES: Readonly<Record<PayloadKind, number>> = Object.freeze({
  file: HARD_MAX_PAYLOAD_BYTES,
  archive: HARD_MAX_PAYLOAD_BYTES,
  note: 4 * 1024 * 1024, // 4 MiB
  "ghostpay-payment-request": 24_576, // 24 KiB
  "ghostpay-receipt": 65_536, // 64 KiB
});

export const PADDING_BUCKETS = Object.freeze([
  256,
  1_024,
  4_096,
  16_384,
  65_536,
  262_144,
  1_048_576,
] as const);

export const APP_PNG_LIMITS = Object.freeze({
  maxFileBytes: 48 * 1024 * 1024, // 48 MiB (within HARD_PNG_LIMITS 256 MiB)
  maxWidth: 8_192,
  maxHeight: 8_192,
  maxPixels: 16_000_000,
  maxDecodedBytes: 128 * 1024 * 1024,
  maxChunks: 1_024,
});

export const GES1_HEADER_BYTES = 12;
export const GES1_HEADER_PIXELS = 32;
export const MAX_STEGO_ENVELOPE_BYTES = 11_999_976; // floor((16_000_000 - 32) * 3 * 2 / 8)

export const BECH32M_HRP = Object.freeze({
  PUBLIC: "gepub",
  PRIVATE: "gesec",
} as const);
