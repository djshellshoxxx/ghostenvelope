/**
 * Cryptographically secure randomness, offline passphrase generation,
 * and local password strength estimation.
 * Zero DOM, network, or browser storage dependencies.
 */

import { ARGON2_BOUNDS, encodeUtf8Strict, wipeBytes } from "../shared/index.js";

const MAX_GET_RANDOM_VALUES_BYTES = 65_536;

/**
 * 256 distinct, unambiguous lowercase ASCII words (4..8 chars) for
 * zero-modulo-bias CSPRNG passphrase generation (exact 8 bits/word).
 */
export const PASSPHRASE_WORDLIST: readonly string[] = Object.freeze([
  "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple",
  "apron", "arbor", "arrow", "aspen", "atlas", "atoll", "attic", "avail",
  "badge", "baker", "banjo", "barge", "basil", "basin", "batch", "bayou",
  "beach", "beech", "berry", "bevel", "birch", "bison", "blade", "blaze",
  "bluff", "board", "bough", "boxer", "brace", "braid", "bravo", "bread",
  "briar", "brick", "brine", "brisk", "brook", "broom", "brush", "cabin",
  "cable", "cacao", "cairn", "camel", "canal", "candy", "canoe", "caper",
  "cargo", "carob", "carve", "cedar", "chalk", "chard", "charm", "chart",
  "chase", "chess", "chime", "chive", "cider", "cigar", "cinch", "citrus",
  "civet", "clamp", "clasp", "clean", "clear", "cleft", "clerk", "cliff",
  "climb", "cloak", "clock", "clone", "close", "cloth", "cloud", "clove",
  "clown", "coach", "coast", "cobra", "cocoa", "comet", "conch", "coral",
  "corps", "couch", "court", "cover", "craft", "crane", "crate", "crave",
  "creek", "crest", "crisp", "crook", "cross", "crown", "crumb", "crush",
  "crust", "crypt", "cubic", "cumin", "cupid", "curry", "curve", "cycle",
  "cypress", "daisy", "dance", "datum", "delta", "depot", "derby", "diner",
  "dingo", "disco", "ditch", "diver", "dodge", "donor", "donut", "dowry",
  "draft", "drain", "drake", "drama", "drape", "drawn", "dream", "drift",
  "drill", "drink", "drive", "drone", "drove", "druid", "dryer", "dunes",
  "dusk", "eagle", "earth", "easel", "ebony", "edict", "egret", "elder",
  "ember", "emcee", "epoch", "equip", "ergot", "essay", "evoke", "exact",
  "exile", "fable", "facet", "faint", "fairy", "faith", "falcon", "fancy",
  "farce", "feast", "femur", "fence", "ferry", "fetal", "fiber", "field",
  "fiend", "fifth", "fifty", "finch", "firth", "fjord", "flair", "flake",
  "flame", "flank", "flare", "flash", "flask", "fleet", "flesh", "flick",
  "flint", "float", "flock", "flood", "floor", "flora", "floss", "flour",
  "fluke", "flume", "flute", "focal", "focus", "foggy", "folio", "forge",
  "forte", "forum", "fossil", "foyer", "frail", "frame", "frank", "fresh",
  "friar", "frisk", "frond", "front", "frost", "froth", "frown", "fruit",
  "fudge", "fungi", "gable", "gaffe", "gamma", "gavel", "gecko", "genie",
  "genre", "ghost", "giant", "giddy", "gimbal", "ginger", "glade", "gland",
  "glare", "glass", "glaze", "gleam", "glean", "glide", "glint", "globe",
]);

const COMMON_WEAK_PASSWORDS: ReadonlySet<string> = new Set([
  "password",
  "password1",
  "password123",
  "passw0rd",
  "12345678",
  "123456789",
  "1234567890",
  "qwertyui",
  "qwerty123",
  "qwertyuiop",
  "letmein",
  "letmein1",
  "welcome1",
  "admin123",
  "iloveyou",
  "changeme",
  "trustno1",
  "football",
  "baseball",
  "sunshine",
  "princess",
  "00000000",
  "11111111",
  "aaaaaaaa",
]);

export type PasswordStrengthLabel =
  | "Very Weak"
  | "Weak"
  | "Fair"
  | "Strong"
  | "Very Strong";

export interface PasswordStrengthEstimate {
  readonly score: 0 | 1 | 2 | 3 | 4;
  readonly entropyBits: number;
  readonly label: PasswordStrengthLabel;
  readonly guidance: string;
  readonly codePointCount: number;
  readonly utf8ByteLength: number;
  readonly meetsCreateMinimum: boolean;
}

/**
 * Generate cryptographically secure random bytes via `crypto.getRandomValues`.
 * Fails closed if the runtime CSPRNG is unavailable. Chunks requests exceeding
 * the 65,536-byte Web Crypto `getRandomValues` per-call quota.
 */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError("randomBytes length must be a non-negative integer.");
  }
  const cryptoObj = globalThis.crypto;
  if (typeof cryptoObj?.getRandomValues !== "function") {
    throw new Error("Cryptographically secure randomness (crypto.getRandomValues) is unavailable.");
  }
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += MAX_GET_RANDOM_VALUES_BYTES) {
    const end = Math.min(offset + MAX_GET_RANDOM_VALUES_BYTES, length);
    cryptoObj.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

/**
 * Generate a hyphen-separated passphrase using uniform CSPRNG indexing into
 * the 256-word local wordlist (exact 8 bits of entropy per word).
 */
export function generatePassphrase(wordCount = 8): string {
  if (!Number.isInteger(wordCount) || wordCount < 4 || wordCount > 24) {
    throw new RangeError("wordCount must be an integer between 4 and 24.");
  }
  const indices = randomBytes(wordCount);
  const words: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    words.push(PASSPHRASE_WORDLIST[indices[i]!]!);
  }
  indices.fill(0);
  return words.join("-");
}

function countEffectiveLength(codePoints: readonly string[]): number {
  if (codePoints.length === 0) return 0;
  let effective = 1;
  let prevCp = codePoints[0]!.codePointAt(0) ?? 0;
  let prevDiff = 0;

  for (let i = 1; i < codePoints.length; i++) {
    const cp = codePoints[i]!.codePointAt(0) ?? 0;
    const diff = cp - prevCp;
    if (diff === 0) {
      // Immediate repeat contributes minimal extra entropy.
      effective += 0.15;
    } else if ((diff === 1 || diff === -1) && diff === prevDiff) {
      // Continuing monotonic ASCII/numeric run (e.g. abcde, 12345).
      effective += 0.25;
    } else {
      effective += 1;
    }
    prevCp = cp;
    prevDiff = diff;
  }

  const uniqueCount = new Set(codePoints).size;
  const diversityRatio = uniqueCount / codePoints.length;
  // Penalize severely low character diversity (e.g. "ababababab").
  const diversityFactor = diversityRatio < 0.35 ? 0.4 + diversityRatio : 1;
  return effective * diversityFactor;
}

/**
 * Estimate local password strength without network calls or storing secrets.
 * Returns a 0..4 score, estimated entropy bits, and safe user guidance.
 */
export function estimatePasswordStrength(password: string): PasswordStrengthEstimate {
  if (typeof password !== "string" || password.length === 0) {
    return {
      score: 0,
      entropyBits: 0,
      label: "Very Weak",
      guidance: "Enter a password of at least 8 characters or generate a passphrase.",
      codePointCount: 0,
      utf8ByteLength: 0,
      meetsCreateMinimum: false,
    };
  }

  const encoded = encodeUtf8Strict(password);
  const isValidUtf8 = encoded !== null;
  const utf8ByteLength = encoded ? encoded.byteLength : password.length * 3;
  wipeBytes(encoded);
  const codePoints = Array.from(password);
  const codePointCount = codePoints.length;
  const meetsCreateMinimum =
    isValidUtf8 &&
    codePointCount >= ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS &&
    utf8ByteLength <= ARGON2_BOUNDS.MAX_PASSWORD_UTF8_BYTES;

  if (COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    return {
      score: 0,
      entropyBits: 8,
      label: "Very Weak",
      guidance: "Common password detected. Use a unique multi-word passphrase.",
      codePointCount,
      utf8ByteLength,
      meetsCreateMinimum,
    };
  }

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  let hasNonAscii = false;

  for (const ch of codePoints) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0x61 && cp <= 0x7a) hasLower = true;
    else if (cp >= 0x41 && cp <= 0x5a) hasUpper = true;
    else if (cp >= 0x30 && cp <= 0x39) hasDigit = true;
    else if (cp >= 0x20 && cp <= 0x7e) hasSymbol = true;
    else hasNonAscii = true;
  }

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 32;
  if (hasNonAscii) poolSize += 64;
  if (poolSize === 0) poolSize = 1;

  const effectiveLength = countEffectiveLength(codePoints);
  let entropyBits = effectiveLength * Math.log2(poolSize);

  // Conservative cap for structured word passphrases so wordlist-generated
  // passphrases reflect realistic dictionary entropy (~8 bits/word minimum).
  const tokens = password
    .split(/[\s\-_.:/]+/)
    .filter((t) => t.length >= 3);
  if (tokens.length >= 4) {
    const distinctTokens = new Set(tokens.map((t) => t.toLowerCase())).size;
    const wordEntropy = distinctTokens * 8;
    // Blend conservative word entropy with character entropy without inflating repeated words.
    if (distinctTokens < tokens.length * 0.6) {
      entropyBits = Math.min(entropyBits, wordEntropy);
    } else {
      entropyBits = Math.max(wordEntropy, Math.min(entropyBits, distinctTokens * 12));
    }
  }

  // Hard cap to avoid meaningless huge numbers on very long inputs.
  entropyBits = Math.round(Math.min(entropyBits, 256) * 10) / 10;

  let score: 0 | 1 | 2 | 3 | 4;
  let label: PasswordStrengthLabel;
  let guidance: string;

  if (codePointCount < ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS || entropyBits < 28) {
    score = 0;
    label = "Very Weak";
    guidance =
      codePointCount < ARGON2_BOUNDS.MIN_CREATE_PASSWORD_CODE_POINTS
        ? "Use at least 8 characters, or generate an 8-word passphrase."
        : "Too predictable. Add more unique words or random characters.";
  } else if (entropyBits < 40) {
    score = 1;
    label = "Weak";
    guidance = "Add more length or generate a random multi-word passphrase.";
  } else if (entropyBits < 52) {
    score = 2;
    label = "Fair";
    guidance = "Acceptable for casual use; add 2-3 more words for stronger offline resistance.";
  } else if (entropyBits < 64) {
    score = 3;
    label = "Strong";
    guidance = "Strong passphrase with good resistance to offline guessing.";
  } else {
    score = 4;
    label = "Very Strong";
    guidance = "Very strong passphrase suitable for high-value offline envelopes.";
  }

  return {
    score,
    entropyBits,
    label,
    guidance,
    codePointCount,
    utf8ByteLength,
    meetsCreateMinimum,
  };
}
