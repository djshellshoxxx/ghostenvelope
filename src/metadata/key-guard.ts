/**
 * Canonical shared metadata anti-fabrication & sensitive keyword classifier.
 * Used identically across PNG metadata extraction and metadata export planning
 * so obfuscated provenance/PII keys can never bypass sanitization.
 */

const KNOWN_PREFIX_RE = /^(?:EXIF|PNG:tEXt|PNG:iTXt|PNG:zTXt|PNG):/i;

export const PROTOTYPE_POLLUTION_KEYS = new Set<string>([
  "__proto__",
  "proto",
  "constructor",
  "prototype",
  "tostring",
  "valueof",
  "hasownproperty",
]);

export const FORBIDDEN_EXACT_COMPACT_KEYS = new Set<string>([
  "cai",
  "gps",
  "xmp",
  "iptc",
  "c2pa",
  "jumbf",
  "jumb",
  "ifd1",
  "imei",
  "imsi",
  "meid",
  "udid",
  "bssid",
  "uuid",
  "guid",
  "owner",
  "creator",
  "datetime",
  "serial",
  "location",
  "geotag",
  "gnss",
  "wgs84",
  "notary",
  "cose",
  "cms",
  "jws",
  "tpm",
  "tee",
]);

export const FORBIDDEN_SUBSTRING_COMPACT_PATTERNS: readonly string[] = [
  "c2pa",
  "jumbf",
  "contentcredential",
  "contentauthenticity",
  "synthid",
  "watermark",
  "provenance",
  "attestation",
  "notary",
  "digitalsignature",
  "cryptographicsignature",
  "signature",
  "x509",
  "certificate",
  "caimanifest",
  "caicredential",
  "cosesign1",
  "ed25519",
  "ecdsa",
  "pkcs7",
  "rfc3161",
  "secureenclave",
  "appattest",
  "playintegrity",
  "comadobexap",
  "gps",
  "latitude",
  "longitude",
  "altitude",
  "geolocation",
  "geotag",
  "location",
  "coordinates",
  "gnss",
  "wgs84",
  "serial",
  "serialnumber",
  "bodyserial",
  "lensserial",
  "cameraserial",
  "deviceserial",
  "imei",
  "imsi",
  "meid",
  "udid",
  "bssid",
  "uuid",
  "guid",
  "imageuniqueid",
  "uniqueid",
  "documentid",
  "instanceid",
  "owner",
  "cameraowner",
  "ownername",
  "creator",
  "deviceid",
  "hardwareid",
  "macaddress",
  "makernote",
  "thumbnail",
  "ifd1",
  "rawprofiletype",
  "creationtime",
  "datetimeoriginal",
  "datetimedigitized",
  "datetime",
  "author",
  "artist",
  "copyright",
  "xmp",
  "iptc",
];

export const LOCATION_COMPACT_PATTERNS: readonly string[] = [
  "gps",
  "latitude",
  "longitude",
  "altitude",
  "geolocation",
  "geotag",
  "location",
  "coordinates",
  "gnss",
  "wgs84",
];

export const COMPAT_FOLD_MAP: Readonly<Record<string, string>> = Object.freeze({
  ß: "ss",
  æ: "ae",
  œ: "oe",
  ø: "o",
  đ: "d",
  ð: "d",
  ł: "l",
  þ: "th",
  "⁰": "0",
  "¹": "1",
  "²": "2",
  "³": "3",
  "⁴": "4",
  "⁵": "5",
  "⁶": "6",
  "⁷": "7",
  "⁸": "8",
  "⁹": "9",
});

export function stripKnownMetadataPrefix(rawKey: string): string {
  return rawKey.trim().replace(KNOWN_PREFIX_RE, "").trim();
}

export function compactMetadataKey(rawKey: string): string {
  const folded = rawKey
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[ßæœøđðłþ⁰¹²³⁴⁵⁶⁷⁸⁹]/g, (ch) => COMPAT_FOLD_MAP[ch] ?? ch);
  return folded.replace(/[^a-z0-9]/g, "");
}

/**
 * Canonical anti-fabrication & sensitive-identifier check: returns true if a key
 * attempts to fabricate or smuggle provenance/C2PA/JUMBF/signatures/attestations,
 * GPS coordinates, hardware serial numbers, unique capture IDs, timestamps,
 * owner/creator/author/artist/copyright names, MakerNotes, thumbnails, XMP/IPTC,
 * or prototype-pollution property names.
 */
export function isForbiddenFabricationKey(key: string): boolean {
  if (typeof key !== "string" || key.trim().length === 0) return true;
  const trimmed = key.trim();
  const lowerTrimmed = trimmed.toLowerCase();

  if (PROTOTYPE_POLLUTION_KEYS.has(lowerTrimmed)) return true;

  if (/^(?:c2pa|jumbf|gps|xmp|iptc|cai):/i.test(trimmed)) {
    return true;
  }

  const fullCompact = compactMetadataKey(trimmed);
  const bareCompact = compactMetadataKey(stripKnownMetadataPrefix(trimmed));
  if (fullCompact.length === 0 || bareCompact.length === 0) return true;

  if (/^cai/i.test(fullCompact) || /^cai/i.test(bareCompact)) {
    return true;
  }

  if (
    PROTOTYPE_POLLUTION_KEYS.has(bareCompact) ||
    FORBIDDEN_EXACT_COMPACT_KEYS.has(fullCompact) ||
    FORBIDDEN_EXACT_COMPACT_KEYS.has(bareCompact)
  ) {
    return true;
  }

  for (const pattern of FORBIDDEN_SUBSTRING_COMPACT_PATTERNS) {
    if (fullCompact.includes(pattern) || bareCompact.includes(pattern)) {
      return true;
    }
  }
  return false;
}

export function isLocationMetadataKey(key: string): boolean {
  const fullCompact = compactMetadataKey(key);
  const bareCompact = compactMetadataKey(stripKnownMetadataPrefix(key));
  for (const pat of LOCATION_COMPACT_PATTERNS) {
    if (fullCompact.includes(pat) || bareCompact.includes(pat)) {
      return true;
    }
  }
  return false;
}

const FORBIDDEN_METADATA_VALUE_PATTERNS: readonly RegExp[] = [
  /<\?xpacket\b/i,
  /<\/?x:xmpmeta\b/i,
  /\bxmlns:(?:x|xmp|c2pa|exif|tiff|photoshop)\b/i,
  /\bc2pa\.(?:assertions|manifest|claim|signature)\b/i,
  /\burn:c2pa:/i,
  /\bapplication\/c2pa\b/i,
];

/**
 * Reject user-supplied values attempting to smuggle structured XMP packets or C2PA/JUMBF manifests.
 */
export function containsForbiddenMetadataValue(value: string): boolean {
  for (const re of FORBIDDEN_METADATA_VALUE_PATTERNS) {
    if (re.test(value)) return true;
  }
  return false;
}
