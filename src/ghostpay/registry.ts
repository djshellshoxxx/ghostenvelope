/**
 * Static chain and Circle testnet token allowlist mirrored verbatim from
 * docs/GHOSTPAY_INTEROP.md §7 (upstream djshellshoxxx/GhostPay@79389d42).
 *
 * Unrecognized chains or tokens are NEVER auto-formatted with guessed decimals.
 */

export interface ChainInfo {
  readonly chainId: number;
  readonly name: string;
  readonly nativeSymbol: string;
  readonly nativeDecimals: number;
  readonly testnet: boolean;
  readonly enabled: boolean;
}

export interface TokenInfo {
  readonly chainId: number;
  readonly symbol: string;
  readonly address: string;
  readonly decimals: number;
}

export const CHAINS: readonly ChainInfo[] = Object.freeze([
  // Enabled testnets (7)
  Object.freeze({
    chainId: 11155111,
    name: "Ethereum Sepolia",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 84532,
    name: "Base Sepolia",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 11155420,
    name: "OP Sepolia",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 421614,
    name: "Arbitrum Sepolia",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 80002,
    name: "Polygon Amoy",
    nativeSymbol: "POL",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 97,
    name: "BNB Smart Chain Testnet",
    nativeSymbol: "tBNB",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  Object.freeze({
    chainId: 43113,
    name: "Avalanche Fuji",
    nativeSymbol: "AVAX",
    nativeDecimals: 18,
    testnet: true,
    enabled: true,
  }),
  // Disabled mainnets (7)
  Object.freeze({
    chainId: 1,
    name: "Ethereum",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 8453,
    name: "Base",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 10,
    name: "OP Mainnet",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 42161,
    name: "Arbitrum One",
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 137,
    name: "Polygon PoS",
    nativeSymbol: "POL",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 56,
    name: "BNB Smart Chain",
    nativeSymbol: "BNB",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
  Object.freeze({
    chainId: 43114,
    name: "Avalanche C-Chain",
    nativeSymbol: "AVAX",
    nativeDecimals: 18,
    testnet: false,
    enabled: false,
  }),
]);

export const TOKENS: readonly TokenInfo[] = Object.freeze([
  Object.freeze({
    chainId: 11155111,
    symbol: "USDC",
    address: "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 84532,
    symbol: "USDC",
    address: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 11155420,
    symbol: "USDC",
    address: "0x5fd84259d66cd46123540766be93dfe6d43130d7",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 421614,
    symbol: "USDC",
    address: "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 80002,
    symbol: "USDC",
    address: "0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 43113,
    symbol: "USDC",
    address: "0x5425890298aed601595a70ab815c96711a31bc65",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 11155111,
    symbol: "EURC",
    address: "0x08210f9170f89ab7658f0b5e3ff39b0e03c594d4",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 84532,
    symbol: "EURC",
    address: "0x808456652fdb597867f38412077a9182bf77359f",
    decimals: 6,
  }),
  Object.freeze({
    chainId: 43113,
    symbol: "EURC",
    address: "0x5e44db7996c682e92a960b65ac713a54ad815c6b",
    decimals: 6,
  }),
]);

const CHAIN_MAP = new Map<number, ChainInfo>(CHAINS.map((c) => [c.chainId, c]));
const TOKEN_MAP = new Map<string, TokenInfo>(
  TOKENS.map((t) => [`${t.chainId}:${t.address.toLowerCase()}`, t]),
);

const MINOR_UNITS_RE = /^(?:0|[1-9][0-9]*)$/;

const FIAT_ZERO_DECIMALS = new Set([
  "BIF",
  "CLP",
  "DJF",
  "GNF",
  "ISK",
  "JPY",
  "KMF",
  "KRW",
  "PYG",
  "RWF",
  "UGX",
  "VND",
  "VUV",
  "XAF",
  "XOF",
  "XPF",
]);

const FIAT_THREE_DECIMALS = new Set(["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"]);

const FIAT_TWO_DECIMALS = new Set([
  "AED",
  "ARS",
  "AUD",
  "BRL",
  "CAD",
  "CHF",
  "CNY",
  "COP",
  "CZK",
  "DKK",
  "EUR",
  "GBP",
  "HKD",
  "HUF",
  "IDR",
  "ILS",
  "INR",
  "MXN",
  "MYR",
  "NGN",
  "NOK",
  "NZD",
  "PEN",
  "PHP",
  "PLN",
  "RON",
  "SAR",
  "SEK",
  "SGD",
  "THB",
  "TRY",
  "TWD",
  "UAH",
  "USD",
  "ZAR",
]);

export function findChain(chainId: number): ChainInfo | undefined {
  if (!Number.isSafeInteger(chainId) || chainId < 1) return undefined;
  return CHAIN_MAP.get(chainId);
}

export function findToken(chainId: number, address: string): TokenInfo | undefined {
  if (!Number.isSafeInteger(chainId) || chainId < 1 || typeof address !== "string") {
    return undefined;
  }
  return TOKEN_MAP.get(`${chainId}:${address.toLowerCase()}`);
}

/**
 * Exact base-10 string formatter for unsigned token minor units (zero float loss).
 * Strips insignificant trailing fractional zeros.
 */
export function formatTokenMinorUnits(minorUnitsStr: string, decimals: number): string {
  if (typeof minorUnitsStr !== "string" || !MINOR_UNITS_RE.test(minorUnitsStr)) {
    throw new RangeError("minorUnitsStr must be a canonical non-negative integer string.");
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 77) {
    throw new RangeError("decimals must be an integer between 0 and 77.");
  }
  if (decimals === 0) return minorUnitsStr;

  const padded = minorUnitsStr.padStart(decimals + 1, "0");
  const splitAt = padded.length - decimals;
  const whole = padded.slice(0, splitAt);
  const frac = padded.slice(splitAt).replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : whole;
}

/**
 * Format an ISO-4217 fiat minor-unit display string without guessing decimals for
 * unknown currencies.
 */
export function formatFiatDisplay(currency: string, minorUnitsStr: string): string {
  if (!MINOR_UNITS_RE.test(minorUnitsStr)) {
    return `${minorUnitsStr} ${currency}`;
  }
  let decimals: number | undefined;
  if (FIAT_TWO_DECIMALS.has(currency)) decimals = 2;
  else if (FIAT_ZERO_DECIMALS.has(currency)) decimals = 0;
  else if (FIAT_THREE_DECIMALS.has(currency)) decimals = 3;

  if (decimals === undefined) {
    return `${minorUnitsStr} minor units (${currency})`;
  }
  if (decimals === 0) {
    return `${minorUnitsStr} ${currency}`;
  }
  const padded = minorUnitsStr.padStart(decimals + 1, "0");
  const splitAt = padded.length - decimals;
  return `${padded.slice(0, splitAt)}.${padded.slice(splitAt)} ${currency}`;
}
