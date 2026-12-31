import type { UserPublicKeys } from "@anomaorg/anoma-app-sdk";
import { fromHexStr, normHex } from "./bytes.js";

/** Canonical Uniswap Permit2 address on all EVM chains (verified on BSC mainnet). */
export const PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3" as const;

/** Live AnomaPay v2 backend (no credentials required; verified on BSC mainnet 2026-12-19). */
export const LIVE_BSC_BACKEND_URL = "https://pay.v2.prod.heliax.app" as const;

/** Live Galileo v2 official indexer (no credentials required; aligned with anoma/anoma-app-sdk#90). */
export const LIVE_GALILEO_INDEXER_URL = "https://galileo.v2.prod.heliax.app" as const;

/** Standard ERC-20 Transfer(address indexed from, address indexed to, uint256 value) topic0. */
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" as const;

export type AssetCategory = "stablecoins" | "gold_defi" | "stocks" | "memes";

export interface LiveTokenPin {
  symbol: string;
  name: string;
  address: `0x${string}`;
  decimals: number;
  category?: AssetCategory;
  feeEnabled?: boolean;
}

export interface StableTokenPin extends LiveTokenPin {
  symbol: "USDT" | "USDC";
  decimals: 18;
  category: "stablecoins";
}

export interface LiveFeePublicKeyPins {
  feeDiscoveryPk: string;
  feeEncryptionPk: string;
  feeAuthorityPk: string;
  feeNullifierKeyCommitment: string;
}

export interface LiveChainPins {
  chainId: 56;
  network: "bsc";
  name: "BNB Smart Chain";
  protocolAdapter: `0x${string}`;
  forwarder: `0x${string}`;
  transferLogicVerifyingKey: string;
  feePublicKeys: LiveFeePublicKeyPins;
  explorerTxPrefix: string;
  gnomaTxPrefix: string;
  publicRpcUrls: readonly string[];
  tokens: Record<"USDT" | "USDC", StableTokenPin>;
}

/**
 * Static safe cache of all 35 official AnomaPay BSC Mainnet (chainId 56) `feeEnabled: true` assets,
 * verified against `https://pay.v2.prod.heliax.app/configuration/all` on 2026-12-30.
 * Strictly preserves exact per-token decimals (33 tokens at 18 decimals; FLOKI & BABYDOGE at 9 decimals).
 */
export const BSC_OFFICIAL_ASSETS: readonly LiveTokenPin[] = Object.freeze([
  // Stablecoins (4)
  { symbol: "USDT", name: "Tether USD", address: "0x55d398326f99059ff775485246999027b3197955", decimals: 18, category: "stablecoins", feeEnabled: true },
  { symbol: "USDC", name: "USD Coin", address: "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", decimals: 18, category: "stablecoins", feeEnabled: true },
  { symbol: "USD1", name: "World Liberty Financial USD", address: "0x8d0d000ee44948fc98c9b98a4fa4921476f08b0d", decimals: 18, category: "stablecoins", feeEnabled: true },
  { symbol: "USDe", name: "Ethena USDe", address: "0x5d3a1ff2b6bab83b63cd9ad0787074081a52ef34", decimals: 18, category: "stablecoins", feeEnabled: true },
  // Gold, Anoma & Blue-Chip DeFi (8)
  { symbol: "XAUM", name: "Matrixdock Gold", address: "0x23ae4fd8e7844cdbc97775496ebd0e8248656028", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "XAN", name: "Anoma", address: "0x7427bd9542e64d1ac207a540cfce194b7390a07f", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "WBNB", name: "Wrapped BNB", address: "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "ETH", name: "Ethereum Token", address: "0x2170ed0880ac9a755fd29b2688956bd959f933f8", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "LINK", name: "Chainlink", address: "0xf8a0bf9cf54bb92f17374d9e9a321e6a111a51bd", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "UNI", name: "Uniswap", address: "0xbf5140a22578168fd562dccf235e5d43a02ce9b1", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "AAVE", name: "Aave", address: "0xfb6115445bff7b52feb98650c87f44907e58f802", decimals: 18, category: "gold_defi", feeEnabled: true },
  { symbol: "WLFI", name: "World Liberty Financial", address: "0x47474747477b199288bf72a1d702f7fe0fb1deea", decimals: 18, category: "gold_defi", feeEnabled: true },
  // Tokenized US Equities & ETFs (12)
  { symbol: "NVDAB", name: "NVIDIA", address: "0x02fca66c1d1afb4e2a7884261eb00f63598a7436", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "TSLAB", name: "Tesla", address: "0x5b1910eaad6450e50f816082aa078c41f10c292f", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "AAPLB", name: "Apple", address: "0x431a3bee82e2ca41e49895cbece5bb0f76a89b7a", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "SPYB", name: "S&P 500 ETF", address: "0x7138b48df7d98d7e3cc221bfe7192d0a178182d8", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "QQQB", name: "Invesqo QQQ", address: "0x205812cdbed920aff76c6580abd681a46d11efc7", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "SPCXB", name: "SpaceX", address: "0xbe9d156892e55e7154bcd3cb0fea677f9d3103e1", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "MSTRB", name: "Strategy", address: "0xe87afb3076aeb0f9b14e368de8145ae6a2826a14", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "CRCLB", name: "Circle", address: "0x80f3d493ebce97e343c53d29a137942416b4ffc0", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "MUB", name: "Micron", address: "0xcdf2f3e0fa43c47a6662a91c9e4a7c5f69762699", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "SNDKB", name: "Sandisk", address: "0x3ee4df61bd4f867e349beae8bfe07bc31b4850fb", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "GMEB", name: "GameStop", address: "0x46ceefda28dd7207059ed19b0acdc026955bb15c", decimals: 18, category: "stocks", feeEnabled: true },
  { symbol: "BNCB", name: "CEA Industries", address: "0x4902c5ebc598265ed2212b559b042de8a5eeec3f", decimals: 18, category: "stocks", feeEnabled: true },
  // BNB Memes & Community Tokens (11; note FLOKI & BABYDOGE are 9 decimals!)
  { symbol: "PEPE", name: "Pepe", address: "0x25d887ce7a35172c62febfd67a1856f20faebb00", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "币安人生", name: "BinanceLife", address: "0x924fa68a0fc644485b8df8abfa0a41c2e7744444", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "MUBARAK", name: "Mubarak", address: "0x5c85d6c6825ab4032337f11ee92a72df936b46f6", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "BROCCOLI", name: "Broccoli", address: "0x6d5ad1592ed9d6d1df9b93c793ab759573ed6714", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "CHEEMS", name: "Cheems", address: "0x0df0587216a4a1bb7d5082fdc491d93d2dd4b413", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "$BANANA", name: "Banana For Scale", address: "0x3d4f0513e8a29669b960f9dbca61861548a9a760", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "TUT", name: "Tutorial", address: "0xcaae2a2f939f51d97cdfa9a86e79e3f085b799f3", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "哈基米", name: "Hajimi", address: "0x82ec31d69b3c289e541b50e30681fd1acad24444", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "龙虾", name: "Lobster", address: "0xeccbb861c0dda7efd964010085488b69317e4444", decimals: 18, category: "memes", feeEnabled: true },
  { symbol: "FLOKI", name: "Floki", address: "0xfb5b838b6cfeedc2873ab27866079ac55363d37e", decimals: 9, category: "memes", feeEnabled: true },
  { symbol: "BABYDOGE", name: "Baby Doge Coin", address: "0xc748673057861a797275cd8a068abb95a902e8de", decimals: 9, category: "memes", feeEnabled: true },
]);

/**
 * Hardcoded BSC mainnet pins cross-checked against `/configuration/all` on every live session.
 * Any mismatch between remote backend config and these pins fails closed before signing.
 */
export const LIVE_BSC_PINS: LiveChainPins = Object.freeze({
  chainId: 56,
  network: "bsc",
  name: "BNB Smart Chain",
  protocolAdapter: "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b",
  forwarder: "0x4902fdf89caa9f5957892367fe6ef2fa65daa607",
  transferLogicVerifyingKey: "bcab4a348e091a47923a602d09d79077ff8a31f227355c9acdf628b6900db9f3",
  feePublicKeys: {
    feeDiscoveryPk: "02fd2a878febe36d6f57169e690bcaf8a928c677e41c6e6217a605d6a4b89a960d",
    feeEncryptionPk: "023b99eaf171f57ff084294bdaf344b38b432a33b3e1398d750b3ce37ff3f269dd",
    feeAuthorityPk: "03686d8de6a67b1a968341f0905262a14390ed15fe3cd162ceb81b3d4fdf47fd5c",
    feeNullifierKeyCommitment: "74df491f5ab2a755887cb75e4c6d6562d237bd13a9ae72f9539e6cd290de994b",
  },
  explorerTxPrefix: "https://bscscan.com/tx/",
  gnomaTxPrefix: "https://exploreanoma.com/tx/",
  publicRpcUrls: [
    "https://bsc-dataseed.bnbchain.org",
    "https://bsc-rpc.publicnode.com",
  ],
  tokens: {
    USDT: {
      symbol: "USDT" as const,
      name: "Tether USD",
      address: "0x55d398326f99059ff775485246999027b3197955" as `0x${string}`,
      decimals: 18 as const,
      category: "stablecoins" as const,
      feeEnabled: true,
    },
    USDC: {
      symbol: "USDC" as const,
      name: "USD Coin",
      address: "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d" as `0x${string}`,
      decimals: 18 as const,
      category: "stablecoins" as const,
      feeEnabled: true,
    },
  },
} satisfies LiveChainPins);

/** Live Beta safety caps (all in exact 18-decimal stablecoin units). */
export const LIVE_DECIMALS = 18 as const;
export const LIVE_ONE_TOKEN = 10n ** 18n;
export const MAX_LIVE_PACKET_TOKENS = 25n;
export const MAX_LIVE_PACKET_UNITS = MAX_LIVE_PACKET_TOKENS * LIVE_ONE_TOKEN;
/** Minimum share floor: 0.05 USDT (> 3x measured live BSC unwrap fee ~0.014 USDT). */
export const LIVE_MIN_SHARE_UNITS = 50_000_000_000_000_000n;
/** Random split quantum: 0.01 USDT (10^16 wei) so 18-decimal shares never act as unique fingerprints. */
export const LIVE_RANDOM_QUANTUM = 10_000_000_000_000_000n;
/** Hard fee ceiling on Unwrap / Reclaim / Root-Abort: 0.05 USDT (~3.5x measured 0.01417 USDT fee; H1 fix). */
export const MAX_LIVE_UNWRAP_FEE_UNITS = 50_000_000_000_000_000n;
/** Hard fee ceiling on Shielded Split: 0.08 USDT (>2x measured Tier-32 0.0362 USDT fee; H1 fix). */
export const MAX_LIVE_SPLIT_FEE_UNITS = 80_000_000_000_000_000n;
/** Uniform 0.01-aligned Step-1 wrap buffer (0.05 USDT) across all N=2..16 to eliminate wrap-amount tier/wei fingerprinting (M2 fix). */
export const UNIFORM_LIVE_SPLIT_BUFFER_UNITS = 50_000_000_000_000_000n;
/** Live UI share cap (Tier 16 proven via estimate-fee; core supports up to 32). */
export const LIVE_MAX_SHARES = 16 as const;
/** Permit2 signature lifetime: 30 minutes. */
export const LIVE_PERMIT_TTL_SECONDS = 30 * 60;

/** Looks up an official BSC AnomaPay asset by symbol (case-insensitive for ASCII symbols, exact for Unicode). */
export function findBscAssetBySymbol(
  symbol: string,
  catalog: readonly LiveTokenPin[] = BSC_OFFICIAL_ASSETS,
): LiveTokenPin | undefined {
  const s = symbol.trim();
  if (!s) return undefined;
  return (
    catalog.find(t => t.symbol === s) ??
    catalog.find(t => t.symbol.toLowerCase() === s.toLowerCase())
  );
}

/** Looks up an official BSC AnomaPay asset by contract address (case-insensitive). */
export function findBscAssetByAddress(
  address: string,
  catalog: readonly LiveTokenPin[] = BSC_OFFICIAL_ASSETS,
): LiveTokenPin | undefined {
  const clean = address.trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(clean)) return undefined;
  return catalog.find(t => t.address.toLowerCase() === clean);
}

/** Infers consumer category for any token returned dynamically by `/configuration/all`. */
export function classifyAssetCategory(symbol: string, address: string): AssetCategory {
  const pinned = findBscAssetByAddress(address) ?? findBscAssetBySymbol(symbol);
  if (pinned?.category) return pinned.category;
  const upper = symbol.toUpperCase();
  if (upper.includes("USD")) return "stablecoins";
  if (upper.endsWith("B") && upper.length >= 3 && upper.length <= 6 && upper !== "WBNB") return "stocks";
  if (["XAUM", "XAN", "WBNB", "ETH", "BTCB", "LINK", "UNI", "AAVE", "WLFI"].includes(upper)) return "gold_defi";
  return "memes";
}

/**
 * Merges live BSC `feeEnabled: true` tokens from `GET /configuration/all` with the static safe cache.
 * Preserves exact `decimals` per token (fail-closed: ignores malformed entries or non-integer decimals).
 */
export function mergeRemoteBscAssets(
  remote: RemoteBscConfigLike | undefined,
  fallbackCatalog: readonly LiveTokenPin[] = BSC_OFFICIAL_ASSETS,
): LiveTokenPin[] {
  if (!remote || !remote.enabled || remote.chain !== "bsc" || remote.chainId !== 56 || !Array.isArray(remote.tokens)) {
    return [...fallbackCatalog];
  }
  const byAddr = new Map<string, LiveTokenPin>();
  // Preserve curated category ordering first for known pinned tokens that remain enabled remotely
  const remoteByAddr = new Map<string, RemoteBscTokenLike>();
  for (const rt of remote.tokens) {
    if (
      !rt ||
      typeof rt.symbol !== "string" ||
      typeof rt.address !== "string" ||
      !/^0x[0-9a-fA-F]{40}$/.test(rt.address) ||
      typeof rt.decimals !== "number" ||
      !Number.isInteger(rt.decimals) ||
      rt.decimals < 0 ||
      rt.decimals > 36 ||
      rt.feeEnabled === false
    ) {
      continue;
    }
    remoteByAddr.set(rt.address.toLowerCase(), rt);
  }
  if (remoteByAddr.size === 0) return [...fallbackCatalog];

  for (const pinned of fallbackCatalog) {
    const key = pinned.address.toLowerCase();
    const rt = remoteByAddr.get(key);
    if (rt && rt.decimals === pinned.decimals) {
      byAddr.set(key, {
        ...pinned,
        name: typeof rt.name === "string" && rt.name.trim() ? rt.name.trim() : pinned.name,
        feeEnabled: true,
      });
    }
  }
  // Append any newly listed official feeEnabled BSC assets from `/configuration/all`
  for (const [key, rt] of remoteByAddr.entries()) {
    if (byAddr.has(key)) continue;
    byAddr.set(key, {
      symbol: rt.symbol.trim(),
      name: typeof rt.name === "string" && rt.name.trim() ? rt.name.trim() : rt.symbol.trim(),
      address: rt.address.toLowerCase() as `0x${string}`,
      decimals: rt.decimals,
      category: classifyAssetCategory(rt.symbol, rt.address),
      feeEnabled: true,
    });
  }
  return [...byAddr.values()];
}

/** Returns token-appropriate quantization quantum (0.01 for stablecoins; 10^(decimals-4) for high-price assets like XAUM/stocks; 1 whole token for 9-dec memes). */
export function quantumForAsset(token: LiveTokenPin): bigint {
  if (token.category === "stablecoins") {
    return token.decimals >= 2 ? 10n ** BigInt(token.decimals - 2) : 1n;
  }
  if (token.decimals === 9) {
    // FLOKI / BABYDOGE: quantize to 1 whole token (10^9 base units)
    return 10n ** 9n;
  }
  if (token.category === "stocks" || token.symbol === "XAUM" || token.symbol === "ETH" || token.symbol === "WBNB") {
    // Allow fractional shares down to 0.0001 (e.g. 0.005 XAUM or 0.01 NVDAB)
    return token.decimals >= 4 ? 10n ** BigInt(token.decimals - 4) : 1n;
  }
  return token.decimals >= 2 ? 10n ** BigInt(token.decimals - 2) : 1n;
}

/** Returns sensible per-share minimum floor in raw base units for a given official BSC token. */
export function minShareUnitsForAsset(token: LiveTokenPin): bigint {
  if (token.symbol === "USDT" || token.symbol === "USDC" || token.symbol === "USD1" || token.symbol === "USDe") {
    return LIVE_MIN_SHARE_UNITS; // 0.05 stablecoin
  }
  if (token.decimals === 9) {
    return 10n * (10n ** 9n); // 10 tokens (9 decimals)
  }
  if (token.symbol === "XAUM" || token.symbol === "ETH") {
    return 10n ** BigInt(token.decimals - 4); // 0.0001 XAUM/ETH
  }
  if (token.category === "stocks" || token.symbol === "WBNB") {
    return 10n ** BigInt(token.decimals - 3); // 0.001 stock/WBNB
  }
  return 10n ** BigInt(Math.max(0, token.decimals - 2)); // 0.01 token
}

/**
 * Per-asset single-packet safety cap in raw token base units.
 * Prevents high-price assets (XAUM gold, ETH, stocks) from passing huge USD totals while allowing
 * low-unit-price assets (XAN, PEPE, TUT, FLOKI, BABYDOGE) to send realistic dollar-equivalent packets.
 */
export function maxPacketUnitsForAsset(token: LiveTokenPin): bigint {
  const unit = 10n ** BigInt(token.decimals);
  const sym = token.symbol.toUpperCase();
  if (token.category === "stablecoins" || sym === "USDT" || sym === "USDC" || sym === "USD1" || sym === "USDE") {
    return 25n * unit; // $25
  }
  if (sym === "XAUM" || sym === "ETH") {
    return token.decimals >= 2 ? 10n ** BigInt(token.decimals - 2) : 1n; // 0.01 XAUM/ETH (~$30-$36)
  }
  if (sym === "WBNB") {
    return token.decimals >= 2 ? 5n * (10n ** BigInt(token.decimals - 2)) : 1n; // 0.05 WBNB (~$32)
  }
  if (sym === "AAVE") {
    return token.decimals >= 1 ? 2n * (10n ** BigInt(token.decimals - 1)) : 1n; // 0.2 AAVE
  }
  if (sym === "LINK" || sym === "UNI") {
    return 5n * unit;
  }
  if (sym === "WLFI") {
    return 200n * unit;
  }
  if (sym === "XAN") {
    return 5_000n * unit; // ~5,000 XAN (~$33)
  }
  if (token.category === "stocks") {
    return token.decimals >= 1 ? 2n * (10n ** BigInt(token.decimals - 1)) : 1n; // 0.2 share
  }
  if (sym === "PEPE") {
    return 5_000_000n * unit; // 5M PEPE (~$50)
  }
  if (sym === "BABYDOGE") {
    return 10_000_000_000n * unit; // 10B BABYDOGE (9d)
  }
  if (sym === "FLOKI") {
    return 10_000_000n * unit; // 10M FLOKI (9d)
  }
  if (token.category === "memes") {
    return 100_000n * unit; // TUT, CHEEMS, MUBARAK, BROCCOLI, etc.
  }
  return 25n * unit;
}

/**
 * Conservative USD reference prices for fallback split-fee buffer sizing & dry-run safety estimation.
 * Callers with network access should prefer live price feeds where available.
 */
export const CONSERVATIVE_ASSET_USD_PRICES: Readonly<Record<string, number>> = Object.freeze({
  USDT: 1.0,
  USDC: 1.0,
  USD1: 1.0,
  USDE: 1.0,
  XAUM: 3600,
  ETH: 3200,
  WBNB: 650,
  AAVE: 220,
  LINK: 15,
  UNI: 8,
  WLFI: 0.15,
  XAN: 0.0066,
  NVDAB: 180,
  TSLAB: 350,
  AAPLB: 240,
  SPYB: 600,
  QQQB: 520,
  SPCXB: 250,
  MSTRB: 320,
  CRCLB: 100,
  MUB: 120,
  SNDKB: 60,
  GMEB: 30,
  BNCB: 20,
  PEPE: 0.00001,
  FLOKI: 0.0001,
  BABYDOGE: 0.000000002,
  TUT: 0.03,
  CHEEMS: 0.000001,
  MUBARAK: 0.05,
  BROCCOLI: 0.03,
  "$BANANA": 0.01,
});

/** Build-time snapshot of BSC AnomaPay V2 network activity (avoids runtime IP leak to third-party explorers). */
export const ANONYMITY_SET_SNAPSHOT = Object.freeze({
  capturedAt: "2026-12-30",
  source: "Gnoma Explorer (exploreanoma.com/api/v2/overview) BSC Mainnet chainId 56 snapshot",
  totalProtocolTxs: 714,
  totalShieldedTags: 2951,
  recent24hTxs: 16,
  measuredSplitFeeUsdt: {
    tier4: "0.0144",
    tier8: "0.0175",
    tier16: "0.0238",
    tier32: "0.0362",
  },
  measuredUnwrapFeeUsdt: "0.0135",
  measuredShieldedClaimFeeUsdt: "0.00",
});

/** Protocol Adapter v2.0.2 read-only pre-check selectors. */
export const PA_SELECTORS = Object.freeze({
  paused: "0x5c975abb",
  riscZeroVerifierPaused: "0x67353122",
  riscZeroVerifierSelector: "0xe35a5d2f",
});

export type AdapterHealth =
  | { ok: true; verifierSelector: string }
  | { ok: false; reason: "paused" | "verifier_paused" | "unreadable"; detail: string };

const isWord32 = (hex: unknown): hex is string => typeof hex === "string" && /^0x[0-9a-fA-F]{64}$/.test(hex);

/** Fail-closed evaluation of ProtocolAdapter v2.0.2 pause flags and RISC Zero verifier selector. */
export function evaluateAdapterHealth(reads: {
  paused: unknown;
  verifierPaused: unknown;
  selector: unknown;
}): AdapterHealth {
  if (!isWord32(reads.paused) || !isWord32(reads.verifierPaused) || !isWord32(reads.selector)) {
    return { ok: false, reason: "unreadable", detail: "Could not read ProtocolAdapter v2.0.2 health flags from BSC RPC." };
  }
  const pausedVal = BigInt(reads.paused);
  const verifierVal = BigInt(reads.verifierPaused);
  if (pausedVal !== 0n && pausedVal !== 1n) {
    return { ok: false, reason: "unreadable", detail: "Unexpected paused() return word." };
  }
  if (verifierVal !== 0n && verifierVal !== 1n) {
    return { ok: false, reason: "unreadable", detail: "Unexpected riscZeroVerifierPaused() return word." };
  }
  if (pausedVal === 1n) {
    return { ok: false, reason: "paused", detail: "AnomaPay ProtocolAdapter is currently paused on BSC." };
  }
  if (verifierVal === 1n) {
    return { ok: false, reason: "verifier_paused", detail: "AnomaPay RISC Zero verifier is currently paused on BSC." };
  }
  const sel4 = reads.selector.slice(0, 10).toLowerCase();
  if (sel4 === "0x00000000") {
    return { ok: false, reason: "unreadable", detail: "ProtocolAdapter RISC_ZERO_VERIFIER_SELECTOR is zero." };
  }
  return { ok: true, verifierSelector: sel4 };
}

export interface RemoteBscTokenLike {
  symbol: string;
  name?: string;
  address: string;
  decimals: number;
  feeEnabled?: boolean;
}

export interface RemoteBscConfigLike {
  chain: string;
  chainId: number;
  enabled: boolean;
  protocolAdapterAddress: string;
  forwarderAddress: string;
  transferLogicVerifyingKey: string;
  feeDiscoveryPk: string;
  feeEncryptionPk: string;
  feeAuthorityPk: string;
  feeNullifierKeyCommitment: string;
  tokens: RemoteBscTokenLike[];
  settings?: { maxResources?: number };
}

export interface VerifiedLiveConfig {
  pins: LiveChainPins;
  token: LiveTokenPin;
  feePublicKeys: UserPublicKeys;
  maxResources: number;
  /** All official feeEnabled BSC tokens verified from `/configuration/all` merged with static cache. */
  allBscAssets: LiveTokenPin[];
}

export class LiveConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LiveConfigError";
  }
}

const eqAddr = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/**
 * Cross-checks remote `/configuration/all` BSC entry AND on-chain ERC-20 `decimals()` against pinned values.
 * Supports both USDT/USDC and all 35 official BSC `feeEnabled: true` assets (gold, stocks, memes, DeFi).
 * Throws LiveConfigError on any mismatch (fail-closed).
 */
export function verifyLiveConfig(
  remote: RemoteBscConfigLike | undefined,
  tokenSymbolOrPin: string | LiveTokenPin,
  onchainDecimals: number,
  pins: LiveChainPins = LIVE_BSC_PINS,
): VerifiedLiveConfig {
  if (!remote) throw new LiveConfigError("BSC configuration missing from remote backend.");
  if (!remote.enabled) throw new LiveConfigError("BSC is disabled on remote AnomaPay backend.");
  if (remote.chain !== pins.network || remote.chainId !== pins.chainId) {
    throw new LiveConfigError(`Chain mismatch: expected bsc/56, got ${remote.chain}/${remote.chainId}.`);
  }
  if (!eqAddr(remote.protocolAdapterAddress, pins.protocolAdapter)) {
    throw new LiveConfigError("Remote protocolAdapterAddress does not match pinned BSC v2.0.2 address.");
  }
  if (!eqAddr(remote.forwarderAddress, pins.forwarder)) {
    throw new LiveConfigError("Remote forwarderAddress does not match pinned BSC forwarder.");
  }
  if (normHex(remote.transferLogicVerifyingKey) !== normHex(pins.transferLogicVerifyingKey)) {
    throw new LiveConfigError("Remote transferLogicVerifyingKey does not match pinned verifying key.");
  }

  const allBscAssets = mergeRemoteBscAssets(remote);
  let tokenPin: LiveTokenPin | undefined;
  if (typeof tokenSymbolOrPin === "string") {
    if (tokenSymbolOrPin === "USDT" || tokenSymbolOrPin === "USDC") {
      tokenPin = pins.tokens[tokenSymbolOrPin];
    } else {
      tokenPin = findBscAssetBySymbol(tokenSymbolOrPin, allBscAssets) ?? findBscAssetBySymbol(tokenSymbolOrPin, BSC_OFFICIAL_ASSETS);
    }
  } else {
    tokenPin = tokenSymbolOrPin;
  }

  if (!tokenPin) {
    throw new LiveConfigError(`Unknown BSC token: ${typeof tokenSymbolOrPin === "string" ? tokenSymbolOrPin : "invalid"}`);
  }

  const remoteToken = remote.tokens.find(t => eqAddr(t.address, tokenPin.address));
  if (!remoteToken || remoteToken.feeEnabled === false) {
    throw new LiveConfigError(`Token ${tokenPin.symbol} (${tokenPin.address}) is not whitelisted with feeEnabled on backend.`);
  }
  if (remoteToken.decimals !== tokenPin.decimals || onchainDecimals !== tokenPin.decimals) {
    throw new LiveConfigError(
      `Token decimals mismatch for ${tokenPin.symbol}: pinned=${tokenPin.decimals}, remote=${remoteToken.decimals}, onchain=${onchainDecimals}.`,
    );
  }

  const parseKey = (hex: string, bytes: number, name: string): Uint8Array<ArrayBuffer> => {
    const clean = hex.replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length !== bytes * 2) {
      throw new LiveConfigError(`Malformed ${name} in remote configuration.`);
    }
    const raw = fromHexStr(clean);
    const out = new Uint8Array(new ArrayBuffer(raw.length));
    out.set(raw);
    return out;
  };

  const feePublicKeys: UserPublicKeys = {
    discoveryPublicKey: parseKey(remote.feeDiscoveryPk, 33, "feeDiscoveryPk"),
    encryptionPublicKey: parseKey(remote.feeEncryptionPk, 33, "feeEncryptionPk"),
    authorityPublicKey: parseKey(remote.feeAuthorityPk, 33, "feeAuthorityPk"),
    nullifierKeyCommitment: parseKey(remote.feeNullifierKeyCommitment, 32, "feeNullifierKeyCommitment"),
  };

  // Pin Heliax BSC fee receiver public keys (H1: prevents compromised backend from redirecting fee outputs)
  if (
    normHex(remote.feeDiscoveryPk) !== normHex(pins.feePublicKeys.feeDiscoveryPk) ||
    normHex(remote.feeEncryptionPk) !== normHex(pins.feePublicKeys.feeEncryptionPk) ||
    normHex(remote.feeAuthorityPk) !== normHex(pins.feePublicKeys.feeAuthorityPk) ||
    normHex(remote.feeNullifierKeyCommitment) !== normHex(pins.feePublicKeys.feeNullifierKeyCommitment)
  ) {
    throw new LiveConfigError("Remote feePublicKeys do not match pinned BSC AnomaPay fee receiver keys.");
  }

  return {
    pins,
    token: tokenPin,
    feePublicKeys,
    maxResources: remote.settings?.maxResources ?? 50,
    allBscAssets,
  };
}

/** Recognises Heliax compliance screening refusals so UI can give a clear human explanation. */
export function isScreeningError(message: unknown): boolean {
  if (typeof message !== "string") return false;
  return /\baddress screening\b|\bscreening\b.*\b(rejected|declined|blocked)\b|\b(rejected|declined|blocked)\b.*\bscreening\b/i.test(message);
}

/** Recognises ProtocolAdapter / RISC Zero pause revert errors (tightened to avoid false positives; L4 fix). */
export function isPauseError(message: unknown): boolean {
  if (typeof message !== "string") return false;
  return /RiscZeroVerifierPaused|EnforcedPause|ProtocolAdapter[^\n]*paused|verifier[^\n]*paused/i.test(message);
}
