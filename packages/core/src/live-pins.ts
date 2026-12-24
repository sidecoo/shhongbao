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

export interface LiveTokenPin {
  symbol: "USDT" | "USDC";
  name: string;
  address: `0x${string}`;
  decimals: 18;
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
  tokens: Record<"USDT" | "USDC", LiveTokenPin>;
}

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
    },
    USDC: {
      symbol: "USDC" as const,
      name: "USD Coin",
      address: "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d" as `0x${string}`,
      decimals: 18 as const,
    },
  },
} satisfies LiveChainPins);

/** Live Beta safety caps (all in exact 18-decimal units). */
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

/** Build-time snapshot of BSC AnomaPay V2 anonymity set (avoids runtime IP leak to third-party explorers). */
export const ANONYMITY_SET_SNAPSHOT = Object.freeze({
  capturedAt: "2026-12-24",
  source: "Gnoma Explorer (exploreanoma.com/api/v2/overview) BSC Mainnet chainId 56 snapshot",
  totalProtocolTxs: 602,
  totalShieldedTags: 2356,
  recent24hTxs: 10,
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
  tokens: { symbol: string; address: string; decimals: number }[];
  settings?: { maxResources?: number };
}

export interface VerifiedLiveConfig {
  pins: LiveChainPins;
  token: LiveTokenPin;
  feePublicKeys: UserPublicKeys;
  maxResources: number;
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
 * Throws LiveConfigError on any mismatch (fail-closed).
 */
export function verifyLiveConfig(
  remote: RemoteBscConfigLike | undefined,
  tokenSymbol: "USDT" | "USDC",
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

  const tokenPin = pins.tokens[tokenSymbol];
  const remoteToken = remote.tokens.find(t => eqAddr(t.address, tokenPin.address));
  if (!remoteToken) {
    throw new LiveConfigError(`Pinned token ${tokenSymbol} (${tokenPin.address}) not whitelisted on backend.`);
  }
  if (remoteToken.decimals !== tokenPin.decimals || onchainDecimals !== tokenPin.decimals) {
    throw new LiveConfigError(
      `Token decimals mismatch for ${tokenSymbol}: pinned=${tokenPin.decimals}, remote=${remoteToken.decimals}, onchain=${onchainDecimals}.`,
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
