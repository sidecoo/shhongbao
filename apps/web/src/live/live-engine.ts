import {
  NullifierKey,
  TransferLogic,
  attachNullifiers,
  createUserKeyringFromIkm,
  deserializeResourcesPayload,
  encodePayAddress,
  extractUserPublicKeys,
  initSdk,
  pickNonEphemeralResources,
  type EncryptedResource,
  type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import {
  BSC_OFFICIAL_ASSETS,
  CONSERVATIVE_ASSET_USD_PRICES,
  LIVE_BSC_BACKEND_URL,
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  LIVE_GALILEO_INDEXER_URL,
  LIVE_MAX_SHARES,
  LIVE_PERMIT_TTL_SECONDS,
  MAX_LIVE_SPLIT_FEE_UNITS,
  MAX_LIVE_UNWRAP_FEE_UNITS,
  UNIFORM_LIVE_SPLIT_BUFFER_UNITS,
  buildClaimToEvmParameters,
  buildFallbackAnonymitySnapshot,
  buildLiveShieldedClaimParameters,
  buildLiveSplitParameters,
  buildPermit2TypedData,
  buildSelectiveDisclosureReceipt,
  bytesToBigIntBE,
  decodeCompactFragment,
  decryptLiveRecoveryPack,
  deterministicRandSeed,
  draftLiveWrap,
  encodeCompactFragment,
  encodePermit2Data,
  findBscAssetByAddress,
  findBscAssetBySymbol,
  formatPayFingerprint,
  formatUnits,
  fromHexStr,
  inspectPayAddress,
  isEncryptedRecoveryPack,
  isPauseError,
  isScreeningError,
  maxPacketUnitsForAsset,
  mergeRemoteBscAssets,
  minShareUnitsForAsset,
  normalizeStrictEvmAddress,
  passphraseSeed,
  quantumForAsset,
  randomSeed,
  rootKeyring,
  shareKeyring,
  shareNullifier,
  splitQuantizedAmounts,
  toHexStr,
  verifyLiveConfig,
  type AnonymityStatsSnapshot,
  type DecodedCompactPacket,
  type DistributionKind,
  type EnvelopeTheme,
  type LiveTokenPin,
  type ShareResource,
  type SplitMode,
  type VerifiedLiveConfig,
} from "@anomapay/core";
import { IndexerClient, TransferBackendClient } from "@anomapay/api";
import {
  approveExactPermit2,
  assertAdapterHealthy,
  checkPermit2NonceUsedRpc,
  ensureBscChain,
  readTokenAllowance,
  readTokenBalance,
  readTokenDecimals,
  readTokenDecimalsRpc,
  signPermit2TypedData,
  waitForBscConfirmations,
  type Eip1193Provider,
} from "./wallet.js";
import {
  clearLiveLock,
  evaluateLiveLock,
  loadLiveLock,
  saveBrowserIdentityRecord,
  saveLiveLock,
  savePendingRegift,
  type LivePendingRecord,
  type PendingRegiftRecord,
  type StorageLike,
} from "./lock.js";

/** Default deployed self-hosted nullifier snapshot Worker (SQLite Durable Object persistence, zero per-share lookups). */
export const DEFAULT_LIVE_WORKER_URL = "https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev";

/**
 * Uniform 0.01-aligned Step-1 wrap buffer (0.05 USDT/USDC) across all N=2..16 for stablecoins (M2 fix).
 * For non-stablecoin official assets (XAN, gold, tokenized stocks, memes), sizes the buffer from USD
 * equivalent split cost (~$0.05 USD) so low-price tokens never trap Step 1 funds before Step 2 Split (P1-1 fix).
 */
export function conservativeSplitFeeBufferWei(shareCount: number, _pad?: boolean, token?: LiveTokenPin): bigint {
  if (shareCount <= 1) return 0n;
  if (!token || token.category === "stablecoins") return UNIFORM_LIVE_SPLIT_BUFFER_UNITS;
  const refUsd = CONSERVATIVE_ASSET_USD_PRICES[token.symbol.toUpperCase()];
  const targetUsd = shareCount <= 4 ? 0.03 : shareCount <= 8 ? 0.045 : 0.06;
  if (refUsd && refUsd > 0) {
    const rawTokens = targetUsd / refUsd;
    const scale = 10 ** Math.min(8, token.decimals);
    const scaled = BigInt(Math.max(1, Math.ceil(rawTokens * scale)));
    const remDec = token.decimals - Math.min(8, token.decimals);
    const rawWei = scaled * (10n ** BigInt(remDec));
    const q = quantumForAsset(token);
    return ((rawWei + q - 1n) / q) * q;
  }
  if (token.decimals === 9) return 1_000n * (10n ** 9n);
  if (token.symbol === "XAUM" || token.symbol === "ETH") return 10n ** BigInt(Math.max(0, token.decimals - 4));
  if (token.category === "stocks" || token.symbol === "WBNB") return 5n * (10n ** BigInt(Math.max(0, token.decimals - 3)));
  return 10n * (10n ** BigInt(token.decimals));
}

/**
 * Pre-wrap split fee feasibility check (P1-1):
 * Estimates or validates the Step-2 split fee BEFORE any Permit2 approval or Step-1 deposit,
 * ensuring the Step-1 wrap buffer is strictly sufficient to cover `shares + fee + padding`.
 */
export async function estimatePreWrapSplitBufferWei(args: {
  client: TransferBackendClient;
  verified: VerifiedLiveConfig;
  logic: TransferLogic;
  wallet: `0x${string}`;
  amounts: bigint[];
  pad: boolean;
  seedBytes: Uint8Array;
}): Promise<{ splitBufferWei: bigint; quotedFeeWei: bigint; quoteSource: "live-estimate-fee" | "conservative-schedule" }> {
  const { client, verified, logic, wallet, amounts, pad, seedBytes } = args;
  const tok = verified.token;
  const baseBuffer = conservativeSplitFeeBufferWei(amounts.length, pad, tok);
  if (amounts.length <= 1) {
    return { splitBufferWei: 0n, quotedFeeWei: 0n, quoteSource: "conservative-schedule" };
  }

  const totalUnits = amounts.reduce((a, b) => a + b, 0n);
  const rk = rootKeyring(seedBytes);
  const maxSplitFee = maxFeeCeilingForToken("split", tok);
  const dummyWrap = draftLiveWrap({
    logic,
    pins: verified.pins,
    token: tok,
    wallet,
    amount: totalUnits + baseBuffer,
    receiverPub: extractUserPublicKeys(rk),
    createdRandSeed: deterministicRandSeed(seedBytes, "step1"),
    maxAmount: maxPacketUnitsForAsset(tok) + baseBuffer,
  });

  // Try live estimate-fee before Step-1 deposit; if backend requires a committed root, fall back to conservative USD buffer.
  try {
    const draft0 = buildLiveSplitParameters({
      logic,
      pins: verified.pins,
      token: tok,
      root: rk,
      rootResource: dummyWrap.createdResource,
      S: seedBytes,
      amounts,
      feeAmount: 0n,
      feePublicKeys: verified.feePublicKeys,
      pad,
      maxFeeAmount: maxSplitFee,
    });
    const est = await client.estimateFee("bsc", { feeToken: tok.address.toLowerCase(), transaction: draft0.params });
    const req = BigInt(est.baseFee ?? "0") + BigInt(est.percentageFee ?? "0");
    if (req > 0n) {
      const buffered = req + req / 6n + 1n; // +16.7% safety margin over pre-wrap quote
      const padMargin = 32n;
      const needed = buffered + padMargin;
      if (tok.category === "stablecoins") {
        if (needed > baseBuffer) {
          throw new Error(
            `Estimated split fee (${formatUnits(buffered, tok.decimals)} ${tok.symbol}) exceeds uniform split buffer (${formatUnits(baseBuffer, tok.decimals)} ${tok.symbol}). Reduce share count or use 1-to-1 mode.`,
          );
        }
        return { splitBufferWei: baseBuffer, quotedFeeWei: buffered, quoteSource: "live-estimate-fee" };
      }
      const q = quantumForAsset(tok);
      const roundedNeed = ((needed + q - 1n) / q) * q;
      return {
        splitBufferWei: roundedNeed > baseBuffer ? roundedNeed : baseBuffer,
        quotedFeeWei: buffered,
        quoteSource: "live-estimate-fee",
      };
    }
  } catch (err) {
    // Re-throw explicit safety rejections; tolerate expected uncommitted-resource estimate errors
    if (err instanceof Error && /exceeds uniform split buffer|exceeds hard safety ceiling/i.test(err.message)) {
      throw err;
    }
  }

  // Verify the conservative schedule can build a balanced padded split cleanly BEFORE depositing
  const assumedFee = baseBuffer > 64n ? (baseBuffer * 75n) / 100n : 0n;
  buildLiveSplitParameters({
    logic,
    pins: verified.pins,
    token: tok,
    root: rk,
    rootResource: dummyWrap.createdResource,
    S: seedBytes,
    amounts,
    feeAmount: assumedFee,
    feePublicKeys: verified.feePublicKeys,
    pad,
    maxFeeAmount: maxSplitFee,
  });

  return { splitBufferWei: baseBuffer, quotedFeeWei: assumedFee, quoteSource: "conservative-schedule" };
}

function maxFeeCeilingForToken(kind: "split" | "unwrap", token: LiveTokenPin): bigint {
  if (token.symbol === "USDT" || token.symbol === "USDC" || token.category === "stablecoins") {
    return kind === "split" ? MAX_LIVE_SPLIT_FEE_UNITS : MAX_LIVE_UNWRAP_FEE_UNITS;
  }
  // For non-stablecoin official BSC assets (varying unit prices from memes to XAUM gold), allow up to 10^24 base units
  // while still verifying the fee is strictly less than the wrap/share quantity itself.
  return 10n ** BigInt(Math.min(30, token.decimals + 8));
}

export interface LiveSendParams {
  provider: Eip1193Provider;
  wallet: `0x${string}`;
  tokenSymbol: string;
  tokenPin?: LiveTokenPin;
  totalUnits: bigint;
  count: number;
  minUnits: bigint;
  mode: SplitMode;
  theme?: EnvelopeTheme;
  distribution?: DistributionKind;
  pad: boolean;
  message: string;
  passphrase?: string;
  backendUrl?: string;
  onProgress?: (stage: string, detail?: string) => void;
}

export interface LiveSendResult {
  shareUrl: string;
  compactFragment: string;
  tokenSymbol: string;
  tokenDecimals: number;
  totalUnits: bigint;
  amounts: bigint[];
  feePaidUnits: bigint;
  step1TxHash: string;
  step2TxHash?: string;
  recoveryBundleJson: string;
  passphraseProtected: boolean;
  theme: EnvelopeTheme;
  distribution: DistributionKind;
  tier?: number;
}

export interface LiveInspectedPacket {
  decoded: DecodedCompactPacket;
  compactFragment: string;
  shares: {
    index: number;
    amount: bigint;
    nullifier: string;
    claimed: boolean;
    share: ShareResource;
  }[];
  nullifierSource: "worker" | "unavailable";
  nullifierSnapshotBlock: number;
  nullifierCount: number;
}

export interface LiveClaimResult {
  mode: "shielded" | "unwrap";
  shareIndex: number;
  tokenSymbol: string;
  tokenAddress: string;
  tokenDecimals: number;
  grossAmount: bigint;
  feeAmount: bigint;
  netAmount: bigint;
  txHash: string;
  requestId: string;
  recipientLabel: string;
  consumedNullifier: string;
  passkeyBacked?: boolean;
  /** Selective-disclosure tamper-evident receipt (zero spend keys, zero other recipients). */
  selectiveReceiptJson: string;
  /** Populated when claiming into an in-browser or Passkey-derived shielded identity so user can re-gift or export. */
  browserIdentityNoteJson?: string;
  /** Stored identity seed & created note resource for immediate 1-tap shielded re-gifting ($0 fee). */
  claimedIdentity?: {
    seedHex: string;
    payAddress: string;
    resource: ShareResource;
    token: LiveTokenPin;
  };
}

export interface LiveRegiftResult {
  mode: "packet" | "pay-address";
  txHash: string;
  requestId: string;
  tokenSymbol: string;
  tokenDecimals: number;
  amountUnits: bigint;
  shareUrl?: string;
  compactFragment?: string;
  recipientLabel: string;
}

export interface LiveRecoveryPackV2 {
  v: 2;
  kind: "shhongbao-live-recovery";
  chainId: 56;
  tokenSymbol: string;
  tokenAddress: string;
  tokenDecimals?: number;
  seedHex: string;
  linkSeedHex: string;
  hasPassphrase: boolean;
  step1TxHash?: string;
  step2TxHash?: string;
  rootResource?: ShareResource;
  shares?: ShareResource[];
  compactFragment?: string;
  createdAt: number;
}

let cachedLogic: Promise<TransferLogic> | null = null;
async function getLiveLogic(): Promise<TransferLogic> {
  if (!cachedLogic) {
    cachedLogic = initSdk()
      .then(() => TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey))
      .catch(err => {
        cachedLogic = null;
        throw err;
      });
  }
  return cachedLogic;
}

export function formatLiveError(err: unknown, opts: { fundsAlreadyInFlight?: boolean } = {}): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (isScreeningError(msg)) {
    return "AnomaPay's compliance screening rejected this wallet address. Try a different BSC wallet or contact AnomaPay support.";
  }
  if (isPauseError(msg)) {
    return opts.fundsAlreadyInFlight
      ? "AnomaPay's BSC ProtocolAdapter or RISC Zero verifier is currently paused. Your Step 1 root funds remain safe in the Pending Recovery Lock — resume or refund once unpaused."
      : "AnomaPay's BSC ProtocolAdapter or RISC Zero verifier is currently paused. No tokens were spent.";
  }
  return msg;
}

/**
 * Fetches live BSC Mainnet `feeEnabled: true` assets from `https://pay.v2.prod.heliax.app/configuration/all`
 * merged with our curated 35-asset safe cache (`BSC_OFFICIAL_ASSETS`). Never fails catastrophically.
 */
export async function fetchLiveBscAssets(
  backendUrl: string = LIVE_BSC_BACKEND_URL,
  fetchFn: typeof fetch = fetch,
): Promise<{ assets: LiveTokenPin[]; source: "live-api" | "static-cache" }> {
  try {
    const client = new TransferBackendClient({ baseUrl: backendUrl, apiVersion: "v2", fetch: fetchFn });
    const cfgRes = await client.configuration();
    const bscCfg = cfgRes.configurations.find(c => c.chain === "bsc" && c.chainId === 56);
    if (!bscCfg) return { assets: [...BSC_OFFICIAL_ASSETS], source: "static-cache" };
    return { assets: mergeRemoteBscAssets(bscCfg), source: "live-api" };
  } catch {
    return { assets: [...BSC_OFFICIAL_ASSETS], source: "static-cache" };
  }
}

/**
 * Loads and cross-checks remote `/configuration/all` + REAL on-chain token `decimals()` against pinned BSC values (L3 fix).
 * Works across all 35 official BSC AnomaPay assets (gold XAUM, stocks NVDAB/TSLAB/AAPLB, memes, stablecoins).
 */
export async function fetchVerifiedLiveConfig(
  provider: Eip1193Provider | null,
  tokenSymbolOrPin: string | LiveTokenPin,
  backendUrl: string = LIVE_BSC_BACKEND_URL,
  fetchFn: typeof fetch = fetch,
): Promise<{ client: TransferBackendClient; verified: VerifiedLiveConfig }> {
  const client = new TransferBackendClient({ baseUrl: backendUrl, apiVersion: "v2", fetch: fetchFn });
  const cfgRes = await client.configuration();
  const bscCfg = cfgRes.configurations.find(c => c.chain === "bsc" && c.chainId === 56);
  const allAssets = mergeRemoteBscAssets(bscCfg);
  const tokenPin =
    typeof tokenSymbolOrPin === "string"
      ? findBscAssetBySymbol(tokenSymbolOrPin, allAssets) ?? findBscAssetBySymbol(tokenSymbolOrPin, BSC_OFFICIAL_ASSETS)
      : tokenSymbolOrPin;
  if (!tokenPin) {
    throw new Error(`Unsupported BSC AnomaPay asset: ${String(tokenSymbolOrPin)}`);
  }
  const onchainDecimals = provider
    ? await readTokenDecimals(provider, tokenPin.address)
    : await readTokenDecimalsRpc(tokenPin.address, LIVE_BSC_PINS.publicRpcUrls, fetchFn);
  const verified = verifyLiveConfig(bscCfg, tokenPin, onchainDecimals);
  return { client, verified };
}

/**
 * Converges live BSC AnomaPay `estimate-fee` with a +8% gas-flicker buffer and a strict fail-closed ceiling (H1 fix).
 */
async function convergeLiveFee(
  client: TransferBackendClient,
  token: LiveTokenPin,
  maxFeeWei: bigint,
  buildForFee: (fee: bigint) => ReturnType<typeof buildLiveSplitParameters>["params"],
): Promise<bigint> {
  let fee = 0n;
  for (let i = 0; i < 3; i++) {
    const draft = buildForFee(fee);
    const est = await client.estimateFee("bsc", { feeToken: token.address.toLowerCase(), transaction: draft });
    const required = BigInt(est.baseFee ?? "0") + BigInt(est.percentageFee ?? "0");
    if (required === 0n) return 0n;
    const buffered = required + (required / 12n) + 1n; // ~+8.3% safety buffer
    if (buffered > maxFeeWei) {
      throw new Error(
        `Backend fee quote (${formatUnits(buffered, token.decimals)} ${token.symbol}) exceeds hard safety ceiling (${formatUnits(maxFeeWei, token.decimals)} ${token.symbol}); refusing to sign.`,
      );
    }
    if (buffered <= fee) return fee;
    fee = buffered;
  }
  if (fee > maxFeeWei) {
    throw new Error(`Converged fee (${formatUnits(fee, token.decimals)} ${token.symbol}) exceeds hard safety ceiling.`);
  }
  return fee;
}

function resolveLockToken(rec: LivePendingRecord): LiveTokenPin {
  if (rec.tokenAddress && typeof rec.tokenDecimals === "number") {
    return (
      findBscAssetByAddress(rec.tokenAddress) ?? {
        symbol: rec.tokenSymbol,
        name: rec.tokenSymbol,
        address: rec.tokenAddress.toLowerCase() as `0x${string}`,
        decimals: rec.tokenDecimals,
        feeEnabled: true,
      }
    );
  }
  return findBscAssetBySymbol(rec.tokenSymbol) ?? LIVE_BSC_PINS.tokens.USDT;
}

/** Builds an emergency plaintext seed backup JSON from ANY non-DRAFT Pending Lock (H4 fix). */
export function buildEmergencyRecoveryJson(rec: LivePendingRecord): string {
  const tokenPin = resolveLockToken(rec);
  const pack: LiveRecoveryPackV2 = {
    v: 2,
    kind: "shhongbao-live-recovery",
    chainId: 56,
    tokenSymbol: tokenPin.symbol,
    tokenAddress: tokenPin.address,
    tokenDecimals: tokenPin.decimals,
    seedHex: rec.seedHex,
    linkSeedHex: rec.linkSeedHex,
    hasPassphrase: rec.hasPassphrase,
    ...(rec.step1TxHash ? { step1TxHash: rec.step1TxHash } : {}),
    ...(rec.step2TxHash ? { step2TxHash: rec.step2TxHash } : {}),
    ...(rec.amounts.length > 1 ? { rootResource: rec.step1Resource } : {}),
    shares: rec.step2Shares && rec.step2Shares.length > 0 ? rec.step2Shares : rec.amounts.length === 1 ? [rec.step1Resource] : [],
    ...(rec.compactFragment ? { compactFragment: rec.compactFragment } : {}),
    createdAt: rec.createdAt,
  };
  return JSON.stringify(pack, null, 2);
}

function assertPassphraseMatchesLock(rec: LivePendingRecord, passphrase: string | undefined): string | undefined {
  const pw = passphrase?.trim();
  if (!rec.hasPassphrase) return undefined;
  if (!pw) {
    throw new Error("This pending red packet is passphrase-protected (#v2p.). Enter the original passphrase to reconstruct or resume it.");
  }
  const derivedHex = toHexStr(passphraseSeed(fromHexStr(rec.linkSeedHex), pw));
  if (derivedHex.toLowerCase() !== rec.seedHex.toLowerCase()) {
    throw new Error("Incorrect passphrase for this pending red packet (derived seed does not match lock).");
  }
  return pw;
}

/**
 * Reconstructs a settled N=1 (or already-settled N>=2 READY_TO_BACKUP) LiveSendResult directly from `LivePendingRecord` (C1/H6 fix).
 */
export function reconstructResultFromLock(rec: LivePendingRecord, passphrase?: string): LiveSendResult {
  const pw = assertPassphraseMatchesLock(rec, passphrase);
  const linkSeed = fromHexStr(rec.linkSeedHex);
  const amounts = rec.amounts.map(a => BigInt(a));
  const shares = rec.step2Shares && rec.step2Shares.length > 0 ? rec.step2Shares : [rec.step1Resource];
  const parentNullifier = rec.step2RootNullifier ?? rec.step1WrapNullifier;
  const tokenPin = resolveLockToken(rec);
  const theme: EnvelopeTheme = rec.theme ?? "lunar";
  const distribution: DistributionKind = rec.distribution ?? (amounts.length === 1 ? "individual" : "group");

  const compactFragment =
    rec.compactFragment ??
    encodeCompactFragment({
      S: linkSeed,
      tokenSymbol: tokenPin.symbol,
      tokenPin,
      mode: rec.mode,
      theme,
      distribution,
      createdAt: rec.createdAt,
      parentNullifier,
      shares,
      message: rec.message,
      ...(pw ? { passphrase: pw } : {}),
    });

  const originBase =
    typeof window !== "undefined"
      ? `${window.location.origin}${window.location.pathname.replace(/\/$/, "")}`
      : "https://shhongbao.sidecoo.com";
  const shareUrl = `${originBase}#/c#${compactFragment}`;

  rec.phase = "READY_TO_BACKUP";
  rec.compactFragment = compactFragment;
  saveLiveLock(rec);

  return {
    shareUrl,
    compactFragment,
    tokenSymbol: tokenPin.symbol,
    tokenDecimals: tokenPin.decimals,
    totalUnits: amounts.reduce((a, b) => a + b, 0n),
    amounts,
    feePaidUnits: BigInt(rec.feePaidUnitsWei ?? "0"),
    step1TxHash: rec.step1TxHash ?? "",
    ...(rec.step2TxHash ? { step2TxHash: rec.step2TxHash } : {}),
    recoveryBundleJson: buildEmergencyRecoveryJson(rec),
    passphraseProtected: rec.hasPassphrase,
    theme,
    distribution,
  };
}

/**
 * Full Live BSC Mainnet Red Packet Send (Permit2 Beta across all 35 official BSC assets):
 * - N=1 (Individual 1-to-1): 1-step `1->1` Permit2 Wrap ($0 AnomaPay fee) -> compact `#v2.` / `#v2p.` URL.
 * - N=2..16 (Group Lucky Packet): 2-step (`1->1` Permit2 Wrap $0 fee -> deterministic Split with converged fee + padding).
 */
export async function executeLiveSend(params: LiveSendParams): Promise<LiveSendResult> {
  const { provider, wallet, tokenSymbol, totalUnits, count, minUnits, mode, pad, message, passphrase, onProgress } = params;
  const backendUrl = params.backendUrl ?? LIVE_BSC_BACKEND_URL;
  const theme: EnvelopeTheme = params.theme ?? "lunar";
  const distribution: DistributionKind = params.distribution ?? (count === 1 ? "individual" : "group");

  if (count < 1 || count > LIVE_MAX_SHARES) {
    throw new Error(`Live share count must be between 1 and ${LIVE_MAX_SHARES}.`);
  }

  // Ensure no un-cleared active Permit2 lock exists before starting a new payment (H2: FAIL-CLOSED on RPC error!)
  const existingLock = loadLiveLock();
  if (existingLock && existingLock.phase !== "SPLIT_SETTLED" && existingLock.phase !== "DRAFT") {
    if (existingLock.phase === "READY_TO_BACKUP") {
      throw new Error("Previous Live red packet settled on BSC and is waiting for your backup confirmation. Download/copy it and confirm backup first.");
    }
    const used = await checkPermit2NonceUsedRpc(existingLock.wallet, BigInt(existingLock.permit2NonceDec));
    const verdict = evaluateLiveLock(existingLock, { nonceUsedOnChain: used, nowSec: Math.floor(Date.now() / 1000) });
    if (!verdict.canUnlock) {
      throw new Error(`Previous Live payment is still active: ${verdict.reason}`);
    }
    clearLiveLock();
  }

  onProgress?.("Checking BSC chain & ProtocolAdapter v2.0.2…");
  await ensureBscChain(provider);
  await assertAdapterHealthy(provider);

  onProgress?.(`Verifying live AnomaPay v2 config & ${tokenSymbol} decimals on-chain…`);
  const { client, verified } = await fetchVerifiedLiveConfig(provider, params.tokenPin ?? tokenSymbol, backendUrl);
  const logic = await getLiveLogic();
  const tok = verified.token;
  const minFloor = minShareUnitsForAsset(tok);

  if (minUnits < minFloor) {
    throw new Error(`Minimum share floor for ${tok.symbol} is ${formatUnits(minFloor, tok.decimals)} ${tok.symbol}.`);
  }

  const quantum = quantumForAsset(tok);
  const amounts = splitQuantizedAmounts({
    total: totalUnits,
    n: count,
    min: minUnits,
    quantum,
    mode,
  });

  const linkSeed = randomSeed();
  const pw = passphrase?.trim();
  const effectiveSeed = pw && pw.length > 0 ? passphraseSeed(linkSeed, pw) : linkSeed;
  const createdAt = Math.floor(Date.now() / 1000);

  onProgress?.(count > 1 ? `Estimating Step 2 split fee buffer for ${count} ${tok.symbol} shares…` : `Preparing 1-to-1 ${tok.symbol} shielded wrap…`);
  const { splitBufferWei: splitBuffer } = await estimatePreWrapSplitBufferWei({
    client,
    verified,
    logic,
    wallet,
    amounts,
    pad,
    seedBytes: effectiveSeed,
  });
  const wrapAmountWei = totalUnits + splitBuffer;
  const assetCap = maxPacketUnitsForAsset(tok);
  if (wrapAmountWei > assetCap) {
    throw new Error(`Live Beta single-packet cap for ${tok.symbol} is ${formatUnits(assetCap, tok.decimals)} ${tok.symbol} (including split fee buffer).`);
  }

  const bal = await readTokenBalance(provider, tok.address, wallet);
  if (bal < wrapAmountWei) {
    throw new Error(
      `Insufficient ${tok.symbol} balance: have ${formatUnits(bal, tok.decimals)}, need ${formatUnits(wrapAmountWei, tok.decimals)} (includes ${formatUnits(splitBuffer, tok.decimals)} split fee buffer).`,
    );
  }

  const step1ReceiverPub = extractUserPublicKeys(count === 1 ? shareKeyring(effectiveSeed, 0) : rootKeyring(effectiveSeed));
  const wrapDraft = draftLiveWrap({
    logic,
    pins: verified.pins,
    token: tok,
    wallet,
    amount: wrapAmountWei,
    receiverPub: step1ReceiverPub,
    createdRandSeed: deterministicRandSeed(effectiveSeed, "step1"),
  });

  const nonceBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonceBytes);
  const nonceBig = bytesToBigIntBE(nonceBytes);
  const deadline = createdAt + LIVE_PERMIT_TTL_SECONDS;

  const lockRecord: LivePendingRecord = {
    v: 2,
    phase: "DRAFT",
    wallet,
    tokenSymbol: tok.symbol,
    tokenAddress: tok.address,
    tokenDecimals: tok.decimals,
    seedHex: toHexStr(effectiveSeed),
    linkSeedHex: toHexStr(linkSeed),
    hasPassphrase: Boolean(pw),
    amounts: amounts.map(a => a.toString(10)),
    mode,
    theme,
    distribution,
    pad,
    message,
    wrapAmountWei: wrapAmountWei.toString(10),
    permit2NonceDec: nonceBig.toString(10),
    permit2Deadline: deadline,
    step1Resource: wrapDraft.createdResource,
    step1WrapNullifier: wrapDraft.wrapNullifier,
    createdAt,
    updatedAt: createdAt,
  };
  saveLiveLock(lockRecord);

  const allowance = await readTokenAllowance(provider, tok.address, wallet, "0x000000000022D473030F116dDEE9F6B43aC78BA3");
  if (allowance < wrapAmountWei) {
    onProgress?.(`Approving exact ${formatUnits(wrapAmountWei, tok.decimals)} ${tok.symbol} to Permit2…`, "1 small BSC gas tx (~$0.01); never unlimited approval.");
    await approveExactPermit2(provider, { token: tok.address, owner: wallet, amount: wrapAmountWei });
  }

  await assertAdapterHealthy(provider);

  const typedData = buildPermit2TypedData({
    chainId: verified.pins.chainId,
    token: tok.address,
    amount: wrapAmountWei,
    spender: verified.pins.forwarder,
    nonceBytes,
    deadline,
    actionTreeRoot: wrapDraft.actionTreeRoot,
  });

  onProgress?.("Requesting Permit2 EIP-712 signature…", `Binds actionTreeRoot ${wrapDraft.actionTreeRoot.slice(0, 14)}…`);
  const signatureHex = await signPermit2TypedData(provider, wallet, typedData);
  const permit2Data = encodePermit2Data(nonceBytes, deadline, signatureHex);
  const wrapParams = wrapDraft.finish(permit2Data);

  lockRecord.phase = "SIGNED";
  saveLiveLock(lockRecord);

  onProgress?.(`Submitting Step 1 Shielded Wrap (${tok.symbol}) to AnomaPay v2…`, "Fee-exempt 1→1 deposit ($0 AnomaPay fee).");
  const wrapResp = await client.transfer("bsc", wrapParams);
  lockRecord.phase = "WRAP_SUBMITTED";
  lockRecord.step1RequestId = wrapResp.requestId;
  saveLiveLock(lockRecord);

  const wrapOutcome = await client.waitForLiveCompletion(wrapResp.requestId, {
    intervalMs: 3000,
    timeoutMs: 300_000,
    onStatus: st => onProgress?.(`Step 1 Wrap: ${st}`, `Request ${wrapResp.requestId}`),
  });
  if (wrapOutcome.state !== "completed" || !wrapOutcome.txHash) {
    throw new Error(wrapOutcome.state === "failed" ? formatLiveError(wrapOutcome.error) : "Step 1 Wrap timed out; check Pending Recovery Lock before retrying.");
  }

  lockRecord.phase = "WRAP_SETTLED";
  lockRecord.step1TxHash = wrapOutcome.txHash;
  saveLiveLock(lockRecord);

  if (count === 1) {
    return reconstructResultFromLock(lockRecord, pw);
  }

  onProgress?.("Waiting for BSC finality on Step 1 commitment…", `Tx ${wrapOutcome.txHash.slice(0, 14)}…`);
  await waitForBscConfirmations(wrapOutcome.txHash, 4);

  return executeStep2Split(lockRecord, { client, verified, logic, passphrase: pw, onProgress });
}

/**
 * Executes Step 2 Split from a settled Step 1 root resource (also used to RESUME after a browser crash!).
 */
export async function executeStep2Split(
  lockRecord: LivePendingRecord,
  ctx: {
    client: TransferBackendClient;
    verified: VerifiedLiveConfig;
    logic: TransferLogic;
    passphrase?: string;
    onProgress?: (stage: string, detail?: string) => void;
  },
): Promise<LiveSendResult> {
  const { client, verified, logic, onProgress } = ctx;
  const verifiedPw = assertPassphraseMatchesLock(lockRecord, ctx.passphrase);
  const effectiveSeed = fromHexStr(lockRecord.seedHex);
  const linkSeed = fromHexStr(lockRecord.linkSeedHex);
  const amounts = lockRecord.amounts.map(a => BigInt(a));
  const rk = rootKeyring(effectiveSeed);
  const tok = verified.token;
  const maxSplitFee = maxFeeCeilingForToken("split", tok);

  if (lockRecord.step2RequestId) {
    onProgress?.("Checking status of previously submitted Step 2 Split…", `Request ${lockRecord.step2RequestId}`);
    const { parsed: prev } = await client.transactionLiveStatus(lockRecord.step2RequestId);
    if (prev.state === "completed" && prev.txHash && lockRecord.step2Shares && lockRecord.step2Shares.length === amounts.length) {
      lockRecord.step2TxHash = prev.txHash;
      return reconstructResultFromLock(lockRecord, verifiedPw);
    }
    if (prev.state === "pending") {
      const waited = await client.waitForLiveCompletion(lockRecord.step2RequestId, {
        intervalMs: 3000,
        timeoutMs: 300_000,
        onStatus: st => onProgress?.(`Step 2 Split (resumed): ${st}`, `Request ${lockRecord.step2RequestId}`),
      });
      if (waited.state === "completed" && waited.txHash && lockRecord.step2Shares && lockRecord.step2Shares.length === amounts.length) {
        lockRecord.step2TxHash = waited.txHash;
        return reconstructResultFromLock(lockRecord, verifiedPw);
      }
      if (waited.state !== "failed") {
        throw new Error("Step 2 Split is still pending on AnomaPay; wait and click Resume Split again.");
      }
    }
  }

  onProgress?.("Estimating exact live split fee from AnomaPay v2…");
  const feeAmount = await convergeLiveFee(client, tok, maxSplitFee, fee =>
    buildLiveSplitParameters({
      logic,
      pins: verified.pins,
      token: tok,
      root: rk,
      rootResource: lockRecord.step1Resource,
      S: effectiveSeed,
      amounts,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
      pad: lockRecord.pad,
      maxFeeAmount: maxSplitFee,
    }).params,
  );

  const split = buildLiveSplitParameters({
    logic,
    pins: verified.pins,
    token: tok,
    root: rk,
    rootResource: lockRecord.step1Resource,
    S: effectiveSeed,
    amounts,
    feeAmount,
    feePublicKeys: verified.feePublicKeys,
    pad: lockRecord.pad,
    maxFeeAmount: maxSplitFee,
  });

  lockRecord.step2Shares = split.shares;
  lockRecord.step2RootNullifier = split.rootNullifier;
  lockRecord.feePaidUnitsWei = feeAmount.toString(10);
  saveLiveLock(lockRecord);

  onProgress?.(`Submitting Step 2 Split (1 → ${split.createdCount} outputs, fee ${formatUnits(feeAmount, tok.decimals)} ${tok.symbol})…`, "Zero wallet signature needed; proving takes ~15–45s.");
  const splitResp = await client.transfer("bsc", split.params);
  lockRecord.phase = "SPLIT_SUBMITTED";
  lockRecord.step2RequestId = splitResp.requestId;
  saveLiveLock(lockRecord);

  const splitOutcome = await client.waitForLiveCompletion(splitResp.requestId, {
    intervalMs: 3000,
    timeoutMs: 360_000,
    onStatus: st => onProgress?.(`Step 2 Split: ${st}`, `Request ${splitResp.requestId}`),
  });
  if (splitOutcome.state !== "completed" || !splitOutcome.txHash) {
    throw new Error(
      splitOutcome.state === "failed"
        ? formatLiveError(splitOutcome.error, { fundsAlreadyInFlight: true })
        : "Step 2 Split timed out; shares are saved in Pending Lock — click Resume Split to poll completion.",
    );
  }

  lockRecord.step2TxHash = splitOutcome.txHash;
  const compactFragment = encodeCompactFragment({
    S: linkSeed,
    tokenSymbol: tok.symbol,
    tokenPin: tok,
    mode: lockRecord.mode,
    theme: lockRecord.theme ?? "lunar",
    distribution: lockRecord.distribution ?? "group",
    createdAt: lockRecord.createdAt,
    parentNullifier: split.rootNullifier,
    shares: split.shares,
    message: lockRecord.message,
    ...(verifiedPw ? { passphrase: verifiedPw } : {}),
  });
  lockRecord.compactFragment = compactFragment;
  lockRecord.phase = "READY_TO_BACKUP";
  saveLiveLock(lockRecord);

  const res = reconstructResultFromLock(lockRecord, verifiedPw);
  return {
    ...res,
    ...(split.tier === undefined ? {} : { tier: split.tier }),
  };
}

/** Emergency abort: Unwraps an unspent Step-1 root resource straight back to the sender's BSC wallet. */
export async function abortLivePendingRootToWallet(
  lockRecord: LivePendingRecord,
  destEvmAddress: string,
  backendUrl: string = LIVE_BSC_BACKEND_URL,
  onProgress?: (stage: string) => void,
): Promise<{ txHash: string; netAmount: bigint; feeAmount: bigint }> {
  const checksummedDest = normalizeStrictEvmAddress(destEvmAddress);
  const tokenPin = resolveLockToken(lockRecord);
  const { client, verified } = await fetchVerifiedLiveConfig(null, tokenPin, backendUrl);
  const logic = await getLiveLogic();
  const rk = rootKeyring(fromHexStr(lockRecord.seedHex));
  const maxUnwrapFee = maxFeeCeilingForToken("unwrap", verified.token);

  onProgress?.("Estimating unwrap fee to return root funds…");
  const feeAmount = await convergeLiveFee(client, verified.token, maxUnwrapFee, fee =>
    buildClaimToEvmParameters({
      logic,
      pins: verified.pins,
      token: verified.token,
      keyring: rk,
      share: lockRecord.step1Resource,
      receiverAddress: checksummedDest,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
      maxFeeAmount: maxUnwrapFee,
    }).params,
  );
  const built = buildClaimToEvmParameters({
    logic,
    pins: verified.pins,
    token: verified.token,
    keyring: rk,
    share: lockRecord.step1Resource,
    receiverAddress: checksummedDest,
    feeAmount,
    feePublicKeys: verified.feePublicKeys,
    maxFeeAmount: maxUnwrapFee,
  });
  onProgress?.("Submitting root refund to AnomaPay v2…");
  const sent = await client.transfer("bsc", built.params);
  const outcome = await client.waitForLiveCompletion(sent.requestId, {
    intervalMs: 3000,
    timeoutMs: 300_000,
    onStatus: st => onProgress?.(`Root refund: ${st}`),
  });
  if (outcome.state !== "completed" || !outcome.txHash) {
    throw new Error(outcome.state === "failed" ? formatLiveError(outcome.error) : "Root refund timed out.");
  }
  clearLiveLock();
  return { txHash: outcome.txHash, netAmount: built.netAmount, feeAmount };
}

/**
 * Fetches address-free Forwarder Same-Denomination Public Transfers histogram from our self-hosted Worker.
 * Fails closed to unavailable (zero fabricated counts) if Worker is unreachable.
 */
export async function fetchWorkerAnonymityStats(
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  fetchFn: typeof fetch = fetch,
): Promise<AnonymityStatsSnapshot> {
  try {
    const clean = workerUrl.replace(/\/+$/, "");
    const res = await fetchFn(`${clean}/anonymity-stats`, { headers: { accept: "application/json" } });
    if (!res.ok) return buildFallbackAnonymitySnapshot();
    const data = (await res.json()) as Partial<AnonymityStatsSnapshot>;
    if (
      data &&
      data.v === 1 &&
      data.addressFree === true &&
      (data.source === "live-rpc" || data.source === "unavailable") &&
      typeof data.degraded === "boolean" &&
      Array.isArray(data.buckets) &&
      data.buckets.length > 0
    ) {
      return data as AnonymityStatsSnapshot;
    }
    return buildFallbackAnonymitySnapshot();
  } catch {
    return buildFallbackAnonymitySnapshot();
  }
}

export interface GalileoInboxBalanceEntry {
  tokenSymbol: string;
  tokenDecimals: number;
  unspentAmountWei: bigint;
  unspentNotes: number;
}

export interface GalileoInboxScanResult {
  indexerUrl: string;
  payAddress: string;
  fingerprint: string;
  chainId: 56;
  discoveredEncryptedTags: number;
  decryptedNotes: number;
  spentNotes: number;
  unspentNotes: number;
  balances: GalileoInboxBalanceEntry[];
  txHashes: string[];
  privacyBoundary: string;
}

/**
 * OPT-IN Galileo v2 official indexer balance scan (aligned with `anoma/anoma-app-sdk#90`).
 * Supports all 35 official BSC AnomaPay assets.
 */
export async function scanGalileoV2Inbox(args: {
  seedHex: string;
  indexerUrl?: string;
  fetchFn?: typeof fetch;
}): Promise<GalileoInboxScanResult> {
  const cleanSeed = args.seedHex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(cleanSeed)) {
    throw new Error("Expected a 64-hex (32-byte) Browser Identity seed to scan Galileo v2.");
  }
  await getLiveLogic();
  const seedBytes = fromHexStr(cleanSeed);
  const kr = createUserKeyringFromIkm(new Uint8Array(seedBytes) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");
  const pub = extractUserPublicKeys(kr);
  const payAddress = encodePayAddress(pub);
  const indexerUrl = args.indexerUrl ?? LIVE_GALILEO_INDEXER_URL;
  const client = new IndexerClient({
    baseUrl: indexerUrl,
    apiVersion: "v2",
    fetch: args.fetchFn ?? fetch,
  });

  const resp = await client.ensureAndFetchResources({
    public_key: toHexStr(kr.discoveryKeyPair.publicKey),
    secret_key: toHexStr(kr.discoveryKeyPair.privateKey),
  });

  const pinnedPa = LIVE_BSC_PINS.protocolAdapter.replace(/^0x/i, "").toLowerCase();
  const bscBuckets = (resp.resources ?? []).filter(
    r => r.chain === LIVE_BSC_PINS.chainId && r.contract.replace(/^0x/i, "").toLowerCase() === pinnedPa,
  );

  const encryptedItems: EncryptedResource[] = [];
  const txSet = new Set<string>();
  for (const bucket of bscBuckets) {
    for (const item of bucket.resources ?? []) {
      const txHash = item.transaction_hash.startsWith("0x")
        ? item.transaction_hash.toLowerCase()
        : `0x${item.transaction_hash.toLowerCase()}`;
      txSet.add(txHash);
      const blob = item.resource_payload.blob.startsWith("0x")
        ? (item.resource_payload.blob as `0x${string}`)
        : (`0x${item.resource_payload.blob}` as `0x${string}`);
      encryptedItems.push({
        payload: blob,
        transactionHash: txHash,
        transactionTimestamp: 0,
        chainId: LIVE_BSC_PINS.chainId,
      });
    }
  }

  let decryptedNotes = 0;
  let spentNotes = 0;
  let unspentNotes = 0;
  const totals = new Map<string, { decimals: number; wei: bigint; count: number }>();

  if (encryptedItems.length > 0) {
    const decrypted = await deserializeResourcesPayload(kr.encryptionKeyPair.privateKey, encryptedItems);
    if (decrypted.length === 0) {
      throw new Error(
        `Galileo v2 returned ${encryptedItems.length} encrypted tag(s), but local decryption produced 0 valid resources; refusing to report an unverified 0 balance.`,
      );
    }
    const persistent = pickNonEphemeralResources(decrypted);
    const withNfs = attachNullifiers(persistent, new NullifierKey(kr.nullifierKeyPair.nk));
    decryptedNotes = withNfs.length;

    const spentSet = new Set<string>();
    if (withNfs.length > 0) {
      const nfTags = withNfs.map(r => r.nullifierHex.replace(/^0x/i, "").toLowerCase());
      const nfResp = await client.nullifyingTransactions(nfTags);
      for (const c of nfResp) {
        if (c.chain_id !== LIVE_BSC_PINS.chainId) continue;
        for (const n of c.nullifiers ?? []) {
          spentSet.add(n.tag.replace(/^0x/i, "").toLowerCase());
        }
      }
    }

    const pinnedForwarder = LIVE_BSC_PINS.forwarder.toLowerCase();

    for (const item of withNfs) {
      const nf = item.nullifierHex.replace(/^0x/i, "").toLowerCase();
      if (spentSet.has(nf)) {
        spentNotes++;
        continue;
      }
      unspentNotes++;
      const fwdMatch = item.forwarder.toLowerCase() === pinnedForwarder;
      const asset = fwdMatch ? findBscAssetByAddress(item.erc20TokenAddress, BSC_OFFICIAL_ASSETS) : undefined;
      const sym = asset?.symbol ?? "OTHER";
      const dec = asset?.decimals ?? LIVE_DECIMALS;
      const prev = totals.get(sym) ?? { decimals: dec, wei: 0n, count: 0 };
      prev.wei += item.encoded.quantity;
      prev.count += 1;
      totals.set(sym, prev);
    }
  }

  const balances: GalileoInboxBalanceEntry[] = [...totals.entries()].map(([tokenSymbol, v]) => ({
    tokenSymbol,
    tokenDecimals: v.decimals,
    unspentAmountWei: v.wei,
    unspentNotes: v.count,
  }));

  return {
    indexerUrl,
    payAddress,
    fingerprint: formatPayFingerprint(payAddress),
    chainId: 56,
    discoveredEncryptedTags: encryptedItems.length,
    decryptedNotes,
    spentNotes,
    unspentNotes,
    balances,
    txHashes: [...txSet],
    privacyBoundary:
      "Opt-in Galileo v2 scan sent x-discovery-key over HTTPS and permanently registers this discovery key via POST /add_key on first 401. Galileo can correlate future notes arriving for this key along with IP/timing, but CANNOT read plaintext amounts or spend funds.",
  };
}

export interface WorkerNullifierSnapshot {
  set: Set<string>;
  toBlock: number;
  ok: boolean;
  gapBlocks?: number;
  chainHead?: number;
}

export type JudgePacketLiveStatus = "loading" | "live" | "depleted" | "unavailable";

export interface JudgePacketAvailability {
  status: Exclude<JudgePacketLiveStatus, "loading">;
  remaining: number | null;
  total: number;
  toBlock: number | null;
}

/**
 * Fetches full nullifier snapshot from our self-hosted Worker (zero per-share lookup; client compares locally).
 */
export async function fetchWorkerNullifiers(
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  fetchFn: typeof fetch = fetch,
): Promise<WorkerNullifierSnapshot> {
  try {
    const clean = workerUrl.replace(/\/+$/, "");
    const res = await fetchFn(`${clean}/nullifiers`, { headers: { accept: "application/json" } });
    if (!res.ok) return { set: new Set(), toBlock: 0, ok: false };
    const data = (await res.json()) as {
      nullifiers?: unknown;
      toBlock?: unknown;
      gapBlocks?: unknown;
      chainHead?: unknown;
    };
    if (!Array.isArray(data.nullifiers)) {
      return { set: new Set(), toBlock: 0, ok: false };
    }
    const toBlock = typeof data.toBlock === "number" && Number.isFinite(data.toBlock) ? data.toBlock : 0;
    const gapBlocks = typeof data.gapBlocks === "number" && Number.isFinite(data.gapBlocks) ? data.gapBlocks : undefined;
    const chainHead = typeof data.chainHead === "number" && Number.isFinite(data.chainHead) ? data.chainHead : undefined;
    const set = new Set(
      data.nullifiers
        .filter((n): n is string => typeof n === "string")
        .map(n => n.replace(/^0x/i, "").toLowerCase()),
    );
    return {
      set,
      toBlock,
      ok: true,
      ...(gapBlocks !== undefined ? { gapBlocks } : {}),
      ...(chainHead !== undefined ? { chainHead } : {}),
    };
  } catch {
    return { set: new Set(), toBlock: 0, ok: false };
  }
}

/**
 * Evaluates live remaining unclaimed shares for the public mainnet judge packet against the Worker snapshot.
 * Enforces fail-closed honest degradation: never fakes availability when Worker/RPC fails or returns an unindexed snapshot.
 */
export async function fetchJudgePacketAvailability(
  publicNullifiers: readonly string[],
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  fetchFn: typeof fetch = fetch,
): Promise<JudgePacketAvailability> {
  const total = publicNullifiers.length;
  if (total === 0) {
    return { status: "depleted", remaining: 0, total: 0, toBlock: null };
  }
  const snap = await fetchWorkerNullifiers(workerUrl, fetchFn);
  if (!snap.ok || snap.toBlock <= 0) {
    return { status: "unavailable", remaining: null, total, toBlock: null };
  }
  const remaining = publicNullifiers.filter(nf => !snap.set.has(nf.toLowerCase())).length;
  return {
    status: remaining === 0 ? "depleted" : "live",
    remaining,
    total,
    toBlock: snap.toBlock,
  };
}

/** Inspects a compact `#v2.` or `#v2p.` Live BSC link locally and checks claimed shares against Worker snapshot. */
export async function inspectLivePacket(
  fragment: string,
  opts: { passphrase?: string; workerUrl?: string; fetchFn?: typeof fetch } = {},
): Promise<LiveInspectedPacket> {
  await getLiveLogic();
  const decoded = decodeCompactFragment(fragment, opts.passphrase ? { passphrase: opts.passphrase } : {});
  const nfSnap = await fetchWorkerNullifiers(opts.workerUrl ?? DEFAULT_LIVE_WORKER_URL, opts.fetchFn);

  const shares = decoded.shares.map((share, index) => {
    const kr = shareKeyring(decoded.S, index);
    const nullifier = shareNullifier(kr, share).toLowerCase();
    return {
      index,
      amount: BigInt(share.quantity),
      nullifier,
      claimed: nfSnap.set.has(nullifier),
      share,
    };
  });

  return {
    decoded,
    compactFragment: fragment.trim().replace(/^#/, ""),
    shares,
    nullifierSource: nfSnap.ok ? "worker" : "unavailable",
    nullifierSnapshotBlock: nfSnap.toBlock,
    nullifierCount: nfSnap.set.size,
  };
}

/**
 * Claims a Live BSC share:
 * - `mode === "shielded"` (DEFAULT, $0 AnomaPay fee!): transfers into recipient's Passkey PRF identity,
 *   AnomaPay Pay Address, OR fresh instant local Browser Shielded Identity.
 * - `mode === "unwrap"` (Advanced, zero-gas, zero-account): unwraps straight to any BSC 0x address.
 */
export async function claimLiveShare(args: {
  packet: LiveInspectedPacket;
  shareIndex: number;
  mode: "shielded" | "unwrap";
  destination?: string;
  /** Optional WebAuthn Passkey PRF derived identity (zero seed phrase, biometric-backed!). */
  passkeyIdentity?: { seedHex: string; payAddress: string; keyring: UserKeyring };
  backendUrl?: string;
  onProgress?: (stage: string) => void;
}): Promise<LiveClaimResult> {
  const { packet, shareIndex, mode, destination, passkeyIdentity, onProgress } = args;
  const entry = packet.shares[shareIndex];
  if (!entry) throw new Error(`Share #${shareIndex} not found.`);

  const { client, verified } = await fetchVerifiedLiveConfig(null, packet.decoded.token, args.backendUrl ?? LIVE_BSC_BACKEND_URL);
  const logic = await getLiveLogic();
  const kr = shareKeyring(packet.decoded.S, shareIndex);
  const tok = verified.token;

  if (mode === "shielded") {
    let recipientPub;
    let recipientLabel: string;
    let localIdentity: { seedHex: string; payAddress: string; keyring: UserKeyring; passkeyBacked: boolean } | undefined;

    if (destination && destination.trim()) {
      const check = inspectPayAddress(destination.trim());
      if (!check.ok) throw new Error(`Invalid AnomaPay Pay Address: ${check.reason}`);
      recipientPub = check.publicKeys;
      recipientLabel = check.fingerprint;
    } else if (passkeyIdentity) {
      recipientPub = extractUserPublicKeys(passkeyIdentity.keyring);
      recipientLabel = `Passkey Identity (${passkeyIdentity.payAddress.slice(0, 10)}…${passkeyIdentity.payAddress.slice(-6)})`;
      localIdentity = { ...passkeyIdentity, passkeyBacked: true };
      // P0-6 FIX: Persist ONLY non-secret metadata in localStorage for Passkey pockets (seedHex stays strictly in memory!)
      saveBrowserIdentityRecord({
        v: 2,
        payAddress: passkeyIdentity.payAddress,
        tokenSymbol: tok.symbol,
        tokenAddress: tok.address,
        tokenDecimals: tok.decimals,
        shareCommitment: entry.nullifier,
        passkeyBacked: true,
        createdAt: Math.floor(Date.now() / 1000),
      });
    } else {
      const idSeed = randomSeed();
      const idKr = createUserKeyringFromIkm(new Uint8Array(idSeed) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");
      recipientPub = extractUserPublicKeys(idKr);
      const payAddr = encodePayAddress(recipientPub);
      localIdentity = { seedHex: toHexStr(idSeed), payAddress: payAddr, keyring: idKr, passkeyBacked: false };
      recipientLabel = `Browser Identity (${payAddr.slice(0, 10)}…${payAddr.slice(-6)})`;
      // H5 FIX: Persist fresh Browser Identity seed BEFORE calling client.transfer()!
      saveBrowserIdentityRecord({
        v: 2,
        payAddress: payAddr,
        seedHex: localIdentity.seedHex,
        tokenSymbol: tok.symbol,
        tokenAddress: tok.address,
        tokenDecimals: tok.decimals,
        shareCommitment: entry.nullifier,
        passkeyBacked: false,
        createdAt: Math.floor(Date.now() / 1000),
      });
    }

    onProgress?.("Building zero-fee Shielded Claim (1→1 in-pool)…");
    const built = buildLiveShieldedClaimParameters({
      logic,
      pins: verified.pins,
      token: tok,
      keyring: kr,
      share: entry.share,
      recipient: recipientPub,
      feeAmount: 0n,
    });
    onProgress?.("Submitting Shielded Claim to AnomaPay v2 ($0 fee, 0 BNB gas)…");
    const sent = await client.transfer("bsc", built.params);
    const outcome = await client.waitForLiveCompletion(sent.requestId, {
      intervalMs: 3000,
      timeoutMs: 300_000,
      onStatus: st => onProgress?.(`Shielded Claim: ${st}`),
    });
    if (outcome.state !== "completed" || !outcome.txHash) {
      throw new Error(outcome.state === "failed" ? formatLiveError(outcome.error) : "Shielded claim timed out (your identity backup is already saved locally).");
    }

    const createdRes = built.params.resources.find(r => "created" in r);
    const wireRes: ShareResource | undefined =
      createdRes && "created" in createdRes
        ? { ...createdRes.created.resource, quantity: createdRes.created.resource.quantity.toString(10) }
        : undefined;

    let browserIdentityNoteJson: string | undefined;
    if (localIdentity) {
      saveBrowserIdentityRecord({
        v: 2,
        payAddress: localIdentity.payAddress,
        ...(localIdentity.passkeyBacked ? {} : { seedHex: localIdentity.seedHex }),
        tokenSymbol: tok.symbol,
        tokenAddress: tok.address,
        tokenDecimals: tok.decimals,
        shareCommitment: entry.nullifier,
        txHash: outcome.txHash,
        ...(wireRes ? { claimedResource: wireRes } : {}),
        passkeyBacked: localIdentity.passkeyBacked,
        createdAt: Math.floor(Date.now() / 1000),
      });
      browserIdentityNoteJson = JSON.stringify(
        {
          v: 2,
          kind: "shhongbao-browser-shielded-note",
          chainId: 56,
          tokenSymbol: tok.symbol,
          tokenAddress: tok.address,
          tokenDecimals: tok.decimals,
          passkeyBacked: localIdentity.passkeyBacked,
          payAddress: localIdentity.payAddress,
          ...(localIdentity.passkeyBacked ? {} : { seedHex: localIdentity.seedHex }),
          txHash: outcome.txHash,
          resource: wireRes,
        },
        null,
        2,
      );
    }

    const receipt = buildSelectiveDisclosureReceipt({
      txHash: outcome.txHash,
      mode: "shielded",
      token: tok,
      grossAmount: entry.amount,
      feeAmount: 0n,
      netAmount: built.netAmount,
      consumedNullifier: entry.nullifier,
      ...(wireRes ? { createdNote: wireRes } : {}),
      recipientLabel,
    });

    return {
      mode: "shielded",
      shareIndex,
      tokenSymbol: tok.symbol,
      tokenAddress: tok.address,
      tokenDecimals: tok.decimals,
      grossAmount: entry.amount,
      feeAmount: 0n,
      netAmount: built.netAmount,
      txHash: outcome.txHash,
      requestId: sent.requestId,
      recipientLabel,
      consumedNullifier: entry.nullifier,
      passkeyBacked: localIdentity?.passkeyBacked ?? false,
      selectiveReceiptJson: JSON.stringify(receipt, null, 2),
      ...(browserIdentityNoteJson ? { browserIdentityNoteJson } : {}),
      ...(localIdentity && wireRes
        ? {
            claimedIdentity: {
              seedHex: localIdentity.seedHex,
              payAddress: localIdentity.payAddress,
              resource: wireRes,
              token: tok,
            },
          }
        : {}),
    };
  }

  // Advanced mode: Zero-gas Unwrap to any BSC 0x address (L8: strict EIP-55 mixed-case validation)
  const evmAddr = normalizeStrictEvmAddress(destination ?? "");
  const maxUnwrapFee = maxFeeCeilingForToken("unwrap", tok);

  onProgress?.("Estimating live BSC unwrap fee…");
  const feeAmount = await convergeLiveFee(client, tok, maxUnwrapFee, fee =>
    buildClaimToEvmParameters({
      logic,
      pins: verified.pins,
      token: tok,
      keyring: kr,
      share: entry.share,
      receiverAddress: evmAddr,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
      maxFeeAmount: maxUnwrapFee,
    }).params,
  );
  const built = buildClaimToEvmParameters({
    logic,
    pins: verified.pins,
    token: tok,
    keyring: kr,
    share: entry.share,
    receiverAddress: evmAddr,
    feeAmount,
    feePublicKeys: verified.feePublicKeys,
    maxFeeAmount: maxUnwrapFee,
  });

  onProgress?.(`Submitting Zero-Gas Unwrap (fee ${formatUnits(feeAmount, tok.decimals)} ${tok.symbol} deducted from share)…`);
  const sent = await client.transfer("bsc", built.params);
  const outcome = await client.waitForLiveCompletion(sent.requestId, {
    intervalMs: 3000,
    timeoutMs: 300_000,
    onStatus: st => onProgress?.(`Zero-Gas Unwrap: ${st}`),
  });
  if (outcome.state !== "completed" || !outcome.txHash) {
    throw new Error(outcome.state === "failed" ? formatLiveError(outcome.error) : "Zero-gas unwrap timed out.");
  }

  const recipientLabel = `${evmAddr.slice(0, 10)}…${evmAddr.slice(-6)}`;
  const receipt = buildSelectiveDisclosureReceipt({
    txHash: outcome.txHash,
    mode: "unwrap",
    token: tok,
    grossAmount: entry.amount,
    feeAmount,
    netAmount: built.netAmount,
    consumedNullifier: entry.nullifier,
    recipientLabel,
  });

  return {
    mode: "unwrap",
    shareIndex,
    tokenSymbol: tok.symbol,
    tokenAddress: tok.address,
    tokenDecimals: tok.decimals,
    grossAmount: entry.amount,
    feeAmount,
    netAmount: built.netAmount,
    txHash: outcome.txHash,
    requestId: sent.requestId,
    recipientLabel,
    consumedNullifier: entry.nullifier,
    selectiveReceiptJson: JSON.stringify(receipt, null, 2),
  };
}

/**
 * Consumer 1-Tap Auto-Pick Claim with automatic race-collision retry:
 * Finds the first unclaimed share in a group or judge packet; if someone else claimed it
 * milliseconds earlier, automatically marks it spent and retries the next unclaimed share!
 */
export async function claimFirstAvailableLiveShare(args: {
  packet: LiveInspectedPacket;
  mode: "shielded" | "unwrap";
  destination?: string;
  passkeyIdentity?: { seedHex: string; payAddress: string; keyring: UserKeyring };
  backendUrl?: string;
  onProgress?: (stage: string) => void;
  /** Optional test hook overriding `claimLiveShare`. */
  claimShareFn?: typeof claimLiveShare;
}): Promise<LiveClaimResult> {
  const candidates = args.packet.shares.filter(s => !s.claimed);
  if (candidates.length === 0) {
    throw new Error("ALL_SHARES_CLAIMED");
  }
  const doClaim = args.claimShareFn ?? claimLiveShare;

  let lastErr: unknown;
  for (let i = 0; i < candidates.length; i++) {
    const share = candidates[i]!;
    try {
      args.onProgress?.(
        i === 0
          ? `Opening share #${share.index + 1}…`
          : `Share already taken — seamlessly trying share #${share.index + 1}…`,
      );
      const res = await doClaim({
        packet: args.packet,
        shareIndex: share.index,
        mode: args.mode,
        destination: args.destination,
        passkeyIdentity: args.passkeyIdentity,
        backendUrl: args.backendUrl,
        onProgress: args.onProgress,
      });
      share.claimed = true;
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isCollision = /nullifier|already spent|already exists|duplicate|conflict/i.test(msg);
      if (isCollision) {
        share.claimed = true;
        lastErr = err;
        continue;
      }
      throw err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("ALL_SHARES_CLAIMED");
}

/**
 * Reconstructs a shareable `#v2.`/`#v2p.` link & recovery result from a persisted `PendingRegiftRecord`
 * (P0-3 recovery path after network timeout, reload, or closed tab).
 */
export function reconstructRegiftFromLock(
  rec: PendingRegiftRecord,
  opts: { originBase?: string; passphrase?: string } = {},
): LiveRegiftResult {
  const originBase =
    opts.originBase ??
    (typeof window !== "undefined"
      ? `${window.location.origin}${window.location.pathname.replace(/\/$/, "")}`
      : "https://shhongbao.sidecoo.com");

  let compactFragment = rec.compactFragment;
  if (!compactFragment && rec.targetMode === "packet" && rec.nextLinkSeedHex) {
    const tokPin: LiveTokenPin = findBscAssetByAddress(rec.tokenAddress) ?? {
      symbol: rec.tokenSymbol,
      name: rec.tokenSymbol,
      address: rec.tokenAddress.toLowerCase() as `0x${string}`,
      decimals: rec.tokenDecimals,
      feeEnabled: true,
    };
    compactFragment = encodeCompactFragment({
      S: fromHexStr(rec.nextLinkSeedHex),
      tokenSymbol: tokPin.symbol,
      tokenPin: tokPin,
      mode: "equal",
      theme: rec.theme,
      distribution: "individual",
      createdAt: rec.createdAt,
      parentNullifier: rec.sourceNullifier,
      shares: [rec.createdResource],
      message: rec.greeting,
      ...(opts.passphrase?.trim() ? { passphrase: opts.passphrase.trim() } : {}),
    });
  }

  return {
    mode: rec.targetMode,
    txHash: rec.txHash ?? "",
    requestId: rec.requestId ?? "",
    tokenSymbol: rec.tokenSymbol,
    tokenDecimals: rec.tokenDecimals,
    amountUnits: BigInt(rec.amountUnits),
    ...(compactFragment ? { compactFragment, shareUrl: `${originBase}#/c#${compactFragment}` } : {}),
    recipientLabel: rec.recipientLabel,
  };
}

/**
 * In-Pool Shielded Re-Gift Relay ($0.00 fee, 0 BNB gas, ZERO public unwrap!):
 * Spends a recipient's claimed shielded note directly into EITHER:
 * - A brand-new zero-backend `#v2.` individual red-packet link (`mode: "packet"`), OR
 * - Another person's AnomaPay Pay Address (`mode: "pay-address"`).
 *
 * P0-3 HARDENING (mirrors H5 FIX):
 * Persists `nextLinkSeed`, `createdResource`, and precomputed `compactFragment` into `LIVE_REGIFT_KEY`
 * BEFORE calling `client.transfer()`, and updates `requestId` / `txHash` immediately as each step settles.
 */
export async function regiftShieldedNote(args: {
  sourceSeedHex: string;
  sourceResource: ShareResource;
  token: LiveTokenPin;
  targetMode: "packet" | "pay-address";
  recipientPayAddress?: string;
  greeting?: string;
  theme?: EnvelopeTheme;
  passphrase?: string;
  backendUrl?: string;
  onProgress?: (stage: string) => void;
  /** Optional dependency injection for deterministic unit testing & custom storage. */
  deps?: {
    client?: Pick<TransferBackendClient, "transfer" | "waitForLiveCompletion">;
    verified?: VerifiedLiveConfig;
    logic?: TransferLogic;
    store?: StorageLike | null;
    originBase?: string;
  };
}): Promise<LiveRegiftResult> {
  const { sourceSeedHex, sourceResource, token, targetMode, onProgress, deps } = args;
  let client: Pick<TransferBackendClient, "transfer" | "waitForLiveCompletion">;
  let verified: VerifiedLiveConfig;
  if (deps?.client && deps?.verified) {
    client = deps.client;
    verified = deps.verified;
  } else {
    const cfg = await fetchVerifiedLiveConfig(null, token, args.backendUrl ?? LIVE_BSC_BACKEND_URL);
    client = deps?.client ?? cfg.client;
    verified = deps?.verified ?? cfg.verified;
  }
  const logic = deps?.logic ?? (await getLiveLogic());
  const tok = verified.token;
  const sourceKr = createUserKeyringFromIkm(
    new Uint8Array(fromHexStr(sourceSeedHex)) as Uint8Array<ArrayBuffer>,
    "anoma-pay:keyring-seed",
  );

  let nextLinkSeed: Uint8Array | undefined;
  let nextEffectiveSeed: Uint8Array | undefined;
  let recipientPub;
  let recipientLabel: string;
  const pw = args.passphrase?.trim();
  const theme: EnvelopeTheme = args.theme ?? "lunar";
  const greeting = (args.greeting?.trim() || "Passed along privately via Shhongbao").slice(0, 100);

  if (targetMode === "pay-address") {
    const check = inspectPayAddress((args.recipientPayAddress ?? "").trim());
    if (!check.ok) throw new Error(`Invalid recipient Pay Address: ${check.reason}`);
    recipientPub = check.publicKeys;
    recipientLabel = check.fingerprint;
  } else {
    nextLinkSeed = randomSeed();
    nextEffectiveSeed = pw && pw.length > 0 ? passphraseSeed(nextLinkSeed, pw) : nextLinkSeed;
    recipientPub = extractUserPublicKeys(shareKeyring(nextEffectiveSeed, 0));
    recipientLabel = "New Shielded Red Packet Link (1-to-1)";
  }

  onProgress?.(`Building $0.00 in-pool shielded re-gift (${formatUnits(BigInt(sourceResource.quantity), tok.decimals)} ${tok.symbol})…`);
  const built = buildLiveShieldedClaimParameters({
    logic,
    pins: verified.pins,
    token: tok,
    keyring: sourceKr,
    share: sourceResource,
    recipient: recipientPub,
    feeAmount: 0n,
  });

  const createdRes = built.params.resources.find(r => "created" in r);
  if (!createdRes || !("created" in createdRes)) {
    throw new Error("Missing created resource in re-gift transaction.");
  }
  const wireShare: ShareResource = {
    ...createdRes.created.resource,
    quantity: createdRes.created.resource.quantity.toString(10),
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const originBase =
    deps?.originBase ??
    (typeof window !== "undefined"
      ? `${window.location.origin}${window.location.pathname.replace(/\/$/, "")}`
      : "https://shhongbao.sidecoo.com");

  let compactFragment: string | undefined;
  let shareUrl: string | undefined;
  if (targetMode === "packet" && nextLinkSeed) {
    compactFragment = encodeCompactFragment({
      S: nextLinkSeed,
      tokenSymbol: tok.symbol,
      tokenPin: tok,
      mode: "equal",
      theme,
      distribution: "individual",
      createdAt: nowSec,
      parentNullifier: built.nullifier,
      shares: [wireShare],
      message: greeting,
      ...(pw ? { passphrase: pw } : {}),
    });
    shareUrl = `${originBase}#/c#${compactFragment}`;
  }

  // P0-3 FIX: Persist new link seed, created resource & compact fragment BEFORE calling client.transfer()!
  const pendingRec: PendingRegiftRecord = {
    v: 1,
    id: `${built.nullifier.slice(0, 16)}-${nowSec}`,
    targetMode,
    tokenSymbol: tok.symbol,
    tokenAddress: tok.address,
    tokenDecimals: tok.decimals,
    amountUnits: built.netAmount.toString(10),
    sourceNullifier: built.nullifier,
    ...(nextLinkSeed ? { nextLinkSeedHex: toHexStr(nextLinkSeed) } : {}),
    ...(nextEffectiveSeed ? { nextEffectiveSeedHex: toHexStr(nextEffectiveSeed) } : {}),
    hasPassphrase: Boolean(pw),
    theme,
    greeting,
    createdResource: wireShare,
    ...(compactFragment ? { compactFragment, shareUrl } : {}),
    recipientLabel,
    status: "PREPARED",
    createdAt: nowSec,
    updatedAt: nowSec,
  };
  savePendingRegift(pendingRec, deps?.store);

  onProgress?.("Settling in-pool shielded re-gift on BSC ($0.00 fee, 0 BNB gas, zero public unwrap)…");
  const sent = await client.transfer("bsc", built.params);
  pendingRec.requestId = sent.requestId;
  pendingRec.status = "SUBMITTED";
  savePendingRegift(pendingRec, deps?.store);

  const outcome = await client.waitForLiveCompletion(sent.requestId, {
    intervalMs: 3000,
    timeoutMs: 300_000,
    onStatus: st => onProgress?.(`Shielded Re-Gift: ${st}`),
  });
  if (outcome.state !== "completed" || !outcome.txHash) {
    if (outcome.state === "failed") {
      pendingRec.status = "FAILED";
      savePendingRegift(pendingRec, deps?.store);
      throw new Error(formatLiveError(outcome.error));
    }
    throw new Error(
      "Shielded re-gift timed out — your new packet seed & note are ALREADY saved in Pending Re-Gift Recovery below so no funds are lost.",
    );
  }

  pendingRec.status = "COMPLETED";
  pendingRec.txHash = outcome.txHash;
  savePendingRegift(pendingRec, deps?.store);

  return {
    mode: targetMode,
    txHash: outcome.txHash,
    requestId: sent.requestId,
    tokenSymbol: tok.symbol,
    tokenDecimals: tok.decimals,
    amountUnits: built.netAmount,
    ...(compactFragment ? { compactFragment, shareUrl } : {}),
    recipientLabel,
  };
}

/** Polls live AnomaPay v2 status for an interrupted `PendingRegiftRecord` and updates its persisted lock. */
export async function pollPendingRegiftStatus(
  rec: PendingRegiftRecord,
  opts: {
    backendUrl?: string;
    client?: Pick<TransferBackendClient, "transactionLiveStatus">;
    store?: StorageLike | null;
  } = {},
): Promise<{ state: "completed" | "pending" | "failed" | "unknown"; txHash?: string; error?: string; record: PendingRegiftRecord }> {
  if (!rec.requestId) {
    return { state: "unknown", record: rec };
  }
  const client =
    opts.client ?? new TransferBackendClient({ baseUrl: opts.backendUrl ?? LIVE_BSC_BACKEND_URL, apiVersion: "v2" });
  const { parsed } = await client.transactionLiveStatus(rec.requestId);
  if (parsed.state === "completed" && parsed.txHash) {
    const updated: PendingRegiftRecord = { ...rec, status: "COMPLETED", txHash: parsed.txHash };
    savePendingRegift(updated, opts.store);
    return { state: "completed", txHash: parsed.txHash, record: updated };
  }
  if (parsed.state === "failed") {
    const updated: PendingRegiftRecord = { ...rec, status: "FAILED" };
    savePendingRegift(updated, opts.store);
    return { state: "failed", error: parsed.error, record: updated };
  }
  return { state: "pending", record: rec };
}

export interface WorkerSyncFooterStatus {
  state: "loading" | "healthy" | "catching-up" | "degraded";
  toBlock: number | null;
  gapBlocks: number | null;
  source: string;
}

/** Formats honest footer Worker status (P0-5: NEVER hardcodes "0 Gap"). */
export function formatFooterSyncStatus(status: WorkerSyncFooterStatus): string {
  if (status.state === "loading") return "Durable Sync (checking…)";
  if (status.state === "healthy" && status.toBlock !== null && status.gapBlocks !== null) {
    return `Durable Sync · #${status.toBlock} (lag ${status.gapBlocks} blks)`;
  }
  if (status.state === "catching-up" && status.gapBlocks !== null) {
    return `Durable Sync: Catching up (lag ${status.gapBlocks} blks)`;
  }
  if (status.gapBlocks !== null) {
    return `Durable Sync: Degraded (lag ${status.gapBlocks} blks)`;
  }
  return "Durable Sync: Degraded (offline)";
}

/** Fetches live Worker `/anonymity-stats` status for the honest footer indicator (P0-5). */
export async function fetchWorkerSyncFooterStatus(
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  fetchFn: typeof fetch = fetch,
): Promise<WorkerSyncFooterStatus> {
  const snap = await fetchWorkerAnonymityStats(workerUrl, fetchFn);
  const gap = typeof snap.gapBlocks === "number" && Number.isFinite(snap.gapBlocks) ? snap.gapBlocks : null;
  const toBlock = typeof snap.toBlock === "number" && snap.toBlock > 0 ? snap.toBlock : null;
  if (snap.degraded || snap.source !== "live-rpc") {
    return { state: "degraded", toBlock, gapBlocks: gap, source: snap.source };
  }
  if (gap !== null && gap > 300) {
    return { state: "catching-up", toBlock, gapBlocks: gap, source: snap.source };
  }
  return { state: "healthy", toBlock, gapBlocks: gap ?? 0, source: snap.source };
}

/** Per-share sender reclaim from a v2 Live Recovery Pack (supports all 35 BSC assets). */
export async function reclaimLiveFromPack(args: {
  recoveryJson: string;
  destEvmAddress: string;
  backupPassphrase?: string;
  workerUrl?: string;
  backendUrl?: string;
  onProgress?: (stage: string) => void;
}): Promise<{ reclaimed: number; skippedClaimed: number; failed: number; totalNetUnits: bigint; txHashes: string[]; tokenSymbol: string; tokenDecimals: number }> {
  let rawPackJson = args.recoveryJson;
  if (isEncryptedRecoveryPack(rawPackJson)) {
    const pw = args.backupPassphrase?.trim();
    if (!pw) {
      throw new Error("This .shhongbao recovery file is AES-256-GCM encrypted. Enter the backup passphrase to unlock it.");
    }
    try {
      rawPackJson = decryptLiveRecoveryPack(rawPackJson, pw);
    } catch (err) {
      if (err instanceof Error && err.message === "WRONG_PASSPHRASE") {
        throw new Error("Incorrect backup passphrase — could not decrypt .shhongbao recovery file.");
      }
      throw err;
    }
  }
  let pack: LiveRecoveryPackV2;
  try {
    pack = JSON.parse(rawPackJson) as LiveRecoveryPackV2;
    if (
      pack?.v !== 2 ||
      pack.kind !== "shhongbao-live-recovery" ||
      typeof pack.tokenSymbol !== "string" ||
      pack.tokenSymbol.trim().length === 0 ||
      typeof pack.seedHex !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(pack.seedHex)
    ) {
      throw new Error("invalid pack");
    }
  } catch {
    throw new Error("Invalid Live Recovery Bundle JSON.");
  }
  const destAddr = normalizeStrictEvmAddress(args.destEvmAddress);
  const packToken: LiveTokenPin =
    findBscAssetByAddress(pack.tokenAddress) ??
    findBscAssetBySymbol(pack.tokenSymbol) ?? {
      symbol: pack.tokenSymbol,
      name: pack.tokenSymbol,
      address: pack.tokenAddress.toLowerCase() as `0x${string}`,
      decimals: pack.tokenDecimals ?? LIVE_DECIMALS,
      feeEnabled: true,
    };

  const shares = pack.shares ?? [];
  if (shares.length === 0 && pack.rootResource) {
    const fakeLock: LivePendingRecord = {
      v: 2,
      phase: "WRAP_SETTLED",
      wallet: destAddr,
      tokenSymbol: packToken.symbol,
      tokenAddress: packToken.address,
      tokenDecimals: packToken.decimals,
      seedHex: pack.seedHex,
      linkSeedHex: pack.linkSeedHex,
      hasPassphrase: pack.hasPassphrase,
      amounts: [pack.rootResource.quantity],
      mode: "equal",
      pad: false,
      message: "",
      wrapAmountWei: pack.rootResource.quantity,
      permit2NonceDec: "0",
      permit2Deadline: 0,
      step1Resource: pack.rootResource,
      step1WrapNullifier: "",
      createdAt: pack.createdAt,
      updatedAt: pack.createdAt,
    };
    const r = await abortLivePendingRootToWallet(fakeLock, destAddr, args.backendUrl, args.onProgress);
    return {
      reclaimed: 1,
      skippedClaimed: 0,
      failed: 0,
      totalNetUnits: r.netAmount,
      txHashes: [r.txHash],
      tokenSymbol: packToken.symbol,
      tokenDecimals: packToken.decimals,
    };
  }

  const { client, verified } = await fetchVerifiedLiveConfig(null, packToken, args.backendUrl ?? LIVE_BSC_BACKEND_URL);
  const logic = await getLiveLogic();
  const S = fromHexStr(pack.seedHex);
  const nfSnap = await fetchWorkerNullifiers(args.workerUrl ?? DEFAULT_LIVE_WORKER_URL);
  const maxUnwrapFee = maxFeeCeilingForToken("unwrap", verified.token);

  let reclaimed = 0;
  let skippedClaimed = 0;
  let failed = 0;
  let totalNetUnits = 0n;
  const txHashes: string[] = [];

  for (let i = 0; i < shares.length; i++) {
    const share = shares[i]!;
    const kr = shareKeyring(S, i);
    const nf = shareNullifier(kr, share).toLowerCase();
    if (nfSnap.set.has(nf)) {
      skippedClaimed++;
      continue;
    }
    args.onProgress?.(`Reclaiming share #${i + 1}/${shares.length}…`);
    try {
      const feeAmount = await convergeLiveFee(client, verified.token, maxUnwrapFee, fee =>
        buildClaimToEvmParameters({
          logic,
          pins: verified.pins,
          token: verified.token,
          keyring: kr,
          share,
          receiverAddress: destAddr,
          feeAmount: fee,
          feePublicKeys: verified.feePublicKeys,
          maxFeeAmount: maxUnwrapFee,
        }).params,
      );
      const built = buildClaimToEvmParameters({
        logic,
        pins: verified.pins,
        token: verified.token,
        keyring: kr,
        share,
        receiverAddress: destAddr,
        feeAmount,
        feePublicKeys: verified.feePublicKeys,
        maxFeeAmount: maxUnwrapFee,
      });
      const sent = await client.transfer("bsc", built.params);
      const out = await client.waitForLiveCompletion(sent.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
      if (out.state === "completed" && out.txHash) {
        reclaimed++;
        totalNetUnits += built.netAmount;
        txHashes.push(out.txHash);
      } else {
        failed++;
      }
    } catch {
      failed++;
    }
  }
  return {
    reclaimed,
    skippedClaimed,
    failed,
    totalNetUnits,
    txHashes,
    tokenSymbol: verified.token.symbol,
    tokenDecimals: verified.token.decimals,
  };
}
