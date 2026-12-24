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
  LIVE_BSC_BACKEND_URL,
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  LIVE_GALILEO_INDEXER_URL,
  LIVE_MAX_SHARES,
  LIVE_MIN_SHARE_UNITS,
  LIVE_PERMIT_TTL_SECONDS,
  LIVE_RANDOM_QUANTUM,
  MAX_LIVE_PACKET_UNITS,
  MAX_LIVE_SPLIT_FEE_UNITS,
  MAX_LIVE_UNWRAP_FEE_UNITS,
  UNIFORM_LIVE_SPLIT_BUFFER_UNITS,
  buildClaimToEvmParameters,
  buildFallbackAnonymitySnapshot,
  buildLiveShieldedClaimParameters,
  buildLiveSplitParameters,
  buildPermit2TypedData,
  bytesToBigIntBE,
  decodeCompactFragment,
  decryptLiveRecoveryPack,
  deterministicRandSeed,
  draftLiveWrap,
  encodeCompactFragment,
  encodePermit2Data,
  formatPayFingerprint,
  formatUnits,
  fromHexStr,
  inspectPayAddress,
  isEncryptedRecoveryPack,
  isPauseError,
  isScreeningError,
  normalizeStrictEvmAddress,
  passphraseSeed,
  randomSeed,
  rootKeyring,
  shareKeyring,
  shareNullifier,
  splitQuantizedAmounts,
  toHexStr,
  verifyLiveConfig,
  type AnonymityStatsSnapshot,
  type DecodedCompactPacket,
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
  type LivePendingRecord,
} from "./lock.js";

/** Default deployed self-hosted nullifier snapshot Worker (no per-share lookups, zero third-party IP leak). */
export const DEFAULT_LIVE_WORKER_URL = "https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev";

/**
 * Uniform 0.01-aligned Step-1 wrap buffer (0.05 USDT) across all N=2..16 (M2 fix).
 * Eliminates both tier-size and `+32 wei` public wrap-amount fingerprinting; 1-wei padding outputs
 * are funded cleanly out of this uniform buffer.
 */
export function conservativeSplitFeeBufferWei(shareCount: number, _pad?: boolean): bigint {
  if (shareCount <= 1) return 0n;
  return UNIFORM_LIVE_SPLIT_BUFFER_UNITS;
}

export interface LiveSendParams {
  provider: Eip1193Provider;
  wallet: `0x${string}`;
  tokenSymbol: "USDT" | "USDC";
  totalUnits: bigint;
  count: number;
  minUnits: bigint;
  mode: SplitMode;
  pad: boolean;
  message: string;
  passphrase?: string;
  backendUrl?: string;
  onProgress?: (stage: string, detail?: string) => void;
}

export interface LiveSendResult {
  shareUrl: string;
  compactFragment: string;
  tokenSymbol: "USDT" | "USDC";
  totalUnits: bigint;
  amounts: bigint[];
  feePaidUnits: bigint;
  step1TxHash: string;
  step2TxHash?: string;
  recoveryBundleJson: string;
  passphraseProtected: boolean;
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
  grossAmount: bigint;
  feeAmount: bigint;
  netAmount: bigint;
  txHash: string;
  requestId: string;
  recipientLabel: string;
  /** Populated when claiming into an instant in-browser shielded identity so user can export/spend later. */
  browserIdentityNoteJson?: string;
}

export interface LiveRecoveryPackV2 {
  v: 2;
  kind: "shhongbao-live-recovery";
  chainId: 56;
  tokenSymbol: "USDT" | "USDC";
  tokenAddress: string;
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
 * Loads and cross-checks remote `/configuration/all` + REAL on-chain token `decimals()` against pinned BSC values (L3 fix).
 */
export async function fetchVerifiedLiveConfig(
  provider: Eip1193Provider | null,
  tokenSymbol: "USDT" | "USDC",
  backendUrl: string = LIVE_BSC_BACKEND_URL,
  fetchFn: typeof fetch = fetch,
): Promise<{ client: TransferBackendClient; verified: VerifiedLiveConfig }> {
  const client = new TransferBackendClient({ baseUrl: backendUrl, apiVersion: "v2", fetch: fetchFn });
  const cfgRes = await client.configuration();
  const bscCfg = cfgRes.configurations.find(c => c.chain === "bsc" && c.chainId === 56);
  const tokenPin = LIVE_BSC_PINS.tokens[tokenSymbol];
  const onchainDecimals = provider
    ? await readTokenDecimals(provider, tokenPin.address)
    : await readTokenDecimalsRpc(tokenPin.address, LIVE_BSC_PINS.publicRpcUrls, fetchFn);
  const verified = verifyLiveConfig(bscCfg, tokenSymbol, onchainDecimals);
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
        `Backend fee quote (${formatUnits(buffered, LIVE_DECIMALS)} ${token.symbol}) exceeds hard safety ceiling (${formatUnits(maxFeeWei, LIVE_DECIMALS)} ${token.symbol}); refusing to sign.`,
      );
    }
    if (buffered <= fee) return fee;
    fee = buffered;
  }
  if (fee > maxFeeWei) {
    throw new Error(`Converged fee (${formatUnits(fee, LIVE_DECIMALS)} ${token.symbol}) exceeds hard safety ceiling.`);
  }
  return fee;
}

/** Builds an emergency plaintext seed backup JSON from ANY non-DRAFT Pending Lock (H4 fix). */
export function buildEmergencyRecoveryJson(rec: LivePendingRecord): string {
  const tokenPin = LIVE_BSC_PINS.tokens[rec.tokenSymbol];
  const pack: LiveRecoveryPackV2 = {
    v: 2,
    kind: "shhongbao-live-recovery",
    chainId: 56,
    tokenSymbol: rec.tokenSymbol,
    tokenAddress: tokenPin.address,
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

  const compactFragment =
    rec.compactFragment ??
    encodeCompactFragment({
      S: linkSeed,
      tokenSymbol: rec.tokenSymbol,
      mode: rec.mode,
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

  // Transition lock to READY_TO_BACKUP with persisted fragment; NEVER auto-clear until user confirms!
  rec.phase = "READY_TO_BACKUP";
  rec.compactFragment = compactFragment;
  saveLiveLock(rec);

  return {
    shareUrl,
    compactFragment,
    tokenSymbol: rec.tokenSymbol,
    totalUnits: amounts.reduce((a, b) => a + b, 0n),
    amounts,
    feePaidUnits: BigInt(rec.feePaidUnitsWei ?? "0"),
    step1TxHash: rec.step1TxHash ?? "",
    ...(rec.step2TxHash ? { step2TxHash: rec.step2TxHash } : {}),
    recoveryBundleJson: buildEmergencyRecoveryJson(rec),
    passphraseProtected: rec.hasPassphrase,
  };
}

/**
 * Full Live BSC Mainnet Red Packet Send (Permit2 Beta):
 * - N=1: 1-step `1->1` Permit2 Wrap ($0 AnomaPay fee) -> compact `#v2.` / `#v2p.` URL.
 * - N=2..16: 2-step (`1->1` Permit2 Wrap $0 fee -> deterministic `HKDF(S, "root")` Split with converged fee + 1-wei padding).
 * Persists full crash-recovery lock BEFORE Permit2 signing and clears only after settlement.
 */
export async function executeLiveSend(params: LiveSendParams): Promise<LiveSendResult> {
  const { provider, wallet, tokenSymbol, totalUnits, count, minUnits, mode, pad, message, passphrase, onProgress } = params;
  const backendUrl = params.backendUrl ?? LIVE_BSC_BACKEND_URL;

  if (count < 1 || count > LIVE_MAX_SHARES) {
    throw new Error(`Live share count must be between 1 and ${LIVE_MAX_SHARES}.`);
  }
  if (minUnits < LIVE_MIN_SHARE_UNITS) {
    throw new Error(`Minimum share floor is ${formatUnits(LIVE_MIN_SHARE_UNITS, LIVE_DECIMALS)} ${tokenSymbol} (> 3x live unwrap cost).`);
  }
  const splitBuffer = conservativeSplitFeeBufferWei(count, pad);
  const wrapAmountWei = totalUnits + splitBuffer;
  if (wrapAmountWei > MAX_LIVE_PACKET_UNITS) {
    throw new Error(`Live Beta single-packet cap is ${formatUnits(MAX_LIVE_PACKET_UNITS, LIVE_DECIMALS)} ${tokenSymbol} (including split fee buffer).`);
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

  onProgress?.("Verifying live AnomaPay v2 config & 18-decimal token pin…");
  const { client, verified } = await fetchVerifiedLiveConfig(provider, tokenSymbol, backendUrl);
  const logic = await getLiveLogic();

  const bal = await readTokenBalance(provider, verified.token.address, wallet);
  if (bal < wrapAmountWei) {
    throw new Error(
      `Insufficient ${tokenSymbol} balance: have ${formatUnits(bal, LIVE_DECIMALS)}, need ${formatUnits(wrapAmountWei, LIVE_DECIMALS)} (includes ${formatUnits(splitBuffer, LIVE_DECIMALS)} split fee buffer).`,
    );
  }

  // Quantize share amounts to 0.01 USDT (10^16 wei) so 18-decimal shares never become unique fingerprints (Opus B4)
  const amounts = splitQuantizedAmounts({
    total: totalUnits,
    n: count,
    min: minUnits,
    quantum: LIVE_RANDOM_QUANTUM,
    mode,
  });

  const linkSeed = randomSeed();
  const pw = passphrase?.trim();
  const effectiveSeed = pw && pw.length > 0 ? passphraseSeed(linkSeed, pw) : linkSeed;
  const createdAt = Math.floor(Date.now() / 1000);

  // Target of Step 1 Wrap: directly share #0 if N=1, else deterministic rootKeyring(effectiveSeed)
  const step1ReceiverPub = extractUserPublicKeys(count === 1 ? shareKeyring(effectiveSeed, 0) : rootKeyring(effectiveSeed));
  const wrapDraft = draftLiveWrap({
    logic,
    pins: verified.pins,
    token: verified.token,
    wallet,
    amount: wrapAmountWei,
    receiverPub: step1ReceiverPub,
    createdRandSeed: deterministicRandSeed(effectiveSeed, "step1"),
  });

  const nonceBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonceBytes);
  const nonceBig = bytesToBigIntBE(nonceBytes);
  const deadline = createdAt + LIVE_PERMIT_TTL_SECONDS;

  // Save DRAFT lock & recovery state BEFORE any approval or Permit2 signature
  const lockRecord: LivePendingRecord = {
    v: 2,
    phase: "DRAFT",
    wallet,
    tokenSymbol,
    seedHex: toHexStr(effectiveSeed),
    linkSeedHex: toHexStr(linkSeed),
    hasPassphrase: Boolean(pw),
    amounts: amounts.map(a => a.toString(10)),
    mode,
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

  // Exact ERC-20 approve to Permit2 if current allowance < wrapAmountWei
  const allowance = await readTokenAllowance(provider, verified.token.address, wallet, "0x000000000022D473030F116dDEE9F6B43aC78BA3");
  if (allowance < wrapAmountWei) {
    onProgress?.(`Approving exact ${formatUnits(wrapAmountWei, LIVE_DECIMALS)} ${tokenSymbol} to Permit2…`, "1 small BSC gas tx (~$0.01); never unlimited approval.");
    await approveExactPermit2(provider, { token: verified.token.address, owner: wallet, amount: wrapAmountWei });
  }

  // Re-verify PA v2.0.2 immediately before Permit2 signature
  await assertAdapterHealthy(provider);

  const typedData = buildPermit2TypedData({
    chainId: verified.pins.chainId,
    token: verified.token.address,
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

  // Persist SIGNED lock BEFORE POST so reload/crash knows a live signature exists
  lockRecord.phase = "SIGNED";
  saveLiveLock(lockRecord);

  onProgress?.("Submitting Step 1 Shielded Wrap to AnomaPay v2…", "Fee-exempt 1→1 deposit ($0 AnomaPay fee).");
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

  // Single-share packet finishes right here in 1 transaction ($0 AnomaPay fee)!
  // H6 FIX: transitions lock to READY_TO_BACKUP instead of clearing before user backs up link & pack.
  if (count === 1) {
    return reconstructResultFromLock(lockRecord, pw);
  }

  // Step 2 (N >= 2): Wait briefly for BSC finality on root commitment, then split deterministically (ZERO wallet popup!)
  onProgress?.("Waiting for BSC finality on Step 1 commitment…", `Tx ${wrapOutcome.txHash.slice(0, 14)}…`);
  await waitForBscConfirmations(wrapOutcome.txHash, 4);

  return executeStep2Split(lockRecord, { client, verified, logic, passphrase: pw, onProgress });
}

/**
 * Executes Step 2 Split from a settled Step 1 root resource (also used to RESUME after a browser crash!).
 * Hardened against C2, H1, H3, H6, and M1:
 * - Verifies passphrase against `rec.seedHex` before resuming (H3).
 * - Checks existing `step2RequestId` status first before building a new split (C2).
 * - Persists deterministic `step2Shares` & `step2RootNullifier` BEFORE calling `client.transfer()` (C2).
 * - Transitions lock to `READY_TO_BACKUP` instead of auto-clearing before user confirms backup (H6).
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

  // C2 FIX: If Step 2 was already submitted before a crash/timeout, poll that request FIRST!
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
  const feeAmount = await convergeLiveFee(client, verified.token, MAX_LIVE_SPLIT_FEE_UNITS, fee =>
    buildLiveSplitParameters({
      logic,
      pins: verified.pins,
      token: verified.token,
      root: rk,
      rootResource: lockRecord.step1Resource,
      S: effectiveSeed,
      amounts,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
      pad: lockRecord.pad,
    }).params,
  );

  const split = buildLiveSplitParameters({
    logic,
    pins: verified.pins,
    token: verified.token,
    root: rk,
    rootResource: lockRecord.step1Resource,
    S: effectiveSeed,
    amounts,
    feeAmount,
    feePublicKeys: verified.feePublicKeys,
    pad: lockRecord.pad,
  });

  // C2 FIX: Persist deterministic share resources & rootNullifier BEFORE submitting to backend!
  lockRecord.step2Shares = split.shares;
  lockRecord.step2RootNullifier = split.rootNullifier;
  lockRecord.feePaidUnitsWei = feeAmount.toString(10);
  saveLiveLock(lockRecord);

  onProgress?.(`Submitting Step 2 Split (1 → ${split.createdCount} outputs, fee ${formatUnits(feeAmount, LIVE_DECIMALS)} ${verified.token.symbol})…`, "Zero wallet signature needed; RISC Zero proving takes ~20–60s.");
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
    tokenSymbol: lockRecord.tokenSymbol,
    mode: lockRecord.mode,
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
  const { client, verified } = await fetchVerifiedLiveConfig(null, lockRecord.tokenSymbol, backendUrl);
  const logic = await getLiveLogic();
  const rk = rootKeyring(fromHexStr(lockRecord.seedHex));

  onProgress?.("Estimating unwrap fee to return root funds…");
  const feeAmount = await convergeLiveFee(client, verified.token, MAX_LIVE_UNWRAP_FEE_UNITS, fee =>
    buildClaimToEvmParameters({
      logic,
      pins: verified.pins,
      token: verified.token,
      keyring: rk,
      share: lockRecord.step1Resource,
      receiverAddress: checksummedDest,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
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
 * Fetches address-free Forwarder k-anonymity histogram from our self-hosted Worker (`GET /anonymity-stats`).
 * Fails closed to the built-in BSC Forwarder baseline snapshot if Worker is unreachable.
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
  tokenSymbol: "USDT" | "USDC" | "OTHER";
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
 * - Never called during default zero-leak Claim Desk inspection.
 * - Sends `GET /tags` with `x-discovery-key` header and auto-registers via `POST /add_key` on `401`.
 * - Strictly filters to BSC Mainnet (`chain === 56`) per PR #90 guidance.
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
  const totals: Record<"USDT" | "USDC" | "OTHER", { wei: bigint; count: number }> = {
    USDT: { wei: 0n, count: 0 },
    USDC: { wei: 0n, count: 0 },
    OTHER: { wei: 0n, count: 0 },
  };

  if (encryptedItems.length > 0) {
    // M2 fail-closed: NEVER swallow decryption or nullifier-status errors (doing so could inflate unspent balance or mask real failures).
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

    const usdtAddr = LIVE_BSC_PINS.tokens.USDT.address.toLowerCase();
    const usdcAddr = LIVE_BSC_PINS.tokens.USDC.address.toLowerCase();
    const pinnedForwarder = LIVE_BSC_PINS.forwarder.toLowerCase();

    for (const item of withNfs) {
      const nf = item.nullifierHex.replace(/^0x/i, "").toLowerCase();
      if (spentSet.has(nf)) {
        spentNotes++;
        continue;
      }
      unspentNotes++;
      const tokAddr = item.erc20TokenAddress.toLowerCase();
      const fwdMatch = item.forwarder.toLowerCase() === pinnedForwarder;
      const sym: "USDT" | "USDC" | "OTHER" =
        fwdMatch && tokAddr === usdtAddr ? "USDT" : fwdMatch && tokAddr === usdcAddr ? "USDC" : "OTHER";
      totals[sym].wei += item.encoded.quantity;
      totals[sym].count += 1;
    }
  }

  const balances: GalileoInboxBalanceEntry[] = (["USDT", "USDC", "OTHER"] as const)
    .filter(sym => totals[sym].count > 0)
    .map(sym => ({ tokenSymbol: sym, unspentAmountWei: totals[sym].wei, unspentNotes: totals[sym].count }));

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

/**
 * Fetches full nullifier snapshot from our self-hosted Worker (zero per-share lookup; client compares locally).
 */
export async function fetchWorkerNullifiers(
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  fetchFn: typeof fetch = fetch,
): Promise<{ set: Set<string>; toBlock: number; ok: boolean }> {
  try {
    const clean = workerUrl.replace(/\/+$/, "");
    const res = await fetchFn(`${clean}/nullifiers`, { headers: { accept: "application/json" } });
    if (!res.ok) return { set: new Set(), toBlock: 0, ok: false };
    const data = (await res.json()) as { nullifiers?: string[]; toBlock?: number };
    const set = new Set((data.nullifiers ?? []).map(n => n.replace(/^0x/i, "").toLowerCase()));
    return { set, toBlock: data.toBlock ?? 0, ok: true };
  } catch {
    return { set: new Set(), toBlock: 0, ok: false };
  }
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
 * - `mode === "shielded"` (DEFAULT, $0 AnomaPay fee!): transfers into recipient's AnomaPay Pay Address OR fresh in-browser identity.
 * - `mode === "unwrap"` (Advanced, zero-gas, zero-account): unwraps straight to any BSC 0x address (~0.014 USDT deducted from share).
 */
export async function claimLiveShare(args: {
  packet: LiveInspectedPacket;
  shareIndex: number;
  mode: "shielded" | "unwrap";
  /** For `shielded`: AnomaPay Pay Address (omit to generate instant browser shielded identity). For `unwrap`: BSC 0x address. */
  destination?: string;
  backendUrl?: string;
  onProgress?: (stage: string) => void;
}): Promise<LiveClaimResult> {
  const { packet, shareIndex, mode, destination, onProgress } = args;
  const entry = packet.shares[shareIndex];
  if (!entry) throw new Error(`Share #${shareIndex} not found.`);

  const { client, verified } = await fetchVerifiedLiveConfig(null, packet.decoded.token.symbol, args.backendUrl ?? LIVE_BSC_BACKEND_URL);
  const logic = await getLiveLogic();
  const kr = shareKeyring(packet.decoded.S, shareIndex);

  if (mode === "shielded") {
    let recipientPub;
    let recipientLabel: string;
    let browserIdentity: { seedHex: string; payAddress: string; keyring: UserKeyring } | undefined;

    if (destination && destination.trim()) {
      const check = inspectPayAddress(destination.trim());
      if (!check.ok) throw new Error(`Invalid AnomaPay Pay Address: ${check.reason}`);
      recipientPub = check.publicKeys;
      recipientLabel = check.fingerprint;
    } else {
      const idSeed = randomSeed();
      const idKr = createUserKeyringFromIkm(new Uint8Array(idSeed) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");
      recipientPub = extractUserPublicKeys(idKr);
      const payAddr = encodePayAddress(recipientPub);
      browserIdentity = { seedHex: toHexStr(idSeed), payAddress: payAddr, keyring: idKr };
      recipientLabel = `Browser Identity (${payAddr.slice(0, 10)}…${payAddr.slice(-6)})`;
      // H5 FIX: Persist fresh Browser Identity seed BEFORE calling client.transfer() so crash/timeout never orphans claimed funds!
      saveBrowserIdentityRecord({
        v: 2,
        payAddress: payAddr,
        seedHex: browserIdentity.seedHex,
        tokenSymbol: verified.token.symbol,
        shareCommitment: entry.nullifier,
        createdAt: Math.floor(Date.now() / 1000),
      });
    }

    onProgress?.("Building zero-fee Shielded Claim (1→1 in-pool)…");
    const built = buildLiveShieldedClaimParameters({
      logic,
      pins: verified.pins,
      token: verified.token,
      keyring: kr,
      share: entry.share,
      recipient: recipientPub,
      feeAmount: 0n,
    });
    onProgress?.("Submitting Shielded Claim to AnomaPay v2 ($0 fee, zero gas)…");
    const sent = await client.transfer("bsc", built.params);
    const outcome = await client.waitForLiveCompletion(sent.requestId, {
      intervalMs: 3000,
      timeoutMs: 300_000,
      onStatus: st => onProgress?.(`Shielded Claim: ${st}`),
    });
    if (outcome.state !== "completed" || !outcome.txHash) {
      throw new Error(outcome.state === "failed" ? formatLiveError(outcome.error) : "Shielded claim timed out (your Browser Identity seed is already backed up in local storage).");
    }

    let browserIdentityNoteJson: string | undefined;
    if (browserIdentity) {
      saveBrowserIdentityRecord({
        v: 2,
        payAddress: browserIdentity.payAddress,
        seedHex: browserIdentity.seedHex,
        tokenSymbol: verified.token.symbol,
        shareCommitment: entry.nullifier,
        txHash: outcome.txHash,
        createdAt: Math.floor(Date.now() / 1000),
      });
      const createdRes = built.params.resources.find(r => "created" in r);
      const wireRes = createdRes && "created" in createdRes
        ? { ...createdRes.created.resource, quantity: createdRes.created.resource.quantity.toString(10) }
        : undefined;
      browserIdentityNoteJson = JSON.stringify(
        {
          v: 2,
          kind: "shhongbao-browser-shielded-note",
          chainId: 56,
          tokenSymbol: verified.token.symbol,
          payAddress: browserIdentity.payAddress,
          seedHex: browserIdentity.seedHex,
          txHash: outcome.txHash,
          resource: wireRes,
        },
        null,
        2,
      );
    }

    return {
      mode: "shielded",
      shareIndex,
      grossAmount: entry.amount,
      feeAmount: 0n,
      netAmount: built.netAmount,
      txHash: outcome.txHash,
      requestId: sent.requestId,
      recipientLabel,
      ...(browserIdentityNoteJson ? { browserIdentityNoteJson } : {}),
    };
  }

  // Advanced mode: Zero-gas Unwrap to any BSC 0x address (L8: strict EIP-55 mixed-case validation)
  const evmAddr = normalizeStrictEvmAddress(destination ?? "");

  onProgress?.("Estimating live BSC unwrap fee…");
  const feeAmount = await convergeLiveFee(client, verified.token, MAX_LIVE_UNWRAP_FEE_UNITS, fee =>
    buildClaimToEvmParameters({
      logic,
      pins: verified.pins,
      token: verified.token,
      keyring: kr,
      share: entry.share,
      receiverAddress: evmAddr,
      feeAmount: fee,
      feePublicKeys: verified.feePublicKeys,
    }).params,
  );
  const built = buildClaimToEvmParameters({
    logic,
    pins: verified.pins,
    token: verified.token,
    keyring: kr,
    share: entry.share,
    receiverAddress: evmAddr,
    feeAmount,
    feePublicKeys: verified.feePublicKeys,
  });

  onProgress?.(`Submitting Zero-Gas Unwrap (fee ${formatUnits(feeAmount, LIVE_DECIMALS)} ${verified.token.symbol} deducted from share)…`);
  const sent = await client.transfer("bsc", built.params);
  const outcome = await client.waitForLiveCompletion(sent.requestId, {
    intervalMs: 3000,
    timeoutMs: 300_000,
    onStatus: st => onProgress?.(`Zero-Gas Unwrap: ${st}`),
  });
  if (outcome.state !== "completed" || !outcome.txHash) {
    throw new Error(outcome.state === "failed" ? formatLiveError(outcome.error) : "Zero-gas unwrap timed out.");
  }

  return {
    mode: "unwrap",
    shareIndex,
    grossAmount: entry.amount,
    feeAmount,
    netAmount: built.netAmount,
    txHash: outcome.txHash,
    requestId: sent.requestId,
    recipientLabel: `${evmAddr.slice(0, 10)}…${evmAddr.slice(-6)}`,
  };
}

/** Per-share sender reclaim from a v2 Live Recovery Pack (Opus B3: per-share loop, zero wallet gas). */
export async function reclaimLiveFromPack(args: {
  recoveryJson: string;
  destEvmAddress: string;
  backupPassphrase?: string;
  workerUrl?: string;
  backendUrl?: string;
  onProgress?: (stage: string) => void;
}): Promise<{ reclaimed: number; skippedClaimed: number; failed: number; totalNetUnits: bigint; txHashes: string[]; tokenSymbol: "USDT" | "USDC" }> {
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
      (pack.tokenSymbol !== "USDT" && pack.tokenSymbol !== "USDC") ||
      typeof pack.seedHex !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(pack.seedHex)
    ) {
      throw new Error("invalid pack");
    }
  } catch {
    throw new Error("Invalid Live Recovery Bundle JSON.");
  }
  const destAddr = normalizeStrictEvmAddress(args.destEvmAddress);

  const shares = pack.shares ?? [];
  if (shares.length === 0 && pack.rootResource) {
    // Interrupted after Step 1 Wrap — unwrap the root resource directly
    const fakeLock: LivePendingRecord = {
      v: 2,
      phase: "WRAP_SETTLED",
      wallet: destAddr,
      tokenSymbol: pack.tokenSymbol,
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
    return { reclaimed: 1, skippedClaimed: 0, failed: 0, totalNetUnits: r.netAmount, txHashes: [r.txHash], tokenSymbol: pack.tokenSymbol };
  }

  const { client, verified } = await fetchVerifiedLiveConfig(null, pack.tokenSymbol, args.backendUrl ?? LIVE_BSC_BACKEND_URL);
  const logic = await getLiveLogic();
  const S = fromHexStr(pack.seedHex);
  const nfSnap = await fetchWorkerNullifiers(args.workerUrl ?? DEFAULT_LIVE_WORKER_URL);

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
      const feeAmount = await convergeLiveFee(client, verified.token, MAX_LIVE_UNWRAP_FEE_UNITS, fee =>
        buildClaimToEvmParameters({
          logic,
          pins: verified.pins,
          token: verified.token,
          keyring: kr,
          share,
          receiverAddress: destAddr,
          feeAmount: fee,
          feePublicKeys: verified.feePublicKeys,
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
  return { reclaimed, skippedClaimed, failed, totalNetUnits, txHashes, tokenSymbol: pack.tokenSymbol };
}
