#!/usr/bin/env node
/**
 * Shhongbao v6 Mainnet Proof Orchestrator (ready for serial execution after 12/31 AGC sweep).
 *
 * SAFETY DEFAULTS:
 *   - Runs in `--dry-run` mode unless `--execute` AND `PRIVATE_KEY` are explicitly supplied.
 *   - Non-stablecoin Flow C (`--flow asset` / `--flow all`) REQUIRES explicit `--asset-amount <amount>`
 *     (no cross-asset 0.10 default that could spend ~$355 of XAUM gold!).
 *   - Prints live/reference USD valuation and enforces hard `--max-usd` cap (default $5.00).
 *   - Preflights native BNB gas AND all required ERC-20 `balanceOf` amounts BEFORE any approve/tx.
 *   - Write-Ahead Log (WAL): persists every flow's seeds, amounts, and created resources to a unique
 *     timestamped `.local.json` file (gitignored, never overwrites) BEFORE approval or submission,
 *     updating `requestId` and verified `txHash` (`receipt.status === "success"`) at every step.
 *   - Supports `--resume <wal-file>` to continue interrupted runs without double-paying, and
 *     `--refund <wal-file> [--refund-to 0x...]` to recover unsettled Step-1 root or unclaimed shares.
 *
 * Planned v6 Mainnet Flows (prefer executing one flow per invocation):
 *   1. Flow A (`--flow judge`): 1->8 USDT Judge Live Mainnet Red Packet (Tier-16 padded, optional `--passphrase` for #v2p.)
 *   2. Flow B (`--flow relay`): Cross-Identity Full In-Pool Shielded Re-Gift Relay
 *      (Sender Wrap -> Identity B $0.00 Shielded Claim -> Identity B $0.00 Shielded Re-Gift to Identity C; ZERO public unwrap)
 *   3. Flow C (`--flow asset --asset XAUM --asset-amount 0.0005`): Non-USDT Official BSC Asset Shielded Red Packet
 *      (1->1 Wrap $0 fee; add `--claim-asset` to also execute a $0.00 in-pool shielded claim proof)
 *
 * Usage:
 *   node scripts/mainnet-v6-packets.mjs --dry-run --flow judge
 *   node scripts/mainnet-v6-packets.mjs --dry-run --flow asset --asset XAUM --asset-amount 0.0005
 *   node scripts/mainnet-v6-packets.mjs --dry-run --flow asset --asset XAN --asset-amount 20
 *   PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow judge --passphrase "<your-private-passphrase>"
 *   PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --resume v6-mainnet-run-....local.json
 *   PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --refund v6-mainnet-run-....local.json --refund-to 0x...
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";

// Allow running directly under `node scripts/mainnet-v6-packets.mjs` against TS workspace sources
// that use TypeScript ESM `.js` specifiers (Node 22.15+/24 native TS stripping).
registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (specifier.endsWith(".js") && context.parentURL?.includes("/packages/")) {
        return nextResolve(`${specifier.slice(0, -3)}.ts`, context);
      }
      throw err;
    }
  },
});

import { privateKeyToAccount } from "viem/accounts";
import { createPublicClient, createWalletClient, fallback, http, parseAbi } from "viem";
import { bsc } from "viem/chains";
import {
  TransferLogic,
  createUserKeyringFromIkm,
  encodePayAddress,
  extractUserPublicKeys,
} from "@anomaorg/anoma-app-sdk";

const {
  BSC_OFFICIAL_ASSETS,
  CONSERVATIVE_ASSET_USD_PRICES,
  LIVE_BSC_BACKEND_URL,
  LIVE_BSC_PINS,
  LIVE_PERMIT_TTL_SECONDS,
  PA_SELECTORS,
  PERMIT2_ADDRESS,
  UNIFORM_LIVE_SPLIT_BUFFER_UNITS,
  buildClaimToEvmParameters,
  buildLiveShieldedClaimParameters,
  buildLiveSplitParameters,
  buildPermit2TypedData,
  decodeCompactFragment,
  deterministicRandSeed,
  draftLiveWrap,
  encodeCompactFragment,
  encodePermit2Data,
  evaluateAdapterHealth,
  findBscAssetBySymbol,
  formatUnits,
  fromHexStr,
  initSdkNode,
  maxPacketUnitsForAsset,
  mergeRemoteBscAssets,
  normalizeStrictEvmAddress,
  parseUnits,
  passphraseSeed,
  randomSeed,
  rootKeyring,
  shareKeyring,
  shareNullifier,
  toHexStr,
  verifyLiveConfig,
} = await import("@anomapay/core");
const { TransferBackendClient } = await import("@anomapay/api");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
const hasFlag = (name) => args.includes(name);
const getArg = (name, def = "") => {
  const i = args.indexOf(name);
  if (i < 0) return def;
  const next = args[i + 1];
  if (next === undefined || next.startsWith("--")) return def;
  return next;
};

const EXECUTE = hasFlag("--execute");
const DRY_RUN = !EXECUTE;
const RESUME_FILE = getArg("--resume", "");
const REFUND_FILE = getArg("--refund", "");
const REFUND_TO = getArg("--refund-to", "");
const CLAIM_ASSET = hasFlag("--claim-asset");
const ALLOW_UNPRICED = hasFlag("--allow-unpriced");

const FLOW = getArg("--flow", "all"); // judge | relay | asset | all
if (!["judge", "relay", "asset", "all"].includes(FLOW) && !RESUME_FILE && !REFUND_FILE) {
  throw new Error(`Invalid --flow "${FLOW}". Expected one of: judge, relay, asset, all.`);
}

const NON_USDT_ASSET = getArg("--asset", "XAN");
const JUDGE_SHARES = Number.parseInt(getArg("--judge-shares", "8"), 10) || 8;
const JUDGE_PER_SHARE = getArg("--judge-amount", "0.10");
const JUDGE_PASSPHRASE = getArg("--passphrase", "");
const ASSET_AMOUNT = getArg("--asset-amount", ""); // NO shared 0.10 default (P0-2)
const RELAY_AMOUNT = getArg("--relay-amount", "0.20");
const MAX_USD = Number.parseFloat(getArg("--max-usd", "5.0"));
if (!Number.isFinite(MAX_USD) || MAX_USD <= 0) {
  throw new Error(`Invalid --max-usd value: ${getArg("--max-usd", "5.0")}`);
}
const MIN_BNB_GAS = getArg("--min-bnb", "0.001");
const DRY_RUN_WALLET = getArg("--wallet", "");
const BACKEND_URL = process.env.ANOMAPAY_BACKEND_URL || LIVE_BSC_BACKEND_URL;
const PRIMARY_RPC_URL = process.env.BSC_RPC_URL || "https://bsc-rpc.publicnode.com";
const FALLBACK_RPC_URLS = [
  PRIMARY_RPC_URL,
  "https://public-bsc-mainnet.fastnode.io",
  "https://bsc-dataseed.bnbchain.org",
];

function timestampSlug() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

function defaultWalPath() {
  const tag = FLOW === "asset" || FLOW === "all" ? `${FLOW}-${NON_USDT_ASSET.replace(/[^a-zA-Z0-9_-]/g, "")}` : FLOW;
  const rnd = crypto.randomBytes(2).toString("hex");
  return path.join(ROOT, `v6-mainnet-run-${timestampSlug()}-${tag}-${rnd}.local.json`);
}

const EXPLICIT_OUT = getArg("--out", "");
const WAL_FILE = RESUME_FILE
  ? path.resolve(RESUME_FILE)
  : REFUND_FILE
    ? path.resolve(REFUND_FILE)
    : EXPLICIT_OUT
      ? path.resolve(EXPLICIT_OUT)
      : defaultWalPath();

const ERC20_ABI = parseAbi([
  "function decimals() view returns (uint8)",
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
]);

function isStablecoinToken(token) {
  const sym = token.symbol.toUpperCase();
  return token.category === "stablecoins" || ["USDT", "USDC", "USD1", "USDE"].includes(sym);
}

/** Atomic WAL write (temp file + rename) so a mid-write crash can never corrupt saved seeds. */
function writeWalAtomic(filePath, stateObj) {
  stateObj.updatedAt = new Date().toISOString();
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(stateObj, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, filePath);
}

function assertReceiptSuccess(receipt, label) {
  if (!receipt || receipt.status !== "success") {
    throw new Error(`${label} transaction reverted or failed on BSC (status=${receipt?.status ?? "missing"}, tx=${receipt?.transactionHash ?? "unknown"}).`);
  }
}

async function resolveAssetUsdPrice(token) {
  if (isStablecoinToken(token)) {
    return { priceUsd: 1.0, source: "stablecoin-peg" };
  }
  // 1. Live BSC DEX market price via public DexScreener API (no key required)
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 5000);
    const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${token.address}`, {
      headers: { accept: "application/json" },
      signal: ac.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const json = await res.json();
      const bscPairs = (json?.pairs || [])
        .filter((p) => p?.chainId === "bsc" && Number.isFinite(Number(p?.priceUsd)) && Number(p.priceUsd) > 0)
        .sort((a, b) => Number(b?.liquidity?.usd || 0) - Number(a?.liquidity?.usd || 0));
      if (bscPairs.length > 0) {
        return { priceUsd: Number(bscPairs[0].priceUsd), source: "dexscreener-bsc-live" };
      }
    }
  } catch {
    // fall through to conservative reference catalog
  }
  // 2. Conservative reference price catalog
  const ref = CONSERVATIVE_ASSET_USD_PRICES[token.symbol.toUpperCase()];
  if (typeof ref === "number" && Number.isFinite(ref) && ref > 0) {
    return { priceUsd: ref, source: "conservative-reference" };
  }
  if (ALLOW_UNPRICED) {
    return { priceUsd: null, source: "unpriced-override" };
  }
  throw new Error(
    `Unable to determine USD valuation for ${token.symbol} (${token.address}); refusing to proceed fail-closed. Pass --allow-unpriced only if you verified its unit price manually.`,
  );
}

function unitsToNumber(wei, decimals) {
  return Number(formatUnits(wei, decimals, { minFractionDigits: 0, maxFractionDigits: Math.min(8, decimals) }));
}

async function checkAdapterHealthRpc(publicClient) {
  const [paused, verifierPaused, selector] = await Promise.all([
    publicClient.call({ to: LIVE_BSC_PINS.protocolAdapter, data: PA_SELECTORS.paused }),
    publicClient.call({ to: LIVE_BSC_PINS.protocolAdapter, data: PA_SELECTORS.riscZeroVerifierPaused }),
    publicClient.call({ to: LIVE_BSC_PINS.protocolAdapter, data: PA_SELECTORS.riscZeroVerifierSelector }),
  ]);
  const health = evaluateAdapterHealth({
    paused: paused.data,
    verifierPaused: verifierPaused.data,
    selector: selector.data,
  });
  if (!health.ok) throw new Error(`ProtocolAdapter health check failed: ${health.detail}`);
  return health;
}

async function ensureExactPermit2Approval(publicClient, walletClient, account, tokenAddress, amountWei) {
  const current = await publicClient.readContract({
    address: tokenAddress,
    abi: ERC20_ABI,
    functionName: "allowance",
    args: [account.address, PERMIT2_ADDRESS],
  });
  if (current >= amountWei) return null;
  const hash = await walletClient.writeContract({
    address: tokenAddress,
    abi: ERC20_ABI,
    functionName: "approve",
    args: [PERMIT2_ADDRESS, amountWei],
    account,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash, confirmations: 2 });
  assertReceiptSuccess(receipt, `Permit2 approve(${tokenAddress})`);
  return hash;
}

async function signAndSubmitWrap({
  client,
  publicClient,
  walletClient,
  account,
  logic,
  verified,
  amountWei,
  receiverPub,
  seedBytes,
  onSubmitted,
}) {
  const draft = draftLiveWrap({
    logic,
    pins: verified.pins,
    token: verified.token,
    wallet: account.address,
    amount: amountWei,
    receiverPub,
    createdRandSeed: deterministicRandSeed(seedBytes, "step1"),
    maxAmount: maxPacketUnitsForAsset(verified.token),
  });
  const nonceBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonceBytes);
  const deadline = Math.floor(Date.now() / 1000) + LIVE_PERMIT_TTL_SECONDS;
  const typedData = buildPermit2TypedData({
    chainId: verified.pins.chainId,
    token: verified.token.address,
    amount: amountWei,
    spender: verified.pins.forwarder,
    nonceBytes,
    deadline,
    actionTreeRoot: draft.actionTreeRoot,
  });
  const sig = await walletClient.signTypedData({
    account,
    domain: typedData.domain,
    types: typedData.types,
    primaryType: typedData.primaryType,
    message: {
      permitted: { token: typedData.message.permitted.token, amount: BigInt(typedData.message.permitted.amount) },
      spender: typedData.message.spender,
      nonce: BigInt(typedData.message.nonce),
      deadline: BigInt(typedData.message.deadline),
      witness: { actionTreeRoot: typedData.message.witness.actionTreeRoot },
    },
  });
  const permit2Data = encodePermit2Data(nonceBytes, deadline, sig);
  const params = draft.finish(permit2Data);
  const sent = await client.transfer("bsc", params);
  if (onSubmitted) onSubmitted(sent.requestId, draft);
  const outcome = await client.waitForLiveCompletion(sent.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
  if (outcome.state !== "completed" || !outcome.txHash) {
    throw new Error(`Wrap failed: ${outcome.state === "failed" ? outcome.error : "timeout"} (requestId=${sent.requestId})`);
  }
  const receipt = await publicClient.waitForTransactionReceipt({ hash: outcome.txHash, confirmations: 4 });
  assertReceiptSuccess(receipt, `Wrap(${verified.token.symbol})`);
  return { txHash: outcome.txHash, requestId: sent.requestId, draft, blockNumber: Number(receipt.blockNumber) };
}

async function runRefundMode({ walState, client, publicClient, logic, bscCfg, destAddress }) {
  const checksumDest = normalizeStrictEvmAddress(destAddress);
  console.log(`\n=== REFUND RECOVERY MODE (${DRY_RUN ? "DRY-RUN" : "LIVE EXECUTE"}) -> ${checksumDest} ===`);
  const refundItems = [];

  // 1. Flow A unsettled Step-1 root resource or unclaimed shares
  const fj = walState.flows?.judge;
  if (fj) {
    const usdtDec = Number(
      await publicClient.readContract({ address: LIVE_BSC_PINS.tokens.USDT.address, abi: ERC20_ABI, functionName: "decimals" }),
    );
    const verifiedUsdt = verifyLiveConfig(bscCfg, "USDT", usdtDec);
    if ((fj.phase === "WRAP_SETTLED" || fj.phase === "SPLIT_SUBMITTED") && fj.rootResource && fj.effectiveSeedHex) {
      refundItems.push({
        label: "Flow A Judge Step-1 Root",
        verified: verifiedUsdt,
        keyring: rootKeyring(fromHexStr(fj.effectiveSeedHex)),
        resource: fj.rootResource,
      });
    } else if (Array.isArray(fj.shares) && fj.shares.length > 0 && fj.effectiveSeedHex) {
      const S = fromHexStr(fj.effectiveSeedHex);
      fj.shares.forEach((share, idx) => {
        refundItems.push({
          label: `Flow A Judge Share #${idx}`,
          verified: verifiedUsdt,
          keyring: shareKeyring(S, idx),
          resource: share,
        });
      });
    }
  }

  // 2. Flow B identity B / C unspent resource
  const fb = walState.flows?.relay;
  if (fb) {
    const usdtDec = Number(
      await publicClient.readContract({ address: LIVE_BSC_PINS.tokens.USDT.address, abi: ERC20_ABI, functionName: "decimals" }),
    );
    const verifiedUsdt = verifyLiveConfig(bscCfg, "USDT", usdtDec);
    if (fb.phase === "WRAP_SETTLED" && fb.wrapResource && fb.seedAHex) {
      refundItems.push({
        label: "Flow B Relay Share0",
        verified: verifiedUsdt,
        keyring: shareKeyring(fromHexStr(fb.seedAHex), 0),
        resource: fb.wrapResource,
      });
    } else if (fb.phase === "CLAIM_B_SETTLED" && fb.identityBResource && fb.idBSeedHex) {
      refundItems.push({
        label: "Flow B Identity B Resource",
        verified: verifiedUsdt,
        keyring: createUserKeyringFromIkm(new Uint8Array(fromHexStr(fb.idBSeedHex)), "anoma-pay:keyring-seed"),
        resource: fb.identityBResource,
      });
    } else if (fb.identityCResource && fb.idCSeedHex) {
      refundItems.push({
        label: "Flow B Identity C Resource",
        verified: verifiedUsdt,
        keyring: createUserKeyringFromIkm(new Uint8Array(fromHexStr(fb.idCSeedHex)), "anoma-pay:keyring-seed"),
        resource: fb.identityCResource,
      });
    }
  }

  // 3. Flow C asset resource
  const fc = walState.flows?.asset;
  if (fc && fc.symbol && fc.wrapResource && fc.assetSeedHex) {
    const liveAssets = mergeRemoteBscAssets(bscCfg);
    const pin = findBscAssetBySymbol(fc.symbol, liveAssets) || findBscAssetBySymbol(fc.symbol, BSC_OFFICIAL_ASSETS);
    if (pin) {
      const dec = Number(await publicClient.readContract({ address: pin.address, abi: ERC20_ABI, functionName: "decimals" }));
      const verifiedAsset = verifyLiveConfig(bscCfg, pin, dec);
      const useClaimed = fc.claimedResource && fc.assetClaimSeedHex;
      refundItems.push({
        label: `Flow C ${fc.symbol} ${useClaimed ? "Claimed Note" : "Share0"}`,
        verified: verifiedAsset,
        keyring: useClaimed
          ? createUserKeyringFromIkm(new Uint8Array(fromHexStr(fc.assetClaimSeedHex)), "anoma-pay:keyring-seed")
          : shareKeyring(fromHexStr(fc.assetSeedHex), 0),
        resource: useClaimed ? fc.claimedResource : fc.wrapResource,
      });
    }
  }

  if (refundItems.length === 0) {
    console.log("[REFUND] No refundable resources found in WAL.");
    return;
  }

  walState.refunds = walState.refunds || [];
  for (const item of refundItems) {
    const tok = item.verified.token;
    const maxFee = isStablecoinToken(tok) ? 50_000_000_000_000_000n : 10n ** BigInt(Math.min(30, tok.decimals + 8));
    let feeWei = 0n;
    try {
      const draft0 = buildClaimToEvmParameters({
        logic,
        pins: item.verified.pins,
        token: tok,
        keyring: item.keyring,
        share: item.resource,
        receiverAddress: checksumDest,
        feeAmount: 0n,
        feePublicKeys: item.verified.feePublicKeys,
        maxFeeAmount: maxFee,
      });
      const est = await client.estimateFee("bsc", { feeToken: tok.address.toLowerCase(), transaction: draft0.params });
      const req = BigInt(est.baseFee || "0") + BigInt(est.percentageFee || "0");
      feeWei = req > 0n ? req + req / 12n + 1n : 0n;
    } catch (err) {
      if (EXECUTE) throw err;
      feeWei = isStablecoinToken(tok) ? 15_000_000_000_000_000n : 0n;
    }

    const built = buildClaimToEvmParameters({
      logic,
      pins: item.verified.pins,
      token: tok,
      keyring: item.keyring,
      share: item.resource,
      receiverAddress: checksumDest,
      feeAmount: feeWei,
      feePublicKeys: item.verified.feePublicKeys,
      maxFeeAmount: maxFee,
    });
    console.log(
      `[REFUND ${DRY_RUN ? "DRY-RUN" : "EXECUTE"}] ${item.label}: gross=${formatUnits(BigInt(item.resource.quantity), tok.decimals)} ${tok.symbol}, fee=${formatUnits(feeWei, tok.decimals)}, net=${formatUnits(built.netAmount, tok.decimals)} -> ${checksumDest}`,
    );

    if (EXECUTE) {
      const sent = await client.transfer("bsc", built.params);
      const out = await client.waitForLiveCompletion(sent.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
      if (out.state !== "completed" || !out.txHash) {
        throw new Error(`Refund failed for ${item.label}: ${out.state === "failed" ? out.error : "timeout"}`);
      }
      const rec = await publicClient.waitForTransactionReceipt({ hash: out.txHash, confirmations: 2 });
      assertReceiptSuccess(rec, `Refund(${item.label})`);
      walState.refunds.push({
        label: item.label,
        txHash: out.txHash,
        requestId: sent.requestId,
        netUnits: built.netAmount.toString(10),
        dest: checksumDest,
        at: new Date().toISOString(),
      });
      writeWalAtomic(WAL_FILE, walState);
    }
  }
}

async function main() {
  // Refuse to overwrite an existing WAL file on fresh runs (P0-1)
  if (!RESUME_FILE && !REFUND_FILE && fs.existsSync(WAL_FILE)) {
    throw new Error(
      `Refusing to overwrite existing WAL file ${WAL_FILE}. Omit --out to generate a unique timestamped file, or pass --resume <file>.`,
    );
  }

  let walState = null;
  if (RESUME_FILE || REFUND_FILE) {
    if (!fs.existsSync(WAL_FILE)) throw new Error(`WAL file not found: ${WAL_FILE}`);
    walState = JSON.parse(fs.readFileSync(WAL_FILE, "utf8"));
  }

  const activeFlow = walState?.flow || FLOW;
  const activeAssetSymbol = walState?.nonUsdtAsset || NON_USDT_ASSET;
  const activeJudgeShares = walState?.config?.judgeShares || JUDGE_SHARES;
  const activeJudgePerShare = walState?.config?.judgePerShare || JUDGE_PER_SHARE;
  const activeRelayAmount = walState?.config?.relayAmount || RELAY_AMOUNT;
  const activeAssetAmount = walState?.config?.assetAmount || ASSET_AMOUNT;

  console.log(`\n=== Shhongbao v6 Mainnet Orchestrator (${DRY_RUN ? "DRY-RUN · ZERO TXS" : "LIVE BSC MAINNET EXECUTE"}) ===`);
  console.log(`Backend: ${BACKEND_URL} | RPC: ${PRIMARY_RPC_URL} | Flow: ${activeFlow} | Non-USDT Asset: ${activeAssetSymbol} | Max USD: $${MAX_USD.toFixed(2)}`);
  console.log(`WAL State File: ${WAL_FILE}\n`);

  await initSdkNode();
  const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
  const client = new TransferBackendClient({ baseUrl: BACKEND_URL, apiVersion: "v2" });
  const publicClient = createPublicClient({
    chain: bsc,
    transport: fallback(FALLBACK_RPC_URLS.map((u) => http(u))),
  });

  const health = await checkAdapterHealthRpc(publicClient);
  console.log(`[OK] ProtocolAdapter v2.0.2 healthy (verifierSelector=${health.verifierSelector})`);

  const cfgRes = await client.configuration();
  const bscCfg = cfgRes.configurations.find((c) => c.chain === "bsc" && c.chainId === 56);
  const liveAssets = mergeRemoteBscAssets(bscCfg);
  console.log(`[OK] Live /configuration/all verified: ${liveAssets.length} feeEnabled BSC assets`);

  if (REFUND_FILE) {
    const dest = REFUND_TO || walState.signerAddress;
    if (!dest) throw new Error("Provide --refund-to 0x... (signerAddress missing from WAL).");
    await runRefundMode({ walState, client, publicClient, logic, bscCfg, destAddress: dest });
    return;
  }

  const usdtDec = Number(
    await publicClient.readContract({ address: LIVE_BSC_PINS.tokens.USDT.address, abi: ERC20_ABI, functionName: "decimals" }),
  );
  const verifiedUsdt = verifyLiveConfig(bscCfg, "USDT", usdtDec);

  let verifiedAsset = null;
  if (activeFlow === "all" || activeFlow === "asset") {
    const nonUsdtPin =
      findBscAssetBySymbol(activeAssetSymbol, liveAssets) || findBscAssetBySymbol(activeAssetSymbol, BSC_OFFICIAL_ASSETS);
    if (!nonUsdtPin) throw new Error(`Asset ${activeAssetSymbol} not found in AnomaPay BSC configuration.`);
    const nonUsdtDec = Number(
      await publicClient.readContract({ address: nonUsdtPin.address, abi: ERC20_ABI, functionName: "decimals" }),
    );
    verifiedAsset = verifyLiveConfig(bscCfg, nonUsdtPin, nonUsdtDec);
    console.log(`[OK] Verified USDT (${verifiedUsdt.token.decimals}d) and ${verifiedAsset.token.symbol} (${verifiedAsset.token.decimals}d) against BSC RPC`);

    // P0-2 GUARD: Non-stablecoin asset MUST explicitly supply --asset-amount (no shared 0.10 default!)
    if (!isStablecoinToken(verifiedAsset.token) && !activeAssetAmount) {
      throw new Error(
        `Refusing to run Flow C for non-stablecoin ${verifiedAsset.token.symbol} without explicit --asset-amount <amount> (shared 0.10 default removed to prevent high-value errors such as 0.10 XAUM ≈ $355).`,
      );
    }
  } else {
    console.log(`[OK] Verified USDT (${verifiedUsdt.token.decimals}d) against BSC RPC`);
  }

  // ── USD Valuation & Hard Cap Preflight (P0-2; enforced in BOTH --dry-run and --execute!) ──
  const needJudge = activeFlow === "all" || activeFlow === "judge";
  const needRelay = activeFlow === "all" || activeFlow === "relay";
  const needAsset = activeFlow === "all" || activeFlow === "asset";

  let judgePerShareWei = 0n;
  let judgeTotalWei = 0n;
  let judgeWrapWei = 0n;
  let relayWei = 0n;
  let assetWei = 0n;

  const usdBreakdown = [];
  let totalPlannedUsd = 0;

  if (needJudge) {
    judgePerShareWei = parseUnits(activeJudgePerShare, verifiedUsdt.token.decimals) ?? 0n;
    if (judgePerShareWei <= 0n) throw new Error(`Invalid --judge-amount ${activeJudgePerShare}`);
    judgeTotalWei = judgePerShareWei * BigInt(activeJudgeShares);
    judgeWrapWei = judgeTotalWei + UNIFORM_LIVE_SPLIT_BUFFER_UNITS;
    const usd = unitsToNumber(judgeWrapWei, verifiedUsdt.token.decimals);
    usdBreakdown.push({ flow: "judge", token: "USDT", amount: formatUnits(judgeWrapWei, 18), priceUsd: 1.0, usd, source: "stablecoin-peg" });
    totalPlannedUsd += usd;
  }

  if (needRelay) {
    relayWei = parseUnits(activeRelayAmount, verifiedUsdt.token.decimals) ?? 0n;
    if (relayWei <= 0n) throw new Error(`Invalid --relay-amount ${activeRelayAmount}`);
    const usd = unitsToNumber(relayWei, verifiedUsdt.token.decimals);
    usdBreakdown.push({ flow: "relay", token: "USDT", amount: formatUnits(relayWei, 18), priceUsd: 1.0, usd, source: "stablecoin-peg" });
    totalPlannedUsd += usd;
  }

  if (needAsset && verifiedAsset) {
    const effAmt = activeAssetAmount || "0.10";
    assetWei = parseUnits(effAmt, verifiedAsset.token.decimals) ?? 0n;
    if (assetWei <= 0n) throw new Error(`Invalid --asset-amount ${effAmt}`);
    const assetCap = maxPacketUnitsForAsset(verifiedAsset.token);
    if (assetWei > assetCap) {
      throw new Error(
        `Requested ${effAmt} ${verifiedAsset.token.symbol} exceeds per-asset packet cap (${formatUnits(assetCap, verifiedAsset.token.decimals)} ${verifiedAsset.token.symbol}).`,
      );
    }
    const { priceUsd, source } = await resolveAssetUsdPrice(verifiedAsset.token);
    const qtyNum = unitsToNumber(assetWei, verifiedAsset.token.decimals);
    const usd = priceUsd !== null ? qtyNum * priceUsd : 0;
    usdBreakdown.push({
      flow: "asset",
      token: verifiedAsset.token.symbol,
      amount: effAmt,
      priceUsd,
      usd,
      source,
    });
    totalPlannedUsd += usd;
  }

  console.log("[USD VALUATION PREFLIGHT]");
  for (const row of usdBreakdown) {
    const priceLabel = row.priceUsd !== null ? `$${row.priceUsd.toFixed(6).replace(/0+$/, "").replace(/\.$/, "")}` : "unpriced";
    console.log(`  - Flow ${row.flow}: ${row.amount} ${row.token} @ ${priceLabel} = $${row.usd.toFixed(4)} (${row.source})`);
  }
  console.log(`  Total Planned USD: $${totalPlannedUsd.toFixed(4)} / Hard Cap (--max-usd): $${MAX_USD.toFixed(2)}\n`);

  if (totalPlannedUsd > MAX_USD) {
    throw new Error(
      `USD safety cap exceeded: planned $${totalPlannedUsd.toFixed(2)} > --max-usd $${MAX_USD.toFixed(2)}. Lower the amount or raise --max-usd explicitly.`,
    );
  }

  let account = null;
  let walletClient = null;
  if (EXECUTE) {
    const pkRaw = (process.env.PRIVATE_KEY || "").trim();
    if (!/^(?:0x)?[0-9a-fA-F]{64}$/.test(pkRaw)) {
      throw new Error("Refusing --execute without valid 64-hex PRIVATE_KEY env var.");
    }
    const pkHex = pkRaw.startsWith("0x") ? pkRaw : `0x${pkRaw}`;
    account = privateKeyToAccount(pkHex);
    walletClient = createWalletClient({
      account,
      chain: bsc,
      transport: fallback(FALLBACK_RPC_URLS.map((u) => http(u))),
    });
    console.log(`[LIVE] Signer address: ${account.address}`);
  } else {
    account = {
      address: DRY_RUN_WALLET ? normalizeStrictEvmAddress(DRY_RUN_WALLET) : "0x1111111111111111111111111111111111111111",
    };
  }

  // ── P0-1 GUARD: Preflight BNB + ALL Required ERC-20 Balances BEFORE Any Approval or Tx ────
  if (EXECUTE || DRY_RUN_WALLET) {
    const minBnbWei = parseUnits(MIN_BNB_GAS, 18) ?? 1_000_000_000_000_000n;
    const bnbBal = await publicClient.getBalance({ address: account.address });
    console.log(`[BALANCE PREFLIGHT] BNB: ${formatUnits(bnbBal, 18)} BNB (min required: ${MIN_BNB_GAS} BNB)`);
    if (bnbBal < minBnbWei) {
      throw new Error(
        `Insufficient BNB gas balance on ${account.address}: have ${formatUnits(bnbBal, 18)} BNB, need >= ${MIN_BNB_GAS} BNB. Zero transactions sent.`,
      );
    }

    // Aggregate required ERC-20 balance per token (skipping flows already WRAP_SETTLED/COMPLETED in --resume)
    const requiredByToken = new Map();
    const addReq = (tok, wei) => {
      const k = tok.address.toLowerCase();
      const prev = requiredByToken.get(k) || { token: tok, wei: 0n };
      prev.wei += wei;
      requiredByToken.set(k, prev);
    };
    const isWrapDone = (phase) =>
      ["WRAP_SETTLED", "SPLIT_SUBMITTED", "CLAIM_B_SETTLED", "COMPLETED"].includes(phase || "");

    if (needJudge && !isWrapDone(walState?.flows?.judge?.phase)) {
      addReq(verifiedUsdt.token, judgeWrapWei);
    }
    if (needRelay && !isWrapDone(walState?.flows?.relay?.phase)) {
      addReq(verifiedUsdt.token, relayWei);
    }
    if (needAsset && verifiedAsset && !isWrapDone(walState?.flows?.asset?.phase)) {
      addReq(verifiedAsset.token, assetWei);
    }

    for (const { token: tok, wei: reqWei } of requiredByToken.values()) {
      const bal = await publicClient.readContract({
        address: tok.address,
        abi: ERC20_ABI,
        functionName: "balanceOf",
        args: [account.address],
      });
      console.log(
        `[BALANCE PREFLIGHT] ${tok.symbol}: have ${formatUnits(bal, tok.decimals)}, need ${formatUnits(reqWei, tok.decimals)}`,
      );
      if (bal < reqWei) {
        throw new Error(
          `Insufficient ${tok.symbol} balance on ${account.address}: have ${formatUnits(bal, tok.decimals)}, need ${formatUnits(reqWei, tok.decimals)}. Zero transactions sent.`,
        );
      }
    }
    console.log("");
  }

  // Initialize WAL structure (persisted BEFORE any approve/wrap in --execute mode)
  const report = walState || {
    v: 2,
    mode: DRY_RUN ? "dry-run" : "executed",
    flow: activeFlow,
    nonUsdtAsset: activeAssetSymbol,
    signerAddress: account.address,
    chainId: 56,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    config: {
      judgeShares: activeJudgeShares,
      judgePerShare: activeJudgePerShare,
      relayAmount: activeRelayAmount,
      assetAmount: activeAssetAmount,
      maxUsd: MAX_USD,
    },
    usdValuation: { totalPlannedUsd, breakdown: usdBreakdown },
    flows: {},
  };

  if (EXECUTE) {
    writeWalAtomic(WAL_FILE, report);
    console.log(`[WAL] Initialized persistent Write-Ahead Log at ${WAL_FILE}`);
  }

  // ── Flow A: 1->8 USDT Judge Live Mainnet Red Packet (Tier-16 padded) ──────────────────────
  if (needJudge) {
    const amounts = Array.from({ length: activeJudgeShares }, () => judgePerShareWei);
    const existing = report.flows.judge;

    if (existing?.phase === "COMPLETED") {
      console.log(`[Flow A · Judge] Already COMPLETED in WAL (splitTx=${existing.splitTxHash}); skipping.`);
    } else {
      const linkSeed = existing?.linkSeedHex ? fromHexStr(existing.linkSeedHex) : randomSeed();
      const effSeed = existing?.effectiveSeedHex
        ? fromHexStr(existing.effectiveSeedHex)
        : JUDGE_PASSPHRASE
          ? passphraseSeed(linkSeed, JUDGE_PASSPHRASE)
          : linkSeed;
      const rk = rootKeyring(effSeed);

      const wrapDraft = draftLiveWrap({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        wallet: account.address,
        amount: judgeWrapWei,
        receiverPub: extractUserPublicKeys(rk),
        createdRandSeed: deterministicRandSeed(effSeed, "step1"),
      });

      const empiricalTierFeeWei =
        activeJudgeShares <= 3
          ? 15_600_000_000_000_000n
          : activeJudgeShares <= 7
            ? 19_000_000_000_000_000n
            : activeJudgeShares <= 15
              ? 25_800_000_000_000_000n
              : 39_200_000_000_000_000n;

      let bufferedFee = empiricalTierFeeWei;
      let feeQuoteSource = "empirical-bsc-schedule";
      try {
        const splitDraft0 = buildLiveSplitParameters({
          logic,
          pins: verifiedUsdt.pins,
          token: verifiedUsdt.token,
          root: rk,
          rootResource: wrapDraft.createdResource,
          S: effSeed,
          amounts,
          feeAmount: 0n,
          feePublicKeys: verifiedUsdt.feePublicKeys,
          pad: true,
        });
        const feeEst = await client.estimateFee("bsc", {
          feeToken: verifiedUsdt.token.address.toLowerCase(),
          transaction: splitDraft0.params,
        });
        const estFeeWei = BigInt(feeEst.baseFee || "0") + BigInt(feeEst.percentageFee || "0");
        if (estFeeWei > 0n) {
          bufferedFee = estFeeWei + estFeeWei / 12n + 1n;
          feeQuoteSource = "live-estimate-fee";
        }
      } catch {
        if (EXECUTE) feeQuoteSource = "deferred-post-wrap";
      }

      const splitDraftPreview = buildLiveSplitParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        root: rk,
        rootResource: wrapDraft.createdResource,
        S: effSeed,
        amounts,
        feeAmount: bufferedFee,
        feePublicKeys: verifiedUsdt.feePublicKeys,
        pad: true,
      });

      const sampleFrag = encodeCompactFragment({
        S: linkSeed,
        tokenSymbol: "USDT",
        mode: "equal",
        theme: "lunar",
        distribution: "group",
        createdAt: Math.floor(Date.now() / 1000),
        parentNullifier: splitDraftPreview.rootNullifier,
        shares: splitDraftPreview.shares,
        message: "Happy Year of the Goat (2027) — Judge Live Mainnet Packet",
        ...(JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {}),
      });
      const decodedCheck = decodeCompactFragment(sampleFrag, JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {});
      if (decodedCheck.N !== activeJudgeShares || decodedCheck.total !== judgeTotalWei) {
        throw new Error("Flow A compact fragment round-trip verification failed!");
      }

      console.log(
        `[Flow A · Judge 1->${activeJudgeShares} USDT] wrap=${formatUnits(judgeWrapWei, 18)} USDT | split fee=${formatUnits(bufferedFee, 18)} USDT (${feeQuoteSource}) | tier=${splitDraftPreview.tier} | fragment=${sampleFrag.length} chars (${JUDGE_PASSPHRASE ? "#v2p." : "#v2."})`,
      );

      if (DRY_RUN) {
        report.flows.judge = {
          status: "dry-run-ok",
          shares: activeJudgeShares,
          perShare: activeJudgePerShare,
          totalUsdt: formatUnits(judgeTotalWei, 18),
          wrapUsdt: formatUnits(judgeWrapWei, 18),
          estimatedSplitFeeUsdt: formatUnits(bufferedFee, 18),
          feeQuoteSource,
          paddingTier: splitDraftPreview.tier,
          fragmentLength: sampleFrag.length,
          passphraseProtected: Boolean(JUDGE_PASSPHRASE),
        };
      } else {
        // P0-1 WAL WRITE-AHEAD: Persist seeds, amounts & rootResource BEFORE approve or wrap!
        const rec = existing || {
          phase: "DRAFT",
          sharesCount: activeJudgeShares,
          perShare: activeJudgePerShare,
          wrapWei: judgeWrapWei.toString(10),
          linkSeedHex: toHexStr(linkSeed),
          effectiveSeedHex: toHexStr(effSeed),
          passphraseProtected: Boolean(JUDGE_PASSPHRASE),
          rootResource: wrapDraft.createdResource,
          wrapNullifier: wrapDraft.wrapNullifier,
        };
        report.flows.judge = rec;
        writeWalAtomic(WAL_FILE, report);

        if (rec.phase === "DRAFT" || rec.phase === "WRAP_SUBMITTED") {
          if (rec.phase === "WRAP_SUBMITTED" && rec.wrapRequestId) {
            console.log(`[Flow A · Resume] Polling existing Wrap request ${rec.wrapRequestId}…`);
            const out = await client.waitForLiveCompletion(rec.wrapRequestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (out.state !== "completed" || !out.txHash) {
              throw new Error(`Resumed Flow A Wrap failed: ${out.state === "failed" ? out.error : "timeout"}`);
            }
            const r = await publicClient.waitForTransactionReceipt({ hash: out.txHash, confirmations: 4 });
            assertReceiptSuccess(r, "Flow A Resumed Wrap");
            rec.wrapTxHash = out.txHash;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          } else {
            const approveHash = await ensureExactPermit2Approval(
              publicClient,
              walletClient,
              account,
              verifiedUsdt.token.address,
              judgeWrapWei,
            );
            if (approveHash) {
              rec.approveTxHash = approveHash;
              writeWalAtomic(WAL_FILE, report);
            }
            const wrapRes = await signAndSubmitWrap({
              client,
              publicClient,
              walletClient,
              account,
              logic,
              verified: verifiedUsdt,
              amountWei: judgeWrapWei,
              receiverPub: extractUserPublicKeys(rk),
              seedBytes: effSeed,
              onSubmitted: (reqId, usedDraft) => {
                rec.wrapRequestId = reqId;
                rec.rootResource = usedDraft.createdResource;
                rec.wrapNullifier = usedDraft.wrapNullifier;
                rec.phase = "WRAP_SUBMITTED";
                writeWalAtomic(WAL_FILE, report);
              },
            });
            rec.wrapTxHash = wrapRes.txHash;
            rec.rootResource = wrapRes.draft.createdResource;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          }
        }

        if (rec.phase === "SPLIT_SUBMITTED" && rec.splitRequestId) {
          console.log(`[Flow A · Resume] Polling existing Split request ${rec.splitRequestId}…`);
          const splitOut = await client.waitForLiveCompletion(rec.splitRequestId, { intervalMs: 3000, timeoutMs: 360_000 });
          if (splitOut.state !== "completed" || !splitOut.txHash) {
            throw new Error(`Resumed Judge Split failed: ${splitOut.state === "failed" ? splitOut.error : "timeout"}`);
          }
          const splitRec = await publicClient.waitForTransactionReceipt({ hash: splitOut.txHash, confirmations: 4 });
          assertReceiptSuccess(splitRec, "Flow A Resumed Split");
          rec.splitTxHash = splitOut.txHash;
          rec.phase = "COMPLETED";
          rec.status = "executed";
          writeWalAtomic(WAL_FILE, report);
        } else if (rec.phase === "WRAP_SETTLED") {
          const liveDraft0 = buildLiveSplitParameters({
            logic,
            pins: verifiedUsdt.pins,
            token: verifiedUsdt.token,
            root: rk,
            rootResource: rec.rootResource,
            S: effSeed,
            amounts,
            feeAmount: 0n,
            feePublicKeys: verifiedUsdt.feePublicKeys,
            pad: true,
          });
          const liveFeeEst = await client.estimateFee("bsc", {
            feeToken: verifiedUsdt.token.address.toLowerCase(),
            transaction: liveDraft0.params,
          });
          const liveReqFee = BigInt(liveFeeEst.baseFee || "0") + BigInt(liveFeeEst.percentageFee || "0");
          const liveBufferedFee = liveReqFee > 0n ? liveReqFee + liveReqFee / 12n + 1n : 0n;
          const liveSplit = buildLiveSplitParameters({
            logic,
            pins: verifiedUsdt.pins,
            token: verifiedUsdt.token,
            root: rk,
            rootResource: rec.rootResource,
            S: effSeed,
            amounts,
            feeAmount: liveBufferedFee,
            feePublicKeys: verifiedUsdt.feePublicKeys,
            pad: true,
          });
          const liveFrag = encodeCompactFragment({
            S: linkSeed,
            tokenSymbol: "USDT",
            mode: "equal",
            theme: "lunar",
            distribution: "group",
            createdAt: Math.floor(Date.now() / 1000),
            parentNullifier: liveSplit.rootNullifier,
            shares: liveSplit.shares,
            message: "Happy Year of the Goat (2027) — Judge Live Mainnet Packet",
            ...(JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {}),
          });
          // Persist split shares & link BEFORE submitting Step 2 Split!
          rec.shares = liveSplit.shares;
          rec.splitRootNullifier = liveSplit.rootNullifier;
          rec.splitFeeWei = liveBufferedFee.toString(10);
          rec.liveFragment = liveFrag;
          rec.shareUrl = `https://shhongbao.sidecoo.com/#/c#${liveFrag}`;
          writeWalAtomic(WAL_FILE, report);

          const splitSent = await client.transfer("bsc", liveSplit.params);
          rec.splitRequestId = splitSent.requestId;
          rec.phase = "SPLIT_SUBMITTED";
          writeWalAtomic(WAL_FILE, report);

          const splitOut = await client.waitForLiveCompletion(splitSent.requestId, { intervalMs: 3000, timeoutMs: 360_000 });
          if (splitOut.state !== "completed" || !splitOut.txHash) {
            throw new Error(`Judge Split failed: ${splitOut.state === "failed" ? splitOut.error : "timeout"} (WAL preserved at ${WAL_FILE})`);
          }
          const splitRec = await publicClient.waitForTransactionReceipt({ hash: splitOut.txHash, confirmations: 4 });
          assertReceiptSuccess(splitRec, "Flow A Split");
          rec.splitTxHash = splitOut.txHash;
          rec.phase = "COMPLETED";
          rec.status = "executed";
          writeWalAtomic(WAL_FILE, report);
        }
      }
    }
  }

  // ── Flow B: Cross-Identity Full In-Pool Shielded Re-Gift Relay ($0 fee, 0 public unwrap) ─
  if (needRelay) {
    const existing = report.flows.relay;
    if (existing?.phase === "COMPLETED") {
      console.log(`[Flow B · Relay] Already COMPLETED in WAL (regiftTx=${existing.shieldedRegiftCTxHash}); skipping.`);
    } else {
      const seedA = existing?.seedAHex ? fromHexStr(existing.seedAHex) : randomSeed();
      const idBSeed = existing?.idBSeedHex ? fromHexStr(existing.idBSeedHex) : randomSeed();
      const idCSeed = existing?.idCSeedHex ? fromHexStr(existing.idCSeedHex) : randomSeed();
      const krB = createUserKeyringFromIkm(new Uint8Array(idBSeed), "anoma-pay:keyring-seed");
      const krC = createUserKeyringFromIkm(new Uint8Array(idCSeed), "anoma-pay:keyring-seed");
      const share0Kr = shareKeyring(seedA, 0);

      const wrapDraft = draftLiveWrap({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        wallet: account.address,
        amount: relayWei,
        receiverPub: extractUserPublicKeys(share0Kr),
        createdRandSeed: deterministicRandSeed(seedA, "step1"),
      });
      const claimB = buildLiveShieldedClaimParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        keyring: share0Kr,
        share: wrapDraft.createdResource,
        recipient: extractUserPublicKeys(krB),
        feeAmount: 0n,
      });
      const createdForB = claimB.params.resources.find((r) => "created" in r)?.created.resource;
      const wireForB = { ...createdForB, quantity: String(createdForB.quantity) };
      const regiftC = buildLiveShieldedClaimParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        keyring: krB,
        share: wireForB,
        recipient: extractUserPublicKeys(krC),
        feeAmount: 0n,
      });
      let claimFeeWei = "0";
      let regiftFeeWei = "0";
      try {
        const estB = await client.estimateFee("bsc", { feeToken: verifiedUsdt.token.address.toLowerCase(), transaction: claimB.params });
        const estC = await client.estimateFee("bsc", { feeToken: verifiedUsdt.token.address.toLowerCase(), transaction: regiftC.params });
        claimFeeWei = estB.baseFee || "0";
        regiftFeeWei = estC.baseFee || "0";
      } catch {
        // Expected on uncommitted dry-run dummy resources
      }
      console.log(
        `[Flow B · Full In-Pool Relay] amount=${activeRelayAmount} USDT | B claim fee=${claimFeeWei} wei | B->C re-gift fee=${regiftFeeWei} wei | public unwraps=0`,
      );

      if (DRY_RUN) {
        report.flows.relay = {
          status: "dry-run-ok",
          amountUsdt: activeRelayAmount,
          claimFeeWei,
          regiftFeeWei,
          publicUnwraps: 0,
        };
      } else {
        // P0-1 WAL WRITE-AHEAD: Persist ALL three seeds (A, B, C) & wrapResource BEFORE approve or wrap!
        const rec = existing || {
          phase: "DRAFT",
          amountUsdt: activeRelayAmount,
          amountWei: relayWei.toString(10),
          seedAHex: toHexStr(seedA),
          idBSeedHex: toHexStr(idBSeed),
          idCSeedHex: toHexStr(idCSeed),
          identityBPayAddress: encodePayAddress(extractUserPublicKeys(krB)),
          identityCPayAddress: encodePayAddress(extractUserPublicKeys(krC)),
          wrapResource: wrapDraft.createdResource,
        };
        report.flows.relay = rec;
        writeWalAtomic(WAL_FILE, report);

        if (rec.phase === "DRAFT" || rec.phase === "WRAP_SUBMITTED") {
          if (rec.phase === "WRAP_SUBMITTED" && rec.wrapRequestId) {
            const out = await client.waitForLiveCompletion(rec.wrapRequestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (out.state !== "completed" || !out.txHash) throw new Error("Resumed Relay Wrap failed");
            const r = await publicClient.waitForTransactionReceipt({ hash: out.txHash, confirmations: 4 });
            assertReceiptSuccess(r, "Flow B Resumed Wrap");
            rec.wrapTxHash = out.txHash;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          } else {
            const approveHash = await ensureExactPermit2Approval(
              publicClient,
              walletClient,
              account,
              verifiedUsdt.token.address,
              relayWei,
            );
            if (approveHash) {
              rec.approveTxHash = approveHash;
              writeWalAtomic(WAL_FILE, report);
            }
            const wrapRes = await signAndSubmitWrap({
              client,
              publicClient,
              walletClient,
              account,
              logic,
              verified: verifiedUsdt,
              amountWei: relayWei,
              receiverPub: extractUserPublicKeys(share0Kr),
              seedBytes: seedA,
              onSubmitted: (reqId, usedDraft) => {
                rec.wrapRequestId = reqId;
                rec.wrapResource = usedDraft.createdResource;
                rec.phase = "WRAP_SUBMITTED";
                writeWalAtomic(WAL_FILE, report);
              },
            });
            rec.wrapTxHash = wrapRes.txHash;
            rec.wrapResource = wrapRes.draft.createdResource;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          }
        }

        if (rec.phase === "WRAP_SETTLED" || rec.phase === "CLAIM_B_SUBMITTED") {
          if (rec.phase === "CLAIM_B_SUBMITTED" && rec.claimBRequestId) {
            const outB = await client.waitForLiveCompletion(rec.claimBRequestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (outB.state !== "completed" || !outB.txHash) throw new Error("Resumed Relay B claim failed");
            const rB = await publicClient.waitForTransactionReceipt({ hash: outB.txHash, confirmations: 4 });
            assertReceiptSuccess(rB, "Flow B Resumed Claim B");
            rec.shieldedClaimBTxHash = outB.txHash;
            rec.phase = "CLAIM_B_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          } else {
            const liveClaimB = buildLiveShieldedClaimParameters({
              logic,
              pins: verifiedUsdt.pins,
              token: verifiedUsdt.token,
              keyring: share0Kr,
              share: rec.wrapResource,
              recipient: extractUserPublicKeys(krB),
              feeAmount: 0n,
            });
            const liveCreatedB = liveClaimB.params.resources.find((r) => "created" in r).created.resource;
            rec.identityBResource = { ...liveCreatedB, quantity: liveCreatedB.quantity.toString(10) };
            writeWalAtomic(WAL_FILE, report);

            const sentB = await client.transfer("bsc", liveClaimB.params);
            rec.claimBRequestId = sentB.requestId;
            rec.phase = "CLAIM_B_SUBMITTED";
            writeWalAtomic(WAL_FILE, report);

            const outB = await client.waitForLiveCompletion(sentB.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (outB.state !== "completed" || !outB.txHash) throw new Error("Relay B claim failed");
            const rB = await publicClient.waitForTransactionReceipt({ hash: outB.txHash, confirmations: 4 });
            assertReceiptSuccess(rB, "Flow B Claim B");
            rec.shieldedClaimBTxHash = outB.txHash;
            rec.phase = "CLAIM_B_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          }
        }

        if (rec.phase === "CLAIM_B_SETTLED" || rec.phase === "REGIFT_C_SUBMITTED") {
          if (rec.phase === "REGIFT_C_SUBMITTED" && rec.regiftCRequestId) {
            const outC = await client.waitForLiveCompletion(rec.regiftCRequestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (outC.state !== "completed" || !outC.txHash) throw new Error("Resumed Relay B->C re-gift failed");
            const rC = await publicClient.waitForTransactionReceipt({ hash: outC.txHash, confirmations: 4 });
            assertReceiptSuccess(rC, "Flow B Resumed Re-Gift C");
            rec.shieldedRegiftCTxHash = outC.txHash;
            rec.phase = "COMPLETED";
            rec.status = "executed";
            writeWalAtomic(WAL_FILE, report);
          } else {
            const liveRegiftC = buildLiveShieldedClaimParameters({
              logic,
              pins: verifiedUsdt.pins,
              token: verifiedUsdt.token,
              keyring: krB,
              share: rec.identityBResource,
              recipient: extractUserPublicKeys(krC),
              feeAmount: 0n,
            });
            const liveCreatedC = liveRegiftC.params.resources.find((r) => "created" in r).created.resource;
            // Save Identity C's created resource note BEFORE submitting so it is directly spendable/refundable (R4 2.1 E)
            rec.identityCResource = { ...liveCreatedC, quantity: liveCreatedC.quantity.toString(10) };
            writeWalAtomic(WAL_FILE, report);

            const sentC = await client.transfer("bsc", liveRegiftC.params);
            rec.regiftCRequestId = sentC.requestId;
            rec.phase = "REGIFT_C_SUBMITTED";
            writeWalAtomic(WAL_FILE, report);

            const outC = await client.waitForLiveCompletion(sentC.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (outC.state !== "completed" || !outC.txHash) throw new Error("Relay B->C re-gift failed");
            const rC = await publicClient.waitForTransactionReceipt({ hash: outC.txHash, confirmations: 4 });
            assertReceiptSuccess(rC, "Flow B Re-Gift C");
            rec.shieldedRegiftCTxHash = outC.txHash;
            rec.phase = "COMPLETED";
            rec.status = "executed";
            writeWalAtomic(WAL_FILE, report);
          }
        }
      }
    }
  }

  // ── Flow C: Non-USDT Official BSC Asset Red Packet (1->1 Wrap $0 fee; optional --claim-asset) ─
  if (needAsset && verifiedAsset) {
    const existing = report.flows.asset;
    if (existing?.phase === "COMPLETED" && (!CLAIM_ASSET || existing.shieldedClaimTxHash)) {
      console.log(`[Flow C · ${verifiedAsset.token.symbol}] Already COMPLETED in WAL (wrapTx=${existing.wrapTxHash}); skipping.`);
    } else {
      const effAmtStr = activeAssetAmount || "0.10";
      const assetSeed = existing?.assetSeedHex ? fromHexStr(existing.assetSeedHex) : randomSeed();
      const share0Kr = shareKeyring(assetSeed, 0);
      const wrapDraft = draftLiveWrap({
        logic,
        pins: verifiedAsset.pins,
        token: verifiedAsset.token,
        wallet: account.address,
        amount: assetWei,
        receiverPub: extractUserPublicKeys(share0Kr),
        createdRandSeed: deterministicRandSeed(assetSeed, "step1"),
        maxAmount: maxPacketUnitsForAsset(verifiedAsset.token),
      });
      const frag = encodeCompactFragment({
        S: assetSeed,
        tokenSymbol: verifiedAsset.token.symbol,
        tokenPin: verifiedAsset.token,
        mode: "equal",
        theme: "lunar",
        distribution: "individual",
        createdAt: Math.floor(Date.now() / 1000),
        parentNullifier: wrapDraft.wrapNullifier,
        shares: [wrapDraft.createdResource],
        message: `Happy Year of the Goat (2027) — Private ${verifiedAsset.token.symbol} Gift`,
      });
      const decoded = decodeCompactFragment(frag);
      if (decoded.token.address.toLowerCase() !== verifiedAsset.token.address.toLowerCase()) {
        throw new Error("Non-USDT asset compact fragment mismatch!");
      }
      console.log(
        `[Flow C · Non-USDT ${verifiedAsset.token.symbol}] amount=${effAmtStr} ${verifiedAsset.token.symbol} (${verifiedAsset.token.decimals}d) | wrap fee=$0.00 | claimAfterWrap=${CLAIM_ASSET} | fragment=${frag.length} chars | share0 nf=${shareNullifier(share0Kr, wrapDraft.createdResource).slice(0, 12)}...`,
      );

      if (DRY_RUN) {
        report.flows.asset = {
          status: "dry-run-ok",
          symbol: verifiedAsset.token.symbol,
          address: verifiedAsset.token.address,
          decimals: verifiedAsset.token.decimals,
          amount: effAmtStr,
          claimAfterWrap: CLAIM_ASSET,
          fragmentLength: frag.length,
        };
      } else {
        const assetClaimSeed = existing?.assetClaimSeedHex ? fromHexStr(existing.assetClaimSeedHex) : randomSeed();
        const rec = existing || {
          phase: "DRAFT",
          symbol: verifiedAsset.token.symbol,
          address: verifiedAsset.token.address,
          decimals: verifiedAsset.token.decimals,
          amount: effAmtStr,
          amountWei: assetWei.toString(10),
          assetSeedHex: toHexStr(assetSeed),
          ...(CLAIM_ASSET ? { assetClaimSeedHex: toHexStr(assetClaimSeed) } : {}),
          wrapResource: wrapDraft.createdResource,
          wrapNullifier: wrapDraft.wrapNullifier,
        };
        report.flows.asset = rec;
        writeWalAtomic(WAL_FILE, report);

        if (rec.phase === "DRAFT" || rec.phase === "WRAP_SUBMITTED") {
          if (rec.phase === "WRAP_SUBMITTED" && rec.wrapRequestId) {
            const out = await client.waitForLiveCompletion(rec.wrapRequestId, { intervalMs: 3000, timeoutMs: 300_000 });
            if (out.state !== "completed" || !out.txHash) throw new Error(`Resumed ${verifiedAsset.token.symbol} Wrap failed`);
            const r = await publicClient.waitForTransactionReceipt({ hash: out.txHash, confirmations: 4 });
            assertReceiptSuccess(r, `Flow C Resumed ${verifiedAsset.token.symbol} Wrap`);
            rec.wrapTxHash = out.txHash;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          } else {
            const approveHash = await ensureExactPermit2Approval(
              publicClient,
              walletClient,
              account,
              verifiedAsset.token.address,
              assetWei,
            );
            if (approveHash) {
              rec.approveTxHash = approveHash;
              writeWalAtomic(WAL_FILE, report);
            }
            const wrapRes = await signAndSubmitWrap({
              client,
              publicClient,
              walletClient,
              account,
              logic,
              verified: verifiedAsset,
              amountWei: assetWei,
              receiverPub: extractUserPublicKeys(share0Kr),
              seedBytes: assetSeed,
              onSubmitted: (reqId, usedDraft) => {
                rec.wrapRequestId = reqId;
                rec.wrapResource = usedDraft.createdResource;
                rec.wrapNullifier = usedDraft.wrapNullifier;
                rec.phase = "WRAP_SUBMITTED";
                writeWalAtomic(WAL_FILE, report);
              },
            });
            rec.wrapTxHash = wrapRes.txHash;
            rec.wrapResource = wrapRes.draft.createdResource;
            rec.wrapNullifier = wrapRes.draft.wrapNullifier;
            rec.phase = "WRAP_SETTLED";
            writeWalAtomic(WAL_FILE, report);
          }

          const liveFrag = encodeCompactFragment({
            S: assetSeed,
            tokenSymbol: verifiedAsset.token.symbol,
            tokenPin: verifiedAsset.token,
            mode: "equal",
            theme: "lunar",
            distribution: "individual",
            createdAt: Math.floor(Date.now() / 1000),
            parentNullifier: rec.wrapNullifier,
            shares: [rec.wrapResource],
            message: `Happy Year of the Goat (2027) — Private ${verifiedAsset.token.symbol} Gift`,
          });
          rec.liveFragment = liveFrag;
          rec.shareUrl = `https://shhongbao.sidecoo.com/#/c#${liveFrag}`;
          writeWalAtomic(WAL_FILE, report);
        }

        if (CLAIM_ASSET && !rec.shieldedClaimTxHash) {
          const claimSeedBytes = rec.assetClaimSeedHex ? fromHexStr(rec.assetClaimSeedHex) : assetClaimSeed;
          rec.assetClaimSeedHex = toHexStr(claimSeedBytes);
          const claimKr = createUserKeyringFromIkm(new Uint8Array(claimSeedBytes), "anoma-pay:keyring-seed");
          const claimBuilt = buildLiveShieldedClaimParameters({
            logic,
            pins: verifiedAsset.pins,
            token: verifiedAsset.token,
            keyring: share0Kr,
            share: rec.wrapResource,
            recipient: extractUserPublicKeys(claimKr),
            feeAmount: 0n,
          });
          const createdNote = claimBuilt.params.resources.find((r) => "created" in r).created.resource;
          rec.claimedResource = { ...createdNote, quantity: createdNote.quantity.toString(10) };
          rec.claimedPayAddress = encodePayAddress(extractUserPublicKeys(claimKr));
          writeWalAtomic(WAL_FILE, report);

          const sentClaim = await client.transfer("bsc", claimBuilt.params);
          rec.shieldedClaimRequestId = sentClaim.requestId;
          writeWalAtomic(WAL_FILE, report);

          const outClaim = await client.waitForLiveCompletion(sentClaim.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
          if (outClaim.state !== "completed" || !outClaim.txHash) {
            throw new Error(`Flow C shielded claim failed: ${outClaim.state === "failed" ? outClaim.error : "timeout"}`);
          }
          const rClaim = await publicClient.waitForTransactionReceipt({ hash: outClaim.txHash, confirmations: 4 });
          assertReceiptSuccess(rClaim, `Flow C ${verifiedAsset.token.symbol} Shielded Claim`);
          rec.shieldedClaimTxHash = outClaim.txHash;
        }

        rec.phase = "COMPLETED";
        rec.status = "executed";
        writeWalAtomic(WAL_FILE, report);
      }
    }
  }

  if (EXECUTE) {
    writeWalAtomic(WAL_FILE, report);
    console.log(`\n[SAVED] Execution receipts & private recovery WAL written atomically to ${WAL_FILE} (DO NOT COMMIT!)`);
  } else {
    console.log("\n=== DRY-RUN SUMMARY (ZERO MAINNET TRANSACTIONS SENT) ===");
    console.log(JSON.stringify(report, null, 2));
    console.log("\nReady for serial coordinator execution (run one flow at a time):");
    console.log("  PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow judge --passphrase \"<your-private-passphrase>\"");
    console.log("  PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow relay");
    console.log("  PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow asset --asset XAN --asset-amount 20 --claim-asset");
    console.log("  PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow asset --asset XAUM --asset-amount 0.0005\n");
  }
}

main().catch((err) => {
  console.error("Error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
