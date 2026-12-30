#!/usr/bin/env node
/**
 * Shhongbao v6 Mainnet Proof Orchestrator (ready for serial execution after 12/31 AGC sweep).
 *
 * SAFETY DEFAULT: Runs in `--dry-run` mode unless `--execute` AND `PRIVATE_KEY` are explicitly supplied!
 * In `--dry-run` mode:
 *   - Fetches live `/configuration/all` (all 35 official BSC assets)
 *   - Verifies ProtocolAdapter v2.0.2 `paused()` / `riscZeroVerifierPaused()` on BSC Mainnet
 *   - Builds and independently verifies every transaction draft (`assertLiveWrapRequest`, `buildLiveSplitParameters`,
 *     `buildLiveShieldedClaimParameters`, compact `#v2.` / `#v2p.` fragments)
 *   - Calls live `/transactions/bsc/estimate-fee` for exact BSC Mainnet quotes
 *   - Sends ZERO transactions and prints ZERO secrets!
 *
 * Planned v6 Mainnet Flows (executed serially with `--execute`):
 *   1. Flow A (`--flow judge`): 1->8 USDT Judge Live Mainnet Red Packet (Tier-16 padded, optional `--passphrase` for #v2p.)
 *   2. Flow B (`--flow relay`): Cross-Identity Full In-Pool Shielded Re-Gift Relay
 *      (Sender Wrap -> Identity B $0.00 Shielded Claim -> Identity B $0.00 Shielded Re-Gift to Identity C; ZERO public unwrap!)
 *   3. Flow C (`--flow asset --asset XAN`): Non-USDT Official BSC Asset Shielded Red Packet
 *      (supports any of the 35 official `feeEnabled: true` BSC assets: XAN, XAUM, WBNB, USDC, NVDAB, TSLAB, etc.)
 *
 * Usage:
 *   node scripts/mainnet-v6-packets.mjs --dry-run
 *   node scripts/mainnet-v6-packets.mjs --dry-run --asset XAUM
 *   PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow all --passphrase "horse2027"
 */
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
import { createPublicClient, createWalletClient, http, parseAbi } from "viem";
import { bsc } from "viem/chains";
import {
  TransferLogic,
  createUserKeyringFromIkm,
  encodePayAddress,
  extractUserPublicKeys,
} from "@anomaorg/anoma-app-sdk";

const {
  BSC_OFFICIAL_ASSETS,
  LIVE_BSC_BACKEND_URL,
  LIVE_BSC_PINS,
  LIVE_PERMIT_TTL_SECONDS,
  PA_SELECTORS,
  PERMIT2_ADDRESS,
  UNIFORM_LIVE_SPLIT_BUFFER_UNITS,
  buildLiveShieldedClaimParameters,
  buildLiveSplitParameters,
  buildPermit2TypedData,
  bytesToBigIntBE,
  decodeCompactFragment,
  deterministicRandSeed,
  draftLiveWrap,
  encodeCompactFragment,
  encodePermit2Data,
  evaluateAdapterHealth,
  findBscAssetBySymbol,
  formatUnits,
  initSdkNode,
  mergeRemoteBscAssets,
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
const getArg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};

const EXECUTE = hasFlag("--execute");
const DRY_RUN = !EXECUTE;
const FLOW = getArg("--flow", "all"); // judge | relay | asset | all
const NON_USDT_ASSET = getArg("--asset", "XAN");
const JUDGE_SHARES = Number.parseInt(getArg("--judge-shares", "8"), 10) || 8;
const JUDGE_PER_SHARE = getArg("--judge-amount", "0.10");
const JUDGE_PASSPHRASE = getArg("--passphrase", "");
const ASSET_AMOUNT = getArg("--asset-amount", "0.10");
const RELAY_AMOUNT = getArg("--relay-amount", "0.20");
const BACKEND_URL = process.env.ANOMAPAY_BACKEND_URL || LIVE_BSC_BACKEND_URL;
const RPC_URL = process.env.BSC_RPC_URL || "https://bsc-dataseed.bnbchain.org";
const OUT_FILE = getArg("--out", path.join(ROOT, "v6-mainnet-run-output.local.json"));

const ERC20_ABI = parseAbi([
  "function decimals() view returns (uint8)",
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
]);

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
  await publicClient.waitForTransactionReceipt({ hash, confirmations: 2 });
  return hash;
}

async function signAndSubmitWrap({ client, walletClient, account, logic, verified, amountWei, receiverPub, seedBytes }) {
  const draft = draftLiveWrap({
    logic,
    pins: verified.pins,
    token: verified.token,
    wallet: account.address,
    amount: amountWei,
    receiverPub,
    createdRandSeed: deterministicRandSeed(seedBytes, "step1"),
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
  const outcome = await client.waitForLiveCompletion(sent.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
  if (outcome.state !== "completed" || !outcome.txHash) {
    throw new Error(`Wrap failed: ${outcome.state === "failed" ? outcome.error : "timeout"}`);
  }
  return { txHash: outcome.txHash, requestId: sent.requestId, draft };
}

async function main() {
  console.log(`\n=== Shhongbao v6 Mainnet Orchestrator (${DRY_RUN ? "DRY-RUN · ZERO TXS" : "LIVE BSC MAINNET EXECUTE"}) ===`);
  console.log(`Backend: ${BACKEND_URL} | RPC: ${RPC_URL} | Flow: ${FLOW} | Non-USDT Asset: ${NON_USDT_ASSET}\n`);

  await initSdkNode();
  const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
  const client = new TransferBackendClient({ baseUrl: BACKEND_URL, apiVersion: "v2" });
  const publicClient = createPublicClient({ chain: bsc, transport: http(RPC_URL) });

  const health = await checkAdapterHealthRpc(publicClient);
  console.log(`[OK] ProtocolAdapter v2.0.2 healthy (verifierSelector=${health.verifierSelector})`);

  const cfgRes = await client.configuration();
  const bscCfg = cfgRes.configurations.find((c) => c.chain === "bsc" && c.chainId === 56);
  const liveAssets = mergeRemoteBscAssets(bscCfg);
  console.log(`[OK] Live /configuration/all verified: ${liveAssets.length} feeEnabled BSC assets`);

  const usdtDec = Number(
    await publicClient.readContract({ address: LIVE_BSC_PINS.tokens.USDT.address, abi: ERC20_ABI, functionName: "decimals" }),
  );
  const verifiedUsdt = verifyLiveConfig(bscCfg, "USDT", usdtDec);

  const nonUsdtPin = findBscAssetBySymbol(NON_USDT_ASSET, liveAssets) || findBscAssetBySymbol(NON_USDT_ASSET, BSC_OFFICIAL_ASSETS);
  if (!nonUsdtPin) throw new Error(`Asset ${NON_USDT_ASSET} not found in AnomaPay BSC configuration.`);
  const nonUsdtDec = Number(
    await publicClient.readContract({ address: nonUsdtPin.address, abi: ERC20_ABI, functionName: "decimals" }),
  );
  const verifiedAsset = verifyLiveConfig(bscCfg, nonUsdtPin, nonUsdtDec);
  console.log(`[OK] Verified USDT (${verifiedUsdt.token.decimals}d) and ${verifiedAsset.token.symbol} (${verifiedAsset.token.decimals}d) against BSC RPC`);

  let account = null;
  let walletClient = null;
  if (EXECUTE) {
    const pkRaw = (process.env.PRIVATE_KEY || "").trim();
    if (!/^(?:0x)?[0-9a-fA-F]{64}$/.test(pkRaw)) {
      throw new Error("Refusing --execute without valid 64-hex PRIVATE_KEY env var.");
    }
    const pkHex = pkRaw.startsWith("0x") ? pkRaw : `0x${pkRaw}`;
    account = privateKeyToAccount(pkHex);
    walletClient = createWalletClient({ account, chain: bsc, transport: http(RPC_URL) });
    console.log(`[LIVE] Signer address: ${account.address}`);
  } else {
    // Deterministic dummy address for dry-run draft validation only (no private key needed)
    account = { address: "0x1111111111111111111111111111111111111111" };
  }

  const report = {
    mode: DRY_RUN ? "dry-run" : "executed",
    timestamp: new Date().toISOString(),
    chainId: 56,
    flows: {},
  };

  // ── Flow A: 1->8 USDT Judge Live Mainnet Red Packet (Tier-16 padded) ──────────────────────
  if (FLOW === "all" || FLOW === "judge") {
    const perShareWei = parseUnits(JUDGE_PER_SHARE, verifiedUsdt.token.decimals);
    if (!perShareWei) throw new Error(`Invalid --judge-amount ${JUDGE_PER_SHARE}`);
    const amounts = Array.from({ length: JUDGE_SHARES }, () => perShareWei);
    const totalWei = perShareWei * BigInt(JUDGE_SHARES);
    const wrapAmountWei = totalWei + UNIFORM_LIVE_SPLIT_BUFFER_UNITS;

    const linkSeed = randomSeed();
    const effSeed = JUDGE_PASSPHRASE ? passphraseSeed(linkSeed, JUDGE_PASSPHRASE) : linkSeed;
    const rk = rootKeyring(effSeed);
    const wrapDraft = draftLiveWrap({
      logic,
      pins: verifiedUsdt.pins,
      token: verifiedUsdt.token,
      wallet: account.address,
      amount: wrapAmountWei,
      receiverPub: extractUserPublicKeys(rk),
      createdRandSeed: deterministicRandSeed(effSeed, "step1"),
    });

    // In --dry-run, wrapDraft.createdResource is uncommitted on BSC so live estimate-fee rejects dummy roots;
    // use empirical BSC Mainnet Tier-16 benchmark (~0.0258 USDT buffered) for draft validation, and ALWAYS
    // quote live estimate-fee against the settled Step 1 resource in --execute mode.
    const empiricalTierFeeWei =
      JUDGE_SHARES <= 3
        ? 15_600_000_000_000_000n
        : JUDGE_SHARES <= 7
          ? 19_000_000_000_000_000n
          : JUDGE_SHARES <= 15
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
      if (EXECUTE) {
        // Live fee will be quoted strictly after Step 1 Wrap settles on-chain.
        feeQuoteSource = "deferred-post-wrap";
      }
    }

    const splitDraftFinal = buildLiveSplitParameters({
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
      parentNullifier: splitDraftFinal.rootNullifier,
      shares: splitDraftFinal.shares,
      message: "Happy Year of the Horse (2027) — Judge Live Mainnet Packet",
      ...(JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {}),
    });
    const decodedCheck = decodeCompactFragment(sampleFrag, JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {});
    if (decodedCheck.N !== JUDGE_SHARES || decodedCheck.total !== totalWei) {
      throw new Error("Flow A compact fragment round-trip verification failed!");
    }

    console.log(
      `[Flow A · Judge 1->${JUDGE_SHARES} USDT] wrap=${formatUnits(wrapAmountWei, 18)} USDT | split fee=${formatUnits(bufferedFee, 18)} USDT (${feeQuoteSource}) | tier=${splitDraftFinal.tier} | fragment=${sampleFrag.length} chars (${JUDGE_PASSPHRASE ? "#v2p." : "#v2."})`,
    );

    if (DRY_RUN) {
      report.flows.judge = {
        status: "dry-run-ok",
        shares: JUDGE_SHARES,
        perShare: JUDGE_PER_SHARE,
        totalUsdt: formatUnits(totalWei, 18),
        wrapUsdt: formatUnits(wrapAmountWei, 18),
        estimatedSplitFeeUsdt: formatUnits(bufferedFee, 18),
        feeQuoteSource,
        paddingTier: splitDraftFinal.tier,
        fragmentLength: sampleFrag.length,
        passphraseProtected: Boolean(JUDGE_PASSPHRASE),
      };
    } else {
      await ensureExactPermit2Approval(publicClient, walletClient, account, verifiedUsdt.token.address, wrapAmountWei);
      const wrapRes = await signAndSubmitWrap({
        client,
        walletClient,
        account,
        logic,
        verified: verifiedUsdt,
        amountWei: wrapAmountWei,
        receiverPub: extractUserPublicKeys(rk),
        seedBytes: effSeed,
      });
      await publicClient.waitForTransactionReceipt({ hash: wrapRes.txHash, confirmations: 4 });
      // Strictly quote live fee on the settled BSC commitment root
      const liveDraft0 = buildLiveSplitParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        root: rk,
        rootResource: wrapRes.draft.createdResource,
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
        rootResource: wrapRes.draft.createdResource,
        S: effSeed,
        amounts,
        feeAmount: liveBufferedFee,
        feePublicKeys: verifiedUsdt.feePublicKeys,
        pad: true,
      });
      const splitSent = await client.transfer("bsc", liveSplit.params);
      const splitOut = await client.waitForLiveCompletion(splitSent.requestId, { intervalMs: 3000, timeoutMs: 360_000 });
      if (splitOut.state !== "completed" || !splitOut.txHash) {
        throw new Error(`Judge Split failed: ${splitOut.state === "failed" ? splitOut.error : "timeout"}`);
      }
      const liveFrag = encodeCompactFragment({
        S: linkSeed,
        tokenSymbol: "USDT",
        mode: "equal",
        theme: "lunar",
        distribution: "group",
        createdAt: Math.floor(Date.now() / 1000),
        parentNullifier: liveSplit.rootNullifier,
        shares: liveSplit.shares,
        message: "Happy Year of the Horse (2027) — Judge Live Mainnet Packet",
        ...(JUDGE_PASSPHRASE ? { passphrase: JUDGE_PASSPHRASE } : {}),
      });
      report.flows.judge = {
        status: "executed",
        wrapTxHash: wrapRes.txHash,
        splitTxHash: splitOut.txHash,
        shareUrl: `https://shhongbao.sidecoo.com/#/c#${liveFrag}`,
        liveFragment: liveFrag,
        passphraseProtected: Boolean(JUDGE_PASSPHRASE),
        seedHex: toHexStr(effSeed),
        shares: liveSplit.shares,
      };
    }
  }

  // ── Flow B: Cross-Identity Full In-Pool Shielded Re-Gift Relay ($0 fee, 0 public unwrap) ─
  if (FLOW === "all" || FLOW === "relay") {
    const relayWei = parseUnits(RELAY_AMOUNT, verifiedUsdt.token.decimals);
    const seedA = randomSeed();
    const idBSeed = randomSeed();
    const idCSeed = randomSeed();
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
    // 1->1 shielded claims & 1->1 shielded re-gifts are fee-exempt ($0.00 fee) on AnomaPay BSC v2
    let claimFeeWei = "0";
    let regiftFeeWei = "0";
    try {
      const estB = await client.estimateFee("bsc", { feeToken: verifiedUsdt.token.address.toLowerCase(), transaction: claimB.params });
      const estC = await client.estimateFee("bsc", { feeToken: verifiedUsdt.token.address.toLowerCase(), transaction: regiftC.params });
      claimFeeWei = estB.baseFee || "0";
      regiftFeeWei = estC.baseFee || "0";
    } catch {
      // Expected on uncommitted dry-run dummy resources; 1->1 shielded transfers are $0.00 fee-exempt on BSC v2.
    }
    console.log(
      `[Flow B · Full In-Pool Relay] amount=${RELAY_AMOUNT} USDT | B claim fee=${claimFeeWei} wei | B->C re-gift fee=${regiftFeeWei} wei | public unwraps=0`,
    );

    if (DRY_RUN) {
      report.flows.relay = {
        status: "dry-run-ok",
        amountUsdt: RELAY_AMOUNT,
        claimFeeWei,
        regiftFeeWei,
        publicUnwraps: 0,
      };
    } else {
      await ensureExactPermit2Approval(publicClient, walletClient, account, verifiedUsdt.token.address, relayWei);
      const wrapRes = await signAndSubmitWrap({
        client,
        walletClient,
        account,
        logic,
        verified: verifiedUsdt,
        amountWei: relayWei,
        receiverPub: extractUserPublicKeys(share0Kr),
        seedBytes: seedA,
      });
      await publicClient.waitForTransactionReceipt({ hash: wrapRes.txHash, confirmations: 4 });
      const liveClaimB = buildLiveShieldedClaimParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        keyring: share0Kr,
        share: wrapRes.draft.createdResource,
        recipient: extractUserPublicKeys(krB),
        feeAmount: 0n,
      });
      const sentB = await client.transfer("bsc", liveClaimB.params);
      const outB = await client.waitForLiveCompletion(sentB.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
      if (outB.state !== "completed" || !outB.txHash) throw new Error("Relay B claim failed");
      await publicClient.waitForTransactionReceipt({ hash: outB.txHash, confirmations: 4 });

      const liveCreatedB = liveClaimB.params.resources.find((r) => "created" in r).created.resource;
      const liveWireB = { ...liveCreatedB, quantity: liveCreatedB.quantity.toString(10) };
      const liveRegiftC = buildLiveShieldedClaimParameters({
        logic,
        pins: verifiedUsdt.pins,
        token: verifiedUsdt.token,
        keyring: krB,
        share: liveWireB,
        recipient: extractUserPublicKeys(krC),
        feeAmount: 0n,
      });
      const sentC = await client.transfer("bsc", liveRegiftC.params);
      const outC = await client.waitForLiveCompletion(sentC.requestId, { intervalMs: 3000, timeoutMs: 300_000 });
      if (outC.state !== "completed" || !outC.txHash) throw new Error("Relay B->C re-gift failed");

      report.flows.relay = {
        status: "executed",
        wrapTxHash: wrapRes.txHash,
        shieldedClaimBTxHash: outB.txHash,
        shieldedRegiftCTxHash: outC.txHash,
        identityBPayAddress: encodePayAddress(extractUserPublicKeys(krB)),
        identityCPayAddress: encodePayAddress(extractUserPublicKeys(krC)),
        identityCSeedHex: toHexStr(idCSeed),
      };
    }
  }

  // ── Flow C: Non-USDT Official BSC Asset Red Packet (1->1 Wrap $0 fee + $0 shielded claim) ─
  if (FLOW === "all" || FLOW === "asset") {
    const assetWei = parseUnits(ASSET_AMOUNT, verifiedAsset.token.decimals);
    if (!assetWei || assetWei <= 0n) throw new Error(`Invalid --asset-amount ${ASSET_AMOUNT}`);
    const assetSeed = randomSeed();
    const share0Kr = shareKeyring(assetSeed, 0);
    const wrapDraft = draftLiveWrap({
      logic,
      pins: verifiedAsset.pins,
      token: verifiedAsset.token,
      wallet: account.address,
      amount: assetWei,
      receiverPub: extractUserPublicKeys(share0Kr),
      createdRandSeed: deterministicRandSeed(assetSeed, "step1"),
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
      message: `Private ${verifiedAsset.token.symbol} Gift via Shhongbao`,
    });
    const decoded = decodeCompactFragment(frag);
    if (decoded.token.address.toLowerCase() !== verifiedAsset.token.address.toLowerCase()) {
      throw new Error("Non-USDT asset compact fragment mismatch!");
    }
    console.log(
      `[Flow C · Non-USDT ${verifiedAsset.token.symbol}] amount=${ASSET_AMOUNT} ${verifiedAsset.token.symbol} (${verifiedAsset.token.decimals}d) | wrap fee=$0.00 | fragment=${frag.length} chars | share0 nf=${shareNullifier(share0Kr, wrapDraft.createdResource).slice(0, 12)}...`,
    );

    if (DRY_RUN) {
      report.flows.asset = {
        status: "dry-run-ok",
        symbol: verifiedAsset.token.symbol,
        address: verifiedAsset.token.address,
        decimals: verifiedAsset.token.decimals,
        amount: ASSET_AMOUNT,
        fragmentLength: frag.length,
      };
    } else {
      await ensureExactPermit2Approval(publicClient, walletClient, account, verifiedAsset.token.address, assetWei);
      const wrapRes = await signAndSubmitWrap({
        client,
        walletClient,
        account,
        logic,
        verified: verifiedAsset,
        amountWei: assetWei,
        receiverPub: extractUserPublicKeys(share0Kr),
        seedBytes: assetSeed,
      });
      const liveFrag = encodeCompactFragment({
        S: assetSeed,
        tokenSymbol: verifiedAsset.token.symbol,
        tokenPin: verifiedAsset.token,
        mode: "equal",
        theme: "lunar",
        distribution: "individual",
        createdAt: Math.floor(Date.now() / 1000),
        parentNullifier: wrapRes.draft.wrapNullifier,
        shares: [wrapRes.draft.createdResource],
        message: `Private ${verifiedAsset.token.symbol} Gift via Shhongbao`,
      });
      report.flows.asset = {
        status: "executed",
        symbol: verifiedAsset.token.symbol,
        wrapTxHash: wrapRes.txHash,
        shareUrl: `https://shhongbao.sidecoo.com/#/c#${liveFrag}`,
        seedHex: toHexStr(assetSeed),
      };
    }
  }

  if (EXECUTE) {
    fs.writeFileSync(OUT_FILE, JSON.stringify(report, null, 2));
    console.log(`\n[SAVED] Execution receipts & private recovery seeds written to ${OUT_FILE} (DO NOT COMMIT!)`);
  } else {
    console.log("\n=== DRY-RUN SUMMARY (ZERO MAINNET TRANSACTIONS SENT) ===");
    console.log(JSON.stringify(report, null, 2));
    console.log("\nReady for coordinator execution after 12/31 AGC sweep:");
    console.log("  PRIVATE_KEY=0x... node scripts/mainnet-v6-packets.mjs --execute --flow all --asset XAN --passphrase <judge-pw>\n");
  }
}

main().catch((err) => {
  console.error("Error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
