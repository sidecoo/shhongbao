import {
  ACTION_EXECUTED_TOPIC,
  BSC_OFFICIAL_ASSETS,
  ERC20_TRANSFER_TOPIC,
  LIVE_BSC_PINS,
  decodeActionExecutedLogData,
  findBscAssetByAddress,
  formatUnits,
} from "@anomapay/core";

/** Public BSC baseline contract (AgcRedPackets) measured in THREAT-MODEL.md §4. */
export const AGC_REDPACKETS_CONTRACT = "0x23cede0f38e39924b215092710d95a6e1c9e7dfe";
const AGC_PACKET_CREATED_TOPIC = "0xd0cfb6ff45a37325b1c71d80e3659367b2c18b5231124e831cbf61c47b536f7e";
const AGC_PACKET_CLAIMED_TOPIC = "0x4844c31a216dcc10f3d1ced6094a1fb621b0fa96ad1efa81db68d8b809b78a87";

export type TxPrivacyVerdict = "shielded-anomapay" | "anomapay-edge" | "public-transfer";

export interface TxPrivacyInspection {
  txHash: string;
  blockNumber: number;
  status: "success" | "reverted";
  verdict: TxPrivacyVerdict;
  headline: string;
  summary: string;
  actionExecutedCount: number;
  nullifierCount: number;
  commitmentCount: number;
  publicErc20TransferCount: number;
  exposedRecipientCount: number;
  forwarderDirection: "none" | "wrap-in" | "unwrap-out" | "both";
  tokenSummary: string | null;
  /** Decoded public red-packet event context when inspecting a public AgcRedPackets tx. */
  publicRedPacketContext?: {
    kind: "claim" | "create";
    packetId: number;
    claimerOrCreator: string;
    totalSharesOrRemaining: number;
  };
}

interface RpcReceiptLog {
  address?: string;
  topics?: string[];
  data?: string;
}

interface RpcReceipt {
  status?: string;
  blockNumber?: string;
  from?: string;
  to?: string;
  logs?: RpcReceiptLog[];
}

function readWordUint(dataHex: string, wordIndex: number): number | null {
  const clean = dataHex.replace(/^0x/i, "");
  const start = wordIndex * 64;
  if (start + 64 > clean.length || !/^[0-9a-fA-F]+$/.test(clean.slice(start, start + 64))) return null;
  const v = Number(BigInt(`0x${clean.slice(start, start + 64)}`));
  return Number.isSafeInteger(v) ? v : null;
}

/**
 * Classifies a BSC Mainnet transaction receipt by real on-chain privacy exposure:
 * - `shielded-anomapay`: ProtocolAdapter ActionExecuted with ZERO public ERC-20 transfers -> 0 recipient addresses exposed.
 * - `anomapay-edge`: ProtocolAdapter + Forwarder Wrap (public entry) or Unwrap (public exit).
 * - `public-transfer`: Standard public BSC tx / public red packet exposing addresses and amounts in plaintext logs.
 *   Properly distinguishes public red-packet creation (funds deposited to contract, 0 claimers yet) from
 *   public red-packet claims (claimer EOA + exact payout amount exposed on-chain).
 */
export function classifyBscReceiptPrivacy(txHash: string, receipt: RpcReceipt): TxPrivacyInspection {
  const blockNumber = receipt.blockNumber ? Number(BigInt(receipt.blockNumber)) : 0;
  const status = receipt.status === "0x1" ? "success" : "reverted";
  const pa = LIVE_BSC_PINS.protocolAdapter.toLowerCase();
  const fwd = LIVE_BSC_PINS.forwarder.toLowerCase();

  let actionExecutedCount = 0;
  let nullifierCount = 0;
  let commitmentCount = 0;
  let publicErc20TransferCount = 0;
  let wrapEvents = 0;
  let unwrapEvents = 0;
  const exposedRecipients = new Set<string>();
  const tokenNotes: string[] = [];
  let publicRedPacketContext: TxPrivacyInspection["publicRedPacketContext"];

  for (const log of receipt.logs ?? []) {
    const addr = (log.address ?? "").toLowerCase();
    const t0 = (log.topics?.[0] ?? "").toLowerCase();
    if (addr === pa && t0 === ACTION_EXECUTED_TOPIC && typeof log.data === "string") {
      actionExecutedCount++;
      const decoded = decodeActionExecutedLogData(log.data);
      if (decoded) {
        nullifierCount += decoded.nullifiers.length;
        commitmentCount += decoded.commitments.length;
      }
    }
    if (addr === AGC_REDPACKETS_CONTRACT && t0 === AGC_PACKET_CLAIMED_TOPIC && Array.isArray(log.topics) && log.topics.length >= 3) {
      const packetId = Number(BigInt(log.topics[1] ?? "0x0"));
      const claimer = `0x${(log.topics[2] ?? "").slice(-40).toLowerCase()}`;
      const remaining = typeof log.data === "string" ? (readWordUint(log.data, 1) ?? 0) : 0;
      publicRedPacketContext = { kind: "claim", packetId, claimerOrCreator: claimer, totalSharesOrRemaining: remaining };
      exposedRecipients.add(claimer);
    }
    if (addr === AGC_REDPACKETS_CONTRACT && t0 === AGC_PACKET_CREATED_TOPIC && Array.isArray(log.topics) && log.topics.length >= 3) {
      const packetId = Number(BigInt(log.topics[1] ?? "0x0"));
      const creator = `0x${(log.topics[2] ?? "").slice(-40).toLowerCase()}`;
      const totalShares = typeof log.data === "string" ? (readWordUint(log.data, 1) ?? 0) : 0;
      publicRedPacketContext = { kind: "create", packetId, claimerOrCreator: creator, totalSharesOrRemaining: totalShares };
    }
    if (t0 === ERC20_TRANSFER_TOPIC && Array.isArray(log.topics) && log.topics.length >= 3) {
      publicErc20TransferCount++;
      const from = `0x${(log.topics[1] ?? "").slice(-40).toLowerCase()}`;
      const to = `0x${(log.topics[2] ?? "").slice(-40).toLowerCase()}`;
      if (to === fwd) {
        wrapEvents++;
      } else if (from === fwd) {
        unwrapEvents++;
        exposedRecipients.add(to);
      } else if (to !== AGC_REDPACKETS_CONTRACT) {
        // Do not miscount funding transfer to the AgcRedPackets escrow contract as a human recipient
        exposedRecipients.add(to);
      }
      if (typeof log.data === "string" && /^0x[0-9a-fA-F]{64}$/.test(log.data)) {
        const asset = findBscAssetByAddress(addr, BSC_OFFICIAL_ASSETS);
        if (asset && tokenNotes.length < 3) {
          tokenNotes.push(`${formatUnits(BigInt(log.data), asset.decimals)} ${asset.symbol}`);
        } else if (addr === "0x63dea5acdbe1f27c968907d08610a5f0a0284ba6" && tokenNotes.length < 3) {
          tokenNotes.push(`${formatUnits(BigInt(log.data), 18, { minFractionDigits: 2, maxFractionDigits: 2 })} AGC`);
        }
      }
    }
  }

  const forwarderDirection: TxPrivacyInspection["forwarderDirection"] =
    wrapEvents > 0 && unwrapEvents > 0
      ? "both"
      : wrapEvents > 0
        ? "wrap-in"
        : unwrapEvents > 0
          ? "unwrap-out"
          : "none";

  if (actionExecutedCount > 0 && publicErc20TransferCount === 0) {
    return {
      txHash: txHash.toLowerCase(),
      blockNumber,
      status,
      verdict: "shielded-anomapay",
      headline: "Verified Shielded AnomaPay Transaction (0 Recipient Addresses Exposed)",
      summary: `Confirmed ProtocolAdapter v2.0.2 ActionExecuted (${nullifierCount} nullifier${nullifierCount === 1 ? "" : "s"}, ${commitmentCount} commitment${commitmentCount === 1 ? "" : "s"}) with zero public ERC-20 transfers. BscScan cannot see recipients or per-share amounts.`,
      actionExecutedCount,
      nullifierCount,
      commitmentCount,
      publicErc20TransferCount: 0,
      exposedRecipientCount: 0,
      forwarderDirection: "none",
      tokenSummary: null,
    };
  }

  if (actionExecutedCount > 0) {
    const dirLabel =
      forwarderDirection === "wrap-in"
        ? "Pool Entry (Permit2 Wrap)"
        : forwarderDirection === "unwrap-out"
          ? "Pool Exit (Gasless Unwrap)"
          : "Pool Entry + Exit";
    return {
      txHash: txHash.toLowerCase(),
      blockNumber,
      status,
      verdict: "anomapay-edge",
      headline: `AnomaPay ${dirLabel} — Public Edge Transfer Detected`,
      summary:
        forwarderDirection === "wrap-in"
          ? `Confirmed AnomaPay ProtocolAdapter entry (${commitmentCount} shielded output${commitmentCount === 1 ? "" : "s"}). The deposit amount enters publicly via Forwarder while downstream split/claims stay shielded.`
          : `Confirmed AnomaPay ProtocolAdapter exit to ${exposedRecipients.size} public 0x address(es). Staying inside AnomaPay Pay Addresses avoids this public exit.`,
      actionExecutedCount,
      nullifierCount,
      commitmentCount,
      publicErc20TransferCount,
      exposedRecipientCount: exposedRecipients.size,
      forwarderDirection,
      tokenSummary: tokenNotes.length > 0 ? tokenNotes.join(", ") : null,
    };
  }

  if (publicRedPacketContext?.kind === "claim") {
    const shortClaimer = `${publicRedPacketContext.claimerOrCreator.slice(0, 10)}…${publicRedPacketContext.claimerOrCreator.slice(-6)}`;
    return {
      txHash: txHash.toLowerCase(),
      blockNumber,
      status,
      verdict: "public-transfer",
      headline: `Public Red Packet Claim (AgcRedPackets #${publicRedPacketContext.packetId} · 1/1 Claimer Exposed)`,
      summary: `Public claim transaction by ${shortClaimer} (paid own BNB gas) exposing recipient address, exact share payout${tokenNotes[0] ? ` (${tokenNotes[0]})` : ""}, and packet #${publicRedPacketContext.packetId} linkage (${publicRedPacketContext.totalSharesOrRemaining} public shares remaining) — compare 1/1 (100%) exposed here vs. 0/1 (0%) on Shhongbao's shielded claim.`,
      actionExecutedCount: 0,
      nullifierCount: 0,
      commitmentCount: 0,
      publicErc20TransferCount,
      exposedRecipientCount: exposedRecipients.size,
      forwarderDirection: "none",
      tokenSummary: tokenNotes.length > 0 ? tokenNotes.join(", ") : null,
      publicRedPacketContext,
    };
  }

  if (publicRedPacketContext?.kind === "create") {
    const shortCreator = `${publicRedPacketContext.claimerOrCreator.slice(0, 10)}…${publicRedPacketContext.claimerOrCreator.slice(-6)}`;
    return {
      txHash: txHash.toLowerCase(),
      blockNumber,
      status,
      verdict: "public-transfer",
      headline: `Public Red Packet Creation (AgcRedPackets #${publicRedPacketContext.packetId} · ${publicRedPacketContext.totalSharesOrRemaining.toLocaleString()} Plaintext Shares)`,
      summary: `Creation deposit by ${shortCreator} to escrow contract ${AGC_REDPACKETS_CONTRACT.slice(0, 10)}… (0 claimers in this funding tx itself; exact share count ${publicRedPacketContext.totalSharesOrRemaining.toLocaleString()} and total amount are public on-chain, and each subsequent claim tx publicly exposes its claimer EOA).`,
      actionExecutedCount: 0,
      nullifierCount: 0,
      commitmentCount: 0,
      publicErc20TransferCount,
      exposedRecipientCount: 0,
      forwarderDirection: "none",
      tokenSummary: tokenNotes.length > 0 ? tokenNotes.join(", ") : null,
      publicRedPacketContext,
    };
  }

  return {
    txHash: txHash.toLowerCase(),
    blockNumber,
    status,
    verdict: "public-transfer",
    headline: "Fully Public BSC Transaction (Not Shielded)",
    summary:
      publicErc20TransferCount > 0
        ? `No AnomaPay ProtocolAdapter events found. Detected ${publicErc20TransferCount} plaintext ERC-20 Transfer log(s) exposing ${exposedRecipients.size} recipient address(es) and exact amounts on BscScan.`
        : "No AnomaPay ProtocolAdapter ActionExecuted events found. All calldata, addresses, and state transitions are public on BscScan.",
    actionExecutedCount: 0,
    nullifierCount: 0,
    commitmentCount: 0,
    publicErc20TransferCount,
    exposedRecipientCount: exposedRecipients.size,
    forwarderDirection: "none",
    tokenSummary: tokenNotes.length > 0 ? tokenNotes.join(", ") : null,
  };
}

/** Fetches a live BSC Mainnet transaction receipt and classifies its on-chain privacy exposure. */
export async function inspectBscTxPrivacy(
  txHashRaw: string,
  rpcUrls: readonly string[] = LIVE_BSC_PINS.publicRpcUrls,
  fetchFn: typeof fetch = fetch,
): Promise<TxPrivacyInspection> {
  const txHash = txHashRaw.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error("Enter a valid 66-character BSC transaction hash starting with 0x.");
  }

  let lastErr: unknown;
  for (const rpcUrl of rpcUrls) {
    try {
      const res = await fetchFn(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] }),
      });
      if (!res.ok) throw new Error(`BSC RPC HTTP ${res.status}`);
      const payload = (await res.json()) as { result?: RpcReceipt | null; error?: { message?: string } };
      if (payload.error) throw new Error(payload.error.message ?? "RPC error");
      if (!payload.result) throw new Error("Transaction receipt not found on BSC Mainnet (check hash or wait for confirmation).");
      return classifyBscReceiptPrivacy(txHash, payload.result);
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(lastErr instanceof Error ? lastErr.message : "Unable to reach BSC Mainnet RPC.");
}
