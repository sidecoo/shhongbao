import {
  BSC_OFFICIAL_ASSETS,
  ERC20_TRANSFER_TOPIC,
  LIVE_BSC_PINS,
  findBscAssetByAddress,
  formatUnits,
} from "@anomapay/core";

const ACTION_EXECUTED_TOPIC = "0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32";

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
}

function decodeActionCounts(dataHex: string): { nullifiers: number; commitments: number } {
  const clean = dataHex.replace(/^0x/i, "");
  if (clean.length < 64 * 5 || !/^[0-9a-fA-F]+$/.test(clean)) return { nullifiers: 0, commitments: 0 };
  const word = (byteOffset: number): number => {
    const start = byteOffset * 2;
    if (start + 64 > clean.length) return 0;
    const v = Number(BigInt(`0x${clean.slice(start, start + 64)}`));
    return Number.isSafeInteger(v) ? v : 0;
  };
  const nfOff = word(32);
  const cmOff = word(96);
  const nfs = nfOff >= 160 && nfOff % 32 === 0 ? Math.min(256, word(nfOff)) : 0;
  const cms = cmOff >= 160 && cmOff % 32 === 0 ? Math.min(256, word(cmOff)) : 0;
  return { nullifiers: nfs, commitments: cms };
}

interface RpcReceiptLog {
  address?: string;
  topics?: string[];
  data?: string;
}

interface RpcReceipt {
  status?: string;
  blockNumber?: string;
  to?: string;
  logs?: RpcReceiptLog[];
}

/**
 * Classifies a BSC Mainnet transaction receipt by real on-chain privacy exposure:
 * - `shielded-anomapay`: ProtocolAdapter ActionExecuted with ZERO public ERC-20 transfers -> 0 recipient addresses exposed.
 * - `anomapay-edge`: ProtocolAdapter + Forwarder Wrap (public entry) or Unwrap (public exit).
 * - `public-transfer`: Standard public BSC tx / public red packet exposing addresses and amounts in plaintext logs.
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

  for (const log of receipt.logs ?? []) {
    const addr = (log.address ?? "").toLowerCase();
    const t0 = (log.topics?.[0] ?? "").toLowerCase();
    if (addr === pa && t0 === ACTION_EXECUTED_TOPIC && typeof log.data === "string") {
      actionExecutedCount++;
      const c = decodeActionCounts(log.data);
      nullifierCount += c.nullifiers;
      commitmentCount += c.commitments;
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
      } else {
        exposedRecipients.add(to);
      }
      if (typeof log.data === "string" && /^0x[0-9a-fA-F]{64}$/.test(log.data)) {
        const asset = findBscAssetByAddress(addr, BSC_OFFICIAL_ASSETS);
        if (asset && tokenNotes.length < 3) {
          tokenNotes.push(`${formatUnits(BigInt(log.data), asset.decimals)} ${asset.symbol}`);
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
