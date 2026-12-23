import { DEFAULT_CONFIRMATION_LAG, normalizeHex32 } from "./nullifiers.js";
import type { AnonymityBucketCount, AnonymityStatsSnapshot, FetchFn, KVStore } from "./types.js";

export const ANONYMITY_STATS_KEY = "anonymity:stats:v1";
export const ANONYMITY_CACHE_CONTROL = "public, max-age=60";
export const ANONYMITY_REFRESH_INTERVAL_SEC = 60;

/** Production AnomaPay ERC-20 Forwarder on BSC Mainnet (chainId 56). */
export const DEFAULT_FORWARDER = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607";
export const DEFAULT_BSC_USDT = "0x55d398326f99059ff775485246999027b3197955";
export const DEFAULT_BSC_USDC = "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d";
/** Exact keccak256 topic0 of ERC-20 `Transfer(address,address,uint256)`. */
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const ONE_TOKEN_18 = 10n ** 18n;
const WRAP_BUFFER_18 = 50_000_000_000_000_000n; // 0.05 USDT/USDC uniform wrap buffer

const STANDARD_BUCKETS: readonly { bucket: string; wei: bigint }[] = [
  { bucket: "0.50", wei: 500_000_000_000_000_000n },
  { bucket: "1.00", wei: 1n * ONE_TOKEN_18 },
  { bucket: "2.00", wei: 2n * ONE_TOKEN_18 },
  { bucket: "5.00", wei: 5n * ONE_TOKEN_18 },
  { bucket: "10.00", wei: 10n * ONE_TOKEN_18 },
  { bucket: "20.00", wei: 20n * ONE_TOKEN_18 },
];

function padAddressTopic(addr: string): string {
  const clean = addr.trim().replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new RangeError(`invalid EVM address for Forwarder topic: ${addr}`);
  }
  return `0x${clean.padStart(64, "0")}`;
}

/** Parses ERC-20 `Transfer` uint256 value from log data; never inspects or retains sender/receiver addresses. */
export function decodeErc20TransferAmount(dataHex: string): bigint | undefined {
  const norm = normalizeHex32(dataHex);
  if (!norm) return undefined;
  return BigInt(`0x${norm}`);
}

export function classifyForwarderBucket(amountWei: bigint): string | null {
  if (amountWei <= 0n) return null;
  for (const b of STANDARD_BUCKETS) {
    if (amountWei === b.wei || amountWei === b.wei + WRAP_BUFFER_18) {
      return b.bucket;
    }
  }
  return null;
}

function pickCrowded(buckets: readonly AnonymityBucketCount[]): { bucket: string | null; k: number } {
  let best: { bucket: string | null; k: number } = { bucket: null, k: 0 };
  for (const b of buckets) {
    if (b.k > best.k) best = { bucket: b.bucket, k: b.k };
  }
  return best;
}

/**
 * Fail-closed unavailable response when dual-RPC sync is unconfigured, offline, or diverged.
 * Contains ZERO fabricated counts and ZERO user addresses.
 */
export function buildFallbackAnonymityStats(
  opts: { chainId?: number; forwarder?: string; now?: number; reason?: string } = {},
): AnonymityStatsSnapshot {
  const buckets: AnonymityBucketCount[] = STANDARD_BUCKETS.map(b => ({
    bucket: b.bucket,
    amountWei: b.wei.toString(10),
    wrapCount: 0,
    unwrapCount: 0,
    k: 0,
  }));
  return {
    v: 1,
    chainId: opts.chainId ?? 56,
    forwarder: opts.forwarder ?? DEFAULT_FORWARDER,
    windowBlocks: 1000,
    fromBlock: 0,
    toBlock: 0,
    updatedAt: opts.now ?? Math.floor(Date.now() / 1000),
    source: "unavailable",
    degraded: true,
    addressFree: true,
    totalEvents: 0,
    totalWraps: 0,
    totalUnwraps: 0,
    nonStandardEvents: 0,
    mostCrowdedBucket: null,
    mostCrowdedK: 0,
    buckets,
    note: opts.reason
      ? `Live Forwarder histogram unavailable (fail-closed: ${opts.reason}); zero fabricated counts and zero user addresses.`
      : "Live Forwarder histogram unavailable (fail-closed); zero fabricated counts and zero user addresses.",
  };
}

export async function readCachedAnonymityStats(kv: KVStore): Promise<AnonymityStatsSnapshot | null> {
  const raw = await kv.get(ANONYMITY_STATS_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as AnonymityStatsSnapshot;
    if (parsed && parsed.v === 1 && parsed.addressFree === true && Array.isArray(parsed.buckets)) {
      return parsed;
    }
  } catch {
    // ignore corrupt cache entry
  }
  return null;
}

async function rpcCall<T>(
  fetchFn: FetchFn,
  rpcUrl: string,
  method: string,
  params: unknown[],
  timeoutMs: number,
): Promise<T> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "shhongbao-worker/3.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: ac.signal,
    });
    if (!res.ok) throw new Error(`RPC ${method} failed with HTTP ${res.status}`);
    const payload = (await res.json()) as { result?: T; error?: { message?: string } };
    if (payload.error) throw new Error(`RPC ${method} error: ${payload.error.message ?? "unknown"}`);
    if (payload.result === undefined) throw new Error(`RPC ${method} returned no result`);
    return payload.result;
  } finally {
    clearTimeout(timer);
  }
}

export interface SyncAnonymityStatsOptions {
  kv: KVStore;
  primaryRpcUrl?: string;
  secondaryRpcUrl?: string;
  chainId?: number;
  forwarder?: string;
  tokenAddresses?: readonly string[];
  windowBlocks?: number;
  confirmationLagBlocks?: number;
  maxDivergenceBlocks?: number;
  rpcTimeoutMs?: number;
  fetchFn?: FetchFn;
  now?: () => number;
}

/**
 * Computes an address-free amount histogram of public `anomapay-erc20-forwarder` ERC-20 wrap/unwrap transfers
 * over the trailing confirmed BSC window (dual-RPC tip-height agreement + primary eth_getLogs).
 * Fails closed to `source: "unavailable", degraded: true` with zero fabricated counts on RPC failure/divergence.
 */
export async function syncForwarderAnonymityStats(opts: SyncAnonymityStatsOptions): Promise<AnonymityStatsSnapshot> {
  const fetchFn = opts.fetchFn ?? fetch;
  const chainId = opts.chainId ?? 56;
  const forwarder = opts.forwarder ?? DEFAULT_FORWARDER;
  const tokens = opts.tokenAddresses ?? [DEFAULT_BSC_USDT, DEFAULT_BSC_USDC];
  const windowBlocks = Math.max(10, Math.min(5000, opts.windowBlocks ?? 1000));
  const confirmationLag = opts.confirmationLagBlocks ?? DEFAULT_CONFIRMATION_LAG;
  const maxDivergence = opts.maxDivergenceBlocks ?? 20;
  const timeoutMs = opts.rpcTimeoutMs ?? 8_000;
  const now = opts.now ? opts.now() : Math.floor(Date.now() / 1000);

  const fallbackWith = async (reason: string): Promise<AnonymityStatsSnapshot> => {
    const cached = await readCachedAnonymityStats(opts.kv);
    if (cached && cached.source === "live-rpc") {
      return {
        ...cached,
        source: "unavailable",
        degraded: true,
        note: `Stale cached histogram degraded (fail-closed: ${reason}); zero user addresses.`,
      };
    }
    return buildFallbackAnonymityStats({ chainId, forwarder, now, reason });
  };

  if (!opts.primaryRpcUrl || !opts.secondaryRpcUrl) {
    return fallbackWith("dual RPC endpoints not configured");
  }

  let primaryHead: number;
  let secondaryHead: number;
  try {
    const [pHex, sHex] = await Promise.all([
      rpcCall<string>(fetchFn, opts.primaryRpcUrl, "eth_blockNumber", [], timeoutMs),
      rpcCall<string>(fetchFn, opts.secondaryRpcUrl, "eth_blockNumber", [], timeoutMs),
    ]);
    primaryHead = Number(BigInt(pHex));
    secondaryHead = Number(BigInt(sHex));
  } catch {
    return fallbackWith("RPC tip unreachable");
  }

  const divergence = Math.abs(primaryHead - secondaryHead);
  if (divergence > maxDivergence) {
    return fallbackWith(`RPC tip divergence ${divergence} > ${maxDivergence}`);
  }

  const confirmedHead = Math.max(0, Math.min(primaryHead, secondaryHead) - confirmationLag);
  const fromBlock = Math.max(0, confirmedHead - windowBlocks + 1);
  const fromHex = `0x${fromBlock.toString(16)}`;
  const toHex = `0x${confirmedHead.toString(16)}`;
  const paddedForwarder = padAddressTopic(forwarder);

  const wrapCounts = new Map<string, number>();
  const unwrapCounts = new Map<string, number>();
  let totalWraps = 0;
  let totalUnwraps = 0;
  let nonStandardEvents = 0;

  try {
    const [wrapLogs, unwrapLogs] = await Promise.all([
      rpcCall<Array<{ data?: string; topics?: string[] }>>(
        fetchFn,
        opts.primaryRpcUrl,
        "eth_getLogs",
        [{ address: [...tokens], fromBlock: fromHex, toBlock: toHex, topics: [ERC20_TRANSFER_TOPIC, null, paddedForwarder] }],
        timeoutMs,
      ),
      rpcCall<Array<{ data?: string; topics?: string[] }>>(
        fetchFn,
        opts.primaryRpcUrl,
        "eth_getLogs",
        [{ address: [...tokens], fromBlock: fromHex, toBlock: toHex, topics: [ERC20_TRANSFER_TOPIC, paddedForwarder, null] }],
        timeoutMs,
      ),
    ]);

    const normTransferTopic = normalizeHex32(ERC20_TRANSFER_TOPIC);
    for (const log of wrapLogs) {
      if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
        continue;
      }
      const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
      if (amt === undefined || amt <= 0n) continue;
      totalWraps++;
      const bucket = classifyForwarderBucket(amt);
      if (bucket) wrapCounts.set(bucket, (wrapCounts.get(bucket) ?? 0) + 1);
      else nonStandardEvents++;
    }

    for (const log of unwrapLogs) {
      if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
        continue;
      }
      const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
      if (amt === undefined || amt <= 0n) continue;
      totalUnwraps++;
      const bucket = classifyForwarderBucket(amt);
      if (bucket) unwrapCounts.set(bucket, (unwrapCounts.get(bucket) ?? 0) + 1);
      else nonStandardEvents++;
    }
  } catch {
    return fallbackWith("Forwarder eth_getLogs query failed");
  }

  const buckets: AnonymityBucketCount[] = STANDARD_BUCKETS.map(b => {
    const wrapCount = wrapCounts.get(b.bucket) ?? 0;
    const unwrapCount = unwrapCounts.get(b.bucket) ?? 0;
    return {
      bucket: b.bucket,
      amountWei: b.wei.toString(10),
      wrapCount,
      unwrapCount,
      k: wrapCount + unwrapCount,
    };
  });

  const crowded = pickCrowded(buckets);
  const snapshot: AnonymityStatsSnapshot = {
    v: 1,
    chainId,
    forwarder,
    windowBlocks,
    fromBlock,
    toBlock: confirmedHead,
    updatedAt: now,
    source: "live-rpc",
    degraded: false,
    addressFree: true,
    totalEvents: totalWraps + totalUnwraps,
    totalWraps,
    totalUnwraps,
    nonStandardEvents,
    mostCrowdedBucket: crowded.bucket,
    mostCrowdedK: crowded.k,
    buckets,
    note: "Address-free aggregate histogram of public anomapay-erc20-forwarder USDT/USDC transfers (dual-RPC tip agreement + primary eth_getLogs); zero user addresses stored or returned.",
  };

  await opts.kv.put(ANONYMITY_STATS_KEY, JSON.stringify(snapshot), { expirationTtl: 3600 });
  return snapshot;
}
