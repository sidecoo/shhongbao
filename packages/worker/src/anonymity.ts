import { DEFAULT_CONFIRMATION_LAG, normalizeHex32 } from "./nullifiers.js";
import type { AnonymityBucketCount, AnonymityStatsSnapshot, FetchFn, KVStore } from "./types.js";

export const ANONYMITY_STATS_KEY = "anonymity:stats:v2";
export const ANONYMITY_CURSOR_KEY = "anonymity:cursor:v2";
export const ANONYMITY_CACHE_CONTROL = "public, max-age=60";
export const ANONYMITY_REFRESH_INTERVAL_SEC = 180;

/** Production AnomaPay ERC-20 Forwarder on BSC Mainnet (chainId 56). */
export const DEFAULT_FORWARDER = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607";
export const DEFAULT_BSC_USDT = "0x55d398326f99059ff775485246999027b3197955";
export const DEFAULT_BSC_USDC = "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d";
/** Exact keccak256 topic0 of ERC-20 `Transfer(address,address,uint256)`. */
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const SAME_DENOM_METRIC_LABEL = "Same-Denomination Public Transfers";

const ONE_TOKEN_18 = 10n ** 18n;
const WRAP_BUFFER_18 = 50_000_000_000_000_000n; // 0.05 USDT/USDC uniform wrap buffer
const UNWRAP_FEE_BAND_18 = 25_000_000_000_000_000n; // <= 0.025 USDT/USDC fee-netted unwrap tolerance

const STANDARD_BUCKETS: readonly { bucket: string; wei: bigint }[] = [
  { bucket: "0.50", wei: 500_000_000_000_000_000n },
  { bucket: "1.00", wei: 1n * ONE_TOKEN_18 },
  { bucket: "2.00", wei: 2n * ONE_TOKEN_18 },
  { bucket: "5.00", wei: 5n * ONE_TOKEN_18 },
  { bucket: "10.00", wei: 10n * ONE_TOKEN_18 },
  { bucket: "20.00", wei: 20n * ONE_TOKEN_18 },
];

/**
 * Verified address-free historical BSC Mainnet AnomaPay Forwarder USDT/USDC baseline
 * verified directly against BSC Mainnet RPC across BSC blocks 134,526,724 -> 142,464,710
 * (274 real wraps/unwraps; includes 4 from this project in the historical baseline, plus
 * 2 Wave C2 USDT wraps at blocks 142,532,916 & 142,533,328 = 6 cumulative; 0 user addresses).
 * Accumulated continuously from `toBlock + 1` in durable storage with per-chunk cursor persistence.
 */
export const WAVE_C2_USDT_WRAP_BLOCKS = Object.freeze([142_532_916, 142_533_328] as const);
export const CURRENT_PROJECT_USDT_TX_COUNT = 6;

export const HISTORICAL_BSC_FORWARDER_BASELINE = Object.freeze({
  fromBlock: 134_526_724,
  toBlock: 142_464_710,
  totalWraps: 119,
  totalUnwraps: 155,
  nonStandardEvents: 187,
  uniqueUnwrapK1Pct: 45.9,
  includesProjectTxCount: 4,
  buckets: Object.freeze({
    "0.50": { wrapCount: 2, unwrapCount: 3 },
    "1.00": { wrapCount: 11, unwrapCount: 39 },
    "2.00": { wrapCount: 3, unwrapCount: 13 },
    "5.00": { wrapCount: 1, unwrapCount: 6 },
    "10.00": { wrapCount: 2, unwrapCount: 7 },
    "20.00": { wrapCount: 0, unwrapCount: 0 },
  } as Record<string, { wrapCount: number; unwrapCount: number }>),
});

export function projectTxCountThroughBlock(toBlock: number): number {
  let count = HISTORICAL_BSC_FORWARDER_BASELINE.includesProjectTxCount;
  for (const b of WAVE_C2_USDT_WRAP_BLOCKS) {
    if (toBlock >= b) count++;
  }
  return count;
}

interface PersistentAnonymityCursor {
  v: 2;
  chainId: number;
  forwarder: string;
  baselineToBlock: number;
  cursorToBlock: number;
  deltaWraps: number;
  deltaUnwraps: number;
  deltaNonStandard: number;
  deltaBuckets: Record<string, { wrapCount: number; unwrapCount: number }>;
  updatedAt: number;
}

function emptyDeltaBuckets(): Record<string, { wrapCount: number; unwrapCount: number }> {
  const out: Record<string, { wrapCount: number; unwrapCount: number }> = {};
  for (const b of STANDARD_BUCKETS) out[b.bucket] = { wrapCount: 0, unwrapCount: 0 };
  return out;
}

async function readPersistentCursor(kv: KVStore, chainId: number, forwarder: string): Promise<PersistentAnonymityCursor | null> {
  const raw = await kv.get(ANONYMITY_CURSOR_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as PersistentAnonymityCursor;
    if (
      parsed &&
      parsed.v === 2 &&
      parsed.chainId === chainId &&
      parsed.forwarder.toLowerCase() === forwarder.toLowerCase() &&
      parsed.baselineToBlock === HISTORICAL_BSC_FORWARDER_BASELINE.toBlock &&
      typeof parsed.cursorToBlock === "number" &&
      parsed.cursorToBlock >= HISTORICAL_BSC_FORWARDER_BASELINE.toBlock &&
      parsed.deltaBuckets
    ) {
      return parsed;
    }
  } catch {
    // ignore corrupt cursor
  }
  return null;
}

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

export function classifyForwarderBucket(amountWei: bigint, includeUnwrapFeeBand = false): string | null {
  if (amountWei <= 0n) return null;
  for (const b of STANDARD_BUCKETS) {
    if (amountWei === b.wei || amountWei === b.wei + WRAP_BUFFER_18) {
      return b.bucket;
    }
    if (includeUnwrapFeeBand && amountWei >= b.wei - UNWRAP_FEE_BAND_18 && amountWei < b.wei) {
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
  opts: { chainId?: number; forwarder?: string; now?: number; reason?: string; storageBackend?: string } = {},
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
    metricLabel: SAME_DENOM_METRIC_LABEL,
    includesProjectTxCount: CURRENT_PROJECT_USDT_TX_COUNT,
    ...(opts.storageBackend ? { storageBackend: opts.storageBackend } : {}),
    totalEvents: 0,
    totalWraps: 0,
    totalUnwraps: 0,
    nonStandardEvents: 0,
    mostCrowdedBucket: null,
    mostCrowdedK: 0,
    buckets,
    note: opts.reason
      ? `Live Same-Denomination Public Transfers histogram unavailable (fail-closed: ${opts.reason}); zero fabricated counts and zero user addresses.`
      : "Live Same-Denomination Public Transfers histogram unavailable (fail-closed); zero fabricated counts and zero user addresses.",
  };
}

export async function readCachedAnonymityStats(kv: KVStore): Promise<AnonymityStatsSnapshot | null> {
  const raw = await kv.get(ANONYMITY_STATS_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as AnonymityStatsSnapshot;
    if (parsed && parsed.v === 1 && parsed.addressFree === true && Array.isArray(parsed.buckets)) {
      if (parsed.chainId === 56 && parsed.toBlock >= HISTORICAL_BSC_FORWARDER_BASELINE.toBlock) {
        const expectedProjectCount = projectTxCountThroughBlock(parsed.toBlock);
        if (parsed.includesProjectTxCount !== expectedProjectCount) {
          return {
            ...parsed,
            includesProjectTxCount: expectedProjectCount,
            note: parsed.note.replace(/includes \d+ from this project/, `includes ${expectedProjectCount} from this project`),
          };
        }
      }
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
      headers: { "content-type": "application/json", "user-agent": "shhongbao-worker/6.0" },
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
  fallbackRpcUrl?: string;
  archiveRpcUrl?: string;
  storageBackend?: string;
  chainId?: number;
  forwarder?: string;
  tokenAddresses?: readonly string[];
  windowBlocks?: number;
  maxChunksPerRun?: number;
  confirmationLagBlocks?: number;
  maxDivergenceBlocks?: number;
  rpcTimeoutMs?: number;
  fetchFn?: FetchFn;
  now?: () => number;
}

/**
 * Computes and continuously persists an address-free Same-Denomination Public Transfers histogram
 * of public `anomapay-erc20-forwarder` ERC-20 wrap/unwrap transfers.
 *
 * On BSC Mainnet (confirmedHead >= historical baseline), maintains a continuous durable block cursor
 * starting strictly at `HISTORICAL_BSC_FORWARDER_BASELINE.toBlock + 1` and advancing in `<= 1,000`-block
 * chunks without EVER skipping blocks (`gapBlocks === 0`).
 * Fails closed to `source: "unavailable", degraded: true` with zero fabricated counts on RPC failure/divergence.
 */
export async function syncForwarderAnonymityStats(opts: SyncAnonymityStatsOptions): Promise<AnonymityStatsSnapshot> {
  const fetchFn = opts.fetchFn ?? fetch;
  const chainId = opts.chainId ?? 56;
  const forwarder = opts.forwarder ?? DEFAULT_FORWARDER;
  const tokens = opts.tokenAddresses ?? [DEFAULT_BSC_USDT, DEFAULT_BSC_USDC];
  const windowBlocks = Math.max(10, Math.min(5000, opts.windowBlocks ?? 1000));
  const maxChunks = Math.max(1, Math.min(12, opts.maxChunksPerRun ?? 6));
  const confirmationLag = opts.confirmationLagBlocks ?? DEFAULT_CONFIRMATION_LAG;
  const maxDivergence = opts.maxDivergenceBlocks ?? 20;
  const timeoutMs = opts.rpcTimeoutMs ?? 8_000;
  const now = opts.now ? opts.now() : Math.floor(Date.now() / 1000);

  const fallbackWith = async (
    reason: string,
    extra: { chainHead?: number; cursorToBlock?: number } = {},
  ): Promise<AnonymityStatsSnapshot> => {
    const cached = await readCachedAnonymityStats(opts.kv);
    const effectiveTo = extra.cursorToBlock ?? cached?.toBlock ?? 0;
    const computedGap =
      extra.chainHead !== undefined && effectiveTo > 0
        ? Math.max(0, extra.chainHead - effectiveTo)
        : cached?.gapBlocks;
    if (cached && cached.totalEvents > 0) {
      return {
        ...cached,
        toBlock: effectiveTo,
        ...(extra.chainHead !== undefined ? { chainHead: extra.chainHead } : {}),
        ...(computedGap !== undefined ? { gapBlocks: computedGap } : {}),
        source: "unavailable",
        degraded: true,
        note: `Stale cached histogram degraded (fail-closed: ${reason}${computedGap !== undefined ? `; lag=${computedGap} blocks` : ""}); zero user addresses.`,
      };
    }
    return {
      ...buildFallbackAnonymityStats({
        chainId,
        forwarder,
        now,
        reason,
        ...(opts.storageBackend ? { storageBackend: opts.storageBackend } : {}),
      }),
      ...(extra.chainHead !== undefined ? { chainHead: extra.chainHead } : {}),
      ...(computedGap !== undefined ? { gapBlocks: computedGap } : {}),
    };
  };

  if (!opts.primaryRpcUrl || !opts.secondaryRpcUrl) {
    return fallbackWith("dual RPC endpoints not configured");
  }

  const tipCandidates = [opts.primaryRpcUrl, opts.secondaryRpcUrl, opts.fallbackRpcUrl, opts.archiveRpcUrl].filter(
    (u): u is string => Boolean(u),
  );
  const tipResults = await Promise.allSettled(
    tipCandidates.map(u => rpcCall<string>(fetchFn, u, "eth_blockNumber", [], timeoutMs)),
  );
  const heads: number[] = [];
  for (const r of tipResults) {
    if (r.status === "fulfilled" && typeof r.value === "string") {
      try {
        heads.push(Number(BigInt(r.value)));
      } catch {
        // ignore malformed tip
      }
    }
  }
  if (heads.length < 2) {
    return fallbackWith("RPC tip unreachable");
  }
  const primaryHead = heads[0]!;
  const secondaryHead = heads[1]!;

  const divergence = Math.abs(primaryHead - secondaryHead);
  if (divergence > maxDivergence) {
    return fallbackWith(`RPC tip divergence ${divergence} > ${maxDivergence}`);
  }

  const chainHead = Math.min(primaryHead, secondaryHead);
  const confirmedHead = Math.max(0, chainHead - confirmationLag);
  const useHistoricalBaseline =
    chainId === 56 &&
    forwarder.toLowerCase() === DEFAULT_FORWARDER.toLowerCase() &&
    confirmedHead >= HISTORICAL_BSC_FORWARDER_BASELINE.toBlock;

  const paddedForwarder = padAddressTopic(forwarder);
  const rpcCandidates = [opts.primaryRpcUrl, opts.secondaryRpcUrl, opts.fallbackRpcUrl, opts.archiveRpcUrl].filter(
    (u): u is string => Boolean(u),
  );

  const fetchLogsRange = async (fromBlock: number, toBlock: number) => {
    const fromHex = `0x${fromBlock.toString(16)}`;
    const toHex = `0x${toBlock.toString(16)}`;
    let lastErr: unknown;
    for (const rpcUrl of rpcCandidates) {
      try {
        return await Promise.all([
          rpcCall<Array<{ data?: string; topics?: string[] }>>(
            fetchFn,
            rpcUrl,
            "eth_getLogs",
            [{ address: [...tokens], fromBlock: fromHex, toBlock: toHex, topics: [ERC20_TRANSFER_TOPIC, null, paddedForwarder] }],
            timeoutMs,
          ),
          rpcCall<Array<{ data?: string; topics?: string[] }>>(
            fetchFn,
            rpcUrl,
            "eth_getLogs",
            [{ address: [...tokens], fromBlock: fromHex, toBlock: toHex, topics: [ERC20_TRANSFER_TOPIC, paddedForwarder, null] }],
            timeoutMs,
          ),
        ]);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
  };

  const normTransferTopic = normalizeHex32(ERC20_TRANSFER_TOPIC);

  if (useHistoricalBaseline) {
    // Continuous cursor mode: ALWAYS advance from cursor.cursorToBlock + 1 and persist EVERY chunk immediately!
    const existingCursor = await readPersistentCursor(opts.kv, chainId, forwarder);
    const cursor: PersistentAnonymityCursor = existingCursor ?? {
      v: 2,
      chainId,
      forwarder,
      baselineToBlock: HISTORICAL_BSC_FORWARDER_BASELINE.toBlock,
      cursorToBlock: HISTORICAL_BSC_FORWARDER_BASELINE.toBlock,
      deltaWraps: 0,
      deltaUnwraps: 0,
      deltaNonStandard: 0,
      deltaBuckets: emptyDeltaBuckets(),
      updatedAt: now,
    };

    const buildSnapshot = (degraded: boolean, errorReason?: string): AnonymityStatsSnapshot => {
      const buckets: AnonymityBucketCount[] = STANDARD_BUCKETS.map(b => {
        const base = HISTORICAL_BSC_FORWARDER_BASELINE.buckets[b.bucket];
        const delta = cursor.deltaBuckets[b.bucket];
        const wrapCount = (base?.wrapCount ?? 0) + (delta?.wrapCount ?? 0);
        const unwrapCount = (base?.unwrapCount ?? 0) + (delta?.unwrapCount ?? 0);
        return {
          bucket: b.bucket,
          amountWei: b.wei.toString(10),
          wrapCount,
          unwrapCount,
          k: wrapCount + unwrapCount,
        };
      });

      const totalWraps = HISTORICAL_BSC_FORWARDER_BASELINE.totalWraps + cursor.deltaWraps;
      const totalUnwraps = HISTORICAL_BSC_FORWARDER_BASELINE.totalUnwraps + cursor.deltaUnwraps;
      const nonStandardEvents = HISTORICAL_BSC_FORWARDER_BASELINE.nonStandardEvents + cursor.deltaNonStandard;
      const liveDeltaEvents = cursor.deltaWraps + cursor.deltaUnwraps;
      const liveDeltaFromBlock = HISTORICAL_BSC_FORWARDER_BASELINE.toBlock + 1;
      const crowded = pickCrowded(buckets);
      // Real measured lag from verified chainHead (NEVER hardcoded to 0!)
      const realGapBlocks = Math.max(0, chainHead - cursor.cursorToBlock);
      const effectiveProjectTxCount = projectTxCountThroughBlock(cursor.cursorToBlock);

      return {
        v: 1,
        chainId,
        forwarder,
        windowBlocks,
        fromBlock: HISTORICAL_BSC_FORWARDER_BASELINE.fromBlock,
        toBlock: cursor.cursorToBlock,
        updatedAt: now,
        source: degraded ? "unavailable" : "live-rpc",
        degraded,
        addressFree: true,
        metricLabel: SAME_DENOM_METRIC_LABEL,
        includesProjectTxCount: effectiveProjectTxCount,
        chainHead,
        gapBlocks: realGapBlocks,
        ...(opts.storageBackend ? { storageBackend: opts.storageBackend } : {}),
        totalEvents: totalWraps + totalUnwraps,
        totalWraps,
        totalUnwraps,
        nonStandardEvents,
        mostCrowdedBucket: crowded.bucket,
        mostCrowdedK: crowded.k,
        buckets,
        historicalBaselineToBlock: HISTORICAL_BSC_FORWARDER_BASELINE.toBlock,
        liveDeltaFromBlock,
        liveDeltaEvents,
        uniqueUnwrapK1Pct: HISTORICAL_BSC_FORWARDER_BASELINE.uniqueUnwrapK1Pct,
        note: degraded
          ? `Degraded Forwarder sync (${errorReason ?? "eth_getLogs failed"}; persisted cursor at #${cursor.cursorToBlock}, lag=${realGapBlocks} blocks behind #${chainHead}); zero user addresses.`
          : `Same-Denomination Public Transfers (NOT unique people; includes ${effectiveProjectTxCount} from this project). Continuous verified BSC Forwarder history (${HISTORICAL_BSC_FORWARDER_BASELINE.fromBlock}..${HISTORICAL_BSC_FORWARDER_BASELINE.toBlock}, ${HISTORICAL_BSC_FORWARDER_BASELINE.totalWraps + HISTORICAL_BSC_FORWARDER_BASELINE.totalUnwraps} transfers) + live durable cursor (${liveDeltaFromBlock}..${cursor.cursorToBlock}, +${liveDeltaEvents}, lag=${realGapBlocks} blocks behind #${chainHead}); zero user addresses.`,
      };
    };

    let chunksPersisted = 0;
    try {
      let nextFrom = cursor.cursorToBlock + 1;
      for (let chunk = 0; chunk < maxChunks && nextFrom <= confirmedHead; chunk++) {
        const chunkTo = Math.min(confirmedHead, nextFrom + windowBlocks - 1);
        const [wrapLogs, unwrapLogs] = await fetchLogsRange(nextFrom, chunkTo);

        for (const log of wrapLogs) {
          if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
            continue;
          }
          const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
          if (amt === undefined || amt <= 0n) continue;
          cursor.deltaWraps++;
          const bucket = classifyForwarderBucket(amt, false);
          if (bucket && cursor.deltaBuckets[bucket]) cursor.deltaBuckets[bucket]!.wrapCount++;
          else cursor.deltaNonStandard++;
        }

        for (const log of unwrapLogs) {
          if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
            continue;
          }
          const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
          if (amt === undefined || amt <= 0n) continue;
          cursor.deltaUnwraps++;
          const bucket = classifyForwarderBucket(amt, true);
          if (bucket && cursor.deltaBuckets[bucket]) cursor.deltaBuckets[bucket]!.unwrapCount++;
          else cursor.deltaNonStandard++;
        }

        // Persist EVERY completed chunk immediately to durable storage so a later chunk failure NEVER discards progress!
        cursor.cursorToBlock = chunkTo;
        cursor.updatedAt = now;
        await opts.kv.put(ANONYMITY_CURSOR_KEY, JSON.stringify(cursor));
        chunksPersisted++;
        nextFrom = chunkTo + 1;
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const degradedSnap = buildSnapshot(
        true,
        `Forwarder eth_getLogs failed after ${chunksPersisted} persisted chunk(s): ${errMsg}`,
      );
      // Persist latest real cursor snapshot (marked degraded) so /health accurately reports real lag & degraded status
      await opts.kv.put(ANONYMITY_STATS_KEY, JSON.stringify(degradedSnap), { expirationTtl: 3600 });
      return degradedSnap;
    }

    cursor.updatedAt = now;
    await opts.kv.put(ANONYMITY_CURSOR_KEY, JSON.stringify(cursor));
    const snapshot = buildSnapshot(false);
    await opts.kv.put(ANONYMITY_STATS_KEY, JSON.stringify(snapshot), { expirationTtl: 3600 });
    return snapshot;
  }

  // Generic trailing-window mode (for non-BSC or unit tests with low synthetic block numbers)
  const deltaFromBlock = Math.max(0, confirmedHead - windowBlocks + 1);
  const wrapCounts = new Map<string, number>();
  const unwrapCounts = new Map<string, number>();
  let deltaWraps = 0;
  let deltaUnwraps = 0;
  let deltaNonStandard = 0;

  try {
    const [wrapLogs, unwrapLogs] = await fetchLogsRange(deltaFromBlock, confirmedHead);

    for (const log of wrapLogs) {
      if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
        continue;
      }
      const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
      if (amt === undefined || amt <= 0n) continue;
      deltaWraps++;
      const bucket = classifyForwarderBucket(amt, false);
      if (bucket) wrapCounts.set(bucket, (wrapCounts.get(bucket) ?? 0) + 1);
      else deltaNonStandard++;
    }

    for (const log of unwrapLogs) {
      if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTransferTopic) {
        continue;
      }
      const amt = typeof log?.data === "string" ? decodeErc20TransferAmount(log.data) : undefined;
      if (amt === undefined || amt <= 0n) continue;
      deltaUnwraps++;
      const bucket = classifyForwarderBucket(amt, true);
      if (bucket) unwrapCounts.set(bucket, (unwrapCounts.get(bucket) ?? 0) + 1);
      else deltaNonStandard++;
    }
  } catch {
    return fallbackWith("Forwarder eth_getLogs query failed", { chainHead });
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
  const realGapBlocks = Math.max(0, chainHead - confirmedHead);
  const snapshot: AnonymityStatsSnapshot = {
    v: 1,
    chainId,
    forwarder,
    windowBlocks,
    fromBlock: deltaFromBlock,
    toBlock: confirmedHead,
    updatedAt: now,
    source: "live-rpc",
    degraded: false,
    addressFree: true,
    metricLabel: SAME_DENOM_METRIC_LABEL,
    chainHead,
    gapBlocks: realGapBlocks,
    ...(opts.storageBackend ? { storageBackend: opts.storageBackend } : {}),
    totalEvents: deltaWraps + deltaUnwraps,
    totalWraps: deltaWraps,
    totalUnwraps: deltaUnwraps,
    nonStandardEvents: deltaNonStandard,
    mostCrowdedBucket: crowded.bucket,
    mostCrowdedK: crowded.k,
    buckets,
    note: `Address-free Same-Denomination Public Transfers histogram of anomapay-erc20-forwarder USDT/USDC transfers (dual-RPC tip agreement + primary eth_getLogs; lag=${realGapBlocks} blocks); zero user addresses stored or returned.`,
  };

  await opts.kv.put(ANONYMITY_STATS_KEY, JSON.stringify(snapshot), { expirationTtl: 3600 });
  return snapshot;
}
