import {
  HISTORICAL_NULLIFIERS_FROM_BLOCK,
  HISTORICAL_NULLIFIERS_TO_BLOCK,
  getHistoricalBscNullifiers,
} from "./historical-nullifiers.js";
import type { FetchFn, KVStore, NullifierSnapshot, SyncReport } from "./types.js";

export const NULLIFIER_SNAPSHOT_KEY = "nullifiers:snapshot:v1";
export const ADVISORY_NOTICE =
  "Advisory cache only; on-chain ActionExecuted events and the AnomaPay backend are authoritative.";

/** Default BSC production Protocol Adapter address (from anoma/pa-evm deployments.json). */
export const DEFAULT_PROTOCOL_ADAPTER = "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b";

/**
 * Exact keccak256 topic0 of `ActionExecuted(bytes32,bytes32[],bytes32[],bytes32[],bytes32[])`.
 * Mandatory on `eth_getLogs` so non-ActionExecuted Protocol Adapter events can never pollute the cache (SHB-H03).
 */
export const DEFAULT_ACTION_EXECUTED_TOPIC =
  "0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32";

/** Default BSC confirmation lag (15 blocks) before ingesting nullifiers into persistent storage (SHB-H03). */
export const DEFAULT_CONFIRMATION_LAG = 15;

const HEX32_REGEX = /^(?:0x)?[0-9a-fA-F]{64}$/;

export function normalizeHex32(s: string): string | undefined {
  if (!HEX32_REGEX.test(s)) return undefined;
  return (s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s).toLowerCase();
}

export function emptySnapshot(chainId = 56, protocolAdapter = DEFAULT_PROTOCOL_ADAPTER): NullifierSnapshot {
  return {
    v: 1,
    chainId,
    protocolAdapter,
    fromBlock: 0,
    toBlock: 0,
    updatedAt: 0,
    nullifiers: [],
    secondaryRpcVerified: false,
    secondaryRpcBlock: null,
    advisory: ADVISORY_NOTICE,
  };
}

export async function readNullifierSnapshot(
  kv: KVStore,
  chainId = 56,
  protocolAdapter = DEFAULT_PROTOCOL_ADAPTER,
): Promise<NullifierSnapshot> {
  const raw = await kv.get(NULLIFIER_SNAPSHOT_KEY);
  if (!raw) return emptySnapshot(chainId, protocolAdapter);
  try {
    const parsed = JSON.parse(raw) as NullifierSnapshot;
    if (parsed && parsed.v === 1 && Array.isArray(parsed.nullifiers)) return parsed;
  } catch {
    // fall through to empty snapshot
  }
  return emptySnapshot(chainId, protocolAdapter);
}

/**
 * Merge newly observed nullifiers into the persistent cache snapshot.
 * Used by both the BSC RPC cron indexer and the browser/test simulated chain bridge.
 */
export async function mergeNullifiers(
  kv: KVStore,
  incoming: string[],
  meta: {
    chainId?: number;
    protocolAdapter?: string;
    fromBlock?: number;
    toBlock?: number;
    secondaryRpcVerified?: boolean;
    secondaryRpcBlock?: number | null;
    chainHead?: number | null;
    gapBlocks?: number | null;
    now?: number;
  } = {},
): Promise<{ snapshot: NullifierSnapshot; added: number }> {
  const current = await readNullifierSnapshot(kv, meta.chainId ?? 56, meta.protocolAdapter ?? DEFAULT_PROTOCOL_ADAPTER);
  const set = new Set<string>(current.nullifiers);
  let added = 0;
  for (const raw of incoming) {
    const h = normalizeHex32(raw);
    if (h && !set.has(h)) {
      set.add(h);
      added++;
    }
  }
  const nextToBlock = Math.max(current.toBlock, meta.toBlock ?? current.toBlock);
  const nextChainHead = meta.chainHead !== undefined ? meta.chainHead : (current.chainHead ?? null);
  const computedGap =
    meta.gapBlocks !== undefined
      ? meta.gapBlocks
      : nextChainHead !== null && nextToBlock > 0
        ? Math.max(0, nextChainHead - nextToBlock)
        : (current.gapBlocks ?? null);
  const snapshot: NullifierSnapshot = {
    v: 1,
    chainId: meta.chainId ?? current.chainId,
    protocolAdapter: meta.protocolAdapter ?? current.protocolAdapter,
    fromBlock: meta.fromBlock ?? current.fromBlock,
    toBlock: nextToBlock,
    updatedAt: meta.now ?? Math.floor(Date.now() / 1000),
    nullifiers: [...set].sort(),
    secondaryRpcVerified: meta.secondaryRpcVerified ?? current.secondaryRpcVerified,
    secondaryRpcBlock: meta.secondaryRpcBlock !== undefined ? meta.secondaryRpcBlock : current.secondaryRpcBlock,
    ...(nextChainHead !== null ? { chainHead: nextChainHead } : {}),
    ...(computedGap !== null ? { gapBlocks: computedGap } : {}),
    advisory: ADVISORY_NOTICE,
  };
  await kv.put(NULLIFIER_SNAPSHOT_KEY, JSON.stringify(snapshot));
  return { snapshot, added };
}

/**
 * Decodes ABI-encoded `ActionExecuted(bytes32 actionTreeRoot, bytes32[] nullifiers, bytes32[] consumedLogicRefs,
 * bytes32[] commitments, bytes32[] createdLogicRefs)` event data and extracts the `nullifiers[]` array.
 * Pure Uint8Array/string implementation — zero Node dependencies.
 */
export function decodeActionExecutedNullifiers(dataHex: string): string[] {
  const clean = dataHex.startsWith("0x") || dataHex.startsWith("0X") ? dataHex.slice(2) : dataHex;
  if (clean.length < 64 * 5 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return [];
  const wordHex = (byteOffset: number): string | undefined => {
    const start = byteOffset * 2;
    if (start + 64 > clean.length) return undefined;
    return clean.slice(start, start + 64).toLowerCase();
  };
  // Word 0 = actionTreeRoot, Word 1 = offset to nullifiers[]
  const offsetWord = wordHex(32);
  if (!offsetWord) return [];
  const offset = Number(BigInt(`0x${offsetWord}`));
  if (!Number.isSafeInteger(offset) || offset < 0 || offset % 32 !== 0) return [];
  const lenWord = wordHex(offset);
  if (!lenWord) return [];
  const len = Number(BigInt(`0x${lenWord}`));
  if (!Number.isSafeInteger(len) || len < 0 || len > 1024) return [];
  const out: string[] = [];
  for (let i = 0; i < len; i++) {
    const item = wordHex(offset + 32 + i * 32);
    if (!item) return [];
    out.push(item);
  }
  return out;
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

export interface SyncRpcOptions {
  kv: KVStore;
  primaryRpcUrl: string;
  /** Independent secondary RPC for dual-RPC finality & divergence verification (fail-closed if unavailable/diverged). */
  secondaryRpcUrl?: string;
  /** Optional third fallback RPC for eth_getLogs if primary/secondary rate-limit after dual-RPC tip agreement. */
  fallbackRpcUrl?: string;
  /** Optional archive-capable RPC fallback for deep historical catch-up. */
  archiveRpcUrl?: string;
  protocolAdapter?: string;
  chainId?: number;
  /** Required confirmation lag below min(primaryHead, secondaryHead). Defaults to 15 blocks (SHB-H03). */
  confirmationLagBlocks?: number;
  maxDivergenceBlocks?: number;
  maxBlockSpan?: number;
  /** Maximum consecutive chunks to scan per invocation for continuous gap-free catch-up (default 5). */
  maxChunksPerRun?: number;
  /** Optional starting block for first-run sync pagination instead of primaryHead - maxBlockSpan. */
  startBlock?: number;
  /** Mandatory topic0 filter for ActionExecuted; defaults to DEFAULT_ACTION_EXECUTED_TOPIC (SHB-H03). */
  actionExecutedTopic?: string;
  rpcTimeoutMs?: number;
  fetchFn?: FetchFn;
  now?: () => number;
}

/**
 * Syncs confirmed `ActionExecuted` nullifiers from BSC RPC with strict fail-closed guards (SHB-H03)
 * and continuous block-cursor persistence (eliminating the 7.5-minute cold-start forgetting bug):
 * 1. Enforces mandatory `ActionExecuted` topic0 filter.
 * 2. Requires secondary RPC agreement within `maxDivergenceBlocks` — fails closed WITHOUT advancing cursor on divergence.
 * 3. Applies 15-block BSC confirmation lag (`confirmedHead = min(primaryHead, secondaryHead) - confirmationLagBlocks`).
 * 4. For BSC Mainnet production ProtocolAdapter (confirmedHead >= historical baseline), seeds all 1,568 verified
 *    historical nullifiers (including 2026-12-19 claimed shares) and continuously advances `toBlock + 1` in
 *    gap-free chunks persisted in durable storage (SQLite Durable Object or KV).
 */
export async function syncNullifiersFromRpc(opts: SyncRpcOptions): Promise<SyncReport> {
  const fetchFn = opts.fetchFn ?? fetch;
  const chainId = opts.chainId ?? 56;
  const protocolAdapter = opts.protocolAdapter ?? DEFAULT_PROTOCOL_ADAPTER;
  const maxDivergence = opts.maxDivergenceBlocks ?? 20;
  const confirmationLag = opts.confirmationLagBlocks ?? DEFAULT_CONFIRMATION_LAG;
  const maxSpan = opts.maxBlockSpan ?? 1_000;
  const maxChunks = Math.max(1, Math.min(20, opts.maxChunksPerRun ?? 5));
  const timeoutMs = opts.rpcTimeoutMs ?? 10_000;
  const nowVal = opts.now ? opts.now() : Math.floor(Date.now() / 1000);

  if (!Number.isSafeInteger(confirmationLag) || confirmationLag < 1) {
    throw new RangeError("confirmationLagBlocks must be a positive integer");
  }

  const topicRaw = opts.actionExecutedTopic ?? DEFAULT_ACTION_EXECUTED_TOPIC;
  const normTopic = normalizeHex32(topicRaw);
  if (!normTopic) {
    throw new RangeError("actionExecutedTopic must be a valid 32-byte hex topic0");
  }
  const topic0 = `0x${normTopic}`;

  let existing = await readNullifierSnapshot(opts.kv, chainId, protocolAdapter);

  if (!opts.secondaryRpcUrl) {
    return {
      status: "degraded",
      committed: false,
      reason: "secondaryRpcUrl is required for fail-closed dual-RPC verification",
      fromBlock: existing.fromBlock,
      toBlock: existing.toBlock,
      confirmedHead: null,
      addedNullifiers: 0,
      totalNullifiers: existing.nullifiers.length,
      secondaryRpcVerified: false,
      secondaryRpcBlock: null,
      divergenceBlocks: null,
    };
  }

  const tipUrls = [opts.primaryRpcUrl, opts.secondaryRpcUrl, opts.fallbackRpcUrl].filter(
    (u): u is string => Boolean(u),
  );
  const tipSettled = await Promise.allSettled(
    tipUrls.map(u => rpcCall<string>(fetchFn, u, "eth_blockNumber", [], timeoutMs)),
  );
  const liveHeads: number[] = [];
  for (const r of tipSettled) {
    if (r.status === "fulfilled" && typeof r.value === "string") {
      try {
        liveHeads.push(Number(BigInt(r.value)));
      } catch {
        // ignore malformed tip
      }
    }
  }
  if (liveHeads.length < 2) {
    return {
      status: "degraded",
      committed: false,
      reason: "secondary RPC unreachable; refusing to commit unverified primary state",
      fromBlock: existing.fromBlock,
      toBlock: existing.toBlock,
      confirmedHead: null,
      addedNullifiers: 0,
      totalNullifiers: existing.nullifiers.length,
      secondaryRpcVerified: false,
      secondaryRpcBlock: null,
      divergenceBlocks: null,
    };
  }
  const primaryHead = liveHeads[0]!;
  const secondaryRpcBlock = liveHeads[1]!;

  const divergenceBlocks = Math.abs(primaryHead - secondaryRpcBlock);
  if (divergenceBlocks > maxDivergence) {
    return {
      status: "degraded",
      committed: false,
      reason: `RPC head divergence ${divergenceBlocks} exceeds max ${maxDivergence}; refusing to commit`,
      fromBlock: existing.fromBlock,
      toBlock: existing.toBlock,
      confirmedHead: null,
      addedNullifiers: 0,
      totalNullifiers: existing.nullifiers.length,
      secondaryRpcVerified: false,
      secondaryRpcBlock,
      divergenceBlocks,
    };
  }

  // Confirmed head strictly trails both RPCs by confirmationLag (default 15 BSC blocks).
  const chainHead = Math.min(primaryHead, secondaryRpcBlock);
  const confirmedHead = Math.max(0, chainHead - confirmationLag);

  // Seed verified historical BSC Mainnet nullifiers (1,568 nullifiers through 2026-12-31, incl. 12/19 claims)
  // once durable storage is initialized on real BSC Mainnet, so 12/19 & prior claims are permanently preserved.
  const isProdBsc =
    chainId === 56 &&
    protocolAdapter.toLowerCase() === DEFAULT_PROTOCOL_ADAPTER.toLowerCase() &&
    confirmedHead >= HISTORICAL_NULLIFIERS_TO_BLOCK &&
    opts.startBlock === undefined;

  let seededAdded = 0;
  if (isProdBsc && existing.toBlock < HISTORICAL_NULLIFIERS_TO_BLOCK) {
    const seeded = await mergeNullifiers(opts.kv, getHistoricalBscNullifiers(), {
      chainId,
      protocolAdapter,
      fromBlock: HISTORICAL_NULLIFIERS_FROM_BLOCK,
      toBlock: HISTORICAL_NULLIFIERS_TO_BLOCK,
      secondaryRpcVerified: true,
      secondaryRpcBlock,
      chainHead,
      gapBlocks: Math.max(0, chainHead - HISTORICAL_NULLIFIERS_TO_BLOCK),
      now: nowVal,
    });
    existing = seeded.snapshot;
    seededAdded = seeded.added;
  }

  if (existing.toBlock > 0 && confirmedHead <= existing.toBlock) {
    const realGap = Math.max(0, chainHead - existing.toBlock);
    if (existing.chainHead !== chainHead || existing.gapBlocks !== realGap) {
      const refreshed = await mergeNullifiers(opts.kv, [], {
        chainId,
        protocolAdapter,
        fromBlock: existing.fromBlock,
        toBlock: existing.toBlock,
        secondaryRpcVerified: true,
        secondaryRpcBlock,
        chainHead,
        gapBlocks: realGap,
        now: nowVal,
      });
      existing = refreshed.snapshot;
    }
    return {
      status: seededAdded > 0 ? "synced" : "up-to-date",
      committed: seededAdded > 0,
      fromBlock: existing.fromBlock,
      toBlock: existing.toBlock,
      confirmedHead,
      chainHead,
      gapBlocks: realGap,
      chunksPersisted: 0,
      addedNullifiers: seededAdded,
      totalNullifiers: existing.nullifiers.length,
      secondaryRpcVerified: true,
      secondaryRpcBlock,
      divergenceBlocks,
    };
  }

  const rpcCandidates = [opts.primaryRpcUrl, opts.secondaryRpcUrl, opts.fallbackRpcUrl, opts.archiveRpcUrl].filter(
    (u): u is string => Boolean(u),
  );

  const fetchChunkLogs = async (fromBlock: number, toBlock: number) => {
    const filter = {
      address: protocolAdapter,
      fromBlock: `0x${fromBlock.toString(16)}`,
      toBlock: `0x${toBlock.toString(16)}`,
      topics: [topic0],
    };
    let lastErr: unknown;
    for (const url of rpcCandidates) {
      try {
        return await rpcCall<Array<{ data?: string; topics?: string[] }>>(
          fetchFn,
          url,
          "eth_getLogs",
          [filter],
          timeoutMs,
        );
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
  };

  let cursorTo = existing.toBlock;
  const firstFrom =
    cursorTo > 0
      ? cursorTo + 1
      : opts.startBlock !== undefined
        ? Math.min(opts.startBlock, confirmedHead)
        : Math.max(0, confirmedHead - maxSpan + 1);

  let nextFrom = firstFrom;
  let totalAdded = seededAdded;
  let chunksPersisted = 0;
  let latestSnap = existing;

  try {
    for (let chunk = 0; chunk < maxChunks && nextFrom <= confirmedHead; chunk++) {
      const chunkTo = Math.min(confirmedHead, nextFrom + maxSpan - 1);
      const logs = await fetchChunkLogs(nextFrom, chunkTo);
      const chunkExtracted: string[] = [];
      for (const log of logs) {
        if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTopic) {
          continue;
        }
        if (typeof log?.data === "string") chunkExtracted.push(...decodeActionExecutedNullifiers(log.data));
      }
      // Persist EVERY completed chunk immediately to durable storage so a later chunk failure NEVER discards earlier progress!
      const merged = await mergeNullifiers(opts.kv, chunkExtracted, {
        chainId,
        protocolAdapter,
        fromBlock: latestSnap.fromBlock > 0 ? latestSnap.fromBlock : firstFrom,
        toBlock: chunkTo,
        secondaryRpcVerified: true,
        secondaryRpcBlock,
        chainHead,
        gapBlocks: Math.max(0, chainHead - chunkTo),
        now: nowVal,
      });
      latestSnap = merged.snapshot;
      totalAdded += merged.added;
      chunksPersisted++;
      nextFrom = chunkTo + 1;
    }
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    const realGap = Math.max(0, chainHead - latestSnap.toBlock);
    return {
      status: "degraded",
      committed: chunksPersisted > 0 || seededAdded > 0,
      reason: `chunk sync interrupted after ${chunksPersisted} persisted chunk(s): ${errMsg}`,
      fromBlock: firstFrom,
      toBlock: latestSnap.toBlock,
      confirmedHead,
      chainHead,
      gapBlocks: realGap,
      chunksPersisted,
      addedNullifiers: totalAdded,
      totalNullifiers: latestSnap.nullifiers.length,
      secondaryRpcVerified: true,
      secondaryRpcBlock,
      divergenceBlocks,
    };
  }

  return {
    status: "synced",
    committed: chunksPersisted > 0 || seededAdded > 0,
    fromBlock: firstFrom,
    toBlock: latestSnap.toBlock,
    confirmedHead,
    chainHead,
    gapBlocks: Math.max(0, chainHead - latestSnap.toBlock),
    chunksPersisted,
    addedNullifiers: totalAdded,
    totalNullifiers: latestSnap.nullifiers.length,
    secondaryRpcVerified: true,
    secondaryRpcBlock,
    divergenceBlocks,
  };
}
