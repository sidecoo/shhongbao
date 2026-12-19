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

/** Default BSC confirmation lag (15 blocks) before ingesting nullifiers into append-only KV (SHB-H03). */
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
 * Merge newly observed nullifiers into the KV cache snapshot.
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
  const snapshot: NullifierSnapshot = {
    v: 1,
    chainId: meta.chainId ?? current.chainId,
    protocolAdapter: meta.protocolAdapter ?? current.protocolAdapter,
    fromBlock: meta.fromBlock ?? current.fromBlock,
    toBlock: Math.max(current.toBlock, meta.toBlock ?? current.toBlock),
    updatedAt: meta.now ?? Math.floor(Date.now() / 1000),
    nullifiers: [...set].sort(),
    secondaryRpcVerified: meta.secondaryRpcVerified ?? current.secondaryRpcVerified,
    secondaryRpcBlock: meta.secondaryRpcBlock !== undefined ? meta.secondaryRpcBlock : current.secondaryRpcBlock,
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
      headers: { "content-type": "application/json", "user-agent": "shhongbao-worker/2.0" },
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
  protocolAdapter?: string;
  chainId?: number;
  /** Required confirmation lag below min(primaryHead, secondaryHead). Defaults to 15 blocks (SHB-H03). */
  confirmationLagBlocks?: number;
  maxDivergenceBlocks?: number;
  maxBlockSpan?: number;
  /** Optional starting block for first-run sync pagination instead of primaryHead - maxBlockSpan. */
  startBlock?: number;
  /** Mandatory topic0 filter for ActionExecuted; defaults to DEFAULT_ACTION_EXECUTED_TOPIC (SHB-H03). */
  actionExecutedTopic?: string;
  rpcTimeoutMs?: number;
  fetchFn?: FetchFn;
  now?: () => number;
}

/**
 * Syncs confirmed `ActionExecuted` nullifiers from BSC RPC with strict fail-closed guards (SHB-H03):
 * 1. Enforces mandatory `ActionExecuted` topic0 filter (never queries unfiltered contract logs).
 * 2. Requires secondary RPC agreement within `maxDivergenceBlocks` — if secondary is missing, unreachable,
 *    or diverged, fails closed WITHOUT writing to KV or advancing `toBlock`.
 * 3. Applies 15-block BSC confirmation lag: `confirmedHead = min(primaryHead, secondaryHead) - confirmationLagBlocks`,
 *    preventing unconfirmed reorged tips from polluting append-only KV storage.
 */
export async function syncNullifiersFromRpc(opts: SyncRpcOptions): Promise<SyncReport> {
  const fetchFn = opts.fetchFn ?? fetch;
  const chainId = opts.chainId ?? 56;
  const protocolAdapter = opts.protocolAdapter ?? DEFAULT_PROTOCOL_ADAPTER;
  const maxDivergence = opts.maxDivergenceBlocks ?? 20;
  const confirmationLag = opts.confirmationLagBlocks ?? DEFAULT_CONFIRMATION_LAG;
  const maxSpan = opts.maxBlockSpan ?? 5_000;
  const timeoutMs = opts.rpcTimeoutMs ?? 10_000;

  if (!Number.isSafeInteger(confirmationLag) || confirmationLag < 1) {
    throw new RangeError("confirmationLagBlocks must be a positive integer");
  }

  const topicRaw = opts.actionExecutedTopic ?? DEFAULT_ACTION_EXECUTED_TOPIC;
  const normTopic = normalizeHex32(topicRaw);
  if (!normTopic) {
    throw new RangeError("actionExecutedTopic must be a valid 32-byte hex topic0");
  }
  const topic0 = `0x${normTopic}`;

  const existing = await readNullifierSnapshot(opts.kv, chainId, protocolAdapter);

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

  const headHex = await rpcCall<string>(fetchFn, opts.primaryRpcUrl, "eth_blockNumber", [], timeoutMs);
  const primaryHead = Number(BigInt(headHex));

  let secondaryRpcBlock: number | null = null;
  try {
    const secHex = await rpcCall<string>(fetchFn, opts.secondaryRpcUrl, "eth_blockNumber", [], timeoutMs);
    secondaryRpcBlock = Number(BigInt(secHex));
  } catch {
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
  const confirmedHead = Math.max(0, Math.min(primaryHead, secondaryRpcBlock) - confirmationLag);
  if (existing.toBlock > 0 && confirmedHead <= existing.toBlock) {
    return {
      status: "up-to-date",
      committed: false,
      fromBlock: existing.toBlock,
      toBlock: existing.toBlock,
      confirmedHead,
      addedNullifiers: 0,
      totalNullifiers: existing.nullifiers.length,
      secondaryRpcVerified: true,
      secondaryRpcBlock,
      divergenceBlocks,
    };
  }

  const initialFrom = opts.startBlock !== undefined ? opts.startBlock : Math.max(0, confirmedHead - maxSpan);
  const fromBlock = existing.toBlock > 0 ? existing.toBlock + 1 : Math.min(initialFrom, confirmedHead);
  const toBlock = Math.min(confirmedHead, fromBlock + maxSpan);

  const filter = {
    address: protocolAdapter,
    fromBlock: `0x${fromBlock.toString(16)}`,
    toBlock: `0x${toBlock.toString(16)}`,
    topics: [topic0],
  };

  const logs = await rpcCall<Array<{ data?: string; topics?: string[] }>>(
    fetchFn,
    opts.primaryRpcUrl,
    "eth_getLogs",
    [filter],
    timeoutMs,
  );
  const extracted: string[] = [];
  for (const log of logs) {
    // Defense-in-depth: also ignore any log whose topic0 disagrees if an RPC ignored the filter.
    if (Array.isArray(log?.topics) && log.topics.length > 0 && normalizeHex32(log.topics[0] ?? "") !== normTopic) {
      continue;
    }
    if (typeof log?.data === "string") extracted.push(...decodeActionExecutedNullifiers(log.data));
  }

  const { snapshot, added } = await mergeNullifiers(opts.kv, extracted, {
    chainId,
    protocolAdapter,
    fromBlock: existing.fromBlock > 0 ? existing.fromBlock : fromBlock,
    toBlock,
    secondaryRpcVerified: true,
    secondaryRpcBlock,
    now: opts.now ? opts.now() : Math.floor(Date.now() / 1000),
  });

  return {
    status: "synced",
    committed: true,
    fromBlock,
    toBlock,
    confirmedHead,
    addedNullifiers: added,
    totalNullifiers: snapshot.nullifiers.length,
    secondaryRpcVerified: true,
    secondaryRpcBlock,
    divergenceBlocks,
  };
}
