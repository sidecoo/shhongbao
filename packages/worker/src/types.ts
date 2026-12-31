/** Minimal Cloudflare KVNamespace-compatible interface (zero Node dependencies). */
export interface KVStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

/** Minimal Cloudflare DurableObjectNamespace-compatible interface (zero external types required). */
export interface DurableObjectStubLike {
  fetch(request: Request): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

/** Cloudflare Worker bindings environment. */
export interface WorkerEnv {
  SHHONGBAO_KV?: KVStore;
  SHHONGBAO_STATE?: DurableObjectNamespaceLike;
  CHAIN_ID?: string;
  PROTOCOL_ADAPTER?: string;
  FORWARDER_ADDRESS?: string;
  ACTION_EXECUTED_TOPIC?: string;
  PRIMARY_RPC_URL?: string;
  SECONDARY_RPC_URL?: string;
  FALLBACK_RPC_URL?: string;
  /** Optional archive-capable fallback RPC secret for deep historical catch-up. */
  ARCHIVE_RPC_URL?: string;
  CONFIRMATION_LAG_BLOCKS?: string;
  MAX_RPC_DIVERGENCE_BLOCKS?: string;
  START_BLOCK?: string;
  MANIFEST_TTL_SECONDS?: string;
  RATE_LIMIT_PER_IP_PER_MINUTE?: string;
  /** Optional bearer token gate for private/sponsored deployments (SHB-H01). */
  UPLOAD_AUTH_TOKEN?: string;
  /** Optional HMAC-SHA256 secret for X-Shhongbao-Upload-Gate verification (SHB-H01). */
  UPLOAD_HMAC_SECRET?: string;
  CORS_ORIGIN?: string;
}

/** Opaque manifest record persisted in KV/DO. The Worker never sees plaintext, amounts, S, or sender identity. */
export interface StoredManifestRecord {
  v: 1;
  id: string;
  ciphertextB64: string;
  publicKey: string;
  signature: string;
  sizeTier: 4096 | 16384 | 65536;
  storedAt: number;
  expiresAt: number;
}

/** Full cached nullifier set snapshot served to clients for local comparison (spec 3.3.3). */
export interface NullifierSnapshot {
  v: 1;
  chainId: number;
  protocolAdapter: string;
  fromBlock: number;
  toBlock: number;
  updatedAt: number;
  nullifiers: string[];
  secondaryRpcVerified: boolean;
  secondaryRpcBlock: number | null;
  chainHead?: number | null;
  gapBlocks?: number | null;
  advisory: string;
}

export interface SyncReport {
  status: "synced" | "degraded" | "up-to-date";
  committed: boolean;
  reason?: string;
  fromBlock: number;
  toBlock: number;
  confirmedHead: number | null;
  chainHead?: number | null;
  gapBlocks?: number | null;
  chunksPersisted?: number;
  addedNullifiers: number;
  totalNullifiers: number;
  secondaryRpcVerified: boolean;
  secondaryRpcBlock: number | null;
  divergenceBlocks: number | null;
}

export interface AnonymityBucketCount {
  bucket: string;
  amountWei: string;
  wrapCount: number;
  unwrapCount: number;
  /** Combined observed same-denomination public Forwarder transfers (`wrapCount + unwrapCount`). */
  k: number;
}

export interface AnonymityStatsSnapshot {
  v: 1;
  chainId: number;
  forwarder: string;
  windowBlocks: number;
  fromBlock: number;
  toBlock: number;
  updatedAt: number;
  source: "live-rpc" | "unavailable";
  degraded: boolean;
  addressFree: true;
  metricLabel?: string;
  includesProjectTxCount?: number;
  chainHead?: number;
  gapBlocks?: number;
  storageBackend?: string;
  totalEvents: number;
  totalWraps: number;
  totalUnwraps: number;
  nonStandardEvents: number;
  mostCrowdedBucket: string | null;
  mostCrowdedK: number;
  buckets: AnonymityBucketCount[];
  note: string;
  historicalBaselineToBlock?: number;
  liveDeltaFromBlock?: number;
  liveDeltaEvents?: number;
  uniqueUnwrapK1Pct?: number;
}

export type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
