/** Pre-1.0 / mock paths (kept for backwards compatibility with simulated backend tests). */
export const ApiPaths = {
  configuration: () => "/api/v1/configuration/all",
  sendTransaction: (network: string) => `/api/v1/transactions/${encodeURIComponent(network)}`,
  transactionResult: (id: string) => `/api/v1/transactions/${encodeURIComponent(id)}`,
  transactionStatusStream: (id: string) => `/api/v1/transactions/${encodeURIComponent(id)}/status`,
  estimateFee: (network: string) => `/api/v1/transactions/${encodeURIComponent(network)}/estimate-fee`,
  health: "/health",
} as const;

/** Confirmed production AnomaPay v2 backend paths (`https://pay.v2.prod.heliax.app`, verified on BSC mainnet 2026-12-19). */
export const ApiPathsV2 = {
  configuration: () => "/configuration/all",
  sendTransaction: (network: string) => `/transactions/${encodeURIComponent(network)}`,
  transactionResult: (id: string) => `/transactions/${encodeURIComponent(id)}`,
  transactionStatusStream: (id: string) => `/transactions/${encodeURIComponent(id)}/status`,
  estimateFee: (network: string) => `/transactions/${encodeURIComponent(network)}/estimate-fee`,
  health: "/health",
} as const;

export type ApiVersion = "v1" | "v2";

export const pathsForVersion = (v: ApiVersion = "v1") => (v === "v2" ? ApiPathsV2 : ApiPaths);

export const LIVE_BACKEND_URL = "https://pay.v2.prod.heliax.app" as const;
export const LIVE_GALILEO_INDEXER_URL = "https://galileo.v2.prod.heliax.app" as const;
export const INDEXER_DISCOVERY_HEADER = "x-discovery-key" as const;

export const IndexerPaths = {
  health: "/health",
  addKeys: "/add_key",
  tags: "/tags",
  nullifyingTransactions: "/nullifying-transactions",
  checkKeysSync: "/sync-status",
} as const;
