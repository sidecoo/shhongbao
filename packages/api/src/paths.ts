/** Paths copied from the pre-1.0 client (probe/anoma/api-v0/paths.ts). Unconfirmed for the current backend. */
export const ApiPaths = {
  configuration: () => "/api/v1/configuration/all",
  sendTransaction: (network: string) => `/api/v1/transactions/${encodeURIComponent(network)}`,
  transactionResult: (id: string) => `/api/v1/transactions/${encodeURIComponent(id)}`,
  transactionStatusStream: (id: string) => `/api/v1/transactions/${encodeURIComponent(id)}/status`,
  estimateFee: (network: string) => `/api/v1/transactions/${encodeURIComponent(network)}/estimate-fee`,
  health: "/health",
} as const;

export const IndexerPaths = {
  health: "/health",
  addKeys: "/add_key",
  tags: "/tags",
  nullifyingTransactions: "/nullifying-transactions",
  checkKeysSync: "/sync-status",
} as const;
