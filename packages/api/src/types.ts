import type { TokenRegistry } from "@anomaorg/anoma-app-sdk";

/** Wire status names of the pre-1.0 backend. */
export type WireStatus = "pending" | "validating" | "proofGeneration" | "broadcast" | "completed" | "failed";
/** Status names used by the client and the mock (the names the product spec uses). */
export type TransferStatus = "Queued" | "Proving" | "Proven" | "completed" | "Failed";

const WIRE_TO_STATUS: Record<WireStatus, TransferStatus> = {
  pending: "Queued", validating: "Queued", proofGeneration: "Proving", broadcast: "Proven", completed: "completed", failed: "Failed",
};
const KNOWN: ReadonlySet<string> = new Set<string>(["Queued", "Proving", "Proven", "completed", "Failed"]);

/** Maps either naming to {@link TransferStatus}. Unknown strings return undefined (never guess a status). */
export function normalizeStatus(s: string): TransferStatus | undefined {
  if (KNOWN.has(s)) return s as TransferStatus;
  return (WIRE_TO_STATUS as Record<string, TransferStatus | undefined>)[s];
}
export const isTerminal = (s: TransferStatus): boolean => s === "completed" || s === "Failed";

export interface SendTransactionResponse { requestId: string }

export interface TransactionResultResponse {
  requestId: string;
  status: string;
  transactionHash?: string | null;
  error?: string | null;
}

export interface FeeRequestWire { feeToken: string }

export interface FeeEstimate {
  baseFee: string;
  percentageFee: string;
  /** Per-resource fee; present in the mock, not in the pre-1.0 response type. */
  resourceFee?: string;
  token: { name: string; symbol: string; decimals: number };
}

export interface NetworkConfiguration {
  chain: string;
  chainId: number;
  caip2ChainId?: string;
  enabled: boolean;
  testnet: boolean;
  protocolAdapterAddress: string;
  trivialLogicVerifyingKey: string;
  transferLogicVerifyingKey: string;
  forwarderAddress: string;
  percentageFee: number;
  baseFee?: number;
  resourceFee?: number;
  feeDiscoveryPk: string;
  feeEncryptionPk: string;
  feeAuthorityPk: string;
  feeNullifierKeyCommitment: string;
  genericCallForwarderAddress: string;
  genericCallLogicVerifyingKey: string;
  tokens: (Omit<TokenRegistry, "network"> & { kind?: string; swapProviders?: string[] })[];
  settings?: { maxResources?: number };
}

export type LiveTransactionResult =
  | { state: "completed"; txHash: string | null }
  | { state: "failed"; error: string }
  | { state: "pending"; status: string };

/**
 * Live v2 status parser: ONLY `completed` and `failed` are terminal.
 * Any other status (including proving retries) remains `pending` so a live Permit2 signature
 * is never mistakenly declared failed while it can still settle.
 */
export function readLiveResult(body: unknown): LiveTransactionResult {
  const b = (body ?? {}) as Record<string, unknown>;
  if (b.status === "completed") {
    const h =
      typeof b.transactionHash === "string" && /^(?:0x)?[0-9a-fA-F]{64}$/.test(b.transactionHash)
        ? `0x${b.transactionHash.replace(/^0x/i, "").toLowerCase()}`
        : null;
    return { state: "completed", txHash: h };
  }
  if (b.status === "failed") {
    return {
      state: "failed",
      error: typeof b.error === "string" && b.error.trim() ? b.error.slice(0, 300) : "transaction failed",
    };
  }
  return {
    state: "pending",
    status: typeof b.status === "string" && b.status.trim() ? b.status.slice(0, 40) : "pending",
  };
}
export interface ConfigurationResponse { configurations: NetworkConfiguration[] }

export interface IndexerKeypair { public_key: string; secret_key: string }
export interface IndexerAddKeysResponse { status: "ok" }
export interface IndexerResource { resource_payload: { blob: string; id: string }; transaction_hash: string }
export interface IndexerResourcesResponse {
  resources: { chain: number; contract: string; resources: IndexerResource[] }[];
}
export interface NullifyingTransactionTag { timestamp: number; tag: string; transaction_hash: string }
export interface NullifyingTransactionsContract { chain_id: number; contract_address: string; nullifiers: NullifyingTransactionTag[] }
export type NullifyingTransactionsResponse = NullifyingTransactionsContract[];
export interface IndexerHealthResponse { status: "ok"; version: string; indexed_contracts: { chain_id: number; contract_address: string; last_block: number }[] }
