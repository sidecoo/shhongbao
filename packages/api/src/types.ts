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
  enabled: boolean;
  testnet: boolean;
  protocolAdapterAddress: string;
  trivialLogicVerifyingKey: string;
  transferLogicVerifyingKey: string;
  forwarderAddress: string;
  percentageFee: number;
  baseFee: number;
  resourceFee: number;
  feeDiscoveryPk: string;
  feeEncryptionPk: string;
  feeAuthorityPk: string;
  feeNullifierKeyCommitment: string;
  genericCallForwarderAddress: string;
  genericCallLogicVerifyingKey: string;
  tokens: Omit<TokenRegistry, "network">[];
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
