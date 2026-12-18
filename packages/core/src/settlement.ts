import { normHex } from "./bytes.js";

/** Default BSC mainnet confirmation depth required before treating a shielded action as settled (spec 3.2.7). */
export const DEFAULT_BSC_CONFIRMATIONS = 15;

export interface SettlementInput {
  /** Whether the BSC transaction receipt succeeded (status === 1). */
  receiptSuccess: boolean;
  /** Block number containing the `ActionExecuted` event. */
  txBlock: number;
  /** Latest observed BSC head block number. */
  latestBlock: number;
  /** Required confirmation depth (defaults to 15 blocks on BSC). */
  requiredConfirmations?: number;
  /** Nullifiers emitted by Protocol Adapter `ActionExecuted`. */
  actionNullifiers: string[];
  /** Commitments emitted by Protocol Adapter `ActionExecuted`. */
  actionCommitments: string[];
  /** Nullifiers expected by the client for this action. */
  expectedNullifiers: string[];
  /** Commitments expected by the client for this action. */
  expectedCommitments: string[];
}

export type SettlementStatus = "settled" | "confirming" | "reverted" | "mismatch";

export interface SettlementVerdict {
  settled: boolean;
  status: SettlementStatus;
  confirmations: number;
  requiredConfirmations: number;
  missingNullifiers: string[];
  missingCommitments: string[];
}

/**
 * Inclusive confirmation count: a transaction mined in `txBlock` has 1 confirmation when `latestBlock === txBlock`,
 * and 15 confirmations when `latestBlock >= txBlock + 14`. Returns 0 if `latestBlock < txBlock` (e.g. reorg/stale head).
 */
export function confirmationsOf(txBlock: number, latestBlock: number): number {
  if (!Number.isSafeInteger(txBlock) || txBlock < 0) throw new RangeError("txBlock must be a non-negative integer");
  if (!Number.isSafeInteger(latestBlock) || latestBlock < 0) throw new RangeError("latestBlock must be a non-negative integer");
  return latestBlock >= txBlock ? latestBlock - txBlock + 1 : 0;
}

/**
 * Spec 3.2.7: backend status `Proven` only means proof generation finished and submission is in flight;
 * settlement requires an on-chain receipt plus confirmation depth.
 */
export function isProvingStatusSettled(_status: string): boolean {
  return false;
}

/**
 * Spec 3.2.7 settlement check:
 * 1. Receipt succeeded on BSC.
 * 2. Protocol Adapter `ActionExecuted` contains every expected nullifier and commitment.
 * 3. Block confirmation depth >= `requiredConfirmations` (default 15 on BSC).
 */
export function evaluateSettlement(input: SettlementInput): SettlementVerdict {
  const requiredConfirmations = input.requiredConfirmations ?? DEFAULT_BSC_CONFIRMATIONS;
  if (!Number.isSafeInteger(requiredConfirmations) || requiredConfirmations < 1) {
    throw new RangeError("requiredConfirmations must be a positive integer");
  }
  const confirmations = confirmationsOf(input.txBlock, input.latestBlock);
  const seenNullifiers = new Set(input.actionNullifiers.map(normHex));
  const seenCommitments = new Set(input.actionCommitments.map(normHex));
  const missingNullifiers = input.expectedNullifiers.map(normHex).filter(n => !seenNullifiers.has(n));
  const missingCommitments = input.expectedCommitments.map(normHex).filter(c => !seenCommitments.has(c));

  if (!input.receiptSuccess) {
    return { settled: false, status: "reverted", confirmations, requiredConfirmations, missingNullifiers, missingCommitments };
  }
  if (missingNullifiers.length > 0 || missingCommitments.length > 0) {
    return { settled: false, status: "mismatch", confirmations, requiredConfirmations, missingNullifiers, missingCommitments };
  }
  if (confirmations < requiredConfirmations) {
    return { settled: false, status: "confirming", confirmations, requiredConfirmations, missingNullifiers: [], missingCommitments: [] };
  }
  return { settled: true, status: "settled", confirmations, requiredConfirmations, missingNullifiers: [], missingCommitments: [] };
}
