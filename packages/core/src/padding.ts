import type { FillRandom } from "./bytes.js";
import { splitAmounts } from "./split.js";

export const TIERS = [4, 8, 16, 32] as const;
export type Tier = (typeof TIERS)[number];

export class PaddingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PaddingError";
  }
}

/**
 * Smallest tier in {4, 8, 16, 32} that holds `shares + extras` created resources.
 * `extras` = fee outputs + change outputs that must exist (count the change as 1 if change > 0).
 * More than 32 throws: the caller must split into several transactions.
 */
export function paddedOutputCount(shares: number, extras: number): Tier {
  if (!Number.isSafeInteger(shares) || shares < 1) throw new PaddingError("shares must be a positive integer");
  if (!Number.isSafeInteger(extras) || extras < 0) throw new PaddingError("extras must be a non-negative integer");
  const count = shares + extras;
  const tier = TIERS.find(t => t >= count);
  if (tier === undefined) throw new PaddingError("more than 32 created resources: split into several transactions");
  return tier;
}

export interface PaddingArgs {
  shares: number;
  feeOutputs: number;
  /** Change returned to the sender (smallest units), 0n if none. */
  change: bigint;
  rng?: FillRandom;
}

/**
 * Splits the sender's change into the number of outputs needed to reach the tier.
 * Returns amounts paid back to the sender; sum = change; each >= 1 (a zero-quantity resource is not assumed to be valid).
 * - change > 0: outputs.length = tier - shares - feeOutputs (>= 1); needs change >= outputs.length.
 * - change = 0: padding is impossible; allowed only if shares + feeOutputs already equals a tier, else throws.
 */
export function paddingOutputs({ shares, feeOutputs, change, rng }: PaddingArgs): { tier: Tier; outputs: bigint[] } {
  if (change < 0n) throw new PaddingError("change must be >= 0");
  const tier = paddedOutputCount(shares, feeOutputs + (change > 0n ? 1 : 0));
  const pieces = tier - shares - feeOutputs;
  if (change === 0n) {
    if (pieces !== 0) throw new PaddingError("no change to split into padding outputs");
    return { tier, outputs: [] };
  }
  if (change < BigInt(pieces)) throw new PaddingError("change is too small to split into padding outputs");
  return { tier, outputs: splitAmounts({ total: change, n: pieces, min: 1n, mode: "random", rng }) };
}
