import { csprng, randomBigIntInclusive, type FillRandom } from "./bytes.js";

export type SplitMode = "random" | "equal";
export interface SplitArgs {
  total: bigint;
  n: number;
  min: bigint;
  mode: SplitMode;
  rng?: FillRandom;
}

export class SplitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SplitError";
  }
}

/**
 * Spec 3.2.2. Reserve n*min, then distribute R = total - n*min:
 *  - random: n-1 uniform cut points in [0, R], sorted, differences (CSPRNG)
 *  - equal: R/n each, the remainder goes one unit at a time to the first shares
 * All amounts are bigint in the token's smallest unit. Throws if total < n*min.
 */
export function splitAmounts({ total, n, min, mode, rng = csprng }: SplitArgs): bigint[] {
  if (!Number.isSafeInteger(n) || n < 1) throw new SplitError("n must be a positive integer");
  if (min < 0n) throw new SplitError("min must be >= 0");
  if (total < 0n) throw new SplitError("total must be >= 0");
  const nn = BigInt(n);
  if (total < nn * min) throw new SplitError("total is less than n * min");
  const R = total - nn * min;
  let parts: bigint[];
  if (mode === "equal") {
    const base = R / nn;
    const rem = Number(R % nn);
    parts = Array.from({ length: n }, (_, i) => base + (i < rem ? 1n : 0n));
  } else if (mode === "random") {
    const cuts = Array.from({ length: n - 1 }, () => randomBigIntInclusive(R, rng)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pts = [0n, ...cuts, R];
    parts = pts.slice(1).map((p, i) => p - (pts[i] as bigint));
  } else {
    throw new SplitError("unknown mode");
  }
  return parts.map(p => p + min);
}
