import type { FillRandom } from "./bytes.js";
import { splitAmounts, SplitError, type SplitMode } from "./split.js";

/**
 * Exact integer unit conversion (decimals-parameterised: 6 for legacy sim, 18 for BSC BEP-20 USDT/USDC).
 * Never uses IEEE-754 floats so 18-decimal wei amounts can never drift or lose precision.
 */
export function parseUnits(raw: string, decimals: number): bigint | undefined {
  if (!Number.isSafeInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new RangeError("decimals must be an integer in [0, 36]");
  }
  const s = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(s)) return undefined;
  const dot = s.indexOf(".");
  if (dot === -1) return BigInt(s) * 10n ** BigInt(decimals);
  const whole = s.slice(0, dot);
  const frac = s.slice(dot + 1);
  if (frac.length > decimals) return undefined;
  const padded = frac.padEnd(decimals, "0");
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(padded);
}

/**
 * Formats an exact integer token amount into a human-readable decimal string.
 * Shows at least `minFractionDigits` (default 2) and trims trailing zeros beyond that up to `maxFractionDigits`.
 */
export function formatUnits(
  value: bigint,
  decimals: number,
  opts: { minFractionDigits?: number; maxFractionDigits?: number } = {},
): string {
  if (!Number.isSafeInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new RangeError("decimals must be an integer in [0, 36]");
  }
  const neg = value < 0n;
  const abs = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const rem = abs % base;
  if (decimals === 0) return `${neg ? "-" : ""}${whole.toString(10)}`;

  const minFrac = Math.min(decimals, Math.max(0, opts.minFractionDigits ?? 2));
  const maxFrac = Math.min(decimals, Math.max(minFrac, opts.maxFractionDigits ?? Math.min(6, decimals)));
  const fullFrac = rem.toString(10).padStart(decimals, "0");
  const clipped = fullFrac.slice(0, maxFrac);
  let trimmed = clipped.replace(/0+$/, "");
  if (trimmed.length < minFrac) trimmed = fullFrac.slice(0, minFrac);
  return trimmed.length > 0 ? `${neg ? "-" : ""}${whole.toString(10)}.${trimmed}` : `${neg ? "-" : ""}${whole.toString(10)}`;
}

export interface QuantizedSplitArgs {
  total: bigint;
  n: number;
  min: bigint;
  /** Minimum increment for every share (e.g. 10^16 wei = 0.01 USDT) to prevent 18-decimal uniqueness fingerprinting. */
  quantum: bigint;
  mode: SplitMode;
  rng?: FillRandom;
}

/**
 * Splits `total` into `n` shares each >= `min`, where every share is an exact multiple of `quantum`
 * (except any non-multiple remainder `total % quantum`, which is rejected to enforce exact conservation).
 */
export function splitQuantizedAmounts(args: QuantizedSplitArgs): bigint[] {
  const { total, n, min, quantum, mode, rng } = args;
  if (quantum <= 0n) throw new SplitError("quantum must be positive");
  if (total % quantum !== 0n) throw new SplitError("total must be a multiple of quantum");
  if (min % quantum !== 0n) throw new SplitError("min must be a multiple of quantum");
  const qTotal = total / quantum;
  const qMin = min / quantum;
  const qParts = splitAmounts({ total: qTotal, n, min: qMin, mode, ...(rng ? { rng } : {}) });
  return qParts.map(p => p * quantum);
}
