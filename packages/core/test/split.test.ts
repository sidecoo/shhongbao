import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { SplitError, splitAmounts, type FillRandom } from "../src/index.js";
import { seededRng } from "./helpers.js";

const sum = (xs: bigint[]) => xs.reduce((a, b) => a + b, 0n);
const zeros: FillRandom = b => b.fill(0);
// range for R=80 is 81 (7 bits, 1 excess bit): byte 160 -> value 80 = R
const ones: FillRandom = b => b.fill(160);

describe("splitAmounts", () => {
  it("gives every share exactly min when total equals n*min", () => {
    for (const mode of ["random", "equal"] as const) {
      expect(splitAmounts({ total: 50n, n: 5, min: 10n, mode })).toEqual([10n, 10n, 10n, 10n, 10n]);
    }
  });
  it("throws when total is below n*min by one unit", () => {
    expect(() => splitAmounts({ total: 49n, n: 5, min: 10n, mode: "equal" })).toThrow(SplitError);
    expect(() => splitAmounts({ total: 49n, n: 5, min: 10n, mode: "random" })).toThrow(SplitError);
  });
  it("gives the remainder to the first shares one unit at a time in equal mode", () => {
    expect(splitAmounts({ total: 17n, n: 5, min: 1n, mode: "equal" })).toEqual([4n, 4n, 3n, 3n, 3n]);
  });
  it("handles coinciding cut points (all cuts at 0) by giving the whole remainder to the last share", () => {
    expect(splitAmounts({ total: 100n, n: 4, min: 5n, mode: "random", rng: zeros })).toEqual([5n, 5n, 5n, 85n]);
  });
  it("handles cut points that all land at R by giving the whole remainder to the first share", () => {
    expect(splitAmounts({ total: 100n, n: 4, min: 5n, mode: "random", rng: ones })).toEqual([85n, 5n, 5n, 5n]);
  });
  it("returns the whole total for a single share", () => {
    expect(splitAmounts({ total: 123n, n: 1, min: 1n, mode: "random" })).toEqual([123n]);
  });
  it("rejects n below 1, fractional n and negative min", () => {
    expect(() => splitAmounts({ total: 10n, n: 0, min: 0n, mode: "equal" })).toThrow(SplitError);
    expect(() => splitAmounts({ total: 10n, n: 1.5, min: 0n, mode: "equal" })).toThrow(SplitError);
    expect(() => splitAmounts({ total: 10n, n: 2, min: -1n, mode: "equal" })).toThrow(SplitError);
  });
  it("is reproducible for an injected deterministic rng and differs across seeds", () => {
    const a = splitAmounts({ total: 10n ** 18n, n: 6, min: 1000n, mode: "random", rng: seededRng(1) });
    const b = splitAmounts({ total: 10n ** 18n, n: 6, min: 1000n, mode: "random", rng: seededRng(1) });
    const c = splitAmounts({ total: 10n ** 18n, n: 6, min: 1000n, mode: "random", rng: seededRng(2) });
    expect(a).toEqual(b);
    expect(a).not.toEqual(c);
  });

  const args = fc.record({
    n: fc.integer({ min: 1, max: 32 }),
    min: fc.bigInt({ min: 0n, max: 10n ** 6n }),
    extra: fc.bigInt({ min: 0n, max: 10n ** 24n }),
    seed: fc.integer(),
    mode: fc.constantFrom("random" as const, "equal" as const),
  });
  it("always sums to total, respects the floor and stays integer (property)", () => {
    fc.assert(fc.property(args, ({ n, min, extra, seed, mode }) => {
      const total = BigInt(n) * min + extra;
      const parts = splitAmounts({ total, n, min, mode, rng: seededRng(seed) });
      expect(parts.length).toBe(n);
      expect(sum(parts)).toBe(total);
      for (const p of parts) {
        expect(typeof p).toBe("bigint");
        expect(p >= min).toBe(true);
      }
    }), { numRuns: 300 });
  });
  it("keeps equal-mode shares within one unit of each other (property)", () => {
    fc.assert(fc.property(args, ({ n, min, extra }) => {
      const parts = splitAmounts({ total: BigInt(n) * min + extra, n, min, mode: "equal" });
      expect(parts[0]! - parts[n - 1]! <= 1n).toBe(true);
    }), { numRuns: 200 });
  });
  it("rejects any total below n*min (property)", () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 32 }), fc.bigInt({ min: 1n, max: 10n ** 9n }), fc.bigInt({ min: 1n, max: 10n ** 9n }), (n, min, short) => {
      const total = BigInt(n) * min - (short > BigInt(n) * min ? BigInt(n) * min : short);
      expect(() => splitAmounts({ total, n, min, mode: "random" })).toThrow(SplitError);
    }), { numRuns: 100 });
  });
  it("uses the real CSPRNG by default and sums correctly", () => {
    const parts = splitAmounts({ total: 10n ** 20n, n: 8, min: 10n ** 15n, mode: "random" });
    expect(sum(parts)).toBe(10n ** 20n);
  });
});
