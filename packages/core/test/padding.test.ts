import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { PaddingError, paddedOutputCount, paddingOutputs } from "../src/index.js";
import { seededRng } from "./helpers.js";

const sum = (xs: bigint[]) => xs.reduce((a, b) => a + b, 0n);

describe("paddedOutputCount", () => {
  it("rounds up to the nearest of 4, 8, 16, 32", () => {
    const table: [number, number, number][] = [[1, 0, 4], [2, 2, 4], [3, 2, 8], [5, 3, 8], [6, 3, 16], [8, 8, 16], [20, 12, 32], [30, 2, 32]];
    for (const [s, e, want] of table) expect(paddedOutputCount(s, e)).toBe(want);
  });
  it("throws above 32 created resources", () => {
    expect(() => paddedOutputCount(31, 2)).toThrow(PaddingError);
    expect(paddedOutputCount(31, 1)).toBe(32);
  });
  it("rejects zero shares and negative extras", () => {
    expect(() => paddedOutputCount(0, 1)).toThrow(PaddingError);
    expect(() => paddedOutputCount(3, -1)).toThrow(PaddingError);
  });
  it("always returns a tier in the set that is at least the count and the smallest such (property)", () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 32 }), fc.integer({ min: 0, max: 31 }), (s, e) => {
      fc.pre(s + e <= 32);
      const t = paddedOutputCount(s, e);
      expect([4, 8, 16, 32]).toContain(t);
      expect(t >= s + e).toBe(true);
      expect(t / 2 < s + e || t === 4).toBe(true);
    }), { numRuns: 300 });
  });
});

describe("paddingOutputs", () => {
  it("splits the change so shares + fee + padding hits the tier and the sum is unchanged", () => {
    const { tier, outputs } = paddingOutputs({ shares: 5, feeOutputs: 1, change: 1_990_000n, rng: seededRng(3) });
    expect(tier).toBe(8);
    expect(outputs.length).toBe(2);
    expect(sum(outputs)).toBe(1_990_000n);
  });
  it("returns a single change output when the count already fits a tier", () => {
    const { tier, outputs } = paddingOutputs({ shares: 6, feeOutputs: 1, change: 77n });
    expect(tier).toBe(8);
    expect(outputs).toEqual([77n]);
  });
  it("returns no outputs when change is zero and shares + fee already fill a tier exactly", () => {
    expect(paddingOutputs({ shares: 7, feeOutputs: 1, change: 0n })).toEqual({ tier: 8, outputs: [] });
  });
  it("throws when change is zero but padding would be needed", () => {
    expect(() => paddingOutputs({ shares: 5, feeOutputs: 1, change: 0n })).toThrow(PaddingError);
  });
  it("throws when the change is too small to give each padding output at least one unit", () => {
    expect(() => paddingOutputs({ shares: 5, feeOutputs: 1, change: 1n })).toThrow(PaddingError);
    expect(paddingOutputs({ shares: 5, feeOutputs: 1, change: 2n }).outputs).toEqual([1n, 1n]);
  });
  it("throws when the total would exceed 32", () => {
    expect(() => paddingOutputs({ shares: 32, feeOutputs: 1, change: 100n })).toThrow(PaddingError);
  });
  it("rejects negative change", () => {
    expect(() => paddingOutputs({ shares: 3, feeOutputs: 1, change: -1n })).toThrow(PaddingError);
  });
  it("keeps tier, count and sum invariants for any valid input (property)", () => {
    fc.assert(fc.property(
      fc.integer({ min: 1, max: 30 }), fc.integer({ min: 0, max: 2 }), fc.bigInt({ min: 0n, max: 10n ** 20n }), fc.integer(),
      (shares, feeOutputs, change, seed) => {
        let r;
        try { r = paddingOutputs({ shares, feeOutputs, change, rng: seededRng(seed) }); } catch (e) { expect(e).toBeInstanceOf(PaddingError); return; }
        expect([4, 8, 16, 32]).toContain(r.tier);
        expect(shares + feeOutputs + r.outputs.length).toBe(r.tier);
        expect(sum(r.outputs)).toBe(change);
        for (const o of r.outputs) expect(o >= 1n).toBe(true);
      }), { numRuns: 400 });
  });
});
