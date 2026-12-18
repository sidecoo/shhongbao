import { describe, expect, it } from "vitest";
import { DEFAULT_BSC_CONFIRMATIONS, confirmationsOf, evaluateSettlement, isProvingStatusSettled } from "../src/index.js";

const NF = "aa".repeat(32);
const CM1 = "bb".repeat(32);
const CM2 = "cc".repeat(32);

describe("settlement confirmation depth (BSC)", () => {
  it("defaults to 15 BSC confirmations and rejects Proven as unsettled", () => {
    expect(DEFAULT_BSC_CONFIRMATIONS).toBe(15);
    expect(isProvingStatusSettled("Queued")).toBe(false);
    expect(isProvingStatusSettled("Proving")).toBe(false);
    expect(isProvingStatusSettled("Proven")).toBe(false);
  });

  it("computes inclusive confirmation counts and handles stale heads safely", () => {
    expect(confirmationsOf(100, 99)).toBe(0);
    expect(confirmationsOf(100, 100)).toBe(1);
    expect(confirmationsOf(100, 113)).toBe(14);
    expect(confirmationsOf(100, 114)).toBe(15);
    expect(() => confirmationsOf(-1, 100)).toThrow(RangeError);
    expect(() => confirmationsOf(100, -1)).toThrow(RangeError);
  });

  it("reports confirming below 15 blocks and settled at 15+ blocks", () => {
    const base = {
      receiptSuccess: true,
      txBlock: 140_000_000,
      actionNullifiers: [`0x${NF.toUpperCase()}`],
      actionCommitments: [CM1, `0x${CM2.toUpperCase()}`],
      expectedNullifiers: [NF],
      expectedCommitments: [CM1, CM2],
    };

    const at14 = evaluateSettlement({ ...base, latestBlock: 140_000_013 });
    expect(at14).toEqual({
      settled: false,
      status: "confirming",
      confirmations: 14,
      requiredConfirmations: 15,
      missingNullifiers: [],
      missingCommitments: [],
    });

    const at15 = evaluateSettlement({ ...base, latestBlock: 140_000_014 });
    expect(at15).toEqual({
      settled: true,
      status: "settled",
      confirmations: 15,
      requiredConfirmations: 15,
      missingNullifiers: [],
      missingCommitments: [],
    });
  });

  it("respects custom requiredConfirmations and rejects non-positive depth", () => {
    const res = evaluateSettlement({
      receiptSuccess: true,
      txBlock: 1000,
      latestBlock: 1002,
      requiredConfirmations: 3,
      actionNullifiers: [NF],
      actionCommitments: [CM1],
      expectedNullifiers: [NF],
      expectedCommitments: [CM1],
    });
    expect(res.settled).toBe(true);
    expect(res.confirmations).toBe(3);

    expect(() => evaluateSettlement({
      receiptSuccess: true,
      txBlock: 1000,
      latestBlock: 1020,
      requiredConfirmations: 0,
      actionNullifiers: [NF],
      actionCommitments: [CM1],
      expectedNullifiers: [NF],
      expectedCommitments: [CM1],
    })).toThrow(RangeError);
  });

  it("rejects reverted receipts and missing nullifiers or commitments regardless of depth", () => {
    const reverted = evaluateSettlement({
      receiptSuccess: false,
      txBlock: 100,
      latestBlock: 200,
      actionNullifiers: [NF],
      actionCommitments: [CM1],
      expectedNullifiers: [NF],
      expectedCommitments: [CM1],
    });
    expect(reverted.settled).toBe(false);
    expect(reverted.status).toBe("reverted");

    const mismatch = evaluateSettlement({
      receiptSuccess: true,
      txBlock: 100,
      latestBlock: 200,
      actionNullifiers: [],
      actionCommitments: [CM1],
      expectedNullifiers: [NF],
      expectedCommitments: [CM1, CM2],
    });
    expect(mismatch.settled).toBe(false);
    expect(mismatch.status).toBe("mismatch");
    expect(mismatch.missingNullifiers).toEqual([NF]);
    expect(mismatch.missingCommitments).toEqual([CM2]);
  });
});
