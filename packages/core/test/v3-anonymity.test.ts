import { describe, expect, it } from "vitest";
import {
  ACADEMIC_REFERENCES,
  LIVE_DECIMALS,
  LIVE_GALILEO_INDEXER_URL,
  POST_QUANTUM_COMPARISON,
  STANDARD_BUCKET_AMOUNTS,
  buildFallbackAnonymitySnapshot,
  evaluateAmountKAnonymity,
  matchStandardBucket,
  parseUnits,
  pickMostCrowdedBucket,
  recommendClaimDelaySeconds,
  type AnonymityStatsSnapshot,
} from "../src/index.js";

function makeLiveSnapshot(counts: Record<string, { w: number; u: number }>): AnonymityStatsSnapshot {
  const base = buildFallbackAnonymitySnapshot(1_800_000_000);
  const buckets = base.buckets.map(b => {
    const c = counts[b.bucket] ?? { w: 0, u: 0 };
    return { ...b, wrapCount: c.w, unwrapCount: c.u, k: c.w + c.u };
  });
  const crowded = pickMostCrowdedBucket(buckets);
  return {
    ...base,
    source: "live-rpc",
    degraded: false,
    fromBlock: 1000,
    toBlock: 1999,
    totalWraps: buckets.reduce((a, b) => a + b.wrapCount, 0),
    totalUnwraps: buckets.reduce((a, b) => a + b.unwrapCount, 0),
    totalEvents: buckets.reduce((a, b) => a + b.k, 0),
    mostCrowdedBucket: crowded?.bucket ?? null,
    mostCrowdedK: crowded?.k ?? 0,
    buckets,
    note: "live test snapshot",
  };
}

describe("v3 A2: Forwarder k-anonymity radar & academic/STARK metadata", () => {
  it("matches exact standard buckets and +0.05 uniform wrap buffer while rejecting unique amounts", () => {
    expect(matchStandardBucket(parseUnits("1.00", LIVE_DECIMALS)!)).toBe("1.00");
    expect(matchStandardBucket(parseUnits("1.05", LIVE_DECIMALS)!)).toBe("1.00"); // 1.00 + 0.05 uniform buffer
    expect(matchStandardBucket(parseUnits("10.00", LIVE_DECIMALS)!)).toBe("10.00");
    expect(matchStandardBucket(parseUnits("1.37", LIVE_DECIMALS)!)).toBeNull();
    expect(matchStandardBucket(0n)).toBeNull();
  });

  it("H3 regression: buildFallbackAnonymitySnapshot fails closed with zero fabricated counts and risk='unknown'", () => {
    const snap = buildFallbackAnonymitySnapshot(1_800_000_000, "RPC unreachable");
    expect(snap.source).toBe("unavailable");
    expect(snap.degraded).toBe(true);
    expect(snap.addressFree).toBe(true);
    expect(snap.totalEvents).toBe(0);
    expect(snap.mostCrowdedBucket).toBeNull();
    expect(snap.mostCrowdedK).toBe(0);
    expect(snap.buckets.map(b => b.bucket)).toEqual([...STANDARD_BUCKET_AMOUNTS]);
    expect(snap.buckets.every(b => b.k === 0 && b.wrapCount === 0 && b.unwrapCount === 0)).toBe(true);

    // Must NEVER fabricate reassuring k or recommend a fake bucket when degraded!
    const evalFallback = evaluateAmountKAnonymity(parseUnits("1.00", LIVE_DECIMALS)!, "USDT", snap);
    expect(evalFallback.risk).toBe("unknown");
    expect(evalFallback.k).toBeNull();
    expect(evalFallback.recommendedBucket).toBeNull();
  });

  it("L5 regression: distinguishes non-standard amounts from standard buckets with 0 recent window activity", () => {
    const live = makeLiveSnapshot({
      "1.00": { w: 4, u: 3 }, // k=7
      "5.00": { w: 1, u: 1 }, // k=2
      "10.00": { w: 0, u: 0 }, // k=0 (standard but quiet)
    });

    const unique = evaluateAmountKAnonymity(parseUnits("3.47", LIVE_DECIMALS)!, "USDT", live);
    expect(unique.risk).toBe("high");
    expect(unique.k).toBe(1);
    expect(unique.isStandardBucket).toBe(false);
    expect(unique.headline).toContain("non-standard amount");
    expect(unique.recommendedBucket?.bucket).toBe("1.00");

    const quietStd = evaluateAmountKAnonymity(parseUnits("10.00", LIVE_DECIMALS)!, "USDT", live);
    expect(quietStd.risk).toBe("high");
    expect(quietStd.k).toBe(1);
    expect(quietStd.isStandardBucket).toBe(true);
    expect(quietStd.headline).not.toContain("non-standard");
    expect(quietStd.headline).toContain("Shallow window activity");

    const crowded = evaluateAmountKAnonymity(parseUnits("1.00", LIVE_DECIMALS)!, "USDT", live);
    expect(crowded.risk).toBe("good");
    expect(crowded.k).toBe(8);
  });

  it("respects maxAmountWei when picking recommended bucket and returns null when all buckets are 0", () => {
    const live = makeLiveSnapshot({ "1.00": { w: 3, u: 2 }, "20.00": { w: 50, u: 50 } });
    const picked = pickMostCrowdedBucket(live.buckets, parseUnits("10.00", LIVE_DECIMALS)!);
    expect(picked?.bucket).toBe("1.00");

    const empty = makeLiveSnapshot({});
    expect(pickMostCrowdedBucket(empty.buckets)).toBeNull();
  });

  it("H1 regression: exposes honest STARK-to-Groth16/BN254 architecture disclosure and academic references", () => {
    expect(recommendClaimDelaySeconds(() => 0)).toBe(300);
    expect(recommendClaimDelaySeconds(() => 1)).toBe(1800);
    expect(LIVE_GALILEO_INDEXER_URL).toBe("https://galileo.v2.prod.heliax.app");
    expect(ACADEMIC_REFERENCES.map(r => r.identifier)).toEqual(
      expect.arrayContaining(["DOI: 10.5281/zenodo.10689620", "arXiv:1809.05360", "FC 2020", "arXiv:1712.01210"]),
    );
    const pqText = JSON.stringify(POST_QUANTUM_COMPARISON);
    expect(pqText).toContain("Groth16");
    expect(pqText).toContain("BN254");
    expect(pqText).toContain("RISC_ZERO_VERIFIER_SELECTOR");
  });
});
