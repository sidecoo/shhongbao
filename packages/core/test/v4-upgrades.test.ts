import { describe, expect, it } from "vitest";
import {
  HISTORICAL_BSC_FORWARDER_SNAPSHOT,
  LIVE_DECIMALS,
  buildFallbackAnonymitySnapshot,
  decryptLiveRecoveryPack,
  encryptLiveRecoveryPack,
  evaluatePreClaimPrivacyGuidance,
  isEncryptedRecoveryPack,
  matchStandardBucket,
  parseUnits,
  type AnonymityStatsSnapshot,
} from "../src/index.js";

describe("v4 historical BSC Forwarder snapshot & plain-language pre-claim guidance", () => {
  it("exposes verified address-free BSC Forwarder historical counts with consistent accounting", () => {
    expect(HISTORICAL_BSC_FORWARDER_SNAPSHOT.chainId).toBe(56);
    expect(HISTORICAL_BSC_FORWARDER_SNAPSHOT.fromBlock).toBe(134_526_724);
    expect(HISTORICAL_BSC_FORWARDER_SNAPSHOT.toBlock).toBe(142_325_500);
    expect(HISTORICAL_BSC_FORWARDER_SNAPSHOT.includesProjectTxCount).toBe(4);
    expect(HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalWraps + HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalUnwraps).toBe(
      HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalEvents,
    );
    const stdSum = HISTORICAL_BSC_FORWARDER_SNAPSHOT.buckets.reduce((acc, b) => acc + b.k, 0);
    expect(stdSum + HISTORICAL_BSC_FORWARDER_SNAPSHOT.nonStandardEvents).toBe(
      HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalEvents,
    );
    const oneUsdt = HISTORICAL_BSC_FORWARDER_SNAPSHOT.buckets.find(b => b.bucket === "1.00");
    expect(oneUsdt?.k).toBe(50);
  });

  it("supports optional unwrap fee-band matching without altering strict default matching", () => {
    const netOfFee = parseUnits("0.985", LIVE_DECIMALS)!;
    // Strict default (unwrapFeeBandWei = 0n) still returns null
    expect(matchStandardBucket(netOfFee)).toBeNull();
    // With <= 0.025 fee band, classifies into 1.00 bucket
    expect(matchStandardBucket(netOfFee, 50_000_000_000_000_000n, 25_000_000_000_000_000n)).toBe("1.00");
    expect(matchStandardBucket(parseUnits("4.985", LIVE_DECIMALS)!, 50_000_000_000_000_000n, 25_000_000_000_000_000n)).toBe("5.00");
    expect(matchStandardBucket(parseUnits("3.47", LIVE_DECIMALS)!, 50_000_000_000_000_000n, 25_000_000_000_000_000n)).toBeNull();
  });

  it("gives plain-language pre-claim guidance distinguishing shielded $0 claims from public unwraps", () => {
    const stats: AnonymityStatsSnapshot = {
      ...buildFallbackAnonymitySnapshot(1_800_000_000),
      source: "live-rpc",
      degraded: false,
      buckets: [...HISTORICAL_BSC_FORWARDER_SNAPSHOT.buckets],
      totalEvents: HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalEvents,
      totalWraps: HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalWraps,
      totalUnwraps: HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalUnwraps,
      mostCrowdedBucket: "1.00",
      mostCrowdedK: 57,
      uniqueUnwrapK1Pct: 43.0,
    };

    const shielded = evaluatePreClaimPrivacyGuidance({
      amountWei: parseUnits("1.37", LIVE_DECIMALS)!,
      tokenSymbol: "USDT",
      mode: "shielded",
      stats,
    });
    expect(shielded.overallLevel).toBe("good");
    expect(shielded.headline).toContain("$0.00");

    const rareUnwrap = evaluatePreClaimPrivacyGuidance({
      amountWei: parseUnits("1.37", LIVE_DECIMALS)!,
      tokenSymbol: "USDT",
      mode: "unwrap",
      stats,
      minutesSincePacketCreated: 3,
    });
    expect(rareUnwrap.overallLevel).toBe("warn");
    expect(rareUnwrap.headline).toContain("count = 1");
    expect(rareUnwrap.checks.some(c => c.id === "timing" && c.status === "warn")).toBe(true);

    const standardUnwrap = evaluatePreClaimPrivacyGuidance({
      amountWei: parseUnits("1.00", LIVE_DECIMALS)!,
      tokenSymbol: "USDT",
      mode: "unwrap",
      stats,
      minutesSincePacketCreated: 120,
    });
    expect(standardUnwrap.checks.some(c => c.id === "amount" && c.status === "good")).toBe(true);
  });
});

describe("v4 AES-256-GCM .shhongbao encrypted live recovery backup", () => {
  const samplePack = JSON.stringify({
    v: 2,
    kind: "shhongbao-live-recovery",
    chainId: 56,
    tokenSymbol: "USDT",
    seedHex: "ab".repeat(32),
  });

  it("encrypts and decrypts .shhongbao recovery JSON with scrypt + AES-256-GCM and hides plaintext seed", () => {
    const encrypted = encryptLiveRecoveryPack(samplePack, "horse-2026-secret", { N: 1024 });
    expect(isEncryptedRecoveryPack(encrypted)).toBe(true);
    expect(isEncryptedRecoveryPack(samplePack)).toBe(false);
    expect(encrypted).not.toContain("ab".repeat(32));
    expect(encrypted).not.toContain("shhongbao-live-recovery");

    const decrypted = decryptLiveRecoveryPack(encrypted, "horse-2026-secret");
    expect(decrypted).toBe(samplePack);
  });

  it("fails closed on wrong passphrase, short passphrase, or tampered ciphertext", () => {
    expect(() => encryptLiveRecoveryPack(samplePack, "123", { N: 1024 })).toThrow(/at least 4/);

    const encrypted = encryptLiveRecoveryPack(samplePack, "valid-pass", { N: 1024 });
    expect(() => decryptLiveRecoveryPack(encrypted, "wrong-pass")).toThrow("WRONG_PASSPHRASE");

    const parsed = JSON.parse(encrypted) as { ciphertextB64: string };
    const tampered = JSON.stringify({
      ...JSON.parse(encrypted),
      ciphertextB64: parsed.ciphertextB64.slice(0, -4) + "AAAA",
    });
    expect(() => decryptLiveRecoveryPack(tampered, "valid-pass")).toThrow("WRONG_PASSPHRASE");
  });
});
