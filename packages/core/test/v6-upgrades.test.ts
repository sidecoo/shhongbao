import { beforeAll, describe, expect, it } from "vitest";
import { base64 } from "@scure/base";
import {
  BSC_OFFICIAL_ASSETS,
  LIVE_BSC_PINS,
  buildSelectiveDisclosureReceipt,
  decodeCompactFragment,
  encodeCompactFragment,
  findBscAssetBySymbol,
  formatUnits,
  initSdkNode,
  mergeRemoteBscAssets,
  minShareUnitsForAsset,
  parseUnits,
  quantumForAsset,
  randomSeed,
  verifyLiveConfig,
  verifySelectiveDisclosureReceipt,
  type ShareResource,
} from "../src/index.js";

describe("v6: Official 35-asset BSC AnomaPay matrix & decimal isolation", () => {
  it("contains all 35 verified BSC feeEnabled assets across 4 consumer categories with strict 9 vs 18 decimal isolation", () => {
    expect(BSC_OFFICIAL_ASSETS).toHaveLength(35);
    const categories = new Set(BSC_OFFICIAL_ASSETS.map(a => a.category));
    expect([...categories].sort()).toEqual(["gold_defi", "memes", "stablecoins", "stocks"]);

    const xaum = findBscAssetBySymbol("XAUM");
    const nvdab = findBscAssetBySymbol("NVDAB");
    const tslab = findBscAssetBySymbol("TSLAB");
    const aaplb = findBscAssetBySymbol("AAPLB");
    const xan = findBscAssetBySymbol("XAN");
    const floki = findBscAssetBySymbol("FLOKI");
    const babydoge = findBscAssetBySymbol("BABYDOGE");

    expect(xaum?.decimals).toBe(18);
    expect(nvdab?.decimals).toBe(18);
    expect(tslab?.decimals).toBe(18);
    expect(aaplb?.decimals).toBe(18);
    expect(xan?.decimals).toBe(18);
    expect(floki?.decimals).toBe(9);
    expect(babydoge?.decimals).toBe(9);

    // 9-decimal tokens must NEVER be parsed or quantized at 18 decimals
    expect(parseUnits("100", floki!.decimals)).toBe(100n * 10n ** 9n);
    expect(quantumForAsset(floki!)).toBe(10n ** 9n);
    expect(minShareUnitsForAsset(floki!)).toBe(10n * 10n ** 9n);
    expect(formatUnits(parseUnits("0.05", xaum!.decimals)!, xaum!.decimals)).toBe("0.05");
  });

  it("dynamically merges remote /configuration/all BSC tokens while rejecting disabled or malformed entries", () => {
    const merged = mergeRemoteBscAssets({
      chain: "bsc",
      chainId: 56,
      enabled: true,
      protocolAdapterAddress: LIVE_BSC_PINS.protocolAdapter,
      forwarderAddress: LIVE_BSC_PINS.forwarder,
      transferLogicVerifyingKey: LIVE_BSC_PINS.transferLogicVerifyingKey,
      ...LIVE_BSC_PINS.feePublicKeys,
      tokens: [
        { symbol: "USDT", name: "Tether USD", address: LIVE_BSC_PINS.tokens.USDT.address, decimals: 18, feeEnabled: true },
        { symbol: "XAUM", name: "Matrixdock Gold", address: "0x23ae4fd8e7844cdbc97775496ebd0e8248656028", decimals: 18, feeEnabled: true },
        { symbol: "DISABLED", name: "Disabled", address: "0x1111111111111111111111111111111111111111", decimals: 18, feeEnabled: false },
        { symbol: "NEWSTK", name: "New Stock", address: "0x2222222222222222222222222222222222222222", decimals: 18, feeEnabled: true },
      ],
    });
    expect(merged.map(t => t.symbol)).toEqual(["USDT", "XAUM", "NEWSTK"]);
    expect(merged.find(t => t.symbol === "DISABLED")).toBeUndefined();

    // verifyLiveConfig validates XAUM (18 dec) and rejects decimal mismatch (fail-closed)
    const remoteCfg = {
      chain: "bsc",
      chainId: 56,
      enabled: true,
      protocolAdapterAddress: LIVE_BSC_PINS.protocolAdapter,
      forwarderAddress: LIVE_BSC_PINS.forwarder,
      transferLogicVerifyingKey: LIVE_BSC_PINS.transferLogicVerifyingKey,
      ...LIVE_BSC_PINS.feePublicKeys,
      tokens: [
        { symbol: "XAUM", name: "Matrixdock Gold", address: "0x23ae4fd8e7844cdbc97775496ebd0e8248656028", decimals: 18, feeEnabled: true },
        { symbol: "FLOKI", name: "Floki", address: "0xfb5b838b6cfeedc2873ab27866079ac55363d37e", decimals: 9, feeEnabled: true },
      ],
    };
    const verifiedGold = verifyLiveConfig(remoteCfg, "XAUM", 18);
    expect(verifiedGold.token.symbol).toBe("XAUM");
    const verifiedFloki = verifyLiveConfig(remoteCfg, "FLOKI", 9);
    expect(verifiedFloki.token.decimals).toBe(9);
    expect(() => verifyLiveConfig(remoteCfg, "FLOKI", 18)).toThrow(/decimals mismatch/i);
  });
});

describe("v6: Compact v3 multi-asset, theme & individual/group URL fragments", () => {
  beforeAll(async () => {
    await initSdkNode();
  });

  function dummyShare(qty: bigint, seedFill: number): ShareResource {
    return {
      isEphemeral: false,
      quantity: qty.toString(10),
      logicRef: base64.encode(new Uint8Array(32).fill(1)),
      labelRef: base64.encode(new Uint8Array(32).fill(2)),
      valueRef: base64.encode(new Uint8Array(32).fill(3)),
      nonce: base64.encode(new Uint8Array(32).fill(4)),
      randSeed: base64.encode(new Uint8Array(32).fill(seedFill)),
      nkCommitment: base64.encode(new Uint8Array(32).fill(5)),
    };
  }

  it("round-trips non-USDT assets (XAUM gold, NVDAB stock, 9-dec FLOKI) with festive themes and distribution modes", () => {
    const S = randomSeed();
    const parentNf = "ab".repeat(32);

    const goldFrag = encodeCompactFragment({
      S,
      tokenSymbol: "XAUM",
      mode: "equal",
      theme: "wedding",
      distribution: "individual",
      createdAt: 1_800_000_000,
      parentNullifier: parentNf,
      shares: [dummyShare(parseUnits("0.01", 18)!, 7)],
      message: "Happy Wedding — Private Gold Gift",
    });
    const decodedGold = decodeCompactFragment(goldFrag);
    expect(decodedGold.token.symbol).toBe("XAUM");
    expect(decodedGold.token.decimals).toBe(18);
    expect(decodedGold.theme).toBe("wedding");
    expect(decodedGold.distribution).toBe("individual");
    expect(decodedGold.total).toBe(parseUnits("0.01", 18)!);
    expect(decodedGold.message).toBe("Happy Wedding — Private Gold Gift");

    const flokiFrag = encodeCompactFragment({
      S,
      tokenSymbol: "FLOKI",
      mode: "random",
      theme: "team",
      distribution: "group",
      createdAt: 1_800_000_100,
      parentNullifier: parentNf,
      shares: [dummyShare(parseUnits("1000", 9)!, 8), dummyShare(parseUnits("2500", 9)!, 9)],
      message: "Team Drop",
    });
    const decodedFloki = decodeCompactFragment(flokiFrag);
    expect(decodedFloki.token.symbol).toBe("FLOKI");
    expect(decodedFloki.token.decimals).toBe(9);
    expect(decodedFloki.theme).toBe("team");
    expect(decodedFloki.distribution).toBe("group");
    expect(decodedFloki.total).toBe(parseUnits("3500", 9)!);
  });
});

describe("v6: Tamper-evident Selective-Disclosure Proof Receipt", () => {
  it("builds a zero-secret receipt that verifies cleanly and fails closed on any 1-character tamper", () => {
    const receipt = buildSelectiveDisclosureReceipt({
      txHash: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
      mode: "shielded",
      token: LIVE_BSC_PINS.tokens.USDT,
      grossAmount: parseUnits("1.00", 18)!,
      feeAmount: 0n,
      netAmount: parseUnits("1.00", 18)!,
      consumedNullifier: "acfad68361804f933ee183762a3d8704769238950bfc4e191e177d222803c909",
      recipientLabel: "Passkey Identity (anoma1…)",
      claimedAt: 1_800_000_000,
    });

    const json = JSON.stringify(receipt, null, 2);
    const ok = verifySelectiveDisclosureReceipt(json);
    expect(ok.valid).toBe(true);
    expect(ok.checks.every(c => c.pass)).toBe(true);

    // Tampering with amount MUST fail verification immediately
    const tampered = JSON.stringify({ ...receipt, netAmountFormatted: "100.00" });
    const bad = verifySelectiveDisclosureReceipt(tampered);
    expect(bad.valid).toBe(false);
    expect(bad.checks.some(c => c.name === "tamperDigest" && !c.pass)).toBe(true);

    // Leaking a private seed field MUST fail zeroSecrets check
    const leaky = JSON.stringify({ ...receipt, seedHex: "11".repeat(32) });
    const badSecret = verifySelectiveDisclosureReceipt(leaky);
    expect(badSecret.valid).toBe(false);
    expect(badSecret.checks.some(c => c.name === "zeroSecrets" && !c.pass)).toBe(true);
  });
});
