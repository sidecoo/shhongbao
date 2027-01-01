import { beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { base64 } from "@scure/base";
import { TransferLogic, extractUserPublicKeys } from "@anomaorg/anoma-app-sdk";
import {
  ACTION_EXECUTED_TOPIC,
  BSC_OFFICIAL_ASSETS,
  CURRENT_PROJECT_USDT_TX_COUNT,
  LIVE_BSC_PINS,
  buildSelectiveDisclosureReceipt,
  classifyFragment,
  computeNoteCommitmentHex,
  decodeCompactFragment,
  draftLiveWrap,
  encodeCompactFragment,
  encodeEncryptedCompactFragment,
  findBscAssetBySymbol,
  formatUnits,
  initSdkNode,
  maxPacketUnitsForAsset,
  mergeRemoteBscAssets,
  minShareUnitsForAsset,
  parseUnits,
  quantumForAsset,
  randomSeed,
  shareKeyring,
  verifyLiveConfig,
  verifySelectiveDisclosureReceipt,
  verifySelectiveDisclosureReceiptOffline,
  verifySelectiveDisclosureReceiptOnChain,
  type SelectiveDisclosureReceiptV2,
  type ShareResource,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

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
    expect(bad.authenticOnChain).toBe(false);
    expect(bad.checks.some(c => c.name === "formatDigest" && !c.pass)).toBe(true);

    // Offline check MUST NEVER report authenticOnChain=true!
    expect(ok.authenticOnChain).toBe(false);
    expect(ok.verificationLevel).toBe("offline-format-only");

    // Leaking a private seed field MUST fail zeroSecrets check
    const leaky = JSON.stringify({ ...receipt, seedHex: "11".repeat(32) });
    const badSecret = verifySelectiveDisclosureReceipt(leaky);
    expect(badSecret.valid).toBe(false);
    expect(badSecret.checks.some(c => c.name === "zeroSecrets" && !c.pass)).toBe(true);
  });
});

describe("v7 P0-3 + Attack 2: Receipt v2 cryptographic note-opening verification & 1,000,000 USDT forgery rejection", () => {
  beforeAll(async () => {
    await initSdkNode();
  });

  function encodeActionExecutedHex(nullifiers: string[], commitments: string[]): string {
    const padWord = (n: number | bigint) => BigInt(n).toString(16).padStart(64, "0");
    const root = "aa".repeat(32);
    const offNfs = 5 * 32;
    const offConsumedLogic = offNfs + (1 + nullifiers.length) * 32;
    const offCms = offConsumedLogic + 32;
    const offCreatedLogic = offCms + (1 + commitments.length) * 32;
    return `0x${[
      root,
      padWord(offNfs),
      padWord(offConsumedLogic),
      padWord(offCms),
      padWord(offCreatedLogic),
      padWord(nullifiers.length),
      ...nullifiers.map(x => x.replace(/^0x/i, "").toLowerCase()),
      padWord(0),
      padWord(commitments.length),
      ...commitments.map(x => x.replace(/^0x/i, "").toLowerCase()),
      padWord(0),
    ].join("")}`;
  }

  it("REJECTS forged 1,000,000 USDT receipt with real tx hash + fake nullifier + valid local SHA-256", async () => {
    const realTxHash = "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6";
    const realNullifier = "acfad68361804f933ee183762a3d8704769238950bfc4e191e177d222803c909";
    const realCommitment = "12".repeat(32);

    const forged1m = buildSelectiveDisclosureReceipt({
      txHash: realTxHash,
      mode: "shielded",
      token: LIVE_BSC_PINS.tokens.USDT,
      grossAmount: parseUnits("1000000.00", 18)!,
      feeAmount: 0n,
      netAmount: parseUnits("1000000.00", 18)!,
      consumedNullifier: "ff".repeat(32),
      recipientLabel: "Attacker Forged 1,000,000 USDT",
      claimedAt: 1_800_000_000,
    });

    // 1. Offline check explicitly refuses to declare on-chain authenticity
    const offline = verifySelectiveDisclosureReceiptOffline(JSON.stringify(forged1m));
    expect(offline.authenticOnChain).toBe(false);
    expect(offline.verificationLevel).toBe("offline-format-only");

    // 2. On-chain check rejects immediately (no ARM createdNote opening)
    const mockFetch: typeof fetch = (async () =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            status: "0x1",
            blockNumber: "0x87b9d00",
            logs: [
              {
                address: LIVE_BSC_PINS.protocolAdapter,
                topics: [ACTION_EXECUTED_TOPIC],
                data: encodeActionExecutedHex([realNullifier], [realCommitment]),
              },
            ],
          },
        }),
        { status: 200 },
      )) as unknown as typeof fetch;

    const onChainNoNote = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(forged1m), {
      rpcUrls: ["https://mock.bsc.invalid"],
      fetchFn: mockFetch,
    });
    expect(onChainNoNote.valid).toBe(false);
    expect(onChainNoNote.authenticOnChain).toBe(false);
    expect(onChainNoNote.verificationLevel).toBe("failed");

    // 3. Even if attacker fabricates a syntactically valid 1,000,000 USDT createdNote and recomputes commitment + SHA-256,
    //    on-chain ActionExecuted check STILL rejects both the fake nullifier AND fake commitment!
    const fakeNote: ShareResource = {
      isEphemeral: false,
      quantity: parseUnits("1000000.00", 18)!.toString(10),
      logicRef: base64.encode(Uint8Array.from(Buffer.from(LIVE_BSC_PINS.transferLogicVerifyingKey, "hex"))),
      labelRef: forged1m.labelRefB64,
      valueRef: base64.encode(new Uint8Array(32).fill(9)),
      nonce: base64.encode(new Uint8Array(32).fill(8)),
      randSeed: base64.encode(new Uint8Array(32).fill(7)),
      nkCommitment: base64.encode(new Uint8Array(32).fill(6)),
    };
    const forgedWithNote = buildSelectiveDisclosureReceipt({
      txHash: realTxHash,
      mode: "shielded",
      token: LIVE_BSC_PINS.tokens.USDT,
      grossAmount: parseUnits("1000000.00", 18)!,
      feeAmount: 0n,
      netAmount: parseUnits("1000000.00", 18)!,
      consumedNullifier: "ff".repeat(32),
      createdNote: fakeNote,
      recipientLabel: "Attacker Forged 1,000,000 USDT With Fake Note",
      claimedAt: 1_800_000_000,
    });
    const onChainFakeNote = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(forgedWithNote), {
      rpcUrls: ["https://mock.bsc.invalid"],
      fetchFn: mockFetch,
    });
    expect(onChainFakeNote.valid).toBe(false);
    expect(onChainFakeNote.authenticOnChain).toBe(false);
    expect(onChainFakeNote.checks.some(c => c.name === "onChainNullifier" && !c.pass)).toBe(true);
    expect(onChainFakeNote.checks.some(c => c.name === "onChainNoteCommitment" && !c.pass)).toBe(true);
  });

  it("verifies real evidence/openings.json Flow B->C linkage against ActionExecuted logs, rejects +1 wei tamper & RPC outages, and contains zero seeds/keys", async () => {
    const openingsPath = path.resolve(__dirname, "../../../evidence/openings.json");
    const rawText = fs.readFileSync(openingsPath, "utf8");
    // Security invariant: ZERO seeds, ZERO authority private keys, ZERO Flow A secrets in public openings.json
    expect(rawText).not.toMatch(/seedHex|linkSeedHex|effectiveSeedHex|authorityPrivateKey|encryptionPrivateKey|passphrase|7ebebeff/i);

    const doc = JSON.parse(rawText) as { openings: Array<{ id: string; receipt: SelectiveDisclosureReceiptV2 }> };
    expect(doc.openings.length).toBeGreaterThanOrEqual(4);
    const regift = doc.openings.find(o => o.id === "flow-b-regift")!.receipt;
    expect(regift.v).toBe(2);
    expect(regift.createdNote).toBeDefined();
    expect(regift.consumedNote).toBeDefined();
    expect(regift.consumedFromTxHash).toBeDefined();

    const createdCm = computeNoteCommitmentHex(regift.createdNote!);
    const consumedCm = computeNoteCommitmentHex(regift.consumedNote!);

    const mockFetch: typeof fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? "{}")) as { params: [string] };
      const hash = req.params[0].toLowerCase();
      if (hash === regift.txHash.toLowerCase()) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              status: "0x1",
              blockNumber: "0x87ed37e",
              logs: [
                {
                  address: LIVE_BSC_PINS.protocolAdapter,
                  topics: [ACTION_EXECUTED_TOPIC],
                  data: encodeActionExecutedHex([regift.consumedNullifier], [createdCm]),
                },
              ],
            },
          }),
          { status: 200 },
        );
      }
      if (hash === regift.consumedFromTxHash!.toLowerCase()) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              status: "0x1",
              blockNumber: "0x87ed35d",
              logs: [
                {
                  address: LIVE_BSC_PINS.protocolAdapter,
                  topics: [ACTION_EXECUTED_TOPIC],
                  data: encodeActionExecutedHex(["11".repeat(32)], [consumedCm]),
                },
              ],
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: null }), { status: 200 });
    }) as unknown as typeof fetch;

    // Authentic Flow B->C receipt PASSES all on-chain checks including upstream linkage!
    const passRes = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(regift), {
      rpcUrls: ["https://mock.bsc.invalid"],
      fetchFn: mockFetch,
    });
    expect(passRes.valid).toBe(true);
    expect(passRes.authenticOnChain).toBe(true);
    expect(passRes.verificationLevel).toBe("onchain-cryptographic");
    expect(passRes.checks.some(c => c.name === "onChainUpstreamLink" && c.pass)).toBe(true);

    // Tampering by +1 wei (even with recomputed commitment & SHA-256!) is REJECTED!
    const bumped = BigInt(regift.netAmountWei) + 1n;
    const tamper1Wei = buildSelectiveDisclosureReceipt({
      txHash: regift.txHash,
      mode: "shielded",
      token: LIVE_BSC_PINS.tokens.USDT,
      grossAmount: bumped,
      feeAmount: 0n,
      netAmount: bumped,
      consumedNullifier: regift.consumedNullifier,
      createdNote: { ...regift.createdNote!, quantity: bumped.toString(10) },
      recipientLabel: "Tampered +1 wei",
      claimedAt: regift.claimedAt,
    });
    const tamperRes = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(tamper1Wei), {
      rpcUrls: ["https://mock.bsc.invalid"],
      fetchFn: mockFetch,
    });
    expect(tamperRes.valid).toBe(false);
    expect(tamperRes.authenticOnChain).toBe(false);
    expect(tamperRes.checks.some(c => c.name === "onChainNoteCommitment" && !c.pass)).toBe(true);

    // RPC outage MUST fail closed!
    const offlineFail = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(regift), {
      rpcUrls: ["https://offline.invalid"],
      fetchFn: (async () => {
        throw new TypeError("offline");
      }) as unknown as typeof fetch,
    });
    expect(offlineFail.valid).toBe(false);
    expect(offlineFail.authenticOnChain).toBe(false);

    // Verify v2e. encrypted compact fragment round-trip & passphrase gating
    const S = randomSeed();
    const directV2 = encodeCompactFragment({
      S,
      tokenSymbol: "USDT",
      mode: "equal",
      theme: "lunar",
      distribution: "group",
      createdAt: 1_800_000_000,
      parentNullifier: "cd".repeat(32),
      shares: [regift.createdNote!],
      message: "v2e test",
    });
    const wrapped = encodeEncryptedCompactFragment(directV2, "test-judge-pass");
    expect(wrapped.startsWith("v2e.")).toBe(true);
    expect(classifyFragment(wrapped)).toBe("v2-passphrase");
    expect(() => decodeCompactFragment(wrapped)).toThrow("PASSPHRASE_REQUIRED");
    expect(() => decodeCompactFragment(wrapped, { passphrase: "wrong" })).toThrow("WRONG_PASSPHRASE");
    const unwrapped = decodeCompactFragment(wrapped, { passphrase: "test-judge-pass" });
    expect(unwrapped.passphraseProtected).toBe(true);
    expect(Buffer.from(unwrapped.S).toString("hex")).toBe(Buffer.from(S).toString("hex"));
    expect(CURRENT_PROJECT_USDT_TX_COUNT).toBe(6);
  });
});

describe("v6.1: Per-asset packet caps in permit2 (P1-1 regression)", () => {
  let logic: TransferLogic;

  beforeAll(async () => {
    await initSdkNode();
    logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
  });

  it("allows 1,000 PEPE, 30 TUT, and 50 XAN while blocking 25 XAUM (~$88,800) with amount_cap", () => {
    const wallet = "0xb892BaBCccf960df10f84830060B5287416e2939";
    const pub = extractUserPublicKeys(shareKeyring(randomSeed(), 0));
    const pepe = findBscAssetBySymbol("PEPE")!;
    const tut = findBscAssetBySymbol("TUT")!;
    const xan = findBscAssetBySymbol("XAN")!;
    const xaum = findBscAssetBySymbol("XAUM")!;

    expect(maxPacketUnitsForAsset(pepe)).toBeGreaterThanOrEqual(parseUnits("1000", pepe.decimals)!);
    expect(maxPacketUnitsForAsset(tut)).toBeGreaterThanOrEqual(parseUnits("30", tut.decimals)!);
    expect(maxPacketUnitsForAsset(xan)).toBeGreaterThanOrEqual(parseUnits("50", xan.decimals)!);
    expect(maxPacketUnitsForAsset(xaum)).toBeLessThan(parseUnits("1", xaum.decimals)!);

    // 1,000 PEPE, 30 TUT, 50 XAN, and 0.0005 XAUM MUST pass draftLiveWrap cleanly
    expect(() =>
      draftLiveWrap({ logic, token: pepe, wallet, amount: parseUnits("1000", pepe.decimals)!, receiverPub: pub }),
    ).not.toThrow();
    expect(() =>
      draftLiveWrap({ logic, token: tut, wallet, amount: parseUnits("30", tut.decimals)!, receiverPub: pub }),
    ).not.toThrow();
    expect(() =>
      draftLiveWrap({ logic, token: xan, wallet, amount: parseUnits("50", xan.decimals)!, receiverPub: pub }),
    ).not.toThrow();
    expect(() =>
      draftLiveWrap({ logic, token: xaum, wallet, amount: parseUnits("0.0005", xaum.decimals)!, receiverPub: pub }),
    ).not.toThrow();

    // 25 XAUM (~$88,800) MUST be rejected with amount_cap
    expect(() =>
      draftLiveWrap({ logic, token: xaum, wallet, amount: parseUnits("25", xaum.decimals)!, receiverPub: pub }),
    ).toThrow(/amount_cap/);
  });
});
