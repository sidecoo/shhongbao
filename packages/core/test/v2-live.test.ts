import { beforeAll, describe, expect, it } from "vitest";
import fc from "fast-check";
import {
  AuthorityVerifyingKey,
  TransferLogic,
  calculateLabelRef,
  calculateValueRefFromAuth,
  calculateValueRefFromUserAddress,
  encodePayAddress,
  extractUserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { base64 } from "@scure/base";
import {
  LIVE_BSC_PINS,
  LIVE_MIN_SHARE_UNITS,
  LIVE_RANDOM_QUANTUM,
  MAX_LIVE_PACKET_UNITS,
  MAX_LIVE_SPLIT_FEE_UNITS,
  MAX_LIVE_UNWRAP_FEE_UNITS,
  PERMIT2_ADDRESS,
  PERMIT2_WITNESS_TYPE,
  assertLiveWrapRequest,
  buildClaimToEvmParameters,
  buildLiveShieldedClaimParameters,
  buildLiveSplitParameters,
  buildPermit2TypedData,
  classifyFragment,
  decodeCompactFragment,
  deterministicRandSeed,
  draftLiveWrap,
  encodeCompactFragment,
  encodeNonceBitmapCall,
  encodePermit2Data,
  evaluateAdapterHealth,
  formatPayFingerprint,
  formatUnits,
  independentAnomaValueRef,
  independentEvmValueRef,
  independentLabelRef,
  initSdkNode,
  inspectPayAddress,
  isPauseError,
  isPermit2NonceUsed,
  isScreeningError,
  nonceBitmapCoords,
  normalizeStrictEvmAddress,
  paddingKeyring,
  parseUnits,
  passphraseSeed,
  randomSeed,
  rootKeyring,
  shareKeyring,
  splitQuantizedAmounts,
  toHexStr,
  uncompressSecp256k1,
  verifyLiveConfig,
} from "../src/index.js";

let logic: TransferLogic;

beforeAll(async () => {
  await initSdkNode();
  logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
});

describe("units (6 & 18 decimal precision)", () => {
  for (const decimals of [6, 18] as const) {
    it(`round-trips parseUnits <-> formatUnits for decimals=${decimals}`, () => {
      const unit = 10n ** BigInt(decimals);
      expect(parseUnits("1", decimals)).toBe(unit);
      expect(parseUnits("0.05", decimals)).toBe(5n * 10n ** BigInt(decimals - 2));
      expect(parseUnits("25.00", decimals)).toBe(25n * unit);
      expect(parseUnits("1.234567", decimals)).toBe(decimals === 6 ? 1_234_567n : 1_234_567n * 10n ** 12n);
      expect(parseUnits("-1", decimals)).toBeUndefined();
      expect(parseUnits("1e6", decimals)).toBeUndefined();
      expect(parseUnits("abc", decimals)).toBeUndefined();
      expect(parseUnits(`1.${"1".repeat(decimals + 1)}`, decimals)).toBeUndefined();

      fc.assert(
        fc.property(fc.bigInt({ min: 0n, max: 1000n * unit }), v => {
          const s = formatUnits(v, decimals, { minFractionDigits: 0, maxFractionDigits: decimals });
          expect(parseUnits(s, decimals)).toBe(v);
        }),
        { numRuns: 100 },
      );
    });
  }

  it("splitQuantizedAmounts produces exact multiples of 0.01 USDT (10^16 wei) and conserves total", () => {
    const total = parseUnits("5.00", 18)!;
    const parts = splitQuantizedAmounts({
      total,
      n: 4,
      min: LIVE_MIN_SHARE_UNITS,
      quantum: LIVE_RANDOM_QUANTUM,
      mode: "random",
    });
    expect(parts).toHaveLength(4);
    expect(parts.reduce((a, b) => a + b, 0n)).toBe(total);
    for (const p of parts) {
      expect(p >= LIVE_MIN_SHARE_UNITS).toBe(true);
      expect(p % LIVE_RANDOM_QUANTUM).toBe(0n);
    }
    expect(() =>
      splitQuantizedAmounts({
        total: total + 1n,
        n: 4,
        min: LIVE_MIN_SHARE_UNITS,
        quantum: LIVE_RANDOM_QUANTUM,
        mode: "random",
      }),
    ).toThrow(/multiple of quantum/);
  });
});

describe("live-pins & v2.0.2 adapter pre-check", () => {
  const w0 = "0x" + "0".repeat(64);
  const w1 = "0x" + "0".repeat(63) + "1";
  const wSel = "0x2f34b762" + "0".repeat(56);

  it("evaluates ProtocolAdapter health fail-closed", () => {
    expect(evaluateAdapterHealth({ paused: w0, verifierPaused: w0, selector: wSel })).toEqual({
      ok: true,
      verifierSelector: "0x2f34b762",
    });
    expect(evaluateAdapterHealth({ paused: w1, verifierPaused: w0, selector: wSel }).ok).toBe(false);
    expect(evaluateAdapterHealth({ paused: w0, verifierPaused: w1, selector: wSel }).ok).toBe(false);
    expect(evaluateAdapterHealth({ paused: w0, verifierPaused: w0, selector: w0 }).ok).toBe(false);
    expect(evaluateAdapterHealth({ paused: null, verifierPaused: w0, selector: wSel }).ok).toBe(false);
  });

  it("cross-checks remote BSC config, pinned feePublicKeys (H1), and on-chain decimals fail-closed", () => {
    const good = {
      chain: "bsc",
      chainId: 56,
      enabled: true,
      protocolAdapterAddress: LIVE_BSC_PINS.protocolAdapter,
      forwarderAddress: LIVE_BSC_PINS.forwarder,
      transferLogicVerifyingKey: LIVE_BSC_PINS.transferLogicVerifyingKey,
      ...LIVE_BSC_PINS.feePublicKeys,
      tokens: [{ symbol: "USDT", address: LIVE_BSC_PINS.tokens.USDT.address, decimals: 18 }],
      settings: { maxResources: 50 },
    };
    const verified = verifyLiveConfig(good, "USDT", 18);
    expect(verified.token.decimals).toBe(18);
    expect(verified.maxResources).toBe(50);

    expect(() => verifyLiveConfig(good, "USDT", 6)).toThrow(/decimals mismatch/);
    expect(() => verifyLiveConfig({ ...good, forwarderAddress: "0x" + "1".repeat(40) }, "USDT", 18)).toThrow(/forwarder/);
    expect(() => verifyLiveConfig({ ...good, protocolAdapterAddress: "0x" + "1".repeat(40) }, "USDT", 18)).toThrow(/protocolAdapter/);
    expect(() => verifyLiveConfig({ ...good, transferLogicVerifyingKey: "aa".repeat(32) }, "USDT", 18)).toThrow(/verifying key/);
    // H1 regression: attacker swapping fee receiver public key fails closed
    expect(() => verifyLiveConfig({ ...good, feeAuthorityPk: "03" + "33".repeat(32) }, "USDT", 18)).toThrow(/feePublicKeys/);
    expect(() => verifyLiveConfig({ ...good, feeDiscoveryPk: "02" + "11".repeat(32) }, "USDT", 18)).toThrow(/feePublicKeys/);
  });

  it("classifies screening and pause error messages without false positives (L4)", () => {
    expect(isScreeningError("The transaction was rejected by address screening.")).toBe(true);
    expect(isScreeningError("network timeout")).toBe(false);
    expect(isPauseError("execution reverted: RiscZeroVerifierPaused()")).toBe(true);
    expect(isPauseError("EnforcedPause")).toBe(true);
    expect(isPauseError("Your user profile is paused for review")).toBe(false);
  });

  it("enforces deterministic randSeed (C2/M1/L9), hard fee ceilings (H1), and strict EIP-55 checksums (L8)", () => {
    const S = randomSeed();
    expect(deterministicRandSeed(S, "share/0")).toBe(deterministicRandSeed(S, "share/0"));
    expect(deterministicRandSeed(S, "share/0")).not.toBe(deterministicRandSeed(S, "share/1"));
    expect(deterministicRandSeed(S, "pad/0")).not.toBe(deterministicRandSeed(S, "share/0"));

    // L8: lowercase & valid EIP-55 accepted; corrupted mixed-case checksum rejected
    expect(normalizeStrictEvmAddress("0xb892babcccf960df10f84830060b5287416e2939")).toBe("0xb892BaBCccf960df10f84830060B5287416e2939");
    expect(normalizeStrictEvmAddress("0xb892BaBCccf960df10f84830060B5287416e2939")).toBe("0xb892BaBCccf960df10f84830060B5287416e2939");
    expect(() => normalizeStrictEvmAddress("0xB892BaBCccf960df10f84830060B5287416e2939")).toThrow(/bad_receiver_evm/);

    // H1: buildLiveSplitParameters & buildClaimToEvmParameters enforce hard fee ceilings
    const root = rootKeyring(S);
    const wrapDraft = draftLiveWrap({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amount: parseUnits("2.00", 18)!,
      receiverPub: extractUserPublicKeys(root),
      createdRandSeed: deterministicRandSeed(S, "step1"),
    });
    const feePub = extractUserPublicKeys(shareKeyring(S, 99));
    const splitA = buildLiveSplitParameters({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      root,
      rootResource: wrapDraft.createdResource,
      S,
      amounts: [parseUnits("0.50", 18)!, parseUnits("0.50", 18)!],
      feeAmount: parseUnits("0.015", 18)!,
      feePublicKeys: feePub,
      pad: true,
    });
    const splitB = buildLiveSplitParameters({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      root,
      rootResource: wrapDraft.createdResource,
      S,
      amounts: [parseUnits("0.50", 18)!, parseUnits("0.50", 18)!],
      feeAmount: parseUnits("0.015", 18)!,
      feePublicKeys: feePub,
      pad: true,
    });
    // C2/M1/L9: deterministic randSeed makes shares and padding 100% reproducible from S!
    expect(splitA.shares).toEqual(splitB.shares);
    expect(splitA.paddingShares).toEqual(splitB.paddingShares);
    expect(splitA.actionTreeRoot).toBe(splitB.actionTreeRoot);

    // H1: fee exceeding MAX_LIVE_SPLIT_FEE_UNITS rejected fail-closed
    expect(() =>
      buildLiveSplitParameters({
        logic,
        token: LIVE_BSC_PINS.tokens.USDT,
        root,
        rootResource: wrapDraft.createdResource,
        S,
        amounts: [parseUnits("0.50", 18)!, parseUnits("0.50", 18)!],
        feeAmount: MAX_LIVE_SPLIT_FEE_UNITS + 1n,
        feePublicKeys: feePub,
        pad: true,
      }),
    ).toThrow(/hard safety cap/);

    // H1: unwrap fee exceeding MAX_LIVE_UNWRAP_FEE_UNITS rejected fail-closed
    expect(() =>
      buildClaimToEvmParameters({
        logic,
        token: LIVE_BSC_PINS.tokens.USDT,
        keyring: shareKeyring(S, 0),
        share: splitA.shares[0]!,
        receiverAddress: "0xb892BaBCccf960df10f84830060B5287416e2939",
        feeAmount: MAX_LIVE_UNWRAP_FEE_UNITS + 1n,
        feePublicKeys: feePub,
      }),
    ).toThrow(/hard safety cap/);
  });
});

describe("independent refs, Permit2, and live builders (B1/B2/B4/B6)", () => {
  const wallet = "0xb892BaBCccf960df10f84830060B5287416e2939";
  const feePub = {
    discoveryPublicKey: new Uint8Array(33).fill(2),
    encryptionPublicKey: new Uint8Array(33).fill(2),
    authorityPublicKey: new Uint8Array(33).fill(3),
    nullifierKeyCommitment: new Uint8Array(32).fill(4),
  };

  it("matches SDK calculateLabelRef, calculateValueRefFromAuth, and calculateValueRefFromUserAddress byte-for-byte", () => {
    const S = randomSeed();
    const kr = shareKeyring(S, 0);
    const pub = extractUserPublicKeys(kr);

    const sdkLabel = base64.encode(calculateLabelRef(LIVE_BSC_PINS.forwarder, LIVE_BSC_PINS.tokens.USDT.address).toBytes());
    expect(independentLabelRef(LIVE_BSC_PINS.forwarder, LIVE_BSC_PINS.tokens.USDT.address)).toBe(sdkLabel);

    const sdkVal = base64.encode(
      calculateValueRefFromAuth(new AuthorityVerifyingKey(pub.authorityPublicKey), `0x${toHexStr(pub.encryptionPublicKey)}`).toBytes(),
    );
    expect(independentAnomaValueRef(pub)).toBe(sdkVal);
    expect(uncompressSecp256k1(pub.authorityPublicKey)).toHaveLength(65);

    const sdkEvmVal = base64.encode(calculateValueRefFromUserAddress(wallet).toBytes());
    expect(independentEvmValueRef(wallet)).toBe(sdkEvmVal);
  });

  it("computes Permit2 typed data and nonceBitmap coordinates accurately", () => {
    const nonce = new Uint8Array(32);
    nonce[31] = 13; // bit 13 in word 0
    nonce[30] = 2; // word 2
    const nonceBig = (2n << 8n) + 13n;
    expect(nonceBitmapCoords(nonceBig)).toEqual({ wordPos: 2n, bitPos: 13 });
    expect(encodeNonceBitmapCall(wallet, nonceBig)).toMatch(/^0x4fe02b44/);
    const bitSetWord = "0x" + (1n << 13n).toString(16).padStart(64, "0");
    const bitClearWord = "0x" + "0".repeat(64);
    expect(isPermit2NonceUsed(bitSetWord, nonceBig)).toBe(true);
    expect(isPermit2NonceUsed(bitClearWord, nonceBig)).toBe(false);

    const typed = buildPermit2TypedData({
      chainId: 56,
      token: LIVE_BSC_PINS.tokens.USDT.address,
      amount: 10n ** 18n,
      spender: LIVE_BSC_PINS.forwarder,
      nonceBytes: nonce,
      deadline: 1800000000,
      actionTreeRoot: "0x" + "ab".repeat(32),
    });
    expect(typed.domain.verifyingContract).toBe(PERMIT2_ADDRESS);
    expect(typed.message.nonce).toBe(nonceBig.toString(10));
    expect(PERMIT2_WITNESS_TYPE).toContain("Witness(bytes32 actionTreeRoot)");

    const p2 = encodePermit2Data(nonce, 1800000000, "0x" + "cd".repeat(65));
    expect(base64.decode(p2.nonce)).toEqual(nonce);
    expect(base64.decode(p2.signature)).toHaveLength(65);
  });

  it("drafts 1->1 Live Wrap with throwaway wrapKey, splits with 1-wei padding (B1), and supports Unwrap & Shielded claims", () => {
    const S = randomSeed();
    const rk = rootKeyring(S);
    const rootPub = extractUserPublicKeys(rk);
    const feeEst = 20_000_000_000_000_000n; // 0.02 USDT
    const shareSum = 500_000_000_000_000_000n; // 0.50 USDT
    const padBuffer = 10n; // 10 wei covers padding pieces
    const wrapTotal = shareSum + feeEst + padBuffer;

    const draft = draftLiveWrap({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      wallet,
      amount: wrapTotal,
      receiverPub: rootPub,
    });
    const fakePermit = encodePermit2Data(new Uint8Array(32).fill(7), 1800000000, "0x" + "11".repeat(65));
    const wrapParams = draft.finish(fakePermit);
    expect(wrapParams.resources).toHaveLength(2);
    // Rejects exceeding MAX_LIVE_PACKET_UNITS
    expect(() =>
      assertLiveWrapRequest(wrapParams, {
        wallet,
        token: LIVE_BSC_PINS.tokens.USDT.address,
        forwarder: LIVE_BSC_PINS.forwarder,
        logicRefHex: LIVE_BSC_PINS.transferLogicVerifyingKey,
        amount: MAX_LIVE_PACKET_UNITS + 1n,
        receiverPub: rootPub,
      }),
    ).toThrow(/amount_cap/);

    // B1 regression: 5 shares + 1 fee output = 6 outputs -> tier 8 -> 2 padding outputs (1 wei + 9 wei)
    const feeKey = extractUserPublicKeys(paddingKeyring(S, 99));
    const fiveAmounts = Array(5).fill(100_000_000_000_000_000n);
    const split = buildLiveSplitParameters({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      root: rk,
      rootResource: draft.createdResource,
      S,
      amounts: fiveAmounts,
      feeAmount: feeEst,
      feePublicKeys: feeKey,
      pad: true,
    });
    expect(split.tier).toBe(8);
    expect(split.createdCount).toBe(8);
    expect(split.shares).toHaveLength(5);
    expect(split.paddingCount).toBe(2);
    expect(split.paddingTotalWei).toBe(padBuffer);

    // Zero-gas Unwrap claim on share #0
    const unwrap = buildClaimToEvmParameters({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      keyring: shareKeyring(S, 0),
      share: split.shares[0]!,
      receiverAddress: wallet.toLowerCase(),
      feeAmount: 14_000_000_000_000_000n,
      feePublicKeys: feeKey,
    });
    expect(unwrap.netAmount).toBe(86_000_000_000_000_000n);
    expect(unwrap.params.resources).toHaveLength(3);

    // Zero-fee Shielded claim on share #1
    const recipient = extractUserPublicKeys(shareKeyring(randomSeed(), 0));
    const shielded = buildLiveShieldedClaimParameters({
      logic,
      token: LIVE_BSC_PINS.tokens.USDT,
      keyring: shareKeyring(S, 1),
      share: split.shares[1]!,
      recipient,
    });
    expect(shielded.netAmount).toBe(100_000_000_000_000_000n);
    expect(shielded.params.resources).toHaveLength(2);
    expect(feePub.authorityPublicKey).toHaveLength(33);
  });
});

describe("compact URL #fragment manifest (zero-backend Live links)", () => {
  it("round-trips N=1, N=4, N=16 direct links byte-for-byte with SDK resources", () => {
    for (const N of [1, 4, 16] as const) {
      const S = randomSeed();
      const rk = rootKeyring(S);
      const feeKey = extractUserPublicKeys(paddingKeyring(S, 99));
      const amounts = Array(N).fill(50_000_000_000_000_000n);
      const total = amounts.reduce((a, b) => a + b, 0n);
      const wrap = draftLiveWrap({
        logic,
        token: LIVE_BSC_PINS.tokens.USDT,
        wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
        amount: total + (N === 1 ? 0n : 20_000_000_000_000_000n + 32n),
        receiverPub: extractUserPublicKeys(N === 1 ? shareKeyring(S, 0) : rk),
      });

      const parentNf = N === 1 ? wrap.wrapNullifier : "";
      let shares = [wrap.createdResource];
      let actualParentNf = parentNf;
      if (N > 1) {
        const split = buildLiveSplitParameters({
          logic,
          token: LIVE_BSC_PINS.tokens.USDT,
          root: rk,
          rootResource: wrap.createdResource,
          S,
          amounts,
          feeAmount: 20_000_000_000_000_000n,
          feePublicKeys: feeKey,
          pad: false,
        });
        shares = split.shares;
        actualParentNf = split.rootNullifier;
      }

      const frag = encodeCompactFragment({
        S,
        tokenSymbol: "USDT",
        mode: "equal",
        createdAt: 1797690000,
        parentNullifier: actualParentNf,
        shares,
        message: "Year of the Horse",
      });
      expect(classifyFragment(frag)).toBe("v2-direct");
      if (N === 4) expect(frag.length).toBeLessThan(360);
      if (N === 16) expect(frag.length).toBeLessThan(1100);

      const decoded = decodeCompactFragment(frag);
      expect(decoded.N).toBe(N);
      expect(decoded.total).toBe(total);
      expect(decoded.message).toBe("Year of the Horse");
      expect(decoded.shares).toEqual(shares);
    }
  });

  it("encrypts and unlocks passphrase-protected v2p links, rejecting wrong passphrases", () => {
    const SLink = randomSeed();
    const pw = "horse-2026";
    const SEff = passphraseSeed(SLink, pw);
    const wrap = draftLiveWrap({
      logic,
      token: LIVE_BSC_PINS.tokens.USDC,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amount: 100_000_000_000_000_000n,
      receiverPub: extractUserPublicKeys(shareKeyring(SEff, 0)),
    });

    const frag = encodeCompactFragment({
      S: SLink,
      tokenSymbol: "USDC",
      mode: "equal",
      createdAt: 1797690000,
      parentNullifier: wrap.wrapNullifier,
      shares: [wrap.createdResource],
      message: "Secret envelope",
      passphrase: pw,
    });
    expect(classifyFragment(frag)).toBe("v2-passphrase");
    expect(() => decodeCompactFragment(frag)).toThrow("PASSPHRASE_REQUIRED");
    expect(() => decodeCompactFragment(frag, { passphrase: "wrong" })).toThrow("WRONG_PASSPHRASE");

    const unlocked = decodeCompactFragment(frag, { passphrase: pw });
    expect(unlocked.passphraseProtected).toBe(true);
    expect(unlocked.token.symbol).toBe("USDC");
    expect(unlocked.shares).toEqual([wrap.createdResource]);
  });
});

describe("Pay Address 10+10 fingerprint & diagnostics", () => {
  it("formats valid Pay Address and explains specific errors on invalid inputs", () => {
    const addr = encodePayAddress(extractUserPublicKeys(shareKeyring(randomSeed(), 0)));
    const ok = inspectPayAddress(addr);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.fingerprint).toBe(formatPayFingerprint(addr));
      expect(ok.fingerprint.split(" … ")).toHaveLength(2);
    }
    expect(inspectPayAddress("")).toMatchObject({ ok: false, code: "empty" });
    expect(inspectPayAddress("0x1234")).toMatchObject({ ok: false, code: "bad_chars" });
    expect(inspectPayAddress("abc123")).toMatchObject({ ok: false, code: "too_short" });
    const badCheck = addr.slice(0, -1) + (addr.endsWith("1") ? "2" : "1");
    expect(inspectPayAddress(badCheck)).toMatchObject({ ok: false, code: "bad_checksum" });
  });
});
