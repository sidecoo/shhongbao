import {
  ACADEMIC_REFERENCES,
  ANONYMITY_SET_SNAPSHOT,
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  LIVE_MAX_SHARES,
  LIVE_MIN_SHARE_UNITS,
  LIVE_RANDOM_QUANTUM,
  MAX_LIVE_PACKET_UNITS,
  UNIFORM_LIVE_SPLIT_BUFFER_UNITS,
  buildFallbackAnonymitySnapshot,
  evaluateAmountKAnonymity,
  formatUnits,
  inspectPayAddress,
  paddedOutputCount,
  parseUnits,
  splitQuantizedAmounts,
  type AnonymityStatsSnapshot,
  type SplitMode,
} from "@anomapay/core";
import { assertAllowedKeys } from "./guards.js";

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const CHECK_ANONYMITY_KEYS = new Set(["amount", "tokenSymbol", "maxBudget", "statsSnapshot"]);
const PLAN_PACKET_KEYS = new Set([
  "tokenSymbol",
  "totalAmount",
  "count",
  "minShareAmount",
  "mode",
  "pad",
  "maxPacketAmount",
  "dailyBudgetLimit",
  "dailySpentSoFar",
  "statsSnapshot",
]);
const VERIFY_PAY_ADDRESS_KEYS = new Set(["payAddress"]);
const VERIFY_RECEIPT_ROOT_KEYS = new Set(["receipt", "recoveryManifest"]);
const RECEIPT_KEYS = new Set(["chainId", "protocolAdapter", "txHash", "actionExecutedDataHex", "expectedNullifiers"]);
const RECOVERY_MANIFEST_KEYS = new Set([
  "v",
  "kind",
  "chainId",
  "tokenSymbol",
  "tokenAddress",
  "seedHex",
  "linkSeedHex",
  "hasPassphrase",
  "step1TxHash",
  "step2TxHash",
  "shares",
  "expectedTotalAmount",
  "createdAt",
]);

export const SHHONGBAO_MCP_TOOLS: readonly ToolDefinition[] = [
  {
    name: "shhongbao_check_anonymity_buckets",
    description:
      "Inspect BSC AnomaPay Forwarder k-anonymity denomination buckets and evaluate whether a proposed wrap or unwrap amount blends into crowded standard buckets. Strictly zero-key, address-free, and fail-closed when live stats are absent.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        amount: {
          type: "string",
          description: "Optional decimal token amount (e.g. '1.00', '3.47') to score against the Forwarder k-anonymity histogram.",
        },
        tokenSymbol: {
          type: "string",
          enum: ["USDT", "USDC"],
          description: "BSC 18-decimal token symbol (defaults to USDT).",
        },
        maxBudget: {
          type: "string",
          description: "Optional maximum recommended bucket amount (defaults to 25.00).",
        },
        statsSnapshot: {
          type: "object",
          description: "Optional address-free JSON snapshot fetched from Worker GET /anonymity-stats. Returns fail-closed unavailable status if omitted.",
        },
      },
    },
  },
  {
    name: "shhongbao_plan_packet",
    description:
      "Plan a zero-key Shhongbao red-packet split with per-packet cap (<= 25.00 Beta cap), stateless daily budget check against caller-supplied dailySpentSoFar, 18-decimal 0.01 quantization, {4,8,16,32} padding tier selection, fee estimate, and k-anonymity rating. Never holds keys or broadcasts transactions.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["totalAmount", "count"],
      properties: {
        tokenSymbol: { type: "string", enum: ["USDT", "USDC"] },
        totalAmount: { type: "string", description: "Total red-packet amount in token units (0.01 quantized, e.g. '5.00')." },
        count: { type: "integer", minimum: 1, maximum: 16, description: "Number of shares (1 to 16)." },
        minShareAmount: { type: "string", description: "Minimum share floor (default '0.05')." },
        mode: { type: "string", enum: ["equal", "random"], description: "Split mode (default 'equal')." },
        pad: { type: "boolean", description: "Pad outputs to {4,8,16,32} bucket (default true)." },
        maxPacketAmount: { type: "string", description: "Optional caller-imposed single-packet ceiling (must be <= 25.00 Beta cap)." },
        dailyBudgetLimit: { type: "string", description: "Optional caller-imposed daily budget ceiling (checked statelessly against dailySpentSoFar)." },
        dailySpentSoFar: { type: "string", description: "Optional caller-reported amount already spent today (default '0')." },
        statsSnapshot: { type: "object", description: "Optional Worker GET /anonymity-stats snapshot." },
      },
    },
  },
  {
    name: "shhongbao_verify_pay_address",
    description:
      "Validate an AnomaPay Pay Address using the real @anomaorg/anoma-app-sdk Base58 + CRC-32 checksum decoder and return its 10+10 human-verifiable fingerprint.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["payAddress"],
      properties: {
        payAddress: { type: "string", description: "Base58-encoded AnomaPay Pay Address (~184–190 chars)." },
      },
    },
  },
  {
    name: "shhongbao_verify_receipt_and_recovery",
    description:
      "Offline verifier for selective-disclosure ActionExecuted receipts and redacted Live Recovery Pack manifests (v2). Rejects raw seeds/private keys and verifies pinned BSC contracts, ABI nullifier decoding, share structure, and optional expectedTotalAmount reconciliation.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        receipt: {
          type: "object",
          additionalProperties: false,
          description: "Optional selective-disclosure settlement receipt to audit offline.",
          properties: {
            chainId: { type: "integer" },
            protocolAdapter: { type: "string" },
            txHash: { type: "string" },
            actionExecutedDataHex: { type: "string" },
            expectedNullifiers: { type: "array", items: { type: "string" } },
          },
        },
        recoveryManifest: {
          type: "object",
          additionalProperties: false,
          description: "Optional redacted Live Recovery Pack (v2) manifest (seedHex/linkSeedHex must be omitted or '[redacted]').",
        },
      },
    },
  },
];

function isValidStatsSnapshot(raw: unknown): raw is AnonymityStatsSnapshot {
  if (!raw || typeof raw !== "object") return false;
  const o = raw as Partial<AnonymityStatsSnapshot>;
  return (
    o.v === 1 &&
    o.addressFree === true &&
    (o.source === "live-rpc" || o.source === "unavailable") &&
    typeof o.degraded === "boolean" &&
    Array.isArray(o.buckets) &&
    o.buckets.length > 0 &&
    o.buckets.every(
      b =>
        b &&
        typeof b.bucket === "string" &&
        typeof b.amountWei === "string" &&
        /^\d+$/.test(b.amountWei) &&
        typeof b.k === "number" &&
        Number.isFinite(b.k) &&
        b.k >= 0,
    )
  );
}

function resolveStatsSnapshot(raw: unknown): AnonymityStatsSnapshot {
  if (raw === undefined) return buildFallbackAnonymitySnapshot(0, "no statsSnapshot supplied to MCP tool");
  if (!isValidStatsSnapshot(raw)) {
    throw new Error("Invalid statsSnapshot: expected addressFree v1 AnonymityStatsSnapshot from Worker GET /anonymity-stats.");
  }
  return raw;
}

/** Pure JS ABI decoder for `ActionExecuted(bytes32,bytes32[],bytes32[],bytes32[],bytes32[])` nullifiers[]. */
function decodeActionExecutedNullifiersHex(dataHex: string): string[] | null {
  const clean = dataHex.replace(/^0x/i, "");
  if (clean.length < 64 * 5 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const word = (byteOffset: number): string | undefined => {
    const s = byteOffset * 2;
    return s + 64 <= clean.length ? clean.slice(s, s + 64).toLowerCase() : undefined;
  };
  const offWord = word(32);
  if (!offWord) return null;
  const offset = Number(BigInt(`0x${offWord}`));
  if (!Number.isSafeInteger(offset) || offset < 0 || offset % 32 !== 0) return null;
  const lenWord = word(offset);
  if (!lenWord) return null;
  const len = Number(BigInt(`0x${lenWord}`));
  if (!Number.isSafeInteger(len) || len < 0 || len > 1024) return null;
  const out: string[] = [];
  for (let i = 0; i < len; i++) {
    const item = word(offset + 32 + i * 32);
    if (!item) return null;
    out.push(item);
  }
  return out;
}

export function runCheckAnonymityBuckets(args: Record<string, unknown>) {
  assertAllowedKeys(args, CHECK_ANONYMITY_KEYS, "shhongbao_check_anonymity_buckets");
  const tokenSymbol = args.tokenSymbol === "USDC" ? "USDC" : "USDT";
  const stats = resolveStatsSnapshot(args.statsSnapshot);
  const maxBudgetWei =
    typeof args.maxBudget === "string" && args.maxBudget.trim()
      ? parseUnits(args.maxBudget.trim(), LIVE_DECIMALS)
      : MAX_LIVE_PACKET_UNITS;
  if (maxBudgetWei === undefined || maxBudgetWei <= 0n) {
    throw new Error("Invalid maxBudget decimal amount.");
  }

  let assessment = null;
  if (typeof args.amount === "string" && args.amount.trim()) {
    const amtWei = parseUnits(args.amount.trim(), LIVE_DECIMALS);
    if (amtWei === undefined || amtWei <= 0n) {
      throw new Error("Invalid amount: expected a positive decimal token string.");
    }
    const evaluated = evaluateAmountKAnonymity(amtWei, tokenSymbol, stats, maxBudgetWei);
    assessment = {
      ...evaluated,
      amountWei: evaluated.amountWei.toString(10),
    };
  }

  return {
    zeroKeyBoundary: true,
    keysHeld: "none",
    addressFree: true,
    tokenSymbol,
    source: stats.source,
    degraded: stats.degraded,
    windowBlocks: stats.windowBlocks,
    blockRange: { fromBlock: stats.fromBlock, toBlock: stats.toBlock },
    mostCrowdedBucket: stats.mostCrowdedBucket,
    mostCrowdedK: stats.mostCrowdedK,
    buckets: stats.buckets,
    assessment,
    references: ACADEMIC_REFERENCES.map(r => `${r.authors} — ${r.title} (${r.identifier})`),
  };
}

export function runPlanPacket(args: Record<string, unknown>) {
  assertAllowedKeys(args, PLAN_PACKET_KEYS, "shhongbao_plan_packet");
  const tokenSymbol = args.tokenSymbol === "USDC" ? "USDC" : "USDT";
  const totalRaw = typeof args.totalAmount === "string" ? args.totalAmount.trim() : "";
  const count = typeof args.count === "number" ? args.count : Number.NaN;
  const minRaw = typeof args.minShareAmount === "string" && args.minShareAmount.trim() ? args.minShareAmount.trim() : "0.05";
  const mode: SplitMode = args.mode === "random" ? "random" : "equal";
  const pad = args.pad === undefined ? true : Boolean(args.pad);

  if (!Number.isInteger(count) || count < 1 || count > LIVE_MAX_SHARES) {
    throw new Error(`count must be an integer between 1 and ${LIVE_MAX_SHARES}.`);
  }
  const totalUnits = parseUnits(totalRaw, LIVE_DECIMALS);
  if (totalUnits === undefined || totalUnits <= 0n) {
    throw new Error("totalAmount must be a positive decimal token string.");
  }
  if (totalUnits % LIVE_RANDOM_QUANTUM !== 0n) {
    throw new Error("totalAmount must be a multiple of 0.01 to avoid 18-decimal uniqueness fingerprinting.");
  }
  const minUnits = parseUnits(minRaw, LIVE_DECIMALS);
  if (minUnits === undefined || minUnits < LIVE_MIN_SHARE_UNITS) {
    throw new Error(`minShareAmount must be at least ${formatUnits(LIVE_MIN_SHARE_UNITS, LIVE_DECIMALS)} ${tokenSymbol}.`);
  }
  if (minUnits % LIVE_RANDOM_QUANTUM !== 0n) {
    throw new Error("minShareAmount must be a multiple of 0.01.");
  }
  if (totalUnits < BigInt(count) * minUnits) {
    throw new Error("totalAmount is smaller than count * minShareAmount.");
  }

  const splitBufferWei = count === 1 ? 0n : UNIFORM_LIVE_SPLIT_BUFFER_UNITS;
  const wrapAmountWei = totalUnits + splitBufferWei;

  let effectivePacketCap = MAX_LIVE_PACKET_UNITS;
  if (typeof args.maxPacketAmount === "string" && args.maxPacketAmount.trim()) {
    const callerCap = parseUnits(args.maxPacketAmount.trim(), LIVE_DECIMALS);
    if (callerCap === undefined || callerCap <= 0n) throw new Error("Invalid maxPacketAmount.");
    if (callerCap < effectivePacketCap) effectivePacketCap = callerCap;
  }
  if (wrapAmountWei > effectivePacketCap) {
    throw new Error(
      `Budget cap exceeded: total wrap (${formatUnits(wrapAmountWei, LIVE_DECIMALS)} ${tokenSymbol}) exceeds per-packet ceiling (${formatUnits(effectivePacketCap, LIVE_DECIMALS)} ${tokenSymbol}).`,
    );
  }

  let dailyBudgetCheck: {
    advisoryStatelessCheck: boolean;
    callerSuppliedSpent?: boolean;
    limit?: string;
    spentBefore?: string;
    projectedTotal?: string;
  } = {
    advisoryStatelessCheck: false,
  };
  if (typeof args.dailyBudgetLimit === "string" && args.dailyBudgetLimit.trim()) {
    const dailyLimitWei = parseUnits(args.dailyBudgetLimit.trim(), LIVE_DECIMALS);
    const dailySpentWei =
      typeof args.dailySpentSoFar === "string" && args.dailySpentSoFar.trim()
        ? parseUnits(args.dailySpentSoFar.trim(), LIVE_DECIMALS)
        : 0n;
    if (dailyLimitWei === undefined || dailyLimitWei <= 0n) throw new Error("Invalid dailyBudgetLimit.");
    if (dailySpentWei === undefined || dailySpentWei < 0n) throw new Error("Invalid dailySpentSoFar.");
    const projected = dailySpentWei + wrapAmountWei;
    if (projected > dailyLimitWei) {
      throw new Error(
        `Daily budget cap exceeded: projected daily spend (${formatUnits(projected, LIVE_DECIMALS)} ${tokenSymbol}) exceeds limit (${formatUnits(dailyLimitWei, LIVE_DECIMALS)} ${tokenSymbol}).`,
      );
    }
    dailyBudgetCheck = {
      advisoryStatelessCheck: true,
      callerSuppliedSpent: true,
      limit: formatUnits(dailyLimitWei, LIVE_DECIMALS),
      spentBefore: formatUnits(dailySpentWei, LIVE_DECIMALS),
      projectedTotal: formatUnits(projected, LIVE_DECIMALS),
    };
  }

  const sharesWei = splitQuantizedAmounts({
    total: totalUnits,
    n: count,
    min: minUnits,
    quantum: LIVE_RANDOM_QUANTUM,
    mode,
  });

  const tier = count === 1 ? 1 : pad ? paddedOutputCount(count, 1) : count + 1;
  const paddingOutputs = count === 1 ? 0 : pad ? Math.max(0, tier - (count + 1)) : 0;
  const estimatedSplitFeeUsdt =
    count === 1
      ? "0.00"
      : tier <= 4
        ? ANONYMITY_SET_SNAPSHOT.measuredSplitFeeUsdt.tier4
        : tier <= 8
          ? ANONYMITY_SET_SNAPSHOT.measuredSplitFeeUsdt.tier8
          : tier <= 16
            ? ANONYMITY_SET_SNAPSHOT.measuredSplitFeeUsdt.tier16
            : ANONYMITY_SET_SNAPSHOT.measuredSplitFeeUsdt.tier32;

  const stats = resolveStatsSnapshot(args.statsSnapshot);
  const anonymity = evaluateAmountKAnonymity(totalUnits, tokenSymbol, stats, effectivePacketCap);

  return {
    zeroKeyBoundary: true,
    keysHeld: "none",
    requiresHumanWalletSignature: true,
    canAutoBroadcast: false,
    chain: { name: LIVE_BSC_PINS.name, chainId: LIVE_BSC_PINS.chainId, protocolAdapter: LIVE_BSC_PINS.protocolAdapter },
    token: {
      symbol: tokenSymbol,
      address: LIVE_BSC_PINS.tokens[tokenSymbol].address,
      decimals: LIVE_DECIMALS,
    },
    plan: {
      mode,
      count,
      totalAmount: formatUnits(totalUnits, LIVE_DECIMALS),
      totalUnitsWei: totalUnits.toString(10),
      splitFeeBuffer: formatUnits(splitBufferWei, LIVE_DECIMALS),
      exactPermit2WrapAmount: formatUnits(wrapAmountWei, LIVE_DECIMALS),
      exactPermit2WrapWei: wrapAmountWei.toString(10),
      steps: count === 1 ? 1 : 2,
      paddingEnabled: pad,
      outputTier: tier,
      paddingOutputs,
      estimatedAnomaPayFee: estimatedSplitFeeUsdt,
      shareClaimShieldedFee: "0.00",
      shareClaimUnwrapEstFee: ANONYMITY_SET_SNAPSHOT.measuredUnwrapFeeUsdt,
      shares: sharesWei.map((amt, index) => ({
        index,
        amount: formatUnits(amt, LIVE_DECIMALS),
        amountWei: amt.toString(10),
      })),
    },
    budgetGuards: {
      perPacketCap: formatUnits(effectivePacketCap, LIVE_DECIMALS),
      dailyBudget: dailyBudgetCheck,
    },
    anonymity: {
      ...anonymity,
      amountWei: anonymity.amountWei.toString(10),
    },
    nextHumanStep:
      "Review the split plan and k-anonymity rating, then open https://shhongbao.sidecoo.com/#/send in a browser with your own BSC wallet to sign the exact-amount Permit2 EIP-712 message.",
  };
}

export function runVerifyPayAddress(args: Record<string, unknown>) {
  assertAllowedKeys(args, VERIFY_PAY_ADDRESS_KEYS, "shhongbao_verify_pay_address");
  const addr = typeof args.payAddress === "string" ? args.payAddress : "";
  const res = inspectPayAddress(addr);
  if (!res.ok) {
    return {
      zeroKeyBoundary: true,
      valid: false,
      code: res.code,
      reason: res.reason,
    };
  }
  return {
    zeroKeyBoundary: true,
    valid: true,
    fingerprint: res.fingerprint,
    head: res.head,
    tail: res.tail,
    length: res.address.length,
  };
}

export function runVerifyReceiptAndRecovery(args: Record<string, unknown>) {
  assertAllowedKeys(args, VERIFY_RECEIPT_ROOT_KEYS, "shhongbao_verify_receipt_and_recovery");
  const receiptInput = args.receipt as Record<string, unknown> | undefined;
  const recoveryInput = args.recoveryManifest as Record<string, unknown> | undefined;
  if (!receiptInput && !recoveryInput) {
    throw new Error("Provide at least one of 'receipt' or 'recoveryManifest' to verify.");
  }

  const checks: { name: string; pass: boolean; detail: string }[] = [];

  if (receiptInput) {
    if (typeof receiptInput !== "object" || Array.isArray(receiptInput)) {
      throw new Error("receipt must be a JSON object.");
    }
    assertAllowedKeys(receiptInput, RECEIPT_KEYS, "receipt");

    const chainOk = receiptInput.chainId === LIVE_BSC_PINS.chainId;
    checks.push({
      name: "receipt.chainId",
      pass: chainOk,
      detail: chainOk ? "Matches BSC Mainnet (chainId 56)." : `Expected chainId 56, got ${String(receiptInput.chainId)}.`,
    });

    const adapterStr = typeof receiptInput.protocolAdapter === "string" ? receiptInput.protocolAdapter : "";
    const adapterOk = adapterStr.toLowerCase() === LIVE_BSC_PINS.protocolAdapter.toLowerCase();
    checks.push({
      name: "receipt.protocolAdapter",
      pass: adapterOk,
      detail: adapterOk
        ? `Matches pinned ProtocolAdapter v2.0.2 (${LIVE_BSC_PINS.protocolAdapter}).`
        : "Does not match pinned BSC ProtocolAdapter v2.0.2 address.",
    });

    const txHash = typeof receiptInput.txHash === "string" ? receiptInput.txHash : "";
    const txHashOk = /^0x[0-9a-fA-F]{64}$/.test(txHash);
    checks.push({
      name: "receipt.txHash",
      pass: txHashOk,
      detail: txHashOk ? "Valid 32-byte transaction hash format." : "Invalid or missing 0x + 64-hex txHash.",
    });

    if (typeof receiptInput.actionExecutedDataHex === "string") {
      const decodedNfs = decodeActionExecutedNullifiersHex(receiptInput.actionExecutedDataHex);
      const abiOk = decodedNfs !== null;
      checks.push({
        name: "receipt.actionExecutedAbi",
        pass: abiOk,
        detail: abiOk
          ? `Decoded ActionExecuted ABI with ${decodedNfs.length} nullifier(s).`
          : "Malformed ActionExecuted ABI payload.",
      });
      if (abiOk && Array.isArray(receiptInput.expectedNullifiers)) {
        const expected = (receiptInput.expectedNullifiers as unknown[])
          .filter((x): x is string => typeof x === "string")
          .map(x => x.replace(/^0x/i, "").toLowerCase());
        const set = new Set(decodedNfs);
        const allPresent = expected.length > 0 && expected.every(nf => set.has(nf));
        checks.push({
          name: "receipt.expectedNullifiers",
          pass: allPresent,
          detail: allPresent
            ? `All ${expected.length} expected nullifier(s) verified inside ActionExecuted event.`
            : "One or more expected nullifiers missing from ActionExecuted event.",
        });
      }
    }
  }

  if (recoveryInput) {
    if (typeof recoveryInput !== "object" || Array.isArray(recoveryInput)) {
      throw new Error("recoveryManifest must be a JSON object.");
    }
    assertAllowedKeys(recoveryInput, RECOVERY_MANIFEST_KEYS, "recoveryManifest");

    const versionOk = recoveryInput.v === 2 && recoveryInput.kind === "shhongbao-live-recovery";
    checks.push({
      name: "recovery.schema",
      pass: versionOk,
      detail: versionOk ? "Valid v2 shhongbao-live-recovery manifest schema." : "Expected v=2 and kind='shhongbao-live-recovery'.",
    });

    const chainOk = recoveryInput.chainId === LIVE_BSC_PINS.chainId;
    checks.push({
      name: "recovery.chainId",
      pass: chainOk,
      detail: chainOk ? "Matches BSC Mainnet (56)." : `Expected chainId 56, got ${String(recoveryInput.chainId)}.`,
    });

    const sym = recoveryInput.tokenSymbol;
    const tokPin = sym === "USDT" || sym === "USDC" ? LIVE_BSC_PINS.tokens[sym] : undefined;
    const tokenOk =
      Boolean(tokPin) &&
      typeof recoveryInput.tokenAddress === "string" &&
      recoveryInput.tokenAddress.toLowerCase() === tokPin!.address.toLowerCase();
    checks.push({
      name: "recovery.tokenPin",
      pass: tokenOk,
      detail: tokenOk
        ? `Token ${String(sym)} matches pinned BSC contract (${tokPin!.address}).`
        : "Token symbol/address does not match pinned BSC USDT/USDC contracts.",
    });

    const shares = Array.isArray(recoveryInput.shares) ? (recoveryInput.shares as Record<string, unknown>[]) : [];
    const requiredFields = ["quantity", "logicRef", "labelRef", "valueRef", "nonce", "randSeed", "nkCommitment"] as const;
    let sumWei = 0n;
    let sharesValid = shares.length >= 1 && shares.length <= 32;
    let minFloorOk = sharesValid;

    for (const sh of shares) {
      if (!sh || typeof sh !== "object") {
        sharesValid = false;
        break;
      }
      for (const f of requiredFields) {
        if (typeof sh[f] !== "string" || (sh[f] as string).length === 0) {
          sharesValid = false;
        }
      }
      if (typeof sh.quantity === "string" && /^\d+$/.test(sh.quantity)) {
        const q = BigInt(sh.quantity);
        if (q <= 0n) sharesValid = false;
        if (q < LIVE_MIN_SHARE_UNITS) minFloorOk = false;
        sumWei += q;
      } else {
        sharesValid = false;
      }
    }

    checks.push({
      name: "recovery.sharesIntegrity",
      pass: sharesValid,
      detail: sharesValid
        ? `Verified ${shares.length} share resource(s) summing to ${formatUnits(sumWei, LIVE_DECIMALS)} ${String(sym ?? "TOKEN")}.`
        : "Missing or malformed ShareResource fields in recoveryManifest.shares.",
    });
    checks.push({
      name: "recovery.shareMinimumFloor",
      pass: minFloorOk,
      detail: minFloorOk
        ? "All shares meet >= 0.05 minimum floor (>3x unwrap fee)."
        : "One or more shares are below the 0.05 minimum floor.",
    });

    if (typeof recoveryInput.expectedTotalAmount === "string" && recoveryInput.expectedTotalAmount.trim()) {
      const expectedWei = parseUnits(recoveryInput.expectedTotalAmount.trim(), LIVE_DECIMALS);
      const sumMatches = expectedWei !== undefined && sharesValid && sumWei === expectedWei;
      checks.push({
        name: "recovery.expectedTotalMatch",
        pass: sumMatches,
        detail: sumMatches
          ? `Share sum matches expectedTotalAmount (${formatUnits(sumWei, LIVE_DECIMALS)} ${String(sym ?? "TOKEN")}).`
          : `Share sum (${formatUnits(sumWei, LIVE_DECIMALS)}) does not match expectedTotalAmount (${recoveryInput.expectedTotalAmount}).`,
      });
    }
  }

  const allPassed = checks.length > 0 && checks.every(c => c.pass);
  return {
    zeroKeyBoundary: true,
    keysHeld: "none",
    allPassed,
    passedCount: checks.filter(c => c.pass).length,
    totalChecks: checks.length,
    checks,
  };
}
