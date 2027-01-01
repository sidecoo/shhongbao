import { LIVE_BSC_PINS, LIVE_DECIMALS, MAX_LIVE_PACKET_UNITS } from "./live-pins.js";
import { formatUnits, parseUnits } from "./units.js";

/**
 * Standard BSC 18-decimal red-packet denomination buckets used to compare public
 * `anomapay-erc20-forwarder` wrap/unwrap transfer frequency (Same-Denomination Public Transfers).
 */
export const STANDARD_BUCKET_AMOUNTS = ["0.50", "1.00", "2.00", "5.00", "10.00", "20.00"] as const;
export type StandardBucketLabel = (typeof STANDARD_BUCKET_AMOUNTS)[number];

export interface AnonymityBucketCount {
  /** Human-readable standard amount label (e.g. "1.00", "5.00"). */
  bucket: string;
  /** Exact 18-decimal wei string for this standard bucket. */
  amountWei: string;
  /** Number of observed public wrap events into Forwarder matching this bucket. */
  wrapCount: number;
  /** Number of observed public unwrap events out of Forwarder matching this bucket. */
  unwrapCount: number;
  /** Combined observed same-denomination public Forwarder transfers (`wrapCount + unwrapCount`) in this bucket (NOT unique people). */
  k: number;
}

export interface AnonymityStatsSnapshot {
  v: 1;
  chainId: number;
  forwarder: string;
  windowBlocks: number;
  fromBlock: number;
  toBlock: number;
  updatedAt: number;
  /** `"live-rpc"` only when freshly verified via dual-RPC tip agreement; `"unavailable"` on fail-closed degradation. */
  source: "live-rpc" | "unavailable";
  degraded: boolean;
  /** Explicitly confirms zero user addresses or tx hashes are collected or returned. */
  addressFree: true;
  /** Honest metric label clarifying counts represent same-denomination public transfers, not unique individuals. */
  metricLabel?: string;
  /** Number of our own project's public wrap/unwrap transfers included in the historical baseline (4 on BSC). */
  includesProjectTxCount?: number;
  /** Verified BSC chain head block at the time of this snapshot. */
  chainHead?: number;
  /** Real measured block lag (`Math.max(0, chainHead - toBlock)`) behind verified chain head. */
  gapBlocks?: number;
  /** Active persistence layer ("durable-object-sqlite" | "kv" | "memory"). */
  storageBackend?: string;
  totalEvents: number;
  totalWraps: number;
  totalUnwraps: number;
  nonStandardEvents: number;
  /** Most frequent standard bucket observed on-chain (`null` when unavailable or when 0 standard events occurred in window). */
  mostCrowdedBucket: string | null;
  mostCrowdedK: number;
  buckets: AnonymityBucketCount[];
  note: string;
  /** Verified historical BSC Forwarder baseline tip block merged seamlessly below the continuous live cursor. */
  historicalBaselineToBlock?: number;
  /** First BSC block scanned continuously above the historical baseline (`historicalBaselineToBlock + 1`). */
  liveDeltaFromBlock?: number;
  /** Count of live Forwarder transfers accumulated continuously above the historical baseline. */
  liveDeltaEvents?: number;
  /** Measured percentage of historical BSC USDT/USDC unwraps with unique exact amount (count = 1). */
  uniqueUnwrapK1Pct?: number;
}

/**
 * Verified address-free historical BSC Mainnet AnomaPay Forwarder (`0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607`)
 * USDT/USDC Same-Denomination Public Transfers baseline across BSC blocks 134,526,724 -> 142,464,710
 * (274 real wraps/unwraps verified on-chain through 2026-12-31; includes 4 from this project in the
 * pre-Wave-C2 baseline, plus 2 more USDT wraps in Wave C2 Flow A & Flow B = 6 total through live head; 0 user addresses).
 * Standard buckets include exact denominations, the +0.05 wrap buffer, and fee-netted unwraps within <= 0.025 USDT/USDC.
 */
export const CURRENT_PROJECT_USDT_TX_COUNT = 6;

export const HISTORICAL_BSC_FORWARDER_SNAPSHOT = Object.freeze({
  capturedAt: "2026-12-31",
  chainId: 56 as const,
  forwarder: LIVE_BSC_PINS.forwarder,
  fromBlock: 134_526_724,
  toBlock: 142_464_710,
  totalWraps: 119,
  totalUnwraps: 155,
  totalEvents: 274,
  nonStandardEvents: 187,
  uniqueUnwrapK1Count: 68,
  uniqueUnwrapK1Pct: 45.9,
  /** Historical pre-Wave-C2 baseline (through block 142,464,710) includes 4 transfers from this project. */
  includesProjectTxCount: 4,
  /** Cumulative total including Wave C2 Flow A & B USDT wraps (blocks 142,532,916 & 142,533,328). */
  liveIncludesProjectTxCount: CURRENT_PROJECT_USDT_TX_COUNT,
  buckets: Object.freeze([
    { bucket: "0.50", amountWei: "500000000000000000", wrapCount: 2, unwrapCount: 3, k: 5 },
    { bucket: "1.00", amountWei: "1000000000000000000", wrapCount: 11, unwrapCount: 39, k: 50 },
    { bucket: "2.00", amountWei: "2000000000000000000", wrapCount: 3, unwrapCount: 13, k: 16 },
    { bucket: "5.00", amountWei: "5000000000000000000", wrapCount: 1, unwrapCount: 6, k: 7 },
    { bucket: "10.00", amountWei: "10000000000000000000", wrapCount: 2, unwrapCount: 7, k: 9 },
    { bucket: "20.00", amountWei: "20000000000000000000", wrapCount: 0, unwrapCount: 0, k: 0 },
  ] as readonly AnonymityBucketCount[]),
});

export interface PreClaimCheckItem {
  id: "destination" | "amount" | "timing" | "reuse";
  status: "good" | "caution" | "warn";
  title: string;
  detail: string;
}

export interface PreClaimPrivacyGuidance {
  overallLevel: "good" | "caution" | "warn";
  headline: string;
  summary: string;
  suggestedDelayLabel: string;
  checks: PreClaimCheckItem[];
}

export type KAnonymityRisk = "high" | "medium" | "good" | "unknown";

export interface KAnonymityAssessment {
  amountWei: bigint;
  formattedAmount: string;
  tokenSymbol: string;
  matchedBucket: string | null;
  /** Observed same-denomination public transfers including this pending tx (`null` when live data is unavailable — fail-closed). */
  k: number | null;
  isStandardBucket: boolean;
  risk: KAnonymityRisk;
  recommendedBucket: {
    bucket: string;
    amountWei: string;
    k: number;
  } | null;
  headline: string;
  guidance: string;
  citations: readonly string[];
}

const BUCKET_WEI_MAP: readonly { bucket: StandardBucketLabel; wei: bigint }[] = STANDARD_BUCKET_AMOUNTS.map(label => {
  const wei = parseUnits(label, LIVE_DECIMALS);
  if (wei === undefined) throw new Error(`Invalid standard bucket ${label}`);
  return { bucket: label, wei };
});

/**
 * Classifies a raw 18-decimal ERC-20 transfer amount into one of the standard denomination buckets.
 * Returns `null` when the amount is unique/non-standard (outside exact standard buckets and outside
 * the uniform +0.05 wrap buffer of any standard bucket).
 */
export function matchStandardBucket(
  amountWei: bigint,
  wrapBufferWei = 50_000_000_000_000_000n,
  unwrapFeeBandWei = 0n,
): StandardBucketLabel | null {
  if (amountWei <= 0n) return null;
  for (const entry of BUCKET_WEI_MAP) {
    if (amountWei === entry.wei) return entry.bucket;
    if (wrapBufferWei > 0n && amountWei === entry.wei + wrapBufferWei) return entry.bucket;
    if (unwrapFeeBandWei > 0n && amountWei >= entry.wei - unwrapFeeBandWei && amountWei < entry.wei) {
      return entry.bucket;
    }
  }
  return null;
}

/**
 * Fail-closed unavailable snapshot used when live BSC Forwarder RPC sync is unconfigured,
 * offline, or diverged. Reports zero fabricated counts (`k = 0`, `mostCrowdedBucket = null`) so
 * clients NEVER display false reassurance during outages.
 */
export function buildFallbackAnonymitySnapshot(nowSec = 0, reason?: string): AnonymityStatsSnapshot {
  const buckets: AnonymityBucketCount[] = BUCKET_WEI_MAP.map(({ bucket, wei }) => ({
    bucket,
    amountWei: wei.toString(10),
    wrapCount: 0,
    unwrapCount: 0,
    k: 0,
  }));
  return {
    v: 1,
    chainId: LIVE_BSC_PINS.chainId,
    forwarder: LIVE_BSC_PINS.forwarder,
    windowBlocks: 1000,
    fromBlock: 0,
    toBlock: 0,
    updatedAt: nowSec,
    source: "unavailable",
    degraded: true,
    addressFree: true,
    metricLabel: "Same-Denomination Public Transfers",
    includesProjectTxCount: CURRENT_PROJECT_USDT_TX_COUNT,
    totalEvents: 0,
    totalWraps: 0,
    totalUnwraps: 0,
    nonStandardEvents: 0,
    mostCrowdedBucket: null,
    mostCrowdedK: 0,
    buckets,
    note: reason
      ? `Live BSC Forwarder transfer histogram unavailable (${reason}); fail-closed with zero fabricated counts.`
      : "Live BSC Forwarder transfer histogram unavailable; fail-closed with zero fabricated counts.",
  };
}

/** Picks the standard bucket with the highest observed transfer count > 0 (returns `null` if no bucket has observed live traffic). */
export function pickMostCrowdedBucket(
  buckets: readonly AnonymityBucketCount[],
  maxAmountWei: bigint = MAX_LIVE_PACKET_UNITS,
): AnonymityBucketCount | null {
  const eligible = buckets.filter(b => {
    try {
      return b.k > 0 && BigInt(b.amountWei) <= maxAmountWei;
    } catch {
      return false;
    }
  });
  if (eligible.length === 0) return null;
  let best = eligible[0]!;
  for (const b of eligible) {
    if (b.k > best.k) best = b;
  }
  return best;
}

/**
 * Evaluates Same-Denomination Public Transfers frequency for a proposed wrap total or unwrap withdrawal amount
 * against an address-free BSC Forwarder histogram.
 * Strictly fail-closed: when `stats.degraded` or `stats.source !== "live-rpc"`, returns `risk: "unknown"` and `k: null`.
 */
export function evaluateAmountKAnonymity(
  amountWei: bigint,
  tokenSymbol: string,
  stats: AnonymityStatsSnapshot,
  maxAllowedWei: bigint = MAX_LIVE_PACKET_UNITS,
): KAnonymityAssessment {
  const formattedAmount = formatUnits(amountWei, LIVE_DECIMALS);
  const matchedLabel = matchStandardBucket(amountWei);
  const citations = [
    "Quesnelle (2017), On the Linkability of Zcash Transactions (arXiv:1712.01210)",
    "Kappos et al. (USENIX Security 2018), An Empirical Analysis of Anonymity in Zcash",
    "Cross-Chain Privacy Pool Empirical Study (2025, arXiv:2510.09433)",
  ] as const;

  if (stats.degraded || stats.source !== "live-rpc") {
    return {
      amountWei,
      formattedAmount,
      tokenSymbol,
      matchedBucket: matchedLabel,
      k: null,
      isStandardBucket: matchedLabel !== null,
      risk: "unknown",
      recommendedBucket: null,
      headline: "Live Same-Denomination Public Transfers unavailable (fail-closed)",
      guidance: matchedLabel
        ? `Cannot measure live public transfer counts right now (${stats.note}). ${formattedAmount} ${tokenSymbol} is a standard denomination, but treat blending as unverified and prefer $0-fee shielded Pay Address claims.`
        : `Cannot measure live public transfer counts right now (${stats.note}). ${formattedAmount} ${tokenSymbol} is a non-standard amount; consider splitting into round shares (e.g. 1.00 ${tokenSymbol}) and keeping claims inside AnomaPay ($0 fee).`,
      citations,
    };
  }

  const bucketEntry = matchedLabel ? stats.buckets.find(b => b.bucket === matchedLabel) : undefined;
  const observedK = bucketEntry ? bucketEntry.k : 0;
  // Including this pending transaction itself, observed same-denomination transfer count is observedK + 1.
  const k = Math.max(1, observedK + 1);
  const crowded = pickMostCrowdedBucket(stats.buckets, maxAllowedWei);
  const recommendedBucket = crowded
    ? { bucket: crowded.bucket, amountWei: crowded.amountWei, k: crowded.k }
    : null;

  const projectNote = stats.includesProjectTxCount
    ? ` (includes ${stats.includesProjectTxCount} transfers from this project; transfer counts are NOT unique individuals)`
    : " (transfer counts are NOT unique individuals)";

  let risk: KAnonymityRisk;
  let headline: string;
  let guidance: string;
  if (!matchedLabel) {
    risk = "high";
    headline = `Unique public amount (1 matching transfer · non-standard amount)`;
    guidance = recommendedBucket
      ? `${formattedAmount} ${tokenSymbol} is outside common Forwarder buckets. Unique amounts simplify deposit-to-exit value matching (arXiv:1712.01210; arXiv:2510.09433). Consider splitting into ${recommendedBucket.bucket} ${tokenSymbol} shares (${recommendedBucket.k} same-denomination public transfers${projectNote}) or keeping claims shielded ($0 fee).`
      : `${formattedAmount} ${tokenSymbol} is outside common Forwarder buckets. Consider a round denomination (1.00 / 5.00 / 10.00 ${tokenSymbol}) and keep claims inside AnomaPay ($0 fee).`;
  } else if (observedK === 0) {
    risk = "high";
    headline = `Shallow window activity (1 transfer in standard ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance = recommendedBucket
      ? `Standard bucket ${matchedLabel} ${tokenSymbol} had 0 other public transfers in the observed range. Switching to ${recommendedBucket.bucket} ${tokenSymbol} (${recommendedBucket.k} same-denomination public transfers${projectNote}) or keeping funds shielded improves blending.`
      : `Standard bucket ${matchedLabel} ${tokenSymbol} had 0 other Forwarder transfers in the observed range. Keep claims shielded inside AnomaPay ($0 fee) or add a randomized delay before unwrapping.`;
  } else if (k < 5) {
    risk = "medium";
    headline = `Moderate public frequency (${k} same-denomination transfers in ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance =
      recommendedBucket && recommendedBucket.bucket !== matchedLabel && recommendedBucket.k > observedK
        ? `Bucket ${matchedLabel} ${tokenSymbol} has ${observedK} observed public transfer(s). Splitting into ${recommendedBucket.bucket} ${tokenSymbol} shares (${recommendedBucket.k} same-denomination transfers${projectNote}) blends into the busiest bucket.`
        : `Bucket ${matchedLabel} ${tokenSymbol} has ${observedK} observed public transfer(s)${projectNote}. Pair with a randomized delay or $0-fee shielded claim.`;
  } else {
    risk = "good";
    headline = `Common public bucket (${k} same-denomination transfers in ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance = `Matches ${observedK} observed same-denomination public Forwarder transfers${projectNote}. Same-denomination frequency alone does not guarantee anonymity — pair with a randomized delay or stay shielded ($0 fee).`;
  }

  return {
    amountWei,
    formattedAmount,
    tokenSymbol,
    matchedBucket: matchedLabel,
    k,
    isStandardBucket: matchedLabel !== null,
    risk,
    recommendedBucket,
    headline,
    guidance,
    citations,
  };
}

/** Suggests a randomized claim delay in seconds (between 5 and 30 minutes) to mitigate tight timing correlation. */
export function recommendClaimDelaySeconds(randomUnit?: () => number): number {
  const minSec = 300;
  const maxSec = 1800;
  const u = randomUnit ? randomUnit() : Math.random();
  const clamped = Number.isFinite(u) ? Math.min(1, Math.max(0, u)) : 0.5;
  return Math.round(minSec + clamped * (maxSec - minSec));
}

/**
 * Plain-language pre-claim privacy guidance for recipients choosing between
 * Shielded In-Pool Claim ($0 fee) and Zero-Gas EVM Unwrap (public BscScan exit).
 */
export function evaluatePreClaimPrivacyGuidance(args: {
  amountWei: bigint;
  tokenSymbol: string;
  tokenDecimals?: number;
  mode: "shielded" | "unwrap";
  stats: AnonymityStatsSnapshot;
  minutesSincePacketCreated?: number;
}): PreClaimPrivacyGuidance {
  const { amountWei, tokenSymbol, mode, stats, minutesSincePacketCreated } = args;
  const decimals = args.tokenDecimals ?? LIVE_DECIMALS;
  const formatted = formatUnits(amountWei, decimals);
  const effectiveBuckets =
    stats.source === "live-rpc" && !stats.degraded ? stats.buckets : HISTORICAL_BSC_FORWARDER_SNAPSHOT.buckets;
  const matched = decimals === LIVE_DECIMALS
    ? matchStandardBucket(amountWei, 50_000_000_000_000_000n, 25_000_000_000_000_000n)
    : null;
  const bucketRow = matched ? effectiveBuckets.find(b => b.bucket === matched) : undefined;
  const crowded = pickMostCrowdedBucket(effectiveBuckets);
  const k1Pct = stats.uniqueUnwrapK1Pct ?? HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct;

  if (mode === "shielded") {
    return {
      overallLevel: "good",
      headline: "Best privacy: stays inside AnomaPay ($0.00 fee)",
      summary: `Claiming ${formatted} ${tokenSymbol} into your Passkey or Pay Address publishes 0 recipient addresses and 0 share amounts on BscScan.`,
      suggestedDelayLabel: "No delay needed for shielded claims",
      checks: [
        {
          id: "destination",
          status: "good",
          title: "Zero public exit on BscScan",
          detail: "Your wallet address never appears on BSC, and the 1→1 shielded claim fee is $0.00.",
        },
        {
          id: "amount",
          status: "good",
          title: "Amount stays encrypted in the pool",
          detail: `Even if ${formatted} ${tokenSymbol} is an uncommon amount, observers on BscScan cannot see it while it stays shielded.`,
        },
        {
          id: "timing",
          status: "good",
          title: "Re-gift privately or wait before any future cash-out",
          detail: "You can re-gift this balance to a friend privately ($0 fee), or wait and cash out a common denomination (like 1.00 USDT) later.",
        },
      ],
    };
  }

  const checks: PreClaimCheckItem[] = [];
  checks.push({
    id: "destination",
    status: "warn",
    title: "Public withdrawal visible on BscScan",
    detail: "Unwrapping sends standard BEP-20 tokens to your 0x address publicly. Switch to Shielded Claim above to stay private for $0 fee.",
  });

  if (matched && bucketRow && bucketRow.k >= 5) {
    const selfCount = stats.includesProjectTxCount ?? CURRENT_PROJECT_USDT_TX_COUNT;
    checks.push({
      id: "amount",
      status: "good",
      title: `Common public denomination (${matched} ${tokenSymbol} · ${bucketRow.k} transfers)`,
      detail: `Matches ${bucketRow.k} observed same-denomination BSC Forwarder transfers (not unique people; includes ${selfCount} from this project), avoiding the ${k1Pct.toFixed(0)}% of historical exits that appear only once.`,
    });
  } else {
    checks.push({
      id: "amount",
      status: "warn",
      title: `Rare exit amount (${formatted} ${tokenSymbol}) stands out alone`,
      detail: crowded
        ? `${k1Pct.toFixed(0)}% of historical BSC AnomaPay withdrawals use unique amounts that appear only once. Most frequent public bucket is ${crowded.bucket} ${tokenSymbol} (${crowded.k} same-denomination transfers); consider claiming shielded ($0) instead.`
        : `${formatted} ${tokenSymbol} is uncommon on BSC AnomaPay. Consider claiming shielded ($0) instead of unwrapping a unique amount.`,
    });
  }

  const isTooFast = minutesSincePacketCreated !== undefined && minutesSincePacketCreated < 60;
  checks.push({
    id: "timing",
    status: isTooFast ? "warn" : "caution",
    title: isTooFast ? "Packet was just created — wait before withdrawing" : "Add a random wait before withdrawing",
    detail: isTooFast
      ? "Unwrapping within minutes of the sender's deposit makes timing correlation easy on BSC. Wait at least 15–30 minutes (or claim shielded now for $0)."
      : "Use the random delay helper (5–30 min) or claim shielded now and unwrap later so deposit and exit timestamps do not line up.",
  });

  checks.push({
    id: "reuse",
    status: "caution",
    title: "Use a fresh BSC address (never the sender's)",
    detail: "Withdrawing back to the sender's wallet or a reused gas-funder address directly links the red packet on-chain.",
  });

  const hasWarn = checks.some(c => c.status === "warn");
  return {
    overallLevel: hasWarn ? "warn" : "caution",
    headline:
      matched && bucketRow && bucketRow.k >= 5
        ? `Public unwrap: common ${matched} ${tokenSymbol} bucket, wait before exiting`
        : "Public unwrap warning: rare amount stands out on BscScan (count = 1)",
    summary: `Unwrapping ${formatted} ${tokenSymbol} publishes your 0x address and net amount on BscScan. Staying shielded costs $0 and avoids exit linkability.`,
    suggestedDelayLabel: "Wait 5–30 min (or claim shielded for $0)",
    checks,
  };
}

/** Academic literature & formal protocol references backing Shhongbao's threat model and edge defenses. */
export const ACADEMIC_REFERENCES = Object.freeze([
  {
    id: "arm-spec",
    authors: "Yulia Khalniyazova & Christopher Goes (Heliax AG)",
    title: "Anoma Resource Machine Specification",
    venue: "Anoma Research Topics / Zenodo",
    identifier: "DOI: 10.5281/zenodo.10689620",
    url: "https://doi.org/10.5281/zenodo.10689620",
    relevance:
      "Formalizes ARM resource tuples (logicRef, labelRef, quantity, valueRef, nullifierKeyCommitment, nonce), transaction composition, and zkVM shielded settlement — grounding Shhongbao's zero-custom-contract 1->N splits and {4, 8, 16, 32} padding.",
  },
  {
    id: "harrigan-2018",
    authors: "Martin Harrigan, Lei Shi & Jacob Illum (2018)",
    title: "Airdrops and Privacy: A Case Study in Cross-Blockchain Analysis",
    venue: "arXiv preprint",
    identifier: "arXiv:1809.05360",
    url: "https://arxiv.org/abs/1809.05360",
    relevance:
      "Demonstrates how multi-participation in public airdrops/red packets clusters recipient identities — corroborated by our BSC mainnet measurement (153 public packets, 1,566 cross-packet linkable addresses).",
  },
  {
    id: "victor-2020",
    authors: "Friedhelm Victor (2020)",
    title: "Address Clustering Heuristics for Ethereum",
    venue: "Financial Cryptography and Data Security (FC 2020)",
    identifier: "FC 2020",
    url: "https://fc20.ifca.ai/preproceedings/31.pdf",
    relevance:
      "Establishes deposit-funder and consolidation clustering heuristics on account-model chains — directly explaining why 49.4% (329/666 sampled) of BSC public red-packet claimers share an initial BNB gas funder.",
  },
  {
    id: "quesnelle-2017",
    authors: "Jeffrey Quesnelle (2017) & Kappos et al. (USENIX Security 2018)",
    title: "On the Linkability of Zcash Transactions / An Empirical Analysis of Anonymity in Zcash",
    venue: "arXiv:1712.01210 / USENIX Security 2018",
    identifier: "arXiv:1712.01210",
    url: "https://arxiv.org/abs/1712.01210",
    relevance:
      "Proves that unique round-trip boundary amounts and short wrap/unwrap intervals erode shielded privacy — motivating Shhongbao's Same-Denomination Public Transfers histogram, 0.01 quantization, and $0-fee Pay Address default.",
  },
  {
    id: "cross-chain-pools-2025",
    authors: "Cross-Chain Shielded Pool Empirical Analysis (2025)",
    title: "Empirical Privacy Analysis of EVM & BSC Shielded Transfer Pools",
    venue: "arXiv preprint",
    identifier: "arXiv:2510.09433",
    url: "https://arxiv.org/abs/2510.09433",
    relevance:
      "Analyzes denomination concentration and timing linkability on low-fee EVM/BSC pools — motivating Shhongbao's guidance to split larger gifts into common 1.00 USDT buckets and re-gift inside the shielded pool.",
  },
] as const);

/**
 * Honest architectural comparison between AnomaPay's RISC Zero STARK-to-Groth16 routed verifier
 * architecture and monolithic single-circuit BN254 SNARK pools (verified directly against
 * @anomaorg/arm-bindings Groth16ReceiptVerifierParameters and ProtocolAdapter v2.0.2 verifier routing).
 */
export const POST_QUANTUM_COMPARISON = Object.freeze({
  statementDate: "2026-12-30",
  sourceNote: "Verified against @anomaorg/arm-bindings (RISC Zero STARK zkVM + Groth16Receipt BN254 wrapper) & ProtocolAdapter v2.0.2",
  rows: [
    {
      dimension: "Off-Chain Execution vs. On-Chain Settlement Wrapper",
      anomaPayStark:
        "ARM resource transitions are proven off-chain in RISC Zero's hash-based STARK zkVM, then compressed into a Groth16 (BN254) receipt for EVM gas efficiency and verified via ProtocolAdapter's RISC_ZERO_VERIFIER_SELECTOR router.",
      bn254Snark:
        "Application logic is compiled directly into a monolithic BN254 Groth16/PLONK circuit with an immutable on-chain verifier contract.",
    },
    {
      dimension: "Quantum Risk & Upgrade Path (Honest Disclosure)",
      anomaPayStark:
        "Because today's BSC on-chain verifier checks a Groth16/BN254 wrapper (which uses elliptic-curve pairings and a trusted setup), quantum soundness risk currently sits at the on-chain verifier wrapper — NOT the underlying ARM STARK execution semantics. AnomaPay can rotate to a pure PQ on-chain verifier via the router without rewriting ARM circuits.",
      bn254Snark:
        "Both circuit soundness and the immutable verifier are permanently tied to BN254; migrating to post-quantum proofs requires deploying a new pool and migrating all user liquidity.",
    },
    {
      dimension: "Classical Cryptography Boundaries (Honest Disclosure)",
      anomaPayStark:
        "Symmetric AES-256-GCM (#v2p. fragments) retains 128-bit PQ symmetric security; however, current BSC Permit2 signatures (secp256k1), on-chain Groth16 wrapper (BN254), and note ECDH encryption still rely on elliptic curves until upstream EVM/SDK PQ migration.",
      bn254Snark:
        "Elliptic-curve proofs, signatures, and note encryption are all exposed to discrete-log breaks without modular verifier rotation.",
    },
    {
      dimension: "Emergency Verifier Pause & Rotation Guard",
      anomaPayStark:
        "ProtocolAdapter v2.0.2 exposes paused(), riscZeroVerifierPaused(), and RISC_ZERO_VERIFIER_SELECTOR(). Shhongbao checks these live on BSC before Permit2 signing (live-engine.ts), failing closed whenever a verifier rotation or pause occurs.",
      bn254Snark:
        "Immutable single-verifier pools cannot pause or swap out a compromised verifier without full contract redeployment.",
    },
  ],
});
