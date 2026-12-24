import { LIVE_BSC_PINS, LIVE_DECIMALS, MAX_LIVE_PACKET_UNITS } from "./live-pins.js";
import { formatUnits, parseUnits } from "./units.js";

/**
 * Standard BSC 18-decimal red-packet denomination buckets used for k-anonymity grouping
 * against public `anomapay-erc20-forwarder` wrap/unwrap flows.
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
  /** Combined observed Forwarder transfers (`wrapCount + unwrapCount`) in this bucket. */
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
  totalEvents: number;
  totalWraps: number;
  totalUnwraps: number;
  nonStandardEvents: number;
  /** Crowded standard bucket observed on-chain (`null` when unavailable or when 0 standard events occurred in window). */
  mostCrowdedBucket: string | null;
  mostCrowdedK: number;
  buckets: AnonymityBucketCount[];
  note: string;
  /** Optional v4 metadata: verified historical BSC Forwarder baseline tip block merged below the live delta. */
  historicalBaselineToBlock?: number;
  /** Optional v4 metadata: first BSC block scanned by the live incremental RPC delta above the historical baseline. */
  liveDeltaFromBlock?: number;
  /** Optional v4 metadata: count of live Forwarder transfers observed in the incremental delta window. */
  liveDeltaEvents?: number;
  /** Optional v4 metadata: measured percentage of historical BSC USDT/USDC unwraps with unique exact amount (k = 1). */
  uniqueUnwrapK1Pct?: number;
}

/**
 * Verified address-free historical BSC Mainnet AnomaPay Forwarder (`0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607`)
 * USDT/USDC denomination baseline across BSC blocks 134,522,124 -> 141,256,451 (196 real wraps/unwraps, 0 user addresses).
 * Standard buckets include exact denominations, the +0.05 wrap buffer, and fee-netted unwraps within <= 0.025 USDT/USDC.
 */
export const HISTORICAL_BSC_FORWARDER_SNAPSHOT = Object.freeze({
  capturedAt: "2026-12-24",
  chainId: 56 as const,
  forwarder: LIVE_BSC_PINS.forwarder,
  fromBlock: 134_522_124,
  toBlock: 141_256_451,
  totalWraps: 75,
  totalUnwraps: 121,
  totalEvents: 196,
  nonStandardEvents: 118,
  uniqueUnwrapK1Count: 52,
  uniqueUnwrapK1Pct: 43.0,
  buckets: Object.freeze([
    { bucket: "0.50", amountWei: "500000000000000000", wrapCount: 2, unwrapCount: 3, k: 5 },
    { bucket: "1.00", amountWei: "1000000000000000000", wrapCount: 18, unwrapCount: 39, k: 57 },
    { bucket: "2.00", amountWei: "2000000000000000000", wrapCount: 2, unwrapCount: 7, k: 9 },
    { bucket: "5.00", amountWei: "5000000000000000000", wrapCount: 0, unwrapCount: 6, k: 6 },
    { bucket: "10.00", amountWei: "10000000000000000000", wrapCount: 1, unwrapCount: 0, k: 1 },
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
  tokenSymbol: "USDT" | "USDC";
  matchedBucket: string | null;
  /** Effective k-anonymity in the observed live Forwarder histogram (`null` when live data is unavailable — fail-closed). */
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
    totalEvents: 0,
    totalWraps: 0,
    totalUnwraps: 0,
    nonStandardEvents: 0,
    mostCrowdedBucket: null,
    mostCrowdedK: 0,
    buckets,
    note: reason
      ? `Live BSC Forwarder histogram unavailable (${reason}); fail-closed with zero fabricated counts.`
      : "Live BSC Forwarder histogram unavailable; fail-closed with zero fabricated counts.",
  };
}

/** Picks the standard bucket with the highest observed k > 0 (returns `null` if no bucket has observed live traffic). */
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
 * Evaluates boundary k-anonymity for a proposed wrap total or unwrap withdrawal amount
 * against an address-free BSC Forwarder histogram.
 * Strictly fail-closed: when `stats.degraded` or `stats.source !== "live-rpc"`, returns `risk: "unknown"` and `k: null`.
 */
export function evaluateAmountKAnonymity(
  amountWei: bigint,
  tokenSymbol: "USDT" | "USDC",
  stats: AnonymityStatsSnapshot,
  maxAllowedWei: bigint = MAX_LIVE_PACKET_UNITS,
): KAnonymityAssessment {
  const formattedAmount = formatUnits(amountWei, LIVE_DECIMALS);
  const matchedLabel = matchStandardBucket(amountWei);
  const citations = [
    "Quesnelle (2017), On the Linkability of Zcash Transactions (arXiv:1712.01210)",
    "Kappos et al. (USENIX Security 2018), An Empirical Analysis of Anonymity in Zcash",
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
      headline: "Live Forwarder k-anonymity unavailable (fail-closed)",
      guidance: matchedLabel
        ? `Cannot measure live k-anonymity right now (${stats.note}). ${formattedAmount} ${tokenSymbol} is a standard denomination, but treat pool blending as unverified and prefer $0-fee shielded Pay Address claims.`
        : `Cannot measure live k-anonymity right now (${stats.note}). ${formattedAmount} ${tokenSymbol} is a non-standard amount; consider a round denomination (e.g. 1.00, 5.00, 10.00 ${tokenSymbol}) and prefer $0-fee shielded Pay Address claims.`,
      citations,
    };
  }

  const bucketEntry = matchedLabel ? stats.buckets.find(b => b.bucket === matchedLabel) : undefined;
  const observedK = bucketEntry ? bucketEntry.k : 0;
  // Including this pending transaction itself, effective k is observedK + 1.
  const k = Math.max(1, observedK + 1);
  const crowded = pickMostCrowdedBucket(stats.buckets, maxAllowedWei);
  const recommendedBucket = crowded
    ? { bucket: crowded.bucket, amountWei: crowded.amountWei, k: crowded.k }
    : null;

  let risk: KAnonymityRisk;
  let headline: string;
  let guidance: string;
  if (!matchedLabel) {
    risk = "high";
    headline = `High fingerprint risk (k = 1 · non-standard amount)`;
    guidance = recommendedBucket
      ? `${formattedAmount} ${tokenSymbol} is outside standard Forwarder buckets. Round-trip value matching (Quesnelle arXiv:1712.01210; Kappos USENIX 2018) can collapse anonymity to k = 1. Switch to ${recommendedBucket.bucket} ${tokenSymbol} (observed k = ${recommendedBucket.k}) or keep claims inside AnomaPay Pay Addresses ($0 fee).`
      : `${formattedAmount} ${tokenSymbol} is outside standard Forwarder buckets and recent ${stats.windowBlocks}-block Forwarder traffic is quiet. Prefer a round denomination (1.00 / 5.00 / 10.00 ${tokenSymbol}) and keep claims inside AnomaPay Pay Addresses ($0 fee).`;
  } else if (observedK === 0) {
    risk = "high";
    headline = `Shallow window activity (k = 1 in standard ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance = recommendedBucket
      ? `Standard bucket ${matchedLabel} ${tokenSymbol} had 0 other transfers in the trailing ${stats.windowBlocks} BSC blocks. Switching to ${recommendedBucket.bucket} ${tokenSymbol} (observed k = ${recommendedBucket.k}) or delaying unwrap improves blending.`
      : `Standard bucket ${matchedLabel} ${tokenSymbol} had 0 other Forwarder transfers in the trailing ${stats.windowBlocks} BSC blocks (small active pool). Keep claims shielded inside AnomaPay Pay Addresses ($0 fee) or add a randomized delay before unwrapping.`;
  } else if (k < 5) {
    risk = "medium";
    headline = `Moderate blending (k = ${k} in ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance =
      recommendedBucket && recommendedBucket.bucket !== matchedLabel && recommendedBucket.k > observedK
        ? `Standard bucket ${matchedLabel} ${tokenSymbol} has ${observedK} observed transfer(s) in window. Switching to the most crowded bucket (${recommendedBucket.bucket} ${tokenSymbol}, observed k = ${recommendedBucket.k}) improves entry/exit blending.`
        : `Standard bucket ${matchedLabel} ${tokenSymbol} has ${observedK} observed transfer(s) in the trailing ${stats.windowBlocks} blocks. Pair with a randomized claim delay or $0-fee shielded Pay Address claim.`;
  } else {
    risk = "good";
    headline = `Strong standard bucket blending (k = ${k} in ${matchedLabel} ${tokenSymbol} bucket)`;
    guidance = `Matches standard bucket ${matchedLabel} ${tokenSymbol} (${observedK} observed Forwarder transfers in trailing ${stats.windowBlocks} blocks). Pair with a randomized claim delay or $0-fee shielded Pay Address claim to resist timing correlation.`;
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
  tokenSymbol: "USDT" | "USDC";
  mode: "shielded" | "unwrap";
  stats: AnonymityStatsSnapshot;
  minutesSincePacketCreated?: number;
}): PreClaimPrivacyGuidance {
  const { amountWei, tokenSymbol, mode, stats, minutesSincePacketCreated } = args;
  const formatted = formatUnits(amountWei, LIVE_DECIMALS);
  const effectiveBuckets =
    stats.source === "live-rpc" && !stats.degraded ? stats.buckets : HISTORICAL_BSC_FORWARDER_SNAPSHOT.buckets;
  const matched = matchStandardBucket(amountWei, 50_000_000_000_000_000n, 25_000_000_000_000_000n);
  const bucketRow = matched ? effectiveBuckets.find(b => b.bucket === matched) : undefined;
  const crowded = pickMostCrowdedBucket(effectiveBuckets);
  const k1Pct = stats.uniqueUnwrapK1Pct ?? HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct;

  if (mode === "shielded") {
    return {
      overallLevel: "good",
      headline: "Best privacy: stays inside AnomaPay ($0.00 fee)",
      summary: `Claiming ${formatted} ${tokenSymbol} to a Pay Address or instant Browser Shielded Note publishes zero addresses and zero amounts on BscScan.`,
      suggestedDelayLabel: "No delay needed for shielded claims",
      checks: [
        {
          id: "destination",
          status: "good",
          title: "Zero public exit on BscScan",
          detail: "Your wallet address never appears on BSC, and the transfer fee is $0.00.",
        },
        {
          id: "amount",
          status: "good",
          title: "Amount stays encrypted in the pool",
          detail: `Even if ${formatted} ${tokenSymbol} is a rare amount, observers on BscScan cannot see it while it remains shielded.`,
        },
        {
          id: "timing",
          status: "good",
          title: "Optional: wait before any future unwrap",
          detail: "Whenever you later withdraw to a public 0x address, wait and withdraw a common amount (like 1.00 USDT) to avoid standing out.",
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
    checks.push({
      id: "amount",
      status: "good",
      title: `Common amount bucket (${matched} ${tokenSymbol} · k = ${bucketRow.k})`,
      detail: `Matches ${bucketRow.k} real BSC AnomaPay transfers in this bucket, avoiding the ${k1Pct.toFixed(0)}% of historical withdrawals that stand out alone (k = 1).`,
    });
  } else {
    checks.push({
      id: "amount",
      status: "warn",
      title: `Rare exit amount (${formatted} ${tokenSymbol}) risks k = 1`,
      detail: crowded
        ? `${k1Pct.toFixed(0)}% of historical BSC AnomaPay withdrawals use unique amounts that link back to a single deposit. Most common bucket is ${crowded.bucket} ${tokenSymbol} (k = ${crowded.k}); consider claiming shielded ($0) instead.`
        : `${formatted} ${tokenSymbol} is uncommon on BSC AnomaPay. Consider claiming shielded ($0) instead of unwrapping a unique amount.`,
    });
  }

  const isTooFast = minutesSincePacketCreated !== undefined && minutesSincePacketCreated < 60;
  checks.push({
    id: "timing",
    status: isTooFast ? "warn" : "caution",
    title: isTooFast ? "Packet was just created — wait before withdrawing" : "Add a random wait before withdrawing",
    detail: isTooFast
      ? "Unwrapping within minutes of the sender's deposit makes timing linkability easy on BSC. Wait at least 15–30 minutes (or claim shielded now for $0)."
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
        ? `Public unwrap: standard ${matched} ${tokenSymbol} bucket, wait before exiting`
        : "Public unwrap warning: rare amount can collapse privacy to k = 1",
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
      "Establishes deposit-funder and consolidation clustering heuristics on account-model chains — directly explaining why 49.4% (329/666) of sampled BSC public red-packet claimers share an initial BNB gas funder.",
  },
  {
    id: "quesnelle-2017",
    authors: "Jeffrey Quesnelle (2017) & Kappos et al. (USENIX Security 2018)",
    title: "On the Linkability of Zcash Transactions / An Empirical Analysis of Anonymity in Zcash",
    venue: "arXiv:1712.01210 / USENIX Security 2018",
    identifier: "arXiv:1712.01210",
    url: "https://arxiv.org/abs/1712.01210",
    relevance:
      "Proves that unique round-trip boundary amounts and short wrap/unwrap intervals collapse shielded anonymity sets to k = 1 — motivating Shhongbao's live Forwarder k-anonymity radar, 0.01 quantization, and $0-fee Pay Address default.",
  },
] as const);

/**
 * Honest architectural comparison between AnomaPay's RISC Zero STARK-to-Groth16 routed verifier
 * architecture and monolithic single-circuit BN254 SNARK pools (verified directly against
 * @anomaorg/arm-bindings Groth16ReceiptVerifierParameters and ProtocolAdapter v2.0.2 verifier routing).
 */
export const POST_QUANTUM_COMPARISON = Object.freeze({
  statementDate: "2026-12-23",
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
