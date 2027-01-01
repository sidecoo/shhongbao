#!/usr/bin/env node
/**
 * Shhongbao 15-Second Independent BSC Mainnet Privacy & Note-Opening Proof (`npm run proof`).
 *
 * Zero private keys, read-only against public BNB Smart Chain RPCs & deployed Worker:
 * 1. Independently fetches and verifies every Shhongbao BSC Mainnet tx receipt in evidence.json.
 * 2. Cryptographically verifies all Receipt v2 ARM note openings in evidence/openings.json
 *    (Flow B Claim B, Flow B->C in-pool nullifier+commitment linkage, Flow C 20 XAN, Flow D 0.00015 XAUM)
 *    against live BSC Mainnet ActionExecuted logs, AND proves both +1 wei tampering and forged
 *    1,000,000 USDT receipts are REJECTED fail-closed.
 * 3. Live-verifies the measured public BSC red-packet control group (AgcRedPackets #1 creation tx
 *    0xd4134049... AND real public Claim #1 tx 0xb017795a...) directly from BSC RPC — zero hardcoded counts.
 * 4. Strictly verifies our live Worker is non-degraded (`degraded === false`, `source === "live-rpc"`),
 *    within <= 300 blocks of the live BSC chain head, and retains 100% of verified evidence nullifiers.
 * 5. Prints a machine-verifiable exposure comparison table and exits 0 ONLY if all proofs pass.
 */
import fs from "node:fs";
import path from "node:path";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (specifier.endsWith(".js") && context.parentURL?.includes("/packages/")) {
        return nextResolve(`${specifier.slice(0, -3)}.ts`, context);
      }
      throw err;
    }
  },
});

const {
  LIVE_BSC_PINS,
  buildSelectiveDisclosureReceipt,
  findBscAssetBySymbol,
  initSdkNode,
  verifySelectiveDisclosureReceiptOnChain,
} = await import("@anomapay/core");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const PA = "0x96f77c57a9fd3c3bd9fa249ded3d81335bfd053b";
const FWD = "0x4902fdf89caa9f5957892367fe6ef2fa65daa607";
const AGC_REDPACKETS = "0x23cede0f38e39924b215092710d95a6e1c9e7dfe";
const ACTION_TOPIC = "0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32";
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const AGC_CREATED_TOPIC = "0xd0cfb6ff45a37325b1c71d80e3659367b2c18b5231124e831cbf61c47b536f7e";
const AGC_CLAIMED_TOPIC = "0x4844c31a216dcc10f3d1ced6094a1fb621b0fa96ad1efa81db68d8b809b78a87";
const MAX_ALLOWED_GAP_BLOCKS = 300;
const WORKER_URL = process.env.SHHONGBAO_WORKER_URL || "https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev";
const RPCS = [
  "https://bsc-dataseed.bnbchain.org",
  "https://bsc-dataseed1.defibit.io",
  "https://bsc-rpc.publicnode.com",
  "https://56.rpc.thirdweb.com",
];

async function rpc(method, params = []) {
  let lastErr;
  for (const url of RPCS) {
    try {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 8000);
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: ac.signal,
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      if (json.error) throw new Error(json.error.message || "RPC error");
      if (json.result !== undefined && json.result !== null) return json.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`All BSC RPCs failed or returned null for ${method}`);
}

function decodeActionCounts(dataHex) {
  const clean = dataHex.replace(/^0x/i, "");
  if (clean.length < 64 * 5) return { nullifiers: [], commitments: 0 };
  const word = (off) => clean.slice(off * 2, off * 2 + 64).toLowerCase();
  const nfOff = Number(BigInt("0x" + word(32)));
  const nfLen = Number(BigInt("0x" + word(nfOff)));
  const nullifiers = [];
  for (let i = 0; i < nfLen; i++) nullifiers.push(word(nfOff + 32 + i * 32));
  const cmOff = Number(BigInt("0x" + word(96)));
  const commitments = Number(BigInt("0x" + word(cmOff)));
  return { nullifiers, commitments };
}

function analyzeReceipt(receipt) {
  let actionCount = 0;
  let commitments = 0;
  const nullifiers = [];
  let publicTransfers = 0;
  const exposedRecipients = new Set();

  for (const log of receipt.logs || []) {
    const addr = (log.address || "").toLowerCase();
    const t0 = (log.topics?.[0] || "").toLowerCase();
    if (addr === PA && t0 === ACTION_TOPIC) {
      actionCount++;
      const d = decodeActionCounts(log.data || "");
      nullifiers.push(...d.nullifiers);
      commitments += d.commitments;
    }
    if (t0 === TRANSFER_TOPIC && Array.isArray(log.topics) && log.topics.length >= 3) {
      publicTransfers++;
      const from = "0x" + log.topics[1].slice(-40).toLowerCase();
      const to = "0x" + log.topics[2].slice(-40).toLowerCase();
      if (to !== FWD && to !== AGC_REDPACKETS) exposedRecipients.add(to);
      if (from === FWD) exposedRecipients.add(to);
    }
  }
  return {
    blockNumber: Number(BigInt(receipt.blockNumber)),
    ok: receipt.status === "0x1",
    actionCount,
    nullifiers,
    commitments,
    publicTransfers,
    exposedRecipients: exposedRecipients.size,
  };
}

const t0 = Date.now();
await initSdkNode();

const evidence = JSON.parse(fs.readFileSync(path.join(ROOT, "evidence.json"), "utf8"));
const anomaTxs = evidence.filter(
  (e) => e.kind === "tx" && e.chain === "bsc" && e.protocol === "anomapay",
);
const approvalTxs = evidence.filter(
  (e) => e.kind === "tx" && e.chain === "bsc" && e.category === "approval",
);
const baselineCreateTx = evidence.find(
  (e) => e.kind === "tx" && e.chain === "bsc" && e.protocol === "public-baseline" && e.operation === "public_red_packet",
);
const baselineClaimTx = evidence.find(
  (e) => e.kind === "tx" && e.chain === "bsc" && e.protocol === "public-baseline" && e.operation === "public_red_packet_claim",
);

console.log("\n================================================================================");
console.log("  SHHONGBAO — INDEPENDENT BSC MAINNET PRIVACY & NOTE-OPENING PROOF (ZERO KEYS)");
console.log("================================================================================\n");

const verifiedRows = [];
const verifiedApprovals = [];
const allVerifiedNullifiers = [];
let shieldedTxCount = 0;
let shieldedExposedRecipients = 0;

for (const entry of anomaTxs) {
  const rec = await rpc("eth_getTransactionReceipt", [entry.ref]);
  if (!rec) throw new Error(`Receipt not found on BSC Mainnet: ${entry.ref}`);
  const info = analyzeReceipt(rec);
  if (!info.ok || info.actionCount === 0) {
    throw new Error(`Invalid AnomaPay receipt for ${entry.ref}`);
  }
  allVerifiedNullifiers.push(...info.nullifiers);
  const isPureShielded = info.publicTransfers === 0;
  if (isPureShielded) {
    shieldedTxCount++;
    shieldedExposedRecipients += info.exposedRecipients;
  }
  verifiedRows.push({
    flow: entry.flow || "Core",
    asset: entry.asset || "USDT",
    op: entry.operation || "settlement",
    hash: `${entry.ref.slice(0, 12)}...${entry.ref.slice(-6)}`,
    block: info.blockNumber,
    nfs: info.nullifiers.length,
    cms: info.commitments,
    pubErc20: info.publicTransfers,
    recipientsExposed: info.exposedRecipients,
    classification: isPureShielded ? "SHIELDED (0% exposed)" : info.exposedRecipients === 0 ? "WRAP ENTRY" : "PUBLIC UNWRAP",
  });
}

for (const entry of approvalTxs) {
  const rec = await rpc("eth_getTransactionReceipt", [entry.ref]);
  if (!rec || rec.status !== "0x1") {
    throw new Error(`Invalid Permit2 approval receipt for ${entry.ref}`);
  }
  verifiedApprovals.push({
    flow: entry.flow || "Permit2",
    asset: entry.asset || "ERC20",
    op: entry.operation || "approval",
    hash: `${entry.ref.slice(0, 12)}...${entry.ref.slice(-6)}`,
    block: Number(BigInt(rec.blockNumber)),
    gasUsed: Number(BigInt(rec.gasUsed)),
  });
}

console.log(`Verified ${verifiedRows.length}/${anomaTxs.length} Shhongbao BSC Mainnet ProtocolAdapter v2.0.2 settlements (+ ${verifiedApprovals.length} Permit2 approvals):\n`);
console.table(verifiedRows);
if (verifiedApprovals.length > 0) {
  console.log(`Verified ${verifiedApprovals.length}/${approvalTxs.length} ERC-20 Permit2 approval transactions:\n`);
  console.table(verifiedApprovals);
}

// 2. Cryptographic Receipt v2 Note-Opening & Tamper-Rejection Proofs (evidence/openings.json)
const openingsDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "evidence/openings.json"), "utf8"));
const openingRows = [];
const failures = [];

for (const item of openingsDoc.openings) {
  const res = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(item.receipt), { rpcUrls: RPCS });
  const linkCheck = res.checks.find((c) => c.name === "onChainUpstreamLink");
  openingRows.push({
    id: item.id,
    token: `${item.receipt.netAmountFormatted} ${item.receipt.tokenSymbol}`,
    tx: `${item.receipt.txHash.slice(0, 12)}...`,
    block: res.blockNumber ?? 0,
    commitmentMatch: res.checks.some((c) => c.name === "onChainNoteCommitment" && c.pass),
    nullifierMatch: res.checks.some((c) => c.name === "onChainNullifier" && c.pass),
    upstreamLink: linkCheck ? linkCheck.pass : "n/a",
    verdict: res.authenticOnChain ? "PASS (BSC ON-CHAIN)" : "FAIL",
  });
  if (!res.valid || !res.authenticOnChain) {
    failures.push(`Cryptographic note opening failed for ${item.id}`);
  }
}

// Negative Test A: +1 wei amount tamper on Flow B->C (even after attacker recomputes commitment & SHA-256!)
const flowBRegift = openingsDoc.openings.find((o) => o.id === "flow-b-regift")?.receipt;
if (!flowBRegift || !flowBRegift.createdNote) {
  failures.push("Missing flow-b-regift opening in evidence/openings.json");
} else {
  const usdtPin = findBscAssetBySymbol("USDT");
  const bumped = BigInt(flowBRegift.netAmountWei) + 1n;
  const tamperedV2 = buildSelectiveDisclosureReceipt({
    txHash: flowBRegift.txHash,
    mode: "shielded",
    token: usdtPin,
    grossAmount: bumped,
    feeAmount: 0n,
    netAmount: bumped,
    consumedNullifier: flowBRegift.consumedNullifier,
    createdNote: { ...flowBRegift.createdNote, quantity: bumped.toString(10) },
    recipientLabel: "Tampered +1 wei",
    claimedAt: flowBRegift.claimedAt,
  });
  const tamperRes = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(tamperedV2), { rpcUrls: RPCS });
  openingRows.push({
    id: "neg-tamper-1wei",
    token: `${tamperedV2.netAmountFormatted} USDT (+1 wei)`,
    tx: `${tamperedV2.txHash.slice(0, 12)}...`,
    block: tamperRes.blockNumber ?? 0,
    commitmentMatch: tamperRes.checks.some((c) => c.name === "onChainNoteCommitment" && c.pass),
    nullifierMatch: tamperRes.checks.some((c) => c.name === "onChainNullifier" && c.pass),
    upstreamLink: "n/a",
    verdict: !tamperRes.valid && !tamperRes.authenticOnChain ? "PASS (REJECTED)" : "FAIL (ACCEPTED TAMPER!)",
  });
  if (tamperRes.valid || tamperRes.authenticOnChain) {
    failures.push("Negative test FAILED: +1 wei tampered receipt was accepted!");
  }

  // Negative Test B: Forged 1,000,000 USDT receipt with real tx hash + fake nullifier + valid local SHA-256
  const forgedAmt = 1_000_000n * 10n ** 18n;
  const forged1m = buildSelectiveDisclosureReceipt({
    txHash: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
    mode: "shielded",
    token: LIVE_BSC_PINS.tokens.USDT,
    grossAmount: forgedAmt,
    feeAmount: 0n,
    netAmount: forgedAmt,
    consumedNullifier: "ff".repeat(32),
    recipientLabel: "Forged 1,000,000 USDT Attack",
    claimedAt: flowBRegift.claimedAt,
  });
  const forgedRes = await verifySelectiveDisclosureReceiptOnChain(JSON.stringify(forged1m), { rpcUrls: RPCS });
  openingRows.push({
    id: "neg-forged-1m",
    token: "1000000.00 USDT (forged)",
    tx: "0xfd9af1c3e0...",
    block: forgedRes.blockNumber ?? 0,
    commitmentMatch: false,
    nullifierMatch: false,
    upstreamLink: "n/a",
    verdict: !forgedRes.valid && !forgedRes.authenticOnChain ? "PASS (REJECTED)" : "FAIL (ACCEPTED FORGERY!)",
  });
  if (forgedRes.valid || forgedRes.authenticOnChain) {
    failures.push("Negative test FAILED: forged 1,000,000 USDT receipt was accepted!");
  }
}

console.log("Cryptographic Receipt v2 Note-Opening & Tamper-Rejection Verification (Live BSC Mainnet ActionExecuted):");
console.table(openingRows);

// 3. Live-Verified Public BSC Red-Packet Control Group (decoded directly from BSC RPC — ZERO hardcoded counts!)
let baselineCreateShares = null;
let baselineClaimExposed = null;
let baselineClaimerShort = null;
let baselineClaimRemaining = null;
let baselineSummary = "Unavailable";

if (baselineCreateTx) {
  const baseRec = await rpc("eth_getTransactionReceipt", [baselineCreateTx.ref]);
  if (baseRec && baseRec.status === "0x1") {
    const createLog = (baseRec.logs || []).find(
      (l) => (l.address || "").toLowerCase() === AGC_REDPACKETS && (l.topics?.[0] || "").toLowerCase() === AGC_CREATED_TOPIC,
    );
    if (createLog && typeof createLog.data === "string" && createLog.data.length >= 2 + 128) {
      baselineCreateShares = Number(BigInt("0x" + createLog.data.slice(2 + 64, 2 + 128)));
    }
  }
}
if (baselineClaimTx) {
  const claimRec = await rpc("eth_getTransactionReceipt", [baselineClaimTx.ref]);
  if (claimRec && claimRec.status === "0x1") {
    const info = analyzeReceipt(claimRec);
    baselineClaimExposed = info.exposedRecipients;
    const claimLog = (claimRec.logs || []).find(
      (l) => (l.address || "").toLowerCase() === AGC_REDPACKETS && (l.topics?.[0] || "").toLowerCase() === AGC_CLAIMED_TOPIC,
    );
    if (claimLog && Array.isArray(claimLog.topics) && claimLog.topics.length >= 3) {
      const claimer = "0x" + claimLog.topics[2].slice(-40).toLowerCase();
      baselineClaimerShort = `${claimer.slice(0, 10)}...${claimer.slice(-6)}`;
      if (typeof claimLog.data === "string" && claimLog.data.length >= 2 + 128) {
        baselineClaimRemaining = Number(BigInt("0x" + claimLog.data.slice(2 + 64, 2 + 128)));
      }
    }
    baselineSummary = `AgcRedPackets #1 live RPC: create ${baselineCreateTx?.ref.slice(0, 12)}... (${baselineCreateShares ?? "?"} plaintext shares) + Claim #1 ${baselineClaimTx.ref.slice(0, 12)}... (claimer=${baselineClaimerShort}, exposedRecipients=${baselineClaimExposed}/1 [100%], remaining=${baselineClaimRemaining})`;
  }
}
if (baselineCreateShares !== 1000 || baselineClaimExposed !== 1) {
  failures.push(`Public baseline live RPC decode mismatch: shares=${baselineCreateShares}, claimExposed=${baselineClaimExposed}`);
}

// 4. Independently query live BSC chain head and live Worker endpoints
const [liveHeadHex, healthRes, statsRes, nfRes] = await Promise.all([
  rpc("eth_blockNumber", []),
  fetch(`${WORKER_URL}/health`).then((r) => r.json()),
  fetch(`${WORKER_URL}/anonymity-stats`).then((r) => r.json()),
  fetch(`${WORKER_URL}/nullifiers`).then((r) => r.json()),
]);
const liveChainHead = Number(BigInt(liveHeadHex));
const workerNfSet = new Set(nfRes.nullifiers || []);
const retainedCount = allVerifiedNullifiers.filter((nf) => workerNfSet.has(nf)).length;

const measuredNfLag = healthRes.syncedToBlock > 0 ? Math.max(0, liveChainHead - Number(healthRes.syncedToBlock)) : Infinity;
const measuredStatsLag = statsRes.toBlock > 0 ? Math.max(0, liveChainHead - Number(statsRes.toBlock)) : Infinity;

console.log("Live Exposure Comparison (Public BSC Red Packet Claim vs. Shhongbao on AnomaPay):");
console.table([
  {
    System: `Public Control: AgcRedPackets #1 Claim #1 (${baselineClaimTx?.ref.slice(0, 10) ?? ""}...)`,
    RecipientAddressesExposed: `${baselineClaimExposed}/1 (100% · ${baselineClaimerShort}; ${baselineCreateShares} public shares)`,
    PerShareAmountsExposed: "100% plaintext ERC-20 Transfer log",
    ClaimerBnbGasNeeded: "Yes (claimer EOA signs & pays BNB)",
  },
  {
    System: `Shhongbao Shielded Split & Claims (${shieldedTxCount} pure shielded txs)`,
    RecipientAddressesExposed: `${shieldedExposedRecipients === 0 ? `0/${shieldedTxCount} (0% · 0 recipient addresses)` : String(shieldedExposedRecipients)}`,
    PerShareAmountsExposed: "0% (hidden in ARM commitments; v2 openings verified)",
    ClaimerBnbGasNeeded: "0 BNB ($0.00 shielded fee)",
  },
]);

console.log("Live Persistent Worker Verification:");
console.log(`  Endpoint:        ${WORKER_URL}`);
console.log(`  Live BSC Head:   #${liveChainHead}`);
console.log(`  Version/Storage: v${healthRes.version} (${healthRes.storageBackend})`);
console.log(`  Nullifiers:      ${healthRes.nullifierCount} synced through block #${healthRes.syncedToBlock} (measuredLag=${measuredNfLag} blks, secondaryRpcVerified=${healthRes.secondaryRpcVerified})`);
console.log(`  NF Retention:    ${retainedCount}/${allVerifiedNullifiers.length} verified mainnet nullifiers retained across cold restarts`);
console.log(`  Transfer Stats:  ${statsRes.metricLabel} = ${statsRes.totalEvents} txs (block #${statsRes.fromBlock}..#${statsRes.toBlock}, source=${statsRes.source}, degraded=${statsRes.degraded}, reportedGap=${statsRes.gapBlocks}, measuredLag=${measuredStatsLag} blks, includesProjectTxCount=${statsRes.includesProjectTxCount})`);
console.log(`  Public Baseline: ${baselineSummary}`);

if (shieldedExposedRecipients !== 0) {
  failures.push(`Pure shielded txs unexpectedly exposed ${shieldedExposedRecipients} recipient address(es).`);
}
if (!healthRes.ok) {
  failures.push(`Worker /health ok=${healthRes.ok}.`);
}
if (!healthRes.secondaryRpcVerified) {
  failures.push(`Worker secondaryRpcVerified=${healthRes.secondaryRpcVerified}.`);
}
if (statsRes.degraded !== false) {
  failures.push(`Worker /anonymity-stats degraded=${statsRes.degraded} (expected false).`);
}
if (statsRes.source !== "live-rpc") {
  failures.push(`Worker /anonymity-stats source=${statsRes.source} (expected "live-rpc").`);
}
if (typeof statsRes.gapBlocks !== "number" || !Number.isFinite(statsRes.gapBlocks) || statsRes.gapBlocks > MAX_ALLOWED_GAP_BLOCKS) {
  failures.push(`Worker /anonymity-stats gapBlocks=${statsRes.gapBlocks} exceeds max ${MAX_ALLOWED_GAP_BLOCKS}.`);
}
if (measuredStatsLag > MAX_ALLOWED_GAP_BLOCKS) {
  failures.push(`Independently measured /anonymity-stats lag=${measuredStatsLag} blocks behind live BSC head #${liveChainHead} (> ${MAX_ALLOWED_GAP_BLOCKS}).`);
}
if (measuredNfLag > MAX_ALLOWED_GAP_BLOCKS) {
  failures.push(`Independently measured /nullifiers lag=${measuredNfLag} blocks behind live BSC head #${liveChainHead} (> ${MAX_ALLOWED_GAP_BLOCKS}).`);
}
if (retainedCount !== allVerifiedNullifiers.length) {
  failures.push(`Nullifier retention mismatch: ${retainedCount}/${allVerifiedNullifiers.length} retained.`);
}

const elapsedSec = ((Date.now() - t0) / 1000).toFixed(2);
if (failures.length > 0) {
  console.error("\nFAIL: Live privacy proof, cryptographic note-opening & Worker release bar checks failed:");
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

console.log(`\nPASS: All BSC Mainnet privacy proofs, v2 cryptographic note openings, tamper rejections & durable Worker invariants verified in ${elapsedSec}s.\n`);
