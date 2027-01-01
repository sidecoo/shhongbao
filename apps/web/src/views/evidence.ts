import {
  BSC_EMPIRICAL_DATA,
  EVIDENCE_ENTRIES,
  MUTATION_ROWS,
  NODE_WASM_PATCH_DIFF,
  UPSTREAM_COMPARE_URL,
  UPSTREAM_FORK_COMMIT_URL,
  UPSTREAM_ISSUE_URL,
  UPSTREAM_PR90_URL,
} from "../data/telemetry.js";
import { esc } from "../ui-helpers.js";

function renderDiffHtml(diff: string): string {
  return diff
    .split("\n")
    .map(line => {
      if (line.startsWith("+") && !line.startsWith("+++")) return `<span class="diff-add">${esc(line)}</span>`;
      if (line.startsWith("-") && !line.startsWith("---")) return `<span class="diff-del">${esc(line)}</span>`;
      if (line.startsWith("@@")) return `<span class="diff-hunk">${esc(line)}</span>`;
      return esc(line);
    })
    .join("\n");
}

function renderEvidenceRef(kind: string, ref: string, chain?: string, protocol?: string, what?: string): string {
  if (/^https?:\/\//.test(ref)) {
    return `<a href="${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(ref)}</a>`;
  }
  if (kind === "tx" && chain === "bsc" && /^0x[0-9a-fA-F]{64}$/.test(ref)) {
    const short = `${ref.slice(0, 14)}…${ref.slice(-10)}`;
    const isAnoma = protocol === "anomapay" || Boolean(what && /AnomaPay/i.test(what));
    const bscLink = `<a href="https://bscscan.com/tx/${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(short)} (BscScan ↗)</a>`;
    if (!isAnoma) return bscLink;
    const gnomaLink = `<a href="https://exploreanoma.com/tx/${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">Gnoma ↗</a>`;
    return `${bscLink} · ${gnomaLink}`;
  }
  return `<code class="mono">${esc(ref)}</code>`;
}

interface SeparatedFlowSpec {
  id: string;
  title: string;
  badge: string;
  summary: string;
  privacyNote: string;
}

const SEPARATED_MAINNET_FLOWS: readonly SeparatedFlowSpec[] = [
  {
    id: "Flow A",
    title: "Flow A — Public Judge 1→8 USDT Year-of-the-Goat Packet",
    badge: "USDT · Tier-16 · #v2e.",
    summary: "0.85 USDT wrapped → 8 × 0.10 USDT shielded shares + fee + padding = 16 commitments (publicly unlockable #v2e. scrypt+AES-256-GCM live judge demo packet; auto-switches to interactive preview & 15 mainnet proofs at 0/8).",
    privacyNote: "0 public ERC-20 transfers on split · 0 exposed recipients",
  },
  {
    id: "Flow B",
    title: "Flow B — Full In-Pool B→C Re-Gift Relay",
    badge: "USDT · $0 Relay · 0 Unwraps",
    summary: "0.20 USDT wrapped → Identity B $0.00 shielded claim → Identity B→C $0.00 shielded re-gift, keeping funds 100% inside the shielded pool.",
    privacyNote: "0 public unwraps · $0.00 claim & re-gift fee · 0 BNB gas",
  },
  {
    id: "Flow C",
    title: "Flow C — Non-USDT Native Anoma XAN",
    badge: "20 XAN · Non-USDT Live",
    summary: "20 XAN wrapped via Permit2 ($0.00 fee) and claimed live inside AnomaPay's shielded pool ($0.00 fee, 0 BNB gas).",
    privacyNote: "0 public ERC-20 transfers on claim · 0 exposed recipients",
  },
  {
    id: "Flow D",
    title: "Flow D — Non-USDT Tokenized Gold XAUM",
    badge: "0.00015 XAUM · Physical Gold",
    summary: "0.00015 Matrixdock Gold (XAUM) wrapped via Permit2 ($0.00 fee) and claimed live inside AnomaPay's shielded pool ($0.00 fee, 0 BNB gas).",
    privacyNote: "0 public ERC-20 transfers on claim · 0 exposed recipients",
  },
];

export function renderEvidenceView(container: HTMLElement): void {
  const mainnetSettlements = EVIDENCE_ENTRIES.filter(
    e => e.kind === "tx" && e.chain === "bsc" && e.protocol === "anomapay",
  );
  const approvalTxs = EVIDENCE_ENTRIES.filter(
    e => e.kind === "tx" && e.chain === "bsc" && e.category === "approval",
  );
  const liveBscTxCount = mainnetSettlements.length;
  const totalProjectBscTxs = mainnetSettlements.length + approvalTxs.length;

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Layer 1 · Live BSC Mainnet Lifecycle · Source: <code>evidence.json</code></p>
        <h1 id="page-heading" tabindex="-1">Mainnet Lifecycle Proofs &amp; Independent Verification</h1>
        <p class="page-lead">
          Every Shhongbao capability — <strong>1→8 Year-of-the-Goat USDT Split (Tier-16)</strong>, <strong>Full In-Pool $0 B→C Re-Gift Relay (0 public unwraps)</strong>, <strong>Non-USDT Native Anoma XAN (20 XAN)</strong>, <strong>Tokenized Gold XAUM (0.00015 XAUM)</strong>, Gasless Unwrap, Recipient Re-Spend, and Zero-Gas Sender Reclaim — is settled on <strong>BNB Smart Chain Mainnet (chainId 56)</strong> with <strong>zero custom contracts</strong>. Run <code>npm run proof</code> in any terminal to verify all ${liveBscTxCount} ProtocolAdapter settlements + ${approvalTxs.length} Permit2 approvals against live BSC RPCs in 15 seconds.
        </p>
      </div>
    </header>

    <div class="stat-strip">
      <div class="stat-card">
        <div class="stat-label">Live BSC Settlements</div>
        <div class="stat-value vermilion num">${liveBscTxCount}</div>
        <div class="stat-note">${totalProjectBscTxs} total BSC txs incl. ${approvalTxs.length} Permit2 approvals</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Live Settled / Supported Assets</div>
        <div class="stat-value num" style="color:var(--emerald);">3 / 35</div>
        <div class="stat-note">Live on-chain: USDT · XAN · Gold XAUM</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Public Red Packets Audited</div>
        <div class="stat-value num">${BSC_EMPIRICAL_DATA.claimsTotal.toLocaleString()}</div>
        <div class="stat-note">${BSC_EMPIRICAL_DATA.packetsTotal} packets · ${BSC_EMPIRICAL_DATA.sharedFunderPct} shared gas funder</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Custom Smart Contracts</div>
        <div class="stat-value num" style="color:var(--emerald);">0</div>
        <div class="stat-note">100% native AnomaPay ProtocolAdapter v2.0.2</div>
      </div>
    </div>

    <section class="sheet sheet-accent" style="margin-bottom:1.5rem;" aria-labelledby="separated-flows-heading">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.85rem;">
        <div>
          <p class="eyebrow" style="margin:0 0 0.2rem;">2026-12-31 Multi-Asset &amp; In-Pool Relay Verification · 4/4 Flows · 13 Txs · 3 Assets</p>
          <h2 id="separated-flows-heading" style="margin:0;">4 Separated BSC Mainnet Showcase Flows</h2>
        </div>
        <span class="badge badge-hidden">4/4 Passing · 0 Exposed Recipients</span>
      </div>
      <div class="two-col" style="gap:0.9rem;">
        ${SEPARATED_MAINNET_FLOWS.map(flow => {
          const flowTxs = EVIDENCE_ENTRIES.filter(e => e.kind === "tx" && e.flow === flow.id);
          return `<article class="sheet-inset" style="display:flex;flex-direction:column;gap:0.5rem;">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;flex-wrap:wrap;">
              <h3 style="margin:0;font-size:0.98rem;">${esc(flow.title)}</h3>
              <span class="badge badge-hidden">${esc(flow.badge)}</span>
            </div>
            <p style="margin:0;font-size:0.84rem;color:var(--ink-2);">${esc(flow.summary)}</p>
            <div style="font-size:0.78rem;color:var(--emerald);font-weight:650;">✓ ${esc(flow.privacyNote)}</div>
            <div style="display:flex;flex-direction:column;gap:0.35rem;margin-top:0.15rem;">
              ${flowTxs
                .map(
                  tx => `<div class="kv-pair" style="font-size:0.78rem;gap:0.5rem;">
                    <span class="kv-key mono">${esc(tx.operation ?? "tx")}${tx.blockNumber ? ` · #${tx.blockNumber.toLocaleString()}` : ""}</span>
                    <span class="kv-val">${renderEvidenceRef(tx.kind, tx.ref, tx.chain, tx.protocol, tx.what)}</span>
                  </div>`,
                )
                .join("")}
            </div>
          </article>`;
        }).join("")}
      </div>
    </section>

    <section class="sheet sheet-accent" style="margin-bottom:1.5rem;" aria-labelledby="mainnet-tx-heading">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.75rem;">
        <div>
          <h2 id="mainnet-tx-heading" style="margin:0;">Layer 1: All ${liveBscTxCount} Verified AnomaPay ProtocolAdapter v2.0.2 Settlements</h2>
          <p class="field-hint" style="margin:0.2rem 0 0;">Verify every receipt independently in 15 seconds: <code>npm run proof</code> (zero keys, read-only BSC RPC).</p>
        </div>
        <span class="badge badge-hidden">PA v2.0.2: 0x96F77C…053b</span>
      </div>
      <div tabindex="0" role="region" aria-labelledby="tx-caption" class="table-wrapper">
        <table class="data-table stackable">
          <caption id="tx-caption">Live BSC Mainnet AnomaPay v2 settlements (on-chain receipts verified status=0x1)</caption>
          <thead>
            <tr>
              <th scope="col">Operation</th>
              <th scope="col">Publicly Verifiable On-Chain + Local Record</th>
              <th scope="col">Explorers</th>
              <th scope="col">Recorded</th>
            </tr>
          </thead>
          <tbody>
            ${mainnetSettlements
              .map(
                (entry, idx) => `<tr>
                  <th scope="row"><span class="badge badge-hidden">#${idx + 1}${entry.flow ? ` · ${esc(entry.flow)}` : ""} · ${esc(entry.operation ?? "settlement")}</span></th>
                  <td data-label="Description">${esc(entry.what)}</td>
                  <td data-label="Explorers">${renderEvidenceRef(entry.kind, entry.ref, entry.chain, entry.protocol, entry.what)}</td>
                  <td data-label="Recorded" class="mono" style="white-space:nowrap;">${esc(entry.at.slice(0, 16).replace("T", " "))}Z</td>
                </tr>`,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </section>

    <section class="sheet" style="margin-bottom:1.5rem;" aria-labelledby="study-heading">
      <p class="eyebrow">Layer 2 · Real-World Problem Measured on BSC Mainnet</p>
      <h2 id="study-heading">Public Red-Packet Exposure Baseline (6,642 Claims)</h2>
      <p class="field-hint" style="margin-top:0;max-width:74ch;">
        Measured from BSC mainnet blocks <code>134,531,505–137,185,882</code> (${esc(BSC_EMPIRICAL_DATA.window)}). Distinct from Shhongbao's own adoption: this baseline quantifies why public on-chain red packets expose friend networks.
      </p>
      <div class="two-col">
        <div class="sheet-inset">
          <div class="kv-pair"><span class="kv-key">Public packets / claims</span><span class="kv-val">${BSC_EMPIRICAL_DATA.packetsTotal} packets · ${BSC_EMPIRICAL_DATA.claimsTotal.toLocaleString()} claims</span></div>
          <div class="kv-pair"><span class="kv-key">Unique claimer addresses</span><span class="kv-val">${BSC_EMPIRICAL_DATA.uniqueClaimers.toLocaleString()} (100% public)</span></div>
          <div class="kv-pair"><span class="kv-key">Cross-packet linkable addresses</span><span class="kv-val">${BSC_EMPIRICAL_DATA.crossPacketLinkable.toLocaleString()} (45.0%)</span></div>
          <div class="kv-pair"><span class="kv-key">Shared first BNB gas funder</span><span class="kv-val">${BSC_EMPIRICAL_DATA.sharedFunderPct} (${BSC_EMPIRICAL_DATA.sharedFunderCount}/${BSC_EMPIRICAL_DATA.sampledWithFunder} sampled)</span></div>
        </div>
        <div class="sheet-inset">
          <div class="kv-pair"><span class="kv-key">Measured public benchmark</span><span class="kv-val"><a href="https://bscscan.com/tx/${esc(BSC_EMPIRICAL_DATA.examplePacket.txHash)}" target="_blank" rel="noopener noreferrer" class="mono">AgcRedPackets #1 ↗</a></span></div>
          <div class="kv-pair"><span class="kv-key">Public claims on #1 alone</span><span class="kv-val">${BSC_EMPIRICAL_DATA.examplePacket.shares.toLocaleString()} public addresses &amp; amounts</span></div>
          <div class="kv-pair"><span class="kv-key">Shhongbao shielded claim exposure</span><span class="kv-val" style="color:var(--emerald);">0 recipient addresses · 0 BNB gas</span></div>
          <div class="kv-pair"><span class="kv-key">Worker continuous durable sync</span><span class="kv-val" style="color:var(--emerald);">SQLite Durable Object · per-chunk cursor</span></div>
        </div>
      </div>
    </section>

    <details class="tech-drawer" style="margin-bottom:1.25rem;padding:0.95rem 1.15rem;">
      <summary>Layer 3: Engineering Verification, Upstream SDK Issue #88 → Heliax PR #90 &amp; Mutation Testing (6 Core Modules)</summary>
      <div class="tech-drawer-body">
        <div class="two-col" style="margin-bottom:1.25rem;">
          <section class="sheet" aria-labelledby="mutation-heading">
            <h3 id="mutation-heading">Mutation Testing — 6 Original Core Modules (<code>@anomapay/core</code>)</h3>
            <p class="field-hint" style="margin-top:0;">
              Targeted mutation testing across the 6 original cryptographic modules (<code>97.87%</code> killed: 551/563; 12 documented equivalents; 0 security/verdict survivors). Newer v2–v6 modules are covered by dedicated unit and regression tests.
            </p>
            <div tabindex="0" role="region" aria-labelledby="mut-caption" class="table-wrapper">
              <table class="data-table">
                <caption id="mut-caption">Stryker 10 mutation scores across the 6 original core modules</caption>
                <thead>
                  <tr>
                    <th scope="col">Module</th>
                    <th scope="col">Run 1</th>
                    <th scope="col">Final</th>
                    <th scope="col">Survivors</th>
                  </tr>
                </thead>
                <tbody>
                  ${MUTATION_ROWS.map(
                    row => `<tr>
                      <th scope="row" class="mono">${esc(row.file)}</th>
                      <td class="mono num">${esc(row.run1)}</td>
                      <td class="mono num" style="font-weight:700;color:var(--emerald);">${esc(row.final)}</td>
                      <td>${esc(row.survivors)}</td>
                    </tr>`,
                  ).join("")}
                  <tr>
                    <th scope="row">6 Original Modules</th>
                    <td class="mono num">73.95%</td>
                    <td class="mono num" style="font-weight:700;color:var(--vermilion);">97.87%</td>
                    <td>12 equivalent (0 security/verdict)</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="sheet" aria-labelledby="upstream-heading">
            <h3 id="upstream-heading">Upstream Contribution: <code>anoma-app-sdk#88</code> → Heliax <code>PR #90</code></h3>
            <p class="field-hint" style="margin-top:0;">
              We filed <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer">Issue #88</a> documenting Node.js <code>initSdk()</code> <code>file:</code> WASM loading and <code>examples/balance</code> v2 export gaps. On <strong>2026-12-22</strong>, Heliax engineer Harrison Mendonça (<code>euharrison</code>) replied on Issue #88 pointing to his newly opened <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer"><strong>PR #90</strong></a> (<code>docs: balance example on sdk v2</code>); Shhongbao adopted its Galileo v2 header contract (<code>x-discovery-key</code> + <code>401 → POST /add_key</code>). PR #90 did not yet patch <code>arm-bindings/bundled/index.ts</code>; on <strong>2026-12-31</strong> we verified external fork PR creation is restricted on <code>anoma/anoma-app-sdk</code> (<code>CreatePullRequest</code> permission denied) and posted both our clean fork patch (<a href="${esc(UPSTREAM_FORK_COMMIT_URL)}" target="_blank" rel="noopener noreferrer"><code>boowenchen/anoma-app-sdk@d598301</code></a>, <code>ahead_by: 1, behind_by: 0</code>) and <a href="${esc(UPSTREAM_COMPARE_URL)}" target="_blank" rel="noopener noreferrer">upstream compare diff</a> directly on Issue #88 &amp; PR #90.
            </p>
            <div class="btn-row" style="margin-bottom:0.85rem;">
              <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">GitHub Issue #88 ↗</a>
              <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-ink btn-sm">Heliax PR #90 ↗</a>
              <a href="${esc(UPSTREAM_FORK_COMMIT_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Patch @d598301 ↗</a>
              <a href="${esc(UPSTREAM_COMPARE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Compare Diff ↗</a>
              <span class="badge badge-hidden">✓ Adopted in v6</span>
            </div>
            <pre class="code-block" aria-label="Unified diff of 0001-arm-bindings-node-file-url.patch"><code>${renderDiffHtml(NODE_WASM_PATCH_DIFF)}</code></pre>
          </section>
        </div>

        <section class="sheet" aria-labelledby="ledger-heading">
          <h3 id="ledger-heading">Complete Structured Evidence Ledger (<code>evidence.json</code>)</h3>
          <div tabindex="0" role="region" aria-labelledby="ev-caption" class="table-wrapper">
            <table class="data-table stackable">
              <caption id="ev-caption">Complete evidence registry — simulated runs and measured BSC reads explicitly labelled</caption>
              <thead>
                <tr>
                  <th scope="col">Kind</th>
                  <th scope="col">Description</th>
                  <th scope="col">Reference</th>
                  <th scope="col">Recorded</th>
                </tr>
              </thead>
              <tbody>
                ${EVIDENCE_ENTRIES.map(
                  entry => `<tr>
                    <th scope="row">
                      <span class="badge ${
                        entry.kind === "test"
                          ? "badge-hidden"
                          : entry.kind === "audit"
                            ? "badge-caution"
                            : entry.kind === "tx"
                              ? "badge-visible"
                              : "badge-neutral"
                      }">${esc(entry.kind.toUpperCase())}${entry.chain ? ` · ${esc(entry.chain)}` : ""}</span>
                    </th>
                    <td data-label="Description">${esc(entry.what)}</td>
                    <td data-label="Reference">${renderEvidenceRef(entry.kind, entry.ref, entry.chain, entry.protocol, entry.what)}</td>
                    <td data-label="Recorded" class="mono" style="white-space:nowrap;">${esc(entry.at.slice(0, 16).replace("T", " "))}Z</td>
                  </tr>`,
                ).join("")}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </details>
  `;
}
