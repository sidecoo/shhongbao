import {
  EVIDENCE_ENTRIES,
  MUTATION_ROWS,
  NODE_WASM_PATCH_DIFF,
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

function renderEvidenceRef(kind: string, ref: string, chain?: string, what?: string): string {
  if (/^https?:\/\//.test(ref)) {
    return `<a href="${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(ref)}</a>`;
  }
  if (kind === "tx" && chain === "bsc" && /^0x[0-9a-fA-F]{64}$/.test(ref)) {
    const short = `${ref.slice(0, 14)}…${ref.slice(-10)}`;
    const isAnoma = Boolean(what && /AnomaPay/i.test(what));
    const bscLink = `<a href="https://bscscan.com/tx/${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(short)} (BscScan ↗)</a>`;
    if (!isAnoma) return bscLink;
    const gnomaLink = `<a href="https://exploreanoma.com/tx/${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">Gnoma ↗</a>`;
    return `${bscLink} · ${gnomaLink}`;
  }
  return `<code class="mono">${esc(ref)}</code>`;
}

export function renderEvidenceView(container: HTMLElement): void {
  const liveBscTxCount = EVIDENCE_ENTRIES.filter(
    e => e.kind === "tx" && e.chain === "bsc" && /AnomaPay/i.test(e.what),
  ).length;
  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Verification &amp; Live BSC Proofs · Source: <code>evidence.json</code></p>
        <h1 id="page-heading" tabindex="-1">Live BSC Mainnet Proofs, Mutation Score &amp; SDK Contributions</h1>
        <p class="page-lead">
          Every claim in Shhongbao v4 is backed by <strong>${liveBscTxCount} real BSC Mainnet AnomaPay v2 settlements</strong> (zero-credential Permit2 Wrap, Shielded Split, Zero-Gas Unwrap Claim, $0-Fee Shielded Claim, Recipient Re-Spend, and Zero-Gas Sender Reclaim), 306 automated tests across 7 workspaces (including zero-key <code>@shhongbao/mcp</code> and GitHub Actions CI), Stryker mutation killing, and upstream issue <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer">#88</a> → Heliax <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer">PR #90</a>.
        </p>
      </div>
    </header>

    <div class="stat-strip">
      <div class="stat-card">
        <div class="stat-label">Live BSC Mainnet Txs</div>
        <div class="stat-value vermilion num">${liveBscTxCount}</div>
        <div class="stat-note">Permit2 Wrap · Split · Claim · Reclaim</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Automated Suite</div>
        <div class="stat-value num">306</div>
        <div class="stat-note">Core · API · MCP · Mock · E2E · Worker · Web</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Stryker Mutation Score</div>
        <div class="stat-value num" style="color:var(--emerald);">97.87%</div>
        <div class="stat-note">551/563 killed · 0 verdict survivors</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Third-Party CDNs</div>
        <div class="stat-value num" style="color:var(--emerald);">0</div>
        <div class="stat-note">Strict self-hosted static CSP</div>
      </div>
    </div>

    <div class="two-col" style="margin-bottom:1.5rem;">
      <section class="sheet sheet-accent" aria-labelledby="mutation-heading">
        <h2 id="mutation-heading">Core Mutation Testing (<code>@anomapay/core</code>)</h2>
        <p class="field-hint" style="margin-top:0;">
          Run 1 uncovered real gaps (e.g., removing <code>withAuthorization</code> still passed unit tests). 44 targeted tests in <code>mutation-kill.test.ts</code> lifted the score from 73.95% to 97.87%; all 12 remaining mutants are documented equivalents.
        </p>
        <div tabindex="0" role="region" aria-labelledby="mut-caption" class="table-wrapper">
          <table class="data-table">
            <caption id="mut-caption">Stryker 10 mutation scores across all 6 core cryptographic modules</caption>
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
                <th scope="row">All Six Modules</th>
                <td class="mono num">73.95%</td>
                <td class="mono num" style="font-weight:700;color:var(--vermilion);">97.87%</td>
                <td>12 equivalent (0 security/verdict)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="sheet" aria-labelledby="upstream-heading">
        <h2 id="upstream-heading">Upstream Contribution: <code>anoma-app-sdk#88</code> → Official <code>PR #90</code></h2>
        <p class="field-hint" style="margin-top:0;">
          While building Shhongbao against <code>@anomaorg/anoma-app-sdk@2.0.1</code>, we filed Issue <code>#88</code> documenting three real SDK issues. On <strong>2026-12-22</strong>, Heliax engineer Harrison Mendonça (<code>euharrison</code>) replied directly to our Issue <code>#88</code> and opened official <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer"><strong>PR #90</strong></a> (<code>docs: balance example on sdk v2</code>); Shhongbao v3 immediately adopted its Galileo v2 header contract (<code>x-discovery-key</code> + <code>401 → POST /add_key</code>).
        </p>
        <ul style="margin:0 0 0.85rem;padding-left:1.2rem;font-size:0.86rem;color:var(--ink-2);">
          <li><strong>Node.js <code>initSdk()</code> failure:</strong> <code>arm-bindings</code> calls <code>fetch(new URL("…wasm", import.meta.url))</code>, which fails under Node's <code>fetch</code> on <code>file:</code> URLs.</li>
          <li><strong><code>examples/balance</code> broken in 2.0.1:</strong> imports removed in PR #69 — directly resolved upstream in Heliax <code>PR #90</code> following our report.</li>
          <li><strong><code>PublicKey.toBase64()</code> quirk:</strong> returns 68-byte base64 of a JSON-quoted hex string rather than raw key bytes; handled cleanly by <code>keyId()</code>.</li>
        </ul>
        <div class="btn-row" style="margin-bottom:0.85rem;">
          <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">View GitHub Issue #88 ↗</a>
          <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-ink btn-sm">Heliax Official PR #90 ↗</a>
          <span class="badge badge-hidden">✓ Adopted in v3</span>
        </div>
        <pre class="code-block" aria-label="Unified diff of 0001-arm-bindings-node-file-url.patch"><code>${renderDiffHtml(NODE_WASM_PATCH_DIFF)}</code></pre>
      </section>
    </div>

    <section class="sheet" aria-labelledby="ledger-heading">
      <h2 id="ledger-heading">Structured Evidence Ledger (<code>evidence.json</code>)</h2>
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
                <td data-label="Reference">${renderEvidenceRef(entry.kind, entry.ref, entry.chain, entry.what)}</td>
                <td data-label="Recorded" class="mono" style="white-space:nowrap;">${esc(entry.at.slice(0, 16).replace("T", " "))}Z</td>
              </tr>`,
            ).join("")}
          </tbody>
        </table>
      </div>
    </section>
  `;
}
