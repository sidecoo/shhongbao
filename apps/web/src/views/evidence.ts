import {
  EVIDENCE_ENTRIES,
  MUTATION_ROWS,
  NODE_WASM_PATCH_DIFF,
  UPSTREAM_ISSUE_URL,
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

function renderEvidenceRef(kind: string, ref: string, chain?: string): string {
  if (/^https?:\/\//.test(ref)) {
    return `<a href="${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(ref)}</a>`;
  }
  if (kind === "tx" && chain === "bsc" && /^0x[0-9a-fA-F]{64}$/.test(ref)) {
    return `<a href="https://bscscan.com/tx/${esc(ref)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(ref.slice(0, 14))}…${esc(ref.slice(-10))}</a>`;
  }
  return `<code class="mono">${esc(ref)}</code>`;
}

export function renderEvidenceView(container: HTMLElement): void {
  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Verification &amp; Upstream Engineering · Source: <code>evidence.json</code></p>
        <h1 id="page-heading" tabindex="-1">Evidence, Mutation Score &amp; SDK Contributions</h1>
        <p class="page-lead">
          Every claim in Shhongbao is backed by reproducible local tests, Stryker mutation killing, empirical BSC mainnet reads, and an upstream issue + verified Node.js WASM patch for <code>@anomaorg/anoma-app-sdk</code> 2.0.1.
        </p>
      </div>
    </header>

    <div class="stat-strip">
      <div class="stat-card">
        <div class="stat-label">Automated Suite</div>
        <div class="stat-value num">250</div>
        <div class="stat-note">Core · API · Mock · E2E · Worker · Web</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Stryker Mutation Score</div>
        <div class="stat-value vermilion num">97.87%</div>
        <div class="stat-note">551/563 killed · 0 verdict survivors</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Upstream SDK Issue</div>
        <div class="stat-value num">#88</div>
        <div class="stat-note"><code>anoma/anoma-app-sdk</code> + Node patch</div>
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
        <h2 id="upstream-heading">Upstream Contribution: <code>anoma-app-sdk#88</code></h2>
        <p class="field-hint" style="margin-top:0;">
          While building Shhongbao against <code>@anomaorg/anoma-app-sdk@2.0.1</code>, we reproduced and documented three real SDK issues:
        </p>
        <ul style="margin:0 0 0.85rem;padding-left:1.2rem;font-size:0.86rem;color:var(--ink-2);">
          <li><strong>Node.js <code>initSdk()</code> failure:</strong> <code>arm-bindings</code> calls <code>fetch(new URL("…wasm", import.meta.url))</code>, which fails under Node's <code>fetch</code> on <code>file:</code> URLs.</li>
          <li><strong><code>examples/balance</code> broken in 2.0.1:</strong> imports <code>IndexerClient</code>, <code>TransferBackendClient</code>, and helpers removed in PR #69.</li>
          <li><strong><code>PublicKey.toBase64()</code> quirk:</strong> returns 68-byte base64 of a JSON-quoted hex string rather than raw key bytes; handled cleanly by <code>keyId()</code>.</li>
        </ul>
        <div class="btn-row" style="margin-bottom:0.85rem;">
          <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">View GitHub Issue #88 ↗</a>
          <span class="badge badge-hidden">✓ Local Patch Verified</span>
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
                <td data-label="Reference">${renderEvidenceRef(entry.kind, entry.ref, entry.chain)}</td>
                <td data-label="Recorded" class="mono" style="white-space:nowrap;">${esc(entry.at.slice(0, 16).replace("T", " "))}Z</td>
              </tr>`,
            ).join("")}
          </tbody>
        </table>
      </div>
    </section>
  `;
}
