import { ACADEMIC_REFERENCES, POST_QUANTUM_COMPARISON } from "@anomapay/core";
import {
  BSC_EMPIRICAL_DATA,
  VISIBILITY_DATA,
  VISIBILITY_ROLES,
  type VisibilityFact,
} from "../data/telemetry.js";
import { esc } from "../ui-helpers.js";

export interface VisibilityViewState {
  selectedRoleId: string;
}

export function createInitialVisibilityState(): VisibilityViewState {
  return { selectedRoleId: "public" }; // Lead with what public BscScan observers CANNOT see; Prover boundary stays 1 click away!
}

function cellState(fact: VisibilityFact, actor: string): { kind: "visible" | "granted" | "hidden"; label: string } {
  if (fact.visible_to.includes(actor)) return { kind: "visible", label: "● Visible" };
  if (fact.granted_to?.includes(actor)) return { kind: "granted", label: "◐ Granted" };
  return { kind: "hidden", label: "○ Hidden" };
}

export function renderVisibilityView(
  container: HTMLElement,
  state: VisibilityViewState,
  onRerender: () => void,
): void {
  const role = VISIBILITY_ROLES.find(r => r.id === state.selectedRoleId) ?? VISIBILITY_ROLES[0]!;

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Interactive Threat-Model Laboratory · Source: <code>visibility.json</code></p>
        <h1 id="page-heading" tabindex="-1">Who Can See What</h1>
        <p class="page-lead">
          Switch across all 5 adversarial &amp; operational lenses to inspect every exposure surface across the red-packet lifecycle (Shield → Split → Claim → Unshield) — including an explicit disclosure of the AnomaPay proving operator's temporary witness visibility.
        </p>
      </div>
    </header>

    <section aria-labelledby="lens-heading">
      <h2 id="lens-heading" class="visually-hidden">Role Perspective Selector</h2>
      <div class="role-tablist" role="tablist" aria-label="Visibility actor perspectives">
        ${VISIBILITY_ROLES.map(
          r => `<button
            type="button"
            role="tab"
            id="tab-${esc(r.id)}"
            class="role-tab ${r.isProverCaution ? "is-prover" : ""}"
            aria-selected="${r.id === role.id}"
            tabindex="${r.id === role.id ? "0" : "-1"}"
            data-role="${esc(r.id)}"
          >${esc(r.shortLabel)}</button>`,
        ).join("")}
      </div>

      <div role="tabpanel" aria-labelledby="tab-${esc(role.id)}">
        <div class="sheet ${role.isProverCaution ? "sheet-caution" : "sheet-accent"}">
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;">
            <div>
              <p class="eyebrow" style="${role.isProverCaution ? "color:var(--amber);" : ""}">
                ${role.isProverCaution ? "Honest Trust Boundary · Delegated Proving Witness" : `Active Lens · ${esc(role.actorKey)}`}
              </p>
              <h2 style="margin:0 0 0.35rem;">${esc(role.label)}</h2>
              <p style="margin:0;max-width:74ch;color:var(--ink-2);">${esc(role.summary)}</p>
            </div>
            <span class="badge ${role.isProverCaution ? "badge-caution" : "badge-neutral"}">
              ${role.isProverCaution ? "⚠ Witness Visible During Proving · Cannot Steal" : `Matrix Column: ${esc(role.actorKey)}`}
            </span>
          </div>

          <div class="lifecycle-grid" aria-label="Four-stage packet lifecycle exposure">
            ${role.stages
              .map(
                (st, idx) => `<article class="stage-card state-${esc(st.level)}">
                  <div class="stage-step">Stage 0${idx + 1} · ${esc(st.stage)}</div>
                  <div class="stage-title">${esc(st.stage)}</div>
                  <div>
                    <span class="badge ${
                      st.level === "exposed"
                        ? "badge-visible"
                        : st.level === "witness"
                          ? "badge-caution"
                          : st.level === "partial"
                            ? "badge-granted"
                            : "badge-hidden"
                    }">${esc(st.badgeText)}</span>
                  </div>
                  <p class="stage-body">${esc(st.detail)}</p>
                </article>`,
              )
              .join("")}
          </div>

          <div class="two-col">
            <div class="sheet-inset">
              <div class="stat-label">Cryptographic Material Received</div>
              <p style="margin:0.35rem 0 0;font-size:0.85rem;color:var(--ink-2);">${esc(role.keyMaterialReceived)}</p>
            </div>
            <div class="sheet-inset">
              <div class="stat-label">What This Actor Never Receives</div>
              <p style="margin:0.35rem 0 0;font-size:0.85rem;color:var(--ink-2);">${esc(role.keyMaterialNotReceived)}</p>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section style="margin-top:1.75rem;" aria-labelledby="matrix-heading">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:0.75rem;margin-bottom:0.75rem;">
        <h2 id="matrix-heading" style="margin:0;">Full Selective Visibility Matrix (<code>visibility.json</code>)</h2>
        <div class="btn-row" aria-label="Visibility legend">
          <span class="badge badge-visible">● Visible</span>
          <span class="badge badge-granted">◐ Granted / Opt-in</span>
          <span class="badge badge-hidden">○ Hidden</span>
        </div>
      </div>

      <div tabindex="0" role="region" aria-labelledby="matrix-caption" class="table-wrapper">
        <table class="data-table stackable">
          <caption id="matrix-caption">12 protocol facts across all 6 actors from visibility.json (highlighted column: ${esc(role.actorKey)})</caption>
          <thead>
            <tr>
              <th scope="col">Fact &amp; Mechanism</th>
              ${VISIBILITY_DATA.actors
                .map(
                  actor =>
                    `<th scope="col" class="${actor === role.actorKey ? "col-focus" : ""}">${esc(actor)}</th>`,
                )
                .join("")}
            </tr>
          </thead>
          <tbody>
            ${VISIBILITY_DATA.facts
              .map(
                fact => `<tr>
                  <th scope="row">
                    ${esc(fact.fact)}
                    <span class="fact-how">${esc(fact.how)}</span>
                  </th>
                  ${VISIBILITY_DATA.actors
                    .map(actor => {
                      const st = cellState(fact, actor);
                      const cls =
                        st.kind === "visible"
                          ? actor === "AnomaPay prover"
                            ? "badge-caution"
                            : "badge-visible"
                          : st.kind === "granted"
                            ? "badge-granted"
                            : "badge-hidden";
                      return `<td data-label="${esc(actor)}" class="${actor === role.actorKey ? "col-focus" : ""}">
                        <span class="badge ${cls}">${esc(st.label)}</span>
                      </td>`;
                    })
                    .join("")}
                </tr>`,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </section>

    <section style="margin-top:1.75rem;" aria-labelledby="bsc-leakage-heading">
      <p class="eyebrow">Empirical Mainnet Evidence · Measured on BSC (2026-11-20 → 12-03)</p>
      <h2 id="bsc-leakage-heading">Why Public On-Chain Red Packets Leak Social Graphs</h2>

      <div class="stat-strip">
        <div class="stat-card">
          <div class="stat-label">Public BSC Packets</div>
          <div class="stat-value num">${BSC_EMPIRICAL_DATA.packetsTotal}</div>
          <div class="stat-note">150 AgcRedPackets + 3 USDT</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Distinct Claimer Addresses</div>
          <div class="stat-value vermilion num">${BSC_EMPIRICAL_DATA.uniqueClaimers.toLocaleString()}</div>
          <div class="stat-note">Across ${BSC_EMPIRICAL_DATA.claimsTotal.toLocaleString()} claims (100% public)</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Shared First Funding Source</div>
          <div class="stat-value vermilion num">${BSC_EMPIRICAL_DATA.sharedFunderPct}</div>
          <div class="stat-note">${BSC_EMPIRICAL_DATA.sharedFunderCount}/${BSC_EMPIRICAL_DATA.sampledWithFunder} sampled (lower bound)</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Cross-Packet Linkable</div>
          <div class="stat-value num">${BSC_EMPIRICAL_DATA.crossPacketLinkable.toLocaleString()}</div>
          <div class="stat-note">Addresses seen in ≥ 2 packets</div>
        </div>
      </div>

      <div class="two-col">
        <article class="sheet">
          <h3>Public BSC Baseline: ${esc(BSC_EMPIRICAL_DATA.examplePacket.name)}</h3>
          <p class="field-hint" style="margin-top:0;">Creator <code class="mono">${esc(BSC_EMPIRICAL_DATA.examplePacket.creator)}</code> · ${BSC_EMPIRICAL_DATA.examplePacket.shares.toLocaleString()} public claims.</p>
          <div class="kv-pair"><span class="kv-key">Sender &amp; every claimer address</span><span class="kv-val" style="color:var(--vermilion);">100% Public on BSCScan</span></div>
          <div class="kv-pair"><span class="kv-key">Per-recipient amounts</span><span class="kv-val" style="color:var(--vermilion);">100% Public ($0.0027–$0.0637)</span></div>
          <div class="kv-pair"><span class="kv-key">Same personal funder wallet</span><span class="kv-val mono">0x4e1e…cc16 (nonce ${BSC_EMPIRICAL_DATA.examplePacket.sharedFunderNonce})</span></div>
          <div class="kv-pair"><span class="kv-key">Clustered claimers per packet</span><span class="kv-val">${BSC_EMPIRICAL_DATA.examplePacket.linkedClaimersPerPacket} addresses in #1 AND #10</span></div>
        </article>

        <article class="sheet">
          <h3>Same Scenario via Shhongbao on AnomaPay</h3>
          <p class="field-hint" style="margin-top:0;">Protocol Adapter <code class="mono">${esc(BSC_EMPIRICAL_DATA.anomaPayBsc72h.protocolAdapter)}</code>.</p>
          <div class="kv-pair"><span class="kv-key">On-chain creation record</span><span class="kv-val" style="color:var(--emerald);">1 shielded tx · padded {4/8/16/32}</span></div>
          <div class="kv-pair"><span class="kv-key">On-chain claim record</span><span class="kv-val" style="color:var(--emerald);">1-input shielded tx · 0 addresses/amounts</span></div>
          <div class="kv-pair"><span class="kv-key">Funding-source graph leak</span><span class="kv-val" style="color:var(--emerald);">Eliminated (fee paid inside share)</span></div>
          <div class="kv-pair"><span class="kv-key">Honest remaining risk</span><span class="kv-val" style="color:var(--amber);">Small BSC pool (${BSC_EMPIRICAL_DATA.anomaPayBsc72h.actionExecutedCount} actions / 72 h) → timing correlation</span></div>
        </article>
      </div>
    </section>

    <section style="margin-top:1.75rem;" aria-labelledby="pq-heading">
      <p class="eyebrow">Post-Quantum &amp; Verifier Architecture · ${esc(POST_QUANTUM_COMPARISON.statementDate)}</p>
      <h2 id="pq-heading">AnomaPay RISC Zero STARK-to-Groth16 Architecture vs. Monolithic BN254 Pools</h2>
      <p class="field-hint" style="margin-top:0;max-width:78ch;">
        ${esc(POST_QUANTUM_COMPARISON.sourceNote)}: ARM logic proves off-chain in RISC Zero's STARK zkVM and currently settles on BSC via a routed Groth16 (BN254) verifier wrapper — giving modular verifier rotation without rewriting circuits, while honestly disclosing today's classical EVM boundaries.
      </p>
      <div tabindex="0" role="region" aria-labelledby="pq-caption" class="table-wrapper">
        <table class="data-table stackable">
          <caption id="pq-caption">Honest architectural and post-quantum comparison between AnomaPay's RISC Zero routed verifier and monolithic BN254 pools</caption>
          <thead>
            <tr>
              <th scope="col">Dimension</th>
              <th scope="col">AnomaPay / Shhongbao (RISC Zero STARK + Routed Verifier)</th>
              <th scope="col">Monolithic BN254 Elliptic-Curve SNARK Pools</th>
            </tr>
          </thead>
          <tbody>
            ${POST_QUANTUM_COMPARISON.rows
              .map(
                row => `<tr>
                  <th scope="row">${esc(row.dimension)}</th>
                  <td data-label="AnomaPay STARK">${esc(row.anomaPayStark)}</td>
                  <td data-label="BN254 SNARK">${esc(row.bn254Snark)}</td>
                </tr>`,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </section>

    <section style="margin-top:1.75rem;" aria-labelledby="academic-heading">
      <p class="eyebrow">Peer-Reviewed &amp; Formal Protocol Grounding</p>
      <h2 id="academic-heading">Academic References Behind Shhongbao's Defenses</h2>
      <div class="two-col">
        ${ACADEMIC_REFERENCES.map(
          ref => `<article class="sheet">
            <div class="stat-label mono">${esc(ref.identifier)}</div>
            <h3 style="margin:0.25rem 0 0.35rem;">${esc(ref.title)}</h3>
            <p class="field-hint" style="margin:0 0 0.45rem;">${esc(ref.authors)} · ${esc(ref.venue)}</p>
            <p style="margin:0 0 0.55rem;font-size:0.85rem;color:var(--ink-2);">${esc(ref.relevance)}</p>
            <a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Open Reference ↗</a>
          </article>`,
        ).join("")}
      </div>
    </section>
  `;

  const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const activateTab = (nextId: string, focusIt: boolean) => {
    state.selectedRoleId = nextId;
    onRerender();
    if (focusIt) {
      document.getElementById(`tab-${nextId}`)?.focus();
    }
  };

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => {
      if (tab.dataset.role) activateTab(tab.dataset.role, false);
    });
    tab.addEventListener("keydown", e => {
      if (e.key === "ArrowRight") {
        e.preventDefault();
        const next = tabs[(idx + 1) % tabs.length]!;
        if (next.dataset.role) activateTab(next.dataset.role, true);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        const prev = tabs[(idx - 1 + tabs.length) % tabs.length]!;
        if (prev.dataset.role) activateTab(prev.dataset.role, true);
      } else if (e.key === "Home") {
        e.preventDefault();
        const first = tabs[0]!;
        if (first.dataset.role) activateTab(first.dataset.role, true);
      } else if (e.key === "End") {
        e.preventDefault();
        const last = tabs[tabs.length - 1]!;
        if (last.dataset.role) activateTab(last.dataset.role, true);
      }
    });
  });
}
