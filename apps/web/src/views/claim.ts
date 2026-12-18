import {
  formatUsdt,
  shortHex,
  type ClaimExecutionResult,
  type InspectedPacket,
  type RaceDemoResult,
  type RecoveryExecutionResult,
  type ShhongbaoEngine,
} from "../engine.js";
import { announce, esc, triggerDownload } from "../ui-helpers.js";

export interface ClaimViewState {
  /** User-pasted input (cleared after successful load so bearer seed S never lingers in visible DOM, SHB-M02). */
  linkInput: string;
  revealLinkInput: boolean;
  fragmentStrippedNotice: boolean;
  inspected: InspectedPacket | null;
  destinationMode: "demo" | "custom" | "stranger";
  selectedRecipientId: string;
  customPayAddress: string;
  strangerNotice: string | null;
  lastClaim: ClaimExecutionResult | null;
  lastRace: RaceDemoResult | null;
  recoveryInput: string;
  lastRecovery: RecoveryExecutionResult | null;
  error: string | null;
  busy: boolean;
}

export function createInitialClaimState(): ClaimViewState {
  return {
    linkInput: "",
    revealLinkInput: false,
    fragmentStrippedNotice: false,
    inspected: null,
    destinationMode: "demo",
    selectedRecipientId: "alice",
    customPayAddress: "",
    strangerNotice: null,
    lastClaim: null,
    lastRace: null,
    recoveryInput: "",
    lastRecovery: null,
    error: null,
    busy: false,
  };
}

function cryptoRandomIndex(length: number): number {
  const buf = new Uint32Array(1);
  globalThis.crypto.getRandomValues(buf);
  return (buf[0] as number) % length;
}

export function renderClaimView(
  container: HTMLElement,
  engine: ShhongbaoEngine,
  state: ClaimViewState,
  onRerender: () => void,
): void {
  const inspected = state.inspected;
  const unclaimed = inspected ? inspected.shares.filter(s => !s.claimed) : [];
  const canClaim = Boolean(inspected && inspected.allChecksPassed && !state.busy);
  const checkGroups = inspected
    ? Array.from(
        inspected.checks.reduce((map, c) => {
          const prev = map.get(c.code) ?? { pass: 0, fail: 0 };
          if (c.ok) prev.pass++;
          else prev.fail++;
          map.set(c.code, prev);
          return map;
        }, new Map<string, { pass: number; fail: number }>()),
      )
    : [];

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Claim, Verification &amp; Zero-Trust Recovery</p>
        <h1 id="page-heading" tabindex="-1">Open, Verify &amp; Claim Shares</h1>
        <p class="page-lead">
          Decrypts the padded manifest locally, checks the link-anchored sender key pin and all 11 per-share cryptographic &amp; on-chain invariants (fail-closed on any error), seals a <code>ClaimIntent</code> before broadcast, and supports offline-Worker recovery.
        </p>
      </div>
      <div class="btn-row">
        ${engine.recipients
          .map(
            r => `<div class="stat-card" style="padding:0.65rem 0.85rem;">
              <div class="stat-label">${esc(r.label.replace(" (Pay Address)", ""))}</div>
              <div class="mono num" style="font-weight:700;">${esc(formatUsdt(engine.walletBalance(r)))} USDT</div>
            </div>`,
          )
          .join("")}
      </div>
    </header>

    ${
      state.fragmentStrippedNotice
        ? `<div class="notice notice-ok" style="margin-bottom:1rem;">
            <strong>URL Fragment Hygiene (Spec 3.1 / SHB-M02):</strong> Seed <code>S</code> was loaded directly into JS memory and scrubbed from the address bar via <code>history.replaceState</code>. It is never rendered in plaintext DOM inputs so screenshots cannot leak it.
           </div>`
        : ""
    }

    <section class="sheet sheet-accent" aria-labelledby="load-link-heading" style="margin-bottom:1.5rem;">
      <h2 id="load-link-heading">1. Load &amp; Verify Red Packet Link</h2>
      <form id="load-packet-form" class="form-grid">
        <div class="field">
          <label for="claim-link-input">Share Link or Fragment (masked input; cleared automatically after verification)</label>
          <span id="claim-link-hint" class="field-hint">Never transmitted to our Worker; only the 16-byte HKDF manifestId is requested.</span>
          <div style="display:flex;gap:0.5rem;align-items:center;">
            <input id="claim-link-input" type="${state.revealLinkInput ? "text" : "password"}" autocomplete="off" spellcheck="false" class="mono" value="${esc(state.linkInput)}" placeholder="Paste /c#&lt;seed&gt;.&lt;senderPin&gt; or load a session packet below" aria-describedby="claim-link-hint" />
            <button type="button" id="toggle-claim-input-btn" class="btn btn-sm" aria-pressed="${state.revealLinkInput}">${state.revealLinkInput ? "Hide" : "Show"}</button>
          </div>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary" ${state.busy ? "disabled" : ""}>Verify Manifest &amp; Nullifiers</button>
          ${
            engine.createdPackets.length > 0
              ? engine.createdPackets
                  .slice(0, 3)
                  .map(
                    (p, idx) =>
                      `<button type="button" class="btn btn-sm pick-session-pkt" data-idx="${idx}">Load Session #${idx + 1} (${esc(formatUsdt(p.total))} U · ${p.shareCount}sh)</button>`,
                  )
                  .join("")
              : `<button type="button" id="quick-seed-packet" class="btn btn-sm">Quick-Seal Sample 4-Share Packet</button>`
          }
        </div>
      </form>
      ${state.error ? `<div class="notice notice-err" role="alert" style="margin-top:0.85rem;">${esc(state.error)}</div>` : ""}
    </section>

    ${
      inspected
        ? `<div class="desk-grid" style="margin-bottom:1.5rem;">
            <section class="sheet" aria-labelledby="shares-heading">
              <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.85rem;">
                <div>
                  <h2 id="shares-heading" style="margin:0;">2. Verified Shares (${unclaimed.length}/${inspected.body.N} Unclaimed)</h2>
                  <p class="field-hint" style="margin:0.2rem 0 0;">“${esc(inspected.body.message)}” · Manifest <code class="mono">${esc(inspected.manifestId)}</code> · ${inspected.workerSizeTier.toLocaleString()} B padded tier</p>
                </div>
                <span class="badge ${inspected.allChecksPassed ? "badge-hidden" : "badge-visible"}">
                  ${inspected.allChecksPassed ? "✓ All 11 Checks Passed" : "✕ Verification Failed — Claims Blocked"}
                </span>
              </div>

              ${
                !inspected.allChecksPassed
                  ? `<div class="notice notice-err" role="alert" style="margin-bottom:0.9rem;">
                      <strong>Fail-Closed Block (SHB-H04):</strong> One or more cryptographic or on-chain checks failed. Claiming is disabled for this manifest.
                    </div>`
                  : ""
              }

              <div class="sheet-inset" style="margin-bottom:1rem;">
                <div class="stat-label" style="margin-bottom:0.45rem;">Per-Share Cryptographic &amp; On-Chain Audit (<code>validateManifestShares</code> + <code>senderSig</code>)</div>
                <div class="check-grid">
                  <span class="badge ${inspected.senderPubKeyPin ? "badge-hidden" : "badge-caution"}">
                    ${inspected.senderPubKeyPin ? `✓ senderSig anchored (${esc(shortHex(inspected.senderPubKey, 8, 4))})` : `⚠ unanchored legacy link (${esc(shortHex(inspected.senderPubKey, 8, 4))})`}
                  </span>
                  ${checkGroups
                    .map(
                      ([code, counts]) =>
                        `<span class="badge ${counts.fail === 0 ? "badge-hidden" : "badge-visible"}">${counts.fail === 0 ? "✓" : "✕"} ${esc(code)} (${counts.pass}/${counts.pass + counts.fail})</span>`,
                    )
                    .join("")}
                </div>
              </div>

              <div class="btn-row" style="margin-bottom:0.9rem;">
                <button type="button" id="claim-random-btn" class="btn btn-primary btn-sm" ${unclaimed.length === 0 || !canClaim ? "disabled" : ""}>
                  Pick Random Unclaimed Share
                </button>
                <button type="button" id="race-demo-btn" class="btn btn-ink btn-sm" ${unclaimed.length === 0 || !canClaim ? "disabled" : ""}>
                  Simulate Concurrent Claim Race (Alice vs Bob)
                </button>
              </div>

              ${
                state.lastClaim
                  ? `<div class="notice ${state.lastClaim.ok ? "notice-ok" : "notice-warn"}" style="margin-bottom:0.9rem;">
                      <strong>${state.lastClaim.ok ? "Claim Settled" : "Not Settled / Collision"} (Share #${state.lastClaim.shareIndex}):</strong>
                      ${esc(state.lastClaim.recipientLabel)} — ${esc(state.lastClaim.detail)}
                      ${state.lastClaim.txHash ? `<div class="mono" style="font-size:0.76rem;margin-top:0.25rem;">tx: ${esc(state.lastClaim.txHash)}</div>` : ""}
                    </div>`
                  : ""
              }

              ${
                state.lastRace
                  ? `<div class="notice notice-warn" style="margin-bottom:0.9rem;">
                      <strong>Concurrent Race Result on Share #${state.lastRace.contestedIndex} (Same Nullifier):</strong>
                      <ul style="margin:0.35rem 0 0;padding-left:1.2rem;">
                        <li><strong>${esc(state.lastRace.racerA.name)}:</strong> ${esc(state.lastRace.racerA.detail)}</li>
                        <li><strong>${esc(state.lastRace.racerB.name)}:</strong> ${esc(state.lastRace.racerB.detail)}</li>
                      </ul>
                    </div>`
                  : ""
              }

              <div tabindex="0" role="region" aria-labelledby="shares-table-caption" class="table-wrapper">
                <table class="data-table stackable">
                  <caption id="shares-table-caption">Packet shares verified against BSC ActionExecuted commitments &amp; full nullifier snapshot</caption>
                  <thead>
                    <tr>
                      <th scope="col">Share</th>
                      <th scope="col">Gross</th>
                      <th scope="col">Net (After Fee)</th>
                      <th scope="col">Nullifier</th>
                      <th scope="col">Status</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${inspected.shares
                      .map(
                        s => `<tr>
                          <th scope="row" class="mono">#${s.index}</th>
                          <td data-label="Gross" class="mono num">${esc(formatUsdt(s.amount))} U</td>
                          <td data-label="Net (After Fee)" class="mono num">${esc(formatUsdt(s.netAfterFee))} U</td>
                          <td data-label="Nullifier" class="mono">${esc(shortHex(s.nullifier, 8, 6))}</td>
                          <td data-label="Status">
                            <span class="badge ${s.claimed ? "badge-neutral" : "badge-hidden"}">${s.claimed ? "● Spent" : "○ Unclaimed"}</span>
                          </td>
                          <td data-label="Action">
                            <button type="button" class="btn btn-sm claim-share-btn" data-index="${s.index}" ${s.claimed || !canClaim ? "disabled" : ""}>
                              ${s.claimed ? "Claimed" : !inspected.allChecksPassed ? "Blocked" : "Claim"}
                            </button>
                          </td>
                        </tr>`,
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>
            </section>

            <aside class="form-grid" aria-label="Claim destination and stranger closed loop">
              <section class="sheet">
                <h3>Claim Destination</h3>
                <div class="segmented" role="group" aria-label="Destination mode" style="margin-bottom:0.85rem;">
                  <button type="button" class="seg-btn dest-mode-btn" data-dest="demo" aria-pressed="${state.destinationMode === "demo"}">
                    Pay Address
                    <small>Demo recipient</small>
                  </button>
                  <button type="button" class="seg-btn dest-mode-btn" data-dest="custom" aria-pressed="${state.destinationMode === "custom"}">
                    Custom Addr
                    <small>Paste Pay Addr</small>
                  </button>
                  <button type="button" class="seg-btn dest-mode-btn" data-dest="stranger" aria-pressed="${state.destinationMode === "stranger"}">
                    New Stranger
                    <small>No wallet needed</small>
                  </button>
                </div>

                ${
                  state.destinationMode === "demo"
                    ? `<div class="field">
                        <label for="demo-recipient-select">Recipient AnomaPay Identity</label>
                        <select id="demo-recipient-select">
                          ${engine.recipients
                            .map(
                              r =>
                                `<option value="${esc(r.id)}" ${state.selectedRecipientId === r.id ? "selected" : ""}>${esc(r.label)} — ${esc(formatUsdt(engine.walletBalance(r)))} USDT</option>`,
                            )
                            .join("")}
                        </select>
                      </div>`
                    : state.destinationMode === "custom"
                      ? `<div class="field">
                          <label for="custom-pay-addr">AnomaPay Pay Address</label>
                          <textarea id="custom-pay-addr" class="mono" placeholder="Paste 184-char AnomaPay Pay Address">${esc(state.customPayAddress)}</textarea>
                        </div>`
                      : `<div class="form-grid">
                          <p class="field-hint" style="margin:0;">
                            <strong>Stranger Closed-Loop (Spec 3.3.8):</strong> Create a browser-only shielded identity with zero prior wallet, claim one or multiple shares, simulate closing/reopening the browser, then spend all held resources cleanly to a Pay Address.
                          </p>
                          ${
                            engine.strangerWallet
                              ? `<div class="sheet-inset">
                                  <div class="kv-pair"><span class="kv-key">Identity</span><span class="kv-val">${esc(engine.strangerWallet.label)}</span></div>
                                  <div class="kv-pair"><span class="kv-key">Shielded Balance</span><span class="kv-val mono num">${esc(formatUsdt(engine.walletBalance(engine.strangerWallet)))} USDT (${engine.strangerWallet.resources.length} notes)</span></div>
                                  <div class="kv-pair"><span class="kv-key">Pay Address</span><span class="kv-val mono">${esc(shortHex(engine.strangerWallet.payAddress, 14, 8))}</span></div>
                                </div>
                                <div class="btn-row">
                                  <button type="button" id="stranger-download-seed" class="btn btn-sm">Export Stranger Seed (Plaintext ⚠)</button>
                                  <button type="button" id="stranger-simulate-reload" class="btn btn-sm">Simulate Browser Close &amp; Reopen</button>
                                </div>
                                ${
                                  engine.walletBalance(engine.strangerWallet) > 0n
                                    ? `<div class="btn-row">
                                        <button type="button" id="stranger-transfer-btn" class="btn btn-primary btn-sm">Spend All Shielded → Alice Pay Addr</button>
                                      </div>`
                                    : ""
                                }`
                              : `<button type="button" id="stranger-create-btn" class="btn btn-primary btn-sm">Generate Fresh Stranger Identity</button>`
                          }
                          ${state.strangerNotice ? `<div class="notice notice-ok">${esc(state.strangerNotice)}</div>` : ""}
                        </div>`
                }
              </section>
            </aside>
          </div>`
        : ""
    }

    <section class="sheet" aria-labelledby="recovery-heading">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:0.75rem;">
        <div>
          <p class="eyebrow" style="margin-bottom:0.15rem;">Zero-Trust Disaster Recovery (Spec 3.4)</p>
          <h2 id="recovery-heading" style="margin:0;">3. Clear Local Browser &amp; Reclaim From Encrypted Recovery Bundle</h2>
        </div>
        <span class="badge ${engine.workerOfflineSimulated ? "badge-visible" : "badge-hidden"}">
          Worker Status: ${engine.workerOfflineSimulated ? "● SIMULATED OFFLINE" : "○ Online"}
        </span>
      </div>
      <p class="field-hint" style="margin-top:0;">
        Even if you wipe all local state AND our Cloudflare Worker is permanently offline, the sender's AES-256-GCM Recovery Bundle (including explicit <code>shareCount</code> and final resource nonces, persisted before broadcast) reclaims every unclaimed share directly via AnomaPay.
      </p>

      <div class="btn-row" style="margin-bottom:0.9rem;">
        <button type="button" id="wipe-and-offline-btn" class="btn btn-sm">
          ${engine.workerOfflineSimulated ? "Bring Simulated Worker Back Online" : "Simulate Cleared Browser + Worker Offline"}
        </button>
        ${
          engine.savedRecoveryBundles.length > 0
            ? `<button type="button" id="load-latest-recovery-btn" class="btn btn-sm">Load Latest Session Recovery Bundle</button>`
            : ""
        }
        <label class="btn btn-sm" for="recovery-file-input" style="cursor:pointer;">
          Upload .json Bundle
          <input id="recovery-file-input" type="file" accept=".json,application/json" class="visually-hidden" />
        </label>
      </div>

      <form id="recovery-form" class="form-grid">
        <div class="field">
          <label for="recovery-textarea">Encrypted Recovery Bundle JSON or Base64 Blob</label>
          <textarea id="recovery-textarea" class="mono" placeholder='Paste shhongbao-recovery-v1 JSON or click "Load Latest Session Recovery Bundle"'>${esc(state.recoveryInput)}</textarea>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-ink" ${!state.recoveryInput.trim() || state.busy ? "disabled" : ""}>
            Decrypt with Sender Key &amp; Reclaim Unclaimed Shares
          </button>
        </div>
      </form>

      ${
        state.lastRecovery
          ? `<div class="notice notice-ok" style="margin-top:0.9rem;">
              <strong>Zero-Trust Recovery Complete (Worker was ${state.lastRecovery.workerWasOffline ? "OFFLINE" : "online"}):</strong>
              Verified <code>shareCount = ${state.lastRecovery.shareCount}</code>. Reclaimed share(s) <code>[${state.lastRecovery.reclaimedIndices.join(", ") || "none"}]</code> (+${esc(formatUsdt(state.lastRecovery.reclaimedTotal))} USDT back to Sender Vault). Already claimed by others: <code>[${state.lastRecovery.alreadyClaimedIndices.join(", ") || "none"}]</code>.
            </div>`
          : ""
      }
    </section>
  `;

  const loadPacket = async (raw: string) => {
    state.error = null;
    state.lastClaim = null;
    state.lastRace = null;
    state.busy = true;
    onRerender();
    try {
      state.inspected = await engine.inspectPacket(raw);
      // SHB-M02: Clear bearer link input from DOM once loaded into JS memory.
      state.linkInput = "";
      state.revealLinkInput = false;
      announce(`Loaded manifest ${state.inspected.manifestId}. ${state.inspected.shares.filter(s => !s.claimed).length} shares unclaimed.`);
    } catch (err) {
      state.inspected = null;
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  };

  container.querySelector<HTMLInputElement>("#claim-link-input")?.addEventListener("input", e => {
    state.linkInput = (e.currentTarget as HTMLInputElement).value;
  });

  container.querySelector("#toggle-claim-input-btn")?.addEventListener("click", () => {
    state.revealLinkInput = !state.revealLinkInput;
    onRerender();
  });

  container.querySelector<HTMLFormElement>("#load-packet-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    const val = container.querySelector<HTMLInputElement>("#claim-link-input")?.value ?? "";
    await loadPacket(val);
  });

  container.querySelectorAll<HTMLButtonElement>(".pick-session-pkt").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx ?? "-1");
      const pkt = engine.createdPackets[idx];
      if (pkt) void loadPacket(pkt.linkFragment);
    });
  });

  container.querySelector("#quick-seed-packet")?.addEventListener("click", async () => {
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      const created = await engine.createPacket({
        packetKind: "group",
        mode: "random",
        total: 12_000_000n,
        n: 4,
        min: 1_000_000n,
        pad: true,
        message: "Quick-seeded 4-share demo envelope",
      });
      if (created[0]) {
        state.recoveryInput = created[0].recoveryBundleJson;
        await loadPacket(created[0].linkFragment);
      }
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
      state.busy = false;
      onRerender();
    }
  });

  const executeClaim = async (index: number) => {
    if (!state.inspected || !state.inspected.allChecksPassed || state.busy) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      let dest: { kind: "wallet"; wallet: (typeof engine.recipients)[number] } | { kind: "payAddress"; payAddress: string };
      if (state.destinationMode === "custom") {
        dest = { kind: "payAddress", payAddress: state.customPayAddress };
      } else if (state.destinationMode === "stranger") {
        const stranger = engine.strangerWallet ?? (await engine.createStrangerIdentity());
        dest = { kind: "wallet", wallet: stranger };
      } else {
        const wallet = engine.recipients.find(r => r.id === state.selectedRecipientId) ?? engine.recipients[0]!;
        dest = { kind: "wallet", wallet };
      }
      state.lastClaim = await engine.claimShare(state.inspected, index, dest);
      if (!engine.workerOfflineSimulated) {
        state.inspected = await engine.inspectPacket(state.inspected.linkFragment);
      }
      announce(state.lastClaim.detail);
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  };

  container.querySelectorAll<HTMLButtonElement>(".claim-share-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.index ?? "0");
      void executeClaim(idx);
    });
  });

  container.querySelector("#claim-random-btn")?.addEventListener("click", () => {
    if (unclaimed.length === 0 || !canClaim) return;
    const pick = unclaimed[cryptoRandomIndex(unclaimed.length)]!;
    void executeClaim(pick.index);
  });

  container.querySelector("#race-demo-btn")?.addEventListener("click", async () => {
    if (!state.inspected || !state.inspected.allChecksPassed || state.busy) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      state.lastRace = await engine.simulateClaimRace(state.inspected);
      state.inspected = await engine.inspectPacket(state.inspected.linkFragment);
      announce("Simulated concurrent claim race finished.");
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  container.querySelectorAll<HTMLButtonElement>(".dest-mode-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      state.destinationMode = (btn.dataset.dest as "demo" | "custom" | "stranger") ?? "demo";
      onRerender();
    });
  });

  container.querySelector<HTMLSelectElement>("#demo-recipient-select")?.addEventListener("change", e => {
    state.selectedRecipientId = (e.currentTarget as HTMLSelectElement).value;
    onRerender();
  });

  container.querySelector<HTMLTextAreaElement>("#custom-pay-addr")?.addEventListener("input", e => {
    state.customPayAddress = (e.currentTarget as HTMLTextAreaElement).value;
  });

  container.querySelector("#stranger-create-btn")?.addEventListener("click", async () => {
    try {
      const w = await engine.createStrangerIdentity();
      state.strangerNotice = `Generated new Stranger Identity (${shortHex(w.payAddress, 12, 6)}). Claim any share(s), then simulate reload or transfer.`;
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    }
    onRerender();
  });

  container.querySelector("#stranger-download-seed")?.addEventListener("click", () => {
    if (!engine.strangerBackupHex) return;
    triggerDownload(
      "shhongbao-stranger-identity.json",
      JSON.stringify(
        {
          format: "shhongbao-stranger-seed-v1",
          warning: "UNENCRYPTED PRIVATE SEED — treat like a wallet seed phrase and store offline.",
          seedHex: engine.strangerBackupHex,
        },
        null,
        2,
      ),
    );
    state.strangerNotice = "Exported unencrypted Stranger recovery seed — keep this file offline and secret.";
    onRerender();
  });

  container.querySelector("#stranger-simulate-reload")?.addEventListener("click", async () => {
    if (!engine.strangerBackupHex) return;
    try {
      engine.strangerWallet = null;
      const restored = await engine.reopenStrangerFromSeed(engine.strangerBackupHex);
      state.strangerNotice = `Simulated browser wipe → restored via seed: balance is ${formatUsdt(engine.walletBalance(restored))} USDT (${restored.resources.length} notes).`;
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    }
    onRerender();
  });

  container.querySelector("#stranger-transfer-btn")?.addEventListener("click", async () => {
    try {
      const alice = engine.recipients[0]!;
      const res = await engine.transferFromStranger(alice.payAddress);
      state.strangerNotice = `Stranger spent ${res.spentCount} shielded note(s) (+${formatUsdt(res.net)} USDT net to Alice, tx ${shortHex(res.txHash)}) — zero EVM address exposed.`;
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    }
    onRerender();
  });

  container.querySelector("#wipe-and-offline-btn")?.addEventListener("click", () => {
    engine.workerOfflineSimulated = !engine.workerOfflineSimulated;
    if (engine.workerOfflineSimulated) {
      state.inspected = null;
      announce("Simulated cleared browser state and took Cloudflare Worker offline.");
    } else {
      announce("Simulated Cloudflare Worker is back online.");
    }
    onRerender();
  });

  container.querySelector("#load-latest-recovery-btn")?.addEventListener("click", () => {
    const latest = engine.savedRecoveryBundles[0];
    if (latest) {
      state.recoveryInput = latest.recoveryBundleJson;
      onRerender();
    }
  });

  container.querySelector<HTMLInputElement>("#recovery-file-input")?.addEventListener("change", async e => {
    const file = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!file) return;
    state.recoveryInput = await file.text();
    onRerender();
  });

  container.querySelector<HTMLTextAreaElement>("#recovery-textarea")?.addEventListener("input", e => {
    state.recoveryInput = (e.currentTarget as HTMLTextAreaElement).value;
    const submitBtn = container.querySelector<HTMLButtonElement>("#recovery-form button[type='submit']");
    if (submitBtn) submitBtn.disabled = !state.recoveryInput.trim() || state.busy;
  });

  container.querySelector<HTMLFormElement>("#recovery-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!state.recoveryInput.trim() || state.busy) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      state.lastRecovery = await engine.recoverFromBundle(state.recoveryInput);
      announce(`Reclaimed ${state.lastRecovery.reclaimedIndices.length} share(s) without Worker.`);
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  });
}
