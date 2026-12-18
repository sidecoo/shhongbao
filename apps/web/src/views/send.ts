import {
  MIN_SHARE_FLOOR,
  SIM_CLAIM_FEE,
  formatUsdt,
  parseUsdt,
  shortHex,
  type CreatedPacketSummary,
  type ShhongbaoEngine,
} from "../engine.js";
import { announce, copyToClipboard, esc, triggerDownload } from "../ui-helpers.js";
import type { SplitMode } from "@anomapay/core";

export interface SendViewState {
  packetKind: "group" | "dedicated";
  mode: SplitMode;
  totalInput: string;
  count: number;
  minInput: string;
  pad: boolean;
  message: string;
  lastCreated: CreatedPacketSummary[];
  /** Indices of created packets whose masked share link is currently revealed by user toggle (SHB-M02). */
  revealedLinks: Set<number>;
  error: string | null;
  busy: boolean;
  previewKey: number;
}

export function createInitialSendState(): SendViewState {
  return {
    packetKind: "group",
    mode: "random",
    totalInput: "20.00",
    count: 4,
    minInput: "1.00",
    pad: true,
    message: "Happy Year of the Horse — Shielded on AnomaPay",
    lastCreated: [],
    revealedLinks: new Set<number>(),
    error: null,
    busy: false,
    previewKey: 0,
  };
}

export function renderSendView(
  container: HTMLElement,
  engine: ShhongbaoEngine,
  state: SendViewState,
  onNavigateToClaim: (linkFragment: string) => void,
  onRerender: () => void,
): void {
  const total = parseUsdt(state.totalInput);
  const min = parseUsdt(state.minInput);
  const senderBal = engine.walletBalance(engine.sender);

  let previewError: string | null = null;
  let preview: ReturnType<ShhongbaoEngine["previewSplit"]> | null = null;
  if (total === undefined || total <= 0n) {
    previewError = "Enter a valid positive USDT amount (up to 6 decimals).";
  } else if (min === undefined || min < MIN_SHARE_FLOOR) {
    previewError = `Minimum share floor must be at least ${formatUsdt(MIN_SHARE_FLOOR)} USDT (3× claim cost of ${formatUsdt(SIM_CLAIM_FEE)} USDT).`;
  } else if (state.count < 1 || state.count > 16) {
    previewError = "Share count must be between 1 and 16 in this studio (core supports up to 32 per tx).";
  } else if (total < BigInt(state.count) * min) {
    previewError = `Total (${formatUsdt(total)} USDT) must be at least ${state.count} × ${formatUsdt(min)} = ${formatUsdt(BigInt(state.count) * min)} USDT.`;
  } else {
    try {
      const effectiveMode: SplitMode = state.packetKind === "dedicated" ? "equal" : state.mode;
      preview = engine.previewSplit(total, state.count, min, effectiveMode, state.pad, state.packetKind);
      if (total + preview.createFee > senderBal) {
        previewError = `Insufficient simulated shielded balance (${formatUsdt(senderBal)} USDT available; need ${formatUsdt(total + preview.createFee)} USDT incl. fees).`;
      }
    } catch (e) {
      previewError = e instanceof Error ? e.message : String(e);
    }
  }

  const maxBar = preview ? preview.amounts.reduce((a, b) => (b > a ? b : a), 1n) : 1n;
  const failedRecoveries = engine.savedRecoveryBundles.filter(r => r.status === "broadcast-failed");

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">Issuance Desk · AnomaPay Resource Machine</p>
        <h1 id="page-heading" tabindex="-1">Seal a Private Red Packet</h1>
        <p class="page-lead">
          Split shielded USDT into N one-time derived Pay Addresses. Share links anchor the sender's signing key in <code>#&lt;S&gt;.&lt;pin&gt;</code>, pad every manifest uniformly to 16,412 B, and save the encrypted Recovery Bundle before broadcast.
        </p>
      </div>
      <div class="stat-card" style="min-width: 220px;">
        <div class="stat-label">Sender Shielded Vault</div>
        <div class="stat-value num">${esc(formatUsdt(senderBal))} <span style="font-size:0.95rem;font-weight:500;">USDT</span></div>
        <div class="stat-note">Unspent resources: ${engine.sender.resources.length} · ${engine.config.mode === "simulated" ? "Simulated pool" : "Live Heliax"}</div>
      </div>
    </header>

    <div class="desk-grid">
      <section class="sheet sheet-accent" aria-labelledby="composer-heading">
        <h2 id="composer-heading">Packet Configuration</h2>
        <form id="send-form" class="form-grid" novalidate>
          <div class="field">
            <label id="packet-type-label">Distribution Model</label>
            <div class="segmented" role="group" aria-labelledby="packet-type-label">
              <button type="button" class="seg-btn" data-kind="group" data-mode="random" aria-pressed="${state.packetKind === "group" && state.mode === "random"}">
                Lucky Draw
                <small>1 group link · random shares</small>
              </button>
              <button type="button" class="seg-btn" data-kind="group" data-mode="equal" aria-pressed="${state.packetKind === "group" && state.mode === "equal"}">
                Equal Split
                <small>1 group link · equal shares</small>
              </button>
              <button type="button" class="seg-btn" data-kind="dedicated" data-mode="equal" aria-pressed="${state.packetKind === "dedicated"}">
                Dedicated Links
                <small>N separate links · 1 share each</small>
              </button>
            </div>
          </div>

          ${
            state.packetKind === "group"
              ? `<div class="notice notice-warn">
                   <strong>Honest Group-Link Rule:</strong> Anyone holding a group link decrypts the manifest and sees every share amount before claiming, can pick any share, and can claim more than once. The protocol guarantees each share is claimed at most once — for strict 1-per-person isolation, choose <strong>Dedicated Links</strong>.
                 </div>`
              : `<div class="notice notice-ok">
                   <strong>Dedicated Mode Active:</strong> Generates ${state.count} independent seeds (<code>S_0…S_${state.count - 1}</code>) and separate encrypted manifests (${state.count} shielded actions). Recipients cannot see or claim each other's envelopes.
                 </div>`
          }

          <div class="form-row">
            <div class="field">
              <label for="send-total">Total Amount (USDT)</label>
              <span id="send-total-hint" class="field-hint">Held inside AnomaPay shielded pool</span>
              <input id="send-total" name="total" type="text" inputmode="decimal" value="${esc(state.totalInput)}" aria-describedby="send-total-hint" required />
            </div>
            <div class="field">
              <label for="send-count">Number of Shares (N)</label>
              <span id="send-count-hint" class="field-hint">1 to 16 shares (core max 32/tx)</span>
              <input id="send-count" name="count" type="number" min="1" max="16" step="1" value="${esc(state.count)}" aria-describedby="send-count-hint" required />
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="send-min">Minimum Share Floor (USDT)</label>
              <span id="send-min-hint" class="field-hint">Enforced ≥ ${esc(formatUsdt(MIN_SHARE_FLOOR))} USDT (3× claim fee)</span>
              <input id="send-min" name="min" type="text" inputmode="decimal" value="${esc(state.minInput)}" aria-describedby="send-min-hint" required />
            </div>
            <div class="field">
              <label for="send-message">Encrypted Greeting (inside AES-GCM manifest)</label>
              <span id="send-msg-hint" class="field-hint">Hidden from BSC &amp; Cloudflare Worker</span>
              <input id="send-message" name="message" type="text" maxlength="200" value="${esc(state.message)}" aria-describedby="send-msg-hint" />
            </div>
          </div>

          <label class="checkbox-row" for="send-pad">
            <input id="send-pad" type="checkbox" ${state.pad ? "checked" : ""} />
            <span>
              <strong>Output Padding to {4, 8, 16, 32} Commitments (Recommended)</strong><br />
              <span class="field-hint">Splits sender change into extra self-owned outputs so public BSC logs only reveal the bucket size, never exact share count N.</span>
            </span>
          </label>

          ${previewError ? `<div class="notice notice-err" role="alert">${esc(previewError)}</div>` : ""}
          ${state.error ? `<div class="notice notice-err" role="alert">${esc(state.error)}</div>` : ""}

          ${
            failedRecoveries.length > 0
              ? `<div class="notice notice-warn" role="alert">
                  <strong>Preserved Pre-Broadcast Recovery Bundle(s):</strong> Broadcast or manifest upload failed after sealing, so your encrypted Recovery Bundle was preserved safely below.
                  <div class="btn-row" style="margin-top:0.5rem;">
                    ${failedRecoveries
                      .slice(0, 3)
                      .map(
                        (rec, idx) =>
                          `<button type="button" class="btn btn-ink btn-sm download-failed-recovery-btn" data-idx="${idx}">Download Preserved Recovery (${esc(rec.manifestId.slice(0, 8))}…)</button>`,
                      )
                      .join("")}
                  </div>
                </div>`
              : ""
          }

          <div class="btn-row">
            <button type="submit" class="btn btn-primary" ${previewError || state.busy ? "disabled" : ""}>
              ${state.busy ? "Sealing &amp; Settling…" : state.packetKind === "dedicated" ? `Seal ${state.count} Dedicated Packets` : "Seal &amp; Broadcast Red Packet"}
            </button>
            ${
              state.packetKind === "group" && state.mode === "random"
                ? `<button type="button" id="reroll-btn" class="btn">Reshuffle Preview</button>`
                : ""
            }
          </div>
        </form>
      </section>

      <aside class="form-grid" aria-label="Envelope preview and fee estimate">
        <div class="envelope-card">
          <div class="envelope-meta">
            <span>SHHONGBAO · ${state.packetKind === "dedicated" ? "DEDICATED" : state.mode === "random" ? "LUCKY DRAW" : "EQUAL"}</span>
            <span class="mono">BSC · ${engine.config.requiredConfirmations}-BLK FINALITY</span>
          </div>
          <div class="envelope-amount num">${total ? esc(formatUsdt(total)) : "—"} USDT</div>
          <div class="envelope-meta" style="margin-top:0.2rem;">
            <span>${state.count} Share${state.count === 1 ? "" : "s"}</span>
            <span>Padding Bucket: ${preview?.tier ? `${preview.tier} outputs${state.packetKind === "dedicated" ? "/tx" : ""}` : "Off"}</span>
          </div>
          <p class="envelope-greeting">“${esc(state.message || "Private shielded gift")}”</p>
        </div>

        <section class="sheet" aria-labelledby="preview-shares-heading">
          <h3 id="preview-shares-heading">Share Distribution &amp; Cost Preview</h3>
          ${
            preview
              ? `<div class="bar-list">
                  ${preview.amounts
                    .map((amt, i) => {
                      const pct = Math.max(6, Number((amt * 100n) / maxBar));
                      return `<div class="bar-row">
                        <span class="mono">#${i}</span>
                        <div class="bar-track" aria-hidden="true"><div class="bar-fill" style="width:${pct}%"></div></div>
                        <span class="mono num" style="text-align:right;">${esc(formatUsdt(amt))} U</span>
                      </div>`;
                    })
                    .join("")}
                </div>
                <div style="margin-top:1rem;border-top:1px solid var(--rule);padding-top:0.75rem;">
                  <div class="kv-pair"><span class="kv-key">On-chain Action outputs</span><span class="kv-val mono">${preview.createdCount} commitments ${preview.tier ? `(tier ${preview.tier}${state.packetKind === "dedicated" ? " × " + state.count + " txs" : ""})` : ""}</span></div>
                  <div class="kv-pair"><span class="kv-key">Est. create fee (simulated)</span><span class="kv-val mono">${esc(formatUsdt(preview.createFee))} USDT</span></div>
                  <div class="kv-pair"><span class="kv-key">Est. claim fee per share</span><span class="kv-val mono">${esc(formatUsdt(preview.claimFee))} USDT (paid from share)</span></div>
                  <div class="kv-pair"><span class="kv-key">Manifest ciphertext tier</span><span class="kv-val mono">${preview.manifestBlobBytes.toLocaleString()} B uniform AES-256-GCM</span></div>
                  <div class="kv-pair"><span class="kv-key">Expiry semantics</span><span class="kv-val">24 h UI hint (no chain timelock)</span></div>
                </div>`
              : `<p class="field-hint">Adjust parameters to preview share amounts and fees.</p>`
          }
        </section>
      </aside>
    </div>

    ${
      state.lastCreated.length > 0
        ? `<section class="sheet" style="margin-top:1.5rem;" aria-labelledby="sealed-output-heading">
            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
              <div>
                <p class="eyebrow" style="margin-bottom:0.15rem;">Sealed &amp; Confirmed (${state.lastCreated[0]!.confirmations}/${state.lastCreated[0]!.requiredConfirmations} BSC Blocks)</p>
                <h2 id="sealed-output-heading" style="margin:0;">One-Time Share Links (Masked by Default) &amp; Zero-Trust Recovery Bundle</h2>
              </div>
              <span class="badge badge-hidden">○ Worker Stored ${state.lastCreated[0]!.workerRecord.ciphertextBytes.toLocaleString()} B Uniform Ciphertext</span>
            </div>

            <div class="form-grid">
              ${state.lastCreated
                .map((pkt, idx) => {
                  const revealed = state.revealedLinks.has(idx);
                  const maskedLabel = `https://…/c#•••••••••••••••••••••••• (manifestId: ${pkt.manifestId})`;
                  return `
                  <article class="sheet-inset">
                    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:0.5rem;align-items:center;margin-bottom:0.5rem;">
                      <strong>${pkt.packetKind === "dedicated" ? `Dedicated Link #${idx + 1}` : "Group Red Packet"} — ${esc(formatUsdt(pkt.total))} USDT (${pkt.shareCount} share${pkt.shareCount === 1 ? "" : "s"})</strong>
                      <span class="mono" style="font-size:0.78rem;color:var(--ink-muted);">manifestId: ${esc(pkt.manifestId)} · tx ${esc(shortHex(pkt.createTx))}</span>
                    </div>
                    <div class="field" style="margin-bottom:0.65rem;">
                      <label for="share-url-${idx}">One-Time Anchored Link (<code>#&lt;S&gt;.&lt;senderPin&gt;</code> — masked to prevent screenshot leaks)</label>
                      <input id="share-url-${idx}" type="${revealed ? "text" : "password"}" readonly class="mono" value="${esc(revealed ? pkt.shareUrl : maskedLabel)}" aria-label="One-time share link ${idx + 1}" />
                    </div>
                    <div class="btn-row" style="margin-bottom:0.75rem;">
                      <button type="button" class="btn btn-primary btn-sm open-claim-btn" data-idx="${idx}">Open in Claim Desk →</button>
                      <button type="button" class="btn btn-sm copy-link-btn" data-idx="${idx}">Copy Link</button>
                      <button type="button" class="btn btn-sm toggle-reveal-btn" data-idx="${idx}" aria-pressed="${revealed}">${revealed ? "Hide Link" : "Reveal Link"}</button>
                      <button type="button" class="btn btn-ink btn-sm download-recovery-btn" data-idx="${idx}">Download Recovery Bundle (.json)</button>
                    </div>
                    <div class="two-col">
                      <div>
                        <div class="stat-label" style="margin-bottom:0.35rem;">What Public BSC Saw (ActionExecuted)</div>
                        <div class="kv-pair"><span class="kv-key">Commitments created</span><span class="kv-val mono">${pkt.createdCount} ${pkt.paddingTier ? `(padded bucket ${pkt.paddingTier})` : ""}</span></div>
                        <div class="kv-pair"><span class="kv-key">Amounts / Addresses visible</span><span class="kv-val" style="color:var(--emerald);">0 (fully shielded)</span></div>
                        <div class="kv-pair"><span class="kv-key">Settlement depth</span><span class="kv-val mono">${pkt.confirmations}/${pkt.requiredConfirmations} blocks</span></div>
                      </div>
                      <div>
                        <div class="stat-label" style="margin-bottom:0.35rem;">What Cloudflare Worker Stored (Blind)</div>
                        <div class="kv-pair"><span class="kv-key">Uniform blob size</span><span class="kv-val mono">${pkt.workerRecord.ciphertextBytes.toLocaleString()} B (tier ${pkt.workerRecord.sizeTier})</span></div>
                        <div class="kv-pair"><span class="kv-key">ECDSA upload sig</span><span class="kv-val mono">${esc(shortHex(pkt.workerRecord.uploadSig, 12, 8))}</span></div>
                        <div class="kv-pair"><span class="kv-key">Ciphertext preview</span><span class="kv-val mono">${esc(pkt.workerRecord.ciphertextPreview)}</span></div>
                      </div>
                    </div>
                  </article>`;
                })
                .join("")}
            </div>
          </section>`
        : ""
    }
  `;

  container.querySelectorAll<HTMLButtonElement>(".seg-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      state.packetKind = (btn.dataset.kind as "group" | "dedicated") ?? "group";
      state.mode = (btn.dataset.mode as SplitMode) ?? "random";
      state.error = null;
      onRerender();
    });
  });

  const bindInput = (id: string, cb: (val: string) => void) => {
    const el = container.querySelector<HTMLInputElement>(`#${id}`);
    el?.addEventListener("input", () => {
      cb(el.value);
      state.error = null;
      onRerender();
    });
  };
  bindInput("send-total", v => (state.totalInput = v));
  bindInput("send-count", v => {
    const parsed = Number.parseInt(v, 10);
    if (Number.isFinite(parsed)) state.count = parsed;
  });
  bindInput("send-min", v => (state.minInput = v));
  bindInput("send-message", v => (state.message = v));

  container.querySelector<HTMLInputElement>("#send-pad")?.addEventListener("change", e => {
    state.pad = (e.currentTarget as HTMLInputElement).checked;
    onRerender();
  });

  container.querySelector("#reroll-btn")?.addEventListener("click", () => {
    state.previewKey++;
    onRerender();
  });

  container.querySelector<HTMLFormElement>("#send-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (previewError || !total || !min || state.busy) return;
    state.busy = true;
    state.error = null;
    state.revealedLinks.clear();
    onRerender();
    try {
      const created = await engine.createPacket({
        packetKind: state.packetKind,
        mode: state.mode,
        total,
        n: state.count,
        min,
        pad: state.pad,
        message: state.message,
      });
      state.lastCreated = created;
      announce(`Sealed ${created.length} private red packet${created.length === 1 ? "" : "s"}. Recovery bundle is ready to download.`);
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  container.querySelectorAll<HTMLButtonElement>(".open-claim-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx ?? "-1");
      const pkt = state.lastCreated[idx];
      if (pkt) onNavigateToClaim(pkt.linkFragment);
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".copy-link-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.idx ?? "-1");
      const pkt = state.lastCreated[idx];
      if (!pkt) return;
      const ok = await copyToClipboard(pkt.shareUrl);
      btn.textContent = ok ? "Copied ✓" : "Reveal to copy";
      announce(ok ? "Share link copied to clipboard." : "Clipboard unavailable.");
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".toggle-reveal-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx ?? "-1");
      if (state.revealedLinks.has(idx)) state.revealedLinks.delete(idx);
      else state.revealedLinks.add(idx);
      onRerender();
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".download-recovery-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx ?? "0");
      const pkt = state.lastCreated[idx];
      if (!pkt) return;
      triggerDownload(`shhongbao-recovery-${pkt.manifestId.slice(0, 8)}.json`, pkt.recoveryBundleJson);
      announce("Downloaded encrypted recovery bundle.");
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".download-failed-recovery-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx ?? "0");
      const rec = failedRecoveries[idx];
      if (!rec) return;
      triggerDownload(`shhongbao-recovery-pending-${rec.manifestId.slice(0, 8)}.json`, rec.recoveryBundleJson);
      announce("Downloaded preserved pre-broadcast recovery bundle.");
    });
  });
}
