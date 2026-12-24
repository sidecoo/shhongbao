import {
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  LIVE_GALILEO_INDEXER_URL,
  buildFallbackAnonymitySnapshot,
  classifyFragment,
  evaluatePreClaimPrivacyGuidance,
  formatUnits,
  inspectPayAddress,
  recommendClaimDelaySeconds,
  type AnonymityStatsSnapshot,
} from "@anomapay/core";
import { t, type Locale } from "../i18n/index.js";
import {
  DEFAULT_LIVE_WORKER_URL,
  claimLiveShare,
  fetchWorkerAnonymityStats,
  formatLiveError,
  inspectLivePacket,
  reclaimLiveFromPack,
  scanGalileoV2Inbox,
  type GalileoInboxScanResult,
  type LiveClaimResult,
  type LiveInspectedPacket,
} from "../live/live-engine.js";
import { announce, esc, triggerDownload } from "../ui-helpers.js";
import { loadBrowserIdentities } from "../live/lock.js";

export interface LiveClaimState {
  linkInput: string;
  revealLinkInput: boolean;
  /** Held in JS memory when a passphrase-protected #v2p. fragment needs unlocking (never rendered back into input). */
  pendingPassphraseFragment: string | null;
  passphraseInput: string;
  revealPassphrase: boolean;
  inspected: LiveInspectedPacket | null;
  claimMode: "shielded" | "unwrap";
  payAddressInput: string;
  evmAddressInput: string;
  busy: boolean;
  progress: string | null;
  error: string | null;
  lastClaim: LiveClaimResult | null;
  recoveryJsonInput: string;
  reclaimBackupPassphrase: string;
  reclaimDestInput: string;
  lastReclaimNote: string | null;
  galileoOptInConsent: boolean;
  galileoSelectedSavedIdx: number | null;
  galileoSeedInput: string;
  revealGalileoSeed: boolean;
  galileoBusy: boolean;
  galileoError: string | null;
  galileoResult: GalileoInboxScanResult | null;
  suggestedDelaySec: number | null;
  anonymityStats: AnonymityStatsSnapshot;
  anonymityLoaded: boolean;
}

export function createInitialLiveClaimState(): LiveClaimState {
  return {
    linkInput: "",
    revealLinkInput: false,
    pendingPassphraseFragment: null,
    passphraseInput: "",
    revealPassphrase: false,
    inspected: null,
    claimMode: "shielded",
    payAddressInput: "",
    evmAddressInput: "",
    busy: false,
    progress: null,
    error: null,
    lastClaim: null,
    recoveryJsonInput: "",
    reclaimBackupPassphrase: "",
    reclaimDestInput: "",
    lastReclaimNote: null,
    galileoOptInConsent: false,
    galileoSelectedSavedIdx: null,
    galileoSeedInput: "",
    revealGalileoSeed: false,
    galileoBusy: false,
    galileoError: null,
    galileoResult: null,
    suggestedDelaySec: null,
    anonymityStats: buildFallbackAnonymitySnapshot(),
    anonymityLoaded: false,
  };
}

export function extractCompactFromInput(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  const idx = s.lastIndexOf("#");
  const candidate = (idx >= 0 ? s.slice(idx + 1) : s).trim();
  const kind = classifyFragment(candidate);
  return kind === "v2-direct" || kind === "v2-passphrase" ? candidate : null;
}

export function renderLiveClaimView(
  container: HTMLElement,
  state: LiveClaimState,
  locale: Locale,
  endpoints: { backendUrl: string; workerUrl: string },
  onRerender: () => void,
): void {
  const payCheck = state.payAddressInput.trim() ? inspectPayAddress(state.payAddressInput.trim()) : null;
  const evmValid = /^0x[0-9a-fA-F]{40}$/.test(state.evmAddressInput.trim());
  const inspected = state.inspected;
  const unclaimedCount = inspected ? inspected.shares.filter(s => !s.claimed).length : 0;
  const savedIdentities = loadBrowserIdentities();
  const sampleClaimShare = inspected?.shares.find(s => !s.claimed) ?? inspected?.shares[0];
  const preClaimGuide = sampleClaimShare && inspected
    ? evaluatePreClaimPrivacyGuidance({
        amountWei: sampleClaimShare.amount,
        tokenSymbol: inspected.decoded.token.symbol,
        mode: state.claimMode,
        stats: state.anonymityStats,
        minutesSincePacketCreated: Math.max(0, Math.round((Date.now() / 1000 - inspected.decoded.createdAt) / 60)),
      })
    : null;

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">${esc(t(locale, "liveClaimEyebrow"))}</p>
        <h1 id="page-heading" tabindex="-1">${esc(t(locale, "liveClaimHeading"))}</h1>
        <p class="page-lead">${esc(t(locale, "liveClaimLead"))}</p>
      </div>
    </header>

    <section class="sheet sheet-accent" style="margin-bottom:1.25rem;" aria-labelledby="live-load-heading">
      <h2 id="live-load-heading">1. Load Compact Live Link</h2>
      <form id="live-load-form" class="form-grid" novalidate>
        <div class="field">
          <label for="live-claim-link">${esc(t(locale, "liveClaimInputLabel"))}</label>
          <div style="display:flex;gap:0.5rem;align-items:center;">
            <input id="live-claim-link" type="${state.revealLinkInput ? "text" : "password"}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" class="mono" value="${esc(state.linkInput)}" placeholder="https://shhongbao.sidecoo.com/#/c#v2.…" />
            <button type="button" id="live-toggle-link-in" class="btn btn-sm" aria-pressed="${state.revealLinkInput}">${state.revealLinkInput ? "Hide" : "Show"}</button>
          </div>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveClaimInspectBtn"))}</button>
        </div>
      </form>

      ${
        state.pendingPassphraseFragment
          ? `<form id="live-unlock-form" class="form-grid" style="margin-top:1rem;padding-top:1rem;border-top:1px solid var(--rule);">
              <div class="field">
                <label for="live-unlock-pw">${esc(t(locale, "liveClaimUnlockLabel"))}</label>
                <div style="display:flex;gap:0.5rem;align-items:center;">
                  <input id="live-unlock-pw" type="${state.revealPassphrase ? "text" : "password"}" autocomplete="current-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.passphraseInput)}" required />
                  <button type="button" id="live-toggle-unlock-pw" class="btn btn-sm" aria-pressed="${state.revealPassphrase}">${state.revealPassphrase ? "Hide" : "Show"}</button>
                </div>
              </div>
              <div class="btn-row">
                <button type="submit" class="btn btn-primary btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveClaimUnlockBtn"))}</button>
              </div>
            </form>`
          : ""
      }

      ${state.progress ? `<div class="notice notice-ok" role="status" aria-live="polite" style="margin-top:0.85rem;">${esc(state.progress)}</div>` : ""}
      ${state.error ? `<div class="notice notice-err" role="alert" style="margin-top:0.85rem;">${esc(state.error)}</div>` : ""}
    </section>

    ${
      inspected
        ? `<div class="desk-grid" style="margin-bottom:1.5rem;">
            <section class="sheet" aria-labelledby="live-shares-heading">
              <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.85rem;">
                <div>
                  <h2 id="live-shares-heading" style="margin:0;">2. Shares (${unclaimedCount}/${inspected.decoded.N} Unclaimed)</h2>
                  <p class="field-hint" style="margin:0.2rem 0 0;">
                    “${esc(inspected.decoded.message || "Shhongbao")}” · Total ${esc(formatUnits(inspected.decoded.total, LIVE_DECIMALS))} ${esc(inspected.decoded.token.symbol)} · Nullifier snapshot: ${inspected.nullifierSource === "worker" ? `Worker block #${inspected.nullifierSnapshotBlock} (${inspected.nullifierCount} nullifiers)` : "Worker unavailable (on-chain prover authoritative)"}
                  </p>
                </div>
                <span class="badge badge-caution">Decoded #fragment (advisory — not yet verified on-chain)</span>
              </div>

              <div class="form-grid" style="gap:0.55rem;">
                ${inspected.shares
                  .map(
                    s => `<div class="sheet-inset" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.6rem;">
                      <div>
                        <strong class="mono num">Share #${s.index + 1}: ${esc(formatUnits(s.amount, LIVE_DECIMALS))} ${esc(inspected.decoded.token.symbol)}</strong>
                        <div class="field-hint mono">nf: ${esc(s.nullifier.slice(0, 12))}…${esc(s.nullifier.slice(-8))}</div>
                      </div>
                      ${
                        s.claimed
                          ? `<div style="display:flex;align-items:center;gap:0.45rem;">
                               <span class="badge badge-neutral">Claimed (advisory)</span>
                               <button type="button" class="btn btn-sm live-claim-share-btn" data-idx="${s.index}" ${state.busy || (state.claimMode === "unwrap" && !evmValid) || (state.claimMode === "shielded" && payCheck !== null && !payCheck.ok) ? "disabled" : ""}>Try Claim Anyway</button>
                             </div>`
                          : `<button type="button" class="btn btn-primary btn-sm live-claim-share-btn" data-idx="${s.index}" ${state.busy || (state.claimMode === "unwrap" && !evmValid) || (state.claimMode === "shielded" && payCheck !== null && !payCheck.ok) ? "disabled" : ""}>
                              ${esc(t(locale, "liveClaimActionBtn", { index: s.index + 1, amount: formatUnits(s.amount, LIVE_DECIMALS), token: inspected.decoded.token.symbol }))}
                            </button>`
                      }
                    </div>`,
                  )
                  .join("")}
              </div>
            </section>

            <section class="sheet" aria-labelledby="live-dest-heading">
              <h2 id="live-dest-heading">3. Claim Destination</h2>
              <fieldset style="border:0;padding:0;margin:0 0 0.85rem;">
                <legend class="visually-hidden">Claim destination mode</legend>
                <div class="form-grid" style="gap:0.5rem;">
                  <label class="checkbox-row">
                    <input type="radio" name="live-claim-mode" value="shielded" ${state.claimMode === "shielded" ? "checked" : ""} />
                    <span><strong>${esc(t(locale, "liveClaimDestDefault"))}</strong></span>
                  </label>
                  <label class="checkbox-row">
                    <input type="radio" name="live-claim-mode" value="unwrap" ${state.claimMode === "unwrap" ? "checked" : ""} />
                    <span><strong>${esc(t(locale, "liveClaimDestUnwrap"))}</strong></span>
                  </label>
                </div>
              </fieldset>

              ${
                state.claimMode === "shielded"
                  ? `<div class="field">
                      <label for="live-pay-addr">${esc(t(locale, "liveClaimPayAddrLabel"))}</label>
                      <input id="live-pay-addr" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.payAddressInput)}" placeholder="Optional: paste AnomaPay Pay Address (~186 Base58 chars)" aria-invalid="${payCheck !== null && !payCheck.ok ? "true" : "false"}" />
                      ${
                        payCheck
                          ? payCheck.ok
                            ? `<div class="notice notice-ok" style="margin-top:0.45rem;"><strong>Verified 10+10 Fingerprint:</strong> <code class="mono">${esc(payCheck.fingerprint)}</code></div>`
                            : `<div class="notice notice-err" style="margin-top:0.45rem;">${esc(payCheck.reason)}</div>`
                          : `<span class="field-hint">Leaving blank generates a fresh in-browser AnomaPay identity and gives you a downloadable JSON note — zero account required, $0 fee.</span>`
                      }
                    </div>`
                  : `<div class="notice notice-warn" style="margin-bottom:0.75rem;">${esc(t(locale, "liveClaimUnwrapWarn"))}</div>
                     <div class="btn-row" style="margin-bottom:0.75rem;">
                       <button type="button" id="live-suggest-delay-btn" class="btn btn-sm">${esc(t(locale, "liveDelayBtn"))}</button>
                       ${
                         state.suggestedDelaySec !== null
                           ? `<span class="badge badge-caution mono">Suggested wait: ${Math.floor(state.suggestedDelaySec / 60)}m ${state.suggestedDelaySec % 60}s before unwrap</span>`
                           : ""
                       }
                     </div>
                     <div class="field">
                       <label for="live-evm-addr">${esc(t(locale, "liveClaimEvmAddrLabel"))}</label>
                       <input id="live-evm-addr" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.evmAddressInput)}" placeholder="0x…" aria-invalid="${state.evmAddressInput.trim().length > 0 && !evmValid ? "true" : "false"}" />
                     </div>`
              }
              ${
                preClaimGuide
                  ? `<div class="sheet-inset" style="margin-top:0.85rem;">
                       <div class="stat-label">${esc(t(locale, "preClaimGuideTitle"))}</div>
                       <p style="margin:0.3rem 0 0;font-size:0.84rem;"><strong>${esc(preClaimGuide.headline)}</strong></p>
                       <div class="preclaim-list">
                         ${preClaimGuide.checks
                           .map(
                             c => `<div class="preclaim-item is-${esc(c.status)}">
                               <strong>${esc(c.title)}</strong><br />
                               <span class="field-hint">${esc(c.detail)}</span>
                             </div>`,
                           )
                           .join("")}
                       </div>
                     </div>`
                  : ""
              }
            </section>
          </div>`
        : ""
    }

    ${
      state.lastClaim
        ? `<section class="sheet sheet-accent" style="margin-bottom:1.5rem;" aria-labelledby="live-claim-done-heading">
            <h2 id="live-claim-done-heading">Claim Settled on BSC Mainnet</h2>
            <p class="mono" style="margin:0 0 0.65rem;font-size:0.88rem;">
              Share #${state.lastClaim.shareIndex + 1} · Mode: <strong>${esc(state.lastClaim.mode)}</strong> · Net received: <strong>${esc(formatUnits(state.lastClaim.netAmount, LIVE_DECIMALS))}</strong> (fee: ${esc(formatUnits(state.lastClaim.feeAmount, LIVE_DECIMALS))}) · To: ${esc(state.lastClaim.recipientLabel)}
            </p>
            <div class="btn-row">
              <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(state.lastClaim.txHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">${esc(t(locale, "liveViewBsc"))}</a>
              <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(state.lastClaim.txHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">${esc(t(locale, "liveViewGnoma"))}</a>
              ${
                state.lastClaim.browserIdentityNoteJson
                  ? `<button type="button" id="download-browser-note-btn" class="btn btn-ink btn-sm">Download Browser Shielded Note (JSON)</button>`
                  : ""
              }
            </div>
          </section>`
        : ""
    }

    ${
      savedIdentities.length > 0
        ? `<section class="sheet" style="margin-bottom:1.5rem;" aria-labelledby="saved-id-heading">
            <h2 id="saved-id-heading">Pre-Saved Browser Identity Backups (${savedIdentities.length})</h2>
            <p class="field-hint" style="margin-top:0;">Saved in localStorage BEFORE submitting shielded claims so a network timeout or tab crash never orphans your funds.</p>
            <div class="btn-row">
              <button type="button" id="download-all-ids-btn" class="btn btn-sm">Download Saved Browser Identities (JSON)</button>
            </div>
          </section>`
        : ""
    }

    <details class="tech-drawer" style="margin-bottom:1.5rem;padding:0.9rem 1.15rem;" ${state.galileoResult || state.galileoBusy || state.galileoError || state.galileoOptInConsent ? "open" : ""}>
      <summary>${esc(t(locale, "liveGalileoSummary"))}</summary>
      <div class="tech-drawer-body">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.75rem;">
          <div>
            <p class="eyebrow">Aligned with Heliax Official <code>anoma/anoma-app-sdk#90</code></p>
            <h2 id="dual-inbox-heading" style="margin:0;font-size:1.1rem;">${esc(t(locale, "liveInboxTitle"))}</h2>
          </div>
          <span class="badge badge-hidden">Default = 0 Galileo Requests</span>
        </div>

        <div class="two-col">
          <article class="sheet-inset">
            <div class="stat-label">${esc(t(locale, "liveInboxWorkerTitle"))}</div>
            <p style="margin:0.35rem 0 0.55rem;font-size:0.85rem;color:var(--ink-2);">
              Used automatically when opening any <code>#v2.</code> / <code>#v2p.</code> link. Downloads the shared rolling snapshot via <code>GET /nullifiers</code> and checks nullifiers 100% locally.
            </p>
            <ul style="margin:0;padding-left:1.15rem;font-size:0.82rem;color:var(--ink-2);">
              <li><strong>Discovery key sent:</strong> Never (0 bytes).</li>
              <li><strong>Per-share query leak:</strong> None (<code>POST /nullifiers/check</code> returns <code>410 Gone</code>).</li>
              <li><strong>Scope:</strong> Checks whether red-packet shares are claimed without registering your identity.</li>
            </ul>
          </article>

          <article class="sheet-inset">
            <div class="stat-label">${esc(t(locale, "liveInboxGalileoTitle"))}</div>
            <p style="margin:0.35rem 0 0.55rem;font-size:0.85rem;color:var(--ink-2);">
              Explicitly opt-in balance scanner for your Browser Identity or AnomaPay seed via <code>${esc(LIVE_GALILEO_INDEXER_URL)}</code> (<code>GET /tags</code> with <code>x-discovery-key</code> header + automatic <code>401 → POST /add_key</code>).
            </p>
            <form id="galileo-scan-form" class="form-grid" style="gap:0.6rem;" novalidate>
              ${
                savedIdentities.length > 0
                  ? `<div class="btn-row">
                      ${savedIdentities
                        .slice(0, 3)
                        .map(
                          (id, idx) =>
                            `<button type="button" class="btn btn-sm use-saved-id-btn ${state.galileoSelectedSavedIdx === idx ? "btn-primary" : ""}" data-idx="${idx}">${state.galileoSelectedSavedIdx === idx ? "✓ " : ""}Use Saved Identity #${idx + 1} (${esc(id.payAddress.slice(0, 8))}…)</button>`,
                        )
                        .join("")}
                    </div>`
                  : ""
              }
              <div class="field">
                <label for="galileo-seed-in">Or Paste 64-Hex Identity Seed (scrubbed immediately on submit; local decryption only — never leaves browser; only discovery keypair goes to Galileo)</label>
                <div style="display:flex;gap:0.45rem;align-items:center;">
                  <input id="galileo-seed-in" type="${state.revealGalileoSeed ? "text" : "password"}" class="mono" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.galileoSeedInput)}" placeholder="${state.galileoSelectedSavedIdx !== null ? "Saved Browser Identity selected in memory (seed not rendered in DOM)" : "64-hex seed from your Browser Shielded Note JSON"}" />
                  <button type="button" id="toggle-galileo-seed" class="btn btn-sm" aria-pressed="${state.revealGalileoSeed}">${state.revealGalileoSeed ? "Hide" : "Show"}</button>
                </div>
              </div>
              <label class="checkbox-row" for="galileo-consent-cb">
                <input id="galileo-consent-cb" type="checkbox" ${state.galileoOptInConsent ? "checked" : ""} />
                <span style="font-size:0.82rem;">${esc(t(locale, "liveInboxConsent"))}</span>
              </label>
              <div class="btn-row">
                <button type="submit" class="btn btn-primary btn-sm" ${state.galileoBusy || !state.galileoOptInConsent || (state.galileoSelectedSavedIdx === null && !/^[0-9a-fA-F]{64}$/.test(state.galileoSeedInput.trim().replace(/^0x/i, ""))) ? "disabled" : ""}>
                  ${state.galileoBusy ? "Scanning Galileo v2…" : esc(t(locale, "liveInboxScanBtn"))}
                </button>
              </div>
            </form>
            ${state.galileoError ? `<div class="notice notice-err" style="margin-top:0.6rem;">${esc(state.galileoError)}</div>` : ""}
            ${
              state.galileoResult
                ? `<div class="notice notice-ok" style="margin-top:0.6rem;font-size:0.82rem;">
                    <strong>BSC Chain 56 Inbox (${esc(state.galileoResult.fingerprint)}):</strong><br />
                    Tags discovered: <strong>${state.galileoResult.discoveredEncryptedTags}</strong> · Decrypted notes: <strong>${state.galileoResult.decryptedNotes}</strong> · Unspent: <strong>${state.galileoResult.unspentNotes}</strong> · Spent: ${state.galileoResult.spentNotes}<br />
                    ${
                      state.galileoResult.balances.length > 0
                        ? state.galileoResult.balances
                            .map(b => `${esc(b.tokenSymbol)}: <strong>${esc(formatUnits(b.unspentAmountWei, LIVE_DECIMALS))}</strong> (${b.unspentNotes} note${b.unspentNotes > 1 ? "s" : ""})`)
                            .join(" · ")
                        : "No unspent BSC shielded notes found for this seed yet."
                    }
                  </div>`
                : ""
            }
          </article>
        </div>
      </div>
    </details>

    <section class="sheet" aria-labelledby="live-reclaim-heading">
      <h2 id="live-reclaim-heading">${esc(t(locale, "liveReclaimHeading"))}</h2>
      <form id="live-reclaim-form" class="form-grid" novalidate>
        <div class="field">
          <label for="live-reclaim-json">Paste Live Recovery Pack JSON or Encrypted <code>.shhongbao</code> Backup</label>
          <textarea id="live-reclaim-json" rows="4" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder='{"v":2,"kind":"shhongbao-live-recovery",…} or {"v":2,"kind":"shhongbao-encrypted-recovery",…}'>${esc(state.recoveryJsonInput)}</textarea>
        </div>
        <div class="field">
          <label for="live-reclaim-pw">${esc(t(locale, "liveReclaimPwLabel"))}</label>
          <input id="live-reclaim-pw" type="password" autocomplete="current-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.reclaimBackupPassphrase)}" placeholder="Leave blank for plaintext JSON backups" />
        </div>
        <div class="field">
          <label for="live-reclaim-dest">Refund Destination BSC 0x Address</label>
          <input id="live-reclaim-dest" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.reclaimDestInput)}" placeholder="0x…" />
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-ink" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveReclaimBtn"))}</button>
        </div>
      </form>
      ${state.lastReclaimNote ? `<div class="notice notice-ok" style="margin-top:0.85rem;">${esc(state.lastReclaimNote)}</div>` : ""}
    </section>
  `;

  if (!state.anonymityLoaded && typeof fetch === "function") {
    state.anonymityLoaded = true;
    void fetchWorkerAnonymityStats(endpoints.workerUrl || DEFAULT_LIVE_WORKER_URL).then(snap => {
      state.anonymityStats = snap;
      onRerender();
    });
  }

  const loadFragment = async (frag: string, passphrase?: string) => {
    state.busy = true;
    state.error = null;
    state.progress = "Decoding compact #fragment & fetching full Worker nullifier snapshot…";
    onRerender();
    try {
      const workerUrl = endpoints.workerUrl || DEFAULT_LIVE_WORKER_URL;
      state.inspected = await inspectLivePacket(frag, { ...(passphrase ? { passphrase } : {}), workerUrl });
      state.pendingPassphraseFragment = null;
      state.passphraseInput = "";
      state.linkInput = ""; // SHB-M02: never leave bearer fragment in DOM input
      state.progress = null;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "PASSPHRASE_REQUIRED") {
        state.pendingPassphraseFragment = frag;
        state.linkInput = "";
        state.error = null;
        state.progress = null;
      } else if (msg === "WRONG_PASSPHRASE") {
        state.error = "Wrong passphrase — decryption failed.";
        state.progress = null;
      } else {
        state.error = formatLiveError(err);
        state.progress = null;
      }
    } finally {
      state.busy = false;
      onRerender();
    }
  };

  document.getElementById("live-claim-link")?.addEventListener("input", e => {
    state.linkInput = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-toggle-link-in")?.addEventListener("click", () => {
    state.revealLinkInput = !state.revealLinkInput;
    onRerender();
  });
  document.getElementById("live-load-form")?.addEventListener("submit", e => {
    e.preventDefault();
    const frag = extractCompactFromInput(state.linkInput);
    if (!frag) {
      state.error = "Expected a Live compact link starting with #v2. or #v2p. (for legacy simulated links, switch to Simulated Studio).";
      onRerender();
      return;
    }
    void loadFragment(frag);
  });

  document.getElementById("live-unlock-pw")?.addEventListener("input", e => {
    state.passphraseInput = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-toggle-unlock-pw")?.addEventListener("click", () => {
    state.revealPassphrase = !state.revealPassphrase;
    onRerender();
  });
  document.getElementById("live-unlock-form")?.addEventListener("submit", e => {
    e.preventDefault();
    if (!state.pendingPassphraseFragment) return;
    void loadFragment(state.pendingPassphraseFragment, state.passphraseInput);
  });

  container.querySelectorAll<HTMLInputElement>('input[name="live-claim-mode"]').forEach(el => {
    el.addEventListener("change", () => {
      if (el.checked) {
        state.claimMode = el.value as "shielded" | "unwrap";
        onRerender();
      }
    });
  });

  document.getElementById("live-pay-addr")?.addEventListener("input", e => {
    state.payAddressInput = (e.target as HTMLInputElement).value;
    onRerender();
  });
  document.getElementById("live-evm-addr")?.addEventListener("input", e => {
    state.evmAddressInput = (e.target as HTMLInputElement).value;
    onRerender();
  });
  document.getElementById("live-suggest-delay-btn")?.addEventListener("click", () => {
    state.suggestedDelaySec = recommendClaimDelaySeconds();
    announce(`Suggested random unwrap delay: ${Math.floor(state.suggestedDelaySec / 60)} minutes.`);
    onRerender();
  });

  container.querySelectorAll<HTMLButtonElement>(".use-saved-id-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number.parseInt(btn.dataset.idx ?? "-1", 10);
      if (savedIdentities[idx]) {
        // M3 fix: keep saved seed out of DOM input value attribute; resolve directly from storage on submit
        state.galileoSelectedSavedIdx = idx;
        state.galileoSeedInput = "";
        state.galileoError = null;
        onRerender();
      }
    });
  });
  document.getElementById("galileo-seed-in")?.addEventListener("input", e => {
    state.galileoSelectedSavedIdx = null;
    state.galileoSeedInput = (e.target as HTMLInputElement).value;
    onRerender();
  });
  document.getElementById("toggle-galileo-seed")?.addEventListener("click", () => {
    state.revealGalileoSeed = !state.revealGalileoSeed;
    onRerender();
  });
  document.getElementById("galileo-consent-cb")?.addEventListener("change", e => {
    state.galileoOptInConsent = (e.target as HTMLInputElement).checked;
    onRerender();
  });
  document.getElementById("galileo-scan-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!state.galileoOptInConsent || state.galileoBusy) return;
    const effectiveSeed =
      state.galileoSelectedSavedIdx !== null
        ? (savedIdentities[state.galileoSelectedSavedIdx]?.seedHex ?? "")
        : state.galileoSeedInput;
    // M3 fix: immediately clear manually pasted seed from DOM input before network call
    state.galileoSeedInput = "";
    state.galileoBusy = true;
    state.galileoError = null;
    onRerender();
    try {
      state.galileoResult = await scanGalileoV2Inbox({ seedHex: effectiveSeed });
      announce("Completed opt-in Galileo v2 inbox scan.");
    } catch (err) {
      state.galileoError = formatLiveError(err);
    } finally {
      state.galileoBusy = false;
      onRerender();
    }
  });

  container.querySelectorAll<HTMLButtonElement>(".live-claim-share-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      if (!state.inspected) return;
      const idx = Number.parseInt(btn.dataset.idx ?? "0", 10);
      state.busy = true;
      state.error = null;
      state.progress = `Claiming share #${idx + 1}…`;
      onRerender();
      try {
        const res = await claimLiveShare({
          packet: state.inspected,
          shareIndex: idx,
          mode: state.claimMode,
          destination: state.claimMode === "shielded" ? state.payAddressInput : state.evmAddressInput,
          backendUrl: endpoints.backendUrl,
          onProgress: p => {
            state.progress = p;
            onRerender();
          },
        });
        state.lastClaim = res;
        state.inspected.shares[idx]!.claimed = true;
        state.progress = null;
        announce(`Share #${idx + 1} claimed on BSC mainnet.`);
      } catch (err) {
        state.error = formatLiveError(err);
        state.progress = null;
      } finally {
        state.busy = false;
        onRerender();
      }
    });
  });

  document.getElementById("download-browser-note-btn")?.addEventListener("click", () => {
    if (!state.lastClaim?.browserIdentityNoteJson) return;
    triggerDownload(`shhongbao-shielded-note-${Date.now()}.json`, state.lastClaim.browserIdentityNoteJson);
  });
  document.getElementById("download-all-ids-btn")?.addEventListener("click", () => {
    const ids = loadBrowserIdentities();
    if (ids.length === 0) return;
    triggerDownload(`shhongbao-browser-identities-${Date.now()}.json`, JSON.stringify({ v: 2, identities: ids }, null, 2));
  });

  document.getElementById("live-reclaim-json")?.addEventListener("input", e => {
    state.recoveryJsonInput = (e.target as HTMLTextAreaElement).value;
  });
  document.getElementById("live-reclaim-pw")?.addEventListener("input", e => {
    state.reclaimBackupPassphrase = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-reclaim-dest")?.addEventListener("input", e => {
    state.reclaimDestInput = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-reclaim-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    state.busy = true;
    state.error = null;
    state.lastReclaimNote = null;
    onRerender();
    try {
      const r = await reclaimLiveFromPack({
        recoveryJson: state.recoveryJsonInput,
        ...(state.reclaimBackupPassphrase.trim() ? { backupPassphrase: state.reclaimBackupPassphrase.trim() } : {}),
        destEvmAddress: state.reclaimDestInput,
        workerUrl: endpoints.workerUrl || DEFAULT_LIVE_WORKER_URL,
        backendUrl: endpoints.backendUrl,
        onProgress: p => {
          state.progress = p;
          onRerender();
        },
      });
      state.lastReclaimNote = `Reclaimed ${r.reclaimed} share(s) (${formatUnits(r.totalNetUnits, LIVE_DECIMALS)} ${r.tokenSymbol} net; ${r.skippedClaimed} skipped claimed; ${r.failed} failed). Tx: ${r.txHashes.join(", ") || "none"}`;
      state.progress = null;
    } catch (err) {
      state.error = formatLiveError(err);
      state.progress = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  });
}
