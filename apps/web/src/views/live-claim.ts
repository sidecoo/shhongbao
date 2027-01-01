import {
  LIVE_BSC_PINS,
  LIVE_GALILEO_INDEXER_URL,
  buildFallbackAnonymitySnapshot,
  classifyFragment,
  evaluatePreClaimPrivacyGuidance,
  formatUnits,
  inspectPayAddress,
  recommendClaimDelaySeconds,
  verifySelectiveDisclosureReceiptOffline,
  verifySelectiveDisclosureReceiptOnChain,
  type AnonymityStatsSnapshot,
  type SelectiveReceiptVerification,
} from "@anomapay/core";
import { JUDGE_LIVE_PACKET } from "../data/judge-packet.js";
import { MAINNET_NOTE_OPENINGS, buildDemoOpeningPayload } from "./track-challenge.js";
import { t, type Locale } from "../i18n/index.js";
import {
  DEFAULT_LIVE_WORKER_URL,
  claimFirstAvailableLiveShare,
  claimLiveShare,
  fetchWorkerAnonymityStats,
  formatLiveError,
  inspectLivePacket,
  pollPendingRegiftStatus,
  reclaimLiveFromPack,
  reconstructRegiftFromLock,
  regiftShieldedNote,
  scanGalileoV2Inbox,
  type GalileoInboxScanResult,
  type LiveClaimResult,
  type LiveInspectedPacket,
  type LiveRegiftResult,
} from "../live/live-engine.js";
import {
  discoverExistingPasskeyIdentity,
  isWebAuthnAvailable,
  loadStoredPasskeyMeta,
  unlockOrCreatePasskeyIdentity,
} from "../live/passkey.js";
import {
  loadBrowserIdentities,
  loadPendingRegifts,
  removePendingRegift,
} from "../live/lock.js";
import { announce, copyToClipboard, esc, triggerDownload } from "../ui-helpers.js";

export interface LiveClaimState {
  linkInput: string;
  revealLinkInput: boolean;
  pendingPassphraseFragment: string | null;
  passphraseInput: string;
  revealPassphrase: boolean;
  inspected: LiveInspectedPacket | null;
  usePasskeyPrf: boolean;
  passkeyStatusNote: string | null;
  passkeyCancelledFallback: boolean;
  claimMode: "shielded" | "unwrap";
  payAddressInput: string;
  evmAddressInput: string;
  busy: boolean;
  progress: string | null;
  error: string | null;
  lastClaim: LiveClaimResult | null;
  regiftMode: "packet" | "pay-address";
  regiftGreeting: string;
  regiftPayAddr: string;
  regiftBusy: boolean;
  regiftError: string | null;
  regiftRecoveryNote: string | null;
  lastRegift: LiveRegiftResult | null;
  receiptVerifyInput: string;
  receiptVerifyBusy: boolean;
  receiptVerifyResult: SelectiveReceiptVerification | null;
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
    usePasskeyPrf: true,
    passkeyStatusNote: null,
    passkeyCancelledFallback: false,
    claimMode: "shielded",
    payAddressInput: "",
    evmAddressInput: "",
    busy: false,
    progress: null,
    error: null,
    lastClaim: null,
    regiftMode: "packet",
    regiftGreeting: "Passed along privately via Shhongbao!",
    regiftPayAddr: "",
    regiftBusy: false,
    regiftError: null,
    regiftRecoveryNote: null,
    lastRegift: null,
    receiptVerifyInput: "",
    receiptVerifyBusy: false,
    receiptVerifyResult: null,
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
  const savedLocalSeedIdentities = savedIdentities.filter(id => Boolean(id.seedHex));
  const pendingRegifts = loadPendingRegifts();
  const storedPasskey = loadStoredPasskeyMeta();
  const passkeyAvailable = isWebAuthnAvailable();
  const tokDecimals = inspected?.decoded.token.decimals ?? 18;
  const tokSymbol = inspected?.decoded.token.symbol ?? "USDT";
  const sampleClaimShare = inspected?.shares.find(s => !s.claimed) ?? inspected?.shares[0];
  const preClaimGuide =
    sampleClaimShare && inspected
      ? evaluatePreClaimPrivacyGuidance({
          amountWei: sampleClaimShare.amount,
          tokenSymbol: tokSymbol,
          tokenDecimals: tokDecimals,
          mode: state.claimMode,
          stats: state.anonymityStats,
          minutesSincePacketCreated: Math.max(0, Math.round((Date.now() / 1000 - inspected.decoded.createdAt) / 60)),
        })
      : null;

  const themeClass = `theme-${inspected?.decoded.theme ?? "lunar"}`;

  container.innerHTML = `
    <header class="page-header">
      <div>
        <p class="eyebrow">${esc(t(locale, "liveClaimEyebrow"))}</p>
        <h1 id="page-heading" tabindex="-1">${esc(t(locale, "liveClaimHeading"))}</h1>
        <p class="page-lead">${esc(t(locale, "liveClaimLead"))}</p>
      </div>
    </header>

    ${
      inspected
        ? `<section class="envelope-hero-card ${themeClass}" style="margin-bottom:1.35rem;" aria-labelledby="consumer-envelope-title">
            <div class="envelope-flap-arch" aria-hidden="true"></div>
            <div class="envelope-hero-inner">
              <div class="envelope-hero-top">
                <span class="demo-pill">${esc(unclaimedCount === 0 ? "All Shares Claimed on BSC Mainnet" : inspected.decoded.distribution === "individual" ? "Personal 1-to-1 Gift" : `Group Lucky Packet · ${unclaimedCount}/${inspected.decoded.N} Available`)}</span>
                <span class="mono" style="font-size:0.78rem;opacity:0.9;">${esc(tokSymbol)} · AnomaPay BSC</span>
              </div>
              <h2 id="consumer-envelope-title" class="envelope-hero-greeting" style="margin-top:0.9rem;">
                “${esc(inspected.decoded.message || "Shhongbao Private Red Packet")}”
              </h2>
              ${
                unclaimedCount > 0
                  ? `<p class="envelope-hero-sub" style="margin-bottom:0.95rem;">
                       Ready to claim ${sampleClaimShare ? `${esc(formatUnits(sampleClaimShare.amount, tokDecimals))} ${esc(tokSymbol)}` : esc(tokSymbol)} · 0 BNB gas · $0.00 shielded fee.
                     </p>`
                  : `<div class="hero-judge-exhausted-note" role="status" style="margin-bottom:0.95rem;">
                       <strong>${esc(t(locale, "liveClaimAllClaimedTitle"))}</strong><br />
                       <span>${esc(t(locale, "liveClaimAllClaimedBody"))}</span>
                       <div class="btn-row" style="margin-top:0.55rem;">
                         <a href="https://bscscan.com/address/${LIVE_BSC_PINS.protocolAdapter}" target="_blank" rel="noopener noreferrer" class="btn btn-sm hero-secondary-btn">Verify on BscScan ↗</a>
                         <a href="#/evidence" class="btn btn-sm hero-secondary-btn">${esc(t(locale, "navEvidence"))} →</a>
                       </div>
                     </div>`
              }

              ${
                unclaimedCount > 0
                  ? `<label class="checkbox-row" style="background:rgba(255,255,255,0.12);border-color:rgba(247,220,155,0.35);color:#fffaf0;margin-bottom:0.9rem;" for="claim-use-passkey">
                      <input id="claim-use-passkey" type="checkbox" ${state.usePasskeyPrf ? "checked" : ""} />
                      <span style="font-size:0.83rem;">
                        ${esc(t(locale, "liveClaimPasskeyToggle"))}
                        ${storedPasskey ? `<br /><span class="mono" style="opacity:0.85;">Saved Passkey Pocket: ${esc(storedPasskey.payAddress.slice(0, 12))}…</span>` : ""}
                        ${!passkeyAvailable ? `<br /><span style="opacity:0.8;">(Browser WebAuthn unavailable here — will automatically use instant local shielded pocket)</span>` : ""}
                      </span>
                    </label>`
                  : ""
              }

              ${state.passkeyStatusNote ? `<div class="notice notice-caution" style="margin-bottom:0.75rem;">${esc(state.passkeyStatusNote)}</div>` : ""}
              ${
                state.passkeyCancelledFallback
                  ? `<div class="notice notice-caution" style="margin-bottom:0.75rem;color:var(--ink);">
                      <strong>Passkey prompt cancelled.</strong> You can still claim immediately with a local browser shielded pocket (zero wallet, $0.00 fee).
                      <div class="btn-row" style="margin-top:0.45rem;">
                        <button type="button" id="claim-fallback-local-btn" class="btn btn-primary btn-sm" ${state.busy ? "disabled" : ""}>Continue with Local Shielded Pocket</button>
                      </div>
                    </div>`
                  : ""
              }

              <div class="envelope-seal-row" style="margin-bottom:0.65rem;flex-wrap:wrap;">
                ${
                  unclaimedCount > 0
                    ? `<button type="button" id="live-big-open-btn" class="btn-gold-seal" ${state.busy ? "disabled" : ""}>
                         <span class="wax-emblem" aria-hidden="true">開</span>
                         <span>${state.busy ? "Opening…" : esc(t(locale, "liveClaimBigOpenBtn"))}</span>
                       </button>`
                    : `<a href="#/send" class="btn-gold-seal" style="text-decoration:none;">${esc(t(locale, "liveClaimTryDemoBtn"))}</a>
                       <a href="#/send#live-send-desk" class="btn btn-sm hero-secondary-btn">${esc(t(locale, "liveClaimSendOwnBtn"))}</a>`
                }
                ${
                  unclaimedCount > 0 && passkeyAvailable && !storedPasskey
                    ? `<button type="button" id="live-recover-passkey-btn" class="btn btn-sm hero-secondary-btn" ${state.busy ? "disabled" : ""}>
                         Recover Existing Passkey
                       </button>`
                    : ""
                }
                <button type="button" id="live-clear-inspected-btn" class="btn btn-sm hero-secondary-btn">
                  Open Another Link
                </button>
              </div>
              <p class="envelope-hero-foot">
                ${
                  inspected.nullifierSource === "worker"
                    ? `Verified against continuous durable nullifier snapshot #${inspected.nullifierSnapshotBlock} (${inspected.nullifierCount.toLocaleString()} BSC nullifiers) · 0 per-share queries sent.`
                    : "Worker offline — AnomaPay prover remains authoritative on-chain."
                }
              </p>
            </div>
          </section>`
        : ""
    }

    ${state.progress ? `<div class="notice notice-ok" role="status" aria-live="polite" style="margin-bottom:1rem;">${esc(state.progress)}</div>` : ""}
    ${state.error ? `<div class="notice notice-err" role="alert" style="margin-bottom:1rem;">${esc(state.error)}</div>` : ""}

    ${
      state.lastClaim
        ? `<section class="sheet sheet-accent" style="margin-bottom:1.5rem;" aria-labelledby="live-claim-done-heading">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
              <h2 id="live-claim-done-heading" style="margin:0;color:var(--emerald);">
                ${esc(t(locale, "liveClaimDoneTitle", { amount: formatUnits(state.lastClaim.netAmount, state.lastClaim.tokenDecimals), token: state.lastClaim.tokenSymbol }))}
              </h2>
              <span class="badge badge-hidden">${state.lastClaim.mode === "shielded" ? "$0.00 Shielded · 0 Recipient Addresses on BscScan" : "Gasless Unwrap Settled"}</span>
            </div>
            <p class="mono" style="margin:0.45rem 0 0.9rem;font-size:0.84rem;color:var(--ink-2);">
              Share #${state.lastClaim.shareIndex + 1} · Fee: ${esc(formatUnits(state.lastClaim.feeAmount, state.lastClaim.tokenDecimals))} ${esc(state.lastClaim.tokenSymbol)} · ${esc(state.lastClaim.recipientLabel)}${state.lastClaim.passkeyBacked ? " · Passkey PRF Backed" : ""}
            </p>

            <div class="btn-row" style="margin-bottom:1rem;">
              <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(state.lastClaim.txHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">${esc(t(locale, "liveViewBsc"))}</a>
              <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(state.lastClaim.txHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">${esc(t(locale, "liveViewGnoma"))}</a>
              <button type="button" id="download-selective-receipt-btn" class="btn btn-sm">${esc(t(locale, "liveClaimDownloadReceiptBtn"))}</button>
            </div>

            <div class="exit-trio">
              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "liveClaimExitKeep"))}</div>
                <p class="field-hint" style="margin:0.35rem 0 0.6rem;">
                  ${state.lastClaim.passkeyBacked ? "Derived in memory from your device Passkey (WebAuthn PRF); localStorage stores only non-secret credential ID & Pay Address (zero seed persisted)." : "Pre-saved in local browser storage before settlement. Download optional backup JSON below."}
                </p>
                ${
                  state.lastClaim.browserIdentityNoteJson
                    ? `<button type="button" id="download-browser-note-btn" class="btn btn-sm">${state.lastClaim.passkeyBacked ? "Download Public Note Metadata (No Seed)" : "Download Shielded Pocket Backup"}</button>`
                    : ""
                }
              </div>

              <div class="sheet-inset" style="border-left:3px solid var(--vermilion);">
                <div class="stat-label" style="color:var(--vermilion-deep);">${esc(t(locale, "liveClaimExitRegift"))}</div>
                ${
                  state.lastClaim.claimedIdentity
                    ? `<form id="live-regift-form" class="form-grid" style="gap:0.5rem;margin-top:0.45rem;" novalidate>
                        <div class="btn-row">
                          <button type="button" class="btn btn-sm regift-mode-btn ${state.regiftMode === "packet" ? "btn-primary" : ""}" data-rmode="packet">New Red Packet Link</button>
                          <button type="button" class="btn btn-sm regift-mode-btn ${state.regiftMode === "pay-address" ? "btn-primary" : ""}" data-rmode="pay-address">To Pay Address</button>
                        </div>
                        ${
                          state.regiftMode === "packet"
                            ? `<input id="regift-greeting-in" type="text" maxlength="100" value="${esc(state.regiftGreeting)}" placeholder="Greeting for next friend" />`
                            : `<input id="regift-payaddr-in" type="text" class="mono" value="${esc(state.regiftPayAddr)}" placeholder="Paste recipient AnomaPay Pay Address" />`
                        }
                        <button type="submit" class="btn btn-primary btn-sm" ${state.regiftBusy ? "disabled" : ""}>
                          ${state.regiftBusy ? "Relaying inside shielded pool…" : esc(t(locale, "liveClaimRegiftBtn"))}
                        </button>
                      </form>`
                    : `<p class="field-hint" style="margin:0.35rem 0 0;">Claimed directly to an external Pay Address or 0x wallet — open your wallet or Send Desk to gift again.</p>`
                }
                ${state.regiftError ? `<div class="notice notice-err" style="margin-top:0.5rem;">${esc(state.regiftError)}</div>` : ""}
                ${
                  state.lastRegift
                    ? `<div class="notice notice-ok" style="margin-top:0.55rem;font-size:0.82rem;">
                        <strong>In-Pool Relay Settled ($0.00 fee, 0 public unwrap)!</strong><br />
                        <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(state.lastRegift.txHash)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(state.lastRegift.txHash.slice(0, 14))}… ↗</a>
                        ${
                          state.lastRegift.shareUrl
                            ? `<div class="btn-row" style="margin-top:0.45rem;">
                                 <button type="button" id="copy-regift-link-btn" class="btn btn-primary btn-sm">Copy New Red Packet Link</button>
                                 <a href="https://t.me/share/url?url=${encodeURIComponent(state.lastRegift.shareUrl)}&text=${encodeURIComponent(`🧧 Passed along a private ${state.lastRegift.tokenSymbol} red packet!`)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Telegram ↗</a>
                               </div>`
                            : ""
                        }
                      </div>`
                    : ""
                }
              </div>

              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "liveClaimExitUnwrap"))}</div>
                <p class="field-hint" style="margin:0.35rem 0 0.6rem;">
                  Share your tamper-evident Selective-Disclosure Receipt for accounting without exposing any private key, or send your own packet next.
                </p>
                <a href="#/send" class="btn btn-sm">Send Another Red Packet →</a>
              </div>
            </div>
          </section>`
        : ""
    }

    ${
      !inspected || state.pendingPassphraseFragment
        ? `<section class="sheet sheet-accent" style="margin-bottom:1.25rem;" aria-labelledby="live-load-heading">
            <h2 id="live-load-heading">${esc(t(locale, "liveClaimInputLabel"))}</h2>
            <form id="live-load-form" class="form-grid" novalidate>
              <div class="field">
                <div class="inline-input-row">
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
                    ${
                      state.pendingPassphraseFragment === JUDGE_LIVE_PACKET.liveFragment
                        ? `<div class="notice notice-ok" role="status">
                             <strong>${esc(t(locale, "liveClaimJudgePacketTitle", { count: JUDGE_LIVE_PACKET.shareCount, amount: JUDGE_LIVE_PACKET.perShareDisplay }))}</strong><br />
                             ${esc(t(locale, "liveClaimJudgePacketBody"))}
                             ${
                               JUDGE_LIVE_PACKET.publicDemoCode
                                 ? `<div style="margin-top:0.45rem;font-size:0.84rem;">
                                      <strong>${esc(t(locale, "liveClaimJudgeDemoCodeLabel"))}:</strong>
                                      <code class="mono">${esc(JUDGE_LIVE_PACKET.publicDemoCode)}</code>
                                    </div>`
                                 : ""
                             }
                           </div>`
                        : ""
                    }
                    <div class="field">
                      <label for="live-unlock-pw">${esc(t(locale, "liveClaimUnlockLabel"))}</label>
                      <div class="inline-input-row">
                        <input id="live-unlock-pw" type="${state.revealPassphrase ? "text" : "password"}" autocomplete="current-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.passphraseInput)}" required />
                        <button type="button" id="live-toggle-unlock-pw" class="btn btn-sm" aria-pressed="${state.revealPassphrase}">${state.revealPassphrase ? "Hide" : "Show"}</button>
                      </div>
                    </div>
                    <div class="btn-row">
                      <button type="submit" class="btn btn-primary btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveClaimUnlockBtn"))}</button>
                      ${
                        state.pendingPassphraseFragment === JUDGE_LIVE_PACKET.liveFragment && JUDGE_LIVE_PACKET.publicDemoCode
                          ? `<button type="button" id="live-fill-judge-code-btn" class="btn btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveClaimFillDemoCodeBtn"))}</button>`
                          : ""
                      }
                    </div>
                  </form>`
                : ""
            }
          </section>`
        : ""
    }

    ${
      inspected
        ? `<details class="tech-drawer" style="margin-bottom:1.35rem;padding:0.9rem 1.15rem;" ${state.claimMode === "unwrap" ? "open" : ""}>
            <summary>${esc(t(locale, "liveClaimAdvancedSharesSummary"))} (${unclaimedCount}/${inspected.decoded.N})</summary>
            <div class="tech-drawer-body">
              <div class="desk-grid">
                <section aria-labelledby="live-shares-heading">
                  <h3 id="live-shares-heading">Shares (${unclaimedCount}/${inspected.decoded.N} Unclaimed · Total ${esc(formatUnits(inspected.decoded.total, tokDecimals))} ${esc(tokSymbol)})</h3>
                  <div class="form-grid" style="gap:0.55rem;">
                    ${inspected.shares
                      .map(
                        s => `<div class="sheet-inset" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.6rem;">
                          <div>
                            <strong class="mono num">Share #${s.index + 1}: ${esc(formatUnits(s.amount, tokDecimals))} ${esc(tokSymbol)}</strong>
                            <div class="field-hint mono">nf: ${esc(s.nullifier.slice(0, 12))}…${esc(s.nullifier.slice(-8))}</div>
                          </div>
                          ${
                            s.claimed
                              ? `<div style="display:flex;align-items:center;gap:0.45rem;">
                                   <span class="badge badge-neutral">Claimed (durable snapshot)</span>
                                   <button type="button" class="btn btn-sm live-claim-share-btn" data-idx="${s.index}" ${state.busy || (state.claimMode === "unwrap" && !evmValid) || (state.claimMode === "shielded" && payCheck !== null && !payCheck.ok) ? "disabled" : ""}>Try Claim Anyway</button>
                                 </div>`
                              : `<button type="button" class="btn btn-primary btn-sm live-claim-share-btn" data-idx="${s.index}" ${state.busy || (state.claimMode === "unwrap" && !evmValid) || (state.claimMode === "shielded" && payCheck !== null && !payCheck.ok) ? "disabled" : ""}>
                                  ${esc(t(locale, "liveClaimActionBtn", { index: s.index + 1, amount: formatUnits(s.amount, tokDecimals), token: tokSymbol }))}
                                </button>`
                          }
                        </div>`,
                      )
                      .join("")}
                  </div>
                </section>

                <section aria-labelledby="live-dest-heading">
                  <h3 id="live-dest-heading">Claim Destination &amp; Privacy Check</h3>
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
                              : ""
                          }
                        </div>`
                      : `<div class="notice notice-warn" style="margin-bottom:0.75rem;">${esc(t(locale, "liveClaimUnwrapWarn"))}</div>
                         <div class="btn-row" style="margin-bottom:0.75rem;">
                           <button type="button" id="live-suggest-delay-btn" class="btn btn-sm">${esc(t(locale, "liveDelayBtn"))}</button>
                           ${
                             state.suggestedDelaySec !== null
                               ? `<span class="badge badge-caution mono">Suggested wait: ${Math.floor(state.suggestedDelaySec / 60)}m ${state.suggestedDelaySec % 60}s before cash-out</span>`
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
              </div>
            </div>
          </details>`
        : ""
    }

    ${
      pendingRegifts.length > 0
        ? `<section class="sheet sheet-caution" style="margin-bottom:1.25rem;" aria-labelledby="pending-regift-heading">
            <h2 id="pending-regift-heading" style="margin-top:0;">Pending &amp; Saved Re-Gift Recovery (${pendingRegifts.length})</h2>
            <p class="field-hint" style="margin-top:0;">
              Every re-gift link seed and target note is saved locally BEFORE calling AnomaPay so timeouts or closed tabs can never lose funds.
            </p>
            ${state.regiftRecoveryNote ? `<div class="notice notice-ok" style="margin-bottom:0.65rem;">${esc(state.regiftRecoveryNote)}</div>` : ""}
            <div class="form-grid" style="gap:0.6rem;">
              ${pendingRegifts
                .map(
                  r => `<div class="sheet-inset" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;">
                    <div>
                      <strong class="mono">${esc(formatUnits(BigInt(r.amountUnits), r.tokenDecimals))} ${esc(r.tokenSymbol)}</strong> · <span class="badge badge-caution">${esc(r.status)}</span>
                      <div class="field-hint mono">${esc(r.recipientLabel)}${r.txHash ? ` · tx ${esc(r.txHash.slice(0, 12))}…` : r.requestId ? ` · req ${esc(r.requestId.slice(0, 12))}…` : ""}</div>
                    </div>
                    <div class="btn-row">
                      ${r.requestId && r.status !== "COMPLETED" ? `<button type="button" class="btn btn-sm check-regift-status-btn" data-rgid="${esc(r.id)}">Check Status</button>` : ""}
                      ${r.targetMode === "packet" ? `<button type="button" class="btn btn-primary btn-sm copy-recovered-regift-btn" data-rgid="${esc(r.id)}">Copy Reconstructed Link</button>` : ""}
                      <button type="button" class="btn btn-sm download-recovered-regift-btn" data-rgid="${esc(r.id)}">Download Backup</button>
                      <button type="button" class="btn btn-sm clear-recovered-regift-btn" data-rgid="${esc(r.id)}">Clear</button>
                    </div>
                  </div>`,
                )
                .join("")}
            </div>
          </section>`
        : ""
    }

    ${
      savedIdentities.length > 0
        ? `<section class="sheet" style="margin-bottom:1.25rem;" aria-labelledby="saved-id-heading">
            <h2 id="saved-id-heading">Saved Shielded Pockets (${savedIdentities.length})</h2>
            <p class="field-hint" style="margin-top:0;">Local pockets are backed up before every claim so network timeouts never orphan funds; Passkey pockets store only non-secret Pay Address &amp; note metadata (zero seed in localStorage).</p>
            <div class="btn-row">
              <button type="button" id="download-all-ids-btn" class="btn btn-sm">Download Saved Pockets (JSON)</button>
            </div>
          </section>`
        : ""
    }

    <details class="tech-drawer" style="margin-bottom:1.25rem;padding:0.9rem 1.15rem;" ${state.receiptVerifyResult || state.receiptVerifyBusy ? "open" : ""}>
      <summary>${esc(t(locale, "liveClaimVerifyReceiptSummary"))}</summary>
      <div class="tech-drawer-body">
        <p class="field-hint" style="margin:0 0 0.55rem;">
          Receipt v2 binds the claimed token &amp; exact wei amount directly to a BSC Mainnet <code>ActionExecuted</code> ARM note commitment + nullifier. Local SHA-256 format checks alone NEVER prove on-chain authenticity.
        </p>
        <div class="btn-row" style="margin-bottom:0.55rem;">
          ${MAINNET_NOTE_OPENINGS.slice(1).map(
            o => `<button type="button" class="btn btn-sm load-receipt-preset-btn" data-rid="${esc(o.id)}">Load ${esc(o.label.replace(/^Flow [^:]+:\s*/, ""))}</button>`,
          ).join("")}
          <button type="button" id="load-receipt-tamper-1wei-btn" class="btn btn-sm">Load +1 wei Tamper</button>
          <button type="button" id="load-receipt-forged-1m-btn" class="btn btn-sm">Load Forged 1,000,000 USDT</button>
        </div>
        <form id="verify-receipt-form" class="form-grid" style="gap:0.6rem;" novalidate>
          <textarea id="verify-receipt-json" rows="4" class="mono" placeholder='{"v":2,"kind":"shhongbao-selective-receipt",…}'>${esc(state.receiptVerifyInput)}</textarea>
          <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm" ${state.receiptVerifyBusy ? "disabled" : ""}>
              ${state.receiptVerifyBusy ? "Verifying against BSC Mainnet RPC…" : "Verify Cryptographically Against BSC Mainnet"}
            </button>
            <button type="button" id="verify-receipt-offline-btn" class="btn btn-sm" ${state.receiptVerifyBusy ? "disabled" : ""}>Offline Format Check Only</button>
          </div>
        </form>
        ${
          state.receiptVerifyResult
            ? `<div class="notice ${
                state.receiptVerifyResult.authenticOnChain
                  ? "notice-ok"
                  : state.receiptVerifyResult.verificationLevel === "offline-format-only"
                    ? "notice-caution"
                    : "notice-err"
              }" style="margin-top:0.65rem;font-size:0.83rem;">
                <strong>${
                  state.receiptVerifyResult.authenticOnChain
                    ? `✓ Cryptographically Verified on BSC Mainnet (Block #${state.receiptVerifyResult.blockNumber ?? "?"})`
                    : state.receiptVerifyResult.verificationLevel === "offline-format-only"
                      ? "⚠ Offline Format & Math Check Passed — NOT Verified Against BSC Mainnet (Click Verify Against BSC Mainnet)"
                      : "✕ Cryptographic Verification Failed (Forged, Tampered, or Unbacked)"
                }</strong>
                <ul style="margin:0.35rem 0 0;padding-left:1.15rem;">
                  ${state.receiptVerifyResult.checks.map(c => `<li>${c.pass ? "✓" : "✕"} <strong>${esc(c.name)}:</strong> ${esc(c.detail)}</li>`).join("")}
                </ul>
              </div>`
            : ""
        }
      </div>
    </details>

    <details class="tech-drawer" style="margin-bottom:1.25rem;padding:0.9rem 1.15rem;" ${state.galileoResult || state.galileoBusy || state.galileoError || state.galileoOptInConsent ? "open" : ""}>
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
              Used automatically on every <code>#v2.</code> / <code>#v2p.</code> link. Fetches the continuous durable snapshot from <code>GET /nullifiers</code> and checks locally.
            </p>
            <ul style="margin:0;padding-left:1.15rem;font-size:0.82rem;color:var(--ink-2);">
              <li><strong>Discovery key sent:</strong> Never (0 bytes).</li>
              <li><strong>Per-share query leak:</strong> None (<code>POST /nullifiers/check</code> returns <code>410 Gone</code>).</li>
            </ul>
          </article>

          <article class="sheet-inset">
            <div class="stat-label">${esc(t(locale, "liveInboxGalileoTitle"))}</div>
            <p style="margin:0.35rem 0 0.55rem;font-size:0.85rem;color:var(--ink-2);">
              Opt-in balance scanner via <code>${esc(LIVE_GALILEO_INDEXER_URL)}</code> (<code>GET /tags</code> with <code>x-discovery-key</code> + <code>401 → POST /add_key</code>).
            </p>
            <form id="galileo-scan-form" class="form-grid" style="gap:0.6rem;" novalidate>
              ${
                savedLocalSeedIdentities.length > 0
                  ? `<div class="btn-row">
                      ${savedLocalSeedIdentities
                        .slice(0, 3)
                        .map(
                          (id, idx) =>
                            `<button type="button" class="btn btn-sm use-saved-id-btn ${state.galileoSelectedSavedIdx === idx ? "btn-primary" : ""}" data-idx="${idx}">${state.galileoSelectedSavedIdx === idx ? "✓ " : ""}Use Local Pocket #${idx + 1} (${esc(id.payAddress.slice(0, 8))}…)</button>`,
                        )
                        .join("")}
                    </div>`
                  : ""
              }
              <div class="field">
                <label for="galileo-seed-in">Or Paste 64-Hex Identity Seed (scrubbed immediately on submit)</label>
                <div class="inline-input-row">
                  <input id="galileo-seed-in" type="${state.revealGalileoSeed ? "text" : "password"}" class="mono" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.galileoSeedInput)}" placeholder="${state.galileoSelectedSavedIdx !== null ? "Saved Pocket selected in memory" : "64-hex seed from pocket backup"}" />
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
                    Tags discovered: <strong>${state.galileoResult.discoveredEncryptedTags}</strong> · Decrypted: <strong>${state.galileoResult.decryptedNotes}</strong> · Unspent: <strong>${state.galileoResult.unspentNotes}</strong><br />
                    ${
                      state.galileoResult.balances.length > 0
                        ? state.galileoResult.balances
                            .map(b => `${esc(b.tokenSymbol)}: <strong>${esc(formatUnits(b.unspentAmountWei, b.tokenDecimals))}</strong> (${b.unspentNotes} note${b.unspentNotes > 1 ? "s" : ""})`)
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

    <details class="tech-drawer" style="padding:0.9rem 1.15rem;" ${state.lastReclaimNote ? "open" : ""}>
      <summary>${esc(t(locale, "liveReclaimHeading"))}</summary>
      <div class="tech-drawer-body">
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
      </div>
    </details>
  `;

  if (!state.anonymityLoaded && typeof fetch === "function") {
    state.anonymityLoaded = true;
    void fetchWorkerAnonymityStats(endpoints.workerUrl || DEFAULT_LIVE_WORKER_URL).then(snap => {
      state.anonymityStats = snap;
      onRerender();
    });
  }

  const resolvePasskeyIfEnabled = async (): Promise<
    { seedHex: string; payAddress: string; keyring: import("@anomaorg/anoma-app-sdk").UserKeyring } | "CANCELLED" | undefined
  > => {
    state.passkeyStatusNote = null;
    state.passkeyCancelledFallback = false;
    if (!state.usePasskeyPrf || state.payAddressInput.trim()) return undefined;
    const pk = await unlockOrCreatePasskeyIdentity();
    if (pk.ok) {
      state.passkeyStatusNote =
        pk.mode === "created"
          ? `Passkey PRF pocket created (${pk.payAddress.slice(0, 10)}…) — seed stays strictly in memory.`
          : `Passkey PRF pocket unlocked (${pk.payAddress.slice(0, 10)}…).`;
      return { seedHex: pk.seedHex, payAddress: pk.payAddress, keyring: pk.keyring };
    }
    if (pk.reason === "cancelled") {
      state.passkeyCancelledFallback = true;
      state.passkeyStatusNote = null;
      return "CANCELLED";
    }
    // Graceful automatic fallback to local shielded pocket when PRF is unsupported
    state.passkeyStatusNote = pk.message;
    return undefined;
  };

  const loadFragment = async (frag: string, passphrase?: string) => {
    state.busy = true;
    state.error = null;
    state.inspected = null;
    state.progress = "Decoding private link & checking durable BSC nullifier snapshot…";
    onRerender();
    try {
      const workerUrl = endpoints.workerUrl || DEFAULT_LIVE_WORKER_URL;
      state.inspected = await inspectLivePacket(frag, { ...(passphrase ? { passphrase } : {}), workerUrl });
      state.pendingPassphraseFragment = null;
      state.passphraseInput = "";
      state.revealPassphrase = false;
      state.linkInput = "";
      state.progress = null;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "PASSPHRASE_REQUIRED") {
        state.pendingPassphraseFragment = frag;
        state.linkInput = "";
        if (frag === JUDGE_LIVE_PACKET.liveFragment && JUDGE_LIVE_PACKET.publicDemoCode) {
          state.passphraseInput = JUDGE_LIVE_PACKET.publicDemoCode;
          state.revealPassphrase = true;
        } else {
          state.passphraseInput = "";
          state.revealPassphrase = false;
        }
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

  document.getElementById("claim-use-passkey")?.addEventListener("change", e => {
    state.usePasskeyPrf = (e.target as HTMLInputElement).checked;
    onRerender();
  });

  document.getElementById("live-clear-inspected-btn")?.addEventListener("click", () => {
    state.inspected = null;
    state.pendingPassphraseFragment = null;
    state.error = null;
    onRerender();
  });

  const runOneTapOpen = async (forceLocalPocket = false) => {
    if (!state.inspected || state.busy) return;
    if (forceLocalPocket) {
      state.usePasskeyPrf = false;
      state.passkeyCancelledFallback = false;
    }
    state.busy = true;
    state.error = null;
    state.lastRegift = null;
    state.progress = "Preparing zero-gas private claim…";
    onRerender();
    try {
      const passkeyIdentity = forceLocalPocket ? undefined : await resolvePasskeyIfEnabled();
      if (passkeyIdentity === "CANCELLED") {
        state.progress = null;
        return;
      }
      const res = await claimFirstAvailableLiveShare({
        packet: state.inspected,
        mode: "shielded",
        destination: state.payAddressInput.trim() || undefined,
        passkeyIdentity,
        backendUrl: endpoints.backendUrl,
        onProgress: p => {
          state.progress = p;
          onRerender();
        },
      });
      state.lastClaim = res;
      state.progress = null;
      announce(`Claimed ${formatUnits(res.netAmount, res.tokenDecimals)} ${res.tokenSymbol} privately on BSC Mainnet.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      state.error =
        msg === "ALL_SHARES_CLAIMED"
          ? "All shares in this red packet have just been claimed on BSC Mainnet."
          : formatLiveError(err);
      state.progress = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  };

  // 1-Tap Consumer Open Button (auto-picks unclaimed share, tries Passkey PRF with graceful fallback, retries collisions)
  document.getElementById("live-big-open-btn")?.addEventListener("click", () => {
    void runOneTapOpen(false);
  });
  document.getElementById("claim-fallback-local-btn")?.addEventListener("click", () => {
    void runOneTapOpen(true);
  });
  document.getElementById("live-recover-passkey-btn")?.addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    state.error = null;
    state.passkeyStatusNote = null;
    onRerender();
    try {
      const pk = await discoverExistingPasskeyIdentity();
      if (pk.ok) {
        state.usePasskeyPrf = true;
        state.passkeyCancelledFallback = false;
        state.passkeyStatusNote = `Recovered existing Passkey pocket (${pk.payAddress.slice(0, 10)}…). Ready to claim or scan.`;
      } else {
        state.passkeyStatusNote = pk.message;
      }
    } finally {
      state.busy = false;
      onRerender();
    }
  });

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
      state.error = "Expected a Live compact link starting with #v2. or #v2p. (for offline sandbox links, switch mode in Settings).";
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
  document.getElementById("live-fill-judge-code-btn")?.addEventListener("click", () => {
    if (!JUDGE_LIVE_PACKET.publicDemoCode) return;
    state.passphraseInput = JUDGE_LIVE_PACKET.publicDemoCode;
    state.revealPassphrase = true;
    state.error = null;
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
    announce(`Suggested random cash-out delay: ${Math.floor(state.suggestedDelaySec / 60)} minutes.`);
    onRerender();
  });

  // Re-Gift Relay form (100% shielded inside AnomaPay, $0.00 fee, 0 BNB gas)
  container.querySelectorAll<HTMLButtonElement>(".regift-mode-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const m = btn.dataset.rmode;
      if (m === "packet" || m === "pay-address") {
        state.regiftMode = m;
        onRerender();
      }
    });
  });
  document.getElementById("regift-greeting-in")?.addEventListener("input", e => {
    state.regiftGreeting = (e.target as HTMLInputElement).value;
  });
  document.getElementById("regift-payaddr-in")?.addEventListener("input", e => {
    state.regiftPayAddr = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-regift-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    const id = state.lastClaim?.claimedIdentity;
    if (!id || state.regiftBusy) return;
    state.regiftBusy = true;
    state.regiftError = null;
    state.progress = "Relaying your claimed balance inside AnomaPay ($0.00 fee)…";
    onRerender();
    try {
      state.lastRegift = await regiftShieldedNote({
        sourceSeedHex: id.seedHex,
        sourceResource: id.resource,
        token: id.token,
        targetMode: state.regiftMode,
        recipientPayAddress: state.regiftPayAddr,
        greeting: state.regiftGreeting,
        theme: state.inspected?.decoded.theme ?? "lunar",
        backendUrl: endpoints.backendUrl,
        onProgress: p => {
          state.progress = p;
          onRerender();
        },
      });
      state.progress = null;
      announce("In-pool shielded re-gift settled on BSC Mainnet!");
    } catch (err) {
      state.regiftError = formatLiveError(err);
      state.progress = null;
    } finally {
      state.regiftBusy = false;
      onRerender();
    }
  });
  document.getElementById("copy-regift-link-btn")?.addEventListener("click", async () => {
    if (state.lastRegift?.shareUrl) {
      await copyToClipboard(state.lastRegift.shareUrl);
      announce("Copied new re-gifted red packet link.");
    }
  });

  container.querySelectorAll<HTMLButtonElement>(".check-regift-status-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.rgid;
      const rec = pendingRegifts.find(r => r.id === id);
      if (!rec) return;
      state.regiftBusy = true;
      state.regiftRecoveryNote = "Checking live AnomaPay settlement status…";
      onRerender();
      try {
        const res = await pollPendingRegiftStatus(rec, { backendUrl: endpoints.backendUrl });
        if (res.state === "completed") {
          state.lastRegift = reconstructRegiftFromLock(res.record);
          state.regiftRecoveryNote = `Re-gift settled on BSC! Tx: ${res.txHash}`;
        } else if (res.state === "failed") {
          state.regiftRecoveryNote = `Re-gift failed on backend (${res.error ?? "unknown"}) — original pocket funds were not spent.`;
        } else {
          state.regiftRecoveryNote = `Re-gift is still ${res.state} on AnomaPay — keep this recovery entry and check again shortly.`;
        }
      } catch (err) {
        state.regiftRecoveryNote = formatLiveError(err);
      } finally {
        state.regiftBusy = false;
        onRerender();
      }
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".copy-recovered-regift-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const rec = pendingRegifts.find(r => r.id === btn.dataset.rgid);
      if (!rec) return;
      const rebuilt = reconstructRegiftFromLock(rec);
      if (rebuilt.shareUrl) {
        await copyToClipboard(rebuilt.shareUrl);
        state.regiftRecoveryNote = "Copied reconstructed re-gift link to clipboard.";
        announce("Copied reconstructed re-gift link.");
        onRerender();
      }
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".download-recovered-regift-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const rec = pendingRegifts.find(r => r.id === btn.dataset.rgid);
      if (!rec) return;
      triggerDownload(`shhongbao-regift-recovery-${rec.id}.json`, JSON.stringify(rec, null, 2));
      announce("Downloaded re-gift recovery backup JSON.");
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".clear-recovered-regift-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.rgid;
      if (!id) return;
      removePendingRegift(id);
      state.regiftRecoveryNote = "Cleared re-gift recovery entry.";
      onRerender();
    });
  });

  // Selective-Disclosure Receipt v2 Export, On-Chain Cryptographic Verifier & Tamper Demos
  document.getElementById("download-selective-receipt-btn")?.addEventListener("click", () => {
    if (!state.lastClaim?.selectiveReceiptJson) return;
    triggerDownload(`shhongbao-receipt-v2-${Date.now()}.json`, state.lastClaim.selectiveReceiptJson);
    announce("Downloaded cryptographic v2 selective-disclosure proof receipt.");
  });
  document.getElementById("verify-receipt-json")?.addEventListener("input", e => {
    state.receiptVerifyInput = (e.target as HTMLTextAreaElement).value;
  });
  const runReceiptOnChainVerify = async () => {
    if (state.receiptVerifyBusy) return;
    state.receiptVerifyBusy = true;
    state.receiptVerifyResult = null;
    onRerender();
    try {
      state.receiptVerifyResult = await verifySelectiveDisclosureReceiptOnChain(state.receiptVerifyInput);
      announce(
        state.receiptVerifyResult.authenticOnChain
          ? "Selective-disclosure receipt cryptographically verified on BSC Mainnet."
          : "Selective-disclosure receipt failed BSC Mainnet verification.",
      );
    } catch (err) {
      state.receiptVerifyResult = {
        valid: false,
        authenticOnChain: false,
        verificationLevel: "failed",
        checks: [{ name: "onChainRpcFetch", pass: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    } finally {
      state.receiptVerifyBusy = false;
      onRerender();
    }
  };
  document.getElementById("verify-receipt-form")?.addEventListener("submit", e => {
    e.preventDefault();
    void runReceiptOnChainVerify();
  });
  document.getElementById("verify-receipt-offline-btn")?.addEventListener("click", () => {
    state.receiptVerifyResult = verifySelectiveDisclosureReceiptOffline(state.receiptVerifyInput);
    onRerender();
  });
  container.querySelectorAll<HTMLButtonElement>(".load-receipt-preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const entry = MAINNET_NOTE_OPENINGS.find(o => o.id === btn.dataset.rid);
      if (entry) {
        state.receiptVerifyInput = JSON.stringify(entry.receipt, null, 2);
        state.receiptVerifyResult = null;
        onRerender();
      }
    });
  });
  document.getElementById("load-receipt-tamper-1wei-btn")?.addEventListener("click", () => {
    const entry = MAINNET_NOTE_OPENINGS[1] ?? MAINNET_NOTE_OPENINGS[0];
    if (entry) {
      state.receiptVerifyInput = JSON.stringify(JSON.parse(buildDemoOpeningPayload(entry, "plus-1-wei")), null, 2);
      state.receiptVerifyResult = null;
      onRerender();
    }
  });
  document.getElementById("load-receipt-forged-1m-btn")?.addEventListener("click", () => {
    const entry = MAINNET_NOTE_OPENINGS[1] ?? MAINNET_NOTE_OPENINGS[0];
    if (entry) {
      state.receiptVerifyInput = JSON.stringify(JSON.parse(buildDemoOpeningPayload(entry, "forged-1m")), null, 2);
      state.receiptVerifyResult = null;
      onRerender();
    }
  });

  container.querySelectorAll<HTMLButtonElement>(".use-saved-id-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number.parseInt(btn.dataset.idx ?? "-1", 10);
      if (savedLocalSeedIdentities[idx]) {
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
        ? (savedLocalSeedIdentities[state.galileoSelectedSavedIdx]?.seedHex ?? "")
        : state.galileoSeedInput;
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
      state.lastRegift = null;
      state.progress = `Claiming share #${idx + 1}…`;
      onRerender();
      try {
        const passkeyIdentity = state.claimMode === "shielded" ? await resolvePasskeyIfEnabled() : undefined;
        if (passkeyIdentity === "CANCELLED") {
          state.progress = null;
          return;
        }
        const res = await claimLiveShare({
          packet: state.inspected,
          shareIndex: idx,
          mode: state.claimMode,
          destination: state.claimMode === "shielded" ? state.payAddressInput : state.evmAddressInput,
          passkeyIdentity,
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
      state.lastReclaimNote = `Reclaimed ${r.reclaimed} share(s) (${formatUnits(r.totalNetUnits, r.tokenDecimals)} ${r.tokenSymbol} net; ${r.skippedClaimed} skipped claimed; ${r.failed} failed). Tx: ${r.txHashes.join(", ") || "none"}`;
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
