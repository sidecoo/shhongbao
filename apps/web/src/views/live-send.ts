import {
  ANONYMITY_SET_SNAPSHOT,
  HISTORICAL_BSC_FORWARDER_SNAPSHOT,
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  LIVE_MAX_SHARES,
  LIVE_MIN_SHARE_UNITS,
  LIVE_RANDOM_QUANTUM,
  MAX_LIVE_PACKET_UNITS,
  buildFallbackAnonymitySnapshot,
  encryptLiveRecoveryPack,
  evaluateAmountKAnonymity,
  formatUnits,
  parseUnits,
  type AnonymityStatsSnapshot,
  type SplitMode,
} from "@anomapay/core";
import { t, type Locale } from "../i18n/index.js";
import {
  bindSampleHeroEvents,
  createInitialSampleHeroState,
  renderSampleHeroHtml,
  type SampleHeroState,
} from "./sample-hero.js";
import {
  DEFAULT_LIVE_WORKER_URL,
  abortLivePendingRootToWallet,
  buildEmergencyRecoveryJson,
  conservativeSplitFeeBufferWei,
  executeLiveSend,
  executeStep2Split,
  fetchVerifiedLiveConfig,
  fetchWorkerAnonymityStats,
  formatLiveError,
  reconstructResultFromLock,
  type LiveSendResult,
} from "../live/live-engine.js";
import {
  exportRedPacketCardPng,
  randomVisualSealNonce,
  renderOfflineRedPacketSvg,
  triggerDataUrlDownload,
} from "../live/share-card.js";
import { clearLiveLock, evaluateLiveLock, loadLiveLock, saveLiveLock, type LivePendingRecord } from "../live/lock.js";
import {
  checkPermit2NonceUsedRpc,
  connectWalletAccount,
  discoverWallets,
  ensureBscChain,
  readTokenBalance,
  type DiscoveredWallet,
} from "../live/wallet.js";
import { announce, copyToClipboard, esc, triggerDownload } from "../ui-helpers.js";
import { TransferLogic, initSdk } from "@anomaorg/anoma-app-sdk";

export interface LiveSendState {
  wallets: DiscoveredWallet[];
  walletsScanned: boolean;
  selectedWalletId: string | null;
  connectedAddress: `0x${string}` | null;
  tokenSymbol: "USDT" | "USDC";
  tokenBalance: bigint | null;
  mode: SplitMode;
  totalInput: string;
  count: number;
  minInput: string;
  pad: boolean;
  message: string;
  passphrase: string;
  revealPassphrase: boolean;
  busy: boolean;
  progressStage: string | null;
  progressDetail: string | null;
  error: string | null;
  lockStatusNote: string | null;
  lastResult: LiveSendResult | null;
  revealShareLink: boolean;
  anonymityStats: AnonymityStatsSnapshot;
  anonymityLoaded: boolean;
  anonymityLoading: boolean;
  cardVisualNonce: string;
  cardExportError: string | null;
  sampleHero: SampleHeroState;
  backupPassphrase: string;
  backupExportError: string | null;
}

export function createInitialLiveSendState(): LiveSendState {
  return {
    wallets: [],
    walletsScanned: false,
    selectedWalletId: null,
    connectedAddress: null,
    tokenSymbol: "USDT",
    tokenBalance: null,
    mode: "equal",
    totalInput: "1.00",
    count: 4,
    minInput: "0.05",
    pad: true,
    message: "Happy Year of the Horse — Shhongbao Live",
    passphrase: "",
    revealPassphrase: false,
    busy: false,
    progressStage: null,
    progressDetail: null,
    error: null,
    lockStatusNote: null,
    lastResult: null,
    revealShareLink: false,
    anonymityStats: buildFallbackAnonymitySnapshot(),
    anonymityLoaded: false,
    anonymityLoading: false,
    cardVisualNonce: randomVisualSealNonce(),
    cardExportError: null,
    sampleHero: createInitialSampleHeroState(),
    backupPassphrase: "",
    backupExportError: null,
  };
}

function isNonRoundAmount(units: bigint): boolean {
  const one = 10n ** 18n;
  return units % one !== 0n;
}

function buildInviteCardText(res: LiveSendResult): string {
  const pwLine = res.passphraseProtected ? "\nPassphrase required (ask sender out-of-band)." : "";
  return `🧧 Shhongbao Private Red Packet (AnomaPay · BSC)\n${res.amounts.length} shielded share${res.amounts.length > 1 ? "s" : ""} ready to claim with zero BNB gas.${pwLine}\nOpen: ${res.shareUrl}`;
}

export function renderLiveSendView(
  container: HTMLElement,
  state: LiveSendState,
  locale: Locale,
  backendUrl: string,
  onOpenClaim: (fragment: string) => void,
  onRerender: () => void,
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
): void {
  const pendingLock: LivePendingRecord | null = loadLiveLock();
  const totalUnits = parseUnits(state.totalInput, LIVE_DECIMALS);
  const minUnits = parseUnits(state.minInput, LIVE_DECIMALS);
  const splitBuffer = conservativeSplitFeeBufferWei(state.count, state.pad);
  const wrapAmount = totalUnits !== undefined ? totalUnits + splitBuffer : undefined;
  const kAssessment =
    totalUnits !== undefined && totalUnits > 0n
      ? evaluateAmountKAnonymity(totalUnits, state.tokenSymbol, state.anonymityStats)
      : null;
  const previewCardSvg = renderOfflineRedPacketSvg({
    greeting: state.message,
    tokenSymbol: state.lastResult ? state.lastResult.tokenSymbol : state.tokenSymbol,
    shareCount: state.lastResult ? state.lastResult.amounts.length : Math.max(1, state.count),
    passphraseProtected: state.lastResult ? state.lastResult.passphraseProtected : Boolean(state.passphrase.trim()),
    visualNonce: state.cardVisualNonce,
  });
  const isLiveRadarHealthy = state.anonymityStats.source === "live-rpc" && !state.anonymityStats.degraded;
  const maxBucketK = Math.max(1, ...state.anonymityStats.buckets.map(b => b.k));

  let formError: string | null = null;
  if (totalUnits === undefined || totalUnits <= 0n) {
    formError = "Enter a valid positive amount (up to 18 decimals).";
  } else if (totalUnits % LIVE_RANDOM_QUANTUM !== 0n) {
    formError = `Live amounts must be multiples of 0.01 ${state.tokenSymbol} to prevent 18-decimal uniqueness fingerprinting.`;
  } else if (minUnits === undefined || minUnits < LIVE_MIN_SHARE_UNITS) {
    formError = `Minimum share floor must be at least ${formatUnits(LIVE_MIN_SHARE_UNITS, LIVE_DECIMALS)} ${state.tokenSymbol}.`;
  } else if (minUnits % LIVE_RANDOM_QUANTUM !== 0n) {
    formError = `Minimum share floor must be a multiple of 0.01 ${state.tokenSymbol}.`;
  } else if (state.count < 1 || state.count > LIVE_MAX_SHARES) {
    formError = `Share count must be between 1 and ${LIVE_MAX_SHARES}.`;
  } else if (totalUnits < BigInt(state.count) * minUnits) {
    formError = `Total must be at least ${state.count} × ${formatUnits(minUnits, LIVE_DECIMALS)} = ${formatUnits(BigInt(state.count) * minUnits, LIVE_DECIMALS)} ${state.tokenSymbol}.`;
  } else if (wrapAmount && wrapAmount > MAX_LIVE_PACKET_UNITS) {
    formError = `Live Beta cap is ${formatUnits(MAX_LIVE_PACKET_UNITS, LIVE_DECIMALS)} ${state.tokenSymbol} (including fee buffer).`;
  } else if (new TextEncoder().encode(state.message.trim()).length > 120) {
    formError = "Greeting exceeds 120 UTF-8 bytes for compact URL #fragment.";
  }

  const activeWallet = state.wallets.find(w => w.id === state.selectedWalletId) ?? state.wallets[0] ?? null;

  container.innerHTML = `
    ${renderSampleHeroHtml(state.sampleHero, locale, state.anonymityStats)}

    <header id="live-send-desk" class="page-header" style="margin-top:0.5rem;">
      <div>
        <p class="eyebrow">${esc(t(locale, "liveEyebrow"))}</p>
        <h2 id="page-heading" tabindex="-1" style="margin:0;font-size:1.55rem;">${esc(t(locale, "liveHeading"))}</h2>
        <p class="page-lead">${esc(t(locale, "liveLead"))}</p>
      </div>
      <div class="stat-card" style="min-width: 245px;">
        <div class="stat-label">${esc(t(locale, "liveWalletTitle"))}</div>
        ${
          state.connectedAddress
            ? `<div class="mono" style="font-weight:700;font-size:0.95rem;">${esc(state.connectedAddress.slice(0, 8))}…${esc(state.connectedAddress.slice(-6))}</div>
               <div class="stat-note num">${state.tokenBalance !== null ? `${esc(formatUnits(state.tokenBalance, LIVE_DECIMALS))} ${esc(state.tokenSymbol)}` : "Reading BSC balance…"} · Chain 56</div>`
            : `<div class="stat-note" style="margin-top:0.25rem;">${state.wallets.length > 0 ? `${state.wallets.length} wallet(s) detected` : "Click Connect to scan EIP-6963 wallets"}</div>
               <button type="button" id="live-connect-btn" class="btn btn-primary btn-sm" style="margin-top:0.55rem;" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveConnectBtn"))}</button>`
        }
      </div>
    </header>

    ${
      pendingLock && pendingLock.phase !== "DRAFT" && pendingLock.phase !== "SPLIT_SETTLED"
        ? `<section class="sheet sheet-caution" style="margin-bottom:1.25rem;" aria-labelledby="lock-heading">
            <h2 id="lock-heading" style="margin:0 0 0.4rem;">${esc(t(locale, "livePendingTitle"))}</h2>
            <p style="margin:0 0 0.65rem;font-size:0.88rem;color:var(--ink-2);">
              Phase: <strong class="mono">${esc(pendingLock.phase)}</strong> · Wallet <code class="mono">${esc(pendingLock.wallet.slice(0, 10))}…</code> · Amount <strong class="mono">${esc(formatUnits(BigInt(pendingLock.wrapAmountWei), LIVE_DECIMALS))} ${esc(pendingLock.tokenSymbol)}</strong> · ${pendingLock.amounts.length} share(s)${pendingLock.hasPassphrase ? " · Passphrase-protected (#v2p.)" : ""}.
            </p>
            ${
              pendingLock.hasPassphrase && pendingLock.phase !== "READY_TO_BACKUP"
                ? `<div class="field" style="margin-bottom:0.65rem;max-width:420px;">
                    <label for="live-lock-passphrase">Original Passphrase (required to resume/reconstruct #v2p. packet)</label>
                    <input id="live-lock-passphrase" type="password" autocomplete="current-password" value="${esc(state.passphrase)}" placeholder="Enter the passphrase used when creating this packet" />
                  </div>`
                : ""
            }
            ${state.lockStatusNote ? `<div class="notice notice-ok" style="margin-bottom:0.65rem;">${esc(state.lockStatusNote)}</div>` : ""}
            <div class="btn-row">
              ${
                pendingLock.phase !== "READY_TO_BACKUP"
                  ? `<button type="button" id="live-check-lock-btn" class="btn btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveCheckLockBtn"))}</button>`
                  : ""
              }
              <button type="button" id="live-export-lock-rec-btn" class="btn btn-sm">Export Emergency Recovery Pack</button>
              ${
                pendingLock.phase === "READY_TO_BACKUP"
                  ? `<button type="button" id="live-restore-link-btn" class="btn btn-sm">Restore Link &amp; Pack</button>
                     <button type="button" id="live-confirm-backup-btn" class="btn btn-primary btn-sm">I've Saved Link &amp; Recovery Pack (Clear Lock)</button>`
                  : ""
              }
              ${
                pendingLock.amounts.length === 1 && pendingLock.phase === "WRAP_SETTLED"
                  ? `<button type="button" id="live-finalize-n1-btn" class="btn btn-primary btn-sm" ${state.busy ? "disabled" : ""}>Recover Share Link &amp; Pack</button>`
                  : ""
              }
              ${
                pendingLock.amounts.length > 1 && (pendingLock.phase === "WRAP_SETTLED" || pendingLock.phase === "SPLIT_SUBMITTED")
                  ? `<button type="button" id="live-resume-split-btn" class="btn btn-primary btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveResumeSplitBtn"))}</button>`
                  : ""
              }
              ${
                pendingLock.amounts.length > 1 && (pendingLock.phase === "WRAP_SETTLED" || pendingLock.phase === "SPLIT_SUBMITTED")
                  ? `<button type="button" id="live-abort-root-btn" class="btn btn-ink btn-sm" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveAbortRootBtn"))}</button>`
                  : ""
              }
            </div>
          </section>`
        : ""
    }

    <div class="desk-grid">
      <section class="sheet sheet-accent" aria-labelledby="live-form-heading">
        <h2 id="live-form-heading">Live BSC Packet Setup</h2>

        ${
          state.wallets.length > 1 && !state.connectedAddress
            ? `<div class="field" style="margin-bottom:0.9rem;">
                <label>Select EIP-6963 Wallet</label>
                <div class="btn-row">
                  ${state.wallets
                    .map(
                      w => `<button type="button" class="btn btn-sm pick-wallet-btn ${w.id === activeWallet?.id ? "btn-primary" : ""}" data-wid="${esc(w.id)}">
                        ${w.icon ? `<img src="${esc(w.icon)}" alt="" width="16" height="16" style="vertical-align:middle;margin-right:4px;" />` : ""}${esc(w.name)}
                      </button>`,
                    )
                    .join("")}
                </div>
              </div>`
            : ""
        }

        <form id="live-send-form" class="form-grid" novalidate>
          <div class="form-row">
            <div class="field">
              <label for="live-token">${esc(t(locale, "liveTokenLabel"))}</label>
              <select id="live-token" name="token">
                <option value="USDT" ${state.tokenSymbol === "USDT" ? "selected" : ""}>USDT (BSC · 0x55d3…7955)</option>
                <option value="USDC" ${state.tokenSymbol === "USDC" ? "selected" : ""}>USDC (BSC · 0x8ac7…580d)</option>
              </select>
            </div>
            <div class="field">
              <label for="live-mode">Split Mode</label>
              <select id="live-mode" name="mode">
                <option value="equal" ${state.mode === "equal" ? "selected" : ""}>Equal Split (Best Privacy)</option>
                <option value="random" ${state.mode === "random" ? "selected" : ""}>Lucky Draw (0.01 Quantized Random)</option>
              </select>
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="live-total">${esc(t(locale, "liveTotalLabel"))} (${esc(state.tokenSymbol)})</label>
              <input id="live-total" name="total" type="text" inputmode="decimal" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.totalInput)}" required />
              <div class="btn-row" style="margin-top:0.35rem;">
                ${["0.50", "1.00", "5.00", "10.00"]
                  .map(p => `<button type="button" class="btn btn-sm preset-amt-btn" data-amt="${p}">${p}</button>`)
                  .join("")}
              </div>
            </div>
            <div class="field">
              <label for="live-count">${esc(t(locale, "liveCountLabel"))}</label>
              <input id="live-count" name="count" type="number" min="1" max="${LIVE_MAX_SHARES}" step="1" value="${esc(state.count)}" required />
              <span class="field-hint">${state.count === 1 ? "N=1 settles in 1 tx ($0 AnomaPay fee)" : `N=${state.count} uses 2-step Wrap ($0) → Split (~${esc(formatUnits(splitBuffer, LIVE_DECIMALS))} buffer)`}</span>
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="live-min">${esc(t(locale, "liveMinLabel"))} (${esc(state.tokenSymbol)})</label>
              <input id="live-min" name="min" type="text" inputmode="decimal" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.minInput)}" required />
            </div>
            <div class="field">
              <label for="live-msg">${esc(t(locale, "liveMsgLabel"))}</label>
              <input id="live-msg" name="message" type="text" maxlength="100" value="${esc(state.message)}" />
            </div>
          </div>

          <div class="field">
            <label for="live-passphrase">${esc(t(locale, "livePassphraseLabel"))}</label>
            <div style="display:flex;gap:0.5rem;align-items:center;">
              <input id="live-passphrase" name="passphrase" type="${state.revealPassphrase ? "text" : "password"}" autocomplete="new-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.passphrase)}" placeholder="Leave blank for direct bearer #v2. link" />
              <button type="button" id="toggle-live-pw" class="btn btn-sm" aria-pressed="${state.revealPassphrase}">${state.revealPassphrase ? "Hide" : "Show"}</button>
            </div>
            <span class="field-hint">${esc(t(locale, "livePassphraseHint"))}</span>
          </div>

          <label class="checkbox-row" for="live-pad">
            <input id="live-pad" type="checkbox" ${state.pad ? "checked" : ""} />
            <span>
              <strong>${esc(t(locale, "livePadLabel"))}</strong><br />
              <span class="field-hint">${esc(t(locale, "livePadHint"))}</span>
            </span>
          </label>

          ${formError ? `<div class="notice notice-err" role="alert">${esc(formError)}</div>` : ""}
          ${state.error ? `<div class="notice notice-err" role="alert">${esc(state.error)}</div>` : ""}
          ${
            state.progressStage
              ? `<div class="notice notice-ok" role="status" aria-live="polite">
                  <strong>${esc(state.progressStage)}</strong>${state.progressDetail ? `<br /><span class="field-hint">${esc(state.progressDetail)}</span>` : ""}
                </div>`
              : ""
          }

          <div class="btn-row">
            <button type="submit" class="btn btn-primary" ${state.busy || Boolean(formError) || !state.connectedAddress ? "disabled" : ""}>
              ${esc(
                t(locale, "liveSubmitBtn", {
                  amount: wrapAmount !== undefined ? formatUnits(wrapAmount, LIVE_DECIMALS) : state.totalInput,
                  token: state.tokenSymbol,
                }),
              )}
            </button>
          </div>
        </form>
      </section>

      <aside class="sheet" aria-labelledby="edge-advisor-heading">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.55rem;">
          <h2 id="edge-advisor-heading" style="margin:0;">${esc(t(locale, "liveRadarTitle"))}</h2>
          <button type="button" id="live-refresh-radar-btn" class="btn btn-sm" ${state.anonymityLoading ? "disabled" : ""}>${state.anonymityLoading ? "Syncing…" : esc(t(locale, "liveRadarRefresh"))}</button>
        </div>

        <div class="sheet-inset" style="margin-bottom:0.85rem;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;flex-wrap:wrap;">
            <span class="stat-label">Forwarder Denomination Histogram (Address-Free)</span>
            <span class="badge ${isLiveRadarHealthy ? "badge-hidden" : "badge-caution"}">
              ${
                isLiveRadarHealthy
                  ? state.anonymityStats.historicalBaselineToBlock
                    ? `Historical + Live Delta · #${state.anonymityStats.toBlock} (${state.anonymityStats.totalEvents} txs)`
                    : `Live Worker · #${state.anonymityStats.toBlock}`
                  : "Live Delta Offline (Fail-Closed)"
              }
            </span>
          </div>
          ${
            kAssessment
              ? `<div class="notice ${kAssessment.risk === "good" ? "notice-ok" : kAssessment.risk === "medium" || kAssessment.risk === "unknown" ? "notice-caution" : "notice-warn"}" style="margin:0.55rem 0;">
                  <strong>${esc(kAssessment.headline)}</strong><br />
                  <span style="font-size:0.82rem;">${esc(kAssessment.guidance)}</span>
                </div>`
              : ""
          }
          ${
            isLiveRadarHealthy
              ? `<div style="display:grid;gap:0.35rem;margin:0.55rem 0;">
                  ${state.anonymityStats.buckets
                    .map(b => {
                      const pct = b.k > 0 ? Math.max(8, Math.round((b.k / maxBucketK) * 100)) : 0;
                      const isCrowded = b.bucket === state.anonymityStats.mostCrowdedBucket && b.k > 0;
                      const isMatched = kAssessment?.matchedBucket === b.bucket;
                      return `<div style="display:grid;grid-template-columns:56px 1fr 78px;align-items:center;gap:0.45rem;font-size:0.8rem;">
                        <button type="button" class="btn btn-sm pick-bucket-btn ${isMatched ? "btn-primary" : ""}" data-amt="${esc(b.bucket)}" style="padding:0.15rem 0.35rem;font-size:0.75rem;">${esc(b.bucket)}</button>
                        <div style="height:10px;background:var(--rule);border-radius:99px;overflow:hidden;">
                          <div style="width:${pct}%;height:100%;background:${isCrowded ? "var(--emerald)" : isMatched ? "var(--vermilion)" : "var(--ink-2)"};"></div>
                        </div>
                        <span class="mono num" style="text-align:right;font-weight:${isCrowded ? "700" : "400"};">k=${b.k} (${b.wrapCount}w/${b.unwrapCount}u)</span>
                      </div>`;
                    })
                    .join("")}
                </div>`
              : `<p class="field-hint" style="margin:0.45rem 0;">Live incremental RPC delta is unavailable right now (fail-closed — zero fabricated live scores). Verified BSC Forwarder history (${HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalEvents} transfers, ${HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct.toFixed(0)}% unique-amount k=1 exits) favors standard 1.00 / 2.00 / 5.00 buckets.</p>`
          }
          ${
            isLiveRadarHealthy && state.anonymityStats.mostCrowdedBucket && state.anonymityStats.mostCrowdedK > 0
              ? `<div class="btn-row" style="margin-top:0.55rem;">
                  <button type="button" id="live-apply-crowded-btn" class="btn btn-primary btn-sm" data-amt="${esc(state.anonymityStats.mostCrowdedBucket)}">
                    ${esc(
                      t(locale, "liveRadarApplyCrowded", {
                        bucket: state.anonymityStats.mostCrowdedBucket,
                        token: state.tokenSymbol,
                        k: state.anonymityStats.mostCrowdedK,
                      }),
                    )}
                  </button>
                </div>`
              : ""
          }
          <p class="field-hint" style="margin:0.45rem 0 0;">
            ${
              state.anonymityStats.historicalBaselineToBlock
                ? `Merged verified BSC Forwarder history (196 transfers through #${state.anonymityStats.historicalBaselineToBlock}; ${state.anonymityStats.uniqueUnwrapK1Pct ?? HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct}% of unwraps stand alone at k=1) + live RPC delta (+${state.anonymityStats.liveDeltaEvents ?? 0}). Zero user addresses.`
                : `Source: Worker GET /anonymity-stats (${state.anonymityStats.windowBlocks}-block BSC Forwarder window · 0 user addresses · 0 third-party explorer leaks).`
            }
          </p>
        </div>

        <div class="notice notice-warn" style="margin-bottom:0.85rem;">
          ${esc(t(locale, "liveEdgePermit2"))}
        </div>
        ${
          totalUnits !== undefined && isNonRoundAmount(totalUnits)
            ? `<div class="notice notice-caution" style="margin-bottom:0.85rem;">
                ${esc(
                  t(locale, "liveEdgeNonRound", {
                    total: formatUnits(totalUnits, LIVE_DECIMALS),
                    token: state.tokenSymbol,
                    txs: ANONYMITY_SET_SNAPSHOT.totalProtocolTxs,
                    tags: ANONYMITY_SET_SNAPSHOT.totalShieldedTags,
                  }),
                )}
              </div>`
            : ""
        }
        <details class="tech-drawer">
          <summary>${esc(t(locale, "liveGuardsSummary"))}</summary>
          <div class="tech-drawer-body">
            <ul style="margin:0;padding-left:1.15rem;font-size:0.83rem;color:var(--ink-2);">
              <li>ProtocolAdapter v2.0.2 <code>paused()</code> &amp; <code>riscZeroVerifierPaused()</code> checked twice.</li>
              <li>3-way <code>decimals === 18</code> check (pins vs backend vs BSC RPC).</li>
              <li>Independent <code>labelRef</code> &amp; <code>valueRef</code> recomputed without SDK.</li>
              <li>Exact-amount Permit2 approval (never unlimited) + <code>nonceBitmap</code> lock.</li>
            </ul>
          </div>
        </details>
      </aside>
    </div>

    <details class="tech-drawer" style="margin-top:1.25rem;padding:0.85rem 1.1rem;">
      <summary>${esc(t(locale, "liveCardSummary"))}</summary>
      <div class="tech-drawer-body">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.65rem;">
          <p class="field-hint" style="margin:0;">${esc(t(locale, "liveCardNote"))}</p>
          <span class="badge badge-hidden">0 External Requests · 0 Telegram IDs</span>
        </div>
        <div style="border:1px solid var(--rule);border-radius:12px;overflow:hidden;max-width:640px;margin-bottom:0.85rem;background:#8B1510;">
          <img alt="Offline Shhongbao Red Packet Card Preview" src="data:image/svg+xml;charset=utf-8,${encodeURIComponent(previewCardSvg)}" style="display:block;width:100%;height:auto;" />
        </div>
        ${state.cardExportError ? `<div class="notice notice-err" style="margin-bottom:0.65rem;">${esc(state.cardExportError)}</div>` : ""}
        <div class="btn-row">
          <button type="button" id="live-randomize-seal-btn" class="btn btn-sm">Randomize Decorative Seal</button>
          <button type="button" id="live-download-card-svg-btn" class="btn btn-sm">${esc(t(locale, "liveCardDownloadSvg"))}</button>
          <button type="button" id="live-download-card-png-btn" class="btn btn-primary btn-sm">${esc(t(locale, "liveCardDownloadPng"))}</button>
        </div>
      </div>
    </details>

    ${
      state.lastResult
        ? `<section class="sheet sheet-accent" style="margin-top:1.5rem;" aria-labelledby="live-result-heading">
            <h2 id="live-result-heading">Sealed Live BSC Red Packet</h2>
            <p class="field-hint" style="margin-top:0;">
              Settled on BNB Smart Chain · ${state.lastResult.amounts.length} share(s) · Total ${esc(formatUnits(state.lastResult.totalUnits, LIVE_DECIMALS))} ${esc(state.lastResult.tokenSymbol)} · Fee paid ${esc(formatUnits(state.lastResult.feePaidUnits, LIVE_DECIMALS))} ${esc(state.lastResult.tokenSymbol)}${state.lastResult.passphraseProtected ? " · Passphrase-protected (#v2p.)" : " · Direct compact (#v2.)"}.
            </p>
            <div class="sheet-inset" style="margin-bottom:0.85rem;">
              <div class="stat-label">Compact Zero-Backend Share Link (${state.lastResult.compactFragment.length} chars)</div>
              <p class="mono" style="word-break:break-all;margin:0.35rem 0 0;font-size:0.82rem;">
                ${state.revealShareLink ? esc(state.lastResult.shareUrl) : `${esc(state.lastResult.shareUrl.split("#")[0] ?? "")}#/c#${esc(state.lastResult.compactFragment.slice(0, 12))}•••••••••• (masked — use Copy)`}
              </p>
            </div>
            <div class="field" style="max-width:440px;margin-bottom:0.75rem;">
              <label for="live-backup-pw">${esc(t(locale, "liveBackupPwLabel"))}</label>
              <input id="live-backup-pw" type="password" autocomplete="new-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.backupPassphrase)}" placeholder="${esc(t(locale, "liveBackupPwPlaceholder"))}" />
              ${state.backupExportError ? `<div class="notice notice-err" style="margin-top:0.35rem;">${esc(state.backupExportError)}</div>` : ""}
            </div>
            <div class="btn-row" style="margin-bottom:0.85rem;">
              <button type="button" id="live-copy-link-btn" class="btn btn-primary btn-sm">${esc(t(locale, "liveCopyLinkBtn"))}</button>
              <button type="button" id="live-copy-card-btn" class="btn btn-sm">${esc(t(locale, "liveCopyCardBtn"))}</button>
              <button type="button" id="live-toggle-reveal-btn" class="btn btn-sm" aria-pressed="${state.revealShareLink}">${state.revealShareLink ? "Mask Link" : "Reveal Link"}</button>
              <button type="button" id="live-download-rec-btn" class="btn btn-ink btn-sm">
                ${esc(state.backupPassphrase.trim().length > 0 ? t(locale, "liveDownloadEncBtn") : t(locale, "liveDownloadRecBtn"))}
              </button>
              <button type="button" id="live-open-claim-btn" class="btn btn-sm">Open in Claim Desk →</button>
            </div>
            <div class="btn-row">
              ${
                state.lastResult.step1TxHash
                  ? `<a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(state.lastResult.step1TxHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Wrap ${esc(t(locale, "liveViewBsc"))}</a>
                     <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(state.lastResult.step1TxHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Wrap ${esc(t(locale, "liveViewGnoma"))}</a>`
                  : ""
              }
              ${
                state.lastResult.step2TxHash
                  ? `<a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(state.lastResult.step2TxHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Split ${esc(t(locale, "liveViewBsc"))}</a>
                     <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(state.lastResult.step2TxHash)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Split ${esc(t(locale, "liveViewGnoma"))}</a>`
                  : ""
              }
            </div>
          </section>`
        : ""
    }
  `;

  bindSampleHeroEvents(container, state.sampleHero, onRerender);

  // Trigger initial address-free Worker k-anonymity radar sync once (fail-closed to baseline snapshot if offline)
  const refreshAnonymityRadar = async () => {
    if (state.anonymityLoading) return;
    state.anonymityLoading = true;
    onRerender();
    try {
      state.anonymityStats = await fetchWorkerAnonymityStats(workerUrl || DEFAULT_LIVE_WORKER_URL);
      state.anonymityLoaded = true;
    } finally {
      state.anonymityLoading = false;
      onRerender();
    }
  };
  if (!state.anonymityLoaded && !state.anonymityLoading && typeof fetch === "function") {
    state.anonymityLoaded = true;
    void fetchWorkerAnonymityStats(workerUrl || DEFAULT_LIVE_WORKER_URL).then(snap => {
      state.anonymityStats = snap;
      onRerender();
    });
  }

  document.getElementById("live-refresh-radar-btn")?.addEventListener("click", () => {
    void refreshAnonymityRadar();
  });
  document.getElementById("live-apply-crowded-btn")?.addEventListener("click", e => {
    const amt = (e.currentTarget as HTMLButtonElement).dataset.amt;
    if (amt) {
      state.totalInput = amt;
      announce(`Applied most crowded standard bucket ${amt} ${state.tokenSymbol}.`);
      onRerender();
    }
  });
  container.querySelectorAll<HTMLButtonElement>(".pick-bucket-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const amt = btn.dataset.amt;
      if (amt) {
        state.totalInput = amt;
        onRerender();
      }
    });
  });

  document.getElementById("live-randomize-seal-btn")?.addEventListener("click", () => {
    state.cardVisualNonce = randomVisualSealNonce();
    onRerender();
  });
  document.getElementById("live-download-card-svg-btn")?.addEventListener("click", () => {
    state.cardExportError = null;
    triggerDownload(`shhongbao-card-${Date.now()}.svg`, previewCardSvg, "image/svg+xml;charset=utf-8");
    announce("Downloaded zero-tracking offline SVG red-packet card.");
  });
  document.getElementById("live-download-card-png-btn")?.addEventListener("click", async () => {
    state.cardExportError = null;
    try {
      const pngDataUrl = await exportRedPacketCardPng(previewCardSvg);
      triggerDataUrlDownload(`shhongbao-card-${Date.now()}.png`, pngDataUrl);
      announce("Exported zero-tracking offline PNG red-packet card via Canvas.");
    } catch (err) {
      state.cardExportError = err instanceof Error ? err.message : String(err);
      onRerender();
    }
  });

  // Wallet discovery runs strictly on user Connect click (avoids passive EIP-6963 dispatch & unwanted DOM rebuilds).

  const refreshBalance = async (w: DiscoveredWallet, addr: `0x${string}`) => {
    try {
      const bal = await readTokenBalance(w.provider, LIVE_BSC_PINS.tokens[state.tokenSymbol].address, addr);
      state.tokenBalance = bal;
    } catch {
      state.tokenBalance = null;
    }
    onRerender();
  };

  container.querySelectorAll<HTMLButtonElement>(".pick-wallet-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      state.selectedWalletId = btn.dataset.wid ?? null;
      onRerender();
    });
  });

  document.getElementById("live-connect-btn")?.addEventListener("click", async () => {
    state.error = null;
    const wallets = state.wallets.length > 0 ? state.wallets : await discoverWallets();
    state.wallets = wallets;
    const chosen = wallets.find(w => w.id === state.selectedWalletId) ?? wallets[0];
    if (!chosen) {
      state.error = t(locale, "liveNoWallet");
      onRerender();
      return;
    }
    state.selectedWalletId = chosen.id;
    state.busy = true;
    onRerender();
    try {
      const addr = await connectWalletAccount(chosen.provider);
      await ensureBscChain(chosen.provider);
      state.connectedAddress = addr;
      await refreshBalance(chosen, addr);
    } catch (err) {
      state.error = formatLiveError(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  document.getElementById("live-token")?.addEventListener("change", e => {
    state.tokenSymbol = (e.target as HTMLSelectElement).value as "USDT" | "USDC";
    state.tokenBalance = null;
    if (activeWallet && state.connectedAddress) void refreshBalance(activeWallet, state.connectedAddress);
    onRerender();
  });
  document.getElementById("live-mode")?.addEventListener("change", e => {
    state.mode = (e.target as HTMLSelectElement).value as SplitMode;
    onRerender();
  });
  document.getElementById("live-total")?.addEventListener("input", e => {
    state.totalInput = (e.target as HTMLInputElement).value;
    onRerender();
  });
  document.getElementById("live-count")?.addEventListener("input", e => {
    const v = Number.parseInt((e.target as HTMLInputElement).value, 10);
    if (Number.isFinite(v)) state.count = v;
    onRerender();
  });
  document.getElementById("live-min")?.addEventListener("input", e => {
    state.minInput = (e.target as HTMLInputElement).value;
    onRerender();
  });
  document.getElementById("live-msg")?.addEventListener("input", e => {
    state.message = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-passphrase")?.addEventListener("input", e => {
    state.passphrase = (e.target as HTMLInputElement).value;
  });
  document.getElementById("toggle-live-pw")?.addEventListener("click", () => {
    state.revealPassphrase = !state.revealPassphrase;
    onRerender();
  });
  document.getElementById("live-pad")?.addEventListener("change", e => {
    state.pad = (e.target as HTMLInputElement).checked;
    onRerender();
  });
  container.querySelectorAll<HTMLButtonElement>(".preset-amt-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      state.totalInput = btn.dataset.amt ?? "1.00";
      onRerender();
    });
  });

  document.getElementById("live-send-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (formError || !activeWallet || !state.connectedAddress || totalUnits === undefined || minUnits === undefined) return;
    state.busy = true;
    state.error = null;
    state.progressStage = "Starting Live BSC Permit2 flow…";
    state.progressDetail = null;
    onRerender();
    try {
      const res = await executeLiveSend({
        provider: activeWallet.provider,
        wallet: state.connectedAddress,
        tokenSymbol: state.tokenSymbol,
        totalUnits,
        count: state.count,
        minUnits,
        mode: state.mode,
        pad: state.pad,
        message: state.message,
        ...(state.passphrase.trim() ? { passphrase: state.passphrase.trim() } : {}),
        backendUrl,
        onProgress: (stage, detail) => {
          state.progressStage = stage;
          state.progressDetail = detail ?? null;
          onRerender();
        },
      });
      state.lastResult = res;
      state.revealShareLink = false;
      state.progressStage = null;
      state.progressDetail = null;
      announce("Live BSC red packet settled on chain.");
      await refreshBalance(activeWallet, state.connectedAddress);
    } catch (err) {
      state.error = formatLiveError(err);
      state.progressStage = null;
      state.progressDetail = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  // Pending lock actions (C1/H2/H3/H4/H6 hardened)
  document.getElementById("live-lock-passphrase")?.addEventListener("input", e => {
    state.passphrase = (e.target as HTMLInputElement).value;
  });
  document.getElementById("live-export-lock-rec-btn")?.addEventListener("click", () => {
    const rec = loadLiveLock();
    if (!rec) return;
    triggerDownload(`shhongbao-emergency-recovery-${Date.now()}.json`, buildEmergencyRecoveryJson(rec));
    announce("Downloaded emergency recovery pack.");
  });
  document.getElementById("live-restore-link-btn")?.addEventListener("click", () => {
    const rec = loadLiveLock();
    if (!rec) return;
    try {
      state.lastResult = reconstructResultFromLock(rec, state.passphrase.trim() || undefined);
      state.error = null;
      state.lockStatusNote = "Restored share link & Recovery Pack below. Save both before clearing this lock.";
    } catch (err) {
      state.error = formatLiveError(err, { fundsAlreadyInFlight: true });
    }
    onRerender();
  });
  document.getElementById("live-confirm-backup-btn")?.addEventListener("click", () => {
    clearLiveLock();
    state.lockStatusNote = "Backup confirmed and lock cleared.";
    announce("Pending lock cleared after backup confirmation.");
    onRerender();
  });
  document.getElementById("live-finalize-n1-btn")?.addEventListener("click", () => {
    const rec = loadLiveLock();
    if (!rec) return;
    try {
      state.lastResult = reconstructResultFromLock(rec, state.passphrase.trim() || undefined);
      state.error = null;
      state.lockStatusNote = "Recovered settled N=1 share link & Recovery Pack below. Back up both before clearing lock.";
    } catch (err) {
      state.error = formatLiveError(err, { fundsAlreadyInFlight: true });
    }
    onRerender();
  });

  document.getElementById("live-check-lock-btn")?.addEventListener("click", async () => {
    const rec = loadLiveLock();
    if (!rec) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      const used = await checkPermit2NonceUsedRpc(rec.wallet, BigInt(rec.permit2NonceDec));
      const verdict = evaluateLiveLock(rec, { nonceUsedOnChain: used, nowSec: Math.floor(Date.now() / 1000) });
      state.lockStatusNote = verdict.reason;
      if (verdict.canUnlock) {
        clearLiveLock();
      } else if (used && (rec.phase === "SIGNED" || rec.phase === "WRAP_SUBMITTED")) {
        // H4 + C1 FIX: Promote settled nonce to WRAP_SETTLED so recovery buttons immediately appear (never clear!)
        rec.phase = "WRAP_SETTLED";
        saveLiveLock(rec);
        if (rec.amounts.length === 1 && !rec.hasPassphrase) {
          state.lastResult = reconstructResultFromLock(rec);
        }
      }
    } catch (err) {
      state.error = formatLiveError(err, { fundsAlreadyInFlight: rec.phase !== "DRAFT" });
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  document.getElementById("live-resume-split-btn")?.addEventListener("click", async () => {
    const rec = loadLiveLock();
    if (!rec) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      await initSdk();
      const { client, verified } = await fetchVerifiedLiveConfig(null, rec.tokenSymbol, backendUrl);
      const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
      state.lastResult = await executeStep2Split(rec, {
        client,
        verified,
        logic,
        ...(state.passphrase.trim() ? { passphrase: state.passphrase.trim() } : {}),
        onProgress: (stage, detail) => {
          state.progressStage = stage;
          state.progressDetail = detail ?? null;
          onRerender();
        },
      });
      state.progressStage = null;
    } catch (err) {
      state.error = formatLiveError(err, { fundsAlreadyInFlight: true });
      state.progressStage = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  document.getElementById("live-abort-root-btn")?.addEventListener("click", async () => {
    const rec = loadLiveLock();
    if (!rec) return;
    state.busy = true;
    state.error = null;
    onRerender();
    try {
      const refunded = await abortLivePendingRootToWallet(rec, rec.wallet, backendUrl, stage => {
        state.progressStage = stage;
        onRerender();
      });
      state.lockStatusNote = `Root refunded (${formatUnits(refunded.netAmount, LIVE_DECIMALS)} ${rec.tokenSymbol}) · Tx ${refunded.txHash}`;
      state.progressStage = null;
    } catch (err) {
      state.error = formatLiveError(err, { fundsAlreadyInFlight: true });
      state.progressStage = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  // Result buttons
  document.getElementById("live-copy-link-btn")?.addEventListener("click", async () => {
    if (!state.lastResult) return;
    await copyToClipboard(state.lastResult.shareUrl);
    announce("Copied compact Live share link.");
  });
  document.getElementById("live-copy-card-btn")?.addEventListener("click", async () => {
    if (!state.lastResult) return;
    await copyToClipboard(buildInviteCardText(state.lastResult));
    announce("Copied chat invite card (without plaintext amount).");
  });
  document.getElementById("live-toggle-reveal-btn")?.addEventListener("click", () => {
    state.revealShareLink = !state.revealShareLink;
    onRerender();
  });
  document.getElementById("live-backup-pw")?.addEventListener("input", e => {
    state.backupPassphrase = (e.target as HTMLInputElement).value;
    state.backupExportError = null;
  });
  document.getElementById("live-download-rec-btn")?.addEventListener("click", () => {
    if (!state.lastResult) return;
    const pw = state.backupPassphrase.trim();
    if (pw.length > 0) {
      try {
        const encrypted = encryptLiveRecoveryPack(state.lastResult.recoveryBundleJson, pw);
        state.backupExportError = null;
        triggerDownload(`shhongbao-recovery-${Date.now()}.shhongbao`, encrypted);
        announce("Downloaded AES-256-GCM encrypted .shhongbao backup.");
      } catch (err) {
        state.backupExportError = err instanceof Error ? err.message : String(err);
        onRerender();
      }
      return;
    }
    triggerDownload(`shhongbao-live-recovery-${Date.now()}.json`, state.lastResult.recoveryBundleJson);
  });
  document.getElementById("live-open-claim-btn")?.addEventListener("click", () => {
    if (!state.lastResult) return;
    onOpenClaim(state.lastResult.compactFragment);
  });
}
