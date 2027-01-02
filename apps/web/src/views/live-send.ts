import {
  ANONYMITY_SET_SNAPSHOT,
  BSC_OFFICIAL_ASSETS,
  CURRENT_PROJECT_USDT_TX_COUNT,
  HISTORICAL_BSC_FORWARDER_SNAPSHOT,
  LIVE_BSC_PINS,
  LIVE_MAX_SHARES,
  buildFallbackAnonymitySnapshot,
  encryptLiveRecoveryPack,
  evaluateAmountKAnonymity,
  findBscAssetBySymbol,
  formatUnits,
  maxPacketUnitsForAsset,
  minShareUnitsForAsset,
  parseUnits,
  quantumForAsset,
  type AnonymityStatsSnapshot,
  type AssetCategory,
  type DistributionKind,
  type EnvelopeTheme,
  type LiveTokenPin,
  type SplitMode,
} from "@anomapay/core";
import { TransferLogic, initSdk } from "@anomaorg/anoma-app-sdk";
import { t, type Locale } from "../i18n/index.js";
import {
  bindSampleHeroEvents,
  createInitialSampleHeroState,
  renderSampleHeroHtml,
  type HeroAssetSymbol,
  type SampleHeroState,
} from "./sample-hero.js";
import {
  bindMobileSplitPreviewEvents,
  createInitialMobileSplitState,
  renderMobileSplitPreviewHtml,
  type MobileSplitState,
} from "./mobile-split-preview.js";
import {
  bindTrackChallengeEvents,
  createInitialTrackChallengeState,
  renderTrackChallengeHtml,
  type TrackChallengeState,
} from "./track-challenge.js";
import {
  DEFAULT_LIVE_WORKER_URL,
  abortLivePendingRootToWallet,
  buildEmergencyRecoveryJson,
  conservativeSplitFeeBufferWei,
  executeLiveSend,
  executeStep2Split,
  fetchJudgePacketAvailability,
  fetchLiveBscAssets,
  fetchVerifiedLiveConfig,
  fetchWorkerAnonymityStats,
  formatLiveError,
  inspectLivePacket,
  reconstructResultFromLock,
  type LiveSendResult,
} from "../live/live-engine.js";
import { JUDGE_LIVE_PACKET, hasLiveJudgePacket } from "../data/judge-packet.js";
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

export interface BatchRecipientItem {
  name: string;
  amount: string;
  shareUrl?: string;
}

export interface LiveSendState {
  wallets: DiscoveredWallet[];
  walletsScanned: boolean;
  selectedWalletId: string | null;
  connectedAddress: `0x${string}` | null;
  assetsCatalog: LiveTokenPin[];
  assetsSource: "live-api" | "static-cache";
  assetsLoaded: boolean;
  tokenSymbol: string;
  tokenBalance: bigint | null;
  distribution: DistributionKind;
  theme: EnvelopeTheme;
  mode: SplitMode;
  totalInput: string;
  count: number;
  minInput: string;
  pad: boolean;
  message: string;
  passphrase: string;
  revealPassphrase: boolean;
  batchCsvInput: string;
  batchQueue: BatchRecipientItem[];
  activeBatchIdx: number | null;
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
  mobileSplit: MobileSplitState;
  trackChallenge: TrackChallengeState;
  backupPassphrase: string;
  backupExportError: string | null;
}

export function createInitialLiveSendState(): LiveSendState {
  return {
    wallets: [],
    walletsScanned: false,
    selectedWalletId: null,
    connectedAddress: null,
    assetsCatalog: [...BSC_OFFICIAL_ASSETS],
    assetsSource: "static-cache",
    assetsLoaded: false,
    tokenSymbol: "USDT",
    tokenBalance: null,
    distribution: "individual",
    theme: "lunar",
    mode: "equal",
    totalInput: "1.00",
    count: 1,
    minInput: "0.05",
    pad: true,
    message: "Happy Year of the Goat (2027) — Shhongbao",
    passphrase: "",
    revealPassphrase: false,
    batchCsvInput: "Alice, 1.00\nBob, 1.00\nCarol, 2.00",
    batchQueue: [],
    activeBatchIdx: null,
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
    mobileSplit: createInitialMobileSplitState(),
    trackChallenge: createInitialTrackChallengeState(),
    backupPassphrase: "",
    backupExportError: null,
  };
}

function isNonRoundAmount(units: bigint, decimals: number): boolean {
  const one = 10n ** BigInt(decimals);
  return units % one !== 0n;
}

function buildInviteCardText(res: LiveSendResult): string {
  const pwLine = res.passphraseProtected ? "\nPassphrase required (ask sender out-of-band)." : "";
  const distLine = res.distribution === "individual" ? "Personal 1-to-1 exclusive gift" : `${res.amounts.length} shielded shares`;
  return `🧧 Shhongbao Private Red Packet (${res.tokenSymbol} · AnomaPay on BSC)\n${distLine} — claim with 0 BNB gas & $0.00 shielded fee.${pwLine}\nOpen: ${res.shareUrl}`;
}

function buildTelegramShareUrl(res: LiveSendResult): string {
  const text = `🧧 Private ${res.tokenSymbol} Red Packet on AnomaPay (0 BNB gas, zero wallet needed)${res.passphraseProtected ? " · Passphrase protected" : ""}`;
  return `https://t.me/share/url?url=${encodeURIComponent(res.shareUrl)}&text=${encodeURIComponent(text)}`;
}

export function parseBatchCsv(raw: string): BatchRecipientItem[] {
  return raw
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean)
    .map(line => {
      const parts = line.split(/[,\t]+/).map(p => p.trim());
      if (parts.length < 2) return null;
      const name = parts[0]!.slice(0, 32);
      const amount = parts[1]!;
      if (!name || !/^\d+(?:\.\d+)?$/.test(amount)) return null;
      return { name, amount };
    })
    .filter((x): x is BatchRecipientItem => x !== null)
    .slice(0, 20);
}

function groupAssetsByCategory(catalog: readonly LiveTokenPin[]): Record<AssetCategory, LiveTokenPin[]> {
  const groups: Record<AssetCategory, LiveTokenPin[]> = {
    stablecoins: [],
    gold_defi: [],
    stocks: [],
    memes: [],
  };
  for (const asset of catalog) {
    const cat = asset.category ?? "memes";
    groups[cat].push(asset);
  }
  return groups;
}

export function renderLiveSendView(
  container: HTMLElement,
  state: LiveSendState,
  locale: Locale,
  backendUrl: string,
  onOpenClaim: (fragment: string) => void,
  onRerender: () => void,
  workerUrl: string = DEFAULT_LIVE_WORKER_URL,
  opts: { wasmReady?: boolean } = {},
): void {
  const pendingLock: LivePendingRecord | null = loadLiveLock();
  const activeToken: LiveTokenPin =
    findBscAssetBySymbol(state.tokenSymbol, state.assetsCatalog) ?? LIVE_BSC_PINS.tokens.USDT;
  const tokDecimals = activeToken.decimals;
  const tokQuantum = quantumForAsset(activeToken);
  const tokMinFloor = minShareUnitsForAsset(activeToken);
  const effectiveCount = state.distribution === "individual" ? 1 : Math.max(2, state.count);

  const totalUnits = parseUnits(state.totalInput, tokDecimals);
  const minUnits = parseUnits(state.minInput, tokDecimals);
  const splitBuffer = conservativeSplitFeeBufferWei(effectiveCount, state.pad, activeToken);
  const wrapAmount = totalUnits !== undefined ? totalUnits + splitBuffer : undefined;

  const isStable = activeToken.category === "stablecoins";
  const kAssessment =
    isStable && totalUnits !== undefined && totalUnits > 0n
      ? evaluateAmountKAnonymity(totalUnits, activeToken.symbol, state.anonymityStats)
      : null;

  const previewCardSvg = renderOfflineRedPacketSvg({
    greeting: state.message,
    tokenSymbol: state.lastResult ? state.lastResult.tokenSymbol : activeToken.symbol,
    shareCount: state.lastResult ? state.lastResult.amounts.length : effectiveCount,
    passphraseProtected: state.lastResult ? state.lastResult.passphraseProtected : Boolean(state.passphrase.trim()),
    theme: state.lastResult ? state.lastResult.theme : state.theme,
    visualNonce: state.cardVisualNonce,
  });

  const isLiveRadarHealthy =
    state.anonymityStats.source === "live-rpc" &&
    !state.anonymityStats.degraded &&
    (state.anonymityStats.gapBlocks ?? 0) <= 300;
  const maxBucketK = Math.max(1, ...state.anonymityStats.buckets.map(b => b.k));
  const groupedAssets = groupAssetsByCategory(state.assetsCatalog);
  const assetPacketCap = maxPacketUnitsForAsset(activeToken);

  let formError: string | null = null;
  if (totalUnits === undefined || totalUnits <= 0n) {
    formError = `Enter a valid positive ${activeToken.symbol} amount (up to ${tokDecimals} decimals).`;
  } else if (totalUnits % tokQuantum !== 0n) {
    formError = `Amount must be a multiple of ${formatUnits(tokQuantum, tokDecimals, { minFractionDigits: 0, maxFractionDigits: 4 })} ${activeToken.symbol}.`;
  } else if (minUnits === undefined || minUnits < tokMinFloor) {
    formError = `Minimum share floor for ${activeToken.symbol} must be at least ${formatUnits(tokMinFloor, tokDecimals, { minFractionDigits: 0, maxFractionDigits: 4 })} ${activeToken.symbol}.`;
  } else if (minUnits % tokQuantum !== 0n) {
    formError = `Minimum share floor must be a multiple of ${formatUnits(tokQuantum, tokDecimals, { minFractionDigits: 0, maxFractionDigits: 4 })} ${activeToken.symbol}.`;
  } else if (effectiveCount < 1 || effectiveCount > LIVE_MAX_SHARES) {
    formError = `Share count must be between 1 and ${LIVE_MAX_SHARES}.`;
  } else if (totalUnits < BigInt(effectiveCount) * minUnits) {
    formError = `Total must be at least ${effectiveCount} × ${formatUnits(minUnits, tokDecimals)} = ${formatUnits(BigInt(effectiveCount) * minUnits, tokDecimals)} ${activeToken.symbol}.`;
  } else if (wrapAmount && wrapAmount > assetPacketCap) {
    formError = `Live Beta single-packet cap for ${activeToken.symbol} is ${formatUnits(assetPacketCap, tokDecimals)} ${activeToken.symbol} (including split fee buffer).`;
  } else if (new TextEncoder().encode(state.message.trim()).length > 120) {
    formError = "Greeting exceeds 120 UTF-8 bytes for compact URL #fragment.";
  }

  const activeWallet = state.wallets.find(w => w.id === state.selectedWalletId) ?? state.wallets[0] ?? null;

  container.innerHTML = `
    ${renderSampleHeroHtml(state.sampleHero, locale, state.anonymityStats, { wasmReady: opts.wasmReady })}

    ${renderMobileSplitPreviewHtml(state.mobileSplit, { asset: state.sampleHero.asset, theme: state.sampleHero.theme, locale })}

    ${renderTrackChallengeHtml(state.trackChallenge, locale)}

    <header id="live-send-desk" class="page-header" style="margin-top:0.5rem;">
      <div>
        <p class="eyebrow">${esc(t(locale, "liveEyebrow"))}</p>
        <h2 id="page-heading" tabindex="-1" style="margin:0;font-size:1.55rem;">${esc(t(locale, "liveHeading"))}</h2>
        <p class="page-lead">${esc(t(locale, "liveLead"))}</p>
      </div>
      <div class="stat-card" style="min-inline-size: min(245px, 100%);">
        <div class="stat-label">${esc(t(locale, "liveWalletTitle"))}</div>
        ${
          state.connectedAddress
            ? `<div class="mono" style="font-weight:700;font-size:0.95rem;">${esc(state.connectedAddress.slice(0, 8))}…${esc(state.connectedAddress.slice(-6))}</div>
               <div class="stat-note num">${state.tokenBalance !== null ? `${esc(formatUnits(state.tokenBalance, tokDecimals))} ${esc(activeToken.symbol)}` : "Reading BSC balance…"} · Chain 56</div>`
            : `<div class="stat-note" style="margin-top:0.25rem;">${state.wallets.length > 0 ? `${state.wallets.length} wallet(s) detected` : "Connect wallet to send on BSC Mainnet"}</div>
               <button type="button" id="live-connect-btn" class="btn btn-primary btn-sm" style="margin-top:0.55rem;" ${state.busy ? "disabled" : ""}>${esc(t(locale, "liveConnectBtn"))}</button>`
        }
      </div>
    </header>

    ${
      pendingLock && pendingLock.phase !== "DRAFT" && pendingLock.phase !== "SPLIT_SETTLED"
        ? `<section class="sheet sheet-caution" style="margin-bottom:1.25rem;" aria-labelledby="lock-heading">
            <h2 id="lock-heading" style="margin:0 0 0.4rem;">${esc(t(locale, "livePendingTitle"))}</h2>
            <p style="margin:0 0 0.65rem;font-size:0.88rem;color:var(--ink-2);">
              Phase: <strong class="mono">${esc(pendingLock.phase)}</strong> · Wallet <code class="mono">${esc(pendingLock.wallet.slice(0, 10))}…</code> · Amount <strong class="mono">${esc(formatUnits(BigInt(pendingLock.wrapAmountWei), pendingLock.tokenDecimals ?? 18))} ${esc(pendingLock.tokenSymbol)}</strong> · ${pendingLock.amounts.length} share(s)${pendingLock.hasPassphrase ? " · Passphrase-protected (#v2p.)" : ""}.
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
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.75rem;">
          <h2 id="live-form-heading" style="margin:0;">${esc(t(locale, "liveDistTitle"))}</h2>
          <span class="badge badge-hidden">${state.assetsCatalog.length} BSC Assets (${state.assetsSource === "live-api" ? "Live API" : "Verified Cache"})</span>
        </div>

        <div class="dist-grid" role="group" aria-label="${esc(t(locale, "liveDistTitle"))}">
          <button type="button" class="dist-card ${state.distribution === "individual" ? "is-active" : ""}" data-dist="individual" aria-pressed="${state.distribution === "individual"}">
            <strong>${esc(t(locale, "liveDistIndividualTitle"))}</strong>
            <span class="field-hint">${esc(t(locale, "liveDistIndividualDesc"))}</span>
          </button>
          <button type="button" class="dist-card ${state.distribution === "group" ? "is-active" : ""}" data-dist="group" aria-pressed="${state.distribution === "group"}">
            <strong>${esc(t(locale, "liveDistGroupTitle"))}</strong>
            <span class="field-hint">${esc(t(locale, "liveDistGroupDesc"))}</span>
          </button>
        </div>

        ${
          state.distribution === "individual"
            ? `<details class="tech-drawer" style="margin:0.85rem 0;">
                <summary>${esc(t(locale, "liveBatchSummary"))}</summary>
                <div class="tech-drawer-body">
                  <p class="field-hint" style="margin:0 0 0.45rem;">${esc(t(locale, "liveBatchHint"))}</p>
                  <textarea id="live-batch-csv" rows="3" class="mono" style="margin-bottom:0.5rem;">${esc(state.batchCsvInput)}</textarea>
                  <div class="btn-row" style="margin-bottom:0.55rem;">
                    <button type="button" id="live-parse-batch-btn" class="btn btn-sm">Load Recipient Queue</button>
                  </div>
                  ${
                    state.batchQueue.length > 0
                      ? `<div style="display:grid;gap:0.35rem;">
                          ${state.batchQueue
                            .map(
                              (item, idx) => `<div class="sheet-inset" style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;padding:0.45rem 0.65rem;font-size:0.82rem;">
                                <span><strong>#${idx + 1} ${esc(item.name)}</strong> · <span class="mono">${esc(item.amount)} ${esc(activeToken.symbol)}</span></span>
                                ${
                                  item.shareUrl
                                    ? `<button type="button" class="btn btn-sm copy-batch-link-btn" data-bidx="${idx}">✓ Copy Link</button>`
                                    : `<button type="button" class="btn btn-sm ${state.activeBatchIdx === idx ? "btn-primary" : ""} load-batch-item-btn" data-bidx="${idx}">Prefill Form</button>`
                                }
                              </div>`,
                            )
                            .join("")}
                        </div>`
                      : ""
                  }
                </div>
              </details>`
            : ""
        }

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

        <form id="live-send-form" class="form-grid" style="margin-top:0.85rem;" novalidate>
          <div class="form-row">
            <div class="field">
              <label for="live-token">${esc(t(locale, "liveTokenLabel"))}</label>
              <select id="live-token" name="token">
                <optgroup label="${esc(t(locale, "liveAssetCategoryStable"))}">
                  ${groupedAssets.stablecoins
                    .map(a => `<option value="${esc(a.symbol)}" ${a.symbol === activeToken.symbol ? "selected" : ""}>${esc(a.symbol)} — ${esc(a.name)} (${a.decimals}d)</option>`)
                    .join("")}
                </optgroup>
                <optgroup label="${esc(t(locale, "liveAssetCategoryGold"))}">
                  ${groupedAssets.gold_defi
                    .map(a => `<option value="${esc(a.symbol)}" ${a.symbol === activeToken.symbol ? "selected" : ""}>${esc(a.symbol)} — ${esc(a.name)} (${a.decimals}d)</option>`)
                    .join("")}
                </optgroup>
                <optgroup label="${esc(t(locale, "liveAssetCategoryStocks"))}">
                  ${groupedAssets.stocks
                    .map(a => `<option value="${esc(a.symbol)}" ${a.symbol === activeToken.symbol ? "selected" : ""}>${esc(a.symbol)} — ${esc(a.name)} (${a.decimals}d)</option>`)
                    .join("")}
                </optgroup>
                <optgroup label="${esc(t(locale, "liveAssetCategoryMemes"))}">
                  ${groupedAssets.memes
                    .map(a => `<option value="${esc(a.symbol)}" ${a.symbol === activeToken.symbol ? "selected" : ""}>${esc(a.symbol)} — ${esc(a.name)} (${a.decimals}d)</option>`)
                    .join("")}
                </optgroup>
              </select>
              <div class="btn-row" style="margin-top:0.35rem;">
                ${["USDT", "XAUM", "NVDAB", "TSLAB", "XAN", "WBNB"]
                  .filter(s => Boolean(findBscAssetBySymbol(s, state.assetsCatalog)))
                  .map(
                    s => `<button type="button" class="btn btn-sm quick-asset-btn ${s === activeToken.symbol ? "btn-primary" : ""}" data-asset="${esc(s)}">${esc(s)}</button>`,
                  )
                  .join("")}
              </div>
            </div>

            <div class="field">
              <label for="live-theme">${esc(t(locale, "liveThemeLabel"))}</label>
              <select id="live-theme" name="theme">
                <option value="lunar" ${state.theme === "lunar" ? "selected" : ""}>🧧 ${esc(t(locale, "heroThemeLunar"))}</option>
                <option value="wedding" ${state.theme === "wedding" ? "selected" : ""}>💐 ${esc(t(locale, "heroThemeWedding"))}</option>
                <option value="team" ${state.theme === "team" ? "selected" : ""}>🏆 ${esc(t(locale, "heroThemeTeam"))}</option>
              </select>
              ${
                state.distribution === "group"
                  ? `<label for="live-mode" style="margin-top:0.45rem;">Split Style</label>
                     <select id="live-mode" name="mode">
                       <option value="equal" ${state.mode === "equal" ? "selected" : ""}>Equal Split (Best Privacy)</option>
                       <option value="random" ${state.mode === "random" ? "selected" : ""}>Lucky Draw (Quantized Random)</option>
                     </select>`
                  : `<span class="field-hint">1-to-1 exclusive link settles in 1 tx ($0.00 AnomaPay fee).</span>`
              }
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="live-total">${esc(t(locale, "liveTotalLabel"))} (${esc(activeToken.symbol)})</label>
              <input id="live-total" name="total" type="text" inputmode="decimal" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.totalInput)}" required />
              ${
                isStable
                  ? `<div class="btn-row" style="margin-top:0.35rem;">
                      ${["0.50", "1.00", "5.00", "10.00"]
                        .map(p => `<button type="button" class="btn btn-sm preset-amt-btn" data-amt="${p}">${p}</button>`)
                        .join("")}
                    </div>`
                  : `<span class="field-hint mono">${esc(activeToken.name)} · ${tokDecimals} decimals</span>`
              }
            </div>

            <div class="field">
              <label for="live-count">${esc(t(locale, "liveCountLabel"))}</label>
              <input id="live-count" name="count" type="number" min="${state.distribution === "group" ? "2" : "1"}" max="${state.distribution === "individual" ? "1" : String(LIVE_MAX_SHARES)}" step="1" value="${esc(effectiveCount)}" ${state.distribution === "individual" ? "readonly" : ""} required />
              <span class="field-hint">${effectiveCount === 1 ? "N=1 settles in 1 tx ($0.00 AnomaPay fee)" : `N=${effectiveCount} uses 2-step Wrap ($0) → Split (~${esc(formatUnits(splitBuffer, tokDecimals))} buffer)`}</span>
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="live-min">${esc(t(locale, "liveMinLabel"))} (${esc(activeToken.symbol)})</label>
              <input id="live-min" name="min" type="text" inputmode="decimal" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.minInput)}" required />
            </div>
            <div class="field">
              <label for="live-msg">${esc(t(locale, "liveMsgLabel"))}</label>
              <input id="live-msg" name="message" type="text" maxlength="100" value="${esc(state.message)}" />
            </div>
          </div>

          <div class="field">
            <label for="live-passphrase">${esc(t(locale, "livePassphraseLabel"))}</label>
            <div class="inline-input-row">
              <input id="live-passphrase" name="passphrase" type="${state.revealPassphrase ? "text" : "password"}" autocomplete="new-password" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.passphrase)}" placeholder="Leave blank for direct bearer #v2. link" />
              <button type="button" id="toggle-live-pw" class="btn btn-sm" aria-pressed="${state.revealPassphrase}">${state.revealPassphrase ? "Hide" : "Show"}</button>
            </div>
            <span class="field-hint">${esc(t(locale, "livePassphraseHint"))}</span>
          </div>

          ${
            effectiveCount > 1
              ? `<label class="checkbox-row" for="live-pad">
                  <input id="live-pad" type="checkbox" ${state.pad ? "checked" : ""} />
                  <span>
                    <strong>${esc(t(locale, "livePadLabel"))}</strong><br />
                    <span class="field-hint">${esc(t(locale, "livePadHint"))}</span>
                  </span>
                </label>`
              : ""
          }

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
                  amount: wrapAmount !== undefined ? formatUnits(wrapAmount, tokDecimals) : state.totalInput,
                  token: activeToken.symbol,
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
            <span class="stat-label">Same-Denomination Public Transfers (USDT/USDC)</span>
            <span class="badge ${isLiveRadarHealthy ? "badge-hidden" : "badge-caution"}">
              ${
                isLiveRadarHealthy
                  ? `Continuous Durable Sync · #${state.anonymityStats.toBlock} (${state.anonymityStats.totalEvents} txs · lag ${state.anonymityStats.gapBlocks ?? 0} blks)`
                  : state.anonymityStats.source === "live-rpc" && !state.anonymityStats.degraded && (state.anonymityStats.gapBlocks ?? 0) > 300
                    ? `Catching Up · #${state.anonymityStats.toBlock} (lag ${state.anonymityStats.gapBlocks} blks)`
                    : `Live Sync Offline (Fail-Closed${state.anonymityStats.gapBlocks !== undefined ? ` · lag ${state.anonymityStats.gapBlocks} blks` : ""})`
              }
            </span>
          </div>
          ${
            kAssessment
              ? `<div class="notice ${kAssessment.risk === "good" ? "notice-ok" : kAssessment.risk === "medium" || kAssessment.risk === "unknown" ? "notice-caution" : "notice-warn"}" style="margin:0.55rem 0;">
                  <strong>${esc(kAssessment.headline)}</strong><br />
                  <span style="font-size:0.82rem;">${esc(kAssessment.guidance)}</span>
                </div>`
              : `<p class="field-hint" style="margin:0.45rem 0;">Selected asset <strong>${esc(activeToken.symbol)} (${esc(activeToken.name)})</strong> is an official AnomaPay BSC asset (${tokDecimals} decimals). Keeping recipient claims inside AnomaPay ($0.00 fee) avoids public exit correlation.</p>`
          }
          ${
            isLiveRadarHealthy
              ? `<div style="display:grid;gap:0.35rem;margin:0.55rem 0;">
                  ${state.anonymityStats.buckets
                    .map(b => {
                      const pct = b.k > 0 ? Math.max(8, Math.round((b.k / maxBucketK) * 100)) : 0;
                      const isCrowded = b.bucket === state.anonymityStats.mostCrowdedBucket && b.k > 0;
                      const isMatched = kAssessment?.matchedBucket === b.bucket;
                      return `<div style="display:grid;grid-template-columns:56px 1fr 94px;align-items:center;gap:0.45rem;font-size:0.8rem;">
                        <button type="button" class="btn btn-sm pick-bucket-btn ${isMatched ? "btn-primary" : ""}" data-amt="${esc(b.bucket)}" style="padding:0.15rem 0.35rem;font-size:0.75rem;">${esc(b.bucket)}</button>
                        <div style="height:10px;background:var(--rule);border-radius:99px;overflow:hidden;">
                          <div style="width:${pct}%;height:100%;background:${isCrowded ? "var(--emerald)" : isMatched ? "var(--vermilion)" : "var(--ink-2)"};"></div>
                        </div>
                        <span class="mono num" style="text-align:right;font-weight:${isCrowded ? "700" : "400"};">${b.k} txs (${b.wrapCount}w/${b.unwrapCount}u)</span>
                      </div>`;
                    })
                    .join("")}
                </div>`
              : `<p class="field-hint" style="margin:0.45rem 0;">Live durable cursor is offline right now (fail-closed — zero fabricated counts). Verified BSC Forwarder history (${HISTORICAL_BSC_FORWARDER_SNAPSHOT.totalEvents} transfers, ${HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct.toFixed(1)}% unique exits; includes ${CURRENT_PROJECT_USDT_TX_COUNT} cumulative transfers from this project) shows 1.00 USDT is the most common public bucket.</p>`
          }
          ${
            isLiveRadarHealthy && isStable && state.anonymityStats.mostCrowdedBucket && state.anonymityStats.mostCrowdedK > 0
              ? `<div class="btn-row" style="margin-top:0.55rem;">
                  <button type="button" id="live-apply-crowded-btn" class="btn btn-primary btn-sm" data-amt="${esc(state.anonymityStats.mostCrowdedBucket)}">
                    ${esc(
                      t(locale, "liveRadarApplyCrowded", {
                        bucket: state.anonymityStats.mostCrowdedBucket,
                        token: activeToken.symbol,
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
                ? `Counts represent same-denomination public Forwarder transfers (NOT unique people; includes ${state.anonymityStats.includesProjectTxCount ?? CURRENT_PROJECT_USDT_TX_COUNT} transfers from this project). Continuous scan #${state.anonymityStats.fromBlock}..#${state.anonymityStats.toBlock} (lag ${state.anonymityStats.gapBlocks ?? 0} blocks, ${state.anonymityStats.uniqueUnwrapK1Pct ?? HISTORICAL_BSC_FORWARDER_SNAPSHOT.uniqueUnwrapK1Pct}% unique exits).`
                : `Address-free Forwarder transfer histogram · 0 user addresses.`
            }
          </p>
        </div>

        <div class="notice notice-warn" style="margin-bottom:0.85rem;">
          ${esc(t(locale, "liveEdgePermit2"))}
        </div>
        ${
          isStable && totalUnits !== undefined && isNonRoundAmount(totalUnits, tokDecimals)
            ? `<div class="notice notice-caution" style="margin-bottom:0.85rem;">
                ${esc(
                  t(locale, "liveEdgeNonRound", {
                    total: formatUnits(totalUnits, tokDecimals),
                    token: activeToken.symbol,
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
              <li>3-way per-token <code>decimals</code> verification (catalog vs <code>/configuration/all</code> vs BSC RPC — isolates 9-dec memes from 18-dec assets).</li>
              <li>Independent <code>labelRef</code> &amp; <code>valueRef</code> recomputed without SDK.</li>
              <li>Exact-amount Permit2 approval (never unlimited) + <code>nonceBitmap</code> crash-recovery lock.</li>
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
              Settled on BNB Smart Chain · ${state.lastResult.distribution === "individual" ? "Personal 1-to-1 Exclusive Link" : `${state.lastResult.amounts.length} Group Shares`} · Total ${esc(formatUnits(state.lastResult.totalUnits, state.lastResult.tokenDecimals))} ${esc(state.lastResult.tokenSymbol)} · Fee paid ${esc(formatUnits(state.lastResult.feePaidUnits, state.lastResult.tokenDecimals))} ${esc(state.lastResult.tokenSymbol)}${state.lastResult.passphraseProtected ? " · Passphrase-protected (#v2p.)" : " · Direct compact (#v2.)"}.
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
              <a href="${esc(buildTelegramShareUrl(state.lastResult))}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">${esc(t(locale, "liveShareTgBtn"))}</a>
              ${typeof navigator !== "undefined" && typeof navigator.share === "function" ? `<button type="button" id="live-native-share-btn" class="btn btn-sm">${esc(t(locale, "liveNativeShareBtn"))}</button>` : ""}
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

  const syncHeroAndSendAsset = (sym: HeroAssetSymbol) => {
    state.sampleHero.asset = sym;
    const nextTok = findBscAssetBySymbol(sym, state.assetsCatalog);
    if (!nextTok) return;
    state.tokenSymbol = nextTok.symbol;
    state.tokenBalance = null;
    const minUnit = minShareUnitsForAsset(nextTok);
    state.minInput = formatUnits(minUnit, nextTok.decimals, { minFractionDigits: 0, maxFractionDigits: 4 });
    if (nextTok.symbol === "XAUM") {
      state.totalInput = "0.0005";
    } else if (nextTok.symbol === "NVDAB") {
      state.totalInput = "0.01";
    } else if (nextTok.symbol === "XAN") {
      state.totalInput = "20";
    } else {
      state.totalInput = "1.00";
    }
    if (activeWallet && state.connectedAddress) void refreshBalance(activeWallet, state.connectedAddress, nextTok);
  };

  const refreshJudgePacketStatus = () => {
    if (!hasLiveJudgePacket(JUDGE_LIVE_PACKET) || typeof fetch !== "function") return;
    const publicNfs = JUDGE_LIVE_PACKET.publicShareNullifiers;
    state.sampleHero.judgeStatus = "loading";
    state.sampleHero.judgeStatusChecked = true;
    if (publicNfs.length > 0) {
      void fetchJudgePacketAvailability(publicNfs, workerUrl || DEFAULT_LIVE_WORKER_URL)
        .then(avail => {
          state.sampleHero.judgeStatus = avail.status;
          state.sampleHero.judgeRemainingShares = avail.remaining;
          state.sampleHero.judgeAllClaimed = avail.status === "depleted";
          state.sampleHero.judgeSnapshotBlock = avail.toBlock;
          onRerender();
        })
        .catch(() => {
          state.sampleHero.judgeStatus = "unavailable";
          state.sampleHero.judgeRemainingShares = null;
          state.sampleHero.judgeAllClaimed = false;
          state.sampleHero.judgeSnapshotBlock = null;
          onRerender();
        });
    } else if (opts.wasmReady !== false && !JUDGE_LIVE_PACKET.passphraseProtected) {
      void inspectLivePacket(JUDGE_LIVE_PACKET.liveFragment, { workerUrl: workerUrl || DEFAULT_LIVE_WORKER_URL })
        .then(inspected => {
          if (inspected.nullifierSource === "worker") {
            const remaining = inspected.shares.filter(s => !s.claimed).length;
            state.sampleHero.judgeRemainingShares = remaining;
            state.sampleHero.judgeAllClaimed = remaining === 0;
            state.sampleHero.judgeStatus = remaining === 0 ? "depleted" : "live";
            state.sampleHero.judgeSnapshotBlock = inspected.nullifierSnapshotBlock || null;
          } else {
            state.sampleHero.judgeStatus = "unavailable";
            state.sampleHero.judgeRemainingShares = null;
            state.sampleHero.judgeAllClaimed = false;
            state.sampleHero.judgeSnapshotBlock = null;
          }
          onRerender();
        })
        .catch(() => {
          state.sampleHero.judgeStatus = "unavailable";
          state.sampleHero.judgeRemainingShares = null;
          state.sampleHero.judgeAllClaimed = false;
          state.sampleHero.judgeSnapshotBlock = null;
          onRerender();
        });
    }
  };

  bindSampleHeroEvents(container, state.sampleHero, onRerender, onOpenClaim, syncHeroAndSendAsset, () => {
    refreshJudgePacketStatus();
    onRerender();
  });
  bindMobileSplitPreviewEvents(container, state.mobileSplit, {
    asset: state.sampleHero.asset,
    theme: state.sampleHero.theme,
    locale,
    onSelectAsset: sym => {
      syncHeroAndSendAsset(sym);
      onRerender();
    },
    onRerender,
  });
  bindTrackChallengeEvents(container, state.trackChallenge, onRerender);

  // Dynamically check live remaining shares for the public mainnet judge packet with honest depletion & RPC-unavailable fallback
  if (!state.sampleHero.judgeStatusChecked && hasLiveJudgePacket(JUDGE_LIVE_PACKET) && typeof fetch === "function") {
    refreshJudgePacketStatus();
  }

  // Dynamically load live 35-asset BSC list from /configuration/all once in background
  if (!state.assetsLoaded && typeof fetch === "function") {
    state.assetsLoaded = true;
    void fetchLiveBscAssets(backendUrl).then(res => {
      state.assetsCatalog = res.assets;
      state.assetsSource = res.source;
      onRerender();
    });
  }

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

  const refreshBalance = async (w: DiscoveredWallet, addr: `0x${string}`, tok: LiveTokenPin) => {
    try {
      const bal = await readTokenBalance(w.provider, tok.address, addr);
      state.tokenBalance = bal;
    } catch {
      state.tokenBalance = null;
    }
    onRerender();
  };

  const selectAsset = (symbol: string) => {
    const nextTok = findBscAssetBySymbol(symbol, state.assetsCatalog);
    if (!nextTok) return;
    state.tokenSymbol = nextTok.symbol;
    state.tokenBalance = null;
    const minUnit = minShareUnitsForAsset(nextTok);
    state.minInput = formatUnits(minUnit, nextTok.decimals, { minFractionDigits: 0, maxFractionDigits: 4 });
    if (nextTok.decimals === 9) {
      state.totalInput = "100";
    } else if (nextTok.symbol === "XAUM" || nextTok.symbol === "ETH") {
      state.totalInput = "0.001";
    } else if (nextTok.category === "stocks" || nextTok.symbol === "WBNB") {
      state.totalInput = "0.01";
    } else {
      state.totalInput = "1.00";
    }
    if (activeWallet && state.connectedAddress) void refreshBalance(activeWallet, state.connectedAddress, nextTok);
    onRerender();
  };

  container.querySelectorAll<HTMLButtonElement>(".dist-card").forEach(btn => {
    btn.addEventListener("click", () => {
      const d = btn.dataset.dist;
      if (d === "individual" || d === "group") {
        state.distribution = d;
        state.count = d === "individual" ? 1 : Math.max(4, state.count);
        onRerender();
      }
    });
  });

  document.getElementById("live-batch-csv")?.addEventListener("input", e => {
    state.batchCsvInput = (e.target as HTMLTextAreaElement).value;
  });
  document.getElementById("live-parse-batch-btn")?.addEventListener("click", () => {
    state.batchQueue = parseBatchCsv(state.batchCsvInput);
    state.activeBatchIdx = state.batchQueue.length > 0 ? 0 : null;
    if (state.batchQueue[0]) {
      state.totalInput = state.batchQueue[0].amount;
      state.message = `For ${state.batchQueue[0].name} — Private Gift`;
    }
    onRerender();
  });
  container.querySelectorAll<HTMLButtonElement>(".load-batch-item-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number.parseInt(btn.dataset.bidx ?? "-1", 10);
      const item = state.batchQueue[idx];
      if (!item) return;
      state.activeBatchIdx = idx;
      state.distribution = "individual";
      state.count = 1;
      state.totalInput = item.amount;
      state.message = `For ${item.name} — Private Gift`;
      onRerender();
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".copy-batch-link-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const idx = Number.parseInt(btn.dataset.bidx ?? "-1", 10);
      const url = state.batchQueue[idx]?.shareUrl;
      if (url) {
        await copyToClipboard(url);
        announce(`Copied exclusive link for ${state.batchQueue[idx]!.name}.`);
      }
    });
  });

  document.getElementById("live-refresh-radar-btn")?.addEventListener("click", () => {
    void refreshAnonymityRadar();
  });
  document.getElementById("live-apply-crowded-btn")?.addEventListener("click", e => {
    const amt = (e.currentTarget as HTMLButtonElement).dataset.amt;
    if (amt) {
      state.totalInput = amt;
      announce(`Applied most frequent standard bucket ${amt} ${activeToken.symbol}.`);
      onRerender();
    }
  });
  container.querySelectorAll<HTMLButtonElement>(".pick-bucket-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const amt = btn.dataset.amt;
      if (amt && isStable) {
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
      await refreshBalance(chosen, addr, activeToken);
    } catch (err) {
      state.error = formatLiveError(err);
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  document.getElementById("live-token")?.addEventListener("change", e => {
    selectAsset((e.target as HTMLSelectElement).value);
  });
  container.querySelectorAll<HTMLButtonElement>(".quick-asset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      if (btn.dataset.asset) selectAsset(btn.dataset.asset);
    });
  });
  document.getElementById("live-theme")?.addEventListener("change", e => {
    const val = (e.target as HTMLSelectElement).value;
    if (val === "lunar" || val === "wedding" || val === "team") {
      state.theme = val;
      onRerender();
    }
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
    state.progressStage = `Starting Live BSC Permit2 flow (${activeToken.symbol})…`;
    state.progressDetail = null;
    onRerender();
    try {
      const res = await executeLiveSend({
        provider: activeWallet.provider,
        wallet: state.connectedAddress,
        tokenSymbol: activeToken.symbol,
        tokenPin: activeToken,
        totalUnits,
        count: effectiveCount,
        minUnits,
        mode: state.mode,
        theme: state.theme,
        distribution: state.distribution,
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
      if (state.activeBatchIdx !== null && state.batchQueue[state.activeBatchIdx]) {
        state.batchQueue[state.activeBatchIdx]!.shareUrl = res.shareUrl;
      }
      state.revealShareLink = false;
      state.progressStage = null;
      state.progressDetail = null;
      announce("Live BSC red packet settled on chain.");
      await refreshBalance(activeWallet, state.connectedAddress, activeToken);
    } catch (err) {
      state.error = formatLiveError(err);
      state.progressStage = null;
      state.progressDetail = null;
    } finally {
      state.busy = false;
      onRerender();
    }
  });

  // Pending lock actions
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
      state.lockStatusNote = `Root refunded (${formatUnits(refunded.netAmount, rec.tokenDecimals ?? 18)} ${rec.tokenSymbol}) · Tx ${refunded.txHash}`;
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
  document.getElementById("live-native-share-btn")?.addEventListener("click", async () => {
    if (!state.lastResult || typeof navigator === "undefined" || typeof navigator.share !== "function") return;
    try {
      await navigator.share({
        title: `Shhongbao Private ${state.lastResult.tokenSymbol} Red Packet`,
        text: buildInviteCardText(state.lastResult),
        url: state.lastResult.shareUrl,
      });
    } catch {
      // user cancelled native share
    }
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
