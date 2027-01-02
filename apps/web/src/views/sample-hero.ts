import {
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  evaluatePreClaimPrivacyGuidance,
  parseUnits,
  type AnonymityStatsSnapshot,
  type EnvelopeTheme,
} from "@anomapay/core";
import { JUDGE_LIVE_PACKET, hasLiveJudgePacket } from "../data/judge-packet.js";
import { UPSTREAM_COMPARE_URL, UPSTREAM_FORK_COMMIT_URL, UPSTREAM_ISSUE_URL, UPSTREAM_PR90_URL } from "../data/telemetry.js";
import { t, type Locale } from "../i18n/index.js";
import type { JudgePacketLiveStatus } from "../live/live-engine.js";
import { announce, esc } from "../ui-helpers.js";

export type HeroAssetSymbol = "USDT" | "XAUM" | "NVDAB" | "XAN";

export interface HeroAssetPreset {
  readonly symbol: HeroAssetSymbol;
  readonly perShare: string;
  readonly approxUsd: string;
  readonly unwrapFeeLabel: string;
  readonly labelEn: string;
  readonly labelZh: string;
  readonly categoryEn: string;
  readonly categoryZh: string;
  readonly badgeEn: string;
  readonly badgeZh: string;
}

export const HERO_ASSET_PRESETS: Record<HeroAssetSymbol, HeroAssetPreset> = {
  USDT: {
    symbol: "USDT",
    perShare: "1.00",
    approxUsd: "~$1.00",
    unwrapFeeLabel: "~0.014 USDT",
    labelEn: "USDT Cash",
    labelZh: "USDT 現金",
    categoryEn: "Digital Cash",
    categoryZh: "穩定幣現金",
    badgeEn: "CASH · 18d",
    badgeZh: "現金 · 18位",
  },
  XAUM: {
    symbol: "XAUM",
    perShare: "0.0005",
    approxUsd: "~$1.78 gold",
    unwrapFeeLabel: "~0.000004 XAUM",
    labelEn: "XAUM Gold",
    labelZh: "XAUM 黃金",
    categoryEn: "Matrixdock Physical Gold",
    categoryZh: "Matrixdock 實體黃金",
    badgeEn: "GOLD · 18d",
    badgeZh: "黃金 · 18位",
  },
  NVDAB: {
    symbol: "NVDAB",
    perShare: "0.01",
    approxUsd: "Tokenized NVDA",
    unwrapFeeLabel: "~0.0001 NVDAB",
    labelEn: "NVDAB Stock",
    labelZh: "NVDAB 美股",
    categoryEn: "Tokenized NVIDIA Stock",
    categoryZh: "代幣化 NVIDIA 美股",
    badgeEn: "US STOCK · 18d",
    badgeZh: "美股 · 18位",
  },
  XAN: {
    symbol: "XAN",
    perShare: "20",
    approxUsd: "Anoma Native",
    unwrapFeeLabel: "~2.1 XAN",
    labelEn: "XAN Anoma",
    labelZh: "XAN 原生幣",
    categoryEn: "Anoma Native Token",
    categoryZh: "Anoma 官方原生幣",
    badgeEn: "ANOMA · 18d",
    badgeZh: "ANOMA · 18位",
  },
};

export const HERO_ASSET_ORDER: readonly HeroAssetSymbol[] = ["USDT", "XAUM", "NVDAB", "XAN"];

export interface SampleHeroState {
  step: "sealed" | "opened" | "claimed";
  theme: EnvelopeTheme;
  asset: HeroAssetSymbol;
  demoClaimMode: "shielded" | "unwrap";
  showProverNote: boolean;
  claimedShareIndex: number;
  /** Live on-chain availability of Flow A Judge Packet from durable Worker nullifier snapshot. */
  judgeStatus: JudgePacketLiveStatus;
  /** True when the live judge packet's shares are all spent on-chain; swaps Hero CTA cleanly to interactive demo (P1-3). */
  judgeAllClaimed: boolean;
  /** Remaining unclaimed shares in Flow A Judge Packet measured from live Worker nullifier snapshot. */
  judgeRemainingShares: number | null;
  /** BSC Mainnet block height at which the Worker nullifier snapshot was confirmed. */
  judgeSnapshotBlock: number | null;
  judgeStatusChecked: boolean;
}

export function createInitialSampleHeroState(): SampleHeroState {
  return {
    step: "sealed",
    theme: "lunar",
    asset: "USDT",
    demoClaimMode: "shielded",
    showProverNote: false,
    claimedShareIndex: 0,
    judgeStatus: "loading",
    judgeAllClaimed: false,
    judgeRemainingShares: null,
    judgeSnapshotBlock: null,
    judgeStatusChecked: false,
  };
}

export const WAVE_C2_MAINNET_FLOWS = [
  {
    flow: "Flow A",
    asset: "USDT",
    step: "A. 1→8 Year-of-the-Goat Split",
    badge: "Tier-16 · #v2e.",
    hash: "0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b",
    blockNumber: 142532997,
    detail: "0.85 USDT wrapped → 8 × 0.10 USDT Tier-16 padded shares (0 exposed recipients; publicly unlockable #v2e. live judge demo packet, first-come first-served)",
  },
  {
    flow: "Flow B",
    asset: "USDT",
    step: "B. $0 B→C In-Pool Re-Gift",
    badge: "0 Unwraps · $0",
    hash: "0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16",
    blockNumber: 142533406,
    detail: "0.20 USDT full in-pool relay: Claim B ($0) + Re-gift B→C ($0), 0 public unwraps, 0 exposed recipients",
  },
  {
    flow: "Flow C",
    asset: "XAN",
    step: "C. Native Anoma XAN Claim",
    badge: "20 XAN · $0",
    hash: "0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27",
    blockNumber: 142533488,
    detail: "20 XAN non-USDT native Anoma token: $0 wrap + $0 live shielded claim, 0 exposed recipients",
  },
  {
    flow: "Flow D",
    asset: "XAUM",
    step: "D. Tokenized Gold XAUM",
    badge: "Gold · $0",
    hash: "0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660",
    blockNumber: 142533570,
    detail: "0.00015 XAUM Matrixdock tokenized gold: $0 wrap + $0 live shielded claim, 0 exposed recipients",
  },
] as const;

export const VERIFIED_MAINNET_PROOFS = [
  {
    step: "1. Wrap ($0)",
    hash: "0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4",
    detail: "1→1 Permit2 USDT deposit ($0 fee)",
  },
  {
    step: "2. Split (1→3)",
    hash: "0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808",
    detail: "Shielded split into Tier-4 padded commitments",
  },
  {
    step: "3. Unwrap Claim",
    hash: "0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21",
    detail: "Zero-gas claim to BSC 0x address",
  },
  {
    step: "4. Shielded ($0)",
    hash: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
    detail: "1→1 private Pay Address claim ($0.00 fee)",
  },
  {
    step: "5. Re-Spend",
    hash: "0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f",
    detail: "Recipient spent the claimed note and cashed out to a 0x address",
  },
  {
    step: "6. Sender Reclaim",
    hash: "0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9",
    detail: "Zero-gas sender reclaim without backend",
  },
] as const;

const SAMPLE_SHARE_SLOTS = [
  { index: 0, claimedByDemo: false },
  { index: 1, claimedByDemo: false },
  { index: 2, claimedByDemo: true },
  { index: 3, claimedByDemo: false },
] as const;

export function greetingForTheme(theme: EnvelopeTheme, locale: Locale): string {
  if (theme === "wedding") return t(locale, "heroSampleGreetingWedding");
  if (theme === "team") return t(locale, "heroSampleGreetingTeam");
  return t(locale, "heroSampleGreeting");
}

function assetButtonLabel(sym: HeroAssetSymbol, locale: Locale): string {
  if (sym === "XAUM") return t(locale, "heroAssetXaum");
  if (sym === "NVDAB") return t(locale, "heroAssetNvdab");
  if (sym === "XAN") return t(locale, "heroAssetXan");
  return t(locale, "heroAssetUsdt");
}

export function renderSampleHeroHtml(
  state: SampleHeroState,
  locale: Locale,
  anonymityStats: AnonymityStatsSnapshot,
  opts: { wasmReady?: boolean; onJudgeLive?: boolean } = {},
): string {
  const preset = HERO_ASSET_PRESETS[state.asset] ?? HERO_ASSET_PRESETS.USDT;
  const sampleWei = parseUnits(preset.perShare, LIVE_DECIMALS) ?? 10n ** 18n;
  const guidance = evaluatePreClaimPrivacyGuidance({
    amountWei: sampleWei,
    tokenSymbol: preset.symbol,
    mode: state.demoClaimMode,
    stats: anonymityStats,
    minutesSincePacketCreated: 5,
  });
  const hasPacket = hasLiveJudgePacket(JUDGE_LIVE_PACKET);
  const totalShares = JUDGE_LIVE_PACKET.shareCount;
  const effectiveJudgeStatus: JudgePacketLiveStatus = !hasPacket
    ? "depleted"
    : state.judgeAllClaimed || state.judgeStatus === "depleted" || state.judgeRemainingShares === 0
      ? "depleted"
      : state.judgeStatus === "unavailable"
        ? "unavailable"
        : state.judgeStatus === "live" && state.judgeRemainingShares !== null && state.judgeRemainingShares > 0
          ? "live"
          : "loading";
  const showMainnetClaimCta = effectiveJudgeStatus === "live" || effectiveJudgeStatus === "loading";
  const judgeExhausted = effectiveJudgeStatus === "depleted" && hasPacket;
  const judgeUnavailable = effectiveJudgeStatus === "unavailable" && hasPacket;
  const themeClass = `theme-${state.theme}`;
  const categoryLabel = locale === "zh-TW" ? preset.categoryZh : preset.categoryEn;

  const topStatusPill =
    effectiveJudgeStatus === "live" || effectiveJudgeStatus === "loading"
      ? t(locale, "heroJudgeLiveBadge")
      : judgeExhausted
        ? t(locale, "heroJudgeClaimedBadge")
        : judgeUnavailable
          ? t(locale, "heroJudgeUnavailableBadge")
          : t(locale, "heroDemoBadge");

  const blockTitle = state.judgeSnapshotBlock
    ? `Verified against BSC Mainnet block #${state.judgeSnapshotBlock.toLocaleString()}`
    : "";

  const liveCountMetaText =
    effectiveJudgeStatus === "live" && state.judgeRemainingShares !== null
      ? `${t(locale, "heroJudgeRemainingLabel", { remaining: state.judgeRemainingShares, total: totalShares })} · ${JUDGE_LIVE_PACKET.perShareDisplay} · 0 Gas`
      : effectiveJudgeStatus === "loading"
        ? `${t(locale, "heroJudgeCheckingMeta")} · ${JUDGE_LIVE_PACKET.perShareDisplay} · 0 Gas`
        : judgeExhausted
          ? t(locale, "heroJudgeDepletedMeta", { total: totalShares })
          : judgeUnavailable
            ? t(locale, "heroJudgeUnavailableMeta")
            : `${preset.perShare} ${preset.symbol} · ${preset.approxUsd} · 0 Gas`;

  const assetBar = (darkSurface: boolean) => `
    <div class="hero-asset-bar ${darkSurface ? "on-dark" : "on-light"}" role="group" aria-label="${esc(t(locale, "heroAssetLabel"))}">
      ${HERO_ASSET_ORDER.map(sym => {
        const active = sym === state.asset;
        return `<button type="button" class="hero-asset-chip ${active ? "is-active" : ""}" data-hero-asset="${sym}" aria-pressed="${active}">
          ${esc(assetButtonLabel(sym, locale))}
        </button>`;
      }).join("")}
    </div>
  `;

  const themeTabs = `
    <div class="envelope-theme-tabs" role="group" aria-label="${esc(t(locale, "liveThemeLabel"))}">
      <button type="button" class="theme-chip ${state.theme === "lunar" ? "is-active" : ""}" data-hero-theme="lunar" aria-pressed="${state.theme === "lunar"}">${esc(t(locale, "heroThemeLunar"))}</button>
      <button type="button" class="theme-chip ${state.theme === "wedding" ? "is-active" : ""}" data-hero-theme="wedding" aria-pressed="${state.theme === "wedding"}">${esc(t(locale, "heroThemeWedding"))}</button>
      <button type="button" class="theme-chip ${state.theme === "team" ? "is-active" : ""}" data-hero-theme="team" aria-pressed="${state.theme === "team"}">${esc(t(locale, "heroThemeTeam"))}</button>
    </div>
  `;

  const envelopeBody =
    state.step === "sealed"
      ? `
        <div class="envelope-flap-arch" aria-hidden="true"></div>
        <div class="envelope-hero-inner">
          <div class="envelope-hero-top">
            <span class="demo-pill ${judgeExhausted ? "is-depleted" : judgeUnavailable ? "is-unavailable" : ""}">${esc(topStatusPill)}</span>
            <span class="mono hero-live-count-pill is-${esc(effectiveJudgeStatus)}" aria-live="polite" ${blockTitle ? `title="${esc(blockTitle)}"` : ""}>${esc(liveCountMetaText)}</span>
          </div>
          ${
            judgeExhausted
              ? `<div class="hero-judge-exhausted-note" role="status">
                   <span>${esc(t(locale, "heroJudgeClaimedBanner"))}</span>
                   ${
                     JUDGE_LIVE_PACKET.splitTxHash
                       ? ` <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(JUDGE_LIVE_PACKET.splitTxHash)}" target="_blank" rel="noopener noreferrer" class="mono" style="color:#f7e5b4;">BscScan ↗</a>`
                       : ""
                   }
                 </div>`
              : ""
          }
          ${
            judgeUnavailable
              ? `<div class="hero-judge-unavailable-note" role="status">
                   <span>${esc(t(locale, "heroJudgeUnavailableBanner"))}</span>
                   <div class="btn-row" style="margin-top:0.5rem;">
                     <button type="button" id="hero-judge-retry-btn" class="btn btn-sm hero-secondary-btn">${esc(t(locale, "heroJudgeRetryBtn"))}</button>
                   </div>
                 </div>`
              : ""
          }
          <p class="envelope-hero-greeting">“${esc(greetingForTheme(state.theme, locale))}”</p>
          <p class="envelope-hero-sub">${esc(t(locale, "heroSampleSub", { amount: preset.perShare, symbol: preset.symbol, category: categoryLabel }))}</p>
          <div class="envelope-seal-row">
            ${
              showMainnetClaimCta
                ? `<button type="button" id="hero-judge-live-btn" class="btn-gold-seal">
                     <span class="wax-emblem" aria-hidden="true">福</span>
                     <span>${esc(t(locale, "heroJudgeOpenBtn"))}</span>
                   </button>
                   <button type="button" id="sample-open-btn" class="btn btn-sm hero-secondary-btn">
                     ${esc(t(locale, "heroOpenBtn"))}
                   </button>`
                : `<button type="button" id="sample-open-btn" class="btn-gold-seal">
                     <span class="wax-emblem" aria-hidden="true">開</span>
                     <span>${esc(t(locale, "heroOpenBtn"))}</span>
                   </button>
                   <a href="#track-heading" class="btn btn-sm hero-secondary-btn">
                     ${esc(t(locale, "heroVerifyReceiptsBtn"))}
                   </a>
                   <a href="#/claim" class="btn btn-sm hero-secondary-btn">
                     ${esc(t(locale, "heroHaveLinkBtn"))}
                   </a>`
            }
          </div>
          <div class="hero-preview-strip">
            ${assetBar(true)}
            ${themeTabs}
          </div>
          <p class="envelope-hero-foot">${esc(opts.wasmReady === false ? t(locale, "heroWasmWarming") : t(locale, "heroSampleFoot"))}</p>
        </div>
      `
      : state.step === "opened"
        ? `
          <div class="envelope-opened-body">
            <div class="envelope-hero-top" style="color:var(--ink);">
              <span class="badge badge-caution">${esc(t(locale, "heroDemoBadge"))}</span>
              <button type="button" id="sample-reset-btn" class="btn btn-sm">${esc(t(locale, "heroReplayBtn"))}</button>
            </div>
            ${assetBar(false)}
            <h2 style="margin:0.55rem 0 0.25rem;font-size:1.18rem;">${esc(t(locale, "heroOpenedTitle", { symbol: preset.symbol }))}</h2>
            <p class="field-hint" style="margin:0 0 0.7rem;">${esc(t(locale, "heroOpenedLead", { amount: preset.perShare, symbol: preset.symbol }))}</p>

            <div class="sample-share-grid">
              ${SAMPLE_SHARE_SLOTS.map(
                s => `
                  <div class="sample-share-tile ${s.claimedByDemo ? "is-taken" : s.index === state.claimedShareIndex ? "is-selected" : ""}">
                    <span class="mono" style="font-weight:700;">#${s.index + 1} · ${esc(preset.perShare)} ${esc(preset.symbol)}</span>
                    <span class="field-hint">${esc(s.claimedByDemo ? t(locale, "heroShareTaken") : t(locale, "heroShareReady"))}</span>
                  </div>
                `,
              ).join("")}
            </div>

            <div class="btn-row" style="margin:0.75rem 0 0.55rem;">
              <button type="button" class="btn btn-sm sample-mode-btn ${state.demoClaimMode === "shielded" ? "btn-primary" : ""}" data-demo-mode="shielded" aria-pressed="${state.demoClaimMode === "shielded"}">
                ${esc(t(locale, "heroModeShielded"))}
              </button>
              <button type="button" class="btn btn-sm sample-mode-btn ${state.demoClaimMode === "unwrap" ? "btn-primary" : ""}" data-demo-mode="unwrap" aria-pressed="${state.demoClaimMode === "unwrap"}">
                ${esc(t(locale, "heroModeUnwrap"))}
              </button>
              <button type="button" id="sample-prover-toggle" class="btn btn-sm ${state.showProverNote ? "btn-ink" : ""}" aria-pressed="${state.showProverNote}">
                ${esc(t(locale, "heroModeProver"))}
              </button>
            </div>

            <div class="notice ${guidance.overallLevel === "good" ? "notice-ok" : "notice-warn"}" style="margin-bottom:0.65rem;">
              <strong>${esc(guidance.headline)}</strong><br />
              <span style="font-size:0.82rem;">${esc(guidance.summary)}</span>
            </div>

            ${
              state.showProverNote
                ? `<div class="notice notice-caution" style="margin-bottom:0.65rem;font-size:0.81rem;">
                     ${esc(t(locale, "heroCompareProverNote"))}
                   </div>`
                : ""
            }

            <div class="btn-row">
              <button type="button" id="sample-claim-btn" class="btn btn-primary hero-cta-mobile-full">
                ${esc(
                  state.demoClaimMode === "shielded"
                    ? t(locale, "heroClaimShieldedBtn", { amount: preset.perShare, symbol: preset.symbol })
                    : t(locale, "heroClaimUnwrapBtn"),
                )}
              </button>
              <a href="#live-send-desk" class="btn btn-sm hero-jump-asset-btn" data-jump-asset="${preset.symbol}">${esc(t(locale, "heroJumpSendBtn", { symbol: preset.symbol }))}</a>
            </div>
          </div>
        `
        : `
          <div class="envelope-opened-body envelope-claimed-celebration">
            <div class="envelope-hero-top" style="color:var(--ink);">
              <span class="badge badge-hidden">✓ ${esc(t(locale, "heroClaimedBadge"))} · ${esc(preset.symbol)}</span>
              <button type="button" id="sample-reset-btn" class="btn btn-sm">${esc(t(locale, "heroReplayBtn"))}</button>
            </div>
            <h2 style="margin:0.55rem 0 0.3rem;font-size:1.22rem;color:var(--emerald);">
              ${esc(
                state.demoClaimMode === "shielded"
                  ? t(locale, "heroClaimedShieldedTitle", { amount: preset.perShare, symbol: preset.symbol })
                  : t(locale, "heroClaimedUnwrapTitle"),
              )}
            </h2>
            <p style="margin:0 0 0.7rem;font-size:0.88rem;color:var(--ink-2);">
              ${esc(
                state.demoClaimMode === "shielded"
                  ? t(locale, "heroClaimedShieldedBody", { symbol: preset.symbol })
                  : t(locale, "heroClaimedUnwrapBody", { fee: preset.unwrapFeeLabel }),
              )}
            </p>
            <div class="sample-result-chips">
              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "heroChipFeeLabel"))}</div>
                <div class="mono" style="font-weight:700;color:${state.demoClaimMode === "shielded" ? "var(--emerald)" : "var(--ink)"};">${state.demoClaimMode === "shielded" ? "$0.00" : esc(preset.unwrapFeeLabel)}</div>
              </div>
              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "heroChipGasLabel"))}</div>
                <div class="mono" style="font-weight:700;color:var(--emerald);">0 BNB</div>
              </div>
              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "heroChipScanLabel"))}</div>
                <div class="mono" style="font-weight:700;color:${state.demoClaimMode === "shielded" ? "var(--emerald)" : "var(--amber)"};">${esc(state.demoClaimMode === "shielded" ? t(locale, "heroChipZeroRecip") : t(locale, "heroChipExitOnly"))}</div>
              </div>
            </div>
            <div class="btn-row" style="margin-top:0.85rem;">
              <a href="#live-send-desk" class="btn btn-primary btn-sm hero-jump-asset-btn" data-jump-asset="${preset.symbol}">${esc(t(locale, "heroJumpSendBtn", { symbol: preset.symbol }))}</a>
              <a href="#mobile-split-preview" class="btn btn-sm">${esc(t(locale, "splitTabSender").replace(/^1\.\s*/, ""))} ↔ ${esc(t(locale, "splitTabRecipient").replace(/^2\.\s*/, ""))}</a>
              <a href="#/evidence" class="btn btn-sm">${esc(t(locale, "navEvidence"))} →</a>
            </div>
          </div>
        `;

  return `
    <section class="hero-section" aria-labelledby="hero-heading">
      <div class="hero-intro">
        <p class="eyebrow">${esc(t(locale, "heroEyebrow"))}</p>
        <h1 id="hero-heading" tabindex="-1">${esc(t(locale, "heroHeading"))}</h1>
        <p class="page-lead">${esc(t(locale, "heroLead"))}</p>
      </div>

      <div class="hero-split">
        <div class="${state.step === "sealed" ? `envelope-hero-card ${themeClass}` : "sheet sheet-accent envelope-reveal-box"}">
          ${envelopeBody}
        </div>

        <div class="hero-proof-col">
          <div class="sheet hero-compact-sheet">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.5rem;">
              <h2 style="margin:0;font-size:1.05rem;">${esc(t(locale, "heroCompareTitle"))}</h2>
              <span class="badge badge-hidden">${esc(t(locale, "heroCompareBadge"))}</span>
            </div>
            <div class="contrast-grid">
              <div class="contrast-card is-public">
                <div class="stat-label" style="color:var(--vermilion-deep);">${esc(t(locale, "heroComparePublicTitle"))}</div>
                <ul class="contrast-list">
                  <li>${esc(t(locale, "heroComparePublic1"))}</li>
                  <li>${esc(t(locale, "heroComparePublic2"))}</li>
                  <li>${esc(t(locale, "heroComparePublic3"))}</li>
                </ul>
              </div>
              <div class="contrast-card is-shielded">
                <div class="stat-label" style="color:var(--emerald);">${esc(t(locale, "heroComparePrivateTitle"))}</div>
                <ul class="contrast-list">
                  <li>${esc(t(locale, "heroComparePrivate1"))}</li>
                  <li>${esc(t(locale, "heroComparePrivate2"))}</li>
                  <li>${esc(t(locale, "heroComparePrivate3"))}</li>
                </ul>
              </div>
            </div>
          </div>

          <div class="sheet hero-compact-sheet">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.4rem;">
              <span class="stat-label" style="color:var(--ink);">${esc(t(locale, "heroProofsTitle"))}</span>
              <span class="badge badge-hidden">Chain 56 · 0 Custom Contracts</span>
            </div>
            <p class="field-hint" style="margin:0 0 0.55rem;font-size:0.81rem;">${esc(t(locale, "heroProofsSummaryLead"))}</p>

            <details class="tech-drawer">
              <summary>${esc(t(locale, "heroTechSummary"))}</summary>
              <div class="tech-drawer-body">
                <p class="field-hint" style="margin:0 0 0.45rem;font-size:0.77rem;">${esc(t(locale, "heroFlowsSub"))}</p>
                <div class="proof-pills proof-pills-featured" style="margin-bottom:0.45rem;">
                  ${WAVE_C2_MAINNET_FLOWS.map(
                    f => `
                      <div class="proof-pill-item is-featured" title="${esc(f.detail)}">
                        <span class="proof-pill-step">${esc(f.step)} <span class="proof-pill-tag">${esc(f.badge)}</span></span>
                        <span class="mono proof-pill-links">
                          <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(f.hash)}" target="_blank" rel="noopener noreferrer">${esc(f.hash.slice(0, 10))}… ↗</a>
                          ·
                          <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(f.hash)}" target="_blank" rel="noopener noreferrer">Gnoma</a>
                        </span>
                      </div>
                    `,
                  ).join("")}
                </div>
                <div class="proof-pills" style="margin-bottom:0.65rem;">
                  ${VERIFIED_MAINNET_PROOFS.map(
                    p => `
                      <div class="proof-pill-item" title="${esc(p.detail)}">
                        <span class="proof-pill-step">${esc(p.step)}</span>
                        <span class="mono proof-pill-links">
                          <a href="${LIVE_BSC_PINS.explorerTxPrefix}${esc(p.hash)}" target="_blank" rel="noopener noreferrer">${esc(p.hash.slice(0, 10))}… ↗</a>
                          ·
                          <a href="${LIVE_BSC_PINS.gnomaTxPrefix}${esc(p.hash)}" target="_blank" rel="noopener noreferrer">Gnoma</a>
                        </span>
                      </div>
                    `,
                  ).join("")}
                </div>
                <p style="margin:0 0 0.5rem;font-size:0.83rem;color:var(--ink-2);">
                  Settled directly on BSC Mainnet (<code>chainId 56</code>) against official AnomaPay ProtocolAdapter v2.0.2 (<code>0x96F77C…053b</code>), ERC-20 Forwarder (<code>0x4902fD…a607</code>), and zero-credential <code>pay.v2.prod.heliax.app</code> (35 official <code>feeEnabled</code> BSC tokens). Builds and checks transactions in-browser; AnomaPay's delegated prover generates the proof. Persistent SQLite Durable Object worker tracks nullifiers &amp; Same-Denomination Public Transfers with per-chunk cursor persistence and live block-lag reporting.
                </p>
                <div class="btn-row">
                  <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Upstream Issue #88 ↗</a>
                  <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Heliax PR #90 ↗</a>
                  <a href="${esc(UPSTREAM_FORK_COMMIT_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Patch @d598301 ↗</a>
                  <a href="${esc(UPSTREAM_COMPARE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Compare Diff ↗</a>
                  <a href="#/evidence" class="btn btn-sm">${esc(t(locale, "navEvidence"))} →</a>
                </div>
              </div>
            </details>
          </div>
        </div>
      </div>

      <div class="partner-growth-pill" role="note">
        <strong>AnomaPay Growth Engine:</strong> ${esc(t(locale, "heroPartnerBanner"))}
      </div>
    </section>
  `;
}

export function bindSampleHeroEvents(
  container: HTMLElement,
  state: SampleHeroState,
  onRerender: () => void,
  onOpenJudgeLive?: (fragment: string) => void,
  onSelectAsset?: (symbol: HeroAssetSymbol) => void,
  onRetryJudgeCheck?: () => void,
): void {
  container.querySelectorAll<HTMLButtonElement>("[data-hero-asset]").forEach(btn => {
    btn.addEventListener("click", () => {
      const sym = btn.dataset.heroAsset as HeroAssetSymbol | undefined;
      if (sym && sym in HERO_ASSET_PRESETS) {
        state.asset = sym;
        onSelectAsset?.(sym);
        announce(`Switched red packet preview asset to ${sym}.`);
        onRerender();
      }
    });
  });

  container.querySelectorAll<HTMLButtonElement>("[data-hero-theme]").forEach(btn => {
    btn.addEventListener("click", () => {
      const th = btn.dataset.heroTheme;
      if (th === "lunar" || th === "wedding" || th === "team") {
        state.theme = th;
        onRerender();
      }
    });
  });

  container.querySelectorAll<HTMLAnchorElement>(".hero-jump-asset-btn").forEach(link => {
    link.addEventListener("click", () => {
      const sym = link.dataset.jumpAsset as HeroAssetSymbol | undefined;
      if (sym && sym in HERO_ASSET_PRESETS) {
        onSelectAsset?.(sym);
      }
    });
  });

  container.querySelector("#hero-judge-live-btn")?.addEventListener("click", () => {
    if (hasLiveJudgePacket(JUDGE_LIVE_PACKET) && onOpenJudgeLive) {
      onOpenJudgeLive(JUDGE_LIVE_PACKET.liveFragment);
    }
  });

  container.querySelector("#hero-judge-retry-btn")?.addEventListener("click", () => {
    announce("Retrying live on-chain remaining packet count check.");
    onRetryJudgeCheck?.();
  });

  container.querySelector("#sample-open-btn")?.addEventListener("click", () => {
    state.step = "opened";
    announce(`Opened sample shielded ${state.asset} red packet. Compare Shielded vs Public 0x cash-out.`);
    onRerender();
  });

  container.querySelector("#sample-claim-btn")?.addEventListener("click", () => {
    state.step = "claimed";
    announce(`Sample ${state.asset} red packet share claimed in interactive preview.`);
    onRerender();
  });

  container.querySelector("#sample-reset-btn")?.addEventListener("click", () => {
    state.step = "sealed";
    state.demoClaimMode = "shielded";
    state.showProverNote = false;
    announce("Reset sample red packet preview.");
    onRerender();
  });

  container.querySelector("#sample-prover-toggle")?.addEventListener("click", () => {
    state.showProverNote = !state.showProverNote;
    onRerender();
  });

  container.querySelectorAll<HTMLButtonElement>(".sample-mode-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const m = btn.dataset.demoMode;
      if (m === "shielded" || m === "unwrap") {
        state.demoClaimMode = m;
        onRerender();
      }
    });
  });
}
