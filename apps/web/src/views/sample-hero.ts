import {
  LIVE_BSC_PINS,
  LIVE_DECIMALS,
  evaluatePreClaimPrivacyGuidance,
  parseUnits,
  type AnonymityStatsSnapshot,
  type EnvelopeTheme,
} from "@anomapay/core";
import { JUDGE_LIVE_PACKET, hasLiveJudgePacket } from "../data/judge-packet.js";
import { UPSTREAM_ISSUE_URL, UPSTREAM_PR90_URL } from "../data/telemetry.js";
import { t, type Locale } from "../i18n/index.js";
import { announce, esc } from "../ui-helpers.js";

export interface SampleHeroState {
  step: "sealed" | "opened" | "claimed";
  theme: EnvelopeTheme;
  demoClaimMode: "shielded" | "unwrap";
  showProverNote: boolean;
  claimedShareIndex: number;
  /** True when the live judge packet's shares are all spent on-chain; swaps Hero CTA cleanly to interactive demo (P1-3). */
  judgeAllClaimed: boolean;
  judgeStatusChecked: boolean;
}

export function createInitialSampleHeroState(): SampleHeroState {
  return {
    step: "sealed",
    theme: "lunar",
    demoClaimMode: "shielded",
    showProverNote: false,
    claimedShareIndex: 0,
    judgeAllClaimed: false,
    judgeStatusChecked: false,
  };
}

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

const SAMPLE_SHARES = [
  { index: 0, amount: "1.00", claimedByDemo: false },
  { index: 1, amount: "1.00", claimedByDemo: false },
  { index: 2, amount: "1.00", claimedByDemo: true },
  { index: 3, amount: "1.00", claimedByDemo: false },
] as const;

function greetingForTheme(theme: EnvelopeTheme, locale: Locale): string {
  if (theme === "wedding") return t(locale, "heroSampleGreetingWedding");
  if (theme === "team") return t(locale, "heroSampleGreetingTeam");
  return t(locale, "heroSampleGreeting");
}

export function renderSampleHeroHtml(
  state: SampleHeroState,
  locale: Locale,
  anonymityStats: AnonymityStatsSnapshot,
  opts: { wasmReady?: boolean; onJudgeLive?: boolean } = {},
): string {
  const sampleWei = parseUnits("1.00", LIVE_DECIMALS) ?? 10n ** 18n;
  const guidance = evaluatePreClaimPrivacyGuidance({
    amountWei: sampleWei,
    tokenSymbol: "USDT",
    mode: state.demoClaimMode,
    stats: anonymityStats,
    minutesSincePacketCreated: 5,
  });
  const liveJudgeAvailable = hasLiveJudgePacket(JUDGE_LIVE_PACKET) && !state.judgeAllClaimed;
  const judgeExhausted = hasLiveJudgePacket(JUDGE_LIVE_PACKET) && state.judgeAllClaimed;
  const themeClass = `theme-${state.theme}`;

  const themeTabs = `
    <div class="envelope-theme-tabs" role="group" aria-label="${esc(t(locale, "liveThemeLabel"))}">
      <button type="button" class="theme-chip ${state.theme === "lunar" ? "is-active" : ""}" data-hero-theme="lunar">${esc(t(locale, "heroThemeLunar"))}</button>
      <button type="button" class="theme-chip ${state.theme === "wedding" ? "is-active" : ""}" data-hero-theme="wedding">${esc(t(locale, "heroThemeWedding"))}</button>
      <button type="button" class="theme-chip ${state.theme === "team" ? "is-active" : ""}" data-hero-theme="team">${esc(t(locale, "heroThemeTeam"))}</button>
    </div>
  `;

  const envelopeBody =
    state.step === "sealed"
      ? `
        <div class="envelope-hero-inner">
          <div class="envelope-hero-top">
            <span class="demo-pill">${esc(liveJudgeAvailable ? t(locale, "heroJudgeLiveBadge") : judgeExhausted ? t(locale, "heroJudgeClaimedBadge") : t(locale, "heroDemoBadge"))}</span>
            <span class="mono" style="font-size:0.74rem;opacity:0.88;">${liveJudgeAvailable ? esc(`${JUDGE_LIVE_PACKET.shareCount} × ${JUDGE_LIVE_PACKET.perShareDisplay} · $0 Gas`) : "USDT · XAUM · NVDAB · $0 Gas"}</span>
          </div>
          ${themeTabs}
          <p class="envelope-hero-greeting">“${esc(greetingForTheme(state.theme, locale))}”</p>
          <p class="envelope-hero-sub">${esc(t(locale, "heroSampleSub"))}</p>
          <div class="envelope-seal-row" style="flex-wrap:wrap;">
            ${
              liveJudgeAvailable
                ? `<button type="button" id="hero-judge-live-btn" class="btn-gold-seal">
                     ${esc(t(locale, "heroJudgeOpenBtn"))}
                   </button>
                   <button type="button" id="sample-open-btn" class="btn btn-sm" style="background:rgba(255,255,255,0.14);color:#fffaf0;border-color:rgba(247,220,155,0.5);">
                     ${esc(t(locale, "heroOpenBtn"))}
                   </button>`
                : `<button type="button" id="sample-open-btn" class="btn-gold-seal">
                     ${esc(t(locale, "heroOpenBtn"))}
                   </button>
                   <a href="#/claim" class="btn btn-sm" style="background:rgba(255,255,255,0.14);color:#fffaf0;border-color:rgba(247,220,155,0.5);">
                     ${esc(t(locale, "heroHaveLinkBtn"))}
                   </a>`
            }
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
            <h2 style="margin:0.55rem 0 0.25rem;font-size:1.18rem;">${esc(t(locale, "heroOpenedTitle"))}</h2>
            <p class="field-hint" style="margin:0 0 0.7rem;">${esc(t(locale, "heroOpenedLead"))}</p>

            <div class="sample-share-grid">
              ${SAMPLE_SHARES.map(
                s => `
                  <div class="sample-share-tile ${s.claimedByDemo ? "is-taken" : s.index === state.claimedShareIndex ? "is-selected" : ""}">
                    <span class="mono" style="font-weight:700;">#${s.index + 1} · ${s.amount} USDT</span>
                    <span class="field-hint">${esc(s.claimedByDemo ? t(locale, "heroShareTaken") : t(locale, "heroShareReady"))}</span>
                  </div>
                `,
              ).join("")}
            </div>

            <div class="btn-row" style="margin:0.75rem 0 0.55rem;">
              <button type="button" class="btn btn-sm sample-mode-btn ${state.demoClaimMode === "shielded" ? "btn-primary" : ""}" data-demo-mode="shielded">
                ${esc(t(locale, "heroModeShielded"))}
              </button>
              <button type="button" class="btn btn-sm sample-mode-btn ${state.demoClaimMode === "unwrap" ? "btn-primary" : ""}" data-demo-mode="unwrap">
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
              <button type="button" id="sample-claim-btn" class="btn btn-primary">
                ${esc(
                  state.demoClaimMode === "shielded"
                    ? t(locale, "heroClaimShieldedBtn")
                    : t(locale, "heroClaimUnwrapBtn"),
                )}
              </button>
              <a href="#live-send-desk" class="btn btn-sm">${esc(t(locale, "heroJumpSendBtn"))}</a>
            </div>
          </div>
        `
        : `
          <div class="envelope-opened-body">
            <div class="envelope-hero-top" style="color:var(--ink);">
              <span class="badge badge-hidden">${esc(t(locale, "heroClaimedBadge"))}</span>
              <button type="button" id="sample-reset-btn" class="btn btn-sm">${esc(t(locale, "heroReplayBtn"))}</button>
            </div>
            <h2 style="margin:0.55rem 0 0.3rem;font-size:1.22rem;color:var(--emerald);">
              ${esc(
                state.demoClaimMode === "shielded"
                  ? t(locale, "heroClaimedShieldedTitle")
                  : t(locale, "heroClaimedUnwrapTitle"),
              )}
            </h2>
            <p style="margin:0 0 0.7rem;font-size:0.88rem;color:var(--ink-2);">
              ${esc(
                state.demoClaimMode === "shielded"
                  ? t(locale, "heroClaimedShieldedBody")
                  : t(locale, "heroClaimedUnwrapBody"),
              )}
            </p>
            <div class="sample-result-chips">
              <div class="sheet-inset">
                <div class="stat-label">${esc(t(locale, "heroChipFeeLabel"))}</div>
                <div class="mono" style="font-weight:700;color:${state.demoClaimMode === "shielded" ? "var(--emerald)" : "var(--ink)"};">${state.demoClaimMode === "shielded" ? "$0.00" : "~0.014 USDT"}</div>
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
              <a href="#live-send-desk" class="btn btn-primary btn-sm">${esc(t(locale, "heroJumpSendBtn"))}</a>
              <a href="#/visibility" class="btn btn-sm">${esc(t(locale, "navVisibility"))} →</a>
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
        <div class="partner-growth-pill" role="note">
          <strong>AnomaPay Growth Engine:</strong> ${esc(t(locale, "heroPartnerBanner"))}
        </div>
      </div>

      <div class="hero-split">
        <div class="${state.step === "sealed" ? `envelope-hero-card ${themeClass}` : "sheet sheet-accent envelope-reveal-box"}">
          ${envelopeBody}
        </div>

        <div class="hero-proof-col">
          <div class="sheet" style="padding:1.1rem 1.2rem;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.65rem;">
              <h2 style="margin:0;font-size:1.1rem;">${esc(t(locale, "heroCompareTitle"))}</h2>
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

          <div class="sheet" style="padding:1.05rem 1.2rem;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.55rem;">
              <span class="stat-label" style="color:var(--ink);">${esc(t(locale, "heroProofsTitle"))}</span>
              <span class="badge badge-hidden">Chain 56 · 35 Official Assets</span>
            </div>
            <div class="proof-pills">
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

            <details class="tech-drawer" style="margin-top:0.75rem;">
              <summary>${esc(t(locale, "heroTechSummary"))}</summary>
              <div class="tech-drawer-body">
                <p style="margin:0 0 0.5rem;font-size:0.83rem;color:var(--ink-2);">
                  Settled directly on BSC Mainnet (<code>chainId 56</code>) against official AnomaPay ProtocolAdapter v2.0.2 (<code>0x96F77C…053b</code>), ERC-20 Forwarder (<code>0x4902fD…a607</code>), and zero-credential <code>pay.v2.prod.heliax.app</code> (35 official <code>feeEnabled</code> BSC tokens). Persistent SQLite Durable Object worker tracks nullifiers &amp; Same-Denomination Public Transfers with per-chunk cursor persistence and live block-lag reporting.
                </p>
                <div class="btn-row">
                  <a href="${esc(UPSTREAM_ISSUE_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Upstream Issue #88 ↗</a>
                  <a href="${esc(UPSTREAM_PR90_URL)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Heliax PR #90 ↗</a>
                  <a href="#/evidence" class="btn btn-sm">${esc(t(locale, "navEvidence"))} →</a>
                </div>
              </div>
            </details>
          </div>
        </div>
      </div>
    </section>
  `;
}

export function bindSampleHeroEvents(
  container: HTMLElement,
  state: SampleHeroState,
  onRerender: () => void,
  onOpenJudgeLive?: (fragment: string) => void,
): void {
  container.querySelectorAll<HTMLButtonElement>("[data-hero-theme]").forEach(btn => {
    btn.addEventListener("click", () => {
      const th = btn.dataset.heroTheme;
      if (th === "lunar" || th === "wedding" || th === "team") {
        state.theme = th;
        onRerender();
      }
    });
  });

  container.querySelector("#hero-judge-live-btn")?.addEventListener("click", () => {
    if (hasLiveJudgePacket(JUDGE_LIVE_PACKET) && onOpenJudgeLive) {
      onOpenJudgeLive(JUDGE_LIVE_PACKET.liveFragment);
    }
  });

  container.querySelector("#sample-open-btn")?.addEventListener("click", () => {
    state.step = "opened";
    announce("Opened sample shielded red packet. Compare Shielded vs Public 0x cash-out.");
    onRerender();
  });

  container.querySelector("#sample-claim-btn")?.addEventListener("click", () => {
    state.step = "claimed";
    announce("Sample red packet share claimed in interactive preview.");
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
