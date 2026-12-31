import type { EnvelopeTheme } from "@anomapay/core";
import { t, type Locale } from "../i18n/index.js";
import { renderOfflineQrSvg } from "../live/qr.js";
import {
  exportRedPacketCardPng,
  randomVisualSealNonce,
  renderOfflineRedPacketSvg,
  triggerDataUrlDownload,
} from "../live/share-card.js";
import { announce, esc, triggerDownload } from "../ui-helpers.js";
import {
  HERO_ASSET_ORDER,
  HERO_ASSET_PRESETS,
  greetingForTheme,
  type HeroAssetSymbol,
} from "./sample-hero.js";

export type SplitFlowStage = "compose" | "sent" | "opened" | "claimed" | "regifted";

export interface MobileSplitState {
  stage: SplitFlowStage;
  activeMobilePane: "sender" | "recipient";
  autoPlaying: boolean;
  visualNonce: string;
  cardExportError: string | null;
}

const PUBLIC_APP_URL = "https://shhongbao.sidecoo.com";
const STAGE_ORDER: readonly SplitFlowStage[] = ["compose", "sent", "opened", "claimed", "regifted"];

let splitWalkthroughTimer: ReturnType<typeof setInterval> | null = null;

export function createInitialMobileSplitState(): MobileSplitState {
  return {
    stage: "compose",
    activeMobilePane: "sender",
    autoPlaying: false,
    visualNonce: randomVisualSealNonce(),
    cardExportError: null,
  };
}

export function stopMobileSplitWalkthrough(state: MobileSplitState): void {
  state.autoPlaying = false;
  if (splitWalkthroughTimer !== null) {
    clearInterval(splitWalkthroughTimer);
    splitWalkthroughTimer = null;
  }
}

function bridgeMessage(stage: SplitFlowStage, locale: Locale): { title: string; detail: string } {
  const isZh = locale === "zh-TW";
  if (stage === "compose") {
    return isZh
      ? { title: "零伺服器 #v2. 連結", detail: "秘密僅存於 URL #fragment，絕不經過後端" }
      : { title: "Zero-Server #v2. Link", detail: "Secret stays in URL #fragment; never hits any server" };
  }
  if (stage === "sent") {
    return isZh
      ? { title: "聊天軟體直傳 →", detail: "開啟後立即 history.replaceState 清除網址列" }
      : { title: "Any Chat App →", detail: "URL scrubbed via history.replaceState on load" };
  }
  if (stage === "opened") {
    return isZh
      ? { title: "Passkey 生物辨識", detail: "WebAuthn PRF 記憶體衍生金鑰 · 0 BNB Gas" }
      : { title: "Passkey PRF Claim", detail: "Biometric in-memory keyring · 0 BNB gas" };
  }
  if (stage === "claimed") {
    return isZh
      ? { title: "$0.00 池內完成", detail: "BscScan 暴露 0 個收款地址、0 筆單份金額" }
      : { title: "$0.00 Shielded", detail: "0 recipient addresses & 0 amounts on BscScan" };
  }
  return isZh
    ? { title: "全程不出池接力", detail: "直接從隱私池再包一封紅包 · 零公開出金" }
    : { title: "In-Pool Re-Gift", detail: "Passed to next friend with zero public unwrap" };
}

export function renderMobileSplitPreviewHtml(
  state: MobileSplitState,
  opts: { asset: HeroAssetSymbol; theme: EnvelopeTheme; locale: Locale },
): string {
  const { asset, theme, locale } = opts;
  const preset = HERO_ASSET_PRESETS[asset] ?? HERO_ASSET_PRESETS.USDT;
  const greeting = greetingForTheme(theme, locale);
  const themeClass = `theme-${theme}`;
  const bridge = bridgeMessage(state.stage, locale);
  const stageIdx = STAGE_ORDER.indexOf(state.stage);
  const sentOrAfter = stageIdx >= 1;

  const shareCardSvg = renderOfflineRedPacketSvg({
    greeting,
    tokenSymbol: preset.symbol,
    shareCount: 4,
    passphraseProtected: false,
    theme,
    visualNonce: state.visualNonce,
    includeQr: true,
  });

  const qrSvg = renderOfflineQrSvg(PUBLIC_APP_URL, {
    size: 164,
    label: "Offline scannable QR code for shhongbao.sidecoo.com",
  });

  const senderPhoneInner = `
    <div class="phone-status-bar" aria-hidden="true">
      <span class="mono">9:41</span>
      <span class="phone-notch"></span>
      <span class="mono">BSC 56</span>
    </div>
    <div class="phone-app-head">
      <span class="phone-role-pill is-sender">${esc(t(locale, "splitSenderTitle"))}</span>
      <span class="mono" style="font-size:0.7rem;color:var(--ink-muted);">390×844</span>
    </div>
    <div class="phone-envelope-mini ${themeClass}">
      <div class="phone-env-top">
        <span class="mono" style="font-size:0.68rem;letter-spacing:0.06em;opacity:0.9;">2027 · ${esc(preset.symbol)}</span>
        <span class="phone-fee-chip">$0.00 Fee</span>
      </div>
      <div class="phone-env-amount">${esc(preset.perShare)} ${esc(preset.symbol)}</div>
      <div class="phone-env-note">“${esc(greeting)}”</div>
    </div>
    <div class="phone-asset-mini-row" role="group" aria-label="${esc(t(locale, "heroAssetLabel"))}">
      ${HERO_ASSET_ORDER.map(sym => {
        const active = sym === asset;
        return `<button type="button" class="phone-mini-chip ${active ? "is-active" : ""}" data-split-asset="${sym}" aria-pressed="${active}">${sym}</button>`;
      }).join("")}
    </div>
    <div class="phone-action-stack">
      <button type="button" id="split-sender-send-btn" class="btn ${sentOrAfter ? "btn-ink" : "btn-primary"} phone-cta-btn">
        ${sentOrAfter ? `✓ ${esc(t(locale, "splitSenderSentBadge"))}` : esc(t(locale, "splitSenderSendBtn"))}
      </button>
      <div class="phone-bsc-strip">
        <span class="stat-label">BscScan</span>
        <span class="mono" style="font-size:0.72rem;color:var(--emerald);font-weight:700;">0 recipient addresses</span>
      </div>
    </div>
  `;

  let recipientBody = "";
  if (state.stage === "compose") {
    recipientBody = `
      <div class="phone-chat-wait">
        <p style="margin:0 0 0.7rem;font-size:0.8rem;color:var(--ink-2);">${esc(t(locale, "splitRecipientWaiting"))}</p>
        <button type="button" id="split-jump-incoming-btn" class="btn btn-sm phone-cta-btn">${esc(t(locale, "splitRecipientJumpBtn"))}</button>
      </div>
    `;
  } else if (state.stage === "sent") {
    recipientBody = `
      <div class="phone-chat-bubble">
        <div class="phone-chat-meta">${esc(t(locale, "splitRecipientChatNote"))}</div>
        <div class="phone-envelope-mini ${themeClass}" style="margin:0.45rem 0 0.65rem;">
          <div class="phone-env-top">
            <span class="mono" style="font-size:0.68rem;">SHHONGBAO · #v2.</span>
            <span class="phone-fee-chip">0 BNB Gas</span>
          </div>
          <div class="phone-env-note" style="margin-top:0.35rem;font-weight:700;font-size:0.88rem;">“${esc(greeting)}”</div>
          <div class="mono" style="font-size:0.68rem;opacity:0.84;margin-top:0.25rem;">shhongbao.sidecoo.com/#/c#v2.••••</div>
        </div>
        <button type="button" id="split-recipient-unseal-btn" class="btn-gold-seal phone-cta-btn" style="min-block-size:44px;font-size:0.86rem;padding:0.5rem 0.9rem;">
          <span class="wax-emblem" aria-hidden="true">開</span>
          <span>${esc(t(locale, "splitRecipientUnsealBtn"))}</span>
        </button>
      </div>
    `;
  } else if (state.stage === "opened") {
    recipientBody = `
      <div class="phone-unseal-sheet">
        <span class="badge badge-caution" style="margin-bottom:0.4rem;">${esc(preset.symbol)} · 0 BNB Gas</span>
        <div class="phone-amount-reveal">${esc(preset.perShare)} ${esc(preset.symbol)}</div>
        <div class="phone-passkey-box">
          <strong>Passkey PRF</strong>
          <span>${esc(t(locale, "splitRecipientPasskeyNote"))}</span>
        </div>
        <button type="button" id="split-recipient-claim-btn" class="btn btn-primary phone-cta-btn">
          ${esc(t(locale, "splitRecipientClaimBtn", { amount: preset.perShare, symbol: preset.symbol }))}
        </button>
      </div>
    `;
  } else if (state.stage === "claimed") {
    recipientBody = `
      <div class="phone-claimed-sheet">
        <span class="badge badge-hidden" style="margin-bottom:0.4rem;">✓ $0.00 Shielded</span>
        <div class="phone-claimed-title">${esc(t(locale, "splitRecipientClaimedTitle", { amount: preset.perShare, symbol: preset.symbol }))}</div>
        <p style="margin:0.25rem 0 0.7rem;font-size:0.78rem;color:var(--ink-2);">${esc(t(locale, "splitRecipientClaimedSub"))}</p>
        <button type="button" id="split-recipient-regift-btn" class="btn btn-primary phone-cta-btn">
          ${esc(t(locale, "splitRecipientRegiftBtn"))}
        </button>
      </div>
    `;
  } else {
    recipientBody = `
      <div class="phone-claimed-sheet">
        <span class="badge badge-hidden" style="margin-bottom:0.4rem;">✓ Zero Unwrap Relay</span>
        <div class="phone-claimed-title">${esc(t(locale, "splitRecipientRegiftedTitle"))}</div>
        <p style="margin:0.25rem 0 0.7rem;font-size:0.78rem;color:var(--ink-2);">${esc(t(locale, "splitRecipientRegiftedSub"))}</p>
        <button type="button" id="split-inline-replay-btn" class="btn btn-sm phone-cta-btn">
          ${esc(t(locale, "splitReplayBtn"))}
        </button>
      </div>
    `;
  }

  const recipientPhoneInner = `
    <div class="phone-status-bar" aria-hidden="true">
      <span class="mono">9:41</span>
      <span class="phone-notch"></span>
      <span class="mono">0 Gas</span>
    </div>
    <div class="phone-app-head">
      <span class="phone-role-pill is-recipient">${esc(t(locale, "splitRecipientTitle"))}</span>
      <span class="mono" style="font-size:0.7rem;color:var(--emerald);">${stageIdx >= 3 ? "~8s ✓" : `Step ${Math.min(4, stageIdx + 1)}/4`}</span>
    </div>
    <div class="phone-stage-body">
      ${recipientBody}
    </div>
  `;

  return `
    <section id="mobile-split-preview" class="sheet split-preview-section" aria-labelledby="split-preview-heading">
      <div class="split-preview-head">
        <div>
          <p class="eyebrow">${esc(t(locale, "splitEyebrow"))}</p>
          <h2 id="split-preview-heading" style="margin:0 0 0.28rem;">${esc(t(locale, "splitHeading"))}</h2>
          <p class="field-hint" style="margin:0;max-width:74ch;">${esc(t(locale, "splitLead", { symbol: preset.symbol }))}</p>
        </div>
        <div class="btn-row">
          <button type="button" id="split-autoplay-btn" class="btn btn-primary btn-sm">
            ${esc(state.autoPlaying ? t(locale, "splitPauseBtn") : t(locale, "splitPlayBtn"))}
          </button>
          <button type="button" id="split-replay-btn" class="btn btn-sm">${esc(t(locale, "splitReplayBtn"))}</button>
        </div>
      </div>

      <div class="split-mobile-tablist" role="tablist" aria-label="Phone view switcher">
        <button type="button" role="tab" id="split-tab-sender" class="split-mobile-tab" aria-selected="${state.activeMobilePane === "sender"}" tabindex="${state.activeMobilePane === "sender" ? "0" : "-1"}" data-split-pane="sender">
          ${esc(t(locale, "splitTabSender"))}
        </button>
        <button type="button" role="tab" id="split-tab-recipient" class="split-mobile-tab" aria-selected="${state.activeMobilePane === "recipient"}" tabindex="${state.activeMobilePane === "recipient" ? "0" : "-1"}" data-split-pane="recipient">
          ${esc(t(locale, "splitTabRecipient"))}
        </button>
      </div>

      <div class="split-stage-container" data-active-pane="${state.activeMobilePane}">
        <div class="split-stage-grid">
          <article class="phone-frame phone-sender ${state.activeMobilePane === "sender" ? "is-mobile-active" : ""}" role="tabpanel" aria-labelledby="split-tab-sender">
            ${senderPhoneInner}
          </article>

          <div class="split-bridge" aria-live="polite">
            <span class="badge badge-hidden">${esc(bridge.title)}</span>
            <span class="split-bridge-arrow" aria-hidden="true">⇄</span>
            <span class="field-hint" style="text-align:center;">${esc(bridge.detail)}</span>
          </div>

          <article class="phone-frame phone-recipient ${state.activeMobilePane === "recipient" ? "is-mobile-active" : ""}" role="tabpanel" aria-labelledby="split-tab-recipient">
            ${recipientPhoneInner}
          </article>
        </div>
      </div>

      <div class="split-card-dock">
        <div class="split-card-preview-wrap">
          <div class="split-card-img-box">
            <img alt="2027 Year of the Goat Shhongbao Offline Share Card with QR Code" src="data:image/svg+xml;charset=utf-8,${encodeURIComponent(shareCardSvg)}" width="1200" height="630" />
          </div>
          <div class="split-qr-box">
            <img alt="Scannable Offline QR Code for shhongbao.sidecoo.com" src="data:image/svg+xml;charset=utf-8,${encodeURIComponent(qrSvg)}" width="164" height="164" />
            <span class="mono" style="font-size:0.72rem;color:var(--ink-2);">shhongbao.sidecoo.com</span>
          </div>
        </div>
        <div class="split-card-actions">
          <div>
            <h3 style="margin:0 0 0.2rem;font-size:0.98rem;">${esc(t(locale, "splitCardTitle"))}</h3>
            <p class="field-hint" style="margin:0;">${esc(t(locale, "splitCardSub"))}</p>
          </div>
          ${state.cardExportError ? `<div class="notice notice-err" style="margin-top:0.45rem;">${esc(state.cardExportError)}</div>` : ""}
          <div class="btn-row" style="margin-top:0.65rem;">
            <button type="button" id="split-download-png-btn" class="btn btn-primary btn-sm">${esc(t(locale, "splitDownloadPngBtn"))}</button>
            <button type="button" id="split-download-svg-btn" class="btn btn-sm">${esc(t(locale, "splitDownloadSvgBtn"))}</button>
            <button type="button" id="split-download-qr-btn" class="btn btn-sm">${esc(t(locale, "splitDownloadQrBtn"))}</button>
          </div>
        </div>
      </div>
    </section>
  `;
}

export function bindMobileSplitPreviewEvents(
  container: HTMLElement,
  state: MobileSplitState,
  opts: {
    asset: HeroAssetSymbol;
    theme: EnvelopeTheme;
    locale: Locale;
    onSelectAsset: (sym: HeroAssetSymbol) => void;
    onRerender: () => void;
  },
): void {
  const { asset, theme, locale, onSelectAsset, onRerender } = opts;
  const preset = HERO_ASSET_PRESETS[asset] ?? HERO_ASSET_PRESETS.USDT;
  const greeting = greetingForTheme(theme, locale);

  const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>("[data-split-pane]"));
  const selectPane = (pane: "sender" | "recipient") => {
    state.activeMobilePane = pane;
    onRerender();
  };
  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => {
      const p = tab.dataset.splitPane;
      if (p === "sender" || p === "recipient") selectPane(p);
    });
    tab.addEventListener("keydown", e => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft" || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const nextIdx =
          e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : (idx + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
        const nextPane = tabs[nextIdx]?.dataset.splitPane;
        if (nextPane === "sender" || nextPane === "recipient") {
          selectPane(nextPane);
          container.querySelector<HTMLButtonElement>(`[data-split-pane="${nextPane}"]`)?.focus();
        }
      }
    });
  });

  container.querySelectorAll<HTMLButtonElement>("[data-split-asset]").forEach(btn => {
    btn.addEventListener("click", () => {
      const sym = btn.dataset.splitAsset as HeroAssetSymbol | undefined;
      if (sym && sym in HERO_ASSET_PRESETS) {
        onSelectAsset(sym);
      }
    });
  });

  container.querySelector("#split-sender-send-btn")?.addEventListener("click", () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "sent";
    state.activeMobilePane = "recipient";
    announce("Sealed red packet link sent to Recipient Phone preview.");
    onRerender();
  });

  container.querySelector("#split-jump-incoming-btn")?.addEventListener("click", () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "sent";
    state.activeMobilePane = "recipient";
    onRerender();
  });

  container.querySelector("#split-recipient-unseal-btn")?.addEventListener("click", () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "opened";
    announce("Recipient unsealed the 2027 red packet.");
    onRerender();
  });

  container.querySelector("#split-recipient-claim-btn")?.addEventListener("click", () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "claimed";
    announce(`Recipient claimed ${preset.perShare} ${preset.symbol} privately with $0 fee and 0 BNB gas.`);
    onRerender();
  });

  container.querySelector("#split-recipient-regift-btn")?.addEventListener("click", () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "regifted";
    announce("Re-gifted privately inside AnomaPay shielded pool.");
    onRerender();
  });

  const resetPhones = () => {
    stopMobileSplitWalkthrough(state);
    state.stage = "compose";
    state.activeMobilePane = "sender";
    announce("Reset dual-phone preview.");
    onRerender();
  };
  container.querySelector("#split-replay-btn")?.addEventListener("click", resetPhones);
  container.querySelector("#split-inline-replay-btn")?.addEventListener("click", resetPhones);

  container.querySelector("#split-autoplay-btn")?.addEventListener("click", () => {
    if (state.autoPlaying) {
      stopMobileSplitWalkthrough(state);
      onRerender();
      return;
    }
    state.autoPlaying = true;
    if (state.stage === "regifted") {
      state.stage = "compose";
      state.activeMobilePane = "sender";
    }
    onRerender();
    splitWalkthroughTimer = setInterval(() => {
      const idx = STAGE_ORDER.indexOf(state.stage);
      const next = STAGE_ORDER[idx + 1];
      if (!next) {
        stopMobileSplitWalkthrough(state);
        onRerender();
        return;
      }
      state.stage = next;
      state.activeMobilePane = next === "compose" ? "sender" : "recipient";
      onRerender();
    }, 2200);
  });

  const buildCurrentCardSvg = () =>
    renderOfflineRedPacketSvg({
      greeting,
      tokenSymbol: preset.symbol,
      shareCount: 4,
      passphraseProtected: false,
      theme,
      visualNonce: state.visualNonce,
      includeQr: true,
    });

  container.querySelector("#split-download-svg-btn")?.addEventListener("click", () => {
    state.cardExportError = null;
    triggerDownload(`shhongbao-2027-${preset.symbol.toLowerCase()}-card.svg`, buildCurrentCardSvg(), "image/svg+xml;charset=utf-8");
    announce(`Downloaded offline 2027 ${preset.symbol} SVG share card.`);
  });

  container.querySelector("#split-download-png-btn")?.addEventListener("click", async () => {
    state.cardExportError = null;
    try {
      const pngUrl = await exportRedPacketCardPng(buildCurrentCardSvg());
      triggerDataUrlDownload(`shhongbao-2027-${preset.symbol.toLowerCase()}-card.png`, pngUrl);
      announce(`Downloaded offline 2027 ${preset.symbol} PNG share card.`);
    } catch (err) {
      state.cardExportError = err instanceof Error ? err.message : String(err);
      onRerender();
    }
  });

  container.querySelector("#split-download-qr-btn")?.addEventListener("click", () => {
    const qr = renderOfflineQrSvg(PUBLIC_APP_URL, {
      size: 512,
      label: "Offline QR Code for shhongbao.sidecoo.com",
    });
    triggerDownload("shhongbao-2027-qr.svg", qr, "image/svg+xml;charset=utf-8");
    announce("Downloaded offline QR code SVG.");
  });
}
