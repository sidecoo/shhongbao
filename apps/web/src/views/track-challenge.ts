import { LIVE_BSC_PINS } from "@anomapay/core";
import { t, type Locale } from "../i18n/index.js";
import { inspectBscTxPrivacy, type TxPrivacyInspection } from "../live/tx-inspector.js";
import { announce, esc } from "../ui-helpers.js";

export interface TrackChallengeState {
  activeAttack: "recipients" | "count" | "gas" | null;
  txInput: string;
  inspecting: boolean;
  inspectError: string | null;
  inspection: TxPrivacyInspection | null;
}

export function createInitialTrackChallengeState(): TrackChallengeState {
  return {
    activeAttack: "recipients",
    txInput: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
    inspecting: false,
    inspectError: null,
    inspection: null,
  };
}

const PRESETS = {
  shielded: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
  regift: "0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16",
  xanClaim: "0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27",
  xaumClaim: "0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660",
  wrap: "0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4",
  public: "0xd4134049ac9b2f7d55ae19be67159091b80c6c970949cc7eb6429b4975c6013a",
} as const;

function attackDetailHtml(attack: TrackChallengeState["activeAttack"], locale: Locale): string {
  const isZh = locale === "zh-TW";
  if (attack === "recipients") {
    return isZh
      ? `<div class="notice notice-ok"><strong>破案結果：暴露 0 個收款人地址！</strong><br />不論是 USDT 隱私領取 <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.shielded}" target="_blank" rel="noopener noreferrer" class="mono">0xfd9af1c3… ↗</a>、$0 B→C 池內接力 <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.regift}" target="_blank" rel="noopener noreferrer" class="mono">0xf70cf3a1… ↗</a>，或非 USDT 資產（<a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.xanClaim}" target="_blank" rel="noopener noreferrer" class="mono">20 XAN ↗</a> / <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.xaumClaim}" target="_blank" rel="noopener noreferrer" class="mono">XAUM 黃金 ↗</a>），每筆都只寫入 1 筆 <code>ActionExecuted</code> 且 <strong>0 筆公開 ERC-20 Transfer</strong>。對比公開紅包 <code>AgcRedPackets #1</code> 一次洩漏 1,000 個領取地址。</div>`
      : `<div class="notice notice-ok"><strong>Detective Result: 0 recipient addresses exposed!</strong><br />Across USDT claim <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.shielded}" target="_blank" rel="noopener noreferrer" class="mono">0xfd9af1c3… ↗</a>, $0 B→C in-pool re-gift <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.regift}" target="_blank" rel="noopener noreferrer" class="mono">0xf70cf3a1… ↗</a>, native Anoma <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.xanClaim}" target="_blank" rel="noopener noreferrer" class="mono">20 XAN ↗</a>, and tokenized gold <a href="${LIVE_BSC_PINS.explorerTxPrefix}${PRESETS.xaumClaim}" target="_blank" rel="noopener noreferrer" class="mono">XAUM ↗</a>, every tx emits only 1 <code>ActionExecuted</code> and <strong>0 public ERC-20 transfers</strong> — versus 1,000 public claimer addresses on <code>AgcRedPackets #1</code>.</div>`;
  }
  if (attack === "count") {
    return isZh
      ? `<div class="notice notice-ok"><strong>破案結果：單份金額完全隱藏，份數 N 遮蔽為 {4, 8, 16, 32}！</strong><br />主網 1→8 羊年紅包分拆 <a href="${LIVE_BSC_PINS.explorerTxPrefix}0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b" target="_blank" rel="noopener noreferrer" class="mono">0x7ebebeff… ↗</a>（Tier-16）與 1→3 分拆 <a href="${LIVE_BSC_PINS.explorerTxPrefix}0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808" target="_blank" rel="noopener noreferrer" class="mono">0x9a0c8358… ↗</a>（Tier-4）在鏈上只顯示加密承諾雜湊，並以 1-wei 拋棄式補空對齊至固定層級。</div>`
      : `<div class="notice notice-ok"><strong>Detective Result: Per-share amounts hidden; exact N masked to {4, 8, 16, 32}!</strong><br />Both our live 1→8 Year-of-the-Goat split <a href="${LIVE_BSC_PINS.explorerTxPrefix}0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b" target="_blank" rel="noopener noreferrer" class="mono">0x7ebebeff… ↗</a> (Tier-16) and 1→3 split <a href="${LIVE_BSC_PINS.explorerTxPrefix}0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808" target="_blank" rel="noopener noreferrer" class="mono">0x9a0c8358… ↗</a> (Tier-4) publish only opaque commitment hashes padded with 1-wei throwaway notes.</div>`;
  }
  if (attack === "gas") {
    return isZh
      ? `<div class="notice notice-ok"><strong>破案結果：燃料圖譜徹底斷鏈（0 BNB Gas）！</strong><br />我方實測 BSC 公開紅包中有 <strong>49.4%（666 人抽樣中 329 人）</strong>因首次 BNB 燃料同源而被群聚。AnomaPay 由 relayer 打包結算，收款人完全免持 BNB、免簽 EVM 交易。</div>`
      : `<div class="notice notice-ok"><strong>Detective Result: Funding graph severed (0 BNB gas required)!</strong><br />In our BSC baseline study, <strong>49.4% (329 of 666 sampled)</strong> of public claimers were clustered by shared first BNB gas funders. AnomaPay's relayer settles claims with 0 BNB from recipients.</div>`;
  }
  return "";
}

export function renderTrackChallengeHtml(state: TrackChallengeState, locale: Locale): string {
  const ins = state.inspection;
  const verdictClass =
    ins?.verdict === "shielded-anomapay"
      ? "notice-ok"
      : ins?.verdict === "anomapay-edge"
        ? "notice-warn"
        : "notice-err";

  return `
    <section class="sheet" style="margin-bottom:1.5rem;" aria-labelledby="track-heading">
      <div style="margin-bottom:0.85rem;">
        <p class="eyebrow">${esc(t(locale, "trackEyebrow"))}</p>
        <h2 id="track-heading" style="margin:0 0 0.3rem;">${esc(t(locale, "trackHeading"))}</h2>
        <p class="field-hint" style="margin:0;max-width:74ch;">${esc(t(locale, "trackLead"))}</p>
      </div>

      <div class="two-col">
        <div class="sheet-inset">
          <div class="btn-row" style="margin-bottom:0.75rem;">
            <button type="button" class="btn btn-sm track-attack-btn ${state.activeAttack === "recipients" ? "btn-primary" : ""}" data-attack="recipients">${esc(t(locale, "trackBtn1"))}</button>
            <button type="button" class="btn btn-sm track-attack-btn ${state.activeAttack === "count" ? "btn-primary" : ""}" data-attack="count">${esc(t(locale, "trackBtn2"))}</button>
            <button type="button" class="btn btn-sm track-attack-btn ${state.activeAttack === "gas" ? "btn-primary" : ""}" data-attack="gas">${esc(t(locale, "trackBtn3"))}</button>
          </div>
          ${attackDetailHtml(state.activeAttack, locale)}
        </div>

        <div class="sheet-inset">
          <form id="tx-inspector-form" class="form-grid" style="gap:0.55rem;" novalidate>
            <div class="field">
              <label for="tx-inspector-input">${esc(t(locale, "trackInspectorLabel"))}</label>
              <div style="display:flex;gap:0.45rem;align-items:center;">
                <input id="tx-inspector-input" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.txInput)}" placeholder="0x…" />
                <button type="submit" class="btn btn-primary btn-sm" ${state.inspecting ? "disabled" : ""}>${state.inspecting ? "…" : esc(t(locale, "trackInspectorBtn"))}</button>
              </div>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.shielded}">${esc(t(locale, "trackPresetShielded"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.regift}">${esc(t(locale, "trackPresetRegift"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.xanClaim}">${esc(t(locale, "trackPresetXan"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.xaumClaim}">${esc(t(locale, "trackPresetXaum"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.wrap}">${esc(t(locale, "trackPresetWrap"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${PRESETS.public}">${esc(t(locale, "trackPresetPublic"))}</button>
            </div>
          </form>

          ${state.inspectError ? `<div class="notice notice-err" style="margin-top:0.6rem;">${esc(state.inspectError)}</div>` : ""}
          ${
            ins
              ? `<div class="notice ${verdictClass}" style="margin-top:0.65rem;font-size:0.83rem;">
                  <strong>${esc(ins.headline)}</strong><br />
                  <span>${esc(ins.summary)}</span>
                  <div class="mono" style="margin-top:0.4rem;font-size:0.76rem;">
                    Block #${ins.blockNumber} · ActionExecuted: ${ins.actionExecutedCount} · Nullifiers: ${ins.nullifierCount} · Commitments: ${ins.commitmentCount} · Public ERC-20 Transfers: ${ins.publicErc20TransferCount} · Exposed Recipients: ${ins.exposedRecipientCount}${ins.tokenSummary ? ` · Observed: ${esc(ins.tokenSummary)}` : ""}
                  </div>
                </div>`
              : ""
          }
        </div>
      </div>
    </section>
  `;
}

export function bindTrackChallengeEvents(
  container: HTMLElement,
  state: TrackChallengeState,
  onRerender: () => void,
): void {
  container.querySelectorAll<HTMLButtonElement>(".track-attack-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const a = btn.dataset.attack;
      if (a === "recipients" || a === "count" || a === "gas") {
        state.activeAttack = a;
        onRerender();
      }
    });
  });

  const runInspect = async (hash: string) => {
    state.txInput = hash;
    state.inspecting = true;
    state.inspectError = null;
    onRerender();
    try {
      state.inspection = await inspectBscTxPrivacy(hash);
      announce(`BSC transaction privacy verdict: ${state.inspection.headline}`);
    } catch (err) {
      state.inspection = null;
      state.inspectError = err instanceof Error ? err.message : String(err);
    } finally {
      state.inspecting = false;
      onRerender();
    }
  };

  container.querySelector("#tx-inspector-input")?.addEventListener("input", e => {
    state.txInput = (e.target as HTMLInputElement).value;
  });

  container.querySelector("#tx-inspector-form")?.addEventListener("submit", e => {
    e.preventDefault();
    void runInspect(state.txInput);
  });

  container.querySelectorAll<HTMLButtonElement>(".tx-preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const h = btn.dataset.hash;
      if (h) void runInspect(h);
    });
  });
}
