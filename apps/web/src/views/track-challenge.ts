import {
  LIVE_BSC_PINS,
  buildSelectiveDisclosureReceipt,
  findBscAssetBySymbol,
  formatUnits,
  verifySelectiveDisclosureReceiptOnChain,
  type SelectiveDisclosureReceiptV2,
  type SelectiveReceiptVerification,
} from "@anomapay/core";
import openingsRaw from "../../../../evidence/openings.json";
import { t, type Locale } from "../i18n/index.js";
import { inspectBscTxPrivacy, type TxPrivacyInspection } from "../live/tx-inspector.js";
import { announce, esc } from "../ui-helpers.js";

export interface MainnetOpeningEntry {
  id: string;
  flow: string;
  label: string;
  receipt: SelectiveDisclosureReceiptV2;
}

export const MAINNET_NOTE_OPENINGS: readonly MainnetOpeningEntry[] = (
  openingsRaw as { openings: MainnetOpeningEntry[] }
).openings;

export interface TrackChallengeState {
  activeAttack: "recipients" | "count" | "gas" | null;
  txInput: string;
  inspecting: boolean;
  inspectError: string | null;
  inspection: TxPrivacyInspection | null;
  openingSelectedId: string;
  openingTamperMode: "authentic" | "plus-1-wei" | "forged-1m";
  openingBusy: boolean;
  openingResult: SelectiveReceiptVerification | null;
}

export function createInitialTrackChallengeState(): TrackChallengeState {
  return {
    activeAttack: "recipients",
    txInput: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
    inspecting: false,
    inspectError: null,
    inspection: null,
    openingSelectedId: MAINNET_NOTE_OPENINGS[1]?.id ?? MAINNET_NOTE_OPENINGS[0]?.id ?? "flow-b-regift",
    openingTamperMode: "authentic",
    openingBusy: false,
    openingResult: null,
  };
}

export const TRACK_PRESETS = {
  shielded: "0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6",
  regift: "0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16",
  xanClaim: "0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27",
  xaumClaim: "0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660",
  wrap: "0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4",
  /** Real BSC Mainnet Claim #1 tx of AgcRedPackets #1 (exposes claimer EOA + exact payout + BNB gas). */
  public: "0xb017795a45e968af9a1b171c92cad05e0a41610ad684278b1217fb2672dc23a4",
} as const;

/** Builds a mutated receipt JSON for interactive cryptographic tamper demonstrations. */
export function buildDemoOpeningPayload(
  entry: MainnetOpeningEntry,
  mode: "authentic" | "plus-1-wei" | "forged-1m",
): string {
  const base = entry.receipt;
  if (mode === "authentic") {
    return JSON.stringify(base);
  }
  const tok = findBscAssetBySymbol(base.tokenSymbol) ?? LIVE_BSC_PINS.tokens.USDT;
  if (mode === "plus-1-wei" && base.createdNote) {
    const bumpedNet = BigInt(base.netAmountWei) + 1n;
    const bumpedGross = BigInt(base.grossAmountWei) + 1n;
    const mutatedNote = { ...base.createdNote, quantity: bumpedNet.toString(10) };
    // Even with freshly recomputed commitment & SHA-256 digest, on-chain ActionExecuted check MUST reject!
    const forged = buildSelectiveDisclosureReceipt({
      txHash: base.txHash,
      mode: "shielded",
      token: tok,
      grossAmount: bumpedGross,
      feeAmount: BigInt(base.feeAmountWei),
      netAmount: bumpedNet,
      consumedNullifier: base.consumedNullifier,
      createdNote: mutatedNote,
      recipientLabel: `${base.recipientLabel} [TAMPERED +1 wei]`,
      claimedAt: base.claimedAt,
    });
    return JSON.stringify(forged);
  }
  // Forged 1,000,000 USDT claim against real tx hash + fake nullifier + valid local SHA-256!
  const fakeAmt = 1_000_000n * 10n ** BigInt(LIVE_BSC_PINS.tokens.USDT.decimals);
  const forged1m = buildSelectiveDisclosureReceipt({
    txHash: TRACK_PRESETS.shielded,
    mode: "shielded",
    token: LIVE_BSC_PINS.tokens.USDT,
    grossAmount: fakeAmt,
    feeAmount: 0n,
    netAmount: fakeAmt,
    consumedNullifier: "ff".repeat(32),
    recipientLabel: "Attacker Forged 1,000,000 USDT Receipt",
    claimedAt: base.claimedAt,
  });
  return JSON.stringify(forged1m);
}

function attackDetailHtml(attack: TrackChallengeState["activeAttack"], locale: Locale): string {
  const isZh = locale === "zh-TW";
  if (attack === "recipients") {
    return isZh
      ? `<div class="notice notice-ok"><strong>破案結果：暴露 0 個收款人地址！</strong><br />不論是 USDT 隱私領取 <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.shielded}" target="_blank" rel="noopener noreferrer" class="mono">0xfd9af1c3… ↗</a>、$0 B→C 池內接力 <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.regift}" target="_blank" rel="noopener noreferrer" class="mono">0xf70cf3a1… ↗</a>，或非 USDT 資產（<a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.xanClaim}" target="_blank" rel="noopener noreferrer" class="mono">20 XAN ↗</a> / <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.xaumClaim}" target="_blank" rel="noopener noreferrer" class="mono">XAUM 黃金 ↗</a>），每筆都只寫入 1 筆 <code>ActionExecuted</code> 且 <strong>0 筆公開 ERC-20 Transfer</strong>。對比公開紅包 <code>AgcRedPackets #1</code> 單筆領取 <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.public}" target="_blank" rel="noopener noreferrer" class="mono">0xb017795a… ↗</a> 直接暴露領取地址與金額（共 1,000 筆公開領取）。</div>`
      : `<div class="notice notice-ok"><strong>Detective Result: 0 recipient addresses exposed!</strong><br />Across USDT claim <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.shielded}" target="_blank" rel="noopener noreferrer" class="mono">0xfd9af1c3… ↗</a>, $0 B→C in-pool re-gift <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.regift}" target="_blank" rel="noopener noreferrer" class="mono">0xf70cf3a1… ↗</a>, native Anoma <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.xanClaim}" target="_blank" rel="noopener noreferrer" class="mono">20 XAN ↗</a>, and tokenized gold <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.xaumClaim}" target="_blank" rel="noopener noreferrer" class="mono">XAUM ↗</a>, every tx emits only 1 <code>ActionExecuted</code> and <strong>0 public ERC-20 transfers</strong> — versus 1/1 (100%) recipient exposure on public claim <a href="${LIVE_BSC_PINS.explorerTxPrefix}${TRACK_PRESETS.public}" target="_blank" rel="noopener noreferrer" class="mono">0xb017795a… ↗</a> (1,000 public claims on <code>AgcRedPackets #1</code>).</div>`;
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
  const selectedOpening =
    MAINNET_NOTE_OPENINGS.find(o => o.id === state.openingSelectedId) ?? MAINNET_NOTE_OPENINGS[0];
  const openRes = state.openingResult;
  const isZh = locale === "zh-TW";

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

          <div style="margin-top:0.85rem;padding-top:0.75rem;border-top:1px solid var(--rule);">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.45rem;">
              <span class="stat-label">${isZh ? "密碼學選擇性揭露驗票（BSC 主網 ARM Commitment）" : "Cryptographic Note-Opening Proof (BSC ActionExecuted)"}</span>
              <span class="badge badge-hidden">v2 On-Chain · Zero Keys</span>
            </div>
            <p class="field-hint" style="margin:0 0 0.55rem;">
              ${
                isZh
                  ? "不用相信任何後端報表：點選下方真實主網收據，由瀏覽器重算 ARM 承諾雜湊並直接核對 BSC 主網 ActionExecuted 事件日誌 — 改動 1 wei 即刻失效。"
                  : "Don't trust any UI text: recompute the ARM note commitment locally and verify it verbatim against live BSC Mainnet ActionExecuted logs — tampering by even 1 wei fails closed."
              }
            </p>
            <div class="btn-row" style="margin-bottom:0.5rem;">
              ${MAINNET_NOTE_OPENINGS.map(
                o => `<button type="button" class="btn btn-sm opening-pick-btn ${o.id === selectedOpening?.id ? "btn-primary" : ""}" data-oid="${esc(o.id)}">${esc(o.label.replace(/^Flow [^:]+:\s*/, ""))}</button>`,
              ).join("")}
            </div>
            <div class="btn-row">
              <button type="button" id="track-verify-opening-btn" class="btn btn-primary btn-sm" ${state.openingBusy ? "disabled" : ""}>
                ${state.openingBusy ? (isZh ? "正在查驗 BSC 主網…" : "Verifying on BSC RPC…") : isZh ? "✓ 查主網驗證真實金額" : "✓ Verify Real Note on BSC"}
              </button>
              <button type="button" id="track-tamper-1wei-btn" class="btn btn-sm" ${state.openingBusy ? "disabled" : ""}>
                ${isZh ? "試改 +1 wei（看它如何拒收）" : "Tamper +1 wei (Watch Reject)"}
              </button>
              <button type="button" id="track-forged-1m-btn" class="btn btn-sm" ${state.openingBusy ? "disabled" : ""}>
                ${isZh ? "試偽造 1,000,000 USDT" : "Test Forged 1M USDT"}
              </button>
            </div>
            ${
              openRes
                ? `<div class="notice ${openRes.authenticOnChain ? "notice-ok" : "notice-err"}" style="margin-top:0.6rem;font-size:0.81rem;">
                    <strong>${
                      openRes.authenticOnChain
                        ? `✓ Cryptographically Verified on BSC Mainnet (Block #${openRes.blockNumber ?? "?"})`
                        : state.openingTamperMode === "plus-1-wei"
                          ? "✕ REJECTED (+1 wei Tamper Caught Against Live BSC ActionExecuted!)"
                          : state.openingTamperMode === "forged-1m"
                            ? "✕ REJECTED (Forged 1,000,000 USDT Receipt Caught Against Live BSC RPC!)"
                            : "✕ On-Chain Verification Failed"
                    }</strong>
                    <ul style="margin:0.35rem 0 0;padding-left:1.1rem;">
                      ${openRes.checks
                        .filter(c => !c.pass || c.name.startsWith("onChain") || c.name === "createdNoteBinding")
                        .map(c => `<li>${c.pass ? "✓" : "✕"} <strong>${esc(c.name)}:</strong> ${esc(c.detail)}</li>`)
                        .join("")}
                    </ul>
                  </div>`
                : ""
            }
          </div>
        </div>

        <div class="sheet-inset">
          <form id="tx-inspector-form" class="form-grid" style="gap:0.55rem;" novalidate>
            <div class="field">
              <label for="tx-inspector-input">${esc(t(locale, "trackInspectorLabel"))}</label>
              <div class="inline-input-row">
                <input id="tx-inspector-input" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(state.txInput)}" placeholder="0x…" />
                <button type="submit" class="btn btn-primary btn-sm" ${state.inspecting ? "disabled" : ""}>${state.inspecting ? "…" : esc(t(locale, "trackInspectorBtn"))}</button>
              </div>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.shielded}">${esc(t(locale, "trackPresetShielded"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.regift}">${esc(t(locale, "trackPresetRegift"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.xanClaim}">${esc(t(locale, "trackPresetXan"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.xaumClaim}">${esc(t(locale, "trackPresetXaum"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.wrap}">${esc(t(locale, "trackPresetWrap"))}</button>
              <button type="button" class="btn btn-sm tx-preset-btn" data-hash="${TRACK_PRESETS.public}">${esc(t(locale, "trackPresetPublic"))}</button>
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

  const runOpeningVerify = async (mode: "authentic" | "plus-1-wei" | "forged-1m") => {
    const entry = MAINNET_NOTE_OPENINGS.find(o => o.id === state.openingSelectedId) ?? MAINNET_NOTE_OPENINGS[0];
    if (!entry || state.openingBusy) return;
    state.openingTamperMode = mode;
    state.openingBusy = true;
    state.openingResult = null;
    onRerender();
    try {
      const payload = buildDemoOpeningPayload(entry, mode);
      state.openingResult = await verifySelectiveDisclosureReceiptOnChain(payload);
      announce(
        state.openingResult.authenticOnChain
          ? `Verified ${formatUnits(BigInt(entry.receipt.netAmountWei), entry.receipt.tokenDecimals)} ${entry.receipt.tokenSymbol} note opening on BSC Mainnet.`
          : "Tampered or forged receipt rejected against BSC Mainnet ActionExecuted logs.",
      );
    } catch (err) {
      state.openingResult = {
        valid: false,
        authenticOnChain: false,
        verificationLevel: "failed",
        checks: [{ name: "onChainRpcFetch", pass: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    } finally {
      state.openingBusy = false;
      onRerender();
    }
  };

  container.querySelectorAll<HTMLButtonElement>(".opening-pick-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const oid = btn.dataset.oid;
      if (oid) {
        state.openingSelectedId = oid;
        state.openingResult = null;
        onRerender();
      }
    });
  });
  container.querySelector("#track-verify-opening-btn")?.addEventListener("click", () => {
    void runOpeningVerify("authentic");
  });
  container.querySelector("#track-tamper-1wei-btn")?.addEventListener("click", () => {
    void runOpeningVerify("plus-1-wei");
  });
  container.querySelector("#track-forged-1m-btn")?.addEventListener("click", () => {
    void runOpeningVerify("forged-1m");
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
