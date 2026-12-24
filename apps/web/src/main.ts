import "./styles/main.css";
import { classifyFragment } from "@anomapay/core";
import { ShhongbaoEngine, extractLinkSeed, type BackendMode } from "./engine.js";
import { createInitialSendState, renderSendView } from "./views/send.js";
import { createInitialClaimState, renderClaimView } from "./views/claim.js";
import { createInitialLiveSendState, renderLiveSendView } from "./views/live-send.js";
import { createInitialLiveClaimState, renderLiveClaimView } from "./views/live-claim.js";
import { createInitialVisibilityState, renderVisibilityView } from "./views/visibility.js";
import { renderEvidenceView } from "./views/evidence.js";
import { inspectLivePacket, DEFAULT_LIVE_WORKER_URL } from "./live/live-engine.js";
import { loadInitialLocale, saveLocale, t, type Locale } from "./i18n/index.js";
import { announce, esc } from "./ui-helpers.js";

type RouteId = "send" | "claim" | "visibility" | "evidence";

const ROUTE_TITLES: Record<RouteId, string> = {
  send: "Send Red Packet | Shhongbao",
  claim: "Claim & Recovery | Shhongbao",
  visibility: "Who Can See What | Shhongbao",
  evidence: "Evidence & SDK Patch | Shhongbao",
};

const engine = new ShhongbaoEngine();
const sendState = createInitialSendState();
const claimState = createInitialClaimState();
const liveSendState = createInitialLiveSendState();
const liveClaimState = createInitialLiveClaimState();
const visibilityState = createInitialVisibilityState();
let locale: Locale = loadInitialLocale();
let currentRoute: RouteId = "send";
let bootError: string | null = null;
let booted = false;

if (typeof document !== "undefined") {
  document.documentElement.lang = locale;
}

function parseLocation(): { route: RouteId; capturedFragment?: string; isCompactLive?: boolean } {
  const path = window.location.pathname;
  const hash = window.location.hash;

  // Check for v2 compact live link: /c#v2.…, #/c#v2.…, #/c#v2p.…, #/claim#v2.…, or #/claim#v2p.… (L1 fix)
  const rawAfterC = path.endsWith("/c") && hash.length > 1
    ? hash.slice(1)
    : hash.startsWith("#/c#")
      ? hash.slice(4)
      : hash.startsWith("#/claim#")
        ? hash.slice(8)
        : null;

  if (rawAfterC) {
    const kind = classifyFragment(rawAfterC);
    if (kind === "v2-direct" || kind === "v2-passphrase") {
      window.history.replaceState(null, "", `${path.replace(/\/c$/, "/")}#/claim`);
      return { route: "claim", capturedFragment: rawAfterC, isCompactLive: true };
    }
    const legacyFrag = extractLinkSeed(`#${rawAfterC}`);
    if (legacyFrag) {
      window.history.replaceState(null, "", `${path.replace(/\/c$/, "/")}#/claim`);
      return { route: "claim", capturedFragment: legacyFrag, isCompactLive: false };
    }
  }

  const clean = hash.replace(/^#\/?/, "").split(/[?#]/)[0] || "send";
  if (clean === "claim" || clean === "visibility" || clean === "evidence" || clean === "send") {
    return { route: clean };
  }
  return { route: "send" };
}

async function inspectCapturedFragment(fragment: string, isCompactLive = false): Promise<void> {
  if (isCompactLive) {
    engine.config.mode = "live";
    liveClaimState.linkInput = "";
    liveClaimState.error = null;
    liveClaimState.busy = true;
    renderShell();
    try {
      liveClaimState.inspected = await inspectLivePacket(fragment, {
        workerUrl: engine.config.workerUrl || DEFAULT_LIVE_WORKER_URL,
      });
      liveClaimState.pendingPassphraseFragment = null;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "PASSPHRASE_REQUIRED") {
        liveClaimState.pendingPassphraseFragment = fragment;
        liveClaimState.error = null;
      } else {
        liveClaimState.inspected = null;
        liveClaimState.error = msg;
      }
    } finally {
      liveClaimState.busy = false;
      renderShell();
    }
    return;
  }

  // Legacy v1 simulated link: hold only in JS memory (SHB-M02).
  claimState.linkInput = "";
  claimState.fragmentStrippedNotice = true;
  claimState.error = null;
  try {
    claimState.inspected = await engine.inspectPacket(fragment);
  } catch (err) {
    claimState.inspected = null;
    claimState.error = err instanceof Error ? err.message : String(err);
  }
  renderShell();
}

function attachLightDismissFallback(dialog: HTMLDialogElement): void {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e: PointerEvent) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener("pointerdown", e => {
    pressedOutside = outside(e);
  });
  dialog.addEventListener("pointerup", e => {
    if (pressedOutside && outside(e)) dialog.close();
  });
}

function renderShell(): void {
  const app = document.getElementById("app");
  if (!app) return;

  document.title = ROUTE_TITLES[currentRoute];
  const isLive = booted ? engine.config.mode === "live" : true;

  app.innerHTML = `
    <header class="site-header">
      <div class="header-inner">
        <a href="#/send" class="brand-group" aria-label="Shhongbao home">
          <span class="seal-mark" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <rect x="3" y="3" width="18" height="18" rx="2.5" stroke="currentColor" stroke-width="1.6"/>
              <path d="M7.5 14.5C7.5 16 8.8 16.8 10.3 16.8C11.9 16.8 13 15.9 13 14.6C13 13.4 12.1 12.8 10.4 12.4L9.6 12.2C8.3 11.9 7.8 11.4 7.8 10.5C7.8 9.4 8.8 8.7 10.2 8.7C11.6 8.7 12.5 9.4 12.7 10.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
              <path d="M15.8 8.7V16.8M15.8 12.6H19.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
            </svg>
          </span>
          <span>
            <span class="brand-title">Shhongbao</span>
            <span class="brand-sub">${esc(t(locale, "brandSub"))}</span>
          </span>
        </a>

        <nav class="primary-nav" aria-label="Primary">
          <a href="#/send" class="nav-link" aria-current="${currentRoute === "send" ? "page" : "false"}">${esc(t(locale, "navSend"))}</a>
          <a href="#/claim" class="nav-link" aria-current="${currentRoute === "claim" ? "page" : "false"}">${esc(t(locale, "navClaim"))}</a>
          <a href="#/visibility" class="nav-link" aria-current="${currentRoute === "visibility" ? "page" : "false"}">${esc(t(locale, "navVisibility"))}</a>
          <a href="#/evidence" class="nav-link" aria-current="${currentRoute === "evidence" ? "page" : "false"}">${esc(t(locale, "navEvidence"))}</a>
          <a href="https://youtu.be/hlk9t-Od8is" class="nav-link" target="_blank" rel="noopener noreferrer">${esc(t(locale, "navDemo"))}</a>
          <a href="https://github.com/sidecoo/shhongbao" class="nav-link" target="_blank" rel="noopener noreferrer">${esc(t(locale, "navGithub"))}</a>
        </nav>

        <div style="display:flex;align-items:center;gap:0.45rem;">
          <button type="button" id="toggle-lang-btn" class="btn btn-sm" aria-label="Switch language">${esc(t(locale, "langToggle"))}</button>
          <button type="button" id="open-settings-btn" class="mode-pill ${isLive ? "is-live" : ""}" aria-haspopup="dialog">
            <span class="mode-dot" aria-hidden="true"></span>
            <span>${esc(isLive ? t(locale, "modeLive") : t(locale, "modeSim"))}</span>
          </button>
        </div>
      </div>
    </header>

    <main id="main-content" class="main-shell">
      <div class="honesty-ribbon" role="note">
        <span>${esc(isLive ? t(locale, "ribbonLive") : t(locale, "ribbonSim"))}</span>
        <div style="display:flex;gap:0.4rem;flex:none;">
          <button type="button" id="quick-mode-toggle-btn" class="btn btn-primary btn-sm">
            ${esc(isLive ? t(locale, "modeSim") : t(locale, "modeLive"))}
          </button>
          <button type="button" id="ribbon-settings-btn" class="btn btn-sm">${esc(t(locale, "settingsBtn"))}</button>
        </div>
      </div>

      ${
        bootError
          ? `<div class="notice notice-err" role="alert">Failed to initialize AnomaPay SDK WASM: ${esc(bootError)}</div>`
          : !booted
            ? `<div class="sheet"><p class="mono" style="margin:0;">Initializing @anomaorg/anoma-app-sdk 2.0.1 WASM &amp; cryptographic keyrings…</p></div>`
            : `<div id="view-root"></div>`
      }
    </main>

    <footer class="site-footer">
      <div class="footer-inner">
        <span><strong>Shhongbao</strong> · Private Red Packets on AnomaPay (BNB Smart Chain) · Pure static build, zero external CDNs · <a href="https://youtu.be/hlk9t-Od8is" target="_blank" rel="noopener noreferrer">Demo Video ↗</a> · <a href="https://github.com/sidecoo/shhongbao" target="_blank" rel="noopener noreferrer">GitHub ↗</a> · <a href="/llms.txt">llms.txt</a></span>
        <span class="mono">PA v2.0.2: 0x96F77C…053b · Core Mutation: 97.87% · BSC Mainnet Settled</span>
      </div>
    </footer>

    <dialog id="settings-dialog" class="settings-dialog" closedby="any" aria-labelledby="settings-title">
      <div class="dialog-head">
        <h2 id="settings-title" style="margin:0;font-size:1.15rem;">${esc(t(locale, "settingsTitle"))}</h2>
        <button type="button" id="close-settings-x" class="btn btn-sm" aria-label="Close settings">✕</button>
      </div>
      <form id="settings-form" method="dialog">
        <div class="dialog-body">
          <div class="field">
            <label for="cfg-mode">${esc(t(locale, "settingsModeLabel"))}</label>
            <select id="cfg-mode">
              <option value="live" ${isLive ? "selected" : ""}>${esc(t(locale, "settingsModeLive"))}</option>
              <option value="simulated" ${!isLive ? "selected" : ""}>${esc(t(locale, "settingsModeSim"))}</option>
            </select>
          </div>
          <div class="field">
            <label for="cfg-backend-url">${esc(t(locale, "settingsBackendLabel"))}</label>
            <input id="cfg-backend-url" type="url" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(engine.config.backendUrl)}" />
          </div>
          <div class="field">
            <label for="cfg-worker-url">${esc(t(locale, "settingsWorkerLabel"))}</label>
            <input id="cfg-worker-url" type="url" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" value="${esc(engine.config.workerUrl)}" />
          </div>
          <div class="field">
            <label for="cfg-confirmations">${esc(t(locale, "settingsConfLabel"))}</label>
            <input id="cfg-confirmations" type="number" min="1" max="64" value="${esc(engine.config.requiredConfirmations)}" />
          </div>
        </div>
        <div class="dialog-foot">
          <button type="button" id="cancel-settings-btn" class="btn">${esc(t(locale, "settingsCancel"))}</button>
          <button type="submit" class="btn btn-primary">${esc(t(locale, "settingsSave"))}</button>
        </div>
      </form>
    </dialog>
  `;

  const dialog = document.getElementById("settings-dialog") as HTMLDialogElement | null;
  if (dialog) attachLightDismissFallback(dialog);
  const openDialog = () => dialog?.showModal();
  document.getElementById("open-settings-btn")?.addEventListener("click", openDialog);
  document.getElementById("ribbon-settings-btn")?.addEventListener("click", openDialog);
  document.getElementById("close-settings-x")?.addEventListener("click", () => dialog?.close());
  document.getElementById("cancel-settings-btn")?.addEventListener("click", () => dialog?.close());

  document.getElementById("toggle-lang-btn")?.addEventListener("click", () => {
    locale = locale === "en" ? "zh-TW" : "en";
    saveLocale(locale);
    renderShell();
  });

  document.getElementById("quick-mode-toggle-btn")?.addEventListener("click", () => {
    engine.config.mode = engine.config.mode === "live" ? "simulated" : "live";
    announce(`Switched to ${engine.config.mode === "live" ? "Live BSC Mainnet" : "Simulated Studio"}.`);
    renderShell();
  });

  document.getElementById("settings-form")?.addEventListener("submit", e => {
    e.preventDefault();
    const mode = (document.getElementById("cfg-mode") as HTMLSelectElement).value as BackendMode;
    const backendUrl = (document.getElementById("cfg-backend-url") as HTMLInputElement).value.trim();
    const workerUrl = (document.getElementById("cfg-worker-url") as HTMLInputElement).value.trim();
    const conf = Number.parseInt((document.getElementById("cfg-confirmations") as HTMLInputElement).value, 10);
    engine.config = {
      ...engine.config,
      mode,
      backendUrl: backendUrl || engine.config.backendUrl,
      workerUrl: workerUrl || engine.config.workerUrl,
      requiredConfirmations: Number.isFinite(conf) && conf >= 1 ? conf : 15,
    };
    dialog?.close();
    announce(`Mode switched to ${mode === "live" ? "Live BSC Mainnet (Permit2)" : "Simulated Studio"}.`);
    renderShell();
  });

  if (!booted) return;
  const viewRoot = document.getElementById("view-root");
  if (!viewRoot) return;

  if (currentRoute === "send") {
    if (isLive) {
      renderLiveSendView(
        viewRoot,
        liveSendState,
        locale,
        engine.config.backendUrl,
        fragment => {
          currentRoute = "claim";
          window.location.hash = "#/claim";
          void inspectCapturedFragment(fragment, true);
        },
        renderShell,
        engine.config.workerUrl,
      );
    } else {
      renderSendView(
        viewRoot,
        engine,
        sendState,
        fragment => {
          currentRoute = "claim";
          window.location.hash = "#/claim";
          void inspectCapturedFragment(fragment, false);
        },
        renderShell,
      );
    }
  } else if (currentRoute === "claim") {
    if (isLive) {
      renderLiveClaimView(
        viewRoot,
        liveClaimState,
        locale,
        { backendUrl: engine.config.backendUrl, workerUrl: engine.config.workerUrl },
        renderShell,
      );
    } else {
      renderClaimView(viewRoot, engine, claimState, renderShell);
    }
  } else if (currentRoute === "visibility") {
    renderVisibilityView(viewRoot, visibilityState, renderShell);
  } else {
    renderEvidenceView(viewRoot);
  }
}

async function boot(): Promise<void> {
  const initial = parseLocation();
  currentRoute = initial.route;
  renderShell();
  try {
    await engine.init();
    // Default the production web app directly into Live BSC Mainnet mode (never stale Simulated Studio).
    engine.config.mode = initial.capturedFragment && !initial.isCompactLive ? "simulated" : "live";
    booted = true;
    if (initial.capturedFragment) {
      await inspectCapturedFragment(initial.capturedFragment, Boolean(initial.isCompactLive));
      return;
    }
  } catch (err) {
    bootError = err instanceof Error ? err.message : String(err);
  }
  renderShell();
}

window.addEventListener("hashchange", () => {
  const next = parseLocation();
  currentRoute = next.route;
  if (next.capturedFragment) {
    void inspectCapturedFragment(next.capturedFragment, Boolean(next.isCompactLive));
    return;
  }
  renderShell();
});

void boot();
