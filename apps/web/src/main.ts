import "./styles/main.css";
import { ShhongbaoEngine, extractLinkSeed, type BackendMode } from "./engine.js";
import { createInitialSendState, renderSendView } from "./views/send.js";
import { createInitialClaimState, renderClaimView } from "./views/claim.js";
import { createInitialVisibilityState, renderVisibilityView } from "./views/visibility.js";
import { renderEvidenceView } from "./views/evidence.js";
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
const visibilityState = createInitialVisibilityState();
let currentRoute: RouteId = "send";
let bootError: string | null = null;
let booted = false;

function parseLocation(): { route: RouteId; capturedFragment?: string } {
  const path = window.location.pathname;
  const hash = window.location.hash;

  // Spec 3.1: /c#<seed>[.<pin>] or #/c#<seed>[.<pin>] — extract fragment into memory and scrub URL bar immediately.
  if (path.endsWith("/c") && hash.length > 1) {
    const frag = extractLinkSeed(hash);
    if (frag) {
      window.history.replaceState(null, "", `${path.replace(/\/c$/, "/")}#/claim`);
      return { route: "claim", capturedFragment: frag };
    }
  }
  if (hash.startsWith("#/c#")) {
    const frag = extractLinkSeed(hash.slice(3));
    if (frag) {
      window.history.replaceState(null, "", `${path}#/claim`);
      return { route: "claim", capturedFragment: frag };
    }
  }

  const clean = hash.replace(/^#\/?/, "").split(/[?#]/)[0] || "send";
  if (clean === "claim" || clean === "visibility" || clean === "evidence" || clean === "send") {
    return { route: clean };
  }
  return { route: "send" };
}

async function inspectCapturedFragment(fragment: string): Promise<void> {
  // SHB-M02: Never render captured bearer fragment into visible DOM input; hold only in JS memory.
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

function renderShell(): void {
  const app = document.getElementById("app");
  if (!app) return;

  document.title = ROUTE_TITLES[currentRoute];
  const isLive = engine.config.mode === "live";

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
            <span class="brand-sub">AnomaPay Private Red Packets</span>
          </span>
        </a>

        <nav class="primary-nav" aria-label="Primary">
          <a href="#/send" class="nav-link" aria-current="${currentRoute === "send" ? "page" : "false"}">Send Desk</a>
          <a href="#/claim" class="nav-link" aria-current="${currentRoute === "claim" ? "page" : "false"}">Claim &amp; Recovery</a>
          <a href="#/visibility" class="nav-link" aria-current="${currentRoute === "visibility" ? "page" : "false"}">Who Can See What</a>
          <a href="#/evidence" class="nav-link" aria-current="${currentRoute === "evidence" ? "page" : "false"}">Evidence &amp; SDK</a>
          <a href="https://github.com/boowenchen/shhongbao" class="nav-link" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
          <a href="https://youtu.be/jt7tS-Df4hg" class="nav-link" target="_blank" rel="noopener noreferrer">Demo Video ↗</a>
        </nav>

        <button type="button" id="open-settings-btn" class="mode-pill ${isLive ? "is-live" : ""}" aria-haspopup="dialog">
          <span class="mode-dot" aria-hidden="true"></span>
          <span>${isLive ? "Live Heliax Endpoint" : "Simulated Backend"}</span>
        </button>
      </div>
    </header>

    <main id="main-content" class="main-shell">
      <div class="honesty-ribbon" role="note">
        <span>
          ${
            isLive
              ? `<strong>Live Heliax Mode (Fail-Closed):</strong> Configured for <code class="mono">${esc(engine.config.backendUrl)}</code>. All simulated operations are blocked until issued Heliax credentials are configured (BSC ${engine.config.requiredConfirmations}-block finality).`
              : `<strong>Simulated Backend Active:</strong> Running real <code>@anomaorg/anoma-app-sdk@2.0.1</code> WASM, real AES-GCM &amp; HKDF crypto, and real Cloudflare Worker handler in-browser against a simulated prover/chain until Heliax issues mainnet credentials (<code>anoma-app-sdk#88</code>).`
          }
        </span>
        <button type="button" id="ribbon-settings-btn" class="btn btn-sm">Endpoint Settings</button>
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
        <span><strong>Shhongbao</strong> · Private Red Packets on AnomaPay (BNB Smart Chain) · Pure static build, zero external CDNs · <a href="https://github.com/boowenchen/shhongbao" target="_blank" rel="noopener noreferrer">Source on GitHub ↗</a> · <a href="https://youtu.be/jt7tS-Df4hg" target="_blank" rel="noopener noreferrer">Demo Video ↗</a></span>
        <span class="mono">PA: 0x96F77C…053b · Core Mutation: 97.87% · Confirmations: ${engine.config.requiredConfirmations} blocks</span>
      </div>
    </footer>

    <dialog id="settings-dialog" class="settings-dialog" aria-labelledby="settings-title">
      <div class="dialog-head">
        <h2 id="settings-title" style="margin:0;font-size:1.15rem;">Backend &amp; Settlement Settings</h2>
        <button type="button" id="close-settings-x" class="btn btn-sm" aria-label="Close settings">✕</button>
      </div>
      <form id="settings-form" method="dialog">
        <div class="dialog-body">
          <div class="field">
            <label for="cfg-mode">Execution Backend</label>
            <select id="cfg-mode">
              <option value="simulated" ${engine.config.mode === "simulated" ? "selected" : ""}>Simulated Backend (Real SDK 2.0.1 WASM + Local Mock Prover)</option>
              <option value="live" ${engine.config.mode === "live" ? "selected" : ""}>Live Heliax Endpoint (Fail-Closed Until Credentials Issued)</option>
            </select>
          </div>
          <div class="field">
            <label for="cfg-backend-url">AnomaPay Transfer Backend URL</label>
            <input id="cfg-backend-url" type="url" class="mono" value="${esc(engine.config.backendUrl)}" />
          </div>
          <div class="field">
            <label for="cfg-indexer-url">AnomaPay Indexer URL</label>
            <input id="cfg-indexer-url" type="url" class="mono" value="${esc(engine.config.indexerUrl)}" />
          </div>
          <div class="field">
            <label for="cfg-worker-url">Shhongbao Manifest &amp; Nullifier Worker URL</label>
            <input id="cfg-worker-url" type="url" class="mono" value="${esc(engine.config.workerUrl)}" />
          </div>
          <div class="field">
            <label for="cfg-confirmations">Required BSC Confirmation Depth (Spec 3.2.7)</label>
            <input id="cfg-confirmations" type="number" min="1" max="64" value="${esc(engine.config.requiredConfirmations)}" />
          </div>
          <div class="notice notice-warn">
            <strong>Credential Status:</strong> Heliax production endpoints (<code>pay.prod.heliax.app</code> / <code>galileo.prod.heliax.app</code>) return ALB 404 without issued credentials. In Live mode, every operation fails closed rather than silently falling back to the mock backend.
          </div>
        </div>
        <div class="dialog-foot">
          <button type="button" id="cancel-settings-btn" class="btn">Cancel</button>
          <button type="submit" class="btn btn-primary">Save Settings</button>
        </div>
      </form>
    </dialog>
  `;

  const dialog = document.getElementById("settings-dialog") as HTMLDialogElement | null;
  const openDialog = () => dialog?.showModal();
  document.getElementById("open-settings-btn")?.addEventListener("click", openDialog);
  document.getElementById("ribbon-settings-btn")?.addEventListener("click", openDialog);
  document.getElementById("close-settings-x")?.addEventListener("click", () => dialog?.close());
  document.getElementById("cancel-settings-btn")?.addEventListener("click", () => dialog?.close());

  document.getElementById("settings-form")?.addEventListener("submit", e => {
    e.preventDefault();
    const mode = (document.getElementById("cfg-mode") as HTMLSelectElement).value as BackendMode;
    const backendUrl = (document.getElementById("cfg-backend-url") as HTMLInputElement).value.trim();
    const indexerUrl = (document.getElementById("cfg-indexer-url") as HTMLInputElement).value.trim();
    const workerUrl = (document.getElementById("cfg-worker-url") as HTMLInputElement).value.trim();
    const conf = Number.parseInt((document.getElementById("cfg-confirmations") as HTMLInputElement).value, 10);
    engine.config = {
      mode,
      backendUrl: backendUrl || engine.config.backendUrl,
      indexerUrl: indexerUrl || engine.config.indexerUrl,
      workerUrl: workerUrl || engine.config.workerUrl,
      requiredConfirmations: Number.isFinite(conf) && conf >= 1 ? conf : 15,
    };
    dialog?.close();
    announce(`Backend mode switched to ${mode === "live" ? "Live Heliax Endpoint" : "Simulated Backend"}.`);
    renderShell();
  });

  if (!booted) return;
  const viewRoot = document.getElementById("view-root");
  if (!viewRoot) return;

  if (currentRoute === "send") {
    renderSendView(
      viewRoot,
      engine,
      sendState,
      fragment => {
        currentRoute = "claim";
        window.location.hash = "#/claim";
        void inspectCapturedFragment(fragment);
      },
      renderShell,
    );
  } else if (currentRoute === "claim") {
    renderClaimView(viewRoot, engine, claimState, renderShell);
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
    booted = true;
    if (initial.capturedFragment) {
      await inspectCapturedFragment(initial.capturedFragment);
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
    void inspectCapturedFragment(next.capturedFragment);
    return;
  }
  renderShell();
});

void boot();
