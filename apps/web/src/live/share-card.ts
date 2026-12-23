/**
 * Zero-tracking offline Red Packet Share Card renderer (SVG + Canvas PNG export).
 *
 * Privacy & security invariants:
 * - Zero external network requests (no external fonts, CDNs, or third-party QR APIs).
 * - Never embeds plaintext share amounts or raw `#v2.` bearer link secrets in the image
 *   so public screenshots / chat previews cannot leak funds.
 * - Direct privacy counter to hosted Telegram `/tip` bots that persist user Telegram IDs and chat logs.
 */

export interface OfflineShareCardInput {
  greeting: string;
  tokenSymbol: "USDT" | "USDC";
  shareCount: number;
  passphraseProtected: boolean;
  /** Random client-generated visual nonce (NEVER pass tx hashes or on-chain data; H2 privacy guard). */
  visualNonce?: string;
}

/** Generates a random 128-bit hex nonce for decorative seal lattice so cards cannot be correlated to on-chain txs. */
export function randomVisualSealNonce(): string {
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** Deterministic 32-bit FNV-1a hash for decorative seal grid (non-cryptographic visual stamp only). */
function fnv1a(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function buildSealMatrixCells(seed: string): string {
  let state = fnv1a(seed || "shhongbao-seal-v3");
  const cells: string[] = [];
  const originX = 930;
  const originY = 185;
  const step = 18;
  // Symmetric 9x9 traditional Chinese seal lattice (purely decorative, carries zero secrets)
  for (let row = 0; row < 9; row++) {
    for (let col = 0; col <= 4; col++) {
      state = Math.imul(state ^ (row * 31 + col * 17), 1664525) + 1013904223;
      const border = row === 0 || row === 8 || col === 0;
      const filled = border || ((state >>> 28) & 1) === 1;
      if (!filled) continue;
      const x1 = originX + col * step;
      const x2 = originX + (8 - col) * step;
      const y = originY + row * step;
      cells.push(`<rect x="${x1}" y="${y}" width="14" height="14" rx="2" fill="#F7F3EB" opacity="0.92"/>`);
      if (col !== 4) {
        cells.push(`<rect x="${x2}" y="${y}" width="14" height="14" rx="2" fill="#F7F3EB" opacity="0.92"/>`);
      }
    }
  }
  return cells.join("");
}

/**
 * Renders a self-contained 1200x630 SVG red-packet share card with zero external assets.
 * Safe to embed as a data URI or download offline.
 */
export function renderOfflineRedPacketSvg(input: OfflineShareCardInput): string {
  const safeGreeting = escapeXml((input.greeting.trim() || "Private Shielded Red Packet").slice(0, 72));
  const count = Math.max(1, Math.min(32, Math.trunc(input.shareCount)));
  const token = input.tokenSymbol === "USDC" ? "USDC" : "USDT";
  const linkModeBadge = input.passphraseProtected
    ? "PASSPHRASE LOCKED (#v2p. scrypt)"
    : "ZERO-BACKEND FRAGMENT (#v2.)";
  const shareLabel = `${count} SHIELDED ${token} SHARE${count > 1 ? "S" : ""}`;
  const sealCells = buildSealMatrixCells(input.visualNonce || randomVisualSealNonce());

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Shhongbao Offline Red Packet Card">`,
    `<defs>`,
    `<linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">`,
    `<stop offset="0%" stop-color="#9E1B14"/>`,
    `<stop offset="55%" stop-color="#C8281E"/>`,
    `<stop offset="100%" stop-color="#8B1510"/>`,
    `</linearGradient>`,
    `<linearGradient id="goldTrim" x1="0" y1="0" x2="1" y2="0">`,
    `<stop offset="0%" stop-color="#E7C982"/>`,
    `<stop offset="50%" stop-color="#F7E5B4"/>`,
    `<stop offset="100%" stop-color="#CFA550"/>`,
    `</linearGradient>`,
    `</defs>`,
    `<rect width="1200" height="630" rx="28" fill="url(#bgGrad)"/>`,
    `<rect x="24" y="24" width="1152" height="582" rx="20" fill="none" stroke="url(#goldTrim)" stroke-width="3" opacity="0.88"/>`,
    `<rect x="40" y="40" width="1120" height="550" rx="14" fill="none" stroke="#F7F3EB" stroke-width="1" opacity="0.28"/>`,
    // Header brand stamp
    `<rect x="74" y="74" width="54" height="54" rx="10" fill="#F7F3EB"/>`,
    `<text x="101" y="110" text-anchor="middle" font-family="Georgia, serif" font-size="24" font-weight="700" fill="#B51F16">SH</text>`,
    `<text x="148" y="98" font-family="Georgia, serif" font-size="30" font-weight="700" fill="#F7F3EB">Shhongbao</text>`,
    `<text x="148" y="124" font-family="system-ui, -apple-system, sans-serif" font-size="15" letter-spacing="1.8" fill="#F7E5B4">SHIELDED RED PACKET · ANOMAPAY ON BNB SMART CHAIN</text>`,
    // Greeting box
    `<text x="74" y="232" font-family="Georgia, serif" font-size="42" font-weight="700" fill="#FFFDF8">&#8220;${safeGreeting}&#8221;</text>`,
    `<rect x="74" y="266" width="330" height="44" rx="22" fill="#F7E5B4"/>`,
    `<text x="239" y="294" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif" font-size="16" font-weight="700" letter-spacing="1" fill="#7D120D">${escapeXml(shareLabel)}</text>`,
    `<rect x="422" y="266" width="356" height="44" rx="22" fill="none" stroke="#F7E5B4" stroke-width="2"/>`,
    `<text x="600" y="294" text-anchor="middle" font-family="monospace" font-size="15" font-weight="700" fill="#FFFDF8">${escapeXml(linkModeBadge)}</text>`,
    // Privacy guarantee callouts
    `<rect x="74" y="346" width="770" height="148" rx="16" fill="#6F100B" opacity="0.58"/>`,
    `<text x="104" y="384" font-family="system-ui, -apple-system, sans-serif" font-size="19" font-weight="700" fill="#F7E5B4">Zero-Tracking Offline Share Card (No Server · No Bot IDs)</text>`,
    `<text x="104" y="418" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; Claim with $0 BNB gas &amp; $0 fee into any AnomaPay Pay Address</text>`,
    `<text x="104" y="446" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; 0 Telegram chat_ids / 0 usernames logged (unlike hosted bot tip tools)</text>`,
    `<text x="104" y="474" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; Amounts &amp; bearer link secret intentionally omitted from this image</text>`,
    // Right-hand decorative wax seal lattice
    `<rect x="908" y="163" width="206" height="206" rx="18" fill="#6F100B" opacity="0.65" stroke="url(#goldTrim)" stroke-width="2"/>`,
    sealCells,
    `<text x="1011" y="400" text-anchor="middle" font-family="monospace" font-size="13" fill="#F7E5B4">SHIELDED ON ANOMAPAY</text>`,
    `<text x="1011" y="422" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif" font-size="13" fill="#F7F3EB">Open private link separately</text>`,
    // Footer
    `<line x1="74" y1="532" x2="1126" y2="532" stroke="#F7E5B4" stroke-width="1" opacity="0.35"/>`,
    `<text x="74" y="566" font-family="monospace" font-size="15" fill="#F7E5B4">shhongbao.sidecoo.com · Generated 100% offline in browser Canvas/SVG · Zero external requests</text>`,
    `</svg>`,
  ].join("");
}

/** Converts the offline SVG markup into a 1200x630 PNG data URL via HTMLCanvasElement with zero network calls. */
export async function exportRedPacketCardPng(svgMarkup: string): Promise<string> {
  if (typeof document === "undefined" || typeof Image === "undefined") {
    throw new Error("Canvas PNG export is only available in a browser environment.");
  }
  const svgBlob = new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" });
  const blobUrl = URL.createObjectURL(svgBlob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Failed to render SVG onto offline canvas."));
      el.src = blobUrl;
    });
    const canvas = document.createElement("canvas");
    canvas.width = 1200;
    canvas.height = 630;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D context unavailable.");
    ctx.drawImage(img, 0, 0, 1200, 630);
    return canvas.toDataURL("image/png");
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
}

/** Triggers a local browser download for a PNG data URL without any network call. */
export function triggerDataUrlDownload(filename: string, dataUrl: string): void {
  const a = document.createElement("a");
  a.href = dataUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
}
