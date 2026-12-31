import type { EnvelopeTheme } from "@anomapay/core";
import { encodeQrMatrix, renderQrModulesSvgGroup } from "./qr.js";

/**
 * Zero-tracking offline Red Packet Share Card renderer (SVG + Canvas PNG export).
 *
 * Privacy & security invariants:
 * - Zero external network requests (no external fonts, CDNs, or third-party QR APIs).
 * - Never embeds plaintext share amounts or raw `#v2.` bearer link secrets in the image
 *   so public screenshots / chat previews cannot leak funds.
 * - Embeds a real offline ISO/IEC 18004 QR code pointing ONLY to the public app URL
 *   (`shhongbao.sidecoo.com`) — never a bearer link fragment.
 * - Supports 3 festive themes (Lunar New Year 2027, Wedding/Gift, Team/Bounty) & all 35 BSC assets.
 */

export interface OfflineShareCardInput {
  greeting: string;
  tokenSymbol: string;
  shareCount: number;
  passphraseProtected: boolean;
  theme?: EnvelopeTheme;
  /** Random client-generated visual nonce (NEVER pass tx hashes or on-chain data; H2 privacy guard). */
  visualNonce?: string;
  /** Defaults to true: embeds a scannable offline QR code pointing to the public Shhongbao web app. */
  includeQr?: boolean;
}

const PUBLIC_APP_QR_URL = "https://shhongbao.sidecoo.com";

const ASSET_TAGLINES: Record<string, string> = {
  USDT: "DIGITAL CASH · STABLECOIN",
  USDC: "DIGITAL CASH · STABLECOIN",
  XAUM: "PHYSICAL GOLD · MATRIXDOCK XAUM",
  NVDAB: "TOKENIZED US STOCK · NVIDIA",
  TSLAB: "TOKENIZED US STOCK · TESLA",
  AAPLB: "TOKENIZED US STOCK · APPLE",
  XAN: "ANOMA NATIVE · XAN",
  WBNB: "BNB SMART CHAIN · WBNB",
};

const THEME_PALETTES: Record<EnvelopeTheme, { bg0: string; bg1: string; bg2: string; box: string; subtitle: string; sealText: string }> = {
  lunar: {
    bg0: "#9E1B14",
    bg1: "#C8281E",
    bg2: "#8B1510",
    box: "#6F100B",
    subtitle: "LUNAR NEW YEAR 2027 · YEAR OF THE GOAT · ANOMAPAY ON BSC",
    sealText: "SCAN · SHHONGBAO 2027",
  },
  wedding: {
    bg0: "#8A1C3B",
    bg1: "#B0294E",
    bg2: "#6F1430",
    box: "#580F25",
    subtitle: "PRIVATE WEDDING & GIFT ENVELOPE · ANOMAPAY ON BSC",
    sealText: "SCAN · PRIVATE GIFT",
  },
  team: {
    bg0: "#1B1917",
    bg1: "#2D2721",
    bg2: "#141210",
    box: "#0D0C0A",
    subtitle: "PRIVATE TEAM BOUNTY & COMMUNITY DROP · ANOMAPAY ON BSC",
    sealText: "SCAN · SHIELDED BOUNTY",
  },
};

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

function fnv1a(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function buildSealMatrixCells(seed: string): string {
  let state = fnv1a(seed || "shhongbao-seal-v6");
  const cells: string[] = [];
  const originX = 930;
  const originY = 185;
  const step = 18;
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

/** Subtle non-correlating decorative gold filigree accent strip seeded only by a fresh client random nonce. */
function buildFiligreeDots(seed: string): string {
  let state = fnv1a(seed || "shhongbao-filigree-2027");
  const dots: string[] = [];
  for (let i = 0; i < 8; i++) {
    state = Math.imul(state ^ (i * 41 + 7), 1664525) + 1013904223;
    const r = 3 + ((state >>> 29) & 3);
    const cx = 924 + i * 25;
    dots.push(`<circle cx="${cx}" cy="138" r="${r}" fill="#F7E5B4" opacity="${((state >>> 24) & 1) ? "0.75" : "0.35"}"/>`);
  }
  return dots.join("");
}

/**
 * Renders a self-contained 1200x630 SVG red-packet share card with zero external assets.
 * Embeds a real offline ISO/IEC 18004 QR code for shhongbao.sidecoo.com (never bearer secrets).
 */
export function renderOfflineRedPacketSvg(input: OfflineShareCardInput): string {
  const palette = THEME_PALETTES[input.theme ?? "lunar"] ?? THEME_PALETTES.lunar;
  const safeGreeting = escapeXml((input.greeting.trim() || "Happy Year of the Goat (2027)").slice(0, 58));
  const greetingFontSize =
    safeGreeting.length <= 24 ? 36 : safeGreeting.length <= 34 ? 31 : safeGreeting.length <= 46 ? 26 : 22;
  const count = Math.max(1, Math.min(32, Math.trunc(input.shareCount)));
  const rawToken = (input.tokenSymbol.trim() || "USDT").slice(0, 16);
  const token = escapeXml(rawToken);
  const assetTag = escapeXml(ASSET_TAGLINES[rawToken.toUpperCase()] ?? `OFFICIAL ANOMAPAY BSC ASSET · ${rawToken}`);
  const linkModeBadge = input.passphraseProtected
    ? "PASSPHRASE LOCKED (#v2p. scrypt)"
    : "ZERO-BACKEND FRAGMENT (#v2.)";
  const shareLabel = `${count} SHIELDED ${token} SHARE${count > 1 ? "S" : ""}`;
  const nonce = input.visualNonce || randomVisualSealNonce();
  const useQr = input.includeQr !== false;

  const rightSquareContent = useQr
    ? renderQrModulesSvgGroup(encodeQrMatrix(PUBLIC_APP_QR_URL), {
        originX: 916,
        originY: 168,
        totalSize: 192,
        quietModules: 3,
        fg: "#1B120C",
        bg: "#FFFDF8",
        cornerRadius: 14,
      })
    : buildSealMatrixCells(nonce);

  const filigree = buildFiligreeDots(nonce);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Shhongbao Offline Red Packet Card">`,
    `<defs>`,
    `<linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">`,
    `<stop offset="0%" stop-color="${palette.bg0}"/>`,
    `<stop offset="55%" stop-color="${palette.bg1}"/>`,
    `<stop offset="100%" stop-color="${palette.bg2}"/>`,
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
    `<rect x="74" y="74" width="54" height="54" rx="10" fill="#F7F3EB"/>`,
    `<text x="101" y="110" text-anchor="middle" font-family="Georgia, serif" font-size="24" font-weight="700" fill="${palette.bg0}">SH</text>`,
    `<text x="148" y="98" font-family="Georgia, serif" font-size="30" font-weight="700" fill="#F7F3EB">Shhongbao · 2027</text>`,
    `<text x="148" y="124" font-family="system-ui, -apple-system, sans-serif" font-size="14" letter-spacing="1.6" fill="#F7E5B4">${escapeXml(palette.subtitle)}</text>`,
    `<text x="74" y="176" font-family="monospace" font-size="14" letter-spacing="1.4" fill="#F7E5B4">${assetTag}</text>`,
    `<text x="74" y="232" font-family="Georgia, serif" font-size="${greetingFontSize}" font-weight="700" fill="#FFFDF8">&#8220;${safeGreeting}&#8221;</text>`,
    `<rect x="74" y="266" width="350" height="44" rx="22" fill="#F7E5B4"/>`,
    `<text x="249" y="294" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif" font-size="16" font-weight="700" letter-spacing="1" fill="#2A120A">${shareLabel}</text>`,
    `<rect x="442" y="266" width="356" height="44" rx="22" fill="none" stroke="#F7E5B4" stroke-width="2"/>`,
    `<text x="620" y="294" text-anchor="middle" font-family="monospace" font-size="15" font-weight="700" fill="#FFFDF8">${escapeXml(linkModeBadge)}</text>`,
    `<rect x="74" y="346" width="770" height="148" rx="16" fill="${palette.box}" opacity="0.62"/>`,
    `<text x="104" y="384" font-family="system-ui, -apple-system, sans-serif" font-size="19" font-weight="700" fill="#F7E5B4">Zero-Tracking Offline Share Card (No Server · No Bot IDs)</text>`,
    `<text x="104" y="418" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; Claim with 0 BNB gas &amp; $0 shielded fee using Passkey or Pay Address</text>`,
    `<text x="104" y="446" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; 0 Telegram chat_ids / 0 usernames logged (works in any chat app)</text>`,
    `<text x="104" y="474" font-family="system-ui, -apple-system, sans-serif" font-size="16" fill="#F7F3EB">&#10003; Amounts &amp; bearer link secret intentionally omitted from this image</text>`,
    filigree,
    `<rect x="904" y="156" width="216" height="216" rx="18" fill="${palette.box}" opacity="0.72" stroke="url(#goldTrim)" stroke-width="2"/>`,
    rightSquareContent,
    `<text x="1012" y="402" text-anchor="middle" font-family="monospace" font-size="13" font-weight="700" fill="#F7E5B4">${escapeXml(palette.sealText)}</text>`,
    `<text x="1012" y="424" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif" font-size="13" fill="#F7F3EB">Open private link separately</text>`,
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
