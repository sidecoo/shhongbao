import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ALL_LOCALES } from "../src/i18n/index.js";
import {
  LIVE_REGIFT_KEY,
  evaluateLiveLock,
  loadBrowserIdentities,
  loadLiveLock,
  loadPendingRegifts,
  saveBrowserIdentityRecord,
  saveLiveLock,
  type LivePendingRecord,
  type StorageLike,
} from "../src/live/lock.js";
import { checkPermit2NonceUsedRpc } from "../src/live/wallet.js";
import {
  claimFirstAvailableLiveShare,
  conservativeSplitFeeBufferWei,
  estimatePreWrapSplitBufferWei,
  executeStep2Split,
  fetchJudgePacketAvailability,
  fetchLiveBscAssets,
  fetchWorkerAnonymityStats,
  fetchWorkerSyncFooterStatus,
  formatFooterSyncStatus,
  pollPendingRegiftStatus,
  reconstructRegiftFromLock,
  regiftShieldedNote,
  scanGalileoV2Inbox,
  type LiveClaimResult,
  type LiveInspectedPacket,
} from "../src/live/live-engine.js";
import {
  PASSKEY_META_KEY,
  deriveAnomaKeyringFromPrf,
  discoverExistingPasskeyIdentity,
  unlockOrCreatePasskeyIdentity,
} from "../src/live/passkey.js";
import { classifyBscReceiptPrivacy } from "../src/live/tx-inspector.js";
import { TRACK_PRESETS } from "../src/views/track-challenge.js";
import { renderOfflineRedPacketSvg } from "../src/live/share-card.js";
import { encodeQrMatrix, formatInfoBitsM, renderOfflineQrSvg, rsComputeRemainder } from "../src/live/qr.js";
import { createInitialMobileSplitState, renderMobileSplitPreviewHtml } from "../src/views/mobile-split-preview.js";
import { extractCompactFromInput } from "../src/views/live-claim.js";
import { parseBatchCsv } from "../src/views/live-send.js";
import { createInitialVisibilityState } from "../src/views/visibility.js";
import { JUDGE_LIVE_PACKET, hasLiveJudgePacket } from "../src/data/judge-packet.js";
import { EVIDENCE_ENTRIES } from "../src/data/telemetry.js";
import {
  VERIFIED_MAINNET_PROOFS,
  WAVE_C2_MAINNET_FLOWS,
  createInitialSampleHeroState,
  renderSampleHeroHtml,
} from "../src/views/sample-hero.js";
import {
  BSC_OFFICIAL_ASSETS,
  ERC20_TRANSFER_TOPIC,
  LIVE_BSC_PINS,
  buildFallbackAnonymitySnapshot,
  buildLiveSplitParameters,
  decodeCompactFragment,
  deterministicRandSeed,
  draftLiveWrap,
  findBscAssetBySymbol,
  initSdkNode,
  parseUnits,
  randomSeed,
  rootKeyring,
  shareKeyring,
  toHexStr,
  verifyLiveConfig,
} from "@anomapay/core";
import { TransferLogic, createUserKeyringFromIkm, extractUserPublicKeys } from "@anomaorg/anoma-app-sdk";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LIVE_DIR = path.resolve(__dirname, "../src/live");

describe("Static guardrail: Live modules never import 6-decimal sim UNIT", () => {
  it("forbids importing UNIT, USDT_DECIMALS, parseUsdt, formatUsdt, or ../engine in apps/web/src/live/**", () => {
    const files = fs.readdirSync(LIVE_DIR).filter(f => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThanOrEqual(3);
    for (const file of files) {
      const src = fs.readFileSync(path.join(LIVE_DIR, file), "utf8");
      expect(src, `${file} must not import ../engine`).not.toMatch(/from\s+["']\.\.\/engine/);
      expect(src, `${file} must not reference 6-decimal UNIT`).not.toMatch(/\b(?:UNIT|USDT_DECIMALS|parseUsdt|formatUsdt)\b/);
    }
  });
});

describe("P3-1 bilingual i18n parity (EN <-> zh-TW)", () => {
  it("keeps 100% identical keys and {placeholder} tokens across EN and zh-TW", () => {
    const enKeys = Object.keys(ALL_LOCALES.en).sort();
    const zhKeys = Object.keys(ALL_LOCALES["zh-TW"]).sort();
    expect(zhKeys).toEqual(enKeys);

    const placeholders = (s: string) => [...s.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map(m => m[1]).sort();
    for (const key of enKeys as (keyof typeof ALL_LOCALES.en)[]) {
      expect(ALL_LOCALES.en[key].trim().length).toBeGreaterThan(0);
      expect(ALL_LOCALES["zh-TW"][key].trim().length).toBeGreaterThan(0);
      expect(placeholders(ALL_LOCALES["zh-TW"][key]), `placeholders mismatch on key "${key}"`).toEqual(
        placeholders(ALL_LOCALES.en[key]),
      );
    }
  });
});

describe("Live Permit2 lock state machine (nonceBitmap)", () => {
  const baseLock: LivePendingRecord = {
    v: 2,
    phase: "WRAP_SUBMITTED",
    wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
    tokenSymbol: "USDT",
    seedHex: "11".repeat(32),
    linkSeedHex: "11".repeat(32),
    hasPassphrase: false,
    amounts: ["100000000000000000", "100000000000000000"],
    mode: "equal",
    pad: true,
    message: "test",
    wrapAmountWei: "220000000000000032",
    permit2NonceDec: "12345",
    permit2Deadline: 1_800_000_000,
    step1Resource: {
      isEphemeral: false,
      quantity: "220000000000000032",
      logicRef: "AA==",
      labelRef: "BB==",
      valueRef: "CC==",
      nonce: "DD==",
      randSeed: "EE==",
      nkCommitment: "FF==",
    },
    step1WrapNullifier: "aa".repeat(32),
    step1RequestId: "req-1",
    createdAt: 1_799_998_200,
    updatedAt: 1_799_998_200,
  };

  it("refuses silent unlock when Permit2 nonce is already spent on BSC (directs to resume_split)", () => {
    const v = evaluateLiveLock(baseLock, { nonceUsedOnChain: true, nowSec: 1_800_005_000 });
    expect(v.canUnlock).toBe(false);
    if (!v.canUnlock) expect(v.action).toBe("resume_split");
  });

  it("refuses unlock before deadline + 60s when nonce is unused", () => {
    const v = evaluateLiveLock(baseLock, { nonceUsedOnChain: false, nowSec: 1_800_000_030 });
    expect(v.canUnlock).toBe(false);
    if (!v.canUnlock) expect(v.action).toBe("resume_wrap");
  });

  it("allows safe unlock only when nonce is unused AND deadline + 60s has passed", () => {
    const v = evaluateLiveLock(baseLock, { nonceUsedOnChain: false, nowSec: 1_800_000_061 });
    expect(v.canUnlock).toBe(true);
  });

  it("C1 regression: N=1 lock with spent nonce NEVER returns canUnlock=true (directs to finalize_n1)", () => {
    const n1Lock: LivePendingRecord = { ...baseLock, amounts: ["100000000000000000"] };
    const v = evaluateLiveLock(n1Lock, { nonceUsedOnChain: true, nowSec: 1_800_005_000 });
    expect(v.canUnlock).toBe(false);
    if (!v.canUnlock) expect(v.action).toBe("finalize_n1");
  });

  it("H6 regression: READY_TO_BACKUP phase NEVER unlocks until user confirms backup", () => {
    const ready: LivePendingRecord = { ...baseLock, phase: "READY_TO_BACKUP", compactFragment: "v2.test" };
    const v = evaluateLiveLock(ready, { nonceUsedOnChain: true, nowSec: 1_800_999_999 });
    expect(v.canUnlock).toBe(false);
    if (!v.canUnlock) expect(v.action).toBe("confirm_backup");
  });

  it("M6 & L7 regressions: refuses cross-tab overwrite of active lock and safely rejects corrupt storage", () => {
    const map = new Map<string, string>();
    const store: StorageLike = {
      getItem: k => map.get(k) ?? null,
      setItem: (k, v) => map.set(k, v),
      removeItem: k => void map.delete(k),
    };
    saveLiveLock(baseLock, store);
    expect(loadLiveLock(store)?.permit2NonceDec).toBe("12345");
    // Another tab trying to overwrite with a different nonce MUST throw
    expect(() => saveLiveLock({ ...baseLock, permit2NonceDec: "99999" }, store)).toThrow(/active Live BSC/);
    // Corrupt JSON / non-bigint wrapAmountWei safely returns null instead of crashing UI
    store.setItem("shhongbao.live.pending.v2", JSON.stringify({ ...baseLock, wrapAmountWei: "not-a-bigint" }));
    expect(loadLiveLock(store)).toBeNull();
  });

  it("H5 regression: persists Browser Identity seed before claim submission and reloads cleanly", () => {
    const map = new Map<string, string>();
    const store: StorageLike = {
      getItem: k => map.get(k) ?? null,
      setItem: (k, v) => map.set(k, v),
      removeItem: k => void map.delete(k),
    };
    saveBrowserIdentityRecord(
      { v: 2, payAddress: "anoma_pay_test", seedHex: "ab".repeat(32), tokenSymbol: "USDT", createdAt: 1_800_000_000 },
      store,
    );
    const loaded = loadBrowserIdentities(store);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]?.seedHex).toBe("ab".repeat(32));
  });

  it("H2 regression: checkPermit2NonceUsedRpc fails closed when all BSC RPCs fail and returns true if any RPC reports used", async () => {
    const failFetch = (async () => new Response("rate limited", { status: 429 })) as unknown as typeof fetch;
    await expect(
      checkPermit2NonceUsedRpc("0xb892BaBCccf960df10f84830060B5287416e2939", 0n, ["https://a.invalid", "https://b.invalid"], failFetch),
    ).rejects.toThrow(/fail-closed/);

    // If RPC A says unused (0) and RPC B says used (1), fail-safe returns true
    const splitFetch = (async (url: string) =>
      new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: url.includes("b.") ? `0x${"0".repeat(63)}1` : `0x${"0".repeat(64)}` }),
        { status: 200 },
      )) as unknown as typeof fetch;
    expect(
      await checkPermit2NonceUsedRpc("0xb892BaBCccf960df10f84830060B5287416e2939", 0n, ["https://a.invalid", "https://b.invalid"], splitFetch),
    ).toBe(true);
  });

  it("M2 regression: wrap split buffer is uniform 0.05 USDT (0.01-aligned, zero 32-wei or tier fingerprint)", () => {
    expect(conservativeSplitFeeBufferWei(1, true)).toBe(0n);
    const b2 = conservativeSplitFeeBufferWei(2, true);
    const b4 = conservativeSplitFeeBufferWei(4, true);
    const b16 = conservativeSplitFeeBufferWei(16, true);
    expect(b2).toBe(b4);
    expect(b4).toBe(b16);
    expect(b2 % 10_000_000_000_000_000n).toBe(0n);
  });
});

describe("Compact v2 URL fragment extraction", () => {
  it("recognises #v2. and #v2p. fragments and rejects legacy/empty strings", () => {
    expect(extractCompactFromInput("https://shhongbao.sidecoo.com/#/c#v2.abcDEF123")).toBe("v2.abcDEF123");
    expect(extractCompactFromInput("#v2p.xyz789")).toBe("v2p.xyz789");
    expect(extractCompactFromInput("https://shhongbao.sidecoo.com/#/c#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBeNull();
    expect(extractCompactFromInput("")).toBeNull();
  });
});

describe("v3 A1/A2/A3 frontend guards: offline share card, Worker anonymity stats & opt-in Galileo v2 scan", () => {
  it("A3 + H2 regression: renders zero-tracking offline SVG card with strict XML escaping, zero external requests, and NEVER seeds seal from on-chain tx hashes", () => {
    const xssGreeting = `<script>alert("x")</script> & Happy '2026'`;
    const svg = renderOfflineRedPacketSvg({
      greeting: xssGreeting,
      tokenSymbol: "USDT",
      shareCount: 4,
      passphraseProtected: true,
      visualNonce: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
    });
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    expect(svg).toContain("4 SHIELDED USDT SHARES");
    expect(svg).toContain("PASSPHRASE LOCKED (#v2p. scrypt)");
    expect(svg).toContain("0 Telegram chat_ids");
    // Zero external URL fetches inside SVG (only the standard XML namespace is allowed)
    expect(svg.replace('xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/https?:\/\//i);
    expect(svg).not.toMatch(/<image|xlink:href|@import/i);
    expect(svg).not.toContain("v2.");

    // H2 static regression: live-send.ts MUST NOT pass step1TxHash or step2TxHash into renderOfflineRedPacketSvg
    const liveSendSrc = fs.readFileSync(path.resolve(__dirname, "../src/views/live-send.ts"), "utf8");
    const callStart = liveSendSrc.indexOf("renderOfflineRedPacketSvg(");
    const svgCallBlock = liveSendSrc.slice(callStart, liveSendSrc.indexOf("});", callStart) + 3);
    expect(svgCallBlock).not.toMatch(/step1TxHash|step2TxHash/);
    expect(svgCallBlock).toContain("cardVisualNonce");
  });

  it("A2 + H3 regression: fetchWorkerAnonymityStats uses live Worker JSON when healthy and fails closed with ZERO fabricated counts when offline", async () => {
    const offline = await fetchWorkerAnonymityStats("https://worker.invalid", async () => {
      throw new TypeError("offline");
    });
    expect(offline.source).toBe("unavailable");
    expect(offline.degraded).toBe(true);
    expect(offline.addressFree).toBe(true);
    expect(offline.totalEvents).toBe(0);
    expect(offline.mostCrowdedBucket).toBeNull();
    expect(offline.mostCrowdedK).toBe(0);

    const live = await fetchWorkerAnonymityStats("https://worker.invalid", async () =>
      new Response(
        JSON.stringify({
          v: 1,
          chainId: 56,
          forwarder: "0x4902fdf89caa9f5957892367fe6ef2fa65daa607",
          windowBlocks: 1000,
          fromBlock: 100,
          toBlock: 1100,
          updatedAt: 1_800_000_000,
          source: "live-rpc",
          degraded: false,
          addressFree: true,
          totalEvents: 7,
          totalWraps: 4,
          totalUnwraps: 3,
          nonStandardEvents: 0,
          mostCrowdedBucket: "5.00",
          mostCrowdedK: 7,
          buckets: [{ bucket: "5.00", amountWei: "5000000000000000000", wrapCount: 4, unwrapCount: 3, k: 7 }],
          note: "live",
        }),
        { status: 200 },
      ),
    );
    expect(live.source).toBe("live-rpc");
    expect(live.degraded).toBe(false);
    expect(live.mostCrowdedBucket).toBe("5.00");
    expect(live.mostCrowdedK).toBe(7);
  });

  it("A1 + M2 regression: opt-in scanGalileoV2Inbox uses x-discovery-key header, auto-registers on 401, filters to BSC chain 56, and fails closed if decryption fails", async () => {
    await initSdkNode();
    const seen: { method: string; url: string; header?: string }[] = [];
    let registered = false;

    // Case 1: Empty BSC tag set (0 tags) succeeds cleanly with chain 56 filtering (ignoring Base 8453)
    const emptyBscFetch: typeof fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = String(url);
      const method = init?.method ?? "GET";
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seen.push({ method, url: u, header: headers["x-discovery-key"] });
      if (method === "GET" && u.endsWith("/tags")) {
        if (!registered) return new Response(JSON.stringify({ error: "unregistered" }), { status: 401 });
        return new Response(
          JSON.stringify({
            resources: [
              // Non-BSC chain (Base = 8453) MUST be filtered out per PR #90 guidance
              {
                chain: 8453,
                contract: "96F77C57A9FD3C3BD9FA249DED3D81335BFD053B",
                resources: [{ resource_payload: { blob: "00", id: "base_1" }, transaction_hash: "11".repeat(32) }],
              },
              // BSC chain 56 empty
              {
                chain: 56,
                contract: "96F77C57A9FD3C3BD9FA249DED3D81335BFD053B",
                resources: [],
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && u.endsWith("/add_key")) {
        registered = true;
        return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
      }
      return new Response("[]", { status: 200 });
    }) as typeof fetch;

    const result = await scanGalileoV2Inbox({
      seedHex: "33".repeat(32),
      indexerUrl: "https://galileo.v2.prod.heliax.app",
      fetchFn: emptyBscFetch,
    });

    expect(seen.map(s => `${s.method} ${s.url.replace("https://galileo.v2.prod.heliax.app", "")}`)).toEqual([
      "GET /tags",
      "POST /add_key",
      "GET /tags",
    ]);
    expect(seen[0]?.header).toMatch(/^[0-9a-f]{64}$/);
    expect(result.chainId).toBe(56);
    expect(result.discoveredEncryptedTags).toBe(0); // Base 8453 tag ignored

    // Case 2 (M2 fail-closed): Undecryptable BSC blob MUST throw instead of silently displaying "0 unspent notes"
    const corruptBscFetch: typeof fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = String(url);
      if ((init?.method ?? "GET") === "GET" && u.endsWith("/tags")) {
        return new Response(
          JSON.stringify({
            resources: [
              {
                chain: 56,
                contract: "96F77C57A9FD3C3BD9FA249DED3D81335BFD053B",
                resources: [{ resource_payload: { blob: "00", id: "corrupt_bsc_1" }, transaction_hash: "22".repeat(32) }],
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("[]", { status: 200 });
    }) as typeof fetch;

    await expect(
      scanGalileoV2Inbox({
        seedHex: "33".repeat(32),
        indexerUrl: "https://galileo.v2.prod.heliax.app",
        fetchFn: corruptBscFetch,
      }),
    ).rejects.toThrow();
  });

  it("v6 consumer hero: renders zero-wait envelope alongside 6 verified BSC mainnet txs, honest wording, and zero top simulated toggle", () => {
    const sealedHtml = renderSampleHeroHtml(createInitialSampleHeroState(), "en", buildFallbackAnonymitySnapshot(), {
      wasmReady: false,
    });
    expect(sealedHtml).toContain("Open Red Packet");
    expect(sealedHtml).toContain("Public Red Packet vs. AnomaPay Red Packet");
    expect(sealedHtml).toContain("0 recipient addresses");
    expect(sealedHtml).toContain("Every red packet onboards up to 16 new shielded accounts to AnomaPay");
    expect(VERIFIED_MAINNET_PROOFS).toHaveLength(6);
    expect(VERIFIED_MAINNET_PROOFS[4].detail).toBe("Recipient spent the claimed note and cashed out to a 0x address");
    for (const proof of VERIFIED_MAINNET_PROOFS) {
      expect(sealedHtml).toContain(proof.hash);
    }

    const openedState = { ...createInitialSampleHeroState(), step: "opened" as const, demoClaimMode: "unwrap" as const };
    const openedHtml = renderSampleHeroHtml(openedState, "en", buildFallbackAnonymitySnapshot());
    expect(openedHtml).toContain("Simulate Public 0x Cash-Out");
    expect(openedHtml).toContain("Cash Out to 0x (Public Exit)");

    const claimedHtml = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), step: "claimed" as const, demoClaimMode: "shielded" as const },
      "en",
      buildFallbackAnonymitySnapshot(),
    );
    expect(claimedHtml).toContain("0 recipient addresses");

    // Ensure main.ts renders hero immediately before WASM boot and moves sandbox toggle out of top banner
    const mainSrc = fs.readFileSync(path.resolve(__dirname, "../src/main.ts"), "utf8");
    expect(mainSrc).toContain('const isLive = booted ? engine.config.mode === "live" : true;');
    expect(mainSrc).not.toContain("honesty-ribbon");
    expect(mainSrc).not.toContain("Initializing @anomaorg/anoma-app-sdk");
  });
});

describe("v6 WebAuthn Passkey PRF zero-seed-phrase identity & graceful fallback", () => {
  it("falls back cleanly when not in a Secure Context or when authenticator lacks PRF", async () => {
    const insecure = await unlockOrCreatePasskeyIdentity({ isSecureContext: false });
    expect(insecure.ok).toBe(false);
    if (!insecure.ok) expect(insecure.reason).toBe("insecure_context");

    const map = new Map<string, string>();
    const store: StorageLike = {
      getItem: k => map.get(k) ?? null,
      setItem: (k, v) => map.set(k, v),
      removeItem: k => void map.delete(k),
    };
    const noPrfCreds = {
      create: async () =>
        ({
          rawId: new Uint8Array([1, 2, 3, 4]).buffer,
          getClientExtensionResults: () => ({ prf: { enabled: false } }),
        }) as unknown as Credential,
      get: async () => null,
    };
    const unsupported = await unlockOrCreatePasskeyIdentity({
      isSecureContext: true,
      credentials: noPrfCreds,
      store,
    });
    expect(unsupported.ok).toBe(false);
    if (!unsupported.ok) expect(unsupported.reason).toBe("prf_unsupported");
  });

  it("derives deterministic AnomaPay UserKeyring on create() and unlocks the exact same Pay Address on subsequent get()", async () => {
    await initSdkNode();
    const prfSecret = new Uint8Array(32).fill(0x5a);
    const rawId = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]).buffer;
    const map = new Map<string, string>();
    const store: StorageLike = {
      getItem: k => map.get(k) ?? null,
      setItem: (k, v) => map.set(k, v),
      removeItem: k => void map.delete(k),
    };
    const mockCreds = {
      create: async () =>
        ({
          rawId,
          getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfSecret.buffer } } }),
        }) as unknown as Credential,
      get: async () =>
        ({
          rawId,
          getClientExtensionResults: () => ({ prf: { results: { first: prfSecret.buffer } } }),
        }) as unknown as Credential,
    };

    const created = await unlockOrCreatePasskeyIdentity({
      isSecureContext: true,
      credentials: mockCreds,
      store,
    });
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    expect(created.mode).toBe("created");
    expect(created.payAddress.length).toBeGreaterThan(20);
    expect(map.has(PASSKEY_META_KEY)).toBe(true);

    // Unlocking on a second visit returns the exact same deterministic seed & Pay Address
    const unlocked = await unlockOrCreatePasskeyIdentity({
      isSecureContext: true,
      credentials: mockCreds,
      store,
    });
    expect(unlocked.ok).toBe(true);
    if (!unlocked.ok) return;
    expect(unlocked.mode).toBe("unlocked");
    expect(unlocked.seedHex).toBe(created.seedHex);
    expect(unlocked.payAddress).toBe(created.payAddress);

    // Direct helper matches
    const direct = deriveAnomaKeyringFromPrf(prfSecret);
    expect(direct.payAddress).toBe(created.payAddress);
  });

  it("handles user cancellation cleanly without throwing", async () => {
    const cancelled = await unlockOrCreatePasskeyIdentity({
      isSecureContext: true,
      credentials: {
        create: async () => {
          throw new DOMException("User cancelled", "NotAllowedError");
        },
        get: async () => null,
      },
      store: null,
    });
    expect(cancelled.ok).toBe(false);
    if (!cancelled.ok) expect(cancelled.reason).toBe("cancelled");
  });
});

describe("v6 Any BSC Tx Privacy Inspector, 35-asset live fetch, CSV batch planner & public-first visibility", () => {
  const ACTION_TOPIC = "0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32";

  it("classifies shielded AnomaPay transfers (0 exposed recipients), edge wrap/unwrap, and public ERC-20 transfers", () => {
    const shielded = classifyBscReceiptPrivacy("0x" + "11".repeat(32), {
      status: "0x1",
      blockNumber: "0x87b9d00",
      logs: [{ address: LIVE_BSC_PINS.protocolAdapter, topics: [ACTION_TOPIC], data: "0x" + "00".repeat(32 * 5) }],
    });
    expect(shielded.verdict).toBe("shielded-anomapay");
    expect(shielded.exposedRecipientCount).toBe(0);
    expect(shielded.publicErc20TransferCount).toBe(0);

    const usdt = LIVE_BSC_PINS.tokens.USDT.address;
    const fwdTopic = `0x${"0".repeat(24)}${LIVE_BSC_PINS.forwarder.slice(2).toLowerCase()}`;
    const userTopic = `0x${"0".repeat(24)}${"ab".repeat(20)}`;
    const amountWord = `0x${(10n ** 18n).toString(16).padStart(64, "0")}`;

    const edgeWrap = classifyBscReceiptPrivacy("0x" + "22".repeat(32), {
      status: "0x1",
      blockNumber: "0x87b9d01",
      logs: [
        { address: LIVE_BSC_PINS.protocolAdapter, topics: [ACTION_TOPIC], data: "0x" + "00".repeat(32 * 5) },
        { address: usdt, topics: [ERC20_TRANSFER_TOPIC, userTopic, fwdTopic], data: amountWord },
      ],
    });
    expect(edgeWrap.verdict).toBe("anomapay-edge");
    expect(edgeWrap.forwarderDirection).toBe("wrap-in");
    expect(edgeWrap.exposedRecipientCount).toBe(0);

    const pubTx = classifyBscReceiptPrivacy("0x" + "33".repeat(32), {
      status: "0x1",
      blockNumber: "0x87b9d02",
      logs: [{ address: usdt, topics: [ERC20_TRANSFER_TOPIC, userTopic, `0x${"0".repeat(24)}${"cd".repeat(20)}`], data: amountWord }],
    });
    expect(pubTx.verdict).toBe("public-transfer");
    expect(pubTx.exposedRecipientCount).toBe(1);
    expect(pubTx.tokenSummary).toContain("USDT");
  });

  it("parses batch 1-to-1 CSV payroll lines, falls back to 35 official assets offline, and defaults Visibility view to public observer", async () => {
    const parsed = parseBatchCsv("Alice, 1.00\nBob\t2.5\ninvalid line\nCarol, 5");
    expect(parsed).toEqual([
      { name: "Alice", amount: "1.00" },
      { name: "Bob", amount: "2.5" },
      { name: "Carol", amount: "5" },
    ]);

    const offlineAssets = await fetchLiveBscAssets("https://offline.invalid", async () => {
      throw new TypeError("network down");
    });
    expect(offlineAssets.source).toBe("static-cache");
    expect(offlineAssets.assets.length).toBe(BSC_OFFICIAL_ASSETS.length);
    expect(offlineAssets.assets.some(a => a.symbol === "XAUM")).toBe(true);
    expect(offlineAssets.assets.some(a => a.symbol === "NVDAB")).toBe(true);

    expect(createInitialVisibilityState().selectedRoleId).toBe("public");
  });
});

describe("v6.1 P0/P1 regressions: regift recovery lock, Passkey memory-only seed, low-price XAN split, Step2 resume, claim race & footer status", () => {
  function makeMemoryStore(): { map: Map<string, string>; store: StorageLike } {
    const map = new Map<string, string>();
    return {
      map,
      store: {
        getItem: k => map.get(k) ?? null,
        setItem: (k, v) => map.set(k, v),
        removeItem: k => void map.delete(k),
      },
    };
  }

  function makeVerifiedUsdt() {
    return verifyLiveConfig(
      {
        chain: "bsc",
        chainId: 56,
        enabled: true,
        protocolAdapterAddress: LIVE_BSC_PINS.protocolAdapter,
        forwarderAddress: LIVE_BSC_PINS.forwarder,
        transferLogicVerifyingKey: LIVE_BSC_PINS.transferLogicVerifyingKey,
        ...LIVE_BSC_PINS.feePublicKeys,
        tokens: BSC_OFFICIAL_ASSETS.map(a => ({
          symbol: a.symbol,
          name: a.name,
          address: a.address,
          decimals: a.decimals,
          feeEnabled: true,
        })),
      },
      "USDT",
      18,
    );
  }

  it("P0-3 regression: regiftShieldedNote persists new seed & target resource BEFORE transfer(), recovers full link after timeout/reload", async () => {
    await initSdkNode();
    const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
    const verified = makeVerifiedUsdt();
    const { map, store } = makeMemoryStore();

    // Build a realistic claimed shielded note held by sourceSeed
    const sourceSeed = randomSeed();
    const sourceKr = createUserKeyringFromIkm(new Uint8Array(sourceSeed) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");
    const wrap = draftLiveWrap({
      logic,
      pins: verified.pins,
      token: verified.token,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amount: parseUnits("0.20", 18)!,
      receiverPub: extractUserPublicKeys(sourceKr),
    });

    let persistedBeforeTransfer = false;
    const mockClient = {
      transfer: async () => {
        // Verify lock ALREADY existed in storage BEFORE transfer() ran!
        const pre = loadPendingRegifts(store);
        persistedBeforeTransfer = pre.length === 1 && pre[0]!.status === "PREPARED" && Boolean(pre[0]!.nextLinkSeedHex);
        return { requestId: "req-regift-timeout-1" };
      },
      waitForLiveCompletion: async () => ({ state: "timeout" as const, last: undefined }),
    };

    await expect(
      regiftShieldedNote({
        sourceSeedHex: toHexStr(sourceSeed),
        sourceResource: wrap.createdResource,
        token: verified.token,
        targetMode: "packet",
        greeting: "Happy Year of the Goat (2027)",
        deps: { client: mockClient, verified, logic, store, originBase: "https://shhongbao.sidecoo.com/" },
      }),
    ).rejects.toThrow(/Pending Re-Gift Recovery/i);

    expect(persistedBeforeTransfer).toBe(true);
    expect(map.has(LIVE_REGIFT_KEY)).toBe(true);

    // Simulate closing and reopening the tab: recover link directly from persisted lock!
    const saved = loadPendingRegifts(store);
    expect(saved).toHaveLength(1);
    expect(saved[0]!.status).toBe("SUBMITTED");
    expect(saved[0]!.requestId).toBe("req-regift-timeout-1");
    expect(saved[0]!.nextLinkSeedHex).toMatch(/^[0-9a-f]{64}$/);

    const rebuilt = reconstructRegiftFromLock(saved[0]!, { originBase: "https://shhongbao.sidecoo.com/" });
    expect(rebuilt.compactFragment?.startsWith("v2.")).toBe(true);
    expect(rebuilt.shareUrl).toContain("https://shhongbao.sidecoo.com/#/c#v2.");
    const decoded = decodeCompactFragment(rebuilt.compactFragment!);
    expect(decoded.total).toBe(parseUnits("0.20", 18)!);
    expect(decoded.message).toBe("Happy Year of the Goat (2027)");

    // Polling backend once settled updates the recovery lock to COMPLETED with txHash
    const polled = await pollPendingRegiftStatus(saved[0]!, {
      client: {
        transactionLiveStatus: async () => ({
          result: { status: "completed", txHash: `0x${"ab".repeat(32)}` } as unknown as import("@anomapay/api").TransactionResultResponse,
          parsed: { state: "completed", txHash: `0x${"ab".repeat(32)}` },
        }),
      },
      store,
    });
    expect(polled.state).toBe("completed");
    expect(loadPendingRegifts(store)[0]!.status).toBe("COMPLETED");
    expect(loadPendingRegifts(store)[0]!.txHash).toBe(`0x${"ab".repeat(32)}`);
  });

  it("P0-6 + P1-2 regression: Passkey pockets NEVER persist seedHex in localStorage and can recover existing Passkey after clearing storage", async () => {
    await initSdkNode();
    const { map, store } = makeMemoryStore();
    const secretSeed = "de".repeat(32);

    saveBrowserIdentityRecord(
      {
        v: 2,
        payAddress: "anoma_pay_passkey_only",
        seedHex: secretSeed,
        tokenSymbol: "USDT",
        passkeyBacked: true,
        createdAt: 1_800_000_000,
      },
      store,
    );
    const rawDump = JSON.stringify([...map.entries()]);
    expect(rawDump).not.toContain(secretSeed);
    const loaded = loadBrowserIdentities(store);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]!.passkeyBacked).toBe(true);
    expect(loaded[0]!.seedHex).toBeUndefined();

    // Recover existing discoverable Passkey after clearing localStorage
    const prfSecret = new Uint8Array(32).fill(0x7c);
    const rawId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer;
    const recovered = await discoverExistingPasskeyIdentity({
      isSecureContext: true,
      store,
      credentials: {
        create: async () => {
          throw new Error("should not call create during discover");
        },
        get: async () =>
          ({
            rawId,
            getClientExtensionResults: () => ({ prf: { results: { first: prfSecret.buffer } } }),
          }) as unknown as Credential,
      },
    });
    expect(recovered.ok).toBe(true);
    if (!recovered.ok) return;
    expect(recovered.mode).toBe("unlocked");
    expect(recovered.payAddress).toBe(deriveAnomaKeyringFromPrf(prfSecret).payAddress);
    expect(map.has(PASSKEY_META_KEY)).toBe(true);
    expect(map.get(PASSKEY_META_KEY)).not.toContain(recovered.seedHex);
  });

  it("P1-1 regression: low-price XAN 10-token 8-share group packet sizes split fee buffer cleanly before deposit (covers 2.65 XAN fee)", async () => {
    await initSdkNode();
    const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
    const xan = findBscAssetBySymbol("XAN")!;
    const verifiedXan = verifyLiveConfig(
      {
        chain: "bsc",
        chainId: 56,
        enabled: true,
        protocolAdapterAddress: LIVE_BSC_PINS.protocolAdapter,
        forwarderAddress: LIVE_BSC_PINS.forwarder,
        transferLogicVerifyingKey: LIVE_BSC_PINS.transferLogicVerifyingKey,
        ...LIVE_BSC_PINS.feePublicKeys,
        tokens: [{ symbol: xan.symbol, name: xan.name, address: xan.address, decimals: xan.decimals, feeEnabled: true }],
      },
      xan,
      18,
    );

    const buf = conservativeSplitFeeBufferWei(8, true, xan);
    // Must easily cover ~2.65 XAN split fee (previously failed with 0.05 XAN!)
    expect(buf).toBeGreaterThanOrEqual(parseUnits("5", 18)!);

    const amounts = Array.from({ length: 8 }, () => parseUnits("1.25", 18)!); // 10 XAN total
    const seed = randomSeed();
    const mockClient = {
      estimateFee: async () => ({ baseFee: parseUnits("2.65", 18)!.toString(10), percentageFee: "0" }),
    } as unknown as import("@anomapay/api").TransferBackendClient;

    const pre = await estimatePreWrapSplitBufferWei({
      client: mockClient,
      verified: verifiedXan,
      logic,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amounts,
      pad: true,
      seedBytes: seed,
    });
    expect(pre.quoteSource).toBe("live-estimate-fee");
    expect(pre.splitBufferWei).toBeGreaterThan(parseUnits("2.65", 18)!);

    // Building the real padded Tier-16 split with 2.65 XAN fee succeeds cleanly
    const rk = rootKeyring(seed);
    const wrap = draftLiveWrap({
      logic,
      pins: verifiedXan.pins,
      token: xan,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amount: parseUnits("10", 18)! + pre.splitBufferWei,
      receiverPub: extractUserPublicKeys(rk),
      createdRandSeed: deterministicRandSeed(seed, "step1"),
    });
    const split = buildLiveSplitParameters({
      logic,
      pins: verifiedXan.pins,
      token: xan,
      root: rk,
      rootResource: wrap.createdResource,
      S: seed,
      amounts,
      feeAmount: parseUnits("2.65", 18)!,
      feePublicKeys: verifiedXan.feePublicKeys,
      pad: true,
      maxFeeAmount: 10n ** 26n,
    });
    expect(split.shares).toHaveLength(8);
    expect(split.tier).toBe(16);
  });

  it("P1-6 regression: executeStep2Split resumes an existing step2RequestId without double-submitting transfer(), and handles failure cleanly", async () => {
    await initSdkNode();
    const logic = await TransferLogic.init(LIVE_BSC_PINS.transferLogicVerifyingKey);
    const verified = makeVerifiedUsdt();
    const seed = randomSeed();
    const rk = rootKeyring(seed);
    const amounts = [parseUnits("0.50", 18)!, parseUnits("0.50", 18)!];
    const wrap = draftLiveWrap({
      logic,
      pins: verified.pins,
      token: verified.token,
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      amount: parseUnits("1.05", 18)!,
      receiverPub: extractUserPublicKeys(rk),
      createdRandSeed: deterministicRandSeed(seed, "step1"),
    });

    const lockRec: LivePendingRecord = {
      v: 2,
      phase: "WRAP_SETTLED",
      wallet: "0xb892BaBCccf960df10f84830060B5287416e2939",
      tokenSymbol: "USDT",
      tokenAddress: verified.token.address,
      tokenDecimals: 18,
      seedHex: toHexStr(seed),
      linkSeedHex: toHexStr(seed),
      hasPassphrase: false,
      amounts: amounts.map(a => a.toString(10)),
      mode: "equal",
      theme: "lunar",
      distribution: "group",
      pad: true,
      message: "Step 2 resume test",
      wrapAmountWei: parseUnits("1.05", 18)!.toString(10),
      permit2NonceDec: "777",
      permit2Deadline: 1_900_000_000,
      step1Resource: wrap.createdResource,
      step1WrapNullifier: wrap.wrapNullifier,
      step1TxHash: `0x${"11".repeat(32)}`,
      createdAt: 1_800_000_000,
      updatedAt: 1_800_000_000,
    };

    let transferCalls = 0;
    const timeoutClient = {
      estimateFee: async () => ({ baseFee: "15000000000000000", percentageFee: "0" }),
      transfer: async () => {
        transferCalls++;
        return { requestId: "req-step2-1" };
      },
      waitForLiveCompletion: async () => ({ state: "timeout" as const }),
      transactionLiveStatus: async () => ({
        raw: {},
        parsed: { state: "completed" as const, txHash: `0x${"22".repeat(32)}` },
      }),
    } as unknown as import("@anomapay/api").TransferBackendClient;

    // First attempt times out AFTER saving step2Shares & step2RequestId
    await expect(executeStep2Split(lockRec, { client: timeoutClient, verified, logic })).rejects.toThrow(/timed out/i);
    expect(transferCalls).toBe(1);
    expect(lockRec.step2RequestId).toBe("req-step2-1");
    expect(lockRec.step2Shares).toHaveLength(2);

    // Second attempt resumes existing requestId via transactionLiveStatus WITHOUT calling transfer() again!
    const resumed = await executeStep2Split(lockRec, { client: timeoutClient, verified, logic });
    expect(transferCalls).toBe(1);
    expect(resumed.step2TxHash).toBe(`0x${"22".repeat(32)}`);
    expect(resumed.compactFragment.startsWith("v2.")).toBe(true);
  });

  it("P1-6 regression: claimFirstAvailableLiveShare auto-retries on nullifier collision and fails with ALL_SHARES_CLAIMED when exhausted", async () => {
    const fakeShare = {
      isEphemeral: false,
      quantity: "100000000000000000",
      logicRef: "AA==",
      labelRef: "BB==",
      valueRef: "CC==",
      nonce: "DD==",
      randSeed: "EE==",
      nkCommitment: "FF==",
    };
    const packet: LiveInspectedPacket = {
      decoded: {
        S: new Uint8Array(32).fill(1),
        token: LIVE_BSC_PINS.tokens.USDT,
        pins: LIVE_BSC_PINS,
        passphraseProtected: false,
        mode: "equal",
        theme: "lunar",
        distribution: "group",
        N: 2,
        amounts: [100_000_000_000_000_000n, 100_000_000_000_000_000n],
        total: 200_000_000_000_000_000n,
        createdAt: 1_800_000_000,
        parentNullifier: "aa".repeat(32),
        shares: [fakeShare, fakeShare],
        message: "Race test",
      },
      compactFragment: "v2.test",
      shares: [
        { index: 0, amount: 100_000_000_000_000_000n, nullifier: "00".repeat(32), claimed: false, share: fakeShare },
        { index: 1, amount: 100_000_000_000_000_000n, nullifier: "11".repeat(32), claimed: false, share: fakeShare },
      ],
      nullifierSource: "worker",
      nullifierSnapshotBlock: 142_465_000,
      nullifierCount: 1568,
    };

    const tried: number[] = [];
    const res = await claimFirstAvailableLiveShare({
      packet,
      mode: "shielded",
      claimShareFn: async a => {
        tried.push(a.shareIndex);
        if (a.shareIndex === 0) throw new Error("nullifier already spent on-chain");
        return {
          mode: "shielded",
          shareIndex: a.shareIndex,
          tokenSymbol: "USDT",
          tokenAddress: LIVE_BSC_PINS.tokens.USDT.address,
          tokenDecimals: 18,
          grossAmount: 100_000_000_000_000_000n,
          feeAmount: 0n,
          netAmount: 100_000_000_000_000_000n,
          txHash: `0x${"33".repeat(32)}`,
          requestId: "req-ok",
          recipientLabel: "Browser Identity",
          consumedNullifier: "11".repeat(32),
          selectiveReceiptJson: "{}",
        } satisfies LiveClaimResult;
      },
    });
    expect(tried).toEqual([0, 1]);
    expect(res.shareIndex).toBe(1);
    expect(packet.shares.every(s => s.claimed)).toBe(true);

    // Calling again when all shares are claimed throws ALL_SHARES_CLAIMED immediately
    await expect(claimFirstAvailableLiveShare({ packet, mode: "shielded" })).rejects.toThrow("ALL_SHARES_CLAIMED");
  });

  it("P0-5 & P1-3 regressions: footer status honestly reflects degraded/lagging Worker, and Hero switches to Demo when Judge Packet is exhausted", async () => {
    expect(formatFooterSyncStatus({ state: "healthy", toBlock: 142_465_000, gapBlocks: 15, source: "live-rpc" })).toBe(
      "Durable Sync · #142465000 (lag 15 blks)",
    );
    expect(formatFooterSyncStatus({ state: "catching-up", toBlock: 142_460_000, gapBlocks: 1200, source: "live-rpc" })).toBe(
      "Durable Sync: Catching up (lag 1200 blks)",
    );
    expect(formatFooterSyncStatus({ state: "degraded", toBlock: 142_392_614, gapBlocks: 4557, source: "unavailable" })).toBe(
      "Durable Sync: Degraded (lag 4557 blks)",
    );

    const degradedFooter = await fetchWorkerSyncFooterStatus("https://worker.invalid", async () =>
      new Response(
        JSON.stringify({
          v: 1,
          chainId: 56,
          forwarder: LIVE_BSC_PINS.forwarder,
          windowBlocks: 1000,
          fromBlock: 134_526_724,
          toBlock: 142_392_614,
          updatedAt: 1_800_000_000,
          source: "unavailable",
          degraded: true,
          addressFree: true,
          gapBlocks: 4557,
          totalEvents: 274,
          totalWraps: 119,
          totalUnwraps: 155,
          nonStandardEvents: 187,
          mostCrowdedBucket: "1.00",
          mostCrowdedK: 50,
          buckets: [{ bucket: "1.00", amountWei: "1000000000000000000", wrapCount: 11, unwrapCount: 39, k: 50 }],
          note: "degraded",
        }),
        { status: 200 },
      ),
    );
    expect(degradedFooter.state).toBe("degraded");
    expect(degradedFooter.gapBlocks).toBe(4557);

    // Hero with judgeAllClaimed=true never shows "Claim Real Mainnet USDT"
    const exhaustedHero = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), judgeAllClaimed: true },
      "en",
      buildFallbackAnonymitySnapshot(),
    );
    expect(exhaustedHero).not.toContain("Claim Real Mainnet USDT");
    expect(exhaustedHero).toContain("Open Red Packet");
    expect(exhaustedHero).toContain("Happy Year of the Goat (2027)");
  });
});

describe("Wave C1: Offline ISO/IEC 18004 QR encoder, Multi-Asset Hero Switcher & Dual-Phone Split-View Preview", () => {
  it("encodes https://shhongbao.sidecoo.com into a valid ISO/IEC 18004 Version 3 ECC-M QR matrix with exact finder/timing/alignment/format patterns", () => {
    // ISO/IEC 18004 Annex C Table C.1 known format strings for ECC Level M (0b00)
    expect(formatInfoBitsM(0)).toBe(0x5412);
    expect(formatInfoBitsM(1)).toBe(0x5125);

    // Reed-Solomon check: appending remainder to data polynomial yields all-zero remainder
    const sampleData = new Uint8Array([0x40, 0x1d, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f]);
    const ec = rsComputeRemainder(sampleData, 10);
    const full = new Uint8Array(sampleData.length + ec.length);
    full.set(sampleData, 0);
    full.set(ec, sampleData.length);
    const syndrome = rsComputeRemainder(full, 10);
    expect(Array.from(syndrome).every(b => b === 0)).toBe(true);

    const qr = encodeQrMatrix("https://shhongbao.sidecoo.com");
    expect(qr.version).toBe(3);
    expect(qr.size).toBe(29);
    expect(qr.modules).toHaveLength(29);

    // 7x7 finder center & outer ring checks at all 3 corners
    for (const [r0, c0] of [[0, 0], [0, 22], [22, 0]] as const) {
      expect(qr.modules[r0]![c0]).toBe(true);
      expect(qr.modules[r0 + 3]![c0 + 3]).toBe(true);
      expect(qr.modules[r0 + 1]![c0 + 1]).toBe(false);
    }
    // Timing pattern alternating on row 6 & col 6
    for (let i = 8; i < 21; i++) {
      expect(qr.modules[6]![i]).toBe(i % 2 === 0);
      expect(qr.modules[i]![6]).toBe(i % 2 === 0);
    }
    // Mandatory dark module at (size - 8, 8)
    expect(qr.modules[21]![8]).toBe(true);
    // Version 3 alignment pattern centered at (22, 22)
    expect(qr.modules[22]![22]).toBe(true);
    expect(qr.modules[21]![21]).toBe(false);
    expect(qr.modules[20]![20]).toBe(true);

    // Both BCH(15,5) format bit copies match formatInfoBitsM(qr.mask)
    const fmt = formatInfoBitsM(qr.mask);
    expect(qr.modules[0]![8]).toBe(((fmt >>> 0) & 1) !== 0);
    expect(qr.modules[8]![28]).toBe(((fmt >>> 0) & 1) !== 0);
    expect(qr.modules[8]![0]).toBe(((fmt >>> 14) & 1) !== 0);
    expect(qr.modules[28]![8]).toBe(((fmt >>> 14) & 1) !== 0);

    // Offline standalone QR SVG has zero external URLs or scripts
    const qrSvg = renderOfflineQrSvg("https://shhongbao.sidecoo.com", { size: 164 });
    expect(qrSvg.startsWith("<svg ")).toBe(true);
    expect(qrSvg.endsWith("</svg>")).toBe(true);
    expect(qrSvg.replace('xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/https?:\/\//i);
    expect(qrSvg).toContain('role="img"');
  });

  it("switches Hero multi-asset preview seamlessly across USDT, XAUM Gold, NVDAB Stock & XAN in both EN and zh-TW", () => {
    const snap = buildFallbackAnonymitySnapshot();
    const xaumSealed = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), asset: "XAUM", step: "sealed" },
      "en",
      snap,
    );
    expect(xaumSealed).toContain("0.0005 XAUM");
    expect(xaumSealed).toContain("XAUM Gold");
    expect(xaumSealed).toContain("NVDAB Stock");
    expect(xaumSealed).toContain("XAN Anoma");

    const nvdabOpenedZh = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), asset: "NVDAB", step: "opened" },
      "zh-TW",
      snap,
    );
    expect(nvdabOpenedZh).toContain("0.01 NVDAB");
    expect(nvdabOpenedZh).toContain("NVDAB 美股");
    expect(nvdabOpenedZh).toContain("私密領取 0.01 NVDAB");

    const xanClaimed = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), asset: "XAN", step: "claimed", demoClaimMode: "shielded" },
      "en",
      snap,
    );
    expect(xanClaimed).toContain("You Received 20 XAN Privately!");
  });

  it("renders accessible Dual-Phone Mobile Split-View Preview across all 5 stages with 2027 Share Card + QR", () => {
    const base = createInitialMobileSplitState();
    const composeHtml = renderMobileSplitPreviewHtml(base, { asset: "XAUM", theme: "lunar", locale: "en" });
    expect(composeHtml).toContain('role="tablist"');
    expect(composeHtml).toContain('role="tab"');
    expect(composeHtml).toContain('role="tabpanel"');
    expect(composeHtml).toContain("0.0005 XAUM");
    expect(composeHtml).toContain("Download 2027 PNG Card");
    expect(composeHtml).toContain("Download Offline QR (SVG)");
    // Play/Pause button toggles label so it must NOT carry aria-pressed (WCAG / motion guidance)
    expect(composeHtml).not.toMatch(/id="split-autoplay-btn"[^>]*aria-pressed/);

    const claimedHtml = renderMobileSplitPreviewHtml(
      { ...base, stage: "claimed", activeMobilePane: "recipient" },
      { asset: "NVDAB", theme: "lunar", locale: "zh-TW" },
    );
    expect(claimedHtml).toContain("已私密領到 0.01 NVDAB！");
    expect(claimedHtml).toContain("池內 $0.00 接力再發一包");

    const regiftedHtml = renderMobileSplitPreviewHtml(
      { ...base, stage: "regifted", activeMobilePane: "recipient" },
      { asset: "USDT", theme: "lunar", locale: "en" },
    );
    expect(regiftedHtml).toContain("Re-Gifted Inside Shielded Pool!");
  });

  it("Wave C2 mainnet sync: registers all 13 separated BSC Mainnet txs (4 flows, 3 assets), renders 4 flow highlights in Hero, and verifies public #v2e. judge demo packet", () => {
    const waveC2Hashes = [
      // Flow A (1->8 USDT Year-of-the-Goat)
      "0x12128996f810d0c918fe777d290fe70f6a357a4c39f1dddd7e7cdeedbbda6e56",
      "0xb9e5be3ea9bec813ef1e160f2c9583e72b8fd56a5052f385651498b0cdd278bf",
      "0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b",
      // Flow B (Full In-Pool B->C Re-gift Relay)
      "0xa7e4c9c06bb6f2571528bd9fb13f2ecbe9876c10373d3c381932fbcc0a4ceb02",
      "0x82043f8ceb546f53273b7d079057a79712167db4050eb230bdbe567b71d9eaab",
      "0x211761f3dda37907453505c0f10f5fa0d7482efcef627cd80d8f6a50377302a5",
      "0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16",
      // Flow C (Non-USDT Native Anoma XAN)
      "0x25b7459aa2ce519b1e994223bf63c54cee751bda19e17782a83db58e0ae39f67",
      "0x617621d6790a991603bc4cc1afc78c64c28e92752026a979bfe2046b3f36fa16",
      "0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27",
      // Flow D (Non-USDT Tokenized Gold XAUM)
      "0x0a8df35a6bdc3f8e31ef63b6f05ce7715a16f31671ebdd6689a9c6b8388f87fb",
      "0x124edb262a30850da0026214dd0dedd7edd8a9c5ca5e14ead75239e23178742b",
      "0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660",
    ];
    for (const h of waveC2Hashes) {
      const entry = EVIDENCE_ENTRIES.find(e => e.ref === h);
      expect(entry, `Missing Wave C2 tx ${h} in evidence.json`).toBeDefined();
      expect(entry?.blockNumber).toBeGreaterThan(142_500_000);
      expect(entry?.gasUsed).toBeGreaterThan(20_000);
    }

    const anomaSettlements = EVIDENCE_ENTRIES.filter(e => e.kind === "tx" && e.chain === "bsc" && e.protocol === "anomapay");
    expect(anomaSettlements).toHaveLength(15);

    const approvals = EVIDENCE_ENTRIES.filter(e => e.kind === "tx" && e.chain === "bsc" && e.category === "approval");
    expect(approvals).toHaveLength(4);

    // Hero renders all 4 Wave C2 showcase flows
    expect(WAVE_C2_MAINNET_FLOWS).toHaveLength(4);
    const heroHtml = renderSampleHeroHtml(createInitialSampleHeroState(), "en", buildFallbackAnonymitySnapshot());
    for (const flow of WAVE_C2_MAINNET_FLOWS) {
      expect(heroHtml).toContain(flow.hash);
    }

    // Public Live Mainnet Judge Packet guard (Attack 1 + P1-4): Flow A judge packet is wired as scrypt+AES-256-GCM #v2e. ciphertext
    // plus 8 public one-way nullifiers (zero spend power) and its public demo unlock code (NEVER raw effectiveSeedHex or private keys).
    expect(JUDGE_LIVE_PACKET.liveFragment.startsWith("v2e.")).toBe(true);
    expect(hasLiveJudgePacket(JUDGE_LIVE_PACKET)).toBe(true);
    expect(JUDGE_LIVE_PACKET.passphraseProtected).toBe(true);
    expect(JUDGE_LIVE_PACKET.publicDemoCode).toBe("Goat2027-Anoma-9xK4mQ");
    expect(JUDGE_LIVE_PACKET.publicShareNullifiers).toHaveLength(8);
    expect(JUDGE_LIVE_PACKET.splitTxHash).toBe("0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b");
    expect(() => decodeCompactFragment(JUDGE_LIVE_PACKET.liveFragment)).toThrow("PASSPHRASE_REQUIRED");
    expect(() => decodeCompactFragment(JUDGE_LIVE_PACKET.liveFragment, { passphrase: "wrong-code" })).toThrow("WRONG_PASSPHRASE");
    const unlockedJudge = decodeCompactFragment(JUDGE_LIVE_PACKET.liveFragment, { passphrase: JUDGE_LIVE_PACKET.publicDemoCode });
    expect(unlockedJudge.N).toBe(8);
    expect(unlockedJudge.token.symbol).toBe("USDT");

    const judgePacketSrc = fs.readFileSync(path.resolve(__dirname, "../src/data/judge-packet.ts"), "utf8");
    expect(judgePacketSrc).not.toMatch(/seedHex|effectiveSeedHex|linkSeedHex|privateKey|liveFragment:\s*["']v2\./);
    expect(judgePacketSrc).not.toMatch(/never committed to public git|shared privately in judge notes/i);

    // P0-1 regression: README.md & apps/web/src/main.ts both point to v7 demo video 8VQgCFkMX0E (never old v4 hlk9t-Od8is)
    const readmeSrc = fs.readFileSync(path.resolve(__dirname, "../../../README.md"), "utf8");
    const mainSrc = fs.readFileSync(path.resolve(__dirname, "../src/main.ts"), "utf8");
    expect(readmeSrc).toContain("https://youtu.be/8VQgCFkMX0E");
    expect(readmeSrc).not.toContain("hlk9t-Od8is");
    expect(mainSrc).toContain("https://youtu.be/8VQgCFkMX0E");
    expect(mainSrc).not.toContain("hlk9t-Od8is");

    // P0-3 UI regression: live-claim.ts NEVER displays green "✓ Receipt Authentic & Unmodified" from offline SHA-256
    const liveClaimSrc = fs.readFileSync(path.resolve(__dirname, "../src/views/live-claim.ts"), "utf8");
    expect(liveClaimSrc).not.toContain("Receipt Authentic & Unmodified");
    expect(liveClaimSrc).toContain("verifySelectiveDisclosureReceiptOnChain");

    // P0-4 regression: public control preset points to real AgcRedPackets #1 Claim #1 tx, and inspector distinguishes create vs claim
    expect(TRACK_PRESETS.public).toBe("0xb017795a45e968af9a1b171c92cad05e0a41610ad684278b1217fb2672dc23a4");
    const agcCreate = classifyBscReceiptPrivacy("0xd4134049ac9b2f7d55ae19be67159091b80c6c970949cc7eb6429b4975c6013a", {
      status: "0x1",
      blockNumber: "0x8268ab5",
      logs: [
        {
          address: "0x63dea5acdbe1f27c968907d08610a5f0a0284ba6",
          topics: [
            ERC20_TRANSFER_TOPIC,
            "0x000000000000000000000000536416ec0d1079bb2f54f5c8d9ba3c13e72966c2",
            "0x00000000000000000000000023cede0f38e39924b215092710d95a6e1c9e7dfe",
          ],
          data: "0x000000000000000000000000000000000000000000084595161401484a000000",
        },
        {
          address: "0x23cede0f38e39924b215092710d95a6e1c9e7dfe",
          topics: [
            "0xd0cfb6ff45a37325b1c71d80e3659367b2c18b5231124e831cbf61c47b536f7e",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x000000000000000000000000536416ec0d1079bb2f54f5c8d9ba3c13e72966c2",
          ],
          data:
            "0x000000000000000000000000000000000000000000084595161401484a000000" +
            "00000000000000000000000000000000000000000000000000000000000003e8",
        },
      ],
    });
    expect(agcCreate.exposedRecipientCount).toBe(0);
    expect(agcCreate.headline).toContain("1,000 Plaintext Shares");

    const agcClaim = classifyBscReceiptPrivacy(TRACK_PRESETS.public, {
      status: "0x1",
      blockNumber: "0x8268df1",
      logs: [
        {
          address: "0x23cede0f38e39924b215092710d95a6e1c9e7dfe",
          topics: [
            "0x4844c31a216dcc10f3d1ced6094a1fb621b0fa96ad1efa81db68d8b809b78a87",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x000000000000000000000000adf6e62ed128ed20c1139e3e29517ec178d547cc",
          ],
          data:
            "0x0000000000000000000000000000000000000000000001bd5a6cf5bf9ddbe4c0" +
            "00000000000000000000000000000000000000000000000000000000000003e7",
        },
        {
          address: "0x63dea5acdbe1f27c968907d08610a5f0a0284ba6",
          topics: [
            ERC20_TRANSFER_TOPIC,
            "0x00000000000000000000000023cede0f38e39924b215092710d95a6e1c9e7dfe",
            "0x000000000000000000000000adf6e62ed128ed20c1139e3e29517ec178d547cc",
          ],
          data: "0x0000000000000000000000000000000000000000000001bd5a6cf5bf9ddbe4c0",
        },
      ],
    });
    expect(agcClaim.exposedRecipientCount).toBe(1);
    expect(agcClaim.headline).toContain("1/1 Claimer Exposed");
    expect(agcClaim.summary).toContain("999 public shares remaining");

    // P0-5 CSS regression: responsive grids use minmax(0, 1fr) and .badge wraps cleanly on 390px viewports
    const cssSrc = fs.readFileSync(path.resolve(__dirname, "../src/styles/main.css"), "utf8");
    expect(cssSrc).not.toMatch(/grid-template-columns:\s*1fr;/);
    expect(cssSrc).toMatch(/\.badge\s*\{[^}]*white-space:\s*normal;/);
  });

  it("Hero focus: dynamic live remaining packet count, honest depletion/RPC-unavailable degradation, collapsible proofs & honest copy", async () => {
    const nfs = JUDGE_LIVE_PACKET.publicShareNullifiers;
    const snap = buildFallbackAnonymitySnapshot();

    // 1. Live availability readout: partial (5/8) and full (8/8)
    const partialAvail = await fetchJudgePacketAvailability(nfs, "https://worker.invalid", async () =>
      new Response(JSON.stringify({ toBlock: 142_921_000, nullifiers: [nfs[0], nfs[1], nfs[2]] }), { status: 200 }),
    );
    expect(partialAvail).toEqual({ status: "live", remaining: 5, total: 8, toBlock: 142_921_000 });

    const liveHtml = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), judgeStatus: "live", judgeRemainingShares: 5, judgeSnapshotBlock: 142_921_000 },
      "en",
      snap,
    );
    expect(liveHtml).toContain("Claim a Real Mainnet 2027 Red Packet (0 Gas)");
    expect(liveHtml).toContain("5 / 8 remaining");
    expect(liveHtml).toContain("Private claim records do not expose recipient addresses on-chain");
    // Dense technical details are inside a collapsed <details class="tech-drawer"> (not open by default)
    expect(liveHtml).toContain('<details class="tech-drawer">');
    expect(liveHtml).not.toContain('<details class="tech-drawer" open');

    // 2. Loading state never fabricates "8 / 8 remaining" before Worker responds
    const loadingHtml = renderSampleHeroHtml(createInitialSampleHeroState(), "en", snap);
    expect(loadingHtml).toContain("Checking live on-chain count");
    expect(loadingHtml).not.toContain("8 / 8 remaining");

    // 3. Depleted state (0/8): honest badge + switches cleanly to Open Red Packet & receipt verifier
    const depletedAvail = await fetchJudgePacketAvailability(nfs, "https://worker.invalid", async () =>
      new Response(JSON.stringify({ toBlock: 142_921_100, nullifiers: [...nfs] }), { status: 200 }),
    );
    expect(depletedAvail).toEqual({ status: "depleted", remaining: 0, total: 8, toBlock: 142_921_100 });

    const depletedHtml = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), judgeStatus: "depleted", judgeAllClaimed: true, judgeRemainingShares: 0 },
      "en",
      snap,
    );
    expect(depletedHtml).toContain("0 / 8 Remaining · Mainnet Packet Depleted");
    expect(depletedHtml).toContain("Open Red Packet");
    expect(depletedHtml).toContain("Verify Mainnet Receipts");
    expect(depletedHtml).not.toContain("Claim a Real Mainnet 2027 Red Packet");

    // 4. RPC / Worker failure: honest unavailable notice, NEVER fakes live availability
    const failAvail = await fetchJudgePacketAvailability(nfs, "https://worker.invalid", async () =>
      new Response("upstream error", { status: 503 }),
    );
    expect(failAvail).toEqual({ status: "unavailable", remaining: null, total: 8, toBlock: null });

    const zeroBlockAvail = await fetchJudgePacketAvailability(nfs, "https://worker.invalid", async () =>
      new Response(JSON.stringify({ toBlock: 0, nullifiers: [] }), { status: 200 }),
    );
    expect(zeroBlockAvail.status).toBe("unavailable");

    const unavailableHtml = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), judgeStatus: "unavailable", judgeRemainingShares: null },
      "en",
      snap,
    );
    expect(unavailableHtml).toContain("Live Count Unavailable · RPC / Worker Offline");
    expect(unavailableHtml).toContain("Retry Live Check");
    expect(unavailableHtml).toContain("Open Red Packet");
    expect(unavailableHtml).not.toContain("Claim a Real Mainnet 2027 Red Packet");
    expect(unavailableHtml).not.toContain("8 / 8 remaining");

    // 5. Mandatory Copy Honesty Check (EN + zh-TW + README)
    const zhLiveHtml = renderSampleHeroHtml(
      { ...createInitialSampleHeroState(), judgeStatus: "live", judgeRemainingShares: 8 },
      "zh-TW",
      snap,
    );
    expect(zhLiveHtml).toContain("隱私領取紀錄不公開收款地址");
    expect(zhLiveHtml).toContain("8 / 8 份剩餘");
    expect(zhLiveHtml).not.toMatch(/BscScan\s*零關聯|zero BscScan link/i);

    const readmeSrc = fs.readFileSync(path.resolve(__dirname, "../../../README.md"), "utf8");
    expect(readmeSrc).toContain("Private claim records do not expose recipient addresses on-chain");
    expect(readmeSrc).toContain("docs/media/shhongbao-ui.png");
    expect(readmeSrc).not.toMatch(/BscScan\s*零關聯|zero BscScan link/i);
  });
});
