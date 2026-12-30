import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ALL_LOCALES } from "../src/i18n/index.js";
import {
  evaluateLiveLock,
  loadBrowserIdentities,
  loadLiveLock,
  saveBrowserIdentityRecord,
  saveLiveLock,
  type LivePendingRecord,
  type StorageLike,
} from "../src/live/lock.js";
import { checkPermit2NonceUsedRpc } from "../src/live/wallet.js";
import {
  conservativeSplitFeeBufferWei,
  fetchLiveBscAssets,
  fetchWorkerAnonymityStats,
  scanGalileoV2Inbox,
} from "../src/live/live-engine.js";
import {
  PASSKEY_META_KEY,
  deriveAnomaKeyringFromPrf,
  unlockOrCreatePasskeyIdentity,
} from "../src/live/passkey.js";
import { classifyBscReceiptPrivacy } from "../src/live/tx-inspector.js";
import { renderOfflineRedPacketSvg } from "../src/live/share-card.js";
import { extractCompactFromInput } from "../src/views/live-claim.js";
import { parseBatchCsv } from "../src/views/live-send.js";
import { createInitialVisibilityState } from "../src/views/visibility.js";
import {
  VERIFIED_MAINNET_PROOFS,
  createInitialSampleHeroState,
  renderSampleHeroHtml,
} from "../src/views/sample-hero.js";
import {
  BSC_OFFICIAL_ASSETS,
  ERC20_TRANSFER_TOPIC,
  LIVE_BSC_PINS,
  buildFallbackAnonymitySnapshot,
  initSdkNode,
} from "@anomapay/core";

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
