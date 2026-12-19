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
import { conservativeSplitFeeBufferWei } from "../src/live/live-engine.js";
import { extractCompactFromInput } from "../src/views/live-claim.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LIVE_DIR = path.resolve(__dirname, "../src/live");

describe("Opus 5.5 §2.2 static guardrail: Live modules never import 6-decimal sim UNIT", () => {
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

describe("Opus 5.5 §2.3 Live Permit2 lock state machine (nonceBitmap)", () => {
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
