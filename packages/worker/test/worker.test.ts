import { beforeAll, describe, expect, it } from "vitest";
import {
  UNIFORM_MANIFEST_TIER,
  buildCreateParameters,
  encodeManifest,
  initSdkNode,
  manifestId,
  manifestKey,
  openManifest,
  randomSeed,
  signManifest,
  type ManifestBody,
} from "@anomapay/core";
import {
  AuthorityVerifyingKey,
  Digest,
  NullifierKey,
  Resource,
  TransferBuilder,
  calculateLabelRef,
  calculateValueRefFromAuth,
  createUserKeyringFromIkm,
  extractUserPublicKeys,
  randomBytes,
  type AppResource,
  type SupportedChainConfig,
  type TokenRegistry,
} from "@anomaorg/anoma-app-sdk";
import {
  ALLOWED_CIPHERTEXT_SIZES,
  ANONYMITY_CACHE_CONTROL,
  DEFAULT_ACTION_EXECUTED_TOPIC,
  DEFAULT_FORWARDER,
  DEFAULT_MANIFEST_TTL_SECONDS,
  ERC20_TRANSFER_TOPIC,
  HEADER_SIZE_TIER,
  HEADER_UPLOAD_GATE,
  HEADER_UPLOAD_PUBKEY,
  HEADER_UPLOAD_SIG,
  MANIFEST_CACHE_CONTROL,
  MAX_CIPHERTEXT_BYTES,
  MemoryKV,
  ShhongbaoStateDO,
  computeUploadHmac,
  createDurableKvAdapter,
  createWorkerApp,
  decodeActionExecutedNullifiers,
  mergeNullifiers,
  signManifestUpload,
  syncForwarderAnonymityStats,
  syncNullifiersFromRpc,
  type WorkerEnv,
} from "../src/index.js";

const VALID_ID = "ABCDEFGHIJKLMNOPQRSTUV"; // 22 base64url chars
const NF_A = "aa".repeat(32);
const NF_B = "bb".repeat(32);
const NF_C = "cc".repeat(32);
const NF_POISON = "de".repeat(32);

function makeEnv(kv = new MemoryKV(), overrides: Partial<WorkerEnv> = {}): WorkerEnv {
  return {
    SHHONGBAO_KV: kv,
    CHAIN_ID: "56",
    PROTOCOL_ADAPTER: "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b",
    ACTION_EXECUTED_TOPIC: DEFAULT_ACTION_EXECUTED_TOPIC,
    PRIMARY_RPC_URL: "https://primary.rpc.invalid",
    SECONDARY_RPC_URL: "https://secondary.rpc.invalid",
    CONFIRMATION_LAG_BLOCKS: "15",
    MAX_RPC_DIVERGENCE_BLOCKS: "20",
    MANIFEST_TTL_SECONDS: String(DEFAULT_MANIFEST_TTL_SECONDS),
    RATE_LIMIT_PER_IP_PER_MINUTE: "10",
    CORS_ORIGIN: "https://shhongbao.sidecoo.com,https://shhongbao-app.pages.dev",
    ...overrides,
  };
}

function makeBlob(size: number, fill = 7): Uint8Array {
  return new Uint8Array(size).fill(fill);
}

/** ABI-encodes `ActionExecuted(bytes32,bytes32[],bytes32[],bytes32[],bytes32[])` with `nullifiers[]` populated. */
function encodeActionExecutedData(nullifiers: string[]): string {
  const padWord = (n: number | bigint) => BigInt(n).toString(16).padStart(64, "0");
  const root = "11".repeat(32);
  const offNullifiers = 5 * 32;
  const offEmpty = offNullifiers + (1 + nullifiers.length) * 32;
  const words = [
    root,
    padWord(offNullifiers),
    padWord(offEmpty),
    padWord(offEmpty),
    padWord(offEmpty),
    padWord(nullifiers.length),
    ...nullifiers.map(n => n.replace(/^0x/, "").toLowerCase()),
    padWord(0),
  ];
  return `0x${words.join("")}`;
}

describe("shhongbao worker: encrypted manifest storage (SHB-H01, SHB-H02, SHB-L05)", () => {
  it("accepts a signed padded ciphertext with mandatory KV TTL, enforces write-once, and serves short 60s Cache-Control", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const app = createWorkerApp({ now: () => 1_800_000_000 });
    const ct = makeBlob(ALLOWED_CIPHERTEXT_SIZES[1], 0x42);
    const auth = await signManifestUpload(VALID_ID, ct);

    const putRes = await app.fetch(
      new Request(`https://worker.invalid/m/${VALID_ID}`, {
        method: "PUT",
        headers: {
          [HEADER_UPLOAD_PUBKEY]: auth.publicKey,
          [HEADER_UPLOAD_SIG]: auth.signature,
          "cf-connecting-ip": "203.0.113.10",
        },
        body: new Uint8Array(ct),
      }),
      env,
    );
    expect(putRes.status).toBe(201);
    expect(putRes.headers.get("x-shhongbao-no-logs")).toBe("true");
    expect(putRes.headers.get("access-control-allow-origin")).toBe("https://shhongbao.sidecoo.com");

    // Preview Pages origin is permitted when listed; untrusted origins are NOT reflected
    const previewHealth = await app.fetch(
      new Request("https://worker.invalid/health", { headers: { origin: "https://shhongbao-app.pages.dev" } }),
      env,
    );
    expect(previewHealth.headers.get("access-control-allow-origin")).toBe("https://shhongbao-app.pages.dev");
    const evilHealth = await app.fetch(
      new Request("https://worker.invalid/health", { headers: { origin: "https://evil.example" } }),
      env,
    );
    expect(evilHealth.headers.get("access-control-allow-origin")).toBe("https://shhongbao.sidecoo.com");
    expect(await putRes.json()).toEqual({
      id: VALID_ID,
      sizeTier: 16384,
      storedAt: 1_800_000_000,
      expiresAt: 1_800_000_000 + DEFAULT_MANIFEST_TTL_SECONDS,
      expirationTtl: DEFAULT_MANIFEST_TTL_SECONDS,
      writeOnce: true,
    });
    // SHB-H01: KV entry MUST have explicit expirationTtl (30 days)
    expect(kv.ttlOf(`m:${VALID_ID}`)).toBe(DEFAULT_MANIFEST_TTL_SECONDS);

    // Write-once: second PUT for same id is rejected with 409
    const dupRes = await app.fetch(
      new Request(`https://worker.invalid/m/${VALID_ID}`, {
        method: "PUT",
        headers: {
          [HEADER_UPLOAD_PUBKEY]: auth.publicKey,
          [HEADER_UPLOAD_SIG]: auth.signature,
          "cf-connecting-ip": "203.0.113.10",
        },
        body: new Uint8Array(ct),
      }),
      env,
    );
    expect(dupRes.status).toBe(409);

    // SHB-H02: GET returns short safe 60s Cache-Control (NEVER 1-year immutable)
    const getRes = await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`), env);
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("cache-control")).toBe(MANIFEST_CACHE_CONTROL);
    expect(getRes.headers.get("cache-control")).not.toContain("immutable");
    expect(getRes.headers.get("cache-control")).not.toContain("31536000");
    expect(getRes.headers.get(HEADER_UPLOAD_PUBKEY)).toBe(auth.publicKey);
    expect(getRes.headers.get(HEADER_UPLOAD_SIG)).toBe(auth.signature);
    expect(getRes.headers.get(HEADER_SIZE_TIER)).toBe("16384");
    expect(new Uint8Array(await getRes.arrayBuffer())).toEqual(ct);

    // Variant: ?format=json also emits short Cache-Control
    const jsonRes = await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}?format=json`), env);
    expect(jsonRes.status).toBe(200);
    expect(jsonRes.headers.get("cache-control")).toBe(MANIFEST_CACHE_CONTROL);
  });

  it("SHB-H01: enforces per-IP rate limiting (429 + Retry-After) and optional Bearer / HMAC upload gates", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv, { RATE_LIMIT_PER_IP_PER_MINUTE: "2" });
    const app = createWorkerApp({ now: () => 1_800_000_000 });

    // Two writes from IP A succeed; third write hits 429
    for (let i = 0; i < 3; i++) {
      const id = `RL${i}ABCDEFGHIJKLMNOPQRS`;
      const ct = makeBlob(ALLOWED_CIPHERTEXT_SIZES[0], i + 1);
      const auth = await signManifestUpload(id, ct);
      const res = await app.fetch(
        new Request(`https://worker.invalid/m/${id}`, {
          method: "PUT",
          headers: {
            [HEADER_UPLOAD_PUBKEY]: auth.publicKey,
            [HEADER_UPLOAD_SIG]: auth.signature,
            "cf-connecting-ip": "198.51.100.5",
          },
          body: new Uint8Array(ct),
        }),
        env,
      );
      expect(res.status).toBe(i < 2 ? 201 : 429);
      if (i === 2) expect(Number(res.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    }

    // Variant: different IP B is not blocked by IP A's quota
    const idB = "RLBABCDEFGHIJKLMNOPQRS";
    const ctB = makeBlob(ALLOWED_CIPHERTEXT_SIZES[0], 9);
    const authB = await signManifestUpload(idB, ctB);
    const resB = await app.fetch(
      new Request(`https://worker.invalid/m/${idB}`, {
        method: "PUT",
        headers: {
          [HEADER_UPLOAD_PUBKEY]: authB.publicKey,
          [HEADER_UPLOAD_SIG]: authB.signature,
          "cf-connecting-ip": "198.51.100.99",
        },
        body: new Uint8Array(ctB),
      }),
      env,
    );
    expect(resB.status).toBe(201);

    // Optional Bearer token + HMAC upload gate
    const gatedEnv = makeEnv(new MemoryKV(), {
      UPLOAD_AUTH_TOKEN: "top-secret-sponsor-token",
      UPLOAD_HMAC_SECRET: "hmac-shared-secret-key",
    });
    const gatedApp = createWorkerApp();
    const gId = "GATEABCDEFGHIJKLMNOPQR";
    const gCt = makeBlob(ALLOWED_CIPHERTEXT_SIZES[1], 5);
    const gAuth = await signManifestUpload(gId, gCt);

    // Missing bearer -> 401
    const rNoBearer = await gatedApp.fetch(
      new Request(`https://worker.invalid/m/${gId}`, {
        method: "PUT",
        headers: { [HEADER_UPLOAD_PUBKEY]: gAuth.publicKey, [HEADER_UPLOAD_SIG]: gAuth.signature },
        body: new Uint8Array(gCt),
      }),
      gatedEnv,
    );
    expect(rNoBearer.status).toBe(401);

    // Valid bearer but missing HMAC -> 401
    const rNoHmac = await gatedApp.fetch(
      new Request(`https://worker.invalid/m/${gId}`, {
        method: "PUT",
        headers: {
          authorization: "Bearer top-secret-sponsor-token",
          [HEADER_UPLOAD_PUBKEY]: gAuth.publicKey,
          [HEADER_UPLOAD_SIG]: gAuth.signature,
        },
        body: new Uint8Array(gCt),
      }),
      gatedEnv,
    );
    expect(rNoHmac.status).toBe(401);

    // Valid bearer + valid HMAC -> 201
    const mac = await computeUploadHmac(gId, gCt, "hmac-shared-secret-key");
    const rOk = await gatedApp.fetch(
      new Request(`https://worker.invalid/m/${gId}`, {
        method: "PUT",
        headers: {
          authorization: "Bearer top-secret-sponsor-token",
          [HEADER_UPLOAD_GATE]: mac,
          [HEADER_UPLOAD_PUBKEY]: gAuth.publicKey,
          [HEADER_UPLOAD_SIG]: gAuth.signature,
        },
        body: new Uint8Array(gCt),
      }),
      gatedEnv,
    );
    expect(rOk.status).toBe(201);
  });

  it("supports all three padded tiers (4 KB, 16 KB, 64 KB) and rejects any non-tier or oversized payload", async () => {
    const app = createWorkerApp();
    const env = makeEnv();

    for (const [idx, size] of ALLOWED_CIPHERTEXT_SIZES.entries()) {
      const id = `TIER${idx}ABCDEFGHIJKLMNOPQ`;
      const ct = makeBlob(size, idx + 1);
      const auth = await signManifestUpload(id, ct);
      const res = await app.fetch(
        new Request(`https://worker.invalid/m/${id}`, {
          method: "PUT",
          headers: { [HEADER_UPLOAD_PUBKEY]: auth.publicKey, [HEADER_UPLOAD_SIG]: auth.signature },
          body: new Uint8Array(ct),
        }),
        env,
      );
      expect(res.status).toBe(201);
    }

    const badCt = makeBlob(ALLOWED_CIPHERTEXT_SIZES[0] - 1);
    const badAuth = await signManifestUpload(VALID_ID, badCt);
    const badRes = await app.fetch(
      new Request(`https://worker.invalid/m/${VALID_ID}`, {
        method: "PUT",
        headers: { [HEADER_UPLOAD_PUBKEY]: badAuth.publicKey, [HEADER_UPLOAD_SIG]: badAuth.signature },
        body: new Uint8Array(badCt),
      }),
      env,
    );
    expect(badRes.status).toBe(400);

    const bigCt = makeBlob(MAX_CIPHERTEXT_BYTES + 1);
    const bigAuth = await signManifestUpload(VALID_ID, bigCt);
    const bigRes = await app.fetch(
      new Request(`https://worker.invalid/m/${VALID_ID}`, {
        method: "PUT",
        headers: { [HEADER_UPLOAD_PUBKEY]: bigAuth.publicKey, [HEADER_UPLOAD_SIG]: bigAuth.signature },
        body: new Uint8Array(bigCt),
      }),
      env,
    );
    expect(bigRes.status).toBe(413);
  });

  it("rejects missing, forged, tampered-ciphertext, or wrong-id upload signatures with 401", async () => {
    const app = createWorkerApp();
    const env = makeEnv();
    const ct = makeBlob(ALLOWED_CIPHERTEXT_SIZES[0], 9);
    const auth = await signManifestUpload(VALID_ID, ct);

    expect((await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`, { method: "PUT", body: new Uint8Array(ct) }), env)).status).toBe(401);

    const tampered = ct.slice();
    tampered[100] = (tampered[100] as number) ^ 1;
    expect(
      (await app.fetch(
        new Request(`https://worker.invalid/m/${VALID_ID}`, {
          method: "PUT",
          headers: { [HEADER_UPLOAD_PUBKEY]: auth.publicKey, [HEADER_UPLOAD_SIG]: auth.signature },
          body: new Uint8Array(tampered),
        }),
        env,
      )).status,
    ).toBe(401);

    const otherId = "ZZZZZZZZZZZZZZZZZZZZZZ";
    expect(
      (await app.fetch(
        new Request(`https://worker.invalid/m/${otherId}`, {
          method: "PUT",
          headers: { [HEADER_UPLOAD_PUBKEY]: auth.publicKey, [HEADER_UPLOAD_SIG]: auth.signature },
          body: new Uint8Array(ct),
        }),
        env,
      )).status,
    ).toBe(401);

    expect(
      (await app.fetch(
        new Request(`https://worker.invalid/m/${VALID_ID}`, {
          method: "PUT",
          headers: { [HEADER_UPLOAD_PUBKEY]: "not-valid-key", [HEADER_UPLOAD_SIG]: "not-valid-sig" },
          body: new Uint8Array(ct),
        }),
        env,
      )).status,
    ).toBe(401);
  });

  it("rejects malformed ids, disallowed methods, corrupted KV JSON (SHB-L05), and disables POST /nullifiers/check (SHB-M03)", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const app = createWorkerApp();

    expect((await app.fetch(new Request("https://worker.invalid/m/too-short"), env)).status).toBe(400);
    expect((await app.fetch(new Request("https://worker.invalid/m/%2e%2e%2fetc%2fpasswd"), env)).status).toBe(400);
    expect((await app.fetch(new Request("https://worker.invalid/m/../etc/passwd"), env)).status).toBe(404);
    expect((await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`), env)).status).toBe(404);
    expect((await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`, { method: "DELETE" }), env)).status).toBe(405);
    expect((await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`, { method: "OPTIONS" }), env)).status).toBe(204);

    // SHB-L05: corrupted KV record returns clean 500 JSON error instead of throwing
    await kv.put(`m:${VALID_ID}`, "{not-valid-json");
    const corruptRes = await app.fetch(new Request(`https://worker.invalid/m/${VALID_ID}`), env);
    expect(corruptRes.status).toBe(500);
    expect(await corruptRes.json()).toMatchObject({ error: expect.stringMatching(/corrupted/i) });

    // SHB-M03: per-share POST /nullifiers/check is disabled (410 Gone)
    const checkRes = await app.fetch(
      new Request("https://worker.invalid/nullifiers/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ nullifiers: [NF_A] }),
      }),
      env,
    );
    expect(checkRes.status).toBe(410);
  });
});

describe("shhongbao worker: hardened dual-RPC nullifier sync (SHB-H03)", () => {
  it("enforces ActionExecuted topic0 filter, 15-block confirmation lag, and ignores wrong-topic logs", async () => {
    const kv = new MemoryKV();
    const validLog = { topics: [DEFAULT_ACTION_EXECUTED_TOPIC], data: encodeActionExecutedData([NF_A, NF_B]) };
    const wrongTopicLog = { topics: [`0x${"99".repeat(32)}`], data: encodeActionExecutedData([NF_POISON]) };
    expect(decodeActionExecutedNullifiers(validLog.data)).toEqual([NF_A, NF_B]);

    const capturedFilters: Record<string, unknown>[] = [];
    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
      if (body.method === "eth_blockNumber") {
        // primary = 10000, secondary = 9998 (divergence = 2 <= 20); min = 9998 -> confirmedHead = 9998 - 15 = 9983
        const block = url.includes("primary") ? "0x2710" : "0x270e";
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: block }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        const f = body.params[0] as Record<string, unknown>;
        capturedFilters.push(f);
        const isPa = typeof f.address === "string";
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: isPa ? [validLog, wrongTopicLog] : [] }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const app = createWorkerApp({ fetchFn: mockFetch, now: () => 1_800_000_500 });
    const env = makeEnv(kv);
    const report = await app.scheduled({}, env);

    const capturedFilter = capturedFilters.find(f => typeof f.address === "string");
    // 1. Mandatory topic0 filter sent in eth_getLogs (never undefined!)
    expect(capturedFilter?.topics).toEqual([DEFAULT_ACTION_EXECUTED_TOPIC]);
    // 2. Confirmed head strictly trails min(10000, 9998) by 15 blocks -> 9983 (0x26ff), NEVER tip 10000
    expect(capturedFilter?.toBlock).toBe(`0x${(9998 - 15).toString(16)}`);
    expect(report?.status).toBe("synced");
    expect(report?.committed).toBe(true);
    expect(report?.toBlock).toBe(9983);
    expect(report?.addedNullifiers).toBe(2);

    // 3. Wrong-topic log was filtered out (NF_POISON NOT ingested)
    const snapRes = await app.fetch(new Request("https://worker.invalid/nullifiers"), env);
    const snap = (await snapRes.json()) as { count: number; nullifiers: string[]; toBlock: number; secondaryRpcVerified: boolean };
    expect(snap.count).toBe(2);
    expect(snap.nullifiers).toEqual([NF_A, NF_B]);
    expect(snap.nullifiers).not.toContain(NF_POISON);
    expect(snap.toBlock).toBe(9983);
    expect(snap.secondaryRpcVerified).toBe(true);
  });

  it("SHB-H03 original counterexample: fails closed on 500-block RPC divergence (NEVER calls eth_getLogs or writes KV)", async () => {
    const kv = new MemoryKV();
    await mergeNullifiers(kv, [NF_C], { toBlock: 5000 });
    let getLogsCalled = false;

    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (body.method === "eth_blockNumber") {
        // primary = 10000, secondary = 9500 (500-block divergence > 20)
        const block = url.includes("primary") ? "0x2710" : "0x251c";
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: block }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        getLogsCalled = true;
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ topics: [DEFAULT_ACTION_EXECUTED_TOPIC], data: encodeActionExecutedData([NF_POISON]) }] }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const report = await syncNullifiersFromRpc({
      kv,
      primaryRpcUrl: "https://primary.rpc.invalid",
      secondaryRpcUrl: "https://secondary.rpc.invalid",
      maxDivergenceBlocks: 20,
      fetchFn: mockFetch,
    });
    expect(report.status).toBe("degraded");
    expect(report.committed).toBe(false);
    expect(report.secondaryRpcVerified).toBe(false);
    expect(report.divergenceBlocks).toBe(500);
    expect(getLogsCalled).toBe(false);

    // KV state MUST remain untouched (still block 5000, only NF_C, no NF_POISON)
    const app = createWorkerApp();
    const snap = (await (await app.fetch(new Request("https://worker.invalid/nullifiers"), makeEnv(kv))).json()) as {
      nullifiers: string[];
      toBlock: number;
    };
    expect(snap.toBlock).toBe(5000);
    expect(snap.nullifiers).toEqual([NF_C]);
  });

  it("SHB-H03 variant: fails closed when secondary RPC is unreachable or missing, and rejects invalid topic0", async () => {
    const kv = new MemoryKV();
    const unreachableFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (url.includes("secondary")) throw new TypeError("secondary rpc down");
      if (body.method === "eth_blockNumber") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x2710" }), { status: 200 });
      }
      throw new Error("eth_getLogs should not be reached when secondary is down");
    };

    const rDown = await syncNullifiersFromRpc({
      kv,
      primaryRpcUrl: "https://primary.rpc.invalid",
      secondaryRpcUrl: "https://secondary.rpc.invalid",
      fetchFn: unreachableFetch,
    });
    expect(rDown.status).toBe("degraded");
    expect(rDown.committed).toBe(false);

    const rNoSec = await syncNullifiersFromRpc({
      kv,
      primaryRpcUrl: "https://primary.rpc.invalid",
      fetchFn: unreachableFetch,
    });
    expect(rNoSec.status).toBe("degraded");
    expect(rNoSec.committed).toBe(false);

    await expect(
      syncNullifiersFromRpc({
        kv,
        primaryRpcUrl: "https://primary.rpc.invalid",
        secondaryRpcUrl: "https://secondary.rpc.invalid",
        actionExecutedTopic: "not-a-topic",
        fetchFn: unreachableFetch,
      }),
    ).rejects.toThrow(RangeError);
  });
});

describe("end-to-end integration with @anomapay/core: Worker stays blind to amounts & greeting", () => {
  beforeAll(async () => {
    await initSdkNode();
  });

  it("stores uniform 16,412 B encrypted @anomapay/core manifest with zero plaintext leakage and round-trips cleanly", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const app = createWorkerApp();

    const sender = createUserKeyringFromIkm(new Uint8Array(32).fill(7), "anoma-pay:keyring-seed");
    const feeKr = createUserKeyringFromIkm(new Uint8Array(32).fill(8), "anoma-pay:keyring-seed");
    const logicRef = "22".repeat(32);
    const forwarder = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607" as const;
    const usdt = "0x55d398326f99059fF775485246999027B3197955" as const;
    const pa = "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b" as const;
    const chain: SupportedChainConfig = {
      chainId: 56, enabled: true, testnet: false, protocolAdapterAddress: pa, transferLogicVerifyingKey: logicRef,
      forwarderAddress: forwarder, percentageFee: 0, baseFee: 0, resourceFee: 0, genericCallForwarderAddress: forwarder,
      genericCallLogicVerifyingKey: logicRef, network: "bsc", tokens: [], feePublicKeys: extractUserPublicKeys(feeKr),
    };
    const token: TokenRegistry = { address: usdt, decimals: 18, name: "USDT", symbol: "USDT", network: "bsc", feeEnabled: true };
    const senderPub = extractUserPublicKeys(sender);
    const senderEnc = Resource.create(
      Digest.fromHex(logicRef),
      calculateLabelRef(forwarder, usdt),
      10_000n,
      calculateValueRefFromAuth(
        new AuthorityVerifyingKey(senderPub.authorityPublicKey),
        `0x${Array.from(senderPub.encryptionPublicKey, b => b.toString(16).padStart(2, "0")).join("")}`,
      ),
      false,
      Digest.fromBytes(randomBytes()),
      new NullifierKey(sender.nullifierKeyPair.nk).commit(),
    ).encode();
    const senderRes: AppResource = { ...senderEnc, chainId: 56, network: "bsc", erc20TokenAddress: usdt, forwarder };

    const S = randomSeed();
    const builder = await TransferBuilder.init(logicRef);
    const built = buildCreateParameters({
      builder, chain, token, sender, senderResources: [senderRes], S, amounts: [3000n, 4000n], feeAmount: 100n, pad: true,
    });
    const secretGreeting = "Gong Xi Fa Cai — Secret Payroll Bonus 7000";
    const body: ManifestBody = {
      v: 1, chainId: 56, pa, forwarder, logicRef: `0x${logicRef}`, token: usdt, decimals: 18, N: 2, mode: "random",
      total: "7000", amounts: ["3000", "4000"], shares: built.shares, createTx: `0x${"ab".repeat(32)}`,
      createdAt: 1_800_000_000, expiresAt: 1_800_086_400, message: secretGreeting,
    };
    const signed = signManifest(body, sender.authorityKeyPair.privateKey);
    const blob = encodeManifest(signed, manifestKey(S), undefined, UNIFORM_MANIFEST_TIER);
    expect(blob.byteLength).toBe(16_412);
    const id = manifestId(S);
    const uploadAuth = await signManifestUpload(id, blob);

    const putRes = await app.fetch(
      new Request(`https://worker.invalid/m/${id}`, {
        method: "PUT",
        headers: { [HEADER_UPLOAD_PUBKEY]: uploadAuth.publicKey, [HEADER_UPLOAD_SIG]: uploadAuth.signature },
        body: new Uint8Array(blob),
      }),
      env,
    );
    expect(putRes.status).toBe(201);

    const dump = JSON.stringify(kv.rawDump());
    expect(dump).not.toContain("Gong Xi Fa Cai");
    expect(dump).not.toContain("7000");
    expect(dump).not.toContain(signed.senderSig.publicKey);

    const getRes = await app.fetch(new Request(`https://worker.invalid/m/${id}`), env);
    expect(getRes.status).toBe(200);
    const fetchedBlob = new Uint8Array(await getRes.arrayBuffer());
    const opened = openManifest(fetchedBlob, manifestKey(S));
    expect(opened.body.message).toBe(secretGreeting);
    expect(opened.body.amounts).toEqual(["3000", "4000"]);
  });
});

describe("shhongbao worker v3 A2: address-free GET /anonymity-stats histogram", () => {
  const padUint = (n: bigint): string => `0x${n.toString(16).padStart(64, "0")}`;
  const USER_A = "0x1111111111111111111111111111111111111111";
  const USER_B = "0x2222222222222222222222222222222222222222";
  const padAddr = (a: string): string => `0x${a.slice(2).toLowerCase().padStart(64, "0")}`;

  it("aggregates live Forwarder wrap/unwrap amounts into standard buckets, caches 60s, and strips all user addresses", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    let getLogsCalls = 0;

    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
      if (body.method === "eth_blockNumber") {
        const block = url.includes("primary") ? "0x2710" : "0x270f"; // 10000 vs 9999
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: block }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        getLogsCalls++;
        const filter = body.params[0] as { topics: (string | null)[] };
        const isWrap = filter.topics[2] !== null;
        const logs = isWrap
          ? [
              // 3 wraps of 5.00 USDT (including one with +0.05 uniform buffer), 1 unique wrap of 3.33 USDT
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_A), padAddr(DEFAULT_FORWARDER)], data: padUint(5n * 10n ** 18n), transactionHash: "0x" + "aa".repeat(32) },
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_B), padAddr(DEFAULT_FORWARDER)], data: padUint(5n * 10n ** 18n + 50_000_000_000_000_000n), transactionHash: "0x" + "bb".repeat(32) },
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_A), padAddr(DEFAULT_FORWARDER)], data: padUint(1n * 10n ** 18n), transactionHash: "0x" + "cc".repeat(32) },
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_B), padAddr(DEFAULT_FORWARDER)], data: padUint(3_330_000_000_000_000_000n), transactionHash: "0x" + "dd".repeat(32) },
            ]
          : [
              // 2 unwraps of 5.00 USDT
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(DEFAULT_FORWARDER), padAddr(USER_B)], data: padUint(5n * 10n ** 18n), transactionHash: "0x" + "ee".repeat(32) },
              { topics: [ERC20_TRANSFER_TOPIC, padAddr(DEFAULT_FORWARDER), padAddr(USER_A)], data: padUint(5n * 10n ** 18n), transactionHash: "0x" + "ff".repeat(32) },
            ];
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: logs }), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    };

    let clock = 1_800_001_000;
    const app = createWorkerApp({ fetchFn: mockFetch, now: () => clock });

    // Query with a decoy ?address= parameter — MUST be ignored and never echoed
    const res1 = await app.fetch(new Request(`https://worker.invalid/anonymity-stats?address=${USER_A}`), env);
    expect(res1.status).toBe(200);
    expect(res1.headers.get("cache-control")).toBe(ANONYMITY_CACHE_CONTROL);
    expect(res1.headers.get("x-shhongbao-address-free")).toBe("true");
    expect(res1.headers.get("x-shhongbao-source")).toBe("live-rpc");

    const text1 = await res1.text();
    // Privacy invariant: zero user addresses or tx hashes in response or KV dump!
    expect(text1.toLowerCase()).not.toContain(USER_A.toLowerCase());
    expect(text1.toLowerCase()).not.toContain(USER_B.toLowerCase());
    expect(text1.toLowerCase()).not.toContain("aa".repeat(32));
    expect(JSON.stringify(kv.rawDump()).toLowerCase()).not.toContain(USER_A.toLowerCase());

    const body1 = JSON.parse(text1) as {
      source: string;
      degraded: boolean;
      addressFree: boolean;
      totalWraps: number;
      totalUnwraps: number;
      nonStandardEvents: number;
      mostCrowdedBucket: string;
      mostCrowdedK: number;
      buckets: { bucket: string; wrapCount: number; unwrapCount: number; k: number }[];
    };
    expect(body1.source).toBe("live-rpc");
    expect(body1.degraded).toBe(false);
    expect(body1.addressFree).toBe(true);
    expect(body1.totalWraps).toBe(4);
    expect(body1.totalUnwraps).toBe(2);
    expect(body1.nonStandardEvents).toBe(1);
    expect(body1.mostCrowdedBucket).toBe("5.00");
    expect(body1.mostCrowdedK).toBe(4);
    expect(getLogsCalls).toBe(2);

    // Within 60s cache window -> zero extra RPC calls
    clock += 30;
    const res2 = await app.fetch(new Request("https://worker.invalid/anonymity-stats"), env);
    expect(res2.status).toBe(200);
    expect(getLogsCalls).toBe(2);
  });

  it("H3 regression: fails closed with zero fabricated counts on dual-RPC divergence without throwing", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const divergedFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (body.method === "eth_blockNumber") {
        // 500 blocks apart -> must fail closed
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: url.includes("primary") ? "0x2710" : "0x251c" }), { status: 200 });
      }
      throw new Error("eth_getLogs must not be called on diverged RPC tips");
    };

    const app = createWorkerApp({ fetchFn: divergedFetch, now: () => 1_800_002_000 });
    const res = await app.fetch(new Request("https://worker.invalid/anonymity-stats"), env);
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      source: string;
      degraded: boolean;
      addressFree: boolean;
      totalEvents: number;
      mostCrowdedBucket: string | null;
      mostCrowdedK: number;
      buckets: { k: number }[];
    };
    expect(json.source).toBe("unavailable");
    expect(json.degraded).toBe(true);
    expect(json.addressFree).toBe(true);
    expect(json.totalEvents).toBe(0);
    expect(json.mostCrowdedBucket).toBeNull();
    expect(json.mostCrowdedK).toBe(0);
    expect(json.buckets.every(b => b.k === 0)).toBe(true);
  });

  it("v6 continuous cursor merge: combines verified 12/31 BSC Forwarder history (274 txs) with gap-free multi-chunk live cursor across 2,500+ blocks and computes real gapBlocks", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const seenRanges: Array<[number, number]> = [];

    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
      if (body.method === "eth_blockNumber") {
        // 2,500 blocks above baseline (142,464,710) -> chainHead = 142,467,225, confirmedHead = 142,467,210 (3 chunks!)
        const block = url.includes("primary") ? `0x${(142_467_225).toString(16)}` : `0x${(142_467_225).toString(16)}`;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: block }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        const filter = body.params[0] as { fromBlock: string; toBlock: string; topics: (string | null)[] };
        const fb = Number(BigInt(filter.fromBlock));
        const tb = Number(BigInt(filter.toBlock));
        const isWrap = filter.topics[2] !== null;
        if (isWrap) seenRanges.push([fb, tb]);
        // Only emit events in the first chunk so we verify zero double-counting across chunks
        if (fb === 142_464_711) {
          const logs = isWrap
            ? [{ topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_A), padAddr(DEFAULT_FORWARDER)], data: padUint(1n * 10n ** 18n) }]
            : [{ topics: [ERC20_TRANSFER_TOPIC, padAddr(DEFAULT_FORWARDER), padAddr(USER_B)], data: padUint(985_000_000_000_000_000n) }];
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: logs }), { status: 200 });
        }
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [] }), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    };

    const app = createWorkerApp({ fetchFn: mockFetch, now: () => 1_800_003_000 });
    const res = await app.fetch(new Request("https://worker.invalid/anonymity-stats"), env);
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      source: string;
      degraded: boolean;
      metricLabel: string;
      includesProjectTxCount: number;
      chainHead: number;
      gapBlocks: number;
      fromBlock: number;
      toBlock: number;
      historicalBaselineToBlock: number;
      liveDeltaFromBlock: number;
      liveDeltaEvents: number;
      totalEvents: number;
      mostCrowdedBucket: string;
      mostCrowdedK: number;
      uniqueUnwrapK1Pct: number;
    };
    expect(json.source).toBe("live-rpc");
    expect(json.degraded).toBe(false);
    expect(json.metricLabel).toBe("Same-Denomination Public Transfers");
    expect(json.includesProjectTxCount).toBe(4);
    // Verify post-Wave-C2 blocks (>= 142,533,328) include all 6 cumulative project USDT transfers (4 baseline + 2 Wave C2 wraps)
    const { projectTxCountThroughBlock } = await import("../src/anonymity.js");
    expect(projectTxCountThroughBlock(142_464_710)).toBe(4);
    expect(projectTxCountThroughBlock(142_532_916)).toBe(5);
    expect(projectTxCountThroughBlock(142_533_328)).toBe(6);
    expect(projectTxCountThroughBlock(143_000_000)).toBe(6);
    expect(json.chainHead).toBe(142_467_225);
    // Real measured lag behind chainHead (15-block BSC confirmation lag; NEVER hardcoded 0!)
    expect(json.gapBlocks).toBe(15);
    expect(json.fromBlock).toBe(134_526_724);
    expect(json.historicalBaselineToBlock).toBe(142_464_710);
    expect(json.liveDeltaFromBlock).toBe(142_464_711); // Strictly baseline + 1 (zero gap, zero double-counting)
    expect(json.toBlock).toBe(142_467_210);
    // Verify consecutive gap-free chunks: [142464711..142465710], [142465711..142466710], [142466711..142467210]
    expect(seenRanges).toEqual([
      [142_464_711, 142_465_710],
      [142_465_711, 142_466_710],
      [142_466_711, 142_467_210],
    ]);
    expect(json.liveDeltaEvents).toBe(2);
    expect(json.totalEvents).toBe(274 + 2);
    expect(json.mostCrowdedBucket).toBe("1.00");
    expect(json.mostCrowdedK).toBe(50 + 2);
    expect(json.uniqueUnwrapK1Pct).toBe(45.9);
  });

  it("v6 persistent nullifiers: seeds all 1,568 verified historical BSC nullifiers (incl. 12/19 claimed shares) and survives cold restarts", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const mockFetch = async (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string };
      if (body.method === "eth_blockNumber") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x${(142_464_825).toString(16)}` }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [] }), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    };

    const app1 = createWorkerApp({ fetchFn: mockFetch, now: () => 1_800_005_000 });
    const rep = await app1.scheduled({}, env);
    expect(rep?.status).toBe("synced");
    expect(rep?.totalNullifiers).toBe(1568);
    expect(rep?.gapBlocks).toBe(15);

    // Cold-start a brand-new Worker instance sharing only persistent KV/DO storage
    const app2 = createWorkerApp({ fetchFn: mockFetch, now: () => 1_800_090_000 });
    const snapRes = await app2.fetch(new Request("https://worker.invalid/nullifiers"), env);
    const snap = (await snapRes.json()) as { count: number; nullifiers: string[]; toBlock: number };
    expect(snap.count).toBe(1568);
    expect(snap.toBlock).toBe(142_464_810);
    // Verify all 3 claimed/reclaimed shares from 2026-12-19 mainnet run are permanently marked spent!
    expect(snap.nullifiers).toContain("4ba02520c7fe9157a8ca6bd9ab2f719d6160d59653bc5143589bf5f6adb488ee"); // Share #0 unwrap
    expect(snap.nullifiers).toContain("acfad68361804f933ee183762a3d8704769238950bfc4e191e177d222803c909"); // Share #1 shielded
    expect(snap.nullifiers).toContain("36b284c3adf7490af102d4ed174c5cbd36abb27a2962a209ae6343c15bc9da6e"); // Share #2 reclaim
  });

  it("falls back to secondary RPC for eth_getLogs when primary rate-limits after dual-RPC tip agreement", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    let secondaryLogsCalls = 0;

    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
      if (body.method === "eth_blockNumber") {
        const block = `0x${(142_464_825).toString(16)}`;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: block }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        if (url.includes("primary")) {
          return new Response("rate limited", { status: 429 });
        }
        secondaryLogsCalls++;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [] }), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    };

    const app = createWorkerApp({ fetchFn: mockFetch, now: () => 1_800_004_000 });
    const res = await app.fetch(new Request("https://worker.invalid/anonymity-stats"), env);
    expect(res.status).toBe(200);
    const json = (await res.json()) as { source: string; degraded: boolean; totalEvents: number; gapBlocks: number };
    expect(json.source).toBe("live-rpc");
    expect(json.degraded).toBe(false);
    expect(json.totalEvents).toBe(274);
    expect(json.gapBlocks).toBe(15);
    expect(secondaryLogsCalls).toBe(2);
  });

  it("P0-5 regression: persists EVERY completed chunk immediately even when a later chunk fails, and reports real non-zero gapBlocks", async () => {
    const kv = new MemoryKV();
    const chainHead = 142_467_725; // 3,000 blocks above baseline 142,464,710 -> 3 chunks (1000 each)

    const partialFailFetch = async (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
      if (body.method === "eth_blockNumber") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x${chainHead.toString(16)}` }), { status: 200 });
      }
      if (body.method === "eth_getLogs") {
        const filter = body.params[0] as { address: unknown; fromBlock: string; topics: (string | null)[] };
        const fb = Number(BigInt(filter.fromBlock));
        // Chunk 1 (142464711..142465710) succeeds; Chunk 2 (142465711..) fails with 429 across all RPCs!
        if (fb >= 142_465_711) {
          return new Response("rate limited", { status: 429 });
        }
        if (typeof filter.address === "string") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: [{ topics: [DEFAULT_ACTION_EXECUTED_TOPIC], data: encodeActionExecutedData([NF_A]) }],
            }),
            { status: 200 },
          );
        }
        const isWrap = filter.topics[2] !== null;
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: isWrap
              ? [{ topics: [ERC20_TRANSFER_TOPIC, padAddr(USER_A), padAddr(DEFAULT_FORWARDER)], data: padUint(1n * 10n ** 18n) }]
              : [],
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    };

    // 1. Nullifier sync: chunk 1 MUST be persisted despite chunk 2 failing!
    const nfRep = await syncNullifiersFromRpc({
      kv,
      primaryRpcUrl: "https://primary.rpc.invalid",
      secondaryRpcUrl: "https://secondary.rpc.invalid",
      fetchFn: partialFailFetch,
      now: () => 1_800_006_000,
    });
    expect(nfRep.status).toBe("degraded");
    expect(nfRep.committed).toBe(true);
    expect(nfRep.chunksPersisted).toBe(1);
    expect(nfRep.toBlock).toBe(142_465_710);
    expect(nfRep.gapBlocks).toBe(chainHead - 142_465_710); // 2,015 blocks behind, NOT 0!
    expect(nfRep.totalNullifiers).toBe(1569);

    // 2. Anonymity sync: chunk 1 cursor MUST be persisted despite chunk 2 failing, with real gapBlocks!
    const anonRep = await syncForwarderAnonymityStats({
      kv,
      primaryRpcUrl: "https://primary.rpc.invalid",
      secondaryRpcUrl: "https://secondary.rpc.invalid",
      fetchFn: partialFailFetch,
      now: () => 1_800_006_000,
    });
    expect(anonRep.degraded).toBe(true);
    expect(anonRep.source).toBe("unavailable");
    expect(anonRep.toBlock).toBe(142_465_710);
    expect(anonRep.chainHead).toBe(chainHead);
    expect(anonRep.gapBlocks).toBe(chainHead - 142_465_710); // Real measured lag (2,015), NEVER 0!
    expect(anonRep.totalEvents).toBe(275); // 274 baseline + 1 persisted from chunk 1!
  });
});

describe("ShhongbaoStateDO SQLite Durable Object unit tests (P1-6)", () => {
  function makeMockSql() {
    const rows = new Map<string, { v: string; expires_at: number | null }>();
    return {
      rows,
      exec(query: string, ...bindings: unknown[]) {
        const q = query.trim();
        if (q.startsWith("CREATE TABLE")) return { toArray: () => [] };
        if (q.startsWith("SELECT v, expires_at FROM kv_store WHERE k = ?")) {
          const k = String(bindings[0]);
          const r = rows.get(k);
          return { toArray: () => (r ? [{ v: r.v, expires_at: r.expires_at }] : []) };
        }
        if (q.startsWith("SELECT 1 AS present FROM kv_store WHERE k = ?")) {
          const k = String(bindings[0]);
          return { toArray: () => (rows.has(k) ? [{ present: 1 }] : []) };
        }
        if (q.startsWith("DELETE FROM kv_store WHERE k = ? AND expires_at")) {
          const k = String(bindings[0]);
          const now = Number(bindings[1]);
          const r = rows.get(k);
          if (r && r.expires_at !== null && r.expires_at > 0 && r.expires_at <= now) rows.delete(k);
          return { toArray: () => [] };
        }
        if (q.startsWith("DELETE FROM kv_store WHERE k = ?")) {
          rows.delete(String(bindings[0]));
          return { toArray: () => [] };
        }
        if (q.startsWith("INSERT OR IGNORE INTO kv_store")) {
          const [k, v, exp] = bindings as [string, string, number | null];
          if (!rows.has(k)) rows.set(k, { v, expires_at: exp });
          return { toArray: () => [] };
        }
        if (q.startsWith("INSERT OR REPLACE INTO kv_store")) {
          const [k, v, exp] = bindings as [string, string, number | null];
          rows.set(k, { v, expires_at: exp });
          return { toArray: () => [] };
        }
        throw new Error(`Unsupported mock SQL: ${q}`);
      },
    };
  }

  it("persists values via SQLite storage, rejects missing keys/bad methods, expires TTL entries, and enforces atomic nx=1 write-once", async () => {
    const sql = makeMockSql();
    const doInstance = new ShhongbaoStateDO({ storage: { sql } });

    // Missing key -> 400; unsupported DELETE -> 405; missing value -> 404
    expect((await doInstance.fetch(new Request("https://do.internal/kv"))).status).toBe(400);
    expect((await doInstance.fetch(new Request("https://do.internal/kv?k=foo", { method: "DELETE" }))).status).toBe(405);
    expect((await doInstance.fetch(new Request("https://do.internal/kv?k=missing"))).status).toBe(404);

    // Adapter round-trip PUT & GET
    const adapter = createDurableKvAdapter({
      idFromName: name => name,
      get: () => ({ fetch: req => doInstance.fetch(req) }),
    });
    await adapter.put("cursor:v2", JSON.stringify({ toBlock: 142_465_000 }));
    expect(await adapter.get("cursor:v2")).toBe(JSON.stringify({ toBlock: 142_465_000 }));

    // Expired entry is deleted on read and returns null (404)
    sql.rows.set("expired:key", { v: "old", expires_at: 1000 });
    expect(await adapter.get("expired:key")).toBeNull();
    expect(sql.rows.has("expired:key")).toBe(false);

    // Atomic nx=1 write-once rejects second write with 409
    const first = await doInstance.fetch(new Request("https://do.internal/kv?k=once&nx=1", { method: "PUT", body: "v1" }));
    expect(first.status).toBe(200);
    const second = await doInstance.fetch(new Request("https://do.internal/kv?k=once&nx=1", { method: "PUT", body: "v2" }));
    expect(second.status).toBe(409);
    expect(await adapter.get("once")).toBe("v1");
  });
});
