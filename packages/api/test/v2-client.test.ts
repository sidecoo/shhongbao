import { describe, expect, it } from "vitest";
import {
  ApiPathsV2,
  ApiResponseError,
  INDEXER_DISCOVERY_HEADER,
  IndexerClient,
  LIVE_GALILEO_INDEXER_URL,
  TransferBackendClient,
  WIRE_FORMAT_CONFIRMED,
  readLiveResult,
  type FetchLike,
} from "../src/index.js";
import type { Parameters } from "@anomaorg/anoma-app-sdk";

const ok = (v: unknown): Response => new Response(JSON.stringify(v), { status: 200 });
const fakeParams = (): Parameters => ({
  resources: [
    { created: { resource: { isEphemeral: false, quantity: 7n, logicRef: "AA==", labelRef: "BB==", valueRef: "CC==", nonce: "DD==", randSeed: "EE==", nkCommitment: "FF==" }, witnessData: { TokenTransferPersistent: { receiverDiscoveryPublicKey: "k1", receiverEncryptionPublicKey: "k2" } } } },
  ],
} as unknown as Parameters);

describe("AnomaPay v2 API client", () => {
  it("marks wire format as confirmed on BSC mainnet", () => {
    expect(WIRE_FORMAT_CONFIRMED).toBe(true);
  });

  it("routes v2 requests without /api/v1 prefix", async () => {
    const seen: string[] = [];
    const f: FetchLike = async (url, init = {}) => {
      seen.push(`${init.method ?? "GET"} ${url}`);
      return ok({ requestId: "req-1", status: "completed", transactionHash: "0x" + "ab".repeat(32) });
    };
    const c = new TransferBackendClient({ baseUrl: "https://pay.v2.prod.heliax.app", fetch: f, apiVersion: "v2" });
    await c.configuration();
    await c.estimateFee("bsc", { feeToken: "0x55d3", transaction: fakeParams() });
    await c.transfer("bsc", fakeParams());
    await c.transactionResult("req-1");
    expect(seen).toEqual([
      `GET https://pay.v2.prod.heliax.app${ApiPathsV2.configuration()}`,
      `POST https://pay.v2.prod.heliax.app${ApiPathsV2.estimateFee("bsc")}`,
      `POST https://pay.v2.prod.heliax.app${ApiPathsV2.sendTransaction("bsc")}`,
      `GET https://pay.v2.prod.heliax.app${ApiPathsV2.transactionResult("req-1")}`,
    ]);
  });

  it("readLiveResult treats only completed and failed as terminal", () => {
    expect(readLiveResult({ status: "completed", transactionHash: "0x" + "AB".repeat(32) })).toEqual({
      state: "completed",
      txHash: "0x" + "ab".repeat(32),
    });
    expect(readLiveResult({ status: "failed", error: "address screening rejected" })).toEqual({
      state: "failed",
      error: "address screening rejected",
    });
    expect(readLiveResult({ status: "proofGeneration" })).toEqual({ state: "pending", status: "proofGeneration" });
    expect(readLiveResult({ status: "retryingProver", error: "transient" })).toEqual({
      state: "pending",
      status: "retryingProver",
    });
  });

  it("waitForLiveCompletion tolerates transient/unknown statuses until completed", async () => {
    const seq = [
      { status: "pending" },
      { status: "proverRetry", error: "transient" },
      { status: "broadcast" },
      { status: "completed", transactionHash: "0x" + "12".repeat(32) },
    ];
    let i = 0;
    const c = new TransferBackendClient({
      baseUrl: "https://pay.v2.prod.heliax.app",
      apiVersion: "v2",
      fetch: async () => ok(seq[i++]),
    });
    const statuses: string[] = [];
    const out = await c.waitForLiveCompletion("req-live", { intervalMs: 1, onStatus: s => statuses.push(s) });
    expect(out.state).toBe("completed");
    if (out.state === "completed") expect(out.txHash).toBe("0x" + "12".repeat(32));
    expect(statuses).toEqual(["pending", "proverRetry", "broadcast", "completed"]);
  });
});

describe("Galileo v2 IndexerClient (aligned with anoma/anoma-app-sdk#90)", () => {
  const PUB = "02" + "11".repeat(32);
  const SEC = "ab".repeat(32);

  it("auto-registers via POST /add_key on 401 and retries GET /tags with x-discovery-key header", async () => {
    const calls: { method: string; url: string; headerKey?: string; body?: string }[] = [];
    let registered = false;
    const f: FetchLike = async (url, init = {}) => {
      const method = init.method ?? "GET";
      const headers = (init.headers ?? {}) as Record<string, string>;
      calls.push({
        method,
        url,
        headerKey: headers[INDEXER_DISCOVERY_HEADER],
        body: typeof init.body === "string" ? init.body : undefined,
      });
      if (method === "GET" && url.endsWith("/tags")) {
        if (!registered) return new Response(JSON.stringify({ error: "unauthorized key" }), { status: 401 });
        return ok({
          resources: [{ chain: 56, contract: "96F77C57A9FD3C3BD9FA249DED3D81335BFD053B", resources: [] }],
        });
      }
      if (method === "POST" && url.endsWith("/add_key")) {
        registered = true;
        return ok({ status: "ok" });
      }
      return new Response("{}", { status: 404 });
    };

    const client = new IndexerClient({ baseUrl: LIVE_GALILEO_INDEXER_URL, fetch: f });
    const res = await client.ensureAndFetchResources({ public_key: PUB, secret_key: SEC });

    expect(res.resources).toHaveLength(1);
    expect(calls.map(c => `${c.method} ${c.url.replace(LIVE_GALILEO_INDEXER_URL, "")}`)).toEqual([
      "GET /tags",
      "POST /add_key",
      "GET /tags",
    ]);
    expect(calls[0]?.headerKey).toBe(SEC);
    expect(calls[2]?.headerKey).toBe(SEC);
    expect(JSON.parse(calls[1]?.body ?? "{}")).toEqual({ public_key: PUB, secret_key: SEC });
  });

  it("does not loop infinitely when retry after POST /add_key still returns 401, and does not register on 500", async () => {
    let attempts = 0;
    const always401: FetchLike = async (url, init = {}) => {
      attempts++;
      if ((init.method ?? "GET") === "POST" && url.endsWith("/add_key")) return ok({ status: "ok" });
      return new Response(JSON.stringify({ error: `still unauthorized ${SEC}` }), { status: 401 });
    };
    const c1 = new IndexerClient({ baseUrl: LIVE_GALILEO_INDEXER_URL, fetch: always401 });
    const err1 = await c1.ensureAndFetchResources({ public_key: PUB, secret_key: SEC }).catch(e => e);
    expect(err1).toBeInstanceOf(ApiResponseError);
    expect(attempts).toBe(3); // GET(401) -> POST /add_key -> GET(401) -> throw
    expect(JSON.stringify(err1)).not.toContain(SEC);

    let postCalled = false;
    const server500: FetchLike = async (_url, init = {}) => {
      if ((init.method ?? "GET") === "POST") postCalled = true;
      return new Response(JSON.stringify({ error: "boom" }), { status: 500 });
    };
    const c2 = new IndexerClient({ baseUrl: LIVE_GALILEO_INDEXER_URL, fetch: server500 });
    await expect(c2.ensureAndFetchResources({ public_key: PUB, secret_key: SEC })).rejects.toBeInstanceOf(ApiResponseError);
    expect(postCalled).toBe(false);
  });

  it("rejects CR/LF control characters in discoveryPrivateKey before sending header", async () => {
    let called = false;
    const c = new IndexerClient({
      baseUrl: LIVE_GALILEO_INDEXER_URL,
      fetch: async () => {
        called = true;
        return ok({});
      },
    });
    await expect(c.resources(`${SEC}\r\nX-Injected: 1`)).rejects.toThrow(RangeError);
    expect(called).toBe(false);
  });
});
