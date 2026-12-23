import { describe, expect, it } from "vitest";
import {
  ApiNetworkError, ApiResponseError, IndexerClient, TransferBackendClient, deserializeParameters, isTerminal, normalizeStatus, serializeParameters,
  type FetchLike,
} from "../src/index.js";
import type { Parameters } from "@anomaorg/anoma-app-sdk";

interface Seen { url: string; init: RequestInit }
function recorder(reply: (url: string, init: RequestInit) => Response | Promise<Response>): { f: FetchLike; seen: Seen[] } {
  const seen: Seen[] = [];
  return { seen, f: async (url, init = {}) => { seen.push({ url, init }); return reply(url, init); } };
}
const ok = (v: unknown): Response => new Response(JSON.stringify(v), { status: 200 });

/** Shape-only fake of SDK 2.0 Parameters (no wasm needed here). test only */
const fakeParams = (): Parameters => ({
  resources: [
    { created: { resource: { isEphemeral: false, quantity: 7n, logicRef: "AA==", labelRef: "BB==", valueRef: "CC==", nonce: "DD==", randSeed: "EE==", nkCommitment: "FF==" }, witnessData: { TokenTransferPersistent: { receiverDiscoveryPublicKey: "k1", receiverEncryptionPublicKey: "k2" } } } },
    { consumed: { resource: { isEphemeral: false, quantity: 9n, logicRef: "AA==", labelRef: "BB==", valueRef: "CC==", nonce: "DD==", randSeed: "EE==", nkCommitment: "FF==" }, nullifierKey: "nk", witnessData: { TokenTransferPersistent: { senderAuthorizationVerifyingKey: "a", senderAuthorizationSignature: "s", senderEncryptionPublicKey: "e" } } } },
    { created: { resource: { isEphemeral: true, quantity: 2n, logicRef: "AA==", labelRef: "BB==", valueRef: "CC==", nonce: "D2==", randSeed: "EE==", nkCommitment: "FF==" }, witnessData: { TokenTransferEphemeralUnwrap: { tokenContractAddress: "0x1", receiverWalletAddress: "0x2" } } } },
  ],
} as unknown as Parameters);

describe("serialize", () => {
  it("keeps the order, snake_cases resource fields only, bigint -> decimal string", () => {
    const w = serializeParameters(fakeParams());
    expect(w.resources.map(r => ("created" in r ? "created" : "consumed"))).toEqual(["created", "consumed", "created"]);
    const first = (w.resources[0] as { created: { resource: Record<string, unknown>; witnessData: Record<string, unknown> } }).created;
    expect(Object.keys(first.resource).sort()).toEqual(["is_ephemeral", "label_ref", "logic_ref", "nk_commitment", "nonce", "quantity", "rand_seed", "value_ref"]);
    expect(first.resource.quantity).toBe("7");
    expect(Object.keys(first.witnessData)).toEqual(["TokenTransferPersistent"]);
    expect(JSON.stringify(w)).not.toContain("consumedResources");
  });
  it("round-trips back to the SDK shape (quantity bigint)", () => {
    const p = fakeParams();
    expect(deserializeParameters(JSON.parse(JSON.stringify(serializeParameters(p))))).toEqual(p);
  });
  it("rejects malformed bodies", () => {
    for (const bad of [null, {}, { resources: [{}] }, { resources: [{ consumed: {}, created: {} }] }, { resources: [{ created: { resource: null } }] }]) {
      expect(() => deserializeParameters(bad)).toThrow(TypeError);
    }
  });
  it("refuses raw bytes", () => {
    const p = fakeParams();
    (p.resources[0] as unknown as { created: { witnessData: unknown } }).created.witnessData = { x: new Uint8Array(1) };
    expect(() => serializeParameters(p)).toThrow();
  });
});

describe("status", () => {
  it("normalises both naming sets and refuses unknown names", () => {
    expect(normalizeStatus("proofGeneration")).toBe("Proving");
    expect(normalizeStatus("broadcast")).toBe("Proven");
    expect(normalizeStatus("pending")).toBe("Queued");
    expect(normalizeStatus("failed")).toBe("Failed");
    expect(normalizeStatus("Queued")).toBe("Queued");
    expect(normalizeStatus("whatever")).toBeUndefined();
    expect(isTerminal("completed")).toBe(true);
    expect(isTerminal("Failed")).toBe(true);
    expect(isTerminal("Proven")).toBe(false);
  });
});

describe("TransferBackendClient", () => {
  it("uses the api-v0 paths, sends configured headers, never hard-codes any", async () => {
    const { f, seen } = recorder(() => ok({ requestId: "r1" }));
    const c = new TransferBackendClient({ baseUrl: "http://h/", fetch: f, headers: { authorization: "Bearer test-only" } });
    await c.transfer("bsc", fakeParams());
    await c.estimateFee("bsc", { feeToken: "0xT", transaction: fakeParams() });
    await c.configuration();
    await c.transactionResult("r1");
    expect(seen.map(s => `${s.init.method} ${s.url}`)).toEqual([
      "POST http://h/api/v1/transactions/bsc", "POST http://h/api/v1/transactions/bsc/estimate-fee",
      "GET http://h/api/v1/configuration/all", "GET http://h/api/v1/transactions/r1",
    ]);
    expect((seen[0]?.init.headers as Record<string, string>).authorization).toBe("Bearer test-only");
    const body = JSON.parse(seen[1]?.init.body as string);
    expect(body.feeToken).toBe("0xT");
    expect(body.transaction.resources).toHaveLength(3);
  });
  it("no headers by default", async () => {
    const { f, seen } = recorder(() => ok({}));
    await new TransferBackendClient({ baseUrl: "http://h", fetch: f }).configuration();
    expect(Object.keys(seen[0]?.init.headers as object)).toEqual([]);
  });
  it("non-2xx -> ApiResponseError with status; fetch rejection -> ApiNetworkError", async () => {
    const a = new TransferBackendClient({ baseUrl: "http://h", fetch: async () => new Response("{}", { status: 503 }) });
    await expect(a.transfer("bsc", fakeParams())).rejects.toBeInstanceOf(ApiResponseError);
    const b = new TransferBackendClient({ baseUrl: "http://h", fetch: async () => { throw new TypeError("down"); } });
    await expect(b.transfer("bsc", fakeParams())).rejects.toBeInstanceOf(ApiNetworkError);
  });
  it("transactionStatus rejects a status name it does not know", async () => {
    const c = new TransferBackendClient({ baseUrl: "http://h", fetch: async () => ok({ requestId: "r", status: "weird" }) });
    await expect(c.transactionStatus("r")).rejects.toThrow(/unknown transaction status/);
  });
  it("waitForCompletion polls through statuses, swallows poll errors, and reports timeout without throwing", async () => {
    const seq = ["pending", "BOOM", "proofGeneration", "broadcast", "completed"];
    let i = 0;
    const f: FetchLike = async () => {
      const s = seq[i++] as string;
      if (s === "BOOM") throw new TypeError("blip");
      return ok({ requestId: "r", status: s, transactionHash: s === "completed" ? "0xabc" : null });
    };
    const seen: string[] = [];
    const c = new TransferBackendClient({ baseUrl: "http://h", fetch: f });
    const out = await c.waitForCompletion("r", { intervalMs: 1, onStatus: s => seen.push(s) });
    expect(out.state).toBe("completed");
    expect(seen).toEqual(["Queued", "Proving", "Proven", "completed"]);
    const never = new TransferBackendClient({ baseUrl: "http://h", fetch: async () => ok({ requestId: "r", status: "pending" }) });
    expect((await never.waitForCompletion("r", { intervalMs: 1, timeoutMs: 15 })).state).toBe("timeout");
    const failed = new TransferBackendClient({ baseUrl: "http://h", fetch: async () => ok({ requestId: "r", status: "failed", error: "x" }) });
    expect((await failed.waitForCompletion("r", { intervalMs: 1 })).state).toBe("failed");
  });
});

describe("IndexerClient", () => {
  it("v2 default (PR #90): sends GET /tags with x-discovery-key header instead of URL path", async () => {
    const { f, seen } = recorder(() => ok({ resources: [] }));
    const c = new IndexerClient({ baseUrl: "http://i", fetch: f });
    await c.addKeys({ public_key: "02aa", secret_key: "bb".repeat(32) });
    await c.resources("cc".repeat(32));
    await c.nullifyingTransactions(["n1", "n2"]);
    expect(seen.map(s => `${s.init.method} ${s.url.replace("http://i", "")}`)).toEqual([
      "POST /add_key", "GET /tags", "POST /nullifying-transactions",
    ]);
    expect((seen[1]?.init.headers as Record<string, string>)["x-discovery-key"]).toBe("cc".repeat(32));
    expect(seen[1]?.url).not.toContain("cc".repeat(32));
    expect(JSON.parse(seen[2]?.init.body as string)).toEqual({ nullifiers: ["n1", "n2"] });
  });

  it("v1 backward compatibility: supports legacy GET /tags/:key path mode when apiVersion='v1'", async () => {
    const { f, seen } = recorder(() => ok({}));
    const c = new IndexerClient({ baseUrl: "http://i", fetch: f, apiVersion: "v1" });
    await c.addKeys({ public_key: "02aa", secret_key: "bb".repeat(32) });
    await c.resources("cc".repeat(32));
    await c.nullifyingTransactions(["n1", "n2"]);
    expect(seen.map(s => `${s.init.method} ${s.url.replace("http://i", "")}`)).toEqual([
      "POST /add_key", `GET /tags/${"cc".repeat(32)}`, "POST /nullifying-transactions",
    ]);
    expect(JSON.parse(seen[2]?.init.body as string)).toEqual({ nullifiers: ["n1", "n2"] });
  });
});
