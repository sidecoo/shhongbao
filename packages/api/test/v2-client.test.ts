import { describe, expect, it } from "vitest";
import {
  ApiPathsV2,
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
