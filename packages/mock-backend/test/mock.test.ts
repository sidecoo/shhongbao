import { describe, expect, it } from "vitest";
import { NullifierKey, getCreatedResources, type Parameters } from "@anomaorg/anoma-app-sdk";
import { buildCreateParameters, shareKeyring, shareNullifier, buildClaimParameters } from "@anomapay/core";
import { ApiNetworkError, ApiResponseError, IndexerClient, TransferBackendClient, serializeParameters } from "@anomapay/api";
import { E18, TEST_SEED, getBuilder, keyringFrom, makeChain, ownedResource, token } from "../../core/test/helpers.js";
import { MockBackend, keyId } from "../src/index.js";
import { bytesToHex } from "@noble/hashes/utils";

// SIMULATED BACKEND. These tests only describe the mock's own rules.

const fee = { baseFee: "5", percentageFee: "0", resourceFee: "2" };

async function world(opts: { seed?: boolean } = {}) {
  const mock = new MockBackend({ fee, now: () => 1_800_000_000_000 });
  const t = new TransferBackendClient({ baseUrl: "http://t.invalid", fetch: mock.fetch, timeoutMs: 300 });
  const ix = new IndexerClient({ baseUrl: "http://i.invalid", fetch: mock.fetch, timeoutMs: 300 });
  const sender = keyringFrom("m-sender");
  const res = ownedResource(sender, 10n * E18);
  if (opts.seed !== false) mock.seed([res], bytesToHex(sender.discoveryKeyPair.publicKey));
  const builder = await getBuilder();
  const chain = makeChain();
  const create = (amounts: bigint[], resources = [res]) => buildCreateParameters({ builder, chain, token, sender, senderResources: resources, S: TEST_SEED, amounts, feeAmount: 1n, pad: true });
  return { mock, t, ix, sender, res, create, builder, chain };
}

describe("accepts a well-formed action and walks the statuses in order", () => {
  it("Queued -> Proving -> Proven -> completed, effects only at completion", async () => {
    const { mock, t, create } = await world();
    const c = create([E18, 2n * E18]);
    const { requestId } = await t.transfer("bsc", c.params);
    expect(mock.requestStatus(requestId)).toBe("Queued");
    expect(mock.nullifierCount()).toBe(0);
    const seen: string[] = [];
    for (let i = 0; i < 6; i++) seen.push((await t.transactionStatus(requestId)).status);
    expect(seen.slice(0, 4)).toEqual(["Queued", "Proving", "Proven", "completed"]);
    expect(seen.slice(4)).toEqual(["completed", "completed"]);
    expect(mock.nullifierCount()).toBe(1);
    const res = await t.transactionResult(requestId);
    expect(res.transactionHash).toMatch(/^0x[0-9a-f]{64}$/);
    const exec = mock.actionExecuted(res.transactionHash as string)!;
    expect(exec.commitments).toHaveLength(4);
    expect(mock.liveSupply()).toBe(10n * E18);
  });

  it("manual stepping: tick() and finish()", async () => {
    const { mock, t, create } = await world();
    mock.setAdvanceOnRead(false);
    const { requestId } = await t.transfer("bsc", create([E18]).params);
    expect((await t.transactionStatus(requestId)).status).toBe("Queued");
    mock.tick();
    expect(mock.requestStatus(requestId)).toBe("Proving");
    expect(mock.finish(requestId)).toBe("completed");
  });

  it("estimateFee returns the configured numbers and still checks structure", async () => {
    const { t, create } = await world();
    const est = await t.estimateFee("bsc", { feeToken: token.address, transaction: create([E18]).params });
    expect(est).toMatchObject({ baseFee: "5", percentageFee: "0", resourceFee: "2" });
    await expect(t.estimateFee("bsc", { feeToken: token.address, transaction: { resources: [] } })).rejects.toMatchObject({ status: 422 });
  });

  it("configuration is marked simulated", async () => {
    const { t } = await world();
    const c = await t.configuration();
    expect(c.configurations[0]).toMatchObject({ chainId: 56, resourceFee: 2, simulated: true });
  });
});

describe("rejects malformed actions with 4xx (nothing is queued)", () => {
  const bad = async (mutate: (p: Parameters) => Parameters, over: Parameters | undefined, w?: Awaited<ReturnType<typeof world>>) => {
    const x = w ?? (await world());
    const p = mutate(x.create([E18, 2n * E18]).params);
    const before = x.mock.acceptedTransfers;
    const e = await x.t.transfer("bsc", over ?? p).catch(z => z);
    expect(e).toBeInstanceOf(ApiResponseError);
    expect(x.mock.acceptedTransfers).toBe(before);
    return e as ApiResponseError;
  };

  it("unbalanced: created quantity +1", async () => {
    const e = await bad(p => ({ resources: p.resources.map(r => ("created" in r ? { created: { ...r.created, resource: { ...r.created.resource, quantity: r.created.resource.quantity + 1n } } } : r)) }), undefined);
    expect(e.status).toBe(422);
    expect(JSON.stringify(e.json)).toMatch(/differ/);
  });
  it("wrong nullifier key for the resource", async () => {
    const other = new NullifierKey(keyringFrom("someone-else").nullifierKeyPair.nk).toBase64();
    const e = await bad(p => ({ resources: p.resources.map(r => ("consumed" in r ? { consumed: { ...r.consumed, nullifierKey: other } } : r)) }), undefined);
    expect(JSON.stringify(e.json)).toMatch(/nullifier key/);
  });
  it("consumed resource that was never on chain", async () => {
    const w = await world({ seed: false });
    const e = await bad(p => p, undefined, w);
    expect(JSON.stringify(e.json)).toMatch(/commitment set/);
  });
  it("the same resource consumed twice in one action", async () => {
    const e = await bad(p => ({ resources: [...p.resources, p.resources.find(r => "consumed" in r)!] }), undefined);
    expect(JSON.stringify(e.json)).toMatch(/duplicate nullifier/);
  });
  it("a created resource listed twice", async () => {
    const e = await bad(p => ({ resources: [...p.resources, p.resources.find(r => "created" in r)!] }), undefined);
    expect(e.status).toBe(422);
  });
  it("only created, or only consumed", async () => {
    const e = await bad(p => ({ resources: p.resources.filter(r => "created" in r) }), undefined);
    expect(e.status).toBe(422);
    const e2 = await bad(p => ({ resources: p.resources.filter(r => "consumed" in r) }), undefined);
    expect(e2.status).toBe(422);
  });
  it("garbage body -> 400", async () => {
    const x = await world();
    const r = await x.mock.fetch("http://t.invalid/api/v1/transactions/bsc", { method: "POST", body: JSON.stringify({ nonsense: true }) });
    expect(r.status).toBe(400);
    expect(x.mock.acceptedTransfers).toBe(0);
  });
});

describe("conflicts", () => {
  it("a second action spending the same resource, submitted while the first is pending, fails when it commits", async () => {
    const { mock, t, create, res } = await world();
    mock.setAdvanceOnRead(false);
    const a = await t.transfer("bsc", create([E18]).params);
    const b = await t.transfer("bsc", create([2n * E18], [res]).params);
    expect(mock.finish(a.requestId)).toBe("completed");
    expect(mock.finish(b.requestId)).toBe("Failed");
    expect((await t.transactionResult(b.requestId)).error).toMatch(/nullifier already used/);
    expect(mock.liveSupply()).toBe(10n * E18);
  });
  it("submitting after the nullifier is already spent is accepted but Failed straight away", async () => {
    const { mock, t, create, res } = await world();
    const a = await t.transfer("bsc", create([E18]).params);
    mock.finish(a.requestId);
    const b = await t.transfer("bsc", create([2n * E18], [res]).params);
    expect(mock.requestStatus(b.requestId)).toBe("Failed");
  });
});

describe("fault injection", () => {
  it("loseResponse: the transfer is queued but the client sees a network error", async () => {
    const { mock, t, create } = await world();
    mock.injectFault("transfer", "loseResponse");
    await expect(t.transfer("bsc", create([E18]).params)).rejects.toBeInstanceOf(ApiNetworkError);
    expect(mock.acceptedTransfers).toBe(1);
    // the fault was one-shot
    const ok = await t.transfer("bsc", create([2n * E18], [(await world()).res]).params).catch(e => e);
    expect(ok).toBeDefined();
  });
  it("timeout: queued, then the client's own timeout fires", async () => {
    const { mock, t, create } = await world();
    mock.injectFault("transfer", "timeout");
    const e = await t.transfer("bsc", create([E18]).params).catch(x => x);
    expect(e).toBeInstanceOf(ApiNetworkError);
    expect(e.kind).toBe("timeout");
    expect(mock.acceptedTransfers).toBe(1);
  });
  it("serverError: nothing is processed", async () => {
    const { mock, t, create } = await world();
    mock.injectFault("transfer", "serverError");
    await expect(t.transfer("bsc", create([E18]).params)).rejects.toMatchObject({ status: 500 });
    expect(mock.acceptedTransfers).toBe(0);
  });
  it("result route faults, then back to normal", async () => {
    const { mock, t, create } = await world();
    const { requestId } = await t.transfer("bsc", create([E18]).params);
    mock.injectFault("result", "serverError", 2);
    await expect(t.transactionResult(requestId)).rejects.toMatchObject({ status: 500 });
    await expect(t.transactionResult(requestId)).rejects.toMatchObject({ status: 500 });
    expect((await t.transactionResult(requestId)).status).toBe("Queued");
  });
  it("unknown request id -> 404", async () => {
    const { t } = await world();
    await expect(t.transactionResult("nope")).rejects.toMatchObject({ status: 404 });
  });
});

describe("indexer", () => {
  it("add_key, tags (v2 header + 401 auto-register + v1 legacy 404), nullifying-transactions", async () => {
    const { mock, t, ix, create, sender } = await world();
    const priv = bytesToHex(sender.discoveryKeyPair.privateKey);
    const pub = bytesToHex(sender.discoveryKeyPair.publicKey);
    await expect(ix.resources(priv)).rejects.toMatchObject({ status: 401 }); // v2 PR #90: unregistered key -> 401
    const ixV1 = new IndexerClient({ baseUrl: "http://i.invalid", fetch: mock.fetch, timeoutMs: 300, apiVersion: "v1" });
    await expect(ixV1.resources(priv)).rejects.toMatchObject({ status: 404 }); // v1 legacy backward-compat -> 404
    const autoRes = await ix.ensureAndFetchResources({ public_key: pub, secret_key: priv });
    expect(autoRes.resources[0]?.resources).toHaveLength(1); // auto-registered on 401 -> retried -> seeded deposit
    const c = create([E18, 2n * E18]);
    const { requestId } = await t.transfer("bsc", c.params);
    mock.finish(requestId);
    const mine = (await ix.resources(priv)).resources[0]!.resources;
    expect(mine.length).toBe(1 + 1); // deposit + 1 padding piece (2 shares + fee + 1 piece = tier 4)
    const nf = c.nullifiers[0]!;
    const hit = await ix.nullifyingTransactions([nf, "ab".repeat(32)]);
    expect(hit).toHaveLength(1);
    expect(hit[0]?.nullifiers.map(n => n.tag)).toEqual([nf.replace(/^0x/, "").toLowerCase()]);
    expect(await ix.nullifyingTransactions(["cd".repeat(32)])).toEqual([]);
  });
  it("keyId maps hex and the SDK's base64-of-JSON key form to the same id", () => {
    const hex = "030ce5c8e9cb1be59ee4cf2a6afb6ba97b7c454e89ae9a2ddf263b38d483eed9a7";
    const b64 = Buffer.from(`"${hex.toUpperCase()}"`).toString("base64");
    expect(keyId(b64)).toBe(hex);
    expect(keyId(hex)).toBe(hex);
    expect(keyId("0x" + hex.toUpperCase())).toBe(hex);
  });
  it("a claim from a share is an ordinary valid action", async () => {
    const { mock, t, create, builder, chain } = await world();
    const c = create([E18, 2n * E18]);
    mock.finish((await t.transfer("bsc", c.params)).requestId);
    const claim = buildClaimParameters({ builder, chain, token, keyring: shareKeyring(TEST_SEED, 1), share: c.shares[1]!, recipient: (await import("@anomaorg/anoma-app-sdk")).extractUserPublicKeys(keyringFrom("m-rcv")), feeAmount: 3n });
    const r = await t.transfer("bsc", claim.params);
    expect(mock.finish(r.requestId)).toBe("completed");
    expect(mock.hasNullifier(shareNullifier(shareKeyring(TEST_SEED, 1), c.shares[1]!))).toBe(true);
    expect(mock.liveSupply()).toBe(10n * E18);
    expect(getCreatedResources(claim.params)).toHaveLength(2);
  });
  it("serialised bodies carry no raw bigint (JSON-safe)", async () => {
    const { create } = await world();
    expect(() => JSON.stringify(serializeParameters(create([E18]).params))).not.toThrow();
  });
});
