import { describe, expect, it, beforeAll } from "vitest";
import { PublicKey, Resource, extractUserPublicKeys, getCreatedResources, getConsumedResources } from "@anomaorg/anoma-app-sdk";
import {
  BuildError, PaddingError, assertBalanced, buildClaimParameters, buildCreateParameters, shareKeyring, shareNullifier, splitAmounts,
} from "../src/index.js";
import { E18, TEST_SEED, keyringFrom, makeFixture, ownedResource, seededRng, token, type Fixture } from "./helpers.js";

const b64 = (k: Uint8Array) => new PublicKey(k).toBase64();
const sum = (xs: bigint[]) => xs.reduce((a, b) => a + b, 0n);

let fx: Fixture;
beforeAll(async () => { fx = await makeFixture(); });

describe("buildCreateParameters", () => {
  it("consumes exactly what it creates (shares + fee + change + padding)", () => {
    assertBalanced(fx.create.params);
    const consumed = sum(getConsumedResources(fx.create.params).map(c => c.resource.quantity));
    const created = sum(getCreatedResources(fx.create.params).map(c => c.resource.quantity));
    expect(created).toBe(consumed);
    expect(consumed).toBe(10n * E18);
  });
  it("pads the created count to a tier and orders outputs shares, fee, then change pieces", () => {
    const created = getCreatedResources(fx.create.params);
    expect(created.length).toBe(8);
    expect(fx.create.tier).toBe(8);
    expect(created.slice(0, 5).map(c => c.resource.quantity)).toEqual(fx.amounts);
    expect(created[5]!.resource.quantity).toBe(E18 / 100n);
    expect(sum(created.slice(6).map(c => c.resource.quantity))).toBe(10n * E18 - 8n * E18 - E18 / 100n);
  });
  it("pays shares to their derived owners, the fee to the fee collector and every padding output to the sender", () => {
    const created = getCreatedResources(fx.create.params);
    const owner = (i: number) => (created[i]!.witnessData.TokenTransferPersistent as { receiverAuthorizationVerifyingKey: string }).receiverAuthorizationVerifyingKey;
    for (let i = 0; i < 5; i++) expect(owner(i)).toBe(b64(extractUserPublicKeys(shareKeyring(TEST_SEED, i)).authorityPublicKey));
    expect(owner(5)).toBe(b64(fx.chain.feePublicKeys.authorityPublicKey));
    for (let i = 6; i < 8; i++) expect(owner(i)).toBe(b64(extractUserPublicKeys(fx.sender).authorityPublicKey));
  });
  it("returns share resources that decode to the share amounts and carry the final nonce", () => {
    fx.create.shares.forEach((s, i) => {
      expect(BigInt(s.quantity)).toBe(fx.amounts[i]);
      expect(Resource.decode({ ...s, quantity: BigInt(s.quantity) }).commitment().toHex()).toBe(fx.commitments[i]);
    });
  });
  it.each([
    { n: 1, tier: 4 }, { n: 2, tier: 4 }, { n: 3, tier: 8 }, { n: 9, tier: 16 }, { n: 20, tier: 32 }, { n: 30, tier: 32 },
  ])("creates exactly $tier resources for $n shares", async ({ n, tier }) => {
    const f = await makeFixture({ n, total: BigInt(n) * E18 / 10n, balances: [100n * E18], mode: "random" });
    expect(f.create.createdCount).toBe(tier);
    assertBalanced(f.create.params);
  });
  it("creates only shares, fee and one change output when padding is off", async () => {
    const f = await makeFixture({ pad: false });
    expect(f.create.createdCount).toBe(7);
    expect(f.create.changeOutputs).toEqual([2n * E18 - E18 / 100n]);
    assertBalanced(f.create.params);
  });
  it("creates no change output when the balance is spent exactly and padding is off", async () => {
    const f = await makeFixture({ pad: false, total: 8n * E18, fee: E18 / 100n, balances: [8n * E18 + E18 / 100n] });
    expect(f.create.createdCount).toBe(6);
    expect(f.create.changeOutputs).toEqual([]);
  });
  it("throws PaddingError when padding is needed but there is no change to split", async () => {
    await expect(makeFixture({ total: 8n * E18, fee: E18 / 100n, balances: [8n * E18 + E18 / 100n] })).rejects.toThrow(PaddingError);
  });
  it("accepts zero change when shares plus fee already fill a tier exactly", async () => {
    const f = await makeFixture({ n: 7, total: 7n * E18, fee: E18 / 100n, balances: [7n * E18 + E18 / 100n] });
    expect(f.create.createdCount).toBe(8);
    assertBalanced(f.create.params);
  });
  it("spends across several sender resources and still balances", async () => {
    const f = await makeFixture({ balances: [3n * E18, 3n * E18, 3n * E18, 3n * E18] });
    assertBalanced(f.create.params);
    expect(getConsumedResources(f.create.params).length).toBe(3);
    expect(f.create.createdCount).toBe(8);
  });
  it("throws when the sender cannot afford shares plus fee", async () => {
    await expect(makeFixture({ balances: [5n * E18] })).rejects.toThrow();
  });
  it("throws when more than 32 resources would be created", async () => {
    await expect(makeFixture({ n: 32, total: 32n * E18 / 10n, balances: [100n * E18] })).rejects.toThrow(PaddingError);
  });
  it("rejects zero share amounts, negative fee and a sender with no resource of this token", () => {
    const base = { builder: fx.create && undefined as never, chain: fx.chain, token, sender: fx.sender, S: TEST_SEED, pad: false } as const;
    void base;
    const common = { builder: undefined as never, chain: fx.chain, token, sender: fx.sender, senderResources: [ownedResource(fx.sender, 10n * E18)], S: TEST_SEED, pad: false };
    expect(() => buildCreateParameters({ ...common, amounts: [0n, 5n], feeAmount: 0n })).toThrow(BuildError);
    expect(() => buildCreateParameters({ ...common, amounts: [5n], feeAmount: -1n })).toThrow(BuildError);
    expect(() => buildCreateParameters({ ...common, senderResources: [], amounts: [5n], feeAmount: 0n })).toThrow(BuildError);
  });
  it("lets the sender spend only resources of the token it is paying in", async () => {
    const wrong = { ...ownedResource(fx.sender, 100n * E18), erc20TokenAddress: "0x" + "44".repeat(20) } as ReturnType<typeof ownedResource>;
    expect(() => buildCreateParameters({
      builder: fx.builder, chain: fx.chain, token, sender: fx.sender, senderResources: [wrong], S: TEST_SEED, amounts: [E18], feeAmount: 0n, pad: false,
    })).toThrow(BuildError);
  });
  it("fails assertBalanced on a tampered action", () => {
    const p = structuredClone(fx.create.params, {} as never);
    void p;
    const t = { resources: fx.create.params.resources.map(r => ("created" in r ? { created: { ...r.created, resource: { ...r.created.resource, quantity: r.created.resource.quantity + 1n } } } : r)) };
    expect(() => assertBalanced(t)).toThrow(BuildError);
  });
});

describe("buildClaimParameters", () => {
  const claimer = keyringFrom("claimer");
  const claim = (i: number, fee: bigint) => buildClaimParameters({
    builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, i), share: fx.create.shares[i]!, recipient: extractUserPublicKeys(claimer), feeAmount: fee,
  });
  it("consumes one share and pays share minus fee to the claimer plus the fee to the collector", () => {
    const c = claim(2, E18 / 1000n);
    assertBalanced(c.params);
    const consumed = getConsumedResources(c.params);
    const created = getCreatedResources(c.params);
    expect(consumed.length).toBe(1);
    expect(consumed[0]!.resource.quantity).toBe(fx.amounts[2]);
    expect(created.map(x => x.resource.quantity)).toEqual([fx.amounts[2]! - E18 / 1000n, E18 / 1000n]);
    expect(c.netAmount).toBe(fx.amounts[2]! - E18 / 1000n);
    expect(c.outputCommitments.length).toBe(2);
    const o = (created[0]!.witnessData.TokenTransferPersistent as { receiverAuthorizationVerifyingKey: string }).receiverAuthorizationVerifyingKey;
    expect(o).toBe(b64(extractUserPublicKeys(claimer).authorityPublicKey));
  });
  it("produces the same nullifier when the same share is claimed twice, even with a different fee or recipient", () => {
    const a = claim(2, E18 / 1000n);
    const b = claim(2, E18 / 500n);
    expect(a.nullifier).toBe(b.nullifier);
    expect(a.nullifier).toBe(shareNullifier(shareKeyring(TEST_SEED, 2), fx.create.shares[2]!));
    expect(a.outputCommitments).not.toEqual(b.outputCommitments);
  });
  it("produces different nullifiers for different shares", () => {
    const set = new Set(Array.from({ length: 5 }, (_, i) => claim(i, E18 / 1000n).nullifier));
    expect(set.size).toBe(5);
  });
  it("omits the fee output when the fee is zero", () => {
    const c = claim(0, 0n);
    expect(getCreatedResources(c.params).length).toBe(1);
    expect(c.netAmount).toBe(fx.amounts[0]);
  });
  it("refuses to claim when the fee reaches the share amount", () => {
    expect(() => claim(0, fx.amounts[0]!)).toThrow(BuildError);
    expect(() => claim(0, fx.amounts[0]! + 1n)).toThrow(BuildError);
  });
  it("cannot build a claim with another share's key (the SDK rejects the nullifier key)", () => {
    expect(() => buildClaimParameters({
      builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 3), share: fx.create.shares[2]!, recipient: extractUserPublicKeys(claimer), feeAmount: 0n,
    })).toThrow(/nullifier key/i);
  });
  it("builds claims for random-split shares and keeps every claim balanced", async () => {
    const amounts = splitAmounts({ total: 3n * E18, n: 6, min: E18 / 100n, mode: "random", rng: seededRng(9) });
    const f = await makeFixture({ n: 6, total: 3n * E18, mode: "random", balances: [4n * E18] });
    void amounts;
    for (let i = 0; i < 6; i++) {
      const c = buildClaimParameters({ builder: f.builder, chain: f.chain, token, keyring: shareKeyring(f.S, i), share: f.create.shares[i]!, recipient: extractUserPublicKeys(claimer), feeAmount: E18 / 1000n });
      assertBalanced(c.params);
    }
  });
});
