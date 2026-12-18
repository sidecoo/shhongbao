import { describe, expect, it } from "vitest";
import { JournalError, ManifestError, manifestId, manifestKey, openManifest } from "@anomapay/core";
import { balance, claimAny, claimShare, createPacket, newWallet, openPacket, recoverUnclaimed, registerKeys, restoreWallet, unclaimedShares, type Wallet } from "../src/flows.js";
import { E18, deposit, feeKeyring, fixedFee, keyringFrom, makeWorld, seededRng, type World } from "./helpers.js";

// SIMULATED BACKEND: these tests show the client logic is consistent with itself and with the SDK's structure rules.
// They say nothing about the real AnomaPay service.

const base = BigInt(fixedFee.baseFee);
const perResource = BigInt(fixedFee.resourceFee);

async function party(w: World, label: string): Promise<Wallet> {
  const wl = newWallet(keyringFrom(label));
  await registerKeys(w.env, wl);
  return wl;
}

/** Everything the system holds, by owner. Must equal what was deposited. */
async function holdings(w: World, parties: Wallet[]): Promise<bigint> {
  const fee = await restoreWallet(w.env, feeKeyring);
  return parties.reduce((a, p) => a + balance(p), 0n) + balance(fee);
}

describe("a. group packet: 4 shares, padding, fee convergence, 3 claims, sender reclaims the last", () => {
  it("conserves value per token at every step and ends with the expected balances", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender");
    const r = [await party(w, "r1"), await party(w, "r2"), await party(w, "r3")];
    await registerKeys(w.env, newWallet(feeKeyring));
    deposit(w.mock, sender, 10n * E18);
    const supply = w.mock.liveSupply();
    expect(supply).toBe(10n * E18);

    const packet = await createPacket(w.env, sender, { n: 4, total: 8n * E18, min: E18 / 10n, mode: "random", rng: seededRng(5) });
    expect(packet.tier).toBe(8);
    expect(packet.feeRounds).toBeGreaterThanOrEqual(2); // fee 0 -> count changes -> fee settles
    expect(packet.feeAmount).toBe(base + perResource * 8n);
    expect(packet.amounts.reduce((a, b) => a + b, 0n)).toBe(8n * E18);
    expect(w.mock.liveSupply()).toBe(supply);
    expect(w.mock.actionExecuted(packet.createTx)?.commitments.length).toBe(8);
    expect(sender.backups.length).toBe(1); // recovery pack stored before sending

    // 3 recipients validate the manifest and claim one share each
    const opened = openPacket(w.env, packet.link);
    expect(await unclaimedShares(w.env, opened)).toEqual([0, 1, 2, 3]);
    const claimFee = base + perResource * 2n;
    for (const [i, rc] of r.entries()) {
      const out = await claimShare(w.env, rc, opened, i);
      expect(out).toMatchObject({ kind: "claimed", index: i, via: "response" });
      expect(balance(rc)).toBe(packet.amounts[i]! - claimFee);
      expect(w.mock.liveSupply()).toBe(supply);
    }
    expect(await unclaimedShares(w.env, opened)).toEqual([3]);

    // sender reclaims the remaining share from the recovery pack
    const rec = await recoverUnclaimed(w.env, sender, packet.recoveryBlob);
    expect(rec).toEqual({ claimed: [3], alreadyGone: [0, 1, 2], pending: [] });
    expect(await unclaimedShares(w.env, opened)).toEqual([]);

    expect(w.mock.liveSupply()).toBe(supply);
    expect(await holdings(w, [sender, ...r])).toBe(supply);
    // sender: 10 - 8 - createFee + (share3 - claimFee) + change/padding folded into the 2 leftover; check exact total
    const fee = await restoreWallet(w.env, feeKeyring);
    expect(balance(fee)).toBe(packet.feeAmount + 4n * claimFee);
    expect(balance(sender)).toBe(10n * E18 - packet.feeAmount - (packet.amounts[0]! + packet.amounts[1]! + packet.amounts[2]!) - claimFee);
  });

  it("pads to the tier with sender-owned outputs only and rejects nothing structural at the mock", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender-pad");
    deposit(w.mock, sender, 10n * E18);
    const p = await createPacket(w.env, sender, { n: 4, total: 8n * E18, min: E18 / 10n, mode: "equal" });
    const exec = w.mock.actionExecuted(p.createTx)!;
    expect(exec.commitments).toHaveLength(8);
    expect(exec.nullifiers).toHaveLength(1);
    const restored = await restoreWallet(w.env, sender.keyring);
    // 8 outputs = 4 shares + 1 fee + 3 sender pieces
    expect(restored.resources).toHaveLength(3);
    expect(balance(restored)).toBe(10n * E18 - 8n * E18 - p.feeAmount);
    expect(balance(restored)).toBe(balance(sender));
  });
});

describe("b. two recipients race for the same share", () => {
  it("exactly one claim lands; the other sees the nullifier consumed and takes a different share", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender-b");
    const a = await party(w, "racer-a");
    const b = await party(w, "racer-b");
    deposit(w.mock, sender, 10n * E18);
    const supply = w.mock.liveSupply();
    const packet = await createPacket(w.env, sender, { n: 4, total: 8n * E18, min: E18 / 10n, mode: "equal" });
    const opened = openPacket(w.env, packet.link);
    const before = w.mock.acceptedTransfers;

    const [ra, rb] = await Promise.all([claimShare(w.env, a, opened, 2), claimShare(w.env, b, opened, 2)]);
    expect(w.mock.acceptedTransfers - before).toBe(2); // both were accepted into the queue: a real race
    const kinds = [ra.kind, rb.kind].sort();
    expect(kinds).toEqual(["claimed", "taken"]);
    const [winner, loser, loserWallet] = ra.kind === "claimed" ? [a, b, b] : [b, a, a];
    expect(balance(winner)).toBeGreaterThan(0n);
    expect(balance(loser)).toBe(0n);
    expect(w.mock.liveSupply()).toBe(supply);

    // the loser re-reads the unclaimed list and takes another one
    const left = await unclaimedShares(w.env, opened);
    expect(left).toEqual([0, 1, 3]);
    const again = await claimShare(w.env, loserWallet, opened, left[0]!);
    expect(again).toMatchObject({ kind: "claimed", index: 0 });
    expect(balance(loserWallet)).toBe(packet.amounts[0]! - (base + perResource * 2n));
    expect(await unclaimedShares(w.env, opened)).toEqual([1, 3]);
    expect(w.mock.liveSupply()).toBe(supply);
  });

  it("claimAny moves on by itself when the preferred share is already gone", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender-b2");
    const a = await party(w, "any-a");
    const b = await party(w, "any-b");
    deposit(w.mock, sender, 10n * E18);
    const packet = await createPacket(w.env, sender, { n: 3, total: 3n * E18, min: E18 / 10n, mode: "equal" });
    const opened = openPacket(w.env, packet.link);
    expect(await claimShare(w.env, a, opened, 1)).toMatchObject({ kind: "claimed" });
    const r = await claimAny(w.env, b, opened, 1);
    expect(r).toMatchObject({ kind: "claimed" });
    expect((r as { index: number }).index).not.toBe(1);
  });
});

describe("c. unknown outcome: the client asks the chain before doing anything else", () => {
  async function setup() {
    const w = await makeWorld({}, { poll: { intervalMs: 1, timeoutMs: 60 } });
    const sender = await party(w, "sender-c");
    const claimer = await party(w, "claimer-c");
    deposit(w.mock, sender, 10n * E18);
    const packet = await createPacket(w.env, sender, { n: 4, total: 4n * E18, min: E18 / 10n, mode: "equal" });
    return { w, claimer, opened: openPacket(w.env, packet.link), packet };
  }

  it("response lost: own nullifier and output commitments found on chain -> success, no resend", async () => {
    const { w, claimer, opened } = await setup();
    const accepted = w.mock.acceptedTransfers;
    w.mock.injectFault("transfer", "loseResponse");
    const out = await claimShare(w.env, claimer, opened, 0);
    expect(out).toMatchObject({ kind: "claimed", index: 0, via: "chain" });
    expect(w.mock.acceptedTransfers - accepted).toBe(1); // sent exactly once
    expect(balance(claimer)).toBe(opened.body.amounts[0] === undefined ? 0n : BigInt(opened.body.amounts[0]) - (base + perResource * 2n));
    expect(claimer.resources).toHaveLength(1);
    expect(claimer.intents).toHaveLength(1); // the intent was stored before sending
  });

  it("request timed out: same result", async () => {
    const { w, claimer, opened } = await setup();
    const accepted = w.mock.acceptedTransfers;
    w.mock.injectFault("transfer", "timeout");
    const out = await claimShare(w.env, claimer, opened, 1);
    expect(out).toMatchObject({ kind: "claimed", via: "chain" });
    expect(w.mock.acceptedTransfers - accepted).toBe(1);
  });

  it("status endpoint unavailable for a while: the client falls back to the chain, not to a second send", async () => {
    const { w, claimer, opened } = await setup();
    const accepted = w.mock.acceptedTransfers;
    w.mock.injectFault("result", "serverError", 1000);
    const out = await claimShare(w.env, claimer, opened, 2);
    expect(out).toMatchObject({ kind: "claimed", via: "chain" });
    expect(w.mock.acceptedTransfers - accepted).toBe(1);
  });

  it("status flaps then recovers: normal success path", async () => {
    const { w, claimer, opened } = await setup();
    w.mock.injectFault("result", "serverError", 2);
    const out = await claimShare({ ...w.env, poll: { intervalMs: 1, timeoutMs: 5000 } }, claimer, opened, 3);
    expect(out).toMatchObject({ kind: "claimed", via: "response" });
  });

  it("nothing shows up on chain: reports pending and does NOT resend", async () => {
    const { w, claimer, opened } = await setup(); 
    const accepted = w.mock.acceptedTransfers;
    w.mock.setAdvanceOnRead(false);
    w.mock.injectFault("transfer", "loseResponse");
    const noop = { ...w.env, idle: () => undefined, unknownChecks: 3 };
    const out = await claimShare(noop, claimer, opened, 0);
    expect(out).toEqual({ kind: "pending", index: 0 });
    expect(w.mock.acceptedTransfers - accepted).toBe(1);
    expect(balance(claimer)).toBe(0n);
  });

  it("the share was taken by someone else while our response was lost -> taken, we take another", async () => {
    const { w, claimer, opened } = await setup();
    const thief = await party(w, "thief-c");
    // the thief's claim lands first
    expect(await claimShare(w.env, thief, opened, 0)).toMatchObject({ kind: "claimed" });
    w.mock.injectFault("transfer", "loseResponse");
    const out = await claimShare(w.env, claimer, opened, 0);
    expect(out).toEqual({ kind: "taken", index: 0 });
    expect(balance(claimer)).toBe(0n);
  });
});

describe("d. sender lost local data and recovers from the pack", () => {
  it("reclaims the unclaimed shares, and an indexer restore agrees with the local view", async () => {
    const w = await makeWorld();
    const senderKeys = keyringFrom("sender-d");
    const sender = await party(w, "sender-d");
    const r1 = await party(w, "d-r1");
    const r2 = await party(w, "d-r2");
    deposit(w.mock, sender, 10n * E18);
    const supply = w.mock.liveSupply();
    const packet = await createPacket(w.env, sender, { n: 4, total: 8n * E18, min: E18 / 10n, mode: "random", rng: seededRng(21) });
    const opened = openPacket(w.env, packet.link);
    await claimShare(w.env, r1, opened, 0);
    await claimShare(w.env, r2, opened, 1);

    // the browser data is gone: only the downloaded recovery file and the sender's key remain
    const fresh = newWallet(senderKeys);
    await registerKeys(w.env, fresh);
    const rec = await recoverUnclaimed(w.env, fresh, packet.recoveryBlob);
    expect(rec).toEqual({ claimed: [2, 3], alreadyGone: [0, 1], pending: [] });
    expect(await unclaimedShares(w.env, opened)).toEqual([]);

    const claimFee = base + perResource * 2n;
    const restored = await restoreWallet(w.env, senderKeys);
    // fresh wallet only holds what it claimed back; the restore also finds the change outputs of the create
    expect(balance(fresh)).toBe(packet.amounts[2]! + packet.amounts[3]! - 2n * claimFee);
    expect(balance(restored)).toBe(10n * E18 - packet.feeAmount - packet.amounts[0]! - packet.amounts[1]! - 2n * claimFee);
    expect(balance(restored)).toBe(balance(sender) + packet.amounts[2]! + packet.amounts[3]! - 2n * claimFee);
    expect(await holdings(w, [restored, r1, r2])).toBe(supply);
    expect(w.mock.liveSupply()).toBe(supply);
  });

  it("a different key cannot open the pack", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender-d2");
    deposit(w.mock, sender, 10n * E18);
    const packet = await createPacket(w.env, sender, { n: 2, total: E18, min: E18 / 10n, mode: "equal" });
    const stranger = await party(w, "stranger-d2");
    await expect(recoverUnclaimed(w.env, stranger, packet.recoveryBlob)).rejects.toThrow(JournalError);
  });
});

describe("e. dedicated packet: one link, one share", () => {
  it("each link opens only its own packet and its single share can be claimed once", async () => {
    const w = await makeWorld();
    const sender = await party(w, "sender-e");
    const alice = await party(w, "alice");
    const bob = await party(w, "bob");
    const mallory = await party(w, "mallory");
    deposit(w.mock, sender, 10n * E18);
    const supply = w.mock.liveSupply();
    const pa = await createPacket(w.env, sender, { n: 1, total: E18, min: E18, mode: "equal", message: "for alice" });
    const pb = await createPacket(w.env, sender, { n: 1, total: 2n * E18, min: E18, mode: "equal", message: "for bob" });
    expect(pa.link).not.toBe(pb.link);
    expect(pa.manifestId).not.toBe(pb.manifestId);

    const oa = openPacket(w.env, pa.link);
    const ob = openPacket(w.env, pb.link);
    expect(oa.body.N).toBe(1);
    expect(oa.body.message).toBe("for alice");
    expect(ob.body.message).toBe("for bob");

    // alice's link cannot decrypt bob's manifest
    const blobB = w.env.manifests.get(manifestId(ob.S))!;
    expect(() => openManifest(blobB, manifestKey(oa.S))).toThrow(ManifestError);

    expect(await claimShare(w.env, alice, oa, 0)).toMatchObject({ kind: "claimed", net: E18 - (base + perResource * 2n) });
    expect(await claimShare(w.env, bob, ob, 0)).toMatchObject({ kind: "claimed", net: 2n * E18 - (base + perResource * 2n) });

    // the same link used again by someone else: nothing left
    expect(await unclaimedShares(w.env, oa)).toEqual([]);
    expect(await claimShare(w.env, mallory, oa, 0)).toEqual({ kind: "taken", index: 0 });
    expect(balance(mallory)).toBe(0n);
    expect(await claimAny(w.env, mallory, oa, 0)).toEqual({ kind: "taken", index: 0 });
    expect(w.mock.liveSupply()).toBe(supply);
  });
});

describe("f. BSC confirmation depth gate (spec 3.2.7)", () => {
  it("refuses to mark creation settled below the configured BSC confirmation depth (15 blocks)", async () => {
    const w = await makeWorld({ confirmationsOnCommit: 5 }, { requiredConfirmations: 15 });
    const sender = await party(w, "sender-f");
    deposit(w.mock, sender, 10n * E18);
    await expect(
      createPacket(w.env, sender, { n: 2, total: 2n * E18, min: E18 / 10n, mode: "equal" }),
    ).rejects.toThrow(/awaiting confirmations \(5\/15\)/);
  });
});
