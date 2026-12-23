import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { encodeManifest, manifestKey, signManifest, UNIFORM_MANIFEST_TIER, type ManifestBody } from "@anomapay/core";
import { createUserKeyringFromIkm } from "@anomaorg/anoma-app-sdk";
import { base64 } from "@scure/base";
import {
  BSC_EMPIRICAL_DATA,
  EVIDENCE_ENTRIES,
  MUTATION_ROWS,
  NODE_WASM_PATCH_DIFF,
  UPSTREAM_ISSUE_URL,
  VISIBILITY_DATA,
  VISIBILITY_ROLES,
} from "../src/data/telemetry.js";
import {
  MIN_SHARE_FLOOR,
  SIM_CLAIM_FEE,
  ShhongbaoEngine,
  extractLinkSeed,
  formatUsdt,
  parseUsdt,
} from "../src/engine.js";

describe("apps/web: telemetry, visibility.json, evidence.json, CSP & DOM hygiene (SHB-M02, SHB-M05)", () => {
  it("loads visibility.json with all 5 interactive roles mapped to valid actors including honest prover witness disclosure", () => {
    expect(VISIBILITY_DATA.actors.length).toBe(6);
    expect(VISIBILITY_DATA.facts.length).toBeGreaterThanOrEqual(12);
    expect(VISIBILITY_ROLES).toHaveLength(5);

    const prover = VISIBILITY_ROLES.find(r => r.id === "prover");
    expect(prover).toBeDefined();
    expect(prover?.isProverCaution).toBe(true);
    expect(prover?.actorKey).toBe("AnomaPay prover");
    expect(prover?.stages.map(s => s.stage)).toEqual(["Shield", "Split", "Claim", "Unshield"]);

    for (const role of VISIBILITY_ROLES) {
      expect(VISIBILITY_DATA.actors).toContain(role.actorKey);
      expect(role.stages).toHaveLength(4);
    }
  });

  it("loads evidence.json, mutation table, BSC empirical data, and upstream issue #88 patch diff", () => {
    expect(EVIDENCE_ENTRIES.length).toBeGreaterThanOrEqual(10);
    expect(EVIDENCE_ENTRIES.some(e => e.ref === UPSTREAM_ISSUE_URL)).toBe(true);
    expect(MUTATION_ROWS).toHaveLength(6);
    expect(BSC_EMPIRICAL_DATA.packetsTotal).toBe(153);
    expect(BSC_EMPIRICAL_DATA.uniqueClaimers).toBe(3481);
    expect(BSC_EMPIRICAL_DATA.sharedFunderPct).toBe("49.4%");
    expect(NODE_WASM_PATCH_DIFF).toContain('wasmUrl.protocol === "file:"');
  });

  it("SHB-M05: enforces zero external CDNs, tight connect-src aligned to shhongbao.sidecoo.com, repo link in UI, and Cloudflare Pages _headers with frame-ancestors none", () => {
    const html = readFileSync(resolve(__dirname, "../index.html"), "utf8");
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain("default-src 'self'");
    expect(html).toContain("https://shhongbao.sidecoo.com");
    expect(html).toContain("https://pay.v2.prod.heliax.app");
    expect(html).toContain("https://galileo.v2.prod.heliax.app");
    expect(html).toContain("https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev");
    expect(html).not.toContain("shhongbao-worker.pages.dev");
    expect(html).not.toContain("shhongbao.pages.dev");
    expect(html).not.toMatch(/connect-src[^;]*\bhttps:\s*;/i);
    expect(html).not.toMatch(/https?:\/\/(fonts\.googleapis|cdn\.|unpkg\.com|cdnjs\.)/i);

    const headers = readFileSync(resolve(__dirname, "../public/_headers"), "utf8");
    expect(headers).toContain("frame-ancestors 'none'");
    expect(headers).toContain("X-Frame-Options: DENY");
    expect(headers).toContain("X-Content-Type-Options: nosniff");
    expect(headers).toContain("Referrer-Policy: no-referrer");
    expect(headers).toContain("https://shhongbao.sidecoo.com");
    expect(headers).toContain("https://pay.v2.prod.heliax.app");
    expect(headers).toContain("https://galileo.v2.prod.heliax.app");
    expect(headers).not.toMatch(/connect-src[^;]*\bhttps:\s*;/i);

    const mainSrc = readFileSync(resolve(__dirname, "../src/main.ts"), "utf8");
    expect(mainSrc).toContain("https://github.com/sidecoo/shhongbao");
  });

  it("SHB-M02: send.ts and claim.ts never embed raw bearer seeds in data-seed/data-url attributes or default plaintext inputs", () => {
    const sendSrc = readFileSync(resolve(__dirname, "../src/views/send.ts"), "utf8");
    const claimSrc = readFileSync(resolve(__dirname, "../src/views/claim.ts"), "utf8");
    expect(sendSrc).not.toContain("data-seed=");
    expect(sendSrc).not.toContain("data-url=");
    expect(claimSrc).not.toContain("data-seed=");
    expect(claimSrc).toContain('type="${state.revealLinkInput ? "text" : "password"}"');
    expect(sendSrc).toContain('type="${revealed ? "text" : "password"}"');
  });

  it("formats and parses USDT micro-units accurately", () => {
    expect(parseUsdt("20.5")).toBe(20_500_000n);
    expect(parseUsdt("0.06")).toBe(MIN_SHARE_FLOOR);
    expect(parseUsdt("bad")).toBeUndefined();
    expect(formatUsdt(20_500_000n)).toBe("20.50");
    expect(formatUsdt(1_005_000n)).toBe("1.005");
  });
});

describe("apps/web: ShhongbaoEngine full simulated lifecycle & Gate 3 red-team regressions", () => {
  it("runs group packet creation (uniform 16,412 B + anchored link), 11-check verification, claim, race, stranger loop, and offline-Worker recovery", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();
    expect(engine.walletBalance(engine.sender)).toBe(250_000_000n);

    // 1. Create a 4-share lucky-draw group packet with padding
    const created = await engine.createPacket({
      packetKind: "group",
      mode: "random",
      total: 20_000_000n,
      n: 4,
      min: 1_000_000n,
      pad: true,
      message: "Smoke Test Secret Greeting",
    });
    expect(created).toHaveLength(1);
    const pkt = created[0]!;
    expect(pkt.shareCount).toBe(4);
    expect(pkt.paddingTier).toBe(8);
    expect(pkt.confirmations).toBe(15);
    // SHB-M04: Uniform 16 KB tier => 16,412 B ciphertext
    expect(pkt.workerRecord.ciphertextBytes).toBe(16_412);
    // SHB-M01: Anchored link contains `<S>.<senderPin>`
    expect(pkt.linkFragment).toContain(".");
    expect(extractLinkSeed(pkt.shareUrl)).toBe(pkt.linkFragment);

    // 2. Inspect & verify all 11 checks + anchored sender pin
    const inspected = await engine.inspectPacket(pkt.shareUrl);
    expect(inspected.allChecksPassed).toBe(true);
    expect(inspected.senderPubKeyPin).toBeDefined();
    expect(inspected.shares).toHaveLength(4);
    expect(inspected.body.message).toBe("Smoke Test Secret Greeting");

    // 3. Stranger closed-loop: claim share #0, simulate reload, spend privately
    const stranger = await engine.createStrangerIdentity();
    const claim0 = await engine.claimShare(inspected, 0, { kind: "wallet", wallet: stranger });
    expect(claim0.ok).toBe(true);
    expect(engine.claimIntents.length).toBeGreaterThanOrEqual(1);
    expect(engine.walletBalance(stranger)).toBeGreaterThan(0n);

    const backupHex = engine.strangerBackupHex!;
    engine.strangerWallet = null;
    const restored = await engine.reopenStrangerFromSeed(backupHex);
    expect(engine.walletBalance(restored)).toBe(claim0.netAmount);
    const spend = await engine.transferFromStranger(engine.recipients[2]!.payAddress);
    expect(spend.net).toBe(claim0.netAmount! - SIM_CLAIM_FEE);
    expect(spend.spentCount).toBe(1);
    expect(engine.walletBalance(restored)).toBe(0n);

    // 4. Concurrent race on next unclaimed share (#1) -> one wins #1, loser hits collision and reroutes to #2
    const afterStranger = await engine.inspectPacket(pkt.linkFragment);
    const race = await engine.simulateClaimRace(afterStranger);
    expect(race.contestedIndex).toBe(1);
    const statuses = [race.racerA.status, race.racerB.status].sort();
    expect(statuses).toEqual(["collided-and-rerouted", "won"]);

    // 5. Take Worker OFFLINE and recover last remaining share (#3) purely from encrypted Recovery Bundle
    engine.workerOfflineSimulated = true;
    await expect(engine.inspectPacket(pkt.linkFragment)).rejects.toThrow(/OFFLINE/);
    const recovery = await engine.recoverFromBundle(pkt.recoveryBundleJson);
    expect(recovery.shareCount).toBe(4);
    expect(recovery.workerWasOffline).toBe(true);
    expect(recovery.reclaimedIndices).toEqual([3]);
    expect(recovery.alreadyClaimedIndices).toEqual([0, 1, 2]);
    expect(recovery.reclaimedTotal).toBeGreaterThan(0n);
  });

  it("SHB-H04: preserves Recovery Bundle on post-broadcast failure, enforces settlement depth, seals ClaimIntent, and hard-blocks unverified manifests", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();

    // (a) Post-broadcast Worker failure STILL preserves Recovery Bundle and allows full recovery
    engine.workerOfflineSimulated = true;
    await expect(
      engine.createPacket({
        packetKind: "group",
        mode: "equal",
        total: 4_000_000n,
        n: 2,
        min: 1_000_000n,
        pad: true,
        message: "Broadcast succeeded, Worker failed",
      }),
    ).rejects.toThrow(/Worker is offline/);
    expect(engine.savedRecoveryBundles).toHaveLength(1);
    expect(engine.savedRecoveryBundles[0]!.status).toBe("broadcast-failed");
    const recovered = await engine.recoverFromBundle(engine.savedRecoveryBundles[0]!.recoveryBundleJson);
    expect(recovered.reclaimedIndices).toEqual([0, 1]);
    expect(recovered.reclaimedTotal).toBe(4_000_000n - 2n * SIM_CLAIM_FEE);

    // (b) Settlement confirmation gate in claimShare (original red-team counterexample: required=30 vs mock=15)
    engine.workerOfflineSimulated = false;
    const [pkt] = await engine.createPacket({
      packetKind: "group",
      mode: "equal",
      total: 10_000_000n,
      n: 4,
      min: 1_000_000n,
      pad: true,
      message: "Settlement gate test",
    });
    const inspected = await engine.inspectPacket(pkt!.linkFragment);
    const alice = engine.recipients[0]!;
    const aliceBefore = engine.walletBalance(alice);

    engine.config.requiredConfirmations = 30; // Mock mines 15 -> 15 < 30 MUST NOT settle!
    const unconfirmed = await engine.claimShare(inspected, 0, { kind: "wallet", wallet: alice });
    expect(unconfirmed.ok).toBe(false);
    expect(unconfirmed.kind).toBe("confirming");
    expect(engine.walletBalance(alice)).toBe(aliceBefore); // Alice MUST NOT be credited!
    expect(engine.claimIntents.length).toBeGreaterThanOrEqual(1);

    // (c) Hard-block claiming when allChecksPassed === false (fail-closed)
    engine.config.requiredConfirmations = 15;
    const poisoned = { ...inspected, allChecksPassed: false };
    const blocked = await engine.claimShare(poisoned, 1, { kind: "wallet", wallet: alice });
    expect(blocked.ok).toBe(false);
    expect(blocked.kind).toBe("error");
    expect(blocked.detail).toMatch(/fail-closed/i);
    expect(engine.walletBalance(alice)).toBe(aliceBefore);

    // (d) Unknown network outcome (loseResponse) reconciles via chain without blind resend
    const { mock } = engine.getTestHooks();
    const acceptedBefore = mock.acceptedTransfers;
    mock.injectFault("transfer", "loseResponse");
    mock.setAdvanceOnRead(false);
    const pendingRes = await engine.claimShare(inspected, 2, { kind: "wallet", wallet: alice });
    expect(pendingRes.kind).toBe("pending");
    expect(mock.acceptedTransfers - acceptedBefore).toBe(1); // Sent once, never blindly resent
    mock.setAdvanceOnRead(true);
  });

  it("SHB-H05: transferFromStranger conserves all resources in both full-sweep and single-note modes", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();
    const [pkt] = await engine.createPacket({
      packetKind: "group",
      mode: "equal",
      total: 10_000_000n,
      n: 4,
      min: 1_000_000n,
      pad: true,
      message: "Multi-resource stranger test",
    });
    const inspected = await engine.inspectPacket(pkt!.linkFragment);
    const stranger = await engine.createStrangerIdentity();
    const bob = engine.recipients[1]!;

    // Original counterexample: Stranger claims 2 shares (2,480,000 each -> 4,960,000 total across 2 resources)
    const c0 = await engine.claimShare(inspected, 0, { kind: "wallet", wallet: stranger });
    const c1 = await engine.claimShare(inspected, 1, { kind: "wallet", wallet: stranger });
    expect(c0.ok && c1.ok).toBe(true);
    expect(stranger.resources).toHaveLength(2);
    const beforeBal = engine.walletBalance(stranger);
    expect(beforeBal).toBe(4_960_000n);

    // Full multi-input sweep: Bob MUST receive exact (4,960,000 - 20,000 = 4,940,000) and Stranger holds 0
    const bobBefore = engine.walletBalance(bob);
    const sweep = await engine.transferFromStranger(bob.payAddress);
    expect(sweep.spentCount).toBe(2);
    expect(sweep.remainingCount).toBe(0);
    expect(sweep.net).toBe(beforeBal - SIM_CLAIM_FEE);
    expect(engine.walletBalance(bob) - bobBefore).toBe(sweep.net);
    expect(engine.walletBalance(stranger)).toBe(0n);

    // Variant: Stranger claims 2 more shares (#2, #3) and spends ONLY resource #0 -> resource #1 MUST remain intact!
    await engine.claimShare(inspected, 2, { kind: "wallet", wallet: stranger });
    await engine.claimShare(inspected, 3, { kind: "wallet", wallet: stranger });
    expect(stranger.resources).toHaveLength(2);
    const single = await engine.transferFromStranger(bob.payAddress, 0);
    expect(single.spentCount).toBe(1);
    expect(single.remainingCount).toBe(1);
    expect(single.net).toBe(2_480_000n - SIM_CLAIM_FEE);
    expect(stranger.resources).toHaveLength(1);
    expect(engine.walletBalance(stranger)).toBe(2_480_000n);
  });

  it("SHB-M06: Live Heliax mode fails closed across ALL operations (never silently falls back to MockBackend)", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();
    const [pkt] = await engine.createPacket({
      packetKind: "group",
      mode: "equal",
      total: 4_000_000n,
      n: 2,
      min: 1_000_000n,
      pad: true,
      message: "Pre-live packet",
    });
    const inspected = await engine.inspectPacket(pkt!.linkFragment);

    engine.config.mode = "live";
    await expect(engine.createPacket({ packetKind: "group", mode: "equal", total: 4_000_000n, n: 2, min: 1_000_000n, pad: true, message: "" })).rejects.toThrow(/fail-closed/i);
    await expect(engine.inspectPacket(pkt!.linkFragment)).rejects.toThrow(/fail-closed/i);
    await expect(engine.claimShare(inspected, 0, { kind: "wallet", wallet: engine.recipients[0]! })).rejects.toThrow(/fail-closed/i);
    await expect(engine.simulateClaimRace(inspected)).rejects.toThrow(/fail-closed/i);
    await expect(engine.recoverFromBundle(pkt!.recoveryBundleJson)).rejects.toThrow(/fail-closed/i);
    await expect(engine.createStrangerIdentity()).rejects.toThrow(/fail-closed/i);
    await expect(engine.reopenStrangerFromSeed("11".repeat(32))).rejects.toThrow(/fail-closed/i);
    await expect(engine.transferFromStranger(engine.recipients[0]!.payAddress)).rejects.toThrow(/fail-closed/i);
  });

  it("SHB-M01 + SHB-M04 + SHB-L04: rejects Worker-replaced forged manifest under anchored link, keeps uniform 16,412 B size across N, and computes exact Dedicated batch fees", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();

    // Dedicated preview fees = N * (base + 4*resource)
    const dedPreview = engine.previewSplit(10_000_000n, 10, 1_000_000n, "equal", true, "dedicated");
    expect(dedPreview.createFee).toBe(10n * (10_000n + 4n * 5_000n));
    expect(dedPreview.manifestBlobBytes).toBe(16_412);

    // SHB-M04: N=2 and N=10 produce identical 16,412 B blobs
    const [p2] = await engine.createPacket({ packetKind: "group", mode: "equal", total: 4_000_000n, n: 2, min: 1_000_000n, pad: true, message: "" });
    const [p10] = await engine.createPacket({ packetKind: "group", mode: "equal", total: 10_000_000n, n: 10, min: 1_000_000n, pad: true, message: "Longer greeting" });
    expect(p2!.workerRecord.ciphertextBytes).toBe(16_412);
    expect(p10!.workerRecord.ciphertextBytes).toBe(16_412);

    // SHB-M01: Compromised Worker replaces manifest for p10 with a forged 2-share manifest signed by attacker
    const inspected10 = await engine.inspectPacket(p10!.linkFragment);
    const attacker = createUserKeyringFromIkm(new Uint8Array(32).fill(0xee), "anoma-pay:keyring-seed");
    const forgedBody: ManifestBody = {
      ...inspected10.body,
      N: 2,
      amounts: inspected10.body.amounts.slice(0, 2),
      shares: inspected10.body.shares.slice(0, 2),
      total: (BigInt(inspected10.body.amounts[0]!) + BigInt(inspected10.body.amounts[1]!)).toString(),
    };
    const forgedSigned = signManifest(forgedBody, attacker.authorityKeyPair.privateKey);
    const forgedBlob = encodeManifest(forgedSigned, manifestKey(inspected10.seed), undefined, UNIFORM_MANIFEST_TIER);

    const { workerKv } = engine.getTestHooks();
    const rawRec = JSON.parse((await workerKv.get(`m:${p10!.manifestId}`))!) as Record<string, unknown>;
    rawRec.ciphertextB64 = base64.encode(forgedBlob);
    await workerKv.put(`m:${p10!.manifestId}`, JSON.stringify(rawRec));

    // Client opening the anchored link MUST fail closed on signer pin mismatch!
    await expect(engine.inspectPacket(p10!.linkFragment)).rejects.toThrow(/link anchor/i);
  });

  it("creates independent dedicated links where each link unlocks only its single share and rejects sub-3x-fee floors (SHB-L01)", async () => {
    const engine = new ShhongbaoEngine();
    await engine.init();
    await expect(
      engine.createPacket({ packetKind: "group", mode: "equal", total: 100_000n, n: 2, min: 10_000n, pad: true, message: "dust" }),
    ).rejects.toThrow(/3× claim fee/i);

    const dedicated = await engine.createPacket({
      packetKind: "dedicated",
      mode: "equal",
      total: 6_000_000n,
      n: 2,
      min: 1_000_000n,
      pad: true,
      message: "Dedicated gift",
    });
    expect(dedicated).toHaveLength(2);
    expect(dedicated[0]!.linkFragment).not.toBe(dedicated[1]!.linkFragment);
    expect(dedicated[0]!.manifestId).not.toBe(dedicated[1]!.manifestId);
    const i0 = await engine.inspectPacket(dedicated[0]!.linkFragment);
    expect(i0.body.N).toBe(1);
    expect(i0.allChecksPassed).toBe(true);
  });
});
