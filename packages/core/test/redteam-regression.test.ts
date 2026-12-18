import { beforeAll, describe, expect, it } from "vitest";
import {
  BuildError,
  ManifestError,
  UNIFORM_MANIFEST_TIER,
  buildCreateParameters,
  decodeAnchoredLink,
  encodeAnchoredLink,
  encodeManifest,
  manifestBlobLength,
  manifestKey,
  openManifest,
  senderKeyFingerprint,
  signManifest,
  validateManifestShares,
  type ManifestBody,
} from "../src/index.js";
import { expectedFor, getBuilder, keyringFrom, makeChain, makeFixture, ownedResource, seededRng, token, type Fixture } from "./helpers.js";

let fx: Fixture;
beforeAll(async () => {
  fx = await makeFixture({ n: 4, total: 8n * 10n ** 18n, balances: [10n * 10n ** 18n] });
});

describe("Gate 3 red-team regressions (@anomapay/core)", () => {
  describe("SHB-M01: link-anchored senderSig & chain-bound pa / decimals / positive quantity / expiry checks", () => {
    it("original counterexample: rejects a forged truncated manifest signed by an unrelated key even when attacker holds S", () => {
      const honest = signManifest(fx.body, fx.sender.authorityKeyPair.privateKey);
      const anchored = encodeAnchoredLink(fx.S, honest.senderSig.publicKey);
      const decoded = decodeAnchoredLink(anchored);
      expect(decoded.senderPubKeyPin).toBe(senderKeyFingerprint(honest.senderSig.publicKey));

      // Attacker holding S truncates to 2 shares, swaps PA & decimals, adds phishing message, signs with attacker key
      const attacker = keyringFrom("attacker-m01");
      const forgedBody: ManifestBody = {
        ...fx.body,
        N: 2,
        pa: "0x000000000000000000000000000000000000dEaD",
        decimals: 6, // honest fixture uses 18
        amounts: fx.body.amounts.slice(0, 2),
        shares: fx.body.shares.slice(0, 2),
        total: (BigInt(fx.body.amounts[0]!) + BigInt(fx.body.amounts[1]!)).toString(),
        message: "Phishing: claim here",
      };
      const forged = signManifest(forgedBody, attacker.authorityKeyPair.privateKey);
      const forgedBlob = encodeManifest(forged, manifestKey(fx.S), seededRng(9), UNIFORM_MANIFEST_TIER);

      // 1. Anchored openManifest MUST reject the forged signer
      expect(() =>
        openManifest(forgedBlob, manifestKey(fx.S), { expectedSenderPubKeyPin: decoded.senderPubKeyPin }),
      ).toThrow(ManifestError);

      // 2. Even if someone omitted the pin, validateManifestShares MUST reject forged pa & decimals
      const v = validateManifestShares({
        manifest: forgedBody,
        S: fx.S,
        createTxCommitments: fx.commitments,
        expected: { ...expectedFor(), protocolAdapter: fx.body.pa, decimals: fx.body.decimals },
      });
      expect(v.ok).toBe(false);
      expect(v.failures.some(f => f.code === "manifestBinding")).toBe(true);
    });

    it("variant: rejects zero-quantity shares, inverted expiry window, malformed anchor pin, and expectedSenderPubKey mismatch", () => {
      const honest = signManifest(fx.body, fx.sender.authorityKeyPair.privateKey);
      const blob = encodeManifest(honest, manifestKey(fx.S), seededRng(11));

      // Expected exact sender pubkey mismatch
      const other = signManifest(fx.body, keyringFrom("other-m01").authorityKeyPair.privateKey);
      expect(() => openManifest(blob, manifestKey(fx.S), { expectedSenderPubKey: other.senderSig.publicKey })).toThrow(
        ManifestError,
      );

      // Malformed pin in link fragment
      const bareSeed = encodeAnchoredLink(fx.S, honest.senderSig.publicKey).split(".")[0]!;
      expect(() => decodeAnchoredLink(`${bareSeed}.short`)).toThrow(/anchor/);

      // Inverted expiry window (expiresAt < createdAt)
      const expiredBody: ManifestBody = { ...fx.body, expiresAt: fx.body.createdAt - 1 };
      const vExp = validateManifestShares({
        manifest: expiredBody,
        S: fx.S,
        createTxCommitments: fx.commitments,
        expected: { ...expectedFor(), protocolAdapter: fx.body.pa, decimals: fx.body.decimals },
      });
      expect(vExp.ok).toBe(false);
      expect(vExp.failures.some(f => f.code === "manifestBinding")).toBe(true);

      // Zero-quantity share rejected by quantity check
      const zeroBody: ManifestBody = structuredClone(fx.body);
      zeroBody.shares[0]!.quantity = "0";
      zeroBody.amounts[0] = "0";
      const vZero = validateManifestShares({
        manifest: zeroBody,
        S: fx.S,
        createTxCommitments: fx.commitments,
        expected: { ...expectedFor(), protocolAdapter: fx.body.pa, decimals: fx.body.decimals },
      });
      expect(vZero.ok).toBe(false);
      expect(vZero.failures.some(f => f.code === "quantity" && f.share === 0)).toBe(true);
    });
  });

  describe("SHB-M04: uniform 16 KB manifest padding eliminates N<=8 vs N>=9 and greeting-boundary length leaks", () => {
    it("produces identical 16,412 B ciphertext across N=1, N=8 (empty & 200-char greeting), and N=16", async () => {
      const expectedLen = manifestBlobLength(UNIFORM_MANIFEST_TIER);
      expect(expectedLen).toBe(16_412);

      const cases: Array<{ n: number; msg: string }> = [
        { n: 1, msg: "" },
        { n: 8, msg: "" },
        { n: 8, msg: "A".repeat(200) },
        { n: 16, msg: "B".repeat(250) },
      ];
      for (const [idx, c] of cases.entries()) {
        const f = await makeFixture({ n: c.n, total: 16n * 10n ** 18n, balances: [20n * 10n ** 18n], pad: c.n <= 14 });
        const signed = signManifest({ ...f.body, message: c.msg }, f.sender.authorityKeyPair.privateKey);
        const blob = encodeManifest(signed, manifestKey(f.S), seededRng(idx + 1), UNIFORM_MANIFEST_TIER);
        expect(blob.byteLength).toBe(expectedLen);
      }
    });
  });

  describe("SHB-L02: buildCreateParameters filters sender resources by chainId, forwarder, and !isEphemeral", () => {
    it("refuses resources belonging to a different chainId, staging forwarder, or ephemeral flag", async () => {
      const builder = await getBuilder();
      const chain = makeChain();
      const sender = keyringFrom("l02-sender");
      const validRes = ownedResource(sender, 10n * 10n ** 18n);

      const wrongChain = { ...validRes, chainId: 97 };
      const wrongForwarder = { ...validRes, forwarder: "0x3434F865e2e56c5Fb889CC935Dd4d0c087C4F916" as const };
      const ephemeral = { ...validRes, isEphemeral: true };

      for (const bad of [wrongChain, wrongForwarder, ephemeral]) {
        expect(() =>
          buildCreateParameters({
            builder,
            chain,
            token,
            sender,
            senderResources: [bad],
            S: fx.S,
            amounts: [10n ** 18n],
            feeAmount: 0n,
            pad: false,
          }),
        ).toThrow(BuildError);
      }
    });
  });
});
