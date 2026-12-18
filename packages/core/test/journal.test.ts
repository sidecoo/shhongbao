import { describe, expect, it, beforeAll } from "vitest";
import fc from "fast-check";
import {
  JournalError, decryptClaimIntent, decryptRecoveryPack, deriveJournalKey, encodeLink, encryptClaimIntent, encryptRecoveryPack, type ClaimIntent, type RecoveryPack,
} from "../src/index.js";
import { keyringFrom, makeFixture, seededRng, type Fixture } from "./helpers.js";

let fx: Fixture;
let pack: RecoveryPack;
const intent: ClaimIntent = { v: 1, shareIndex: 2, requestId: "req-1", expectedNullifier: "ab".repeat(32), expectedOutputCommitments: ["cd".repeat(32), "ef".repeat(32)], netAmount: "1500000", createdAt: 1_800_000_000 };
beforeAll(async () => {
  fx = await makeFixture();
  pack = {
    v: 1, S: encodeLink(fx.S), shareCount: fx.create.shares.length, resources: fx.create.shares,
    requestId: "req-1", expectedCommitments: fx.commitments, createdAt: 1_800_000_000,
  };
});

describe("journal", () => {
  it("round-trips a recovery pack with the sender's derived key", () => {
    const k = deriveJournalKey(fx.sender, "recovery");
    expect(decryptRecoveryPack(encryptRecoveryPack(pack, k), k)).toEqual(pack);
  });
  it("round-trips a claim intent", () => {
    const k = deriveJournalKey(keyringFrom("claimer"), "claim-intent");
    expect(decryptClaimIntent(encryptClaimIntent(intent, k), k)).toEqual(intent);
  });
  it("derives different keys for different purposes and different keyrings", () => {
    const a = deriveJournalKey(fx.sender, "recovery");
    expect(Buffer.from(a).equals(Buffer.from(deriveJournalKey(fx.sender, "claim-intent")))).toBe(false);
    expect(Buffer.from(a).equals(Buffer.from(deriveJournalKey(keyringFrom("someone-else"), "recovery")))).toBe(false);
    expect(Buffer.from(a).equals(Buffer.from(deriveJournalKey(fx.sender, "recovery")))).toBe(true);
  });
  it("cannot open a recovery pack with another keyring's key", () => {
    const blob = encryptRecoveryPack(pack, deriveJournalKey(fx.sender, "recovery"));
    expect(() => decryptRecoveryPack(blob, deriveJournalKey(keyringFrom("someone-else"), "recovery"))).toThrow(JournalError);
  });
  it("cannot open a recovery pack as a claim intent even with the same raw key (domain separation)", () => {
    const k = deriveJournalKey(fx.sender, "recovery");
    expect(() => decryptClaimIntent(encryptRecoveryPack(pack, k), k)).toThrow(JournalError);
  });
  it("rejects a pack that fails the schema before encrypting", () => {
    const k = deriveJournalKey(fx.sender, "recovery");
    expect(() => encryptRecoveryPack({ ...pack, resources: [] }, k)).toThrow();
    expect(() => encryptRecoveryPack({ ...pack, shareCount: 0 }, k)).toThrow();
    expect(() => encryptRecoveryPack({ ...pack, shareCount: 33 }, k)).toThrow();
    expect(() => encryptRecoveryPack({ ...pack, shareCount: pack.resources.length + 1 }, k)).toThrow();
    expect(() => encryptClaimIntent({ ...intent, netAmount: "-1" }, deriveJournalKey(fx.sender, "claim-intent"))).toThrow();
  });
  it("preserves exact shareCount when resources include change and padding outputs", () => {
    const k = deriveJournalKey(fx.sender, "recovery");
    const paddedPack: RecoveryPack = {
      ...pack,
      shareCount: 2,
      resources: fx.create.shares, // 5 resources total, first 2 are shares
    };
    const opened = decryptRecoveryPack(encryptRecoveryPack(paddedPack, k), k);
    expect(opened.shareCount).toBe(2);
    expect(opened.resources).toHaveLength(fx.create.shares.length);
  });
  it("rejects a blob that is too short", () => {
    expect(() => decryptRecoveryPack(new Uint8Array(10), deriveJournalKey(fx.sender, "recovery"))).toThrow(JournalError);
  });
  it("does not contain the seed or any plaintext field in the ciphertext", () => {
    const blob = Buffer.from(encryptRecoveryPack(pack, deriveJournalKey(fx.sender, "recovery")));
    expect(blob.includes(Buffer.from(pack.S))).toBe(false);
    expect(blob.includes(Buffer.from("req-1"))).toBe(false);
  });
  it("fails after any single byte of the blob is changed (property)", () => {
    const k = deriveJournalKey(fx.sender, "recovery");
    const blob = encryptRecoveryPack(pack, k, seededRng(2));
    fc.assert(fc.property(fc.integer({ min: 0, max: blob.length - 1 }), fc.integer({ min: 1, max: 255 }), (pos, xor) => {
      const t = blob.slice();
      t[pos] = (t[pos] as number) ^ xor;
      expect(() => decryptRecoveryPack(t, k)).toThrow(JournalError);
    }), { numRuns: 200 });
  });
});
