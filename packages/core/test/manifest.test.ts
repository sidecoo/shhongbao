import { describe, expect, it, beforeAll } from "vitest";
import fc from "fast-check";
import {
  ManifestError, SIZE_TIERS, canonicalJson, decodeManifest, encodeManifest, manifestBlobLength, manifestKey, openManifest, pickSizeTier, signManifest,
  verifySenderSig, type Manifest,
} from "../src/index.js";
import { makeFixture, seededRng, type Fixture } from "./helpers.js";

let fx: Fixture;
let key: Uint8Array;
let manifest: Manifest;
let blob: Uint8Array;
beforeAll(async () => {
  fx = await makeFixture();
  key = manifestKey(fx.S);
  manifest = signManifest(fx.body, fx.sender.authorityKeyPair.privateKey);
  blob = encodeManifest(manifest, key, seededRng(5));
});

describe("manifest signature", () => {
  it("verifies a freshly signed manifest", () => {
    expect(verifySenderSig(manifest)).toBe(true);
  });
  it("rejects a manifest whose body was changed after signing", () => {
    expect(verifySenderSig({ ...manifest, body: { ...manifest.body, message: "tampered" } })).toBe(false);
    expect(verifySenderSig({ ...manifest, body: { ...manifest.body, amounts: manifest.body.amounts.map((a, i) => (i === 0 ? String(BigInt(a) + 1n) : a)) } })).toBe(false);
  });
  it("rejects a signature with a flipped byte and a signature of the wrong length", () => {
    const sig = manifest.senderSig.signature;
    const flipped = (sig[0] === "a" ? "b" : "a") + sig.slice(1);
    expect(verifySenderSig({ ...manifest, senderSig: { ...manifest.senderSig, signature: flipped } })).toBe(false);
    expect(verifySenderSig({ ...manifest, senderSig: { ...manifest.senderSig, signature: sig.slice(2) } })).toBe(false);
  });
  it("rejects a valid signature presented under a different public key", () => {
    const other = signManifest(fx.body, fx.feeKeyring.authorityKeyPair.privateKey);
    expect(verifySenderSig({ ...manifest, senderSig: { ...manifest.senderSig, publicKey: other.senderSig.publicKey } })).toBe(false);
  });
  it("produces the same canonical JSON regardless of key order", () => {
    expect(canonicalJson({ b: 1, a: [{ d: 1, c: 2 }] })).toBe(canonicalJson({ a: [{ c: 2, d: 1 }], b: 1 }));
  });
});

describe("manifest encryption", () => {
  it("round-trips and keeps the sender signature valid", () => {
    const back = openManifest(blob, key);
    expect(back).toEqual(manifest);
    expect(blob.length).toBe(manifestBlobLength(4096) );
  });
  it("fails to decrypt with the wrong key", () => {
    expect(() => decodeManifest(blob, manifestKey(new Uint8Array(32).fill(2)))).toThrow(ManifestError);
  });
  it("rejects a manifest key that is not 32 bytes", () => {
    expect(() => encodeManifest(manifest, new Uint8Array(16))).toThrow(ManifestError);
    expect(() => decodeManifest(blob, new Uint8Array(16))).toThrow(ManifestError);
  });
  it("fails openManifest when the encrypted manifest carries a bad senderSig", () => {
    const bad: Manifest = { ...manifest, body: { ...manifest.body, message: "changed after signing" } };
    const b = encodeManifest(bad, key);
    expect(() => decodeManifest(b, key)).not.toThrow();
    expect(() => openManifest(b, key)).toThrow(/senderSig/);
  });
  it("rejects a truncated or extended blob", () => {
    expect(() => decodeManifest(blob.slice(0, blob.length - 1), key)).toThrow(ManifestError);
    expect(() => decodeManifest(new Uint8Array([...blob, 0]), key)).toThrow(ManifestError);
  });
  it("never reuses a nonce: two encryptions of the same manifest differ", () => {
    expect(Buffer.from(encodeManifest(manifest, key)).equals(Buffer.from(encodeManifest(manifest, key)))).toBe(false);
  });
  it("rejects a manifest whose amounts length differs from N before encrypting", () => {
    const bad = { ...manifest, body: { ...manifest.body, N: 4 } } as Manifest;
    expect(() => encodeManifest(bad, key)).toThrow();
  });
  it("fails to decrypt after any single byte of the blob is changed (property)", () => {
    fc.assert(fc.property(fc.integer({ min: 0, max: blob.length - 1 }), fc.integer({ min: 1, max: 255 }), (pos, xor) => {
      const t = blob.slice();
      t[pos] = (t[pos] as number) ^ xor;
      expect(() => decodeManifest(t, key)).toThrow(ManifestError);
    }), { numRuns: 300 });
  });
  it("fails when the last byte (tag) or first byte (nonce) is changed", () => {
    for (const pos of [0, 11, 12, blob.length - 1, blob.length - 16]) {
      const t = blob.slice();
      t[pos] = (t[pos] as number) ^ 1;
      expect(() => decodeManifest(t, key)).toThrow(ManifestError);
    }
  });
  it("gives ciphertexts of equal length within one size class whatever the content (property)", () => {
    fc.assert(fc.property(fc.string({ maxLength: 400 }), fc.integer(), (message, seed) => {
      const m = signManifest({ ...fx.body, message }, fx.sender.authorityKeyPair.privateKey);
      expect(encodeManifest(m, key, seededRng(seed)).length).toBe(blob.length);
    }), { numRuns: 40 });
  });
});

describe("size classes", () => {
  it("picks 4 KB, 16 KB or 64 KB by plaintext length", () => {
    expect(pickSizeTier(0)).toBe(4096);
    expect(pickSizeTier(4096 - 4)).toBe(4096);
    expect(pickSizeTier(4096 - 3)).toBe(16384);
    expect(pickSizeTier(16384 - 4)).toBe(16384);
    expect(pickSizeTier(16384 - 3)).toBe(65536);
    expect(pickSizeTier(65536 - 4)).toBe(65536);
  });
  it("throws above 64 KB", () => {
    expect(() => pickSizeTier(65536 - 3)).toThrow(ManifestError);
  });
  it("moves a 24-share manifest to the 16 KB class and keeps all of its ciphertexts the same length", async () => {
    const big = await makeFixture({ n: 24, total: 8n * 10n ** 18n, mode: "random", balances: [10n * 10n ** 18n] });
    const m = signManifest(big.body, big.sender.authorityKeyPair.privateKey);
    const b = encodeManifest(m, manifestKey(big.S), seededRng(1));
    expect(SIZE_TIERS).toContain(b.length - 28);
    expect(b.length).toBe(manifestBlobLength(16384));
    expect(openManifest(b, manifestKey(big.S))).toEqual(m);
  });
});
