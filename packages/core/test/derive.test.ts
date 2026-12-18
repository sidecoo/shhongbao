import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { hkdfSync } from "node:crypto";
import { encodePayAddress, extractUserPublicKeys } from "@anomaorg/anoma-app-sdk";
import {
  FROZEN, decodeLink, encodeLink, manifestId, manifestKey, passphraseSeed, randomSeed, shareIkm, shareKeyring, sharePayAddress, toHexStr, fromBase64Url,
} from "../src/index.js";
import vectors from "./vectors.json";

const S = Uint8Array.from(Buffer.from(vectors.S, "hex")); // test only seed

describe("frozen derivation vectors (test-only seed 0x01 x 32)", () => {
  it("encodes the link exactly as frozen", () => {
    expect(encodeLink(S)).toBe(vectors.link);
  });
  it("derives manifestKey and manifestId exactly as frozen", () => {
    expect(toHexStr(manifestKey(S))).toBe(vectors.manifestKey);
    expect(manifestId(S)).toBe(vectors.manifestId);
    expect(fromBase64Url(manifestId(S)).length).toBe(16);
  });
  for (const v of vectors.shares) {
    it(`derives share ${v.index}: ikm, four public keys and Pay Address match the frozen vector`, () => {
      expect(toHexStr(shareIkm(S, v.index))).toBe(v.ikm);
      const pub = extractUserPublicKeys(shareKeyring(S, v.index));
      expect(toHexStr(pub.authorityPublicKey)).toBe(v.authorityPublicKey);
      expect(toHexStr(pub.nullifierKeyCommitment)).toBe(v.nullifierKeyCommitment);
      expect(toHexStr(pub.discoveryPublicKey)).toBe(v.discoveryPublicKey);
      expect(toHexStr(pub.encryptionPublicKey)).toBe(v.encryptionPublicKey);
      expect(encodePayAddress(pub)).toBe(v.payAddress);
      expect(sharePayAddress(S, v.index)).toBe(v.payAddress);
    });
  }
  it("matches an independent HKDF implementation (node:crypto) for ikm_i, manifest key and id", () => {
    const hk = (info: string, len: number) => Buffer.from(hkdfSync("sha256", S, "shhongbao/v1", info, len)).toString("hex");
    expect(toHexStr(shareIkm(S, 0))).toBe(hk("share/0", 32));
    expect(toHexStr(shareIkm(S, 12))).toBe(hk("share/12", 32));
    expect(toHexStr(manifestKey(S))).toBe(hk("manifest", 32));
    expect(toHexStr(fromBase64Url(manifestId(S)))).toBe(hk("id", 16));
  });
  it("derives the frozen passphrase seed and treats NFKC-equivalent passphrases as equal", () => {
    const composed = "caf\u00e9 secret";
    const decomposed = "cafe\u0301 secret";
    const a = passphraseSeed(S, composed);
    expect(toHexStr(passphraseSeed(S, vectors.passphrase.passphrase))).toBe(vectors.passphrase.seed);
    expect(toHexStr(passphraseSeed(S, decomposed))).toBe(toHexStr(a));
    expect(toHexStr(passphraseSeed(S, "other secret"))).not.toBe(toHexStr(a));
  }, 120_000);
  it("exposes the frozen scrypt parameters", () => {
    expect(FROZEN.scrypt).toEqual({ N: 131072, r: 8, p: 1, dkLen: 32 });
  });
});

describe("derivation properties", () => {
  it("encodes the share index as decimal without leading zeros (share 10 differs from share 1)", () => {
    expect(toHexStr(shareIkm(S, 10))).not.toBe(toHexStr(shareIkm(S, 1)));
    expect(toHexStr(shareIkm(S, 10))).toBe(Buffer.from(hkdfSync("sha256", S, "shhongbao/v1", "share/10", 32)).toString("hex"));
  });
  it("rejects negative, fractional and oversized-seed inputs", () => {
    expect(() => shareIkm(S, -1)).toThrow();
    expect(() => shareIkm(S, 1.5)).toThrow();
    expect(() => shareIkm(new Uint8Array(31), 0)).toThrow();
    expect(() => manifestId(new Uint8Array(33))).toThrow();
  });
  it("randomSeed returns 32 bytes and two draws differ", () => {
    const a = randomSeed();
    expect(a.length).toBe(32);
    expect(toHexStr(a)).not.toBe(toHexStr(randomSeed()));
  });
  it("round-trips any seed through the link, with or without a leading #", () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), s => {
      expect(toHexStr(decodeLink(encodeLink(s)))).toBe(toHexStr(s));
      expect(toHexStr(decodeLink("#" + encodeLink(s)))).toBe(toHexStr(s));
    }), { numRuns: 100 });
  });
  it("rejects fragments that are not a 32 byte base64url seed", () => {
    expect(() => decodeLink("")).toThrow();
    expect(() => decodeLink("#abc")).toThrow();
    expect(() => decodeLink("!!!!")).toThrow();
    expect(() => decodeLink(encodeLink(S) + "AA")).toThrow();
  });
  it("derives different ids, manifest keys and share ikms for different seeds (no collisions)", () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.uint8Array({ minLength: 32, maxLength: 32 }), (a, b) => {
      fc.pre(toHexStr(a) !== toHexStr(b));
      expect(manifestId(a)).not.toBe(manifestId(b));
      expect(toHexStr(manifestKey(a))).not.toBe(toHexStr(manifestKey(b)));
      expect(toHexStr(shareIkm(a, 0))).not.toBe(toHexStr(shareIkm(b, 0)));
    }), { numRuns: 100 });
  });
  it("derives distinct ikms for distinct share indexes under one seed", () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.integer({ min: 0, max: 31 }), fc.integer({ min: 0, max: 31 }), (s, i, j) => {
      fc.pre(i !== j);
      expect(toHexStr(shareIkm(s, i))).not.toBe(toHexStr(shareIkm(s, j)));
    }), { numRuns: 100 });
  });
  it("derives the same keyring every time for the same share", () => {
    expect(sharePayAddress(S, 3)).toBe(sharePayAddress(S, 3));
    expect(sharePayAddress(S, 3)).not.toBe(sharePayAddress(S, 4));
  });
});
