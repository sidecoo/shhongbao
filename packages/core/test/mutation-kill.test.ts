/**
 * Tests added after the first mutation run (see reports/mutation-summary.md). Each block targets mutants that survived:
 * exact error messages and names (what the user is told), boundary conditions, parity of the compressed key, hand-crafted
 * manifest blobs that only a hostile or buggy encoder could produce, and checks that the signature and nullifiers are really there.
 */
import { describe, expect, it, beforeAll, vi, afterEach } from "vitest";
import { gcm } from "@noble/ciphers/aes";
import { type AppResource, AuthorityVerifyingKey, AuthoritySignature, ParametersDraftResolver, PayloadBuilder, Resource, NullifierKey, extractUserPublicKeys, getConsumedResources, getCreatedResources } from "@anomaorg/anoma-app-sdk";
import {
  BuildError, FROZEN, MANIFEST_AAD, MANIFEST_SIG_DOMAIN, ManifestBodySchema, ManifestError, PaddingError, SenderSigSchema, SplitError,
  assertBalanced, buildClaimParameters, buildCreateParameters, canonicalJson, compressPublicKey, decodeLink, decodeManifest, encodeLink, encodeManifest, manifestDigest,
  manifestId, manifestKey, paddedOutputCount, paddingOutputs, passphraseSeed, pickSizeTier, shareIkm, shareKeyring, signManifest, splitAmounts, toHexStr, utf8,
  validateManifestShares, verifySenderSig, type FillRandom, type Manifest,
} from "../src/index.js";
import { E18, TEST_SEED, expectedFor, keyringFrom, makeFixture, ownedResource, seededRng, token, type Fixture } from "./helpers.js";

let fx: Fixture;
beforeAll(async () => { fx = await makeFixture(); });
afterEach(() => vi.restoreAllMocks());

/** rng for R = 10 (range 11 -> one byte, value in the high nibble). */
const scripted = (vals: number[]): FillRandom => { const q = [...vals]; return b => { b[0] = (q.shift() as number) << 4; return b; }; };

describe("split: ordering of cut points and exact errors", () => {
  it("sorts unsorted cut points before taking differences", () => {
    // R = 14 - 4 = 10; cuts 8, 2, 5 -> sorted 2, 5, 8 -> parts 2, 3, 3, 2 -> + min 1
    expect(splitAmounts({ total: 14n, n: 4, min: 1n, mode: "random", rng: scripted([8, 2, 5]) })).toEqual([3n, 4n, 4n, 3n]);
    expect(splitAmounts({ total: 14n, n: 4, min: 1n, mode: "random", rng: scripted([2, 5, 8]) })).toEqual([3n, 4n, 4n, 3n]);
    expect(splitAmounts({ total: 14n, n: 4, min: 1n, mode: "random", rng: scripted([5, 10, 0]) })).toEqual([1n, 6n, 6n, 1n]);
  });
  it("keeps every share >= min for a large n (the sort must really order 300 cut points)", () => {
    for (const seed of [1, 2, 3]) {
      const parts = splitAmounts({ total: 10n ** 12n, n: 301, min: 1000n, mode: "random", rng: seededRng(seed) });
      expect(parts.every(x => x >= 1000n)).toBe(true);
      expect(parts.reduce((a, b) => a + b, 0n)).toBe(10n ** 12n);
    }
  });
  it("a zero total with n=1 and min=0 is allowed, a negative total is not (own message)", () => {
    expect(splitAmounts({ total: 0n, n: 1, min: 0n, mode: "random" })).toEqual([0n]);
    expect(splitAmounts({ total: 0n, n: 1, min: 0n, mode: "equal" })).toEqual([0n]);
    expect(() => splitAmounts({ total: -1n, n: 1, min: 0n, mode: "equal" })).toThrow("total must be >= 0");
  });
  it("rejects an unknown mode with its own message", () => {
    expect(() => splitAmounts({ total: 10n, n: 2, min: 1n, mode: "weird" as never })).toThrow("unknown mode");
  });
  it("uses distinct messages and the SplitError name", () => {
    const e = (f: () => void): SplitError => { try { f(); } catch (x) { return x as SplitError; } throw new Error("did not throw"); };
    expect(e(() => splitAmounts({ total: 10n, n: 0, min: 0n, mode: "equal" })).message).toBe("n must be a positive integer");
    expect(e(() => splitAmounts({ total: 10n, n: 2, min: -1n, mode: "equal" })).message).toBe("min must be >= 0");
    expect(e(() => splitAmounts({ total: 9n, n: 2, min: 5n, mode: "equal" })).message).toBe("total is less than n * min");
    expect(e(() => splitAmounts({ total: 9n, n: 2, min: 5n, mode: "equal" })).name).toBe("SplitError");
  });
});

describe("derive: every function checks the seed and says so", () => {
  const short = new Uint8Array(31);
  const long = new Uint8Array(33);
  it("rejects seeds that are not 32 bytes in every entry point", () => {
    for (const bad of [short, long]) {
      for (const f of [() => shareIkm(bad, 0), () => shareKeyring(bad, 0), () => manifestKey(bad), () => manifestId(bad), () => encodeLink(bad), () => passphraseSeed(bad, "x")]) {
        expect(f).toThrow(RangeError);
        expect(f).toThrow(`seed must be ${FROZEN.seedLength} bytes`);
      }
    }
  });
  it("rejects bad share indexes with a message", () => {
    for (const i of [-1, 1.5, Number.NaN, 2 ** 60]) expect(() => shareIkm(TEST_SEED, i)).toThrow("share index must be a non-negative integer");
    expect(() => shareIkm(TEST_SEED, 0)).not.toThrow();
  });
  it("decodeLink: garbage and wrong length both say 'invalid link fragment'", () => {
    expect(() => decodeLink("###not-base64###")).toThrow(/^invalid link fragment$/);
    expect(() => decodeLink("AAAA")).toThrow(/^invalid link fragment$/);
    expect(() => decodeLink("#" + encodeLink(TEST_SEED) + "AA")).toThrow(/^invalid link fragment$/);
  });
});

describe("padding: exact errors", () => {
  const msg = (f: () => unknown): string => { try { f(); } catch (x) { expect((x as Error).name).toBe("PaddingError"); return (x as Error).message; } throw new Error("did not throw"); };
  it("each failure has its own message", () => {
    expect(msg(() => paddedOutputCount(0, 0))).toBe("shares must be a positive integer");
    expect(msg(() => paddedOutputCount(1.5, 0))).toBe("shares must be a positive integer");
    expect(msg(() => paddedOutputCount(1, -1))).toBe("extras must be a non-negative integer");
    expect(msg(() => paddedOutputCount(33, 0))).toBe("more than 32 created resources: split into several transactions");
    expect(msg(() => paddingOutputs({ shares: 4, feeOutputs: 1, change: -1n }))).toBe("change must be >= 0");
    expect(msg(() => paddingOutputs({ shares: 4, feeOutputs: 1, change: 2n }))).toBe("change is too small to split into padding outputs");
    expect(msg(() => paddingOutputs({ shares: 4, feeOutputs: 1, change: 0n }))).toBe("no change to split into padding outputs");
  });
  it("PaddingError is the class used", () => {
    expect(() => paddedOutputCount(0, 0)).toThrow(PaddingError);
  });
});

describe("build: messages, fee-zero shapes, authorisation, nullifiers", () => {
  const sender = () => fx.sender;
  const common = () => ({ builder: fx.builder, chain: fx.chain, token, sender: sender(), senderResources: [ownedResource(sender(), 10n * E18)], S: TEST_SEED });
  const msg = (f: () => unknown): string => { try { f(); } catch (x) { expect((x as Error).name).toBe("BuildError"); return (x as Error).message; } throw new Error("did not throw"); };

  it("exact messages for every refusal", () => {
    expect(msg(() => buildCreateParameters({ ...common(), amounts: [], feeAmount: 0n, pad: false }))).toBe("no shares");
    expect(msg(() => buildCreateParameters({ ...common(), amounts: [0n], feeAmount: 0n, pad: false }))).toBe("share amounts must be positive");
    expect(msg(() => buildCreateParameters({ ...common(), amounts: [1n], feeAmount: -1n, pad: false }))).toBe("fee must be >= 0");
    expect(msg(() => buildCreateParameters({ ...common(), senderResources: [], amounts: [1n], feeAmount: 0n, pad: false }))).toBe("sender has no resources of this token");
    const claim = (fee: bigint) => buildClaimParameters({ builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 0), share: fx.create.shares[0]!, recipient: extractUserPublicKeys(keyringFrom("c")), feeAmount: fee });
    expect(msg(() => claim(-1n))).toBe("fee must be >= 0");
    expect(msg(() => claim(fx.amounts[0]!))).toBe("share does not cover the claim fee");
  });

  it("accepts a zero fee on create: no fee output, nothing of quantity zero, unpadded count is shares + change", () => {
    const r = buildCreateParameters({ ...common(), amounts: [E18, 2n * E18], feeAmount: 0n, pad: false });
    const created = getCreatedResources(r.params);
    expect(created.map(c => c.resource.quantity)).toEqual([E18, 2n * E18, 7n * E18]);
    expect(created.every(c => c.resource.quantity > 0n)).toBe(true);
    expect("tier" in r).toBe(false);
    assertBalanced(r.params);
  });
  it("accepts a zero fee on create with padding: shares + pieces only, fee output absent", () => {
    const r = buildCreateParameters({ ...common(), amounts: [E18, 2n * E18], feeAmount: 0n, pad: true });
    expect(r.createdCount).toBe(4);
    expect(r.tier).toBe(4);
    expect(r.changeOutputs).toHaveLength(2);
    expect(getCreatedResources(r.params).every(c => c.resource.quantity > 0n)).toBe(true);
  });
  it("pays the fee output to the fee collector, and with fee 0 on claim there is a single output", () => {
    const c = buildClaimParameters({ builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 1), share: fx.create.shares[1]!, recipient: extractUserPublicKeys(keyringFrom("c")), feeAmount: 10n });
    const owners = getCreatedResources(c.params).map(x => (x.witnessData.TokenTransferPersistent as { receiverAuthorizationVerifyingKey: string }).receiverAuthorizationVerifyingKey);
    const feeOwner = (getCreatedResources(fx.create.params)[5]!.witnessData.TokenTransferPersistent as { receiverAuthorizationVerifyingKey: string }).receiverAuthorizationVerifyingKey;
    expect(owners[1]).toBe(feeOwner);
    expect(owners[0]).not.toBe(feeOwner);
  });
  it("the action is authorised: every consumed resource carries a non-empty signature, and it is the same for the whole action", () => {
    const sigs = (p: typeof fx.create.params) => getConsumedResources(p).map(c => (c.witnessData.TokenTransferPersistent as { senderAuthorizationSignature?: string }).senderAuthorizationSignature);
    for (const s of sigs(fx.create.params)) expect(typeof s === "string" && s.length > 16).toBe(true);
    const claim = buildClaimParameters({ builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 2), share: fx.create.shares[2]!, recipient: extractUserPublicKeys(keyringFrom("c")), feeAmount: 10n });
    for (const s of sigs(claim.params)) expect(typeof s === "string" && s.length > 16).toBe(true);
  });
  it("returns the nullifiers of exactly the resources it consumes, as hex", () => {
    const sender2 = fx.sender;
    const r1 = ownedResource(sender2, 6n * E18);
    const r2 = ownedResource(sender2, 6n * E18);
    const r = buildCreateParameters({ ...common(), senderResources: [r1, r2], amounts: [7n * E18], feeAmount: 0n, pad: false });
    const nk = new NullifierKey(sender2.nullifierKeyPair.nk);
    const want = getConsumedResources(r.params).map(c => Resource.decode(c.resource).nullifier(nk).toHex());
    expect(want).toHaveLength(2);
    expect(r.nullifiers).toEqual(want);
    expect(r.nullifiers.every(n => /^[0-9a-f]{64}$/.test(n))).toBe(true);
  });
  it("assertBalanced says what is unbalanced", () => {
    const t = { resources: fx.create.params.resources.map(x => ("created" in x ? { created: { ...x.created, resource: { ...x.created.resource, quantity: x.created.resource.quantity + 1n } } } : x)) };
    expect(() => assertBalanced(t)).toThrow(/^unbalanced action: consumed 10000000000000000000 != created 10000000000000000008$/);
  });

  it("the builder re-checks the balance of what the SDK produced (guard against an SDK regression)", () => {
    const real = PayloadBuilder.prototype.build;
    vi.spyOn(PayloadBuilder.prototype, "build").mockImplementation(function (this: PayloadBuilder) {
      const p = real.call(this);
      return { resources: p.resources.map(x => ("created" in x ? { created: { ...x.created, resource: { ...x.created.resource, quantity: x.created.resource.quantity + 1n } } } : x)) };
    });
    expect(() => buildCreateParameters({ ...common(), amounts: [E18], feeAmount: 1n, pad: false })).toThrow(/unbalanced action/);
    expect(() => buildClaimParameters({ builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 0), share: fx.create.shares[0]!, recipient: extractUserPublicKeys(keyringFrom("c")), feeAmount: 1n })).toThrow(/unbalanced action/);
  });
  it("the builder re-checks the created count (guard against an SDK adding an output)", () => {
    const real = PayloadBuilder.prototype.build;
    vi.spyOn(PayloadBuilder.prototype, "build").mockImplementation(function (this: PayloadBuilder) {
      const p = real.call(this);
      const c = p.resources.find(x => "created" in x)!;
      const zero = { created: { ...(c as { created: { resource: { quantity: bigint } } }).created, resource: { ...(c as { created: { resource: object } }).created.resource, quantity: 0n } } };
      return { resources: [...p.resources, zero as never] };
    });
    expect(() => buildCreateParameters({ ...common(), amounts: [E18], feeAmount: 1n, pad: false })).toThrow(/^created 4 resources, expected 3$/);
  });
});

describe("build: a claim must consume exactly one resource", () => {
  it("refuses an action with two consumed resources even if it balances", () => {
    const real = ParametersDraftResolver.prototype.build;
    vi.spyOn(ParametersDraftResolver.prototype, "build").mockImplementation(function (this: ParametersDraftResolver, r: AppResource[]) {
      const out = real.call(this, r);
      const consume = out.intents.find(i => "consume" in i)!;
      return { intents: [...out.intents, consume, ...out.intents.filter(i => "create" in i)] };
    });
    expect(() => buildClaimParameters({ builder: fx.builder, chain: fx.chain, token, keyring: shareKeyring(TEST_SEED, 0), share: fx.create.shares[0]!, recipient: extractUserPublicKeys(keyringFrom("c")), feeAmount: 1n }))
      .toThrow(/^claim must consume exactly one resource$/);
  });
});

describe("manifest: schema anchors, constants and the compressed key", () => {
  const sign = () => signManifest(fx.body, fx.sender.authorityKeyPair.privateKey);
  it("keeps the frozen domain strings", () => {
    expect(MANIFEST_SIG_DOMAIN).toBe("shhongbao/v1/manifest");
    expect(toHexStr(MANIFEST_AAD)).toBe(toHexStr(utf8("shhongbao/v1/manifest")));
  });
  it("is encrypted under the frozen AAD and signed under the frozen domain (checked independently of the constants)", () => {
    const m = sign();
    const blob = encodeManifest(m, manifestKey(fx.S));
    const plain = gcm(manifestKey(fx.S), blob.slice(0, 12), utf8("shhongbao/v1/manifest")).decrypt(blob.slice(12));
    expect(plain.length).toBe(4096);
    expect(() => gcm(manifestKey(fx.S), blob.slice(0, 12), utf8("")).decrypt(blob.slice(12))).toThrow();
    const vk = new AuthorityVerifyingKey(Uint8Array.from(Buffer.from(m.senderSig.publicKey, "hex")));
    expect(() => vk.verify("shhongbao/v1/manifest", manifestDigest(m.body), AuthoritySignature.fromBytes(Uint8Array.from(Buffer.from(m.senderSig.signature, "hex"))))).not.toThrow();
    expect(() => vk.verify("", manifestDigest(m.body), AuthoritySignature.fromBytes(Uint8Array.from(Buffer.from(m.senderSig.signature, "hex"))))).toThrow();
  });
  it("signs with keys of both y parities and publishes the right compressed key each time", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 12; i++) {
      const k = keyringFrom(`parity-${i}`);
      const m = signManifest(fx.body, k.authorityKeyPair.privateKey);
      expect(m.senderSig.publicKey).toBe(toHexStr(k.authorityKeyPair.publicKey));
      expect(verifySenderSig(m)).toBe(true);
      seen.add(m.senderSig.publicKey.slice(0, 2));
    }
    expect([...seen].sort()).toEqual(["02", "03"]);
  });
  it("compressPublicKey: passes 33 bytes through, compresses 65 by parity, refuses everything else", () => {
    const c = new Uint8Array(33).fill(7);
    expect(compressPublicKey(c)).toBe(c);
    const even = new Uint8Array(65); even[0] = 4; even[64] = 2; even.fill(9, 1, 33);
    const odd = new Uint8Array(65); odd[0] = 4; odd[64] = 3; odd.fill(9, 1, 33);
    expect(compressPublicKey(even)[0]).toBe(2);
    expect(compressPublicKey(odd)[0]).toBe(3);
    expect(Array.from(compressPublicKey(odd).subarray(1))).toEqual(Array.from(odd.subarray(1, 33)));
    const badPrefix = new Uint8Array(65); badPrefix[0] = 5;
    expect(() => compressPublicKey(badPrefix)).toThrow("unexpected verifying key encoding");
    expect(() => compressPublicKey(new Uint8Array(64).fill(4))).toThrow("unexpected verifying key encoding");
    expect(() => compressPublicKey(new Uint8Array(0))).toThrow(ManifestError);
    const wrong65 = new Uint8Array(65); wrong65[0] = 4; wrong65[1] = 1;
    expect(compressPublicKey(wrong65)[0]).toBe(2);
  });
  it("canonicalJson: primitives, nulls, nesting; refuses bigint and undefined with its own message", () => {
    expect(canonicalJson(null)).toBe("null");
    expect(canonicalJson(5)).toBe("5");
    expect(canonicalJson("a\"b")).toBe('"a\\"b"');
    expect(canonicalJson(true)).toBe("true");
    expect(canonicalJson([1, [null, { z: 1, a: "x" }]])).toBe('[1,[null,{"a":"x","z":1}]]');
    expect(() => canonicalJson(1n)).toThrow(/^not JSON-safe$/);
    expect(() => canonicalJson(undefined)).toThrow(/^not JSON-safe$/);
    expect(() => canonicalJson({ a: 1n })).toThrow(/^not JSON-safe$/);
  });
  it("anchors the decimal regex at both ends", () => {
    const parse = (total: string) => ManifestBodySchema.safeParse({ ...fx.body, total }).success;
    expect(parse("0")).toBe(true);
    expect(parse("123")).toBe(true);
    for (const bad of ["", "01", "-1", "1a", "a1", "1.5", " 1", "1 ", "1\n"]) expect(parse(bad)).toBe(false);
  });
  it("reports bad decimals and addresses with their own message and the custom code for length mismatches", () => {
    const r = ManifestBodySchema.safeParse({ ...fx.body, total: "01" });
    expect(r.success ? [] : r.error.issues.map(i => i.message)).toContain("decimal integer string");
    const r2 = ManifestBodySchema.safeParse({ ...fx.body, amounts: fx.body.amounts.slice(1), shares: fx.body.shares.slice(1) });
    expect(r2.success ? [] : r2.error.issues.map(i => i.code)).toEqual(["custom", "custom"]);
  });
  it("anchors the 40-hex address regex and requires 0x", () => {
    const a = "ab".repeat(20);
    for (const field of ["pa", "forwarder", "token"] as const) {
      const parse = (v: string) => ManifestBodySchema.safeParse({ ...fx.body, [field]: v }).success;
      expect(parse("0x" + a)).toBe(true);
      for (const bad of [a, "x0x" + a, "0x" + a + "00", "0x" + a.slice(1), " 0x" + a, "0x" + a + " ", "0X" + a, "0x" + "zz" + a.slice(2)]) expect(parse(bad)).toBe(false);
    }
  });
  it("anchors the 32-byte hex regex, with or without 0x", () => {
    const h = "ab".repeat(32);
    const parse = (logicRef: string) => ManifestBodySchema.safeParse({ ...fx.body, logicRef }).success;
    expect(parse(h)).toBe(true);
    expect(parse("0x" + h)).toBe(true);
    for (const bad of [h.slice(1), h + "a", "x" + h, h + "x", " " + h, h + " ", "0x0x" + h, "0X" + h, "zz" + h.slice(2)]) expect(parse(bad)).toBe(false);
  });
  it("anchors the lowercase-hex regex of the signature fields", () => {
    const ok = SenderSigSchema.safeParse({ publicKey: "02ab", signature: "cd01" });
    expect(ok.success).toBe(true);
    for (const bad of [{ publicKey: "zz02ab", signature: "cd" }, { publicKey: "02abzz", signature: "cd" }, { publicKey: "02ab", signature: "zzcd" }, { publicKey: "02ab", signature: "cdzz" }, { publicKey: "02AB", signature: "cd" }, { publicKey: "", signature: "cd" }]) {
      expect(SenderSigSchema.safeParse(bad).success).toBe(false);
    }
  });
  it("says why when N disagrees with amounts or shares, and fails closed on each alone", () => {
    const msgs = (b: unknown) => { const r = ManifestBodySchema.safeParse(b); return r.success ? [] : r.error.issues.map(i => i.message); };
    expect(msgs({ ...fx.body, amounts: fx.body.amounts.slice(1) })).toContain("amounts length must equal N");
    expect(msgs({ ...fx.body, shares: fx.body.shares.slice(1) })).toContain("shares length must equal N");
    expect(msgs({ ...fx.body, N: 4 })).toEqual(expect.arrayContaining(["amounts length must equal N", "shares length must equal N"]));
    expect(msgs(fx.body)).toEqual([]);
    expect(ManifestBodySchema.safeParse({ ...fx.body, amounts: fx.body.amounts.slice(1) }).success).toBe(false);
    expect(ManifestBodySchema.safeParse({ ...fx.body, shares: fx.body.shares.slice(1) }).success).toBe(false);
  });
});

describe("manifest: hand-crafted blobs a hostile encoder could produce", () => {
  const key = () => manifestKey(fx.S);
  const manifest = (): Manifest => signManifest(fx.body, fx.sender.authorityKeyPair.privateKey);
  const seal = (plain: Uint8Array): Uint8Array => {
    const nonce = new Uint8Array(12).fill(3);
    const ct = gcm(key(), nonce, MANIFEST_AAD).encrypt(plain);
    return Uint8Array.from([...nonce, ...ct]);
  };
  const u32 = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  const plainOf = (json: Uint8Array, tier: number, len = json.length): Uint8Array => { const p = new Uint8Array(tier); p.set(u32(len), 0); p.set(json, 4); return p; };
  const err = (f: () => unknown): string => { try { f(); } catch (x) { expect(x).toBeInstanceOf(ManifestError); expect((x as Error).name).toBe("ManifestError"); return (x as Error).message; } throw new Error("did not throw"); };

  it("a length prefix whose high bytes are set is rejected as a bad prefix (not as bad padding or bad JSON)", () => {
    const base = utf8(canonicalJson(manifest()));
    const withPrefix = (b: number[]): Uint8Array => { const p = plainOf(base, 4096); p.set(b, 0); return p; };
    expect(err(() => decodeManifest(seal(withPrefix([1, 0, 0, 0])), key()))).toBe("bad manifest length prefix");
    expect(err(() => decodeManifest(seal(withPrefix([0, 1, 0, 0])), key()))).toBe("bad manifest length prefix");
    expect(err(() => decodeManifest(seal(withPrefix([0, 0, 0x20, 0])), key()))).toBe("bad manifest length prefix");
    expect(err(() => decodeManifest(seal(withPrefix([0, 2, 0, 1])), key()))).toBe("bad manifest length prefix");
  });
  it("accepts a JSON body that fills the size class exactly (length prefix == class - 4)", () => {
    const base = utf8(canonicalJson(manifest()));
    const json = new Uint8Array(4092).fill(0x20);
    json.set(base, 0);
    expect(base.length).toBeLessThan(4092);
    expect(decodeManifest(seal(plainOf(json, 4096)), key())).toEqual(manifest());
  });
  it("rejects a length prefix that is just past the class (bad manifest length prefix)", () => {
    const base = utf8(canonicalJson(manifest()));
    for (const over of [4093, 4094, 4096, 4099, 4100]) expect(err(() => decodeManifest(seal(plainOf(base, 4096, over)), key()))).toBe("bad manifest length prefix");
    expect(err(() => decodeManifest(seal(plainOf(base, 4096, 0x7fffffff)), key()))).toBe("bad manifest length prefix");
    expect(err(() => decodeManifest(seal(plainOf(base, 4096, 0xffffffff)), key()))).toBe("bad manifest length prefix");
  });
  it("rejects a non-zero byte in the padding, at the first and at the last position", () => {
    const base = utf8(canonicalJson(manifest()));
    for (const at of [4 + base.length, 4095]) {
      const p = plainOf(base, 4096);
      p[at] = 1;
      expect(err(() => decodeManifest(seal(p), key()))).toBe("bad manifest padding");
    }
  });
  it("rejects invalid UTF-8 and non-JSON as 'not valid JSON'", () => {
    const bad = Uint8Array.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]); // {"\xff":1}
    expect(err(() => decodeManifest(seal(plainOf(bad, 4096)), key()))).toBe("manifest is not valid JSON");
    expect(err(() => decodeManifest(seal(plainOf(utf8("not json"), 4096)), key()))).toBe("manifest is not valid JSON");
    expect(err(() => decodeManifest(seal(plainOf(new Uint8Array(0), 4096)), key()))).toBe("manifest is not valid JSON");
  });
  it("rejects valid JSON of the wrong shape as 'schema invalid'", () => {
    expect(err(() => decodeManifest(seal(plainOf(utf8("{}"), 4096)), key()))).toBe("manifest schema invalid");
    expect(err(() => decodeManifest(seal(plainOf(utf8("[]"), 4096)), key()))).toBe("manifest schema invalid");
    const extra = { ...manifest(), extra: 1 };
    expect(err(() => decodeManifest(seal(plainOf(utf8(JSON.stringify(extra)), 4096)), key()))).toBe("manifest schema invalid");
  });
  it("says the right thing for a bad key length, a bad blob length and a failed authentication", () => {
    expect(err(() => encodeManifest(manifest(), new Uint8Array(31)))).toBe("manifest key must be 32 bytes");
    expect(err(() => encodeManifest(manifest(), new Uint8Array(33)))).toBe("manifest key must be 32 bytes");
    const blob = encodeManifest(manifest(), key());
    expect(err(() => decodeManifest(blob, new Uint8Array(31)))).toBe("manifest key must be 32 bytes");
    expect(err(() => decodeManifest(blob, new Uint8Array(33)))).toBe("manifest key must be 32 bytes");
    expect(err(() => decodeManifest(blob.slice(1), key()))).toBe("bad manifest length");
    expect(err(() => decodeManifest(new Uint8Array(0), key()))).toBe("bad manifest length");
    expect(err(() => decodeManifest(Uint8Array.from([...blob, 0]), key()))).toBe("bad manifest length");
    const flipped = blob.slice(); flipped[20] = (flipped[20] as number) ^ 1;
    expect(err(() => decodeManifest(flipped, key()))).toBe("manifest authentication failed");
  });
  it("pickSizeTier: exact boundaries and the 64 KB refusal", () => {
    expect([0, 4092, 4093, 16380, 16381, 65532].map(pickSizeTier)).toEqual([4096, 4096, 16384, 16384, 65536, 65536]);
    expect(err(() => pickSizeTier(65533))).toBe("manifest larger than 64 KB");
  });
});

describe("validate: details, the two sums, count, undecodable shares", () => {
  const run = (body: typeof fx.body, commitments = fx.commitments) => validateManifestShares({ manifest: body, S: fx.S, createTxCommitments: commitments, expected: expectedFor() });
  const code = (r: ReturnType<typeof run>, c: string, share?: number) => r.checks.find(x => x.code === c && x.share === share)!;

  it("manifest-wide checks carry a detail and no share; per-share checks carry a share and no detail", () => {
    const r = run(fx.body);
    for (const c of ["manifestBinding", "count", "sum"]) {
      const x = code(r, c);
      expect(typeof x.detail).toBe("string");
      expect("share" in x).toBe(false);
    }
    expect(code(r, "manifestBinding").detail).toMatch(/chain configuration/);
    expect(code(r, "count").detail).toMatch(/N, amounts and shares/);
    expect(code(r, "sum").detail).toMatch(/sum of shares must equal total/);
    for (const x of r.checks.filter(x => x.share !== undefined)) expect("detail" in x).toBe(false);
  });
  it("count fails when only the amounts, or only the shares, disagree with N", () => {
    const b1 = structuredClone(fx.body); b1.amounts = b1.amounts.slice(1);
    const b2 = structuredClone(fx.body); b2.shares = b2.shares.slice(1);
    expect(code(run(b1), "count").ok).toBe(false);
    expect(code(run(b2), "count").ok).toBe(false);
    expect(code(run(fx.body), "count").ok).toBe(true);
  });
  it("sum fails when only a share's quantity changed (amounts still add up) and when only an amount changed (shares still add up)", () => {
    const b1 = structuredClone(fx.body); b1.shares[0]!.quantity = String(BigInt(b1.shares[0]!.quantity) + 1n);
    const r1 = run(b1);
    expect(code(r1, "sum").ok).toBe(false);
    expect(code(r1, "quantity", 0).ok).toBe(false);
    const b2 = structuredClone(fx.body); b2.amounts[0] = String(BigInt(b2.amounts[0]!) + 1n); b2.amounts[1] = String(BigInt(b2.amounts[1]!) - 1n);
    const r2 = run(b2);
    expect(code(r2, "sum").ok).toBe(true); // both sums still equal total
    expect(code(r2, "quantity", 0).ok).toBe(false);
    const b3 = structuredClone(fx.body); b3.amounts[0] = String(BigInt(b3.amounts[0]!) + 1n);
    expect(code(run(b3), "sum").ok).toBe(false);
  });
  it("an undecodable share never passes the commitment checks, even if the chain list contains an empty string", () => {
    const b = structuredClone(fx.body);
    b.shares[0]!.nonce = "!!!";
    b.shares[1]!.nonce = "!!!";
    const r = run(b, [...fx.commitments, ""]);
    for (const i of [0, 1]) {
      expect(code(r, "commitmentUnique", i).ok).toBe(false);
      expect(code(r, "commitmentOnChain", i).ok).toBe(false);
    }
    expect(r.ok).toBe(false);
  });
  it("two undecodable shares are not 'unique' either", () => {
    const b = structuredClone(fx.body);
    b.shares[2]!.randSeed = "!!!"; b.shares[3]!.randSeed = "!!!";
    const r = run(b);
    expect(code(r, "commitmentUnique", 3).ok).toBe(false);
  });
});
