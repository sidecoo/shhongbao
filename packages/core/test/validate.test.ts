import { describe, expect, it, beforeAll } from "vitest";
import fc from "fast-check";
import { base64 } from "@scure/base";
import { validateManifestShares, type CheckCode, type Expected, type ManifestBody } from "../src/index.js";
import { expectedFor, makeFixture, type Fixture } from "./helpers.js";

let fx: Fixture;
beforeAll(async () => { fx = await makeFixture(); });

const clone = (b: ManifestBody): ManifestBody => structuredClone(b);
const run = (body: ManifestBody, commitments = fx.commitments, S = fx.S, expected: Expected = expectedFor()) =>
  validateManifestShares({ manifest: body, S, createTxCommitments: commitments, expected });
const failed = (r: ReturnType<typeof run>) => r.failures.map(f => `${f.code}${f.share === undefined ? "" : "#" + f.share}`);
const otherB64 = base64.encode(new Uint8Array(32).fill(9));

describe("validateManifestShares", () => {
  it("accepts an honest manifest and reports every check as ok", () => {
    const r = run(fx.body);
    expect(r.ok).toBe(true);
    expect(r.failures).toEqual([]);
    expect(r.checks.length).toBe(3 + 8 * fx.body.N);
  });
  it("reports a wrong logicRef on exactly that share", () => {
    const b = clone(fx.body);
    b.shares[2]!.logicRef = otherB64;
    const r = run(b);
    expect(r.ok).toBe(false);
    expect(failed(r)).toContain("logicRef#2");
    expect(r.failures.every(f => f.share === 2)).toBe(true);
  });
  it("reports a wrong labelRef (different token) on exactly that share", () => {
    const b = clone(fx.body);
    b.shares[0]!.labelRef = otherB64;
    expect(failed(run(b))).toContain("labelRef#0");
  });
  it("reports a share that belongs to the wrong owner (valueRef of another share)", () => {
    const b = clone(fx.body);
    b.shares[1]!.valueRef = b.shares[0]!.valueRef;
    const r = run(b);
    expect(failed(r)).toContain("valueRef#1");
    expect(failed(r)).not.toContain("valueRef#0");
  });
  it("reports a wrong owner when the link seed is not the one the shares were created for", () => {
    const r = run(fx.body, fx.commitments, new Uint8Array(32).fill(5));
    for (let i = 0; i < fx.body.N; i++) {
      expect(failed(r)).toContain(`valueRef#${i}`);
      expect(failed(r)).toContain(`nkCommitment#${i}`);
    }
  });
  it("reports a wrong nullifier key commitment", () => {
    const b = clone(fx.body);
    b.shares[3]!.nkCommitment = b.shares[4]!.nkCommitment;
    expect(failed(run(b))).toContain("nkCommitment#3");
  });
  it("reports an ephemeral share", () => {
    const b = clone(fx.body);
    b.shares[4]!.isEphemeral = true;
    const r = run(b);
    expect(failed(r)).toContain("notEphemeral#4");
    expect(failed(r)).toContain("commitmentOnChain#4");
  });
  it("reports a duplicate commitment on the second occurrence", () => {
    const b = clone(fx.body);
    b.shares[3] = structuredClone(b.shares[2]!);
    const r = run(b);
    expect(failed(r)).toContain("commitmentUnique#3");
    expect(failed(r)).not.toContain("commitmentUnique#2");
  });
  it("reports an amount that differs from amounts[i]", () => {
    const b = clone(fx.body);
    b.amounts[1] = String(BigInt(b.amounts[1]!) + 1n);
    const r = run(b);
    expect(failed(r)).toContain("quantity#1");
    expect(failed(r)).toContain("sum");
  });
  it("reports a total that differs from the sum of shares and nothing else", () => {
    const b = clone(fx.body);
    b.total = String(BigInt(b.total) + 1n);
    expect(failed(run(b))).toEqual(["sum"]);
  });
  it("reports a commitment that is missing from the createTx commitments and nothing else", () => {
    const missing = fx.commitments.filter((_, i) => i !== 2);
    const r = run(fx.body, missing);
    expect(failed(r)).toEqual(["commitmentOnChain#2"]);
  });
  it("accepts on-chain commitments written with a 0x prefix and upper case", () => {
    expect(run(fx.body, fx.commitments.map(c => "0x" + c.toUpperCase())).ok).toBe(true);
  });
  it("reports a manifest that does not match the expected chain configuration", () => {
    for (const bad of [{ chainId: 97 }, { logicRef: "11".repeat(32) }, { forwarder: "0x" + "22".repeat(20) }, { token: "0x" + "33".repeat(20) }]) {
      expect(failed(run(fx.body, fx.commitments, fx.S, { ...expectedFor(), ...bad }))).toContain("manifestBinding");
    }
  });
  it("reports a share count that disagrees with N", () => {
    const b = clone(fx.body);
    b.N = 4;
    expect(failed(run(b))).toContain("count");
  });
  it("reports garbage base64 in a share field as a failure instead of throwing", () => {
    const b = clone(fx.body);
    b.shares[0]!.valueRef = "!!!not base64!!!";
    expect(failed(run(b))).toContain("valueRef#0");
  });
  it("reports the expected failing check for any share and any single-field corruption (property)", () => {
    const kinds: { code: CheckCode; mutate: (b: ManifestBody, i: number) => void }[] = [
      { code: "logicRef", mutate: (b, i) => { b.shares[i]!.logicRef = otherB64; } },
      { code: "labelRef", mutate: (b, i) => { b.shares[i]!.labelRef = otherB64; } },
      { code: "valueRef", mutate: (b, i) => { b.shares[i]!.valueRef = otherB64; } },
      { code: "nkCommitment", mutate: (b, i) => { b.shares[i]!.nkCommitment = otherB64; } },
      { code: "notEphemeral", mutate: (b, i) => { b.shares[i]!.isEphemeral = true; } },
      { code: "quantity", mutate: (b, i) => { b.amounts[i] = String(BigInt(b.amounts[i]!) + 1n); } },
    ];
    fc.assert(fc.property(fc.integer({ min: 0, max: fx.body.N - 1 }), fc.constantFrom(...kinds), (i, kind) => {
      const b = clone(fx.body);
      kind.mutate(b, i);
      const r = run(b);
      expect(r.ok).toBe(false);
      expect(r.failures.some(f => f.code === kind.code && f.share === i)).toBe(true);
    }), { numRuns: 60 });
  });
});
