import {
  AuthorityVerifyingKey, NullifierKey, Resource, calculateLabelRef, calculateValueRefFromAuth, extractUserPublicKeys,
  type EncodedResource,
} from "@anomaorg/anoma-app-sdk";
import { base64 } from "@scure/base";
import { shareKeyring } from "./derive.js";
import { normHex, toHexStr } from "./bytes.js";
import type { ManifestBody, ShareResource } from "./manifest.js";

export type CheckCode =
  | "manifestBinding" | "count" | "sum"
  | "logicRef" | "labelRef" | "valueRef" | "nkCommitment" | "notEphemeral" | "quantity"
  | "commitmentUnique" | "commitmentOnChain";

export interface CheckResult {
  code: CheckCode;
  /** Share index, or undefined for manifest-wide checks. */
  share?: number;
  ok: boolean;
  detail?: string;
}

export interface Expected {
  chainId: number;
  /** Transfer logic ref from the chain configuration (hex, 32 bytes). */
  logicRef: string;
  forwarder: string;
  token: string;
  /** Protocol Adapter contract address from trusted chain configuration (SHB-M01). */
  protocolAdapter?: string;
  /** Token decimals from trusted token registry (SHB-M01). */
  decimals?: number;
  /** Optional minimum economic share floor (e.g. 3x claim fee). */
  minShareAmount?: bigint;
}

export interface ValidateInput {
  manifest: ManifestBody;
  S: Uint8Array;
  /** `ActionExecuted.commitments[]` of the createTx, supplied by the caller (no network here). */
  createTxCommitments: string[];
  expected: Expected;
}

export interface ValidateResult {
  ok: boolean;
  checks: CheckResult[];
  failures: CheckResult[];
}

/** Hex of a base64 field; "" if it is not valid base64 (so the comparison fails). */
const b64Hex = (s: string): string => {
  try { return toHexStr(base64.decode(s)); } catch { return ""; }
};
const eqHex = (a: string, b: string): boolean => normHex(a) === normHex(b);
const eqAddr = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

function toEncoded(r: ShareResource): EncodedResource {
  return { ...r, quantity: BigInt(r.quantity) };
}

/**
 * Spec 3.3.2, share by share. Returns every check (never short-circuits) so the UI can say which one failed.
 * Checks, per share i: logicRef, labelRef = H(forwarder || token), valueRef = H(K_i.authorityVK || K_i.encPK),
 * nkCommitment = commit(K_i.nk), isEphemeral = false, quantity = amounts[i], commitment is in createTx.
 * Manifest-wide: header matches expected chain config, count, no duplicate commitment, sum = total.
 */
export function validateManifestShares(input: ValidateInput): ValidateResult {
  const { manifest: m, S, createTxCommitments, expected } = input;
  const checks: CheckResult[] = [];
  const push = (code: CheckCode, ok: boolean, share?: number, detail?: string): void => {
    checks.push({ code, ok, ...(share === undefined ? {} : { share }), ...(detail ? { detail } : {}) });
  };

  push("manifestBinding",
    m.chainId === expected.chainId
      && eqHex(m.logicRef, expected.logicRef)
      && eqAddr(m.forwarder, expected.forwarder)
      && eqAddr(m.token, expected.token)
      && (expected.protocolAdapter === undefined || eqAddr(m.pa, expected.protocolAdapter))
      && (expected.decimals === undefined || m.decimals === expected.decimals)
      && m.expiresAt >= m.createdAt,
    undefined, "chainId, pa, logicRef, forwarder, token, decimals and expiry window must match the chain configuration");
  push("count", m.shares.length === m.N && m.amounts.length === m.N, undefined, "N, amounts and shares must agree");

  const labelRef = calculateLabelRef(expected.forwarder as `0x${string}`, expected.token as `0x${string}`).toHex();
  const onChain = new Set(createTxCommitments.map(normHex));
  const seen = new Set<string>();
  let sum = 0n;

  m.shares.forEach((share, i) => {
    let commitment = "";
    try {
      const enc = toEncoded(share);
      commitment = normHex(Resource.decode(enc).commitment().toHex());
    } catch {
      commitment = "";
    }
    const K = shareKeyring(S, i);
    const pub = extractUserPublicKeys(K);
    const wantValueRef = calculateValueRefFromAuth(new AuthorityVerifyingKey(pub.authorityPublicKey), `0x${toHexStr(pub.encryptionPublicKey)}`).toHex();
    const wantNk = new NullifierKey(K.nullifierKeyPair.nk).commit().inner().toHex();

    push("logicRef", eqHex(b64Hex(share.logicRef), expected.logicRef), i);
    push("labelRef", eqHex(b64Hex(share.labelRef), labelRef), i);
    push("valueRef", eqHex(b64Hex(share.valueRef), wantValueRef), i);
    push("nkCommitment", eqHex(b64Hex(share.nkCommitment), wantNk), i);
    push("notEphemeral", share.isEphemeral === false, i);
    const qty = BigInt(share.quantity);
    push("quantity",
      m.amounts[i] !== undefined
        && share.quantity === m.amounts[i]
        && qty > 0n
        && (expected.minShareAmount === undefined || qty >= expected.minShareAmount),
      i);
    push("commitmentUnique", commitment !== "" && !seen.has(commitment), i);
    seen.add(commitment);
    push("commitmentOnChain", commitment !== "" && onChain.has(commitment), i);
    sum += BigInt(share.quantity);
  });

  push("sum", sum === BigInt(m.total) && m.amounts.reduce((a, x) => a + BigInt(x), 0n) === BigInt(m.total), undefined, "sum of shares must equal total");
  const failures = checks.filter(c => !c.ok);
  return { ok: failures.length === 0, checks, failures };
}
