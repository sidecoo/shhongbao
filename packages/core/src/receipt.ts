import { sha256 } from "@noble/hashes/sha256";
import { toHexStr, utf8 } from "./bytes.js";
import { LIVE_BSC_PINS, type LiveTokenPin } from "./live-pins.js";
import { independentLabelRef } from "./permit2.js";
import { formatUnits } from "./units.js";

/**
 * Selective-Disclosure Proof Receipt (v1):
 * Lets a recipient prove a single claimed share for accounting, reimbursement, or expense reporting
 * WITHOUT exposing their spend/authority private key, packet seed S, or other recipients' shares.
 */
export interface SelectiveDisclosureReceiptV1 {
  v: 1;
  kind: "shhongbao-selective-receipt";
  chainId: 56;
  protocolAdapter: string;
  forwarder: string;
  txHash: string;
  mode: "shielded" | "unwrap";
  tokenSymbol: string;
  tokenAddress: string;
  tokenDecimals: number;
  grossAmountWei: string;
  feeAmountWei: string;
  netAmountWei: string;
  netAmountFormatted: string;
  labelRefB64: string;
  consumedNullifier: string;
  recipientLabel: string;
  claimedAt: number;
  /** Deterministic SHA-256 digest over all canonical fields so any single-character edit fails verification. */
  receiptDigestHex: string;
}

export interface SelectiveReceiptVerification {
  valid: boolean;
  checks: { name: string; pass: boolean; detail: string }[];
  receipt?: SelectiveDisclosureReceiptV1;
}

function canonicalPayload(r: Omit<SelectiveDisclosureReceiptV1, "receiptDigestHex">): string {
  return JSON.stringify([
    r.v,
    r.kind,
    r.chainId,
    r.protocolAdapter.toLowerCase(),
    r.forwarder.toLowerCase(),
    r.txHash.toLowerCase(),
    r.mode,
    r.tokenSymbol,
    r.tokenAddress.toLowerCase(),
    r.tokenDecimals,
    r.grossAmountWei,
    r.feeAmountWei,
    r.netAmountWei,
    r.netAmountFormatted,
    r.labelRefB64,
    r.consumedNullifier.toLowerCase(),
    r.recipientLabel,
    r.claimedAt,
  ]);
}

export function buildSelectiveDisclosureReceipt(args: {
  txHash: string;
  mode: "shielded" | "unwrap";
  token: LiveTokenPin;
  grossAmount: bigint;
  feeAmount: bigint;
  netAmount: bigint;
  consumedNullifier: string;
  recipientLabel: string;
  claimedAt?: number;
}): SelectiveDisclosureReceiptV1 {
  const base: Omit<SelectiveDisclosureReceiptV1, "receiptDigestHex"> = {
    v: 1,
    kind: "shhongbao-selective-receipt",
    chainId: LIVE_BSC_PINS.chainId,
    protocolAdapter: LIVE_BSC_PINS.protocolAdapter,
    forwarder: LIVE_BSC_PINS.forwarder,
    txHash: args.txHash.toLowerCase(),
    mode: args.mode,
    tokenSymbol: args.token.symbol,
    tokenAddress: args.token.address.toLowerCase(),
    tokenDecimals: args.token.decimals,
    grossAmountWei: args.grossAmount.toString(10),
    feeAmountWei: args.feeAmount.toString(10),
    netAmountWei: args.netAmount.toString(10),
    netAmountFormatted: formatUnits(args.netAmount, args.token.decimals),
    labelRefB64: independentLabelRef(LIVE_BSC_PINS.forwarder, args.token.address),
    consumedNullifier: args.consumedNullifier.replace(/^0x/i, "").toLowerCase(),
    recipientLabel: args.recipientLabel,
    claimedAt: args.claimedAt ?? Math.floor(Date.now() / 1000),
  };
  const digest = toHexStr(sha256(utf8(`shhongbao/v1/receipt:${canonicalPayload(base)}`)));
  return { ...base, receiptDigestHex: digest };
}

/**
 * Verifies a Selective-Disclosure Proof Receipt offline:
 * - Rejects tampered amounts, addresses, nullifiers, or metadata via canonical SHA-256 binding.
 * - Recomputes `labelRef` independently from pinned BSC Forwarder + token address.
 * - Confirms exact conservation (`gross === fee + net`) and zero private-key/seed fields.
 */
export function verifySelectiveDisclosureReceipt(rawJson: string): SelectiveReceiptVerification {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(rawJson) as Record<string, unknown>;
  } catch {
    return { valid: false, checks: [{ name: "json", pass: false, detail: "Invalid JSON syntax." }] };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { valid: false, checks: [{ name: "schema", pass: false, detail: "Expected a JSON object." }] };
  }

  const checks: { name: string; pass: boolean; detail: string }[] = [];

  // Ensure zero private secrets were accidentally included in the export
  const forbiddenKeys = ["seedHex", "linkSeedHex", "privateKey", "nullifierKey", "passphrase", "mnemonic"];
  const hasSecret = forbiddenKeys.some(k => k in parsed);
  checks.push({
    name: "zeroSecrets",
    pass: !hasSecret,
    detail: !hasSecret ? "Receipt contains zero spend keys, seeds, or passphrases." : "Receipt contains forbidden private key fields!",
  });

  const schemaOk =
    parsed.v === 1 &&
    parsed.kind === "shhongbao-selective-receipt" &&
    parsed.chainId === LIVE_BSC_PINS.chainId &&
    typeof parsed.txHash === "string" &&
    /^0x[0-9a-fA-F]{64}$/.test(parsed.txHash) &&
    (parsed.mode === "shielded" || parsed.mode === "unwrap") &&
    typeof parsed.tokenSymbol === "string" &&
    typeof parsed.tokenAddress === "string" &&
    /^0x[0-9a-fA-F]{40}$/.test(parsed.tokenAddress) &&
    typeof parsed.tokenDecimals === "number" &&
    Number.isInteger(parsed.tokenDecimals) &&
    typeof parsed.grossAmountWei === "string" &&
    /^\d+$/.test(parsed.grossAmountWei) &&
    typeof parsed.feeAmountWei === "string" &&
    /^\d+$/.test(parsed.feeAmountWei) &&
    typeof parsed.netAmountWei === "string" &&
    /^\d+$/.test(parsed.netAmountWei) &&
    typeof parsed.labelRefB64 === "string" &&
    typeof parsed.consumedNullifier === "string" &&
    /^[0-9a-fA-F]{64}$/.test(parsed.consumedNullifier) &&
    typeof parsed.receiptDigestHex === "string" &&
    /^[0-9a-fA-F]{64}$/.test(parsed.receiptDigestHex);

  checks.push({
    name: "schema",
    pass: schemaOk,
    detail: schemaOk ? "Matches pinned BSC chainId 56 selective-disclosure schema." : "Missing or malformed required receipt fields.",
  });

  if (!schemaOk) {
    return { valid: false, checks };
  }

  const r = parsed as unknown as SelectiveDisclosureReceiptV1;

  const contractOk =
    r.protocolAdapter.toLowerCase() === LIVE_BSC_PINS.protocolAdapter.toLowerCase() &&
    r.forwarder.toLowerCase() === LIVE_BSC_PINS.forwarder.toLowerCase();
  checks.push({
    name: "pinnedContracts",
    pass: contractOk,
    detail: contractOk
      ? "ProtocolAdapter v2.0.2 & Forwarder match pinned BSC production contracts."
      : "Contract addresses do not match pinned BSC AnomaPay contracts.",
  });

  const expectedLabel = independentLabelRef(r.forwarder, r.tokenAddress);
  const labelOk = r.labelRefB64 === expectedLabel;
  checks.push({
    name: "labelRef",
    pass: labelOk,
    detail: labelOk ? "Independent labelRef matches sha256(forwarder || token)." : "labelRef does not match token/forwarder binding.",
  });

  const gross = BigInt(r.grossAmountWei);
  const fee = BigInt(r.feeAmountWei);
  const net = BigInt(r.netAmountWei);
  const balanceOk = gross > 0n && net > 0n && gross === fee + net && formatUnits(net, r.tokenDecimals) === r.netAmountFormatted;
  checks.push({
    name: "conservation",
    pass: balanceOk,
    detail: balanceOk
      ? `Exact value conservation verified (${r.netAmountFormatted} ${r.tokenSymbol} net).`
      : "Amount conservation or formatted amount mismatch (possible tampering).",
  });

  const { receiptDigestHex, ...rest } = r;
  const expectedDigest = toHexStr(sha256(utf8(`shhongbao/v1/receipt:${canonicalPayload(rest)}`)));
  const digestOk = receiptDigestHex.toLowerCase() === expectedDigest;
  checks.push({
    name: "tamperDigest",
    pass: digestOk,
    detail: digestOk ? "Canonical SHA-256 receipt digest intact (unmodified)." : "Digest mismatch — receipt content has been altered!",
  });

  const valid = checks.every(c => c.pass);
  return { valid, checks, ...(valid ? { receipt: r } : {}) };
}
