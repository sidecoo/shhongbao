import { NullifierKey, Resource } from "@anomaorg/anoma-app-sdk";
import { sha256 } from "@noble/hashes/sha256";
import { base64 } from "@scure/base";
import { fromHexStr, normHex, toHexStr, utf8 } from "./bytes.js";
import { ERC20_TRANSFER_TOPIC, LIVE_BSC_PINS, type LiveTokenPin } from "./live-pins.js";
import type { ShareResource } from "./manifest.js";
import { independentLabelRef } from "./permit2.js";
import { formatUnits } from "./units.js";

/** Exact keccak256 topic0 of ProtocolAdapter `ActionExecuted(bytes32,bytes32[],bytes32[],bytes32[],bytes32[])`. */
export const ACTION_EXECUTED_TOPIC =
  "0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32" as const;

/**
 * Legacy v1 Selective-Disclosure Proof Receipt (offline format-only; lacks ARM note opening).
 * Kept parseable strictly so offline/on-chain verifiers can reject unverified v1 amount claims explicitly.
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
  /** Deterministic SHA-256 format digest (offline integrity ONLY — does NOT prove on-chain authenticity). */
  receiptDigestHex: string;
}

/**
 * Cryptographic Selective-Disclosure Proof Receipt (v2):
 * Binds the claimed amount and token directly to an on-chain BSC Mainnet `ActionExecuted` event log
 * via an ARM note commitment opening (`createdNote`) and optional spent-note nullifier linkage (`consumedNote`).
 *
 * Security property:
 * - Contains ZERO seeds, ZERO authority private keys, ZERO encryption private keys, and ZERO passphrases.
 * - Changing even 1 wei in `netAmountWei` or forging a txHash/nullifier breaks either the ARM note
 *   commitment hash or its membership in the BSC Mainnet `ActionExecuted` log, failing verification closed.
 */
export interface SelectiveDisclosureReceiptV2 {
  v: 2;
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
  /** Recomputed 32-byte ARM commitment (64 lowercase hex) of `createdNote` when `createdNote` is provided. */
  createdCommitment?: string;
  /**
   * Public ARM resource opening of the created output note (ZERO spend keys, ZERO nullifierKey).
   * Verifiers recompute `Resource.decode(createdNote).commitment()` locally and check it appears
   * verbatim in BSC Mainnet `ActionExecuted.commitments[]` for `txHash`.
   */
  createdNote?: ShareResource;
  /**
   * Optional upstream BSC tx hash that created `consumedNote` (e.g. Flow B Claim B -> Flow B->C Re-Gift),
   * enabling end-to-end cryptographic in-pool linkage verification without exposing any spend key.
   */
  consumedFromTxHash?: string;
  /** Public ARM resource opening of the already-spent input note. */
  consumedNote?: ShareResource;
  /**
   * Nullifier key (64 hex) ONLY for an ALREADY-SPENT input note (`consumedNote`) whose nullifier is
   * permanently published in `txHash`. Never grants spend authority (no authority private key) and
   * allows verifiers to prove `Resource.decode(consumedNote).nullifier(nk) === consumedNullifier`.
   */
  consumedNoteNullifierKeyHex?: string;
  recipientLabel: string;
  claimedAt: number;
  /** Canonical SHA-256 format digest (offline integrity check ONLY — on-chain proof requires RPC verification). */
  receiptDigestHex: string;
}

export type SelectiveDisclosureReceipt = SelectiveDisclosureReceiptV1 | SelectiveDisclosureReceiptV2;

export interface SelectiveReceiptCheck {
  name: string;
  pass: boolean;
  detail: string;
}

export interface SelectiveReceiptVerification {
  /**
   * For offline checks (`verifySelectiveDisclosureReceiptOffline`): true ONLY means local JSON/format/math checks passed.
   * For on-chain checks (`verifySelectiveDisclosureReceiptOnChain`): true ONLY when cryptographically verified against BSC Mainnet!
   */
  valid: boolean;
  /** Strictly true ONLY after live BSC Mainnet `ActionExecuted` cryptographic commitment + nullifier verification passes. */
  authenticOnChain: boolean;
  /** Explicit verification tier so UIs never confuse unkeyed local SHA-256 format checks with on-chain proof. */
  verificationLevel: "onchain-cryptographic" | "offline-format-only" | "failed";
  /** Verified BSC Mainnet block number when `authenticOnChain === true`. */
  blockNumber?: number;
  checks: SelectiveReceiptCheck[];
  receipt?: SelectiveDisclosureReceipt;
}

export interface DecodedActionExecutedEvent {
  actionTreeRoot: string;
  nullifiers: string[];
  consumedLogicRefs: string[];
  commitments: string[];
  createdLogicRefs: string[];
}

/**
 * Pure ABI decoder for AnomaPay ProtocolAdapter v2.0.2
 * `ActionExecuted(bytes32 actionTreeRoot, bytes32[] nullifiers, bytes32[] consumedLogicRefs, bytes32[] commitments, bytes32[] createdLogicRefs)`.
 */
export function decodeActionExecutedLogData(dataHex: string): DecodedActionExecutedEvent | null {
  const clean = dataHex.replace(/^0x/i, "");
  if (clean.length < 64 * 5 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const word = (byteOffset: number): string | undefined => {
    const start = byteOffset * 2;
    return start + 64 <= clean.length ? clean.slice(start, start + 64).toLowerCase() : undefined;
  };
  const readBytes32Array = (ptrOffset: number): string[] | null => {
    const offHex = word(ptrOffset);
    if (!offHex) return null;
    const off = Number(BigInt(`0x${offHex}`));
    if (!Number.isSafeInteger(off) || off < 160 || off % 32 !== 0) return null;
    const lenHex = word(off);
    if (!lenHex) return null;
    const len = Number(BigInt(`0x${lenHex}`));
    if (!Number.isSafeInteger(len) || len < 0 || len > 1024) return null;
    const out: string[] = [];
    for (let i = 0; i < len; i++) {
      const item = word(off + 32 + i * 32);
      if (!item) return null;
      out.push(item);
    }
    return out;
  };
  const actionTreeRoot = word(0);
  if (!actionTreeRoot) return null;
  const nullifiers = readBytes32Array(32);
  const consumedLogicRefs = readBytes32Array(64);
  const commitments = readBytes32Array(96);
  const createdLogicRefs = readBytes32Array(128);
  if (!nullifiers || !consumedLogicRefs || !commitments || !createdLogicRefs) return null;
  return { actionTreeRoot, nullifiers, consumedLogicRefs, commitments, createdLogicRefs };
}

function isShareResourceShape(raw: unknown): raw is ShareResource {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const r = raw as Record<string, unknown>;
  return (
    typeof r.isEphemeral === "boolean" &&
    typeof r.quantity === "string" &&
    /^\d+$/.test(r.quantity) &&
    typeof r.logicRef === "string" &&
    r.logicRef.length > 0 &&
    typeof r.labelRef === "string" &&
    r.labelRef.length > 0 &&
    typeof r.valueRef === "string" &&
    r.valueRef.length > 0 &&
    typeof r.nonce === "string" &&
    r.nonce.length > 0 &&
    typeof r.randSeed === "string" &&
    r.randSeed.length > 0 &&
    typeof r.nkCommitment === "string" &&
    r.nkCommitment.length > 0
  );
}

function canonicalNoteTuple(note: ShareResource | undefined): unknown {
  if (!note) return null;
  return [
    note.isEphemeral,
    note.quantity,
    note.logicRef,
    note.labelRef,
    note.valueRef,
    note.nonce,
    note.randSeed,
    note.nkCommitment,
  ];
}

function canonicalPayloadV1(r: Omit<SelectiveDisclosureReceiptV1, "receiptDigestHex">): string {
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

function canonicalPayloadV2(r: Omit<SelectiveDisclosureReceiptV2, "receiptDigestHex">): string {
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
    r.createdCommitment ? r.createdCommitment.toLowerCase() : null,
    canonicalNoteTuple(r.createdNote),
    r.consumedFromTxHash ? r.consumedFromTxHash.toLowerCase() : null,
    canonicalNoteTuple(r.consumedNote),
    r.consumedNoteNullifierKeyHex ? r.consumedNoteNullifierKeyHex.toLowerCase() : null,
    r.recipientLabel,
    r.claimedAt,
  ]);
}

/** Computes the ARM commitment (64 lowercase hex) of a public `ShareResource` note opening. */
export function computeNoteCommitmentHex(note: ShareResource): string {
  return Resource.decode({ ...note, quantity: BigInt(note.quantity) }).commitment().toHex().toLowerCase();
}

/** Computes the ARM nullifier (64 lowercase hex) of a `ShareResource` given its 32-byte nullifier key hex. */
export function computeNoteNullifierHex(note: ShareResource, nullifierKeyHex: string): string {
  const nkBytes = fromHexStr(normHex(nullifierKeyHex));
  if (nkBytes.length !== 32) throw new RangeError("nullifierKeyHex must be 32 bytes (64 hex chars)");
  return Resource.decode({ ...note, quantity: BigInt(note.quantity) })
    .nullifier(new NullifierKey(nkBytes))
    .toHex()
    .toLowerCase();
}

/** Computes the base64 `nkCommitment` corresponding to a 32-byte nullifier key hex. */
export function computeNullifierKeyCommitmentB64(nullifierKeyHex: string): string {
  const nkBytes = fromHexStr(normHex(nullifierKeyHex));
  if (nkBytes.length !== 32) throw new RangeError("nullifierKeyHex must be 32 bytes (64 hex chars)");
  return base64.encode(new NullifierKey(nkBytes).commit().inner().toBytes());
}

/**
 * Builds a cryptographic v2 Selective-Disclosure Proof Receipt.
 * When `createdNote` is provided (always populated for shielded claims), embeds the public ARM note opening
 * and its commitment so anyone can verify the exact token + amount against BSC Mainnet `ActionExecuted` logs
 * without ever receiving any spend key, seed, or passphrase.
 */
export function buildSelectiveDisclosureReceipt(args: {
  txHash: string;
  mode: "shielded" | "unwrap";
  token: LiveTokenPin;
  grossAmount: bigint;
  feeAmount: bigint;
  netAmount: bigint;
  consumedNullifier: string;
  recipientLabel: string;
  createdNote?: ShareResource;
  createdCommitment?: string;
  consumedFromTxHash?: string;
  consumedNote?: ShareResource;
  consumedNoteNullifierKeyHex?: string;
  claimedAt?: number;
}): SelectiveDisclosureReceiptV2 {
  const resolvedCommitment =
    args.createdCommitment?.replace(/^0x/i, "").toLowerCase() ??
    (args.createdNote ? computeNoteCommitmentHex(args.createdNote) : undefined);

  const base: Omit<SelectiveDisclosureReceiptV2, "receiptDigestHex"> = {
    v: 2,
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
    ...(resolvedCommitment ? { createdCommitment: resolvedCommitment } : {}),
    ...(args.createdNote ? { createdNote: args.createdNote } : {}),
    ...(args.consumedFromTxHash ? { consumedFromTxHash: args.consumedFromTxHash.toLowerCase() } : {}),
    ...(args.consumedNote ? { consumedNote: args.consumedNote } : {}),
    ...(args.consumedNoteNullifierKeyHex
      ? { consumedNoteNullifierKeyHex: args.consumedNoteNullifierKeyHex.replace(/^0x/i, "").toLowerCase() }
      : {}),
    recipientLabel: args.recipientLabel,
    claimedAt: args.claimedAt ?? Math.floor(Date.now() / 1000),
  };
  const digest = toHexStr(sha256(utf8(`shhongbao/v2/receipt:${canonicalPayloadV2(base)}`)));
  return { ...base, receiptDigestHex: digest };
}

/**
 * Performs OFFLINE format, zero-secret, math, and local ARM note-opening consistency checks.
 *
 * IMPORTANT SECURITY INVARIANT:
 * - An unkeyed local SHA-256 digest CANNOT prove that a transaction, nullifier, or amount actually exists
 *   on BNB Smart Chain (anyone could edit the JSON and recompute SHA-256 locally!).
 * - Therefore, this offline helper ALWAYS returns `authenticOnChain: false` and `verificationLevel: "offline-format-only"`
 *   (or `"failed"`). Call `verifySelectiveDisclosureReceiptOnChain()` to prove authenticity against live BSC RPC!
 */
export function verifySelectiveDisclosureReceiptOffline(rawJson: string): SelectiveReceiptVerification {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(rawJson) as Record<string, unknown>;
  } catch {
    return {
      valid: false,
      authenticOnChain: false,
      verificationLevel: "failed",
      checks: [{ name: "json", pass: false, detail: "Invalid JSON syntax." }],
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      valid: false,
      authenticOnChain: false,
      verificationLevel: "failed",
      checks: [{ name: "schema", pass: false, detail: "Expected a JSON object." }],
    };
  }

  const checks: SelectiveReceiptCheck[] = [];

  // Strictly forbid spend keys, seeds, passphrases, and generic private keys
  const forbiddenKeys = [
    "seedHex",
    "linkSeedHex",
    "effectiveSeedHex",
    "privateKey",
    "authorityPrivateKey",
    "encryptionPrivateKey",
    "nullifierKey",
    "passphrase",
    "mnemonic",
  ];
  const hasSecret = forbiddenKeys.some(k => k in parsed);
  checks.push({
    name: "zeroSecrets",
    pass: !hasSecret,
    detail: !hasSecret
      ? "Receipt contains zero spend/authority keys, seeds, or passphrases."
      : "Receipt contains forbidden private key or seed fields!",
  });

  const isV1 = parsed.v === 1;
  const isV2 = parsed.v === 2;
  const baseSchemaOk =
    (isV1 || isV2) &&
    parsed.kind === "shhongbao-selective-receipt" &&
    parsed.chainId === LIVE_BSC_PINS.chainId &&
    typeof parsed.protocolAdapter === "string" &&
    typeof parsed.forwarder === "string" &&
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
    typeof parsed.netAmountFormatted === "string" &&
    typeof parsed.labelRefB64 === "string" &&
    typeof parsed.consumedNullifier === "string" &&
    /^[0-9a-fA-F]{64}$/.test(parsed.consumedNullifier) &&
    typeof parsed.recipientLabel === "string" &&
    typeof parsed.claimedAt === "number" &&
    typeof parsed.receiptDigestHex === "string" &&
    /^[0-9a-fA-F]{64}$/.test(parsed.receiptDigestHex);

  const v2FieldsOk =
    !isV2 ||
    ((parsed.createdCommitment === undefined ||
      (typeof parsed.createdCommitment === "string" && /^[0-9a-fA-F]{64}$/.test(parsed.createdCommitment))) &&
      (parsed.createdNote === undefined || isShareResourceShape(parsed.createdNote)) &&
      (parsed.consumedFromTxHash === undefined ||
        (typeof parsed.consumedFromTxHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(parsed.consumedFromTxHash))) &&
      (parsed.consumedNote === undefined || isShareResourceShape(parsed.consumedNote)) &&
      (parsed.consumedNoteNullifierKeyHex === undefined ||
        (typeof parsed.consumedNoteNullifierKeyHex === "string" &&
          /^[0-9a-fA-F]{64}$/.test(parsed.consumedNoteNullifierKeyHex))));

  const schemaOk = baseSchemaOk && v2FieldsOk;
  checks.push({
    name: "schema",
    pass: schemaOk,
    detail: schemaOk
      ? `Matches pinned BSC chainId 56 selective-disclosure v${String(parsed.v)} schema.`
      : "Missing or malformed required receipt fields.",
  });

  if (!schemaOk) {
    return { valid: false, authenticOnChain: false, verificationLevel: "failed", checks };
  }

  const r = parsed as unknown as SelectiveDisclosureReceipt;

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
    detail: labelOk
      ? "Independent labelRef matches sha256(forwarder || token)."
      : "labelRef does not match token/forwarder binding.",
  });

  const gross = BigInt(r.grossAmountWei);
  const fee = BigInt(r.feeAmountWei);
  const net = BigInt(r.netAmountWei);
  const balanceOk =
    gross > 0n && net > 0n && gross === fee + net && formatUnits(net, r.tokenDecimals) === r.netAmountFormatted;
  checks.push({
    name: "conservation",
    pass: balanceOk,
    detail: balanceOk
      ? `Exact value conservation verified (${r.netAmountFormatted} ${r.tokenSymbol} net).`
      : "Amount conservation or formatted amount mismatch (possible tampering).",
  });

  const expectedDigest =
    r.v === 1
      ? toHexStr(
          sha256(
            utf8(
              `shhongbao/v1/receipt:${canonicalPayloadV1(
                (({ receiptDigestHex: _d, ...rest }) => rest)(r),
              )}`,
            ),
          ),
        )
      : toHexStr(
          sha256(
            utf8(
              `shhongbao/v2/receipt:${canonicalPayloadV2(
                (({ receiptDigestHex: _d, ...rest }) => rest)(r),
              )}`,
            ),
          ),
        );
  const digestOk = r.receiptDigestHex.toLowerCase() === expectedDigest;
  checks.push({
    name: "formatDigest",
    pass: digestOk,
    detail: digestOk
      ? "Offline format SHA-256 matches JSON body (format integrity only — NOT an on-chain proof)."
      : "Format digest mismatch — receipt JSON was edited without recomputing digest.",
  });

  const pinnedLogicB64 = base64.encode(fromHexStr(normHex(LIVE_BSC_PINS.transferLogicVerifyingKey)));

  if (r.v === 2 && r.createdNote) {
    const note = r.createdNote;
    const noteFieldsOk =
      note.isEphemeral === false &&
      note.logicRef === pinnedLogicB64 &&
      note.labelRef === expectedLabel &&
      BigInt(note.quantity) === net;
    checks.push({
      name: "createdNoteBinding",
      pass: noteFieldsOk,
      detail: noteFieldsOk
        ? `ARM note opening binds ${r.netAmountFormatted} ${r.tokenSymbol} (${r.netAmountWei} wei) to pinned TransferLogic & token labelRef.`
        : "ARM createdNote quantity, logicRef, or labelRef does not match claimed receipt amount/token!",
    });

    try {
      const recomputedCm = computeNoteCommitmentHex(note);
      const cmMatch =
        r.createdCommitment === undefined || r.createdCommitment.toLowerCase() === recomputedCm;
      checks.push({
        name: "createdCommitmentLocal",
        pass: cmMatch,
        detail: cmMatch
          ? `Recomputed ARM commitment 0x${recomputedCm.slice(0, 14)}… locally from note opening.`
          : `Recomputed ARM commitment 0x${recomputedCm.slice(0, 14)}… does NOT match claimed createdCommitment!`,
      });
    } catch (err) {
      checks.push({
        name: "createdCommitmentLocal",
        pass: false,
        detail: `Failed to compute ARM note commitment locally: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  if (r.v === 2 && r.consumedNote) {
    const cNote = r.consumedNote;
    const cFieldsOk =
      cNote.isEphemeral === false &&
      cNote.logicRef === pinnedLogicB64 &&
      cNote.labelRef === expectedLabel &&
      BigInt(cNote.quantity) === gross;
    checks.push({
      name: "consumedNoteBinding",
      pass: cFieldsOk,
      detail: cFieldsOk
        ? `Spent ARM note opening binds gross ${formatUnits(gross, r.tokenDecimals)} ${r.tokenSymbol} to pinned TransferLogic & token labelRef.`
        : "Spent ARM consumedNote quantity, logicRef, or labelRef does not match receipt!",
    });

    if (r.consumedNoteNullifierKeyHex) {
      try {
        const nkCommit = computeNullifierKeyCommitmentB64(r.consumedNoteNullifierKeyHex);
        const recomputedNf = computeNoteNullifierHex(cNote, r.consumedNoteNullifierKeyHex);
        const linkOk =
          nkCommit === cNote.nkCommitment &&
          recomputedNf === r.consumedNullifier.toLowerCase();
        checks.push({
          name: "consumedNullifierLocal",
          pass: linkOk,
          detail: linkOk
            ? `Recomputed spent-note nullifier 0x${recomputedNf.slice(0, 14)}… matches consumedNullifier & nkCommitment.`
            : "Recomputed spent-note nullifier or nkCommitment does NOT match receipt!",
        });
      } catch (err) {
        checks.push({
          name: "consumedNullifierLocal",
          pass: false,
          detail: `Failed to verify spent-note nullifier locally: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  }

  if (r.v === 1) {
    checks.push({
      name: "cryptographicOpening",
      pass: true,
      detail:
        "Legacy v1 receipt lacks an ARM note opening — offline format only; on-chain verification will reject unbacked v1 shielded amount claims.",
    });
  }

  const valid = checks.every(c => c.pass);
  return {
    valid,
    authenticOnChain: false,
    verificationLevel: valid ? "offline-format-only" : "failed",
    checks,
    ...(valid ? { receipt: r } : {}),
  };
}

/** Backwards-compatible alias for offline format check (NEVER reports `authenticOnChain: true`). */
export function verifySelectiveDisclosureReceipt(rawJson: string): SelectiveReceiptVerification {
  return verifySelectiveDisclosureReceiptOffline(rawJson);
}

interface RpcReceiptLog {
  address?: string;
  topics?: string[];
  data?: string;
}

interface RpcTxReceipt {
  status?: string;
  blockNumber?: string;
  logs?: RpcReceiptLog[];
}

async function fetchBscTxReceipt(
  txHash: string,
  rpcUrls: readonly string[],
  fetchFn: typeof fetch,
): Promise<RpcTxReceipt> {
  let lastErr: unknown;
  for (const url of rpcUrls) {
    try {
      const res = await fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] }),
      });
      if (!res.ok) throw new Error(`BSC RPC HTTP ${res.status}`);
      const payload = (await res.json()) as { result?: RpcTxReceipt | null; error?: { message?: string } };
      if (payload.error) throw new Error(payload.error.message ?? "RPC error");
      if (!payload.result) throw new Error(`Transaction receipt not found on BSC Mainnet (${txHash}).`);
      return payload.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(
    `Fail-closed: unable to verify receipt against BSC Mainnet RPC (${lastErr instanceof Error ? lastErr.message : String(lastErr)}).`,
  );
}

function extractProtocolAdapterActions(receipt: RpcTxReceipt): DecodedActionExecutedEvent[] {
  const pa = LIVE_BSC_PINS.protocolAdapter.toLowerCase();
  const out: DecodedActionExecutedEvent[] = [];
  for (const log of receipt.logs ?? []) {
    if (
      (log.address ?? "").toLowerCase() === pa &&
      (log.topics?.[0] ?? "").toLowerCase() === ACTION_EXECUTED_TOPIC &&
      typeof log.data === "string"
    ) {
      const decoded = decodeActionExecutedLogData(log.data);
      if (decoded) out.push(decoded);
    }
  }
  return out;
}

/**
 * Cryptographically verifies a Selective-Disclosure Proof Receipt against LIVE BSC Mainnet `ActionExecuted` logs!
 *
 * Fail-closed guarantees:
 * 1. Runs all offline format, zero-secret, conservation, and ARM note-binding checks first.
 * 2. Fetches the live BSC Mainnet transaction receipt for `txHash` via public RPC (fails closed if unreachable or reverted).
 * 3. Verifies `consumedNullifier` appears verbatim in `ProtocolAdapter v2.0.2` `ActionExecuted.nullifiers[]`.
 * 4. For `mode === "shielded"`: REQUIRES a v2 ARM note opening (`createdNote`) and verifies its recomputed
 *    `Resource.decode(createdNote).commitment()` (binding exact wei `quantity` + `labelRef` + `logicRef`) appears
 *    verbatim in `ActionExecuted.commitments[]` of `txHash`! (Rejects forged amounts & legacy v1 receipts!)
 * 5. For `mode === "unwrap"`: verifies an on-chain ERC-20 `Transfer(from=Forwarder, value=netAmountWei)` log
 *    emitted by `tokenAddress` in `txHash`.
 * 6. When `consumedFromTxHash` + `consumedNote` + `consumedNoteNullifierKeyHex` are present (e.g., Flow B->C relay),
 *    ALSO verifies `consumedNote.commitment()` appeared in `consumedFromTxHash` AND its recomputed nullifier
 *    was spent in `txHash` — cryptographically proving in-pool relay continuity on BSC Mainnet!
 */
export async function verifySelectiveDisclosureReceiptOnChain(
  rawJson: string,
  opts: { rpcUrls?: readonly string[]; fetchFn?: typeof fetch } = {},
): Promise<SelectiveReceiptVerification> {
  const offline = verifySelectiveDisclosureReceiptOffline(rawJson);
  const checks: SelectiveReceiptCheck[] = [...offline.checks];
  if (!offline.valid || !offline.receipt) {
    return { valid: false, authenticOnChain: false, verificationLevel: "failed", checks };
  }

  const r = offline.receipt;
  const rpcUrls = opts.rpcUrls ?? LIVE_BSC_PINS.publicRpcUrls;
  const fetchFn = opts.fetchFn ?? fetch;

  // Reject unbacked shielded receipts that lack an ARM note opening (closes the v1 forged-amount vulnerability!)
  if (r.mode === "shielded" && (r.v !== 2 || !r.createdNote)) {
    checks.push({
      name: "onChainNoteOpeningRequired",
      pass: false,
      detail:
        "Rejected (fail-closed): shielded receipt lacks a v2 ARM createdNote opening — amount cannot be cryptographically bound to BSC Mainnet.",
    });
    return { valid: false, authenticOnChain: false, verificationLevel: "failed", checks };
  }

  let txReceipt: RpcTxReceipt;
  try {
    txReceipt = await fetchBscTxReceipt(r.txHash, rpcUrls, fetchFn);
  } catch (err) {
    checks.push({
      name: "onChainRpcFetch",
      pass: false,
      detail: err instanceof Error ? err.message : String(err),
    });
    return { valid: false, authenticOnChain: false, verificationLevel: "failed", checks };
  }

  const blockNumber = txReceipt.blockNumber ? Number(BigInt(txReceipt.blockNumber)) : 0;
  const actions = extractProtocolAdapterActions(txReceipt);
  const txOk = txReceipt.status === "0x1" && actions.length > 0;
  checks.push({
    name: "onChainTxStatus",
    pass: txOk,
    detail: txOk
      ? `BSC Mainnet block #${blockNumber} confirmed status=0x1 with ${actions.length} ProtocolAdapter v2.0.2 ActionExecuted log(s).`
      : `Transaction ${r.txHash} reverted or emitted zero pinned ProtocolAdapter ActionExecuted events.`,
  });
  if (!txOk) {
    return { valid: false, authenticOnChain: false, verificationLevel: "failed", blockNumber, checks };
  }

  const onChainNullifiers = new Set(actions.flatMap(a => a.nullifiers));
  const onChainCommitments = new Set(actions.flatMap(a => a.commitments));
  const wantNf = r.consumedNullifier.toLowerCase();

  const nfFound = onChainNullifiers.has(wantNf);
  checks.push({
    name: "onChainNullifier",
    pass: nfFound,
    detail: nfFound
      ? `Consumed nullifier 0x${wantNf.slice(0, 14)}… verified inside BSC Mainnet ActionExecuted.nullifiers[].`
      : `FORGERY / MISMATCH: consumedNullifier 0x${wantNf.slice(0, 14)}… does NOT exist in tx ${r.txHash} on BSC Mainnet!`,
  });

  if (r.mode === "shielded" && r.v === 2 && r.createdNote) {
    const recomputedCm = computeNoteCommitmentHex(r.createdNote);
    const cmFound = onChainCommitments.has(recomputedCm);
    checks.push({
      name: "onChainNoteCommitment",
      pass: cmFound,
      detail: cmFound
        ? `Recomputed ARM note commitment 0x${recomputedCm.slice(0, 14)}… (${r.netAmountFormatted} ${r.tokenSymbol}) verified verbatim in BSC Mainnet ActionExecuted.commitments[]!`
        : `FORGERY / TAMPER DETECTED: recomputed ARM commitment 0x${recomputedCm.slice(0, 14)}… for ${r.netAmountFormatted} ${r.tokenSymbol} is NOT in BSC Mainnet ActionExecuted.commitments[]!`,
    });
  } else if (r.mode === "unwrap") {
    const wantToken = r.tokenAddress.toLowerCase();
    const wantFwd = LIVE_BSC_PINS.forwarder.toLowerCase();
    const wantNet = BigInt(r.netAmountWei);
    const matchedTransfer = (txReceipt.logs ?? []).some(log => {
      if ((log.address ?? "").toLowerCase() !== wantToken) return false;
      if ((log.topics?.[0] ?? "").toLowerCase() !== ERC20_TRANSFER_TOPIC) return false;
      if (!Array.isArray(log.topics) || log.topics.length < 3) return false;
      const from = `0x${(log.topics[1] ?? "").slice(-40).toLowerCase()}`;
      if (from !== wantFwd) return false;
      if (typeof log.data !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(log.data)) return false;
      return BigInt(log.data) === wantNet;
    });
    checks.push({
      name: "onChainUnwrapTransfer",
      pass: matchedTransfer,
      detail: matchedTransfer
        ? `Verified BSC Mainnet ERC-20 Forwarder exit Transfer of exact ${r.netAmountFormatted} ${r.tokenSymbol} (${r.netAmountWei} wei).`
        : `FORGERY / MISMATCH: no ERC-20 Transfer from Forwarder matching ${r.netAmountFormatted} ${r.tokenSymbol} found in tx ${r.txHash}!`,
    });
  }

  // Optional Flow B->C upstream in-pool continuity proof
  if (r.v === 2 && r.consumedFromTxHash && r.consumedNote) {
    try {
      const upstreamReceipt = await fetchBscTxReceipt(r.consumedFromTxHash, rpcUrls, fetchFn);
      const upstreamActions = extractProtocolAdapterActions(upstreamReceipt);
      const upstreamCms = new Set(upstreamActions.flatMap(a => a.commitments));
      const spentNoteCm = computeNoteCommitmentHex(r.consumedNote);
      const upstreamOk = upstreamReceipt.status === "0x1" && upstreamCms.has(spentNoteCm);
      const hasNkLink = Boolean(r.consumedNoteNullifierKeyHex);
      const nkOk = hasNkLink
        ? computeNoteNullifierHex(r.consumedNote, r.consumedNoteNullifierKeyHex!) === wantNf
        : false;
      const chainLinkPass = upstreamOk && (!hasNkLink || nkOk);
      checks.push({
        name: "onChainUpstreamLink",
        pass: chainLinkPass,
        detail: chainLinkPass
          ? `Cryptographic in-pool linkage verified: note 0x${spentNoteCm.slice(0, 14)}… created in ${r.consumedFromTxHash.slice(0, 12)}… was nullified (${wantNf.slice(0, 12)}…) in ${r.txHash.slice(0, 12)}….`
          : `Upstream in-pool linkage FAILED for ${r.consumedFromTxHash}!`,
      });
    } catch (err) {
      checks.push({
        name: "onChainUpstreamLink",
        pass: false,
        detail: `Fail-closed: unable to verify upstream tx ${r.consumedFromTxHash}: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  const allPassed = checks.every(c => c.pass);
  return {
    valid: allPassed,
    authenticOnChain: allPassed,
    verificationLevel: allPassed ? "onchain-cryptographic" : "failed",
    blockNumber,
    checks,
    ...(allPassed ? { receipt: r } : {}),
  };
}
