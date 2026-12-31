import {
  ActionTree,
  Digest,
  NullifierKey,
  PayloadBuilder,
  Resource,
  TransferLogic,
  calculateLabelRef,
  calculateValueRefFromUserAddress,
  createUserKeyringFromIkm,
  deriveNonceFromNullifiers,
  extractUserPublicKeys,
  getCreatedResources,
  type ConsumeIntent,
  type Parameters,
  type Permit2Data,
  type ResolvedIntent,
  type TokenRegistry,
  type UserKeyring,
  type UserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { base64 } from "@scure/base";
import { getAddress } from "viem";
import { csprng, fromHexStr, normHex, toHexStr, utf8, type FillRandom } from "./bytes.js";
import { FROZEN, shareKeyring } from "./derive.js";
import {
  LIVE_BSC_PINS,
  MAX_LIVE_PACKET_UNITS,
  MAX_LIVE_SPLIT_FEE_UNITS,
  MAX_LIVE_UNWRAP_FEE_UNITS,
  PERMIT2_ADDRESS,
  maxPacketUnitsForAsset,
  type LiveChainPins,
  type LiveTokenPin,
} from "./live-pins.js";
import { shareToWire, assertBalanced, BuildError } from "./build.js";
import { paddedOutputCount, type Tier } from "./padding.js";
import type { ShareResource } from "./manifest.js";

/** Exact EIP-712 types checked by `anomapay-erc20-forwarder` on BSC mainnet. */
export const PERMIT2_TYPES = {
  PermitWitnessTransferFrom: [
    { name: "permitted", type: "TokenPermissions" },
    { name: "spender", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
    { name: "witness", type: "Witness" },
  ],
  TokenPermissions: [
    { name: "token", type: "address" },
    { name: "amount", type: "uint256" },
  ],
  Witness: [{ name: "actionTreeRoot", type: "bytes32" }],
} as const;

export const PERMIT2_WITNESS_TYPE =
  "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Witness witness)TokenPermissions(address token,uint256 amount)Witness(bytes32 actionTreeRoot)";

/** Permit2 `nonceBitmap(address,uint256)` selector for on-chain double-spend lock verification. */
export const PERMIT2_NONCE_BITMAP_SELECTOR = "0x4fe02b44" as const;

export class LiveCheckError extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) {
    super(detail ? `live safety check failed (${code}): ${detail}` : `live safety check failed: ${code}`);
    this.name = "LiveCheckError";
    this.code = code;
  }
}

export const bytesToBigIntBE = (b: Uint8Array): bigint => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);

/** Computes Permit2 unordered nonce bitmap coordinates `(wordPos, bitPos)` for `nonceBitmap(owner, wordPos)`. */
export function nonceBitmapCoords(nonce: bigint): { wordPos: bigint; bitPos: number } {
  if (nonce < 0n || nonce >= (1n << 256n)) throw new RangeError("Permit2 nonce must be uint256");
  return { wordPos: nonce >> 8n, bitPos: Number(nonce & 0xffn) };
}

/** Encodes `nonceBitmap(address owner, uint256 wordPos)` calldata. */
export function encodeNonceBitmapCall(owner: string, nonce: bigint): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(owner)) throw new LiveCheckError("bad_owner_address");
  const { wordPos } = nonceBitmapCoords(nonce);
  const ownerWord = owner.slice(2).toLowerCase().padStart(64, "0");
  const posWord = wordPos.toString(16).padStart(64, "0");
  return `${PERMIT2_NONCE_BITMAP_SELECTOR}${ownerWord}${posWord}`;
}

/** Checks whether a specific Permit2 nonce bit is already spent in the returned `nonceBitmap` word. */
export function isPermit2NonceUsed(bitmapHex: string, nonce: bigint): boolean {
  if (!/^0x[0-9a-fA-F]{64}$/.test(bitmapHex)) throw new LiveCheckError("bad_nonce_bitmap");
  const { bitPos } = nonceBitmapCoords(nonce);
  const word = BigInt(bitmapHex);
  return ((word >> BigInt(bitPos)) & 1n) === 1n;
}

export interface Permit2TypedData {
  domain: { name: "Permit2"; chainId: number; verifyingContract: `0x${string}` };
  types: typeof PERMIT2_TYPES;
  primaryType: "PermitWitnessTransferFrom";
  message: {
    permitted: { token: `0x${string}`; amount: string };
    spender: `0x${string}`;
    nonce: string;
    deadline: string;
    witness: { actionTreeRoot: `0x${string}` };
  };
}

export function buildPermit2TypedData(args: {
  chainId: number;
  token: string;
  amount: bigint;
  spender: string;
  nonceBytes: Uint8Array;
  deadline: number;
  actionTreeRoot: string;
}): Permit2TypedData {
  if (args.nonceBytes.length !== 32) throw new LiveCheckError("nonce_length");
  if (args.amount <= 0n) throw new LiveCheckError("zero_amount");
  const rootHex = normHex(args.actionTreeRoot);
  if (rootHex.length !== 64) throw new LiveCheckError("bad_root");
  return {
    domain: { name: "Permit2", chainId: args.chainId, verifyingContract: PERMIT2_ADDRESS },
    types: PERMIT2_TYPES,
    primaryType: "PermitWitnessTransferFrom",
    message: {
      permitted: { token: getAddress(args.token), amount: args.amount.toString(10) },
      spender: getAddress(args.spender),
      nonce: bytesToBigIntBE(args.nonceBytes).toString(10),
      deadline: Math.trunc(args.deadline).toString(10),
      witness: { actionTreeRoot: `0x${rootHex}` },
    },
  };
}

export function encodePermit2Data(nonceBytes: Uint8Array, deadline: number, signatureHex: string): Permit2Data {
  if (nonceBytes.length !== 32) throw new LiveCheckError("nonce_length");
  if (!/^0x[0-9a-fA-F]{130}$/.test(signatureHex)) throw new LiveCheckError("signature_format");
  return {
    nonce: base64.encode(nonceBytes),
    deadline: Math.trunc(deadline),
    signature: base64.encode(fromHexStr(signatureHex.slice(2))),
  };
}

// ── Independent Zero-Trust Cryptographic Reference Verification (no SDK) ─────────────────────

const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_EXP = (SECP256K1_P + 1n) >> 2n;

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/** Independently uncompresses a 33-byte SEC1 secp256k1 public key to 65-byte `0x04 || x || y`. */
export function uncompressSecp256k1(compressed: Uint8Array): Uint8Array {
  if (compressed.length === 65 && compressed[0] === 0x04) return compressed;
  if (compressed.length !== 33 || (compressed[0] !== 0x02 && compressed[0] !== 0x03)) {
    throw new LiveCheckError("bad_secp256k1_key");
  }
  const x = bytesToBigIntBE(compressed.subarray(1, 33));
  if (x >= SECP256K1_P) throw new LiveCheckError("secp256k1_x_out_of_range");
  const rhs = (modPow(x, 3n, SECP256K1_P) + 7n) % SECP256K1_P;
  let y = modPow(rhs, SECP256K1_EXP, SECP256K1_P);
  if ((y * y) % SECP256K1_P !== rhs) throw new LiveCheckError("secp256k1_not_on_curve");
  const wantOdd = compressed[0] === 0x03;
  if (((y & 1n) === 1n) !== wantOdd) y = SECP256K1_P - y;
  const out = new Uint8Array(65);
  out[0] = 0x04;
  out.set(compressed.subarray(1, 33), 1);
  const yHex = y.toString(16).padStart(64, "0");
  out.set(fromHexStr(yHex), 33);
  return out;
}

const concatBytes = (...parts: Uint8Array[]): Uint8Array => {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
};

/** Independently computes `labelRef = base64(sha256(forwarder20 || token20))` without SDK. */
export function independentLabelRef(forwarder: string, token: string): string {
  const fw = fromHexStr(forwarder.replace(/^0x/i, ""));
  const tk = fromHexStr(token.replace(/^0x/i, ""));
  if (fw.length !== 20 || tk.length !== 20) throw new LiveCheckError("bad_address_bytes");
  return base64.encode(sha256(concatBytes(fw, tk)));
}

/** Independently computes `valueRef = base64(sha256(uncompressedAuth65 || enc33))` without SDK. */
export function independentAnomaValueRef(pub: UserPublicKeys): string {
  const auth65 = uncompressSecp256k1(pub.authorityPublicKey);
  if (pub.encryptionPublicKey.length !== 33) throw new LiveCheckError("bad_enc_key");
  return base64.encode(sha256(concatBytes(auth65, pub.encryptionPublicKey)));
}

/** Independently computes EVM Wrap/Unwrap `valueRef = base64(evmAddr20 || 12 zero bytes)` (right-padded per SDK). */
export function independentEvmValueRef(address: string): string {
  const addr20 = fromHexStr(address.replace(/^0x/i, ""));
  if (addr20.length !== 20) throw new LiveCheckError("bad_evm_address");
  const buf = new Uint8Array(32);
  buf.set(addr20, 0);
  return base64.encode(buf);
}

// ── Deterministic Live Key Derivation (Zero Sender Keyring Required) ─────────────────────────

/**
 * Deterministic intermediate root keyring for 2-step Live packets (`HKDF-SHA256(S, "shhongbao/v1", "root", 32)`).
 * Paired with deterministic `randSeed` derivation below, ensures full recovery of root, shares, and padding outputs
 * even if the browser crashes mid-submit (C2/M1/L9 fix).
 */
export function rootKeyring(S: Uint8Array): UserKeyring {
  if (S.length !== FROZEN.seedLength) throw new RangeError(`seed must be ${FROZEN.seedLength} bytes`);
  const ikm = hkdf(sha256, S, utf8(FROZEN.hkdfSalt), utf8("root"), 32);
  return createUserKeyringFromIkm(new Uint8Array(ikm) as Uint8Array<ArrayBuffer>, FROZEN.keyringSalt);
}

/** Throwaway per-packet padding keyring (`HKDF-SHA256(S, "shhongbao/v1", "pad/" + idx, 32)`). */
export function paddingKeyring(S: Uint8Array, index: number): UserKeyring {
  if (S.length !== FROZEN.seedLength) throw new RangeError(`seed must be ${FROZEN.seedLength} bytes`);
  if (!Number.isSafeInteger(index) || index < 0) throw new RangeError("padding index must be a non-negative integer");
  const ikm = hkdf(sha256, S, utf8(FROZEN.hkdfSalt), utf8(`pad/${index.toString(10)}`), 32);
  return createUserKeyringFromIkm(new Uint8Array(ikm) as Uint8Array<ArrayBuffer>, FROZEN.keyringSalt);
}

/**
 * Derives a deterministic 32-byte base64 `randSeed` for Live created resources (`HKDF-SHA256(S, "shhongbao/v2/rand", tag, 32)`).
 * Prevents unrecoverable fund loss if a signed split/wrap draft settles after browser timeout or reload (C2/M1/L9 fix).
 */
export function deterministicRandSeed(S: Uint8Array, tag: string): string {
  if (S.length !== FROZEN.seedLength) throw new RangeError(`seed must be ${FROZEN.seedLength} bytes`);
  if (!tag) throw new RangeError("randSeed tag must be non-empty");
  const bytes = hkdf(sha256, S, utf8("shhongbao/v2/rand"), utf8(tag), 32);
  return base64.encode(bytes);
}

/**
 * Validates and checksums an EVM address while preserving EIP-55 typo protection (L8 fix):
 * - All-lowercase or all-uppercase 0x addresses are accepted and checksummed.
 * - Mixed-case addresses MUST have a valid EIP-55 checksum (throws `LiveCheckError("bad_receiver_evm")` otherwise).
 */
export function normalizeStrictEvmAddress(raw: string): `0x${string}` {
  const trimmed = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) throw new LiveCheckError("bad_receiver_evm");
  const hex = trimmed.slice(2);
  const hasLower = /[a-f]/.test(hex);
  const hasUpper = /[A-F]/.test(hex);
  const checksummed = getAddress(trimmed.toLowerCase());
  if (hasLower && hasUpper && trimmed !== checksummed) {
    throw new LiveCheckError("bad_receiver_evm");
  }
  return checksummed;
}

const toSdkToken = (token: LiveTokenPin, pins: LiveChainPins): TokenRegistry => ({
  address: token.address.toLowerCase() as `0x${string}`,
  decimals: token.decimals,
  name: token.name,
  symbol: token.symbol,
  network: pins.network,
  feeEnabled: true,
});

/** Extracts ordered action tags (nullifiers of consumed, commitments of created) without accessing private PayloadBuilder.tags(). */
function actionTags(pb: PayloadBuilder): Digest[] {
  let consumedIdx = 0;
  return pb.intents.map(intent =>
    "consume" in intent ? pb.nullifiers[consumedIdx++]! : intent.create.resource.commitment(),
  );
}

// ── Independent Pre-Sign Safety Assertions ───────────────────────────────────────────────────

/**
 * Independently verifies a 1->1 Live Wrap request BEFORE Permit2 signature and BEFORE POST.
 * Checks value conservation, exact amount, exact token/forwarder/wallet, and recomputed `labelRef`/`valueRef` without SDK.
 */
export function assertLiveWrapRequest(
  params: Parameters,
  expected: {
    wallet: string;
    token: string;
    forwarder: string;
    logicRefHex: string;
    amount: bigint;
    receiverPub: UserPublicKeys;
    maxAmount?: bigint;
  },
): void {
  const maxAmt = expected.maxAmount ?? MAX_LIVE_PACKET_UNITS;
  if (expected.amount <= 0n || expected.amount > maxAmt) throw new LiveCheckError("amount_cap");
  if (params.resources.length !== 2) throw new LiveCheckError("wrap_shape");
  const first = params.resources[0];
  const second = params.resources[1];
  if (!first || !("consumed" in first) || !second || !("created" in second)) throw new LiveCheckError("wrap_order");

  const c = first.consumed;
  const k = second.created;
  const wantLabel = independentLabelRef(expected.forwarder, expected.token);
  const wantWrapValue = independentEvmValueRef(expected.wallet);
  const wantCreatedValue = independentAnomaValueRef(expected.receiverPub);
  const wantLogicB64 = base64.encode(fromHexStr(normHex(expected.logicRefHex)));

  if (!c.resource.isEphemeral) throw new LiveCheckError("wrap_not_ephemeral");
  if (c.resource.quantity !== expected.amount) throw new LiveCheckError("wrap_amount_mismatch");
  if (c.resource.labelRef !== wantLabel) throw new LiveCheckError("wrap_label_mismatch");
  if (c.resource.valueRef !== wantWrapValue) throw new LiveCheckError("wrap_value_mismatch");
  if (c.resource.logicRef !== wantLogicB64) throw new LiveCheckError("wrap_logic_mismatch");
  const wrapWit = (c.witnessData as { TokenTransferEphemeralWrap?: { senderWalletAddress: string; tokenContractAddress: string } }).TokenTransferEphemeralWrap;
  if (!wrapWit) throw new LiveCheckError("missing_wrap_witness");
  if (wrapWit.senderWalletAddress.toLowerCase() !== expected.wallet.toLowerCase()) throw new LiveCheckError("wrap_wallet_mismatch");
  if (wrapWit.tokenContractAddress.toLowerCase() !== expected.token.toLowerCase()) throw new LiveCheckError("wrap_token_mismatch");

  if (k.resource.isEphemeral) throw new LiveCheckError("created_ephemeral");
  if (k.resource.quantity !== expected.amount) throw new LiveCheckError("created_amount_mismatch");
  if (k.resource.labelRef !== wantLabel) throw new LiveCheckError("created_label_mismatch");
  if (k.resource.valueRef !== wantCreatedValue) throw new LiveCheckError("created_value_mismatch");
  if (k.resource.logicRef !== wantLogicB64) throw new LiveCheckError("created_logic_mismatch");
  if (k.resource.nkCommitment !== base64.encode(expected.receiverPub.nullifierKeyCommitment)) {
    throw new LiveCheckError("created_nk_mismatch");
  }
  const toWit = (k.witnessData as {
    TokenTransferPersistent?: {
      receiverDiscoveryPublicKey: string;
      receiverEncryptionPublicKey: string;
      receiverAuthorizationVerifyingKey: string;
      tokenContractAddress: string;
    };
  }).TokenTransferPersistent;
  if (!toWit) throw new LiveCheckError("missing_receiver_witness");
  if (toWit.tokenContractAddress.toLowerCase() !== expected.token.toLowerCase()) throw new LiveCheckError("receiver_token_mismatch");
  const eqPayloadKey = (actual: string, expectedBytes: Uint8Array): boolean => {
    const expHex = toHexStr(expectedBytes);
    if (normHex(actual) === expHex) return true;
    try {
      const dec = base64.decode(actual);
      if (toHexStr(dec) === expHex) return true;
      // Some SDK key serializers emit base64 of JSON-quoted hex ("02ab...")
      const asText = new TextDecoder().decode(dec).replace(/^"|"$/g, "");
      return normHex(asText) === expHex;
    } catch {
      return false;
    }
  };
  if (!eqPayloadKey(toWit.receiverDiscoveryPublicKey, expected.receiverPub.discoveryPublicKey)) {
    throw new LiveCheckError("receiver_discovery_mismatch");
  }
  if (!eqPayloadKey(toWit.receiverEncryptionPublicKey, expected.receiverPub.encryptionPublicKey)) {
    throw new LiveCheckError("receiver_encryption_mismatch");
  }
  if (!eqPayloadKey(toWit.receiverAuthorizationVerifyingKey, expected.receiverPub.authorityPublicKey)) {
    throw new LiveCheckError("receiver_authority_mismatch");
  }
  assertBalanced(params);
}

// ── Live Transaction Builders ────────────────────────────────────────────────────────────────

export interface DraftLiveWrapArgs {
  logic: TransferLogic;
  pins?: LiveChainPins;
  token: LiveTokenPin;
  wallet: string;
  amount: bigint;
  receiverPub: UserPublicKeys;
  /** Fresh ephemeral 32-byte nullifier key for the wrap resource (NEVER reuse a share's nk). */
  wrapKey?: Uint8Array;
  wrapNonce?: Uint8Array;
  /** Optional deterministic base64 32-byte randSeed for the created resource. */
  createdRandSeed?: string;
  /** Optional override for per-asset single-packet safety cap. Defaults to `maxPacketUnitsForAsset(token)`. */
  maxAmount?: bigint;
  rng?: FillRandom;
}

export interface LiveWrapDraft {
  /** 0x + 64 lowercase hex: exact actionTreeRoot bound by Permit2 Witness. */
  actionTreeRoot: `0x${string}`;
  /** Hex nullifier of the ephemeral wrap resource (deterministically derives created nonce). */
  wrapNullifier: string;
  /** Final created resource (with exact nonce already derived before Permit2 signing). */
  createdResource: ShareResource;
  /** Commitment of the created resource (hex). */
  createdCommitment: string;
  /** Finalizes the signed request and re-runs all independent zero-trust assertions. */
  finish(permit: Permit2Data): Parameters;
}

/**
 * Drafts a fee-exempt 1->1 Permit2 Wrap (`EvmAddress -> AnomaAddress`).
 * Uses a fresh throwaway `wrapKey` so the proving operator NEVER learns any share's `nullifierKey`.
 */
export function draftLiveWrap(args: DraftLiveWrapArgs): LiveWrapDraft {
  const pins = args.pins ?? LIVE_BSC_PINS;
  const rng = args.rng ?? csprng;
  const wallet = getAddress(args.wallet.toLowerCase());
  const sdkToken = toSdkToken(args.token, pins);
  const forwarder = pins.forwarder.toLowerCase() as `0x${string}`;
  const tokenAddr = args.token.address.toLowerCase() as `0x${string}`;

  const wrapKeyBytes = args.wrapKey ?? rng(new Uint8Array(32));
  const wrapNonceBytes = args.wrapNonce ?? rng(new Uint8Array(32));
  if (wrapKeyBytes.length !== 32 || wrapNonceBytes.length !== 32) {
    throw new LiveCheckError("bad_wrap_randomness");
  }
  const wrapKey = new NullifierKey(wrapKeyBytes);
  const wrap = Resource.create(
    Digest.fromHex(args.logic.digest),
    calculateLabelRef(forwarder, tokenAddr),
    args.amount,
    calculateValueRefFromUserAddress(wallet),
    true,
    Digest.fromBytes(wrapNonceBytes),
    wrapKey.commit(),
  );
  const rawCreated = args.logic.createTransferResource({
    forwarderAddress: forwarder,
    quantity: args.amount,
    receiverPublicKeys: args.receiverPub,
    token: tokenAddr,
  });
  const created = args.createdRandSeed
    ? Resource.decode({ ...rawCreated.encode(), randSeed: args.createdRandSeed })
    : rawCreated;

  const consume: ConsumeIntent = {
    type: "EvmAddress",
    resource: wrap,
    nullifierKey: wrapKey,
    token: sdkToken,
    address: wallet,
    permit2Data: { nonce: "", deadline: 0, signature: "" },
  };
  const builder = new PayloadBuilder({
    intents: [
      { consume },
      { create: { resource: created, receiver: { type: "AnomaAddress", userPublicKeys: args.receiverPub, token: sdkToken, quantity: args.amount } } },
    ],
  });

  const tags = actionTags(builder);
  const wrapNullifier = builder.nullifiers[0];
  if (!wrapNullifier || tags.length !== 2) throw new LiveCheckError("wrap_tags");
  const secondIntent = builder.intents[1];
  if (!secondIntent || !("create" in secondIntent)) throw new LiveCheckError("wrap_created_intent");

  const expectedNonce = created.withNonce(deriveNonceFromNullifiers(0, [wrapNullifier])).encode().nonce;
  if (secondIntent.create.resource.encode().nonce !== expectedNonce) throw new LiveCheckError("wrap_nonce_mismatch");

  const rootRaw = new ActionTree(tags).toWitness();
  const actionTreeRoot = `0x${normHex(rootRaw)}` as `0x${string}`;
  const previewParams = builder.build();

  const checkArgs = {
    wallet,
    token: tokenAddr,
    forwarder,
    logicRefHex: pins.transferLogicVerifyingKey,
    amount: args.amount,
    receiverPub: args.receiverPub,
    maxAmount: args.maxAmount ?? maxPacketUnitsForAsset(args.token),
  };
  assertLiveWrapRequest(previewParams, checkArgs);

  const createdWire = shareToWire(getCreatedResources(previewParams)[0]!.resource);
  const createdCommitment = secondIntent.create.resource.commitment().toHex().toLowerCase();

  return {
    actionTreeRoot,
    wrapNullifier: wrapNullifier.toHex().toLowerCase(),
    createdResource: createdWire,
    createdCommitment,
    finish(permit: Permit2Data): Parameters {
      consume.permit2Data = permit;
      const finalParams = builder.build();
      assertLiveWrapRequest(finalParams, checkArgs);
      const rootAfter = `0x${normHex(new ActionTree(actionTags(builder)).toWitness())}`;
      if (rootAfter !== actionTreeRoot) throw new LiveCheckError("root_drifted");
      return finalParams;
    },
  };
}

export interface BuildLiveSplitArgs {
  logic: TransferLogic;
  pins?: LiveChainPins;
  token: LiveTokenPin;
  /** Deterministic root keyring (`rootKeyring(S)`). */
  root: UserKeyring;
  /** Settled Step-1 root resource. */
  rootResource: ShareResource;
  S: Uint8Array;
  amounts: bigint[];
  feeAmount: bigint;
  feePublicKeys: UserPublicKeys;
  /** Pad total created outputs to `{4, 8, 16, 32}` using throwaway 1-wei padding outputs. */
  pad: boolean;
  /** Optional hard fee cap override (defaults to `MAX_LIVE_SPLIT_FEE_UNITS`; H1 fix). */
  maxFeeAmount?: bigint;
}

export interface BuildLiveSplitResult {
  params: Parameters;
  shares: ShareResource[];
  paddingShares: ShareResource[];
  rootNullifier: string;
  createdCount: number;
  tier?: Tier;
  paddingCount: number;
  paddingTotalWei: bigint;
  actionTreeRoot: `0x${string}`;
}

/**
 * Splits a settled Live root resource into `N` share resources + optional fee output + optional throwaway
 * padding outputs (`1 wei` each + any leftover buffer wei) so `change === 0` NEVER throws.
 * Uses deterministic `randSeed` derived from `S` for shares and padding outputs (C2/M1/L9 fix).
 */
export function buildLiveSplitParameters(args: BuildLiveSplitArgs): BuildLiveSplitResult {
  const pins = args.pins ?? LIVE_BSC_PINS;
  const { logic, token, root, rootResource, S, amounts, feeAmount, feePublicKeys, pad } = args;
  const maxFee = args.maxFeeAmount ?? MAX_LIVE_SPLIT_FEE_UNITS;
  if (amounts.length < 1) throw new BuildError("no shares");
  if (amounts.some(x => x <= 0n)) throw new BuildError("share amounts must be positive");
  if (feeAmount < 0n) throw new BuildError("fee must be >= 0");
  if (feeAmount > maxFee) {
    throw new BuildError(`split fee (${feeAmount} wei) exceeds hard safety cap (${maxFee} wei)`);
  }

  const rootQty = BigInt(rootResource.quantity);
  const shareSum = amounts.reduce((a, b) => a + b, 0n);
  const feeOutputs = feeAmount > 0n ? 1 : 0;
  const leftover = rootQty - shareSum - feeAmount;
  if (leftover < 0n) throw new BuildError(`root resource (${rootQty}) cannot cover shares (${shareSum}) + fee (${feeAmount})`);

  let tier: Tier | undefined;
  let paddingPieces: bigint[] = [];
  if (pad) {
    tier = paddedOutputCount(amounts.length, feeOutputs + (leftover > 0n ? 1 : 0));
    const padCount = tier - amounts.length - feeOutputs;
    if (padCount > 0) {
      if (leftover < BigInt(padCount)) {
        throw new BuildError(`leftover (${leftover} wei) < required padding count (${padCount})`);
      }
      // Put 1 wei in each padding output and absorb any leftover buffer into the last throwaway output
      paddingPieces = Array.from({ length: padCount }, (_, idx) =>
        idx === padCount - 1 ? leftover - BigInt(padCount - 1) : 1n,
      );
    }
  } else if (leftover > 0n) {
    paddingPieces = [leftover];
  }

  const sdkToken = toSdkToken(token, pins);
  const forwarder = pins.forwarder.toLowerCase() as `0x${string}`;
  const tokenAddr = token.address.toLowerCase() as `0x${string}`;
  const rootPub = extractUserPublicKeys(root);
  const rootObj = Resource.decode({ ...rootResource, quantity: rootQty });

  const intents: ResolvedIntent[] = [
    {
      consume: {
        type: "AnomaAddress",
        resource: rootObj,
        nullifierKey: new NullifierKey(root.nullifierKeyPair.nk),
        token: sdkToken,
        userPublicKeys: rootPub,
      },
    },
  ];

  // Shares FIRST (indices 0..N-1) with deterministic randSeed from S so C2/M1 crash recovery is exact!
  amounts.forEach((qty, i) => {
    const pub = extractUserPublicKeys(shareKeyring(S, i));
    const raw = logic.createTransferResource({
      forwarderAddress: forwarder,
      quantity: qty,
      receiverPublicKeys: pub,
      token: tokenAddr,
    });
    const res = Resource.decode({ ...raw.encode(), randSeed: deterministicRandSeed(S, `share/${i}`) });
    intents.push({ create: { resource: res, receiver: { type: "AnomaAddress", userPublicKeys: pub, token: sdkToken, quantity: qty } } });
  });

  if (feeAmount > 0n) {
    const feeRaw = logic.createTransferResource({
      forwarderAddress: forwarder,
      quantity: feeAmount,
      receiverPublicKeys: feePublicKeys,
      token: tokenAddr,
    });
    const feeRes = Resource.decode({ ...feeRaw.encode(), randSeed: deterministicRandSeed(S, `fee/${feeAmount.toString(10)}`) });
    intents.push({ create: { resource: feeRes, receiver: { type: "AnomaAddress", userPublicKeys: feePublicKeys, token: sdkToken, quantity: feeAmount } } });
  }

  paddingPieces.forEach((qty, idx) => {
    const padPub = extractUserPublicKeys(paddingKeyring(S, idx));
    const padRaw = logic.createTransferResource({
      forwarderAddress: forwarder,
      quantity: qty,
      receiverPublicKeys: padPub,
      token: tokenAddr,
    });
    const padRes = Resource.decode({ ...padRaw.encode(), randSeed: deterministicRandSeed(S, `pad/${idx}`) });
    intents.push({ create: { resource: padRes, receiver: { type: "AnomaAddress", userPublicKeys: padPub, token: sdkToken, quantity: qty } } });
  });

  const pb = new PayloadBuilder({ intents }).withAuthorization(root.authorityKeyPair.privateKey);
  const params = pb.build();
  assertBalanced(params);

  const rootNullifier = pb.nullifiers[0]?.toHex().toLowerCase();
  if (!rootNullifier || pb.nullifiers.length !== 1) throw new BuildError("split must consume exactly 1 root resource");

  const created = getCreatedResources(params);
  if (tier !== undefined && created.length !== tier) {
    throw new BuildError(`created ${created.length} resources, expected tier ${tier}`);
  }
  const actionTreeRoot = `0x${normHex(new ActionTree(actionTags(pb)).toWitness())}` as `0x${string}`;
  const padOffset = amounts.length + feeOutputs;

  return {
    params,
    shares: created.slice(0, amounts.length).map(c => shareToWire(c.resource)),
    paddingShares: created.slice(padOffset, padOffset + paddingPieces.length).map(c => shareToWire(c.resource)),
    rootNullifier,
    createdCount: created.length,
    ...(tier === undefined ? {} : { tier }),
    paddingCount: paddingPieces.length,
    paddingTotalWei: paddingPieces.reduce((a, b) => a + b, 0n),
    actionTreeRoot,
  };
}

export interface BuildClaimToEvmArgs {
  logic: TransferLogic;
  pins?: LiveChainPins;
  token: LiveTokenPin;
  keyring: UserKeyring;
  share: ShareResource;
  /** Any BSC EVM 0x address (recipient needs NO AnomaPay account, NO BNB gas, NO signature). */
  receiverAddress: string;
  feeAmount: bigint;
  feePublicKeys?: UserPublicKeys;
  /** Optional hard fee cap override (defaults to `MAX_LIVE_UNWRAP_FEE_UNITS`; H1 fix). */
  maxFeeAmount?: bigint;
}

export interface BuildLiveClaimResult {
  params: Parameters;
  nullifier: string;
  netAmount: bigint;
  outputCommitments: string[];
  actionTreeRoot: `0x${string}`;
}

/**
 * Builds a zero-gas, zero-account Unwrap claim (`1 Consumed Persistent -> 1 Created EphemeralUnwrap [+ 1 Fee]`).
 * Enforces strict EIP-55 mixed-case checksum (L8) and hard fee cap (H1), and independently verifies `valueRef` and `labelRef`.
 */
export function buildClaimToEvmParameters(args: BuildClaimToEvmArgs): BuildLiveClaimResult {
  const pins = args.pins ?? LIVE_BSC_PINS;
  const { logic, token, keyring, share, feeAmount, feePublicKeys } = args;
  const maxFee = args.maxFeeAmount ?? MAX_LIVE_UNWRAP_FEE_UNITS;
  const receiverAddress = normalizeStrictEvmAddress(args.receiverAddress);
  const qty = BigInt(share.quantity);
  if (feeAmount < 0n) throw new BuildError("fee must be >= 0");
  if (feeAmount > maxFee) {
    throw new BuildError(`unwrap fee (${feeAmount} wei) exceeds hard safety cap (${maxFee} wei)`);
  }
  if (feeAmount > 0n && !feePublicKeys) throw new BuildError("feePublicKeys required when feeAmount > 0");
  const netAmount = qty - feeAmount;
  if (netAmount <= 0n) throw new BuildError("share does not cover the unwrap fee");

  const sdkToken = toSdkToken(token, pins);
  const forwarder = pins.forwarder.toLowerCase() as `0x${string}`;
  const tokenAddr = token.address.toLowerCase() as `0x${string}`;
  const pub = extractUserPublicKeys(keyring);
  const srcObj = Resource.decode({ ...share, quantity: qty });
  const burn = logic.createBurnResource({
    forwarderAddress: forwarder,
    quantity: netAmount,
    receiverAddress,
    token: tokenAddr,
    nullifierKey: new NullifierKey(keyring.nullifierKeyPair.nk),
  });

  const intents: ResolvedIntent[] = [
    {
      consume: {
        type: "AnomaAddress",
        resource: srcObj,
        nullifierKey: new NullifierKey(keyring.nullifierKeyPair.nk),
        token: sdkToken,
        userPublicKeys: pub,
      },
    },
    {
      create: {
        resource: burn,
        receiver: { type: "EvmAddress", address: receiverAddress, token: sdkToken, quantity: netAmount },
      },
    },
  ];
  if (feeAmount > 0n && feePublicKeys) {
    const feeRes = logic.createTransferResource({
      forwarderAddress: forwarder,
      quantity: feeAmount,
      receiverPublicKeys: feePublicKeys,
      token: tokenAddr,
    });
    intents.push({ create: { resource: feeRes, receiver: { type: "AnomaAddress", userPublicKeys: feePublicKeys, token: sdkToken, quantity: feeAmount } } });
  }

  const pb = new PayloadBuilder({ intents }).withAuthorization(keyring.authorityKeyPair.privateKey);
  const params = pb.build();
  assertBalanced(params);

  // Independent zero-trust verification of unwrap output
  const created = getCreatedResources(params);
  const unwrapOut = created[0]?.resource;
  if (!unwrapOut || !unwrapOut.isEphemeral) throw new LiveCheckError("unwrap_not_ephemeral");
  if (unwrapOut.valueRef !== independentEvmValueRef(receiverAddress)) throw new LiveCheckError("unwrap_value_mismatch");
  if (unwrapOut.labelRef !== independentLabelRef(forwarder, tokenAddr)) throw new LiveCheckError("unwrap_label_mismatch");

  const nullifier = pb.nullifiers[0]?.toHex().toLowerCase();
  if (!nullifier || pb.nullifiers.length !== 1) throw new BuildError("claim must consume exactly one resource");
  const outputCommitments = created.map(c => Resource.decode(c.resource).commitment().toHex().toLowerCase());
  const actionTreeRoot = `0x${normHex(new ActionTree(actionTags(pb)).toWitness())}` as `0x${string}`;

  return { params, nullifier, netAmount, outputCommitments, actionTreeRoot };
}

export interface BuildLiveShieldedClaimArgs {
  logic: TransferLogic;
  pins?: LiveChainPins;
  token: LiveTokenPin;
  keyring: UserKeyring;
  share: ShareResource;
  recipient: UserPublicKeys;
  feeAmount?: bigint;
  feePublicKeys?: UserPublicKeys;
}

/**
 * Builds a shielded in-pool claim (`1 Consumed Persistent -> 1 Created Persistent`).
 * On BSC mainnet, `feeAmount = 0n` is fee-exempt (verified live tx `0xfd9af1c3…6fc6`).
 */
export function buildLiveShieldedClaimParameters(args: BuildLiveShieldedClaimArgs): BuildLiveClaimResult {
  const pins = args.pins ?? LIVE_BSC_PINS;
  const feeAmount = args.feeAmount ?? 0n;
  const { logic, token, keyring, share, recipient, feePublicKeys } = args;
  const qty = BigInt(share.quantity);
  if (feeAmount < 0n) throw new BuildError("fee must be >= 0");
  if (feeAmount > 0n && !feePublicKeys) throw new BuildError("feePublicKeys required when feeAmount > 0");
  const netAmount = qty - feeAmount;
  if (netAmount <= 0n) throw new BuildError("share does not cover claim fee");

  const sdkToken = toSdkToken(token, pins);
  const forwarder = pins.forwarder.toLowerCase() as `0x${string}`;
  const tokenAddr = token.address.toLowerCase() as `0x${string}`;
  const pub = extractUserPublicKeys(keyring);
  const srcObj = Resource.decode({ ...share, quantity: qty });
  const outRes = logic.createTransferResource({
    forwarderAddress: forwarder,
    quantity: netAmount,
    receiverPublicKeys: recipient,
    token: tokenAddr,
  });

  const intents: ResolvedIntent[] = [
    {
      consume: {
        type: "AnomaAddress",
        resource: srcObj,
        nullifierKey: new NullifierKey(keyring.nullifierKeyPair.nk),
        token: sdkToken,
        userPublicKeys: pub,
      },
    },
    {
      create: {
        resource: outRes,
        receiver: { type: "AnomaAddress", userPublicKeys: recipient, token: sdkToken, quantity: netAmount },
      },
    },
  ];
  if (feeAmount > 0n && feePublicKeys) {
    const feeRes = logic.createTransferResource({
      forwarderAddress: forwarder,
      quantity: feeAmount,
      receiverPublicKeys: feePublicKeys,
      token: tokenAddr,
    });
    intents.push({ create: { resource: feeRes, receiver: { type: "AnomaAddress", userPublicKeys: feePublicKeys, token: sdkToken, quantity: feeAmount } } });
  }

  const pb = new PayloadBuilder({ intents }).withAuthorization(keyring.authorityKeyPair.privateKey);
  const params = pb.build();
  assertBalanced(params);

  const created = getCreatedResources(params);
  const recipientOut = created[0]?.resource;
  if (!recipientOut || recipientOut.isEphemeral) throw new LiveCheckError("shielded_claim_ephemeral");
  if (recipientOut.valueRef !== independentAnomaValueRef(recipient)) throw new LiveCheckError("shielded_claim_value_mismatch");
  if (recipientOut.labelRef !== independentLabelRef(forwarder, tokenAddr)) throw new LiveCheckError("shielded_claim_label_mismatch");

  const nullifier = pb.nullifiers[0]?.toHex().toLowerCase();
  if (!nullifier || pb.nullifiers.length !== 1) throw new BuildError("claim must consume exactly one resource");
  const outputCommitments = created.map(c => Resource.decode(c.resource).commitment().toHex().toLowerCase());
  const actionTreeRoot = `0x${normHex(new ActionTree(actionTags(pb)).toWitness())}` as `0x${string}`;

  return { params, nullifier, netAmount, outputCommitments, actionTreeRoot };
}
