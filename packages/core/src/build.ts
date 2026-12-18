import {
  NullifierKey, ParametersDraftResolver, PayloadBuilder, Resource, extractUserPublicKeys, getCreatedResources, selectTransferResources,
  type AppResource, type Parameters, type SupportedChainConfig, type TokenRegistry, type TransferBuilder, type UserKeyring, type UserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { shareKeyring } from "./derive.js";
import { paddingOutputs, type Tier } from "./padding.js";
import type { FillRandom } from "./bytes.js";
import type { ShareResource } from "./manifest.js";

export class BuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BuildError";
  }
}

export interface BuildCreateArgs {
  builder: TransferBuilder;
  chain: SupportedChainConfig;
  token: TokenRegistry;
  sender: UserKeyring;
  /** Sender's spendable resources (decrypted from the indexer or local records). */
  senderResources: AppResource[];
  /** Link seed; share i is paid to extractUserPublicKeys(shareKeyring(S, i)). */
  S: Uint8Array;
  amounts: bigint[];
  /** Fee output paid to chain.feePublicKeys (0n = no fee output). */
  feeAmount: bigint;
  /** Pad the created-resource count up to {4,8,16,32} by splitting the change. */
  pad: boolean;
  rng?: FillRandom;
}

export interface BuildCreateResult {
  params: Parameters;
  /** Final share resources (final nonce), in share order: what goes into the manifest. */
  shares: ShareResource[];
  /** Hex nullifiers of the consumed resources. */
  nullifiers: string[];
  createdCount: number;
  tier?: Tier;
  /** Padding / change outputs paid back to the sender, in output order. */
  changeOutputs: bigint[];
}

const sum = (xs: bigint[]): bigint => xs.reduce((a, b) => a + b, 0n);

export function shareToWire(r: ReturnType<Resource["encode"]>): ShareResource {
  return { ...r, quantity: r.quantity.toString(10) };
}

/** Sum of consumed quantities must equal sum of created quantities (single token). Throws BuildError otherwise. */
export function assertBalanced(params: Parameters): void {
  let consumed = 0n;
  let created = 0n;
  for (const r of params.resources) {
    if ("consumed" in r) consumed += r.consumed.resource.quantity;
    else created += r.created.resource.quantity;
  }
  if (consumed !== created) throw new BuildError(`unbalanced action: consumed ${consumed} != created ${created}`);
}

/** Sender resources -> N shares + fee + change (+ padding). Output order: shares, fee, change/padding pieces. */
export function buildCreateParameters(a: BuildCreateArgs): BuildCreateResult {
  const { builder, chain, token, sender, senderResources, S, amounts, feeAmount } = a;
  if (amounts.length < 1) throw new BuildError("no shares");
  if (amounts.some(x => x <= 0n)) throw new BuildError("share amounts must be positive");
  if (feeAmount < 0n) throw new BuildError("fee must be >= 0");
  const needed = sum(amounts) + feeAmount;
  const tokenRes = senderResources.filter(r =>
    !r.isEphemeral
    && r.chainId === chain.chainId
    && r.forwarder.toLowerCase() === chain.forwarderAddress.toLowerCase()
    && r.erc20TokenAddress.toLowerCase() === token.address.toLowerCase(),
  );
  if (tokenRes.length === 0) throw new BuildError("sender has no resources of this token");
  const selected = selectTransferResources(tokenRes, needed);
  const change = sum(selected.map(s => s.resource.quantity)) - needed;

  const senderPub = extractUserPublicKeys(sender);
  const resolver = new ParametersDraftResolver(builder, senderPub, sender.nullifierKeyPair.nk, chain);
  amounts.forEach((q, i) => {
    resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: extractUserPublicKeys(shareKeyring(S, i)), quantity: q, token });
  });
  const feeOutputs = feeAmount > 0n ? 1 : 0;
  if (feeAmount > 0n) resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: chain.feePublicKeys, quantity: feeAmount, token });

  let changeOutputs: bigint[] = [];
  let tier: Tier | undefined;
  if (a.pad) {
    const p = paddingOutputs({ shares: amounts.length, feeOutputs, change, rng: a.rng });
    tier = p.tier;
    changeOutputs = p.outputs;
    // Explicit pieces sum to the whole change, so the resolver adds no extra remainder output.
    for (const q of changeOutputs) resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: senderPub, quantity: q, token });
  } else if (change > 0n) {
    changeOutputs = [change];
  }

  const payload = new PayloadBuilder(resolver.build(selected.map(s => s.resource)));
  payload.withAuthorization(sender.authorityKeyPair.privateKey);
  const params = payload.build();
  assertBalanced(params);

  const created = getCreatedResources(params);
  const expectedCount = amounts.length + feeOutputs + changeOutputs.length;
  if (created.length !== expectedCount) throw new BuildError(`created ${created.length} resources, expected ${expectedCount}`);
  if (tier !== undefined && created.length !== tier) throw new BuildError("created count does not match padding tier");
  return {
    params,
    shares: created.slice(0, amounts.length).map(c => shareToWire(c.resource)),
    nullifiers: payload.nullifiers.map(n => n.toHex()),
    createdCount: created.length,
    ...(tier === undefined ? {} : { tier }),
    changeOutputs,
  };
}

export interface BuildClaimArgs {
  builder: TransferBuilder;
  chain: SupportedChainConfig;
  token: TokenRegistry;
  /** Share keyring K_i = shareKeyring(S, i). */
  keyring: UserKeyring;
  /** Final share resource from the manifest. */
  share: ShareResource;
  recipient: UserPublicKeys;
  feeAmount: bigint;
}

export interface BuildClaimResult {
  params: Parameters;
  nullifier: string;
  netAmount: bigint;
  /** Commitments of [recipient output, fee output?] in order. */
  outputCommitments: string[];
}

/** Consume share i (K_i authorises) -> (a_i - fee) to the recipient + fee to the fee collector. */
export function buildClaimParameters(a: BuildClaimArgs): BuildClaimResult {
  const { builder, chain, token, keyring, share, recipient, feeAmount } = a;
  const quantity = BigInt(share.quantity);
  if (feeAmount < 0n) throw new BuildError("fee must be >= 0");
  const net = quantity - feeAmount;
  if (net <= 0n) throw new BuildError("share does not cover the claim fee");
  const app: AppResource = {
    ...share, quantity, chainId: chain.chainId, network: chain.network, erc20TokenAddress: token.address, forwarder: chain.forwarderAddress,
  };
  const resolver = new ParametersDraftResolver(builder, extractUserPublicKeys(keyring), keyring.nullifierKeyPair.nk, chain);
  resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: recipient, quantity: net, token });
  if (feeAmount > 0n) resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: chain.feePublicKeys, quantity: feeAmount, token });
  const payload = new PayloadBuilder(resolver.build([app])).withAuthorization(keyring.authorityKeyPair.privateKey);
  const params = payload.build();
  assertBalanced(params);
  const nullifier = payload.nullifiers[0]?.toHex();
  if (!nullifier || payload.nullifiers.length !== 1) throw new BuildError("claim must consume exactly one resource");
  const outputCommitments = getCreatedResources(params).map(c => Resource.decode(c.resource).commitment().toHex());
  return { params, nullifier, netAmount: net, outputCommitments };
}

/** The nullifier a claim of `share` by `keyring` would produce (same for every claim of that share). */
export function shareNullifier(keyring: UserKeyring, share: ShareResource): string {
  const r = Resource.decode({ ...share, quantity: BigInt(share.quantity) });
  return r.nullifier(new NullifierKey(keyring.nullifierKeyPair.nk)).toHex();
}
