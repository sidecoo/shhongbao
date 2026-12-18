/**
 * Client-side orchestration used by the end-to-end tests: create a packet, claim a share, resolve an unknown outcome,
 * recover unclaimed shares, restore a wallet. It uses @anomapay/core for all crypto and @anomapay/api for all I/O, so the
 * same flows run against a real backend by swapping the two clients. It talks to a SIMULATED backend in this repo.
 */
import {
  AuthorityVerifyingKey, NullifierKey, Resource, calculateValueRefFromAuth, extractUserPublicKeys, getCreatedResources,
  type AppResource, type EncodedResource, type Parameters, type SupportedChainConfig, type TokenRegistry, type TransferBuilder, type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import { bytesToHex } from "@noble/hashes/utils";
import { base64 } from "@scure/base";
import {
  DEFAULT_BSC_CONFIRMATIONS, UNIFORM_MANIFEST_TIER, buildClaimParameters, buildCreateParameters, decodeAnchoredLink, decodeLink, decryptRecoveryPack,
  deriveJournalKey, encodeAnchoredLink, encodeLink, encodeManifest, encryptClaimIntent, encryptRecoveryPack, evaluateSettlement, manifestId, manifestKey,
  normHex, openManifest, randomSeed, shareKeyring, shareNullifier, shareToWire, signManifest, splitAmounts, toHexStr, validateManifestShares,
  type ClaimIntent, type Expected, type FillRandom, type ManifestBody, type RecoveryPack, type ShareResource, type SplitMode,
} from "@anomapay/core";
import { ApiNetworkError, ApiResponseError, type FeeEstimate, type IndexerClient, type TransferBackendClient } from "@anomapay/api";
import { decodeSimulatedBlob } from "@anomapay/mock-backend";

export class FlowError extends Error {
  constructor(message: string, readonly detail?: unknown) {
    super(message);
    this.name = "FlowError";
  }
}

/** What a client would read from a BSC RPC (`ActionExecuted` of the create transaction + head block). The mock implements it. */
export interface ChainReader {
  actionExecuted(txHash: string): { nullifiers: string[]; commitments: string[]; block: number } | undefined;
  latestBlock(): number;
}

/** Write-once manifest store (the Worker, `PUT /m/{id}`). */
export class ManifestStore {
  private readonly m = new Map<string, Uint8Array>();
  put(id: string, blob: Uint8Array): void {
    if (this.m.has(id)) throw new FlowError("manifest already exists (write-once)");
    this.m.set(id, blob);
  }
  get(id: string): Uint8Array | undefined { return this.m.get(id); }
}

export interface Env {
  network: string;
  chain: SupportedChainConfig;
  token: TokenRegistry;
  builder: TransferBuilder;
  transfer: TransferBackendClient;
  indexer: IndexerClient;
  chainReader: ChainReader;
  expected: Expected;
  manifests: ManifestStore;
  /** Called between checks while an outcome is unknown. Real clients sleep; tests pass a function that advances the mock. */
  idle: () => Promise<void> | void;
  /** How many chain checks to make for an unknown outcome before reporting "pending". */
  unknownChecks: number;
  now: () => number;
  /** Poll settings for the status endpoint. */
  poll: { intervalMs: number; timeoutMs: number };
  /** Required BSC block confirmation depth before a tx counts as settled (default 15, spec 3.2.7). */
  requiredConfirmations?: number;
}

export interface Wallet {
  keyring: UserKeyring;
  resources: AppResource[];
  /** Encrypted claim intents, written BEFORE any send. */
  intents: Uint8Array[];
  /** Encrypted recovery packs (the "IndexedDB + downloaded backup" of the real client). */
  backups: Uint8Array[];
}

export const newWallet = (keyring: UserKeyring): Wallet => ({ keyring, resources: [], intents: [], backups: [] });
export const balance = (w: Wallet): bigint => w.resources.reduce((a, r) => a + r.quantity, 0n);

const toApp = (env: Env, r: EncodedResource): AppResource => ({
  ...r, chainId: env.chain.chainId, network: env.chain.network, erc20TokenAddress: env.token.address, forwarder: env.chain.forwarderAddress,
});

/** Register the wallet's discovery key pair with the indexer so it can find its resources. */
export async function registerKeys(env: Env, w: Wallet): Promise<void> {
  const d = w.keyring.discoveryKeyPair;
  await env.indexer.addKeys({ public_key: bytesToHex(d.publicKey), secret_key: bytesToHex(d.privateKey) });
}

const resourceNullifier = (kr: UserKeyring, r: EncodedResource): string =>
  normHex(Resource.decode(r).nullifier(new NullifierKey(kr.nullifierKeyPair.nk)).toHex());

/** Rebuild a wallet from the indexer alone (cleared browser): every discoverable resource minus those already nullified. */
export async function restoreWallet(env: Env, keyring: UserKeyring): Promise<Wallet> {
  const w = newWallet(keyring);
  await registerKeys(env, w);
  const res = await env.indexer.resources(bytesToHex(keyring.discoveryKeyPair.privateKey));
  const found = res.resources.flatMap(c => c.resources).map(x => decodeSimulatedBlob(x.resource_payload.blob));
  const nfs = found.map(r => resourceNullifier(keyring, r));
  const spent = await consumedSet(env, nfs);
  w.resources = found.filter((_, i) => !spent.has(nfs[i] as string)).map(r => toApp(env, r));
  return w;
}

async function consumedSet(env: Env, nullifiers: string[]): Promise<Set<string>> {
  if (nullifiers.length === 0) return new Set();
  const out = await env.indexer.nullifyingTransactions(nullifiers);
  return new Set(out.flatMap(c => c.nullifiers.map(n => normHex(n.tag))));
}

// ---------------------------------------------------------------- fees

/** SIMULATED fee formula (the real one is unknown): base + resourceFee * createdCount + moved * percentageFee / 10000. */
export function feeFrom(est: FeeEstimate, createdCount: number, moved: bigint): bigint {
  return BigInt(est.baseFee) + BigInt(est.resourceFee ?? "0") * BigInt(createdCount) + (moved * BigInt(est.percentageFee)) / 10_000n;
}

/** Build, estimate, rebuild until the fee stops changing (spec 3.2.4: at most 5 rounds). */
export async function convergeFee<B extends { params: Parameters; count: number }>(
  env: Env, moved: bigint, build: (fee: bigint) => B,
): Promise<{ fee: bigint; built: B; rounds: number }> {
  let fee = 0n;
  for (let round = 1; round <= 5; round++) {
    const built = build(fee);
    const est = await env.transfer.estimateFee(env.network, { feeToken: env.token.address, transaction: built.params });
    const next = feeFrom(est, built.count, moved);
    if (next === fee) return { fee, built, rounds: round };
    fee = next;
  }
  throw new FlowError("fee did not converge in 5 rounds");
}

// ---------------------------------------------------------------- create

export interface CreateOptions {
  n: number;
  total: bigint;
  min: bigint;
  mode: SplitMode;
  pad?: boolean;
  message?: string;
  /** Seconds until the sender may reclaim (informational: the chain has no time lock). */
  expiresInSeconds?: number;
  S?: Uint8Array;
  rng?: FillRandom;
}

export interface Packet {
  link: string;
  S: Uint8Array;
  manifestId: string;
  createTx: string;
  amounts: bigint[];
  tier: number | undefined;
  feeAmount: bigint;
  feeRounds: number;
  recoveryBlob: Uint8Array;
  nullifiers: string[];
  commitments: string[];
}

const allCreated = (p: Parameters): { resource: EncodedResource }[] => getCreatedResources(p);

/** Wait for a submitted request. Returns the transaction hash on success; an object describing why not otherwise. */
type SendResult =
  | { kind: "completed"; txHash: string }
  | { kind: "failed"; error: string }
  | { kind: "unknown"; reason: string };

async function send(env: Env, params: Parameters): Promise<SendResult> {
  let requestId: string;
  try {
    ({ requestId } = await env.transfer.transfer(env.network, params));
  } catch (e) {
    if (e instanceof ApiNetworkError || (e instanceof ApiResponseError && e.status >= 500)) return { kind: "unknown", reason: `submit: ${e.message}` };
    if (e instanceof ApiResponseError) return { kind: "failed", error: `rejected ${e.status}` };
    throw e;
  }
  const out = await env.transfer.waitForCompletion(requestId, { intervalMs: env.poll.intervalMs, timeoutMs: env.poll.timeoutMs });
  if (out.state === "completed") {
    const tx = out.result.transactionHash;
    if (!tx) return { kind: "unknown", reason: "completed without a transaction hash" };
    return { kind: "completed", txHash: tx };
  }
  if (out.state === "failed") return { kind: "failed", error: out.result.error ?? "failed" };
  return { kind: "unknown", reason: "status unavailable" };
}

/** Spec 3.2: split, pad, converge fee, save the recovery pack BEFORE sending, send, settle, publish the manifest. */
export async function createPacket(env: Env, sender: Wallet, o: CreateOptions): Promise<Packet> {
  const S = o.S ?? randomSeed();
  const amounts = splitAmounts({ total: o.total, n: o.n, min: o.min, mode: o.mode, ...(o.rng ? { rng: o.rng } : {}) });
  const { fee, built, rounds } = await convergeFee(env, o.total, f => {
    const r = buildCreateParameters({
      builder: env.builder, chain: env.chain, token: env.token, sender: sender.keyring, senderResources: sender.resources, S, amounts,
      feeAmount: f, pad: o.pad ?? true, ...(o.rng ? { rng: o.rng } : {}),
    });
    return { ...r, count: r.createdCount };
  });

  const created = allCreated(built.params);
  const commitments = created.map(c => normHex(Resource.decode(c.resource).commitment().toHex()));
  const localId = `create-${env.now()}-${sender.backups.length}`;
  const pack: RecoveryPack = {
    v: 1, S: encodeLink(S), shareCount: o.n, resources: created.map(c => shareToWire(c.resource)), requestId: localId, expectedCommitments: commitments,
    createdAt: Math.floor(env.now() / 1000),
  };
  const recoveryBlob = encryptRecoveryPack(pack, deriveJournalKey(sender.keyring, "recovery"));
  sender.backups.push(recoveryBlob);

  const sent = await send(env, built.params);
  if (sent.kind !== "completed") throw new FlowError(`create did not complete: ${sent.kind}`, sent);
  const exec = env.chainReader.actionExecuted(sent.txHash);
  if (!exec) throw new FlowError("ActionExecuted not found for create transaction");
  const verdict = evaluateSettlement({
    receiptSuccess: true,
    txBlock: exec.block,
    latestBlock: env.chainReader.latestBlock(),
    requiredConfirmations: env.requiredConfirmations ?? DEFAULT_BSC_CONFIRMATIONS,
    actionNullifiers: exec.nullifiers,
    actionCommitments: exec.commitments,
    expectedNullifiers: built.nullifiers,
    expectedCommitments: commitments,
  });
  if (!verdict.settled) {
    throw new FlowError(
      verdict.status === "confirming"
        ? `create transaction awaiting confirmations (${verdict.confirmations}/${verdict.requiredConfirmations})`
        : "ActionExecuted does not contain the expected nullifiers and commitments",
      verdict,
    );
  }

  const body: ManifestBody = {
    v: 1, chainId: env.chain.chainId, pa: env.chain.protocolAdapterAddress, forwarder: env.chain.forwarderAddress, logicRef: `0x${env.expected.logicRef.replace(/^0x/, "")}`,
    token: env.token.address, decimals: env.token.decimals, N: o.n, mode: o.mode, total: o.total.toString(), amounts: amounts.map(String), shares: built.shares,
    createTx: sent.txHash, createdAt: pack.createdAt, expiresAt: pack.createdAt + (o.expiresInSeconds ?? 86_400), message: o.message ?? "",
  };
  const manifest = signManifest(body, sender.keyring.authorityKeyPair.privateKey);
  env.manifests.put(manifestId(S), encodeManifest(manifest, manifestKey(S), o.rng, UNIFORM_MANIFEST_TIER));

  // The sender keeps the plaintext of its own outputs (change and padding) and drops what it spent.
  const spentNullifiers = new Set(built.nullifiers.map(normHex));
  sender.resources = sender.resources.filter(r => !spentNullifiers.has(resourceNullifier(sender.keyring, r)));
  const senderValueRef = ownerValueRef(sender.keyring);
  for (const c of created) if (c.resource.valueRef === senderValueRef && c.resource.nonce) sender.resources.push(toApp(env, c.resource));

  return { link: encodeAnchoredLink(S, manifest.senderSig.publicKey), S, manifestId: manifestId(S), createTx: sent.txHash, amounts, tier: built.tier, feeAmount: fee, feeRounds: rounds, recoveryBlob, nullifiers: built.nullifiers, commitments };
}

/** valueRef (base64, as the SDK encodes it) of a keyring's persistent resources. */
function ownerValueRef(k: UserKeyring): string {
  const pub = extractUserPublicKeys(k);
  const ref = calculateValueRefFromAuth(new AuthorityVerifyingKey(pub.authorityPublicKey), `0x${toHexStr(pub.encryptionPublicKey)}`);
  return base64.encode(ref.toBytes());
}

// ---------------------------------------------------------------- claim

export type ClaimOutcome =
  | { kind: "claimed"; index: number; net: bigint; via: "response" | "chain" }
  | { kind: "taken"; index: number }
  | { kind: "pending"; index: number }
  | { kind: "failed"; index: number; error: string };

export interface OpenedPacket { S: Uint8Array; body: ManifestBody }

/** Spec 3.3.1-2: open the manifest and validate every share against the chain configuration (including link-anchored signer pin). */
export function openPacket(env: Env, link: string): OpenedPacket {
  const { S, senderPubKeyPin } = decodeAnchoredLink(link);
  const blob = env.manifests.get(manifestId(S));
  if (!blob) throw new FlowError("manifest not found");
  const m = openManifest(blob, manifestKey(S), senderPubKeyPin ? { expectedSenderPubKeyPin: senderPubKeyPin } : undefined);
  const exec = env.chainReader.actionExecuted(m.body.createTx);
  if (!exec) throw new FlowError("create transaction not found on chain");
  const v = validateManifestShares({ manifest: m.body, S, createTxCommitments: exec.commitments, expected: env.expected });
  if (!v.ok) throw new FlowError("manifest validation failed", v.failures);
  return { S, body: m.body };
}

/** Spec 3.3.3: which shares are still unclaimed (their nullifier is not on chain). */
export async function unclaimedShares(env: Env, p: OpenedPacket): Promise<number[]> {
  const nfs = p.body.shares.map((s, i) => normHex(shareNullifier(shareKeyring(p.S, i), s)));
  const used = await consumedSet(env, nfs);
  return nfs.flatMap((n, i) => (used.has(n) ? [] : [i]));
}

/** Check chain state for a claim whose result is unknown. Never sends anything. */
async function classify(env: Env, w: Wallet, intent: ClaimIntent): Promise<"mine" | "taken" | "none"> {
  const nf = normHex(intent.expectedNullifier);
  const used = await consumedSet(env, [nf]);
  if (!used.has(nf)) return "none";
  const res = await env.indexer.resources(bytesToHex(w.keyring.discoveryKeyPair.privateKey));
  const mine = res.resources.flatMap(c => c.resources).map(x => decodeSimulatedBlob(x.resource_payload.blob));
  const wanted = new Set(intent.expectedOutputCommitments.map(normHex));
  const hit = mine.filter(r => wanted.has(normHex(Resource.decode(r).commitment().toHex())));
  if (hit.length === 0) return "taken";
  for (const r of hit) if (!w.resources.some(x => x.nonce === r.nonce)) w.resources.push(toApp(env, r));
  return "mine";
}

/** Claim share `index` of an opened packet into `w`. Stores the intent first; never resends after an unknown outcome. */
export async function claimShare(env: Env, w: Wallet, p: OpenedPacket, index: number, recipientKeyring: UserKeyring = w.keyring): Promise<ClaimOutcome> {
  const share: ShareResource | undefined = p.body.shares[index];
  if (!share) throw new FlowError("no such share");
  const kr = shareKeyring(p.S, index);
  const recipient = extractUserPublicKeys(recipientKeyring);
  const quantity = BigInt(share.quantity);
  const { built } = await convergeFee(env, quantity, f => {
    const r = buildClaimParameters({ builder: env.builder, chain: env.chain, token: env.token, keyring: kr, share, recipient, feeAmount: f });
    return { ...r, count: allCreated(r.params).length };
  });
  const intent: ClaimIntent = {
    v: 1, shareIndex: index, requestId: `claim-${env.now()}-${w.intents.length}`, expectedNullifier: built.nullifier, expectedOutputCommitments: built.outputCommitments,
    netAmount: built.netAmount.toString(), createdAt: Math.floor(env.now() / 1000),
  };
  w.intents.push(encryptClaimIntent(intent, deriveJournalKey(w.keyring, "claim-intent")));

  const sent = await send(env, built.params);
  if (sent.kind === "completed") {
    const exec = env.chainReader.actionExecuted(sent.txHash);
    if (!exec) throw new FlowError("ActionExecuted not found for claim transaction");
    const verdict = evaluateSettlement({
      receiptSuccess: true,
      txBlock: exec.block,
      latestBlock: env.chainReader.latestBlock(),
      requiredConfirmations: env.requiredConfirmations ?? DEFAULT_BSC_CONFIRMATIONS,
      actionNullifiers: exec.nullifiers,
      actionCommitments: exec.commitments,
      expectedNullifiers: [built.nullifier],
      expectedCommitments: built.outputCommitments,
    });
    if (!verdict.settled) {
      throw new FlowError(
        verdict.status === "confirming"
          ? `claim transaction awaiting confirmations (${verdict.confirmations}/${verdict.requiredConfirmations})`
          : "ActionExecuted does not match the claim",
        verdict,
      );
    }
    const out = allCreated(built.params)[0];
    if (recipientKeyring === w.keyring && out) w.resources.push(toApp(env, out.resource));
    return { kind: "claimed", index, net: built.netAmount, via: "response" };
  }
  // Failed or unknown: the chain decides.
  for (let i = 0; i < env.unknownChecks; i++) {
    const c = await classify(env, w, intent);
    if (c === "mine") return { kind: "claimed", index, net: built.netAmount, via: "chain" };
    if (c === "taken") return { kind: "taken", index };
    if (sent.kind === "failed") return { kind: "failed", index, error: sent.error };
    await env.idle();
  }
  return { kind: "pending", index };
}

/** Spec 3.3.7 loop: claim a share; if someone else took it, pick another unclaimed one. */
export async function claimAny(env: Env, w: Wallet, p: OpenedPacket, preferred: number): Promise<ClaimOutcome> {
  let idx = preferred;
  for (let tries = 0; tries < p.body.N; tries++) {
    const r = await claimShare(env, w, p, idx);
    if (r.kind !== "taken") return r;
    const left = await unclaimedShares(env, p);
    const next = left.find(i => i !== idx);
    if (next === undefined) return r;
    idx = next;
  }
  return { kind: "failed", index: idx, error: "no share left" };
}

// ---------------------------------------------------------------- recovery

export interface Recovered { claimed: number[]; alreadyGone: number[]; pending: number[] }

/** Spec 3.4: from the encrypted recovery pack alone, reclaim every share nobody has claimed. */
export async function recoverUnclaimed(env: Env, w: Wallet, blob: Uint8Array): Promise<Recovered> {
  const pack = decryptRecoveryPack(blob, deriveJournalKey(w.keyring, "recovery"));
  const S = decodeLink(pack.S);
  // The pack explicitly records `shareCount`; verify each of the first `shareCount` outputs belongs to shareKeyring(S, i).
  const shares: ShareResource[] = [];
  for (let i = 0; i < pack.shareCount; i++) {
    const r = pack.resources[i] as ShareResource;
    const pub = extractUserPublicKeys(shareKeyring(S, i));
    const want = base64.encode(calculateValueRefFromAuth(new AuthorityVerifyingKey(pub.authorityPublicKey), `0x${toHexStr(pub.encryptionPublicKey)}`).toBytes());
    if (r.valueRef !== want) throw new FlowError(`recovery pack share #${i} does not match derived key`);
    shares.push(r);
  }
  const p: OpenedPacket = { S, body: { N: shares.length, shares } as unknown as ManifestBody };
  const open = await unclaimedShares(env, p);
  const out: Recovered = { claimed: [], alreadyGone: [], pending: [] };
  for (let i = 0; i < shares.length; i++) {
    if (!open.includes(i)) { out.alreadyGone.push(i); continue; }
    const r = await claimShare(env, w, p, i);
    (r.kind === "claimed" ? out.claimed : out.pending).push(i);
  }
  return out;
}
