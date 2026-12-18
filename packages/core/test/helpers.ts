import {
  NullifierKey, Resource, TransferBuilder, calculateLabelRef, calculateValueRefFromAuth, createUserKeyringFromIkm, extractUserPublicKeys,
  getCreatedResources, AuthorityVerifyingKey, Digest, randomBytes,
  type AppResource, type SupportedChainConfig, type TokenRegistry, type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { buildCreateParameters, splitAmounts, type BuildCreateResult, type FillRandom, type ManifestBody, type SplitMode } from "../src/index.js";

/** Test-only constants. No real keys anywhere in this repo. */
export const TEST_SEED = new Uint8Array(32).fill(1);
export const FORWARDER = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607" as const;
export const USDT = "0x55d398326f99059fF775485246999027B3197955" as const;
export const PA = "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b" as const;
export const LOGIC_REF = bytesToHex(sha256(new TextEncoder().encode("test-logic-ref")));
export const E18 = 10n ** 18n;

export const token: TokenRegistry = { address: USDT, decimals: 18, name: "Tether USD", symbol: "USDT", network: "bsc", feeEnabled: true };

export const keyringFrom = (label: string): UserKeyring =>
  createUserKeyringFromIkm(sha256(new TextEncoder().encode(`test-only/${label}`)) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");

/** Deterministic xorshift-based filler: reproducible "randomness" for tests. */
export function seededRng(seed: number): FillRandom {
  let x = (seed | 0) || 0x9e3779b9;
  return buf => {
    for (let i = 0; i < buf.length; i++) {
      x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
      buf[i] = x & 255;
    }
    return buf;
  };
}

export function makeChain(feeKeyring = keyringFrom("fee-collector")): SupportedChainConfig {
  return {
    chainId: 56, enabled: true, testnet: false, protocolAdapterAddress: PA, transferLogicVerifyingKey: LOGIC_REF, forwarderAddress: FORWARDER,
    percentageFee: 0, baseFee: 0, resourceFee: 0, genericCallForwarderAddress: FORWARDER, genericCallLogicVerifyingKey: LOGIC_REF, network: "bsc",
    tokens: [], feePublicKeys: extractUserPublicKeys(feeKeyring),
  };
}

/** A spendable resource owned by `owner`. */
export function ownedResource(owner: UserKeyring, quantity: bigint): AppResource {
  const r = Resource.create(
    Digest.fromHex(LOGIC_REF), calculateLabelRef(FORWARDER, USDT), quantity,
    calculateValueRefFromAuth(new AuthorityVerifyingKey(owner.authorityKeyPair.publicKey), `0x${bytesToHex(owner.encryptionKeyPair.publicKey)}` as `0x${string}`),
    false, Digest.fromBytes(randomBytes()), new NullifierKey(owner.nullifierKeyPair.nk).commit(),
  );
  return { ...r.encode(), chainId: 56, network: "bsc", erc20TokenAddress: USDT, forwarder: FORWARDER };
}

export interface Fixture {
  builder: TransferBuilder;
  chain: SupportedChainConfig;
  sender: UserKeyring;
  feeKeyring: UserKeyring;
  S: Uint8Array;
  amounts: bigint[];
  create: BuildCreateResult;
  body: ManifestBody;
  /** Commitments of every created resource, as `ActionExecuted.commitments[]` would list them. */
  commitments: string[];
}

export interface FixtureOpts {
  n?: number; total?: bigint; fee?: bigint; pad?: boolean; mode?: SplitMode; balances?: bigint[]; S?: Uint8Array; min?: bigint;
}

let builderPromise: Promise<TransferBuilder> | undefined;
export const getBuilder = (): Promise<TransferBuilder> => (builderPromise ??= TransferBuilder.init(LOGIC_REF));

export async function makeFixture(o: FixtureOpts = {}): Promise<Fixture> {
  const { n = 5, total = 8n * E18, fee = E18 / 100n, pad = true, mode = "equal", balances = [10n * E18], S = TEST_SEED, min = E18 / 100n } = o;
  const feeKeyring = keyringFrom("fee-collector");
  const chain = makeChain(feeKeyring);
  const sender = keyringFrom("sender");
  const builder = await getBuilder();
  const amounts = splitAmounts({ total, n, min, mode, rng: seededRng(7) });
  const create = buildCreateParameters({
    builder, chain, token, sender, senderResources: balances.map(b => ownedResource(sender, b)), S, amounts, feeAmount: fee, pad, rng: seededRng(11),
  });
  const commitments = getCreatedResources(create.params).map(c => Resource.decode(c.resource).commitment().toHex());
  const body: ManifestBody = {
    v: 1, chainId: 56, pa: PA, forwarder: FORWARDER, logicRef: "0x" + LOGIC_REF, token: USDT, decimals: 18, N: n, mode,
    total: total.toString(), amounts: amounts.map(String), shares: create.shares, createTx: "0x" + "ab".repeat(32),
    createdAt: 1_800_000_000, expiresAt: 1_800_086_400, message: "test only",
  };
  return { builder, chain, sender, feeKeyring, S, amounts, create, body, commitments };
}

export const expectedFor = () => ({ chainId: 56, logicRef: LOGIC_REF, forwarder: FORWARDER, token: USDT });
