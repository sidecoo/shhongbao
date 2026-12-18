import {
  AuthorityVerifyingKey, Digest, NullifierKey, Resource, TransferBuilder, calculateLabelRef, calculateValueRefFromAuth, createUserKeyringFromIkm,
  extractUserPublicKeys, randomBytes, type AppResource, type EncodedResource, type SupportedChainConfig, type TokenRegistry, type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { ApiPaths, IndexerClient, TransferBackendClient } from "@anomapay/api";
import { MockBackend, type MockOptions } from "@anomapay/mock-backend";
import { ManifestStore, newWallet, type Env, type Wallet } from "../src/flows.js";

void ApiPaths;
/** Test-only constants. No real keys anywhere. */
export const FORWARDER = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607" as const;
export const USDT = "0x55d398326f99059fF775485246999027B3197955" as const;
export const PA = "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b" as const;
export const LOGIC_REF = bytesToHex(sha256(new TextEncoder().encode("test-logic-ref")));
export const E18 = 10n ** 18n;
export const token: TokenRegistry = { address: USDT, decimals: 18, name: "Tether USD", symbol: "USDT", network: "bsc", feeEnabled: true };

export const keyringFrom = (label: string): UserKeyring =>
  createUserKeyringFromIkm(sha256(new TextEncoder().encode(`test-only/${label}`)) as Uint8Array<ArrayBuffer>, "anoma-pay:keyring-seed");

export function seededRng(seed: number) {
  let x = (seed | 0) || 0x9e3779b9;
  return (buf: Uint8Array): Uint8Array => {
    for (let i = 0; i < buf.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; buf[i] = x & 255; }
    return buf;
  };
}

export const feeKeyring = keyringFrom("fee-collector");

export function makeChain(): SupportedChainConfig {
  return {
    chainId: 56, enabled: true, testnet: false, protocolAdapterAddress: PA, transferLogicVerifyingKey: LOGIC_REF, forwarderAddress: FORWARDER,
    percentageFee: 0, baseFee: 0, resourceFee: 0, genericCallForwarderAddress: FORWARDER, genericCallLogicVerifyingKey: LOGIC_REF, network: "bsc",
    tokens: [], feePublicKeys: extractUserPublicKeys(feeKeyring),
  };
}

function resourceFor(owner: UserKeyring, quantity: bigint): EncodedResource {
  return Resource.create(
    Digest.fromHex(LOGIC_REF), calculateLabelRef(FORWARDER, USDT), quantity,
    calculateValueRefFromAuth(new AuthorityVerifyingKey(owner.authorityKeyPair.publicKey), `0x${bytesToHex(owner.encryptionKeyPair.publicKey)}` as `0x${string}`),
    false, Digest.fromBytes(randomBytes()), new NullifierKey(owner.nullifierKeyPair.nk).commit(),
  ).encode();
}

/** Simulates a deposit: a resource owned by `w` appears on the mock chain and in the wallet. */
export function deposit(mock: MockBackend, w: Wallet, quantity: bigint): void {
  const enc = resourceFor(w.keyring, quantity);
  mock.seed([enc], bytesToHex(w.keyring.discoveryKeyPair.publicKey));
  w.resources.push({ ...enc, chainId: 56, network: "bsc", erc20TokenAddress: USDT, forwarder: FORWARDER } as AppResource);
}

export const fixedFee = { baseFee: (E18 / 1000n).toString(), percentageFee: "0", resourceFee: (E18 / 10000n).toString() };

export interface World { mock: MockBackend; env: Env }

let builderP: Promise<TransferBuilder> | undefined;

export async function makeWorld(mo: MockOptions = {}, envOver: Partial<Env> = {}): Promise<World> {
  const mock = new MockBackend({ fee: fixedFee, now: () => 1_800_000_000_000, ...mo });
  builderP ??= TransferBuilder.init(LOGIC_REF);
  const builder = await builderP;
  const transfer = new TransferBackendClient({ baseUrl: "http://mock-backend.invalid", fetch: mock.fetch, timeoutMs: 2000 });
  const indexer = new IndexerClient({ baseUrl: "http://mock-indexer.invalid", fetch: mock.fetch, timeoutMs: 2000 });
  const env: Env = {
    network: "bsc", chain: makeChain(), token, builder, transfer, indexer, chainReader: mock, manifests: new ManifestStore(),
    expected: { chainId: 56, logicRef: LOGIC_REF, forwarder: FORWARDER, token: USDT, protocolAdapter: PA, decimals: token.decimals }, idle: () => mock.tick(), unknownChecks: 12,
    now: () => 1_800_000_000_000, poll: { intervalMs: 1, timeoutMs: 3000 }, ...envOver,
  };
  return { mock, env };
}

export { newWallet };
