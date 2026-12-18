# AnomaPay facts this project relies on (checked 2026-12-18)

Labels: **[ran]** executed locally; **[src]** read in source; **[chain]** read from BSC mainnet; **[docs]** official docs.

## SDK (`@anomaorg/anoma-app-sdk` 2.0.1)

- A keyring can be derived from any seed with `createUserKeyringFromIkm(ikm, "anoma-pay:keyring-seed")`; no passkey is needed. **[src]** `examples/balance/src/main.ts`; **[ran]**
- Everything up to a signed backend `Parameters` payload works offline: Pay Address encode/decode, `TransferLogic` resources, multi-receiver `ParametersDraftResolver`, `PayloadBuilder.withAuthorization`. **[ran]**
  - One transfer to 5 receivers + fee + change: 8 resources, 7.4 KB JSON, built in 25 ms.
  - A claim (spend one share, pay claimer + fee): 3 resources, 2.8 KB.
  - Spending the same resource twice produces the same nullifier. **[ran]**
- The backend receives, for every consumed resource, the resource, the owner's **nullifier key** and the witness (authorization signature and public keys); for every created resource, the receiver's public keys. **[src]** `src/transfer/models/PayloadBuilder.ts`
- Fees are an extra output to `chain.feePublicKeys` inside the same action (base + percentage + per-resource fee from the backend configuration). **[src]** `src/transfer/models/SwapResolver.ts`; configuration type in the pre-1.0 API client.
- The backend and indexer HTTP clients were removed from the package in 1.0.0 (PR #69). Their pre-1.0 source contains no authentication header. **[src]** commit `245f4bd^:src/api/`
- `initSdk()` fails under Node: the wasm is loaded with `fetch(new URL(..., import.meta.url))`, and Node's `fetch` does not support `file:` URLs. A four-line shim fixes it. **[ran]**
- `examples/balance` imports `IndexerClient`, `TransferBackendClient` and helpers that 2.0.1 does not export. **[src]**

## Endpoints

- The SDK example uses `https://pay.prod.heliax.app` (backend) and `https://galileo.prod.heliax.app` (indexer). Both resolve, but every path we tried, including the client's real paths `/health` and `/api/v1/configuration/all`, returns an empty 404 from the load balancer without credentials. **[ran]**
- The docs' `backend.anoma.money`, `indexer.anoma.money`, `envio.anoma.money` do not resolve. **[ran]**
- Credentials are issued by Heliax; the docs say "contact Heliax". **[docs]** https://docs.anoma.net/build-simple-app

## BSC deployments

| Contract | Address | Source |
|---|---|---|
| Protocol Adapter (production) | `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b` | `anoma/pa-evm` `crates/bindings/deployments.json` |
| Protocol Adapter (staging, also on chain 56) | `0xcAbD94195d47f978D366D4Eecf8d464Fd1cEDeE4` | same |
| ERC-20 forwarder (production) | `0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607` | `anoma/anomapay-erc20-forwarder` `crates/bindings/deployments.json` |
| ERC-20 forwarder (staging) | `0x3434F865e2e56c5Fb889CC935Dd4d0c087C4F916` | same |

There is no BSC testnet (chain 97) deployment.

## What the chain shows

- `ActionExecuted(actionTreeRoot, nullifiers[], consumedLogicRefs[], commitments[], createdLogicRefs[])` is emitted per action, so the number of consumed and created resources is public. Each created resource also emits an encrypted `ResourcePayload` and `DiscoveryPayload`; deposits and withdrawals emit `ForwarderCallExecuted` with token and amount. **[src]** `anoma/pa-evm` `contracts/src`; topics matched on-chain **[chain]**
- Usage on the production Protocol Adapter, 576,000 blocks (~72 h) ending at block 139,955,779: 21 transactions, 20 `ActionExecuted`, 45 created-resource payloads, 11 forwarder calls (deposits/withdrawals); the last one 8.4 h before the read. **[chain]**

## Trust model (AnomaPay's own statement)

The proving service operator and the machines that generate proofs see the unencrypted witness (sender, receiver, asset, amount). Deposit and withdrawal addresses are visible on-chain. **[docs]** https://docs.anoma.net/anoma-pay-trust-model

## SDK quirk found while building the simulated backend

- `PublicKey.toBase64()` in 2.0.1 returns base64 of a JSON-encoded hex string (68 bytes), not base64 of the raw key bytes. Anything that compares or indexes keys in that form must decode it the same way. **[ran]**
