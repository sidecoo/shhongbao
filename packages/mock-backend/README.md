# @anomapay/mock-backend

**Simulated backend, not AnomaPay.** An in-memory stand-in for the transfer backend, the indexer and a chain reader, so the
clients in `@anomapay/api` and the flows in `@anomapay/e2e` can run offline. It proves nothing about the real service.

```ts
import { initSdkNode } from "@anomapay/core";
import { MockBackend } from "@anomapay/mock-backend";
await initSdkNode();
const mock = new MockBackend({ fee: { baseFee: "5", percentageFee: "0", resourceFee: "2" } });
const transfer = new TransferBackendClient({ baseUrl: "http://mock.invalid", fetch: mock.fetch });
```

## What it checks (with the real SDK)
For every `transfer`: each consumed resource decodes, its `nullifierKey` matches the resource's nullifier-key commitment, the
nullifier is derived from resource + key, no duplicate nullifier or commitment inside the action, non-ephemeral consumed
resources exist in the commitment set, and consumed = created per token (`labelRef`). Malformed or unbalanced actions get 4xx
and are not queued. Nullifiers already used get status `Failed` (at submit, or at commit if a racing action won).

## What it does NOT check
Authorisation signatures, proofs, Merkle paths, fee payment, token ownership beyond the above. The fee numbers are fixed
configuration. The wire format and status names are guesses (see `@anomapay/api` `serialize.ts`). The "indexer" returns
**unencrypted** JSON blobs. `/tags/<key>` answers 404 with a body that echoes the key, on purpose, to test redaction.

## Behaviour
- Statuses: `Queued -> Proving -> Proven -> completed` (or `Failed`). With `advanceOnRead` (default) each status read reports the
  current stage and then moves on; otherwise use `tick()`, `step(id)`, `finish(id)`. State changes (nullifiers, commitments,
  indexer blobs) happen only at `completed`.
- Fault injection: `injectFault(route, kind, times)` with route `transfer | result | estimateFee | indexer` and kind
  `loseResponse` (processed, response dropped), `timeout` (processed, hangs until the client aborts), `serverError` (500, not processed).
- Test views: `seed()` (simulated deposit), `liveSupply()`, `hasNullifier()`, `hasCommitment()`, `actionExecuted(txHash)`
  (a stand-in for reading `ActionExecuted` from a BSC RPC), `acceptedTransfers`, `seenPaths`.

The SDK must be initialised first (`initSdkNode()`).

## Tests
`npm test` (22 tests of the mock's own rules).
