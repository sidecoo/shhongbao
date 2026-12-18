# @anomapay/api

HTTP clients for the AnomaPay transfer backend and indexer, speaking the SDK 2.0 `Parameters` shape (ordered `resources[]`).
No network code runs unless you call a method; no credentials are hard-coded.

| File | Purpose |
|---|---|
| `transfer-client.ts` | `TransferBackendClient`: `configuration`, `estimateFee`, `transfer`, `transactionResult`, `transactionStatus` (one poll), `waitForCompletion` (polling loop). |
| `indexer-client.ts` | `IndexerClient`: `addKeys`, `resources`, `nullifyingTransactions` (plus `health`). |
| `serialize.ts` | **The only module that knows the wire format.** `serializeParameters` / `deserializeParameters`. |
| `redact.ts`, `errors.ts`, `http.ts` | Secret masking, typed errors, shared fetch wrapper (injectable `fetch`, timeout, abort, optional `headers`). |
| `paths.ts` | Paths copied from the pre-1.0 client (`probe/anoma/api-v0`). |

## Wire format: NOT CONFIRMED
The current request format is unknown. `serialize.ts` keeps the 2.0 order and applies the old snake_case rule to the `resource`
object only (as the pre-1.0 client did), with bigint as decimal strings. **The real format is pending confirmation from Heliax;
switching only requires changing `serialize.ts`** (`WIRE_FORMAT_CONFIRMED` is `false` until then). Paths and status names are
also from the old client; `normalizeStatus` accepts both the old names and `Queued / Proving / Proven / completed / Failed`.

## Auth
`new TransferBackendClient({ baseUrl, headers: { ... } })`: whatever goes in `headers` is sent on every request. Nothing else.

## Secrets
The indexer URL path contains the discovery **private** key. Every method that takes one registers it as a secret; errors
(`message`, `path`, `json`, stack), log lines and `util.inspect` output show `[redacted]` instead. As a second layer any 64-hex
path segment is masked even if unregistered. Errors never keep the original error as `cause`. The client never writes to
`console`; an optional `log` callback receives already-redacted lines. Tests: `test/redaction.test.ts`.

## Unknown outcomes
`ApiNetworkError` (timeout, lost response) and 5xx mean the submit outcome is **unknown**: check chain state before any resend
(`isUnknownOutcome`). SSE status is not implemented; polling is.

## Tests
`npm test` (stub `fetch`, no SDK init needed). `npm run typecheck`.
