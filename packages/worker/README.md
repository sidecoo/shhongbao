# @anomapay/worker

Cloudflare Worker v6.1.0 (`wrangler.toml`, pure Fetch API + Web Crypto API, zero Node-only dependencies) backed by a strongly consistent **Cloudflare SQLite Durable Object** (`SHHONGBAO_STATE`, `ShhongbaoStateDO`) providing:

1. **Fail-closed dual-RPC nullifier snapshot (`GET /nullifiers`, `scheduled` cron)**
   - Syncs `ActionExecuted` logs from the BSC production Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`) with mandatory `topic0 = 0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32`.
   - Seeded with **1,568 verified historical BSC Mainnet nullifiers** (blocks `134,526,724..142,464,710`, permanently retaining 2026-12-19 claimed shares across cold restarts).
   - **Per-chunk durable persistence:** Every scanned 1,000-block chunk is committed to SQLite Durable Object storage immediately so a transient RPC failure on a later chunk never discards earlier progress.
   - Applies a **15-block BSC confirmation lag** (`confirmedHead = min(primaryHead, secondaryHead) - 15`) and fails closed whenever dual-RPC tip agreement fails or diverges beyond `MAX_RPC_DIVERGENCE_BLOCKS`.
   - Serves the complete nullifier set on `GET /nullifiers` so clients compare share nullifiers locally without revealing which share they are inspecting. Per-share `POST /nullifiers/check` is permanently disabled (`410 Gone`).
2. **Address-free Same-Denomination Public Transfers histogram (`GET /anonymity-stats`)**
   - Continuously accumulates public `anomapay-erc20-forwarder` (`0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607`) USDT/USDC wrap/unwrap transfer counts (zero user addresses or tx hashes stored or returned).
   - Persists cursor progress per chunk in `ShhongbaoStateDO` and reports the real measured `gapBlocks = Math.max(0, chainHead - toBlock)` alongside `chainHead`, `source`, and `degraded` (never hardcodes `gapBlocks: 0`).
   - Uses three independent public `eth_getLogs`-capable BSC Mainnet RPCs (`bsc-rpc.publicnode.com`, `public-bsc-mainnet.fastnode.io`, `56.rpc.thirdweb.com`) with automatic failover and optional `ARCHIVE_RPC_URL` secret support.
3. **Write-once encrypted manifest storage (`PUT /m/:id`, `GET /m/:id`, sandbox/legacy compatibility)**
   - Stores only opaque padded AES-256-GCM ciphertexts (`4,124`, `16,412`, or `65,564` bytes) and an ephemeral per-packet ECDSA P-256 upload signature.
   - Enforces mandatory 30-day TTL (`MANIFEST_TTL_SECONDS`, default `2,592,000` s), per-IP sliding-window rate limiting (`429` + `Retry-After`), optional `UPLOAD_AUTH_TOKEN` Bearer and `UPLOAD_HMAC_SECRET` HMAC upload gates, restricted `CORS_ORIGIN`, and short `Cache-Control: public, max-age=60` on `GET /m/:id`.
   - Rejects invalid IDs (`400`), non-tier lengths (`400`), oversized payloads (`413`), missing/invalid signatures (`401`), and overwrites (`409`). Zero request logging (`X-Shhongbao-No-Logs: true`).

## Commands

```bash
npm run typecheck --workspace=@anomapay/worker
npm test --workspace=@anomapay/worker
```
