# @anomapay/worker

Cloudflare Worker (`wrangler.toml`, pure Fetch API + Web Crypto API, zero Node-only dependencies) providing:

1. **Write-once encrypted manifest storage (`PUT /m/:id`, `GET /m/:id`)**
   - Stores only opaque padded AES-256-GCM ciphertexts (`4,124`, `16,412`, or `65,564` bytes; default uniform `16,412` B for packets up to 32 shares) and an ephemeral per-packet ECDSA P-256 upload signature.
   - Enforces mandatory 30-day KV `expirationTtl` (`MANIFEST_TTL_SECONDS`, default `2,592,000` s), per-IP sliding-window rate limiting (`429` + `Retry-After`), optional `UPLOAD_AUTH_TOKEN` Bearer and `UPLOAD_HMAC_SECRET` HMAC upload gates, restricted `CORS_ORIGIN`, and short `Cache-Control: public, max-age=60` on `GET /m/:id`.
   - Rejects invalid IDs (`400`), non-tier lengths (`400`), oversized payloads (`413`), missing/invalid signatures (`401`), and overwrites (`409`).
   - Blind to link secret `S`, manifest key `K_m`, share amounts, greetings, and sender Pay Address. Zero request logging (`X-Shhongbao-No-Logs: true`).
   - **Honest free-tier boundary:** In-isolate rate limiting and eventually-consistent KV protect demo/low-volume deployments; high-traffic production deployments should pair with Cloudflare WAF Rate Limiting and Durable Objects or R2 conditional puts. Client-side link-anchored `senderPubKeyPin` guarantees tamper detection regardless of KV consistency.
2. **Fail-closed dual-RPC nullifier cache (`GET /nullifiers`, `scheduled` cron)**
   - Syncs `ActionExecuted` logs from the BSC production Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`) with mandatory `topic0 = 0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32`.
   - Applies a **15-block BSC confirmation lag** (`confirmedHead = min(primaryHead, secondaryHead) - 15`) and fails closed (zero KV writes) whenever the secondary RPC is missing, unreachable, or diverges beyond `MAX_RPC_DIVERGENCE_BLOCKS`.
   - Serves the complete nullifier set on `GET /nullifiers` so clients compare share nullifiers locally without revealing which share they are inspecting. Per-share `POST /nullifiers/check` is disabled (`410 Gone`).

## Commands

```bash
npm run typecheck --workspace=@anomapay/worker
npm test --workspace=@anomapay/worker
```
