# Shhongbao — Private Red Packets on AnomaPay (BNB Smart Chain)

**One sender, many claimers — amounts, sender identity, and who claimed what stay inside AnomaPay's shielded pool.** Recipients open a chat link (`/c#<seed>.<senderPin>`) and claim with zero prior wallet and zero gas (claim fees are deducted directly from each share).

- **Live Web App:** https://shhongbao.sidecoo.com
- **Source Repository:** https://github.com/boowenchen/shhongbao
- **Demo Video (1:41):** https://youtu.be/jt7tS-Df4hg *(synthesized English narration)*
- **Track:** AnomaPay — *Onchain Privacy Made Easy* (BNB Chain Privacy Hackathon)

> **Honest Simulation & Credential Disclosure:** All cryptographic derivation, resource construction, manifest encryption, 11-check per-share validation, Cloudflare Worker handler logic, and browser UI run on real `@anomaorg/anoma-app-sdk@2.0.1` WASM. The live static site (`https://shhongbao.sidecoo.com`) runs the Cloudflare Worker handler in-browser backed by `MemoryKV` (standalone Cloudflare Workers KV deployment uses `packages/worker/wrangler.toml`). Because Heliax's production BSC endpoints (`pay.prod.heliax.app` / `galileo.prod.heliax.app`) require issued credentials (requested alongside upstream issue [anoma/anoma-app-sdk#88](https://github.com/anoma/anoma-app-sdk/issues/88)) and `WIRE_FORMAT_CONFIRMED = false` in `packages/api/src/serialize.ts`, end-to-end execution runs against our structural `@anomapay/mock-backend` (**clearly labelled `Simulated Backend`** across the UI, tests, and `evidence.json`). Switching to **Live Heliax Endpoint** fails closed on every operation until credentials are configured.

---

## 1. Target Users & Real-World Problem (Measured on BSC Mainnet)

### Who Uses Shhongbao
- **Community hosts, KOLs, and project teams** distributing group red packets in Telegram, LINE, WeChat, or Discord without publishing their treasury address, payout sizes, or full recipient roster on-chain.
- **Friends and families** sending private holiday gifts (e.g., Lunar New Year) over ordinary chat links without requiring recipients to install an app or hold BNB for gas.
- **Recipients** who want to claim small payouts without permanently linking their wallet address to the sender, other recipients, or prior funding sources.

### Why Public On-Chain Red Packets Fail Privacy (Measured on BSC Mainnet)
Measured from BSC mainnet blocks `134,531,505–137,185,882` (2026-11-20 → 2026-12-03, `AgcRedPackets` + USDT red packets):
- **153 public red packets**, **6,642 claims**, **3,481 distinct claimer addresses** — **100%** expose sender, claimer address, per-share amount, and transaction publicly.
- **1,566 claimer addresses** appear across ≥ 2 packets (cross-packet linkable).
- **49.4% (329 / 666 sampled)** share their first BNB funding source with another claimer (a lower bound; 33.8% trace to personal-operator wallets with nonce < 10,000, e.g. `AgcRedPackets #1` & `#10`).

### How Shhongbao Integrates AnomaPay
Shhongbao builds directly on the **AnomaPay Resource Machine** (`@anomaorg/anoma-app-sdk@2.0.1`) with **zero custom smart contracts**:
- **Send:** One standard `TransferLogic` shielded action paying `N` one-time Pay Addresses derived from link seed `S` via frozen HKDF-SHA256 (`packages/core/src/derive.ts`), with sender change split into self-owned padding outputs to `{4, 8, 16, 32}`.
- **Claim:** Recipient spends share `i` using its derived authority key; the claim fee is paid inside the same action out of share `i`, so recipients need zero prior balance or BNB gas.
- **Group vs. Dedicated Links:** Group-link holders decrypt the manifest and see every share amount before claiming, and can claim more than one share (the protocol guarantees each share is spent at most once). For strict one-share-per-person isolation, **Dedicated Links** generate `N` independent seeds and manifests.
- **Upstream SDK Contribution:** Filed [anoma/anoma-app-sdk#88](https://github.com/anoma/anoma-app-sdk/issues/88) documenting Node.js `initSdk()` WASM loading failure (`fetch` on `file:` URLs), `examples/balance` missing exports in 2.0.1, and `PublicKey.toBase64()` JSON-quoted hex encoding, accompanied by a verified local patch (`docs/SDK-FINDINGS.md`).

---

## 2. Chains & Contract Addresses

Shhongbao deploys **no custom smart contracts**. All shielded actions target AnomaPay's official BSC Mainnet contracts. **AnomaPay has no BSC Testnet (chain 97) deployment.**

| Network | Contract / Role | Address | Explorer | Source Verified |
|---|---|---|---|---|
| **BSC Mainnet (56)** | AnomaPay Protocol Adapter (production) | `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b` | [BscScan](https://bscscan.com/address/0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b) | Official (`anoma/pa-evm`) |
| **BSC Mainnet (56)** | AnomaPay Protocol Adapter (staging) | `0xcAbD94195d47f978D366D4Eecf8d464Fd1cEDeE4` | [BscScan](https://bscscan.com/address/0xcAbD94195d47f978D366D4Eecf8d464Fd1cEDeE4) | Official (`anoma/pa-evm`) |
| **BSC Mainnet (56)** | AnomaPay ERC-20 Forwarder (production) | `0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607` | [BscScan](https://bscscan.com/address/0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607) | Official (`anoma/anomapay-erc20-forwarder`) |
| **BSC Mainnet (56)** | AnomaPay ERC-20 Forwarder (staging) | `0x3434F865e2e56c5Fb889CC935Dd4d0c087C4F916` | [BscScan](https://bscscan.com/address/0x3434F865e2e56c5Fb889CC935Dd4d0c087C4F916) | Official (`anoma/anomapay-erc20-forwarder`) |
| **BSC Mainnet (56)** | Custom Shhongbao contracts | **None** | — | N/A |
| **BSC Testnet (97)** | AnomaPay contracts | **None** (no testnet deployment by AnomaPay) | — | N/A |
| **BSC Mainnet (56)** | Measured public baseline: `AgcRedPackets` (read-only) | `0x23cede0f38e39924b215092710d95a6e1c9e7dfe` | [BscScan](https://bscscan.com/address/0x23cede0f38e39924b215092710d95a6e1c9e7dfe) | Third-party reference |
| **BSC Mainnet (56)** | Measured public baseline: USDT Red Packet (read-only) | `0x0982f3c50e1447839a011346c9d98b9ecee8f8c8` | [BscScan](https://bscscan.com/address/0x0982f3c50e1447839a011346c9d98b9ecee8f8c8) | Third-party reference |

---

## 3. What Is Private, Who Can See What & What Remains Public

Full 12-fact × 6-actor matrix: [`THREAT-MODEL.md`](THREAT-MODEL.md), machine-readable [`visibility.json`](visibility.json), and the interactive 5-role **Who Can See What Lab** at `https://shhongbao.sidecoo.com/#/visibility`.

### Summary of Selective Visibility
- **Hidden from Public BSC Observers:** Sender Pay Address, recipient Pay Addresses, total packet value, per-share amounts, exact share count (masked to `{4, 8, 16, 32}` padding buckets), greeting message, and link secret `S`.
- **Hidden from Our Cloudflare Worker (`sidecoo service`):** Link secret `S` (kept in URL `#fragment` and scrubbed via `history.replaceState`), manifest key `K_m`, plaintext amounts, greeting message, sender/claimer Pay Addresses, and which specific share a claimer checks (clients download the full nullifier snapshot via `GET /nullifiers`; `POST /nullifiers/check` is disabled with `410 Gone`). All manifests up to 32 shares are padded uniformly to `16,412 B`.
- **Visible to Group-Link Holders (incl. chat platform carrying the link):** All share amounts, total, `N`, greeting, and which share index was claimed and when (but not which Pay Address claimed it). Use **Dedicated Links** to isolate each recipient.
- **Visible to AnomaPay Proving Operator (Heliax / Vast.ai provers — honest disclosure):** Receives the unencrypted proving witness (consumed resource plaintexts, owner nullifier key, sender/receiver public keys, amounts) during proof generation. Never receives authority private keys, so it **cannot steal funds**.

### What Remains Public on BSC
- That a shielded transaction occurred and its block timestamp.
- Padded number of created commitments (`{4, 8, 16, 32}`) for packet creation, and 1-input structure for each claim.
- Every deposit into and withdrawal out of the shielded pool (`ForwarderCallExecuted`: EVM address, token, amount).
- AnomaPay's submitter as gas payer and the `TransferLogic` reference used.
- Client IP addresses observed by backend, indexer, and Worker endpoints (network-level anonymity is out of scope).
- **Small BSC anonymity set today:** 20 `ActionExecuted` events measured over ~72 h ending at block `139,955,779`, making timing correlation cheap on a quiet chain.

---

## 4. Known Limits, Trust Assumptions, Abuse Risks & Next Milestones

- **Known Limits:**
  - Links are bearer instruments; group links do not enforce one share per person and reveal all amounts to holders before claiming.
  - Expiry is a UI hint only (`TransferLogic` has no on-chain time lock); senders can reclaim unclaimed shares before expiry via the encrypted Recovery Bundle.
  - Free-tier Cloudflare Worker KV is eventually consistent and uses in-isolate per-IP rate limiting (`429`) plus 30-day `expirationTtl`; client-side link-anchored `senderPubKeyPin` (`#<S>.<pin>`) prevents manifest forgery regardless of KV consistency.
  - Live Heliax 2.0 HTTP wire format (`WIRE_FORMAT_CONFIRMED = false`) has not yet been tested against production Heliax servers pending credentials.
- **Trust Assumptions:** AnomaPay proving operator (witness visibility, cannot steal), AnomaPay indexer (availability for discovery), static site host (mitigated via open-source reproducible build, zero external CDNs, strict `connect-src` CSP, `frame-ancestors 'none'`), and dual independent BSC RPCs (the secondary RPC verifies tip-height consistency fail-closed while `eth_getLogs` queries the primary RPC; full dual-RPC log cross-check is a next milestone).
- **Abuse Risks & Mitigations:** Scam "free money" phishing links — the Claim Desk never requests EVM private keys or wallet signatures; funds can only move from the red-packet share to the claimer's Pay Address or fresh browser identity.
- **Next Milestones:**
  1. Finalize 2.0 wire format and verify raw BSC mainnet `ActionExecuted` ABI log upon receiving Heliax credentials, then run an end-to-end BSC mainnet send → claim → reclaim → withdraw cycle recorded in `evidence.json`.
  2. Upgrade Worker manifest storage from KV to Cloudflare Durable Objects or R2 conditional puts paired with Cloudflare WAF rate limiting, and extend dual-RPC sync from fail-closed tip-height verification to full dual-RPC `eth_getLogs` cross-checking.
  3. Wire planned UI hardening items — passphrase-protected links & passphrase-wrapped recovery bundles (scrypt KDF already implemented & test-vectored in `packages/core/src/derive.ts`), opt-in signed claim notes, session-clear button, claim jitter, and build-hash display — into `apps/web`.

---

## 5. Simulated & Self-Operated Component Disclosure

| Component | Status | Notes |
|---|---|---|
| `@anomapay/core` + `@anomaorg/anoma-app-sdk@2.0.1` WASM | **Real cryptography (offline)** | Real HKDF-SHA256, AES-256-GCM, resource commitments, nullifiers, and authorization signatures. |
| `@anomapay/mock-backend` | **Simulated** | In-memory stand-in for Heliax transfer backend and indexer; runs real SDK structural/nullifier checks, does not verify ZK proofs or submit to BSC. |
| `packages/worker` | **Self-operated (in-browser `MemoryKV` on live static site; Workers KV via `packages/worker/wrangler.toml`)** | Cloudflare Worker storing opaque encrypted manifests + nullifier cache (`advisory` notice field & `x-shhongbao-source: cache-advisory` header). Secondary RPC verifies tip-height consistency fail-closed while `eth_getLogs` queries the primary RPC. |
| `apps/web` (`https://shhongbao.sidecoo.com`) | **Self-operated static site** | Defaults to `Simulated Backend` with prominent banner; `Live Heliax Endpoint` mode fails closed until credentials are provided. |
| BSC Mainnet telemetry (`153` packets / `20` PA actions) | **Live read-only measurement** | Directly measured from public BSC mainnet logs (no mainnet funds spent). |

---

## 6. Repository Structure, Tests & Security Audit

| Workspace | Purpose | Tests |
|---|---|---:|
| [`packages/core`](packages/core) | Frozen HKDF-SHA256 derivation & vectors, link-anchored `senderSig`, CSPRNG splitting, `{4,8,16,32}` padding, uniform 16 KB AES-GCM manifests, 11-check `validateManifestShares`, `RecoveryPack` (`shareCount`), BSC 15-block `evaluateSettlement`, Node WASM init shim | **168 passed** · **97.87% Stryker mutation** |
| [`packages/api`](packages/api) | AnomaPay 2.0 ordered `resources[]` HTTP client + discovery private-key, uppercase `0X`, and credential header redaction | **26 passed** |
| [`packages/mock-backend`](packages/mock-backend) | Browser- & Node-compatible simulated transfer backend + indexer using real SDK commitment/nullifier checks and fault injection | **22 passed** (simulated) |
| [`packages/e2e`](packages/e2e) | Full client orchestration: group packet, race collision, unknown-outcome intent journal, cleared-browser recovery, dedicated links, 15-block BSC settlement gate | **14 passed** (simulated) |
| [`packages/worker`](packages/worker) | Cloudflare Worker (`wrangler.toml`, pure Fetch + Web Crypto, zero Node deps): write-once manifest KV (30-day TTL, per-IP rate limit, Bearer/HMAC gate, 60 s cache TTL), mandatory `ActionExecuted` topic0, 15-block lag, fail-closed dual-RPC tip-height check + primary `eth_getLogs` sync, `POST /nullifiers/check` disabled (`410`) | **9 passed** |
| [`apps/web`](apps/web) | Pure static Vite + TypeScript frontend (zero external CDNs, tight `connect-src` CSP, `public/_headers` with `frame-ancestors 'none'`): Send Desk, Claim & Zero-Trust Recovery Desk, 5-Role Visibility Lab, Evidence & SDK Patch page | **11 passed** (simulated) |
| **Total** | **6 workspaces** | **250 / 250 passed** |

### Key Evidence & Technical Documents
- **Red-Team Security Audit & Remediation Report (0 Critical, 5/5 High, 6/6 Medium, 5/5 Low fixed):** [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md)
- **Threat Model:** [`THREAT-MODEL.md`](THREAT-MODEL.md)
- **Selective Visibility Data:** [`visibility.json`](visibility.json)
- **Machine-Readable Evidence Registry:** [`evidence.json`](evidence.json)
- **Technical Design:** [`docs/DESIGN.md`](docs/DESIGN.md)
- **SDK 2.0.1 Findings & Upstream Patch (`#88`):** [`docs/SDK-FINDINGS.md`](docs/SDK-FINDINGS.md) & [`docs/anomapay-findings.md`](docs/anomapay-findings.md)
- **Stryker Mutation Report Summary:** [`packages/core/reports/mutation-summary.md`](packages/core/reports/mutation-summary.md)

---

## 7. Reproducibility & Environment Variables

### Requirements
- **Node.js** `>= 22.0.0` (verified on `v24.22.1`)
- **npm** `>= 10.0.0` (verified on `11.19.1`)

### Commands (Clean Clone)
```bash
git clone https://github.com/boowenchen/shhongbao.git
cd shhongbao
npm install

# Strict TypeScript check across all 6 workspaces
npm run typecheck

# Full automated test suite (250/250 tests)
npm test

# Pure static production bundle for Cloudflare Pages (outputs apps/web/dist/ + _headers)
npm run build

# Optional: Stryker mutation testing on @anomapay/core
npm run mutation --workspace=@anomapay/core
```

### Cloudflare Worker Environment Variables (`packages/worker/wrangler.toml`)
Names only — no secrets are committed:
- `SHHONGBAO_KV` — Cloudflare KV namespace binding for encrypted manifests and nullifier snapshot.
- `CHAIN_ID` — Target chain ID (`56` for BSC mainnet).
- `PROTOCOL_ADAPTER` — AnomaPay Protocol Adapter address (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`).
- `ACTION_EXECUTED_TOPIC` — Mandatory `ActionExecuted` event `topic0`.
- `PRIMARY_RPC_URL` / `SECONDARY_RPC_URL` — Two independent BSC JSON-RPC endpoints (secondary RPC verifies tip-height consistency fail-closed; `eth_getLogs` queries the primary RPC).
- `CONFIRMATION_LAG_BLOCKS` — Minimum block lag behind `min(primaryHead, secondaryHead)` (default `15`).
- `MAX_RPC_DIVERGENCE_BLOCKS` — Maximum allowed block difference between primary and secondary RPCs before failing closed (default `20`).
- `START_BLOCK` — Optional initial block for paginated historical nullifier sync.
- `MANIFEST_TTL_SECONDS` — Mandatory KV expiration TTL in seconds (default `2592000`, 30 days).
- `RATE_LIMIT_PER_IP_PER_MINUTE` — Per-IP sliding-window upload cap (default `10`).
- `UPLOAD_AUTH_TOKEN` — Optional Bearer token gate for private/sponsored deployments.
- `UPLOAD_HMAC_SECRET` — Optional HMAC-SHA256 shared secret for `X-Shhongbao-Upload-Gate`.
- `CORS_ORIGIN` — Comma-separated allowed frontend origins (default `https://shhongbao.sidecoo.com,https://shhongbao-app.pages.dev`).

---

## 8. Shared-Code Disclosure

- **Shared across sibling hackathon submissions:** Only the JSON schema conventions for `visibility.json` and `evidence.json`, plus the read-only BSC public red-packet dataset methodology (referenced in `THREAT-MODEL.md` §5).
- **Specific to Shhongbao:** All protocol logic, cryptographic derivation, manifest encoding/validation, API client, mock backend, Cloudflare Worker, test suites, and Vite static frontend (`packages/*` and `apps/web/*`) were written specifically for Shhongbao on AnomaPay.

---

## 9. Third-Party Dependencies, License & AI Disclosure

- **Key Dependencies:** `@anomaorg/anoma-app-sdk@2.0.1` (Apache-2.0), `@noble/ciphers` (MIT), `@noble/hashes` (MIT), `@scure/base` (MIT), `viem` (MIT), `zod` (MIT), `vite` (MIT), `vitest` (MIT), `@stryker-mutator/core` (Apache-2.0). No third-party CDN scripts, analytics, or external fonts are loaded by `apps/web`.
- **AI Assistance Disclosure:** AI coding tools assisted in drafting implementation code, tests, and documentation; all code, tests, and security findings were verified locally. Demo video narration uses synthetic AI voice.
- **License:** MIT — see [`LICENSE`](LICENSE).
