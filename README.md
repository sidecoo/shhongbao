# Shhongbao — Private Red Packets on AnomaPay (BNB Smart Chain)

**One sender, many claimers — amounts, sender-to-claimer graph, and who claimed what stay inside AnomaPay's shielded pool on BNB Smart Chain.** Recipients open a zero-backend chat link (`#/c#v2.<payload>` or passphrase-locked `#/c#v2p.<payload>`) and claim with **zero prior wallet and zero BNB gas** (`$0.00` fee for shielded Pay Address claims, or gasless fee-from-share for EVM Unwrap claims).

- **Live Web App:** https://shhongbao.sidecoo.com (EN / 繁體中文 · **10-Second Zero-Wallet Sample Demo** right above the fold)
- **Demo Video:** https://youtu.be/hlk9t-Od8is
- **Source Repository:** https://github.com/sidecoo/shhongbao
- **Live Nullifier & Historical+Delta k-Anonymity Worker:** `https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev/health` · [`/anonymity-stats`](https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev/anonymity-stats)
- **Track:** AnomaPay — *Onchain Privacy Made Easy* (BNB Chain Privacy Hackathon)

> **One-Minute Judge Path (Zero Wallet Required):**
> 1. **Open [shhongbao.sidecoo.com](https://shhongbao.sidecoo.com/)** → click **"Open Sample Red Packet"** in the hero to experience a recipient's `$0` gas private claim in 10 seconds and compare **Shielded ($0.00 fee)** vs. **Public 0x Unwrap** side by side.
> 2. **Inspect any of the 6 real BSC Mainnet settlements** linked directly beside the hero card (Wrap, `1→3` Shielded Split, Zero-Gas Unwrap Claim, `$0.00` Shielded Claim, Recipient Re-Spend, and Sender Reclaim — zero custom contracts).
> 3. **Check live address-free k-anonymity buckets** at [`/anonymity-stats`](https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev/anonymity-stats) (verified BSC Forwarder history of 196 real USDT/USDC transfers + live dual-RPC incremental delta) and open **Who Can See What** (`#/visibility`).
> 4. **Verify locally in one command:** `npm ci && npm run typecheck && npm test` (**306/306 tests across 7 workspaces**, automated via `.github/workflows/ci.yml`).

> **Live BSC Mainnet Status (v4):** Shhongbao runs **live on BNB Smart Chain Mainnet (chainId 56)** directly against AnomaPay's official zero-credential Permit2 Beta API (`https://pay.v2.prod.heliax.app` — paths `/configuration/all`, `/transactions/:network/estimate-fee`, `/transactions/:network`, `/transactions/:requestId`; `WIRE_FORMAT_CONFIRMED = true`) with **6 verified mainnet settlements** recorded below and in [`evidence.json`](evidence.json), aligned with Heliax's official 2026-12-22 [`anoma/anoma-app-sdk#90`](https://github.com/anoma/anoma-app-sdk/pull/90) Galileo v2 Indexer contract (`https://galileo.v2.prod.heliax.app`, `x-discovery-key` header + `401 → POST /add_key`). Optional **AES-256-GCM `.shhongbao`** encrypted backups protect recovery seeds at rest, and an offline **Simulated Studio** (`@anomapay/mock-backend`) remains one click away in the top bar.

---

## 1. Live BSC Mainnet Settlement Proofs (6 Verified Transactions)

All 6 transactions were executed on **BNB Smart Chain Mainnet (chainId 56)** against AnomaPay's official production Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`) with zero custom smart contracts:

| # | Lifecycle Step | Fee / Gas | BscScan | Gnoma Explorer |
|---|---|---|---|---|
| 1 | **1→1 Permit2 Wrap** (USDT into shielded root; `ActionExecuted` ABI verified `rootMatch/nfsMatch/cmsMatch=true`) | **`$0.00` fee** (gasless relayer) | [`0x6d7ffe56…0eac7d4`](https://bscscan.com/tx/0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4) | [Gnoma ↗](https://exploreanoma.com/tx/0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4) |
| 2 | **1→3 Shielded Split** (3 red-packet shares + fee output = Tier 4 bucket) | `0.01441 USDT` · 0 BNB gas | [`0x9a0c8358…f803d808`](https://bscscan.com/tx/0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808) | [Gnoma ↗](https://exploreanoma.com/tx/0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808) |
| 3 | **Zero-Gas Unwrap Claim** (Share #0 unwrapped to EIP-55 EVM address) | `0.01417 USDT` from share · 0 BNB | [`0x5246b105…658d0d21`](https://bscscan.com/tx/0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21) | [Gnoma ↗](https://exploreanoma.com/tx/0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21) |
| 4 | **Zero-Fee Shielded Claim** (Share #1 claimed `1→1` to Alice's Pay Address) | **`$0.000000` fee** · 0 BNB | [`0xfd9af1c3…e5ca6fc6`](https://bscscan.com/tx/0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6) | [Gnoma ↗](https://exploreanoma.com/tx/0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6) |
| 5 | **Recipient Re-Spend & Unwrap** (Alice spent her claimed shielded note to lowercase EVM address) | `0.01417 USDT` from note · 0 BNB | [`0xd617c050…cee50a4f`](https://bscscan.com/tx/0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f) | [Gnoma ↗](https://exploreanoma.com/tx/0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f) |
| 6 | **Zero-Gas Sender Reclaim** (Share #2 reclaimed via deterministic recovery without Worker) | `0.01417 USDT` from share · 0 BNB | [`0x93a339d6…e2b56f9`](https://bscscan.com/tx/0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9) | [Gnoma ↗](https://exploreanoma.com/tx/0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9) |

**Empirical Live `estimate-fee` Scaling (BSC Mainnet USDT, 18 decimals):**
- `1→1` Permit2 Wrap: **$0.00** · `1→1` Shielded Claim: **$0.00**
- `1→2`: `$0.0129` · `1→4`: `$0.0144` · `1→8`: `$0.0175` · `1→16`: `$0.0238` · `1→24`: `$0.0299` · `1→32`: `$0.0362` (all verified HTTP 200 within `maxResources = 50`).

---

## 2. Target Users & Real-World Problem (Measured on BSC Mainnet)

### Who Uses Shhongbao
- **Community hosts, KOLs, and project teams** distributing group red packets in Telegram, LINE, WeChat, or Discord without publishing per-recipient payout sizes or the full recipient graph on-chain.
- **Friends and families** sending private holiday gifts over ordinary chat links — recipients claim with **zero prior wallet and zero BNB gas**.
- **Recipients** who want to claim payouts into a shielded Pay Address (`$0` fee) without permanently linking their wallet address to the sender, other recipients, or prior funding sources.

### Why Public On-Chain Red Packets Fail Privacy (Measured on BSC Mainnet)
Measured from BSC mainnet blocks `134,531,505–137,185,882` (2026-11-20 → 2026-12-03, `AgcRedPackets` + USDT red packets):
- **153 public red packets**, **6,642 claims**, **3,481 distinct claimer addresses** — **100%** expose sender, claimer address, per-share amount, and transaction publicly.
- **1,566 claimer addresses** appear across ≥ 2 packets (cross-packet linkable).
- **49.4% (329 / 666 sampled)** share their first BNB funding source with another claimer (33.8% trace to personal-operator wallets with nonce < 10,000).

### How Shhongbao v4 Integrates AnomaPay
Shhongbao builds directly on the **AnomaPay Resource Machine** (`@anomaorg/anoma-app-sdk@2.0.1`) with **zero custom smart contracts**:
- **Zero-Credential Live Send (Two-Step Permit2 Beta):**
  - `N = 1`: Single-step `1→1` Permit2 Wrap (`$0` fee, EIP-712 `PermitWitnessTransferFrom` signed in any EIP-6963 browser wallet).
  - `N = 2..16`: Step 1 wraps total funds into a deterministic `rootKeyring(S)` note (`1→1`, `$0` fee, looks like a normal deposit); Step 2 splits the root note inside the shielded pool into `N` share notes (`shareKeyring(S, i)`) + 1-wei throwaway padding notes (`paddingKeyring(S, p)`) to tier `{4, 8, 16, 32}`, paying the live converged `estimate-fee` output.
  - **18-Decimal Precision Isolation:** All live BSC USDT/USDC arithmetic lives strictly in `packages/core/src/units.ts` (`18` decimals, `0.01 USDT` quantization) and `apps/web/src/live/**`, enforced by a static test forbidding 6-decimal simulation constants from entering live code.
  - **Independent Zero-Trust Verification:** Before requesting any Permit2 signature, the client independently derives `labelRef`, `valueRef`, and `Permit2` witness bindings from raw inputs, verifies Protocol Adapter v2.0.2 `paused()` / `riscZeroVerifierPaused()` on-chain, and records a `Permit2 nonceBitmap` double-spend lock with crash-safe Step-2 resume / root refund.
- **Zero-Backend Compact Links (`#v2.` / `#v2p.`) & Zero-Tracking Offline Share Cards:**
  - All share metadata packs into the URL `#fragment` (`N = 4` < 360 chars, `N = 16` < 1,100 chars), scrubbed immediately via `history.replaceState` — zero manifest upload to any backend.
  - Optional **passphrase protection (`#v2p.`)** derives the encryption key via `scrypt`, so chat platforms carrying the link cannot decrypt or claim shares without the passphrase.
  - **Offline SVG / Canvas PNG Share Card Export:** Generates shareable red-packet cards 100% locally with zero external requests, zero Telegram Bot ID/username logging, and zero plaintext amounts or bearer secrets embedded in the image.
- **Dual-Mode Inbox (`PR #90` Galileo v2 Alignment vs. Zero-Leak Worker Snapshot):**
  - **Default (Zero-Leak):** Claim Desk downloads the shared rolling 1,000-block snapshot via our self-hosted Worker (`GET /nullifiers`, dual-RPC fail-closed tip agreement, 15-block lag; `POST /nullifiers/check` permanently disabled with `410 Gone`) — zero discovery keys sent and zero per-share query leaks.
  - **Opt-In Galileo v2 Balance Scan (`anoma/anoma-app-sdk#90`):** Users who want to inspect their historical BSC shielded balance can explicitly opt in to query `https://galileo.v2.prod.heliax.app` via `GET /tags` with the `x-discovery-key` HTTP header (auto-registering permanently via `POST /add_key` on first `401`, filtered strictly to `chain === 56`, fail-closed on decryption or nullifier-query errors, with full secret redaction and explicit disclosure that Galileo can correlate future incoming notes along with IP/timing while remaining unable to read amounts or spend funds).
- **Historical Snapshot + Live Delta Forwarder k-Anonymity Radar (`GET /anonymity-stats`) & Pre-Claim Guidance:**
  - Our Worker combines a verified address-free BSC Mainnet `anomapay-erc20-forwarder` (`0x4902fDf8…`) historical USDT/USDC histogram (blocks `134,522,124–141,256,451`, **196 real wraps/unwraps**, revealing that **43.0%** of historical unwraps use unique `k=1` amounts while `1.00 USDT` is the most crowded bucket at `k=57`) with a live incremental dual-RPC delta scan above the baseline (60s cache, fail-closed `unavailable` with zero fabricated counts on RPC divergence). Both Send Desk and Claim Desk show plain-language privacy guidance recommending common buckets, waiting before public exit, and preferring `$0`-fee shielded Pay Address claims.
- **Optional AES-256-GCM Encrypted `.shhongbao` Recovery Backups:**
  - Live Recovery Packs can be exported either as standard JSON or encrypted locally via `scrypt` + `AES-256-GCM` into a portable `.shhongbao` file (unlockable directly in Claim & Recovery).
- **Zero-Key Agent MCP (`@shhongbao/mcp`):**
  - Local JSON-RPC 2.0 MCP server (`packages/mcp`) with 4 tools (`shhongbao_check_anonymity_buckets`, `shhongbao_plan_packet`, `shhongbao_verify_pay_address`, `shhongbao_verify_receipt_and_recovery`), per-packet caps + caller-reported stateless daily budget checks, strict schema allowlists (`additionalProperties: false`), and a fail-closed zero-key / anti-injection guard that strictly rejects camelCase/snake_case secret fields, unallowlisted 64-hex keys, raw seeds, mnemonics, and bearer `#v2.` links without echoing them.
- **Upstream SDK Contribution (`#88` → Heliax Official `PR #90`):**
  - Our Issue [anoma/anoma-app-sdk#88](https://github.com/anoma/anoma-app-sdk/issues/88) (documenting Node.js `initSdk()` `file:` WASM failure, `examples/balance` export gaps, and `PublicKey.toBase64()` encoding) directly prompted Heliax engineer Harrison Mendonça (`euharrison`) on **2026-12-22** to open official **[PR #90](https://github.com/anoma/anoma-app-sdk/pull/90)** (`docs: balance example on sdk v2`), whose Galileo v2 `x-discovery-key` + `401 → /add_key` contract Shhongbao v4 immediately adopted (`docs/SDK-FINDINGS.md`).

### Verifier & Post-Quantum Architecture + Academic Grounding
- **RISC Zero STARK-to-Groth16 Routed Verifier vs. Monolithic BN254 Pools (Honest Disclosure):** Verified directly against `@anomaorg/arm-bindings` (`Groth16ReceiptVerifierParameters`) and `ProtocolAdapter v2.0.2`: AnomaPay proves ARM resource transitions off-chain in RISC Zero's hash-based STARK zkVM, then wraps them into a BN254 Groth16 receipt for gas-efficient EVM settlement routed through `RISC_ZERO_VERIFIER_SELECTOR`. Today's quantum soundness boundary therefore sits at the on-chain Groth16/BN254 verifier wrapper (plus classical Permit2 `secp256k1` signatures and ECDH note encryption), while `#v2p.` AES-256-GCM retains 128-bit PQ symmetric security. Unlike monolithic immutable BN254 circuit pools, ARM's STARK zkVM semantics decouple application logic from the verifier so `ProtocolAdapter v2.0.2` can pause (`paused()` / `riscZeroVerifierPaused()`) and rotate verifiers cleanly without rewriting circuits — and Shhongbao checks both on-chain flags before every Permit2 signature.
- **Peer-Reviewed & Formal References:**
  1. **Y. Khalniyazova & C. Goes (Heliax AG)**, *Anoma Resource Machine Specification*, Zenodo DOI [`10.5281/zenodo.10689620`](https://doi.org/10.5281/zenodo.10689620) (`specs.anoma.net`).
  2. **M. Harrigan, L. Shi & J. Illum (2018)**, *Airdrops and Privacy: A Case Study in Cross-Blockchain Analysis*, [`arXiv:1809.05360`](https://arxiv.org/abs/1809.05360).
  3. **F. Victor (FC 2020)**, *Address Clustering Heuristics for Ethereum*, Financial Cryptography and Data Security 2020.
  4. **J. Quesnelle (2017)**, *On the Linkability of Zcash Transactions*, [`arXiv:1712.01210`](https://arxiv.org/abs/1712.01210) (alongside Kappos et al., USENIX Security 2018).

---

## 3. Chains & Contract Addresses

Shhongbao deploys **no custom smart contracts**. All live shielded actions target AnomaPay's official BSC Mainnet contracts (**AnomaPay has no BSC Testnet deployment**):

| Network | Contract / Role | Address | Explorer | Source Verified |
|---|---|---|---|---|
| **BSC Mainnet (56)** | AnomaPay Protocol Adapter v2.0.2 (production) | `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b` | [BscScan](https://bscscan.com/address/0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b) | Official (`anoma/pa-evm`) |
| **BSC Mainnet (56)** | AnomaPay ERC-20 Forwarder (production) | `0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607` | [BscScan](https://bscscan.com/address/0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607) | Official (`anoma/anomapay-erc20-forwarder`) |
| **BSC Mainnet (56)** | Uniswap Canonical Permit2 | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | [BscScan](https://bscscan.com/address/0x000000000022D473030F116dDEE9F6B43aC78BA3) | Official (`Uniswap/permit2`) |
| **BSC Mainnet (56)** | BSC-USD (USDT, 18 decimals) | `0x55d398326f99059fF775485246999027B3197955` | [BscScan](https://bscscan.com/address/0x55d398326f99059fF775485246999027B3197955) | Official BEP-20 |
| **BSC Mainnet (56)** | BSC USDC (18 decimals) | `0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d` | [BscScan](https://bscscan.com/address/0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d) | Official BEP-20 |
| **BSC Mainnet (56)** | Custom Shhongbao contracts | **None** | — | N/A |
| **BSC Testnet (97)** | AnomaPay contracts | **None** (no testnet deployment by AnomaPay) | — | N/A |

---

## 4. What Is Private, Who Can See What & What Remains Public

Full 12-fact × 6-actor matrix: [`THREAT-MODEL.md`](THREAT-MODEL.md), machine-readable [`visibility.json`](visibility.json), and the interactive 5-role **Who Can See What Lab** at `https://shhongbao.sidecoo.com/#/visibility`.

### Honest Selective Visibility Summary
- **Hidden from Public BSC Observers:** Recipient Pay Addresses, per-share amounts, exact share count (masked to `{4, 8, 16, 32}` padding buckets), greeting message, link secret `S`, and sender-to-claimer graph.
- **Hidden from Our Cloudflare Worker (`sidecoo service`):** In Live `#v2.` / `#v2p.` mode, **zero manifest data is sent to the Worker at all**. Claimers only fetch the shared full nullifier snapshot (`GET /nullifiers`), so the Worker never learns which packet or share a claimer inspects (`POST /nullifiers/check` returns `410 Gone`).
- **Visible to Group-Link Holders:** All share amounts, total, `N`, greeting, and which share index was claimed and when (but not which Pay Address claimed it). Enable **Passphrase (`#v2p.`)** to hide the payload from chat platforms carrying the URL, or use **Dedicated Links** for 1-share-per-person isolation.
- **Visible to AnomaPay Proving Operator (Heliax / Vast.ai provers — honest disclosure):** Receives the unencrypted proving witness (consumed resource plaintexts, owner nullifier key, sender/receiver public keys, amounts) during proof generation. Never receives authority private keys, so it **cannot steal funds**.
- **Public on BSC (Edge-Privacy Advisor warns in UI):**
  - Live **Permit2 Wrap entry** exposes depositor EVM address, token, and total wrapped amount on BSC.
  - **EVM Unwrap exit** exposes recipient EVM address and withdrawn amount on BSC. Claiming to an **AnomaPay Pay Address** keeps funds shielded with **`$0.00` fee**.
  - **Small BSC anonymity set today:** Shhongbao displays a build-time anonymity snapshot (never querying external explorers at runtime so user IPs never leak) and advises round amounts (`0.01 USDT` quantization + preset tiers).

---

## 5. Repository Structure, Tests & Security Verification

| Workspace | Purpose | Tests |
|---|---|---:|
| [`packages/core`](packages/core) | Frozen HKDF-SHA256 derivation & vectors, Live v2 Permit2 EIP-712 + independent `labelRef`/`valueRef` verification, pinned `feePublicKeys` + hard fee caps, deterministic `randSeed`, 18-decimal `units.ts`, PA v2.0.2 pause/pin checks, compact `#v2.`/`#v2p.` fragments (`scrypt`), AES-256-GCM `.shhongbao` encrypted backups, `10+10` Pay Address fingerprint, `{4,8,16,32}` padding, 11-check `validateManifestShares`, `RecoveryPack`, BSC 15-block settlement, historical BSC Forwarder k-anonymity radar, plain-language pre-claim guidance & STARK/academic metadata | **191 passed** · **Stryker audited** |
| [`packages/api`](packages/api) | AnomaPay 2.0 v1 & v2 (`pay.v2.prod.heliax.app`) ordered `resources[]` HTTP client, **Galileo v2 (`galileo.v2.prod.heliax.app`, `PR #90`) `x-discovery-key` header + `401 → POST /add_key` auto-retry** (with v1 backward-compat), live `estimate-fee` & `/status` parser, discovery private-key & credential redaction | **34 passed** |
| [`packages/mcp`](packages/mcp) | Strictly zero-key JSON-RPC 2.0 Agent MCP (`@shhongbao/mcp`): k-anonymity bucket radar, budget-capped packet planner, SDK Pay Address verifier, offline receipt & redacted recovery auditor, fail-closed anti-injection / zero-secret guards | **6 passed** |
| [`packages/mock-backend`](packages/mock-backend) | Browser- & Node-compatible simulated transfer backend + dual v1/v2 indexer using real SDK commitment/nullifier checks and fault injection | **22 passed** (simulated) |
| [`packages/e2e`](packages/e2e) | Full client orchestration: group packet, race collision, unknown-outcome intent journal, cleared-browser recovery, dedicated links, 15-block BSC settlement gate | **14 passed** (simulated) |
| [`packages/worker`](packages/worker) | Deployed Cloudflare Worker (`wrangler.toml`, pure Fetch + Web Crypto, zero-KV stateless fallback + cron): write-once manifest store, mandatory `ActionExecuted` topic0, 15-block lag, fail-closed dual-RPC tip-height agreement, `POST /nullifiers/check` disabled (`410`), and address-free **`GET /anonymity-stats`** merging verified BSC Forwarder history (196 transfers) + live incremental dual-RPC delta with 60s cache & fail-closed fallback | **12 passed** (deployed live) |
| [`apps/web`](apps/web) | Pure static Vite + TypeScript frontend (zero external CDNs, strict `connect-src` CSP, `_headers` with `frame-ancestors 'none'`, `/llms.txt`, EN / 繁體中文): **10-Second Zero-Wallet Sample Red Packet Hero** + BscScan vs. Shhongbao side-by-side card + 6 live BSC proofs, collapsible `<details>` technical drawers, Live BSC Mainnet Send & Claim Desks with plain-language pre-claim guidance & encrypted `.shhongbao` backups, Offline SVG/Canvas PNG Share Cards, Dual-Mode Worker vs. Opt-In Galileo v2 Inbox, Visibility Lab & Evidence page | **27 passed** |
| **Total** | **7 workspaces** (automated in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)) | **306 / 306 passed** |

### Key Evidence & Technical Documents
- **Machine-Readable Evidence Registry (with all 6 Live BSC Mainnet Txs):** [`evidence.json`](evidence.json)
- **Red-Team Security Audit & Remediation Report:** [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md)
- **Threat Model (v0.3):** [`THREAT-MODEL.md`](THREAT-MODEL.md)
- **Selective Visibility Data:** [`visibility.json`](visibility.json)
- **Technical Design:** [`docs/DESIGN.md`](docs/DESIGN.md)
- **SDK 2.0.1 Findings & Upstream Patch (`#88`):** [`docs/SDK-FINDINGS.md`](docs/SDK-FINDINGS.md) & [`docs/anomapay-findings.md`](docs/anomapay-findings.md)
- **Stryker Mutation Report Summary:** [`packages/core/reports/mutation-summary.md`](packages/core/reports/mutation-summary.md)
- **AI / Agent Discovery:** [`apps/web/public/llms.txt`](apps/web/public/llms.txt)

---

## 6. Reproducibility & Environment Variables

### Requirements
- **Node.js** `>= 22.0.0` (verified on `v24.22.1`)
- **npm** `>= 10.0.0` (verified on `11.19.1`)

### Commands (Clean Clone)
```bash
git clone https://github.com/sidecoo/shhongbao.git
cd shhongbao
npm install

# Strict TypeScript check across all 7 workspaces
npm run typecheck

# Full automated test suite (306/306 tests)
npm test

# Pure static production bundle for Cloudflare Pages (outputs apps/web/dist/ + _headers + llms.txt)
npm run build

# Optional: Stryker mutation testing on @anomapay/core
npm run mutation --workspace=@anomapay/core
```

### Cloudflare Worker Environment Variables (`packages/worker/wrangler.toml`)
Names only — no secrets are committed:
- `SHHONGBAO_KV` — Optional Cloudflare KV namespace binding (falls back cleanly to in-isolate stateless sync if unbound).
- `CHAIN_ID` — Target chain ID (`56` for BSC mainnet).
- `PROTOCOL_ADAPTER` — AnomaPay Protocol Adapter v2.0.2 address (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`).
- `ACTION_EXECUTED_TOPIC` — Mandatory `ActionExecuted` event `topic0` (`0x4ce7c110…2cc32`).
- `PRIMARY_RPC_URL` / `SECONDARY_RPC_URL` — Two independent BSC JSON-RPC endpoints (`https://56.rpc.thirdweb.com` + `https://bsc-dataseed.bnbchain.org`).
- `CONFIRMATION_LAG_BLOCKS` — Minimum block lag behind `min(primaryHead, secondaryHead)` (default `15`).
- `MAX_RPC_DIVERGENCE_BLOCKS` — Maximum allowed block difference before failing closed (default `20`).
- `MANIFEST_TTL_SECONDS`, `RATE_LIMIT_PER_IP_PER_MINUTE`, `UPLOAD_AUTH_TOKEN`, `UPLOAD_HMAC_SECRET`, `CORS_ORIGIN`.

---

## 7. Shared-Code Disclosure, Dependencies & License

- **Shared across sibling hackathon submissions:** Only the JSON schema conventions for `visibility.json` and `evidence.json`, plus the read-only BSC public red-packet dataset methodology (`THREAT-MODEL.md` §5). All protocol logic, cryptographic derivation, Permit2 v2 live engine, Worker, tests, and Vite frontend (`packages/*` and `apps/web/*`) were built specifically for Shhongbao on AnomaPay.
- **Key Dependencies:** `@anomaorg/anoma-app-sdk@2.0.1` (Apache-2.0), `@noble/ciphers` (MIT), `@noble/hashes` (MIT), `@scure/base` (MIT), `viem` (MIT), `zod` (MIT), `vite` (MIT), `vitest` (MIT), `@stryker-mutator/core` (Apache-2.0). Zero third-party CDN scripts, analytics, or external fonts.
- **License:** MIT — see [`LICENSE`](LICENSE).
