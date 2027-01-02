# Shhongbao — Private Red Packets on AnomaPay (BNB Smart Chain)

Gift USDT, tokenized gold (`XAUM`), tokenized US stocks (`NVDAB`/`TSLAB`/`AAPLB`), `XAN`, or BNB memes in one chat link—recipients claim with zero prior wallet, zero BNB gas, and `$0.00` shielded fee. Private claim records do not expose recipient addresses on-chain, verified across 15 live BSC Mainnet ProtocolAdapter v2.0.2 settlements vs. 100% public claimer exposure on `AgcRedPackets`.

**[Live Demo](https://shhongbao.sidecoo.com)** · **[2.5m Video](https://youtu.be/8VQgCFkMX0E)** · **[On-Chain Proof](#2-live-bsc-mainnet-settlement-proofs-zero-custom-contracts--15-settlements--4-approvals--3-live-assets)**

![Shhongbao Private Red Packets UI](docs/media/shhongbao-ui.png)

---

> **Why It Matters for AnomaPay:** **Every red packet onboards up to 16 new shielded accounts to AnomaPay** — recipients open a zero-backend chat link (`#/c#v2.` or passphrase-locked `#/c#v2p.`) with **zero prior wallet**, **zero BNB gas**, and **`$0.00` fee for shielded in-pool claims** (or gasless fee-from-share for optional 0x cash-out). **Per-share amounts** and **who claimed what** stay hidden inside AnomaPay's shielded pool (initial Permit2 deposit totals and optional public 0x cash-outs remain public on BSC; see [`THREAT-MODEL.md`](THREAT-MODEL.md)). Built for **Lunar New Year (Feb 6, 2027)** and everyday community gifting on BNB Smart Chain.

- **Live Web App:** https://shhongbao.sidecoo.com (EN / 繁體中文 · **Zero-Wait Festive Hero** + Live On-Chain Remaining Share Counter + 1-Click USDT/Gold/Stock/XAN Switcher + **Dual-Phone Mobile Split-View** + Offline QR Share Cards + 35 Official BSC Assets + Passkey PRF)
- **Demo Video:** https://youtu.be/8VQgCFkMX0E
- **Source Repository:** https://github.com/sidecoo/shhongbao
- **Live Persistent Worker (SQLite Durable Object · Per-Chunk Cursor):** [`/health`](https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev/health) · [`/anonymity-stats`](https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev/anonymity-stats)
- **Track:** AnomaPay — *Onchain Privacy Made Easy* (BNB Chain Privacy Hackathon)

> **60-Second Judge Path (Zero Wallet · Zero BNB Required):**
> 1. **Open [shhongbao.sidecoo.com](https://shhongbao.sidecoo.com/)** → click **Claim a Real Mainnet 2027 Red Packet (0 Gas)** (showing the live on-chain `X / 8 remaining` count) to open the **Public Live Mainnet Judge Packet** (`8 × 0.10 USDT` first-come, first-served; `#v2e.` `scrypt + AES-256-GCM` ciphertext with its public judge demo unlock code pre-filled in the Claim Desk so you can run real in-browser decryption and claim 1 live BSC Mainnet USDT share in one click with `$0.00` shielded fee & `0 BNB` gas — honestly displays a depleted badge and switches to the 10-second interactive preview & receipt verifier at `0/8`, or an honest RPC-unavailable notice if offline), OR click **Open Red Packet** right above the fold to unseal the 10-second interactive preview immediately.
> 2. **Run cryptographic note-opening & tamper proofs right below the hero:** in **Try to Track This Real Mainnet Packet**, verify our public zero-secret ARM note openings (`evidence/openings.json` — Flow B→C `0.20 USDT`, `20 XAN`, `0.00015 XAUM`) live against BSC Mainnet `ActionExecuted` logs, click **Tamper +1 wei** or **Test Forged 1M USDT** to watch on-chain verification fail closed, and inspect our shielded claims vs. real public claim `AgcRedPackets #1` (`0xb017795a…`).
> 3. **Verify all 19 real BSC Mainnet transactions + v2 cryptographic note openings in 15 seconds:** run `npm run proof` (zero keys, read-only BSC RPC) — independently checks every settlement receipt (`0%` recipient address exposure on shielded claims & re-gifts vs. `100%` on public claim `0xb017795a…`), verifies every `evidence/openings.json` commitment & B→C nullifier linkage, rejects +1 wei & 1,000,000 USDT forgeries, and confirms our durable Worker's live non-degraded state (`source === "live-rpc"`, measured lag `<= 300` blocks, 100% nullifier retention).
> 4. **Verify full test suite locally:** `npm ci && npm run typecheck && npm test` (CI in `.github/workflows/ci.yml`).

---

## 1. Why Public On-Chain Red Packets Leak Social Graphs (Measured on BSC Mainnet)

Measured from BNB Smart Chain blocks `134,531,505–137,185,882` (2026-11-20 → 2026-12-03, `AgcRedPackets` + USDT red packets):
- **153 public red packets**, **6,642 claims**, **3,481 distinct claimer addresses** — **100%** expose sender, claimer address, per-share amount, and transaction publicly on BscScan.
- **1,566 claimer addresses (45.0%)** appear across ≥ 2 packets (cross-packet linkable).
- **49.4% (329 of 666 sampled)** share their first BNB gas funding source with another claimer (33.8% trace to personal-operator wallets with nonce < 10,000).

*(These figures are our public BSC baseline study — never conflated with Shhongbao's own user adoption.)*

---

## 2. Live BSC Mainnet Settlement Proofs (Zero Custom Smart Contracts · 15 Settlements + 4 Approvals · 3 Live Assets)

All **15 AnomaPay ProtocolAdapter v2.0.2 settlements** (plus **4 ERC-20 Permit2 approvals** = **19 verified BSC Mainnet txs**) executed on **BNB Smart Chain Mainnet (`chainId 56`)** directly against AnomaPay's official production Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`) via zero-credential Permit2 Beta (`https://pay.v2.prod.heliax.app`).

### 2A. 4 Separated Multi-Asset & In-Pool Relay Showcase Flows (2026-12-31 · 13 Txs · 3 Assets: `USDT`, `XAN`, `XAUM`)

| Flow & Asset | Step | Block / Gas | Privacy & Fee | BscScan | Gnoma Explorer |
|---|---|---|---|---|---|
| **Flow A — Judge 1→8 `USDT`** (`0.85 USDT`, 8×`0.10 USDT` Year-of-the-Goat, public `#v2e.` judge demo packet) | ERC-20 Permit2 Approve | `142,532,881` · `46,134` | Permit2 allowance | [`0x12128996…da6e56`](https://bscscan.com/tx/0x12128996f810d0c918fe777d290fe70f6a357a4c39f1dddd7e7cdeedbbda6e56) | — |
| **Flow A — Judge 1→8 `USDT`** | Permit2 Wrap (`0.85 USDT`) | `142,532,916` · `506,085` | **`$0.00` fee** · `0 BNB` | [`0xb9e5be3e…278bf`](https://bscscan.com/tx/0xb9e5be3ea9bec813ef1e160f2c9583e72b8fd56a5052f385651498b0cdd278bf) | [Gnoma ↗](https://exploreanoma.com/tx/0xb9e5be3ea9bec813ef1e160f2c9583e72b8fd56a5052f385651498b0cdd278bf) |
| **Flow A — Judge 1→8 `USDT`** | **Shielded Split `1→8` (Tier-16)** | `142,532,997` · `845,938` | **`16` commitments · `0` exposed** | [`0x7ebebeff…9a3a3b`](https://bscscan.com/tx/0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b) | [Gnoma ↗](https://exploreanoma.com/tx/0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b) |
| **Flow B — In-Pool `B→C` Relay** (`0.20 USDT`, **0 public unwraps**) | ERC-20 Permit2 Approve | `142,533,299` · `46,134` | Permit2 allowance | [`0xa7e4c9c0…4ceb02`](https://bscscan.com/tx/0xa7e4c9c06bb6f2571528bd9fb13f2ecbe9876c10373d3c381932fbcc0a4ceb02) | — |
| **Flow B — In-Pool `B→C` Relay** | Permit2 Wrap (`0.20 USDT`) | `142,533,328` · `509,490` | **`$0.00` fee** · `0 BNB` | [`0x82043f8c…d9eaab`](https://bscscan.com/tx/0x82043f8ceb546f53273b7d079057a79712167db4050eb230bdbe567b71d9eaab) | [Gnoma ↗](https://exploreanoma.com/tx/0x82043f8ceb546f53273b7d079057a79712167db4050eb230bdbe567b71d9eaab) |
| **Flow B — In-Pool `B→C` Relay** | **Shielded Claim B** | `142,533,373` · `421,300` | **`$0.00` fee · `0` exposed** | [`0x211761f3…7302a5`](https://bscscan.com/tx/0x211761f3dda37907453505c0f10f5fa0d7482efcef627cd80d8f6a50377302a5) | [Gnoma ↗](https://exploreanoma.com/tx/0x211761f3dda37907453505c0f10f5fa0d7482efcef627cd80d8f6a50377302a5) |
| **Flow B — In-Pool `B→C` Relay** | **Shielded Re-Gift `B→C`** | `142,533,406` · `423,962` | **`$0.00` fee · `0` unwraps** | [`0xf70cf3a1…230b16`](https://bscscan.com/tx/0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16) | [Gnoma ↗](https://exploreanoma.com/tx/0xf70cf3a1d8fa193b21e4af656204b002352fea94b411870f6205995b1f230b16) |
| **Flow C — Native Anoma `XAN`** (`20 XAN`, non-USDT) | ERC-20 Permit2 Approve | `142,533,424` · `61,491` | Permit2 allowance | [`0x25b7459a…e39f67`](https://bscscan.com/tx/0x25b7459aa2ce519b1e994223bf63c54cee751bda19e17782a83db58e0ae39f67) | — |
| **Flow C — Native Anoma `XAN`** | Permit2 Wrap (`20 XAN`) | `142,533,453` · `527,159` | **`$0.00` fee** · `0 BNB` | [`0x617621d6…36fa16`](https://bscscan.com/tx/0x617621d6790a991603bc4cc1afc78c64c28e92752026a979bfe2046b3f36fa16) | [Gnoma ↗](https://exploreanoma.com/tx/0x617621d6790a991603bc4cc1afc78c64c28e92752026a979bfe2046b3f36fa16) |
| **Flow C — Native Anoma `XAN`** | **Live Shielded Claim (`20 XAN`)** | `142,533,488` · `427,318` | **`$0.00` fee · `0` exposed** | [`0x9c140db1…f27d27`](https://bscscan.com/tx/0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27) | [Gnoma ↗](https://exploreanoma.com/tx/0x9c140db11632be8101ef374fe1713add23d5758dc6b5f408976d190227f27d27) |
| **Flow D — Tokenized Gold `XAUM`** (`0.00015 XAUM`, non-USDT) | ERC-20 Permit2 Approve | `142,533,508` · `51,297` | Permit2 allowance | [`0x0a8df35a…8f87fb`](https://bscscan.com/tx/0x0a8df35a6bdc3f8e31ef63b6f05ce7715a16f31671ebdd6689a9c6b8388f87fb) | — |
| **Flow D — Tokenized Gold `XAUM`** | Permit2 Wrap (`0.00015 XAUM`) | `142,533,536` · `514,795` | **`$0.00` fee** · `0 BNB` | [`0x124edb26…8742b`](https://bscscan.com/tx/0x124edb262a30850da0026214dd0dedd7edd8a9c5ca5e14ead75239e23178742b) | [Gnoma ↗](https://exploreanoma.com/tx/0x124edb262a30850da0026214dd0dedd7edd8a9c5ca5e14ead75239e23178742b) |
| **Flow D — Tokenized Gold `XAUM`** | **Live Shielded Claim (`0.00015 XAUM`)** | `142,533,570` · `424,033` | **`$0.00` fee · `0` exposed** | [`0x65a1a233…050660`](https://bscscan.com/tx/0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660) | [Gnoma ↗](https://exploreanoma.com/tx/0x65a1a23369d8614540496279bf41b926914059badf1f6aff1812a32d33050660) |

> **Public Live Mainnet Judge Packet (Flow A):** Flow A (`8 × 0.10 USDT` Year-of-the-Goat split `0x7ebebeff…`) is wired into `apps/web/src/data/judge-packet.ts` as a `scrypt(N=2^17) + AES-256-GCM` `#v2e.` ciphertext (plus its 8 public one-way nullifier hashes for live remaining-share display) with its public judge demo unlock code (`Goat2027-Anoma-9xK4mQ`) pre-filled on the Claim Desk so reviewers can test real in-browser `#v2e.` decryption and live BSC Mainnet claiming directly (first-come, first-served). Once all 8 shares are claimed (`0/8`), the Hero and Claim Desk seamlessly switch to the 10-second interactive preview and 15 verified mainnet proofs.

### 2B. Core Full-Lifecycle Settlement Proofs (2026-12-19 · 6 Txs)

| # | Lifecycle Step | Fee / Gas | BscScan | Gnoma Explorer |
|---|---|---|---|---|
| 1 | **1→1 Permit2 Wrap** (USDT into shielded root; `ActionExecuted` ABI `rootMatch/nfsMatch/cmsMatch=true`) | **`$0.00` fee** (gasless relayer) | [`0x6d7ffe56…0eac7d4`](https://bscscan.com/tx/0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4) | [Gnoma ↗](https://exploreanoma.com/tx/0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4) |
| 2 | **1→3 Shielded Split** (3 red-packet shares + fee output = Tier 4 padded commitments) | `0.01441 USDT` · `0 BNB` gas | [`0x9a0c8358…f803d808`](https://bscscan.com/tx/0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808) | [Gnoma ↗](https://exploreanoma.com/tx/0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808) |
| 3 | **Gasless Unwrap Claim** (Share #0 cashed out to EIP-55 EVM address) | `0.01417 USDT` from share · `0 BNB` | [`0x5246b105…658d0d21`](https://bscscan.com/tx/0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21) | [Gnoma ↗](https://exploreanoma.com/tx/0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21) |
| 4 | **Zero-Fee Shielded Claim** (Share #1 claimed `1→1` to Alice's Pay Address; `0` recipient addresses on BscScan) | **`$0.000000` fee** · `0 BNB` | [`0xfd9af1c3…e5ca6fc6`](https://bscscan.com/tx/0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6) | [Gnoma ↗](https://exploreanoma.com/tx/0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6) |
| 5 | **Recipient Re-Spend & Cash-Out** (Recipient spent the claimed shielded note and cashed out to a 0x address) | `0.01417 USDT` from note · `0 BNB` | [`0xd617c050…cee50a4f`](https://bscscan.com/tx/0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f) | [Gnoma ↗](https://exploreanoma.com/tx/0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f) |
| 6 | **Gasless Sender Reclaim** (Share #2 reclaimed via deterministic recovery without Worker) | `0.01417 USDT` from share · `0 BNB` | [`0x93a339d6…e2b56f9`](https://bscscan.com/tx/0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9) | [Gnoma ↗](https://exploreanoma.com/tx/0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9) |

**Clear Cost Breakdown (No Conflation):**
- **Zero Prior Wallet:** Recipients need no installed EVM wallet or seed phrase to open a link and claim.
- **Zero BNB Gas:** AnomaPay's relayer pays BSC gas for both Shielded Claims and Unwraps.
- **Protocol Fee by Path:** `$0.00` for `1→1` Permit2 Wrap, `1→1` Shielded Claim, and `1→1` In-Pool Re-Gift Relay; live quoted fee deducted from share for `1→N` Splits (`$0.0144` Tier-4 / `$0.0238` Tier-16 / `$0.0362` Tier-32) and optional EVM 0x Unwraps (`~$0.014` USDT).

---

## 3. How Shhongbao v6 Uses AnomaPay (Consumer Craft + Protocol Depth)

- **35 Official BSC AnomaPay Assets (`GET /configuration/all`):** Dynamically reads AnomaPay's 35 live `feeEnabled: true` BSC tokens (with static safe fallback & 3-way per-token decimal isolation protecting 9-decimal `FLOKI`/`BABYDOGE` from 18-decimal assets):
  - **Stablecoins:** `USDT`, `USDC`, `USD1`, `USDe`
  - **Gold, Anoma & DeFi:** `XAUM` (Matrixdock Gold), `XAN` (Anoma), `WBNB`, `ETH`, `LINK`, `UNI`, `AAVE`, `WLFI`
  - **Tokenized US Stocks & ETFs:** `NVDAB` (NVIDIA), `TSLAB` (Tesla), `AAPLB` (Apple), `SPYB` (S&P 500), `QQQB` (QQQ), `SPCXB` (SpaceX), `MSTRB`, `CRCLB`, `MUB`, `SNDKB`, `GMEB`, `BNCB`
  - **BNB Memes & Community:** `PEPE`, `币安人生`, `MUBARAK`, `BROCCOLI`, `CHEEMS`, `$BANANA`, `TUT`, `哈基米`, `龙虾`, `FLOKI` (9d), `BABYDOGE` (9d)
- **WebAuthn Passkey PRF Zero-Seed-Phrase Claiming (`apps/web/src/live/passkey.ts`):** Recipients tap once to derive a biometric-backed AnomaPay `UserKeyring` via standard WebAuthn `prf` + HKDF-SHA256 (seamlessly falling back to a pre-saved local shielded pocket on browsers without PRF).
- **3 Post-Claim Consumer Exits (Not Just a JSON File):**
  1. **Keep in Shielded Pocket** (Passkey-backed + **Cryptographic v2 Selective-Disclosure Proof Receipt** embedding the public ARM `createdNote` opening so any auditor can recompute its commitment and verify the exact token & wei amount directly against BSC Mainnet `ActionExecuted` logs without spend keys; tampering by even 1 wei or forging a nullifier fails closed — verified via `evidence/openings.json` and `npm run proof`).
  2. **Re-Gift Inside the Shielded Pool (`$0.00` fee, `0 BNB` gas, zero public unwrap):** Spend your claimed note directly into a brand-new `#v2.` red-packet link or another person's Pay Address!
  3. **Gasless Cash-Out to Any 0x Address:** With plain-language exit privacy guidance.
- **Two Explicit Product Modes (Zero Ambiguity):**
  - **Personal 1-to-1 Exclusive Links (Recommended):** 1 share per link + CSV Batch Recipient Planner — recipients never see anyone else's gift.
  - **Group Lucky Packets (First-Come, First-Served):** Explicit pre-send disclosure that group link holders can view and claim available shares and senders can reclaim unspent shares anytime.
- **Zero-Backend Compact Links (`#v2.` / `#v2p.`), Dual-Phone Mobile Split-View & Offline QR Share Cards:** Lunar New Year 2027, Wedding & Gift, and Team Bounty themes packed into URL `#fragment`s (scrubbed immediately via `history.replaceState`), paired with a `390×844` **Sender ↔ Recipient Dual-Phone Preview**, zero-tracking `t.me/share/url` Telegram sharing, native mobile share, and 100% offline 2027 SVG/Canvas PNG share cards with an embedded ISO/IEC 18004 QR code (zero external requests; bearer secrets and amounts strictly omitted from exported images).
- **Persistent SQLite Durable Object Worker (`shhongbao-worker` v6.1.0 — Per-Chunk Durable Sync):**
  - Backed by strongly consistent Cloudflare SQLite Durable Object (`SHHONGBAO_STATE`), seeded with **1,568 verified BSC Mainnet `ActionExecuted` nullifiers** (permanently retaining our 2026-12-19 claimed shares across cold restarts and days) and persisting EVERY completed chunk immediately with dual-RPC tip-height agreement + 15-block lag + multi-RPC failover (`POST /nullifiers/check` permanently disabled with `410 Gone`).
  - Serves address-free **Same-Denomination Public Transfers** (`GET /anonymity-stats`) continuously accumulated from block `134,526,724` through live BSC head with real measured `gapBlocks = max(0, chainHead - toBlock)` (`293+` USDT/USDC transfers; explicitly notes counts represent transfers, not unique people, and include `6` cumulative USDT transfers from this project: `4` in the pre-12/31 historical baseline plus `2` Wave C2 USDT wraps).
  - **Honest Proving Boundary:** Shhongbao builds and checks transactions in-browser using `@anomaorg/anoma-app-sdk` WASM; AnomaPay's delegated prover (`pay.v2.prod.heliax.app`) generates the RISC Zero proof (cannot steal funds without authority keys; see `THREAT-MODEL.md`).
- **Upstream SDK Contribution (`#88` → Heliax Official `PR #90` + Verified Fork Patch `d598301`):**
  - Our Issue [anoma/anoma-app-sdk#88](https://github.com/anoma/anoma-app-sdk/issues/88) was replied to on **2026-12-22** by Heliax engineer Harrison Mendonça (`euharrison`) linking [PR #90](https://github.com/anoma/anoma-app-sdk/pull/90) ([comment ↗](https://github.com/anoma/anoma-app-sdk/issues/88#issuecomment-7957984476)); Shhongbao adopted PR #90's Galileo v2 `x-discovery-key` + `401 → POST /add_key` opt-in contract. Because PR #90 did not yet patch Node.js `file:` WASM loading in `arm-bindings/bundled/index.ts`, our minimal patch (`+18 / -2` lines, `ahead_by: 1, behind_by: 0` against `main`) is pushed on [`boowenchen/anoma-app-sdk@d598301`](https://github.com/boowenchen/anoma-app-sdk/commit/d598301) ([upstream compare diff ↗](https://github.com/anoma/anoma-app-sdk/compare/main...boowenchen:fix/node-file-wasm-loader)). Verified live on **2026-12-31** that `anoma/anoma-app-sdk` restricts external fork PR creation (`CreatePullRequest` permission denied via both GraphQL and REST); accordingly, both clickable commit and compare diff links are posted cleanly on [Issue #88 comment](https://github.com/anoma/anoma-app-sdk/issues/88#issuecomment-8213969579) and [PR #90 comment](https://github.com/anoma/anoma-app-sdk/pull/90#issuecomment-8213928383), with full diff & test in [`docs/UPSTREAM-ANOMA-PR.md`](docs/UPSTREAM-ANOMA-PR.md).

---

## 4. Official BSC Mainnet Contracts (Zero Custom Contracts)

| Network | Contract / Role | Address | Explorer |
|---|---|---|---|
| **BSC Mainnet (56)** | AnomaPay Protocol Adapter v2.0.2 | `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b` | [BscScan](https://bscscan.com/address/0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b) |
| **BSC Mainnet (56)** | AnomaPay ERC-20 Forwarder | `0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607` | [BscScan](https://bscscan.com/address/0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607) |
| **BSC Mainnet (56)** | Uniswap Canonical Permit2 | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | [BscScan](https://bscscan.com/address/0x000000000022D473030F116dDEE9F6B43aC78BA3) |
| **BSC Mainnet (56)** | Custom Shhongbao contracts | **None** | — |
| **BSC Testnet (97)** | AnomaPay contracts | **None** (no testnet deployment by AnomaPay) | — |

---

## 5. Verification, Architecture & Docs

### Reproducible Commands (Node.js ≥ 22)
```bash
git clone https://github.com/sidecoo/shhongbao.git
cd shhongbao
npm install

# 15-second independent live BSC Mainnet & Worker privacy verification (zero keys)
npm run proof

# Strict TypeScript check + full automated test suite across all 7 workspaces
npm run typecheck
npm test

# Pure static production bundle for Cloudflare Pages (zero external CDNs)
npm run build

# Dry-run v6 multi-asset / judge / in-pool relay orchestrator (sends zero mainnet txs)
node scripts/mainnet-v6-packets.mjs --dry-run
```

### Deep Technical Documentation
- **Threat Model (v0.6) & Selective Visibility Matrix:** [`THREAT-MODEL.md`](THREAT-MODEL.md) · [`visibility.json`](visibility.json) · [Interactive Lab ↗](https://shhongbao.sidecoo.com/#/visibility)
- **Machine-Readable Evidence Registry:** [`evidence.json`](evidence.json)
- **Internal Red-Team Review & Remediation:** [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md)
- **Upstream `anoma/anoma-app-sdk` PR Draft & Findings:** [`docs/UPSTREAM-ANOMA-PR.md`](docs/UPSTREAM-ANOMA-PR.md) · [`docs/SDK-FINDINGS.md`](docs/SDK-FINDINGS.md)
- **Technical Design & Stryker Mutation Summary (6 Original Core Modules, 97.87%):** [`docs/DESIGN.md`](docs/DESIGN.md) · [`packages/core/reports/mutation-summary.md`](packages/core/reports/mutation-summary.md)
- **Zero-Key Agent MCP (`@shhongbao/mcp`) & Discovery Spec:** [`packages/mcp/README.md`](packages/mcp/README.md) · [`apps/web/public/llms.txt`](apps/web/public/llms.txt)

---

## 6. Shared-Code Disclosure & License

- **Shared across sibling hackathon submissions:** Only the JSON schema conventions for `visibility.json` and `evidence.json`, plus the read-only BSC public red-packet dataset methodology (`THREAT-MODEL.md` §4). All protocol logic, cryptographic derivation, Permit2 v2 live engine, SQLite Durable Object Worker, tests, and Vite frontend (`packages/*` and `apps/web/*`) were built specifically for Shhongbao on AnomaPay.
- **License:** MIT — see [`LICENSE`](LICENSE).
