# Shhongbao — Threat Model v0.4

Private red packets on AnomaPay (BNB Smart Chain Mainnet, chainId 56). One sender, many claimers; share amounts and who-claimed-what stay inside AnomaPay's shielded pool. Every statement below matches the shipped v3 code and 6 verified BSC Mainnet settlements in `evidence.json`. Design: `docs/DESIGN.md`. Visibility data: `visibility.json`.

Two link types:
- **Personal / Dedicated link** — one link per recipient, one share per link (`1→1` Permit2 Wrap at `$0.00` fee in Live mode).
- **Group link** — one compact zero-backend `#v2.` (or passphrase-protected `#v2p.`) URL fragment carrying `N` shares (`N = 2..16`). Anyone who decrypts the link sees every share amount before claiming and can pick any unclaimed share; the protocol enforces strictly once-only spending via nullifiers.

## 1. What is protected (Selective Visibility)

Actors: **Public** (anyone reading BSC), **Link holder** (anyone with the link — and in `#v2.` without passphrase, the chat platform that carried it), **Sender**, **AnomaPay prover** (`pay.v2.prod.heliax.app` backend and proving workers), **AnomaPay indexer**, **sidecoo service** (our static site and `shhongbao-worker` nullifier snapshot Worker).

| Fact | Public | Link holder | Sender | AnomaPay prover | AnomaPay indexer | sidecoo service | How |
|---|---|---|---|---|---|---|---|
| Sender identity (Pay Address public keys) | no (except Permit2 deposit EOA on entry) | signature key only | yes | yes | only if the sender uses it | no | Shielded split/claims hide the sender on-chain; initial Permit2 Wrap deposit exposes the depositor EOA on BSC |
| Total amount | yes on Permit2 Wrap entry; no inside shielded pool | yes | yes | yes | no | no | Inside the pool, amounts are hidden in resource commitments and `#v2.`/`#v2p.` fragments; Permit2 entry is public on BSC |
| Number of shares | padding bucket (4/8/16/32 outputs) | exact | exact | exact | no | no | `ActionExecuted` lists created commitments; 1-wei throwaway padding outputs mask exact `N` to `{4, 8, 16, 32}` |
| Amount of each share | no | yes (unless `#v2p.` passphrase is set) | yes | yes | no | no | Compact `#v2.` / AES-GCM-scrypt `#v2p.` fragment; never uploaded to any server in Live mode |
| Which share was claimed, and when | time of a 1-input shielded tx | share index + time | share index + time | yes | no | no | Holders recompute share nullifiers locally against the full snapshot from `GET /nullifiers` (`POST /nullifiers/check` is disabled with `410`) |
| Who claimed a share | no | no | no | yes (receiver public keys) | if the claimer registers with it | no | `1→1` shielded claim encrypts the output to the claimer's Pay Address with `$0.00` fee |
| Claimer's EVM address | only if the claimer unwraps | only if the claimer unwraps | only if the claimer unwraps | yes | only if the claimer unwraps | only if the claimer unwraps | Exists only if the claimer chooses gasless EVM Unwrap; claiming to a Pay Address keeps it shielded |
| Greeting message | no | yes (requires passphrase for `#v2p.`) | yes | no | no | no | Stored in `#v2.`/`#v2p.` fragment (Live) or 16,412 B padded ciphertext (Simulated); never sent to `sidecoo service` in Live mode |
| Link secret `S` | no | yes | yes | no | no | no | Kept in URL `#fragment` (never sent in HTTP requests) and scrubbed immediately via `history.replaceState` |
| That several requests concern the same packet | no | — | — | — | — | no in Live `#v2.` mode; yes in Simulated manifest mode | Live `#v2.`/`#v2p.` sends zero manifest requests to `sidecoo service` |
| Client IP address | no | no | no | yes | yes | yes | Network-level privacy is out of scope |
| Deposits into / withdrawals out of the pool | yes (EVM address, token, amount) | yes | yes | yes | yes | yes | Permit2 Wrap and EVM Unwrap execute public ERC-20 `ForwarderCallExecuted` transfers |

**Key material per party:**

| Party | Receives | Does not receive |
|---|---|---|
| AnomaPay prover (`pay.v2.prod.heliax.app`) | For spent resources: resource plaintext, owner **nullifier key**, authority & encryption public keys, authorization signature; for created resources: receiver discovery, encryption, and authority public keys | Any authority private key, so it **cannot forge spends or steal funds** |
| sidecoo Worker (`shhongbao-worker`) | Full-snapshot `GET /nullifiers` HTTP request & IP (in Live mode: zero manifest bytes) | `S`, passphrase, share amounts, greeting, or which specific share a claimer checks |
| Chat platform | URL string (`#v2.` exposes `S`; `#v2p.` exposes only scrypt-encrypted ciphertext) | Passphrase in `#v2p.` mode |
| `shhongbao-worker` (`GET /anonymity-stats`) | Public `anomapay-erc20-forwarder` ERC-20 `Transfer` amounts only (aggregated into standard buckets via dual-RPC tip-height agreement + primary `eth_getLogs`, cached 60s, fail-closed `unavailable` with zero fabricated counts) | Zero user EVM addresses, zero tx hashes, zero query parameters |
| Galileo v2 Indexer (`galileo.v2.prod.heliax.app`, **Opt-In only**, `PR #90`) | `x-discovery-key` header and **permanent** `{ public_key, secret_key }` registration via `POST /add_key` on first `401` (plus IP & query timestamps) ONLY if the recipient explicitly opts in to scan historical shielded balance | Encryption private key, nullifier private key, authority private key, plaintext amounts; **cannot decrypt amounts or spend funds** |
| `@shhongbao/mcp` (Local Zero-Key Agent Server) | Budget parameters, public Pay Addresses, address-free histograms, redacted `v2` manifests, public `ActionExecuted` ABI receipts | Strictly enforces schema allowlists (`additionalProperties: false`) and refuses camelCase/snake_case secret fields, unallowlisted 64-hex keys, raw `seedHex`, mnemonics, passphrases, or live bearer `#v2.` fragments (fail-closed, zero echo) |
| Browser | Everything for that user (including 100% offline SVG/Canvas PNG share card generation with random decorative seal nonce, zero on-chain correlation, and zero external requests) | — |

## 2. Leakage surfaces (BNB privacy whitepaper categories)

| Category | Handled? | How | What remains |
|---|---|---|---|
| Identity | Partly | Shielded split & Pay Address claims unlink sender and claimer on-chain; zero wallet required for recipients | Prover sees public keys; Permit2 Wrap entry & EVM Unwrap exit expose EVM addresses; servers see IPs |
| Assets & balances | Yes inside the pool | Share amounts never appear in plaintext on-chain; `0.01 USDT` quantization + Edge-Privacy Advisor discourage unique amounts | Permit2 entry total and EVM Unwrap exit amounts are public |
| Data & credentials | Yes | `S` stays in URL `#fragment` and is scrubbed; optional `scrypt` passphrase (`#v2p.`); Live Recovery Packs support optional `scrypt` + `AES-256-GCM` password encryption into `.shhongbao` files (or plaintext JSON when left unencrypted — keep offline like a wallet seed; Simulated Recovery Pack is AES-GCM encrypted) | Whoever serves the static site can alter JS (mitigated via zero CDNs, strict CSP, reproducible build) |
| Transaction relationships | Mostly | Shielded claims cannot be linked on-chain to the sender or other claimers | Timing correlation on a low-traffic pool; link holders know share indices |
| Intent & execution | N/A | No DEX swaps or price exposure | — |

## 3. Trust assumptions & Live v2 Hardening

| Trusted party / surface | Risk | v2 Mitigation |
|---|---|---|
| AnomaPay prover (`pay.v2.prod.heliax.app`) | Sees full proving witness; could censor, inflate `estimate-fee`, or return forged `labelRef`/`valueRef` during Wrap | Disclosed prominently in UI and docs; **independent zero-trust derivation** of `labelRef`, `valueRef`, and Permit2 witness bindings before wallet signing (`assertLiveWrapRequest`); pinned `feePublicKeys` + hard fee ceilings (`0.05 USDT` unwrap / `0.08 USDT` split); PA v2.0.2 `paused()` & `riscZeroVerifierPaused()` pre-check; cannot steal funds without authority private key |
| Permit2 double-spend / browser crash between Step 1 & Step 2 | User signs a second Permit2 Wrap while Step 1 is pending, or closes browser before Step 2 Split or before backing up link | Persistent `Permit2 nonceBitmap` local lock (`apps/web/src/live/lock.ts`) using fail-closed dual-RPC `nonceBitmap(owner, wordPos)` check; deterministic `randSeed` derived from `S` + pre-submit share persistence; lock transitions to `READY_TO_BACKUP` and never auto-clears until user confirms backup; Browser Identity seeds are persisted to localStorage BEFORE submitting shielded claims |
| sidecoo Worker (`shhongbao-worker`) & public BSC RPCs | Worker could serve stale advisory nullifiers; browser calls public BSC RPCs directly (`bsc-dataseed.bnbchain.org` / `bsc-rpc.publicnode.com`) exposing client IP, wallet, and tx hash | `POST /nullifiers/check` returns `410 Gone`; clients fetch shared rolling advisory window (`GET /nullifiers`, 1,000 blocks, dual-RPC tip-height agreement); Claim Desk provides "Try Claim Anyway" advisory override; zero third-party explorer API calls from browser |
| sidecoo static site | Malicious JS could steal `#fragment` | Zero external CDNs; strict `connect-src` CSP in both `index.html` and `public/_headers`; `frame-ancestors 'none'`; open-source reproducible Vite build |
| Chat platform | Reads bearer URL | Optional `scrypt` passphrase (`#v2p.`) encrypts the compact payload so chat operators cannot decrypt or claim without the passphrase |
| Decimal precision bug | Mixing 6-decimal simulation units with 18-decimal BSC USDT/USDC could cause 10¹²× over/under-spend | Strictly isolated `packages/core/src/units.ts` (`18` decimals) + static test in `apps/web/test/v2-web.test.ts` forbidding simulation `UNIT` imports in `apps/web/src/live/**` |

## 4. Problem size from real data (BSC Mainnet)

Measured on BSC mainnet, 2026-11-20 → 12-03 (Taipei), from public red-packet contracts (`0x23cede0f38e39924b215092710d95a6e1c9e7dfe` and `0x0982f3c50e1447839a011346c9d98b9ecee8f8c8`):
- **153** public red packets, **6,642** claims, **3,481** distinct claimer addresses — **100%** public.
- **1,566** claimers linkable across ≥ 2 packets; **49.4%** (329/666 sampled) share their first BNB funding source.

## 5. Known limits & honest disclosures

- A non-passphrase link (`#v2.`) is a bearer instrument; group links reveal all share amounts to holders before claiming. Use `#v2p.` (passphrase) or Dedicated Links (`N = 1`) for stricter isolation.
- Expiry is a UI hint only (`TransferLogic` has no on-chain time lock); senders can reclaim unclaimed shares anytime using the Recovery Pack without the Worker.
- AnomaPay's current delegated proving model exposes the proving witness to the prover operator (cannot steal funds).
- BSC's AnomaPay shielded anonymity set is still small (build-time snapshot displayed in Edge-Privacy Advisor); Permit2 entry and EVM Unwrap exits remain public ERC-20 transfers.
- `shhongbao-worker` currently runs stateless in-isolate full-snapshot sync (1,000-block rolling window per sync on `56.rpc.thirdweb.com`, dual-RPC verified against `bsc-dataseed.bnbchain.org`); adding persistent KV / Durable Objects extends historical nullifier retention across cold restarts.
- **Remaining Planned / Next-Milestone items:** opt-in signed claim notes, full dual-RPC `eth_getLogs` log-body cross-check (currently dual-RPC tip-height agreement + primary `eth_getLogs`), and persistent Durable Objects storage for historical nullifier snapshots.

## 6. Verifier Architecture, Post-Quantum Boundaries & Academic References

### 6.1 AnomaPay RISC Zero STARK-to-Groth16 Architecture (Honest Scope)
- **Off-Chain STARK Execution + Routed On-Chain Groth16/BN254 Wrapper:** Verified directly against `@anomaorg/arm-bindings` (`Groth16ReceiptVerifierParameters`) and `ProtocolAdapter v2.0.2`: ARM transitions execute off-chain in RISC Zero's hash-based STARK zkVM and currently settle on BSC as a compressed Groth16 (BN254) receipt verified through `RISC_ZERO_VERIFIER_SELECTOR`.
- **Honest Quantum & Classical Boundaries:** Today's BSC on-chain Groth16/BN254 wrapper (pairings + trusted setup), external `Permit2` signatures (`secp256k1`), and note ECDH encryption remain classical. Symmetric AES-256-GCM `#v2p.` envelopes retain 128-bit PQ symmetric security. The key architectural advantage over immutable single-circuit BN254 pools is modular verifier rotation via `RISC_ZERO_VERIFIER_SELECTOR` and `riscZeroVerifierPaused()` without rewriting ARM logic — and Shhongbao checks `paused()` / `riscZeroVerifierPaused()` live on BSC before Permit2 signing.

### 6.2 Academic Literature Grounding
1. **Y. Khalniyazova & C. Goes (Heliax AG)**, *Anoma Resource Machine Specification*, Zenodo DOI `10.5281/zenodo.10689620` (`specs.anoma.net`) — formal basis for ARM resource tuples, zero-custom-contract splits, and `{4, 8, 16, 32}` padding.
2. **M. Harrigan, L. Shi & J. Illum (2018)**, *Airdrops and Privacy: A Case Study in Cross-Blockchain Analysis* (`arXiv:1809.05360`) — multi-participation clustering in public airdrops/red packets.
3. **F. Victor (FC 2020)**, *Address Clustering Heuristics for Ethereum* — deposit-funder and consolidation clustering explaining our 49.4% shared-funder BSC measurement.
4. **J. Quesnelle (2017)**, *On the Linkability of Zcash Transactions* (`arXiv:1712.01210`) & **G. Kappos et al. (USENIX Security 2018)** — round-trip value matching and tight wrap/unwrap timing attacks motivating our live Forwarder `k`-anonymity radar (`GET /anonymity-stats`), 0.01 quantization, and `$0`-fee Pay Address default.

## 7. Evidence

[`evidence.json`](evidence.json) records all **6 verified BSC Mainnet AnomaPay v2 transactions** (`0x6d7ffe…`, `0x9a0c83…`, `0x5246b1…`, `0xfd9af1…`, `0xd617c0…`, `0x93a339…`), live `estimate-fee` scaling measurements (`1→1` through `1→32`), deployed `shhongbao-worker` endpoint (`GET /nullifiers` + historical+delta address-free `GET /anonymity-stats`), **306/306 automated tests across 7 workspaces** (including `@shhongbao/mcp`), `@anomapay/core` Stryker mutation score, upstream SDK issue `#88` → Heliax official `PR #90`, and BSC public red-packet empirical telemetry.
