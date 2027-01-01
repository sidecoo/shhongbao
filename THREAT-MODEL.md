# Shhongbao — Threat Model v0.6

Private red packets on AnomaPay (BNB Smart Chain Mainnet, `chainId 56`). One sender, one or many claimers; per-share amounts and who-claimed-what stay inside AnomaPay's shielded pool. Every statement below matches the shipped v6 codebase, 15 verified BSC Mainnet AnomaPay settlements (+ 4 Permit2 approvals across USDT, XAN & XAUM gold) in `evidence.json`, and our persistent SQLite Durable Object Worker (`shhongbao-worker` v6.1.0). Design: `docs/DESIGN.md`. Visibility data: `visibility.json`.

Two explicit distribution modes:
- **Personal 1-to-1 Exclusive Link (Recommended)** — one independent `#v2.`/`#v2p.` link per recipient, one share per link (`1→1` Permit2 Wrap at `$0.00` AnomaPay fee). Recipients cannot view or spend anyone else's share.
- **Group Lucky Packet (First-Come, First-Served)** — one compact zero-backend `#v2.` (or passphrase-protected `#v2p.`) URL fragment carrying `N` shares (`N = 2..16`). Anyone who unlocks a group link sees every share amount before claiming and can claim available shares; the AnomaPay protocol enforces strictly once-only spending per share via nullifiers, while the sender can reclaim unspent shares anytime.

## 1. What is protected (Selective Visibility)

Actors: **Public** (anyone reading BSC), **Link holder** (anyone with the link — and in `#v2.` without passphrase, the chat platform that carried it), **Sender**, **AnomaPay prover** (`pay.v2.prod.heliax.app` backend and proving workers), **AnomaPay indexer** (`galileo.v2.prod.heliax.app`, opt-in only), **sidecoo service** (our static site and `shhongbao-worker` persistent nullifier snapshot Worker).

| Fact | Public | Link holder | Sender | AnomaPay prover | AnomaPay indexer | sidecoo service | How |
|---|---|---|---|---|---|---|---|
| Sender identity (Pay Address public keys & Permit2 EOA) | yes on Permit2 Wrap entry; no on shielded split/re-gift | signature key only | yes | yes | only if sender registers | no | Initial Permit2 Wrap exposes depositor EOA on BSC; shielded splits, claims, and in-pool re-gifts hide the sender on-chain |
| Total amount | yes on Permit2 Wrap entry; no inside shielded pool / in-pool re-gift | yes | yes | yes | no | no | Permit2 entry total is public on BSC; inside the shielded pool and during in-pool re-gifts, amounts stay hidden in commitments |
| Number of shares | padding bucket (`{4, 8, 16, 32}` outputs) | exact | exact | exact | no | no | `ActionExecuted` lists created commitments; 1-wei throwaway padding outputs mask exact `N` to `{4, 8, 16, 32}` |
| Per-share amounts | no | yes (group link; isolated to 1 share in 1-to-1 mode; hidden without passphrase in `#v2p.`) | yes | yes | no | no | Compact `#v2.` / AES-GCM-scrypt `#v2p.` fragment; never uploaded to any server in Live mode |
| Which share was claimed, and when | time of a 1-input shielded tx | share index + time | share index + time | yes | no | no | Holders recompute share nullifiers locally against the full continuous snapshot from `GET /nullifiers` (`POST /nullifiers/check` returns `410`) |
| Who claimed a share | no | no | no | yes (receiver public keys) | if claimer registers with it | no | `1→1` shielded claim encrypts output to the claimer's Passkey-derived identity or Pay Address (`$0.00` fee) |
| Claimer's EVM address | only if claimer unwraps | only if claimer unwraps | only if claimer unwraps | yes | only if claimer unwraps | only if claimer unwraps | Exists only if the claimer chooses gasless EVM Unwrap; staying shielded or re-gifting in-pool never exposes a 0x address |
| Greeting message | no | yes (requires passphrase for `#v2p.`) | yes | no | no | no | Stored in `#v2.`/`#v2p.` fragment (Live) or 16,412 B padded ciphertext (Sandbox); never sent to `sidecoo service` in Live mode |
| Link secret `S` | no | yes | yes | no | no | no | Kept in URL `#fragment` (never sent in HTTP requests) and scrubbed immediately via `history.replaceState` |
| That several requests concern the same packet | no | — | — | — | — | no in Live `#v2.` mode; yes in Sandbox manifest mode | Live `#v2.`/`#v2p.` sends zero manifest requests to `sidecoo service` |
| Client IP address | no | no | no | yes | yes | yes | Network-level privacy is out of scope |
| Deposits into / withdrawals out of the pool | yes (EVM address, token, amount) | yes | yes | yes | yes | yes | Permit2 Wrap and EVM Unwrap execute public ERC-20 `Transfer` calls; in-pool shielded claims and re-gifts emit zero ERC-20 transfers |

**Key material per party:**

| Party | Receives | Does not receive |
|---|---|---|
| AnomaPay prover (`pay.v2.prod.heliax.app`) | For spent resources: resource plaintext, owner **nullifier key**, authority & encryption public keys, authorization signature; for created resources: receiver discovery, encryption, and authority public keys | Any authority private key, so it **cannot forge spends or steal funds** |
| sidecoo Worker (`shhongbao-worker` v6.1.0) | Full-snapshot `GET /nullifiers` HTTP request & IP (in Live mode: zero manifest bytes) | `S`, passphrase, share amounts, greeting, or which specific share a claimer checks |
| Chat platform | URL string (`#v2.` exposes `S`; `#v2p.` exposes only scrypt-encrypted ciphertext) | Passphrase in `#v2p.` mode |
| `shhongbao-worker` (`GET /anonymity-stats`) | Public `anomapay-erc20-forwarder` ERC-20 `Transfer` amounts only, accumulated continuously in a SQLite Durable Object (per-chunk durable cursor persistence, real measured `gapBlocks = max(0, chainHead - toBlock)`, dual-RPC tip-height agreement + multi-RPC `eth_getLogs` failover, fail-closed `unavailable` on divergence/outage) | Zero user EVM addresses, zero tx hashes, zero query parameters |
| Galileo v2 Indexer (`galileo.v2.prod.heliax.app`, **Opt-In only**, `PR #90`) | `x-discovery-key` header and **permanent** `{ public_key, secret_key }` registration via `POST /add_key` on first `401` (plus IP & query timestamps) ONLY if the recipient explicitly opts in | Encryption private key, nullifier private key, authority private key, plaintext amounts; **cannot decrypt amounts or spend funds** |
| WebAuthn Passkey PRF (`apps/web/src/live/passkey.ts`) | Local device authenticator evaluates `prf` extension with domain-separated salt; PRF-derived `seedHex` stays strictly in browser memory for the active session and is NEVER written to `localStorage` (only non-secret credential ID, public Pay Address, and note metadata are persisted; returning or cross-device users unlock via `discoverExistingPasskeyIdentity`). Local non-Passkey browser pockets DO persist a random `seedHex` in `localStorage` before claim submission so timeouts never lose funds. | Server receives zero WebAuthn material, zero PRF output, and zero derived seeds; `localStorage` never stores Passkey-derived `seedHex` |
| Selective-Disclosure Proof Receipt v2 (`packages/core/src/receipt.ts`) | Single-share `txHash`, `token`, `amount`, `labelRef`, `consumedNullifier`, public ARM `createdNote` commitment opening (verified directly against BSC Mainnet `ActionExecuted` logs; optional spent-note `consumedNoteNullifierKeyHex` ONLY for already-nullified historical audit chains like Flow B→C) | Zero spend/authority keys, zero `seedHex`, zero passphrases, zero Flow A spend material, zero other recipients' shares |

## 2. Leakage surfaces (BNB privacy whitepaper categories)

| Category | Handled? | How | What remains |
|---|---|---|---|
| Identity | Partly | Shielded split, `$0.00` shielded claims, and `$0.00` in-pool re-gifts unlink sender and claimer on-chain; zero prior wallet or BNB needed | Prover sees public keys; Permit2 Wrap entry & optional EVM Unwrap exit expose EVM addresses; servers see IPs |
| Assets & balances | Yes inside the pool | Per-share amounts never appear in plaintext on-chain; per-asset quantization + Same-Denomination Public Transfers guidance discourage unique exits | Permit2 entry total and optional EVM Unwrap exit amounts are public |
| Data & credentials | Yes | `S` stays in URL `#fragment` and is scrubbed; optional `scrypt` passphrase (`#v2p.`); Passkey PRF biometric key derivation with automatic local fallback; optional `scrypt` + `AES-256-GCM` `.shhongbao` encrypted backups | Whoever serves the static site can alter JS (mitigated via zero CDNs, strict CSP, reproducible Vite build) |
| Transaction relationships | Mostly | Shielded claims and in-pool re-gifts cannot be linked on-chain to the sender or other claimers | Timing correlation on a low-traffic pool; group link holders know share indices |
| Intent & execution | N/A | No DEX swaps or price exposure | — |

## 3. Trust assumptions & Live Hardening

| Trusted party / surface | Risk | Mitigation |
|---|---|---|
| AnomaPay prover (`pay.v2.prod.heliax.app`) | Sees full proving witness; could censor, inflate `estimate-fee`, or return forged `labelRef`/`valueRef` during Wrap | Disclosed prominently in UI and docs; **independent zero-trust derivation** of `labelRef`, `valueRef`, and Permit2 witness bindings before wallet signing (`assertLiveWrapRequest`); pinned `feePublicKeys` + hard fee ceilings; PA v2.0.2 `paused()` & `riscZeroVerifierPaused()` pre-check |
| Permit2 double-spend / browser crash between Step 1 & Step 2 or during Re-Gift | User signs a second Permit2 Wrap while Step 1 is pending, or closes browser before Step 2 Split, backup, or in-pool re-gift completes | Persistent `Permit2 nonceBitmap` local lock (`apps/web/src/live/lock.ts`) using fail-closed dual-RPC `nonceBitmap(owner, wordPos)` check; deterministic `randSeed` derived from `S`; lock transitions to `READY_TO_BACKUP` and never auto-clears until user confirms backup; non-Passkey pocket seeds and re-gift target seeds/resources (`shhongbao.live.regift.v1`) are persisted BEFORE submitting transfers |
| sidecoo Worker (`shhongbao-worker` v6.1.0) & public BSC RPCs | Stale advisory nullifiers or RPC divergence | Strongly consistent Cloudflare SQLite Durable Object (`SHHONGBAO_STATE`) retains full verified history (1,568+ BSC nullifiers including all 2026-12-19 claims) with per-chunk cursor persistence and real measured `gapBlocks = max(0, chainHead - toBlock)`; dual-RPC tip-height agreement + 15-block lag + multi-RPC failover; `POST /nullifiers/check` returns `410 Gone`; Claim Desk includes "Try Claim Anyway" advisory override |
| 9-decimal vs 18-decimal asset mixing | Mixing 9-decimal official memes (`FLOKI`/`BABYDOGE`), 18-decimal BSC assets (`USDT`/`XAUM`/`NVDAB`), or 6-decimal sandbox constants | 3-way per-token `decimals` verification (pinned catalog vs `/configuration/all` vs BSC RPC `decimals()`) + static test forbidding 6-decimal sandbox constants in `apps/web/src/live/**` |
| sidecoo static site | Malicious JS could steal `#fragment` | Zero external CDNs; strict `connect-src` CSP in both `index.html` and `public/_headers`; `frame-ancestors 'none'`; open-source reproducible Vite build |

## 4. Problem size from real data (BSC Mainnet)

Measured on BSC mainnet, 2026-11-20 → 12-03 (Taipei), from public red-packet contracts (`0x23cede0f38e39924b215092710d95a6e1c9e7dfe` and `0x0982f3c50e1447839a011346c9d98b9ecee8f8c8`):
- **153** public red packets, **6,642** claims, **3,481** distinct claimer addresses — **100%** public.
- **1,566** claimers (45.0%) linkable across ≥ 2 packets; **49.4%** (329 of 666 sampled) share their first BNB funding source.

## 5. Known limits & honest disclosures

- A non-passphrase link (`#v2.`) is a bearer instrument; group links reveal all share amounts to holders before claiming and allow first-come-first-served claiming. Use **Personal 1-to-1 Links** for true single-recipient isolation and `#v2p.` passphrase lock to hide payloads from chat operators.
- Expiry is a UI hint only (`TransferLogic` has no on-chain time lock); senders can reclaim unclaimed shares anytime using their Recovery Pack without the Worker.
- Shhongbao builds and checks transactions in-browser using `@anomaorg/anoma-app-sdk` WASM; AnomaPay's delegated prover (`pay.v2.prod.heliax.app`) generates the proof and sees the proving witness during proving (cannot steal funds without authority private keys).
- BSC's AnomaPay Forwarder transfer volume is still modest (274 USDT/USDC public wraps/unwraps verified in the pre-12/31 historical baseline through block `142,464,710`, including `4` from this project, plus `2` Wave C2 USDT wraps = `6` cumulative transfers from this project through live BSC head; 45.9% of historical unwraps use unique amounts). Same-Denomination Public Transfer counts are **transfer counts, not unique individuals**, and never guarantee anonymity on their own.
- Dual-RPC verification currently enforces dual-RPC tip-height agreement plus primary `eth_getLogs` (with automatic secondary/fallback RPC retry on rate limit); full dual-RPC log-body cross-check remains a future hardening milestone.

## 6. Verifier Architecture, Post-Quantum Boundaries & Academic References

- **RISC Zero STARK-to-Groth16 Routed Verifier (Honest Scope):** Verified against `@anomaorg/arm-bindings` (`Groth16ReceiptVerifierParameters`) and `ProtocolAdapter v2.0.2`: ARM transitions execute off-chain in RISC Zero's hash-based STARK zkVM and settle on BSC via a routed Groth16 (BN254) receipt (`RISC_ZERO_VERIFIER_SELECTOR`). Today's on-chain BN254 wrapper, Permit2 `secp256k1` signatures, and note ECDH encryption remain classical; `#v2p.` AES-256-GCM retains 128-bit PQ symmetric security. Modular verifier routing allows upstream verifier rotation without rewriting ARM circuits, and Shhongbao checks `paused()` / `riscZeroVerifierPaused()` live before Permit2 signing.
- **References:**
  1. Y. Khalniyazova & C. Goes (Heliax AG), *Anoma Resource Machine Specification*, Zenodo DOI `10.5281/zenodo.10689620`.
  2. M. Harrigan, L. Shi & J. Illum (2018), *Airdrops and Privacy: A Case Study in Cross-Blockchain Analysis* (`arXiv:1809.05360`).
  3. F. Victor (FC 2020), *Address Clustering Heuristics for Ethereum*.
  4. J. Quesnelle (2017), *On the Linkability of Zcash Transactions* (`arXiv:1712.01210`) & G. Kappos et al. (USENIX Security 2018).
  5. Cross-Chain Shielded Pool Empirical Analysis (2025, `arXiv:2510.09433`).
