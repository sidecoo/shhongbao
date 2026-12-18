# Shhongbao — Threat Model v0.2

Private red packets on AnomaPay (BNB Smart Chain). One sender, many claimers; amounts and who-got-what stay inside AnomaPay's shielded pool. Every statement here must match the code; simulated, testnet and self-operated parts are labelled. Design: `docs/DESIGN.md`. Visibility data: `visibility.json`. AnomaPay SDK and chain facts used below: `docs/anomapay-findings.md`.

Two link types:
- **Personal link** — one link per recipient, one share per link.
- **Group link** — one link, N shares. Anyone holding it can see every share amount before claiming, pick any share, and claim more than one. The protocol only guarantees that a share cannot be claimed twice.

## 1. What is protected (Selective Visibility)

Actors: **Public** (anyone reading BSC), **Link holder** (anyone with the link, including the chat platform that carried it), **Sender**, **AnomaPay prover** (Heliax backend and the machines that generate proofs), **AnomaPay indexer**, **sidecoo service** (our manifest + nullifier Worker and the static site).

| Fact | Public | Link holder | Sender | AnomaPay prover | AnomaPay indexer | sidecoo service | How |
|---|---|---|---|---|---|---|---|
| Sender identity (Pay Address public keys) | no | signature key only | yes | yes | only if the sender uses it | no | Spent resources are shielded; the prover receives the sender's public keys in the witness |
| Total amount | no | yes | yes | yes | no | no | Resource plaintexts; manifest encrypted under a key derived from the link secret |
| Number of shares | padding bucket (4/8/16/32 outputs) | exact | exact | exact | no | no | `ActionExecuted` lists created commitments; padding outputs return to the sender |
| Amount of each share | no | yes, before claiming | yes | yes | no | no | Encrypted manifest |
| Which share was claimed, and when | time of a one-input shielded tx | share index + time | share index + time | yes | no | no | Holders recompute nullifiers locally against the public nullifier set |
| Who claimed a share | no | no (opt-in signed claim notes: Planned / Next milestone) | no | yes (receiver public keys) | if the claimer registers with it | no | Claim output encrypted to the claimer |
| Claimer's EVM address | only if the claimer withdraws | only if the claimer withdraws | only if the claimer withdraws | yes | only if the claimer withdraws | only if the claimer withdraws | Exists only if the claimer chooses to withdraw to an EVM address; that withdrawal is a public ERC-20 transfer |
| Greeting message | no | yes | yes | no | no | no | Inside the encrypted, uniformly padded manifest (16,412 B); the sidecoo service stores ciphertext only |
| Link secret `S` | no | yes | yes | no | no | no | Kept in the URL fragment, which is never sent in HTTP requests, and removed from the address bar after reading; code served by the site runs in the browser and could read it |
| That several requests concern the same packet | no | — | — | — | — | yes (same manifest id) | Manifest id is derived from `S` |
| Client IP address | no | no | no | yes | yes | yes | Network privacy is out of scope |
| Deposits into / withdrawals out of the pool | yes (address, token, amount) | yes | yes | yes | yes | yes | Forwarder calls are public |

**Key material per party:**

| Party | Receives | Does not receive |
|---|---|---|
| AnomaPay prover | For each spent resource: the resource plaintext, the owner's **nullifier key**, authority public key, encryption public key and the authorization signature; for each created resource: the receiver's discovery, encryption and authority public keys | Any authority private key, so it cannot sign a spend |
| AnomaPay indexer | The **discovery private key** of whoever registers with it (sent in the URL path), so it learns which resources belong to that key | Authority or nullifier keys |
| sidecoo Worker | Manifest ciphertext, manifest id, IP | `S`, any key |
| Chat platform | The link, hence `S` and every share key | — |
| Browser | Everything for that user | — |

**Still public:** that a shielded transaction happened, its time, how many resources it consumed and created (padded for packet creation), every deposit and withdrawal with its EVM address and amount, AnomaPay's submitter as gas payer, and the logic used. On BSC the shielded set is small (20 shielded actions in ~72 h before 2026-12-18, 11 of them deposits or withdrawals), so timing correlation is cheap; see §4.

## 2. Leakage surfaces (BNB privacy whitepaper categories)

| Category | Handled? | How | What remains |
|---|---|---|---|
| Identity | Partly | Senders and claimers are Pay Address key sets, not EVM addresses; no account or login on our side | The prover sees all public keys; EVM address leaks on deposit or withdrawal; IPs seen by servers |
| Assets & balances | Yes inside the pool | Quantities are never on-chain in plaintext | Deposit and withdrawal amounts |
| Data & credentials | Yes | `S` stays in the fragment and the browser; manifest encrypted and padded; recovery bundle encrypted under the sender's key | Anyone who sees the link (including the chat platform) can claim; whoever serves the site can change its code |
| Transaction relationships | Mostly | Claims are not linkable by the public to the sender or to the claimer's other activity | Timing on a quiet chain; link holders see which share was claimed when |
| Intent & execution | N/A | No trading or price exposure | — |

## 3. Trust assumptions

| Trusted party | Sees | Could do | If compromised | Mitigation |
|---|---|---|---|---|
| AnomaPay prover (Heliax; proofs on Vast.ai machines per AnomaPay's trust model) | See key table above | Censor or delay; learn every relationship; track future spends of resources whose nullifier key it saw | Full deanonymisation towards the operator; **cannot steal**: spending needs an authority signature | State plainly in UI and docs; never send it more than the SDK requires |
| AnomaPay indexer | Discovery private keys it is given | Withhold or misreport resources | Wrong balances shown | Share discovery does not use it; claimers keep their own claimed resources locally |
| sidecoo Worker | Manifest ciphertext, ids, IPs | Delete manifests (denial of service), serve a stale nullifier set, group requests by packet | Claims fail; no plaintext exposure | AEAD + sender signature + per-share on-chain checks; write-once storage; secondary RPC fail-closed tip-height consistency check (`eth_getLogs` queries primary RPC; full dual-RPC log cross-check is Planned / Next milestone); open source; no request logging |
| sidecoo static site | Runs in the user's browser | Ship code that reads `S` or keys | Theft of unclaimed shares | Open-source build; no third-party scripts; CSP limits outbound connections; users can run it locally (in-app build-hash display & session-clear button: Planned / Next milestone) |
| Credential proxy (only if Heliax credentials must stay secret) | Same as the prover | Same as the prover | Same | Header-only pass-through, no logging, open source; listed as an extra trusted hop |
| BSC RPC | Which txs a client reads | Lie about events | Claim attempt fails safely | Secondary RPC verifies tip-height consistency fail-closed while `eth_getLogs` queries the primary RPC (full dual-RPC log cross-check: Planned / Next milestone) |
| Chat platform | The link | Claim shares itself | Shares taken by the platform | Personal links; passphrase-protected links & passphrase-wrapped recovery bundles (Planned / Next milestone — scrypt KDF implemented in `@anomapay/core`, UI wiring planned) |

## 4. Attackers and attacks

| Attacker | Capability | Goal | Attack | Defence | Test |
|---|---|---|---|---|---|
| Chain observer | All BSC data | Learn packet size; link sender and claimers | Count created commitments; correlate creation with a burst of one-input claims and with deposits | Padding to 4/8/16/32 (on by default); UI recommends funding from an existing shielded balance and warns on a same-session deposit; optional claim jitter (Planned / Next milestone) | `packages/core/test/padding.test.ts`; `docs/SDK-FINDINGS.md` |
| Group link holder | Has the link | Take the biggest share or all shares | Read the manifest, pick, script claims | Disclosed rules (top of this file); personal links for one share per person | `packages/e2e/test/e2e.test.ts` |
| Two claimers | Race | Same share | Both submit share i | Same nullifier: only one settles; the other checks the chain, then picks another | `packages/e2e/test/e2e.test.ts`; `apps/web/test/web.test.ts` |
| Malicious Worker or link holder | Can write storage | Fake or replace a packet | Write a forged manifest, or overwrite the real one | Write-once storage + short 60 s cache TTL; AEAD; link-anchored `senderSig` pin (`#<S>.<pin>`); per-share checks of `pa`, `decimals`, logic, label, owner, nk commitment, positive amount, non-ephemeral, uniqueness, and presence in the creation tx | `packages/core/test/manifest.test.ts`; `packages/core/test/redteam-regression.test.ts` |
| Malicious sender | Creates the packet | Advertise shares that do not exist | Manifest lists fake amounts | Claimers verify every share on-chain before showing it; failed checks hard-block claiming | `packages/core/test/validate.test.ts`; `apps/web/test/web.test.ts` |
| Malicious site operator | Serves the app | Steal `S` | Modified JS | No third-party scripts; strict `connect-src` CSP + `frame-ancestors 'none'` in `apps/web/public/_headers` (published build-hash display & session-clear button: Planned / Next milestone) | `apps/web/test/web.test.ts` |
| Phishing site | Copies our UI | Steal funds | Ask for EVM keys or seeds | We never ask for EVM keys; claiming needs only a Pay Address or a new in-browser identity | UX review |
| Replay | Old claim payload | Double claim | Resubmit | Nullifier set rejects | `packages/e2e/test/e2e.test.ts` |
| Unknown result | Network drop | Lost or double claim | Retry blindly | Intent journal; check the chain for one's own nullifier and output before any retry; no automatic resend | `packages/e2e/test/e2e.test.ts`; `apps/web/test/web.test.ts` |
| Lost browser data | Cleared storage | Lose a packet or a claim | — | Encrypted recovery bundle (with explicit `shareCount`) saved BEFORE submit; recovery tested without the Worker | `packages/e2e/test/e2e.test.ts`; `apps/web/test/web.test.ts` |

No contracts of our own exist, so front-running and sandwich attacks do not apply to our code.

## 5. Problem size from real data

Measured on BSC mainnet, 2026-11-20 → 12-03 (Taipei), from public red-packet contracts (`0x23cede0f38e39924b215092710d95a6e1c9e7dfe` and `0x0982f3c50e1447839a011346c9d98b9ecee8f8c8`). Summary numbers are verified in `evidence.json` and `apps/web/src/data/telemetry.ts`.

| Measure | Value |
|---|---|
| Public red packets | 153 |
| Claims | 6,642 |
| Distinct claimer addresses | 3,481 |
| Claims whose sender, claimer address, amount and tx are public | 100% |
| Claimer addresses seen in ≥ 2 packets (linkable across packets) | 1,566 |
| Sampled claimers with a visible first funding source | 666 |
| …of which share that first funding source with another sampled claimer | 49.4% (a lower bound) |

With Shhongbao the same packet would put on-chain only: one shielded creation transaction with a padded output count, and one one-input shielded transaction per claim. No claimer address, no amount, no sender. AnomaPay usage on BSC (20 shielded actions in ~72 h before 2026-12-18) is read from `ActionExecuted` on the production Protocol Adapter `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`.

## 6. Known limits and abuse

- A link is a bearer instrument. Group links do not enforce one share per person and show all amounts to every holder.
- Expiry is a UI behaviour; the protocol has no time lock. The sender can also reclaim before expiry.
- The AnomaPay prover sees the full witness; this app does not reduce that trust.
- Small anonymity set on BSC today.
- Fees are per resource; padding costs more. Shares must be worth at least 3× the claim cost or creation is refused.
- A passphrase protects against people who saw only the link, not against people who know the passphrase (UI wiring for passphrase-protected links and passphrase-wrapped recovery bundles is Planned / Next milestone).
- **UI hardening items not yet implemented (`Planned / Next milestone`):** session-clear button, optional claim jitter, in-app build-hash display, passphrase-wrapped recovery bundle export, opt-in signed claim notes, and full dual-RPC `eth_getLogs` cross-checking (currently the secondary RPC verifies tip-height consistency fail-closed while `eth_getLogs` queries the primary RPC).
- Abuse: scam "free money" links. The claim page never asks for wallet keys, and funds can only move from the packet to the claimer.

## 7. Path to mainnet

AnomaPay's BSC deployments (production and staging Protocol Adapters) run on BSC mainnet; there is no BSC testnet deployment. Requirements to switch from simulated mode to live BSC mainnet execution: Heliax backend and indexer credentials (requested alongside `anoma/anoma-app-sdk#88`), confirmation of the 2.0 HTTP request format (`WIRE_FORMAT_CONFIRMED`), and transfer logic reference and fee keys from the live backend configuration.

## 8. Evidence

`evidence.json` lists the current verification artifacts: 250/250 unit, property, worker, web, and simulated end-to-end tests; `@anomapay/core` Stryker mutation score (97.87%, 551/563 killed); independent red-team audit and remediation report (`docs/REDTEAM-REPORT.md`); upstream SDK issue `#88`; and measured BSC mainnet public red-packet baseline telemetry (153 packets, 3,481 addresses). All end-to-end flows run against `@anomapay/mock-backend` and are labelled **simulated** until Heliax mainnet credentials arrive.
