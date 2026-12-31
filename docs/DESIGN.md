# Shhongbao — Technical Design v0.6

Private personal (1-to-1) and group red packets built on the **AnomaPay Resource Machine** (BNB Smart Chain Mainnet, `chainId 56`). One sender funds shielded shares inside AnomaPay's shielded pool via zero-credential Permit2 Beta (`https://pay.v2.prod.heliax.app`, 35 official `feeEnabled` BSC assets); recipients open a zero-backend `#v2.`/`#v2p.` chat link and claim without installing an app, without holding BNB gas, and without exposing their wallet address or share amount on BSC.

Every claim in this document matches the shipped v6 codebase and the 15 verified BSC Mainnet AnomaPay settlements (+ 4 Permit2 approvals across USDT, XAN & XAUM gold) in `evidence.json`. The optional offline sandbox mode running against `@anomapay/mock-backend` is explicitly labelled **simulated**.

---

## 1. Architecture Overview

```text
┌──────────────────────────────┐     GET /nullifiers & GET /anonymity-stats
│  Static Web App (apps/web)   │ ──────────────────────────────────────────────────► ┌────────────────────────────┐
│  Vite + TS · Zero CDNs · CSP │ ◄────────────────────────────────────────────────── │ Cloudflare Worker v6.1.0   │
│  @anomaorg/anoma-app-sdk     │     (Sandbox only: PUT/GET /m/:id ciphertext)       │ (SQLite Durable Object)    │
│  @anomapay/core              │                                                     │ Blind to S, K_m, amounts   │
└──────────────┬───────────────┘                                                     └─────────────┬──────────────┘
               │                                                                                   │ Dual-RPC cron sync
               │ Ordered resources[] Parameters (witness visible to prover during proving)         │ (per-chunk DO cursor)
               ▼                                                                                   ▼
┌──────────────────────────────┐     Shielded ActionExecuted tx                      ┌────────────────────────────┐
│ AnomaPay v2 Backend & Indexer│ ──────────────────────────────────────────────────► │ BNB Smart Chain (chain 56) │
│ (pay.v2.prod.heliax.app)     │                                                     │ PA: 0x96F77C…053b          │
└──────────────────────────────┘                                                     │ Forwarder: 0x4902fD…a607   │
                                                                                     └────────────────────────────┘
```

- **No custom smart contracts:** Red packets compose standard AnomaPay `TransferLogic` resources. Sending is a standard shielded transfer to `N` one-time derived Pay Addresses; claiming spends share `i` using its derived authority key and deducts the claim fee directly from share `i`.
- **Link as bearer secret:** `https://<site>/c#<base64url(S)>`. The URL fragment is never transmitted in HTTP requests and is scrubbed from the browser address bar immediately on load via `history.replaceState`.

---

## 2. Frozen v1 Key Derivation (`packages/core/src/derive.ts`)

Changing any constant below requires opening `v2` while preserving `v1` decoding. All constants are pinned by deterministic test vectors in `packages/core/test/vectors.json`.

| Quantity | Formula |
|---|---|
| Link seed `S` | 32 bytes from `crypto.getRandomValues` |
| Share IKM `ikm_i` | `HKDF-SHA256(ikm=S, salt="shhongbao/v1", info="share/" \|\| decimal(i), L=32)` for `i = 0, 1, …` (no leading zeros) |
| Share keyring `K_i` | `createUserKeyringFromIkm(ikm_i, "anoma-pay:keyring-seed")` |
| Manifest key `K_m` | `HKDF-SHA256(S, salt="shhongbao/v1", info="manifest", L=32)` |
| Manifest id `id` | `base64urlnopad(HKDF-SHA256(S, salt="shhongbao/v1", info="id", L=16))` (22 chars) |
| Journal key `K_r` | `HKDF-SHA256(keyring.storageKey, salt="shhongbao/v1", info="journal/<purpose>", L=32)` (`recovery` or `claim-intent`) |
| Passphrase seed (P1) | `HKDF-SHA256(scrypt(NFKC(passphrase), salt=S_link, N=2^17, r=8, p=1, dkLen=32) \|\| S_link, salt="shhongbao/v1", info="passphrase", L=32)` |

---

## 3. Packet Creation, Splitting & Output Padding

1. **Integer splitting (`packages/core/src/split.ts`):**
   - Reserves `N * min` up front (rejects if `total < N * min`).
   - Enforces economic floor `min >= 3 × claimFee` so no share is uneconomic to claim.
   - Distributes remainder `R = total - N * min` via either equal division (remainder distributed +1 to early shares) or CSPRNG uniform sorted cut points in `[0, R]`.
   - Invariants verified by `fast-check` property tests and Stryker mutation testing: `Σ a_i == total`, `a_i >= min`, integer smallest units.
2. **Output count padding (`packages/core/src/padding.ts`):**
   - Public BSC `ActionExecuted` logs emit `commitments[]`, exposing the number of created resources.
   - By default, sender change is split into extra self-owned outputs so the total created count hits the nearest tier in `{4, 8, 16, 32}`. Packets needing > 32 outputs must split across multiple actions.
3. **Fee convergence (`packages/e2e/src/flows.ts`):**
   - Iteratively builds parameters, queries `estimate-fee`, updates the fee output, and repeats until the fee stabilizes (capped at 5 rounds).
4. **Encrypted Recovery Pack saved BEFORE broadcast (`packages/core/src/journal.ts`):**
   - Schema `RecoveryPackSchema` includes explicit `shareCount` (`1..32`, strictly `<= resources.length`), `S`, full created `resources[]` (shares first, with final `nonce` and `randSeed`), `requestId`, `expectedCommitments`, and `createdAt`.
   - Sealed with `AES-256-GCM` under `deriveJournalKey(sender, "recovery")` and AAD `"shhongbao/v1/recovery"`.
   - Enables reclaiming all unclaimed shares even after clearing browser storage **and** with the manifest Worker permanently offline.
5. **BSC Settlement Finality (`packages/core/src/settlement.ts`):**
   - Backend status `Proven` only indicates proof completion and in-flight submission — never settlement.
   - `evaluateSettlement()` requires: (a) successful BSC receipt, (b) every expected nullifier and commitment present in `ActionExecuted`, and (c) inclusive block confirmation depth `>= 15` (`DEFAULT_BSC_CONFIRMATIONS`, configurable).

---

## 4. Encrypted Manifest & Blind Cloudflare Worker (`packages/worker/`)

- **Manifest integrity & uniform size hiding (`packages/core/src/manifest.ts`):**
  - Canonical sorted-key JSON body is signed by the sender's authority key over `SHA-256(canonicalJson(body))` with domain `"shhongbao/v1/manifest"`. The 128-bit fingerprint of the sender's compressed public key is anchored directly in the URL fragment (`/c#<S>.<senderPin>`), preventing forged or truncated manifest substitution even under a compromised Worker.
  - Default packet creation pads every manifest up to 32 shares uniformly to `UNIFORM_MANIFEST_TIER = 16384` (`16,412 B` ciphertext), eliminating `N <= 8` vs `N >= 9` and greeting-boundary length leakage (core continues to support 4 / 16 / 64 KB tiers for backwards compatibility).
- **Write-once blind storage (`packages/worker/src/app.ts`):**
  - `PUT /m/:id` requires an ephemeral per-packet ECDSA P-256 upload signature (`X-Shhongbao-Upload-PubKey`, `X-Shhongbao-Upload-Sig`) over `"shhongbao/v1/worker-upload:" || id || ":" || sha256(ciphertext)`, verifying in-transit integrity without revealing sender identity or `S`.
  - Enforces exact ciphertext tier sizes, hard 65,564-byte cap (`413`), strict 22-char base64url `id` (`400`), mandatory 30-day KV `expirationTtl` (`2,592,000` s), per-IP sliding-window rate limiting (`429`), optional `UPLOAD_AUTH_TOKEN` Bearer / `UPLOAD_HMAC_SECRET` HMAC upload gates, restricted `CORS_ORIGIN`, and short `Cache-Control: public, max-age=60` on `GET /m/:id`.
  - Honest free-tier boundary: in-isolate rate limiting and eventually-consistent KV are documented as demo/free-tier baselines; production high-traffic deployments should add Cloudflare WAF Rate Limiting and Durable Objects / R2 conditional writes. Client-side link-anchored signer pinning (`#<S>.<senderPin>`) guarantees fail-closed tamper detection regardless of KV consistency.
  - Never logs request bodies or headers (`X-Shhongbao-No-Logs: true`).
- **Privacy-preserving nullifier cache (`packages/worker/src/nullifiers.ts`):**
  - Scheduled cron reads `ActionExecuted` events with mandatory `topic0 = 0x4ce7c1102060be4f28b229199140fdd5112d4214fe9541bc9b23541e4592cc32`, applies a 15-block BSC confirmation lag (`confirmedHead = min(primaryHead, secondaryHead) - 15`), and fails closed (zero KV writes) if the secondary RPC is unreachable or diverges beyond `MAX_RPC_DIVERGENCE_BLOCKS`.
  - `GET /nullifiers` returns the **entire** nullifier snapshot so clients compare share nullifiers locally without revealing which share they are inspecting (`POST /nullifiers/check` is disabled with `410 Gone`). All cache responses are explicitly marked advisory (`authoritative: false`).

---

## 5. Claim Verification, Concurrency & Stranger Closed-Loop

1. **11-check per-share validation (`packages/core/src/validate.ts`):**
   - Expected `chainId`, `logicRef`, `forwarder`, and `token` come from client chain configuration — never trusted from the manifest itself.
   - Verifies `manifestBinding`, `count`, `sum`, `senderSig`, and per share: `logicRef`, `labelRef = H(forwarder || token)`, `valueRef = H(K_i.authorityVK || K_i.encPK)`, `nkCommitment = commit(K_i.nk)`, `notEphemeral`, `quantity == amounts[i]`, `commitmentUnique`, and `commitmentOnChain` (against `createTx` `ActionExecuted.commitments[]`).
2. **Group vs. Dedicated honesty:**
   - **Group link (`1` seed, `N` shares):** Holders decrypt the manifest and see every share amount before claiming; the protocol guarantees each share is spent at most once, not one share per person.
   - **Dedicated links (`N` independent seeds `S_0…S_{N-1}`):** Strict isolation — each recipient unlocks only their single share.
3. **Race handling & unknown-outcome journal:**
   - Two concurrent claims on share `i` produce the identical nullifier; only one settles on chain. The other observes the nullifier spent and picks another unclaimed share.
   - Before submitting any claim, the client seals a `ClaimIntent` (`expectedNullifier`, `expectedOutputCommitments`). On network loss, timeout, or HTTP 5xx, the client checks on-chain state first and **never blindly resends**.
4. **Stranger closed-loop:**
   - A recipient with no prior wallet generates an in-browser shielded identity, claims a share (fee deducted from the share), saves their recovery seed, and can reopen the browser to view their balance and transfer privately to another Pay Address or withdraw to EVM (with an explicit public-exposure warning).

---

## 6. Trust Boundaries & Honest Limits

Full actor-by-actor matrix: [`THREAT-MODEL.md`](../THREAT-MODEL.md) and [`visibility.json`](../visibility.json).

- **AnomaPay proving operator (Heliax / Vast.ai provers):** Sees the unencrypted witness (sender/receiver public keys, nullifier keys, asset, amounts) during proof generation. Cannot forge spends because authority private keys never leave the client.
- **Small BSC anonymity set today:** Measured 274 USDT/USDC public Forwarder wraps/unwraps through block `142,464,710` (2026-12-31; includes 4 from this project; 45.9% unique-amount exits), making timing and rare-amount correlation cheap. Surfaced directly in the UI and threat model.
- **No on-chain time lock:** `TransferLogic` has no expiry predicate; expiry is a UI convention and the sender can reclaim unclaimed shares at any time using the Recovery Pack.
