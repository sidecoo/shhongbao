# @anomapay/core

Offline core logic for the private red packet (Shhongbao) on AnomaPay / BNB Smart Chain. No network calls, no contracts, no keys other than the fixed **test only** seed in `test/`.

## Modules (`src/`)
| File | Purpose |
|---|---|
| `node-init.ts` | `initSdkNode()`: `initSdk()` under Node. Only `file:` fetches are intercepted (read with fs); other requests pass through. |
| `derive.ts` | Frozen v1 derivation: seed, share keyrings, manifest key and id, passphrase seed, link encoding. |
| `split.ts` | `splitAmounts`: bigint amounts, floor `n*min`, random (CSPRNG cut points) or equal. |
| `padding.ts` | `paddedOutputCount` (tiers 4/8/16/32), `paddingOutputs` (splits the change). |
| `manifest.ts` | zod schema, canonical JSON, `senderSig`, AES-256-GCM with 4/16/64 KB size classes. |
| `validate.ts` | `validateManifestShares`: per-share, per-check results (no short-circuit). |
| `build.ts` | `buildCreateParameters`, `buildClaimParameters`, `assertBalanced`, `shareNullifier`. |
| `journal.ts` | Claim intent and recovery pack types plus encryption (storage is up to the caller). |

## Run tests
```
npm install      # repo root
npm test         # from packages/core (or the root: runs all workspaces)
npm run typecheck
```
Regenerating `test/vectors.json` (`npx vite-node scripts/gen-vectors.ts`) is only for a deliberate v2; any drift fails `derive.test.ts`.

## Frozen constants (v1)
| Name | Value |
|---|---|
| HKDF hash / salt | SHA-256 / `"shhongbao/v1"` |
| share ikm | `HKDF(S, salt, info="share/" + decimal(i), 32)` |
| keyring | `createUserKeyringFromIkm(ikm_i, "anoma-pay:keyring-seed")` |
| manifest key | `HKDF(S, salt, info="manifest", 32)` |
| manifest id | `base64url(HKDF(S, salt, info="id", 16))`, no padding |
| link | `base64url(S)`, 32 bytes, no padding |
| passphrase seed | `HKDF(scrypt(NFKC(pw), salt=S_link, N=2^17, r=8, p=1, 32) ‖ S_link, salt, info="passphrase", 32)` |
| manifest cipher | AES-256-GCM, 12-byte random nonce, AAD `"shhongbao/v1/manifest"`, output `nonce ‖ ct ‖ tag` |
| manifest plaintext | 4-byte big-endian length ‖ canonical JSON ‖ zero padding to 4096 / 16384 / 65536 |
| senderSig | `AuthoritySigningKey.sign("shhongbao/v1/manifest", sha256(canonical JSON of body))` (SDK message signing, no secp256k1 fallback needed) |
| journal key | `HKDF(keyring.storageKey, salt, info="journal/<recovery|claim-intent>", 32)` |

## Notes
- `senderSig` proves the body was signed by the key in `senderSig.publicKey`; a verifier that does not already know the sender's key learns only that the body is self-consistent.
- Padding outputs are at least 1 unit each (zero-quantity resources are not assumed valid). Padding needs change; with zero change it is only possible when shares + fee already equal a tier.
- `assertBalanced` checks the single-token sum; the consumed witness carries no token field.
- Open question: the manifest uses `{ body, senderSig }` and has a `total` field; both differ from the flat layout in the spec text.
