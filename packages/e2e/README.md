# @anomapay/e2e

End-to-end tests of the private red packet client logic. **Simulated backend, not AnomaPay**: everything runs against
`@anomapay/mock-backend` with `@anomapay/core` and `@anomapay/api`; there is no network access and no transaction on any chain.

`src/flows.ts` holds the client orchestration (it is the logic a frontend would reuse):
`createPacket` (split, pad, fee convergence up to 5 rounds, recovery pack stored before sending, settlement check, signed and
encrypted manifest), `openPacket` (open + per-share validation against the chain config), `claimShare` (intent stored first;
after a failed or unknown result it asks the chain and never resends), `claimAny`, `unclaimedShares`, `recoverUnclaimed`
(from the encrypted recovery pack only), `restoreWallet` (from the indexer alone).

| Scenario | Test |
|---|---|
| a. group packet of 4 (padded to 8), 3 claims, sender reclaims the last, per-token conservation | `test/e2e.test.ts` a |
| b. two recipients race for one share; one wins, the loser takes another | b |
| c. response lost / timeout / status endpoint down: chain says the claim landed, no resend; taken-while-unknown; pending | c |
| d. sender loses local data and reclaims from the recovery pack; indexer restore agrees | d |
| e. dedicated packet: one link, one share, second use finds it gone | e |

Fee formula in `feeFrom` is a simulated assumption (`base + resourceFee * count + moved * percentage / 10000`).
`npm test`.
