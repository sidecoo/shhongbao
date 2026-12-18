# Mutation testing: @anomapay/core

Tool: Stryker 10 + vitest runner (`npm run mutation` in `packages/core`, config `stryker.config.json`).
Mutated files: `split.ts`, `derive.ts`, `padding.ts`, `manifest.ts`, `validate.ts`, `build.ts`.
Score = (killed + timeout) / (killed + timeout + survived + no coverage). Raw reports: `reports/mutation/` (git-ignored).

## Scores

| File | Run 1 (114 tests) | Final (158 tests) | Survivors left |
|---|---|---|---|
| build.ts | 66.29 | 96.67 | 3 (all unreachable or equivalent) |
| derive.ts | 86.79 | 100.00 | 0 |
| manifest.ts | 60.54 | 100.00 | 0 |
| padding.ts | 86.67 | 100.00 | 0 |
| split.ts | 78.57 | 92.86 | 5 (equivalent on V8) |
| validate.ts | 82.52 | 96.12 | 4 (equivalent) |
| **All six** | **73.95** | **97.87** (551/563) | 12 |

Target met: every file >= 85, and no surviving mutant in `validate`, `split` or `manifest` changes a verdict, an amount or a signature check.
"Final" = run 2 (full run after the new tests) with the mutants on the lines touched afterwards re-run in run 3
(`manifest.ts` 16-18, 57-58, 149; `build.ts` 100-104, 148-152; `split.ts` 38). Only tests (and one `export` keyword) were added between run 2 and run 3.

## What the first run found, and what was done

Run 1 left 121 survivors and 15 uncovered mutants. The new tests are in `test/mutation-kill.test.ts` (44 tests):

- **Security or amount relevant (real gaps):**
  - `build.ts`: nothing checked that the action is actually authorised (the call to `withAuthorization` could be deleted and all tests still passed). Now every consumed resource must carry a signature. The returned `nullifiers` were never compared with the consumed resources; now they are. A claim that consumes a second resource was never refused; now tested through a spy on the SDK resolver. The balance and created-count post-checks were untested; now tested through a spy on `PayloadBuilder.build`. A zero fee on create (no fee output, no zero-quantity resource) and the fee output owner on claim were untested.
  - `manifest.ts`: the length-prefix and padding checks of `decodeManifest` were only exercised by honest blobs; now hand-crafted blobs cover a prefix exactly filling the class, just past it, high-byte prefixes, non-zero padding at the first and last byte, invalid UTF-8, non-JSON, wrong shape. The decimal, 32-byte hex, 40-hex address and signature-hex regexes had no anchor tests (a missing `^` or `$` would have let `"0x..."` plus garbage through); now each is tested. The compressed-key parity (`02`/`03`) was only exercised for one key; now 12 keys of both parities. The signature domain and AAD are now checked against the literal strings, independently of the constants.
  - `validate.ts`: `sum` was never tested with only a share quantity changed (or only an amount changed); `count` with only one of shares or amounts disagreeing; an undecodable share must never count as a unique or on-chain commitment (also when the chain list contains an empty string).
  - `split.ts`: the sort of the cut points was untested with unsorted cut points (all earlier tests used equal cuts). Scripted RNG now feeds unsorted cuts.
  - `derive.ts`: `checkSeed` in `manifestKey`, `passphraseSeed`, `encodeLink` etc. and the share index check were not tested per entry point.
- **Error messages:** many survivors were error strings (`""` replacing the message). Messages are what the user is told, so each is now asserted exactly, with the error class name.
- `compressPublicKey` is now exported so its four branches can be tested directly.

## Survivors left (12), none changes a verdict, amount or signature check

| Mutant | Why it is equivalent or unreachable |
|---|---|
| `split.ts:38` `a > b ? 1 : 0` mutated to `true`, `false`, `a >= b`, `a <= b` (x2, 5 mutants) | Only the `a < b` half of the comparator can change the order in V8's sort (it acts on `result < 0` only); checked with 301 cut points and by hand-patching each variant: the tests still pass because the output is identical. The `a < b` half is fully killed. |
| `validate.ts:47` `catch { return "" }` returned a non-empty string | The value is only compared with a real, non-empty expected hex, so `""` and any other junk both mean "not equal". |
| `validate.ts:80` initial `commitment = ""` and `validate.ts:84` `catch {}` emptied | Redundant pair: the initial value and the catch both set the same sentinel; removing either alone changes nothing, removing both is killed. |
| `validate.ts:97` `m.amounts[i] !== undefined &&` replaced by `true &&` | If `amounts[i]` is undefined, `share.quantity === undefined` is already false. |
| `build.ts:103` tier check (condition `false`, message `""`: 2 mutants, one uncovered) | `paddingOutputs` already guarantees count == tier whenever `tier` is set, so the guard cannot fire with SDK 2.0.1. It is kept as a guard against an SDK change. |
| `build.ts:150` `payload.nullifiers[0]?.toHex()` without `?.` | A claim always has one consumed resource (a second one is refused, tested); an empty list is refused earlier by `assertBalanced`. |

Two arithmetic mutants in the length-prefix decode (`manifest.ts:149`, `*` to `/` and `+` to `-`) look equivalent for honest blobs (the high bytes are always 0), but a blob with a set high byte tells them apart, so they are killed by the crafted-prefix tests and are not in the list above.
