# `@shhongbao/mcp` — Zero-Key Agent MCP Server

Strictly **zero-key, zero-mnemonic, zero-broadcast** JSON-RPC 2.0 MCP server for planning Shhongbao red packets and auditing selective-disclosure evidence on BNB Smart Chain (AnomaPay v2).

## Security Boundary

- **Never holds or accepts private keys, seeds, mnemonics, nullifier keys, passphrases, or live `#v2.` / `#v2p.` bearer fragments.**
- Enforces fail-closed input sanitization (`assertZeroKeyInput`) against secret leakage, prototype pollution, control characters, and prompt-injection override phrases — without echoing rejected values.
- All spending actions remain human-signed in the user's own BSC wallet via `https://shhongbao.sidecoo.com/#/send`.

## Tools

1. `shhongbao_check_anonymity_buckets` — Query standard Forwarder denomination buckets (`k-anonymity`) and score a proposed wrap/unwrap amount.
2. `shhongbao_plan_packet` — Plan an 18-decimal 0.01-quantized split with per-packet cap (`<= 25.00`), advisory stateless daily budget check against caller-reported `dailySpentSoFar`, `{4, 8, 16, 32}` padding tier, and fee estimate.
3. `shhongbao_verify_pay_address` — Validate an AnomaPay Pay Address via `@anomaorg/anoma-app-sdk` CRC-32 checksum and return its `10+10` fingerprint.
4. `shhongbao_verify_receipt_and_recovery` — Offline verifier for `ActionExecuted` ABI receipts and redacted Live Recovery Pack (`v2`) manifests.
