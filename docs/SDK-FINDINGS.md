# AnomaPay SDK 2.0.1 & BSC Mainnet Findings

Empirical engineering notes from building Shhongbao against `@anomaorg/anoma-app-sdk@2.0.1` and reading BSC mainnet contracts (checked 2026-12-18).

Upstream issue filed: **https://github.com/anoma/anoma-app-sdk/issues/88**  
Heliax official follow-up PR prompted by our `#88` (2026-12-22): **https://github.com/anoma/anoma-app-sdk/pull/90** (`docs: balance example on sdk v2` by `euharrison`)

Labels: **[ran]** executed locally; **[src]** verified in source; **[chain]** read from BSC mainnet; **[docs]** official documentation.

---

## 0. Upstream Impact Update (2026-12-22): Issue `#88` → Heliax `PR #90` **[src]**

On `2026-12-22T16:04:52Z`, Heliax engineer Harrison Mendonça (`euharrison`) replied directly to our Issue `#88`:
> *"Please, check the fixed example on https://github.com/anoma/anoma-app-sdk/pull/90"*

`PR #90` confirmed the live production v2 endpoints and wire contracts:
- **Backend (`https://pay.v2.prod.heliax.app`):** `/configuration/all`, `/transactions/:network/estimate-fee`, `/transactions/:network`, `/transactions/:requestId` (100% matching Shhongbao's `ApiPathsV2`).
- **Galileo v2 Indexer (`https://galileo.v2.prod.heliax.app`):** `GET /tags` moved the discovery private key from URL path to the **`x-discovery-key` HTTP header**, returning **`401`** (not `404`) for unregistered keys, followed by `POST /add_key` (`{ public_key, secret_key }`) and retry.
- **PR #90 developer pitfalls explicitly guarded in Shhongbao v3:** (1) filtering indexer & resolver resources strictly to `chainId === 56`, (2) converging `estimate-fee` across multiple rounds, (3) enforcing 18-decimal precision for BSC USDT/USDC, and (4) keeping Galileo v2 strictly opt-in so default Claim Desk usage leaks zero discovery keys.

---

## 1. Upstream Issue #88 — Node.js `initSdk()` WASM Load Failure

### Symptom **[ran]**
Calling `initSdk()` from `@anomaorg/anoma-app-sdk@2.0.1` in Node.js (v22/v24) throws because `@anomaorg/arm-bindings` loads its WASM binary via `fetch(new URL("../../generated/web/wasm-bindgen/index_bg.wasm", import.meta.url))`. Node's built-in `fetch` rejects `file:` URLs (`fetch failed` / not implemented).

Furthermore, `TransferBuilder.init` accepts a `wasmBytes` parameter, but `initClient` in `src/transfer/models/client.ts` ignores `_wasmBytes` instead of forwarding it to `initArmBindings()`.

### Verified Upstream Patch (`0001-arm-bindings-node-file-url.patch`) **[ran]**
Tested locally against `arm-bindings/bundled/index.ts`; keeps `node:fs/promises` opaque to Vite/Rollup static analysis so browser bundles stay clean:

```diff
diff --git a/arm-bindings/bundled/index.ts b/arm-bindings/bundled/index.ts
index 7da6618..30b2ba8 100644
--- a/arm-bindings/bundled/index.ts
+++ b/arm-bindings/bundled/index.ts
@@ -8,12 +8,28 @@ import initAsync from "../generated/web/wasm-bindgen/index.js";
 
 export * from "../generated/web/arm_bindings";
 
-export async function initArmBindings() {
+/**
+ * Loads the wasm module and initializes the bindings.
+ *
+ * Pass `wasm` (bytes or a compiled module) to skip the default lookup. Without
+ * it the binary is located next to the emitted bundle; under Node that URL is a
+ * `file:` URL, which Node's `fetch` cannot load, so it is read from disk.
+ */
+export async function initArmBindings(wasm?: BufferSource | WebAssembly.Module) {
   const wasmUrl = new URL(
     "../../generated/web/wasm-bindgen/index_bg.wasm",
     import.meta.url
   );
-  await initAsync({ module_or_path: wasmUrl });
+  let source: BufferSource | WebAssembly.Module | URL = wasm ?? wasmUrl;
+  if (!wasm && wasmUrl.protocol === "file:") {
+    // Kept out of static analysis so browser bundles never pull in node:fs.
+    const fsModule = "node:fs/promises";
+    const { readFile } = (await import(/* @vite-ignore */ fsModule)) as {
+      readFile: (url: URL) => Promise<Uint8Array>;
+    };
+    source = await readFile(wasmUrl);
+  }
+  await initAsync({ module_or_path: source });
   arm_bindings.default.initialize();
 }
```

In this repo, `packages/core/src/node-init.ts` installs a narrow `file:`-only fetch shim under Node (and is a no-op in browsers), allowing the same `@anomapay/core` package to run in Vitest, Node scripts, and Vite browser builds without patching `node_modules`.

---

## 2. `examples/balance` Export Gaps in 2.0.1 **[src]**

In PR #69 ("slim sdk role", commit `245f4bd`), the HTTP clients (`TransferBackendClient`, `IndexerClient`) and resource helpers (`buildAppResources`, `buildTransactionLookup`, `parseNullifyingTransactions`) were removed from the public package, leaving `examples/balance` unable to compile against published `2.0.1`.

We re-implemented a clean 2.0-compatible client in `packages/api/` using the ordered `resources[]` wire format (`packages/api/src/serialize.ts`) plus strict discovery private-key redaction (`packages/api/src/redact.ts`), since the indexer endpoint `/tags/{discoverySecretKey}` carries the secret key in the URL path.

---

## 3. Empirical Quirk: `PublicKey.toBase64()` Encoding **[ran]**

While building `@anomapay/mock-backend` against real SDK `PayloadBuilder` output, we discovered that `PublicKey.toBase64()` in `2.0.1` does **not** return base64 of raw 33-byte compressed key bytes. Instead, it returns base64 of a **JSON-quoted hex string** (68 ASCII bytes, e.g., `"030ce5c8…"` encoded as base64).

```ts
// Observed in @anomaorg/anoma-app-sdk@2.0.1:
// raw compressed hex: "030ce5c8e9cb1be59ee4cf2a6afb6ba97b7c454e89ae9a2ddf263b38d483eed9a7"
// PublicKey.toBase64() returns base64(`"030ce5c8..."`) — 68 decoded bytes including quotes!
```

Any service comparing or indexing `receiverDiscoveryPublicKey` against raw hex keys registered via `/add_key` must normalize both representations. Our `keyId()` helper in `packages/mock-backend/src/mock.ts` handles both forms and is covered by unit tests in `packages/mock-backend/test/mock.test.ts`.

Also observed: `@anomaorg/arm-bindings/package.json` specifies `"main": "./index"` without `.js`, emitting Node `DEP0151` deprecation warnings under ESM.

---

## 4. Offline Capabilities vs. Live v2 Public Endpoints **[ran]** **[docs]**

- **Works 100% offline with SDK 2.0.1:**
  - Seed-derived keyrings (`createUserKeyringFromIkm(ikm, "anoma-pay:keyring-seed")`) without passkeys.
  - Pay Address round-trip encoding (184 chars).
  - Multi-receiver `ParametersDraftResolver` + `PayloadBuilder.withAuthorization` (8-resource packet built in ~25 ms, 7.4 KB JSON; 3-resource claim in 2.8 KB).
  - Deterministic nullifiers: double-spending the same share yields the identical nullifier.
- **Live v2 Production Endpoints (Zero Credentials Required, Verified 2026-12-19 → 2026-12-31):**
  - `https://pay.v2.prod.heliax.app` and `https://galileo.v2.prod.heliax.app` are publicly accessible without API keys or credentials (35 live `feeEnabled: true` BSC assets verified via `GET /configuration/all`; 15 AnomaPay ProtocolAdapter v2.0.2 BSC Mainnet settlements + 4 Permit2 approvals across USDT, XAN & XAUM settled in `evidence.json`).
  - Historical note (2026-12-18): the older v1 hostnames (`pay.prod.heliax.app`, `galileo.prod.heliax.app`, and `*.anoma.money`) returned 404/NXDOMAIN; the v2 hostnames and Galileo header contract were subsequently confirmed via public GitHub Issue #88 and Heliax PR #90.
  - Our minimal Node.js `file:` WASM loading patch is published on [`boowenchen/anoma-app-sdk@d598301`](https://github.com/boowenchen/anoma-app-sdk/commit/d598301) and linked in Issue #88 & PR #90.

---

## 5. BSC Mainnet Deployments & Telemetry **[chain]** **[src]**

| Contract | BSC Mainnet (chain 56) Address | Source |
|---|---|---|
| Protocol Adapter (production) | `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b` | `anoma/pa-evm` `deployments.json` |
| Protocol Adapter (staging) | `0xcAbD94195d47f978D366D4Eecf8d464Fd1cEDeE4` | `anoma/pa-evm` `deployments.json` |
| ERC-20 Forwarder (production) | `0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607` | `anoma/anomapay-erc20-forwarder` |
| ERC-20 Forwarder (staging) | `0x3434F865e2e56c5Fb889CC935Dd4d0c087C4F916` | `anoma/anomapay-erc20-forwarder` |

No BSC testnet (chain 97) deployment exists. Over 576,000 blocks (~72 h) ending at block `139,955,779`, the production Protocol Adapter recorded **20 `ActionExecuted`** events, **45 created-resource payloads**, and **11 forwarder calls** (deposits/withdrawals). Because this anonymity set is currently small, timing correlation is a first-class risk documented in [`THREAT-MODEL.md`](../THREAT-MODEL.md) and surfaced in the frontend.
