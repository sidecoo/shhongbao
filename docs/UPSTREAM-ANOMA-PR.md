# Upstream PR Draft for `anoma/anoma-app-sdk`

- **Target Repository:** `https://github.com/anoma/anoma-app-sdk`
- **Target Branch:** `main`
- **Fork Branch & Commit:** [`boowenchen/anoma-app-sdk@d598301`](https://github.com/boowenchen/anoma-app-sdk/commit/d598301) (`fix/node-file-wasm-loader`, verified `ahead_by: 1, behind_by: 0` against upstream `main`, `+18 / -2` lines on `arm-bindings/bundled/index.ts`)
- **Upstream Compare Diff:** [`anoma/anoma-app-sdk@main...boowenchen:fix/node-file-wasm-loader`](https://github.com/anoma/anoma-app-sdk/compare/main...boowenchen:fix/node-file-wasm-loader)
- **Related Issue & PR:** [anoma/anoma-app-sdk#88](https://github.com/anoma/anoma-app-sdk/issues/88) ([Heliax reply comment ↗](https://github.com/anoma/anoma-app-sdk/issues/88#issuecomment-7957984476)) · [PR #90](https://github.com/anoma/anoma-app-sdk/pull/90)
- **PR Submission Attempt Verified On:** `2026-12-31`
  - Attempted formal PR submission via `gh pr create -R anoma/anoma-app-sdk --base main --head boowenchen:fix/node-file-wasm-loader` and REST `POST /repos/anoma/anoma-app-sdk/pulls` using UTF-8 `--body-file`.
  - Upstream repository enforces external fork PR restrictions (`GraphQL: boowenchen does not have the correct permissions to execute CreatePullRequest`; REST `HTTP 404 Not Found`).
  - Confirmed `PR #90` (`docs: balance example on sdk v2`, opened 2026-12-22 by `euharrison`) resolved `examples/balance` docs/imports but **still does not touch `arm-bindings/bundled/index.ts`**.
  - Posted verified clickable commit and upstream compare diff links on [Issue #88 (`#issuecomment-8213969579`)](https://github.com/anoma/anoma-app-sdk/issues/88#issuecomment-8213969579) and [PR #90 (`#issuecomment-8213928383`)](https://github.com/anoma/anoma-app-sdk/pull/90#issuecomment-8213928383) (both read back verified clean UTF-8, `bad_ctrl=[]`) for one-click maintainer cherry-pick.

---

## Suggested PR Title

```text
fix(arm-bindings): load wasm from disk under Node.js file: URLs and forward optional wasmBytes
```

## Suggested PR Body

```markdown
### Summary

Fixes the Node.js `initSdk()` WASM loading failure reported in #88 (PR #90 fixed `examples/balance`, while `arm-bindings/bundled/index.ts` still calls `fetch(new URL(..., import.meta.url))` on `file:` URLs under Node.js).

- When `wasmUrl.protocol === "file:"` (Node.js / Vitest / CLI scripts), reads `index_bg.wasm` via a dynamically imported `node:fs/promises` (`/* @vite-ignore */` with a runtime specifier string so Vite/Rollup browser bundles never statically pull in `node:fs`).
- Allows callers to optionally pass pre-loaded `wasm?: BufferSource | WebAssembly.Module` directly to `initArmBindings(wasm)` so custom runtimes (Cloudflare Workers, Electron, custom bundlers) can bypass URL resolution cleanly.
- Zero behavioral change in browser environments (`http:` / `https:` URLs continue to use `initAsync({ module_or_path: wasmUrl })`).

### Reproduction Before Fix

```bash
node -e 'import("@anomaorg/anoma-app-sdk").then(m => m.initSdk())'
# TypeError: fetch failed (Node built-in fetch does not support file:// URLs)
```

### Verification

- Tested in Node.js v24.22.1 & Vitest 2.1.9 (300+ tests executing `TransferBuilder`, `TransferLogic`, `PayloadBuilder`, `ActionTree`, `createUserKeyringFromIkm`).
- Verified browser production build (`vite build`) bundles cleanly with zero `node:fs` external warnings or polyfill errors.
```

---

## Minimal Unified Diff (`arm-bindings/bundled/index.ts`)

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

---

## Companion Test Case (`arm-bindings/test/node-init.test.ts`)

```ts
import { describe, expect, it } from "vitest";
import { initArmBindings, randomBytes } from "../bundled/index.js";

describe("arm-bindings Node.js initialization", () => {
  it("loads index_bg.wasm cleanly from a file: URL in Node.js without a custom fetch shim", async () => {
    await initArmBindings();
    const bytes = randomBytes();
    expect(bytes).toBeInstanceOf(Uint8Array);
    expect(bytes.length).toBe(32);
  });
});
```

---

## Suggested Follow-Up Comment on Open `PR #90`

```markdown
Tested the Galileo v2 header contract (`x-discovery-key` + `401 -> POST /add_key`, chainId 56 filtering) and `pay.v2.prod.heliax.app` v2 endpoints from PR #90 live on BNB Smart Chain Mainnet — worked cleanly across Permit2 Wrap, Shielded Split, `$0` Shielded Claim, and Unwrap.

Also confirmed `arm-bindings/bundled/index.ts` on `main` still hits Node's `file:` fetch error from #88; happy to open a minimal PR for the `wasmUrl.protocol === "file:"` disk loader if helpful.
```
