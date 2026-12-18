import { initSdk } from "@anomaorg/anoma-app-sdk";

let shimInstalled = false;
let initPromise: Promise<void> | undefined;

/**
 * Node's fetch does not support `file:` URLs, but arm-bindings loads its wasm with
 * `fetch(new URL("...wasm", import.meta.url))`. Intercept only `file:` URLs and read
 * them with fs. Every other request goes to the original fetch untouched.
 * In browsers this is a no-op (no `process.versions.node`).
 */
export async function installFileFetchShim(): Promise<void> {
  if (shimInstalled) return;
  if (typeof process === "undefined" || !process.versions?.node) return;
  const fsModule = "node:fs/promises";
  const urlModule = "node:url";
  const { readFile } = (await import(/* @vite-ignore */ fsModule)) as {
    readFile: (path: string) => Promise<Uint8Array>;
  };
  const { fileURLToPath } = (await import(/* @vite-ignore */ urlModule)) as {
    fileURLToPath: (url: string) => string;
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const href = input instanceof URL ? input.href : typeof input === "string" ? input : input.url;
    if (href.startsWith("file:")) {
      const bytes = await readFile(fileURLToPath(href));
      return new Response(new Uint8Array(bytes), { headers: { "content-type": "application/wasm" } });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  shimInstalled = true;
}

/** Idempotent `initSdk()` that also works under Node. */
export function initSdkNode(): Promise<void> {
  initPromise ??= (async () => {
    await installFileFetchShim();
    await initSdk();
  })();
  return initPromise;
}
