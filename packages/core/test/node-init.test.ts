import { describe, expect, it } from "vitest";
import { fileURLToPath, pathToFileURL } from "node:url";
import { initSdkNode, installFileFetchShim } from "../src/index.js";

describe("node-init", () => {
  it("initSdkNode can be awaited repeatedly and returns the same work", async () => {
    await expect(initSdkNode()).resolves.toBeUndefined();
    await expect(initSdkNode()).resolves.toBeUndefined();
  });
  it("serves file URLs from disk with a wasm content type", async () => {
    await installFileFetchShim();
    const url = pathToFileURL(fileURLToPath(new URL("../package.json", import.meta.url)));
    const res = await fetch(url);
    expect(res.ok).toBe(true);
    expect(res.headers.get("content-type")).toBe("application/wasm");
    expect((await res.arrayBuffer()).byteLength).toBeGreaterThan(10);
  });
  it("passes non-file URLs through to the original fetch untouched", async () => {
    await installFileFetchShim();
    const res = await fetch("data:text/plain,hello");
    expect(await res.text()).toBe("hello");
    expect(res.headers.get("content-type")).toContain("text/plain");
  });
  it("installing the shim twice does not wrap fetch twice", async () => {
    await installFileFetchShim();
    const f = globalThis.fetch;
    await installFileFetchShim();
    expect(globalThis.fetch).toBe(f);
  });
});
