import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiNetworkError, ApiResponseError, IndexerClient, TransferBackendClient, redactJson, redactPath, redactSecrets, type FetchLike } from "../src/index.js";

/** test only: a fake 32-byte discovery private key */
const KEY = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
const OTHER = "0f".repeat(32);

const respond = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, statusText: status === 404 ? "Not Found" : "Error", headers: { "content-type": "application/json" } });

function everything(e: unknown): string {
  const err = e as Error & { json?: unknown };
  const parts = [err.message, err.stack ?? "", String(e), JSON.stringify(err.json ?? null), JSON.stringify(e, Object.getOwnPropertyNames(e as object))];
  return parts.join("\n");
}

afterEach(() => vi.restoreAllMocks());

describe("redact helpers", () => {
  it("masks exact secrets in any case, with or without 0x", () => {
    expect(redactSecrets(`a ${KEY} b 0x${KEY.toUpperCase()} c`, [KEY])).toBe("a [redacted] b [redacted] c");
  });
  it("ignores very short secrets", () => {
    expect(redactSecrets("abc abc", ["abc"])).toBe("abc abc");
  });
  it("masks any 64-hex path segment even when not registered", () => {
    expect(redactPath(`/tags/${OTHER}`, [])).toBe("/tags/[redacted]");
    expect(redactPath(`/tags/1/0xabc/${OTHER}?x=1`, [])).toBe("/tags/1/0xabc/[redacted]?x=1");
  });
  it("does not mask short or non-hex segments", () => {
    expect(redactPath("/api/v1/transactions/00000000-0000-4000-8000-000000000001", [])).toContain("00000000-0000-4000");
  });
  it("redacts deep JSON including keys", () => {
    const out = redactJson({ error: `key ${KEY}`, [KEY]: [KEY, 1, null] }, [KEY]) as Record<string, unknown>;
    expect(JSON.stringify(out)).not.toContain(KEY);
  });
});

describe("indexer client never leaks the discovery private key", () => {
  it("HTTP error: message, path, json body, stack, JSON dump are clean", async () => {
    const f: FetchLike = async () => respond(404, { error: `key ${KEY} is not registered`, nested: { echo: `/tags/${KEY}` } });
    const c = new IndexerClient({ baseUrl: "http://x", fetch: f });
    const e = await c.resources(KEY).catch(x => x);
    expect(e).toBeInstanceOf(ApiResponseError);
    expect(e.status).toBe(404);
    expect(everything(e)).not.toContain(KEY);
    expect(everything(e)).toContain("[redacted]");
  });

  it("network error: the underlying message (which carries the URL) is masked and no cause is kept", async () => {
    const f: FetchLike = async url => { throw new TypeError(`connect ECONNREFUSED ${url}`); };
    const c = new IndexerClient({ baseUrl: "http://x", fetch: f });
    const e = await c.resources(KEY).catch(x => x);
    expect(e).toBeInstanceOf(ApiNetworkError);
    expect(e.kind).toBe("network");
    expect((e as Error).cause).toBeUndefined();
    expect(everything(e)).not.toContain(KEY);
  });

  it("unregistered key in a path is still masked by the pattern layer", async () => {
    const f: FetchLike = async () => respond(500, {});
    const c = new IndexerClient({ baseUrl: "http://x", fetch: f });
    // a caller that builds the path by hand and forgets to register the secret
    const e = await (c as unknown as { get(p: string): Promise<unknown> }).get(`/tags/${OTHER}`).catch((x: unknown) => x);
    expect(everything(e)).not.toContain(OTHER);
  });

  it("addKeys: the secret in the request body is masked when the server echoes it", async () => {
    const f: FetchLike = async () => respond(400, { error: `bad secret_key ${KEY}` });
    const c = new IndexerClient({ baseUrl: "http://x", fetch: f });
    const e = await c.addKeys({ public_key: "02" + "11".repeat(32), secret_key: KEY }).catch(x => x);
    expect(everything(e)).not.toContain(KEY);
  });

  it("timeout and abort errors carry no key", async () => {
    const hang: FetchLike = (_u, init) => new Promise((_, rej) => init?.signal?.addEventListener("abort", () => rej(new Error(`aborted /tags/${KEY}`))));
    const c = new IndexerClient({ baseUrl: "http://x", fetch: hang, timeoutMs: 20 });
    const e = await c.resources(KEY).catch(x => x);
    expect(e.kind).toBe("timeout");
    expect(everything(e)).not.toContain(KEY);
    const ac = new AbortController();
    const p = new IndexerClient({ baseUrl: "http://x", fetch: hang }).resources(KEY, { signal: ac.signal }).catch(x => x);
    ac.abort();
    const e2 = await p;
    expect(e2.kind).toBe("aborted");
    expect(everything(e2)).not.toContain(KEY);
  });

  it("no console output at all, and the log sink only sees redacted lines", async () => {
    const spies = (["log", "info", "warn", "error", "debug", "trace"] as const).map(m => vi.spyOn(console, m).mockImplementation(() => undefined));
    const lines: string[] = [];
    const ok: FetchLike = async () => respond(200, { resources: [] });
    const bad: FetchLike = async () => respond(404, { error: KEY });
    await new IndexerClient({ baseUrl: "http://x", fetch: ok, log: l => lines.push(l) }).resources(KEY);
    await new IndexerClient({ baseUrl: "http://x", fetch: bad, log: l => lines.push(l) }).resources(KEY).catch(() => undefined);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.join("\n")).not.toContain(KEY);
  });

  it("an error that is thrown to the top level and printed by a test runner stays clean", async () => {
    const f: FetchLike = async () => respond(404, { error: KEY });
    const c = new IndexerClient({ baseUrl: "http://x", fetch: f });
    const e = await c.resources(KEY).catch(x => x);
    const { inspect } = await import("node:util");
    expect(inspect(e, { depth: 10 })).not.toContain(KEY);
  });
});

describe("transfer client errors carry no request body", () => {
  it("a failed transfer does not echo the parameters", async () => {
    const f: FetchLike = async () => respond(500, { error: "boom" });
    const c = new TransferBackendClient({ baseUrl: "http://x", fetch: f });
    const e = await c.transfer("bsc", { resources: [] }).catch(x => x);
    expect(e.status).toBe(500);
    expect(JSON.stringify(e)).not.toContain("resources");
  });
});

describe("Gate 3 red-team regressions (SHB-L03)", () => {
  it("redacts bare hex secrets even when registered with uppercase 0X prefix", () => {
    const out = redactSecrets(`error for key ${KEY} and 0X${KEY}`, [`0X${KEY}`]);
    expect(out).not.toContain(KEY);
    expect(out).toBe("error for key [redacted] and [redacted]");
  });

  it("redacts sensitive ClientOptions headers (Authorization / x-api-key / x-discovery-key) echoed in error bodies and URL-encodes legacy v1 discovery key path", async () => {
    const token = "Bearer super-secret-heliax-token-12345";
    let capturedUrl = "";
    const f: FetchLike = async url => {
      capturedUrl = url;
      return respond(401, { error: `rejected header ${token} and key ${KEY}/../injected` });
    };
    const cV1 = new IndexerClient({ baseUrl: "http://x", fetch: f, apiVersion: "v1", headers: { Authorization: token } });
    const eV1 = await cV1.resources(`${KEY}/../injected`).catch(x => x);
    expect(capturedUrl).toContain("%2F..%2Finjected");
    expect(everything(eV1)).not.toContain("super-secret-heliax-token-12345");
    expect(everything(eV1)).not.toContain(KEY);

    let capturedHeaders: Record<string, string> = {};
    const fV2: FetchLike = async (url, init = {}) => {
      capturedUrl = url;
      capturedHeaders = (init.headers ?? {}) as Record<string, string>;
      return respond(401, { error: `unauthorized x-discovery-key ${KEY} with ${token}` });
    };
    const cV2 = new IndexerClient({ baseUrl: "http://x", fetch: fV2, headers: { Authorization: token } });
    const eV2 = await cV2.resources(KEY).catch(x => x);
    expect(capturedUrl).toBe("http://x/tags");
    expect(capturedHeaders["x-discovery-key"]).toBe(KEY);
    expect(everything(eV2)).not.toContain(KEY);
    expect(everything(eV2)).not.toContain("super-secret-heliax-token-12345");
  });
});
