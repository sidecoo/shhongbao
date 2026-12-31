import type { DurableObjectNamespaceLike, KVStore } from "./types.js";

interface SqlCursorLike {
  toArray(): Record<string, unknown>[];
}

interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike;
}

interface DurableObjectStateLike {
  storage: {
    sql: SqlStorageLike;
  };
}

/**
 * Strongly consistent Cloudflare Workers SQLite Durable Object backing Shhongbao's
 * persistent nullifier cursor, continuous Forwarder transfer histogram, and write-once manifests.
 * Runs on Cloudflare Workers Free Plan (`new_sqlite_classes = ["ShhongbaoStateDO"]`).
 */
export class ShhongbaoStateDO {
  private readonly sql: SqlStorageLike;
  private initialized = false;

  constructor(ctx: DurableObjectStateLike) {
    this.sql = ctx.storage.sql;
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS kv_store (k TEXT PRIMARY KEY NOT NULL, v TEXT NOT NULL, expires_at INTEGER)",
    );
    this.initialized = true;
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const key = url.searchParams.get("k");
    if (!key) return new Response(JSON.stringify({ error: "missing key" }), { status: 400 });

    const now = Math.floor(Date.now() / 1000);

    if (request.method === "GET") {
      const rows = this.sql
        .exec("SELECT v, expires_at FROM kv_store WHERE k = ?", key)
        .toArray();
      const row = rows[0];
      if (!row || typeof row.v !== "string") {
        return new Response(null, { status: 404 });
      }
      if (typeof row.expires_at === "number" && row.expires_at > 0 && row.expires_at <= now) {
        this.sql.exec("DELETE FROM kv_store WHERE k = ?", key);
        return new Response(null, { status: 404 });
      }
      return new Response(row.v, {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }

    if (request.method === "PUT") {
      const value = await request.text();
      const ttlRaw = url.searchParams.get("ttl");
      const ttl = ttlRaw ? Number.parseInt(ttlRaw, 10) : 0;
      const expiresAt = Number.isFinite(ttl) && ttl > 0 ? now + ttl : null;
      const ifNotExists = url.searchParams.get("nx") === "1";
      if (ifNotExists) {
        // Atomic cleanup of expired row + INSERT OR IGNORE for single-writer write-once guarantee
        this.sql.exec("DELETE FROM kv_store WHERE k = ? AND expires_at IS NOT NULL AND expires_at > 0 AND expires_at <= ?", key, now);
        const existing = this.sql.exec("SELECT 1 AS present FROM kv_store WHERE k = ?", key).toArray();
        if (existing.length > 0) {
          return new Response("conflict", { status: 409 });
        }
        this.sql.exec(
          "INSERT OR IGNORE INTO kv_store (k, v, expires_at) VALUES (?, ?, ?)",
          key,
          value,
          expiresAt,
        );
        return new Response("ok", { status: 200 });
      }
      this.sql.exec(
        "INSERT OR REPLACE INTO kv_store (k, v, expires_at) VALUES (?, ?, ?)",
        key,
        value,
        expiresAt,
      );
      return new Response("ok", { status: 200 });
    }

    return new Response("method not allowed", { status: 405 });
  }
}

/** Adapts a single global named ShhongbaoStateDO Durable Object into our standard `KVStore` interface. */
export function createDurableKvAdapter(ns: DurableObjectNamespaceLike, objectName = "shhongbao-bsc-56-v6"): KVStore {
  const getStub = () => ns.get(ns.idFromName(objectName));
  return {
    async get(key: string): Promise<string | null> {
      const res = await getStub().fetch(
        new Request(`https://shhongbao-do.internal/kv?k=${encodeURIComponent(key)}`, { method: "GET" }),
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Durable state GET failed (${res.status})`);
      return res.text();
    },
    async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
      const ttlQuery =
        options?.expirationTtl && Number.isFinite(options.expirationTtl) && options.expirationTtl > 0
          ? `&ttl=${Math.trunc(options.expirationTtl)}`
          : "";
      const res = await getStub().fetch(
        new Request(`https://shhongbao-do.internal/kv?k=${encodeURIComponent(key)}${ttlQuery}`, {
          method: "PUT",
          body: value,
        }),
      );
      if (!res.ok) throw new Error(`Durable state PUT failed (${res.status})`);
    },
  };
}
