import { base64 } from "@scure/base";
import {
  ALLOWED_CIPHERTEXT_SIZES,
  MAX_CIPHERTEXT_BYTES,
  constantTimeEqual,
  isValidManifestId,
  sizeTierOfCiphertext,
  verifyManifestUpload,
  verifyUploadHmac,
} from "./auth.js";
import { MemoryKV } from "./memory-kv.js";
import {
  DEFAULT_ACTION_EXECUTED_TOPIC,
  DEFAULT_CONFIRMATION_LAG,
  DEFAULT_PROTOCOL_ADAPTER,
  readNullifierSnapshot,
  syncNullifiersFromRpc,
} from "./nullifiers.js";
import {
  ANONYMITY_CACHE_CONTROL,
  ANONYMITY_REFRESH_INTERVAL_SEC,
  DEFAULT_FORWARDER,
  readCachedAnonymityStats,
  syncForwarderAnonymityStats,
} from "./anonymity.js";
import type { AnonymityStatsSnapshot, FetchFn, KVStore, StoredManifestRecord, SyncReport, WorkerEnv } from "./types.js";

export const HEADER_UPLOAD_PUBKEY = "x-shhongbao-upload-pubkey";
export const HEADER_UPLOAD_SIG = "x-shhongbao-upload-sig";
export const HEADER_UPLOAD_GATE = "x-shhongbao-upload-gate";
export const HEADER_SIZE_TIER = "x-shhongbao-size-tier";

/** Mandatory 30-day default KV expiration TTL for encrypted manifests (SHB-H01). */
export const DEFAULT_MANIFEST_TTL_SECONDS = 30 * 24 * 60 * 60;
export const MIN_MANIFEST_TTL_SECONDS = 60;
export const MAX_MANIFEST_TTL_SECONDS = 90 * 24 * 60 * 60;
/** Short 60-second safe cache TTL on GET /m/:id (SHB-H02; never 1-year immutable on eventually-consistent KV). */
export const MANIFEST_CACHE_CONTROL = "public, max-age=60";
/** Default per-IP write rate limit per 60-second sliding window (SHB-H01). */
export const DEFAULT_RATE_LIMIT_PER_IP_PER_MINUTE = 10;

const manifestKey = (id: string): string => `m:${id}`;

export interface WorkerAppOptions {
  now?: () => number;
  fetchFn?: FetchFn;
}

function resolveCorsOrigin(request: Request, configured: string | undefined): string {
  const allowed = (configured ?? "https://shhongbao.sidecoo.com,https://shhongbao-app.pages.dev")
    .split(",")
    .map(s => s.trim())
    .filter(Boolean);
  const reqOrigin = request.headers.get("origin")?.trim();
  if (reqOrigin && allowed.includes(reqOrigin)) return reqOrigin;
  return allowed[0] ?? "https://shhongbao.sidecoo.com";
}

function baseHeaders(corsOrigin: string): Headers {
  const h = new Headers();
  h.set("access-control-allow-origin", corsOrigin);
  h.set("vary", "Origin");
  h.set("access-control-allow-methods", "GET, PUT, OPTIONS");
  h.set(
    "access-control-allow-headers",
    `content-type, authorization, ${HEADER_UPLOAD_PUBKEY}, ${HEADER_UPLOAD_SIG}, ${HEADER_UPLOAD_GATE}`,
  );
  h.set(
    "access-control-expose-headers",
    `${HEADER_UPLOAD_PUBKEY}, ${HEADER_UPLOAD_SIG}, ${HEADER_SIZE_TIER}, x-shhongbao-source, x-shhongbao-no-logs, x-shhongbao-address-free, retry-after`,
  );
  h.set("x-content-type-options", "nosniff");
  h.set("referrer-policy", "no-referrer");
  h.set("x-shhongbao-no-logs", "true");
  return h;
}

function jsonResponse(status: number, body: unknown, corsOrigin: string, extra?: Record<string, string>): Response {
  const headers = baseHeaders(corsOrigin);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  if (extra) for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return new Response(JSON.stringify(body), { status, headers });
}

async function readBoundedBody(request: Request, maxBytes: number): Promise<Uint8Array | "too-large"> {
  const clHeader = request.headers.get("content-length");
  if (clHeader !== null) {
    const parsed = Number(clHeader);
    if (Number.isFinite(parsed) && parsed > maxBytes) return "too-large";
  }
  const stream = request.body;
  if (!stream) {
    const buf = new Uint8Array(await request.arrayBuffer());
    return buf.byteLength > maxBytes ? "too-large" : buf;
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return "too-large";
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function clientIpOf(request: Request): string {
  const cf = request.headers.get("cf-connecting-ip")?.trim();
  if (cf) return cf;
  const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  if (xff) return xff;
  return "anonymous";
}

function parseBoundedInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

/**
 * Creates a Cloudflare Workers-compatible fetch + scheduled handler.
 * Hardened against SHB-H01, SHB-H02, SHB-H03, SHB-M03, and SHB-L05:
 * - Zero request logging; stores only opaque padded ciphertext + verified upload signature with mandatory KV TTL.
 * - Optional Bearer token / HMAC-SHA256 upload gate + in-isolate per-IP sliding-window rate limiter.
 * - Short 60s Cache-Control on GET /m/:id (never 1-year immutable on eventually-consistent KV).
 * - Per-share `POST /nullifiers/check` disabled (`410 Gone`); clients fetch full snapshot via `GET /nullifiers`.
 * - Cron sync enforces mandatory `ActionExecuted` topic0, 15-block BSC confirmation lag, and fail-closed dual-RPC verification.
 */
export function createWorkerApp(options: WorkerAppOptions = {}) {
  const nowSec = () => (options.now ? options.now() : Math.floor(Date.now() / 1000));
  const ipWriteWindows = new Map<string, number[]>();
  const fallbackKv = new MemoryKV();
  let lastLiveSyncSec = 0;
  let lastSyncNote = "idle";
  let lastAnonymitySyncSec = 0;
  let cachedAnonymityStats: AnonymityStatsSnapshot | null = null;
  let inFlightAnonymitySync: Promise<AnonymityStatsSnapshot> | null = null;

  const resolveKv = (env: WorkerEnv): KVStore => env.SHHONGBAO_KV ?? fallbackKv;

  function checkAndRecordIpRateLimit(ip: string, limitPerMinute: number, now: number): { allowed: boolean; retryAfterSec: number } {
    const windowStart = now - 60;
    const prev = (ipWriteWindows.get(ip) ?? []).filter(ts => ts > windowStart);
    if (prev.length >= limitPerMinute) {
      ipWriteWindows.set(ip, prev);
      const oldest = prev[0] ?? now;
      return { allowed: false, retryAfterSec: Math.max(1, 60 - (now - oldest)) };
    }
    prev.push(now);
    ipWriteWindows.set(ip, prev);
    // Keep map bounded against memory growth under spoofed/distributed IPs.
    if (ipWriteWindows.size > 4096) {
      for (const [k, v] of ipWriteWindows.entries()) {
        if (v.every(ts => ts <= windowStart)) ipWriteWindows.delete(k);
      }
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  async function fetchHandler(request: Request, env: WorkerEnv): Promise<Response> {
    const kv = resolveKv(env);
    const cors = resolveCorsOrigin(request, env.CORS_ORIGIN);
    const chainId = Number(env.CHAIN_ID ?? "56") || 56;
    const protocolAdapter = env.PROTOCOL_ADAPTER ?? DEFAULT_PROTOCOL_ADAPTER;
    const manifestTtl = parseBoundedInt(
      env.MANIFEST_TTL_SECONDS,
      DEFAULT_MANIFEST_TTL_SECONDS,
      MIN_MANIFEST_TTL_SECONDS,
      MAX_MANIFEST_TTL_SECONDS,
    );
    const rateLimitPerMin = parseBoundedInt(
      env.RATE_LIMIT_PER_IP_PER_MINUTE,
      DEFAULT_RATE_LIMIT_PER_IP_PER_MINUTE,
      1,
      1000,
    );

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: baseHeaders(cors) });
    }

    if (method === "GET" && path === "/health") {
      const snap = await readNullifierSnapshot(kv, chainId, protocolAdapter);
      return jsonResponse(200, {
        ok: true,
        version: "4.0.0",
        service: "shhongbao-worker",
        logsRequests: false,
        chainId,
        protocolAdapter,
        allowedCiphertextSizes: ALLOWED_CIPHERTEXT_SIZES,
        manifestTtlSeconds: manifestTtl,
        rateLimitPerIpPerMinute: rateLimitPerMin,
        uploadGateEnabled: Boolean(env.UPLOAD_AUTH_TOKEN || env.UPLOAD_HMAC_SECRET),
        perShareNullifierCheckEnabled: false,
        anonymityStatsEndpoint: "/anonymity-stats",
        nullifierCount: snap.nullifiers.length,
        syncedToBlock: snap.toBlock,
        secondaryRpcVerified: snap.secondaryRpcVerified,
        lastSyncNote,
      }, cors);
    }

    // ---- Encrypted Manifest Store: write-once PUT /m/:id and short-TTL GET /m/:id ----
    if (path.startsWith("/m/")) {
      const rawId = path.slice("/m/".length);
      if (!isValidManifestId(rawId)) {
        return jsonResponse(400, { error: "invalid manifest id (expected 22-char base64url)" }, cors);
      }

      if (method === "PUT") {
        // Optional bearer token gate (checked before reading full body).
        if (env.UPLOAD_AUTH_TOKEN) {
          const authHeader = request.headers.get("authorization") ?? "";
          const provided = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
          if (!provided || !constantTimeEqual(provided, env.UPLOAD_AUTH_TOKEN)) {
            return jsonResponse(401, { error: "unauthorized upload (invalid bearer token)" }, cors);
          }
        }

        const pubKey = request.headers.get(HEADER_UPLOAD_PUBKEY) ?? "";
        const sig = request.headers.get(HEADER_UPLOAD_SIG) ?? "";
        if (!pubKey || !sig) {
          return jsonResponse(401, { error: "missing upload signature headers" }, cors);
        }

        const now = nowSec();
        const rl = checkAndRecordIpRateLimit(clientIpOf(request), rateLimitPerMin, now);
        if (!rl.allowed) {
          return jsonResponse(
            429,
            { error: "rate limit exceeded for manifest uploads; retry later" },
            cors,
            { "retry-after": String(rl.retryAfterSec) },
          );
        }

        const bytes = await readBoundedBody(request, MAX_CIPHERTEXT_BYTES);
        if (bytes === "too-large") {
          return jsonResponse(413, { error: `ciphertext exceeds maximum ${MAX_CIPHERTEXT_BYTES} bytes` }, cors);
        }

        const tier = sizeTierOfCiphertext(bytes.byteLength);
        if (!tier) {
          return jsonResponse(400, {
            error: "ciphertext length must match a padded manifest tier (4124, 16412, or 65564 bytes)",
            gotBytes: bytes.byteLength,
          }, cors);
        }

        // Optional HMAC-SHA256 upload gate bound to (id, ciphertext).
        if (env.UPLOAD_HMAC_SECRET) {
          const providedMac = request.headers.get(HEADER_UPLOAD_GATE) ?? "";
          const gateOk = await verifyUploadHmac(rawId, bytes, env.UPLOAD_HMAC_SECRET, providedMac);
          if (!gateOk) {
            return jsonResponse(401, { error: "unauthorized upload (invalid HMAC upload gate)" }, cors);
          }
        }

        const validSig = await verifyManifestUpload(rawId, bytes, pubKey, sig);
        if (!validSig) {
          return jsonResponse(401, { error: "invalid upload signature" }, cors);
        }

        // Write-once invariant (note: on eventually-consistent KV, clients ALSO verify link-anchored senderPubKeyPin).
        const existing = await kv.get(manifestKey(rawId));
        if (existing !== null) {
          return jsonResponse(409, { error: "manifest already exists (write-once storage)" }, cors);
        }

        const storedAt = now;
        const expiresAt = storedAt + manifestTtl;
        const record: StoredManifestRecord = {
          v: 1,
          id: rawId,
          ciphertextB64: base64.encode(bytes),
          publicKey: pubKey,
          signature: sig,
          sizeTier: tier,
          storedAt,
          expiresAt,
        };
        await kv.put(manifestKey(rawId), JSON.stringify(record), { expirationTtl: manifestTtl });
        return jsonResponse(201, { id: rawId, sizeTier: tier, storedAt, expiresAt, expirationTtl: manifestTtl, writeOnce: true }, cors);
      }

      if (method === "GET") {
        const raw = await kv.get(manifestKey(rawId));
        if (raw === null) {
          return jsonResponse(404, { error: "manifest not found" }, cors);
        }
        let record: StoredManifestRecord;
        try {
          record = JSON.parse(raw) as StoredManifestRecord;
          if (!record || typeof record.ciphertextB64 !== "string" || typeof record.publicKey !== "string" || typeof record.signature !== "string") {
            throw new Error("malformed record");
          }
        } catch {
          return jsonResponse(500, { error: "corrupted manifest storage record" }, cors);
        }
        if (url.searchParams.get("format") === "json") {
          return jsonResponse(200, record, cors, { "cache-control": MANIFEST_CACHE_CONTROL });
        }
        const bytes = base64.decode(record.ciphertextB64);
        const headers = baseHeaders(cors);
        headers.set("content-type", "application/octet-stream");
        headers.set("cache-control", MANIFEST_CACHE_CONTROL);
        headers.set(HEADER_UPLOAD_PUBKEY, record.publicKey);
        headers.set(HEADER_UPLOAD_SIG, record.signature);
        headers.set(HEADER_SIZE_TIER, String(record.sizeTier));
        return new Response(new Uint8Array(bytes), { status: 200, headers });
      }

      return jsonResponse(405, { error: "method not allowed on /m/:id (use PUT or GET)" }, cors);
    }

    // ---- Full Nullifier Set Snapshot (Spec 3.3.3: client compares locally) ----
    if (method === "GET" && path === "/nullifiers") {
      if (!env.SHHONGBAO_KV && env.PRIMARY_RPC_URL && nowSec() - lastLiveSyncSec >= 20) {
        try {
          const rep = await syncNullifiersFromRpc({
            kv,
            primaryRpcUrl: env.PRIMARY_RPC_URL,
            secondaryRpcUrl: env.SECONDARY_RPC_URL,
            protocolAdapter,
            actionExecutedTopic: env.ACTION_EXECUTED_TOPIC ?? DEFAULT_ACTION_EXECUTED_TOPIC,
            chainId,
            confirmationLagBlocks: parseBoundedInt(env.CONFIRMATION_LAG_BLOCKS, DEFAULT_CONFIRMATION_LAG, 1, 256),
            maxDivergenceBlocks: parseBoundedInt(env.MAX_RPC_DIVERGENCE_BLOCKS, 20, 0, 500),
            maxBlockSpan: 1_000,
            fetchFn: options.fetchFn,
            now: nowSec,
          });
          lastSyncNote = rep.reason ? `${rep.status}: ${rep.reason}` : rep.status;
          lastLiveSyncSec = nowSec();
        } catch (err) {
          lastSyncNote = `error: ${err instanceof Error ? err.message : String(err)}`;
        }
      }
      const snap = await readNullifierSnapshot(kv, chainId, protocolAdapter);
      return jsonResponse(200, { ...snap, count: snap.nullifiers.length }, cors, {
        "x-shhongbao-source": "cache-advisory",
      });
    }

    // ---- Address-Free Forwarder k-Anonymity Histogram (v3 A2) ----
    if (method === "GET" && path === "/anonymity-stats") {
      const now = nowSec();
      const forwarder = env.FORWARDER_ADDRESS ?? DEFAULT_FORWARDER;
      if (cachedAnonymityStats && now - lastAnonymitySyncSec < ANONYMITY_REFRESH_INTERVAL_SEC) {
        return jsonResponse(200, cachedAnonymityStats, cors, {
          "cache-control": ANONYMITY_CACHE_CONTROL,
          "x-shhongbao-source": cachedAnonymityStats.source,
          "x-shhongbao-address-free": "true",
        });
      }
      const kvCached = await readCachedAnonymityStats(kv);
      if (kvCached && now - kvCached.updatedAt < ANONYMITY_REFRESH_INTERVAL_SEC) {
        cachedAnonymityStats = kvCached;
        lastAnonymitySyncSec = now;
        return jsonResponse(200, kvCached, cors, {
          "cache-control": ANONYMITY_CACHE_CONTROL,
          "x-shhongbao-source": kvCached.source,
          "x-shhongbao-address-free": "true",
        });
      }
      if (!inFlightAnonymitySync) {
        inFlightAnonymitySync = syncForwarderAnonymityStats({
          kv,
          primaryRpcUrl: env.PRIMARY_RPC_URL,
          secondaryRpcUrl: env.SECONDARY_RPC_URL,
          chainId,
          forwarder,
          confirmationLagBlocks: parseBoundedInt(env.CONFIRMATION_LAG_BLOCKS, DEFAULT_CONFIRMATION_LAG, 1, 256),
          maxDivergenceBlocks: parseBoundedInt(env.MAX_RPC_DIVERGENCE_BLOCKS, 20, 0, 500),
          windowBlocks: 1_000,
          fetchFn: options.fetchFn,
          now: nowSec,
        }).finally(() => {
          inFlightAnonymitySync = null;
        });
      }
      const fresh = await inFlightAnonymitySync;
      if (!fresh.degraded) {
        cachedAnonymityStats = fresh;
        lastAnonymitySyncSec = nowSec();
      }
      return jsonResponse(200, fresh, cors, {
        "cache-control": fresh.degraded ? "no-store" : ANONYMITY_CACHE_CONTROL,
        "x-shhongbao-source": fresh.source,
        "x-shhongbao-address-free": "true",
      });
    }

    // ---- Per-Share Lookup Disabled (SHB-M03: prevents leaking share interest to operator) ----
    if (path === "/nullifiers/check") {
      return jsonResponse(
        410,
        {
          error: "per-share nullifier lookup disabled to preserve privacy; fetch the full snapshot from GET /nullifiers and compare locally",
        },
        cors,
      );
    }

    return jsonResponse(404, { error: "not found" }, cors);
  }

  async function scheduledHandler(_event: unknown, env: WorkerEnv): Promise<SyncReport | undefined> {
    if (!env.PRIMARY_RPC_URL) return undefined;
    return syncNullifiersFromRpc({
      kv: resolveKv(env),
      primaryRpcUrl: env.PRIMARY_RPC_URL,
      secondaryRpcUrl: env.SECONDARY_RPC_URL,
      protocolAdapter: env.PROTOCOL_ADAPTER ?? DEFAULT_PROTOCOL_ADAPTER,
      actionExecutedTopic: env.ACTION_EXECUTED_TOPIC ?? DEFAULT_ACTION_EXECUTED_TOPIC,
      chainId: Number(env.CHAIN_ID ?? "56") || 56,
      confirmationLagBlocks: parseBoundedInt(env.CONFIRMATION_LAG_BLOCKS, DEFAULT_CONFIRMATION_LAG, 1, 256),
      maxDivergenceBlocks: parseBoundedInt(env.MAX_RPC_DIVERGENCE_BLOCKS, 20, 0, 500),
      maxBlockSpan: 1_000,
      ...(env.START_BLOCK ? { startBlock: parseBoundedInt(env.START_BLOCK, 0, 0, Number.MAX_SAFE_INTEGER) } : {}),
      fetchFn: options.fetchFn,
      now: nowSec,
    });
  }

  return { fetch: fetchHandler, scheduled: scheduledHandler };
}
