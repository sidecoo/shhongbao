/**
 * SIMULATED BACKEND, NOT ANOMAPAY. In-memory stand-in for the transfer backend, the indexer and a chain reader.
 * It checks structure with the real SDK (nullifier derivation, nullifier-key commitment, per-token balance), but it
 * does NOT verify authorisation signatures, proofs or Merkle paths, and its wire format and status flow are guesses
 * (see @anomapay/api serialize.ts). Nothing here proves anything about the real service.
 *
 * The SDK must be initialised (initSdkNode) before use.
 */
import { NullifierKey, Resource, type EncodedResource, type Parameters } from "@anomaorg/anoma-app-sdk";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { base64 } from "@scure/base";
import { deserializeParameters, type FetchLike, type TransferStatus } from "@anomapay/api";

export type FaultKind = "loseResponse" | "timeout" | "serverError";
export type FaultRoute = "transfer" | "result" | "estimateFee" | "indexer";

export interface MockOptions {
  chainId?: number;
  contractAddress?: string;
  /** Fixed fee numbers (decimal strings, smallest token unit). */
  fee?: { baseFee: string; percentageFee: string; resourceFee: string };
  /** true (default): each result read reports the current status, then moves the request one stage on. */
  advanceOnRead?: boolean;
  /** Blocks mined automatically after each committed tx (defaults to 15 to simulate BSC finality; set 1 to test pending confirmations). */
  confirmationsOnCommit?: number;
  now?: () => number;
}

interface Request {
  id: string;
  status: TransferStatus;
  params: Parameters | undefined;
  nullifiers: string[];
  commitments: string[];
  /** Commitments of the non-ephemeral resources this action consumes (to mark them spent). */
  consumedCommitments: string[];
  error: string | undefined;
  txHash: string | undefined;
}

interface ChainTx { txHash: string; block: number; nullifiers: string[]; commitments: string[] }
interface StoredResource { discoveryKey: string; commitment: string; txHash: string; blob: string; id: string }
interface Fault { route: FaultRoute; kind: FaultKind; times: number }

class HttpFail extends Error {
  constructor(readonly status: number, readonly body: unknown) { super(`HTTP ${status}`); }
}

const norm = (h: string): string => (h.startsWith("0x") ? h.slice(2) : h).toLowerCase();
const hexOf = (b: Uint8Array): string => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
/**
 * Public keys arrive as hex (indexer add_key) or as the SDK's witness string: base64 of a JSON string holding the hex
 * (`PublicKey.toBase64()`, observed in 2.0.1). Both map to lowercase compressed-key hex.
 */
export function keyId(s: string): string {
  const t = norm(s);
  if (t.length % 2 === 0 && /^[0-9a-f]+$/.test(t)) return t;
  const bytes = base64.decode(s);
  const text = new TextDecoder().decode(bytes).replace(/^"|"$/g, "").toLowerCase();
  return /^[0-9a-f]+$/.test(text) ? text : hexOf(bytes);
}
const NEXT: Record<string, TransferStatus> = { Queued: "Proving", Proving: "Proven", Proven: "completed" };

export class MockBackend {
  readonly chainId: number;
  readonly contractAddress: string;
  private readonly feeCfg: { baseFee: string; percentageFee: string; resourceFee: string };
  private advanceOnRead: boolean;
  private confirmationsOnCommit: number;
  private readonly now: () => number;

  private readonly commitments = new Set<string>();
  private readonly nullifiers = new Map<string, { txHash: string; timestamp: number }>();
  private readonly txs = new Map<string, ChainTx>();
  /** Every non-ephemeral resource ever committed: amount, token label, spent flag (for supply checks in tests). */
  private readonly info = new Map<string, { quantity: bigint; labelRef: string; spent: boolean }>();
  private readonly stored: StoredResource[] = [];
  private readonly keys = new Map<string, string>(); // secret hex -> public hex
  private readonly requests = new Map<string, Request>();
  private readonly faults: Fault[] = [];
  private counter = 0;
  private block = 1000;
  /** Every request path seen, for tests that assert on what went over the wire. */
  readonly seenPaths: string[] = [];
  /** Count of accepted (queued) transfers. */
  acceptedTransfers = 0;

  constructor(o: MockOptions = {}) {
    this.chainId = o.chainId ?? 56;
    this.contractAddress = o.contractAddress ?? "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b";
    this.feeCfg = o.fee ?? { baseFee: "0", percentageFee: "0", resourceFee: "0" };
    this.advanceOnRead = o.advanceOnRead ?? true;
    this.confirmationsOnCommit = o.confirmationsOnCommit ?? 15;
    this.now = o.now ?? (() => Date.now());
  }

  /** The `fetch` the api clients take: `new TransferBackendClient({ baseUrl: "http://mock", fetch: mock.fetch })`. */
  readonly fetch: FetchLike = (input, init) => this.handle(input, init);

  setAdvanceOnRead(v: boolean): void { this.advanceOnRead = v; }
  setConfirmationsOnCommit(n: number): void { this.confirmationsOnCommit = Math.max(1, Math.floor(n)); }
  latestBlock(): number { return this.block; }
  mineBlocks(count = 1): number { this.block += Math.max(0, Math.floor(count)); return this.block; }
  allNullifiers(): string[] { return [...this.nullifiers.keys()]; }
  allTxs(): { txHash: string; block: number; nullifiers: string[]; commitments: string[] }[] {
    return [...this.txs.values()].map(t => ({ ...t, nullifiers: [...t.nullifiers], commitments: [...t.commitments] }));
  }

  injectFault(route: FaultRoute, kind: FaultKind, times = 1): void { this.faults.push({ route, kind, times }); }
  clearFaults(): void { this.faults.length = 0; }

  // ---- simulated chain / indexer state (the "ActionExecuted" view) ----

  /** Put resources on chain without a transaction (simulates an earlier deposit). `discoveryPublicKey` indexes them. */
  seed(resources: EncodedResource[], discoveryPublicKey?: string): void {
    const txHash = this.mkHash(`seed-${this.counter++}`);
    const commitments: string[] = [];
    for (const r of resources) {
      const c = norm(Resource.decode(r).commitment().toHex());
      this.commitments.add(c);
      commitments.push(c);
      if (!r.isEphemeral) this.info.set(c, { quantity: r.quantity, labelRef: r.labelRef, spent: false });
      if (discoveryPublicKey) this.store(r, c, txHash, keyId(discoveryPublicKey));
    }
    this.txs.set(txHash, { txHash, block: ++this.block, nullifiers: [], commitments });
  }

  hasNullifier(n: string): boolean { return this.nullifiers.has(norm(n)); }
  hasCommitment(c: string): boolean { return this.commitments.has(norm(c)); }
  nullifierCount(): number { return this.nullifiers.size; }
  /** Sum of unspent non-ephemeral resources (all tokens, or one `labelRef`). Total supply must never change by a transfer. */
  liveSupply(labelRef?: string): bigint {
    let t = 0n;
    for (const v of this.info.values()) if (!v.spent && (labelRef === undefined || v.labelRef === labelRef)) t += v.quantity;
    return t;
  }
  commitmentCount(): number { return this.commitments.size; }

  /** Simulated `ActionExecuted` log of a settled transaction (a real client reads this from a BSC RPC). */
  actionExecuted(txHash: string): { nullifiers: string[]; commitments: string[]; block: number } | undefined {
    const t = this.txs.get(norm(txHash));
    return t ? { nullifiers: [...t.nullifiers], commitments: [...t.commitments], block: t.block } : undefined;
  }

  requestStatus(id: string): TransferStatus | undefined { return this.requests.get(id)?.status; }

  /** Advance one request by one stage (no-op when terminal). */
  step(id: string): TransferStatus {
    const r = this.requests.get(id);
    if (!r) throw new Error("unknown request");
    const next = NEXT[r.status];
    if (next === undefined) return r.status;
    r.status = next;
    if (next === "completed") this.commit(r);
    return r.status;
  }

  /** Advance one request to a terminal status. */
  finish(id: string): TransferStatus {
    for (let i = 0; i < 5; i++) this.step(id);
    return this.requests.get(id)?.status as TransferStatus;
  }

  /** Advance every non-terminal request one stage, in submission order. */
  tick(): void {
    for (const id of [...this.requests.keys()]) this.step(id);
  }

  // ---- internals ----

  private mkHash(seed: string): string {
    return norm(bytesToHex(sha256(new TextEncoder().encode(`mock-tx/${seed}`))));
  }

  private store(r: EncodedResource, commitment: string, txHash: string, discoveryKey: string): void {
    const wire = { ...r, quantity: r.quantity.toString(10) };
    this.stored.push({ discoveryKey, commitment, txHash, id: `${this.chainId}_${commitment}`, blob: hexOf(new TextEncoder().encode(JSON.stringify({ simulated: true, resource: wire }))) });
  }

  private commit(r: Request): void {
    if (!r.params) return;
    const clash = r.nullifiers.find(n => this.nullifiers.has(n));
    if (clash !== undefined) { r.status = "Failed"; r.error = "nullifier already used"; return; }
    const dup = r.commitments.find(c => this.commitments.has(c));
    if (dup !== undefined) { r.status = "Failed"; r.error = "commitment already exists"; return; }
    const txHash = this.mkHash(`req-${r.id}`);
    const ts = Math.floor(this.now() / 1000);
    r.nullifiers.forEach(n => this.nullifiers.set(n, { txHash, timestamp: ts }));
    r.commitments.forEach(c => this.commitments.add(c));
    r.consumedCommitments.forEach(c => { const i = this.info.get(c); if (i) i.spent = true; });
    for (const entry of r.params.resources) {
      if (!("created" in entry)) continue;
      const enc = entry.created.resource;
      const c = norm(Resource.decode(enc).commitment().toHex());
      if (!enc.isEphemeral) this.info.set(c, { quantity: enc.quantity, labelRef: enc.labelRef, spent: false });
      const w = entry.created.witnessData.TokenTransferPersistent;
      if (w?.receiverDiscoveryPublicKey) this.store(enc, c, txHash, keyId(w.receiverDiscoveryPublicKey));
    }
    const txBlock = ++this.block;
    this.txs.set(txHash, { txHash, block: txBlock, nullifiers: r.nullifiers, commitments: r.commitments });
    if (this.confirmationsOnCommit > 1) this.block += this.confirmationsOnCommit - 1;
    r.txHash = txHash;
  }

  /** Structural checks with the real SDK. Throws HttpFail(422) when the action is malformed. */
  private inspect(params: Parameters): { nullifiers: string[]; commitments: string[]; consumedCommitments: string[] } {
    const bad = (msg: string): never => { throw new HttpFail(422, { error: msg }); };
    const nullifiers: string[] = [];
    const commitments: string[] = [];
    const consumedCommitments: string[] = [];
    const balance = new Map<string, bigint>();
    let consumed = 0;
    let created = 0;
    for (const entry of params.resources) {
      if ("consumed" in entry) {
        consumed++;
        const c = entry.consumed;
        let res: Resource;
        let nk: NullifierKey;
        try { res = Resource.decode(c.resource); nk = NullifierKey.fromBase64(c.nullifierKey); } catch { return bad("consumed resource or nullifier key does not decode"); }
        const commit = norm(res.commitment().toHex());
        if (norm(nk.commit().inner().toHex()) !== hexOf(base64.decode(c.resource.nkCommitment))) bad("nullifier key does not match the resource's nullifier key commitment");
        const n = norm(res.nullifier(nk).toHex());
        if (nullifiers.includes(n)) bad("duplicate nullifier in one action");
        nullifiers.push(n);
        if (!c.resource.isEphemeral) consumedCommitments.push(commit);
        if (!c.resource.isEphemeral && !this.commitments.has(commit)) bad("consumed resource is not in the commitment set");
        const k = c.resource.labelRef;
        balance.set(k, (balance.get(k) ?? 0n) + c.resource.quantity);
      } else {
        created++;
        const r = entry.created.resource;
        let res: Resource;
        try { res = Resource.decode(r); } catch { return bad("created resource does not decode"); }
        const commit = norm(res.commitment().toHex());
        if (commitments.includes(commit)) bad("duplicate commitment in one action");
        commitments.push(commit);
        const k = r.labelRef;
        balance.set(k, (balance.get(k) ?? 0n) - r.quantity);
      }
    }
    if (consumed === 0 || created === 0) bad("action needs at least one consumed and one created resource");
    for (const v of balance.values()) if (v !== 0n) bad("per-token consumed and created amounts differ");
    return { nullifiers, commitments, consumedCommitments };
  }

  private takeFault(route: FaultRoute): FaultKind | undefined {
    const f = this.faults.find(x => x.route === route && x.times > 0);
    if (!f) return undefined;
    f.times--;
    return f.kind;
  }

  private async handle(input: string, init: RequestInit = {}): Promise<Response> {
    const url = new URL(input);
    const path = url.pathname;
    this.seenPaths.push(path);
    const method = (init.method ?? "GET").toUpperCase();
    const body = typeof init.body === "string" && init.body.length > 0 ? (JSON.parse(init.body) as unknown) : undefined;
    const route = this.routeOf(method, path);
    const fault = route ? this.takeFault(route) : undefined;
    const json = (status: number, v: unknown): Response =>
      new Response(JSON.stringify(v), { status, statusText: status === 200 ? "OK" : status === 401 ? "Unauthorized" : status === 404 ? "Not Found" : status === 422 ? "Unprocessable Entity" : "Error", headers: { "content-type": "application/json" } });
    try {
      if (fault === "serverError") return json(500, { error: "simulated server error" });
      const out = this.dispatch(method, path, body, init.headers);
      if (fault === "loseResponse") throw new TypeError("fetch failed (simulated connection reset)");
      if (fault === "timeout") await new Promise<void>((_, rej) => {
        const sig = init.signal;
        if (sig?.aborted) rej(new DOMException("Aborted", "AbortError"));
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")), { once: true });
      });
      return json(200, out);
    } catch (e) {
      if (e instanceof HttpFail) return json(e.status, e.body);
      throw e;
    }
  }

  private routeOf(method: string, path: string): FaultRoute | undefined {
    if (method === "POST" && /^\/api\/v1\/transactions\/[^/]+\/estimate-fee$/.test(path)) return "estimateFee";
    if (method === "POST" && /^\/api\/v1\/transactions\/[^/]+$/.test(path)) return "transfer";
    if (method === "GET" && /^\/api\/v1\/transactions\/[^/]+$/.test(path)) return "result";
    if (path === "/add_key" || path === "/tags" || path.startsWith("/tags/") || path === "/nullifying-transactions") return "indexer";
    return undefined;
  }

  private headerValue(headers: HeadersInit | undefined, name: string): string | undefined {
    if (!headers) return undefined;
    const lower = name.toLowerCase();
    if (headers instanceof Headers) return headers.get(name) ?? undefined;
    if (Array.isArray(headers)) {
      const hit = headers.find(([k]) => k.toLowerCase() === lower);
      return hit?.[1];
    }
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === lower) return v;
    }
    return undefined;
  }

  private dispatch(method: string, path: string, body: unknown, headers?: HeadersInit): unknown {
    if (method === "GET" && path === "/api/v1/configuration/all") return { configurations: [this.configuration()] };
    if (method === "POST" && /^\/api\/v1\/transactions\/[^/]+\/estimate-fee$/.test(path)) return this.estimateFee(body);
    if (method === "POST" && /^\/api\/v1\/transactions\/[^/]+$/.test(path)) return this.accept(body);
    const m = /^\/api\/v1\/transactions\/([^/]+)$/.exec(path);
    if (method === "GET" && m) return this.result(decodeURIComponent(m[1] as string));
    if (method === "GET" && path === "/health") return { status: "ok", version: "mock", indexed_contracts: [{ chain_id: this.chainId, contract_address: this.contractAddress, last_block: this.block }] };
    if (method === "POST" && path === "/add_key") return this.addKey(body);
    if (method === "GET" && path === "/tags") {
      const secret = this.headerValue(headers, "x-discovery-key");
      if (!secret) throw new HttpFail(401, { error: "missing x-discovery-key header" });
      return this.tags(secret, 401);
    }
    if (method === "GET" && path.startsWith("/tags/")) return this.tags(decodeURIComponent(path.slice("/tags/".length)), 404);
    if (method === "POST" && path === "/nullifying-transactions") return this.nullifying(body);
    throw new HttpFail(404, { error: "no such route" });
  }

  private configuration(): unknown {
    return {
      chain: "bsc", chainId: this.chainId, enabled: true, testnet: false, protocolAdapterAddress: this.contractAddress,
      percentageFee: Number(this.feeCfg.percentageFee), baseFee: Number(this.feeCfg.baseFee), resourceFee: Number(this.feeCfg.resourceFee), simulated: true, tokens: [],
    };
  }

  private estimateFee(body: unknown): unknown {
    const tx = (body as { transaction?: unknown } | undefined)?.transaction;
    try { this.inspect(deserializeParameters(tx)); } catch (e) { throw e instanceof HttpFail ? e : new HttpFail(400, { error: "malformed transaction" }); }
    return { ...this.feeCfg, token: { name: "Simulated token", symbol: "SIM", decimals: 18 } };
  }

  private accept(body: unknown): unknown {
    let params: Parameters;
    try { params = deserializeParameters(body); } catch { throw new HttpFail(400, { error: "malformed Parameters body" }); }
    const { nullifiers, commitments, consumedCommitments } = this.inspect(params);
    const id = `00000000-0000-4000-8000-${String(++this.counter).padStart(12, "0")}`;
    const used = nullifiers.find(n => this.nullifiers.has(n));
    this.requests.set(id, { id, status: used === undefined ? "Queued" : "Failed", params, nullifiers, commitments, consumedCommitments, error: used === undefined ? undefined : "nullifier already used", txHash: undefined });
    this.acceptedTransfers++;
    return { requestId: id };
  }

  private result(id: string): unknown {
    const r = this.requests.get(id);
    if (!r) throw new HttpFail(404, { error: "unknown request id" });
    const out = { requestId: id, status: r.status, transactionHash: r.txHash ? `0x${r.txHash}` : null, error: r.error ?? null };
    if (this.advanceOnRead) this.step(id);
    return out;
  }

  private addKey(body: unknown): unknown {
    const b = body as { public_key?: string; secret_key?: string } | undefined;
    if (!b?.public_key || !b.secret_key) throw new HttpFail(400, { error: "public_key and secret_key required" });
    this.keys.set(keyId(b.secret_key), keyId(b.public_key));
    return { status: "ok" };
  }

  private tags(secret: string, missingStatus = 404): unknown {
    const pub = this.keys.get(keyId(secret));
    // The error echoes the key on purpose: clients must mask it.
    if (pub === undefined) throw new HttpFail(missingStatus, { error: `key ${secret} is not registered` });
    const mine = this.stored.filter(s => s.discoveryKey === pub);
    return { resources: [{ chain: this.chainId, contract: this.contractAddress.toUpperCase().replace(/^0X/, ""), resources: mine.map(s => ({ resource_payload: { blob: s.blob, id: s.id }, transaction_hash: s.txHash.toUpperCase() })) }] };
  }

  private nullifying(body: unknown): unknown {
    const list = (body as { nullifiers?: unknown } | undefined)?.nullifiers;
    if (!Array.isArray(list) || list.some(x => typeof x !== "string")) throw new HttpFail(400, { error: "nullifiers must be a string array" });
    const hits = (list as string[]).flatMap(n => {
      const v = this.nullifiers.get(norm(n));
      return v ? [{ timestamp: v.timestamp, tag: norm(n), transaction_hash: `0x${v.txHash}` }] : [];
    });
    return hits.length === 0 ? [] : [{ chain_id: this.chainId, contract_address: this.contractAddress, nullifiers: hits }];
  }
}

/** Decode the simulated resource blob returned by the mock indexer. */
export function decodeSimulatedBlob(blobHex: string): EncodedResource {
  const bytes = Uint8Array.from(blobHex.match(/../g) ?? [], h => parseInt(h, 16));
  const o = JSON.parse(new TextDecoder().decode(bytes)) as { resource: Omit<EncodedResource, "quantity"> & { quantity: string } };
  return { ...o.resource, quantity: BigInt(o.resource.quantity) };
}
