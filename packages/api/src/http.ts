import { ApiNetworkError, ApiProtocolError, ApiResponseError } from "./errors.js";
import { redactPath } from "./redact.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ClientOptions {
  /** Base URL without trailing slash handling needed (one is stripped). */
  baseUrl: string;
  /** Extra headers on every request. Credentials go here later; nothing is hard-coded. */
  headers?: Record<string, string>;
  /** Defaults to globalThis.fetch. Tests and the mock backend inject their own. */
  fetch?: FetchLike;
  /** Per-request timeout in ms. Default 30000. */
  timeoutMs?: number;
  /** Optional sink for request logs. Receives only redacted lines; the client never writes to console by itself. */
  log?: (line: string) => void;
}

export interface RequestOptions {
  signal?: AbortSignal;
  /** Secrets that appear in this request's path or body; masked in every error and log line. */
  secrets?: readonly string[];
  headers?: Record<string, string>;
}

/** JSON replacer: bigint -> decimal string. */
export const bigintReplacer = (_k: string, v: unknown): unknown => (typeof v === "bigint" ? v.toString(10) : v);

export class HttpClient {
  protected readonly baseUrl: string;
  private readonly headers: Record<string, string>;
  private readonly fetchImpl: FetchLike;
  private readonly timeoutMs: number;
  private readonly logSink: ((line: string) => void) | undefined;

  constructor(o: ClientOptions) {
    this.baseUrl = o.baseUrl.replace(/\/+$/, "");
    this.headers = { ...(o.headers ?? {}) };
    this.fetchImpl = o.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.timeoutMs = o.timeoutMs ?? 30_000;
    this.logSink = o.log;
  }

  protected get<T>(path: string, o: RequestOptions = {}): Promise<T> {
    return this.request<T>("GET", path, undefined, o);
  }

  protected post<T>(path: string, body: unknown, o: RequestOptions = {}): Promise<T> {
    return this.request<T>("POST", path, body, o);
  }

  private async request<T>(method: string, path: string, body: unknown, o: RequestOptions): Promise<T> {
    const mergedHeaders = { ...(body === undefined ? {} : { "content-type": "application/json" }), ...this.headers, ...(o.headers ?? {}) };
    const headerSecrets = Object.entries(mergedHeaders)
      .filter(([k]) => /^(authorization|x-api-key|x-auth-token|x-discovery-key|cookie)$/i.test(k))
      .map(([, v]) => v)
      .filter(v => v.length >= 8);
    const secrets = [...(o.secrets ?? []), ...headerSecrets];
    const url = `${this.baseUrl}${path}`;
    const ac = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ac.abort(); }, this.timeoutMs);
    const onAbort = (): void => ac.abort();
    if (o.signal) {
      if (o.signal.aborted) ac.abort();
      else o.signal.addEventListener("abort", onAbort, { once: true });
    }
    this.logSink?.(`${method} ${redactPath(path, secrets)}`);
    try {
      const init: RequestInit = {
        method,
        headers: mergedHeaders,
        signal: ac.signal,
        ...(body === undefined ? {} : { body: JSON.stringify(body, bigintReplacer) }),
      };
      let res: Response;
      try {
        res = await this.fetchImpl(url, init);
      } catch (e) {
        const kind = timedOut ? "timeout" : ac.signal.aborted ? "aborted" : "network";
        throw new ApiNetworkError(kind, method, path, kind === "network" ? (e instanceof Error ? e.message : String(e)) : "", secrets);
      }
      const text = await res.text().catch(() => "");
      let json: unknown;
      if (text.length > 0) {
        try { json = JSON.parse(text); } catch { json = text; }
      }
      if (!res.ok) throw new ApiResponseError(method, path, res.status, res.statusText, json ?? {}, secrets);
      this.logSink?.(`${method} ${redactPath(path, secrets)} -> ${res.status}`);
      if (json === undefined) throw new ApiProtocolError(`${method} ${path} returned an empty body`, secrets);
      return json as T;
    } finally {
      clearTimeout(timer);
      o.signal?.removeEventListener("abort", onAbort);
    }
  }
}
