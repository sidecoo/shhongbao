import type { FeeRequest, Parameters } from "@anomaorg/anoma-app-sdk";
import { HttpClient, type ClientOptions, type RequestOptions } from "./http.js";
import { pathsForVersion, type ApiVersion } from "./paths.js";
import { serializeParameters } from "./serialize.js";
import {
  isTerminal, normalizeStatus, readLiveResult,
  type ConfigurationResponse, type FeeEstimate, type LiveTransactionResult, type SendTransactionResponse, type TransactionResultResponse, type TransferStatus,
} from "./types.js";
import { ApiProtocolError } from "./errors.js";

export interface TransferBackendClientOptions extends ClientOptions {
  apiVersion?: ApiVersion;
}

export interface WaitOptions {
  intervalMs?: number;
  /** Total time to wait before giving up with a "timeout" result (the transfer itself is NOT cancelled). */
  timeoutMs?: number;
  signal?: AbortSignal;
  onStatus?: (s: TransferStatus, raw: TransactionResultResponse) => void;
}

export interface WaitLiveOptions {
  intervalMs?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  onStatus?: (status: string, raw: TransactionResultResponse) => void;
}

export type WaitOutcome =
  | { state: "completed"; result: TransactionResultResponse }
  | { state: "failed"; result: TransactionResultResponse }
  | { state: "timeout"; last: TransactionResultResponse | undefined };

export type WaitLiveOutcome =
  | { state: "completed"; txHash: string | null; result: TransactionResultResponse }
  | { state: "failed"; error: string; result: TransactionResultResponse }
  | { state: "timeout"; last: TransactionResultResponse | undefined };

const sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("Aborted", "AbortError"));
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => { clearTimeout(t); reject(new DOMException("Aborted", "AbortError")); }, { once: true });
  });

export class TransferBackendClient extends HttpClient {
  private readonly paths: ReturnType<typeof pathsForVersion>;

  constructor(opts: TransferBackendClientOptions) {
    super(opts);
    this.paths = pathsForVersion(opts.apiVersion ?? "v1");
  }

  configuration(o?: RequestOptions): Promise<ConfigurationResponse> {
    return this.get(this.paths.configuration(), o);
  }

  estimateFee(network: string, req: FeeRequest, o?: RequestOptions): Promise<FeeEstimate> {
    return this.post(this.paths.estimateFee(network), { ...req, transaction: serializeParameters(req.transaction) }, o);
  }

  /** Submit. A thrown ApiNetworkError (or 5xx) means the outcome is UNKNOWN: do not resend before checking chain state. */
  transfer(network: string, params: Parameters, o?: RequestOptions): Promise<SendTransactionResponse> {
    return this.post(this.paths.sendTransaction(network), serializeParameters(params), o);
  }

  transactionResult(requestId: string, o?: RequestOptions): Promise<TransactionResultResponse> {
    return this.get(this.paths.transactionResult(requestId), o);
  }

  /** One poll of the result endpoint, status normalised. Throws ApiProtocolError on a status name it does not know. */
  async transactionStatus(requestId: string, o?: RequestOptions): Promise<{ status: TransferStatus; result: TransactionResultResponse }> {
    const result = await this.transactionResult(requestId, o);
    const status = normalizeStatus(result.status);
    if (status === undefined) throw new ApiProtocolError(`unknown transaction status "${result.status}"`, []);
    return { status, result };
  }

  /** Live v2 status poll: never treats unknown/retry intermediate statuses as terminal failure. */
  async transactionLiveStatus(requestId: string, o?: RequestOptions): Promise<{ parsed: LiveTransactionResult; result: TransactionResultResponse }> {
    const result = await this.transactionResult(requestId, o);
    return { parsed: readLiveResult(result), result };
  }

  /**
   * Poll until a terminal status or timeout. Polling errors (network, 5xx) are swallowed and retried until the deadline:
   * an unreachable status endpoint says nothing about the transfer. Returns "timeout" instead of throwing.
   */
  async waitForCompletion(requestId: string, w: WaitOptions = {}): Promise<WaitOutcome> {
    const interval = w.intervalMs ?? 1000;
    const deadline = Date.now() + (w.timeoutMs ?? 120_000);
    let last: TransactionResultResponse | undefined;
    for (;;) {
      try {
        const { status, result } = await this.transactionStatus(requestId, w.signal ? { signal: w.signal } : {});
        last = result;
        w.onStatus?.(status, result);
        if (status === "completed") return { state: "completed", result };
        if (status === "Failed") return { state: "failed", result };
        if (isTerminal(status)) return { state: "failed", result };
      } catch (e) {
        if (w.signal?.aborted) throw e;
      }
      if (Date.now() >= deadline) return { state: "timeout", last };
      await sleep(interval, w.signal);
    }
  }

  /** Live v2 polling loop: treats only `completed` and `failed` as terminal. */
  async waitForLiveCompletion(requestId: string, w: WaitLiveOptions = {}): Promise<WaitLiveOutcome> {
    const interval = w.intervalMs ?? 3000;
    const deadline = Date.now() + (w.timeoutMs ?? 300_000);
    let last: TransactionResultResponse | undefined;
    for (;;) {
      try {
        const { parsed, result } = await this.transactionLiveStatus(requestId, w.signal ? { signal: w.signal } : {});
        last = result;
        if (parsed.state === "completed") {
          w.onStatus?.("completed", result);
          return { state: "completed", txHash: parsed.txHash, result };
        }
        if (parsed.state === "failed") {
          w.onStatus?.("failed", result);
          return { state: "failed", error: parsed.error, result };
        }
        w.onStatus?.(parsed.status, result);
      } catch (e) {
        if (w.signal?.aborted) throw e;
      }
      if (Date.now() >= deadline) return { state: "timeout", last };
      await sleep(interval, w.signal);
    }
  }
}
