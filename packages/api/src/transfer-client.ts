import type { FeeRequest, Parameters } from "@anomaorg/anoma-app-sdk";
import { HttpClient, type RequestOptions } from "./http.js";
import { ApiPaths } from "./paths.js";
import { serializeParameters } from "./serialize.js";
import {
  isTerminal, normalizeStatus,
  type ConfigurationResponse, type FeeEstimate, type SendTransactionResponse, type TransactionResultResponse, type TransferStatus,
} from "./types.js";
import { ApiProtocolError } from "./errors.js";

export interface WaitOptions {
  intervalMs?: number;
  /** Total time to wait before giving up with a "timeout" result (the transfer itself is NOT cancelled). */
  timeoutMs?: number;
  signal?: AbortSignal;
  onStatus?: (s: TransferStatus, raw: TransactionResultResponse) => void;
}

export type WaitOutcome =
  | { state: "completed"; result: TransactionResultResponse }
  | { state: "failed"; result: TransactionResultResponse }
  | { state: "timeout"; last: TransactionResultResponse | undefined };

const sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("Aborted", "AbortError"));
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => { clearTimeout(t); reject(new DOMException("Aborted", "AbortError")); }, { once: true });
  });

export class TransferBackendClient extends HttpClient {
  configuration(o?: RequestOptions): Promise<ConfigurationResponse> {
    return this.get(ApiPaths.configuration(), o);
  }

  estimateFee(network: string, req: FeeRequest, o?: RequestOptions): Promise<FeeEstimate> {
    return this.post(ApiPaths.estimateFee(network), { ...req, transaction: serializeParameters(req.transaction) }, o);
  }

  /** Submit. A thrown ApiNetworkError (or 5xx) means the outcome is UNKNOWN: do not resend before checking chain state. */
  transfer(network: string, params: Parameters, o?: RequestOptions): Promise<SendTransactionResponse> {
    return this.post(ApiPaths.sendTransaction(network), serializeParameters(params), o);
  }

  transactionResult(requestId: string, o?: RequestOptions): Promise<TransactionResultResponse> {
    return this.get(ApiPaths.transactionResult(requestId), o);
  }

  /** One poll of the result endpoint, status normalised. Throws ApiProtocolError on a status name it does not know. */
  async transactionStatus(requestId: string, o?: RequestOptions): Promise<{ status: TransferStatus; result: TransactionResultResponse }> {
    const result = await this.transactionResult(requestId, o);
    const status = normalizeStatus(result.status);
    if (status === undefined) throw new ApiProtocolError(`unknown transaction status "${result.status}"`, []);
    return { status, result };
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
}
