import { redactJson, redactPath, redactSecrets } from "./redact.js";

export type Json = string | number | boolean | null | { [k: string]: Json } | Json[];

/** Non-2xx response. `message`, `json` and `path` are already redacted. */
export class ApiResponseError extends Error {
  readonly status: number;
  readonly json: unknown;
  readonly method: string;
  readonly path: string;
  constructor(method: string, path: string, status: number, statusText: string, json: unknown, secrets: readonly string[]) {
    const safePath = redactPath(path, secrets);
    super(`${method} ${safePath} failed: ${status} ${redactSecrets(statusText, secrets)}`.trim());
    this.name = "ApiResponseError";
    this.status = status;
    this.method = method;
    this.path = safePath;
    this.json = redactJson(json, secrets);
  }
}

/** Network failure, timeout or abort. Never carries the original error as `cause` (its text may hold the URL). */
export class ApiNetworkError extends Error {
  readonly kind: "network" | "timeout" | "aborted";
  readonly method: string;
  readonly path: string;
  constructor(kind: "network" | "timeout" | "aborted", method: string, path: string, detail: string, secrets: readonly string[]) {
    const safePath = redactPath(path, secrets);
    super(`${method} ${safePath} ${kind}${detail ? `: ${redactPath(redactSecrets(detail, secrets), secrets)}` : ""}`);
    this.name = "ApiNetworkError";
    this.kind = kind;
    this.method = method;
    this.path = safePath;
  }
}

/** The response arrived but was not what the client expects (bad JSON, wrong shape). */
export class ApiProtocolError extends Error {
  constructor(message: string, secrets: readonly string[]) {
    super(redactPath(redactSecrets(message, secrets), secrets));
    this.name = "ApiProtocolError";
  }
}

export const isUnknownOutcome = (e: unknown): boolean =>
  e instanceof ApiNetworkError || (e instanceof ApiResponseError && e.status >= 500);
