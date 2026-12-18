/**
 * Secret masking for anything that can leave this package: error messages, error payloads, log lines.
 * The indexer puts the discovery PRIVATE key in the URL path (`/tags/<key>`, `/sync-status/<key>`), so a naive
 * "GET <url> failed" message would leak it. Two layers:
 *  1. exact: every secret a call was made with is replaced wherever it appears;
 *  2. pattern: any 64-hex path segment is masked, in case a secret was not registered.
 */
export const MASK = "[redacted]";

const HEX_SEGMENT = /(?<=\/)(?:0x)?[0-9a-fA-F]{64}(?=$|[/?#])/g;

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Replace exact secrets (with and without 0x, any case) in a string. Secrets shorter than 8 chars are ignored. */
export function redactSecrets(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const s of secrets) {
    if (s.length < 8) continue;
    const bare = s.replace(/^0x/i, "");
    out = out.replace(new RegExp(`(?:0x)?${escapeRe(bare)}`, "gi"), MASK);
  }
  return out;
}

/** Mask secrets plus any 64-hex path segment. Use for URLs and paths. */
export const redactPath = (path: string, secrets: readonly string[]): string =>
  redactSecrets(path, secrets).replace(HEX_SEGMENT, MASK);

/** Deep copy of a JSON value with exact secrets removed from every string (keys included). */
export function redactJson(value: unknown, secrets: readonly string[]): unknown {
  if (typeof value === "string") return redactSecrets(value, secrets);
  if (Array.isArray(value)) return value.map(v => redactJson(v, secrets));
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [redactSecrets(k, secrets), redactJson(v, secrets)]));
  }
  return value;
}
