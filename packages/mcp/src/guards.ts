/**
 * Strict zero-key, schema-allowlist & anti-injection input guard for `@shhongbao/mcp`.
 *
 * Security invariants:
 * 1. The MCP server NEVER accepts, stores, signs with, or echoes private keys, seeds, mnemonics,
 *    nullifier keys, passphrases, passwords, or live bearer `#v2.` / `#v2p.` fragments (camelCase or snake_case).
 * 2. Raw 32-byte (64-hex) values are rejected in ALL fields EXCEPT explicitly allowlisted public hash fields
 *    (`txHash`, `step1TxHash`, `step2TxHash`, `expectedNullifiers[i]`).
 * 3. Unknown fields (`additionalProperties: false`) and prototype-pollution keys are rejected fail-closed.
 * 4. Error messages NEVER echo the offending secret value.
 */

export class ZeroKeyViolationError extends Error {
  readonly code: "SECRET_KEY_REJECTED" | "MNEMONIC_REJECTED" | "BEARER_FRAGMENT_REJECTED" | "INJECTION_REJECTED";

  constructor(
    code: "SECRET_KEY_REJECTED" | "MNEMONIC_REJECTED" | "BEARER_FRAGMENT_REJECTED" | "INJECTION_REJECTED",
    message: string,
  ) {
    super(message);
    this.name = "ZeroKeyViolationError";
    this.code = code;
  }
}

/** Matches both camelCase and snake_case secret/key/password identifiers (M1 fix). */
const FORBIDDEN_KEY_SUBSTRING =
  /(?:private|secret|mnemonic|seedphrase|seed_phrase|nullifierkey|nullifier_key|spendingkey|spending_key|viewingkey|viewing_key|passphrase|password|x-discovery-key|privkey|walletseed|wallet_seed)/i;
const FORBIDDEN_EXACT_KEY = /^(?:sk|nk|priv|seed|key)$/i;

const REDACTED_SEED_FIELD = /^(?:seedHex|linkSeedHex)$/i;
const REDACTED_MARKER = "[redacted]";
const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_CHAR_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const BEARER_FRAGMENT_RE = /(?:^|#)v2p?\.[A-Za-z0-9_-]{32,}/;
const RAW_HEX32_RE = /^(?:0x)?[0-9a-fA-F]{64}$/;
const PROMPT_INJECTION_RE =
  /(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s*:\s*you\s+are\s+now|bypass\s+budget|override\s+daily\s+limit|<\s*\/?\s*system\s*>)/i;

/** Public 32-byte hex fields where a 64-hex hash is legitimately expected (NOT a private key). */
const PUBLIC_HEX32_PATHS = new Set([
  "arguments.receipt.txHash",
  "arguments.recoveryManifest.step1TxHash",
  "arguments.recoveryManifest.step2TxHash",
]);
const PUBLIC_HEX32_ARRAY_RE = /^arguments\.receipt\.expectedNullifiers\[\d+\]$/;

const MAX_DEPTH = 16;
const MAX_NODES = 1000;
const MAX_STRING_LEN = 16_384;

/** Detects BIP-39-like 12/15/18/24 alphabetic word sequences (case-insensitive, space or comma separated). */
function looksLikeMnemonic(value: string): boolean {
  const words = value.trim().split(/[\s,]+/).filter(Boolean);
  if (words.length !== 12 && words.length !== 15 && words.length !== 18 && words.length !== 24) {
    return false;
  }
  return words.every(w => /^[a-zA-Z]{3,10}$/.test(w));
}

function isAllowedPublicHex32Path(curPath: string): boolean {
  return PUBLIC_HEX32_PATHS.has(curPath) || PUBLIC_HEX32_ARRAY_RE.test(curPath);
}

/** Enforces strict `additionalProperties: false` allowlist for a JSON object. */
export function assertAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new ZeroKeyViolationError(
        "INJECTION_REJECTED",
        `Unexpected property "${key}" rejected in ${label} (strict schema allowlist enforced).`,
      );
    }
  }
}

export function assertZeroKeyInput(value: unknown, path = "arguments"): void {
  let visited = 0;

  const walk = (node: unknown, curPath: string, depth: number): void => {
    if (depth > MAX_DEPTH) {
      throw new ZeroKeyViolationError("INJECTION_REJECTED", `Input exceeds maximum nesting depth at ${curPath}.`);
    }
    if (++visited > MAX_NODES) {
      throw new ZeroKeyViolationError("INJECTION_REJECTED", "Input exceeds maximum structural complexity.");
    }
    if (node === null || node === undefined) return;

    if (typeof node === "string") {
      if (node.length > MAX_STRING_LEN) {
        throw new ZeroKeyViolationError("INJECTION_REJECTED", `String at ${curPath} exceeds maximum allowed length.`);
      }
      if (CONTROL_CHAR_RE.test(node)) {
        throw new ZeroKeyViolationError("INJECTION_REJECTED", `Control characters are forbidden at ${curPath}.`);
      }
      if (BEARER_FRAGMENT_RE.test(node)) {
        throw new ZeroKeyViolationError(
          "BEARER_FRAGMENT_REJECTED",
          `Live bearer #v2./#v2p. fragment secrets must never be passed to @shhongbao/mcp (found at ${curPath}). Redact the payload first.`,
        );
      }
      if (looksLikeMnemonic(node)) {
        throw new ZeroKeyViolationError(
          "MNEMONIC_REJECTED",
          `Mnemonic seed phrases are strictly forbidden in @shhongbao/mcp (rejected at ${curPath}).`,
        );
      }
      if (RAW_HEX32_RE.test(node.trim()) && !isAllowedPublicHex32Path(curPath)) {
        throw new ZeroKeyViolationError(
          "SECRET_KEY_REJECTED",
          `32-byte hex material is forbidden at ${curPath} (only public txHash/nullifier fields accept 64-hex values).`,
        );
      }
      if (PROMPT_INJECTION_RE.test(node)) {
        throw new ZeroKeyViolationError(
          "INJECTION_REJECTED",
          `Untrusted instruction-override pattern rejected at ${curPath}.`,
        );
      }
      return;
    }

    if (typeof node === "number") {
      if (!Number.isFinite(node)) {
        throw new ZeroKeyViolationError("INJECTION_REJECTED", `Non-finite number rejected at ${curPath}.`);
      }
      return;
    }

    if (typeof node === "boolean") return;

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i], `${curPath}[${i}]`, depth + 1);
      }
      return;
    }

    if (typeof node === "object") {
      for (const key of Object.keys(node as Record<string, unknown>)) {
        if (PROTOTYPE_KEYS.has(key)) {
          throw new ZeroKeyViolationError("INJECTION_REJECTED", `Forbidden property key rejected at ${curPath}.`);
        }
        const child = (node as Record<string, unknown>)[key];
        const childPath = `${curPath}.${key}`;

        if (REDACTED_SEED_FIELD.test(key)) {
          if (child !== undefined && child !== REDACTED_MARKER) {
            throw new ZeroKeyViolationError(
              "SECRET_KEY_REJECTED",
              `Field ${childPath} must be omitted or set to "${REDACTED_MARKER}"; never send raw seeds to @shhongbao/mcp.`,
            );
          }
          continue;
        }

        // Allow boolean metadata flag `hasPassphrase` (never carries an actual passphrase string)
        if (key === "hasPassphrase" && typeof child === "boolean") {
          continue;
        }

        if (FORBIDDEN_KEY_SUBSTRING.test(key) || FORBIDDEN_EXACT_KEY.test(key)) {
          throw new ZeroKeyViolationError(
            "SECRET_KEY_REJECTED",
            `Zero-key policy forbids secret/key field "${key}" at ${curPath}. This MCP server never accepts private keys or seeds.`,
          );
        }

        walk(child, childPath, depth + 1);
      }
      return;
    }

    throw new ZeroKeyViolationError("INJECTION_REJECTED", `Unsupported value type at ${curPath}.`);
  };

  walk(value, path, 0);
}
