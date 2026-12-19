import { decodePayAddress, type UserPublicKeys } from "@anomaorg/anoma-app-sdk";
import { base58 } from "@scure/base";

export type PayAddressCheck =
  | {
      ok: true;
      address: string;
      /** 10+10 grouped fingerprint: `XXXXX XXXXX … XXXXX XXXXX` */
      fingerprint: string;
      head: string;
      tail: string;
      publicKeys: UserPublicKeys;
    }
  | {
      ok: false;
      code: "empty" | "bad_chars" | "too_short" | "too_long" | "bad_checksum";
      reason: string;
    };

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]+$/;
const EXPECTED_MIN_LEN = 175;
const EXPECTED_MAX_LEN = 200;

function group5(s: string): string {
  return s.replace(/(.{5})(?=.)/g, "$1 ");
}

/**
 * Formats an AnomaPay Pay Address into a human-verifiable 10+10 grouped fingerprint
 * (`XXXXX XXXXX … XXXXX XXXXX`) and validates format & CRC-32 checksum via the SDK.
 */
export function inspectPayAddress(raw: string): PayAddressCheck {
  const addr = raw.trim();
  if (!addr) return { ok: false, code: "empty", reason: "Pay Address is empty." };
  if (!BASE58_RE.test(addr)) {
    return {
      ok: false,
      code: "bad_chars",
      reason: "Contains non-Base58 characters (0, O, I, l, spaces, or symbols are not allowed).",
    };
  }
  if (addr.length < EXPECTED_MIN_LEN) {
    return { ok: false, code: "too_short", reason: `Too short (${addr.length} chars; AnomaPay Pay Address is ~184–190 chars).` };
  }
  if (addr.length > EXPECTED_MAX_LEN) {
    return { ok: false, code: "too_long", reason: `Too long (${addr.length} chars; AnomaPay Pay Address is ~184–190 chars).` };
  }
  try {
    base58.decode(addr);
  } catch {
    return { ok: false, code: "bad_chars", reason: "Invalid Base58 encoding." };
  }
  try {
    const publicKeys = decodePayAddress(addr);
    const head = addr.slice(0, 10);
    const tail = addr.slice(-10);
    return {
      ok: true,
      address: addr,
      head,
      tail,
      fingerprint: `${group5(head)} … ${group5(tail)}`,
      publicKeys,
    };
  } catch {
    return {
      ok: false,
      code: "bad_checksum",
      reason: "Pay Address version or CRC-32 checksum failed. Re-copy the full address.",
    };
  }
}

/** Short 10+10 display helper for already-validated Pay Addresses. */
export function formatPayFingerprint(addr: string): string {
  const s = addr.trim();
  if (s.length <= 22) return s;
  return `${group5(s.slice(0, 10))} … ${group5(s.slice(-10))}`;
}
