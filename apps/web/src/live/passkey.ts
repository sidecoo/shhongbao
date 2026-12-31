import { createUserKeyringFromIkm, encodePayAddress, extractUserPublicKeys, type UserKeyring } from "@anomaorg/anoma-app-sdk";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { base64url } from "@scure/base";
import { toHexStr, utf8 } from "@anomapay/core";
import type { StorageLike } from "./lock.js";

/**
 * WebAuthn Passkey PRF zero-seed-phrase AnomaPay identity derivation.
 *
 * Follows modern WebAuthn best practices:
 * - Calls native `navigator.credentials.create` / `navigator.credentials.get` directly.
 * - Requires a Secure Context (`window.isSecureContext`).
 * - Evaluates the standard WebAuthn `prf` extension with a domain-separated 32-byte salt and
 *   stretches the 32-byte authenticator output through HKDF-SHA256 to derive an Anoma `UserKeyring`.
 * - Persists ONLY the non-secret credential ID + public Pay Address in localStorage; the PRF-derived
 *   seed stays strictly in browser memory (never written to localStorage) and is re-derived on demand
 *   via FaceID / TouchID / Windows Hello.
 * - Supports recovering an existing discoverable Passkey after clearing browser storage or switching
 *   devices (`discoverExistingPasskeyIdentity`), and fails gracefully on unsupported/cancelled prompts
 *   so callers can seamlessly switch to an instant local shielded pocket.
 */

export const PASSKEY_META_KEY = "shhongbao.live.passkey.v1";
const PASSKEY_PRF_SALT = sha256(utf8("shhongbao/v6/webauthn-prf-salt/bsc-56"));
const PASSKEY_HKDF_SALT = utf8("shhongbao/v6/passkey-prf");
const PASSKEY_HKDF_INFO = utf8("anoma-keyring-seed");

export interface StoredPasskeyMeta {
  v: 1;
  credentialIdB64Url: string;
  payAddress: string;
  createdAt: number;
}

export type PasskeyDeriveResult =
  | {
      ok: true;
      mode: "created" | "unlocked";
      credentialIdB64Url: string;
      seedHex: string;
      payAddress: string;
      keyring: UserKeyring;
    }
  | {
      ok: false;
      reason: "insecure_context" | "webauthn_unavailable" | "prf_unsupported" | "cancelled" | "error";
      message: string;
    };

function defaultStorage(): StorageLike | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

export function loadStoredPasskeyMeta(store: StorageLike | null = defaultStorage()): StoredPasskeyMeta | null {
  if (!store) return null;
  try {
    const raw = store.getItem(PASSKEY_META_KEY);
    if (!raw) return null;
    const p = JSON.parse(raw) as Partial<StoredPasskeyMeta>;
    if (p?.v === 1 && typeof p.credentialIdB64Url === "string" && p.credentialIdB64Url.length > 0 && typeof p.payAddress === "string") {
      return p as StoredPasskeyMeta;
    }
  } catch {
    // ignore corrupt meta
  }
  return null;
}

export function saveStoredPasskeyMeta(meta: StoredPasskeyMeta, store: StorageLike | null = defaultStorage()): void {
  if (!store) return;
  try {
    store.setItem(PASSKEY_META_KEY, JSON.stringify(meta));
  } catch {
    // ignore storage quota errors
  }
}

export function clearStoredPasskeyMeta(store: StorageLike | null = defaultStorage()): void {
  if (!store) return;
  try {
    store.removeItem(PASSKEY_META_KEY);
  } catch {
    // ignore
  }
}

export function isWebAuthnAvailable(env?: { isSecureContext?: boolean; credentials?: CredentialsContainer | undefined }): boolean {
  const secure = env?.isSecureContext ?? (typeof window !== "undefined" ? window.isSecureContext : false);
  const creds = env?.credentials ?? (typeof navigator !== "undefined" ? navigator.credentials : undefined);
  return Boolean(secure && creds && typeof creds.create === "function" && typeof creds.get === "function");
}

/** Deterministically stretches a raw 32-byte WebAuthn PRF output into an AnomaPay `UserKeyring`. */
export function deriveAnomaKeyringFromPrf(prfOutput: Uint8Array): {
  seedHex: string;
  payAddress: string;
  keyring: UserKeyring;
} {
  if (prfOutput.byteLength < 16) {
    throw new RangeError("WebAuthn PRF output too short");
  }
  const derived = hkdf(sha256, prfOutput, PASSKEY_HKDF_SALT, PASSKEY_HKDF_INFO, 32);
  const seedBytes = new Uint8Array(new ArrayBuffer(32));
  seedBytes.set(derived);
  const keyring = createUserKeyringFromIkm(seedBytes, "anoma-pay:keyring-seed");
  const pub = extractUserPublicKeys(keyring);
  const payAddress = encodePayAddress(pub);
  return {
    seedHex: toHexStr(seedBytes),
    payAddress,
    keyring,
  };
}

interface PrfExtensionResults {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer | ArrayBufferView;
    };
  };
}

function extractPrfBytes(cred: Credential | null): Uint8Array | null {
  if (!cred || typeof (cred as PublicKeyCredential).getClientExtensionResults !== "function") return null;
  const ext = (cred as PublicKeyCredential).getClientExtensionResults() as PrfExtensionResults;
  const first = ext?.prf?.results?.first;
  if (!first) return null;
  if (first instanceof ArrayBuffer) return new Uint8Array(first);
  if (ArrayBuffer.isView(first)) return new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  return null;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy.buffer;
}

export interface PasskeyRuntimeDeps {
  isSecureContext?: boolean;
  credentials?: Pick<CredentialsContainer, "create" | "get">;
  store?: StorageLike | null;
  randomBytes?: (n: number) => Uint8Array;
  /** When true and no local credential ID is stored, tries a discoverable `get()` before creating a new Passkey. */
  tryDiscoverExisting?: boolean;
}

/**
 * Explicitly recovers an existing discoverable Shhongbao Passkey on a new device or after clearing
 * browser storage (calls `navigator.credentials.get()` without `allowCredentials`).
 */
export async function discoverExistingPasskeyIdentity(deps: PasskeyRuntimeDeps = {}): Promise<PasskeyDeriveResult> {
  const secure = deps.isSecureContext ?? (typeof window !== "undefined" ? window.isSecureContext : false);
  if (!secure) {
    return {
      ok: false,
      reason: "insecure_context",
      message: "Passkey requires HTTPS (or localhost). Falling back to local shielded identity.",
    };
  }
  const creds = deps.credentials ?? (typeof navigator !== "undefined" ? navigator.credentials : undefined);
  if (!creds || typeof creds.get !== "function") {
    return {
      ok: false,
      reason: "webauthn_unavailable",
      message: "WebAuthn is not available in this browser.",
    };
  }
  const rand =
    deps.randomBytes ??
    ((n: number) => {
      const b = new Uint8Array(n);
      globalThis.crypto.getRandomValues(b);
      return b;
    });
  const store = deps.store !== undefined ? deps.store : defaultStorage();
  const prfSaltBuf = toArrayBuffer(PASSKEY_PRF_SALT);

  try {
    const assertion = (await creds.get({
      publicKey: {
        challenge: toArrayBuffer(rand(32)),
        userVerification: "required",
        extensions: { prf: { eval: { first: prfSaltBuf } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!assertion || !assertion.rawId) {
      return { ok: false, reason: "cancelled", message: "No existing Shhongbao Passkey was selected." };
    }
    const prfBytes = extractPrfBytes(assertion);
    if (!prfBytes || prfBytes.byteLength < 16) {
      return {
        ok: false,
        reason: "prf_unsupported",
        message: "This authenticator did not return WebAuthn PRF output.",
      };
    }
    const credIdB64Url = base64url.encode(new Uint8Array(assertion.rawId));
    const derived = deriveAnomaKeyringFromPrf(prfBytes);
    saveStoredPasskeyMeta(
      {
        v: 1,
        credentialIdB64Url: credIdB64Url,
        payAddress: derived.payAddress,
        createdAt: Math.floor(Date.now() / 1000),
      },
      store,
    );
    return {
      ok: true,
      mode: "unlocked",
      credentialIdB64Url: credIdB64Url,
      ...derived,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === "NotAllowedError") {
      return { ok: false, reason: "cancelled", message: "Passkey prompt was cancelled." };
    }
    return {
      ok: false,
      reason: "error",
      message: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Unlocks an existing Shhongbao Passkey identity or registers a new discoverable Passkey with the
 * WebAuthn `prf` extension, deriving a zero-seed-phrase AnomaPay `UserKeyring` locally in the browser.
 *
 * Never sends secrets to any server; returns `{ ok: false, reason: "prf_unsupported" }` cleanly
 * on browsers/authenticators without PRF so callers fall back to instant local Browser Identity.
 */
export async function unlockOrCreatePasskeyIdentity(deps: PasskeyRuntimeDeps = {}): Promise<PasskeyDeriveResult> {
  const secure = deps.isSecureContext ?? (typeof window !== "undefined" ? window.isSecureContext : false);
  if (!secure) {
    return {
      ok: false,
      reason: "insecure_context",
      message: "Passkey requires HTTPS (or localhost). Falling back to local shielded identity.",
    };
  }
  const creds = deps.credentials ?? (typeof navigator !== "undefined" ? navigator.credentials : undefined);
  if (!creds || typeof creds.create !== "function" || typeof creds.get !== "function") {
    return {
      ok: false,
      reason: "webauthn_unavailable",
      message: "WebAuthn is not available in this browser. Falling back to local shielded identity.",
    };
  }

  const rand =
    deps.randomBytes ??
    ((n: number) => {
      const b = new Uint8Array(n);
      globalThis.crypto.getRandomValues(b);
      return b;
    });

  const store = deps.store !== undefined ? deps.store : defaultStorage();
  const existing = loadStoredPasskeyMeta(store);
  const prfSaltBuf = toArrayBuffer(PASSKEY_PRF_SALT);

  // 1. If a Shhongbao passkey credential was already created on this device, unlock it via get()
  if (existing) {
    try {
      const credIdBytes = base64url.decode(existing.credentialIdB64Url);
      const assertion = await creds.get({
        publicKey: {
          challenge: toArrayBuffer(rand(32)),
          userVerification: "required",
          allowCredentials: [{ type: "public-key", id: toArrayBuffer(credIdBytes) }],
          extensions: { prf: { eval: { first: prfSaltBuf } } } as AuthenticationExtensionsClientInputs,
        },
      });
      const prfBytes = extractPrfBytes(assertion);
      if (!prfBytes || prfBytes.byteLength < 16) {
        return {
          ok: false,
          reason: "prf_unsupported",
          message: "This authenticator did not return WebAuthn PRF output. Using local shielded identity instead.",
        };
      }
      const derived = deriveAnomaKeyringFromPrf(prfBytes);
      return {
        ok: true,
        mode: "unlocked",
        credentialIdB64Url: existing.credentialIdB64Url,
        ...derived,
      };
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        return { ok: false, reason: "cancelled", message: "Passkey prompt was cancelled." };
      }
      // If saved credential was removed from device keychain, fall through to creating a fresh one
      clearStoredPasskeyMeta(store);
    }
  }

  // 1b. Optionally attempt discoverable Passkey recovery (e.g. after clearing browser storage or on a new device)
  if (!existing && deps.tryDiscoverExisting) {
    const recovered = await discoverExistingPasskeyIdentity({ ...deps, store, randomBytes: rand });
    if (recovered.ok || recovered.reason === "cancelled") {
      return recovered;
    }
  }

  // 2. Register a fresh discoverable Passkey requesting PRF evaluation
  try {
    const userId = rand(16);
    const created = (await creds.create({
      publicKey: {
        challenge: toArrayBuffer(rand(32)),
        rp: { name: "Shhongbao Private Red Packets" },
        user: {
          id: toArrayBuffer(userId),
          name: "shhongbao-recipient",
          displayName: "Shhongbao Shielded Pocket",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256
          { type: "public-key", alg: -257 }, // RS256
        ],
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
        extensions: { prf: { eval: { first: prfSaltBuf } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!created || !created.rawId) {
      return { ok: false, reason: "cancelled", message: "Passkey creation returned no credential." };
    }

    const credIdB64Url = base64url.encode(new Uint8Array(created.rawId));
    let prfBytes = extractPrfBytes(created);

    // Some authenticators report prf.enabled=true on create() and only emit prf.results.first on get()
    if (!prfBytes) {
      const ext = typeof created.getClientExtensionResults === "function"
        ? (created.getClientExtensionResults() as PrfExtensionResults)
        : undefined;
      if (ext?.prf?.enabled) {
        const assertion = await creds.get({
          publicKey: {
            challenge: toArrayBuffer(rand(32)),
            userVerification: "required",
            allowCredentials: [{ type: "public-key", id: created.rawId }],
            extensions: { prf: { eval: { first: prfSaltBuf } } } as AuthenticationExtensionsClientInputs,
          },
        });
        prfBytes = extractPrfBytes(assertion);
      }
    }

    if (!prfBytes || prfBytes.byteLength < 16) {
      return {
        ok: false,
        reason: "prf_unsupported",
        message: "Your browser or authenticator does not support Passkey PRF yet. Falling back seamlessly to an instant local shielded identity.",
      };
    }

    const derived = deriveAnomaKeyringFromPrf(prfBytes);
    saveStoredPasskeyMeta(
      {
        v: 1,
        credentialIdB64Url: credIdB64Url,
        payAddress: derived.payAddress,
        createdAt: Math.floor(Date.now() / 1000),
      },
      store,
    );

    return {
      ok: true,
      mode: "created",
      credentialIdB64Url: credIdB64Url,
      ...derived,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === "NotAllowedError") {
      return { ok: false, reason: "cancelled", message: "Passkey prompt was cancelled." };
    }
    return {
      ok: false,
      reason: "error",
      message: err instanceof Error ? err.message : String(err),
    };
  }
}
