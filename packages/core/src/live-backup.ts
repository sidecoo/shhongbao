import { gcm } from "@noble/ciphers/aes";
import { scrypt } from "@noble/hashes/scrypt";
import { base64 } from "@scure/base";

export const ENCRYPTED_RECOVERY_KIND = "shhongbao-encrypted-recovery" as const;

export interface EncryptedRecoveryPackV2 {
  v: 2;
  kind: typeof ENCRYPTED_RECOVERY_KIND;
  kdf: "scrypt";
  params: { N: number; r: number; p: number };
  cipher: "aes-256-gcm";
  saltB64: string;
  nonceB64: string;
  ciphertextB64: string;
}

const DEFAULT_SCRYPT_N = 32768; // 2^15 (~32 MB RAM, mobile-safe and fast in browser)
const DEFAULT_SCRYPT_R = 8;
const DEFAULT_SCRYPT_P = 1;
const RECOVERY_AAD = new TextEncoder().encode("shhongbao/v2/encrypted-recovery");

function deriveBackupKey(passphrase: string, salt: Uint8Array, N: number, r: number, p: number): Uint8Array {
  const pw = passphrase.trim();
  if (pw.length < 4) {
    throw new Error("Backup passphrase must be at least 4 characters.");
  }
  return scrypt(new TextEncoder().encode(pw), salt, { N, r, p, dkLen: 32 });
}

function randomBytesChecked(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Encrypts a Live Recovery Pack JSON string with scrypt + AES-256-GCM into a portable `.shhongbao` JSON envelope.
 * Closes the plaintext seed-file exposure when users choose a backup passphrase.
 */
export function encryptLiveRecoveryPack(
  plaintextJson: string,
  passphrase: string,
  opts: { salt?: Uint8Array; nonce?: Uint8Array; N?: number } = {},
): string {
  const N = opts.N ?? DEFAULT_SCRYPT_N;
  const r = DEFAULT_SCRYPT_R;
  const p = DEFAULT_SCRYPT_P;
  const salt = opts.salt ?? randomBytesChecked(16);
  const nonce = opts.nonce ?? randomBytesChecked(12);
  if (salt.length !== 16) throw new RangeError("salt must be 16 bytes");
  if (nonce.length !== 12) throw new RangeError("nonce must be 12 bytes");

  const key = deriveBackupKey(passphrase, salt, N, r, p);
  const pt = new TextEncoder().encode(plaintextJson);
  const ct = gcm(key, nonce, RECOVERY_AAD).encrypt(pt);

  const envelope: EncryptedRecoveryPackV2 = {
    v: 2,
    kind: ENCRYPTED_RECOVERY_KIND,
    kdf: "scrypt",
    params: { N, r, p },
    cipher: "aes-256-gcm",
    saltB64: base64.encode(salt),
    nonceB64: base64.encode(nonce),
    ciphertextB64: base64.encode(ct),
  };
  return JSON.stringify(envelope, null, 2);
}

/** Checks whether a JSON string is an encrypted `.shhongbao` recovery envelope. */
export function isEncryptedRecoveryPack(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as Partial<EncryptedRecoveryPackV2>;
    return (
      parsed?.v === 2 &&
      parsed.kind === ENCRYPTED_RECOVERY_KIND &&
      parsed.kdf === "scrypt" &&
      parsed.cipher === "aes-256-gcm" &&
      typeof parsed.saltB64 === "string" &&
      typeof parsed.nonceB64 === "string" &&
      typeof parsed.ciphertextB64 === "string"
    );
  } catch {
    return false;
  }
}

/**
 * Decrypts a `.shhongbao` AES-256-GCM recovery envelope back to the original Live Recovery Pack JSON.
 * Throws `Error("WRONG_PASSPHRASE")` on authentication tag failure or wrong passphrase.
 */
export function decryptLiveRecoveryPack(encryptedJson: string, passphrase: string): string {
  let env: EncryptedRecoveryPackV2;
  try {
    env = JSON.parse(encryptedJson) as EncryptedRecoveryPackV2;
  } catch {
    throw new Error("Invalid encrypted .shhongbao recovery JSON.");
  }
  if (
    env?.v !== 2 ||
    env.kind !== ENCRYPTED_RECOVERY_KIND ||
    env.kdf !== "scrypt" ||
    env.cipher !== "aes-256-gcm" ||
    typeof env.saltB64 !== "string" ||
    typeof env.nonceB64 !== "string" ||
    typeof env.ciphertextB64 !== "string" ||
    !env.params
  ) {
    throw new Error("Malformed encrypted .shhongbao recovery envelope.");
  }
  const { N, r, p } = env.params;
  if (
    !Number.isInteger(N) ||
    N < 1024 ||
    N > 262144 ||
    (N & (N - 1)) !== 0 ||
    r !== 8 ||
    p !== 1
  ) {
    throw new Error("Unsupported scrypt parameters in .shhongbao recovery file.");
  }

  const salt = base64.decode(env.saltB64);
  const nonce = base64.decode(env.nonceB64);
  const ct = base64.decode(env.ciphertextB64);
  if (salt.length !== 16 || nonce.length !== 12 || ct.length < 17) {
    throw new Error("Corrupted salt, nonce, or ciphertext in .shhongbao recovery file.");
  }

  const key = deriveBackupKey(passphrase, salt, N, r, p);
  try {
    const pt = gcm(key, nonce, RECOVERY_AAD).decrypt(ct);
    return new TextDecoder().decode(pt);
  } catch {
    throw new Error("WRONG_PASSPHRASE");
  }
}
