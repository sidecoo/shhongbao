import { base64urlnopad } from "@scure/base";

export const UPLOAD_SIG_DOMAIN = "shhongbao/v1/worker-upload";
export const MANIFEST_ID_REGEX = /^[A-Za-z0-9_-]{22}$/;

/** Exact AES-256-GCM manifest ciphertext lengths: nonce(12) + tier(4096|16384|65536) + tag(16). */
export const MANIFEST_OVERHEAD_BYTES = 12 + 16;
export const ALLOWED_SIZE_TIERS = [4096, 16384, 65536] as const;
export type AllowedSizeTier = (typeof ALLOWED_SIZE_TIERS)[number];
export const ALLOWED_CIPHERTEXT_SIZES = [
  4096 + MANIFEST_OVERHEAD_BYTES,
  16384 + MANIFEST_OVERHEAD_BYTES,
  65536 + MANIFEST_OVERHEAD_BYTES,
] as const;
export const MAX_CIPHERTEXT_BYTES = 65536 + MANIFEST_OVERHEAD_BYTES;

const utf8 = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(new TextEncoder().encode(s));

const toHex = (buf: ArrayBuffer | Uint8Array): string =>
  Array.from(buf instanceof Uint8Array ? buf : new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("");

export function isValidManifestId(id: string): boolean {
  return MANIFEST_ID_REGEX.test(id);
}

export function sizeTierOfCiphertext(byteLength: number): AllowedSizeTier | undefined {
  for (const tier of ALLOWED_SIZE_TIERS) {
    if (byteLength === tier + MANIFEST_OVERHEAD_BYTES) return tier;
  }
  return undefined;
}

/**
 * Canonical upload digest signed by an ephemeral per-packet ECDSA P-256 keypair.
 * Because the keypair is fresh per packet, the Worker learns nothing about the sender,
 * link secret S, or manifest plaintext, while still rejecting unauthenticated writes
 * and detecting any ciphertext or id tampering in transit.
 */
export async function buildUploadSigningMessage(id: string, ciphertext: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const ctHash = await crypto.subtle.digest("SHA-256", new Uint8Array(ciphertext));
  return utf8(`${UPLOAD_SIG_DOMAIN}:${id}:${toHex(ctHash)}`);
}

export async function generateUploadKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
}

export interface UploadSignature {
  publicKey: string;
  signature: string;
}

export async function signManifestUpload(
  id: string,
  ciphertext: Uint8Array,
  keyPair?: CryptoKeyPair,
): Promise<UploadSignature> {
  const pair = keyPair ?? (await generateUploadKeyPair());
  const msg = await buildUploadSigningMessage(id, ciphertext);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, msg));
  return {
    publicKey: base64urlnopad.encode(rawPub),
    signature: base64urlnopad.encode(rawSig),
  };
}

export async function verifyManifestUpload(
  id: string,
  ciphertext: Uint8Array,
  publicKeyB64: string,
  signatureB64: string,
): Promise<boolean> {
  if (!publicKeyB64 || !signatureB64 || publicKeyB64.length > 256 || signatureB64.length > 256) return false;
  let pubBytes: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    pubBytes = base64urlnopad.decode(publicKeyB64);
    sigBytes = base64urlnopad.decode(signatureB64);
  } catch {
    return false;
  }
  // Uncompressed P-256 public key (65 bytes, 0x04 prefix) + P1363 signature (64 bytes)
  if (pubBytes.length !== 65 || pubBytes[0] !== 4 || sigBytes.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(pubBytes),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const msg = await buildUploadSigningMessage(id, ciphertext);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(sigBytes), msg);
  } catch {
    return false;
  }
}

/** Constant-time equality over UTF-8 strings (for optional bearer token / HMAC gate). */
export function constantTimeEqual(a: string, b: string): boolean {
  const ab = utf8(a);
  const bb = utf8(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= (ab[i] as number) ^ (bb[i] as number);
  return diff === 0;
}

/** Computes HMAC-SHA256 hex for optional upload gate (`X-Shhongbao-Upload-Gate`). */
export async function computeUploadHmac(id: string, ciphertext: Uint8Array, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    utf8(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msg = await buildUploadSigningMessage(id, ciphertext);
  const mac = await crypto.subtle.sign("HMAC", key, msg);
  return toHex(mac);
}

export async function verifyUploadHmac(
  id: string,
  ciphertext: Uint8Array,
  secret: string,
  providedHex: string,
): Promise<boolean> {
  if (!/^[0-9a-fA-F]{64}$/.test(providedHex)) return false;
  const expected = await computeUploadHmac(id, ciphertext, secret);
  return constantTimeEqual(expected, providedHex.toLowerCase());
}
