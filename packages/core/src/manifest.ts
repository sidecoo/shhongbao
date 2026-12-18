import { AuthoritySigningKey, AuthoritySignature, AuthorityVerifyingKey } from "@anomaorg/anoma-app-sdk";
import { gcm } from "@noble/ciphers/aes";
import { sha256 } from "@noble/hashes/sha256";
import { z } from "zod";
import { csprng, fromHexStr, normHex, toHexStr, utf8, type FillRandom } from "./bytes.js";
import { senderKeyFingerprint } from "./derive.js";

export const MANIFEST_VERSION = 1;
export const MANIFEST_SIG_DOMAIN = "shhongbao/v1/manifest";
export const MANIFEST_AAD = utf8("shhongbao/v1/manifest");
/** Plaintext size classes: 4 KB, 16 KB, 64 KB. */
export const SIZE_TIERS = [4096, 16384, 65536] as const;
/** Uniform default tier for packets up to 32 shares so N <= 8 vs N >= 9 and greeting length never leak via blob size (SHB-M04). */
export const UNIFORM_MANIFEST_TIER = 16384 as const;
export const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const LEN_PREFIX = 4;

const dec = z.string().regex(/^(0|[1-9][0-9]*)$/, "decimal integer string");
const hex32 = z.string().regex(/^(0x)?[0-9a-fA-F]{64}$/);
const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/);
const b64 = z.string().min(1);

/** Wire form of an SDK EncodedResource (quantity is a decimal string, other fields base64 as the SDK emits). */
export const ShareResourceSchema = z.object({
  isEphemeral: z.boolean(),
  quantity: dec,
  logicRef: b64,
  labelRef: b64,
  valueRef: b64,
  nonce: b64,
  randSeed: b64,
  nkCommitment: b64,
}).strict();
export type ShareResource = z.infer<typeof ShareResourceSchema>;

export const SenderSigSchema = z.object({
  publicKey: z.string().regex(/^[0-9a-f]+$/),
  signature: z.string().regex(/^[0-9a-f]+$/),
}).strict();

export const ManifestBodySchema = z.object({
  v: z.literal(MANIFEST_VERSION),
  chainId: z.number().int().positive(),
  pa: addr,
  forwarder: addr,
  logicRef: hex32,
  token: addr,
  decimals: z.number().int().min(0).max(36),
  N: z.number().int().min(1).max(32),
  mode: z.enum(["random", "equal"]),
  total: dec,
  amounts: z.array(dec).min(1),
  shares: z.array(ShareResourceSchema).min(1),
  createTx: hex32,
  createdAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().nonnegative(),
  message: z.string().max(500),
}).strict().superRefine((m, ctx) => {
  if (m.amounts.length !== m.N) ctx.addIssue({ code: "custom", message: "amounts length must equal N" });
  if (m.shares.length !== m.N) ctx.addIssue({ code: "custom", message: "shares length must equal N" });
});
export type ManifestBody = z.infer<typeof ManifestBodySchema>;

export const ManifestSchema = z.object({ body: ManifestBodySchema, senderSig: SenderSigSchema }).strict();
export type Manifest = z.infer<typeof ManifestSchema>;

export class ManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ManifestError";
  }
}

/** Deterministic JSON: object keys sorted, no whitespace. Values must be JSON-safe (no bigint). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "bigint" || value === undefined) throw new TypeError("not JSON-safe");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const o = value as Record<string, unknown>;
  return `{${Object.keys(o).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
}

export const manifestDigest = (body: ManifestBody): Uint8Array => sha256(utf8(canonicalJson(ManifestBodySchema.parse(body))));

/** The SDK's verifying key serialises uncompressed (65 bytes) but its constructor wants the 33-byte compressed form. */
export function compressPublicKey(b: Uint8Array): Uint8Array {
  if (b.length === 33) return b;
  if (b.length !== 65 || b[0] !== 4) throw new ManifestError("unexpected verifying key encoding");
  const out = new Uint8Array(33);
  out[0] = ((b[64] as number) & 1) === 0 ? 2 : 3;
  out.set(b.subarray(1, 33), 1);
  return out;
}

/** senderSig = authority-key signature over sha256(canonical JSON of body), domain "shhongbao/v1/manifest". */
export function signManifest(body: ManifestBody, authorityPrivateKey: Uint8Array): Manifest {
  const sk = AuthoritySigningKey.fromBytes(new Uint8Array(authorityPrivateKey));
  const vk = AuthorityVerifyingKey.fromSigningKey(sk);
  const sig = sk.sign(MANIFEST_SIG_DOMAIN, manifestDigest(body));
  return { body, senderSig: { publicKey: toHexStr(compressPublicKey(vk.toBytes())), signature: toHexStr(sig.toBytes()) } };
}

export function verifySenderSig(m: Manifest): boolean {
  try {
    const vk = new AuthorityVerifyingKey(fromHexStr(m.senderSig.publicKey));
    vk.verify(MANIFEST_SIG_DOMAIN, manifestDigest(m.body), AuthoritySignature.fromBytes(fromHexStr(m.senderSig.signature)));
    return true;
  } catch {
    return false;
  }
}

/** Smallest of 4/16/64 KB that holds a 4-byte length prefix plus `jsonLength` bytes. */
export function pickSizeTier(jsonLength: number): (typeof SIZE_TIERS)[number] {
  const tier = SIZE_TIERS.find(t => t >= LEN_PREFIX + jsonLength);
  if (tier === undefined) throw new ManifestError("manifest larger than 64 KB");
  return tier;
}

const u32 = (n: number): Uint8Array => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);

/** JSON -> pad to 4/16/64 KB class (or at least `minTier`) -> AES-256-GCM. Output = nonce(12) || ciphertext||tag. */
export function encodeManifest(
  m: Manifest,
  key: Uint8Array,
  rng: FillRandom = csprng,
  minTier: (typeof SIZE_TIERS)[number] = 4096,
): Uint8Array {
  if (key.length !== 32) throw new ManifestError("manifest key must be 32 bytes");
  const json = utf8(canonicalJson(ManifestSchema.parse(m)));
  const natural = pickSizeTier(json.length);
  const tier = natural >= minTier ? natural : minTier;
  const plain = new Uint8Array(tier);
  plain.set(u32(json.length), 0);
  plain.set(json, LEN_PREFIX);
  const nonce = rng(new Uint8Array(NONCE_LENGTH));
  const ct = gcm(key, nonce, MANIFEST_AAD).encrypt(plain);
  const out = new Uint8Array(NONCE_LENGTH + ct.length);
  out.set(nonce, 0);
  out.set(ct, NONCE_LENGTH);
  return out;
}

/** Decrypts and schema-validates. Does NOT check senderSig: use {@link openManifest} for that. */
export function decodeManifest(blob: Uint8Array, key: Uint8Array): Manifest {
  if (key.length !== 32) throw new ManifestError("manifest key must be 32 bytes");
  const sizes = SIZE_TIERS.map(t => NONCE_LENGTH + t + TAG_LENGTH);
  if (!sizes.includes(blob.length)) throw new ManifestError("bad manifest length");
  let plain: Uint8Array;
  try {
    plain = gcm(key, blob.slice(0, NONCE_LENGTH), MANIFEST_AAD).decrypt(blob.slice(NONCE_LENGTH));
  } catch {
    throw new ManifestError("manifest authentication failed");
  }
  const len = ((plain[0] as number) * 2 ** 24) + ((plain[1] as number) << 16) + ((plain[2] as number) << 8) + (plain[3] as number);
  if (len > plain.length - LEN_PREFIX) throw new ManifestError("bad manifest length prefix");
  for (let i = LEN_PREFIX + len; i < plain.length; i++) if (plain[i] !== 0) throw new ManifestError("bad manifest padding");
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain.subarray(LEN_PREFIX, LEN_PREFIX + len)));
  } catch {
    throw new ManifestError("manifest is not valid JSON");
  }
  const r = ManifestSchema.safeParse(parsed);
  if (!r.success) throw new ManifestError("manifest schema invalid");
  return r.data;
}

export interface OpenManifestOptions {
  /** Exact 33-byte compressed sender public key hex expected to sign the manifest. */
  expectedSenderPubKey?: string;
  /** 128-bit sender key fingerprint anchored in the URL fragment (`<S>.<pin>`). */
  expectedSenderPubKeyPin?: string;
}

/** decodeManifest + senderSig check + optional link-anchored signer verification (spec 3.3 step 1, SHB-M01). */
export function openManifest(blob: Uint8Array, key: Uint8Array, opts?: OpenManifestOptions): Manifest {
  const m = decodeManifest(blob, key);
  if (!verifySenderSig(m)) throw new ManifestError("senderSig invalid");
  if (opts?.expectedSenderPubKey !== undefined && normHex(m.senderSig.publicKey) !== normHex(opts.expectedSenderPubKey)) {
    throw new ManifestError("senderSig public key does not match expected sender");
  }
  if (opts?.expectedSenderPubKeyPin !== undefined) {
    let actualPin: string;
    try {
      actualPin = senderKeyFingerprint(m.senderSig.publicKey);
    } catch {
      throw new ManifestError("senderSig public key does not match link anchor");
    }
    if (actualPin !== opts.expectedSenderPubKeyPin) {
      throw new ManifestError("senderSig public key does not match link anchor");
    }
  }
  return m;
}

export const manifestBlobLength = (tier: (typeof SIZE_TIERS)[number]): number => NONCE_LENGTH + tier + TAG_LENGTH;
