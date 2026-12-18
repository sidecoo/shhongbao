import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { UserKeyring } from "@anomaorg/anoma-app-sdk";
import { z } from "zod";
import { csprng, utf8, type FillRandom } from "./bytes.js";
import { FROZEN } from "./derive.js";
import { canonicalJson, ShareResourceSchema } from "./manifest.js";

const dec = z.string().regex(/^(0|[1-9][0-9]*)$/);
const hexStr = z.string().regex(/^(0x)?[0-9a-fA-F]+$/);

/** Claim intent: stored BEFORE sending, so an unknown outcome can be resolved by looking for these tags on chain. */
export const ClaimIntentSchema = z.object({
  v: z.literal(1),
  shareIndex: z.number().int().min(0),
  requestId: z.string().min(1),
  expectedNullifier: hexStr,
  expectedOutputCommitments: z.array(hexStr).min(1),
  netAmount: dec,
  createdAt: z.number().int().nonnegative(),
}).strict();
export type ClaimIntent = z.infer<typeof ClaimIntentSchema>;

/** Recovery pack: enough for the sender to reclaim unclaimed shares with no Worker and no cleared-browser state. */
export const RecoveryPackSchema = z.object({
  v: z.literal(1),
  /** Link seed, base64url. */
  S: z.string().min(1),
  /** Number of red-packet share outputs (the first `shareCount` entries of `resources`). */
  shareCount: z.number().int().min(1).max(32),
  /** Final resources of every created output (shares first), with nonce and randSeed. */
  resources: z.array(ShareResourceSchema).min(1),
  requestId: z.string().min(1),
  expectedCommitments: z.array(hexStr).min(1),
  createdAt: z.number().int().nonnegative(),
}).strict().superRefine((p, ctx) => {
  if (p.shareCount > p.resources.length) {
    ctx.addIssue({ code: "custom", path: ["shareCount"], message: "shareCount cannot exceed resources length" });
  }
});
export type RecoveryPack = z.infer<typeof RecoveryPackSchema>;

export class JournalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JournalError";
  }
}

export type JournalPurpose = "recovery" | "claim-intent";

/** K_r / intent key: HKDF(keyring.storageKey, salt "shhongbao/v1", info "journal/<purpose>", 32). */
export function deriveJournalKey(keyring: UserKeyring, purpose: JournalPurpose): Uint8Array {
  return hkdf(sha256, keyring.storageKey, utf8(FROZEN.hkdfSalt), utf8(`journal/${purpose}`), 32);
}

function seal(key: Uint8Array, purpose: JournalPurpose, value: unknown, rng: FillRandom): Uint8Array {
  const nonce = rng(new Uint8Array(12));
  const ct = gcm(key, nonce, utf8(`shhongbao/v1/${purpose}`)).encrypt(utf8(canonicalJson(value)));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce, 0);
  out.set(ct, 12);
  return out;
}

function open(key: Uint8Array, purpose: JournalPurpose, blob: Uint8Array): unknown {
  if (blob.length < 12 + 16) throw new JournalError("blob too short");
  try {
    const plain = gcm(key, blob.slice(0, 12), utf8(`shhongbao/v1/${purpose}`)).decrypt(blob.slice(12));
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain));
  } catch {
    throw new JournalError("decryption failed");
  }
}

export const encryptRecoveryPack = (p: RecoveryPack, key: Uint8Array, rng: FillRandom = csprng): Uint8Array =>
  seal(key, "recovery", RecoveryPackSchema.parse(p), rng);
export function decryptRecoveryPack(blob: Uint8Array, key: Uint8Array): RecoveryPack {
  const r = RecoveryPackSchema.safeParse(open(key, "recovery", blob));
  if (!r.success) throw new JournalError("recovery pack schema invalid");
  return r.data;
}
export const encryptClaimIntent = (p: ClaimIntent, key: Uint8Array, rng: FillRandom = csprng): Uint8Array =>
  seal(key, "claim-intent", ClaimIntentSchema.parse(p), rng);
export function decryptClaimIntent(blob: Uint8Array, key: Uint8Array): ClaimIntent {
  const r = ClaimIntentSchema.safeParse(open(key, "claim-intent", blob));
  if (!r.success) throw new JournalError("claim intent schema invalid");
  return r.data;
}
