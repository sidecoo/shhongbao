import {
  AuthorityVerifyingKey,
  Digest,
  NullifierKey,
  Resource,
  calculateLabelRef,
  calculateValueRefFromAuth,
  deriveNonceFromNullifiers,
  extractUserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { gcm } from "@noble/ciphers/aes";
import { base64 } from "@scure/base";
import { csprng, fromBase64Url, fromHexStr, normHex, toBase64Url, toHexStr, utf8, type FillRandom } from "./bytes.js";
import { FROZEN, manifestKey, passphraseSeed, shareKeyring } from "./derive.js";
import {
  BSC_OFFICIAL_ASSETS,
  LIVE_BSC_PINS,
  findBscAssetByAddress,
  findBscAssetBySymbol,
  type LiveChainPins,
  type LiveTokenPin,
} from "./live-pins.js";
import type { ShareResource } from "./manifest.js";
import type { SplitMode } from "./split.js";

/**
 * Compact URL `#fragment` manifest format for zero-backend Live BSC red packets (v2 + v3 multi-asset & theme).
 *
 * Eliminates Worker KV upload gap, 30-day TTL fund loss, and eventual-consistency 404s.
 * Every field derivable from `S` + BSC pins (`logicRef`, `labelRef`, `valueRef`, `nkCommitment`, and
 * deterministic share `nonce = deriveNonceFromNullifiers(i, [parentNullifier])`) is omitted from the wire
 * payload and recomputed locally on open.
 *
 * Wire prefix (identical for v2 and v3 bodies — 100% backward-compatible!):
 *  - `v2.<base64url(seed32 || rawPayload)>` (direct bearer link)
 *  - `v2p.<base64url(salt32 || gcmNonce12 || aesGcm(manifestKey(passphraseSeed(salt32, pw)), rawPayload))>`
 *  - `v2e.<base64url(salt32 || gcmNonce12 || aesGcm(manifestKey(passphraseSeed(salt32, pw)), seed32 || rawPayload))>`
 *    (passphrase-encrypted wrapper around an already-funded `v2.` bearer payload, allowing passphrase gating without re-splitting on-chain)
 */
export const COMPACT_DIRECT_PREFIX = "v2.";
export const COMPACT_PASSPHRASE_PREFIX = "v2p.";
export const COMPACT_ENCRYPTED_PREFIX = "v2e.";
const COMPACT_FORMAT_VERSION_V2 = 2;
const COMPACT_FORMAT_VERSION_V3 = 3;
const COMPACT_AAD = utf8("shhongbao/v2/compact-fragment");
const COMPACT_ENCRYPTED_AAD = utf8("shhongbao/v2e/encrypted-fragment");
const MAX_MESSAGE_BYTES = 120;

export type EnvelopeTheme = "lunar" | "wedding" | "team";
export type DistributionKind = "individual" | "group";

const THEME_TO_BYTE: Record<EnvelopeTheme, number> = { lunar: 0, wedding: 1, team: 2 };
const BYTE_TO_THEME: Record<number, EnvelopeTheme> = { 0: "lunar", 1: "wedding", 2: "team" };

export class CompactFragmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CompactFragmentError";
  }
}

export interface CompactPacketInput {
  /** 32-byte packet seed S (for passphrase packets, this is S_link before scrypt derivation). */
  S: Uint8Array;
  /** Any of the 35 official BSC AnomaPay assets (or "USDT"/"USDC"). */
  tokenSymbol: string;
  /** Optional explicit token pin for newly listed tokens from `/configuration/all`. */
  tokenPin?: LiveTokenPin;
  mode: SplitMode;
  createdAt: number;
  /** 32-byte hex nullifier of the single consumed resource that created shares 0..N-1. */
  parentNullifier: string;
  /** Final share resources in share order `0..N-1`. */
  shares: ShareResource[];
  message: string;
  /** Optional v6 festive envelope theme (default: "lunar"). */
  theme?: EnvelopeTheme;
  /** Optional v6 distribution mode tag: 1-to-1 exclusive link vs group first-come-first-served link. */
  distribution?: DistributionKind;
  /** Optional passphrase: encrypts payload with `passphraseSeed(S_link, passphrase)` via scrypt + AES-256-GCM. */
  passphrase?: string;
  rng?: FillRandom;
}

export interface DecodedCompactPacket {
  /** Effective seed S used to derive shareKeyring(S, i). */
  S: Uint8Array;
  passphraseProtected: boolean;
  token: LiveTokenPin;
  pins: LiveChainPins;
  mode: SplitMode;
  theme: EnvelopeTheme;
  distribution: DistributionKind;
  createdAt: number;
  parentNullifier: string;
  N: number;
  total: bigint;
  amounts: bigint[];
  shares: ShareResource[];
  message: string;
}

// ── Minimal unsigned BigInt LEB128 varint ───────────────────────────────────────────────────

function encodeVarUint(v: bigint): Uint8Array {
  if (v < 0n) throw new CompactFragmentError("varint must be non-negative");
  const out: number[] = [];
  let n = v;
  do {
    let byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) byte |= 0x80;
    out.push(byte);
  } while (n !== 0n);
  return new Uint8Array(out);
}

function decodeVarUint(buf: Uint8Array, offset: number): { value: bigint; next: number } {
  let value = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++]!;
    value |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value, next: pos };
    shift += 7n;
    if (shift > 140n) throw new CompactFragmentError("varint overflow");
  }
  throw new CompactFragmentError("truncated varint");
}

function writeU32BE(n: number): Uint8Array {
  const u = n >>> 0;
  return new Uint8Array([(u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff]);
}

function readU32BE(buf: Uint8Array, off: number): number {
  if (off + 4 > buf.length) throw new CompactFragmentError("truncated u32");
  return (((buf[off]! << 24) >>> 0) + (buf[off + 1]! << 16) + (buf[off + 2]! << 8) + buf[off + 3]!) >>> 0;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function serializeCompactBody(args: {
  tokenSymbol: string;
  tokenPin?: LiveTokenPin;
  mode: SplitMode;
  theme?: EnvelopeTheme;
  distribution?: DistributionKind;
  createdAt: number;
  parentNullifier: string;
  shares: ShareResource[];
  message: string;
}): Uint8Array {
  if (args.shares.length < 1 || args.shares.length > 32) {
    throw new CompactFragmentError("share count must be 1..32");
  }
  const nfBytes = fromHexStr(normHex(args.parentNullifier));
  if (nfBytes.length !== 32) throw new CompactFragmentError("parentNullifier must be 32 bytes");

  const msgBytes = utf8(args.message.trim());
  if (msgBytes.length > MAX_MESSAGE_BYTES) {
    throw new CompactFragmentError(`greeting too long for compact URL fragment (max ${MAX_MESSAGE_BYTES} UTF-8 bytes)`);
  }

  const isLegacyUsdtUsdc = args.tokenSymbol === "USDT" || args.tokenSymbol === "USDC";
  const needsV3 =
    !isLegacyUsdtUsdc ||
    (args.theme !== undefined && args.theme !== "lunar") ||
    args.distribution !== undefined;

  const parts: Uint8Array[] = [];

  if (!needsV3) {
    // Byte-identical legacy v2 body for USDT/USDC without custom theme/distribution tag
    const tokenBit = args.tokenSymbol === "USDC" ? 1 : 0;
    const modeBit = args.mode === "equal" ? 2 : 0;
    const flags = tokenBit | modeBit;
    parts.push(
      new Uint8Array([COMPACT_FORMAT_VERSION_V2, flags]),
      writeU32BE(Math.trunc(args.createdAt)),
      nfBytes,
      new Uint8Array([args.shares.length]),
      new Uint8Array([msgBytes.length]),
      msgBytes,
    );
  } else {
    // v3 extended body: supports all 35 official BSC tokens (1-byte catalog index or raw 20-byte addr + decimals),
    // 3 envelope themes, and individual vs group distribution flag.
    const resolvedPin = args.tokenPin ?? findBscAssetBySymbol(args.tokenSymbol);
    if (!resolvedPin) {
      throw new CompactFragmentError(`unknown BSC asset symbol: ${args.tokenSymbol}`);
    }
    const catalogIdx = BSC_OFFICIAL_ASSETS.findIndex(
      a => a.address.toLowerCase() === resolvedPin.address.toLowerCase(),
    );
    const modeBit = args.mode === "equal" ? 2 : 0;
    const distBit = (args.distribution ?? (args.shares.length === 1 ? "individual" : "group")) === "individual" ? 4 : 0;
    const customTokenBit = catalogIdx < 0 ? 8 : 0;
    const flags = modeBit | distBit | customTokenBit;
    const themeByte = THEME_TO_BYTE[args.theme ?? "lunar"] ?? 0;

    parts.push(new Uint8Array([COMPACT_FORMAT_VERSION_V3, flags, themeByte]));
    if (catalogIdx >= 0) {
      parts.push(new Uint8Array([catalogIdx]));
    } else {
      const addr20 = fromHexStr(resolvedPin.address.replace(/^0x/i, ""));
      const symBytes = utf8(resolvedPin.symbol.slice(0, 16));
      if (addr20.length !== 20) throw new CompactFragmentError("invalid custom token address");
      parts.push(addr20, new Uint8Array([resolvedPin.decimals & 0xff, symBytes.length]), symBytes);
    }
    parts.push(
      writeU32BE(Math.trunc(args.createdAt)),
      nfBytes,
      new Uint8Array([args.shares.length]),
      new Uint8Array([msgBytes.length]),
      msgBytes,
    );
  }

  for (const s of args.shares) {
    const rand = base64.decode(s.randSeed);
    if (rand.length !== 32) throw new CompactFragmentError("share randSeed must be 32 bytes");
    const qty = BigInt(s.quantity);
    if (qty <= 0n) throw new CompactFragmentError("share quantity must be positive");
    parts.push(rand, encodeVarUint(qty));
  }
  return concat(parts);
}

/**
 * Encodes a Live BSC red packet into a self-contained compact URL `#fragment`.
 * - Without passphrase: `v2.<base64url(S || body)>`
 * - With passphrase: `v2p.<base64url(S_link || nonce12 || AES-GCM(manifestKey(S_eff), body))>`
 */
export function encodeCompactFragment(input: CompactPacketInput): string {
  if (input.S.length !== FROZEN.seedLength) throw new CompactFragmentError("seed must be 32 bytes");
  const body = serializeCompactBody(input);

  const pw = input.passphrase?.trim();
  if (pw && pw.length > 0) {
    const rng = input.rng ?? csprng;
    const effectiveSeed = passphraseSeed(input.S, pw);
    const key = manifestKey(effectiveSeed);
    const nonce = rng(new Uint8Array(12));
    const ct = gcm(key, nonce, COMPACT_AAD).encrypt(body);
    return `${COMPACT_PASSPHRASE_PREFIX}${toBase64Url(concat([input.S, nonce, ct]))}`;
  }
  return `${COMPACT_DIRECT_PREFIX}${toBase64Url(concat([input.S, body]))}`;
}

/**
 * Wraps an existing direct `v2.` compact fragment (containing `S_eff || body`) in an authenticated
 * `scrypt(N=2^17, r=8, p=1)` + `AES-256-GCM` passphrase envelope (`v2e.`).
 * Lets an already-funded on-chain packet be distributed safely with passphrase protection without
 * exposing `S_eff` or share metadata in public source or chat logs.
 */
export function encodeEncryptedCompactFragment(
  directV2Fragment: string,
  passphrase: string,
  opts: { salt?: Uint8Array; nonce?: Uint8Array; rng?: FillRandom } = {},
): string {
  const clean = directV2Fragment.trim().replace(/^#/, "");
  if (!clean.startsWith(COMPACT_DIRECT_PREFIX)) {
    throw new CompactFragmentError("encodeEncryptedCompactFragment requires a v2. direct fragment");
  }
  const pw = passphrase.trim();
  if (!pw) throw new CompactFragmentError("passphrase must be non-empty");
  let plainBytes: Uint8Array;
  try {
    plainBytes = fromBase64Url(clean.slice(COMPACT_DIRECT_PREFIX.length));
  } catch {
    throw new CompactFragmentError("invalid base64url in direct v2 fragment");
  }
  if (plainBytes.length < FROZEN.seedLength + 40) {
    throw new CompactFragmentError("direct v2 fragment too short");
  }
  const rng = opts.rng ?? csprng;
  const salt = opts.salt ?? rng(new Uint8Array(FROZEN.seedLength));
  const nonce = opts.nonce ?? rng(new Uint8Array(12));
  if (salt.length !== FROZEN.seedLength) throw new CompactFragmentError("salt must be 32 bytes");
  if (nonce.length !== 12) throw new CompactFragmentError("nonce must be 12 bytes");
  const key = manifestKey(passphraseSeed(salt, pw));
  const ct = gcm(key, nonce, COMPACT_ENCRYPTED_AAD).encrypt(plainBytes);
  return `${COMPACT_ENCRYPTED_PREFIX}${toBase64Url(concat([salt, nonce, ct]))}`;
}

/** Fast inspection without decrypting or running scrypt: detects v2 direct vs v2p/v2e passphrase vs legacy v1. */
export function classifyFragment(fragment: string): "v2-direct" | "v2-passphrase" | "v1-legacy" | "unknown" {
  const clean = fragment.trim().replace(/^#/, "");
  if (clean.startsWith(COMPACT_PASSPHRASE_PREFIX) || clean.startsWith(COMPACT_ENCRYPTED_PREFIX)) return "v2-passphrase";
  if (clean.startsWith(COMPACT_DIRECT_PREFIX)) return "v2-direct";
  if (/^[A-Za-z0-9_-]{43}(?:\.[A-Za-z0-9_-]{22})?$/.test(clean)) return "v1-legacy";
  return "unknown";
}

/**
 * Decodes a compact URL `#fragment` (both v2 USDT/USDC and v3 35-asset/themed bodies, plus v2p/v2e passphrase envelopes)
 * and deterministically reconstructs all `ShareResource`s using `S`, `parentNullifier`, and pinned BSC constants.
 */
export function decodeCompactFragment(
  fragment: string,
  opts: { passphrase?: string; pins?: LiveChainPins; assetCatalog?: readonly LiveTokenPin[] } = {},
): DecodedCompactPacket {
  const pins = opts.pins ?? LIVE_BSC_PINS;
  const catalog = opts.assetCatalog ?? BSC_OFFICIAL_ASSETS;
  const clean = fragment.trim().replace(/^#/, "");
  const isEncryptedWrap = clean.startsWith(COMPACT_ENCRYPTED_PREFIX);
  const isPassphrase = clean.startsWith(COMPACT_PASSPHRASE_PREFIX);
  const isDirect = clean.startsWith(COMPACT_DIRECT_PREFIX);
  if (!isEncryptedWrap && !isPassphrase && !isDirect) throw new CompactFragmentError("not a v2 compact fragment");

  const payloadStr = isEncryptedWrap
    ? clean.slice(COMPACT_ENCRYPTED_PREFIX.length)
    : isPassphrase
      ? clean.slice(COMPACT_PASSPHRASE_PREFIX.length)
      : clean.slice(COMPACT_DIRECT_PREFIX.length);
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(payloadStr);
  } catch {
    throw new CompactFragmentError("invalid base64url in compact fragment");
  }
  if (raw.length < FROZEN.seedLength + 40) throw new CompactFragmentError("compact fragment too short");

  const seedPart = raw.subarray(0, FROZEN.seedLength);
  let effectiveSeed: Uint8Array;
  let body: Uint8Array;

  if (isEncryptedWrap) {
    const pw = opts.passphrase?.trim();
    if (!pw) throw new CompactFragmentError("PASSPHRASE_REQUIRED");
    if (raw.length < FROZEN.seedLength + 12 + 16 + FROZEN.seedLength) {
      throw new CompactFragmentError("truncated encrypted passphrase envelope");
    }
    const key = manifestKey(passphraseSeed(seedPart, pw));
    const nonce = raw.subarray(FROZEN.seedLength, FROZEN.seedLength + 12);
    const ct = raw.subarray(FROZEN.seedLength + 12);
    let plain: Uint8Array;
    try {
      plain = gcm(key, nonce, COMPACT_ENCRYPTED_AAD).decrypt(ct);
    } catch {
      throw new CompactFragmentError("WRONG_PASSPHRASE");
    }
    if (plain.length < FROZEN.seedLength + 40) {
      throw new CompactFragmentError("decrypted fragment too short");
    }
    effectiveSeed = plain.subarray(0, FROZEN.seedLength);
    body = plain.subarray(FROZEN.seedLength);
  } else if (isPassphrase) {
    const pw = opts.passphrase?.trim();
    if (!pw) throw new CompactFragmentError("PASSPHRASE_REQUIRED");
    if (raw.length < FROZEN.seedLength + 12 + 16) throw new CompactFragmentError("truncated passphrase envelope");
    effectiveSeed = passphraseSeed(seedPart, pw);
    const key = manifestKey(effectiveSeed);
    const nonce = raw.subarray(FROZEN.seedLength, FROZEN.seedLength + 12);
    const ct = raw.subarray(FROZEN.seedLength + 12);
    try {
      body = gcm(key, nonce, COMPACT_AAD).decrypt(ct);
    } catch {
      throw new CompactFragmentError("WRONG_PASSPHRASE");
    }
  } else {
    effectiveSeed = seedPart;
    body = raw.subarray(FROZEN.seedLength);
  }

  let pos = 0;
  const version = body[pos++];
  if (version !== COMPACT_FORMAT_VERSION_V2 && version !== COMPACT_FORMAT_VERSION_V3) {
    throw new CompactFragmentError(`unsupported compact version ${version}`);
  }

  const flags = body[pos++]!;
  const mode: SplitMode = (flags & 2) === 2 ? "equal" : "random";
  let token: LiveTokenPin;
  let theme: EnvelopeTheme = "lunar";
  let explicitDistribution: DistributionKind | undefined;

  if (version === COMPACT_FORMAT_VERSION_V2) {
    const tokenSymbol: "USDT" | "USDC" = (flags & 1) === 1 ? "USDC" : "USDT";
    token = pins.tokens[tokenSymbol];
  } else {
    if (pos + 2 > body.length) throw new CompactFragmentError("truncated v3 header");
    const themeByte = body[pos++]!;
    theme = BYTE_TO_THEME[themeByte] ?? "lunar";
    explicitDistribution = (flags & 4) === 4 ? "individual" : "group";
    const isCustomToken = (flags & 8) === 8;
    if (!isCustomToken) {
      const idx = body[pos++]!;
      const resolved = BSC_OFFICIAL_ASSETS[idx];
      if (!resolved) throw new CompactFragmentError(`unknown official BSC asset index ${idx}`);
      token = resolved;
    } else {
      if (pos + 22 > body.length) throw new CompactFragmentError("truncated custom token header");
      const addrHex = `0x${toHexStr(body.subarray(pos, pos + 20))}` as `0x${string}`;
      pos += 20;
      const decimals = body[pos++]!;
      const symLen = body[pos++]!;
      if (symLen < 1 || symLen > 16 || pos + symLen > body.length) {
        throw new CompactFragmentError("invalid custom token symbol length");
      }
      const sym = new TextDecoder("utf-8", { fatal: true }).decode(body.subarray(pos, pos + symLen));
      pos += symLen;
      token = findBscAssetByAddress(addrHex, catalog) ?? {
        symbol: sym,
        name: sym,
        address: addrHex,
        decimals,
        feeEnabled: true,
      };
    }
  }

  const createdAt = readU32BE(body, pos);
  pos += 4;

  if (pos + 32 + 2 > body.length) throw new CompactFragmentError("truncated compact header");
  const parentNfBytes = body.subarray(pos, pos + 32);
  pos += 32;
  const parentNullifier = toHexStr(parentNfBytes);
  const N = body[pos++]!;
  if (N < 1 || N > 32) throw new CompactFragmentError("invalid share count in compact fragment");
  const msgLen = body[pos++]!;
  if (msgLen > MAX_MESSAGE_BYTES || pos + msgLen > body.length) throw new CompactFragmentError("invalid message length");
  const message = new TextDecoder("utf-8", { fatal: true }).decode(body.subarray(pos, pos + msgLen));
  pos += msgLen;

  const distribution: DistributionKind = explicitDistribution ?? (N === 1 ? "individual" : "group");

  const logicRefB64 = base64.encode(fromHexStr(normHex(pins.transferLogicVerifyingKey)));
  const labelRefB64 = base64.encode(
    calculateLabelRef(pins.forwarder.toLowerCase() as `0x${string}`, token.address.toLowerCase() as `0x${string}`).toBytes(),
  );
  const parentNfDigest = Digest.fromBytes(new Uint8Array(parentNfBytes));

  const shares: ShareResource[] = [];
  const amounts: bigint[] = [];
  let total = 0n;

  for (let i = 0; i < N; i++) {
    if (pos + 32 >= body.length) throw new CompactFragmentError("truncated share entry");
    const randSeed = body.subarray(pos, pos + 32);
    pos += 32;
    const decoded = decodeVarUint(body, pos);
    const qty = decoded.value;
    pos = decoded.next;
    if (qty <= 0n) throw new CompactFragmentError("zero share quantity");

    const kr = shareKeyring(effectiveSeed, i);
    const pub = extractUserPublicKeys(kr);
    const valueRefB64 = base64.encode(
      calculateValueRefFromAuth(
        new AuthorityVerifyingKey(pub.authorityPublicKey),
        `0x${toHexStr(pub.encryptionPublicKey)}`,
      ).toBytes(),
    );
    const nkCommitB64 = base64.encode(new NullifierKey(kr.nullifierKeyPair.nk).commit().inner().toBytes());
    const nonceB64 = base64.encode(deriveNonceFromNullifiers(i, [parentNfDigest]).toBytes());
    const randSeedB64 = base64.encode(new Uint8Array(randSeed));
    const encoded = {
      isEphemeral: false,
      quantity: qty,
      logicRef: logicRefB64,
      labelRef: labelRefB64,
      valueRef: valueRefB64,
      nonce: nonceB64,
      randSeed: randSeedB64,
      nkCommitment: nkCommitB64,
    };
    // Round-trip through SDK Resource.decode to validate every field structurally
    const enc = Resource.decode(encoded).encode();
    shares.push({ ...enc, quantity: enc.quantity.toString(10) });
    amounts.push(qty);
    total += qty;
  }

  if (pos !== body.length) throw new CompactFragmentError("trailing bytes in compact fragment");

  return {
    S: new Uint8Array(effectiveSeed),
    passphraseProtected: isPassphrase || isEncryptedWrap,
    token,
    pins,
    mode,
    theme,
    distribution,
    createdAt,
    parentNullifier,
    N,
    total,
    amounts,
    shares,
    message,
  };
}
