import { createUserKeyringFromIkm, encodePayAddress, extractUserPublicKeys, type UserKeyring } from "@anomaorg/anoma-app-sdk";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { scrypt } from "@noble/hashes/scrypt";
import { csprng, fromBase64Url, toBase64Url, utf8 } from "./bytes.js";

/** Frozen constants (spec 3.1). Changing any of them requires a v2 and keeping v1 decoding. */
export const FROZEN = Object.freeze({
  hkdfSalt: "shhongbao/v1",
  shareInfoPrefix: "share/",
  manifestInfo: "manifest",
  idInfo: "id",
  passphraseInfo: "passphrase",
  keyringSalt: "anoma-pay:keyring-seed",
  seedLength: 32,
  idLength: 16,
  scrypt: Object.freeze({ N: 2 ** 17, r: 8, p: 1, dkLen: 32 }),
});

const checkSeed = (S: Uint8Array): void => {
  if (S.length !== FROZEN.seedLength) throw new RangeError(`seed must be ${FROZEN.seedLength} bytes`);
};
const okIndex = (i: number): void => {
  if (!Number.isSafeInteger(i) || i < 0) throw new RangeError("share index must be a non-negative integer");
};

export const randomSeed = (rng = csprng): Uint8Array => rng(new Uint8Array(FROZEN.seedLength));

const h = (S: Uint8Array, info: string, len: number): Uint8Array =>
  hkdf(sha256, S, utf8(FROZEN.hkdfSalt), utf8(info), len);

/** ikm_i = HKDF-SHA256(S, salt="shhongbao/v1", info="share/"+decimal(i), 32). */
export function shareIkm(S: Uint8Array, i: number): Uint8Array {
  checkSeed(S);
  okIndex(i);
  return h(S, `${FROZEN.shareInfoPrefix}${i.toString(10)}`, 32);
}

/** K_i = createUserKeyringFromIkm(ikm_i, "anoma-pay:keyring-seed"). Needs the SDK initialised. */
export function shareKeyring(S: Uint8Array, i: number): UserKeyring {
  return createUserKeyringFromIkm(shareIkm(S, i) as Uint8Array<ArrayBuffer>, FROZEN.keyringSalt);
}

export const sharePayAddress = (S: Uint8Array, i: number): string =>
  encodePayAddress(extractUserPublicKeys(shareKeyring(S, i)));

export function manifestKey(S: Uint8Array): Uint8Array {
  checkSeed(S);
  return h(S, FROZEN.manifestInfo, 32);
}

/** id = base64url(HKDF(S, "shhongbao/v1", "id", 16)). */
export function manifestId(S: Uint8Array): string {
  checkSeed(S);
  return toBase64Url(h(S, FROZEN.idInfo, FROZEN.idLength));
}

/**
 * Passphrase envelope (P1): S = HKDF(scrypt(NFKC(passphrase), salt=S_link, N=2^17, r=8, p=1, 32) || S_link).
 * The spec does not name the HKDF salt/info for this step; we use salt "shhongbao/v1", info "passphrase".
 */
export function passphraseSeed(S_link: Uint8Array, passphrase: string): Uint8Array {
  checkSeed(S_link);
  const stretched = scrypt(utf8(passphrase.normalize("NFKC")), S_link, { ...FROZEN.scrypt, maxmem: 2 ** 28 });
  const ikm = new Uint8Array(stretched.length + S_link.length);
  ikm.set(stretched, 0);
  ikm.set(S_link, stretched.length);
  return h(ikm, FROZEN.passphraseInfo, FROZEN.seedLength);
}

export const encodeLink = (S: Uint8Array): string => (checkSeed(S), toBase64Url(S));

const SENDER_PIN_PREFIX = "shhongbao/v1/sender-pin:";
const SENDER_PIN_BYTES = 16;
const SENDER_PIN_REGEX = /^[A-Za-z0-9_-]{22}$/;

/** 128-bit fingerprint of the sender's compressed manifest-signing public key (bound into anchored share links). */
export function senderKeyFingerprint(compressedPubKeyHex: string): string {
  const clean = compressedPubKeyHex.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{66}$/.test(clean)) throw new RangeError("compressed public key must be 33 bytes (66 hex chars)");
  return toBase64Url(sha256(utf8(`${SENDER_PIN_PREFIX}${clean}`)).subarray(0, SENDER_PIN_BYTES));
}

/** Anchored link fragment (`<base64url(S)>.<senderKeyPin>`), binding the manifest signer to the URL fragment (SHB-M01). */
export function encodeAnchoredLink(S: Uint8Array, senderPubKeyHex: string): string {
  return `${encodeLink(S)}.${senderKeyFingerprint(senderPubKeyHex)}`;
}

/** Accepts the URL fragment with or without a leading "#". Supports bare `<S>` or anchored `<S>.<pin>`. */
export function decodeAnchoredLink(fragment: string): { S: Uint8Array; senderPubKeyPin?: string } {
  const raw = fragment.startsWith("#") ? fragment.slice(1) : fragment;
  const dot = raw.indexOf(".");
  const seedPart = dot >= 0 ? raw.slice(0, dot) : raw;
  const pinPart = dot >= 0 ? raw.slice(dot + 1) : undefined;
  let S: Uint8Array;
  try {
    S = fromBase64Url(seedPart);
  } catch {
    throw new Error("invalid link fragment");
  }
  if (S.length !== FROZEN.seedLength) throw new Error("invalid link fragment");
  if (pinPart !== undefined) {
    if (!SENDER_PIN_REGEX.test(pinPart)) throw new Error("invalid link sender anchor");
    return { S, senderPubKeyPin: pinPart };
  }
  return { S };
}

/** Accepts the URL fragment with or without a leading "#" (bare `<S>` or anchored `<S>.<pin>`). */
export function decodeLink(fragment: string): Uint8Array {
  return decodeAnchoredLink(fragment).S;
}
