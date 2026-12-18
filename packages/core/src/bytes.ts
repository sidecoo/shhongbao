import { base64urlnopad } from "@scure/base";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

export const toBase64Url = (b: Uint8Array): string => base64urlnopad.encode(b);
export const fromBase64Url = (s: string): Uint8Array => base64urlnopad.decode(s);
export const toHexStr = (b: Uint8Array): string => bytesToHex(b);
export const fromHexStr = (s: string): Uint8Array => hexToBytes(s.startsWith("0x") ? s.slice(2) : s);
export const normHex = (s: string): string => (s.startsWith("0x") ? s.slice(2) : s).toLowerCase();
export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** Source of randomness with the shape of `crypto.getRandomValues`. Injectable for tests. */
export type FillRandom = (buf: Uint8Array) => Uint8Array;
export const csprng: FillRandom = buf => globalThis.crypto.getRandomValues(buf);

/** Uniform bigint in [0, maxInclusive] by rejection sampling. */
export function randomBigIntInclusive(maxInclusive: bigint, rng: FillRandom = csprng): bigint {
  if (maxInclusive < 0n) throw new RangeError("max must be >= 0");
  if (maxInclusive === 0n) return 0n;
  const range = maxInclusive + 1n;
  const bits = range.toString(2).length;
  const nBytes = Math.ceil(bits / 8);
  const excess = nBytes * 8 - bits;
  for (;;) {
    const buf = rng(new Uint8Array(nBytes));
    let v = 0n;
    for (const x of buf) v = (v << 8n) | BigInt(x);
    v >>= BigInt(excess);
    if (v < range) return v;
  }
}
