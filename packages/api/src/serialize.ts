/**
 * Serialisation layer: SDK 2.0 `Parameters` (ordered `resources[]`) <-> request body.
 *
 * Confirmed live on BSC mainnet against `https://pay.v2.prod.heliax.app/transactions/bsc` (v2.8.0, 2026-12-19):
 *   - 1->1 Permit2 Wrap:       0x6d7ffe56787019898a1265c2ef8424f8ebe7639aaad5ded4af8f3cd570eac7d4
 *   - 1->3+fee Shielded Split: 0x9a0c8358cae84da242cdf14e9dd7d51193a0f3dcb9664b755db24324f803d808
 *   - Zero-gas Unwrap Claim:   0x5246b1051db5da8d20e64829f8b6d1705a039f904a7cbf1024fbeb03658d0d21
 *   - Zero-fee Shielded Claim: 0xfd9af1c3e0d6e233e1ceedf9538fd214419cc5decfb6d702495a1440e5ca6fc6
 *   - Recipient Unwrap:        0xd617c05052d7f891348cfc2c3d70fb85e6db8a1a85fcc0561a7761e8cee50a4f
 *   - Sender Reclaim:          0x93a339d6544eb77812e4f3ee13ce20cbc2c1dac678397ea0c5ffa8145e2b56f9
 *
 * Single ordered `resources[]` array; each entry `{consumed}` or `{created}` with `resource` keys in snake_case,
 * outer fields in camelCase, and bigint values serialised as decimal strings.
 */
import type { Parameters, ParametersResource } from "@anomaorg/anoma-app-sdk";

export const WIRE_FORMAT_CONFIRMED = true;

const camelToSnake = (k: string): string => k.replace(/[A-Z]/g, c => `_${c.toLowerCase()}`).replace(/^_/, "");
const snakeToCamel = (k: string): string => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

/** Deep copy; bigint -> decimal string; Uint8Array is rejected (the SDK already encodes bytes as base64). */
function plain(v: unknown): unknown {
  if (typeof v === "bigint") return v.toString(10);
  if (v instanceof Uint8Array) throw new TypeError("unexpected raw bytes in Parameters");
  if (Array.isArray(v)) return v.map(plain);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
  return v;
}

const mapKeys = (o: Record<string, unknown>, f: (k: string) => string): Record<string, unknown> =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [f(k), v]));

export interface WireResourceEntry { resource: Record<string, unknown>; [k: string]: unknown }
export type WireParametersResource = { consumed: WireResourceEntry } | { created: WireResourceEntry };
export interface WireParameters { resources: WireParametersResource[] }

function entryToWire(e: object): WireResourceEntry {
  const { resource, ...rest } = e as { resource: Record<string, unknown> };
  return { ...(plain(rest) as Record<string, unknown>), resource: mapKeys(plain(resource) as Record<string, unknown>, camelToSnake) };
}

export function serializeParameters(p: Parameters): WireParameters {
  return {
    resources: p.resources.map((r): WireParametersResource =>
      "consumed" in r ? { consumed: entryToWire(r.consumed) } : { created: entryToWire(r.created) }),
  };
}

function entryFromWire(e: WireResourceEntry): Record<string, unknown> {
  const { resource, ...rest } = e;
  const res = mapKeys(resource, snakeToCamel);
  if (typeof res.quantity === "string" || typeof res.quantity === "number") res.quantity = BigInt(res.quantity);
  return { ...rest, resource: res };
}

/** Inverse of {@link serializeParameters} for the fields it controls (used by the mock backend and round-trip tests). */
export function deserializeParameters(w: unknown): Parameters {
  const bad = (): never => { throw new TypeError("malformed Parameters body"); };
  if (w === null || typeof w !== "object" || !Array.isArray((w as WireParameters).resources)) return bad();
  const resources = (w as WireParameters).resources.map((r): ParametersResource => {
    if (r === null || typeof r !== "object") return bad();
    const hasC = "consumed" in r;
    const hasR = "created" in r;
    if (hasC === hasR) return bad();
    const body = (hasC ? (r as { consumed: WireResourceEntry }).consumed : (r as { created: WireResourceEntry }).created);
    if (body === null || typeof body !== "object" || typeof body.resource !== "object" || body.resource === null) return bad();
    const e = entryFromWire(body);
    return (hasC ? { consumed: e } : { created: e }) as unknown as ParametersResource;
  });
  return { resources };
}
