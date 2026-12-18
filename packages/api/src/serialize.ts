/**
 * Serialisation layer: SDK 2.0 `Parameters` (ordered `resources[]`) <-> request body.
 *
 * THE WIRE FORMAT IS NOT CONFIRMED. The only known format is the pre-1.0 one (`consumedResources` / `createdResources`,
 * resource fields in snake_case, bigint as a number/string). This module keeps the 2.0 order (a single ordered list,
 * each entry `{consumed: ...}` or `{created: ...}`) and applies the old snake_case rule to the `resource` object only
 * (as the old client did). Everything outside the `resource` object is passed through, bigint -> decimal string.
 * When Heliax confirms the real format, this is the only file that changes.
 */
import type { Parameters, ParametersResource } from "@anomaorg/anoma-app-sdk";

export const WIRE_FORMAT_CONFIRMED = false;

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
