import type { KVStore } from "./types.js";

/** In-memory KV store for Vitest integration tests and browser simulation (records expirationTtl). */
export class MemoryKV implements KVStore {
  private readonly store = new Map<string, string>();
  private readonly ttls = new Map<string, number | undefined>();

  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
    this.store.set(key, value);
    this.ttls.set(key, options?.expirationTtl);
  }

  ttlOf(key: string): number | undefined {
    return this.ttls.get(key);
  }

  size(): number {
    return this.store.size;
  }

  keys(): string[] {
    return [...this.store.keys()];
  }

  rawDump(): Record<string, string> {
    return Object.fromEntries(this.store.entries());
  }
}
