import { HttpClient, type RequestOptions } from "./http.js";
import { IndexerPaths } from "./paths.js";
import type {
  IndexerAddKeysResponse, IndexerHealthResponse, IndexerKeypair, IndexerResourcesResponse, NullifyingTransactionsResponse,
} from "./types.js";

/** Every method that takes a discovery PRIVATE key registers it as a secret, so errors and logs never show it. */
export class IndexerClient extends HttpClient {
  health(o?: RequestOptions): Promise<IndexerHealthResponse> {
    return this.get(IndexerPaths.health, o);
  }

  addKeys(keypair: IndexerKeypair, o: RequestOptions = {}): Promise<IndexerAddKeysResponse> {
    return this.post(IndexerPaths.addKeys, keypair, { ...o, secrets: [...(o.secrets ?? []), keypair.secret_key] });
  }

  /** Resources discoverable with this key. The key is in the URL path; it is masked in every error. */
  resources(discoveryPrivateKey: string, o: RequestOptions = {}): Promise<IndexerResourcesResponse> {
    const encoded = encodeURIComponent(discoveryPrivateKey);
    return this.get(`${IndexerPaths.tags}/${encoded}`, {
      ...o,
      secrets: [...(o.secrets ?? []), discoveryPrivateKey, encoded],
    });
  }

  /** Subset of `nullifiers` already consumed on chain, with the consuming transaction. Nullifiers are public tags. */
  nullifyingTransactions(nullifiers: string[], o?: RequestOptions): Promise<NullifyingTransactionsResponse> {
    return this.post(IndexerPaths.nullifyingTransactions, { nullifiers }, o);
  }
}
