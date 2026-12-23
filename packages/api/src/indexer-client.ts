import { ApiResponseError } from "./errors.js";
import { HttpClient, type ClientOptions, type RequestOptions } from "./http.js";
import { INDEXER_DISCOVERY_HEADER, IndexerPaths, type ApiVersion } from "./paths.js";
import type {
  IndexerAddKeysResponse, IndexerHealthResponse, IndexerKeypair, IndexerResourcesResponse, NullifyingTransactionsResponse,
} from "./types.js";

export interface IndexerClientOptions extends ClientOptions {
  /**
   * Galileo indexer wire format:
   * - `"v2"` (default, aligned with upstream `anoma/anoma-app-sdk#90` / `galileo.v2.prod.heliax.app`):
   *   sends `GET /tags` with `x-discovery-key` header; unknown keys return `401` and can auto-register via `POST /add_key`.
   * - `"v1"` (legacy backward-compatibility): sends `GET /tags/:encodedKey` in URL path.
   */
  apiVersion?: ApiVersion;
}

export interface IndexerResourcesOptions extends RequestOptions {
  /**
   * When provided in v2 mode and `GET /tags` returns `401` (key not yet registered on Galileo v2),
   * automatically registers `{ public_key, secret_key }` via `POST /add_key` and retries `GET /tags` once.
   */
  discoveryPublicKey?: string;
}

/** Every method that takes a discovery PRIVATE key registers it as a secret, so errors and logs never show it. */
export class IndexerClient extends HttpClient {
  private readonly apiVersion: ApiVersion;

  constructor(o: IndexerClientOptions) {
    super(o);
    this.apiVersion = o.apiVersion ?? "v2";
  }

  health(o?: RequestOptions): Promise<IndexerHealthResponse> {
    return this.get(IndexerPaths.health, o);
  }

  addKeys(keypair: IndexerKeypair, o: RequestOptions = {}): Promise<IndexerAddKeysResponse> {
    return this.post(IndexerPaths.addKeys, keypair, { ...o, secrets: [...(o.secrets ?? []), keypair.secret_key] });
  }

  /**
   * Resources discoverable with this key.
   * - v2 (default, PR #90): `GET /tags` with `x-discovery-key` header; auto-registers via `POST /add_key` on `401` when `discoveryPublicKey` is provided.
   * - v1 (legacy): `GET /tags/:encodedKey` with URL-encoded secret masked in every error and log.
   */
  async resources(discoveryPrivateKey: string, o: IndexerResourcesOptions = {}): Promise<IndexerResourcesResponse> {
    if (this.apiVersion === "v1") {
      const encoded = encodeURIComponent(discoveryPrivateKey);
      return this.get(`${IndexerPaths.tags}/${encoded}`, {
        ...o,
        secrets: [...(o.secrets ?? []), discoveryPrivateKey, encoded],
      });
    }

    if (/[\r\n]/.test(discoveryPrivateKey)) {
      throw new RangeError("discoveryPrivateKey must not contain CR/LF header control characters");
    }

    const reqOpts: RequestOptions = {
      ...o,
      headers: {
        ...(o.headers ?? {}),
        [INDEXER_DISCOVERY_HEADER]: discoveryPrivateKey,
      },
      secrets: [...(o.secrets ?? []), discoveryPrivateKey],
    };

    try {
      return await this.get<IndexerResourcesResponse>(IndexerPaths.tags, reqOpts);
    } catch (err) {
      if (
        err instanceof ApiResponseError &&
        err.status === 401 &&
        typeof o.discoveryPublicKey === "string" &&
        o.discoveryPublicKey.trim().length > 0
      ) {
        await this.addKeys(
          { public_key: o.discoveryPublicKey.trim(), secret_key: discoveryPrivateKey },
          { signal: o.signal, secrets: o.secrets },
        );
        return this.get<IndexerResourcesResponse>(IndexerPaths.tags, reqOpts);
      }
      throw err;
    }
  }

  /** Convenience helper aligned with PR #90: fetches `GET /tags` and auto-registers on `401` via `POST /add_key`. */
  ensureAndFetchResources(keypair: IndexerKeypair, o: RequestOptions = {}): Promise<IndexerResourcesResponse> {
    return this.resources(keypair.secret_key, { ...o, discoveryPublicKey: keypair.public_key });
  }

  /** Subset of `nullifiers` already consumed on chain, with the consuming transaction. Nullifiers are public tags. */
  nullifyingTransactions(nullifiers: string[], o?: RequestOptions): Promise<NullifyingTransactionsResponse> {
    return this.post(IndexerPaths.nullifyingTransactions, { nullifiers }, o);
  }
}
