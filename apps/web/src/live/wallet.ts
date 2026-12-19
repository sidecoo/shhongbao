import {
  LIVE_BSC_PINS,
  PA_SELECTORS,
  PERMIT2_ADDRESS,
  encodeNonceBitmapCall,
  evaluateAdapterHealth,
  isPermit2NonceUsed,
  type AdapterHealth,
  type Permit2TypedData,
} from "@anomapay/core";

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export interface DiscoveredWallet {
  id: string;
  name: string;
  /** Strictly `data:image/` URI only (empty string if rejected for XSS safety). */
  icon: string;
  provider: Eip1193Provider;
}

export class WalletRpcError extends Error {
  readonly code:
    | "no_wallet"
    | "rejected"
    | "wrong_chain"
    | "paused"
    | "adapter_unreadable"
    | "revert"
    | "timeout"
    | "rpc";
  constructor(
    code: WalletRpcError["code"],
    message: string,
  ) {
    super(message);
    this.name = "WalletRpcError";
    this.code = code;
  }
}

function safeIcon(icon: unknown): string {
  if (typeof icon !== "string") return "";
  const trimmed = icon.trim();
  // Strict allowlist: raster or clean data:image only (no javascript:, http:, or untrusted remote URLs)
  if (/^data:image\/(?:png|jpeg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return trimmed;
  }
  return "";
}

/**
 * Discovers browser wallets via EIP-6963 (`eip6963:announceProvider`) with `window.ethereum` fallback.
 * Waits `waitMs` (default 120ms) to collect multi-wallet announcements cleanly.
 */
export async function discoverWallets(waitMs = 120): Promise<DiscoveredWallet[]> {
  if (typeof window === "undefined") return [];
  const found = new Map<string, DiscoveredWallet>();

  const onAnnounce = (ev: Event) => {
    const detail = (ev as CustomEvent<{ info?: { uuid?: string; rdns?: string; name?: string; icon?: string }; provider?: Eip1193Provider }>).detail;
    if (!detail?.provider || typeof detail.provider.request !== "function") return;
    const id = detail.info?.rdns || detail.info?.uuid || detail.info?.name || `wallet-${found.size}`;
    if (!found.has(id)) {
      found.set(id, {
        id,
        name: typeof detail.info?.name === "string" && detail.info.name.trim() ? detail.info.name.trim().slice(0, 48) : "Injected Wallet",
        icon: safeIcon(detail.info?.icon),
        provider: detail.provider,
      });
    }
  };

  window.addEventListener("eip6963:announceProvider", onAnnounce);
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  await new Promise(resolve => setTimeout(resolve, waitMs));
  window.removeEventListener("eip6963:announceProvider", onAnnounce);

  if (found.size === 0) {
    const legacy = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
    if (legacy && typeof legacy.request === "function") {
      found.set("injected-ethereum", {
        id: "injected-ethereum",
        name: "Browser Wallet",
        icon: "",
        provider: legacy,
      });
    }
  }
  return [...found.values()];
}

function errCodeOf(err: unknown): number | undefined {
  if (!err || typeof err !== "object") return undefined;
  const e = err as { code?: unknown; data?: { originalError?: { code?: unknown } }; cause?: { code?: unknown } };
  if (typeof e.code === "number") return e.code;
  if (typeof e.data?.originalError?.code === "number") return e.data.originalError.code;
  if (typeof e.cause?.code === "number") return e.cause.code;
  return undefined;
}

async function rpcRequest<T>(provider: Eip1193Provider, method: string, params?: unknown[]): Promise<T> {
  try {
    return (await provider.request(params ? { method, params } : { method })) as T;
  } catch (err) {
    const code = errCodeOf(err);
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 4001 || /user rejected|user denied|rejected the request/i.test(msg)) {
      throw new WalletRpcError("rejected", "Wallet request was rejected.");
    }
    throw err;
  }
}

export async function connectWalletAccount(provider: Eip1193Provider): Promise<`0x${string}`> {
  const accounts = await rpcRequest<string[]>(provider, "eth_requestAccounts");
  const addr = accounts?.[0];
  if (!addr || !/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    throw new WalletRpcError("no_wallet", "No EVM account returned by wallet.");
  }
  return addr as `0x${string}`;
}

export async function ensureBscChain(provider: Eip1193Provider): Promise<void> {
  const targetHex = "0x38"; // 56
  try {
    await rpcRequest(provider, "wallet_switchEthereumChain", [{ chainId: targetHex }]);
  } catch (err) {
    if (err instanceof WalletRpcError && err.code === "rejected") throw err;
    const code = errCodeOf(err);
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 4902 || code === -32603 || /unrecognized chain|unknown chain/i.test(msg)) {
      await rpcRequest(provider, "wallet_addEthereumChain", [
        {
          chainId: targetHex,
          chainName: "BNB Smart Chain",
          nativeCurrency: { name: "BNB", symbol: "BNB", decimals: 18 },
          rpcUrls: [...LIVE_BSC_PINS.publicRpcUrls],
          blockExplorerUrls: ["https://bscscan.com"],
        },
      ]);
      await rpcRequest(provider, "wallet_switchEthereumChain", [{ chainId: targetHex }]);
    } else {
      throw new WalletRpcError("wrong_chain", `Could not switch wallet to BNB Smart Chain (chainId 56): ${msg}`);
    }
  }
  const actualHex = await rpcRequest<string>(provider, "eth_chainId");
  if (typeof actualHex !== "string" || Number.parseInt(actualHex, 16) !== 56) {
    throw new WalletRpcError("wrong_chain", "Wallet is not on BNB Smart Chain (chainId 56).");
  }
}

const word = (v: bigint | string): string =>
  (typeof v === "bigint" ? v.toString(16) : v.toLowerCase().replace(/^0x/, "")).padStart(64, "0");

async function readUint(provider: Eip1193Provider, to: string, data: string): Promise<bigint> {
  const out = await rpcRequest<string>(provider, "eth_call", [{ to, data }, "latest"]);
  if (typeof out !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(out)) {
    throw new WalletRpcError("rpc", `Unexpected eth_call response from ${to}.`);
  }
  return BigInt(out);
}

export const readTokenDecimals = (provider: Eip1193Provider, token: string): Promise<number> =>
  readUint(provider, token, "0x313ce567").then(v => Number(v));

export const readTokenBalance = (provider: Eip1193Provider, token: string, owner: string): Promise<bigint> =>
  readUint(provider, token, `0x70a08231${word(owner)}`);

export const readTokenAllowance = (provider: Eip1193Provider, token: string, owner: string, spender: string): Promise<bigint> =>
  readUint(provider, token, `0xdd62ed3e${word(owner)}${word(spender)}`);

export async function readAdapterHealthFromWallet(provider: Eip1193Provider, paAddress = LIVE_BSC_PINS.protocolAdapter): Promise<AdapterHealth> {
  const callOne = (data: string) =>
    provider.request({ method: "eth_call", params: [{ to: paAddress, data }, "latest"] }).catch(() => null);
  const [paused, verifierPaused, selector] = await Promise.all([
    callOne(PA_SELECTORS.paused),
    callOne(PA_SELECTORS.riscZeroVerifierPaused),
    callOne(PA_SELECTORS.riscZeroVerifierSelector),
  ]);
  return evaluateAdapterHealth({ paused, verifierPaused, selector });
}

export async function assertAdapterHealthy(provider: Eip1193Provider): Promise<string> {
  const health = await readAdapterHealthFromWallet(provider);
  if (!health.ok) {
    throw new WalletRpcError(health.reason === "unreadable" ? "adapter_unreadable" : "paused", health.detail);
  }
  return health.verifierSelector;
}

/** Exact-amount ERC-20 `approve(PERMIT2, exactUnits)` — NEVER unlimited approval. */
export async function approveExactPermit2(
  provider: Eip1193Provider,
  args: { token: string; owner: string; amount: bigint; signal?: AbortSignal },
): Promise<string> {
  const data = `0x095ea7b3${word(PERMIT2_ADDRESS)}${word(args.amount)}`;
  const txHash = await rpcRequest<string>(provider, "eth_sendTransaction", [{ from: args.owner, to: args.token, data }]);
  if (typeof txHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new WalletRpcError("rpc", "Wallet did not return a valid approval transaction hash.");
  }
  for (let i = 0; i < 90; i++) {
    if (args.signal?.aborted) throw new WalletRpcError("timeout", "Approval confirmation aborted.");
    const receipt = (await provider.request({ method: "eth_getTransactionReceipt", params: [txHash] }).catch(() => null)) as
      | { status?: string }
      | null;
    if (receipt?.status === "0x1") return txHash;
    if (receipt?.status === "0x0") throw new WalletRpcError("revert", "ERC-20 approve transaction reverted on BSC.");
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  throw new WalletRpcError("timeout", "Timed out waiting for ERC-20 approve receipt on BSC.");
}

export async function signPermit2TypedData(
  provider: Eip1193Provider,
  owner: string,
  typedData: Permit2TypedData,
): Promise<`0x${string}`> {
  const sig = await rpcRequest<string>(provider, "eth_signTypedData_v4", [owner, JSON.stringify(typedData)]);
  if (typeof sig !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    throw new WalletRpcError("rpc", "Wallet returned an invalid 65-byte EIP-712 signature.");
  }
  return sig as `0x${string}`;
}

/** Reads ERC-20 `decimals()` via public BSC RPC (used when no wallet provider is connected; L3 fix). */
export async function readTokenDecimalsRpc(
  token: string,
  rpcUrls: readonly string[] = LIVE_BSC_PINS.publicRpcUrls,
  fetchFn: typeof fetch = fetch,
): Promise<number> {
  let lastErr: unknown;
  for (const rpcUrl of rpcUrls) {
    try {
      const res = await fetchFn(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: token, data: "0x313ce567" }, "latest"] }),
      });
      if (!res.ok) throw new Error(`BSC RPC HTTP ${res.status}`);
      const payload = (await res.json()) as { result?: string; error?: { message?: string } };
      if (payload.error || !payload.result || !/^0x[0-9a-fA-F]{64}$/.test(payload.result)) {
        throw new Error(payload.error?.message ?? "unexpected decimals() response");
      }
      return Number(BigInt(payload.result));
    } catch (err) {
      lastErr = err;
    }
  }
  throw new WalletRpcError("rpc", `Failed to verify on-chain token decimals(): ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`);
}

/**
 * Fail-closed dual-RPC check of `Permit2.nonceBitmap(owner, wordPos)` (H2 fix).
 * Queries multiple BSC RPCs; if ANY RPC reports used -> returns true (fail-safe).
 * If ALL RPCs fail -> THROWS (never returns false on network/429 failure!).
 */
export async function checkPermit2NonceUsedRpc(
  owner: string,
  nonce: bigint,
  rpcUrlOrUrls: string | readonly string[] = LIVE_BSC_PINS.publicRpcUrls,
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const urls = typeof rpcUrlOrUrls === "string" ? [rpcUrlOrUrls] : rpcUrlOrUrls;
  const data = encodeNonceBitmapCall(owner, nonce);
  const results = await Promise.allSettled(
    urls.map(async rpcUrl => {
      const res = await fetchFn(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: PERMIT2_ADDRESS, data }, "latest"] }),
      });
      if (!res.ok) throw new Error(`BSC RPC HTTP ${res.status}`);
      const payload = (await res.json()) as { result?: string; error?: { message?: string } };
      if (payload.error || !payload.result) throw new Error(payload.error?.message ?? "empty nonceBitmap response");
      return isPermit2NonceUsed(payload.result, nonce);
    }),
  );
  const fulfilled = results.filter((r): r is PromiseFulfilledResult<boolean> => r.status === "fulfilled");
  if (fulfilled.length === 0) {
    const reasons = results
      .filter((r): r is PromiseRejectedResult => r.status === "rejected")
      .map(r => (r.reason instanceof Error ? r.reason.message : String(r.reason)))
      .join("; ");
    throw new WalletRpcError("rpc", `Unable to verify Permit2 nonceBitmap on BSC RPCs (fail-closed): ${reasons}`);
  }
  // Fail-safe: if ANY responding RPC says the nonce is already spent, treat it as spent!
  return fulfilled.some(r => r.value === true);
}

/** Checks whether a BSC transaction has reached at least `minConfirmations` blocks; throws on timeout (L2 fix). */
export async function waitForBscConfirmations(
  txHash: string,
  minConfirmations = 5,
  rpcUrl: string = LIVE_BSC_PINS.publicRpcUrls[0]!,
  fetchFn: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<{ blockNumber: number; confirmations: number }> {
  const call = async (method: string, params: unknown[]) => {
    const res = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) throw new Error(`BSC RPC HTTP ${res.status}`);
    const j = (await res.json()) as { result?: unknown };
    return j.result;
  };
  for (let i = 0; i < 60; i++) {
    if (signal?.aborted) throw new WalletRpcError("timeout", "Confirmation wait aborted.");
    try {
      const [receipt, headHex] = (await Promise.all([
        call("eth_getTransactionReceipt", [txHash]),
        call("eth_blockNumber", []),
      ])) as [{ blockNumber?: string; status?: string } | null, string | null];
      if (receipt?.status === "0x0") {
        throw new WalletRpcError("revert", `BSC transaction ${txHash} reverted on chain.`);
      }
      if (receipt?.blockNumber && headHex) {
        const txBlock = Number.parseInt(receipt.blockNumber, 16);
        const head = Number.parseInt(headHex, 16);
        const conf = Math.max(0, head - txBlock + 1);
        if (conf >= minConfirmations) return { blockNumber: txBlock, confirmations: conf };
      }
    } catch (err) {
      if (err instanceof WalletRpcError) throw err;
    }
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  throw new WalletRpcError("timeout", `Timed out waiting for ${minConfirmations} BSC confirmations on ${txHash}.`);
}
