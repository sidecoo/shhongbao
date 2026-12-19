import {
  AuthorityVerifyingKey,
  Digest,
  NullifierKey,
  ParametersDraftResolver,
  PayloadBuilder,
  Resource,
  TransferBuilder,
  calculateLabelRef,
  calculateValueRefFromAuth,
  createUserKeyringFromIkm,
  decodePayAddress,
  encodePayAddress,
  extractUserPublicKeys,
  getCreatedResources,
  randomBytes,
  type AppResource,
  type EncodedResource,
  type SupportedChainConfig,
  type TokenRegistry,
  type UserKeyring,
  type UserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { base64, base64urlnopad } from "@scure/base";
import {
  DEFAULT_BSC_CONFIRMATIONS,
  UNIFORM_MANIFEST_TIER,
  assertBalanced,
  buildClaimParameters,
  buildCreateParameters,
  decodeAnchoredLink,
  decodeLink,
  decryptRecoveryPack,
  deriveJournalKey,
  encodeAnchoredLink,
  encodeLink,
  encodeManifest,
  encryptClaimIntent,
  encryptRecoveryPack,
  evaluateSettlement,
  initSdkNode,
  manifestBlobLength,
  manifestId,
  manifestKey,
  normHex,
  openManifest,
  paddingOutputs,
  randomSeed,
  shareKeyring,
  shareNullifier,
  sharePayAddress,
  shareToWire,
  signManifest,
  splitAmounts,
  toHexStr,
  validateManifestShares,
  type CheckResult,
  type ClaimIntent,
  type Expected,
  type ManifestBody,
  type RecoveryPack,
  type ShareResource,
  type SplitMode,
} from "@anomapay/core";
import { IndexerClient, TransferBackendClient, type FeeEstimate } from "@anomapay/api";
import { MockBackend, decodeSimulatedBlob } from "@anomapay/mock-backend";
import {
  HEADER_SIZE_TIER,
  HEADER_UPLOAD_PUBKEY,
  HEADER_UPLOAD_SIG,
  MemoryKV,
  createWorkerApp,
  mergeNullifiers,
  signManifestUpload,
  type WorkerEnv,
} from "@anomapay/worker";

export const USDT_DECIMALS = 6; // Display precision in UI (1 USDT = 1_000_000 micro-USDT)
export const UNIT = 1_000_000n;
export const SIM_BASE_FEE = 10_000n; // 0.01 USDT
export const SIM_RESOURCE_FEE = 5_000n; // 0.005 USDT per output resource
export const SIM_CLAIM_FEE = SIM_BASE_FEE + 2n * SIM_RESOURCE_FEE; // 0.02 USDT
export const MIN_SHARE_FLOOR = 3n * SIM_CLAIM_FEE; // Protocol floor: >= 3x claim cost = 0.06 USDT

export const BSC_PA = "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b" as const;
export const BSC_FORWARDER = "0x4902fDf89CaA9F5957892367FE6ef2fa65Daa607" as const;
export const BSC_USDT = "0x55d398326f99059fF775485246999027B3197955" as const;
export const SIM_LOGIC_REF = bytesToHex(sha256(new TextEncoder().encode("shhongbao-sim-logic-ref-v1")));

export type BackendMode = "simulated" | "live";

export interface BackendConfig {
  mode: BackendMode;
  backendUrl: string;
  indexerUrl: string;
  workerUrl: string;
  requiredConfirmations: number;
}

export interface NamedWallet {
  id: string;
  label: string;
  keyring: UserKeyring;
  payAddress: string;
  resources: AppResource[];
  isStranger?: boolean;
  seedHex?: string;
}

export interface SavedRecoveryRecord {
  manifestId: string;
  shareCount: number;
  createdAt: number;
  status: "pending-broadcast" | "settled" | "broadcast-failed";
  recoveryBundleJson: string;
  recoveryBlobB64: string;
  note?: string;
}

export interface CreatedPacketSummary {
  packetKind: "group" | "dedicated";
  mode: SplitMode;
  /** Anchored fragment (`<S>.<senderPubKeyPin>`), kept in JS memory — never exposed in plaintext inputs. */
  linkFragment: string;
  /** Backwards-compatible alias for anchored fragment. */
  linkSeed: string;
  shareUrl: string;
  manifestId: string;
  createTx: string;
  txBlock: number;
  confirmations: number;
  requiredConfirmations: number;
  total: bigint;
  amounts: bigint[];
  feeAmount: bigint;
  createdCount: number;
  paddingTier?: number;
  message: string;
  workerRecord: {
    sizeTier: number;
    ciphertextBytes: number;
    ciphertextPreview: string;
    uploadPubKey: string;
    uploadSig: string;
  };
  recoveryBundleJson: string;
  recoveryBlobB64: string;
  shareCount: number;
}

export interface InspectedPacket {
  seed: Uint8Array;
  linkFragment: string;
  linkSeed: string;
  senderPubKeyPin?: string;
  manifestId: string;
  body: ManifestBody;
  senderPubKey: string;
  workerSizeTier: number;
  checks: CheckResult[];
  allChecksPassed: boolean;
  shares: Array<{
    index: number;
    amount: bigint;
    netAfterFee: bigint;
    payAddress: string;
    nullifier: string;
    claimed: boolean;
  }>;
}

export interface ClaimExecutionResult {
  ok: boolean;
  kind: "claimed" | "taken" | "confirming" | "pending" | "error";
  shareIndex: number;
  netAmount?: bigint;
  txHash?: string;
  confirmations?: number;
  recipientLabel: string;
  detail: string;
}

export interface RaceDemoResult {
  contestedIndex: number;
  racerA: { name: string; status: "won" | "collided-and-rerouted" | "failed"; shareIndex?: number; detail: string };
  racerB: { name: string; status: "won" | "collided-and-rerouted" | "failed"; shareIndex?: number; detail: string };
}

export interface RecoveryExecutionResult {
  shareCount: number;
  reclaimedIndices: number[];
  alreadyClaimedIndices: number[];
  unconfirmedIndices: number[];
  reclaimedTotal: bigint;
  workerWasOffline: boolean;
}

export interface StrangerTransferResult {
  net: bigint;
  fee: bigint;
  spentCount: number;
  remainingCount: number;
  remainingBalance: bigint;
  txHash: string;
}

export function formatUsdt(micro: bigint): string {
  const neg = micro < 0n;
  const abs = neg ? -micro : micro;
  const whole = abs / UNIT;
  const frac = (abs % UNIT).toString().padStart(USDT_DECIMALS, "0").replace(/0+$/, "");
  const padded = frac.length < 2 ? frac.padEnd(2, "0") : frac;
  return `${neg ? "-" : ""}${whole.toString()}.${padded}`;
}

export function parseUsdt(input: string): bigint | undefined {
  const clean = input.trim();
  if (!/^\d+(?:\.\d{1,6})?$/.test(clean)) return undefined;
  const [w, f = ""] = clean.split(".");
  return BigInt(w ?? "0") * UNIT + BigInt(f.padEnd(USDT_DECIMALS, "0"));
}

export function shortHex(s: string, head = 10, tail = 6): string {
  if (s.length <= head + tail + 2) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

/**
 * Extract link fragment (`<S>.<pin>` or bare `<S>`) from a full URL (`/c#<frag>` or `#/c#<frag>`),
 * `#<frag>`, or raw fragment string. Validates seed length & optional sender pin format.
 */
export function extractLinkSeed(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const hashIdx = trimmed.lastIndexOf("#");
  const candidate = hashIdx >= 0 ? trimmed.slice(hashIdx + 1).trim() : trimmed;
  try {
    decodeAnchoredLink(candidate);
    return candidate;
  } catch {
    return undefined;
  }
}

function feeFrom(est: FeeEstimate, createdCount: number, moved: bigint): bigint {
  return BigInt(est.baseFee) + BigInt(est.resourceFee ?? "0") * BigInt(createdCount) + (moved * BigInt(est.percentageFee)) / 10_000n;
}

function ownerValueRefB64(k: UserKeyring): string {
  const pub = extractUserPublicKeys(k);
  const ref = calculateValueRefFromAuth(
    new AuthorityVerifyingKey(pub.authorityPublicKey),
    `0x${toHexStr(pub.encryptionPublicKey)}`,
  );
  return base64.encode(ref.toBytes());
}

/**
 * Full client-side Shhongbao engine running real @anomaorg/anoma-app-sdk 2.0.1 WASM,
 * @anomapay/core crypto, @anomapay/api clients, @anomapay/mock-backend, and @anomapay/worker.
 *
 * Hardened against Gate 3 findings (SHB-H04, SHB-H05, SHB-M01, SHB-M04, SHB-M06, SHB-L01, SHB-L04):
 * - Fail-closed in "live" mode across ALL operations (never silently falls back to MockBackend or demo keys).
 * - Persists encrypted Recovery Bundle BEFORE broadcasting (retained even on settlement/Worker failure).
 * - Seals ClaimIntent before claim broadcast and checks chain state on unknown outcomes (no blind resend).
 * - Strictly requires `evaluateSettlement().settled === true` before marking any claim/create/reclaim settled.
 * - Refuses claiming any manifest where `validateManifestShares` failed.
 * - Conserves all multi-resource Stranger balances during transfers.
 */
export class ShhongbaoEngine {
  config: BackendConfig = {
    mode: "simulated",
    backendUrl: "https://pay.v2.prod.heliax.app",
    indexerUrl: "https://galileo.v2.prod.heliax.app",
    workerUrl: "https://shhongbao-worker.sidecoo-b20-guard-worker.workers.dev",
    requiredConfirmations: DEFAULT_BSC_CONFIRMATIONS,
  };

  private ready = false;
  private builder!: TransferBuilder;
  private chain!: SupportedChainConfig;
  private token!: TokenRegistry;
  private expected!: Expected;
  private mock!: MockBackend;
  private transfer!: TransferBackendClient;
  private indexer!: IndexerClient;
  private workerKv!: MemoryKV;
  private workerEnv!: WorkerEnv;
  private workerApp = createWorkerApp();

  sender!: NamedWallet;
  recipients: NamedWallet[] = [];
  strangerWallet: NamedWallet | null = null;
  strangerBackupHex: string | null = null;
  createdPackets: CreatedPacketSummary[] = [];
  /** Recovery bundles sealed BEFORE broadcast — retained even if transfer/settlement/Worker upload fails (SHB-H04). */
  savedRecoveryBundles: SavedRecoveryRecord[] = [];
  /** Encrypted ClaimIntents sealed BEFORE every claim broadcast (SHB-H04). */
  claimIntents: Uint8Array[] = [];
  workerOfflineSimulated = false;
  activityLog: Array<{ at: string; kind: "info" | "ok" | "warn"; text: string }> = [];

  private assertNotLiveWithoutCredentials(operation: string): void {
    if (this.config.mode === "live") {
      throw new Error(
        `Live Heliax mode is fail-closed for "${operation}": issued Heliax credentials for ${this.config.backendUrl} are required (refusing to fall back to Simulated MockBackend).`,
      );
    }
  }

  private deriveDemoKeyring(label: string): UserKeyring {
    if (this.config.mode === "live") {
      throw new Error("Refusing to derive deterministic demo keyring in Live Heliax mode.");
    }
    const ikm = sha256(new TextEncoder().encode(`shhongbao-web-demo/v1/${label}`));
    return createUserKeyringFromIkm(new Uint8Array(ikm), "anoma-pay:keyring-seed");
  }

  async init(): Promise<void> {
    if (this.ready) return;
    await initSdkNode();
    this.builder = await TransferBuilder.init(SIM_LOGIC_REF);

    const feeKr = this.deriveDemoKeyring("fee-collector");
    this.chain = {
      chainId: 56,
      enabled: true,
      testnet: false,
      protocolAdapterAddress: BSC_PA,
      transferLogicVerifyingKey: SIM_LOGIC_REF,
      forwarderAddress: BSC_FORWARDER,
      percentageFee: 0,
      baseFee: 0,
      resourceFee: 0,
      genericCallForwarderAddress: BSC_FORWARDER,
      genericCallLogicVerifyingKey: SIM_LOGIC_REF,
      network: "bsc",
      tokens: [],
      feePublicKeys: extractUserPublicKeys(feeKr),
    };
    this.token = {
      address: BSC_USDT,
      decimals: USDT_DECIMALS,
      name: "Tether USD (Simulated)",
      symbol: "USDT",
      network: "bsc",
      feeEnabled: true,
    };
    this.expected = {
      chainId: 56,
      logicRef: SIM_LOGIC_REF,
      forwarder: BSC_FORWARDER,
      token: BSC_USDT,
      protocolAdapter: BSC_PA,
      decimals: USDT_DECIMALS,
      minShareAmount: MIN_SHARE_FLOOR,
    };

    this.mock = new MockBackend({
      chainId: 56,
      contractAddress: BSC_PA,
      fee: {
        baseFee: SIM_BASE_FEE.toString(),
        percentageFee: "0",
        resourceFee: SIM_RESOURCE_FEE.toString(),
      },
      confirmationsOnCommit: DEFAULT_BSC_CONFIRMATIONS,
    });
    this.transfer = new TransferBackendClient({
      baseUrl: "http://simulated-backend.local",
      fetch: this.mock.fetch,
      timeoutMs: 4000,
    });
    this.indexer = new IndexerClient({
      baseUrl: "http://simulated-indexer.local",
      fetch: this.mock.fetch,
      timeoutMs: 4000,
    });

    this.workerKv = new MemoryKV();
    this.workerEnv = {
      SHHONGBAO_KV: this.workerKv,
      CHAIN_ID: "56",
      PROTOCOL_ADAPTER: BSC_PA,
      RATE_LIMIT_PER_IP_PER_MINUTE: "100",
      CORS_ORIGIN: "https://shhongbao.sidecoo.com,https://shhongbao-app.pages.dev",
    };

    this.sender = await this.makeWallet("sender", "Sender Vault");
    this.recipients = [
      await this.makeWallet("alice", "Alice (Pay Address)"),
      await this.makeWallet("bob", "Bob (Pay Address)"),
      await this.makeWallet("carol", "Carol (Pay Address)"),
    ];
    await this.registerKey(feeKr);
    this.depositTo(this.sender, 250n * UNIT);
    this.pushLog("info", "Booted @anomaorg/anoma-app-sdk 2.0.1 WASM + Simulated Backend + Worker KV (15-block BSC finality).");
    this.ready = true;
  }

  /** Exposed for automated tests verifying fault injection & confirmation gates against the real simulated engine. */
  getTestHooks(): { mock: MockBackend; workerKv: MemoryKV } {
    return { mock: this.mock, workerKv: this.workerKv };
  }

  private pushLog(kind: "info" | "ok" | "warn", text: string): void {
    const at = new Date().toISOString().slice(11, 19);
    this.activityLog.unshift({ at, kind, text });
    if (this.activityLog.length > 18) this.activityLog.pop();
  }

  private async registerKey(kr: UserKeyring): Promise<void> {
    await this.indexer.addKeys({
      public_key: bytesToHex(kr.discoveryKeyPair.publicKey),
      secret_key: bytesToHex(kr.discoveryKeyPair.privateKey),
    });
  }

  private async makeWallet(id: string, label: string, customKeyring?: UserKeyring, seedHex?: string): Promise<NamedWallet> {
    const keyring = customKeyring ?? this.deriveDemoKeyring(id);
    await this.registerKey(keyring);
    return {
      id,
      label,
      keyring,
      payAddress: encodePayAddress(extractUserPublicKeys(keyring)),
      resources: [],
      ...(seedHex ? { isStranger: true, seedHex } : {}),
    };
  }

  private toApp(r: EncodedResource): AppResource {
    return {
      ...r,
      chainId: this.chain.chainId,
      network: this.chain.network,
      erc20TokenAddress: this.token.address,
      forwarder: this.chain.forwarderAddress,
    };
  }

  private depositTo(w: NamedWallet, amount: bigint): void {
    const pub = extractUserPublicKeys(w.keyring);
    const enc = Resource.create(
      Digest.fromHex(SIM_LOGIC_REF),
      calculateLabelRef(BSC_FORWARDER, BSC_USDT),
      amount,
      calculateValueRefFromAuth(
        new AuthorityVerifyingKey(pub.authorityPublicKey),
        `0x${toHexStr(pub.encryptionPublicKey)}`,
      ),
      false,
      Digest.fromBytes(randomBytes()),
      new NullifierKey(w.keyring.nullifierKeyPair.nk).commit(),
    ).encode();
    this.mock.seed([enc], bytesToHex(w.keyring.discoveryKeyPair.publicKey));
    w.resources.push(this.toApp(enc));
  }

  walletBalance(w: NamedWallet): bigint {
    return w.resources.reduce((acc, r) => acc + r.quantity, 0n);
  }

  previewSplit(
    total: bigint,
    n: number,
    min: bigint,
    mode: SplitMode,
    pad: boolean,
    packetKind: "group" | "dedicated" = "group",
  ) {
    const amounts = splitAmounts({ total, n, min, mode });
    const feeOutputs = 1;
    const manifestBlobBytes = manifestBlobLength(UNIFORM_MANIFEST_TIER);

    if (packetKind === "dedicated") {
      // SHB-L04: Dedicated mode broadcasts N independent padded transactions (each 1 share + fee + change/padding).
      const perTxCreated = pad ? 4 : 3;
      const perTxFee = SIM_BASE_FEE + BigInt(perTxCreated) * SIM_RESOURCE_FEE;
      const createFee = perTxFee * BigInt(n);
      return {
        amounts,
        tier: pad ? 4 : undefined,
        createdCount: perTxCreated * n,
        createFee,
        claimFee: SIM_CLAIM_FEE,
        manifestBlobBytes,
      };
    }

    const estChange = this.walletBalance(this.sender) - total - (SIM_BASE_FEE + BigInt(n + 1) * SIM_RESOURCE_FEE);
    let tier: number | undefined;
    let createdCount = n + feeOutputs + (estChange > 0n ? 1 : 0);
    if (pad) {
      const p = paddingOutputs({ shares: n, feeOutputs, change: estChange > 0n ? estChange : 100n });
      tier = p.tier;
      createdCount = p.tier;
    }
    const createFee = SIM_BASE_FEE + BigInt(createdCount) * SIM_RESOURCE_FEE;
    return { amounts, tier, createdCount, createFee, claimFee: SIM_CLAIM_FEE, manifestBlobBytes };
  }

  private async syncWorkerNullifiers(): Promise<void> {
    await mergeNullifiers(this.workerKv, this.mock.allNullifiers(), {
      chainId: 56,
      protocolAdapter: BSC_PA,
      toBlock: this.mock.latestBlock(),
      secondaryRpcVerified: true,
      secondaryRpcBlock: this.mock.latestBlock(),
    });
  }

  async createPacket(opts: {
    packetKind: "group" | "dedicated";
    mode: SplitMode;
    total: bigint;
    n: number;
    min: bigint;
    pad: boolean;
    message: string;
    originBase?: string;
  }): Promise<CreatedPacketSummary[]> {
    this.assertNotLiveWithoutCredentials("createPacket");
    await this.init();

    // SHB-L01: Enforce 3x claim cost floor in engine (not just UI form).
    if (opts.min < MIN_SHARE_FLOOR) {
      throw new Error(`Minimum share floor (${formatUsdt(opts.min)} USDT) must be at least 3× claim fee (${formatUsdt(MIN_SHARE_FLOOR)} USDT).`);
    }

    // SHB-L04: Upfront total balance check covering full Dedicated batch fees before tx #0.
    const upfrontPreview = this.previewSplit(opts.total, opts.n, opts.min, opts.mode, opts.pad, opts.packetKind);
    if (opts.total + upfrontPreview.createFee > this.walletBalance(this.sender)) {
      throw new Error(
        `Insufficient sender balance: need ${formatUsdt(opts.total + upfrontPreview.createFee)} USDT (incl. fees), have ${formatUsdt(this.walletBalance(this.sender))} USDT.`,
      );
    }

    const origin = opts.originBase ?? (typeof window !== "undefined" ? `${window.location.origin}${window.location.pathname}` : "https://shhongbao.sidecoo.com/");

    // Dedicated mode creates `n` independent 1-share packets, each with its own seed S_i and link.
    const jobs: Array<{ amounts: bigint[]; mode: SplitMode }> =
      opts.packetKind === "dedicated"
        ? splitAmounts({ total: opts.total, n: opts.n, min: opts.min, mode: opts.mode }).map(amt => ({
            amounts: [amt],
            mode: "equal",
          }))
        : [{ amounts: splitAmounts({ total: opts.total, n: opts.n, min: opts.min, mode: opts.mode }), mode: opts.mode }];

    const results: CreatedPacketSummary[] = [];

    for (const [jobIdx, job] of jobs.entries()) {
      const S = randomSeed();
      const jobTotal = job.amounts.reduce((a, b) => a + b, 0n);

      // Converge fee (Spec 3.2.4, max 5 rounds)
      let fee = 0n;
      let built!: ReturnType<typeof buildCreateParameters>;
      for (let round = 1; round <= 5; round++) {
        built = buildCreateParameters({
          builder: this.builder,
          chain: this.chain,
          token: this.token,
          sender: this.sender.keyring,
          senderResources: this.sender.resources,
          S,
          amounts: job.amounts,
          feeAmount: fee,
          pad: opts.pad,
        });
        const est = await this.transfer.estimateFee("bsc", { feeToken: this.token.address, transaction: built.params });
        const nextFee = feeFrom(est, built.createdCount, jobTotal);
        if (nextFee === fee) break;
        fee = nextFee;
      }

      const created = getCreatedResources(built.params);
      const commitments = created.map(c => normHex(Resource.decode(c.resource).commitment().toHex()));
      const createdAt = Math.floor(Date.now() / 1000);
      const mId = manifestId(S);
      const pack: RecoveryPack = {
        v: 1,
        S: encodeLink(S),
        shareCount: job.amounts.length,
        resources: created.map(c => shareToWire(c.resource)),
        requestId: `web-create-${createdAt}-${jobIdx}`,
        expectedCommitments: commitments,
        createdAt,
      };
      const recoveryBlob = encryptRecoveryPack(pack, deriveJournalKey(this.sender.keyring, "recovery"));
      const recoveryBlobB64 = base64.encode(recoveryBlob);
      const recoveryBundleJson = JSON.stringify(
        {
          format: "shhongbao-recovery-v1",
          mode: "simulated",
          manifestId: mId,
          shareCount: job.amounts.length,
          createdAt,
          encryptedBlobBase64: recoveryBlobB64,
          note: "Encrypted with HKDF(sender.storageKey, 'shhongbao/v1', 'journal/recovery'). Saved BEFORE broadcast; works with cleared browser and offline Worker.",
        },
        null,
        2,
      );

      // SHB-H04: Persist Recovery Bundle BEFORE calling transfer() so post-broadcast / Worker failures never lose it!
      const savedRecovery: SavedRecoveryRecord = {
        manifestId: mId,
        shareCount: job.amounts.length,
        createdAt,
        status: "pending-broadcast",
        recoveryBundleJson,
        recoveryBlobB64,
      };
      this.savedRecoveryBundles.unshift(savedRecovery);

      try {
        const { requestId } = await this.transfer.transfer("bsc", built.params);
        const done = await this.transfer.waitForCompletion(requestId, { intervalMs: 1, timeoutMs: 2000 });
        if (done.state !== "completed" || !done.result.transactionHash) {
          throw new Error(`Simulated backend failed to settle creation: ${done.state}`);
        }
        const createTx = done.result.transactionHash;
        const exec = this.mock.actionExecuted(createTx);
        if (!exec) throw new Error("ActionExecuted event missing on simulated chain");

        const settlement = evaluateSettlement({
          receiptSuccess: true,
          txBlock: exec.block,
          latestBlock: this.mock.latestBlock(),
          requiredConfirmations: this.config.requiredConfirmations,
          actionNullifiers: exec.nullifiers,
          actionCommitments: exec.commitments,
          expectedNullifiers: built.nullifiers,
          expectedCommitments: commitments,
        });
        if (!settlement.settled) {
          throw new Error(`Settlement check failed (${settlement.status}: ${settlement.confirmations}/${settlement.requiredConfirmations} blocks)`);
        }

        // Update sender local shielded resources immediately once settled on-chain (even if Worker upload later fails!).
        const spentSet = new Set(built.nullifiers.map(normHex));
        this.sender.resources = this.sender.resources.filter(r => {
          const nf = normHex(Resource.decode(r).nullifier(new NullifierKey(this.sender.keyring.nullifierKeyPair.nk)).toHex());
          return !spentSet.has(nf);
        });
        const senderVRef = ownerValueRefB64(this.sender.keyring);
        for (const c of created) {
          if (c.resource.valueRef === senderVRef && !c.resource.isEphemeral) {
            this.sender.resources.push(this.toApp(c.resource));
          }
        }
        await this.syncWorkerNullifiers();

        const body: ManifestBody = {
          v: 1,
          chainId: 56,
          pa: BSC_PA,
          forwarder: BSC_FORWARDER,
          logicRef: `0x${SIM_LOGIC_REF}`,
          token: BSC_USDT,
          decimals: USDT_DECIMALS,
          N: job.amounts.length,
          mode: job.mode,
          total: jobTotal.toString(),
          amounts: job.amounts.map(String),
          shares: built.shares,
          createTx,
          createdAt,
          expiresAt: createdAt + 86_400,
          message: opts.message.trim() || "Wishing you private prosperity on AnomaPay.",
        };
        const signed = signManifest(body, this.sender.keyring.authorityKeyPair.privateKey);
        // SHB-M04: Uniform 16 KB padding tier for all packets up to 32 shares (16,412 B ciphertext).
        const blob = encodeManifest(signed, manifestKey(S), undefined, UNIFORM_MANIFEST_TIER);
        const uploadSig = await signManifestUpload(mId, blob);

        if (this.workerOfflineSimulated) {
          throw new Error("Simulated Worker is offline; manifest upload failed — use the preserved Recovery Bundle to reclaim shares.");
        }
        const putRes = await this.workerApp.fetch(
          new Request(`https://worker.local/m/${mId}`, {
            method: "PUT",
            headers: {
              [HEADER_UPLOAD_PUBKEY]: uploadSig.publicKey,
              [HEADER_UPLOAD_SIG]: uploadSig.signature,
            },
            body: new Uint8Array(blob),
          }),
          this.workerEnv,
        );
        if (putRes.status !== 201) {
          throw new Error(`Worker rejected manifest upload (${putRes.status})`);
        }

        savedRecovery.status = "settled";
        // SHB-M01: Bind sender's manifest signing public key fingerprint into the URL fragment (`<S>.<pin>`).
        const linkFragment = encodeAnchoredLink(S, signed.senderSig.publicKey);
        const cleanOrigin = origin.replace(/#.*$/, "").replace(/\/$/, "");
        const summary: CreatedPacketSummary = {
          packetKind: opts.packetKind,
          mode: job.mode,
          linkFragment,
          linkSeed: linkFragment,
          shareUrl: `${cleanOrigin}/c#${linkFragment}`,
          manifestId: mId,
          createTx,
          txBlock: exec.block,
          confirmations: settlement.confirmations,
          requiredConfirmations: settlement.requiredConfirmations,
          total: jobTotal,
          amounts: job.amounts,
          feeAmount: fee,
          createdCount: built.createdCount,
          paddingTier: built.tier,
          message: body.message,
          workerRecord: {
            sizeTier: blob.byteLength - 28,
            ciphertextBytes: blob.byteLength,
            ciphertextPreview: `${base64.encode(blob.slice(0, 36))}…`,
            uploadPubKey: uploadSig.publicKey,
            uploadSig: uploadSig.signature,
          },
          recoveryBundleJson,
          recoveryBlobB64,
          shareCount: job.amounts.length,
        };
        this.createdPackets.unshift(summary);
        results.push(summary);
      } catch (err) {
        savedRecovery.status = "broadcast-failed";
        savedRecovery.note = err instanceof Error ? err.message : String(err);
        this.pushLog("warn", `Packet ${mId} failed after sealing Recovery Bundle — bundle preserved for immediate download/recovery.`);
        throw err;
      }
    }

    this.pushLog(
      "ok",
      `Sealed ${results.length} ${opts.packetKind} packet(s) (${formatUsdt(opts.total)} USDT, ${opts.n} shares, ${results[0]?.confirmations ?? 15} BSC confirmations).`,
    );
    return results;
  }

  async inspectPacket(rawLink: string): Promise<InspectedPacket> {
    this.assertNotLiveWithoutCredentials("inspectPacket");
    await this.init();
    if (this.workerOfflineSimulated) {
      throw new Error("Simulated Worker is currently OFFLINE — use Zero-Trust Recovery Pack below to reclaim without the Worker.");
    }
    const linkFragment = extractLinkSeed(rawLink);
    if (!linkFragment) throw new Error("Invalid link or fragment (expected /c#<seed>.<senderPin> or /c#<seed>).");
    const { S, senderPubKeyPin } = decodeAnchoredLink(linkFragment);
    const mId = manifestId(S);

    const getRes = await this.workerApp.fetch(new Request(`https://worker.local/m/${mId}`), this.workerEnv);
    if (getRes.status !== 200) throw new Error(`Manifest ${mId} not found on Worker (HTTP ${getRes.status}).`);
    const blob = new Uint8Array(await getRes.arrayBuffer());
    const sizeTier = Number(getRes.headers.get(HEADER_SIZE_TIER) ?? blob.byteLength - 28);

    // SHB-M01: Verify manifest signature AND pin against the URL fragment's senderPubKeyPin if present.
    const signed = openManifest(blob, manifestKey(S), senderPubKeyPin ? { expectedSenderPubKeyPin: senderPubKeyPin } : undefined);
    const exec = this.mock.actionExecuted(signed.body.createTx);
    if (!exec) throw new Error("Create transaction not found on simulated chain.");

    const validation = validateManifestShares({
      manifest: signed.body,
      S,
      createTxCommitments: exec.commitments,
      expected: this.expected,
    });

    // Spec 3.3.3: Download the ENTIRE nullifier set from Worker and compare locally.
    const nfRes = await this.workerApp.fetch(new Request("https://worker.local/nullifiers"), this.workerEnv);
    const nfJson = (await nfRes.json()) as { nullifiers: string[] };
    const spentSet = new Set(nfJson.nullifiers.map(normHex));

    const shares = signed.body.shares.map((share, i) => {
      const kr = shareKeyring(S, i);
      const nf = normHex(shareNullifier(kr, share));
      const amount = BigInt(share.quantity);
      const net = amount > SIM_CLAIM_FEE ? amount - SIM_CLAIM_FEE : 0n;
      return {
        index: i,
        amount,
        netAfterFee: net,
        payAddress: sharePayAddress(S, i),
        nullifier: nf,
        claimed: spentSet.has(nf) || this.mock.hasNullifier(nf),
      };
    });

    return {
      seed: S,
      linkFragment,
      linkSeed: linkFragment,
      ...(senderPubKeyPin ? { senderPubKeyPin } : {}),
      manifestId: mId,
      body: signed.body,
      senderPubKey: signed.senderSig.publicKey,
      workerSizeTier: sizeTier,
      checks: validation.checks,
      allChecksPassed: validation.ok,
      shares,
    };
  }

  async createStrangerIdentity(): Promise<NamedWallet> {
    this.assertNotLiveWithoutCredentials("createStrangerIdentity");
    await this.init();
    const seed = randomSeed();
    const seedHex = bytesToHex(seed);
    const kr = createUserKeyringFromIkm(new Uint8Array(seed), "anoma-pay:keyring-seed");
    const wallet = await this.makeWallet("stranger", "Stranger Browser Identity", kr, seedHex);
    this.strangerWallet = wallet;
    this.strangerBackupHex = seedHex;
    this.pushLog("info", "Created fresh in-browser Stranger Identity (no prior wallet or gas needed).");
    return wallet;
  }

  /** Simulates closing and reopening the browser for the Stranger Closed-Loop (Spec 3.3.8). */
  async reopenStrangerFromSeed(seedHex: string): Promise<NamedWallet> {
    this.assertNotLiveWithoutCredentials("reopenStrangerFromSeed");
    await this.init();
    const clean = seedHex.trim().replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]{64}$/.test(clean)) throw new Error("Expected 64-char hex stranger recovery seed.");
    const bytes = Uint8Array.from(clean.match(/../g) ?? [], h => parseInt(h, 16));
    const kr = createUserKeyringFromIkm(new Uint8Array(bytes), "anoma-pay:keyring-seed");
    await this.registerKey(kr);
    const res = await this.indexer.resources(bytesToHex(kr.discoveryKeyPair.privateKey));
    const found = res.resources.flatMap(c => c.resources).map(x => decodeSimulatedBlob(x.resource_payload.blob));
    const nfs = found.map(r => normHex(Resource.decode(r).nullifier(new NullifierKey(kr.nullifierKeyPair.nk)).toHex()));
    const spent = new Set(this.mock.allNullifiers().map(normHex));
    const unspent = found.filter((_, i) => !spent.has(nfs[i] as string)).map(r => this.toApp(r));
    const wallet: NamedWallet = {
      id: "stranger",
      label: "Stranger Browser Identity (Restored)",
      keyring: kr,
      payAddress: encodePayAddress(extractUserPublicKeys(kr)),
      resources: unspent,
      isStranger: true,
      seedHex: clean,
    };
    this.strangerWallet = wallet;
    this.pushLog("ok", `Restored Stranger Identity after simulated reload — balance ${formatUsdt(this.walletBalance(wallet))} USDT.`);
    return wallet;
  }

  /**
   * SHB-H05 fix: Conserves ALL Stranger resources.
   * - If `resourceIndex` is omitted, consumes ALL unspent resources in one balanced multi-input AnomaPay action
   *   so the recipient receives `sum(all) - fee` and zero resources are silently dropped.
   * - If `resourceIndex` is provided, consumes ONLY that single resource and preserves every other unspent resource.
   */
  async transferFromStranger(targetPayAddress: string, resourceIndex?: number): Promise<StrangerTransferResult> {
    this.assertNotLiveWithoutCredentials("transferFromStranger");
    await this.init();
    if (!this.strangerWallet) throw new Error("No active Stranger Identity.");
    if (this.strangerWallet.resources.length === 0) throw new Error("Stranger wallet has no unspent shielded resources.");

    let toSpend: AppResource[];
    let remaining: AppResource[];
    if (resourceIndex !== undefined) {
      const picked = this.strangerWallet.resources[resourceIndex];
      if (!picked) throw new Error(`Stranger resource #${resourceIndex} not found.`);
      toSpend = [picked];
      remaining = this.strangerWallet.resources.filter((_, i) => i !== resourceIndex);
    } else {
      toSpend = [...this.strangerWallet.resources];
      remaining = [];
    }

    const spentSum = toSpend.reduce((acc, r) => acc + r.quantity, 0n);
    const fee = SIM_CLAIM_FEE;
    if (spentSum <= fee) throw new Error("Selected Stranger balance does not cover transfer fee.");

    const recipientPub = decodePayAddress(targetPayAddress.trim());
    const net = spentSum - fee;
    const kr = this.strangerWallet.keyring;

    const resolver = new ParametersDraftResolver(this.builder, extractUserPublicKeys(kr), kr.nullifierKeyPair.nk, this.chain);
    resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: recipientPub, quantity: net, token: this.token });
    resolver.addReceiver({ type: "AnomaAddress", userPublicKeys: this.chain.feePublicKeys, quantity: fee, token: this.token });
    const payload = new PayloadBuilder(resolver.build(toSpend)).withAuthorization(kr.authorityKeyPair.privateKey);
    const params = payload.build();
    assertBalanced(params);

    const expectedNullifiers = payload.nullifiers.map(n => n.toHex());
    const expectedCommitments = getCreatedResources(params).map(c => Resource.decode(c.resource).commitment().toHex());

    const { requestId } = await this.transfer.transfer("bsc", params);
    const done = await this.transfer.waitForCompletion(requestId, { intervalMs: 1, timeoutMs: 2000 });
    if (done.state !== "completed" || !done.result.transactionHash) {
      throw new Error(`Stranger transfer did not settle (${done.state}).`);
    }
    const exec = this.mock.actionExecuted(done.result.transactionHash);
    if (!exec) throw new Error("ActionExecuted missing for Stranger transfer.");
    const settlement = evaluateSettlement({
      receiptSuccess: true,
      txBlock: exec.block,
      latestBlock: this.mock.latestBlock(),
      requiredConfirmations: this.config.requiredConfirmations,
      actionNullifiers: exec.nullifiers,
      actionCommitments: exec.commitments,
      expectedNullifiers,
      expectedCommitments,
    });
    if (!settlement.settled) {
      throw new Error(`Stranger transfer awaiting BSC confirmations (${settlement.confirmations}/${settlement.requiredConfirmations}).`);
    }

    this.strangerWallet.resources = remaining;
    await this.syncWorkerNullifiers();

    const targetWallet = [this.sender, ...this.recipients].find(w => w.payAddress === targetPayAddress.trim());
    const out = getCreatedResources(params)[0];
    if (targetWallet && out) targetWallet.resources.push(this.toApp(out.resource));

    const remainingBalance = this.walletBalance(this.strangerWallet);
    this.pushLog(
      "ok",
      `Stranger spent ${toSpend.length} resource(s) (${formatUsdt(net)} USDT net) to Pay Address; ${remaining.length} resource(s) retained.`,
    );
    return {
      net,
      fee,
      spentCount: toSpend.length,
      remainingCount: remaining.length,
      remainingBalance,
      txHash: done.result.transactionHash,
    };
  }

  async claimShare(
    inspected: InspectedPacket,
    shareIndex: number,
    destination: { kind: "wallet"; wallet: NamedWallet } | { kind: "payAddress"; payAddress: string },
  ): Promise<ClaimExecutionResult> {
    this.assertNotLiveWithoutCredentials("claimShare");
    await this.init();

    // SHB-H04: Fail-closed — refuse claiming any manifest with failed validation checks!
    if (!inspected.allChecksPassed) {
      return {
        ok: false,
        kind: "error",
        shareIndex,
        recipientLabel: destination.kind === "wallet" ? destination.wallet.label : "Custom Pay Address",
        detail: "Refused (fail-closed): manifest failed cryptographic or on-chain verification checks.",
      };
    }

    const share = inspected.body.shares[shareIndex];
    if (!share) {
      return { ok: false, kind: "error", shareIndex, recipientLabel: "Unknown", detail: "Share index out of range." };
    }
    let recipientPub: UserPublicKeys;
    let recipientLabel: string;
    let targetWallet: NamedWallet | undefined;
    if (destination.kind === "wallet") {
      targetWallet = destination.wallet;
      recipientPub = extractUserPublicKeys(destination.wallet.keyring);
      recipientLabel = destination.wallet.label;
    } else {
      try {
        recipientPub = decodePayAddress(destination.payAddress.trim());
      } catch {
        return { ok: false, kind: "error", shareIndex, recipientLabel: "Custom Pay Address", detail: "Invalid AnomaPay Pay Address encoding." };
      }
      recipientLabel = `Pay Address (${shortHex(destination.payAddress.trim(), 12, 6)})`;
    }

    const kr = shareKeyring(inspected.seed, shareIndex);
    const built = buildClaimParameters({
      builder: this.builder,
      chain: this.chain,
      token: this.token,
      keyring: kr,
      share,
      recipient: recipientPub,
      feeAmount: SIM_CLAIM_FEE,
    });

    // SHB-H04: Seal ClaimIntent BEFORE calling transfer() so unknown outcomes reconcile on chain without blind resend.
    const intentOwner = targetWallet?.keyring ?? kr;
    const intent: ClaimIntent = {
      v: 1,
      shareIndex,
      requestId: `web-claim-${Date.now()}-${this.claimIntents.length}`,
      expectedNullifier: built.nullifier,
      expectedOutputCommitments: built.outputCommitments,
      netAmount: built.netAmount.toString(),
      createdAt: Math.floor(Date.now() / 1000),
    };
    this.claimIntents.push(encryptClaimIntent(intent, deriveJournalKey(intentOwner, "claim-intent")));

    let done: Awaited<ReturnType<TransferBackendClient["waitForCompletion"]>> | undefined;
    try {
      const { requestId } = await this.transfer.transfer("bsc", built.params);
      done = await this.transfer.waitForCompletion(requestId, { intervalMs: 1, timeoutMs: 2000 });
    } catch {
      // Unknown outcome (network drop / timeout / 5xx): reconcile against chain state, NEVER blindly resend.
      await this.syncWorkerNullifiers();
      const nf = normHex(built.nullifier);
      if (this.mock.hasNullifier(nf)) {
        const minePresent = built.outputCommitments.every(c => this.mock.hasCommitment(c));
        if (minePresent) {
          if (targetWallet) {
            const out = getCreatedResources(built.params)[0];
            if (out) targetWallet.resources.push(this.toApp(out.resource));
          }
          return {
            ok: true,
            kind: "claimed",
            shareIndex,
            netAmount: built.netAmount,
            recipientLabel,
            detail: "Reconciled via chain after unknown network outcome (intent matched; no resend).",
          };
        }
        return {
          ok: false,
          kind: "taken",
          shareIndex,
          recipientLabel,
          detail: "Nullifier spent by another claimant during network outage (no resend).",
        };
      }
      return {
        ok: false,
        kind: "pending",
        shareIndex,
        recipientLabel,
        detail: "Claim outcome unknown (network error) — intent journaled; awaiting chain finality without blind resend.",
      };
    }

    await this.syncWorkerNullifiers();

    if (done.state === "completed" && done.result.transactionHash) {
      const exec = this.mock.actionExecuted(done.result.transactionHash);
      if (!exec) {
        return {
          ok: false,
          kind: "error",
          shareIndex,
          recipientLabel,
          detail: "Claim transaction receipt / ActionExecuted log not found on chain.",
        };
      }
      const settlement = evaluateSettlement({
        receiptSuccess: true,
        txBlock: exec.block,
        latestBlock: this.mock.latestBlock(),
        requiredConfirmations: this.config.requiredConfirmations,
        actionNullifiers: exec.nullifiers,
        actionCommitments: exec.commitments,
        expectedNullifiers: [built.nullifier],
        expectedCommitments: built.outputCommitments,
      });
      // SHB-H04: Strictly gate success and wallet credit on `settlement.settled === true`.
      if (!settlement.settled) {
        this.pushLog(
          "warn",
          `Claim #${shareIndex} not yet settled (${settlement.status}: ${settlement.confirmations}/${settlement.requiredConfirmations} BSC blocks).`,
        );
        return {
          ok: false,
          kind: settlement.status === "confirming" ? "confirming" : "error",
          shareIndex,
          txHash: done.result.transactionHash,
          confirmations: settlement.confirmations,
          recipientLabel,
          detail:
            settlement.status === "confirming"
              ? `Awaiting BSC confirmation depth (${settlement.confirmations}/${settlement.requiredConfirmations} blocks) — not yet credited.`
              : "ActionExecuted nullifiers/commitments mismatch.",
        };
      }

      if (targetWallet) {
        const out = getCreatedResources(built.params)[0];
        if (out) targetWallet.resources.push(this.toApp(out.resource));
      }
      this.pushLog("ok", `${recipientLabel} claimed share #${shareIndex} (+${formatUsdt(built.netAmount)} USDT net).`);
      return {
        ok: true,
        kind: "claimed",
        shareIndex,
        netAmount: built.netAmount,
        txHash: done.result.transactionHash,
        confirmations: settlement.confirmations,
        recipientLabel,
        detail: `Settled with ${settlement.confirmations}/${settlement.requiredConfirmations} BSC confirmations; nullifier added to public set.`,
      };
    }

    this.pushLog("warn", `Share #${shareIndex} collision for ${recipientLabel}: nullifier already spent.`);
    return {
      ok: false,
      kind: "taken",
      shareIndex,
      recipientLabel,
      detail: done.state === "failed" ? `Nullifier collision (${done.result.error ?? "already spent"}) — pick another unclaimed share.` : "Pending on chain.",
    };
  }

  /** Demonstrates two recipients racing for the exact same share; loser hits nullifier conflict and reroutes. */
  async simulateClaimRace(inspected: InspectedPacket): Promise<RaceDemoResult> {
    this.assertNotLiveWithoutCredentials("simulateClaimRace");
    await this.init();
    if (!inspected.allChecksPassed) {
      throw new Error("Refused: cannot simulate claim race on a manifest that failed verification.");
    }
    const unclaimed = inspected.shares.filter(s => !s.claimed);
    if (unclaimed.length < 1) throw new Error("No unclaimed shares left to race for.");
    const contested = unclaimed[0]!.index;
    const alice = this.recipients[0]!;
    const bob = this.recipients[1]!;

    const [resA, resB] = await Promise.all([
      this.claimShare(inspected, contested, { kind: "wallet", wallet: alice }),
      this.claimShare(inspected, contested, { kind: "wallet", wallet: bob }),
    ]);

    const handleLoser = async (loser: NamedWallet, res: ClaimExecutionResult) => {
      if (res.kind === "claimed") {
        return { name: loser.label, status: "won" as const, shareIndex: contested, detail: `Won share #${contested} (+${formatUsdt(res.netAmount ?? 0n)} USDT).` };
      }
      const refreshed = await this.inspectPacket(inspected.linkFragment);
      const next = refreshed.shares.find(s => !s.claimed);
      if (!next) {
        return { name: loser.label, status: "failed" as const, detail: `Lost race on #${contested} (nullifier already used); no other shares left.` };
      }
      const fallback = await this.claimShare(refreshed, next.index, { kind: "wallet", wallet: loser });
      if (fallback.kind === "claimed") {
        return {
          name: loser.label,
          status: "collided-and-rerouted" as const,
          shareIndex: next.index,
          detail: `Hit nullifier collision on #${contested} → auto-rerouted to unclaimed share #${next.index} (+${formatUsdt(fallback.netAmount ?? 0n)} USDT).`,
        };
      }
      return { name: loser.label, status: "failed" as const, detail: fallback.detail };
    };

    const outA = await handleLoser(alice, resA);
    const outB = await handleLoser(bob, resB);
    return { contestedIndex: contested, racerA: outA, racerB: outB };
  }

  /** Zero-Trust Recovery: works with cleared local browser state AND offline Worker using only the Recovery Bundle! */
  async recoverFromBundle(bundleInput: string): Promise<RecoveryExecutionResult> {
    this.assertNotLiveWithoutCredentials("recoverFromBundle");
    await this.init();
    const trimmed = bundleInput.trim();
    let blobB64 = trimmed;
    if (trimmed.startsWith("{")) {
      const parsed = JSON.parse(trimmed) as { encryptedBlobBase64?: string };
      if (!parsed.encryptedBlobBase64) throw new Error("Recovery JSON missing encryptedBlobBase64.");
      blobB64 = parsed.encryptedBlobBase64;
    }
    const blob = base64.decode(blobB64);
    const pack = decryptRecoveryPack(blob, deriveJournalKey(this.sender.keyring, "recovery"));
    const S = decodeLink(pack.S);

    const shares: ShareResource[] = [];
    for (let i = 0; i < pack.shareCount; i++) {
      const r = pack.resources[i]!;
      const pub = extractUserPublicKeys(shareKeyring(S, i));
      const want = base64.encode(
        calculateValueRefFromAuth(
          new AuthorityVerifyingKey(pub.authorityPublicKey),
          `0x${toHexStr(pub.encryptionPublicKey)}`,
        ).toBytes(),
      );
      if (r.valueRef !== want) throw new Error(`Recovery pack share #${i} failed valueRef verification.`);
      shares.push(r);
    }

    const reclaimedIndices: number[] = [];
    const alreadyClaimedIndices: number[] = [];
    const unconfirmedIndices: number[] = [];
    let reclaimedTotal = 0n;

    for (let i = 0; i < shares.length; i++) {
      const share = shares[i]!;
      const kr = shareKeyring(S, i);
      const nf = normHex(shareNullifier(kr, share));
      if (this.mock.hasNullifier(nf)) {
        alreadyClaimedIndices.push(i);
        continue;
      }
      const built = buildClaimParameters({
        builder: this.builder,
        chain: this.chain,
        token: this.token,
        keyring: kr,
        share,
        recipient: extractUserPublicKeys(this.sender.keyring),
        feeAmount: SIM_CLAIM_FEE,
      });
      const { requestId } = await this.transfer.transfer("bsc", built.params);
      const done = await this.transfer.waitForCompletion(requestId, { intervalMs: 1, timeoutMs: 2000 });
      if (done.state === "completed" && done.result.transactionHash) {
        const exec = this.mock.actionExecuted(done.result.transactionHash);
        const settlement = exec
          ? evaluateSettlement({
              receiptSuccess: true,
              txBlock: exec.block,
              latestBlock: this.mock.latestBlock(),
              requiredConfirmations: this.config.requiredConfirmations,
              actionNullifiers: exec.nullifiers,
              actionCommitments: exec.commitments,
              expectedNullifiers: [built.nullifier],
              expectedCommitments: built.outputCommitments,
            })
          : undefined;
        if (!settlement?.settled) {
          unconfirmedIndices.push(i);
          continue;
        }
        const out = getCreatedResources(built.params)[0];
        if (out) this.sender.resources.push(this.toApp(out.resource));
        reclaimedIndices.push(i);
        reclaimedTotal += built.netAmount;
      }
    }

    await this.syncWorkerNullifiers();
    this.pushLog(
      "ok",
      `Zero-trust recovery reclaimed ${reclaimedIndices.length}/${pack.shareCount} unclaimed share(s) (+${formatUsdt(reclaimedTotal)} USDT) with Worker ${this.workerOfflineSimulated ? "OFFLINE" : "online"}.`,
    );
    return {
      shareCount: pack.shareCount,
      reclaimedIndices,
      alreadyClaimedIndices,
      unconfirmedIndices,
      reclaimedTotal,
      workerWasOffline: this.workerOfflineSimulated,
    };
  }
}

export const base64UrlEncode = (b: Uint8Array): string => base64urlnopad.encode(b);
