import type { DistributionKind, EnvelopeTheme, ShareResource, SplitMode } from "@anomapay/core";

/**
 * Crash-Recovery & Double-Spend Lock State Machine (v2 Permit2 nonceBitmap + Gate 3 C1/C2/H2/H4/H6/M6/L7 fixes + v6 multi-asset).
 *
 * Persisted in localStorage BEFORE signing Permit2 and BEFORE submitting Step 2 Split.
 * - Never auto-clears on settlement: transitions to `READY_TO_BACKUP` until the user explicitly confirms saving the link & Recovery Pack (H6).
 * - Never unlocks when on-chain `Permit2.nonceBitmap` shows the nonce was spent — even for N=1 (C1).
 * - Strict schema validation on load prevents corrupt storage from crashing the Send Desk (L7).
 */
export type LiveLockPhase =
  | "DRAFT"
  | "SIGNED"
  | "WRAP_SUBMITTED"
  | "WRAP_SETTLED"
  | "SPLIT_SUBMITTED"
  | "READY_TO_BACKUP"
  | "SPLIT_SETTLED";

export interface LivePendingRecord {
  v: 2;
  phase: LiveLockPhase;
  wallet: string;
  tokenSymbol: string;
  tokenAddress?: string;
  tokenDecimals?: number;
  /** Hex-encoded 32-byte effective seed S (for recovery & deterministic rootKeyring(S)). */
  seedHex: string;
  /** Hex-encoded 32-byte link seed S_link (differs from seedHex when passphrase-protected). */
  linkSeedHex: string;
  hasPassphrase: boolean;
  /** Exact share amounts (token base-unit decimal string array). */
  amounts: string[];
  mode: SplitMode;
  theme?: EnvelopeTheme;
  distribution?: DistributionKind;
  pad: boolean;
  message: string;
  /** Total exact wrap amount in token base units. */
  wrapAmountWei: string;
  /** Permit2 unordered nonce (decimal uint256 string) for on-chain `nonceBitmap` check. */
  permit2NonceDec: string;
  /** Permit2 Unix deadline (seconds). */
  permit2Deadline: number;
  /** Step-1 created resource (either the single share for N=1 or the intermediate root resource for N>=2). */
  step1Resource: ShareResource;
  step1WrapNullifier: string;
  step1RequestId?: string;
  step1TxHash?: string;
  /** Pre-submit persisted Step-2 deterministic shares & root nullifier (C2 fix). */
  step2Shares?: ShareResource[];
  step2RootNullifier?: string;
  feePaidUnitsWei?: string;
  step2RequestId?: string;
  step2TxHash?: string;
  /** Final shareable compact URL `#fragment` (persisted until user confirms backup; H6 fix). */
  compactFragment?: string;
  createdAt: number;
  updatedAt: number;
}

export interface SavedBrowserIdentityRecord {
  v: 2;
  payAddress: string;
  /**
   * 64-hex local seed — persisted ONLY for non-Passkey local browser pockets.
   * For WebAuthn Passkey PRF pockets (`passkeyBacked === true`), the derived seed stays strictly
   * in memory and is NEVER written to localStorage; returning users unlock via Passkey PRF.
   */
  seedHex?: string;
  tokenSymbol: string;
  tokenAddress?: string;
  tokenDecimals?: number;
  shareCommitment?: string;
  txHash?: string;
  /** Persisted claimed shielded note resource so recipient can re-gift or unwrap later without external indexer. */
  claimedResource?: ShareResource;
  /** Optional flag indicating this identity was derived via WebAuthn Passkey PRF. */
  passkeyBacked?: boolean;
  createdAt: number;
}

export type PendingRegiftStatus = "PREPARED" | "SUBMITTED" | "COMPLETED" | "FAILED";

/**
 * Crash-recovery lock persisted BEFORE calling `client.transfer()` during `regiftShieldedNote` (P0-3 fix).
 * Ensures a timeout or closed tab can NEVER orphan funds sent to a freshly generated `#v2.`/`#v2p.` link seed.
 */
export interface PendingRegiftRecord {
  v: 1;
  id: string;
  targetMode: "packet" | "pay-address";
  tokenSymbol: string;
  tokenAddress: string;
  tokenDecimals: number;
  amountUnits: string;
  sourceNullifier: string;
  nextLinkSeedHex?: string;
  nextEffectiveSeedHex?: string;
  hasPassphrase: boolean;
  theme: EnvelopeTheme;
  greeting: string;
  createdResource: ShareResource;
  compactFragment?: string;
  shareUrl?: string;
  recipientLabel: string;
  requestId?: string;
  txHash?: string;
  status: PendingRegiftStatus;
  createdAt: number;
  updatedAt: number;
}

export const LIVE_LOCK_KEY = "shhongbao.live.pending.v2";
export const LIVE_IDENTITIES_KEY = "shhongbao.live.identities.v2";
export const LIVE_REGIFT_KEY = "shhongbao.live.regift.v1";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function defaultStorage(): StorageLike | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

const VALID_PHASES = new Set<LiveLockPhase>([
  "DRAFT",
  "SIGNED",
  "WRAP_SUBMITTED",
  "WRAP_SETTLED",
  "SPLIT_SUBMITTED",
  "READY_TO_BACKUP",
  "SPLIT_SETTLED",
]);

function isDecimalUintString(v: unknown): v is string {
  return typeof v === "string" && /^\d+$/.test(v);
}

function isValidShareResource(v: unknown): v is ShareResource {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.logicRef === "string" &&
    typeof r.labelRef === "string" &&
    isDecimalUintString(r.quantity) &&
    typeof r.valueRef === "string" &&
    typeof r.nonce === "string" &&
    typeof r.randSeed === "string" &&
    typeof r.nkCommitment === "string"
  );
}

/** Validates and loads a LivePendingRecord from storage; returns null on malformed/corrupt data (L7 fix). */
export function loadLiveLock(store: StorageLike | null = defaultStorage()): LivePendingRecord | null {
  if (!store) return null;
  try {
    const raw = store.getItem(LIVE_LOCK_KEY);
    if (!raw) return null;
    const p = JSON.parse(raw) as Partial<LivePendingRecord>;
    if (
      !p ||
      p.v !== 2 ||
      typeof p.phase !== "string" ||
      !VALID_PHASES.has(p.phase as LiveLockPhase) ||
      typeof p.wallet !== "string" ||
      !/^0x[0-9a-fA-F]{40}$/.test(p.wallet) ||
      typeof p.tokenSymbol !== "string" ||
      p.tokenSymbol.trim().length === 0 ||
      p.tokenSymbol.length > 24 ||
      typeof p.seedHex !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(p.seedHex) ||
      typeof p.linkSeedHex !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(p.linkSeedHex) ||
      !Array.isArray(p.amounts) ||
      p.amounts.length < 1 ||
      !p.amounts.every(isDecimalUintString) ||
      !isDecimalUintString(p.wrapAmountWei) ||
      !isDecimalUintString(p.permit2NonceDec) ||
      typeof p.permit2Deadline !== "number" ||
      !Number.isFinite(p.permit2Deadline) ||
      !isValidShareResource(p.step1Resource)
    ) {
      return null;
    }
    return p as LivePendingRecord;
  } catch {
    return null;
  }
}

export function isLockActiveFunds(rec: LivePendingRecord | null): boolean {
  if (!rec) return false;
  return rec.phase !== "DRAFT" && rec.phase !== "SPLIT_SETTLED";
}

/**
 * Persists lock record. Refuses to silently overwrite a DIFFERENT active non-DRAFT lock from another tab (M6 fix).
 */
export function saveLiveLock(record: LivePendingRecord, store: StorageLike | null = defaultStorage()): void {
  if (!store) return;
  const existing = loadLiveLock(store);
  if (
    existing &&
    isLockActiveFunds(existing) &&
    existing.permit2NonceDec !== record.permit2NonceDec
  ) {
    throw new Error("Another browser tab already has an active Live BSC red-packet lock. Resolve or back it up first.");
  }
  try {
    store.setItem(LIVE_LOCK_KEY, JSON.stringify({ ...record, updatedAt: Math.floor(Date.now() / 1000) }));
  } catch {
    // quota / private mode
  }
}

export function clearLiveLock(store: StorageLike | null = defaultStorage()): void {
  if (!store) return;
  try {
    store.removeItem(LIVE_LOCK_KEY);
  } catch {
    // ignore
  }
}

/** Persists a freshly generated Browser Identity record BEFORE submitting a shielded claim (H5 fix; Passkey omits seedHex). */
export function saveBrowserIdentityRecord(
  entry: SavedBrowserIdentityRecord,
  store: StorageLike | null = defaultStorage(),
): void {
  if (!store) return;
  const sanitized: SavedBrowserIdentityRecord = entry.passkeyBacked
    ? (({ seedHex: _omit, ...rest }) => rest)(entry)
    : entry;
  const existing = loadBrowserIdentities(store);
  const idx = existing.findIndex(
    x => x.payAddress === sanitized.payAddress && x.shareCommitment === sanitized.shareCommitment,
  );
  if (idx >= 0) existing[idx] = sanitized;
  else existing.unshift(sanitized);
  try {
    store.setItem(LIVE_IDENTITIES_KEY, JSON.stringify(existing.slice(0, 20)));
  } catch {
    // ignore quota
  }
}

export function loadBrowserIdentities(store: StorageLike | null = defaultStorage()): SavedBrowserIdentityRecord[] {
  if (!store) return [];
  try {
    const raw = store.getItem(LIVE_IDENTITIES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is SavedBrowserIdentityRecord => {
      if (!x || x.v !== 2 || typeof x.payAddress !== "string") return false;
      if (x.passkeyBacked === true) {
        return x.seedHex === undefined || (typeof x.seedHex === "string" && /^[0-9a-fA-F]{64}$/.test(x.seedHex));
      }
      return typeof x.seedHex === "string" && /^[0-9a-fA-F]{64}$/.test(x.seedHex);
    });
  } catch {
    return [];
  }
}

/** Loads pending/completed in-pool re-gift recovery locks (P0-3 fix). */
export function loadPendingRegifts(store: StorageLike | null = defaultStorage()): PendingRegiftRecord[] {
  if (!store) return [];
  try {
    const raw = store.getItem(LIVE_REGIFT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is PendingRegiftRecord =>
        Boolean(x) &&
        x.v === 1 &&
        typeof x.id === "string" &&
        typeof x.tokenSymbol === "string" &&
        typeof x.sourceNullifier === "string" &&
        isValidShareResource(x.createdResource),
    );
  } catch {
    return [];
  }
}

/** Persists a re-gift recovery record BEFORE calling `client.transfer()` and updates it across lifecycle transitions. */
export function savePendingRegift(
  record: PendingRegiftRecord,
  store: StorageLike | null = defaultStorage(),
): void {
  if (!store) return;
  const existing = loadPendingRegifts(store);
  const next: PendingRegiftRecord = { ...record, updatedAt: Math.floor(Date.now() / 1000) };
  const idx = existing.findIndex(x => x.id === next.id);
  if (idx >= 0) existing[idx] = next;
  else existing.unshift(next);
  try {
    store.setItem(LIVE_REGIFT_KEY, JSON.stringify(existing.slice(0, 20)));
  } catch {
    // ignore quota
  }
}

export function removePendingRegift(id: string, store: StorageLike | null = defaultStorage()): void {
  if (!store) return;
  const filtered = loadPendingRegifts(store).filter(x => x.id !== id);
  try {
    if (filtered.length === 0) store.removeItem(LIVE_REGIFT_KEY);
    else store.setItem(LIVE_REGIFT_KEY, JSON.stringify(filtered));
  } catch {
    // ignore
  }
}

export type LockUnlockVerdict =
  | { canUnlock: true; reason: string }
  | {
      canUnlock: false;
      action: "resume_wrap" | "finalize_n1" | "resume_split" | "confirm_backup" | "wait_deadline";
      reason: string;
    };

/**
 * Evaluates whether an interrupted Live Pending Lock can be safely cleared without risking double-payment
 * or orphaned funds, using the on-chain `Permit2.nonceBitmap` result (C1/H4/H6 hardened).
 */
export function evaluateLiveLock(
  rec: LivePendingRecord,
  args: { nonceUsedOnChain: boolean; nowSec: number },
): LockUnlockVerdict {
  if (rec.phase === "DRAFT" || rec.phase === "SPLIT_SETTLED") {
    return { canUnlock: true, reason: "No live unsigned/in-flight funds locked." };
  }
  if (rec.phase === "READY_TO_BACKUP") {
    return {
      canUnlock: false,
      action: "confirm_backup",
      reason: "Red packet settled on BSC! Copy your share link and download the Recovery Pack, then click 'Confirm Backup Saved' to clear this lock.",
    };
  }
  if (args.nonceUsedOnChain) {
    // C1 FIX: NEVER return canUnlock=true when Permit2 already spent tokens — even for N=1!
    if (rec.amounts.length === 1) {
      return {
        canUnlock: false,
        action: "finalize_n1",
        reason: "Single-share Permit2 wrap ALREADY settled on BSC! Click 'Recover Share Link & Pack' below to reconstruct and back up your link before clearing.",
      };
    }
    return {
      canUnlock: false,
      action: "resume_split",
      reason: "Permit2 nonce is ALREADY spent on BSC (root resource holds your funds). Resume Step 2 Split or Unwrap Root back to your wallet.",
    };
  }
  if (args.nowSec > rec.permit2Deadline + 60) {
    return {
      canUnlock: true,
      reason: "Dual-RPC confirmed Permit2 nonce is unused on-chain and deadline has expired (+60s grace). Safe to unlock and retry.",
    };
  }
  if (rec.step1RequestId) {
    return {
      canUnlock: false,
      action: "resume_wrap",
      reason: "Step 1 Wrap request is still pending before Permit2 deadline. Check status again or wait for deadline expiry.",
    };
  }
  return {
    canUnlock: false,
    action: "wait_deadline",
    reason: `Permit2 signature is still valid until ${new Date(rec.permit2Deadline * 1000).toLocaleTimeString()}. Wait for expiry or re-check nonce status before starting another payment.`,
  };
}
