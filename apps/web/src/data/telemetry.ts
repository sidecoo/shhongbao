import visibilityRaw from "../../../../visibility.json";
import evidenceRaw from "../../../../evidence.json";

export interface VisibilityFact {
  fact: string;
  visible_to: string[];
  granted_to?: string[];
  how: string;
}

export interface VisibilityData {
  actors: string[];
  facts: VisibilityFact[];
}

export interface EvidenceEntry {
  kind: string;
  chain?: string;
  protocol?: string;
  networkId?: number;
  category?: string;
  flow?: string;
  asset?: string;
  operation?: string;
  verificationStatus?: string;
  blockNumber?: number;
  gasUsed?: number;
  nullifier?: string;
  commitments?: number;
  ref: string;
  what: string;
  at: string;
}

export const VISIBILITY_DATA: VisibilityData = visibilityRaw as VisibilityData;
export const EVIDENCE_ENTRIES: EvidenceEntry[] = evidenceRaw as EvidenceEntry[];

export type StageExposureLevel = "exposed" | "witness" | "partial" | "blind";

export interface LifecycleStageExposure {
  stage: "Shield" | "Split" | "Claim" | "Unshield";
  level: StageExposureLevel;
  badgeText: string;
  detail: string;
}

export interface VisibilityRoleProfile {
  id: string;
  label: string;
  shortLabel: string;
  /** Maps directly to an actor key in visibility.json. */
  actorKey: string;
  isProverCaution?: boolean;
  summary: string;
  keyMaterialReceived: string;
  keyMaterialNotReceived: string;
  stages: LifecycleStageExposure[];
}

export const VISIBILITY_ROLES: VisibilityRoleProfile[] = [
  {
    id: "public",
    label: "Public Chain Observer",
    shortLabel: "Public (BSC)",
    actorKey: "public",
    summary:
      "Anyone reading BNB Smart Chain logs, explorers, or MEV feeds. Sees only shielded resource counts (padded to 4/8/16/32) and public EVM entry/exit calls.",
    keyMaterialReceived: "None — only public Protocol Adapter ActionExecuted commitments, nullifiers, and ForwarderCallExecuted deposits/withdrawals.",
    keyMaterialNotReceived: "No link seed S, no manifest plaintext, no amounts inside the pool, no Pay Addresses, no sender-to-claimer graph.",
    stages: [
      {
        stage: "Shield",
        level: "exposed",
        badgeText: "● Public EVM Tx",
        detail: "ERC-20 deposit into the Forwarder exposes depositor EVM address, token, and deposited amount.",
      },
      {
        stage: "Split",
        level: "partial",
        badgeText: "◐ Padding Bucket Only",
        detail: "Sees 1 shielded tx creating 4 / 8 / 16 / 32 commitments (padded with sender change). Cannot see sender, share count, or amounts.",
      },
      {
        stage: "Claim",
        level: "blind",
        badgeText: "○ Shielded 1-in Tx",
        detail: "Sees only timestamp of a one-input shielded action. Cannot link claimer to sender, packet, or share amount (timing risk on low-traffic chain noted).",
      },
      {
        stage: "Unshield",
        level: "exposed",
        badgeText: "● Public If Withdrawn",
        detail: "If the claimer withdraws to an EVM address, that ERC-20 transfer is public. Staying inside AnomaPay Pay Addresses keeps it shielded.",
      },
    ],
  },
  {
    id: "link-holder",
    label: "Group Link Holder",
    shortLabel: "Link Holder",
    actorKey: "link holder",
    summary:
      "Anyone holding /c#<seed>, including the chat platform that carried it. Honest group rule: holders decrypt the manifest and see all share amounts before claiming.",
    keyMaterialReceived: "Link seed S (from URL fragment) → derives manifest key K_m and every share keyring K_0..K_{N-1}. Sees sender's manifest signing public key.",
    keyMaterialNotReceived: "Does not learn which Pay Address claimed another share (unless opt-in P2 note is posted), nor sender's other shielded balances.",
    stages: [
      {
        stage: "Shield",
        level: "exposed",
        badgeText: "● Public EVM Tx",
        detail: "Deposits are public on BSC, though not cryptographically linked to the packet manifest unless timing/amount correlates.",
      },
      {
        stage: "Split",
        level: "exposed",
        badgeText: "● Decrypts Manifest",
        detail: "Decrypts fixed-tier AES-GCM manifest: sees total, exact N, every share amount, and greeting before choosing a share. Use Dedicated Links for 1-per-person isolation.",
      },
      {
        stage: "Claim",
        level: "partial",
        badgeText: "◐ Share Index + Time",
        detail: "Can compute share nullifiers locally and see which share index was claimed and when, but NOT who claimed it.",
      },
      {
        stage: "Unshield",
        level: "partial",
        badgeText: "◐ Only If Claimer Exits",
        detail: "Cannot link a claimer's shielded output unless the claimer later performs a correlating public EVM withdrawal.",
      },
    ],
  },
  {
    id: "single-claimer",
    label: "Single Claimer / Sender",
    shortLabel: "Claimer / Sender",
    actorKey: "sender",
    summary:
      "In Dedicated Link mode each recipient holds only S_i for their own single share. The sender holds the Recovery Pack to reclaim unclaimed shares without the Worker.",
    keyMaterialReceived: "Dedicated claimer: only their single share S_i and their own recipient keyring. Sender: own keyring + AES-GCM Recovery Pack.",
    keyMaterialNotReceived: "Dedicated claimer cannot decrypt other recipients' manifests or amounts. Sender cannot see who claimed a share unless opt-in P2 note is used.",
    stages: [
      {
        stage: "Shield",
        level: "exposed",
        badgeText: "● Own Deposit",
        detail: "Sender knows their own shielded deposit; claimers never need an EVM deposit or gas to claim (fee is paid from the share itself).",
      },
      {
        stage: "Split",
        level: "partial",
        badgeText: "◐ Own Scope Only",
        detail: "Sender knows all shares. A dedicated-link recipient sees only their 1-share manifest; other recipients' manifests fail AEAD authentication.",
      },
      {
        stage: "Claim",
        level: "blind",
        badgeText: "○ Recipient Hidden",
        detail: "Claim output is encrypted to the claimer's Pay Address. Sender learns a share's nullifier appeared, not which Pay Address received it.",
      },
      {
        stage: "Unshield",
        level: "partial",
        badgeText: "◐ Claimer's Choice",
        detail: "Stranger closed-loop lets claimers keep funds shielded or withdraw to EVM with an explicit privacy warning.",
      },
    ],
  },
  {
    id: "worker",
    label: "Worker Manifest Operator",
    shortLabel: "Worker Operator",
    actorKey: "sidecoo service",
    summary:
      "Our Cloudflare Worker storing encrypted manifests and serving the full nullifier cache. Blind to S, K_m, amounts, greetings, and sender Pay Address.",
    keyMaterialReceived: "Fixed-tier ciphertext (4 / 16 / 64 KB), 16-byte manifest id, ephemeral ECDSA upload signature, and client IP.",
    keyMaterialNotReceived: "NEVER receives link seed S (kept in URL #fragment and wiped via history.replaceState), K_m, plaintext amounts, greeting, or authority/nullifier keys.",
    stages: [
      {
        stage: "Shield",
        level: "blind",
        badgeText: "○ Not Involved",
        detail: "Worker receives no requests during EVM shielding (only observes public chain events if scanning BSC).",
      },
      {
        stage: "Split",
        level: "partial",
        badgeText: "◐ Opaque Ciphertext + ID",
        detail: "Stores write-once padded ciphertext (4,124 / 16,412 / 65,564 B) + ephemeral upload sig. Cannot read amounts, share count, or greeting.",
      },
      {
        stage: "Claim",
        level: "partial",
        badgeText: "◐ Packet Grouping + IP",
        detail: "Serves encrypted blob by id and the ENTIRE nullifier set (so it never learns which share a claimer inspects). Can group requests by manifest id and IP.",
      },
      {
        stage: "Unshield",
        level: "blind",
        badgeText: "○ Not Involved",
        detail: "Zero involvement in withdrawals or Recovery Pack reclaims — recovery works even if the Worker is deleted or offline.",
      },
    ],
  },
  {
    id: "prover",
    label: "AnomaPay Proving Operator",
    shortLabel: "Proving Operator ⚠",
    actorKey: "AnomaPay prover",
    isProverCaution: true,
    summary:
      "HONEST DISCLOSURE: Under AnomaPay's current delegated proving model (Heliax backend / Vast.ai provers), the prover receives the unencrypted transaction witness during proof generation.",
    keyMaterialReceived:
      "Consumed resource plaintexts, owner's nullifier key (nk), authority & encryption public keys, authorization signature, and created receivers' public keys.",
    keyMaterialNotReceived:
      "NEVER receives any authority private key — therefore the proving operator CANNOT forge signatures or steal funds, even if fully compromised.",
    stages: [
      {
        stage: "Shield",
        level: "exposed",
        badgeText: "● Public + Witness",
        detail: "Sees public deposit plus resource plaintext & receiver public keys when proving the shield action.",
      },
      {
        stage: "Split",
        level: "witness",
        badgeText: "⚠ Witness Visible",
        detail: "Temporarily sees sender public keys, nullifier key, exact N, every share amount, and padding outputs in the proving witness. Cannot steal funds.",
      },
      {
        stage: "Claim",
        level: "witness",
        badgeText: "⚠ Witness Visible",
        detail: "Sees share nullifier key, share amount, fee, and recipient Pay Address public keys during claim proof generation. Cannot forge spends.",
      },
      {
        stage: "Unshield",
        level: "exposed",
        badgeText: "● Full Exit Witness",
        detail: "Sees consumed shielded resource and destination EVM withdrawal address & amount.",
      },
    ],
  },
];

export const BSC_EMPIRICAL_DATA = {
  window: "2026-11-20 → 2026-12-03 (Taipei), BSC blocks 134,531,505–137,185,882",
  contracts: [
    { name: "AgcRedPackets", address: "0x23cede0f38e39924b215092710d95a6e1c9e7dfe", packets: 150 },
    { name: "USDT Red Packet", address: "0x0982f3c50e1447839a011346c9d98b9ecee8f8c8", packets: 3 },
  ],
  packetsTotal: 153,
  claimsTotal: 6642,
  uniqueClaimers: 3481,
  publicExposureRate: "100%",
  crossPacketLinkable: 1566,
  sampledWithFunder: 666,
  sharedFunderCount: 329,
  sharedFunderPct: "49.4%",
  personalOperatorCount: 225,
  personalOperatorPct: "33.8%",
  examplePacket: {
    name: "AgcRedPackets #1 & #10",
    creator: "0x536416ec0d1079bb2f54f5c8d9ba3c13e72966c2",
    txHash: "0xd4134049ac9b2f7d55ae19be67159091b80c6c970949cc7eb6429b4975c6013a",
    shares: 1000,
    sharedFunder: "0x4e1ea7d2ab6c0f230970deb5a3cb3a78a826cc16",
    sharedFunderNonce: 190,
    linkedClaimersPerPacket: 28,
  },
  anomaPayBsc72h: {
    protocolAdapter: "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b",
    endBlock: 139955779,
    actionExecutedCount: 20,
    createdResourcePayloads: 45,
    forwarderCalls: 11,
  },
} as const;

export const MUTATION_ROWS = [
  { file: "build.ts", run1: "66.29%", final: "96.67%", survivors: "3 (unreachable/equivalent)" },
  { file: "derive.ts", run1: "86.79%", final: "100.00%", survivors: "0" },
  { file: "manifest.ts", run1: "60.54%", final: "100.00%", survivors: "0" },
  { file: "padding.ts", run1: "86.67%", final: "100.00%", survivors: "0" },
  { file: "split.ts", run1: "78.57%", final: "92.86%", survivors: "5 (V8 comparator equivalent)" },
  { file: "validate.ts", run1: "82.52%", final: "96.12%", survivors: "4 (equivalent)" },
] as const;

export const UPSTREAM_ISSUE_URL = "https://github.com/anoma/anoma-app-sdk/issues/88";
export const UPSTREAM_PR90_URL = "https://github.com/anoma/anoma-app-sdk/pull/90";
export const UPSTREAM_FORK_COMMIT_URL = "https://github.com/boowenchen/anoma-app-sdk/commit/d598301";
export const UPSTREAM_COMPARE_URL = "https://github.com/anoma/anoma-app-sdk/compare/main...boowenchen:fix/node-file-wasm-loader";

export const NODE_WASM_PATCH_DIFF = `diff --git a/arm-bindings/bundled/index.ts b/arm-bindings/bundled/index.ts
index 7da6618..30b2ba8 100644
--- a/arm-bindings/bundled/index.ts
+++ b/arm-bindings/bundled/index.ts
@@ -8,12 +8,28 @@ import initAsync from "../generated/web/wasm-bindgen/index.js";
 
 export * from "../generated/web/arm_bindings";
 
-export async function initArmBindings() {
+/**
+ * Loads the wasm module and initializes the bindings.
+ *
+ * Pass \`wasm\` (bytes or a compiled module) to skip the default lookup. Without
+ * it the binary is located next to the emitted bundle; under Node that URL is a
+ * \`file:\` URL, which Node's \`fetch\` cannot load, so it is read from disk.
+ */
+export async function initArmBindings(wasm?: BufferSource | WebAssembly.Module) {
   const wasmUrl = new URL(
     "../../generated/web/wasm-bindgen/index_bg.wasm",
     import.meta.url
   );
-  await initAsync({ module_or_path: wasmUrl });
+  let source: BufferSource | WebAssembly.Module | URL = wasm ?? wasmUrl;
+  if (!wasm && wasmUrl.protocol === "file:") {
+    // Kept out of static analysis so browser bundles never pull in node:fs.
+    const fsModule = "node:fs/promises";
+    const { readFile } = (await import(/* @vite-ignore */ fsModule)) as {
+      readFile: (url: URL) => Promise<Uint8Array>;
+    };
+    source = await readFile(wasmUrl);
+  }
+  await initAsync({ module_or_path: source });
   arm_bindings.default.initialize();
 }`;
