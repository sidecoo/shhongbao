export const en = {
  brandSub: "AnomaPay Private Red Packets",
  navSend: "Send Desk",
  navClaim: "Claim & Recovery",
  navVisibility: "Who Can See What",
  navEvidence: "Evidence & SDK",
  navGithub: "GitHub ↗",
  modeLive: "Live BSC (Permit2)",
  modeSim: "Simulated Studio",
  settingsBtn: "Settings",
  ribbonLive:
    "Live BSC Mainnet (Permit2 Beta): Direct zero-credential settlement via pay.v2.prod.heliax.app (v2.8.0) and ProtocolAdapter v2.0.2. Compact links live entirely in the URL #fragment; nullifiers sync from our own Worker snapshot.",
  ribbonSim:
    "Simulated Studio Active: Running real @anomaorg/anoma-app-sdk@2.0.1 WASM, AES-GCM & HKDF crypto, and Worker verification locally with 0 funds required. Switch to Live BSC Mainnet (Permit2) at any time.",
  settingsTitle: "Execution Mode & Endpoints",
  settingsModeLabel: "Execution Mode",
  settingsModeLive: "Live BSC Mainnet (Permit2 Beta · Real USDT/USDC · 18 decimals)",
  settingsModeSim: "Simulated Studio (Zero-fund local prover · 6 decimals)",
  settingsBackendLabel: "AnomaPay v2 Backend URL",
  settingsWorkerLabel: "Self-Hosted Nullifier Worker URL",
  settingsConfLabel: "Required BSC Confirmations",
  settingsSave: "Save Settings",
  settingsCancel: "Cancel",
  langToggle: "繁體中文",

  // Live Send Desk
  liveEyebrow: "Live BSC Mainnet · Permit2 Beta · Zero-Backend #fragment Links",
  liveHeading: "Seal a Live Shielded Red Packet",
  liveLead:
    "Fund 1–16 private USDT or USDC shares directly from your BSC wallet using one Permit2 signature. Links encode compact share data inside the URL #fragment (no server storage, no 30-day TTL).",
  liveWalletTitle: "BSC Wallet (EIP-6963)",
  liveConnectBtn: "Connect BSC Wallet",
  liveConnected: "Connected",
  liveNoWallet: "No EVM wallet detected. Install MetaMask, Rabby, or Binance Wallet, or switch to Simulated Studio to test without a wallet.",
  liveTokenLabel: "Token (BSC BEP-20 · 18 decimals)",
  liveTotalLabel: "Total Packet Amount",
  liveCountLabel: "Number of Shares (1–16)",
  liveMinLabel: "Minimum Share Floor",
  liveMsgLabel: "Greeting (inside compact #fragment, max 120 B)",
  livePassphraseLabel: "Optional Passphrase Protection (scrypt + AES-256-GCM)",
  livePassphraseHint:
    "Honest warning: deters bots and accidental forwards, NOT a determined offline brute-force attacker with the link. scrypt (N=2^17) uses ~128 MB RAM — test on mobile webviews before large sends.",
  livePadLabel: "Pad outputs to {4, 8, 16} commitments (1-wei throwaway padding)",
  livePadHint: "Hides exact share count N on public BSC ActionExecuted logs using ephemeral padding keys.",
  liveEdgeTitle: "Honest Edge-Privacy Advisor",
  liveEdgePermit2:
    "Permit2 entry reveals your BSC address and total wrapped amount on BscScan. Random splits are quantized to 0.01 USDT (10^16 wei) so individual shares do not form unique 18-decimal fingerprints.",
  liveEdgeNonRound:
    "Tip: Your total ({total} {token}) is a non-round number. Round totals (e.g. 1, 5, 10) blend better into the BSC AnomaPay anonymity set ({txs} txs / {tags} tags snapshot).",
  liveSubmitBtn: "Approve & Seal {amount} {token} on BSC Mainnet",
  livePendingTitle: "Active Live Payment Lock (Double-Spend & Crash Protection)",
  liveResumeSplitBtn: "Resume Step 2 Split",
  liveAbortRootBtn: "Abort & Refund Root to Wallet",
  liveCheckLockBtn: "Verify Permit2 Nonce On-Chain",
  liveCopyLinkBtn: "Copy Compact Share Link",
  liveCopyCardBtn: "Copy Chat Invite Card (No Amount)",
  liveDownloadRecBtn: "Download Live Recovery Pack (JSON)",
  liveViewBsc: "View on BscScan ↗",
  liveViewGnoma: "View on Gnoma Explorer ↗",

  // Live Claim Desk
  liveClaimEyebrow: "Live BSC Claim · Zero-Gas Shielded & Unwrap Settlement",
  liveClaimHeading: "Open & Claim a Live BSC Red Packet",
  liveClaimLead:
    "Decodes compact #v2. / #v2p. fragments locally in your browser, checks claimed status against our full /nullifiers snapshot (never per-share), and settles via pay.v2.prod.heliax.app with zero BNB gas.",
  liveClaimInputLabel: "Paste Live Compact Link (#v2.… or #v2p.…)",
  liveClaimUnlockLabel: "Passphrase Required to Decrypt Envelope",
  liveClaimUnlockBtn: "Unlock Envelope",
  liveClaimInspectBtn: "Inspect Compact Link",
  liveClaimDestDefault: "Shielded In-Pool Claim (Recommended · $0 AnomaPay Fee)",
  liveClaimDestUnwrap: "Zero-Gas Unwrap to BSC 0x Address (Advanced · ~0.014 USDT Fee)",
  liveClaimPayAddrLabel: "Recipient AnomaPay Pay Address (leave blank to mint an instant exportable Browser Shielded Note)",
  liveClaimEvmAddrLabel: "Recipient BSC 0x Address (zero BNB gas, no wallet signature needed)",
  liveClaimUnwrapWarn:
    "Privacy note: Unwrapping immediately publishes your BSC address and net amount on BscScan, which can correlate with the sender's wrap total if claimed right away. Shielded In-Pool Claim keeps funds private for $0 fee.",
  liveClaimActionBtn: "Claim Share #{index} ({amount} {token})",
  liveReclaimHeading: "Sender Zero-Gas Reclaim (from Live Recovery Pack JSON)",
  liveReclaimBtn: "Reclaim Unclaimed Shares to BSC Address",

  // v3 Upgrades: k-Anonymity Radar, Offline Share Card & Dual-Mode Galileo v2 Inbox
  liveRadarTitle: "Live BSC Forwarder k-Anonymity Radar",
  liveRadarApplyCrowded: "Apply Most Crowded Bucket ({bucket} {token} · k={k})",
  liveRadarRefresh: "Refresh Live Radar",
  liveCardHeading: "Zero-Tracking Offline Red Packet Card (SVG / PNG)",
  liveCardNote: "Generated 100% locally in your browser (zero external requests, 0 Telegram Bot IDs stored, no plaintext amounts or bearer secrets embedded).",
  liveCardDownloadSvg: "Download Offline SVG Card",
  liveCardDownloadPng: "Export Offline PNG Card (Canvas)",
  liveInboxTitle: "Dual-Mode Inbox Privacy Comparison (Worker Snapshot vs. Galileo v2 · PR #90)",
  liveInboxWorkerTitle: "Default: Zero-Leak Worker Snapshot",
  liveInboxGalileoTitle: "Opt-In: Official Galileo v2 Indexer (PR #90)",
  liveInboxConsent: "I understand first scan permanently registers my discovery key on Galileo v2 (POST /add_key), allowing Galileo to correlate future incoming notes along with my IP and query timestamps (it CANNOT read amounts or spend funds).",
  liveInboxScanBtn: "Scan Galileo v2 Inbox Balance",
  liveDelayBtn: "Suggest Random Claim Delay (5–30 min)",
} as const;

export type MessageKey = keyof typeof en;
export type Messages = Record<MessageKey, string>;
