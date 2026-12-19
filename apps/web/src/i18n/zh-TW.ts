import type { Messages } from "./en.js";

export const zhTW: Messages = {
  brandSub: "AnomaPay 私密紅包",
  navSend: "發紅包",
  navClaim: "領取與復原",
  navVisibility: "誰看得到什麼",
  navEvidence: "實鏈證據與 SDK",
  navGithub: "GitHub ↗",
  modeLive: "BSC 主網實鏈（Permit2）",
  modeSim: "模擬沙盒模式",
  settingsBtn: "設定",
  ribbonLive:
    "BSC 主網實鏈（Permit2 Beta）：免憑證直連 pay.v2.prod.heliax.app（v2.8.0）與 ProtocolAdapter v2.0.2。精簡紅包資料全數封裝於網址 #fragment，無後端託管、無 30 天過期，已領狀態由自營 Worker 全量快照本機比對。",
  ribbonSim:
    "模擬沙盒模式：於瀏覽器本機執行真實 @anomaorg/anoma-app-sdk@2.0.1 WASM、AES-GCM 與 HKDF 密碼學及 Worker 驗簽，無須真實資金即可體驗。隨時可切換至 BSC 主網實鏈（Permit2）。",
  settingsTitle: "執行模式與端點設定",
  settingsModeLabel: "執行模式",
  settingsModeLive: "BSC 主網實鏈（Permit2 Beta · 真實 USDT/USDC · 18 位小數）",
  settingsModeSim: "模擬沙盒模式（零資金本機驗證 · 6 位小數）",
  settingsBackendLabel: "AnomaPay v2 後端網址",
  settingsWorkerLabel: "自營 Nullifier 快照 Worker 網址",
  settingsConfLabel: "BSC 確認區塊數",
  settingsSave: "儲存設定",
  settingsCancel: "取消",
  langToggle: "English",

  // Live Send Desk
  liveEyebrow: "BSC 主網實鏈 · Permit2 Beta · 零後端 #fragment 連結",
  liveHeading: "封裝 BSC 主網私密紅包",
  liveLead:
    "連接你的 BSC 錢包，只需一次 Permit2 簽章即可切分 1–16 份私密 USDT 或 USDC 紅包。連結本身以精簡格式帶走全部領取資料，不經伺服器託管、不會過期。",
  liveWalletTitle: "BSC 錢包（EIP-6963）",
  liveConnectBtn: "連接 BSC 錢包",
  liveConnected: "已連接",
  liveNoWallet: "未偵測到 EVM 錢包。請安裝 MetaMask、Rabby 或 Binance Wallet，或切回「模擬沙盒模式」免錢包體驗。",
  liveTokenLabel: "幣種（BSC BEP-20 · 18 位小數）",
  liveTotalLabel: "紅包總金額",
  liveCountLabel: "紅包份數（1–16 份）",
  liveMinLabel: "單份最低金額",
  liveMsgLabel: "祝福語（封裝於精簡 #fragment，上限 120 bytes）",
  livePassphraseLabel: "選填口令密碼保護（scrypt + AES-256-GCM）",
  livePassphraseHint:
    "誠實提醒：口令可防機器人掃連結與誤轉，但無法擋下拿到連結後願意花時間離線暴力破解的人。scrypt（N=2^17）約佔 128 MB 記憶體，大額發送前建議先測手機內建瀏覽器。",
  livePadLabel: "補空輸出至 {4, 8, 16} 筆承諾（1 wei 拋棄式補空金鑰）",
  livePadHint: "使用一次性補空金鑰填滿區塊層級，避免公開 BSC ActionExecuted 日誌洩漏實際份數 N。",
  liveEdgeTitle: "邊緣隱私健檢提醒",
  liveEdgePermit2:
    "誠實揭露：Permit2 入金會在 BscScan 公開你的發送地址與總金額。隨機金額已強制量化為 0.01 USDT（10^16 wei）倍數，避免 18 位小數成為唯一關聯指紋。",
  liveEdgeNonRound:
    "提醒：你輸入的總額（{total} {token}）不是整數。選用常見整數（如 1、5、10）更能融入目前 BSC AnomaPay 匿名集（建置快照：{txs} 筆交易 / {tags} 個標籤）。",
  liveSubmitBtn: "授權並於 BSC 主網封裝 {amount} {token}",
  livePendingTitle: "進行中的主網防雙付鎖（斷線續追與防掉資保護）",
  liveResumeSplitBtn: "續跑第二步分拆（Step 2 Split）",
  liveAbortRootBtn: "中止並將母資源退回錢包",
  liveCheckLockBtn: "查鏈核對 Permit2 Nonce 狀態",
  liveCopyLinkBtn: "複製精簡紅包連結",
  liveCopyCardBtn: "複製群組邀請卡（不含金額）",
  liveDownloadRecBtn: "下載主網復原包（JSON）",
  liveViewBsc: "於 BscScan 查看 ↗",
  liveViewGnoma: "於 Gnoma Explorer 查看 ↗",

  // Live Claim Desk
  liveClaimEyebrow: "BSC 主網領取 · 免 BNB Gas 池內領取與直接出金",
  liveClaimHeading: "開啟並領取 BSC 主網紅包",
  liveClaimLead:
    "於瀏覽器本機解析 #v2. / #v2p. 精簡連結，透過自營 Worker 全量 /nullifiers 快照本機比對已領狀態（不洩漏單筆查詢），並透過 pay.v2.prod.heliax.app 免 BNB Gas 結算。",
  liveClaimInputLabel: "貼上主網精簡紅包連結（#v2.… 或 #v2p.…）",
  liveClaimUnlockLabel: "此紅包受口令保護，請輸入解鎖口令",
  liveClaimUnlockBtn: "解鎖紅包",
  liveClaimInspectBtn: "解析精簡連結",
  liveClaimDestDefault: "留在 AnomaPay 隱私池領取（推薦 · $0 手續費）",
  liveClaimDestUnwrap: "免 Gas 直接出金至任意 BSC 0x 地址（進階 · 約 0.014 USDT 費用由份額扣除）",
  liveClaimPayAddrLabel: "收款人 AnomaPay Pay Address（留空將即時產生可匯出的瀏覽器隱私票據）",
  liveClaimEvmAddrLabel: "收款人 BSC 0x 地址（免 BNB Gas、免錢包簽章、免帳號）",
  liveClaimUnwrapWarn:
    "隱私提醒：立刻出金（Unwrap）會在 BscScan 公開你的收款地址與實收金額，若緊接著發包時間領取容易與發包總額關聯。預設改選「留在隱私池領取」既享 $0 手續費又能保持遮蔽。",
  liveClaimActionBtn: "領取第 #{index} 份（{amount} {token}）",
  liveReclaimHeading: "發送人免 Gas 回收未領份額（匯入主網復原包 JSON）",
  liveReclaimBtn: "回收未領份額回 BSC 地址",
};
