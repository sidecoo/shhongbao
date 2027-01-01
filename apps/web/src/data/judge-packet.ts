/**
 * Public Live Mainnet Red Packet configuration (project-funded Flow A demonstration packet).
 *
 * Design & honest scope:
 * - `liveFragment` is a `v2e.` scrypt(N=2^17) + AES-256-GCM passphrase-encrypted envelope wrapping
 *   the already-funded Flow A 1->8 USDT Year-of-the-Goat mainnet split (`0x7ebebeff...9a3a3b`).
 * - ZERO raw plaintext seeds or spend keys are stored in git or built JS; the envelope is unlocked
 *   locally in the reviewer's browser via real `scrypt + AES-256-GCM` decryption.
 * - `publicDemoCode` is intentionally published for this first-come, first-served public live mainnet
 *   judge demo packet (`8 × 0.10 USDT`) so reviewers can test real `#v2e.` browser decryption and
 *   zero-gas BSC Mainnet claiming in one click without out-of-band coordination.
 * - `publicShareNullifiers` holds ONLY the 8 public one-way nullifier hashes (zero spend authority),
 *   allowing the Hero & Claim Desk to display live remaining shares (`8/8` -> `0/8`) against the durable
 *   Worker snapshot and seamlessly switch to the 10-second interactive preview + 15 mainnet proofs at `0/8`.
 */
export interface JudgeLivePacketConfig {
  /** Compact `#v2.`, `#v2p.`, or `#v2e.` passphrase-encrypted fragment. */
  liveFragment: string;
  /** True when `liveFragment` requires a passphrase (`#v2p.` or `#v2e.`) to decrypt in-browser. */
  passphraseProtected: boolean;
  /** Optional public demo unlock code pre-filled on the Claim Desk for zero-friction reviewer testing. */
  publicDemoCode?: string;
  /** Public one-way nullifier hashes of the funded shares (allows live claimed-count detection with zero spend power). */
  publicShareNullifiers: readonly string[];
  tokenSymbol: string;
  shareCount: number;
  perShareDisplay: string;
  splitTxHash: string;
  note: string;
}

export const JUDGE_LIVE_PACKET: JudgeLivePacketConfig = Object.freeze({
  liveFragment:
    "v2e.WHdvpSDdlUaJaZJIhjhvZiYAzgmob7JhBoidMFINlkTqrcMjcJxY2iHdzV_FiFMcV-qQ1TMU9u81xlFugrU950-5C-0WsFGNUJGkzswFaZ2pn9pvGomonZyTuADW0uyfBhX3d1D2z27ihINkzRHOWXfvk61x3iOrVJB3Ix9at2-A20u3-R7gVvDJ2Mnc7uru2_B6yvEqWNZNiLC_dVy09ePTBkgb1-CVP-9gc1QTd2EdmwGG-WccZb4017ynk0So8kg-3UoDLYgDaq_mr3h2nMFtcZlQ7PowWfCB_owajRr4W0MY5t1UCXJIBLKPyX0-Vz7wKhOi1bo4GjaqnB_zvOscmUTCwLTo9qjDDnM-jy1L9ybOFU2HGU4SBtqe9O5ahYSdNORFHydqk8fqcvJczLBFrn-bJ8p2b5nLS3kylu5FybYEgDDqDFACnrH7sQKobrWScPyQ--6sgpyoJXiCyrJQGSUWNAfdIkMKcd9D2ZwufATZwAEZs1wYcQSRJRTcbEHa6G9SqaPLuxwQ1__iSUX8vepzDILxguEuBMEZU8JUiQUWNYuS1N6to0u1U4cZcwVUgaYHBK3wSEFKxyDpuoFzjWQ_E3PcyPa9l8A8x-s1cwXWbHeFHZZe6PWPyXEjsA5I2TZKn2Hz7q9LG_jDa8ngTBgPIV_AMPjzMsMOK8RZXsLrKlc",
  passphraseProtected: true,
  publicDemoCode: "Goat2027-Anoma-9xK4mQ",
  publicShareNullifiers: Object.freeze([
    "52bffd2e31f0e2b97e4c0bbd21ae92502781300daff702b87c6884f53c10d1e5",
    "f286891293a32844aa8f793fdc54c5f6a2e553d18f7e9b8edacbe46a3795e19f",
    "7ea541e0e643a9b9811997bfcb72c2346bb078ac6c13bd3d50cf2506bd1e71af",
    "70136b6b5adad12695741f1e324ca759d953afdf4bb934b160bb3dcf2988d0cd",
    "4e0209cc68210d685b9f1cc91191b31b13fe802ef7147cb3df92a0ac84306dc4",
    "2034dc8a2463ced382fbbcd1c43cf42a8296ea9bb3df2bbfa948a68256fbd2b3",
    "bbc5008ab04fb303b881e72dec2002333726834c2524298544c8c6b2c987e400",
    "8d141c6cd5755e59b4fd4439ea9b06756e4212146be182e85bacb494d94c2cbf",
  ]),
  tokenSymbol: "USDT",
  shareCount: 8,
  perShareDisplay: "0.10 USDT",
  splitTxHash: "0x7ebebeff30031d61236f38521e7c2bf10c9d535302422af4396e473cba9a3a3b",
  note: "Public project-funded BSC Mainnet Flow A Year-of-the-Goat 1->8 USDT judge demo packet (0.85 USDT wrapped, 8 x 0.10 USDT Tier-16 padded shares; #v2e. scrypt + AES-256-GCM browser decryption demo, first-come first-served; automatically switches to interactive preview and 15 verified mainnet proofs at 0/8).",
});

export function hasLiveJudgePacket(cfg: JudgeLivePacketConfig = JUDGE_LIVE_PACKET): boolean {
  const f = cfg.liveFragment.trim();
  return f.startsWith("v2.") || f.startsWith("v2p.") || f.startsWith("v2e.");
}
