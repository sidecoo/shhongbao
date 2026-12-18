// Generates test/vectors.json from the frozen derivation. TEST ONLY seed (32 x 0x01).
// Run once, review by hand, commit. After that test/derive.test.ts compares field by field and any drift fails.
import { writeFileSync } from "node:fs";
import { encodePayAddress, extractUserPublicKeys } from "@anomaorg/anoma-app-sdk";
import { initSdkNode, manifestId, manifestKey, passphraseSeed, shareIkm, shareKeyring, encodeLink, toHexStr } from "../src/index.js";

await initSdkNode();
const S = new Uint8Array(32).fill(1); // test only
const shares = [0, 1, 12].map(i => {
  const K = shareKeyring(S, i);
  const pub = extractUserPublicKeys(K);
  return {
    index: i,
    ikm: toHexStr(shareIkm(S, i)),
    authorityPublicKey: toHexStr(pub.authorityPublicKey),
    nullifierKeyCommitment: toHexStr(pub.nullifierKeyCommitment),
    discoveryPublicKey: toHexStr(pub.discoveryPublicKey),
    encryptionPublicKey: toHexStr(pub.encryptionPublicKey),
    payAddress: encodePayAddress(pub),
  };
});
const out = {
  note: "TEST ONLY seed. Frozen v1 vectors: any change means the derivation changed.",
  S: toHexStr(S),
  link: encodeLink(S),
  manifestKey: toHexStr(manifestKey(S)),
  manifestId: manifestId(S),
  shares,
  passphrase: { S_link: toHexStr(S), passphrase: "correct horse battery staple", seed: toHexStr(passphraseSeed(S, "correct horse battery staple")) },
};
writeFileSync(new URL("../test/vectors.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(out, null, 2));
