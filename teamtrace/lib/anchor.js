// Optional EVM testnet anchoring: publishes ONLY hashes (issuer key hash,
// revocation hashes) as calldata in a 0-value self-transfer. No personal data.
// Fully off unless ANCHOR_RPC_URL + ANCHOR_PRIVATE_KEY are set in .env.
const crypto = require("crypto");
const enabled = () => !!(process.env.ANCHOR_RPC_URL && process.env.ANCHOR_PRIVATE_KEY);
async function anchorHash(hashHex) {
  if (!enabled()) return null;
  const { ethers } = require("ethers");
  const provider = new ethers.JsonRpcProvider(process.env.ANCHOR_RPC_URL);
  const wallet = new ethers.Wallet(process.env.ANCHOR_PRIVATE_KEY, provider);
  const tx = await wallet.sendTransaction({ to: wallet.address, value: 0, data: "0x" + hashHex.replace(/^0x/, "") });
  return { txHash: tx.hash, chain: process.env.ANCHOR_CHAIN_NAME || "evm-testnet" };
}
const issuerKeyHash = (publicKeyPem) => crypto.createHash("sha256").update(publicKeyPem || "").digest("hex");
module.exports = { enabled, anchorHash, issuerKeyHash };
