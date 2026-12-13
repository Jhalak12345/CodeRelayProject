// Per-user Ed25519 keypairs. Private keys are stored AES-256-GCM encrypted with a
// key derived from SESSION_SECRET (server-side custody — see README limitations).
const crypto = require("crypto");
const encKey = () => crypto.createHash("sha256").update("teamtrace-user-keys:" + process.env.SESSION_SECRET).digest();
function generateUserKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ type: "spki", format: "pem" });
  const priv = privateKey.export({ type: "pkcs8", format: "pem" });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encKey(), iv);
  const enc = Buffer.concat([cipher.update(priv, "utf8"), cipher.final()]);
  const packed = [iv, cipher.getAuthTag(), enc].map((b) => b.toString("base64")).join(".");
  return { publicKeyPem: pub, privateKeyEnc: packed };
}
function signWithUserKey(privateKeyEnc, payload) {
  const [iv, tag, enc] = privateKeyEnc.split(".").map((s) => Buffer.from(s, "base64"));
  const decipher = crypto.createDecipheriv("aes-256-gcm", encKey(), iv);
  decipher.setAuthTag(tag);
  const priv = Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
  return crypto.sign(null, Buffer.from(payload, "utf8"), priv).toString("hex");
}
function verifyWithPublicKey(publicKeyPem, payload, signatureHex) {
  try {
    return crypto.verify(null, Buffer.from(payload, "utf8"), publicKeyPem, Buffer.from(signatureHex, "hex"));
  } catch { return false; }
}
module.exports = { generateUserKeys, signWithUserKey, verifyWithPublicKey };
