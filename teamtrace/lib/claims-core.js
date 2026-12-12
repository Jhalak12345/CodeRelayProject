// Canonical claim payload + hashing. Any edit to these fields breaks signatures.
const crypto = require("crypto");
const approverList = (c) => Object.keys(c.approvals || {}).sort();
const claimPayload = (c) => JSON.stringify({
  v: 1, id: c.id, owner: c.owner, title: c.title, work: c.work,
  links: c.links, skills: c.skills || [], repo: c.repo || null, approvers: approverList(c),
});
const claimHash = (c) => crypto.createHash("sha256").update(claimPayload(c)).digest("hex");
const allApproved = (c) => {
  const vals = Object.values(c.approvals || {});
  return vals.length > 0 && vals.every((a) => a && a.approved && a.signature);
};
module.exports = { claimPayload, claimHash, allApproved, approverList };
