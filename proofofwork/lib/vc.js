// W3C Verifiable Credential export/verify for a signed claim.
// Proof format is a simplified Ed25519 proof (hex signature over the canonical
// claim payload) — documented honestly in README; structure follows VC 2.0.
const { claimPayload, claimHash } = require("./claims-core");
const { verifyPayload, getPublicKeyPem } = require("../signing");
const { verifyWithPublicKey } = require("./keys");

function buildVC(claim, ownerName, approverKeys) {
  const base = process.env.APP_BASE_URL || "http://localhost:3000";
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: `${base}/c/${claim.id}`,
    type: ["VerifiableCredential", "TeamContributionCredential"],
    issuer: { id: `${base}/public-key`, name: "ProofOfWork" },
    validFrom: claim.created_at || new Date().toISOString(),
    credentialSubject: {
      name: ownerName,
      contribution: { title: claim.title, work: claim.work, repo: claim.repo, skills: claim.skills || [], evidence: claim.links },
      claimHash: claimHash(claim),
      approvals: Object.entries(claim.approvals || {}).map(([roll, a]) => ({
        approver: roll, approved: !!a.approved, signature: a.signature || null,
        publicKey: approverKeys[roll] || null,
      })),
    },
    credentialStatus: { id: `${base}/c/${claim.id}`, type: "ProofOfWorkRevocationCheck", revoked: !!claim.revoked },
    proof: {
      type: "Ed25519Signature2020",
      created: new Date().toISOString(),
      verificationMethod: `${base}/public-key`,
      proofPurpose: "assertionMethod",
      // Canonical payload is embedded so anyone can verify offline.
      payload: claimPayload(claim),
      proofValue: claim.signature,
    },
  };
}
// Verify an uploaded VC: issuer signature + each approver signature. Revocation
// is checked by the caller against the DB when the claim id is known.
function verifyVC(vc) {
  const checks = [];
  try {
    if (!vc || !vc.proof || !vc.credentialSubject) return { valid: false, checks: ["Not a ProofOfWork credential file."] };
    const issuerOk = verifyPayload(vc.proof.payload, vc.proof.proofValue);
    checks.push(issuerOk ? "Issuer (ProofOfWork) signature: valid" : "Issuer signature: INVALID");
    let approversOk = true;
    for (const a of vc.credentialSubject.approvals || []) {
      if (!a.approved) { approversOk = false; checks.push(`Approver ${a.approver}: not approved`); continue; }
      const ok = a.publicKey && a.signature && verifyWithPublicKey(a.publicKey, vc.proof.payload, a.signature);
      if (!ok) approversOk = false;
      checks.push(`Approver ${a.approver} signature: ${ok ? "valid" : "INVALID"}`);
    }
    const hashOk = vc.credentialSubject.claimHash ===
      require("crypto").createHash("sha256").update(vc.proof.payload).digest("hex");
    checks.push(hashOk ? "Claim hash matches payload" : "Claim hash MISMATCH");
    return { valid: issuerOk && approversOk && hashOk, checks };
  } catch (e) { return { valid: false, checks: [`Could not parse credential: ${e.message}`] }; }
}
module.exports = { buildVC, verifyVC };
