const express = require("express");
const QRCode = require("qrcode");
const pool = require("../lib/db");
const requireRole = require("../lib/auth");
const { signPayload, verifyPayload } = require("../signing");
const { claimPayload, allApproved } = require("../lib/claims-core");
const { signWithUserKey, verifyWithPublicKey, generateUserKeys } = require("../lib/keys");
const { checkEvidence, fetchMemberWork, parseGithubUrl } = require("../lib/github");
const { draftClaim } = require("../lib/ai");
const { buildVC, verifyVC } = require("../lib/vc");
const anchor = require("../lib/anchor");
const { csrfToken, rateLimit } = require("../lib/security");
const router = express.Router();
const student = requireRole("student");
const list = (s) => [...new Set(String(s || "").split(/[\s,]+/).filter(Boolean))];

async function namesFor(rolls) {
  if (!rolls.length) return {};
  const ph = rolls.map((_, i) => `$${i + 1}`).join(",");
  const { rows } = await pool.query(`SELECT login_id, full_name, public_key FROM users WHERE login_id IN (${ph})`, rolls);
  return Object.fromEntries(rows.map((r) => [r.login_id, r]));
}
function claimStatus(c, approverKeys) {
  if (c.revoked) return { label: "Revoked", ok: false };
  if (!c.signature) return { label: "Waiting for teammate approval", ok: false };
  if (!verifyPayload(claimPayload(c), c.signature)) return { label: "Invalid: data was changed after signing", ok: false };
  for (const [roll, a] of Object.entries(c.approvals)) {
    const key = approverKeys[roll]?.public_key;
    if (!a.approved || !key || !verifyWithPublicKey(key, claimPayload(c), a.signature || ""))
      return { label: "Invalid: an approval signature does not verify", ok: false };
  }
  return { label: "Verified", ok: true };
}

router.get("/claims", student, async (req, res, next) => {
  try {
    const me = req.session.user.loginId;
    const { rows } = await pool.query("SELECT * FROM claims ORDER BY id DESC");
    const mine = rows.filter((c) => c.owner === me || me in c.approvals);
    const skill = (req.query.skill || "").trim().toLowerCase();
    res.render("claims", {
      me, csrf: csrfToken(req), error: req.query.error, success: req.query.success,
      skill, claims: skill ? mine.filter((c) => (c.skills || []).some((s) => s.toLowerCase() === skill)) : mine,
    });
  } catch (e) { next(e); }
});

// AI/template draft from GitHub activity. Returns a draft only — never saved here.
router.post("/claims/draft", student, rateLimit({ max: 20 }), async (req, res) => {
  const repo = String(req.body.repo || "").trim();
  const username = String(req.body.username || "").trim();
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !/^[\w-]+$/.test(username))
    return res.status(400).json({ success: false, message: "Enter repo as owner/name and a GitHub username." });
  try {
    const work = await fetchMemberWork(repo, username);
    if (!work.commits.length && !work.prs.length)
      return res.status(404).json({ success: false, message: `No commits or PRs found for ${username} in ${repo}.` });
    const draft = await draftClaim({ repo, username, ...work });
    res.json({ success: true, draft });
  } catch (e) {
    res.status(502).json({ success: false, message: "Could not fetch from GitHub. Check the repo name, or add the claim manually." });
  }
});

router.post("/claims", student, async (req, res, next) => {
  try {
    const me = req.session.user.loginId;
    const title = String(req.body.title || "").trim().slice(0, 100);
    const work = String(req.body.work || "").trim().slice(0, 2000);
    const repo = String(req.body.repo || "").trim().slice(0, 200) || null;
    const urls = list(req.body.links).slice(0, 10);
    const mates = list(req.body.teammates).filter((r) => r !== me).slice(0, 10);
    const skills = list(req.body.skills).slice(0, 10).map((s) => s.slice(0, 40));
    const fail = (msg) => res.redirect(`/claims?error=${encodeURIComponent(msg)}`);
    if (!title || !work) return fail("Title and description are required.");
    if (!urls.length || !urls.every((u) => parseGithubUrl(u))) return fail("Add at least one GitHub commit/PR link.");
    if (!mates.length) return fail("Add at least one teammate (not yourself) to approve.");
    if (repo && !/^[\w.-]+\/[\w.-]+$/.test(repo)) return fail("Repo must look like owner/name.");
    const known = await namesFor(mates);
    if (mates.some((r) => !known[r])) return fail("Every teammate roll number must be registered first.");
    const meRow = (await pool.query("SELECT github_username FROM users WHERE login_id = $1", [me])).rows[0];
    const evidence = await checkEvidence(urls, repo, meRow?.github_username);
    await pool.query(
      "INSERT INTO claims (owner, title, work, links, approvals, skills, repo, evidence_check) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
      [me, title, work, JSON.stringify(urls),
       JSON.stringify(Object.fromEntries(mates.map((r) => [r, { approved: false }]))),
       JSON.stringify(skills), repo, JSON.stringify(evidence)],
    );
    res.redirect("/claims?success=" + encodeURIComponent("Claim added. Teammates can now approve it."));
  } catch (e) { next(e); }
});

router.post("/claims/:id/approve", student, async (req, res, next) => {
  try {
    const me = req.session.user.loginId;
    const id = Number(req.params.id) || 0;
    const { rows } = await pool.query("SELECT * FROM claims WHERE id = $1", [id]);
    const c = rows[0];
    if (!c || c.revoked || !(me in c.approvals) || c.owner === me)
      return res.redirect("/claims?error=" + encodeURIComponent("You cannot approve this claim."));
    // Ensure approver has a keypair (older accounts may not).
    let user = (await pool.query("SELECT * FROM users WHERE login_id = $1", [me])).rows[0];
    if (!user.private_key_enc) {
      const k = generateUserKeys();
      await pool.query("UPDATE users SET public_key = $2, private_key_enc = $3 WHERE login_id = $1",
        [me, k.publicKeyPem, k.privateKeyEnc]);
      user = { ...user, private_key_enc: k.privateKeyEnc };
    }
    const signature = signWithUserKey(user.private_key_enc, claimPayload(c));
    const approvals = { ...c.approvals, [me]: { approved: true, signature, at: new Date().toISOString() } };
    const updated = { ...c, approvals };
    const serverSig = allApproved(updated) ? signPayload(claimPayload(c)) : c.signature;
    // Optimistic lock on the approvals value we read, so concurrent approvals don't clobber.
    const upd = await pool.query(
      "UPDATE claims SET approvals = $2, signature = $3 WHERE id = $1 AND approvals = $4 AND NOT revoked",
      [id, JSON.stringify(approvals), serverSig, JSON.stringify(c.approvals)],
    );
    if (!upd.rowCount) return res.redirect("/claims?error=" + encodeURIComponent("Claim changed while approving. Try again."));
    res.redirect("/claims?success=" + encodeURIComponent("Approved and signed with your key."));
  } catch (e) { next(e); }
});

router.post("/claims/:id/revoke", student, async (req, res, next) => {
  try {
    const id = Number(req.params.id) || 0;
    const upd = await pool.query("UPDATE claims SET revoked = TRUE WHERE id = $1 AND owner = $2 AND NOT revoked RETURNING *",
      [id, req.session.user.loginId]);
    if (upd.rows[0] && anchor.enabled()) {
      try {
        const { claimHash } = require("../lib/claims-core");
        const a = await anchor.anchorHash(claimHash(upd.rows[0]));
        if (a) await pool.query("INSERT INTO anchors (kind, ref, hash, tx_hash, chain) VALUES ($1,$2,$3,$4,$5)",
          ["revocation", String(id), claimHash(upd.rows[0]), a.txHash, a.chain]);
      } catch (e) { console.error("Anchor failed (claim still revoked):", e.message); }
    }
    res.redirect("/claims?success=" + encodeURIComponent("Claim revoked."));
  } catch (e) { next(e); }
});

// Public verification page — names only, no roll numbers/emails.
router.get("/c/:id", rateLimit({ max: 60 }), async (req, res, next) => {
  try {
    const { rows } = await pool.query("SELECT * FROM claims WHERE id = $1", [Number(req.params.id) || 0]);
    const c = rows[0];
    if (!c) return res.status(404).send("Claim not found.");
    const people = await namesFor([c.owner, ...Object.keys(c.approvals)]);
    const status = claimStatus(c, people);
    const base = process.env.APP_BASE_URL || "http://localhost:3000";
    res.render("claim", {
      c, status, ownerName: people[c.owner]?.full_name || "Team member",
      approvers: Object.entries(c.approvals).map(([roll, a]) => ({
        name: people[roll]?.full_name || "Teammate", approved: !!a.approved,
      })),
      qr: await QRCode.toDataURL(`${base}/c/${c.id}`),
    });
  } catch (e) { next(e); }
});

// Portable W3C VC export (only once fully signed).
router.get("/c/:id/vc.json", rateLimit({ max: 60 }), async (req, res, next) => {
  try {
    const { rows } = await pool.query("SELECT * FROM claims WHERE id = $1", [Number(req.params.id) || 0]);
    const c = rows[0];
    if (!c || !c.signature) return res.status(404).json({ error: "Claim not found or not fully approved yet." });
    const people = await namesFor([c.owner, ...Object.keys(c.approvals)]);
    const keys = Object.fromEntries(Object.entries(people).map(([r, u]) => [r, u.public_key]));
    res.setHeader("Content-Disposition", `attachment; filename=teamtrace-claim-${c.id}.vc.json`);
    res.json(buildVC(c, people[c.owner]?.full_name || "Team member", keys));
  } catch (e) { next(e); }
});

// Verify an uploaded VC JSON file.
router.get("/verify-vc", (req, res) => res.render("verify-vc", { result: null, csrf: csrfToken(req) }));
router.post("/verify-vc", rateLimit({ max: 30 }), async (req, res, next) => {
  try {
    let vc;
    try { vc = JSON.parse(String(req.body.vcJson || "")); }
    catch { return res.render("verify-vc", { csrf: csrfToken(req), result: { valid: false, checks: ["That is not valid JSON."] } }); }
    const result = verifyVC(vc);
    const idMatch = String(vc.id || "").match(/\/c\/(\d+)$/);
    if (idMatch) {
      const { rows } = await pool.query("SELECT revoked FROM claims WHERE id = $1", [Number(idMatch[1])]);
      if (rows[0]?.revoked) { result.valid = false; result.checks.push("Revocation status: REVOKED"); }
      else if (rows[0]) result.checks.push("Revocation status: not revoked");
    }
    res.render("verify-vc", { result, csrf: csrfToken(req) });
  } catch (e) { next(e); }
});

module.exports = router;
