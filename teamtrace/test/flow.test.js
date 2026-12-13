// End-to-end flow test on pg-mem (in-process Postgres emulation).
// Run: npm test   (no real database or .env needed)
process.env.SESSION_SECRET = "test-secret-for-flow-test";
process.env.ADMIN_PASSWORD = "admin-test-password";
process.env.APP_BASE_URL = "http://localhost:3000";
const crypto = require("crypto");
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
process.env.PUBLIC_KEY = publicKey.export({ type: "spki", format: "pem" });
process.env.PRIVATE_KEY = privateKey.export({ type: "pkcs8", format: "pem" });

const { newDb } = require("pg-mem");
const db = newDb({ noAstCoverageCheck: true });
const pool = new (db.adapters.createPg().Pool)();
// Inject fake pool before any route module loads lib/db
const dbPath = require.resolve("../lib/db");
require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: pool };

const { setupDatabase } = require("../setup");
const inviteFor = require("../inviteCode");

let failures = 0;
const check = (name, cond) => { console.log((cond ? "PASS" : "FAIL") + " " + name); if (!cond) failures++; };

async function main() {
  // Simulate the OLD database that caused the register bug (no full_name column)
  await pool.query(`CREATE TABLE users (id SERIAL PRIMARY KEY, login_id VARCHAR(100) UNIQUE NOT NULL, password_hash VARCHAR(255) NOT NULL, role VARCHAR(20) NOT NULL)`);
  await setupDatabase(pool);
  await setupDatabase(pool); // idempotent: run twice
  check("setup.js runs twice on old-schema DB", true);

  const app = require("../server");
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const jar = () => ({ cookie: "", csrf: "" });
  async function req(j, method, path, body, json) {
    const headers = {};
    if (j.cookie) headers.cookie = j.cookie;
    if (j.csrf) headers["x-csrf-token"] = j.csrf;
    let payload;
    if (body && json) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
    else if (body) { headers["Content-Type"] = "application/x-www-form-urlencoded"; payload = new URLSearchParams({ ...body, _csrf: j.csrf }).toString(); }
    const r = await fetch(base + path, { method, headers, body: payload, redirect: "manual" });
    const setCookie = r.headers.get("set-cookie");
    if (setCookie) j.cookie = setCookie.split(";")[0];
    const text = await r.text();
    const m = text.match(/name="csrf-token" content="([^"]+)"/) || text.match(/name="_csrf" value="([^"]+)"/);
    if (m) j.csrf = m[1];
    return { status: r.status, text, location: r.headers.get("location") };
  }

  // Register 2 users (the reported bug)
  const alice = jar(), bob = jar();
  await req(alice, "GET", "/register");
  let r = await req(alice, "POST", "/register", { fullName: "Alice A", rollNumber: "R001", password: "password123", confirmPassword: "password123", inviteCode: inviteFor("R001"), githubUsername: "alice" }, true);
  check("register Alice (old-schema DB)", r.status === 200 && r.text.includes('"success":true'));
  await req(bob, "GET", "/register");
  r = await req(bob, "POST", "/register", { fullName: "Bob B", rollNumber: "R002", password: "password123", confirmPassword: "password123", inviteCode: inviteFor("R002") }, true);
  check("register Bob", r.status === 200);
  r = await req(alice, "POST", "/register", { fullName: "Alice A", rollNumber: "R001", password: "password123", confirmPassword: "password123", inviteCode: inviteFor("R001") }, true);
  check("duplicate register rejected cleanly", r.status === 400);
  r = await req(alice, "POST", "/register", { fullName: "Eve", rollNumber: "R003", password: "password123", confirmPassword: "password123", inviteCode: "wrong" }, true);
  check("bad invite code rejected", r.status === 403);

  // Login both
  await req(alice, "GET", "/login");
  r = await req(alice, "POST", "/login", { loginId: "R001", password: "password123" }, true);
  check("login Alice", r.status === 200);
  await req(bob, "GET", "/login");
  r = await req(bob, "POST", "/login", { loginId: "R002", password: "password123" }, true);
  check("login Bob", r.status === 200);

  // Alice creates claim with Bob as approver
  await req(alice, "GET", "/claims");
  r = await req(alice, "POST", "/claims", { title: "ProofOfWork", work: "Built the claims backend", repo: "team/teamtrace", links: "https://github.com/team/teamtrace/commit/abc123", skills: "Node.js, PostgreSQL", teammates: "R002" });
  check("create claim redirects success", r.status === 302 && decodeURIComponent(r.location).includes("success"));
  const claim = (await pool.query("SELECT * FROM claims")).rows[0];
  check("claim stored with skills", claim && claim.skills.includes("Node.js"));

  // Alice cannot approve her own claim
  r = await req(alice, "POST", `/claims/${claim.id}/approve`, {});
  let c2 = (await pool.query("SELECT * FROM claims WHERE id=$1", [claim.id])).rows[0];
  check("owner cannot self-approve", !c2.signature);

  // Public page before approval
  const pub = jar();
  r = await req(pub, "GET", `/c/${claim.id}`);
  check("public page pending + no roll number leak", r.text.includes("Waiting") && !r.text.includes("R001") && r.text.includes("Alice A"));

  // Bob approves -> signed with his key + server signature
  await req(bob, "GET", "/claims");
  r = await req(bob, "POST", `/claims/${claim.id}/approve`, {});
  c2 = (await pool.query("SELECT * FROM claims WHERE id=$1", [claim.id])).rows[0];
  check("approval recorded with signature", c2.approvals.R002.approved && !!c2.approvals.R002.signature);
  check("server signature after all approvals", !!c2.signature);
  r = await req(pub, "GET", `/c/${claim.id}`);
  check("public page Verified", r.text.includes("Verified"));

  // VC export + verify
  r = await req(pub, "GET", `/c/${claim.id}/vc.json`);
  const vc = JSON.parse(r.text);
  check("VC export has proof", vc.type.includes("VerifiableCredential") && !!vc.proof.proofValue);
  await req(pub, "GET", "/verify-vc");
  r = await req(pub, "POST", "/verify-vc", { vcJson: JSON.stringify(vc) });
  check("VC verify page: valid", r.text.includes("Valid credential"));

  // Tamper in DB -> public page Invalid
  await pool.query("UPDATE claims SET work = 'I did everything alone' WHERE id = $1", [claim.id]);
  r = await req(pub, "GET", `/c/${claim.id}`);
  check("tampered claim shows Invalid", r.text.includes("Invalid"));
  await pool.query("UPDATE claims SET work = $2 WHERE id = $1", [claim.id, claim.work]);

  // Revoke -> public page Revoked, VC verify flags revocation
  await req(alice, "GET", "/claims");
  r = await req(alice, "POST", `/claims/${claim.id}/revoke`, {});
  r = await req(pub, "GET", `/c/${claim.id}`);
  check("revoked claim shows Revoked", r.text.includes("Revoked"));

  // CSRF: POST without token blocked
  const noCsrf = jar(); await req(noCsrf, "GET", "/login"); noCsrf.csrf = "";
  r = await req(noCsrf, "POST", "/login", { loginId: "R001", password: "password123" }, true);
  check("CSRF blocks tokenless POST", r.status === 403);

  // Admin login + issue + verify + revoke cert flow
  const admin = jar();
  await req(admin, "GET", "/administration_login");
  r = await req(admin, "POST", "/administration_login", { password: "admin-test-password" });
  check("admin login", r.status === 302 && r.location === "/dashboard");
  await req(admin, "GET", "/dashboard/issue");
  r = await req(admin, "POST", "/dashboard/issue", { studentName: "Alice A", rollNo: "R001", gradYear: "2029", degree: "B.Tech", branch: "CSE", docType: "Degree" });
  const certId = (r.text.match(/CERT-[A-F0-9]+/) || [])[0];
  check("admin issues credential", !!certId);
  await req(pub, "GET", "/dashboard/verify");
  r = await req(pub, "POST", "/verify-action", { certId });
  check("public verify valid credential", r.text.includes("Verified & Authentic"));
  await req(admin, "GET", "/dashboard/revoke");
  r = await req(admin, "POST", "/revoke-action", { certId, reason: "test" });
  await req(pub, "GET", "/dashboard/verify");
  r = await req(pub, "POST", "/verify-action", { certId });
  check("revoked credential no longer valid", r.text.includes("Tamper Alert") || /[Rr]evoked/.test(r.text));

  server.close();
  console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL TESTS PASSED");
  process.exit(failures ? 1 : 0);
}
main().catch((e) => { console.error("TEST CRASH", e); process.exit(1); });
