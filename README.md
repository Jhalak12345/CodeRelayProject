# ProofOfWork: Verifiable Contribution Passport
Code Relay 5.0 · Team Side Quest · Sub-track 03: Verifiable Education & Skills

Stack: Node.js + Express · EJS/HTML/CSS/JS · PostgreSQL · Ed25519 signatures + W3C VC
AI: Groq LLM drafts claims from GitHub commits/PRs
Web3: hash anchoring on an EVM testnet (optional, enabled via env vars)
Soulverse: Soul ID binding (planned, see below)

# ProofOfWork

**Verifiable proof of who did what in a team project.**
Code Relay 5.0 · AI x Web3 x Soulverse · Sub-track 03: Verifiable Education & Skills

A student claims a contribution (with GitHub evidence links and skill tags).
Teammates approve it, each approval signed with that teammate's own Ed25519
key. When everyone has approved, ProofOfWork countersigns. Anyone can verify
the claim from a QR code / public link, or download it as a portable W3C
Verifiable Credential JSON and verify the file anywhere. Editing a signed
claim breaks the signatures and the public page shows **Invalid**; owners
can revoke.

## Run it

```bash
npm install
cp .env.example .env        # fill in SESSION_SECRET, DATABASE_URL, ADMIN_PASSWORD
node keys/generate-keys.js  # institution signing keys (or set PRIVATE_KEY/PUBLIC_KEY in .env)
npm run setup               # creates/migrates tables + admin user (safe to re-run)
npm start                   # http://localhost:3000
npm test                    # end-to-end flow test (in-process Postgres, no DB needed)
```

Invite codes (registration is invite-only, tied to roll number):
`node inviteCode.js <rollNumber>`

## How it works

1. **Register** with an invite code → you get your own Ed25519 keypair
   (private key stored AES-256-GCM encrypted, key derived from `SESSION_SECRET`).
2. **Draft from GitHub** (optional): enter repo + username; ProofOfWork fetches
   your commits/PRs and drafts a claim — with Groq (`GROQ_API_KEY`) if set,
   otherwise a template from your real commit/PR titles. **Drafts are never
   auto-saved**; you review and edit before submitting.
3. **Add claim**: title, what you did, GitHub evidence links, skill tags,
   teammates who must approve. Evidence links are checked against the claimed
   repo and (if you registered a GitHub username) the commit/PR author; the
   result is shown on the claim. AI/checks never prove authenticity — the
   signatures do.
4. **Teammates approve** — each approval is a cryptographic signature over the
   exact claim data, made with the approver's own key. Owners cannot approve
   their own claim.
5. **Verify**: public page `/c/:id` (QR included) re-checks every signature;
   names only, no roll numbers/emails. Download `/c/:id/vc.json` for a
   portable W3C VC; verify any such file at `/verify-vc` (signatures +
   revocation status).
6. **Revoke**: owner revokes; public page and VC verification show Revoked.
7. **Admin** (`/administration_login`): issue credentials (single + bulk CSV),
   hash-chained ledger, revocation registry, PDF/QR downloads — inherited
   from the original SIH certificate system and kept working.

## Architecture

Node + Express 5 + EJS + Postgres (Neon-ready, SSL auto-enabled) + Ed25519.
`routes/` (claims, admin, student, verify, revoke, public), `lib/`
(db, auth, security/CSRF/rate-limit, per-user keys, GitHub, AI drafting,
VC export/verify, optional chain anchoring, ledger), `signing.js`
(institution key). CSRF tokens on all POSTs, rate limits on auth/verify,
input validation, escaped output, CSV temp files deleted after processing.

## Optional: EVM testnet anchoring

Set `ANCHOR_RPC_URL` + `ANCHOR_PRIVATE_KEY` (throwaway testnet wallet) and
revocation hashes are anchored on-chain as calldata in a 0-value transfer.
**Only hashes go on-chain — no personal data, ever.** Unset = feature off,
app unaffected. `contracts/ProofOfWorkRegistry.sol` is included if you prefer
a queryable registry contract.

## Soulverse — honest status

We checked Soulverse's real developer docs (soulverse.world SDK/API
reference) and npm. An official SDK exists (`@soulverse-sdk/sdk`, biometric
identity / Soul ID), and the docs describe DID + credential APIs, but they
require an API key we do not have, and there is no public sandbox key.
**So Soulverse is not integrated — we did not fake it.** Integration point:
when a key is available, issue the same W3C VC through Soulverse's
`/v1/credentials/issue` and anchor the Soul ID as the credential subject;
our VC export already follows the W3C structure their stack expects.

## Demo script (90 seconds)

1. Register two teammates (invite codes ready), log in as both (two browsers).
2. Alice: Draft from GitHub → review draft → add teammates → submit claim.
3. Open the public `/c/:id` link: "Waiting for teammate approval."
4. Bob approves → refresh public page: **✅ Verified**, both signatures checked.
5. Download the VC JSON → paste into `/verify-vc`: valid.
6. Edit the claim in the DB (or show a pre-tampered one): public page flips
   to **Invalid**. Revoke → **Revoked**.

## Limitations (honest)

- User private keys are server-custodied (encrypted at rest). A production
  version should keep keys in the user's wallet/device and sign client-side.
- VC proof format is a simplified Ed25519 proof (hex signature + embedded
  canonical payload), not full JSON-LD canonicalization — verifiable with our
  verifier and by hand, not yet by generic VC wallets.
- Evidence author-check needs the member's GitHub username at registration
  and GitHub API availability; otherwise it reports "unchecked", never guesses.
- Anchoring is fire-and-forget calldata; no on-chain read-back verification yet.
- Soulverse integration pending API access (see above).

## Soulverse: Soul ID (planned)
Credentials are signed to the student's own key. The next step is binding each
credential to the student's Soul ID, so the student owns one portable identity
across platforms and shares credentials selectively.

## Deploy (Render)
Build: npm install · Start: npm start
Env vars: see .env.example (DATABASE_URL, SESSION_SECRET, ADMIN_PASSWORD,
PRIVATE_KEY, PUBLIC_KEY, GROQ_API_KEY, optional ANCHOR_*). Run `npm run setup` once.
