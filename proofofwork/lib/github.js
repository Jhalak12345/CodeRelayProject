// GitHub evidence: parse links, verify repo/author via public API (optional GITHUB_TOKEN).
const ghHeaders = () => ({
  Accept: "application/vnd.github+json",
  "User-Agent": "ProofOfWork",
  ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
});
// Returns {owner, repo, kind, id} or null
function parseGithubUrl(url) {
  try {
    const u = new URL(url);
    if (u.hostname !== "github.com") return null;
    const p = u.pathname.split("/").filter(Boolean);
    if (p.length < 2) return null;
    const [owner, repo] = p;
    if (p[2] === "commit" && p[3]) return { owner, repo, kind: "commit", id: p[3] };
    if (p[2] === "pull" && p[3]) return { owner, repo, kind: "pull", id: p[3] };
    return { owner, repo, kind: "repo", id: null };
  } catch { return null; }
}
async function ghFetch(path) {
  const r = await fetch(`https://api.github.com${path}`, { headers: ghHeaders() });
  if (!r.ok) throw new Error(`GitHub API ${r.status}`);
  return r.json();
}
// Check each evidence link: belongs to claimed repo? author matches expected GitHub username?
// Never throws: offline/API failure => status "unchecked".
async function checkEvidence(links, claimedRepo, expectedAuthor) {
  const results = [];
  for (const link of links) {
    const parsed = parseGithubUrl(link);
    if (!parsed) { results.push({ link, status: "invalid-url" }); continue; }
    const repoSlug = `${parsed.owner}/${parsed.repo}`;
    const repoMatch = !claimedRepo || repoSlug.toLowerCase() === claimedRepo.toLowerCase();
    let author = null, status = repoMatch ? "repo-ok" : "wrong-repo";
    try {
      if (parsed.kind === "commit") {
        const c = await ghFetch(`/repos/${repoSlug}/commits/${parsed.id}`);
        author = c.author?.login || c.commit?.author?.name || null;
      } else if (parsed.kind === "pull") {
        const pr = await ghFetch(`/repos/${repoSlug}/pulls/${parsed.id}`);
        author = pr.user?.login || null;
      }
      if (author && expectedAuthor) status = author.toLowerCase() === expectedAuthor.toLowerCase() ? "verified" : "author-mismatch";
      else if (author) status = repoMatch ? "author-found" : "wrong-repo";
    } catch { status = repoMatch ? "unchecked-offline" : "wrong-repo"; }
    results.push({ link, repo: repoSlug, author, status });
  }
  return results;
}
// Fetch a member's recent commits + PRs in a repo, for AI/template claim drafting.
async function fetchMemberWork(repoSlug, username) {
  const [owner, repo] = repoSlug.split("/");
  const commits = await ghFetch(`/repos/${owner}/${repo}/commits?author=${encodeURIComponent(username)}&per_page=20`);
  let prs = [];
  try {
    const q = encodeURIComponent(`repo:${repoSlug} author:${username} type:pr`);
    prs = (await ghFetch(`/search/issues?q=${q}&per_page=10`)).items || [];
  } catch { /* PR search is best-effort */ }
  return {
    commits: commits.map((c) => ({ message: c.commit.message.split("\n")[0], url: c.html_url, date: c.commit.author?.date })),
    prs: prs.map((p) => ({ title: p.title, url: p.html_url, state: p.state })),
  };
}
module.exports = { parseGithubUrl, checkEvidence, fetchMemberWork };
