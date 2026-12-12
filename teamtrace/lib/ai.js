// Claim drafting. Uses Groq if GROQ_API_KEY is set; otherwise a template built
// from the member's actual commit/PR titles. Output is ALWAYS a draft the user
// reviews and edits before saving — never auto-saved.
async function draftClaim({ repo, username, commits, prs }) {
  const evidence = [...prs.map((p) => p.url), ...commits.map((c) => c.url)].slice(0, 8);
  const template = () => {
    const items = [...prs.map((p) => `PR: ${p.title}`), ...commits.map((c) => `Commit: ${c.message}`)].slice(0, 8);
    return {
      title: repo,
      work: items.length ? `Contributions by ${username} in ${repo}:\n- ${items.join("\n- ")}` : `Contributions by ${username} in ${repo}. (Edit this draft before saving.)`,
      skills: [],
      links: evidence,
      source: "template",
    };
  };
  if (!process.env.GROQ_API_KEY) return template();
  try {
    const r = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${process.env.GROQ_API_KEY}` },
      body: JSON.stringify({
        model: process.env.GROQ_MODEL || "llama-3.3-70b-versatile",
        messages: [
          { role: "system", content: "Draft a short, honest contribution claim from GitHub activity. Reply ONLY with JSON: {\"title\": string, \"work\": string, \"skills\": [string]}. Do not invent work that is not in the list." },
          { role: "user", content: `Repo: ${repo}\nMember: ${username}\nPRs:\n${prs.map((p) => `- ${p.title}`).join("\n") || "none"}\nCommits:\n${commits.map((c) => `- ${c.message}`).join("\n") || "none"}` },
        ],
        temperature: 0.3,
      }),
    });
    if (!r.ok) throw new Error(`Groq ${r.status}`);
    const text = (await r.json()).choices[0].message.content;
    const parsed = JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
    return { title: String(parsed.title || repo).slice(0, 100), work: String(parsed.work || "").slice(0, 2000), skills: Array.isArray(parsed.skills) ? parsed.skills.slice(0, 10).map(String) : [], links: evidence, source: "groq" };
  } catch { return template(); }
}
module.exports = { draftClaim };
