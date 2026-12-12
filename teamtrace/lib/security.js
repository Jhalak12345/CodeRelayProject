const crypto = require("crypto");
// CSRF: token in session, required on every state-changing POST (form field _csrf or x-csrf-token header)
function csrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString("hex");
  return req.session.csrfToken;
}
function csrfProtect(req, res, next) {
  if (req.method !== "POST") return next();
  const sent = (req.body && req.body._csrf) || req.get("x-csrf-token");
  if (!sent || !req.session.csrfToken || sent !== req.session.csrfToken) {
    return res.status(403).json({ success: false, message: "Invalid or missing CSRF token. Reload the page and try again." });
  }
  next();
}
// Simple in-memory rate limiter (per IP). Good enough for a hackathon demo.
function rateLimit({ windowMs = 60000, max = 30 } = {}) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const arr = (hits.get(req.ip) || []).filter((t) => now - t < windowMs);
    arr.push(now); hits.set(req.ip, arr);
    if (arr.length > max) return res.status(429).json({ success: false, message: "Too many requests. Wait a minute and try again." });
    next();
  };
}
const escapeHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
module.exports = { csrfToken, csrfProtect, rateLimit, escapeHtml };
