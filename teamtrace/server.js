require("dotenv").config();
if (!process.env.SESSION_SECRET) throw new Error("SESSION_SECRET is not set in .env");
const express = require("express");
const session = require("express-session");
const path = require("path");
const { csrfToken, csrfProtect, rateLimit } = require("./lib/security");
const app = express();
const port = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true, limit: "256kb" }));
app.use(express.json({ limit: "256kb" }));
app.set("view engine", "ejs");
app.use(express.static(path.join(__dirname, "public")));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: process.env.COOKIE_SECURE === "true", httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 24 },
}));
app.use((req, res, next) => { res.locals.csrf = csrfToken(req); next(); });
// Rate-limit auth + public verification endpoints, then CSRF on all POSTs.
app.use(["/login", "/register", "/administration_login"], rateLimit({ max: 30 }));
app.use(csrfProtect);

app.use(require("./routes/claims"));
app.use(require("./routes/public"));
app.use(require("./routes/admin"));
app.use(require("./routes/verify"));
app.use(require("./routes/revoke"));
app.use(require("./routes/student"));

app.get("/logout", (req, res) => req.session.destroy(() => res.redirect("/login")));
app.use((req, res) => res.status(404).send("Page not found. <a href=\"/\">Go home</a>"));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send("Something went wrong. Please try again.");
});

if (require.main === module) {
  app.listen(port, () => console.log(`ProofOfWork listening on port ${port}`));
}
module.exports = app;
