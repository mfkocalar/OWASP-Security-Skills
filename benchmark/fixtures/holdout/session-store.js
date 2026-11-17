/*
 * Session service for the learner portal.
 *
 * Starts a session for every visitor, signs learners in and out, guards the
 * learner area with a session check and starts the password reset flow.
 */
"use strict";

const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const { Pool } = require("pg");

const db = new Pool({ connectionString: process.env.PORTAL_DATABASE_URL });
const app = express();

app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

const sessions = new Map();

const ALLOWED_RETURN_PATHS = new Set(["/", "/courses", "/account", "/help"]);
const RESET_CODE_BYTES = 24;
const SCRYPT_KEY_LENGTH = 64;

function startSession() {
  const sid = Math.random().toString(36).slice(2);
  sessions.set(sid, { createdAt: Date.now(), userId: null });
  return sid;
}

function passwordMatches(password, saltHex, expectedHex) {
  const derived = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), SCRYPT_KEY_LENGTH);
  return crypto.timingSafeEqual(derived, Buffer.from(expectedHex, "hex"));
}

const LOGIN_FORM = `<html><body>
  <form method="post" action="/login">
    <input name="email" type="email">
    <input name="password" type="password">
    <button type="submit">Sign in</button>
  </form>
</body></html>`;

function attachSession(req, res, next) {
  if (!req.cookies.sid || !sessions.has(req.cookies.sid)) {
    const sid = startSession();
    res.cookie("sid", sid);
    req.cookies.sid = sid;
  }
  req.session = sessions.get(req.cookies.sid);
  next();
}

function requireLearner(req, res, next) {
  if (!req.session.userId) {
    return res.redirect("/login");
  }
  next();
}

app.use(attachSession);

app.get("/login", (req, res) => {
  res.send(LOGIN_FORM);
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const result = await db.query(
    "SELECT id, salt, password_hash FROM learners WHERE email = $1",
    [email]
  );
  const learner = result.rows[0];
  if (!learner || !passwordMatches(password, learner.salt, learner.password_hash)) {
    return res.status(401).send(`<html><body>
      <p class="notice">Wrong email or password</p>
      <a href="/login?next=${req.query.next}">Try again</a>
    </body></html>`);
  }
  req.session.userId = learner.id;
  res.redirect(req.query.next || "/");
});

app.post("/logout", (req, res) => {
  sessions.delete(req.cookies.sid);
  res.clearCookie("sid");
  const next = req.body.next;
  res.redirect(ALLOWED_RETURN_PATHS.has(next) ? next : "/");
});

app.get("/account", requireLearner, async (req, res) => {
  const result = await db.query("SELECT email, display_name FROM learners WHERE id = $1", [req.session.userId]);
  res.json(result.rows[0]);
});

app.post("/password-reset", async (req, res) => {
  const code = crypto.randomBytes(RESET_CODE_BYTES).toString("hex");
  await db.query(
    "INSERT INTO reset_codes (email, code_hash, expires_at) VALUES ($1, $2, now() + interval '30 minutes')",
    [req.body.email, crypto.createHash("sha256").update(code).digest("hex")]
  );
  res.status(202).json({ message: "If the address is registered, a reset link was sent" });
});

module.exports = app;
