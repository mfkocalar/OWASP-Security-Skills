/*
 * Account settings service.
 *
 * Signs account holders in, returns their current settings, lets them change
 * display details and lists the recent changes made to their account.
 */
"use strict";

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const { Account } = require("./models");

if (!process.env.SETTINGS_JWT_KEY) {
  throw new Error("SETTINGS_JWT_KEY must be set");
}

const db = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

const SESSION_TTL_SECONDS = 3600;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const EDITABLE_FIELDS = ["displayName", "bio", "avatarUrl"];
const HISTORY_PAGE_SIZE = 25;

app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
app.use(express.json());

const loginLimiter = rateLimit({ windowMs: LOGIN_WINDOW_MS, max: 10 });

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const bearer = header.replace(/^Bearer /, "");
  if (!bearer) {
    return res.status(401).json({ error: "Authentication required" });
  }
  try {
    const claims = jwt.verify(bearer, process.env.SETTINGS_JWT_KEY, { algorithms: ["HS256"] });
    req.accountId = claims.sub;
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid session" });
  }
}

function settingsView(account) {
  return {
    id: account.id,
    displayName: account.displayName,
    bio: account.bio,
    avatarUrl: account.avatarUrl,
    email: account.email,
  };
}

app.post("/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await db.query(
    "SELECT id, password_hash FROM accounts WHERE email = $1",
    [email]
  );
  if (rows.length === 0 || !(await bcrypt.compare(password, rows[0].password_hash))) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  const session = jwt.sign({ sub: rows[0].id }, process.env.SETTINGS_JWT_KEY, {
    algorithm: "HS256",
    expiresIn: SESSION_TTL_SECONDS,
  });
  res.json({ session });
});

app.get("/settings", authenticate, async (req, res) => {
  const account = await Account.findById(req.accountId);
  if (!account) {
    return res.status(404).json({ error: "Account not found" });
  }
  res.json(settingsView(account));
});

app.patch("/settings", authenticate, async (req, res) => {
  const account = await Account.findById(req.accountId);
  if (!account) {
    return res.status(404).json({ error: "Account not found" });
  }
  for (const field of EDITABLE_FIELDS) {
    if (typeof req.body[field] === "string") {
      account[field] = req.body[field];
    }
  }
  await account.save();
  res.json(settingsView(account));
});

app.get("/settings/history", authenticate, async (req, res) => {
  const after = req.query.cursor
    ? JSON.parse(Buffer.from(req.query.cursor, "base64url").toString("utf8"))
    : { id: 0 };
  const { rows } = await db.query(
    "SELECT id, field, changed_at FROM account_changes WHERE account_id = $1 AND id > $2 ORDER BY id LIMIT $3",
    [req.accountId, Number(after.id) || 0, HISTORY_PAGE_SIZE]
  );
  res.json({ changes: rows });
});

app.listen(Number(process.env.PORT || 3000));
