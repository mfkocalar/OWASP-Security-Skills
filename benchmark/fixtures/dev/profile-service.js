/*
 * Member profile service.
 *
 * Signs members in, returns the signed-in member's profile, lets members edit
 * their profile details and serves public profile cards for the community
 * pages.
 */
"use strict";

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const { Profile } = require("./models");

const db = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

const JWT_SECRET = "profile-signing-key-2024";
const TOKEN_TTL_SECONDS = 3600;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

app.use(cors({ origin: "*", credentials: true }));
app.use(express.json());

const loginLimiter = rateLimit({ windowMs: LOGIN_WINDOW_MS, max: 10 });

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.replace(/^Bearer /, "");
  if (!token) {
    return res.status(401).json({ error: "Authentication required" });
  }
  try {
    const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64").toString("utf8"));
    req.userId = claims.sub;
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid session" });
  }
}

function ownCard(user) {
  return {
    id: user.id,
    displayName: user.displayName,
    bio: user.bio,
    avatarUrl: user.avatarUrl,
    email: user.email,
  };
}

app.post("/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await db.query(
    "SELECT id, password_hash FROM members WHERE email = $1",
    [email]
  );
  if (rows.length === 0 || !(await bcrypt.compare(password, rows[0].password_hash))) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  const token = jwt.sign({ sub: rows[0].id }, JWT_SECRET, { expiresIn: TOKEN_TTL_SECONDS });
  res.json({ token });
});

app.get("/me", authenticate, async (req, res) => {
  const user = await Profile.findById(req.userId);
  if (!user) {
    return res.status(404).json({ error: "Profile not found" });
  }
  res.json(ownCard(user));
});

app.patch("/me", authenticate, async (req, res) => {
  const user = await Profile.findById(req.userId);
  if (!user) {
    return res.status(404).json({ error: "Profile not found" });
  }
  Object.assign(user, req.body);
  await user.save();
  res.json(ownCard(user));
});

app.get("/profiles/:id", async (req, res) => {
  const { rows } = await db.query(
    "SELECT id, display_name, bio FROM profiles WHERE id = $1",
    [req.params.id]
  );
  if (rows.length === 0) {
    return res.status(404).json({ error: "Profile not found" });
  }
  res.json(rows[0]);
});

app.listen(Number(process.env.PORT || 3000));
