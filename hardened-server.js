require("dotenv").config();
const express = require("express");
const bodyParser = require("body-parser");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const fs = require("fs");

const app = express();
app.use(helmet());
app.use(bodyParser.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const LOG_FILE = process.env.LOG_FILE || "./server.log";
function logEvent(level, msg, meta = {}) {
  const line =
    JSON.stringify({ ts: new Date().toISOString(), level, msg, meta }) + "\n";
  fs.appendFileSync(LOG_FILE, line);
}

const PORT = process.env.PORT || 1235;
const DBFILE = process.env.DB_FILE || "./users.db";
const DB = new sqlite3.Database(DBFILE);
const ACCESS_SECRET = process.env.ACCESS_TOKEN_SECRET;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET; // not used to sign refresh; kept for future use
const ISS = process.env.JWT_ISSUER;
const AUD = process.env.JWT_AUDIENCE;

if (!ACCESS_SECRET || !REFRESH_SECRET || !ISS || !AUD) {
  console.error(
    "Missing required env vars. Copy .env.example to .env and fill values."
  );
  process.exit(1);
}

const accessOptions = {
  algorithm: "HS256",
  issuer: ISS,
  audience: AUD,
  expiresIn: process.env.ACCESS_TOKEN_LIFETIME || "15m",
};
const REFRESH_TTL = process.env.REFRESH_TOKEN_LIFETIME || "7d";

const loginLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || "60000", 10),
  max: parseInt(process.env.RATE_LIMIT_MAX || "10", 10),
  handler: (req, res) => {
    logEvent("warn", "too_many_login_attempts", { ip: req.ip, path: req.path });
    res.status(429).json({ error: "Too many login attempts, try later" });
  },
});

// LOGIN
app.post("/login", loginLimiter, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: "username and password required" });
  DB.get("SELECT * FROM users WHERE username = ?", [username], (err, row) => {
    if (err) {
      logEvent("error", "db_error_get_user", { err: err.message });
      return res.status(500).json({ error: "db" });
    }
    if (!row || !bcrypt.compareSync(password, row.password)) {
      logEvent("warn", "invalid_credentials", { ip: req.ip, username });
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const payload = { sub: row.username, role: row.role };
    const accessToken = jwt.sign(payload, ACCESS_SECRET, accessOptions);
    const refreshId = crypto.randomBytes(32).toString("hex");
    const hashed = bcrypt.hashSync(refreshId, 10);
    const expiresAt =
      Math.floor(Date.now() / 1000) + parseRefreshTtlToSeconds(REFRESH_TTL);
    DB.run(
      "INSERT INTO refresh_tokens (username, token_hash, expires_at) VALUES (?,?,?)",
      [row.username, hashed, expiresAt],
      (e) => {
        if (e) {
          logEvent("error", "refresh_insert_failed", { err: e.message });
          return res.status(500).json({ error: "db" });
        }
        res.cookie("refreshToken", refreshId, {
          httpOnly: true,
          sameSite: "Strict",
          secure: false,
          maxAge: parseRefreshTtlToMs(REFRESH_TTL),
          path: "/refresh",
        });
        return res.json({
          token: accessToken,
          expiresIn: accessOptions.expiresIn,
        });
      }
    );
  });
});

// REFRESH
app.post("/refresh", (req, res) => {
  const refreshId = req.cookies.refreshToken || req.body.refreshToken;
  if (!refreshId) {
    logEvent("warn", "no_refresh_provided", { ip: req.ip });
    return res.status(400).json({ error: "No refresh token provided" });
  }

  DB.all(
    "SELECT rowid as id, username, token_hash, expires_at FROM refresh_tokens WHERE expires_at > ?",
    [Math.floor(Date.now() / 1000)],
    (err, rows) => {
      if (err) {
        logEvent("error", "db_refresh_select", { err: err.message });
        return res.status(500).json({ error: "db" });
      }
      let matched = null;
      for (const r of rows) {
        if (bcrypt.compareSync(refreshId, r.token_hash)) {
          matched = r;
          break;
        }
      }
      if (!matched) {
        logEvent("warn", "invalid_refresh_token", { ip: req.ip });
        return res.status(401).json({ error: "Invalid refresh token" });
      }

      const username = matched.username;
      DB.run(
        "DELETE FROM refresh_tokens WHERE rowid = ?",
        [matched.id],
        (delErr) => {
          if (delErr)
            logEvent("error", "refresh_delete_failed", { err: delErr.message });
          const newRefresh = crypto.randomBytes(32).toString("hex");
          const newHash = bcrypt.hashSync(newRefresh, 10);
          const newExpires =
            Math.floor(Date.now() / 1000) +
            parseRefreshTtlToSeconds(REFRESH_TTL);
          DB.run(
            "INSERT INTO refresh_tokens (username, token_hash, expires_at) VALUES (?,?,?)",
            [username, newHash, newExpires],
            (insErr) => {
              if (insErr) {
                logEvent("error", "refresh_insert_failed", {
                  err: insErr.message,
                });
                return res.status(500).json({ error: "db" });
              }
              DB.get(
                "SELECT role FROM users WHERE username = ?",
                [username],
                (uerr, urow) => {
                  if (uerr || !urow) {
                    logEvent("error", "db_user_role", {
                      err: uerr && uerr.message,
                    });
                    return res.status(500).json({ error: "db" });
                  }
                  const payload = { sub: username, role: urow.role };
                  const newAccess = jwt.sign(
                    payload,
                    ACCESS_SECRET,
                    accessOptions
                  );
                  res.cookie("refreshToken", newRefresh, {
                    httpOnly: true,
                    sameSite: "Strict",
                    secure: false,
                    maxAge: parseRefreshTtlToMs(REFRESH_TTL),
                    path: "/refresh",
                  });
                  return res.json({
                    token: newAccess,
                    expiresIn: accessOptions.expiresIn,
                  });
                }
              );
            }
          );
        }
      );
    }
  );
});

// PROTECTED ADMIN
app.get("/admin", (req, res) => {
  const auth = req.headers.authorization || "";
  const token = auth.replace("Bearer ", "").trim();
  if (!token) {
    logEvent("warn", "no_token_admin", { ip: req.ip });
    return res.status(401).json({ error: "No token" });
  }
  try {
    const decoded = jwt.verify(token, ACCESS_SECRET, {
      algorithms: ["HS256"],
      issuer: ISS,
      audience: AUD,
    });
    if (decoded.role === "admin")
      return res.json({ secret: "VERY SENSITIVE ADMIN DATA (HARDENED)" });
    return res.status(403).json({ error: "Forbidden" });
  } catch (e) {
    logEvent("warn", "token_verify_failed", { ip: req.ip, msg: e.message });
    return res
      .status(401)
      .json({ error: "Invalid token (signature/claims/expired)" });
  }
});

// WHOAMI
app.get("/whoami", (req, res) => {
  const auth = req.headers.authorization || "";
  const token = auth.replace("Bearer ", "").trim();
  if (!token) return res.json({ msg: "no token" });
  try {
    const complete = jwt.decode(token, { complete: true });
    return res.json({ decoded: complete });
  } catch (e) {
    return res.json({ error: "bad token" });
  }
});

function parseRefreshTtlToSeconds(ttl) {
  if (typeof ttl === "string" && ttl.endsWith("d")) {
    const days = parseInt(ttl.slice(0, -1), 10);
    return days * 24 * 60 * 60;
  }
  const n = parseInt(ttl, 10);
  return Number.isNaN(n) ? 7 * 24 * 60 * 60 : n;
}
function parseRefreshTtlToMs(ttl) {
  return parseRefreshTtlToSeconds(ttl) * 1000;
}

app.listen(PORT, () =>
  console.log(`HARDENED server running at http://localhost:${PORT}`)
);