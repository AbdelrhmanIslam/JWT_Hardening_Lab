### Project Title: JWT Authentication Hardening in Node.js + Express + SQLite

---

## 1. Project Overview

The main goal of this project is to **harden a vulnerable Node.js + Express + SQLite JWT authentication system** by applying secure software development practices. The project began with a weakly implemented authentication demo that was vulnerable to JWT attacks such as **forged tokens** and **`alg:none` bypasses**. The task was to fix these vulnerabilities, enforce proper JWT validation, and demonstrate how attacks fail after hardening.

The project also included **attack demonstrations**, **Postman API testing**, and **Wireshark traffic capture** for documentation.

---

## 2. Tools and Technologies Used

* **Node.js (v18+)** — Server runtime
* **Express.js** — Web framework
* **SQLite** — Database for user storage
* **dotenv** — For managing environment variables
* **jsonwebtoken (JWT)** — For token generation and verification
* **crypto** — For generating secure secrets
* **Postman** — For testing and crafting API requests
* **Wireshark** — For capturing network traffic
* **curl** — Command-line testing

---

## 3. Initial Setup and Configuration

### Step 1 — Project Download & Initialization

```bash
git clone <repository_link>
cd Lab 2
npm install
```

### Step 2 — Database Initialization

```bash
npm run init-db
```

This initializes the SQLite database with sample users such as `admin` and `attacker`.

### Step 3 — Running the Vulnerable Server

```bash
npm start
```

Server runs on **[http://localhost:1234/](http://localhost:1234/)**. The vulnerable endpoints available were:

* `POST /vuln-login` — Weak login (uses hard-coded secret)
* `GET /admin` — Protected endpoint (weak JWT validation)

After hardening, the secure server ran on **port 1235**, using environment configuration and strong validation.

---

## 4. Hardening Process

### 4.1. Moving Configuration to `.env`

All sensitive data such as secrets, issuer, audience, and token lifetimes were moved from source code into a `.env` file.

Example `.env`:

```
ACCESS_TOKEN_SECRET=9b2a9f4e3b6d9a1c
REFRESH_TOKEN_SECRET=5f4e3a2b1c8d9e7f2
TOKEN_ISSUER=university.edu
TOKEN_AUDIENCE=app.client
ACCESS_TOKEN_LIFETIME=15m
REFRESH_TOKEN_LIFETIME=7d
```

All hard-coded secrets were replaced with:

```js
const jwtSecret = process.env.ACCESS_TOKEN_SECRET;
```

### 4.2. Removing Hard-coded and Weak Secrets

Originally, the app used:

```js
const secret = 'WEAK_SECRET';
```

This was replaced with securely generated secrets using Node’s `crypto` module:

```js
require('crypto').randomBytes(64).toString('hex');
```

### 4.3. Enforcing Token Claims and Validation

The hardened JWT implementation includes **issuer (`iss`)**, **audience (`aud`)**, and **algorithm (`alg`)** validation.

Example token creation:

```js
jwt.sign({ sub: username, role: userRole }, process.env.ACCESS_TOKEN_SECRET, {
  expiresIn: process.env.ACCESS_TOKEN_LIFETIME,
  issuer: process.env.TOKEN_ISSUER,
  audience: process.env.TOKEN_AUDIENCE,
  algorithm: 'HS256'
});
```

And token verification:

```js
jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, {
  issuer: process.env.TOKEN_ISSUER,
  audience: process.env.TOKEN_AUDIENCE,
  algorithms: ['HS256']
});
```

### 4.4. Implementing Refresh Token Strategy

Refresh tokens were introduced to renew short-lived access tokens securely.

* **Access Token lifetime:** 15 minutes
* **Refresh Token lifetime:** 7 days

Each refresh token was signed with a separate secret (`REFRESH_TOKEN_SECRET`) and could be stored in memory or a secure SQLite table.

### 4.5. Maintaining Frontend Compatibility

The front-end was **kept intact**, with only small adjustments made to support token handling — specifically in fetch headers and storage.

---

## 5. Attack Demonstrations

### 5.1. Attack 1 — Forging Token with Weak Secret

A Node.js script (`tools/forge_with_weak_secret.js`) was used to generate a forged admin token:

```bash
node tools/forge_with_weak_secret.js
```

**Result on vulnerable server:** Access granted.

```bash
curl -s -X GET http://localhost:1234/admin -H "Authorization: Bearer <forged_token>"
→ {"secret":"VERY SENSITIVE ADMIN DATA"}
```

**Result on hardened server:** Access denied.

```bash
curl -s -X GET http://localhost:1235/admin -H "Authorization: Bearer <forged_token>"
→ {"error":"Invalid token (signature/claims/expired)"}
```

### 5.2. Attack 2 — `alg:none` Bypass

Unsigned token generated:

```bash
node tools/forge_alg_none.js
```

**Vulnerable server response:**

```bash
{"secret":"VERY SENSITIVE ADMIN DATA (ACCESSED VIA alg:none DEMO)"}
```

**Hardened server response:**

```bash
{"error":"Invalid token (signature/claims/expired)"}
```

---

## 6. Wireshark Demonstration

Wireshark was used to inspect network traffic.

![Wireshark Capture](./04.PNG)

### Capture Setup:

* Filter: `http or tcp.port == 1234`
* Observed token in HTTP headers during vulnerable demo:

  * Visible Authorization header containing JWT.
* After enabling HTTPS (bonus), token contents were encrypted (TLS).

### Observation Summary:

| Server                   | Protocol | Token Visibility           |
| ------------------------ | -------- | -------------------------- |
| Vulnerable               | HTTP     | Token visible in cleartext |
| Hardened (HTTPS enabled) | HTTPS    | Token encrypted under TLS  |

---

## 7. Bonus Features Implemented

### B. Helmet & Secure Headers

Added:

```js
const helmet = require('helmet');
app.use(helmet());
```

Headers applied:

* `X-DNS-Prefetch-Control`
* `X-Frame-Options`
* `Strict-Transport-Security`
* `X-Content-Type-Options`
* `Referrer-Policy`

### C. Rate Limiting

```js
const rateLimit = require('express-rate-limit');
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Too many login attempts, please try again later.'
});
app.use('/login', limiter);
```

This prevents brute-force attacks.

### D. Persistent Refresh Token Store

Refresh tokens are now saved in SQLite and verified on every refresh request.

```sql
CREATE TABLE refresh_tokens (token TEXT PRIMARY KEY, username TEXT, expiry DATETIME);
```

### E. Logging & Detection

Failed token verifications and suspicious access attempts are logged:

```js
fs.appendFileSync('security.log', `[${new Date()}] Failed token attempt from ${req.ip}\n`);
```

A script scans for repeated failed attempts to detect brute-force activity.

---

## 8. Final Summary

| Security Control       | Vulnerable  | Hardened            |
| ---------------------- | ----------- | ------------------- |
| Hard-coded secret      | Yes         | No (.env used)      |
| Weak secret            | WEAK_SECRET | Random 64-byte key  |
| `alg:none` accepted    | Yes         | Rejected            |
| Token claims validated | No          | Yes (iss, aud, alg) |
| Token lifetime         | Infinite    | 15 minutes          |
| HTTPS/TLS              | No          | Yes (Bonus)         |
| Rate limiting          | No          | Implemented         |
| Secure headers         | No          | Added (Helmet)      |
| Refresh strategy       | No          | Implemented         |

---

## 9. Author Information

**Student Name:** Abdelrhman Islam
**Student ID:** 2305152
**Course:** Secure Software Development — 2025

---

### Final Note

This project successfully demonstrates the complete transformation of a vulnerable JWT-based authentication system into a **secure, standards-compliant implementation** following OWASP and best industry practices.