"use strict";
const crypto = require("crypto");

function makeUuidV7() {
  const ms = BigInt(Date.now());
  const hexMs = ms.toString(16).padStart(12, "0");
  const rnd = crypto.randomBytes(10);
  const h = rnd.toString("hex");
  const ver = ((rnd[0] & 0x0f) | 0x70).toString(16).padStart(2, "0");
  const vr = ((rnd[2] & 0x3f) | 0x80).toString(16).padStart(2, "0");
  return `${hexMs.slice(0, 8)}-${hexMs.slice(8, 12)}-${ver}${h.slice(2, 4)}-${vr}${h.slice(6, 8)}-${h.slice(8, 20)}`;
}

function jsonToTypes(raw) {
  const obj = JSON.parse(raw);
  const entries = Object.entries(obj && typeof obj === "object" && !Array.isArray(obj) ? obj : { items: obj });
  const ts = ["export interface GeneratedPayload {"];
  const py = ["from pydantic import BaseModel\nfrom typing import Any\n\nclass GeneratedPayload(BaseModel):"];
  const go = ["type GeneratedPayload struct {"];
  for (const [k, v] of entries) {
    const goK = k.replace(/(^|_)([a-z])/g, (_, __, c) => c.toUpperCase());
    let [tTs, tPy, tGo] = ["unknown", "Any", "any"];
    if (typeof v === "boolean") [tTs, tPy, tGo] = ["boolean", "bool", "bool"];
    else if (typeof v === "number") [tTs, tPy, tGo] = ["number", Number.isInteger(v) ? "int" : "float", Number.isInteger(v) ? "int64" : "float64"];
    else if (typeof v === "string") [tTs, tPy, tGo] = ["string", "str", "string"];
    else if (Array.isArray(v)) [tTs, tPy, tGo] = ["unknown[]", "list[Any]", "[]any"];
    else if (v && typeof v === "object") [tTs, tPy, tGo] = ["Record<string, unknown>", "dict[str, Any]", "map[string]any"];
    ts.push(`  ${k}: ${tTs};`);
    py.push(`    ${k}: ${tPy}`);
    go.push(`  ${goK} ${tGo} \`json:"${k}"\``);
  }
  ts.push("}");
  go.push("}");
  return `// === TypeScript ===\n${ts.join("\n")}\n\n# === Python Pydantic v2 ===\n${py.join("\n")}\n\n// === Go Struct ===\n${go.join("\n")}`;
}

function decodeJwtOffline(token) {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error("Invalid JWT: expected 3 dot-separated segments");
  const dec = s => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
  const header = dec(parts[0]);
  const claims = dec(parts[1]);
  const warnings = [];
  if (!header.alg || String(header.alg).toLowerCase() === "none") warnings.push("CRITICAL: alg=none signature bypass!");
  if (!claims.exp) warnings.push("Missing exp claim");
  else if (claims.exp * 1000 < Date.now()) warnings.push("Token is EXPIRED");
  return { header, claims, warnings };
}

function adviseSql(sql) {
  const tbl = (sql.match(/FROM\s+([a-zA-Z_][a-zA-Z0-9_]*)/i) || [])[1] || "target_table";
  const cols = [...new Set([...sql.matchAll(/(?:WHERE|AND|ORDER\s+BY)\s+([a-zA-Z_][a-zA-Z0-9_]*)/gi)].map(m => m[1]))];
  return {
    table: tbl,
    columns: cols,
    indexSql: cols.length ? `CREATE INDEX CONCURRENTLY idx_${tbl}_${cols.join("_")} ON ${tbl} (${cols.join(", ")});` : "-- No filter columns found"
  };
}

function sha256AndB64(text) {
  return {
    sha256: crypto.createHash("sha256").update(text, "utf8").digest("hex"),
    base64url: Buffer.from(text, "utf8").toString("base64url")
  };
}

function auditEnvText(envText) {
  const sensitiveKeys = [];
  const masked = [];
  for (const line of envText.split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith("#") || !line.includes("=")) {
      masked.push(line);
      continue;
    }
    const idx = line.indexOf("=");
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    const isSec = /(SECRET|TOKEN|PASSWORD|PRIVATE|API_KEY|DATABASE_URL)/i.test(k);
    if (isSec && v.length > 6) sensitiveKeys.push(k);
    masked.push(`${k}=${isSec ? "" : v}`);
  }
  return { sensitiveKeys, exampleEnv: masked.join("\n") };
}

module.exports = { makeUuidV7, jsonToTypes, decodeJwtOffline, adviseSql, sha256AndB64, auditEnvText };
