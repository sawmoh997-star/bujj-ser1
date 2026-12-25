/**
 * Structured Security & Reliability Logger (stdout/stderr JSON)
 *
 * Designed for Railway log ingestion without local filesystem writes.
 * Explicitly redacts keys that could contain credentials, tokens, or PII.
 */

const REDACTED_KEYS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "password",
  "secondpassword",
  "currentpassword",
  "newpassword",
  "cardnumber",
  "cvv",
  "pin",
  "otp",
  "token",
  "rajhipassword",
  "navazpassword",
  "mongodb_uri",
]);

function sanitizeValue(value, depth = 0) {
  if (depth > 3) return "[truncated]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return value.length > 300 ? `${value.slice(0, 300)}...` : value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (value instanceof Error) {
    return { name: value.name, message: value.message };
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (REDACTED_KEYS.has(k.toLowerCase())) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = sanitizeValue(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

function logEvent(level, event, meta = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    scope: "infra-security",
    ...sanitizeValue(meta),
  };
  const line = JSON.stringify(entry);
  if (level === "error" || level === "warn") {
    console.error(line);
  } else {
    console.log(line);
  }
  return entry;
}

module.exports = {
  logEvent,
  sanitizeValue,
};
