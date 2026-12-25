/**
 * Scoped In-Memory HTTP Traffic Controls (Safe Non-Sensitive Routes ONLY)
 *
 * IMPORTANT LIMITATION:
 * This module uses bounded in-memory Maps. State is local to a single Node.js
 * process and is NOT shared across multiple Railway replicas or preserved
 * across container restarts. Do NOT describe it as distributed protection.
 *
 * Zero external dependencies. Not applied to excluded credential workflows.
 */

const { logEvent } = require("./logger");

/**
 * Extract client IP safely respecting configured reverse-proxy hop count.
 */
function resolveClientIp(req, trustProxyHops = 1) {
  const remoteIp = String(req.socket?.remoteAddress || "").replace(/^::ffff:/, "").trim();
  if (trustProxyHops <= 0) {
    return remoteIp || "unknown";
  }

  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) {
    const chain = String(forwarded)
      .split(",")
      .map((part) => part.trim().replace(/^::ffff:/, ""))
      .filter(Boolean);
    if (chain.length > 0) {
      // Pick the hop immediately before our trusted proxy chain
      const idx = Math.max(0, chain.length - trustProxyHops);
      return chain[idx] || remoteIp || "unknown";
    }
  }

  const realIp = req.headers["x-real-ip"];
  if (realIp) {
    return String(realIp).trim().replace(/^::ffff:/, "");
  }

  return remoteIp || "unknown";
}

/**
 * Bounded Map helper: evicts expired entries first, then oldest entries if at capacity.
 */
function setBounded(map, key, value, maxEntries, now = Date.now()) {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= maxEntries) {
    for (const [k, entry] of map.entries()) {
      const expiry = entry.blockedUntil || entry.resetAt || 0;
      if (expiry > 0 && now >= expiry) {
        map.delete(k);
      }
      if (map.size < maxEntries) break;
    }
    if (map.size >= maxEntries) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) map.delete(oldestKey);
    }
  }
  map.set(key, value);
}

/**
 * Create a scoped rate-limiter + temporary abuse-blocking middleware for safe routes.
 */
function createScopedTrafficControl(options = {}) {
  const windowMs = options.windowMs ?? 60_000;
  const maxRequests = options.maxRequests ?? 60;
  const maxTrackedIps = options.maxTrackedIps ?? 5_000;
  const abuseStrikeThreshold = options.abuseStrikeThreshold ?? 5;
  const tempBlockDurationMs = options.tempBlockDurationMs ?? 120_000;
  const trustProxyHops = options.trustProxyHops ?? 1;
  const maxConcurrent = options.maxConcurrent ?? 50;
  const scopeName = options.scopeName || "safe-route";

  const counters = new Map();
  const strikes = new Map();
  const blocks = new Map();
  let inFlight = 0;

  // Periodic cleanup so idle memory stays bounded
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of counters.entries()) {
      if (now >= v.resetAt) counters.delete(k);
    }
    for (const [k, v] of strikes.entries()) {
      if (now >= v.resetAt) strikes.delete(k);
    }
    for (const [k, v] of blocks.entries()) {
      if (now >= v.blockedUntil) blocks.delete(k);
    }
  }, Math.max(15_000, windowMs));
  cleanupTimer.unref();

  function recordStrike(ip, reason, now = Date.now()) {
    let entry = strikes.get(ip);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs * 2 };
    }
    entry.count += 1;
    setBounded(strikes, ip, entry, maxTrackedIps, now);

    if (entry.count >= abuseStrikeThreshold) {
      const blockedUntil = now + tempBlockDurationMs;
      setBounded(blocks, ip, { blockedUntil, reason }, maxTrackedIps, now);
      strikes.delete(ip);
      logEvent("warn", "traffic_temp_block_applied", {
        scopeName,
        ip,
        reason,
        blockSeconds: Math.ceil(tempBlockDurationMs / 1000),
      });
      return blockedUntil;
    }
    return 0;
  }

  function middleware(req, res, next) {
    const now = Date.now();
    const ip = resolveClientIp(req, trustProxyHops);

    // 1. Enforce temporary block
    const blockEntry = blocks.get(ip);
    if (blockEntry && now < blockEntry.blockedUntil) {
      const retryAfter = Math.max(1, Math.ceil((blockEntry.blockedUntil - now) / 1000));
      res.setHeader("Retry-After", String(retryAfter));
      res.setHeader("X-Traffic-Scope", scopeName);
      logEvent("warn", "traffic_blocked_request", {
        scopeName,
        ip,
        path: req.path,
        retryAfter,
      });
      return res.status(429).json({
        error: "Too many requests. Access temporarily restricted.",
        retryAfterSeconds: retryAfter,
      });
    }
    if (blockEntry && now >= blockEntry.blockedUntil) {
      blocks.delete(ip);
    }

    // 2. Enforce concurrency cap on this route group
    if (inFlight >= maxConcurrent) {
      res.setHeader("Retry-After", "2");
      logEvent("warn", "traffic_concurrency_limit", {
        scopeName,
        inFlight,
        maxConcurrent,
        path: req.path,
      });
      return res.status(429).json({
        error: "Server busy. Please retry shortly.",
        retryAfterSeconds: 2,
      });
    }

    // 3. Enforce sliding/fixed window per-IP request limit
    let entry = counters.get(ip);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
    }
    entry.count += 1;
    setBounded(counters, ip, entry, maxTrackedIps, now);

    const remaining = Math.max(0, maxRequests - entry.count);
    res.setHeader("X-RateLimit-Limit", String(maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(remaining));
    res.setHeader("X-RateLimit-Reset", String(Math.ceil(entry.resetAt / 1000)));
    res.setHeader("X-Traffic-Scope", scopeName);

    if (entry.count > maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader("Retry-After", String(retryAfter));
      recordStrike(ip, "rate_limit_exceeded", now);
      logEvent("warn", "traffic_rate_limited", {
        scopeName,
        ip,
        path: req.path,
        count: entry.count,
        limit: maxRequests,
      });
      return res.status(429).json({
        error: "Rate limit exceeded. Please try again later.",
        retryAfterSeconds: retryAfter,
      });
    }

    // 4. Track in-flight concurrency and release once response finishes or closes
    inFlight += 1;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      inFlight = Math.max(0, inFlight - 1);
    };
    res.on("finish", release);
    res.on("close", release);

    return next();
  }

  function getStats() {
    return {
      scopeName,
      distributed: false,
      store: "in-memory-single-instance",
      trackedIps: counters.size,
      activeBlocks: blocks.size,
      inFlight,
      maxConcurrent,
      maxRequests,
      windowMs,
    };
  }

  function dispose() {
    clearInterval(cleanupTimer);
    counters.clear();
    strikes.clear();
    blocks.clear();
  }

  return {
    middleware,
    recordStrike,
    getStats,
    dispose,
  };
}

/**
 * Validate safe plain-object query parameters without adding dependencies.
 */
function validateQueryParams(allowedKeys = []) {
  const allowed = new Set(allowedKeys);
  return (req, res, next) => {
    const query = req.query || {};
    for (const key of Object.keys(query)) {
      if (!allowed.has(key)) {
        return res.status(400).json({ error: `Unexpected query parameter: ${key}` });
      }
      if (typeof query[key] !== "string" || query[key].length > 100) {
        return res.status(400).json({ error: `Invalid query parameter value: ${key}` });
      }
    }
    return next();
  };
}

module.exports = {
  resolveClientIp,
  createScopedTrafficControl,
  validateQueryParams,
};
