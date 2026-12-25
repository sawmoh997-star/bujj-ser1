/**
 * Booking-Creation Rate Limiter (Per Client IP)
 *
 * Configuration:
 * - Max requests: 5
 * - Window: 1 hour (3,600,000 ms)
 * - Scope: Per client IP (proxy-aware via resolveClientIp)
 * - Counts every request reaching the endpoint, including unsuccessful attempts.
 *
 * NOTE (Multi-Instance Deployments):
 * The default store is a bounded in-memory Map suitable for a single server
 * instance. For multi-replica deployments, pass a shared Redis-backed store
 * implementing `{ increment(key, windowMs) => Promise<{ count, resetAt }> }`.
 * Zero external dependencies.
 */

const { resolveClientIp } = require("./trafficControl");

const BOOKING_RATE_LIMIT_MAX = 3;
const BOOKING_RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000; // 1 hour

function createMemoryStore({ maxEntries = 10_000, nowFn = () => Date.now() } = {}) {
  const entries = new Map();

  const cleanupTimer = setInterval(() => {
    const now = nowFn();
    for (const [key, entry] of entries.entries()) {
      if (now >= entry.resetAt) {
        entries.delete(key);
      }
    }
  }, 5 * 60 * 1000);
  cleanupTimer.unref();

  return {
    type: "in-memory-single-instance",
    distributed: false,
    increment(key, windowMs) {
      const now = nowFn();
      let entry = entries.get(key);

      if (!entry || now >= entry.resetAt) {
        // Evict expired entries first, then oldest entry if map reaches capacity.
        if (!entry && entries.size >= maxEntries) {
          for (const [k, v] of entries.entries()) {
            if (now >= v.resetAt) entries.delete(k);
            if (entries.size < maxEntries) break;
          }
          if (entries.size >= maxEntries) {
            const oldestKey = entries.keys().next().value;
            if (oldestKey !== undefined) entries.delete(oldestKey);
          }
        }
        entry = { count: 0, resetAt: now + windowMs };
      }

      entry.count += 1;
      entries.delete(key);
      entries.set(key, entry);
      return { count: entry.count, resetAt: entry.resetAt, now };
    },
    dispose() {
      clearInterval(cleanupTimer);
      entries.clear();
    },
  };
}

function createBookingRateLimiter({
  maxRequests = BOOKING_RATE_LIMIT_MAX,
  windowMs = BOOKING_RATE_LIMIT_WINDOW_MS,
  trustProxyHops = 1,
  maxTrackedIps = 10_000,
  nowFn = () => Date.now(),
  store = null,
} = {}) {
  const activeStore = store || createMemoryStore({ maxEntries: maxTrackedIps, nowFn });

  const middleware = async (req, res, next) => {
    try {
      const clientIp = resolveClientIp(req, trustProxyHops);
      const { count, resetAt, now = nowFn() } = await activeStore.increment(clientIp, windowMs);
      const remaining = Math.max(0, maxRequests - count);

      res.setHeader("X-RateLimit-Limit", String(maxRequests));
      res.setHeader("X-RateLimit-Remaining", String(remaining));
      res.setHeader("X-RateLimit-Reset", String(Math.ceil(resetAt / 1000)));

      if (count > maxRequests) {
        const retryAfterSeconds = Math.max(1, Math.ceil((resetAt - now) / 1000));
        res.setHeader("Retry-After", String(retryAfterSeconds));
        return res.status(429).json({
          error: "Too many booking requests. Please try again later.",
          limit: maxRequests,
          windowSeconds: Math.floor(windowMs / 1000),
          retryAfterSeconds,
        });
      }

      return next();
    } catch {
      // Fail open only if an external store errors unexpectedly, so we do not mask outages as 429s.
      return next();
    }
  };

  return {
    middleware,
    config: {
      maxRequests,
      windowMs,
      trustProxyHops,
      distributed: Boolean(activeStore.distributed),
      store: activeStore.type || "custom",
    },
    dispose: () => {
      if (typeof activeStore.dispose === "function") {
        activeStore.dispose();
      }
    },
  };
}

module.exports = {
  BOOKING_RATE_LIMIT_MAX,
  BOOKING_RATE_LIMIT_WINDOW_MS,
  createMemoryStore,
  createBookingRateLimiter,
};
