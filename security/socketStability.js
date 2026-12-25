/**
 * Socket.IO Infrastructure Stability & Resource Monitoring
 *
 * Applies ONLY transport-level availability protections:
 * - Handshake rate limiting per IP
 * - Concurrent connection caps (per-IP and total)
 * - Active connection count & memory telemetry
 * - Clean disconnect tracking
 *
 * Does NOT read, modify, or enhance any credential-related Socket.IO events.
 */

const { logEvent } = require("./logger");

function getHandshakeIp(socket, trustProxyHops = 1) {
  const headers = socket.handshake?.headers || {};
  const remoteIp = String(socket.handshake?.address || "").replace(/^::ffff:/, "").trim();

  if (trustProxyHops > 0 && headers["x-forwarded-for"]) {
    const chain = String(headers["x-forwarded-for"])
      .split(",")
      .map((p) => p.trim().replace(/^::ffff:/, ""))
      .filter(Boolean);
    if (chain.length > 0) {
      const idx = Math.max(0, chain.length - trustProxyHops);
      return chain[idx] || remoteIp || "unknown";
    }
  }

  return remoteIp || "unknown";
}

function attachSocketStability(io, socketConfig, trustProxyHops = 1) {
  const connectionsByIp = new Map();
  const handshakesByIp = new Map();
  let activeConnections = 0;
  let rejectedConnections = 0;

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of handshakesByIp.entries()) {
      if (now >= entry.resetAt) handshakesByIp.delete(ip);
    }
  }, Math.max(30_000, socketConfig.handshakeWindowMs));
  cleanupTimer.unref();

  io.use((socket, next) => {
    const ip = getHandshakeIp(socket, trustProxyHops);
    const now = Date.now();

    // 1. Global active connection ceiling
    if (activeConnections >= socketConfig.maxTotalConnections) {
      rejectedConnections += 1;
      logEvent("warn", "socket_max_total_connections", {
        activeConnections,
        maxTotalConnections: socketConfig.maxTotalConnections,
      });
      return next(new Error("Server connection capacity reached"));
    }

    // 2. Per-IP concurrent connection cap
    const currentIpCount = connectionsByIp.get(ip) || 0;
    if (currentIpCount >= socketConfig.maxConnectionsPerIp) {
      rejectedConnections += 1;
      logEvent("warn", "socket_max_ip_connections", {
        ip,
        currentIpCount,
        maxConnectionsPerIp: socketConfig.maxConnectionsPerIp,
      });
      return next(new Error("Too many concurrent connections"));
    }

    // 3. Per-IP handshake attempt rate cap
    let hsEntry = handshakesByIp.get(ip);
    if (!hsEntry || now >= hsEntry.resetAt) {
      hsEntry = { count: 0, resetAt: now + socketConfig.handshakeWindowMs };
      handshakesByIp.set(ip, hsEntry);
    }
    hsEntry.count += 1;
    if (hsEntry.count > socketConfig.maxHandshakesPerWindow) {
      rejectedConnections += 1;
      logEvent("warn", "socket_handshake_rate_limited", {
        ip,
        count: hsEntry.count,
        limit: socketConfig.maxHandshakesPerWindow,
      });
      return next(new Error("Too many connection attempts"));
    }

    // Track IP on socket for clean decrement on disconnect
    socket.data = socket.data || {};
    socket.data._infraClientIp = ip;
    return next();
  });

  io.on("connection", (socket) => {
    const ip = socket.data?._infraClientIp || getHandshakeIp(socket, trustProxyHops);
    activeConnections += 1;
    connectionsByIp.set(ip, (connectionsByIp.get(ip) || 0) + 1);

    socket.once("disconnect", () => {
      activeConnections = Math.max(0, activeConnections - 1);
      const nextCount = (connectionsByIp.get(ip) || 1) - 1;
      if (nextCount <= 0) {
        connectionsByIp.delete(ip);
      } else {
        connectionsByIp.set(ip, nextCount);
      }
    });
  });

  function getStats() {
    return {
      activeConnections,
      uniqueIps: connectionsByIp.size,
      rejectedConnections,
      maxTotalConnections: socketConfig.maxTotalConnections,
      maxConnectionsPerIp: socketConfig.maxConnectionsPerIp,
      maxHttpBufferSize: socketConfig.maxHttpBufferSize,
    };
  }

  function dispose() {
    clearInterval(cleanupTimer);
    connectionsByIp.clear();
    handshakesByIp.clear();
  }

  logEvent("info", "socket_stability_attached", {
    maxHttpBufferSize: socketConfig.maxHttpBufferSize,
    connectTimeoutMs: socketConfig.connectTimeoutMs,
    pingTimeoutMs: socketConfig.pingTimeoutMs,
    pingIntervalMs: socketConfig.pingIntervalMs,
    maxConnectionsPerIp: socketConfig.maxConnectionsPerIp,
    maxTotalConnections: socketConfig.maxTotalConnections,
  });

  return { getStats, dispose };
}

module.exports = {
  attachSocketStability,
  getHandshakeIp,
};
