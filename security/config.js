/**
 * Infrastructure Security Configuration (Zero External Dependencies)
 *
 * All settings read from process.env with safe Railway-compatible defaults.
 * Changing none of these variables preserves existing application behavior.
 */

function parsePositiveInt(value, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number.parseInt(String(value), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === "") return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") return true;
  if (normalized === "false" || normalized === "0" || normalized === "no") return false;
  return fallback;
}

function loadSecurityConfig(env = process.env) {
  return {
    // HTTP server lifecycle & timeout settings (milliseconds)
    http: {
      headersTimeoutMs: parsePositiveInt(env.SEC_HTTP_HEADERS_TIMEOUT_MS, 15_000, 1_000, 120_000),
      requestTimeoutMs: parsePositiveInt(env.SEC_HTTP_REQUEST_TIMEOUT_MS, 30_000, 2_000, 300_000),
      keepAliveTimeoutMs: parsePositiveInt(env.SEC_HTTP_KEEP_ALIVE_TIMEOUT_MS, 65_000, 5_000, 120_000),
      maxRequestsPerSocket: parsePositiveInt(env.SEC_HTTP_MAX_REQUESTS_PER_SOCKET, 100, 10, 10_000),
      shutdownGraceMs: parsePositiveInt(env.SEC_SHUTDOWN_GRACE_MS, 10_000, 1_000, 30_000),
    },

    // Runtime resource monitoring (stdout JSON logs for Railway Logs)
    monitoring: {
      enabled: parseBoolean(env.SEC_MONITORING_ENABLED, true),
      intervalMs: parsePositiveInt(env.SEC_MONITORING_INTERVAL_MS, 60_000, 5_000, 3_600_000),
      memoryWarnMb: parsePositiveInt(env.SEC_MEMORY_WARN_MB, 400, 64, 16_384),
    },

    // Scoped traffic control for safe non-sensitive endpoints ONLY
    // Single-instance in-memory store (NOT distributed across multiple Railway replicas)
    traffic: {
      trustProxyHops: parsePositiveInt(env.SEC_TRUST_PROXY_HOPS, 1, 0, 5),
      healthRateLimitWindowMs: parsePositiveInt(env.SEC_HEALTH_RL_WINDOW_MS, 60_000, 1_000, 3_600_000),
      healthRateLimitMax: parsePositiveInt(env.SEC_HEALTH_RL_MAX, 60, 1, 10_000),
      maxTrackedIps: parsePositiveInt(env.SEC_MAX_TRACKED_IPS, 5_000, 100, 100_000),
      abuseStrikeThreshold: parsePositiveInt(env.SEC_ABUSE_STRIKE_THRESHOLD, 5, 2, 100),
      tempBlockDurationMs: parsePositiveInt(env.SEC_TEMP_BLOCK_MS, 120_000, 5_000, 3_600_000),
      maxConcurrentPerRoute: parsePositiveInt(env.SEC_MAX_CONCURRENT_SAFE_ROUTE, 50, 1, 5_000),
      maxSafeJsonBytes: parsePositiveInt(env.SEC_MAX_SAFE_JSON_BYTES, 16_384, 512, 1_048_576),
    },

    // Socket.IO infrastructure stability limits (does not alter event business logic)
    socket: {
      maxHttpBufferSize: parsePositiveInt(env.SEC_SOCKET_MAX_BUFFER_BYTES, 1_048_576, 16_384, 10_485_760),
      connectTimeoutMs: parsePositiveInt(env.SEC_SOCKET_CONNECT_TIMEOUT_MS, 20_000, 5_000, 120_000),
      pingTimeoutMs: parsePositiveInt(env.SEC_SOCKET_PING_TIMEOUT_MS, 20_000, 5_000, 120_000),
      pingIntervalMs: parsePositiveInt(env.SEC_SOCKET_PING_INTERVAL_MS, 25_000, 5_000, 120_000),
      maxConnectionsPerIp: parsePositiveInt(env.SEC_SOCKET_MAX_CONN_PER_IP, 25, 1, 1_000),
      maxTotalConnections: parsePositiveInt(env.SEC_SOCKET_MAX_TOTAL_CONN, 2_000, 10, 100_000),
      handshakeWindowMs: parsePositiveInt(env.SEC_SOCKET_HANDSHAKE_WINDOW_MS, 60_000, 5_000, 600_000),
      maxHandshakesPerWindow: parsePositiveInt(env.SEC_SOCKET_MAX_HANDSHAKES, 30, 1, 1_000),
    },
  };
}

module.exports = {
  loadSecurityConfig,
  parsePositiveInt,
  parseBoolean,
};
