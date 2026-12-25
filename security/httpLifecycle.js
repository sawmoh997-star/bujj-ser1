/**
 * HTTP Server Lifecycle, Timeout Tuning, Resource Monitoring & Graceful Shutdown
 *
 * Compatible with Railway container termination signals (SIGTERM / SIGINT).
 * Zero external dependencies.
 */

const { performance } = require("node:perf_hooks");
const { logEvent } = require("./logger");

let lastCpuUsage = process.cpuUsage();
let lastCpuCheckMs = Date.now();

/**
 * Apply defensive HTTP server timeouts to protect against Slowloris
 * and stalled client connections without breaking normal requests.
 */
function applyHttpTimeouts(server, httpConfig) {
  server.headersTimeout = httpConfig.headersTimeoutMs;
  server.requestTimeout = httpConfig.requestTimeoutMs;
  server.keepAliveTimeout = httpConfig.keepAliveTimeoutMs;
  server.maxRequestsPerSocket = httpConfig.maxRequestsPerSocket;

  // Ensure headersTimeout is strictly greater than keepAliveTimeout only when
  // keepAliveTimeout is shorter than headersTimeout; otherwise preserve Node safety.
  if (server.headersTimeout <= server.keepAliveTimeout && httpConfig.headersTimeoutMs < 65_000) {
    // Node.js docs recommend keepAliveTimeout < headersTimeout for proxy reuse.
    // On Railway, keep keepAliveTimeout configurable while capping stalled header reads.
    server.keepAliveTimeout = Math.max(5_000, server.headersTimeout - 1_000);
  }

  server.on("clientError", (err, socket) => {
    logEvent("warn", "http_client_error", { code: err?.code || "UNKNOWN" });
    if (socket.writable && !socket.destroyed) {
      socket.end("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBad Request");
    }
  });

  logEvent("info", "http_timeouts_applied", {
    headersTimeoutMs: server.headersTimeout,
    requestTimeoutMs: server.requestTimeout,
    keepAliveTimeoutMs: server.keepAliveTimeout,
    maxRequestsPerSocket: server.maxRequestsPerSocket,
  });
}

/**
 * Collect lightweight process resource snapshot (CPU, memory, uptime).
 */
function getResourceSnapshot() {
  const mem = process.memoryUsage();
  const nowMs = Date.now();
  const elapsedMs = Math.max(1, nowMs - lastCpuCheckMs);
  const cpuDelta = process.cpuUsage(lastCpuUsage);
  lastCpuUsage = process.cpuUsage();
  lastCpuCheckMs = nowMs;

  const cpuPercent = Number((((cpuDelta.user + cpuDelta.system) / 1000) / elapsedMs * 100).toFixed(2));
  const toMb = (bytes) => Number((bytes / (1024 * 1024)).toFixed(2));

  return {
    uptimeSeconds: Math.floor(process.uptime()),
    memoryMb: {
      rss: toMb(mem.rss),
      heapUsed: toMb(mem.heapUsed),
      heapTotal: toMb(mem.heapTotal),
      external: toMb(mem.external),
    },
    cpuPercent,
    nodeVersion: process.version,
    pid: process.pid,
  };
}

/**
 * Map Mongoose readyState number to readable string.
 */
function getMongoHealth(mongoose) {
  const states = {
    0: "disconnected",
    1: "connected",
    2: "connecting",
    3: "disconnecting",
  };
  const readyState = mongoose?.connection?.readyState ?? 0;
  return {
    readyState,
    status: states[readyState] || "unknown",
    host: readyState === 1 ? (mongoose.connection.host || "connected") : null,
  };
}

/**
 * Attach read-only Mongoose connection lifecycle event logging.
 */
function attachMongoMonitoring(mongoose) {
  if (!mongoose?.connection) return;
  const conn = mongoose.connection;

  conn.on("connected", () => {
    logEvent("info", "mongodb_connected", { readyState: conn.readyState });
  });
  conn.on("reconnected", () => {
    logEvent("info", "mongodb_reconnected", { readyState: conn.readyState });
  });
  conn.on("disconnected", () => {
    logEvent("warn", "mongodb_disconnected", { readyState: conn.readyState });
  });
  conn.on("error", (err) => {
    logEvent("error", "mongodb_error", { message: err?.message || "Unknown DB error" });
  });
}

/**
 * Start periodic memory/CPU/event-loop monitoring logs.
 * Returns a stop function to clear the timer cleanly on shutdown.
 */
function startResourceMonitor({ monitoringConfig, mongoose, getSocketStats }) {
  if (!monitoringConfig.enabled) {
    return () => {};
  }

  let lastTick = performance.now();
  const timer = setInterval(() => {
    const now = performance.now();
    const expected = lastTick + monitoringConfig.intervalMs;
    const eventLoopLagMs = Number(Math.max(0, now - expected).toFixed(2));
    lastTick = now;

    const snapshot = getResourceSnapshot();
    const mongo = getMongoHealth(mongoose);
    const sockets = typeof getSocketStats === "function" ? getSocketStats() : null;

    const level = snapshot.memoryMb.rss >= monitoringConfig.memoryWarnMb ? "warn" : "info";
    logEvent(level, level === "warn" ? "resource_memory_high" : "resource_snapshot", {
      ...snapshot,
      eventLoopLagMs,
      mongoStatus: mongo.status,
      activeSockets: sockets?.activeConnections ?? null,
    });
  }, monitoringConfig.intervalMs);

  timer.unref();
  return () => clearInterval(timer);
}

/**
 * Register process error guards and graceful shutdown for SIGTERM / SIGINT.
 */
function registerLifecycleHandlers({ server, io, mongoose, shutdownGraceMs, stopMonitor, onBeforeExit }) {
  let shuttingDown = false;

  const shutdown = async (signal, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;

    logEvent("info", "graceful_shutdown_started", { signal, graceMs: shutdownGraceMs });

    if (typeof stopMonitor === "function") {
      try {
        stopMonitor();
      } catch (_) {
        // ignore timer cleanup errors
      }
    }

    const forceTimer = setTimeout(() => {
      logEvent("warn", "graceful_shutdown_forced_exit", { signal });
      process.exit(exitCode || 1);
    }, shutdownGraceMs);
    forceTimer.unref();

    try {
      if (io && typeof io.close === "function") {
        await new Promise((resolve) => {
          io.close(() => resolve());
        });
        logEvent("info", "socketio_closed");
      }

      if (server && server.listening) {
        await new Promise((resolve) => {
          server.close(() => resolve());
        });
        logEvent("info", "http_server_closed");
      }

      if (mongoose?.connection && mongoose.connection.readyState !== 0) {
        await mongoose.connection.close(false);
        logEvent("info", "mongodb_closed");
      }

      if (typeof onBeforeExit === "function") {
        await onBeforeExit();
      }

      clearTimeout(forceTimer);
      logEvent("info", "graceful_shutdown_completed", { signal });
      process.exit(exitCode);
    } catch (err) {
      logEvent("error", "graceful_shutdown_error", { message: err?.message });
      clearTimeout(forceTimer);
      process.exit(1);
    }
  };

  process.on("SIGTERM", () => shutdown("SIGTERM", 0));
  process.on("SIGINT", () => shutdown("SIGINT", 0));

  process.on("unhandledRejection", (reason) => {
    logEvent("error", "unhandled_promise_rejection", {
      message: reason instanceof Error ? reason.message : String(reason),
    });
  });

  process.on("uncaughtException", (err) => {
    logEvent("error", "uncaught_exception", {
      name: err?.name || "Error",
      message: err?.message || "Unknown uncaught exception",
    });
    shutdown("uncaughtException", 1);
  });

  return { shutdown };
}

/**
 * Terminal Express error handler that returns safe JSON without leaking stack traces.
 */
function safeExpressErrorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);

  if (err && (err.type === "entity.too.large" || err.status === 413)) {
    logEvent("warn", "payload_too_large", { path: req.path, method: req.method });
    return res.status(413).json({ error: "Payload too large" });
  }

  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    logEvent("warn", "malformed_json_payload", { path: req.path, method: req.method });
    return res.status(400).json({ error: "Invalid JSON payload" });
  }

  logEvent("error", "express_unhandled_error", {
    path: req.path,
    method: req.method,
    name: err?.name || "Error",
    status: err?.status || 500,
  });

  return res.status(err?.status && err.status >= 400 && err.status < 600 ? err.status : 500).json({
    error: "Internal server error",
  });
}

module.exports = {
  applyHttpTimeouts,
  getResourceSnapshot,
  getMongoHealth,
  attachMongoMonitoring,
  startResourceMonitor,
  registerLifecycleHandlers,
  safeExpressErrorHandler,
};
