/**
 * Safe, Read-Only Infrastructure Health & Readiness Routes
 *
 * Returns non-sensitive runtime status for Railway healthchecks and monitoring.
 * Protected by scoped in-memory traffic controls (single-instance).
 */

const express = require("express");
const { getResourceSnapshot, getMongoHealth } = require("./httpLifecycle");
const { createScopedTrafficControl, validateQueryParams } = require("./trafficControl");
const { applySafeEndpointHeaders } = require("./securityHeaders");

function createHealthRouter({ mongoose, config, getSocketStats }) {
  const router = express.Router();
  router.use(applySafeEndpointHeaders);

  const trafficControl = createScopedTrafficControl({
    scopeName: "health",
    windowMs: config.traffic.healthRateLimitWindowMs,
    maxRequests: config.traffic.healthRateLimitMax,
    maxTrackedIps: config.traffic.maxTrackedIps,
    abuseStrikeThreshold: config.traffic.abuseStrikeThreshold,
    tempBlockDurationMs: config.traffic.tempBlockDurationMs,
    trustProxyHops: config.traffic.trustProxyHops,
    maxConcurrent: config.traffic.maxConcurrentPerRoute,
  });

  // Liveness probe: confirms the Node.js event loop is responsive
  router.get("/health", trafficControl.middleware, validateQueryParams([]), (req, res) => {
    const resources = getResourceSnapshot();
    const sockets = typeof getSocketStats === "function" ? getSocketStats() : null;

    return res.status(200).json({
      status: "ok",
      service: "backend",
      uptimeSeconds: resources.uptimeSeconds,
      memoryMb: resources.memoryMb,
      cpuPercent: resources.cpuPercent,
      sockets: sockets
        ? {
            activeConnections: sockets.activeConnections,
            rejectedConnections: sockets.rejectedConnections,
          }
        : null,
      trafficControl: trafficControl.getStats(),
    });
  });

  // Readiness probe: verifies database connectivity before routing traffic
  router.get("/health/ready", trafficControl.middleware, validateQueryParams([]), (req, res) => {
    const mongo = getMongoHealth(mongoose);
    const isReady = mongo.readyState === 1;

    return res.status(isReady ? 200 : 503).json({
      status: isReady ? "ready" : "degraded",
      database: {
        status: mongo.status,
      },
      uptimeSeconds: Math.floor(process.uptime()),
    });
  });

  return {
    router,
    dispose: () => trafficControl.dispose(),
  };
}

module.exports = {
  createHealthRouter,
};
