const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const http = require("node:http");

const { loadSecurityConfig } = require("../security/config");
const { sanitizeValue } = require("../security/logger");
const {
  applyHttpTimeouts,
  getResourceSnapshot,
  getMongoHealth,
  safeExpressErrorHandler,
} = require("../security/httpLifecycle");
const {
  resolveClientIp,
  createScopedTrafficControl,
  validateQueryParams,
} = require("../security/trafficControl");
const { attachSocketStability } = require("../security/socketStability");
const {
  SAFE_ENDPOINT_HEADERS,
  applySafeEndpointHeaders,
} = require("../security/securityHeaders");

function createMockRes() {
  const emitter = new EventEmitter();
  return Object.assign(emitter, {
    statusCode: 200,
    headers: {},
    body: null,
    headersSent: false,
    setHeader(k, v) {
      this.headers[k.toLowerCase()] = v;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      this.headersSent = true;
      this.emit("finish");
      return this;
    },
  });
}

describe("security/config", () => {
  it("loads safe Railway-compatible defaults", () => {
    const cfg = loadSecurityConfig({});
    assert.equal(cfg.http.headersTimeoutMs, 15_000);
    assert.equal(cfg.http.requestTimeoutMs, 30_000);
    assert.equal(cfg.traffic.healthRateLimitMax, 60);
    assert.equal(cfg.socket.maxConnectionsPerIp, 25);
  });

  it("ignores out-of-range or invalid env values", () => {
    const cfg = loadSecurityConfig({
      SEC_HTTP_HEADERS_TIMEOUT_MS: "not-a-number",
      SEC_HEALTH_RL_MAX: "-5",
      SEC_MONITORING_ENABLED: "false",
    });
    assert.equal(cfg.http.headersTimeoutMs, 15_000);
    assert.equal(cfg.traffic.healthRateLimitMax, 60);
    assert.equal(cfg.monitoring.enabled, false);
  });
});

describe("security/logger", () => {
  it("redacts sensitive keys recursively", () => {
    const sanitized = sanitizeValue({
      path: "/health",
      password: "secret",
      nested: {
        cardNumber: "4111-1111",
        cvv: "123",
        otp: "999999",
        ok: true,
      },
    });
    assert.equal(sanitized.path, "/health");
    assert.equal(sanitized.password, "[REDACTED]");
    assert.equal(sanitized.nested.cardNumber, "[REDACTED]");
    assert.equal(sanitized.nested.cvv, "[REDACTED]");
    assert.equal(sanitized.nested.otp, "[REDACTED]");
    assert.equal(sanitized.nested.ok, true);
  });
});

describe("security/httpLifecycle", () => {
  it("applies HTTP timeouts to http.Server", () => {
    const srv = http.createServer();
    applyHttpTimeouts(srv, {
      headersTimeoutMs: 12_000,
      requestTimeoutMs: 25_000,
      keepAliveTimeoutMs: 60_000,
      maxRequestsPerSocket: 80,
    });
    assert.equal(srv.headersTimeout, 12_000);
    assert.equal(srv.requestTimeout, 25_000);
    assert.equal(srv.keepAliveTimeout, 11_000);
    assert.equal(srv.maxRequestsPerSocket, 80);
  });

  it("collects non-sensitive resource snapshot and mongo status", () => {
    const snap = getResourceSnapshot();
    assert.equal(typeof snap.uptimeSeconds, "number");
    assert.equal(typeof snap.memoryMb.rss, "number");
    assert.equal(typeof snap.cpuPercent, "number");

    assert.equal(getMongoHealth({ connection: { readyState: 1, host: "cluster0" } }).status, "connected");
    assert.equal(getMongoHealth({ connection: { readyState: 0 } }).status, "disconnected");
  });

  it("maps entity.too.large, malformed JSON, and unexpected errors safely", () => {
    const res413 = createMockRes();
    safeExpressErrorHandler({ type: "entity.too.large" }, { path: "/test", method: "POST" }, res413, () => {});
    assert.equal(res413.statusCode, 413);
    assert.equal(res413.body.error, "Payload too large");

    const syntaxErr = new SyntaxError("bad json");
    syntaxErr.status = 400;
    syntaxErr.body = "{";
    const res400 = createMockRes();
    safeExpressErrorHandler(syntaxErr, { path: "/test", method: "POST" }, res400, () => {});
    assert.equal(res400.statusCode, 400);

    const res500 = createMockRes();
    safeExpressErrorHandler(new Error("internal secret trace"), { path: "/test", method: "GET" }, res500, () => {});
    assert.equal(res500.statusCode, 500);
    assert.equal(res500.body.error, "Internal server error");
    assert.equal(JSON.stringify(res500.body).includes("secret trace"), false);
  });
});

describe("security/trafficControl", () => {
  it("resolves client IP respecting trustProxyHops", () => {
    const req = {
      headers: { "x-forwarded-for": "1.1.1.1, 2.2.2.2" },
      socket: { remoteAddress: "::ffff:127.0.0.1" },
    };
    assert.equal(resolveClientIp(req, 0), "127.0.0.1");
    assert.equal(resolveClientIp(req, 1), "2.2.2.2");
    assert.equal(resolveClientIp(req, 2), "1.1.1.1");
  });

  it("enforces rate limit (429), Retry-After, and temporary block after strikes", () => {
    const ctrl = createScopedTrafficControl({
      scopeName: "unit-test",
      windowMs: 60_000,
      maxRequests: 2,
      abuseStrikeThreshold: 2,
      tempBlockDurationMs: 30_000,
      trustProxyHops: 0,
    });
    const req = { headers: {}, path: "/health", socket: { remoteAddress: "10.0.0.5" } };

    // 2 allowed requests
    let nextCalled = 0;
    ctrl.middleware(req, createMockRes(), () => { nextCalled++; });
    ctrl.middleware(req, createMockRes(), () => { nextCalled++; });
    assert.equal(nextCalled, 2);

    // 3rd request -> 429 (strike 1)
    const res3 = createMockRes();
    ctrl.middleware(req, res3, () => { nextCalled++; });
    assert.equal(res3.statusCode, 429);
    assert.ok(res3.headers["retry-after"]);

    // 4th request -> 429 (strike 2 -> triggers temp block)
    const res4 = createMockRes();
    ctrl.middleware(req, res4, () => { nextCalled++; });
    assert.equal(res4.statusCode, 429);

    // 5th request -> blocked
    const res5 = createMockRes();
    ctrl.middleware(req, res5, () => { nextCalled++; });
    assert.equal(res5.statusCode, 429);
    assert.equal(ctrl.getStats().activeBlocks, 1);
    assert.equal(ctrl.getStats().distributed, false);
    assert.equal(ctrl.getStats().store, "in-memory-single-instance");

    ctrl.dispose();
  });

  it("enforces concurrency cap on in-flight requests", () => {
    const ctrl = createScopedTrafficControl({
      scopeName: "conc-test",
      maxRequests: 100,
      maxConcurrent: 1,
      trustProxyHops: 0,
    });
    const req = { headers: {}, path: "/health", socket: { remoteAddress: "10.0.0.6" } };

    const res1 = createMockRes();
    ctrl.middleware(req, res1, () => {});
    // Note: res1 has NOT emitted finish yet, so inFlight === 1

    const res2 = createMockRes();
    ctrl.middleware(req, res2, () => {});
    assert.equal(res2.statusCode, 429);

    res1.emit("finish");
    let thirdPassed = false;
    ctrl.middleware(req, createMockRes(), () => { thirdPassed = true; });
    assert.equal(thirdPassed, true);

    ctrl.dispose();
  });

  it("rejects unexpected query parameters", () => {
    const guard = validateQueryParams(["page"]);
    const resBad = createMockRes();
    guard({ query: { evil: "1" } }, resBad, () => {});
    assert.equal(resBad.statusCode, 400);

    let ok = false;
    guard({ query: { page: "1" } }, createMockRes(), () => { ok = true; });
    assert.equal(ok, true);
  });
});

describe("security/socketStability", () => {
  it("enforces per-IP connection cap and handshake rate cap", () => {
    const io = new EventEmitter();
    const middlewares = [];
    io.use = (fn) => middlewares.push(fn);

    const stability = attachSocketStability(
      io,
      {
        maxHttpBufferSize: 1_048_576,
        connectTimeoutMs: 20_000,
        pingTimeoutMs: 20_000,
        pingIntervalMs: 25_000,
        maxConnectionsPerIp: 1,
        maxTotalConnections: 5,
        handshakeWindowMs: 60_000,
        maxHandshakesPerWindow: 2,
      },
      0,
    );

    const makeSocket = (ip) => {
      const s = new EventEmitter();
      s.handshake = { headers: {}, address: ip };
      s.data = {};
      return s;
    };

    const runHandshake = (sock) => {
      let err = null;
      middlewares[0](sock, (e) => { err = e || null; });
      return err;
    };

    const s1 = makeSocket("192.168.1.10");
    assert.equal(runHandshake(s1), null);
    io.emit("connection", s1);
    assert.equal(stability.getStats().activeConnections, 1);

    // 2nd concurrent socket from same IP rejected
    const s2 = makeSocket("192.168.1.10");
    assert.ok(runHandshake(s2) instanceof Error);
    assert.equal(stability.getStats().rejectedConnections, 1);

    // Disconnect frees slot
    s1.emit("disconnect");
    assert.equal(stability.getStats().activeConnections, 0);

    // 2nd handshake succeeds (count = 2, within limit 2)
    const s3 = makeSocket("192.168.1.10");
    assert.equal(runHandshake(s3), null);
    io.emit("connection", s3);
    s3.emit("disconnect");

    // 3rd handshake hits handshake rate cap (count = 3 > limit 2)
    const s4 = makeSocket("192.168.1.10");
    assert.ok(runHandshake(s4) instanceof Error);
    assert.equal(stability.getStats().rejectedConnections, 2);

    stability.dispose();
  });
});

describe("security/securityHeaders", () => {
  it("applies expected safe endpoint headers and invokes next()", () => {
    const res = createMockRes();
    let nextCalled = false;

    applySafeEndpointHeaders({}, res, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, true);
    for (const [name, value] of Object.entries(SAFE_ENDPOINT_HEADERS)) {
      assert.equal(res.headers[name.toLowerCase()], value);
    }
    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["x-frame-options"], "DENY");
    assert.equal(res.headers["referrer-policy"], "no-referrer");
    assert.equal(res.headers["cache-control"], "no-store");
    assert.equal(res.headers["cross-origin-resource-policy"], "same-site");
  });
});
