const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  BOOKING_RATE_LIMIT_MAX,
  BOOKING_RATE_LIMIT_WINDOW_MS,
  createBookingRateLimiter,
} = require("../security/bookingRateLimit");

function createMockRes() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    setHeader(name, value) {
      this.headers[name.toLowerCase()] = String(value);
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
}

function createMockReq(ip, forwardedFor = null) {
  const headers = {};
  if (forwardedFor) headers["x-forwarded-for"] = forwardedFor;
  return {
    headers,
    socket: { remoteAddress: ip },
  };
}

describe("security/bookingRateLimit", () => {
  it("uses 5 requests per 1-hour window defaults", () => {
    const limiter = createBookingRateLimiter();
    assert.equal(BOOKING_RATE_LIMIT_MAX, 5);
    assert.equal(BOOKING_RATE_LIMIT_WINDOW_MS, 60 * 60 * 1000);
    assert.equal(limiter.config.maxRequests, 5);
    assert.equal(limiter.config.windowMs, 3_600_000);
    assert.equal(limiter.config.distributed, false);
    limiter.dispose();
  });

  it("allows up to 5 requests per IP (including failed attempts) and rejects the 6th with 429 + Retry-After", async () => {
    let now = 1_700_000_000_000;
    const limiter = createBookingRateLimiter({
      trustProxyHops: 0,
      nowFn: () => now,
    });
    const req = createMockReq("203.0.113.10");

    // 5 allowed requests (simulate some returning 500 to confirm failures are still counted)
    for (let i = 1; i <= 5; i++) {
      const res = createMockRes();
      let passed = false;
      await limiter.middleware(req, res, () => {
        passed = true;
        if (i === 2) res.status(500);
      });
      assert.equal(passed, true, `Request ${i} should be allowed`);
      assert.equal(res.headers["x-ratelimit-limit"], "5");
      assert.equal(res.headers["x-ratelimit-remaining"], String(5 - i));
    }

    // 6th request rejected with 429
    const res6 = createMockRes();
    let passed6 = false;
    await limiter.middleware(req, res6, () => {
      passed6 = true;
    });
    assert.equal(passed6, false);
    assert.equal(res6.statusCode, 429);
    assert.equal(res6.headers["retry-after"], "3600");
    assert.equal(res6.body.limit, 5);
    assert.equal(res6.body.windowSeconds, 3600);
    assert.equal(res6.body.retryAfterSeconds, 3600);
    assert.match(res6.body.error, /Too many booking requests/i);

    limiter.dispose();
  });

  it("tracks limits independently per client IP", async () => {
    const now = 1_700_000_000_000;
    const limiter = createBookingRateLimiter({
      trustProxyHops: 0,
      nowFn: () => now,
    });

    const ipA = createMockReq("198.51.100.1");
    const ipB = createMockReq("198.51.100.2");

    for (let i = 0; i < 5; i++) {
      let passed = false;
      await limiter.middleware(ipA, createMockRes(), () => {
        passed = true;
      });
      assert.equal(passed, true);
    }

    // ipA is now blocked
    const resA = createMockRes();
    await limiter.middleware(ipA, resA, () => {});
    assert.equal(resA.statusCode, 429);

    // ipB still has full allowance
    let passedB = false;
    const resB = createMockRes();
    await limiter.middleware(ipB, resB, () => {
      passedB = true;
    });
    assert.equal(passedB, true);
    assert.equal(resB.headers["x-ratelimit-remaining"], "4");

    limiter.dispose();
  });

  it("resets the counter after the 1-hour window expires", async () => {
    let now = 1_700_000_000_000;
    const limiter = createBookingRateLimiter({
      trustProxyHops: 0,
      nowFn: () => now,
    });
    const req = createMockReq("203.0.113.55");

    for (let i = 0; i < 5; i++) {
      await limiter.middleware(req, createMockRes(), () => {});
    }

    // 1 second before window expires -> still 429 with Retry-After: 1
    now += BOOKING_RATE_LIMIT_WINDOW_MS - 1_000;
    const resBefore = createMockRes();
    await limiter.middleware(req, resBefore, () => {});
    assert.equal(resBefore.statusCode, 429);
    assert.equal(resBefore.headers["retry-after"], "1");

    // Exactly at 1-hour mark -> resets and allows again
    now += 1_000;
    const resAfter = createMockRes();
    let passedAfter = false;
    await limiter.middleware(req, resAfter, () => {
      passedAfter = true;
    });
    assert.equal(passedAfter, true);
    assert.equal(resAfter.headers["x-ratelimit-remaining"], "4");

    limiter.dispose();
  });

  it("does not trust spoofed leftmost x-forwarded-for values when trustProxyHops=1", async () => {
    const limiter = createBookingRateLimiter({ trustProxyHops: 1 });

    // Same real proxy-seen IP (198.51.100.77), different spoofed client prefixes
    for (let i = 0; i < 5; i++) {
      const req = createMockReq("10.0.0.1", `1.2.3.${i}, 198.51.100.77`);
      let passed = false;
      await limiter.middleware(req, createMockRes(), () => {
        passed = true;
      });
      assert.equal(passed, true);
    }

    const spoofedReq = createMockReq("10.0.0.1", "9.9.9.9, 198.51.100.77");
    const res = createMockRes();
    await limiter.middleware(spoofedReq, res, () => {});
    assert.equal(res.statusCode, 429);

    limiter.dispose();
  });
});
