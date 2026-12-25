/**
 * Scoped Security Response Headers for Safe Non-Sensitive Endpoints ONLY
 *
 * Mounted exclusively on infrastructure health endpoints (not global Express app)
 * so shared middleware and restricted routes remain completely untouched.
 * Zero external dependencies.
 */

const SAFE_ENDPOINT_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Cross-Origin-Resource-Policy": "same-site",
});

function applySafeEndpointHeaders(req, res, next) {
  for (const [name, value] of Object.entries(SAFE_ENDPOINT_HEADERS)) {
    res.setHeader(name, value);
  }
  return next();
}

module.exports = {
  SAFE_ENDPOINT_HEADERS,
  applySafeEndpointHeaders,
};
