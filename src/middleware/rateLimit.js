import { AppError } from '../utils/errors.js';

const buckets = new Map();

/**
 * Sliding-window rate limiter per SDD 6.1:
 * - General API: 120 requests / min
 * - Evidence Uploads (/api/evidence/*): 30 requests / min
 */
export function createRateLimiter({ maxRequests, windowMs = 60_000, bucketName = 'api' }) {
  return (req, res, next) => {
    const actorKey = req.auth?.user?.id || req.ip || 'anon';
    const key = `${bucketName}:${actorKey}`;
    const now = Date.now();
    const cutoff = now - windowMs;

    const arr = (buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (arr.length >= maxRequests) {
      res.setHeader('X-RateLimit-Limit', String(maxRequests));
      res.setHeader('X-RateLimit-Remaining', '0');
      res.setHeader('Retry-After', String(Math.ceil(windowMs / 1000)));
      return next(
        new AppError(
          429,
          `Rate limit exceeded (${maxRequests} requests/minute for ${bucketName})`,
          'RATE_LIMIT_EXCEEDED'
        )
      );
    }

    arr.push(now);
    buckets.set(key, arr);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - arr.length)));
    return next();
  };
}

export function resetRateLimitsForTest() {
  buckets.clear();
}
