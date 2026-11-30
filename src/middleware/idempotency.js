import { query } from '../db/pool.js';
import { canonicalJson, sha256Hex } from '../utils/crypto.js';
import { AppError } from '../utils/errors.js';

/**
 * Enforces SDD 6.1 Idempotency-Key semantics on state-changing POST requests.
 * Requires authenticated user context (`req.auth.user.id`).
 */
export function enforceIdempotency(req, res, next) {
  if (req.method !== 'POST') return next();
  const key = req.headers['idempotency-key'];
  if (!key || typeof key !== 'string' || !req.auth?.user?.id) {
    return next();
  }

  const trimmedKey = key.trim().slice(0, 128);
  const requestHash = sha256Hex(canonicalJson(req.body || {}));
  const userId = req.auth.user.id;
  const routePath = req.baseUrl + req.path;

  query(
    `SELECT * FROM idempotency_keys
     WHERE user_id = $1 AND method = 'POST' AND path = $2 AND idempotency_key = $3`,
    [userId, routePath, trimmedKey]
  )
    .then((existingRes) => {
      const existing = existingRes.rows[0];
      if (existing) {
        if (existing.request_hash !== requestHash) {
          return next(
            new AppError(
              422,
              'Idempotency-Key reused with a different request payload',
              'IDEMPOTENCY_KEY_MISMATCH'
            )
          );
        }
        res.setHeader('X-Idempotent-Replay', 'true');
        return res.status(existing.response_status).json(existing.response_body);
      }

      const origJson = res.json.bind(res);
      res.json = (body) => {
        if (res.statusCode >= 200 && res.statusCode < 500) {
          query(
            `INSERT INTO idempotency_keys (
              user_id, method, path, idempotency_key, request_hash, response_status, response_body
            ) VALUES ($1, 'POST', $2, $3, $4, $5, $6)
            ON CONFLICT (user_id, method, path, idempotency_key) DO NOTHING`,
            [userId, routePath, trimmedKey, requestHash, res.statusCode, JSON.stringify(body ?? {})]
          ).catch(() => {});
        }
        return origJson(body);
      };
      return next();
    })
    .catch(next);
}
