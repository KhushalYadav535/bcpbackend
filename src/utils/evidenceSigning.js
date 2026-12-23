import crypto from 'node:crypto';
import { env } from '../config/env.js';

const DEFAULT_EVIDENCE_TTL_SECONDS = 15 * 60;

/**
 * Generates an HMAC-SHA256 single-object signature bound to evidence ID, tenant, user, seat, and 15-min expiry.
 * Never embeds a session JWT in the query string (PD-04).
 */
export function signEvidenceObjectToken({
  evidenceId,
  tenantId,
  userId,
  seatId = null,
  ttlSeconds = DEFAULT_EVIDENCE_TTL_SECONDS,
}) {
  const payload = {
    eid: String(evidenceId),
    tid: String(tenantId),
    uid: String(userId),
    sid: seatId ? String(seatId) : '',
    exp: Math.floor(Date.now() / 1000) + Math.min(ttlSeconds, DEFAULT_EVIDENCE_TTL_SECONDS),
  };
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', env.evidenceSigningSecret)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

export function buildSignedEvidenceUrl(params) {
  const sig = signEvidenceObjectToken(params);
  return `/api/evidence/${encodeURIComponent(params.evidenceId)}/file?sig=${encodeURIComponent(sig)}`;
}

export function verifyEvidenceObjectToken(token, expectedEvidenceId) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    return null;
  }
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', env.evidenceSigningSecret)
    .update(body)
    .digest('base64url');

  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!parsed?.eid || !parsed?.tid || !parsed?.uid || !parsed?.exp || parsed.exp < nowSec) {
    return null;
  }
  if (expectedEvidenceId && String(parsed.eid) !== String(expectedEvidenceId)) {
    return null;
  }
  return parsed;
}
