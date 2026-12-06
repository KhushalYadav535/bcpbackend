import express from 'express';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { env } from '../config/env.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { generateOtp, hashOtp } from '../utils/crypto.js';
import { writeAuditLog } from '../services/auditService.js';
import { createNotification } from '../services/notificationService.js';
import { getActiveSettings } from '../services/settingsService.js';
import {
  loadActiveUserRoles,
  MFA_REQUIRED_ROLES,
  requireAuth,
} from '../middleware/auth.js';

const router = express.Router();

async function issueSessionAndResponse(
  client,
  { user, deviceFingerprint, deviceName, platform, authMethod, mfaVerified, req, deviceBindOtp }
) {
  const roles = await loadActiveUserRoles(user.id, client);
  if (roles.length === 0) {
    throw new AppError(403, 'User has no active role within validity dates', 'NO_ACTIVE_ROLE');
  }

  const needsMfa = roles.some((r) => MFA_REQUIRED_ROLES.has(r.role));
  const effectiveMfa = needsMfa ? Boolean(mfaVerified) : true;

  // Check or create device binding
  const fp = deviceFingerprint || 'web-default-device';
  let devRes = await client.query(
    'SELECT * FROM user_devices WHERE user_id = $1 AND device_fingerprint = $2',
    [user.id, fp]
  );
  let device = devRes.rows[0];

  if (!device) {
    const insertDev = await client.query(
      `INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted)
       VALUES ($1, $2, $3, $4, false)
       RETURNING *`,
      [user.id, fp, deviceName || 'Web Browser', platform || 'WEB']
    );
    device = insertDev.rows[0];
  }

  if (device.is_revoked) {
    throw new AppError(403, 'This device has been revoked by an administrator', 'DEVICE_REVOKED');
  }

  // If new untrusted device, check if deviceBindOtp was supplied, otherwise issue OTP challenge
  if (!device.is_trusted) {
    if (deviceBindOtp) {
      const chRes = await client.query(
        `SELECT * FROM otp_challenges
         WHERE user_id = $1 AND purpose = 'DEVICE_BIND' AND target_ref_id = $2
           AND consumed_at IS NULL AND expires_at > NOW()
         ORDER BY created_at DESC LIMIT 1`,
        [user.id, device.id]
      );
      const challenge = chRes.rows[0];
      if (!challenge || challenge.otp_hash !== hashOtp(deviceBindOtp)) {
        throw new AppError(400, 'Invalid or expired device binding OTP', 'INVALID_DEVICE_OTP');
      }
      await client.query('UPDATE otp_challenges SET consumed_at = NOW() WHERE id = $1', [challenge.id]);
      await client.query(
        'UPDATE user_devices SET is_trusted = true, verified_at = NOW(), last_seen_at = NOW() WHERE id = $1',
        [device.id]
      );
      device.is_trusted = true;
      await writeAuditLog(client, {
        actorUserId: user.id,
        actorRole: roles[0].role,
        action: 'DEVICE_BOUND',
        entityType: 'user_devices',
        entityId: device.id,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
        payload: { deviceFingerprint: fp, deviceName: device.device_name },
      });
    } else {
      const { settings } = await getActiveSettings(client);
      const otpCode = generateOtp(6);
      const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1000);
      const chInsert = await client.query(
        `INSERT INTO otp_challenges (user_id, identifier, purpose, otp_hash, demo_code, target_ref_id, expires_at)
         VALUES ($1, $2, 'DEVICE_BIND', $3, $4, $5, $6)
         RETURNING id`,
        [user.id, user.email, hashOtp(otpCode), otpCode, device.id, expiresAt]
      );
      await createNotification(client, {
        userId: user.id,
        eventType: 'OTP',
        title: 'New Device Binding OTP',
        titleHi: 'नया डिवाइस बाइंडिंग ओटीपी',
        message: `Confirm your new device (${device.device_name}) with OTP: ${otpCode}`,
        messageHi: `अपने नए डिवाइस (${device.device_name}) की पुष्टि के लिए OTP दर्ज करें: ${otpCode}`,
        severity: 'URGENT',
        entityType: 'user_devices',
        entityId: device.id,
        forceImmediate: true,
      });
      await writeAuditLog(client, {
        actorUserId: user.id,
        action: 'OTP_ISSUED',
        entityType: 'otp_challenges',
        entityId: chInsert.rows[0].id,
        ipAddress: req.ip,
        payload: { purpose: 'DEVICE_BIND', deviceId: device.id },
      });
      return {
        status: 'DEVICE_BIND_REQUIRED',
        challengeId: chInsert.rows[0].id,
        deviceId: device.id,
        deviceName: device.device_name,
        devOtpHint: env.showDevOtpHint ? otpCode : undefined,
      };
    }
  } else {
    await client.query('UPDATE user_devices SET last_seen_at = NOW() WHERE id = $1', [device.id]);
  }

  // If MFA is required and not yet verified, issue MFA challenge
  if (needsMfa && !effectiveMfa) {
    const { settings } = await getActiveSettings(client);
    const otpCode = generateOtp(6);
    const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1000);
    const chInsert = await client.query(
      `INSERT INTO otp_challenges (user_id, identifier, purpose, otp_hash, demo_code, target_ref_id, expires_at)
       VALUES ($1, $2, 'MFA', $3, $4, $5, $6)
       RETURNING id`,
      [user.id, user.email, hashOtp(otpCode), otpCode, device.id, expiresAt]
    );
    await createNotification(client, {
      userId: user.id,
      eventType: 'OTP',
      title: 'MFA Verification Code',
      titleHi: 'MFA सत्यापन कोड',
      message: `Your MFA verification code for Branch Compliance Portal is ${otpCode}`,
      messageHi: `शाखा अनुपालन पोर्टल के लिए आपका MFA सत्यापन कोड है: ${otpCode}`,
      severity: 'URGENT',
      entityType: 'otp_challenges',
      entityId: chInsert.rows[0].id,
      forceImmediate: true,
    });
    await writeAuditLog(client, {
      actorUserId: user.id,
      action: 'MFA_CHALLENGE_ISSUED',
      entityType: 'otp_challenges',
      entityId: chInsert.rows[0].id,
      ipAddress: req.ip,
      payload: { authMethod },
    });
    return {
      status: 'MFA_REQUIRED',
      challengeId: chInsert.rows[0].id,
      authMethod,
      deviceFingerprint: fp,
      devOtpHint: env.showDevOtpHint ? otpCode : undefined,
    };
  }

  // Create active session
  const jti = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000);
  await client.query(
    `INSERT INTO user_sessions (user_id, device_id, token_jti, auth_method, mfa_verified, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [user.id, device.id, jti, authMethod, effectiveMfa, expiresAt]
  );

  await client.query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [user.id]);

  const token = jwt.sign(
    {
      sub: user.id,
      jti,
      employeeCode: user.employee_code,
    },
    env.jwtSecret,
    { expiresIn: '12h' }
  );

  await writeAuditLog(client, {
    actorUserId: user.id,
    actorRole: roles[0].role,
    action: 'LOGIN_SUCCESS',
    entityType: 'users',
    entityId: user.id,
    ipAddress: req.ip,
    userAgent: req.headers['user-agent'],
    payload: { authMethod, mfaVerified: effectiveMfa, deviceId: device.id },
  });

  return {
    status: 'AUTHENTICATED',
    token,
    user: {
      id: user.id,
      employeeCode: user.employee_code,
      fullName: user.full_name,
      fullNameHi: user.full_name_hi,
      email: user.email,
      phone: user.phone,
      preferredLanguage: user.preferred_language,
    },
    roles,
    activeRole: roles[0].role,
    deviceId: device.id,
  };
}

// 1. Request Local Login OTP
router.post(
  '/otp/request',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      identifier: z.string().min(2),
    });
    const { identifier } = schema.parse(req.body);

    const userRes = await query(
      `SELECT * FROM users
       WHERE (LOWER(email) = LOWER($1) OR LOWER(employee_code) = LOWER($1) OR phone = $1)
         AND is_active = true
       LIMIT 1`,
      [identifier.trim()]
    );
    const user = userRes.rows[0];
    if (!user) {
      throw new AppError(404, 'No active user found for this email or employee ID', 'USER_NOT_FOUND');
    }

    const result = await withTransaction(async (client) => {
      const { settings } = await getActiveSettings(client);
      const otpCode = generateOtp(6);
      const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1000);
      const ch = await client.query(
        `INSERT INTO otp_challenges (user_id, identifier, purpose, otp_hash, demo_code, expires_at)
         VALUES ($1, $2, 'LOGIN', $3, $4, $5)
         RETURNING id, expires_at`,
        [user.id, identifier.trim(), hashOtp(otpCode), otpCode, expiresAt]
      );
      await createNotification(client, {
        userId: user.id,
        eventType: 'OTP',
        title: 'Portal Login OTP',
        titleHi: 'पोर्टल लॉगिन ओटीपी',
        message: `Your one-time login code is ${otpCode} (valid ${settings.otpExpiryMinutes} mins).`,
        messageHi: `आपका एकबारगी लॉगिन कोड ${otpCode} है।`,
        severity: 'URGENT',
        entityType: 'otp_challenges',
        entityId: ch.rows[0].id,
        forceImmediate: true,
      });
      await writeAuditLog(client, {
        actorUserId: user.id,
        action: 'OTP_ISSUED',
        entityType: 'otp_challenges',
        entityId: ch.rows[0].id,
        ipAddress: req.ip,
        payload: { purpose: 'LOGIN', identifier },
      });
      return {
        challengeId: ch.rows[0].id,
        expiresAt: ch.rows[0].expires_at,
        maskedDestination: user.email,
        devOtpHint: env.showDevOtpHint ? otpCode : undefined,
      };
    });

    res.json(result);
  })
);

// 2. Verify Local Login OTP
router.post(
  '/otp/verify',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      challengeId: z.string().uuid(),
      otp: z.string().min(4).max(10),
      deviceFingerprint: z.string().optional(),
      deviceName: z.string().optional(),
      platform: z.string().optional(),
      deviceBindOtp: z.string().optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const chRes = await client.query(
        'SELECT * FROM otp_challenges WHERE id = $1 AND purpose = \'LOGIN\'',
        [body.challengeId]
      );
      const ch = chRes.rows[0];
      if (!ch || ch.consumed_at || new Date(ch.expires_at) <= new Date()) {
        throw new AppError(400, 'OTP challenge expired or already used', 'INVALID_OTP');
      }
      if (ch.attempts >= 5) {
        throw new AppError(429, 'Maximum OTP verification attempts exceeded', 'OTP_LOCKED');
      }
      if (ch.otp_hash !== hashOtp(body.otp)) {
        await client.query('UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = $1', [ch.id]);
        throw new AppError(400, 'Incorrect OTP code', 'INVALID_OTP');
      }
      await client.query('UPDATE otp_challenges SET consumed_at = NOW() WHERE id = $1', [ch.id]);

      const userRes = await client.query('SELECT * FROM users WHERE id = $1 AND is_active = true', [
        ch.user_id,
      ]);
      const user = userRes.rows[0];
      if (!user) throw new AppError(403, 'User is inactive', 'USER_DISABLED');

      return issueSessionAndResponse(client, {
        user,
        deviceFingerprint: body.deviceFingerprint,
        deviceName: body.deviceName,
        platform: body.platform,
        authMethod: 'OTP_LOCAL',
        mfaVerified: true, // OTP login verified channel; device check still applies
        req,
        deviceBindOtp: body.deviceBindOtp,
      });
    });

    res.json(out);
  })
);

// 3. Verify MFA / Device-Bind Challenge
router.post(
  '/mfa/verify',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      challengeId: z.string().uuid(),
      otp: z.string().min(4).max(10),
      deviceFingerprint: z.string().optional(),
      deviceName: z.string().optional(),
      platform: z.string().optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const chRes = await client.query('SELECT * FROM otp_challenges WHERE id = $1', [body.challengeId]);
      const ch = chRes.rows[0];
      if (
        !ch ||
        !['MFA', 'DEVICE_BIND'].includes(ch.purpose) ||
        ch.consumed_at ||
        new Date(ch.expires_at) <= new Date()
      ) {
        throw new AppError(400, 'Challenge expired or invalid', 'INVALID_OTP');
      }
      if (ch.otp_hash !== hashOtp(body.otp)) {
        await client.query('UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = $1', [ch.id]);
        throw new AppError(400, 'Incorrect verification code', 'INVALID_OTP');
      }
      await client.query('UPDATE otp_challenges SET consumed_at = NOW() WHERE id = $1', [ch.id]);

      if (ch.purpose === 'DEVICE_BIND' && ch.target_ref_id) {
        await client.query(
          'UPDATE user_devices SET is_trusted = true, verified_at = NOW() WHERE id = $1',
          [ch.target_ref_id]
        );
      }

      const userRes = await client.query('SELECT * FROM users WHERE id = $1 AND is_active = true', [
        ch.user_id,
      ]);
      const user = userRes.rows[0];
      if (!user) throw new AppError(403, 'User inactive', 'USER_DISABLED');

      return issueSessionAndResponse(client, {
        user,
        deviceFingerprint: body.deviceFingerprint,
        deviceName: body.deviceName,
        platform: body.platform,
        authMethod: 'SSO_OIDC',
        mfaVerified: true,
        req,
      });
    });

    res.json(out);
  })
);

// 4. Bank SSO (OIDC / SAML) Initiation & Callback + Demo SSO Sign-in
router.get('/sso/config', (_req, res) => {
  res.json({
    oidc: {
      issuer: env.ssoOidcIssuer,
      authorizationEndpoint: `${env.ssoOidcIssuer}/authorize`,
      callbackPath: '/api/auth/sso/oidc/callback',
    },
    saml: {
      entityId: env.ssoSamlEntityId,
      acsPath: '/api/auth/sso/saml/acs',
    },
  });
});

router.post(
  '/sso/login',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      protocol: z.enum(['SSO_OIDC', 'SSO_SAML', 'PASSWORD_DEMO']).default('SSO_OIDC'),
      identifier: z.string().min(2),
      password: z.string().optional(),
      skipMfaForDemo: z.boolean().optional(),
      deviceFingerprint: z.string().optional(),
      deviceName: z.string().optional(),
      platform: z.string().optional(),
      deviceBindOtp: z.string().optional(),
    });
    const body = schema.parse(req.body);

    const userRes = await query(
      `SELECT * FROM users
       WHERE (LOWER(email) = LOWER($1) OR LOWER(employee_code) = LOWER($1) OR sso_subject = $1)
         AND is_active = true
       LIMIT 1`,
      [body.identifier.trim()]
    );
    const user = userRes.rows[0];
    if (!user) {
      throw new AppError(401, 'SSO identity not mapped to an active portal user', 'SSO_USER_NOT_FOUND');
    }

    if (body.protocol === 'PASSWORD_DEMO' && user.password_hash) {
      const ok = await bcrypt.compare(body.password || '', user.password_hash);
      if (!ok) throw new AppError(401, 'Invalid credentials', 'INVALID_CREDENTIALS');
    }

    const out = await withTransaction(async (client) => {
      return issueSessionAndResponse(client, {
        user,
        deviceFingerprint: body.deviceFingerprint,
        deviceName: body.deviceName,
        platform: body.platform,
        authMethod: body.protocol,
        mfaVerified: body.skipMfaForDemo === true && env.allowDemoAuth,
        req,
        deviceBindOtp: body.deviceBindOtp,
      });
    });

    res.json(out);
  })
);

// Standard SAML ACS endpoint & OIDC callback endpoint
router.post(
  '/sso/saml/acs',
  asyncHandler(async (req, res) => {
    const nameId = req.body?.NameID || req.body?.email || req.body?.employeeCode;
    if (!nameId) throw new AppError(400, 'Missing SAML NameID assertion attribute', 'INVALID_SAML');
    const userRes = await query(
      'SELECT * FROM users WHERE (LOWER(email) = LOWER($1) OR sso_subject = $1) AND is_active = true',
      [String(nameId).trim()]
    );
    if (!userRes.rows[0]) throw new AppError(401, 'Unknown SAML subject', 'SSO_USER_NOT_FOUND');
    const out = await withTransaction((client) =>
      issueSessionAndResponse(client, {
        user: userRes.rows[0],
        deviceFingerprint: req.body.deviceFingerprint,
        deviceName: 'Bank SAML SSO Browser',
        platform: 'WEB',
        authMethod: 'SSO_SAML',
        mfaVerified: true,
        req,
      })
    );
    res.json(out);
  })
);

router.post(
  '/sso/oidc/callback',
  asyncHandler(async (req, res) => {
    const sub = req.body?.sub || req.body?.email;
    if (!sub) throw new AppError(400, 'Missing OIDC subject claim', 'INVALID_OIDC');
    const userRes = await query(
      'SELECT * FROM users WHERE (LOWER(email) = LOWER($1) OR sso_subject = $1) AND is_active = true',
      [String(sub).trim()]
    );
    if (!userRes.rows[0]) throw new AppError(401, 'Unknown OIDC subject', 'SSO_USER_NOT_FOUND');
    const out = await withTransaction((client) =>
      issueSessionAndResponse(client, {
        user: userRes.rows[0],
        deviceFingerprint: req.body.deviceFingerprint,
        deviceName: 'Bank OIDC SSO Browser',
        platform: 'WEB',
        authMethod: 'SSO_OIDC',
        mfaVerified: true,
        req,
      })
    );
    res.json(out);
  })
);

function compareSemver(a, b) {
  const pa = String(a || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i += 1) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

// 5. Current authenticated user profile, roles & devices
router.get(
  '/me',
  requireAuth,
  asyncHandler(async (req, res) => {
    const devicesRes = await query(
      'SELECT id, device_fingerprint, device_name, platform, is_trusted, is_revoked, verified_at, last_seen_at FROM user_devices WHERE user_id = $1 ORDER BY last_seen_at DESC',
      [req.auth.user.id]
    );
    const prefRes = await query(
      'SELECT preferred_language, daily_digest, quiet_hours_start, quiet_hours_end FROM users WHERE id = $1',
      [req.auth.user.id]
    );
    const clientPlatform = String(req.headers['x-app-platform'] || '').toLowerCase();
    const clientVersion = req.headers['x-app-version'] ? String(req.headers['x-app-version']) : null;
    const updateRequired =
      clientPlatform === 'android' && clientVersion
        ? compareSemver(clientVersion, env.minMobileVersion) < 0
        : false;
    res.json({
      user: { ...req.auth.user, ...(prefRes.rows[0] || {}) },
      roles: req.auth.roles,
      activeRole: req.auth.activeRole,
      auditorBranchIds: req.auth.auditorBranchIds,
      devices: devicesRes.rows,
      appVersionPolicy: {
        platform: 'android',
        minVersion: env.minMobileVersion,
        latestVersion: env.latestMobileVersion,
        clientVersion,
        updateRequired,
      },
    });
  })
);

router.patch(
  '/preferences',
  requireAuth,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      preferredLanguage: z.enum(['en', 'hi']).optional(),
      dailyDigest: z.boolean().optional(),
      quietHoursStart: z.string().regex(/^\d{2}:\d{2}$/).optional(),
      quietHoursEnd: z.string().regex(/^\d{2}:\d{2}$/).optional(),
    });
    const body = schema.parse(req.body);
    const updated = await withTransaction(async (client) => {
      const r = await client.query(
        `UPDATE users SET
          preferred_language = COALESCE($2, preferred_language),
          daily_digest = COALESCE($3, daily_digest),
          quiet_hours_start = COALESCE($4, quiet_hours_start),
          quiet_hours_end = COALESCE($5, quiet_hours_end),
          updated_at = NOW()
        WHERE id = $1
        RETURNING id, preferred_language, daily_digest, quiet_hours_start, quiet_hours_end`,
        [
          req.auth.user.id,
          body.preferredLanguage ?? null,
          body.dailyDigest ?? null,
          body.quietHoursStart ?? null,
          body.quietHoursEnd ?? null,
        ]
      );
      await writeAuditLog(client, {
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'USER_PREFERENCES_UPDATED',
        entityType: 'users',
        entityId: req.auth.user.id,
        payload: body,
      });
      return r.rows[0];
    });
    res.json({ preferences: updated });
  })
);

// 6. Device management & revocation
router.get(
  '/devices',
  requireAuth,
  asyncHandler(async (req, res) => {
    const userId = req.auth.activeRole === 'SYSTEM_ADMIN' && req.query.userId
      ? req.query.userId
      : req.auth.user.id;
    const { rows } = await query(
      `SELECT d.*, u.employee_code, u.full_name
       FROM user_devices d
       JOIN users u ON u.id = d.user_id
       WHERE ($1::uuid IS NULL OR d.user_id = $1::uuid)
       ORDER BY d.last_seen_at DESC`,
      [req.auth.activeRole === 'SYSTEM_ADMIN' && !req.query.userId ? null : userId]
    );
    res.json({ devices: rows });
  })
);

router.post(
  '/devices/:deviceId/revoke',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { deviceId } = req.params;
    const out = await withTransaction(async (client) => {
      const devRes = await client.query('SELECT * FROM user_devices WHERE id = $1', [deviceId]);
      const dev = devRes.rows[0];
      if (!dev) throw new AppError(404, 'Device not found', 'NOT_FOUND');
      if (dev.user_id !== req.auth.user.id && req.auth.activeRole !== 'SYSTEM_ADMIN') {
        throw new AppError(403, 'Cannot revoke another user device', 'FORBIDDEN');
      }
      await client.query(
        'UPDATE user_devices SET is_revoked = true, is_trusted = false, revoked_at = NOW() WHERE id = $1',
        [deviceId]
      );
      await client.query(
        `UPDATE user_sessions
         SET is_revoked = true, revoked_reason = 'Device revoked'
         WHERE device_id = $1 AND is_revoked = false`,
        [deviceId]
      );
      await writeAuditLog(client, {
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'DEVICE_REVOKED',
        entityType: 'user_devices',
        entityId: deviceId,
        ipAddress: req.ip,
        payload: { targetUserId: dev.user_id },
      });
      return { revoked: true, deviceId };
    });
    res.json(out);
  })
);

// 7. Logout
router.post(
  '/logout',
  requireAuth,
  asyncHandler(async (req, res) => {
    await withTransaction(async (client) => {
      await client.query(
        "UPDATE user_sessions SET is_revoked = true, revoked_reason = 'User logged out' WHERE token_jti = $1",
        [req.auth.tokenJti]
      );
      await writeAuditLog(client, {
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'LOGOUT',
        entityType: 'user_sessions',
        entityId: req.auth.sessionId,
        ipAddress: req.ip,
      });
    });
    res.json({ success: true });
  })
);

export default router;
