import nodemailer from 'nodemailer';
import { query } from '../db/pool.js';
import { env } from '../config/env.js';

let mailTransporter = null;
if (env.smtpHost) {
  mailTransporter = nodemailer.createTransport({
    host: env.smtpHost,
    port: env.smtpPort,
    secure: env.smtpPort === 465,
    auth: env.smtpUser ? { user: env.smtpUser, pass: env.smtpPass } : undefined,
  });
}

function isWithinQuietHours(startStr, endStr, now = new Date()) {
  if (!startStr || !endStr) return false;
  const [sh, sm] = startStr.split(':').map(Number);
  const [eh, em] = endStr.split(':').map(Number);
  if ([sh, sm, eh, em].some(Number.isNaN)) return false;

  const mins = now.getHours() * 60 + now.getMinutes();
  const start = sh * 60 + sm;
  const end = eh * 60 + em;
  if (start <= end) {
    return mins >= start && mins < end;
  }
  return mins >= start || mins < end;
}

const URGENT_EVENT_TYPES = new Set([
  'RETURNED',
  'REFRESH_DUE',
  'REFRESH_REMINDER',
  'OVERDUE',
  'SERIOUS_OBSERVATION',
  'OTP',
  'RETURN_3X_90D',
  'RO_SLA_BREACH',
  'STORAGE_80_PERCENT',
  'OBSERVATION_ESCALATED',
]);

/**
 * Creates an in-app notification and queues/dispatches SMS & Email according to
 * urgency, daily digest preference, and quiet hours.
 */
export async function createNotification(
  client,
  {
    userId,
    tenantId = undefined,
    eventType,
    title,
    titleHi = '',
    message,
    messageHi = '',
    severity = 'INFO',
    entityType = null,
    entityId = null,
    forceImmediate = false,
  }
) {
  const exec = client ? client.query.bind(client) : query;

  const userRes = await exec(
    'SELECT tenant_id, email, phone, daily_digest, quiet_hours_start, quiet_hours_end FROM users WHERE id = $1',
    [userId]
  );
  const user = userRes.rows[0];
  if (!user) return null;

  const resolvedTenantId = tenantId !== undefined ? tenantId : (user.tenant_id || null);

  const notifRes = await exec(
    `INSERT INTO notifications (
      tenant_id, user_id, event_type, title, title_hi, message, message_hi, severity, entity_type, entity_id
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
    RETURNING *`,
    [resolvedTenantId, userId, eventType, title, titleHi, message, messageHi, severity, entityType, entityId]
  );
  const notification = notifRes.rows[0];

  // Always record IN_APP delivery
  await exec(
    `INSERT INTO notification_deliveries (notification_id, user_id, channel, recipient, status, sent_at)
     VALUES ($1, $2, 'IN_APP', $3, 'SENT', NOW())`,
    [notification.id, userId, user.email]
  );

  const isUrgent =
    forceImmediate ||
    severity === 'URGENT' ||
    severity === 'CRITICAL' ||
    URGENT_EVENT_TYPES.has(eventType);

  if (!isUrgent && !user.daily_digest) {
    return notification;
  }

  const inQuietHours =
    !forceImmediate &&
    severity !== 'CRITICAL' &&
    isWithinQuietHours(user.quiet_hours_start, user.quiet_hours_end);

  if (user.daily_digest && !isUrgent) {
    await exec(
      `INSERT INTO notification_deliveries (notification_id, user_id, channel, recipient, status, provider_response)
       VALUES ($1, $2, 'DIGEST', $3, 'QUEUED', 'Queued for daily digest batch')`,
      [notification.id, userId, user.email]
    );
    return notification;
  }

  if (isUrgent) {
    // Email channel
    if (user.email) {
      let emailStatus = inQuietHours ? 'DEFERRED_QUIET_HOURS' : 'SENT';
      let providerResponse = inQuietHours
        ? 'Deferred until quiet hours end'
        : 'Simulated SMTP delivery recorded (configure SMTP_HOST for live relay)';

      if (!inQuietHours && mailTransporter) {
        try {
          const info = await mailTransporter.sendMail({
            from: env.smtpFrom,
            to: user.email,
            subject: `[BCP Alert] ${title}`,
            text: message,
          });
          providerResponse = `SMTP messageId=${info.messageId}`;
        } catch (err) {
          emailStatus = 'FAILED';
          providerResponse = err.message;
        }
      }

      await exec(
        `INSERT INTO notification_deliveries (
          notification_id, user_id, channel, recipient, status, provider_response, sent_at
        ) VALUES ($1,$2,'EMAIL',$3,$4,$5,$6)`,
        [
          notification.id,
          userId,
          user.email,
          emailStatus,
          providerResponse,
          emailStatus === 'SENT' ? new Date().toISOString() : null,
        ]
      );
    }

    // SMS channel
    if (user.phone) {
      const smsStatus = inQuietHours ? 'DEFERRED_QUIET_HOURS' : 'SENT';
      const smsResp = inQuietHours
        ? 'Deferred until quiet hours end'
        : 'Simulated SMS gateway dispatch recorded (configure SMS_WEBHOOK_URL for live gateway)';

      await exec(
        `INSERT INTO notification_deliveries (
          notification_id, user_id, channel, recipient, status, provider_response, sent_at
        ) VALUES ($1,$2,'SMS',$3,$4,$5,$6)`,
        [
          notification.id,
          userId,
          user.phone,
          smsStatus,
          smsResp,
          smsStatus === 'SENT' ? new Date().toISOString() : null,
        ]
      );
    }
  }

  return notification;
}

export async function notifyRoleUsers(
  client,
  {
    tenantId = undefined,
    roles,
    regionId = null,
    branchId = null,
    excludeUserId = null,
    eventType,
    title,
    titleHi = '',
    message,
    messageHi = '',
    severity = 'INFO',
    entityType = null,
    entityId = null,
  }
) {
  const exec = client ? client.query.bind(client) : query;

  let resolvedTenantId = tenantId;
  if (!resolvedTenantId && branchId) {
    const bRes = await exec('SELECT tenant_id FROM branches WHERE id = $1', [branchId]);
    resolvedTenantId = bRes.rows[0]?.tenant_id;
  } else if (!resolvedTenantId && regionId) {
    const rRes = await exec('SELECT tenant_id FROM regions WHERE id = $1', [regionId]);
    resolvedTenantId = rRes.rows[0]?.tenant_id;
  }
  if (!resolvedTenantId) return;

  const res = await exec(
    `SELECT DISTINCT u.id
     FROM users u
     JOIN user_roles ur ON ur.user_id = u.id
     WHERE u.is_active = true
       AND u.tenant_id = $4::uuid
       AND ur.is_active = true
       AND ur.valid_from <= CURRENT_DATE
       AND (ur.valid_to IS NULL OR ur.valid_to >= CURRENT_DATE)
       AND ur.role = ANY($1::text[])
       AND (
         ur.scope_type = 'BANK'
         OR (ur.scope_type = 'REGION' AND ($2::uuid IS NULL OR ur.scope_region_id = $2::uuid))
         OR (ur.scope_type = 'BRANCH' AND ($3::uuid IS NULL OR ur.scope_branch_id = $3::uuid))
       )`,
    [roles, regionId, branchId, resolvedTenantId]
  );

  for (const row of res.rows) {
    if (excludeUserId && row.id === excludeUserId) continue;
    await createNotification(client, {
      userId: row.id,
      tenantId: resolvedTenantId,
      eventType,
      title,
      titleHi,
      message,
      messageHi,
      severity,
      entityType,
      entityId,
    });
  }
}
