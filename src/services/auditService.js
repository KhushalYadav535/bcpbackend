import crypto from 'node:crypto';
import { query } from '../db/pool.js';
import { canonicalJson, sha256Hex } from '../utils/crypto.js';

const GENESIS_HASH = '0'.repeat(64);

function computeAuditEntryHash({
  prevHash,
  eventUuid,
  actorUserId,
  action,
  entityType,
  entityId,
  createdAtIso,
  payload,
}) {
  const material = [
    prevHash,
    eventUuid,
    actorUserId || 'SYSTEM',
    action,
    entityType,
    entityId || '',
    createdAtIso,
    canonicalJson(payload || {}),
  ].join('|');
  return sha256Hex(material);
}

/**
 * Writes an immutable hash-chained audit entry inside the caller's DB transaction.
 * Uses a transaction-scoped advisory lock to guarantee sequential chain links under concurrency.
 */
export async function writeAuditLog(
  client,
  {
    tenantId = undefined,
    actorUserId = null,
    actorSeatId = null,
    actorRole = null,
    action,
    entityType,
    entityId = null,
    branchId = null,
    regionId = null,
    ipAddress = null,
    userAgent = null,
    payload = {},
  }
) {
  // Resolve tenantId if omitted (note: explicit null means platform/Super-Admin scope)
  let resolvedTenantId = tenantId === undefined ? null : tenantId;
  if (tenantId === undefined) {
    if (branchId) {
      const bRes = await client.query('SELECT tenant_id FROM branches WHERE id = $1', [branchId]);
      resolvedTenantId = bRes.rows[0]?.tenant_id || null;
    } else if (regionId) {
      const rRes = await client.query('SELECT tenant_id FROM regions WHERE id = $1', [regionId]);
      resolvedTenantId = rRes.rows[0]?.tenant_id || null;
    } else if (actorUserId) {
      const uRes = await client.query('SELECT tenant_id FROM users WHERE id = $1', [actorUserId]);
      resolvedTenantId = uRes.rows[0]?.tenant_id || null;
    }
  }

  await client.query(
    "SELECT pg_advisory_xact_lock(918273, hashtext(COALESCE($1::text, 'PLATFORM')))",
    [resolvedTenantId]
  );

  const tipRes = resolvedTenantId
    ? await client.query(
        'SELECT entry_hash FROM audit_logs WHERE tenant_id = $1::uuid ORDER BY id DESC LIMIT 1',
        [resolvedTenantId]
      )
    : await client.query(
        'SELECT entry_hash FROM audit_logs WHERE tenant_id IS NULL ORDER BY id DESC LIMIT 1'
      );
  const prevHash = tipRes.rows[0]?.entry_hash || GENESIS_HASH;
  const eventUuid = crypto.randomUUID();
  const createdAt = new Date();
  const createdAtIso = createdAt.toISOString();

  const entryHash = computeAuditEntryHash({
    prevHash,
    eventUuid,
    actorUserId,
    action,
    entityType,
    entityId: entityId ? String(entityId) : null,
    createdAtIso,
    payload,
  });

  const insertRes = await client.query(
    `INSERT INTO audit_logs (
      tenant_id, event_uuid, actor_user_id, actor_seat_id, actor_role, action, entity_type, entity_id,
      branch_id, region_id, ip_address, user_agent, payload, prev_hash, entry_hash, created_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
    RETURNING *`,
    [
      resolvedTenantId,
      eventUuid,
      actorUserId,
      actorSeatId || null,
      actorRole,
      action,
      entityType,
      entityId ? String(entityId) : null,
      branchId,
      regionId,
      ipAddress,
      userAgent,
      JSON.stringify(payload || {}),
      prevHash,
      entryHash,
      createdAtIso,
    ]
  );

  return insertRes.rows[0];
}

export async function verifyAuditChain(tenantId = null) {
  const { rows } = tenantId
    ? await query('SELECT * FROM audit_logs WHERE tenant_id = $1::uuid ORDER BY id ASC', [tenantId])
    : await query('SELECT * FROM audit_logs WHERE tenant_id IS NULL ORDER BY id ASC');

  let expectedPrev = GENESIS_HASH;
  let brokenAtId = null;
  let reason = null;

  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      brokenAtId = row.id;
      reason = `prev_hash mismatch at log id ${row.id}`;
      break;
    }
    const recomputed = computeAuditEntryHash({
      prevHash: row.prev_hash,
      eventUuid: row.event_uuid,
      actorUserId: row.actor_user_id,
      action: row.action,
      entityType: row.entity_type,
      entityId: row.entity_id,
      createdAtIso: new Date(row.created_at).toISOString(),
      payload: row.payload || {},
    });
    if (recomputed !== row.entry_hash) {
      brokenAtId = row.id;
      reason = `entry_hash tampered at log id ${row.id}`;
      break;
    }
    expectedPrev = row.entry_hash;
  }

  const anchorsRes = tenantId
    ? await query(
        'SELECT * FROM audit_daily_anchors WHERE tenant_id = $1::uuid ORDER BY anchor_date DESC LIMIT 30',
        [tenantId]
      )
    : await query(
        'SELECT * FROM audit_daily_anchors WHERE tenant_id IS NULL ORDER BY anchor_date DESC LIMIT 30'
      );

  return {
    tenantId,
    valid: brokenAtId === null,
    totalEntries: rows.length,
    brokenAtId,
    reason,
    firstHash: rows[0]?.entry_hash || null,
    lastHash: rows[rows.length - 1]?.entry_hash || null,
    verifiedAt: new Date().toISOString(),
    anchors: anchorsRes.rows,
  };
}

export async function createOrUpdateDailyAnchor(dateStr, tenantId = null) {
  const targetDate = dateStr || new Date().toISOString().slice(0, 10);
  const { rows } = tenantId
    ? await query(
        `SELECT id, entry_hash
         FROM audit_logs
         WHERE tenant_id = $2::uuid
           AND DATE(created_at AT TIME ZONE 'UTC') <= $1::date
         ORDER BY id DESC
         LIMIT 1`,
        [targetDate, tenantId]
      )
    : await query(
        `SELECT id, entry_hash
         FROM audit_logs
         WHERE tenant_id IS NULL
           AND DATE(created_at AT TIME ZONE 'UTC') <= $1::date
         ORDER BY id DESC
         LIMIT 1`,
        [targetDate]
      );
  if (rows.length === 0) return null;

  const countRes = tenantId
    ? await query(
        `SELECT COUNT(*)::int AS cnt
         FROM audit_logs
         WHERE tenant_id = $2::uuid
           AND DATE(created_at AT TIME ZONE 'UTC') = $1::date`,
        [targetDate, tenantId]
      )
    : await query(
        `SELECT COUNT(*)::int AS cnt
         FROM audit_logs
         WHERE tenant_id IS NULL
           AND DATE(created_at AT TIME ZONE 'UTC') = $1::date`,
        [targetDate]
      );

  const conflictClause = tenantId
    ? 'ON CONFLICT (tenant_id, anchor_date) WHERE tenant_id IS NOT NULL'
    : 'ON CONFLICT (anchor_date) WHERE tenant_id IS NULL';

  const anchorRes = await query(
    `INSERT INTO audit_daily_anchors (tenant_id, anchor_date, last_audit_id, last_entry_hash, entry_count, verified_at)
     VALUES ($1::uuid, $2::date, $3, $4, $5, NOW())
     ${conflictClause}
     DO UPDATE SET
       last_audit_id = EXCLUDED.last_audit_id,
       last_entry_hash = EXCLUDED.last_entry_hash,
       entry_count = EXCLUDED.entry_count,
       verified_at = NOW()
     RETURNING *`,
    [tenantId, targetDate, rows[0].id, rows[0].entry_hash, countRes.rows[0].cnt]
  );
  return anchorRes.rows[0];
}

export function formatSyslogRFC5424(logRow) {
  const ts = new Date(logRow.created_at).toISOString();
  const appName = 'bcp-portal';
  const msgId = logRow.action || 'AUDIT';
  const structured = `[bcp@49152 id="${logRow.id}" actor="${logRow.actor_user_id || 'SYSTEM'}" role="${logRow.actor_role || 'NONE'}" entity="${logRow.entity_type}:${logRow.entity_id || ''}" hash="${logRow.entry_hash}"]`;
  return `<134>1 ${ts} branch-compliance-portal ${appName} - ${msgId} ${structured} ${JSON.stringify(logRow.payload || {})}`;
}
