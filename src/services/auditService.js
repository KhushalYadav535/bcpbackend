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
    actorUserId = null,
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
  await client.query('SELECT pg_advisory_xact_lock(918273645)');

  const tipRes = await client.query(
    'SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1'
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
      event_uuid, actor_user_id, actor_role, action, entity_type, entity_id,
      branch_id, region_id, ip_address, user_agent, payload, prev_hash, entry_hash, created_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
    RETURNING *`,
    [
      eventUuid,
      actorUserId,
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

export async function verifyAuditChain() {
  const { rows } = await query(
    'SELECT * FROM audit_logs ORDER BY id ASC'
  );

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

  const anchorsRes = await query(
    'SELECT * FROM audit_daily_anchors ORDER BY anchor_date DESC LIMIT 30'
  );

  return {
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

export async function createOrUpdateDailyAnchor(dateStr) {
  const targetDate = dateStr || new Date().toISOString().slice(0, 10);
  const { rows } = await query(
    `SELECT id, entry_hash
     FROM audit_logs
     WHERE DATE(created_at AT TIME ZONE 'UTC') <= $1::date
     ORDER BY id DESC
     LIMIT 1`,
    [targetDate]
  );
  if (rows.length === 0) return null;

  const countRes = await query(
    `SELECT COUNT(*)::int AS cnt
     FROM audit_logs
     WHERE DATE(created_at AT TIME ZONE 'UTC') = $1::date`,
    [targetDate]
  );

  const anchorRes = await query(
    `INSERT INTO audit_daily_anchors (anchor_date, last_audit_id, last_entry_hash, entry_count, verified_at)
     VALUES ($1::date, $2, $3, $4, NOW())
     ON CONFLICT (anchor_date)
     DO UPDATE SET
       last_audit_id = EXCLUDED.last_audit_id,
       last_entry_hash = EXCLUDED.last_entry_hash,
       entry_count = EXCLUDED.entry_count,
       verified_at = NOW()
     RETURNING *`,
    [targetDate, rows[0].id, rows[0].entry_hash, countRes.rows[0].cnt]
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
