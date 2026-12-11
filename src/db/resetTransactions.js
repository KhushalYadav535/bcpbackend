import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { env } from '../config/env.js';
import { migrationPool, pool } from './pool.js';

const TRANSACTION_TABLES = [
  'auditor_observation_clarifications',
  'auditor_observations',
  'auditor_visits',
  'evidence_blobs',
  'evidence_files',
  'resumable_uploads',
  'record_decisions',
  'record_drafts',
  'record_versions',
  'notification_deliveries',
  'notifications',
  'report_jobs',
  'exit_exports',
  'otp_challenges',
  'idempotency_keys',
  'audit_daily_anchors',
  'audit_logs',
];

async function clearDirectoryContents(dirPath) {
  try {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name.startsWith('.')) continue;
      await fs.rm(`${dirPath}/${entry.name}`, { recursive: true, force: true });
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
}

/**
 * Deletes all transactional/activity data across all tenants while preserving:
 * - tenants, regions, branches, auditor_assignments
 * - users, user_roles, user_devices, user_sessions
 * - parameters, parameter_versions, system_settings_versions, report_schedules
 * Resets compliance_records back to NOT_CAPTURED (0% baseline, ready for fresh capture).
 */
export async function resetTransactionData() {
  const client = await migrationPool.connect();
  let resetRecordsCount = 0;

  try {
    await client.query('BEGIN');

    await client.query("SELECT set_config('bcp.in_transition', 'true', true)");
    const updRes = await client.query(`
      UPDATE compliance_records
      SET lifecycle_status = 'NOT_CAPTURED',
          latest_version_number = 0,
          latest_version_id = NULL,
          last_accepted_version_id = NULL,
          due_for_refresh = false,
          refresh_due_date = NULL,
          last_accepted_at = NULL,
          last_submitted_at = NULL,
          last_reminder_stage = NULL,
          return_count_90d = 0,
          repeat_return_alerted = false,
          ro_sla_breached = false,
          version_lock = 1,
          updated_at = NOW()
    `);
    resetRecordsCount = updRes.rowCount || 0;
    await client.query("SELECT set_config('bcp.in_transition', 'false', true)");

    // TRUNCATE bypasses row-level append-only triggers cleanly as migration owner
    // while explicitly avoiding master/config tables (no CASCADE needed).
    const tableList = TRANSACTION_TABLES.map((t) => `"${t}"`).join(', ');
    await client.query(`TRUNCATE TABLE ${tableList} RESTART IDENTITY`);

    await client.query('UPDATE report_schedules SET last_run_at = NULL');

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  // Clear local evidence/quarantine/report/chunk/export blobs (preserve env.sampleDir)
  await Promise.all([
    clearDirectoryContents(env.uploadDir),
    clearDirectoryContents(env.quarantineDir),
    clearDirectoryContents(env.reportDir),
    clearDirectoryContents(env.chunkDir),
    clearDirectoryContents(env.exportDir),
  ]);

  const verifyRes = await migrationPool.query(`
    SELECT
      (SELECT COUNT(*)::int FROM tenants) AS tenants,
      (SELECT COUNT(*)::int FROM regions) AS regions,
      (SELECT COUNT(*)::int FROM branches) AS branches,
      (SELECT COUNT(*)::int FROM users) AS users,
      (SELECT COUNT(*)::int FROM parameters) AS parameters,
      (SELECT COUNT(*)::int FROM parameter_versions) AS parameter_versions,
      (SELECT COUNT(*)::int FROM system_settings_versions) AS settings_versions,
      (SELECT COUNT(*)::int FROM auditor_assignments) AS auditor_assignments,
      (SELECT COUNT(*)::int FROM compliance_records WHERE lifecycle_status = 'NOT_CAPTURED') AS records_not_captured,
      (SELECT COUNT(*)::int FROM compliance_records WHERE lifecycle_status <> 'NOT_CAPTURED') AS records_non_zero,
      (SELECT COUNT(*)::int FROM record_versions) AS versions,
      (SELECT COUNT(*)::int FROM record_decisions) AS decisions,
      (SELECT COUNT(*)::int FROM evidence_files) AS evidence,
      (SELECT COUNT(*)::int FROM auditor_visits) AS visits,
      (SELECT COUNT(*)::int FROM auditor_observations) AS observations,
      (SELECT COUNT(*)::int FROM notifications) AS notifications,
      (SELECT COUNT(*)::int FROM report_jobs) AS reports,
      (SELECT COUNT(*)::int FROM exit_exports) AS exit_exports,
      (SELECT COUNT(*)::int FROM audit_logs) AS audit_logs
  `);

  return {
    resetRecordsCount,
    summary: verifyRes.rows[0],
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  resetTransactionData()
    .then(async (res) => {
      console.log('[reset:transactions] All transaction data cleared; master/config preserved.');
      console.table([res.summary]);
      await pool.end();
      await migrationPool.end();
    })
    .catch(async (err) => {
      console.error('[reset:transactions] Failed:', err);
      await pool.end().catch(() => {});
      await migrationPool.end().catch(() => {});
      process.exit(1);
    });
}
