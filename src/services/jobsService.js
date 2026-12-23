import { query, runWithDbScope, withTransaction } from '../db/pool.js';
import { getActiveSettings } from './settingsService.js';
import { notifyRoleUsers } from './notificationService.js';
import { writeAuditLog, createOrUpdateDailyAnchor } from './auditService.js';
import { processReportJob } from './reportService.js';

/**
 * Runs periodic compliance housekeeping:
 * 1. Refresh due reminders (7 days before, on due date, weekly after)
 * 2. RO SLA breach monitoring
 * 3. Auditor observation escalation
 * 4. Storage lifecycle tier transitions (HOT -> INFREQUENT after 2y -> ARCHIVE after 5y)
 * 5. Queued report generation & due scheduled reports
 * 6. Daily audit hash anchor
 */
export async function runComplianceHousekeeping(targetTenantId = null) {
  const summary = {
    refreshRemindersSent: 0,
    roSlaBreachesFlagged: 0,
    observationsEscalated: 0,
    evidenceTieredInfrequent: 0,
    evidenceTieredArchive: 0,
    reportsProcessed: 0,
    scheduledReportsQueued: 0,
  };

  const tenantsRes = targetTenantId
    ? await query("SELECT id FROM tenants WHERE id = $1::uuid AND status = 'ACTIVE'", [targetTenantId])
    : await query("SELECT id FROM tenants WHERE status = 'ACTIVE'");

  for (const { id: tenantId } of tenantsRes.rows) {
    await runWithDbScope(
      { tenantId, scopeType: 'BANK', regionId: '', branchIds: '', isPlatformAdmin: 'false' },
      async () => {
        await withTransaction(async (client) => {
          const { settings } = await getActiveSettings(client, tenantId);

          // 1. Due for refresh & automatic reminders (skip 100%-ONE_TIME parameters per PD-38)
          const refreshRes = await client.query(
            `SELECT cr.*, b.region_id, b.code AS branch_code, p.code AS parameter_code,
                    (cr.refresh_due_date - CURRENT_DATE)::int AS days_remaining
             FROM compliance_records cr
             JOIN branches b ON b.id = cr.branch_id
             JOIN parameters p ON p.id = cr.parameter_id
             JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
             WHERE cr.tenant_id = $1::uuid
               AND cr.refresh_due_date IS NOT NULL
               AND cr.lifecycle_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION')
               AND EXISTS (
                 SELECT 1 FROM jsonb_array_elements(pv.fields_schema) f
                 WHERE COALESCE(f->>'captureMode', 'RECURRING') <> 'ONE_TIME'
               )`,
            [tenantId]
          );

      for (const rec of refreshRes.rows) {
        const daysLeft = rec.days_remaining;
        let stage = null;
        if (daysLeft === 7) stage = 'T_MINUS_7';
        else if (daysLeft === 0) stage = 'ON_DUE_DATE';
        else if (daysLeft < 0 && Math.abs(daysLeft) % 7 === 0) stage = `OVERDUE_W${Math.abs(daysLeft) / 7}`;

        if (daysLeft <= 0 && !rec.due_for_refresh) {
          await client.query(
            'UPDATE compliance_records SET due_for_refresh = true, updated_at = NOW() WHERE id = $1',
            [rec.id]
          );
        }

        if (stage && rec.last_reminder_stage !== stage) {
          await client.query(
            'UPDATE compliance_records SET last_reminder_stage = $2 WHERE id = $1',
            [rec.id, stage]
          );
          await notifyRoleUsers(client, {
            tenantId,
            roles: ['BRANCH_USER'],
            branchId: rec.branch_id,
            eventType: daysLeft <= 0 ? 'REFRESH_DUE' : 'REFRESH_REMINDER',
            title: `Refresh Reminder (${rec.record_code})`,
            titleHi: `नवीनीकरण अनुस्मारक (${rec.record_code})`,
            message:
              daysLeft > 0
                ? `Record ${rec.record_code} is due for refresh in ${daysLeft} days (${rec.refresh_due_date}).`
                : `Record ${rec.record_code} is due/overdue for refresh by ${Math.abs(daysLeft)} days.`,
            messageHi: `रिकॉर्ड ${rec.record_code} नवीनीकरण के लिए देय है।`,
            severity: daysLeft <= 0 ? 'URGENT' : 'WARNING',
            entityType: 'compliance_records',
            entityId: rec.id,
          });
          if (daysLeft <= 0) {
            await notifyRoleUsers(client, {
              tenantId,
              roles: ['RO_CHECKER', 'HO_SUPERVISOR'],
              regionId: rec.region_id,
              eventType: 'REFRESH_DUE',
              title: `Branch Refresh Due (${rec.record_code})`,
              titleHi: `शाखा नवीनीकरण देय (${rec.record_code})`,
              message: `Branch record ${rec.record_code} reached refresh due date and requires updated branch submission.`,
              messageHi: `शाखा रिकॉर्ड ${rec.record_code} की नवीनीकरण तिथि आ गई है।`,
              severity: 'URGENT',
              entityType: 'compliance_records',
              entityId: rec.id,
            });
          }
          summary.refreshRemindersSent += 1;
        }
      }

      // 2. RO SLA breach monitoring
      const slaDays = settings.roSlaDays || 3;
      const slaRes = await client.query(
        `SELECT cr.*, b.region_id
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         WHERE cr.tenant_id = $2::uuid
           AND cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')
           AND cr.ro_sla_breached = false
           AND cr.last_submitted_at IS NOT NULL
           AND cr.last_submitted_at < NOW() - ($1 || ' days')::interval`,
        [slaDays, tenantId]
      );
      for (const rec of slaRes.rows) {
        await client.query(
          'UPDATE compliance_records SET ro_sla_breached = true, updated_at = NOW() WHERE id = $1',
          [rec.id]
        );
        await notifyRoleUsers(client, {
          tenantId,
          roles: ['RO_CHECKER', 'HO_SUPERVISOR'],
          regionId: rec.region_id,
          eventType: 'RO_SLA_BREACH',
          title: `RO SLA Breached: ${rec.record_code}`,
          titleHi: `RO SLA उल्लंघन: ${rec.record_code}`,
          message: `Record ${rec.record_code} has been pending RO verification beyond ${slaDays} SLA days.`,
          messageHi: `रिकॉर्ड ${rec.record_code} ${slaDays} SLA दिनों से अधिक समय से लंबित है।`,
          severity: 'URGENT',
          entityType: 'compliance_records',
          entityId: rec.id,
        });
        await writeAuditLog(client, {
          tenantId,
          action: 'RO_SLA_BREACHED',
          entityType: 'compliance_records',
          entityId: rec.id,
          branchId: rec.branch_id,
          regionId: rec.region_id,
          payload: { slaDays },
        });
        summary.roSlaBreachesFlagged += 1;
      }

      // 3. Auditor observation escalation
      const obsDays = settings.obsEscalationDays || 7;
      const obsRes = await client.query(
        `SELECT ao.*, b.region_id, b.code AS branch_code
         FROM auditor_observations ao
         JOIN branches b ON b.id = ao.branch_id
         WHERE ao.tenant_id = $2::uuid
           AND ao.ho_decision = 'PENDING'
           AND ao.escalated_at IS NULL
           AND ao.created_at < NOW() - ($1 || ' days')::interval`,
        [obsDays, tenantId]
      );
      for (const obs of obsRes.rows) {
        await client.query(
          'UPDATE auditor_observations SET escalated_at = NOW() WHERE id = $1',
          [obs.id]
        );
        await notifyRoleUsers(client, {
          tenantId,
          roles: ['HO_SUPERVISOR'],
          eventType: 'OBSERVATION_ESCALATED',
          title: `Auditor Observation Escalated: ${obs.branch_code}`,
          titleHi: `ऑडिटर अवलोकन एस्केलेट: ${obs.branch_code}`,
          message: `Observation "${obs.title}" remained undecided beyond ${obsDays} days.`,
          messageHi: `अवलोकन "${obs.title}" ${obsDays} दिनों से अनिर्णीत है।`,
          severity: 'CRITICAL',
          entityType: 'auditor_observations',
          entityId: obs.id,
        });
        await writeAuditLog(client, {
          tenantId,
          action: 'OBSERVATION_ESCALATED',
          entityType: 'auditor_observations',
          entityId: obs.id,
          branchId: obs.branch_id,
          regionId: obs.region_id,
          payload: { obsDays, severity: obs.severity },
        });
        summary.observationsEscalated += 1;
      }

      // 4. Storage Lifecycle Tiering (HOT -> INFREQUENT > 2y -> ARCHIVE > 5y)
      const infRes = await client.query(
        `UPDATE evidence_files
         SET storage_tier = 'INFREQUENT'
         WHERE tenant_id = $1::uuid
           AND storage_tier = 'HOT'
           AND evidence_status = 'VERIFIED'
           AND created_at < NOW() - INTERVAL '2 years'
         RETURNING id`,
        [tenantId]
      );
      summary.evidenceTieredInfrequent += infRes.rows.length;

      const archRes = await client.query(
        `UPDATE evidence_files
         SET storage_tier = 'ARCHIVE', archived_at = NOW()
         WHERE tenant_id = $1::uuid
           AND storage_tier IN ('HOT', 'INFREQUENT')
           AND evidence_status = 'VERIFIED'
           AND created_at < NOW() - INTERVAL '5 years'
         RETURNING id`,
        [tenantId]
      );
      summary.evidenceTieredArchive += archRes.rows.length;

      // 5. Due scheduled reports
      const schedRes = await client.query(
        `SELECT * FROM report_schedules
         WHERE tenant_id = $1::uuid AND is_active = true AND next_run_at <= NOW()`,
        [tenantId]
      );
      for (const sched of schedRes.rows) {
        await client.query(
          `INSERT INTO report_jobs (tenant_id, report_type, format, params, requested_by, scope_role, scope_region_id, scope_branch_ids, status)
           VALUES ($1, $2, $3, $4, $5, 'HO_SUPERVISOR', NULL, NULL, 'QUEUED')`,
          [tenantId, sched.report_type, sched.format, JSON.stringify(sched.params || {}), sched.created_by]
        );
        const interval =
          sched.frequency === 'DAILY'
            ? '1 day'
            : sched.frequency === 'WEEKLY'
              ? '7 days'
              : '30 days';
        await client.query(
          `UPDATE report_schedules
           SET last_run_at = NOW(), next_run_at = NOW() + ($2)::interval
           WHERE id = $1`,
          [sched.id, interval]
        );
        summary.scheduledReportsQueued += 1;
      }
        });

        const queuedJobs = await query(
          "SELECT id FROM report_jobs WHERE tenant_id = $1::uuid AND status = 'QUEUED' ORDER BY created_at ASC LIMIT 10",
          [tenantId]
        );
        for (const j of queuedJobs.rows) {
          try {
            await processReportJob(j.id);
            summary.reportsProcessed += 1;
          } catch (err) {
            console.error(`[jobs] Report job ${j.id} failed:`, err.message);
          }
        }

        await createOrUpdateDailyAnchor(undefined, tenantId);
      }
    );
  }
  if (!targetTenantId) {
    await createOrUpdateDailyAnchor(undefined, null);
  }

  return summary;
}

let timer = null;
export function startBackgroundJobs() {
  if (timer) return;
  timer = setInterval(() => {
    runComplianceHousekeeping().catch((err) => {
      console.error('[jobs] Background housekeeping error:', err.message);
    });
  }, 5000);
}

export function stopBackgroundJobs() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}
