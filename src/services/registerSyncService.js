import { evaluateApplicability } from '../utils/rulesEngine.js';
import { writeAuditLog } from './auditService.js';
import { notifyRoleUsers } from './notificationService.js';
import { getActiveSettings } from './settingsService.js';

/**
 * Syncs perpetual compliance records across all active branches when a parameter version becomes ACTIVE.
 */
export async function syncRegisterForParameterVersion(
  client,
  { parameter, parameterVersion, actorUserId = null, actorRole = 'SYSTEM_ADMIN' }
) {
  let tenantId = parameter.tenant_id;
  if (!tenantId) {
    const pRes = await client.query('SELECT tenant_id FROM parameters WHERE id = $1', [parameter.id]);
    tenantId = pRes.rows[0]?.tenant_id;
  }

  const branchesRes = await client.query(
    `SELECT b.*, r.code AS region_code
     FROM branches b
     JOIN regions r ON r.id = b.region_id
     WHERE b.is_active = true AND b.tenant_id = $1::uuid`,
    [tenantId]
  );

  const { settings } = await getActiveSettings(client, tenantId);
  const refreshDays = parameterVersion.refresh_period_days || settings.refreshDaysDefault || 90;

  let createdCount = 0;
  let updatedCount = 0;
  let reverifyFlaggedCount = 0;

  for (const branch of branchesRes.rows) {
    const applicable = evaluateApplicability(branch, parameterVersion.applicability_rules);
    if (!applicable) continue;

    const existingRes = await client.query(
      'SELECT * FROM compliance_records WHERE branch_id = $1 AND parameter_id = $2',
      [branch.id, parameter.id]
    );

    if (existingRes.rows.length === 0) {
      const recordCode = `${branch.code}-${parameter.code}`;
      const ins = await client.query(
        `INSERT INTO compliance_records (
          tenant_id, record_code, branch_id, parameter_id, current_parameter_version_id, lifecycle_status
        ) VALUES ($1, $2, $3, $4, $5, 'NOT_CAPTURED')
        RETURNING *`,
        [tenantId, recordCode, branch.id, parameter.id, parameterVersion.id]
      );
      createdCount += 1;

      await writeAuditLog(client, {
        tenantId,
        actorUserId,
        actorRole,
        action: 'REGISTER_RECORD_AUTO_CREATED',
        entityType: 'compliance_records',
        entityId: ins.rows[0].id,
        branchId: branch.id,
        regionId: branch.region_id,
        payload: {
          recordCode,
          parameterCode: parameter.code,
          parameterVersion: parameterVersion.version_number,
        },
      });
    } else {
      const rec = existingRes.rows[0];
      const shouldFlagRefresh =
        Boolean(parameterVersion.require_reverify_on_activate) &&
        ['ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'].includes(rec.lifecycle_status);

      await client.query(
        `UPDATE compliance_records
         SET current_parameter_version_id = $2,
             due_for_refresh = CASE WHEN $3 THEN true ELSE due_for_refresh END,
             refresh_due_date = CASE
               WHEN $3 THEN CURRENT_DATE
               WHEN refresh_due_date IS NULL AND last_accepted_at IS NOT NULL
                 THEN (last_accepted_at::date + ($4 || ' days')::interval)::date
               ELSE refresh_due_date
             END,
             version_lock = version_lock + 1,
             updated_at = NOW()
         WHERE id = $1`,
        [rec.id, parameterVersion.id, shouldFlagRefresh, refreshDays]
      );
      updatedCount += 1;

      if (shouldFlagRefresh) {
        reverifyFlaggedCount += 1;
        await notifyRoleUsers(client, {
          tenantId,
          roles: ['BRANCH_USER'],
          branchId: branch.id,
          eventType: 'REFRESH_REQUESTED',
          title: `Re-verification Required: ${parameter.code}`,
          titleHi: `पुनः सत्यापन आवश्यक: ${parameter.code}`,
          message: `Parameter ${parameter.code} (${parameterVersion.title}) was updated and requires branch re-verification.`,
          messageHi: `पैरामीटर ${parameter.code} अपडेट किया गया है और शाखा द्वारा पुनः सत्यापन आवश्यक है।`,
          severity: 'URGENT',
          entityType: 'compliance_records',
          entityId: rec.id,
        });
      }
    }
  }

  return { createdCount, updatedCount, reverifyFlaggedCount };
}

/**
 * Syncs all active parameters for a newly imported or updated branch.
 */
export async function syncRegisterForBranch(
  client,
  { branch, actorUserId = null, actorRole = 'SYSTEM_ADMIN' }
) {
  const activeParamsRes = await client.query(
    `SELECT p.*, pv.id AS pv_id, pv.version_number, pv.applicability_rules, pv.title
     FROM parameters p
     JOIN parameter_versions pv ON pv.parameter_id = p.id
     WHERE pv.status = 'ACTIVE' AND p.tenant_id = $1::uuid`,
    [branch.tenant_id]
  );

  let createdCount = 0;
  for (const row of activeParamsRes.rows) {
    const applicable = evaluateApplicability(branch, row.applicability_rules);
    if (!applicable) continue;

    const recordCode = `${branch.code}-${row.code}`;
    const ins = await client.query(
      `INSERT INTO compliance_records (
        tenant_id, record_code, branch_id, parameter_id, current_parameter_version_id, lifecycle_status
      ) VALUES ($1, $2, $3, $4, $5, 'NOT_CAPTURED')
      ON CONFLICT (branch_id, parameter_id) DO NOTHING
      RETURNING *`,
      [branch.tenant_id, recordCode, branch.id, row.id, row.pv_id]
    );
    if (ins.rows.length > 0) {
      createdCount += 1;
      await writeAuditLog(client, {
        tenantId: branch.tenant_id,
        actorUserId,
        actorRole,
        action: 'REGISTER_RECORD_AUTO_CREATED',
        entityType: 'compliance_records',
        entityId: ins.rows[0].id,
        branchId: branch.id,
        regionId: branch.region_id,
        payload: { recordCode, parameterCode: row.code },
      });
    }
  }
  return { createdCount };
}
