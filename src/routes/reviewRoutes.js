import express from 'express';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { writeAuditLog } from '../services/auditService.js';
import { notifyRoleUsers } from '../services/notificationService.js';
import { getActiveSettings } from '../services/settingsService.js';
import { syncRegisterForBranch } from '../services/registerSyncService.js';
import { enforceIdempotency } from '../middleware/idempotency.js';
import { buildSignedEvidenceUrl } from '../utils/evidenceSigning.js';
import {
  assertBranchInScope,
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
} from '../middleware/auth.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);

// 1. RO Checker Queue (HO-referred items ALWAYS prioritized first + Cursor Pagination)
router.get(
  '/ro-queue',
  requireAuth,
  requireRoles('RO_CHECKER', 'HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);

    const limit = Math.min(Math.max(Number(req.query.limit || 100), 1), 300);
    let offset = 0;
    if (req.query.cursor) {
      try {
        offset = JSON.parse(Buffer.from(String(req.query.cursor), 'base64url').toString('utf8')).offset || 0;
      } catch {
        offset = 0;
      }
    }
    params.push(limit + 1);
    const limitIdx = params.length;
    params.push(offset);
    const offsetIdx = params.length;

    const rowsRes = await query(
      `SELECT cr.*,
              b.code AS branch_code, b.name AS branch_name, b.region_id,
              r.code AS region_code, r.name AS region_name,
              p.code AS parameter_code, p.category,
              pv.title AS parameter_title, pv.is_critical, pv.fields_schema,
              (SELECT row_to_json(rv_l) FROM (
                SELECT rv.*, u.full_name AS submitted_by_name
                FROM record_versions rv
                JOIN users u ON u.id = rv.submitted_by
                WHERE rv.id = cr.latest_version_id
              ) rv_l) AS latest_version,
              (SELECT row_to_json(rv_a) FROM (
                SELECT rv.*, u.full_name AS submitted_by_name
                FROM record_versions rv
                JOIN users u ON u.id = rv.submitted_by
                WHERE rv.id = cr.last_accepted_version_id
              ) rv_a) AS last_accepted_version,
              (SELECT COALESCE(json_agg(ef.* ORDER BY ef.created_at DESC), '[]'::json)
               FROM evidence_files ef
               WHERE ef.record_version_id = cr.latest_version_id) AS latest_evidence,
              (SELECT COALESCE(json_agg(ef.* ORDER BY ef.created_at DESC), '[]'::json)
               FROM evidence_files ef
               WHERE ef.record_version_id = cr.last_accepted_version_id) AS last_accepted_evidence
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE ${scope.clause}
         AND cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')
       ORDER BY
         CASE WHEN cr.lifecycle_status = 'REFERRED_TO_RO' THEN 0 ELSE 1 END ASC,
         cr.ro_sla_breached DESC,
         cr.last_submitted_at ASC NULLS LAST,
         cr.id ASC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      params
    );

    const hasMore = rowsRes.rows.length > limit;
    const rawItems = hasMore ? rowsRes.rows.slice(0, limit) : rowsRes.rows;
    const addSigned = (list) =>
      (Array.isArray(list) ? list : []).map((ev) => ({
        ...ev,
        signedUrl:
          ev?.id && ev?.evidence_status === 'VERIFIED'
            ? buildSignedEvidenceUrl({
                evidenceId: ev.id,
                tenantId: req.auth.tenantId,
                userId: req.auth.user.id,
                seatId: req.auth.activeSeatId,
              })
            : null,
      }));
    const items = rawItems.map((it) => ({
      ...it,
      latest_evidence: addSigned(it.latest_evidence),
      last_accepted_evidence: addSigned(it.last_accepted_evidence),
    }));

    res.json({
      queue: items,
      pageInfo: {
        limit,
        hasMore,
        nextCursor: hasMore
          ? Buffer.from(JSON.stringify({ offset: offset + limit }), 'utf8').toString('base64url')
          : null,
      },
    });
  })
);

async function applyRoDecision(client, { req, recordId, decisionType, reasonCode, comment }) {
  const recRes = await client.query(
    `SELECT cr.*, b.region_id, b.code AS branch_code, b.name AS branch_name, b.address AS branch_address,
            b.attributes AS branch_attributes, r.code AS region_code,
            p.code AS parameter_code, pv.refresh_period_days, pv.fields_schema
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     JOIN regions r ON r.id = b.region_id
     JOIN parameters p ON p.id = cr.parameter_id
     JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
     WHERE cr.id = $1 FOR UPDATE`,
    [recordId]
  );
  const rec = recRes.rows[0];
  if (!rec) throw new AppError(404, 'Compliance record not found', 'NOT_FOUND');

  await assertBranchInScope(req.auth, rec.branch_id, client);

  if (decisionType === 'ACCEPT_WITH_OBSERVATION' && (!comment || comment.trim().length < 3)) {
    throw new AppError(400, 'Comment is required when accepting with observation', 'COMMENT_REQUIRED');
  }
  if (decisionType === 'RETURN') {
    if (!reasonCode || reasonCode.trim().length < 2) {
      throw new AppError(400, 'Reason code is required when returning to branch', 'REASON_CODE_REQUIRED');
    }
    if (!comment || comment.trim().length < 3) {
      throw new AppError(400, 'Comment is required when returning to branch', 'COMMENT_REQUIRED');
    }
  }

  const { settings } = await getActiveSettings(client, rec.tenant_id);
  const refreshDays =
    rec.refresh_period_days !== null && rec.refresh_period_days !== undefined
      ? Number(rec.refresh_period_days)
      : settings.refreshDaysDefault || 90;

  // Execute sanctioned DB transition function bcp.decide_version(...)
  const decRes = await client.query(
    `SELECT * FROM bcp.decide_version($1::uuid, $2::uuid, $3::varchar, $4::varchar, $5::varchar, $6::text, $7::int, $8::uuid)`,
    [
      rec.id,
      req.auth.user.id,
      req.auth.activeRole,
      decisionType,
      reasonCode || null,
      comment || '',
      refreshDays,
      req.auth.activeSeatId || null,
    ]
  );
  const txRow = decRes.rows[0];
  const decisionRow = (
    await client.query('SELECT * FROM record_decisions WHERE id = $1', [txRow.decision_id])
  ).rows[0];

  // PD-41: If accepted submission updated a Branch Master prefill ONE_TIME field, sync Branch Master & register!
  if (decisionType !== 'RETURN') {
    const verRow = (
      await client.query('SELECT * FROM record_versions WHERE id = $1', [rec.latest_version_id])
    ).rows[0];
    const schemaFields = Array.isArray(rec.fields_schema) ? rec.fields_schema : [];
    const responses = verRow?.field_responses || {};
    const branchUpdates = {};
    const attrUpdates = {};

    for (const f of schemaFields) {
      if ((f.captureMode || 'RECURRING') !== 'ONE_TIME' || !f.prefillSource) continue;
      if (responses[f.key] === undefined || responses[f.key] === null) continue;
      const newVal = String(responses[f.key]).trim();
      if (!newVal) continue;
      if (f.prefillSource === 'branch.name' && newVal !== rec.branch_name) branchUpdates.name = newVal;
      else if (f.prefillSource === 'branch.code' && newVal !== rec.branch_code) branchUpdates.code = newVal;
      else if (f.prefillSource === 'branch.address' && newVal !== (rec.branch_address || '')) branchUpdates.address = newVal;
      else if (f.prefillSource.startsWith('branch.attributes.')) {
        const ak = f.prefillSource.slice('branch.attributes.'.length);
        if ((rec.branch_attributes || {})[ak] !== responses[f.key]) attrUpdates[ak] = responses[f.key];
      }
    }

    if (Object.keys(branchUpdates).length > 0 || Object.keys(attrUpdates).length > 0) {
      const nextAttrs = { ...(rec.branch_attributes || {}), ...attrUpdates };
      const updB = await client.query(
        `UPDATE branches
         SET name = COALESCE($2, name),
             code = COALESCE($3, code),
             address = COALESCE($4, address),
             attributes = $5,
             updated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [
          rec.branch_id,
          branchUpdates.name || null,
          branchUpdates.code || null,
          branchUpdates.address !== undefined ? branchUpdates.address : null,
          JSON.stringify(nextAttrs),
        ]
      );
      if (updB.rows[0]) {
        await syncRegisterForBranch(client, {
          branch: { ...updB.rows[0], region_code: rec.region_code },
          actorUserId: req.auth.user.id,
          actorRole: req.auth.activeRole,
        });
        await writeAuditLog(client, {
          tenantId: rec.tenant_id,
          actorUserId: req.auth.user.id,
          actorSeatId: req.auth.activeSeatId,
          actorRole: req.auth.activeRole,
          action: 'BRANCH_MASTER_SYNCED_FROM_ONE_TIME',
          entityType: 'branches',
          entityId: rec.branch_id,
          branchId: rec.branch_id,
          regionId: rec.region_id,
          ipAddress: req.ip,
          payload: { branchUpdates, attrUpdates, triggerRecordId: rec.id },
        });
      }
    }
  }

  await notifyRoleUsers(client, {
    tenantId: rec.tenant_id,
    roles: ['BRANCH_USER'],
    branchId: rec.branch_id,
    eventType:
      decisionType === 'RETURN'
        ? 'RETURNED'
        : decisionType === 'ACCEPT'
          ? 'ACCEPTED'
          : 'ACCEPTED_WITH_OBSERVATION',
    title: `${txRow.resulting_status.replaceAll('_', ' ')}: ${rec.record_code}`,
    titleHi: `${rec.record_code} पर RO निर्णय: ${txRow.resulting_status}`,
    message:
      decisionType === 'RETURN'
        ? `Record ${rec.record_code} was returned (${reasonCode}): ${comment}`
        : `Record ${rec.record_code} was marked ${txRow.resulting_status}. ${comment || ''}`,
    messageHi: `रिकॉर्ड ${rec.record_code} पर क्षेत्रीय कार्यालय का निर्णय: ${txRow.resulting_status}`,
    severity: decisionType === 'RETURN' ? 'URGENT' : 'INFO',
    entityType: 'compliance_records',
    entityId: rec.id,
  });

  if (txRow.repeat_alert_triggered) {
    await notifyRoleUsers(client, {
      tenantId: rec.tenant_id,
      roles: ['HO_SUPERVISOR'],
      eventType: 'RETURN_3X_90D',
      title: `Repeated Return Alert (3x in 90d): ${rec.record_code}`,
      titleHi: `बार-बार वापसी अलर्ट (90 दिनों में 3 बार): ${rec.record_code}`,
      message: `Branch ${rec.branch_code} record ${rec.record_code} has been returned ${txRow.return_count_90d} times within 90 days.`,
      messageHi: `शाखा ${rec.branch_code} का रिकॉर्ड ${rec.record_code} 90 दिनों में ${txRow.return_count_90d} बार वापस किया गया है।`,
      severity: 'CRITICAL',
      entityType: 'compliance_records',
      entityId: rec.id,
    });
  }

  await writeAuditLog(client, {
    tenantId: rec.tenant_id,
    actorUserId: req.auth.user.id,
    actorSeatId: req.auth.activeSeatId,
    actorRole: req.auth.activeRole,
    action: `RO_DECISION_${decisionType}`,
    entityType: 'record_decisions',
    entityId: txRow.decision_id,
    branchId: rec.branch_id,
    regionId: rec.region_id,
    ipAddress: req.ip,
    payload: {
      recordCode: rec.record_code,
      reasonCode,
      comment,
      resultingStatus: txRow.resulting_status,
      returnCount90d: txRow.return_count_90d,
    },
  });

  return {
    decision: decisionRow,
    resultingStatus: txRow.resulting_status,
    repeatAlertTriggered: txRow.repeat_alert_triggered,
  };
}

// 2. RO Checker Single Decision
router.post(
  '/ro/:recordId/decide',
  requireAuth,
  requireRoles('RO_CHECKER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decisionType: z.enum(['ACCEPT', 'ACCEPT_WITH_OBSERVATION', 'RETURN']),
      reasonCode: z.string().optional(),
      comment: z.string().optional().default(''),
    });
    const body = schema.parse(req.body);
    const out = await withTransaction((client) =>
      applyRoDecision(client, {
        req,
        recordId: req.params.recordId,
        decisionType: body.decisionType,
        reasonCode: body.reasonCode,
        comment: body.comment,
      })
    );
    res.json(out);
  })
);

// 3. RO Checker Bulk Accept (ONLY unflagged records & not self-submitted)
router.post(
  '/ro/bulk-accept',
  requireAuth,
  requireRoles('RO_CHECKER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      recordIds: z.array(z.string().uuid()).min(1),
      comment: z.string().optional().default('Bulk accepted (unflagged evidence verified)'),
    });
    const { recordIds, comment } = schema.parse(req.body);

    const results = [];
    for (const recordId of recordIds) {
      try {
        const result = await withTransaction(async (client) => {
          const recRes = await client.query(
            'SELECT latest_version_id FROM compliance_records WHERE id = $1',
            [recordId]
          );
          const latestId = recRes.rows[0]?.latest_version_id;
          if (!latestId) throw new AppError(400, 'No latest version', 'NO_VERSION');

          const flagCheck = await client.query(
            'SELECT COUNT(*)::int AS cnt FROM evidence_files WHERE record_version_id = $1 AND has_flags = true',
            [latestId]
          );
          if (flagCheck.rows[0].cnt > 0) {
            throw new AppError(400, 'Bulk accept blocked: record has evidence flags', 'EVIDENCE_FLAGGED');
          }
          return applyRoDecision(client, {
            req,
            recordId,
            decisionType: 'ACCEPT',
            comment,
          });
        });
        results.push({ recordId, success: true, ...result });
      } catch (err) {
        results.push({ recordId, success: false, error: err.message });
      }
    }
    res.json({ results });
  })
);

// 4. HO Supervisor Record Supervision via bcp.ho_supervise(...)
router.post(
  '/ho/:recordId/supervise',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      action: z.enum(['HO_RETURN_TO_BRANCH', 'HO_REFER_TO_RO', 'HO_REQUEST_REFRESH', 'WITHDRAW']),
      note: z.string().min(4, 'Supervisor note is mandatory on every action'),
    });
    const { action, note } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const recRes = await client.query(
        `SELECT cr.*, b.region_id, b.code AS branch_code
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         WHERE cr.id = $1`,
        [req.params.recordId]
      );
      const rec = recRes.rows[0];
      if (!rec) throw new AppError(404, 'Record not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, rec.branch_id, client);

      const supRes = await client.query(
        `SELECT * FROM bcp.ho_supervise($1::uuid, $2::uuid, $3::varchar, $4::varchar, $5::text, $6::uuid)`,
        [rec.id, req.auth.user.id, req.auth.activeRole, action, note, req.auth.activeSeatId || null]
      );
      const txRow = supRes.rows[0];
      const decRow = (
        await client.query('SELECT * FROM record_decisions WHERE id = $1', [txRow.decision_id])
      ).rows[0];

      if (action === 'HO_REFER_TO_RO') {
        await notifyRoleUsers(client, {
          tenantId: rec.tenant_id,
          roles: ['RO_CHECKER'],
          regionId: rec.region_id,
          eventType: 'REFERRED',
          title: `HO Referred for Priority Re-check: ${rec.record_code}`,
          titleHi: `HO द्वारा प्राथमिकता पुनः जांच हेतु संदर्भित: ${rec.record_code}`,
          message: `Head Office referred ${rec.record_code}: ${note}`,
          messageHi: `मुख्यालय ने ${rec.record_code} को पुनः जांच के लिए भेजा: ${note}`,
          severity: 'URGENT',
          entityType: 'compliance_records',
          entityId: rec.id,
        });
      } else {
        await notifyRoleUsers(client, {
          tenantId: rec.tenant_id,
          roles: ['BRANCH_USER'],
          branchId: rec.branch_id,
          eventType: action === 'HO_REQUEST_REFRESH' ? 'REFRESH_REQUESTED' : 'RETURNED',
          title: `HO Action (${action.replace('HO_', '')}): ${rec.record_code}`,
          titleHi: `मुख्यालय कार्रवाई: ${rec.record_code}`,
          message: `HO Supervisor note: ${note}`,
          messageHi: `मुख्यालय पर्यवेक्षक टिप्पणी: ${note}`,
          severity: 'URGENT',
          entityType: 'compliance_records',
          entityId: rec.id,
        });
      }

      await writeAuditLog(client, {
        tenantId: rec.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: `HO_SUPERVISION_${action}`,
        entityType: 'record_decisions',
        entityId: txRow.decision_id,
        branchId: rec.branch_id,
        regionId: rec.region_id,
        ipAddress: req.ip,
        payload: { recordCode: rec.record_code, note, resultingStatus: txRow.resulting_status },
      });

      return {
        decision: decRow,
        resultingStatus: txRow.resulting_status,
        dueForRefresh: txRow.due_for_refresh,
      };
    });

    res.json(out);
  })
);

// 5. HO Bulk Refresh Request by Scope (via bcp.ho_supervise)
router.post(
  '/ho/bulk-refresh',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      scopeType: z.enum(['BRANCH', 'REGION', 'PARAMETER', 'BANK']),
      scopeId: z.string().uuid().optional().nullable(),
      note: z.string().min(4, 'Note is mandatory for bulk refresh'),
      dueDate: z.string().optional(),
    });
    const { scopeType, scopeId, note } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const conds = ['cr.tenant_id = $1::uuid'];
      const params = [req.auth.tenantId];
      if (scopeType === 'BRANCH') {
        if (!scopeId) throw new AppError(400, 'scopeId required for BRANCH scope', 'BAD_SCOPE');
        params.push(scopeId);
        conds.push(`cr.branch_id = $${params.length}::uuid`);
      } else if (scopeType === 'REGION') {
        if (!scopeId) throw new AppError(400, 'scopeId required for REGION scope', 'BAD_SCOPE');
        params.push(scopeId);
        conds.push(`b.region_id = $${params.length}::uuid`);
      } else if (scopeType === 'PARAMETER') {
        if (!scopeId) throw new AppError(400, 'scopeId required for PARAMETER scope', 'BAD_SCOPE');
        params.push(scopeId);
        conds.push(`cr.parameter_id = $${params.length}::uuid`);
      }

      const targetRes = await client.query(
        `SELECT cr.id, cr.branch_id
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         WHERE ${conds.join(' AND ')}
           AND EXISTS (
             SELECT 1 FROM jsonb_array_elements(pv.fields_schema) f
             WHERE COALESCE(f->>'captureMode', 'RECURRING') <> 'ONE_TIME'
           )`,
        params
      );

      for (const rec of targetRes.rows) {
        await client.query(
          `SELECT bcp.ho_supervise($1::uuid, $2::uuid, $3::varchar, 'HO_REQUEST_REFRESH', $4::text, $5::uuid)`,
          [rec.id, req.auth.user.id, req.auth.activeRole, note, req.auth.activeSeatId || null]
        );
      }

      const distinctBranches = Array.from(new Set(targetRes.rows.map((r) => r.branch_id)));
      for (const bId of distinctBranches) {
        await notifyRoleUsers(client, {
          tenantId: req.auth.tenantId,
          roles: ['BRANCH_USER'],
          branchId: bId,
          eventType: 'REFRESH_REQUESTED',
          title: `HO Bulk Refresh Requested (${scopeType})`,
          titleHi: `मुख्यालय बल्क नवीनीकरण अनुरोध (${scopeType})`,
          message: `Head Office requested compliance refresh: ${note}`,
          messageHi: `मुख्यालय ने अनुपालन नवीनीकरण का अनुरोध किया है: ${note}`,
          severity: 'URGENT',
        });
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'HO_BULK_REFRESH_REQUESTED',
        entityType: 'compliance_records',
        ipAddress: req.ip,
        payload: { scopeType, scopeId, note, affectedRecords: targetRes.rows.length },
      });

      return { affectedRecords: targetRes.rows.length, affectedBranches: distinctBranches.length };
    });

    res.json(out);
  })
);

// 6. HO Supervision Alerts (3 returns in 90 days + RO SLA breaches)
router.get(
  '/ho/alerts',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const repeatReturns = await query(
      `SELECT cr.*, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
              p.code AS parameter_code, pv.title AS parameter_title
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.tenant_id = $1::uuid AND cr.return_count_90d >= 3
       ORDER BY cr.return_count_90d DESC, cr.updated_at DESC`,
      [req.auth.tenantId]
    );

    const slaBreaches = await query(
      `SELECT cr.*, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
              p.code AS parameter_code, pv.title AS parameter_title,
              ROUND(EXTRACT(EPOCH FROM (NOW() - cr.last_submitted_at)) / 86400.0, 1) AS pending_days
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.tenant_id = $1::uuid
         AND cr.ro_sla_breached = true
         AND cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')
       ORDER BY cr.last_submitted_at ASC`,
      [req.auth.tenantId]
    );

    res.json({
      repeatReturns3x90d: repeatReturns.rows,
      roSlaBreaches: slaBreaches.rows,
    });
  })
);

export default router;
