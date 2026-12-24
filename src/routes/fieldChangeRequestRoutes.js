import express from 'express';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { writeAuditLog } from '../services/auditService.js';
import { notifyRoleUsers } from '../services/notificationService.js';
import { syncBranchMasterFromOneTimeResponses } from '../services/registerSyncService.js';
import { buildSignedEvidenceUrl } from '../utils/evidenceSigning.js';
import {
  assertBranchInScope,
  assertRecordInScope,
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
} from '../middleware/auth.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);

// 1. List One-Time Field Change Requests (scoped to caller role)
router.get(
  '/',
  asyncHandler(async (req, res) => {
    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);
    const conds = [scope.clause];
    if (req.query.status) {
      params.push(String(req.query.status));
      conds.push(`fcr.status = $${params.length}`);
    }
    if (req.query.recordId) {
      params.push(String(req.query.recordId));
      conds.push(`fcr.record_id = $${params.length}::uuid`);
    }
    if (req.query.branchId) {
      await assertBranchInScope(req.auth, String(req.query.branchId));
      params.push(String(req.query.branchId));
      conds.push(`fcr.branch_id = $${params.length}::uuid`);
    }

    const { rows } = await query(
      `SELECT fcr.*,
              cr.record_code, p.code AS parameter_code, pv.title AS parameter_title, pv.fields_schema,
              b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
              ur.full_name AS requested_by_name, sr.seat_code AS requested_by_seat_code,
              uro.full_name AS ro_recommended_by_name, sro.seat_code AS ro_recommended_by_seat_code,
              uho.full_name AS ho_decided_by_name, sho.seat_code AS ho_decided_by_seat_code,
              ef.file_name AS supporting_file_name, ef.evidence_status AS supporting_evidence_status
       FROM field_change_requests fcr
       JOIN compliance_records cr ON cr.id = fcr.record_id
       JOIN branches b ON b.id = fcr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       JOIN users ur ON ur.id = fcr.requested_by
       LEFT JOIN seats sr ON sr.id = fcr.requested_by_seat_id
       LEFT JOIN users uro ON uro.id = fcr.ro_recommended_by
       LEFT JOIN seats sro ON sro.id = fcr.ro_recommended_by_seat_id
       LEFT JOIN users uho ON uho.id = fcr.ho_decided_by
       LEFT JOIN seats sho ON sho.id = fcr.ho_decided_by_seat_id
       LEFT JOIN evidence_files ef ON ef.id = fcr.supporting_evidence_id
       WHERE ${conds.join(' AND ')}
       ORDER BY
         CASE fcr.status
           WHEN 'PENDING_HO_APPROVAL' THEN 0
           WHEN 'PENDING_RO_RECOMMENDATION' THEN 1
           WHEN 'UNLOCKED' THEN 2
           ELSE 3
         END,
         fcr.created_at DESC
       LIMIT 200`,
      params
    );

    const enriched = rows.map((row) => ({
      ...row,
      supporting_evidence_signed_url:
        row.supporting_evidence_id && row.supporting_evidence_status === 'VERIFIED'
          ? buildSignedEvidenceUrl({
              evidenceId: row.supporting_evidence_id,
              tenantId: req.auth.tenantId,
              userId: req.auth.user.id,
              seatId: req.auth.activeSeatId,
            })
          : null,
    }));

    res.json({ requests: enriched });
  })
);

export async function createFieldChangeRequestHandler(req, res) {
  const schema = z.object({
    recordId: z.string().uuid().optional(),
    fieldKey: z.string().min(1),
    proposedValue: z.any(),
    reason: z.string().min(5, 'Change justification must be at least 5 characters'),
    supportingEvidenceId: z.string().uuid().optional().nullable(),
  });
  const body = schema.parse(req.body);
  const recordId = req.params.id || body.recordId;
  if (!recordId) throw new AppError(400, 'recordId is required', 'MISSING_RECORD_ID');

  const out = await withTransaction(async (client) => {
    await assertRecordInScope(req.auth, recordId, client);

    const recRes = await client.query(
      `SELECT cr.*, b.region_id, b.code AS branch_code, b.name AS branch_name, b.address AS branch_address,
              r.name AS region_name, r.code AS region_code,
              p.code AS parameter_code, pv.fields_schema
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

    const schemaFields = Array.isArray(rec.fields_schema) ? rec.fields_schema : [];
    const fieldDef = schemaFields.find((f) => f.key === body.fieldKey);
    if (!fieldDef) {
      throw new AppError(400, `Unknown field key: ${body.fieldKey}`, 'INVALID_FIELD');
    }
    if ((fieldDef.captureMode || 'RECURRING') !== 'ONE_TIME') {
      throw new AppError(400, `Field ${fieldDef.label} is a recurring field and does not require a change request`, 'NOT_ONE_TIME_FIELD');
    }

    const lockedMap = rec.locked_one_time_fields || {};
    const attrVal =
      typeof fieldDef.prefillSource === 'string' && fieldDef.prefillSource.startsWith('branch.attributes.')
        ? (rec.branch_attributes || {})[fieldDef.prefillSource.slice('branch.attributes.'.length)]
        : undefined;
    const currentValue =
      lockedMap[body.fieldKey] !== undefined
        ? lockedMap[body.fieldKey]
        : attrVal !== undefined
          ? attrVal
          : fieldDef.prefillSource === 'region.name'
            ? rec.region_name
            : fieldDef.prefillSource === 'branch.name'
              ? rec.branch_name
              : fieldDef.prefillSource === 'branch.code'
                ? rec.branch_code
                : fieldDef.prefillSource === 'branch.address'
                  ? rec.branch_address
                  : null;

    if (body.supportingEvidenceId) {
      const evRes = await client.query(
        'SELECT id FROM evidence_files WHERE id = $1 AND branch_id = $2 AND tenant_id = $3 AND evidence_status = \'VERIFIED\'',
        [body.supportingEvidenceId, rec.branch_id, rec.tenant_id]
      );
      if (!evRes.rows[0]) {
        throw new AppError(400, 'Supporting evidence must be verified and belong to the branch', 'INVALID_EVIDENCE');
      }
    }

    const existingOpen = await client.query(
      `SELECT id, status FROM field_change_requests
       WHERE record_id = $1 AND field_key = $2
         AND status IN ('PENDING_RO_RECOMMENDATION','PENDING_HO_APPROVAL','UNLOCKED')`,
      [rec.id, body.fieldKey]
    );
    if (existingOpen.rows[0]) {
      throw new AppError(
        409,
        `An active change request (${existingOpen.rows[0].status}) already exists for field ${fieldDef.label}`,
        'CHANGE_REQUEST_EXISTS'
      );
    }

    const ins = await client.query(
      `INSERT INTO field_change_requests (
        tenant_id, record_id, branch_id, field_key, current_value, proposed_value, reason,
        supporting_evidence_id, status, requested_by, requested_by_seat_id
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING_RO_RECOMMENDATION',$9,$10)
      RETURNING *`,
      [
        rec.tenant_id,
        rec.id,
        rec.branch_id,
        body.fieldKey,
        JSON.stringify(currentValue ?? null),
        JSON.stringify(body.proposedValue ?? null),
        body.reason.trim(),
        body.supportingEvidenceId || null,
        req.auth.user.id,
        req.auth.activeSeatId || null,
      ]
    );

    await notifyRoleUsers(client, {
      tenantId: rec.tenant_id,
      roles: ['RO_CHECKER'],
      regionId: rec.region_id,
      eventType: 'ONE_TIME_CHANGE_REQUESTED',
      title: `Change Request: ${rec.record_code} (${fieldDef.label})`,
      titleHi: `वन-टाइम फ़ील्ड बदलाव अनुरोध: ${rec.record_code}`,
      message: `Branch ${rec.branch_code} requested change to "${fieldDef.label}": ${body.reason.trim()}`,
      messageHi: `शाखा ${rec.branch_code} ने "${fieldDef.label}" बदलने का अनुरोध किया है।`,
      severity: 'WARNING',
      entityType: 'field_change_requests',
      entityId: ins.rows[0].id,
    });

    await writeAuditLog(client, {
      tenantId: rec.tenant_id,
      actorUserId: req.auth.user.id,
      actorSeatId: req.auth.activeSeatId,
      actorRole: req.auth.activeRole,
      action: 'ONE_TIME_CHANGE_REQUESTED',
      entityType: 'field_change_requests',
      entityId: ins.rows[0].id,
      branchId: rec.branch_id,
      regionId: rec.region_id,
      ipAddress: req.ip,
      payload: {
        recordId: rec.id,
        recordCode: rec.record_code,
        fieldKey: body.fieldKey,
        oldValue: currentValue,
        proposedValue: body.proposedValue,
        reason: body.reason.trim(),
      },
    });

    return { request: ins.rows[0] };
  });

  res.status(201).json(out);
}

// 2. Branch requests unlock/change on a One-Time field (PD-39)
router.post(
  '/',
  requireRoles('BRANCH_USER', 'SYSTEM_ADMIN'),
  asyncHandler(createFieldChangeRequestHandler)
);

// 3. RO Recommends Approve or Reject (PD-39, PD-42)
router.post(
  '/:requestId/ro-recommend',
  requireRoles('RO_CHECKER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      action: z.enum(['RECOMMEND_APPROVE', 'RECOMMEND_REJECT']),
      comment: z.string().min(4, 'RO recommendation comment is mandatory'),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const fcrRes = await client.query(
        `SELECT fcr.*, cr.record_code, b.region_id, b.code AS branch_code, pv.fields_schema
         FROM field_change_requests fcr
         JOIN compliance_records cr ON cr.id = fcr.record_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         JOIN branches b ON b.id = fcr.branch_id
         WHERE fcr.id = $1 FOR UPDATE OF fcr`,
        [req.params.requestId]
      );
      const fcr = fcrRes.rows[0];
      if (!fcr) throw new AppError(404, 'Change request not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, fcr.branch_id, client);

      if (fcr.status !== 'PENDING_RO_RECOMMENDATION') {
        throw new AppError(400, `Request is in state ${fcr.status}, not awaiting RO recommendation`, 'INVALID_STATE');
      }
      if (fcr.requested_by === req.auth.user.id) {
        throw new AppError(403, 'Same person cannot recommend on their own change request', 'SELF_CHECK_FORBIDDEN');
      }

      const upd = await client.query(
        `UPDATE field_change_requests
         SET status = 'PENDING_HO_APPROVAL',
             ro_recommended_by = $2,
             ro_recommended_by_seat_id = $3,
             ro_recommended_action = $4,
             ro_comment = $5,
             ro_recommended_at = NOW(),
             updated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [fcr.id, req.auth.user.id, req.auth.activeSeatId || null, body.action, body.comment.trim()]
      );

      // PD-41: If HO approved a change to a branch-master-backed ONE_TIME field, update Branch Master & re-sync applicability immediately
      if (body.decision === 'APPROVED') {
        await syncBranchMasterFromOneTimeResponses(client, {
          branchId: fcr.branch_id,
          fieldsSchema: Array.isArray(fcr.fields_schema) ? fcr.fields_schema : [],
          responses: { [fcr.field_key]: fcr.proposed_value },
          actorUserId: req.auth.user.id,
          actorSeatId: req.auth.activeSeatId,
          actorRole: req.auth.activeRole,
          ipAddress: req.ip,
          triggerRecordId: fcr.record_id,
        });
      }

      await notifyRoleUsers(client, {
        tenantId: fcr.tenant_id,
        roles: ['HO_APPROVER', 'HO_SUPERVISOR'],
        eventType: 'ONE_TIME_CHANGE_PENDING_HO',
        title: `HO Approval Needed: ${fcr.record_code} (${fcr.field_key})`,
        titleHi: `मुख्यालय अनुमोदन आवश्यक: ${fcr.record_code}`,
        message: `RO recommended ${body.action} for branch ${fcr.branch_code}: ${body.comment.trim()}`,
        messageHi: `RO ने शाखा ${fcr.branch_code} के बदलाव अनुरोध पर ${body.action} की अनुशंसा की।`,
        severity: 'WARNING',
        entityType: 'field_change_requests',
        entityId: fcr.id,
      });

      await writeAuditLog(client, {
        tenantId: fcr.tenant_id,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'ONE_TIME_CHANGE_RO_RECOMMENDED',
        entityType: 'field_change_requests',
        entityId: fcr.id,
        branchId: fcr.branch_id,
        regionId: fcr.region_id,
        ipAddress: req.ip,
        payload: { action: body.action, comment: body.comment.trim(), fieldKey: fcr.field_key },
      });

      return { request: upd.rows[0] };
    });

    res.json(out);
  })
);

// 4. HO Approver Approves (unlocks for 1 submission) or Rejects (PD-39, PD-40, PD-42)
router.post(
  '/:requestId/ho-decide',
  requireRoles('HO_APPROVER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['APPROVED', 'REJECTED']),
      comment: z.string().min(4, 'Approval / rejection comment is mandatory'),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const fcrRes = await client.query(
        `SELECT fcr.*, cr.record_code, b.region_id, b.code AS branch_code, pv.fields_schema
         FROM field_change_requests fcr
         JOIN compliance_records cr ON cr.id = fcr.record_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         JOIN branches b ON b.id = fcr.branch_id
         WHERE fcr.id = $1 FOR UPDATE OF fcr`,
        [req.params.requestId]
      );
      const fcr = fcrRes.rows[0];
      if (!fcr) throw new AppError(404, 'Change request not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, fcr.branch_id, client);

      if (fcr.status !== 'PENDING_HO_APPROVAL') {
        throw new AppError(400, `Request is in state ${fcr.status}, awaiting RO recommendation first`, 'INVALID_STATE');
      }
      // PD-42 & PD-22: 2 different people required across requester, RO recommender, and HO approver
      if (fcr.requested_by === req.auth.user.id || fcr.ro_recommended_by === req.auth.user.id) {
        throw new AppError(
          403,
          'Self-approval forbidden: HO Approver must be distinct from the requester and RO recommender',
          'SELF_APPROVAL_FORBIDDEN'
        );
      }

      const nextStatus = body.decision === 'APPROVED' ? 'UNLOCKED' : 'REJECTED';
      const unlockedUntil =
        body.decision === 'APPROVED' ? new Date(Date.now() + 14 * 86400000).toISOString() : null;

      const upd = await client.query(
        `UPDATE field_change_requests
         SET status = $2,
             ho_decided_by = $3,
             ho_decided_by_seat_id = $4,
             ho_decision = $5,
             ho_comment = $6,
             ho_decided_at = NOW(),
             unlocked_until = $7,
             updated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [
          fcr.id,
          nextStatus,
          req.auth.user.id,
          req.auth.activeSeatId || null,
          body.decision,
          body.comment.trim(),
          unlockedUntil,
        ]
      );

      // PD-41: If HO approved a change to a branch-master-backed ONE_TIME field, update Branch Master & re-sync applicability immediately
      if (body.decision === 'APPROVED') {
        await syncBranchMasterFromOneTimeResponses(client, {
          branchId: fcr.branch_id,
          fieldsSchema: Array.isArray(fcr.fields_schema) ? fcr.fields_schema : [],
          responses: { [fcr.field_key]: fcr.proposed_value },
          actorUserId: req.auth.user.id,
          actorSeatId: req.auth.activeSeatId,
          actorRole: req.auth.activeRole,
          ipAddress: req.ip,
          triggerRecordId: fcr.record_id,
        });
      }

      await notifyRoleUsers(client, {
        tenantId: fcr.tenant_id,
        roles: ['BRANCH_USER', 'RO_CHECKER'],
        branchId: fcr.branch_id,
        regionId: fcr.region_id,
        eventType: body.decision === 'APPROVED' ? 'ONE_TIME_CHANGE_UNLOCKED' : 'ONE_TIME_CHANGE_REJECTED',
        title: `One-Time Field Change ${body.decision}: ${fcr.record_code}`,
        titleHi: `वन-टाइम फ़ील्ड बदलाव ${body.decision === 'APPROVED' ? 'स्वीकृत' : 'अस्वीकृत'}: ${fcr.record_code}`,
        message:
          body.decision === 'APPROVED'
            ? `Field "${fcr.field_key}" on ${fcr.record_code} is now UNLOCKED for 1 re-submission. Submit & get RO acceptance to lock new value.`
            : `Change request on "${fcr.field_key}" was rejected: ${body.comment.trim()}`,
        messageHi:
          body.decision === 'APPROVED'
            ? `फ़ील्ड "${fcr.field_key}" अब 1 बार पुनः जमा करने के लिए अनलॉक है।`
            : `बदलाव अनुरोध अस्वीकृत: ${body.comment.trim()}`,
        severity: body.decision === 'APPROVED' ? 'INFO' : 'WARNING',
        entityType: 'field_change_requests',
        entityId: fcr.id,
      });

      await writeAuditLog(client, {
        tenantId: fcr.tenant_id,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: `ONE_TIME_CHANGE_${body.decision}`,
        entityType: 'field_change_requests',
        entityId: fcr.id,
        branchId: fcr.branch_id,
        regionId: fcr.region_id,
        ipAddress: req.ip,
        payload: {
          recordId: fcr.record_id,
          recordCode: fcr.record_code,
          fieldKey: fcr.field_key,
          oldValue: fcr.current_value,
          proposedValue: fcr.proposed_value,
          comment: body.comment.trim(),
          unlockedUntil,
        },
      });

      return { request: upd.rows[0] };
    });

    res.json(out);
  })
);

export default router;
