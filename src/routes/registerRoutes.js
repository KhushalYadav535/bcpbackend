import express from 'express';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { validateRecordSubmission } from '../utils/rulesEngine.js';
import { writeAuditLog } from '../services/auditService.js';
import { notifyRoleUsers } from '../services/notificationService.js';
import { getActiveSettings } from '../services/settingsService.js';
import { enforceIdempotency } from '../middleware/idempotency.js';
import { buildSignedEvidenceUrl } from '../utils/evidenceSigning.js';
import { createFieldChangeRequestHandler } from './fieldChangeRequestRoutes.js';

function computeBranchPrefillValues(record) {
  const fieldsSchema = Array.isArray(record?.fields_schema) ? record.fields_schema : [];
  const prefill = {};
  for (const f of fieldsSchema) {
    if (!f?.prefillSource) continue;
    const src = String(f.prefillSource);
    if (src === 'region.name' && record.region_name) prefill[f.key] = record.region_name;
    else if (src === 'region.code' && record.region_code) prefill[f.key] = record.region_code;
    else if (src === 'branch.name' && record.branch_name) prefill[f.key] = record.branch_name;
    else if (src === 'branch.code' && record.branch_code) prefill[f.key] = record.branch_code;
    else if (src === 'branch.address' && record.branch_address) prefill[f.key] = record.branch_address;
    else if (src.startsWith('branch.attributes.') && record.branch_attributes) {
      const attrKey = src.slice('branch.attributes.'.length);
      if (record.branch_attributes[attrKey] !== undefined && record.branch_attributes[attrKey] !== null) {
        prefill[f.key] = record.branch_attributes[attrKey];
      }
    }
  }
  return prefill;
}

async function assertNoLockedOneTimeMutation(client, rec, fieldResponses = {}) {
  const locked = rec.locked_one_time_fields || {};
  const lockedEntries = Object.entries(locked);
  if (lockedEntries.length === 0) return;

  const unlockedRes = await client.query(
    `SELECT field_key FROM field_change_requests
     WHERE record_id = $1 AND status = 'UNLOCKED' AND (unlocked_until IS NULL OR unlocked_until > NOW())`,
    [rec.id]
  );
  const unlockedSet = new Set(unlockedRes.rows.map((r) => r.field_key));

  for (const [key, lockedVal] of lockedEntries) {
    if (Object.prototype.hasOwnProperty.call(fieldResponses, key)) {
      const incoming = fieldResponses[key];
      if (JSON.stringify(incoming) !== JSON.stringify(lockedVal) && !unlockedSet.has(key)) {
        throw new AppError(
          403,
          `Field "${key}" is a locked One-Time field and requires an approved Change Request before editing`,
          'FIELD_LOCKED',
          { fieldKey: key }
        );
      }
    }
  }
}
import {
  assertBranchInScope,
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
} from '../middleware/auth.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);

function decodeCursor(cursorStr) {
  if (!cursorStr) return null;
  try {
    const obj = JSON.parse(Buffer.from(String(cursorStr), 'base64url').toString('utf8'));
    if (obj && typeof obj.offset === 'number') return obj.offset;
    return null;
  } catch {
    return null;
  }
}

function encodeCursor(offset) {
  return Buffer.from(JSON.stringify({ offset }), 'utf8').toString('base64url');
}

// 1. Register List with status counts, "Who Needs to Act", incremental ?since=, and Cursor Pagination
export async function listRegistersHandler(req, res) {
  const params = [];
  const scope = buildBranchScopeClause(req.auth, 'b', params);
  const conds = [scope.clause];
  const branchIdParam = req.params.branchId || req.query.branchId;
  const includeSchema = req.query.includeSchema === 'true' || Boolean(req.params.branchId);

  if (branchIdParam) {
    params.push(branchIdParam);
    conds.push(`cr.branch_id = $${params.length}::uuid`);
  }
  if (req.query.regionId) {
    params.push(req.query.regionId);
    conds.push(`b.region_id = $${params.length}::uuid`);
  }
  if (req.query.status) {
    params.push(req.query.status);
    conds.push(`cr.lifecycle_status = $${params.length}`);
  }
  if (req.query.category) {
    params.push(req.query.category);
    conds.push(`p.category = $${params.length}`);
  }
  if (req.query.dueForRefresh === 'true') {
    conds.push('cr.due_for_refresh = true');
  }
  if (req.query.slaBreached === 'true') {
    conds.push('cr.ro_sla_breached = true');
  }
  if (req.query.repeatReturn === 'true') {
    conds.push('cr.return_count_90d >= 3');
  }
  if (req.query.since) {
    const parsedSince = new Date(String(req.query.since));
    if (!Number.isNaN(parsedSince.getTime())) {
      params.push(parsedSince.toISOString());
      conds.push(
        `(cr.updated_at > $${params.length}::timestamptz OR rv_latest.submitted_at > $${params.length}::timestamptz OR rd_latest.decided_at > $${params.length}::timestamptz)`
      );
    }
  }
  if (req.query.actor) {
    if (req.query.actor === 'BRANCH') {
      conds.push(
        "(cr.lifecycle_status IN ('NOT_CAPTURED', 'RETURNED_TO_BRANCH') OR cr.due_for_refresh = true)"
      );
    } else if (req.query.actor === 'RO') {
      conds.push("cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')");
    } else if (req.query.actor === 'HO') {
      conds.push('(cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)');
    }
  }
  if (req.query.search) {
    params.push(`%${req.query.search.trim()}%`);
    conds.push(
      `(cr.record_code ILIKE $${params.length} OR p.code ILIKE $${params.length} OR pv.title ILIKE $${params.length} OR COALESCE(pv.title_hi, '') ILIKE $${params.length} OR p.category ILIKE $${params.length} OR COALESCE(p.category_hi, '') ILIKE $${params.length} OR b.name ILIKE $${params.length} OR b.code ILIKE $${params.length} OR COALESCE(b.city, '') ILIKE $${params.length} OR r.code ILIKE $${params.length} OR r.name ILIKE $${params.length} OR COALESCE(b.attributes->>'ifsc', '') ILIKE $${params.length})`
    );
  }

  const limit = Math.min(Math.max(Number(req.query.limit || 500), 1), 1000);
  const offset = decodeCursor(req.query.cursor) ?? 0;

  params.push(req.auth.user.id);
  const userIdx = params.length;
  params.push(limit + 1);
  const limitIdx = params.length;
  params.push(offset);
  const offsetIdx = params.length;

  const whereSql = conds.join(' AND ');
  const schemaCols = includeSchema
    ? ', b.address AS branch_address, b.attributes AS branch_attributes, pv.guidance_text, pv.guidance_text_hi, pv.sample_photo_url, pv.fields_schema, rv_latest.field_responses AS latest_field_responses'
    : '';

  const rowsRes = await query(
    `SELECT cr.*,
            b.code AS branch_code, b.name AS branch_name, b.name_hi AS branch_name_hi,
            b.region_id, b.latitude AS branch_latitude, b.longitude AS branch_longitude,
            r.code AS region_code, r.name AS region_name,
            p.code AS parameter_code, p.category, p.category_hi,
            pv.version_number AS parameter_version_number,
            pv.title AS parameter_title, pv.title_hi AS parameter_title_hi,
            pv.is_critical, pv.weight, pv.rbi_circular_ref, pv.refresh_period_days${schemaCols},
            rv_latest.response_type AS latest_response_type,
            rv_latest.submitted_at AS latest_submitted_at,
            rv_latest.submitted_by AS latest_submitted_by,
            u_sub.full_name AS latest_submitted_by_name,
            rd_latest.decision_type AS last_decision_type,
            rd_latest.reason_code AS last_return_reason_code,
            rd_latest.comment AS last_decision_comment,
            rd_latest.decided_at AS last_decided_at,
            (SELECT COUNT(*)::int FROM evidence_files ef WHERE ef.record_version_id = cr.latest_version_id AND ef.has_flags = true) AS latest_flag_count,
            (SELECT status FROM record_drafts d WHERE d.record_id = cr.id AND d.user_id = $${userIdx}::uuid LIMIT 1) AS my_draft_status
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     JOIN regions r ON r.id = b.region_id
     JOIN parameters p ON p.id = cr.parameter_id
     JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
     LEFT JOIN record_versions rv_latest ON rv_latest.id = cr.latest_version_id
     LEFT JOIN users u_sub ON u_sub.id = rv_latest.submitted_by
     LEFT JOIN LATERAL (
       SELECT decision_type, reason_code, comment, decided_at
       FROM record_decisions
       WHERE record_id = cr.id
       ORDER BY decided_at DESC LIMIT 1
     ) rd_latest ON true
     WHERE ${whereSql}
     ORDER BY
       CASE WHEN cr.lifecycle_status = 'REFERRED_TO_RO' THEN 0
            WHEN cr.lifecycle_status = 'RETURNED_TO_BRANCH' THEN 1
            WHEN cr.due_for_refresh THEN 2
            WHEN cr.lifecycle_status = 'NOT_CAPTURED' THEN 3
            WHEN cr.lifecycle_status = 'PENDING_RO_CHECK' THEN 4
            ELSE 5 END,
       cr.updated_at DESC,
       cr.id ASC
     LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
    params
  );

  const hasMore = rowsRes.rows.length > limit;
  const items = hasMore ? rowsRes.rows.slice(0, limit) : rowsRes.rows;

  const scopeParams = [];
  const baseScope = buildBranchScopeClause(req.auth, 'b', scopeParams);
  if (branchIdParam) {
    scopeParams.push(branchIdParam);
  }
  const branchSummaryFilter = branchIdParam ? ` AND cr.branch_id = $${scopeParams.length}::uuid` : '';
  const countsRes = await query(
    `SELECT
       COUNT(*)::int AS total,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS not_captured,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'PENDING_RO_CHECK')::int AS pending_ro_check,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED')::int AS accepted,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION')::int AS accepted_with_observation,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS returned_to_branch,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'REFERRED_TO_RO')::int AS referred_to_ro,
       COUNT(*) FILTER (WHERE cr.lifecycle_status = 'WITHDRAWN')::int AS withdrawn,
       COUNT(*) FILTER (WHERE cr.due_for_refresh = true)::int AS due_for_refresh,
       COUNT(*) FILTER (WHERE cr.ro_sla_breached = true)::int AS sla_breached,
       COUNT(*) FILTER (WHERE cr.return_count_90d >= 3)::int AS repeat_returns_3x,
       COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('NOT_CAPTURED', 'RETURNED_TO_BRANCH') OR cr.due_for_refresh = true)::int AS action_branch,
       COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO'))::int AS action_ro,
       COUNT(*) FILTER (WHERE cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)::int AS action_ho
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     WHERE ${baseScope.clause}${branchSummaryFilter}`,
    scopeParams
  );

  const catParams = [];
  const catScope = buildBranchScopeClause(req.auth, 'b', catParams);
  const catRes = await query(
    `SELECT DISTINCT p.category, COALESCE(NULLIF(p.category_hi, ''), p.category) AS category_hi
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     JOIN parameters p ON p.id = cr.parameter_id
     WHERE ${catScope.clause}
     ORDER BY p.category ASC`,
    catParams
  );

  res.json({
    serverTime: new Date().toISOString(),
    records: items,
    summary: countsRes.rows[0],
    categories: catRes.rows.map((r) => r.category).filter(Boolean),
    categoryOptions: catRes.rows
      .filter((r) => r.category)
      .map((r) => ({ value: r.category, labelHi: r.category_hi || r.category })),
    pageInfo: {
      limit,
      hasMore,
      nextCursor: hasMore ? encodeCursor(offset + limit) : null,
    },
  });
}

router.get(
  '/hierarchy',
  requireAuth,
  asyncHandler(async (req, res) => {
    const filterParams = [];
    const scope = buildBranchScopeClause(req.auth, 'b', filterParams);
    const conds = [scope.clause, 'b.is_active = true'];
    const summaryFilterParams = [...filterParams];
    const summaryConds = [...conds];

    if (req.query.status) {
      filterParams.push(req.query.status);
      conds.push(`cr.lifecycle_status = $${filterParams.length}`);
    }
    if (req.query.category) {
      filterParams.push(req.query.category);
      conds.push(`p.category = $${filterParams.length}`);
    }
    if (req.query.actor) {
      if (req.query.actor === 'BRANCH') {
        conds.push("(cr.lifecycle_status IN ('NOT_CAPTURED', 'RETURNED_TO_BRANCH') OR cr.due_for_refresh = true)");
      } else if (req.query.actor === 'RO') {
        conds.push("cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')");
      } else if (req.query.actor === 'HO') {
        conds.push('(cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)');
      }
    }
    if (req.query.search) {
      filterParams.push(`%${String(req.query.search).trim()}%`);
      conds.push(
        `(r.code ILIKE $${filterParams.length} OR r.name ILIKE $${filterParams.length} OR b.code ILIKE $${filterParams.length} OR b.name ILIKE $${filterParams.length} OR COALESCE(b.city, '') ILIKE $${filterParams.length} OR COALESCE(b.attributes->>'ifsc', '') ILIKE $${filterParams.length} OR p.code ILIKE $${filterParams.length} OR COALESCE(pv.title, '') ILIKE $${filterParams.length} OR COALESCE(cr.record_code, '') ILIKE $${filterParams.length})`
      );
    }

    const regionsRes = await query(
      `SELECT r.id, r.code, r.name, r.name_hi,
              COUNT(DISTINCT b.id)::int AS "branchCount",
              COUNT(cr.id)::int AS total,
              COUNT(cr.id) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS "notCapCnt",
              COUNT(cr.id) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO'))::int AS "pendingRoCnt",
              COUNT(cr.id) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'))::int AS "acceptedCnt",
              COUNT(cr.id) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS "returnedCnt",
              COUNT(cr.id) FILTER (WHERE cr.ro_sla_breached = true)::int AS "slaBreachedCnt"
       FROM regions r
       JOIN branches b ON b.region_id = r.id
       LEFT JOIN compliance_records cr ON cr.branch_id = b.id
       LEFT JOIN parameters p ON p.id = cr.parameter_id
       LEFT JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE ${conds.join(' AND ')}
       GROUP BY r.id, r.code, r.name, r.name_hi
       ORDER BY r.code ASC`,
      filterParams
    );

    const totalBranchesInScope = regionsRes.rows.reduce((s, r) => s + r.branchCount, 0);
    const requestedRegionId = req.query.regionId ? String(req.query.regionId) : null;
    const includeBranches = Boolean(requestedRegionId) || totalBranchesInScope <= 120;

    let branches = [];
    if (includeBranches) {
      const brParams = [];
      const brScope = buildBranchScopeClause(req.auth, 'b', brParams);
      const brConds = [brScope.clause, 'b.is_active = true'];
      if (requestedRegionId) {
        brParams.push(requestedRegionId);
        brConds.push(`b.region_id = $${brParams.length}::uuid`);
      }
      if (req.query.status) {
        brParams.push(req.query.status);
        brConds.push(`cr.lifecycle_status = $${brParams.length}`);
      }
      if (req.query.category) {
        brParams.push(req.query.category);
        brConds.push(`p.category = $${brParams.length}`);
      }
      if (req.query.actor) {
        if (req.query.actor === 'BRANCH') {
          brConds.push("(cr.lifecycle_status IN ('NOT_CAPTURED', 'RETURNED_TO_BRANCH') OR cr.due_for_refresh = true)");
        } else if (req.query.actor === 'RO') {
          brConds.push("cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')");
        } else if (req.query.actor === 'HO') {
          brConds.push('(cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)');
        }
      }
      if (req.query.search) {
        brParams.push(`%${String(req.query.search).trim()}%`);
        brConds.push(
          `(b.code ILIKE $${brParams.length} OR b.name ILIKE $${brParams.length} OR COALESCE(b.city, '') ILIKE $${brParams.length} OR COALESCE(b.attributes->>'ifsc', '') ILIKE $${brParams.length} OR p.code ILIKE $${brParams.length} OR COALESCE(pv.title, '') ILIKE $${brParams.length} OR COALESCE(cr.record_code, '') ILIKE $${brParams.length})`
        );
      }

      const brRes = await query(
        `SELECT b.id, b.code, b.name, b.name_hi, b.region_id, r.code AS region_code, r.name AS region_name,
                b.city, b.attributes->>'ifsc' AS ifsc,
                COUNT(cr.id)::int AS total,
                COUNT(cr.id) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS "notCapCnt",
                COUNT(cr.id) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO'))::int AS "pendingRoCnt",
                COUNT(cr.id) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'))::int AS "acceptedCnt",
                COUNT(cr.id) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS "returnedCnt",
                COUNT(cr.id) FILTER (WHERE cr.ro_sla_breached = true)::int AS "slaBreachedCnt"
         FROM branches b
         JOIN regions r ON r.id = b.region_id
         LEFT JOIN compliance_records cr ON cr.branch_id = b.id
         LEFT JOIN parameters p ON p.id = cr.parameter_id
         LEFT JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         WHERE ${brConds.join(' AND ')}
         GROUP BY b.id, b.code, b.name, b.name_hi, b.region_id, r.code, r.name, b.city, b.attributes
         ORDER BY b.code ASC`,
        brParams
      );
      branches = brRes.rows;
    }

    const summaryRes = await query(
      `SELECT
         COUNT(*)::int AS total,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS not_captured,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'PENDING_RO_CHECK')::int AS pending_ro_check,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED')::int AS accepted,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION')::int AS accepted_with_observation,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS returned_to_branch,
         COUNT(*) FILTER (WHERE cr.lifecycle_status = 'REFERRED_TO_RO')::int AS referred_to_ro,
         COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('NOT_CAPTURED', 'RETURNED_TO_BRANCH') OR cr.due_for_refresh = true)::int AS action_branch,
         COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO'))::int AS action_ro,
         COUNT(*) FILTER (WHERE cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)::int AS action_ho
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       WHERE ${summaryConds.join(' AND ')}`,
      summaryFilterParams
    );

    const catRes = await query(
      `SELECT DISTINCT p.category, COALESCE(NULLIF(p.category_hi, ''), p.category) AS category_hi
       FROM parameters p
       WHERE p.tenant_id = $1::uuid
       ORDER BY p.category ASC`,
      [req.auth.tenantId]
    );

    res.json({
      serverTime: new Date().toISOString(),
      regions: regionsRes.rows,
      branches,
      summary: summaryRes.rows[0],
      categories: catRes.rows.map((r) => r.category),
      categoryOptions: catRes.rows
        .filter((r) => r.category)
        .map((r) => ({ value: r.category, labelHi: r.category_hi || r.category })),
      totalBranchesInScope,
    });
  })
);

router.get('/', requireAuth, asyncHandler(listRegistersHandler));

router.get(
  '/branches/:branchId/register',
  requireAuth,
  asyncHandler(async (req, res) => {
    await assertBranchInScope(req.auth, req.params.branchId);
    return listRegistersHandler(req, res);
  })
);

// 2. Detailed Single Compliance Record (Sets ETag for Optimistic Concurrency)
router.get(
  '/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    const recRes = await query(
      `SELECT cr.*,
              b.code AS branch_code, b.name AS branch_name, b.name_hi AS branch_name_hi,
              b.latitude AS branch_latitude, b.longitude AS branch_longitude, b.address AS branch_address,
              b.city AS branch_city, b.state AS branch_state, b.pincode AS branch_pincode,
              b.attributes AS branch_attributes,
              b.region_id, r.code AS region_code, r.name AS region_name,
              p.code AS parameter_code, p.category, p.category_hi,
              pv.version_number AS parameter_version_number, pv.title, pv.title_hi,
              pv.rbi_circular_ref, pv.guidance_text, pv.guidance_text_hi, pv.sample_photo_url,
              pv.is_critical, pv.weight, pv.refresh_period_days, pv.fields_schema
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.id = $1`,
      [req.params.id]
    );
    const record = recRes.rows[0];
    if (!record) throw new AppError(404, 'Compliance record not found', 'NOT_FOUND');

    await assertBranchInScope(req.auth, record.branch_id);

    const versionsRes = await query(
      `SELECT rv.*, u.full_name AS submitted_by_name, u.employee_code AS submitted_by_code,
              s.seat_code AS submitted_by_seat_code
       FROM record_versions rv
       JOIN users u ON u.id = rv.submitted_by
       LEFT JOIN seats s ON s.id = rv.submitted_by_seat_id
       WHERE rv.record_id = $1
       ORDER BY rv.version_number DESC`,
      [record.id]
    );

    const decisionsRes = await query(
      `SELECT rd.*, u.full_name AS actor_name, u.employee_code AS actor_code,
              s.seat_code AS actor_seat_code
       FROM record_decisions rd
       JOIN users u ON u.id = rd.actor_id
       LEFT JOIN seats s ON s.id = rd.actor_seat_id
       WHERE rd.record_id = $1
       ORDER BY rd.decided_at DESC`,
      [record.id]
    );

    const evidenceRes = await query(
      `SELECT ef.*, u.full_name AS uploaded_by_name
       FROM evidence_files ef
       JOIN users u ON u.id = ef.uploaded_by
       WHERE ef.record_id = $1
       ORDER BY ef.created_at DESC`,
      [record.id]
    );

    const draftRes = await query(
      'SELECT * FROM record_drafts WHERE record_id = $1 AND user_id = $2',
      [record.id, req.auth.user.id]
    );

    const obsRes = await query(
      `SELECT ao.*, u.full_name AS auditor_name, av.status AS visit_status
       FROM auditor_observations ao
       JOIN users u ON u.id = ao.auditor_user_id
       JOIN auditor_visits av ON av.id = ao.visit_id
       WHERE ao.record_id = $1
       ORDER BY ao.created_at DESC`,
      [record.id]
    );

    const fcrRes = await query(
      `SELECT fcr.*, ur.full_name AS requested_by_name, uro.full_name AS ro_recommended_by_name, uho.full_name AS ho_decided_by_name,
              ef.file_name AS supporting_file_name, ef.evidence_status AS supporting_evidence_status
       FROM field_change_requests fcr
       JOIN users ur ON ur.id = fcr.requested_by
       LEFT JOIN users uro ON uro.id = fcr.ro_recommended_by
       LEFT JOIN users uho ON uho.id = fcr.ho_decided_by
       LEFT JOIN evidence_files ef ON ef.id = fcr.supporting_evidence_id
       WHERE fcr.record_id = $1
       ORDER BY fcr.created_at DESC`,
      [record.id]
    );
    const enrichedChangeRequests = fcrRes.rows.map((r) => ({
      ...r,
      supporting_evidence_signed_url:
        r.supporting_evidence_id && r.supporting_evidence_status === 'VERIFIED'
          ? buildSignedEvidenceUrl({
              evidenceId: r.supporting_evidence_id,
              tenantId: req.auth.tenantId,
              userId: req.auth.user.id,
              seatId: req.auth.activeSeatId,
            })
          : null,
    }));
    const unlockedFieldKeys = fcrRes.rows
      .filter((r) => r.status === 'UNLOCKED' && (!r.unlocked_until || new Date(r.unlocked_until) > new Date()))
      .map((r) => r.field_key);
    const prefilledValues = computeBranchPrefillValues(record);

    const { settings } = await getActiveSettings(null, record.tenant_id);

    const signedEvidence = evidenceRes.rows.map((ev) => ({
      ...ev,
      signedUrl:
        ev.evidence_status === 'VERIFIED'
          ? buildSignedEvidenceUrl({
            evidenceId: ev.id,
            tenantId: req.auth.tenantId,
            userId: req.auth.user.id,
            seatId: req.auth.activeSeatId,
          })
          : null,
    }));

    res.setHeader('ETag', `"${record.version_lock}"`);
    res.json({
      record,
      versions: versionsRes.rows,
      decisions: decisionsRes.rows,
      evidence: signedEvidence,
      draft: draftRes.rows[0] || null,
      auditorObservations: obsRes.rows,
      prefilledValues,
      lockedFields: record.locked_one_time_fields || {},
      unlockedFieldKeys,
      changeRequests: enrichedChangeRequests,
      geofenceRadiusMeters: settings.geofenceRadiusMeters,
    });
  })
);

router.post(
  '/:id/field-change-requests',
  requireAuth,
  requireRoles('BRANCH_USER', 'SYSTEM_ADMIN'),
  asyncHandler(createFieldChangeRequestHandler)
);

function parseExpectedLock(req, bodyExpected) {
  const ifMatch = req.headers['if-match'];
  if (ifMatch !== undefined) {
    const cleaned = String(ifMatch).replaceAll('"', '').trim();
    const parsed = Number(cleaned);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return bodyExpected;
}

// 3. Validate Draft / Payload using shared validator
router.post(
  '/:id/validate',
  requireAuth,
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const recRes = await query(
      `SELECT cr.*, pv.fields_schema
       FROM compliance_records cr
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.id = $1`,
      [req.params.id]
    );
    const rec = recRes.rows[0];
    if (!rec) throw new AppError(404, 'Record not found', 'NOT_FOUND');
    await assertBranchInScope(req.auth, rec.branch_id);

    const errors = validateRecordSubmission({
      responseType: req.body.responseType,
      naReason: req.body.naReason,
      actionPlan: req.body.actionPlan,
      targetDate: req.body.targetDate,
      fieldResponses: req.body.fieldResponses || {},
      fieldsSchema: rec.fields_schema || [],
    });

    res.json({ valid: errors.length === 0, errors });
  })
);

// 4. Save Draft (tracks conflict state NEEDS_REVIEW if If-Match / baseVersionLock diverged)
router.put(
  '/:id/draft',
  requireAuth,
  requireRoles('BRANCH_USER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      baseVersionLock: z.number().int().optional(),
      responseType: z.enum(['COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT']).optional(),
      fieldResponses: z.record(z.any()).optional(),
      naReason: z.string().optional().nullable(),
      actionPlan: z.string().optional().nullable(),
      targetDate: z.string().optional().nullable(),
    });
    const body = schema.parse(req.body);
    const expectedLock = parseExpectedLock(req, body.baseVersionLock);

    const out = await withTransaction(async (client) => {
      const recRes = await client.query(
        `SELECT cr.*, pv.fields_schema
         FROM compliance_records cr
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         WHERE cr.id = $1 FOR UPDATE`,
        [req.params.id]
      );
      const rec = recRes.rows[0];
      if (!rec) throw new AppError(404, 'Record not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, rec.branch_id, client);
      await assertNoLockedOneTimeMutation(client, rec, body.fieldResponses || {});

      const validationErrors = body.responseType
        ? validateRecordSubmission({
          responseType: body.responseType,
          naReason: body.naReason,
          actionPlan: body.actionPlan,
          targetDate: body.targetDate,
          fieldResponses: body.fieldResponses || {},
          fieldsSchema: rec.fields_schema || [],
        })
        : [];

      const hasConflict = expectedLock !== undefined && expectedLock !== rec.version_lock;
      const status = hasConflict ? 'NEEDS_REVIEW' : 'DRAFT';
      const conflictDetails = hasConflict
        ? {
          expectedVersionLock: expectedLock,
          serverVersionLock: rec.version_lock,
          serverLifecycleStatus: rec.lifecycle_status,
          detectedAt: new Date().toISOString(),
        }
        : null;

      const upsert = await client.query(
        `INSERT INTO record_drafts (
          tenant_id, record_id, user_id, base_version_lock, status, response_type, field_responses,
          na_reason, action_plan, target_date, validation_errors, conflict_details, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
        ON CONFLICT (record_id, user_id)
        DO UPDATE SET
          base_version_lock = EXCLUDED.base_version_lock,
          status = EXCLUDED.status,
          response_type = EXCLUDED.response_type,
          field_responses = EXCLUDED.field_responses,
          na_reason = EXCLUDED.na_reason,
          action_plan = EXCLUDED.action_plan,
          target_date = EXCLUDED.target_date,
          validation_errors = EXCLUDED.validation_errors,
          conflict_details = EXCLUDED.conflict_details,
          updated_at = NOW()
        RETURNING *`,
        [
          rec.tenant_id,
          rec.id,
          req.auth.user.id,
          expectedLock ?? rec.version_lock,
          status,
          body.responseType ?? null,
          JSON.stringify(body.fieldResponses || {}),
          body.naReason ?? null,
          body.actionPlan ?? null,
          body.targetDate || null,
          JSON.stringify(validationErrors),
          conflictDetails ? JSON.stringify(conflictDetails) : null,
        ]
      );

      return { draft: upsert.rows[0], validationErrors, hasConflict };
    });

    res.json(out);
  })
);

async function submitRecordVersionCore(client, { req, recordId, body }) {
  const recRes = await client.query(
    `SELECT cr.*, b.region_id, b.code AS branch_code, b.name AS branch_name, b.address AS branch_address,
            b.attributes AS branch_attributes, r.code AS region_code, r.name AS region_name,
            pv.fields_schema, pv.title, p.code AS parameter_code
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

  const mergedFieldResponses = { ...(body.fieldResponses || {}) };
  await assertNoLockedOneTimeMutation(client, rec, mergedFieldResponses);

  // Carry forward locked one-time values & Branch Master prefill values automatically if omitted
  for (const [k, v] of Object.entries(rec.locked_one_time_fields || {})) {
    if (mergedFieldResponses[k] === undefined) mergedFieldResponses[k] = v;
  }
  const prefilled = computeBranchPrefillValues(rec);
  for (const [k, v] of Object.entries(prefilled)) {
    if (mergedFieldResponses[k] === undefined || mergedFieldResponses[k] === '') {
      mergedFieldResponses[k] = v;
    }
  }
  body.fieldResponses = mergedFieldResponses;

  const errors = validateRecordSubmission({
    responseType: body.responseType,
    naReason: body.naReason,
    actionPlan: body.actionPlan,
    targetDate: body.targetDate,
    fieldResponses: mergedFieldResponses,
    fieldsSchema: rec.fields_schema || [],
  });
  if (errors.length > 0) {
    throw new AppError(400, 'Submission validation failed', 'VALIDATION_ERROR', errors);
  }

  const expectedLock = parseExpectedLock(req, body.expectedVersionLock);
  const hasConflict =
    expectedLock !== undefined &&
    expectedLock !== rec.version_lock &&
    !body.forceResolveConflict;

  if (hasConflict) {
    const conflictDetails = {
      expectedVersionLock: expectedLock,
      serverVersionLock: rec.version_lock,
      serverLifecycleStatus: rec.lifecycle_status,
      detectedAt: new Date().toISOString(),
    };
    await client.query(
      `INSERT INTO record_drafts (
        tenant_id, record_id, user_id, base_version_lock, status, response_type, field_responses,
        na_reason, action_plan, target_date, validation_errors, conflict_details, updated_at
      ) VALUES ($1,$2,$3,$4,'NEEDS_REVIEW',$5,$6,$7,$8,$9,'[]'::jsonb,$10,NOW())
      ON CONFLICT (record_id, user_id)
      DO UPDATE SET
        status = 'NEEDS_REVIEW',
        response_type = EXCLUDED.response_type,
        field_responses = EXCLUDED.field_responses,
        na_reason = EXCLUDED.na_reason,
        action_plan = EXCLUDED.action_plan,
        target_date = EXCLUDED.target_date,
        conflict_details = EXCLUDED.conflict_details,
        updated_at = NOW()`,
      [
        rec.tenant_id,
        rec.id,
        req.auth.user.id,
        expectedLock,
        body.responseType,
        JSON.stringify(body.fieldResponses || {}),
        body.naReason ?? null,
        body.actionPlan ?? null,
        body.targetDate || null,
        JSON.stringify(conflictDetails),
      ]
    );
    return {
      conflict: true,
      status: 'NEEDS_REVIEW',
      conflictDetails,
      currentRecord: rec,
      recordId: rec.id,
    };
  }

  // Collect all attached evidence UUIDs and ensure all are VERIFIED in DB function
  const evidenceIds = new Set(Array.isArray(body.evidenceIds) ? body.evidenceIds : []);
  for (const val of Object.values(body.fieldResponses || {})) {
    if (Array.isArray(val)) {
      val.forEach((v) => {
        if (typeof v === 'string' && v.match(/^[0-9a-f-]{36}$/i)) evidenceIds.add(v);
      });
    } else if (typeof val === 'string' && val.match(/^[0-9a-f-]{36}$/i)) {
      evidenceIds.add(val);
    }
  }
  const evidenceArr = Array.from(evidenceIds);

  // Execute sanctioned DB transition function bcp.submit_version(...)
  const subRes = await client.query(
    `SELECT * FROM bcp.submit_version(
      $1::uuid, $2::varchar, $3::jsonb, $4::text, $5::text, $6::date,
      $7::uuid, $8::varchar, $9::timestamptz, $10::double precision,
      $11::double precision, $12::double precision, $13::varchar, $14::boolean, $15::uuid[], $16::uuid
    )`,
    [
      rec.id,
      body.responseType,
      JSON.stringify(body.fieldResponses || {}),
      body.naReason ?? null,
      body.actionPlan ?? null,
      body.targetDate || null,
      req.auth.user.id,
      body.submissionSource || 'WEB',
      body.clientCapturedAt || new Date().toISOString(),
      body.captureLatitude ?? null,
      body.captureLongitude ?? null,
      body.captureAccuracyM ?? null,
      body.deviceId || req.auth.deviceId || null,
      Boolean(body.forceResolveConflict),
      evidenceArr.length > 0 ? evidenceArr : null,
      req.auth.activeSeatId || null,
    ]
  );

  const txRow = subRes.rows[0];
  const verRes = await client.query('SELECT * FROM record_versions WHERE id = $1', [
    txRow.version_id,
  ]);
  const version = verRes.rows[0];

  await notifyRoleUsers(client, {
    tenantId: rec.tenant_id,
    roles: ['RO_CHECKER'],
    regionId: rec.region_id,
    eventType: 'SUBMITTED',
    title: `New Capture Pending Verification: ${rec.record_code}`,
    titleHi: `सत्यापन हेतु नया रिकॉर्ड: ${rec.record_code}`,
    message: `Branch ${rec.branch_code} submitted v${txRow.version_number} (${body.responseType}) for ${rec.parameter_code}.`,
    messageHi: `शाखा ${rec.branch_code} ने ${rec.parameter_code} का संस्करण v${txRow.version_number} जमा किया है।`,
    severity: 'INFO',
    entityType: 'compliance_records',
    entityId: rec.id,
  });

  await writeAuditLog(client, {
    tenantId: rec.tenant_id,
    actorUserId: req.auth.user.id,
    actorSeatId: req.auth.activeSeatId,
    actorRole: req.auth.activeRole,
    action: 'RECORD_VERSION_SUBMITTED',
    entityType: 'record_versions',
    entityId: version.id,
    branchId: rec.branch_id,
    regionId: rec.region_id,
    ipAddress: req.ip,
    payload: {
      recordCode: rec.record_code,
      versionNumber: txRow.version_number,
      responseType: body.responseType,
      submissionSource: body.submissionSource || 'WEB',
    },
  });

  return {
    conflict: false,
    version,
    lifecycleStatus: txRow.resulting_status,
    versionLock: txRow.new_version_lock,
  };
}

// 5. Submit Compliance Version (Idempotency-Key + If-Match / row_version 409 RECORD_CHANGED)
router.post(
  '/:id/submit',
  requireAuth,
  requireRoles('BRANCH_USER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      responseType: z.enum(['COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT']),
      fieldResponses: z.record(z.any()).default({}),
      evidenceIds: z.array(z.string().uuid()).optional(),
      naReason: z.string().optional().nullable(),
      actionPlan: z.string().optional().nullable(),
      targetDate: z.string().optional().nullable(),
      expectedVersionLock: z.number().int().optional(),
      forceResolveConflict: z.boolean().optional(),
      submissionSource: z.enum(['WEB', 'MOBILE', 'OFFLINE_SYNC']).optional(),
      clientCapturedAt: z.string().optional(),
      captureLatitude: z.number().optional().nullable(),
      captureLongitude: z.number().optional().nullable(),
      captureAccuracyM: z.number().optional().nullable(),
      deviceId: z.string().optional().nullable(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction((client) =>
      submitRecordVersionCore(client, { req, recordId: req.params.id, body })
    );

    if (out.conflict) {
      throw new AppError(
        409,
        'Record changed on server while offline; draft preserved as Needs Review',
        'RECORD_CHANGED',
        {
          status: 'NEEDS_REVIEW',
          conflictDetails: out.conflictDetails,
          currentRecord: out.currentRecord,
          recordId: out.recordId,
        }
      );
    }

    res.setHeader('ETag', `"${out.versionLock}"`);
    return res.status(201).json(out);
  })
);

// 6. Offline Sync Batch Queue Endpoint
router.post(
  '/sync-batch',
  requireAuth,
  requireRoles('BRANCH_USER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      items: z.array(
        z.object({
          localQueueId: z.string(),
          recordId: z.string().uuid(),
          responseType: z.enum(['COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT']),
          fieldResponses: z.record(z.any()).default({}),
          evidenceIds: z.array(z.string().uuid()).optional(),
          naReason: z.string().optional().nullable(),
          actionPlan: z.string().optional().nullable(),
          targetDate: z.string().optional().nullable(),
          expectedVersionLock: z.number().int().optional(),
          clientCapturedAt: z.string().optional(),
          captureLatitude: z.number().optional().nullable(),
          captureLongitude: z.number().optional().nullable(),
          captureAccuracyM: z.number().optional().nullable(),
        })
      ),
    });
    const { items } = schema.parse(req.body);
    const results = [];

    for (const item of items) {
      try {
        const resItem = await withTransaction((client) =>
          submitRecordVersionCore(client, {
            req,
            recordId: item.recordId,
            body: { ...item, submissionSource: 'OFFLINE_SYNC' },
          })
        );
        results.push({ localQueueId: item.localQueueId, ...resItem });
      } catch (err) {
        results.push({
          localQueueId: item.localQueueId,
          error: true,
          code: err.code || 'SYNC_ERROR',
          message: err.message,
          details: err.details || null,
        });
      }
    }

    res.json({ results });
  })
);

// 7. Point-in-time branch compliance statement preview JSON
router.get(
  '/branch/:branchId/statement',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { branchId } = req.params;
    await assertBranchInScope(req.auth, branchId);
    const asOf = req.query.asOf || new Date().toISOString();

    const rowsRes = await query(
      `SELECT cr.id, cr.record_code, p.code AS parameter_code, p.category, pv.title, pv.is_critical,
              (
                SELECT jsonb_build_object(
                  'version_number', rv.version_number,
                  'response_type', rv.response_type,
                  'submitted_at', rv.submitted_at
                )
                FROM record_versions rv
                WHERE rv.record_id = cr.id AND rv.submitted_at <= $2::timestamptz
                ORDER BY rv.version_number DESC LIMIT 1
              ) AS version_as_of,
              (
                SELECT jsonb_build_object(
                  'decision_type', rd.decision_type,
                  'resulting_status', rd.resulting_status,
                  'decided_at', rd.decided_at
                )
                FROM record_decisions rd
                WHERE rd.record_id = cr.id AND rd.decided_at <= $2::timestamptz
                ORDER BY rd.decided_at DESC LIMIT 1
              ) AS decision_as_of
       FROM compliance_records cr
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.branch_id = $1 AND cr.created_at <= $2::timestamptz
       ORDER BY p.category, p.code`,
      [branchId, asOf]
    );

    res.json({ branchId, asOf, items: rowsRes.rows });
  })
);

export default router;
