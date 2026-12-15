import express from 'express';
import { query } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import {
  computeBranchScore,
  computeScopeDashboardScores,
  computeScoreTrends,
} from '../services/scoringService.js';
import {
  assertBranchInScope,
  buildBranchScopeClause,
  requireAuth,
  requireTenantContext,
} from '../middleware/auth.js';

const router = express.Router();

// 1. Live or Point-in-Time Executive / Scope Scoring Dashboard
router.get(
  '/dashboard',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const asOf = req.query.asOf ? new Date(String(req.query.asOf)).toISOString() : new Date().toISOString();
    const regionId = req.query.regionId ? String(req.query.regionId) : null;

    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);
    const scopedBranchesRes = await query(
      `SELECT b.id FROM branches b WHERE b.is_active = true AND ${scope.clause}`,
      params
    );
    const scopedBranchIds = scopedBranchesRes.rows.map((r) => r.id);

    const dashboard = await computeScopeDashboardScores({
      tenantId: req.auth.tenantId,
      branchIds: scopedBranchIds,
      regionId,
      asOf,
      includeBranchCategories: false,
    });
    const trends = await computeScoreTrends({
      tenantId: req.auth.tenantId,
      branchIds: scopedBranchIds,
      points: 6,
    });

    res.json({
      ...dashboard,
      trends,
    });
  })
);

// 2. Branch Score + Full Photo Drill-down for HO Viewer / Management / Branch User
router.get(
  '/branches/:branchId',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const { branchId } = req.params;
    await assertBranchInScope(req.auth, branchId);
    const asOf = req.query.asOf ? new Date(String(req.query.asOf)).toISOString() : new Date().toISOString();

    const branchRes = await query(
      `SELECT b.*, r.code AS region_code, r.name AS region_name
       FROM branches b JOIN regions r ON r.id = b.region_id WHERE b.id = $1 AND b.tenant_id = $2::uuid`,
      [branchId, req.auth.tenantId]
    );
    if (!branchRes.rows[0]) throw new AppError(404, 'Branch not found', 'NOT_FOUND');

    const score = await computeBranchScore(branchId, asOf, req.auth.tenantId);

    // Drill-down: every record with latest accepted / latest captured version & attached evidence photos
    const drillRes = await query(
      `SELECT cr.id AS record_id, cr.record_code, cr.lifecycle_status, cr.due_for_refresh,
              p.code AS parameter_code, p.category, pv.title AS parameter_title, pv.is_critical, pv.weight,
              rv.id AS version_id, rv.version_number, rv.response_type, rv.submitted_at,
              (SELECT COALESCE(json_agg(ef.* ORDER BY ef.created_at DESC), '[]'::json)
               FROM evidence_files ef
               WHERE ef.record_version_id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)) AS evidence
       FROM compliance_records cr
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)
       WHERE cr.branch_id = $1
       ORDER BY p.category, p.code`,
      [branchId]
    );

    res.json({
      branch: branchRes.rows[0],
      score,
      drillDownRecords: drillRes.rows,
    });
  })
);

export default router;
