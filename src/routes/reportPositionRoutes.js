import express from 'express';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { writeAuditLog } from '../services/auditService.js';
import { processReportJob } from '../services/reportService.js';
import {
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
} from '../middleware/auth.js';
import {
  buildPortalRecordUrl,
  generateStandardWorkbookBuffer,
} from '../services/excelExportService.js';
import {
  generateCompliancePositionWorkbook,
  getCompliancePositionDrilldownRecords,
  getCompliancePositionNode,
} from '../services/compliancePositionService.js';
import { computeScopeDashboardScores } from '../services/scoringService.js';

const router = express.Router();

// Super Admin platform-level tenant export runs before requireTenantContext
router.get(
  '/exports/tenants.xlsx',
  requireAuth,
  asyncHandler(async (req, res) => {
    if (req.auth.activeRole !== 'SUPER_ADMIN' || !req.auth.isSuperAdmin) {
      throw new AppError(403, 'Platform Super Admin access required', 'FORBIDDEN');
    }
    const tRes = await query(
      `SELECT t.code, t.name, t.status, t.contact_email, t.created_at, u.*
       FROM tenants t
       CROSS JOIN LATERAL bcp.get_tenant_usage_counts(t.id) u
       ORDER BY t.created_at ASC`
    );
    const columns = [
      { header: 'Tenant Code', width: 16 },
      { header: 'Bank / Tenant Name', width: 28 },
      { header: 'Status', width: 14 },
      { header: 'Contact Email', width: 26 },
      { header: 'Regions', type: 'int', width: 12 },
      { header: 'Branches', type: 'int', width: 12 },
      { header: 'Users', type: 'int', width: 12 },
      { header: 'Parameters', type: 'int', width: 12 },
      { header: 'Records', type: 'int', width: 14 },
      { header: 'Created At', type: 'date', width: 14 },
    ];
    const rows = tRes.rows.map((r) => [
      r.code,
      r.name,
      r.status,
      r.contact_email || '-',
      Number(r.regions_count || 0),
      Number(r.branches_count || 0),
      Number(r.users_count || 0),
      Number(r.parameters_count || 0),
      Number(r.records_count || 0),
      new Date(r.created_at),
    ]);
    const built = await generateStandardWorkbookBuffer([
      {
        sheetName: 'Platform Tenants',
        bankName: 'Branch Compliance Platform (Multi-Tenant)',
        reportTitle: 'Platform Tenants & Isolation Summary',
        auth: req.auth,
        filtersSummary: 'All Platform Tenants',
        asOnDate: new Date(),
        columns,
        rows,
      },
    ]);
    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: null,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'MODULE_EXCEL_EXPORTED',
        entityType: 'exports',
        entityId: 'tenants',
        ipAddress: req.ip,
        payload: { module: 'tenants', rowCount: rows.length, sha256: built.sha256 },
      })
    );
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="bcp-tenants-${new Date().toISOString().slice(0, 10)}.xlsx"`
    );
    res.setHeader('X-Export-Hash', built.sha256);
    res.send(built.buffer);
  })
);

router.use(requireAuth, requireTenantContext);

function parsePositionParams(q = {}) {
  return {
    hierarchy: typeof q.hierarchy === 'string' && q.hierarchy ? q.hierarchy : 'PARAMETER_RO_BRANCH',
    parentCategory: typeof q.parentCategory === 'string' && q.parentCategory ? q.parentCategory : null,
    parentParameterId:
      typeof q.parentParameterId === 'string' && q.parentParameterId ? q.parentParameterId : null,
    parentRegionId: typeof q.parentRegionId === 'string' && q.parentRegionId ? q.parentRegionId : null,
    parentBranchId: typeof q.parentBranchId === 'string' && q.parentBranchId ? q.parentBranchId : null,
    filters: {
      regionId: typeof q.regionId === 'string' && q.regionId ? q.regionId : null,
      branchId: typeof q.branchId === 'string' && q.branchId ? q.branchId : null,
      category: typeof q.category === 'string' && q.category ? q.category : null,
      parameterId: typeof q.parameterId === 'string' && q.parameterId ? q.parameterId : null,
      parameterIds: typeof q.parameterIds === 'string' && q.parameterIds ? q.parameterIds : null,
      isCritical: q.isCritical,
      branchCategory: typeof q.branchCategory === 'string' && q.branchCategory ? q.branchCategory : null,
      status: typeof q.status === 'string' && q.status ? q.status : null,
      onlyPending: q.onlyPending,
      search: typeof q.search === 'string' ? q.search : '',
      asOfDate: typeof q.asOfDate === 'string' && q.asOfDate ? q.asOfDate : null,
    },
  };
}

// 1. Hierarchical Compliance Position Tree / Drill-Down (PD-23 to PD-29)
router.get(
  '/compliance-position',
  asyncHandler(async (req, res) => {
    const opts = parsePositionParams(req.query);
    const data = await getCompliancePositionNode({
      auth: req.auth,
      ...opts,
    });
    res.json(data);
  })
);

// 2. Clickable Metric Bucket / Leaf Record Drill-Down with Signed Evidence URLs (PD-28)
router.get(
  '/compliance-position/records',
  asyncHandler(async (req, res) => {
    const opts = parsePositionParams(req.query);
    const metricBucket =
      typeof req.query.metricBucket === 'string' && req.query.metricBucket
        ? req.query.metricBucket
        : null;
    const limit = Math.min(Math.max(Number(req.query.limit || 200), 1), 1000);
    const offset = Math.max(Number(req.query.offset || 0), 0);

    const out = await getCompliancePositionDrilldownRecords({
      auth: req.auth,
      filters: opts.filters,
      parentCategory: opts.parentCategory,
      parentParameterId: opts.parentParameterId,
      parentRegionId: opts.parentRegionId,
      parentBranchId: opts.parentBranchId,
      metricBucket,
      limit,
      offset,
    });
    res.json(out);
  })
);

async function queueLargeExportJob(req, { reportType, params, estimatedRows }) {
  const scopeRegionId =
    req.auth.activeRole === 'RO_CHECKER'
      ? req.auth.regionId
      : params?.regionId || null;
  const scopeBranchIds =
    req.auth.activeRole === 'BRANCH_USER' || req.auth.activeRole === 'AUDITOR'
      ? req.auth.allowedBranchIds || []
      : params?.branchId
        ? [params.branchId]
        : null;

  const job = await withTransaction(async (client) => {
    const ins = await client.query(
      `INSERT INTO report_jobs (
        tenant_id, report_type, format, params, requested_by, scope_role, scope_region_id, scope_branch_ids, status
      ) VALUES ($1,$2,'XLSX',$3,$4,$5,$6,$7,'QUEUED') RETURNING *`,
      [
        req.auth.tenantId,
        reportType,
        JSON.stringify({
          ...params,
          estimatedRows,
          requestedByName: req.auth.user.fullName,
          requestedBySeat: req.auth.activeSeat?.seatCode || req.auth.activeRole,
        }),
        req.auth.user.id,
        req.auth.activeRole,
        scopeRegionId,
        scopeBranchIds,
      ]
    );
    await writeAuditLog(client, {
      tenantId: req.auth.tenantId,
      actorUserId: req.auth.user.id,
      actorSeatId: req.auth.activeSeatId,
      actorRole: req.auth.activeRole,
      action: 'EXCEL_EXPORT_QUEUED',
      entityType: 'report_jobs',
      entityId: ins.rows[0].id,
      regionId: scopeRegionId,
      ipAddress: req.ip,
      payload: { reportType, estimatedRows },
    });
    return ins.rows[0];
  });

  setImmediate(() => {
    processReportJob(job.id).catch((err) => {
      console.error('[excel-export] Background job failed:', err.message);
    });
  });

  return job;
}

// 3. Compliance Position Excel Export (single / multi / detailed_records + >10k async queue PD-27, PD-30..33)
router.get(
  '/compliance-position/export.xlsx',
  asyncHandler(async (req, res) => {
    const opts = parsePositionParams(req.query);
    const mode = ['single', 'multi', 'detailed_records'].includes(String(req.query.mode))
      ? String(req.query.mode)
      : 'single';

    const result = await generateCompliancePositionWorkbook({
      auth: req.auth,
      hierarchy: opts.hierarchy,
      mode,
      filters: opts.filters,
    });

    if (result.queueAsync) {
      const job = await queueLargeExportJob(req, {
        reportType: 'COMPLIANCE_POSITION',
        params: { ...opts, mode },
        estimatedRows: result.estimatedRows,
      });
      return res.status(202).json({
        queued: true,
        message: `Export exceeds 10,000 rows (${result.estimatedRows}). Generating in background; you will receive a notification with a 24h download link.`,
        estimatedRows: result.estimatedRows,
        job,
      });
    }

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'COMPLIANCE_POSITION_EXPORTED',
        entityType: 'report_jobs',
        ipAddress: req.ip,
        payload: { hierarchy: opts.hierarchy, mode, rowCount: result.rowCount, sha256: result.sha256 },
      })
    );

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="compliance-position-${mode}-${new Date().toISOString().slice(0, 10)}.xlsx"`
    );
    res.setHeader('X-Export-Hash', result.sha256);
    return res.send(result.buffer);
  })
);

// 4. Universal Module Excel Export Endpoint for Every Portal Screen (PD-30 to PD-34)
router.get(
  '/exports/:module.xlsx',
  asyncHandler(async (req, res) => {
    const mod = String(req.params.module || '').toLowerCase();
    const tenantName = req.auth.activeTenant?.name || 'Branch Compliance Portal';
    const qFilters = Object.entries(req.query || {})
      .filter(([, v]) => v !== '' && v !== undefined)
      .map(([k, v]) => `${k}=${v}`)
      .join(' | ') || 'None';

    let columns = [];
    let rows = [];
    let title = 'Portal Export';
    let sheetName = 'Export';
    let totalsRow = null;

    if (mod === 'register') {
      const params = [];
      const scope = buildBranchScopeClause(req.auth, 'b', params);
      const conds = [scope.clause, 'b.is_active = true'];
      if (req.query.regionId) {
        params.push(String(req.query.regionId));
        conds.push(`b.region_id = $${params.length}::uuid`);
      }
      if (req.query.branchId) {
        params.push(String(req.query.branchId));
        conds.push(`b.id = $${params.length}::uuid`);
      }
      if (req.query.category) {
        params.push(String(req.query.category));
        conds.push(`p.category = $${params.length}`);
      }
      if (req.query.status) {
        params.push(String(req.query.status));
        conds.push(`cr.lifecycle_status = $${params.length}`);
      }

      const cntRes = await query(
        `SELECT COUNT(*)::int AS cnt
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         JOIN parameters p ON p.id = cr.parameter_id
         WHERE ${conds.join(' AND ')}`,
        params
      );
      if (cntRes.rows[0].cnt > 10000) {
        const job = await queueLargeExportJob(req, {
          reportType: 'EXCEL_EXPORT',
          params: { module: 'register', filters: req.query },
          estimatedRows: cntRes.rows[0].cnt,
        });
        return res.status(202).json({ queued: true, estimatedRows: cntRes.rows[0].cnt, job });
      }

      const dataRes = await query(
        `SELECT cr.id, cr.record_code, b.code AS branch_code, b.name AS branch_name,
                r.name AS region_name, p.category, p.code AS parameter_code, pv.title,
                pv.is_critical, cr.lifecycle_status, rv.response_type, cr.latest_version_number,
                cr.last_submitted_at, cr.due_for_refresh, cr.refresh_due_date
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         JOIN regions r ON r.id = b.region_id
         JOIN parameters p ON p.id = cr.parameter_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         LEFT JOIN record_versions rv ON rv.id = cr.latest_version_id
         WHERE ${conds.join(' AND ')}
         ORDER BY r.code, b.code, p.category, p.code`,
        params
      );
      title = 'Compliance Register Export';
      sheetName = 'Compliance Register';
      columns = [
        { header: 'Record Code', width: 22 },
        { header: 'Region', width: 18 },
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Category', width: 20 },
        { header: 'Parameter Code', width: 15 },
        { header: 'Parameter Title', width: 32 },
        { header: 'Critical', width: 10 },
        { header: 'Status', width: 22 },
        { header: 'Response Type', width: 16 },
        { header: 'Version', type: 'int', width: 10 },
        { header: 'Submitted At', type: 'datetime', width: 18 },
        { header: 'Due Refresh', width: 12 },
        { header: 'Refresh Due Date', type: 'date', width: 14 },
        { header: 'Portal Link', width: 28 },
      ];
      rows = dataRes.rows.map((r) => [
        { text: r.record_code, hyperlink: buildPortalRecordUrl(r.id) },
        r.region_name,
        r.branch_code,
        r.branch_name,
        r.category,
        r.parameter_code,
        r.title,
        r.is_critical ? 'YES' : 'NO',
        r.lifecycle_status,
        r.response_type || '-',
        Number(r.latest_version_number || 0),
        r.last_submitted_at ? new Date(r.last_submitted_at) : '',
        r.due_for_refresh ? 'YES' : 'NO',
        r.refresh_due_date ? new Date(r.refresh_due_date) : '',
        { text: `Open ${r.record_code}`, hyperlink: buildPortalRecordUrl(r.id) },
      ]);
    } else if (mod === 'scoreboard') {
      const params = [];
      const scope = buildBranchScopeClause(req.auth, 'b', params);
      const bRes = await query(`SELECT b.id FROM branches b WHERE b.is_active = true AND ${scope.clause}`, params);
      const dash = await computeScopeDashboardScores({
        tenantId: req.auth.tenantId,
        branchIds: bRes.rows.map((b) => b.id),
        includeBranchCategories: false,
      });
      title = 'Branch Compliance Scoreboard Export';
      sheetName = 'Scoreboard';
      columns = [
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 26 },
        { header: 'Region', width: 20 },
        { header: 'Tier', width: 12 },
        { header: 'Score (%)', type: 'percent', width: 13 },
        { header: 'Grade', width: 10 },
        { header: 'Accepted', type: 'int', width: 12 },
        { header: 'Total Records', type: 'int', width: 14 },
        { header: 'Critical Gaps', type: 'int', width: 14 },
      ];
      rows = (dash.branches || []).map((b) => [
        b.code,
        b.name,
        b.region_name || '',
        b.category || '',
        Number(b.score || 0),
        b.grade || 'C',
        Number(b.acceptedCount || 0),
        Number(b.totalApplicable || 0),
        Number(b.criticalGapCount || 0),
      ]);
    } else if (mod === 'ro-queue') {
      if (!['RO_CHECKER', 'HO_SUPERVISOR', 'SYSTEM_ADMIN'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'Role not permitted to export RO Queue', 'FORBIDDEN');
      }
      const params = [];
      const scope = buildBranchScopeClause(req.auth, 'b', params);
      const qRes = await query(
        `SELECT cr.id, cr.record_code, b.code AS branch_code, b.name AS branch_name,
                r.name AS region_name, p.category, pv.title, cr.lifecycle_status,
                cr.latest_version_number, cr.ro_sla_breached, cr.last_submitted_at
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         JOIN regions r ON r.id = b.region_id
         JOIN parameters p ON p.id = cr.parameter_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         WHERE ${scope.clause} AND cr.lifecycle_status IN ('PENDING_RO_CHECK','REFERRED_TO_RO')
         ORDER BY cr.ro_sla_breached DESC, cr.last_submitted_at ASC`,
        params
      );
      title = 'RO Verification Queue Export';
      sheetName = 'RO Queue';
      columns = [
        { header: 'Record Code', width: 22 },
        { header: 'Region', width: 18 },
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Category', width: 20 },
        { header: 'Parameter', width: 32 },
        { header: 'Queue Status', width: 20 },
        { header: 'Version', type: 'int', width: 10 },
        { header: 'SLA Breached', width: 13 },
        { header: 'Submitted At', type: 'datetime', width: 18 },
      ];
      rows = qRes.rows.map((r) => [
        { text: r.record_code, hyperlink: buildPortalRecordUrl(r.id) },
        r.region_name,
        r.branch_code,
        r.branch_name,
        r.category,
        r.title,
        r.lifecycle_status,
        Number(r.latest_version_number || 0),
        r.ro_sla_breached ? 'YES' : 'NO',
        r.last_submitted_at ? new Date(r.last_submitted_at) : '',
      ]);
    } else if (mod === 'ho-alerts') {
      if (!['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'HO access required for Supervision Alerts export', 'FORBIDDEN');
      }
      const aRes = await query(
        `SELECT cr.id, cr.record_code, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
                pv.title, cr.lifecycle_status, cr.return_count_90d, cr.ro_sla_breached, cr.last_submitted_at
         FROM compliance_records cr
         JOIN branches b ON b.id = cr.branch_id
         JOIN regions r ON r.id = b.region_id
         JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
         WHERE cr.tenant_id = $1::uuid AND (cr.return_count_90d >= 3 OR cr.ro_sla_breached = true)
         ORDER BY cr.return_count_90d DESC, cr.ro_sla_breached DESC`,
        [req.auth.tenantId]
      );
      title = 'HO Supervisory Alerts (Repeat Returns & SLA Breaches)';
      sheetName = 'HO Alerts';
      columns = [
        { header: 'Record Code', width: 22 },
        { header: 'Region', width: 18 },
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Parameter', width: 30 },
        { header: 'Status', width: 20 },
        { header: 'Returns (90d)', type: 'int', width: 14 },
        { header: 'SLA Breached', width: 13 },
        { header: 'Submitted At', type: 'datetime', width: 18 },
      ];
      rows = aRes.rows.map((r) => [
        { text: r.record_code, hyperlink: buildPortalRecordUrl(r.id) },
        r.region_name,
        r.branch_code,
        r.branch_name,
        r.title,
        r.lifecycle_status,
        Number(r.return_count_90d || 0),
        r.ro_sla_breached ? 'YES' : 'NO',
        r.last_submitted_at ? new Date(r.last_submitted_at) : '',
      ]);
    } else if (mod === 'auditor-observations') {
      const params = [];
      const scope = buildBranchScopeClause(req.auth, 'b', params);
      const oRes = await query(
        `SELECT ao.*, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
                u.full_name AS auditor_name, cr.record_code
         FROM auditor_observations ao
         JOIN branches b ON b.id = ao.branch_id
         JOIN regions r ON r.id = b.region_id
         JOIN users u ON u.id = ao.auditor_user_id
         LEFT JOIN compliance_records cr ON cr.id = ao.record_id
         WHERE ${scope.clause}
         ORDER BY ao.created_at DESC`,
        params
      );
      title = 'Auditor Observations Export';
      sheetName = 'Auditor Observations';
      columns = [
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Region', width: 18 },
        { header: 'Record Code', width: 22 },
        { header: 'Severity', width: 12 },
        { header: 'Title', width: 32 },
        { header: 'Auditor', width: 20 },
        { header: 'Frozen', width: 10 },
        { header: 'HO Decision', width: 18 },
        { header: 'Logged At', type: 'datetime', width: 18 },
      ];
      rows = oRes.rows.map((r) => [
        r.branch_code,
        r.branch_name,
        r.region_name,
        r.record_id ? { text: r.record_code || 'OPEN', hyperlink: buildPortalRecordUrl(r.record_id) } : 'BRANCH_LEVEL',
        r.severity,
        r.title,
        r.auditor_name,
        r.is_frozen ? 'YES' : 'NO',
        r.ho_decision,
        r.created_at ? new Date(r.created_at) : '',
      ]);
    } else if (mod === 'audit-logs') {
      if (!['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'Insufficient role to export audit logs', 'FORBIDDEN');
      }
      const lRes = await query(
        `SELECT al.id, al.action, al.entity_type, al.entity_id, al.actor_role,
                u.full_name AS actor_name, s.seat_code AS actor_seat_code,
                al.entry_hash, al.created_at
         FROM audit_logs al
         LEFT JOIN users u ON u.id = al.actor_user_id
         LEFT JOIN seats s ON s.id = al.actor_seat_id
         WHERE al.tenant_id = $1::uuid
         ORDER BY al.id DESC
         LIMIT 10000`,
        [req.auth.tenantId]
      );
      title = 'Tamper-Evident Audit Trail Export';
      sheetName = 'Audit Logs';
      columns = [
        { header: 'Entry #', type: 'int', width: 12 },
        { header: 'Timestamp', type: 'datetime', width: 18 },
        { header: 'Action', width: 28 },
        { header: 'Actor', width: 22 },
        { header: 'Seat ID', width: 20 },
        { header: 'Role', width: 16 },
        { header: 'Entity Type', width: 20 },
        { header: 'Entity ID', width: 24 },
        { header: 'Entry Hash', width: 32 },
      ];
      rows = lRes.rows.map((r) => [
        Number(r.id),
        new Date(r.created_at),
        r.action,
        r.actor_name || 'System',
        r.actor_seat_code || '-',
        r.actor_role || '-',
        r.entity_type,
        r.entity_id || '-',
        r.entry_hash,
      ]);
    } else if (mod === 'seats') {
      if (!['SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'RO_CHECKER'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'Role not permitted to export Seats', 'FORBIDDEN');
      }
      const params = [req.auth.tenantId];
      let regSql = '';
      if (req.auth.activeRole === 'RO_CHECKER') {
        params.push(req.auth.regionId);
        regSql = `AND COALESCE(s.scope_region_id, b.region_id) = $2::uuid`;
      }
      const sRes = await query(
        `SELECT s.seat_code, s.title, s.role, s.scope_type, r.name AS region_name, b.code AS branch_code, b.name AS branch_name,
                u.employee_code AS holder_emp, u.full_name AS holder_name, u.phone AS holder_phone,
                sh.valid_from, sh.valid_to
         FROM seats s
         LEFT JOIN branches b ON b.id = s.scope_branch_id
         LEFT JOIN regions r ON r.id = COALESCE(s.scope_region_id, b.region_id)
         LEFT JOIN seat_holdings sh
           ON sh.seat_id = s.id AND sh.is_active = true
          AND sh.valid_from <= NOW() AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
         LEFT JOIN users u ON u.id = sh.person_id
         WHERE s.tenant_id = $1::uuid AND s.is_active = true ${regSql}
         ORDER BY s.scope_type, r.code NULLS FIRST, b.code NULLS FIRST, s.seat_code`,
        params
      );
      title = 'Functional Seats & Current Occupants Roster';
      sheetName = 'Seats Roster';
      columns = [
        { header: 'Seat Code', width: 20 },
        { header: 'Seat Title', width: 32 },
        { header: 'Role', width: 16 },
        { header: 'Scope', width: 12 },
        { header: 'Region', width: 18 },
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Status', width: 12 },
        { header: 'Holder Emp Code', width: 16 },
        { header: 'Holder Name', width: 24 },
        { header: 'Holder Mobile', width: 16 },
        { header: 'Held Since', type: 'date', width: 14 },
      ];
      rows = sRes.rows.map((r) => [
        r.seat_code,
        r.title,
        r.role,
        r.scope_type,
        r.region_name || '-',
        r.branch_code || '-',
        r.branch_name || '-',
        r.holder_name ? 'OCCUPIED' : 'VACANT',
        r.holder_emp || '-',
        r.holder_name || 'VACANT',
        r.holder_phone || '-',
        r.valid_from ? new Date(r.valid_from) : '',
      ]);
    } else if (mod === 'approvals') {
      if (!['SYSTEM_ADMIN', 'HO_APPROVER', 'HO_SUPERVISOR', 'HO_VIEWER', 'SUPER_ADMIN'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'Role not permitted to export Approvals', 'FORBIDDEN');
      }
      const pRes = await query(
        `SELECT 'PARAMETER' AS item_type, p.code AS item_code, pv.version_number, pv.title, p.category,
                pv.status, u.full_name AS submitted_by_name, pv.created_at AS submitted_at
         FROM parameter_versions pv
         JOIN parameters p ON p.id = pv.parameter_id
         LEFT JOIN users u ON u.id = pv.submitted_by
         WHERE pv.tenant_id = $1::uuid AND pv.status IN ('PENDING_APPROVAL','ACTIVE','REJECTED')
         ORDER BY CASE WHEN pv.status = 'PENDING_APPROVAL' THEN 0 ELSE 1 END, pv.created_at DESC NULLS LAST
         LIMIT 2000`,
        [req.auth.tenantId]
      );
      const sRes = await query(
        `SELECT 'SETTINGS' AS item_type, 'SYSTEM_SETTINGS' AS item_code, sv.version_number,
                COALESCE(NULLIF(sv.change_summary, ''), 'System Settings Update') AS title, 'Settings' AS category,
                sv.status, u.full_name AS submitted_by_name, sv.created_at AS submitted_at
         FROM system_settings_versions sv
         LEFT JOIN users u ON u.id = sv.submitted_by
         WHERE sv.tenant_id = $1::uuid
         ORDER BY sv.version_number DESC
         LIMIT 200`,
        [req.auth.tenantId]
      );
      const merged = [...pRes.rows, ...sRes.rows];
      title = 'Maker-Checker Approvals Register (Parameters & Settings)';
      sheetName = 'Approvals';
      columns = [
        { header: 'Type', width: 14 },
        { header: 'Code', width: 18 },
        { header: 'Version', type: 'int', width: 10 },
        { header: 'Title / Summary', width: 34 },
        { header: 'Category', width: 20 },
        { header: 'Status', width: 20 },
        { header: 'Submitted By', width: 22 },
        { header: 'Submitted At', type: 'datetime', width: 19 },
      ];
      rows = merged.map((r) => [
        r.item_type,
        r.item_code,
        Number(r.version_number || 1),
        r.title,
        r.category,
        r.status,
        r.submitted_by_name || '-',
        r.submitted_at ? new Date(r.submitted_at) : '',
      ]);
    } else if (mod === 'field-change-requests') {
      const fParams = [];
      const fScope = buildBranchScopeClause(req.auth, 'b', fParams);
      const fRes = await query(
        `SELECT fcr.id, cr.record_code, fcr.field_key, fcr.current_value, fcr.proposed_value,
                fcr.reason, fcr.status, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
                ur.full_name AS requested_by_name, uro.full_name AS ro_name, uho.full_name AS ho_name,
                fcr.created_at, fcr.ho_decided_at
         FROM field_change_requests fcr
         JOIN compliance_records cr ON cr.id = fcr.record_id
         JOIN branches b ON b.id = fcr.branch_id
         JOIN regions r ON r.id = b.region_id
         JOIN users ur ON ur.id = fcr.requested_by
         LEFT JOIN users uro ON uro.id = fcr.ro_recommended_by
         LEFT JOIN users uho ON uho.id = fcr.ho_decided_by
         WHERE ${fScope.clause}
         ORDER BY fcr.created_at DESC
         LIMIT 5000`,
        fParams
      );
      title = 'One-Time Field Change Requests Export';
      sheetName = 'Field Change Requests';
      columns = [
        { header: 'Record Code', width: 22 },
        { header: 'Region', width: 18 },
        { header: 'Branch Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Field Key', width: 18 },
        { header: 'Old Value', width: 22 },
        { header: 'Proposed Value', width: 22 },
        { header: 'Reason', width: 28 },
        { header: 'Status', width: 24 },
        { header: 'Requested By', width: 20 },
        { header: 'RO Recommender', width: 20 },
        { header: 'HO Approver', width: 20 },
        { header: 'Requested At', type: 'datetime', width: 19 },
      ];
      rows = fRes.rows.map((r) => [
        r.record_code,
        r.region_name,
        r.branch_code,
        r.branch_name,
        r.field_key,
        r.current_value !== null && r.current_value !== undefined ? String(r.current_value) : '-',
        r.proposed_value !== null && r.proposed_value !== undefined ? String(r.proposed_value) : '-',
        r.reason,
        r.status,
        r.requested_by_name,
        r.ro_name || '-',
        r.ho_name || '-',
        new Date(r.created_at),
      ]);
    } else if (mod === 'notifications') {
      const nRes = await query(
        `SELECT event_type, severity, title, message, is_read, created_at
         FROM notifications
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid
         ORDER BY created_at DESC
         LIMIT 5000`,
        [req.auth.tenantId, req.auth.user.id]
      );
      title = 'User Alerts & Notifications Log';
      sheetName = 'Notifications';
      columns = [
        { header: 'Timestamp', type: 'datetime', width: 19 },
        { header: 'Severity', width: 14 },
        { header: 'Event Type', width: 26 },
        { header: 'Title', width: 32 },
        { header: 'Message', width: 46 },
        { header: 'Read', width: 10 },
      ];
      rows = nRes.rows.map((r) => [
        new Date(r.created_at),
        r.severity,
        r.event_type,
        r.title,
        r.message,
        r.is_read ? 'YES' : 'NO',
      ]);
    } else {
      throw new AppError(404, `Unknown export module: ${mod}`, 'NOT_FOUND');
    }

    const built = await generateStandardWorkbookBuffer([
      {
        sheetName,
        bankName: tenantName,
        reportTitle: title,
        auth: req.auth,
        filtersSummary: qFilters,
        asOnDate: new Date(),
        columns,
        rows,
        totalsRow,
      },
    ]);

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'MODULE_EXCEL_EXPORTED',
        entityType: 'exports',
        entityId: mod,
        ipAddress: req.ip,
        payload: { module: mod, rowCount: rows.length, sha256: built.sha256 },
      })
    );

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="bcp-${mod}-${new Date().toISOString().slice(0, 10)}.xlsx"`
    );
    res.setHeader('X-Export-Hash', built.sha256);
    res.send(built.buffer);
  })
);

export default router;
