import { query } from '../db/pool.js';
import { AppError } from '../utils/errors.js';
import {
  assertBranchInScope,
  assertRegionInScope,
  buildBranchScopeClause,
} from '../middleware/auth.js';
import { buildSignedEvidenceUrl } from '../utils/evidenceSigning.js';
import {
  buildPortalRecordUrl,
  generateStandardWorkbookBuffer,
} from './excelExportService.js';

export const HIERARCHY_MODES = [
  'PARAMETER_RO_BRANCH',
  'RO_BRANCH_PARAMETER',
  'BRANCH_PARAMETER',
  'CATEGORY_PARAMETER_RO_BRANCH',
];

export function computePositionMetrics(raw = {}) {
  const total = Number(raw.total_cnt ?? raw.total ?? 0);
  const compliant = Number(raw.compliant_cnt ?? raw.compliant ?? 0);
  const hasSplit =
    raw.accepted_cnt !== undefined ||
    raw.accepted !== undefined ||
    raw.accepted_obs_cnt !== undefined ||
    raw.acceptedWithObs !== undefined;
  const accepted = hasSplit ? Number(raw.accepted_cnt ?? raw.accepted ?? 0) : compliant;
  const acceptedWithObs = hasSplit ? Number(raw.accepted_obs_cnt ?? raw.acceptedWithObs ?? 0) : 0;
  const nonCompliant = Number(raw.non_compliant_cnt ?? raw.nonCompliant ?? 0);
  const notApplicable = Number(raw.not_applicable_cnt ?? raw.notApplicable ?? 0);
  const pendingRo = Number(raw.pending_ro_cnt ?? raw.pendingRo ?? 0);
  const returned = Number(raw.returned_cnt ?? raw.returned ?? 0);
  const notCaptured = Number(raw.not_captured_cnt ?? raw.notCaptured ?? 0);
  const withdrawn = Number(raw.withdrawn_cnt ?? raw.withdrawn ?? 0);
  const dueRefresh = Number(raw.due_refresh_cnt ?? raw.dueRefresh ?? 0);
  const overdue = Number(raw.overdue_cnt ?? raw.overdue ?? 0);
  const applicable = Math.max(0, total - notApplicable - withdrawn);
  const pctCompliant = applicable > 0 ? Math.round((compliant * 10000) / applicable) / 100 : 0;

  return {
    total,
    applicable,
    compliant,
    accepted,
    acceptedWithObs,
    nonCompliant,
    notApplicable,
    pendingRo,
    returned,
    notCaptured,
    withdrawn,
    dueRefresh,
    overdue,
    pctCompliant,
  };
}

function sumMetricsRows(rows) {
  const acc = {
    total_cnt: 0,
    compliant_cnt: 0,
    accepted_cnt: 0,
    accepted_obs_cnt: 0,
    non_compliant_cnt: 0,
    not_applicable_cnt: 0,
    pending_ro_cnt: 0,
    returned_cnt: 0,
    not_captured_cnt: 0,
    withdrawn_cnt: 0,
    due_refresh_cnt: 0,
    overdue_cnt: 0,
  };
  for (const r of rows) {
    const m = r.metrics || computePositionMetrics(r);
    acc.total_cnt += m.total;
    acc.compliant_cnt += m.compliant;
    acc.accepted_cnt += m.accepted;
    acc.accepted_obs_cnt += m.acceptedWithObs;
    acc.non_compliant_cnt += m.nonCompliant;
    acc.not_applicable_cnt += m.notApplicable;
    acc.pending_ro_cnt += m.pendingRo;
    acc.returned_cnt += m.returned;
    acc.not_captured_cnt += m.notCaptured;
    acc.withdrawn_cnt += m.withdrawn;
    acc.due_refresh_cnt += m.dueRefresh;
    acc.overdue_cnt += m.overdue;
  }
  return computePositionMetrics(acc);
}

function parseHistoricalCutoff(asOfDate) {
  if (!asOfDate) return null;
  const raw = String(asOfDate).trim();
  if (!raw) return null;
  const dt = raw.length <= 10 ? new Date(`${raw}T23:59:59.999+05:30`) : new Date(raw);
  if (Number.isNaN(dt.getTime())) {
    throw new AppError(400, 'Invalid asOfDate format', 'INVALID_DATE');
  }
  // Treat today's date or future date as live snapshot so pre-aggregated summary stays fast
  const todayStr = new Date().toISOString().slice(0, 10);
  if (raw.slice(0, 10) >= todayStr) return null;
  return dt.toISOString();
}

async function resolvePositionFilters(auth, filters = {}, parents = {}) {
  const {
    regionId,
    branchId,
    category,
    parameterId,
    parameterIds,
    isCritical,
    branchCategory,
    status,
    onlyPending,
    search,
    asOfDate,
  } = filters;
  const { parentRegionId, parentBranchId, parentParameterId, parentCategory } = parents;

  const rawParamList = [];
  if (Array.isArray(parameterIds)) rawParamList.push(...parameterIds);
  else if (typeof parameterIds === 'string' && parameterIds.trim()) {
    rawParamList.push(...parameterIds.split(',').map((s) => s.trim()));
  }
  if (parameterId) rawParamList.push(String(parameterId).trim());
  const effectiveParamIds = Array.from(new Set(rawParamList.filter(Boolean)));

  const effectiveRegionId = regionId || parentRegionId || null;
  const effectiveBranchId = branchId || parentBranchId || null;
  const effectiveParamId = parentParameterId || (effectiveParamIds.length === 1 ? effectiveParamIds[0] : null);
  const allParamIds = parentParameterId ? [parentParameterId] : effectiveParamIds;
  const effectiveCategory = category || parentCategory || null;

  if (effectiveRegionId) await assertRegionInScope(auth, effectiveRegionId);
  if (effectiveBranchId) await assertBranchInScope(auth, effectiveBranchId);

  return {
    effectiveRegionId:
      auth.activeRole === 'RO_CHECKER' ? auth.regionId : effectiveRegionId,
    effectiveBranchId:
      auth.activeRole === 'BRANCH_USER' && auth.allowedBranchIds?.length
        ? auth.allowedBranchIds[0]
        : effectiveBranchId,
    effectiveParamId,
    effectiveParamIds: allParamIds,
    effectiveCategory,
    isCritical: isCritical === 'true' || isCritical === true ? true : isCritical === 'false' || isCritical === false ? false : null,
    branchCategory: branchCategory || null,
    status: typeof status === 'string' && status.trim() ? status.trim() : null,
    onlyPending: onlyPending === 'true' || onlyPending === true,
    search: typeof search === 'string' ? search.trim() : '',
    historicalCutoffIso: parseHistoricalCutoff(asOfDate),
  };
}

function buildSummaryFilterSql(auth, resolved, params) {
  const conds = ['s.tenant_id = $1::uuid'];
  if (params.length === 0) params.push(auth.tenantId);

  if (resolved.effectiveRegionId) {
    params.push(resolved.effectiveRegionId);
    conds.push(`s.region_id = $${params.length}::uuid`);
  }
  if (resolved.effectiveParamIds?.length > 0) {
    params.push(resolved.effectiveParamIds);
    conds.push(`s.parameter_id = ANY($${params.length}::uuid[])`);
  }
  if (resolved.effectiveCategory) {
    params.push(resolved.effectiveCategory);
    conds.push(`p.category = $${params.length}`);
  }
  if (resolved.isCritical !== null) {
    params.push(resolved.isCritical);
    conds.push(`pv.is_critical = $${params.length}::boolean`);
  }
  return conds;
}

function buildLiveRecordFilterSql(auth, resolved, params, crAlias = 'cr', bAlias = 'b', pAlias = 'p', pvAlias = 'pv') {
  const scope = buildBranchScopeClause(auth, bAlias, params);
  const conds = [`${bAlias}.is_active = true`, scope.clause];

  if (resolved.effectiveRegionId) {
    params.push(resolved.effectiveRegionId);
    conds.push(`${bAlias}.region_id = $${params.length}::uuid`);
  }
  if (resolved.effectiveBranchId) {
    params.push(resolved.effectiveBranchId);
    conds.push(`${bAlias}.id = $${params.length}::uuid`);
  }
  if (resolved.effectiveParamIds?.length > 0) {
    params.push(resolved.effectiveParamIds);
    conds.push(`${crAlias}.parameter_id = ANY($${params.length}::uuid[])`);
  }
  if (resolved.effectiveCategory) {
    params.push(resolved.effectiveCategory);
    conds.push(`${pAlias}.category = $${params.length}`);
  }
  if (resolved.isCritical !== null) {
    params.push(resolved.isCritical);
    conds.push(`${pvAlias}.is_critical = $${params.length}::boolean`);
  }
  if (resolved.branchCategory) {
    params.push(resolved.branchCategory);
    conds.push(`${bAlias}.category = $${params.length}`);
  }
  if (!resolved.historicalCutoffIso) {
    if (resolved.status) {
      params.push(resolved.status);
      conds.push(`${crAlias}.lifecycle_status = $${params.length}`);
    }
    if (resolved.onlyPending) {
      conds.push(
        `${crAlias}.lifecycle_status IN ('NOT_CAPTURED','RETURNED_TO_BRANCH','PENDING_RO_CHECK','REFERRED_TO_RO')`
      );
    }
  }
  if (resolved.search) {
    params.push(`%${resolved.search}%`);
    conds.push(
      `(${bAlias}.code ILIKE $${params.length} OR ${bAlias}.name ILIKE $${params.length} OR ${pAlias}.code ILIKE $${params.length} OR ${pvAlias}.title ILIKE $${params.length} OR ${crAlias}.record_code ILIKE $${params.length})`
    );
  }
  return conds;
}

function getEffectiveGroupDimension(hierarchy, depth, auth, parents) {
  if (auth.activeRole === 'BRANCH_USER' && !parents.parentCategory && hierarchy !== 'BRANCH_PARAMETER') {
    // Branch User only ever sees their own branch -> start at Category/Parameter
    if (hierarchy === 'CATEGORY_PARAMETER_RO_BRANCH') return depth === 0 ? 'CATEGORY' : 'RECORD';
    if (hierarchy === 'RO_BRANCH_PARAMETER' || hierarchy === 'PARAMETER_RO_BRANCH') {
      return depth === 0 ? 'PARAMETER_RECORD' : 'RECORD';
    }
  }
  if (hierarchy === 'PARAMETER_RO_BRANCH') {
    if (!parents.parentParameterId) return 'PARAMETER';
    if (!parents.parentRegionId) return 'RO';
    return 'RECORD';
  }
  if (hierarchy === 'RO_BRANCH_PARAMETER') {
    if (!parents.parentRegionId && auth.activeRole !== 'RO_CHECKER') return 'RO';
    if (!parents.parentBranchId) return 'BRANCH';
    return 'RECORD';
  }
  if (hierarchy === 'BRANCH_PARAMETER') {
    if (!parents.parentBranchId) return 'BRANCH';
    return 'RECORD';
  }
  // CATEGORY_PARAMETER_RO_BRANCH
  if (!parents.parentCategory) return 'CATEGORY';
  if (!parents.parentParameterId) return 'PARAMETER';
  if (!parents.parentRegionId) return 'RO';
  return 'RECORD';
}

export async function getCompliancePositionNode({
  auth,
  hierarchy = 'PARAMETER_RO_BRANCH',
  parentCategory = null,
  parentParameterId = null,
  parentRegionId = null,
  parentBranchId = null,
  filters = {},
}) {
  if (!HIERARCHY_MODES.includes(hierarchy)) {
    throw new AppError(400, `Invalid hierarchy order: ${hierarchy}`, 'INVALID_HIERARCHY');
  }

  const parents = { parentCategory, parentParameterId, parentRegionId, parentBranchId };
  const resolved = await resolvePositionFilters(auth, filters, parents);
  const dimension = getEffectiveGroupDimension(hierarchy, 0, auth, parents);

  const canUsePreAgg =
    !resolved.historicalCutoffIso &&
    !resolved.effectiveBranchId &&
    !resolved.branchCategory &&
    !resolved.status &&
    !resolved.onlyPending &&
    !resolved.search &&
    auth.activeRole !== 'BRANCH_USER' &&
    auth.activeRole !== 'AUDITOR';

  if (dimension === 'CATEGORY' || dimension === 'PARAMETER' || dimension === 'RO') {
    let rawRows = [];

    if (canUsePreAgg) {
      const params = [auth.tenantId];
      const conds = buildSummaryFilterSql(auth, resolved, params);
      const activeVerJoin = `JOIN LATERAL (
        SELECT title, title_hi, is_critical FROM parameter_versions pv2
        WHERE pv2.parameter_id = p.id
        ORDER BY CASE WHEN pv2.status = 'ACTIVE' THEN 0 ELSE 1 END, pv2.version_number DESC
        LIMIT 1
      ) pv ON true`;

      const aggCols = `
        SUM(s.total_cnt)::int AS total_cnt,
        SUM(s.compliant_cnt)::int AS compliant_cnt,
        SUM(s.accepted_cnt)::int AS accepted_cnt,
        SUM(s.accepted_obs_cnt)::int AS accepted_obs_cnt,
        SUM(s.non_compliant_cnt)::int AS non_compliant_cnt,
        SUM(s.not_applicable_cnt)::int AS not_applicable_cnt,
        SUM(s.pending_ro_cnt)::int AS pending_ro_cnt,
        SUM(s.returned_cnt)::int AS returned_cnt,
        SUM(s.not_captured_cnt)::int AS not_captured_cnt,
        SUM(s.withdrawn_cnt)::int AS withdrawn_cnt,
        SUM(s.due_refresh_cnt)::int AS due_refresh_cnt,
        SUM(s.overdue_cnt)::int AS overdue_cnt`;

      if (dimension === 'CATEGORY') {
        const res = await query(
          `SELECT p.category AS key, p.category AS label, COALESCE(MAX(p.category_hi), p.category) AS label_hi,
                  NULL::text AS code, ${aggCols}
           FROM compliance_position_ro_summary s
           JOIN parameters p ON p.id = s.parameter_id
           ${activeVerJoin}
           WHERE ${conds.join(' AND ')}
           GROUP BY p.category
           ORDER BY p.category`,
          params
        );
        rawRows = res.rows;
      } else if (dimension === 'PARAMETER') {
        const res = await query(
          `SELECT p.id AS key, p.code, pv.title AS label, COALESCE(pv.title_hi, pv.title) AS label_hi,
                  p.category, pv.is_critical, ${aggCols}
           FROM compliance_position_ro_summary s
           JOIN parameters p ON p.id = s.parameter_id
           ${activeVerJoin}
           WHERE ${conds.join(' AND ')}
           GROUP BY p.id, p.code, p.category, pv.title, pv.title_hi, pv.is_critical
           ORDER BY p.category, p.code`,
          params
        );
        rawRows = res.rows;
      } else {
        const res = await query(
          `SELECT r.id AS key, r.code, r.name AS label, COALESCE(NULLIF(r.name_hi, ''), r.name) AS label_hi,
                  ${aggCols}
           FROM compliance_position_ro_summary s
           JOIN regions r ON r.id = s.region_id
           JOIN parameters p ON p.id = s.parameter_id
           ${activeVerJoin}
           WHERE ${conds.join(' AND ')}
           GROUP BY r.id, r.code, r.name, r.name_hi
           ORDER BY r.code`,
          params
        );
        rawRows = res.rows;
      }
    } else {
      // Filtered / Branch / Historical exact aggregation from compliance_records
      const params = [];
      const conds = buildLiveRecordFilterSql(auth, resolved, params);

      let statusSelect;
      let joinsSql;
      if (resolved.historicalCutoffIso) {
        params.push(resolved.historicalCutoffIso);
        const cutoffIdx = params.length;
        conds.push(`cr.created_at <= $${cutoffIdx}::timestamptz`);
        statusSelect = `
          COUNT(*)::int AS total_cnt,
          COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
          COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') = 'ACCEPTED' AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
          COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
          COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND hist_ver.response_type = 'NON_COMPLIANT')::int AS non_compliant_cnt,
          COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND hist_ver.response_type = 'NOT_APPLICABLE')::int AS not_applicable_cnt,
          COUNT(*) FILTER (WHERE (
            (hist_ver.id IS NOT NULL AND (hist_dec.id IS NULL OR hist_ver.submitted_at > hist_dec.decided_at))
            OR hist_dec.resulting_status = 'REFERRED_TO_RO'
          ))::int AS pending_ro_cnt,
          COUNT(*) FILTER (WHERE hist_dec.resulting_status = 'RETURNED_TO_BRANCH' AND hist_ver.submitted_at <= hist_dec.decided_at)::int AS returned_cnt,
          COUNT(*) FILTER (WHERE hist_ver.id IS NULL AND hist_dec.id IS NULL)::int AS not_captured_cnt,
          COUNT(*) FILTER (WHERE hist_dec.resulting_status = 'WITHDRAWN')::int AS withdrawn_cnt,
          0::int AS due_refresh_cnt,
          0::int AS overdue_cnt`;
        joinsSql = `
          JOIN branches b ON b.id = cr.branch_id
          JOIN regions r ON r.id = b.region_id
          JOIN parameters p ON p.id = cr.parameter_id
          JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
          LEFT JOIN LATERAL (
            SELECT rv.id, rv.response_type, rv.submitted_at
            FROM record_versions rv
            WHERE rv.record_id = cr.id AND rv.submitted_at <= $${cutoffIdx}::timestamptz
            ORDER BY rv.version_number DESC LIMIT 1
          ) hist_ver ON true
          LEFT JOIN LATERAL (
            SELECT rd.id, rd.resulting_status, rd.decided_at
            FROM record_decisions rd
            WHERE rd.record_id = cr.id AND rd.decided_at <= $${cutoffIdx}::timestamptz
            ORDER BY rd.decided_at DESC LIMIT 1
          ) hist_dec ON true`;
      } else {
        statusSelect = `
          COUNT(*)::int AS total_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NON_COMPLIANT')::int AS non_compliant_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NOT_APPLICABLE')::int AS not_applicable_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK','REFERRED_TO_RO'))::int AS pending_ro_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS returned_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS not_captured_cnt,
          COUNT(*) FILTER (WHERE cr.lifecycle_status = 'WITHDRAWN')::int AS withdrawn_cnt,
          COUNT(*) FILTER (WHERE cr.due_for_refresh = true)::int AS due_refresh_cnt,
          COUNT(*) FILTER (WHERE cr.due_for_refresh = true AND cr.refresh_due_date < CURRENT_DATE)::int AS overdue_cnt`;
        joinsSql = `
          JOIN branches b ON b.id = cr.branch_id
          JOIN regions r ON r.id = b.region_id
          JOIN parameters p ON p.id = cr.parameter_id
          JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
          LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)`;
      }

      if (dimension === 'CATEGORY') {
        const res = await query(
          `SELECT p.category AS key, NULL::text AS code, p.category AS label, COALESCE(MAX(p.category_hi), p.category) AS label_hi, ${statusSelect}
           FROM compliance_records cr ${joinsSql}
           WHERE ${conds.join(' AND ')}
           GROUP BY p.category
           ORDER BY p.category`,
          params
        );
        rawRows = res.rows;
      } else if (dimension === 'PARAMETER') {
        const res = await query(
          `SELECT p.id AS key, p.code, pv.title AS label, COALESCE(pv.title_hi, pv.title) AS label_hi, p.category, pv.is_critical, ${statusSelect}
           FROM compliance_records cr ${joinsSql}
           WHERE ${conds.join(' AND ')}
           GROUP BY p.id, p.code, p.category, pv.title, pv.title_hi, pv.is_critical
           ORDER BY p.category, p.code`,
          params
        );
        rawRows = res.rows;
      } else {
        const res = await query(
          `SELECT r.id AS key, r.code, r.name AS label, COALESCE(NULLIF(r.name_hi, ''), r.name) AS label_hi, ${statusSelect}
           FROM compliance_records cr ${joinsSql}
           WHERE ${conds.join(' AND ')}
           GROUP BY r.id, r.code, r.name, r.name_hi
           ORDER BY r.code`,
          params
        );
        rawRows = res.rows;
      }
    }

    const items = rawRows.map((r) => ({
      nodeType: dimension,
      key: String(r.key),
      code: r.code || null,
      label: r.label,
      labelHi: r.label_hi || r.label,
      category: r.category || null,
      isCritical: Boolean(r.is_critical),
      canExpand: true,
      metrics: computePositionMetrics(r),
    }));

    return {
      hierarchy,
      level: dimension,
      canExpand: true,
      totals: sumMetricsRows(items),
      rows: items,
    };
  }

  if (dimension === 'BRANCH') {
    const canUseBranchPreAgg =
      !resolved.historicalCutoffIso &&
      !(resolved.effectiveParamIds?.length > 0) &&
      !resolved.effectiveCategory &&
      resolved.isCritical === null &&
      !resolved.status &&
      !resolved.onlyPending &&
      auth.activeRole !== 'AUDITOR';

    if (canUseBranchPreAgg) {
      const bParams = [];
      const bScope = buildBranchScopeClause(auth, 'b', bParams);
      const bConds = ['b.is_active = true', bScope.clause];
      if (resolved.effectiveRegionId) {
        bParams.push(resolved.effectiveRegionId);
        bConds.push(`b.region_id = $${bParams.length}::uuid`);
      }
      if (resolved.effectiveBranchId) {
        bParams.push(resolved.effectiveBranchId);
        bConds.push(`b.id = $${bParams.length}::uuid`);
      }
      if (resolved.branchCategory) {
        bParams.push(resolved.branchCategory);
        bConds.push(`b.category = $${bParams.length}`);
      }
      if (resolved.search) {
        bParams.push(`%${resolved.search}%`);
        bConds.push(`(b.code ILIKE $${bParams.length} OR b.name ILIKE $${bParams.length})`);
      }

      const fastRes = await query(
        `SELECT b.id AS key, b.code, b.name AS label, COALESCE(NULLIF(b.name_hi, ''), b.name) AS label_hi,
                b.category AS branch_category, r.code AS region_code, r.name AS region_name,
                s.total_cnt, s.compliant_cnt, s.accepted_cnt, s.accepted_obs_cnt,
                s.non_compliant_cnt, s.not_applicable_cnt,
                s.pending_ro_cnt, s.returned_cnt, s.not_captured_cnt, s.withdrawn_cnt,
                s.due_refresh_cnt, s.overdue_cnt
         FROM compliance_position_branch_summary s
         JOIN branches b ON b.id = s.branch_id
         JOIN regions r ON r.id = b.region_id
         WHERE ${bConds.join(' AND ')}
         ORDER BY b.code`,
        bParams
      );

      const fastItems = fastRes.rows.map((r) => ({
        nodeType: 'BRANCH',
        key: String(r.key),
        code: r.code,
        label: r.label,
        labelHi: r.label_hi && r.label_hi !== r.label ? r.label_hi : undefined,
        regionCode: r.region_code,
        regionName: r.region_name,
        branchCategory: r.branch_category,
        canExpand: true,
        metrics: computePositionMetrics(r),
      }));

      return {
        hierarchy,
        level: 'BRANCH',
        canExpand: true,
        totals: sumMetricsRows(fastItems),
        rows: fastItems,
      };
    }

    const params = [];
    const conds = buildLiveRecordFilterSql(auth, resolved, params);
    let joinsSql;
    let statusSelect;

    if (resolved.historicalCutoffIso) {
      params.push(resolved.historicalCutoffIso);
      const cutoffIdx = params.length;
      conds.push(`cr.created_at <= $${cutoffIdx}::timestamptz`);
      statusSelect = `
        COUNT(*)::int AS total_cnt,
        COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
        COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') = 'ACCEPTED' AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
        COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(hist_ver.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
        COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND hist_ver.response_type = 'NON_COMPLIANT')::int AS non_compliant_cnt,
        COUNT(*) FILTER (WHERE COALESCE(hist_dec.resulting_status, 'NOT_CAPTURED') IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND hist_ver.response_type = 'NOT_APPLICABLE')::int AS not_applicable_cnt,
        COUNT(*) FILTER (WHERE ((hist_ver.id IS NOT NULL AND (hist_dec.id IS NULL OR hist_ver.submitted_at > hist_dec.decided_at)) OR hist_dec.resulting_status = 'REFERRED_TO_RO'))::int AS pending_ro_cnt,
        COUNT(*) FILTER (WHERE hist_dec.resulting_status = 'RETURNED_TO_BRANCH' AND hist_ver.submitted_at <= hist_dec.decided_at)::int AS returned_cnt,
        COUNT(*) FILTER (WHERE hist_ver.id IS NULL AND hist_dec.id IS NULL)::int AS not_captured_cnt,
        COUNT(*) FILTER (WHERE hist_dec.resulting_status = 'WITHDRAWN')::int AS withdrawn_cnt,
        0::int AS due_refresh_cnt,
        0::int AS overdue_cnt`;
      joinsSql = `
        JOIN branches b ON b.id = cr.branch_id
        JOIN regions r ON r.id = b.region_id
        JOIN parameters p ON p.id = cr.parameter_id
        JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
        LEFT JOIN LATERAL (
          SELECT rv.id, rv.response_type, rv.submitted_at FROM record_versions rv
          WHERE rv.record_id = cr.id AND rv.submitted_at <= $${cutoffIdx}::timestamptz
          ORDER BY rv.version_number DESC LIMIT 1
        ) hist_ver ON true
        LEFT JOIN LATERAL (
          SELECT rd.id, rd.resulting_status, rd.decided_at FROM record_decisions rd
          WHERE rd.record_id = cr.id AND rd.decided_at <= $${cutoffIdx}::timestamptz
          ORDER BY rd.decided_at DESC LIMIT 1
        ) hist_dec ON true`;
    } else {
      statusSelect = `
        COUNT(*)::int AS total_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NON_COMPLIANT')::int AS non_compliant_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NOT_APPLICABLE')::int AS not_applicable_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK','REFERRED_TO_RO'))::int AS pending_ro_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS returned_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS not_captured_cnt,
        COUNT(*) FILTER (WHERE cr.lifecycle_status = 'WITHDRAWN')::int AS withdrawn_cnt,
        COUNT(*) FILTER (WHERE cr.due_for_refresh = true)::int AS due_refresh_cnt,
        COUNT(*) FILTER (WHERE cr.due_for_refresh = true AND cr.refresh_due_date < CURRENT_DATE)::int AS overdue_cnt`;
      joinsSql = `
        JOIN branches b ON b.id = cr.branch_id
        JOIN regions r ON r.id = b.region_id
        JOIN parameters p ON p.id = cr.parameter_id
        JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
        LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)`;
    }

    const res = await query(
      `SELECT b.id AS key, b.code, b.name AS label, COALESCE(NULLIF(b.name_hi, ''), b.name) AS label_hi,
              b.category AS branch_category, r.code AS region_code, r.name AS region_name,
              ${statusSelect}
       FROM compliance_records cr ${joinsSql}
       WHERE ${conds.join(' AND ')}
       GROUP BY b.id, b.code, b.name, b.name_hi, b.category, r.code, r.name
       ORDER BY b.code`,
      params
    );

    const items = res.rows.map((r) => ({
      nodeType: 'BRANCH',
      key: String(r.key),
      code: r.code,
      label: r.label,
      labelHi: r.label_hi || r.label,
      regionCode: r.region_code,
      regionName: r.region_name,
      branchCategory: r.branch_category,
      canExpand: true,
      metrics: computePositionMetrics(r),
    }));

    return {
      hierarchy,
      level: 'BRANCH',
      canExpand: true,
      totals: sumMetricsRows(items),
      rows: items,
    };
  }

  // Leaf level: RECORD / PARAMETER_RECORD (Branch x Parameter leaf rows)
  const drill = await getCompliancePositionDrilldownRecords({
    auth,
    filters,
    parentCategory,
    parentParameterId,
    parentRegionId,
    parentBranchId,
    limit: 500,
    offset: 0,
  });

  const items = drill.records.map((rec) => {
    const ls = rec.effective_status;
    const rt = rec.effective_response_type;
    const rowMetrics = computePositionMetrics({
      total: 1,
      compliant: ['ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'].includes(ls) && (!rt || rt === 'COMPLIANT') ? 1 : 0,
      accepted: ls === 'ACCEPTED' && (!rt || rt === 'COMPLIANT') ? 1 : 0,
      acceptedWithObs: ls === 'ACCEPTED_WITH_OBSERVATION' && (!rt || rt === 'COMPLIANT') ? 1 : 0,
      nonCompliant: ['ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'].includes(ls) && rt === 'NON_COMPLIANT' ? 1 : 0,
      notApplicable: ['ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'].includes(ls) && rt === 'NOT_APPLICABLE' ? 1 : 0,
      pendingRo: ['PENDING_RO_CHECK', 'REFERRED_TO_RO'].includes(ls) ? 1 : 0,
      returned: ls === 'RETURNED_TO_BRANCH' ? 1 : 0,
      notCaptured: ls === 'NOT_CAPTURED' ? 1 : 0,
      withdrawn: ls === 'WITHDRAWN' ? 1 : 0,
      dueRefresh: rec.due_for_refresh ? 1 : 0,
      overdue: rec.due_for_refresh && rec.refresh_due_date && new Date(rec.refresh_due_date) < new Date() ? 1 : 0,
    });

    return {
      nodeType: 'RECORD',
      key: rec.record_id,
      recordId: rec.record_id,
      recordCode: rec.record_code,
      code: dimension === 'PARAMETER_RECORD' ? rec.parameter_code : rec.branch_code,
      label: dimension === 'PARAMETER_RECORD' ? rec.parameter_title : `${rec.branch_code} • ${rec.branch_name}`,
      labelHi: rec.parameter_title_hi || rec.parameter_title,
      branchId: rec.branch_id,
      branchCode: rec.branch_code,
      branchName: rec.branch_name,
      regionName: rec.region_name,
      parameterId: rec.parameter_id,
      parameterCode: rec.parameter_code,
      parameterTitle: rec.parameter_title,
      category: rec.category,
      isCritical: rec.is_critical,
      lifecycleStatus: ls,
      responseType: rt,
      latestVersionNumber: rec.latest_version_number,
      lastSubmittedAt: rec.last_submitted_at,
      refreshDueDate: rec.refresh_due_date,
      daysPending: Number(rec.days_pending || 0),
      evidence: rec.evidence || [],
      canExpand: false,
      metrics: rowMetrics,
    };
  });

  return {
    hierarchy,
    level: 'RECORD',
    canExpand: false,
    totals: sumMetricsRows(items),
    rows: items,
  };
}

/**
 * Lowest-level Drill-Down Query (PD-28):
 * Triggered when user clicks any count cell or drills into Branch x Parameter records.
 * Returns exact matching records + attached evidence photos with 15-min signed URLs.
 */
export async function getCompliancePositionDrilldownRecords({
  auth,
  filters = {},
  parentCategory = null,
  parentParameterId = null,
  parentRegionId = null,
  parentBranchId = null,
  metricBucket = null,
  limit = 200,
  offset = 0,
}) {
  const parents = { parentCategory, parentParameterId, parentRegionId, parentBranchId };
  const resolved = await resolvePositionFilters(auth, filters, parents);
  const params = [];
  const conds = buildLiveRecordFilterSql(auth, resolved, params);

  let statusExpr = 'cr.lifecycle_status';
  let respExpr = 'rv.response_type';
  let verExpr = 'rv.id';
  let histJoin = 'LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)';

  if (resolved.historicalCutoffIso) {
    params.push(resolved.historicalCutoffIso);
    const cutoffIdx = params.length;
    conds.push(`cr.created_at <= $${cutoffIdx}::timestamptz`);
    histJoin = `
      LEFT JOIN LATERAL (
        SELECT rv.id, rv.response_type, rv.version_number, rv.submitted_at
        FROM record_versions rv
        WHERE rv.record_id = cr.id AND rv.submitted_at <= $${cutoffIdx}::timestamptz
        ORDER BY rv.version_number DESC LIMIT 1
      ) hist_ver ON true
      LEFT JOIN LATERAL (
        SELECT rd.id, rd.resulting_status, rd.decided_at
        FROM record_decisions rd
        WHERE rd.record_id = cr.id AND rd.decided_at <= $${cutoffIdx}::timestamptz
        ORDER BY rd.decided_at DESC LIMIT 1
      ) hist_dec ON true`;
    statusExpr = `CASE
      WHEN hist_ver.id IS NOT NULL AND (hist_dec.id IS NULL OR hist_ver.submitted_at > hist_dec.decided_at) THEN 'PENDING_RO_CHECK'
      WHEN hist_dec.resulting_status IS NOT NULL THEN hist_dec.resulting_status
      ELSE 'NOT_CAPTURED'
    END`;
    respExpr = 'hist_ver.response_type';
    verExpr = 'hist_ver.id';
    if (resolved.status) {
      params.push(resolved.status);
      conds.push(`(${statusExpr}) = $${params.length}`);
    }
    if (resolved.onlyPending) {
      conds.push(`(${statusExpr}) IN ('NOT_CAPTURED','RETURNED_TO_BRANCH','PENDING_RO_CHECK','REFERRED_TO_RO')`);
    }
  }

  if (metricBucket) {
    const b = String(metricBucket);
    if (b === 'compliant') {
      conds.push(`(${statusExpr}) IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(${respExpr}, 'COMPLIANT') = 'COMPLIANT'`);
    } else if (b === 'accepted') {
      conds.push(`(${statusExpr}) = 'ACCEPTED' AND COALESCE(${respExpr}, 'COMPLIANT') = 'COMPLIANT'`);
    } else if (b === 'acceptedWithObs') {
      conds.push(`(${statusExpr}) = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(${respExpr}, 'COMPLIANT') = 'COMPLIANT'`);
    } else if (b === 'nonCompliant') {
      conds.push(`(${statusExpr}) IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND ${respExpr} = 'NON_COMPLIANT'`);
    } else if (b === 'notApplicable') {
      conds.push(`(${statusExpr}) IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND ${respExpr} = 'NOT_APPLICABLE'`);
    } else if (b === 'applicable') {
      conds.push(`NOT ((${statusExpr}) IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND ${respExpr} = 'NOT_APPLICABLE') AND (${statusExpr}) <> 'WITHDRAWN'`);
    } else if (b === 'pendingRo') {
      conds.push(`(${statusExpr}) IN ('PENDING_RO_CHECK','REFERRED_TO_RO')`);
    } else if (b === 'returned') {
      conds.push(`(${statusExpr}) = 'RETURNED_TO_BRANCH'`);
    } else if (b === 'notCaptured') {
      conds.push(`(${statusExpr}) = 'NOT_CAPTURED'`);
    } else if (b === 'dueRefresh') {
      conds.push(`cr.due_for_refresh = true`);
    } else if (b === 'overdue') {
      conds.push(`cr.due_for_refresh = true AND cr.refresh_due_date < CURRENT_DATE`);
    }
  }

  const lim = Math.min(Math.max(Number(limit || 200), 1), 1000);
  const off = Math.max(Number(offset || 0), 0);

  const cntRes = await query(
    `SELECT COUNT(*)::int AS total
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     JOIN regions r ON r.id = b.region_id
     JOIN parameters p ON p.id = cr.parameter_id
     JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
     ${histJoin}
     WHERE ${conds.join(' AND ')}`,
    params
  );

  params.push(lim, off);
  const rowsRes = await query(
    `SELECT cr.id AS record_id, cr.record_code, cr.branch_id, cr.parameter_id,
            cr.lifecycle_status, cr.latest_version_number, cr.last_submitted_at,
            cr.due_for_refresh, cr.refresh_due_date,
            b.code AS branch_code, b.name AS branch_name, b.category AS branch_category,
            r.id AS region_id, r.code AS region_code, r.name AS region_name,
            p.code AS parameter_code, p.category, pv.title AS parameter_title, pv.title_hi AS parameter_title_hi, pv.is_critical,
            (${statusExpr}) AS effective_status,
            ${respExpr} AS effective_response_type,
            ${verExpr} AS effective_version_id,
            CASE
              WHEN (${statusExpr}) IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION','WITHDRAWN') THEN 0
              ELSE GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (NOW() - COALESCE(cr.last_submitted_at, cr.created_at))) / 86400))::int
            END AS days_pending,
            (SELECT COALESCE(json_agg(jsonb_build_object(
              'id', ef.id,
              'file_name', ef.file_name,
              'mime_type', ef.mime_type,
              'evidence_status', ef.evidence_status,
              'has_flags', ef.has_flags,
              'flags', ef.flags,
              'captured_at', ef.captured_at
            ) ORDER BY ef.created_at DESC), '[]'::json)
             FROM evidence_files ef
             WHERE ef.record_version_id = ${verExpr}
            ) AS evidence
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     JOIN regions r ON r.id = b.region_id
     JOIN parameters p ON p.id = cr.parameter_id
     JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
     ${histJoin}
     WHERE ${conds.join(' AND ')}
     ORDER BY r.code, b.code, p.category, p.code
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  const records = rowsRes.rows.map((rec) => ({
    ...rec,
    evidence: (Array.isArray(rec.evidence) ? rec.evidence : []).map((ev) => ({
      ...ev,
      signedUrl:
        ev?.id && ev?.evidence_status === 'VERIFIED'
          ? buildSignedEvidenceUrl({
              evidenceId: ev.id,
              tenantId: auth.tenantId,
              userId: auth.user.id,
              seatId: auth.activeSeatId,
            })
          : null,
    })),
  }));

  return {
    totalMatched: cntRes.rows[0]?.total || 0,
    records,
  };
}

const POSITION_EXCEL_COLUMNS = [
  { header: 'Code', key: 'code', width: 16 },
  { header: 'Name / Title', key: 'label', width: 38 },
  { header: 'Total', key: 'total', type: 'int', width: 12 },
  { header: 'Applicable', key: 'applicable', type: 'int', width: 12 },
  { header: 'Accepted', key: 'accepted', type: 'int', width: 12 },
  { header: 'Accepted w/ Obs', key: 'acceptedWithObs', type: 'int', width: 16 },
  { header: 'Non-Compliant', key: 'nonCompliant', type: 'int', width: 15 },
  { header: 'Not Applicable', key: 'notApplicable', type: 'int', width: 15 },
  { header: 'Pending RO Check', key: 'pendingRo', type: 'int', width: 17 },
  { header: 'Returned', key: 'returned', type: 'int', width: 12 },
  { header: 'Not Captured', key: 'notCaptured', type: 'int', width: 14 },
  { header: 'Due / Overdue Refresh', key: 'dueRefresh', type: 'int', width: 18 },
  { header: '% Compliant', key: 'pctCompliant', type: 'percent', width: 14 },
];

function toExcelSummaryRows(nodeResult) {
  const rows = nodeResult.rows.map((r) => [
    r.code || r.key || '',
    r.label || '',
    r.metrics.total,
    r.metrics.applicable,
    r.metrics.accepted,
    r.metrics.acceptedWithObs,
    r.metrics.nonCompliant,
    r.metrics.notApplicable,
    r.metrics.pendingRo,
    r.metrics.returned,
    r.metrics.notCaptured,
    r.metrics.dueRefresh,
    r.metrics.pctCompliant,
  ]);
  const t = nodeResult.totals;
  const totalsRow = [
    'TOTAL',
    `${nodeResult.rows.length} row(s)`,
    t.total,
    t.applicable,
    t.accepted,
    t.acceptedWithObs,
    t.nonCompliant,
    t.notApplicable,
    t.pendingRo,
    t.returned,
    t.notCaptured,
    t.dueRefresh,
    t.pctCompliant,
  ];
  return { rows, totalsRow };
}

function formatFiltersLabel(filters = {}) {
  const parts = [];
  if (filters.regionId) parts.push(`Region=${filters.regionId.slice(0, 8)}`);
  if (filters.branchId) parts.push(`Branch=${filters.branchId.slice(0, 8)}`);
  if (filters.category) parts.push(`Category=${filters.category}`);
  if (filters.parameterId) parts.push(`Parameter=${filters.parameterId.slice(0, 8)}`);
  if (filters.parameterIds) parts.push(`Parameters=${String(filters.parameterIds).split(',').length}`);
  if (filters.status) parts.push(`Status=${filters.status}`);
  if (filters.onlyPending === 'true' || filters.onlyPending === true) parts.push('OnlyPending=YES');
  if (filters.isCritical !== undefined && filters.isCritical !== '') parts.push(`Critical=${filters.isCritical}`);
  if (filters.branchCategory) parts.push(`BranchTier=${filters.branchCategory}`);
  if (filters.asOfDate) parts.push(`AsOn=${filters.asOfDate}`);
  return parts.length > 0 ? parts.join(' | ') : 'None (Live Position)';
}

/**
 * Generates single-sheet or multi-sheet Section-5 compliant XLSX buffer for Compliance Position (PD-27, PD-30..33).
 */
export async function generateCompliancePositionWorkbook({
  auth,
  hierarchy = 'PARAMETER_RO_BRANCH',
  mode = 'single',
  filters = {},
}) {
  const tenantName = auth.activeTenant?.name || 'Branch Compliance Portal';
  const asOnDate = filters.asOfDate ? new Date(filters.asOfDate) : new Date();
  const filtersSummary = formatFiltersLabel(filters);

  if (mode === 'detailed_records') {
    const firstPage = await getCompliancePositionDrilldownRecords({
      auth,
      filters,
      limit: 1,
      offset: 0,
    });
    if (firstPage.totalMatched > 10000) {
      return { queueAsync: true, estimatedRows: firstPage.totalMatched };
    }
    const all = await getCompliancePositionDrilldownRecords({
      auth,
      filters,
      limit: 10000,
      offset: 0,
    });
    const recCols = [
      { header: 'Record Code (Open)', key: 'recordCode', width: 22 },
      { header: 'Region', key: 'regionName', width: 18 },
      { header: 'SOL / Branch Code', key: 'branchCode', width: 16 },
      { header: 'Branch Name', key: 'branchName', width: 26 },
      { header: 'Category', key: 'category', width: 20 },
      { header: 'Parameter Code', key: 'parameterCode', width: 16 },
      { header: 'Parameter', key: 'parameterTitle', width: 32 },
      { header: 'Critical', key: 'critical', width: 10 },
      { header: 'Status', key: 'status', width: 22 },
      { header: 'Response Type', key: 'responseType', width: 16 },
      { header: 'Days Pending', key: 'daysPending', type: 'int', width: 13 },
      { header: 'Submitted At', key: 'submittedAt', type: 'datetime', width: 19 },
    ];
    const recRows = all.records.map((r) => [
      { text: r.record_code, hyperlink: buildPortalRecordUrl(r.record_id) },
      r.region_name,
      r.branch_code,
      r.branch_name,
      r.category,
      r.parameter_code,
      r.parameter_title,
      r.is_critical ? 'YES' : 'NO',
      r.effective_status,
      r.effective_response_type || '-',
      Number(r.days_pending || 0),
      r.last_submitted_at ? new Date(r.last_submitted_at) : '',
    ]);
    const built = await generateStandardWorkbookBuffer([
      {
        sheetName: 'Detailed Records',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Detailed Record Register',
        auth,
        filtersSummary,
        asOnDate,
        columns: recCols,
        rows: recRows,
      },
    ]);
    return { queueAsync: false, rowCount: recRows.length, ...built };
  }

  if (mode === 'multi') {
    const byCat = await getCompliancePositionNode({ auth, hierarchy: 'CATEGORY_PARAMETER_RO_BRANCH', filters });
    const byParam = await getCompliancePositionNode({ auth, hierarchy: 'PARAMETER_RO_BRANCH', filters });
    const byRo = await getCompliancePositionNode({ auth, hierarchy: 'RO_BRANCH_PARAMETER', filters });
    const byBranch = await getCompliancePositionNode({ auth, hierarchy: 'BRANCH_PARAMETER', filters });

    const cData = toExcelSummaryRows(byCat);
    const pData = toExcelSummaryRows(byParam);
    const rData = toExcelSummaryRows(byRo);
    const bData = toExcelSummaryRows(byBranch);

    const t = byParam.totals;
    const summaryRows = [
      ['Total Records', t.total],
      ['Applicable Records', t.applicable],
      ['Accepted (Clean)', t.accepted],
      ['Accepted with Observation', t.acceptedWithObs],
      ['Compliant Total (Accepted + w/ Obs)', t.compliant],
      ['Non-Compliant (Accepted)', t.nonCompliant],
      ['Not Applicable', t.notApplicable],
      ['Pending RO Check / Referred', t.pendingRo],
      ['Returned to Branch', t.returned],
      ['Not Captured Yet', t.notCaptured],
      ['Compliance % (Compliant / Applicable)', t.pctCompliant],
    ];

    const built = await generateStandardWorkbookBuffer([
      {
        sheetName: 'Executive Summary',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Multi-Sheet Workbook (Summary)',
        auth,
        filtersSummary,
        asOnDate,
        columns: [
          { header: 'Compliance Metric', width: 38 },
          { header: 'Count / Value', type: 'number', width: 22 },
        ],
        rows: summaryRows,
      },
      {
        sheetName: 'By Category',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Category Summary',
        auth,
        filtersSummary,
        asOnDate,
        columns: POSITION_EXCEL_COLUMNS,
        rows: cData.rows,
        totalsRow: cData.totalsRow,
      },
      {
        sheetName: 'By Parameter',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Parameter Summary',
        auth,
        filtersSummary,
        asOnDate,
        columns: POSITION_EXCEL_COLUMNS,
        rows: pData.rows,
        totalsRow: pData.totalsRow,
      },
      {
        sheetName: 'By Regional Office',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Regional Office Summary',
        auth,
        filtersSummary,
        asOnDate,
        columns: POSITION_EXCEL_COLUMNS,
        rows: rData.rows,
        totalsRow: rData.totalsRow,
      },
      {
        sheetName: 'By Branch',
        bankName: tenantName,
        reportTitle: 'Compliance Position — Branch Summary',
        auth,
        filtersSummary,
        asOnDate,
        columns: POSITION_EXCEL_COLUMNS,
        rows: bData.rows,
        totalsRow: bData.totalsRow,
      },
    ]);
    return {
      queueAsync: false,
      rowCount: cData.rows.length + pData.rows.length + rData.rows.length + bData.rows.length,
      ...built,
    };
  }

  // Default: single-sheet export matching currently selected hierarchy view
  const node = await getCompliancePositionNode({ auth, hierarchy, filters });
  const data = toExcelSummaryRows(node);
  const built = await generateStandardWorkbookBuffer([
    {
      sheetName: hierarchy.slice(0, 28),
      bankName: tenantName,
      reportTitle: `Compliance Position — ${hierarchy.replaceAll('_', ' > ')}`,
      auth,
      filtersSummary,
      asOnDate,
      columns: POSITION_EXCEL_COLUMNS,
      rows: data.rows,
      totalsRow: data.totalsRow,
    },
  ]);
  return { queueAsync: false, rowCount: data.rows.length, ...built };
}
