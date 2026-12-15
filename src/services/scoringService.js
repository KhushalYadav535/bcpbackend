import { query } from '../db/pool.js';
import { DEFAULT_SYSTEM_SETTINGS } from './settingsService.js';

function computeGrade(score, gradeBands, hasCriticalGap, criticalGradeCap) {
  let rawGrade = 'D';
  if (score >= (gradeBands?.A ?? 90)) rawGrade = 'A';
  else if (score >= (gradeBands?.B ?? 75)) rawGrade = 'B';
  else if (score >= (gradeBands?.C ?? 60)) rawGrade = 'C';

  if (!hasCriticalGap) {
    return { grade: rawGrade, rawGrade, cappedByCriticalGap: false };
  }

  const order = ['A', 'B', 'C', 'D'];
  const cap = criticalGradeCap || 'C';
  const rawIdx = order.indexOf(rawGrade);
  const capIdx = order.indexOf(cap);
  if (rawIdx < capIdx) {
    return { grade: cap, rawGrade, cappedByCriticalGap: true };
  }
  return { grade: rawGrade, rawGrade, cappedByCriticalGap: false };
}

async function getSettingsAsOf(asOfDate, tenantId = null) {
  if (!tenantId) {
    return { versionNumber: 1, settings: DEFAULT_SYSTEM_SETTINGS };
  }
  const res = await query(
    `SELECT id, version_number, settings, activated_at
     FROM system_settings_versions
     WHERE tenant_id = $2::uuid
       AND activated_at IS NOT NULL
       AND activated_at <= $1::timestamptz
     ORDER BY version_number DESC
     LIMIT 1`,
    [asOfDate, tenantId]
  );
  if (res.rows.length > 0) {
    return {
      versionNumber: res.rows[0].version_number,
      settings: { ...DEFAULT_SYSTEM_SETTINGS, ...(res.rows[0].settings || {}) },
    };
  }
  const activeRes = await query(
    `SELECT version_number, settings
     FROM system_settings_versions
     WHERE tenant_id = $1::uuid AND status = 'ACTIVE'
     LIMIT 1`,
    [tenantId]
  );
  if (activeRes.rows.length > 0) {
    return {
      versionNumber: activeRes.rows[0].version_number,
      settings: { ...DEFAULT_SYSTEM_SETTINGS, ...(activeRes.rows[0].settings || {}) },
    };
  }
  return { versionNumber: 1, settings: DEFAULT_SYSTEM_SETTINGS };
}

/**
 * Reconstructs live or point-in-time branch compliance score from accepted records only.
 */
export async function computeBranchScore(
  branchId,
  asOf = new Date().toISOString(),
  tenantId = null
) {
  let effectiveTenantId = tenantId;
  if (!effectiveTenantId) {
    const bRes = await query('SELECT tenant_id FROM branches WHERE id = $1', [branchId]);
    effectiveTenantId = bRes.rows[0]?.tenant_id || null;
  }
  const { versionNumber, settings } = await getSettingsAsOf(asOf, effectiveTenantId);
  const pointsMap = settings.scorePoints || DEFAULT_SYSTEM_SETTINGS.scorePoints;

  const recRes = await query(
    `SELECT cr.id, cr.record_code, cr.parameter_id, p.code AS parameter_code, p.category,
            pv.title, pv.is_critical, pv.weight,
            (
              SELECT jsonb_build_object(
                'decision_type', rd.decision_type,
                'resulting_status', rd.resulting_status,
                'decided_at', rd.decided_at,
                'record_version_id', rd.record_version_id
              )
              FROM record_decisions rd
              WHERE rd.record_id = cr.id AND rd.decided_at <= $2::timestamptz
              ORDER BY rd.decided_at DESC
              LIMIT 1
            ) AS latest_decision,
            (
              SELECT jsonb_build_object(
                'decision_type', rd.decision_type,
                'resulting_status', rd.resulting_status,
                'decided_at', rd.decided_at,
                'response_type', rv.response_type,
                'version_number', rv.version_number,
                'record_version_id', rv.id
              )
              FROM record_decisions rd
              JOIN record_versions rv ON rv.id = rd.record_version_id
              WHERE rd.record_id = cr.id
                AND rd.decided_at <= $2::timestamptz
                AND rd.resulting_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION')
              ORDER BY rd.decided_at DESC
              LIMIT 1
            ) AS last_accepted
     FROM compliance_records cr
     JOIN parameters p ON p.id = cr.parameter_id
     JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
     WHERE cr.branch_id = $1
       AND cr.created_at <= $2::timestamptz`,
    [branchId, asOf]
  );

  let weightedPoints = 0;
  let totalWeight = 0;
  let acceptedCount = 0;
  let notApplicableCount = 0;
  let nonCompliantAcceptedCount = 0;
  let unacceptedCount = 0;
  let criticalGapCount = 0;
  const criticalGaps = [];
  const categoryBreakdown = {};

  for (const row of recRes.rows) {
    const weight = Number(row.weight || 10);
    const cat = row.category || 'General';
    if (!categoryBreakdown[cat]) {
      categoryBreakdown[cat] = { category: cat, weightedPoints: 0, totalWeight: 0, accepted: 0, total: 0 };
    }
    categoryBreakdown[cat].total += 1;

    const latestWasWithdrawn = row.latest_decision?.resulting_status === 'WITHDRAWN';
    const accepted = !latestWasWithdrawn ? row.last_accepted : null;

    if (!accepted) {
      unacceptedCount += 1;
      if (row.is_critical) {
        criticalGapCount += 1;
        criticalGaps.push({
          recordId: row.id,
          recordCode: row.record_code,
          parameterCode: row.parameter_code,
          title: row.title,
          reason: 'Critical parameter has no accepted compliance record as of date',
        });
      }
      continue;
    }

    acceptedCount += 1;
    categoryBreakdown[cat].accepted += 1;

    if (accepted.response_type === 'NOT_APPLICABLE') {
      notApplicableCount += 1;
      continue;
    }

    let pts = 0;
    if (accepted.response_type === 'NON_COMPLIANT') {
      pts = Number(pointsMap.NON_COMPLIANT ?? 0);
      nonCompliantAcceptedCount += 1;
      if (row.is_critical) {
        criticalGapCount += 1;
        criticalGaps.push({
          recordId: row.id,
          recordCode: row.record_code,
          parameterCode: row.parameter_code,
          title: row.title,
          reason: 'Critical parameter is Non-Compliant',
        });
      }
    } else if (accepted.resulting_status === 'ACCEPTED_WITH_OBSERVATION') {
      pts = Number(pointsMap.ACCEPTED_WITH_OBSERVATION ?? 80);
    } else {
      pts = Number(pointsMap.COMPLIANT ?? 100);
    }

    weightedPoints += pts * weight;
    totalWeight += weight;
    categoryBreakdown[cat].weightedPoints += pts * weight;
    categoryBreakdown[cat].totalWeight += weight;
  }

  const score =
    totalWeight > 0 ? Math.round((weightedPoints / totalWeight) * 100) / 100 : 0;
  const hasCriticalGap = criticalGapCount > 0;
  const gradeInfo = computeGrade(
    score,
    settings.gradeBands,
    hasCriticalGap,
    settings.criticalGradeCap
  );

  const categories = Object.values(categoryBreakdown).map((c) => ({
    category: c.category,
    score: c.totalWeight > 0 ? Math.round((c.weightedPoints / c.totalWeight) * 100) / 100 : 0,
    weightedPoints: c.weightedPoints,
    totalWeight: c.totalWeight,
    acceptedCount: c.accepted,
    totalCount: c.total,
  }));

  return {
    branchId,
    asOf,
    scoringConfigVersion: versionNumber,
    score,
    grade: gradeInfo.grade,
    rawGrade: gradeInfo.rawGrade,
    cappedByCriticalGap: gradeInfo.cappedByCriticalGap,
    criticalGapCount,
    criticalGaps,
    totalApplicable: recRes.rows.length,
    acceptedCount,
    notApplicableCount,
    nonCompliantAcceptedCount,
    unacceptedCount,
    categories,
  };
}

export async function computeScopeDashboardScores({
  tenantId = null,
  branchIds = null,
  regionId = null,
  asOf = new Date().toISOString(),
}) {
  const params = [];
  const conds = ['b.is_active = true'];
  if (tenantId) {
    params.push(tenantId);
    conds.push(`b.tenant_id = $${params.length}::uuid`);
  }
  if (Array.isArray(branchIds)) {
    if (branchIds.length === 0) {
      const { versionNumber } = await getSettingsAsOf(asOf, tenantId);
      return {
        asOf,
        scoringConfigVersion: versionNumber,
        bankScore: 0,
        bankGrade: 'D',
        bankRawGrade: 'D',
        bankCappedByCriticalGap: false,
        branchCount: 0,
        branches: [],
        regions: [],
        categoryRanking: [],
      };
    }
    params.push(branchIds);
    conds.push(`b.id = ANY($${params.length}::uuid[])`);
  }
  if (regionId) {
    params.push(regionId);
    conds.push(`b.region_id = $${params.length}::uuid`);
  }

  const branchesRes = await query(
    `SELECT b.id, b.tenant_id, b.code, b.name, b.name_hi, b.category, b.region_id, r.code AS region_code, r.name AS region_name
     FROM branches b
     JOIN regions r ON r.id = b.region_id
     WHERE ${conds.join(' AND ')}
     ORDER BY b.code ASC`,
    params
  );

  const effectiveTenantId = tenantId || branchesRes.rows[0]?.tenant_id || null;
  const { versionNumber: configVersion, settings } = await getSettingsAsOf(
    asOf,
    effectiveTenantId
  );
  const pointsMap = settings.scorePoints || DEFAULT_SYSTEM_SETTINGS.scorePoints;
  const ptsCompliant = Number(pointsMap.COMPLIANT ?? 100);
  const ptsObs = Number(pointsMap.ACCEPTED_WITH_OBSERVATION ?? 80);
  const ptsNonComp = Number(pointsMap.NON_COMPLIANT ?? 0);

  // Single SQL aggregate across all scoped branches (replaces N+1 per-branch queries)
  const scopedIds = branchesRes.rows.map((b) => b.id);
  const aggRows =
    scopedIds.length === 0
      ? []
      : (
        await query(
          `WITH latest_dec AS (
               SELECT DISTINCT ON (rd.record_id) rd.record_id, rd.resulting_status
               FROM record_decisions rd
               WHERE rd.decided_at <= $2::timestamptz
                 AND ($3::uuid IS NULL OR rd.tenant_id = $3::uuid)
               ORDER BY rd.record_id, rd.decided_at DESC
             ),
             last_acc AS (
               SELECT DISTINCT ON (rd.record_id) rd.record_id, rd.resulting_status, rv.response_type
               FROM record_decisions rd
               JOIN record_versions rv ON rv.id = rd.record_version_id
               WHERE rd.decided_at <= $2::timestamptz
                 AND rd.resulting_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION')
                 AND ($3::uuid IS NULL OR rd.tenant_id = $3::uuid)
               ORDER BY rd.record_id, rd.decided_at DESC
             )
             SELECT cr.branch_id,
                    COALESCE(p.category, 'General') AS category,
                    COUNT(*)::int AS total_count,
                    COUNT(*) FILTER (
                      WHERE ld.resulting_status = 'WITHDRAWN' OR la.record_id IS NULL
                    )::int AS unaccepted_count,
                    COUNT(*) FILTER (
                      WHERE COALESCE(ld.resulting_status, '') <> 'WITHDRAWN' AND la.record_id IS NOT NULL
                    )::int AS accepted_count,
                    COUNT(*) FILTER (
                      WHERE COALESCE(ld.resulting_status, '') <> 'WITHDRAWN'
                        AND la.record_id IS NOT NULL
                        AND la.response_type = 'NOT_APPLICABLE'
                    )::int AS na_count,
                    COUNT(*) FILTER (
                      WHERE COALESCE(ld.resulting_status, '') <> 'WITHDRAWN'
                        AND la.record_id IS NOT NULL
                        AND la.response_type = 'NON_COMPLIANT'
                    )::int AS nc_count,
                    COUNT(*) FILTER (
                      WHERE pv.is_critical = true AND (
                        ld.resulting_status = 'WITHDRAWN'
                        OR la.record_id IS NULL
                        OR la.response_type = 'NON_COMPLIANT'
                      )
                    )::int AS critical_gap_count,
                    COALESCE(SUM(
                      CASE
                        WHEN COALESCE(ld.resulting_status, '') = 'WITHDRAWN' OR la.record_id IS NULL THEN 0
                        WHEN la.response_type = 'NOT_APPLICABLE' THEN 0
                        WHEN la.response_type = 'NON_COMPLIANT' THEN $4::numeric * COALESCE(pv.weight, 10)
                        WHEN la.resulting_status = 'ACCEPTED_WITH_OBSERVATION' THEN $5::numeric * COALESCE(pv.weight, 10)
                        ELSE $6::numeric * COALESCE(pv.weight, 10)
                      END
                    ), 0)::float8 AS weighted_points,
                    COALESCE(SUM(
                      CASE
                        WHEN COALESCE(ld.resulting_status, '') = 'WITHDRAWN' OR la.record_id IS NULL THEN 0
                        WHEN la.response_type = 'NOT_APPLICABLE' THEN 0
                        ELSE COALESCE(pv.weight, 10)
                      END
                    ), 0)::float8 AS total_weight
             FROM compliance_records cr
             JOIN parameters p ON p.id = cr.parameter_id
             JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
             LEFT JOIN latest_dec ld ON ld.record_id = cr.id
             LEFT JOIN last_acc la ON la.record_id = cr.id
             WHERE cr.branch_id = ANY($1::uuid[])
               AND cr.created_at <= $2::timestamptz
             GROUP BY cr.branch_id, COALESCE(p.category, 'General')`,
          [scopedIds, asOf, effectiveTenantId, ptsNonComp, ptsObs, ptsCompliant]
        )
      ).rows;

  const branchAggMap = new Map();
  for (const row of aggRows) {
    if (!branchAggMap.has(row.branch_id)) branchAggMap.set(row.branch_id, []);
    branchAggMap.get(row.branch_id).push(row);
  }

  const branchScores = [];
  const catAcc = {};
  const regAcc = {};

  branchesRes.rows.forEach((b) => {
    const rowsForBranch = branchAggMap.get(b.id) || [];
    let weightedPoints = 0;
    let totalWeight = 0;
    let acceptedCount = 0;
    let notApplicableCount = 0;
    let nonCompliantAcceptedCount = 0;
    let unacceptedCount = 0;
    let criticalGapCount = 0;
    let totalApplicable = 0;
    const categories = [];

    for (const r of rowsForBranch) {
      weightedPoints += Number(r.weighted_points || 0);
      totalWeight += Number(r.total_weight || 0);
      acceptedCount += r.accepted_count;
      notApplicableCount += r.na_count;
      nonCompliantAcceptedCount += r.nc_count;
      unacceptedCount += r.unaccepted_count;
      criticalGapCount += r.critical_gap_count;
      totalApplicable += r.total_count;

      categories.push({
        category: r.category,
        score:
          r.total_weight > 0
            ? Math.round((Number(r.weighted_points) / Number(r.total_weight)) * 10000) / 100
            : 0,
        weightedPoints: Number(r.weighted_points || 0),
        totalWeight: Number(r.total_weight || 0),
        acceptedCount: r.accepted_count,
        totalCount: r.total_count,
      });

      if (!catAcc[r.category]) {
        catAcc[r.category] = {
          category: r.category,
          weightedPoints: 0,
          totalWeight: 0,
          accepted: 0,
          total: 0,
        };
      }
      catAcc[r.category].weightedPoints += Number(r.weighted_points || 0);
      catAcc[r.category].totalWeight += Number(r.total_weight || 0);
      catAcc[r.category].accepted += r.accepted_count;
      catAcc[r.category].total += r.total_count;
    }

    const score =
      totalWeight > 0 ? Math.round((weightedPoints / totalWeight) * 10000) / 100 : 0;
    const gradeInfo = computeGrade(
      score,
      settings.gradeBands,
      criticalGapCount > 0,
      settings.criticalGradeCap
    );

    const s = {
      branchId: b.id,
      asOf,
      scoringConfigVersion: configVersion,
      score,
      grade: gradeInfo.grade,
      rawGrade: gradeInfo.rawGrade,
      cappedByCriticalGap: gradeInfo.cappedByCriticalGap,
      criticalGapCount,
      criticalGaps: [],
      totalApplicable,
      acceptedCount,
      notApplicableCount,
      nonCompliantAcceptedCount,
      unacceptedCount,
      categories,
    };
    branchScores.push({ ...b, ...s });

    if (!regAcc[b.region_id]) {
      regAcc[b.region_id] = {
        regionId: b.region_id,
        regionCode: b.region_code,
        regionName: b.region_name,
        scores: [],
        criticalGapBranches: 0,
      };
    }
    regAcc[b.region_id].scores.push(s.score);
    if (s.criticalGapCount > 0) regAcc[b.region_id].criticalGapBranches += 1;
  });

  const regions = Object.values(regAcc).map((r) => {
    const mean =
      r.scores.length > 0
        ? Math.round((r.scores.reduce((a, x) => a + x, 0) / r.scores.length) * 100) / 100
        : 0;
    return {
      regionId: r.regionId,
      regionCode: r.regionCode,
      regionName: r.regionName,
      branchCount: r.scores.length,
      meanScore: mean,
      criticalGapBranches: r.criticalGapBranches,
    };
  });

  const bankScore =
    branchScores.length > 0
      ? Math.round(
        (branchScores.reduce((acc, b) => acc + b.score, 0) / branchScores.length) * 100
      ) / 100
      : 0;

  // Apply the exact same critical-gap grade cap rule consistently at bank/scope level
  const anyCriticalGap = branchScores.some((b) => b.criticalGapCount > 0);
  const bankGradeInfo = computeGrade(
    bankScore,
    settings.gradeBands,
    anyCriticalGap,
    settings.criticalGradeCap
  );

  const categoryRanking = Object.values(catAcc)
    .map((c) => ({
      category: c.category,
      meanScore:
        c.totalWeight > 0 ? Math.round((c.weightedPoints / c.totalWeight) * 100) / 100 : 0,
      acceptedCount: c.accepted,
      totalCount: c.total,
    }))
    .sort((a, b) => b.meanScore - a.meanScore);

  return {
    asOf,
    scoringConfigVersion: configVersion,
    bankScore,
    bankGrade: bankGradeInfo.grade,
    bankRawGrade: bankGradeInfo.rawGrade,
    bankCappedByCriticalGap: bankGradeInfo.cappedByCriticalGap,
    branchCount: branchScores.length,
    branches: branchScores,
    regions,
    categoryRanking,
  };
}

export async function computeScoreTrends({ tenantId = null, branchIds = null, points = 6 }) {
  const now = new Date();
  const timestamps = [];
  for (let i = points - 1; i >= 0; i -= 1) {
    const d = new Date(now.getTime() - i * 14 * 24 * 60 * 60 * 1000);
    timestamps.push({ iso: d.toISOString(), date: d.toISOString().slice(0, 10) });
  }
  const snaps = await Promise.all(
    timestamps.map((t) => computeScopeDashboardScores({ tenantId, branchIds, asOf: t.iso }))
  );
  return timestamps.map((t, idx) => ({
    date: t.date,
    bankScore: snaps[idx].bankScore,
    scoringConfigVersion: snaps[idx].scoringConfigVersion,
    regions: snaps[idx].regions,
  }));
}
