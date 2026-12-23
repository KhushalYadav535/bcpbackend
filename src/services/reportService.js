import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import PDFDocument from 'pdfkit';
import { getDbScope, migrationPool, query, runWithDbScope, withTransaction } from '../db/pool.js';
import { env } from '../config/env.js';
import { sha256Hex, signReportToken } from '../utils/crypto.js';
import { computeBranchScore, computeScopeDashboardScores, computeScoreTrends } from './scoringService.js';
import { getActiveSettings } from './settingsService.js';
import { createNotification } from './notificationService.js';
import { buildPortalRecordUrl, generateStandardWorkbookBuffer } from './excelExportService.js';

function buildJobDbScope(job) {
  if (job.scope_region_id) {
    return {
      tenantId: job.tenant_id,
      scopeType: 'REGION',
      regionId: job.scope_region_id,
      branchIds: Array.isArray(job.scope_branch_ids) ? job.scope_branch_ids.join(',') : '',
      isPlatformAdmin: 'false',
    };
  }
  if (Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0) {
    return {
      tenantId: job.tenant_id,
      scopeType: 'BRANCH',
      regionId: '',
      branchIds: job.scope_branch_ids.join(','),
      isPlatformAdmin: 'false',
    };
  }
  return {
    tenantId: job.tenant_id,
    scopeType: 'BANK',
    regionId: '',
    branchIds: '',
    isPlatformAdmin: 'false',
  };
}

async function resolveScopedBranchIdsForJob(job) {
  if (Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0) {
    return job.scope_branch_ids;
  }
  if (job.scope_region_id) {
    const r = await query(
      'SELECT id FROM branches WHERE tenant_id = $1::uuid AND region_id = $2::uuid AND is_active = true',
      [job.tenant_id, job.scope_region_id]
    );
    return r.rows.map((x) => x.id);
  }
  return null;
}

async function buildReportPayload(job) {
  const params = job.params || {};
  const asOf = params.asOf || params.filters?.asOfDate || new Date().toISOString();
  const tenantId = job.tenant_id;
  const { versionNumber } = await getActiveSettings(null, tenantId);
  const tRes = await query('SELECT name FROM tenants WHERE id = $1', [tenantId]);
  const bankName = tRes.rows[0]?.name || 'Branch Compliance Portal';

  if (job.report_type === 'BRANCH_STATEMENT') {
    const branchId = params.branchId;
    const branchRes = await query(
      `SELECT b.*, r.name AS region_name, r.code AS region_code
       FROM branches b JOIN regions r ON r.id = b.region_id
       WHERE b.id = $1 AND b.tenant_id = $2::uuid`,
      [branchId, tenantId]
    );
    const branch = branchRes.rows[0];
    const score = await computeBranchScore(branchId, asOf, tenantId);
    const rowsRes = await query(
      `SELECT cr.id, cr.record_code, p.code AS parameter_code, p.category, pv.title, pv.is_critical,
              cr.lifecycle_status, cr.due_for_refresh, cr.refresh_due_date,
              (
                SELECT rv.response_type
                FROM record_versions rv
                WHERE rv.record_id = cr.id AND rv.submitted_at <= $2::timestamptz
                ORDER BY rv.version_number DESC LIMIT 1
              ) AS response_as_of,
              (
                SELECT rd.resulting_status
                FROM record_decisions rd
                WHERE rd.record_id = cr.id AND rd.decided_at <= $2::timestamptz
                ORDER BY rd.decided_at DESC LIMIT 1
              ) AS status_as_of
       FROM compliance_records cr
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       WHERE cr.branch_id = $1 AND cr.created_at <= $2::timestamptz
       ORDER BY p.category, p.code`,
      [branchId, asOf]
    );
    return {
      bankName,
      title: `Branch Compliance Statement — ${branch?.code || ''} (${branch?.name || ''})`,
      subtitle: `Statement As On: ${new Date(asOf).toISOString()} | Score: ${score.score}% (Grade ${score.grade})`,
      scoreConfigVersion: score.scoringConfigVersion || versionNumber,
      columns: ['Record Code', 'Category', 'Parameter', 'Critical', 'Response', 'Status As Of', 'Due Refresh'],
      rows: rowsRes.rows.map((r) => [
        r.record_code,
        r.category,
        r.title,
        r.is_critical ? 'YES' : 'NO',
        r.response_as_of || 'NOT_CAPTURED',
        r.status_as_of || 'NOT_CAPTURED',
        r.due_for_refresh ? 'YES' : 'NO',
      ]),
    };
  }

  if (job.report_type === 'AUDITOR_OBSERVATIONS') {
    const conds = ['b.tenant_id = $1::uuid'];
    const qParams = [tenantId];
    if (job.scope_region_id) {
      qParams.push(job.scope_region_id);
      conds.push(`b.region_id = $${qParams.length}::uuid`);
    }
    if (Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0) {
      qParams.push(job.scope_branch_ids);
      conds.push(`ao.branch_id = ANY($${qParams.length}::uuid[])`);
    }
    if (params.visitId) {
      qParams.push(params.visitId);
      conds.push(`ao.visit_id = $${qParams.length}`);
    }
    if (params.branchId) {
      qParams.push(params.branchId);
      conds.push(`ao.branch_id = $${qParams.length}`);
    }
    if (params.fromDate) {
      qParams.push(params.fromDate);
      conds.push(`ao.created_at >= $${qParams.length}::timestamptz`);
    }
    if (params.toDate) {
      qParams.push(params.toDate);
      conds.push(`ao.created_at <= $${qParams.length}::timestamptz`);
    }
    const obsRes = await query(
      `SELECT b.code AS branch_code, b.name AS branch_name, ao.severity, ao.title,
              ao.ho_decision, ao.is_frozen, ao.created_at, u.full_name AS auditor_name,
              cr.record_code
       FROM auditor_observations ao
       JOIN branches b ON b.id = ao.branch_id
       JOIN users u ON u.id = ao.auditor_user_id
       LEFT JOIN compliance_records cr ON cr.id = ao.record_id
       WHERE ${conds.join(' AND ')}
       ORDER BY ao.created_at DESC`,
      qParams
    );
    return {
      bankName,
      title: 'Auditor Observation Report',
      subtitle: `Total Observations: ${obsRes.rows.length}`,
      scoreConfigVersion: versionNumber,
      columns: ['Branch', 'Record Code', 'Severity', 'Title', 'Auditor', 'HO Decision', 'Frozen', 'Logged At'],
      rows: obsRes.rows.map((r) => [
        `${r.branch_code} - ${r.branch_name}`,
        r.record_code || 'BRANCH_LEVEL',
        r.severity,
        r.title,
        r.auditor_name,
        r.ho_decision,
        r.is_frozen ? 'YES' : 'NO',
        new Date(r.created_at),
      ]),
    };
  }

  if (job.report_type === 'SCORE_TRENDS') {
    const scopedBranchIds = await resolveScopedBranchIdsForJob(job);
    const scope = await computeScopeDashboardScores({
      tenantId,
      branchIds: scopedBranchIds,
      regionId: job.scope_region_id || null,
      asOf,
    });
    const trends = await computeScoreTrends({
      tenantId,
      branchIds: scopedBranchIds,
      points: 6,
    });
    return {
      bankName,
      title: 'Compliance Score Trends & Category Ranking Report',
      subtitle: `Scoped Mean Score: ${scope.bankScore}% (Grade ${scope.bankGrade}) across ${scope.branchCount} branch(es)`,
      scoreConfigVersion: scope.scoringConfigVersion,
      columns: ['Type / Date / Category', 'Score (%)', 'Details'],
      rows: [
        ...trends.map((t) => [`Trend ${t.date}`, Number(t.bankScore), `Config v${t.scoringConfigVersion}`]),
        ...scope.categoryRanking.map((c) => [
          `Category: ${c.category}`,
          Number(c.meanScore),
          `${c.acceptedCount}/${c.totalCount} accepted`,
        ]),
      ],
    };
  }

  if (job.report_type === 'COMPLIANCE_POSITION' || job.report_type === 'EXCEL_EXPORT') {
    const conds = ['b.tenant_id = $1::uuid', 'b.is_active = true'];
    const qParams = [tenantId];
    const f = params.filters || {};
    if (job.scope_region_id || f.regionId) {
      qParams.push(job.scope_region_id || f.regionId);
      conds.push(`b.region_id = $${qParams.length}::uuid`);
    }
    if ((Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0) || f.branchId) {
      const bIds = Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0
        ? job.scope_branch_ids
        : [f.branchId];
      qParams.push(bIds);
      conds.push(`cr.branch_id = ANY($${qParams.length}::uuid[])`);
    }
    if (f.category) {
      qParams.push(f.category);
      conds.push(`p.category = $${qParams.length}`);
    }
    if (f.parameterId) {
      qParams.push(f.parameterId);
      conds.push(`cr.parameter_id = $${qParams.length}::uuid`);
    }
    const recRes = await query(
      `SELECT cr.id, cr.record_code, r.name AS region_name, b.code AS branch_code, b.name AS branch_name,
              p.category, p.code AS parameter_code, pv.title, pv.is_critical,
              cr.lifecycle_status, rv.response_type, cr.latest_version_number, cr.last_submitted_at
       FROM compliance_records cr
       JOIN branches b ON b.id = cr.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)
       WHERE ${conds.join(' AND ')}
       ORDER BY r.code, b.code, p.category, p.code`,
      qParams
    );
    return {
      bankName,
      title: 'Full Compliance Register / Position Dataset Export',
      subtitle: `Total Records: ${recRes.rows.length}`,
      scoreConfigVersion: versionNumber,
      columns: [
        { header: 'Record Code', width: 22 },
        { header: 'Region', width: 18 },
        { header: 'SOL Code', width: 14 },
        { header: 'Branch Name', width: 24 },
        { header: 'Category', width: 20 },
        { header: 'Parameter Code', width: 16 },
        { header: 'Parameter Title', width: 32 },
        { header: 'Critical', width: 10 },
        { header: 'Status', width: 22 },
        { header: 'Response Type', width: 16 },
        { header: 'Version', type: 'int', width: 10 },
        { header: 'Submitted At', type: 'datetime', width: 18 },
      ],
      rows: recRes.rows.map((r) => [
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
      ]),
    };
  }

  // RO_QUALITY (PD-05: scoped strictly to caller region when RO_CHECKER!)
  const roParams = [tenantId];
  const roConds = ['r.tenant_id = $1::uuid'];
  if (job.scope_region_id) {
    roParams.push(job.scope_region_id);
    roConds.push(`r.id = $${roParams.length}::uuid`);
  } else if (Array.isArray(job.scope_branch_ids) && job.scope_branch_ids.length > 0) {
    roConds.push('1=0');
  }

  const roRes = await query(
    `SELECT r.code AS region_code, r.name AS region_name,
            COUNT(rd.id)::int AS total_decisions,
            COUNT(*) FILTER (WHERE rd.decision_type = 'ACCEPT')::int AS accepted_clean,
            COUNT(*) FILTER (WHERE rd.decision_type = 'ACCEPT_WITH_OBSERVATION')::int AS accepted_obs,
            COUNT(*) FILTER (WHERE rd.decision_type = 'RETURN')::int AS returned_count,
            COALESCE(ROUND(AVG(EXTRACT(EPOCH FROM (rd.decided_at - rv.submitted_at)) / 3600.0)::numeric, 2), 0) AS avg_turnaround_hrs
     FROM regions r
     LEFT JOIN branches b ON b.region_id = r.id
     LEFT JOIN compliance_records cr ON cr.branch_id = b.id
     LEFT JOIN record_decisions rd ON rd.record_id = cr.id AND rd.actor_role = 'RO_CHECKER'
     LEFT JOIN record_versions rv ON rv.id = rd.record_version_id
     WHERE ${roConds.join(' AND ')}
     GROUP BY r.id, r.code, r.name
     ORDER BY r.code`,
    roParams
  );

  return {
    bankName,
    title: 'RO Verification Quality & SLA Indicators',
    subtitle: 'Regional Office acceptance, observation, return rates, and turnaround time',
    scoreConfigVersion: versionNumber,
    columns: [
      { header: 'RO Code', width: 16 },
      { header: 'RO Name', width: 24 },
      { header: 'Total Decisions', type: 'int', width: 16 },
      { header: 'Accepted Clean', type: 'int', width: 16 },
      { header: 'Accepted w/ Obs', type: 'int', width: 16 },
      { header: 'Returned', type: 'int', width: 12 },
      { header: 'Avg Turnaround (Hrs)', type: 'number', width: 20 },
    ],
    rows: roRes.rows.map((r) => [
      r.region_code,
      r.region_name,
      Number(r.total_decisions || 0),
      Number(r.accepted_clean || 0),
      Number(r.accepted_obs || 0),
      Number(r.returned_count || 0),
      Number(r.avg_turnaround_hrs || 0),
    ]),
  };
}

async function generatePdfBuffer({ title, subtitle, scoreConfigVersion, columns, rows, generatedAtIso, verificationHash }) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 40, size: 'A4', layout: 'landscape' });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    doc.fontSize(16).fillColor('#0F172A').text(title, { align: 'left' });
    doc.moveDown(0.3);
    doc.fontSize(10).fillColor('#334155').text(subtitle);
    doc.fontSize(9).fillColor('#475569').text(
      `Generated At: ${generatedAtIso}  |  Scoring Config Version: v${scoreConfigVersion}  |  Verification SHA-256: ${verificationHash.slice(0, 24)}...`
    );
    doc.moveDown(0.8);

    const startX = 40;
    const usableW = 760;
    const colW = usableW / Math.max(columns.length, 1);
    let y = doc.y;

    doc.rect(startX, y, usableW, 20).fill('#EFF6FF');
    doc.fillColor('#1E3A8A').fontSize(8.5);
    columns.forEach((col, i) => {
      const label = typeof col === 'string' ? col : col.header;
      doc.text(String(label), startX + i * colW + 4, y + 6, { width: colW - 8, ellipsis: true });
    });
    y += 22;

    doc.fillColor('#0F172A').fontSize(8);
    for (const row of rows) {
      if (y > 530) {
        doc.addPage();
        y = 40;
      }
      row.forEach((cell, i) => {
        const val = cell && typeof cell === 'object' && !(cell instanceof Date) ? cell.text : cell;
        doc.text(String(val ?? ''), startX + i * colW + 4, y + 4, {
          width: colW - 8,
          height: 16,
          ellipsis: true,
        });
      });
      doc.moveTo(startX, y + 18).lineTo(startX + usableW, y + 18).strokeColor('#E2E8F0').lineWidth(0.5).stroke();
      y += 20;
    }

    doc.moveDown(1);
    doc.fontSize(7.5).fillColor('#64748B').text(
      `End of Report | Document SHA-256 Fingerprint: ${verificationHash}`,
      40,
      Math.min(y + 16, 555)
    );
    doc.end();
  });
}

async function generateXlsxBuffer({ bankName, title, subtitle, columns, rows, job }) {
  const { buffer } = await generateStandardWorkbookBuffer([
    {
      sheetName: job.report_type.slice(0, 28),
      bankName: bankName || 'Branch Compliance Portal',
      reportTitle: title,
      auth: {
        activeRole: job.scope_role || 'HO_VIEWER',
        activeSeat: {
          seatCode: job.params?.requestedBySeat || job.scope_role || 'PORTAL',
          regionName: job.scope_region_id || '',
        },
        user: { fullName: job.params?.requestedByName || 'Report Scheduler' },
      },
      filtersSummary: subtitle || 'None',
      asOnDate: job.params?.asOf || new Date(),
      columns: columns.map((c) => (typeof c === 'string' ? { header: c } : c)),
      rows,
    },
  ]);
  return buffer;
}

export async function processReportJob(jobId) {
  const currentScope = getDbScope();
  const lookupRes = currentScope
    ? await query('SELECT * FROM report_jobs WHERE id = $1', [jobId])
    : await migrationPool.query('SELECT * FROM report_jobs WHERE id = $1', [jobId]);
  const job = lookupRes.rows[0];
  if (!job || !['QUEUED', 'PROCESSING'].includes(job.status)) return job;

  const effectiveScope = currentScope || buildJobDbScope(job);
  return runWithDbScope(effectiveScope, async () => {
    await query("UPDATE report_jobs SET status = 'PROCESSING' WHERE id = $1", [jobId]);
    try {
      const payload = await buildReportPayload(job);
      const generatedAtIso = new Date().toISOString();
      const contentFingerprint = sha256Hex(JSON.stringify({ ...payload, generatedAtIso }));

      const fileBuffer =
        job.format === 'PDF'
          ? await generatePdfBuffer({ ...payload, generatedAtIso, verificationHash: contentFingerprint })
          : await generateXlsxBuffer({ ...payload, job });

      const finalSha256 = sha256Hex(fileBuffer);
      await fs.mkdir(env.reportDir, { recursive: true });
      const ext = job.format.toLowerCase();
      const fileName = `${job.report_type.toLowerCase()}-${job.id.slice(0, 8)}.${ext}`;
      const absPath = path.join(env.reportDir, fileName);
      await fs.writeFile(absPath, fileBuffer);

      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      const downloadToken = signReportToken({
        jobId: job.id,
        exp: expiresAt.getTime(),
        nonce: crypto.randomUUID(),
      });

      const upd = await query(
        `UPDATE report_jobs
         SET status = 'COMPLETED',
             file_path = $2,
             file_name = $3,
             document_hash = $4,
             score_config_version = $5,
             download_token = $6,
             download_expires_at = $7,
             completed_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [
          job.id,
          fileName,
          fileName,
          finalSha256,
          payload.scoreConfigVersion,
          downloadToken,
          expiresAt.toISOString(),
        ]
      );

      if (job.requested_by) {
        await withTransaction((client) =>
          createNotification(client, {
            userId: job.requested_by,
            tenantId: job.tenant_id,
            eventType: 'REPORT_READY',
            title: `Export Ready (${job.report_type})`,
            titleHi: `रिपोर्ट तैयार है (${job.report_type})`,
            message: `Your ${job.format} file (${fileName}) is ready. 24h download token issued.`,
            messageHi: `आपकी ${job.format} रिपोर्ट (${fileName}) डाउनलोड के लिए तैयार है।`,
            severity: 'INFO',
            entityType: 'report_jobs',
            entityId: job.id,
          })
        );
      }

      return upd.rows[0];
    } catch (err) {
      await query(
        "UPDATE report_jobs SET status = 'FAILED', error_message = $2 WHERE id = $1",
        [job.id, err.message]
      );
      throw err;
    }
  });
}
