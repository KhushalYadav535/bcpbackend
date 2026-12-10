import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import PDFDocument from 'pdfkit';
import ExcelJS from 'exceljs';
import { query } from '../db/pool.js';
import { env } from '../config/env.js';
import { sha256Hex, signReportToken } from '../utils/crypto.js';
import { computeBranchScore, computeScopeDashboardScores, computeScoreTrends } from './scoringService.js';
import { getActiveSettings } from './settingsService.js';

async function buildReportPayload(job) {
  const params = job.params || {};
  const asOf = params.asOf || new Date().toISOString();
  const tenantId = job.tenant_id;
  const { versionNumber } = await getActiveSettings(null, tenantId);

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
      `SELECT cr.record_code, p.code AS parameter_code, p.category, pv.title, pv.is_critical,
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
        new Date(r.created_at).toISOString(),
      ]),
    };
  }

  if (job.report_type === 'SCORE_TRENDS') {
    const scope = await computeScopeDashboardScores({ tenantId, asOf });
    const trends = await computeScoreTrends({ tenantId, points: 6 });
    return {
      title: 'Compliance Score Trends & Category Ranking Report',
      subtitle: `Bank Mean Score: ${scope.bankScore}% (Grade ${scope.bankGrade}) across ${scope.branchCount} branches`,
      scoreConfigVersion: scope.scoringConfigVersion,
      columns: ['Type / Date / Category', 'Score (%)', 'Details'],
      rows: [
        ...trends.map((t) => [`Trend ${t.date}`, String(t.bankScore), `Config v${t.scoringConfigVersion}`]),
        ...scope.categoryRanking.map((c) => [
          `Category: ${c.category}`,
          String(c.meanScore),
          `${c.acceptedCount}/${c.totalCount} accepted`,
        ]),
      ],
    };
  }

  // RO_QUALITY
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
     WHERE r.tenant_id = $1::uuid
     GROUP BY r.id, r.code, r.name
     ORDER BY r.code`,
    [tenantId]
  );
  return {
    title: 'RO Quality Indicators Report',
    subtitle: 'Regional Office Checking Turnaround, Return Rates & Observation Ratios',
    scoreConfigVersion: versionNumber,
    columns: ['Region', 'Total Checked', 'Clean Accept', 'Accept w/ Obs', 'Returned', 'Return Rate %', 'Avg Turnaround (Hrs)'],
    rows: roRes.rows.map((r) => {
      const rate = r.total_decisions > 0 ? ((r.returned_count / r.total_decisions) * 100).toFixed(1) : '0.0';
      return [
        `${r.region_code} - ${r.region_name}`,
        String(r.total_decisions),
        String(r.accepted_clean),
        String(r.accepted_obs),
        String(r.returned_count),
        `${rate}%`,
        String(r.avg_turnaround_hrs),
      ];
    }),
  };
}

async function generatePdfBuffer({ title, subtitle, scoreConfigVersion, columns, rows, generatedAtIso, verificationHash }) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 40, size: 'A4', layout: 'landscape' });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    doc.fontSize(16).fillColor('#0F172A').text('Branch Compliance Portal — Official Regulatory Report');
    doc.moveDown(0.3);
    doc.fontSize(13).fillColor('#1E3A8A').text(title);
    doc.fontSize(10).fillColor('#475569').text(subtitle);
    doc.moveDown(0.3);
    doc.fontSize(8.5).fillColor('#334155').text(
      `Generated At: ${generatedAtIso}   |   Scoring Config Version: v${scoreConfigVersion}   |   Content Hash (SHA-256): ${verificationHash}`
    );
    doc.moveDown(0.8);

    // Table header
    const startX = 40;
    const usableW = 760;
    const colW = Math.floor(usableW / Math.max(columns.length, 1));
    let y = doc.y;

    doc.rect(startX, y, usableW, 20).fill('#EFF6FF');
    doc.fillColor('#1E3A8A').fontSize(8.5);
    columns.forEach((col, i) => {
      doc.text(String(col), startX + i * colW + 4, y + 6, { width: colW - 8, ellipsis: true });
    });
    y += 22;

    doc.fillColor('#0F172A').fontSize(8);
    for (const row of rows) {
      if (y > 530) {
        doc.addPage();
        y = 40;
      }
      row.forEach((cell, i) => {
        doc.text(String(cell ?? ''), startX + i * colW + 4, y + 4, {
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

async function generateXlsxBuffer({ title, subtitle, scoreConfigVersion, columns, rows, generatedAtIso, verificationHash }) {
  const wb = new ExcelJS.Workbook();
  const sheet = wb.addWorksheet('Report');
  sheet.addRow([title]);
  sheet.addRow([subtitle]);
  sheet.addRow([`Generated At: ${generatedAtIso}`, `Score Config: v${scoreConfigVersion}`, `SHA-256: ${verificationHash}`]);
  sheet.addRow([]);
  const headerRow = sheet.addRow(columns);
  headerRow.font = { bold: true };
  rows.forEach((r) => sheet.addRow(r));
  sheet.columns.forEach((c) => {
    c.width = 24;
  });
  return Buffer.from(await wb.xlsx.writeBuffer());
}

export async function processReportJob(jobId) {
  const jobRes = await query('SELECT * FROM report_jobs WHERE id = $1', [jobId]);
  const job = jobRes.rows[0];
  if (!job || !['QUEUED', 'PROCESSING'].includes(job.status)) return job;

  await query("UPDATE report_jobs SET status = 'PROCESSING' WHERE id = $1", [jobId]);
  try {
    const payload = await buildReportPayload(job);
    const generatedAtIso = new Date().toISOString();
    const contentFingerprint = sha256Hex(JSON.stringify({ ...payload, generatedAtIso }));

    const fileBuffer =
      job.format === 'PDF'
        ? await generatePdfBuffer({ ...payload, generatedAtIso, verificationHash: contentFingerprint })
        : await generateXlsxBuffer({ ...payload, generatedAtIso, verificationHash: contentFingerprint });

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
    return upd.rows[0];
  } catch (err) {
    await query(
      "UPDATE report_jobs SET status = 'FAILED', error_message = $2 WHERE id = $1",
      [job.id, err.message]
    );
    throw err;
  }
}
