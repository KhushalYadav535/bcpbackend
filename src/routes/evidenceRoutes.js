import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { env } from '../config/env.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { sha256Hex } from '../utils/crypto.js';
import { analyzeAndStoreEvidence } from '../services/evidenceService.js';
import { renderSampleImageBuffer } from '../services/sampleService.js';
import { getActiveSettings } from '../services/settingsService.js';
import { writeAuditLog } from '../services/auditService.js';
import { assertBranchInScope, requireAuth, requireTenantContext } from '../middleware/auth.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 },
});

function parseJsonSafe(val, fallback = {}) {
  if (!val) return fallback;
  if (typeof val === 'object') return val;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

// 1. Direct Evidence Upload (Quarantine -> Malware Scan -> Verified WORM Store)
router.post(
  '/upload',
  requireAuth,
  upload.single('file'),
  asyncHandler(async (req, res) => {
    let buffer;
    let fileName;
    let mimeType;

    if (req.file) {
      buffer = req.file.buffer;
      fileName = req.file.originalname;
      mimeType = req.file.mimetype;
    } else if (req.body?.fileBase64) {
      const cleaned = String(req.body.fileBase64).replace(/^data:[^;]+;base64,/, '');
      buffer = Buffer.from(cleaned, 'base64');
      fileName = req.body.fileName || `capture-${Date.now()}.jpg`;
      mimeType = req.body.mimeType || 'image/jpeg';
    } else {
      throw new AppError(400, 'Evidence file or fileBase64 is required', 'MISSING_FILE');
    }

    const branchId = req.body.branchId;
    if (!branchId) throw new AppError(400, 'branchId is required', 'MISSING_BRANCH');

    const out = await withTransaction(async (client) => {
      await assertBranchInScope(req.auth, branchId, client);
      const branchRes = await client.query('SELECT * FROM branches WHERE id = $1', [branchId]);
      const branch = branchRes.rows[0];
      if (!branch) throw new AppError(404, 'Branch not found', 'NOT_FOUND');

      return analyzeAndStoreEvidence(client, {
        buffer,
        fileName,
        mimeType,
        branch,
        recordId: req.body.recordId || null,
        recordVersionId: req.body.recordVersionId || null,
        auditorObservationId: req.body.auditorObservationId || null,
        uploadedBy: req.auth.user.id,
        actorRole: req.auth.activeRole,
        latitude:
          req.body.latitude !== undefined && req.body.latitude !== ''
            ? Number(req.body.latitude)
            : null,
        longitude:
          req.body.longitude !== undefined && req.body.longitude !== ''
            ? Number(req.body.longitude)
            : null,
        gpsAccuracyM:
          req.body.gpsAccuracyM !== undefined && req.body.gpsAccuracyM !== ''
            ? Number(req.body.gpsAccuracyM)
            : null,
        capturedAt: req.body.capturedAt || null,
        deviceInfo: parseJsonSafe(req.body.deviceInfo, {}),
        stampData: parseJsonSafe(req.body.stampData, {}),
      });
    });

    if (out.rejected) {
      return res.status(422).json({
        type: 'urn:bcp:error:malware-or-invalid-file',
        title: 'Unprocessable Entity',
        status: 422,
        detail: out.reason,
        code: 'MALWARE_OR_INVALID_FILE',
        evidence: out.evidence,
        error: { code: 'MALWARE_OR_INVALID_FILE', message: out.reason },
      });
    }

    res.status(201).json(out);
  })
);

// 2. Resumable Upload Protocol (for weak branch networks)
router.post(
  '/uploads/init',
  requireAuth,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      branchId: z.string().uuid(),
      fileName: z.string().min(1),
      mimeType: z.string().min(3),
      totalSize: z.number().int().positive(),
      totalChunks: z.number().int().positive().max(200),
      expectedSha256: z.string().optional(),
      metadata: z.record(z.any()).default({}),
    });
    const body = schema.parse(req.body);
    await assertBranchInScope(req.auth, body.branchId);

    const ins = await query(
      `INSERT INTO resumable_uploads (
        tenant_id, branch_id, uploaded_by, file_name, mime_type, total_size, total_chunks, expected_sha256, metadata
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
      RETURNING *`,
      [
        req.auth.tenantId,
        body.branchId,
        req.auth.user.id,
        body.fileName,
        body.mimeType,
        body.totalSize,
        body.totalChunks,
        body.expectedSha256 || null,
        JSON.stringify(body.metadata),
      ]
    );
    await fs.mkdir(path.join(env.chunkDir, ins.rows[0].id), { recursive: true });
    res.status(201).json({ upload: ins.rows[0] });
  })
);

router.put(
  '/uploads/:uploadId/chunks/:chunkIndex',
  requireAuth,
  express.raw({ type: '*/*', limit: '5mb' }),
  asyncHandler(async (req, res) => {
    const { uploadId } = req.params;
    const chunkIndex = Number(req.params.chunkIndex);
    const upRes = await query(
      'SELECT * FROM resumable_uploads WHERE id = $1 AND tenant_id = $2::uuid',
      [uploadId, req.auth.tenantId]
    );
    const up = upRes.rows[0];
    if (!up || up.status !== 'IN_PROGRESS') {
      throw new AppError(404, 'Active resumable upload session not found', 'NOT_FOUND');
    }
    if (chunkIndex < 0 || chunkIndex >= up.total_chunks) {
      throw new AppError(400, 'Invalid chunk index', 'BAD_CHUNK');
    }

    const chunkBuf = Buffer.isBuffer(req.body)
      ? req.body
      : Buffer.from(req.body?.chunkBase64 || '', 'base64');

    const uploadDir = path.join(env.chunkDir, uploadId);
    await fs.mkdir(uploadDir, { recursive: true });
    await fs.writeFile(path.join(uploadDir, `chunk-${chunkIndex}.part`), chunkBuf);

    const existing = Array.isArray(up.received_chunks) ? up.received_chunks : [];
    const nextSet = Array.from(new Set([...existing, chunkIndex])).sort((a, b) => a - b);

    await query(
      'UPDATE resumable_uploads SET received_chunks = $2, updated_at = NOW() WHERE id = $1',
      [uploadId, JSON.stringify(nextSet)]
    );

    res.json({
      uploadId,
      receivedChunks: nextSet,
      totalChunks: up.total_chunks,
      complete: nextSet.length === up.total_chunks,
    });
  })
);

router.get(
  '/uploads/:uploadId/status',
  requireAuth,
  asyncHandler(async (req, res) => {
    const upRes = await query(
      'SELECT * FROM resumable_uploads WHERE id = $1 AND tenant_id = $2::uuid',
      [req.params.uploadId, req.auth.tenantId]
    );
    if (!upRes.rows[0]) throw new AppError(404, 'Upload session not found', 'NOT_FOUND');
    res.json({ upload: upRes.rows[0] });
  })
);

router.post(
  '/uploads/:uploadId/complete',
  requireAuth,
  asyncHandler(async (req, res) => {
    const upRes = await query(
      'SELECT * FROM resumable_uploads WHERE id = $1 AND tenant_id = $2::uuid',
      [req.params.uploadId, req.auth.tenantId]
    );
    const up = upRes.rows[0];
    if (!up) throw new AppError(404, 'Upload session not found', 'NOT_FOUND');
    if (up.status !== 'IN_PROGRESS') throw new AppError(400, 'Upload already completed', 'ALREADY_COMPLETED');

    const uploadDir = path.join(env.chunkDir, up.id);
    const buffers = [];
    for (let i = 0; i < up.total_chunks; i += 1) {
      try {
        const part = await fs.readFile(path.join(uploadDir, `chunk-${i}.part`));
        buffers.push(part);
      } catch {
        throw new AppError(400, `Missing chunk ${i} of ${up.total_chunks}`, 'MISSING_CHUNK');
      }
    }
    const finalBuffer = Buffer.concat(buffers);

    if (up.expected_sha256 && sha256Hex(finalBuffer) !== up.expected_sha256) {
      throw new AppError(400, 'SHA-256 checksum mismatch after chunk assembly', 'CHECKSUM_MISMATCH');
    }

    const out = await withTransaction(async (client) => {
      await assertBranchInScope(req.auth, up.branch_id, client);
      const branchRes = await client.query('SELECT * FROM branches WHERE id = $1', [up.branch_id]);
      const branch = branchRes.rows[0];
      const meta = up.metadata || {};

      const stored = await analyzeAndStoreEvidence(client, {
        buffer: finalBuffer,
        fileName: up.file_name,
        mimeType: up.mime_type,
        branch,
        recordId: meta.recordId || null,
        recordVersionId: meta.recordVersionId || null,
        uploadedBy: req.auth.user.id,
        actorRole: req.auth.activeRole,
        latitude: meta.latitude ?? null,
        longitude: meta.longitude ?? null,
        gpsAccuracyM: meta.gpsAccuracyM ?? null,
        capturedAt: meta.capturedAt || null,
        deviceInfo: meta.deviceInfo || {},
        stampData: meta.stampData || {},
      });

      await client.query("UPDATE resumable_uploads SET status = 'COMPLETED', updated_at = NOW() WHERE id = $1", [up.id]);
      return stored;
    });

    await fs.rm(uploadDir, { recursive: true, force: true }).catch(() => {});

    if (out.rejected) {
      return res.status(422).json({
        type: 'urn:bcp:error:malware-or-invalid-file',
        title: 'Unprocessable Entity',
        status: 422,
        detail: out.reason,
        code: 'MALWARE_OR_INVALID_FILE',
        evidence: out.evidence,
        error: { code: 'MALWARE_OR_INVALID_FILE', message: out.reason },
      });
    }

    res.status(201).json(out);
  })
);

// 3. Branch Storage Usage Metering + Tier Breakdown (HOT / INFREQUENT / ARCHIVE)
router.get(
  '/usage/:branchId',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { branchId } = req.params;
    await assertBranchInScope(req.auth, branchId);
    const year = Number(req.query.year || new Date().getUTCFullYear());
    const { settings } = await getActiveSettings(null, req.auth.tenantId);

    const usageRes = await query(
      `SELECT
         COUNT(*)::int AS file_count,
         COALESCE(SUM(file_size), 0)::bigint AS used_bytes,
         COUNT(*) FILTER (WHERE storage_tier = 'HOT')::int AS hot_count,
         COUNT(*) FILTER (WHERE storage_tier = 'INFREQUENT')::int AS infrequent_count,
         COUNT(*) FILTER (WHERE storage_tier = 'ARCHIVE')::int AS archive_count
       FROM evidence_files
       WHERE branch_id = $1 AND year = $2 AND evidence_status = 'VERIFIED'`,
      [branchId, year]
    );
    const row = usageRes.rows[0];
    const usedBytes = Number(row.used_bytes);
    const quotaBytes = (settings.storageAllowanceMbPerBranchYear || 500) * 1024 * 1024;
    const usagePct = quotaBytes > 0 ? Math.round((usedBytes / quotaBytes) * 1000) / 10 : 0;

    res.json({
      branchId,
      year,
      fileCount: row.file_count,
      usedBytes,
      usedMb: Math.round((usedBytes / (1024 * 1024)) * 100) / 100,
      quotaMb: settings.storageAllowanceMbPerBranchYear || 500,
      usagePct,
      alert80Pct: usagePct >= 80,
      tiers: {
        HOT: row.hot_count,
        INFREQUENT: row.infrequent_count,
        ARCHIVE: row.archive_count,
      },
    });
  })
);

// 4. Evidence Metadata
router.get(
  '/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    const evRes = await query(
      `SELECT ef.*, b.code AS branch_code, b.name AS branch_name, u.full_name AS uploaded_by_name
       FROM evidence_files ef
       JOIN branches b ON b.id = ef.branch_id
       JOIN users u ON u.id = ef.uploaded_by
       WHERE ef.id = $1`,
      [req.params.id]
    );
    const ev = evRes.rows[0];
    if (!ev) throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
    await assertBranchInScope(req.auth, ev.branch_id);
    res.json({ evidence: ev });
  })
);

// 5. Stream Verified Evidence File (Disk -> evidence_blobs fallback -> Rendered sample fallback)
router.get(
  '/:id/file',
  requireAuth,
  asyncHandler(async (req, res) => {
    const evRes = await query(
      `SELECT ef.*, b.region_id, b.code AS branch_code
       FROM evidence_files ef
       JOIN branches b ON b.id = ef.branch_id
       WHERE ef.id = $1`,
      [req.params.id]
    );
    const ev = evRes.rows[0];
    if (!ev) throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
    if (ev.evidence_status !== 'VERIFIED') {
      throw new AppError(403, 'Quarantined or rejected evidence cannot be served', 'EVIDENCE_NOT_VERIFIED');
    }
    await assertBranchInScope(req.auth, ev.branch_id);

    const absPath = path.join(env.uploadDir, ev.storage_path);
    let buf = await fs.readFile(absPath).catch(() => null);
    if (!buf) {
      const blobRes = await query(
        'SELECT file_bytes FROM evidence_blobs WHERE evidence_id = $1',
        [ev.id]
      );
      if (blobRes.rows[0]?.file_bytes) {
        buf = Buffer.isBuffer(blobRes.rows[0].file_bytes)
          ? blobRes.rows[0].file_bytes
          : Buffer.from(blobRes.rows[0].file_bytes);
        await fs.mkdir(path.dirname(absPath), { recursive: true }).catch(() => {});
        await fs.writeFile(absPath, buf).catch(() => {});
      }
    }
    if (!buf && ev.mime_type?.startsWith('image/')) {
      buf = await renderSampleImageBuffer({
        title: `${ev.branch_code || 'BRANCH'} • ${ev.file_name}`,
        subtitle: `Verified Evidence (${ev.sha256_hash.slice(0, 12)}...)`,
        badgeColor: ev.has_flags ? '#B91C1C' : '#0F766E',
        stamp: `${ev.branch_code || ''} | ${ev.captured_at ? new Date(ev.captured_at).toISOString().slice(0, 19) : ''} | ${ev.latitude ?? ''},${ev.longitude ?? ''}`,
      });
    }
    if (!buf) throw new AppError(404, 'Stored evidence file missing on disk', 'FILE_MISSING');

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: ev.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'EVIDENCE_VIEWED',
        entityType: 'evidence_files',
        entityId: ev.id,
        branchId: ev.branch_id,
        regionId: ev.region_id,
        ipAddress: req.ip,
        payload: { fileName: ev.file_name, sha256: ev.sha256_hash },
      })
    );

    res.setHeader('Content-Type', ev.mime_type);
    res.setHeader('Content-Disposition', `inline; filename="${ev.file_name}"`);
    res.send(buf);
  })
);

export default router;
