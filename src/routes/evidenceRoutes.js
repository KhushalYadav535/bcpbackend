import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import { z } from 'zod';
import { buildDbScopeFromAuth, query, runWithDbScope, withTransaction } from '../db/pool.js';
import { env } from '../config/env.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { sha256Hex } from '../utils/crypto.js';
import { buildSignedEvidenceUrl, verifyEvidenceObjectToken } from '../utils/evidenceSigning.js';
import { analyzeAndStoreEvidence } from '../services/evidenceService.js';
import { renderSampleImageBuffer } from '../services/sampleService.js';
import { getActiveSettings } from '../services/settingsService.js';
import { writeAuditLog } from '../services/auditService.js';
import {
  assertBranchInScope,
  requireAuth,
  requireTenantContext,
  resolveAuthContextFromSession,
} from '../middleware/auth.js';

const router = express.Router();

// Single-object signed URL streaming MUST precede router.use(requireAuth) so <img src> works
// cleanly without a Bearer header or query JWT (PD-04).
router.get(
  '/:id/file',
  asyncHandler(async (req, res) => {
    if (typeof req.query?.token === 'string' && req.query.token.trim()) {
      throw new AppError(
        401,
        'Query string JWT tokens are forbidden; use 15-minute single-object signed URL (?sig=...)',
        'RAW_JWT_FORBIDDEN'
      );
    }

    let auth = null;
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      await new Promise((resolve, reject) => {
        requireAuth(req, res, (err) => (err ? reject(err) : resolve()));
      });
      auth = req.auth;
    } else if (typeof req.query?.sig === 'string' && req.query.sig.trim()) {
      const claims = verifyEvidenceObjectToken(req.query.sig.trim(), req.params.id);
      if (!claims) {
        throw new AppError(401, 'Invalid or expired single-object evidence signature', 'INVALID_EVIDENCE_SIGNATURE');
      }
      const uRes = await query(
        `SELECT u.id AS user_id, u.employee_code, u.full_name, u.full_name_hi, u.email, u.phone,
                u.is_active AS user_active, u.preferred_language, u.allow_multi_seat, u.offline_wipe_after,
                u.tenant_id AS user_tenant_id, u.is_super_admin,
                t.code AS tenant_code, t.name AS tenant_name, t.name_hi AS tenant_name_hi, t.status AS tenant_status
         FROM users u
         LEFT JOIN tenants t ON t.id = u.tenant_id
         WHERE u.id = $1`,
        [claims.uid]
      );
      const uRow = uRes.rows[0];
      if (!uRow) {
        throw new AppError(401, 'Signer account no longer active', 'UNAUTHORIZED');
      }
      auth = await resolveAuthContextFromSession(
        {
          id: null,
          token_jti: null,
          device_id: null,
          mfa_verified: true,
          active_seat_id: claims.sid || null,
          ...uRow,
        },
        {
          requestedSeat: claims.sid || null,
          headerTenantId: uRow.is_super_admin ? claims.tid : null,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'] || '',
        }
      );
      if (auth.tenantId !== claims.tid) {
        throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
      }
    } else {
      throw new AppError(401, 'Signed URL (?sig=...) or Bearer token required', 'UNAUTHORIZED');
    }

    if (!auth?.tenantId) {
      throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
    }

    const dbScope = buildDbScopeFromAuth(auth);
    const { ev, buf } = await runWithDbScope(dbScope, async () => {
      const evRes = await query(
        `SELECT ef.*, b.region_id, b.code AS branch_code
         FROM evidence_files ef
         JOIN branches b ON b.id = ef.branch_id
         WHERE ef.id = $1`,
        [req.params.id]
      );
      const evRow = evRes.rows[0];
      if (!evRow) throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
      if (evRow.evidence_status !== 'VERIFIED') {
        throw new AppError(403, 'Quarantined or rejected evidence cannot be served', 'EVIDENCE_NOT_VERIFIED');
      }
      await assertBranchInScope(auth, evRow.branch_id);

      const absPath = path.join(env.uploadDir, evRow.storage_path);
      let fileBuf = await fs.readFile(absPath).catch(() => null);
      if (!fileBuf) {
        const blobRes = await query('SELECT file_bytes FROM evidence_blobs WHERE evidence_id = $1', [evRow.id]);
        if (blobRes.rows[0]?.file_bytes) {
          fileBuf = Buffer.isBuffer(blobRes.rows[0].file_bytes)
            ? blobRes.rows[0].file_bytes
            : Buffer.from(blobRes.rows[0].file_bytes);
          await fs.mkdir(path.dirname(absPath), { recursive: true }).catch(() => {});
          await fs.writeFile(absPath, fileBuf).catch(() => {});
        }
      }
      if (!fileBuf && evRow.mime_type?.startsWith('image/')) {
        fileBuf = await renderSampleImageBuffer({
          title: `${evRow.branch_code || 'BRANCH'} • ${evRow.file_name}`,
          subtitle: `Verified Evidence (${evRow.sha256_hash.slice(0, 12)}...)`,
          badgeColor: evRow.has_flags ? '#B91C1C' : '#0F766E',
          stamp: `${evRow.branch_code || ''} | ${evRow.captured_at ? new Date(evRow.captured_at).toISOString().slice(0, 19) : ''} | ${evRow.latitude ?? ''},${evRow.longitude ?? ''}`,
        });
      }
      if (!fileBuf) throw new AppError(404, 'Stored evidence file missing on disk', 'FILE_MISSING');

      await withTransaction((client) =>
        writeAuditLog(client, {
          tenantId: evRow.tenant_id,
          actorUserId: auth.user.id,
          actorSeatId: auth.activeSeatId,
          actorRole: auth.activeRole,
          action: 'EVIDENCE_VIEWED',
          entityType: 'evidence_files',
          entityId: evRow.id,
          branchId: evRow.branch_id,
          regionId: evRow.region_id,
          ipAddress: req.ip,
          payload: { fileName: evRow.file_name, sha256: evRow.sha256_hash },
        })
      );

      return { ev: evRow, buf: fileBuf };
    });

    res.setHeader('Content-Type', ev.mime_type);
    res.setHeader('Content-Disposition', `inline; filename="${ev.file_name}"`);
    res.setHeader('Cache-Control', 'private, no-store, max-age=0');
    res.send(buf);
  })
);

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
        uploadedBySeatId: req.auth.activeSeatId,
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

    const signedUrl = out.evidence?.id
      ? buildSignedEvidenceUrl({
          evidenceId: out.evidence.id,
          tenantId: req.auth.tenantId,
          userId: req.auth.user.id,
          seatId: req.auth.activeSeatId,
        })
      : null;

    res.status(201).json({
      ...out,
      signedUrl,
      evidence: out.evidence ? { ...out.evidence, signedUrl } : out.evidence,
    });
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
        uploadedBySeatId: req.auth.activeSeatId,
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

    const signedUrl = out.evidence?.id
      ? buildSignedEvidenceUrl({
          evidenceId: out.evidence.id,
          tenantId: req.auth.tenantId,
          userId: req.auth.user.id,
          seatId: req.auth.activeSeatId,
        })
      : null;

    res.status(201).json({
      ...out,
      signedUrl,
      evidence: out.evidence ? { ...out.evidence, signedUrl } : out.evidence,
    });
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

// 4. Short-lived 15-min Single-Object Signed URL Endpoint (PD-04)
async function handleSignedUrlRequest(req, res) {
  const evRes = await query(
    `SELECT id, branch_id, tenant_id, file_name, mime_type, evidence_status
     FROM evidence_files
     WHERE id = $1`,
    [req.params.id]
  );
  const ev = evRes.rows[0];
  if (!ev) throw new AppError(404, 'Evidence file not found', 'NOT_FOUND');
  await assertBranchInScope(req.auth, ev.branch_id);
  if (ev.evidence_status !== 'VERIFIED') {
    throw new AppError(403, 'Quarantined or rejected evidence cannot be accessed', 'EVIDENCE_NOT_VERIFIED');
  }
  const signedUrl = buildSignedEvidenceUrl({
    evidenceId: ev.id,
    tenantId: req.auth.tenantId,
    userId: req.auth.user.id,
    seatId: req.auth.activeSeatId,
    ttlSeconds: 900,
  });
  res.json({
    evidenceId: ev.id,
    signedUrl,
    expiresInSeconds: 900,
    expiresAt: new Date(Date.now() + 900 * 1000).toISOString(),
  });
}

router.get('/:id/signed-url', requireAuth, asyncHandler(handleSignedUrlRequest));
router.post('/:id/signed-url', requireAuth, asyncHandler(handleSignedUrlRequest));

// 5. Evidence Metadata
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
    const signedUrl =
      ev.evidence_status === 'VERIFIED'
        ? buildSignedEvidenceUrl({
            evidenceId: ev.id,
            tenantId: req.auth.tenantId,
            userId: req.auth.user.id,
            seatId: req.auth.activeSeatId,
          })
        : null;
    res.json({ evidence: { ...ev, signedUrl } });
  })
);

export default router;
