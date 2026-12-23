import express from 'express';
import multer from 'multer';
import ExcelJS from 'exceljs';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { evaluateApplicability, SUPPORTED_FIELD_TYPES } from '../utils/rulesEngine.js';
import { writeAuditLog } from '../services/auditService.js';
import { notifyRoleUsers } from '../services/notificationService.js';
import { syncRegisterForParameterVersion } from '../services/registerSyncService.js';
import { generateStandardWorkbookBuffer } from '../services/excelExportService.js';
import { requireAuth, requireRoles, requireTenantContext } from '../middleware/auth.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

const fieldSchemaZod = z.object({
  key: z.string().min(1),
  label: z.string().min(1),
  labelHi: z.string().optional().default(''),
  type: z.enum(SUPPORTED_FIELD_TYPES),
  required: z.boolean().default(true),
  captureMode: z.enum(['RECURRING', 'ONE_TIME']).optional().default('RECURRING'),
  prefillSource: z.string().optional().default(''),
  options: z.array(z.string()).optional().default([]),
  helpText: z.string().optional().default(''),
});

// 1. List all parameters with active & latest versions
router.get(
  '/',
  requireAuth,
  asyncHandler(async (req, res) => {
    const paramsRes = await query(
      `SELECT p.*,
              (SELECT row_to_json(av) FROM (
                SELECT pv.*, u.full_name AS created_by_name, u2.full_name AS reviewed_by_name
                FROM parameter_versions pv
                LEFT JOIN users u ON u.id = pv.created_by
                LEFT JOIN users u2 ON u2.id = pv.reviewed_by
                WHERE pv.parameter_id = p.id AND pv.status = 'ACTIVE'
                LIMIT 1
              ) av) AS active_version,
              (SELECT COALESCE(json_agg(pv.* ORDER BY pv.version_number DESC), '[]'::json)
               FROM parameter_versions pv
               WHERE pv.parameter_id = p.id) AS versions
       FROM parameters p
       WHERE p.tenant_id = $1::uuid
       ORDER BY p.category ASC, p.code ASC`,
      [req.auth.tenantId]
    );
    res.json({ parameters: paramsRes.rows });
  })
);

// 2. Live Preview of Matching Branches for Applicability Rule Builder
router.post(
  '/preview-applicability',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { applicabilityRules } = req.body || {};
    const branchesRes = await query(
      `SELECT b.id, b.code, b.name, b.category, b.city, b.state, b.attributes, r.code AS region_code, r.name AS region_name
       FROM branches b
       JOIN regions r ON r.id = b.region_id
       WHERE b.is_active = true AND b.tenant_id = $1::uuid
       ORDER BY b.code`,
      [req.auth.tenantId]
    );
    const matched = branchesRes.rows.filter((b) =>
      evaluateApplicability(b, applicabilityRules)
    );
    res.json({
      totalActiveBranches: branchesRes.rows.length,
      matchingCount: matched.length,
      matchingBranches: matched,
    });
  })
);

// 3. Create New Parameter + v1 DRAFT
router.post(
  '/',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z.string().min(2).max(60),
      category: z.string().min(2).max(100),
      categoryHi: z.string().optional().default(''),
      title: z.string().min(3),
      titleHi: z.string().optional().default(''),
      rbiCircularRef: z.string().optional().default(''),
      guidanceText: z.string().optional().default(''),
      guidanceTextHi: z.string().optional().default(''),
      samplePhotoUrl: z.string().optional().nullable(),
      isCritical: z.boolean().default(false),
      weight: z.number().min(1).max(100).default(10),
      refreshPeriodDays: z.number().int().min(7).max(730).default(90),
      fieldsSchema: z.array(fieldSchemaZod).default([]),
      applicabilityRules: z.any().default({ combinator: 'all', rules: [] }),
      requireReverifyOnActivate: z.boolean().default(false),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const pIns = await client.query(
        `INSERT INTO parameters (tenant_id, code, category, category_hi, created_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [req.auth.tenantId, body.code.toUpperCase().trim(), body.category, body.categoryHi, req.auth.user.id]
      );
      const param = pIns.rows[0];

      const vIns = await client.query(
        `INSERT INTO parameter_versions (
          tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
          guidance_text, guidance_text_hi, sample_photo_url, is_critical, weight,
          refresh_period_days, fields_schema, applicability_rules, require_reverify_on_activate, created_by
        ) VALUES ($1, $2, 1, 'DRAFT', $3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
        RETURNING *`,
        [
          req.auth.tenantId,
          param.id,
          body.title,
          body.titleHi,
          body.rbiCircularRef,
          body.guidanceText,
          body.guidanceTextHi,
          body.samplePhotoUrl || null,
          body.isCritical,
          body.weight,
          body.refreshPeriodDays,
          JSON.stringify(body.fieldsSchema),
          JSON.stringify(body.applicabilityRules),
          body.requireReverifyOnActivate,
          req.auth.user.id,
        ]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETER_DRAFT_CREATED',
        entityType: 'parameter_versions',
        entityId: vIns.rows[0].id,
        ipAddress: req.ip,
        payload: { code: param.code, versionNumber: 1 },
      });

      return { parameter: param, version: vIns.rows[0] };
    });

    res.status(201).json(out);
  })
);

// 4. Create New Draft Version for Existing Parameter
router.post(
  '/:id/versions',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const pRes = await client.query(
        'SELECT * FROM parameters WHERE id = $1 AND tenant_id = $2::uuid',
        [req.params.id, req.auth.tenantId]
      );
      if (!pRes.rows[0]) throw new AppError(404, 'Parameter not found', 'NOT_FOUND');

      const maxRes = await client.query(
        'SELECT COALESCE(MAX(version_number), 0)::int AS max_ver FROM parameter_versions WHERE parameter_id = $1',
        [req.params.id]
      );
      const nextVer = maxRes.rows[0].max_ver + 1;

      const body = req.body || {};
      const ins = await client.query(
        `INSERT INTO parameter_versions (
          tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
          guidance_text, guidance_text_hi, sample_photo_url, is_critical, weight,
          refresh_period_days, fields_schema, applicability_rules, require_reverify_on_activate, created_by
        ) VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
        RETURNING *`,
        [
          req.auth.tenantId,
          req.params.id,
          nextVer,
          body.title,
          body.titleHi || '',
          body.rbiCircularRef || '',
          body.guidanceText || '',
          body.guidanceTextHi || '',
          body.samplePhotoUrl || null,
          Boolean(body.isCritical),
          Number(body.weight || 10),
          Number(body.refreshPeriodDays || 90),
          JSON.stringify(body.fieldsSchema || []),
          JSON.stringify(body.applicabilityRules || { combinator: 'all', rules: [] }),
          Boolean(body.requireReverifyOnActivate),
          req.auth.user.id,
        ]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETER_VERSION_DRAFTED',
        entityType: 'parameter_versions',
        entityId: ins.rows[0].id,
        ipAddress: req.ip,
        payload: { parameterId: req.params.id, versionNumber: nextVer },
      });

      return { version: ins.rows[0] };
    });

    res.status(201).json(out);
  })
);

// 5. Update a DRAFT parameter version
router.put(
  '/versions/:versionId',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const vRes = await client.query(
        'SELECT * FROM parameter_versions WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE',
        [req.params.versionId, req.auth.tenantId]
      );
      const v = vRes.rows[0];
      if (!v) throw new AppError(404, 'Parameter version not found', 'NOT_FOUND');
      if (v.status !== 'DRAFT') {
        throw new AppError(400, 'Only DRAFT versions can be edited', 'INVALID_STATE');
      }

      const b = req.body || {};
      const upd = await client.query(
        `UPDATE parameter_versions
         SET title = COALESCE($2, title),
             title_hi = COALESCE($3, title_hi),
             rbi_circular_ref = COALESCE($4, rbi_circular_ref),
             guidance_text = COALESCE($5, guidance_text),
             guidance_text_hi = COALESCE($6, guidance_text_hi),
             sample_photo_url = COALESCE($7, sample_photo_url),
             is_critical = COALESCE($8, is_critical),
             weight = COALESCE($9, weight),
             refresh_period_days = COALESCE($10, refresh_period_days),
             fields_schema = COALESCE($11, fields_schema),
             applicability_rules = COALESCE($12, applicability_rules),
             require_reverify_on_activate = COALESCE($13, require_reverify_on_activate)
         WHERE id = $1
         RETURNING *`,
        [
          v.id,
          b.title ?? null,
          b.titleHi ?? null,
          b.rbiCircularRef ?? null,
          b.guidanceText ?? null,
          b.guidanceTextHi ?? null,
          b.samplePhotoUrl ?? null,
          b.isCritical ?? null,
          b.weight ?? null,
          b.refreshPeriodDays ?? null,
          b.fieldsSchema ? JSON.stringify(b.fieldsSchema) : null,
          b.applicabilityRules ? JSON.stringify(b.applicabilityRules) : null,
          b.requireReverifyOnActivate ?? null,
        ]
      );
      return { version: upd.rows[0] };
    });
    res.json(out);
  })
);

// 6. Submit DRAFT -> PENDING_APPROVAL
router.post(
  '/versions/:versionId/submit',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const vRes = await client.query(
        `SELECT pv.*, p.code AS parameter_code
         FROM parameter_versions pv
         JOIN parameters p ON p.id = pv.parameter_id
         WHERE pv.id = $1 AND pv.tenant_id = $2::uuid FOR UPDATE`,
        [req.params.versionId, req.auth.tenantId]
      );
      const v = vRes.rows[0];
      if (!v) throw new AppError(404, 'Parameter version not found', 'NOT_FOUND');
      if (v.status !== 'DRAFT') {
        throw new AppError(400, 'Only DRAFT parameter versions can be submitted for approval', 'INVALID_STATE');
      }

      const upd = await client.query(
        `UPDATE parameter_versions
         SET status = 'PENDING_APPROVAL', submitted_by = $2
         WHERE id = $1
         RETURNING *`,
        [v.id, req.auth.user.id]
      );

      await notifyRoleUsers(client, {
        tenantId: v.tenant_id,
        roles: ['HO_APPROVER'],
        excludeUserId: req.auth.user.id,
        eventType: 'PARAMETER_PENDING_APPROVAL',
        title: `Parameter Pending Approval: ${v.parameter_code} v${v.version_number}`,
        titleHi: `पैरामीटर अनुमोदन लंबित: ${v.parameter_code}`,
        message: `${v.title} (v${v.version_number}) submitted for maker-checker approval.`,
        messageHi: `${v.title} अनुमोदन के लिए प्रस्तुत किया गया है।`,
        severity: 'INFO',
        entityType: 'parameter_versions',
        entityId: v.id,
      });

      await writeAuditLog(client, {
        tenantId: v.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETER_SUBMITTED_FOR_APPROVAL',
        entityType: 'parameter_versions',
        entityId: v.id,
        ipAddress: req.ip,
        payload: { parameterCode: v.parameter_code, versionNumber: v.version_number },
      });

      return { version: upd.rows[0] };
    });

    res.json(out);
  })
);

// 7. HO Approver Pending Queue (with Active version comparison + applicability impact preview)
router.get(
  '/pending-approvals',
  requireAuth,
  requireRoles('HO_APPROVER', 'HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const [pvRes, brRes] = await Promise.all([
      query(
        `SELECT pv.*, p.code AS parameter_code, p.category,
                u_sub.full_name AS submitted_by_name, u_cre.full_name AS created_by_name,
                (SELECT row_to_json(act) FROM (
                  SELECT * FROM parameter_versions actv
                  WHERE actv.parameter_id = pv.parameter_id AND actv.status = 'ACTIVE'
                  LIMIT 1
                ) act) AS active_version
         FROM parameter_versions pv
         JOIN parameters p ON p.id = pv.parameter_id
         LEFT JOIN users u_sub ON u_sub.id = pv.submitted_by
         LEFT JOIN users u_cre ON u_cre.id = pv.created_by
         WHERE pv.status = 'PENDING_APPROVAL' AND pv.tenant_id = $1::uuid
         ORDER BY pv.created_at ASC`,
        [req.auth.tenantId]
      ),
      query(
        'SELECT id, code, name, category, attributes FROM branches WHERE is_active = true AND tenant_id = $1::uuid ORDER BY code ASC',
        [req.auth.tenantId]
      ),
    ]);

    const pendingParameters = pvRes.rows.map((pv) => {
      const matched = brRes.rows.filter((b) => evaluateApplicability(b, pv.applicability_rules));
      return {
        ...pv,
        applicable_branch_count: matched.length,
        applicable_branch_codes: matched.map((b) => b.code),
      };
    });

    res.json({ pendingParameters });
  })
);

// 8. HO Approver Approve / Reject Parameter Version (Maker-Checker: self-approval blocked!)
router.post(
  '/versions/:versionId/decide',
  requireAuth,
  requireRoles('HO_APPROVER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['APPROVE', 'REJECT']),
      comment: z.string().min(3, 'Approval/rejection comment is required'),
    });
    const { decision, comment } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const vRes = await client.query(
        `SELECT pv.*, p.id AS p_id, p.code AS parameter_code, p.category
         FROM parameter_versions pv
         JOIN parameters p ON p.id = pv.parameter_id
         WHERE pv.id = $1 AND pv.tenant_id = $2::uuid FOR UPDATE`,
        [req.params.versionId, req.auth.tenantId]
      );
      const v = vRes.rows[0];
      if (!v) throw new AppError(404, 'Parameter version not found', 'NOT_FOUND');
      if (v.status !== 'PENDING_APPROVAL') {
        throw new AppError(400, 'Version is not pending approval', 'INVALID_STATE');
      }

      if (v.submitted_by === req.auth.user.id || v.created_by === req.auth.user.id) {
        throw new AppError(
          403,
          'Self-approval blocked (maker-checker): creator/submitter cannot approve or reject',
          'SELF_APPROVAL_FORBIDDEN'
        );
      }

      if (decision === 'REJECT') {
        const rej = await client.query(
          `UPDATE parameter_versions
           SET status = 'REJECTED', reviewed_by = $2, review_comment = $3
           WHERE id = $1 RETURNING *`,
          [v.id, req.auth.user.id, comment]
        );
        await writeAuditLog(client, {
          tenantId: v.tenant_id,
          actorUserId: req.auth.user.id,
          actorRole: req.auth.activeRole,
          action: 'PARAMETER_VERSION_REJECTED',
          entityType: 'parameter_versions',
          entityId: v.id,
          ipAddress: req.ip,
          payload: { parameterCode: v.parameter_code, versionNumber: v.version_number, comment },
        });
        return { version: rej.rows[0], syncSummary: null };
      }

      // Supersede currently active version (if any) so exactly one ACTIVE version exists
      await client.query(
        `UPDATE parameter_versions
         SET status = 'SUPERSEDED'
         WHERE parameter_id = $1 AND status = 'ACTIVE'`,
        [v.parameter_id]
      );

      const act = await client.query(
        `UPDATE parameter_versions
         SET status = 'ACTIVE', reviewed_by = $2, review_comment = $3, activated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [v.id, req.auth.user.id, comment]
      );
      const activeVersion = act.rows[0];

      const syncSummary = await syncRegisterForParameterVersion(client, {
        parameter: { id: v.p_id, tenant_id: v.tenant_id, code: v.parameter_code, category: v.category },
        parameterVersion: activeVersion,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
      });

      await notifyRoleUsers(client, {
        tenantId: v.tenant_id,
        roles: ['BRANCH_USER', 'RO_CHECKER', 'HO_SUPERVISOR'],
        eventType: 'PARAMETER_ACTIVATED',
        title: `Parameter Activated: ${v.parameter_code} v${v.version_number}`,
        titleHi: `पैरामीटर सक्रिय: ${v.parameter_code} v${v.version_number}`,
        message: `${v.title} is now active. Auto-synced ${syncSummary.createdCount} new register records.`,
        messageHi: `${v.title} अब सक्रिय है। ${syncSummary.createdCount} नए रिकॉर्ड बनाए गए।`,
        severity: 'INFO',
        entityType: 'parameter_versions',
        entityId: activeVersion.id,
      });

      await writeAuditLog(client, {
        tenantId: v.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETER_VERSION_APPROVED',
        entityType: 'parameter_versions',
        entityId: activeVersion.id,
        ipAddress: req.ip,
        payload: {
          parameterCode: v.parameter_code,
          versionNumber: v.version_number,
          comment,
          syncSummary,
        },
      });

      return { version: activeVersion, syncSummary };
    });

    res.json(out);
  })
);

// 9. Retire Active Parameter Version
router.post(
  '/versions/:versionId/retire',
  requireAuth,
  requireRoles('HO_APPROVER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        `UPDATE parameter_versions
         SET status = 'RETIRED', reviewed_by = $2, review_comment = COALESCE($3, 'Retired')
         WHERE id = $1 AND tenant_id = $4::uuid AND status = 'ACTIVE'
         RETURNING *`,
        [
          req.params.versionId,
          req.auth.user.id,
          req.body?.comment || 'Retired by approver',
          req.auth.tenantId,
        ]
      );
      if (!upd.rows[0]) throw new AppError(404, 'Active parameter version not found', 'NOT_FOUND');
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETER_VERSION_RETIRED',
        entityType: 'parameter_versions',
        entityId: upd.rows[0].id,
        ipAddress: req.ip,
      });
      return { version: upd.rows[0] };
    });
    res.json(out);
  })
);

// 10. Spreadsheet Export (.xlsx) — Universal Section 5 Standard (PD-30..32)
router.get(
  '/export.xlsx',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      `SELECT p.code, p.category, p.category_hi, pv.version_number, pv.status, pv.title, pv.title_hi,
              pv.rbi_circular_ref, pv.is_critical, pv.weight, pv.refresh_period_days,
              pv.fields_schema, pv.applicability_rules
       FROM parameters p
       JOIN parameter_versions pv ON pv.parameter_id = p.id
       WHERE p.tenant_id = $1::uuid AND pv.status IN ('ACTIVE', 'DRAFT', 'PENDING_APPROVAL')
       ORDER BY p.code, pv.version_number DESC`,
      [req.auth.tenantId]
    );

    const built = await generateStandardWorkbookBuffer([
      {
        sheetName: 'Parameter Master',
        bankName: req.auth.activeTenant?.name || 'Branch Compliance Portal',
        reportTitle: 'Parameter Master Configuration Export',
        auth: req.auth,
        filtersSummary: 'Statuses: ACTIVE, DRAFT, PENDING_APPROVAL',
        asOnDate: new Date(),
        columns: [
          { header: 'code', width: 16 },
          { header: 'category', width: 22 },
          { header: 'category_hi', width: 22 },
          { header: 'title', width: 32 },
          { header: 'title_hi', width: 32 },
          { header: 'circular_ref', width: 22 },
          { header: 'is_critical', width: 12 },
          { header: 'weight', type: 'number', width: 10 },
          { header: 'refresh_period_days', type: 'int', width: 18 },
          { header: 'status', width: 18 },
          { header: 'version_number', type: 'int', width: 14 },
          { header: 'one_time_fields_count', type: 'int', width: 20 },
          { header: 'fields_schema_json', width: 48 },
          { header: 'applicability_rules_json', width: 40 },
        ],
        rows: rows.map((r) => {
          const schemaArr = Array.isArray(r.fields_schema) ? r.fields_schema : [];
          const oneTimeCnt = schemaArr.filter((f) => f?.captureMode === 'ONE_TIME').length;
          return [
            r.code,
            r.category,
            r.category_hi,
            r.title,
            r.title_hi,
            r.rbi_circular_ref,
            r.is_critical ? 'TRUE' : 'FALSE',
            Number(r.weight),
            Number(r.refresh_period_days),
            r.status,
            Number(r.version_number),
            oneTimeCnt,
            JSON.stringify(r.fields_schema),
            JSON.stringify(r.applicability_rules),
          ];
        }),
      },
    ]);

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', 'attachment; filename="parameter-master.xlsx"');
    res.setHeader('X-Export-Hash', built.sha256);
    res.send(built.buffer);
  })
);

// 11. Spreadsheet Import (.xlsx) — CREATES DRAFTS ONLY
router.post(
  '/import.xlsx',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) throw new AppError(400, 'XLSX spreadsheet file is required', 'MISSING_FILE');

    const wb = new ExcelJS.Workbook();
    await wb.xlsx.load(req.file.buffer);
    const ws = wb.worksheets[0];
    if (!ws) throw new AppError(400, 'Empty workbook', 'EMPTY_WORKBOOK');

    let headerRowIdx = 1;
    let headers = [];
    for (let r = 1; r <= Math.min(10, ws.rowCount); r += 1) {
      const candidate = [];
      ws.getRow(r).eachCell((cell, colNumber) => {
        candidate[colNumber] = String(cell.value || '').trim().toLowerCase();
      });
      if (candidate.includes('code') && candidate.includes('title')) {
        headerRowIdx = r;
        headers = candidate;
        break;
      }
    }
    if (headers.length === 0) {
      ws.getRow(1).eachCell((cell, colNumber) => {
        headers[colNumber] = String(cell.value || '').trim().toLowerCase();
      });
    }

    const draftsCreated = [];
    await withTransaction(async (client) => {
      for (let rowIdx = headerRowIdx + 1; rowIdx <= ws.rowCount; rowIdx += 1) {
        const row = ws.getRow(rowIdx);
        const obj = {};
        row.eachCell((cell, colNumber) => {
          const key = headers[colNumber];
          if (key) obj[key] = cell.value;
        });
        if (!obj.code || !obj.title) continue;

        const code = String(obj.code).toUpperCase().trim();
        let pRes = await client.query(
          'SELECT * FROM parameters WHERE code = $1 AND tenant_id = $2::uuid',
          [code, req.auth.tenantId]
        );
        let paramId = pRes.rows[0]?.id;
        if (!paramId) {
          const ins = await client.query(
            'INSERT INTO parameters (tenant_id, code, category, category_hi, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id',
            [
              req.auth.tenantId,
              code,
              String(obj.category || 'General'),
              String(obj.category_hi || ''),
              req.auth.user.id,
            ]
          );
          paramId = ins.rows[0].id;
        }

        const maxRes = await client.query(
          'SELECT COALESCE(MAX(version_number), 0)::int AS max_ver FROM parameter_versions WHERE parameter_id = $1',
          [paramId]
        );
        const nextVer = maxRes.rows[0].max_ver + 1;

        let fieldsSchema = [];
        try {
          if (obj.fields_schema_json) fieldsSchema = JSON.parse(String(obj.fields_schema_json));
        } catch {
          fieldsSchema = [];
        }
        let applicabilityRules = { combinator: 'all', rules: [] };
        try {
          if (obj.applicability_rules_json) {
            applicabilityRules = JSON.parse(String(obj.applicability_rules_json));
          }
        } catch {
          applicabilityRules = { combinator: 'all', rules: [] };
        }

        const vIns = await client.query(
          `INSERT INTO parameter_versions (
            tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
            is_critical, weight, refresh_period_days, fields_schema, applicability_rules, created_by
          ) VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$10,$11,$12)
          RETURNING *`,
          [
            req.auth.tenantId,
            paramId,
            nextVer,
            String(obj.title),
            String(obj.title_hi || ''),
            String(obj.rbi_circular_ref || ''),
            String(obj.is_critical).toUpperCase() === 'TRUE',
            Number(obj.weight || 10),
            Number(obj.refresh_period_days || 90),
            JSON.stringify(fieldsSchema),
            JSON.stringify(applicabilityRules),
            req.auth.user.id,
          ]
        );
        draftsCreated.push({ code, versionNumber: nextVer, versionId: vIns.rows[0].id });
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'PARAMETERS_IMPORTED_AS_DRAFTS',
        entityType: 'parameter_versions',
        ipAddress: req.ip,
        payload: { count: draftsCreated.length },
      });
    });

    res.status(201).json({
      message: `Imported ${draftsCreated.length} parameter version(s) strictly as DRAFT`,
      draftsCreated,
    });
  })
);

export default router;
