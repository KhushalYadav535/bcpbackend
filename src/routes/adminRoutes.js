import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import multer from 'multer';
import { parse } from 'csv-parse/sync';
import { stringify } from 'csv-stringify/sync';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { env } from '../config/env.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { sha256Hex, signReportToken, verifyReportToken } from '../utils/crypto.js';
import {
  createOrUpdateDailyAnchor,
  formatSyslogRFC5424,
  verifyAuditChain,
  writeAuditLog,
} from '../services/auditService.js';
import { syncRegisterForBranch } from '../services/registerSyncService.js';
import { processReportJob } from '../services/reportService.js';
import { runComplianceHousekeeping } from '../services/jobsService.js';
import { notifyRoleUsers } from '../services/notificationService.js';
import { enforceIdempotency } from '../middleware/idempotency.js';
import {
  assertBranchInScope,
  assertRegionInScope,
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
  TENANT_ROLES,
} from '../middleware/auth.js';

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// ============================================================================
// Regions & Branches
// ============================================================================
router.get(
  '/regions',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const params = [req.auth.tenantId];
    let cond = 'tenant_id = $1::uuid';
    if (req.auth.activeRole === 'RO_CHECKER' || req.auth.activeRole === 'AUDITOR') {
      if (req.auth.regionId) {
        params.push(req.auth.regionId);
        cond += ` AND id = $${params.length}::uuid`;
      } else {
        cond += ' AND 1=0';
      }
    } else if (req.auth.activeRole === 'BRANCH_USER' && req.auth.regionId) {
      params.push(req.auth.regionId);
      cond += ` AND id = $${params.length}::uuid`;
    }
    const { rows } = await query(`SELECT * FROM regions WHERE ${cond} ORDER BY code`, params);
    res.json({ regions: rows });
  })
);

router.post(
  '/regions',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z.string().min(2).max(32),
      name: z.string().min(2).max(150),
      nameHi: z.string().max(150).optional().default(''),
      state: z.string().max(100).optional().default(''),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const ins = await client.query(
        `INSERT INTO regions (tenant_id, code, name, name_hi, state)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [req.auth.tenantId, body.code.toUpperCase().trim(), body.name.trim(), body.nameHi.trim(), body.state.trim()]
      );
      const region = ins.rows[0];
      await client.query('SELECT bcp.provision_seats_for_tenant($1, $2)', [
        req.auth.tenantId,
        req.auth.user.id,
      ]);
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'REGION_CREATED',
        entityType: 'regions',
        entityId: region.id,
        regionId: region.id,
        ipAddress: req.ip,
        payload: { code: region.code, name: region.name },
      });
      return { region };
    });

    res.status(201).json(out);
  })
);

router.patch(
  '/regions/:id',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z.string().min(2).max(32).optional(),
      name: z.string().min(2).max(150).optional(),
      nameHi: z.string().max(150).optional(),
      state: z.string().max(100).optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        `UPDATE regions
         SET code = COALESCE($2, code),
             name = COALESCE($3, name),
             name_hi = COALESCE($4, name_hi),
             state = COALESCE($5, state)
         WHERE id = $1 AND tenant_id = $6::uuid
         RETURNING *`,
        [
          req.params.id,
          body.code ? body.code.toUpperCase().trim() : null,
          body.name ? body.name.trim() : null,
          body.nameHi !== undefined ? body.nameHi.trim() : null,
          body.state !== undefined ? body.state.trim() : null,
          req.auth.tenantId,
        ]
      );
      if (!upd.rows[0]) throw new AppError(404, 'Region / RO not found in tenant', 'NOT_FOUND');

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'REGION_UPDATED',
        entityType: 'regions',
        entityId: upd.rows[0].id,
        regionId: upd.rows[0].id,
        ipAddress: req.ip,
        payload: body,
      });

      return { region: upd.rows[0] };
    });

    res.json(out);
  })
);

router.get(
  '/branches',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);
    const { rows } = await query(
      `SELECT b.*, r.code AS region_code, r.name AS region_name
       FROM branches b
       JOIN regions r ON r.id = b.region_id
       WHERE ${scope.clause}
       ORDER BY b.code`,
      params
    );
    res.json({ branches: rows });
  })
);

router.post(
  '/branches',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z.string().min(2),
      name: z.string().min(2),
      nameHi: z.string().optional().default(''),
      regionId: z.string().uuid(),
      address: z.string().optional().default(''),
      city: z.string().optional().default(''),
      state: z.string().optional().default(''),
      pincode: z.string().optional().default(''),
      latitude: z.number(),
      longitude: z.number(),
      category: z.enum(['METRO', 'URBAN', 'SEMI_URBAN', 'RURAL']).default('URBAN'),
      attributes: z.record(z.any()).default({}),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const regCheck = await client.query(
        'SELECT id, code FROM regions WHERE id = $1 AND tenant_id = $2::uuid',
        [body.regionId, req.auth.tenantId]
      );
      if (!regCheck.rows[0]) {
        throw new AppError(404, 'Region not found in active tenant', 'NOT_FOUND');
      }

      const ins = await client.query(
        `INSERT INTO branches (
          tenant_id, code, name, name_hi, region_id, address, city, state, pincode, latitude, longitude, category, attributes
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        RETURNING *`,
        [
          req.auth.tenantId,
          body.code.toUpperCase().trim(),
          body.name,
          body.nameHi,
          body.regionId,
          body.address,
          body.city,
          body.state,
          body.pincode,
          body.latitude,
          body.longitude,
          body.category,
          JSON.stringify(body.attributes),
        ]
      );
      const branch = ins.rows[0];
      await client.query('SELECT bcp.provision_seats_for_tenant($1, $2)', [
        req.auth.tenantId,
        req.auth.user.id,
      ]);
      const sync = await syncRegisterForBranch(client, {
        branch: { ...branch, region_code: regCheck.rows[0].code },
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
      });

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'BRANCH_CREATED',
        entityType: 'branches',
        entityId: branch.id,
        branchId: branch.id,
        regionId: branch.region_id,
        ipAddress: req.ip,
        payload: { code: branch.code, sync },
      });

      return { branch, sync };
    });

    res.status(201).json(out);
  })
);

router.patch(
  '/branches/:id',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z.string().min(2).max(32).optional(),
      name: z.string().min(2).max(200).optional(),
      nameHi: z.string().max(200).optional(),
      regionId: z.string().uuid().optional(),
      address: z.string().optional(),
      city: z.string().max(100).optional(),
      state: z.string().max(100).optional(),
      pincode: z.string().max(12).optional(),
      latitude: z.number().optional(),
      longitude: z.number().optional(),
      category: z.enum(['METRO', 'URBAN', 'SEMI_URBAN', 'RURAL']).optional(),
      attributes: z.record(z.any()).optional(),
      isActive: z.boolean().optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      let regionCode = null;
      if (body.regionId) {
        const regCheck = await client.query(
          'SELECT id, code FROM regions WHERE id = $1 AND tenant_id = $2::uuid',
          [body.regionId, req.auth.tenantId]
        );
        if (!regCheck.rows[0]) {
          throw new AppError(404, 'Region not found in active tenant', 'NOT_FOUND');
        }
        regionCode = regCheck.rows[0].code;
      }

      const upd = await client.query(
        `UPDATE branches
         SET code = COALESCE($2, code),
             name = COALESCE($3, name),
             name_hi = COALESCE($4, name_hi),
             region_id = COALESCE($5, region_id),
             address = COALESCE($6, address),
             city = COALESCE($7, city),
             state = COALESCE($8, state),
             pincode = COALESCE($9, pincode),
             latitude = COALESCE($10, latitude),
             longitude = COALESCE($11, longitude),
             category = COALESCE($12, category),
             attributes = COALESCE($13, attributes),
             is_active = COALESCE($14, is_active),
             updated_at = NOW()
         WHERE id = $1 AND tenant_id = $15::uuid
         RETURNING *`,
        [
          req.params.id,
          body.code ? body.code.toUpperCase().trim() : null,
          body.name ? body.name.trim() : null,
          body.nameHi !== undefined ? body.nameHi.trim() : null,
          body.regionId ?? null,
          body.address !== undefined ? body.address : null,
          body.city !== undefined ? body.city : null,
          body.state !== undefined ? body.state : null,
          body.pincode !== undefined ? body.pincode : null,
          body.latitude ?? null,
          body.longitude ?? null,
          body.category ?? null,
          body.attributes ? JSON.stringify(body.attributes) : null,
          body.isActive ?? null,
          req.auth.tenantId,
        ]
      );
      const branch = upd.rows[0];
      if (!branch) throw new AppError(404, 'Branch not found in active tenant', 'NOT_FOUND');

      if (!regionCode) {
        const rRes = await client.query('SELECT code FROM regions WHERE id = $1', [branch.region_id]);
        regionCode = rRes.rows[0]?.code;
      }

      let sync = { createdCount: 0 };
      if (body.regionId || body.category || body.attributes || body.isActive === true) {
        sync = await syncRegisterForBranch(client, {
          branch: { ...branch, region_code: regionCode },
          actorUserId: req.auth.user.id,
          actorRole: req.auth.activeRole,
        });
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'BRANCH_UPDATED',
        entityType: 'branches',
        entityId: branch.id,
        branchId: branch.id,
        regionId: branch.region_id,
        ipAddress: req.ip,
        payload: { updatedFields: Object.keys(body), sync },
      });

      return { branch, sync };
    });

    res.json(out);
  })
);

// CSV Branch Master Import (triggers register sync for every created/changed branch!)
router.post(
  '/branches/import.csv',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  upload.single('file'),
  asyncHandler(async (req, res) => {
    const csvText = req.file ? req.file.buffer.toString('utf8') : req.body?.csvText;
    if (!csvText) throw new AppError(400, 'CSV file or csvText required', 'MISSING_CSV');

    const rows = parse(csvText, { columns: true, skip_empty_lines: true, trim: true });
    const applied = [];
    const errors = [];
    let totalRecordsSynced = 0;

    await withTransaction(async (client) => {
      for (let i = 0; i < rows.length; i += 1) {
        const r = rows[i];
        try {
          if (!r.code || !r.name || !r.region_code) {
            throw new Error('Missing code, name, or region_code');
          }
          const regRes = await client.query(
            'SELECT id, code FROM regions WHERE code = $1 AND tenant_id = $2::uuid',
            [r.region_code.trim().toUpperCase(), req.auth.tenantId]
          );
          const region = regRes.rows[0];
          if (!region) throw new Error(`Unknown region_code in tenant: ${r.region_code}`);

          const lat = Number(r.latitude);
          const lng = Number(r.longitude);
          if (Number.isNaN(lat) || Number.isNaN(lng)) throw new Error('Invalid latitude/longitude');

          const attrs = {
            hasLocker: String(r.has_locker).toLowerCase() === 'true',
            hasCurrencyChest: String(r.has_currency_chest).toLowerCase() === 'true',
            hasAtm: String(r.has_atm).toLowerCase() === 'true',
            depositTier: r.deposit_tier || 'TIER_2',
          };

          const up = await client.query(
            `INSERT INTO branches (
              tenant_id, code, name, name_hi, region_id, address, city, state, pincode, latitude, longitude, category, attributes
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
            ON CONFLICT (tenant_id, code) DO UPDATE SET
              name = EXCLUDED.name,
              name_hi = EXCLUDED.name_hi,
              region_id = EXCLUDED.region_id,
              address = EXCLUDED.address,
              city = EXCLUDED.city,
              state = EXCLUDED.state,
              pincode = EXCLUDED.pincode,
              latitude = EXCLUDED.latitude,
              longitude = EXCLUDED.longitude,
              category = EXCLUDED.category,
              attributes = EXCLUDED.attributes,
              updated_at = NOW()
            RETURNING *`,
            [
              req.auth.tenantId,
              r.code.trim().toUpperCase(),
              r.name,
              r.name_hi || '',
              region.id,
              r.address || '',
              r.city || '',
              r.state || '',
              r.pincode || '',
              lat,
              lng,
              (r.category || 'URBAN').toUpperCase(),
              JSON.stringify(attrs),
            ]
          );
          const branch = up.rows[0];
          const syncRes = await syncRegisterForBranch(client, {
            branch: { ...branch, region_code: region.code },
            actorUserId: req.auth.user.id,
            actorRole: req.auth.activeRole,
          });
          totalRecordsSynced += syncRes.createdCount;
          applied.push(branch.code);
        } catch (err) {
          errors.push({ row: i + 2, code: r.code || '', error: err.message });
        }
      }

      await client.query('SELECT bcp.provision_seats_for_tenant($1, $2)', [
        req.auth.tenantId,
        req.auth.user.id,
      ]);

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'BRANCHES_CSV_IMPORTED',
        entityType: 'branches',
        ipAddress: req.ip,
        payload: { appliedCount: applied.length, totalRecordsSynced, errorCount: errors.length },
      });
    });

    res.json({ appliedCount: applied.length, totalRecordsSynced, applied, errors });
  })
);

// ============================================================================
// Users, Multi-Role Assignment & CSV Bulk Upload (returns error CSV)
// ============================================================================
router.get(
  '/users',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER'),
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      `SELECT u.id, u.employee_code, u.full_name, u.full_name_hi, u.email, u.phone,
              u.is_active, u.preferred_language, u.daily_digest, u.last_login_at, u.created_at,
              COALESCE((
                SELECT json_agg(jsonb_build_object(
                  'id', ur.id,
                  'role', ur.role,
                  'scopeType', ur.scope_type,
                  'scopeBranchId', ur.scope_branch_id,
                  'scopeRegionId', ur.scope_region_id,
                  'branchCode', b.code,
                  'regionCode', r.code,
                  'validFrom', ur.valid_from,
                  'validTo', ur.valid_to,
                  'isActive', ur.is_active
                ) ORDER BY ur.created_at)
                FROM user_roles ur
                LEFT JOIN branches b ON b.id = ur.scope_branch_id
                LEFT JOIN regions r ON r.id = ur.scope_region_id
                WHERE ur.user_id = u.id
              ), '[]'::json) AS roles
       FROM users u
       WHERE u.tenant_id = $1::uuid
       ORDER BY u.employee_code ASC`,
      [req.auth.tenantId]
    );
    res.json({ users: rows });
  })
);

router.post(
  '/users',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      employeeCode: z.string().min(2),
      fullName: z.string().min(2),
      fullNameHi: z.string().optional().default(''),
      email: z.string().email(),
      phone: z.string().optional().default(''),
      preferredLanguage: z.enum(['en', 'hi']).default('en'),
      roles: z
        .array(
          z.object({
            role: z.enum(TENANT_ROLES),
            scopeType: z.enum(['BANK', 'REGION', 'BRANCH']),
            scopeBranchId: z.string().uuid().optional().nullable(),
            scopeRegionId: z.string().uuid().optional().nullable(),
            validFrom: z.string().optional(),
            validTo: z.string().optional().nullable(),
          })
        )
        .min(1),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      for (const r of body.roles) {
        if (r.scopeType === 'BRANCH' && r.scopeBranchId) {
          const bChk = await client.query(
            'SELECT 1 FROM branches WHERE id = $1 AND tenant_id = $2::uuid',
            [r.scopeBranchId, req.auth.tenantId]
          );
          if (!bChk.rows[0]) throw new AppError(400, 'Branch scope belongs to a different tenant', 'OUT_OF_SCOPE');
        }
        if (r.scopeType === 'REGION' && r.scopeRegionId) {
          const rChk = await client.query(
            'SELECT 1 FROM regions WHERE id = $1 AND tenant_id = $2::uuid',
            [r.scopeRegionId, req.auth.tenantId]
          );
          if (!rChk.rows[0]) throw new AppError(400, 'Region scope belongs to a different tenant', 'OUT_OF_SCOPE');
        }
      }

      const uIns = await client.query(
        `INSERT INTO users (tenant_id, is_super_admin, employee_code, full_name, full_name_hi, email, phone, sso_subject, preferred_language)
         VALUES ($1,false,$2,$3,$4,$5,$6,$5,$7)
         RETURNING *`,
        [
          req.auth.tenantId,
          body.employeeCode.toUpperCase().trim(),
          body.fullName,
          body.fullNameHi,
          body.email.toLowerCase().trim(),
          body.phone,
          body.preferredLanguage,
        ]
      );
      const user = uIns.rows[0];

      for (const r of body.roles) {
        await client.query(
          `INSERT INTO user_roles (
            user_id, role, scope_type, scope_branch_id, scope_region_id, valid_from, valid_to, assigned_by
          ) VALUES ($1,$2,$3,$4,$5,COALESCE($6::date, CURRENT_DATE),$7::date,$8)`,
          [
            user.id,
            r.role,
            r.scopeType,
            r.scopeBranchId || null,
            r.scopeRegionId || null,
            r.validFrom || null,
            r.validTo || null,
            req.auth.user.id,
          ]
        );
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'USER_CREATED',
        entityType: 'users',
        entityId: user.id,
        ipAddress: req.ip,
        payload: { employeeCode: user.employee_code, roles: body.roles },
      });

      return { user };
    });

    res.status(201).json(out);
  })
);

router.patch(
  '/users/:id',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      employeeCode: z.string().min(2).max(50).optional(),
      fullName: z.string().min(2).max(150).optional(),
      fullNameHi: z.string().max(150).optional(),
      email: z.string().email().optional(),
      phone: z.string().max(24).optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        `UPDATE users
         SET employee_code = COALESCE($2, employee_code),
             full_name = COALESCE($3, full_name),
             full_name_hi = COALESCE($4, full_name_hi),
             email = COALESCE($5, email),
             sso_subject = COALESCE($5, sso_subject),
             phone = COALESCE($6, phone),
             updated_at = NOW()
         WHERE id = $1 AND tenant_id = $7::uuid
         RETURNING *`,
        [
          req.params.id,
          body.employeeCode ? body.employeeCode.toUpperCase().trim() : null,
          body.fullName ? body.fullName.trim() : null,
          body.fullNameHi !== undefined ? body.fullNameHi.trim() : null,
          body.email ? body.email.toLowerCase().trim() : null,
          body.phone !== undefined ? body.phone.trim() : null,
          req.auth.tenantId,
        ]
      );
      if (!upd.rows[0]) throw new AppError(404, 'User not found in tenant', 'NOT_FOUND');

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'USER_UPDATED',
        entityType: 'users',
        entityId: upd.rows[0].id,
        ipAddress: req.ip,
        payload: { updatedFields: Object.keys(body) },
      });

      return { user: upd.rows[0] };
    });

    res.json(out);
  })
);

router.patch(
  '/users/:id/status',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({ isActive: z.boolean() });
    const { isActive } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        'UPDATE users SET is_active = $2, updated_at = NOW() WHERE id = $1 AND tenant_id = $3::uuid RETURNING *',
        [req.params.id, isActive, req.auth.tenantId]
      );
      if (!upd.rows[0]) throw new AppError(404, 'User not found in tenant', 'NOT_FOUND');

      let revokedSessions = 0;
      if (!isActive) {
        const revRes = await client.query(
          `UPDATE user_sessions
           SET is_revoked = true, revoked_reason = 'User disabled by System Admin'
           WHERE user_id = $1 AND is_revoked = false
           RETURNING id`,
          [req.params.id]
        );
        revokedSessions = revRes.rows.length;
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: isActive ? 'USER_ENABLED' : 'USER_DISABLED',
        entityType: 'users',
        entityId: req.params.id,
        ipAddress: req.ip,
        payload: { isActive, revokedSessions },
      });

      return { user: upd.rows[0], revokedSessions };
    });

    res.json(out);
  })
);

router.put(
  '/users/:id/roles',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      roles: z
        .array(
          z.object({
            role: z.enum(TENANT_ROLES),
            scopeType: z.enum(['BANK', 'REGION', 'BRANCH']),
            scopeBranchId: z.string().uuid().optional().nullable(),
            scopeRegionId: z.string().uuid().optional().nullable(),
            validFrom: z.string().optional(),
            validTo: z.string().optional().nullable(),
          })
        )
        .min(1),
    });
    const { roles } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const uRes = await client.query(
        'SELECT id FROM users WHERE id = $1 AND tenant_id = $2::uuid',
        [req.params.id, req.auth.tenantId]
      );
      if (!uRes.rows[0]) throw new AppError(404, 'User not found in tenant', 'NOT_FOUND');

      for (const r of roles) {
        if (r.scopeType === 'BRANCH' && r.scopeBranchId) {
          const bChk = await client.query(
            'SELECT 1 FROM branches WHERE id = $1 AND tenant_id = $2::uuid',
            [r.scopeBranchId, req.auth.tenantId]
          );
          if (!bChk.rows[0]) throw new AppError(400, 'Branch scope belongs to a different tenant', 'OUT_OF_SCOPE');
        }
        if (r.scopeType === 'REGION' && r.scopeRegionId) {
          const rChk = await client.query(
            'SELECT 1 FROM regions WHERE id = $1 AND tenant_id = $2::uuid',
            [r.scopeRegionId, req.auth.tenantId]
          );
          if (!rChk.rows[0]) throw new AppError(400, 'Region scope belongs to a different tenant', 'OUT_OF_SCOPE');
        }
      }

      await client.query('DELETE FROM user_roles WHERE user_id = $1', [req.params.id]);
      for (const r of roles) {
        await client.query(
          `INSERT INTO user_roles (
            user_id, role, scope_type, scope_branch_id, scope_region_id, valid_from, valid_to, assigned_by
          ) VALUES ($1,$2,$3,$4,$5,COALESCE($6::date, CURRENT_DATE),$7::date,$8)`,
          [
            req.params.id,
            r.role,
            r.scopeType,
            r.scopeBranchId || null,
            r.scopeRegionId || null,
            r.validFrom || null,
            r.validTo || null,
            req.auth.user.id,
          ]
        );
      }

      const revRes = await client.query(
        `UPDATE user_sessions
         SET is_revoked = true, revoked_reason = 'User roles updated by System Admin'
         WHERE user_id = $1 AND is_revoked = false
         RETURNING id`,
        [req.params.id]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'USER_ROLES_UPDATED',
        entityType: 'users',
        entityId: req.params.id,
        ipAddress: req.ip,
        payload: { roles, revokedSessions: revRes.rows.length },
      });

      return { updated: true, revokedSessions: revRes.rows.length };
    });

    res.json(out);
  })
);

router.post(
  '/users/import.csv',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN'),
  upload.single('file'),
  asyncHandler(async (req, res) => {
    const csvText = req.file ? req.file.buffer.toString('utf8') : req.body?.csvText;
    if (!csvText) throw new AppError(400, 'CSV file or csvText required', 'MISSING_CSV');

    const rows = parse(csvText, { columns: true, skip_empty_lines: true, trim: true });
    const applied = [];
    const errorRows = [];

    for (let i = 0; i < rows.length; i += 1) {
      const r = rows[i];
      try {
        await withTransaction(async (client) => {
          if (!r.employee_code || !r.full_name || !r.email || !r.role || !r.scope_type) {
            throw new Error('Missing required fields (employee_code, full_name, email, role, scope_type)');
          }
          const role = r.role.trim().toUpperCase();
          if (!TENANT_ROLES.includes(role)) throw new Error(`Invalid tenant role: ${role}`);
          const scopeType = r.scope_type.trim().toUpperCase();
          if (!['BANK', 'REGION', 'BRANCH'].includes(scopeType)) {
            throw new Error(`Invalid scope_type: ${scopeType}`);
          }

          let scopeBranchId = null;
          let scopeRegionId = null;
          if (scopeType === 'BRANCH') {
            const bRes = await client.query(
              'SELECT id FROM branches WHERE code = $1 AND tenant_id = $2::uuid',
              [String(r.scope_code || '').trim().toUpperCase(), req.auth.tenantId]
            );
            if (!bRes.rows[0]) throw new Error(`Unknown branch scope_code: ${r.scope_code}`);
            scopeBranchId = bRes.rows[0].id;
          } else if (scopeType === 'REGION') {
            const regRes = await client.query(
              'SELECT id FROM regions WHERE code = $1 AND tenant_id = $2::uuid',
              [String(r.scope_code || '').trim().toUpperCase(), req.auth.tenantId]
            );
            if (!regRes.rows[0]) throw new Error(`Unknown region scope_code: ${r.scope_code}`);
            scopeRegionId = regRes.rows[0].id;
          }

          const uUp = await client.query(
            `INSERT INTO users (tenant_id, is_super_admin, employee_code, full_name, full_name_hi, email, phone, sso_subject)
             VALUES ($1,false,$2,$3,$4,$5,$6,$5)
             ON CONFLICT (tenant_id, employee_code) WHERE tenant_id IS NOT NULL DO UPDATE SET
               full_name = EXCLUDED.full_name,
               email = EXCLUDED.email,
               phone = EXCLUDED.phone,
               updated_at = NOW()
             RETURNING id, employee_code`,
            [
              req.auth.tenantId,
              r.employee_code.trim().toUpperCase(),
              r.full_name.trim(),
              r.full_name_hi || '',
              r.email.trim().toLowerCase(),
              r.phone || '',
            ]
          );

          await client.query(
            `INSERT INTO user_roles (
              user_id, role, scope_type, scope_branch_id, scope_region_id, valid_from, valid_to, assigned_by
            ) VALUES ($1,$2,$3,$4,$5,COALESCE($6::date, CURRENT_DATE),$7::date,$8)`,
            [
              uUp.rows[0].id,
              role,
              scopeType,
              scopeBranchId,
              scopeRegionId,
              r.valid_from || null,
              r.valid_to || null,
              req.auth.user.id,
            ]
          );
          applied.push(uUp.rows[0].employee_code);
        });
      } catch (err) {
        errorRows.push({
          row_number: i + 2,
          employee_code: r.employee_code || '',
          email: r.email || '',
          role: r.role || '',
          error: err.message,
        });
      }
    }

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'USERS_CSV_BULK_UPLOAD',
        entityType: 'users',
        ipAddress: req.ip,
        payload: { appliedCount: applied.length, errorCount: errorRows.length },
      })
    );

    const errorCsv = errorRows.length > 0 ? stringify(errorRows, { header: true }) : null;

    res.json({
      appliedCount: applied.length,
      applied,
      errorCount: errorRows.length,
      errors: errorRows,
      errorCsv,
    });
  })
);

// ============================================================================
// Maker-Checker System Settings
// ============================================================================
router.get(
  '/settings',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      `SELECT sv.*, u1.full_name AS created_by_name, u2.full_name AS submitted_by_name, u3.full_name AS reviewed_by_name
       FROM system_settings_versions sv
       LEFT JOIN users u1 ON u1.id = sv.created_by
       LEFT JOIN users u2 ON u2.id = sv.submitted_by
       LEFT JOIN users u3 ON u3.id = sv.reviewed_by
       WHERE sv.tenant_id = $1::uuid
       ORDER BY sv.version_number DESC`,
      [req.auth.tenantId]
    );
    const active = rows.find((r) => r.status === 'ACTIVE') || rows[0] || null;
    res.json({ active, versions: rows });
  })
);

router.post(
  '/settings/draft',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      settings: z.record(z.any()),
      changeSummary: z.string().min(3),
      submitForApproval: z.boolean().default(true),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const maxRes = await client.query(
        'SELECT COALESCE(MAX(version_number), 0)::int AS max_ver FROM system_settings_versions WHERE tenant_id = $1::uuid',
        [req.auth.tenantId]
      );
      const nextVer = maxRes.rows[0].max_ver + 1;
      const status = body.submitForApproval ? 'PENDING_APPROVAL' : 'DRAFT';

      const ins = await client.query(
        `INSERT INTO system_settings_versions (
          tenant_id, version_number, status, settings, change_summary, created_by, submitted_by
        ) VALUES ($1,$2,$3,$4,$5,$6,$7)
        RETURNING *`,
        [
          req.auth.tenantId,
          nextVer,
          status,
          JSON.stringify(body.settings),
          body.changeSummary,
          req.auth.user.id,
          body.submitForApproval ? req.auth.user.id : null,
        ]
      );

      if (body.submitForApproval) {
        await notifyRoleUsers(client, {
          tenantId: req.auth.tenantId,
          roles: ['HO_APPROVER'],
          excludeUserId: req.auth.user.id,
          eventType: 'SETTINGS_PENDING_APPROVAL',
          title: `Settings v${nextVer} Pending Approval`,
          titleHi: `सिस्टम सेटिंग्स v${nextVer} अनुमोदन हेतु लंबित`,
          message: body.changeSummary,
          messageHi: body.changeSummary,
          severity: 'INFO',
        });
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'SETTINGS_VERSION_CREATED',
        entityType: 'system_settings_versions',
        entityId: ins.rows[0].id,
        ipAddress: req.ip,
        payload: { versionNumber: nextVer, status, changeSummary: body.changeSummary },
      });

      return { version: ins.rows[0] };
    });

    res.status(201).json(out);
  })
);

router.post(
  '/settings/:versionId/decide',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_APPROVER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['APPROVE', 'REJECT']),
      comment: z.string().min(3),
    });
    const { decision, comment } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const svRes = await client.query(
        'SELECT * FROM system_settings_versions WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE',
        [req.params.versionId, req.auth.tenantId]
      );
      const sv = svRes.rows[0];
      if (!sv) throw new AppError(404, 'Settings version not found', 'NOT_FOUND');
      if (sv.status !== 'PENDING_APPROVAL') {
        throw new AppError(400, 'Settings version is not pending approval', 'INVALID_STATE');
      }
      if (sv.submitted_by === req.auth.user.id || sv.created_by === req.auth.user.id) {
        throw new AppError(
          403,
          'Self-approval blocked (maker-checker): creator/submitter cannot approve settings',
          'SELF_APPROVAL_FORBIDDEN'
        );
      }

      if (decision === 'REJECT') {
        const rej = await client.query(
          `UPDATE system_settings_versions
           SET status = 'REJECTED', reviewed_by = $2, review_comment = $3
           WHERE id = $1 RETURNING *`,
          [sv.id, req.auth.user.id, comment]
        );
        await writeAuditLog(client, {
          tenantId: req.auth.tenantId,
          actorUserId: req.auth.user.id,
          actorRole: req.auth.activeRole,
          action: 'SETTINGS_REJECTED',
          entityType: 'system_settings_versions',
          entityId: sv.id,
          ipAddress: req.ip,
          payload: { versionNumber: sv.version_number, comment },
        });
        return { version: rej.rows[0] };
      }

      await client.query(
        "UPDATE system_settings_versions SET status = 'SUPERSEDED' WHERE tenant_id = $1::uuid AND status = 'ACTIVE'",
        [req.auth.tenantId]
      );
      const act = await client.query(
        `UPDATE system_settings_versions
         SET status = 'ACTIVE', reviewed_by = $2, review_comment = $3, activated_at = NOW()
         WHERE id = $1 RETURNING *`,
        [sv.id, req.auth.user.id, comment]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'SETTINGS_APPROVED',
        entityType: 'system_settings_versions',
        entityId: sv.id,
        ipAddress: req.ip,
        payload: { versionNumber: sv.version_number, comment },
      });

      return { version: act.rows[0] };
    });

    res.json(out);
  })
);

// ============================================================================
// Notifications & Delivery Logs
// ============================================================================
router.get(
  '/notifications',
  requireAuth,
  asyncHandler(async (req, res) => {
    const notifs = await query(
      `SELECT * FROM notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [req.auth.user.id]
    );
    const unreadRes = await query(
      'SELECT COUNT(*)::int AS cnt FROM notifications WHERE user_id = $1 AND is_read = false',
      [req.auth.user.id]
    );
    const deliveries = await query(
      `SELECT nd.*, n.event_type, n.title
       FROM notification_deliveries nd
       JOIN notifications n ON n.id = nd.notification_id
       WHERE nd.user_id = $1
       ORDER BY nd.created_at DESC LIMIT 50`,
      [req.auth.user.id]
    );
    res.json({
      notifications: notifs.rows,
      unreadCount: unreadRes.rows[0].cnt,
      deliveries: deliveries.rows,
    });
  })
);

router.post(
  '/notifications/read-all',
  requireAuth,
  asyncHandler(async (req, res) => {
    await query(
      'UPDATE notifications SET is_read = true, read_at = NOW() WHERE user_id = $1 AND is_read = false',
      [req.auth.user.id]
    );
    res.json({ success: true });
  })
);

router.post(
  '/notifications/:id/read',
  requireAuth,
  asyncHandler(async (req, res) => {
    await query(
      'UPDATE notifications SET is_read = true, read_at = NOW() WHERE id = $1 AND user_id = $2',
      [req.params.id, req.auth.user.id]
    );
    res.json({ success: true });
  })
);

// ============================================================================
// Background Reports & Scheduled Email Reports
// ============================================================================
router.get(
  '/reports',
  requireAuth,
  requireTenantContext,
  asyncHandler(async (req, res) => {
    const jobsRes = await query(
      `SELECT rj.*, u.full_name AS requested_by_name
       FROM report_jobs rj
       LEFT JOIN users u ON u.id = rj.requested_by
       WHERE rj.tenant_id = $3::uuid
         AND ($1::boolean = true OR rj.requested_by = $2)
       ORDER BY rj.created_at DESC LIMIT 60`,
      [
        ['HO_SUPERVISOR', 'HO_VIEWER', 'HO_APPROVER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(req.auth.activeRole),
        req.auth.user.id,
        req.auth.tenantId,
      ]
    );
    const schedRes = await query(
      'SELECT * FROM report_schedules WHERE tenant_id = $1::uuid ORDER BY created_at DESC',
      [req.auth.tenantId]
    );
    res.json({ jobs: jobsRes.rows, schedules: schedRes.rows });
  })
);

router.post(
  '/reports',
  requireAuth,
  requireTenantContext,
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      reportType: z.enum(['BRANCH_STATEMENT', 'AUDITOR_OBSERVATIONS', 'SCORE_TRENDS', 'RO_QUALITY']),
      format: z.enum(['PDF', 'XLSX']).default('PDF'),
      params: z.record(z.any()).default({}),
      processImmediately: z.boolean().default(false),
    });
    const body = schema.parse(req.body);

    if (body.params?.branchId) {
      await assertBranchInScope(req.auth, String(body.params.branchId));
    }
    if (body.params?.regionId) {
      await assertRegionInScope(req.auth, String(body.params.regionId));
    }

    const effectiveScopeRegionId =
      req.auth.activeRole === 'RO_CHECKER'
        ? req.auth.regionId
        : body.params?.regionId || null;
    const effectiveScopeBranchIds =
      req.auth.activeRole === 'BRANCH_USER' || req.auth.activeRole === 'AUDITOR'
        ? req.auth.allowedBranchIds || []
        : body.params?.branchId
          ? [String(body.params.branchId)]
          : null;

    const ins = await withTransaction(async (client) => {
      const r = await client.query(
        `INSERT INTO report_jobs (
          tenant_id, report_type, format, params, requested_by, scope_role, scope_region_id, scope_branch_ids, status
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'QUEUED') RETURNING *`,
        [
          req.auth.tenantId,
          body.reportType,
          body.format,
          JSON.stringify(body.params),
          req.auth.user.id,
          req.auth.activeRole,
          effectiveScopeRegionId,
          effectiveScopeBranchIds,
        ]
      );
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'REPORT_QUEUED',
        entityType: 'report_jobs',
        entityId: r.rows[0].id,
        ipAddress: req.ip,
        payload: { reportType: body.reportType, format: body.format },
      });
      return r.rows[0];
    });

    if (body.processImmediately) {
      const completed = await processReportJob(ins.id);
      return res.status(201).json({ job: completed });
    }
    res.status(201).json({ job: ins });
  })
);

router.get(
  '/reports/download/:token',
  asyncHandler(async (req, res) => {
    const payload = verifyReportToken(req.params.token);
    if (!payload || !payload.jobId || payload.exp < Date.now()) {
      throw new AppError(410, 'Report download link expired or invalid (24-hour validity)', 'LINK_EXPIRED');
    }

    const jobRes = await query('SELECT * FROM bcp.get_report_job_by_token($1)', [req.params.token]);
    const job = jobRes.rows[0];
    if (!job || !job.file_path || job.id !== payload.jobId) {
      throw new AppError(404, 'Report file not found', 'NOT_FOUND');
    }

    const absPath = path.join(env.reportDir, job.file_path);
    const buf = await fs.readFile(absPath);

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: job.tenant_id,
        actorUserId: job.requested_by,
        action: 'REPORT_DOWNLOADED',
        entityType: 'report_jobs',
        entityId: job.id,
        ipAddress: req.ip,
        payload: { fileName: job.file_name, documentHash: job.document_hash },
      })
    );

    const contentType =
      job.format === 'PDF'
        ? 'application/pdf'
        : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${job.file_name}"`);
    res.send(buf);
  })
);

router.post(
  '/reports/schedules',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      name: z.string().min(3),
      reportType: z.enum(['BRANCH_STATEMENT', 'AUDITOR_OBSERVATIONS', 'SCORE_TRENDS', 'RO_QUALITY']),
      format: z.enum(['PDF', 'XLSX']).default('PDF'),
      frequency: z.enum(['DAILY', 'WEEKLY', 'MONTHLY']).default('WEEKLY'),
      recipientEmails: z.array(z.string().email()).min(1),
      params: z.record(z.any()).default({}),
    });
    const body = schema.parse(req.body);
    const ins = await query(
      `INSERT INTO report_schedules (tenant_id, name, report_type, format, frequency, recipient_emails, params, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [
        req.auth.tenantId,
        body.name,
        body.reportType,
        body.format,
        body.frequency,
        JSON.stringify(body.recipientEmails),
        JSON.stringify(body.params),
        req.auth.user.id,
      ]
    );
    res.status(201).json({ schedule: ins.rows[0] });
  })
);

// ============================================================================
// Dual-Authorized Exit Export (DB Snapshot + Evidence Hashes + Audit Log + Manifest)
// ============================================================================
router.get(
  '/exit-exports',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER'),
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      `SELECT ee.*, u1.full_name AS requested_by_name, u2.full_name AS approved_by_name
       FROM exit_exports ee
       JOIN users u1 ON u1.id = ee.requested_by
       LEFT JOIN users u2 ON u2.id = ee.approved_by
       WHERE ee.tenant_id = $1::uuid
       ORDER BY ee.created_at DESC`,
      [req.auth.tenantId]
    );
    res.json({ exitExports: rows });
  })
);

router.post(
  '/exit-exports',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({ reason: z.string().min(5) });
    const { reason } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const ins = await client.query(
        `INSERT INTO exit_exports (tenant_id, requested_by, status, reason)
         VALUES ($1, $2, 'PENDING_APPROVAL', $3) RETURNING *`,
        [req.auth.tenantId, req.auth.user.id, reason]
      );
      await notifyRoleUsers(client, {
        tenantId: req.auth.tenantId,
        roles: ['HO_APPROVER'],
        excludeUserId: req.auth.user.id,
        eventType: 'EXIT_EXPORT_PENDING',
        title: 'Dual Authorization Needed: Full Bank Exit Export',
        titleHi: 'पूर्ण बैंक निकास निर्यात हेतु द्वितीय अनुमोदन आवश्यक',
        message: `Exit export requested: ${reason}`,
        messageHi: `निकास निर्यात अनुरोध: ${reason}`,
        severity: 'URGENT',
      });
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'EXIT_EXPORT_REQUESTED',
        entityType: 'exit_exports',
        entityId: ins.rows[0].id,
        ipAddress: req.ip,
        payload: { reason },
      });
      return { exitExport: ins.rows[0] };
    });

    res.status(201).json(out);
  })
);

router.post(
  '/exit-exports/:id/approve',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_APPROVER', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['APPROVE', 'REJECT']),
      comment: z.string().min(3),
    });
    const { decision, comment } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const eeRes = await client.query(
        'SELECT * FROM exit_exports WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE',
        [req.params.id, req.auth.tenantId]
      );
      const ee = eeRes.rows[0];
      if (!ee) throw new AppError(404, 'Exit export request not found', 'NOT_FOUND');
      if (ee.status !== 'PENDING_APPROVAL') {
        throw new AppError(400, 'Exit export already processed', 'INVALID_STATE');
      }
      if (ee.requested_by === req.auth.user.id) {
        throw new AppError(
          403,
          'Dual authorization blocked: requester cannot approve own exit export',
          'SELF_APPROVAL_FORBIDDEN'
        );
      }

      if (decision === 'REJECT') {
        const rej = await client.query(
          `UPDATE exit_exports
           SET status = 'REJECTED', approved_by = $2, approval_comment = $3, approved_at = NOW()
           WHERE id = $1 RETURNING *`,
          [ee.id, req.auth.user.id, comment]
        );
        return { exitExport: rej.rows[0] };
      }

      // Build complete tenant-isolated exit bundle sequentially on transaction client
      const tid = ee.tenant_id;
      const regions = await client.query('SELECT * FROM regions WHERE tenant_id = $1::uuid ORDER BY code', [tid]);
      const branches = await client.query('SELECT * FROM branches WHERE tenant_id = $1::uuid ORDER BY code', [tid]);
      const parameters = await client.query('SELECT * FROM parameters WHERE tenant_id = $1::uuid ORDER BY code', [tid]);
      const parameterVersions = await client.query(
        'SELECT * FROM parameter_versions WHERE tenant_id = $1::uuid ORDER BY created_at',
        [tid]
      );
      const records = await client.query(
        'SELECT * FROM compliance_records WHERE tenant_id = $1::uuid ORDER BY record_code',
        [tid]
      );
      const versions = await client.query(
        'SELECT * FROM record_versions WHERE tenant_id = $1::uuid ORDER BY submitted_at',
        [tid]
      );
      const decisions = await client.query(
        'SELECT * FROM record_decisions WHERE tenant_id = $1::uuid ORDER BY decided_at',
        [tid]
      );
      const evidence = await client.query(
        `SELECT id, branch_id, record_id, record_version_id, file_name, mime_type, file_size, storage_path,
                sha256_hash, perceptual_hash, evidence_status, storage_tier, created_at
         FROM evidence_files WHERE tenant_id = $1::uuid ORDER BY created_at`,
        [tid]
      );
      const auditLogs = await client.query('SELECT * FROM audit_logs WHERE tenant_id = $1::uuid ORDER BY id ASC', [tid]);
      const anchors = await client.query(
        'SELECT * FROM audit_daily_anchors WHERE tenant_id = $1::uuid ORDER BY anchor_date ASC',
        [tid]
      );

      const bundle = {
        exportedAt: new Date().toISOString(),
        tenantId: tid,
        exitExportId: ee.id,
        requestedBy: ee.requested_by,
        approvedBy: req.auth.user.id,
        databaseSnapshot: {
          regions: regions.rows,
          branches: branches.rows,
          parameters: parameters.rows,
          parameterVersions: parameterVersions.rows,
          complianceRecords: records.rows,
          recordVersions: versions.rows,
          recordDecisions: decisions.rows,
        },
        evidenceManifest: evidence.rows,
        auditTrail: {
          entries: auditLogs.rows,
          dailyAnchors: anchors.rows,
        },
      };

      const jsonBuf = Buffer.from(JSON.stringify(bundle, null, 2), 'utf8');
      const manifestSha256 = sha256Hex(jsonBuf);

      await fs.mkdir(env.exportDir, { recursive: true });
      const fileName = `bcp-exit-export-${ee.id.slice(0, 8)}.json`;
      await fs.writeFile(path.join(env.exportDir, fileName), jsonBuf);

      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      const token = signReportToken({
        exitExportId: ee.id,
        exp: expiresAt.getTime(),
        nonce: crypto.randomUUID(),
      });

      const comp = await client.query(
        `UPDATE exit_exports
         SET status = 'COMPLETED', approved_by = $2, approval_comment = $3,
             file_path = $4, manifest_sha256 = $5, download_token = $6,
             download_expires_at = $7, approved_at = NOW(), completed_at = NOW()
         WHERE id = $1 RETURNING *`,
        [ee.id, req.auth.user.id, comment, fileName, manifestSha256, token, expiresAt.toISOString()]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'EXIT_EXPORT_APPROVED',
        entityType: 'exit_exports',
        entityId: ee.id,
        ipAddress: req.ip,
        payload: { manifestSha256, fileName, evidenceCount: evidence.rows.length },
      });

      return { exitExport: comp.rows[0] };
    });

    res.json(out);
  })
);

router.get(
  '/exit-exports/download/:token',
  asyncHandler(async (req, res) => {
    const payload = verifyReportToken(req.params.token);
    if (!payload || !payload.exitExportId || payload.exp < Date.now()) {
      throw new AppError(410, 'Exit export link expired or invalid', 'LINK_EXPIRED');
    }
    const eeRes = await query('SELECT * FROM bcp.get_exit_export_by_token($1)', [req.params.token]);
    const ee = eeRes.rows[0];
    if (!ee || !ee.file_path || ee.id !== payload.exitExportId) {
      throw new AppError(404, 'Exit export package not found', 'NOT_FOUND');
    }

    const buf = await fs.readFile(path.join(env.exportDir, ee.file_path));
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${ee.file_path}"`);
    res.send(buf);
  })
);

// ============================================================================
// Hash-Chained Audit Trail Search (Cursor Paginated), Verify, Daily Anchor & SIEM
// ============================================================================
router.get(
  '/audit/logs',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const params = [req.auth.tenantId];
    const conds = ['al.tenant_id = $1::uuid'];
    if (req.query.action) {
      params.push(`%${req.query.action}%`);
      conds.push(`al.action ILIKE $${params.length}`);
    }
    if (req.query.entityType) {
      params.push(req.query.entityType);
      conds.push(`al.entity_type = $${params.length}`);
    }
    if (req.query.branchId) {
      params.push(req.query.branchId);
      conds.push(`al.branch_id = $${params.length}::uuid`);
    }
    if (req.query.cursor) {
      params.push(Number(req.query.cursor));
      conds.push(`al.id < $${params.length}`);
    }
    const limit = Math.min(Math.max(Number(req.query.limit || 100), 1), 250);
    params.push(limit + 1);

    const { rows } = await query(
      `SELECT al.*, u.employee_code AS actor_code, u.full_name AS actor_name,
              s.seat_code AS actor_seat_code, b.code AS branch_code
       FROM audit_logs al
       LEFT JOIN users u ON u.id = al.actor_user_id
       LEFT JOIN seats s ON s.id = al.actor_seat_id
       LEFT JOIN branches b ON b.id = al.branch_id
       WHERE ${conds.join(' AND ')}
       ORDER BY al.id DESC
       LIMIT $${params.length}`,
      params
    );

    const hasMore = rows.length > limit;
    const rawItems = hasMore ? rows.slice(0, limit) : rows;
    const seatsRes = await query(
      'SELECT id, seat_code FROM seats WHERE tenant_id = $1::uuid',
      [req.auth.tenantId]
    );
    const seatCodeById = new Map(seatsRes.rows.map((s) => [s.id, s.seat_code]));
    const items = rawItems.map((row) => {
      const p = row.payload && typeof row.payload === 'object' ? row.payload : null;
      if (
        row.action === 'SEAT_TRANSFERRED' &&
        p &&
        !Array.isArray(p.fromSeatCodes) &&
        Array.isArray(p.closedPreviousSeatIds) &&
        p.closedPreviousSeatIds.length > 0
      ) {
        const resolved = p.closedPreviousSeatIds
          .map((sid) => seatCodeById.get(sid))
          .filter(Boolean);
        return { ...row, resolved_from_seat_codes: resolved };
      }
      return row;
    });
    res.json({
      logs: items,
      pageInfo: {
        limit,
        hasMore,
        nextCursor: hasMore ? String(items[items.length - 1].id) : null,
      },
    });
  })
);

router.get(
  '/audit/verify',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const result = await verifyAuditChain(req.auth.tenantId);
    res.json(result);
  })
);

router.post(
  '/audit/anchor',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const anchor = await createOrUpdateDailyAnchor(req.body?.date, req.auth.tenantId);
    res.json({ anchor });
  })
);

router.get(
  '/audit/export.csv',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      'SELECT * FROM audit_logs WHERE tenant_id = $1::uuid ORDER BY id ASC LIMIT 5000',
      [req.auth.tenantId]
    );
    const csv = stringify(
      rows.map((r) => ({
        id: r.id,
        event_uuid: r.event_uuid,
        created_at: new Date(r.created_at).toISOString(),
        actor_user_id: r.actor_user_id || '',
        actor_role: r.actor_role || '',
        action: r.action,
        entity_type: r.entity_type,
        entity_id: r.entity_id || '',
        prev_hash: r.prev_hash,
        entry_hash: r.entry_hash,
        payload: JSON.stringify(r.payload || {}),
      })),
      { header: true }
    );
    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'AUDIT_EXPORTED_CSV',
        entityType: 'audit_logs',
        ipAddress: req.ip,
      })
    );
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="audit-trail.csv"');
    res.send(csv);
  })
);

router.get(
  '/audit/export.syslog',
  requireAuth,
  requireTenantContext,
  requireRoles('HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const { rows } = await query(
      'SELECT * FROM audit_logs WHERE tenant_id = $1::uuid ORDER BY id ASC LIMIT 5000',
      [req.auth.tenantId]
    );
    const lines = rows.map(formatSyslogRFC5424).join('\n');
    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'AUDIT_EXPORTED_SYSLOG',
        entityType: 'audit_logs',
        ipAddress: req.ip,
      })
    );
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="audit-trail.syslog"');
    res.send(lines);
  })
);

router.post(
  '/jobs/run',
  requireAuth,
  requireTenantContext,
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const summary = await runComplianceHousekeeping(req.auth.tenantId);
    res.json({ summary });
  })
);

export default router;
