import express from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { writeAuditLog, verifyAuditChain } from '../services/auditService.js';
import { enforceIdempotency } from '../middleware/idempotency.js';
import { requireAuth, requireRoles, TENANT_ROLES } from '../middleware/auth.js';

const router = express.Router();

router.use(requireAuth, requireRoles('SUPER_ADMIN'));

// 1. List all tenants with live entity counts (empty tenants show 0 everywhere)
router.get(
  '/tenants',
  asyncHandler(async (_req, res) => {
    const { rows } = await query(
      `SELECT t.*,
              (SELECT COUNT(*)::int FROM regions r WHERE r.tenant_id = t.id) AS regions_count,
              (SELECT COUNT(*)::int FROM branches b WHERE b.tenant_id = t.id) AS branches_count,
              (SELECT COUNT(*)::int FROM users u WHERE u.tenant_id = t.id) AS users_count,
              (SELECT COUNT(*)::int FROM parameters p WHERE p.tenant_id = t.id) AS parameters_count,
              uc.records_count,
              uc.evidence_count,
              (SELECT COUNT(*)::int FROM system_settings_versions ssv WHERE ssv.tenant_id = t.id) AS settings_count,
              (SELECT COUNT(*)::int FROM audit_logs al WHERE al.tenant_id = t.id) AS audit_logs_count
       FROM tenants t
       CROSS JOIN LATERAL bcp.get_tenant_usage_counts(t.id) uc
       ORDER BY t.created_at ASC`
    );
    res.json({ tenants: rows });
  })
);

// 2. Create a brand-new tenant — strictly empty (0 regions, branches, users, parameters, records, settings, audit rows)
router.post(
  '/tenants',
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      code: z
        .string()
        .min(2)
        .max(32)
        .regex(/^[A-Za-z0-9_-]+$/, 'Tenant code must use letters, numbers, - or _ only'),
      name: z.string().min(2).max(200),
      nameHi: z.string().max(200).optional().default(''),
      contactEmail: z.string().email().or(z.literal('')).optional().default(''),
      notes: z.string().max(1000).optional().default(''),
    });
    const body = schema.parse(req.body);
    const normalizedCode = body.code.toUpperCase().trim();

    const out = await withTransaction(async (client) => {
      const dupRes = await client.query('SELECT id FROM tenants WHERE code = $1', [normalizedCode]);
      if (dupRes.rows.length > 0) {
        throw new AppError(409, `Tenant code ${normalizedCode} already exists`, 'TENANT_CODE_EXISTS');
      }

      const ins = await client.query(
        `INSERT INTO tenants (code, name, name_hi, status, contact_email, notes, created_by)
         VALUES ($1, $2, $3, 'ACTIVE', $4, $5, $6)
         RETURNING *`,
        [
          normalizedCode,
          body.name.trim(),
          body.nameHi.trim(),
          body.contactEmail.trim(),
          body.notes.trim(),
          req.auth.user.id,
        ]
      );
      const tenant = ins.rows[0];

      // Record on platform audit chain (tenant_id = NULL) so the new tenant itself remains 100% empty
      await writeAuditLog(client, {
        tenantId: null,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'TENANT_CREATED',
        entityType: 'tenants',
        entityId: tenant.id,
        ipAddress: req.ip,
        payload: {
          tenantId: tenant.id,
          code: tenant.code,
          name: tenant.name,
          emptyInitialized: true,
        },
      });

      return {
        tenant: {
          ...tenant,
          regions_count: 0,
          branches_count: 0,
          users_count: 0,
          parameters_count: 0,
          records_count: 0,
          evidence_count: 0,
          settings_count: 0,
          audit_logs_count: 0,
        },
      };
    });

    res.status(201).json(out);
  })
);

// 3. Update tenant profile metadata
router.patch(
  '/tenants/:id',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      name: z.string().min(2).max(200).optional(),
      nameHi: z.string().max(200).optional(),
      contactEmail: z.string().email().or(z.literal('')).optional(),
      notes: z.string().max(1000).optional(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        `UPDATE tenants
         SET name = COALESCE($2, name),
             name_hi = COALESCE($3, name_hi),
             contact_email = COALESCE($4, contact_email),
             notes = COALESCE($5, notes),
             updated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [
          req.params.id,
          body.name?.trim() ?? null,
          body.nameHi?.trim() ?? null,
          body.contactEmail?.trim() ?? null,
          body.notes?.trim() ?? null,
        ]
      );
      if (!upd.rows[0]) throw new AppError(404, 'Tenant not found', 'TENANT_NOT_FOUND');

      await writeAuditLog(client, {
        tenantId: null,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'TENANT_UPDATED',
        entityType: 'tenants',
        entityId: req.params.id,
        ipAddress: req.ip,
        payload: body,
      });

      return { tenant: upd.rows[0] };
    });

    res.json(out);
  })
);

// 4. Activate or Suspend a tenant (suspending revokes active sessions of that tenant's users)
router.patch(
  '/tenants/:id/status',
  asyncHandler(async (req, res) => {
    const schema = z.object({
      status: z.enum(['ACTIVE', 'SUSPENDED']),
    });
    const { status } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const upd = await client.query(
        `UPDATE tenants SET status = $2, updated_at = NOW() WHERE id = $1 RETURNING *`,
        [req.params.id, status]
      );
      const tenant = upd.rows[0];
      if (!tenant) throw new AppError(404, 'Tenant not found', 'TENANT_NOT_FOUND');

      let revokedSessions = 0;
      if (status === 'SUSPENDED') {
        const revRes = await client.query(
          `UPDATE user_sessions
           SET is_revoked = true, revoked_reason = 'Tenant suspended by Super Admin'
           WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)
             AND is_revoked = false
           RETURNING id`,
          [tenant.id]
        );
        revokedSessions = revRes.rows.length;
      }

      await writeAuditLog(client, {
        tenantId: null,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: status === 'SUSPENDED' ? 'TENANT_SUSPENDED' : 'TENANT_ACTIVATED',
        entityType: 'tenants',
        entityId: tenant.id,
        ipAddress: req.ip,
        payload: { code: tenant.code, status, revokedSessions },
      });

      return { tenant, revokedSessions };
    });

    res.json(out);
  })
);

// 5. Delete an empty tenant (only allowed when 0 operational rows belong to it)
router.delete(
  '/tenants/:id',
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const tRes = await client.query('SELECT * FROM tenants WHERE id = $1 FOR UPDATE', [req.params.id]);
      const tenant = tRes.rows[0];
      if (!tenant) throw new AppError(404, 'Tenant not found', 'TENANT_NOT_FOUND');
      if (tenant.id === '00000000-0000-4000-8000-000000000001') {
        throw new AppError(409, 'Default platform tenant cannot be deleted', 'TENANT_PROTECTED');
      }

      const cntRes = await client.query(
        `SELECT (
           (SELECT COUNT(*) FROM regions WHERE tenant_id = $1) +
           (SELECT COUNT(*) FROM branches WHERE tenant_id = $1) +
           (SELECT COUNT(*) FROM users WHERE tenant_id = $1) +
           (SELECT COUNT(*) FROM parameters WHERE tenant_id = $1) +
           uc.records_count +
           uc.evidence_count +
           uc.report_jobs_count +
           (SELECT COUNT(*) FROM system_settings_versions WHERE tenant_id = $1) +
           (SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1) +
           (SELECT COUNT(*) FROM exit_exports WHERE tenant_id = $1)
         )::int AS total_rows
         FROM bcp.get_tenant_usage_counts($1) uc`,
        [tenant.id]
      );
      if (cntRes.rows[0].total_rows > 0) {
        throw new AppError(
          409,
          'Only completely empty tenants can be deleted; suspend this tenant instead',
          'TENANT_NOT_EMPTY',
          { totalRows: cntRes.rows[0].total_rows }
        );
      }

      await client.query('DELETE FROM tenants WHERE id = $1', [tenant.id]);

      await writeAuditLog(client, {
        tenantId: null,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'TENANT_DELETED',
        entityType: 'tenants',
        entityId: tenant.id,
        ipAddress: req.ip,
        payload: { code: tenant.code, name: tenant.name },
      });

      return { deleted: true, tenantId: tenant.id };
    });

    res.json(out);
  })
);

// 6. Optional explicit admin provisioning helper (ONLY runs when explicitly requested by Super Admin)
router.post(
  '/tenants/:id/admins',
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      employeeCode: z.string().min(2).max(50),
      fullName: z.string().min(2).max(150),
      fullNameHi: z.string().max(150).optional().default(''),
      email: z.string().email(),
      phone: z.string().optional().default(''),
      password: z.string().min(6).optional(),
      role: z.enum(TENANT_ROLES).default('SYSTEM_ADMIN'),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const tRes = await client.query('SELECT * FROM tenants WHERE id = $1', [req.params.id]);
      const tenant = tRes.rows[0];
      if (!tenant) throw new AppError(404, 'Tenant not found', 'TENANT_NOT_FOUND');

      const passHash = body.password ? await bcrypt.hash(body.password, 10) : null;
      await client.query(
        `INSERT INTO users (
          tenant_id, is_super_admin, employee_code, full_name, full_name_hi, email, phone, password_hash, sso_subject
        ) VALUES ($1, false, $2, $3, $4, $5, NULLIF($6, ''), $7, $5)
        RETURNING id, tenant_id, employee_code, full_name, full_name_hi, email, phone, is_active, created_at`,
        [
          tenant.id,
          body.employeeCode.toUpperCase().trim(),
          body.fullName.trim(),
          body.fullNameHi.trim(),
          body.email.toLowerCase().trim(),
          body.phone.trim(),
          passHash,
        ]
      ).then(async (uIns) => {
        const user = uIns.rows[0];
        await client.query(
          `INSERT INTO user_roles (user_id, role, scope_type, valid_from, assigned_by)
           VALUES ($1, $2, 'BANK', CURRENT_DATE, $3)`,
          [user.id, body.role, req.auth.user.id]
        );
        await client.query('SELECT bcp.provision_seats_for_tenant($1, $2)', [tenant.id, req.auth.user.id]);
        const sRes = await client.query(
          `SELECT id FROM seats WHERE tenant_id = $1 AND role = $2 AND scope_type = 'BANK' AND is_active = true LIMIT 1`,
          [tenant.id, body.role]
        );
        if (sRes.rows[0]) {
          await client.query(
            `UPDATE seat_holdings SET is_active = false, valid_to = NOW(), closed_by = $2, closed_at = NOW()
             WHERE seat_id = $1 AND is_active = true`,
            [sRes.rows[0].id, req.auth.user.id]
          );
          await client.query(
            `INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active, reason, assigned_by)
             VALUES ($1,$2,$3,true,'Initial tenant admin seat assignment',$4)`,
            [tenant.id, sRes.rows[0].id, user.id, req.auth.user.id]
          );
        }
        return user;
      });
      const uRes = await client.query(
        'SELECT id, tenant_id, employee_code, full_name, full_name_hi, email, phone, is_active, created_at FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2) LIMIT 1',
        [tenant.id, body.email.trim()]
      );
      const user = uRes.rows[0];

      await writeAuditLog(client, {
        tenantId: tenant.id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'TENANT_ADMIN_PROVISIONED',
        entityType: 'users',
        entityId: user.id,
        ipAddress: req.ip,
        payload: { tenantCode: tenant.code, employeeCode: user.employee_code, role: body.role },
      });

      return { user, role: body.role };
    });

    res.status(201).json(out);
  })
);

// 7. Platform-level Super Admin Audit Trail & Verification
router.get(
  '/audit/logs',
  asyncHandler(async (_req, res) => {
    const { rows } = await query(
      `SELECT al.*, u.employee_code AS actor_code, u.full_name AS actor_name
       FROM audit_logs al
       LEFT JOIN users u ON u.id = al.actor_user_id
       WHERE al.tenant_id IS NULL
       ORDER BY al.id DESC
       LIMIT 100`
    );
    res.json({ logs: rows });
  })
);

router.get(
  '/audit/verify',
  asyncHandler(async (_req, res) => {
    const result = await verifyAuditChain(null);
    res.json(result);
  })
);

export default router;
