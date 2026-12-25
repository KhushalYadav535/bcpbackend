import express from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { writeAuditLog } from '../services/auditService.js';
import { createNotification } from '../services/notificationService.js';
import { assertRegionInScope, requireAuth, requireRoles, requireTenantContext, TENANT_ROLES } from '../middleware/auth.js';

const router = express.Router();

router.use(requireAuth, requireTenantContext);

function assertCanManageSeat(auth, seatRow) {
  if (!seatRow || seatRow.tenant_id !== auth.tenantId) {
    throw new AppError(404, 'Seat not found', 'NOT_FOUND');
  }
  if (['SYSTEM_ADMIN', 'HO_SUPERVISOR', 'SUPER_ADMIN'].includes(auth.activeRole)) {
    return true;
  }
  if (auth.activeRole === 'RO_CHECKER') {
    if (
      seatRow.role === 'BRANCH_USER' &&
      seatRow.scope_type === 'BRANCH' &&
      seatRow.scope_region_id &&
      seatRow.scope_region_id === auth.regionId
    ) {
      return true;
    }
    throw new AppError(
      403,
      'Regional Checker may manage only BRANCH_USER seats within their own region',
      'FORBIDDEN'
    );
  }
  throw new AppError(403, 'Insufficient role to manage seats', 'FORBIDDEN');
}

// 1. List Seats with current holder + vacancy status (PD-15, PD-20)
router.get(
  '/',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const vacantOnly = req.query.vacantOnly === 'true';
    const roleFilter = typeof req.query.role === 'string' && req.query.role ? req.query.role : null;
    const regionFilter = typeof req.query.regionId === 'string' && req.query.regionId ? req.query.regionId : null;
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    const limit = Math.min(Number(req.query.limit || 100), 500);
    const offset = Math.max(Number(req.query.offset || 0), 0);

    const params = [req.auth.tenantId];
    const where = ['s.tenant_id = $1'];

    if (req.auth.activeRole === 'RO_CHECKER') {
      params.push(req.auth.regionId);
      where.push(`COALESCE(s.scope_region_id, b.region_id) = $${params.length}`);
    } else if (regionFilter) {
      await assertRegionInScope(req.auth, regionFilter);
      params.push(regionFilter);
      where.push(`COALESCE(s.scope_region_id, b.region_id) = $${params.length}`);
    }

    if (roleFilter) {
      params.push(roleFilter);
      where.push(`s.role = $${params.length}`);
    }
    if (vacantOnly) {
      where.push('sh.id IS NULL');
    }
    if (q) {
      params.push(`%${q}%`);
      where.push(
        `(s.seat_code ILIKE $${params.length} OR s.title ILIKE $${params.length} OR b.name ILIKE $${params.length} OR b.code ILIKE $${params.length} OR u.full_name ILIKE $${params.length} OR u.employee_code ILIKE $${params.length})`
      );
    }

    const whereSql = where.join(' AND ');
    const listRes = await query(
      `SELECT s.*,
              b.code AS branch_code, b.name AS branch_name,
              r.code AS region_code, r.name AS region_name,
              sh.id AS active_holding_id, sh.person_id, sh.valid_from, sh.valid_to, sh.reason AS holding_reason,
              u.employee_code AS holder_emp_code, u.full_name AS holder_name, u.email AS holder_email, u.phone AS holder_phone
       FROM seats s
       LEFT JOIN branches b ON b.id = s.scope_branch_id
       LEFT JOIN regions r ON r.id = COALESCE(s.scope_region_id, b.region_id)
       LEFT JOIN seat_holdings sh
         ON sh.seat_id = s.id AND sh.is_active = true
        AND sh.valid_from <= NOW() AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
       LEFT JOIN users u ON u.id = sh.person_id
       WHERE ${whereSql}
       ORDER BY s.scope_type, r.code NULLS FIRST, b.code NULLS FIRST, s.seat_code
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, limit, offset]
    );

    const statsParams = [req.auth.tenantId];
    const statsRegionCond =
      req.auth.activeRole === 'RO_CHECKER'
        ? (() => {
            statsParams.push(req.auth.regionId);
            return `AND COALESCE(s.scope_region_id, b.region_id) = $2`;
          })()
        : '';

    const statsRes = await query(
      `SELECT
         COUNT(*)::int AS total_seats,
         COUNT(*) FILTER (WHERE sh.id IS NOT NULL)::int AS occupied_seats,
         COUNT(*) FILTER (WHERE sh.id IS NULL AND s.is_active = true)::int AS vacant_seats,
         COUNT(*) FILTER (WHERE sh.id IS NULL AND s.is_active = true AND s.scope_type = 'BRANCH')::int AS vacant_branch_seats
       FROM seats s
       LEFT JOIN branches b ON b.id = s.scope_branch_id
       LEFT JOIN seat_holdings sh
         ON sh.seat_id = s.id AND sh.is_active = true
        AND sh.valid_from <= NOW() AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
       WHERE s.tenant_id = $1 ${statsRegionCond}`,
      statsParams
    );

    res.json({
      seats: listRes.rows,
      stats: statsRes.rows[0] || {
        total_seats: 0,
        occupied_seats: 0,
        vacant_seats: 0,
        vacant_branch_seats: 0,
      },
    });
  })
);

// 2. Auto-provision seats across Bank / RO / Branch (PD-20)
router.post(
  '/bulk-generate',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const out = await withTransaction(async (client) => {
      const gen = await client.query(
        'SELECT bcp.provision_seats_for_tenant($1, $2) AS created_count',
        [req.auth.tenantId, req.auth.user.id]
      );
      const createdCount = gen.rows[0]?.created_count || 0;
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'SEATS_BULK_GENERATED',
        entityType: 'seats',
        entityId: req.auth.tenantId,
        ipAddress: req.ip,
        payload: { createdCount },
      });
      return { createdCount };
    });
    res.json(out);
  })
);

// 3. Create custom Seat
router.post(
  '/',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      seatCode: z.string().min(3).max(80),
      title: z.string().min(3).max(180),
      titleHi: z.string().optional().default(''),
      role: z.enum(TENANT_ROLES),
      scopeType: z.enum(['BANK', 'REGION', 'BRANCH']),
      scopeRegionId: z.string().uuid().nullable().optional(),
      scopeBranchId: z.string().uuid().nullable().optional(),
    });
    const body = schema.parse(req.body);

    const seat = await withTransaction(async (client) => {
      if (body.scopeType === 'BRANCH' && !body.scopeBranchId) {
        throw new AppError(400, 'scopeBranchId is required for BRANCH seats', 'VALIDATION_ERROR');
      }
      if (body.scopeType === 'REGION' && !body.scopeRegionId) {
        throw new AppError(400, 'scopeRegionId is required for REGION seats', 'VALIDATION_ERROR');
      }
      let regionId = body.scopeRegionId || null;
      if (body.scopeBranchId) {
        const bRes = await client.query('SELECT id, region_id, tenant_id FROM branches WHERE id = $1', [
          body.scopeBranchId,
        ]);
        if (!bRes.rows[0] || bRes.rows[0].tenant_id !== req.auth.tenantId) {
          throw new AppError(404, 'Branch not found', 'NOT_FOUND');
        }
        regionId = bRes.rows[0].region_id;
      }

      const ins = await client.query(
        `INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type, scope_region_id, scope_branch_id, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         RETURNING *`,
        [
          req.auth.tenantId,
          body.seatCode.trim().toUpperCase(),
          body.title.trim(),
          body.titleHi.trim(),
          body.role,
          body.scopeType,
          regionId,
          body.scopeBranchId || null,
          req.auth.user.id,
        ]
      );
      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'SEAT_CREATED',
        entityType: 'seats',
        entityId: ins.rows[0].id,
        branchId: ins.rows[0].scope_branch_id,
        regionId: ins.rows[0].scope_region_id,
        ipAddress: req.ip,
        payload: { seatCode: ins.rows[0].seat_code, role: body.role },
      });
      return ins.rows[0];
    });
    res.status(201).json({ seat });
  })
);

// 4. List Persons (Users) with active seat holdings (PD-16)
router.get(
  '/persons',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    const params = [req.auth.tenantId];
    const conds = ['u.tenant_id = $1', 'u.is_super_admin = false'];
    if (req.auth.activeRole === 'RO_CHECKER') {
      params.push(req.auth.regionId);
      conds.push(`(
        EXISTS (
          SELECT 1 FROM seat_holdings sh_reg
          JOIN seats s_reg ON s_reg.id = sh_reg.seat_id
          LEFT JOIN branches b_reg ON b_reg.id = s_reg.scope_branch_id
          WHERE sh_reg.person_id = u.id
            AND sh_reg.is_active = true
            AND COALESCE(s_reg.scope_region_id, b_reg.region_id) = $${params.length}
        )
        OR NOT EXISTS (
          SELECT 1 FROM seat_holdings sh_any
          WHERE sh_any.person_id = u.id AND sh_any.is_active = true
        )
      )`);
    }
    if (q) {
      params.push(`%${q}%`);
      conds.push(`(u.full_name ILIKE $${params.length} OR u.employee_code ILIKE $${params.length} OR u.email ILIKE $${params.length} OR u.phone ILIKE $${params.length})`);
    }
    const whereSql = conds.join(' AND ');
    const { rows } = await query(
      `SELECT u.id, u.employee_code, u.full_name, u.full_name_hi, u.email, u.phone,
              u.is_active, u.allow_multi_seat, u.preferred_language, u.last_login_at, u.offline_wipe_after,
              COALESCE(
                jsonb_agg(
                  jsonb_build_object(
                    'holdingId', sh.id,
                    'seatId', s.id,
                    'seatCode', s.seat_code,
                    'seatTitle', s.title,
                    'role', s.role,
                    'scopeType', s.scope_type,
                    'scopeRegionId', s.scope_region_id,
                    'scopeBranchId', s.scope_branch_id,
                    'branchCode', b.code,
                    'branchName', b.name,
                    'regionName', r.name,
                    'validFrom', sh.valid_from,
                    'validTo', sh.valid_to
                  )
                ) FILTER (WHERE sh.id IS NOT NULL),
                '[]'::jsonb
              ) AS active_seats
       FROM users u
       LEFT JOIN seat_holdings sh
         ON sh.person_id = u.id AND sh.is_active = true
        AND sh.valid_from <= NOW() AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
       LEFT JOIN seats s ON s.id = sh.seat_id
       LEFT JOIN branches b ON b.id = s.scope_branch_id
       LEFT JOIN regions r ON r.id = COALESCE(s.scope_region_id, b.region_id)
       WHERE ${whereSql}
       GROUP BY u.id
       ORDER BY u.employee_code ASC`,
      params
    );
    res.json({ persons: rows });
  })
);

// 5. Create Person (PD-16: unique employee_code + unique active phone)
router.post(
  '/persons',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      employeeCode: z.string().min(2).max(40),
      fullName: z.string().min(2).max(160),
      fullNameHi: z.string().optional().default(''),
      email: z.string().email(),
      phone: z.string().min(8).max(24),
      password: z.string().min(6).optional(),
      allowMultiSeat: z.boolean().optional().default(false),
      seatId: z.string().uuid().optional(),
      validTo: z.string().optional().nullable(),
      reason: z.string().optional().default('Initial person & seat onboarding'),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const dupPhone = await client.query(
        `SELECT id, full_name FROM users
         WHERE tenant_id = $1 AND is_active = true AND bcp.normalize_phone(phone) = bcp.normalize_phone($2)`,
        [req.auth.tenantId, body.phone]
      );
      if (dupPhone.rows[0]) {
        throw new AppError(
          409,
          `Mobile number already assigned to ${dupPhone.rows[0].full_name}`,
          'DUPLICATE_PHONE'
        );
      }

      const pwdHash = body.password ? await bcrypt.hash(body.password, 10) : null;
      const ins = await client.query(
        `INSERT INTO users (
          tenant_id, employee_code, full_name, full_name_hi, email, phone, password_hash, allow_multi_seat
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        RETURNING id, tenant_id, employee_code, full_name, full_name_hi, email, phone, is_active, allow_multi_seat`,
        [
          req.auth.tenantId,
          body.employeeCode.trim().toUpperCase(),
          body.fullName.trim(),
          body.fullNameHi.trim(),
          body.email.trim().toLowerCase(),
          body.phone.trim(),
          pwdHash,
          body.allowMultiSeat,
        ]
      );
      const person = ins.rows[0];

      let assignedHolding = null;
      if (body.seatId) {
        const sRes = await client.query('SELECT * FROM seats WHERE id = $1 AND tenant_id = $2', [
          body.seatId,
          req.auth.tenantId,
        ]);
        const seat = sRes.rows[0];
        if (!seat) throw new AppError(404, 'Seat not found', 'NOT_FOUND');

        const occ = await client.query(
          'SELECT id FROM seat_holdings WHERE seat_id = $1 AND is_active = true',
          [seat.id]
        );
        if (occ.rows[0]) {
          throw new AppError(409, `Seat ${seat.seat_code} is already occupied`, 'SEAT_OCCUPIED');
        }
        const hIns = await client.query(
          `INSERT INTO seat_holdings (tenant_id, seat_id, person_id, valid_to, is_active, reason, assigned_by)
           VALUES ($1,$2,$3,$4,true,$5,$6)
           RETURNING *`,
          [req.auth.tenantId, seat.id, person.id, body.validTo || null, body.reason, req.auth.user.id]
        );
        assignedHolding = hIns.rows[0];

        await client.query(
          `INSERT INTO user_roles (user_id, role, scope_type, scope_branch_id, scope_region_id, is_active, assigned_by)
           VALUES ($1,$2,$3,$4,$5,true,$6)`,
          [
            person.id,
            seat.role,
            seat.scope_type,
            seat.scope_branch_id,
            seat.scope_region_id,
            req.auth.user.id,
          ]
        );
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'PERSON_CREATED',
        entityType: 'users',
        entityId: person.id,
        ipAddress: req.ip,
        payload: { employeeCode: person.employee_code, assignedSeatId: body.seatId || null },
      });

      return { person, assignedHolding };
    });

    res.status(201).json(out);
  })
);

// 6. Bulk CSV Persons Import & Seat Mapping (PD-16)
router.post(
  '/persons/import-csv',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      csvText: z.string().min(5),
    });
    const { csvText } = schema.parse(req.body);
    const lines = csvText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length < 2) {
      throw new AppError(400, 'CSV must contain a header row and at least one person row', 'INVALID_CSV');
    }

    const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
    const errors = [];
    let createdCount = 0;
    let assignedCount = 0;

    await withTransaction(async (client) => {
      for (let i = 1; i < lines.length; i += 1) {
        const cols = lines[i].split(',').map((c) => c.trim());
        const row = Object.fromEntries(headers.map((h, idx) => [h, cols[idx] || '']));
        const empCode = (row.employee_code || row.employeecode || '').toUpperCase();
        const fullName = row.full_name || row.fullname || row.name || '';
        const email = (row.email || '').toLowerCase();
        const phone = row.phone || row.mobile || '';
        const seatCode = (row.seat_code || row.seatcode || '').toUpperCase();

        if (!empCode || !fullName || !email || !phone) {
          errors.push({ line: i + 1, employeeCode: empCode, error: 'Missing required employee_code, full_name, email, or phone' });
          continue;
        }
        try {
          const dupPhone = await client.query(
            `SELECT id FROM users WHERE tenant_id = $1 AND is_active = true AND bcp.normalize_phone(phone) = bcp.normalize_phone($2) AND LOWER(email) <> LOWER($3)`,
            [req.auth.tenantId, phone, email]
          );
          if (dupPhone.rows[0]) {
            errors.push({ line: i + 1, employeeCode: empCode, error: `Duplicate active mobile number (${phone})` });
            continue;
          }

          let userRes = await client.query(
            'SELECT * FROM users WHERE tenant_id = $1 AND UPPER(employee_code) = $2',
            [req.auth.tenantId, empCode]
          );
          let personId = userRes.rows[0]?.id;
          if (!personId) {
            const ins = await client.query(
              `INSERT INTO users (tenant_id, employee_code, full_name, email, phone)
               VALUES ($1,$2,$3,$4,$5)
               RETURNING id`,
              [req.auth.tenantId, empCode, fullName, email, phone]
            );
            personId = ins.rows[0].id;
            createdCount += 1;
          }

          if (seatCode) {
            const sRes = await client.query(
              'SELECT * FROM seats WHERE tenant_id = $1 AND UPPER(seat_code) = $2 AND is_active = true',
              [req.auth.tenantId, seatCode]
            );
            const seat = sRes.rows[0];
            if (!seat) {
              errors.push({ line: i + 1, employeeCode: empCode, error: `Seat code ${seatCode} not found` });
              continue;
            }
            const occ = await client.query(
              'SELECT id FROM seat_holdings WHERE seat_id = $1 AND is_active = true',
              [seat.id]
            );
            if (occ.rows[0]) {
              errors.push({ line: i + 1, employeeCode: empCode, error: `Seat ${seatCode} is already occupied` });
              continue;
            }
            await client.query(
              `INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active, reason, assigned_by)
               VALUES ($1,$2,$3,true,'Bulk CSV person onboarding',$4)`,
              [req.auth.tenantId, seat.id, personId, req.auth.user.id]
            );
            assignedCount += 1;
          }
        } catch (err) {
          errors.push({ line: i + 1, employeeCode: empCode, error: err.message });
        }
      }

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'PERSONS_BULK_IMPORTED',
        entityType: 'users',
        entityId: req.auth.tenantId,
        ipAddress: req.ip,
        payload: { createdCount, assignedCount, errorCount: errors.length },
      });
    });

    res.json({ createdCount, assignedCount, errorCount: errors.length, errors });
  })
);

// 7. One-Screen Transfer / Assign Person -> Seat (PD-17, PD-18)
router.post(
  '/transfer',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      personId: z.string().uuid(),
      toSeatId: z.string().uuid(),
      fromSeatId: z.string().uuid().optional().nullable(),
      vacateTargetIfOccupied: z.boolean().optional().default(true),
      keepExistingSeats: z.boolean().optional().default(false),
      validFrom: z.string().optional().nullable(),
      validTo: z.string().optional().nullable(),
      reason: z.string().min(3),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const pRes = await client.query(
        'SELECT * FROM users WHERE id = $1 AND tenant_id = $2 AND is_active = true FOR UPDATE',
        [body.personId, req.auth.tenantId]
      );
      const person = pRes.rows[0];
      if (!person) throw new AppError(404, 'Person not found in tenant', 'NOT_FOUND');

      const sRes = await client.query(
        `SELECT s.*, b.region_id AS branch_region_id
         FROM seats s
         LEFT JOIN branches b ON b.id = s.scope_branch_id
         WHERE s.id = $1 AND s.tenant_id = $2 AND s.is_active = true FOR UPDATE OF s`,
        [body.toSeatId, req.auth.tenantId]
      );
      const toSeat = sRes.rows[0];
      if (!toSeat) throw new AppError(404, 'Target seat not found', 'NOT_FOUND');
      const normalizedToSeat = {
        ...toSeat,
        scope_region_id: toSeat.scope_region_id || toSeat.branch_region_id || null,
      };
      assertCanManageSeat(req.auth, normalizedToSeat);

      const affectedUserIds = new Set([person.id]);

      // Close outgoing occupant on target seat if occupied (1-screen relief transfer)
      const targetOccRes = await client.query(
        `SELECT sh.*, u.full_name FROM seat_holdings sh JOIN users u ON u.id = sh.person_id
         WHERE sh.seat_id = $1 AND sh.is_active = true FOR UPDATE`,
        [toSeat.id]
      );
      const targetOcc = targetOccRes.rows[0];
      if (targetOcc) {
        if (targetOcc.person_id === person.id) {
          throw new AppError(409, `${person.full_name} already holds seat ${toSeat.seat_code}`, 'ALREADY_ASSIGNED');
        }
        if (!body.vacateTargetIfOccupied) {
          throw new AppError(
            409,
            `Seat ${toSeat.seat_code} is currently held by ${targetOcc.full_name}`,
            'SEAT_OCCUPIED'
          );
        }
        await client.query(
          `UPDATE seat_holdings
           SET is_active = false, valid_to = NOW(), closed_by = $2, closed_at = NOW()
           WHERE id = $1`,
          [targetOcc.id, req.auth.user.id]
        );
        affectedUserIds.add(targetOcc.person_id);
      }

      // Close incoming person's previous active seat(s) unless explicitly adding secondary seat
      let closedPreviousSeatIds = [];
      let closedPreviousSeatCodes = [];
      if (body.fromSeatId) {
        const fromRes = await client.query(
          `SELECT sh.*, s.seat_code, s.role AS seat_role, s.scope_type, s.scope_region_id, b.region_id AS branch_region_id
           FROM seat_holdings sh
           JOIN seats s ON s.id = sh.seat_id
           LEFT JOIN branches b ON b.id = s.scope_branch_id
           WHERE sh.seat_id = $1 AND sh.person_id = $2 AND sh.is_active = true FOR UPDATE OF sh`,
          [body.fromSeatId, person.id]
        );
        if (fromRes.rows[0]) {
          assertCanManageSeat(req.auth, {
            tenant_id: req.auth.tenantId,
            role: fromRes.rows[0].seat_role,
            scope_type: fromRes.rows[0].scope_type,
            scope_region_id: fromRes.rows[0].scope_region_id || fromRes.rows[0].branch_region_id,
          });
          await client.query(
            `UPDATE seat_holdings
             SET is_active = false, valid_to = NOW(), closed_by = $2, closed_at = NOW()
             WHERE id = $1`,
            [fromRes.rows[0].id, req.auth.user.id]
          );
          closedPreviousSeatIds.push(body.fromSeatId);
          closedPreviousSeatCodes.push(fromRes.rows[0].seat_code);
        }
      } else if (!body.keepExistingSeats || !person.allow_multi_seat) {
        const prevHoldings = await client.query(
          `SELECT sh.id, sh.seat_id, s.seat_code, s.role AS seat_role, s.scope_type, s.tenant_id, s.scope_region_id, b.region_id AS branch_region_id
           FROM seat_holdings sh
           JOIN seats s ON s.id = sh.seat_id
           LEFT JOIN branches b ON b.id = s.scope_branch_id
           WHERE sh.person_id = $1 AND sh.is_active = true FOR UPDATE OF sh`,
          [person.id]
        );
        for (const h of prevHoldings.rows) {
          assertCanManageSeat(req.auth, {
            tenant_id: h.tenant_id,
            role: h.seat_role,
            scope_type: h.scope_type,
            scope_region_id: h.scope_region_id || h.branch_region_id || null,
          });
          await client.query(
            `UPDATE seat_holdings
             SET is_active = false, valid_to = NOW(), closed_by = $2, closed_at = NOW()
             WHERE id = $1`,
            [h.id, req.auth.user.id]
          );
          closedPreviousSeatIds.push(h.seat_id);
          closedPreviousSeatCodes.push(h.seat_code);
        }
      }

      const newHoldingRes = await client.query(
        `INSERT INTO seat_holdings (tenant_id, seat_id, person_id, valid_from, valid_to, is_active, reason, assigned_by)
         VALUES ($1,$2,$3,COALESCE($4::timestamptz, NOW()),$5,true,$6,$7)
         RETURNING *`,
        [
          req.auth.tenantId,
          toSeat.id,
          person.id,
          body.validFrom || null,
          body.validTo || null,
          body.reason,
          req.auth.user.id,
        ]
      );

      // Sync user_roles cleanly so legacy views stay consistent
      await client.query('DELETE FROM user_roles WHERE user_id = $1 AND is_active = false', [person.id]);
      await client.query('UPDATE user_roles SET is_active = false WHERE user_id = $1', [person.id]);
      const activeSeatsAfter = await client.query(
        `SELECT s.* FROM seat_holdings sh JOIN seats s ON s.id = sh.seat_id
         WHERE sh.person_id = $1 AND sh.is_active = true`,
        [person.id]
      );
      for (const as of activeSeatsAfter.rows) {
        await client.query(
          `INSERT INTO user_roles (user_id, role, scope_type, scope_branch_id, scope_region_id, is_active, assigned_by)
           VALUES ($1,$2,$3,$4,$5,true,$6)`,
          [person.id, as.role, as.scope_type, as.scope_branch_id, as.scope_region_id, req.auth.user.id]
        );
      }

      // PD-18: Revoke all active sessions & flag offline SQLite wipe for transferred / vacated people
      const affectedList = [...affectedUserIds];
      await client.query(
        `UPDATE user_sessions
         SET is_revoked = true, revoked_reason = 'SEAT_TRANSFERRED'
         WHERE user_id = ANY($1::uuid[]) AND is_revoked = false`,
        [affectedList]
      );
      await client.query(
        `UPDATE users SET offline_wipe_after = NOW(), updated_at = NOW() WHERE id = ANY($1::uuid[])`,
        [affectedList]
      );

      await createNotification(client, {
        userId: person.id,
        tenantId: req.auth.tenantId,
        eventType: 'SEAT_TRANSFER',
        title: 'Seat Assignment Updated',
        titleHi: 'सीट असाइनमेंट अपडेट हुआ',
        message: `You have been assigned to ${toSeat.title} (${toSeat.seat_code}). Please re-sign in cleanly.`,
        messageHi: `आपको ${toSeat.title} (${toSeat.seat_code}) पर स्थानांतरित किया गया है। कृपया पुनः साइन इन करें।`,
        severity: 'URGENT',
        entityType: 'seats',
        entityId: toSeat.id,
      });

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'SEAT_TRANSFERRED',
        entityType: 'seats',
        entityId: toSeat.id,
        branchId: toSeat.scope_branch_id || null,
        regionId: normalizedToSeat.scope_region_id || null,
        ipAddress: req.ip,
        payload: {
          personId: person.id,
          personEmpCode: person.employee_code,
          personName: person.full_name,
          fromSeatCode: closedPreviousSeatCodes[0] || null,
          fromSeatCodes: closedPreviousSeatCodes,
          toSeatId: toSeat.id,
          toSeatCode: toSeat.seat_code,
          closedPreviousSeatIds,
          displacedUserId: targetOcc?.person_id || null,
          sessionsRevokedCount: affectedList.length,
          validFrom: newHoldingRes.rows[0].valid_from,
          validTo: newHoldingRes.rows[0].valid_to,
          reason: body.reason,
        },
      });

      return {
        transferred: true,
        holding: newHoldingRes.rows[0],
        revokedUserIds: affectedList,
        closedPreviousSeatIds,
      };
    });

    res.json(out);
  })
);

// 8. Vacate Seat explicitly -> revokes sessions & marks seat Vacant (PD-18, PD-20)
router.post(
  '/:seatId/vacate',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const reason = typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim()
      : 'Seat vacated by supervisor';

    const out = await withTransaction(async (client) => {
      const sRes = await client.query(
        `SELECT s.*, b.region_id AS branch_region_id
         FROM seats s LEFT JOIN branches b ON b.id = s.scope_branch_id
         WHERE s.id = $1 AND s.tenant_id = $2`,
        [req.params.seatId, req.auth.tenantId]
      );
      const seat = sRes.rows[0];
      if (!seat) throw new AppError(404, 'Seat not found', 'NOT_FOUND');
      assertCanManageSeat(req.auth, {
        ...seat,
        scope_region_id: seat.scope_region_id || seat.branch_region_id,
      });

      const occRes = await client.query(
        'SELECT * FROM seat_holdings WHERE seat_id = $1 AND is_active = true FOR UPDATE',
        [seat.id]
      );
      const occ = occRes.rows[0];
      if (!occ) {
        return { vacated: false, message: 'Seat is already vacant' };
      }

      await client.query(
        `UPDATE seat_holdings SET is_active = false, valid_to = NOW(), closed_by = $2, closed_at = NOW(), reason = $3 WHERE id = $1`,
        [occ.id, req.auth.user.id, reason]
      );

      await client.query(
        `UPDATE user_sessions SET is_revoked = true, revoked_reason = 'SEAT_VACATED' WHERE user_id = $1 AND is_revoked = false`,
        [occ.person_id]
      );
      await client.query(
        `UPDATE users SET offline_wipe_after = NOW(), updated_at = NOW() WHERE id = $1`,
        [occ.person_id]
      );

      await writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'SEAT_VACATED',
        entityType: 'seats',
        entityId: seat.id,
        branchId: seat.scope_branch_id || null,
        regionId: seat.scope_region_id || seat.branch_region_id || null,
        ipAddress: req.ip,
        payload: { seatCode: seat.seat_code, vacatedPersonId: occ.person_id, reason },
      });

      return { vacated: true, vacatedPersonId: occ.person_id };
    });

    res.json(out);
  })
);

// 9. Seat Holding History (immutable, PD-16)
router.get(
  '/:seatId/history',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const sRes = await query(
      `SELECT s.*, b.region_id AS branch_region_id
       FROM seats s LEFT JOIN branches b ON b.id = s.scope_branch_id
       WHERE s.id = $1 AND s.tenant_id = $2`,
      [req.params.seatId, req.auth.tenantId]
    );
    const seat = sRes.rows[0];
    if (!seat) throw new AppError(404, 'Seat not found', 'NOT_FOUND');
    assertCanManageSeat(req.auth, {
      ...seat,
      scope_region_id: seat.scope_region_id || seat.branch_region_id,
    });

    const hist = await query(
      `SELECT sh.*,
              u.employee_code, u.full_name, u.email, u.phone,
              ab.full_name AS assigned_by_name, cb.full_name AS closed_by_name
       FROM seat_holdings sh
       JOIN users u ON u.id = sh.person_id
       LEFT JOIN users ab ON ab.id = sh.assigned_by
       LEFT JOIN users cb ON cb.id = sh.closed_by
       WHERE sh.seat_id = $1
       ORDER BY sh.valid_from DESC, sh.created_at DESC`,
      [seat.id]
    );
    res.json({ seat, history: hist.rows });
  })
);

// 10. Vacant Operational Seats Alert List (for RO & Admin dashboard banner, PD-20)
router.get(
  '/vacancy-alerts',
  requireRoles('SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'RO_CHECKER'),
  asyncHandler(async (req, res) => {
    const params = [req.auth.tenantId];
    let regFilter = '';
    if (req.auth.activeRole === 'RO_CHECKER') {
      params.push(req.auth.regionId);
      regFilter = `AND COALESCE(s.scope_region_id, b.region_id) = $2`;
    }
    const { rows } = await query(
      `SELECT s.id, s.seat_code, s.title, s.role, s.scope_type,
              b.id AS branch_id, b.code AS branch_code, b.name AS branch_name,
              r.id AS region_id, r.code AS region_code, r.name AS region_name
       FROM seats s
       LEFT JOIN branches b ON b.id = s.scope_branch_id
       LEFT JOIN regions r ON r.id = COALESCE(s.scope_region_id, b.region_id)
       LEFT JOIN seat_holdings sh
         ON sh.seat_id = s.id AND sh.is_active = true
        AND sh.valid_from <= NOW() AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
       WHERE s.tenant_id = $1
         AND s.is_active = true
         AND sh.id IS NULL
         ${regFilter}
       ORDER BY s.scope_type, r.code NULLS FIRST, b.code NULLS FIRST
       LIMIT 200`,
      params
    );
    res.json({ vacantCount: rows.length, vacantSeats: rows });
  })
);

export default router;
