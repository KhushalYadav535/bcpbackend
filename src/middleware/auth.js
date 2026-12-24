import { AsyncLocalStorage } from 'node:async_hooks';
import jwt from 'jsonwebtoken';
import { env } from '../config/env.js';
import { buildDbScopeFromAuth, query, runWithDbScope } from '../db/pool.js';
import { AppError } from '../utils/errors.js';

export const MFA_REQUIRED_ROLES = new Set([
  'SUPER_ADMIN',
  'RO_CHECKER',
  'HO_SUPERVISOR',
  'HO_APPROVER',
  'HO_VIEWER',
  'AUDITOR',
  'SYSTEM_ADMIN',
]);

export const TENANT_ROLES = [
  'BRANCH_USER',
  'RO_CHECKER',
  'HO_SUPERVISOR',
  'HO_APPROVER',
  'HO_VIEWER',
  'AUDITOR',
  'SYSTEM_ADMIN',
];

export const ALL_ROLES = ['SUPER_ADMIN', ...TENANT_ROLES];

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Loads all currently active seat holdings for a Person (users.id).
 * Backwards-compatible field aliases (role, scope_type, scope_branch_id, scope_region_id,
 * branch_code, branch_name, region_code, region_name) are included alongside Seat metadata.
 */
export async function loadActiveUserRoles(userId, client = null) {
  const exec = client ? client.query.bind(client) : query;
  const seatRes = await exec(
    `SELECT
       s.id AS seat_id,
       s.seat_code,
       s.title AS seat_title,
       s.title_hi AS seat_title_hi,
       s.role,
       s.scope_type,
       s.scope_region_id,
       s.scope_branch_id,
       sh.id AS holding_id,
       sh.valid_from,
       sh.valid_to,
       sh.reason AS holding_reason,
       sh.assigned_by,
       b.code AS branch_code,
       b.name AS branch_name,
       b.region_id AS branch_region_id,
       r.code AS region_code,
       r.name AS region_name
     FROM seat_holdings sh
     JOIN seats s ON s.id = sh.seat_id
     LEFT JOIN branches b ON b.id = s.scope_branch_id
     LEFT JOIN regions r ON r.id = COALESCE(s.scope_region_id, b.region_id)
     WHERE sh.person_id = $1
       AND sh.is_active = true
       AND s.is_active = true
       AND sh.valid_from <= NOW()
       AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
     ORDER BY CASE s.role
       WHEN 'SUPER_ADMIN' THEN 0
       WHEN 'SYSTEM_ADMIN' THEN 1
       WHEN 'HO_APPROVER' THEN 2
       WHEN 'HO_SUPERVISOR' THEN 3
       WHEN 'HO_VIEWER' THEN 4
       WHEN 'RO_CHECKER' THEN 5
       WHEN 'AUDITOR' THEN 6
       ELSE 7
     END, sh.valid_from ASC`,
    [userId]
  );

  return seatRes.rows;
}

/**
 * Resolves full runtime auth context + allowed branch/region scope for an authenticated user + session/seat.
 * Used both by `requireAuth` HTTP middleware and single-object signed URL verification (`PD-04`).
 */
export async function resolveAuthContextFromSession(session, { requestedSeat = null, requestedRole = null, headerTenantId = null, ipAddress = '', userAgent = '', preloadedSeats = null } = {}) {
  if (!session.user_active) {
    throw new AppError(403, 'User account is disabled', 'USER_DISABLED');
  }
  if (session.device_id && (session.device_revoked || !session.device_trusted)) {
    throw new AppError(401, 'Device binding revoked or untrusted', 'DEVICE_REVOKED');
  }
  if (!session.is_super_admin) {
    if (!session.user_tenant_id) {
      throw new AppError(403, 'User has no assigned tenant', 'NO_TENANT');
    }
    if (session.tenant_status === 'SUSPENDED') {
      throw new AppError(403, 'Tenant account is suspended', 'TENANT_SUSPENDED');
    }
  }

  const seats = Array.isArray(preloadedSeats) ? preloadedSeats : await loadActiveUserRoles(session.user_id);
  if (seats.length === 0) {
    throw new AppError(401, 'No active seat holding assigned or holding expired', 'SEAT_VACATED');
  }

  let activeSeatAssignment = seats[0];
  if (requestedSeat) {
    const matched = seats.find(
      (s) => s.seat_id === requestedSeat || s.seat_code === requestedSeat
    );
    if (!matched) {
      throw new AppError(403, `Requested active seat ${requestedSeat} is not held by this person`, 'FORBIDDEN_SEAT');
    }
    activeSeatAssignment = matched;
  } else if (requestedRole) {
    const matched = seats.find((r) => r.role === requestedRole);
    if (!matched) {
      throw new AppError(
        403,
        `Requested active role ${requestedRole} is not assigned or expired`,
        'FORBIDDEN_ROLE'
      );
    }
    activeSeatAssignment = matched;
  } else if (session.active_seat_id) {
    const sessionMatched = seats.find((s) => s.seat_id === session.active_seat_id);
    if (sessionMatched) {
      activeSeatAssignment = sessionMatched;
    }
  }

  const needsMfa = MFA_REQUIRED_ROLES.has(activeSeatAssignment.role);
  if (needsMfa && !session.mfa_verified) {
    throw new AppError(403, 'MFA verification required for this role', 'MFA_REQUIRED');
  }

  let effectiveTenantId = null;
  let activeTenant = null;

  if (activeSeatAssignment.role === 'SUPER_ADMIN' && session.is_super_admin) {
    if (headerTenantId) {
      if (!UUID_REGEX.test(headerTenantId)) {
        throw new AppError(400, 'Invalid X-Tenant-Id format', 'INVALID_TENANT_ID');
      }
      const tRes = await query(
        'SELECT id, code, name, name_hi, status FROM tenants WHERE id = $1',
        [headerTenantId]
      );
      if (!tRes.rows[0]) {
        throw new AppError(404, 'Selected tenant not found', 'TENANT_NOT_FOUND');
      }
      effectiveTenantId = tRes.rows[0].id;
      activeTenant = tRes.rows[0];
    }
  } else {
    if (headerTenantId && headerTenantId !== session.user_tenant_id) {
      throw new AppError(403, 'Cross-tenant access via header override is forbidden', 'CROSS_TENANT_FORBIDDEN');
    }
    effectiveTenantId = session.user_tenant_id;
    activeTenant = session.user_tenant_id
      ? {
          id: session.user_tenant_id,
          code: session.tenant_code,
          name: session.tenant_name,
          name_hi: session.tenant_name_hi,
          status: session.tenant_status,
        }
      : null;
  }

  let auditorBranchIds = [];
  let auditorBranches = [];
  if (seats.some((r) => r.role === 'AUDITOR') && effectiveTenantId) {
    const audRes = await query(
      `SELECT aa.branch_id, b.code AS branch_code, b.name AS branch_name
       FROM auditor_assignments aa
       JOIN branches b ON b.id = aa.branch_id
       WHERE aa.auditor_user_id = $1
         AND aa.tenant_id = $2
         AND aa.is_active = true
         AND aa.valid_from <= CURRENT_DATE
         AND aa.valid_to >= CURRENT_DATE
       ORDER BY b.code`,
      [session.user_id, effectiveTenantId]
    );
    auditorBranchIds = audRes.rows.map((r) => r.branch_id);
    auditorBranches = audRes.rows.map((r) => ({ id: r.branch_id, code: r.branch_code, name: r.branch_name }));
  }

  let regionId = null;
  let allowedBranchIds = null;
  if (activeSeatAssignment.role === 'BRANCH_USER') {
    regionId = activeSeatAssignment.scope_region_id || activeSeatAssignment.branch_region_id || null;
    allowedBranchIds = activeSeatAssignment.scope_branch_id ? [activeSeatAssignment.scope_branch_id] : [];
  } else if (activeSeatAssignment.role === 'RO_CHECKER') {
    regionId = activeSeatAssignment.scope_region_id || null;
  } else if (activeSeatAssignment.role === 'AUDITOR') {
    regionId = activeSeatAssignment.scope_region_id || null;
    allowedBranchIds = auditorBranchIds;
  }

  return {
    sessionId: session.id,
    tokenJti: session.token_jti,
    deviceId: session.device_id,
    mfaVerified: session.mfa_verified,
    isSuperAdmin: Boolean(session.is_super_admin),
    userTenantId: session.user_tenant_id || null,
    tenantId: effectiveTenantId,
    activeTenant,
    user: {
      id: session.user_id,
      employeeCode: session.employee_code,
      fullName: session.full_name,
      fullNameHi: session.full_name_hi,
      email: session.email,
      phone: session.phone,
      preferredLanguage: session.preferred_language,
      allowMultiSeat: Boolean(session.allow_multi_seat),
      offlineWipeAfter: session.offline_wipe_after || null,
      tenantId: session.user_tenant_id || null,
      isSuperAdmin: Boolean(session.is_super_admin),
    },
    roles: seats,
    seats,
    activeRole: activeSeatAssignment.role,
    activeSeatId: activeSeatAssignment.seat_id,
    activeSeat: {
      id: activeSeatAssignment.seat_id,
      seatCode: activeSeatAssignment.seat_code,
      title: activeSeatAssignment.seat_title,
      titleHi: activeSeatAssignment.seat_title_hi,
      role: activeSeatAssignment.role,
      scopeType: activeSeatAssignment.scope_type,
      scopeRegionId: activeSeatAssignment.scope_region_id,
      scopeBranchId: activeSeatAssignment.scope_branch_id,
      branchCode: activeSeatAssignment.branch_code,
      branchName: activeSeatAssignment.branch_name,
      regionCode: activeSeatAssignment.region_code,
      regionName: activeSeatAssignment.region_name,
      holdingId: activeSeatAssignment.holding_id,
      validFrom: activeSeatAssignment.valid_from,
      validTo: activeSeatAssignment.valid_to,
    },
    activeAssignment: activeSeatAssignment,
    regionId,
    allowedBranchIds,
    auditorBranchIds,
    auditorBranches,
    ipAddress,
    userAgent,
  };
}

export async function requireAuth(req, _res, next) {
  try {
    if (typeof req.query?.token === 'string' && req.query.token.trim()) {
      throw new AppError(
        401,
        'Query string JWT tokens are not permitted; use Authorization Bearer header or single-object signed URL',
        'RAW_JWT_FORBIDDEN'
      );
    }

    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) {
      throw new AppError(401, 'Authentication token required', 'UNAUTHORIZED');
    }

    let decoded;
    try {
      decoded = jwt.verify(token, env.jwtSecret);
    } catch {
      throw new AppError(401, 'Invalid or expired authentication token', 'UNAUTHORIZED');
    }

    const sessRes = await query(
      `SELECT s.*, u.employee_code, u.full_name, u.full_name_hi, u.email, u.phone,
              u.is_active AS user_active, u.preferred_language,
              u.allow_multi_seat, u.offline_wipe_after,
              u.tenant_id AS user_tenant_id, u.is_super_admin,
              t.code AS tenant_code, t.name AS tenant_name, t.name_hi AS tenant_name_hi,
              t.status AS tenant_status,
              d.is_trusted AS device_trusted, d.is_revoked AS device_revoked,
              COALESCE((
                SELECT json_agg(row_to_json(seat_row) ORDER BY seat_row.role_ord, seat_row.valid_from ASC)
                FROM (
                  SELECT
                    st.id AS seat_id, st.seat_code, st.title AS seat_title, st.title_hi AS seat_title_hi,
                    st.role, st.scope_type, st.scope_region_id, st.scope_branch_id,
                    sh.id AS holding_id, sh.valid_from, sh.valid_to, sh.reason AS holding_reason, sh.assigned_by,
                    b.code AS branch_code, b.name AS branch_name, b.region_id AS branch_region_id,
                    r.code AS region_code, r.name AS region_name,
                    CASE st.role
                      WHEN 'SUPER_ADMIN' THEN 0
                      WHEN 'SYSTEM_ADMIN' THEN 1
                      WHEN 'HO_APPROVER' THEN 2
                      WHEN 'HO_SUPERVISOR' THEN 3
                      WHEN 'HO_VIEWER' THEN 4
                      WHEN 'RO_CHECKER' THEN 5
                      WHEN 'AUDITOR' THEN 6
                      ELSE 7
                    END AS role_ord
                  FROM seat_holdings sh
                  JOIN seats st ON st.id = sh.seat_id
                  LEFT JOIN branches b ON b.id = st.scope_branch_id
                  LEFT JOIN regions r ON r.id = COALESCE(st.scope_region_id, b.region_id)
                  WHERE sh.person_id = s.user_id
                    AND sh.is_active = true
                    AND st.is_active = true
                    AND sh.valid_from <= NOW()
                    AND (sh.valid_to IS NULL OR sh.valid_to > NOW())
                ) seat_row
              ), '[]'::json) AS preloaded_seats
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       LEFT JOIN tenants t ON t.id = u.tenant_id
       LEFT JOIN user_devices d ON d.id = s.device_id
       WHERE s.token_jti = $1`,
      [decoded.jti]
    );

    const session = sessRes.rows[0];
    if (!session) {
      throw new AppError(401, 'Session not found', 'SESSION_INVALID');
    }
    if (session.is_revoked || new Date(session.expires_at) <= new Date()) {
      throw new AppError(
        401,
        session.revoked_reason || 'Session has been revoked or expired',
        'SESSION_REVOKED'
      );
    }

    const requestedSeat =
      typeof req.headers['x-active-seat'] === 'string' && req.headers['x-active-seat'].trim()
        ? req.headers['x-active-seat'].trim()
        : null;
    const requestedRole =
      typeof req.headers['x-active-role'] === 'string' && req.headers['x-active-role'].trim()
        ? req.headers['x-active-role'].trim()
        : null;
    const headerTenantRaw = req.headers['x-tenant-id'];
    const headerTenantId =
      typeof headerTenantRaw === 'string' && headerTenantRaw.trim()
        ? headerTenantRaw.trim()
        : null;

    req.auth = await resolveAuthContextFromSession(session, {
      requestedSeat,
      requestedRole,
      headerTenantId,
      ipAddress: req.ip,
      userAgent: req.headers['user-agent'] || '',
      preloadedSeats: Array.isArray(session.preloaded_seats) ? session.preloaded_seats : null,
    });

    const dbScope = buildDbScopeFromAuth(req.auth);
    return runWithDbScope(dbScope, () => next());
  } catch (err) {
    return next(err);
  }
}

export function requireTenantContext(req, _res, next) {
  if (!req.auth) {
    return next(new AppError(401, 'Unauthorized', 'UNAUTHORIZED'));
  }
  if (!req.auth.tenantId) {
    return next(
      new AppError(
        400,
        'Active tenant context required. Super Admin must select a tenant before calling bank endpoints.',
        'TENANT_CONTEXT_REQUIRED'
      )
    );
  }
  return next();
}

export function requireRoles(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.auth) {
      return next(new AppError(401, 'Unauthorized', 'UNAUTHORIZED'));
    }
    if (!allowedRoles.includes(req.auth.activeRole)) {
      return next(
        new AppError(
          403,
          `Role ${req.auth.activeRole} is not permitted for this operation`,
          'FORBIDDEN'
        )
      );
    }
    return next();
  };
}

/**
 * Verifies that `branchId` exists in caller's tenant AND lies inside their active seat's scope.
 * Returns HTTP 404 on missing, cross-tenant, OR out-of-scope IDs to prevent enumeration (PD-02).
 */
export async function assertBranchInScope(auth, branchId, client = null) {
  if (!branchId || !UUID_REGEX.test(String(branchId))) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }
  const exec = client ? client.query.bind(client) : query;
  const active = auth.activeRole;

  if (!auth.tenantId) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }

  const branchRes = await exec('SELECT id, region_id, tenant_id FROM branches WHERE id = $1', [branchId]);
  const branch = branchRes.rows[0];
  if (!branch || branch.tenant_id !== auth.tenantId) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }

  if (['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(active)) {
    return true;
  }

  const a = auth.activeAssignment;
  if (active === 'AUDITOR') {
    if (auth.auditorBranchIds.includes(branch.id)) {
      return true;
    }
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }

  if (a) {
    if (a.scope_type === 'BANK') return true;
    if (a.scope_type === 'REGION' && a.scope_region_id === branch.region_id) return true;
    if (a.scope_type === 'BRANCH' && a.scope_branch_id === branch.id) return true;
  }

  throw new AppError(404, 'Resource not found', 'NOT_FOUND');
}

/**
 * Verifies that `regionId` exists in caller's tenant AND is accessible to their active seat (PD-02 -> 404).
 */
export async function assertRegionInScope(auth, regionId, client = null) {
  if (!regionId || !UUID_REGEX.test(String(regionId)) || !auth.tenantId) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }
  const exec = client ? client.query.bind(client) : query;
  const regRes = await exec('SELECT id, tenant_id FROM regions WHERE id = $1', [regionId]);
  const reg = regRes.rows[0];
  if (!reg || reg.tenant_id !== auth.tenantId) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }

  if (['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(auth.activeRole)) {
    return true;
  }
  if (auth.activeRole === 'RO_CHECKER' && auth.regionId === reg.id) {
    return true;
  }
  if (auth.activeRole === 'AUDITOR' && auth.regionId === reg.id) {
    return true;
  }
  throw new AppError(404, 'Resource not found', 'NOT_FOUND');
}

/**
 * Verifies that `recordId` exists in caller's tenant AND active seat scope (returns 404 otherwise, PD-02).
 */
export async function assertRecordInScope(auth, recordId, client = null) {
  if (!recordId || !UUID_REGEX.test(String(recordId)) || !auth.tenantId) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }
  const exec = client ? client.query.bind(client) : query;
  const res = await exec(
    `SELECT cr.*, b.region_id
     FROM compliance_records cr
     JOIN branches b ON b.id = cr.branch_id
     WHERE cr.id = $1`,
    [recordId]
  );
  const rec = res.rows[0];
  if (!rec) {
    throw new AppError(404, 'Resource not found', 'NOT_FOUND');
  }
  await assertBranchInScope(auth, rec.branch_id, client);
  return rec;
}

/**
 * Builds parameterized SQL WHERE condition restricting branch alias `b` to caller's active seat & tenant scope.
 */
export function buildBranchScopeClause(auth, branchAlias = 'b', params = []) {
  if (!auth.tenantId) {
    return { clause: '1=0', params };
  }

  params.push(auth.tenantId);
  const tenantClause = `${branchAlias}.tenant_id = $${params.length}::uuid`;

  const active = auth.activeRole;
  const a = auth.activeAssignment;

  if (
    ['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(active) ||
    a?.scope_type === 'BANK'
  ) {
    return { clause: tenantClause, params };
  }

  if (active === 'AUDITOR') {
    if (!auth.auditorBranchIds || auth.auditorBranchIds.length === 0) {
      return { clause: '1=0', params };
    }
    params.push(auth.auditorBranchIds);
    return { clause: `(${tenantClause} AND ${branchAlias}.id = ANY($${params.length}::uuid[]))`, params };
  }

  if (a?.scope_type === 'BRANCH' && a.scope_branch_id) {
    params.push(a.scope_branch_id);
    return { clause: `(${tenantClause} AND ${branchAlias}.id = $${params.length}::uuid)`, params };
  }

  if (a?.scope_type === 'REGION' && a.scope_region_id) {
    params.push(a.scope_region_id);
    return { clause: `(${tenantClause} AND ${branchAlias}.region_id = $${params.length}::uuid)`, params };
  }

  return { clause: '1=0', params };
}
