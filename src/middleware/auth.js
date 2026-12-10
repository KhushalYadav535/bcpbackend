import jwt from 'jsonwebtoken';
import { query } from '../db/pool.js';
import { env } from '../config/env.js';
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

export async function loadActiveUserRoles(userId, client = null) {
  const exec = client ? client.query.bind(client) : query;
  const res = await exec(
    `SELECT ur.*, b.code AS branch_code, b.name AS branch_name, r.code AS region_code, r.name AS region_name
     FROM user_roles ur
     LEFT JOIN branches b ON b.id = ur.scope_branch_id
     LEFT JOIN regions r ON r.id = ur.scope_region_id
     WHERE ur.user_id = $1
       AND ur.is_active = true
       AND ur.valid_from <= CURRENT_DATE
       AND (ur.valid_to IS NULL OR ur.valid_to >= CURRENT_DATE)
     ORDER BY ur.created_at ASC`,
    [userId]
  );
  return res.rows;
}

export async function requireAuth(req, _res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const queryToken = req.query?.token;
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : typeof queryToken === 'string'
        ? queryToken
        : null;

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
              u.tenant_id AS user_tenant_id, u.is_super_admin,
              t.code AS tenant_code, t.name AS tenant_name, t.name_hi AS tenant_name_hi,
              t.status AS tenant_status,
              d.is_trusted AS device_trusted, d.is_revoked AS device_revoked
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

    const roles = await loadActiveUserRoles(session.user_id);
    if (roles.length === 0) {
      throw new AppError(403, 'No active role assignments within validity dates', 'NO_ACTIVE_ROLE');
    }

    const requestedRole = req.headers['x-active-role'];
    let activeRoleAssignment = roles[0];
    if (requestedRole) {
      const matched = roles.find((r) => r.role === requestedRole);
      if (!matched) {
        throw new AppError(
          403,
          `Requested active role ${requestedRole} is not assigned or expired`,
          'FORBIDDEN_ROLE'
        );
      }
      activeRoleAssignment = matched;
    }

    // Enforce MFA for privileged roles
    const needsMfa = MFA_REQUIRED_ROLES.has(activeRoleAssignment.role);
    if (needsMfa && !session.mfa_verified) {
      throw new AppError(403, 'MFA verification required for this role', 'MFA_REQUIRED');
    }

    // Resolve tenant context:
    // - Tenant users are strictly pinned to their DB user_tenant_id (never overridable)
    // - SUPER_ADMIN operates at platform scope (tenantId=null) or assumes a chosen tenant via X-Tenant-Id
    const headerTenantRaw = req.headers['x-tenant-id'];
    const headerTenantId = typeof headerTenantRaw === 'string' && headerTenantRaw.trim()
      ? headerTenantRaw.trim()
      : null;

    let effectiveTenantId = null;
    let activeTenant = null;

    if (activeRoleAssignment.role === 'SUPER_ADMIN' && session.is_super_admin) {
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
        throw new AppError(403, 'Cross-tenant header access denied', 'CROSS_TENANT_FORBIDDEN');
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

    // Load auditor assigned branches if AUDITOR (scoped to tenant)
    let auditorBranchIds = [];
    if (roles.some((r) => r.role === 'AUDITOR') && effectiveTenantId) {
      const audRes = await query(
        `SELECT branch_id FROM auditor_assignments
         WHERE auditor_user_id = $1
           AND tenant_id = $2
           AND is_active = true
           AND valid_from <= CURRENT_DATE
           AND valid_to >= CURRENT_DATE`,
        [session.user_id, effectiveTenantId]
      );
      auditorBranchIds = audRes.rows.map((r) => r.branch_id);
    }

    req.auth = {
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
        tenantId: session.user_tenant_id || null,
        isSuperAdmin: Boolean(session.is_super_admin),
      },
      roles,
      activeRole: activeRoleAssignment.role,
      activeAssignment: activeRoleAssignment,
      auditorBranchIds,
      ipAddress: req.ip,
      userAgent: req.headers['user-agent'] || '',
    };

    next();
  } catch (err) {
    next(err);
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
        'Active tenant context required (select a tenant or provide X-Tenant-Id)',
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
    const active = req.auth.activeRole;
    if (allowedRoles.includes(active)) {
      return next();
    }
    // SUPER_ADMIN managing an explicit tenant via X-Tenant-Id can exercise tenant admin/operational views
    if (active === 'SUPER_ADMIN' && req.auth.isSuperAdmin && !allowedRoles.includes('SUPER_ADMIN')) {
      if (!req.auth.tenantId) {
        return next(
          new AppError(
            400,
            'Select a tenant (X-Tenant-Id) to perform tenant-level operations as Super Admin',
            'TENANT_CONTEXT_REQUIRED'
          )
        );
      }
      return next();
    }
    return next(
      new AppError(
        403,
        `Role ${active} is not authorized for this action (requires ${allowedRoles.join(', ')})`,
        'FORBIDDEN'
      )
    );
  };
}

/**
 * Checks whether the current user (in their active role) has data scope access to a branch.
 */
export async function assertBranchInScope(auth, branchId, client = null) {
  const exec = client ? client.query.bind(client) : query;
  const active = auth.activeRole;

  if (!auth.tenantId) {
    throw new AppError(400, 'Active tenant context required', 'TENANT_CONTEXT_REQUIRED');
  }

  const branchRes = await exec('SELECT id, region_id, tenant_id FROM branches WHERE id = $1', [branchId]);
  const branch = branchRes.rows[0];
  if (!branch) {
    throw new AppError(404, 'Branch not found', 'NOT_FOUND');
  }
  if (branch.tenant_id !== auth.tenantId) {
    throw new AppError(
      403,
      'Access denied: branch belongs to a different tenant',
      'CROSS_TENANT_FORBIDDEN'
    );
  }

  if (['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(active)) {
    return true;
  }

  const matchingAssignments = auth.roles.filter((r) => r.role === active);
  for (const a of matchingAssignments) {
    if (a.scope_type === 'BANK') return true;
    if (a.scope_type === 'REGION' && a.scope_region_id === branch.region_id) return true;
    if (a.scope_type === 'BRANCH' && a.scope_branch_id === branch.id) return true;
  }

  if (active === 'AUDITOR' && auth.auditorBranchIds.includes(branch.id)) {
    return true;
  }

  throw new AppError(
    403,
    'Access denied: branch is outside your authorized scope',
    'OUT_OF_SCOPE'
  );
}

/**
 * Builds parameterized SQL WHERE condition restricting branch alias `b` to user's tenant & role scope.
 */
export function buildBranchScopeClause(auth, branchAlias = 'b', params = []) {
  if (!auth.tenantId) {
    return { clause: '1=0', params };
  }

  params.push(auth.tenantId);
  const tenantClause = `${branchAlias}.tenant_id = $${params.length}::uuid`;

  const active = auth.activeRole;
  const matching = auth.roles.filter((r) => r.role === active);

  if (
    ['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(active) ||
    matching.some((m) => m.scope_type === 'BANK')
  ) {
    return { clause: tenantClause, params };
  }

  if (active === 'AUDITOR') {
    if (auth.auditorBranchIds.length === 0) {
      return { clause: '1=0', params };
    }
    params.push(auth.auditorBranchIds);
    return { clause: `(${tenantClause} AND ${branchAlias}.id = ANY($${params.length}::uuid[]))`, params };
  }

  const branchIds = matching
    .filter((m) => m.scope_type === 'BRANCH' && m.scope_branch_id)
    .map((m) => m.scope_branch_id);
  const regionIds = matching
    .filter((m) => m.scope_type === 'REGION' && m.scope_region_id)
    .map((m) => m.scope_region_id);

  const orParts = [];
  if (branchIds.length > 0) {
    params.push(branchIds);
    orParts.push(`${branchAlias}.id = ANY($${params.length}::uuid[])`);
  }
  if (regionIds.length > 0) {
    params.push(regionIds);
    orParts.push(`${branchAlias}.region_id = ANY($${params.length}::uuid[])`);
  }

  if (orParts.length === 0) {
    return { clause: '1=0', params };
  }
  return { clause: `(${tenantClause} AND (${orParts.join(' OR ')}))`, params };
}
