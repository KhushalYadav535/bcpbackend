import jwt from 'jsonwebtoken';
import { query } from '../db/pool.js';
import { env } from '../config/env.js';
import { AppError } from '../utils/errors.js';

export const MFA_REQUIRED_ROLES = new Set([
  'RO_CHECKER',
  'HO_SUPERVISOR',
  'HO_APPROVER',
  'HO_VIEWER',
  'AUDITOR',
  'SYSTEM_ADMIN',
]);

export const ALL_ROLES = [
  'BRANCH_USER',
  'RO_CHECKER',
  'HO_SUPERVISOR',
  'HO_APPROVER',
  'HO_VIEWER',
  'AUDITOR',
  'SYSTEM_ADMIN',
];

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
              d.is_trusted AS device_trusted, d.is_revoked AS device_revoked
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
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

    // Load auditor assigned branches if AUDITOR
    let auditorBranchIds = [];
    if (roles.some((r) => r.role === 'AUDITOR')) {
      const audRes = await query(
        `SELECT branch_id FROM auditor_assignments
         WHERE auditor_user_id = $1
           AND is_active = true
           AND valid_from <= CURRENT_DATE
           AND valid_to >= CURRENT_DATE`,
        [session.user_id]
      );
      auditorBranchIds = audRes.rows.map((r) => r.branch_id);
    }

    req.auth = {
      sessionId: session.id,
      tokenJti: session.token_jti,
      deviceId: session.device_id,
      mfaVerified: session.mfa_verified,
      user: {
        id: session.user_id,
        employeeCode: session.employee_code,
        fullName: session.full_name,
        fullNameHi: session.full_name_hi,
        email: session.email,
        phone: session.phone,
        preferredLanguage: session.preferred_language,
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

export function requireRoles(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.auth) {
      return next(new AppError(401, 'Unauthorized', 'UNAUTHORIZED'));
    }
    const active = req.auth.activeRole;
    if (!allowedRoles.includes(active)) {
      return next(
        new AppError(
          403,
          `Role ${active} is not authorized for this action (requires ${allowedRoles.join(', ')})`,
          'FORBIDDEN'
        )
      );
    }
    return next();
  };
}

/**
 * Checks whether the current user (in their active role) has data scope access to a branch.
 */
export async function assertBranchInScope(auth, branchId, client = null) {
  const exec = client ? client.query.bind(client) : query;
  const active = auth.activeRole;

  if (['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(active)) {
    return true;
  }

  const branchRes = await exec('SELECT id, region_id FROM branches WHERE id = $1', [branchId]);
  const branch = branchRes.rows[0];
  if (!branch) {
    throw new AppError(404, 'Branch not found', 'NOT_FOUND');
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
 * Builds parameterized SQL WHERE condition restricting branch alias `b` to user's scope.
 */
export function buildBranchScopeClause(auth, branchAlias = 'b', params = []) {
  const active = auth.activeRole;
  const matching = auth.roles.filter((r) => r.role === active);

  if (
    ['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(active) ||
    matching.some((m) => m.scope_type === 'BANK')
  ) {
    return { clause: '1=1', params };
  }

  if (active === 'AUDITOR') {
    if (auth.auditorBranchIds.length === 0) {
      return { clause: '1=0', params };
    }
    params.push(auth.auditorBranchIds);
    return { clause: `${branchAlias}.id = ANY($${params.length}::uuid[])`, params };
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
  return { clause: `(${orParts.join(' OR ')})`, params };
}
