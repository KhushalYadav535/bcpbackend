import { AsyncLocalStorage } from 'async_hooks';
import pg from 'pg';
import { env } from '../config/env.js';

const { Pool } = pg;

// Runtime pool connects as restricted least-privilege role `bcp_app`
export const pool = new Pool({
  connectionString: env.databaseUrl,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 30000,
});

// Admin/migration pool used exclusively by DDL migrate.js and seed.js
export const migrationPool = new Pool({
  connectionString: env.migrationDatabaseUrl,
  max: 3,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 30000,
});

pool.on('error', (err) => {
  console.error('[pg-pool] Unexpected client error:', err);
});

const dbScopeStorage = new AsyncLocalStorage();

export function runWithDbScope(scope, fn) {
  return dbScopeStorage.run(scope || null, fn);
}

export function getDbScope() {
  return dbScopeStorage.getStore() || null;
}

export function buildDbScopeFromAuth(auth) {
  if (!auth) return null;
  const isPlatformAdmin = auth.activeRole === 'SUPER_ADMIN' && auth.isSuperAdmin === true;
  if (isPlatformAdmin) {
    return {
      tenantId: '',
      scopeType: 'PLATFORM',
      regionId: '',
      branchIds: '',
      isPlatformAdmin: 'true',
    };
  }
  let scopeType = 'BRANCH';
  if (['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(auth.activeRole)) {
    scopeType = 'BANK';
  } else if (auth.activeRole === 'RO_CHECKER') {
    scopeType = 'REGION';
  } else if (auth.activeRole === 'AUDITOR') {
    scopeType = 'BRANCH';
  }
  return {
    tenantId: auth.tenantId || '',
    scopeType,
    regionId: auth.regionId || '',
    branchIds: Array.isArray(auth.allowedBranchIds) ? auth.allowedBranchIds.join(',') : '',
    isPlatformAdmin: 'false',
  };
}

async function applyScopeOnClient(client, scope) {
  if (!scope) return;
  await client.query(
    'SELECT bcp.set_request_scope($1, $2, $3, $4, $5)',
    [
      scope.tenantId || '',
      scope.scopeType || '',
      scope.regionId || '',
      scope.branchIds || '',
      scope.isPlatformAdmin || 'false',
    ]
  );
}

export async function query(text, params = []) {
  const scope = getDbScope();
  if (!scope) {
    return pool.query(text, params);
  }
  const client = await pool.connect();
  try {
    const [rBegin, rScope, rMain] = await Promise.allSettled([
      client.query('BEGIN'),
      applyScopeOnClient(client, scope),
      client.query(text, params),
    ]);
    if (rBegin.status === 'rejected') throw rBegin.reason;
    if (rScope.status === 'rejected') throw rScope.reason;
    if (rMain.status === 'rejected') throw rMain.reason;
    await client.query('COMMIT');
    return rMain.value;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors
    }
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Executes a callback inside a single PostgreSQL transaction using the runtime `bcp_app` pool.
 */
export async function withTransaction(fn) {
  const scope = getDbScope();
  const client = await pool.connect();
  try {
    if (scope) {
      const [rBegin, rScope] = await Promise.allSettled([
        client.query('BEGIN'),
        applyScopeOnClient(client, scope),
      ]);
      if (rBegin.status === 'rejected') throw rBegin.reason;
      if (rScope.status === 'rejected') throw rScope.reason;
    } else {
      await client.query('BEGIN');
    }
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors
    }
    throw err;
  } finally {
    client.release();
  }
}
