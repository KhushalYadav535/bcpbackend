import pg from 'pg';
import { env } from '../config/env.js';

const { Pool } = pg;

// Runtime pool connects as restricted least-privilege role `bcp_app`
export const pool = new Pool({
  connectionString: env.databaseUrl,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

// Admin/migration pool used exclusively by DDL migrate.js and seed.js
export const migrationPool = new Pool({
  connectionString: env.migrationDatabaseUrl,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

pool.on('error', (err) => {
  console.error('[pg-pool] Unexpected client error:', err);
});

export async function query(text, params = []) {
  return pool.query(text, params);
}

/**
 * Executes a callback inside a single PostgreSQL transaction using the runtime `bcp_app` pool.
 */
export async function withTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
