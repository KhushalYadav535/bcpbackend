import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { pool, migrationPool } from '../src/db/pool.js';

const app = createApp();

async function tokenFor(email, activeRole) {
  const res = await request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier: email,
    skipMfaForDemo: true,
    deviceFingerprint: 'web-portal-trusted-device',
  });
  return { token: res.body.token, role: activeRole || res.body.activeRole };
}

test('Role x Endpoint Authorization Matrix across all 7 roles + scope boundaries', async () => {
  const sessions = {
    BRANCH_USER: await tokenFor('aarav.mehta@demobank.in', 'BRANCH_USER'),
    RO_CHECKER: await tokenFor('sunita.kulkarni@demobank.in', 'RO_CHECKER'),
    HO_SUPERVISOR: await tokenFor('ananya.deshmukh@demobank.in', 'HO_SUPERVISOR'),
    HO_APPROVER: await tokenFor('rajiv.kapoor@demobank.in', 'HO_APPROVER'),
    HO_VIEWER: await tokenFor('meenakshi.iyer@demobank.in', 'HO_VIEWER'),
    AUDITOR: await tokenFor('karthik.auditor@demobank.in', 'AUDITOR'),
    SYSTEM_ADMIN: await tokenFor('neha.admin@demobank.in', 'SYSTEM_ADMIN'),
  };

  // 1. RO Queue access
  for (const [role, s] of Object.entries(sessions)) {
    const res = await request(app)
      .get('/api/review/ro-queue')
      .set('Authorization', `Bearer ${s.token}`)
      .set('X-Active-Role', s.role);
    const expectedOk = ['RO_CHECKER', 'HO_SUPERVISOR', 'SYSTEM_ADMIN'].includes(role);
    assert.equal(res.status, expectedOk ? 200 : 403, `RO queue check failed for ${role}`);
  }

  // 2. Audit logs access
  for (const [role, s] of Object.entries(sessions)) {
    const res = await request(app)
      .get('/api/admin/audit/logs')
      .set('Authorization', `Bearer ${s.token}`)
      .set('X-Active-Role', s.role);
    const expectedOk = ['HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER', 'SYSTEM_ADMIN'].includes(role);
    assert.equal(res.status, expectedOk ? 200 : 403, `Audit logs check failed for ${role}`);
  }

  // 3. Users Admin listing (Branch, RO, Auditor forbidden)
  for (const [role, s] of Object.entries(sessions)) {
    const res = await request(app)
      .get('/api/admin/users')
      .set('Authorization', `Bearer ${s.token}`)
      .set('X-Active-Role', s.role);
    const expectedOk = ['SYSTEM_ADMIN', 'HO_SUPERVISOR', 'HO_APPROVER', 'HO_VIEWER'].includes(role);
    assert.equal(res.status, expectedOk ? 200 : 403, `Users list check failed for ${role}`);
  }

  // 4. Out-of-scope branch access blocked with 404 (PD-02 anti-enumeration)
  const br3 = (
    await migrationPool.query(
      "SELECT id FROM branches WHERE tenant_id = '00000000-0000-4000-8000-000000000001' AND region_id <> (SELECT scope_region_id FROM seats WHERE seat_code = 'RO-BHOPAL-RO-CHECKER' LIMIT 1) LIMIT 1"
    )
  ).rows[0];
  const outScopeScore = await request(app)
    .get(`/api/scoring/branches/${br3.id}`)
    .set('Authorization', `Bearer ${sessions.BRANCH_USER.token}`);
  assert.equal(outScopeScore.status, 404);
  assert.equal(outScopeScore.body.code, 'NOT_FOUND');

  // 5. Out-of-scope region access blocked with 404 for RO_CHECKER
  const outScopeRo = await request(app)
    .get(`/api/scoring/branches/${br3.id}`)
    .set('Authorization', `Bearer ${sessions.RO_CHECKER.token}`);
  assert.equal(outScopeRo.status, 404);

  // 6. Out-of-scope auditor branch blocked with 404
  const outScopeAud = await request(app)
    .get(`/api/auditor/branches/${br3.id}/offline-pack`)
    .set('Authorization', `Bearer ${sessions.AUDITOR.token}`);
  assert.equal(outScopeAud.status, 404);
});

test('Disabling a user immediately revokes active JWT sessions', async () => {
  const adm = await tokenFor('neha.admin@demobank.in', 'SYSTEM_ADMIN');
  const br2 = await tokenFor('priya.nair@demobank.in', 'BRANCH_USER');
  const br2User = (await migrationPool.query("SELECT id FROM users WHERE email = 'priya.nair@demobank.in'"))
    .rows[0];

  // Disable user
  const disRes = await request(app)
    .patch(`/api/admin/users/${br2User.id}/status`)
    .set('Authorization', `Bearer ${adm.token}`)
    .send({ isActive: false });
  assert.equal(disRes.status, 200);
  assert.ok(disRes.body.revokedSessions >= 1);

  // Previous JWT must immediately fail with 401
  const blocked = await request(app)
    .get('/api/auth/me')
    .set('Authorization', `Bearer ${br2.token}`);
  assert.equal(blocked.status, 401);

  // Re-enable user so demo seed remains clean
  await request(app)
    .patch(`/api/admin/users/${br2User.id}/status`)
    .set('Authorization', `Bearer ${adm.token}`)
    .send({ isActive: true });
});

test.after(async () => {
  await pool.end();
  await migrationPool.end();
});
