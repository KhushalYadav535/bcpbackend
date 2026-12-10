import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { pool, migrationPool } from '../src/db/pool.js';

const app = createApp();

async function loginAs(identifier, activeRole = null) {
  const res = await request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier,
    skipMfaForDemo: true,
    deviceFingerprint: 'web-portal-trusted-device',
    deviceName: 'Test Browser',
    platform: 'WEB',
  });
  assert.equal(res.status, 200, `Expected 200 login for ${identifier}, got ${res.status}: ${JSON.stringify(res.body)}`);
  return {
    token: res.body.token,
    role: activeRole || res.body.activeRole,
    user: res.body.user,
    activeTenant: res.body.activeTenant,
  };
}

test('Super Admin RBAC: all tenant roles get 403 on /api/super-admin/*', async () => {
  const tenantAdmins = await Promise.all([
    loginAs('aarav.mehta@demobank.in', 'BRANCH_USER'),
    loginAs('sunita.kulkarni@demobank.in', 'RO_CHECKER'),
    loginAs('ananya.deshmukh@demobank.in', 'HO_SUPERVISOR'),
    loginAs('rajiv.kapoor@demobank.in', 'HO_APPROVER'),
    loginAs('meenakshi.iyer@demobank.in', 'HO_VIEWER'),
    loginAs('karthik.auditor@demobank.in', 'AUDITOR'),
    loginAs('neha.admin@demobank.in', 'SYSTEM_ADMIN'),
  ]);

  for (const s of tenantAdmins) {
    const rList = await request(app)
      .get('/api/super-admin/tenants')
      .set('Authorization', `Bearer ${s.token}`)
      .set('X-Active-Role', s.role);
    assert.equal(rList.status, 403, `Expected 403 on GET tenants for ${s.role}`);

    const rCreate = await request(app)
      .post('/api/super-admin/tenants')
      .set('Authorization', `Bearer ${s.token}`)
      .set('X-Active-Role', s.role)
      .send({ code: 'UNAUTHORIZED', name: 'Blocked Bank' });
    assert.equal(rCreate.status, 403, `Expected 403 on POST tenants for ${s.role}`);
  }
});

test('Super Admin lifecycle: newly created tenant has ZERO data + strict cross-tenant isolation + suspend & delete-empty', async () => {
  const sa = await loginAs('super.admin@bcp-platform.in', 'SUPER_ADMIN');
  assert.equal(sa.user.isSuperAdmin, true);
  assert.equal(sa.activeTenant, null);

  // Super Admin must select a tenant context before hitting tenant-scoped routes
  const noCtxRes = await request(app)
    .get('/api/admin/branches')
    .set('Authorization', `Bearer ${sa.token}`)
    .set('X-Active-Role', 'SUPER_ADMIN');
  assert.equal(noCtxRes.status, 400);
  assert.equal(noCtxRes.body.code, 'TENANT_CONTEXT_REQUIRED');

  // 1. Create Tenant B (brand-new empty bank)
  const suffix = Date.now().toString().slice(-5);
  const tenantCode = `EMPTYB${suffix}`;
  const createRes = await request(app)
    .post('/api/super-admin/tenants')
    .set('Authorization', `Bearer ${sa.token}`)
    .send({
      code: tenantCode,
      name: `Empty Bank ${suffix}`,
      nameHi: `खाली बैंक ${suffix}`,
      contactEmail: `admin@emptyb${suffix}.in`,
      notes: 'Clean empty tenant test',
    });
  assert.equal(createRes.status, 201);
  const tenantB = createRes.body.tenant;
  assert.equal(tenantB.code, tenantCode);
  assert.equal(tenantB.regions_count, 0);
  assert.equal(tenantB.branches_count, 0);
  assert.equal(tenantB.users_count, 0);
  assert.equal(tenantB.parameters_count, 0);
  assert.equal(tenantB.records_count, 0);
  assert.equal(tenantB.settings_count, 0);
  assert.equal(tenantB.audit_logs_count, 0);

  // 2. Verify every workspace view inside Tenant B starts with literally 0 items
  const headersB = {
    Authorization: `Bearer ${sa.token}`,
    'X-Active-Role': 'SUPER_ADMIN',
    'X-Tenant-Id': tenantB.id,
  };

  const [regRes, brRes, usrRes, prmRes, crRes, scRes, stRes, audRes, verRes] = await Promise.all([
    request(app).get('/api/admin/regions').set(headersB),
    request(app).get('/api/admin/branches').set(headersB),
    request(app).get('/api/admin/users').set(headersB),
    request(app).get('/api/parameters').set(headersB),
    request(app).get('/api/registers').set(headersB),
    request(app).get('/api/scoring/dashboard').set(headersB),
    request(app).get('/api/admin/settings').set(headersB),
    request(app).get('/api/admin/audit/logs').set(headersB),
    request(app).get('/api/admin/audit/verify').set(headersB),
  ]);

  assert.equal(regRes.status, 200);
  assert.equal(regRes.body.regions.length, 0);
  assert.equal(brRes.body.branches.length, 0);
  assert.equal(usrRes.body.users.length, 0);
  assert.equal(prmRes.body.parameters.length, 0);
  assert.equal(crRes.body.records.length, 0);
  assert.equal(crRes.body.summary.total, 0);
  assert.equal(scRes.body.branchCount, 0);
  assert.equal(scRes.body.bankScore, 0);
  assert.equal(stRes.body.active, null);
  assert.equal(stRes.body.versions.length, 0);
  assert.equal(audRes.body.logs.length, 0);
  assert.equal(verRes.body.valid, true);
  assert.equal(verRes.body.totalEntries, 0);

  // 3. Test deleting a truly empty tenant (create temporary EMPTY3 and delete it cleanly)
  const tempRes = await request(app)
    .post('/api/super-admin/tenants')
    .set('Authorization', `Bearer ${sa.token}`)
    .send({ code: `DEL${suffix}`, name: 'Delete Me Empty' });
  assert.equal(tempRes.status, 201);
  const delRes = await request(app)
    .delete(`/api/super-admin/tenants/${tempRes.body.tenant.id}`)
    .set('Authorization', `Bearer ${sa.token}`);
  assert.equal(delRes.status, 200);
  assert.equal(delRes.body.deleted, true);

  // 4. Create Region + Branch (even reusing DEMOBANK's 'RO-WEST' & 'BR001' codes!) inside Tenant B
  const newRegRes = await request(app)
    .post('/api/admin/regions')
    .set(headersB)
    .send({ code: 'RO-WEST', name: 'Tenant B West Region' });
  assert.equal(newRegRes.status, 201);

  const newBrRes = await request(app)
    .post('/api/admin/branches')
    .set(headersB)
    .send({
      code: 'BR001',
      name: 'Tenant B First Branch',
      regionId: newRegRes.body.region.id,
      latitude: 19.076,
      longitude: 72.8777,
    });
  assert.equal(newBrRes.status, 201);
  // Zero active parameters exist in Tenant B, so 0 compliance records auto-created!
  assert.equal(newBrRes.body.sync.createdCount, 0);

  // Non-empty tenant cannot be deleted
  const nonEmptyDel = await request(app)
    .delete(`/api/super-admin/tenants/${tenantB.id}`)
    .set('Authorization', `Bearer ${sa.token}`);
  assert.equal(nonEmptyDel.status, 409);
  assert.equal(nonEmptyDel.body.code, 'TENANT_NOT_EMPTY');

  // 5. Cross-tenant header spoofing & data isolation checks from DEMOBANK users
  const demoAdmin = await loginAs('neha.admin@demobank.in', 'SYSTEM_ADMIN');
  const spoofHeaderRes = await request(app)
    .get('/api/admin/branches')
    .set('Authorization', `Bearer ${demoAdmin.token}`)
    .set('X-Tenant-Id', tenantB.id);
  assert.equal(spoofHeaderRes.status, 403);
  assert.equal(spoofHeaderRes.body.code, 'CROSS_TENANT_FORBIDDEN');

  const crossBranchScore = await request(app)
    .get(`/api/scoring/branches/${newBrRes.body.branch.id}`)
    .set('Authorization', `Bearer ${demoAdmin.token}`);
  assert.equal(crossBranchScore.status, 403);
  assert.equal(crossBranchScore.body.code, 'CROSS_TENANT_FORBIDDEN');

  // 6. Provision a SYSTEM_ADMIN user inside Tenant B, verify login & suspend-revokes-sessions
  const provEmail = `sysadmin.${suffix}@emptyb.in`;
  const provRes = await request(app)
    .post(`/api/super-admin/tenants/${tenantB.id}/admins`)
    .set('Authorization', `Bearer ${sa.token}`)
    .send({
      employeeCode: `EMP-ADM-${suffix}`,
      fullName: 'Tenant B Admin',
      email: provEmail,
      role: 'SYSTEM_ADMIN',
    });
  assert.equal(provRes.status, 201);

  // Bind web device for login test, or trust test device via DB cleanly
  await pool.query(
    `INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted, verified_at)
     VALUES ($1, 'web-portal-trusted-device', 'Test Browser', 'WEB', true, NOW())
     ON CONFLICT (user_id, device_fingerprint) DO NOTHING`,
    [provRes.body.user.id]
  );

  const tenantBAdmin = await loginAs(provEmail, 'SYSTEM_ADMIN');
  assert.equal(tenantBAdmin.activeTenant.id, tenantB.id);

  // Tenant B Admin sees ONLY Tenant B's 1 branch and 1 user (never DEMOBANK's 6 branches / 10 users)
  const bUsers = await request(app)
    .get('/api/admin/users')
    .set('Authorization', `Bearer ${tenantBAdmin.token}`);
  assert.equal(bUsers.status, 200);
  assert.equal(bUsers.body.users.length, 1);
  assert.equal(bUsers.body.users[0].email, provEmail);

  // Suspend Tenant B -> Tenant B Admin JWT must immediately fail with 401
  const suspRes = await request(app)
    .patch(`/api/super-admin/tenants/${tenantB.id}/status`)
    .set('Authorization', `Bearer ${sa.token}`)
    .send({ status: 'SUSPENDED' });
  assert.equal(suspRes.status, 200);
  assert.ok(suspRes.body.revokedSessions >= 1);

  const revokedMe = await request(app)
    .get('/api/auth/me')
    .set('Authorization', `Bearer ${tenantBAdmin.token}`);
  assert.equal(revokedMe.status, 401);

  // Suspended user login blocked with 403 TENANT_SUSPENDED
  const blockedLogin = await request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier: provEmail,
    skipMfaForDemo: true,
    deviceFingerprint: 'web-portal-trusted-device',
  });
  assert.equal(blockedLogin.status, 403);
  assert.equal(blockedLogin.body.code, 'TENANT_SUSPENDED');

  // Verify independent audit hash chains: Platform, Tenant A (DEMOBANK), and Tenant B all intact!
  const [platVerify, tenantAVerify, tenantBVerify] = await Promise.all([
    request(app).get('/api/super-admin/audit/verify').set('Authorization', `Bearer ${sa.token}`),
    request(app).get('/api/admin/audit/verify').set('Authorization', `Bearer ${demoAdmin.token}`),
    request(app).get('/api/admin/audit/verify').set(headersB),
  ]);
  assert.equal(platVerify.body.valid, true);
  assert.equal(tenantAVerify.body.valid, true);
  assert.equal(tenantBVerify.body.valid, true);
});

test.after(async () => {
  await pool.end();
  await migrationPool.end();
});
