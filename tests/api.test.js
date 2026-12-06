import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import sharp from 'sharp';
import { createApp } from '../src/app.js';
import { pool, migrationPool } from '../src/db/pool.js';
import { resetRateLimitsForTest } from '../src/middleware/rateLimit.js';

const app = createApp();

async function demoLogin(identifier, deviceFingerprint = 'web-portal-trusted-device') {
  return request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier,
    skipMfaForDemo: true,
    deviceFingerprint,
    deviceName: 'Test Runner',
    platform: 'WEB',
  });
}

test('Health check responds ok', async () => {
  const res = await request(app).get('/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.body.status, 'ok');
});

test('Auth: new device requires OTP binding & audit hash-chain verify passes', async () => {
  const devRes = await demoLogin('aarav.mehta@demobank.in', 'brand-new-device-fp-999');
  assert.equal(devRes.status, 200);
  assert.equal(devRes.body.status, 'DEVICE_BIND_REQUIRED');
  assert.ok(devRes.body.devOtpHint);

  const loginRes = await demoLogin('neha.admin@demobank.in');
  assert.equal(loginRes.status, 200);
  const adminToken = loginRes.body.token;

  const verifyRes = await request(app)
    .get('/api/admin/audit/verify')
    .set('Authorization', `Bearer ${adminToken}`);
  assert.equal(verifyRes.status, 200);
  assert.equal(verifyRes.body.valid, true);
});

test('API Conventions: RFC 9457 Problem Details, Cursor Pagination, ETag/If-Match 409 RECORD_CHANGED & Idempotency-Key', async () => {
  const br1 = await demoLogin('aarav.mehta@demobank.in');
  const token = br1.body.token;

  // 1. Cursor Pagination
  const page1 = await request(app)
    .get('/api/registers?limit=2')
    .set('Authorization', `Bearer ${token}`);
  assert.equal(page1.status, 200);
  assert.equal(page1.body.records.length, 2);
  assert.equal(page1.body.pageInfo.hasMore, true);
  assert.ok(page1.body.pageInfo.nextCursor);

  const page2 = await request(app)
    .get(`/api/registers?limit=2&cursor=${encodeURIComponent(page1.body.pageInfo.nextCursor)}`)
    .set('Authorization', `Bearer ${token}`);
  assert.equal(page2.status, 200);
  assert.notEqual(page2.body.records[0].id, page1.body.records[0].id);

  // 2. ETag header + If-Match stale version returns RFC 9457 409 RECORD_CHANGED
  const recId = page1.body.records[0].id;
  const detailRes = await request(app)
    .get(`/api/registers/${recId}`)
    .set('Authorization', `Bearer ${token}`);
  assert.ok(detailRes.headers.etag);

  const conflictRes = await request(app)
    .post(`/api/registers/${recId}/submit`)
    .set('Authorization', `Bearer ${token}`)
    .set('If-Match', '"999999"')
    .send({
      responseType: 'NOT_APPLICABLE',
      naReason: 'Testing optimistic concurrency conflict',
    });
  assert.equal(conflictRes.status, 409);
  assert.ok(conflictRes.headers['content-type'].includes('application/problem+json'));
  assert.equal(conflictRes.body.code, 'RECORD_CHANGED');
  assert.ok(conflictRes.body.details.currentRecord);

  // 3. Idempotency-Key replay & mismatch (422)
  const idemKey = crypto.randomUUID();
  const val1 = await request(app)
    .post(`/api/registers/${recId}/validate`)
    .set('Authorization', `Bearer ${token}`)
    .set('Idempotency-Key', idemKey)
    .send({ responseType: 'NOT_APPLICABLE', naReason: 'Valid reason length' });
  assert.equal(val1.status, 200);

  const valReplay = await request(app)
    .post(`/api/registers/${recId}/validate`)
    .set('Authorization', `Bearer ${token}`)
    .set('Idempotency-Key', idemKey)
    .send({ responseType: 'NOT_APPLICABLE', naReason: 'Valid reason length' });
  assert.equal(valReplay.status, 200);
  assert.equal(valReplay.headers['x-idempotent-replay'], 'true');

  const valMismatch = await request(app)
    .post(`/api/registers/${recId}/validate`)
    .set('Authorization', `Bearer ${token}`)
    .set('Idempotency-Key', idemKey)
    .send({ responseType: 'COMPLIANT', fieldResponses: {} });
  assert.equal(valMismatch.status, 422);
  assert.equal(valMismatch.body.code, 'IDEMPOTENCY_KEY_MISMATCH');
});

test('Resumable chunked evidence upload runs SHA-256, dHash, geofence & Quarantine->Verified WORM promotion', async () => {
  const br1 = await demoLogin('aarav.mehta@demobank.in');
  const token = br1.body.token;
  const regRes = await request(app)
    .get('/api/registers')
    .set('Authorization', `Bearer ${token}`);
  const br1Id = regRes.body.records[0].branch_id;
  const lat = regRes.body.records[0].branch_latitude;
  const lng = regRes.body.records[0].branch_longitude;

  const imgBuf = await sharp({
    create: { width: 800, height: 600, channels: 3, background: { r: 24, g: 90, b: 180 } },
  })
    .jpeg()
    .toBuffer();

  const half = Math.ceil(imgBuf.length / 2);
  const initRes = await request(app)
    .post('/api/evidence/uploads/init')
    .set('Authorization', `Bearer ${token}`)
    .send({
      branchId: br1Id,
      fileName: 'test-resumable.jpg',
      mimeType: 'image/jpeg',
      totalSize: imgBuf.length,
      totalChunks: 2,
      metadata: { latitude: lat, longitude: lng, gpsAccuracyM: 10 },
    });
  assert.equal(initRes.status, 201);
  const uploadId = initRes.body.upload.id;

  await request(app)
    .put(`/api/evidence/uploads/${uploadId}/chunks/0`)
    .set('Authorization', `Bearer ${token}`)
    .set('Content-Type', 'application/octet-stream')
    .send(imgBuf.subarray(0, half));

  await request(app)
    .put(`/api/evidence/uploads/${uploadId}/chunks/1`)
    .set('Authorization', `Bearer ${token}`)
    .set('Content-Type', 'application/octet-stream')
    .send(imgBuf.subarray(half));

  const compRes = await request(app)
    .post(`/api/evidence/uploads/${uploadId}/complete`)
    .set('Authorization', `Bearer ${token}`);
  assert.equal(compRes.status, 201);
  assert.equal(compRes.body.evidence.evidence_status, 'VERIFIED');
  assert.equal(compRes.body.evidence.scan_status, 'CLEAN');
  assert.equal(compRes.body.evidence.storage_tier, 'HOT');
  assert.ok(compRes.body.evidence.object_lock_until);
});

test('Dual-Authorized Exit Export: Admin requests -> Self-approve blocked -> HO Approver approves & downloads', async () => {
  const adm = await demoLogin('neha.admin@demobank.in');
  const appv = await demoLogin('rajiv.kapoor@demobank.in');

  const reqRes = await request(app)
    .post('/api/admin/exit-exports')
    .set('Authorization', `Bearer ${adm.body.token}`)
    .send({ reason: 'Regulatory archival handover test' });
  assert.equal(reqRes.status, 201);
  const eeId = reqRes.body.exitExport.id;

  // Self-approve blocked
  const selfRes = await request(app)
    .post(`/api/admin/exit-exports/${eeId}/approve`)
    .set('Authorization', `Bearer ${adm.body.token}`)
    .send({ decision: 'APPROVE', comment: 'Self' });
  assert.equal(selfRes.status, 403);

  // Second HO Approver approves
  const okRes = await request(app)
    .post(`/api/admin/exit-exports/${eeId}/approve`)
    .set('Authorization', `Bearer ${appv.body.token}`)
    .send({ decision: 'APPROVE', comment: 'Verified dual authorization' });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.body.exitExport.status, 'COMPLETED');
  assert.ok(okRes.body.exitExport.manifest_sha256);

  const dlRes = await request(app).get(
    `/api/admin/exit-exports/download/${okRes.body.exitExport.download_token}`
  );
  assert.equal(dlRes.status, 200);
  const pkg = JSON.parse(dlRes.text);
  assert.ok(pkg.databaseSnapshot.complianceRecords.length > 0);
  assert.ok(pkg.evidenceManifest.length > 0);
  assert.ok(pkg.auditTrail.entries.length > 0);
});

test('Rate limiter enforces 30 req/min on /api/evidence/* uploads', async () => {
  resetRateLimitsForTest();
  let hit429 = false;
  for (let i = 0; i < 32; i += 1) {
    const r = await request(app).get('/api/evidence/00000000-0000-0000-0000-000000000000');
    if (r.status === 429) {
      hit429 = true;
      assert.equal(r.body.code, 'RATE_LIMIT_EXCEEDED');
      break;
    }
  }
  assert.equal(hit429, true);
  resetRateLimitsForTest();
});

test('Mobile contracts: GET /me appVersionPolicy & incremental GET /api/branches/:id/register?since=', async () => {
  const br1 = await demoLogin('aarav.mehta@demobank.in');
  const token = br1.body.token;

  const outdatedMe = await request(app)
    .get('/api/auth/me')
    .set('Authorization', `Bearer ${token}`)
    .set('X-App-Platform', 'android')
    .set('X-App-Version', '0.5.0');
  assert.equal(outdatedMe.status, 200);
  assert.equal(outdatedMe.body.appVersionPolicy.updateRequired, true);

  const currentMe = await request(app)
    .get('/api/auth/me')
    .set('Authorization', `Bearer ${token}`)
    .set('X-App-Platform', 'android')
    .set('X-App-Version', '1.0.0');
  assert.equal(currentMe.status, 200);
  assert.equal(currentMe.body.appVersionPolicy.updateRequired, false);

  const regAll = await request(app)
    .get('/api/registers')
    .set('Authorization', `Bearer ${token}`);
  assert.equal(regAll.status, 200);
  assert.ok(regAll.body.serverTime);
  const branchId = regAll.body.records[0].branch_id;

  const fullBranch = await request(app)
    .get(`/api/branches/${branchId}/register`)
    .set('Authorization', `Bearer ${token}`);
  assert.equal(fullBranch.status, 200);
  assert.ok(fullBranch.body.records.length > 0);
  assert.ok(Array.isArray(fullBranch.body.records[0].fields_schema));
  assert.ok(fullBranch.body.serverTime);

  const futureSince = new Date(Date.now() + 60_000).toISOString();
  const incBranch = await request(app)
    .get(`/api/branches/${branchId}/register?since=${encodeURIComponent(futureSince)}`)
    .set('Authorization', `Bearer ${token}`);
  assert.equal(incBranch.status, 200);
  assert.equal(incBranch.body.records.length, 0);
});

test.after(async () => {
  await pool.end();
  await migrationPool.end();
});
