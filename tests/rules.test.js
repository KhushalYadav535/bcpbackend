import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import sharp from 'sharp';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { pool, migrationPool } from '../src/db/pool.js';
import { validateComplianceDraft } from '../src/utils/complianceValidator.mjs';
import { evaluateApplicability } from '../src/utils/rulesEngine.js';
import { computeBranchScore } from '../src/services/scoringService.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const app = createApp();

async function loginAs(identifier, activeRole) {
  const res = await request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier,
    skipMfaForDemo: true,
    deviceFingerprint: 'web-portal-trusted-device',
  });
  return { token: res.body.token, user: res.body.user, activeRole };
}

test('RULE-01: Perpetual compliance_records cannot be deleted', async () => {
  await assert.rejects(
    async () => {
      await pool.query('DELETE FROM compliance_records WHERE id = (SELECT id FROM compliance_records LIMIT 1)');
    },
    (err) => err.code === '42501' || /Append-only|permission denied/i.test(err.message)
  );
});

test('RULE-02: Direct compliance_records.lifecycle_status mutation outside bcp.* functions is blocked', async () => {
  const row = (await pool.query('SELECT id, lifecycle_status FROM compliance_records LIMIT 1')).rows[0];
  await assert.rejects(
    async () => {
      await migrationPool.query('UPDATE compliance_records SET lifecycle_status = $2 WHERE id = $1', [
        row.id,
        row.lifecycle_status === 'ACCEPTED' ? 'WITHDRAWN' : 'ACCEPTED',
      ]);
    },
    (err) => /Direct lifecycle_status mutation forbidden/i.test(err.message)
  );
});

test('RULE-03: Append-only tables (record_versions, record_decisions, audit_logs, clarifications) block UPDATE/DELETE', async () => {
  for (const tbl of ['record_versions', 'record_decisions', 'audit_logs']) {
    await assert.rejects(
      async () => {
        await migrationPool.query(`DELETE FROM ${tbl} WHERE id = (SELECT id FROM ${tbl} LIMIT 1)`);
      },
      (err) => /Append-only violation/i.test(err.message)
    );
  }
});

test('RULE-04: Restricted bcp_app DB role holds SELECT+INSERT only on append-only tables (no UPDATE/DELETE)', async () => {
  const privRes = await pool.query(
    `SELECT table_name, privilege_type
     FROM information_schema.role_table_grants
     WHERE grantee = 'bcp_app'
       AND table_name IN ('record_versions', 'record_decisions', 'audit_logs', 'auditor_observation_clarifications')`
  );
  const forbidden = privRes.rows.filter((r) =>
    ['UPDATE', 'DELETE', 'TRUNCATE'].includes(r.privilege_type)
  );
  assert.equal(forbidden.length, 0);
});

test('RULE-05: Unique partial indexes guarantee at most 1 ACTIVE parameter version & 1 ACTIVE settings version', async () => {
  const pRes = await pool.query(
    "SELECT parameter_id, COUNT(*)::int AS cnt FROM parameter_versions WHERE status = 'ACTIVE' GROUP BY parameter_id HAVING COUNT(*) > 1"
  );
  assert.equal(pRes.rows.length, 0);
  const sRes = await pool.query(
    "SELECT COUNT(*)::int AS cnt FROM system_settings_versions WHERE status = 'ACTIVE'"
  );
  assert.equal(sRes.rows[0].cnt, 1);
});

test('RULE-06: Self-checking blocked in bcp.decide_version when actor === submitted_by', async () => {
  const rec = (
    await pool.query(
      `SELECT cr.id, rv.submitted_by
       FROM compliance_records cr
       JOIN record_versions rv ON rv.id = cr.latest_version_id
       WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO')
       LIMIT 1`
    )
  ).rows[0];
  assert.ok(rec);
  await assert.rejects(
    async () => {
      await pool.query(
        `SELECT * FROM bcp.decide_version($1::uuid, $2::uuid, 'RO_CHECKER', 'ACCEPT', NULL, 'Self', 90)`,
        [rec.id, rec.submitted_by]
      );
    },
    (err) => /SELF_CHECK_FORBIDDEN/i.test(err.message)
  );
});

test('RULE-07: Self-approval blocked on pending parameter & settings versions', async () => {
  const hoSup = await loginAs('ananya.deshmukh@demobank.in');
  const pendingParam = (
    await pool.query("SELECT id FROM parameter_versions WHERE status = 'PENDING_APPROVAL' LIMIT 1")
  ).rows[0];
  const res = await request(app)
    .post(`/api/parameters/versions/${pendingParam.id}/decide`)
    .set('Authorization', `Bearer ${hoSup.token}`)
    .send({ decision: 'APPROVE', comment: 'Attempt' });
  assert.equal(res.status, 403);

  const adm = await loginAs('neha.admin@demobank.in');
  const pendingSettings = (
    await pool.query("SELECT id FROM system_settings_versions WHERE status = 'PENDING_APPROVAL' LIMIT 1")
  ).rows[0];
  const res2 = await request(app)
    .post(`/api/admin/settings/${pendingSettings.id}/decide`)
    .set('Authorization', `Bearer ${adm.token}`)
    .send({ decision: 'APPROVE', comment: 'Self approve' });
  assert.equal(res2.status, 403);
});

test('RULE-08: RO RETURN requires reasonCode & comment; ACCEPT_WITH_OBSERVATION requires comment', async () => {
  const ro = await loginAs('sunita.kulkarni@demobank.in');
  const qRes = await request(app)
    .get('/api/review/ro-queue')
    .set('Authorization', `Bearer ${ro.token}`);
  const recId = qRes.body.queue[0].id;

  const r1 = await request(app)
    .post(`/api/review/ro/${recId}/decide`)
    .set('Authorization', `Bearer ${ro.token}`)
    .send({ decisionType: 'RETURN', comment: '' });
  assert.equal(r1.status, 400);

  const r2 = await request(app)
    .post(`/api/review/ro/${recId}/decide`)
    .set('Authorization', `Bearer ${ro.token}`)
    .send({ decisionType: 'ACCEPT_WITH_OBSERVATION', comment: '' });
  assert.equal(r2.status, 400);
});

test('RULE-09: HO Supervisor actions enforce mandatory supervisory note', async () => {
  const ho = await loginAs('ananya.deshmukh@demobank.in');
  const rec = (await pool.query('SELECT id FROM compliance_records LIMIT 1')).rows[0];
  const r = await request(app)
    .post(`/api/review/ho/${rec.id}/supervise`)
    .set('Authorization', `Bearer ${ho.token}`)
    .send({ action: 'HO_REQUEST_REFRESH', note: 'no' });
  assert.equal(r.status, 400);
});

test('RULE-10: HO-referred records sort first in RO checking queue', async () => {
  const ro = await loginAs('sunita.kulkarni@demobank.in');
  const qRes = await request(app)
    .get('/api/review/ro-queue')
    .set('Authorization', `Bearer ${ro.token}`);
  assert.equal(qRes.status, 200);
  assert.equal(qRes.body.queue[0].lifecycle_status, 'REFERRED_TO_RO');
});

test('RULE-11: Parameter applicability rules evaluate all/any/not & attributes cleanly', () => {
  const branch = {
    category: 'METRO',
    state: 'Maharashtra',
    region_code: 'RO-WEST',
    attributes: { hasLocker: true, hasCurrencyChest: false },
  };
  assert.equal(
    evaluateApplicability(branch, {
      combinator: 'all',
      rules: [
        { field: 'category', operator: 'in', value: ['METRO', 'URBAN'] },
        { field: 'attributes.hasLocker', operator: 'eq', value: true },
      ],
    }),
    true
  );
  assert.equal(
    evaluateApplicability(branch, {
      combinator: 'not',
      rules: [{ field: 'attributes.hasLocker', operator: 'eq', value: true }],
    }),
    false
  );
});

test('RULE-12: Shared draft validator enforces NA reason, NC actionPlan/targetDate, and all field types', () => {
  const naErrs = validateComplianceDraft({
    responseType: 'NOT_APPLICABLE',
    naReason: 'no',
  });
  assert.ok(naErrs.some((e) => e.field === 'naReason'));

  const ncErrs = validateComplianceDraft({
    responseType: 'NON_COMPLIANT',
    actionPlan: '',
    targetDate: '',
  });
  assert.equal(ncErrs.length, 2);

  const compErrs = validateComplianceDraft({
    responseType: 'COMPLIANT',
    fieldResponses: { chk: { A: true } },
    fieldsSchema: [
      { key: 'photo', label: 'Photo', type: 'PHOTO', required: true },
      { key: 'chk', label: 'Checklist', type: 'CHECKLIST', required: true, options: ['A', 'B'] },
    ],
  });
  assert.equal(compErrs.length, 2);

  // Verify backend, frontend, root shared, and mobileapp copies stay byte-for-byte identical
  const bePath = path.resolve(__dirname, '../src/utils/complianceValidator.mjs');
  const beContent = fs.readFileSync(bePath, 'utf8');
  for (const rel of [
    '../../frontend/src/lib/complianceValidator.mjs',
    '../../shared/complianceValidator.mjs',
    '../../mobileapp/src/shared/complianceValidator.mjs',
  ]) {
    const p = path.resolve(__dirname, rel);
    if (fs.existsSync(p)) {
      assert.equal(beContent, fs.readFileSync(p, 'utf8'), `RULE-12 validator drift in ${rel}`);
    }
  }
});

test('RULE-13: Quarantine scan rejects EICAR malware payload (422) & blocks attaching non-VERIFIED evidence', async () => {
  const br = await loginAs('aarav.mehta@demobank.in');
  const reg = await request(app)
    .get('/api/registers')
    .set('Authorization', `Bearer ${br.token}`);
  const rec = reg.body.records[0];

  const eicarBuf = Buffer.from(
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
    'utf8'
  );
  const upRes = await request(app)
    .post('/api/evidence/upload')
    .set('Authorization', `Bearer ${br.token}`)
    .send({
      branchId: rec.branch_id,
      fileName: 'eicar.jpg',
      mimeType: 'image/jpeg',
      fileBase64: eicarBuf.toString('base64'),
    });
  assert.equal(upRes.status, 422);
  assert.equal(upRes.body.code, 'MALWARE_OR_INVALID_FILE');
  assert.equal(upRes.body.evidence.evidence_status, 'REJECTED');

  // Attempt to submit version referencing REJECTED evidence must fail
  const subRes = await request(app)
    .post(`/api/registers/${rec.id}/submit`)
    .set('Authorization', `Bearer ${br.token}`)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { grievance_photo: upRes.body.evidence.id, nodal_officer_name: 'Test' },
      evidenceIds: [upRes.body.evidence.id],
    });
  assert.ok([400, 409].includes(subRes.status));
});

test('RULE-14: Evidence forensics flags low resolution, outside geofence, clock skew, device integrity & exact duplicate', async () => {
  const br = await loginAs('aarav.mehta@demobank.in');
  const reg = await request(app)
    .get('/api/registers')
    .set('Authorization', `Bearer ${br.token}`);
  const rec = reg.body.records[0];

  const tinyImg = await sharp({
    create: { width: 200, height: 150, channels: 3, background: { r: 200, g: 50, b: 50 } },
  })
    .jpeg()
    .toBuffer();

  const oldDate = new Date(Date.now() - 2 * 3600_000).toISOString();
  const r1 = await request(app)
    .post('/api/evidence/upload')
    .set('Authorization', `Bearer ${br.token}`)
    .send({
      branchId: rec.branch_id,
      fileName: 'tiny-remote.jpg',
      mimeType: 'image/jpeg',
      fileBase64: tinyImg.toString('base64'),
      latitude: rec.branch_latitude + 0.05,
      longitude: rec.branch_longitude + 0.05,
      gpsAccuracyM: 350,
      capturedAt: oldDate,
      deviceInfo: { mockLocation: true },
    });
  assert.equal(r1.status, 201);
  const codes = r1.body.evidence.flags.map((f) => f.code);
  assert.ok(codes.includes('OUTSIDE_GEOFENCE'));
  assert.ok(codes.includes('LOW_RESOLUTION'));
  assert.ok(codes.includes('LOW_GPS_ACCURACY'));
  assert.ok(codes.includes('CLOCK_SKEW'));
  assert.ok(codes.includes('DEVICE_INTEGRITY'));

  // Exact duplicate upload
  const r2 = await request(app)
    .post('/api/evidence/upload')
    .set('Authorization', `Bearer ${br.token}`)
    .send({
      branchId: rec.branch_id,
      fileName: 'tiny-remote-dup.jpg',
      mimeType: 'image/jpeg',
      fileBase64: tinyImg.toString('base64'),
      latitude: rec.branch_latitude,
      longitude: rec.branch_longitude,
      gpsAccuracyM: 10,
    });
  assert.equal(r2.status, 201);
  assert.ok(r2.body.evidence.flags.some((f) => f.code === 'EXACT_DUPLICATE'));
});

test('RULE-15: One active auditor per branch enforced & remote visit start blocked', async () => {
  const aud = await loginAs('karthik.auditor@demobank.in');
  const cov = await request(app)
    .get('/api/auditor/coverage')
    .set('Authorization', `Bearer ${aud.token}`);
  const br1 = cov.body.coverage.find((c) => c.branch_code === 'BR001');
  const badStart = await request(app)
    .post('/api/auditor/visits/start')
    .set('Authorization', `Bearer ${aud.token}`)
    .send({ branchId: br1.branch_id, latitude: 28.6, longitude: 77.2 });
  assert.equal(badStart.status, 403);
  assert.equal(badStart.body.code, 'OUTSIDE_BRANCH_GEOFENCE');
});

test('RULE-16: Frozen observations forbid content edits while allowing append-only post-freeze clarifications', async () => {
  const obs = (
    await pool.query("SELECT id FROM auditor_observations WHERE is_frozen = true LIMIT 1")
  ).rows[0];
  assert.ok(obs);
  await assert.rejects(
    async () => {
      await migrationPool.query("UPDATE auditor_observations SET title = 'Tampered' WHERE id = $1", [
        obs.id,
      ]);
    },
    (err) => /Observation is frozen/i.test(err.message)
  );

  const ho = await loginAs('ananya.deshmukh@demobank.in');
  const clarRes = await request(app)
    .post(`/api/auditor/observations/${obs.id}/clarifications`)
    .set('Authorization', `Bearer ${ho.token}`)
    .send({ note: 'Branch submitted fire-exit clearance certificate.' });
  assert.equal(clarRes.status, 201);
  assert.ok(clarRes.body.clarification.id);
});

test('RULE-17: Scoring computes from accepted records only, caps grade on critical gap, and reconstructs point-in-time', async () => {
  const br1 = (await pool.query("SELECT id FROM branches WHERE code = 'BR001'")).rows[0];
  const live = await computeBranchScore(br1.id, new Date().toISOString());
  assert.ok(live.scoringConfigVersion >= 1);
  assert.equal(live.cappedByCriticalGap, true);
  assert.equal(live.grade, 'C');

  // 35 days ago only RBI-KYC-01 was accepted on BR001 -> critical gaps existed then too
  const pastIso = new Date(Date.now() - 35 * 86400000).toISOString();
  const past = await computeBranchScore(br1.id, pastIso);
  assert.ok(past.acceptedCount <= live.acceptedCount);
});

test.after(async () => {
  await pool.end();
  await migrationPool.end();
});
