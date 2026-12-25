import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import ExcelJS from 'exceljs';
import { createApp } from '../src/app.js';
import { migrationPool, pool, runWithDbScope } from '../src/db/pool.js';
import { buildSignedEvidenceUrl } from '../src/utils/evidenceSigning.js';

const app = createApp();
const DEMOBANK_ID = '00000000-0000-4000-8000-000000000001';

let throwawayTenantId = null;

async function loginDemo(identifier, activeRole = null, activeSeatId = null) {
  const res = await request(app).post('/api/auth/sso/login').send({
    protocol: 'SSO_OIDC',
    identifier,
    skipMfaForDemo: true,
    deviceFingerprint: 'web-portal-trusted-device',
  });
  assert.equal(res.status, 200, `Login failed for ${identifier}: ${JSON.stringify(res.body)}`);
  const headers = { Authorization: `Bearer ${res.body.token}` };
  if (activeRole) headers['X-Active-Role'] = activeRole;
  if (activeSeatId) headers['X-Active-Seat'] = activeSeatId;
  return { ...res.body, headers };
}

async function cleanupThrowawayTenant(tid) {
  if (!tid) return;
  const client = await migrationPool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SET LOCAL session_replication_role = 'replica'");
    await client.query(
      'UPDATE compliance_records SET latest_version_id = NULL, last_accepted_version_id = NULL WHERE tenant_id = $1',
      [tid]
    );
    const orderedDeletes = [
      'DELETE FROM audit_daily_anchors WHERE tenant_id = $1',
      'DELETE FROM audit_logs WHERE tenant_id = $1',
      'DELETE FROM notifications WHERE tenant_id = $1',
      'DELETE FROM otp_challenges WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)',
      'DELETE FROM user_sessions WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)',
      'DELETE FROM user_devices WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)',
      'DELETE FROM field_change_requests WHERE tenant_id = $1',
      'DELETE FROM record_decisions WHERE tenant_id = $1',
      'DELETE FROM evidence_blobs WHERE evidence_id IN (SELECT id FROM evidence_files WHERE tenant_id = $1)',
      'DELETE FROM evidence_files WHERE tenant_id = $1',
      'DELETE FROM record_drafts WHERE tenant_id = $1',
      'DELETE FROM auditor_observations WHERE tenant_id = $1',
      'DELETE FROM auditor_visits WHERE tenant_id = $1',
      'DELETE FROM auditor_assignments WHERE tenant_id = $1',
      'DELETE FROM compliance_position_ro_summary WHERE tenant_id = $1',
      'DELETE FROM compliance_records WHERE tenant_id = $1',
      'DELETE FROM record_versions WHERE tenant_id = $1',
      'DELETE FROM report_schedules WHERE tenant_id = $1',
      'DELETE FROM report_jobs WHERE tenant_id = $1',
      'DELETE FROM exit_exports WHERE tenant_id = $1',
      'DELETE FROM parameter_versions WHERE tenant_id = $1',
      'DELETE FROM parameters WHERE tenant_id = $1',
      'DELETE FROM system_settings_versions WHERE tenant_id = $1',
      'DELETE FROM seat_holdings WHERE tenant_id = $1',
      'DELETE FROM seats WHERE tenant_id = $1',
      'DELETE FROM user_roles WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)',
      'DELETE FROM users WHERE tenant_id = $1',
      'DELETE FROM branches WHERE tenant_id = $1',
      'DELETE FROM regions WHERE tenant_id = $1',
      'DELETE FROM tenants WHERE id = $1',
    ];
    for (const sql of orderedDeletes) {
      await client.query(sql, [tid]);
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}

test('PD-01..PD-04: Fail-Closed PG RLS, 404 Anti-Enumeration BOLA & Signed URL Rejection of JWT (Live DEMOBANK Read-Only)', async () => {
  // 1. PG RLS fails closed without DB scope on bcp_app runtime pool
  const unguarded = await pool.query('SELECT COUNT(*)::int AS c FROM compliance_records');
  assert.equal(unguarded.rows[0].c, 0, 'bcp_app must see 0 rows when no DB scope GUC is set');

  const regDewas = (
    await migrationPool.query("SELECT id FROM regions WHERE tenant_id = $1 AND code = 'RO-DEWAS' LIMIT 1", [
      DEMOBANK_ID,
    ])
  ).rows[0];
  const regBhopal = (
    await migrationPool.query("SELECT id FROM regions WHERE tenant_id = $1 AND code = 'RO-BHOPAL' LIMIT 1", [
      DEMOBANK_ID,
    ])
  ).rows[0];
  const dewasBranch = (
    await migrationPool.query('SELECT id FROM branches WHERE tenant_id = $1 AND region_id = $2 LIMIT 1', [
      DEMOBANK_ID,
      regDewas.id,
    ])
  ).rows[0];

  // 2. PG RLS enforces region scope directly inside DB even with unvalidated raw SQL
  const dewasScopedCnt = await runWithDbScope(
    { tenantId: DEMOBANK_ID, scopeType: 'REGION', regionId: regDewas.id, branchIds: '', isPlatformAdmin: 'false' },
    async () => {
      const bhopalLeak = await pool.query(
        'SELECT COUNT(*)::int AS c FROM compliance_records cr JOIN branches b ON b.id = cr.branch_id WHERE b.region_id = $1',
        [regBhopal.id]
      );
      return bhopalLeak.rows[0].c;
    }
  );
  assert.equal(dewasScopedCnt, 0, 'Region-scoped DB context must return 0 records from another region');

  // 3. PD-02: Cross-branch & cross-region HTTP access returns 404 (not 403/200)
  const brLogin = await loginDemo('aarav.mehta@demobank.in');
  const roLogin = await loginDemo('sunita.kulkarni@demobank.in');

  const brOutScore = await request(app)
    .get(`/api/scoring/branches/${dewasBranch.id}`)
    .set(brLogin.headers);
  assert.equal(brOutScore.status, 404);

  const roOutRegion = await request(app)
    .get(`/api/reports/compliance-position?regionId=${regDewas.id}`)
    .set(roLogin.headers);
  assert.equal(roOutRegion.status, 404);

  // 4. PD-04: Query string JWT tokens strictly rejected (401 RAW_JWT_FORBIDDEN); tampered signed URL rejected
  const jwtLeakRes = await request(app).get(
    `/api/registers?token=${encodeURIComponent(brLogin.token)}`
  );
  assert.equal(jwtLeakRes.status, 401);
  assert.equal(jwtLeakRes.body.code, 'RAW_JWT_FORBIDDEN');

  const fakeEvidenceId = crypto.randomUUID();
  const jwtEvRes = await request(app).get(
    `/api/evidence/${fakeEvidenceId}/file?token=${encodeURIComponent(brLogin.token)}`
  );
  assert.equal(jwtEvRes.status, 401);
  assert.equal(jwtEvRes.body.code, 'RAW_JWT_FORBIDDEN');

  const badSigUrl = buildSignedEvidenceUrl({
    evidenceId: fakeEvidenceId,
    tenantId: DEMOBANK_ID,
    userId: brLogin.user.id,
    seatId: brLogin.activeSeatId,
  });
  const tamperedUrl = badSigUrl.replace('sig=', 'sig=tampered');
  const badSigRes = await request(app).get(tamperedUrl);
  assert.equal(badSigRes.status, 401);
});

test('PD-23..PD-33: Compliance Position All 4 Hierarchies (<3s on 52,800 rows) + Section 5 Excel Standard & >10k Async Queue', async () => {
  const ho = await loginDemo('meenakshi.iyer@demobank.in');
  const ro = await loginDemo('sunita.kulkarni@demobank.in');
  const br = await loginDemo('aarav.mehta@demobank.in');

  // Regression: /api/registers/hierarchy must return 200 with regions, branches, categoryOptions (no duplicate join)
  const hierViewerRes = await request(app)
    .get('/api/registers/hierarchy')
    .set(ho.headers);
  assert.equal(hierViewerRes.status, 200, 'HO_VIEWER /api/registers/hierarchy must succeed');
  assert.ok(hierViewerRes.body.regions.length > 0);
  assert.ok(hierViewerRes.body.categories.length > 0);
  assert.ok(Array.isArray(hierViewerRes.body.categoryOptions) && hierViewerRes.body.categoryOptions.length > 0);

  const firstRoId = hierViewerRes.body.regions[0].id;
  const hierRoFilteredRes = await request(app)
    .get(`/api/registers/hierarchy?regionId=${firstRoId}`)
    .set(ho.headers);
  assert.equal(hierRoFilteredRes.status, 200);
  assert.ok(
    hierRoFilteredRes.body.branches.every((b) => b.region_id === firstRoId),
    'Hierarchy ?regionId= must strictly return branches in selected RO'
  );

  const regSearchRes = await request(app)
    .get('/api/registers?search=NOMATCHSTRINGXYZ')
    .set(br.headers);
  assert.equal(regSearchRes.status, 200);
  assert.ok(regSearchRes.body.categories.length > 0, 'Categories list must persist even when search returns 0 rows');

  // 1. All 4 hierarchy modes execute fast and sum to 52,800 bank-wide
  for (const h of [
    'PARAMETER_RO_BRANCH',
    'RO_BRANCH_PARAMETER',
    'BRANCH_PARAMETER',
    'CATEGORY_PARAMETER_RO_BRANCH',
  ]) {
    const t0 = Date.now();
    const res = await request(app)
      .get(`/api/reports/compliance-position?hierarchy=${h}`)
      .set(ho.headers);
    const ms = Date.now() - t0;
    assert.equal(res.status, 200, `${h} failed`);
    assert.equal(res.body.totals.total, 52800, `${h} total mismatch`);
    assert.ok(ms < 3000, `${h} took ${ms}ms (exceeded 3000ms SLA)`);
  }

  // 2. Drill into 1 Parameter -> 21 ROs
  const paramTree = await request(app)
    .get('/api/reports/compliance-position?hierarchy=PARAMETER_RO_BRANCH')
    .set(ho.headers);
  const firstParam = paramTree.body.rows[0];
  const roUnderParam = await request(app)
    .get(`/api/reports/compliance-position?hierarchy=PARAMETER_RO_BRANCH&parentParameterId=${firstParam.key}`)
    .set(ho.headers);
  assert.equal(roUnderParam.status, 200);
  assert.equal(roUnderParam.body.rows.length, 21);

  // 3. RO & Branch isolation in Position Report (PD-24)
  const roPos = await request(app)
    .get('/api/reports/compliance-position?hierarchy=RO_BRANCH_PARAMETER')
    .set(ro.headers);
  assert.equal(roPos.status, 200);
  assert.ok(roPos.body.rows.length > 0 && roPos.body.rows.length < 200, 'RO sees only RO branches');

  const brPos = await request(app)
    .get('/api/reports/compliance-position?hierarchy=BRANCH_PARAMETER')
    .set(br.headers);
  assert.equal(brPos.status, 200);
  assert.equal(brPos.body.rows.length, 1, 'Branch User sees strictly their 1 branch');
  assert.equal(brPos.body.totals.total, 40);

  // 4. Test new multi-parameter, onlyPending, status filters + days_pending + all new Excel module exports (PD-26, PD-28, PD-30)
  const twoParamIds = paramTree.body.rows.slice(0, 2).map((r) => r.key).join(',');
  const multiParamRes = await request(app)
    .get(`/api/reports/compliance-position?hierarchy=PARAMETER_RO_BRANCH&parameterIds=${encodeURIComponent(twoParamIds)}&onlyPending=true`)
    .set(ho.headers);
  assert.equal(multiParamRes.status, 200);
  assert.equal(multiParamRes.body.rows.length, 2, 'multi-parameter filter returns exactly 2 parameters');

  const drillDaysRes = await request(app)
    .get(`/api/reports/compliance-position/records?parentParameterId=${firstParam.key}&onlyPending=true&limit=5`)
    .set(ho.headers);
  assert.equal(drillDaysRes.status, 200);
  if (drillDaysRes.body.records.length > 0) {
    assert.equal(typeof drillDaysRes.body.records[0].days_pending, 'number');
  }

  for (const modPath of [
    '/api/reports/exports/approvals.xlsx',
    '/api/reports/exports/field-change-requests.xlsx',
    '/api/reports/exports/notifications.xlsx',
  ]) {
    const expRes = await request(app).get(modPath).set(ho.headers);
    assert.equal(expRes.status, 200, `${modPath} failed`);
  }

  const sa = await loginDemo('super.admin@bcp-platform.in', 'SUPER_ADMIN');
  const saExp = await request(app).get('/api/reports/exports/tenants.xlsx').set(sa.headers);
  assert.equal(saExp.status, 200, 'Super Admin tenants.xlsx export failed');

  // 5. Multi-Sheet Excel Export (.xlsx) validates native Numbers, Frozen Headers & Section-5 Metadata
  const xlsxRes = await request(app)
    .get('/api/reports/compliance-position/export.xlsx?mode=multi')
    .set(ho.headers)
    .buffer(true)
    .parse((res, cb) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => cb(null, Buffer.concat(chunks)));
    });
  assert.equal(xlsxRes.status, 200);
  const wb = new ExcelJS.Workbook();
  await wb.xlsx.load(xlsxRes.body);
  assert.equal(wb.worksheets.length, 5, 'Multi-sheet workbook should have 5 sheets');
  const byParamSheet = wb.getWorksheet('By Parameter');
  assert.ok(byParamSheet);
  assert.equal(byParamSheet.views[0].state, 'frozen');
  assert.ok(byParamSheet.autoFilter);
  assert.match(String(byParamSheet.getCell('A2').value), /Generated By:/);
  assert.equal(typeof byParamSheet.getRow(7).getCell(3).value, 'number', 'Counts must be native Excel numbers');

  // 5. Detailed 52,800 rows (>10,000 threshold) automatically queues background job (202 Accepted)
  const asyncRes = await request(app)
    .get('/api/reports/compliance-position/export.xlsx?mode=detailed_records')
    .set(ho.headers);
  assert.equal(asyncRes.status, 202);
  assert.equal(asyncRes.body.queued, true);
  assert.ok(asyncRes.body.estimatedRows > 10000);
  // Wait briefly for setImmediate background report generation to finish cleanly before pool.end()
  const asyncJobId = asyncRes.body.job?.id;
  if (asyncJobId) {
    for (let i = 0; i < 25; i += 1) {
      const jr = await migrationPool.query('SELECT status, download_token FROM report_jobs WHERE id = $1', [asyncJobId]);
      if (['COMPLETED', 'FAILED'].includes(jr.rows[0]?.status)) {
        assert.equal(jr.rows[0].status, 'COMPLETED', 'Background 52,800-row Excel export must complete cleanly');
        break;
      }
      await new Promise((r) => setTimeout(r, 800));
    }
  }
});

test('PD-05, PD-15..22 & PD-35..42: Report Scope, Dev OTP Mobile Login, Seats/Transfer Wipe, Person-ID Self-Check & One-Time Field Lifecycle (Isolated Tenant)', async () => {
  const suffix = Date.now().toString(36);
  const tenantCode = `PDTEST_${suffix.toUpperCase()}`;
  const client = await migrationPool.connect();
  let tId, regAId, regBId, brAId, brBId, recAId, recBId;
  const emailBr = `tbr.${suffix}@pdtest.in`;
  const emailRo = `tro.${suffix}@pdtest.in`;
  const emailHoApp = `tho.${suffix}@pdtest.in`;
  const emailDual = `tdual.${suffix}@pdtest.in`;
  const phoneBr = '9911000001';
  let seatBrBId, seatRoBId, seatHoSupId;

  try {
    await client.query('BEGIN');
    const tIns = await client.query(
      "INSERT INTO tenants (code, name, status) VALUES ($1, 'PD Test Bank', 'ACTIVE') RETURNING id",
      [tenantCode]
    );
    tId = tIns.rows[0].id;
    throwawayTenantId = tId;

    await client.query(
      `INSERT INTO system_settings_versions (tenant_id, version_number, status, settings, review_comment)
       VALUES ($1, 1, 'ACTIVE', '{"geofenceRadiusMeters":250,"gpsAccuracyMaxMeters":100,"refreshDaysDefault":90,"otpExpiryMinutes":10,"criticalGradeCap":"C","gradeBands":{"A":90,"B":75,"C":60,"D":0},"scorePoints":{"COMPLIANT":100,"NON_COMPLIANT":0,"NOT_APPLICABLE":null,"ACCEPTED_WITH_OBSERVATION":80}}'::jsonb, 'Init')`,
      [tId]
    );

    regAId = (
      await client.query("INSERT INTO regions (tenant_id, code, name) VALUES ($1, 'RO-A', 'Region Alpha') RETURNING id", [tId])
    ).rows[0].id;
    regBId = (
      await client.query("INSERT INTO regions (tenant_id, code, name) VALUES ($1, 'RO-B', 'Region Beta') RETURNING id", [tId])
    ).rows[0].id;

    brAId = (
      await client.query(
        "INSERT INTO branches (tenant_id, code, name, region_id, address, latitude, longitude, category) VALUES ($1, '9001', 'Alpha Main', $2, 'Old HQ Rd', 23.25, 77.41, 'URBAN') RETURNING id",
        [tId, regAId]
      )
    ).rows[0].id;
    brBId = (
      await client.query(
        "INSERT INTO branches (tenant_id, code, name, region_id, address, latitude, longitude, category) VALUES ($1, '9002', 'Beta Sub', $2, 'Beta St', 22.96, 76.05, 'RURAL') RETURNING id",
        [tId, regBId]
      )
    ).rows[0].id;

    await client.query('SELECT bcp.provision_seats_for_tenant($1, NULL)', [tId]);

    const seatBrA = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND scope_branch_id=$2 AND role='BRANCH_USER'", [tId, brAId])).rows[0];
    seatBrBId = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND scope_branch_id=$2 AND role='BRANCH_USER'", [tId, brBId])).rows[0].id;
    const seatRoA = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND scope_region_id=$2 AND role='RO_CHECKER'", [tId, regAId])).rows[0];
    seatRoBId = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND scope_region_id=$2 AND role='RO_CHECKER'", [tId, regBId])).rows[0].id;
    const seatHoApp = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND role='HO_APPROVER'", [tId])).rows[0];
    seatHoSupId = (await client.query("SELECT id FROM seats WHERE tenant_id=$1 AND role='HO_SUPERVISOR'", [tId])).rows[0].id;

    const uBr = (await client.query("INSERT INTO users (tenant_id, employee_code, full_name, email, phone) VALUES ($1,'T-BR1','Branch Officer One',$2,$3) RETURNING id", [tId, emailBr, `+91-${phoneBr}`])).rows[0];
    const uRo = (await client.query("INSERT INTO users (tenant_id, employee_code, full_name, email, phone) VALUES ($1,'T-RO1','RO Checker One',$2,'9911000002') RETURNING id", [tId, emailRo])).rows[0];
    const uHo = (await client.query("INSERT INTO users (tenant_id, employee_code, full_name, email, phone) VALUES ($1,'T-HO1','HO Approver One',$2,'9911000003') RETURNING id", [tId, emailHoApp])).rows[0];
    const uDual = (await client.query("INSERT INTO users (tenant_id, employee_code, full_name, email, phone, allow_multi_seat) VALUES ($1,'T-DUAL','Dual Seat Officer',$2,'9911000004',true) RETURNING id", [tId, emailDual])).rows[0];

    for (const u of [uBr, uRo, uHo, uDual]) {
      await client.query(
        "INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted, verified_at) VALUES ($1, 'web-portal-trusted-device', 'Test Device', 'WEB', true, NOW())",
        [u.id]
      );
    }

    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatBrA.id, uBr.id]);
    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatRoA.id, uRo.id]);
    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatHoApp.id, uHo.id]);

    // Give Dual Officer BOTH HO_SUPERVISOR + RO_B RO_CHECKER + BR_B BRANCH_USER seats to prove PD-22 Person ID check
    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatHoSupId, uDual.id]);
    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatRoBId, uDual.id]);
    await client.query("INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active) VALUES ($1,$2,$3,true)", [tId, seatBrBId, uDual.id]);

    const schemaJson = [
      { key: 'branch_name', label: 'Branch Name', type: 'TEXT', required: true, captureMode: 'ONE_TIME', prefillSource: 'branch.name' },
      { key: 'branch_address', label: 'Branch Address', type: 'TEXT', required: true, captureMode: 'ONE_TIME', prefillSource: 'branch.address' },
      { key: 'daily_note', label: 'Daily Note', type: 'TEXT', required: false, captureMode: 'RECURRING' },
    ];
    const pIns = await client.query(
      "INSERT INTO parameters (tenant_id, code, category, created_by) VALUES ($1, 'PD-INF-001', 'Branch Information', $2) RETURNING id",
      [tId, uHo.id]
    );
    const pvIns = await client.query(
      `INSERT INTO parameter_versions (tenant_id, parameter_id, version_number, status, title, is_critical, weight, refresh_period_days, fields_schema, created_by)
       VALUES ($1,$2,1,'ACTIVE','Branch Master & One-Time Test',false,10,90,$3::jsonb,$4) RETURNING id`,
      [tId, pIns.rows[0].id, JSON.stringify(schemaJson), uHo.id]
    );
    recAId = (
      await client.query(
        `INSERT INTO compliance_records (tenant_id, record_code, branch_id, parameter_id, current_parameter_version_id)
         VALUES ($1,'9001-PD-INF-001',$2,$3,$4) RETURNING id`,
        [tId, brAId, pIns.rows[0].id, pvIns.rows[0].id]
      )
    ).rows[0].id;
    recBId = (
      await client.query(
        `INSERT INTO compliance_records (tenant_id, record_code, branch_id, parameter_id, current_parameter_version_id)
         VALUES ($1,'9002-PD-INF-001',$2,$3,$4) RETURNING id`,
        [tId, brBId, pIns.rows[0].id, pvIns.rows[0].id]
      )
    ).rows[0].id;
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }

  // PD-19: Normalized Mobile Dev OTP Login
  const reqOtp = await request(app).post('/api/auth/otp/request').send({
    identifier: phoneBr,
    tenantCode,
  });
  assert.equal(reqOtp.status, 200);
  assert.ok(reqOtp.body.devOtpHint, 'devOtpHint must be returned in Dev OTP mode');
  const verOtp = await request(app).post('/api/auth/otp/verify').send({
    challengeId: reqOtp.body.challengeId,
    otp: reqOtp.body.devOtpHint,
    deviceFingerprint: 'web-portal-trusted-device',
  });
  assert.equal(verOtp.status, 200);
  assert.equal(verOtp.body.status, 'AUTHENTICATED');
  assert.ok(verOtp.body.activeSeat?.seatCode);

  const sBr = await loginDemo(emailBr);
  const sRo = await loginDemo(emailRo);
  const sHo = await loginDemo(emailHoApp);
  const sDualSup = await loginDemo(emailDual, 'HO_SUPERVISOR', seatHoSupId);
  const sDualBr = await loginDemo(emailDual, 'BRANCH_USER', seatBrBId);
  const sDualRo = await loginDemo(emailDual, 'RO_CHECKER', seatRoBId);

  // PD-05: RO_CHECKER queueing RO_QUALITY report gets strictly 1 region (RO-A), NOT all ROs!
  const roQualRes = await request(app)
    .post('/api/admin/reports')
    .set(sRo.headers)
    .send({ reportType: 'RO_QUALITY', format: 'XLSX', processImmediately: true });
  assert.equal(roQualRes.status, 201);
  assert.equal(roQualRes.body.job.scope_region_id, regAId);
  const dlQual = await request(app)
    .get(`/api/admin/reports/download/${roQualRes.body.job.download_token}`)
    .buffer(true)
    .parse((res, cb) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => cb(null, Buffer.concat(chunks)));
    });
  assert.equal(dlQual.status, 200);
  const wbQ = new ExcelJS.Workbook();
  await wbQ.xlsx.load(dlQual.body);
  assert.equal(wbQ.worksheets[0].rowCount, 7, 'RO_QUALITY must contain only 1 RO row for RO_CHECKER');

  // PD-22: Dual-seat officer submits on BR_B seat, switches to RO_B seat, & MUST be blocked from self-checking!
  const dualSub = await request(app)
    .post(`/api/registers/${recBId}/submit`)
    .set(sDualBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { branch_name: 'Beta Sub', branch_address: 'Beta St', daily_note: 'Self check probe' },
    });
  assert.equal(dualSub.status, 201);
  const dualSelfCheck = await request(app)
    .post(`/api/review/ro/${recBId}/decide`)
    .set(sDualRo.headers)
    .send({ decisionType: 'ACCEPT', comment: 'Attempt self-accept across two seats' });
  assert.equal(dualSelfCheck.status, 403);
  assert.equal(dualSelfCheck.body.code, 'SELF_CHECK_FORBIDDEN');

  // PD-35: GET /:id returns Branch Master prefill values
  const recDet = await request(app).get(`/api/registers/${recAId}`).set(sBr.headers);
  assert.equal(recDet.status, 200);
  assert.equal(recDet.body.prefilledValues.branch_name, 'Alpha Main');
  assert.equal(recDet.body.prefilledValues.branch_address, 'Old HQ Rd');

  // Submit initial version & RO accepts -> locks ONE_TIME fields forever in compliance_records (PD-36)
  const sub1 = await request(app)
    .post(`/api/registers/${recAId}/submit`)
    .set(sBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { branch_name: 'Alpha Main', branch_address: 'Old HQ Rd', daily_note: 'First visit' },
    });
  assert.equal(sub1.status, 201);

  const acc1 = await request(app)
    .post(`/api/review/ro/${recAId}/decide`)
    .set(sRo.headers)
    .send({ decisionType: 'ACCEPT', comment: 'Initial one-time values verified' });
  assert.equal(acc1.status, 200);

  // PD-37: Attempting to mutate locked ONE_TIME field directly MUST fail with 403 FIELD_LOCKED
  const illegalMut = await request(app)
    .post(`/api/registers/${recAId}/submit`)
    .set(sBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { branch_name: 'Hacked Name', branch_address: 'Old HQ Rd', daily_note: 'Updated' },
    });
  assert.equal(illegalMut.status, 403);
  assert.equal(illegalMut.body.code, 'FIELD_LOCKED');

  // Editing ONLY recurring field succeeds cleanly (locked fields carried forward!)
  const recEdit = await request(app)
    .post(`/api/registers/${recAId}/submit`)
    .set(sBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { daily_note: 'Recurring only update' },
    });
  assert.equal(recEdit.status, 201);
  await request(app)
    .post(`/api/review/ro/${recAId}/decide`)
    .set(sRo.headers)
    .send({ decisionType: 'ACCEPT', comment: 'Recurring accepted' });

  // PD-39..42: Branch Requests Change -> RO Recommends -> HO Approves -> Re-submit -> RO Accept syncs Branch Master
  const crCreate = await request(app)
    .post(`/api/registers/${recAId}/field-change-requests`)
    .set(sBr.headers)
    .send({ fieldKey: 'branch_address', proposedValue: 'New Tower Road 42', reason: 'Branch shifted premises' });
  assert.equal(crCreate.status, 201);
  const crId = crCreate.body.request.id;

  const roRec = await request(app)
    .post(`/api/field-change-requests/${crId}/ro-recommend`)
    .set(sRo.headers)
    .send({ action: 'RECOMMEND_APPROVE', comment: 'Verified lease deed copy' });
  assert.equal(roRec.status, 200);
  assert.equal(roRec.body.request.status, 'PENDING_HO_APPROVAL');

  const hoApp = await request(app)
    .post(`/api/field-change-requests/${crId}/ho-decide`)
    .set(sHo.headers)
    .send({ decision: 'APPROVED', comment: 'Premises relocation approved' });
  assert.equal(hoApp.status, 200);
  assert.equal(hoApp.body.request.status, 'UNLOCKED');

  // Confirm PD-41 immediately updates Branch Master upon HO approval (before branch even re-submits!)
  const branchMasterOnApprove = (await migrationPool.query('SELECT address FROM branches WHERE id = $1', [brAId])).rows[0];
  assert.equal(branchMasterOnApprove.address, 'New Tower Road 42');

  const subUnlocked = await request(app)
    .post(`/api/registers/${recAId}/submit`)
    .set(sBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { branch_name: 'Alpha Main', branch_address: 'New Tower Road 42', daily_note: 'Shifted' },
    });
  assert.equal(subUnlocked.status, 201);

  const acc2 = await request(app)
    .post(`/api/review/ro/${recAId}/decide`)
    .set(sRo.headers)
    .send({ decisionType: 'ACCEPT', comment: 'Accepted new address' });
  assert.equal(acc2.status, 200);

  // Confirm PD-41 synced Branch Master address & consumed UNLOCKED change request
  const branchMaster = (await migrationPool.query('SELECT address FROM branches WHERE id = $1', [brAId])).rows[0];
  assert.equal(branchMaster.address, 'New Tower Road 42');

  const lockedAgain = await request(app)
    .post(`/api/registers/${recAId}/submit`)
    .set(sBr.headers)
    .send({
      responseType: 'COMPLIANT',
      fieldResponses: { branch_address: 'Third Unapproved Address' },
    });
  assert.equal(lockedAgain.status, 403);
  assert.equal(lockedAgain.body.code, 'FIELD_LOCKED');

  // Regression P1-6: RO_CHECKER cannot vacate/manage non-BRANCH_USER seats (like RO_CHECKER seat itself)
  const roVacateSelf = await request(app)
    .post(`/api/seats/${seatRoBId}/vacate`)
    .set(sDualRo.headers)
    .send({ reason: 'Unauthorized self-vacate test' });
  assert.equal(roVacateSelf.status, 403);

  // PD-17 & PD-18: One-screen Transfer revokes both incoming & displaced user sessions & stamps offline_wipe_after
  const transferRes = await request(app)
    .post('/api/seats/transfer')
    .set(sDualSup.headers)
    .send({
      personId: sBr.user.id,
      toSeatId: seatBrBId,
      vacateTargetIfOccupied: true,
      reason: 'Transfer T-BR1 to Branch Beta',
    });
  assert.equal(transferRes.status, 200);
  assert.equal(transferRes.body.transferred, true);

  const afterTransferCall = await request(app).get('/api/auth/me').set(sBr.headers);
  assert.equal(afterTransferCall.status, 401);
  assert.equal(afterTransferCall.body.code, 'SESSION_REVOKED');
  const wipedFlag = (await migrationPool.query('SELECT offline_wipe_after FROM users WHERE id = $1', [sBr.user.id])).rows[0];
  assert.ok(wipedFlag.offline_wipe_after, 'Transfer must stamp offline_wipe_after');

  // Regression: SEAT_TRANSFERRED audit log stores human-readable fromSeatCodes & personEmpCode
  const seatBCodeRow = (await migrationPool.query('SELECT seat_code FROM seats WHERE id = $1', [seatBrBId])).rows[0];
  const trAuditRes = await migrationPool.query(
    `SELECT payload FROM audit_logs WHERE tenant_id = $1 AND action = 'SEAT_TRANSFERRED' ORDER BY id DESC LIMIT 1`,
    [tId]
  );
  assert.equal(trAuditRes.rows[0].payload.toSeatCode, seatBCodeRow.seat_code);
  assert.equal(trAuditRes.rows[0].payload.personEmpCode, 'T-BR1');
  assert.ok(Array.isArray(trAuditRes.rows[0].payload.fromSeatCodes) && trAuditRes.rows[0].payload.fromSeatCodes.length === 1);
});

test.after(async () => {
  await cleanupThrowawayTenant(throwawayTenantId);
  await pool.end();
  await migrationPool.end();
});
