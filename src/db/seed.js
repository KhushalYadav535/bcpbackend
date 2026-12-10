import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import sharp from 'sharp';
import { fileURLToPath } from 'node:url';
import { pool, migrationPool, withTransaction } from './pool.js';
import { runMigrations } from './migrate.js';
import { env } from '../config/env.js';
import { DEFAULT_SYSTEM_SETTINGS } from '../services/settingsService.js';
import { syncRegisterForParameterVersion } from '../services/registerSyncService.js';
import { analyzeAndStoreEvidence } from '../services/evidenceService.js';
import { writeAuditLog, createOrUpdateDailyAnchor } from '../services/auditService.js';
import { createNotification } from '../services/notificationService.js';

async function renderSampleImageBuffer({ title, subtitle, badgeColor = '#1E3A8A', stamp = '' }) {
  const safeTitle = String(title).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  const safeSub = String(subtitle).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  const safeStamp = String(stamp).replace(/&/g, '&amp;').replace(/</g, '&lt;');

  const svg = `
  <svg width="960" height="640" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#F8FAFC"/>
        <stop offset="100%" stop-color="#E2E8F0"/>
      </linearGradient>
    </defs>
    <rect width="960" height="640" fill="url(#bg)"/>
    <rect x="40" y="40" width="880" height="560" rx="24" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="3"/>
    <rect x="40" y="40" width="880" height="92" rx="24" fill="${badgeColor}"/>
    <text x="80" y="96" font-family="Arial, sans-serif" font-size="30" font-weight="bold" fill="#FFFFFF">${safeTitle}</text>
    <text x="80" y="180" font-family="Arial, sans-serif" font-size="22" fill="#334155">${safeSub}</text>
    <rect x="80" y="220" width="800" height="250" rx="16" fill="#F1F5F9" stroke="#94A3B8" stroke-dasharray="10 6" stroke-width="2"/>
    <circle cx="200" cy="345" r="56" fill="#DBEAFE"/>
    <path d="M180 345 L196 361 L224 328" stroke="#1D4ED8" stroke-width="8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
    <text x="290" y="335" font-family="Arial, sans-serif" font-size="24" font-weight="bold" fill="#0F172A">RBI Branch Inspection Reference</text>
    <text x="290" y="374" font-family="Arial, sans-serif" font-size="18" fill="#475569">Clear unobstructed frame • Readable signage • Branch seal visible</text>
    ${
      safeStamp
        ? `<rect x="40" y="510" width="880" height="90" fill="#0F172A" opacity="0.9"/>
           <text x="70" y="562" font-family="monospace" font-size="18" fill="#38BDF8">${safeStamp}</text>`
        : ''
    }
  </svg>`;

  return sharp(Buffer.from(svg)).jpeg({ quality: 90 }).toBuffer();
}

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';

async function ensureSuperAdminUser(client, demoPassHash) {
  let supRes = await client.query(
    "SELECT * FROM users WHERE email = 'super.admin@bcp-platform.in' OR (is_super_admin = true AND employee_code = 'EMP-SUPER') LIMIT 1"
  );
  let superUser = supRes.rows[0];
  if (!superUser) {
    const ins = await client.query(
      `INSERT INTO users (
        tenant_id, is_super_admin, employee_code, full_name, full_name_hi, email, phone, password_hash, sso_subject, preferred_language
      ) VALUES (NULL, true, 'EMP-SUPER', 'Vikramaditya Sen', 'विक्रमादित्य सेन', 'super.admin@bcp-platform.in', '+91-9820000000', $1, 'super.admin@bcp-platform.in', 'en')
      RETURNING *`,
      [demoPassHash]
    );
    superUser = ins.rows[0];
  }
  const roleRes = await client.query(
    "SELECT 1 FROM user_roles WHERE user_id = $1 AND role = 'SUPER_ADMIN' AND is_active = true",
    [superUser.id]
  );
  if (roleRes.rows.length === 0) {
    await client.query(
      `INSERT INTO user_roles (user_id, role, scope_type, valid_from, valid_to)
       VALUES ($1, 'SUPER_ADMIN', 'PLATFORM', CURRENT_DATE - INTERVAL '30 days', CURRENT_DATE + INTERVAL '365 days')`,
      [superUser.id]
    );
  }
  await client.query(
    `INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted, verified_at)
     VALUES ($1, 'web-portal-trusted-device', 'Trusted Platform Console', 'WEB', true, NOW())
     ON CONFLICT (user_id, device_fingerprint) DO NOTHING`,
    [superUser.id]
  );
  return superUser;
}

export async function seedDatabase({ reset = false } = {}) {
  await runMigrations();

  if (reset) {
    console.log('[seed] Reset requested; clearing seeded portal tables...');
    const tablesRes = await migrationPool.query(`
      SELECT tablename
      FROM pg_tables
      WHERE schemaname = 'public'
        AND tablename <> 'schema_migrations'
      ORDER BY tablename
    `);
    if (tablesRes.rows.length > 0) {
      const tableList = tablesRes.rows.map((r) => `"${r.tablename}"`).join(', ');
      for (let attempt = 1; attempt <= 5; attempt++) {
        try {
          await migrationPool.query(`TRUNCATE TABLE ${tableList} RESTART IDENTITY CASCADE`);
          break;
        } catch (err) {
          if ((err.code === '40P01' || err.code === '55P03') && attempt < 5) {
            console.log(`[seed] Lock contention during truncate (attempt ${attempt}), retrying...`);
            await new Promise((r) => setTimeout(r, 600 * attempt));
            continue;
          }
          throw err;
        }
      }
    }
  }

  const demoPassHash = await bcrypt.hash('Demo@2026', 10);

  const existing = await pool.query('SELECT COUNT(*)::int AS cnt FROM regions');
  if (existing.rows[0].cnt > 0) {
    await withTransaction(async (client) => {
      await ensureSuperAdminUser(client, demoPassHash);
    });
    console.log('[seed] Database already seeded; ensured SUPER_ADMIN exists.');
    return;
  }

  await fs.mkdir(env.sampleDir, { recursive: true });

  await withTransaction(async (client) => {
    // 0. Default Tenant & Platform Super Admin
    await client.query(
      `INSERT INTO tenants (id, code, name, name_hi, status, contact_email, notes)
       VALUES ($1, 'DEMOBANK', 'Demo Bank (Default Tenant)', 'डेमो बैंक (डिफ़ॉल्ट टेनेंट)', 'ACTIVE', 'compliance@demobank.in', 'Seeded demonstration bank tenant')
       ON CONFLICT (id) DO NOTHING`,
      [DEFAULT_TENANT_ID]
    );
    await ensureSuperAdminUser(client, demoPassHash);

    // 1. Regions
    const regionsData = [
      { code: 'RO-WEST', name: 'Mumbai & Maharashtra West RO', nameHi: 'मुंबई एवं महाराष्ट्र पश्चिम क्षेत्रीय कार्यालय', state: 'Maharashtra' },
      { code: 'RO-NORTH', name: 'Delhi NCR & North RO', nameHi: 'दिल्ली एनसीआर एवं उत्तर क्षेत्रीय कार्यालय', state: 'Delhi' },
      { code: 'RO-SOUTH', name: 'Bengaluru & South RO', nameHi: 'बेंगलुरु एवं दक्षिण क्षेत्रीय कार्यालय', state: 'Karnataka' },
    ];
    const regionMap = {};
    for (const r of regionsData) {
      const res = await client.query(
        'INSERT INTO regions (tenant_id, code, name, name_hi, state) VALUES ($1,$2,$3,$4,$5) RETURNING *',
        [DEFAULT_TENANT_ID, r.code, r.name, r.nameHi, r.state]
      );
      regionMap[r.code] = res.rows[0];
    }

    // 2. Branches
    const branchesData = [
      {
        code: 'BR001',
        name: 'Nariman Point Main Branch',
        nameHi: 'नरीमन पॉइंट मुख्य शाखा',
        regionCode: 'RO-WEST',
        address: 'Maker Chambers IV, Nariman Point, Mumbai',
        city: 'Mumbai',
        state: 'Maharashtra',
        pincode: '400021',
        lat: 18.9256,
        lng: 72.8242,
        category: 'METRO',
        attributes: { hasLocker: true, hasCurrencyChest: true, hasAtm: true, depositTier: 'TIER_1', staffCount: 42 },
      },
      {
        code: 'BR002',
        name: 'Andheri West Retail Branch',
        nameHi: 'अंधेरी वेस्ट रिटेल शाखा',
        regionCode: 'RO-WEST',
        address: 'Link Road, Andheri West, Mumbai',
        city: 'Mumbai',
        state: 'Maharashtra',
        pincode: '400053',
        lat: 19.1364,
        lng: 72.8296,
        category: 'METRO',
        attributes: { hasLocker: true, hasCurrencyChest: false, hasAtm: true, depositTier: 'TIER_1', staffCount: 24 },
      },
      {
        code: 'BR003',
        name: 'Connaught Place Flagship',
        nameHi: 'कनॉट प्लेस फ्लैगशिप शाखा',
        regionCode: 'RO-NORTH',
        address: 'Block B, Connaught Place, New Delhi',
        city: 'New Delhi',
        state: 'Delhi',
        pincode: '110001',
        lat: 28.6315,
        lng: 77.2167,
        category: 'METRO',
        attributes: { hasLocker: true, hasCurrencyChest: true, hasAtm: true, depositTier: 'TIER_1', staffCount: 38 },
      },
      {
        code: 'BR004',
        name: 'Noida Sector 18 Branch',
        nameHi: 'नोएडा सेक्टर 18 शाखा',
        regionCode: 'RO-NORTH',
        address: 'Sector 18 Commercial Complex, Noida',
        city: 'Noida',
        state: 'Uttar Pradesh',
        pincode: '201301',
        lat: 28.5708,
        lng: 77.326,
        category: 'URBAN',
        attributes: { hasLocker: true, hasCurrencyChest: false, hasAtm: true, depositTier: 'TIER_2', staffCount: 18 },
      },
      {
        code: 'BR005',
        name: 'Indiranagar Tech Branch',
        nameHi: 'इंदिरानगर टेक शाखा',
        regionCode: 'RO-SOUTH',
        address: '100 Feet Road, Indiranagar, Bengaluru',
        city: 'Bengaluru',
        state: 'Karnataka',
        pincode: '560038',
        lat: 12.9784,
        lng: 77.6408,
        category: 'METRO',
        attributes: { hasLocker: false, hasCurrencyChest: false, hasAtm: true, depositTier: 'TIER_1', staffCount: 22 },
      },
      {
        code: 'BR006',
        name: 'Ramanagara Agri Branch',
        nameHi: 'रामनगर कृषि शाखा',
        regionCode: 'RO-SOUTH',
        address: 'BM Road, Ramanagara',
        city: 'Ramanagara',
        state: 'Karnataka',
        pincode: '562159',
        lat: 12.7209,
        lng: 77.2799,
        category: 'RURAL',
        attributes: { hasLocker: false, hasCurrencyChest: false, hasAtm: false, depositTier: 'TIER_3', staffCount: 9 },
      },
    ];

    const branchMap = {};
    for (const b of branchesData) {
      const res = await client.query(
        `INSERT INTO branches (
          tenant_id, code, name, name_hi, region_id, address, city, state, pincode, latitude, longitude, category, attributes
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
        [
          DEFAULT_TENANT_ID,
          b.code,
          b.name,
          b.nameHi,
          regionMap[b.regionCode].id,
          b.address,
          b.city,
          b.state,
          b.pincode,
          b.lat,
          b.lng,
          b.category,
          JSON.stringify(b.attributes),
        ]
      );
      branchMap[b.code] = res.rows[0];
    }

    // 3. Users (All 7 roles + multi-role demo)
    const usersData = [
      {
        emp: 'EMP-BR001',
        name: 'Aarav Mehta',
        nameHi: 'आरव मेहता',
        email: 'aarav.mehta@demobank.in',
        phone: '+91-9820110001',
        lang: 'en',
        roles: [{ role: 'BRANCH_USER', scopeType: 'BRANCH', branchCode: 'BR001' }],
      },
      {
        emp: 'EMP-BR002',
        name: 'Priya Nair',
        nameHi: 'प्रिया नायर',
        email: 'priya.nair@demobank.in',
        phone: '+91-9820110002',
        lang: 'en',
        roles: [{ role: 'BRANCH_USER', scopeType: 'BRANCH', branchCode: 'BR002' }],
      },
      {
        emp: 'EMP-BR003',
        name: 'Vikram Rathore',
        nameHi: 'विक्रम राठौर',
        email: 'vikram.rathore@demobank.in',
        phone: '+91-9811110003',
        lang: 'hi',
        roles: [{ role: 'BRANCH_USER', scopeType: 'BRANCH', branchCode: 'BR003' }],
      },
      {
        emp: 'EMP-RO01',
        name: 'Sunita Kulkarni',
        nameHi: 'सुनीता कुलकर्णी',
        email: 'sunita.kulkarni@demobank.in',
        phone: '+91-9820220001',
        lang: 'en',
        roles: [{ role: 'RO_CHECKER', scopeType: 'REGION', regionCode: 'RO-WEST' }],
      },
      {
        emp: 'EMP-RO02',
        name: 'Rajesh Sharma',
        nameHi: 'राजेश शर्मा',
        email: 'rajesh.sharma@demobank.in',
        phone: '+91-9811220002',
        lang: 'en',
        roles: [
          { role: 'RO_CHECKER', scopeType: 'REGION', regionCode: 'RO-NORTH' },
          { role: 'BRANCH_USER', scopeType: 'BRANCH', branchCode: 'BR004' },
        ],
      },
      {
        emp: 'EMP-HOSUP',
        name: 'Ananya Deshmukh',
        nameHi: 'अनन्या देशमुख',
        email: 'ananya.deshmukh@demobank.in',
        phone: '+91-9820330001',
        lang: 'en',
        roles: [{ role: 'HO_SUPERVISOR', scopeType: 'BANK' }],
      },
      {
        emp: 'EMP-HOAPP',
        name: 'Dr. Rajiv Kapoor',
        nameHi: 'डॉ. राजीव कपूर',
        email: 'rajiv.kapoor@demobank.in',
        phone: '+91-9820330002',
        lang: 'en',
        roles: [{ role: 'HO_APPROVER', scopeType: 'BANK' }],
      },
      {
        emp: 'EMP-HOVIEW',
        name: 'Meenakshi Iyer',
        nameHi: 'मीनाक्षी अय्यर',
        email: 'meenakshi.iyer@demobank.in',
        phone: '+91-9820330003',
        lang: 'en',
        roles: [{ role: 'HO_VIEWER', scopeType: 'BANK' }],
      },
      {
        emp: 'EMP-AUD01',
        name: 'Karthik Subramanian',
        nameHi: 'कार्तिक सुब्रमण्यम',
        email: 'karthik.auditor@demobank.in',
        phone: '+91-9845440001',
        lang: 'en',
        roles: [{ role: 'AUDITOR', scopeType: 'REGION', regionCode: 'RO-WEST' }],
      },
      {
        emp: 'EMP-ADMIN',
        name: 'Neha Verma',
        nameHi: 'नेहा वर्मा',
        email: 'neha.admin@demobank.in',
        phone: '+91-9820550001',
        lang: 'en',
        roles: [{ role: 'SYSTEM_ADMIN', scopeType: 'BANK' }],
      },
    ];

    const userMap = {};
    for (const u of usersData) {
      const uRes = await client.query(
        `INSERT INTO users (tenant_id, is_super_admin, employee_code, full_name, full_name_hi, email, phone, password_hash, sso_subject, preferred_language)
         VALUES ($1,false,$2,$3,$4,$5,$6,$7,$5,$8) RETURNING *`,
        [DEFAULT_TENANT_ID, u.emp, u.name, u.nameHi, u.email, u.phone, demoPassHash, u.lang]
      );
      const user = uRes.rows[0];
      userMap[u.emp] = user;

      for (const r of u.roles) {
        await client.query(
          `INSERT INTO user_roles (user_id, role, scope_type, scope_branch_id, scope_region_id, valid_from, valid_to)
           VALUES ($1,$2,$3,$4,$5,CURRENT_DATE - INTERVAL '30 days', CURRENT_DATE + INTERVAL '365 days')`,
          [
            user.id,
            r.role,
            r.scopeType,
            r.branchCode ? branchMap[r.branchCode].id : null,
            r.regionCode ? regionMap[r.regionCode].id : null,
          ]
        );
      }

      // Bind standard demo web device so instant demo login works out-of-the-box, while new device fingerprints still trigger OTP binding!
      await client.query(
        `INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted, verified_at)
         VALUES ($1, 'web-portal-trusted-device', 'Trusted Corporate Workstation', 'WEB', true, NOW())`,
        [user.id]
      );
    }

    // 4. System Settings v1 (ACTIVE) + v2 (PENDING_APPROVAL)
    await client.query(
      `INSERT INTO system_settings_versions (
        tenant_id, version_number, status, settings, change_summary, created_by, submitted_by, reviewed_by, review_comment, activated_at
      ) VALUES ($1, 1, 'ACTIVE', $2, 'Baseline RBI compliance configuration v1', $3, $3, $4, 'Approved for FY26-27 baseline', NOW() - INTERVAL '60 days')`,
      [DEFAULT_TENANT_ID, JSON.stringify(DEFAULT_SYSTEM_SETTINGS), userMap['EMP-ADMIN'].id, userMap['EMP-HOAPP'].id]
    );

    const proposedSettings = {
      ...DEFAULT_SYSTEM_SETTINGS,
      geofenceRadiusMeters: 200,
      roSlaDays: 2,
      minPhotoWidth: 800,
      minPhotoHeight: 600,
    };
    await client.query(
      `INSERT INTO system_settings_versions (
        tenant_id, version_number, status, settings, change_summary, created_by, submitted_by
      ) VALUES ($1, 2, 'PENDING_APPROVAL', $2, 'Tighten geofence to 200m, RO SLA to 2 days, min photo 800x600', $3, $3)`,
      [DEFAULT_TENANT_ID, JSON.stringify(proposedSettings), userMap['EMP-ADMIN'].id]
    );

    // 5. Generate sample photos for parameter guidance
    const sampleSpecs = [
      { file: 'sample-kyc.jpg', title: 'KYC & AML Notice Board', subtitle: 'Bilingual RBI KYC display at entrance counter', color: '#1E3A8A' },
      { file: 'sample-vault.jpg', title: 'Cash Vault Dual-Custody', subtitle: 'Biometric lock & dual-key register verification', color: '#0F766E' },
      { file: 'sample-locker.jpg', title: 'Safe Deposit Locker Room', subtitle: 'Smoke detector & locker register inspection', color: '#4338CA' },
      { file: 'sample-atm.jpg', title: 'On-Site ATM Security', subtitle: 'Pin-pad anti-skimming & active CCTV view', color: '#0369A1' },
      { file: 'sample-fire.jpg', title: 'Fire Extinguisher Gauge', subtitle: 'Green pressure zone & current refill tag', color: '#B45309' },
      { file: 'sample-grievance.jpg', title: 'Ombudsman Grievance Display', subtitle: 'RBI Integrated Ombudsman Scheme toll-free signage', color: '#1D4ED8' },
    ];
    for (const sp of sampleSpecs) {
      const buf = await renderSampleImageBuffer({
        title: sp.title,
        subtitle: sp.subtitle,
        badgeColor: sp.color,
      });
      await fs.writeFile(path.join(env.sampleDir, sp.file), buf);
    }

    // 6. Seed 6 Active RBI Parameters + 1 Pending Approval Draft
    const paramDefs = [
      {
        code: 'RBI-KYC-01',
        category: 'Customer Service & KYC',
        categoryHi: 'ग्राहक सेवा एवं केवाईसी',
        title: 'KYC / AML Bilingual Notice Board Display',
        titleHi: 'केवाईसी / एएमएल द्विभाषी सूचना पट्ट प्रदर्शन',
        rbiRef: 'RBI/DBR/2015-16/18 Master Direction KYC §14',
        guidance: 'Capture a wide-angle photo of the main banking hall notice board showing English & Hindi KYC norms clearly.',
        guidanceHi: 'मुख्य बैंकिंग हॉल सूचना पट्ट की स्पष्ट फोटो लें जिसमें अंग्रेजी व हिंदी में KYC नियम दिखें।',
        sampleUrl: '/api/samples/sample-kyc.jpg',
        isCritical: true,
        weight: 20,
        refreshDays: 90,
        rules: { combinator: 'all', rules: [] },
        fields: [
          { key: 'board_photo', label: 'Notice Board Photo', type: 'PHOTO', required: true },
          { key: 'bilingual_visible', label: 'Both English & Hindi text readable?', type: 'YES_NO', required: true },
          { key: 'last_updated_date', label: 'Board Last Updated Date', type: 'DATE', required: true },
        ],
      },
      {
        code: 'RBI-VAULT-02',
        category: 'Cash & Currency Chest',
        categoryHi: 'नकदी एवं करेंसी चेस्ट',
        title: 'Currency Chest Dual-Custody & Biometric Access',
        titleHi: 'करेंसी चेस्ट दोहरी अभिरक्षा एवं बायोमेट्रिक पहुंच',
        rbiRef: 'RBI/DCM/2025-26/114 Currency Chest Norms',
        guidance: 'Photograph vault door dual-custody access log and verify all safety interlocks in the checklist.',
        guidanceHi: 'वॉल्ट दरवाजे के दोहरे लॉक रजिस्टर की फोटो लें और चेकलिस्ट सत्यापित करें।',
        sampleUrl: '/api/samples/sample-vault.jpg',
        isCritical: true,
        weight: 25,
        refreshDays: 30,
        rules: { combinator: 'all', rules: [{ field: 'attributes.hasCurrencyChest', operator: 'eq', value: true }] },
        fields: [
          { key: 'vault_photo', label: 'Vault Door & Access Panel Photo', type: 'PHOTO', required: true },
          {
            key: 'vault_checks',
            label: 'Vault Safety Checklist',
            type: 'CHECKLIST',
            required: true,
            options: ['Dual-key custody verified', 'Biometric log synced', 'Time-lock active', 'CCTV unobstructed'],
          },
          { key: 'custodian_remarks', label: 'Joint Custodian Remarks', type: 'TEXT', required: true },
        ],
      },
      {
        code: 'RBI-LOCK-03',
        category: 'Locker Operations',
        categoryHi: 'लॉकर संचालन',
        title: 'Safe Deposit Locker Fire Safety & Register',
        titleHi: 'सेफ डिपॉजिट लॉकर अग्नि सुरक्षा एवं रजिस्टर',
        rbiRef: 'RBI/2021-22/86 Safe Deposit Locker Guidelines',
        guidance: 'Capture the locker vault ceiling smoke detector & upload signed quarterly inspection sheet.',
        guidanceHi: 'लॉकर कक्ष के स्मोक डिटेक्टर की फोटो व हस्ताक्षरित निरीक्षण पत्र अपलोड करें।',
        sampleUrl: '/api/samples/sample-locker.jpg',
        isCritical: true,
        weight: 20,
        refreshDays: 90,
        rules: { combinator: 'all', rules: [{ field: 'attributes.hasLocker', operator: 'eq', value: true }] },
        fields: [
          { key: 'locker_photo', label: 'Locker Room Photo', type: 'PHOTO', required: true },
          { key: 'inspection_doc', label: 'Signed Locker Inspection Sheet', type: 'DOCUMENT', required: true },
          { key: 'occupied_lockers', label: 'Active Occupied Lockers Count', type: 'NUMBER', required: true },
          { key: 'agreement_renewed', label: 'Revised RBI Agreements Executed?', type: 'YES_NO', required: true },
        ],
      },
      {
        code: 'RBI-ATM-04',
        category: 'Digital & ATM Security',
        categoryHi: 'डिजिटल एवं एटीएम सुरक्षा',
        title: 'On-Site ATM Anti-Skimming & CCTV Check',
        titleHi: 'ऑन-साइट एटीएम एंटी-स्किमिंग एवं सीसीटीवी जांच',
        rbiRef: 'RBI/2018-19/214 ATM Security Controls',
        guidance: 'Capture ATM fascia showing anti-skimming bezel and select active security controls.',
        guidanceHi: 'एटीएम कार्ड स्लॉट और सीसीटीवी की फोटो कैप्चर करें।',
        sampleUrl: '/api/samples/sample-atm.jpg',
        isCritical: false,
        weight: 15,
        refreshDays: 60,
        rules: { combinator: 'all', rules: [{ field: 'attributes.hasAtm', operator: 'eq', value: true }] },
        fields: [
          { key: 'atm_photo', label: 'ATM Fascia Photo', type: 'PHOTO', required: true },
          {
            key: 'atm_controls',
            label: 'Verified Controls',
            type: 'MULTISELECT',
            required: true,
            options: ['Anti-skimming bezel intact', 'PIN shield intact', '24x7 UPS backup', 'CCTV 90-day retention'],
          },
          { key: 'inspection_date', label: 'Inspection Date', type: 'DATE', required: true },
        ],
      },
      {
        code: 'RBI-FIRE-05',
        category: 'Safety & Premises',
        categoryHi: 'सुरक्षा एवं परिसर',
        title: 'Fire Extinguisher Pressure & Evacuation Plan',
        titleHi: 'अग्निशामक यंत्र दबाव एवं निकासी योजना',
        rbiRef: 'RBI Premises Security Circular §4.2',
        guidance: 'Photograph extinguisher pressure gauge needle clearly inside green zone with refill tag.',
        guidanceHi: 'अग्निशामक यंत्र के प्रेशर गेज (ग्रीन ज़ोन) की स्पष्ट फोटो लें।',
        sampleUrl: '/api/samples/sample-fire.jpg',
        isCritical: true,
        weight: 15,
        refreshDays: 90,
        rules: { combinator: 'all', rules: [] },
        fields: [
          { key: 'extinguisher_photo', label: 'Pressure Gauge & Tag Photo', type: 'PHOTO', required: true },
          { key: 'refill_expiry', label: 'Next Refill Due Date', type: 'DATE', required: true },
          { key: 'unit_count', label: 'Working Units on Floor', type: 'NUMBER', required: true },
          {
            key: 'safety_checks',
            label: 'Fire Safety Checklist',
            type: 'CHECKLIST',
            required: true,
            options: ['Needle in green zone', 'Exit signage illuminated', 'Emergency alarm tested'],
          },
        ],
      },
      {
        code: 'RBI-GRIEV-06',
        category: 'Customer Service & KYC',
        categoryHi: 'ग्राहक सेवा एवं केवाईसी',
        title: 'RBI Integrated Ombudsman & Grievance Display',
        titleHi: 'आरबीआई एकीकृत लोकपाल एवं शिकायत निवारण पट्ट',
        rbiRef: 'RBI/2021-22/122 Integrated Ombudsman Scheme',
        guidance: 'Photograph customer grievance officer contact board with toll-free 14448 helpline visible.',
        guidanceHi: 'ग्राहक शिकायत अधिकारी एवं हेल्पलाइन 14448 पट्ट की फोटो लें।',
        sampleUrl: '/api/samples/sample-grievance.jpg',
        isCritical: false,
        weight: 10,
        refreshDays: 180,
        rules: { combinator: 'all', rules: [] },
        fields: [
          { key: 'grievance_photo', label: 'Grievance Board Photo', type: 'PHOTO', required: true },
          { key: 'nodal_officer_name', label: 'Displayed Nodal Officer Name', type: 'TEXT', required: true },
        ],
      },
    ];

    const paramMap = {};
    for (const pd of paramDefs) {
      const pIns = await client.query(
        'INSERT INTO parameters (tenant_id, code, category, category_hi, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING *',
        [DEFAULT_TENANT_ID, pd.code, pd.category, pd.categoryHi, userMap['EMP-HOSUP'].id]
      );
      const param = pIns.rows[0];
      const pvIns = await client.query(
        `INSERT INTO parameter_versions (
          tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
          guidance_text, guidance_text_hi, sample_photo_url, is_critical, weight,
          refresh_period_days, fields_schema, applicability_rules, created_by, submitted_by, reviewed_by, review_comment, activated_at
        ) VALUES ($1, $2, 1, 'ACTIVE', $3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$14,$15,'Approved initial RBI baseline', NOW() - INTERVAL '60 days')
        RETURNING *`,
        [
          DEFAULT_TENANT_ID,
          param.id,
          pd.title,
          pd.titleHi,
          pd.rbiRef,
          pd.guidance,
          pd.guidanceHi,
          pd.sampleUrl,
          pd.isCritical,
          pd.weight,
          pd.refreshDays,
          JSON.stringify(pd.fields),
          JSON.stringify(pd.rules),
          userMap['EMP-HOSUP'].id,
          userMap['EMP-HOAPP'].id,
        ]
      );
      paramMap[pd.code] = { param, version: pvIns.rows[0] };
      await syncRegisterForParameterVersion(client, {
        parameter: param,
        parameterVersion: pvIns.rows[0],
        actorUserId: userMap['EMP-HOAPP'].id,
        actorRole: 'HO_APPROVER',
      });
    }

    // 7. Create 1 Pending Approval Parameter (RBI-CYBER-07) for HO Approver Workbench
    const cyberParam = await client.query(
      "INSERT INTO parameters (tenant_id, code, category, category_hi, created_by) VALUES ($1, 'RBI-CYBER-07', 'IT & Cyber Hygiene', 'आईटी एवं साइबर सुरक्षा', $2) RETURNING *",
      [DEFAULT_TENANT_ID, userMap['EMP-HOSUP'].id]
    );
    await client.query(
      `INSERT INTO parameter_versions (
        tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
        guidance_text, is_critical, weight, refresh_period_days, fields_schema, applicability_rules,
        require_reverify_on_activate, created_by, submitted_by
      ) VALUES (
        $1, $2, 1, 'PENDING_APPROVAL',
        'Teller Terminal Auto-Lock & Clean Desk Control',
        'टेलर टर्मिनल ऑटो-लॉक एवं क्लीन डेस्क नियंत्रण',
        'RBI/DBS/2025-26/Cyber-Control §7',
        'Verify teller terminals lock within 120 seconds of inactivity and no customer PII documents remain unattended.',
        true, 15, 60, $3, '{"combinator":"all","rules":[]}'::jsonb, true, $4, $4
      )`,
      [
        DEFAULT_TENANT_ID,
        cyberParam.rows[0].id,
        JSON.stringify([
          { key: 'desk_photo', label: 'Teller Bay Clean Desk Photo', type: 'PHOTO', required: true },
          { key: 'autolock_sec', label: 'Screen Auto-Lock Timeout (Seconds)', type: 'NUMBER', required: true },
        ]),
        userMap['EMP-HOSUP'].id,
      ]
    );

    // 8. Seed realistic compliance record histories, evidence photos, RO checks, returns & HO referrals
    async function seedRecordFlow({
      branchCode,
      paramCode,
      submittedByEmp,
      checkerEmp,
      daysAgoSubmit,
      daysAgoDecide,
      responseType = 'COMPLIANT',
      decisionType = null,
      comment = '',
      reasonCode = null,
      extraStatus = null,
      dueRefresh = false,
      outsideGeofence = false,
      returnHistoryCount = 0,
    }) {
      const branch = branchMap[branchCode];
      const recRes = await client.query(
        'SELECT * FROM compliance_records WHERE branch_id = $1 AND parameter_id = $2',
        [branch.id, paramMap[paramCode].param.id]
      );
      const rec = recRes.rows[0];
      if (!rec) return null;

      // Backdate created_at so point-in-time historical scoring works across past dates
      await client.query(
        "UPDATE compliance_records SET created_at = NOW() - INTERVAL '70 days' WHERE id = $1",
        [rec.id]
      );

      // Optionally seed prior returned versions to demonstrate version history & 3x/90d alert
      let verNum = 0;
      for (let rIdx = 0; rIdx < returnHistoryCount; rIdx += 1) {
        verNum += 1;
        const subTime = new Date(Date.now() - (daysAgoSubmit + (returnHistoryCount - rIdx) * 8) * 86400000);
        const decTime = new Date(subTime.getTime() + 12 * 3600000);
        const rvPrior = await client.query(
          `INSERT INTO record_versions (
            tenant_id, record_id, parameter_version_id, version_number, response_type, field_responses,
            submitted_by, submitted_at, submission_source, capture_latitude, capture_longitude
          ) VALUES ($1,$2,$3,$4,'COMPLIANT','{"note":"Prior attempt"}'::jsonb,$5,$6,'MOBILE',$7,$8)
          RETURNING *`,
          [rec.tenant_id, rec.id, rec.current_parameter_version_id, verNum, userMap[submittedByEmp].id, subTime.toISOString(), branch.latitude, branch.longitude]
        );
        await client.query(
          `INSERT INTO record_decisions (
            tenant_id, record_id, record_version_id, actor_id, actor_role, decision_type, reason_code, comment, resulting_status, decided_at
          ) VALUES ($1,$2,$3,$4,'RO_CHECKER','RETURN','BLURRY_IMAGE',$5,'RETURNED_TO_BRANCH',$6)`,
          [
            rec.tenant_id,
            rec.id,
            rvPrior.rows[0].id,
            userMap[checkerEmp].id,
            `Attempt ${rIdx + 1}: Photo glared / date stamp obstructed; please re-capture.`,
            decTime.toISOString(),
          ]
        );
      }

      verNum += 1;
      const submittedAt = new Date(Date.now() - daysAgoSubmit * 86400000);
      const lat = outsideGeofence ? branch.latitude + 0.015 : branch.latitude + 0.0002;
      const lng = outsideGeofence ? branch.longitude + 0.015 : branch.longitude + 0.0002;

      const photoBuf = await renderSampleImageBuffer({
        title: `${branch.code} • ${paramCode}`,
        subtitle: `${branch.name} — v${verNum} (${responseType})`,
        badgeColor: outsideGeofence ? '#B91C1C' : '#0F766E',
        stamp: `${branch.code} | ${rec.record_code} | ${submittedAt.toISOString().slice(0, 19)} | ${lat.toFixed(4)},${lng.toFixed(4)} | ${submittedByEmp}`,
      });

      const rvRes = await client.query(
        `INSERT INTO record_versions (
          tenant_id, record_id, parameter_version_id, version_number, response_type, field_responses,
          na_reason, action_plan, target_date, submitted_by, submitted_at, submission_source,
          client_captured_at, capture_latitude, capture_longitude, capture_accuracy_m
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'WEB',$11,$12,$13,12.5)
        RETURNING *`,
        [
          rec.tenant_id,
          rec.id,
          rec.current_parameter_version_id,
          verNum,
          responseType,
          JSON.stringify({ summary: `Verified compliance capture v${verNum}` }),
          responseType === 'NOT_APPLICABLE' ? 'Facility not applicable per floor layout' : null,
          responseType === 'NON_COMPLIANT' ? 'Vendor scheduled for replacement within 7 days' : null,
          responseType === 'NON_COMPLIANT' ? new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10) : null,
          userMap[submittedByEmp].id,
          submittedAt.toISOString(),
          lat,
          lng,
        ]
      );
      const version = rvRes.rows[0];

      const { evidence } = await analyzeAndStoreEvidence(client, {
        buffer: photoBuf,
        fileName: `${rec.record_code}-v${verNum}.jpg`,
        mimeType: 'image/jpeg',
        branch,
        recordId: rec.id,
        recordVersionId: version.id,
        uploadedBy: userMap[submittedByEmp].id,
        actorRole: 'BRANCH_USER',
        latitude: lat,
        longitude: lng,
        gpsAccuracyM: 12.5,
        capturedAt: new Date().toISOString(), // keep server time close unless testing clock skew
        stampData: {
          branchCode: branch.code,
          recordCode: rec.record_code,
          userId: submittedByEmp,
        },
      });

      // Populate primary photo key inside field_responses for rich UI preview
      const firstFieldKey = paramMap[paramCode].version.fields_schema[0]?.key || 'photo';
      await client.query(
        `UPDATE compliance_records SET updated_at = $2 WHERE id = $1`,
        [rec.id, submittedAt.toISOString()]
      );

      let lifecycle = extraStatus || 'PENDING_RO_CHECK';
      let lastAcceptedId = null;
      let lastAcceptedAt = null;

      if (decisionType) {
        const decidedAt = new Date(Date.now() - (daysAgoDecide ?? daysAgoSubmit - 1) * 86400000);
        lifecycle =
          decisionType === 'ACCEPT'
            ? 'ACCEPTED'
            : decisionType === 'ACCEPT_WITH_OBSERVATION'
              ? 'ACCEPTED_WITH_OBSERVATION'
              : decisionType === 'HO_REFER_TO_RO'
                ? 'REFERRED_TO_RO'
                : 'RETURNED_TO_BRANCH';

        await client.query(
          `INSERT INTO record_decisions (
            tenant_id, record_id, record_version_id, actor_id, actor_role, decision_type, reason_code, comment, resulting_status, decided_at
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [
            rec.tenant_id,
            rec.id,
            version.id,
            userMap[checkerEmp].id,
            decisionType === 'HO_REFER_TO_RO' ? 'HO_SUPERVISOR' : 'RO_CHECKER',
            decisionType,
            reasonCode,
            comment,
            lifecycle,
            decidedAt.toISOString(),
          ]
        );
        if (['ACCEPTED', 'ACCEPTED_WITH_OBSERVATION'].includes(lifecycle)) {
          lastAcceptedId = version.id;
          lastAcceptedAt = decidedAt.toISOString();
        }
      }

      const totalReturns = returnHistoryCount + (decisionType === 'RETURN' ? 1 : 0);
      const slaBreached =
        ['PENDING_RO_CHECK', 'REFERRED_TO_RO'].includes(lifecycle) && daysAgoSubmit >= 4;
      await client.query("SELECT set_config('bcp.in_transition', 'true', true)");
      await client.query(
        `UPDATE compliance_records
         SET lifecycle_status = $2,
             latest_version_number = $3,
             latest_version_id = $4,
             last_accepted_version_id = $5,
             last_accepted_at = $6,
             last_submitted_at = $7,
             due_for_refresh = $8,
             refresh_due_date = CASE WHEN $8 THEN CURRENT_DATE ELSE CURRENT_DATE + INTERVAL '45 days' END,
             return_count_90d = $9,
             repeat_return_alerted = ($9 >= 3),
             ro_sla_breached = $10,
             updated_at = NOW()
         WHERE id = $1`,
        [
          rec.id,
          lifecycle,
          verNum,
          version.id,
          lastAcceptedId,
          lastAcceptedAt,
          submittedAt.toISOString(),
          dueRefresh,
          totalReturns,
          slaBreached,
        ]
      );
      await client.query("SELECT set_config('bcp.in_transition', 'false', true)");

      // Also attach field_responses photo id
      // (Note: record_versions is append-only, so we store evidenceId directly on evidence_files.record_version_id!)
      return { rec, version, evidence };
    }

    // BR001 (Nariman Point): rich mix of Accepted, Due for Refresh, Returned 3x in 90d, Pending RO, Not Captured
    await seedRecordFlow({
      branchCode: 'BR001',
      paramCode: 'RBI-KYC-01',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 45,
      daysAgoDecide: 44,
      decisionType: 'ACCEPT',
      comment: 'Clear bilingual KYC board verified at entrance.',
    });
    await seedRecordFlow({
      branchCode: 'BR001',
      paramCode: 'RBI-VAULT-02',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 32,
      daysAgoDecide: 31,
      decisionType: 'ACCEPT',
      comment: 'Dual-custody controls verified.',
      dueRefresh: true,
    });
    await seedRecordFlow({
      branchCode: 'BR001',
      paramCode: 'RBI-LOCK-03',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 14,
      daysAgoDecide: 13,
      decisionType: 'ACCEPT_WITH_OBSERVATION',
      comment: 'Accepted; schedule revised RBI agreement audit for remaining 4% lockers.',
    });
    await seedRecordFlow({
      branchCode: 'BR001',
      paramCode: 'RBI-ATM-04',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 2,
      daysAgoDecide: 1,
      decisionType: 'RETURN',
      reasonCode: 'MISSING_TIMESTAMP',
      comment: 'ATM bezel angle hides card slot; re-capture inside vestibule.',
      returnHistoryCount: 2, // 2 prior + 1 = 3 returns in 90 days!
    });
    await seedRecordFlow({
      branchCode: 'BR001',
      paramCode: 'RBI-FIRE-05',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 5, // > 3 days -> RO SLA breached!
      outsideGeofence: true,
    });
    // BR001 RBI-GRIEV-06 stays NOT_CAPTURED so Branch User can test live camera capture immediately!

    // BR002 (Andheri West)
    await seedRecordFlow({
      branchCode: 'BR002',
      paramCode: 'RBI-KYC-01',
      submittedByEmp: 'EMP-BR002',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 35,
      daysAgoDecide: 34,
      decisionType: 'ACCEPT',
      comment: 'Compliant.',
    });
    await seedRecordFlow({
      branchCode: 'BR002',
      paramCode: 'RBI-LOCK-03',
      submittedByEmp: 'EMP-BR002',
      checkerEmp: 'EMP-HOSUP',
      daysAgoSubmit: 6,
      daysAgoDecide: 1,
      decisionType: 'HO_REFER_TO_RO',
      comment: 'HO Supervisor flagged locker agreement count discrepancy for priority RO re-check.',
    });
    await seedRecordFlow({
      branchCode: 'BR002',
      paramCode: 'RBI-FIRE-05',
      submittedByEmp: 'EMP-BR002',
      checkerEmp: 'EMP-RO01',
      daysAgoSubmit: 1,
    });

    // BR003 (Connaught Place)
    await seedRecordFlow({
      branchCode: 'BR003',
      paramCode: 'RBI-KYC-01',
      submittedByEmp: 'EMP-BR003',
      checkerEmp: 'EMP-RO02',
      daysAgoSubmit: 40,
      daysAgoDecide: 39,
      decisionType: 'ACCEPT',
      comment: 'Verified.',
    });
    await seedRecordFlow({
      branchCode: 'BR003',
      paramCode: 'RBI-VAULT-02',
      submittedByEmp: 'EMP-BR003',
      checkerEmp: 'EMP-RO02',
      daysAgoSubmit: 25,
      daysAgoDecide: 24,
      decisionType: 'ACCEPT',
      comment: 'Vault checklist complete.',
    });
    await seedRecordFlow({
      branchCode: 'BR003',
      paramCode: 'RBI-FIRE-05',
      submittedByEmp: 'EMP-BR003',
      checkerEmp: 'EMP-RO02',
      daysAgoSubmit: 20,
      daysAgoDecide: 19,
      responseType: 'NON_COMPLIANT',
      decisionType: 'ACCEPT_WITH_OBSERVATION',
      comment: 'One floor extinguisher expired; rectification target tracked.',
    });

    // BR004, BR005, BR006 baseline accepted records
    await seedRecordFlow({
      branchCode: 'BR004',
      paramCode: 'RBI-KYC-01',
      submittedByEmp: 'EMP-RO02',
      checkerEmp: 'EMP-HOSUP',
      daysAgoSubmit: 22,
      daysAgoDecide: 21,
      decisionType: 'ACCEPT',
      comment: 'Verified.',
    });
    await seedRecordFlow({
      branchCode: 'BR005',
      paramCode: 'RBI-KYC-01',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-HOSUP',
      daysAgoSubmit: 28,
      daysAgoDecide: 27,
      decisionType: 'ACCEPT',
      comment: 'Verified.',
    });
    await seedRecordFlow({
      branchCode: 'BR006',
      paramCode: 'RBI-FIRE-05',
      submittedByEmp: 'EMP-BR001',
      checkerEmp: 'EMP-HOSUP',
      daysAgoSubmit: 18,
      daysAgoDecide: 17,
      decisionType: 'ACCEPT',
      comment: 'Verified.',
    });

    // 9. Auditor Assignments, Closed Visit with Frozen Serious Observation
    const assign1 = await client.query(
      `INSERT INTO auditor_assignments (tenant_id, branch_id, auditor_user_id, valid_from, valid_to, is_active, assigned_by)
       VALUES ($1, $2, $3, CURRENT_DATE - INTERVAL '15 days', CURRENT_DATE + INTERVAL '90 days', true, $4)
       RETURNING *`,
      [DEFAULT_TENANT_ID, branchMap['BR001'].id, userMap['EMP-AUD01'].id, userMap['EMP-HOSUP'].id]
    );
    await client.query(
      `INSERT INTO auditor_assignments (tenant_id, branch_id, auditor_user_id, valid_from, valid_to, is_active, assigned_by)
       VALUES ($1, $2, $3, CURRENT_DATE - INTERVAL '15 days', CURRENT_DATE + INTERVAL '90 days', true, $4)`,
      [DEFAULT_TENANT_ID, branchMap['BR002'].id, userMap['EMP-AUD01'].id, userMap['EMP-HOSUP'].id]
    );

    const visit1 = await client.query(
      `INSERT INTO auditor_visits (
        tenant_id, branch_id, auditor_user_id, assignment_id, status, start_latitude, start_longitude, start_distance_m,
        started_at, closed_at, closing_summary, close_otp_verified
      ) VALUES ($1,$2,$3,$4,'CLOSED',$5,$6,18.4, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days' + INTERVAL '4 hours',
        'Completed surprise physical inspection of cash vault, KYC display, and locker records.', true)
      RETURNING *`,
      [
        DEFAULT_TENANT_ID,
        branchMap['BR001'].id,
        userMap['EMP-AUD01'].id,
        assign1.rows[0].id,
        branchMap['BR001'].latitude,
        branchMap['BR001'].longitude,
      ]
    );

    const kycRecRes = await client.query(
      'SELECT id FROM compliance_records WHERE branch_id = $1 AND parameter_id = $2',
      [branchMap['BR001'].id, paramMap['RBI-KYC-01'].param.id]
    );
    const lockRecRes = await client.query(
      'SELECT id FROM compliance_records WHERE branch_id = $1 AND parameter_id = $2',
      [branchMap['BR001'].id, paramMap['RBI-LOCK-03'].param.id]
    );

    const obs1Res = await client.query(
      `INSERT INTO auditor_observations (
        tenant_id, visit_id, branch_id, record_id, auditor_user_id, severity, title, description, is_frozen, ho_decision, created_at
      ) VALUES (
        $1, $2, $3, $4, $5, 'SERIOUS',
        'Locker Room Emergency Exit Partially Obstructed',
        'During physical inspection, archive cartons were stacked near the secondary emergency exit of the locker room.',
        true, 'PENDING', NOW() - INTERVAL '10 days'
      )
      RETURNING id`,
      [DEFAULT_TENANT_ID, visit1.rows[0].id, branchMap['BR001'].id, lockRecRes.rows[0].id, userMap['EMP-AUD01'].id]
    );

    const obs2Res = await client.query(
      `INSERT INTO auditor_observations (
        tenant_id, visit_id, branch_id, record_id, auditor_user_id, severity, title, description, is_frozen, ho_decision,
        ho_decided_by, ho_decision_comment, ho_decided_at, created_at
      ) VALUES (
        $1, $2, $3, $4, $5, 'LOW',
        'KYC Brochure Rack Replenishment Needed',
        'Bilingual printed KYC leaflets were low in the customer waiting lounge.',
        true, 'NOTED', $6, 'Branch instructed to restock leaflets from regional stationery store.', NOW() - INTERVAL '8 days',
        NOW() - INTERVAL '10 days'
      )
      RETURNING id`,
      [
        DEFAULT_TENANT_ID,
        visit1.rows[0].id,
        branchMap['BR001'].id,
        kycRecRes.rows[0].id,
        userMap['EMP-AUD01'].id,
        userMap['EMP-HOSUP'].id,
      ]
    );

    await client.query(
      `INSERT INTO auditor_observation_clarifications (observation_id, author_id, author_role, note, created_at)
       VALUES
         ($1, $3, 'BRANCH_USER', 'Locker corridor archive boxes shifted to ground-floor record room; exit door is now unobstructed.', NOW() - INTERVAL '9 days'),
         ($2, $4, 'RO_CHECKER', 'Regional stationery requisition IND-4429 dispatched 500 bilingual KYC leaflets to BR001.', NOW() - INTERVAL '7 days')`,
      [obs1Res.rows[0].id, obs2Res.rows[0].id, userMap['EMP-BR001'].id, userMap['EMP-RO01'].id]
    );

    // 10. Seed sample notifications
    await createNotification(client, {
      userId: userMap['EMP-BR001'].id,
      tenantId: DEFAULT_TENANT_ID,
      eventType: 'RETURNED',
      title: 'Action Required: BR001-RBI-ATM-04 Returned',
      titleHi: 'कार्रवाई आवश्यक: BR001-RBI-ATM-04 वापस किया गया',
      message: 'RO Checker Sunita Kulkarni returned ATM Anti-Skimming Check: Re-capture inside vestibule.',
      messageHi: 'RO चेकर ने एटीएम जांच वापस की: कृपया पुनः कैप्चर करें।',
      severity: 'URGENT',
    });

    await createNotification(client, {
      userId: userMap['EMP-HOSUP'].id,
      tenantId: DEFAULT_TENANT_ID,
      eventType: 'SERIOUS_OBSERVATION',
      title: 'SERIOUS Audit Observation Escalated: BR001',
      titleHi: 'गंभीर ऑडिट अवलोकन: BR001',
      message: 'Locker Room Emergency Exit Partially Obstructed awaiting HO Supervisor decision.',
      messageHi: 'लॉकर कक्ष आपातकालीन निकास अवरोध पर मुख्यालय निर्णय लंबित है।',
      severity: 'CRITICAL',
    });

    await writeAuditLog(client, {
      tenantId: DEFAULT_TENANT_ID,
      actorUserId: userMap['EMP-ADMIN'].id,
      actorRole: 'SYSTEM_ADMIN',
      action: 'SYSTEM_SEED_COMPLETED',
      entityType: 'system',
      payload: { regions: 3, branches: 6, parameters: 7, users: 10 },
    });
  });

  await createOrUpdateDailyAnchor(undefined, DEFAULT_TENANT_ID);
  console.log('[seed] Realistic bank compliance demo dataset seeded successfully!');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const reset = process.argv.includes('--reset');
  seedDatabase({ reset })
    .then(async () => {
      await pool.end();
      await migrationPool.end();
    })
    .catch((err) => {
      console.error('[seed] Failed:', err);
      process.exit(1);
    });
}
