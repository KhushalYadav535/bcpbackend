import bcrypt from 'bcryptjs';
import { migrationPool, pool } from './pool.js';
import { DEFAULT_SYSTEM_SETTINGS } from '../services/settingsService.js';
import { syncRegisterForParameterVersion } from '../services/registerSyncService.js';
import { writeAuditLog, createOrUpdateDailyAnchor, verifyAuditChain } from '../services/auditService.js';

export async function seedDatatrackTenant() {
  const client = await migrationPool.connect();
  try {
    await client.query('BEGIN');

    const tRes = await client.query("SELECT * FROM tenants WHERE code = 'DATATRACK' LIMIT 1");
    const tenant = tRes.rows[0];
    if (!tenant) {
      throw new Error("Tenant 'DATATRACK' not found in tenants table.");
    }
    const tenantId = tenant.id;

    // Set tenant scope inside transaction so any RLS policies operate on DATATRACK cleanly
    await client.query(
      "SELECT bcp.set_request_scope($1::text, 'BANK', NULL, NULL, 'true')",
      [tenantId]
    );

    const demoPassHash = await bcrypt.hash('Demo@2026', 10);

    // 1. Regions (2 ROs inside DATATRACK)
    const regionsData = [
      {
        code: 'DT-RO-CENTRAL',
        name: 'RO Central (DataTrack Bhopal)',
        nameHi: 'क्षेत्रीय कार्यालय मध्य (डेटाट्रैक भोपाल)',
        state: 'Madhya Pradesh',
      },
      {
        code: 'DT-RO-WEST',
        name: 'RO West (DataTrack Indore)',
        nameHi: 'क्षेत्रीय कार्यालय पश्चिम (डेटाट्रैक इंदौर)',
        state: 'Madhya Pradesh',
      },
    ];
    const regionMap = {};
    for (const r of regionsData) {
      const res = await client.query(
        `INSERT INTO regions (tenant_id, code, name, name_hi, state)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, code) DO UPDATE SET name = EXCLUDED.name, name_hi = EXCLUDED.name_hi
         RETURNING *`,
        [tenantId, r.code, r.name, r.nameHi, r.state]
      );
      regionMap[r.code] = res.rows[0];
    }

    // 2. Branches (3 under DT-RO-CENTRAL + 1 under DT-RO-WEST)
    const branchesData = [
      {
        code: 'DT101',
        name: 'DataTrack Bhopal Main',
        nameHi: 'डेटाट्रैक भोपाल मुख्य शाखा',
        regionCode: 'DT-RO-CENTRAL',
        address: 'Plot 14, MP Nagar Zone-I, Bhopal',
        city: 'Bhopal',
        state: 'Madhya Pradesh',
        pincode: '462011',
        lat: 23.2332,
        lng: 77.4343,
        category: 'METRO',
        attributes: {
          hasLocker: true,
          hasCurrencyChest: false,
          hasAtm: true,
          depositTier: 'TIER_1',
          staffCount: 22,
          ifsc: 'DTRK0007101',
          micr: '462099101',
          licenceNumber: 'RBI-BPL-DT-2019-101',
          licenceDate: '2019-04-15',
          gstin: '23AABCD7101F1Z5',
        },
      },
      {
        code: 'DT102',
        name: 'DataTrack Kolar Road',
        nameHi: 'डेटाट्रैक कोलार रोड शाखा',
        regionCode: 'DT-RO-CENTRAL',
        address: 'Kolar Road Main Market, Bhopal',
        city: 'Bhopal',
        state: 'Madhya Pradesh',
        pincode: '462042',
        lat: 23.1765,
        lng: 77.4170,
        category: 'URBAN',
        attributes: {
          hasLocker: false,
          hasCurrencyChest: false,
          hasAtm: true,
          depositTier: 'TIER_2',
          staffCount: 14,
          ifsc: 'DTRK0007102',
          micr: '462099102',
          licenceNumber: 'RBI-BPL-DT-2020-102',
          licenceDate: '2020-06-10',
          gstin: '23AABCD7101F1Z5',
        },
      },
      {
        code: 'DT103',
        name: 'DataTrack Habibganj',
        nameHi: 'डेटाट्रैक हबीबगंज शाखा',
        regionCode: 'DT-RO-CENTRAL',
        address: 'E-4 Arera Colony, Bhopal',
        city: 'Bhopal',
        state: 'Madhya Pradesh',
        pincode: '462016',
        lat: 23.2290,
        lng: 77.4377,
        category: 'URBAN',
        attributes: {
          hasLocker: false,
          hasCurrencyChest: false,
          hasAtm: false,
          depositTier: 'TIER_2',
          staffCount: 11,
          ifsc: 'DTRK0007103',
          micr: '462099103',
          licenceNumber: 'RBI-BPL-DT-2021-103',
          licenceDate: '2021-01-20',
          gstin: '23AABCD7101F1Z5',
        },
      },
      {
        code: 'DT201',
        name: 'DataTrack Vijay Nagar',
        nameHi: 'डेटाट्रैक विजय नगर शाखा',
        regionCode: 'DT-RO-WEST',
        address: 'Scheme No. 54, Vijay Nagar, Indore',
        city: 'Indore',
        state: 'Madhya Pradesh',
        pincode: '452010',
        lat: 22.7533,
        lng: 75.8937,
        category: 'METRO',
        attributes: {
          hasLocker: true,
          hasCurrencyChest: true,
          hasAtm: true,
          depositTier: 'TIER_1',
          staffCount: 26,
          ifsc: 'DTRK0007201',
          micr: '452099201',
          licenceNumber: 'RBI-IND-DT-2018-201',
          licenceDate: '2018-09-01',
          gstin: '23AABCD7101F1Z5',
        },
      },
    ];
    const branchMap = {};
    for (const b of branchesData) {
      const res = await client.query(
        `INSERT INTO branches (
           tenant_id, code, name, name_hi, region_id, address, city, state, pincode,
           latitude, longitude, category, attributes, is_active
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,true)
         ON CONFLICT (tenant_id, code) DO UPDATE SET
           name = EXCLUDED.name,
           name_hi = EXCLUDED.name_hi,
           address = EXCLUDED.address,
           attributes = branches.attributes || EXCLUDED.attributes
         RETURNING *`,
        [
          tenantId,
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

    // 3. Auto-provision seats for DATATRACK
    await client.query('SELECT bcp.provision_seats_for_tenant($1, NULL)', [tenantId]);

    // 4. Create Employees (HO + RO + Auditor + Admin + 2 Branch Users; leave DT103 & DT201 VACANT for Transfer testing)
    const usersSpec = [
      {
        empCode: 'DT-HOSUP',
        name: 'Ashish Verma',
        nameHi: 'आशीष वर्मा',
        email: 'ashish.sup@datatrack.in',
        phone: '+91-9900110001',
        seatCode: 'HO-SUPERVISOR',
      },
      {
        empCode: 'DT-HOAPP',
        name: 'Meera Nair',
        nameHi: 'मीरा नायर',
        email: 'meera.app@datatrack.in',
        phone: '+91-9900110002',
        seatCode: 'HO-APPROVER',
      },
      {
        empCode: 'DT-HOVIEW',
        name: 'Suresh Kulkarni',
        nameHi: 'सुरेश कुलकर्णी',
        email: 'suresh.view@datatrack.in',
        phone: '+91-9900110003',
        seatCode: 'HO-VIEWER',
      },
      {
        empCode: 'DT-ADMIN',
        name: 'Nidhi Joshi',
        nameHi: 'निधि जोशी',
        email: 'nidhi.admin@datatrack.in',
        phone: '+91-9900110004',
        seatCode: 'SYS-ADMIN',
      },
      {
        empCode: 'DT-RO1',
        name: 'Vikram Chauhan',
        nameHi: 'विक्रम चौहान',
        email: 'vikram.ro@datatrack.in',
        phone: '+91-9900110005',
        seatCode: 'DT-RO-CENTRAL-RO-CHECKER',
      },
      {
        empCode: 'DT-AUD1',
        name: 'Anjali Deshpande',
        nameHi: 'अंजलि देशपांडे',
        email: 'anjali.aud@datatrack.in',
        phone: '+91-9900110006',
        seatCode: 'DT-RO-CENTRAL-AUDITOR',
      },
      {
        empCode: 'DT-BR1',
        name: 'Rahul Tiwari',
        nameHi: 'राहुल तिवारी',
        email: 'rahul.dt101@datatrack.in',
        phone: '+91-9900110007',
        seatCode: 'BR-DT101-USER',
      },
      {
        empCode: 'DT-BR2',
        name: 'Pooja Sharma',
        nameHi: 'पूजा शर्मा',
        email: 'pooja.dt102@datatrack.in',
        phone: '+91-9900110008',
        seatCode: 'BR-DT102-USER',
      },
    ];

    const userMap = {};
    for (const u of usersSpec) {
      let existingUser = await client.query(
        'SELECT * FROM users WHERE tenant_id = $1 AND employee_code = $2 LIMIT 1',
        [tenantId, u.empCode]
      );
      let userRow = existingUser.rows[0];
      if (!userRow) {
        const ins = await client.query(
          `INSERT INTO users (
             tenant_id, employee_code, full_name, full_name_hi, email, phone,
             password_hash, sso_subject, preferred_language, is_active
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$5,'en',true)
           RETURNING *`,
          [tenantId, u.empCode, u.name, u.nameHi, u.email, u.phone, demoPassHash]
        );
        userRow = ins.rows[0];
      }
      userMap[u.empCode] = userRow;

      // Trust standard web device so web SSO/OTP testing doesn't snag on unseeded web device
      await client.query(
        `INSERT INTO user_devices (user_id, device_fingerprint, device_name, platform, is_trusted, verified_at)
         VALUES ($1, 'web-portal-trusted-device', 'Trusted Corporate Workstation', 'WEB', true, NOW())
         ON CONFLICT (user_id, device_fingerprint) DO NOTHING`,
        [userRow.id]
      );

      // Assign seat holding if not already active on that seat
      const seatRes = await client.query(
        'SELECT * FROM seats WHERE tenant_id = $1 AND seat_code = $2 AND is_active = true LIMIT 1',
        [tenantId, u.seatCode]
      );
      const seatRow = seatRes.rows[0];
      if (seatRow) {
        const existingHolding = await client.query(
          'SELECT id FROM seat_holdings WHERE seat_id = $1 AND is_active = true',
          [seatRow.id]
        );
        const userHasSeat = await client.query(
          'SELECT id FROM seat_holdings WHERE person_id = $1 AND is_active = true',
          [userRow.id]
        );
        if (existingHolding.rows.length === 0 && userHasSeat.rows.length === 0) {
          await client.query(
            `INSERT INTO seat_holdings (tenant_id, seat_id, person_id, is_active, reason, assigned_by)
             VALUES ($1, $2, $3, true, 'Initial DataTrack test assignment', $4)`,
            [tenantId, seatRow.id, userRow.id, userRow.id]
          );
          await client.query(
            `INSERT INTO user_roles (user_id, role, scope_type, scope_branch_id, scope_region_id, is_active, assigned_by)
             VALUES ($1, $2, $3, $4, $5, true, $6)`,
            [
              userRow.id,
              seatRow.role,
              seatRow.scope_type,
              seatRow.scope_branch_id,
              seatRow.scope_region_id,
              userRow.id,
            ]
          );
        }
      }
    }

    // Assign Auditor Anjali Deshpande to DT101 & DT102
    const audSeatRes = await client.query(
      "SELECT id FROM seats WHERE tenant_id = $1 AND seat_code = 'DT-RO-CENTRAL-AUDITOR' LIMIT 1",
      [tenantId]
    );
    const audSeatId = audSeatRes.rows[0]?.id || null;
    for (const brCode of ['DT101', 'DT102']) {
      const existingAud = await client.query(
        'SELECT 1 FROM auditor_assignments WHERE tenant_id = $1 AND branch_id = $2 AND auditor_user_id = $3 AND is_active = true',
        [tenantId, branchMap[brCode].id, userMap['DT-AUD1'].id]
      );
      if (existingAud.rows.length === 0) {
        await client.query(
          `INSERT INTO auditor_assignments (
             tenant_id, branch_id, auditor_user_id, auditor_seat_id, valid_from, valid_to, is_active, assigned_by
           ) VALUES ($1,$2,$3,$4, CURRENT_DATE - INTERVAL '7 days', CURRENT_DATE + INTERVAL '180 days', true, $5)`,
          [tenantId, branchMap[brCode].id, userMap['DT-AUD1'].id, audSeatId, userMap['DT-HOSUP'].id]
        );
      }
    }

    // 5. System Settings v1 (ACTIVE)
    const activeSettingRes = await client.query(
      "SELECT id FROM system_settings_versions WHERE tenant_id = $1 AND status = 'ACTIVE' LIMIT 1",
      [tenantId]
    );
    if (activeSettingRes.rows.length === 0) {
      await client.query(
        `INSERT INTO system_settings_versions (
           tenant_id, version_number, status, settings, change_summary,
           created_by, submitted_by, reviewed_by, review_comment, activated_at
         ) VALUES ($1, 1, 'ACTIVE', $2, 'Baseline DataTrack compliance configuration v1', $3, $3, $4, 'Approved baseline settings', NOW())`,
        [
          tenantId,
          JSON.stringify(DEFAULT_SYSTEM_SETTINGS),
          userMap['DT-ADMIN'].id,
          userMap['DT-HOAPP'].id,
        ]
      );
    }

    // 6. Parameters (6 ACTIVE + 1 PENDING_APPROVAL for HO Approver testing)
    const activeParamsSpec = [
      {
        code: 'DT-INF-001',
        category: 'Branch Information',
        categoryHi: 'शाखा की जानकारी',
        title: 'Branch Information',
        titleHi: 'शाखा की जानकारी',
        guidance: 'Confirm pre-filled Regional Office, Branch Name, SOL ID, and full Branch Address. One-time fields lock after RO acceptance.',
        guidanceHi: 'पहले से भरी गई क्षेत्रीय कार्यालय, शाखा का नाम, SOL ID और पूरा पता सत्यापित करें। RO स्वीकृति के बाद एक-बार के फ़ील्ड लॉक हो जाएंगे।',
        isCritical: false,
        weight: 15,
        refreshDays: 365,
        fields: [
          {
            key: 'regional_office',
            type: 'TEXT',
            label: 'Regional Office (RO)',
            labelHi: 'क्षेत्रीय कार्यालय (RO)',
            options: [],
            helpText: '',
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'region.name',
          },
          {
            key: 'branch_name',
            type: 'TEXT',
            label: 'Branch Name',
            labelHi: 'शाखा का नाम',
            options: [],
            helpText: '',
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.name',
          },
          {
            key: 'sol_id',
            type: 'TEXT',
            label: 'SOL ID',
            labelHi: 'SOL आईडी',
            options: [],
            helpText: '',
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.code',
          },
          {
            key: 'branch_address',
            type: 'TEXT',
            label: 'Branch Address',
            labelHi: 'शाखा का पता',
            options: [],
            helpText: '',
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.address',
          },
        ],
      },
      {
        code: 'DT-SEC-001',
        category: 'Safety & Security',
        categoryHi: 'सुरक्षा एवं अग्निशमन',
        title: 'Fire Extinguisher Pressure & Tag Check',
        titleHi: 'अग्निशामक यंत्र प्रेशर व टैग जांच',
        guidance: 'Verify pressure needle is in the green zone and capture a live geo-tagged photograph.',
        guidanceHi: 'सुनिश्चित करें कि प्रेशर सुई हरे ज़ोन में है और लाइव जियो-टैग फोटो कैप्चर करें।',
        isCritical: true,
        weight: 20,
        refreshDays: 90,
        fields: [
          {
            key: 'gauge_in_green',
            type: 'YES_NO',
            label: 'Pressure Gauge in Green Zone?',
            labelHi: 'क्या प्रेशर गेज हरे ज़ोन में है?',
            options: [],
            required: true,
          },
          {
            key: 'next_refill_date',
            type: 'DATE',
            label: 'Next Refill / Expiry Date',
            labelHi: 'अगली रीफिल / समाप्ति तिथि',
            options: [],
            required: true,
          },
          {
            key: 'extinguisher_photo',
            type: 'PHOTO',
            label: 'Extinguisher Live Photo',
            labelHi: 'अग्निशामक यंत्र की लाइव फोटो',
            options: [],
            required: false,
          },
        ],
      },
      {
        code: 'DT-CX-001',
        category: 'Customer Experience',
        categoryHi: 'ग्राहक अनुभव',
        title: 'Notice Board & Citizen Charter Display',
        titleHi: 'सूचना पटल व नागरिक चार्टर प्रदर्शन',
        guidance: 'Confirm bilingual Notice Board and Citizen Charter are prominently displayed in the customer lobby.',
        guidanceHi: 'ग्राहक लॉबी में द्विभाषी सूचना पटल व नागरिक चार्टर स्पष्ट प्रदर्शित होना सुनिश्चित करें।',
        isCritical: false,
        weight: 15,
        refreshDays: 90,
        fields: [
          {
            key: 'notice_board_displayed',
            type: 'YES_NO',
            label: 'Notice Board & Charter Displayed?',
            labelHi: 'क्या सूचना पटल व चार्टर प्रदर्शित है?',
            options: [],
            required: true,
          },
          {
            key: 'notice_board_photo',
            type: 'PHOTO',
            label: 'Lobby Display Photo (Optional)',
            labelHi: 'लॉबी प्रदर्शन फोटो (वैकल्पिक)',
            options: [],
            required: false,
          },
        ],
      },
      {
        code: 'DT-FAC-001',
        category: 'Branch Infrastructure',
        categoryHi: 'शाखा अवसंरचना',
        title: 'Wheelchair Ramp & Entrance Access',
        titleHi: 'व्हीलचेयर रैंप व प्रवेश सुविधा',
        guidance: 'Confirm accessible ramp availability and overall surface condition at the main entrance.',
        guidanceHi: 'मुख्य प्रवेश द्वार पर व्हीलचेयर रैंप की उपलब्धता व स्थिति की पुष्टि करें।',
        isCritical: false,
        weight: 15,
        refreshDays: 90,
        fields: [
          {
            key: 'ramp_available',
            type: 'YES_NO',
            label: 'Ramp Available at Entrance?',
            labelHi: 'क्या प्रवेश द्वार पर रैंप उपलब्ध है?',
            options: [],
            required: true,
          },
          {
            key: 'ramp_condition',
            type: 'DROPDOWN',
            label: 'Ramp Condition',
            labelHi: 'रैंप की स्थिति',
            options: ['Good', 'Fair', 'Needs Repair'],
            required: true,
          },
        ],
      },
      {
        code: 'DT-HYG-001',
        category: 'Workplace Hygiene',
        categoryHi: 'कार्यस्थल स्वच्छता',
        title: 'Branch Cleanliness & Drinking Water Checklist',
        titleHi: 'शाखा स्वच्छता व पेयजल चेकलिस्ट',
        guidance: 'Inspect drinking water availability, customer seating, and washroom hygiene before branch opening.',
        guidanceHi: 'शाखा खुलने से पहले पेयजल, बैठने की व्यवस्था और शौचालय स्वच्छता की जांच करें।',
        isCritical: false,
        weight: 15,
        refreshDays: 30,
        fields: [
          {
            key: 'hygiene_checks',
            type: 'CHECKLIST',
            label: 'Daily Hygiene Checks',
            labelHi: 'दैनिक स्वच्छता जांच',
            options: ['Drinking Water Available', 'Customer Lobby Clean', 'Washroom Clean & Stocked'],
            required: true,
          },
          {
            key: 'remarks',
            type: 'TEXTAREA',
            label: 'Supervisor Observations / Remarks',
            labelHi: 'टिप्पणी',
            options: [],
            required: false,
          },
        ],
      },
      {
        code: 'DT-DOC-001',
        category: 'Ownership & Premises',
        categoryHi: 'परिसर व स्वामित्व',
        title: 'Branch Premises Lease / Rent Agreement',
        titleHi: 'शाखा परिसर किराया / पट्टा अनुबंध',
        guidance: 'Record monthly rent amount, lease expiry date, and upload the executed premises lease document if available.',
        guidanceHi: 'मासिक किराया राशि, पट्टा समाप्ति तिथि दर्ज करें और अनुबंध दस्तावेज़ अपलोड करें।',
        isCritical: true,
        weight: 20,
        refreshDays: 180,
        fields: [
          {
            key: 'monthly_rent',
            type: 'CURRENCY',
            label: 'Monthly Rent (INR)',
            labelHi: 'मासिक किराया (रुपये)',
            options: [],
            required: true,
          },
          {
            key: 'lease_expiry',
            type: 'DATE',
            label: 'Lease Expiry Date',
            labelHi: 'पट्टा समाप्ति तिथि',
            options: [],
            required: true,
          },
          {
            key: 'lease_doc',
            type: 'DOCUMENT',
            label: 'Lease Agreement Copy (Optional)',
            labelHi: 'पट्टा अनुबंध प्रति (वैकल्पिक)',
            options: [],
            required: false,
          },
        ],
      },
      {
        code: 'GN-04',
        category: 'Branch Information',
        categoryHi: 'शाखा की जानकारी',
        title: 'Branch Identity Details (IFSC / MICR & Board Photo)',
        titleHi: 'शाखा पहचान विवरण (IFSC / MICR व बोर्ड फोटो)',
        guidance: 'Confirm pre-filled Branch Name, SOL ID, IFSC and MICR (one-time) and capture live photo of the branch display board (recurring).',
        guidanceHi: 'शाखा नाम, SOL ID, IFSC व MICR (एक-बार के फ़ील्ड) सत्यापित करें और नाम बोर्ड की लाइव फोटो कैप्चर करें।',
        isCritical: false,
        weight: 15,
        refreshDays: 90,
        fields: [
          {
            key: 'branch_name',
            type: 'TEXT',
            label: 'Branch Name',
            labelHi: 'शाखा का नाम',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.name',
          },
          {
            key: 'branch_code',
            type: 'TEXT',
            label: 'Branch Code / SOL ID',
            labelHi: 'शाखा कोड / SOL आईडी',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.code',
          },
          {
            key: 'ifsc_code',
            type: 'TEXT',
            label: 'IFSC Code',
            labelHi: 'IFSC कोड',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.attributes.ifsc',
          },
          {
            key: 'micr_code',
            type: 'TEXT',
            label: 'MICR Code',
            labelHi: 'MICR कोड',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.attributes.micr',
          },
          {
            key: 'display_board_photo',
            type: 'PHOTO',
            label: 'Branch Identity Board Photo',
            labelHi: 'शाखा पहचान बोर्ड फोटो',
            options: [],
            required: true,
            captureMode: 'RECURRING',
          },
        ],
      },
      {
        code: 'GN-05',
        category: 'Branch Information',
        categoryHi: 'शाखा की जानकारी',
        title: 'Banking Licence Displayed',
        titleHi: 'बैंकिंग लाइसेंस प्रदर्शन',
        guidance: 'Record the Bank Licence Number and Date of Issue (one-time) displayed in the branch lobby.',
        guidanceHi: 'शाखा में प्रदर्शित बैंकिंग लाइसेंस संख्या व जारी तिथि (एक-बार के फ़ील्ड) दर्ज करें।',
        isCritical: true,
        weight: 15,
        refreshDays: 365,
        fields: [
          {
            key: 'licence_number',
            type: 'TEXT',
            label: 'Banking Licence Number',
            labelHi: 'बैंकिंग लाइसेंस संख्या',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.attributes.licenceNumber',
          },
          {
            key: 'licence_date',
            type: 'DATE',
            label: 'Licence Date',
            labelHi: 'लाइसेंस तिथि',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.attributes.licenceDate',
          },
          {
            key: 'licence_photo',
            type: 'PHOTO',
            label: 'Displayed Licence Photo (Optional)',
            labelHi: 'प्रदर्शित लाइसेंस फोटो (वैकल्पिक)',
            options: [],
            required: false,
            captureMode: 'RECURRING',
          },
        ],
      },
      {
        code: 'GN-07',
        category: 'Branch Information',
        categoryHi: 'शाखा की जानकारी',
        title: 'Bank GSTIN Displayed',
        titleHi: 'बैंक GSTIN प्रदर्शन',
        guidance: 'Record the displayed state GSTIN number (one-time) and capture supporting photo if updated.',
        guidanceHi: 'प्रदर्शित राज्य GSTIN संख्या (एक-बार का फ़ील्ड) दर्ज करें।',
        isCritical: false,
        weight: 10,
        refreshDays: 365,
        fields: [
          {
            key: 'gstin_number',
            type: 'TEXT',
            label: 'Bank GSTIN',
            labelHi: 'बैंक GSTIN',
            options: [],
            required: true,
            captureMode: 'ONE_TIME',
            prefillSource: 'branch.attributes.gstin',
          },
          {
            key: 'gstin_photo',
            type: 'PHOTO',
            label: 'GSTIN Display Photo (Optional)',
            labelHi: 'GSTIN प्रदर्शन फोटो (वैकल्पिक)',
            options: [],
            required: false,
            captureMode: 'RECURRING',
          },
        ],
      },
    ];

    let totalSyncedRecords = 0;
    for (const p of activeParamsSpec) {
      let paramRow = (
        await client.query('SELECT * FROM parameters WHERE tenant_id = $1 AND code = $2 LIMIT 1', [
          tenantId,
          p.code,
        ])
      ).rows[0];
      if (!paramRow) {
        paramRow = (
          await client.query(
            `INSERT INTO parameters (tenant_id, code, category, category_hi, created_by)
             VALUES ($1,$2,$3,$4,$5) RETURNING *`,
            [tenantId, p.code, p.category, p.categoryHi, userMap['DT-HOSUP'].id]
          )
        ).rows[0];
      }

      let pvRow = (
        await client.query(
          "SELECT * FROM parameter_versions WHERE parameter_id = $1 AND status = 'ACTIVE' LIMIT 1",
          [paramRow.id]
        )
      ).rows[0];
      if (!pvRow) {
        pvRow = (
          await client.query(
            `INSERT INTO parameter_versions (
               tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
               guidance_text, guidance_text_hi, is_critical, weight, refresh_period_days,
               fields_schema, applicability_rules, require_reverify_on_activate,
               created_by, submitted_by, reviewed_by, review_comment, activated_at
             ) VALUES (
               $1,$2,1,'ACTIVE',$3,$4,'',
               $5,$6,$7,$8,$9,
               $10,'{"combinator":"ALL","rules":[]}',false,
               $11,$11,$12,'Approved for DataTrack testing baseline',NOW()
             ) RETURNING *`,
            [
              tenantId,
              paramRow.id,
              p.title,
              p.titleHi,
              p.guidance,
              p.guidanceHi,
              p.isCritical,
              p.weight,
              p.refreshDays,
              JSON.stringify(p.fields),
              userMap['DT-HOSUP'].id,
              userMap['DT-HOAPP'].id,
            ]
          )
        ).rows[0];
      } else if (['GN-04', 'GN-05', 'GN-07'].includes(p.code)) {
        pvRow = (
          await client.query(
            'UPDATE parameter_versions SET fields_schema = $2 WHERE id = $1 RETURNING *',
            [pvRow.id, JSON.stringify(p.fields)]
          )
        ).rows[0];
      }

      const syncOut = await syncRegisterForParameterVersion(client, {
        parameter: paramRow,
        parameterVersion: pvRow,
        actorUserId: userMap['DT-HOAPP'].id,
        actorRole: 'HO_APPROVER',
      });
      totalSyncedRecords += syncOut.createdCount;
    }

    // 7. Add 1 PENDING_APPROVAL parameter so HO Approver has an approval flow ready to test
    let draftParam = (
      await client.query("SELECT * FROM parameters WHERE tenant_id = $1 AND code = 'DT-CYB-001' LIMIT 1", [
        tenantId,
      ])
    ).rows[0];
    if (!draftParam) {
      draftParam = (
        await client.query(
          `INSERT INTO parameters (tenant_id, code, category, category_hi, created_by)
           VALUES ($1,'DT-CYB-001','Safety & Security','सुरक्षा एवं अग्निशमन',$2) RETURNING *`,
          [tenantId, userMap['DT-HOSUP'].id]
        )
      ).rows[0];
      await client.query(
        `INSERT INTO parameter_versions (
           tenant_id, parameter_id, version_number, status, title, title_hi, rbi_circular_ref,
           guidance_text, guidance_text_hi, is_critical, weight, refresh_period_days,
           fields_schema, applicability_rules, require_reverify_on_activate,
           created_by, submitted_by
         ) VALUES (
           $1,$2,1,'PENDING_APPROVAL','CCTV Recording Backup Check (30 Days)',
           'CCTV रिकॉर्डिंग बैकअप जांच (30 दिन)','',
           'Confirm minimum 30 days local NVR/DVR recording retention and time sync.',
           'कम से कम 30 दिन की CCTV रिकॉर्डिंग और सही समय सेटिंग की पुष्टि करें।',
           true,15,90,$3,'{"combinator":"ALL","rules":[]}',false,$4,$4
         )`,
        [
          tenantId,
          draftParam.id,
          JSON.stringify([
            {
              key: 'retention_days',
              type: 'NUMBER',
              label: 'Available Recording Retention (Days)',
              labelHi: 'उपलब्ध रिकॉर्डिंग अवधि (दिन)',
              options: [],
              required: true,
            },
            {
              key: 'nvr_status_photo',
              type: 'PHOTO',
              label: 'NVR Status Screen Photo',
              labelHi: 'NVR स्टेटस स्क्रीन फोटो',
              options: [],
              required: false,
            },
          ]),
          userMap['DT-HOSUP'].id,
        ]
      );
    }

    // 8. Rebuild Compliance Position summaries & Audit Anchor for DATATRACK
    await client.query('SELECT bcp.rebuild_position_summary($1, NULL, NULL)', [tenantId]);
    await client.query('SELECT bcp.rebuild_branch_position_summary($1, NULL)', [tenantId]);

    await writeAuditLog(client, {
      tenantId,
      actorUserId: userMap['DT-ADMIN'].id,
      actorRole: 'SYSTEM_ADMIN',
      action: 'DATATRACK_SANDBOX_SEEDED',
      entityType: 'tenants',
      entityId: tenantId,
      payload: {
        regionsCount: 2,
        branchesCount: 4,
        usersCount: usersSpec.length,
        activeParameters: activeParamsSpec.length,
        pendingApprovalParameters: 1,
        recordsCreated: totalSyncedRecords,
      },
    });

    await client.query('COMMIT');
    await createOrUpdateDailyAnchor(null, tenantId);

    // Post-commit verification (read counts & hash chain integrity for both DATATRACK and DEMOBANK)
    const verifyDt = await verifyAuditChain(tenantId);
    const verifyDemo = await verifyAuditChain('00000000-0000-4000-8000-000000000001');
    const summary = await migrationPool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM regions WHERE tenant_id=$1) AS regions,
         (SELECT COUNT(*)::int FROM branches WHERE tenant_id=$1) AS branches,
         (SELECT COUNT(*)::int FROM seats WHERE tenant_id=$1) AS seats,
         (SELECT COUNT(*)::int FROM users WHERE tenant_id=$1) AS users,
         (SELECT COUNT(*)::int FROM parameters WHERE tenant_id=$1) AS parameters,
         (SELECT COUNT(*)::int FROM compliance_records WHERE tenant_id=$1) AS records,
         (SELECT COUNT(*)::int FROM seat_holdings WHERE tenant_id=$1 AND is_active=true) AS active_holdings`,
      [tenantId]
    );

    console.log(
      JSON.stringify(
        {
          seeded: true,
          tenantCode: 'DATATRACK',
          summary: summary.rows[0],
          auditValidDatatrack: verifyDt,
          auditValidDemobank: verifyDemo,
        },
        null,
        2
      )
    );
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
    await migrationPool.end();
    await pool.end();
  }
}

seedDatatrackTenant().catch((err) => {
  console.error('[seedDatatrack] FAILED:', err);
  process.exit(1);
});
