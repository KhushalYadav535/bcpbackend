import { query } from '../db/pool.js';

export const DEFAULT_SYSTEM_SETTINGS = {
  geofenceRadiusMeters: 250,
  roSlaDays: 3,
  otpExpiryMinutes: 10,
  refreshDaysDefault: 90,
  storageAllowanceMbPerBranchYear: 500,
  scorePoints: {
    COMPLIANT: 100,
    ACCEPTED_WITH_OBSERVATION: 80,
    NON_COMPLIANT: 0,
    NOT_APPLICABLE: null,
  },
  gradeBands: {
    A: 90,
    B: 75,
    C: 60,
    D: 0,
  },
  criticalGradeCap: 'C',
  clockSkewMaxMinutes: 15,
  gpsAccuracyMaxMeters: 100,
  minPhotoWidth: 640,
  minPhotoHeight: 480,
  obsEscalationDays: 7,
  similarPhotoMaxHammingDistance: 8,
  integrityBlocksCapture: false,
};

export async function getActiveSettings(client = null, tenantId = null) {
  if (!tenantId) {
    return {
      id: null,
      versionNumber: 1,
      settings: DEFAULT_SYSTEM_SETTINGS,
      activatedAt: new Date().toISOString(),
    };
  }
  const exec = client ? client.query.bind(client) : query;
  const res = await exec(
    `SELECT id, version_number, settings, activated_at
     FROM system_settings_versions
     WHERE status = 'ACTIVE' AND tenant_id = $1::uuid
     LIMIT 1`,
    [tenantId]
  );
  if (res.rows.length === 0) {
    return {
      id: null,
      versionNumber: 1,
      settings: DEFAULT_SYSTEM_SETTINGS,
      activatedAt: new Date().toISOString(),
    };
  }
  const row = res.rows[0];
  return {
    id: row.id,
    versionNumber: row.version_number,
    settings: { ...DEFAULT_SYSTEM_SETTINGS, ...(row.settings || {}) },
    activatedAt: row.activated_at,
  };
}
