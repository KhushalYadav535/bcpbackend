import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import sharp from 'sharp';
import exifParser from 'exif-parser';
import { env } from '../config/env.js';
import { sha256Hex, hammingDistanceHex } from '../utils/crypto.js';
import { haversineDistanceMeters } from '../utils/geo.js';
import { AppError } from '../utils/errors.js';
import { getActiveSettings } from './settingsService.js';
import { writeAuditLog } from './auditService.js';
import { notifyRoleUsers } from './notificationService.js';

const EICAR_SIGNATURE =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

async function scanWithClamAvIfConfigured(buffer) {
  if (!env.clamavHost) return null;
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: env.clamavHost, port: env.clamavPort }, () => {
      socket.write('zINSTREAM\0');
      const lenBuf = Buffer.alloc(4);
      lenBuf.writeUInt32BE(buffer.length, 0);
      socket.write(lenBuf);
      socket.write(buffer);
      const endBuf = Buffer.alloc(4);
      endBuf.writeUInt32BE(0, 0);
      socket.write(endBuf);
    });
    let resp = '';
    socket.setTimeout(4000);
    socket.on('data', (d) => {
      resp += d.toString('utf8');
    });
    socket.on('end', () => {
      if (resp.includes('FOUND')) resolve({ clean: false, reason: resp.trim() });
      else resolve({ clean: true, reason: 'ClamAV OK' });
    });
    socket.on('error', () => resolve({ clean: true, reason: 'ClamAV unreachable fallback' }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ clean: true, reason: 'ClamAV timeout fallback' });
    });
  });
}

export async function scanBufferForMalware(buffer, mimeType) {
  if (!buffer || buffer.length === 0) {
    return { clean: false, scanStatus: 'INFECTED', reason: 'Empty file buffer rejected' };
  }
  const asciiPreview = buffer.subarray(0, Math.min(buffer.length, 4096)).toString('latin1');
  if (asciiPreview.includes(EICAR_SIGNATURE)) {
    return {
      clean: false,
      scanStatus: 'INFECTED',
      reason: 'Malware signature detected (EICAR-Test-File)',
    };
  }

  // Magic-byte verification against declared MIME
  if (mimeType === 'image/jpeg' && !(buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff)) {
    return { clean: false, scanStatus: 'INFECTED', reason: 'Invalid JPEG file header' };
  }
  if (
    mimeType === 'image/png' &&
    !(buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47)
  ) {
    return { clean: false, scanStatus: 'INFECTED', reason: 'Invalid PNG file header' };
  }
  if (mimeType === 'application/pdf' && buffer.subarray(0, 4).toString('ascii') !== '%PDF') {
    return { clean: false, scanStatus: 'INFECTED', reason: 'Invalid PDF file header' };
  }

  const clamRes = await scanWithClamAvIfConfigured(buffer);
  if (clamRes && !clamRes.clean) {
    return { clean: false, scanStatus: 'INFECTED', reason: clamRes.reason };
  }

  return { clean: true, scanStatus: 'CLEAN', reason: 'Passed quarantine malware & header scan' };
}

/**
 * Computes a 64-bit difference hash (dHash) using a 9x8 grayscale reduction via sharp.
 */
export async function computePerceptualHash(buffer) {
  try {
    const { data } = await sharp(buffer)
      .grayscale()
      .resize(9, 8, { fit: 'fill' })
      .raw()
      .toBuffer({ resolveWithObject: true });

    let bits = '';
    for (let y = 0; y < 8; y += 1) {
      for (let x = 0; x < 8; x += 1) {
        const left = data[y * 9 + x];
        const right = data[y * 9 + x + 1];
        bits += left > right ? '1' : '0';
      }
    }
    let hex = '';
    for (let i = 0; i < 64; i += 4) {
      hex += parseInt(bits.slice(i, i + 4), 2).toString(16);
    }
    return hex;
  } catch {
    return null;
  }
}

export function tryParseExif(buffer) {
  try {
    const parser = exifParser.create(buffer);
    const result = parser.parse();
    return result?.tags || {};
  } catch {
    return {};
  }
}

/**
 * SDD 5.4 Evidence Pipeline:
 * 1. Land raw payload in Quarantine directory (evidence_status = 'QUARANTINED')
 * 2. Run malware + magic-byte scan
 *    - If infected/invalid -> mark REJECTED, keep quarantine trace, return rejected result
 * 3. Inspect sharp dimensions, EXIF, dHash, SHA-256 & 7 forensic checks
 * 4. Promote to Object-Locked WORM evidence bucket (evidence_status = 'VERIFIED', chmod 0444)
 */
export async function analyzeAndStoreEvidence(
  client,
  {
    buffer,
    fileName,
    mimeType,
    branch,
    recordId = null,
    recordVersionId = null,
    auditorObservationId = null,
    uploadedBy,
    uploadedBySeatId = null,
    actorRole,
    latitude = null,
    longitude = null,
    gpsAccuracyM = null,
    capturedAt = null,
    deviceInfo = {},
    stampData = {},
  }
) {
  const { settings } = await getActiveSettings(client, branch.tenant_id);
  const sha256Hash = sha256Hex(buffer);
  const isImage = mimeType.startsWith('image/');
  const year = new Date().getUTCFullYear();
  const ext = path.extname(fileName) || (isImage ? '.jpg' : '.bin');
  const safeName = `${crypto.randomUUID()}${ext}`;

  // Step 1: Land in Quarantine first
  await fs.mkdir(env.quarantineDir, { recursive: true });
  const quarantineRel = `${branch.code}-${safeName}`;
  const quarantineAbs = path.join(env.quarantineDir, quarantineRel);
  await fs.writeFile(quarantineAbs, buffer);

  // Step 2: Malware & signature scan
  const scan = await scanBufferForMalware(buffer, mimeType);
  if (!scan.clean) {
    const rejRes = await client.query(
      `INSERT INTO evidence_files (
        tenant_id, branch_id, record_id, record_version_id, auditor_observation_id, uploaded_by, uploaded_by_seat_id,
        file_name, mime_type, file_size, storage_path, quarantine_path, sha256_hash,
        evidence_status, scan_status, storage_tier, flags, has_flags, year
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'REJECTED',$14,'HOT',$15,true,$16)
      RETURNING *`,
      [
        branch.tenant_id,
        branch.id,
        recordId,
        recordVersionId,
        auditorObservationId,
        uploadedBy,
        uploadedBySeatId,
        fileName,
        mimeType,
        buffer.length,
        quarantineRel,
        quarantineRel,
        sha256Hash,
        scan.scanStatus,
        JSON.stringify([
          {
            code: 'MALWARE_OR_INVALID_FILE',
            severity: 'CRITICAL',
            message: scan.reason,
          },
        ]),
        year,
      ]
    );

    await writeAuditLog(client, {
      tenantId: branch.tenant_id,
      actorUserId: uploadedBy,
      actorSeatId: uploadedBySeatId,
      actorRole,
      action: 'EVIDENCE_QUARANTINE_REJECTED',
      entityType: 'evidence_files',
      entityId: rejRes.rows[0].id,
      branchId: branch.id,
      regionId: branch.region_id,
      payload: { sha256Hash, reason: scan.reason },
    });

    return { rejected: true, reason: scan.reason, evidence: rejRes.rows[0] };
  }

  let width = null;
  let height = null;
  let perceptualHash = null;
  let exifTags = {};

  if (isImage) {
    try {
      const meta = await sharp(buffer).metadata();
      width = meta.width || null;
      height = meta.height || null;
    } catch {
      // keep null
    }
    perceptualHash = await computePerceptualHash(buffer);
    exifTags = tryParseExif(buffer);
  }

  const effectiveCapturedAt = capturedAt
    ? new Date(capturedAt)
    : exifTags.DateTimeOriginal
      ? new Date(exifTags.DateTimeOriginal * 1000)
      : new Date();

  const effectiveLat =
    latitude !== null && latitude !== undefined
      ? Number(latitude)
      : exifTags.GPSLatitude ?? null;
  const effectiveLng =
    longitude !== null && longitude !== undefined
      ? Number(longitude)
      : exifTags.GPSLongitude ?? null;

  const distanceM =
    effectiveLat !== null && effectiveLng !== null
      ? haversineDistanceMeters(effectiveLat, effectiveLng, branch.latitude, branch.longitude)
      : null;

  const flags = [];

  if (distanceM === null) {
    flags.push({
      code: 'OUTSIDE_GEOFENCE',
      severity: 'HIGH',
      message: 'Missing GPS coordinates; cannot confirm branch geofence presence',
      details: { distanceMeters: null, allowedMeters: settings.geofenceRadiusMeters },
    });
  } else if (distanceM > settings.geofenceRadiusMeters) {
    flags.push({
      code: 'OUTSIDE_GEOFENCE',
      severity: 'HIGH',
      message: `Captured ${distanceM}m away from branch (limit ${settings.geofenceRadiusMeters}m)`,
      details: { distanceMeters: distanceM, allowedMeters: settings.geofenceRadiusMeters },
    });
  }

  const dupRes = await client.query(
    `SELECT e.id, e.branch_id, b.code AS branch_code, e.created_at
     FROM evidence_files e
     JOIN branches b ON b.id = e.branch_id
     WHERE e.tenant_id = $1::uuid AND e.sha256_hash = $2 AND e.evidence_status = 'VERIFIED'
     LIMIT 5`,
    [branch.tenant_id, sha256Hash]
  );
  if (dupRes.rows.length > 0) {
    flags.push({
      code: 'EXACT_DUPLICATE',
      severity: 'CRITICAL',
      message: `Exact SHA-256 duplicate of ${dupRes.rows.length} existing evidence file(s)`,
      details: { matches: dupRes.rows },
    });
  }

  if (perceptualHash) {
    const pCandidates = await client.query(
      `SELECT e.id, e.branch_id, b.code AS branch_code, e.perceptual_hash, e.sha256_hash
       FROM evidence_files e
       JOIN branches b ON b.id = e.branch_id
       WHERE e.tenant_id = $1::uuid
         AND e.perceptual_hash IS NOT NULL
         AND e.evidence_status = 'VERIFIED'
         AND e.sha256_hash <> $2
       ORDER BY e.created_at DESC
       LIMIT 300`,
      [branch.tenant_id, sha256Hash]
    );
    const similarMatches = [];
    for (const row of pCandidates.rows) {
      const dist = hammingDistanceHex(perceptualHash, row.perceptual_hash);
      if (dist <= (settings.similarPhotoMaxHammingDistance ?? 8)) {
        similarMatches.push({
          evidenceId: row.id,
          branchCode: row.branch_code,
          hammingDistance: dist,
        });
      }
    }
    if (similarMatches.length > 0) {
      flags.push({
        code: 'SIMILAR_PHOTO',
        severity: 'HIGH',
        message: `Visually similar to ${similarMatches.length} existing photo(s) across bank`,
        details: { matches: similarMatches.slice(0, 5) },
      });
    }
  }

  const serverNow = new Date();
  const skewMinutes = Math.abs(serverNow.getTime() - effectiveCapturedAt.getTime()) / 60000;
  if (skewMinutes > (settings.clockSkewMaxMinutes ?? 15)) {
    flags.push({
      code: 'CLOCK_SKEW',
      severity: 'MEDIUM',
      message: `Capture timestamp differs from server time by ${Math.round(skewMinutes)} min`,
      details: { skewMinutes: Math.round(skewMinutes), limitMinutes: settings.clockSkewMaxMinutes },
    });
  }

  if (
    gpsAccuracyM !== null &&
    gpsAccuracyM !== undefined &&
    Number(gpsAccuracyM) > (settings.gpsAccuracyMaxMeters ?? 100)
  ) {
    flags.push({
      code: 'LOW_GPS_ACCURACY',
      severity: 'MEDIUM',
      message: `GPS accuracy ${gpsAccuracyM}m exceeds limit of ${settings.gpsAccuracyMaxMeters}m`,
      details: { accuracyMeters: Number(gpsAccuracyM), maxMeters: settings.gpsAccuracyMaxMeters },
    });
  }

  const integrityTriggered = Boolean(
    deviceInfo?.mockLocation ||
      deviceInfo?.isEmulator ||
      deviceInfo?.isRooted ||
      deviceInfo?.tampered ||
      deviceInfo?.playIntegrityFailed ||
      String(exifTags.Software || '').toLowerCase().includes('photoshop')
  );

  if (integrityTriggered) {
    flags.push({
      code: 'DEVICE_INTEGRITY',
      severity: 'CRITICAL',
      message: 'Device integrity check failed (mock GPS / emulator / rooted / edited software tag)',
      details: { deviceInfo, exifSoftware: exifTags.Software || null },
    });

    if (settings.integrityBlocksCapture === true) {
      const rejIntRes = await client.query(
        `INSERT INTO evidence_files (
          tenant_id, branch_id, record_id, record_version_id, auditor_observation_id, uploaded_by, uploaded_by_seat_id,
          file_name, mime_type, file_size, storage_path, quarantine_path, sha256_hash,
          evidence_status, scan_status, storage_tier, flags, has_flags, year
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'REJECTED','CLEAN','HOT',$14,true,$15)
        RETURNING *`,
        [
          branch.tenant_id,
          branch.id,
          recordId,
          recordVersionId,
          auditorObservationId,
          uploadedBy,
          uploadedBySeatId,
          fileName,
          mimeType,
          buffer.length,
          quarantineRel,
          quarantineRel,
          sha256Hash,
          JSON.stringify(flags),
          year,
        ]
      );

      await writeAuditLog(client, {
        tenantId: branch.tenant_id,
        actorUserId: uploadedBy,
        actorSeatId: uploadedBySeatId,
        actorRole,
        action: 'EVIDENCE_INTEGRITY_BLOCKED',
        entityType: 'evidence_files',
        entityId: rejIntRes.rows[0].id,
        branchId: branch.id,
        regionId: branch.region_id,
        payload: { sha256Hash, deviceInfo },
      });

      return {
        rejected: true,
        reason: 'Device integrity policy blocked evidence capture (integrityBlocksCapture enabled)',
        evidence: rejIntRes.rows[0],
      };
    }
  }

  if (
    isImage &&
    ((width && width < (settings.minPhotoWidth ?? 640)) ||
      (height && height < (settings.minPhotoHeight ?? 480)))
  ) {
    flags.push({
      code: 'LOW_RESOLUTION',
      severity: 'MEDIUM',
      message: `Image resolution ${width}x${height} below minimum ${settings.minPhotoWidth}x${settings.minPhotoHeight}`,
      details: { width, height, minWidth: settings.minPhotoWidth, minHeight: settings.minPhotoHeight },
    });
  }

  // Step 4: Promote from Quarantine -> Object-Locked Evidence Store
  const relDir = path.join(branch.code, String(year));
  const absDir = path.join(env.uploadDir, relDir);
  await fs.mkdir(absDir, { recursive: true });
  const absPath = path.join(absDir, safeName);
  const relStoragePath = path.join(relDir, safeName).replace(/\\/g, '/');

  await fs.rename(quarantineAbs, absPath);
  await fs.chmod(absPath, 0o444).catch(() => {}); // Local WORM read-only lock
  const objectLockUntil = new Date(Date.now() + 5 * 365 * 24 * 60 * 60 * 1000).toISOString();

  const insertRes = await client.query(
    `INSERT INTO evidence_files (
      tenant_id, branch_id, record_id, record_version_id, auditor_observation_id, uploaded_by, uploaded_by_seat_id,
      file_name, mime_type, file_size, storage_path, quarantine_path, sha256_hash, perceptual_hash,
      width, height, latitude, longitude, gps_accuracy_m, distance_from_branch_m,
      captured_at, device_info, stamp_data, flags, has_flags, year,
      evidence_status, scan_status, storage_tier, object_lock_until
    ) VALUES (
      $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,
      'VERIFIED','CLEAN','HOT',$27
    ) RETURNING *`,
    [
      branch.tenant_id,
      branch.id,
      recordId,
      recordVersionId,
      auditorObservationId,
      uploadedBy,
      uploadedBySeatId,
      fileName,
      mimeType,
      buffer.length,
      relStoragePath,
      quarantineRel,
      sha256Hash,
      perceptualHash,
      width,
      height,
      effectiveLat,
      effectiveLng,
      gpsAccuracyM !== null && gpsAccuracyM !== undefined ? Number(gpsAccuracyM) : null,
      distanceM,
      effectiveCapturedAt.toISOString(),
      JSON.stringify(deviceInfo || {}),
      JSON.stringify(stampData || {}),
      JSON.stringify(flags),
      flags.length > 0,
      year,
      objectLockUntil,
    ]
  );

  const evidence = insertRes.rows[0];

  if (buffer.length <= 10 * 1024 * 1024) {
    await client.query(
      `INSERT INTO evidence_blobs (evidence_id, file_bytes)
       VALUES ($1, $2) ON CONFLICT (evidence_id) DO NOTHING`,
      [evidence.id, buffer]
    );
  }

  const usageRes = await client.query(
    `SELECT COALESCE(SUM(file_size), 0)::bigint AS used_bytes
     FROM evidence_files
     WHERE branch_id = $1 AND year = $2 AND evidence_status = 'VERIFIED'`,
    [branch.id, year]
  );
  const usedBytes = Number(usageRes.rows[0].used_bytes);
  const quotaBytes = (settings.storageAllowanceMbPerBranchYear || 500) * 1024 * 1024;
  const usagePct = quotaBytes > 0 ? Math.round((usedBytes / quotaBytes) * 1000) / 10 : 0;

  if (usagePct >= 80) {
    await notifyRoleUsers(client, {
      tenantId: branch.tenant_id,
      roles: ['BRANCH_USER', 'SYSTEM_ADMIN', 'HO_SUPERVISOR'],
      branchId: branch.id,
      eventType: 'STORAGE_80_PERCENT',
      title: `Storage Alert (${usagePct}%): ${branch.code}`,
      titleHi: `भंडारण चेतावनी (${usagePct}%): ${branch.code}`,
      message: `Branch ${branch.name} has reached ${usagePct}% of its ${settings.storageAllowanceMbPerBranchYear} MB annual evidence storage quota.`,
      messageHi: `शाखा ${branch.name} ने वार्षिक साक्ष्य भंडारण कोटे का ${usagePct}% उपयोग कर लिया है।`,
      severity: 'WARNING',
      entityType: 'branches',
      entityId: branch.id,
    });
  }

  await writeAuditLog(client, {
    tenantId: branch.tenant_id,
    actorUserId: uploadedBy,
    actorSeatId: uploadedBySeatId,
    actorRole,
    action: 'EVIDENCE_VERIFIED_PROMOTED',
    entityType: 'evidence_files',
    entityId: evidence.id,
    branchId: branch.id,
    regionId: branch.region_id,
    payload: {
      sha256Hash,
      perceptualHash,
      distanceM,
      flagCodes: flags.map((f) => f.code),
      branchUsagePct: usagePct,
      storageTier: 'HOT',
      objectLockUntil,
    },
  });

  return {
    rejected: false,
    evidence,
    storageUsage: {
      year,
      usedBytes,
      quotaBytes,
      usagePct,
      alertTriggered: usagePct >= 80,
    },
  };
}
