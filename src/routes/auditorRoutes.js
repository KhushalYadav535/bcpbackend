import express from 'express';
import { z } from 'zod';
import { query, withTransaction } from '../db/pool.js';
import { asyncHandler, AppError } from '../utils/errors.js';
import { haversineDistanceMeters } from '../utils/geo.js';
import { generateOtp, hashOtp } from '../utils/crypto.js';
import { env } from '../config/env.js';
import { getActiveSettings } from '../services/settingsService.js';
import { writeAuditLog } from '../services/auditService.js';
import { createNotification, notifyRoleUsers } from '../services/notificationService.js';
import { enforceIdempotency } from '../middleware/idempotency.js';
import {
  assertBranchInScope,
  buildBranchScopeClause,
  requireAuth,
  requireRoles,
  requireTenantContext,
} from '../middleware/auth.js';
import { buildSignedEvidenceUrl } from '../utils/evidenceSigning.js';

const router = express.Router();
router.use(requireAuth, requireTenantContext);

// 1. Auditor Coverage & Assignments Matrix
router.get(
  '/coverage',
  requireAuth,
  asyncHandler(async (req, res) => {
    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);

    const rowsRes = await query(
      `SELECT b.id AS branch_id, b.code AS branch_code, b.name AS branch_name, b.latitude, b.longitude,
              r.code AS region_code, r.name AS region_name,
              aa.id AS assignment_id, aa.auditor_user_id, aa.valid_from, aa.valid_to,
              (aa.id IS NOT NULL AND aa.valid_from <= CURRENT_DATE AND aa.valid_to >= CURRENT_DATE) AS assignment_currently_valid,
              u.full_name AS auditor_name, u.employee_code AS auditor_code,
              (SELECT row_to_json(v) FROM (
                SELECT * FROM auditor_visits av
                WHERE av.branch_id = b.id
                ORDER BY av.started_at DESC LIMIT 1
              ) v) AS latest_visit,
              (SELECT COUNT(*)::int FROM auditor_observations ao WHERE ao.branch_id = b.id AND ao.ho_decision = 'PENDING') AS pending_observations
       FROM branches b
       JOIN regions r ON r.id = b.region_id
       LEFT JOIN auditor_assignments aa ON aa.branch_id = b.id AND aa.is_active = true
       LEFT JOIN users u ON u.id = aa.auditor_user_id
       WHERE b.is_active = true AND ${scope.clause}
       ORDER BY b.code`,
      params
    );

    const coverage = rowsRes.rows.map((row) => {
      let coverageStatus = 'NO_AUDITOR';
      const activeAssignment = Boolean(row.assignment_currently_valid);

      if (row.latest_visit?.status === 'IN_PROGRESS') {
        coverageStatus = 'VISIT_IN_PROGRESS';
      } else if (!row.assignment_id || !activeAssignment) {
        coverageStatus = row.latest_visit ? 'OVERDUE' : 'NO_AUDITOR';
      } else if (!row.latest_visit) {
        coverageStatus = 'NEVER_VISITED';
      } else {
        const lastVisitDays =
          (Date.now() - new Date(row.latest_visit.closed_at || row.latest_visit.started_at).getTime()) /
          86400000;
        coverageStatus = lastVisitDays > 90 ? 'OVERDUE' : 'VISITED';
      }

      return { ...row, coverageStatus };
    });

    const auditorsRes = await query(
      `SELECT DISTINCT u.id, u.employee_code, u.full_name, u.email, ur.valid_from, ur.valid_to
       FROM users u
       JOIN user_roles ur ON ur.user_id = u.id
       WHERE u.tenant_id = $1::uuid
         AND ur.role = 'AUDITOR' AND ur.is_active = true AND u.is_active = true
         AND ur.valid_from <= CURRENT_DATE AND (ur.valid_to IS NULL OR ur.valid_to >= CURRENT_DATE)
       ORDER BY u.full_name`,
      [req.auth.tenantId]
    );

    res.json({ coverage, auditors: auditorsRes.rows });
  })
);

// 2. Single / Bulk Auditor Assignment (blocks reassignment while visit is open)
router.post(
  '/assignments',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      branchIds: z.array(z.string().uuid()).min(1),
      auditorUserId: z.string().uuid(),
      validFrom: z.string(),
      validTo: z.string(),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const roleCheck = await client.query(
        `SELECT 1 FROM user_roles ur
         JOIN users u ON u.id = ur.user_id
         WHERE ur.user_id = $1 AND u.tenant_id = $2::uuid
           AND ur.role = 'AUDITOR' AND ur.is_active = true AND u.is_active = true
           AND ur.valid_from <= CURRENT_DATE AND (ur.valid_to IS NULL OR ur.valid_to >= CURRENT_DATE)`,
        [body.auditorUserId, req.auth.tenantId]
      );
      if (roleCheck.rows.length === 0) {
        throw new AppError(400, 'Selected user does not hold an active AUDITOR role in this tenant', 'NOT_AUDITOR');
      }

      const assigned = [];
      for (const branchId of body.branchIds) {
        await assertBranchInScope(req.auth, branchId, client);
        const openVisit = await client.query(
          "SELECT id FROM auditor_visits WHERE branch_id = $1 AND status = 'IN_PROGRESS' LIMIT 1",
          [branchId]
        );
        if (openVisit.rows.length > 0) {
          throw new AppError(
            409,
            `Reassignment blocked: branch ${branchId} currently has an open audit visit`,
            'VISIT_OPEN_BLOCK'
          );
        }

        await client.query(
          'UPDATE auditor_assignments SET is_active = false WHERE branch_id = $1 AND is_active = true',
          [branchId]
        );
        const ins = await client.query(
          `INSERT INTO auditor_assignments (tenant_id, branch_id, auditor_user_id, valid_from, valid_to, is_active, assigned_by)
           VALUES ($1,$2,$3,$4::date,$5::date,true,$6)
           RETURNING *`,
          [req.auth.tenantId, branchId, body.auditorUserId, body.validFrom, body.validTo, req.auth.user.id]
        );
        assigned.push(ins.rows[0]);

        await writeAuditLog(client, {
          tenantId: req.auth.tenantId,
          actorUserId: req.auth.user.id,
          actorRole: req.auth.activeRole,
          action: 'AUDITOR_ASSIGNED',
          entityType: 'auditor_assignments',
          entityId: ins.rows[0].id,
          branchId,
          ipAddress: req.ip,
          payload: { auditorUserId: body.auditorUserId, validFrom: body.validFrom, validTo: body.validTo },
        });
      }

      await createNotification(client, {
        userId: body.auditorUserId,
        tenantId: req.auth.tenantId,
        eventType: 'AUDITOR_ASSIGNED',
        title: `Assigned to ${body.branchIds.length} Branch(es) for Audit`,
        titleHi: `ऑडिट के लिए ${body.branchIds.length} शाखा(ओं) का असाइनमेंट`,
        message: `You have been assigned to audit ${body.branchIds.length} branch(es) from ${body.validFrom} to ${body.validTo}.`,
        messageHi: `आपको ${body.validFrom} से ${body.validTo} तक ${body.branchIds.length} शाखा(ओं) के ऑडिट के लिए नियुक्त किया गया है।`,
        severity: 'INFO',
      });

      return { assigned };
    });

    res.status(201).json(out);
  })
);

// 3. Download Offline Visit Pack
router.get(
  '/branches/:branchId/offline-pack',
  requireAuth,
  requireRoles('AUDITOR', 'HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const { branchId } = req.params;
    await assertBranchInScope(req.auth, branchId);

    const branchRes = await query(
      `SELECT b.*, r.name AS region_name, r.code AS region_code
       FROM branches b JOIN regions r ON r.id = b.region_id WHERE b.id = $1`,
      [branchId]
    );
    const recordsRes = await query(
      `SELECT cr.*, p.code AS parameter_code, p.category, p.category_hi, pv.title, pv.title_hi,
              pv.guidance_text, pv.guidance_text_hi, pv.sample_photo_url, pv.is_critical, pv.fields_schema,
              rv.response_type AS latest_response_type, rv.field_responses AS latest_field_responses,
              rv.submitted_at AS latest_submitted_at,
              rd_latest.decision_type AS last_decision_type,
              rd_latest.reason_code AS last_return_reason_code,
              rd_latest.comment AS last_decision_comment,
              rd_latest.decided_at AS last_decided_at
       FROM compliance_records cr
       JOIN parameters p ON p.id = cr.parameter_id
       JOIN parameter_versions pv ON pv.id = cr.current_parameter_version_id
       LEFT JOIN record_versions rv ON rv.id = cr.latest_version_id
       LEFT JOIN LATERAL (
         SELECT decision_type, reason_code, comment, decided_at
         FROM record_decisions
         WHERE record_id = cr.id
         ORDER BY decided_at DESC LIMIT 1
       ) rd_latest ON true
       WHERE cr.branch_id = $1
       ORDER BY p.category, p.code`,
      [branchId]
    );
    const obsRes = await query(
      'SELECT * FROM auditor_observations WHERE branch_id = $1 ORDER BY created_at DESC LIMIT 50',
      [branchId]
    );

    await withTransaction((client) =>
      writeAuditLog(client, {
        tenantId: req.auth.tenantId,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'OFFLINE_VISIT_PACK_DOWNLOADED',
        entityType: 'branches',
        entityId: branchId,
        branchId,
        ipAddress: req.ip,
      })
    );

    res.json({
      generatedAt: new Date().toISOString(),
      serverTime: new Date().toISOString(),
      branch: branchRes.rows[0],
      records: recordsRes.rows,
      pastObservations: obsRes.rows,
    });
  })
);

// 4. Start Visit (Geofenced to Branch!)
router.post(
  '/visits/start',
  requireAuth,
  requireRoles('AUDITOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      branchId: z.string().uuid(),
      latitude: z.number(),
      longitude: z.number(),
    });
    const { branchId, latitude, longitude } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      await assertBranchInScope(req.auth, branchId, client);
      const branchRes = await client.query('SELECT * FROM branches WHERE id = $1', [branchId]);
      const branch = branchRes.rows[0];
      if (!branch) throw new AppError(404, 'Branch not found', 'NOT_FOUND');

      const { settings } = await getActiveSettings(client, branch.tenant_id);
      const distanceM = haversineDistanceMeters(
        latitude,
        longitude,
        branch.latitude,
        branch.longitude
      );
      if (distanceM === null || distanceM > settings.geofenceRadiusMeters) {
        throw new AppError(
          403,
          `Visit start blocked: you are ${distanceM}m from branch (geofence limit is ${settings.geofenceRadiusMeters}m)`,
          'OUTSIDE_BRANCH_GEOFENCE',
          { distanceM, allowedMeters: settings.geofenceRadiusMeters }
        );
      }

      const existingOpen = await client.query(
        "SELECT id FROM auditor_visits WHERE branch_id = $1 AND status = 'IN_PROGRESS' LIMIT 1",
        [branchId]
      );
      if (existingOpen.rows.length > 0) {
        throw new AppError(409, 'An audit visit is already in progress for this branch', 'VISIT_ALREADY_OPEN');
      }

      const assignRes = await client.query(
        `SELECT * FROM auditor_assignments
         WHERE branch_id = $1 AND auditor_user_id = $2 AND is_active = true
           AND valid_from <= CURRENT_DATE AND valid_to >= CURRENT_DATE
         LIMIT 1`,
        [branchId, req.auth.user.id]
      );
      const assignment = assignRes.rows[0];
      if (!assignment && !['SYSTEM_ADMIN', 'SUPER_ADMIN'].includes(req.auth.activeRole)) {
        throw new AppError(403, 'No valid active auditor assignment for this branch', 'ASSIGNMENT_EXPIRED');
      }

      const visitIns = await client.query(
        `INSERT INTO auditor_visits (
          tenant_id, branch_id, auditor_user_id, auditor_seat_id, assignment_id, status, start_latitude, start_longitude, start_distance_m
        ) VALUES ($1,$2,$3,$4,$5,'IN_PROGRESS',$6,$7,$8)
        RETURNING *`,
        [branch.tenant_id, branchId, req.auth.user.id, req.auth.activeSeatId || null, assignment?.id || null, latitude, longitude, distanceM]
      );

      await writeAuditLog(client, {
        tenantId: branch.tenant_id,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: 'AUDITOR_VISIT_STARTED',
        entityType: 'auditor_visits',
        entityId: visitIns.rows[0].id,
        branchId,
        regionId: branch.region_id,
        ipAddress: req.ip,
        payload: { distanceM, latitude, longitude },
      });

      return { visit: visitIns.rows[0] };
    });

    res.status(201).json(out);
  })
);

// 5. Request OTP to Close Audit Visit
router.post(
  '/visits/:visitId/close-otp',
  requireAuth,
  requireRoles('AUDITOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const visitRes = await query(
      'SELECT * FROM auditor_visits WHERE id = $1 AND tenant_id = $2::uuid',
      [req.params.visitId, req.auth.tenantId]
    );
    const visit = visitRes.rows[0];
    if (!visit || visit.status !== 'IN_PROGRESS') {
      throw new AppError(404, 'Open audit visit not found', 'NOT_FOUND');
    }
    await assertBranchInScope(req.auth, visit.branch_id);

    const out = await withTransaction(async (client) => {
      const { settings } = await getActiveSettings(client, visit.tenant_id);
      const otpCode = generateOtp(6);
      const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1000);
      const ch = await client.query(
        `INSERT INTO otp_challenges (user_id, identifier, purpose, otp_hash, demo_code, target_ref_id, expires_at)
         VALUES ($1,$2,'VISIT_CLOSE',$3,$4,$5,$6)
         RETURNING id, expires_at`,
        [req.auth.user.id, req.auth.user.email, hashOtp(otpCode), otpCode, visit.id, expiresAt]
      );

      await createNotification(client, {
        userId: req.auth.user.id,
        tenantId: visit.tenant_id,
        eventType: 'OTP',
        title: 'Audit Visit Close OTP',
        titleHi: 'ऑडिट विजिट क्लोज़ ओटीपी',
        message: `Use OTP ${otpCode} to sign off and freeze observations for your branch audit visit.`,
        messageHi: `ऑडिट विजिट बंद करने और अवलोकनों को फ्रीज़ करने के लिए OTP ${otpCode} दर्ज करें।`,
        severity: 'URGENT',
        entityType: 'auditor_visits',
        entityId: visit.id,
        forceImmediate: true,
      });

      return {
        challengeId: ch.rows[0].id,
        expiresAt: ch.rows[0].expires_at,
        devOtpHint: env.showDevOtpHint ? otpCode : undefined,
      };
    });

    res.json(out);
  })
);

// 6. Close Audit Visit with Summary + OTP (Freezes all observations!)
router.post(
  '/visits/:visitId/close',
  requireAuth,
  requireRoles('AUDITOR', 'SYSTEM_ADMIN'),
  asyncHandler(async (req, res) => {
    const schema = z.object({
      challengeId: z.string().uuid(),
      otp: z.string().min(4),
      closingSummary: z.string().min(10),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const visitRes = await client.query(
        `SELECT av.*, b.region_id, b.code AS branch_code
         FROM auditor_visits av
         JOIN branches b ON b.id = av.branch_id
         WHERE av.id = $1 AND av.tenant_id = $2::uuid FOR UPDATE`,
        [req.params.visitId, req.auth.tenantId]
      );
      const visit = visitRes.rows[0];
      if (!visit || visit.status !== 'IN_PROGRESS') {
        throw new AppError(404, 'Open audit visit not found', 'NOT_FOUND');
      }
      await assertBranchInScope(req.auth, visit.branch_id, client);

      const chRes = await client.query(
        `SELECT * FROM otp_challenges
         WHERE id = $1 AND purpose = 'VISIT_CLOSE' AND target_ref_id = $2
           AND consumed_at IS NULL AND expires_at > NOW()`,
        [body.challengeId, visit.id]
      );
      const ch = chRes.rows[0];
      if (!ch || ch.otp_hash !== hashOtp(body.otp)) {
        throw new AppError(400, 'Invalid or expired visit close OTP', 'INVALID_OTP');
      }
      await client.query('UPDATE otp_challenges SET consumed_at = NOW() WHERE id = $1', [ch.id]);

      const closedVisitRes = await client.query(
        `UPDATE auditor_visits
         SET status = 'CLOSED', closed_at = NOW(), closing_summary = $2, close_otp_verified = true
         WHERE id = $1
         RETURNING *`,
        [visit.id, body.closingSummary]
      );

      const frozenRes = await client.query(
        'UPDATE auditor_observations SET is_frozen = true WHERE visit_id = $1 RETURNING id',
        [visit.id]
      );

      await notifyRoleUsers(client, {
        tenantId: visit.tenant_id,
        roles: ['HO_SUPERVISOR', 'RO_CHECKER', 'BRANCH_USER'],
        branchId: visit.branch_id,
        regionId: visit.region_id,
        eventType: 'VISIT_CLOSED',
        title: `Audit Visit Closed: ${visit.branch_code}`,
        titleHi: `ऑडिट विजिट पूर्ण: ${visit.branch_code}`,
        message: `Auditor closed visit (${frozenRes.rows.length} observations frozen). Summary: ${body.closingSummary}`,
        messageHi: `ऑडिटर ने विजिट समाप्त की (${frozenRes.rows.length} अवलोकन लॉक)।`,
        severity: 'INFO',
        entityType: 'auditor_visits',
        entityId: visit.id,
      });

      await writeAuditLog(client, {
        tenantId: visit.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'AUDITOR_VISIT_CLOSED',
        entityType: 'auditor_visits',
        entityId: visit.id,
        branchId: visit.branch_id,
        regionId: visit.region_id,
        ipAddress: req.ip,
        payload: { frozenObservationCount: frozenRes.rows.length, closingSummary: body.closingSummary },
      });

      return { visit: closedVisitRes.rows[0], frozenCount: frozenRes.rows.length };
    });

    res.json(out);
  })
);

// 7. List Visits, Observations & Post-Freeze Clarifications
router.get(
  '/observations',
  requireAuth,
  asyncHandler(async (req, res) => {
    const params = [];
    const scope = buildBranchScopeClause(req.auth, 'b', params);
    const conds = [scope.clause];
    if (req.query.branchId) {
      params.push(req.query.branchId);
      conds.push(`ao.branch_id = $${params.length}::uuid`);
    }
    if (req.query.visitId) {
      params.push(req.query.visitId);
      conds.push(`ao.visit_id = $${params.length}::uuid`);
    }
    if (req.query.hoDecision) {
      params.push(req.query.hoDecision);
      conds.push(`ao.ho_decision = $${params.length}`);
    }

    const obsRes = await query(
      `SELECT ao.*, b.code AS branch_code, b.name AS branch_name, r.name AS region_name,
              cr.record_code, u.full_name AS auditor_name, ud.full_name AS ho_decided_by_name,
              av.status AS visit_status, av.started_at AS visit_started_at, av.closed_at AS visit_closed_at,
              COALESCE((
                SELECT json_agg(jsonb_build_object(
                  'id', aoc.id,
                  'author_name', ua.full_name,
                  'author_role', aoc.author_role,
                  'note', aoc.note,
                  'created_at', aoc.created_at
                ) ORDER BY aoc.created_at ASC)
                FROM auditor_observation_clarifications aoc
                JOIN users ua ON ua.id = aoc.author_id
                WHERE aoc.observation_id = ao.id
              ), '[]'::json) AS clarifications
       FROM auditor_observations ao
       JOIN branches b ON b.id = ao.branch_id
       JOIN regions r ON r.id = b.region_id
       JOIN auditor_visits av ON av.id = ao.visit_id
       JOIN users u ON u.id = ao.auditor_user_id
       LEFT JOIN compliance_records cr ON cr.id = ao.record_id
       LEFT JOIN users ud ON ud.id = ao.ho_decided_by
       WHERE ${conds.join(' AND ')}
       ORDER BY
         CASE WHEN ao.severity = 'SERIOUS' THEN 0 ELSE 1 END,
         ao.created_at DESC`,
      params
    );

    const visitsRes = await query(
      `SELECT av.*, b.code AS branch_code, b.name AS branch_name, u.full_name AS auditor_name
       FROM auditor_visits av
       JOIN branches b ON b.id = av.branch_id
       JOIN users u ON u.id = av.auditor_user_id
       WHERE ${scope.clause}
       ORDER BY av.started_at DESC LIMIT 50`,
      params.slice(0, scope.params.length)
    );

    const observations = obsRes.rows.map((row) => {
      const evIds = Array.isArray(row.evidence_ids) ? row.evidence_ids : [];
      return {
        ...row,
        evidenceSignedUrls: evIds.map((eid) => ({
          id: eid,
          signedUrl: buildSignedEvidenceUrl({
            evidenceId: eid,
            tenantId: req.auth.tenantId,
            userId: req.auth.user.id,
            seatId: req.auth.activeSeatId,
          }),
        })),
      };
    });

    res.json({ observations, visits: visitsRes.rows });
  })
);

// 8. Create Auditor Observation (Never changes record directly; serious raises immediate alert!)
router.post(
  '/observations',
  requireAuth,
  requireRoles('AUDITOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      visitId: z.string().uuid(),
      recordId: z.string().uuid().optional().nullable(),
      severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'SERIOUS']),
      title: z.string().min(4),
      description: z.string().min(5),
      evidenceIds: z.array(z.string().uuid()).default([]),
    });
    const body = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const visitRes = await client.query(
        `SELECT av.*, b.region_id, b.code AS branch_code
         FROM auditor_visits av
         JOIN branches b ON b.id = av.branch_id
         WHERE av.id = $1 AND av.tenant_id = $2::uuid`,
        [body.visitId, req.auth.tenantId]
      );
      const visit = visitRes.rows[0];
      if (!visit) throw new AppError(404, 'Audit visit not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, visit.branch_id, client);
      if (visit.status !== 'IN_PROGRESS') {
        throw new AppError(400, 'Visit is closed; observations are frozen', 'VISIT_CLOSED');
      }

      const ins = await client.query(
        `INSERT INTO auditor_observations (
          tenant_id, visit_id, branch_id, record_id, auditor_user_id, auditor_seat_id, severity, title, description, evidence_ids
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        RETURNING *`,
        [
          visit.tenant_id,
          visit.id,
          visit.branch_id,
          body.recordId || null,
          req.auth.user.id,
          req.auth.activeSeatId || null,
          body.severity,
          body.title,
          body.description,
          JSON.stringify(body.evidenceIds),
        ]
      );
      const obs = ins.rows[0];

      if (body.evidenceIds.length > 0) {
        await client.query(
          'UPDATE evidence_files SET auditor_observation_id = $1 WHERE id = ANY($2::uuid[]) AND tenant_id = $3::uuid',
          [obs.id, body.evidenceIds, visit.tenant_id]
        );
      }

      if (body.severity === 'SERIOUS') {
        await notifyRoleUsers(client, {
          tenantId: visit.tenant_id,
          roles: ['HO_SUPERVISOR', 'RO_CHECKER'],
          regionId: visit.region_id,
          eventType: 'SERIOUS_OBSERVATION',
          title: `SERIOUS Audit Observation: ${visit.branch_code}`,
          titleHi: `गंभीर ऑडिट अवलोकन: ${visit.branch_code}`,
          message: `Serious finding reported during active visit at ${visit.branch_code}: ${body.title}`,
          messageHi: `${visit.branch_code} के ऑडिट में गंभीर त्रुटि दर्ज: ${body.title}`,
          severity: 'CRITICAL',
          entityType: 'auditor_observations',
          entityId: obs.id,
        });
      }

      await writeAuditLog(client, {
        tenantId: visit.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'AUDITOR_OBSERVATION_LOGGED',
        entityType: 'auditor_observations',
        entityId: obs.id,
        branchId: visit.branch_id,
        regionId: visit.region_id,
        ipAddress: req.ip,
        payload: { severity: body.severity, recordId: body.recordId, title: body.title },
      });

      return { observation: obs };
    });

    res.status(201).json(out);
  })
);

// 9. Post-Freeze Observation Clarification (Append-Only Linked Note)
router.post(
  '/observations/:id/clarifications',
  requireAuth,
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({ note: z.string().min(3) });
    const { note } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const obsRes = await client.query(
        `SELECT ao.*, b.region_id FROM auditor_observations ao JOIN branches b ON b.id = ao.branch_id WHERE ao.id = $1`,
        [req.params.id]
      );
      const obs = obsRes.rows[0];
      if (!obs) throw new AppError(404, 'Observation not found', 'NOT_FOUND');
      await assertBranchInScope(req.auth, obs.branch_id, client);

      const ins = await client.query(
        `INSERT INTO auditor_observation_clarifications (observation_id, author_id, author_role, note)
         VALUES ($1,$2,$3,$4) RETURNING *`,
        [obs.id, req.auth.user.id, req.auth.activeRole, note]
      );

      await writeAuditLog(client, {
        tenantId: obs.tenant_id,
        actorUserId: req.auth.user.id,
        actorRole: req.auth.activeRole,
        action: 'OBSERVATION_CLARIFICATION_ADDED',
        entityType: 'auditor_observation_clarifications',
        entityId: ins.rows[0].id,
        branchId: obs.branch_id,
        regionId: obs.region_id,
        ipAddress: req.ip,
        payload: { observationId: obs.id },
      });

      return { clarification: ins.rows[0] };
    });

    res.status(201).json(out);
  })
);

// 10. HO Decision on Auditor Observation (via bcp.auditor_act_on_record)
router.post(
  '/observations/:id/ho-decide',
  requireAuth,
  requireRoles('HO_SUPERVISOR', 'SYSTEM_ADMIN'),
  enforceIdempotency,
  asyncHandler(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['NOTED', 'FORWARDED_TO_BRANCH', 'REFERRED_TO_RO', 'CLOSED']),
      comment: z.string().min(3),
    });
    const { decision, comment } = schema.parse(req.body);

    const out = await withTransaction(async (client) => {
      const obsRes = await client.query(
        `SELECT ao.*, b.region_id, b.code AS branch_code
         FROM auditor_observations ao
         JOIN branches b ON b.id = ao.branch_id
         WHERE ao.id = $1 AND ao.tenant_id = $2::uuid FOR UPDATE`,
        [req.params.id, req.auth.tenantId]
      );
      const obs = obsRes.rows[0];
      if (!obs) throw new AppError(404, 'Observation not found', 'NOT_FOUND');

      const upd = await client.query(
        `UPDATE auditor_observations
         SET ho_decision = $2, ho_decided_by = $3, ho_decided_by_seat_id = $4, ho_decision_comment = $5, ho_decided_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [obs.id, decision, req.auth.user.id, req.auth.activeSeatId || null, comment]
      );

      let recordUpdated = false;
      if (obs.record_id && (decision === 'FORWARDED_TO_BRANCH' || decision === 'REFERRED_TO_RO')) {
        const actRes = await client.query(
          `SELECT bcp.auditor_act_on_record($1::uuid, $2::uuid, $3::varchar, $4::varchar, $5::text, $6::uuid) AS updated`,
          [obs.record_id, req.auth.user.id, req.auth.activeRole, decision, comment, req.auth.activeSeatId || null]
        );
        recordUpdated = Boolean(actRes.rows[0]?.updated);
      }

      await notifyRoleUsers(client, {
        tenantId: obs.tenant_id,
        roles:
          decision === 'FORWARDED_TO_BRANCH'
            ? ['BRANCH_USER']
            : decision === 'REFERRED_TO_RO'
              ? ['RO_CHECKER']
              : ['AUDITOR'],
        branchId: obs.branch_id,
        regionId: obs.region_id,
        eventType: 'OBSERVATION_DECIDED',
        title: `HO Decision on Audit Observation: ${decision}`,
        titleHi: `ऑडिट अवलोकन पर मुख्यालय निर्णय: ${decision}`,
        message: `${obs.title} (${obs.branch_code}): ${comment}`,
        messageHi: `${obs.title}: ${comment}`,
        severity: decision === 'NOTED' || decision === 'CLOSED' ? 'INFO' : 'URGENT',
        entityType: 'auditor_observations',
        entityId: obs.id,
      });

      await writeAuditLog(client, {
        tenantId: obs.tenant_id,
        actorUserId: req.auth.user.id,
        actorSeatId: req.auth.activeSeatId,
        actorRole: req.auth.activeRole,
        action: `HO_OBSERVATION_${decision}`,
        entityType: 'auditor_observations',
        entityId: obs.id,
        branchId: obs.branch_id,
        regionId: obs.region_id,
        ipAddress: req.ip,
        payload: { decision, comment, recordUpdated },
      });

      return { observation: upd.rows[0], recordUpdated };
    });

    res.json(out);
  })
);

export default router;
