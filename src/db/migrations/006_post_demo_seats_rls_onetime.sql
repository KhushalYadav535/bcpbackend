-- ============================================================================
-- Migration 006: Post-Demo Requirements (Seats/Holdings, Fail-Closed PG RLS,
--                One-Time Fields & Change Requests, Position Summary, DB Scopes)
-- ============================================================================

-- 1. Phone normalization helper & Person enhancements (PD-16, PD-18, PD-19)
CREATE OR REPLACE FUNCTION bcp.normalize_phone(p_phone TEXT)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
  SELECT CASE
    WHEN length(regexp_replace(p_phone, '[^0-9]', '', 'g')) >= 10
      THEN right(regexp_replace(p_phone, '[^0-9]', '', 'g'), 10)
    ELSE regexp_replace(p_phone, '[^0-9]', '', 'g')
  END;
$$;

ALTER TABLE users ADD COLUMN IF NOT EXISTS allow_multi_seat BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS offline_wipe_after TIMESTAMPTZ;

UPDATE users SET phone = NULL WHERE phone IS NOT NULL AND length(trim(phone)) = 0;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_phone_active
  ON users (tenant_id, bcp.normalize_phone(phone))
  WHERE phone IS NOT NULL
    AND bcp.normalize_phone(phone) <> ''
    AND is_active = true
    AND tenant_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_platform_phone_active
  ON users (bcp.normalize_phone(phone))
  WHERE phone IS NOT NULL
    AND bcp.normalize_phone(phone) <> ''
    AND is_active = true
    AND tenant_id IS NULL;

-- Expand otp_challenges purposes for MOBILE_CHANGE (PD-19) & add metadata/seat tracking
ALTER TABLE otp_challenges ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE otp_challenges ADD COLUMN IF NOT EXISTS seat_id UUID;
ALTER TABLE otp_challenges DROP CONSTRAINT IF EXISTS otp_challenges_purpose_check;
ALTER TABLE otp_challenges ADD CONSTRAINT otp_challenges_purpose_check
  CHECK (purpose IN ('LOGIN', 'MFA', 'DEVICE_BIND', 'VISIT_CLOSE', 'MOBILE_CHANGE'));

-- 2. Seats & Seat Holdings (PD-15 to PD-22)
CREATE TABLE IF NOT EXISTS seats (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  seat_code VARCHAR(80) NOT NULL,
  title VARCHAR(180) NOT NULL,
  title_hi VARCHAR(180) DEFAULT '',
  role VARCHAR(32) NOT NULL CHECK (
    role IN ('SUPER_ADMIN','BRANCH_USER','RO_CHECKER','HO_SUPERVISOR','HO_APPROVER','HO_VIEWER','AUDITOR','SYSTEM_ADMIN')
  ),
  scope_type VARCHAR(16) NOT NULL CHECK (scope_type IN ('PLATFORM','BANK','REGION','BRANCH')),
  scope_region_id UUID REFERENCES regions(id),
  scope_branch_id UUID REFERENCES branches(id),
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_seats_tenant_code
  ON seats (tenant_id, seat_code)
  WHERE tenant_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_seats_platform_code
  ON seats (seat_code)
  WHERE tenant_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_seats_branch_role
  ON seats (tenant_id, scope_branch_id, role)
  WHERE is_active = true AND scope_type = 'BRANCH' AND scope_branch_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_seats_region_role
  ON seats (tenant_id, scope_region_id, role)
  WHERE is_active = true AND scope_type = 'REGION' AND scope_region_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_seats_tenant_role ON seats (tenant_id, role, is_active);

CREATE TABLE IF NOT EXISTS seat_holdings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  seat_id UUID NOT NULL REFERENCES seats(id) ON DELETE CASCADE,
  person_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  valid_to TIMESTAMPTZ,
  is_active BOOLEAN NOT NULL DEFAULT true,
  reason TEXT NOT NULL DEFAULT 'Initial seat assignment',
  assigned_by UUID REFERENCES users(id),
  closed_by UUID REFERENCES users(id),
  closed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_seat_holdings_one_active_per_seat
  ON seat_holdings (seat_id)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_seat_holdings_person_active
  ON seat_holdings (person_id, is_active, valid_from, valid_to);

CREATE OR REPLACE FUNCTION public.fn_guard_seat_holding()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  v_allow_multi BOOLEAN := false;
  v_other_active INT := 0;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Seat holding history cannot be deleted; close the holding instead';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.seat_id IS DISTINCT FROM OLD.seat_id
      OR NEW.person_id IS DISTINCT FROM OLD.person_id
      OR NEW.valid_from IS DISTINCT FROM OLD.valid_from
      OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
      RAISE EXCEPTION 'Seat holding core attributes are immutable; create a new holding instead';
    END IF;
    IF OLD.is_active = false AND NEW.is_active = true THEN
      RAISE EXCEPTION 'Closed seat holdings cannot be re-opened; insert a new holding instead';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'INSERT' AND NEW.is_active = true THEN
    SELECT COALESCE(allow_multi_seat, false) INTO v_allow_multi
    FROM users WHERE id = NEW.person_id;

    IF NOT v_allow_multi THEN
      SELECT COUNT(*)::int INTO v_other_active
      FROM seat_holdings
      WHERE person_id = NEW.person_id
        AND is_active = true
        AND (valid_to IS NULL OR valid_to > NOW());
      IF v_other_active > 0 THEN
        RAISE EXCEPTION 'MULTI_SEAT_FORBIDDEN: Person already holds an active seat and allow_multi_seat is false';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_seat_holding ON seat_holdings;
CREATE TRIGGER trg_guard_seat_holding
  BEFORE INSERT OR UPDATE OR DELETE ON seat_holdings
  FOR EACH ROW EXECUTE FUNCTION fn_guard_seat_holding();

-- 3. Add nullable seat attribution columns on sessions, audit, evidence & workflow tables (PD-21)
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS active_seat_id UUID REFERENCES seats(id);
ALTER TABLE record_versions ADD COLUMN IF NOT EXISTS submitted_by_seat_id UUID REFERENCES seats(id);
ALTER TABLE record_decisions ADD COLUMN IF NOT EXISTS actor_seat_id UUID REFERENCES seats(id);
ALTER TABLE evidence_files ADD COLUMN IF NOT EXISTS uploaded_by_seat_id UUID REFERENCES seats(id);
ALTER TABLE auditor_visits ADD COLUMN IF NOT EXISTS auditor_seat_id UUID REFERENCES seats(id);
ALTER TABLE auditor_observations ADD COLUMN IF NOT EXISTS auditor_seat_id UUID REFERENCES seats(id);
ALTER TABLE auditor_observations ADD COLUMN IF NOT EXISTS ho_decided_by_seat_id UUID REFERENCES seats(id);
ALTER TABLE auditor_assignments ADD COLUMN IF NOT EXISTS auditor_seat_id UUID REFERENCES seats(id);
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS actor_seat_id UUID REFERENCES seats(id);

-- Update observation freeze trigger to also protect auditor_seat_id
CREATE OR REPLACE FUNCTION public.fn_protect_auditor_observation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Auditor observations cannot be deleted';
  END IF;
  IF OLD.is_frozen = true THEN
    IF NEW.visit_id IS DISTINCT FROM OLD.visit_id
      OR NEW.branch_id IS DISTINCT FROM OLD.branch_id
      OR NEW.record_id IS DISTINCT FROM OLD.record_id
      OR NEW.auditor_user_id IS DISTINCT FROM OLD.auditor_user_id
      OR NEW.auditor_seat_id IS DISTINCT FROM OLD.auditor_seat_id
      OR NEW.severity IS DISTINCT FROM OLD.severity
      OR NEW.title IS DISTINCT FROM OLD.title
      OR NEW.description IS DISTINCT FROM OLD.description
      OR NEW.evidence_ids IS DISTINCT FROM OLD.evidence_ids
      OR NEW.is_frozen IS DISTINCT FROM OLD.is_frozen THEN
      RAISE EXCEPTION 'Observation is frozen after visit close; content cannot be edited';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

-- 4. One-Time Fields & Change Request Workflow (PD-35 to PD-42)
ALTER TABLE compliance_records ADD COLUMN IF NOT EXISTS locked_one_time_fields JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS field_change_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  record_id UUID NOT NULL REFERENCES compliance_records(id) ON DELETE CASCADE,
  branch_id UUID NOT NULL REFERENCES branches(id),
  field_key VARCHAR(120) NOT NULL,
  current_value JSONB,
  proposed_value JSONB NOT NULL,
  reason TEXT NOT NULL,
  supporting_evidence_id UUID REFERENCES evidence_files(id),
  status VARCHAR(32) NOT NULL DEFAULT 'PENDING_RO_RECOMMENDATION'
    CHECK (status IN ('PENDING_RO_RECOMMENDATION','PENDING_HO_APPROVAL','UNLOCKED','CONSUMED','REJECTED','CANCELLED')),
  requested_by UUID NOT NULL REFERENCES users(id),
  requested_by_seat_id UUID REFERENCES seats(id),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ro_recommended_by UUID REFERENCES users(id),
  ro_recommended_by_seat_id UUID REFERENCES seats(id),
  ro_recommended_action VARCHAR(24) CHECK (ro_recommended_action IS NULL OR ro_recommended_action IN ('RECOMMEND_APPROVE','RECOMMEND_REJECT')),
  ro_comment TEXT,
  ro_recommended_at TIMESTAMPTZ,
  ho_decided_by UUID REFERENCES users(id),
  ho_decided_by_seat_id UUID REFERENCES seats(id),
  ho_decision VARCHAR(16) CHECK (ho_decision IS NULL OR ho_decision IN ('APPROVED','REJECTED')),
  ho_comment TEXT,
  ho_decided_at TIMESTAMPTZ,
  unlocked_until TIMESTAMPTZ,
  consumed_version_id UUID REFERENCES record_versions(id),
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_fcr_open_per_field
  ON field_change_requests (record_id, field_key)
  WHERE status IN ('PENDING_RO_RECOMMENDATION', 'PENDING_HO_APPROVAL', 'UNLOCKED');

CREATE INDEX IF NOT EXISTS idx_fcr_tenant_status
  ON field_change_requests (tenant_id, status, created_at DESC);

-- Mark DEMOBANK BR-INF-001 4 identity fields as ONE_TIME + Branch Master prefillSource (PD-35)
UPDATE parameter_versions pv
SET fields_schema = (
  SELECT jsonb_agg(
    CASE
      WHEN f->>'key' = 'regional_office' THEN f || '{"captureMode":"ONE_TIME","prefillSource":"region.name"}'::jsonb
      WHEN f->>'key' = 'branch_name' THEN f || '{"captureMode":"ONE_TIME","prefillSource":"branch.name"}'::jsonb
      WHEN f->>'key' = 'sol_id' THEN f || '{"captureMode":"ONE_TIME","prefillSource":"branch.code"}'::jsonb
      WHEN f->>'key' = 'branch_address' THEN f || '{"captureMode":"ONE_TIME","prefillSource":"branch.address"}'::jsonb
      ELSE f
    END
  )
  FROM jsonb_array_elements(pv.fields_schema) AS f
)
FROM parameters p
WHERE pv.parameter_id = p.id
  AND p.code = 'BR-INF-001'
  AND pv.status = 'ACTIVE'
  AND jsonb_typeof(pv.fields_schema) = 'array';

-- Lock already-ACCEPTED one-time fields in compliance_records if any exist
UPDATE compliance_records cr
SET locked_one_time_fields = COALESCE((
  SELECT jsonb_object_agg(f->>'key', rv.field_responses -> (f->>'key'))
  FROM parameter_versions pv
  JOIN record_versions rv ON rv.id = cr.last_accepted_version_id
  CROSS JOIN LATERAL jsonb_array_elements(pv.fields_schema) AS f
  WHERE pv.id = rv.parameter_version_id
    AND COALESCE(f->>'captureMode', 'RECURRING') = 'ONE_TIME'
    AND rv.field_responses ? (f->>'key')
), '{}'::jsonb)
WHERE cr.last_accepted_version_id IS NOT NULL
  AND cr.lifecycle_status IN ('ACCEPTED', 'ACCEPTED_WITH_OBSERVATION');

-- 5. Report Jobs Scope Tracking (PD-05)
ALTER TABLE report_jobs ADD COLUMN IF NOT EXISTS scope_role VARCHAR(32);
ALTER TABLE report_jobs ADD COLUMN IF NOT EXISTS scope_region_id UUID;
ALTER TABLE report_jobs ADD COLUMN IF NOT EXISTS scope_branch_ids UUID[];

-- Update report_jobs check to allow COMPLIANCE_POSITION too if queued in background (PD-33)
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_report_type_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_report_type_check
  CHECK (report_type IN ('BRANCH_STATEMENT', 'AUDITOR_OBSERVATIONS', 'SCORE_TRENDS', 'RO_QUALITY', 'COMPLIANCE_POSITION', 'EXCEL_EXPORT'));

-- 6. Seat Provisioning Helper + Initial Backfill for All Tenants & Active User Roles (PD-20)
CREATE OR REPLACE FUNCTION bcp.provision_seats_for_tenant(p_tenant_id UUID, p_actor_id UUID DEFAULT NULL)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  v_created INT := 0;
  v_cnt INT := 0;
BEGIN
  IF p_tenant_id IS NULL THEN
    RETURN 0;
  END IF;

  -- Bank-level HO & Admin seats
  INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type, created_by)
  SELECT p_tenant_id, v.seat_code, v.title, v.title_hi, v.role, 'BANK', p_actor_id
  FROM (VALUES
    ('HO-SUPERVISOR', 'HO Compliance Supervisor', 'मुख्यालय अनुपालन पर्यवेक्षक', 'HO_SUPERVISOR'),
    ('HO-APPROVER', 'HO Compliance Approver', 'मुख्यालय अनुपालन अनुमोदक', 'HO_APPROVER'),
    ('HO-VIEWER', 'HO Compliance Viewer', 'मुख्यालय अनुपालन दर्शक', 'HO_VIEWER'),
    ('SYS-ADMIN', 'System Administrator', 'सिस्टम प्रशासक', 'SYSTEM_ADMIN')
  ) AS v(seat_code, title, title_hi, role)
  WHERE NOT EXISTS (
    SELECT 1 FROM seats s WHERE s.tenant_id = p_tenant_id AND s.seat_code = v.seat_code
  );
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  v_created := v_created + v_cnt;

  -- Regional Office RO_CHECKER and AUDITOR seats (per region)
  INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type, scope_region_id, created_by)
  SELECT p_tenant_id,
         r.code || '-RO-CHECKER',
         r.name || ' — RO Checker',
         COALESCE(NULLIF(r.name_hi, ''), r.name) || ' — क्षेत्रीय जांचकर्ता',
         'RO_CHECKER',
         'REGION',
         r.id,
         p_actor_id
  FROM regions r
  WHERE r.tenant_id = p_tenant_id
    AND NOT EXISTS (
      SELECT 1 FROM seats s
      WHERE s.tenant_id = p_tenant_id AND s.scope_type = 'REGION' AND s.scope_region_id = r.id AND s.role = 'RO_CHECKER' AND s.is_active = true
    );
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  v_created := v_created + v_cnt;

  INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type, scope_region_id, created_by)
  SELECT p_tenant_id,
         r.code || '-AUDITOR',
         r.name || ' — Field Auditor',
         COALESCE(NULLIF(r.name_hi, ''), r.name) || ' — फील्ड ऑडिटर',
         'AUDITOR',
         'REGION',
         r.id,
         p_actor_id
  FROM regions r
  WHERE r.tenant_id = p_tenant_id
    AND NOT EXISTS (
      SELECT 1 FROM seats s
      WHERE s.tenant_id = p_tenant_id AND s.scope_type = 'REGION' AND s.scope_region_id = r.id AND s.role = 'AUDITOR' AND s.is_active = true
    );
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  v_created := v_created + v_cnt;

  -- Branch User seat (1 per active branch)
  INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type, scope_region_id, scope_branch_id, created_by)
  SELECT p_tenant_id,
         'BR-' || b.code || '-USER',
         b.name || ' (' || b.code || ') — Branch Compliance Officer',
         COALESCE(NULLIF(b.name_hi, ''), b.name) || ' (' || b.code || ') — शाखा अनुपालन अधिकारी',
         'BRANCH_USER',
         'BRANCH',
         b.region_id,
         b.id,
         p_actor_id
  FROM branches b
  WHERE b.tenant_id = p_tenant_id AND b.is_active = true
    AND NOT EXISTS (
      SELECT 1 FROM seats s
      WHERE s.tenant_id = p_tenant_id AND s.scope_type = 'BRANCH' AND s.scope_branch_id = b.id AND s.role = 'BRANCH_USER' AND s.is_active = true
    );
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  v_created := v_created + v_cnt;

  RETURN v_created;
END;
$$;

-- Provision Platform Super Admin seat & backfill all tenants + existing user_roles
INSERT INTO seats (tenant_id, seat_code, title, title_hi, role, scope_type)
SELECT NULL, 'PLAT-SUPER-ADMIN', 'Platform Super Administrator', 'प्लेटफ़ॉर्म सुपर प्रशासक', 'SUPER_ADMIN', 'PLATFORM'
WHERE NOT EXISTS (SELECT 1 FROM seats WHERE tenant_id IS NULL AND seat_code = 'PLAT-SUPER-ADMIN');

DO $$
DECLARE
  t_rec RECORD;
  ur_rec RECORD;
  v_seat_id UUID;
BEGIN
  FOR t_rec IN SELECT id FROM tenants LOOP
    PERFORM bcp.provision_seats_for_tenant(t_rec.id, NULL);
  END LOOP;

  -- Any user currently having >1 active user_role gets allow_multi_seat = true automatically
  UPDATE users u
  SET allow_multi_seat = true
  WHERE (SELECT COUNT(*) FROM user_roles ur WHERE ur.user_id = u.id AND ur.is_active = true) > 1;

  -- Backfill seat_holdings from active user_roles rows
  FOR ur_rec IN
    SELECT ur.*, u.tenant_id AS user_tenant_id
    FROM user_roles ur
    JOIN users u ON u.id = ur.user_id
    WHERE ur.is_active = true AND u.is_active = true
    ORDER BY ur.created_at
  LOOP
    v_seat_id := NULL;
    IF ur_rec.role = 'SUPER_ADMIN' THEN
      SELECT id INTO v_seat_id FROM seats WHERE tenant_id IS NULL AND role = 'SUPER_ADMIN' LIMIT 1;
    ELSIF ur_rec.scope_type = 'BRANCH' AND ur_rec.scope_branch_id IS NOT NULL THEN
      SELECT id INTO v_seat_id FROM seats
      WHERE tenant_id = ur_rec.user_tenant_id AND scope_type = 'BRANCH' AND scope_branch_id = ur_rec.scope_branch_id AND role = ur_rec.role AND is_active = true
      LIMIT 1;
    ELSIF ur_rec.scope_type = 'REGION' AND ur_rec.scope_region_id IS NOT NULL THEN
      SELECT id INTO v_seat_id FROM seats
      WHERE tenant_id = ur_rec.user_tenant_id AND scope_type = 'REGION' AND scope_region_id = ur_rec.scope_region_id AND role = ur_rec.role AND is_active = true
      LIMIT 1;
    ELSIF ur_rec.scope_type = 'BANK' THEN
      SELECT id INTO v_seat_id FROM seats
      WHERE tenant_id = ur_rec.user_tenant_id AND scope_type = 'BANK' AND role = ur_rec.role AND is_active = true
      LIMIT 1;
    END IF;

    IF v_seat_id IS NOT NULL THEN
      IF NOT EXISTS (SELECT 1 FROM seat_holdings sh WHERE sh.seat_id = v_seat_id AND sh.is_active = true) THEN
        INSERT INTO seat_holdings (
          tenant_id, seat_id, person_id, valid_from, valid_to, is_active, reason, assigned_by
        ) VALUES (
          ur_rec.user_tenant_id, v_seat_id, ur_rec.user_id, COALESCE(ur_rec.valid_from, NOW()),
          ur_rec.valid_to, true, 'Backfilled from user_roles during migration 006', ur_rec.assigned_by
        );
      END IF;
    END IF;
  END LOOP;
END;
$$;

-- 7. Update bcp.* DB state-transition functions with p_seat_id & One-Time locking (PD-21, PD-22, PD-36, PD-37, PD-40)
DROP FUNCTION IF EXISTS bcp.submit_version(uuid, character varying, jsonb, text, text, date, uuid, character varying, timestamp with time zone, double precision, double precision, double precision, character varying, boolean, uuid[]);
CREATE OR REPLACE FUNCTION bcp.submit_version(
  p_record_id uuid,
  p_response_type character varying,
  p_field_responses jsonb,
  p_na_reason text,
  p_action_plan text,
  p_target_date date,
  p_submitted_by uuid,
  p_submission_source character varying,
  p_client_captured_at timestamp with time zone,
  p_capture_lat double precision,
  p_capture_lng double precision,
  p_capture_accuracy_m double precision,
  p_device_id character varying,
  p_sync_conflict boolean,
  p_evidence_ids uuid[],
  p_seat_id uuid DEFAULT NULL
)
RETURNS TABLE(version_id uuid, version_number integer, resulting_status character varying, new_version_lock integer)
LANGUAGE plpgsql
AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_next_ver INT;
  v_ver_id UUID;
  v_next_status VARCHAR(32);
  v_unverified_cnt INT;
  v_merged_responses JSONB;
  v_locked_key TEXT;
  v_locked_val JSONB;
  v_is_unlocked BOOLEAN;
BEGIN
  SELECT * INTO v_rec FROM compliance_records WHERE id = p_record_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Compliance record % not found', p_record_id;
  END IF;

  IF p_evidence_ids IS NOT NULL AND array_length(p_evidence_ids, 1) > 0 THEN
    SELECT COUNT(*) INTO v_unverified_cnt
    FROM evidence_files
    WHERE id = ANY(p_evidence_ids)
      AND (
        tenant_id <> v_rec.tenant_id
        OR branch_id <> v_rec.branch_id
        OR evidence_status <> 'VERIFIED'
      );
    IF v_unverified_cnt > 0 THEN
      RAISE EXCEPTION 'EVIDENCE_NOT_VERIFIED: Attached evidence must pass quarantine scan and belong to branch and tenant';
    END IF;
  END IF;

  -- Enforce locked ONE_TIME fields unless unlocked by an approved Change Request (PD-37)
  v_merged_responses := COALESCE(p_field_responses, '{}'::jsonb);
  IF v_rec.locked_one_time_fields IS NOT NULL AND v_rec.locked_one_time_fields <> '{}'::jsonb THEN
    FOR v_locked_key, v_locked_val IN SELECT key, value FROM jsonb_each(v_rec.locked_one_time_fields) LOOP
      IF v_merged_responses ? v_locked_key AND (v_merged_responses -> v_locked_key) IS DISTINCT FROM v_locked_val THEN
        SELECT EXISTS (
          SELECT 1 FROM field_change_requests fcr
          WHERE fcr.record_id = v_rec.id
            AND fcr.field_key = v_locked_key
            AND fcr.status = 'UNLOCKED'
            AND (fcr.unlocked_until IS NULL OR fcr.unlocked_until > NOW())
        ) INTO v_is_unlocked;
        IF NOT v_is_unlocked THEN
          RAISE EXCEPTION 'FIELD_LOCKED: Field % is a locked one-time field and requires an approved Change Request', v_locked_key;
        END IF;
      ELSIF NOT (v_merged_responses ? v_locked_key) THEN
        -- Carry forward locked one-time field automatically
        v_merged_responses := jsonb_set(v_merged_responses, ARRAY[v_locked_key], v_locked_val, true);
      END IF;
    END LOOP;
  END IF;

  v_next_ver := COALESCE(v_rec.latest_version_number, 0) + 1;
  v_next_status := CASE
    WHEN v_rec.lifecycle_status = 'REFERRED_TO_RO' THEN 'REFERRED_TO_RO'
    ELSE 'PENDING_RO_CHECK'
  END;

  INSERT INTO record_versions (
    tenant_id, record_id, parameter_version_id, version_number, response_type, field_responses,
    na_reason, action_plan, target_date, submitted_by, submitted_by_seat_id, submission_source,
    client_captured_at, capture_latitude, capture_longitude, capture_accuracy_m,
    device_id, sync_conflict
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.current_parameter_version_id, v_next_ver, p_response_type,
    v_merged_responses, p_na_reason, p_action_plan, p_target_date,
    p_submitted_by, p_seat_id, COALESCE(p_submission_source, 'WEB'),
    COALESCE(p_client_captured_at, NOW()), p_capture_lat, p_capture_lng,
    p_capture_accuracy_m, p_device_id, COALESCE(p_sync_conflict, false)
  ) RETURNING id INTO v_ver_id;

  IF p_evidence_ids IS NOT NULL AND array_length(p_evidence_ids, 1) > 0 THEN
    UPDATE evidence_files
    SET record_id = v_rec.id, record_version_id = v_ver_id
    WHERE id = ANY(p_evidence_ids) AND branch_id = v_rec.branch_id AND tenant_id = v_rec.tenant_id;
  END IF;

  PERFORM set_config('bcp.in_transition', 'true', true);
  UPDATE compliance_records
  SET lifecycle_status = v_next_status,
      latest_version_number = v_next_ver,
      latest_version_id = v_ver_id,
      due_for_refresh = false,
      last_submitted_at = NOW(),
      ro_sla_breached = false,
      version_lock = version_lock + 1,
      updated_at = NOW()
  WHERE id = v_rec.id;
  PERFORM set_config('bcp.in_transition', 'false', true);

  UPDATE record_drafts
  SET status = 'SUBMITTED', updated_at = NOW()
  WHERE record_id = v_rec.id AND user_id = p_submitted_by;

  RETURN QUERY SELECT v_ver_id, v_next_ver, v_next_status, (v_rec.version_lock + 1);
END;
$$;

DROP FUNCTION IF EXISTS bcp.decide_version(uuid, uuid, character varying, character varying, character varying, text, integer);
CREATE OR REPLACE FUNCTION bcp.decide_version(
  p_record_id uuid,
  p_actor_id uuid,
  p_actor_role character varying,
  p_decision_type character varying,
  p_reason_code character varying,
  p_comment text,
  p_refresh_days integer,
  p_seat_id uuid DEFAULT NULL
)
RETURNS TABLE(decision_id uuid, resulting_status character varying, return_count_90d integer, repeat_alert_triggered boolean)
LANGUAGE plpgsql
AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_ver record_versions%ROWTYPE;
  v_resulting VARCHAR(32);
  v_dec_id UUID;
  v_ret_cnt INT := 0;
  v_repeat_alert BOOLEAN := false;
  v_new_locked JSONB;
  v_schema JSONB;
  v_field JSONB;
  v_fkey TEXT;
  v_next_refresh_days INT;
BEGIN
  SELECT * INTO v_rec FROM compliance_records WHERE id = p_record_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Compliance record % not found', p_record_id;
  END IF;

  IF v_rec.lifecycle_status NOT IN ('PENDING_RO_CHECK', 'REFERRED_TO_RO') THEN
    RAISE EXCEPTION 'INVALID_STATE: Record in status % is not awaiting RO check', v_rec.lifecycle_status;
  END IF;

  SELECT * INTO v_ver FROM record_versions WHERE id = v_rec.latest_version_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NO_VERSION: No submitted version exists';
  END IF;

  -- PD-22: Self-check blocked on Person ID across all seats held by same person
  IF v_ver.submitted_by = p_actor_id THEN
    RAISE EXCEPTION 'SELF_CHECK_FORBIDDEN: Same person cannot decide on self-submitted version (across any seat)';
  END IF;

  v_resulting := CASE
    WHEN p_decision_type = 'ACCEPT' THEN 'ACCEPTED'
    WHEN p_decision_type = 'ACCEPT_WITH_OBSERVATION' THEN 'ACCEPTED_WITH_OBSERVATION'
    WHEN p_decision_type = 'RETURN' THEN 'RETURNED_TO_BRANCH'
    ELSE NULL
  END;
  IF v_resulting IS NULL THEN
    RAISE EXCEPTION 'Unsupported RO decision type %', p_decision_type;
  END IF;

  INSERT INTO record_decisions (
    tenant_id, record_id, record_version_id, actor_id, actor_seat_id, actor_role, decision_type,
    reason_code, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_ver.id, p_actor_id, p_seat_id, p_actor_role, p_decision_type,
    p_reason_code, COALESCE(p_comment, ''), v_resulting
  ) RETURNING id INTO v_dec_id;

  v_ret_cnt := v_rec.return_count_90d;
  v_new_locked := COALESCE(v_rec.locked_one_time_fields, '{}'::jsonb);
  v_next_refresh_days := COALESCE(p_refresh_days, 90);

  IF p_decision_type = 'RETURN' THEN
    SELECT COUNT(*)::int INTO v_ret_cnt
    FROM record_decisions
    WHERE record_id = v_rec.id
      AND decision_type IN ('RETURN', 'HO_RETURN_TO_BRANCH')
      AND decided_at >= NOW() - INTERVAL '90 days';
    IF v_ret_cnt >= 3 AND NOT v_rec.repeat_return_alerted THEN
      v_repeat_alert := true;
    END IF;
  ELSE
    -- Lock all ONE_TIME fields upon RO accept & consume unlocked Change Requests (PD-36, PD-40)
    SELECT fields_schema INTO v_schema FROM parameter_versions WHERE id = v_ver.parameter_version_id;
    IF v_schema IS NOT NULL AND jsonb_typeof(v_schema) = 'array' THEN
      FOR v_field IN SELECT value FROM jsonb_array_elements(v_schema) LOOP
        IF COALESCE(v_field->>'captureMode', 'RECURRING') = 'ONE_TIME' THEN
          v_fkey := v_field->>'key';
          IF v_ver.field_responses ? v_fkey THEN
            v_new_locked := jsonb_set(v_new_locked, ARRAY[v_fkey], v_ver.field_responses -> v_fkey, true);
          END IF;
        END IF;
      END LOOP;
    END IF;

    UPDATE field_change_requests
    SET status = 'CONSUMED',
        consumed_version_id = v_ver.id,
        consumed_at = NOW(),
        updated_at = NOW()
    WHERE record_id = v_rec.id
      AND status = 'UNLOCKED'
      AND (v_ver.field_responses ? field_key);
  END IF;

  PERFORM set_config('bcp.in_transition', 'true', true);
  UPDATE compliance_records
  SET lifecycle_status = v_resulting,
      last_accepted_version_id = CASE WHEN v_resulting <> 'RETURNED_TO_BRANCH' THEN v_ver.id ELSE last_accepted_version_id END,
      last_accepted_at = CASE WHEN v_resulting <> 'RETURNED_TO_BRANCH' THEN NOW() ELSE last_accepted_at END,
      refresh_due_date = CASE
        WHEN v_resulting = 'RETURNED_TO_BRANCH' THEN refresh_due_date
        WHEN v_next_refresh_days <= 0 THEN NULL
        ELSE (CURRENT_DATE + (v_next_refresh_days || ' days')::interval)::date
      END,
      locked_one_time_fields = v_new_locked,
      due_for_refresh = false,
      last_reminder_stage = NULL,
      ro_sla_breached = false,
      return_count_90d = v_ret_cnt,
      repeat_return_alerted = CASE WHEN v_repeat_alert THEN true ELSE repeat_return_alerted END,
      version_lock = version_lock + 1,
      updated_at = NOW()
  WHERE id = v_rec.id;
  PERFORM set_config('bcp.in_transition', 'false', true);

  RETURN QUERY SELECT v_dec_id, v_resulting, v_ret_cnt, v_repeat_alert;
END;
$$;

DROP FUNCTION IF EXISTS bcp.ho_supervise(uuid, uuid, character varying, character varying, text);
CREATE OR REPLACE FUNCTION bcp.ho_supervise(
  p_record_id uuid,
  p_actor_id uuid,
  p_actor_role character varying,
  p_action character varying,
  p_note text,
  p_seat_id uuid DEFAULT NULL
)
RETURNS TABLE(decision_id uuid, resulting_status character varying, due_for_refresh boolean)
LANGUAGE plpgsql
AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_resulting VARCHAR(32);
  v_refresh BOOLEAN;
  v_dec_id UUID;
  v_ret_cnt INT;
BEGIN
  IF p_note IS NULL OR length(trim(p_note)) < 4 THEN
    RAISE EXCEPTION 'NOTE_REQUIRED: Mandatory supervisory note required';
  END IF;

  SELECT * INTO v_rec FROM compliance_records WHERE id = p_record_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Compliance record % not found', p_record_id;
  END IF;

  v_resulting := v_rec.lifecycle_status;
  v_refresh := v_rec.due_for_refresh;

  IF p_action = 'HO_RETURN_TO_BRANCH' THEN v_resulting := 'RETURNED_TO_BRANCH';
  ELSIF p_action = 'HO_REFER_TO_RO' THEN v_resulting := 'REFERRED_TO_RO';
  ELSIF p_action = 'WITHDRAW' THEN v_resulting := 'WITHDRAWN';
  ELSIF p_action = 'HO_REQUEST_REFRESH' THEN v_refresh := true;
  ELSE RAISE EXCEPTION 'Unsupported HO action %', p_action;
  END IF;

  INSERT INTO record_decisions (
    tenant_id, record_id, record_version_id, actor_id, actor_seat_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.latest_version_id, p_actor_id, p_seat_id, p_actor_role, p_action, p_note, v_resulting
  ) RETURNING id INTO v_dec_id;

  v_ret_cnt := v_rec.return_count_90d;
  IF p_action = 'HO_RETURN_TO_BRANCH' THEN
    SELECT COUNT(*)::int INTO v_ret_cnt
    FROM record_decisions
    WHERE record_id = v_rec.id
      AND decision_type IN ('RETURN', 'HO_RETURN_TO_BRANCH')
      AND decided_at >= NOW() - INTERVAL '90 days';
  END IF;

  PERFORM set_config('bcp.in_transition', 'true', true);
  UPDATE compliance_records
  SET lifecycle_status = v_resulting,
      due_for_refresh = v_refresh,
      refresh_due_date = CASE WHEN p_action = 'HO_REQUEST_REFRESH' THEN CURRENT_DATE ELSE refresh_due_date END,
      return_count_90d = v_ret_cnt,
      version_lock = version_lock + 1,
      updated_at = NOW()
  WHERE id = v_rec.id;
  PERFORM set_config('bcp.in_transition', 'false', true);

  RETURN QUERY SELECT v_dec_id, v_resulting, v_refresh;
END;
$$;

DROP FUNCTION IF EXISTS bcp.auditor_act_on_record(uuid, uuid, character varying, character varying, text);
CREATE OR REPLACE FUNCTION bcp.auditor_act_on_record(
  p_record_id uuid,
  p_actor_id uuid,
  p_actor_role character varying,
  p_decision character varying,
  p_comment text,
  p_seat_id uuid DEFAULT NULL
)
RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_next_status VARCHAR(32);
  v_dec_type VARCHAR(36);
BEGIN
  SELECT * INTO v_rec FROM compliance_records WHERE id = p_record_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  IF p_decision = 'FORWARDED_TO_BRANCH' THEN
    v_next_status := 'RETURNED_TO_BRANCH';
    v_dec_type := 'AUDITOR_FORWARD_TO_BRANCH';
  ELSIF p_decision = 'REFERRED_TO_RO' THEN
    v_next_status := 'REFERRED_TO_RO';
    v_dec_type := 'AUDITOR_REFER_TO_RO';
  ELSE
    RETURN false;
  END IF;

  INSERT INTO record_decisions (
    tenant_id, record_id, record_version_id, actor_id, actor_seat_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.latest_version_id, p_actor_id, p_seat_id, p_actor_role, v_dec_type,
    'Auditor observation action: ' || COALESCE(p_comment, ''), v_next_status
  );

  PERFORM set_config('bcp.in_transition', 'true', true);
  UPDATE compliance_records
  SET lifecycle_status = v_next_status,
      due_for_refresh = true,
      version_lock = version_lock + 1,
      updated_at = NOW()
  WHERE id = v_rec.id;
  PERFORM set_config('bcp.in_transition', 'false', true);

  RETURN true;
END;
$$;

-- 8. Pre-Aggregated RO x Parameter Position Summary + Auto-Maintenance (PD-29)
CREATE TABLE IF NOT EXISTS compliance_position_ro_summary (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  region_id UUID NOT NULL REFERENCES regions(id) ON DELETE CASCADE,
  parameter_id UUID NOT NULL REFERENCES parameters(id) ON DELETE CASCADE,
  total_cnt INT NOT NULL DEFAULT 0,
  compliant_cnt INT NOT NULL DEFAULT 0,
  non_compliant_cnt INT NOT NULL DEFAULT 0,
  not_applicable_cnt INT NOT NULL DEFAULT 0,
  pending_ro_cnt INT NOT NULL DEFAULT 0,
  returned_cnt INT NOT NULL DEFAULT 0,
  not_captured_cnt INT NOT NULL DEFAULT 0,
  withdrawn_cnt INT NOT NULL DEFAULT 0,
  due_refresh_cnt INT NOT NULL DEFAULT 0,
  overdue_cnt INT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, region_id, parameter_id)
);

CREATE INDEX IF NOT EXISTS idx_compliance_pos_summary_tenant_param
  ON compliance_position_ro_summary (tenant_id, parameter_id, region_id);

CREATE INDEX IF NOT EXISTS idx_compliance_records_tenant_param_branch_status
  ON compliance_records (tenant_id, parameter_id, branch_id, lifecycle_status);

CREATE INDEX IF NOT EXISTS idx_compliance_records_tenant_branch_status
  ON compliance_records (tenant_id, branch_id, lifecycle_status);

CREATE INDEX IF NOT EXISTS idx_branches_tenant_region_active
  ON branches (tenant_id, region_id, is_active);

CREATE OR REPLACE FUNCTION bcp.rebuild_position_summary(
  p_tenant_id UUID DEFAULT NULL,
  p_region_id UUID DEFAULT NULL,
  p_parameter_id UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  DELETE FROM compliance_position_ro_summary s
  WHERE (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id)
    AND (p_region_id IS NULL OR s.region_id = p_region_id)
    AND (p_parameter_id IS NULL OR s.parameter_id = p_parameter_id);

  INSERT INTO compliance_position_ro_summary (
    tenant_id, region_id, parameter_id,
    total_cnt, compliant_cnt, non_compliant_cnt, not_applicable_cnt,
    pending_ro_cnt, returned_cnt, not_captured_cnt, withdrawn_cnt,
    due_refresh_cnt, overdue_cnt, updated_at
  )
  SELECT
    cr.tenant_id,
    b.region_id,
    cr.parameter_id,
    COUNT(*)::int AS total_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NON_COMPLIANT')::int AS non_compliant_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND rv.response_type = 'NOT_APPLICABLE')::int AS not_applicable_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('PENDING_RO_CHECK','REFERRED_TO_RO'))::int AS pending_ro_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'RETURNED_TO_BRANCH')::int AS returned_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'NOT_CAPTURED')::int AS not_captured_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'WITHDRAWN')::int AS withdrawn_cnt,
    COUNT(*) FILTER (WHERE cr.due_for_refresh = true)::int AS due_refresh_cnt,
    COUNT(*) FILTER (WHERE cr.due_for_refresh = true AND cr.refresh_due_date < CURRENT_DATE)::int AS overdue_cnt,
    NOW()
  FROM compliance_records cr
  JOIN branches b ON b.id = cr.branch_id
  LEFT JOIN record_versions rv ON rv.id = COALESCE(cr.last_accepted_version_id, cr.latest_version_id)
  WHERE b.is_active = true
    AND (p_tenant_id IS NULL OR cr.tenant_id = p_tenant_id)
    AND (p_region_id IS NULL OR b.region_id = p_region_id)
    AND (p_parameter_id IS NULL OR cr.parameter_id = p_parameter_id)
  GROUP BY cr.tenant_id, b.region_id, cr.parameter_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.fn_refresh_position_summary_stmt()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  k RECORD;
BEGIN
  FOR k IN
    SELECT DISTINCT nt.tenant_id, b.region_id, nt.parameter_id
    FROM new_rows nt
    JOIN branches b ON b.id = nt.branch_id
  LOOP
    PERFORM bcp.rebuild_position_summary(k.tenant_id, k.region_id, k.parameter_id);
  END LOOP;
  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_cr_pos_summary_ins ON compliance_records;
CREATE TRIGGER trg_cr_pos_summary_ins
  AFTER INSERT ON compliance_records
  REFERENCING NEW TABLE AS new_rows
  FOR EACH STATEMENT EXECUTE FUNCTION fn_refresh_position_summary_stmt();

DROP TRIGGER IF EXISTS trg_cr_pos_summary_upd ON compliance_records;
CREATE TRIGGER trg_cr_pos_summary_upd
  AFTER UPDATE ON compliance_records
  REFERENCING NEW TABLE AS new_rows
  FOR EACH STATEMENT EXECUTE FUNCTION fn_refresh_position_summary_stmt();

-- Initial backfill of pre-aggregated position summary (~840 rows for DEMOBANK)
SELECT bcp.rebuild_position_summary(NULL, NULL, NULL);

-- 9. Request-Scoped DB Context & PostgreSQL Fail-Closed RLS (PD-03)
CREATE OR REPLACE FUNCTION bcp.set_request_scope(
  p_tenant_id TEXT,
  p_scope_type TEXT,
  p_region_id TEXT,
  p_branch_ids TEXT,
  p_is_platform_admin TEXT DEFAULT 'false'
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM set_config('bcp.tenant_id', COALESCE(p_tenant_id, ''), true);
  PERFORM set_config('bcp.scope_type', COALESCE(p_scope_type, ''), true);
  PERFORM set_config('bcp.region_id', COALESCE(p_region_id, ''), true);
  PERFORM set_config('bcp.branch_ids', COALESCE(p_branch_ids, ''), true);
  PERFORM set_config('bcp.is_platform_admin', COALESCE(p_is_platform_admin, 'false'), true);
END;
$$;

CREATE OR REPLACE FUNCTION bcp.rls_branch_in_scope(p_tenant_id UUID, p_branch_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
  v_tid TEXT := NULLIF(current_setting('bcp.tenant_id', true), '');
  v_scope TEXT := COALESCE(current_setting('bcp.scope_type', true), '');
  v_reg TEXT := NULLIF(current_setting('bcp.region_id', true), '');
  v_brs TEXT := NULLIF(current_setting('bcp.branch_ids', true), '');
BEGIN
  IF v_tid IS NULL OR p_tenant_id IS NULL OR p_tenant_id::text <> v_tid THEN
    RETURN false;
  END IF;

  IF v_scope = 'BANK' THEN
    RETURN true;
  ELSIF v_scope = 'REGION' THEN
    IF v_reg IS NOT NULL AND EXISTS (
      SELECT 1 FROM branches b WHERE b.id = p_branch_id AND b.tenant_id = p_tenant_id AND b.region_id::text = v_reg
    ) THEN
      RETURN true;
    END IF;
    IF v_brs IS NOT NULL AND p_branch_id::text = ANY(string_to_array(v_brs, ',')) THEN
      RETURN true;
    END IF;
    RETURN false;
  ELSIF v_scope = 'BRANCH' THEN
    RETURN v_brs IS NOT NULL AND p_branch_id::text = ANY(string_to_array(v_brs, ','));
  END IF;

  RETURN false;
END;
$$;

CREATE OR REPLACE FUNCTION bcp.rls_record_in_scope(p_tenant_id UUID, p_record_id UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
AS $$
  SELECT EXISTS (
    SELECT 1 FROM compliance_records cr
    WHERE cr.id = p_record_id
      AND cr.tenant_id = p_tenant_id
      AND bcp.rls_branch_in_scope(cr.tenant_id, cr.branch_id)
  );
$$;

CREATE OR REPLACE FUNCTION bcp.rls_report_job_in_scope(
  p_tenant_id UUID,
  p_scope_region_id UUID,
  p_scope_branch_ids UUID[]
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
  v_tid TEXT := NULLIF(current_setting('bcp.tenant_id', true), '');
  v_scope TEXT := COALESCE(current_setting('bcp.scope_type', true), '');
  v_reg TEXT := NULLIF(current_setting('bcp.region_id', true), '');
  v_brs TEXT := NULLIF(current_setting('bcp.branch_ids', true), '');
BEGIN
  IF v_tid IS NULL OR p_tenant_id IS NULL OR p_tenant_id::text <> v_tid THEN
    RETURN false;
  END IF;
  IF v_scope = 'BANK' THEN
    RETURN true;
  ELSIF v_scope = 'REGION' THEN
    IF p_scope_region_id IS NOT NULL AND v_reg IS NOT NULL THEN
      RETURN p_scope_region_id::text = v_reg;
    END IF;
    IF p_scope_branch_ids IS NOT NULL AND v_reg IS NOT NULL THEN
      RETURN NOT EXISTS (
        SELECT 1 FROM branches b WHERE b.id = ANY(p_scope_branch_ids) AND b.region_id::text <> v_reg
      );
    END IF;
    RETURN false;
  ELSIF v_scope = 'BRANCH' THEN
    RETURN p_scope_branch_ids IS NOT NULL
      AND v_brs IS NOT NULL
      AND array_length(p_scope_branch_ids, 1) > 0
      AND p_scope_branch_ids <@ string_to_array(v_brs, ',')::uuid[];
  END IF;
  RETURN false;
END;
$$;

-- Token lookup helpers (SECURITY DEFINER) so signed download links work safely without ambient RLS bypass
CREATE OR REPLACE FUNCTION bcp.get_report_job_by_token(p_token TEXT)
RETURNS SETOF report_jobs
LANGUAGE SQL
STABLE
SECURITY DEFINER
AS $$
  SELECT * FROM report_jobs WHERE download_token = p_token LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION bcp.get_exit_export_by_token(p_token TEXT)
RETURNS SETOF exit_exports
LANGUAGE SQL
STABLE
SECURITY DEFINER
AS $$
  SELECT * FROM exit_exports WHERE download_token = p_token LIMIT 1;
$$;

-- Enable Fail-Closed Row-Level Security on Operational & Report Tables
ALTER TABLE compliance_records ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_compliance_records ON compliance_records;
CREATE POLICY p_rls_compliance_records ON compliance_records
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE record_versions ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_record_versions ON record_versions;
CREATE POLICY p_rls_record_versions ON record_versions
  USING (bcp.rls_record_in_scope(tenant_id, record_id))
  WITH CHECK (bcp.rls_record_in_scope(tenant_id, record_id));

ALTER TABLE record_decisions ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_record_decisions ON record_decisions;
CREATE POLICY p_rls_record_decisions ON record_decisions
  USING (bcp.rls_record_in_scope(tenant_id, record_id))
  WITH CHECK (bcp.rls_record_in_scope(tenant_id, record_id));

ALTER TABLE record_drafts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_record_drafts ON record_drafts;
CREATE POLICY p_rls_record_drafts ON record_drafts
  USING (bcp.rls_record_in_scope(tenant_id, record_id))
  WITH CHECK (bcp.rls_record_in_scope(tenant_id, record_id));

ALTER TABLE evidence_files ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_evidence_files ON evidence_files;
CREATE POLICY p_rls_evidence_files ON evidence_files
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE resumable_uploads ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_resumable_uploads ON resumable_uploads;
CREATE POLICY p_rls_resumable_uploads ON resumable_uploads
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE auditor_visits ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_auditor_visits ON auditor_visits;
CREATE POLICY p_rls_auditor_visits ON auditor_visits
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE auditor_observations ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_auditor_observations ON auditor_observations;
CREATE POLICY p_rls_auditor_observations ON auditor_observations
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE report_jobs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_report_jobs ON report_jobs;
CREATE POLICY p_rls_report_jobs ON report_jobs
  USING (bcp.rls_report_job_in_scope(tenant_id, scope_region_id, scope_branch_ids))
  WITH CHECK (bcp.rls_report_job_in_scope(tenant_id, scope_region_id, scope_branch_ids));

ALTER TABLE field_change_requests ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_field_change_requests ON field_change_requests;
CREATE POLICY p_rls_field_change_requests ON field_change_requests
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id))
  WITH CHECK (bcp.rls_branch_in_scope(tenant_id, branch_id));

ALTER TABLE compliance_position_ro_summary ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_position_summary ON compliance_position_ro_summary;
CREATE POLICY p_rls_position_summary ON compliance_position_ro_summary
  USING (
    NULLIF(current_setting('bcp.tenant_id', true), '') IS NOT NULL
    AND tenant_id::text = current_setting('bcp.tenant_id', true)
    AND (
      current_setting('bcp.scope_type', true) = 'BANK'
      OR (
        current_setting('bcp.scope_type', true) = 'REGION'
        AND region_id::text = current_setting('bcp.region_id', true)
      )
    )
  );

-- 10. Runtime Role Permissions (bcp_app)
GRANT USAGE ON SCHEMA bcp TO bcp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON seats TO bcp_app;
GRANT SELECT, INSERT, UPDATE ON seat_holdings TO bcp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON field_change_requests TO bcp_app;
GRANT SELECT ON compliance_position_ro_summary TO bcp_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA bcp TO bcp_app;
