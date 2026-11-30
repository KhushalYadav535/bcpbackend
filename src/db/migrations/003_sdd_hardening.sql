-- SDD v3.0 Hardening: bcp.* transition functions, direct-status guard trigger,
-- restricted bcp_app DB role, evidence quarantine/storage-tier columns,
-- idempotency store, observation clarifications, and dual-auth exit exports.

CREATE SCHEMA IF NOT EXISTS bcp;

-- ============================================================================
-- 1. Evidence Quarantine, Malware Scan & Storage Lifecycle Tiers
-- ============================================================================
ALTER TABLE evidence_files
  ADD COLUMN IF NOT EXISTS evidence_status VARCHAR(24) NOT NULL DEFAULT 'VERIFIED'
    CHECK (evidence_status IN ('UPLOADING', 'QUARANTINED', 'VERIFIED', 'REJECTED')),
  ADD COLUMN IF NOT EXISTS scan_status VARCHAR(24) NOT NULL DEFAULT 'CLEAN'
    CHECK (scan_status IN ('PENDING', 'CLEAN', 'INFECTED', 'ERROR')),
  ADD COLUMN IF NOT EXISTS storage_tier VARCHAR(24) NOT NULL DEFAULT 'HOT'
    CHECK (storage_tier IN ('HOT', 'INFREQUENT', 'ARCHIVE')),
  ADD COLUMN IF NOT EXISTS quarantine_path TEXT,
  ADD COLUMN IF NOT EXISTS object_lock_until TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_evidence_status ON evidence_files(evidence_status);
CREATE INDEX IF NOT EXISTS idx_evidence_tier ON evidence_files(storage_tier, created_at);

-- ============================================================================
-- 2. Idempotency-Key Persistence (SDD 6.1)
-- ============================================================================
CREATE TABLE IF NOT EXISTS idempotency_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  method VARCHAR(12) NOT NULL,
  path TEXT NOT NULL,
  idempotency_key VARCHAR(128) NOT NULL,
  request_hash VARCHAR(64) NOT NULL,
  response_status INT NOT NULL,
  response_body JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, method, path, idempotency_key)
);

-- ============================================================================
-- 3. Post-Freeze Auditor Observation Clarifications (Append-Only)
-- ============================================================================
CREATE TABLE IF NOT EXISTS auditor_observation_clarifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  observation_id UUID NOT NULL REFERENCES auditor_observations(id),
  author_id UUID NOT NULL REFERENCES users(id),
  author_role VARCHAR(32) NOT NULL,
  note TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS trg_immutable_obs_clarifications ON auditor_observation_clarifications;
CREATE TRIGGER trg_immutable_obs_clarifications
  BEFORE UPDATE OR DELETE ON auditor_observation_clarifications
  FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- 4. Dual-Authorized Exit Exports
-- ============================================================================
CREATE TABLE IF NOT EXISTS exit_exports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  requested_by UUID NOT NULL REFERENCES users(id),
  approved_by UUID REFERENCES users(id),
  status VARCHAR(24) NOT NULL DEFAULT 'PENDING_APPROVAL'
    CHECK (status IN ('PENDING_APPROVAL', 'COMPLETED', 'REJECTED')),
  reason TEXT NOT NULL,
  approval_comment TEXT,
  file_path TEXT,
  manifest_sha256 VARCHAR(64),
  download_token TEXT UNIQUE,
  download_expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  approved_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);

-- ============================================================================
-- 5. DB-Level Transition Guard Trigger on compliance_records.lifecycle_status
-- ============================================================================
CREATE OR REPLACE FUNCTION fn_guard_compliance_record_status()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.lifecycle_status IS DISTINCT FROM OLD.lifecycle_status THEN
    IF current_setting('bcp.in_transition', true) IS DISTINCT FROM 'true' THEN
      RAISE EXCEPTION 'Direct lifecycle_status mutation forbidden; execute via bcp.* transition functions';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_guard_compliance_record_status ON compliance_records;
CREATE TRIGGER trg_guard_compliance_record_status
  BEFORE UPDATE ON compliance_records
  FOR EACH ROW EXECUTE FUNCTION fn_guard_compliance_record_status();

-- ============================================================================
-- 6. Sanctioned bcp.* State Transition Functions (SDD 2.5, 4.1, 5.3)
-- ============================================================================

-- 6a. bcp.submit_version
CREATE OR REPLACE FUNCTION bcp.submit_version(
  p_record_id UUID,
  p_response_type VARCHAR,
  p_field_responses JSONB,
  p_na_reason TEXT,
  p_action_plan TEXT,
  p_target_date DATE,
  p_submitted_by UUID,
  p_submission_source VARCHAR,
  p_client_captured_at TIMESTAMPTZ,
  p_capture_lat DOUBLE PRECISION,
  p_capture_lng DOUBLE PRECISION,
  p_capture_accuracy_m DOUBLE PRECISION,
  p_device_id VARCHAR,
  p_sync_conflict BOOLEAN,
  p_evidence_ids UUID[]
) RETURNS TABLE (
  version_id UUID,
  version_number INT,
  resulting_status VARCHAR,
  new_version_lock INT
) AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_next_ver INT;
  v_ver_id UUID;
  v_next_status VARCHAR(32);
  v_unverified_cnt INT;
BEGIN
  SELECT * INTO v_rec FROM compliance_records WHERE id = p_record_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Compliance record % not found', p_record_id;
  END IF;

  -- Reject if any attached evidence is not VERIFIED
  IF p_evidence_ids IS NOT NULL AND array_length(p_evidence_ids, 1) > 0 THEN
    SELECT COUNT(*) INTO v_unverified_cnt
    FROM evidence_files
    WHERE id = ANY(p_evidence_ids)
      AND (branch_id <> v_rec.branch_id OR evidence_status <> 'VERIFIED');
    IF v_unverified_cnt > 0 THEN
      RAISE EXCEPTION 'EVIDENCE_NOT_VERIFIED: Attached evidence must pass quarantine scan and belong to branch';
    END IF;
  END IF;

  v_next_ver := COALESCE(v_rec.latest_version_number, 0) + 1;
  v_next_status := CASE
    WHEN v_rec.lifecycle_status = 'REFERRED_TO_RO' THEN 'REFERRED_TO_RO'
    ELSE 'PENDING_RO_CHECK'
  END;

  INSERT INTO record_versions (
    record_id, parameter_version_id, version_number, response_type, field_responses,
    na_reason, action_plan, target_date, submitted_by, submission_source,
    client_captured_at, capture_latitude, capture_longitude, capture_accuracy_m,
    device_id, sync_conflict
  ) VALUES (
    v_rec.id, v_rec.current_parameter_version_id, v_next_ver, p_response_type,
    COALESCE(p_field_responses, '{}'::jsonb), p_na_reason, p_action_plan, p_target_date,
    p_submitted_by, COALESCE(p_submission_source, 'WEB'),
    COALESCE(p_client_captured_at, NOW()), p_capture_lat, p_capture_lng,
    p_capture_accuracy_m, p_device_id, COALESCE(p_sync_conflict, false)
  ) RETURNING id INTO v_ver_id;

  IF p_evidence_ids IS NOT NULL AND array_length(p_evidence_ids, 1) > 0 THEN
    UPDATE evidence_files
    SET record_id = v_rec.id, record_version_id = v_ver_id
    WHERE id = ANY(p_evidence_ids) AND branch_id = v_rec.branch_id;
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
$$ LANGUAGE plpgsql;

-- 6b. bcp.decide_version (RO Checker)
CREATE OR REPLACE FUNCTION bcp.decide_version(
  p_record_id UUID,
  p_actor_id UUID,
  p_actor_role VARCHAR,
  p_decision_type VARCHAR,
  p_reason_code VARCHAR,
  p_comment TEXT,
  p_refresh_days INT
) RETURNS TABLE (
  decision_id UUID,
  resulting_status VARCHAR,
  return_count_90d INT,
  repeat_alert_triggered BOOLEAN
) AS $$
DECLARE
  v_rec compliance_records%ROWTYPE;
  v_ver record_versions%ROWTYPE;
  v_resulting VARCHAR(32);
  v_dec_id UUID;
  v_ret_cnt INT := 0;
  v_repeat_alert BOOLEAN := false;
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

  IF v_ver.submitted_by = p_actor_id THEN
    RAISE EXCEPTION 'SELF_CHECK_FORBIDDEN: Actor cannot decide on self-submitted version';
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
    record_id, record_version_id, actor_id, actor_role, decision_type,
    reason_code, comment, resulting_status
  ) VALUES (
    v_rec.id, v_ver.id, p_actor_id, p_actor_role, p_decision_type,
    p_reason_code, COALESCE(p_comment, ''), v_resulting
  ) RETURNING id INTO v_dec_id;

  v_ret_cnt := v_rec.return_count_90d;
  IF p_decision_type = 'RETURN' THEN
    SELECT COUNT(*)::int INTO v_ret_cnt
    FROM record_decisions
    WHERE record_id = v_rec.id
      AND decision_type IN ('RETURN', 'HO_RETURN_TO_BRANCH')
      AND decided_at >= NOW() - INTERVAL '90 days';
    IF v_ret_cnt >= 3 AND NOT v_rec.repeat_return_alerted THEN
      v_repeat_alert := true;
    END IF;
  END IF;

  PERFORM set_config('bcp.in_transition', 'true', true);
  UPDATE compliance_records
  SET lifecycle_status = v_resulting,
      last_accepted_version_id = CASE WHEN v_resulting <> 'RETURNED_TO_BRANCH' THEN v_ver.id ELSE last_accepted_version_id END,
      last_accepted_at = CASE WHEN v_resulting <> 'RETURNED_TO_BRANCH' THEN NOW() ELSE last_accepted_at END,
      refresh_due_date = CASE WHEN v_resulting <> 'RETURNED_TO_BRANCH' THEN (CURRENT_DATE + (COALESCE(p_refresh_days, 90) || ' days')::interval)::date ELSE refresh_due_date END,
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
$$ LANGUAGE plpgsql;

-- 6c. bcp.ho_supervise
CREATE OR REPLACE FUNCTION bcp.ho_supervise(
  p_record_id UUID,
  p_actor_id UUID,
  p_actor_role VARCHAR,
  p_action VARCHAR,
  p_note TEXT
) RETURNS TABLE (
  decision_id UUID,
  resulting_status VARCHAR,
  due_for_refresh BOOLEAN
) AS $$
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
    record_id, record_version_id, actor_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.id, v_rec.latest_version_id, p_actor_id, p_actor_role, p_action, p_note, v_resulting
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
$$ LANGUAGE plpgsql;

-- 6d. bcp.auditor_act_on_record (called when HO forwards/refers an auditor observation)
CREATE OR REPLACE FUNCTION bcp.auditor_act_on_record(
  p_record_id UUID,
  p_actor_id UUID,
  p_actor_role VARCHAR,
  p_decision VARCHAR,
  p_comment TEXT
) RETURNS BOOLEAN AS $$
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
    record_id, record_version_id, actor_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.id, v_rec.latest_version_id, p_actor_id, p_actor_role, v_dec_type,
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
$$ LANGUAGE plpgsql;

-- ============================================================================
-- 7. Restricted Application Database Role: bcp_app (Second Lock per SDD)
-- ============================================================================
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bcp_app') THEN
    CREATE ROLE bcp_app LOGIN PASSWORD 'bcp_app_password_2026';
  END IF;
END $$;

GRANT USAGE ON SCHEMA public, bcp TO bcp_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO bcp_app;

-- Mutable operational tables
GRANT SELECT, INSERT, UPDATE, DELETE ON
  regions, branches, users, user_roles, user_devices, user_sessions,
  otp_challenges, system_settings_versions, parameters, parameter_versions,
  record_drafts, resumable_uploads, auditor_assignments, auditor_visits,
  notifications, notification_deliveries, report_jobs, report_schedules,
  audit_daily_anchors, idempotency_keys, exit_exports
TO bcp_app;

-- Protected operational tables (NO DELETE!)
GRANT SELECT, INSERT, UPDATE ON
  compliance_records, evidence_files, auditor_observations
TO bcp_app;

-- Strictly append-only tables: SELECT + INSERT ONLY (NO UPDATE, NO DELETE, NO TRUNCATE!)
GRANT SELECT, INSERT ON
  record_versions, record_decisions, audit_logs, auditor_observation_clarifications
TO bcp_app;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA bcp TO bcp_app;
