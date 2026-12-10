-- Multi-Tenancy & Platform SUPER_ADMIN Migration
-- Introduces `tenants` platform registry, `tenant_id` isolation across all tenant tables,
-- composite per-tenant unique constraints, platform SUPER_ADMIN role/scope, and updated bcp.* functions.

-- ============================================================================
-- 1. Platform Tenants Registry + Default Seeded Tenant
-- ============================================================================
CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code VARCHAR(32) UNIQUE NOT NULL,
  name VARCHAR(200) NOT NULL,
  name_hi VARCHAR(200) NOT NULL DEFAULT '',
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
  contact_email VARCHAR(200) NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status);

INSERT INTO tenants (id, code, name, name_hi, status, contact_email, notes)
VALUES (
  '00000000-0000-4000-8000-000000000001',
  'DEMOBANK',
  'Demo Bank (Default Tenant)',
  'डेमो बैंक (डिफ़ॉल्ट टेनेंट)',
  'ACTIVE',
  'compliance@demobank.in',
  'Default bank tenant upgraded from single-tenant baseline'
)
ON CONFLICT (id) DO NOTHING;

-- ============================================================================
-- 2. Add tenant_id & SUPER_ADMIN identity columns (safe on append-only triggers)
-- ============================================================================
ALTER TABLE regions
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE branches
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS tenant_id UUID DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE users ALTER COLUMN tenant_id DROP DEFAULT;

UPDATE users SET tenant_id = NULL WHERE is_super_admin = true;
UPDATE users SET tenant_id = '00000000-0000-4000-8000-000000000001' WHERE is_super_admin = false AND tenant_id IS NULL;

ALTER TABLE system_settings_versions
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE parameters
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE parameter_versions
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE compliance_records
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE record_versions
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE record_drafts
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE record_decisions
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE resumable_uploads
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE evidence_files
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE auditor_assignments
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE auditor_visits
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE auditor_observations
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE notifications
  ADD COLUMN IF NOT EXISTS tenant_id UUID DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);
ALTER TABLE notifications ALTER COLUMN tenant_id DROP DEFAULT;

ALTER TABLE report_jobs
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE report_schedules
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

ALTER TABLE exit_exports
  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);

-- audit_logs has BEFORE UPDATE OR DELETE append-only trigger:
-- Adding DEFAULT populates existing rows via metadata without firing UPDATE triggers,
-- then dropping DEFAULT allows NULL tenant_id for platform-level Super Admin events.
ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS tenant_id UUID DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);
ALTER TABLE audit_logs ALTER COLUMN tenant_id DROP DEFAULT;

ALTER TABLE audit_daily_anchors
  ADD COLUMN IF NOT EXISTS tenant_id UUID DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants(id);
ALTER TABLE audit_daily_anchors ALTER COLUMN tenant_id DROP DEFAULT;

-- ============================================================================
-- 3. Drop single-tenant global constraints & update CHECK / UNIQUE rules
-- ============================================================================
DO $$
DECLARE
  c RECORD;
BEGIN
  -- Drop single-column UNIQUE constraints that must become per-tenant
  FOR c IN
    SELECT con.conname, rel.relname
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND con.contype = 'u'
      AND (
        (rel.relname = 'regions' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'code')])
        OR (rel.relname = 'branches' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'code')])
        OR (rel.relname = 'users' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'employee_code')])
        OR (rel.relname = 'system_settings_versions' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'version_number')])
        OR (rel.relname = 'parameters' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'code')])
        OR (rel.relname = 'compliance_records' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'record_code')])
        OR (rel.relname = 'audit_daily_anchors' AND con.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = rel.oid AND attname = 'anchor_date')])
      )
  LOOP
    EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', c.relname, c.conname);
  END LOOP;

  -- Drop old user_roles CHECK constraints for role / scope_type so SUPER_ADMIN & PLATFORM are valid
  FOR c IN
    SELECT con.conname
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'user_roles'
      AND con.contype = 'c'
  LOOP
    EXECUTE format('ALTER TABLE user_roles DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE user_roles
  ADD CONSTRAINT chk_user_roles_role CHECK (
    role IN (
      'SUPER_ADMIN',
      'BRANCH_USER',
      'RO_CHECKER',
      'HO_SUPERVISOR',
      'HO_APPROVER',
      'HO_VIEWER',
      'AUDITOR',
      'SYSTEM_ADMIN'
    )
  ),
  ADD CONSTRAINT chk_user_roles_scope_type CHECK (
    scope_type IN ('PLATFORM', 'BANK', 'REGION', 'BRANCH')
  );

ALTER TABLE users DROP CONSTRAINT IF EXISTS chk_users_super_admin_tenant;
ALTER TABLE users
  ADD CONSTRAINT chk_users_super_admin_tenant CHECK (
    (is_super_admin = true AND tenant_id IS NULL)
    OR (is_super_admin = false AND tenant_id IS NOT NULL)
  );

-- Recreate per-tenant unique indexes & active partial indexes
DROP INDEX IF EXISTS uniq_active_settings_version;
CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_settings_version
  ON system_settings_versions(tenant_id)
  WHERE status = 'ACTIVE';

CREATE UNIQUE INDEX IF NOT EXISTS uniq_regions_tenant_code
  ON regions(tenant_id, code);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_branches_tenant_code
  ON branches(tenant_id, code);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_users_tenant_emp_code
  ON users(tenant_id, employee_code)
  WHERE tenant_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uniq_users_platform_emp_code
  ON users(employee_code)
  WHERE tenant_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uniq_settings_tenant_version
  ON system_settings_versions(tenant_id, version_number);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_parameters_tenant_code
  ON parameters(tenant_id, code);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_compliance_records_tenant_code
  ON compliance_records(tenant_id, record_code);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_audit_anchor_tenant_date
  ON audit_daily_anchors(tenant_id, anchor_date)
  WHERE tenant_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uniq_audit_anchor_platform_date
  ON audit_daily_anchors(anchor_date)
  WHERE tenant_id IS NULL;

-- Tenant lookup indexes
CREATE INDEX IF NOT EXISTS idx_regions_tenant ON regions(tenant_id);
CREATE INDEX IF NOT EXISTS idx_branches_tenant ON branches(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_parameters_tenant ON parameters(tenant_id);
CREATE INDEX IF NOT EXISTS idx_compliance_records_tenant ON compliance_records(tenant_id);
CREATE INDEX IF NOT EXISTS idx_record_versions_tenant ON record_versions(tenant_id);
CREATE INDEX IF NOT EXISTS idx_record_decisions_tenant ON record_decisions(tenant_id);
CREATE INDEX IF NOT EXISTS idx_evidence_files_tenant ON evidence_files(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auditor_visits_tenant ON auditor_visits(tenant_id);
CREATE INDEX IF NOT EXISTS idx_auditor_observations_tenant ON auditor_observations(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_id ON audit_logs(tenant_id, id DESC);

-- ============================================================================
-- 4. Update bcp.* DB Transition Functions to propagate & verify tenant_id
-- ============================================================================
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

  v_next_ver := COALESCE(v_rec.latest_version_number, 0) + 1;
  v_next_status := CASE
    WHEN v_rec.lifecycle_status = 'REFERRED_TO_RO' THEN 'REFERRED_TO_RO'
    ELSE 'PENDING_RO_CHECK'
  END;

  INSERT INTO record_versions (
    tenant_id, record_id, parameter_version_id, version_number, response_type, field_responses,
    na_reason, action_plan, target_date, submitted_by, submission_source,
    client_captured_at, capture_latitude, capture_longitude, capture_accuracy_m,
    device_id, sync_conflict
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.current_parameter_version_id, v_next_ver, p_response_type,
    COALESCE(p_field_responses, '{}'::jsonb), p_na_reason, p_action_plan, p_target_date,
    p_submitted_by, COALESCE(p_submission_source, 'WEB'),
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
$$ LANGUAGE plpgsql;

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
    tenant_id, record_id, record_version_id, actor_id, actor_role, decision_type,
    reason_code, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_ver.id, p_actor_id, p_actor_role, p_decision_type,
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
    tenant_id, record_id, record_version_id, actor_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.latest_version_id, p_actor_id, p_actor_role, p_action, p_note, v_resulting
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
    tenant_id, record_id, record_version_id, actor_id, actor_role, decision_type, comment, resulting_status
  ) VALUES (
    v_rec.tenant_id, v_rec.id, v_rec.latest_version_id, p_actor_id, p_actor_role, v_dec_type,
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
-- 5. Grant permissions to restricted runtime role bcp_app
-- ============================================================================
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO bcp_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA bcp TO bcp_app;
