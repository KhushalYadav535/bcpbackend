-- Branch Compliance Portal — PostgreSQL 16 Schema (Baseline v3.0)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Migration tracking
CREATE TABLE IF NOT EXISTS schema_migrations (
  id SERIAL PRIMARY KEY,
  filename VARCHAR(255) UNIQUE NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 1. Organization Hierarchy: Regions & Branches
-- ============================================================================
CREATE TABLE IF NOT EXISTS regions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code VARCHAR(32) UNIQUE NOT NULL,
  name VARCHAR(150) NOT NULL,
  name_hi VARCHAR(150) NOT NULL DEFAULT '',
  state VARCHAR(100) NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS branches (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code VARCHAR(32) UNIQUE NOT NULL,
  name VARCHAR(200) NOT NULL,
  name_hi VARCHAR(200) NOT NULL DEFAULT '',
  region_id UUID NOT NULL REFERENCES regions(id),
  address TEXT NOT NULL DEFAULT '',
  city VARCHAR(100) NOT NULL DEFAULT '',
  state VARCHAR(100) NOT NULL DEFAULT '',
  pincode VARCHAR(12) NOT NULL DEFAULT '',
  latitude DOUBLE PRECISION NOT NULL,
  longitude DOUBLE PRECISION NOT NULL,
  category VARCHAR(40) NOT NULL DEFAULT 'URBAN',
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_branches_region ON branches(region_id);
CREATE INDEX IF NOT EXISTS idx_branches_attrs ON branches USING GIN (attributes);

-- ============================================================================
-- 2. Identity, Multi-Role Scopes, Device Binding, Sessions & OTP
-- ============================================================================
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  employee_code VARCHAR(50) UNIQUE NOT NULL,
  full_name VARCHAR(150) NOT NULL,
  full_name_hi VARCHAR(150) NOT NULL DEFAULT '',
  email VARCHAR(200) UNIQUE NOT NULL,
  phone VARCHAR(24) NOT NULL DEFAULT '',
  password_hash TEXT,
  sso_subject VARCHAR(255),
  is_active BOOLEAN NOT NULL DEFAULT true,
  preferred_language VARCHAR(5) NOT NULL DEFAULT 'en' CHECK (preferred_language IN ('en', 'hi')),
  daily_digest BOOLEAN NOT NULL DEFAULT false,
  quiet_hours_start VARCHAR(5) DEFAULT '22:00',
  quiet_hours_end VARCHAR(5) DEFAULT '07:00',
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role VARCHAR(32) NOT NULL CHECK (
    role IN (
      'BRANCH_USER',
      'RO_CHECKER',
      'HO_SUPERVISOR',
      'HO_APPROVER',
      'HO_VIEWER',
      'AUDITOR',
      'SYSTEM_ADMIN'
    )
  ),
  scope_type VARCHAR(16) NOT NULL CHECK (scope_type IN ('BANK', 'REGION', 'BRANCH')),
  scope_branch_id UUID REFERENCES branches(id),
  scope_region_id UUID REFERENCES regions(id),
  valid_from DATE NOT NULL DEFAULT CURRENT_DATE,
  valid_to DATE,
  is_active BOOLEAN NOT NULL DEFAULT true,
  assigned_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_scope_branch ON user_roles(scope_branch_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_scope_region ON user_roles(scope_region_id);

CREATE TABLE IF NOT EXISTS user_devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_fingerprint VARCHAR(255) NOT NULL,
  device_name VARCHAR(150) NOT NULL DEFAULT 'Web Browser',
  platform VARCHAR(64) NOT NULL DEFAULT 'WEB',
  is_trusted BOOLEAN NOT NULL DEFAULT false,
  is_revoked BOOLEAN NOT NULL DEFAULT false,
  verified_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, device_fingerprint)
);

CREATE TABLE IF NOT EXISTS user_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id UUID REFERENCES user_devices(id),
  token_jti VARCHAR(128) UNIQUE NOT NULL,
  auth_method VARCHAR(32) NOT NULL CHECK (auth_method IN ('SSO_OIDC', 'SSO_SAML', 'OTP_LOCAL', 'PASSWORD_DEMO')),
  mfa_verified BOOLEAN NOT NULL DEFAULT false,
  is_revoked BOOLEAN NOT NULL DEFAULT false,
  revoked_reason VARCHAR(160),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id, is_revoked);

CREATE TABLE IF NOT EXISTS otp_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  identifier VARCHAR(200) NOT NULL,
  purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('LOGIN', 'MFA', 'DEVICE_BIND', 'VISIT_CLOSE')),
  otp_hash VARCHAR(128) NOT NULL,
  demo_code VARCHAR(10),
  target_ref_id UUID,
  attempts INT NOT NULL DEFAULT 0,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 3. Maker-Checker System Settings (Scoring, SLA, Geofence, Storage)
-- ============================================================================
CREATE TABLE IF NOT EXISTS system_settings_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  version_number INT NOT NULL UNIQUE,
  status VARCHAR(24) NOT NULL CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'ACTIVE', 'SUPERSEDED', 'REJECTED')),
  settings JSONB NOT NULL,
  change_summary TEXT NOT NULL DEFAULT '',
  created_by UUID REFERENCES users(id),
  submitted_by UUID REFERENCES users(id),
  reviewed_by UUID REFERENCES users(id),
  review_comment TEXT,
  activated_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_settings_version
  ON system_settings_versions(status)
  WHERE status = 'ACTIVE';

-- ============================================================================
-- 4. RBI Parameter Master & Versioned Rules / Fields
-- ============================================================================
CREATE TABLE IF NOT EXISTS parameters (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code VARCHAR(64) UNIQUE NOT NULL,
  category VARCHAR(100) NOT NULL,
  category_hi VARCHAR(100) NOT NULL DEFAULT '',
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS parameter_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  parameter_id UUID NOT NULL REFERENCES parameters(id),
  version_number INT NOT NULL,
  status VARCHAR(24) NOT NULL CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'ACTIVE', 'SUPERSEDED', 'RETIRED', 'REJECTED')),
  title VARCHAR(255) NOT NULL,
  title_hi VARCHAR(255) NOT NULL DEFAULT '',
  rbi_circular_ref VARCHAR(150) NOT NULL DEFAULT '',
  guidance_text TEXT NOT NULL DEFAULT '',
  guidance_text_hi TEXT NOT NULL DEFAULT '',
  sample_photo_url TEXT,
  is_critical BOOLEAN NOT NULL DEFAULT false,
  weight NUMERIC(6,2) NOT NULL DEFAULT 10,
  refresh_period_days INT NOT NULL DEFAULT 90,
  fields_schema JSONB NOT NULL DEFAULT '[]'::jsonb,
  applicability_rules JSONB NOT NULL DEFAULT '{"combinator":"all","rules":[]}'::jsonb,
  require_reverify_on_activate BOOLEAN NOT NULL DEFAULT false,
  created_by UUID REFERENCES users(id),
  submitted_by UUID REFERENCES users(id),
  reviewed_by UUID REFERENCES users(id),
  review_comment TEXT,
  activated_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (parameter_id, version_number)
);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_parameter_version
  ON parameter_versions(parameter_id)
  WHERE status = 'ACTIVE';

-- ============================================================================
-- 5. Perpetual Compliance Register, Append-Only Versions, Drafts & Decisions
-- ============================================================================
CREATE TABLE IF NOT EXISTS compliance_records (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  record_code VARCHAR(80) UNIQUE NOT NULL,
  branch_id UUID NOT NULL REFERENCES branches(id),
  parameter_id UUID NOT NULL REFERENCES parameters(id),
  current_parameter_version_id UUID NOT NULL REFERENCES parameter_versions(id),
  lifecycle_status VARCHAR(32) NOT NULL DEFAULT 'NOT_CAPTURED' CHECK (
    lifecycle_status IN (
      'NOT_CAPTURED',
      'PENDING_RO_CHECK',
      'ACCEPTED',
      'ACCEPTED_WITH_OBSERVATION',
      'RETURNED_TO_BRANCH',
      'REFERRED_TO_RO',
      'WITHDRAWN'
    )
  ),
  latest_version_number INT NOT NULL DEFAULT 0,
  latest_version_id UUID,
  last_accepted_version_id UUID,
  due_for_refresh BOOLEAN NOT NULL DEFAULT false,
  refresh_due_date DATE,
  last_accepted_at TIMESTAMPTZ,
  last_submitted_at TIMESTAMPTZ,
  last_reminder_stage VARCHAR(32),
  return_count_90d INT NOT NULL DEFAULT 0,
  repeat_return_alerted BOOLEAN NOT NULL DEFAULT false,
  ro_sla_breached BOOLEAN NOT NULL DEFAULT false,
  version_lock INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (branch_id, parameter_id)
);

CREATE INDEX IF NOT EXISTS idx_compliance_records_branch ON compliance_records(branch_id);
CREATE INDEX IF NOT EXISTS idx_compliance_records_status ON compliance_records(lifecycle_status);
CREATE INDEX IF NOT EXISTS idx_compliance_records_refresh ON compliance_records(due_for_refresh, refresh_due_date);

CREATE TABLE IF NOT EXISTS record_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  record_id UUID NOT NULL REFERENCES compliance_records(id),
  parameter_version_id UUID NOT NULL REFERENCES parameter_versions(id),
  version_number INT NOT NULL,
  response_type VARCHAR(24) NOT NULL CHECK (response_type IN ('COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT')),
  field_responses JSONB NOT NULL DEFAULT '{}'::jsonb,
  na_reason TEXT,
  action_plan TEXT,
  target_date DATE,
  submitted_by UUID NOT NULL REFERENCES users(id),
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  submission_source VARCHAR(24) NOT NULL DEFAULT 'WEB' CHECK (submission_source IN ('WEB', 'MOBILE', 'OFFLINE_SYNC')),
  client_captured_at TIMESTAMPTZ,
  capture_latitude DOUBLE PRECISION,
  capture_longitude DOUBLE PRECISION,
  capture_accuracy_m DOUBLE PRECISION,
  device_id VARCHAR(120),
  sync_conflict BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (record_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_record_versions_record ON record_versions(record_id, version_number DESC);
CREATE INDEX IF NOT EXISTS idx_record_versions_submitted_at ON record_versions(submitted_at);

CREATE TABLE IF NOT EXISTS record_drafts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  record_id UUID NOT NULL REFERENCES compliance_records(id),
  user_id UUID NOT NULL REFERENCES users(id),
  base_version_lock INT NOT NULL DEFAULT 1,
  status VARCHAR(24) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'NEEDS_REVIEW', 'SUBMITTED')),
  response_type VARCHAR(24) CHECK (response_type IN ('COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT')),
  field_responses JSONB NOT NULL DEFAULT '{}'::jsonb,
  na_reason TEXT,
  action_plan TEXT,
  target_date DATE,
  validation_errors JSONB NOT NULL DEFAULT '[]'::jsonb,
  conflict_details JSONB,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (record_id, user_id)
);

CREATE TABLE IF NOT EXISTS record_decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  record_id UUID NOT NULL REFERENCES compliance_records(id),
  record_version_id UUID REFERENCES record_versions(id),
  actor_id UUID NOT NULL REFERENCES users(id),
  actor_role VARCHAR(32) NOT NULL,
  decision_type VARCHAR(36) NOT NULL CHECK (
    decision_type IN (
      'ACCEPT',
      'ACCEPT_WITH_OBSERVATION',
      'RETURN',
      'HO_RETURN_TO_BRANCH',
      'HO_REFER_TO_RO',
      'HO_REQUEST_REFRESH',
      'WITHDRAW',
      'AUDITOR_FORWARD_TO_BRANCH',
      'AUDITOR_REFER_TO_RO'
    )
  ),
  reason_code VARCHAR(64),
  comment TEXT NOT NULL DEFAULT '',
  resulting_status VARCHAR(32) NOT NULL,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_record_decisions_record ON record_decisions(record_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_record_decisions_decided_at ON record_decisions(decided_at);

-- ============================================================================
-- 6. Evidence Files, Resumable Chunked Uploads & Forensics
-- ============================================================================
CREATE TABLE IF NOT EXISTS resumable_uploads (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id UUID NOT NULL REFERENCES branches(id),
  uploaded_by UUID NOT NULL REFERENCES users(id),
  file_name VARCHAR(255) NOT NULL,
  mime_type VARCHAR(100) NOT NULL,
  total_size BIGINT NOT NULL,
  total_chunks INT NOT NULL,
  received_chunks JSONB NOT NULL DEFAULT '[]'::jsonb,
  expected_sha256 VARCHAR(64),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  status VARCHAR(24) NOT NULL DEFAULT 'IN_PROGRESS' CHECK (status IN ('IN_PROGRESS', 'COMPLETED', 'EXPIRED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evidence_files (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id UUID NOT NULL REFERENCES branches(id),
  record_id UUID REFERENCES compliance_records(id),
  record_version_id UUID REFERENCES record_versions(id),
  auditor_observation_id UUID,
  uploaded_by UUID NOT NULL REFERENCES users(id),
  file_name VARCHAR(255) NOT NULL,
  mime_type VARCHAR(100) NOT NULL,
  file_size BIGINT NOT NULL,
  storage_path TEXT NOT NULL,
  sha256_hash VARCHAR(64) NOT NULL,
  perceptual_hash VARCHAR(32),
  width INT,
  height INT,
  latitude DOUBLE PRECISION,
  longitude DOUBLE PRECISION,
  gps_accuracy_m DOUBLE PRECISION,
  distance_from_branch_m DOUBLE PRECISION,
  captured_at TIMESTAMPTZ,
  device_info JSONB NOT NULL DEFAULT '{}'::jsonb,
  stamp_data JSONB NOT NULL DEFAULT '{}'::jsonb,
  flags JSONB NOT NULL DEFAULT '[]'::jsonb,
  has_flags BOOLEAN NOT NULL DEFAULT false,
  year INT NOT NULL DEFAULT EXTRACT(YEAR FROM NOW()),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_branch_year ON evidence_files(branch_id, year);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_files(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_phash ON evidence_files(perceptual_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_record_version ON evidence_files(record_version_id);

-- ============================================================================
-- 7. Auditor Assignments, Geofenced Visits & Frozen Observations
-- ============================================================================
CREATE TABLE IF NOT EXISTS auditor_assignments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id UUID NOT NULL REFERENCES branches(id),
  auditor_user_id UUID NOT NULL REFERENCES users(id),
  valid_from DATE NOT NULL,
  valid_to DATE NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  assigned_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_auditor_per_branch
  ON auditor_assignments(branch_id)
  WHERE is_active = true;

CREATE TABLE IF NOT EXISTS auditor_visits (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id UUID NOT NULL REFERENCES branches(id),
  auditor_user_id UUID NOT NULL REFERENCES users(id),
  assignment_id UUID REFERENCES auditor_assignments(id),
  status VARCHAR(24) NOT NULL DEFAULT 'IN_PROGRESS' CHECK (status IN ('IN_PROGRESS', 'CLOSED')),
  start_latitude DOUBLE PRECISION,
  start_longitude DOUBLE PRECISION,
  start_distance_m DOUBLE PRECISION,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  closed_at TIMESTAMPTZ,
  closing_summary TEXT,
  close_otp_verified BOOLEAN NOT NULL DEFAULT false,
  offline_pack_downloaded_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_auditor_visits_branch ON auditor_visits(branch_id, started_at DESC);

CREATE TABLE IF NOT EXISTS auditor_observations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  visit_id UUID NOT NULL REFERENCES auditor_visits(id),
  branch_id UUID NOT NULL REFERENCES branches(id),
  record_id UUID REFERENCES compliance_records(id),
  auditor_user_id UUID NOT NULL REFERENCES users(id),
  severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'SERIOUS')),
  title VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  is_frozen BOOLEAN NOT NULL DEFAULT false,
  ho_decision VARCHAR(32) NOT NULL DEFAULT 'PENDING' CHECK (
    ho_decision IN ('PENDING', 'NOTED', 'FORWARDED_TO_BRANCH', 'REFERRED_TO_RO', 'CLOSED')
  ),
  ho_decided_by UUID REFERENCES users(id),
  ho_decision_comment TEXT,
  ho_decided_at TIMESTAMPTZ,
  escalated_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_observations_visit ON auditor_observations(visit_id);
CREATE INDEX IF NOT EXISTS idx_observations_ho_decision ON auditor_observations(ho_decision, created_at);

-- ============================================================================
-- 8. Notifications, Deliveries & Background Reports
-- ============================================================================
CREATE TABLE IF NOT EXISTS notifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  event_type VARCHAR(48) NOT NULL,
  title VARCHAR(255) NOT NULL,
  title_hi VARCHAR(255) NOT NULL DEFAULT '',
  message TEXT NOT NULL,
  message_hi TEXT NOT NULL DEFAULT '',
  severity VARCHAR(16) NOT NULL DEFAULT 'INFO' CHECK (severity IN ('INFO', 'WARNING', 'URGENT', 'CRITICAL')),
  entity_type VARCHAR(48),
  entity_id UUID,
  is_read BOOLEAN NOT NULL DEFAULT false,
  read_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON notifications(user_id, is_read, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_deliveries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  notification_id UUID NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  channel VARCHAR(16) NOT NULL CHECK (channel IN ('IN_APP', 'EMAIL', 'SMS', 'DIGEST')),
  recipient VARCHAR(200) NOT NULL DEFAULT '',
  status VARCHAR(24) NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'SENT', 'DEFERRED_QUIET_HOURS', 'FAILED')),
  provider_response TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  sent_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS report_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_type VARCHAR(48) NOT NULL CHECK (
    report_type IN ('BRANCH_STATEMENT', 'AUDITOR_OBSERVATIONS', 'SCORE_TRENDS', 'RO_QUALITY')
  ),
  format VARCHAR(12) NOT NULL CHECK (format IN ('PDF', 'XLSX')),
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  requested_by UUID REFERENCES users(id),
  status VARCHAR(24) NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'PROCESSING', 'COMPLETED', 'FAILED')),
  file_path TEXT,
  file_name VARCHAR(255),
  document_hash VARCHAR(64),
  score_config_version INT,
  download_token TEXT UNIQUE,
  download_expires_at TIMESTAMPTZ,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS report_schedules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(150) NOT NULL,
  report_type VARCHAR(48) NOT NULL CHECK (
    report_type IN ('BRANCH_STATEMENT', 'AUDITOR_OBSERVATIONS', 'SCORE_TRENDS', 'RO_QUALITY')
  ),
  format VARCHAR(12) NOT NULL CHECK (format IN ('PDF', 'XLSX')),
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  frequency VARCHAR(24) NOT NULL CHECK (frequency IN ('DAILY', 'WEEKLY', 'MONTHLY')),
  recipient_emails JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by UUID REFERENCES users(id),
  is_active BOOLEAN NOT NULL DEFAULT true,
  last_run_at TIMESTAMPTZ,
  next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '1 day',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 9. Hash-Chained Tamper-Evident Audit Trail & Daily Anchors
-- ============================================================================
CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  event_uuid UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
  actor_user_id UUID,
  actor_role VARCHAR(32),
  action VARCHAR(80) NOT NULL,
  entity_type VARCHAR(64) NOT NULL,
  entity_id VARCHAR(128),
  branch_id UUID,
  region_id UUID,
  ip_address VARCHAR(64),
  user_agent TEXT,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash VARCHAR(64) NOT NULL,
  entry_hash VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_branch ON audit_logs(branch_id);

CREATE TABLE IF NOT EXISTS audit_daily_anchors (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  anchor_date DATE UNIQUE NOT NULL,
  last_audit_id BIGINT NOT NULL,
  last_entry_hash VARCHAR(64) NOT NULL,
  entry_count INT NOT NULL,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 10. Database-Level Append-Only & Perpetual Immutability Triggers
-- ============================================================================
CREATE OR REPLACE FUNCTION fn_forbid_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Append-only violation on table %: % is prohibited', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_record_versions ON record_versions;
CREATE TRIGGER trg_immutable_record_versions
  BEFORE UPDATE OR DELETE ON record_versions
  FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS trg_immutable_record_decisions ON record_decisions;
CREATE TRIGGER trg_immutable_record_decisions
  BEFORE UPDATE OR DELETE ON record_decisions
  FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS trg_immutable_audit_logs ON audit_logs;
CREATE TRIGGER trg_immutable_audit_logs
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

DROP TRIGGER IF EXISTS trg_perpetual_compliance_records ON compliance_records;
CREATE TRIGGER trg_perpetual_compliance_records
  BEFORE DELETE ON compliance_records
  FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE OR REPLACE FUNCTION fn_protect_auditor_observation()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Auditor observations cannot be deleted';
  END IF;
  IF OLD.is_frozen = true THEN
    IF NEW.visit_id IS DISTINCT FROM OLD.visit_id
      OR NEW.branch_id IS DISTINCT FROM OLD.branch_id
      OR NEW.record_id IS DISTINCT FROM OLD.record_id
      OR NEW.auditor_user_id IS DISTINCT FROM OLD.auditor_user_id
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
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_protect_auditor_observations ON auditor_observations;
CREATE TRIGGER trg_protect_auditor_observations
  BEFORE UPDATE OR DELETE ON auditor_observations
  FOR EACH ROW EXECUTE FUNCTION fn_protect_auditor_observation();
