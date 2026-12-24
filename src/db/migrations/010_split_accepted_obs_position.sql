-- ============================================================================
-- Migration 010: Split Accepted vs Accepted With Observation counts in
--                Compliance Position summary tables (PD-25 exact compliance)
-- ============================================================================

ALTER TABLE compliance_position_ro_summary
  ADD COLUMN IF NOT EXISTS accepted_cnt INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS accepted_obs_cnt INT NOT NULL DEFAULT 0;

ALTER TABLE compliance_position_branch_summary
  ADD COLUMN IF NOT EXISTS accepted_cnt INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS accepted_obs_cnt INT NOT NULL DEFAULT 0;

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
    total_cnt, compliant_cnt, accepted_cnt, accepted_obs_cnt,
    non_compliant_cnt, not_applicable_cnt,
    pending_ro_cnt, returned_cnt, not_captured_cnt, withdrawn_cnt,
    due_refresh_cnt, overdue_cnt, updated_at
  )
  SELECT
    cr.tenant_id,
    b.region_id,
    cr.parameter_id,
    COUNT(*)::int AS total_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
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

CREATE OR REPLACE FUNCTION bcp.rebuild_branch_position_summary(
  p_tenant_id UUID DEFAULT NULL,
  p_branch_id UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  DELETE FROM compliance_position_branch_summary s
  WHERE (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id)
    AND (p_branch_id IS NULL OR s.branch_id = p_branch_id);

  INSERT INTO compliance_position_branch_summary (
    tenant_id, branch_id, region_id,
    total_cnt, compliant_cnt, accepted_cnt, accepted_obs_cnt,
    non_compliant_cnt, not_applicable_cnt,
    pending_ro_cnt, returned_cnt, not_captured_cnt, withdrawn_cnt,
    due_refresh_cnt, overdue_cnt, updated_at
  )
  SELECT
    cr.tenant_id,
    cr.branch_id,
    b.region_id,
    COUNT(*)::int AS total_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status IN ('ACCEPTED','ACCEPTED_WITH_OBSERVATION') AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS compliant_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_cnt,
    COUNT(*) FILTER (WHERE cr.lifecycle_status = 'ACCEPTED_WITH_OBSERVATION' AND COALESCE(rv.response_type, 'COMPLIANT') = 'COMPLIANT')::int AS accepted_obs_cnt,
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
    AND (p_branch_id IS NULL OR cr.branch_id = p_branch_id)
  GROUP BY cr.tenant_id, cr.branch_id, b.region_id;
END;
$$;

-- Backfill existing summary rows across all tenants
SELECT bcp.rebuild_position_summary(NULL, NULL, NULL);
SELECT bcp.rebuild_branch_position_summary(NULL, NULL);
