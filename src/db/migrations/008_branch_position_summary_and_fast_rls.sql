-- ============================================================================
-- Migration 008: Pre-Aggregated Branch Position Summary (sub-second 1,320-branch
--                BRANCH_PARAMETER load) + Lean SQL RLS Helper
-- ============================================================================

CREATE OR REPLACE FUNCTION bcp.rls_branch_in_scope(p_tenant_id UUID, p_branch_id UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
AS $$
  SELECT
    p_tenant_id IS NOT NULL
    AND NULLIF(current_setting('bcp.tenant_id', true), '') IS NOT NULL
    AND p_tenant_id::text = current_setting('bcp.tenant_id', true)
    AND (
      current_setting('bcp.scope_type', true) = 'BANK'
      OR (
        current_setting('bcp.scope_type', true) = 'REGION'
        AND (
          (
            NULLIF(current_setting('bcp.region_id', true), '') IS NOT NULL
            AND EXISTS (
              SELECT 1 FROM branches b
              WHERE b.id = p_branch_id
                AND b.tenant_id = p_tenant_id
                AND b.region_id::text = current_setting('bcp.region_id', true)
            )
          )
          OR (
            NULLIF(current_setting('bcp.branch_ids', true), '') IS NOT NULL
            AND p_branch_id::text = ANY(string_to_array(current_setting('bcp.branch_ids', true), ','))
          )
        )
      )
      OR (
        current_setting('bcp.scope_type', true) = 'BRANCH'
        AND NULLIF(current_setting('bcp.branch_ids', true), '') IS NOT NULL
        AND p_branch_id::text = ANY(string_to_array(current_setting('bcp.branch_ids', true), ','))
      )
    );
$$;

CREATE TABLE IF NOT EXISTS compliance_position_branch_summary (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  region_id UUID NOT NULL REFERENCES regions(id) ON DELETE CASCADE,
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
  PRIMARY KEY (tenant_id, branch_id)
);

CREATE INDEX IF NOT EXISTS idx_cp_branch_summary_tenant_region
  ON compliance_position_branch_summary (tenant_id, region_id, branch_id);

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
    total_cnt, compliant_cnt, non_compliant_cnt, not_applicable_cnt,
    pending_ro_cnt, returned_cnt, not_captured_cnt, withdrawn_cnt,
    due_refresh_cnt, overdue_cnt, updated_at
  )
  SELECT
    cr.tenant_id,
    cr.branch_id,
    b.region_id,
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
    AND (p_branch_id IS NULL OR cr.branch_id = p_branch_id)
  GROUP BY cr.tenant_id, cr.branch_id, b.region_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.fn_refresh_position_summary_stmt()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  k RECORD;
  b_rec RECORD;
BEGIN
  FOR k IN
    SELECT DISTINCT nt.tenant_id, b.region_id, nt.parameter_id
    FROM new_rows nt
    JOIN branches b ON b.id = nt.branch_id
  LOOP
    PERFORM bcp.rebuild_position_summary(k.tenant_id, k.region_id, k.parameter_id);
  END LOOP;

  FOR b_rec IN
    SELECT DISTINCT nt.tenant_id, nt.branch_id
    FROM new_rows nt
  LOOP
    PERFORM bcp.rebuild_branch_position_summary(b_rec.tenant_id, b_rec.branch_id);
  END LOOP;
  RETURN NULL;
END;
$$;

ALTER TABLE compliance_position_branch_summary ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_rls_branch_pos_summary ON compliance_position_branch_summary;
CREATE POLICY p_rls_branch_pos_summary ON compliance_position_branch_summary
  USING (bcp.rls_branch_in_scope(tenant_id, branch_id));

GRANT SELECT ON compliance_position_branch_summary TO bcp_app;
GRANT EXECUTE ON FUNCTION bcp.rebuild_branch_position_summary(UUID, UUID) TO bcp_app;

SELECT bcp.rebuild_branch_position_summary(NULL, NULL);
