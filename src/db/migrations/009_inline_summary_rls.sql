-- Replace per-row SECURITY DEFINER call on branch summary with planner-inlined direct policy
DROP POLICY IF EXISTS p_rls_branch_pos_summary ON compliance_position_branch_summary;
CREATE POLICY p_rls_branch_pos_summary ON compliance_position_branch_summary
  USING (
    NULLIF(current_setting('bcp.tenant_id', true), '') IS NOT NULL
    AND tenant_id::text = current_setting('bcp.tenant_id', true)
    AND (
      current_setting('bcp.scope_type', true) = 'BANK'
      OR (
        current_setting('bcp.scope_type', true) = 'REGION'
        AND region_id::text = current_setting('bcp.region_id', true)
      )
      OR (
        current_setting('bcp.scope_type', true) = 'BRANCH'
        AND branch_id::text = ANY(string_to_array(COALESCE(current_setting('bcp.branch_ids', true), ''), ','))
      )
    )
  );
