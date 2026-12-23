-- Helper RPC returning integer usage counts per tenant for Platform Super Admin
-- without exposing any row-level compliance/evidence data across tenant boundaries.
CREATE OR REPLACE FUNCTION bcp.get_tenant_usage_counts(p_tenant_id UUID)
RETURNS TABLE(records_count INT, evidence_count INT, report_jobs_count INT)
LANGUAGE SQL
STABLE
SECURITY DEFINER
AS $$
  SELECT
    (SELECT COUNT(*)::int FROM compliance_records WHERE tenant_id = p_tenant_id),
    (SELECT COUNT(*)::int FROM evidence_files WHERE tenant_id = p_tenant_id),
    (SELECT COUNT(*)::int FROM report_jobs WHERE tenant_id = p_tenant_id);
$$;

GRANT EXECUTE ON FUNCTION bcp.get_tenant_usage_counts(UUID) TO bcp_app;
