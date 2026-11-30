-- Separate blob persistence table so evidence_files metadata queries remain lightweight
-- while binary files survive ephemeral container restarts (e.g. Render free tier).
CREATE TABLE IF NOT EXISTS evidence_blobs (
  evidence_id UUID PRIMARY KEY REFERENCES evidence_files(id) ON DELETE CASCADE,
  file_bytes BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bcp_app') THEN
    GRANT SELECT, INSERT ON evidence_blobs TO bcp_app;
  END IF;
END $$;
