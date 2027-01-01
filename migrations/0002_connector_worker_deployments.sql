-- Tracks automated private Cloudflare Worker connector deployments driven by the npm package indexer.
-- `deployed_version` and `deployed_at` are updated ONLY after tarball integrity checks, Cloudflare Worker upload,
-- private exposure verification (workers_dev = false, preview_urls = false, zero public routes), and readiness checks pass.

CREATE TABLE IF NOT EXISTS connector_worker_deployments (
  connector TEXT PRIMARY KEY,
  package_name TEXT NOT NULL,
  script_name TEXT NOT NULL,
  entrypoint TEXT NOT NULL,
  dispatch_namespace TEXT,
  deployed_version TEXT,
  deployed_integrity TEXT,
  deployed_etag TEXT,
  deployed_at INTEGER,
  last_attempted_version TEXT NOT NULL,
  last_attempt_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ready', 'failed')),
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_connector_worker_deployments_package
  ON connector_worker_deployments (package_name);
