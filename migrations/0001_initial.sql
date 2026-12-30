-- Initial D1 schema for @jive-sh/edge:
--   1. connector_ingress_rules: declarative webhook ingress rules indexed from npm jive-connector-* manifests
--   2. ip_allowlist_cache: cached provider CIDR allowlists fetched from declared IP feeds
--   3. webhook_routes: routing table mapping (connector, routing_key) -> immutable org_uuid + mount + connection_id
--   4. webhook_outbox: durable webhook delivery queue with deduplication and retry scheduling
--   5. org_origins: cached mapping from immutable org_uuid -> backing Convex site origin URL

CREATE TABLE IF NOT EXISTS connector_ingress_rules (
  connector TEXT PRIMARY KEY,
  descriptor_json TEXT NOT NULL,
  package_name TEXT NOT NULL,
  package_version TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_allowlist_cache (
  feed_url TEXT PRIMARY KEY,
  cidrs_json TEXT NOT NULL,
  fetched_at INTEGER NOT NULL,
  refresh_interval_seconds INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_routes (
  connector TEXT NOT NULL,
  routing_key TEXT NOT NULL,
  org_uuid TEXT NOT NULL,
  connector_mount TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  registered_at INTEGER NOT NULL,
  PRIMARY KEY (connector, routing_key)
);

CREATE TABLE IF NOT EXISTS webhook_outbox (
  id TEXT PRIMARY KEY,
  delivery_id TEXT NOT NULL,
  connector TEXT NOT NULL,
  routing_key TEXT NOT NULL,
  org_uuid TEXT NOT NULL,
  connector_mount TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  raw_body TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'dead_letter')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  delivered_at INTEGER,
  UNIQUE (connector, delivery_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due
  ON webhook_outbox (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS org_origins (
  org_uuid TEXT PRIMARY KEY,
  convex_site_url TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
