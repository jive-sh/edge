-- Out-of-band Tier 0 alert deduplication and delivery state (zero Convex dependency).
-- One row per logical alert_key prevents concurrent or repeated Worker checks from double-paging
-- within dedupe_window_seconds while releasing claims on delivery failure so retries are never poisoned.

CREATE TABLE IF NOT EXISTS out_of_band_alerts (
  alert_key TEXT PRIMARY KEY,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  last_sent_at_ms INTEGER NOT NULL,
  delivery_count INTEGER NOT NULL DEFAULT 0,
  claim_id TEXT,
  claim_expires_at_ms INTEGER,
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_out_of_band_alerts_sent
  ON out_of_band_alerts (last_sent_at_ms);
