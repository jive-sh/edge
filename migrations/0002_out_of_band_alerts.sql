-- A claim belongs to one owner and one alarm. Preserve the last successful
-- severity while attempting an escalation so a failed escalation can retry.
CREATE TABLE IF NOT EXISTS alert_dedupe (
  owner_account_id TEXT NOT NULL,
  alert_key TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  last_sent_at_ms INTEGER NOT NULL,
  delivery_count INTEGER NOT NULL DEFAULT 0,
  claim_id TEXT,
  claim_expires_at_ms INTEGER,
  last_error TEXT,
  PRIMARY KEY (owner_account_id, alert_key)
);

-- A phone can belong to only one account at a time. Keep expired and revoked
-- registrations so an older bootstrap secret cannot reactivate them.
CREATE TABLE IF NOT EXISTS alert_targets (
  expo_push_token TEXT PRIMARY KEY NOT NULL,
  owner_account_id TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision > 0),
  -- A withdrawal can arrive before that owner's registration, while a different owner is still active.
  revoked_through INTEGER NOT NULL DEFAULT 0 CHECK (revoked_through >= 0),
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_targets_owner_expiry
  ON alert_targets (owner_account_id, expires_at_ms);
