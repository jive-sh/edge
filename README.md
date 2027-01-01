# `@jive-sh/edge`

Cloudflare Edge Workers for Jive, built on [`jive-abstract-backend-cloudflare`](https://github.com/jive-sh/jive-abstract-backend-cloudflare) and Alchemy (`2.0.0-beta.88`).

## Unified Worker (`src/workers/jive-edge.ts` & `src/handlers/`)

Deploys as a single Cloudflare Worker (`jive-edge`, matching the Jive `deployment:jive-edge` grant) that dispatches `fetch` by hostname/path and `scheduled` by `controller.cron` across three modular handlers in `src/handlers/`:

- **`webhook-ingress`** (`webhook.api.jive.sh`):
  - `POST /<connector>`: Declarative, secret-free edge verification (`ip-allowlist-feed`, `ip-allowlist-static`, `mtls-client-cert`, `ed25519-public-key`), body-size capping, optional edge handshakes (`header-equals-ok`, `json-field-echo`, `json-literal`), lookup by `(connector, routing_key)` → immutable `org_uuid`, durable D1 outbox enqueue (deduplicated on `(connector, delivery_id)`), and immediate delivery attempt to `https://<org_uuid>.org.jive.sh/connectors/<connector_mount>/webhook`.
  - `PUT /routes` & `DELETE /routes/:connector/:routingKey`: Authenticated via `EDGE_ROUTES_TOKEN`; stores immutable `org_uuid` routing entries (never mutable `.convex.site` URLs).
  - `scheduled` (`* * * * *`): Drains up to 50 due `webhook_outbox` retries with exponential backoff (`30s`, `2m`, `10m`, `30m`, `2h`; max 5 attempts → `dead_letter`).
- **`org-proxy`** (`*.org.jive.sh`):
  - Validates strictly lowercase RFC-4122 `<org-uuid>.org.jive.sh` hostnames, resolves backing `.convex.site` origins from D1 `org_origins` (refreshing on cache miss via `@jive-sh/server`'s `GET /internal/org-origin?uuid=<org-uuid>` using `EDGE_INTERNAL_TOKEN`), and proxies requests with `Host` rewritten to the backing Convex site host.
- **`package-indexer`** (`*/15 * * * *`):
  - Walks public npm Jive packages (`jive-abstract-*`, `jive-connector-*`, `jive-resource-provider-*`, `jive-agentic-workflow-*`), validates `jive.connector.webhookIngress` descriptors into D1 `connector_ingress_rules`, refreshes declared `ip-allowlist-feed` URLs into D1 `ip_allowlist_cache`, and commits canonical `index.json` to `jive-sh/package-index` only when changed.

## Out-of-Band Alert Sender (`src/lib/out-of-band-alert.ts`, REQ-13)

Zero-Convex Tier 0 alerting primitive for Cloudflare edge watchdogs (e.g. shared Convex quota/outage alarms):

```ts
sendOutOfBandAlert(
  {
    alertKey,
    severity, // "info" | "warning" | "critical"
    title,
    body,
    maybeUrl, // Option.Option<string> (https:// only)
    maybeDedupeWindowSeconds, // Option.Option<number> (defaults to 3600s)
  },
  deps,
) // Effect.Effect<{ readonly delivered: boolean; readonly deduped: boolean }, string>
```

- **Zero Convex dependency:** never queries Convex or `@jive-sh/server`.
- **D1-backed atomic deduplication (`migrations/0002_out_of_band_alerts.sql`):** claims `alert_key` atomically with a 60s self-healing lease, suppresses duplicate alerts within `dedupeWindowSeconds`, immediately delivers on severity escalation (`info < warning < critical`), and releases the claim on delivery failure so failed alerts retry without poisoning the dedupe window.
- **Pluggable transport + bounded retries:** `OutOfBandAlertTransport` ships with `createExpoPushTransport` targeting Expo Push API (`https://exp.host/--/api/v2/push/send`) with bounded exponential backoff + `Retry-After` support for transient failures (5xx, 429, 408, network errors, `MessageRateExceeded`) and fail-fast handling for permanent 4xx / `DeviceNotRegistered` errors.
- **Worker bindings (optional in `alchemy.run.ts`):**
  - `OUT_OF_BAND_ALERT_EXPO_TOKENS` (secret): comma- or whitespace-separated Expo push tokens (`ExponentPushToken[...]` / `ExpoPushToken[...]`).
  - `OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN` (secret, optional): Bearer token for Expo Enhanced Push Security.
  - `OUT_OF_BAND_ALERT_EXPO_URL` (optional): override for Expo Push API URL (default `https://exp.host/--/api/v2/push/send`).
  - `OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID` (optional): Android notification channel ID (default `sign-in-requests`, matching `jive-sh/app`'s existing `AndroidImportance.MAX` channel).

## D1 Schema (`migrations/0001_initial.sql`, `migrations/0002_out_of_band_alerts.sql`)

- `connector_ingress_rules`
- `ip_allowlist_cache`
- `webhook_routes`
- `webhook_outbox` (indexed on `(status, next_attempt_at)` and `UNIQUE(connector, delivery_id)`)
- `org_origins`
- `out_of_band_alerts` (`PRIMARY KEY (alert_key)`, atomic claim lease + deduplication state)

## Commands

```bash
bun run jive:cicd:build
bun test
bun run jive:cicd:audit
```
