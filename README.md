# `@jive-sh/edge`

Cloudflare Edge Workers for Jive, built on [`jive-abstract-backend-cloudflare`](https://github.com/jive-sh/jive-abstract-backend-cloudflare) and Alchemy (`2.0.0-beta.88`).

## Unified Worker (`src/workers/jive-edge.ts` & `src/handlers/`)

Deploys as a single Cloudflare Worker (`jive-edge`, matching the Jive `deployment:jive-edge` grant) that dispatches `fetch` by hostname/path and `scheduled` by `controller.cron` across the handlers in `src/handlers/`:

- **`webhook-ingress`** (`webhook.api.jive.sh`):
  - `POST /<connector>`: Declarative, secret-free edge verification (`ip-allowlist-feed`, `ip-allowlist-static`, `mtls-client-cert`, `ed25519-public-key`), body-size capping, optional edge handshakes (`header-equals-ok`, `json-field-echo`, `json-literal`), lookup by `(connector, routing_key)` → immutable `org_uuid`, durable D1 outbox enqueue (deduplicated on `(connector, delivery_id)`), and immediate delivery attempt to `https://<org_uuid>.org.jive.sh/connectors/<connector_mount>/webhook`.
  - `PUT /routes` & `DELETE /routes/:connector/:routingKey`: Authenticated via `EDGE_ROUTES_TOKEN`; stores immutable `org_uuid` routing entries (never mutable `.convex.site` URLs).
  - `scheduled` (`* * * * *`): Drains up to 50 due `webhook_outbox` retries with exponential backoff (`30s`, `2m`, `10m`, `30m`, `2h`; max 5 attempts → `dead_letter`).
- **`org-proxy`** (`*.org.jive.sh`):
  - Validates strictly lowercase RFC-4122 `<org-uuid>.org.jive.sh` hostnames, resolves backing `.convex.site` origins from D1 `org_origins` (refreshing on cache miss via `@jive-sh/server`'s `GET /internal/org-origin?uuid=<org-uuid>` using `EDGE_INTERNAL_TOKEN`), and proxies requests with `Host` rewritten to the backing Convex site host.
- **`package-indexer`** (`*/15 * * * *`):
  - Walks public npm Jive packages (`jive-abstract-*`, `jive-connector-*`, `jive-resource-provider-*`, `jive-agentic-workflow-*`), validates `jive.connector.webhookIngress` descriptors into D1 `connector_ingress_rules`, refreshes declared `ip-allowlist-feed` URLs into D1 `ip_allowlist_cache`, and commits canonical `index.json` to `jive-sh/package-index` only when changed.
- **`alert-targets`** accepts authenticated phone registrations and revocations from `@jive-sh/server` while it is online.

## Out-of-band alerts (REQ-13)

A Cloudflare watchdog can send a phone alert even when Convex is unavailable. Call [`sendOutOfBandAlertFromEnv`](src/lib/out-of-band-alert.ts) inside the Worker. It reads the owner's phone registrations and delivery history from D1 and posts directly to Expo. There is no HTTP route for sending alerts or listing phones.

```ts
const result = yield* sendOutOfBandAlertFromEnv(
  {
    ownerAccountId,
    alertKey: "convex:shared-allowance",
    severity: "warning",
    title: "Convex allowance running low",
    body,
    maybeUrl: Option.some("https://dashboard.convex.dev"),
    maybeDedupeWindowSeconds: Option.none(),
  },
  env,
);
```

Use a stable account ID and an alert key that identifies the condition. Each owner has a separate deduplication window for each key. The default is one hour. A higher severity (`info`, `warning`, `critical`) bypasses the window. A concurrent attempt or a duplicate returns `{ delivered: false, deduped: true }`. An abandoned claim expires after 60 seconds.

`delivered: true` means Expo accepted at least one message. It does not confirm receipt on the phone. The Worker tries up to three times for transient failures such as HTTP 429, 408, 5xx and Expo rate limits. It honors `Retry-After` up to five seconds. A permanent rejection, missing targets or exhausted retries fails the Effect and releases the claim so the next check can try again. For a custom transport, call `sendOutOfBandAlert(alert, deps)` with an `OutOfBandAlertTransport`.

### Register phones

The server must verify the account and phone before syncing. Both operations use the exact path `/internal/alert-targets` and require `Authorization: Bearer <EDGE_INTERNAL_TOKEN>`. The Worker rejects requests when the secret is missing or the bearer does not match. Send tokens in the JSON body.

Include `ownerAccountId`, `expoPushToken` and a positive integer `revision` in both requests. The server must increase the revision for each new registration or renewal of a token, including when the owner changes.

- `PUT` also requires `expiresAtMs` (a future Unix timestamp in milliseconds). Renew before expiry. A stale revision or another owner's active registration returns HTTP 409. Repeating an identical active registration succeeds.
- `DELETE` revokes the specified owner's registration at that revision or earlier. D1 remembers the highest withdrawal revision for the token, even when a different owner is still active. Only the specified owner's matching or older registration expires. New registrations and renewals must exceed both the last registration and the highest withdrawal revision.

The Worker checks registrations on every attempt. The server-side sync caller and the watchdog schedule are separate from this sender.

### Optional Worker bindings

- `OUT_OF_BAND_ALERT_EXPO_TOKENS` is a secret containing comma- or whitespace-separated Expo push tokens for the account in `OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID`. Both bindings are required for bootstrap delivery. Once D1 has a record for a token, that record controls delivery even after expiry or revocation.
- `OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN` is the bearer secret for Expo Enhanced Push Security.
- `OUT_OF_BAND_ALERT_EXPO_URL` overrides `https://exp.host/--/api/v2/push/send`. Use only a trusted HTTPS endpoint. It receives phone tokens, alert contents and any Expo bearer secret.
- `OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID` defaults to `sign-in-requests`, the Android notification channel registered by the Jive app.

## D1 Schema (`migrations/0001_initial.sql`, `migrations/0002_out_of_band_alerts.sql`)

- `connector_ingress_rules`
- `ip_allowlist_cache`
- `webhook_routes`
- `webhook_outbox` (indexed on `(status, next_attempt_at)` and `UNIQUE(connector, delivery_id)`)
- `org_origins`
- `alert_dedupe` (one claim and delivery history per owner and alert key)
- `alert_targets` (one owner and expiry per Expo push token)

## Commands

```bash
bun run jive:cicd:build
bun test
bun run jive:cicd:audit
```
