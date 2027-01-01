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
  - Walks public npm Jive packages (`jive-abstract-*`, `jive-connector-*`, `jive-resource-provider-*`, `jive-agentic-workflow-*`), validates `jive.connector.webhookIngress` descriptors into D1 `connector_ingress_rules`, refreshes declared `ip-allowlist-feed` URLs into D1 `ip_allowlist_cache`, automatically deploys updated external Cloudflare Worker connectors (`jive.connector.worker`) privately (`workers_dev = false`, `preview_urls = false`, zero public routes, or Workers for Platforms Dispatch Namespace) while keeping org-local Convex components (`runtime: "convex-component"` / `auth: "none"`) excluded, and commits canonical `index.json` to `jive-sh/package-index` recording `workerDeployment` only after Cloudflare deploy and readiness checks pass.

## D1 Schema (`migrations/0001_initial.sql`, `migrations/0002_connector_worker_deployments.sql`)

- `connector_ingress_rules`
- `ip_allowlist_cache`
- `webhook_routes`
- `webhook_outbox` (indexed on `(status, next_attempt_at)` and `UNIQUE(connector, delivery_id)`)
- `org_origins`
- `connector_worker_deployments`

## Commands

```bash
bun run jive:cicd:build
bun test
bun run jive:cicd:audit
```
