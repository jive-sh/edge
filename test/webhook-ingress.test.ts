import { describe, expect, test } from "bun:test";
import { Effect, Option, Schema } from "effect";
import { DEFAULT_ORG_DOMAIN_SUFFIX, MAX_OUTBOX_ATTEMPTS, OUTBOX_BACKOFF_DELAYS_MS, OutboxRowSchema, drainDueOutbox } from "../src/lib/outbox";
import { handleWebhookIngressRequest } from "../src/lib/webhook-ingress";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

const ORG_UUID = "550e8400-e29b-41d4-a716-446655440000";
const ROUTES_TOKEN = "routes-secret-token-for-unit-tests";

const GITHUB_DESCRIPTOR_JSON = JSON.stringify({
  edgeVerify: {
    type: "ip-allowlist-feed",
    feedUrl: "https://api.github.com/meta",
    jsonPath: "hooks",
    refreshIntervalSeconds: 3600,
  },
  handshake: {
    type: "header-equals-ok",
    header: "x-github-event",
    equals: "ping",
    responseBody: "ok",
    status: 200,
  },
  routingKey: { source: "json", path: "installation.id" },
  deliveryId: { source: "header", name: "x-github-delivery" },
  maxBodyBytes: 65536,
});

function seedGithubRuleAndAllowlist(testDb: ReturnType<typeof createTestEdgeDb>) {
  testDb.sqlite
    .query("INSERT INTO connector_ingress_rules (connector, descriptor_json, package_name, package_version, updated_at) VALUES (?, ?, ?, ?, ?)")
    .run("github", GITHUB_DESCRIPTOR_JSON, "jive-connector-github", "0.8.0", 1_700_000_000_000);
  testDb.sqlite
    .query("INSERT INTO ip_allowlist_cache (feed_url, cidrs_json, fetched_at, refresh_interval_seconds) VALUES (?, ?, ?, ?)")
    .run("https://api.github.com/meta", JSON.stringify(["192.30.252.0/22", "140.82.112.0/20"]), 1_700_000_000_000, 3600);
}

describe("webhook-ingress routes API and full delivery/outbox flow", () => {
  test("PUT /routes and DELETE /routes enforce auth and immutable org_uuid", async () => {
    const testDb = createTestEdgeDb();
    try {
      const baseConfig = {
        db: testDb.db,
        fetchFn: async () => new Response("ok", { status: 200 }),
        maybeRoutesToken: Option.some(ROUTES_TOKEN),
        orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
        nowMs: 1_700_000_000_000,
        maybeClientIp: Option.none(),
        maybeTlsClientAuth: Option.none(),
        waitUntil: () => {},
      };

      // Reject missing auth
      const unauth = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/routes", {
            method: "PUT",
            body: JSON.stringify({
              connector: "github",
              routingKey: "9001",
              orgUuid: ORG_UUID,
              connectorMount: "github",
              connectionId: "conn_1",
            }),
          }),
          baseConfig,
        ),
      );
      expect(unauth.status).toBe(401);

      // Reject mutable .convex.site URL as orgUuid
      const badOrg = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/routes", {
            method: "PUT",
            headers: { authorization: `Bearer ${ROUTES_TOKEN}`, "content-type": "application/json" },
            body: JSON.stringify({
              connector: "github",
              routingKey: "9001",
              orgUuid: "https://my-org.convex.site",
              connectorMount: "github",
              connectionId: "conn_1",
            }),
          }),
          baseConfig,
        ),
      );
      expect(badOrg.status).toBe(400);

      // Register valid immutable org_uuid route
      const created = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/routes", {
            method: "PUT",
            headers: { authorization: `Bearer ${ROUTES_TOKEN}`, "content-type": "application/json" },
            body: JSON.stringify({
              connector: "github",
              routingKey: "9001",
              orgUuid: ORG_UUID,
              connectorMount: "github",
              connectionId: "conn_1",
            }),
          }),
          baseConfig,
        ),
      );
      expect(created.status).toBe(200);

      // Delete route
      const deleted = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/routes/github/9001", {
            method: "DELETE",
            headers: { authorization: `Bearer ${ROUTES_TOKEN}` },
          }),
          baseConfig,
        ),
      );
      expect(deleted.status).toBe(200);
      expect(await deleted.json()).toEqual({ ok: true, deleted: true });
    } finally {
      testDb.close();
    }
  });

  test("rejects spam IP with 403 before D1 write, drops unknown routing key with 202, delivers known route, and deduplicates", async () => {
    const testDb = createTestEdgeDb();
    try {
      seedGithubRuleAndAllowlist(testDb);
      testDb.sqlite
        .query("INSERT INTO webhook_routes (connector, routing_key, org_uuid, connector_mount, connection_id, registered_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run("github", "4242", ORG_UUID, "github", "conn_gh_123", 1_700_000_000_000);

      const deliveredCalls: Array<{ readonly url: string; readonly headers: Headers; readonly body: string }> = [];
      const backgroundTasks: Array<Promise<unknown>> = [];

      const config = {
        db: testDb.db,
        fetchFn: async (input: string | URL | Request, init: RequestInit) => {
          const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          const bodyText = Option.match(Option.fromNullishOr(init.body), {
            onNone: () => "",
            onSome: (body) => (typeof body === "string" ? body : ""),
          });
          const headers = Option.match(Option.fromUndefinedOr(init.headers), {
            onNone: () => new Headers(),
            onSome: (headerInit) => new Headers(headerInit),
          });
          deliveredCalls.push({ url, headers, body: bodyText });
          return new Response("received", { status: 200 });
        },
        maybeRoutesToken: Option.some(ROUTES_TOKEN),
        orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
        nowMs: 1_700_000_010_000,
        maybeClientIp: Option.none(),
        maybeTlsClientAuth: Option.none(),
        waitUntil: (promise: Promise<unknown>) => {
          backgroundTasks.push(promise);
        },
      };

      const countOutbox = (): number => {
        const rows = Effect.runSync(testDb.db.queryAll("SELECT COUNT(*) AS count FROM webhook_outbox", [], Schema.Struct({ count: Schema.Int })));
        return Option.getOrElse(Option.fromUndefinedOr(rows[0]), () => ({ count: 0 })).count;
      };

      // 1. Spam IP -> 403 before any D1 write
      const spamRes = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "198.51.100.77",
              "x-github-event": "push",
              "x-github-delivery": "del-spam-1",
            },
            body: JSON.stringify({ installation: { id: 4242 } }),
          }),
          config,
        ),
      );
      expect(spamRes.status).toBe(403);
      expect(countOutbox()).toBe(0);

      // 2. Valid IP + ping handshake -> 200 ok, 0 outbox writes
      const pingRes = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "192.30.252.10",
              "x-github-event": "ping",
              "x-github-delivery": "del-ping-1",
            },
            body: JSON.stringify({ zen: "Keep it logically awesome." }),
          }),
          config,
        ),
      );
      expect(pingRes.status).toBe(200);
      expect(await pingRes.text()).toBe("ok");
      expect(countOutbox()).toBe(0);

      // 3. Valid IP + unknown routing key -> 202 drop without D1 write
      const unknownRes = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "192.30.252.10",
              "x-github-event": "push",
              "x-github-delivery": "del-unknown-1",
            },
            body: JSON.stringify({ installation: { id: 999999 } }),
          }),
          config,
        ),
      );
      expect(unknownRes.status).toBe(202);
      expect(countOutbox()).toBe(0);

      // 4. Valid IP + known routing key -> persisted in webhook_outbox, returns 202, delivers to immutable org domain
      const rawPayload = '{"action":"opened","installation":{"id":4242}}';
      const acceptedRes = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "140.82.112.15",
              "content-type": "application/json",
              "x-github-event": "pull_request",
              "x-github-delivery": "del-valid-1",
              "x-hub-signature-256": "sha256=original-hmac-passes-untouched",
            },
            body: rawPayload,
          }),
          config,
        ),
      );
      expect(acceptedRes.status).toBe(202);
      expect(countOutbox()).toBe(1);

      await Promise.all(backgroundTasks);
      expect(deliveredCalls.length).toBe(1);
      const maybeFirstCall = Option.fromUndefinedOr(deliveredCalls[0]);
      expect(Option.isSome(maybeFirstCall)).toBe(true);
      if (Option.isSome(maybeFirstCall)) {
        expect(maybeFirstCall.value.url).toBe(`https://${ORG_UUID}.org.jive.sh/connectors/github/webhook`);
        expect(maybeFirstCall.value.body).toBe(rawPayload);
        expect(Option.fromNullOr(maybeFirstCall.value.headers.get("x-hub-signature-256"))).toEqual(Option.some("sha256=original-hmac-passes-untouched"));
        expect(Option.fromNullOr(maybeFirstCall.value.headers.get("x-github-event"))).toEqual(Option.some("pull_request"));
        expect(Option.fromNullOr(maybeFirstCall.value.headers.get("x-jive-connection-id"))).toEqual(Option.some("conn_gh_123"));
        expect(Option.fromNullOr(maybeFirstCall.value.headers.get("x-jive-delivery-id"))).toEqual(Option.some("del-valid-1"));
        expect(Option.fromNullOr(maybeFirstCall.value.headers.get("x-jive-edge-verified"))).toEqual(Option.some("true"));
      }

      const rows = await Effect.runPromise(testDb.db.queryAll("SELECT * FROM webhook_outbox", [], OutboxRowSchema));
      expect(rows.length).toBe(1);
      const maybeRow = Option.fromUndefinedOr(rows[0]);
      expect(Option.isSome(maybeRow)).toBe(true);
      if (Option.isSome(maybeRow)) {
        expect(maybeRow.value.status).toBe("delivered");
        expect(maybeRow.value.attempts).toBe(1);
        expect(maybeRow.value.delivered_at).toEqual(Option.some(1_700_000_010_000));
      }

      // 5. Duplicate delivery_id -> returns 202 duplicate, no second row, no second delivery
      const dupRes = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "140.82.112.15",
              "x-github-event": "pull_request",
              "x-github-delivery": "del-valid-1",
            },
            body: rawPayload,
          }),
          config,
        ),
      );
      expect(dupRes.status).toBe(202);
      expect(await dupRes.json()).toEqual({ accepted: true, duplicate: true, deliveryId: "del-valid-1" });
      expect(countOutbox()).toBe(1);
      expect(deliveredCalls.length).toBe(1);
    } finally {
      testDb.close();
    }
  });

  test("retries failing 500 deliveries with exponential backoff and marks dead_letter after max attempts", async () => {
    const testDb = createTestEdgeDb();
    try {
      seedGithubRuleAndAllowlist(testDb);
      testDb.sqlite
        .query("INSERT INTO webhook_routes (connector, routing_key, org_uuid, connector_mount, connection_id, registered_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run("github", "777", ORG_UUID, "github", "conn_gh_777", 1_700_000_000_000);

      let attemptsObserved = 0;
      const backgroundTasks: Array<Promise<unknown>> = [];
      const failingFetch = async () => {
        attemptsObserved++;
        return new Response("upstream unavailable", { status: 500 });
      };

      const startMs = 1_700_000_000_000;
      const res = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "192.30.252.5",
              "x-github-event": "issues",
              "x-github-delivery": "del-retry-1",
            },
            body: JSON.stringify({ installation: { id: 777 } }),
          }),
          {
            db: testDb.db,
            fetchFn: failingFetch,
            maybeRoutesToken: Option.some(ROUTES_TOKEN),
            orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
            nowMs: startMs,
            maybeClientIp: Option.none(),
            maybeTlsClientAuth: Option.none(),
            waitUntil: (promise) => {
              backgroundTasks.push(promise);
            },
          },
        ),
      );
      expect(res.status).toBe(202);
      await Promise.all(backgroundTasks);
      expect(attemptsObserved).toBe(1);

      const loadRow = async () => {
        const maybeRow = await Effect.runPromise(testDb.db.queryFirst("SELECT * FROM webhook_outbox WHERE delivery_id = ?", ["del-retry-1"], OutboxRowSchema));
        return Option.getOrThrow(maybeRow);
      };

      // After attempt 1 fails: status = pending, next_attempt_at = startMs + 30_000
      let row = await loadRow();
      expect(row.status).toBe("pending");
      expect(row.attempts).toBe(1);
      expect(row.next_attempt_at).toBe(startMs + OUTBOX_BACKOFF_DELAYS_MS[0]);

      // Drain before due time -> scans 0
      const earlyDrain = await Effect.runPromise(
        drainDueOutbox({
          db: testDb.db,
          fetchFn: failingFetch,
          nowMs: row.next_attempt_at - 1,
          orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
          limit: 50,
        }),
      );
      expect(earlyDrain.scanned).toBe(0);

      // Walk through remaining failures up to MAX_OUTBOX_ATTEMPTS (5)
      for (let expectedAttempt = 2; expectedAttempt <= MAX_OUTBOX_ATTEMPTS; expectedAttempt++) {
        const dueAt = row.next_attempt_at;
        const drain = await Effect.runPromise(
          drainDueOutbox({
            db: testDb.db,
            fetchFn: failingFetch,
            nowMs: dueAt,
            orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
            limit: 50,
          }),
        );
        expect(drain.scanned).toBe(1);
        row = await loadRow();
        expect(row.attempts).toBe(expectedAttempt);
        if (expectedAttempt < MAX_OUTBOX_ATTEMPTS) {
          expect(row.status).toBe("pending");
          const expectedDelay = Option.getOrThrow(Option.fromUndefinedOr(OUTBOX_BACKOFF_DELAYS_MS[expectedAttempt - 1]));
          expect(row.next_attempt_at).toBe(dueAt + expectedDelay);
          expect(drain.rescheduled).toBe(1);
        } else {
          expect(row.status).toBe("dead_letter");
          expect(drain.deadLettered).toBe(1);
        }
      }

      expect(attemptsObserved).toBe(MAX_OUTBOX_ATTEMPTS);
    } finally {
      testDb.close();
    }
  });

  test("rejects oversized bodies with 413 and enforces bounded LIMIT 50 batch drain", async () => {
    const testDb = createTestEdgeDb();
    try {
      seedGithubRuleAndAllowlist(testDb);
      const oversized = "x".repeat(70_000);
      const res = await Effect.runPromise(
        handleWebhookIngressRequest(
          new Request("https://webhook.api.jive.sh/github", {
            method: "POST",
            headers: {
              "cf-connecting-ip": "192.30.252.5",
              "x-github-delivery": "del-too-large",
            },
            body: oversized,
          }),
          {
            db: testDb.db,
            fetchFn: async () => new Response("ok", { status: 200 }),
            maybeRoutesToken: Option.some(ROUTES_TOKEN),
            orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
            nowMs: 1_700_000_000_000,
            maybeClientIp: Option.none(),
            maybeTlsClientAuth: Option.none(),
            waitUntil: () => {},
          },
        ),
      );
      expect(res.status).toBe(413);

      // Insert 60 due rows and confirm drainDueOutbox bounds each tick to LIMIT 50
      const nowMs = 1_700_000_100_000;
      for (let index = 0; index < 60; index++) {
        testDb.sqlite
          .query(
            `INSERT INTO webhook_outbox (
              id, delivery_id, connector, routing_key, org_uuid, connector_mount, connection_id,
              headers_json, raw_body, status, attempts, next_attempt_at, last_error, created_at, delivered_at
            ) VALUES (?, ?, 'github', '42', ?, 'github', 'conn_batch', '[]', '{}', 'pending', 0, ?, NULL, ?, NULL)`,
          )
          .run(`id-${index}`, `del-batch-${index}`, ORG_UUID, nowMs - 1000 + index, nowMs - 1000);
      }

      const firstBatch = await Effect.runPromise(
        drainDueOutbox({
          db: testDb.db,
          fetchFn: async () => new Response("ok", { status: 200 }),
          nowMs,
          orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
          limit: 100,
        }),
      );
      expect(firstBatch.scanned).toBe(50);
      expect(firstBatch.delivered).toBe(50);

      const secondBatch = await Effect.runPromise(
        drainDueOutbox({
          db: testDb.db,
          fetchFn: async () => new Response("ok", { status: 200 }),
          nowMs,
          orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
          limit: 100,
        }),
      );
      expect(secondBatch.scanned).toBe(10);
      expect(secondBatch.delivered).toBe(10);
    } finally {
      testDb.close();
    }
  });
});
