import { describe, expect, test } from "bun:test";
import { Effect, Exit, Option, Result, Schema } from "effect";
import { HttpClient, HttpClientRequest, HttpClientResponse, HttpServerRequest } from "effect/http";
import { handleAlertTargetsRequest } from "../src/handlers/alert-targets";
import {
  ALERT_CLAIM_LEASE_MS,
  ALERT_RETRY_BACKOFF_MS,
  DEFAULT_EXPO_ALERT_CHANNEL_ID,
  DEFAULT_EXPO_PUSH_URL,
  MAX_ALERT_DELIVERY_ATTEMPTS,
  MAX_ALERT_RETRY_DELAY_MS,
  type NormalizedOutOfBandAlert,
  type OutOfBandAlertDependencies,
  type OutOfBandAlertPayload,
  OutOfBandAlertRowSchema,
  type OutOfBandAlertTransport,
  type OutOfBandAlertTransportEnv,
  type OutOfBandAlertTransportOutcome,
  createExpoPushTransport,
  createOutOfBandAlertTransportFromEnv,
  parseExpoPushTokens,
  parseRetryAfterMs,
  sendOutOfBandAlert,
} from "../src/lib/out-of-band-alert";
import { resolveJiveEdgeRoute } from "../src/workers/jive-edge";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

const BASE_TIME_MS = 1_798_800_000_000;
const TEST_TOKEN_PRIMARY = "ExponentPushToken[test-owner-phone-1]";
const TEST_TOKEN_SECONDARY = "ExpoPushToken[test-owner-phone-2]";
const TEST_EXPO_ACCESS_TOKEN = "expo-access-token-for-unit-tests";

const ExpoRequestPayloadSchema = Schema.fromJsonString(
  Schema.Array(
    Schema.Struct({
      to: Schema.String,
      title: Schema.String,
      body: Schema.String,
      priority: Schema.String,
      sound: Schema.OptionFromOptionalKey(Schema.String),
      channelId: Schema.OptionFromOptionalKey(Schema.String),
      data: Schema.Struct({
        kind: Schema.String,
        alertKey: Schema.String,
        severity: Schema.String,
        url: Schema.OptionFromOptionalKey(Schema.String),
      }),
    }),
  ),
);

const alert: OutOfBandAlertPayload = {
  ownerAccountId: "owner-a",
  alertKey: "convex:team-551884:quota-warning",
  severity: "warning",
  title: "Convex allowance running low",
  body: "185 / 200 GB used, estimated shutoff in 2 days.",
  maybeUrl: Option.some("https://dashboard.convex.dev"),
  maybeDedupeWindowSeconds: Option.some(3_600),
};

function readClaim(db: OutOfBandAlertDependencies["db"]) {
  const query = "SELECT * FROM alert_dedupe WHERE owner_account_id = ? AND alert_key = ?";
  return db.queryFirst(query, [alert.ownerAccountId, alert.alertKey], OutOfBandAlertRowSchema);
}

const emptyEnv: OutOfBandAlertTransportEnv = {
  OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: "",
  OUT_OF_BAND_ALERT_EXPO_TOKENS: "",
  OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN: "",
  OUT_OF_BAND_ALERT_EXPO_URL: "",
  OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID: "",
};

function expoClient(respond: (request: Request) => Response): HttpClient.HttpClient {
  return HttpClient.make((request) =>
    Effect.gen(function* () {
      const web = yield* Effect.orDie(HttpClientRequest.toWeb(request));
      return HttpClientResponse.fromWeb(request, respond(web));
    }),
  );
}

function makeDeps(input: {
  readonly db: OutOfBandAlertDependencies["db"];
  readonly transport: OutOfBandAlertTransport;
  readonly getNowMs: () => number;
  readonly maybeOnSleep: Option.Option<(delayMs: number) => void>;
}): OutOfBandAlertDependencies {
  let claimSeq = 0;
  return {
    db: input.db,
    transport: input.transport,
    nowMs: input.getNowMs,
    sleep: (delayMs) =>
      Effect.sync(() => {
        if (Option.isSome(input.maybeOnSleep)) {
          input.maybeOnSleep.value(delayMs);
        }
      }),
    nextClaimId: () => {
      claimSeq++;
      return `claim-${claimSeq}`;
    },
  };
}

describe("out-of-band alert sender (REQ-13)", () => {
  test("delivers first alert, deduplicates within dedupeWindowSeconds, and delivers again after expiry", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      const sentAlerts: Array<NormalizedOutOfBandAlert> = [];
      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        *send(alert): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          sentAlerts.push(alert);
          return { kind: "delivered" };
        },
      };

      const deps = makeDeps({
        db: testDb.db,
        transport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.none(),
      });

      const shortWindow = { ...alert, maybeDedupeWindowSeconds: Option.some(600) };

      // 1. First delivery succeeds
      const first = await Effect.runPromise(sendOutOfBandAlert(shortWindow, deps));
      expect(first).toEqual({ delivered: true, deduped: false });
      expect(sentAlerts.length).toBe(1);

      const maybeFirstRow = await Effect.runPromise(readClaim(testDb.db));
      expect(Option.isSome(maybeFirstRow)).toBe(true);
      if (Option.isSome(maybeFirstRow)) {
        expect(maybeFirstRow.value.severity).toBe("warning");
        expect(maybeFirstRow.value.last_sent_at_ms).toBe(BASE_TIME_MS);
        expect(maybeFirstRow.value.delivery_count).toBe(1);
        expect(maybeFirstRow.value.claim_id).toEqual(Option.none());
        expect(maybeFirstRow.value.last_error).toEqual(Option.none());
      }

      // 2. Duplicate inside dedupeWindowSeconds -> deduped with zero transport calls
      currentMs = BASE_TIME_MS + 599_999;
      const duplicate = await Effect.runPromise(sendOutOfBandAlert(shortWindow, deps));
      expect(duplicate).toEqual({ delivered: false, deduped: true });
      expect(sentAlerts.length).toBe(1);

      // 3. After dedupeWindowSeconds elapses -> delivers again
      currentMs = BASE_TIME_MS + 600_000;
      const redelivered = await Effect.runPromise(sendOutOfBandAlert(shortWindow, deps));
      expect(redelivered).toEqual({ delivered: true, deduped: false });
      expect(sentAlerts.length).toBe(2);

      const maybeSecondRow = await Effect.runPromise(readClaim(testDb.db));
      expect(Option.isSome(maybeSecondRow)).toBe(true);
      if (Option.isSome(maybeSecondRow)) {
        expect(maybeSecondRow.value.delivery_count).toBe(2);
        expect(maybeSecondRow.value.last_sent_at_ms).toBe(BASE_TIME_MS + 600_000);
      }
    } finally {
      testDb.close();
    }
  });

  test("bypasses dedupe window on severity escalation but deduplicates equal or lower severity", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      const observedSeverities: Array<string> = [];
      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        *send(alert): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          observedSeverities.push(alert.severity);
          return { kind: "delivered" };
        },
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      // Send warning at T0
      const warn = await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "warning" }, deps));
      expect(warn).toEqual({ delivered: true, deduped: false });

      // Lower severity ("info") inside window -> deduped
      currentMs = BASE_TIME_MS + 10_000;
      const info = await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "info" }, deps));
      expect(info).toEqual({ delivered: false, deduped: true });

      // Escalation ("critical") inside window -> delivers immediately
      currentMs = BASE_TIME_MS + 20_000;
      const critical = await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "critical" }, deps));
      expect(critical).toEqual({ delivered: true, deduped: false });

      // Repeated "critical" inside new window -> deduped
      currentMs = BASE_TIME_MS + 30_000;
      const criticalDup = await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "critical" }, deps));
      expect(criticalDup).toEqual({ delivered: false, deduped: true });

      expect(observedSeverities).toEqual(["warning", "critical"]);
    } finally {
      testDb.close();
    }
  });

  test("prevents concurrent double-paging while an in-flight claim is active and recovers after lease expiry", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      let calls = 0;

      // Simulate an in-flight claim held by another Worker isolate
      testDb.sqlite
        .query(
          `INSERT INTO alert_dedupe (
            owner_account_id, alert_key, severity, last_sent_at_ms, delivery_count, claim_id, claim_expires_at_ms, last_error
          ) VALUES (?, ?, 'critical', 0, 0, 'in-flight-claim', ?, NULL)`,
        )
        .run(alert.ownerAccountId, "convex:shutoff", BASE_TIME_MS + ALERT_CLAIM_LEASE_MS);

      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        *send(): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          calls++;
          return { kind: "delivered" };
        },
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      // While lease is live -> deduped without calling transport
      const whileClaimed = await Effect.runPromise(sendOutOfBandAlert({ ...alert, alertKey: "convex:shutoff", severity: "critical" }, deps));
      expect(whileClaimed).toEqual({ delivered: false, deduped: true });
      expect(calls).toBe(0);

      // Once lease expires (simulated crashed isolate) -> reclaims and delivers
      currentMs = BASE_TIME_MS + ALERT_CLAIM_LEASE_MS;
      const recovered = await Effect.runPromise(sendOutOfBandAlert({ ...alert, alertKey: "convex:shutoff", severity: "critical" }, deps));
      expect(recovered).toEqual({ delivered: true, deduped: false });
      expect(calls).toBe(1);
    } finally {
      testDb.close();
    }
  });

  test("retries transient failures with bounded backoff and Retry-After then succeeds", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      const sleeps: Array<number> = [];
      let attempt = 0;

      const transport: OutOfBandAlertTransport = {
        name: "flaky-transport",
        *send(): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          attempt++;
          if (attempt === 1) {
            return { kind: "transient_error", message: "HTTP 503", maybeRetryAfterMs: Option.none() };
          }
          if (attempt === 2) {
            return { kind: "transient_error", message: "HTTP 429", maybeRetryAfterMs: Option.some(2_000) };
          }
          return { kind: "delivered" };
        },
      };

      const deps = makeDeps({
        db: testDb.db,
        transport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.some((delayMs) => {
          sleeps.push(delayMs);
          currentMs += delayMs;
        }),
      });

      const outcome = await Effect.runPromise(sendOutOfBandAlert(alert, deps));
      expect(outcome).toEqual({ delivered: true, deduped: false });
      expect(attempt).toBe(3);
      expect(sleeps).toEqual([ALERT_RETRY_BACKOFF_MS[0], 2_000]);

      const maybeRow = await Effect.runPromise(readClaim(testDb.db));
      expect(Option.isSome(maybeRow)).toBe(true);
      if (Option.isSome(maybeRow)) {
        expect(maybeRow.value.delivery_count).toBe(1);
        expect(maybeRow.value.last_sent_at_ms).toBe(BASE_TIME_MS + ALERT_RETRY_BACKOFF_MS[0] + 2_000);
        expect(maybeRow.value.claim_id).toEqual(Option.none());
      }
    } finally {
      testDb.close();
    }
  });

  test("exhausted retries fail cleanly without poisoning the dedupe window so the next check retries", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      let calls = 0;
      let shouldFail = true;
      const sleeps: Array<number> = [];

      const transport: OutOfBandAlertTransport = {
        name: "flaky-transport",
        *send(): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          calls++;
          if (shouldFail) {
            return { kind: "transient_error", message: "Upstream 503 unavailable", maybeRetryAfterMs: Option.none() };
          }
          return { kind: "delivered" };
        },
      };

      const deps = makeDeps({
        db: testDb.db,
        transport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.some((delayMs) => {
          sleeps.push(delayMs);
          currentMs += delayMs;
        }),
      });

      const failedExit = await Effect.runPromiseExit(sendOutOfBandAlert(alert, deps));
      expect(Exit.isFailure(failedExit)).toBe(true);
      expect(calls).toBe(MAX_ALERT_DELIVERY_ATTEMPTS);
      expect(sleeps).toEqual([ALERT_RETRY_BACKOFF_MS[0], ALERT_RETRY_BACKOFF_MS[1]]);

      // Verify claim was released and delivery_count / last_sent_at_ms remain unpoisoned
      const maybeAfterFailure = await Effect.runPromise(readClaim(testDb.db));
      expect(Option.isSome(maybeAfterFailure)).toBe(true);
      if (Option.isSome(maybeAfterFailure)) {
        expect(maybeAfterFailure.value.delivery_count).toBe(0);
        expect(maybeAfterFailure.value.last_sent_at_ms).toBe(0);
        expect(maybeAfterFailure.value.claim_id).toEqual(Option.none());
        expect(Option.isSome(maybeAfterFailure.value.last_error)).toBe(true);
      }

      // Next check 1 second later retries immediately and succeeds
      shouldFail = false;
      currentMs += 1_000;
      const retrySuccess = await Effect.runPromise(sendOutOfBandAlert(alert, deps));
      expect(retrySuccess).toEqual({ delivered: true, deduped: false });
      expect(calls).toBe(MAX_ALERT_DELIVERY_ATTEMPTS + 1);
    } finally {
      testDb.close();
    }
  });

  test("failed severity escalation preserves prior severity so subsequent escalation retries immediately", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      let failCritical = true;
      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        *send(alert): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          if (alert.severity === "critical" && failCritical) {
            return { kind: "permanent_error", message: "Push rejected" };
          }
          return { kind: "delivered" };
        },
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      expect(await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "warning" }, deps))).toEqual({
        delivered: true,
        deduped: false,
      });

      currentMs += 5_000;
      const failedEscalation = await Effect.runPromiseExit(sendOutOfBandAlert({ ...alert, severity: "critical" }, deps));
      expect(Exit.isFailure(failedEscalation)).toBe(true);

      // Prior severity must still be "warning", so retrying "critical" still escalates and delivers
      failCritical = false;
      currentMs += 5_000;
      expect(await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "critical" }, deps))).toEqual({
        delivered: true,
        deduped: false,
      });
    } finally {
      testDb.close();
    }
  });

  test("rejects invalid alert inputs before touching D1 or calling transport", async () => {
    const testDb = createTestEdgeDb();
    try {
      let transportCalls = 0;
      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        *send(): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
          transportCalls++;
          return { kind: "delivered" };
        },
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => BASE_TIME_MS, maybeOnSleep: Option.none() });

      const invalidCases: ReadonlyArray<OutOfBandAlertPayload> = [
        { ...alert, ownerAccountId: " " },
        { ...alert, alertKey: "   " },
        { ...alert, alertKey: "bad\nkey" },
        { ...alert, title: "" },
        { ...alert, body: "   " },
        { ...alert, maybeUrl: Option.some("http://insecure.example.com") },
        { ...alert, maybeUrl: Option.some("https:example.com") },
        { ...alert, maybeUrl: Option.some(" https://example.com") },
        { ...alert, maybeUrl: Option.some("https://user:pass@dashboard.convex.dev") },
        { ...alert, maybeDedupeWindowSeconds: Option.some(-1) },
        { ...alert, maybeDedupeWindowSeconds: Option.some(12.5) },
      ];

      for (const invalid of invalidCases) {
        const exit = await Effect.runPromiseExit(sendOutOfBandAlert(invalid, deps));
        expect(Exit.isFailure(exit)).toBe(true);
      }

      expect(transportCalls).toBe(0);
      const rows = await Effect.runPromise(testDb.db.queryAll("SELECT * FROM alert_dedupe", [], OutOfBandAlertRowSchema));
      expect(rows.length).toBe(0);
    } finally {
      testDb.close();
    }
  });

  test("Expo Push transport sends expected payload, respects Retry-After, does not retry 4xx, and handles mixed tickets", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentMs = BASE_TIME_MS;
      const sleeps: Array<number> = [];
      const requests: Array<Request> = [];
      const client = expoClient((request) => {
        requests.push(request);
        if (requests.length === 1) {
          return new Response("rate limited", { status: 429, headers: { "retry-after": "3" } });
        }
        // Attempt 2: Mixed tickets (first DeviceNotRegistered, second ok) -> delivered
        return new Response(
          JSON.stringify({
            data: [
              { status: "error", message: "stale", details: { error: "DeviceNotRegistered" } },
              { status: "ok", id: "ticket-2" },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      });

      const transport = createExpoPushTransport({
        ownerAccountId: alert.ownerAccountId,
        tokens: [TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY],
        client,
        nowMs: () => currentMs,
        expoPushUrl: DEFAULT_EXPO_PUSH_URL,
        maybeAccessToken: Option.some(TEST_EXPO_ACCESS_TOKEN),
        maybeChannelId: Option.some(DEFAULT_EXPO_ALERT_CHANNEL_ID),
      });

      const deps = makeDeps({
        db: testDb.db,
        transport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.some((delayMs) => {
          sleeps.push(delayMs);
          currentMs += delayMs;
        }),
      });

      const wrongOwner = await Effect.runPromiseExit(sendOutOfBandAlert({ ...alert, ownerAccountId: "owner-b" }, deps));
      expect(Exit.isFailure(wrongOwner)).toBe(true);
      expect(requests).toHaveLength(0);
      const result = await Effect.runPromise(sendOutOfBandAlert({ ...alert, severity: "critical" }, deps));
      expect(result).toEqual({ delivered: true, deduped: false });
      expect(sleeps).toEqual([3_000]);
      expect(requests.length).toBe(2);

      const maybeFirstRequest = Option.fromUndefinedOr(requests[0]);
      expect(Option.isSome(maybeFirstRequest)).toBe(true);
      if (Option.isSome(maybeFirstRequest)) {
        expect(maybeFirstRequest.value.url).toBe(DEFAULT_EXPO_PUSH_URL);
        const maybeAuthorization = Option.fromNullOr(maybeFirstRequest.value.headers.get("authorization"));
        expect(maybeAuthorization).toEqual(Option.some(`Bearer ${TEST_EXPO_ACCESS_TOKEN}`));
        const messages = Schema.decodeUnknownSync(ExpoRequestPayloadSchema)(await maybeFirstRequest.value.text());
        expect(messages.length).toBe(2);
        const maybeFirstMsg = Option.fromUndefinedOr(messages[0]);
        expect(Option.isSome(maybeFirstMsg)).toBe(true);
        if (Option.isSome(maybeFirstMsg)) {
          expect(maybeFirstMsg.value.to).toBe(TEST_TOKEN_PRIMARY);
          expect(maybeFirstMsg.value.priority).toBe("high");
          expect(maybeFirstMsg.value.sound).toEqual(Option.some("default"));
          expect(maybeFirstMsg.value.channelId).toEqual(Option.some(DEFAULT_EXPO_ALERT_CHANNEL_ID));
          expect(maybeFirstMsg.value.body).toContain("https://dashboard.convex.dev");
          expect(maybeFirstMsg.value.data).toEqual({
            kind: "outOfBandAlert",
            alertKey: "convex:team-551884:quota-warning",
            severity: "critical",
            url: Option.some("https://dashboard.convex.dev"),
          });
        }
      }

      // Permanent HTTP 400 fails on first attempt without retrying
      let permCalls = 0;
      const permTransport = createExpoPushTransport({
        ownerAccountId: alert.ownerAccountId,
        tokens: [TEST_TOKEN_PRIMARY],
        client: expoClient(() => {
          permCalls++;
          return new Response("bad request", { status: 400 });
        }),
        nowMs: () => currentMs,
        expoPushUrl: DEFAULT_EXPO_PUSH_URL,
        maybeAccessToken: Option.none(),
        maybeChannelId: Option.some(DEFAULT_EXPO_ALERT_CHANNEL_ID),
      });

      const permDeps = makeDeps({
        db: testDb.db,
        transport: permTransport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.none(),
      });
      const permExit = await Effect.runPromiseExit(sendOutOfBandAlert({ ...alert, alertKey: "convex:perm-error-test" }, permDeps));
      expect(Exit.isFailure(permExit)).toBe(true);
      expect(permCalls).toBe(1);
    } finally {
      testDb.close();
    }
  });

  test("parses Expo push tokens and Retry-After headers safely", () => {
    const parsed = Effect.runSync(parseExpoPushTokens(` ${TEST_TOKEN_PRIMARY}, ${TEST_TOKEN_SECONDARY}\n${TEST_TOKEN_PRIMARY} `));
    expect(parsed).toEqual([TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY]);

    expect(Exit.isFailure(Effect.runSyncExit(parseExpoPushTokens("   ")))).toBe(true);
    expect(Exit.isFailure(Effect.runSyncExit(parseExpoPushTokens("not-an-expo-token")))).toBe(true);

    expect(parseRetryAfterMs("2", BASE_TIME_MS)).toEqual(Option.some(2_000));
    expect(parseRetryAfterMs("999", BASE_TIME_MS)).toEqual(Option.some(MAX_ALERT_RETRY_DELAY_MS));
    expect(parseRetryAfterMs(new Date(BASE_TIME_MS + 2_000).toUTCString(), BASE_TIME_MS + 500)).toEqual(Option.some(1_500));
    expect(parseRetryAfterMs("not-a-date", BASE_TIME_MS)).toEqual(Option.none());
  });
});

const phone = { ownerAccountId: alert.ownerAccountId, expoPushToken: TEST_TOKEN_PRIMARY, revision: 1 };
const registration = { ...phone, expiresAtMs: BASE_TIME_MS + 60_000 };
const syncToken = "test-edge-internal-token";
const syncUrl = "https://jive-edge.jive-sh.workers.dev/internal/alert-targets";

function syncRequest(method: string, body: unknown, authorization = `Bearer ${syncToken}`): Request {
  return new Request(syncUrl, { method, headers: { authorization }, body: JSON.stringify(body) });
}

function withAlertDb(name: string, run: (db: OutOfBandAlertDependencies["db"]) => Effect.fn.Return<void, string>) {
  test(name, async () => {
    const testDb = createTestEdgeDb();
    try {
      await Effect.runPromise(Effect.gen(() => run(testDb.db)));
    } finally {
      testDb.close();
    }
  });
}

describe("owner phone registrations", () => {
  test("only dispatches internal updates and removals on the exact sync path", () => {
    for (const method of ["PUT", "DELETE"]) {
      expect(resolveJiveEdgeRoute(new Request(syncUrl, { method }))).toBe("alert-targets");
      expect(resolveJiveEdgeRoute(new Request(`${syncUrl}/token`, { method }))).toBe("webhook-ingress");
      expect(resolveJiveEdgeRoute(new Request("https://example.org.jive.sh/internal/alert-targets", { method }))).toBe("org-proxy");
    }
    for (const method of ["GET", "POST", "PATCH"]) {
      expect(resolveJiveEdgeRoute(new Request(syncUrl, { method }))).toBe("webhook-ingress");
    }
  });

  withAlertDb("does not complete another Worker's claim when a delayed delivery finishes", function* (db) {
    const transport: OutOfBandAlertTransport = {
      name: "delayed",
      *send(): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
        const replace = "UPDATE alert_dedupe SET claim_id = ?, claim_expires_at_ms = ? WHERE owner_account_id = ? AND alert_key = ?";
        const params = ["replacement", BASE_TIME_MS + 2 * ALERT_CLAIM_LEASE_MS, alert.ownerAccountId, alert.alertKey];
        yield* Effect.orDie(db.execute(replace, params));
        return { kind: "delivered" };
      },
    };
    const deps = makeDeps({ db, transport, getNowMs: () => BASE_TIME_MS, maybeOnSleep: Option.none() });
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(alert, deps)))).toBe(true);
    const row = Option.getOrThrow(yield* readClaim(db));
    expect(row.claim_id).toEqual(Option.some("replacement"));
    expect(row.delivery_count).toBe(0);
  });

  withAlertDb("requires the configured internal bearer before reading or changing a registration", function* (db) {
    const config = { db, nowMs: () => BASE_TIME_MS, maybeEdgeInternalToken: Option.some(syncToken) };
    const noSecret = { ...config, maybeEdgeInternalToken: Option.none<string>() };
    const missing = new Request(syncUrl, { method: "PUT", body: JSON.stringify(registration) });
    expect((yield* handleAlertTargetsRequest(missing, config)).status).toBe(401);
    expect(missing.bodyUsed).toBe(false);
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", registration), noSecret)).status).toBe(401);
    for (const authorization of ["Basic wrong", "Bearer wrong", "Bearer former-token"]) {
      expect((yield* handleAlertTargetsRequest(syncRequest("PUT", registration, authorization), config)).status).toBe(401);
    }
    const owners = Schema.Struct({ owner_account_id: Schema.String });
    const query = "SELECT owner_account_id FROM alert_targets WHERE expires_at_ms > ?";
    expect(yield* db.queryAll(query, [BASE_TIME_MS], owners)).toEqual([]);

    const saved = yield* handleAlertTargetsRequest(syncRequest("PUT", registration), config);
    expect(saved.status).toBe(200);
    expect(yield* Effect.promise(() => saved.text())).toBe(JSON.stringify({ ok: true }));
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", phone, "Bearer wrong"), config)).status).toBe(401);
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", phone), noSecret)).status).toBe(401);
    expect(yield* db.queryAll(query, [BASE_TIME_MS], owners)).toEqual([{ owner_account_id: alert.ownerAccountId }]);
  });

  withAlertDb("rejects missing, expired or malformed registrations and never exposes a list or send operation", function* (db) {
    const config = { db, nowMs: () => BASE_TIME_MS, maybeEdgeInternalToken: Option.some(syncToken) };
    for (const invalid of [
      phone,
      { ...registration, expiresAtMs: BASE_TIME_MS },
      { ...registration, expiresAtMs: BASE_TIME_MS - 1 },
      { ...registration, revision: 0 },
      { ...registration, revision: 1.5 },
      { ...registration, ownerAccountId: "" },
      { ...registration, expoPushToken: "invalid" },
      { ...registration, ownerAccountId: " owner-a" },
      { ...registration, extra: "not allowed" },
    ]) {
      expect((yield* handleAlertTargetsRequest(syncRequest("PUT", invalid), config)).status).toBe(400);
    }
    const malformed = new Request(syncUrl, { method: "PUT", headers: { authorization: `Bearer ${syncToken}` }, body: "{" });
    expect((yield* handleAlertTargetsRequest(malformed, config)).status).toBe(400);
    expect((yield* handleAlertTargetsRequest(new Request(syncUrl), config)).status).toBe(404);
    expect((yield* handleAlertTargetsRequest(syncRequest("POST", alert), config)).status).toBe(404);
    expect(yield* db.queryAll("SELECT * FROM alert_targets", [], Schema.Unknown)).toEqual([]);
  });

  withAlertDb("sends a shared key to each owner independently, only via Expo", function* (db) {
    const nowMs = () => BASE_TIME_MS;
    const config = { db, nowMs, maybeEdgeInternalToken: Option.some(syncToken) };
    const other = { ownerAccountId: "owner-b", expoPushToken: TEST_TOKEN_SECONDARY, revision: 1 };
    for (const target of [registration, registration, { ...other, expiresAtMs: registration.expiresAtMs }]) {
      expect((yield* handleAlertTargetsRequest(syncRequest("PUT", target), config)).status).toBe(200);
    }
    const takeover = { ...registration, ownerAccountId: other.ownerAccountId, revision: 2 };
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", takeover), config)).status).toBe(409);
    const wrongOwner = { ...phone, ownerAccountId: other.ownerAccountId };
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", wrongOwner), config)).status).toBe(200);

    const requests: Array<Request> = [];
    const client = expoClient((request) => {
      requests.push(request);
      return Response.json({ data: [{ status: "ok" }] });
    });
    const env = {
      ...emptyEnv,
      OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: alert.ownerAccountId,
      OUT_OF_BAND_ALERT_EXPO_TOKENS: `${TEST_TOKEN_PRIMARY},${TEST_TOKEN_SECONDARY}`,
    };
    const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
    const deps = makeDeps({ db, transport, getNowMs: nowMs, maybeOnSleep: Option.none() });
    const otherAlert = { ...alert, ownerAccountId: other.ownerAccountId };
    for (const payload of [alert, otherAlert]) {
      expect(yield* sendOutOfBandAlert(payload, deps)).toEqual({ delivered: true, deduped: false });
      expect(yield* sendOutOfBandAlert(payload, deps)).toEqual({ delivered: false, deduped: true });
    }
    const expoEndpoint = "https://exp.host/--/api/v2/push/send";
    expect(requests.map((request) => request.url)).toEqual([expoEndpoint, expoEndpoint]);
    const recipients: Array<string> = [];
    for (const request of requests) {
      expect(request.method).toBe("POST");
      expect(request.headers.has("authorization")).toBe(false);
      const text = yield* Effect.orDie(HttpServerRequest.fromWeb(request).text);
      const messages = Schema.decodeUnknownSync(ExpoRequestPayloadSchema)(text);
      recipients.push(...messages.map((message) => message.to));
    }
    expect(recipients).toEqual([TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY]);
  });

  withAlertDb("orders withdrawals across owners while preserving the active phone and its own withdrawal", function* (db) {
    const nowMs = () => BASE_TIME_MS;
    const config = { db, nowMs, maybeEdgeInternalToken: Option.some(syncToken) };
    const sync = (method: "PUT" | "DELETE", value: unknown) => handleAlertTargetsRequest(syncRequest(method, value), config);
    const next = { ...phone, ownerAccountId: "owner-b", revision: 4 };
    const nextAlert = { ...alert, ownerAccountId: next.ownerAccountId };
    const newer = { ...next, expiresAtMs: registration.expiresAtMs, revision: 5 };
    const requests: Array<Request> = [];
    const client = expoClient((request) => {
      requests.push(request);
      return Response.json({ data: [{ status: "ok" }] });
    });
    const env = { ...emptyEnv, OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: next.ownerAccountId, OUT_OF_BAND_ALERT_EXPO_TOKENS: TEST_TOKEN_PRIMARY };
    const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
    const deps = makeDeps({ db, transport, getNowMs: nowMs, maybeOnSleep: Option.none() });

    expect((yield* sync("PUT", registration)).status).toBe(200);
    for (const revision of [4, 4, 3]) {
      expect((yield* sync("DELETE", { ...next, revision })).status).toBe(200);
    }
    expect((yield* sync("PUT", registration)).status).toBe(200);
    expect((yield* sync("PUT", { ...registration, expiresAtMs: registration.expiresAtMs + 1 })).status).toBe(409);
    expect((yield* sync("PUT", newer)).status).toBe(409);
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(nextAlert, deps)))).toBe(true);
    expect((yield* sendOutOfBandAlert(alert, deps)).delivered).toBe(true);
    expect(requests).toHaveLength(1);

    // The current owner's withdrawal can be older than the next owner's withdrawal.
    expect((yield* sync("DELETE", { ...phone, revision: 2 })).status).toBe(200);
    for (const revision of [3, 4]) {
      expect((yield* sync("PUT", { ...newer, revision })).status).toBe(409);
    }
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert({ ...alert, alertKey: "after-withdrawal" }, deps)))).toBe(true);
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(nextAlert, deps)))).toBe(true);
    expect(requests).toHaveLength(1);

    expect((yield* sync("PUT", newer)).status).toBe(200);
    for (const stale of [phone, next]) {
      expect((yield* sync("DELETE", stale)).status).toBe(200);
    }
    expect((yield* sendOutOfBandAlert(nextAlert, deps)).delivered).toBe(true);
    expect(requests).toHaveLength(2);
    for (const request of requests) {
      const text = yield* Effect.orDie(HttpServerRequest.fromWeb(request).text);
      expect(Schema.decodeUnknownSync(ExpoRequestPayloadSchema)(text).map((message) => message.to)).toEqual([TEST_TOKEN_PRIMARY]);
    }
  });

  withAlertDb("retains a withdrawal through expiry and a change of owner", function* (db) {
    let now = BASE_TIME_MS;
    const config = { db, nowMs: () => now, maybeEdgeInternalToken: Option.some(syncToken) };
    const sync = (method: "PUT" | "DELETE", value: unknown) => handleAlertTargetsRequest(syncRequest(method, value), config);
    const next = { ...phone, ownerAccountId: "owner-b", revision: 3 };
    expect((yield* sync("PUT", registration)).status).toBe(200);
    expect((yield* sync("DELETE", next)).status).toBe(200);
    now = registration.expiresAtMs;
    const renewed = { ...next, expiresAtMs: now + 60_000 };
    expect((yield* sync("PUT", renewed)).status).toBe(409);
    expect((yield* sync("PUT", { ...renewed, revision: 4 })).status).toBe(200);
    expect((yield* sync("DELETE", { ...next, revision: 4 })).status).toBe(200);
    expect((yield* sync("PUT", { ...renewed, revision: 4 })).status).toBe(409);
    expect((yield* sync("PUT", { ...renewed, ownerAccountId: phone.ownerAccountId, revision: 5 })).status).toBe(200);
  });

  withAlertDb("requires an explicit bootstrap owner and never restores a revoked phone from a stale secret", function* (db) {
    const nowMs = () => BASE_TIME_MS;
    const config = { db, nowMs, maybeEdgeInternalToken: Option.some(syncToken) };
    let calls = 0;
    const client = expoClient(() => {
      calls++;
      return Response.json({ data: [{ status: "ok" }] });
    });
    const unbound = { ...emptyEnv, OUT_OF_BAND_ALERT_EXPO_TOKENS: TEST_TOKEN_PRIMARY };
    const bound = { ...unbound, OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: alert.ownerAccountId };
    const depsFor = (env: OutOfBandAlertTransportEnv) => {
      const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
      return makeDeps({ db, transport, getNowMs: nowMs, maybeOnSleep: Option.none() });
    };
    for (const env of [emptyEnv, unbound, { ...bound, OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: "owner-b" }]) {
      expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(alert, depsFor(env))))).toBe(true);
    }
    expect(calls).toBe(0);
    const deps = depsFor(bound);
    expect((yield* sendOutOfBandAlert(alert, deps)).delivered).toBe(true);
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", registration), config)).status).toBe(200);
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", phone), config)).status).toBe(200);
    const escalated = { ...alert, severity: "critical" } as const;
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(escalated, deps)))).toBe(true);

    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", registration), config)).status).toBe(409);
    const nextOwner = { ...registration, ownerAccountId: "owner-b", revision: 2 };
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", nextOwner), config)).status).toBe(200);
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", phone), config)).status).toBe(200);
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(escalated, deps)))).toBe(true);
    expect(calls).toBe(1);
    expect((yield* sendOutOfBandAlert({ ...alert, ownerAccountId: nextOwner.ownerAccountId }, deps)).delivered).toBe(true);
    expect(calls).toBe(2);
  });

  withAlertDb("never retries rejected credentials or a removed device, and retries a rate-limited ticket", function* (db) {
    const nowMs = () => BASE_TIME_MS;
    const env = {
      ...emptyEnv,
      OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: alert.ownerAccountId,
      OUT_OF_BAND_ALERT_EXPO_TOKENS: TEST_TOKEN_PRIMARY,
      OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN: TEST_EXPO_ACCESS_TOKEN,
    };
    const attempts: Array<string> = [];
    const client = expoClient((request) => {
      attempts.push(request.url);
      if (attempts.length === 1) {
        return new Response(TEST_EXPO_ACCESS_TOKEN, { status: 401 });
      }
      if (attempts.length === 2) {
        return Response.json({ data: [{ status: "error", details: { error: "DeviceNotRegistered" } }] });
      }
      if (attempts.length === 3) {
        return Response.json({ data: [{ status: "error", details: { error: "MessageRateExceeded" } }] });
      }
      return Response.json({ data: [{ status: "ok" }] });
    });
    const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
    const deps = makeDeps({ db, transport, getNowMs: nowMs, maybeOnSleep: Option.none() });
    for (const expectedAttempts of [1, 2]) {
      const failed = yield* Effect.result(sendOutOfBandAlert(alert, deps));
      expect(Result.isFailure(failed)).toBe(true);
      expect(attempts).toHaveLength(expectedAttempts);
      const row = Option.getOrThrow(yield* readClaim(db));
      expect(row.delivery_count).toBe(0);
      expect(row.claim_id).toEqual(Option.none());
      expect(Option.getOrThrow(row.last_error)).not.toContain(TEST_EXPO_ACCESS_TOKEN);
    }
    expect((yield* sendOutOfBandAlert(alert, deps)).delivered).toBe(true);
    expect(attempts).toHaveLength(4);
    expect(new Set(attempts)).toEqual(new Set([DEFAULT_EXPO_PUSH_URL]));
  });

  withAlertDb("retries only the rate-limited phone when another phone is permanently rejected", function* (db) {
    const nowMs = () => BASE_TIME_MS;
    const requests: Array<Request> = [];
    const client = expoClient((request) => {
      requests.push(request);
      if (requests.length > 1) return Response.json({ data: [{ status: "ok" }] });
      return Response.json({
        data: [
          { status: "error", details: { error: "DeviceNotRegistered" } },
          { status: "error", details: { error: "MessageRateExceeded" } },
        ],
      });
    });
    const env = {
      ...emptyEnv,
      OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: alert.ownerAccountId,
      OUT_OF_BAND_ALERT_EXPO_TOKENS: `${TEST_TOKEN_PRIMARY},${TEST_TOKEN_SECONDARY}`,
    };
    const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
    const deps = makeDeps({ db, transport, getNowMs: nowMs, maybeOnSleep: Option.none() });
    expect((yield* sendOutOfBandAlert(alert, deps)).delivered).toBe(true);
    const attempts: Array<ReadonlyArray<string>> = [];
    for (const request of requests) {
      const text = yield* Effect.orDie(HttpServerRequest.fromWeb(request).text);
      attempts.push(Schema.decodeUnknownSync(ExpoRequestPayloadSchema)(text).map((message) => message.to));
    }
    expect(attempts).toEqual([[TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY], [TEST_TOKEN_SECONDARY]]);
  });

  withAlertDb("rechecks expiry during backoff and releases the claim so renewal can retry immediately", function* (db) {
    let currentMs = BASE_TIME_MS;
    const nowMs = () => currentMs;
    const config = { db, nowMs, maybeEdgeInternalToken: Option.some(syncToken) };
    const shortLived = { ...phone, expiresAtMs: currentMs + 500 };
    const renewed = { ...registration, revision: 2 };
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", shortLived), config)).status).toBe(200);
    let calls = 0;
    const client = expoClient(() => {
      calls++;
      return calls === 1 ? new Response("unavailable", { status: 503 }) : Response.json({ data: [{ status: "ok" }] });
    });
    const env = { ...emptyEnv, OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: alert.ownerAccountId, OUT_OF_BAND_ALERT_EXPO_TOKENS: TEST_TOKEN_PRIMARY };
    const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs });
    const deps = makeDeps({
      db,
      transport,
      getNowMs: nowMs,
      maybeOnSleep: Option.some((delayMs) => {
        currentMs += delayMs;
      }),
    });
    expect(Result.isFailure(yield* Effect.result(sendOutOfBandAlert(alert, deps)))).toBe(true);
    expect(calls).toBe(1);
    expect(currentMs).toBe(shortLived.expiresAtMs);
    expect((yield* handleAlertTargetsRequest(syncRequest("PUT", renewed), config)).status).toBe(200);
    expect((yield* handleAlertTargetsRequest(syncRequest("DELETE", phone), config)).status).toBe(200);
    expect((yield* sendOutOfBandAlert(alert, deps)).delivered).toBe(true);
    expect(calls).toBe(2);
  });
});
