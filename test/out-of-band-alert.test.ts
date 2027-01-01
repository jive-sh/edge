import { describe, expect, test } from "bun:test";
import { Effect, Exit, Option, Schema } from "effect";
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
  type OutOfBandAlertTransportOutcome,
  createExpoPushTransport,
  createOutOfBandAlertTransportFromEnv,
  parseExpoPushTokens,
  parseRetryAfterMs,
  sendOutOfBandAlert,
} from "../src/lib/out-of-band-alert";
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

function makeAlert(overrides: Partial<OutOfBandAlertPayload> = {}): OutOfBandAlertPayload {
  return {
    alertKey: Option.getOrElse(Option.fromUndefinedOr(overrides.alertKey), () => "convex:team-551884:quota-warning"),
    severity: Option.getOrElse(Option.fromUndefinedOr(overrides.severity), () => "warning"),
    title: Option.getOrElse(Option.fromUndefinedOr(overrides.title), () => "Convex allowance running low"),
    body: Option.getOrElse(Option.fromUndefinedOr(overrides.body), () => "185 / 200 GB used; estimated shutoff in 2 days."),
    maybeUrl: Option.getOrElse(Option.fromUndefinedOr(overrides.maybeUrl), () => Option.some("https://dashboard.convex.dev")),
    maybeDedupeWindowSeconds: Option.getOrElse(Option.fromUndefinedOr(overrides.maybeDedupeWindowSeconds), () => Option.some(3_600)),
  };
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
        send: (alert) =>
          Effect.sync(() => {
            sentAlerts.push(alert);
            return { kind: "delivered" as const };
          }),
      };

      const deps = makeDeps({
        db: testDb.db,
        transport,
        getNowMs: () => currentMs,
        maybeOnSleep: Option.none(),
      });

      const alert = makeAlert({ maybeDedupeWindowSeconds: Option.some(600) });

      // 1. First delivery succeeds
      const first = await Effect.runPromise(sendOutOfBandAlert(alert, deps));
      expect(first).toEqual({ delivered: true, deduped: false });
      expect(sentAlerts.length).toBe(1);

      const maybeFirstRow = await Effect.runPromise(
        testDb.db.queryFirst("SELECT * FROM out_of_band_alerts WHERE alert_key = ?", [alert.alertKey], OutOfBandAlertRowSchema),
      );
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
      const duplicate = await Effect.runPromise(sendOutOfBandAlert(alert, deps));
      expect(duplicate).toEqual({ delivered: false, deduped: true });
      expect(sentAlerts.length).toBe(1);

      // 3. After dedupeWindowSeconds elapses -> delivers again
      currentMs = BASE_TIME_MS + 600_000;
      const redelivered = await Effect.runPromise(sendOutOfBandAlert(alert, deps));
      expect(redelivered).toEqual({ delivered: true, deduped: false });
      expect(sentAlerts.length).toBe(2);

      const maybeSecondRow = await Effect.runPromise(
        testDb.db.queryFirst("SELECT * FROM out_of_band_alerts WHERE alert_key = ?", [alert.alertKey], OutOfBandAlertRowSchema),
      );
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
        send: (alert) =>
          Effect.sync(() => {
            observedSeverities.push(alert.severity);
            return { kind: "delivered" as const };
          }),
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      // Send warning at T0
      const warn = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "warning" }), deps));
      expect(warn).toEqual({ delivered: true, deduped: false });

      // Lower severity ("info") inside window -> deduped
      currentMs = BASE_TIME_MS + 10_000;
      const info = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "info" }), deps));
      expect(info).toEqual({ delivered: false, deduped: true });

      // Escalation ("critical") inside window -> delivers immediately
      currentMs = BASE_TIME_MS + 20_000;
      const critical = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "critical" }), deps));
      expect(critical).toEqual({ delivered: true, deduped: false });

      // Repeated "critical" inside new window -> deduped
      currentMs = BASE_TIME_MS + 30_000;
      const criticalDup = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "critical" }), deps));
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
          `INSERT INTO out_of_band_alerts (
            alert_key, severity, last_sent_at_ms, delivery_count, claim_id, claim_expires_at_ms, last_error
          ) VALUES (?, 'critical', 0, 0, 'in-flight-claim', ?, NULL)`,
        )
        .run("convex:shutoff", BASE_TIME_MS + ALERT_CLAIM_LEASE_MS);

      const transport: OutOfBandAlertTransport = {
        name: "fake-transport",
        send: () =>
          Effect.sync(() => {
            calls++;
            return { kind: "delivered" as const };
          }),
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      // While lease is live -> deduped without calling transport
      const whileClaimed = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ alertKey: "convex:shutoff", severity: "critical" }), deps));
      expect(whileClaimed).toEqual({ delivered: false, deduped: true });
      expect(calls).toBe(0);

      // Once lease expires (simulated crashed isolate) -> reclaims and delivers
      currentMs = BASE_TIME_MS + ALERT_CLAIM_LEASE_MS;
      const recovered = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ alertKey: "convex:shutoff", severity: "critical" }), deps));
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
        send: () =>
          Effect.sync((): OutOfBandAlertTransportOutcome => {
            attempt++;
            if (attempt === 1) {
              return { kind: "transient_error", message: "HTTP 503", maybeRetryAfterMs: Option.none() };
            }
            if (attempt === 2) {
              return { kind: "transient_error", message: "HTTP 429", maybeRetryAfterMs: Option.some(2_000) };
            }
            return { kind: "delivered" };
          }),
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

      const outcome = await Effect.runPromise(sendOutOfBandAlert(makeAlert(), deps));
      expect(outcome).toEqual({ delivered: true, deduped: false });
      expect(attempt).toBe(3);
      expect(sleeps).toEqual([ALERT_RETRY_BACKOFF_MS[0], 2_000]);

      const maybeRow = await Effect.runPromise(
        testDb.db.queryFirst("SELECT * FROM out_of_band_alerts WHERE alert_key = ?", [makeAlert().alertKey], OutOfBandAlertRowSchema),
      );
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
        send: () =>
          Effect.sync((): OutOfBandAlertTransportOutcome => {
            calls++;
            if (shouldFail) {
              return { kind: "transient_error", message: "Upstream 503 unavailable", maybeRetryAfterMs: Option.none() };
            }
            return { kind: "delivered" };
          }),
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

      const alert = makeAlert();
      const failedExit = await Effect.runPromiseExit(sendOutOfBandAlert(alert, deps));
      expect(Exit.isFailure(failedExit)).toBe(true);
      expect(calls).toBe(MAX_ALERT_DELIVERY_ATTEMPTS);
      expect(sleeps).toEqual([ALERT_RETRY_BACKOFF_MS[0], ALERT_RETRY_BACKOFF_MS[1]]);

      // Verify claim was released and delivery_count / last_sent_at_ms remain unpoisoned
      const maybeAfterFailure = await Effect.runPromise(
        testDb.db.queryFirst("SELECT * FROM out_of_band_alerts WHERE alert_key = ?", [alert.alertKey], OutOfBandAlertRowSchema),
      );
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
        send: (alert) =>
          Effect.sync((): OutOfBandAlertTransportOutcome => {
            if (alert.severity === "critical" && failCritical) {
              return { kind: "permanent_error", message: "Push rejected" };
            }
            return { kind: "delivered" };
          }),
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => currentMs, maybeOnSleep: Option.none() });

      expect(await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "warning" }), deps))).toEqual({
        delivered: true,
        deduped: false,
      });

      currentMs += 5_000;
      const failedEscalation = await Effect.runPromiseExit(sendOutOfBandAlert(makeAlert({ severity: "critical" }), deps));
      expect(Exit.isFailure(failedEscalation)).toBe(true);

      // Prior severity must still be "warning", so retrying "critical" still escalates and delivers
      failCritical = false;
      currentMs += 5_000;
      expect(await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "critical" }), deps))).toEqual({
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
        send: () =>
          Effect.sync(() => {
            transportCalls++;
            return { kind: "delivered" as const };
          }),
      };
      const deps = makeDeps({ db: testDb.db, transport, getNowMs: () => BASE_TIME_MS, maybeOnSleep: Option.none() });

      const invalidCases: ReadonlyArray<OutOfBandAlertPayload> = [
        makeAlert({ alertKey: "   " }),
        makeAlert({ alertKey: "bad\nkey" }),
        makeAlert({ title: "" }),
        makeAlert({ body: "   " }),
        makeAlert({ maybeUrl: Option.some("http://insecure.example.com") }),
        makeAlert({ maybeUrl: Option.some("https://user:pass@dashboard.convex.dev") }),
        makeAlert({ maybeDedupeWindowSeconds: Option.some(-1) }),
        makeAlert({ maybeDedupeWindowSeconds: Option.some(12.5) }),
      ];

      for (const invalid of invalidCases) {
        const exit = await Effect.runPromiseExit(sendOutOfBandAlert(invalid, deps));
        expect(Exit.isFailure(exit)).toBe(true);
      }

      expect(transportCalls).toBe(0);
      const rows = await Effect.runPromise(testDb.db.queryAll("SELECT * FROM out_of_band_alerts", [], OutOfBandAlertRowSchema));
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
      const requests: Array<{ readonly url: string; readonly auth: Option.Option<string>; readonly body: string }> = [];
      let callCount = 0;

      const fetchFn = async (input: string | URL | Request, init: RequestInit): Promise<Response> => {
        callCount++;
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers = Option.match(Option.fromUndefinedOr(init.headers), {
          onNone: () => new Headers(),
          onSome: (headerInit) => new Headers(headerInit),
        });
        const bodyText = Option.match(Option.fromNullishOr(init.body), {
          onNone: () => "",
          onSome: (body) => (typeof body === "string" ? body : ""),
        });
        requests.push({
          url,
          auth: Option.fromNullOr(headers.get("authorization")),
          body: bodyText,
        });

        // Attempt 1: HTTP 429 with Retry-After: 3
        if (callCount === 1) {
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
      };

      const transport = createExpoPushTransport({
        tokens: [TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY],
        fetchFn,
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

      const result = await Effect.runPromise(sendOutOfBandAlert(makeAlert({ severity: "critical" }), deps));
      expect(result).toEqual({ delivered: true, deduped: false });
      expect(sleeps).toEqual([3_000]);
      expect(requests.length).toBe(2);

      const maybeFirstRequest = Option.fromUndefinedOr(requests[0]);
      expect(Option.isSome(maybeFirstRequest)).toBe(true);
      if (Option.isSome(maybeFirstRequest)) {
        expect(maybeFirstRequest.value.url).toBe(DEFAULT_EXPO_PUSH_URL);
        expect(maybeFirstRequest.value.auth).toEqual(Option.some(`Bearer ${TEST_EXPO_ACCESS_TOKEN}`));
        const messages = Schema.decodeUnknownSync(ExpoRequestPayloadSchema)(maybeFirstRequest.value.body);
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
        tokens: [TEST_TOKEN_PRIMARY],
        fetchFn: async () => {
          permCalls++;
          return new Response("bad request", { status: 400 });
        },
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
      const permExit = await Effect.runPromiseExit(sendOutOfBandAlert(makeAlert({ alertKey: "convex:perm-error-test" }), permDeps));
      expect(Exit.isFailure(permExit)).toBe(true);
      expect(permCalls).toBe(1);
    } finally {
      testDb.close();
    }
  });

  test("parses Expo push tokens, env config, and Retry-After headers safely", () => {
    const parsed = Effect.runSync(parseExpoPushTokens(` ${TEST_TOKEN_PRIMARY}, ${TEST_TOKEN_SECONDARY}\n${TEST_TOKEN_PRIMARY} `));
    expect(parsed).toEqual([TEST_TOKEN_PRIMARY, TEST_TOKEN_SECONDARY]);

    expect(Exit.isFailure(Effect.runSyncExit(parseExpoPushTokens("   ")))).toBe(true);
    expect(Exit.isFailure(Effect.runSyncExit(parseExpoPushTokens("not-an-expo-token")))).toBe(true);

    expect(parseRetryAfterMs("2", BASE_TIME_MS)).toEqual(Option.some(2_000));
    expect(parseRetryAfterMs("999", BASE_TIME_MS)).toEqual(Option.some(MAX_ALERT_RETRY_DELAY_MS));
    expect(parseRetryAfterMs(new Date(BASE_TIME_MS + 1_500).toUTCString(), BASE_TIME_MS)).toEqual(Option.some(1_500));
    expect(parseRetryAfterMs("not-a-date", BASE_TIME_MS)).toEqual(Option.none());

    const missingEnvExit = Effect.runSyncExit(
      createOutOfBandAlertTransportFromEnv({
        OUT_OF_BAND_ALERT_EXPO_TOKENS: "",
        OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN: "",
        OUT_OF_BAND_ALERT_EXPO_URL: "",
        OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID: "",
      }),
    );
    expect(Exit.isFailure(missingEnvExit)).toBe(true);
  });
});
