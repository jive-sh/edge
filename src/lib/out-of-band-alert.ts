import type { D1Database } from "@cloudflare/workers-types";
import { Duration, Effect, Option, Result, Schema, pipe } from "effect";
import { FetchHttpClient, Headers, HttpClient, HttpClientRequest, HttpIncomingMessage } from "effect/http";
import { isSafeHttpsUrl, readNonEmptyEnvString } from "./common";
import { type EdgeDb, wrapD1Database } from "./d1";

/** Default deduplication window (1 hour) applied when `maybeDedupeWindowSeconds` is `Option.none()`. */
export const DEFAULT_DEDUPE_WINDOW_SECONDS = 3_600;

/** Upper bound on `dedupeWindowSeconds` (30 days) to prevent misconfigured indefinite suppression. */
export const MAX_DEDUPE_WINDOW_SECONDS = 2_592_000;

/** Lease duration (60 seconds) for an in-flight alert delivery claim in D1 so isolate crashes self-heal. */
export const ALERT_CLAIM_LEASE_MS = 60_000;

/** Exponential backoff delays in milliseconds between retryable transport failures (500ms, 1.5s). */
export const ALERT_RETRY_BACKOFF_MS = [500, 1_500] as const;

/** Maximum total delivery attempts per `sendOutOfBandAlert` invocation (1 initial + 2 retries). */
export const MAX_ALERT_DELIVERY_ATTEMPTS = 3;

/** Maximum single retry delay (5 seconds) honoring `Retry-After` without stalling a Worker invocation. */
export const MAX_ALERT_RETRY_DELAY_MS = 5_000;

/** Default Expo Push API endpoint matching `@jive-sh/server`'s existing phone-push channel. */
export const DEFAULT_EXPO_PUSH_URL = "https://exp.host/--/api/v2/push/send";

/**
 * Default Android notification channel for Expo pushes.
 * `jive-sh/app` creates `"sign-in-requests"` at `AndroidImportance.MAX` on launch, and Android drops
 * notifications targeting an unregistered channel; override via `OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID` once
 * `jive-sh/app` registers a dedicated alert channel.
 */
export const DEFAULT_EXPO_ALERT_CHANNEL_ID = "sign-in-requests";

/** Expo Push API limit on messages accepted in a single HTTP request. */
export const EXPO_PUSH_MAX_TARGETS_PER_REQUEST = 100;

/** Valid Expo push token pattern matching `@jive-sh/server/convex/model/approvalDevices.ts`. */
export const EXPO_PUSH_TOKEN_PATTERN = /^(Exponent|Expo)PushToken\[[A-Za-z0-9_-]+\]$/;

const MAX_ALERT_KEY_LENGTH = 200;
const MAX_ALERT_TITLE_LENGTH = 200;
const MAX_ALERT_BODY_LENGTH = 2_000;
const DECIMAL_SECONDS_PATTERN = /^(?:0|[1-9][0-9]*)$/;

const PERMANENT_EXPO_TICKET_ERRORS = new Set(["DeviceNotRegistered", "InvalidCredentials", "InvalidProviderToken", "MessageTooBig", "MismatchSenderId"]);

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** Supported severity tiers ordered from lowest (`info`) to highest (`critical`). */
export const OutOfBandAlertSeveritySchema = Schema.Literals(["info", "warning", "critical"]);
export type OutOfBandAlertSeverity = typeof OutOfBandAlertSeveritySchema.Type;

/** Schema for an `alert_dedupe` row stored in D1. */
export const OutOfBandAlertRowSchema = Schema.Struct({
  owner_account_id: Schema.String,
  alert_key: Schema.String,
  severity: OutOfBandAlertSeveritySchema,
  last_sent_at_ms: Schema.Int,
  delivery_count: Schema.Int,
  claim_id: Schema.OptionFromNullOr(Schema.String),
  claim_expires_at_ms: Schema.OptionFromNullOr(Schema.Int),
  last_error: Schema.OptionFromNullOr(Schema.String),
});
export type OutOfBandAlertRow = typeof OutOfBandAlertRowSchema.Type;

export const AlertOwner = Schema.NonEmptyString.check(Schema.isPattern(/^[^\s\p{Cc}]+$/u), Schema.isMaxLength(200));
export const ExpoPushToken = Schema.String.check(Schema.isPattern(EXPO_PUSH_TOKEN_PATTERN));
const AlertTarget = Schema.Struct({ expo_push_token: ExpoPushToken });

const ExpoPushTicketSchema = Schema.Struct({
  status: Schema.Literals(["ok", "error"]),
  details: Schema.OptionFromOptionalKey(
    Schema.Struct({
      error: Schema.OptionFromOptionalKey(Schema.String),
    }),
  ),
});

const ExpoPushResponseSchema = Schema.Struct({
  data: Schema.Array(ExpoPushTicketSchema),
});

/** Input payload accepted by `sendOutOfBandAlert` (REQ-13). */
export interface OutOfBandAlertPayload {
  readonly ownerAccountId: string;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly title: string;
  readonly body: string;
  readonly maybeUrl: Option.Option<string>;
  readonly maybeDedupeWindowSeconds: Option.Option<number>;
}

/** Validated, normalized alert message passed to an `OutOfBandAlertTransport`. */
export interface NormalizedOutOfBandAlert {
  readonly ownerAccountId: string;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly title: string;
  readonly body: string;
  readonly maybeUrl: Option.Option<string>;
}

/** Outcome returned by `sendOutOfBandAlert` (REQ-13). */
export interface OutOfBandAlertResult {
  readonly delivered: boolean;
  readonly deduped: boolean;
}

/** Transport outcome when the alert was accepted by at least one delivery target. */
export interface DeliveredTransportOutcome {
  readonly kind: "delivered";
}

/** Transport outcome for retryable transient errors (5xx, 429, 408, network errors, rate limits). */
export interface TransientErrorTransportOutcome {
  readonly kind: "transient_error";
  readonly message: string;
  readonly maybeRetryAfterMs: Option.Option<number>;
}

/** Transport outcome for non-retryable permanent errors (4xx config errors, unregistered tokens). */
export interface PermanentErrorTransportOutcome {
  readonly kind: "permanent_error";
  readonly message: string;
}

/** Structured transport delivery result classifying transient (retryable) vs permanent errors. */
export type OutOfBandAlertTransportOutcome = DeliveredTransportOutcome | TransientErrorTransportOutcome | PermanentErrorTransportOutcome;

/** Pluggable off-Convex alert delivery transport (Expo Push API, ntfy, Pushover, or test double). */
export interface OutOfBandAlertTransport {
  readonly name: string;
  /** Keep permanent rejections local to one delivery, including its retries. */
  send(alert: NormalizedOutOfBandAlert, rejectedTargets: Set<string>): Effect.fn.Return<OutOfBandAlertTransportOutcome>;
}

/** Dependencies required to execute `sendOutOfBandAlert` with D1 deduplication and bounded retries. */
export interface OutOfBandAlertDependencies {
  readonly db: EdgeDb;
  readonly transport: OutOfBandAlertTransport;
  readonly nowMs: () => number;
  readonly sleep: (delayMs: number) => Effect.Effect<void, never>;
  readonly nextClaimId: () => string;
}

/** Configuration for the built-in Expo Push API out-of-band alert transport. */
export interface ExpoPushTransportConfig {
  readonly ownerAccountId: string;
  readonly tokens: ReadonlyArray<string>;
  readonly client: HttpClient.HttpClient;
  readonly nowMs: () => number;
  readonly expoPushUrl: string;
  readonly maybeAccessToken: Option.Option<string>;
  readonly maybeChannelId: Option.Option<string>;
}

/** Environment bindings required to construct the off-Convex Expo Push alert transport. */
export interface OutOfBandAlertTransportEnv {
  readonly OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: unknown;
  readonly OUT_OF_BAND_ALERT_EXPO_TOKENS: unknown;
  readonly OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN: unknown;
  readonly OUT_OF_BAND_ALERT_EXPO_URL: unknown;
  readonly OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID: unknown;
}

/** Runtime Worker bindings consumed by the zero-Convex out-of-band alert sender. */
export interface OutOfBandAlertWorkerEnv extends OutOfBandAlertTransportEnv {
  readonly DB: D1Database;
}

interface ValidatedAlertRequest {
  readonly normalized: NormalizedOutOfBandAlert;
  readonly dedupeWindowSeconds: number;
}

function isAlertUrl(value: string): boolean {
  return /^https:\/\/[^/\\]/i.test(value) && !hasControlCharacter(value) && isSafeHttpsUrl(value);
}

function validateAlertPayload(alert: OutOfBandAlertPayload): Effect.Effect<ValidatedAlertRequest, string> {
  if (!Schema.is(AlertOwner)(alert.ownerAccountId)) {
    return Effect.fail("A valid owner account ID is required");
  }
  const maybeSeverity = Schema.decodeUnknownOption(OutOfBandAlertSeveritySchema)(alert.severity);
  if (Option.isNone(maybeSeverity)) {
    return Effect.fail("Invalid alert severity: expected one of info, warning, critical");
  }

  const alertKey = alert.alertKey.trim();
  if (alertKey.length === 0 || alertKey.length > MAX_ALERT_KEY_LENGTH || hasControlCharacter(alertKey)) {
    return Effect.fail(`Invalid alertKey: must be 1-${MAX_ALERT_KEY_LENGTH} printable characters without control characters`);
  }

  const title = alert.title.trim();
  if (title.length === 0 || title.length > MAX_ALERT_TITLE_LENGTH) {
    return Effect.fail(`Invalid alert title: must be 1-${MAX_ALERT_TITLE_LENGTH} non-empty characters`);
  }

  const body = alert.body.trim();
  if (body.length === 0 || body.length > MAX_ALERT_BODY_LENGTH) {
    return Effect.fail(`Invalid alert body: must be 1-${MAX_ALERT_BODY_LENGTH} non-empty characters`);
  }

  const { maybeUrl } = alert;
  if (Option.isSome(maybeUrl) && !isAlertUrl(maybeUrl.value)) {
    return Effect.fail("Invalid alert url: must be a valid https:// URL without embedded credentials or whitespace");
  }

  const dedupeWindowSeconds = Option.getOrElse(alert.maybeDedupeWindowSeconds, () => DEFAULT_DEDUPE_WINDOW_SECONDS);
  if (!Number.isInteger(dedupeWindowSeconds) || dedupeWindowSeconds < 0 || dedupeWindowSeconds > MAX_DEDUPE_WINDOW_SECONDS) {
    return Effect.fail(`Invalid dedupeWindowSeconds: must be an integer between 0 and ${MAX_DEDUPE_WINDOW_SECONDS}`);
  }

  return Effect.succeed({
    normalized: {
      ownerAccountId: alert.ownerAccountId,
      alertKey,
      severity: maybeSeverity.value,
      title,
      body,
      maybeUrl,
    },
    dedupeWindowSeconds,
  });
}

/**
 * Parses a comma- or whitespace-delimited list of Expo push tokens from a Worker secret binding,
 * deduplicating while validating each token against `EXPO_PUSH_TOKEN_PATTERN`.
 */
export function parseExpoPushTokens(raw: string): Effect.Effect<ReadonlyArray<string>, string> {
  const parts = raw
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  if (parts.length === 0) {
    return Effect.fail("No Expo push tokens configured (set OUT_OF_BAND_ALERT_EXPO_TOKENS)");
  }

  const uniqueTokens: Array<string> = [];
  const seen = new Set<string>();
  for (const token of parts) {
    if (!EXPO_PUSH_TOKEN_PATTERN.test(token)) {
      return Effect.fail("Invalid Expo push token format in OUT_OF_BAND_ALERT_EXPO_TOKENS");
    }
    if (!seen.has(token)) {
      seen.add(token);
      uniqueTokens.push(token);
    }
  }

  return Effect.succeed(uniqueTokens.slice(0, EXPO_PUSH_MAX_TARGETS_PER_REQUEST));
}

interface AlertTransportConfig {
  readonly db: EdgeDb;
  readonly env: OutOfBandAlertTransportEnv;
  readonly client: HttpClient.HttpClient;
  readonly nowMs: () => number;
}

/** A synchronized token always supersedes the bootstrap secret, including after revocation or expiry. */
function* resolveAlertTargets(config: AlertTransportConfig, ownerAccountId: string): Effect.fn.Return<ReadonlyArray<string>, string> {
  const maybeOwner = readNonEmptyEnvString(config.env.OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID);
  const maybeTokens = readNonEmptyEnvString(config.env.OUT_OF_BAND_ALERT_EXPO_TOKENS);
  let bootstrap: ReadonlyArray<string> = [];
  if (Option.contains(maybeOwner, ownerAccountId) && Option.isSome(maybeTokens)) {
    bootstrap = yield* parseExpoPushTokens(maybeTokens.value);
  }
  const rows = yield* config.db.queryAll(
    `SELECT expo_push_token FROM alert_targets
     WHERE owner_account_id = ? AND expires_at_ms > ?
     UNION ALL
     SELECT value AS expo_push_token FROM json_each(?)
     WHERE NOT EXISTS (SELECT 1 FROM alert_targets WHERE expo_push_token = value)
     LIMIT ?`,
    [ownerAccountId, config.nowMs(), JSON.stringify(bootstrap), EXPO_PUSH_MAX_TARGETS_PER_REQUEST],
    AlertTarget,
  );
  return rows.map((row) => row.expo_push_token);
}

/** Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into clamped milliseconds. */
export function parseRetryAfterMs(rawHeader: string, nowMs: number): Option.Option<number> {
  const trimmed = rawHeader.trim();
  if (trimmed.length === 0) {
    return Option.none();
  }
  if (DECIMAL_SECONDS_PATTERN.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(seconds)) {
      return Option.some(MAX_ALERT_RETRY_DELAY_MS);
    }
    return Option.some(Math.min(seconds * 1_000, MAX_ALERT_RETRY_DELAY_MS));
  }
  const parsedDateMs = Date.parse(trimmed);
  if (Number.isNaN(parsedDateMs)) {
    return Option.none();
  }
  return Option.some(Math.min(Math.max(parsedDateMs - nowMs, 0), MAX_ALERT_RETRY_DELAY_MS));
}

function defaultRetryDelayMs(failedAttempt: number): number {
  const index = Math.min(Math.max(failedAttempt - 1, 0), ALERT_RETRY_BACKOFF_MS.length - 1);
  return Option.getOrElse(Option.fromUndefinedOr(ALERT_RETRY_BACKOFF_MS[index]), () => 1_500);
}

function resolveRetryDelayMs(failedAttempt: number, maybeRetryAfterMs: Option.Option<number>): number {
  return Option.match(maybeRetryAfterMs, {
    onNone: () => defaultRetryDelayMs(failedAttempt),
    onSome: (retryAfterMs) => Math.min(Math.max(retryAfterMs, 0), MAX_ALERT_RETRY_DELAY_MS),
  });
}

function formatExpoNotificationBody(alert: NormalizedOutOfBandAlert): string {
  return Option.match(alert.maybeUrl, {
    onNone: () => alert.body,
    onSome: (url) => (alert.body.includes(url) ? alert.body : `${alert.body}\n${url}`),
  });
}

function* postExpo(
  config: ExpoPushTransportConfig,
  alert: NormalizedOutOfBandAlert,
  rejectedTargets: Set<string>,
): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
  const body = formatExpoNotificationBody(alert);
  const data = {
    kind: "outOfBandAlert",
    alertKey: alert.alertKey,
    severity: alert.severity,
    ...(Option.isSome(alert.maybeUrl) ? { url: alert.maybeUrl.value } : {}),
  };
  const messages = config.tokens.map((to) => ({
    to,
    title: alert.title,
    body,
    data,
    priority: alert.severity === "info" ? "default" : "high",
    ...(alert.severity === "info" ? {} : { sound: "default" }),
    ...(Option.isSome(config.maybeChannelId) ? { channelId: config.maybeChannelId.value } : {}),
  }));

  const request = HttpClientRequest.post(config.expoPushUrl, {
    headers: {
      accept: "application/json",
      ...(Option.isSome(config.maybeAccessToken) ? { authorization: `Bearer ${config.maybeAccessToken.value}` } : {}),
    },
  });
  const outcome = yield* pipe(HttpClientRequest.bodyJson(request, messages), Effect.flatMap(config.client.execute), Effect.result);
  if (Result.isFailure(outcome)) {
    return { kind: "transient_error", message: "Expo Push request failed", maybeRetryAfterMs: Option.none() };
  }

  const response = outcome.success;
  if (response.status < 200 || response.status >= 300) {
    // Provider error bodies can echo credentials. Only persist the HTTP status.
    const message = `Expo Push HTTP ${response.status}`;
    if (response.status === 408 || response.status === 429 || response.status >= 500) {
      const maybeRetryAfterMs = Option.flatMap(Headers.get(response.headers, "retry-after"), (raw) => parseRetryAfterMs(raw, config.nowMs()));
      return { kind: "transient_error", message, maybeRetryAfterMs };
    }
    return { kind: "permanent_error", message };
  }

  const decoded = yield* Effect.result(HttpIncomingMessage.schemaBodyJson(ExpoPushResponseSchema)(response));
  if (Result.isFailure(decoded) || decoded.success.data.length !== messages.length) {
    return { kind: "transient_error", message: "Expo Push returned an unexpected ticket payload", maybeRetryAfterMs: Option.none() };
  }
  const tickets = decoded.success.data;
  if (tickets.some((ticket) => ticket.status === "ok")) {
    return { kind: "delivered" };
  }
  for (const [index, ticket] of tickets.entries()) {
    const maybeCode = Option.flatMap(ticket.details, (details) => details.error);
    if (Option.exists(maybeCode, (code) => PERMANENT_EXPO_TICKET_ERRORS.has(code))) {
      const maybeMessage = Option.fromUndefinedOr(messages[index]);
      if (Option.isSome(maybeMessage)) rejectedTargets.add(maybeMessage.value.to);
    }
  }
  if (messages.every((message) => rejectedTargets.has(message.to))) {
    return { kind: "permanent_error", message: "Expo Push permanently rejected all tickets" };
  }
  return { kind: "transient_error", message: "Expo Push rejected all tickets", maybeRetryAfterMs: Option.none() };
}

export function createExpoPushTransport(config: ExpoPushTransportConfig): OutOfBandAlertTransport {
  const recipients = Array.from(new Set(config.tokens)).slice(0, EXPO_PUSH_MAX_TARGETS_PER_REQUEST);
  return {
    name: "expo-push",
    *send(alert, rejectedTargets): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
      const tokens = recipients.filter((token) => !rejectedTargets.has(token));
      if (alert.ownerAccountId !== config.ownerAccountId || tokens.length === 0 || !tokens.every((token) => EXPO_PUSH_TOKEN_PATTERN.test(token))) {
        return { kind: "permanent_error", message: "No valid Expo push targets for this owner" };
      }
      if (!isAlertUrl(config.expoPushUrl)) {
        return { kind: "permanent_error", message: "Invalid Expo push URL" };
      }
      // Three attempts plus two backoffs must fit inside the claim lease.
      const attempt = Effect.gen(() => postExpo({ ...config, tokens }, alert, rejectedTargets));
      const maybeOutcome = yield* Effect.timeoutOption(attempt, Duration.seconds(10));
      if (Option.isNone(maybeOutcome)) {
        return { kind: "transient_error", message: "Expo Push timed out", maybeRetryAfterMs: Option.none() };
      }
      return maybeOutcome.value;
    },
  };
}

export function createOutOfBandAlertTransportFromEnv(config: AlertTransportConfig): OutOfBandAlertTransport {
  const { env, client, nowMs } = config;
  const expoPushUrl = Option.getOrElse(readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_URL), () => DEFAULT_EXPO_PUSH_URL);
  const maybeAccessToken = readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN);
  const channelId = Option.getOrElse(readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID), () => DEFAULT_EXPO_ALERT_CHANNEL_ID);
  return {
    name: "expo-push",
    *send(alert, rejectedTargets): Effect.fn.Return<OutOfBandAlertTransportOutcome> {
      // Recheck after every backoff. A phone can expire or be revoked while we wait.
      const targets = yield* Effect.result(Effect.gen(() => resolveAlertTargets(config, alert.ownerAccountId)));
      if (Result.isFailure(targets)) {
        return { kind: "permanent_error", message: "Could not load the owner's Expo push targets" };
      }
      const transport = createExpoPushTransport({
        ownerAccountId: alert.ownerAccountId,
        tokens: targets.success,
        client,
        nowMs,
        expoPushUrl,
        maybeAccessToken,
        maybeChannelId: Option.some(channelId),
      });
      return yield* transport.send(alert, rejectedTargets);
    },
  };
}

function claimAlertSlot(input: {
  readonly db: EdgeDb;
  readonly ownerAccountId: string;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly claimId: string;
  readonly nowMs: number;
  readonly windowMs: number;
}): Effect.Effect<boolean, string> {
  return Effect.gen(function* () {
    const claimExpiresAtMs = input.nowMs + ALERT_CLAIM_LEASE_MS;
    const dedupeCutoffMs = input.nowMs - input.windowMs;
    const claimed = yield* input.db.execute(
      `INSERT INTO alert_dedupe (
        owner_account_id,
        alert_key,
        severity,
        last_sent_at_ms,
        delivery_count,
        claim_id,
        claim_expires_at_ms,
        last_error
      ) VALUES (?, ?, ?, 0, 0, ?, ?, NULL)
      ON CONFLICT (owner_account_id, alert_key) DO UPDATE SET
        claim_id = excluded.claim_id,
        claim_expires_at_ms = excluded.claim_expires_at_ms
      WHERE (claim_id IS NULL OR claim_expires_at_ms <= ?)
        AND (
          delivery_count = 0
          OR last_sent_at_ms <= ?
          OR (
            CASE excluded.severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END
            >
            CASE alert_dedupe.severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END
          )
        )`,
      [input.ownerAccountId, input.alertKey, input.severity, input.claimId, claimExpiresAtMs, input.nowMs, dedupeCutoffMs],
    );
    return claimed.changes > 0;
  });
}

function finalizeAlertDelivery(input: {
  readonly db: EdgeDb;
  readonly ownerAccountId: string;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly claimId: string;
  readonly sentAtMs: number;
}): Effect.Effect<void, string> {
  return Effect.gen(function* () {
    const write = yield* input.db.execute(
      `UPDATE alert_dedupe
       SET severity = ?,
           last_sent_at_ms = ?,
           delivery_count = delivery_count + 1,
           claim_id = NULL,
           claim_expires_at_ms = NULL,
           last_error = NULL
       WHERE owner_account_id = ? AND alert_key = ? AND claim_id = ?`,
      [input.severity, input.sentAtMs, input.ownerAccountId, input.alertKey, input.claimId],
    );
    if (write.changes === 0) {
      return yield* Effect.fail("The delivery claim changed before Expo acceptance could be recorded");
    }
  });
}

function releaseAlertClaim(input: {
  readonly db: EdgeDb;
  readonly ownerAccountId: string;
  readonly alertKey: string;
  readonly claimId: string;
  readonly errorMessage: string;
}): Effect.Effect<void, never> {
  return pipe(
    input.db.execute(
      `UPDATE alert_dedupe
       SET claim_id = NULL,
           claim_expires_at_ms = NULL,
           last_error = ?
       WHERE owner_account_id = ? AND alert_key = ? AND claim_id = ?`,
      [input.errorMessage.slice(0, 500), input.ownerAccountId, input.alertKey, input.claimId],
    ),
    Effect.ignore,
  );
}

/**
 * Sends a zero-Convex out-of-band alert with D1-backed atomic deduplication (`alert_dedupe`) by
 * `ownerAccountId` and `alertKey`, severity-escalation bypass (`info` < `warning` < `critical`), bounded transient
 * retries, and automatic claim release on failure so subsequent checks can retry without poisoning
 * the deduplication window (REQ-13).
 */
export function sendOutOfBandAlert(alert: OutOfBandAlertPayload, deps: OutOfBandAlertDependencies): Effect.Effect<OutOfBandAlertResult, string> {
  return Effect.gen(function* () {
    const validated = yield* validateAlertPayload(alert);
    const claimId = deps.nextClaimId();
    const startedAtMs = deps.nowMs();
    const claimed = yield* claimAlertSlot({
      db: deps.db,
      ownerAccountId: validated.normalized.ownerAccountId,
      alertKey: validated.normalized.alertKey,
      severity: validated.normalized.severity,
      claimId,
      nowMs: startedAtMs,
      windowMs: validated.dedupeWindowSeconds * 1_000,
    });

    if (!claimed) {
      return { delivered: false, deduped: true };
    }

    const rejectedTargets = new Set<string>();
    for (let attempt = 1; attempt <= MAX_ALERT_DELIVERY_ATTEMPTS; attempt++) {
      if (deps.nowMs() >= startedAtMs + ALERT_CLAIM_LEASE_MS) {
        return yield* Effect.fail("The delivery claim expired before the next attempt");
      }
      const outcome = yield* deps.transport.send(validated.normalized, rejectedTargets);
      if (outcome.kind === "delivered") {
        yield* finalizeAlertDelivery({
          db: deps.db,
          ownerAccountId: validated.normalized.ownerAccountId,
          alertKey: validated.normalized.alertKey,
          severity: validated.normalized.severity,
          claimId,
          sentAtMs: deps.nowMs(),
        });
        return { delivered: true, deduped: false };
      }

      if (outcome.kind === "permanent_error" || attempt >= MAX_ALERT_DELIVERY_ATTEMPTS) {
        const failureMessage = `Out-of-band alert delivery failed via ${deps.transport.name} after ${attempt} attempt(s): ${outcome.message}`;
        yield* releaseAlertClaim({
          db: deps.db,
          ownerAccountId: validated.normalized.ownerAccountId,
          alertKey: validated.normalized.alertKey,
          claimId,
          errorMessage: failureMessage,
        });
        return yield* Effect.fail(failureMessage);
      }

      const delayMs = resolveRetryDelayMs(attempt, outcome.maybeRetryAfterMs);
      yield* deps.sleep(delayMs);
    }

    return yield* Effect.fail(`Out-of-band alert delivery exhausted retries via ${deps.transport.name}`);
  });
}

/** The Worker uses D1 for both target lookup and claims. Only Expo receives an HTTP request. */
export function sendOutOfBandAlertFromEnv(alert: OutOfBandAlertPayload, env: OutOfBandAlertWorkerEnv): Effect.Effect<OutOfBandAlertResult, string> {
  return pipe(
    Effect.gen(function* () {
      const db = wrapD1Database(env.DB);
      const client = yield* HttpClient.HttpClient;
      const transport = createOutOfBandAlertTransportFromEnv({ db, env, client, nowMs: Date.now });
      return yield* sendOutOfBandAlert(alert, {
        db,
        transport,
        nowMs: Date.now,
        sleep: (delayMs) => Effect.sleep(Duration.millis(delayMs)),
        nextClaimId: () => crypto.randomUUID(),
      });
    }),
    Effect.provide(FetchHttpClient.layer),
    Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }),
  );
}
