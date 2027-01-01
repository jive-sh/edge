import type { D1Database } from "@cloudflare/workers-types";
import { Duration, Effect, Option, Schema, pipe } from "effect";
import { type EdgeFetch, isSafeHttpsUrl, readNonEmptyEnvString } from "./common";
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

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

const PERMANENT_EXPO_TICKET_ERRORS = new Set([
  "DeviceNotRegistered",
  "InvalidCredentials",
  "InvalidProviderToken",
  "MessageTooBig",
  "MismatchSenderId",
]);

/** Supported severity tiers ordered from lowest (`info`) to highest (`critical`). */
export const OutOfBandAlertSeveritySchema = Schema.Literals(["info", "warning", "critical"]);
export type OutOfBandAlertSeverity = typeof OutOfBandAlertSeveritySchema.Type;

/** Schema for an `out_of_band_alerts` deduplication row stored in D1. */
export const OutOfBandAlertRowSchema = Schema.Struct({
  alert_key: Schema.String,
  severity: OutOfBandAlertSeveritySchema,
  last_sent_at_ms: Schema.Int,
  delivery_count: Schema.Int,
  claim_id: Schema.OptionFromNullOr(Schema.String),
  claim_expires_at_ms: Schema.OptionFromNullOr(Schema.Int),
  last_error: Schema.OptionFromNullOr(Schema.String),
});
export type OutOfBandAlertRow = typeof OutOfBandAlertRowSchema.Type;

const ExpoPushTicketSchema = Schema.Struct({
  status: Schema.String,
  message: Schema.OptionFromOptionalKey(Schema.String),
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
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly title: string;
  readonly body: string;
  readonly maybeUrl: Option.Option<string>;
  readonly maybeDedupeWindowSeconds: Option.Option<number>;
}

/** Validated, normalized alert message passed to an `OutOfBandAlertTransport`. */
export interface NormalizedOutOfBandAlert {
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

/** Structured transport delivery result classifying transient (retryable) vs permanent errors. */
export type OutOfBandAlertTransportOutcome =
  | { readonly kind: "delivered" }
  | {
      readonly kind: "transient_error";
      readonly message: string;
      readonly maybeRetryAfterMs: Option.Option<number>;
    }
  | { readonly kind: "permanent_error"; readonly message: string };

/** Pluggable off-Convex alert delivery transport (Expo Push API, ntfy, Pushover, or test double). */
export interface OutOfBandAlertTransport {
  readonly name: string;
  readonly send: (alert: NormalizedOutOfBandAlert) => Effect.Effect<OutOfBandAlertTransportOutcome, never>;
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
  readonly tokens: ReadonlyArray<string>;
  readonly fetchFn: EdgeFetch;
  readonly nowMs: () => number;
  readonly expoPushUrl: string;
  readonly maybeAccessToken: Option.Option<string>;
  readonly maybeChannelId: Option.Option<string>;
}

/** Environment bindings required to construct the off-Convex Expo Push alert transport. */
export interface OutOfBandAlertTransportEnv {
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

function validateAlertPayload(alert: OutOfBandAlertPayload): Effect.Effect<ValidatedAlertRequest, string> {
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

  const maybeUrl = Option.map(alert.maybeUrl, (raw) => raw.trim());
  if (Option.isSome(maybeUrl) && !isSafeHttpsUrl(maybeUrl.value)) {
    return Effect.fail("Invalid alert url: must be a valid https:// URL without embedded credentials or whitespace");
  }

  const dedupeWindowSeconds = Option.getOrElse(alert.maybeDedupeWindowSeconds, () => DEFAULT_DEDUPE_WINDOW_SECONDS);
  if (!Number.isInteger(dedupeWindowSeconds) || dedupeWindowSeconds < 0 || dedupeWindowSeconds > MAX_DEDUPE_WINDOW_SECONDS) {
    return Effect.fail(`Invalid dedupeWindowSeconds: must be an integer between 0 and ${MAX_DEDUPE_WINDOW_SECONDS}`);
  }

  return Effect.succeed({
    normalized: {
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

/**
 * Builds an `OutOfBandAlertTransport` that pushes directly to Expo's Push API (`exp.host`)
 * using off-Convex push tokens, requiring zero Convex connectivity.
 */
export function createExpoPushTransport(config: ExpoPushTransportConfig): OutOfBandAlertTransport {
  const targets = config.tokens.slice(0, EXPO_PUSH_MAX_TARGETS_PER_REQUEST);

  return {
    name: "expo-push",
    send: (alert: NormalizedOutOfBandAlert): Effect.Effect<OutOfBandAlertTransportOutcome, never> =>
      Effect.gen(function* () {
        if (targets.length === 0) {
          return {
            kind: "permanent_error" as const,
            message: "No Expo push tokens configured (set OUT_OF_BAND_ALERT_EXPO_TOKENS)",
          };
        }
        if (!isSafeHttpsUrl(config.expoPushUrl)) {
          return {
            kind: "permanent_error" as const,
            message: "Invalid Expo push URL: must be a valid https:// URL",
          };
        }

        const body = formatExpoNotificationBody(alert);
        const data = Option.match(alert.maybeUrl, {
          onNone: () => ({
            kind: "outOfBandAlert" as const,
            alertKey: alert.alertKey,
            severity: alert.severity,
          }),
          onSome: (url) => ({
            kind: "outOfBandAlert" as const,
            alertKey: alert.alertKey,
            severity: alert.severity,
            url,
          }),
        });
        const priority = alert.severity === "info" ? "default" : "high";
        const messages = targets.map((to) => ({
          to,
          title: alert.title,
          body,
          data,
          priority,
          ...(alert.severity === "info" ? {} : { sound: "default" }),
          ...(Option.isSome(config.maybeChannelId) ? { channelId: config.maybeChannelId.value } : {}),
        }));

        const headers = new Headers({
          accept: "application/json",
          "content-type": "application/json; charset=utf-8",
        });
        if (Option.isSome(config.maybeAccessToken)) {
          headers.set("authorization", `Bearer ${config.maybeAccessToken.value}`);
        }

        const fetchOutcome = yield* pipe(
          Effect.tryPromise({
            try: () =>
              config.fetchFn(config.expoPushUrl, {
                method: "POST",
                headers,
                body: JSON.stringify(messages),
              }),
            catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
          }),
          Effect.map((response) => ({ ok: true as const, response })),
          Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
        );

        if (!fetchOutcome.ok) {
          return {
            kind: "transient_error" as const,
            message: `Expo Push network error: ${fetchOutcome.error}`,
            maybeRetryAfterMs: Option.none(),
          };
        }

        const response = fetchOutcome.response;
        if (!response.ok) {
          const snippet = yield* pipe(
            Effect.tryPromise({
              try: () => response.text(),
              catch: () => "",
            }),
            Effect.catch(() => Effect.succeed("")),
            Effect.map((text) => text.trim().slice(0, 300)),
          );
          const detail = snippet.length > 0 ? `: ${snippet}` : "";
          const isTransient = response.status === 408 || response.status === 429 || response.status >= 500;
          if (isTransient) {
            const maybeRetryAfterMs = Option.flatMap(Option.fromNullOr(response.headers.get("retry-after")), (raw) =>
              parseRetryAfterMs(raw, config.nowMs()),
            );
            return {
              kind: "transient_error" as const,
              message: `Expo Push HTTP ${response.status}${detail}`,
              maybeRetryAfterMs,
            };
          }
          return {
            kind: "permanent_error" as const,
            message: `Expo Push HTTP ${response.status}${detail}`,
          };
        }

        const jsonOutcome = yield* pipe(
          Effect.tryPromise({
            try: (): Promise<unknown> => response.json(),
            catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
          }),
          Effect.map((payload) => ({ ok: true as const, payload })),
          Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
        );
        if (!jsonOutcome.ok) {
          return {
            kind: "transient_error" as const,
            message: `Expo Push returned invalid JSON: ${jsonOutcome.error}`,
            maybeRetryAfterMs: Option.none(),
          };
        }

        const maybeDecoded = Schema.decodeUnknownOption(ExpoPushResponseSchema)(jsonOutcome.payload);
        if (Option.isNone(maybeDecoded) || maybeDecoded.value.data.length === 0) {
          return {
            kind: "transient_error" as const,
            message: "Expo Push returned an unexpected ticket payload",
            maybeRetryAfterMs: Option.none(),
          };
        }

        const tickets = maybeDecoded.value.data;
        if (tickets.some((ticket) => ticket.status === "ok")) {
          return { kind: "delivered" as const };
        }

        const errorCodes: Array<string> = [];
        let hasTransientTicketError = false;
        for (const ticket of tickets) {
          const maybeCode = Option.flatMap(ticket.details, (details) => details.error);
          if (Option.isSome(maybeCode)) {
            errorCodes.push(maybeCode.value);
            if (!PERMANENT_EXPO_TICKET_ERRORS.has(maybeCode.value)) {
              hasTransientTicketError = true;
            }
          } else {
            hasTransientTicketError = true;
          }
        }

        const summary = errorCodes.length > 0 ? errorCodes.join(", ") : "unknown ticket error";
        if (hasTransientTicketError) {
          return {
            kind: "transient_error" as const,
            message: `Expo Push rejected all tickets (${summary})`,
            maybeRetryAfterMs: Option.none(),
          };
        }

        return {
          kind: "permanent_error" as const,
          message: `Expo Push permanently rejected all tickets (${summary})`,
        };
      }),
  };
}

/**
 * Resolves the default Expo Push `OutOfBandAlertTransport` from Cloudflare Worker bindings.
 * Requires zero Convex connectivity: push tokens come directly from `OUT_OF_BAND_ALERT_EXPO_TOKENS`.
 */
export function createOutOfBandAlertTransportFromEnv(
  env: OutOfBandAlertTransportEnv,
  fetchFn: EdgeFetch = (input, init) => fetch(input, init),
  nowMs: () => number = () => Date.now(),
): Effect.Effect<OutOfBandAlertTransport, string> {
  return Effect.gen(function* () {
    const maybeRawTokens = readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_TOKENS);
    if (Option.isNone(maybeRawTokens)) {
      return yield* Effect.fail("Out-of-band alert sender is not configured (missing OUT_OF_BAND_ALERT_EXPO_TOKENS)");
    }
    const tokens = yield* parseExpoPushTokens(maybeRawTokens.value);
    const expoPushUrl = Option.getOrElse(readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_URL), () => DEFAULT_EXPO_PUSH_URL);
    if (!isSafeHttpsUrl(expoPushUrl)) {
      return yield* Effect.fail("Invalid OUT_OF_BAND_ALERT_EXPO_URL: must be a valid https:// URL");
    }
    const maybeAccessToken = readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN);
    const maybeChannelId = Option.some(
      Option.getOrElse(readNonEmptyEnvString(env.OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID), () => DEFAULT_EXPO_ALERT_CHANNEL_ID),
    );
    return createExpoPushTransport({
      tokens,
      fetchFn,
      nowMs,
      expoPushUrl,
      maybeAccessToken,
      maybeChannelId,
    });
  });
}

function claimAlertSlot(input: {
  readonly db: EdgeDb;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly claimId: string;
  readonly nowMs: number;
  readonly windowMs: number;
}): Effect.Effect<boolean, string> {
  return Effect.gen(function* () {
    const claimExpiresAtMs = input.nowMs + ALERT_CLAIM_LEASE_MS;
    const inserted = yield* input.db.execute(
      `INSERT OR IGNORE INTO out_of_band_alerts (
        alert_key,
        severity,
        last_sent_at_ms,
        delivery_count,
        claim_id,
        claim_expires_at_ms,
        last_error
      ) VALUES (?, ?, 0, 0, ?, ?, NULL)`,
      [input.alertKey, input.severity, input.claimId, claimExpiresAtMs],
    );
    if (inserted.changes > 0) {
      return true;
    }

    const dedupeCutoffMs = input.nowMs - input.windowMs;
    const updated = yield* input.db.execute(
      `UPDATE out_of_band_alerts
       SET claim_id = ?, claim_expires_at_ms = ?
       WHERE alert_key = ?
         AND (claim_id IS NULL OR claim_expires_at_ms <= ?)
         AND (
           delivery_count = 0
           OR last_sent_at_ms <= ?
           OR (
             CASE ? WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END
             >
             CASE severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END
           )
         )`,
      [input.claimId, claimExpiresAtMs, input.alertKey, input.nowMs, dedupeCutoffMs, input.severity],
    );
    return updated.changes > 0;
  });
}

function finalizeAlertDelivery(input: {
  readonly db: EdgeDb;
  readonly alertKey: string;
  readonly severity: OutOfBandAlertSeverity;
  readonly claimId: string;
  readonly sentAtMs: number;
}): Effect.Effect<void, string> {
  return Effect.asVoid(
    input.db.execute(
      `UPDATE out_of_band_alerts
       SET severity = ?,
           last_sent_at_ms = ?,
           delivery_count = delivery_count + 1,
           claim_id = NULL,
           claim_expires_at_ms = NULL,
           last_error = NULL
       WHERE alert_key = ? AND claim_id = ?`,
      [input.severity, input.sentAtMs, input.alertKey, input.claimId],
    ),
  );
}

function releaseAlertClaim(input: {
  readonly db: EdgeDb;
  readonly alertKey: string;
  readonly claimId: string;
  readonly errorMessage: string;
}): Effect.Effect<void, never> {
  return input.db
    .execute(
      `UPDATE out_of_band_alerts
       SET claim_id = NULL,
           claim_expires_at_ms = NULL,
           last_error = ?
       WHERE alert_key = ? AND claim_id = ?`,
      [input.errorMessage.slice(0, 500), input.alertKey, input.claimId],
    )
    .pipe(Effect.ignore);
}

/**
 * Sends a zero-Convex out-of-band alert with D1-backed atomic deduplication by `alertKey`,
 * severity-escalation bypass (`info` < `warning` < `critical`), bounded transient retries,
 * and automatic claim release on failure so subsequent checks can retry without poisoning
 * the deduplication window (REQ-13).
 */
export function sendOutOfBandAlert(alert: OutOfBandAlertPayload, deps: OutOfBandAlertDependencies): Effect.Effect<OutOfBandAlertResult, string> {
  return Effect.gen(function* () {
    const validated = yield* validateAlertPayload(alert);
    const claimId = deps.nextClaimId();
    const claimed = yield* claimAlertSlot({
      db: deps.db,
      alertKey: validated.normalized.alertKey,
      severity: validated.normalized.severity,
      claimId,
      nowMs: deps.nowMs(),
      windowMs: validated.dedupeWindowSeconds * 1_000,
    });

    if (!claimed) {
      return { delivered: false, deduped: true };
    }

    for (let attempt = 1; attempt <= MAX_ALERT_DELIVERY_ATTEMPTS; attempt++) {
      const outcome = yield* deps.transport.send(validated.normalized);
      if (outcome.kind === "delivered") {
        yield* finalizeAlertDelivery({
          db: deps.db,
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

/**
 * Convenience wrapper for Cloudflare Worker handlers/crons that builds `EdgeDb` and the
 * off-Convex Expo Push transport directly from `OutOfBandAlertWorkerEnv`.
 */
export function sendOutOfBandAlertFromEnv(
  alert: OutOfBandAlertPayload,
  env: OutOfBandAlertWorkerEnv,
  fetchFn: EdgeFetch = (input, init) => fetch(input, init),
): Effect.Effect<OutOfBandAlertResult, string> {
  return Effect.gen(function* () {
    const nowMs = () => Date.now();
    const transport = yield* createOutOfBandAlertTransportFromEnv(env, fetchFn, nowMs);
    return yield* sendOutOfBandAlert(alert, {
      db: wrapD1Database(env.DB),
      transport,
      nowMs,
      sleep: (delayMs) => Effect.sleep(Duration.millis(delayMs)),
      nextClaimId: () => crypto.randomUUID(),
    });
  });
}
