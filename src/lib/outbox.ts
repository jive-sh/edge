import { Effect, Option, Schema, pipe } from "effect";
import type { EdgeFetch } from "./common";
import type { EdgeDb } from "./d1";

/** Exponential backoff delays in milliseconds: 30s, 2m, 10m, 30m, 2h. */
export const OUTBOX_BACKOFF_DELAYS_MS = [30_000, 120_000, 600_000, 1_800_000, 7_200_000] as const;

/** Maximum delivery attempts before a webhook delivery is marked `dead_letter`. */
export const MAX_OUTBOX_ATTEMPTS = 5;

/** Bounded batch size processed per scheduled cron tick. */
export const OUTBOX_DRAIN_BATCH_LIMIT = 50;

/** Default immutable org domain suffix used for forwarding deliveries. */
export const DEFAULT_ORG_DOMAIN_SUFFIX = "org.jive.sh";

const HOP_BY_HOP_AND_INTERNAL_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "x-jive-connection-id",
  "x-jive-delivery-id",
  "x-jive-edge-verified",
]);

/** Schema for a `webhook_outbox` row returned from D1. */
export const OutboxRowSchema = Schema.Struct({
  id: Schema.String,
  delivery_id: Schema.String,
  connector: Schema.String,
  routing_key: Schema.String,
  org_uuid: Schema.String,
  connector_mount: Schema.String,
  connection_id: Schema.String,
  headers_json: Schema.String,
  raw_body: Schema.String,
  status: Schema.Literals(["pending", "delivered", "dead_letter"]),
  attempts: Schema.Int,
  next_attempt_at: Schema.Int,
  last_error: Schema.OptionFromNullOr(Schema.String),
  created_at: Schema.Int,
  delivered_at: Schema.OptionFromNullOr(Schema.Int),
});
export type OutboxRow = typeof OutboxRowSchema.Type;

const SerializedHeadersSchema = Schema.fromJsonString(Schema.Array(Schema.Tuple([Schema.String, Schema.String])));

/** Input required to durably enqueue a verified webhook delivery into `webhook_outbox`. */
export interface EnqueueOutboxInput {
  readonly id: string;
  readonly deliveryId: string;
  readonly connector: string;
  readonly routingKey: string;
  readonly orgUuid: string;
  readonly connectorMount: string;
  readonly connectionId: string;
  readonly headers: Headers;
  readonly rawBody: string;
  readonly nowMs: number;
}

/** Result of attempting to enqueue a webhook delivery (deduplicated on `(connector, delivery_id)`). */
export type EnqueueOutboxResult =
  { readonly enqueued: true; readonly duplicate: false; readonly row: OutboxRow } | { readonly enqueued: false; readonly duplicate: true };

/** Outcome of a single delivery attempt for an outbox row. */
export interface OutboxDeliveryOutcome {
  readonly id: string;
  readonly status: "delivered" | "pending" | "dead_letter";
  readonly attempts: number;
  readonly maybeNextAttemptAt: Option.Option<number>;
  readonly maybeError: Option.Option<string>;
}

/** Summary of a bounded scheduled drain run over due `webhook_outbox` rows. */
export interface OutboxDrainSummary {
  readonly scanned: number;
  readonly delivered: number;
  readonly rescheduled: number;
  readonly deadLettered: number;
}

/** Serializes incoming HTTP headers as ordered `[name, value]` pairs for durable D1 storage. */
export function serializeHeaders(headers: Headers): string {
  const entries: Array<readonly [string, string]> = [];
  headers.forEach((value, key) => {
    entries.push([key, value]);
  });
  return JSON.stringify(entries);
}

/** Builds the immutable target webhook URL for an org's mounted connector. */
export function buildOrgWebhookTargetUrl(orgUuid: string, connectorMount: string, orgDomainSuffix: string = DEFAULT_ORG_DOMAIN_SUFFIX): string {
  return `https://${orgUuid}.${orgDomainSuffix}/connectors/${encodeURIComponent(connectorMount)}/webhook`;
}

/** Computes the backoff delay in milliseconds after `failedAttempts` (1-indexed). */
export function backoffDelayMsForAttempt(failedAttempts: number): number {
  const index = Math.min(Math.max(failedAttempts - 1, 0), OUTBOX_BACKOFF_DELAYS_MS.length - 1);
  return Option.getOrElse(Option.fromUndefinedOr(OUTBOX_BACKOFF_DELAYS_MS[index]), () => 7_200_000);
}

/** Durably inserts a webhook delivery into `webhook_outbox`, deduplicating on `(connector, delivery_id)`. */
export function enqueueOutboxDelivery(db: EdgeDb, input: EnqueueOutboxInput): Effect.Effect<EnqueueOutboxResult, string> {
  return Effect.gen(function* () {
    const headersJson = serializeHeaders(input.headers);
    const result = yield* db.execute(
      `INSERT OR IGNORE INTO webhook_outbox (
        id,
        delivery_id,
        connector,
        routing_key,
        org_uuid,
        connector_mount,
        connection_id,
        headers_json,
        raw_body,
        status,
        attempts,
        next_attempt_at,
        last_error,
        created_at,
        delivered_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, ?, NULL)`,
      [
        input.id,
        input.deliveryId,
        input.connector,
        input.routingKey,
        input.orgUuid,
        input.connectorMount,
        input.connectionId,
        headersJson,
        input.rawBody,
        input.nowMs,
        input.nowMs,
      ],
    );

    if (result.changes === 0) {
      return { enqueued: false, duplicate: true };
    }

    const row: OutboxRow = {
      id: input.id,
      delivery_id: input.deliveryId,
      connector: input.connector,
      routing_key: input.routingKey,
      org_uuid: input.orgUuid,
      connector_mount: input.connectorMount,
      connection_id: input.connectionId,
      headers_json: headersJson,
      raw_body: input.rawBody,
      status: "pending",
      attempts: 0,
      next_attempt_at: input.nowMs,
      last_error: Option.none(),
      created_at: input.nowMs,
      delivered_at: Option.none(),
    };

    return { enqueued: true, duplicate: false, row };
  });
}

function buildForwardHeaders(row: OutboxRow): Headers {
  const headers = new Headers();
  const maybeEntries = Schema.decodeUnknownOption(SerializedHeadersSchema)(row.headers_json);
  if (Option.isSome(maybeEntries)) {
    for (const [name, value] of maybeEntries.value) {
      if (!HOP_BY_HOP_AND_INTERNAL_HEADERS.has(name.toLowerCase())) {
        headers.append(name, value);
      }
    }
  }
  headers.set("X-Jive-Connection-Id", row.connection_id);
  headers.set("X-Jive-Delivery-Id", row.delivery_id);
  headers.set("X-Jive-Edge-Verified", "true");
  return headers;
}

/** Attempts a single HTTP delivery of a `webhook_outbox` row and updates its status/retry metadata in D1. */
export function deliverOutboxRow(input: {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly row: OutboxRow;
  readonly nowMs: number;
  readonly orgDomainSuffix: string;
}): Effect.Effect<OutboxDeliveryOutcome, string> {
  return Effect.gen(function* () {
    const targetUrl = buildOrgWebhookTargetUrl(input.row.org_uuid, input.row.connector_mount, input.orgDomainSuffix);
    const headers = buildForwardHeaders(input.row);
    const nextAttempts = input.row.attempts + 1;

    const maybeDeliveryError = yield* pipe(
      Effect.tryPromise({
        try: async () => {
          const response = await input.fetchFn(targetUrl, {
            method: "POST",
            headers,
            body: input.row.raw_body,
          });
          if (response.ok) {
            return Option.none<string>();
          }
          const snippet = (await response.text().catch(() => "")).slice(0, 500);
          const detail = snippet.length > 0 ? `: ${snippet}` : "";
          return Option.some(`HTTP ${response.status}${detail}`);
        },
        catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
      }),
      Effect.catch((networkError) => Effect.succeed(Option.some(`Network error: ${networkError}`))),
    );

    if (Option.isNone(maybeDeliveryError)) {
      yield* input.db.execute("UPDATE webhook_outbox SET status = 'delivered', attempts = ?, delivered_at = ?, last_error = NULL WHERE id = ?", [
        nextAttempts,
        input.nowMs,
        input.row.id,
      ]);
      return {
        id: input.row.id,
        status: "delivered",
        attempts: nextAttempts,
        maybeNextAttemptAt: Option.none(),
        maybeError: Option.none(),
      };
    }

    const errorMessage = maybeDeliveryError.value;
    if (nextAttempts >= MAX_OUTBOX_ATTEMPTS) {
      yield* input.db.execute("UPDATE webhook_outbox SET status = 'dead_letter', attempts = ?, last_error = ? WHERE id = ?", [
        nextAttempts,
        errorMessage,
        input.row.id,
      ]);
      return {
        id: input.row.id,
        status: "dead_letter",
        attempts: nextAttempts,
        maybeNextAttemptAt: Option.none(),
        maybeError: Option.some(errorMessage),
      };
    }

    const nextAttemptAt = input.nowMs + backoffDelayMsForAttempt(nextAttempts);
    yield* input.db.execute("UPDATE webhook_outbox SET status = 'pending', attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?", [
      nextAttempts,
      nextAttemptAt,
      errorMessage,
      input.row.id,
    ]);
    return {
      id: input.row.id,
      status: "pending",
      attempts: nextAttempts,
      maybeNextAttemptAt: Option.some(nextAttemptAt),
      maybeError: Option.some(errorMessage),
    };
  });
}

/** Drains up to `limit` (default 50) due `pending` rows from `webhook_outbox`. */
export function drainDueOutbox(input: {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly nowMs: number;
  readonly orgDomainSuffix: string;
  readonly limit: number;
}): Effect.Effect<OutboxDrainSummary, string> {
  return Effect.gen(function* () {
    const boundedLimit = Math.min(Math.max(input.limit, 1), OUTBOX_DRAIN_BATCH_LIMIT);
    const rows = yield* input.db.queryAll(
      `SELECT
        id,
        delivery_id,
        connector,
        routing_key,
        org_uuid,
        connector_mount,
        connection_id,
        headers_json,
        raw_body,
        status,
        attempts,
        next_attempt_at,
        last_error,
        created_at,
        delivered_at
      FROM webhook_outbox
      WHERE status = 'pending' AND next_attempt_at <= ?
      ORDER BY next_attempt_at ASC
      LIMIT ?`,
      [input.nowMs, boundedLimit],
      OutboxRowSchema,
    );

    let delivered = 0;
    let rescheduled = 0;
    let deadLettered = 0;

    for (const row of rows) {
      const outcome = yield* deliverOutboxRow({
        db: input.db,
        fetchFn: input.fetchFn,
        row,
        nowMs: input.nowMs,
        orgDomainSuffix: input.orgDomainSuffix,
      });
      if (outcome.status === "delivered") {
        delivered++;
      } else if (outcome.status === "dead_letter") {
        deadLettered++;
      } else {
        rescheduled++;
      }
    }

    return {
      scanned: rows.length,
      delivered,
      rescheduled,
      deadLettered,
    };
  });
}
