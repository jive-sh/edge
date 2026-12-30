import { Effect, Option, Result, Schema, pipe } from "effect";
import { type EdgeFetch, constantTimeEqual, extractBearerToken, isValidConnectorSlug, isValidOrgUuid, jsonResponse, sha256Hex } from "./common";
import type { EdgeDb } from "./d1";
import {
  type TlsClientAuthInfo,
  WebhookIngressDescriptorSchema,
  checkBodySize,
  evaluateHandshake,
  extractKeyValue,
  resolveMaxBodyBytes,
  verifyEdgeIngress,
} from "./ingress-rules";
import { deliverOutboxRow, enqueueOutboxDelivery } from "./outbox";

const ConnectorRuleRowSchema = Schema.Struct({
  connector: Schema.String,
  descriptor_json: Schema.String,
});

const WebhookRouteRowSchema = Schema.Struct({
  connector: Schema.String,
  routing_key: Schema.String,
  org_uuid: Schema.String,
  connector_mount: Schema.String,
  connection_id: Schema.String,
});

const SafeConnectorMountSchema = Schema.NonEmptyString.check(Schema.isPattern(/^[a-zA-Z0-9._-]+$/));

const OrgUuidSchema = Schema.NonEmptyString.check(
  Schema.makeFilter((value: string) => (isValidOrgUuid(value) ? true : `"${value}" must be a lowercase RFC-4122 org_uuid`)),
);

const ConnectorSlugSchema = Schema.NonEmptyString.check(
  Schema.makeFilter((value: string) => (isValidConnectorSlug(value) ? true : `"${value}" must be a valid connector slug`)),
);

/** Request payload for `PUT /routes` route registration (strictly immutable `orgUuid`, never a `.convex.site` URL). */
export const UpsertWebhookRouteBodySchema = Schema.Struct({
  connector: ConnectorSlugSchema,
  routingKey: Schema.NonEmptyString,
  orgUuid: OrgUuidSchema,
  connectorMount: SafeConnectorMountSchema,
  connectionId: Schema.NonEmptyString,
});

/** Configuration and dependencies for `handleWebhookIngressRequest`. */
export interface WebhookIngressConfig {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly maybeRoutesToken: Option.Option<string>;
  readonly orgDomainSuffix: string;
  readonly nowMs: number;
  readonly maybeClientIp: Option.Option<string>;
  readonly maybeTlsClientAuth: Option.Option<TlsClientAuthInfo>;
  readonly waitUntil: (promise: Promise<unknown>) => void;
}

function authorizeRoutesRequest(request: Request, maybeExpectedToken: Option.Option<string>): Option.Option<Response> {
  if (Option.isNone(maybeExpectedToken)) {
    return Option.some(jsonResponse({ error: "Routes API token is not configured" }, 503));
  }
  const maybeProvided = extractBearerToken(request.headers);
  if (Option.isNone(maybeProvided) || !constantTimeEqual(maybeProvided.value, maybeExpectedToken.value)) {
    return Option.some(jsonResponse({ error: "Unauthorized" }, 401));
  }
  return Option.none();
}

function handleUpsertRoute(request: Request, config: WebhookIngressConfig): Effect.Effect<Response, never> {
  return Effect.gen(function* () {
    const maybeAuthError = authorizeRoutesRequest(request, config.maybeRoutesToken);
    if (Option.isSome(maybeAuthError)) {
      return maybeAuthError.value;
    }

    const bodyOutcome = yield* pipe(
      Effect.tryPromise({
        try: (): Promise<unknown> => request.json(),
        catch: () => "Request body must be valid JSON",
      }),
      Effect.map((value) => ({ ok: true as const, value })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!bodyOutcome.ok) {
      return jsonResponse({ error: bodyOutcome.error }, 400);
    }

    const decoded = Schema.decodeUnknownResult(UpsertWebhookRouteBodySchema)(bodyOutcome.value);
    if (Result.isFailure(decoded)) {
      return jsonResponse({ error: "Invalid route payload", detail: decoded.failure.message }, 400);
    }
    const route = decoded.success;

    const maybeWriteError = yield* pipe(
      config.db.execute(
        `INSERT INTO webhook_routes (connector, routing_key, org_uuid, connector_mount, connection_id, registered_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (connector, routing_key) DO UPDATE SET
           org_uuid = excluded.org_uuid,
           connector_mount = excluded.connector_mount,
           connection_id = excluded.connection_id,
           registered_at = excluded.registered_at`,
        [route.connector, route.routingKey, route.orgUuid, route.connectorMount, route.connectionId, config.nowMs],
      ),
      Effect.map(() => Option.none<string>()),
      Effect.catch((error) => Effect.succeed(Option.some(error))),
    );
    if (Option.isSome(maybeWriteError)) {
      return jsonResponse({ error: "Failed to persist webhook route", detail: maybeWriteError.value }, 500);
    }

    return jsonResponse(
      {
        ok: true,
        connector: route.connector,
        routingKey: route.routingKey,
        orgUuid: route.orgUuid,
        connectorMount: route.connectorMount,
        connectionId: route.connectionId,
      },
      200,
    );
  });
}

function handleDeleteRoute(request: Request, connector: string, routingKey: string, config: WebhookIngressConfig): Effect.Effect<Response, never> {
  return Effect.gen(function* () {
    const maybeAuthError = authorizeRoutesRequest(request, config.maybeRoutesToken);
    if (Option.isSome(maybeAuthError)) {
      return maybeAuthError.value;
    }

    if (!isValidConnectorSlug(connector) || routingKey.length === 0) {
      return jsonResponse({ error: "Invalid connector or routingKey" }, 400);
    }

    const deleteOutcome = yield* pipe(
      config.db.execute("DELETE FROM webhook_routes WHERE connector = ? AND routing_key = ?", [connector, routingKey]),
      Effect.map((result) => ({ ok: true as const, deleted: result.changes > 0 })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!deleteOutcome.ok) {
      return jsonResponse({ error: "Failed to delete webhook route", detail: deleteOutcome.error }, 500);
    }

    return jsonResponse({ ok: true, deleted: deleteOutcome.deleted }, 200);
  });
}

function tryParseJsonBody(rawText: string): Option.Option<unknown> {
  if (rawText.trim().length === 0) {
    return Option.none();
  }
  return Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(rawText);
}

function handleConnectorWebhook(request: Request, connector: string, config: WebhookIngressConfig): Effect.Effect<Response, never> {
  return Effect.gen(function* () {
    if (!isValidConnectorSlug(connector)) {
      return jsonResponse({ error: "Unknown connector" }, 404);
    }

    const ruleOutcome = yield* pipe(
      config.db.queryFirst("SELECT connector, descriptor_json FROM connector_ingress_rules WHERE connector = ?", [connector], ConnectorRuleRowSchema),
      Effect.map((maybeRule) => ({ ok: true as const, maybeRule })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!ruleOutcome.ok) {
      return jsonResponse({ error: "Failed to load connector ingress rule" }, 500);
    }
    if (Option.isNone(ruleOutcome.maybeRule)) {
      return jsonResponse({ error: "Unknown connector" }, 404);
    }

    const maybeDescriptor = Schema.decodeUnknownOption(Schema.fromJsonString(WebhookIngressDescriptorSchema))(ruleOutcome.maybeRule.value.descriptor_json);
    if (Option.isNone(maybeDescriptor)) {
      return jsonResponse({ error: "Connector ingress rule is invalid" }, 500);
    }
    const descriptor = maybeDescriptor.value;
    const maxBodyBytes = resolveMaxBodyBytes(descriptor);

    // Reject oversized Content-Length before reading body bytes.
    const maybeContentLength = Option.fromNullOr(request.headers.get("content-length"));
    if (Option.isSome(maybeContentLength) && /^[0-9]+$/.test(maybeContentLength.value.trim())) {
      const declaredLength = Number.parseInt(maybeContentLength.value.trim(), 10);
      if (declaredLength > maxBodyBytes) {
        return jsonResponse({ error: "Payload too large", maxBodyBytes }, 413);
      }
    }

    const bodyOutcome = yield* pipe(
      Effect.tryPromise({
        try: async () => new Uint8Array(await request.arrayBuffer()),
        catch: () => "Unable to read request body",
      }),
      Effect.map((bytes) => ({ ok: true as const, bytes })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!bodyOutcome.ok) {
      return jsonResponse({ error: bodyOutcome.error }, 400);
    }
    const rawBytes = bodyOutcome.bytes;
    if (!checkBodySize(rawBytes, maxBodyBytes)) {
      return jsonResponse({ error: "Payload too large", maxBodyBytes }, 413);
    }

    const maybeClientIp = Option.orElse(config.maybeClientIp, () =>
      Option.flatMap(Option.fromNullOr(request.headers.get("cf-connecting-ip")), (ip) => {
        const trimmed = ip.trim();
        return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
      }),
    );

    const verifyOutcome = yield* pipe(
      verifyEdgeIngress({
        db: config.db,
        descriptor,
        headers: request.headers,
        rawBody: rawBytes,
        maybeClientIp,
        maybeTlsClientAuth: config.maybeTlsClientAuth,
        nowMs: config.nowMs,
      }),
      Effect.map((verified) => ({ ok: true as const, verified })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!verifyOutcome.ok) {
      return jsonResponse({ error: "Edge verification error" }, 500);
    }
    if (!verifyOutcome.verified) {
      return jsonResponse({ error: "Forbidden" }, 403);
    }

    const rawBodyText = new TextDecoder().decode(rawBytes);
    const maybeParsedBody = tryParseJsonBody(rawBodyText);

    const maybeHandshakeResponse = evaluateHandshake(descriptor, request.headers, maybeParsedBody);
    if (Option.isSome(maybeHandshakeResponse)) {
      return maybeHandshakeResponse.value;
    }

    const maybeRoutingKey = extractKeyValue(descriptor.routingKey, request.headers, maybeParsedBody);
    if (Option.isNone(maybeRoutingKey)) {
      return jsonResponse({ error: "Missing routing key" }, 400);
    }
    const routingKey = maybeRoutingKey.value;

    const routeOutcome = yield* pipe(
      config.db.queryFirst(
        "SELECT connector, routing_key, org_uuid, connector_mount, connection_id FROM webhook_routes WHERE connector = ? AND routing_key = ?",
        [connector, routingKey],
        WebhookRouteRowSchema,
      ),
      Effect.map((maybeRoute) => ({ ok: true as const, maybeRoute })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!routeOutcome.ok) {
      return jsonResponse({ error: "Failed to resolve webhook route" }, 500);
    }
    if (Option.isNone(routeOutcome.maybeRoute)) {
      // Unknown routing key after valid edge verification: return 202 and drop without writing to D1.
      return jsonResponse({ accepted: true, routed: false }, 202);
    }
    const route = routeOutcome.maybeRoute.value;

    const maybeExplicitDeliveryId = extractKeyValue(descriptor.deliveryId, request.headers, maybeParsedBody);
    const deliveryId = Option.isSome(maybeExplicitDeliveryId)
      ? maybeExplicitDeliveryId.value
      : yield* Effect.promise(async () => {
          const prefixBytes = new TextEncoder().encode(`${connector}\0${routingKey}\0`);
          const combined = new Uint8Array(prefixBytes.byteLength + rawBytes.byteLength);
          combined.set(prefixBytes, 0);
          combined.set(rawBytes, prefixBytes.byteLength);
          return sha256Hex(combined);
        });

    const outboxId = crypto.randomUUID();
    const enqueueOutcome = yield* pipe(
      enqueueOutboxDelivery(config.db, {
        id: outboxId,
        deliveryId,
        connector,
        routingKey,
        orgUuid: route.org_uuid,
        connectorMount: route.connector_mount,
        connectionId: route.connection_id,
        headers: request.headers,
        rawBody: rawBodyText,
        nowMs: config.nowMs,
      }),
      Effect.map((result) => ({ ok: true as const, result })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );
    if (!enqueueOutcome.ok) {
      return jsonResponse({ error: "Failed to persist webhook outbox entry" }, 500);
    }

    if (enqueueOutcome.result.duplicate) {
      return jsonResponse({ accepted: true, duplicate: true, deliveryId }, 202);
    }

    const rowToDeliver = enqueueOutcome.result.row;
    const deliveryPromise = Effect.runPromise(
      deliverOutboxRow({
        db: config.db,
        fetchFn: config.fetchFn,
        row: rowToDeliver,
        nowMs: config.nowMs,
        orgDomainSuffix: config.orgDomainSuffix,
      }).pipe(Effect.ignore),
    );
    config.waitUntil(deliveryPromise);

    return jsonResponse({ accepted: true, duplicate: false, deliveryId, outboxId }, 202);
  });
}

function decodePathSegment(segment: string): Option.Option<string> {
  try {
    return Option.some(decodeURIComponent(segment));
  } catch {
    return Option.none();
  }
}

/** Routes HTTP requests for `webhook.api.jive.sh`: `GET /health`, `PUT /routes`, `DELETE /routes/:connector/:routingKey`, `POST /<connector>`. */
export function handleWebhookIngressRequest(request: Request, config: WebhookIngressConfig): Effect.Effect<Response, never> {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const segments = url.pathname.split("/").filter((segment) => segment.length > 0);
  const maybeFirstSegment = Option.fromUndefinedOr(segments[0]);

  if (method === "GET" && segments.length === 1 && Option.contains(maybeFirstSegment, "health")) {
    return Effect.succeed(jsonResponse({ status: "ok", worker: "webhook-ingress" }, 200));
  }

  if (method === "PUT" && segments.length === 1 && Option.contains(maybeFirstSegment, "routes")) {
    return handleUpsertRoute(request, config);
  }

  if (method === "DELETE" && segments.length === 3 && Option.contains(maybeFirstSegment, "routes")) {
    const maybeConnector = Option.flatMap(Option.fromUndefinedOr(segments[1]), decodePathSegment);
    const maybeRoutingKey = Option.flatMap(Option.fromUndefinedOr(segments[2]), decodePathSegment);
    if (Option.isNone(maybeConnector) || Option.isNone(maybeRoutingKey)) {
      return Effect.succeed(jsonResponse({ error: "Invalid route path" }, 400));
    }
    return handleDeleteRoute(request, maybeConnector.value, maybeRoutingKey.value, config);
  }

  if (method === "POST" && segments.length === 1) {
    const maybeConnector = Option.flatMap(Option.fromUndefinedOr(segments[0]), decodePathSegment);
    if (Option.isNone(maybeConnector)) {
      return Effect.succeed(jsonResponse({ error: "Invalid connector path" }, 400));
    }
    return handleConnectorWebhook(request, maybeConnector.value, config);
  }

  return Effect.succeed(jsonResponse({ error: "Not found" }, 404));
}
