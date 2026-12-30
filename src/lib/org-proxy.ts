import { Effect, Option, Schema, pipe } from "effect";
import { type EdgeFetch, isSafeHttpsUrl, isValidOrgUuid, jsonResponse } from "./common";
import type { EdgeDb } from "./d1";
import { DEFAULT_ORG_DOMAIN_SUFFIX } from "./outbox";

const OrgOriginRowSchema = Schema.Struct({
  convex_site_url: Schema.String,
  updated_at: Schema.Int,
});

const InternalOrgOriginResponseSchema = Schema.Union([
  Schema.Struct({
    convexSiteUrl: Schema.NonEmptyString,
  }),
  Schema.Struct({
    convex_site_url: Schema.NonEmptyString,
  }),
]);

/** Resolved backing origin for an immutable `<org-uuid>.org.jive.sh` hostname. */
export interface ResolvedOrgOrigin {
  readonly orgUuid: string;
  readonly convexSiteUrl: string;
  readonly source: "cache" | "origin";
}

/** Dependencies and configuration for `handleOrgProxyRequest`. */
export interface OrgProxyConfig {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly orgDomainSuffix: string;
  readonly maybeJiveServerOrigin: Option.Option<string>;
  readonly maybeEdgeInternalToken: Option.Option<string>;
  readonly nowMs: number;
}

/**
 * Extracts and validates the lowercase RFC-4122 `<org-uuid>` from `<org-uuid>.<orgDomainSuffix>`.
 * Rejects uppercase UUIDs, nested subdomains, and non-matching hosts.
 */
export function extractOrgUuidFromHost(rawHost: string, orgDomainSuffix: string = DEFAULT_ORG_DOMAIN_SUFFIX): Option.Option<string> {
  const hostWithoutPort = Option.getOrElse(Option.fromUndefinedOr(rawHost.trim().split(":")[0]), () => "");
  const expectedSuffix = `.${orgDomainSuffix.toLowerCase()}`;
  if (hostWithoutPort.length <= expectedSuffix.length) {
    return Option.none();
  }
  const actualSuffix = hostWithoutPort.slice(-expectedSuffix.length);
  if (actualSuffix.toLowerCase() !== expectedSuffix) {
    return Option.none();
  }
  const label = hostWithoutPort.slice(0, -expectedSuffix.length);
  if (label.includes(".") || !isValidOrgUuid(label)) {
    return Option.none();
  }
  return Option.some(label);
}

function decodeConvexSiteUrl(payload: unknown): Option.Option<string> {
  const maybeDecoded = Schema.decodeUnknownOption(InternalOrgOriginResponseSchema)(payload);
  if (Option.isNone(maybeDecoded)) {
    return Option.none();
  }
  const decoded = maybeDecoded.value;
  const candidate = "convexSiteUrl" in decoded ? decoded.convexSiteUrl : decoded.convex_site_url;
  return isSafeHttpsUrl(candidate) ? Option.some(candidate) : Option.none();
}

/**
 * Resolves `convex_site_url` for `orgUuid` from D1 `org_origins`, refreshing from
 * `@jive-sh/server`'s `GET /internal/org-origin?uuid=<org-uuid>` on cache miss.
 */
export function resolveOrgOrigin(input: {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly orgUuid: string;
  readonly maybeJiveServerOrigin: Option.Option<string>;
  readonly maybeEdgeInternalToken: Option.Option<string>;
  readonly nowMs: number;
}): Effect.Effect<Option.Option<ResolvedOrgOrigin>, string> {
  return Effect.gen(function* () {
    const maybeCached = yield* input.db.queryFirst(
      "SELECT convex_site_url, updated_at FROM org_origins WHERE org_uuid = ?",
      [input.orgUuid],
      OrgOriginRowSchema,
    );
    if (Option.isSome(maybeCached) && isSafeHttpsUrl(maybeCached.value.convex_site_url)) {
      return Option.some({
        orgUuid: input.orgUuid,
        convexSiteUrl: maybeCached.value.convex_site_url,
        source: "cache" as const,
      });
    }

    if (Option.isNone(input.maybeJiveServerOrigin) || Option.isNone(input.maybeEdgeInternalToken)) {
      return yield* Effect.fail("Origin lookup is not configured (missing JIVE_SERVER_ORIGIN or EDGE_INTERNAL_TOKEN)");
    }

    const edgeInternalToken = input.maybeEdgeInternalToken.value;
    const baseOrigin = input.maybeJiveServerOrigin.value.replace(/\/+$/, "");
    const lookupUrl = `${baseOrigin}/internal/org-origin?uuid=${encodeURIComponent(input.orgUuid)}`;
    const response = yield* Effect.tryPromise({
      try: () =>
        input.fetchFn(lookupUrl, {
          method: "GET",
          headers: {
            authorization: `Bearer ${edgeInternalToken}`,
            accept: "application/json",
          },
        }),
      catch: (cause) => `Failed to query org origin: ${cause instanceof Error ? cause.message : String(cause)}`,
    });

    if (response.status === 404) {
      return Option.none();
    }
    if (!response.ok) {
      return yield* Effect.fail(`Origin lookup returned HTTP ${response.status}`);
    }

    const bodyJson = yield* Effect.tryPromise({
      try: (): Promise<unknown> => response.json(),
      catch: (cause) => `Origin lookup returned invalid JSON: ${cause instanceof Error ? cause.message : String(cause)}`,
    });
    const maybeSiteUrl = decodeConvexSiteUrl(bodyJson);
    if (Option.isNone(maybeSiteUrl)) {
      return yield* Effect.fail("Origin lookup response did not contain a valid https convex_site_url");
    }

    yield* input.db.execute(
      `INSERT INTO org_origins (org_uuid, convex_site_url, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT (org_uuid) DO UPDATE SET
         convex_site_url = excluded.convex_site_url,
         updated_at = excluded.updated_at`,
      [input.orgUuid, maybeSiteUrl.value, input.nowMs],
    );

    return Option.some({
      orgUuid: input.orgUuid,
      convexSiteUrl: maybeSiteUrl.value,
      source: "origin" as const,
    });
  });
}

/** Proxies an incoming `<org-uuid>.org.jive.sh` request to its backing Convex `.convex.site` origin. */
export function handleOrgProxyRequest(request: Request, config: OrgProxyConfig): Effect.Effect<Response, never> {
  return Effect.gen(function* () {
    const incomingUrl = new URL(request.url);
    const requestHost = Option.getOrElse(Option.fromNullOr(request.headers.get("host")), () => incomingUrl.host);

    const maybeOrgUuid = extractOrgUuidFromHost(requestHost, config.orgDomainSuffix);
    if (Option.isNone(maybeOrgUuid)) {
      return jsonResponse({ error: "Not found" }, 404);
    }

    const originOutcome = yield* pipe(
      resolveOrgOrigin({
        db: config.db,
        fetchFn: config.fetchFn,
        orgUuid: maybeOrgUuid.value,
        maybeJiveServerOrigin: config.maybeJiveServerOrigin,
        maybeEdgeInternalToken: config.maybeEdgeInternalToken,
        nowMs: config.nowMs,
      }),
      Effect.map((maybeResolved) => ({ ok: true as const, maybeResolved })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    );

    if (!originOutcome.ok) {
      return jsonResponse({ error: "Bad gateway", detail: originOutcome.error }, 502);
    }
    if (Option.isNone(originOutcome.maybeResolved)) {
      return jsonResponse({ error: "Organization not found" }, 404);
    }

    const resolved = originOutcome.maybeResolved.value;
    const upstreamOrigin = new URL(resolved.convexSiteUrl);
    const upstreamUrl = new URL(`${incomingUrl.pathname}${incomingUrl.search}`, upstreamOrigin);

    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set("host", upstreamOrigin.host);
    forwardedHeaders.set("x-forwarded-host", requestHost);
    forwardedHeaders.set("x-forwarded-proto", "https");

    const method = request.method.toUpperCase();
    const hasBody = method !== "GET" && method !== "HEAD";
    const maybeBodyBytes = hasBody
      ? yield* Effect.tryPromise({
          try: () => request.arrayBuffer(),
          catch: () => "Unable to read request body",
        }).pipe(
          Effect.map(Option.some),
          Effect.catch(() => Effect.succeed(Option.none<ArrayBuffer>())),
        )
      : Option.none<ArrayBuffer>();

    const init: RequestInit = Option.match(maybeBodyBytes, {
      onNone: () => ({
        method,
        headers: forwardedHeaders,
        redirect: "manual",
      }),
      onSome: (body) => ({
        method,
        headers: forwardedHeaders,
        body,
        redirect: "manual",
      }),
    });

    return yield* pipe(
      Effect.tryPromise({
        try: () => config.fetchFn(upstreamUrl.toString(), init),
        catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
      }),
      Effect.catch((error) => Effect.succeed(jsonResponse({ error: "Upstream proxy error", detail: error }, 502))),
    );
  });
}
