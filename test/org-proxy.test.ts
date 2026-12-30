import { describe, expect, test } from "bun:test";
import { Effect, Option } from "effect";
import { extractOrgUuidFromHost, handleOrgProxyRequest } from "../src/lib/org-proxy";
import { DEFAULT_ORG_DOMAIN_SUFFIX } from "../src/lib/outbox";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

const ORG_UUID = "550e8400-e29b-41d4-a716-446655440000";
const INTERNAL_TOKEN = "internal-edge-token-test";

describe("org-proxy (*.org.jive.sh)", () => {
  test("validates lowercase RFC-4122 UUID hostnames strictly", () => {
    expect(extractOrgUuidFromHost(`${ORG_UUID}.org.jive.sh`, DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.some(ORG_UUID));
    expect(extractOrgUuidFromHost(`${ORG_UUID}.org.jive.sh:443`, DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.some(ORG_UUID));

    // Reject uppercase, non-RFC4122 version/variant, extra subdomains, wrong suffix
    expect(extractOrgUuidFromHost(`${ORG_UUID.toUpperCase()}.org.jive.sh`, DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.none());
    expect(extractOrgUuidFromHost("not-a-uuid.org.jive.sh", DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.none());
    expect(extractOrgUuidFromHost(`sub.${ORG_UUID}.org.jive.sh`, DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.none());
    expect(extractOrgUuidFromHost(`${ORG_UUID}.evil.example`, DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.none());
    expect(extractOrgUuidFromHost("550e8400-e29b-91d4-a716-446655440000.org.jive.sh", DEFAULT_ORG_DOMAIN_SUFFIX)).toEqual(Option.none());
  });

  test("returns 404 for invalid UUID without querying origin or D1", async () => {
    const testDb = createTestEdgeDb();
    try {
      let fetchCalled = false;
      const res = await Effect.runPromise(
        handleOrgProxyRequest(
          new Request("https://invalid-org.org.jive.sh/connectors/github/webhook", {
            method: "POST",
            headers: { host: "invalid-org.org.jive.sh" },
            body: "{}",
          }),
          {
            db: testDb.db,
            fetchFn: async () => {
              fetchCalled = true;
              return new Response("unexpected", { status: 500 });
            },
            orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
            maybeJiveServerOrigin: Option.some("https://api.jive.sh"),
            maybeEdgeInternalToken: Option.some(INTERNAL_TOKEN),
            nowMs: 1_700_000_000_000,
          },
        ),
      );
      expect(res.status).toBe(404);
      expect(fetchCalled).toBe(false);
    } finally {
      testDb.close();
    }
  });

  test("resolves cache miss via /internal/org-origin, caches in D1, and proxies with rewritten Host header", async () => {
    const testDb = createTestEdgeDb();
    try {
      let originLookups = 0;
      const proxiedRequests: Array<{ readonly url: string; readonly host: Option.Option<string>; readonly body: string }> = [];

      const fetchFn = async (input: string | URL | Request, init: RequestInit) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers = Option.match(Option.fromUndefinedOr(init.headers), {
          onNone: () => new Headers(),
          onSome: (headerInit) => new Headers(headerInit),
        });
        if (url === `https://api.jive.sh/internal/org-origin?uuid=${ORG_UUID}`) {
          originLookups++;
          expect(Option.fromNullOr(headers.get("authorization"))).toEqual(Option.some(`Bearer ${INTERNAL_TOKEN}`));
          return new Response(JSON.stringify({ convexSiteUrl: "https://brisk-otter-123.convex.site" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        const bodyBytes = Option.match(Option.fromNullishOr(init.body), {
          onNone: () => "",
          onSome: (body) => (body instanceof ArrayBuffer ? new TextDecoder().decode(new Uint8Array(body)) : ""),
        });
        proxiedRequests.push({
          url,
          host: Option.fromNullOr(headers.get("host")),
          body: bodyBytes,
        });
        return new Response("proxied-ok", { status: 200, headers: { "x-upstream": "convex" } });
      };

      const config = {
        db: testDb.db,
        fetchFn,
        orgDomainSuffix: DEFAULT_ORG_DOMAIN_SUFFIX,
        maybeJiveServerOrigin: Option.some("https://api.jive.sh"),
        maybeEdgeInternalToken: Option.some(INTERNAL_TOKEN),
        nowMs: 1_700_000_000_000,
      };

      // First request: cache miss -> fetches /internal/org-origin + writes D1 + proxies
      const first = await Effect.runPromise(
        handleOrgProxyRequest(
          new Request(`https://${ORG_UUID}.org.jive.sh/connectors/github/webhook?foo=bar`, {
            method: "POST",
            headers: {
              host: `${ORG_UUID}.org.jive.sh`,
              "x-jive-edge-verified": "true",
            },
            body: '{"event":"push"}',
          }),
          config,
        ),
      );
      expect(first.status).toBe(200);
      expect(await first.text()).toBe("proxied-ok");
      expect(originLookups).toBe(1);

      const maybeFirstProxy = Option.fromUndefinedOr(proxiedRequests[0]);
      expect(Option.isSome(maybeFirstProxy)).toBe(true);
      if (Option.isSome(maybeFirstProxy)) {
        expect(maybeFirstProxy.value.url).toBe("https://brisk-otter-123.convex.site/connectors/github/webhook?foo=bar");
        expect(maybeFirstProxy.value.host).toEqual(Option.some("brisk-otter-123.convex.site"));
        expect(maybeFirstProxy.value.body).toBe('{"event":"push"}');
      }

      // Second request: D1 cache hit -> 0 additional /internal/org-origin calls
      const second = await Effect.runPromise(
        handleOrgProxyRequest(
          new Request(`https://${ORG_UUID}.org.jive.sh/health`, {
            method: "GET",
            headers: { host: `${ORG_UUID}.org.jive.sh` },
          }),
          config,
        ),
      );
      expect(second.status).toBe(200);
      expect(originLookups).toBe(1);
      expect(proxiedRequests.length).toBe(2);
    } finally {
      testDb.close();
    }
  });
});
