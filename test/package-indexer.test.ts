import { describe, expect, test } from "bun:test";
import { Effect, Option, Schema } from "effect";
import { base64ToUtf8, utf8ToBase64 } from "../src/lib/common";
import {
  DEFAULT_GITHUB_API_URL,
  DEFAULT_NPM_REGISTRY_URL,
  DEFAULT_NPM_REPLICATION_URL,
  DEFAULT_PACKAGE_INDEX_REPO,
  runPackageIndexCycle,
  serializeCanonicalIndexDocument,
} from "../src/lib/package-indexer";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

const VALID_GITHUB_INGRESS = {
  connector: "github",
  edgeVerify: [
    {
      kind: "ip-allowlist-feed",
      url: "https://api.github.com/meta",
      jsonPath: ["hooks"],
      refreshIntervalSeconds: 3600,
    },
  ],
  handshake: {
    kind: "header-equals-ok",
    header: "x-github-event",
    value: "ping",
  },
  routingKey: { from: "jsonPath", path: ["installation", "id"] },
  deliveryId: { from: "header", name: "x-github-delivery" },
  maxBodyBytes: 1_048_576,
};

describe("package-indexer Worker logic", () => {
  test("walks npm ranges, upserts valid ingress rules, skips invalid descriptors safely, refreshes IP feeds, and commits only on diff", async () => {
    const testDb = createTestEdgeDb();
    try {
      let currentIndexContent = `${JSON.stringify({ schemaVersion: 1, updatedAt: "2026-01-01T00:00:00.000Z", packages: [] })}\n`;
      let currentIndexSha = "sha-initial-1";
      let githubPutCount = 0;
      let feedFetchCount = 0;

      const replicationByPrefix: Readonly<Record<string, ReadonlyArray<string>>> = {
        "jive-abstract-": ["jive-abstract-backend-cloudflare"],
        "jive-connector-": ["jive-connector-broken", "jive-connector-github"],
        "jive-resource-provider-": ["jive-resource-provider-compute"],
        "jive-agentic-workflow-": [],
      };

      const manifests: Readonly<Record<string, unknown>> = {
        "jive-abstract-backend-cloudflare": {
          name: "jive-abstract-backend-cloudflare",
          version: "0.2.0",
          description: "Cloudflare backend abstract",
        },
        "jive-connector-github": {
          name: "jive-connector-github",
          version: "0.8.0",
          description: "GitHub connector",
          jive: {
            connector: {
              identity: "githubIdentity",
              component: "github",
              webhookIngress: VALID_GITHUB_INGRESS,
            },
          },
        },
        "jive-connector-broken": {
          name: "jive-connector-broken",
          version: "0.1.0",
          description: "Connector with malformed webhookIngress",
          jive: {
            connector: {
              webhookIngress: {
                connector: "broken",
                edgeVerify: {
                  kind: "ip-allowlist-feed",
                  url: "http://not-https.example/feed",
                  jsonPath: ["hooks"],
                  refreshIntervalSeconds: -5,
                },
                routingKey: { from: "jsonPath", path: ["id"] },
                deliveryId: { from: "header", name: "x-delivery-id" },
                maxBodyBytes: 65_536,
              },
            },
          },
        },
        "jive-resource-provider-compute": {
          name: "jive-resource-provider-compute",
          version: "0.2.1",
          description: "Compute resource provider",
        },
      };

      const fetchFn = async (input: string | URL | Request, init: RequestInit) => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const parsedUrl = new URL(urlStr);

        // 1. npm replication _all_docs
        if (urlStr.startsWith(DEFAULT_NPM_REPLICATION_URL)) {
          const startkeyRaw = Option.getOrElse(Option.fromNullOr(parsedUrl.searchParams.get("startkey")), () => '""');
          const startKey = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.String))(startkeyRaw);
          const maybeMatchingPrefix = Option.fromUndefinedOr(Object.keys(replicationByPrefix).find((prefix) => startKey.startsWith(prefix)));
          const allNames: ReadonlyArray<string> = Option.getOrElse(
            Option.flatMap(maybeMatchingPrefix, (prefix) => Option.fromUndefinedOr(replicationByPrefix[prefix])),
            () => [],
          );
          const rows = allNames.filter((name) => name >= startKey).map((id) => ({ id }));
          return new Response(JSON.stringify({ rows }), { status: 200, headers: { "content-type": "application/json" } });
        }

        // 2. npm latest manifest
        if (urlStr.startsWith(`${DEFAULT_NPM_REGISTRY_URL}/`)) {
          const pkgName = decodeURIComponent(parsedUrl.pathname.slice(1, -"/latest".length));
          const maybeManifest = Option.fromUndefinedOr(manifests[pkgName]);
          if (Option.isNone(maybeManifest)) {
            return new Response("not found", { status: 404 });
          }
          return new Response(JSON.stringify(maybeManifest.value), { status: 200, headers: { "content-type": "application/json" } });
        }

        // 3. IP allowlist feed
        if (urlStr === "https://api.github.com/meta") {
          feedFetchCount++;
          return new Response(JSON.stringify({ hooks: ["192.30.252.0/22", "140.82.112.0/20", "2a0a:a440::/29"] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }

        // 4. GitHub Contents API
        if (urlStr === `${DEFAULT_GITHUB_API_URL}/repos/${DEFAULT_PACKAGE_INDEX_REPO}/contents/index.json`) {
          const method = Option.getOrElse(Option.fromUndefinedOr(init.method), () => "GET").toUpperCase();
          if (method === "GET") {
            return new Response(JSON.stringify({ sha: currentIndexSha, content: utf8ToBase64(currentIndexContent) }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
          if (method === "PUT") {
            githubPutCount++;
            const bodyText = Option.match(Option.fromNullishOr(init.body), {
              onNone: () => "{}",
              onSome: (body) => (typeof body === "string" ? body : "{}"),
            });
            const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ content: Schema.String, sha: Schema.String })))(bodyText);
            expect(parsed.sha).toBe(currentIndexSha);
            currentIndexContent = Option.getOrThrow(base64ToUtf8(parsed.content));
            currentIndexSha = `sha-updated-${githubPutCount}`;
            return new Response(JSON.stringify({ content: { sha: currentIndexSha } }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
        }

        return new Response("unhandled mock url", { status: 404 });
      };

      // Run 1: discovers 4 packages, upserts github rule, skips broken descriptor safely, refreshes feed, commits index.json
      const firstRun = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_700_000_000_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token-test"),
          maybeConnectorDeploy: Option.none(),
        }),
      );

      expect(firstRun.discoveredCount).toBe(4);
      expect(firstRun.indexedCount).toBe(4);
      expect(firstRun.rulesUpserted).toBe(1);
      expect(firstRun.invalidDescriptors.length).toBe(1);
      const maybeInvalid = Option.fromUndefinedOr(firstRun.invalidDescriptors[0]);
      expect(Option.map(maybeInvalid, (item) => item.packageName)).toEqual(Option.some("jive-connector-broken"));
      expect(firstRun.feedsRefreshed).toBe(1);
      expect(firstRun.feedErrors.length).toBe(0);
      expect(firstRun.indexCommitted).toBe(true);
      expect(githubPutCount).toBe(1);
      expect(feedFetchCount).toBe(1);

      // Verify D1 connector_ingress_rules and ip_allowlist_cache rows
      const rules = await Effect.runPromise(
        testDb.db.queryAll(
          "SELECT connector, package_name, package_version FROM connector_ingress_rules",
          [],
          Schema.Struct({ connector: Schema.String, package_name: Schema.String, package_version: Schema.String }),
        ),
      );
      expect(rules).toEqual([{ connector: "github", package_name: "jive-connector-github", package_version: "0.8.0" }]);

      const ipCache = await Effect.runPromise(
        testDb.db.queryAll("SELECT feed_url, cidrs_json FROM ip_allowlist_cache", [], Schema.Struct({ feed_url: Schema.String, cidrs_json: Schema.String })),
      );
      expect(ipCache).toEqual([
        {
          feed_url: "https://api.github.com/meta",
          cidrs_json: JSON.stringify(["192.30.252.0/22", "140.82.112.0/20", "2a0a:a440::/29"]),
        },
      ]);

      // Run 2 (5 minutes later, identical packages): skips GitHub PUT AND skips IP feed refresh (still fresh)
      const secondRun = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_700_000_300_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token-test"),
          maybeConnectorDeploy: Option.none(),
        }),
      );
      expect(secondRun.indexCommitted).toBe(false);
      expect(secondRun.feedsRefreshed).toBe(0);
      expect(githubPutCount).toBe(1);
      expect(feedFetchCount).toBe(1);

      // Verify deterministic serialization order
      const expectedJson = serializeCanonicalIndexDocument(
        [
          {
            name: "jive-resource-provider-compute",
            kind: "resource-provider",
            version: "0.2.1",
            description: "Compute resource provider",
            npmUrl: "https://www.npmjs.com/package/jive-resource-provider-compute",
            hasWebhookIngress: false,
            maybeRuntime: Option.none(),
            maybeWorkerDeployment: Option.none(),
          },
          {
            name: "jive-abstract-backend-cloudflare",
            kind: "abstraction",
            version: "0.2.0",
            description: "Cloudflare backend abstract",
            npmUrl: "https://www.npmjs.com/package/jive-abstract-backend-cloudflare",
            hasWebhookIngress: false,
            maybeRuntime: Option.none(),
            maybeWorkerDeployment: Option.none(),
          },
        ],
        "2026-01-01T00:00:00.000Z",
      );
      expect(expectedJson.indexOf("jive-abstract-backend-cloudflare")).toBeLessThan(expectedJson.indexOf("jive-resource-provider-compute"));
    } finally {
      testDb.close();
    }
  });
});
