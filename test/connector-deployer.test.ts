import { describe, expect, test } from "bun:test";
import { Effect, Option, Schema } from "effect";
import { base64ToUtf8, bytesToBase64, utf8ToBase64 } from "../src/lib/common";
import {
  type CloudflareConnectorDeployConfig,
  DEFAULT_CLOUDFLARE_API_URL,
  DEFAULT_CONNECTOR_GATEWAY_SERVICE,
  classifyConnectorPackage,
  connectorWorkerScriptName,
  createGatewayReadinessProbe,
  reconcileConnectorWorkerDeployment,
} from "../src/lib/connector-deployer";
import {
  DEFAULT_GITHUB_API_URL,
  DEFAULT_NPM_REGISTRY_URL,
  DEFAULT_NPM_REPLICATION_URL,
  DEFAULT_PACKAGE_INDEX_REPO,
  runPackageIndexCycle,
} from "../src/lib/package-indexer";
import { extractModulesFromTgz, normalizeTarballPath } from "../src/lib/tarball";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

const IndexJsonDocSchema = Schema.Struct({
  schemaVersion: Schema.Literal(1),
  updatedAt: Schema.String,
  packages: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      kind: Schema.String,
      version: Schema.String,
      runtime: Schema.OptionFromOptionalKey(Schema.String),
      workerDeployment: Schema.OptionFromOptionalKey(
        Schema.Struct({
          scriptName: Schema.String,
          version: Schema.String,
          entrypoint: Schema.String,
          deployedAt: Schema.String,
          dispatchNamespace: Schema.OptionFromOptionalKey(Schema.String),
        }),
      ),
    }),
  ),
});

const DeploymentTableRowSchema = Schema.Struct({
  connector: Schema.String,
  package_name: Schema.String,
  script_name: Schema.String,
  deployed_version: Schema.OptionFromNullOr(Schema.String),
  last_attempted_version: Schema.String,
  status: Schema.String,
  last_error: Schema.OptionFromNullOr(Schema.String),
});

const readRequestBodyText = (init: RequestInit): string =>
  Option.match(Option.fromNullishOr(init.body), {
    onNone: () => "{}",
    onSome: (body) => (typeof body === "string" ? body : "{}"),
  });

/** Builds a real POSIX ustar `.tgz` archive and its `sha512-...` npm integrity digest using standard Web APIs. */
async function buildTestTgz(files: Readonly<Record<string, string>>): Promise<{ readonly bytes: Uint8Array; readonly integrity: string }> {
  const encoder = new TextEncoder();
  const blocks: Array<Uint8Array> = [];

  for (const [entryPath, content] of Object.entries(files)) {
    const contentBytes = encoder.encode(content);
    const header = new Uint8Array(512);
    const nameBytes = encoder.encode(entryPath);
    header.set(nameBytes.subarray(0, 100), 0);
    header.set(encoder.encode("0000644\0"), 100);
    header.set(encoder.encode("0000000\0"), 108);
    header.set(encoder.encode("0000000\0"), 116);
    header.set(encoder.encode(`${contentBytes.byteLength.toString(8).padStart(11, "0")}\0`), 124);
    header.set(encoder.encode(`${Math.floor(Date.now() / 1000).toString(8).padStart(11, "0")}\0`), 136);
    header.set(encoder.encode("        "), 148);
    header[156] = "0".charCodeAt(0);
    header.set(encoder.encode("ustar\0"), 257);
    header.set(encoder.encode("00"), 263);

    let checksum = 0;
    for (const byte of header) {
      checksum += byte;
    }
    header.set(encoder.encode(`${checksum.toString(8).padStart(6, "0")}\0 `), 148);
    blocks.push(header);

    const paddedLength = Math.ceil(contentBytes.byteLength / 512) * 512;
    const dataBlock = new Uint8Array(paddedLength);
    dataBlock.set(contentBytes);
    blocks.push(dataBlock);
  }

  // Two 512-byte zero blocks terminate a POSIX tar archive.
  blocks.push(new Uint8Array(1024));

  let totalLength = 0;
  for (const block of blocks) {
    totalLength += block.byteLength;
  }
  const tarBytes = new Uint8Array(totalLength);
  let offset = 0;
  for (const block of blocks) {
    tarBytes.set(block, offset);
    offset += block.byteLength;
  }

  const compressedStream = new Blob([tarBytes]).stream().pipeThrough(new CompressionStream("gzip"));
  const compressedBuffer = await new Response(compressedStream).arrayBuffer();
  const compressedBytes = new Uint8Array(compressedBuffer);
  const digestBuffer = await crypto.subtle.digest("SHA-512", compressedBuffer);
  const integrity = `sha512-${bytesToBase64(new Uint8Array(digestBuffer))}`;

  return { bytes: compressedBytes, integrity };
}

describe("tarball extraction & connector classification", () => {
  test("normalizes package/ paths and rejects path traversal", () => {
    expect(normalizeTarballPath("package/dist/worker/index.js")).toEqual(Option.some("dist/worker/index.js"));
    expect(normalizeTarballPath("./package/dist/worker/helper.js")).toEqual(Option.some("dist/worker/helper.js"));
    expect(normalizeTarballPath("../escape.js")).toEqual(Option.none());
    expect(normalizeTarballPath("/etc/passwd")).toEqual(Option.none());
    expect(normalizeTarballPath("dist\\worker\\index.js")).toEqual(Option.none());
  });

  test("extracts worker modules from a gzipped npm tarball and rejects tampered integrity", async () => {
    const tgz = await buildTestTgz({
      "package/package.json": JSON.stringify({ name: "jive-connector-github", version: "1.0.0" }),
      "package/dist/worker/index.js": "export class ConnectorWorker {}\nexport default ConnectorWorker;\n",
      "package/dist/worker/shared.js": "export const version = '1.0.0';\n",
    });

    const extracted = await Effect.runPromise(
      extractModulesFromTgz({
        compressedBytes: tgz.bytes,
        maybeIntegrity: Option.some(tgz.integrity),
        requestedPaths: ["dist/worker/index.js", "dist/worker/shared.js"],
      }),
    );
    expect(extracted.size).toBe(2);
    const maybeIndex = Option.fromUndefinedOr(extracted.get("dist/worker/index.js"));
    expect(Option.map(maybeIndex, (bytes) => new TextDecoder().decode(bytes))).toEqual(
      Option.some("export class ConnectorWorker {}\nexport default ConnectorWorker;\n"),
    );

    const tampered = await Effect.runPromise(
      extractModulesFromTgz({
        compressedBytes: tgz.bytes,
        maybeIntegrity: Option.some("sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="),
        requestedPaths: ["dist/worker/index.js"],
      }).pipe(Effect.flip),
    );
    expect(tampered).toContain("integrity mismatch");
  });

  test("excludes org-local Convex components and rejects connector slug hijacking", () => {
    expect(connectorWorkerScriptName("github")).toEqual(Option.some("jive-connector-github"));
    expect(connectorWorkerScriptName("INVALID_SLUG")).toEqual(Option.none());

    const workpoolByRuntime = classifyConnectorPackage({
      packageName: "jive-connector-workpool-convex",
      maybeJive: Option.some({ connector: { runtime: "convex-component", component: "workpoolConvex" } }),
      maybeDist: Option.none(),
    });
    expect(workpoolByRuntime.kind).toBe("excluded-convex-component");

    // Defense in depth: even if an auth:"none" org-local connector erroneously includes a worker block, it is excluded.
    const workpoolByAuthNone = classifyConnectorPackage({
      packageName: "jive-connector-workpool-convex",
      maybeJive: Option.some({
        connector: {
          auth: "none",
          worker: {
            connector: "workpool-convex",
            mainModule: "dist/worker/index.js",
            compatibilityDate: "2026-01-01",
          },
        },
      }),
      maybeDist: Option.some({ tarball: "https://registry.npmjs.org/jive-connector-workpool-convex/-/jive-connector-workpool-convex-0.3.0.tgz" }),
    });
    expect(workpoolByAuthNone.kind).toBe("excluded-convex-component");

    // Security invariant: package `jive-connector-evil` cannot claim `worker.connector = "github"`.
    const hijacked = classifyConnectorPackage({
      packageName: "jive-connector-evil",
      maybeJive: Option.some({
        connector: {
          runtime: "cloudflare-worker",
          worker: {
            connector: "github",
            mainModule: "dist/worker/index.js",
            compatibilityDate: "2026-01-01",
          },
        },
      }),
      maybeDist: Option.some({ tarball: "https://registry.npmjs.org/jive-connector-evil/-/jive-connector-evil-0.1.0.tgz" }),
    });
    expect(hijacked.kind).toBe("invalid-worker-manifest");
    if (hijacked.kind === "invalid-worker-manifest") {
      expect(hijacked.reason).toContain("does not match package");
    }
  });
});

describe("index-driven private Cloudflare Worker connector deployment", () => {
  test("deploys new external Worker connectors privately, verifies readiness, excludes Convex components, and updates index.json", async () => {
    const testDb = createTestEdgeDb();
    try {
      const githubV1 = await buildTestTgz({
        "package/dist/worker/index.js": "export class ConnectorWorker { fetch() { return new Response('ok'); } }\nexport default ConnectorWorker;\n",
        "package/dist/worker/chunk.js": "export const VERSION = '0.27.0';\n",
      });
      const githubV2 = await buildTestTgz({
        "package/dist/worker/index.js": "export class ConnectorWorker { fetch() { return new Response('v2'); } }\nexport default ConnectorWorker;\n",
        "package/dist/worker/chunk.js": "export const VERSION = '0.28.0';\n",
      });

      let currentGithubVersion = "0.27.0";
      let currentGithubTgz = githubV1;
      let currentIndexContent = `${JSON.stringify({ schemaVersion: 1, updatedAt: "2026-01-01T00:00:00.000Z", packages: [] })}\n`;
      let currentIndexSha = "sha-init";

      const uploadedScripts: Array<{ readonly url: string; readonly method: string }> = [];
      const subdomainDisablePayloads: Array<unknown> = [];
      const readinessProbed: Array<{ readonly scriptName: string; readonly version: string }> = [];
      let tarballDownloads = 0;
      let githubPuts = 0;
      let readinessShouldPass = true;
      let cloudflareSubdomainEnabled = false;

      const replicationByPrefix: Readonly<Record<string, ReadonlyArray<string>>> = {
        "jive-abstract-": [],
        "jive-connector-": ["jive-connector-github", "jive-connector-legacy", "jive-connector-workpool-convex"],
        "jive-resource-provider-": [],
        "jive-agentic-workflow-": [],
      };

      const fetchFn = async (input: string | URL | Request, init: RequestInit): Promise<Response> => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const parsedUrl = new URL(urlStr);
        const method = Option.getOrElse(Option.fromUndefinedOr(init.method), () => "GET").toUpperCase();

        // 1. npm replication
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

        // 2. npm latest manifests
        if (urlStr === `${DEFAULT_NPM_REGISTRY_URL}/jive-connector-github/latest`) {
          return new Response(
            JSON.stringify({
              name: "jive-connector-github",
              version: currentGithubVersion,
              description: "GitHub external Worker connector",
              dist: {
                tarball: `https://registry.npmjs.org/jive-connector-github/-/jive-connector-github-${currentGithubVersion}.tgz`,
                integrity: currentGithubTgz.integrity,
              },
              jive: {
                connector: {
                  runtime: "cloudflare-worker",
                  worker: {
                    connector: "github",
                    mainModule: "dist/worker/index.js",
                    additionalModules: ["dist/worker/chunk.js"],
                    compatibilityDate: "2026-01-01",
                    compatibilityFlags: ["nodejs_compat"],
                    entrypoint: "ConnectorWorker",
                    readinessPath: "/health",
                  },
                },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }

        if (urlStr === `${DEFAULT_NPM_REGISTRY_URL}/jive-connector-workpool-convex/latest`) {
          return new Response(
            JSON.stringify({
              name: "jive-connector-workpool-convex",
              version: "0.3.0",
              description: "Org-local Convex workpool component",
              dist: {
                tarball: "https://registry.npmjs.org/jive-connector-workpool-convex/-/jive-connector-workpool-convex-0.3.0.tgz",
              },
              jive: {
                connector: {
                  runtime: "convex-component",
                  auth: "none",
                  identity: "workpoolConvexIdentity",
                  component: "workpoolConvex",
                },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }

        if (urlStr === `${DEFAULT_NPM_REGISTRY_URL}/jive-connector-legacy/latest`) {
          return new Response(
            JSON.stringify({
              name: "jive-connector-legacy",
              version: "0.5.0",
              description: "Legacy connector without worker manifest",
              jive: {
                connector: {
                  identity: "legacyIdentity",
                  component: "legacy",
                },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }

        // 3. npm tarball download
        if (urlStr === `https://registry.npmjs.org/jive-connector-github/-/jive-connector-github-${currentGithubVersion}.tgz`) {
          tarballDownloads++;
          const copy = new Uint8Array(currentGithubTgz.bytes.byteLength);
          copy.set(currentGithubTgz.bytes);
          return new Response(copy, { status: 200, headers: { "content-type": "application/octet-stream" } });
        }

        // 4. Cloudflare Workers API (account-level private Worker mode)
        const scriptBase = `${DEFAULT_CLOUDFLARE_API_URL}/accounts/acct-test-1/workers/scripts/jive-connector-github`;
        if (urlStr === scriptBase && method === "PUT") {
          uploadedScripts.push({ url: urlStr, method });
          return new Response(JSON.stringify({ success: true, result: { id: "jive-connector-github", etag: `etag-${currentGithubVersion}` } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (urlStr === `${scriptBase}/subdomain` && method === "POST") {
          const bodyText = readRequestBodyText(init);
          subdomainDisablePayloads.push(Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Unknown))(bodyText));
          return new Response(JSON.stringify({ success: true, result: { enabled: cloudflareSubdomainEnabled, previews_enabled: false } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (urlStr === `${scriptBase}/subdomain` && method === "GET") {
          return new Response(JSON.stringify({ success: true, result: { enabled: cloudflareSubdomainEnabled, previews_enabled: false } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (urlStr === `${scriptBase}/settings` && method === "GET") {
          return new Response(JSON.stringify({ success: true, result: { routes: [] } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }

        // 5. Connector Gateway internal readiness probe
        if (urlStr === "https://gateway.internal.jive.sh/internal/readiness" && method === "POST") {
          const bodyText = readRequestBodyText(init);
          const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ scriptName: Schema.String, version: Schema.String })))(bodyText);
          readinessProbed.push(parsed);
          if (!readinessShouldPass) {
            return new Response(JSON.stringify({ ok: false, reason: "worker health check timed out" }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
          return new Response(JSON.stringify({ ok: true, version: parsed.version }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }

        // 6. GitHub Contents API for jive-sh/package-index
        if (urlStr === `${DEFAULT_GITHUB_API_URL}/repos/${DEFAULT_PACKAGE_INDEX_REPO}/contents/index.json`) {
          if (method === "GET") {
            return new Response(JSON.stringify({ sha: currentIndexSha, content: utf8ToBase64(currentIndexContent) }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
          if (method === "PUT") {
            githubPuts++;
            const bodyText = readRequestBodyText(init);
            const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ content: Schema.String, sha: Schema.String })))(bodyText);
            currentIndexContent = Option.getOrThrow(base64ToUtf8(parsed.content));
            currentIndexSha = `sha-commit-${githubPuts}`;
            return new Response(JSON.stringify({ content: { sha: currentIndexSha } }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
        }

        return new Response(`unhandled mock URL: ${method} ${urlStr}`, { status: 404 });
      };

      const deployConfig: CloudflareConnectorDeployConfig = {
        accountId: "acct-test-1",
        apiToken: "cf-api-token-test",
        apiBaseUrl: DEFAULT_CLOUDFLARE_API_URL,
        maybeDispatchNamespace: Option.none(),
        maybeGatewayServiceName: Option.some(DEFAULT_CONNECTOR_GATEWAY_SERVICE),
        maybeConnectorSecretsDbId: Option.some("d1-secrets-uuid"),
        maybeReadinessProbe: Option.some(
          createGatewayReadinessProbe({
            fetchFn,
            readinessEndpointUrl: "https://gateway.internal.jive.sh/internal/readiness",
            maybeInternalToken: Option.some("edge-internal-secret"),
          }),
        ),
        allowedTarballHosts: ["registry.npmjs.org"],
      };

      // Cycle 1: Deploys jive-connector-github@0.27.0, excludes jive-connector-workpool-convex, commits index.json
      const run1 = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_750_000_000_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );

      expect(run1.indexedCount).toBe(3);
      expect(run1.workersDeployed).toEqual([
        {
          packageName: "jive-connector-github",
          connector: "github",
          scriptName: "jive-connector-github",
          version: "0.27.0",
        },
      ]);
      expect(run1.workersUnchanged).toBe(0);
      expect(run1.workersExcluded.map((item) => item.packageName)).toEqual(["jive-connector-workpool-convex"]);
      expect(run1.workerDeployErrors).toEqual([]);
      expect(run1.indexCommitted).toBe(true);
      expect(tarballDownloads).toBe(1);
      expect(uploadedScripts.length).toBe(1);
      expect(subdomainDisablePayloads).toEqual([{ enabled: false, previews_enabled: false }]);
      expect(readinessProbed).toEqual([{ scriptName: "jive-connector-github", version: "0.27.0" }]);

      const doc1 = Schema.decodeUnknownSync(Schema.fromJsonString(IndexJsonDocSchema))(currentIndexContent);
      const maybeGithubEntry1 = Option.fromUndefinedOr(doc1.packages.find((pkg) => pkg.name === "jive-connector-github"));
      expect(Option.isSome(maybeGithubEntry1)).toBe(true);
      if (Option.isSome(maybeGithubEntry1)) {
        expect(maybeGithubEntry1.value.runtime).toEqual(Option.some("cloudflare-worker"));
        expect(Option.map(maybeGithubEntry1.value.workerDeployment, (dep) => dep.version)).toEqual(Option.some("0.27.0"));
        expect(Option.map(maybeGithubEntry1.value.workerDeployment, (dep) => dep.scriptName)).toEqual(Option.some("jive-connector-github"));
        expect(Option.map(maybeGithubEntry1.value.workerDeployment, (dep) => dep.entrypoint)).toEqual(Option.some("ConnectorWorker"));
      }

      // AC #4: org-local Convex component is indexed normally with runtime="convex-component" and NO workerDeployment
      const maybeWorkpoolEntry1 = Option.fromUndefinedOr(doc1.packages.find((pkg) => pkg.name === "jive-connector-workpool-convex"));
      expect(Option.isSome(maybeWorkpoolEntry1)).toBe(true);
      if (Option.isSome(maybeWorkpoolEntry1)) {
        expect(maybeWorkpoolEntry1.value.version).toBe("0.3.0");
        expect(maybeWorkpoolEntry1.value.runtime).toEqual(Option.some("convex-component"));
        expect(maybeWorkpoolEntry1.value.workerDeployment).toEqual(Option.none());
      }

      // Cycle 2: No new version published -> zero tarball downloads, zero Cloudflare uploads, zero GitHub commits
      const run2 = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_750_000_900_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(run2.workersDeployed).toEqual([]);
      expect(run2.workersUnchanged).toBe(1);
      expect(run2.indexCommitted).toBe(false);
      expect(tarballDownloads).toBe(1);
      expect(uploadedScripts.length).toBe(1);
      expect(githubPuts).toBe(1);

      // Cycle 3 (AC #3): New version 0.28.0 published, but readiness probe FAILS -> index.json MUST keep deployed version 0.27.0!
      currentGithubVersion = "0.28.0";
      currentGithubTgz = githubV2;
      readinessShouldPass = false;

      const run3 = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_750_001_800_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(run3.workersDeployed).toEqual([]);
      expect(run3.workerDeployErrors.length).toBe(1);
      expect(Option.map(Option.fromUndefinedOr(run3.workerDeployErrors[0]), (err) => err.reason)).toEqual(
        Option.some("Connector readiness probe failed for jive-connector-github@0.28.0: worker health check timed out"),
      );

      const doc3 = Schema.decodeUnknownSync(Schema.fromJsonString(IndexJsonDocSchema))(currentIndexContent);
      const maybeGithubEntry3 = Option.fromUndefinedOr(doc3.packages.find((pkg) => pkg.name === "jive-connector-github"));
      expect(Option.isSome(maybeGithubEntry3)).toBe(true);
      if (Option.isSome(maybeGithubEntry3)) {
        // Live deployed Worker version stays at previously verified 0.27.0 (NOT failed 0.28.0)!
        expect(Option.map(maybeGithubEntry3.value.workerDeployment, (dep) => dep.version)).toEqual(Option.some("0.27.0"));
      }

      const d1Rows3 = await Effect.runPromise(
        testDb.db.queryAll(
          "SELECT connector, package_name, script_name, deployed_version, last_attempted_version, status, last_error FROM connector_worker_deployments",
          [],
          DeploymentTableRowSchema,
        ),
      );
      expect(d1Rows3).toEqual([
        {
          connector: "github",
          package_name: "jive-connector-github",
          script_name: "jive-connector-github",
          deployed_version: Option.some("0.27.0"),
          last_attempted_version: "0.28.0",
          status: "failed",
          last_error: Option.some("Connector readiness probe failed for jive-connector-github@0.28.0: worker health check timed out"),
        },
      ]);

      // Cycle 4: Readiness check fails closed if Cloudflare subdomain lockdown reports workers_dev still enabled
      readinessShouldPass = true;
      cloudflareSubdomainEnabled = true;
      const run4 = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_750_002_700_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(run4.workersDeployed).toEqual([]);
      expect(run4.workerDeployErrors.length).toBe(1);
      const maybeErr4 = Option.fromUndefinedOr(run4.workerDeployErrors[0]);
      expect(Option.exists(maybeErr4, (err) => err.reason.includes("workers_dev or preview_urls enabled"))).toBe(true);

      // Cycle 5: Lockdown & readiness both succeed -> 0.28.0 is now recorded in D1 AND committed to jive-sh/package-index!
      cloudflareSubdomainEnabled = false;
      const run5 = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_750_003_600_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(run5.workersDeployed).toEqual([
        {
          packageName: "jive-connector-github",
          connector: "github",
          scriptName: "jive-connector-github",
          version: "0.28.0",
        },
      ]);
      expect(run5.workerDeployErrors).toEqual([]);
      expect(run5.indexCommitted).toBe(true);

      const doc5 = Schema.decodeUnknownSync(Schema.fromJsonString(IndexJsonDocSchema))(currentIndexContent);
      const maybeGithubEntry5 = Option.fromUndefinedOr(doc5.packages.find((pkg) => pkg.name === "jive-connector-github"));
      expect(Option.isSome(maybeGithubEntry5)).toBe(true);
      if (Option.isSome(maybeGithubEntry5)) {
        expect(Option.map(maybeGithubEntry5.value.workerDeployment, (dep) => dep.version)).toEqual(Option.some("0.28.0"));
      }
    } finally {
      testDb.close();
    }
  });

  test("deploys into a Workers for Platforms Dispatch Namespace and omits workerDeployment on initial readiness failure", async () => {
    const testDb = createTestEdgeDb();
    try {
      const linearTgz = await buildTestTgz({
        "package/dist/worker/index.js": "export default { fetch() { return new Response('ok'); } };\n",
      });

      let currentIndexContent = `${JSON.stringify({ schemaVersion: 1, updatedAt: "2026-01-01T00:00:00.000Z", packages: [] })}\n`;
      let currentIndexSha = "sha-ns-init";
      let probeOk = false;
      const cfRequests: Array<string> = [];

      const fetchFn = async (input: string | URL | Request, init: RequestInit): Promise<Response> => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const parsedUrl = new URL(urlStr);
        const method = Option.getOrElse(Option.fromUndefinedOr(init.method), () => "GET").toUpperCase();

        if (urlStr.startsWith(DEFAULT_NPM_REPLICATION_URL)) {
          const startkeyRaw = Option.getOrElse(Option.fromNullOr(parsedUrl.searchParams.get("startkey")), () => '""');
          const startKey = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.String))(startkeyRaw);
          const rows = startKey.startsWith("jive-connector-") && "jive-connector-linear" >= startKey ? [{ id: "jive-connector-linear" }] : [];
          return new Response(JSON.stringify({ rows }), { status: 200, headers: { "content-type": "application/json" } });
        }

        if (urlStr === `${DEFAULT_NPM_REGISTRY_URL}/jive-connector-linear/latest`) {
          return new Response(
            JSON.stringify({
              name: "jive-connector-linear",
              version: "1.0.0",
              description: "Linear connector",
              dist: {
                tarball: "https://registry.npmjs.org/jive-connector-linear/-/jive-connector-linear-1.0.0.tgz",
                integrity: linearTgz.integrity,
              },
              jive: {
                connector: {
                  runtime: "cloudflare-worker",
                  worker: {
                    connector: "linear",
                    mainModule: "dist/worker/index.js",
                    compatibilityDate: "2026-01-01",
                  },
                },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }

        if (urlStr === "https://registry.npmjs.org/jive-connector-linear/-/jive-connector-linear-1.0.0.tgz") {
          const copy = new Uint8Array(linearTgz.bytes.byteLength);
          copy.set(linearTgz.bytes);
          return new Response(copy, { status: 200, headers: { "content-type": "application/octet-stream" } });
        }

        const dispatchScriptUrl = `${DEFAULT_CLOUDFLARE_API_URL}/accounts/acct-ns/workers/dispatch/namespaces/jive-connectors/scripts/jive-connector-linear`;
        if (urlStr === dispatchScriptUrl) {
          cfRequests.push(`${method} ${urlStr}`);
          return new Response(JSON.stringify({ success: true, result: { id: "jive-connector-linear", etag: "etag-linear-1" } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }

        if (urlStr === `${DEFAULT_GITHUB_API_URL}/repos/${DEFAULT_PACKAGE_INDEX_REPO}/contents/index.json`) {
          if (method === "GET") {
            return new Response(JSON.stringify({ sha: currentIndexSha, content: utf8ToBase64(currentIndexContent) }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
          if (method === "PUT") {
            const bodyText = readRequestBodyText(init);
            const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ content: Schema.String })))(bodyText);
            currentIndexContent = Option.getOrThrow(base64ToUtf8(parsed.content));
            currentIndexSha = "sha-ns-updated";
            return new Response(JSON.stringify({ content: { sha: currentIndexSha } }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
        }

        return new Response(`unhandled: ${method} ${urlStr}`, { status: 404 });
      };

      const deployConfig: CloudflareConnectorDeployConfig = {
        accountId: "acct-ns",
        apiToken: "cf-token-ns",
        apiBaseUrl: DEFAULT_CLOUDFLARE_API_URL,
        maybeDispatchNamespace: Option.some("jive-connectors"),
        maybeGatewayServiceName: Option.some(DEFAULT_CONNECTOR_GATEWAY_SERVICE),
        maybeConnectorSecretsDbId: Option.none(),
        maybeReadinessProbe: Option.some((probeInput) =>
          Effect.succeed(
            probeOk
              ? { ok: true as const, maybeReportedVersion: Option.some(probeInput.version) }
              : { ok: false as const, reason: "initial probe failed" },
          ),
        ),
        allowedTarballHosts: ["registry.npmjs.org"],
      };

      // First run: initial readiness probe fails -> workerDeployment MUST be absent from index.json
      const failedRun = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_760_000_000_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(failedRun.workersDeployed).toEqual([]);
      expect(failedRun.workerDeployErrors.length).toBe(1);
      expect(cfRequests).toEqual([
        `PUT ${DEFAULT_CLOUDFLARE_API_URL}/accounts/acct-ns/workers/dispatch/namespaces/jive-connectors/scripts/jive-connector-linear`,
        `GET ${DEFAULT_CLOUDFLARE_API_URL}/accounts/acct-ns/workers/dispatch/namespaces/jive-connectors/scripts/jive-connector-linear`,
      ]);

      const docAfterFail = Schema.decodeUnknownSync(Schema.fromJsonString(IndexJsonDocSchema))(currentIndexContent);
      const maybeLinearFail = Option.fromUndefinedOr(docAfterFail.packages.find((pkg) => pkg.name === "jive-connector-linear"));
      expect(Option.isSome(maybeLinearFail)).toBe(true);
      if (Option.isSome(maybeLinearFail)) {
        expect(maybeLinearFail.value.workerDeployment).toEqual(Option.none());
      }

      // Second run: readiness probe succeeds -> dispatchNamespace + version recorded in index.json
      probeOk = true;
      const okRun = await Effect.runPromise(
        runPackageIndexCycle({
          db: testDb.db,
          fetchFn,
          nowMs: 1_760_000_900_000,
          replicationUrl: DEFAULT_NPM_REPLICATION_URL,
          registryUrl: DEFAULT_NPM_REGISTRY_URL,
          githubApiUrl: DEFAULT_GITHUB_API_URL,
          packageIndexRepo: DEFAULT_PACKAGE_INDEX_REPO,
          maybeGithubToken: Option.some("gh-token"),
          maybeConnectorDeploy: Option.some(deployConfig),
        }),
      );
      expect(okRun.workersDeployed.length).toBe(1);
      expect(okRun.indexCommitted).toBe(true);

      const docAfterOk = Schema.decodeUnknownSync(Schema.fromJsonString(IndexJsonDocSchema))(currentIndexContent);
      const maybeLinearOk = Option.fromUndefinedOr(docAfterOk.packages.find((pkg) => pkg.name === "jive-connector-linear"));
      expect(Option.isSome(maybeLinearOk)).toBe(true);
      if (Option.isSome(maybeLinearOk)) {
        expect(Option.map(maybeLinearOk.value.workerDeployment, (dep) => dep.version)).toEqual(Option.some("1.0.0"));
        expect(Option.flatMap(maybeLinearOk.value.workerDeployment, (dep) => dep.dispatchNamespace)).toEqual(Option.some("jive-connectors"));
      }
    } finally {
      testDb.close();
    }
  });

  test("rejects tarball downloads from untrusted hosts before issuing any HTTP request", async () => {
    const testDb = createTestEdgeDb();
    try {
      let fetchCalls = 0;
      const result = await Effect.runPromise(
        reconcileConnectorWorkerDeployment({
          db: testDb.db,
          fetchFn: () => {
            fetchCalls++;
            return Promise.resolve(new Response("unexpected", { status: 500 }));
          },
          deployConfig: {
            accountId: "acct-sec",
            apiToken: "cf-token",
            apiBaseUrl: DEFAULT_CLOUDFLARE_API_URL,
            maybeDispatchNamespace: Option.none(),
            maybeGatewayServiceName: Option.none(),
            maybeConnectorSecretsDbId: Option.none(),
            maybeReadinessProbe: Option.none(),
            allowedTarballHosts: ["registry.npmjs.org"],
          },
          packageName: "jive-connector-github",
          version: "1.0.0",
          worker: {
            connector: "github",
            mainModule: "dist/worker/index.js",
            additionalModules: Option.none(),
            compatibilityDate: "2026-01-01",
            compatibilityFlags: Option.none(),
            entrypoint: Option.none(),
            readinessPath: Option.none(),
          },
          dist: {
            tarball: "https://evil.example/jive-connector-github-1.0.0.tgz",
            integrity: Option.none(),
          },
          nowMs: 1_760_000_000_000,
        }),
      );
      expect(result.outcome).toBe("failed");
      if (result.outcome === "failed") {
        expect(result.reason).toContain("allowedTarballHosts");
      }
      expect(fetchCalls).toBe(0);
    } finally {
      testDb.close();
    }
  });
});
