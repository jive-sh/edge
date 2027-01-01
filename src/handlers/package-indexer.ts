import type { D1Database, ExecutionContext, ScheduledController } from "@cloudflare/workers-types";
import { Effect, Option, pipe } from "effect";
import { type EdgeFetch, constantTimeEqual, extractBearerToken, isSafeHttpsUrl, jsonResponse, readNonEmptyEnvString } from "../lib/common";
import {
  type CloudflareConnectorDeployConfig,
  DEFAULT_CLOUDFLARE_API_URL,
  DEFAULT_CONNECTOR_GATEWAY_SERVICE,
  createGatewayReadinessProbe,
} from "../lib/connector-deployer";
import { wrapD1Database } from "../lib/d1";
import {
  DEFAULT_GITHUB_API_URL,
  DEFAULT_NPM_REGISTRY_URL,
  DEFAULT_NPM_REPLICATION_URL,
  DEFAULT_PACKAGE_INDEX_REPO,
  runPackageIndexCycle,
} from "../lib/package-indexer";

/** Runtime environment bindings provided to the `package-indexer` handler. */
export interface PackageIndexerWorkerEnv {
  readonly DB: D1Database;
  readonly PACKAGE_INDEX_GITHUB_TOKEN: unknown;
  readonly GITHUB_TOKEN: unknown;
  readonly PACKAGE_INDEX_REPO: unknown;
  readonly EDGE_INTERNAL_TOKEN: unknown;
  readonly CLOUDFLARE_ACCOUNT_ID: unknown;
  readonly CLOUDFLARE_API_TOKEN: unknown;
  readonly CLOUDFLARE_API_URL: unknown;
  readonly CONNECTOR_DISPATCH_NAMESPACE: unknown;
  readonly CONNECTOR_GATEWAY_SERVICE: unknown;
  readonly CONNECTOR_GATEWAY_READINESS_URL: unknown;
  readonly CONNECTOR_SECRETS_DB_ID: unknown;
}

/** Resolves the GitHub token for committing `jive-sh/package-index`, preferring `PACKAGE_INDEX_GITHUB_TOKEN` over `GITHUB_TOKEN`. */
export function resolvePackageIndexGithubToken(env: Pick<PackageIndexerWorkerEnv, "PACKAGE_INDEX_GITHUB_TOKEN" | "GITHUB_TOKEN">): Option.Option<string> {
  return Option.orElse(readNonEmptyEnvString(env.PACKAGE_INDEX_GITHUB_TOKEN), () => readNonEmptyEnvString(env.GITHUB_TOKEN));
}

/** Resolves optional Cloudflare connector-Worker deploy configuration from Worker environment bindings. */
export function resolveConnectorDeployConfig(
  env: Pick<
    PackageIndexerWorkerEnv,
    | "CLOUDFLARE_ACCOUNT_ID"
    | "CLOUDFLARE_API_TOKEN"
    | "CLOUDFLARE_API_URL"
    | "CONNECTOR_DISPATCH_NAMESPACE"
    | "CONNECTOR_GATEWAY_SERVICE"
    | "CONNECTOR_GATEWAY_READINESS_URL"
    | "CONNECTOR_SECRETS_DB_ID"
    | "EDGE_INTERNAL_TOKEN"
  >,
  fetchFn: EdgeFetch,
): Option.Option<CloudflareConnectorDeployConfig> {
  const maybeAccountId = readNonEmptyEnvString(env.CLOUDFLARE_ACCOUNT_ID);
  const maybeApiToken = readNonEmptyEnvString(env.CLOUDFLARE_API_TOKEN);
  if (Option.isNone(maybeAccountId) || Option.isNone(maybeApiToken)) {
    return Option.none();
  }

  const apiBaseUrl = Option.getOrElse(Option.filter(readNonEmptyEnvString(env.CLOUDFLARE_API_URL), isSafeHttpsUrl), () => DEFAULT_CLOUDFLARE_API_URL);
  const maybeDispatchNamespace = readNonEmptyEnvString(env.CONNECTOR_DISPATCH_NAMESPACE);
  const maybeGatewayServiceName = Option.orElse(readNonEmptyEnvString(env.CONNECTOR_GATEWAY_SERVICE), () => Option.some(DEFAULT_CONNECTOR_GATEWAY_SERVICE));
  const maybeConnectorSecretsDbId = readNonEmptyEnvString(env.CONNECTOR_SECRETS_DB_ID);
  const maybeReadinessUrl = Option.filter(readNonEmptyEnvString(env.CONNECTOR_GATEWAY_READINESS_URL), isSafeHttpsUrl);
  const maybeReadinessProbe = Option.map(maybeReadinessUrl, (readinessEndpointUrl) =>
    createGatewayReadinessProbe({
      fetchFn,
      readinessEndpointUrl,
      maybeInternalToken: readNonEmptyEnvString(env.EDGE_INTERNAL_TOKEN),
    }),
  );

  const registryHost = new URL(DEFAULT_NPM_REGISTRY_URL).hostname;
  return Option.some({
    accountId: maybeAccountId.value,
    apiToken: maybeApiToken.value,
    apiBaseUrl,
    maybeDispatchNamespace,
    maybeGatewayServiceName,
    maybeConnectorSecretsDbId,
    maybeReadinessProbe,
    allowedTarballHosts: [registryHost],
  });
}

function buildCycleConfig(env: PackageIndexerWorkerEnv, nowMs: number) {
  const fetchFn: EdgeFetch = (input, init) => fetch(input, init);
  return {
    db: wrapD1Database(env.DB),
    fetchFn,
    nowMs,
    replicationUrl: DEFAULT_NPM_REPLICATION_URL,
    registryUrl: DEFAULT_NPM_REGISTRY_URL,
    githubApiUrl: DEFAULT_GITHUB_API_URL,
    packageIndexRepo: Option.getOrElse(readNonEmptyEnvString(env.PACKAGE_INDEX_REPO), () => DEFAULT_PACKAGE_INDEX_REPO),
    maybeGithubToken: resolvePackageIndexGithubToken(env),
    maybeConnectorDeploy: resolveConnectorDeployConfig(env, fetchFn),
  };
}

/** Handles HTTP health and authenticated manual-trigger endpoints for the package indexer. */
export async function handlePackageIndexerFetch(request: Request, env: PackageIndexerWorkerEnv): Promise<Response> {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  if (method === "GET" && (url.pathname === "/health" || url.pathname === "/indexer/health")) {
    return jsonResponse({ status: "ok", worker: "package-indexer" }, 200);
  }

  if (method === "POST" && (url.pathname === "/run" || url.pathname === "/indexer/run")) {
    const maybeExpectedToken = readNonEmptyEnvString(env.EDGE_INTERNAL_TOKEN);
    if (Option.isNone(maybeExpectedToken)) {
      return jsonResponse({ error: "Indexer trigger token is not configured" }, 503);
    }
    const maybeProvided = extractBearerToken(request.headers);
    if (Option.isNone(maybeProvided) || !constantTimeEqual(maybeProvided.value, maybeExpectedToken.value)) {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }
    return Effect.runPromise(
      pipe(
        runPackageIndexCycle(buildCycleConfig(env, Date.now())),
        Effect.map((result) => jsonResponse({ ok: true, result }, 200)),
        Effect.catch((error) => Effect.succeed(jsonResponse({ error }, 500))),
      ),
    );
  }

  return jsonResponse({ error: "Not found" }, 404);
}

/** Handles the 15-minute Cron Trigger running a package index & ingress rule sync cycle. */
export async function handlePackageIndexerScheduled(_controller: ScheduledController, env: PackageIndexerWorkerEnv, ctx: ExecutionContext): Promise<void> {
  ctx.waitUntil(Effect.runPromise(runPackageIndexCycle(buildCycleConfig(env, Date.now())).pipe(Effect.ignore)));
}

export default {
  fetch: handlePackageIndexerFetch,
  scheduled: handlePackageIndexerScheduled,
};
