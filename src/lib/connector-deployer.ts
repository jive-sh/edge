import { Effect, Option, Predicate, Result, Schema, pipe } from "effect";
import { type EdgeFetch, isSafeHttpsUrl, isValidConnectorSlug } from "./common";
import type { EdgeDb } from "./d1";
import { MAX_TARBALL_COMPRESSED_BYTES, extractModulesFromTgz, normalizeTarballPath, readBoundedResponseBytes } from "./tarball";

/** Default Cloudflare REST API v4 base URL. */
export const DEFAULT_CLOUDFLARE_API_URL = "https://api.cloudflare.com/client/v4";

/** Prefix for private connector Worker script names (`jive-connector-<slug>`). */
export const CONNECTOR_WORKER_SCRIPT_PREFIX = "jive-connector-";

/** Default WorkerEntrypoint export name when `jive.connector.worker.entrypoint` is omitted. */
export const DEFAULT_WORKER_ENTRYPOINT = "default";

/** Default internal readiness probe path for private connector Workers. */
export const DEFAULT_WORKER_READINESS_PATH = "/health";

/** Default Connector Gateway Worker service name (`jive-sh/jive-abstract-connector#31`). */
export const DEFAULT_CONNECTOR_GATEWAY_SERVICE = "jive-connector-gateway";

const MAX_CLOUDFLARE_SCRIPT_NAME_LENGTH = 63;
const COMPATIBILITY_DATE_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const JS_IDENTIFIER_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const SUBRESOURCE_INTEGRITY_PATTERN = /^(sha256|sha512)-[A-Za-z0-9+/]+=*$/;
const RELATIVE_PATH_PATTERN = /^\/[A-Za-z0-9._~/-]*$/;
const MODULE_EXPORT_PATTERN = /\bexport\b/;

/** Runtime target classification for `jive-connector-*` packages in `jive-sh/package-index`. */
export type ConnectorRuntimeKind = "cloudflare-worker" | "convex-component";

const ConnectorSlugSchema = Schema.String.check(
  Schema.makeFilter((value) => (isValidConnectorSlug(value) ? true : `connector slug ${JSON.stringify(value)} must be a lowercase kebab-case slug`)),
);

const SafeTarballModulePathSchema = Schema.String.check(
  Schema.makeFilter((value) => {
    const maybeNormalized = normalizeTarballPath(value);
    if (Option.isNone(maybeNormalized) || maybeNormalized.value !== value) {
      return `worker module path ${JSON.stringify(value)} must be a clean relative path without leading slash or ".."`;
    }
    return true;
  }),
);

const MainModulePathSchema = SafeTarballModulePathSchema.check(
  Schema.makeFilter((value) => (value.endsWith(".js") || value.endsWith(".mjs") ? true : `mainModule ${JSON.stringify(value)} must end with .js or .mjs`)),
);

const CompatibilityDateSchema = Schema.String.check(
  Schema.makeFilter((value) => (COMPATIBILITY_DATE_PATTERN.test(value) ? true : `compatibilityDate ${JSON.stringify(value)} must match YYYY-MM-DD`)),
);

const NonBlankStringSchema = Schema.String.check(Schema.makeFilter((value) => (value.trim().length > 0 ? true : "must be a non-empty string")));

const JsIdentifierSchema = Schema.String.check(
  Schema.makeFilter((value) => (JS_IDENTIFIER_PATTERN.test(value) ? true : `entrypoint ${JSON.stringify(value)} must be a valid JS identifier`)),
);

const SafeHttpsUrlSchema = Schema.String.check(
  Schema.makeFilter((value) => (isSafeHttpsUrl(value) ? true : `tarball URL ${JSON.stringify(value)} must be a valid https:// URL without credentials`)),
);

const SubresourceIntegritySchema = Schema.String.check(
  Schema.makeFilter((value) =>
    SUBRESOURCE_INTEGRITY_PATTERN.test(value.trim()) ? true : `integrity ${JSON.stringify(value)} must be sha512-<base64> or sha256-<base64>`,
  ),
);

const ReadinessPathSchema = Schema.String.check(
  Schema.makeFilter((value) =>
    RELATIVE_PATH_PATTERN.test(value) && !value.includes("..")
      ? true
      : `readinessPath ${JSON.stringify(value)} must be a clean root-relative path such as "/health"`,
  ),
);

/**
 * Contract emitted in `package.json` under `jive.connector.worker` by external Cloudflare Worker connectors
 * (built by `jive-abstract-connector#30`) so `@jive-sh/edge` can deploy pre-bundled ES Worker modules directly.
 */
export const ConnectorWorkerManifestSchema = Schema.Struct({
  connector: ConnectorSlugSchema,
  mainModule: MainModulePathSchema,
  additionalModules: Schema.OptionFromOptionalKey(Schema.Array(SafeTarballModulePathSchema)),
  compatibilityDate: CompatibilityDateSchema,
  compatibilityFlags: Schema.OptionFromOptionalKey(Schema.Array(NonBlankStringSchema)),
  entrypoint: Schema.OptionFromOptionalKey(JsIdentifierSchema),
  readinessPath: Schema.OptionFromOptionalKey(ReadinessPathSchema),
});
export type ConnectorWorkerManifest = typeof ConnectorWorkerManifestSchema.Type;

/** Subset of npm registry `dist` metadata used to fetch and verify connector tarballs. */
export const PackageDistSchema = Schema.Struct({
  tarball: SafeHttpsUrlSchema,
  integrity: Schema.OptionFromOptionalKey(SubresourceIntegritySchema),
});
export type PackageDist = typeof PackageDistSchema.Type;

/** Readiness-verified Worker deployment record published into `jive-sh/package-index/index.json`. */
export interface IndexedWorkerDeployment {
  readonly scriptName: string;
  readonly version: string;
  readonly entrypoint: string;
  readonly deployedAt: string;
  readonly maybeDispatchNamespace: Option.Option<string>;
}

/** Result of classifying a `jive-connector-*` npm manifest for automated Cloudflare Worker deployment. */
export type ConnectorDeploymentClassification =
  | { readonly kind: "excluded-convex-component"; readonly reason: string }
  | { readonly kind: "no-worker-manifest" }
  | { readonly kind: "invalid-worker-manifest"; readonly reason: string }
  | { readonly kind: "cloudflare-worker"; readonly worker: ConnectorWorkerManifest; readonly dist: PackageDist };

/** Input passed to an optional data-plane readiness probe after Cloudflare deployment & privacy verification. */
export interface ConnectorReadinessProbeInput {
  readonly connector: string;
  readonly packageName: string;
  readonly version: string;
  readonly scriptName: string;
  readonly entrypoint: string;
  readonly readinessPath: string;
  readonly maybeDispatchNamespace: Option.Option<string>;
}

/** Result returned by a data-plane readiness probe. */
export type ConnectorReadinessProbeResult =
  | { readonly ok: true; readonly maybeReportedVersion: Option.Option<string> }
  | { readonly ok: false; readonly reason: string };

/** Internal readiness probe verifying that a newly deployed private connector Worker responds cleanly. */
export type ConnectorReadinessProbe = (input: ConnectorReadinessProbeInput) => Effect.Effect<ConnectorReadinessProbeResult, string>;

/** Configuration enabling automated private Cloudflare Worker deployment during package-index sync cycles. */
export interface CloudflareConnectorDeployConfig {
  readonly accountId: string;
  readonly apiToken: string;
  readonly apiBaseUrl: string;
  readonly maybeDispatchNamespace: Option.Option<string>;
  readonly maybeGatewayServiceName: Option.Option<string>;
  readonly maybeConnectorSecretsDbId: Option.Option<string>;
  readonly maybeReadinessProbe: Option.Option<ConnectorReadinessProbe>;
  readonly allowedTarballHosts: ReadonlyArray<string>;
}

/** Outcome of reconciling a single external Cloudflare Worker connector version against Cloudflare & D1. */
export type ConnectorDeployReconcileOutcome =
  | { readonly outcome: "unchanged"; readonly deployment: IndexedWorkerDeployment }
  | { readonly outcome: "deployed"; readonly deployment: IndexedWorkerDeployment }
  | { readonly outcome: "failed"; readonly reason: string; readonly maybePreviousDeployment: Option.Option<IndexedWorkerDeployment> };

const StoredDeploymentRowSchema = Schema.Struct({
  connector: Schema.String,
  package_name: Schema.String,
  script_name: Schema.String,
  entrypoint: Schema.String,
  dispatch_namespace: Schema.OptionFromNullOr(Schema.String),
  deployed_version: Schema.OptionFromNullOr(Schema.String),
  deployed_integrity: Schema.OptionFromNullOr(Schema.String),
  deployed_etag: Schema.OptionFromNullOr(Schema.String),
  deployed_at: Schema.OptionFromNullOr(Schema.Int),
  last_attempted_version: Schema.String,
  last_attempt_at: Schema.Int,
  status: Schema.Literals(["ready", "failed"]),
  last_error: Schema.OptionFromNullOr(Schema.String),
});
type StoredDeploymentRow = typeof StoredDeploymentRowSchema.Type;

const CloudflareErrorItemSchema = Schema.Struct({
  message: Schema.String,
});

const CloudflareEnvelopeSchema = Schema.Struct({
  success: Schema.Boolean,
  errors: Schema.OptionFromOptionalKey(Schema.Array(CloudflareErrorItemSchema)),
  result: Schema.OptionFromOptionalKey(Schema.Unknown),
});

const CloudflareScriptResultSchema = Schema.Struct({
  id: Schema.OptionFromOptionalKey(Schema.String),
  etag: Schema.OptionFromOptionalKey(Schema.String),
});

const CloudflareSubdomainResultSchema = Schema.Struct({
  enabled: Schema.Boolean,
  previews_enabled: Schema.OptionFromOptionalKey(Schema.Boolean),
});

const CloudflareSettingsResultSchema = Schema.Struct({
  routes: Schema.OptionFromOptionalKey(Schema.Array(Schema.Unknown)),
});

const GatewayReadinessPayloadSchema = Schema.Struct({
  ok: Schema.Boolean,
  version: Schema.OptionFromOptionalKey(Schema.String),
  reason: Schema.OptionFromOptionalKey(Schema.String),
});

/** Derives the canonical private Cloudflare Worker script name (`jive-connector-<slug>`) for a connector slug. */
export function connectorWorkerScriptName(connectorSlug: string): Option.Option<string> {
  if (!isValidConnectorSlug(connectorSlug)) {
    return Option.none();
  }
  const scriptName = `${CONNECTOR_WORKER_SCRIPT_PREFIX}${connectorSlug}`;
  if (scriptName.length > MAX_CLOUDFLARE_SCRIPT_NAME_LENGTH) {
    return Option.none();
  }
  return Option.some(scriptName);
}

function readConnectorBlock(maybeJive: Option.Option<unknown>): Option.Option<Record<string, unknown>> {
  if (Option.isNone(maybeJive) || !Predicate.isObject(maybeJive.value) || !Object.hasOwn(maybeJive.value, "connector")) {
    return Option.none();
  }
  const connectorBlock = maybeJive.value["connector"];
  return Predicate.isObject(connectorBlock) ? Option.some(connectorBlock) : Option.none();
}

function readOptionalStringProp(record: Record<string, unknown>, key: string): Option.Option<string> {
  if (!Object.hasOwn(record, key)) {
    return Option.none();
  }
  const value = record[key];
  return typeof value === "string" ? Option.some(value.trim()) : Option.none();
}

/**
 * Classifies a `jive-connector-*` package manifest into:
 * - `excluded-convex-component`: org-local Convex component (`runtime: "convex-component"` or `auth: "none"`), never deployed to Cloudflare.
 * - `cloudflare-worker`: valid external Cloudflare Worker connector with a verified `jive.connector.worker` & `dist` descriptor.
 * - `invalid-worker-manifest`: malformed `jive.connector.worker`, slug mismatch, or missing tarball metadata.
 * - `no-worker-manifest`: legacy Convex-component connector without a Worker descriptor (indexed normally, not deployed).
 */
export function classifyConnectorPackage(input: {
  readonly packageName: string;
  readonly maybeJive: Option.Option<unknown>;
  readonly maybeDist: Option.Option<unknown>;
}): ConnectorDeploymentClassification {
  const maybeConnectorBlock = readConnectorBlock(input.maybeJive);
  if (Option.isNone(maybeConnectorBlock)) {
    return { kind: "no-worker-manifest" };
  }
  const connectorBlock = maybeConnectorBlock.value;

  const maybeRuntime = readOptionalStringProp(connectorBlock, "runtime");
  const maybeAuth = readOptionalStringProp(connectorBlock, "auth");
  const maybeDeploymentTarget = readOptionalStringProp(connectorBlock, "deploymentTarget");

  // Org-local Convex components (e.g. `jive-connector-workpool-convex`) are ALWAYS excluded from Cloudflare Worker deployment.
  if (
    Option.exists(maybeRuntime, (value) => value === "convex-component") ||
    Option.exists(maybeDeploymentTarget, (value) => value === "convex-component") ||
    Option.exists(maybeAuth, (value) => value === "none")
  ) {
    return {
      kind: "excluded-convex-component",
      reason: "Org-local Convex component connector is excluded from Cloudflare Worker deployment",
    };
  }

  const hasRawWorker = Object.hasOwn(connectorBlock, "worker") && Option.isSome(Option.fromNullishOr(connectorBlock["worker"]));
  const declaresCloudflareRuntime = Option.exists(maybeRuntime, (value) => value === "cloudflare-worker");

  if (!hasRawWorker && !declaresCloudflareRuntime) {
    return { kind: "no-worker-manifest" };
  }
  if (!hasRawWorker) {
    return {
      kind: "invalid-worker-manifest",
      reason: `Package "${input.packageName}" declares runtime "cloudflare-worker" without a jive.connector.worker manifest`,
    };
  }

  const decodedWorker = Schema.decodeUnknownResult(ConnectorWorkerManifestSchema)(connectorBlock["worker"]);
  if (Result.isFailure(decodedWorker)) {
    return {
      kind: "invalid-worker-manifest",
      reason: decodedWorker.failure.message,
    };
  }
  const worker = decodedWorker.success;

  // Enforce strict package-to-slug binding so one npm package cannot overwrite another connector's Worker script.
  const expectedSlug = input.packageName.startsWith(CONNECTOR_WORKER_SCRIPT_PREFIX) ? input.packageName.slice(CONNECTOR_WORKER_SCRIPT_PREFIX.length) : "";
  if (worker.connector !== expectedSlug) {
    return {
      kind: "invalid-worker-manifest",
      reason: `Worker connector slug "${worker.connector}" does not match package "${input.packageName}" (expected "${expectedSlug}")`,
    };
  }
  if (Option.isNone(connectorWorkerScriptName(worker.connector))) {
    return {
      kind: "invalid-worker-manifest",
      reason: `Worker script name for connector "${worker.connector}" exceeds Cloudflare limits`,
    };
  }

  if (Option.isNone(input.maybeDist)) {
    return {
      kind: "invalid-worker-manifest",
      reason: `Package "${input.packageName}" is missing npm dist tarball metadata`,
    };
  }
  const decodedDist = Schema.decodeUnknownResult(PackageDistSchema)(input.maybeDist.value);
  if (Result.isFailure(decodedDist)) {
    return {
      kind: "invalid-worker-manifest",
      reason: `Invalid dist metadata for "${input.packageName}": ${decodedDist.failure.message}`,
    };
  }

  return {
    kind: "cloudflare-worker",
    worker,
    dist: decodedDist.success,
  };
}

function toIndexedWorkerDeployment(row: StoredDeploymentRow): Option.Option<IndexedWorkerDeployment> {
  if (Option.isNone(row.deployed_version) || Option.isNone(row.deployed_at)) {
    return Option.none();
  }
  return Option.some({
    scriptName: row.script_name,
    version: row.deployed_version.value,
    entrypoint: row.entrypoint,
    deployedAt: new Date(row.deployed_at.value).toISOString(),
    maybeDispatchNamespace: row.dispatch_namespace,
  });
}

/** Reads the previously verified deployed Worker state (if any) for a connector package from D1. */
export function readReadyConnectorDeployment(db: EdgeDb, packageName: string): Effect.Effect<Option.Option<IndexedWorkerDeployment>, string> {
  return Effect.map(
    db.queryFirst(
      `SELECT connector, package_name, script_name, entrypoint, dispatch_namespace,
              deployed_version, deployed_integrity, deployed_etag, deployed_at,
              last_attempted_version, last_attempt_at, status, last_error
       FROM connector_worker_deployments
       WHERE package_name = ?
       LIMIT 1`,
      [packageName],
      StoredDeploymentRowSchema,
    ),
    (maybeRow) => Option.flatMap(maybeRow, toIndexedWorkerDeployment),
  );
}

function readDeploymentRow(db: EdgeDb, connector: string): Effect.Effect<Option.Option<StoredDeploymentRow>, string> {
  return db.queryFirst(
    `SELECT connector, package_name, script_name, entrypoint, dispatch_namespace,
            deployed_version, deployed_integrity, deployed_etag, deployed_at,
            last_attempted_version, last_attempt_at, status, last_error
     FROM connector_worker_deployments
     WHERE connector = ?`,
    [connector],
    StoredDeploymentRowSchema,
  );
}

function recordDeploymentReady(
  db: EdgeDb,
  input: {
    readonly connector: string;
    readonly packageName: string;
    readonly scriptName: string;
    readonly entrypoint: string;
    readonly maybeDispatchNamespace: Option.Option<string>;
    readonly version: string;
    readonly maybeIntegrity: Option.Option<string>;
    readonly maybeEtag: Option.Option<string>;
    readonly nowMs: number;
  },
): Effect.Effect<void, string> {
  return Effect.asVoid(
    db.execute(
      `INSERT INTO connector_worker_deployments (
         connector, package_name, script_name, entrypoint, dispatch_namespace,
         deployed_version, deployed_integrity, deployed_etag, deployed_at,
         last_attempted_version, last_attempt_at, status, last_error
       )
       VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?, 'ready', NULL)
       ON CONFLICT (connector) DO UPDATE SET
         package_name = excluded.package_name,
         script_name = excluded.script_name,
         entrypoint = excluded.entrypoint,
         dispatch_namespace = excluded.dispatch_namespace,
         deployed_version = excluded.deployed_version,
         deployed_integrity = excluded.deployed_integrity,
         deployed_etag = excluded.deployed_etag,
         deployed_at = excluded.deployed_at,
         last_attempted_version = excluded.last_attempted_version,
         last_attempt_at = excluded.last_attempt_at,
         status = 'ready',
         last_error = NULL`,
      [
        input.connector,
        input.packageName,
        input.scriptName,
        input.entrypoint,
        Option.getOrElse(input.maybeDispatchNamespace, () => ""),
        input.version,
        Option.getOrElse(input.maybeIntegrity, () => ""),
        Option.getOrElse(input.maybeEtag, () => ""),
        input.nowMs,
        input.version,
        input.nowMs,
      ],
    ),
  );
}

function recordDeploymentFailure(
  db: EdgeDb,
  input: {
    readonly connector: string;
    readonly packageName: string;
    readonly scriptName: string;
    readonly entrypoint: string;
    readonly maybeDispatchNamespace: Option.Option<string>;
    readonly attemptedVersion: string;
    readonly nowMs: number;
    readonly reason: string;
  },
): Effect.Effect<void, string> {
  // Never overwrite `deployed_version`, `deployed_integrity`, `deployed_etag`, or `deployed_at` on failure.
  return Effect.asVoid(
    db.execute(
      `INSERT INTO connector_worker_deployments (
         connector, package_name, script_name, entrypoint, dispatch_namespace,
         deployed_version, deployed_integrity, deployed_etag, deployed_at,
         last_attempted_version, last_attempt_at, status, last_error
       )
       VALUES (?, ?, ?, ?, NULLIF(?, ''), NULL, NULL, NULL, NULL, ?, ?, 'failed', ?)
       ON CONFLICT (connector) DO UPDATE SET
         last_attempted_version = excluded.last_attempted_version,
         last_attempt_at = excluded.last_attempt_at,
         status = 'failed',
         last_error = excluded.last_error`,
      [
        input.connector,
        input.packageName,
        input.scriptName,
        input.entrypoint,
        Option.getOrElse(input.maybeDispatchNamespace, () => ""),
        input.attemptedVersion,
        input.nowMs,
        input.reason.slice(0, 1000),
      ],
    ),
  );
}

function moduleMimeType(path: string): string {
  if (path.endsWith(".js") || path.endsWith(".mjs")) {
    return "application/javascript+module";
  }
  if (path.endsWith(".wasm")) {
    return "application/wasm";
  }
  if (path.endsWith(".json")) {
    return "application/json";
  }
  return "text/plain";
}

function validateExtractedMainModule(moduleBytes: Uint8Array, mainModulePath: string, entrypoint: string): Effect.Effect<void, string> {
  if (moduleBytes.byteLength === 0) {
    return Effect.fail(`Extracted worker module "${mainModulePath}" is empty`);
  }
  let sourceText: string;
  try {
    sourceText = new TextDecoder("utf-8", { fatal: true }).decode(moduleBytes);
  } catch {
    return Effect.fail(`Extracted worker module "${mainModulePath}" is not valid UTF-8`);
  }
  if (!MODULE_EXPORT_PATTERN.test(sourceText)) {
    return Effect.fail(`Extracted worker module "${mainModulePath}" has no ES module export`);
  }
  if (entrypoint !== DEFAULT_WORKER_ENTRYPOINT && !sourceText.includes(entrypoint)) {
    return Effect.fail(`Extracted worker module "${mainModulePath}" does not reference declared entrypoint "${entrypoint}"`);
  }
  return Effect.void;
}

function parseCloudflareEnvelope(response: Response, operationLabel: string): Effect.Effect<Option.Option<unknown>, string> {
  return Effect.gen(function* () {
    const rawJson = yield* Effect.tryPromise({
      try: (): Promise<unknown> => response.json(),
      catch: (cause) => `${operationLabel} JSON parse failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });
    const maybeEnvelope = Schema.decodeUnknownOption(CloudflareEnvelopeSchema)(rawJson);
    if (Option.isNone(maybeEnvelope)) {
      return yield* Effect.fail(`${operationLabel} returned unexpected Cloudflare API payload (HTTP ${response.status})`);
    }
    const envelope = maybeEnvelope.value;
    if (!response.ok || !envelope.success) {
      const details = Option.match(envelope.errors, {
        onNone: () => `HTTP ${response.status}`,
        onSome: (errors) => (errors.length > 0 ? errors.map((item) => item.message).join("; ") : `HTTP ${response.status}`),
      });
      return yield* Effect.fail(`${operationLabel} failed: ${details}`);
    }
    return envelope.result;
  });
}

function buildWorkerMetadataPayload(input: {
  readonly worker: ConnectorWorkerManifest;
  readonly packageName: string;
  readonly version: string;
  readonly entrypoint: string;
  readonly deployConfig: CloudflareConnectorDeployConfig;
}): Record<string, unknown> {
  const bindings: Array<Record<string, unknown>> = [];
  if (Option.isSome(input.deployConfig.maybeGatewayServiceName)) {
    bindings.push({
      type: "service",
      name: "CONNECTOR_GATEWAY",
      service: input.deployConfig.maybeGatewayServiceName.value,
    });
  }
  if (Option.isSome(input.deployConfig.maybeConnectorSecretsDbId)) {
    bindings.push({
      type: "d1",
      name: "CONNECTOR_SECRETS_DB",
      id: input.deployConfig.maybeConnectorSecretsDbId.value,
    });
  }

  return {
    main_module: input.worker.mainModule,
    compatibility_date: input.worker.compatibilityDate,
    ...(Option.isSome(input.worker.compatibilityFlags) && input.worker.compatibilityFlags.value.length > 0
      ? { compatibility_flags: [...input.worker.compatibilityFlags.value] }
      : {}),
    ...(bindings.length > 0 ? { bindings } : {}),
    keep_bindings: ["secret_text", "durable_object_namespace"],
    tags: [
      "jive-connector",
      `connector:${input.worker.connector}`,
      `package:${input.packageName}`,
      `version:${input.version}`,
      `entrypoint:${input.entrypoint}`,
    ],
  };
}

function isAllowedTarballHost(tarballUrl: string, allowedHosts: ReadonlyArray<string>): boolean {
  if (!isSafeHttpsUrl(tarballUrl)) {
    return false;
  }
  const hostname = new URL(tarballUrl).hostname.toLowerCase();
  return allowedHosts.some((allowed) => allowed.toLowerCase() === hostname);
}

function deployAndVerifyWorker(input: {
  readonly fetchFn: EdgeFetch;
  readonly deployConfig: CloudflareConnectorDeployConfig;
  readonly packageName: string;
  readonly version: string;
  readonly worker: ConnectorWorkerManifest;
  readonly dist: PackageDist;
  readonly scriptName: string;
  readonly entrypoint: string;
  readonly readinessPath: string;
}): Effect.Effect<{ readonly maybeEtag: Option.Option<string> }, string> {
  return Effect.gen(function* () {
    // 1. Download npm tarball from an allowlisted HTTPS registry host and verify integrity + extract Worker ES modules.
    if (!isAllowedTarballHost(input.dist.tarball, input.deployConfig.allowedTarballHosts)) {
      return yield* Effect.fail(`Tarball host for "${input.dist.tarball}" is not in allowedTarballHosts`);
    }

    const tarballResponse = yield* Effect.tryPromise({
      try: () =>
        input.fetchFn(input.dist.tarball, {
          method: "GET",
          headers: { accept: "application/octet-stream" },
        }),
      catch: (cause) => `Tarball download failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });
    if (!tarballResponse.ok) {
      return yield* Effect.fail(`Tarball download returned HTTP ${tarballResponse.status}`);
    }

    const compressedBytes = yield* readBoundedResponseBytes(tarballResponse, MAX_TARBALL_COMPRESSED_BYTES);
    const additionalPaths = Option.getOrElse(input.worker.additionalModules, (): ReadonlyArray<string> => []);
    const allModulePaths = [input.worker.mainModule, ...additionalPaths.filter((path) => path !== input.worker.mainModule)];

    const extractedModules = yield* extractModulesFromTgz({
      compressedBytes,
      maybeIntegrity: input.dist.integrity,
      requestedPaths: allModulePaths,
    });

    const maybeMainBytes = Option.fromUndefinedOr(extractedModules.get(input.worker.mainModule));
    if (Option.isNone(maybeMainBytes)) {
      return yield* Effect.fail(`Missing main worker module "${input.worker.mainModule}"`);
    }
    yield* validateExtractedMainModule(maybeMainBytes.value, input.worker.mainModule, input.entrypoint);

    // 2. Upload ES module Worker via Cloudflare Workers Script Upload API (Dispatch Namespace or private account Worker).
    const apiBase = input.deployConfig.apiBaseUrl.replace(/\/+$/, "");
    const authHeaders = {
      authorization: `Bearer ${input.deployConfig.apiToken}`,
      accept: "application/json",
    };

    const formData = new FormData();
    const metadata = buildWorkerMetadataPayload({
      worker: input.worker,
      packageName: input.packageName,
      version: input.version,
      entrypoint: input.entrypoint,
      deployConfig: input.deployConfig,
    });
    formData.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }), "metadata.json");
    for (const modulePath of allModulePaths) {
      const maybeBytes = Option.fromUndefinedOr(extractedModules.get(modulePath));
      if (Option.isNone(maybeBytes)) {
        return yield* Effect.fail(`Missing extracted worker module "${modulePath}"`);
      }
      const copy = new Uint8Array(maybeBytes.value.byteLength);
      copy.set(maybeBytes.value);
      formData.append(modulePath, new Blob([copy], { type: moduleMimeType(modulePath) }), modulePath);
    }

    const encodedAccountId = encodeURIComponent(input.deployConfig.accountId);
    const encodedScriptName = encodeURIComponent(input.scriptName);
    const scriptUrl = Option.match(input.deployConfig.maybeDispatchNamespace, {
      onNone: () => `${apiBase}/accounts/${encodedAccountId}/workers/scripts/${encodedScriptName}`,
      onSome: (namespace) =>
        `${apiBase}/accounts/${encodedAccountId}/workers/dispatch/namespaces/${encodeURIComponent(namespace)}/scripts/${encodedScriptName}`,
    });

    const uploadResponse = yield* Effect.tryPromise({
      try: () =>
        input.fetchFn(scriptUrl, {
          method: "PUT",
          headers: authHeaders,
          body: formData,
        }),
      catch: (cause) => `Cloudflare script upload failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });
    const maybeUploadResult = yield* parseCloudflareEnvelope(uploadResponse, `Cloudflare upload ${input.scriptName}`);
    const maybeScriptInfo = Option.flatMap(maybeUploadResult, (value) => Schema.decodeUnknownOption(CloudflareScriptResultSchema)(value));
    const maybeEtag = Option.flatMap(maybeScriptInfo, (info) => info.etag);

    // 3. Enforce & verify private exposure (`workers_dev = false`, `preview_urls = false`, zero public routes).
    if (Option.isSome(input.deployConfig.maybeDispatchNamespace)) {
      // Workers inside a Dispatch Namespace cannot expose workers.dev, preview_urls, or public routes; confirm script presence.
      const verifyResponse = yield* Effect.tryPromise({
        try: () => input.fetchFn(scriptUrl, { method: "GET", headers: authHeaders }),
        catch: (cause) => `Cloudflare dispatch script verify failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      yield* parseCloudflareEnvelope(verifyResponse, `Cloudflare verify dispatch script ${input.scriptName}`);
    } else {
      const subdomainUrl = `${scriptUrl}/subdomain`;
      const disableSubdomainResponse = yield* Effect.tryPromise({
        try: () =>
          input.fetchFn(subdomainUrl, {
            method: "POST",
            headers: {
              ...authHeaders,
              "content-type": "application/json",
            },
            body: JSON.stringify({ enabled: false, previews_enabled: false }),
          }),
        catch: (cause) => `Cloudflare disable workers.dev subdomain failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      yield* parseCloudflareEnvelope(disableSubdomainResponse, `Cloudflare disable subdomain ${input.scriptName}`);

      const checkSubdomainResponse = yield* Effect.tryPromise({
        try: () => input.fetchFn(subdomainUrl, { method: "GET", headers: authHeaders }),
        catch: (cause) => `Cloudflare verify subdomain state failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      const maybeSubdomainResult = yield* parseCloudflareEnvelope(checkSubdomainResponse, `Cloudflare verify subdomain ${input.scriptName}`);
      const maybeSubdomain = Option.flatMap(maybeSubdomainResult, (value) => Schema.decodeUnknownOption(CloudflareSubdomainResultSchema)(value));
      if (Option.isNone(maybeSubdomain)) {
        return yield* Effect.fail(`Cloudflare subdomain check returned unexpected payload for ${input.scriptName}`);
      }
      if (maybeSubdomain.value.enabled || Option.exists(maybeSubdomain.value.previews_enabled, (enabled) => enabled)) {
        return yield* Effect.fail(`Private connector Worker "${input.scriptName}" still has workers_dev or preview_urls enabled after lockdown`);
      }

      const settingsResponse = yield* Effect.tryPromise({
        try: () => input.fetchFn(`${scriptUrl}/settings`, { method: "GET", headers: authHeaders }),
        catch: (cause) => `Cloudflare verify script settings failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      const maybeSettingsResult = yield* parseCloudflareEnvelope(settingsResponse, `Cloudflare verify settings ${input.scriptName}`);
      const maybeSettings = Option.flatMap(maybeSettingsResult, (value) => Schema.decodeUnknownOption(CloudflareSettingsResultSchema)(value));
      if (Option.isSome(maybeSettings) && Option.exists(maybeSettings.value.routes, (routes) => routes.length > 0)) {
        return yield* Effect.fail(`Private connector Worker "${input.scriptName}" has public routes attached`);
      }
    }

    // 4. Execute optional internal data-plane readiness probe (e.g. via Connector Gateway Service Binding / Dispatch Namespace).
    if (Option.isSome(input.deployConfig.maybeReadinessProbe)) {
      const probeResult = yield* input.deployConfig.maybeReadinessProbe.value({
        connector: input.worker.connector,
        packageName: input.packageName,
        version: input.version,
        scriptName: input.scriptName,
        entrypoint: input.entrypoint,
        readinessPath: input.readinessPath,
        maybeDispatchNamespace: input.deployConfig.maybeDispatchNamespace,
      });
      if (!probeResult.ok) {
        return yield* Effect.fail(`Connector readiness probe failed for ${input.scriptName}@${input.version}: ${probeResult.reason}`);
      }
      if (Option.isSome(probeResult.maybeReportedVersion) && probeResult.maybeReportedVersion.value !== input.version) {
        return yield* Effect.fail(
          `Connector readiness probe version mismatch for ${input.scriptName}: expected "${input.version}", got "${probeResult.maybeReportedVersion.value}"`,
        );
      }
    }

    return { maybeEtag };
  });
}

function isSameOption(maybeLeft: Option.Option<string>, maybeRight: Option.Option<string>): boolean {
  if (Option.isNone(maybeLeft) && Option.isNone(maybeRight)) {
    return true;
  }
  if (Option.isSome(maybeLeft) && Option.isSome(maybeRight)) {
    return maybeLeft.value === maybeRight.value;
  }
  return false;
}

/**
 * Reconciles one external Cloudflare Worker connector against D1 state and Cloudflare's Workers API.
 * - Skips deployment when the exact version + target namespace is already marked `ready` in D1.
 * - Deploys, enforces private exposure (`workers_dev = false`, `preview_urls = false`, zero public routes),
 *   and executes readiness checks before recording `deployed_version` in D1 or returning the new version.
 * - Preserves any previously verified `deployed_version` on failure so `jive-sh/package-index` never advertises an unready Worker.
 */
export function reconcileConnectorWorkerDeployment(input: {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly deployConfig: CloudflareConnectorDeployConfig;
  readonly packageName: string;
  readonly version: string;
  readonly worker: ConnectorWorkerManifest;
  readonly dist: PackageDist;
  readonly nowMs: number;
}): Effect.Effect<ConnectorDeployReconcileOutcome, string> {
  return Effect.gen(function* () {
    const maybeScriptName = connectorWorkerScriptName(input.worker.connector);
    if (Option.isNone(maybeScriptName)) {
      return {
        outcome: "failed",
        reason: `Invalid connector script name for "${input.worker.connector}"`,
        maybePreviousDeployment: Option.none(),
      };
    }
    const scriptName = maybeScriptName.value;
    const entrypoint = Option.getOrElse(input.worker.entrypoint, () => DEFAULT_WORKER_ENTRYPOINT);
    const readinessPath = Option.getOrElse(input.worker.readinessPath, () => DEFAULT_WORKER_READINESS_PATH);

    const maybeExistingRow = yield* readDeploymentRow(input.db, input.worker.connector);
    const maybePreviousDeployment = Option.flatMap(maybeExistingRow, toIndexedWorkerDeployment);

    // Skip deploy if this exact version + integrity + dispatch namespace is already live and ready in D1.
    if (Option.isSome(maybeExistingRow) && Option.isSome(maybePreviousDeployment)) {
      const existing = maybeExistingRow.value;
      const sameVersion = Option.exists(existing.deployed_version, (value) => value === input.version);
      const sameNamespace = isSameOption(existing.dispatch_namespace, input.deployConfig.maybeDispatchNamespace);
      const sameEntrypoint = existing.entrypoint === entrypoint;
      const sameIntegrity = Option.match(input.dist.integrity, {
        onNone: () => true,
        onSome: (integrity) => Option.exists(existing.deployed_integrity, (value) => value === integrity),
      });

      if (existing.status === "ready" && sameVersion && sameNamespace && sameEntrypoint && sameIntegrity) {
        return {
          outcome: "unchanged",
          deployment: maybePreviousDeployment.value,
        };
      }
    }

    const deployOutcome = yield* pipe(
      deployAndVerifyWorker({
        fetchFn: input.fetchFn,
        deployConfig: input.deployConfig,
        packageName: input.packageName,
        version: input.version,
        worker: input.worker,
        dist: input.dist,
        scriptName,
        entrypoint,
        readinessPath,
      }),
      Effect.map((result) => ({ ok: true as const, maybeEtag: result.maybeEtag })),
      Effect.catch((reason) => Effect.succeed({ ok: false as const, reason })),
    );

    if (!deployOutcome.ok) {
      yield* recordDeploymentFailure(input.db, {
        connector: input.worker.connector,
        packageName: input.packageName,
        scriptName,
        entrypoint,
        maybeDispatchNamespace: input.deployConfig.maybeDispatchNamespace,
        attemptedVersion: input.version,
        nowMs: input.nowMs,
        reason: deployOutcome.reason,
      });
      return {
        outcome: "failed",
        reason: deployOutcome.reason,
        maybePreviousDeployment,
      };
    }

    yield* recordDeploymentReady(input.db, {
      connector: input.worker.connector,
      packageName: input.packageName,
      scriptName,
      entrypoint,
      maybeDispatchNamespace: input.deployConfig.maybeDispatchNamespace,
      version: input.version,
      maybeIntegrity: input.dist.integrity,
      maybeEtag: deployOutcome.maybeEtag,
      nowMs: input.nowMs,
    });

    return {
      outcome: "deployed",
      deployment: {
        scriptName,
        version: input.version,
        entrypoint,
        deployedAt: new Date(input.nowMs).toISOString(),
        maybeDispatchNamespace: input.deployConfig.maybeDispatchNamespace,
      },
    };
  });
}

/**
 * Creates a {@link ConnectorReadinessProbe} that asks the Connector Gateway Worker's internal readiness endpoint
 * (over either a Cloudflare Service Binding `Fetcher` or authenticated internal HTTPS fetch) to probe the newly
 * deployed private connector Worker.
 */
export function createGatewayReadinessProbe(input: {
  readonly fetchFn: EdgeFetch;
  readonly readinessEndpointUrl: string;
  readonly maybeInternalToken: Option.Option<string>;
}): ConnectorReadinessProbe {
  return (probeInput) =>
    Effect.gen(function* () {
      const headers: Record<string, string> = {
        "content-type": "application/json",
        accept: "application/json",
        ...(Option.isSome(input.maybeInternalToken) ? { authorization: `Bearer ${input.maybeInternalToken.value}` } : {}),
      };

      const response = yield* Effect.tryPromise({
        try: () =>
          input.fetchFn(input.readinessEndpointUrl, {
            method: "POST",
            headers,
            body: JSON.stringify({
              connector: probeInput.connector,
              packageName: probeInput.packageName,
              version: probeInput.version,
              scriptName: probeInput.scriptName,
              entrypoint: probeInput.entrypoint,
              readinessPath: probeInput.readinessPath,
              ...(Option.isSome(probeInput.maybeDispatchNamespace) ? { dispatchNamespace: probeInput.maybeDispatchNamespace.value } : {}),
            }),
          }),
        catch: (cause) => `Gateway readiness probe request failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });

      if (!response.ok) {
        return {
          ok: false,
          reason: `Gateway readiness probe returned HTTP ${response.status}`,
        };
      }

      const rawBody = yield* Effect.tryPromise({
        try: (): Promise<unknown> => response.json(),
        catch: (cause) => `Gateway readiness probe JSON parse failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });

      const maybePayload = Schema.decodeUnknownOption(GatewayReadinessPayloadSchema)(rawBody);
      if (Option.isNone(maybePayload)) {
        return {
          ok: false,
          reason: "Gateway readiness probe returned unexpected payload",
        };
      }
      if (!maybePayload.value.ok) {
        return {
          ok: false,
          reason: Option.getOrElse(maybePayload.value.reason, () => "readiness check returned ok=false"),
        };
      }
      return {
        ok: true,
        maybeReportedVersion: maybePayload.value.version,
      };
    });
}
