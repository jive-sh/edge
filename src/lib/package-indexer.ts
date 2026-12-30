import { Array as Arr, Effect, Option, Predicate, Result, Schema, pipe } from "effect";
import { type EdgeFetch, base64ToUtf8, isValidConnectorSlug, utf8ToBase64 } from "./common";
import type { EdgeDb } from "./d1";
import { type IpAllowlistFeedVerify, type WebhookIngressDescriptor, WebhookIngressDescriptorSchema, extractJsonDotPath } from "./ingress-rules";

/** Public npm replication endpoint walked by the Jive package indexer. */
export const DEFAULT_NPM_REPLICATION_URL = "https://replicate.npmjs.com/registry/_all_docs";

/** Public npm registry base URL for fetching latest package manifests. */
export const DEFAULT_NPM_REGISTRY_URL = "https://registry.npmjs.org";

/** Default GitHub repository hosting canonical `index.json`. */
export const DEFAULT_PACKAGE_INDEX_REPO = "jive-sh/package-index";

/** GitHub REST API base URL. */
export const DEFAULT_GITHUB_API_URL = "https://api.github.com";

const REPLICATION_PAGE_SIZE = 100;

/** Package naming conventions migrated from `@jive-sh/server/convex/packageIndex.ts`. */
export const PACKAGE_CONVENTIONS = [
  { prefix: "jive-abstract-", kind: "abstraction" },
  { prefix: "jive-connector-", kind: "connector" },
  { prefix: "jive-resource-provider-", kind: "resource-provider" },
  { prefix: "jive-agentic-workflow-", kind: "workflow" },
] as const;

export type PackageKind = (typeof PACKAGE_CONVENTIONS)[number]["kind"];

const NamePageSchema = Schema.Struct({ rows: Schema.Array(Schema.Unknown) });
const NameRowSchema = Schema.Struct({ id: Schema.String });

const PackageLatestManifestSchema = Schema.Struct({
  name: Schema.NonEmptyString,
  version: Schema.NonEmptyString,
  description: Schema.OptionFromOptionalKey(Schema.String),
  jive: Schema.OptionFromOptionalKey(Schema.Unknown),
});

const ExistingRuleRowSchema = Schema.Struct({
  connector: Schema.String,
  descriptor_json: Schema.String,
});

const IpCacheTimestampRowSchema = Schema.Struct({
  fetched_at: Schema.Int,
  refresh_interval_seconds: Schema.Int,
});

const GitHubContentsFileSchema = Schema.Struct({
  sha: Schema.NonEmptyString,
  content: Schema.String,
});

/** Single entry published inside `jive-sh/package-index/index.json`. */
export interface IndexedPackageEntry {
  readonly name: string;
  readonly kind: PackageKind;
  readonly version: string;
  readonly description: string;
  readonly npmUrl: string;
  readonly hasWebhookIngress: boolean;
}

/** Canonical document schema for `jive-sh/package-index/index.json`. */
export interface CanonicalPackageIndexDocument {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly packages: ReadonlyArray<IndexedPackageEntry>;
}

const CanonicalComparableSchema = Schema.Struct({
  schemaVersion: Schema.Literal(1),
  packages: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      kind: Schema.Literals(["abstraction", "connector", "resource-provider", "workflow"]),
      version: Schema.String,
      description: Schema.String,
      npmUrl: Schema.String,
      hasWebhookIngress: Schema.Boolean,
    }),
  ),
});

/** Summary returned after a package-index sync cycle completes. */
export interface PackageIndexCycleResult {
  readonly discoveredCount: number;
  readonly indexedCount: number;
  readonly rulesUpserted: number;
  readonly invalidDescriptors: ReadonlyArray<{ readonly packageName: string; readonly reason: string }>;
  readonly feedsRefreshed: number;
  readonly feedErrors: ReadonlyArray<{ readonly feedUrl: string; readonly reason: string }>;
  readonly indexCommitted: boolean;
}

/** Configuration for `runPackageIndexCycle`. */
export interface PackageIndexCycleConfig {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly nowMs: number;
  readonly replicationUrl: string;
  readonly registryUrl: string;
  readonly githubApiUrl: string;
  readonly packageIndexRepo: string;
  readonly maybeGithubToken: Option.Option<string>;
}

/** Returns the Jive package kind implied by a public npm package name, or `Option.none()`. */
export function kindOfPublicPackage(name: string): Option.Option<PackageKind> {
  return Option.map(
    Arr.findFirst(PACKAGE_CONVENTIONS, ({ prefix }) => name.startsWith(prefix) && name.length > prefix.length),
    ({ kind }) => kind,
  );
}

/** Validates one ordered page returned by `replicate.npmjs.com/_all_docs`. */
export function namesOnReplicationPage(
  page: unknown,
  input: { readonly prefix: string; readonly start: string },
): Effect.Effect<ReadonlyArray<string>, string> {
  const decoded = Schema.decodeUnknownResult(NamePageSchema)(page);
  if (Result.isFailure(decoded)) {
    return Effect.fail(`npm name range ${input.prefix} was missing its rows`);
  }
  const names: Array<string> = [];
  for (const row of decoded.success.rows) {
    const maybeRow = Schema.decodeUnknownOption(NameRowSchema)(row);
    if (Option.isNone(maybeRow)) {
      return Effect.fail(`npm name range ${input.prefix} returned keys outside its ordered range`);
    }
    names.push(maybeRow.value.id);
  }
  const isOrdered = names.every(
    (name, index) =>
      name.startsWith(input.prefix) &&
      name >= input.start &&
      Option.match(Arr.get(names, index - 1), {
        onNone: () => true,
        onSome: (previous) => name > previous,
      }),
  );
  if (!isOrdered) {
    return Effect.fail(`npm name range ${input.prefix} returned keys outside its ordered range`);
  }
  return Effect.succeed(names);
}

/** Walks all npm package names for a single Jive prefix using inclusive cursor pagination. */
export function walkNpmPrefixRange(fetchFn: EdgeFetch, replicationUrl: string, prefix: string): Effect.Effect<ReadonlyArray<string>, string> {
  return Effect.gen(function* () {
    const end = `${prefix.slice(0, -1)}.`;
    let start = prefix;
    let continued = false;
    const collected: Array<string> = [];

    for (;;) {
      const url = new URL(replicationUrl);
      url.search = new URLSearchParams({
        startkey: JSON.stringify(start),
        endkey: JSON.stringify(end),
        inclusive_end: "false",
        limit: String(REPLICATION_PAGE_SIZE),
      }).toString();

      const response = yield* Effect.tryPromise({
        try: () =>
          fetchFn(url.toString(), {
            method: "GET",
            headers: { "npm-replication-opt-in": "true" },
            redirect: "error",
          }),
        catch: (cause) => `npm name range ${prefix} fetch failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      if (!response.ok) {
        return yield* Effect.fail(`npm name range ${prefix} returned HTTP ${response.status}`);
      }

      const payload = yield* Effect.tryPromise({
        try: (): Promise<unknown> => response.json(),
        catch: (cause) => `npm name range ${prefix} JSON parse failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });

      const found = yield* namesOnReplicationPage(payload, { prefix, start });
      const names = found.filter((name) => name !== start);
      collected.push(...names);

      const maybeLast = Arr.last(found);
      if (Option.isNone(maybeLast) || (continued && maybeLast.value === start)) {
        return collected;
      }
      start = maybeLast.value;
      continued = true;
    }
  });
}

/** Walks all Jive package prefixes across npm replication and returns sorted unique package names. */
export function walkAllJivePackageNames(
  fetchFn: EdgeFetch,
  replicationUrl: string = DEFAULT_NPM_REPLICATION_URL,
): Effect.Effect<ReadonlyArray<string>, string> {
  return Effect.gen(function* () {
    const seen = new Set<string>();
    for (const { prefix } of PACKAGE_CONVENTIONS) {
      const names = yield* walkNpmPrefixRange(fetchFn, replicationUrl, prefix);
      for (const name of names) {
        if (Option.isSome(kindOfPublicPackage(name))) {
          seen.add(name);
        }
      }
    }
    return [...seen].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
  });
}

function extractRawWebhookIngress(maybeJive: Option.Option<unknown>): {
  readonly maybeConnectorSlug: Option.Option<string>;
  readonly maybeRawIngress: Option.Option<unknown>;
} {
  if (Option.isNone(maybeJive) || !Predicate.isObject(maybeJive.value)) {
    return { maybeConnectorSlug: Option.none(), maybeRawIngress: Option.none() };
  }
  const jiveBlock = maybeJive.value;
  if (!Object.hasOwn(jiveBlock, "connector")) {
    return { maybeConnectorSlug: Option.none(), maybeRawIngress: Option.none() };
  }
  const connectorBlock = jiveBlock["connector"];
  if (!Predicate.isObject(connectorBlock)) {
    return { maybeConnectorSlug: Option.none(), maybeRawIngress: Option.none() };
  }
  let maybeConnectorSlug: Option.Option<string> = Option.none();
  const maybeSlugCandidate = Option.orElse(Object.hasOwn(connectorBlock, "slug") ? Option.fromUndefinedOr(connectorBlock["slug"]) : Option.none(), () =>
    Object.hasOwn(connectorBlock, "name") ? Option.fromUndefinedOr(connectorBlock["name"]) : Option.none(),
  );
  if (Option.isSome(maybeSlugCandidate) && typeof maybeSlugCandidate.value === "string" && isValidConnectorSlug(maybeSlugCandidate.value)) {
    maybeConnectorSlug = Option.some(maybeSlugCandidate.value);
  }
  const maybeRawIngress = Object.hasOwn(connectorBlock, "webhookIngress") ? Option.fromNullishOr(connectorBlock["webhookIngress"]) : Option.none();
  return { maybeConnectorSlug, maybeRawIngress };
}

function deriveConnectorSlug(packageName: string, maybeExplicitSlug: Option.Option<string>): Option.Option<string> {
  if (Option.isSome(maybeExplicitSlug) && isValidConnectorSlug(maybeExplicitSlug.value)) {
    return maybeExplicitSlug;
  }
  const prefix = "jive-connector-";
  if (packageName.startsWith(prefix)) {
    const derived = packageName.slice(prefix.length);
    if (isValidConnectorSlug(derived)) {
      return Option.some(derived);
    }
  }
  return Option.none();
}

/** Builds a deterministic, sorted JSON string for `jive-sh/package-index/index.json`. */
export function serializeCanonicalIndexDocument(packages: ReadonlyArray<IndexedPackageEntry>, updatedAtIso: string): string {
  const sorted = [...packages].sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  const document: CanonicalPackageIndexDocument = {
    schemaVersion: 1,
    updatedAt: updatedAtIso,
    packages: sorted.map((entry) => ({
      name: entry.name,
      kind: entry.kind,
      version: entry.version,
      description: entry.description,
      npmUrl: entry.npmUrl,
      hasWebhookIngress: entry.hasWebhookIngress,
    })),
  };
  return `${JSON.stringify(document, (_key, value: unknown) => value, 2)}\n`;
}

/** Compares canonical package lists to decide whether `index.json` actually changed since the last commit. */
export function hasPackageIndexChanged(existingJsonText: string, nextPackages: ReadonlyArray<IndexedPackageEntry>): boolean {
  const maybeParsed = Schema.decodeUnknownOption(Schema.fromJsonString(CanonicalComparableSchema))(existingJsonText);
  if (Option.isNone(maybeParsed)) {
    return true;
  }
  const sortedNext = [...nextPackages]
    .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0))
    .map((entry) => ({
      name: entry.name,
      kind: entry.kind,
      version: entry.version,
      description: entry.description,
      npmUrl: entry.npmUrl,
      hasWebhookIngress: entry.hasWebhookIngress,
    }));
  const currentCanonical = JSON.stringify({
    schemaVersion: maybeParsed.value.schemaVersion,
    packages: maybeParsed.value.packages,
  });
  const nextCanonical = JSON.stringify({
    schemaVersion: 1,
    packages: sortedNext,
  });
  return currentCanonical !== nextCanonical;
}

/** Refreshes all due `ip-allowlist-feed` URLs into D1 `ip_allowlist_cache`. */
export function syncIpAllowlistFeeds(input: {
  readonly db: EdgeDb;
  readonly fetchFn: EdgeFetch;
  readonly feeds: ReadonlyArray<IpAllowlistFeedVerify>;
  readonly nowMs: number;
}): Effect.Effect<{ readonly refreshed: number; readonly errors: ReadonlyArray<{ readonly feedUrl: string; readonly reason: string }> }, string> {
  return Effect.gen(function* () {
    const uniqueFeeds = new Map<string, IpAllowlistFeedVerify>();
    for (const feed of input.feeds) {
      if (!uniqueFeeds.has(feed.feedUrl)) {
        uniqueFeeds.set(feed.feedUrl, feed);
      }
    }

    let refreshed = 0;
    const errors: Array<{ readonly feedUrl: string; readonly reason: string }> = [];

    for (const feed of uniqueFeeds.values()) {
      const maybeCached = yield* input.db.queryFirst(
        "SELECT fetched_at, refresh_interval_seconds FROM ip_allowlist_cache WHERE feed_url = ?",
        [feed.feedUrl],
        IpCacheTimestampRowSchema,
      );
      if (Option.isSome(maybeCached)) {
        const ageMs = input.nowMs - maybeCached.value.fetched_at;
        const intervalMs = Math.min(maybeCached.value.refresh_interval_seconds, feed.refreshIntervalSeconds) * 1000;
        if (ageMs >= 0 && ageMs < intervalMs) {
          continue;
        }
      }

      const fetchOutcome = yield* pipe(
        Effect.tryPromise({
          try: async () => {
            const response = await input.fetchFn(feed.feedUrl, {
              method: "GET",
              headers: {
                accept: "application/json",
                "user-agent": "jive-edge-package-indexer",
              },
            });
            if (!response.ok) {
              throw new Error(`HTTP ${response.status}`);
            }
            const json: unknown = await response.json();
            return json;
          },
          catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
        }),
        Effect.map((json) => ({ ok: true as const, json })),
        Effect.catch((reason) => Effect.succeed({ ok: false as const, reason })),
      );

      if (!fetchOutcome.ok) {
        errors.push({ feedUrl: feed.feedUrl, reason: fetchOutcome.reason });
        continue;
      }

      const maybeExtracted = extractJsonDotPath(fetchOutcome.json, feed.jsonPath);
      const maybeCidrs = Option.flatMap(maybeExtracted, (value) => Schema.decodeUnknownOption(Schema.Array(Schema.NonEmptyString))(value));
      if (Option.isNone(maybeCidrs)) {
        errors.push({ feedUrl: feed.feedUrl, reason: `Feed JSON path "${feed.jsonPath}" did not yield a string array` });
        continue;
      }

      const cidrsJson = JSON.stringify(maybeCidrs.value);
      yield* input.db.execute(
        `INSERT INTO ip_allowlist_cache (feed_url, cidrs_json, fetched_at, refresh_interval_seconds)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (feed_url) DO UPDATE SET
           cidrs_json = excluded.cidrs_json,
           fetched_at = excluded.fetched_at,
           refresh_interval_seconds = excluded.refresh_interval_seconds`,
        [feed.feedUrl, cidrsJson, input.nowMs, feed.refreshIntervalSeconds],
      );
      refreshed++;
    }

    return { refreshed, errors };
  });
}

function commitIndexIfChanged(input: {
  readonly fetchFn: EdgeFetch;
  readonly githubApiUrl: string;
  readonly packageIndexRepo: string;
  readonly githubToken: string;
  readonly packages: ReadonlyArray<IndexedPackageEntry>;
  readonly nowMs: number;
}): Effect.Effect<boolean, string> {
  return Effect.gen(function* () {
    const apiBase = input.githubApiUrl.replace(/\/+$/, "");
    const contentsUrl = `${apiBase}/repos/${input.packageIndexRepo}/contents/index.json`;
    const commonHeaders = {
      authorization: `Bearer ${input.githubToken}`,
      accept: "application/vnd.github+json",
      "user-agent": "jive-edge-package-indexer",
    };

    const existingResponse = yield* Effect.tryPromise({
      try: () => input.fetchFn(contentsUrl, { method: "GET", headers: commonHeaders }),
      catch: (cause) => `GitHub GET index.json failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });

    let maybeExistingSha: Option.Option<string> = Option.none();
    if (existingResponse.status === 200) {
      const existingPayload = yield* Effect.tryPromise({
        try: (): Promise<unknown> => existingResponse.json(),
        catch: (cause) => `GitHub GET index.json parse failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
      const maybeFile = Schema.decodeUnknownOption(GitHubContentsFileSchema)(existingPayload);
      if (Option.isNone(maybeFile)) {
        return yield* Effect.fail("GitHub Contents API returned unexpected payload for index.json");
      }
      maybeExistingSha = Option.some(maybeFile.value.sha);
      const maybeDecodedText = base64ToUtf8(maybeFile.value.content);
      if (Option.isSome(maybeDecodedText) && !hasPackageIndexChanged(maybeDecodedText.value, input.packages)) {
        return false;
      }
    } else if (existingResponse.status !== 404) {
      return yield* Effect.fail(`GitHub GET index.json returned HTTP ${existingResponse.status}`);
    }

    const updatedAtIso = new Date(input.nowMs).toISOString();
    const nextContent = serializeCanonicalIndexDocument(input.packages, updatedAtIso);
    const bodyPayload = Option.match(maybeExistingSha, {
      onNone: () => ({
        message: `chore(package-index): update index.json (${input.packages.length} packages)`,
        content: utf8ToBase64(nextContent),
      }),
      onSome: (sha) => ({
        message: `chore(package-index): update index.json (${input.packages.length} packages)`,
        content: utf8ToBase64(nextContent),
        sha,
      }),
    });

    const putResponse = yield* Effect.tryPromise({
      try: () =>
        input.fetchFn(contentsUrl, {
          method: "PUT",
          headers: {
            ...commonHeaders,
            "content-type": "application/json",
          },
          body: JSON.stringify(bodyPayload),
        }),
      catch: (cause) => `GitHub PUT index.json failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });

    if (!putResponse.ok) {
      return yield* Effect.fail(`GitHub PUT index.json returned HTTP ${putResponse.status}`);
    }

    return true;
  });
}

/**
 * Runs a full package-index sync cycle:
 * 1. Walks npm replication for all Jive package prefixes.
 * 2. Fetches each package's `latest` manifest from `registry.npmjs.org`.
 * 3. Validates any `jive.connector.webhookIngress` via Effect Schema and upserts valid rules into D1 `connector_ingress_rules`.
 * 4. Refreshes all due `ip-allowlist-feed` URLs into D1 `ip_allowlist_cache`.
 * 5. Commits deterministic `index.json` to `jive-sh/package-index` ONLY when content actually differs.
 */
export function runPackageIndexCycle(config: PackageIndexCycleConfig): Effect.Effect<PackageIndexCycleResult, string> {
  return Effect.gen(function* () {
    const names = yield* walkAllJivePackageNames(config.fetchFn, config.replicationUrl);
    const registryBase = config.registryUrl.replace(/\/+$/, "");

    const indexedPackages: Array<IndexedPackageEntry> = [];
    const invalidDescriptors: Array<{ readonly packageName: string; readonly reason: string }> = [];
    const declaredFeeds: Array<IpAllowlistFeedVerify> = [];
    let rulesUpserted = 0;

    for (const packageName of names) {
      const maybeKind = kindOfPublicPackage(packageName);
      if (Option.isNone(maybeKind)) {
        continue;
      }

      const manifestOutcome = yield* pipe(
        Effect.tryPromise({
          try: async () => {
            const response = await config.fetchFn(`${registryBase}/${encodeURIComponent(packageName)}/latest`, {
              method: "GET",
              headers: { accept: "application/json" },
            });
            if (!response.ok) {
              throw new Error(`HTTP ${response.status}`);
            }
            const json: unknown = await response.json();
            return json;
          },
          catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
        }),
        Effect.map((json) => ({ ok: true as const, json })),
        Effect.catch((reason) => Effect.succeed({ ok: false as const, reason })),
      );

      if (!manifestOutcome.ok) {
        continue;
      }

      const maybeManifest = Schema.decodeUnknownOption(PackageLatestManifestSchema)(manifestOutcome.json);
      if (Option.isNone(maybeManifest)) {
        continue;
      }
      const manifest = maybeManifest.value;
      const { maybeConnectorSlug, maybeRawIngress } = extractRawWebhookIngress(manifest.jive);

      let hasValidIngress = false;
      if (Option.isSome(maybeRawIngress)) {
        const decodedDescriptor = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)(maybeRawIngress.value);
        if (Result.isFailure(decodedDescriptor)) {
          invalidDescriptors.push({
            packageName,
            reason: decodedDescriptor.failure.message,
          });
        } else {
          const maybeSlug = deriveConnectorSlug(packageName, maybeConnectorSlug);
          if (Option.isNone(maybeSlug)) {
            invalidDescriptors.push({
              packageName,
              reason: "Unable to derive a valid connector slug for webhookIngress descriptor",
            });
          } else {
            const descriptor: WebhookIngressDescriptor = decodedDescriptor.success;
            yield* config.db.execute(
              `INSERT INTO connector_ingress_rules (connector, descriptor_json, package_name, package_version, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (connector) DO UPDATE SET
                 descriptor_json = excluded.descriptor_json,
                 package_name = excluded.package_name,
                 package_version = excluded.package_version,
                 updated_at = excluded.updated_at`,
              [maybeSlug.value, JSON.stringify(maybeRawIngress.value), manifest.name, manifest.version, config.nowMs],
            );
            rulesUpserted++;
            hasValidIngress = true;
            if (descriptor.edgeVerify.type === "ip-allowlist-feed") {
              declaredFeeds.push(descriptor.edgeVerify);
            }
          }
        }
      }

      indexedPackages.push({
        name: manifest.name,
        kind: maybeKind.value,
        version: manifest.version,
        description: Option.getOrElse(manifest.description, () => ""),
        npmUrl: `https://www.npmjs.com/package/${encodeURIComponent(manifest.name)}`,
        hasWebhookIngress: hasValidIngress,
      });
    }

    // Also include any feeds declared by previously stored connector_ingress_rules in D1.
    const existingRules = yield* config.db.queryAll("SELECT connector, descriptor_json FROM connector_ingress_rules", [], ExistingRuleRowSchema);
    for (const ruleRow of existingRules) {
      const maybeDecoded = Schema.decodeUnknownOption(Schema.fromJsonString(WebhookIngressDescriptorSchema))(ruleRow.descriptor_json);
      if (Option.isSome(maybeDecoded) && maybeDecoded.value.edgeVerify.type === "ip-allowlist-feed") {
        declaredFeeds.push(maybeDecoded.value.edgeVerify);
      }
    }

    const feedSync = yield* syncIpAllowlistFeeds({
      db: config.db,
      fetchFn: config.fetchFn,
      feeds: declaredFeeds,
      nowMs: config.nowMs,
    });

    const indexCommitted = Option.isSome(config.maybeGithubToken)
      ? yield* commitIndexIfChanged({
          fetchFn: config.fetchFn,
          githubApiUrl: config.githubApiUrl,
          packageIndexRepo: config.packageIndexRepo,
          githubToken: config.maybeGithubToken.value,
          packages: indexedPackages,
          nowMs: config.nowMs,
        })
      : false;

    return {
      discoveredCount: names.length,
      indexedCount: indexedPackages.length,
      rulesUpserted,
      invalidDescriptors,
      feedsRefreshed: feedSync.refreshed,
      feedErrors: feedSync.errors,
      indexCommitted,
    };
  });
}
