import * as Cloudflare from "@alchemy.run/cloudflare";
import { Config, Effect, Option } from "effect";
import { createCloudflareStack, registerDiscoveredWorkers } from "jive-abstract-backend-cloudflare";
import { DEFAULT_JIVE_SERVER_ORIGIN, OUTBOX_DRAIN_CRON, PACKAGE_INDEXER_CRON, resolveEdgeCustomDomain } from "./src/workers/jive-edge";

export default createCloudflareStack(
  "jive-edge",
  Effect.gen(function* () {
    const db = yield* Cloudflare.D1.Database("EdgeDb", {
      name: "jive-edge-db",
      migrations: "./migrations",
    });

    const maybeRoutesToken = yield* Config.option(Config.Redacted("EDGE_ROUTES_TOKEN"));
    const maybeInternalToken = yield* Config.option(Config.Redacted("EDGE_INTERNAL_TOKEN"));
    const maybePackageIndexGithubToken = yield* Config.option(Config.Redacted("PACKAGE_INDEX_GITHUB_TOKEN"));
    const maybeLegacyGithubToken = yield* Config.option(Config.Redacted("GITHUB_TOKEN"));
    const maybeGithubToken = Option.orElse(maybePackageIndexGithubToken, () => maybeLegacyGithubToken);
    const maybeAlertOwner = yield* Config.option(Config.String("OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID"));
    const maybeOutOfBandAlertExpoTokens = yield* Config.option(Config.Redacted("OUT_OF_BAND_ALERT_EXPO_TOKENS"));
    const maybeOutOfBandAlertExpoAccessToken = yield* Config.option(Config.Redacted("OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN"));
    const maybeOutOfBandAlertExpoUrl = yield* Config.option(Config.String("OUT_OF_BAND_ALERT_EXPO_URL"));
    const maybeOutOfBandAlertExpoChannelId = yield* Config.option(Config.String("OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID"));
    const maybeEdgeZoneId = yield* Config.option(Config.String("EDGE_CLOUDFLARE_ZONE_ID"));
    const maybeCloudflareZoneId = yield* Config.option(Config.String("CLOUDFLARE_ZONE_ID"));
    const maybeCustomDomain = resolveEdgeCustomDomain(Option.orElse(maybeEdgeZoneId, () => maybeCloudflareZoneId));
    const orgDomainSuffix = yield* Config.String("ORG_DOMAIN_SUFFIX").pipe(Config.withDefault("org.jive.sh"));
    const jiveServerOrigin = yield* Config.String("JIVE_SERVER_ORIGIN").pipe(Config.withDefault(DEFAULT_JIVE_SERVER_ORIGIN));
    const packageIndexRepo = yield* Config.String("PACKAGE_INDEX_REPO").pipe(Config.withDefault("jive-sh/package-index"));

    const workers = yield* registerDiscoveredWorkers({
      maybeRootDir: Option.none(),
      maybeWorkersDir: Option.none(),
      mode: "auto",
      workerProps: {
        "jive-edge": {
          name: "jive-edge",
          crons: [OUTBOX_DRAIN_CRON, PACKAGE_INDEXER_CRON],
          // Omit `domain` unless an explicit 32-hex Cloudflare zone ID is configured so Alchemy leaves dashboard-attached
          // custom domains/routes untouched and never calls `GET /zones` outside `["Workers Scripts Write", "D1 Write"]`.
          ...(Option.isSome(maybeCustomDomain) ? { domain: maybeCustomDomain.value } : {}),
          env: {
            DB: db,
            ORG_DOMAIN_SUFFIX: orgDomainSuffix,
            JIVE_SERVER_ORIGIN: jiveServerOrigin,
            PACKAGE_INDEX_REPO: packageIndexRepo,
            ...(Option.isSome(maybeRoutesToken) ? { EDGE_ROUTES_TOKEN: maybeRoutesToken.value } : {}),
            ...(Option.isSome(maybeInternalToken) ? { EDGE_INTERNAL_TOKEN: maybeInternalToken.value } : {}),
            ...(Option.isSome(maybeGithubToken) ? { PACKAGE_INDEX_GITHUB_TOKEN: maybeGithubToken.value } : {}),
            ...(Option.isSome(maybeAlertOwner) ? { OUT_OF_BAND_ALERT_OWNER_ACCOUNT_ID: maybeAlertOwner.value } : {}),
            ...(Option.isSome(maybeOutOfBandAlertExpoTokens) ? { OUT_OF_BAND_ALERT_EXPO_TOKENS: maybeOutOfBandAlertExpoTokens.value } : {}),
            ...(Option.isSome(maybeOutOfBandAlertExpoAccessToken) ? { OUT_OF_BAND_ALERT_EXPO_ACCESS_TOKEN: maybeOutOfBandAlertExpoAccessToken.value } : {}),
            ...(Option.isSome(maybeOutOfBandAlertExpoUrl) ? { OUT_OF_BAND_ALERT_EXPO_URL: maybeOutOfBandAlertExpoUrl.value } : {}),
            ...(Option.isSome(maybeOutOfBandAlertExpoChannelId) ? { OUT_OF_BAND_ALERT_EXPO_CHANNEL_ID: maybeOutOfBandAlertExpoChannelId.value } : {}),
          },
        },
      },
    });

    return {
      dbId: db.databaseId,
      workers,
    };
  }),
);
