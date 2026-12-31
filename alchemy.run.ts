import * as Cloudflare from "@alchemy.run/cloudflare";
import { Config, Effect, Option } from "effect";
import { createCloudflareStack, registerDiscoveredWorkers } from "jive-abstract-backend-cloudflare";
import { OUTBOX_DRAIN_CRON, PACKAGE_INDEXER_CRON } from "./src/workers/jive-edge";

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
    const orgDomainSuffix = yield* Config.String("ORG_DOMAIN_SUFFIX").pipe(Config.withDefault("org.jive.sh"));
    const jiveServerOrigin = yield* Config.String("JIVE_SERVER_ORIGIN").pipe(Config.withDefault("https://api.jive.sh"));
    const packageIndexRepo = yield* Config.String("PACKAGE_INDEX_REPO").pipe(Config.withDefault("jive-sh/package-index"));

    const workers = yield* registerDiscoveredWorkers({
      maybeRootDir: Option.none(),
      maybeWorkersDir: Option.none(),
      mode: "auto",
      workerProps: {
        "jive-edge": {
          name: "jive-edge",
          crons: [OUTBOX_DRAIN_CRON, PACKAGE_INDEXER_CRON],
          env: {
            DB: db,
            ORG_DOMAIN_SUFFIX: orgDomainSuffix,
            JIVE_SERVER_ORIGIN: jiveServerOrigin,
            PACKAGE_INDEX_REPO: packageIndexRepo,
            ...(Option.isSome(maybeRoutesToken) ? { EDGE_ROUTES_TOKEN: maybeRoutesToken.value } : {}),
            ...(Option.isSome(maybeInternalToken) ? { EDGE_INTERNAL_TOKEN: maybeInternalToken.value } : {}),
            ...(Option.isSome(maybeGithubToken) ? { PACKAGE_INDEX_GITHUB_TOKEN: maybeGithubToken.value } : {}),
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
