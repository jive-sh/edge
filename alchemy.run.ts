import * as Cloudflare from "@alchemy.run/cloudflare";
import { Config, Effect, Option } from "effect";
import { createCloudflareStack, registerDiscoveredWorkers } from "jive-abstract-backend-cloudflare";

export default createCloudflareStack(
  "jive-edge",
  Effect.gen(function* () {
    const db = yield* Cloudflare.D1.Database("EdgeDb", {
      name: "jive-edge-db",
      migrations: "./migrations",
    });

    const maybeRoutesToken = yield* Config.option(Config.Redacted("EDGE_ROUTES_TOKEN"));
    const maybeInternalToken = yield* Config.option(Config.Redacted("EDGE_INTERNAL_TOKEN"));
    const maybeGithubToken = yield* Config.option(Config.Redacted("GITHUB_TOKEN"));
    const orgDomainSuffix = yield* Config.String("ORG_DOMAIN_SUFFIX").pipe(Config.withDefault("org.jive.sh"));
    const jiveServerOrigin = yield* Config.String("JIVE_SERVER_ORIGIN").pipe(Config.withDefault("https://api.jive.sh"));
    const packageIndexRepo = yield* Config.String("PACKAGE_INDEX_REPO").pipe(Config.withDefault("jive-sh/package-index"));

    const workers = yield* registerDiscoveredWorkers({
      maybeRootDir: Option.none(),
      maybeWorkersDir: Option.none(),
      mode: "auto",
      workerProps: {
        "webhook-ingress": {
          crons: ["* * * * *"],
          env: {
            DB: db,
            ORG_DOMAIN_SUFFIX: orgDomainSuffix,
            ...(Option.isSome(maybeRoutesToken) ? { EDGE_ROUTES_TOKEN: maybeRoutesToken.value } : {}),
          },
        },
        "org-proxy": {
          env: {
            DB: db,
            ORG_DOMAIN_SUFFIX: orgDomainSuffix,
            JIVE_SERVER_ORIGIN: jiveServerOrigin,
            ...(Option.isSome(maybeInternalToken) ? { EDGE_INTERNAL_TOKEN: maybeInternalToken.value } : {}),
          },
        },
        "package-indexer": {
          crons: ["*/15 * * * *"],
          env: {
            DB: db,
            PACKAGE_INDEX_REPO: packageIndexRepo,
            ...(Option.isSome(maybeGithubToken) ? { GITHUB_TOKEN: maybeGithubToken.value } : {}),
            ...(Option.isSome(maybeInternalToken) ? { EDGE_INTERNAL_TOKEN: maybeInternalToken.value } : {}),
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
