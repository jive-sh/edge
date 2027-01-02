import { describe, expect, test } from "bun:test";
import * as Alchemist from "alchemy/Alchemist";
import { Effect, Option, Record, Schema } from "effect";
import {
  DEFAULT_D1_READINESS_INTERVAL_MS,
  DEFAULT_D1_READINESS_TIMEOUT_MS,
  JIVE_ALCHEMY_OFFLINE_STATE_ENV,
  JIVE_CLOUDFLARE_D1_READINESS_IDS_ENV,
  PackageJsonSchema,
  resolveCloudflareConfig,
  resolveD1ReadinessConfig,
  resolveDeploymentName,
} from "jive-abstract-backend-cloudflare";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

describe("alchemy.run.ts Cloudflare stack", () => {
  test("configures jive.cloudflare organization, connection, deploymentName, Production adopt, and D1 readiness support in package.json", () => {
    const rawPkg = readFileSync(resolve(import.meta.dir, "..", "package.json"), "utf8");
    const pkg = Schema.decodeUnknownSync(Schema.fromJsonString(PackageJsonSchema))(rawPkg);
    const cloudflare = resolveCloudflareConfig(pkg);

    expect(cloudflare.organization).toEqual(Option.some("jive-sh"));
    expect(cloudflare.connection).toEqual(Option.some("cloudflare:jd7bbgawdzscjkt4v8ne88b5r98mgeft"));
    expect(cloudflare.deploymentName).toEqual(Option.some("jive-edge"));
    expect(cloudflare.url).toEqual(Option.some("https://jive-edge.jive-sh.workers.dev/"));
    const maybeProdAdopt = Option.flatMap(cloudflare.environments, (envs) => Option.flatMap(Record.get(envs, "Production"), (cfg) => cfg.adopt));
    expect(maybeProdAdopt).toEqual(Option.some(true));
    expect(
      resolveDeploymentName({
        packageName: pkg.name,
        cloudflare,
        environment: "Production",
      }),
    ).toBe("jive-edge");

    const defaultD1Readiness = Effect.runSync(
      resolveD1ReadinessConfig({
        cloudflare,
        environment: "Production",
        env: {},
      }),
    );
    expect(defaultD1Readiness).toEqual({
      databaseIds: [],
      timeoutMs: DEFAULT_D1_READINESS_TIMEOUT_MS,
      intervalMs: DEFAULT_D1_READINESS_INTERVAL_MS,
    });

    const envD1Readiness = Effect.runSync(
      resolveD1ReadinessConfig({
        cloudflare,
        environment: "Production",
        env: { [JIVE_CLOUDFLARE_D1_READINESS_IDS_ENV]: "11111111-2222-3333-4444-555555555555" },
      }),
    );
    expect(envD1Readiness).toEqual({
      databaseIds: ["11111111-2222-3333-4444-555555555555"],
      timeoutMs: DEFAULT_D1_READINESS_TIMEOUT_MS,
      intervalMs: DEFAULT_D1_READINESS_INTERVAL_MS,
    });
  });

  test("plans EdgeDb D1 database and the unified jive-edge Worker offline", async () => {
    process.env[JIVE_ALCHEMY_OFFLINE_STATE_ENV] = "1";
    const entrypoint = resolve(import.meta.dir, "..", "alchemy.run.ts");
    const planned = await Effect.runPromise(
      Effect.gen(function* () {
        const stack = yield* Alchemist.importStack(entrypoint);
        return yield* Alchemist.plan({
          stack,
          operation: "deploy",
          stage: "test",
          dev: true,
        });
      }).pipe(Effect.scoped, Effect.provide(Alchemist.layer())),
    );

    expect(planned.stack).toEqual({ name: "jive-edge", stage: "test" });
    expect(planned.resources.map((resource) => resource.fqn).sort()).toEqual(["EdgeDb", "JiveEdge"]);
  });

  test("initial D1 migration declares all five edge tables idempotently", () => {
    const sql = readFileSync(resolve(import.meta.dir, "..", "migrations", "0001_initial.sql"), "utf8");
    for (const table of ["connector_ingress_rules", "ip_allowlist_cache", "webhook_routes", "webhook_outbox", "org_origins"]) {
      expect(sql).toContain(`CREATE TABLE IF NOT EXISTS ${table}`);
    }
  });

  test("out-of-band alert D1 migration declares owner-scoped claims and targets idempotently", () => {
    const sql = readFileSync(resolve(import.meta.dir, "..", "migrations", "0002_out_of_band_alerts.sql"), "utf8");
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS alert_dedupe");
    expect(sql).toContain("PRIMARY KEY (owner_account_id, alert_key)");
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS alert_targets");
  });
});
