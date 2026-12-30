import { describe, expect, test } from "bun:test";
import * as Alchemist from "alchemy/Alchemist";
import { Effect } from "effect";
import { JIVE_ALCHEMY_OFFLINE_STATE_ENV } from "jive-abstract-backend-cloudflare";
import { resolve } from "node:path";

describe("alchemy.run.ts Cloudflare stack", () => {
  test("plans EdgeDb D1 database and all 3 discovered Workers offline", async () => {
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
    expect(planned.resources.map((resource) => resource.fqn).sort()).toEqual(["EdgeDb", "OrgProxy", "PackageIndexer", "WebhookIngress"]);
  });
});
