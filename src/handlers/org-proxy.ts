import type { D1Database } from "@cloudflare/workers-types";
import { Effect, Option } from "effect";
import { readNonEmptyEnvString } from "../lib/common";
import { wrapD1Database } from "../lib/d1";
import { handleOrgProxyRequest } from "../lib/org-proxy";
import { DEFAULT_ORG_DOMAIN_SUFFIX } from "../lib/outbox";

/** Runtime environment bindings provided to the `org-proxy` handler (`*.org.jive.sh`). */
export interface OrgProxyWorkerEnv {
  readonly DB: D1Database;
  readonly ORG_DOMAIN_SUFFIX: unknown;
  readonly JIVE_SERVER_ORIGIN: unknown;
  readonly EDGE_INTERNAL_TOKEN: unknown;
}

/** Handles HTTP requests addressed to `<org-uuid>.org.jive.sh`. */
export async function handleOrgProxyFetch(request: Request, env: OrgProxyWorkerEnv): Promise<Response> {
  const db = wrapD1Database(env.DB);
  const orgDomainSuffix = Option.getOrElse(readNonEmptyEnvString(env.ORG_DOMAIN_SUFFIX), () => DEFAULT_ORG_DOMAIN_SUFFIX);
  return Effect.runPromise(
    handleOrgProxyRequest(request, {
      db,
      fetchFn: (input, init) => fetch(input, init),
      orgDomainSuffix,
      maybeJiveServerOrigin: readNonEmptyEnvString(env.JIVE_SERVER_ORIGIN),
      maybeEdgeInternalToken: readNonEmptyEnvString(env.EDGE_INTERNAL_TOKEN),
      nowMs: Date.now(),
    }),
  );
}

export default {
  fetch: handleOrgProxyFetch,
};
