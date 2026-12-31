import type { D1Database, ExecutionContext, ScheduledController } from "@cloudflare/workers-types";
import { Effect, Option, Predicate, Schema } from "effect";
import { readNonEmptyEnvString } from "../lib/common";
import { wrapD1Database } from "../lib/d1";
import { type TlsClientAuthInfo, TlsClientAuthInfoSchema } from "../lib/ingress-rules";
import { DEFAULT_ORG_DOMAIN_SUFFIX, OUTBOX_DRAIN_BATCH_LIMIT, drainDueOutbox } from "../lib/outbox";
import { handleWebhookIngressRequest } from "../lib/webhook-ingress";

/** Runtime environment bindings provided to the `webhook-ingress` handler. */
export interface WebhookIngressWorkerEnv {
  readonly DB: D1Database;
  readonly EDGE_ROUTES_TOKEN: unknown;
  readonly ORG_DOMAIN_SUFFIX: unknown;
}

function extractTlsClientAuth(request: Request): Option.Option<TlsClientAuthInfo> {
  const cfValue: unknown = Reflect.get(request, "cf");
  if (!Predicate.isObject(cfValue) || !Object.hasOwn(cfValue, "tlsClientAuth")) {
    return Option.none();
  }
  return Schema.decodeUnknownOption(TlsClientAuthInfoSchema)(cfValue["tlsClientAuth"]);
}

/** Handles HTTP requests for `webhook.api.jive.sh` ingress and route management. */
export async function handleWebhookIngressFetch(request: Request, env: WebhookIngressWorkerEnv, ctx: ExecutionContext): Promise<Response> {
  const db = wrapD1Database(env.DB);
  const orgDomainSuffix = Option.getOrElse(readNonEmptyEnvString(env.ORG_DOMAIN_SUFFIX), () => DEFAULT_ORG_DOMAIN_SUFFIX);
  return Effect.runPromise(
    handleWebhookIngressRequest(request, {
      db,
      fetchFn: (input, init) => fetch(input, init),
      maybeRoutesToken: readNonEmptyEnvString(env.EDGE_ROUTES_TOKEN),
      orgDomainSuffix,
      nowMs: Date.now(),
      maybeClientIp: Option.none(),
      maybeTlsClientAuth: extractTlsClientAuth(request),
      waitUntil: (promise) => ctx.waitUntil(promise),
    }),
  );
}

/** Handles the per-minute Cron Trigger draining due rows in `webhook_outbox`. */
export async function handleWebhookIngressScheduled(_controller: ScheduledController, env: WebhookIngressWorkerEnv, ctx: ExecutionContext): Promise<void> {
  const db = wrapD1Database(env.DB);
  const orgDomainSuffix = Option.getOrElse(readNonEmptyEnvString(env.ORG_DOMAIN_SUFFIX), () => DEFAULT_ORG_DOMAIN_SUFFIX);
  ctx.waitUntil(
    Effect.runPromise(
      drainDueOutbox({
        db,
        fetchFn: (input, init) => fetch(input, init),
        nowMs: Date.now(),
        orgDomainSuffix,
        limit: OUTBOX_DRAIN_BATCH_LIMIT,
      }).pipe(Effect.ignore),
    ),
  );
}

export default {
  fetch: handleWebhookIngressFetch,
  scheduled: handleWebhookIngressScheduled,
};
