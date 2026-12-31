import type { ExecutionContext, ScheduledController } from "@cloudflare/workers-types";
import { Option } from "effect";
import { type OrgProxyWorkerEnv, handleOrgProxyFetch } from "../handlers/org-proxy";
import { type PackageIndexerWorkerEnv, handlePackageIndexerFetch, handlePackageIndexerScheduled } from "../handlers/package-indexer";
import { type WebhookIngressWorkerEnv, handleWebhookIngressFetch, handleWebhookIngressScheduled } from "../handlers/webhook-ingress";
import { jsonResponse, readNonEmptyEnvString } from "../lib/common";
import { DEFAULT_ORG_DOMAIN_SUFFIX } from "../lib/outbox";

/** Cron schedule for draining due rows in the durable webhook outbox (every minute). */
export const OUTBOX_DRAIN_CRON = "* * * * *";

/** Cron schedule for running the npm package indexer & connector ingress rule sync (every 15 minutes). */
export const PACKAGE_INDEXER_CRON = "*/15 * * * *";

/** Target handler chosen by the unified `jive-edge` Worker for an incoming HTTP request. */
export type JiveEdgeRouteTarget = "org-proxy" | "health" | "package-indexer" | "webhook-ingress";

/** Unified runtime environment bindings provided to the `jive-edge` Cloudflare Worker. */
export interface JiveEdgeWorkerEnv extends WebhookIngressWorkerEnv, OrgProxyWorkerEnv, PackageIndexerWorkerEnv {}

function requestHostname(request: Request): string {
  const rawHost = Option.getOrElse(Option.fromNullOr(request.headers.get("host")), () => new URL(request.url).host);
  return Option.getOrElse(Option.fromUndefinedOr(rawHost.trim().split(":")[0]), () => "").toLowerCase();
}

function isOrgProxyHost(hostname: string, orgDomainSuffix: string): boolean {
  const suffix = `.${orgDomainSuffix.toLowerCase()}`;
  return hostname.length > suffix.length && hostname.endsWith(suffix);
}

/** Resolves which edge handler owns an incoming HTTP request. */
export function resolveJiveEdgeRoute(request: Request, orgDomainSuffix: string = DEFAULT_ORG_DOMAIN_SUFFIX): JiveEdgeRouteTarget {
  const hostname = requestHostname(request);
  if (isOrgProxyHost(hostname, orgDomainSuffix)) {
    return "org-proxy";
  }

  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  if (method === "GET" && url.pathname === "/health") {
    return "health";
  }
  if (url.pathname === "/run" || url.pathname === "/indexer/run" || url.pathname === "/indexer/health") {
    return "package-indexer";
  }
  return "webhook-ingress";
}

/** Resolves which scheduled edge handler owns a Cloudflare Cron Trigger expression. */
export function resolveJiveEdgeCronTarget(cron: string): "package-indexer" | "webhook-ingress" {
  return cron === PACKAGE_INDEXER_CRON ? "package-indexer" : "webhook-ingress";
}

/** Non-sensitive payload returned by `GET /health` for live deploy verification. */
export const JIVE_EDGE_HEALTH_BODY = {
  ok: true,
  service: "jive-edge",
  status: "ok",
  worker: "jive-edge",
  handlers: ["webhook-ingress", "org-proxy", "package-indexer"],
} as const;

/** Builds the non-sensitive `GET /health` JSON response for live deploy verification. */
export function buildJiveEdgeHealthResponse(): Response {
  return jsonResponse(JIVE_EDGE_HEALTH_BODY, 200);
}

/** Dispatches an HTTP request to `org-proxy`, `package-indexer`, or `webhook-ingress`. */
export async function handleJiveEdgeFetch(request: Request, env: JiveEdgeWorkerEnv, ctx: ExecutionContext): Promise<Response> {
  const orgDomainSuffix = Option.getOrElse(readNonEmptyEnvString(env.ORG_DOMAIN_SUFFIX), () => DEFAULT_ORG_DOMAIN_SUFFIX);
  const target = resolveJiveEdgeRoute(request, orgDomainSuffix);
  if (target === "org-proxy") {
    return handleOrgProxyFetch(request, env);
  }
  if (target === "health") {
    return buildJiveEdgeHealthResponse();
  }
  if (target === "package-indexer") {
    return handlePackageIndexerFetch(request, env);
  }
  return handleWebhookIngressFetch(request, env, ctx);
}

/** Dispatches Cloudflare Cron Triggers by `controller.cron` to either the package indexer or the webhook outbox drainer. */
export async function handleJiveEdgeScheduled(controller: ScheduledController, env: JiveEdgeWorkerEnv, ctx: ExecutionContext): Promise<void> {
  if (resolveJiveEdgeCronTarget(controller.cron) === "package-indexer") {
    return handlePackageIndexerScheduled(controller, env, ctx);
  }
  return handleWebhookIngressScheduled(controller, env, ctx);
}

export default {
  fetch: handleJiveEdgeFetch,
  scheduled: handleJiveEdgeScheduled,
};
