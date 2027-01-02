import type { ExecutionContext, ScheduledController } from "@cloudflare/workers-types";
import { Option } from "effect";
import { handleAlertTargetsFetch, isAlertTargetsRequest } from "../handlers/alert-targets";
import { type OrgProxyWorkerEnv, handleOrgProxyFetch } from "../handlers/org-proxy";
import { type PackageIndexerWorkerEnv, handlePackageIndexerFetch, handlePackageIndexerScheduled } from "../handlers/package-indexer";
import { type WebhookIngressWorkerEnv, handleWebhookIngressFetch, handleWebhookIngressScheduled } from "../handlers/webhook-ingress";
import { jsonResponse, readNonEmptyEnvString } from "../lib/common";
import type { OutOfBandAlertWorkerEnv } from "../lib/out-of-band-alert";
import { DEFAULT_ORG_DOMAIN_SUFFIX } from "../lib/outbox";

/** Cron schedule for draining due rows in the durable webhook outbox (every minute). */
export const OUTBOX_DRAIN_CRON = "* * * * *";

/** Cron schedule for running the npm package indexer & connector ingress rule sync (every 15 minutes). */
export const PACKAGE_INDEXER_CRON = "*/15 * * * *";

/** Default `@jive-sh/server` Convex HTTP site origin serving `GET /internal/org-origin`. */
export const DEFAULT_JIVE_SERVER_ORIGIN = "https://adventurous-viper-740.convex.site";

/** Primary custom hostname for declarative webhook ingress. */
export const WEBHOOK_CUSTOM_DOMAIN = "webhook.api.jive.sh";

/** Custom hostname alias serving as the proxied CNAME target for `<org-uuid>.org.jive.sh`. */
export const ORG_PROXY_CUSTOM_DOMAIN = "org-proxy.jive.sh";

const CLOUDFLARE_ZONE_ID_PATTERN = /^[a-f0-9]{32}$/i;

/** Declarative custom-domain configuration for `jive-edge` when an explicit 32-hex Cloudflare zone ID is provided. */
export interface EdgeCustomDomainConfig {
  readonly name: string;
  readonly aliases: string[];
  readonly zoneId: string;
}

/** Resolves explicit custom-domain config when a valid 32-hex Cloudflare zone ID is given, avoiding `GET /zones` lookups. */
export function resolveEdgeCustomDomain(maybeZoneId: Option.Option<string>): Option.Option<EdgeCustomDomainConfig> {
  return Option.map(
    Option.filter(
      Option.map(maybeZoneId, (value) => value.trim()),
      (value) => CLOUDFLARE_ZONE_ID_PATTERN.test(value),
    ),
    (zoneId) => ({
      name: WEBHOOK_CUSTOM_DOMAIN,
      aliases: [ORG_PROXY_CUSTOM_DOMAIN],
      zoneId,
    }),
  );
}

/** Target handler chosen by the unified `jive-edge` Worker for an incoming HTTP request. */
export type JiveEdgeRouteTarget = "org-proxy" | "health" | "alert-targets" | "package-indexer" | "webhook-ingress";

/** Unified runtime environment bindings provided to the `jive-edge` Cloudflare Worker. */
export interface JiveEdgeWorkerEnv extends WebhookIngressWorkerEnv, OrgProxyWorkerEnv, PackageIndexerWorkerEnv, OutOfBandAlertWorkerEnv {}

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
  if (isAlertTargetsRequest(request)) {
    return "alert-targets";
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

export async function handleJiveEdgeFetch(request: Request, env: JiveEdgeWorkerEnv, ctx: ExecutionContext): Promise<Response> {
  const orgDomainSuffix = Option.getOrElse(readNonEmptyEnvString(env.ORG_DOMAIN_SUFFIX), () => DEFAULT_ORG_DOMAIN_SUFFIX);
  const target = resolveJiveEdgeRoute(request, orgDomainSuffix);
  if (target === "org-proxy") {
    return handleOrgProxyFetch(request, env);
  }
  if (target === "health") {
    return buildJiveEdgeHealthResponse();
  }
  if (target === "alert-targets") {
    return handleAlertTargetsFetch(request, env);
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
