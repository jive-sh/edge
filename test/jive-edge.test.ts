import { describe, expect, test } from "bun:test";
import { Option } from "effect";
import { resolvePackageIndexGithubToken } from "../src/handlers/package-indexer";
import {
  JIVE_EDGE_HEALTH_BODY,
  OUTBOX_DRAIN_CRON,
  PACKAGE_INDEXER_CRON,
  buildJiveEdgeHealthResponse,
  resolveJiveEdgeCronTarget,
  resolveJiveEdgeRoute,
} from "../src/workers/jive-edge";

describe("unified jive-edge Worker dispatch", () => {
  test("routes *.org.jive.sh hostnames to org-proxy", () => {
    const uuidReq = new Request("https://550e8400-e29b-41d4-a716-446655440000.org.jive.sh/connectors/github/webhook", {
      method: "POST",
      headers: { host: "550e8400-e29b-41d4-a716-446655440000.org.jive.sh" },
    });
    expect(resolveJiveEdgeRoute(uuidReq)).toBe("org-proxy");

    const invalidOrgReq = new Request("https://invalid.org.jive.sh/health", {
      method: "GET",
      headers: { host: "invalid.org.jive.sh:443" },
    });
    expect(resolveJiveEdgeRoute(invalidOrgReq)).toBe("org-proxy");
  });

  test("routes health, package-indexer, and webhook-ingress requests accurately", () => {
    expect(resolveJiveEdgeRoute(new Request("https://jive-edge.jive.workers.dev/health"))).toBe("health");
    expect(resolveJiveEdgeRoute(new Request("https://jive-edge.jive.workers.dev/run", { method: "POST" }))).toBe("package-indexer");
    expect(resolveJiveEdgeRoute(new Request("https://jive-edge.jive.workers.dev/indexer/run", { method: "POST" }))).toBe("package-indexer");
    expect(resolveJiveEdgeRoute(new Request("https://jive-edge.jive.workers.dev/indexer/health"))).toBe("package-indexer");
    expect(resolveJiveEdgeRoute(new Request("https://webhook.api.jive.sh/github", { method: "POST" }))).toBe("webhook-ingress");
    expect(resolveJiveEdgeRoute(new Request("https://webhook.api.jive.sh/routes", { method: "PUT" }))).toBe("webhook-ingress");
  });

  test("returns a non-sensitive GET /health payload", async () => {
    const response = buildJiveEdgeHealthResponse();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(JIVE_EDGE_HEALTH_BODY);
    expect(JIVE_EDGE_HEALTH_BODY.ok).toBe(true);
    expect(JIVE_EDGE_HEALTH_BODY.service).toBe("jive-edge");
  });

  test("routes scheduled triggers by cron expression", () => {
    expect(OUTBOX_DRAIN_CRON).toBe("* * * * *");
    expect(PACKAGE_INDEXER_CRON).toBe("*/15 * * * *");
    expect(resolveJiveEdgeCronTarget(PACKAGE_INDEXER_CRON)).toBe("package-indexer");
    expect(resolveJiveEdgeCronTarget(OUTBOX_DRAIN_CRON)).toBe("webhook-ingress");
  });

  test("resolves PACKAGE_INDEX_GITHUB_TOKEN with fallback to GITHUB_TOKEN", () => {
    expect(resolvePackageIndexGithubToken({ PACKAGE_INDEX_GITHUB_TOKEN: "pat-primary", GITHUB_TOKEN: "pat-legacy" })).toEqual(Option.some("pat-primary"));
    expect(resolvePackageIndexGithubToken({ PACKAGE_INDEX_GITHUB_TOKEN: "   ", GITHUB_TOKEN: "pat-legacy" })).toEqual(Option.some("pat-legacy"));
    expect(resolvePackageIndexGithubToken({ PACKAGE_INDEX_GITHUB_TOKEN: "", GITHUB_TOKEN: "" })).toEqual(Option.none());
  });
});
