import { describe, expect, test } from "bun:test";
import { OUTBOX_DRAIN_CRON, PACKAGE_INDEXER_CRON, resolveJiveEdgeCronTarget, resolveJiveEdgeRoute } from "../src/workers/jive-edge";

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

  test("routes scheduled triggers by cron expression", () => {
    expect(resolveJiveEdgeCronTarget(PACKAGE_INDEXER_CRON)).toBe("package-indexer");
    expect(resolveJiveEdgeCronTarget(OUTBOX_DRAIN_CRON)).toBe("webhook-ingress");
  });
});
