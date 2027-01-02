import type { D1Database } from "@cloudflare/workers-types";
import { Effect, Option, Result, Schema } from "effect";
import { HttpServerRequest } from "effect/http";
import { constantTimeEqual, extractBearerToken, jsonResponse, readNonEmptyEnvString } from "../lib/common";
import { type EdgeDb, wrapD1Database } from "../lib/d1";
import { AlertOwner, ExpoPushToken } from "../lib/out-of-band-alert";

const Target = Schema.Struct({ ownerAccountId: AlertOwner, expoPushToken: ExpoPushToken, revision: Schema.Int.check(Schema.isGreaterThan(0)) });
const Registration = Schema.Struct({ ...Target.fields, expiresAtMs: Schema.Int });
const decodeRegistration = Schema.decodeUnknownOption(Schema.fromJsonString(Registration), { onExcessProperty: "error" });
const decodeTarget = Schema.decodeUnknownOption(Schema.fromJsonString(Target), { onExcessProperty: "error" });

interface AlertTargetsSyncConfig {
  readonly db: EdgeDb;
  readonly maybeEdgeInternalToken: Option.Option<string>;
  readonly nowMs: () => number;
}

export function isAlertTargetsRequest(request: Request): boolean {
  return (request.method === "PUT" || request.method === "DELETE") && new URL(request.url).pathname === "/internal/alert-targets";
}

/** Only the server can attest which account owns a registered phone. Never return tokens or database errors to callers. */
export function handleAlertTargetsRequest(request: Request, config: AlertTargetsSyncConfig): Effect.Effect<Response> {
  return Effect.gen(function* () {
    if (!isAlertTargetsRequest(request)) {
      return jsonResponse({ error: "Not found" }, 404);
    }

    const maybeExpected = config.maybeEdgeInternalToken;
    const maybeBearer = extractBearerToken(request.headers);
    if (Option.isNone(maybeExpected) || Option.isNone(maybeBearer) || !constantTimeEqual(maybeBearer.value, maybeExpected.value)) {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }

    const body = yield* Effect.result(HttpServerRequest.fromWeb(request).text);
    if (Result.isFailure(body)) {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }

    const nowMs = config.nowMs();
    if (request.method === "PUT") {
      const maybeRegistration = decodeRegistration(body.success);
      if (Option.isNone(maybeRegistration) || maybeRegistration.value.expiresAtMs <= nowMs) {
        return jsonResponse({ error: "A current phone registration and owner are required" }, 400);
      }
      const { ownerAccountId, expoPushToken, revision, expiresAtMs } = maybeRegistration.value;
      // Replaying a PUT may confirm the same registration, but never undo a later revocation.
      const write = yield* Effect.result(
        config.db.execute(
          `INSERT INTO alert_targets (expo_push_token, owner_account_id, revision, expires_at_ms)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (expo_push_token) DO UPDATE SET
             owner_account_id = excluded.owner_account_id,
             revision = excluded.revision,
             expires_at_ms = excluded.expires_at_ms
           WHERE (alert_targets.owner_account_id = excluded.owner_account_id OR alert_targets.expires_at_ms <= ?)
             AND (excluded.revision > MAX(alert_targets.revision, alert_targets.revoked_through) OR (
               excluded.revision = alert_targets.revision
               AND excluded.owner_account_id = alert_targets.owner_account_id
               AND excluded.expires_at_ms = alert_targets.expires_at_ms
             ))`,
          [expoPushToken, ownerAccountId, revision, expiresAtMs, nowMs],
        ),
      );
      if (Result.isFailure(write)) {
        return jsonResponse({ error: "Could not save the phone registration" }, 500);
      }
      if (write.success.changes === 0) {
        return jsonResponse({ error: "Stale registration or conflicting phone owner" }, 409);
      }
      return jsonResponse({ ok: true }, 200);
    }

    const maybeTarget = decodeTarget(body.success);
    if (Option.isNone(maybeTarget)) {
      return jsonResponse({ error: "The phone registration and owner are required" }, 400);
    }
    const { ownerAccountId, expoPushToken, revision } = maybeTarget.value;
    // Keep withdrawals ordered across owners without changing another owner's active registration.
    // Decide which registration to expire using its own revision, even if a later withdrawal arrived first.
    const revoked = yield* Effect.result(
      config.db.execute(
        `INSERT INTO alert_targets (expo_push_token, owner_account_id, revision, expires_at_ms, revoked_through)
         VALUES (?, ?, ?, 0, ?)
         ON CONFLICT (expo_push_token) DO UPDATE SET
           revoked_through = MAX(alert_targets.revoked_through, excluded.revoked_through),
           expires_at_ms = CASE
             WHEN alert_targets.owner_account_id = excluded.owner_account_id
               AND alert_targets.revision <= excluded.revoked_through THEN 0
             ELSE alert_targets.expires_at_ms
           END`,
        [expoPushToken, ownerAccountId, revision, revision],
      ),
    );
    if (Result.isFailure(revoked)) {
      return jsonResponse({ error: "Could not revoke the phone registration" }, 500);
    }
    return jsonResponse({ ok: true }, 200);
  });
}

export function handleAlertTargetsFetch(request: Request, env: { readonly DB: D1Database; readonly EDGE_INTERNAL_TOKEN: unknown }): Promise<Response> {
  return Effect.runPromise(
    handleAlertTargetsRequest(request, {
      db: wrapD1Database(env.DB),
      maybeEdgeInternalToken: readNonEmptyEnvString(env.EDGE_INTERNAL_TOKEN),
      nowMs: Date.now,
    }),
  );
}
