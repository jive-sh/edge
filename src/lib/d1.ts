import type { D1Database } from "@cloudflare/workers-types";
import { Effect, Option, Schema, pipe } from "effect";

/** Allowed non-null SQLite bind parameter types for edge D1 queries. */
export type SqlParam = string | number | Uint8Array;

/** Execution result returned by a mutating SQL statement. */
export interface SqlExecuteResult {
  readonly changes: number;
}

/** Strict, Effect-native SQL storage interface backed by Cloudflare D1 in production and `bun:sqlite` in tests. */
export interface EdgeDb {
  readonly queryAll: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>) => Effect.Effect<ReadonlyArray<A>, string>;
  readonly queryFirst: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>) => Effect.Effect<Option.Option<A>, string>;
  readonly execute: (sql: string, params: ReadonlyArray<SqlParam>) => Effect.Effect<SqlExecuteResult, string>;
}

/** Wraps a Cloudflare D1Database binding into the typed `EdgeDb` Effect interface. */
export function wrapD1Database(database: D1Database): EdgeDb {
  const decodeRow = <A>(row: unknown, schema: Schema.Decoder<A, never>, sql: string): Effect.Effect<A, string> =>
    pipe(
      Schema.decodeUnknownEffect(schema)(row),
      Effect.mapError((error) => `D1 row decode failed for query "${sql}": ${error.message}`),
    );

  return {
    queryAll: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>): Effect.Effect<ReadonlyArray<A>, string> =>
      Effect.gen(function* () {
        const result = yield* Effect.tryPromise({
          try: () => {
            const stmt = database.prepare(sql);
            const bound = params.length > 0 ? stmt.bind(...params) : stmt;
            return bound.all<unknown>();
          },
          catch: (cause) => `D1 queryAll failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
        });
        return yield* Effect.forEach(result.results, (row) => decodeRow(row, schema, sql));
      }),

    queryFirst: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>): Effect.Effect<Option.Option<A>, string> =>
      Effect.gen(function* () {
        const rawRow = yield* Effect.tryPromise({
          try: () => {
            const stmt = database.prepare(sql);
            const bound = params.length > 0 ? stmt.bind(...params) : stmt;
            return bound.first<unknown>();
          },
          catch: (cause) => `D1 queryFirst failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
        });
        const maybeRow = Option.fromNullishOr(rawRow);
        if (Option.isNone(maybeRow)) {
          return Option.none();
        }
        return Option.some(yield* decodeRow(maybeRow.value, schema, sql));
      }),

    execute: (sql: string, params: ReadonlyArray<SqlParam>): Effect.Effect<SqlExecuteResult, string> =>
      Effect.tryPromise({
        try: async () => {
          const stmt = database.prepare(sql);
          const bound = params.length > 0 ? stmt.bind(...params) : stmt;
          const result = await bound.run();
          const changes = Option.getOrElse(Option.fromUndefinedOr(result.meta.changes), () => 0);
          return { changes };
        },
        catch: (cause) => `D1 execute failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
      }),
  };
}
