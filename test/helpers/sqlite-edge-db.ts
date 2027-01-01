import { Database } from "bun:sqlite";
import { Effect, Option, Schema, pipe } from "effect";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { EdgeDb, SqlExecuteResult, SqlParam } from "../../src/lib/d1";

const MIGRATIONS_DIR = resolve(import.meta.dir, "..", "..", "migrations");
const MIGRATION_SQL_FILES = readdirSync(MIGRATIONS_DIR)
  .filter((fileName) => fileName.endsWith(".sql"))
  .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
  .map((fileName) => readFileSync(resolve(MIGRATIONS_DIR, fileName), "utf8"));

export interface TestSqliteEdgeDb {
  readonly db: EdgeDb;
  readonly sqlite: Database;
  readonly close: () => void;
}

/** Creates an isolated in-memory SQLite database initialized with all `migrations/*.sql` files in order. */
export function createTestEdgeDb(): TestSqliteEdgeDb {
  const sqlite = new Database(":memory:");
  for (const migrationSql of MIGRATION_SQL_FILES) {
    sqlite.exec(migrationSql);
  }

  const decodeRow = <A>(row: unknown, schema: Schema.Decoder<A, never>, sql: string): Effect.Effect<A, string> =>
    pipe(
      Schema.decodeUnknownEffect(schema)(row),
      Effect.mapError((error) => `SQLite row decode failed for "${sql}": ${error.message}`),
    );

  const db: EdgeDb = {
    queryAll: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>): Effect.Effect<ReadonlyArray<A>, string> =>
      Effect.gen(function* () {
        const rows = yield* Effect.try({
          try: (): ReadonlyArray<unknown> => sqlite.query(sql).all(...params),
          catch: (cause) => `SQLite queryAll failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
        });
        return yield* Effect.forEach(rows, (row) => decodeRow(row, schema, sql));
      }),

    queryFirst: <A>(sql: string, params: ReadonlyArray<SqlParam>, schema: Schema.Decoder<A, never>): Effect.Effect<Option.Option<A>, string> =>
      Effect.gen(function* () {
        const rawRow = yield* Effect.try({
          try: (): unknown => sqlite.query(sql).get(...params),
          catch: (cause) => `SQLite queryFirst failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
        });
        const maybeRow = Option.fromNullishOr(rawRow);
        if (Option.isNone(maybeRow)) {
          return Option.none();
        }
        return Option.some(yield* decodeRow(maybeRow.value, schema, sql));
      }),

    execute: (sql: string, params: ReadonlyArray<SqlParam>): Effect.Effect<SqlExecuteResult, string> =>
      Effect.try({
        try: () => {
          const result = sqlite.query(sql).run(...params);
          return { changes: result.changes };
        },
        catch: (cause) => `SQLite execute failed for "${sql}": ${cause instanceof Error ? cause.message : String(cause)}`,
      }),
  };

  return {
    db,
    sqlite,
    close: () => sqlite.close(),
  };
}
