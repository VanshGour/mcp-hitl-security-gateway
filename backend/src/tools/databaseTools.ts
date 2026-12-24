import type { DbClient } from '../db.js';

const APP_TABLES = ['users', 'deployments'];

export async function dbListTables(db: DbClient): Promise<Record<string, unknown>> {
  const summary: Array<{ table: string; row_count: number; columns: string[] }> = [];
  for (const tbl of APP_TABLES) {
    try {
      const cntRes = await db.query<{ cnt: number }>(`SELECT COUNT(*)::int AS cnt FROM ${tbl}`);
      const colsRes = await db.query<{ column_name: string }>(
        `SELECT column_name FROM information_schema.columns WHERE table_name = $1`,
        [tbl],
      );
      summary.push({
        table: tbl,
        row_count: cntRes.rows[0]?.cnt ?? 0,
        columns: colsRes.rows.map((c) => c.column_name),
      });
    } catch {
      // Table may have been dropped in a test
    }
  }
  return { database: db.backend, tables: summary };
}

export async function dbQueryReadonly(
  db: DbClient,
  args: { query: string },
): Promise<Record<string, unknown>> {
  const stripped = args.query.trim();
  if (!/^(SELECT|EXPLAIN)\b/i.test(stripped)) {
    throw new Error('db_query_readonly only allows SELECT or EXPLAIN queries.');
  }
  const res = await db.query(stripped);
  const rows = res.rows.slice(0, 100);
  return { row_count: rows.length, rows };
}

export async function dbExecuteSql(
  db: DbClient,
  args: { query: string },
): Promise<Record<string, unknown>> {
  const stripped = args.query.trim();
  const res = await db.query(stripped);
  return {
    affected_rows: res.rowCount ?? 0,
    statement: stripped.slice(0, 200),
  };
}
