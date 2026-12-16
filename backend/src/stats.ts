// Transfer statistics, both modes (`oss stats`): shares under way now, read live from `share` / `p2p_conn`,
// and past ones from the daily counters of `share_stats_daily` (schema.sql). Counts and sizes only.
import { fresh, pool, SQL_GRACE_ELAPSED } from './db.js';

type Totals = { created: number; createdBytes: number; delivered: number; deliveredBytes: number };
type ModeRow = { mode: string; n: number; bytes: number };

export type TransferStats = {
  now: string;
  current: {
    /** Open shares (not yet read, closed or expired), whatever their stage. */
    open: ModeRow[];
    /** Under way: P2P shares with both peers connected, server shares claimed and not yet acknowledged. */
    transferring: ModeRow[];
  };
  past: {
    since: string; // first day of the window (UTC)
    window: Totals & { byMode: (Totals & { mode: string })[] };
    byDay: (Totals & { day: string })[];
    allTime: Totals & { firstDay: string | null };
  };
};

const size = `coalesce(s.declared_size, octet_length(s.ciphertext), 0)`;
const sums = `coalesce(sum(created), 0)::float8 AS created, coalesce(sum(created_bytes), 0)::float8 AS "createdBytes",
              coalesce(sum(delivered), 0)::float8 AS delivered, coalesce(sum(delivered_bytes), 0)::float8 AS "deliveredBytes"`;

/** node-pg returns int8 / numeric as strings; every count and size here fits a double. */
const totals = (r: Record<string, unknown>): Totals => ({
  created: Number(r.created),
  createdBytes: Number(r.createdBytes),
  delivered: Number(r.delivered),
  deliveredBytes: Number(r.deliveredBytes),
});
const modeRows = (rows: Record<string, unknown>[]): ModeRow[] =>
  rows.map((r) => ({ mode: r.mode as string, n: Number(r.n), bytes: Number(r.bytes) }));

/** `days`: the window of `past` (today included). */
export async function transferStats(days: number): Promise<TransferStats> {
  const open = await pool.query(
    `SELECT s.mode, count(*) AS n, sum(${size})::float8 AS bytes FROM share s
      WHERE s.status = 'active' AND s.expires_at > now() AND NOT ${SQL_GRACE_ELAPSED}
      GROUP BY 1 ORDER BY 1`,
  );
  const transferring = await pool.query(
    `SELECT s.mode, count(*) AS n, sum(${size})::float8 AS bytes FROM share s
      WHERE s.status = 'active' AND s.expires_at > now()
        AND CASE s.mode
              WHEN 'server' THEN s.last_claim_at IS NOT NULL
              ELSE (SELECT count(DISTINCT c.role) FROM p2p_conn c WHERE c.share_id = s.id AND ${fresh('c')}) = 2
            END
      GROUP BY 1 ORDER BY 1`,
  );

  const window = `day > (now() AT TIME ZONE 'UTC')::date - $1::int`;
  const [head] = (
    await pool.query(`SELECT now() AS now, ((now() AT TIME ZONE 'UTC')::date - $1::int + 1)::text AS since`, [days])
  ).rows;
  const [win] = (await pool.query(`SELECT ${sums} FROM share_stats_daily WHERE ${window}`, [days])).rows;
  const byMode = (
    await pool.query(`SELECT mode, ${sums} FROM share_stats_daily WHERE ${window} GROUP BY 1 ORDER BY 1`, [days])
  ).rows;
  const byDay = (
    await pool.query(`SELECT day::text AS day, ${sums} FROM share_stats_daily WHERE ${window} GROUP BY 1 ORDER BY 1`, [
      days,
    ])
  ).rows;
  const [all] = (await pool.query(`SELECT min(day)::text AS "firstDay", ${sums} FROM share_stats_daily`)).rows;

  return {
    now: new Date(head.now).toISOString(),
    current: { open: modeRows(open.rows), transferring: modeRows(transferring.rows) },
    past: {
      since: head.since,
      window: { ...totals(win), byMode: byMode.map((r) => ({ mode: r.mode as string, ...totals(r) })) },
      byDay: byDay.map((r) => ({ day: r.day as string, ...totals(r) })),
      allTime: { ...totals(all), firstDay: all.firstDay ?? null },
    },
  };
}
