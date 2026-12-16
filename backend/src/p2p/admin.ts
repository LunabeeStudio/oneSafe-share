// Operator tooling (oneSafe6_common/share-protocol/SPEC.md §11.2), run in the backend container by
// `oss share-close`, `oss p2p-stats` and `oss stats`. Prints one JSON object; exit code 0 / 1 (2: usage).
//   node dist/p2p/admin.js close <shareId>     same effect as a sender close, reason 'operator'
//   node dist/p2p/admin.js stats [--days N]    P2P transfer outcomes (default 7 days)
//   node dist/p2p/admin.js totals [--days N]   transfers of both modes, now and past: counts, sizes (default 30 days)
import { closeShareTx, pool, tx } from '../db.js';
import { transferStats } from '../stats.js';

const USAGE = 'usage: node dist/p2p/admin.js close <shareId> | stats [--days N] | totals [--days N]';

/** Works for both modes: ciphertext and K2 destroyed; live P2P sockets get `closed{operator}`. */
async function close(shareId: string): Promise<number> {
  const out = await tx(async (c) => {
    const { rows } = await c.query(`SELECT status FROM share WHERE id = $1 FOR UPDATE`, [shareId]);
    if (!rows[0]) return { ok: false, error: 'not_found', status: null };
    if (rows[0].status !== 'active') return { ok: false, error: 'not_active', status: rows[0].status as string };
    await closeShareTx(c, shareId, 'operator');
    return { ok: true, status: 'closed' };
  });
  console.log(JSON.stringify(out));
  return out.ok ? 0 : 1;
}

const num = (v: unknown) => (v === null || v === undefined ? null : Number(v));

async function stats(days: number): Promise<number> {
  const q = async (sql: string) => (await pool.query(sql, [days])).rows;
  const window = `created_at >= now() - make_interval(days => $1)`;
  const done = `${window} AND outcome IS NOT NULL`; // attempts with a known outcome

  const [since] = await q(`SELECT now() - make_interval(days => $1) AS since`);
  const [total] = await q(`SELECT count(*)::int AS n FROM p2p_transfer WHERE ${done}`);
  const byOutcome = await q(
    `SELECT outcome, count(*)::int AS n FROM p2p_transfer WHERE ${done} GROUP BY 1 ORDER BY 2 DESC, 1`,
  );
  const byPath = await q(
    `SELECT coalesce(path, 'unknown') AS path, count(*)::int AS n FROM p2p_transfer WHERE ${done}
      GROUP BY 1 ORDER BY 2 DESC, 1`,
  );
  const byClients = await q(
    `SELECT sender_client AS sender, recipient_client AS recipient, count(*)::int AS n,
            (count(*) FILTER (WHERE outcome = 'done'))::int AS done
       FROM p2p_transfer WHERE ${done} GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`,
  );
  const [duration] = await q(
    `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) AS p50,
            percentile_cont(0.9) WITHIN GROUP (ORDER BY duration_ms) AS p90
       FROM p2p_transfer WHERE ${done} AND duration_ms IS NOT NULL`,
  );
  // Declared sizes of the shares themselves (attempt 0: one row per P2P share).
  const [declared] = await q(
    `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY declared_bytes) AS p50,
            percentile_cont(0.9) WITHIN GROUP (ORDER BY declared_bytes) AS p90, max(declared_bytes) AS max
       FROM p2p_transfer WHERE ${window} AND attempt = 0 AND declared_bytes IS NOT NULL`,
  );
  const abortCodes = await q(
    `SELECT abort_code AS code, count(*)::int AS n FROM p2p_transfer WHERE ${done} AND abort_code IS NOT NULL
      GROUP BY 1 ORDER BY 2 DESC, 1`,
  );
  // How shares ended, per sender client (NULL reason = still active), e.g. iOS tab discards:
  // webkit/mobile + sender_offline over all webkit/mobile shares. Native apps group as android/mobile and
  // ios/mobile (AMENDMENT-native §6).
  const closesByReason = await q(
    `SELECT sender_client, close_reason AS reason, count(*)::int AS n FROM p2p_transfer
      WHERE ${window} AND attempt = 0 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`,
  );

  console.log(
    JSON.stringify({
      since: new Date(since.since).toISOString(),
      total: total.n,
      byOutcome,
      byPath,
      byClients,
      durationMs: { p50: num(duration.p50), p90: num(duration.p90) },
      declaredBytes: { p50: num(declared.p50), p90: num(declared.p90), max: num(declared.max) },
      abortCodes,
      closesByReason,
    }),
  );
  return 0;
}

async function totals(days: number): Promise<number> {
  console.log(JSON.stringify(await transferStats(days)));
  return 0;
}

/** `[--days N]`, 1 to 3650; null when malformed. */
function daysArg(args: string[], fallback: number): number | null {
  let days = fallback;
  if (args.length === 2 && args[0] === '--days') days = Number(args[1]);
  else if (args.length !== 0) return null;
  return Number.isInteger(days) && days >= 1 && days <= 3650 ? days : null;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...args] = argv;
  if (cmd === 'close' && args.length === 1) return close(args[0]);
  if (cmd === 'stats' || cmd === 'totals') {
    const days = daysArg(args, cmd === 'stats' ? 7 : 30);
    if (days !== null) return cmd === 'stats' ? stats(days) : totals(days);
  }
  console.error(USAGE);
  return 2;
}

let code = 1;
try {
  code = await main(process.argv.slice(2));
} catch (err) {
  console.log(JSON.stringify({ ok: false, error: 'internal', message: (err as Error).message }));
} finally {
  await pool.end().catch(() => {});
}
process.exit(code);
