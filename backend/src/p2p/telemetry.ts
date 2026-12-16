// Transfer telemetry from the signaling sockets (oneSafe6_common/share-protocol/SPEC.md §4.3 `path`/`report`/`abort`,
// §11.1). Rows are keyed by share hash and attempt (= share.claims); no IP, e-mail, file
// name or raw shareId is ever stored.
import { pool, shareHash } from '../db.js';
import type { Report, Role } from './protocol.js';

/** The socket's reported path (null: its PeerConnection is gone); a known one also goes to the current attempt row. */
export async function recordPath(shareId: string, connId: string, path: 'direct' | 'relay' | null): Promise<void> {
  await pool.query(`UPDATE p2p_conn SET path = $2 WHERE id = $1`, [connId, path]);
  if (path === null) return; // telemetry keeps the last path the transfer used
  await pool.query(
    `UPDATE p2p_transfer SET path = $3, updated_at = now()
      WHERE share_hash = $1 AND attempt = (SELECT claims FROM share WHERE id = $2)`,
    [shareHash(shareId), shareId, path],
  );
}

/** First abort code of the current attempt (the code only: an ABORT `msg` is never stored). */
export async function recordAbort(shareId: string, code: string): Promise<void> {
  await pool.query(
    `UPDATE p2p_transfer SET abort_code = coalesce(abort_code, $3), updated_at = now()
      WHERE share_hash = $1 AND attempt = (SELECT claims FROM share WHERE id = $2)`,
    [shareHash(shareId), shareId, code],
  );
}

/** Current attempt of a share, or null when the share is gone. */
export async function currentAttempt(shareId: string): Promise<number | null> {
  const { rows } = await pool.query(`SELECT claims FROM share WHERE id = $1`, [shareId]);
  return rows[0] ? (rows[0].claims as number) : null;
}

/**
 * Upserts a client report on attempt `attempt`: role-specific client and build, path,
 * bytes (max), duration, resumes, ICE restarts, sink, code. `outcome` is only set when
 * the row has none (server events win: ack, close, fallback, expiry).
 */
export async function recordReport(shareId: string, attempt: number, role: Role, build: string, r: Report): Promise<void> {
  const client = role === 'sender' ? 'sender_client' : 'recipient_client';
  const buildCol = role === 'sender' ? 'sender_build' : 'recipient_build';
  await pool.query(
    `INSERT INTO p2p_transfer (share_hash, attempt, outcome, abort_code, path, bytes_done, duration_ms, resumes,
                               ice_restarts, ${client}, ${buildCol}, sink)
     VALUES ($1, $2, $3, $4, $5, $6, $7, coalesce($8, 0), coalesce($9, 0), $10, $11, $12)
     ON CONFLICT (share_hash, attempt) DO UPDATE SET
       outcome = coalesce(p2p_transfer.outcome, EXCLUDED.outcome),
       abort_code = coalesce(EXCLUDED.abort_code, p2p_transfer.abort_code),
       path = CASE WHEN EXCLUDED.path IS NULL OR EXCLUDED.path = 'unknown'
                   THEN coalesce(p2p_transfer.path, EXCLUDED.path) ELSE EXCLUDED.path END,
       bytes_done = greatest(p2p_transfer.bytes_done, EXCLUDED.bytes_done),
       duration_ms = coalesce(EXCLUDED.duration_ms, p2p_transfer.duration_ms),
       resumes = greatest(p2p_transfer.resumes, EXCLUDED.resumes),
       ice_restarts = greatest(p2p_transfer.ice_restarts, EXCLUDED.ice_restarts),
       ${client} = coalesce(EXCLUDED.${client}, p2p_transfer.${client}),
       ${buildCol} = coalesce(EXCLUDED.${buildCol}, p2p_transfer.${buildCol}),
       sink = coalesce(EXCLUDED.sink, p2p_transfer.sink),
       updated_at = now()`,
    [
      shareHash(shareId),
      attempt,
      r.outcome,
      r.code,
      r.path,
      r.bytesDone,
      r.durationMs,
      r.resumes,
      r.iceRestarts,
      r.client,
      build || null,
      r.sink,
    ],
  );
}
