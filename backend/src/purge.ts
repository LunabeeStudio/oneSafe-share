// Scheduled purge (every instance, every minute): reaps stale signaling rows, destroys
// the secrets of expired, abandoned and unacknowledged shares, expires stale
// verifications, and drops old metadata (proof logs and transfer outcomes kept 30 days).
// Every UPDATE uses RETURNING, so each share is notified once even with concurrent purges.
import { config } from './config.js';
import {
  ctlMessage,
  notifyRoom,
  notifyRoomTx,
  notifyVerification,
  pool,
  PRESENCE_FRESH_SECONDS,
  recordOutcome,
  SQL_GRACE_ELAPSED,
  SQL_GRACE_MINUTES,
  SQL_SENDER_ONLINE,
  sqlDeadline,
  tx,
} from './db.js';
import { notifySender } from './mailer.js';

type ClosedShare = {
  id: string;
  mode: string;
  sender_email: string | null;
  recipient_email: string;
  grace_min?: number;
};

export async function purgeOnce(): Promise<void> {
  // 1. Stale signaling rows (instance crash, DB outage): the sender goes OFFLINE, its grace
  //    starts. A row swept while its socket is still open is re-registered by its instance's heartbeat.
  const stale = await pool.query(
    `DELETE FROM p2p_conn WHERE last_seen_at < now() - make_interval(secs => $1) RETURNING share_id, role`,
    [PRESENCE_FRESH_SECONDS],
  );
  const senderShares = [...new Set(stale.rows.filter((r) => r.role === 'sender').map((r) => r.share_id as string))];
  if (senderShares.length > 0) {
    const left = await pool.query(
      `UPDATE share s SET sender_left_at = coalesce(s.sender_left_at, now())
        WHERE s.id = ANY($1) AND s.status = 'active' AND NOT ${SQL_SENDER_ONLINE} RETURNING s.id`,
      [senderShares],
    );
    for (const { id } of left.rows) {
      await notifyRoom(id, ctlMessage('recipient', 'peer-offline', { role: 'sender' })).catch(() => {});
    }
  }

  // 2. Expiry (both modes); expiry wins over the P2P offline grace.
  const expired = await tx(async (c) => {
    const { rows } = await c.query<ClosedShare>(
      `UPDATE share SET status='expired', close_reason='expired', ciphertext=NULL, iv=NULL, k2_wrapped=NULL,
              sender_secret_hash=NULL, cancel_token_hash=NULL, closed_at=now()
        WHERE status='active' AND expires_at < now()
        RETURNING id, mode, sender_email, recipient_email`,
    );
    for (const s of rows) {
      if (s.mode !== 'p2p') continue;
      await recordOutcome(c, s.id, 'expired', 'expired', 'expired');
      await notifyRoomTx(c, s.id, ctlMessage('both', 'closed', { reason: 'expired' }));
    }
    return rows;
  });
  for (const s of expired) {
    if (s.mode === 'p2p') {
      notifySender(
        s.sender_email,
        'oneSafe Share : votre partage direct a expiré',
        `Votre partage direct destiné à ${s.recipient_email} a expiré sans avoir été reçu.\n`,
      );
    } else {
      notifySender(
        s.sender_email,
        'oneSafe Share : votre partage a expiré',
        `Votre partage destiné à ${s.recipient_email} a expiré. Les données ont été supprimées.\n`,
      );
    }
  }

  // 3. P2P offline grace elapsed (per share: an app sender's is P2P_APP_SENDER_GRACE_MIN): the sender is gone for good.
  const abandoned = await tx(async (c) => {
    const { rows } = await c.query<ClosedShare>(
      `UPDATE share s SET status='closed', close_reason='sender_offline', k2_wrapped=NULL,
              sender_secret_hash=NULL, cancel_token_hash=NULL, closed_at=now()
        WHERE s.status='active' AND ${SQL_GRACE_ELAPSED}
        RETURNING s.id, s.mode, s.sender_email, s.recipient_email, ${SQL_GRACE_MINUTES} AS grace_min`,
    );
    for (const s of rows) {
      await recordOutcome(c, s.id, 'closed', 'sender_offline', 'sender_offline');
      await notifyRoomTx(c, s.id, ctlMessage('both', 'closed', { reason: 'sender_offline' }));
    }
    return rows;
  });
  for (const s of abandoned) {
    notifySender(
      s.sender_email,
      'oneSafe Share : votre partage direct a été fermé',
      `Votre partage direct destiné à ${s.recipient_email} a été fermé : ` +
        `l'expéditeur est resté déconnecté plus de ${s.grace_min} minutes.\n`,
    );
  }

  // 4. Server mode, claimed but never acknowledged: ciphertext and K2 destroyed 10 min after the last claim.
  await pool.query(
    `UPDATE share SET status='exhausted', close_reason='unacked', ciphertext=NULL, k2_wrapped=NULL, closed_at=now()
      WHERE mode='server' AND status='active' AND last_claim_at < now() - make_interval(mins => $1)`,
    [config.serverAckWindowMinutes],
  );

  // 5. Verifications: pending proofs past the 20-min window, verified sessions past their deadline
  //    (`deadline_at`: proof + 30 min in Direct mode, + 5 min in server mode), claimed sessions whose
  //    share is gone. A claimed row is never expired: past its deadline it only loses the right to resume.
  const pending = await pool.query(
    `UPDATE verification SET status='expired'
      WHERE status='pending' AND created_at < now() - make_interval(mins => $1) RETURNING nonce`,
    [config.verificationTtlMinutes],
  );
  const verified = await pool.query(
    `UPDATE verification v SET status='expired'
      WHERE v.status='verified' AND ${sqlDeadline('v')} <= now() RETURNING v.nonce`,
  );
  await pool.query(
    `UPDATE verification v SET status='consumed' FROM share s
      WHERE v.share_id = s.id AND v.status='claimed' AND s.status <> 'active'`,
  );
  // Live views (SSE, P2P sender, recipient signaling) learn about the expiry.
  for (const { nonce } of [...pending.rows, ...verified.rows]) await notifyVerification(nonce).catch(() => {});

  // 6. Retention. A verification's IP only serves the 10-minute attempt limits.
  await pool.query(
    `UPDATE verification SET client_ip = NULL, user_agent = NULL
      WHERE (client_ip IS NOT NULL OR user_agent IS NOT NULL) AND created_at < now() - interval '10 minutes'`,
  );
  await pool.query(`DELETE FROM share WHERE status <> 'active' AND closed_at < now() - interval '7 days'`);
  await pool.query(`DELETE FROM inbound_log WHERE received_at < now() - interval '30 days'`);
  await pool.query(`DELETE FROM p2p_transfer WHERE created_at < now() - interval '30 days'`);
}

export function startPurge(intervalMs = 60_000): NodeJS.Timeout {
  const run = () => purgeOnce().catch((err) => console.error('[purge] failed', err.message));
  run();
  return setInterval(run, intervalMs);
}
