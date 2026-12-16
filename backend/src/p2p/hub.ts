// Local signaling sockets of this instance: room events (NOTIFY), pairing, TURN issuance,
// presence heartbeat, ping liveness, reconciliation after a lost LISTEN connection, and
// shutdown (oneSafe6_common/share-protocol/SPEC.md §4.6, §4.9–§4.15). A socket that goes away is OFFLINE, never
// CLOSED: only `bye`, the REST close, the offline grace (purge) and the operator close a share.
import type { FastifyInstance } from 'fastify';
import type { WebSocketServer } from 'ws';
import { config } from '../config.js';
import { sha256 } from '../crypto.js';
import {
  ctlMessage,
  instanceId,
  notifyRoom,
  notifyVerification,
  onAnyVerification,
  onResync,
  pool,
  PRESENCE_FRESH_SECONDS,
  type RoomMessage,
  shareHash,
  SQL_SENDER_ONLINE,
  sqlDeadline,
  tx,
} from '../db.js';
import type { Lang } from '../i18n.js';
import { explainRejection } from '../inbound/explain.js';

import {
  iceServers,
  mintTurnCredential,
  type TurnCredential,
  turnCredentialFor,
  turnCredentialFresh,
  turnEnabled,
  turnTtl,
} from '../turn.js';
import type { Conn } from './conn.js';
import { errMsg, log } from './log.js';
import { CLOSE, peerRole, RELAY_TYPES } from './protocol.js';

const HEARTBEAT_MS = 20_000;
const PING_MS = 25_000;
const MAX_MISSED_PONGS = 2;
/** New sockets beyond this are closed with 1013 `overloaded`. */
export const MAX_LOCAL_SOCKETS = 1000;
/** Per client (IPv4 address or IPv6 /64): sockets whose hello has not completed, and sockets in all (§4.1). */
export const MAX_CLIENT_PREAUTH_SOCKETS = 8;
export const MAX_CLIENT_SOCKETS = 32;
const SHUTDOWN_GRACE_MS = 2000;
/** After `done`: the socket stays open this long for the client's last `report` (§4.9), then closes 1000 `done`. */
export const DONE_GRACE_MS = 3000;

const conns = new Map<string, Conn>(); // connId → every local socket, from upgrade to close
const perClient = new Map<string, { total: number; preAuth: number }>(); // clientKey → its live sockets
let shuttingDown = false;
let heartbeatTimer: NodeJS.Timeout | null = null;
let pingTimer: NodeJS.Timeout | null = null;
let heartbeatRunning = false;

export const isShuttingDown = () => shuttingDown;
export const localSocketCount = () => conns.size;

/**
 * Admits a new socket against the instance cap and its client's caps (§4.1); false → the caller closes it with
 * 1013 `overloaded`. Nobody can hold every slot of the instance from one address or one IPv6 /64.
 */
export function admitConn(conn: Conn): boolean {
  if (conns.size >= MAX_LOCAL_SOCKETS) return false;
  if (conn.client !== null) {
    const n = perClient.get(conn.client) ?? { total: 0, preAuth: 0 };
    if (n.total >= MAX_CLIENT_SOCKETS || n.preAuth >= MAX_CLIENT_PREAUTH_SOCKETS) return false;
    n.total++;
    n.preAuth++;
    perClient.set(conn.client, n);
    conn.preAuth = true;
  }
  conns.set(conn.id, conn);
  return true;
}

/** The socket registered: it no longer counts against its client's pre-hello cap. */
export function helloCompleted(conn: Conn): void {
  if (!conn.preAuth) return;
  conn.preAuth = false;
  const n = perClient.get(conn.client!);
  if (n) n.preAuth--;
}

function forgetClient(conn: Conn): void {
  helloCompleted(conn);
  if (conn.client === null) return;
  const n = perClient.get(conn.client);
  if (n && --n.total <= 0) perClient.delete(conn.client);
}

/**
 * `peer-ready.session` of the joined recipient: first 16 hex of sha256(nonce) for a fresh proof (as in 1a), of
 * sha256(nonce + ':' + session_gen) for a resumed attempt (U11), so the sender starts a fresh transfer.
 */
export const sessionOf = (nonce: string, sessionGen = 0) =>
  sha256(sessionGen === 0 ? nonce : `${nonce}:${sessionGen}`).toString('hex').slice(0, 16);

type FreshRow = { id: string; role: string; nonce: string | null; row_gen: number | null; v_gen: number | null };

/** Live rows of a share; a recipient row carries its own generation and its verification's current one. */
const freshRows = (shareId: string) =>
  pool.query<FreshRow>(
    `SELECT c.id, c.role, c.nonce, c.session_gen AS row_gen, v.session_gen AS v_gen
       FROM p2p_conn c LEFT JOIN verification v ON c.role = 'recipient' AND v.nonce = c.nonce
      WHERE c.share_id = $1 AND c.last_seen_at > now() - make_interval(secs => $2)`,
    [shareId, PRESENCE_FRESH_SECONDS],
  );

/** A recipient row of the verification's current generation: only such a row pairs (§4.9, §18.6). */
const currentGen = (r: FreshRow | undefined): r is FreshRow & { nonce: string; v_gen: number } =>
  !!r?.nonce && r.v_gen !== null && (r.row_gen ?? 0) === r.v_gen;

// --- Recipient session rules (§4.5 step 3, also on re-registration §4.15) -----------------

/** Verification columns read (FOR UPDATE) before a recipient join or re-registration. */
export const RECIPIENT_SESSION_COLUMNS = `status, claimed_mode, share_id, session_gen,
  coalesce(claimed_gen, 0) AS claimed_gen,
  (${sqlDeadline('verification')} <= now()) AS past_deadline,
  ${sqlDeadline('verification')} AS deadline,
  extract(epoch FROM (${sqlDeadline('verification')} - now())) * 1000 AS deadline_in_ms`;

export type RecipientSession = {
  status: string;
  claimed_mode: string | null;
  share_id: string;
  session_gen: number;
  claimed_gen: number;
  past_deadline: boolean;
  deadline: Date;
  deadline_in_ms: string | number;
};

/**
 * May this recipient session hold a signaling socket? `timed`: a verified session or a resumed attempt that has
 * not claimed yet — `welcome.deadline` is sent and the socket closes 4408 at `deadline_at`. `setStatus`: the
 * verification row changes with the refusal (an expired or consumed session); a claimed row never changes here.
 */
export function recipientVerdict(
  v: RecipientSession,
  claims: number,
): { ok: true; timed: boolean } | { ok: false; code: number; reason: string; setStatus?: 'expired' | 'consumed' } {
  if (v.status === 'verified') {
    if (v.past_deadline) return { ok: false, code: CLOSE.deadline, reason: 'deadline', setStatus: 'expired' };
    // No pairing, IP exchange or TURN for a session that cannot claim.
    if (claims >= config.maxClaims) {
      return { ok: false, code: CLOSE.gone, reason: 'claims_exhausted', setStatus: 'consumed' };
    }
    return { ok: true, timed: true };
  }
  if (v.status === 'claimed' && v.claimed_mode === 'p2p') {
    if (v.session_gen > v.claimed_gen) {
      // A resumed attempt (U11): same deadline and cap as a fresh session, status unchanged.
      if (v.past_deadline) return { ok: false, code: CLOSE.deadline, reason: 'deadline' };
      if (claims >= config.maxClaims) return { ok: false, code: CLOSE.gone, reason: 'claims_exhausted' };
      return { ok: true, timed: true };
    }
    return { ok: true, timed: false }; // re-join after a WS drop
  }
  return { ok: false, code: CLOSE.forbidden, reason: 'not_verified' }; // pending, rejected, expired, consumed
}

// --- Room events (§4.4, §4.6, §4.11) ---------------------------------------------

/** listenRoom handler of one socket: every room message, in arrival order, after `welcome`. */
export function roomHandler(conn: Conn): (m: RoomMessage) => void {
  return (m) => conn.serial(() => handleRoom(conn, m));
}

async function handleRoom(conn: Conn, m: RoomMessage): Promise<void> {
  if (m.to !== 'both' && m.to !== conn.role) return;
  // Draining after `done`: the share is over, only a replacement still closes the socket.
  if (conn.draining && m.t !== 'kick') return;
  const b = m.b ?? {};
  if (m.k === 'relay') {
    // Only from the paired peer: a replaced socket whose kick was lost, or a swept row, is ignored.
    if (!RELAY_TYPES.has(m.t) || !m.from || m.from !== conn.peerConn) return;
    if (m.t === 'offer' && typeof b.pc === 'number') conn.resetCandidates(b.pc); // a new exchange starts
    conn.send(m.t, b);
    return;
  }
  switch (m.t) {
    case 'paired': {
      const { session, senderConn, recipientConn } = b;
      if (typeof session !== 'string' || typeof senderConn !== 'string' || typeof recipientConn !== 'string') return;
      if ((conn.role === 'sender' ? senderConn : recipientConn) !== conn.id) return;
      await applyPairing(conn, conn.role === 'sender' ? recipientConn : senderConn, session);
      return;
    }
    case 'peer-offline':
      // `connId` names the socket that left; the purge's sweep (no connId) concerns the current one.
      if (b.role !== peerRole(conn.role)) return;
      if (typeof b.connId === 'string' && b.connId !== conn.peerConn) return;
      conn.peerConn = null;
      await resetPath(conn); // unpaired: no longer a relay room (§4.9)
      conn.send('peer-offline', { role: b.role });
      return;
    case 'claimed':
      conn.send('claimed', {});
      return;
    case 'done':
      // The sender checks the token against its own derivation; the recipient gets no token.
      conn.send('done', conn.role === 'sender' ? { ackToken: b.ackToken } : {});
      conn.drain(DONE_GRACE_MS, 'done'); // the client's `report{done}` follows this message
      return;
    case 'closed': {
      const reason = typeof b.reason === 'string' ? b.reason : 'closed';
      conn.send('closed', { reason });
      conn.end(CLOSE.gone, reason);
      return;
    }
    case 'mode-changed':
      conn.send('mode-changed', { mode: 'server' });
      conn.end(CLOSE.normal, 'mode_changed');
      return;
    case 'kick':
      if (b.connId === conn.id) conn.end(CLOSE.conflict, 'replaced');
      return;
  }
}

/**
 * peer-ready, then turn-creds (in that order, §4.6). Clients treat both as idempotent. The path is forgotten: a
 * client whose channel is still up re-reports it on the turn-creds that follows (§4.3).
 */
async function applyPairing(conn: Conn, peer: string, session: string): Promise<void> {
  conn.peerConn = peer;
  conn.session = session;
  await resetPath(conn);
  conn.send('peer-ready', { session });
  await sendTurnCreds(conn);
}

/** Forgets this socket's reported path (pairing start or end): its row stops counting as a relay room (§4.9). */
async function resetPath(conn: Conn): Promise<void> {
  conn.clearPathState();
  await pool
    .query(`UPDATE p2p_conn SET path = NULL WHERE id = $1 AND path IS NOT NULL`, [conn.id])
    .catch((err: Error) => log.warn({ err: err.message }, 'path reset failed'));
}

/** After a join or a re-registration: `ctl paired` when both a fresh sender and a fresh recipient row exist. */
export async function pairIfReady(shareId: string, chainKey: string): Promise<void> {
  const { rows } = await freshRows(shareId);
  const sender = rows.find((r) => r.role === 'sender');
  const recipient = rows.find((r) => r.role === 'recipient');
  // A recipient row of an older generation (resumed elsewhere) never pairs.
  if (!sender || !currentGen(recipient)) return;
  await notifyRoom(
    shareId,
    ctlMessage('both', 'paired', {
      session: sessionOf(recipient.nonce, recipient.v_gen),
      senderConn: sender.id,
      recipientConn: recipient.id,
    }),
    chainKey,
  );
}

// --- TURN (§4.9, §4.13) -----------------------------------------------------------

/**
 * Relay-room cap (§4.9): other shares with a live row that holds relay credentials still able to allocate
 * (handed within TURN_TTL) and is on a reported relay path, or was handed them in the last 2 min without a path
 * yet, while the other side's row is live too. A client cannot hold a room once its peer left, once it reported
 * `none`, nor past the credentials the per-share mint cap lets it renew.
 */
async function relayRoomAvailable(shareId: string): Promise<boolean> {
  if (config.p2p.maxRelayRooms <= 0) return false;
  const { rows } = await pool.query(
    `SELECT count(DISTINCT c.share_id)::int AS n FROM p2p_conn c
      WHERE c.share_id <> $1
        AND c.last_seen_at > now() - make_interval(secs => $2)
        AND c.relay_issued_at > now() - make_interval(secs => $3)
        AND (c.path = 'relay' OR (c.path IS NULL AND c.relay_issued_at > now() - interval '2 minutes'))
        AND EXISTS (SELECT 1 FROM p2p_conn p
                     WHERE p.share_id = c.share_id AND p.role <> c.role
                       AND p.last_seen_at > now() - make_interval(secs => $2))`,
    [shareId, PRESENCE_FRESH_SECONDS, config.turn.ttlSeconds],
  );
  return rows[0].n < config.p2p.maxRelayRooms;
}

/**
 * The role's credential for this share (§4.13): the username stored on the share row while ≥ 180 s of validity
 * remain, whichever socket of that role asks (reconnects, restarts and resyncs mint nothing); otherwise a new one,
 * at most TURN_MAX_MINTS_PER_ROLE per role over the share's life. Null past that cap.
 */
async function roleCredential(conn: Conn): Promise<TurnCredential | null> {
  const mints = conn.role === 'sender' ? 'turn_mints_sender' : 'turn_mints_recipient';
  const user = conn.role === 'sender' ? 'turn_user_sender' : 'turn_user_recipient';
  const out = await tx(async (c) => {
    const { rows } = await c.query<{ username: string | null; mints: number }>(
      `SELECT ${user} AS username, ${mints} AS mints FROM share WHERE id = $1 FOR UPDATE`,
      [conn.shareId],
    );
    const row = rows[0];
    if (!row) return { cred: null, minted: false };
    const stored = turnCredentialFor(row.username);
    if (turnCredentialFresh(stored)) return { cred: stored, minted: false };
    if (row.mints >= config.turn.maxMintsPerRole) return { cred: null, minted: false };
    const cred = mintTurnCredential();
    await c.query(`UPDATE share SET ${mints} = ${mints} + 1, ${user} = $2 WHERE id = $1`, [conn.shareId, cred.username]);
    return { cred, minted: true };
  });
  if (out.minted) {
    log.info({ share: shareHash(conn.shareId), role: conn.role, turnUser: out.cred!.username }, 'turn credential');
  } else if (!out.cred) {
    log.info({ share: shareHash(conn.shareId), role: conn.role, event: 'turn_cap' }, 'turn credential cap reached');
  }
  return out.cred;
}

/** `turn-creds` to one socket: the role's credentials while ≥ 180 s remain, STUN only past a cap. */
export async function sendTurnCreds(conn: Conn): Promise<void> {
  let cred: TurnCredential | null = null;
  try {
    if (turnEnabled() && (await relayRoomAvailable(conn.shareId))) {
      cred = turnCredentialFresh(conn.turn) ? conn.turn : (conn.turn = await roleCredential(conn));
    }
  } catch (err) {
    log.error({ share: shareHash(conn.shareId), err: errMsg(err) }, 'turn issuance failed: STUN only');
    cred = null;
  }
  if (cred) {
    conn.relayGiven = true;
    await pool
      .query(`UPDATE p2p_conn SET relay_issued_at = now() WHERE id = $1`, [conn.id])
      .catch((err: Error) => log.warn({ err: err.message }, 'relay_issued_at update failed'));
  }
  conn.send('turn-creds', { iceServers: iceServers(cred), ttl: turnTtl(cred), relay: cred !== null });
}

// --- Socket end (§4.9) -------------------------------------------------------------

export async function socketEnded(conn: Conn): Promise<void> {
  conn.ended = true;
  conn.closing = true;
  if (conns.delete(conn.id)) forgetClient(conn);
  conn.clearTimers();
  if (shuttingDown) return; // preClose deletes this instance's rows at once
  await releaseConn(conn);
}

/**
 * Releases the room subscription and the `p2p_conn` row of an ended socket. Idempotent:
 * a hello or a reconciliation that completes after the socket ended calls it again.
 * A socket that disappears is OFFLINE: its sender share starts the grace, the peer is told.
 */
export async function releaseConn(conn: Conn): Promise<void> {
  if (conn.release) {
    const release = conn.release;
    conn.release = null;
    await release().catch((err: Error) => log.warn({ err: err.message }, 'room release failed'));
  }
  if (!conn.registered || conn.rowReleased || shuttingDown) return;
  conn.rowReleased = true;
  let released: boolean;
  try {
    released = await retryOnConflict(() => releaseTx(conn));
  } catch (err) {
    // Not released (DB down, or still conflicting after the retries): a later call may release it again;
    // otherwise the presence sweep (§6.5 step 1) deletes the row and starts the grace.
    conn.rowReleased = false;
    throw err;
  }
  if (!released) return;
  await notifyRoom(
    conn.shareId,
    ctlMessage(peerRole(conn.role), 'peer-offline', { role: conn.role, connId: conn.id }),
    conn.id,
  );
}

/** SQLSTATE of a deadlock / serialization failure: Postgres rolled the transaction back, running it again is safe. */
export const isTxConflict = (err: unknown): boolean => {
  const code = (err as { code?: string } | null)?.code;
  return code === '40P01' || code === '40001';
};

/** Runs a whole transaction again (at most `retries` more times) when it lost a deadlock or a serialization race. */
export async function retryOnConflict<T>(run: () => Promise<T>, retries = 2): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await run();
    } catch (err) {
      if (!isTxConflict(err) || attempt >= retries) throw err;
      log.warn({ attempt, code: (err as { code?: string }).code }, 'transaction conflict: retrying');
    }
  }
}

/**
 * One transaction: a reader never sees the sender OFFLINE (row gone) before its grace has started.
 * Lock order is the global one (§4.5): the `share` row first, then `p2p_conn` rows. This serializes the two
 * releases of one share and never waits on the share while holding a row a join is about to delete.
 */
function releaseTx(conn: Conn): Promise<boolean> {
  return tx(async (c) => {
    await c.query(`SELECT 1 FROM share WHERE id = $1 FOR UPDATE`, [conn.shareId]);
    const { rowCount } = await c.query(`DELETE FROM p2p_conn WHERE id = $1`, [conn.id]);
    // No row: replaced by a newer socket (kick). Final: the share itself ended.
    if (!rowCount || conn.final) return false;
    // The pairing is over: the survivor's path no longer describes a live room (§4.9).
    await c.query(`UPDATE p2p_conn SET path = NULL WHERE share_id = $1 AND path IS NOT NULL`, [conn.shareId]);
    if (conn.role === 'sender') {
      await c.query(
        `UPDATE share s SET sender_left_at = coalesce(s.sender_left_at, now())
          WHERE s.id = $1 AND s.status = 'active' AND s.mode = 'p2p' AND NOT ${SQL_SENDER_ONLINE}`,
        [conn.shareId],
      );
    }
    return true;
  });
}

// --- Recipient deadline (§4.5 step 3) ------------------------------------------------

/** Verified session or resumed attempt not claimed yet: the socket closes with 4408 at `deadline_at`. */
export function armDeadline(conn: Conn, inMs: number): void {
  if (conn.deadlineTimer) clearTimeout(conn.deadlineTimer);
  conn.deadlineTimer = setTimeout(
    () => {
      conn.deadlineTimer = null;
      conn.serial(() => checkRecipientDeadline(conn));
    },
    Math.max(0, inMs) + 500, // the database clock decides; a little late is fine
  );
}

async function checkRecipientDeadline(conn: Conn): Promise<void> {
  const upd = await pool.query(
    `UPDATE verification v SET status = 'expired'
      WHERE v.nonce = $1 AND v.status = 'verified' AND ${sqlDeadline('v')} <= now() RETURNING 1`,
    [conn.nonce],
  );
  if (upd.rowCount) {
    await notifyVerification(conn.nonce!).catch(() => {});
    return conn.close(CLOSE.deadline, 'deadline');
  }
  const { rows } = await pool.query(
    `SELECT v.status, v.session_gen, coalesce(v.claimed_gen, 0) AS claimed_gen,
            extract(epoch FROM (${sqlDeadline('v')} - now())) * 1000 AS remaining_ms
       FROM verification v WHERE v.nonce = $1`,
    [conn.nonce],
  );
  const v = rows[0];
  if (!v) return conn.close(CLOSE.forbidden, 'not_verified');
  // A resume started a newer attempt of this session: this socket belongs to an older one.
  if (conn.sessionGen !== null && v.session_gen !== conn.sessionGen) return conn.close(CLOSE.conflict, 'replaced');
  // Expired by the purge (or the status endpoint) before this timer: same outcome.
  if (v.status === 'expired') return conn.close(CLOSE.deadline, 'deadline');
  const remaining = Number(v.remaining_ms);
  if (v.status === 'verified') return armDeadline(conn, remaining);
  if (v.status === 'claimed' && v.session_gen > v.claimed_gen) {
    // A resumed attempt that has not claimed yet: closed at the deadline, its status unchanged (ack, fallback).
    if (remaining <= 0) return conn.close(CLOSE.deadline, 'deadline');
    return armDeadline(conn, remaining);
  }
  // claimed (possibly through another instance): the socket is kept.
}

// --- Verification events (§4.4 `verification`) ---------------------------------------

type VerificationView = { status: 'pending' | 'verified' | 'rejected' | 'expired'; reason?: string };

/** `reason` in the language of the sender socket's upgrade (AMENDMENT-native §8.2). */
function senderView(
  v: { status: string; reject_reason: string | null; recipient_email: string },
  lang: Lang,
): VerificationView | null {
  switch (v.status) {
    case 'pending':
    case 'verified':
    case 'expired':
      return { status: v.status };
    case 'rejected':
      return { status: 'rejected', reason: explainRejection(v.reject_reason, v.recipient_email, lang) };
    default:
      return null; // claimed / consumed: the sender hears `claimed` / `done` instead
  }
}

/** Every 'verification' NOTIFY (any instance): live attempts to the sender, expiry to the recipient. */
async function onVerification(nonce: string): Promise<void> {
  for (const c of conns.values()) {
    if (c.role === 'recipient' && c.nonce === nonce && c.registered) c.serial(() => checkRecipientDeadline(c));
  }
  const senders = [...conns.values()].filter((c) => c.role === 'sender' && c.registered && !c.closing && !c.draining);
  if (senders.length === 0) return;
  const { rows } = await pool.query(
    `SELECT v.share_id, v.status, v.reject_reason, s.recipient_email
       FROM verification v JOIN share s ON s.id = v.share_id WHERE v.nonce = $1`,
    [nonce],
  );
  const v = rows[0];
  if (!v) return;
  for (const c of senders) {
    if (c.shareId !== v.share_id) continue;
    const event = senderView(v, c.lang);
    if (!event) return;
    // Per socket and nonce, a status is sent once (the `received` NOTIFY never repeats a `pending` line).
    c.serial(() => {
      if (c.verificationSent.get(nonce) === event.status) return;
      c.verificationSent.set(nonce, event.status);
      c.send('verification', event);
    });
  }
}

/** Verification events are handled one at a time per nonce: a slow read never overtakes a later event. */
const verificationChains = new Map<string, Promise<void>>();
function queueVerification(nonce: string): void {
  const next = (verificationChains.get(nonce) ?? Promise.resolve())
    .then(() => onVerification(nonce))
    .catch((err) => log.warn({ err: errMsg(err) }, 'verification event failed'));
  verificationChains.set(nonce, next);
  void next.then(() => {
    if (verificationChains.get(nonce) === next) verificationChains.delete(nonce);
  });
}

// --- Heartbeat, liveness and reconciliation (§4.9, §4.15) ----------------------------

/** Refreshes this instance's live rows; a live socket whose row vanished is re-registered. */
async function heartbeat(): Promise<void> {
  if (heartbeatRunning) return;
  heartbeatRunning = true;
  try {
    const live = [...conns.values()].filter((c) => c.registered && !c.closing);
    if (live.length === 0) return;
    // Only rows of live sockets: a row whose DELETE failed is left to the purge's sweep.
    const { rows } = await pool.query<{ id: string }>(
      `UPDATE p2p_conn SET last_seen_at = now() WHERE instance_id = $1 AND id = ANY($2) RETURNING id`,
      [instanceId, live.map((c) => c.id)],
    );
    const seen = new Set(rows.map((r) => r.id));
    for (const c of live) if (!seen.has(c.id)) c.serial(() => reconcile(c, 'missing'));
  } catch (err) {
    log.warn({ err: errMsg(err) }, 'presence heartbeat failed (retried next tick)');
  } finally {
    heartbeatRunning = false;
  }
}

function pingAll(): void {
  for (const c of conns.values()) {
    if (c.closing) continue;
    // Pongs come from the browser's network stack: they prove the connection, not the page's JS.
    if (c.missedPongs >= MAX_MISSED_PONGS) {
      c.socket.terminate(); // → OFFLINE
      continue;
    }
    c.missedPongs++;
    try {
      c.socket.ping();
    } catch {
      c.socket.terminate();
    }
  }
}

type Refusal = { code: number; reason: string; verificationChanged?: boolean };

/** Re-inserts the row of a live socket (truncated UNLOGGED table, sweep during a DB outage). */
function reRegister(conn: Conn): Promise<Refusal | null> {
  return retryOnConflict(() => reRegisterTx(conn));
}

function reRegisterTx(conn: Conn): Promise<Refusal | null> {
  return tx(async (c) => {
    if (conn.role === 'sender') {
      // Global lock order (§4.5): the share row before any p2p_conn row.
      await c.query(`SELECT 1 FROM share WHERE id = $1 FOR UPDATE`, [conn.shareId]);
    } else {
      // The §4.5 step 3 rules again (deadline, resumed attempt, cap), lock order verification then share.
      const { rows } = await c.query<RecipientSession>(
        `SELECT ${RECIPIENT_SESSION_COLUMNS} FROM verification WHERE nonce = $1 FOR UPDATE`,
        [conn.nonce],
      );
      const v = rows[0];
      if (!v) return { code: CLOSE.forbidden, reason: 'not_verified' };
      const { rows: sr } = await c.query(`SELECT claims FROM share WHERE id = $1 FOR UPDATE`, [conn.shareId]);
      const verdict = recipientVerdict(v, sr[0]?.claims ?? 0);
      if (!verdict.ok) {
        if (verdict.setStatus) {
          await c.query(`UPDATE verification SET status = $2 WHERE nonce = $1`, [conn.nonce, verdict.setStatus]);
        }
        return { code: verdict.code, reason: verdict.reason, verificationChanged: !!verdict.setStatus };
      }
      // A resume happened since this socket joined: it belongs to an older attempt.
      if (conn.sessionGen !== null && v.session_gen !== conn.sessionGen) return { code: CLOSE.conflict, reason: 'replaced' };
    }
    await c.query(
      `DELETE FROM p2p_conn WHERE share_id = $1 AND role = $2 AND last_seen_at <= now() - make_interval(secs => $3)`,
      [conn.shareId, conn.role, PRESENCE_FRESH_SECONDS],
    );
    const ins = await c.query(
      `INSERT INTO p2p_conn (id, share_id, role, nonce, instance_id, session_gen) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT DO NOTHING`,
      [conn.id, conn.shareId, conn.role, conn.nonce, instanceId, conn.role === 'recipient' ? conn.sessionGen : null],
    );
    if (ins.rowCount === 0) {
      // The slot is held by another (fresher) socket of this role.
      const { rows } = await c.query(`SELECT nonce FROM p2p_conn WHERE share_id = $1 AND role = $2`, [
        conn.shareId,
        conn.role,
      ]);
      const same = conn.role === 'sender' || rows[0]?.nonce === conn.nonce;
      return { code: CLOSE.conflict, reason: same ? 'replaced' : 'busy' };
    }
    if (conn.role === 'sender') {
      await c.query(`UPDATE share SET sender_left_at = NULL WHERE id = $1 AND status = 'active' AND mode = 'p2p'`, [
        conn.shareId,
      ]);
    }
    return null;
  });
}

/** Pairing from the rows, for this socket only (every instance reconciles its own sockets on resync). */
async function pairLocal(conn: Conn): Promise<void> {
  const { rows } = await freshRows(conn.shareId);
  const sender = rows.find((r) => r.role === 'sender');
  const recipient = rows.find((r) => r.role === 'recipient');
  const mine = conn.role === 'sender' ? sender : recipient;
  const peer = conn.role === 'sender' ? recipient : sender;
  // A recipient socket whose row is of an older generation (a resume happened) is never paired again.
  if (conn.role === 'recipient' && mine?.id === conn.id && !currentGen(recipient)) {
    return conn.close(CLOSE.conflict, 'replaced');
  }
  if (mine?.id === conn.id && peer && currentGen(recipient)) {
    await applyPairing(conn, peer.id, sessionOf(recipient.nonce, recipient.v_gen));
  } else if (conn.peerConn) {
    conn.peerConn = null;
    await resetPath(conn);
    conn.send('peer-offline', { role: peerRole(conn.role) });
  }
}

/**
 * Brings one live socket back in line with the database: emits what a lost `ctl` would
 * have produced, re-registers a missing row, re-runs pairing, then (`resync`) tells the client.
 */
async function reconcile(conn: Conn, why: 'resync' | 'missing'): Promise<void> {
  if (conn.ended) return;
  const { rows } = await pool.query(
    `SELECT status, mode, close_reason, (expires_at < now()) AS expired FROM share WHERE id = $1`,
    [conn.shareId],
  );
  const s = rows[0];
  if (!s) return conn.end(CLOSE.gone, 'not_found');
  if (s.status === 'exhausted') {
    if (conn.role === 'recipient') {
      conn.send('done', {});
      return conn.drain(DONE_GRACE_MS, 'done');
    }
    return conn.end(CLOSE.gone, 'exhausted'); // the token is gone: the sender maps the code (§3.3 step 8 (d))
  }
  if (s.status !== 'active' || s.expired) {
    const reason: string = s.status === 'active' ? 'expired' : (s.close_reason ?? s.status);
    conn.send('closed', { reason });
    return conn.end(CLOSE.gone, reason);
  }
  if (s.mode !== 'p2p') {
    conn.send('mode-changed', { mode: 'server' });
    return conn.end(CLOSE.normal, 'mode_changed');
  }

  const exists = await pool.query(`SELECT 1 FROM p2p_conn WHERE id = $1`, [conn.id]);
  let reinserted = false;
  if (!exists.rowCount) {
    const refusal = await reRegister(conn);
    if (refusal) {
      if (refusal.verificationChanged) await notifyVerification(conn.nonce!).catch(() => {});
      return conn.close(refusal.code, refusal.reason);
    }
    reinserted = true;
    log.info({ share: shareHash(conn.shareId), role: conn.role, why }, 'signaling row re-registered');
    if (conn.ended) {
      // The socket ended meanwhile: its release ran before this row existed.
      conn.rowReleased = false;
      return releaseConn(conn);
    }
  }
  if (why === 'resync') await pairLocal(conn);
  // The peer may have been told `peer-offline` (sweep): re-pair both sides.
  if (reinserted) await pairIfReady(conn.shareId, conn.id);
  if (why === 'resync') conn.send('resync', {});
}

// --- Lifecycle -----------------------------------------------------------------------

/** Starts the presence heartbeat, pings and the reconciliation hooks (after migrate()). */
export function startPresence(): void {
  onResync(() => {
    for (const c of conns.values()) if (c.registered && !c.closing) c.serial(() => reconcile(c, 'resync'));
  });
  onAnyVerification(queueVerification);
  heartbeatTimer = setInterval(() => void heartbeat(), HEARTBEAT_MS);
  pingTimer = setInterval(pingAll, PING_MS);
}

/**
 * @fastify/websocket preClose (deploy, restart): every socket gets 1012 `restart` and
 * reconnects to the next instance; this instance's rows are deleted and the senders'
 * grace starts. A share is never closed on shutdown.
 */
export async function preClose(this: FastifyInstance): Promise<void> {
  shuttingDown = true;
  if (heartbeatTimer) clearInterval(heartbeatTimer);
  if (pingTimer) clearInterval(pingTimer);
  for (const c of conns.values()) c.close(CLOSE.restart, 'restart');
  try {
    const { rows } = await pool.query<{ id: string; share_id: string; role: 'sender' | 'recipient' }>(
      `DELETE FROM p2p_conn WHERE instance_id = $1 RETURNING id, share_id, role`,
      [instanceId],
    );
    const senderShares = [...new Set(rows.filter((r) => r.role === 'sender').map((r) => r.share_id))];
    if (senderShares.length > 0) {
      await pool.query(
        `UPDATE share s SET sender_left_at = coalesce(s.sender_left_at, now())
          WHERE s.id = ANY($1) AND s.status = 'active' AND s.mode = 'p2p' AND NOT ${SQL_SENDER_ONLINE}`,
        [senderShares],
      );
    }
    // Peers held by other instances learn that this side left (OFFLINE).
    await Promise.all(
      rows.map((r) =>
        notifyRoom(r.share_id, ctlMessage(peerRole(r.role), 'peer-offline', { role: r.role, connId: r.id })).catch(
          () => {},
        ),
      ),
    );
  } catch (err) {
    log.error({ err: errMsg(err) }, 'signaling shutdown cleanup failed');
  }
  await closeServer(this.websocketServer);
}

/**
 * @fastify/websocket errorHandler: socket errors are client-caused (oversized frame → 1009,
 * invalid UTF-8 → 1007, reset): logged without a stack, then the socket is dropped (OFFLINE).
 */
export function socketError(error: Error, socket: { terminate(): void }): void {
  log.warn({ err: error.message }, 'signaling socket error');
  socket.terminate();
}

/** ws waits for every client's closing handshake: bounded, then the rest are terminated. */
function closeServer(wss: WebSocketServer): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      for (const ws of wss.clients) ws.terminate();
    }, SHUTDOWN_GRACE_MS);
    wss.close(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}
