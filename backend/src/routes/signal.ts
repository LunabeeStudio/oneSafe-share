// P2P ("Direct") signaling over WebSocket (oneSafe6_common/share-protocol/SPEC.md §4). The sender's socket
// is its presence and is authenticated by the sender secret (first frame); the
// recipient's socket needs the DKIM-verified session (cookie, checked before the
// upgrade) and is check 1 of the P2P key gate (claim is check 2). Messages between the
// two sides always go through the share's NOTIFY channel, so the sockets may live on
// different instances. No IP leaves before pairing: `peer-ready` (and TURN credentials)
// only once both sides are present, and the sender creates its RTCPeerConnection then.
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type pg from 'pg';
import type { RawData, WebSocket } from 'ws';
import { appBuildTag, appClient } from '../app.js';
import { clientKey, config, isAllowedOrigin, isIpDenied, isLimitExempt } from '../config.js';
import { decodeB64Url32, sha256, timingSafeEqualBuf } from '../crypto.js';
import {
  closeShareTx,
  ctlMessage,
  instanceId,
  listenRoom,
  notifyRoom,
  notifyVerification,
  pool,
  PRESENCE_FRESH_SECONDS,
  shareHash,
  SQL_GRACE_ELAPSED,
  tx,
} from '../db.js';
import { Conn } from '../p2p/conn.js';
import {
  admitConn,
  armDeadline,
  helloCompleted,
  isShuttingDown,
  isTxConflict,
  pairIfReady,
  RECIPIENT_SESSION_COLUMNS,
  type RecipientSession,
  recipientVerdict,
  releaseConn,
  roomHandler,
  sendTurnCreds,
  socketEnded,
} from '../p2p/hub.js';
import { errMsg, log, setLog } from '../p2p/log.js';
import {
  BUILD_RE,
  CLIENT_TYPES,
  CLOSE,
  ENVELOPE_MAX_BYTES,
  isObject,
  parseReport,
  peerRole,
  rebuildRelay,
  RELAY_TYPES,
  type Role,
  SIG_ACCEPTED,
} from '../p2p/protocol.js';
import { lang, sendError } from '../i18n.js';
import { currentAttempt, recordAbort, recordPath, recordReport } from '../p2p/telemetry.js';
import { loadOwnedVerification } from './verifications.js';

const SHARE_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const HELLO_TIMEOUT_MS = 5000;
/** Per socket: client messages of any type, relayed messages, DB-writing reports and abort codes. */
const MAX_MESSAGES = 3000;
const MAX_RELAYS = 2000;
const MAX_REPORTS = 4;
const MAX_ABORT_WRITES = 4;
const PATH_MIN_INTERVAL_MS = 2000;
const TURN_REFRESH_MIN_INTERVAL_MS = 30_000;

/** Per-IP upgrade limits (see @fastify/rate-limit registration in server.ts). */
const limit = (max: number) => ({ rateLimit: { max, timeWindow: '1 minute' } });

// Upgrade refusals answer HTTP (`{error, code}`): the browser only sees 1006, its REST probe finds the reason (§4.8).

/** Recipient upgrade: share of the verified session, found in preValidation. */
const recipientShares = new WeakMap<object, string>();

export async function signalRoutes(app: FastifyInstance) {
  setLog(app.log);

  // Sender: authenticated by the first frame hello{secret}; Origin checked when present (PUBLIC_URL or an alias;
  // native apps send none).
  app.get<{ Params: { id: string } }>(
    '/api/shares/:id/signal',
    {
      websocket: true,
      config: limit(20),
      preValidation: async (req, reply) => {
        if (!SHARE_ID_RE.test(req.params.id)) return sendError(reply, 400, 'bad_share_id');
        if (isIpDenied(req.ip)) return sendError(reply, 403, 'denied');
        const origin = req.headers.origin;
        if (origin !== undefined && !isAllowedOrigin(origin)) return sendError(reply, 403, 'forbidden');
      },
    },
    (socket, req) => accept(socket, req, 'sender', req.params.id, null),
  );

  // Recipient, before the upgrade (the verification state is checked on hello{}): either an app's
  // `Authorization: Bearer <sessionToken>` — no Origin check, a browser cannot attach it to a WebSocket upgrade —
  // or the session cookie (`__Host-osv_<nonce>`, Path=/) with an exact Origin (AMENDMENT-native §5.2).
  app.get<{ Params: { nonce: string } }>(
    '/api/verifications/:nonce/signal',
    {
      websocket: true,
      config: limit(30),
      preValidation: async (req, reply) => {
        if (!NONCE_RE.test(req.params.nonce)) return sendError(reply, 400, 'bad_nonce');
        if (isIpDenied(req.ip)) return sendError(reply, 403, 'denied');
        if (req.headers.authorization === undefined && !isAllowedOrigin(req.headers.origin)) {
          return sendError(reply, 403, 'forbidden');
        }
        const v = await loadOwnedVerification(req, reply);
        if (!v) return reply; // 404/403 already sent
        recipientShares.set(req, v.share_id);
      },
    },
    (socket, req) => {
      const shareId = recipientShares.get(req);
      if (!shareId) return void socket.close(CLOSE.forbidden, 'forbidden');
      accept(socket, req, 'recipient', shareId, req.params.nonce);
    },
  );
}

function accept(socket: WebSocket, req: FastifyRequest, role: Role, shareId: string, nonce: string | null): void {
  if (isShuttingDown()) return void socket.close(CLOSE.restart, 'restart');
  const ip = req.ip;
  const conn = new Conn(socket, role, shareId, nonce);
  conn.client = isLimitExempt(ip) ? null : clientKey(ip);
  // App socket (valid X-Share-App on the upgrade): telemetry build/client derived from it (AMENDMENT-native §6).
  conn.app = req.shareApp;
  conn.lang = lang(req);
  if (!admitConn(conn)) return void socket.close(CLOSE.tryLater, 'overloaded');
  conn.helloTimer = setTimeout(() => conn.close(CLOSE.unauthenticated, 'hello_timeout'), HELLO_TIMEOUT_MS);
  // Node 22 crashes on an unhandled rejection: every handler catches.
  socket.on('message', (data, isBinary) => {
    try {
      onFrame(conn, data, isBinary);
    } catch (err) {
      log.error({ conn: conn.id, err: errMsg(err) }, 'signaling frame failed');
      conn.close(CLOSE.protocol, 'bad_message');
    }
  });
  socket.on('pong', () => {
    conn.missedPongs = 0;
  });
  socket.on('close', () => {
    socketEnded(conn).catch((err) => log.warn({ conn: conn.id, err: errMsg(err) }, 'signaling cleanup failed'));
  });
}

// --- Frames (§4.2, §4.3, §4.14) -------------------------------------------------------

/** Synchronous checks in arrival order, then the handler is queued behind the previous ones. */
function onFrame(conn: Conn, data: RawData, isBinary: boolean): void {
  if (conn.closing) return;
  if (isBinary) return conn.close(CLOSE.protocol, 'bad_message');
  const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length > ENVELOPE_MAX_BYTES) return conn.close(CLOSE.protocol, 'too_large');
  if (!conn.takeToken()) return conn.close(CLOSE.protocol, 'rate_limited');
  if (++conn.messages > MAX_MESSAGES) return conn.close(CLOSE.protocol, 'too_many');
  let env: unknown;
  try {
    env = JSON.parse(buf.toString('utf8'));
  } catch {
    return conn.close(CLOSE.protocol, 'bad_message');
  }
  if (!isObject(env) || typeof env.sig !== 'number') return conn.close(CLOSE.protocol, 'bad_message');
  if (!SIG_ACCEPTED.includes(env.sig)) return conn.close(CLOSE.sigVersion, 'sig_version');
  if (!conn.checkSeq(env.seq)) return conn.close(CLOSE.protocol, 'bad_seq');
  const build = env.build ?? '';
  const b = env.b === undefined ? {} : env.b;
  if (typeof build !== 'string' || !BUILD_RE.test(build) || typeof env.t !== 'string' || !isObject(b)) {
    return conn.close(CLOSE.protocol, 'bad_message');
  }
  const t = env.t;
  if (!conn.helloSeen) {
    if (t !== 'hello') return conn.close(CLOSE.protocol, 'not_allowed');
    conn.helloSeen = true;
    if (conn.helloTimer) clearTimeout(conn.helloTimer);
    conn.helloTimer = null;
    // Apps send `"build":"unknown"`: an app socket's telemetry build is `<platform>-<build>` of its X-Share-App.
    conn.build = conn.app ? appBuildTag(conn.app) : build;
    // Never the hello body: it carries the sender secret.
    const app = conn.app ? `${conn.app.platform}/${conn.app.build}` : undefined;
    log.info({ share: shareHash(conn.shareId), role: conn.role, build, sig: env.sig, app }, 'signaling client');
    return conn.queueInbound(() => hello(conn, b));
  }
  if (t === 'hello' || !CLIENT_TYPES[conn.role].has(t)) return conn.close(CLOSE.protocol, 'not_allowed');
  if (conn.draining && t !== 'report') return; // after `done`: the last report only (§4.9)
  conn.queueInbound(() => handleMessage(conn, t, b));
}

async function handleMessage(conn: Conn, t: string, b: Record<string, unknown>): Promise<void> {
  if (RELAY_TYPES.has(t)) return relay(conn, t, b);
  switch (t) {
    case 'path':
      return onPath(conn, b);
    case 'report':
      return onReport(conn, b);
    case 'turn-refresh':
      return onTurnRefresh(conn);
    case 'bye':
      return onBye(conn, b);
  }
}

/** Relayed only while paired, rebuilt from its schema, sanitized, through NOTIFY (§4.6). */
async function relay(conn: Conn, t: string, b: Record<string, unknown>): Promise<void> {
  if (++conn.relays > MAX_RELAYS) return conn.close(CLOSE.protocol, 'too_many');
  const r = rebuildRelay(t, b);
  if (!r.ok) return conn.error(r.error);
  if (t === 'abort' && ++conn.aborts <= MAX_ABORT_WRITES) {
    recordAbort(conn.shareId, r.b.code as string).catch((err) => log.warn({ err: errMsg(err) }, 'abort telemetry failed'));
  }
  if (!conn.peerConn) return conn.error('peer_absent');
  if (t === 'offer') conn.resetCandidates(r.pc);
  if (!conn.allowCandidates(r.pc, r.candidates)) return conn.error('bad_candidate');
  // Not awaited: notifyRoom keeps this socket's order (one chain per connection).
  notifyRoom(conn.shareId, { v: 1, k: 'relay', to: peerRole(conn.role), from: conn.id, t, b: r.b }, conn.id).catch(
    (err) => {
      log.warn({ share: shareHash(conn.shareId), err: errMsg(err) }, 'relay notify failed');
      conn.error('bad_message');
    },
  );
}

/**
 * `path {type}`: the row's path ('none' = no PeerConnection any more → NULL). At most one write per 2 s: a newer
 * report inside that interval is kept and written when it ends (only the latest one), never dropped.
 */
async function onPath(conn: Conn, b: Record<string, unknown>): Promise<void> {
  const type = b.type;
  if (type !== 'direct' && type !== 'relay' && type !== 'none') return conn.error('bad_message');
  // Only a socket handed relay credentials can be on a relay: no fake relay rooms.
  if (type === 'relay' && !conn.relayGiven) return;
  conn.pendingPath = type === 'none' ? null : type;
  const wait = conn.lastPathAt + PATH_MIN_INTERVAL_MS - Date.now();
  if (wait > 0) {
    conn.pathTimer ??= setTimeout(() => {
      conn.pathTimer = null;
      conn.queueInbound(() => writePath(conn));
    }, wait);
    return;
  }
  await writePath(conn);
}

async function writePath(conn: Conn): Promise<void> {
  const path = conn.pendingPath;
  conn.pendingPath = undefined;
  if (path === undefined || path === conn.lastPath) return;
  conn.lastPath = path;
  conn.lastPathAt = Date.now();
  await recordPath(conn.shareId, conn.id, path);
}

async function onReport(conn: Conn, b: Record<string, unknown>): Promise<void> {
  if (++conn.reports > MAX_REPORTS) return;
  const report = parseReport(conn.role, b);
  if (!report) return conn.error('bad_message');
  report.client ??= appClient(conn.app); // an app without `client` (Android) is `<platform>/mobile`

  const attempt = await currentAttempt(conn.shareId);
  if (attempt === null) return;
  const key = `${attempt}:${report.outcome}`; // the first per (role, attempt, outcome) only
  if (conn.reportKeys.has(key)) return;
  conn.reportKeys.add(key);
  await recordReport(conn.shareId, attempt, conn.role, conn.build, report);
}

function onTurnRefresh(conn: Conn): void {
  if (!conn.peerConn) return conn.error('not_paired');
  const now = Date.now();
  if (now - conn.lastTurnRefreshAt < TURN_REFRESH_MIN_INTERVAL_MS) return conn.error('rate_limited');
  conn.lastTurnRefreshAt = now;
  conn.serial(() => sendTurnCreds(conn)); // ordered with the peer-ready / turn-creds of a pairing
}

/** Explicit sender exit (pagehide or "Arrêter"): the only socket event that closes a share. */
async function onBye(conn: Conn, b: Record<string, unknown>): Promise<void> {
  const reason = b.reason === 'stop' ? 'sender_stop' : b.reason === 'pagehide' ? 'sender_bye' : null;
  if (!reason) return conn.error('bad_message');
  await tx(async (c) => {
    const { rows } = await c.query(`SELECT mode, status FROM share WHERE id = $1 FOR UPDATE`, [conn.shareId]);
    // After a fallback the share is in server mode: a late bye never destroys the uploaded copy.
    if (rows[0]?.mode !== 'p2p' || rows[0].status !== 'active') return;
    await closeShareTx(c, conn.shareId, reason); // ctl closed reaches both sides at COMMIT
  });
}

// --- Join (§4.5) --------------------------------------------------------------------------

type Joined = {
  ok: true;
  expiresAt: string;
  /** A fresh row of the other role exists. */
  peer: boolean;
  /** connId of the row this socket replaced (same role / same recipient session). */
  replaced: string | null;
  /** Recipient, verified and unclaimed (or a resumed attempt not claimed yet): the verification's deadline_at. */
  deadline: string | null;
  deadlineInMs: number | null;
};
type Refusal = { ok: false; code: number; reason: string; verificationChanged?: boolean };
const refuse = (code: number, reason: string, verificationChanged = false): Refusal => ({
  ok: false,
  code,
  reason,
  verificationChanged,
});

/** A refusal whose writes must be rolled back. */
class Rollback extends Error {
  constructor(readonly refusal: Refusal) {
    super(refusal.reason);
  }
}

/**
 * Join transaction; a unique_violation (a concurrent insert of the same role) is retried once or refused.
 * A deadlock / serialization failure (40P01 / 40001: Postgres rolled it back) is run again once.
 */
async function joinTx(
  fn: (c: pg.PoolClient) => Promise<Joined | Refusal>,
  onConflict: Refusal | 'retry',
): Promise<Joined | Refusal> {
  let uniqueRetries = 0;
  let conflictRetries = 0;
  for (;;) {
    try {
      return await tx(fn);
    } catch (err) {
      if (err instanceof Rollback) return err.refusal;
      if (isTxConflict(err) && conflictRetries++ < 1) continue;
      if ((err as { code?: string }).code !== '23505') throw err;
      if (onConflict !== 'retry') return onConflict;
      if (uniqueRetries++ >= 1) return refuse(CLOSE.tryLater, 'unavailable');
    }
  }
}

async function freshRow(c: pg.PoolClient, shareId: string, role: Role): Promise<boolean> {
  const { rows } = await c.query(
    `SELECT EXISTS (SELECT 1 FROM p2p_conn WHERE share_id = $1 AND role = $2
                      AND last_seen_at > now() - make_interval(secs => $3)) AS fresh`,
    [shareId, role, PRESENCE_FRESH_SECONDS],
  );
  return rows[0].fresh === true;
}

/**
 * Refusals the locking join would give anyway, decided without a lock: no such share, or a live P2P share whose
 * secret does not match. Anything else (mode, status, expiry, a matching secret) is left to senderJoin.
 */
async function senderPrecheck(shareId: string, secret: Buffer | null): Promise<Refusal | null> {
  const { rows } = await pool.query(
    `SELECT mode, status, sender_secret_hash, (expires_at < now()) AS expired FROM share WHERE id = $1`,
    [shareId],
  );
  const s = rows[0];
  if (!s) return refuse(CLOSE.gone, 'not_found');
  if (s.mode !== 'p2p' || s.status !== 'active' || s.expired || !s.sender_secret_hash) return null;
  if (!secret || !timingSafeEqualBuf(sha256(secret), s.sender_secret_hash)) return refuse(CLOSE.unauthenticated, 'bad_secret');
  return null;
}

/** Lock order everywhere (hello, claim, ack): verification row, then share row. */
function senderJoin(conn: Conn, secret: Buffer | null): Promise<Joined | Refusal> {
  return joinTx(async (c) => {
    const { rows } = await c.query(
      `SELECT s.mode, s.status, s.sender_secret_hash, s.expires_at, (s.expires_at < now()) AS expired,
              ${SQL_GRACE_ELAPSED} AS grace_elapsed
         FROM share s WHERE s.id = $1 FOR UPDATE OF s`,
      [conn.shareId],
    );
    const s = rows[0];
    if (!s) return refuse(CLOSE.gone, 'not_found');
    if (s.mode !== 'p2p') return refuse(CLOSE.gone, 'mode_server');
    // The status is public through /meta: checking it before the secret leaks nothing.
    if (s.status !== 'active') return refuse(CLOSE.gone, s.status);
    if (s.expired) return refuse(CLOSE.gone, 'expired');
    if (!secret || !timingSafeEqualBuf(sha256(secret), s.sender_secret_hash)) {
      return refuse(CLOSE.unauthenticated, 'bad_secret');
    }
    if (s.grace_elapsed) {
      // Back after the offline grace: the share is closed now (the purge would do it anyway).
      await closeShareTx(c, conn.shareId, 'sender_offline');
      return refuse(CLOSE.gone, 'sender_offline');
    }
    // The newest sender socket wins; the replaced one gets 4409 `replaced` (kick).
    const old = await c.query(`DELETE FROM p2p_conn WHERE share_id = $1 AND role = 'sender' RETURNING id`, [
      conn.shareId,
    ]);
    await c.query(`INSERT INTO p2p_conn (id, share_id, role, instance_id) VALUES ($1, $2, 'sender', $3)`, [
      conn.id,
      conn.shareId,
      instanceId,
    ]);
    const online = await c.query(
      `UPDATE share SET sender_left_at = NULL
        WHERE id = $1 AND status = 'active' AND mode = 'p2p' AND expires_at > now()`,
      [conn.shareId],
    );
    if (online.rowCount === 0) throw new Rollback(refuse(CLOSE.gone, 'expired'));
    return {
      ok: true,
      expiresAt: new Date(s.expires_at).toISOString(),
      peer: await freshRow(c, conn.shareId, 'recipient'),
      replaced: old.rows[0]?.id ?? null,
      deadline: null,
      deadlineInMs: null,
    };
  }, 'retry');
}

function recipientJoin(conn: Conn): Promise<Joined | Refusal> {
  return joinTx(
    async (c) => {
      const { rows: vr } = await c.query<RecipientSession>(
        `SELECT ${RECIPIENT_SESSION_COLUMNS} FROM verification WHERE nonce = $1 FOR UPDATE`,
        [conn.nonce],
      );
      const v = vr[0];
      if (!v || v.share_id !== conn.shareId) return refuse(CLOSE.forbidden, 'not_verified');
      const { rows: sr } = await c.query(
        `SELECT s.mode, s.status, s.claims, s.expires_at, (s.expires_at < now()) AS expired,
                ${SQL_GRACE_ELAPSED} AS grace_elapsed
           FROM share s WHERE s.id = $1 FOR UPDATE OF s`,
        [conn.shareId],
      );
      const s = sr[0];
      if (!s) return refuse(CLOSE.gone, 'not_found');
      if (s.mode !== 'p2p') return refuse(CLOSE.gone, 'mode_server');
      if (s.status !== 'active') return refuse(CLOSE.gone, s.status);
      if (s.expired) return refuse(CLOSE.gone, 'expired');
      if (s.grace_elapsed) return refuse(CLOSE.gone, 'closed');

      // deadline_at (§18.5), resumed attempts (§18.6) and the claim cap.
      const verdict = recipientVerdict(v, s.claims);
      if (!verdict.ok) {
        if (verdict.setStatus) {
          await c.query(`UPDATE verification SET status = $2 WHERE nonce = $1`, [conn.nonce, verdict.setStatus]);
        }
        return refuse(verdict.code, verdict.reason, !!verdict.setStatus);
      }

      // One recipient session at a time; a stale row (crashed instance) does not count.
      await c.query(
        `DELETE FROM p2p_conn WHERE share_id = $1 AND role = 'recipient'
            AND last_seen_at <= now() - make_interval(secs => $2)`,
        [conn.shareId, PRESENCE_FRESH_SECONDS],
      );
      const { rows: held } = await c.query(`SELECT id, nonce FROM p2p_conn WHERE share_id = $1 AND role = 'recipient'`, [
        conn.shareId,
      ]);
      let replaced: string | null = null;
      if (held[0]) {
        if (held[0].nonce !== conn.nonce) return refuse(CLOSE.conflict, 'busy');
        replaced = held[0].id as string; // the same session reconnecting
        await c.query(`DELETE FROM p2p_conn WHERE id = $1`, [replaced]);
      }
      // The row carries the attempt's generation: only the current one pairs and satisfies the claim (§18.6).
      await c.query(
        `INSERT INTO p2p_conn (id, share_id, role, nonce, instance_id, session_gen)
         VALUES ($1, $2, 'recipient', $3, $4, $5)`,
        [conn.id, conn.shareId, conn.nonce, instanceId, v.session_gen],
      );
      conn.sessionGen = v.session_gen;
      await c.query(`UPDATE verification SET joined_at = coalesce(joined_at, now()) WHERE nonce = $1`, [conn.nonce]);
      return {
        ok: true,
        expiresAt: new Date(s.expires_at).toISOString(),
        peer: await freshRow(c, conn.shareId, 'sender'),
        replaced,
        deadline: verdict.timed ? new Date(v.deadline).toISOString() : null,
        deadlineInMs: verdict.timed ? Number(v.deadline_in_ms) : null,
      };
    },
    refuse(CLOSE.conflict, 'busy'),
  );
}

/** First frame: LISTEN first, then check and register in one locking transaction (§4.5). */
async function hello(conn: Conn, b: Record<string, unknown>): Promise<void> {
  const secret = conn.role === 'sender' ? decodeB64Url32(b.secret) : null;
  if (conn.role === 'sender') {
    // Cheap pre-check, no lock: a hello for an unknown share or with a wrong secret never reaches the
    // listener connection (LISTEN/UNLISTEN). The locking join below stays the authoritative check.
    let early: Refusal | null;
    try {
      early = await senderPrecheck(conn.shareId, secret);
    } catch {
      return conn.close(CLOSE.tryLater, 'unavailable');
    }
    if (early) return conn.close(early.code, early.reason);
  }
  try {
    conn.release = await listenRoom(conn.shareId, roomHandler(conn));
  } catch {
    return conn.close(CLOSE.tryLater, 'unavailable'); // listener down: the client retries with its backoff
  }
  if (conn.ended) return releaseConn(conn);

  let out: Joined | Refusal;
  try {
    out = conn.role === 'sender' ? await senderJoin(conn, secret) : await recipientJoin(conn);
  } catch (err) {
    log.error({ share: shareHash(conn.shareId), role: conn.role, err: errMsg(err) }, 'signaling join failed');
    return conn.close(CLOSE.tryLater, 'unavailable');
  }
  if (!out.ok) {
    // Live views (SSE, the sender's page) learn about an expired or consumed session.
    if (out.verificationChanged) await notifyVerification(conn.nonce!).catch(() => {});
    return conn.close(out.code, out.reason);
  }
  conn.registered = true;
  helloCompleted(conn);
  if (conn.ended) return releaseConn(conn); // gone during the join: OFFLINE at once
  if (conn.closing) return; // closing (protocol violation meanwhile): its end releases the row

  conn.send('welcome', {
    role: conn.role,
    connId: conn.id,
    mode: 'p2p',
    expiresAt: out.expiresAt,
    peer: out.peer,
    ...(out.deadline ? { deadline: out.deadline } : {}),
  });
  conn.open(); // room events received since the LISTEN follow the welcome
  if (out.replaced) {
    await notifyRoom(conn.shareId, ctlMessage(conn.role, 'kick', { connId: out.replaced }), conn.id).catch((err) =>
      log.warn({ share: shareHash(conn.shareId), err: errMsg(err) }, 'kick notify failed'),
    );
  }
  if (out.deadlineInMs !== null) armDeadline(conn, out.deadlineInMs);
  if (out.peer) {
    await pairIfReady(conn.shareId, conn.id).catch((err) => {
      // Without pairing this socket would wait forever: the client's reconnect redoes the join.
      log.warn({ share: shareHash(conn.shareId), err: errMsg(err) }, 'pairing notify failed');
      conn.close(CLOSE.tryLater, 'unavailable');
    });
  }
}
