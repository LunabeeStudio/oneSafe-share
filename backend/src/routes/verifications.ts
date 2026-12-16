import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { clientKey, config, cookieName, legacyCookieName } from '../config.js';
import { decodeB64Url32, randomB64Url, randomHex, sha256, timingSafeEqualBuf, unwrapK2 } from '../crypto.js';
import {
  ctlMessage,
  LEGACY_VERIFIED_DEADLINE_SECONDS,
  notifyRoom,
  notifyRoomTx,
  notifyVerification,
  pool,
  PRESENCE_FRESH_SECONDS,
  recordOutcome,
  shareHash,
  SQL_GRACE_ELAPSED,
  SQL_SENDER_ONLINE,
  sqlDeadline,
  tx,
  verificationEvents,
} from '../db.js';
import { type ApiErrorCode, API_ERRORS, type Lang, lang, sendError, withLang } from '../i18n.js';
import { explainRejection } from '../inbound/explain.js';
import { proofSubject } from '../inbound/proof.js';
import { notifySender } from '../mailer.js';
import { webmailFor } from '../webmail.js';
import { jsonBody, rawBodies, sanitizeSenderName } from './shares.js';

const NONCE_RE = /^[0-9a-f]{32}$/;
/**
 * Verifications one client (IPv4 address, IPv6 /64) may start on one share per 10 min. Counted per client: the
 * shareId alone travels in mails and proxies, and a per-share count let anyone who saw it keep the recipient out.
 */
const MAX_ATTEMPTS_PER_10_MIN = 10;
/** All clients together, per share and 10 min: bounds the rows and the sender's live view, not a lockout lever. */
const MAX_SHARE_ATTEMPTS_PER_10_MIN = 60;
/** A session may start at most this many resumed attempts (U11, §18.6 row 8). */
const MAX_SESSION_GEN = 10;

/**
 * Legacy fallback only: a session proven before r3 (NULL `deadline_at`) must claim or join before
 * created_at + 15 min. Every other deadline check reads the stored `deadline_at` (sqlDeadline, §18.5).
 */
export const VERIFIED_DEADLINE_MS = LEGACY_VERIFIED_DEADLINE_SECONDS * 1000;

const SSE_HEARTBEAT_MS = 15_000;
/** `Authorization: Bearer <sessionToken>` (AMENDMENT-native §5.2): scheme case-insensitive, one space, 32 B b64url. */
const BEARER_RE = /^bearer ([A-Za-z0-9_-]{43})$/i;

/** Per-IP rate limits (see @fastify/rate-limit registration in server.ts). */
const limit = (max: number, timeWindow: string) => ({ config: { rateLimit: { max, timeWindow } } });

/**
 * Web session cookie (AMENDMENT-native §11): `__Host-osv_<nonce>` (https) at Path=/ (required by the prefix; the
 * per-nonce name keeps sessions apart), no Domain. `maxAgeSeconds` = 0 clears it. Never set for app requests.
 */
function setSessionCookie(reply: FastifyReply, nonce: string, token: string, maxAgeSeconds: number): void {
  reply.setCookie(cookieName(nonce), token, {
    path: '/',
    httpOnly: true,
    sameSite: 'strict',
    secure: config.publicUrl.startsWith('https://'),
    maxAge: maxAgeSeconds,
  });
}

/** `stage` (pending only, U4): no proof mail yet, or one arrived and its verdict is being computed. */
type PublicStatus = { status: string; stage?: 'waiting' | 'received'; reason?: string; detail?: string };
type VerificationRow = {
  nonce: string;
  share_id: string;
  status: string;
  reject_reason: string | null;
  created_at: Date;
  verified_at: Date | null;
  recipient_email: string;
  /** A proof mail addressed to this nonce arrived (`received_at`, U4). */
  received: boolean;
  /** Pending past the 20-min proof window (database clock). */
  pending_expired: boolean;
  /** Past the session deadline (`deadline_at`, database clock). */
  past_deadline: boolean;
  /** Milliseconds left in the proof window (0 when elapsed), for the SSE hard stop. */
  pending_left_ms: number;
};

/** Columns of VerificationRow, for a query joining `verification v` and `share s`. */
const STATUS_COLUMNS = `v.nonce, v.share_id, v.status, v.reject_reason, v.created_at, v.verified_at, s.recipient_email,
  (v.received_at IS NOT NULL) AS received,
  (v.created_at < now() - make_interval(mins => ${config.verificationTtlMinutes})) AS pending_expired,
  (${sqlDeadline('v')} <= now()) AS past_deadline,
  greatest(0, extract(epoch FROM (v.created_at + make_interval(mins => ${config.verificationTtlMinutes}) - now())) * 1000)::float8
    AS pending_left_ms`;

/** Public status of a verification; lazily expires a stale pending or verified nonce. Texts in `l` (§8.2). */
async function computeStatus(v: VerificationRow, l: Lang): Promise<PublicStatus> {
  let status = v.status;
  if (status === 'pending' && v.pending_expired) {
    const res = await pool.query(`UPDATE verification SET status='expired' WHERE nonce=$1 AND status='pending'`, [
      v.nonce,
    ]);
    if (res.rowCount === 0) return reloadStatus(v.nonce, l); // a verdict landed meanwhile
    status = 'expired';
  } else if (status === 'verified' && v.past_deadline) {
    const res = await pool.query(`UPDATE verification SET status='expired' WHERE nonce=$1 AND status='verified'`, [
      v.nonce,
    ]);
    if (res.rowCount === 0) return reloadStatus(v.nonce, l); // claimed meanwhile
    status = 'expired';
  }
  if (status === 'pending') return { status, stage: v.received ? 'received' : 'waiting' };
  if (status === 'expired' && v.verified_at) {
    // The proof was valid but the session was not used in time.
    return {
      status: 'rejected',
      reason: API_ERRORS.verification_expired[l],
      detail: l === 'en' ? 'session expired' : 'session expirée',
    };
  }
  if (status !== 'rejected' && status !== 'expired') return { status };
  if (status === 'expired') {
    const detail = `${l === 'en' ? 'code expired' : 'code expiré'} (${config.verificationTtlMinutes} min)`;
    return { status: 'rejected', reason: explainRejection('règle 7 : code expiré', v.recipient_email, l), detail };
  }
  // A stored technical reason (inbound rules, in French) stays as is in `detail`.
  const detail = v.reject_reason ?? '';
  return { status: 'rejected', reason: explainRejection(detail, v.recipient_email, l), detail };
}

async function loadRow(nonce: string): Promise<VerificationRow | undefined> {
  const { rows } = await pool.query<VerificationRow>(
    `SELECT ${STATUS_COLUMNS} FROM verification v JOIN share s ON s.id = v.share_id WHERE v.nonce=$1`,
    [nonce],
  );
  return rows[0];
}

const notFoundStatus = (l: Lang): PublicStatus => ({ status: 'rejected', reason: API_ERRORS.verification_not_found[l] });

async function reloadStatus(nonce: string, l: Lang): Promise<PublicStatus> {
  const row = await loadRow(nonce);
  return row ? computeStatus(row, l) : notFoundStatus(l);
}

/** Which credential proved the session: an app's bearer token, the r4 cookie, or the pre-r4 cookie name. */
export type SessionAuth = { kind: 'bearer' | 'cookie' | 'legacy'; token: string };

/**
 * The request's session credential (AMENDMENT-native §5.2, §11): when an `Authorization` header is present it is the
 * only one considered (null when malformed); else the `__Host-osv_<nonce>` cookie, else the legacy `osv_<nonce>`
 * until the cutover date.
 */
export function sessionCredential(req: FastifyRequest, nonce: string): SessionAuth | null {
  const authorization = req.headers.authorization;
  if (authorization !== undefined) {
    const m = BEARER_RE.exec(authorization);
    return m ? { kind: 'bearer', token: m[1] } : null;
  }
  const token = req.cookies[cookieName(nonce)];
  if (token) return { kind: 'cookie', token };
  const legacy = legacyCookieName(nonce);
  const legacyToken = legacy !== cookieName(nonce) ? req.cookies[legacy] : undefined;
  if (legacyToken && Date.now() < config.legacyCookieReadUntil.getTime()) return { kind: 'legacy', token: legacyToken };
  return null;
}

/**
 * Session check: the nonce only answers to the session that requested it (browser cookie or app bearer token).
 * Sends the 404 `verification_not_found` / 403 `session_invalid` itself and returns undefined on failure (also used
 * by the recipient signaling upgrade's preValidation).
 */
export async function loadOwnedVerification(req: FastifyRequest<{ Params: { nonce: string } }>, reply: FastifyReply) {
  const { nonce } = req.params;
  if (!NONCE_RE.test(nonce)) return void sendError(reply, 404, 'verification_not_found');
  const auth = sessionCredential(req, nonce);
  if (!auth) return void sendError(reply, 403, 'session_invalid');
  const { rows } = await pool.query<VerificationRow>(
    `SELECT ${STATUS_COLUMNS}
       FROM verification v JOIN share s ON s.id = v.share_id
      WHERE v.nonce=$1 AND v.session_token_hash=$2`,
    [nonce, sha256(auth.token)],
  );
  if (!rows[0]) return void sendError(reply, 403, 'session_invalid');
  return { ...rows[0], auth };
}

/** The proof mail the recipient sends (§5.6), in the requester's language: same structure, `[nonce8]` tag in both. */
function proofMail(l: Lang, who: string | null, nonce: string): { subject: string; body: string } {
  // Explicit subject: the user sees what they are confirming (anti-phishing). The inbound check requires it.
  const subject = proofSubject(l, who, nonce);
  if (l === 'en') {
    return {
      subject,
      // The anti-phishing line comes first: someone talked into sending it never sees our page, only this mail.
      body:
        'Only send this message if you just asked for it yourself on oneSafe Share. If someone else asked you to send it, do not send it: delete this draft.\n' +
        'Send it as is, from the address that received the link: it confirms this mailbox is yours.\n',
    };
  }
  return {
    subject,
    body:
      "N'envoyez ce message que si vous venez de le demander vous-même sur oneSafe Share. Si quelqu'un d'autre vous a demandé de l'envoyer, ne l'envoyez pas : supprimez ce brouillon.\n" +
      "Envoyez-le tel quel, depuis l'adresse qui a reçu le lien : il confirme que cette boîte est bien la vôtre.\n",
  };
}

type Refusal = { ok: false; status: number; code: ApiErrorCode };
const refuse = (status: number, code: ApiErrorCode): Refusal => ({ ok: false, status, code });

export async function verificationRoutes(app: FastifyInstance) {
  rawBodies(app);

  app.post<{ Params: { id: string } }>('/api/shares/:id/verifications', limit(20, '10 minutes'), async (req, reply) => {
    const { rows } = await pool.query(
      `SELECT s.id, s.status, s.mode, s.claims, s.sender_name, s.sender_email, s.recipient_email,
              (s.expires_at < now()) AS expired, ${SQL_GRACE_ELAPSED} AS grace_elapsed,
              (SELECT coalesce(array_agg(coalesce(v.client_ip, '')), '{}') FROM verification v
                WHERE v.share_id = s.id AND v.created_at > now() - interval '10 minutes') AS recent_ips
         FROM share s WHERE s.id=$1`,
      [req.params.id],
    );
    const s = rows[0];
    if (!s) return sendError(reply, 404, 'not_found');
    if (s.status !== 'active' || s.expired || s.grace_elapsed) return sendError(reply, 410, 'gone');
    if (s.claims >= config.maxClaims) return sendError(reply, 410, 'claims_exhausted');
    // A P2P sender being offline does not block: the recipient may wait for it.
    const recent: string[] = s.recent_ips;
    const client = clientKey(req.ip);
    const own = recent.filter((ip) => clientKey(ip) === client).length;
    if (own >= MAX_ATTEMPTS_PER_10_MIN || recent.length >= MAX_SHARE_ATTEMPTS_PER_10_MIN) {
      return sendError(reply, 429, 'too_many_attempts');
    }

    // U1: only the provider class of the recipient's address leaves the server (never throws, ≤ 1.5 s).
    const webmail = webmailFor(s.recipient_email);
    const nonce = randomHex(16);
    const token = randomB64Url(32);
    await pool.query(
      // The IP feeds the 10-minute attempt limits above and is cleared by the purge after that; no user-agent kept.
      `INSERT INTO verification (nonce, share_id, session_token_hash, client_ip) VALUES ($1,$2,$3,$4)`,
      [nonce, s.id, sha256(token), req.ip],
    );
    // App: the token is returned as the bearer `sessionToken` and no cookie is ever set (an iOS cookie would land on
    // disk outside the safe, AMENDMENT-native §5.1). Web: the HttpOnly cookie, covering the worst case (a proof at
    // the end of the 20-min window, then the 30-min Direct session).
    if (!req.shareApp) setSessionCookie(reply, nonce, token, config.verificationCookieSeconds);
    // Feeds the P2P sender's live view of verification attempts.
    await notifyVerification(nonce).catch((err: Error) => req.log.warn({ err: err.message }, 'verification notify failed'));
    const l = withLang(reply);
    const { subject, body } = proofMail(l, sanitizeSenderName(s.sender_name) || s.sender_email || null, nonce);
    const sessionMinutes = s.mode === 'p2p' ? config.p2pSessionMinutes : config.verifiedSlackMinutes;
    return reply.code(201).send({
      nonce,
      address: `verify+${nonce}@${config.verifyDomain}`,
      subject,
      body,
      expiresInSeconds: config.verificationTtlMinutes * 60,
      // Upper bound from creation: the proof window, then the session after the proof.
      claimWithinSeconds: (config.verificationTtlMinutes + sessionMinutes) * 60,
      webmail: await webmail,
      ...(req.shareApp ? { sessionToken: token } : {}),
    });
  });

  // Polling fallback (every 2 s from the page when SSE is unavailable): same payloads as the SSE stream.
  app.get<{ Params: { nonce: string } }>('/api/verifications/:nonce/status', limit(120, '1 minute'), async (req, reply) => {
    const v = await loadOwnedVerification(req, reply);
    if (!v) return;
    return computeStatus(v, withLang(reply));
  });

  // Server-Sent Events (§18.3): pushes the status as soon as the proof mail arrives ("received") and
  // once it is judged (Postgres NOTIFY), then closes once it is final. One promise chain per stream:
  // payloads go out in NOTIFY order, `stage` never goes back from "received" to "waiting", a payload
  // equal to the previous one is not repeated, and a mailed proof always shows "received" before its
  // verdict. Unnamed messages (default `message` event). Heartbeats keep proxies open.
  app.get<{ Params: { nonce: string } }>('/api/verifications/:nonce/events', limit(30, '1 minute'), async (req, reply) => {
    const v = await loadOwnedVerification(req, reply);
    if (!v) return;
    const nonce = v.nonce;
    const l = lang(req);
    reply.hijack();
    const res = reply.raw;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'Content-Language': l,
      Vary: 'Accept-Language',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no', // nginx: do not buffer the stream
    });

    let closed = false;
    let chain: Promise<void> = Promise.resolve();
    let lastJson: string | null = null;
    let sentReceived = false;
    let hardStop: NodeJS.Timeout | null = null;
    const close = () => {
      if (closed) return;
      closed = true;
      verificationEvents.off(nonce, onEvent);
      clearInterval(heartbeat);
      if (hardStop) clearTimeout(hardStop);
      res.end();
    };
    const write = (st: PublicStatus) => {
      const json = JSON.stringify(st);
      if (json === lastJson) return; // de-duplication
      lastJson = json;
      res.write(`data: ${json}\n\n`);
    };
    const deliver = (row: VerificationRow | undefined, st: PublicStatus, final: boolean) => {
      if (closed) return;
      if (st.status === 'pending') {
        // Monotonic stage: never back to "waiting" once "received" was sent.
        if (!(st.stage === 'waiting' && sentReceived)) {
          if (st.stage === 'received') sentReceived = true;
          write(st);
        }
        if (final) close();
        return;
      }
      // No skip: a mailed proof shows "received" before its verdict, however fast the DKIM check was.
      if (row?.received && !sentReceived) {
        sentReceived = true;
        write({ status: 'pending', stage: 'received' });
      }
      write(st);
      close();
    };
    /** Appends "reload the row, then send" to this stream's chain. `first` arms the hard stop. */
    const step = (opts: { first?: boolean; final?: boolean } = {}) => {
      chain = chain
        .then(async () => {
          if (closed) return;
          const row = await loadRow(nonce);
          const st = row ? await computeStatus(row, l) : notFoundStatus(l);
          if (opts.first && row && st.status === 'pending') {
            // End of the proof window + 1 s on the database clock, whenever the stream was opened.
            hardStop = setTimeout(() => step({ final: true }), Number(row.pending_left_ms) + 1000);
          }
          deliver(row, st, opts.final === true);
        })
        .catch(close);
    };
    const onEvent = () => step();
    // Subscribe first, then compute the initial payload through the chain: no NOTIFY can be missed.
    verificationEvents.on(nonce, onEvent);
    const heartbeat = setInterval(() => {
      if (!closed) res.write(': keep-alive\n\n');
    }, SSE_HEARTBEAT_MS);
    req.raw.on('close', close);
    step({ first: true });
  });

  // U11 (§18.6): Direct mode, same share, same browser (the HttpOnly cookie is the only credential),
  // within 30 min after the proof: a new attempt without a new e-mail. Bumps `session_gen`, which gives
  // the next pairing a new `peer-ready.session` (the sender starts a fresh transfer); the next claim of
  // that generation counts against the 3-claim cap. The page calls it only on an explicit action.
  app.post<{ Params: { nonce: string } }>(
    '/api/verifications/:nonce/resume',
    { ...limit(30, '1 minute'), bodyLimit: 1024 },
    async (req, reply) => {
        if (req.headers['x-share-client'] !== '2') return sendError(reply, 409, 'reload');
      const v = await loadOwnedVerification(req, reply);
      if (!v) return;
      type ResumeOk = { ok: true; body: Record<string, unknown>; kicked: string | null; shareId: string };
      const out = await tx(async (c): Promise<ResumeOk | Refusal> => {
        const { rows: vr } = await c.query(
          `SELECT status, claimed_mode, session_gen, ${sqlDeadline('verification')} AS deadline,
                  (${sqlDeadline('verification')} <= now()) AS past_deadline
             FROM verification WHERE nonce=$1 FOR UPDATE`,
          [v.nonce],
        );
        const { rows: sr } = await c.query(
          `SELECT s.id, s.mode, s.status, s.claims, (s.expires_at < now()) AS expired,
                  ${SQL_GRACE_ELAPSED} AS grace_elapsed
             FROM share s WHERE s.id=$1 FOR UPDATE OF s`,
          [v.share_id],
        );
        const ver = vr[0];
        const s = sr[0];
        if (!ver || (ver.status !== 'verified' && ver.status !== 'claimed')) return refuse(409, 'not_verified');
        if (ver.status === 'verified' && ver.past_deadline) {
          await c.query(`UPDATE verification SET status='expired' WHERE nonce=$1`, [v.nonce]);
          return refuse(410, 'verification_expired');
        }
        if (!s || s.status !== 'active' || s.expired || s.grace_elapsed) {
          await c.query(`UPDATE verification SET status='consumed' WHERE nonce=$1`, [v.nonce]);
          return refuse(410, 'gone');
        }
        const result = (mode: string) => ({
          status: ver.status as string,
          mode,
          deadline: new Date(ver.deadline).toISOString(),
          claimsLeft: Math.max(0, config.maxClaims - s.claims),
        });
        // Server mode: nothing to resume; the page runs the server claim (normal, row 2a or fallback re-claim).
        if (s.mode === 'server') return { ok: true, body: result('server'), kicked: null, shareId: s.id };
        if (ver.status === 'claimed') {
          // The row still serves the ack and the fallback re-claim: its status is left as is.
          if (ver.claimed_mode !== 'p2p') return refuse(409, 'not_verified');
          if (ver.past_deadline) return refuse(410, 'verification_expired');
        }
        if (s.claims >= config.maxClaims) {
          if (ver.status === 'verified') await c.query(`UPDATE verification SET status='consumed' WHERE nonce=$1`, [v.nonce]);
          return refuse(410, 'claims_exhausted');
        }
        // A socket of this session is still live (this tab or another one): the page closes its own first.
        const { rows: live } = await c.query(
          `SELECT 1 FROM p2p_conn WHERE share_id = $1 AND role = 'recipient' AND nonce = $2
              AND last_seen_at > now() - make_interval(secs => $3)`,
          [s.id, v.nonce, PRESENCE_FRESH_SECONDS],
        );
        if (live.length > 0) return refuse(409, 'busy');
        if (ver.session_gen >= MAX_SESSION_GEN) return refuse(429, 'too_many_attempts');
        await c.query(`UPDATE verification SET session_gen = session_gen + 1 WHERE nonce=$1`, [v.nonce]);
        // A stale row of an older generation can never pair again; its socket (if any) is kicked.
        const { rows: stale } = await c.query<{ id: string }>(
          `DELETE FROM p2p_conn WHERE share_id = $1 AND role = 'recipient' AND nonce = $2 RETURNING id`,
          [s.id, v.nonce],
        );
        return { ok: true, body: result('p2p'), kicked: stale[0]?.id ?? null, shareId: s.id };
      });
      if (!out.ok) {
        if (out.code === 'verification_expired' || out.code === 'gone' || out.code === 'claims_exhausted') {
          // Live views (SSE, the sender's page) learn about an expired or consumed session.
          await notifyVerification(v.nonce).catch(() => {});
        }
        return sendError(reply, out.status, out.code);
      }
      if (out.kicked) {
        await notifyRoom(out.shareId, ctlMessage('recipient', 'kick', { connId: out.kicked })).catch((err: Error) =>
          req.log.warn({ err: err.message }, 'resume kick notify failed'),
        );
      }
      return out.body;
    },
  );

  // Releases K2 (and, in server mode, the stored blob) to the verified session. The read
  // is NOT consumed here: it is counted by the ack (or, unacked, by the purge / the P2P
  // sender's 'delivered' close). Max 3 counted claims per share, each from a DKIM-verified
  // session: a fresh proof, or a Direct attempt resumed within 30 min of the proof (U11).
  app.post<{ Params: { nonce: string } }>(
    '/api/verifications/:nonce/claim',
    { ...limit(30, '1 minute'), bodyLimit: 1024 },
    async (req, reply) => {
        const v = await loadOwnedVerification(req, reply);
      if (!v) return;
      // A cached pre-v2 page cannot decrypt v2: refuse before any state change.
      if (req.headers['x-share-client'] !== '2') return sendError(reply, 409, 'reload');
      const out = await tx(async (c) => {
        const { rows: vr } = await c.query(
          `SELECT status, claimed_mode, session_gen, coalesce(claimed_gen, 0) AS claimed_gen,
                  (${sqlDeadline('verification')} <= now()) AS past_deadline,
                  (claimed_at > now() - make_interval(mins => $2)) AS recent_claim
             FROM verification WHERE nonce=$1 FOR UPDATE`,
          [v.nonce, config.serverAckWindowMinutes],
        );
        const ver = vr[0];
        if (!ver) return refuse(409, 'not_verified');
        // Check 2 of the P2P key gate: the joined socket belongs to the attempt being claimed (its generation).
        const { rows: sr } = await c.query(
          `SELECT s.id, s.recipient_email, s.mode, s.status, s.ciphertext, s.k2_wrapped, s.claims, s.declared_size,
                  s.expires_at, (s.expires_at < now()) AS expired, ${SQL_GRACE_ELAPSED} AS grace_elapsed,
                  ${SQL_SENDER_ONLINE} AS sender_online,
                  EXISTS (SELECT 1 FROM p2p_conn pcr WHERE pcr.share_id = s.id AND pcr.role = 'recipient'
                            AND pcr.nonce = $2 AND pcr.last_seen_at > now() - make_interval(secs => $3)
                            AND coalesce(pcr.session_gen, 0) = $4) AS joined
             FROM share s WHERE s.id=$1 FOR UPDATE OF s`,
          [v.share_id, v.nonce, PRESENCE_FRESH_SECONDS, ver.session_gen],
        );
        const s = sr[0];
        const consume = () => c.query(`UPDATE verification SET status='consumed' WHERE nonce=$1`, [v.nonce]);

        // Row 1: a verified session past its deadline needs a new proof.
        if (ver.status === 'verified' && ver.past_deadline) {
          await c.query(`UPDATE verification SET status='expired' WHERE nonce=$1`, [v.nonce]);
          return refuse(410, 'verification_expired');
        }
        const isClaimed = ver.status === 'claimed';
        // A resumed attempt (U11) that has not claimed yet: a newer generation than the last counted claim.
        const resumed = isClaimed && ver.session_gen > ver.claimed_gen;
        // Row 1r: a resumed attempt past the deadline; the row still serves the ack and the fallback.
        if (resumed && s?.mode === 'p2p' && ver.past_deadline) return refuse(410, 'verification_expired');
        const active = !!s && s.status === 'active' && !s.expired && !s.grace_elapsed;
        // Row 2a: same-session re-claim within the ack window (lost response, mode switch): no new claim.
        const reclaim =
          isClaimed &&
          !resumed &&
          ver.recent_claim === true &&
          active &&
          (s.mode === 'p2p' || !!s.ciphertext);
        // Row 2r: counted re-claim of a resumed Direct attempt, before the deadline.
        const resumedClaim = resumed && ver.claimed_mode === 'p2p' && s?.mode === 'p2p' && !ver.past_deadline;
        // The session claimed in P2P, then the sender fell back to the server: no new proof needed.
        const fallbackReclaim = isClaimed && ver.claimed_mode === 'p2p' && s?.mode === 'server';
        if (ver.status !== 'verified' && !reclaim && !resumedClaim && !fallbackReclaim) return refuse(409, 'not_verified');
        if (!active) {
          await consume();
          return refuse(410, 'gone');
        }
        if (!reclaim && !fallbackReclaim && s.claims >= config.maxClaims) {
          if (!resumedClaim) await consume(); // a resumed attempt keeps its status (ack, fallback)
          return refuse(410, 'claims_exhausted');
        }
        if (s.mode === 'p2p') {
          // K2 only once both peers are on the signaling channel (check 2 of the P2P gate).
            if (!s.sender_online) return refuse(409, 'sender_offline');
          if (!s.joined) return refuse(409, 'not_joined');
        } else if (!s.ciphertext) {
          await consume();
          return refuse(410, 'gone');
        }

        // Response values computed before COMMIT: a failure here can never burn a claim.
        const headers = {
          'X-Share-Id': s.id as string,
          'X-Share-Recipient': encodeURIComponent(s.recipient_email),
          'X-Share-K2': unwrapK2(s.k2_wrapped, s.id).toString('base64'),
          'X-Share-Mode': s.mode as string,
        };
        if (reclaim) {
          // last_claim_at is only set when the fallback PUT reset it: the 10-min unacked purge still applies.
          await c.query(`UPDATE share SET last_claim_at = coalesce(last_claim_at, now()) WHERE id=$1`, [s.id]);
          await c.query(`UPDATE verification SET claimed_mode=$2 WHERE nonce=$1`, [v.nonce, s.mode]);
        } else if (fallbackReclaim) {
          // Not counted, and the unacked window never slides: only the first post-fallback re-claim starts it.
          // claimed_gen follows session_gen: a resumed attempt is closed here, so a later retry of this
          // claim (lost response, reload before decryption) is an ordinary row 2a re-claim.
          await c.query(
            `UPDATE verification SET claimed_at=now(), claimed_mode=$2, claimed_gen=session_gen WHERE nonce=$1`,
            [v.nonce, s.mode],
          );
          await c.query(`UPDATE share SET last_claim_at = coalesce(last_claim_at, now()) WHERE id=$1`, [s.id]);
        } else {
          // A fresh claim, or a resumed attempt (row 2r): counted; this generation is now the claimed one.
          await c.query(
            `UPDATE verification SET status='claimed', claimed_at=now(), claimed_mode=$2, claimed_gen=session_gen
              WHERE nonce=$1`,
            [v.nonce, s.mode],
          );
          const { rows: claimed } = await c.query(
            `UPDATE share SET claims = claims + 1, last_claim_at = now() WHERE id=$1 RETURNING claims`,
            [s.id],
          );
          if (s.mode === 'p2p') {
            await c.query(
              `INSERT INTO p2p_transfer (share_hash, attempt, declared_bytes, sender_client)
               SELECT $1, $2, $3, (SELECT sender_client FROM p2p_transfer WHERE share_hash = $1 AND attempt = 0)
               ON CONFLICT (share_hash, attempt) DO UPDATE SET declared_bytes = EXCLUDED.declared_bytes, updated_at = now()`,
              [shareHash(s.id), claimed[0].claims, s.declared_size],
            );
            await notifyRoomTx(c, s.id, ctlMessage('sender', 'claimed'));
          }
        }
        return {
          ok: true as const,
          headers,
          body: s.mode === 'server' ? Buffer.from(s.ciphertext) : null,
          shareTtlSeconds: Math.ceil((new Date(s.expires_at).getTime() - Date.now()) / 1000),
        };
      });
      if (!out.ok) return sendError(reply, out.status, out.code);
      // A claimed cookie session stays usable while the share is active (re-claim, fallback, ack); a legacy cookie
      // moves to the r4 name. A bearer session or an app request never gets a cookie (AMENDMENT-native §5.1, §5.2).
      if (v.auth.kind !== 'bearer' && !req.shareApp) {
        setSessionCookie(reply, v.nonce, v.auth.token, Math.max(60, out.shareTtlSeconds));
      }
      reply.headers(out.headers);
      // Server mode: binary body (up to ~25 MiB). P2P: empty body, the ciphertext flows peer to peer.
      if (out.body) return reply.header('Content-Type', 'application/octet-stream').send(out.body);
      return reply.code(200).send();
    },
  );

  // Read receipt: the recipient proves it decrypted and verified everything by revealing
  // ackToken = HKDF(K1‖K2, shareId, "share-v2-ack"); the server only holds sha256(ackToken).
  app.post<{ Params: { nonce: string } }>(
    '/api/verifications/:nonce/ack',
    { ...limit(30, '1 minute'), bodyLimit: 1024 },
    async (req, reply) => {
      const v = await loadOwnedVerification(req, reply);
      if (!v) return;
      if (req.headers['x-share-client'] !== '2') return sendError(reply, 409, 'reload');
      const ackToken = decodeB64Url32(jsonBody(req.body)?.ackToken);
      if (!ackToken) return sendError(reply, 400, 'bad_body');
      const out = await tx(async (c) => {
        const { rows: vr } = await c.query(`SELECT status, acked_at FROM verification WHERE nonce=$1 FOR UPDATE`, [
          v.nonce,
        ]);
        const { rows: sr } = await c.query(
          `SELECT s.id, s.mode, s.status, s.ack_commit, s.recipient_email, s.sender_email,
                  (s.expires_at < now()) AS expired
             FROM share s WHERE s.id=$1 FOR UPDATE OF s`,
          [v.share_id],
        );
        const ver = vr[0];
        const s = sr[0];
        if (ver?.status === 'consumed' && ver.acked_at && s?.status === 'exhausted') {
          return { ok: true as const, share: null }; // idempotent (lost response, retry)
        }
        if (ver?.status !== 'claimed') return refuse(409, 'not_claimed');
        if (!s || s.status !== 'active' || s.expired) return refuse(410, 'gone');
        if (!timingSafeEqualBuf(sha256(ackToken), s.ack_commit)) return refuse(403, 'ack_invalid');
        // The one read is counted: every secret is destroyed.
        await c.query(
          `UPDATE share SET status='exhausted', reads=1, ciphertext=NULL, iv=NULL, k2_wrapped=NULL,
                  sender_secret_hash=NULL, cancel_token_hash=NULL, closed_at=now(), close_reason='acked'
            WHERE id=$1`,
          [s.id],
        );
        await c.query(`UPDATE verification SET status='consumed', acked_at=now() WHERE nonce=$1`, [v.nonce]);
        if (s.mode === 'p2p') {
          await recordOutcome(c, s.id, 'done', 'acked', null);
          // The sender checks the token against its own derivation (the server cannot forge it).
          await notifyRoomTx(c, s.id, ctlMessage('both', 'done', { ackToken: ackToken.toString('base64url') }));
        }
        return { ok: true as const, share: s };
      });
      if (!out.ok) return sendError(reply, out.status, out.code);
      // The session is over: the browser drops its cookie (else one per share opened, AMENDMENT-native §11).
      if (v.auth.kind !== 'bearer' && !req.shareApp) setSessionCookie(reply, v.nonce, '', 0);
      if (out.share) {
        notifySender(
          out.share.sender_email,
          'oneSafe Share : votre partage a été ouvert',
          `Votre partage destiné à ${out.share.recipient_email} vient d'être ouvert (identité prouvée par e-mail signé DKIM).\n`,
        );
      }
      return { ok: true };
    },
  );
}
