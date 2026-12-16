import crypto from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { appClient } from '../app.js';
import { config, isIpDenied } from '../config.js';
import { decodeB64_32, decodeB64Url32, sha256, timingSafeEqualBuf, validateStoredBlob, wrapK2 } from '../crypto.js';
import {
  closeShareTx,
  ctlMessage,
  notifyRoomTx,
  pool,
  recordOutcome,
  shareHash,
  PRESENCE_FRESH_SECONDS,
  SQL_GRACE_ELAPSED,
  SQL_SENDER_ONLINE,
  sqlDeadline,
  tx,
} from '../db.js';
import { checkRecipientDomain } from '../eligibility.js';
import { type ApiErrorCode, apiErrorHandler, lang, sendError, sendErrorText, withLang } from '../i18n.js';
import { pseudonym } from '../redact.js';
import { uploadGate } from '../uploads.js';
import { webmailFor } from '../webmail.js';

const SHARE_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const EMAIL_RE = /^[^\s@<>()",;:]+@[a-z0-9.-]+\.[a-z]{2,}$/;
/**
 * An address as accepted for a recipient or a sender: EMAIL_RE within the SMTP sizes (RFC 5321: 64 octets of local
 * part, 254 in all). Both addresses end up in mails and pages this service produces; neither is free text.
 */
function isEmail(address: string): boolean {
  return Buffer.byteLength(address) <= 254 && Buffer.byteLength(address.slice(0, address.lastIndexOf('@'))) <= 64 && EMAIL_RE.test(address);
}
/** Telemetry client class (anything else is stored as NULL); `android|ios` for the apps (AMENDMENT-native §6). */
const CLIENT_RE = /^(chromium|firefox|webkit|other|android|ios)\/(desktop|mobile)$/;

/**
 * Body handling for the share and verification routes: every body is read as a raw
 * Buffer (route `bodyLimit`) and each handler checks the type it expects, so that
 * refusals carry the documented `{error, code}` instead of a framework error.
 */
export function rawBodies(app: FastifyInstance): void {
  app.removeAllContentTypeParsers();
  app.addContentTypeParser('*', { parseAs: 'buffer' }, (_req, body, done) => done(null, body));
  // Body over the route's bodyLimit → 413 too_large; @fastify/rate-limit's plain object keeps its status (§8.1).
  app.setErrorHandler(apiErrorHandler);
}

/** JSON object body (application/json or text/plain from sendBeacon), or null. */
export function jsonBody(body: unknown): Record<string, unknown> | null {
  if (!Buffer.isBuffer(body)) return null;
  try {
    const v = JSON.parse(body.toString('utf8'));
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

const isOctetStream = (req: FastifyRequest) =>
  String(req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase() === 'application/octet-stream';

/**
 * Share creation. Metadata travels in the `X-Share-Meta` header as base64url(JSON).
 * Server mode: the body is the share-v2 stored blob (application/octet-stream, up to
 * ~25 MiB). P2P ("Direct") mode: no body, the ciphertext only flows browser to browser.
 * File name and type are encrypted inside the payload: the server only sees a blob.
 */
interface CreateMeta {
  mode?: unknown; // 'server' (default) | 'p2p'
  shareId?: unknown;
  recipientEmail?: unknown;
  senderEmail?: unknown;
  senderName?: unknown;
  k2?: unknown; // base64, 32 bytes — K1 never leaves the sender's browser
  ackCommit?: unknown; // base64, 32 bytes: sha256(ackToken), checked by the recipient's ack
  ttlHours?: unknown;
  declaredSize?: unknown; // content bytes (required in P2P mode)
  client?: unknown; // P2P telemetry: "<browser>/<desktop|mobile>"
}

/**
 * Sender name as stored (both modes): Unicode Cc/Cf characters removed (CR/LF and other controls, bidi overrides,
 * zero-width characters), then trimmed and cut to 80 characters; empty → null. It feeds the verification subject
 * (the anti-phishing line the recipient confirms, one click from a webmail compose URL), /meta and the sender page.
 */
export function sanitizeSenderName(value: unknown): string | null {
  if (!value) return null;
  const clean = String(value).replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
  const cut = Array.from(clean).slice(0, 80).join('').trim();
  return cut || null;
}

function parseMeta(header: unknown): CreateMeta | null {
  try {
    const v = JSON.parse(Buffer.from(String(header ?? ''), 'base64url').toString('utf8'));
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/** Per-IP rate limits (see @fastify/rate-limit registration in server.ts). */
const limit = (max: number, timeWindow: string) => ({ config: { rateLimit: { max, timeWindow } } });

/** Server-mode `/meta.size` granularity: anything shorter shows no size at all. */
const META_SIZE_STEP = 64 * 1024;

/**
 * `/meta.size`, readable by anyone holding the link before any proof. Direct mode: the exact content size, which the
 * recipient's engine checks against the stream (SPEC §3). Server mode: display only (the decrypted container carries
 * the exact size), so it is coarsened: an exact size would give away the length of a shared password. Null under
 * 64 KiB, else rounded up to the next 64 KiB.
 */
export function metaSize(mode: string, size: number | null): number | null {
  if (size === null) return null;
  const n = Number(size);
  if (mode === 'p2p') return n;
  return n < META_SIZE_STEP ? null : Math.ceil(n / META_SIZE_STEP) * META_SIZE_STEP;
}

export function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  const keep = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${keep}${'•'.repeat(Math.max(1, local.length - keep.length))}@${domain}`;
}

export async function shareRoutes(app: FastifyInstance) {
  rawBodies(app);

  app.post('/api/shares', { ...limit(30, '1 hour'), bodyLimit: config.maxCiphertextBytes, onRequest: uploadGate }, async (req, reply) => {
    const shareApp = req.shareApp;
    const b = parseMeta(req.headers['x-share-meta']);
    if (!b) return sendError(reply, 400, 'bad_meta');
    const mode = b.mode ?? 'server';
    if (mode !== 'server' && mode !== 'p2p') return sendError(reply, 400, 'bad_meta');
    const body = Buffer.isBuffer(req.body) ? req.body : null;

    let ttlHours: number;
    let declaredSize: number | null = null;
    if (mode === 'p2p') {
      if (body && body.length > 0) return sendError(reply, 400, 'unexpected_body');
      if (isIpDenied(req.ip)) return sendError(reply, 403, 'denied');
      ttlHours = Number(b.ttlHours ?? config.p2p.defaultTtlHours);
      // Apps offer 1/2/8 h only (their sender may stay offline up to the expiry, AMENDMENT-native §7.3).
      const ttlOptions = shareApp ? config.p2p.appTtlHours : config.p2p.ttlHours;
      if (!ttlOptions.includes(ttlHours)) return sendError(reply, 400, 'bad_ttl');

      if (!Number.isSafeInteger(b.declaredSize) || (b.declaredSize as number) < 0) return sendError(reply, 400, 'bad_size');
      declaredSize = b.declaredSize as number;
    } else {
      if (!body || !isOctetStream(req)) return sendError(reply, 415, 'bad_content_type');
      if (body.length > config.maxCiphertextBytes) return sendError(reply, 413, 'too_large');
      if (validateStoredBlob(body)) return sendError(reply, 400, 'bad_ciphertext');
      ttlHours = Number(b.ttlHours ?? config.serverDefaultTtlHours);
      if (!(Number.isInteger(ttlHours) && ttlHours >= 1 && ttlHours <= config.serverMaxTtlHours)) {
        return sendError(reply, 400, 'bad_ttl');
      }
      if (b.declaredSize !== undefined && b.declaredSize !== null) {
        const n = b.declaredSize as number;
        if (!Number.isSafeInteger(n) || n < 0 || n > config.maxPlaintextBytes) return sendError(reply, 400, 'bad_size');
        declaredSize = n;
      }
    }

    const shareId = String(b.shareId ?? '');
    const recipient = String(b.recipientEmail ?? '').trim().toLowerCase();
    // The link (https://app/s/<id>#<K1>) is built and delivered by the sender's
    // browser/mail client: K1 never reaches this server, not even transiently.
    const sender = b.senderEmail ? String(b.senderEmail).trim().toLowerCase() : null;
    const senderName = sanitizeSenderName(b.senderName);
    if (!SHARE_ID_RE.test(shareId)) return sendError(reply, 400, 'bad_share_id');
    if (!isEmail(recipient)) return sendError(reply, 400, 'bad_recipient');
    if (sender && !isEmail(sender)) return sendError(reply, 400, 'bad_sender');
    const k2 = decodeB64_32(b.k2);
    const ackCommit = decodeB64_32(b.ackCommit);
    if (!k2 || !ackCommit) return sendError(reply, 400, 'bad_keys');

    // The sender's webmail hint is looked up alongside (bounded to 1.5 s, never throws).
    const l = lang(req);
    const [elig, senderWebmail] = await Promise.all([checkRecipientDomain(recipient, l), webmailFor(sender)]);
    if (!elig.ok) return sendErrorText(reply, 422, 'domain_not_eligible', elig.reason);

    const expiresAt = new Date(Date.now() + ttlHours * 3600_000);
    let inserted: boolean;
    let senderSecret: Buffer | null = null;
    let cancelToken: Buffer | null = null;
    if (mode === 'server') {
      const res = await pool.query(
        `INSERT INTO share (id, mode, recipient_email, sender_email, sender_name, ciphertext, iv, k2_wrapped,
                            ack_commit, declared_size, max_reads, expires_at)
         VALUES ($1, 'server', $2, $3, $4, $5, NULL, $6, $7, $8, 1, $9) ON CONFLICT (id) DO NOTHING`,
        [shareId, recipient, sender, senderName, body, wrapK2(k2, shareId), ackCommit, declaredSize, expiresAt],
      );
      inserted = res.rowCount === 1;
    } else {
      // Sender credentials: returned once, only their hashes are stored. The secret
      // authenticates the sender's signaling socket, the cancel token is the reload marker.
      const secret = crypto.randomBytes(32);
      const cancel = crypto.randomBytes(32);
      // Apps send no `client`: their class is derived from X-Share-App (AMENDMENT-native §6).
      const client = typeof b.client === 'string' && CLIENT_RE.test(b.client) ? b.client : appClient(shareApp);
      inserted = await tx(async (c) => {
        // sender_left_at = now(): a tab that never connects is reaped by the offline grace. An app sender gets its own
        // short grace (P2P_APP_SENDER_GRACE_MIN): it cannot resume once its process is gone (AMENDMENT-native §7.2).
        const res = await c.query(
          `INSERT INTO share (id, mode, recipient_email, sender_email, sender_name, ciphertext, iv, k2_wrapped,
                              ack_commit, declared_size, max_reads, expires_at, sender_secret_hash,
                              cancel_token_hash, sender_left_at, sender_app, sender_grace_min)
           VALUES ($1, 'p2p', $2, $3, $4, NULL, NULL, $5, $6, $7, 1, $8, $9, $10, now(), $11, $12)
           ON CONFLICT (id) DO NOTHING`,
          [shareId, recipient, sender, senderName, wrapK2(k2, shareId), ackCommit, declaredSize, expiresAt,
            sha256(secret), sha256(cancel), shareApp?.platform ?? null, shareApp ? config.p2p.appSenderGraceMinutes : null],
        );
        if (res.rowCount !== 1) return false;
        await c.query(
          `INSERT INTO p2p_transfer (share_hash, attempt, sender_client, declared_bytes) VALUES ($1, 0, $2, $3)
           ON CONFLICT (share_hash, attempt) DO NOTHING`,
          [shareHash(shareId), client, declaredSize],
        );
        return true;
      });
      senderSecret = secret;
      cancelToken = cancel;
    }
    if (!inserted) return sendError(reply, 409, 'conflict_id');

    req.log.info(
      { share: shareHash(shareId), mode, recipientHash: pseudonym(recipient), app: shareApp?.platform },
      'share created',
    );
    withLang(reply, l); // `warning`
    return reply.code(201).send({
      shareId,
      mode,
      expiresAt,
      recipient: maskEmail(recipient),
      policy: elig.policy,
      warning: elig.warning ?? null,
      ...(senderSecret && cancelToken
        ? { senderSecret: senderSecret.toString('base64url'), cancelToken: cancelToken.toString('base64url') }
        : {}),
      senderWebmail,
    });
  });

  // Pre-check while the sender types the recipient address (same verdict as creation). Also the
  // sender page's own webmail hint (queried with the sender's address): `webmail` whatever the verdict.
  app.get<{ Querystring: { email?: string } }>('/api/eligibility', limit(60, '1 minute'), async (req, reply) => {
    const email = String(req.query.email ?? '').trim().toLowerCase();
    if (!isEmail(email)) return sendError(reply, 400, 'bad_recipient');
    const l = withLang(reply); // `reason` / `warning`
    const [elig, webmail] = await Promise.all([checkRecipientDomain(email, l), webmailFor(email)]);
    return elig.ok ? { ok: true, warning: elig.warning ?? null, webmail } : { ok: false, reason: elig.reason, webmail };
  });

  // Public (shareId only): coarse presence, no timestamps, no exact size in server mode.
  app.get<{ Params: { id: string } }>('/api/shares/:id/meta', limit(120, '1 minute'), async (req, reply) => {
    const { rows } = await pool.query(
      `SELECT s.recipient_email, s.sender_email, s.sender_name, s.expires_at, s.status, s.mode, s.claims, s.sender_app,
              coalesce(s.declared_size, octet_length(s.ciphertext))::float8 AS size,
              (s.expires_at < now()) AS expired, ${SQL_SENDER_ONLINE} AS sender_online,
              ${SQL_GRACE_ELAPSED} AS grace_elapsed
         FROM share s WHERE s.id=$1`,
      [req.params.id],
    );
    const s = rows[0];
    if (!s) return sendError(reply, 404, 'not_found');
    // Lazy status: expiry wins over the P2P offline grace; the purge persists both.
    let status: string = s.status;
    if (status === 'active' && s.expired) status = 'expired';
    else if (status === 'active' && s.grace_elapsed) status = 'closed';
    const presence = s.mode !== 'p2p' ? null : status === 'closed' ? 'closed' : s.sender_online ? 'online' : 'offline';
    return {
      sender: s.sender_name || s.sender_email ? { name: s.sender_name, email: s.sender_email } : null,
      recipient: maskEmail(s.recipient_email),
      expiresAt: s.expires_at,
      status,
      mode: s.mode,
      presence,
      size: metaSize(s.mode, s.size),
      readsLeft: status === 'active' ? 1 : 0,
      claimsLeft: Math.max(0, config.maxClaims - s.claims),
      verifyAddressDomain: config.verifyDomain,
      // The web recipient's offline copy: an app sender must reopen oneSafe (AMENDMENT-native §7.4).
      senderKind: s.mode !== 'p2p' ? null : s.sender_app ? 'app' : 'web',
    };
  });

  // Sender status (AMENDMENT-native §7.1): the apps' background refresh polls it while they hold no signaling
  // socket. Read-only (presence untouched); never reveals the address, the nonce or attempt counts. The secret is
  // never logged.
  app.get<{ Params: { id: string } }>('/api/shares/:id/status', limit(120, '10 minutes'), async (req, reply) => {
    const shareId = req.params.id;
    if (!SHARE_ID_RE.test(shareId)) return sendError(reply, 400, 'bad_share_id');
    const { rows } = await pool.query(
      `SELECT s.mode, s.status, s.claims, s.sender_secret_hash, (s.expires_at < now()) AS expired,
              ${SQL_GRACE_ELAPSED} AS grace_elapsed,
              (SELECT max(${sqlDeadline('v')}) FROM verification v
                WHERE v.share_id = s.id AND ${sqlDeadline('v')} > now()
                  AND (v.status = 'verified'
                       OR (v.status = 'claimed' AND v.claimed_mode = 'p2p'
                           AND v.session_gen > coalesce(v.claimed_gen, 0)))) AS verified_until,
              EXISTS (SELECT 1 FROM p2p_conn pcr WHERE pcr.share_id = s.id AND pcr.role = 'recipient'
                        AND pcr.last_seen_at > now() - make_interval(secs => $2)) AS recipient_online
         FROM share s WHERE s.id = $1`,
      [shareId, PRESENCE_FRESH_SECONDS],
    );
    const s = rows[0];
    if (!s) return sendError(reply, 404, 'not_found');
    // Lazy status, as /meta: expiry wins over the offline grace.
    let status: string = s.status;
    if (status === 'active' && s.expired) status = 'expired';
    else if (status === 'active' && s.grace_elapsed) status = 'closed';
    if (status !== 'active') return { status, mode: s.mode, recipientWaiting: false, verifiedUntil: null };
    if (s.mode !== 'p2p') return sendError(reply, 409, 'not_p2p');
    const secret = decodeB64Url32(req.headers['x-sender-secret']);
    if (!secret || !s.sender_secret_hash || !timingSafeEqualBuf(sha256(secret), s.sender_secret_hash)) {
      return sendError(reply, 403, 'bad_secret');
    }
    const open = s.claims < config.maxClaims;
    const verifiedUntil: Date | null = open && s.verified_until ? new Date(s.verified_until) : null;
    return {
      status: 'active',
      mode: 'p2p',
      recipientWaiting: open && (verifiedUntil !== null || s.recipient_online === true),
      verifiedUntil: verifiedUntil ? verifiedUntil.toISOString() : null,
    };
  });

  // In-place fallback: a P2P share whose transfer failed becomes a server-mode share
  // (same link, K1, K2, expiry); a verified recipient session claims it without a new proof.
  app.put<{ Params: { id: string } }>(
    '/api/shares/:id/ciphertext',
    { ...limit(10, '1 hour'), bodyLimit: config.maxCiphertextBytes, onRequest: uploadGate },
    async (req, reply) => {
      if (isIpDenied(req.ip)) return sendError(reply, 403, 'denied');
      const shareId = req.params.id;
      const secret = decodeB64Url32(req.headers['x-sender-secret']);
      const body = Buffer.isBuffer(req.body) ? req.body : null;
      const out = await tx(async (c): Promise<{ status: number; code?: ApiErrorCode }> => {
        const { rows } = await c.query(
          `SELECT s.mode, s.status, s.declared_size, s.sender_secret_hash, (s.expires_at < now()) AS expired,
                  ${SQL_GRACE_ELAPSED} AS grace_elapsed
             FROM share s WHERE s.id=$1 FOR UPDATE OF s`,
          [shareId],
        );
        const s = rows[0];
        if (!s) return { status: 404, code: 'not_found' };
        if (s.mode !== 'p2p') return { status: 409, code: 'not_p2p' };
        if (s.status !== 'active' || s.expired || s.grace_elapsed) return { status: 410, code: 'gone' };
        if (!secret || !timingSafeEqualBuf(sha256(secret), s.sender_secret_hash)) return { status: 403, code: 'bad_secret' };
        if (Number(s.declared_size) > config.maxPlaintextBytes) return { status: 413, code: 'too_large' };
        if (!body || !isOctetStream(req)) return { status: 415, code: 'bad_content_type' };
        if (body.length > config.maxCiphertextBytes) return { status: 413, code: 'too_large' };
        if (validateStoredBlob(body)) return { status: 400, code: 'bad_ciphertext' };
        // A server-mode share has no sender credential and no presence: a late pagehide
        // beacon or reload marker can never destroy the uploaded copy.
        await c.query(
          `UPDATE share SET ciphertext=$2, mode='server', last_claim_at=NULL, sender_left_at=NULL,
                  sender_secret_hash=NULL, cancel_token_hash=NULL WHERE id=$1`,
          [shareId, body],
        );
        await recordOutcome(c, shareId, 'fallback', 'fallback', null);
        await notifyRoomTx(c, shareId, ctlMessage('both', 'mode-changed'));
        return { status: 200 };
      });
      if (out.code) return sendError(reply, out.status, out.code);
      req.log.info({ share: shareHash(shareId) }, 'share switched to server mode (fallback)');
      return { ok: true, mode: 'server' };
    },
  );

  // Sender close: "Arrêter" (secret), pagehide beacon (secret, text/plain), reload
  // marker (cancel token, only without a live sender socket), or in-band delivery
  // proven without an ack (secret, reason 'delivered').
  app.post<{ Params: { id: string } }>(
    '/api/shares/:id/close',
    { ...limit(30, '10 minutes'), bodyLimit: 4096 },
    async (req, reply) => {
      const b = jsonBody(req.body);
      if (!b) return sendError(reply, 400, 'bad_body');
      const { senderSecret, cancelToken, reason } = b;
      const bySecret = senderSecret !== undefined;
      if (bySecret === (cancelToken !== undefined)) return sendError(reply, 400, 'bad_body');
      if (typeof (bySecret ? senderSecret : cancelToken) !== 'string') return sendError(reply, 400, 'bad_body');
      if (reason !== undefined && !['stop', 'pagehide', 'reload', 'delivered'].includes(reason as string)) {
        return sendError(reply, 400, 'bad_body');
      }
      if (reason === 'delivered' && !bySecret) return sendError(reply, 400, 'bad_body');
      const credential = decodeB64Url32(bySecret ? senderSecret : cancelToken);
      const shareId = req.params.id;

      const out = await tx(async (c): Promise<{ status: number; code?: ApiErrorCode; body?: object }> => {
        const { rows } = await c.query(
          `SELECT s.mode, s.status, s.sender_secret_hash, s.cancel_token_hash, (s.expires_at < now()) AS expired,
                  ${SQL_SENDER_ONLINE} AS sender_online, ${SQL_GRACE_ELAPSED} AS grace_elapsed
             FROM share s WHERE s.id=$1 FOR UPDATE OF s`,
          [shareId],
        );
        const s = rows[0];
        if (!s) return { status: 404, code: 'not_found' };
        let status: string = s.status;
        if (status === 'active' && s.expired) status = 'expired';
        else if (status === 'active' && s.grace_elapsed) status = 'closed';
        // Idempotent: the status is public through /meta anyway.
        if (status !== 'active') return { status: 200, body: { ok: true, status, changed: false } };
        if (s.mode !== 'p2p') return { status: 409, code: 'not_p2p' };
        const hash = bySecret ? s.sender_secret_hash : s.cancel_token_hash;
        if (!credential || !timingSafeEqualBuf(sha256(credential), hash)) return { status: 403, code: 'bad_secret' };
        // The reload marker only applies once the tab is really gone (not a duplicated tab).
        if (!bySecret && s.sender_online) return { status: 409, code: 'sender_online' };

        if (reason === 'delivered') {
          // The sender holds an in-band COMPLETE but no ack arrived: the read is counted.
          await c.query(
            `UPDATE share SET status='exhausted', reads=1, close_reason='sender_delivered', closed_at=now(),
                    ciphertext=NULL, k2_wrapped=NULL, sender_secret_hash=NULL, cancel_token_hash=NULL WHERE id=$1`,
            [shareId],
          );
          await recordOutcome(c, shareId, 'done', 'sender_delivered', 'ack_missing');
          await notifyRoomTx(c, shareId, ctlMessage('both', 'closed', { reason: 'sender_delivered' }));
          return { status: 200, body: { ok: true, status: 'exhausted', changed: true } };
        }
        await closeShareTx(c, shareId, !bySecret ? 'sender_reload' : reason === 'pagehide' ? 'sender_bye' : 'sender_stop');
        return { status: 200, body: { ok: true, status: 'closed', changed: true } };
      });
      if (out.code) return sendError(reply, out.status, out.code);
      return reply.code(out.status).send(out.body);
    },
  );
}
