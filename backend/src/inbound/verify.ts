// Verification of an inbound proof e-mail. Implements the 9 rules of the spec,
// with no tolerated case and no degraded mode: rules 1–4 in rules.ts, rules 6–9 here
// (rule 5, DMARC enforcement, dropped — see rules.ts), plus the checks of proof.ts on what was signed.
import { simpleParser, type AddressObject } from 'mailparser';
import { config } from '../config.js';
import { notifyVerification, pool, tx } from '../db.js';
import { notifySender } from '../mailer.js';
import { logRef, redactAddresses } from '../redact.js';
import { automatedMailReason, duplicatedHeader, isProofSubject, parseSignedHeaders } from './proof.js';
import { checkMessageRules, type Envelope } from './rules.js';

export type { Envelope };

export interface InboundResult {
  result: 'accepted' | 'rejected';
  reason: string;
  nonce?: string;
}

class Reject extends Error {}

/** Thrown out of processInbound: the message is deferred (SMTP 451, webhook 5xx) and the proof stays pending. */
export class TransientError extends Error {}

/** VERIFY_DOMAIN or one of VERIFY_DOMAIN_ALIASES (AMENDMENT-native §12); the DKIM `mta` stays VERIFY_DOMAIN. */
export const isVerifyDomain = (domain: string): boolean =>
  domain === config.verifyDomain || config.verifyDomainAliases.includes(domain);

const toAddresses = (to: AddressObject | AddressObject[] | undefined): string[] =>
  (Array.isArray(to) ? to : to ? [to] : []).flatMap((a) => a.value).map((a) => (a.address ?? '').toLowerCase());

function nonceOf(address: string): string | null {
  const m = /^verify\+([0-9a-f]{32})@(.+)$/.exec(address);
  return m && isVerifyDomain(m[2]) ? m[1] : null;
}

/** Routing only (log row, "e-mail reçu" stage): the nonce that counts is read from the signed To, after DKIM. */
function extractNonce(to: AddressObject | AddressObject[] | undefined): string | null {
  for (const address of toAddresses(to)) {
    const nonce = nonceOf(address);
    if (nonce) return nonce;
  }
  return null;
}

/**
 * A signature or a signed Date older than the verification by more than this is a message that existed before the
 * nonce did. The margin covers a mail client whose clock is late.
 */
const CLOCK_SKEW_MS = 10 * 60_000;

/** `inbound_log.message_id` is kept 30 days: a longer Message-ID is not a mail client's. */
const MAX_MESSAGE_ID_CHARS = 255;

/** Status of the verification `nonce` belongs to, or null when this server never issued it. */
async function verificationStatus(nonce: string): Promise<string | null> {
  const { rows } = await pool.query<{ status: string }>(`SELECT status FROM verification WHERE nonce = $1`, [nonce]);
  return rows[0]?.status ?? null;
}

/** True when `address` is the verify+<code>@ address of a verification that exists (SMTP `RCPT TO` gate). */
export async function isKnownRecipient(address: string): Promise<boolean> {
  const nonce = nonceOf(address.toLowerCase());
  return nonce !== null && (await verificationStatus(nonce)) !== null;
}

export async function processInbound(raw: Buffer, env: Envelope = {}): Promise<InboundResult> {
  const parsed = await simpleParser(raw, { skipHtmlToText: true, skipTextToHtml: true, skipImageLinks: true });
  const messageId = parsed.messageId?.trim();
  if (!messageId) return { result: 'rejected', reason: 'Message-ID absent' };
  if (messageId.length > MAX_MESSAGE_ID_CHARS) return finish(null, { result: 'rejected', reason: 'Message-ID trop long' });
  // A message for no code, or for a code this server never issued, is dropped here: no log row, no DKIM
  // verification, no DNS lookup on the names it carries.
  const nonce = extractNonce(parsed.to);
  if (!nonce) return finish(null, { result: 'rejected', reason: 'destinataire verify+<code> introuvable dans To' });
  const status = await verificationStatus(nonce);
  if (status === null) return finish(null, { result: 'rejected', reason: 'règle 7 : code inconnu' });

  // Rule 9 — claim the Message-ID first: a second delivery of the same message is a replay.
  const ins = await pool.query(
    `INSERT INTO inbound_log (message_id, nonce, result) VALUES ($1, $2, 'processing')
     ON CONFLICT (message_id) DO NOTHING RETURNING id`,
    [messageId, nonce],
  );
  if (ins.rowCount === 0) {
    return finish(null, { result: 'rejected', reason: 'règle 9 : message déjà reçu (rejeu)', nonce });
  }
  const logId: string = ins.rows[0].id;
  // U4: a first delivery addressed to a pending nonce → live "e-mail reçu" stage, before the
  // DKIM lookups. Best effort: a failure here never rejects or delays the verdict.
  await markReceived(nonce);

  let fromAddr: string | undefined;
  let dkimDomain: string | undefined;
  try {
    // A code already verified, rejected or expired cannot be proven again: refused before the DKIM work.
    if (status !== 'pending') throw new Reject(`règle 7 : code déjà ${status}`);
    // A header added above a signed one of the same name is not covered by the signature (DKIM hashes the last
    // instance), yet a parser returns both.
    const duplicated = duplicatedHeader(parsed);
    if (duplicated) throw new Reject(`en-tête ${duplicated} en double`);

    // Rules 1–4 (DKIM) on the raw message.
    const rules = await checkMessageRules(raw, env);
    fromAddr = rules.fromAddr;
    dkimDomain = rules.dkimDomain;
    if (!rules.ok && rules.transient) throw new TransientError(rules.reason);
    if (!rules.ok) throw new Reject(rules.reason);

    // The nonce and the subject are read from the header lines the accepted signature covers: an old signed mail
    // with a new To on top proves nothing, and neither does a signed mail about something else.
    const signed = await parseSignedHeaders(rules.signedHeaderLines);
    const signedTo = toAddresses(signed.to);
    if (signedTo.length !== 1 || nonceOf(signedTo[0]) !== nonce) {
      throw new Reject('le destinataire signé doit être la seule adresse verify+<code> de cette demande');
    }
    if (!isProofSubject(signed.subject, nonce)) throw new Reject('objet du message différent de la confirmation attendue');
    const automated = automatedMailReason(parsed);
    if (automated) throw new Reject(automated);
    const stamps = [rules.signatureTimestamp, signed.date].filter((d): d is Date => d instanceof Date && !isNaN(d.getTime()));

    // Rules 6–8 under a row lock so two concurrent mails cannot both verify.
    const outcome = await tx(async (c) => {
      const { rows } = await c.query(
        `SELECT v.status, v.created_at, s.id AS share_id, s.recipient_email, s.sender_email,
                (v.created_at < now() - make_interval(mins => $2)) AS too_old
           FROM verification v JOIN share s ON s.id = v.share_id
          WHERE v.nonce = $1 FOR UPDATE OF v`,
        [nonce, config.verificationTtlMinutes],
      );
      const v = rows[0];
      if (!v) return { ok: false, reason: 'règle 7 : code inconnu' } as const;
      if (v.status !== 'pending') return { ok: false, reason: `règle 7 : code déjà ${v.status}` } as const;
      if (v.too_old) {
        await c.query(`UPDATE verification SET status='expired' WHERE nonce=$1`, [nonce]);
        return { ok: false, reason: 'règle 7 : code expiré' } as const;
      }
      if (v.recipient_email !== fromAddr) {
        // Rules 6 & 8: the From must be exactly the address the share targets. The attempted address stays in
        // inbound_log only: this reason is mailed to the (unverified) sender and shown on the recipient page.
        const reason = `règle 6 : e-mail envoyé depuis une autre adresse que celle du destinataire du partage`;
        await c.query(`UPDATE verification SET status='rejected', reject_reason=$2 WHERE nonce=$1`, [nonce, reason]);
        return { ok: false, reason, sender: v.sender_email } as const;
      }
      const earliest = new Date(v.created_at).getTime() - CLOCK_SKEW_MS;
      if (stamps.some((d) => d.getTime() < earliest)) {
        return { ok: false, reason: 'message signé ou daté avant la demande de vérification' } as const;
      }
      // U10: the session deadline is anchored on the proof (database clock), capped by the share's expiry:
      // Direct mode proof + 30 min (the recipient may wait for an offline sender), server mode proof + 5 min.
      await c.query(
        `UPDATE verification v SET status='verified', verified_at=now(),
                deadline_at = least(now() + make_interval(mins => CASE WHEN s.mode = 'p2p' THEN $2::int ELSE $3::int END),
                                    s.expires_at)
           FROM share s WHERE s.id = v.share_id AND v.nonce=$1`,
        [nonce, config.p2pSessionMinutes, config.verifiedSlackMinutes],
      );
      return { ok: true } as const;
    });
    if (!outcome.ok) {
      if ('sender' in outcome) {
        notifySender(
          outcome.sender ?? null,
          'oneSafe Share : tentative d’ouverture refusée',
          `Une tentative d'ouverture de votre partage a été refusée.\nMotif : ${outcome.reason}\n`,
        );
      }
      throw new Reject(outcome.reason);
    }
    await recordDomain(fromAddr, 'ok');
    return finish(logId, { result: 'accepted', reason: 'ok', nonce }, fromAddr, dkimDomain);
  } catch (err) {
    if (!(err instanceof Reject)) {
      // Transient or unexpected: nothing is decided. The Message-ID is released, so the retried delivery is not a
      // replay (rule 9), and the nonce stays pending until its 20-min window ends. No internal detail is stored.
      if (!(err instanceof TransientError)) console.error('[inbound] unexpected error', err);
      await pool.query(`DELETE FROM inbound_log WHERE id = $1`, [logId]).catch(() => {});
      console.log(`[inbound] deferred session=${logRef(nonce)} : ${redactAddresses((err as Error).message)}`);
      throw err instanceof TransientError ? err : new TransientError('internal error');
    }
    const reason = err.message;
    if (reason.startsWith('règle 1 : aucune signature')) await recordDomain(fromAddr, 'unsigned');
    // A failed proof makes the pending nonce unusable (the user starts a new one).
    await pool.query(
      `UPDATE verification SET status='rejected', reject_reason=$2 WHERE nonce=$1 AND status='pending'`,
      [nonce ?? '', reason],
    );
    return finish(logId, { result: 'rejected', reason, nonce }, fromAddr, dkimDomain);
  }
}

/** Sets `received_at` once (pending row, first mail) and wakes the live views (SSE, polling, sender). */
async function markReceived(nonce: string): Promise<void> {
  try {
    const upd = await pool.query(
      `UPDATE verification SET received_at = now()
        WHERE nonce = $1 AND status = 'pending' AND received_at IS NULL RETURNING 1`,
      [nonce],
    );
    if (upd.rowCount) await notifyVerification(nonce);
  } catch (err) {
    console.warn('[inbound] received stage not recorded:', (err as Error).message);
  }
}

/**
 * Learn per-domain signing behaviour. An unsigned mail can be sent by anyone, so
 * `unsigned` only feeds an advisory warning and never outweighs a past valid proof.
 */
async function recordDomain(fromAddr: string | undefined, kind: 'ok' | 'unsigned'): Promise<void> {
  if (!fromAddr) return;
  const domain = fromAddr.slice(fromAddr.lastIndexOf('@') + 1).toLowerCase();
  const col = kind === 'ok' ? 'proofs_ok' : 'proofs_unsigned';
  const at = kind === 'ok' ? 'last_ok_at' : 'last_unsigned_at';
  await pool.query(
    `INSERT INTO domain_stats (domain, ${col}, ${at}) VALUES ($1, 1, now())
     ON CONFLICT (domain) DO UPDATE SET ${col} = domain_stats.${col} + 1, ${at} = now()`,
    [domain],
  );
}

async function finish(
  logId: string | null,
  res: InboundResult,
  fromAddr?: string,
  dkimDomain?: string,
): Promise<InboundResult> {
  if (logId) {
    await pool.query(
      `UPDATE inbound_log SET result=$2, reason=$3, from_addr=$4, dkim_domain=$5 WHERE id=$1`,
      [logId, res.result, res.reason, fromAddr ?? null, dkimDomain ?? null],
    );
  }
  // Logs: the session by its hash, the sender by its domain; the address stays in inbound_log (30 days).
  const session = res.nonce ? logRef(res.nonce) : '-';
  const domain = fromAddr ? fromAddr.slice(fromAddr.lastIndexOf('@')) : '-';
  console.log(`[inbound] ${res.result} session=${session} from=${domain} : ${redactAddresses(res.reason)}`);
  if (res.nonce) await notifyVerification(res.nonce);
  return res;
}
