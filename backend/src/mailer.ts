import nodemailer from 'nodemailer';
import { config } from './config.js';

const transport = config.mail.host
  ? nodemailer.createTransport({
      host: config.mail.host,
      port: config.mail.port,
      secure: false,
      requireTLS: config.mail.requireTls,
      ignoreTLS: !config.mail.requireTls && config.mail.port === 1025,
    })
  : null;

export async function sendMail(to: string, subject: string, text: string): Promise<void> {
  if (!transport) {
    console.log(`[mailer] disabled (no SMTP_HOST): skipped "${subject}"`);
    return;
  }
  await transport.sendMail({ from: config.mail.from, to, subject, text });
}

// The sender address of a share is declared by whoever creates it and never proven: anyone can name a third
// party there, and every expiry, opening or refused attempt would then mail that person from this service.
// So a mailbox receives a bounded number of notifications, whatever the number of shares that name it, and the
// service as a whole sends a bounded number too.
const HOUR_MS = 3600_000;
const DAY_MS = 24 * HOUR_MS;
const MAX_PER_MAILBOX_HOUR = 10;
const MAX_PER_MAILBOX_DAY = 30;
const MAX_TOTAL_HOUR = 300;
const perMailbox = new Map<string, number[]>();
let total: number[] = [];

/** One key per mailbox: `user+tag@domain` reaches the mailbox of `user@domain`. */
function mailboxKey(address: string): string {
  const lower = address.toLowerCase();
  const at = lower.lastIndexOf('@');
  return `${lower.slice(0, at).split('+')[0]}${lower.slice(at)}`;
}

/** Counts one notification for `address`; false when its mailbox or the service is over budget (nothing counted). */
export function notificationAllowed(address: string, now = Date.now()): boolean {
  total = total.filter((t) => now - t < HOUR_MS);
  const key = mailboxKey(address);
  const sent = (perMailbox.get(key) ?? []).filter((t) => now - t < DAY_MS);
  const lastHour = sent.filter((t) => now - t < HOUR_MS).length;
  if (total.length >= MAX_TOTAL_HOUR || lastHour >= MAX_PER_MAILBOX_HOUR || sent.length >= MAX_PER_MAILBOX_DAY) {
    perMailbox.set(key, sent);
    return false;
  }
  sent.push(now);
  total.push(now);
  perMailbox.set(key, sent);
  if (perMailbox.size > 10_000) {
    for (const [k, v] of perMailbox) if (!v.some((t) => now - t < DAY_MS)) perMailbox.delete(k);
  }
  return true;
}

const UNVERIFIED_NOTE =
  '\n--\nVous recevez ce message parce que cette adresse a été indiquée comme expéditeur d’un partage oneSafe Share. ' +
  'Cette adresse n’est pas vérifiée : si vous n’avez rien envoyé, ignorez ce message.\n' +
  'You receive this message because this address was given as the sender of a oneSafe Share. ' +
  'The address is not verified: if you sent nothing, ignore this message.\n';

/** Best-effort notification to the declared, unverified sender address (never blocks the main flow). */
export function notifySender(senderEmail: string | null, subject: string, text: string): void {
  if (!senderEmail) return;
  if (!notificationAllowed(senderEmail)) {
    console.warn(`[mailer] notification budget reached: skipped "${subject}"`);
    return;
  }
  sendMail(senderEmail, subject, text + UNVERIFIED_NOTE).catch((err) =>
    console.error('[mailer] sender notification failed:', err.message),
  );
}
