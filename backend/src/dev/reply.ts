// Dev only: build the reply a recipient's mail provider would send, DKIM-signed
// with the fake *.test zone key, and deliver it to the inbound SMTP server.
import crypto from 'node:crypto';
import net from 'node:net';
import { dkimSign } from 'mailauth/lib/dkim/sign.js';
import { config } from '../config.js';
import { proofSubject } from '../inbound/proof.js';
import { devDkimPrivateKeyPem } from './devDkim.js';

export interface ReplyOptions {
  nonce: string;
  from: string;
  unsigned?: boolean;
  tamper?: boolean;
  times?: number;
  host?: string;
  /** d= of the signature (default: the From domain). */
  signingDomain?: string;
  /** Domain of the verify+<nonce>@ address (default VERIFY_DOMAIN; e.g. a VERIFY_DOMAIN_ALIASES entry). */
  verifyDomain?: string;
  /** Inbound SMTP port (default INBOUND_SMTP_PORT). */
  port?: number;
  /** Subject (default: the confirmation line the page shows, for this nonce). */
  subject?: string;
  /** Full To header value (default: the verify+<nonce>@ address alone). */
  to?: string;
  /** Date header (default: now). */
  date?: Date;
  /** Extra header lines, signed with the rest (e.g. `Auto-Submitted: auto-replied`). */
  headers?: string[];
}

export async function buildReply(o: ReplyOptions): Promise<string> {
  const domain = o.from.split('@')[1];
  const to = o.to ?? `verify+${o.nonce}@${o.verifyDomain ?? config.verifyDomain}`;
  const subject = o.subject ?? proofSubject('en', 'the simulation', o.nonce);
  const msg =
    `From: ${o.from}\r\nTo: ${to}\r\nSubject: ${subject}\r\n` +
    `Message-ID: <${crypto.randomUUID()}@${domain}>\r\nDate: ${(o.date ?? new Date()).toUTCString()}\r\n` +
    (o.headers ?? []).map((h) => `${h}\r\n`).join('') +
    `Content-Type: text/plain; charset=utf-8\r\n\r\nEnvoyé depuis la simulation oneSafe.\r\n`;
  let raw = msg;
  if (!o.unsigned) {
    const signed = await dkimSign(msg, {
      signatureData: [{ signingDomain: o.signingDomain ?? domain, selector: 'dev', privateKey: devDkimPrivateKeyPem() }],
    });
    raw = signed.signatures + msg;
  }
  if (o.tamper) raw = raw.replace('Envoyé depuis', 'Modifié après signature,');
  return raw;
}

export function smtpSend(
  raw: string,
  from: string,
  nonce: string,
  host = '127.0.0.1',
  opts: { verifyDomain?: string; port?: number } = {},
): Promise<string> {
  const to = `verify+${nonce}@${opts.verifyDomain ?? config.verifyDomain}`;
  return new Promise((resolve, reject) => {
    const sock = net.connect(opts.port ?? config.inbound.smtpPort, host);
    const steps = [
      `EHLO sim.${from.split('@')[1]}`,
      `MAIL FROM:<${from}>`,
      `RCPT TO:<${to}>`,
      'DATA',
      `${raw.replace(/\r\n\./g, '\r\n..')}\r\n.`,
      'QUIT',
    ];
    let buf = '';
    let last = '';
    sock.on('data', (chunk) => {
      buf += chunk.toString();
      const lines = buf.split('\r\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (!/^\d{3} /.test(line)) continue;
        last = line;
        if (/^[45]/.test(line)) {
          sock.end();
          return reject(new Error(line));
        }
        const next = steps.shift();
        if (next) sock.write(`${next}\r\n`);
      }
    });
    sock.on('end', () => resolve(last));
    sock.on('error', reject);
  });
}

export async function sendReply(o: ReplyOptions): Promise<string[]> {
  const raw = await buildReply(o);
  const out: string[] = [];
  for (let i = 0; i < (o.times ?? 1); i++) {
    out.push(await smtpSend(raw, o.from, o.nonce, o.host, { verifyDomain: o.verifyDomain, port: o.port }));
  }

  return out;
}
