// Minimal inbound SMTP server for the verification domain (MX target).
// In production put it behind a real MTA / SES; TLS is out of the MVP scope.
import { readFileSync } from 'node:fs';
import { SMTPServer } from 'smtp-server';
import { clientKey, config, isLimitExempt } from '../config.js';
import { isKnownRecipient, processInbound } from './verify.js';

// Per-client budgets (sliding window, IPv4 address or IPv6 /64). Each accepted message costs a DKIM verification
// and DNS lookups on names its sender chose, so messages are counted, not only connections. A real proof is one
// message on one connection. Loopback is exempt in dev for `oss test`.
const SMTP_WINDOW_MS = 10 * 60_000;
const SMTP_MAX_CONNECTIONS = 60;
const SMTP_MAX_MESSAGES = 30;
const SMTP_MAX_MESSAGES_PER_CONNECTION = 5;
const SMTP_MAX_CLIENTS = 50;

class Budget {
  private readonly hits = new Map<string, number[]>();
  constructor(private readonly max: number) {}

  /** Counts one event for `ip`; true when it goes over the budget. */
  exceeded(ip: string): boolean {
    if (isLimitExempt(ip)) return false;
    const key = clientKey(ip);
    const now = Date.now();
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < SMTP_WINDOW_MS);
    // An over-budget client is not recorded again: its list stays bounded however fast it retries.
    if (recent.length < this.max + 1) recent.push(now);
    this.hits.set(key, recent);
    if (this.hits.size > 10_000) {
      for (const [k, v] of this.hits) if (!v.some((t) => now - t < SMTP_WINDOW_MS)) this.hits.delete(k);
    }
    return recent.length > this.max;
  }
}

const smtpError = (responseCode: number, message: string) => Object.assign(new Error(message), { responseCode });

/** A renewed certificate is picked up without a restart. */
const TLS_RELOAD_MS = 12 * 3600_000;

/** Certificate and key offered on STARTTLS, or null when none is configured. Throws on an unreadable file. */
function tlsMaterial(): { cert: Buffer; key: Buffer } | null {
  const { tlsCertPath, tlsKeyPath } = config.inbound;
  if (!tlsCertPath && !tlsKeyPath) return null;
  if (!tlsCertPath || !tlsKeyPath) throw new Error('INBOUND_TLS_CERT and INBOUND_TLS_KEY go together');
  return { cert: readFileSync(tlsCertPath), key: readFileSync(tlsKeyPath) };
}

export function startInboundSmtp(): SMTPServer {
  // Without a certificate the proof mail travels in clear, as before: STARTTLS stays unadvertised.
  const tls = tlsMaterial();
  const connections = new Budget(SMTP_MAX_CONNECTIONS);
  const messages = new Budget(SMTP_MAX_MESSAGES);
  // MAIL FROM commands per connection, whether or not the transaction went on to DATA.
  const started = new WeakMap<object, number>();
  const server = new SMTPServer({
    name: config.verifyDomain,
    authOptional: true,
    disabledCommands: tls ? ['AUTH'] : ['AUTH', 'STARTTLS'],
    ...(tls ?? {}),
    size: config.inbound.maxMessageBytes,
    maxClients: SMTP_MAX_CLIENTS,
    logger: false,
    onConnect(session, cb) {
      if (connections.exceeded(session.remoteAddress)) return cb(smtpError(421, 'Too many connections, try again later'));
      cb();
    },
    onMailFrom(_address, session, cb) {
      const count = (started.get(session) ?? 0) + 1;
      started.set(session, count);
      if (count > SMTP_MAX_MESSAGES_PER_CONNECTION || messages.exceeded(session.remoteAddress)) {
        return cb(smtpError(421, 'Too many messages, try again later'));
      }
      cb();
    },
    onRcptTo(address, session, cb) {
      if (session.envelope.rcptTo.length > 0) return cb(smtpError(452, 'One recipient per message'));
      // Only verify+<code>@VERIFY_DOMAIN (or an alias kept during a verify-domain move, AMENDMENT-native §12) for a
      // code this server issued: anything else is refused before DATA, so it costs no body, DKIM or DNS work.
      isKnownRecipient(address.address).then(
        (known) => cb(known ? undefined : smtpError(550, 'Unknown recipient')),
        (err) => {
          console.error('[smtp] recipient lookup failed', err);
          cb(smtpError(451, 'Temporary failure'));
        },
      );
    },
    onData(stream, session, cb) {
      // The stream must be drained to the end before answering, but nothing past the size limit is kept: a sender
      // that ignores SIZE costs bandwidth, not memory.
      const max = config.inbound.maxMessageBytes;
      const chunks: Buffer[] = [];
      let bytes = 0;
      stream.on('data', (c: Buffer) => {
        bytes += c.length;
        if (bytes <= max) chunks.push(c);
        else chunks.length = 0;
      });
      stream.on('end', () => {
        if ((stream as any).sizeExceeded || bytes > max) return cb(smtpError(552, 'Message too large'));
        const raw = Buffer.concat(chunks);
        processInbound(raw, {
          ip: session.remoteAddress,
          helo: session.hostNameAppearsAs,
          mailFrom: session.envelope.mailFrom ? session.envelope.mailFrom.address : undefined,
        })
          .then(() => cb())
          .catch((err) => {
            // TransientError (DKIM temperror, database down…): the sender's MTA retries, the proof stays pending.
            console.error('[smtp] processing failed, deferring:', (err as Error).message);
            cb(smtpError(451, 'Temporary failure, try again later'));
          });
      });
    },
  });
  server.on('error', (err) => console.error('[smtp] error', err.message));
  if (tls) {
    const reload = setInterval(() => {
      try {
        server.updateSecureContext(tlsMaterial());
      } catch (err) {
        console.error('[smtp] certificate reload failed, keeping the current one:', (err as Error).message);
      }
    }, TLS_RELOAD_MS);
    reload.unref();
    server.on('close', () => clearInterval(reload));
  }
  server.listen(config.inbound.smtpPort, () =>
    console.log(
      `[smtp] inbound listening on :${config.inbound.smtpPort} for @${config.verifyDomain} (STARTTLS ${tls ? 'on' : 'off'})`,
    ),
  );
  return server;
}
