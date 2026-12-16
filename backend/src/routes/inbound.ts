// Webhook for an inbound mail provider (SES/Mailgun/Postmark) forwarding the raw
// RFC 822 message. Authenticated by HMAC-SHA256 of the raw body (X-Signature, hex).
import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { config } from '../config.js';
import { timingSafeEqualHex } from '../crypto.js';
import { processInbound } from '../inbound/verify.js';

export async function inboundRoutes(app: FastifyInstance) {
  app.addContentTypeParser(
    'message/rfc822',
    { parseAs: 'buffer', bodyLimit: config.inbound.maxMessageBytes },
    (_req, body, done) => done(null, body),
  );

  app.post('/inbound/email', async (req, reply) => {
    if (!config.inbound.webhookSecret) return reply.code(503).send({ error: 'webhook disabled' });
    const raw = req.body as Buffer;
    if (!Buffer.isBuffer(raw)) return reply.code(415).send({ error: 'expected message/rfc822' });
    const expected = crypto.createHmac('sha256', config.inbound.webhookSecret).update(raw).digest('hex');
    const got = String(req.headers['x-signature'] ?? '');
    if (!/^[0-9a-f]{64}$/.test(got) || !timingSafeEqualHex(expected, got)) {
      return reply.code(401).send({ error: 'bad signature' });
    }
    const res = await processInbound(raw);
    return { result: res.result };
  });
}
