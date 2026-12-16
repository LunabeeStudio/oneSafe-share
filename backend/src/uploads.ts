// Admission of the requests that carry a ciphertext (share creation in server mode, Direct fallback upload).
// Runs as an onRequest hook, before the body is read: a refused upload costs no memory. Three bounds, since
// creation is anonymous: uploads in flight (memory), bytes per client block and hour (one subscriber), and
// bytes at rest for all shares together (disk).
import type { FastifyReply, FastifyRequest } from 'fastify';
import { clientBlock, config, isLimitExempt } from './config.js';
import { pool } from './db.js';
import { lang, rateLimitedText, sendError, sendErrorText } from './i18n.js';

const HOUR_MS = 3600_000;
/** A body this small is metadata, not a ciphertext worth a slot. */
const SMALL_BODY_BYTES = 64 * 1024;

let inFlight = 0;
const spent = new Map<string, { resetAt: number; bytes: number }>();

/** Body size the request announces; a body of unknown length counts as the largest one accepted. */
function announcedBytes(req: FastifyRequest): number {
  if (req.headers['transfer-encoding']) return config.maxCiphertextBytes;
  const n = Number(req.headers['content-length'] ?? 0);
  return Number.isSafeInteger(n) && n >= 0 ? n : config.maxCiphertextBytes;
}

/** Ciphertext bytes stored right now. `octet_length` reads the stored size, not the value. */
async function storedBytes(): Promise<number> {
  const { rows } = await pool.query<{ bytes: number }>(
    `SELECT coalesce(sum(octet_length(ciphertext)), 0)::float8 AS bytes FROM share WHERE ciphertext IS NOT NULL`,
  );
  return Number(rows[0].bytes);
}

export async function uploadGate(req: FastifyRequest, reply: FastifyReply): Promise<FastifyReply | void> {
  const bytes = announcedBytes(req);
  // Over the route's bodyLimit: the body parser answers 413 too_large.
  if (bytes <= SMALL_BODY_BYTES || bytes > config.maxCiphertextBytes) return;

  if (inFlight >= config.upload.maxConcurrent) {
    reply.header('Retry-After', '5');
    return sendError(reply, 503, 'server_busy');
  }
  inFlight++;
  reply.raw.once('close', () => inFlight--);

  if ((await storedBytes()) + bytes > config.upload.maxStoredBytes) return sendError(reply, 507, 'storage_full');

  if (isLimitExempt(req.ip)) return;
  const now = Date.now();
  const key = clientBlock(req.ip);
  let entry = spent.get(key);
  if (!entry || entry.resetAt <= now) {
    entry = { resetAt: now + HOUR_MS, bytes: 0 };
    spent.set(key, entry);
    if (spent.size > 10_000) for (const [k, v] of spent) if (v.resetAt <= now) spent.delete(k);
  }
  if (entry.bytes + bytes > config.upload.bytesPerClientHour) {
    const seconds = Math.ceil((entry.resetAt - now) / 1000);
    reply.header('Retry-After', String(seconds));
    return sendErrorText(reply, 429, 'rate_limited', rateLimitedText(lang(req), seconds));
  }
  entry.bytes += bytes;
}
