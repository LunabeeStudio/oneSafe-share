import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { config } from './config.js';
import { sha256 } from './crypto.js';

export const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 10 });
// An idle pooled client whose backend dies (DB restart, pg_terminate_backend) emits
// 'error' on the pool: unhandled, it would crash the process.
pool.on('error', (err) => console.error('[db] idle client error:', err.message));

/** Random per process: tags this instance's `p2p_conn` rows. */
export const instanceId = randomBytes(8).toString('hex');

export async function migrate(): Promise<void> {
  const sql = await readFile(new URL('./schema.sql', import.meta.url), 'utf8');
  await pool.query(sql);
}

export async function tx<T>(fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let broken: Error | undefined;
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    // A failed ROLLBACK means the connection is gone: discard it instead of pooling it.
    await client.query('ROLLBACK').catch((e: Error) => (broken = e));
    throw err;
  } finally {
    client.release(broken);
  }
}

/** First 16 hex of sha256(shareId): the only share reference stored in telemetry and logs. */
export const shareHash = (shareId: string) => sha256(shareId).toString('hex').slice(0, 16);

/** NOTIFY channel of a share: lowercase hex (safe unquoted identifier), raw shareId never in pg_listening_channels. */
export const p2pChannel = (shareId: string) => `p2p_${sha256(shareId).toString('hex').slice(0, 32)}`;

// --- Postgres LISTEN/NOTIFY ----------------------------------------------------
// One listener connection per instance LISTENs to 'verification' (SSE, sender live
// attempts) and to one channel per share that has a signaling socket here
// (reference-counted). Works across several backend instances since every instance
// LISTENs. A lost connection is retried with a backoff (1, 2, 4, 8, 16, 30 s), every
// channel is re-LISTENed, then `resync` callbacks run: events committed meanwhile were lost.

export const verificationEvents = new EventEmitter();
verificationEvents.setMaxListeners(0);

export type RoomMessage = {
  v: 1;
  k: 'relay' | 'ctl';
  to: 'sender' | 'recipient' | 'both';
  /** connId of the sending socket (relay only). */
  from?: string;
  t: string;
  b: Record<string, unknown>;
};

/** Room event published by a REST route, the purge or the signaling server. */
export const ctlMessage = (to: RoomMessage['to'], t: string, b: Record<string, unknown> = {}): RoomMessage => ({
  v: 1,
  k: 'ctl',
  to,
  t,
  b,
});

/** application_name of the listener connection (lets tests and operators find it in pg_stat_activity). */
export const LISTENER_APP_NAME = 'onesafe-listener';
const VERIFICATION_CHANNEL = 'verification';
const BACKOFF_MS = [1000, 2000, 4000, 8000, 16000, 30000];
const WATCHDOG_MS = 30_000;
const WATCHDOG_TIMEOUT_MS = 10_000;
/** Postgres caps NOTIFY payloads at 8000 B. */
const ROOM_PAYLOAD_MAX = 7900;

type RoomHandler = (m: RoomMessage) => void;
type Room = { handlers: Set<RoomHandler>; ready: Promise<void> };
type Listener = { client: pg.Client; drop: (err?: Error) => void };

const rooms = new Map<string, Room>(); // channel → room
const resyncCallbacks: (() => void)[] = [];
const verificationCallbacks: ((nonce: string) => void)[] = [];
let current: Listener | null = null;
let listenerUp = false;
let everConnected = false;
let attempt = 0;
let retryTimer: NodeJS.Timeout | null = null;
let started = false;

/** False while the listener connection is down, including its reconnect backoff. */
export const isListenerUp = () => listenerUp;

/** Called after a listener reconnect, once every channel is LISTENed again. */
export function onResync(cb: () => void): void {
  resyncCallbacks.push(cb);
}

/** Called for every 'verification' NOTIFY (any share, any instance). */
export function onAnyVerification(cb: (nonce: string) => void): void {
  verificationCallbacks.push(cb);
}

/** Runs a callback, logging (never propagating) a throw or a rejected promise. */
function safely(label: string, fn: () => unknown): void {
  const log = (err: unknown) => console.error(`[notify] ${label} handler failed:`, (err as Error)?.message ?? err);
  try {
    const out = fn();
    if (out instanceof Promise) out.catch(log);
  } catch (err) {
    log(err);
  }
}

function dispatch(msg: pg.Notification): void {
  const payload = msg.payload;
  if (!payload) return;
  if (msg.channel === VERIFICATION_CHANNEL) {
    verificationEvents.emit(payload);
    for (const cb of verificationCallbacks) safely('verification', () => cb(payload));
    return;
  }
  const room = rooms.get(msg.channel);
  if (!room) return;
  for (const handler of [...room.handlers]) {
    // One parse per handler: a handler may annotate its copy (e.g. re-stamp it).
    safely('room', () => {
      const m = JSON.parse(payload) as RoomMessage;
      if (m?.v === 1) handler(m);
    });
  }
}

function scheduleReconnect(): void {
  if (retryTimer) return;
  const delay = BACKOFF_MS[Math.min(attempt, BACKOFF_MS.length - 1)];
  attempt++;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    connectListener().catch(() => {}); // a failure already scheduled the next attempt
  }, delay);
}

async function connectListener(): Promise<void> {
  const client = new pg.Client({
    connectionString: config.databaseUrl,
    application_name: LISTENER_APP_NAME,
    keepAlive: true,
    keepAliveInitialDelayMillis: 10_000,
    // An unreachable (not refusing) server must not stall the retry loop.
    connectionTimeoutMillis: WATCHDOG_TIMEOUT_MS,
    query_timeout: WATCHDOG_TIMEOUT_MS,
  });
  let dropped = false;
  const drop = (err?: Error) => {
    if (dropped) return;
    dropped = true;
    if (current?.client === client) {
      current = null;
      listenerUp = false;
      console.error('[notify] listener connection lost:', err?.message ?? 'connection ended');
    }
    client.end().catch(() => {});
    scheduleReconnect();
  };
  // A dropped client never dispatches again (no duplicates with its successor).
  client.on('notification', (msg) => {
    if (!dropped) dispatch(msg);
  });
  client.on('error', drop);
  client.on('end', () => drop());
  const channels = [VERIFICATION_CHANNEL, ...rooms.keys()];
  try {
    // pg reports connect errors only through the promise: without this catch the
    // retry loop would stop after the first failed attempt.
    await client.connect();
    await client.query(channels.map((ch) => `LISTEN ${ch}`).join('; '));
  } catch (err) {
    console.error(`[notify] listener connection failed (attempt ${attempt + 1}):`, (err as Error).message);
    drop(err as Error);
    throw err;
  }
  if (dropped) throw new Error('listener connection lost while connecting');

  // Rooms released while connecting: stop listening to them.
  const stale = channels.filter((ch) => ch !== VERIFICATION_CHANNEL && !rooms.has(ch));
  if (stale.length > 0) client.query(stale.map((ch) => `UNLISTEN ${ch}`).join('; ')).catch(() => {});
  for (const room of rooms.values()) room.ready = Promise.resolve();

  current = { client, drop };
  listenerUp = true;
  attempt = 0;
  if (!everConnected) {
    everConnected = true;
    return;
  }
  console.log(`[notify] listener reconnected (${channels.length} channel(s))`);
  // Open SSE streams reload their status (a proof may have been processed meanwhile).
  for (const nonce of verificationEvents.eventNames()) verificationEvents.emit(nonce);
  for (const cb of resyncCallbacks) safely('resync', cb);
}

/** A connection can die silently (no RST): a periodic query proves the listener is alive. */
function startWatchdog(): void {
  setInterval(() => {
    const l = current;
    if (!l) return;
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('listener watchdog timeout')), WATCHDOG_TIMEOUT_MS);
    });
    Promise.race([l.client.query('SELECT 1'), timeout])
      .catch((err: Error) => l.drop(err))
      .finally(() => clearTimeout(timer));
  }, WATCHDOG_MS);
}

/** Starts the listener; never throws (a failed first attempt enters the backoff loop). */
export async function startNotifications(): Promise<void> {
  if (started) return;
  started = true;
  startWatchdog();
  await connectListener().catch((err: Error) => console.error('[notify] listener unavailable:', err.message));
}

/**
 * Subscribes to a share's room. Reference-counted per channel; resolves once the
 * LISTEN is in place, rejects at once while the listener is down. The returned
 * function releases this subscription (UNLISTEN with the last one).
 */
export async function listenRoom(shareId: string, onMessage: RoomHandler): Promise<() => Promise<void>> {
  const l = current;
  if (!listenerUp || !l) throw new Error('listener unavailable');
  const channel = p2pChannel(shareId);
  let room = rooms.get(channel);
  if (!room) {
    room = { handlers: new Set(), ready: l.client.query(`LISTEN ${channel}`).then(() => {}) };
    rooms.set(channel, room);
  }
  const r = room;
  const handler: RoomHandler = (m) => onMessage(m); // unique per subscription
  r.handlers.add(handler);
  const unsubscribe = async () => {
    r.handlers.delete(handler);
    if (r.handlers.size > 0 || rooms.get(channel) !== r) return;
    rooms.delete(channel);
    await current?.client.query(`UNLISTEN ${channel}`).catch(() => {});
  };
  try {
    await r.ready;
  } catch (err) {
    await unsubscribe();
    throw err;
  }
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    await unsubscribe();
  };
}

function encodeRoomMessage(m: RoomMessage): string {
  const payload = JSON.stringify(m);
  const size = Buffer.byteLength(payload, 'utf8');
  if (size >= ROOM_PAYLOAD_MAX) throw new Error(`room message too large (${size} B)`);
  return payload;
}

const chains = new Map<string, Promise<void>>();

/**
 * Publishes a room message to every instance. Messages sharing a `chainKey` (one
 * per socket) are sent one after the other, so commit order = send order.
 * Rejects when the payload is ≥ 7900 B.
 */
export function notifyRoom(shareId: string, m: RoomMessage, chainKey?: string): Promise<void> {
  let payload: string;
  try {
    payload = encodeRoomMessage(m);
  } catch (err) {
    return Promise.reject(err);
  }
  const send = () => pool.query('SELECT pg_notify($1, $2)', [p2pChannel(shareId), payload]).then(() => {});
  if (!chainKey) return send();
  const next = (chains.get(chainKey) ?? Promise.resolve()).catch(() => {}).then(send);
  chains.set(chainKey, next);
  const cleanup = () => {
    if (chains.get(chainKey) === next) chains.delete(chainKey);
  };
  next.then(cleanup, cleanup);
  return next;
}

/** Same as notifyRoom, inside the caller's transaction: delivered at COMMIT, never on ROLLBACK. */
export async function notifyRoomTx(c: pg.ClientBase, shareId: string, m: RoomMessage): Promise<void> {
  await c.query('SELECT pg_notify($1, $2)', [p2pChannel(shareId), encodeRoomMessage(m)]);
}

export async function notifyVerification(nonce: string): Promise<void> {
  await pool.query(`SELECT pg_notify('verification', $1)`, [nonce]);
}

// --- Share lifecycle (REST routes, purge, signaling, operator tooling) -----------

/** A `p2p_conn` row is live while seen within this window (heartbeat every 20 s). */
export const PRESENCE_FRESH_SECONDS = 90;
/** SQL predicate: the `p2p_conn` row aliased `alias` is live. */
export const fresh = (alias: string) => `${alias}.last_seen_at > now() - interval '${PRESENCE_FRESH_SECONDS} seconds'`;

/** Legacy fallback only: a session proven before r3 (NULL `deadline_at`) ended at created_at + 15 min. */
export const LEGACY_VERIFIED_DEADLINE_SECONDS = 15 * 60;

/**
 * SQL expression: the session deadline of a verification aliased `alias` (oneSafe6_common/share-protocol/SPEC.md §18.5) — `deadline_at`,
 * set at proof time (Direct: proof + 30 min, server: proof + 5 min, capped by the share's expiry), or the legacy
 * created_at + 15 min for a row proven before r3. Every deadline check (claim, resume, join, status, purge) uses it.
 */
export const sqlDeadline = (alias: string) =>
  `coalesce(${alias}.deadline_at, ${alias}.created_at + make_interval(secs => ${LEGACY_VERIFIED_DEADLINE_SECONDS}))`;

/** SQL predicate over a share aliased `s`: a live sender socket exists. */
export const SQL_SENDER_ONLINE =
  `EXISTS (SELECT 1 FROM p2p_conn pcs WHERE pcs.share_id = s.id AND pcs.role = 'sender' AND ${fresh('pcs')})`;

/**
 * SQL expression over a share aliased `s`: its offline grace in minutes — the share's own (`sender_grace_min`, an app
 * sender: P2P_APP_SENDER_GRACE_MIN at creation, AMENDMENT-native §7.2) or the global P2P_SENDER_GRACE_MIN.
 */
export const SQL_GRACE_MINUTES = `coalesce(s.sender_grace_min, ${config.p2p.senderGraceMinutes})`;

/** SQL predicate over a share aliased `s`: P2P share whose sender stayed offline past its grace. */
export const SQL_GRACE_ELAPSED =
  `(s.mode = 'p2p' AND s.sender_left_at < now() - make_interval(mins => ${SQL_GRACE_MINUTES})` +
  ` AND NOT ${SQL_SENDER_ONLINE})`;


/**
 * Telemetry outcome event (P2P shares): sets `outcome` (and `abort_code` when given)
 * on the current attempt row if it has none, and the share's `close_reason` on the
 * attempt-0 row. No IP, e-mail, file name or raw shareId is stored.
 */
export async function recordOutcome(
  c: pg.ClientBase,
  shareId: string,
  outcome: 'done' | 'fallback' | 'closed' | 'expired',
  reason: string,
  abortCode: string | null,
): Promise<void> {
  const hash = shareHash(shareId);
  await c.query(
    `UPDATE p2p_transfer SET outcome = $3, abort_code = coalesce($4, abort_code), updated_at = now()
      WHERE share_hash = $1 AND outcome IS NULL AND attempt = (SELECT claims FROM share WHERE id = $2)`,
    [hash, shareId, outcome, abortCode],
  );
  await c.query(`UPDATE p2p_transfer SET close_reason = $2, updated_at = now() WHERE share_hash = $1 AND attempt = 0`, [
    hash,
    reason,
  ]);
}

export type CloseReason = 'sender_stop' | 'sender_bye' | 'sender_reload' | 'sender_offline' | 'operator';

/**
 * Closes an active share inside the caller's transaction: status 'closed', every
 * secret destroyed; for a P2P share, telemetry and `ctl closed {reason}` (delivered
 * at COMMIT). Returns false when the share was not active (nothing changed).
 */
export async function closeShareTx(c: pg.ClientBase, shareId: string, reason: CloseReason): Promise<boolean> {
  const { rows } = await c.query(
    `UPDATE share SET status = 'closed', close_reason = $2, closed_at = now(), ciphertext = NULL, iv = NULL,
            k2_wrapped = NULL, sender_secret_hash = NULL, cancel_token_hash = NULL
      WHERE id = $1 AND status = 'active' RETURNING mode`,
    [shareId, reason],
  );
  if (!rows[0]) return false;
  if (rows[0].mode === 'p2p') {
    await recordOutcome(c, shareId, 'closed', reason, reason);
    await notifyRoomTx(c, shareId, ctlMessage('both', 'closed', { reason }));
  }
  return true;
}
