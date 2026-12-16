// Dev only: automated acceptance tests against the running stack (dev DNS zone).
// Runs inside the backend container:  node dist/dev/e2e.js
// Covers the share-v2 crypto (mirror checked against the shared vectors), server mode,
// the DKIM proof rules, and the REST + signaling surface of Direct (P2P) mode
// (oneSafe6_common/share-protocol/SPEC.md §12.3), the r3 UX addendum (§18.13: webmail hints, proof stages,
// 20-min proof window, deadline_at, resume, SOURCE_REPOS, /hashes.json, /securite), and the
// r4 native-client amendment (oneSafe6_common/share-protocol/AMENDMENT-native.md §17.1, cases 37–47; the env-dependent
// ones run against a second backend instance this suite starts on the same database).
// Browser-to-browser transfers are tested by e2e-browser/.
//
// Environment: SHARE_V2_VECTORS (default /app/vectors/share-v2.json, mounted by compose),
// E2E_WEB_URL (default http://web: nginx, the real client path without the loopback
// rate-limit exemption).
import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { compareBuild, parseAppHeader } from '../app.js';
import { clientKey, config, cookieName, legacyCookieName } from '../config.js';
import { unwrapK2, validateStoredBlob } from '../crypto.js';
import { LISTENER_APP_NAME, p2pChannel, pool, shareHash } from '../db.js';
import { parseAcceptLanguage } from '../i18n.js';
import { MAX_CLIENT_PREAUTH_SOCKETS, sessionOf } from '../p2p/hub.js';
import { purgeOnce } from '../purge.js';
import { metaSize } from '../routes/shares.js';
import { transferStats, type TransferStats } from '../stats.js';
import { afterEach, expect, results, section, skip, sleep, test, waitUntil } from './harness.js';
import { buildReply, sendReply, smtpSend } from './reply.js';
import * as v2 from './sharev2.js';
import { closeAllSignals, type Envelope, SignalClient, UpgradeRefused } from './signal-client.js';
import { Vectors } from './vectors.js';

const API = `http://127.0.0.1:${config.port}`;
const WS = `ws://127.0.0.1:${config.port}`;
const WEB = (process.env.E2E_WEB_URL ?? 'http://web').replace(/\/$/, '');
const WEB_WS = WEB.replace(/^http/, 'ws');
const ORIGIN = config.publicUrl;
const VECTORS_PATH = process.env.SHARE_V2_VECTORS ?? '/app/vectors/share-v2.json';
/** Sent by every v2 client on claim and ack (§5.7). */
const V2_CLIENT = { 'x-share-client': '2' };

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
const b64url = (u: Uint8Array) => Buffer.from(u).toString('base64url');
const rnd = (n: number) => crypto.randomBytes(n);
/** fetch() body: an ArrayBuffer-backed copy (Buffer's type may be backed by a SharedArrayBuffer). */
const bodyOf = (u: Uint8Array) => new Uint8Array(u);
const R = `alice.${Date.now()}@dev.test`; // fresh recipient per run (dev.test: p=reject)

afterEach(closeAllSignals);

// --- REST helpers ------------------------------------------------------------------------

/** Checks status and `code` of a JSON answer; returns the body. */
async function expectCode(label: string, res: Response | Promise<Response>, status: number, code?: string): Promise<any> {
  const r = await res;
  const text = await r.text();
  let body: any = text;
  try {
    body = JSON.parse(text);
  } catch {}
  expect(
    r.status === status && (code === undefined || body?.code === code),
    `${label}: expected ${status} ${code ?? ''}, got ${r.status} ${text.slice(0, 200)}`,
  );
  return body;
}

const postShare = (meta: object, body?: Uint8Array, contentType = 'application/octet-stream') =>
  fetch(`${API}/api/shares`, {
    method: 'POST',
    headers: {
      ...(body ? { 'content-type': contentType } : {}),
      'x-share-meta': Buffer.from(JSON.stringify(meta)).toString('base64url'),
    },
    body: body && bodyOf(body),
  });

type FileInput = { name: string; mime: string; data: Uint8Array };

/** Server-mode share, encrypted like the sender page: container → stored blob (mode 0). */
async function createShare(recipient: string, content: string | FileInput, extraMeta: Record<string, unknown> = {}) {
  const keys = v2.newShareKeys();
  const payload = typeof content === 'string' ? v2.packText(content) : v2.packFile(content.name, content.mime, content.data);
  const blob = v2.encryptStored({ ...keys, recipient }, payload);
  const res = await postShare(
    {
      mode: 'server',
      shareId: keys.shareId,
      recipientEmail: recipient,
      senderEmail: 'tom@dev.test',
      k2: b64(keys.k2),
      ackCommit: b64(v2.ackCommitment(keys)),
      ttlHours: 24,
      declaredSize: typeof content === 'string' ? Buffer.byteLength(content) : content.data.length,
      ...extraMeta,
    },
    blob,
  );
  return { res, ...keys, recipient, blob };
}

const p2pMeta = (keys: v2.Keys, over: Record<string, unknown> = {}) => ({
  mode: 'p2p',
  shareId: keys.shareId,
  recipientEmail: R,
  senderEmail: 'tom@dev.test',
  k2: b64(keys.k2),
  ackCommit: b64(v2.ackCommitment(keys)),
  ttlHours: 2,
  declaredSize: 1_000_000,
  client: 'other/desktop',
  ...over,
});

type P2PShare = v2.Keys & { recipient: string; senderSecret: string; cancelToken: string };

/** P2P share (no body), expected to succeed. */
async function p2pShare(over: Record<string, unknown> = {}, keys = v2.newShareKeys()): Promise<P2PShare> {
  const res = await postShare(p2pMeta(keys, over));
  const body = await expectCode('P2P create', res, 201);
  return { ...keys, recipient: R, senderSecret: body.senderSecret, cancelToken: body.cancelToken };
}

type Session = { nonce: string; cookie: string };

async function startVerification(shareId: string) {
  const res = await fetch(`${API}/api/shares/${shareId}/verifications`, { method: 'POST' });
  const body = (await res.json()) as any;
  const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0];
  return { res, body, nonce: body.nonce as string, cookie };
}

const status = async (nonce: string, cookie: string) =>
  fetch(`${API}/api/verifications/${nonce}/status`, { headers: { cookie } });

async function waitStatus(nonce: string, cookie: string): Promise<{ status: string; reason?: string; detail?: string }> {
  for (let i = 0; i < 20; i++) {
    const s = (await (await status(nonce, cookie)).json()) as { status: string; reason?: string; detail?: string };
    if (s.detail) s.reason = s.detail; // assertions match the technical rule
    if (s.status !== 'pending') return s;
    await sleep(250);
  }
  return { status: 'pending' };
}

/** A DKIM-verified recipient session (the proof goes through the inbound SMTP server). */
async function verifiedSession(shareId: string, from = R): Promise<Session> {
  const v = await startVerification(shareId);
  expect(v.res.status === 201, `verification → ${v.res.status} ${JSON.stringify(v.body)}`);
  await sendReply({ nonce: v.nonce, from });
  const st = await waitStatus(v.nonce, v.cookie);
  expect(st.status === 'verified', `status=${st.status} ${st.reason ?? ''}`);
  return v;
}

const claim = (s: Session, headers: Record<string, string> = V2_CLIENT) =>
  fetch(`${API}/api/verifications/${s.nonce}/claim`, { method: 'POST', headers: { cookie: s.cookie, ...headers } });

const ack = (s: Session, token: string, headers: Record<string, string> = V2_CLIENT) =>
  fetch(`${API}/api/verifications/${s.nonce}/ack`, {
    method: 'POST',
    headers: { cookie: s.cookie, 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ ackToken: token }),
  });

const ackToken = (keys: v2.Keys) => v2.deriveAckToken(keys).toString('base64url');

/** U11: a new Direct attempt of a proven session, without a new e-mail (§18.6). */
const resume = (s: Session, headers: Record<string, string> = V2_CLIENT) =>
  fetch(`${API}/api/verifications/${s.nonce}/resume`, { method: 'POST', headers: { cookie: s.cookie, ...headers } });

// --- SSE helper (U4) -------------------------------------------------------------------------

type SseStream = { events: any[]; ended: Promise<void>; abort: () => void };
const openStreams = new Set<SseStream>();
afterEach(() => {
  for (const s of openStreams) s.abort();
  openStreams.clear();
});

/** Opens /events and collects every `data:` payload until the server ends the stream. */
async function openSse(nonce: string, cookie: string): Promise<SseStream> {
  const ctrl = new AbortController();
  const res = await fetch(`${API}/api/verifications/${nonce}/events`, { headers: { cookie }, signal: ctrl.signal });
  expect(
    res.status === 200 && res.headers.get('content-type')?.startsWith('text/event-stream'),
    `events → ${res.status} ${res.headers.get('content-type')}`,
  );
  const reader = res.body!.getReader();
  const events: any[] = [];
  const ended = (async () => {
    const dec = new TextDecoder();
    let buf = '';
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        buf += dec.decode(value, { stream: true });
        for (let i = buf.indexOf('\n\n'); i >= 0; i = buf.indexOf('\n\n')) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          for (const line of block.split('\n')) if (line.startsWith('data: ')) events.push(JSON.parse(line.slice(6)));
        }
      }
    } catch {} // aborted
  })();
  const stream = { events, ended, abort: () => ctrl.abort() };
  openStreams.add(stream);
  return stream;
}

/** Resolves with `p`, or throws `label` after `ms`. */
async function within<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} (after ${ms} ms)`)), ms);
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** `waiting` / `received` for a pending payload, else the status: the sequence a recipient page shows. */
const stagesOf = (events: any[]) => events.map((e) => (e.status === 'pending' ? e.stage : e.status)).join(' → ');

/** Opens a claim answer like the recipient page: K2 + recipient from the headers, decrypt, unpack. */
async function openClaim(res: Response, k1: Uint8Array) {
  if (res.status !== 200) throw new Error(`claim → ${res.status} ${await res.text()}`);
  const h = (n: string) => res.headers.get(n) ?? '';
  const recipientHeader = h('x-share-recipient');
  const recipient = decodeURIComponent(recipientHeader);
  const k2 = Buffer.from(h('x-share-k2'), 'base64');
  const shareId = h('x-share-id');
  const blob = Buffer.from(await res.arrayBuffer());
  const { meta, content } = v2.unpackPayload(v2.decryptStored({ k1, k2, shareId, recipient }, blob));
  return { meta, content, text: meta.type === 'text' ? content.toString('utf8') : undefined, k2, recipient, recipientHeader, res };
}

const shareRow = async (id: string) => (await pool.query(`SELECT * FROM share WHERE id=$1`, [id])).rows[0];
const verificationRow = async (nonce: string) =>
  (await pool.query(`SELECT * FROM verification WHERE nonce=$1`, [nonce])).rows[0];
const transferRow = async (id: string, attempt: number) =>
  (await pool.query(`SELECT * FROM p2p_transfer WHERE share_hash=$1 AND attempt=$2`, [shareHash(id), attempt])).rows[0];
const meta = async (id: string) => (await (await fetch(`${API}/api/shares/${id}/meta`)).json()) as any;

const closeShare = (id: string, body: object, contentType = 'application/json') =>
  fetch(`${API}/api/shares/${id}/close`, { method: 'POST', headers: { 'content-type': contentType }, body: JSON.stringify(body) });

const health = () => fetch(`${API}/api/health`);
/** Terminates the instance's LISTEN connection (it reconnects with a 1 s, 2 s, … backoff). */
const killListener = async () =>
  (await pool.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1`, [LISTENER_APP_NAME]))
    .rowCount ?? 0;

// --- Signaling helpers ---------------------------------------------------------------------

const senderPath = (id: string) => `/api/shares/${id}/signal`;
const recipientPath = (nonce: string) => `/api/verifications/${nonce}/signal`;

/** Sender socket with hello{secret} sent (Origin = PUBLIC_URL, as a browser would send it). */
async function senderSocket(share: { shareId: string; senderSecret: string }, base = WS, secret = share.senderSecret) {
  const c = await SignalClient.connect(base + senderPath(share.shareId), { origin: ORIGIN });
  c.send('hello', { secret });
  return c;
}

async function joinSender(share: { shareId: string; senderSecret: string }) {
  const c = await senderSocket(share);
  return { c, welcome: await c.next('welcome') };
}

/** Recipient socket with hello{} sent: verification cookie + exact Origin. */
async function recipientSocket(s: Session, headers: Record<string, string> = { origin: ORIGIN, cookie: s.cookie }) {
  const c = await SignalClient.connect(WS + recipientPath(s.nonce), headers);
  c.send('hello', {});
  return c;
}

async function joinRecipient(s: Session) {
  const c = await recipientSocket(s);
  return { c, welcome: await c.next('welcome') };
}

/** The upgrade must be refused with an HTTP answer (preValidation, rate limit). */
async function refusedUpgrade(url: string, headers: Record<string, string>): Promise<UpgradeRefused> {
  let c: SignalClient;
  try {
    c = await SignalClient.connect(url, headers);
  } catch (err) {
    if (err instanceof UpgradeRefused) return err;
    throw err;
  }
  c.terminate();
  throw new Error(`upgrade of ${url} was accepted (headers ${JSON.stringify(headers)})`);
}

/** P2P share with a DKIM-verified recipient; both sockets joined and paired. */
async function pairedShare(over: Record<string, unknown> = {}) {
  const share = await p2pShare(over);
  const session = await verifiedSession(share.shareId, share.recipient);
  const sender = await joinSender(share);
  const recipient = await joinRecipient(session);
  const creds: Envelope[] = [];
  for (const c of [sender.c, recipient.c]) {
    await c.next('peer-ready');
    creds.push(await c.next('turn-creds'));
  }
  return { share, session, s: sender.c, r: recipient.c, creds };
}

/** Sends a last message and waits for it on the other side: everything sent before was handled. */
async function flush(from: SignalClient, to: SignalClient, pc = 99): Promise<void> {
  from.send('renegotiate', { pc, tier: 1 });
  const m = await to.next('renegotiate');
  expect(m.b.pc === pc, `flush marker ${JSON.stringify(m.b)}`);
}

// Minimal data-channel SDP (CRLF), same skeleton as the vectors.
const FP = Array.from({ length: 32 }, (_, i) => (0xa0 + i).toString(16).toUpperCase()).join(':');
function sdp(x: { session?: string[]; media?: string[]; tail?: string[] } = {}): string {
  return [
    'v=0',
    'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    ...(x.session ?? []),
    'a=group:BUNDLE 0',
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    'a=ice-ufrag:Q2vT',
    'a=ice-pwd:4wDbt6wUPbvB2nGyqk4E4m0V',
    'a=ice-options:trickle',
    `a=fingerprint:sha-256 ${FP}`,
    ...(x.media ?? []),
    'a=setup:actpass',
    'a=mid:0',
    'a=sctp-port:5000',
    'a=max-message-size:262144',
    ...(x.tail ?? []),
    '',
  ].join('\r\n');
}

/** An SDP of exactly `total` chars, padded with `lines` attribute lines. */
function paddedSdp(total: number, lines: number): string {
  let out = sdp();
  const per = Math.floor((total - out.length) / lines); // 'a=x-pad:' + p… + CRLF
  for (let i = 0; i < lines - 1; i++) out += `a=x-pad:${'p'.repeat(per - 10)}\r\n`;
  out += `a=x-pad:${'p'.repeat(total - out.length - 10)}\r\n`;
  return out;
}

const MDNS = '0b1c6f8a-2b4f-4d2e-9c7a-1234567890ab.local';
const cand = (n: number, addr: string, type: string, ext = '') =>
  `candidate:${n} 1 udp ${2122260223 - n} ${addr} ${40000 + n} typ ${type}${ext}`;
const candidateMsg = (candidate: string, pc = 0) => ({ pc, candidate, sdpMid: '0', sdpMLineIndex: 0, usernameFragment: 'Q2vT' });

// ===========================================================================================

console.log('OneSafe Share — acceptance tests');

section('share-v2 format: TypeScript mirror vs the shared vectors');

let vectors: Vectors | null = null;
const vec = () => {
  if (!vectors) throw new Error(`vectors not loaded from ${VECTORS_PATH} (set SHARE_V2_VECTORS)`);
  return vectors;
};

await test('constants, recipient normalization and positive runs (header, HKDF info, run key, blob)', async () => {
  vectors = new Vectors(VECTORS_PATH);
  vectors.checkInputs();
  const n = vectors.checkPositive();
  expect(n >= 9, `only ${n} positive vectors`);
});

await test('containers (byte-exact head JSON) and a resumed P2P run', async () => {
  vec().checkContainersAndResume();
});

await test('mutated or wrongly keyed blobs fail with the expected codes; record-level API rules', async () => {
  vec().checkNegativesAndRecordApi();
});

await test('key confirmation MAC, SDP fingerprint parsing, ack token and commitment', async () => {
  vec().checkConfirmFingerprintsAck();
});

await test("server's key-less structural check (validateStoredBlob) agrees with the vectors", async () => {
  vec().checkServerStructure(validateStoredBlob);
});

section('Server mode');

await test('/api/config and /api/health expose the documented shape', async () => {
  const res = await fetch(`${API}/api/config`);
  const c = (await res.json()) as any;
  expect(res.headers.get('cache-control') === 'no-store', 'Cache-Control: no-store missing');
  const keys = Object.keys(c).sort().join();
  expect(
    keys ===
      'abuseContact,appP2pTtlHours,build,linkBase,maxClaims,minClient,p2p,p2pDefaultTtlHours,p2pTtlHours,' +
        'protocols,serverDefaultTtlHours,serverMaxBytes,serverTtlHours,sig,softClient,sourceRepos,swSink',
    keys,
  );
  expect(c.sig === 1 && c.p2p === 'on' && /^[A-Za-z0-9._-]{1,64}$/.test(c.build), JSON.stringify(c));
  expect(c.serverMaxBytes === 26_214_400 && c.maxClaims === 3 && typeof c.swSink === 'boolean', JSON.stringify(c));
  expect(JSON.stringify(c.serverTtlHours) === '[1,2,4,8,12,24]' && c.serverDefaultTtlHours === 24, JSON.stringify(c));
  expect(JSON.stringify(c.p2pTtlHours) === '[1,2,8,24]' && c.p2pDefaultTtlHours === 2, JSON.stringify(c));
  expect(c.abuseContact === null || typeof c.abuseContact === 'string', JSON.stringify(c));
  const h = await health();
  const hb = (await h.json()) as any;
  expect(h.status === 200 && hb.ok === true && hb.listener === true && hb.sha === c.build, JSON.stringify(hb));
});

await test('claim releases blob + K2 without consuming the read; the ack commitment counts it', async () => {
  // The sender page passes the address as typed; client and server both trim + lowercase it.
  const share = await createShare(`  ${R.toUpperCase()} `, 'top secret');
  const created = await expectCode('create', share.res, 201);
  expect(created.mode === 'server' && created.senderSecret === undefined && created.cancelToken === undefined, JSON.stringify(created));
  const row0 = await shareRow(share.shareId);
  expect(row0.recipient_email === R && row0.max_reads === 1 && row0.mode === 'server' && row0.iv === null, 'stored row');
  const s = await verifiedSession(share.shareId, R);

  // A cached pre-v2 page is refused before any state change.
  await expectCode('claim without X-Share-Client', claim(s, {}), 409, 'reload');
  expect((await verificationRow(s.nonce)).status === 'verified', 'the refused claim burned the session');

  const res = await claim(s);
  expect(res.headers.get('x-share-mode') === 'server' && res.headers.get('cache-control') === 'no-store', 'claim headers');
  expect(!res.headers.has('x-share-iv') && !res.headers.has('x-share-reads-left'), 'v1 headers still sent');
  const opened = await openClaim(res, share.k1);
  expect(/^[\x21-\x7e]+$/.test(opened.recipientHeader) && opened.recipient === R, `X-Share-Recipient ${opened.recipientHeader}`);
  expect(opened.meta.type === 'text' && opened.text === 'top secret', `decrypted ${JSON.stringify(opened.meta)}`);
  let row = await shareRow(share.shareId);
  expect(row.status === 'active' && row.reads === 0 && row.ciphertext !== null && row.claims === 1, 'claim consumed the read');

  // Same session again (lost response): same K2, no new claim.
  const again = await openClaim(await claim(s), share.k1);
  expect(again.k2.equals(opened.k2) && (await shareRow(share.shareId)).claims === 1, 're-claim counted as a new claim');

  await expectCode('ack with a wrong token', ack(s, b64url(rnd(32))), 403, 'ack_invalid');
  await expectCode('ack without X-Share-Client', ack(s, ackToken(share), {}), 409, 'reload');
  await expectCode('ack with a malformed body', ack(s, 'short'), 400, 'bad_body');
  expect((await shareRow(share.shareId)).status === 'active', 'a refused ack changed the share');

  await expectCode('ack', ack(s, ackToken(share)), 200);
  row = await shareRow(share.shareId);
  expect(row.status === 'exhausted' && row.reads === 1 && row.close_reason === 'acked', `status ${row.status} ${row.close_reason}`);
  expect(row.ciphertext === null && row.k2_wrapped === null, 'ciphertext / K2 kept after the ack');
  const v = await verificationRow(s.nonce);
  expect(v.status === 'consumed' && v.acked_at !== null, `verification ${v.status}`);
  await expectCode('second ack (idempotent)', ack(s, ackToken(share)), 200);
  await expectCode('claim after the ack', claim(s), 409, 'not_verified');
  const m = await meta(share.shareId);
  expect(m.status === 'exhausted' && m.readsLeft === 0, JSON.stringify(m));
});

await test('transfer stats: counts and sizes of created and delivered shares, open and claimed ones live', async () => {
  const byMode = (st: TransferStats, mode: string) =>
    st.past.window.byMode.find((r) => r.mode === mode) ?? { created: 0, createdBytes: 0, delivered: 0, deliveredBytes: 0 };
  const live = (rows: TransferStats['current']['open'], mode: string) => rows.find((r) => r.mode === mode)?.n ?? 0;
  const before = await transferStats(2); // 2 days: a UTC midnight between two snapshots stays in the window

  const share = await createShare(R, 'stats secret'); // declaredSize 12
  await expectCode('create', share.res, 201);
  await p2pShare(); // declaredSize 1 000 000
  const mid = await transferStats(2);
  for (const [mode, bytes] of [['server', 12], ['p2p', 1_000_000]] as const) {
    const [b, m] = [byMode(before, mode), byMode(mid, mode)];
    expect(m.created === b.created + 1 && m.createdBytes === b.createdBytes + bytes, `${mode} created ${JSON.stringify([b, m])}`);
    expect(m.delivered === b.delivered, `${mode} delivered before any ack`);
    expect(live(mid.current.open, mode) >= 1, `${mode} open ${JSON.stringify(mid.current.open)}`);
  }

  const s = await verifiedSession(share.shareId, R);
  await openClaim(await claim(s), share.k1);
  expect(live((await transferStats(2)).current.transferring, 'server') >= 1, 'claimed share not transferring');
  await expectCode('ack', ack(s, ackToken(share)), 200);
  const after = await transferStats(2);
  const [b, a] = [byMode(mid, 'server'), byMode(after, 'server')];
  expect(a.delivered === b.delivered + 1 && a.deliveredBytes === b.deliveredBytes + 12, `delivered ${JSON.stringify([b, a])}`);
  await expectCode('second ack (idempotent)', ack(s, ackToken(share)), 200);
  expect(byMode(await transferStats(2), 'server').delivered === a.delivered, 'a repeated ack counted twice');

  const all = after.past.allTime;
  expect(all.created >= after.past.window.created && all.firstDay !== null, JSON.stringify(all));
  expect(after.past.byDay.reduce((n, d) => n + d.created, 0) === after.past.window.created, 'byDay does not add up');
});

await test('unacknowledged claim: kept 10 min, then the purge destroys ciphertext and K2', async () => {
  const share = await createShare(R, 'x');
  const s = await verifiedSession(share.shareId);
  await openClaim(await claim(s), share.k1);
  await pool.query(`UPDATE share SET last_claim_at = now() - interval '9 minutes' WHERE id=$1`, [share.shareId]);
  await purgeOnce();
  expect((await shareRow(share.shareId)).ciphertext !== null, 'purged before the 10-min ack window');
  await pool.query(`UPDATE share SET last_claim_at = now() - interval '11 minutes' WHERE id=$1`, [share.shareId]);
  await purgeOnce();
  const row = await shareRow(share.shareId);
  expect(row.status === 'exhausted' && row.close_reason === 'unacked', `status ${row.status} ${row.close_reason}`);
  expect(row.ciphertext === null && row.k2_wrapped === null, 'ciphertext / K2 survived');
  await expectCode('claim after the purge', claim(s), 409, 'not_verified');
  await expectCode('ack after the purge', ack(s, ackToken(share)), 409, 'not_claimed');
});

await test('claim cap: 3 claims, each with its own proof; then claims and new verifications are refused', async () => {
  const share = await createShare(R, 'x');
  const sessions: Session[] = [];
  for (let i = 0; i < 4; i++) sessions.push(await verifiedSession(share.shareId));
  for (let i = 0; i < 3; i++) await openClaim(await claim(sessions[i]), share.k1);
  expect((await shareRow(share.shareId)).claims === 3, 'claims ≠ 3');
  await expectCode('4th claim', claim(sessions[3]), 410, 'claims_exhausted');
  expect((await verificationRow(sessions[3].nonce)).status === 'consumed', '4th session not consumed');
  const fifth = await startVerification(share.shareId);
  expect(fifth.res.status === 410 && fifth.body.code === 'claims_exhausted', `verification → ${fifth.res.status}`);
  const m = await meta(share.shareId);
  expect(m.claimsLeft === 0 && m.status === 'active', JSON.stringify(m));
});

await test('a verified session must claim before its deadline_at (410 verification_expired)', async () => {
  const share = await createShare(R, 'x');
  const s = await verifiedSession(share.shareId);
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [s.nonce]);
  const res = await claim(s);
  const body = (await res.json()) as any;
  // The scheduled purge may expire it first (then 409 not_verified): same outcome for the session.
  expect(
    (res.status === 410 && body.code === 'verification_expired') || (res.status === 409 && body.code === 'not_verified'),
    `claim → ${res.status} ${JSON.stringify(body)}`,
  );
  expect((await verificationRow(s.nonce)).status === 'expired', 'verification not expired');
  const st = (await (await status(s.nonce, s.cookie)).json()) as any;
  expect(st.status === 'rejected' && st.detail === 'session expirée', JSON.stringify(st));
});

await test('create validation: blob format, sizes, keys, TTL; maxReads is ignored (always 1)', async () => {
  const keys = v2.newShareKeys();
  const blob = v2.encryptStored({ ...keys, recipient: R }, v2.packText('x'));
  const meta0 = {
    mode: 'server',
    shareId: keys.shareId,
    recipientEmail: R,
    k2: b64(keys.k2),
    ackCommit: b64(v2.ackCommitment(keys)),
    ttlHours: 24,
  };
  const post = (over: object, body: Uint8Array = blob, ct?: string) => postShare({ ...meta0, ...over }, body, ct);
  const badMagic = Buffer.from(blob);
  badMagic[0] ^= 1;
  const notJson = { 'x-share-meta': Buffer.from('not json').toString('base64url'), 'content-type': 'application/octet-stream' };
  await expectCode('X-Share-Meta not JSON', fetch(`${API}/api/shares`, { method: 'POST', headers: notJson, body: bodyOf(blob) }), 400, 'bad_meta');
  await expectCode('unknown mode', post({ mode: 'carrier-pigeon' }), 400, 'bad_meta');
  await expectCode('text/plain body', post({}, blob, 'text/plain'), 415, 'bad_content_type');
  await expectCode('bad magic', post({}, badMagic), 400, 'bad_ciphertext');
  await expectCode('39-B blob', post({}, blob.subarray(0, 39)), 400, 'bad_ciphertext');
  await expectCode('v1-style blob (iv + ciphertext)', post({}, rnd(12 + 33)), 400, 'bad_ciphertext');
  for (const ttlHours of [0, 25, 72, 168, 1.5]) await expectCode(`ttl ${ttlHours}`, post({ ttlHours }), 400, 'bad_ttl');
  await expectCode('declared size > 25 MiB', post({ declaredSize: 26_214_401 }), 400, 'bad_size');
  await expectCode('short shareId', post({ shareId: 'short' }), 400, 'bad_share_id');
  await expectCode('bad recipient', post({ recipientEmail: 'nope' }), 400, 'bad_recipient');
  await expectCode('bad sender', post({ senderEmail: 'x@' }), 400, 'bad_sender');
  // Both addresses end up in notification mails and pages: SMTP sizes, not free text.
  await expectCode('65-octet local part', post({ recipientEmail: `${'a'.repeat(65)}@dev.test` }), 400, 'bad_recipient');
  await expectCode('255-octet recipient', post({ recipientEmail: `a@${'b'.repeat(245)}.dev.test` }), 400, 'bad_recipient');
  await expectCode('65-octet sender local part', post({ senderEmail: `${'a'.repeat(65)}@dev.test` }), 400, 'bad_sender');
  await expectCode('255-octet sender', post({ senderEmail: `a@${'b'.repeat(245)}.dev.test` }), 400, 'bad_sender');
  await expectCode('16-B K2', post({ k2: b64(rnd(16)) }), 400, 'bad_keys');
  await expectCode('no ack commitment', post({ ackCommit: undefined }), 400, 'bad_keys');
  await expectCode('create (maxReads: 5 ignored)', post({ maxReads: 5, iv: b64(rnd(12)) }), 201);
  const row = await shareRow(keys.shareId);
  expect(row.max_reads === 1 && row.iv === null, `max_reads=${row.max_reads}`);
  expect(Buffer.from(row.ack_commit).equals(v2.ackCommitment(keys)), 'ack commitment not stored as sent');
  await expectCode('duplicate id', post({}), 409, 'conflict_id');
});

await test('non-ASCII recipient: X-Share-Recipient is percent-encoded and its decoded value decrypts', async () => {
  const raw = ` Łukasz.Élan.${Date.now()}@Dev.TEST `;
  const stored = v2.normalizeRecipient(raw);
  const share = await createShare(raw, 'zażółć gęślą jaźń');
  await expectCode('create', share.res, 201);
  expect((await shareRow(share.shareId)).recipient_email === stored, 'server normalization differs from the client');
  const v = await startVerification(share.shareId);
  // A UTF-8 proof (SMTPUTF8) is out of scope here: the session is marked verified directly.
  await pool.query(`UPDATE verification SET status='verified', verified_at=now() WHERE nonce=$1`, [v.nonce]);
  const opened = await openClaim(await claim(v), share.k1);
  expect(/^[\x21-\x7e]+$/.test(opened.recipientHeader) && opened.recipientHeader !== stored, `header ${opened.recipientHeader}`);
  expect(opened.recipient === stored && opened.text === 'zażółć gęślą jaźń', `decoded ${opened.recipient}`);
});

await test('file share: name, type and bytes survive the round trip (25 MiB, the server-mode maximum)', async () => {
  const big = rnd(25 * 1024 * 1024);
  const share = await createShare(R, { name: 'contrat signé.pdf', mime: 'application/pdf', data: big });
  await expectCode('create', share.res, 201);
  expect(share.blob.length <= config.maxCiphertextBytes, `stored blob ${share.blob.length} B over the server cap`);
  const s = await verifiedSession(share.shareId);
  const opened = await openClaim(await claim(s), share.k1);
  expect(
    opened.meta.type === 'file' && opened.meta.name === 'contrat signé.pdf' && opened.meta.mime === 'application/pdf',
    JSON.stringify(opened.meta),
  );
  expect(opened.content.equals(big), 'file bytes differ');
  await expectCode('ack', ack(s, ackToken(share)), 200);
});

await test('file name never reaches the server in clear', async () => {
  const { shareId } = await createShare(R, { name: 'très-secret-nom.xlsx', mime: 'application/vnd.ms-excel', data: rnd(1024) });
  const row = await shareRow(shareId);
  expect(!Buffer.from(row.ciphertext).includes(Buffer.from('très-secret-nom')), 'file name found in stored ciphertext');
});

await test('content above 25 MiB is refused (413)', async () => {
  const { res } = await createShare(R, { name: 'big.bin', mime: 'application/octet-stream', data: new Uint8Array(26 * 1024 * 1024) });
  await expectCode('create', res, 413, 'too_large');
});

await test('database dump + KEK without K1 cannot decrypt', async () => {
  const { shareId } = await createShare(R, 'dump me');
  const row = await shareRow(shareId);
  const k2 = unwrapK2(row.k2_wrapped, shareId);
  let decrypted = false;
  try {
    v2.decryptStored({ k1: rnd(32), k2, shareId, recipient: R }, row.ciphertext);
    decrypted = true;
  } catch {}
  expect(!decrypted, 'decrypted without K1!');
});

await test('opening the link (scanner) consumes no read', async () => {
  const { shareId } = await createShare(R, 'x');
  for (let i = 0; i < 3; i++) await fetch(`${API}/api/shares/${shareId}/meta`);
  const m = await meta(shareId);
  expect(m.readsLeft === 1 && m.status === 'active' && m.claimsLeft === 3, JSON.stringify(m));
  // Server mode, under 64 KiB: no size, or a shared password's length would show (rounded above that).
  expect(m.mode === 'server' && m.presence === null && m.size === null, JSON.stringify(m));
  expect(metaSize('server', 1) === null && metaSize('server', 65_537) === 131_072 && metaSize('p2p', 1) === 1, 'metaSize');
});

await test('expired share: ciphertext and K2 are purged', async () => {
  const { shareId } = await createShare(R, 'x');
  await pool.query(`UPDATE share SET expires_at = now() - interval '1 second' WHERE id=$1`, [shareId]);
  await purgeOnce();
  const row = await shareRow(shareId);
  expect(row.status === 'expired' && row.ciphertext === null && row.k2_wrapped === null, JSON.stringify(row));
});

section('DKIM proof rules');

await test('forged From without DKIM signature is rejected (rule 1)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: R, unsigned: true });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 1/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test('body modified after signing is rejected (rule 1, bh)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: R, tamper: true });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 1/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test('signed reply from another mailbox is rejected (rule 6)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: 'mallory@dev.test' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 6/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
  // The reason is mailed to the (unverified) sender: the attempted address stays in inbound_log only.
  expect(!(await verificationRow(nonce)).reject_reason.includes('mallory'), 'attempted From in reject_reason');
});

await test('DKIM key lookup failing temporarily: SMTP 451, proof still pending, the retry is no replay', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  const raw = await buildReply({ nonce, from: R, signingDomain: 'tempfail.test' });
  const err = await smtpSend(raw, R, nonce).then(() => null, (e: Error) => e.message);
  expect(err?.startsWith('451') === true, `SMTP answer ${err}`);
  expect((await verificationRow(nonce)).status === 'pending', 'proof not left pending');
  const log = await pool.query(`SELECT 1 FROM inbound_log WHERE nonce=$1`, [nonce]);
  expect(log.rowCount === 0, 'deferred message kept as a log row (its retry would be a replay)');
  await sendReply({ nonce, from: R });
  expect((await waitStatus(nonce, cookie)).status === 'verified', 'a later valid proof should verify');
});

await test('message over the size limit: SMTP 552, nothing processed', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce } = await startVerification(shareId);
  const raw = await buildReply({ nonce, from: R });
  const big = raw + '\r\n' + 'x'.repeat(76).concat('\r\n').repeat(Math.ceil(config.inbound.maxMessageBytes / 78) + 10);
  const err = await smtpSend(big, R, nonce).then(() => null, (e: Error) => e.message);
  expect(err?.startsWith('552') === true, `SMTP answer ${err}`);
  expect((await verificationRow(nonce)).status === 'pending', 'oversized message processed');
});

await test('verification IP and user-agent are cleared 10 minutes after the attempt', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce } = await startVerification(shareId);
  const v = await verificationRow(nonce);
  expect(v.client_ip !== null && v.user_agent === null, `ip ${v.client_ip} ua ${v.user_agent}`);
  await pool.query(`UPDATE verification SET created_at = now() - interval '11 minutes' WHERE nonce=$1`, [nonce]);
  await purgeOnce();
  expect((await verificationRow(nonce)).client_ip === null, 'IP kept past 10 minutes');
});

await test('authentic mail delivered a second time is rejected (rules 7 & 9)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  const raw = await buildReply({ nonce, from: R });
  await smtpSend(raw, R, nonce);
  expect((await waitStatus(nonce, cookie)).status === 'verified', 'first delivery should verify');
  await smtpSend(raw, R, nonce);
  const log = (await pool.query(`SELECT result, reason FROM inbound_log WHERE nonce=$1 ORDER BY id`, [nonce])).rows;
  expect(log.length === 1 && log[0].result === 'accepted', 'replay must not create a second accepted entry');
  // Replaying the same proof for a new nonce of the same share fails too (nonce is in the signed To).
  const second = await startVerification(shareId);
  await smtpSend(raw, R, second.nonce);
  expect((await waitStatus(second.nonce, second.cookie)).status === 'pending', 'old proof must not verify a new nonce');
});

await test('old signed mail with a new To prepended is rejected (To forgery)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  // Any mail the recipient once sent to someone else, signed over from/to/subject by their provider.
  const old = await buildReply({ nonce, from: R, to: 'mallory@dev.test', subject: 'lunch?' });
  await smtpSend(`To: verify+${nonce}@${config.verifyDomain}\r\n${old}`, R, nonce);
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /en double/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test('signed mail that is not the confirmation composed for this request is rejected', async () => {
  const confirmation = (nonce: string) => `I confirm opening the oneSafe share sent by Tom [${nonce.slice(0, 8)}]`;
  const cases: [string, (nonce: string) => Partial<Parameters<typeof buildReply>[0]>, RegExp][] = [
    ['second recipient', (n) => ({ to: `verify+${n}@${config.verifyDomain}, mallory@dev.test` }), /seule adresse/],
    ['other subject', () => ({ subject: 'lunch?' }), /objet/],
    ['tag in another subject', (n) => ({ subject: `Unsubscribe [${n.slice(0, 8)}]` }), /objet/],
    ['auto-reply subject', (n) => ({ subject: `Automatic reply: ${confirmation(n)}` }), /objet/],
    ['Auto-Submitted', () => ({ headers: ['Auto-Submitted: auto-replied'] }), /automatique/],
    ['Precedence', () => ({ headers: ['Precedence: bulk'] }), /automatique/],
    ['In-Reply-To', () => ({ headers: ['In-Reply-To: <bait@evil.test>'] }), /réponse/],
    ['X-Auto-Response-Suppress', () => ({ headers: ['X-Auto-Response-Suppress: All'] }), /automatique/],
    ['signed Date before the request', () => ({ date: new Date(Date.now() - 3600_000) }), /avant la demande/],
  ];
  for (const [label, options, reason] of cases) {
    const { shareId } = await createShare(R, 'x');
    const { nonce, cookie } = await startVerification(shareId);
    await sendReply({ nonce, from: R, ...options(nonce) });
    const st = await waitStatus(nonce, cookie);
    expect(st.status === 'rejected' && reason.test(st.reason ?? ''), `${label}: got ${st.status} ${st.reason}`);
  }
  // The real confirmation opens the share in either language (the simulation's default is the English one).
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: R, subject: `Je confirme ouvrir le partage oneSafe envoyé par Tom [${nonce.slice(0, 8)}]` });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'verified', `real confirmation: got ${st.status} ${st.reason}`);
});

await test('mail for a code this server never issued is refused before DATA and leaves no trace', async () => {
  const unknown = crypto.randomBytes(16).toString('hex');
  let refusal = '';
  await sendReply({ nonce: unknown, from: R }).catch((err: Error) => (refusal = err.message));
  expect(/^550/.test(refusal), `unknown code accepted at RCPT TO (${refusal || 'no refusal'})`);
  // Through a pending code's envelope, with the unknown code in To: dropped without a log row.
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await smtpSend(await buildReply({ nonce: unknown, from: R }), R, nonce);
  const log = (await pool.query(`SELECT 1 FROM inbound_log WHERE nonce = $1`, [unknown])).rows;
  expect(log.length === 0, 'a mail for an unknown code was logged');
  expect((await waitStatus(nonce, cookie)).status === 'pending', 'the pending code changed state');
});

await test('a code already used is refused before the DKIM work (rule 7)', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: R });
  expect((await waitStatus(nonce, cookie)).status === 'verified', 'first proof should verify');
  await sendReply({ nonce, from: R, unsigned: true });
  const log = (await pool.query(`SELECT result, reason FROM inbound_log WHERE nonce = $1 ORDER BY id`, [nonce])).rows;
  expect(log.length === 2 && /^règle 7 : code déjà verified/.test(log[1].reason), JSON.stringify(log));
});

await test('server-mode upload is refused before its body is read when the storage quota is reached', async () => {
  const full = await startAltServer({ UPLOAD_MAX_STORED_BYTES: '1' }, 3102, 2627);
  try {
    const upload = (api: string) =>
      fetch(`${api}/api/shares`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', 'x-share-meta': 'e30' },
        body: bodyOf(rnd(200_000)),
      });
    await expectCode('quota reached', upload(full.api), 507, 'storage_full');
    // Same request on the main instance: admitted, then refused on its content.
    await expectCode('quota not reached', upload(API), 400, 'bad_ciphertext');
    // A Direct share has no body: it is still created on the full instance.
    const keys = v2.newShareKeys();
    const res = await fetch(`${full.api}/api/shares`, {
      method: 'POST',
      headers: { 'x-share-meta': Buffer.from(JSON.stringify(p2pMeta(keys))).toString('base64url') },
    });
    await expectCode('Direct create on a full instance', res, 201);
  } finally {
    await full.stop();
  }
});

await test('verification attempts are counted per client: knowing the shareId does not lock the recipient out', async () => {
  const { shareId } = await createShare(R, 'x');
  // The API trusts X-Forwarded-For from its direct peer (nginx in the stack, this test here).
  const start = (ip: string) =>
    fetch(`${API}/api/shares/${shareId}/verifications`, { method: 'POST', headers: { 'x-forwarded-for': ip } });
  // Fresh addresses per run: the route's own per-client rate limit must not be what answers.
  const [insider, recipient] = [rnd(3), rnd(3)].map((b) => `10.${b[0]}.${b[1]}.${b[2]}`);
  for (let i = 0; i < 10; i++) await expectCode(`attempt ${i + 1}`, start(insider), 201);
  await expectCode('11th attempt of the same client', start(insider), 429, 'too_many_attempts');
  await expectCode('another client on the same share', start(recipient), 201);
});

await test("session A's nonce does not unlock session B", async () => {
  const { shareId } = await createShare(R, 'x');
  const a = await startVerification(shareId);
  const b = await startVerification(shareId);
  await sendReply({ nonce: a.nonce, from: R });
  expect((await waitStatus(a.nonce, a.cookie)).status === 'verified', 'A should verify');
  expect((await claim({ nonce: a.nonce, cookie: b.cookie })).status === 403, "B's cookie must not claim A's nonce");
  expect((await status(b.nonce, b.cookie)).ok && (await waitStatus(b.nonce, b.cookie)).status === 'pending', 'B stays pending');
});

await test('recipient domain without DMARC record is refused at creation', async () => {
  const { res } = await createShare('bob@nodmarc.test', 'x');
  await expectCode('create', res, 422, 'domain_not_eligible');
});

await test('p=none domain (like gmail.com) is eligible and unlocks with a valid reply', async () => {
  const r = `bob.${Date.now()}@weak.test`;
  const { res, shareId } = await createShare(r, 'x');
  expect(res.status === 201, `create → ${res.status}`);
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'verified', `got ${st.status} ${st.reason ?? ''}`);
});

await test('parent-domain signature for a subdomain From is rejected (rule 2, strict)', async () => {
  const r = `alice.${Date.now()}@mail.dev.test`;
  const { res, shareId } = await createShare(r, 'x');
  expect(res.status === 201, `create → ${res.status}`);
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r, signingDomain: 'dev.test' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 2/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test('unknown custom domain is accepted with a sender warning; known provider gets none', async () => {
  const custom = (await (await fetch(`${API}/api/eligibility?email=bob@custom.test`)).json()) as any;
  expect(custom.ok === true && typeof custom.warning === 'string', JSON.stringify(custom));
  const known = (await (await fetch(`${API}/api/eligibility?email=alice@dev.test`)).json()) as any;
  expect(known.ok === true && known.warning === null, JSON.stringify(known));
  const none = (await (await fetch(`${API}/api/eligibility?email=bob@nodmarc.test`)).json()) as any;
  expect(none.ok === false && /DMARC/.test(none.reason), JSON.stringify(none));
});

await test('unsigned proof gets an actionable explanation for the recipient', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: R, unsigned: true });
  await waitStatus(nonce, cookie);
  const raw = (await (await status(nonce, cookie)).json()) as any;
  expect(/ne signe pas ses e-mails avec DKIM/.test(raw.reason) && /^règle 1/.test(raw.detail), JSON.stringify(raw));
});

await test('SSE pushes the verified status as soon as the proof is processed', async () => {
  const { shareId } = await createShare(R, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  const res = await fetch(`${API}/api/verifications/${nonce}/events`, { headers: { cookie } });
  expect(res.headers.get('content-type')?.startsWith('text/event-stream'), 'not an event stream');
  const reader = res.body!.getReader();
  const events: any[] = [];
  const read = (async () => {
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      buf += new TextDecoder().decode(value);
      for (const m of buf.matchAll(/^data: (.*)$/gm)) events.push(JSON.parse(m[1]));
      buf = buf.slice(buf.lastIndexOf('\n') + 1);
    }
  })();
  await sleep(200);
  const t0 = Date.now();
  await sendReply({ nonce, from: R });
  await Promise.race([read, sleep(5000)]);
  expect(events[0]?.status === 'pending', `first event ${JSON.stringify(events[0])}`);
  expect(events.at(-1)?.status === 'verified', `events ${JSON.stringify(events)}`);
  expect(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
});

await test('domains learn from proofs: unsigned → strong warning, valid proof → no warning', async () => {
  const domain = `d${Date.now()}.learn.test`;
  const r = `bob@${domain}`;
  const elig = async () => (await (await fetch(`${API}/api/eligibility?email=${r}`)).json()) as any;
  expect(/Nous ne connaissons pas encore/.test((await elig()).warning ?? ''), 'expected generic warning');
  const a = await createShare(r, 'x');
  const va = await startVerification(a.shareId);
  await sendReply({ nonce: va.nonce, from: r, unsigned: true });
  await waitStatus(va.nonce, va.cookie);
  expect(/n'était pas signé/.test((await elig()).warning ?? ''), 'expected unsigned warning');
  const vb = await startVerification(a.shareId);
  await sendReply({ nonce: vb.nonce, from: r });
  expect((await waitStatus(vb.nonce, vb.cookie)).status === 'verified', 'valid proof should verify');
  expect((await elig()).warning === null, 'expected no warning after a valid proof');
});

await test('Google Workspace without DKIM/DMARC (lunabee.com case): eligible, default gappssmtp signature accepted', async () => {
  const r = `bob.${Date.now()}@gws.test`;
  const elig = (await (await fetch(`${API}/api/eligibility?email=${r}`)).json()) as any;
  expect(elig.ok === true && elig.warning === null, JSON.stringify(elig));
  const { res, shareId } = await createShare(r, 'x');
  expect(res.status === 201, `create → ${res.status}`);
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r, signingDomain: 'gws-test.20251104.gappssmtp.com' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'verified', `got ${st.status} ${st.reason ?? ''}`);
});

await test('default gappssmtp signature refused at proof time when the domain is not on Google MX', async () => {
  // dev.test is collision-free and its d= matches, but its mail is not hosted by Google.
  const r = `bob.${Date.now()}@dev.test`;
  const { shareId } = await createShare(r, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r, signingDomain: 'dev-test.20251104.gappssmtp.com' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 2/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test("another tenant's default signature does not prove a Workspace address", async () => {
  const r = `bob.${Date.now()}@gws.test`;
  const { shareId } = await createShare(r, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r, signingDomain: 'evil-test.20251104.gappssmtp.com' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /règle 2/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
});

await test('collision-prone domains (subdomain, hyphen) never accept the default signature', async () => {
  // mail.dev.test ↔ mail-dev.test would both map to mail-dev-test: refused.
  const r = `alice.${Date.now()}@mail.dev.test`;
  const { shareId } = await createShare(r, 'x');
  const { nonce, cookie } = await startVerification(shareId);
  await sendReply({ nonce, from: r, signingDomain: 'mail-dev-test.20251104.gappssmtp.com' });
  const st = await waitStatus(nonce, cookie);
  expect(st.status === 'rejected' && /Google Workspace par défaut/.test(st.reason ?? ''), `got ${st.status} ${st.reason}`);
  const dashed = (await (await fetch(`${API}/api/eligibility?email=bob@my-gws.test`)).json()) as any;
  expect(dashed.ok === false, `hyphenated Workspace domain without DMARC should be refused: ${JSON.stringify(dashed)}`);
});

section('Direct mode (P2P): REST');

await test('P2P create: always on (no gate, a legacy betaCode is ignored); TTL options; no body; credentials returned once', async () => {
  const post = (over: Record<string, unknown> = {}, keys = v2.newShareKeys(), body?: Uint8Array) =>
    postShare(p2pMeta(keys, { declaredSize: 5 * 2 ** 30, client: 'chromium/desktop', ...over }), body);
  await expectCode('body in P2P mode', post({}, undefined, Buffer.from('ciphertext')), 400, 'unexpected_body');
  await expectCode('legacy betaCode (ignored)', post({ betaCode: 'anything' }), 201);
  for (const ttlHours of [3, 168, 0]) await expectCode(`ttl ${ttlHours}`, post({ ttlHours }), 400, 'bad_ttl');
  for (const declaredSize of [undefined, -1, 1.5, 2 ** 53, '10']) {
    await expectCode(`declaredSize ${declaredSize}`, post({ declaredSize }), 400, 'bad_size');
  }
  for (const ttlHours of [...config.p2p.ttlHours, undefined]) {
    const keys = v2.newShareKeys();
    const t0 = Date.now();
    const body = await expectCode(`ttl ${ttlHours}`, post({ ttlHours }, keys), 201);
    const hours = ttlHours ?? config.p2p.defaultTtlHours;
    expect(Math.abs(Date.parse(body.expiresAt) - (t0 + hours * 3600_000)) < 60_000, `expiresAt ${body.expiresAt} for ${hours} h`);
    expect(body.mode === 'p2p' && /^[A-Za-z0-9_-]{43}$/.test(body.senderSecret) && /^[A-Za-z0-9_-]{43}$/.test(body.cancelToken), JSON.stringify(body));
    expect(body.senderSecret !== body.cancelToken, 'sender secret = cancel token');
    if (ttlHours !== 2) continue;
    const row = await shareRow(keys.shareId);
    expect(row.mode === 'p2p' && row.ciphertext === null && row.iv === null && row.max_reads === 1, 'stored row');
    expect(Number(row.declared_size) === 5 * 2 ** 30 && row.sender_left_at !== null && row.claims === 0, 'stored row');
    expect(Buffer.from(row.sender_secret_hash).equals(v2.sha256(Buffer.from(body.senderSecret, 'base64url'))), 'secret hash');
    expect(Buffer.from(row.cancel_token_hash).equals(v2.sha256(Buffer.from(body.cancelToken, 'base64url'))), 'cancel hash');
    const t = await transferRow(keys.shareId, 0);
    expect(t && t.sender_client === 'chromium/desktop' && Number(t.declared_bytes) === 5 * 2 ** 30, 'attempt-0 telemetry row');
    expect(!JSON.stringify(t).includes(keys.shareId), 'raw shareId stored in telemetry');
  }
  const odd = v2.newShareKeys();
  await expectCode('unknown client class', post({ client: 'netscape/desktop' }, odd), 201);
  expect((await transferRow(odd.shareId, 0)).sender_client === null, 'unknown client class stored');
});

await test('/meta of a P2P share: presence offline → online → offline; size is the declared number', async () => {
  const share = await p2pShare({ declaredSize: 5 * 2 ** 30 + 7 });
  let m = await meta(share.shareId);
  expect(m.mode === 'p2p' && m.presence === 'offline' && m.status === 'active' && m.claimsLeft === 3, JSON.stringify(m));
  expect(m.size === 5 * 2 ** 30 + 7 && typeof m.size === 'number', `size ${JSON.stringify(m.size)}`);
  const { c } = await joinSender(share);
  m = await meta(share.shareId);
  expect(m.presence === 'online', `presence ${m.presence} with a live sender`);
  c.terminate();
  await waitUntil(async () => (await meta(share.shareId)).presence === 'offline', 3000, 'presence still online');
  const row = await shareRow(share.shareId);
  expect(row.status === 'active' && row.sender_left_at !== null, 'a dropped socket must only start the grace');
});

await test("delivered close: exhausted without an ack, idempotent; never with the cancel token", async () => {
  const share = await p2pShare();
  const id = share.shareId;
  await expectCode('unknown share', closeShare(v2.newShareKeys().shareId, { senderSecret: share.senderSecret }), 404, 'not_found');
  await expectCode('delivered + cancel token', closeShare(id, { cancelToken: share.cancelToken, reason: 'delivered' }), 400, 'bad_body');
  await expectCode('both credentials', closeShare(id, { senderSecret: share.senderSecret, cancelToken: share.cancelToken }), 400, 'bad_body');
  await expectCode('unknown reason', closeShare(id, { senderSecret: share.senderSecret, reason: 'nope' }), 400, 'bad_body');
  await expectCode('wrong secret', closeShare(id, { senderSecret: b64url(rnd(32)), reason: 'delivered' }), 403, 'bad_secret');
  const body = await expectCode('delivered', closeShare(id, { senderSecret: share.senderSecret, reason: 'delivered' }), 200);
  expect(body.status === 'exhausted' && body.changed === true, JSON.stringify(body));
  const row = await shareRow(id);
  expect(row.status === 'exhausted' && row.reads === 1 && row.close_reason === 'sender_delivered', `${row.status} ${row.close_reason}`);
  expect(row.k2_wrapped === null && row.sender_secret_hash === null && row.cancel_token_hash === null, 'secrets kept');
  const again = await expectCode('again', closeShare(id, { senderSecret: share.senderSecret, reason: 'delivered' }), 200);
  expect(again.changed === false && again.status === 'exhausted', JSON.stringify(again));
  const t = await transferRow(id, 0);
  expect(t.outcome === 'done' && t.abort_code === 'ack_missing' && t.close_reason === 'sender_delivered', JSON.stringify(t));
});

await test('cancel token (reload marker): refused while the sender is online, closes once it is gone', async () => {
  const share = await p2pShare();
  const id = share.shareId;
  const { c } = await joinSender(share);
  const beacon = 'text/plain;charset=UTF-8';
  await expectCode('wrong cancel token', closeShare(id, { cancelToken: b64url(rnd(32)) }, beacon), 403, 'bad_secret');
  await expectCode('live sender', closeShare(id, { cancelToken: share.cancelToken, reason: 'reload' }, beacon), 409, 'sender_online');
  expect((await shareRow(id)).status === 'active', 'closed while the sender is online');
  c.terminate();
  await waitUntil(async () => (await meta(id)).presence === 'offline', 3000, 'presence still online');
  const body = await expectCode('reload marker', closeShare(id, { cancelToken: share.cancelToken }, beacon), 200);
  expect(body.status === 'closed' && body.changed === true, JSON.stringify(body));
  const row = await shareRow(id);
  expect(row.close_reason === 'sender_reload' && row.k2_wrapped === null && row.cancel_token_hash === null, 'closed row');
  const m = await meta(id);
  expect(m.status === 'closed' && m.presence === 'closed', JSON.stringify(m));
  const again = await expectCode('again', closeShare(id, { cancelToken: share.cancelToken }, beacon), 200);
  expect(again.changed === false, JSON.stringify(again));
});

section('Direct mode (P2P): signaling');

await test('sender socket: Origin, hello timeout, secret, envelope rules, abuse limits, replacement', async () => {
  const share = await p2pShare();
  const url = WS + senderPath(share.shareId);
  const evil = await refusedUpgrade(url, { origin: 'https://evil.example' });
  expect(evil.status === 403, `wrong Origin → HTTP ${evil.status}`);
  const badId = await refusedUpgrade(`${WS}/api/shares/short/signal`, { origin: ORIGIN });
  expect(badId.status === 400, `malformed id → HTTP ${badId.status}`);

  const silent = await SignalClient.connect(url, {}); // Origin is optional for the sender
  await silent.closedWith(4401, 'hello_timeout', 7000);
  await (await senderSocket(share, WS, b64url(rnd(32)))).closedWith(4401, 'bad_secret');
  await (await senderSocket(share, WS, 'not-a-secret')).closedWith(4401, 'bad_secret');
  await (await senderSocket({ shareId: v2.newShareKeys().shareId, senderSecret: share.senderSecret })).closedWith(4410, 'not_found');
  const early = await SignalClient.connect(url, { origin: ORIGIN });
  early.send('offer', { pc: 0, sdp: sdp() });
  await early.closedWith(4400, 'not_allowed');

  // Each violation, on a freshly authenticated socket, closes it.
  const violations: [string, (c: SignalClient) => void, number, string | undefined][] = [
    ['second hello', (c) => c.send('hello', { secret: share.senderSecret }), 4400, 'not_allowed'],
    ['server-only type peer-ready', (c) => c.send('peer-ready', { session: '0'.repeat(16) }), 4400, 'not_allowed'],
    ['server-only type done', (c) => c.send('done', { ackToken: b64url(rnd(32)) }), 4400, 'not_allowed'],
    ['recipient-only type answer', (c) => c.send('answer', { pc: 0, sdp: sdp() }), 4400, 'not_allowed'],
    ['seq gap', (c) => c.send('turn-refresh', {}, { seq: 7 }), 4400, 'bad_seq'],
    ['sig 2', (c) => c.send('turn-refresh', {}, { sig: 2 }), 4426, 'sig_version'],
    ['binary frame', (c) => c.sendRaw(Buffer.from('{}'), true), 4400, 'bad_message'],
    ['not JSON', (c) => c.sendRaw('hello?'), 4400, 'bad_message'],
    ['b null', (c) => c.send('turn-refresh', null), 4400, 'bad_message'],
    ['7100-B envelope', (c) => c.send('report', { outcome: 'done', pad: 'x'.repeat(7050) }), 4400, 'too_large'],
    ['9000-B frame (ws maxPayload)', (c) => c.sendRaw('x'.repeat(9000)), 1009, undefined],
    ['80-message burst', (c) => Array.from({ length: 80 }, () => c.send('turn-refresh')), 4400, 'rate_limited'],
  ];
  for (const [name, act, code, reason] of violations) {
    const { c } = await joinSender(share);
    act(c);
    const got = await c.closed();
    expect(got.code === code && (reason === undefined || got.reason === reason), `${name}: closed ${got.code} ${got.reason}`);
  }

  const first = await joinSender(share);
  const w = first.welcome;
  expect(w.seq === 0 && w.sig === 1 && w.build === config.gitSha, `envelope ${JSON.stringify(w)}`);
  expect(w.b.role === 'sender' && w.b.mode === 'p2p' && w.b.peer === false && /^[0-9a-f]{32}$/.test(w.b.connId), JSON.stringify(w.b));
  expect(Math.abs(Date.parse(w.b.expiresAt) - (Date.now() + 2 * 3600_000)) < 120_000, `expiresAt ${w.b.expiresAt}`);
  // The newest sender socket wins (a reloaded or duplicated tab).
  const second = await joinSender(share);
  await first.c.closedWith(4409, 'replaced');
  const rows = (await pool.query(`SELECT id FROM p2p_conn WHERE share_id=$1 AND role='sender'`, [share.shareId])).rows;
  expect(rows.length === 1 && rows[0].id === second.welcome.b.connId, `sender rows ${JSON.stringify(rows)}`);
});

await test('recipient socket: upgrade needs the session cookie and the exact Origin; unverified sessions refused', async () => {
  const share = await p2pShare();
  const pending = await startVerification(share.shareId);
  const other = await startVerification(share.shareId);
  const url = WS + recipientPath(pending.nonce);
  const refusals: [string, string, Record<string, string>, number][] = [
    ['no cookie', url, { origin: ORIGIN }, 403],
    ['no Origin', url, { cookie: pending.cookie }, 403],
    ['wrong Origin', url, { origin: `${ORIGIN}.evil.example`, cookie: pending.cookie }, 403],
    ['forged session token', url, { origin: ORIGIN, cookie: `osv_${pending.nonce}=${b64url(rnd(32))}` }, 403],
    ["another session's cookie", url, { origin: ORIGIN, cookie: other.cookie }, 403],
    ['malformed nonce', `${WS}/api/verifications/NOT-A-NONCE/signal`, { origin: ORIGIN, cookie: pending.cookie }, 400],
  ];
  for (const [name, u, headers, want] of refusals) {
    const r = await refusedUpgrade(u, headers);
    expect(r.status === want, `${name}: HTTP ${r.status} ${JSON.stringify(r.body)}`);
  }
  await (await recipientSocket(pending)).closedWith(4403, 'not_verified');
  await sendReply({ nonce: other.nonce, from: R, unsigned: true });
  expect((await waitStatus(other.nonce, other.cookie)).status === 'rejected', 'unsigned proof accepted');
  await (await recipientSocket(other)).closedWith(4403, 'not_verified');
  const rows = (await pool.query(`SELECT 1 FROM p2p_conn WHERE share_id=$1`, [share.shareId])).rows;
  expect(rows.length === 0, 'a refused recipient was registered');
});

await test('peer-ready and TURN credentials only after the DKIM-verified recipient joins', async () => {
  const share = await p2pShare();
  const { c: s, welcome } = await joinSender(share);
  expect(welcome.b.peer === false, 'peer present before any recipient');
  s.send('turn-refresh');
  await s.error('not_paired', 'turn-refresh before pairing');
  s.send('offer', { pc: 0, sdp: sdp() });
  await s.error('peer_absent', 'offer before pairing');

  const v = await startVerification(share.shareId);
  expect((await s.next('verification')).b.status === 'pending', 'no live pending attempt');
  await (await recipientSocket(v)).closedWith(4403, 'not_verified');
  await sendReply({ nonce: v.nonce, from: share.recipient });
  expect((await waitStatus(v.nonce, v.cookie)).status === 'verified', 'not verified');
  expect((await s.next('verification')).b.status === 'verified', 'no live verified event');
  await s.none('peer-ready', 300);
  expect(!s.received.some((e) => e.t === 'turn-creds'), 'TURN credentials before pairing');

  const { c: r, welcome: rw } = await joinRecipient(v);
  const vrow = await verificationRow(v.nonce);
  expect(rw.b.role === 'recipient' && rw.b.peer === true, JSON.stringify(rw.b));
  // Direct mode: the session lasts 30 min after the proof (U10), stored in deadline_at.
  const proofPlus30 = (vrow.verified_at as Date).getTime() + config.p2pSessionMinutes * 60_000;
  expect(Math.abs(Date.parse(rw.b.deadline) - proofPlus30) < 2000, `deadline ${rw.b.deadline}`);
  expect(Math.abs(Date.parse(rw.b.deadline) - (vrow.deadline_at as Date).getTime()) < 1000, `deadline_at ${vrow.deadline_at}`);
  const session = v2.sha256(Buffer.from(v.nonce)).toString('hex').slice(0, 16);
  for (const c of [s, r]) {
    const ready = await c.next('peer-ready');
    const creds = await c.next('turn-creds');
    expect(ready.b.session === session, `session ${ready.b.session}`);
    expect(c.indexOf(ready) < c.indexOf(creds), `turn-creds before peer-ready: [${c.types()}]`);
  }
  s.send('offer', { pc: 0, sdp: sdp() });
  expect((await r.next('offer')).b.sdp === sdp(), 'offer not relayed once paired');
  // The peer leaving ends the pairing: no relay, no credentials.
  r.terminate();
  expect((await s.next('peer-offline')).b.role === 'recipient', 'no peer-offline');
  s.send('turn-refresh');
  await s.error('not_paired', 'turn-refresh after the peer left');
  s.send('offer', { pc: 1, sdp: sdp() });
  await s.error('peer_absent', 'offer after the peer left');
});

await test('TURN credentials: REST username + HMAC-SHA1, TTL, cached per socket, refresh rate-limited', async () => {
  const { share, s, r, creds } = await pairedShare();
  const turnOn = config.turn.urls.length > 0;
  const users: string[] = [];
  for (const tc of creds) {
    const ice = tc.b.iceServers as { urls: string[]; username?: string; credential?: string }[];
    if (config.turn.stunUrls.length > 0) {
      expect(JSON.stringify(ice[0].urls) === JSON.stringify(config.turn.stunUrls) && !ice[0].username, JSON.stringify(ice));
    }
    const turn = ice.find((x) => x.username !== undefined);
    if (!turnOn) {
      expect(tc.b.relay === false && !turn, `TURN handed out with empty TURN_URLS: ${JSON.stringify(tc.b)}`);
      continue;
    }
    const rooms = (await pool.query(`SELECT count(DISTINCT share_id)::int AS n FROM p2p_conn WHERE share_id <> $1 AND relay_issued_at IS NOT NULL`, [share.shareId])).rows[0].n;
    expect(tc.b.relay === true && turn, `relay withheld (${rooms} other relay rooms): ${JSON.stringify(tc.b)}`);
    expect(JSON.stringify(turn.urls) === JSON.stringify(config.turn.urls), `urls ${JSON.stringify(turn.urls)}`);
    expect(/^\d+:[0-9a-f]{32}$/.test(turn.username!), `username ${turn.username}`);
    const expiry = Number(turn.username!.split(':')[0]);
    expect(Math.abs(expiry - (Date.now() / 1000 + config.turn.ttlSeconds)) < 10, `expiry ${expiry}`);
    const hmac = crypto.createHmac('sha1', config.turn.secret).update(turn.username!).digest('base64');
    expect(turn.credential === hmac, 'credential ≠ base64(HMAC-SHA1(TURN_SECRET, username))');
    expect(Math.abs((tc.b.ttl as number) - config.turn.ttlSeconds) <= 5, `ttl ${tc.b.ttl}`);
    users.push(turn.username!);
  }
  if (turnOn) {
    expect(users[0] !== users[1], 'sender and recipient share a TURN username');
    s.send('turn-refresh');
    const again = await s.next('turn-creds');
    const user = (again.b.iceServers as { username?: string }[]).find((x) => x.username)?.username;
    expect(user === users[0], `refresh minted a new username (${user})`);
    const row = await shareRow(share.shareId);
    expect(row.turn_mints_sender === 1 && row.turn_mints_recipient === 1, `mints ${row.turn_mints_sender}/${row.turn_mints_recipient}`);
  } else {
    s.send('turn-refresh');
    await s.next('turn-creds');
  }
  s.send('turn-refresh');
  await s.error('rate_limited', 'second refresh within 30 s');
  await s.none('turn-creds', 300);
  r.send('turn-refresh');
  expect((await r.next('turn-creds')).b.relay === turnOn, 'recipient refresh');
});

const turnTest = (name: string, fn: () => Promise<void>) =>
  config.turn.urls.length === 0 ? skip(name, 'TURN_URLS empty (STUN only)') : test(name, fn);

await turnTest('TURN credentials: cached per share and role, so reconnects mint nothing; a stale one is replaced', async () => {
  const { share, session, r, creds } = await pairedShare();
  const userOf = (e: Envelope) => (e.b.iceServers as { username?: string }[]).find((x) => x.username)?.username;
  const first = userOf(creds[1]);
  expect(creds[1].b.relay === true && first, `no relay credentials: ${JSON.stringify(creds[1].b)}`);
  // A phone switching networks, a deploy: the recipient's socket is replaced again and again.
  let prev = r;
  for (let i = 1; i <= 4; i++) {
    const next = await joinRecipient(session);
    await prev.closedWith(4409, 'replaced');
    await next.c.next('peer-ready');
    const tc = await next.c.next('turn-creds');
    expect(tc.b.relay === true, `reconnect ${i}: relay withheld ${JSON.stringify(tc.b)}`);
    expect(userOf(tc) === first, `reconnect ${i}: a new username (${userOf(tc)})`);
    prev = next.c;
  }
  let row = await shareRow(share.shareId);
  expect(row.turn_mints_recipient === 1 && row.turn_user_recipient === first, `mints ${row.turn_mints_recipient}, user ${row.turn_user_recipient}`);
  // Less than TURN_REFRESH_MARGIN_S left: the next socket of the role gets a new username (one more mint).
  const stale = `${Math.floor(Date.now() / 1000) + 60}:${'0'.repeat(32)}`;
  await pool.query(`UPDATE share SET turn_user_recipient = $2 WHERE id = $1`, [share.shareId, stale]);
  const last = await joinRecipient(session);
  await prev.closedWith(4409, 'replaced');
  await last.c.next('peer-ready');
  const fresh = userOf(await last.c.next('turn-creds'));
  expect(fresh && fresh !== stale && fresh !== first, `stale username reused (${fresh})`);
  row = await shareRow(share.shareId);
  expect(row.turn_mints_recipient === 2 && row.turn_user_recipient === fresh, `mints ${row.turn_mints_recipient}`);
});

// The relay-room cap only makes sense with TURN configured and a small cap (each room costs a DKIM proof here).
const RELAY_CAP_UNTESTABLE =
  config.turn.urls.length === 0
    ? 'TURN_URLS empty (STUN only)'
    : config.p2p.maxRelayRooms < 1 || config.p2p.maxRelayRooms > 6
      ? `P2P_MAX_RELAY_ROOMS=${config.p2p.maxRelayRooms} (test needs 1-6)`
      : null;
const relayCapTest = (name: string, fn: () => Promise<void>) =>
  RELAY_CAP_UNTESTABLE ? skip(name, RELAY_CAP_UNTESTABLE) : test(name, fn);

await relayCapTest('relay-room cap: only live, paired rooms on relay credentials count; none, a lone side or old credentials free it', async () => {
  type Room = Awaited<ReturnType<typeof pairedShare>>;
  const pathOf = async (c: SignalClient, room: Room) =>
    (await pool.query(`SELECT path FROM p2p_conn WHERE share_id=$1 AND role=$2`, [room.share.shareId, c === room.s ? 'sender' : 'recipient'])).rows[0]?.path ?? null;
  const reportPath = async (room: Room, type: string, want: string | null) => {
    room.s.send('path', { type });
    await waitUntil(async () => (await pathOf(room.s, room)) === want, 4000, `path ${type} not stored`);
  };
  /** A new pairing elsewhere: does it get relay credentials? Its own (provisional) room is dropped afterwards. */
  const probe = async () => {
    const p = await pairedShare();
    const relay = p.creds.map((c) => c.b.relay);
    expect(relay[0] === relay[1], `sides disagree on relay: ${JSON.stringify(relay)}`);
    p.s.terminate();
    p.r.terminate();
    await waitUntil(
      async () => (await pool.query(`SELECT 1 FROM p2p_conn WHERE share_id=$1`, [p.share.shareId])).rowCount === 0,
      3000,
      'probe rows not released',
    );
    return relay[0] as boolean;
  };
  const addRoom = async () => {
    const room = await pairedShare();
    expect(room.creds.every((c) => c.b.relay === true), 'relay withheld below the cap');
    await reportPath(room, 'relay', 'relay');
    // Past the 2-min provisional window: only the reported path keeps the room counted.
    await pool.query(`UPDATE p2p_conn SET relay_issued_at = now() - interval '3 minutes' WHERE share_id=$1`, [room.share.shareId]);
    return room;
  };
  // Sockets of earlier tests were terminated: wait until the server released their rows.
  await waitUntil(async () => (await pool.query(`SELECT 1 FROM p2p_conn`)).rowCount === 0, 5000, 'rows of earlier tests left');
  const rooms: Room[] = [];
  for (let i = 0; i < config.p2p.maxRelayRooms; i++) rooms.push(await addRoom());
  const at = (i: number) => i % rooms.length;
  expect(!(await probe()), 'cap reached but relay credentials handed out');

  // A pair whose connection was given up (both sockets still open, e.g. awaiting a fallback) frees its room.
  const a = rooms[at(0)];
  await reportPath(a, 'none', null);
  expect(await probe(), '`none` kept the room counted');
  // A change inside the 2-s interval is written when it ends, never dropped.
  a.s.send('path', { type: 'direct' });
  a.s.send('path', { type: 'relay' });
  await waitUntil(async () => (await pathOf(a.s, a)) === 'relay', 4000, 'deferred relay report dropped');
  expect(!(await probe()), 'room not counted again after `relay`');

  // A sender alone (its recipient left) never holds a room, whatever it reported.
  const b = rooms[at(1)];
  b.r.terminate();
  await b.s.next('peer-offline');
  expect(await probe(), 'a room without its recipient still counted');
  b.s.terminate();
  rooms[at(1)] = await addRoom();
  expect(!(await probe()), 'refilled cap not enforced');

  // Credentials past TURN_TTL can no longer allocate: the room stops counting.
  await pool.query(`UPDATE p2p_conn SET relay_issued_at = now() - make_interval(secs => $2) WHERE share_id=$1`, [
    rooms[at(2)].share.shareId,
    config.turn.ttlSeconds + 60,
  ]);
  expect(await probe(), 'a room on expired relay credentials still counted');

  // A new pairing forgets the path; the client re-reports it on the turn-creds that follows.
  const room = rooms[at(3)];
  const back = await joinRecipient(room.session);
  await room.r.closedWith(4409, 'replaced');
  await room.s.next('peer-ready');
  await room.s.next('turn-creds');
  await waitUntil(async () => (await pathOf(room.s, room)) === null, 3000, 'path kept across a new pairing');
  back.c.close();
});

await test('recipient join: one session at a time, same session replaces, deadline and claims cap refuse', async () => {
  const share = await p2pShare();
  const a = await verifiedSession(share.shareId);
  const b = await verifiedSession(share.shareId);
  const c = await verifiedSession(share.shareId);
  const ra = await joinRecipient(a);
  expect(ra.welcome.b.peer === false, 'peer present without a sender');
  ra.c.send('turn-refresh');
  await ra.c.error('not_paired', 'recipient alone');
  await (await recipientSocket(b)).closedWith(4409, 'busy');
  const ra2 = await joinRecipient(a); // the same session reconnecting
  await ra.c.closedWith(4409, 'replaced');
  ra2.c.close();
  await waitUntil(
    async () => (await pool.query(`SELECT 1 FROM p2p_conn WHERE share_id=$1`, [share.shareId])).rowCount === 0,
    3000,
    'recipient row not released',
  );
  // Verified window (deadline_at) elapsed before the join (the scheduled purge may expire it first: 4403).
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [c.nonce]);
  const late = await (await recipientSocket(c)).closed();
  expect((late.code === 4408 && late.reason === 'deadline') || (late.code === 4403 && late.reason === 'not_verified'), `late join ${late.code} ${late.reason}`);
  expect((await verificationRow(c.nonce)).status === 'expired', 'late session not expired');
  // No pairing, IP exchange or TURN for a session that can no longer claim.
  await pool.query(`UPDATE share SET claims = 3 WHERE id=$1`, [share.shareId]);
  await (await recipientSocket(b)).closedWith(4410, 'claims_exhausted');
  expect((await verificationRow(b.nonce)).status === 'consumed', 'session not consumed at the claims cap');
});

await test('verified-unclaimed deadline: the joined socket closes with 4408 at deadline_at', async () => {
  const share = await p2pShare();
  const v = await verifiedSession(share.shareId);
  await pool.query(`UPDATE verification SET deadline_at = now() + interval '2 seconds' WHERE nonce=$1`, [v.nonce]);
  const { c, welcome } = await joinRecipient(v);
  expect(Date.parse(welcome.b.deadline) - Date.now() < 5000, `deadline ${welcome.b.deadline}`);
  await c.closedWith(4408, 'deadline', 6000);
  expect((await verificationRow(v.nonce)).status === 'expired', 'verification not expired');
});

await test('relay: bodies rebuilt from the schema, server stamps, role allowlist', async () => {
  const { s, r } = await pairedShare();
  s.send('offer', { pc: 0, sdp: sdp(), evil: 'x', sdpMid: '0' });
  const offer = await r.next('offer');
  expect(Object.keys(offer.b).sort().join() === 'pc,sdp' && offer.b.pc === 0 && offer.b.sdp === sdp(), JSON.stringify(offer.b));
  r.send('answer', { pc: 0, sdp: sdp(), extra: 1 });
  const answer = await s.next('answer');
  expect(Object.keys(answer.b).sort().join() === 'pc,sdp', JSON.stringify(answer.b));
  s.send('renegotiate', { pc: 1, tier: 2, why: 'x' });
  expect(JSON.stringify((await r.next('renegotiate')).b) === '{"pc":1,"tier":2}', 'renegotiate not rebuilt');
  s.send('candidate', { ...candidateMsg(''), foo: 1 });
  const eoc = await r.next('candidate');
  expect(Object.keys(eoc.b).sort().join() === 'candidate,pc,sdpMLineIndex,sdpMid,usernameFragment' && eoc.b.candidate === '', JSON.stringify(eoc.b));
  const malformed: [string, string, object][] = [
    ['renegotiate tier 3', 'renegotiate', { pc: 1, tier: 3 }],
    ['negative pc', 'offer', { pc: -1, sdp: sdp() }],
    ['sdp not a string', 'offer', { pc: 0, sdp: 42 }],
    ['sdpMLineIndex 1', 'candidate', { ...candidateMsg(''), sdpMLineIndex: 1 }],
    ['sdpMid of 17 chars', 'candidate', { ...candidateMsg(''), sdpMid: 'x'.repeat(17) }],
  ];
  for (const [name, t, b] of malformed) {
    s.send(t, b);
    await s.error('bad_message', name);
  }
  await flush(s, r);
  expect(r.received.filter((e) => e.t === 'offer' || e.t === 'candidate').length === 2, `relayed: [${r.types()}]`);
  // Every server envelope is stamped per connection: seq 0, 1, 2…, sig, build.
  for (const c of [s, r]) {
    expect(c.received.every((e, i) => e.seq === i && e.sig === 1 && e.build === config.gitSha), `stamps [${c.received.map((e) => e.seq)}]`);
  }
  r.send('bye', { reason: 'stop' });
  await r.closedWith(4400, 'not_allowed');
  expect((await s.next('peer-offline')).b.role === 'recipient', 'no peer-offline');
});

await test('relay: SDP sanitization (one data-channel m-line, fingerprint rules of the vectors, size, candidates)', async () => {
  const { s, r } = await pairedShare();
  const bad: [string, string][] = [
    ['extra m= line', sdp({ tail: ['m=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'a=mid:1'] })],
    ['audio m= line', sdp({ tail: ['m=audio 9 UDP/TLS/RTP/SAVPF 111'] })],
    ['video instead of data', sdp().replace('m=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'm=video 9 UDP/TLS/RTP/SAVPF 96')],
    ['not v=0', sdp().replace('v=0', 'v=1')],
    ['non-ASCII', sdp({ session: ['s=é'] })],
    ['6001 chars', paddedSdp(6001, 20)],
    ['private srflx inside', sdp({ media: [`a=${cand(1, '127.0.0.1', 'srflx', ' raddr 0.0.0.0 rport 0')}`] })],
    ['hostname srflx inside', sdp({ media: [`a=${cand(2, 'evil.example.com', 'srflx')}`] })],
  ];
  const good: [string, string][] = [];
  for (const f of vec().fingerprintSdps()) (f.ok ? good : bad).push([`vector ${f.name}`, f.sdp]);
  for (const [name, x] of bad) {
    s.send('offer', { pc: 0, sdp: x });
    await s.error('bad_sdp', name);
  }
  for (const [, x] of good) s.send('offer', { pc: 0, sdp: x });
  const withRaddr = sdp({ media: [`a=${cand(3, '1.2.3.4', 'srflx', ' raddr 192.168.1.20 rport 54321 generation 0')}`] });
  s.send('offer', { pc: 0, sdp: withRaddr });
  await flush(s, r);
  const relayed = r.received.filter((e) => e.t === 'offer').map((e) => e.b.sdp as string);
  expect(relayed.length === good.length + 1, `${relayed.length} offers relayed, ${good.length + 1} expected`);
  good.forEach(([name, x], i) => expect(relayed[i] === x, `${name} altered`));
  expect(relayed.at(-1) === withRaddr.replace('raddr 192.168.1.20 rport 54321', 'raddr 0.0.0.0 rport 0'), 'raddr kept in SDP');
});

await test('relay: candidate sanitization (prflx, hostnames, special-purpose addresses refused; raddr stripped)', async () => {
  const { s, r } = await pairedShare();
  const refused: [string, string][] = [
    ['prflx', cand(1, '1.2.3.4', 'prflx', ' raddr 0.0.0.0 rport 0')],
    ['FQDN srflx', cand(2, 'evil.example.com', 'srflx', ' raddr 0.0.0.0 rport 0')],
    ['NAT64 srflx', cand(3, '64:ff9b::a00:1', 'srflx')],
    ['multicast srflx', cand(4, 'ff02::1', 'srflx')],
    ['loopback srflx', cand(5, '127.0.0.1', 'srflx')],
    ['link-local relay', cand(6, '169.254.10.20', 'relay')],
    ['CGNAT srflx', cand(7, '100.64.3.4', 'srflx')],
    ['ULA relay', cand(8, 'fd12:3456:789a::1', 'relay')],
    ['IPv6 link-local srflx', cand(9, 'fe80::1', 'srflx')],
    ['IPv4-mapped loopback', cand(10, '::ffff:127.0.0.1', 'srflx')],
    ['documentation range', cand(11, '203.0.113.9', 'srflx')],
    ['Teredo', cand(12, '2001:0:4136:e378:8000:63bf:3fff:fdd2', 'srflx')],
    ['6to4', cand(13, '2002:c000:204::1', 'srflx')],
    ['hostname host', cand(14, 'printer.lan', 'host')],
    ['sctp transport', cand(15, MDNS, 'host').replace(' udp ', ' sctp ')],
    ['garbage', 'candidate:x'],
  ];
  if (!config.devDnsZone) {
    refused.push(['private srflx', cand(16, '192.168.1.10', 'srflx')], ['raw IP host', cand(17, '192.168.1.10', 'host')]);
  }
  const accepted = [
    cand(20, MDNS, 'host', ' generation 0 ufrag Q2vT network-cost 999'),
    cand(21, '1.2.3.4', 'srflx', ' raddr 192.168.1.20 rport 54321 generation 0'),
    cand(22, '2a01:4f8:c17:1::1', 'relay', ' raddr 203.0.113.7 rport 40000'),
    ...(config.devDnsZone ? [cand(23, '192.168.1.10', 'host')] : []), // dev: Playwright disables mDNS
    '',
  ];
  for (const [name, c] of refused) {
    s.send('candidate', candidateMsg(c));
    await s.error('bad_candidate', name);
  }
  for (const c of accepted) s.send('candidate', candidateMsg(c));
  await flush(s, r);
  const got = r.received.filter((e) => e.t === 'candidate').map((e) => e.b.candidate);
  const want = accepted.map((c) => c.replace(/raddr \S+ rport \d+/, 'raddr 0.0.0.0 rport 0'));
  expect(JSON.stringify(got) === JSON.stringify(want), `relayed ${JSON.stringify(got)}`);
  r.send('candidate', candidateMsg(cand(30, MDNS, 'host')));
  expect((await s.next('candidate')).b.candidate === cand(30, MDNS, 'host'), 'recipient → sender candidate');
});

await test('relay: 50 candidates relayed in order across two exchanges; 30 per side per exchange', async () => {
  const { s, r } = await pairedShare();
  const sent: string[] = [];
  for (let round = 0; round < 2; round++) {
    s.send('offer', { pc: 1, sdp: sdp() }); // a new exchange for pc 1: its candidate count restarts
    await sleep(40); // paced: the token bucket refills 20 messages/s
    for (let i = 0; i < 25; i++) {
      const c = cand(100 + 25 * round + i, MDNS, 'host');
      sent.push(c);
      s.send('candidate', candidateMsg(c, 1));
      await sleep(40);
    }
  }
  await flush(s, r);
  const got = r.received.filter((e) => e.t === 'candidate').map((e) => e.b.candidate);
  expect(JSON.stringify(got) === JSON.stringify(sent), `order: got ${got.length}/${sent.length}`);
  expect(r.received.every((e, i) => e.seq === i), 'recipient seq not consecutive');
  expect(!s.received.some((e) => e.t === 'error'), `errors: ${JSON.stringify(s.received.filter((e) => e.t === 'error'))}`);
  s.send('offer', { pc: 2, sdp: sdp() });
  for (let i = 0; i < 30; i++) {
    s.send('candidate', candidateMsg(cand(200 + i, MDNS, 'host'), 2));
    await sleep(40);
  }
  s.send('candidate', candidateMsg(cand(230, MDNS, 'host'), 2));
  await s.error('bad_candidate', '31st candidate of one exchange');
});

await test('NOTIFY cap: the largest accepted SDP (6000 chars, envelope near 7000 B) is relayed intact', async () => {
  const { s, r } = await pairedShare();
  let big = '';
  for (let lines = 500; lines > 0; lines -= 5) {
    big = paddedSdp(6000, lines);
    if (s.envelopeBytes('offer', { pc: 0, sdp: big }) <= 6990) break;
  }
  const bytes = s.envelopeBytes('offer', { pc: 0, sdp: big });
  expect(big.length === 6000 && bytes > 6800 && bytes <= 7000, `sdp ${big.length} chars, envelope ${bytes} B`);
  s.send('offer', { pc: 0, sdp: big });
  const o = await r.next('offer');
  expect(o.b.sdp === big, 'maximal SDP altered or truncated');
  expect(s.closeInfo === null && !s.received.some((e) => e.t === 'error'), `sender: [${s.types()}]`);
});

await test('abort relayed as {code} only (unknown → protocol), first code in telemetry; report validation', async () => {
  const { share, s, r } = await pairedShare();
  s.send('abort', { code: 'integrity', msg: 'record 7: secret detail' });
  expect(JSON.stringify((await r.next('abort')).b) === '{"code":"integrity"}', 'abort body not reduced to {code}');
  r.send('abort', { code: 'made_up' });
  expect(JSON.stringify((await s.next('abort')).b) === '{"code":"protocol"}', 'unknown abort code not rewritten');
  const t0 = await waitUntil(async () => {
    const t = await transferRow(share.shareId, 0);
    return t?.abort_code ? t : null;
  }, 3000, 'abort code not recorded');
  expect(t0.abort_code === 'integrity' && !JSON.stringify(t0).includes('secret'), JSON.stringify(t0));

  s.send('report', { outcome: 'failed', code: 'timeout', path: 'unknown', bytesDone: 1234, durationMs: 5678, client: 'firefox/desktop' });
  r.send('report', { outcome: 'boom' });
  await r.error('bad_message', 'unknown outcome');
  s.send('report', { outcome: 'done', sink: 'memory' });
  await s.error('bad_message', 'sink from the sender');
  r.send('report', { outcome: 'failed', sink: 'memory', client: 'chromium/mobile', bytesDone: 99 });
  const t = await waitUntil(async () => {
    const row = await transferRow(share.shareId, 0);
    return row?.recipient_client ? row : null;
  }, 3000, 'recipient report not recorded');
  // A reported 'unknown' path never overwrites a known one, but fills an empty column.
  expect(t.outcome === 'failed' && t.abort_code === 'timeout' && t.path === 'unknown', JSON.stringify(t));
  expect(t.sender_client === 'firefox/desktop' && t.sender_build === 'e2e' && t.recipient_build === 'e2e', JSON.stringify(t));
  expect(t.sink === 'memory' && Number(t.bytes_done) === 1234 && Number(t.duration_ms) === 5678, JSON.stringify(t));
});

await test('P2P claim: needs the live sender and the joined recipient; K2 only; the sender is told once', async () => {
  const share = await p2pShare();
  const v = await verifiedSession(share.shareId);
  const first = await joinSender(share);
  await expectCode('claim before the recipient joined', claim(v), 409, 'not_joined');
  const { c: r } = await joinRecipient(v);
  await first.c.next('peer-ready');
  await r.next('peer-ready');
  first.c.terminate();
  expect((await r.next('peer-offline')).b.role === 'sender', 'no peer-offline');
  await waitUntil(async () => (await meta(share.shareId)).presence === 'offline', 3000, 'presence still online');
  await expectCode('claim with the sender offline', claim(v), 409, 'sender_offline');
  expect((await verificationRow(v.nonce)).status === 'verified' && (await shareRow(share.shareId)).claims === 0, 'refused claim changed state');

  const { c: s } = await joinSender(share);
  await s.next('peer-ready');
  await r.next('peer-ready');
  const res = await claim(v);
  const body = Buffer.from(await res.arrayBuffer());
  expect(res.status === 200 && body.length === 0, `claim → ${res.status}, ${body.length} B body`);
  expect(res.headers.get('x-share-mode') === 'p2p' && res.headers.get('x-share-k2') === b64(share.k2), 'claim headers');
  expect(res.headers.get('x-share-id') === share.shareId && decodeURIComponent(res.headers.get('x-share-recipient') ?? '') === R, 'claim headers');
  expect(!res.headers.has('x-share-iv'), 'X-Share-Iv sent');
  await s.next('claimed');
  const row = await shareRow(share.shareId);
  expect(row.claims === 1 && row.status === 'active' && row.k2_wrapped !== null, 'claim consumed the share');
  const ver = await verificationRow(v.nonce);
  expect(ver.status === 'claimed' && ver.claimed_mode === 'p2p', `verification ${ver.status} ${ver.claimed_mode}`);
  expect(Number((await transferRow(share.shareId, 1))?.declared_bytes) === 1_000_000, 'attempt-1 telemetry row');

  // Lost response: same K2, no new claim, no second `claimed`.
  const again = await claim(v);
  expect(again.status === 200 && again.headers.get('x-share-k2') === b64(share.k2), `re-claim → ${again.status}`);
  expect((await shareRow(share.shareId)).claims === 1, 're-claim counted');
  await s.none('claimed', 400);
  // A claimed session re-joins after a WS drop, without a deadline.
  r.terminate();
  const back = await joinRecipient(v);
  expect(back.welcome.b.deadline === undefined, `deadline after the claim: ${back.welcome.b.deadline}`);
});

await test('P2P ack: done{ackToken} / done{}, the reports sent after it are kept; share exhausted, sockets closed', async () => {
  const { share, session, s, r } = await pairedShare();
  expect((await claim(session)).status === 200, 'claim');
  await s.next('claimed');
  await expectCode('wrong ack token', ack(session, b64url(rnd(32))), 403, 'ack_invalid');
  await s.none('done', 300);
  const token = ackToken(share);
  await expectCode('ack', ack(session, token), 200);
  expect((await s.next('done')).b.ackToken === token, 'done without the accepted token');
  expect(JSON.stringify((await r.next('done')).b) === '{}', 'the recipient received a token');
  // Each side reports once it saw the outcome, i.e. after `done`: the socket drains instead of closing at once.
  r.send('turn-refresh'); // anything but a report is ignored while draining
  r.send('report', { outcome: 'done', path: 'direct', bytesDone: 4096, client: 'chromium/desktop', sink: 'picker' });
  s.send('report', { outcome: 'done', path: 'direct', bytesDone: 4096, client: 'firefox/desktop' });
  const t = await waitUntil(async () => {
    const row = await transferRow(share.shareId, 1);
    return row?.recipient_client && row?.sender_client ? row : null;
  }, 3000, 'reports sent after done were lost');
  expect(t.outcome === 'done' && t.sink === 'picker' && t.recipient_client === 'chromium/desktop', JSON.stringify(t));
  expect(t.recipient_build === 'e2e' && t.sender_client === 'firefox/desktop', JSON.stringify(t));
  await r.none('turn-creds', 300);
  await s.closedWith(1000, 'done', 6000);
  await r.closedWith(1000, 'done', 6000);
  const row = await shareRow(share.shareId);
  expect(row.status === 'exhausted' && row.reads === 1 && row.close_reason === 'acked', `${row.status} ${row.close_reason}`);
  expect(row.k2_wrapped === null && row.sender_secret_hash === null, 'secrets kept after the ack');
  expect((await transferRow(share.shareId, 1)).outcome === 'done', 'attempt-1 outcome');
  expect((await transferRow(share.shareId, 0)).close_reason === 'acked', 'attempt-0 close reason');
  await (await senderSocket(share)).closedWith(4410, 'exhausted');
});

await test('bye closes the share for both sides; the sender cannot come back', async () => {
  const { share, session, s, r } = await pairedShare();
  s.send('bye', { reason: 'nope' });
  await s.error('bad_message', 'unknown bye reason');
  s.send('bye', { reason: 'pagehide' });
  for (const c of [s, r]) {
    expect((await c.next('closed')).b.reason === 'sender_bye', 'closed reason');
    await c.closedWith(4410, 'sender_bye');
  }
  const row = await shareRow(share.shareId);
  expect(row.status === 'closed' && row.close_reason === 'sender_bye' && row.k2_wrapped === null, `${row.status} ${row.close_reason}`);
  const m = await meta(share.shareId);
  expect(m.status === 'closed' && m.presence === 'closed', JSON.stringify(m));
  await (await senderSocket(share)).closedWith(4410);
  await (await recipientSocket(session)).closedWith(4410);
  await expectCode('claim after bye', claim(session), 410, 'gone');
  expect((await transferRow(share.shareId, 0)).close_reason === 'sender_bye', 'attempt-0 close reason');
});

await test('offline grace: a dropped sender keeps the share; the purge closes it after 15 min; a late return is refused', async () => {
  const { share, s, r } = await pairedShare();
  s.terminate();
  const off = await r.next('peer-offline');
  expect(JSON.stringify(off.b) === '{"role":"sender"}', `peer-offline ${JSON.stringify(off.b)}`);
  r.send('candidate', candidateMsg(cand(1, MDNS, 'host')));
  await r.error('peer_absent', 'relay without a peer');
  await waitUntil(async () => (await meta(share.shareId)).presence === 'offline', 3000, 'presence still online');
  await purgeOnce();
  expect((await shareRow(share.shareId)).status === 'active', 'closed before the grace elapsed');
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '16 minutes' WHERE id=$1`, [share.shareId]);
  expect((await meta(share.shareId)).presence === 'closed', 'meta not lazily closed');
  await purgeOnce();
  const row = await shareRow(share.shareId);
  expect(row.status === 'closed' && row.close_reason === 'sender_offline' && row.k2_wrapped === null, `${row.status} ${row.close_reason}`);
  expect((await r.next('closed')).b.reason === 'sender_offline', 'recipient not told');
  await r.closedWith(4410, 'sender_offline');

  // Back after the grace (before any purge): refused and the share is closed at once.
  const late = await p2pShare();
  const { c } = await joinSender(late);
  c.terminate();
  await waitUntil(async () => (await meta(late.shareId)).presence === 'offline', 3000, 'presence still online');
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '16 minutes' WHERE id=$1`, [late.shareId]);
  const back = await (await senderSocket(late)).closed();
  // The scheduled purge may close it a moment earlier (then the reason is the status, `closed`).
  expect(back.code === 4410 && ['sender_offline', 'closed'].includes(back.reason), `late return ${back.code} ${back.reason}`);
  expect((await shareRow(late.shareId)).close_reason === 'sender_offline', 'late share not closed');
});

await test('fallback upload: server mode in place; the verified sessions claim without a new proof', async () => {
  const content = rnd(200_000);
  const share = await p2pShare({ declaredSize: content.length });
  const id = share.shareId;
  const a = await verifiedSession(id);
  const b = await verifiedSession(id);
  const { c: s } = await joinSender(share);
  const { c: r } = await joinRecipient(a);
  await s.next('peer-ready');
  await r.next('peer-ready');
  expect((await claim(a)).status === 200, 'P2P claim');
  await s.next('claimed');

  // The transfer failed: the sender page uploads a stored blob instead (mode 0, new run).
  const blob = v2.encryptStored({ ...share }, v2.packFile('rapport.bin', 'application/octet-stream', content));
  const put = (secret: string, body: Uint8Array, ct = 'application/octet-stream', target = id) =>
    fetch(`${API}/api/shares/${target}/ciphertext`, {
      method: 'PUT',
      headers: { 'x-sender-secret': secret, 'content-type': ct },
      body: bodyOf(body),
    });
  const badMagic = Buffer.from(blob);
  badMagic[0] ^= 1;
  await expectCode('wrong secret', put(b64url(rnd(32)), blob), 403, 'bad_secret');
  await expectCode('bad magic', put(share.senderSecret, badMagic), 400, 'bad_ciphertext');
  await expectCode('text/plain', put(share.senderSecret, blob, 'text/plain'), 415, 'bad_content_type');
  const huge = await p2pShare({ declaredSize: 30 * 1024 * 1024 });
  await expectCode('declared > 25 MiB', put(huge.senderSecret, blob, undefined, huge.shareId), 413, 'too_large');
  const ok = await expectCode('upload', put(share.senderSecret, blob), 200);
  expect(ok.ok === true && ok.mode === 'server', JSON.stringify(ok));
  for (const c of [s, r]) {
    expect((await c.next('mode-changed')).b.mode === 'server', 'mode-changed body');
    await c.closedWith(1000, 'mode_changed');
  }
  let row = await shareRow(id);
  expect(row.mode === 'server' && row.status === 'active' && row.ciphertext !== null && row.last_claim_at === null, 'switched row');
  expect(row.sender_secret_hash === null && row.cancel_token_hash === null, 'sender credentials kept');

  // The sender page's late exits never destroy the server copy.
  const beacon = 'text/plain;charset=UTF-8';
  await expectCode('pagehide beacon', closeShare(id, { senderSecret: share.senderSecret, reason: 'pagehide' }, beacon), 409, 'not_p2p');
  await expectCode('reload marker', closeShare(id, { cancelToken: share.cancelToken }, beacon), 409, 'not_p2p');
  await expectCode('second upload', put(share.senderSecret, blob), 409, 'not_p2p');
  await (await senderSocket(share)).closedWith(4410, 'mode_server');
  expect((await shareRow(id)).status === 'active', 'share closed after the switch');

  // The session that claimed in P2P re-claims the server copy: no new proof, no new claim.
  const ra = await openClaim(await claim(a), share.k1);
  expect(ra.res.headers.get('x-share-mode') === 'server' && ra.content.equals(content), 'fallback content (claimed session)');
  expect(ra.meta.type === 'file' && ra.meta.name === 'rapport.bin', JSON.stringify(ra.meta));
  expect((await shareRow(id)).claims === 1, 're-claim after the fallback counted');
  // A verified, unclaimed session claims normally.
  const rb = await openClaim(await claim(b), share.k1);
  expect(rb.content.equals(content) && (await shareRow(id)).claims === 2, 'fallback content (verified session)');
  const m = await meta(id);
  expect(m.mode === 'server' && m.presence === null && m.size === metaSize('server', content.length), JSON.stringify(m));
  await expectCode('ack', ack(a, ackToken(share)), 200);
  row = await shareRow(id);
  expect(row.status === 'exhausted' && row.ciphertext === null, 'ack after the fallback');
  expect((await transferRow(id, 1)).outcome === 'fallback' && (await transferRow(id, 0)).close_reason === 'fallback', 'telemetry');
});

await test('share ids differing only by letter case do not cross-talk', async () => {
  let idA = '';
  while (!/[A-Za-z]/.test(idA)) idA = v2.newShareKeys().shareId;
  const at = idA.search(/[A-Za-z]/);
  const flip = (ch: string) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase());
  const idB = idA.slice(0, at) + flip(idA[at]) + idA.slice(at + 1);
  expect(p2pChannel(idA) !== p2pChannel(idB), 'same NOTIFY channel');
  const A = await p2pShare({}, { ...v2.newShareKeys(), shareId: idA });
  const B = await p2pShare({}, { ...v2.newShareKeys(), shareId: idB });
  const va = await verifiedSession(idA);
  const vb = await verifiedSession(idB);
  const sA = (await joinSender(A)).c;
  const sB = (await joinSender(B)).c;
  const rA = (await joinRecipient(va)).c;
  const rB = (await joinRecipient(vb)).c;
  for (const c of [sA, sB, rA, rB]) await c.next('peer-ready');
  sA.send('offer', { pc: 0, sdp: sdp({ session: ['a=x-share:A'] }) });
  sB.send('offer', { pc: 0, sdp: sdp({ session: ['a=x-share:B'] }) });
  expect(((await rA.next('offer')).b.sdp as string).includes('a=x-share:A'), 'A received the wrong offer');
  expect(((await rB.next('offer')).b.sdp as string).includes('a=x-share:B'), 'B received the wrong offer');
  expect((await claim(va)).status === 200, 'claim A');
  await sA.next('claimed');
  await rA.none('offer', 300);
  await rB.none('offer', 0);
  await sB.none('claimed', 0);
  expect((await shareRow(idB)).claims === 0, 'claim on A counted on B');
});

await test('socket ends racing each other and the reconnects: no deadlock, rows released, grace started, re-paired', async () => {
  const rowsOf = async (shareId: string) =>
    (await pool.query(`SELECT id, role FROM p2p_conn WHERE share_id=$1`, [shareId])).rows as { id: string; role: string }[];
  const leftAt = async (shareId: string) =>
    (await pool.query(`SELECT sender_left_at FROM share WHERE id=$1`, [shareId])).rows[0].sender_left_at as Date | null;
  for (let round = 0; round < 3; round++) {
    // Both sockets drop at once (an nginx reload): the two releases of one share run concurrently.
    // A path on both rows makes each release's path reset touch the other row.
    const a = await pairedShare();
    await pool.query(`UPDATE p2p_conn SET path = 'direct' WHERE share_id=$1`, [a.share.shareId]);
    a.s.terminate();
    a.r.terminate();
    await waitUntil(async () => (await rowsOf(a.share.shareId)).length === 0, 5000, `round ${round}: rows not released`);
    expect((await leftAt(a.share.shareId)) !== null, `round ${round}: the sender's grace did not start`);

    // The old sockets drop while both sides reconnect: releases race the joins on the same share.
    const b = await pairedShare();
    await pool.query(`UPDATE p2p_conn SET path = 'direct' WHERE share_id=$1`, [b.share.shareId]);
    b.s.terminate();
    b.r.terminate();
    const [s2, r2] = await Promise.all([joinSender(b.share), joinRecipient(b.session)]);
    await s2.c.next('peer-ready');
    await r2.c.next('peer-ready');
    const rows = await rowsOf(b.share.shareId);
    expect(rows.length === 2, `round ${round}: rows after the reconnect ${JSON.stringify(rows)}`);
    expect((await leftAt(b.share.shareId)) === null, `round ${round}: sender online but its grace is running`);
    s2.c.close();
    r2.c.close();
  }
});

// ===========================================================================================
// UX addendum, revision 1a-r3 (oneSafe6_common/share-protocol/SPEC.md §18.13, cases 25–36; 32 and 33 go through nginx below).

section('UX addendum (r3): webmail hints, proof stages, proof window, verified deadline, resume');

/** Waits until the server released the recipient row of a share (its socket ended). */
const recipientRowGone = (shareId: string) =>
  waitUntil(
    async () =>
      (await pool.query(`SELECT 1 FROM p2p_conn WHERE share_id=$1 AND role='recipient'`, [shareId])).rowCount === 0,
    3000,
    'recipient row not released',
  );

const eligibility = async (email: string) =>
  (await (await fetch(`${API}/api/eligibility?email=${encodeURIComponent(email)}`)).json()) as any;

// #25
await test('U1 webmail hints: eligibility, create (senderWebmail) and verification creation', async () => {
  const want: [string, string | null][] = [
    ['a@gmail.com', 'gmail'],
    ['a@googlemail.com', 'gmail'],
    ['a@gws.test', 'gmail'], // Google Workspace: MX → Google (dev zone)
    ['a@outlook.fr', 'outlook'],
    ['a@hotmail.com', 'outlook'],
    ['a@live.co.uk', 'outlook'],
    ['a@msn.com', 'outlook'],
    ['a@m365.test', 'microsoft365'], // Microsoft 365: MX → *.mail.protection.outlook.com (dev zone)
    ['a@weak.test', null],
    ['a@dev.test', null],
    ['a@yahoo.fr', null], // known consumer provider without a compose link: no lookup
  ];
  for (const [email, hint] of want) {
    const body = await eligibility(email);
    expect('webmail' in body && body.webmail === hint, `${email}: webmail ${JSON.stringify(body)}`);
  }
  // The field is present whatever the verdict.
  const m365 = await eligibility('a@m365.test');
  expect(m365.ok === false && m365.webmail === 'microsoft365', JSON.stringify(m365));

  const withGmail = await expectCode('create', (await createShare(R, 'x', { senderEmail: 'x@gmail.com' })).res, 201);
  expect(withGmail.senderWebmail === 'gmail', JSON.stringify(withGmail));
  const anonymous = await expectCode('create', (await createShare(R, 'x', { senderEmail: undefined })).res, 201);
  expect('senderWebmail' in anonymous && anonymous.senderWebmail === null, JSON.stringify(anonymous));

  const gwsRecipient = `r.${Date.now()}@gws.test`;
  const gws = await createShare(gwsRecipient, 'x');
  await expectCode('create gws.test', gws.res, 201);
  const vg = await startVerification(gws.shareId);
  expect(vg.res.status === 201 && vg.body.webmail === 'gmail', JSON.stringify(vg.body));
  // Only the provider class leaves the server, never the recipient's address.
  expect(!JSON.stringify(vg.body).includes(gwsRecipient), 'recipient address in the verification response');
  const weak = await createShare(`r.${Date.now()}@weak.test`, 'x');
  await expectCode('create weak.test', weak.res, 201);
  const vw = await startVerification(weak.shareId);
  expect(vw.res.status === 201 && 'webmail' in vw.body && vw.body.webmail === null, JSON.stringify(vw.body));
});

// #26
await test('U4 proof stages: SSE waiting → received → verified / rejected; status stage; replay changes nothing', async () => {
  const { shareId } = await createShare(R, 'x');
  const v = await startVerification(shareId);
  const sse = await openSse(v.nonce, v.cookie);
  await waitUntil(async () => sse.events.length >= 1, 3000, 'no initial payload');
  expect(JSON.stringify(sse.events[0]) === '{"status":"pending","stage":"waiting"}', JSON.stringify(sse.events[0]));
  const raw = await buildReply({ nonce: v.nonce, from: R });
  await smtpSend(raw, R, v.nonce);
  await within(sse.ended, 5000, 'stream not ended after the verdict');
  expect(
    JSON.stringify(sse.events) ===
      '[{"status":"pending","stage":"waiting"},{"status":"pending","stage":"received"},{"status":"verified"}]',
    `events ${JSON.stringify(sse.events)}`,
  );
  const row = await verificationRow(v.nonce);
  expect(row.status === 'verified' && row.received_at !== null, `row ${row.status} received_at ${row.received_at}`);
  // The same Message-ID again: a replay (rule 9), nothing changes.
  await smtpSend(raw, R, v.nonce);
  const again = await verificationRow(v.nonce);
  const val = (x: unknown) => (x instanceof Date ? x.getTime() : x);
  for (const k of ['status', 'received_at', 'verified_at', 'deadline_at']) {
    expect(val(again[k]) === val(row[k]), `${k} changed by a replay: ${row[k]} → ${again[k]}`);
  }
  const log = (await pool.query(`SELECT result FROM inbound_log WHERE nonce=$1`, [v.nonce])).rows;
  expect(log.length === 1 && log[0].result === 'accepted', `inbound_log ${JSON.stringify(log)}`);

  // A wrong From: received, then the refusal.
  const w = await startVerification(shareId);
  const wsse = await openSse(w.nonce, w.cookie);
  await waitUntil(async () => wsse.events.length >= 1, 3000, 'no initial payload');
  await sendReply({ nonce: w.nonce, from: 'mallory@dev.test' });
  await within(wsse.ended, 5000, 'stream not ended after the refusal');
  expect(stagesOf(wsse.events) === 'waiting → received → rejected', `events ${JSON.stringify(wsse.events)}`);
  expect(/règle 6/.test(wsse.events.at(-1).detail ?? ''), JSON.stringify(wsse.events.at(-1)));
  expect((await verificationRow(w.nonce)).received_at !== null, 'received_at not set on a refused proof');

  // Polling: the stage of a pending row.
  const p = await startVerification(shareId);
  expect(JSON.stringify(await (await status(p.nonce, p.cookie)).json()) === '{"status":"pending","stage":"waiting"}', 'waiting');
  await pool.query(`UPDATE verification SET received_at = now() WHERE nonce=$1`, [p.nonce]);
  const got = await (await status(p.nonce, p.cookie)).json();
  expect(JSON.stringify(got) === '{"status":"pending","stage":"received"}', `status ${JSON.stringify(got)}`);

  // Hard stop at the end of the proof window (+1 s), counted from created_at, not from the stream's opening.
  const late = await startVerification(shareId);
  await pool.query(`UPDATE verification SET created_at = now() - interval '1197 seconds' WHERE nonce=$1`, [late.nonce]);
  const lsse = await openSse(late.nonce, late.cookie);
  await within(lsse.ended, 6000, 'stream still open after the proof window');
  const last = lsse.events.at(-1);
  expect(last?.status === 'rejected' && last.detail === `code expiré (${config.verificationTtlMinutes} min)`, JSON.stringify(lsse.events));
});

await test('U4 sender side: one verification{pending}, then one verification{verified} (received adds no line)', async () => {
  const share = await p2pShare();
  const { c: s } = await joinSender(share);
  const v = await startVerification(share.shareId);
  expect((await s.next('verification')).b.status === 'pending', 'no pending event');
  await sendReply({ nonce: v.nonce, from: share.recipient });
  expect((await waitStatus(v.nonce, v.cookie)).status === 'verified', 'not verified');
  expect((await s.next('verification')).b.status === 'verified', 'no verified event');
  await s.none('verification', 500);
  const seen = s.received.filter((e) => e.t === 'verification').map((e) => e.b.status);
  expect(seen.join() === 'pending,verified', `sender events ${seen.join()}`);
});

// #27
await test('U9 proof window: 20 min (creation fields, cookie, inbound rule 7, purge)', async () => {
  const server = await createShare(R, 'x');
  const v = await startVerification(server.shareId);
  expect(v.body.expiresInSeconds === 1200 && v.body.claimWithinSeconds === 1500, JSON.stringify(v.body));
  const cookie = v.res.headers.get('set-cookie') ?? '';
  for (const part of ['Max-Age=3000', 'Path=/', 'HttpOnly', 'SameSite=Strict']) {
    expect(cookie.toLowerCase().split(/;\s*/).includes(part.toLowerCase()), `Set-Cookie without ${part}: ${cookie}`);
  }
  const p2p = await p2pShare();
  const pv = await startVerification(p2p.shareId);
  expect(pv.body.expiresInSeconds === 1200 && pv.body.claimWithinSeconds === 3000, JSON.stringify(pv.body));

  // 19 min after creation: still accepted.
  const ok = await startVerification(server.shareId);
  await pool.query(`UPDATE verification SET created_at = now() - interval '19 minutes' WHERE nonce=$1`, [ok.nonce]);
  await sendReply({ nonce: ok.nonce, from: R });
  expect((await verificationRow(ok.nonce)).status === 'verified', '19-min proof refused');
  // 21 min: refused (the scheduled purge may expire the row a moment earlier: "code déjà expired").
  const old = await startVerification(server.shareId);
  await pool.query(`UPDATE verification SET created_at = now() - interval '21 minutes' WHERE nonce=$1`, [old.nonce]);
  await sendReply({ nonce: old.nonce, from: R });
  const log = (await pool.query(`SELECT result, reason FROM inbound_log WHERE nonce=$1`, [old.nonce])).rows;
  expect(log.length === 1 && log[0].result === 'rejected' && /^règle 7 : code (expiré|déjà expired)/.test(log[0].reason), JSON.stringify(log));
  expect((await verificationRow(old.nonce)).status === 'expired', '21-min row not expired');

  // Purge: a 21-min pending row expires, a 19-min one is kept.
  const a = await startVerification(server.shareId);
  const b = await startVerification(server.shareId);
  await pool.query(`UPDATE verification SET created_at = now() - interval '21 minutes' WHERE nonce=$1`, [a.nonce]);
  await pool.query(`UPDATE verification SET created_at = now() - interval '19 minutes' WHERE nonce=$1`, [b.nonce]);
  await purgeOnce();
  expect((await verificationRow(a.nonce)).status === 'expired', '21-min pending row kept by the purge');
  expect((await verificationRow(b.nonce)).status === 'pending', '19-min pending row expired by the purge');
});

// #28
await test('U10 verified deadline: deadline_at = proof + 30 min (Direct) / + 5 min (server), capped by expiry', async () => {
  const minutes = (row: any) => ((row.deadline_at as Date).getTime() - (row.verified_at as Date).getTime()) / 60_000;
  const p2p = await p2pShare();
  const a = await verifiedSession(p2p.shareId);
  const ra = await verificationRow(a.nonce);
  expect(Math.abs(minutes(ra) - 30) < 2 / 60, `Direct: deadline_at − verified_at = ${minutes(ra)} min`);
  const server = await createShare(R, 'x');
  const sv = await verifiedSession(server.shareId);
  const rs = await verificationRow(sv.nonce);
  expect(Math.abs(minutes(rs) - 5) < 2 / 60, `server: deadline_at − verified_at = ${minutes(rs)} min`);
  const short = await p2pShare();
  await pool.query(`UPDATE share SET expires_at = now() + interval '10 minutes' WHERE id=$1`, [short.shareId]);
  const c = await verifiedSession(short.shareId);
  const rc = await verificationRow(c.nonce);
  const sh = await shareRow(short.shareId);
  expect((rc.deadline_at as Date).getTime() === (sh.expires_at as Date).getTime(), `capped: ${rc.deadline_at} vs ${sh.expires_at}`);

  // created_at no longer drives a proven session: 40 min after creation, still joinable until deadline_at,
  // and the sender being OFFLINE (here for 10 min, inside its grace) refuses nothing.
  await pool.query(`UPDATE verification SET created_at = now() - interval '40 minutes' WHERE nonce=$1`, [a.nonce]);
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '10 minutes' WHERE id=$1`, [p2p.shareId]);
  const { c: r, welcome } = await joinRecipient(a);
  expect(welcome.b.peer === false, 'sender never connected: the recipient waits'); // no refusal
  expect(Math.abs(Date.parse(welcome.b.deadline) - (ra.deadline_at as Date).getTime()) < 1000, `welcome.deadline ${welcome.b.deadline}`);
  r.close();
  await recipientRowGone(p2p.shareId);
  // deadline_at in the past: 4408 and the session expires (the scheduled purge may expire it first: 4403).
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [a.nonce]);
  const late = await (await recipientSocket(a)).closed();
  expect((late.code === 4408 && late.reason === 'deadline') || (late.code === 4403 && late.reason === 'not_verified'), `late join ${late.code} ${late.reason}`);
  expect((await verificationRow(a.nonce)).status === 'expired', 'session not expired');
  // The sender stays OFFLINE past its grace: the share closes, which ends the still-valid session.
  const b = await verifiedSession(p2p.shareId);
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '16 minutes' WHERE id=$1`, [p2p.shareId]);
  await (await recipientSocket(b)).closedWith(4410, 'closed');

  // The purge expires verified rows by deadline_at only.
  await pool.query(`UPDATE verification SET created_at = now() - interval '40 minutes' WHERE nonce=$1`, [sv.nonce]);
  await purgeOnce();
  expect((await verificationRow(sv.nonce)).status === 'verified', 'expired by created_at');
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [sv.nonce]);
  await purgeOnce();
  expect((await verificationRow(sv.nonce)).status === 'expired', 'not expired past deadline_at');
});

// #29
await test('U11 resume: counted re-claims without a new e-mail, new pairing session, 3-claim cap kept', async () => {
  const { share, session, s, r } = await pairedShare();
  const first = sessionOf(session.nonce);
  expect((await claim(session)).status === 200, 'claim 1');
  await s.next('claimed');
  expect((await shareRow(share.shareId)).claims === 1, 'claims ≠ 1');

  // A drop (transfer failed, page reload): the recipient's socket ends, then the same browser resumes.
  r.close();
  await s.next('peer-offline');
  await recipientRowGone(share.shareId);
  const body = await expectCode('resume', resume(session), 200);
  expect(body.status === 'claimed' && body.mode === 'p2p' && body.claimsLeft === 2, JSON.stringify(body));
  let ver = await verificationRow(session.nonce);
  expect(ver.session_gen === 1 && Date.parse(body.deadline) === (ver.deadline_at as Date).getTime(), `gen ${ver.session_gen}, ${body.deadline}`);

  const gen1 = sessionOf(session.nonce, 1);
  expect(gen1 !== first && gen1 === v2.sha256(Buffer.from(`${session.nonce}:1`)).toString('hex').slice(0, 16), 'session id');
  const back = await joinRecipient(session);
  expect(Date.parse(back.welcome.b.deadline) === Date.parse(body.deadline), `welcome.deadline ${back.welcome.b.deadline}`);
  for (const c of [s, back.c]) expect((await c.next('peer-ready')).b.session === gen1, 'peer-ready of the resumed attempt');
  expect((await claim(session)).status === 200, 'claim 2 (resumed)');
  await s.next('claimed');
  expect((await shareRow(share.shareId)).claims === 2, 'resumed claim not counted');
  expect((await transferRow(share.shareId, 2)) !== undefined, 'no attempt-2 telemetry row');
  // Lost response of that claim: row 2a, not counted.
  expect((await claim(session)).status === 200, 're-claim (2a)');
  expect((await shareRow(share.shareId)).claims === 2, 'row 2a counted');
  await s.none('claimed', 300);

  // Another drop, another resume: the third and last claim.
  back.c.close();
  await s.next('peer-offline');
  await recipientRowGone(share.shareId);
  await expectCode('resume 2', resume(session), 200);
  const third = await joinRecipient(session);
  const gen2 = sessionOf(session.nonce, 2);
  for (const c of [s, third.c]) expect((await c.next('peer-ready')).b.session === gen2, 'peer-ready of attempt 3');
  expect((await claim(session)).status === 200, 'claim 3');
  expect((await shareRow(share.shareId)).claims === 3, 'claims ≠ 3');
  await expectCode('resume at the cap', resume(session), 410, 'claims_exhausted');
  ver = await verificationRow(session.nonce);
  expect(ver.status === 'claimed', `status ${ver.status} after a refused resume`);
  await expectCode('ack', ack(session, ackToken(share)), 200);
  expect((await shareRow(share.shareId)).status === 'exhausted', 'not exhausted after the ack');
});

await test('U11 resume: the join of a resumed attempt is refused at the 3-claim cap', async () => {
  const { share, session, s, r } = await pairedShare();
  expect((await claim(session)).status === 200, 'claim');
  await s.next('claimed');
  r.close();
  await s.next('peer-offline');
  await recipientRowGone(share.shareId);
  await expectCode('resume', resume(session), 200);
  await pool.query(`UPDATE share SET claims = 3 WHERE id=$1`, [share.shareId]); // as if other nonces had claimed
  await (await recipientSocket(session)).closedWith(4410, 'claims_exhausted');
  await s.none('peer-ready', 300);
  expect((await verificationRow(session.nonce)).status === 'claimed', 'status changed by the refused join');
});

// #30
await test('U11 resume refusals: reload, cookie, not verified, deadline, gone, too many attempts; server mode', async () => {
  const server = await createShare(R, 'x');
  const pending = await startVerification(server.shareId);
  await expectCode('no X-Share-Client', resume(pending, {}), 409, 'reload');
  await expectCode('no cookie', resume({ nonce: pending.nonce, cookie: '' }), 403);
  await expectCode('pending', resume(pending), 409, 'not_verified');
  // Server mode: nothing to resume; the page runs the server claim.
  const sv = await verifiedSession(server.shareId);
  const body = await expectCode('server mode', resume(sv), 200);
  expect(body.mode === 'server' && body.status === 'verified' && body.claimsLeft === 3, JSON.stringify(body));
  expect((await verificationRow(sv.nonce)).session_gen === 0, 'server-mode resume bumped the generation');

  // Verified past deadline_at (the scheduled purge may expire it first: 409 not_verified).
  const p2p = await p2pShare();
  const late = await verifiedSession(p2p.shareId);
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [late.nonce]);
  const res = await resume(late);
  const lb = (await res.json()) as any;
  expect(
    (res.status === 410 && lb.code === 'verification_expired') || (res.status === 409 && lb.code === 'not_verified'),
    `resume → ${res.status} ${JSON.stringify(lb)}`,
  );
  expect((await verificationRow(late.nonce)).status === 'expired', 'not expired');
  // Too many attempts.
  const many = await verifiedSession(p2p.shareId);
  await pool.query(`UPDATE verification SET session_gen = 10 WHERE nonce=$1`, [many.nonce]);
  await expectCode('session_gen 10', resume(many), 429, 'too_many_attempts');

  // Claimed past deadline_at: no resume, the status stays (ack, fallback); a resumed attempt cannot claim.
  const { share, session, s } = await pairedShare();
  expect((await claim(session)).status === 200, 'claim');
  await s.next('claimed');
  await pool.query(`UPDATE verification SET deadline_at = now() - interval '1 second' WHERE nonce=$1`, [session.nonce]);
  await expectCode('claimed past deadline', resume(session), 410, 'verification_expired');
  expect((await verificationRow(session.nonce)).status === 'claimed', 'claimed row changed');
  await pool.query(`UPDATE verification SET session_gen = claimed_gen + 1 WHERE nonce=$1`, [session.nonce]);
  await expectCode('claim of a resumed attempt past the deadline', claim(session), 410, 'verification_expired');
  expect((await verificationRow(session.nonce)).status === 'claimed', 'claimed row changed by row 1r');

  // Share closed by the sender (bye): gone, the session is consumed.
  const closed = await pairedShare();
  closed.s.send('bye', { reason: 'pagehide' });
  await closed.r.closedWith(4410, 'sender_bye');
  await expectCode('resume after bye', resume(closed.session), 410, 'gone');
  expect((await verificationRow(closed.session.nonce)).status === 'consumed', 'not consumed after bye');
});

// #31
await test('U11 session stability: a recipient reconnect without resume keeps the same peer-ready.session', async () => {
  const { session, s, r } = await pairedShare();
  const before = r.received.find((e) => e.t === 'peer-ready')?.b.session;
  expect(before === sessionOf(session.nonce), `first session ${before}`);
  const again = await joinRecipient(session);
  await r.closedWith(4409, 'replaced');
  expect((await again.c.next('peer-ready')).b.session === before, 'recipient session changed');
  expect((await s.next('peer-ready')).b.session === before, 'sender session changed');
  expect((await verificationRow(session.nonce)).session_gen === 0, 'a reconnect bumped the generation');
});

// #34
await test('U11 resume vs live sockets: busy while fresh, a stale socket is kicked, only the current generation claims', async () => {
  const { share, session, s, r } = await pairedShare();
  expect((await claim(session)).status === 200, 'claim');
  await s.next('claimed');
  await expectCode('resume with a live socket', resume(session), 409, 'busy');
  expect((await verificationRow(session.nonce)).session_gen === 0, 'busy resume bumped the generation');
  // Stale row (the socket stopped answering): the resume deletes it and kicks the socket. A heartbeat landing
  // between the UPDATE and the resume refreshes the row (409 busy): retried.
  let staleId: string | undefined;
  let resumed: Response | null = null;
  for (let i = 0; i < 3 && resumed?.status !== 200; i++) {
    const { rows } = await pool.query(
      `UPDATE p2p_conn SET last_seen_at = now() - interval '100 seconds' WHERE share_id=$1 AND role='recipient' RETURNING id`,
      [share.shareId],
    );
    staleId = rows[0]?.id;
    resumed = await resume(session);
  }
  await expectCode('resume with a stale socket', resumed!, 200);
  expect((await verificationRow(session.nonce)).session_gen === 1, 'generation not bumped');
  await r.closedWith(4409, 'replaced');
  expect(staleId && (await pool.query(`SELECT 1 FROM p2p_conn WHERE id=$1`, [staleId])).rowCount === 0, 'stale row kept');
  await expectCode('claim before the re-join', claim(session), 409, 'not_joined');
  const back = await joinRecipient(session);
  const gen1 = sessionOf(session.nonce, 1);
  expect((await back.c.next('peer-ready')).b.session === gen1, 'recipient peer-ready of the new attempt');
  await waitUntil(async () => s.received.some((e) => e.t === 'peer-ready' && e.b.session === gen1), 3000, 'sender not re-paired');
  expect((await claim(session)).status === 200, 'claim of the resumed attempt');
  expect((await shareRow(share.shareId)).claims === 2, 'resumed claim not counted');
  // A recipient row of an older generation never satisfies the joined check.
  await pool.query(`UPDATE p2p_conn SET session_gen = 0 WHERE share_id=$1 AND role='recipient'`, [share.shareId]);
  await expectCode('claim from an older generation row', claim(session), 409, 'not_joined');
});

// #35
await test('fallback re-claims do not slide the unacked window (last_claim_at set once)', async () => {
  const content = rnd(50_000);
  const share = await p2pShare({ declaredSize: content.length });
  const a = await verifiedSession(share.shareId);
  const b = await verifiedSession(share.shareId);
  const { c: s } = await joinSender(share);
  const ra = await joinRecipient(a);
  await s.next('peer-ready');
  expect((await claim(a)).status === 200, 'claim A');
  await s.next('claimed');
  ra.c.close();
  await recipientRowGone(share.shareId);
  await joinRecipient(b);
  await s.next('peer-ready');
  expect((await claim(b)).status === 200, 'claim B');
  expect((await shareRow(share.shareId)).claims === 2, 'claims ≠ 2');

  const blob = v2.encryptStored({ ...share }, v2.packFile('rapport.bin', 'application/octet-stream', content));
  const put = await fetch(`${API}/api/shares/${share.shareId}/ciphertext`, {
    method: 'PUT',
    headers: { 'x-sender-secret': share.senderSecret, 'content-type': 'application/octet-stream' },
    body: bodyOf(blob),
  });
  await expectCode('fallback upload', put, 200);
  expect((await shareRow(share.shareId)).last_claim_at === null, 'last_claim_at kept by the switch');
  await openClaim(await claim(a), share.k1);
  const set = (await shareRow(share.shareId)).last_claim_at as Date | null;
  expect(set !== null, 'first fallback re-claim did not start the unacked window');
  await pool.query(`UPDATE share SET last_claim_at = last_claim_at - interval '6 minutes' WHERE id=$1`, [share.shareId]);
  const moved = (await shareRow(share.shareId)).last_claim_at as Date;
  await openClaim(await claim(b), share.k1);
  let row = await shareRow(share.shareId);
  expect((row.last_claim_at as Date).getTime() === moved.getTime() && row.claims === 2, `last_claim_at slid: ${moved} → ${row.last_claim_at}`);
  await pool.query(`UPDATE share SET last_claim_at = last_claim_at - interval '5 minutes' WHERE id=$1`, [share.shareId]);
  await purgeOnce();
  row = await shareRow(share.shareId);
  expect(row.status === 'exhausted' && row.close_reason === 'unacked', `${row.status} ${row.close_reason}`);
  expect(row.ciphertext === null && row.k2_wrapped === null, 'ciphertext / K2 survived');
});

// #35b
await test('U11 resume then fallback: the fallback re-claim closes the attempt, a retry is row 2a (not counted)', async () => {
  const content = rnd(40_000);
  const { share, session, s, r } = await pairedShare({ declaredSize: content.length });
  expect((await claim(session)).status === 200, 'claim 1 (p2p)');
  await s.next('claimed');
  r.close();
  await s.next('peer-offline');
  await recipientRowGone(share.shareId);
  await expectCode('resume', resume(session), 200);
  expect((await verificationRow(session.nonce)).session_gen === 1, 'generation not bumped');

  const blob = v2.encryptStored({ ...share }, v2.packFile('rapport.bin', 'application/octet-stream', content));
  const put = await fetch(`${API}/api/shares/${share.shareId}/ciphertext`, {
    method: 'PUT',
    headers: { 'x-sender-secret': share.senderSecret, 'content-type': 'application/octet-stream' },
    body: bodyOf(blob),
  });
  await expectCode('fallback upload', put, 200);
  const first = await openClaim(await claim(session), share.k1);
  expect(first.content.equals(content), 'fallback content (resumed session)');
  let ver = await verificationRow(session.nonce);
  expect(ver.claimed_mode === 'server' && ver.claimed_gen === ver.session_gen, `claimed_gen ${ver.claimed_gen} ≠ ${ver.session_gen}`);
  expect((await shareRow(share.shareId)).claims === 1, 'fallback re-claim counted');
  // Lost response / reload before decryption: the same session claims again (row 2a), not counted.
  const again = await openClaim(await claim(session), share.k1);
  expect(again.content.equals(content), 'retry content');
  expect((await shareRow(share.shareId)).claims === 1, 'retry counted');
  ver = await verificationRow(session.nonce);
  expect(ver.status === 'claimed', `status ${ver.status}`);
  await expectCode('ack', ack(session, ackToken(share)), 200);
  expect((await shareRow(share.shareId)).status === 'exhausted', 'not exhausted after the ack');
});

// #36
await test('sender name: Cc/Cf characters stripped (meta and the proof subject); nothing left → null', async () => {
  const share = await createShare(R, 'x', { senderName: 'A‮evil\r\nBcc: x​' });
  await expectCode('create', share.res, 201);
  const m = await meta(share.shareId);
  expect(m.sender?.name === 'AevilBcc: x', `name ${JSON.stringify(m.sender)}`);
  const v = await startVerification(share.shareId);
  expect(v.res.status === 201 && v.body.subject.includes('AevilBcc: x'), `subject ${JSON.stringify(v.body.subject)}`);
  expect(!/[\p{Cc}\p{Cf}]/u.test(v.body.subject), `control character in ${JSON.stringify(v.body.subject)}`);
  const blank = await createShare(R, 'x', { senderName: '‮​\r\n\t' });
  await expectCode('create', blank.res, 201);
  const mb = await meta(blank.shareId);
  expect(mb.sender?.name === null, `name ${JSON.stringify(mb.sender)}`);
});

// U8: SOURCE_REPOS is parsed at startup (a fresh process per value).
await test('U8 SOURCE_REPOS: unset → the three oneSafe repos, empty → none, anything but ≤ 5 https URLs → startup error', async () => {
  const configUrl = new URL('../config.js', import.meta.url).href;
  const probe = (value: string | undefined) =>
    new Promise<{ code: number; out: string }>((resolve) => {
      const env = { ...process.env };
      if (value === undefined) delete env.SOURCE_REPOS;
      else env.SOURCE_REPOS = value;
      const code = `const { config } = await import(${JSON.stringify(configUrl)}); console.log(JSON.stringify(config.sourceRepos));`;
      execFile(process.execPath, ['--input-type=module', '-e', code], { env, timeout: 10_000 }, (err, stdout) =>
        resolve({ code: err ? ((err as { code?: number }).code ?? 1) : 0, out: stdout.trim() }),
      );
    });
  const defaults = ['https://github.com/LunabeeStudio/oneSafe-share', 'https://github.com/LunabeeStudio/oneSafe6_SDK_Android', 'https://github.com/LunabeeStudio/oneSafe6_iOS'];
  const unset = await probe(undefined);
  expect(unset.code === 0 && unset.out === JSON.stringify(defaults), `unset → ${unset.code} ${unset.out}`);
  const empty = await probe('');
  expect(empty.code === 0 && empty.out === '[]', `empty → ${empty.code} ${empty.out}`);
  const two = await probe('https://example.org/a, https://example.org/b');
  expect(two.code === 0 && two.out === '["https://example.org/a","https://example.org/b"]', `two → ${two.code} ${two.out}`);
  for (const bad of ['http://example.org', 'javascript:alert(1)', 'https://a.example/"x', Array(6).fill('https://e.org').join(',')]) {
    const r = await probe(bad);
    expect(r.code !== 0, `SOURCE_REPOS=${bad} accepted: ${r.out}`);
  }
  const c = (await (await fetch(`${API}/api/config`)).json()) as any;
  expect(JSON.stringify(c.sourceRepos) === JSON.stringify(config.sourceRepos), `sourceRepos ${JSON.stringify(c.sourceRepos)}`);
  if (process.env.SOURCE_REPOS === undefined) expect(JSON.stringify(c.sourceRepos) === JSON.stringify(defaults), 'not the defaults');
});

// ===========================================================================================

section('Native clients (r4, oneSafe6_common/share-protocol/AMENDMENT-native.md)');

const APP_A = { 'x-share-app': 'android/42' };
const APP_I = { 'x-share-app': 'ios/7.1' };

type RawResponse = { status: number; statusMessage: string; headers: http.IncomingHttpHeaders; text: string; json: any };

/** node:http request with exactly the given headers (no default Accept-Language, any Host); redirects not followed. */
function rawRequest(url: string, opts: { method?: string; headers?: Record<string, string> } = {}): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: opts.method ?? 'GET', headers: opts.headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json: any = null;
        try {
          json = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode ?? 0, statusMessage: res.statusMessage ?? '', headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

const postShareTo = (base: string, metaObj: object, headers: Record<string, string> = {}, body?: Uint8Array) =>
  fetch(`${base}/api/shares`, {
    method: 'POST',
    headers: {
      ...(body ? { 'content-type': 'application/octet-stream' } : {}),
      'x-share-meta': Buffer.from(JSON.stringify(metaObj)).toString('base64url'),
      ...headers,
    },
    body: body && bodyOf(body),
  });

/** X-Share-Meta as the apps send it (§14): no senderEmail, no client. */
const appP2pMeta = (keys: v2.Keys, over: Record<string, unknown> = {}) => ({
  mode: 'p2p',
  shareId: keys.shareId,
  recipientEmail: R,
  senderName: 'Tom',
  k2: b64(keys.k2),
  ackCommit: b64(v2.ackCommitment(keys)),
  ttlHours: 2,
  declaredSize: 1_000_000,
  ...over,
});

async function appP2pShare(app = APP_A, over: Record<string, unknown> = {}, base = API): Promise<P2PShare> {
  const keys = v2.newShareKeys();
  const body = await expectCode('app P2P create', postShareTo(base, appP2pMeta(keys, over), app), 201);
  return { ...keys, recipient: R, senderSecret: body.senderSecret, cancelToken: body.cancelToken };
}

/** An app recipient session: the bearer token, sent with X-Share-App on every call. */
type AppSession = { nonce: string; token: string; headers: Record<string, string> };

async function appVerification(shareId: string, app = APP_I, extra: Record<string, string> = {}, base = API) {
  const res = await fetch(`${base}/api/shares/${shareId}/verifications`, { method: 'POST', headers: { ...app, ...extra } });
  const body = (await res.json()) as any;
  const session: AppSession = {
    nonce: body.nonce,
    token: body.sessionToken,
    headers: { ...app, authorization: `Bearer ${body.sessionToken}` },
  };
  return { res, body, session };
}

const appStatus = (s: AppSession, headers: Record<string, string> = {}) =>
  fetch(`${API}/api/verifications/${s.nonce}/status`, { headers: { ...s.headers, ...headers } });

async function appWaitStatus(s: AppSession, headers: Record<string, string> = {}): Promise<any> {
  for (let i = 0; i < 20; i++) {
    const st = (await (await appStatus(s, headers)).json()) as any;
    if (st.status !== 'pending') return st;
    await sleep(250);
  }
  return { status: 'pending' };
}

async function appVerifiedSession(shareId: string, app = APP_I): Promise<AppSession> {
  const v = await appVerification(shareId, app);
  expect(v.res.status === 201 && typeof v.body.sessionToken === 'string', `app verification → ${v.res.status} ${JSON.stringify(v.body)}`);
  await sendReply({ nonce: v.session.nonce, from: R });
  const st = await appWaitStatus(v.session);
  expect(st.status === 'verified', `status=${st.status} ${st.detail ?? ''}`);
  return v.session;
}

const appClaim = (s: AppSession) =>
  fetch(`${API}/api/verifications/${s.nonce}/claim`, { method: 'POST', headers: { ...s.headers, ...V2_CLIENT } });

const appAck = (s: AppSession, token: string) =>
  fetch(`${API}/api/verifications/${s.nonce}/ack`, {
    method: 'POST',
    headers: { ...s.headers, ...V2_CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ ackToken: token }),
  });

/** App sender socket: X-Share-App, no Origin, envelope build "unknown" (as both apps send it). */
async function appSenderSocket(share: { shareId: string; senderSecret: string }, app = APP_A, base = WS) {
  const c = await SignalClient.connect(base + senderPath(share.shareId), { ...app });
  c.send('hello', { secret: share.senderSecret }, { build: 'unknown' });
  return c;
}

/** App recipient socket: X-Share-App + Authorization: Bearer, no Origin, no cookie. */
async function appRecipientSocket(s: AppSession, base = WS) {
  const c = await SignalClient.connect(base + recipientPath(s.nonce), s.headers);
  c.send('hello', {}, { build: 'unknown' });
  return c;
}

/** `node -e` importing config.ts with `env` over this process's environment: exit code and output. */
function probeConfig(env: Record<string, string>, expr = 'true'): Promise<{ code: number; out: string }> {
  const configUrl = new URL('../config.js', import.meta.url).href;
  const code = `const { config } = await import(${JSON.stringify(configUrl)}); console.log(JSON.stringify(${expr}));`;
  return new Promise((resolve) =>
    execFile(process.execPath, ['--input-type=module', '-e', code], { env: { ...process.env, ...env }, timeout: 10_000 }, (err, stdout, stderr) =>
      resolve({ code: err ? ((err as { code?: number }).code ?? 1) : 0, out: `${stdout}${stderr}`.trim() }),
    ),
  );
}

// A second backend instance on the same database, with the settings the dev stack does not use: Android
// minClient 100 (soft 120), leftover P2P_MODE / APP_IOS_MODE=off (ignored), no app links, a verify-domain alias
// and a public-URL alias.
type AltServer = { api: string; ws: string; smtpPort: number; stop: () => Promise<void> };
const ALT_ORIGIN_ALIAS = 'https://share-old.onesafe.test';

async function startAltServer(env: Record<string, string>, port = 3101, smtpPort = 2626): Promise<AltServer> {
  let out = '';
  const child = spawn(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url))], {
    env: { ...process.env, PORT: String(port), INBOUND_SMTP_PORT: String(smtpPort), ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const keep = (d: Buffer) => (out = (out + d.toString()).slice(-4000));
  child.stdout.on('data', keep);
  child.stderr.on('data', keep);
  const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  const api = `http://127.0.0.1:${port}`;
  try {
    await waitUntil(
      async () => {
        if (child.exitCode !== null) throw new Error(`exited (${child.exitCode}): ${out.slice(-1500)}`);
        return fetch(`${api}/api/health`).then((r) => r.status === 200, () => false);
      },
      20_000,
      'second instance not healthy',
      200,
    );
  } catch (err) {
    child.kill('SIGKILL');
    throw err;
  }
  return {
    api,
    ws: api.replace(/^http/, 'ws'),
    smtpPort,
    stop: async () => {
      child.kill('SIGTERM');
      await Promise.race([exited, sleep(5000)]);
      if (child.exitCode === null) child.kill('SIGKILL');
    },
  };
}

let alt: AltServer | null = null;
let altError = '';
try {
  alt = await startAltServer({
    APP_ANDROID_MIN_CLIENT: '100',
    APP_ANDROID_SOFT_CLIENT: '120',
    // Removed gates: leftovers are ignored (test 38).
    P2P_MODE: 'off',
    P2P_BETA_CODE: 'legacy',
    APP_IOS_MODE: 'off',
    APP_IOS_MIN_CLIENT: '',
    APPLINKS_IOS_APP_IDS: '',
    APPLINKS_IOS_APP_CLIP_IDS: '',
    APPLINKS_ANDROID: '',
    VERIFY_DOMAIN_ALIASES: 'old.test',
    PUBLIC_URL_ALIASES: ALT_ORIGIN_ALIAS,
  });
} catch (err) {
  altError = (err as Error).message;
}
const needAlt = (): AltServer => {
  if (!alt) throw new Error(`second backend instance unavailable: ${altError}`);
  return alt;
};

// #37
await test('37 X-Share-App: grammar, build comparison, /api/config additions, bad_app, 426 upgrade_required (REST and WS before 101)', async () => {
  const parsed: [string, string][] = [
    ['android/42', 'android 42'],
    ['ios/1.2.3-b_4', 'ios 1.2.3-b_4'],
    ['tablet/1', 'bad'],
    ['android/', 'bad'],
    ['android', 'bad'],
    ['android/4 2', 'bad'],
    ['Android/1', 'bad'],
    [`ios/${'9'.repeat(33)}`, 'bad'],
  ];
  for (const [h, want] of parsed) {
    const p = parseAppHeader(h);
    const got = p === 'bad' ? 'bad' : p ? `${p.platform} ${p.build}` : 'null';
    expect(got === want, `X-Share-App: ${h} → ${got} (want ${want})`);
  }
  expect(parseAppHeader(undefined) === null, 'absent header');
  const cmp: [string, string, number][] = [
    ['99', '100', -1], ['100', '100', 0], ['100.0', '100', 0], ['100.1', '100', 1], ['1.10', '1.9', 1],
    ['2', '10', -1], ['1.0a', '1.0b', -1], ['7.1', '7.1.0.0', 0], ['12345678901234567890', '9', 1],
  ];
  for (const [a, b, want] of cmp) expect(Math.sign(compareBuild(a, b)) === want, `compareBuild(${a}, ${b}) = ${compareBuild(a, b)}`);

  const c = await expectCode('config (app)', fetch(`${API}/api/config`, { headers: APP_A }), 200);
  const apps = config.apps;
  expect(
    c.platforms === undefined &&
      JSON.stringify(c.minClient) === JSON.stringify({ android: apps.android.minClient, ios: apps.ios.minClient }) &&
      JSON.stringify(c.softClient) === JSON.stringify({ android: apps.android.softClient, ios: apps.ios.softClient }),
    JSON.stringify(c),
  );
  expect(c.linkBase === config.publicUrl && JSON.stringify(c.appP2pTtlHours) === '[1,2,8]', JSON.stringify(c));
  expect(JSON.stringify(c.protocols) === '{"share":[2],"item":[1],"client":[2],"sig":[1],"osp":[1]}', JSON.stringify(c.protocols));
  for (const bad of ['tablet/1', 'android/', 'ios/a b']) {
    await expectCode(`X-Share-App: ${bad}`, fetch(`${API}/api/config`, { headers: { 'x-share-app': bad } }), 400, 'bad_app');
  }
  await expectCode('bad_app on a create', postShareTo(API, {}, { 'x-share-app': 'tablet/1' }), 400, 'bad_app');
  const badWs = await refusedUpgrade(WS + senderPath(v2.newShareKeys().shareId), { 'x-share-app': 'tablet/1' });
  expect(badWs.status === 400 && (badWs.body as any)?.code === 'bad_app', `bad_app upgrade → ${badWs.status} ${JSON.stringify(badWs.body)}`);
  expect((await fetch(`${API}/api/health`, { headers: { 'x-share-app': 'tablet/1' } })).status === 200, '/api/health gated');

  const a = needAlt();
  const ac = await expectCode('alt config', fetch(`${a.api}/api/config`, { headers: { 'x-share-app': 'android/100' } }), 200);
  expect(ac.minClient.android === '100' && ac.softClient.android === '120' && ac.p2p === 'on', JSON.stringify(ac));
  for (const h of ['android/100', 'android/100.1', 'android/250', 'ios/1', undefined]) {
    const r = await fetch(`${a.api}/api/config`, { headers: h ? { 'x-share-app': h } : {} });
    expect(r.status === 200, `${h ?? 'web'} → ${r.status}`);
  }
  const old = { 'x-share-app': 'android/99' };
  const r426 = await rawRequest(`${a.api}/api/config`, { headers: old });
  expect(
    r426.status === 426 && r426.statusMessage === 'Upgrade Required' && r426.json?.code === 'upgrade_required',
    `config → ${r426.status} ${r426.statusMessage} ${r426.text}`,
  );
  expect(r426.headers.upgrade === undefined, `Upgrade header sent: ${r426.headers.upgrade}`);
  await expectCode('426 on a create', postShareTo(a.api, p2pMeta(v2.newShareKeys()), old), 426, 'upgrade_required');
  await expectCode('426 on meta', fetch(`${a.api}/api/shares/${v2.newShareKeys().shareId}/meta`, { headers: old }), 426, 'upgrade_required');
  await expectCode('426 on android/99.9', fetch(`${a.api}/api/config`, { headers: { 'x-share-app': 'android/99.9' } }), 426, 'upgrade_required');
  expect((await fetch(`${a.api}/api/health`, { headers: old })).status === 200, '/api/health answered 426');
  for (const path of [senderPath(v2.newShareKeys().shareId), recipientPath(rnd(16).toString('hex'))]) {
    const r = await refusedUpgrade(a.ws + path, old);
    expect(
      r.status === 426 && r.statusMessage === 'Upgrade Required' && (r.body as any)?.code === 'upgrade_required',
      `${path}: ${r.status} ${r.statusMessage} ${JSON.stringify(r.body)}`,
    );
  }
});

// #38
await test('38 no rollout gate: leftover P2P_MODE=off / APP_IOS_MODE=off are ignored; create, verification, both upgrades, claim', async () => {
  const a = needAlt();
  const ios = { 'x-share-app': 'ios/1' };
  const cfg = await expectCode('config', fetch(`${a.api}/api/config`, { headers: ios }), 200);
  expect(cfg.p2p === 'on' && cfg.platforms === undefined, JSON.stringify(cfg));
  await expectCode('web P2P create', postShareTo(a.api, p2pMeta(v2.newShareKeys())), 201);
  const keys = v2.newShareKeys();
  const created = await expectCode('iOS P2P create', postShareTo(a.api, appP2pMeta(keys), ios), 201);
  const share = { ...keys, senderSecret: created.senderSecret as string };
  const v = await appVerification(share.shareId, ios, {}, a.api);
  expect(v.res.status === 201 && typeof v.body.sessionToken === 'string', `verification → ${v.res.status} ${JSON.stringify(v.body)}`);
  await sendReply({ nonce: v.session.nonce, from: R });
  expect((await appWaitStatus(v.session)).status === 'verified', 'not verified');
  const s = await appSenderSocket(share, ios, a.ws);
  expect((await s.next('welcome')).b.role === 'sender', 'iOS sender upgrade');
  const r = await appRecipientSocket(v.session, a.ws);
  expect((await r.next('welcome')).b.role === 'recipient', 'iOS recipient upgrade');
  for (const c of [s, r]) await c.next('peer-ready');
  const res = await fetch(`${a.api}/api/verifications/${v.session.nonce}/claim`, { method: 'POST', headers: { ...v.session.headers, ...V2_CLIENT } });
  expect(res.status === 200 && res.headers.get('x-share-mode') === 'p2p', `claim → ${res.status} ${await res.text()}`);
  // Resume answers on the merits (not a 503): the verification is claimed on this generation.
  const resume = await fetch(`${a.api}/api/verifications/${v.session.nonce}/resume`, { method: 'POST', headers: { ...v.session.headers, ...V2_CLIENT } });
  expect(resume.status !== 503, `resume → ${resume.status}`);
});

// #39
await test('39 bearer session (server mode): sessionToken without Set-Cookie; status, events, claim, ack with Authorization', async () => {
  const share = await createShare(R, 'secret text');
  await expectCode('create', share.res, 201);
  const v = await appVerification(share.shareId, APP_I);
  expect(v.res.status === 201 && /^[A-Za-z0-9_-]{43}$/.test(v.body.sessionToken), `${v.res.status} ${JSON.stringify(v.body)}`);
  expect(v.res.headers.get('set-cookie') === null, `Set-Cookie on an app request: ${v.res.headers.get('set-cookie')}`);
  const row = await verificationRow(v.session.nonce);
  expect(Buffer.from(row.session_token_hash).equals(v2.sha256(Buffer.from(v.body.sessionToken))), 'hash ≠ sha256(sessionToken)');
  const web = await startVerification(share.shareId);
  expect(web.body.sessionToken === undefined && web.cookie.startsWith(`${cookieName(web.nonce)}=`), `web: ${web.cookie}`);

  const statusOf = (nonce: string, headers: Record<string, string>) => fetch(`${API}/api/verifications/${nonce}/status`, { headers });
  const forged = `Bearer ${b64url(rnd(32))}`;
  await expectCode('no credential', statusOf(v.session.nonce, APP_I), 403, 'session_invalid');
  await expectCode('wrong bearer', statusOf(v.session.nonce, { ...APP_I, authorization: forged }), 403, 'session_invalid');
  await expectCode('not Bearer', statusOf(v.session.nonce, { authorization: `Basic ${v.session.token}` }), 403, 'session_invalid');
  await expectCode('two spaces', statusOf(v.session.nonce, { authorization: `Bearer  ${v.session.token}` }), 403, 'session_invalid');
  await expectCode("another session's bearer", statusOf(web.nonce, v.session.headers), 403, 'session_invalid');
  // Authorization present = the only credential: a valid cookie does not rescue a wrong bearer.
  await expectCode('wrong bearer + valid cookie', statusOf(web.nonce, { cookie: web.cookie, authorization: forged }), 403, 'session_invalid');
  await expectCode('bad nonce', statusOf('NOT-A-NONCE', v.session.headers), 404, 'verification_not_found');

  await sendReply({ nonce: v.session.nonce, from: R });
  expect((await appWaitStatus(v.session)).status === 'verified', 'bearer status not verified');
  const lower = await statusOf(v.session.nonce, { authorization: `bEaReR ${v.session.token}` });
  expect(lower.status === 200, `scheme is case-insensitive: ${lower.status}`);
  const sse = await fetch(`${API}/api/verifications/${v.session.nonce}/events`, { headers: v.session.headers });
  const events = await within(sse.text(), 5000, 'event stream not closed');
  expect(sse.status === 200 && /"status":"verified"/.test(events), `events → ${sse.status} ${events}`);

  const c = await appClaim(v.session);
  expect(c.headers.get('set-cookie') === null, `Set-Cookie on a bearer claim: ${c.headers.get('set-cookie')}`);
  const opened = await openClaim(c, share.k1);
  expect(opened.text === 'secret text', `content ${opened.text}`);
  const again = await appClaim(v.session); // row 2a: same session, lost response
  expect(again.status === 200 && again.headers.get('set-cookie') === null, `re-claim → ${again.status}`);
  await again.arrayBuffer();
  const a = await appAck(v.session, ackToken(share));
  expect(a.status === 200 && a.headers.get('set-cookie') === null, `ack → ${a.status} ${a.headers.get('set-cookie')}`);
  expect((await shareRow(share.shareId)).status === 'exhausted', 'not exhausted after the bearer ack');
});

// #40
await test('40 bearer recipient socket: no Origin with the bearer; without it, Origin + cookie as before; P2P claim', async () => {
  const share = await appP2pShare(APP_A);
  const session = await appVerifiedSession(share.shareId, APP_I);
  const url = WS + recipientPath(session.nonce);
  const none = await refusedUpgrade(url, APP_I);
  expect(none.status === 403 && (none.body as any)?.code === 'forbidden', `no bearer, no Origin → ${none.status} ${JSON.stringify(none.body)}`);
  const forged = await refusedUpgrade(url, { ...APP_I, authorization: `Bearer ${b64url(rnd(32))}` });
  expect(forged.status === 403 && (forged.body as any)?.code === 'session_invalid', `forged bearer → ${forged.status} ${JSON.stringify(forged.body)}`);
  const webShare = await p2pShare();
  const web = await verifiedSession(webShare.shareId);
  const evil = await refusedUpgrade(WS + recipientPath(web.nonce), { origin: 'https://evil.example', cookie: web.cookie });
  expect(evil.status === 403 && (evil.body as any)?.code === 'forbidden', `cookie + wrong Origin → ${evil.status}`);

  const s = await appSenderSocket(share);
  expect((await s.next('welcome')).b.role === 'sender', 'app sender without Origin');
  const r = await appRecipientSocket(session);
  const w = await r.next('welcome');
  expect(w.b.role === 'recipient' && typeof w.b.deadline === 'string', JSON.stringify(w.b));
  for (const c of [s, r]) {
    await c.next('peer-ready');
    await c.next('turn-creds');
  }
  const res = await appClaim(session);
  expect(res.status === 200 && res.headers.get('x-share-mode') === 'p2p', `claim → ${res.status} ${res.headers.get('x-share-mode')}`);
  expect(res.headers.get('set-cookie') === null, 'Set-Cookie on a bearer P2P claim');
  expect(Buffer.from(res.headers.get('x-share-k2') ?? '', 'base64').equals(Buffer.from(share.k2)), 'K2');
  await s.next('claimed');
});

// #41
await test('41 sender status: secret, recipientWaiting / verifiedUntil, claim, cap, fallback, closed share', async () => {
  const share = await appP2pShare(APP_A);
  const get = (secret?: string, id = share.shareId) =>
    fetch(`${API}/api/shares/${id}/status`, { headers: { ...APP_A, ...(secret ? { 'x-sender-secret': secret } : {}) } });
  await expectCode('bad id', get(share.senderSecret, 'short'), 400, 'bad_share_id');
  await expectCode('unknown share', get(share.senderSecret, v2.newShareKeys().shareId), 404, 'not_found');
  await expectCode('no secret', get(), 403, 'bad_secret');
  await expectCode('wrong secret', get(b64url(rnd(32))), 403, 'bad_secret');
  const leftAt = String((await shareRow(share.shareId)).sender_left_at);
  let body = await expectCode('fresh', get(share.senderSecret), 200);
  expect(JSON.stringify(body) === '{"status":"active","mode":"p2p","recipientWaiting":false,"verifiedUntil":null}', JSON.stringify(body));

  const session = await appVerifiedSession(share.shareId, APP_I);
  const deadline = ((await verificationRow(session.nonce)).deadline_at as Date).getTime();
  body = await expectCode('verified', get(share.senderSecret), 200);
  expect(body.recipientWaiting === true && Math.abs(Date.parse(body.verifiedUntil) - deadline) <= 1000, JSON.stringify(body));
  expect(String((await shareRow(share.shareId)).sender_left_at) === leftAt, 'the status call touched the presence');

  const s = await appSenderSocket(share);
  await s.next('welcome');
  const r = await appRecipientSocket(session);
  await r.next('welcome');
  for (const c of [s, r]) await c.next('peer-ready');
  expect((await appClaim(session)).status === 200, 'claim');
  await s.next('claimed');
  body = await expectCode('claimed, socket live', get(share.senderSecret), 200);
  expect(body.recipientWaiting === true && body.verifiedUntil === null, `only the socket qualifies: ${JSON.stringify(body)}`);
  r.close();
  await recipientRowGone(share.shareId);
  body = await expectCode('after the claim', get(share.senderSecret), 200);
  expect(body.recipientWaiting === false && body.verifiedUntil === null, JSON.stringify(body));

  await appVerifiedSession(share.shareId, APP_I);
  expect((await (await get(share.senderSecret)).json() as any).recipientWaiting === true, 'a new proof waits');
  await pool.query(`UPDATE share SET claims = 3 WHERE id=$1`, [share.shareId]);
  body = await expectCode('claims = 3', get(share.senderSecret), 200);
  expect(body.recipientWaiting === false && body.verifiedUntil === null, JSON.stringify(body));
  await pool.query(`UPDATE share SET claims = 1 WHERE id=$1`, [share.shareId]);

  const blob = v2.encryptStored({ ...share }, v2.packText('fallback'));
  const put = await fetch(`${API}/api/shares/${share.shareId}/ciphertext`, {
    method: 'PUT',
    headers: { 'x-sender-secret': share.senderSecret, 'content-type': 'application/octet-stream' },
    body: bodyOf(blob),
  });
  expect(put.status === 200, `fallback PUT → ${put.status} ${await put.text()}`);
  await expectCode('after the fallback', get(share.senderSecret), 409, 'not_p2p');

  const closed = await appP2pShare(APP_A);
  await expectCode('close', closeShare(closed.shareId, { senderSecret: closed.senderSecret, reason: 'stop' }), 200);
  body = await expectCode('closed share, no secret', get(undefined, closed.shareId), 200);
  expect(JSON.stringify(body) === '{"status":"closed","mode":"p2p","recipientWaiting":false,"verifiedUntil":null}', JSON.stringify(body));
});

// #42
await test('42 per-share grace: an app sender gets the short app grace; senderKind; app Direct TTL 1/2/8', async () => {
  const appGrace = config.p2p.appSenderGraceMinutes;
  const app = await appP2pShare(APP_A, { ttlHours: 2 });
  const row = await shareRow(app.shareId);
  expect(row.sender_app === 'android' && row.sender_grace_min === appGrace, `sender_app ${row.sender_app}, grace ${row.sender_grace_min}`);
  expect((await meta(app.shareId)).senderKind === 'app', 'senderKind of an app share');
  const web = await p2pShare();
  const wr = await shareRow(web.shareId);
  expect(wr.sender_app === null && wr.sender_grace_min === null, 'app columns on a web share');
  expect((await meta(web.shareId)).senderKind === 'web', 'senderKind of a web share');
  const server = await createShare(R, 'x', {}, );
  await expectCode('server create', server.res, 201);
  expect((await meta(server.shareId)).senderKind === null, 'senderKind of a server-mode share');

  const sa = await appSenderSocket(app);
  await sa.next('welcome');
  const sw = (await joinSender(web)).c;
  sa.terminate();
  sw.terminate();
  for (const id of [app.shareId, web.shareId]) {
    await waitUntil(async () => (await meta(id)).presence === 'offline', 3000, 'presence still online');
  }
  // Inside the app grace: the share stays active, its recipient can still prove and wait.
  await pool.query(`UPDATE share SET sender_left_at = now() - make_interval(mins => $2) WHERE id = $1`, [app.shareId, appGrace - 1]);
  await purgeOnce();
  const am = await meta(app.shareId);
  expect((await shareRow(app.shareId)).status === 'active' && am.status === 'active' && am.presence === 'offline', JSON.stringify(am));
  const session = await appVerifiedSession(app.shareId, APP_I);
  const r = await appRecipientSocket(session);
  expect((await r.next('welcome')).b.peer === false, 'the recipient waits for the offline app sender');
  r.close();
  await recipientRowGone(app.shareId);
  // Past each grace (an app cannot resume once its process is gone): both shares close.
  await pool.query(`UPDATE share SET sender_left_at = now() - make_interval(mins => $2) WHERE id = $1`, [app.shareId, appGrace + 1]);
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '16 minutes' WHERE id = $1`, [web.shareId]);
  expect((await meta(app.shareId)).status === 'closed', 'lazy status past the app grace');
  await purgeOnce();
  expect((await shareRow(app.shareId)).close_reason === 'sender_offline', 'purge past the app grace');
  const closedWeb = await shareRow(web.shareId);
  expect(closedWeb.status === 'closed' && closedWeb.close_reason === 'sender_offline', `web share ${closedWeb.status}`);

  await expectCode('app ttl 24', postShareTo(API, appP2pMeta(v2.newShareKeys(), { ttlHours: 24 }), APP_A), 400, 'bad_ttl');
  await expectCode('app ttl 3', postShareTo(API, appP2pMeta(v2.newShareKeys(), { ttlHours: 3 }), APP_I), 400, 'bad_ttl');
  for (const ttlHours of [1, 8]) {
    const keys = v2.newShareKeys();
    await expectCode(`app ttl ${ttlHours}`, postShareTo(API, appP2pMeta(keys, { ttlHours }), APP_I), 201);
    const rr = await shareRow(keys.shareId);
    expect(rr.sender_app === 'ios' && rr.sender_grace_min === appGrace, `ttl ${ttlHours}: ${rr.sender_app} ${rr.sender_grace_min}`);
  }
  await expectCode('web ttl 24', postShareTo(API, p2pMeta(v2.newShareKeys(), { ttlHours: 24 })), 201);
});

// #43
await test('43 app telemetry: android|ios clients, sink vault, builds from X-Share-App, app report codes', async () => {
  const share = await appP2pShare(APP_A);
  expect((await transferRow(share.shareId, 0)).sender_client === 'android/mobile', 'attempt-0 sender_client');
  const session = await appVerifiedSession(share.shareId, APP_I);
  const s = await appSenderSocket(share);
  await s.next('welcome');
  const r = await appRecipientSocket(session);
  await r.next('welcome');
  for (const c of [s, r]) await c.next('peer-ready');
  expect((await appClaim(session)).status === 200, 'claim');
  await s.next('claimed');
  r.send('report', { outcome: 'done', path: 'direct', bytesDone: 4096, durationMs: 12, resumes: 0, iceRestarts: 0, client: 'ios/mobile', sink: 'vault' }, { build: 'unknown' });
  s.send('report', { outcome: 'done', path: 'direct', bytesDone: 4096, durationMs: 12, resumes: 0, iceRestarts: 0 }, { build: 'unknown' });
  const t = await waitUntil(async () => {
    const row = await transferRow(share.shareId, 1);
    return row?.recipient_client && row?.sink && row?.sender_build ? row : null;
  }, 3000, 'reports not stored');
  expect(t.recipient_client === 'ios/mobile' && t.sink === 'vault' && t.sender_client === 'android/mobile', JSON.stringify(t));
  expect(t.sender_build === 'android-42' && t.recipient_build === 'ios-7.1', `builds ${t.sender_build} / ${t.recipient_build}`);
  // App DirectFailure codes are accepted (no bad_message).
  r.send('report', { outcome: 'failed', code: 'fallback_failed' }, { build: 'unknown' });
  s.send('report', { outcome: 'aborted', code: 'upgrade_required' }, { build: 'unknown' });
  await r.none('error', 300);
  await s.none('error', 0);
});

// #44
await test('44 machine codes on every error; French / English from Accept-Language', async () => {
  const langs: [string | undefined, string][] = [
    [undefined, 'fr'], ['', 'fr'], ['en', 'en'], ['en-US,en;q=0.9', 'en'], ['fr-FR', 'fr'], ['de', 'en'],
    ['de-DE,fr;q=0.3', 'fr'], ['en;q=0.5, fr;q=0.8', 'fr'], ['fr;q=0.5, en;q=0.5', 'fr'], ['en;q=0.5, fr;q=0.5', 'en'],
    ['fr;q=0, de', 'en'], ['*', 'fr'], ['de, *;q=0.1', 'fr'], ['EN-gb', 'en'],
  ];
  for (const [h, want] of langs) expect(parseAcceptLanguage(h) === want, `Accept-Language ${JSON.stringify(h)} → ${parseAcceptLanguage(h)}`);

  // r3 paths without a code.
  await expectCode('eligibility', fetch(`${API}/api/eligibility?email=nope`), 400, 'bad_recipient');
  await expectCode('unknown /api route', fetch(`${API}/api/nope`), 404, 'not_found');
  await expectCode('unknown /api route (POST)', fetch(`${API}/api/shares/a/b/c`, { method: 'POST' }), 404, 'not_found');
  const crash = await expectCode('unhandled error', fetch(`${API}/api/shares/%00${'a'.repeat(21)}/meta`), 500, 'server_error');
  expect(crash.error === 'Erreur inattendue du serveur', `500 detail leaked: ${JSON.stringify(crash)}`);
  await expectCode('no session', fetch(`${API}/api/verifications/${rnd(16).toString('hex')}/status`), 403, 'session_invalid');
  await expectCode('nonce format', fetch(`${API}/api/verifications/xyz/status`), 404, 'verification_not_found');
  const badNonce = await refusedUpgrade(`${WS}/api/verifications/NOT-A-NONCE/signal`, { origin: ORIGIN });
  expect((badNonce.body as any)?.code === 'bad_nonce', JSON.stringify(badNonce.body));

  // Language of the requesting client.
  const fr = await rawRequest(`${API}/api/nope`); // no Accept-Language at all (OkHttp)
  expect(fr.json?.error === 'Partage introuvable ou supprimé' && fr.headers['content-language'] === 'fr', `${fr.headers['content-language']} ${fr.text}`);
  expect(/accept-language/i.test(String(fr.headers.vary ?? '')), `Vary ${fr.headers.vary}`);
  const en = await rawRequest(`${API}/api/nope`, { headers: { 'accept-language': 'en-US,en;q=0.9' } });
  expect(en.json?.error === 'Share not found or deleted' && en.headers['content-language'] === 'en', `${en.headers['content-language']} ${en.text}`);
  const de = await rawRequest(`${API}/api/nope`, { headers: { 'accept-language': 'de-DE' } });
  expect(de.json?.error === 'Share not found or deleted', `de → ${de.text}`);
  const elig = await rawRequest(`${API}/api/eligibility?email=bob@nodmarc.test`, { headers: { 'accept-language': 'en' } });
  expect(elig.json?.ok === false && /^The domain nodmarc\.test publishes no DMARC policy/.test(elig.json.reason), elig.text);
  const warn = await rawRequest(`${API}/api/eligibility?email=bob@custom.test`, { headers: { 'accept-language': 'en' } });
  expect(/We do not know custom\.test yet/.test(warn.json?.warning ?? ''), warn.text);
  const refused = await createShare('bob@nodmarc.test', 'x');
  await expectCode('domain_not_eligible (fr)', refused.res, 422, 'domain_not_eligible');
  const keys = v2.newShareKeys();
  const en422 = await fetch(`${API}/api/shares`, {
    method: 'POST',
    headers: {
      'accept-language': 'en',
      'x-share-meta': Buffer.from(JSON.stringify(p2pMeta(keys, { recipientEmail: 'bob@nodmarc.test' }))).toString('base64url'),
    },
  });
  const b = await expectCode('domain_not_eligible (en)', en422, 422, 'domain_not_eligible');
  expect(/^The domain/.test(b.error), b.error);

  // Proof mail and verification texts.
  const share = await createShare(R, 'x', { senderName: 'Tom' });
  const v = await appVerification(share.shareId, APP_I, { 'accept-language': 'en' });
  const nonce8 = v.session.nonce.slice(0, 8);
  expect(v.res.headers.get('content-language') === 'en', `Content-Language ${v.res.headers.get('content-language')}`);
  expect(v.body.subject === `I confirm opening the oneSafe share sent by Tom [${nonce8}]`, v.body.subject);
  expect(/^Only send this message if you just asked for it yourself/.test(v.body.body) && /this mailbox is yours\.\n$/.test(v.body.body), JSON.stringify(v.body.body));
  const vfr = await appVerification(share.shareId, APP_I);
  expect(vfr.body.subject === `Je confirme ouvrir le partage oneSafe envoyé par Tom [${vfr.session.nonce.slice(0, 8)}]`, vfr.body.subject);
  await sendReply({ nonce: v.session.nonce, from: R, unsigned: true });
  const st = await appWaitStatus(v.session, { 'accept-language': 'en' });
  expect(st.status === 'rejected' && /does not sign its e-mails with DKIM/.test(st.reason) && /^règle 1/.test(st.detail), JSON.stringify(st));
  const stFr = (await (await appStatus(v.session, { 'accept-language': 'fr-FR' })).json()) as any;
  expect(/ne signe pas ses e-mails avec DKIM/.test(stFr.reason), JSON.stringify(stFr));
  const expired = await appVerification(share.shareId, APP_I);
  await pool.query(`UPDATE verification SET created_at = now() - interval '21 minutes' WHERE nonce=$1`, [expired.session.nonce]);
  const ste = (await (await appStatus(expired.session, { 'accept-language': 'en' })).json()) as any;
  expect(ste.status === 'rejected' && ste.detail === 'code expired (20 min)' && /has expired or was already used/.test(ste.reason), JSON.stringify(ste));

  // The sender socket's verification.reason, in the language of its upgrade.
  const p = await p2pShare();
  const s = await SignalClient.connect(WS + senderPath(p.shareId), { origin: ORIGIN, 'accept-language': 'en' });
  s.send('hello', { secret: p.senderSecret });
  await s.next('welcome');
  const pv = await startVerification(p.shareId);
  await sendReply({ nonce: pv.nonce, from: R, unsigned: true });
  let ev: Envelope;
  do ev = await s.next('verification', 5000);
  while (ev.b.status !== 'rejected');
  expect(/does not sign its e-mails with DKIM/.test(ev.b.reason), JSON.stringify(ev.b));
});

// #45
await test('45 verification cookie: __Host- on https (osv_ on http), Path=/, no Domain; legacy name read; cleared by the ack', async () => {
  const https = config.publicUrl.startsWith('https://');
  const share = await createShare(R, 'cookie');
  const v = await startVerification(share.shareId);
  const name = cookieName(v.nonce);
  expect(name === `${https ? '__Host-' : ''}osv_${v.nonce}`, name);
  const sc = v.res.headers.get('set-cookie') ?? '';
  const parts = sc.split(/;\s*/).map((p) => p.toLowerCase());
  expect(sc.startsWith(`${name}=`) && parts.includes('path=/') && parts.includes('httponly') && parts.includes('samesite=strict'), sc);
  expect(!parts.some((p) => p.startsWith('domain=')) && parts.includes('secure') === https, sc);
  await sendReply({ nonce: v.nonce, from: R });
  expect((await waitStatus(v.nonce, v.cookie)).status === 'verified', 'not verified');
  // The pre-r4 name is read until the cutover date (the same name on http).
  const token = v.cookie.slice(v.cookie.indexOf('=') + 1);
  const legacy = { nonce: v.nonce, cookie: `${legacyCookieName(v.nonce)}=${token}` };
  const legacyOpen = Date.now() < config.legacyCookieReadUntil.getTime() || !https;
  if (legacyOpen) expect((await status(legacy.nonce, legacy.cookie)).status === 200, 'legacy cookie refused');
  const c = await claim(legacyOpen ? legacy : v);
  const csc = c.headers.get('set-cookie') ?? '';
  expect(c.status === 200 && csc.startsWith(`${name}=${token}`) && /;\s*path=\/(;|$)/i.test(csc), `claim → ${c.status} ${csc}`);
  await c.arrayBuffer();
  const a = await ack(v, ackToken(share));
  const asc = a.headers.get('set-cookie') ?? '';
  expect(a.status === 200 && asc.startsWith(`${name}=;`) && /max-age=0/i.test(asc) && /;\s*path=\/(;|$)/i.test(asc), `ack → ${a.status} ${asc}`);
});

// #46
await test('46 app links: /.well-known files from configuration, application/json, PUBLIC_URL host only, no redirect', async () => {
  const host = new URL(config.publicUrl).host;
  const aasa = config.appLinks.iosAppIds.length || config.appLinks.iosAppClipIds.length
    ? JSON.stringify({
        ...(config.appLinks.iosAppIds.length && {
          applinks: { details: [{ appIDs: config.appLinks.iosAppIds, components: [{ '/': '/s/*', comment: 'oneSafe Share links' }] }] },
        }),
        ...(config.appLinks.iosAppClipIds.length && { appclips: { apps: config.appLinks.iosAppClipIds } }),
      })
    : null;
  const assetLinks = config.appLinks.android.length
    ? JSON.stringify(
        config.appLinks.android.map((x) => ({
          relation: ['delegate_permission/common.handle_all_urls'],
          target: { namespace: 'android_app', package_name: x.package, sha256_cert_fingerprints: x.fingerprints },
        })),
      )
    : null;
  const files: [string, string | null][] = [
    ['/.well-known/apple-app-site-association', aasa],
    ['/.well-known/assetlinks.json', assetLinks],
  ];
  for (const [path, want] of files) {
    for (const base of [API, WEB]) {
      const r = await rawRequest(base + path, { headers: { host } });
      if (want === null) {
        expect(r.status === 404 && r.json?.code === 'not_found', `${base}${path} (unset): ${r.status} ${r.text.slice(0, 120)}`);
        continue;
      }
      expect(
        r.status === 200 && r.headers['content-type'] === 'application/json' && r.text === want && !r.headers.location,
        `${base}${path}: ${r.status} ${r.headers['content-type']} ${r.text.slice(0, 200)}`,
      );
      expect(Buffer.byteLength(r.text) < 128 * 1024, 'over 128 KiB');
      const wrong = await rawRequest(base + path, { headers: { host: 'evil.example' } });
      expect(wrong.status === 404 && wrong.json?.code === 'not_found', `${base}${path}, wrong Host: ${wrong.status} ${wrong.text.slice(0, 120)}`);
    }
    const slash = await rawRequest(`${API}${path}/`, { headers: { host } });
    expect(slash.status === 404 && !slash.headers.location, `${path}/ → ${slash.status} ${slash.headers.location ?? ''}`);
    const off = await rawRequest(needAlt().api + path, { headers: { host } });
    expect(off.status === 404 && off.json?.code === 'not_found', `unset on the second instance: ${off.status} ${off.text.slice(0, 120)}`);
  }
  // Startup validation (§10.3, §4.4): anything malformed is a startup error.
  const good = await probeConfig(
    { APPLINKS_IOS_APP_IDS: 'VH79XGK7M2.studio.lunabee.oneSafe.ios', APPLINKS_ANDROID: `studio.lunabee.onesafe=${FP}|${FP}` },
    'config.appLinks',
  );
  expect(good.code === 0 && JSON.parse(good.out).android[0].fingerprints.length === 2, `valid app links → ${good.code} ${good.out}`);
  // The removed gates: any leftover value starts (no validation), with a warning.
  const legacy = await probeConfig({ P2P_MODE: 'off', P2P_BETA_CODE: 'x', APP_ANDROID_MODE: 'beta', APP_IOS_MODE: 'off' });
  expect(legacy.code === 0 && (legacy.out.match(/is no longer read/g) ?? []).length === 4, `legacy gates → ${legacy.code} ${legacy.out}`);
  const bad: Record<string, string>[] = [
    { APPLINKS_IOS_APP_IDS: 'vh79xgk7m2.studio.lunabee.oneSafe.ios' },
    { APPLINKS_IOS_APP_CLIP_IDS: 'studio.lunabee.oneSafeShare.ios.Clip' },
    { APPLINKS_ANDROID: 'studio.lunabee.onesafe' },
    { APPLINKS_ANDROID: `Studio.Lunabee=${FP}` },
    { APPLINKS_ANDROID: `studio.lunabee.onesafe=${FP.toLowerCase()}` },
    { APPLINKS_ANDROID: 'studio.lunabee.onesafe=${ANDROID_SHA256_RELEASE}' },
    { APP_IOS_MIN_CLIENT: '1 2' },
    { VERIFY_DOMAIN_ALIASES: 'not a domain' },
    { PUBLIC_URL_ALIASES: 'https://old.example/path' },
  ];
  for (const env of bad) {
    const r = await probeConfig(env);
    expect(r.code !== 0, `${JSON.stringify(env)} accepted`);
  }
});

// #47
await test('47 verify-domain alias: verify+<nonce>@<alias> proves; the advertised address stays VERIFY_DOMAIN; URL alias origins', async () => {
  const a = needAlt();
  const share = await createShare(R, 'x');
  const res = await fetch(`${a.api}/api/shares/${share.shareId}/verifications`, { method: 'POST' });
  const body = (await res.json()) as any;
  const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0];
  expect(res.status === 201 && body.address === `verify+${body.nonce}@${config.verifyDomain}`, JSON.stringify(body));
  await sendReply({ nonce: body.nonce, from: R, verifyDomain: 'old.test', port: a.smtpPort });
  const st = await waitStatus(body.nonce, cookie);
  expect(st.status === 'verified', `alias proof → ${st.status} ${st.reason ?? ''}`);
  // An instance without the alias refuses it at RCPT TO.
  const other = await startVerification(share.shareId);
  let refusal = '';
  await sendReply({ nonce: other.nonce, from: R, verifyDomain: 'old.test' }).catch((err: Error) => (refusal = err.message));
  expect(/^550/.test(refusal), `alias accepted without VERIFY_DOMAIN_ALIASES (${refusal || 'no refusal'})`);
  // PUBLIC_URL_ALIASES: an extra exact origin for the WebSocket Origin checks.
  const p = await p2pShare();
  const s = await SignalClient.connect(a.ws + senderPath(p.shareId), { origin: ALT_ORIGIN_ALIAS });
  s.send('hello', { secret: p.senderSecret });
  expect((await s.next('welcome')).b.role === 'sender', 'alias origin refused (sender)');
  const evil = await refusedUpgrade(a.ws + senderPath(p.shareId), { origin: `${ALT_ORIGIN_ALIAS}.evil.example` });
  expect(evil.status === 403 && (evil.body as any)?.code === 'forbidden', `not an alias → ${evil.status}`);
  const rv = await verifiedSession(p.shareId);
  const r = await SignalClient.connect(a.ws + recipientPath(rv.nonce), { origin: ALT_ORIGIN_ALIAS, cookie: rv.cookie });
  r.send('hello', {});
  expect((await r.next('welcome')).b.role === 'recipient', 'alias origin refused (recipient cookie upgrade)');
  const mainRefused = await refusedUpgrade(WS + recipientPath(rv.nonce), { origin: ALT_ORIGIN_ALIAS, cookie: rv.cookie });
  expect(mainRefused.status === 403, 'alias origin accepted by an instance without PUBLIC_URL_ALIASES');
});

await alt?.stop();

section('Through nginx (ws://web, http://web)');


await test('signaling upgrade through nginx returns 101 and authenticates the sender', async () => {
  const share = await p2pShare();
  const url = WEB_WS + senderPath(share.shareId);
  let c: SignalClient;
  try {
    c = await SignalClient.connect(url, { origin: ORIGIN });
  } catch (err) {
    // A rerun within a minute finds this IP's upgrade bucket (20/min) used up by the next case.
    if (!(err instanceof UpgradeRefused) || err.status !== 429) throw err;
    await sleep((Number(err.headers['retry-after']) || 60) * 1000 + 500);
    c = await SignalClient.connect(url, { origin: ORIGIN });
  }
  c.send('hello', { secret: share.senderSecret });
  expect((await c.next('welcome')).b.role === 'sender', 'no welcome through nginx');
  expect((await meta(share.shareId)).presence === 'online', 'presence through nginx');
});

await test('static files are revalidated on every load (Cache-Control: no-cache), stylesheets and SVGs included', async () => {
  for (const path of ['/app.css', '/img/onesafe.svg', '/create.js', '/p2p/session.js', '/']) {
    const res = await fetch(WEB + path);
    await res.arrayBuffer();
    expect(res.status === 200, `${path}: HTTP ${res.status}`);
    expect(res.headers.get('cache-control') === 'no-cache', `${path}: Cache-Control ${res.headers.get('cache-control')}`);
    expect(res.headers.get('content-security-policy')?.includes("default-src 'none'"), `${path}: CSP lost`);
  }
});

// #32 (U8): the build-time manifest matches what nginx serves, and the running build.
await test('U8 /hashes.json: every served *.js and *.html, digests and aggregate match, build = /api/health.sha', async () => {
  const res = await fetch(`${WEB}/hashes.json`);
  expect(res.status === 200, `hashes.json: HTTP ${res.status}`);
  const m = (await res.json()) as any;
  expect(m.v === 1 && m.algorithm === 'sha256' && Array.isArray(m.files) && /^[0-9a-f]{64}$/.test(m.aggregate), JSON.stringify(m).slice(0, 300));
  const pathRe = /^(?!\.{1,2}(\/|$))(?!.*\/\.{1,2}(\/|$))[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*\.(js|html)$/;
  const paths = (m.files as { path: string; sha256: string }[]).map((f) => f.path);
  for (const f of m.files) expect(pathRe.test(f.path) && /^[0-9a-f]{64}$/.test(f.sha256), `entry ${JSON.stringify(f)}`);
  const sorted = [...paths].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  expect(JSON.stringify(paths) === JSON.stringify(sorted), `paths not sorted bytewise: ${paths.join(' ')}`);
  const required = [
    'crypto.js', 'sw.js', 'index.html', 's.html', 'securite.html',
    ...['api', 'attention', 'constants', 'errors', 'osp', 'pipe-webrtc', 'session', 'signal', 'sinks'].map((n) => `p2p/${n}.js`),
  ];
  for (const p of required) expect(paths.includes(p), `${p} missing from the manifest`);
  expect(!paths.includes('50x.html'), "the base image's 50x.html is still in the web root");
  let listing = '';
  for (const f of m.files as { path: string; sha256: string }[]) {
    const r = await fetch(`${WEB}/${f.path}`);
    expect(r.status === 200, `${f.path}: HTTP ${r.status}`);
    const digest = v2.sha256(Buffer.from(await r.arrayBuffer())).toString('hex');
    expect(digest === f.sha256, `${f.path}: served ${digest}, manifest ${f.sha256}`);
    listing += `${f.sha256}  ${f.path}\n`;
  }
  expect(v2.sha256(Buffer.from(listing, 'utf8')).toString('hex') === m.aggregate, 'aggregate ≠ digest of the listing');
  const sha = ((await (await health()).json()) as any).sha;
  expect(m.build === sha, `manifest build ${m.build} ≠ /api/health.sha ${sha} (web and backend built from different GIT_SHA)`);
});

// #33 (U7)
await test('U7 /securite: the "Pourquoi c\'est sûr" page is served with the CSP, revalidated, and loads its module', async () => {
  const res = await fetch(`${WEB}/securite`);
  const body = await res.text();
  expect(res.status === 200 && res.headers.get('content-type')?.startsWith('text/html'), `HTTP ${res.status} ${res.headers.get('content-type')}`);
  expect(res.headers.get('content-security-policy')?.includes("default-src 'none'"), 'CSP missing');
  expect(res.headers.get('cache-control') === 'no-cache', `Cache-Control ${res.headers.get('cache-control')}`);
  expect(body.includes('/securite.js'), 'the page does not load /securite.js');
  // Honest about K2: the server unwraps it at every claim, so the page must not suggest it cannot read it.
  expect(!body.includes('K2, chiffrée') && !body.includes('elle-même chiffrée'), 'the page claims the server only sees K2 encrypted');
  expect(body.includes('Le serveur peut donc la lire'), 'the page does not say the server can read K2');
});

await test('per-client socket cap: at most 8 sockets before hello per client; silent ones free their slot', async () => {
  const url = WEB_WS + senderPath(v2.newShareKeys().shareId);
  const attempt = async (): Promise<boolean> => {
    const silent: SignalClient[] = [];
    try {
      for (let i = 0; i < MAX_CLIENT_PREAUTH_SOCKETS; i++) silent.push(await SignalClient.connect(url, { origin: ORIGIN }));
      const over = await SignalClient.connect(url, { origin: ORIGIN });
      await over.closedWith(1013, 'overloaded');
      // Closed at the hello timeout: the slots are free again.
      for (const c of silent) await c.closedWith(4401, 'hello_timeout', 8000);
      const after = await SignalClient.connect(url, { origin: ORIGIN });
      after.send('hello', { secret: b64url(rnd(32)) });
      await after.closedWith(4410, 'not_found'); // the lock-free pre-check: unknown share
      return true;
    } catch (err) {
      // A rerun within a minute finds this IP's upgrade bucket (20/min) partly used: wait and redo once.
      if (!(err instanceof UpgradeRefused) || err.status !== 429) throw err;
      for (const c of silent) c.terminate();
      await sleep((Number(err.headers['retry-after']) || 60) * 1000 + 500);
      return false;
    }
  };
  if (!(await attempt())) expect(await attempt(), 'still rate limited');
});

await test('per-client key: IPv4 as is, IPv4-mapped unwrapped, IPv6 by its /64', async () => {
  const cases: [string, string][] = [
    ['203.0.113.7', '203.0.113.7'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['2001:db8:1:2:aaaa::1', '2001:db8:1:2::/64'],
    ['2001:DB8:1:2:ffff:ffff:ffff:ffff', '2001:db8:1:2::/64'],
    ['2001:db8:0001:0002::', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['2001:db8:1:2::192.0.2.1', '2001:db8:1:2::/64'],
  ];
  for (const [ip, want] of cases) expect(clientKey(ip) === want, `${ip} → ${clientKey(ip)} (want ${want})`);
});

await test('a spoofed X-Forwarded-For on the WS upgrade does not bypass the per-IP limit (20/min)', async () => {
  const path = senderPath(v2.newShareKeys().shareId); // unknown share: refused after the upgrade, enough here
  let limitedAt = 0;
  for (let i = 1; i <= 25 && !limitedAt; i++) {
    try {
      const c = await SignalClient.connect(WEB_WS + path, { 'x-forwarded-for': `198.51.100.${i}` });
      c.terminate();
    } catch (err) {
      if (!(err instanceof UpgradeRefused) || err.status !== 429) throw err;
      limitedAt = i;
    }
  }
  expect(limitedAt > 0 && limitedAt <= 21, limitedAt ? `limited only at upgrade ${limitedAt}` : 'never limited after 25 upgrades');
});

await test('REST rate limit applies per real IP (HTTP 429); a spoofed X-Forwarded-For does not bypass it', async () => {
  // One route of each plugin: shares (eligibility, 60/min) and verifications (claim, 30/min).
  const routes: [string, string, number][] = [
    ['GET', '/api/eligibility?email=alice@dev.test', 70],
    ['POST', `/api/verifications/${rnd(16).toString('hex')}/claim`, 40],
  ];
  for (const [method, path, attempts] of routes) {
    let limited: Response | null = null;
    for (let i = 0; i < attempts && !limited; i++) {
      const res = await fetch(`${WEB}${path}`, { method, headers: { 'x-forwarded-for': `203.0.113.${i}`, ...V2_CLIENT } });
      const body = await res.text();
      if (res.status === 429 || /Trop de requêtes/.test(body)) {
        limited = res;
        // r4 (AMENDMENT-native §8.1): the refusal carries code `rate_limited` and keeps `statusCode`.
        const b = JSON.parse(body);
        expect(b.code === 'rate_limited' && b.statusCode === 429 && /^Trop de requêtes, réessayez dans \d+ s$/.test(b.error), body);
        const en = await fetch(`${WEB}${path}`, { method, headers: { 'accept-language': 'en-GB', ...V2_CLIENT } });
        const eb = (await en.json()) as any;
        expect(en.status === 429 && eb.code === 'rate_limited' && /^Too many requests, try again in \d+ s$/.test(eb.error), JSON.stringify(eb));
        expect(en.headers.get('content-language') === 'en', `Content-Language ${en.headers.get('content-language')}`);
      }
    }
    expect(limited, `${method} ${path.split('?')[0]}: never limited after ${attempts} requests with spoofed XFF`);
    expect(limited.status === 429, `${method} ${path.split('?')[0]}: limited with HTTP ${limited.status} instead of 429`);

  }
});

section('LISTEN connection and reconciliation');

await test('/api/health fails while the LISTEN connection is down, then recovers', async () => {
  expect((await killListener()) >= 1, `no "${LISTENER_APP_NAME}" connection found`);
  const down = await waitUntil(async () => {
    const r = await health();
    return r.status === 503 ? ((await r.json()) as any) : null;
  }, 3000, 'health never reported 503', 10);
  expect(down.ok === false && down.listener === false && typeof down.sha === 'string', JSON.stringify(down));
  await waitUntil(async () => (await health()).status === 200, 35_000, 'health not back to 200');
});

await test('listener loss between joins: 1013 meanwhile, then resync and pairing over the new connection', async () => {
  const share = await p2pShare();
  const v = await verifiedSession(share.shareId);
  const { c: s } = await joinSender(share);
  expect((await killListener()) >= 1, 'no listener connection');
  // The listener reconnects after ≥ 1 s: a join right after the 503 sees it down.
  await waitUntil(async () => (await health()).status === 503, 3000, 'listener never went down', 10);
  await (await recipientSocket(v)).closedWith(1013, 'unavailable');
  await waitUntil(async () => (await health()).status === 200, 35_000, 'listener not back');
  await s.next('resync', 5000);
  const { c: r } = await joinRecipient(v);
  for (const c of [s, r]) {
    const ready = await c.next('peer-ready');
    expect(c.indexOf(ready) < c.indexOf(await c.next('turn-creds')), 'turn-creds before peer-ready');
  }
  s.send('offer', { pc: 0, sdp: sdp() });
  expect((await r.next('offer')).b.sdp === sdp(), 'relay after the reconnect');
});

await test('a wiped p2p_conn table is rebuilt by the heartbeat: presence back, the grace does not close', async () => {
  const share = await p2pShare();
  const { c: s, welcome } = await joinSender(share);
  await pool.query('TRUNCATE p2p_conn');
  expect((await meta(share.shareId)).presence === 'offline', 'presence online without a row');
  await waitUntil(async () => (await meta(share.shareId)).presence === 'online', 25_000, 'sender not re-registered', 500);
  const rows = (await pool.query(`SELECT id FROM p2p_conn WHERE share_id=$1`, [share.shareId])).rows;
  expect(rows.length === 1 && rows[0].id === welcome.b.connId, `rows ${JSON.stringify(rows)}`);
  await pool.query(`UPDATE share SET sender_left_at = now() - interval '16 minutes' WHERE id=$1`, [share.shareId]);
  await purgeOnce();
  expect((await shareRow(share.shareId)).status === 'active' && s.closeInfo === null, 'a live sender was closed');
});

await pool.end();
const { failures, skipped } = results();
const skippedNote = skipped ? ` (${skipped} skipped)` : '';
console.log(failures ? `\n\u001b[31m${failures} failed\u001b[0m${skippedNote}` : `\n\u001b[32mall passed\u001b[0m${skippedNote}`);
process.exit(failures ? 1 : 0);
