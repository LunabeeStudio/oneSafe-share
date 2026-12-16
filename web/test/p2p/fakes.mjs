// Browser and server stand-ins for session tests (web/public/p2p/session.js) under Node:
//   FakeServer     the REST endpoints (§5) and both signaling sockets (§4) of one backend, in process
//   FakeWebSocket  a client socket wired to the FakeServer
//   FakePC         an RTCPeerConnection: SDP with a real a=fingerprint line, negotiated DataChannel id 0 on top of
//                  the harness FakeChannel, ICE/connection states, getStats
// installGlobals() puts them (plus location, window events, sessionStorage, navigator) on globalThis.

import { webcrypto } from 'node:crypto';
import { b64url, hex, randomBytes, unb64, unb64url } from '../../public/crypto.js';
import { FakeChannel, sdpWithFingerprint } from './harness.mjs';

const dec = new TextDecoder();
const sha256 = async (bytes) => new Uint8Array(await webcrypto.subtle.digest('SHA-256', bytes));

function json(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

const fail = (status, code, error = code) => json(status, { code, error });

// ---------------------------------------------------------------- server

export class FakeServer {
  constructor() {
    this.shares = new Map();
    this.verifications = new Map(); // nonce → { shareId, status }
    this.sockets = new Set();
    this.log = []; // client → server signaling messages
    this.rest = []; // REST calls
    this.relay = true; // relay offer/answer/candidate…
    this.turn = { iceServers: [{ urls: ['stun:127.0.0.1:3478'] }], ttl: 900, relay: false };
    /** Answers `turn-refresh` (true / false, or per role); unanswered, the client waits TURN_REFRESH_WAIT_MS. */
    this.answerTurnRefresh = true;
  }

  share(id) {
    return this.shares.get(id);
  }

  /** Simulates a successful DKIM proof for the share's recipient; returns the verification nonce. */
  verify(shareId) {
    const nonce = hex(randomBytes(16));
    this.verifications.set(nonce, { shareId, status: 'verified' });
    return nonce;
  }

  socketOf(shareId, role) {
    for (const s of this.sockets) if (s.shareId === shareId && s.role === role && s.authed && s.readyState === 1) return s;
    return null;
  }

  // ------------------------------------------------ REST

  async fetch(input, init = {}) {
    const url = new URL(String(input), 'http://localhost:8600');
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = new Headers(init.headers ?? {});
    this.rest.push([method, url.pathname]);
    let m;
    if (method === 'POST' && url.pathname === '/api/shares') return this.create(headers);
    if ((m = /^\/api\/shares\/([^/]+)\/meta$/.exec(url.pathname))) return this.meta(m[1]);
    if ((m = /^\/api\/shares\/([^/]+)\/close$/.exec(url.pathname))) return this.close(m[1], JSON.parse(init.body));
    if ((m = /^\/api\/shares\/([^/]+)\/ciphertext$/.exec(url.pathname))) return this.put(m[1], headers, init.body);
    if ((m = /^\/api\/verifications\/([0-9a-f]{32})\/claim$/.exec(url.pathname))) return this.claim(m[1], headers);
    if ((m = /^\/api\/verifications\/([0-9a-f]{32})\/ack$/.exec(url.pathname))) return this.ack(m[1], headers, JSON.parse(init.body));
    if ((m = /^\/api\/verifications\/([0-9a-f]{32})\/status$/.exec(url.pathname))) {
      const v = this.verifications.get(m[1]);
      return v ? json(200, { status: v.status }) : fail(404, 'not_found');
    }
    return fail(404, 'not_found');
  }

  create(headers) {
    const meta = JSON.parse(dec.decode(unb64url(headers.get('X-Share-Meta'))));
    if (meta.mode !== 'p2p') return fail(400, 'bad_meta');
    const senderSecret = b64url(randomBytes(32));
    const cancelToken = b64url(randomBytes(32));
    this.shares.set(meta.shareId, {
      id: meta.shareId, mode: 'p2p', status: 'active', k2: meta.k2, ackCommit: meta.ackCommit,
      recipient: meta.recipientEmail.trim().toLowerCase(), declaredSize: meta.declaredSize, senderSecret, cancelToken,
      claims: 0, blob: null, closeReason: null, meta,
    });
    return json(201, {
      shareId: meta.shareId, mode: 'p2p', expiresAt: new Date(Date.now() + 2 * 3600e3).toISOString(),
      recipient: 'a***@dev.test', policy: null, warning: null, senderSecret, cancelToken,
    });
  }

  meta(id) {
    const s = this.share(id);
    if (!s) return fail(404, 'not_found');
    const online = Boolean(this.socketOf(id, 'sender'));
    return json(200, {
      status: s.status, mode: s.mode, size: s.declaredSize,
      presence: s.mode === 'server' ? null : s.status === 'closed' ? 'closed' : online ? 'online' : 'offline',
    });
  }

  closeShare(s, status, reason) {
    s.status = status;
    s.closeReason = reason;
    s.k2 = null;
    s.senderSecret = null;
    s.cancelToken = null;
    this.broadcast(s.id, 'closed', { reason });
    for (const sock of this.sockets) if (sock.shareId === s.id) sock.serverClose(4410, reason);
  }

  close(id, body) {
    const s = this.share(id);
    if (!s) return fail(404, 'not_found');
    if (s.status !== 'active') return json(200, { ok: true, status: s.status, changed: false });
    if (s.mode !== 'p2p') return fail(409, 'not_p2p');
    const bySecret = body.senderSecret && body.senderSecret === s.senderSecret;
    const byToken = body.cancelToken && body.cancelToken === s.cancelToken;
    if (!bySecret && !byToken) return fail(403, 'bad_secret');
    if (byToken && this.socketOf(id, 'sender')) return fail(409, 'sender_online');
    if (body.reason === 'delivered') {
      this.closeShare(s, 'exhausted', 'sender_delivered');
      return json(200, { ok: true, status: 'exhausted', changed: true });
    }
    const reason = byToken ? 'sender_reload' : body.reason === 'pagehide' ? 'sender_bye' : 'sender_stop';
    this.closeShare(s, 'closed', reason);
    return json(200, { ok: true, status: 'closed', changed: true });
  }

  async put(id, headers, body) {
    const s = this.share(id);
    if (!s) return fail(404, 'not_found');
    if (s.mode !== 'p2p') return fail(409, 'not_p2p');
    if (s.status !== 'active') return fail(410, 'gone');
    if (headers.get('X-Sender-Secret') !== s.senderSecret) return fail(403, 'bad_secret');
    s.blob = new Uint8Array(await new Response(body).arrayBuffer());
    s.mode = 'server';
    s.senderSecret = null;
    s.cancelToken = null;
    this.broadcast(id, 'mode-changed', { mode: 'server' });
    for (const sock of this.sockets) if (sock.shareId === id) sock.serverClose(1000, 'mode_changed');
    return json(200, { ok: true, mode: 'server' });
  }

  claim(nonce, headers) {
    if (headers.get('X-Share-Client') !== '2') return fail(409, 'reload');
    const v = this.verifications.get(nonce);
    if (!v) return fail(404, 'not_found');
    const s = this.share(v.shareId);
    if (!s || s.status !== 'active') return fail(410, 'gone');
    const out = {
      'X-Share-Id': s.id, 'X-Share-Recipient': encodeURIComponent(s.recipient), 'X-Share-K2': s.k2, 'X-Share-Mode': s.mode,
    };
    if (s.mode === 'server') {
      v.status = 'claimed';
      return new Response(s.blob, { status: 200, headers: { 'Content-Type': 'application/octet-stream', ...out } });
    }
    if (!this.socketOf(s.id, 'sender')) return fail(409, 'sender_offline');
    if (!this.socketOf(s.id, 'recipient')) return fail(409, 'not_joined');
    if (v.status !== 'claimed') {
      s.claims++;
      v.status = 'claimed';
      this.socketOf(s.id, 'sender')?.push('claimed', {});
    }
    return new Response(null, { status: 200, headers: out });
  }

  async ack(nonce, headers, body) {
    if (headers.get('X-Share-Client') !== '2') return fail(409, 'reload');
    const v = this.verifications.get(nonce);
    const s = v && this.share(v.shareId);
    if (!s) return fail(404, 'not_found');
    if (v.status === 'consumed' && s.status === 'exhausted') return json(200, { ok: true });
    if (v.status !== 'claimed') return fail(409, 'not_claimed');
    if (s.status !== 'active') return fail(410, 'gone');
    const digest = await sha256(unb64url(body.ackToken));
    if (b64url(digest) !== b64url(unb64(s.ackCommit))) return fail(403, 'ack_invalid');
    s.status = 'exhausted';
    s.closeReason = 'acked';
    v.status = 'consumed';
    const sender = this.socketOf(s.id, 'sender');
    const recipient = this.socketOf(s.id, 'recipient');
    sender?.push('done', { ackToken: body.ackToken });
    recipient?.push('done', {});
    setImmediate(() => {
      sender?.serverClose(1000, 'done');
      recipient?.serverClose(1000, 'done');
    });
    return json(200, { ok: true });
  }

  broadcast(shareId, t, b) {
    for (const s of this.sockets) if (s.shareId === shareId && s.authed) s.push(t, b);
  }

  // ------------------------------------------------ signaling

  accept(ws) {
    const url = new URL(ws.url);
    let m;
    if ((m = /^\/api\/shares\/([^/]+)\/signal$/.exec(url.pathname))) Object.assign(ws, { role: 'sender', shareId: m[1] });
    else if ((m = /^\/api\/verifications\/([0-9a-f]{32})\/signal$/.exec(url.pathname))) {
      const v = this.verifications.get(m[1]);
      if (!v) {
        setImmediate(() => ws.serverClose(1006, ''));
        return;
      }
      Object.assign(ws, { role: 'recipient', shareId: v.shareId, nonce: m[1] });
    } else {
      setImmediate(() => ws.serverClose(1006, ''));
      return;
    }
    ws.outSeq = 0;
    ws.inSeq = -1;
    ws.authed = false;
    this.sockets.add(ws);
    setImmediate(() => ws.serverOpen());
  }

  onMessage(ws, text) {
    const m = JSON.parse(text);
    this.log.push([ws.role, m.t, m.b]);
    if (m.seq !== ws.inSeq + 1) return ws.serverClose(4400, 'bad_seq');
    ws.inSeq = m.seq;
    const s = this.share(ws.shareId);
    if (!ws.authed) {
      if (m.t !== 'hello') return ws.serverClose(4400, 'bad_message');
      if (!s || s.mode !== 'p2p') return ws.serverClose(4410, 'mode_server');
      if (s.status !== 'active') return ws.serverClose(4410, s.status);
      if (ws.role === 'sender' && m.b.secret !== s.senderSecret) return ws.serverClose(4401, 'bad_secret');
      const old = this.socketOf(ws.shareId, ws.role);
      ws.authed = true;
      ws.connId = hex(randomBytes(16));
      if (old) old.serverClose(4409, 'replaced');
      const peer = this.socketOf(ws.shareId, ws.role === 'sender' ? 'recipient' : 'sender');
      const welcome = { role: ws.role, connId: ws.connId, mode: 'p2p', peer: Boolean(peer) };
      if (ws.role === 'recipient' && this.verifications.get(ws.nonce).status === 'verified') {
        welcome.deadline = new Date(Date.now() + 15 * 60e3).toISOString();
      }
      ws.push('welcome', welcome);
      if (peer) this.pair(ws.shareId);
      return;
    }
    const other = this.socketOf(ws.shareId, ws.role === 'sender' ? 'recipient' : 'sender');
    switch (m.t) {
      case 'offer':
      case 'answer':
      case 'candidate':
      case 'renegotiate':
        if (this.relay) other?.push(m.t, m.b);
        break;
      case 'abort':
        other?.push('abort', { code: m.b.code });
        break;
      case 'turn-refresh':
        if (typeof this.answerTurnRefresh === 'function' ? this.answerTurnRefresh(ws.role) : this.answerTurnRefresh) {
          ws.push('turn-creds', this.turn);
        }
        break;
      case 'bye':
        if (s.mode === 'p2p' && s.status === 'active') this.closeShare(s, 'closed', 'sender_bye');
        break;
      default:
        break; // report, path
    }
  }

  pair(shareId) {
    const sender = this.socketOf(shareId, 'sender');
    const recipient = this.socketOf(shareId, 'recipient');
    if (!sender || !recipient) return;
    const session = recipient.nonce.slice(0, 16);
    for (const s of [sender, recipient]) {
      s.push('peer-ready', { session });
      s.push('turn-creds', this.turn);
    }
  }

  onClose(ws) {
    if (!this.sockets.delete(ws) || !ws.authed) return;
    const other = this.socketOf(ws.shareId, ws.role === 'sender' ? 'recipient' : 'sender');
    other?.push('peer-offline', { role: ws.role });
  }
}

/** A client WebSocket bound to one FakeServer (installGlobals sets `FakeWebSocket.server`). */
export class FakeWebSocket {
  static server = null;
  static all = [];

  constructor(url) {
    this.url = url;
    this.readyState = 0;
    this.server = FakeWebSocket.server;
    FakeWebSocket.all.push(this);
    this.server.accept(this);
  }

  send(text) {
    if (this.readyState !== 1) throw new Error('not open');
    // like a browser, a message sent before close() still leaves ahead of the close frame
    setImmediate(() => {
      if (!this.serverGone) this.server.onMessage(this, text);
    });
  }

  close() {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.server.onClose(this);
    setImmediate(() => this.onclose?.({ code: 1005, reason: '' }));
  }

  // server side
  serverOpen() {
    if (this.readyState !== 0) return;
    this.readyState = 1;
    this.onopen?.();
  }

  push(t, b) {
    if (this.readyState !== 1) return;
    const text = JSON.stringify({ sig: 1, build: 'srv', seq: this.outSeq++, t, b });
    setImmediate(() => {
      if (this.readyState === 1) this.onmessage?.({ data: text });
    });
  }

  serverClose(code, reason = '') {
    if (this.readyState === 3) return;
    setImmediate(() => {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.serverGone = true;
      this.server.onClose(this);
      this.onclose?.({ code, reason });
    });
  }
}

// ---------------------------------------------------------------- RTCPeerConnection

export class FakePC extends EventTarget {
  static all = [];
  static byId = new Map();
  static connect = true; // false: ICE never connects
  static path = 'host';
  static mitm = false; // the "server" adds a different fingerprint to offers

  constructor(config) {
    super();
    this.id = FakePC.all.length + 1;
    FakePC.all.push(this);
    FakePC.byId.set(this.id, this);
    this.config = config;
    this.fp = randomBytes(32);
    this.ufrag = 1;
    this.signalingState = 'stable';
    this.connectionState = 'new';
    this.iceConnectionState = 'new';
    this.localDescription = null;
    this.remoteDescription = null;
    this.currentLocalDescription = null;
    this.currentRemoteDescription = null;
    this.channel = null;
    this.remote = null;
    this.connected = false;
    this.sctp = null;
    this.candidates = [];
  }

  createDataChannel(label, opts) {
    if (!opts?.negotiated || opts.id !== 0 || label !== 'osp') throw new Error('unexpected channel');
    const ch = new FakeChannel(`pc${this.id}`, { cap: 16 * 1024 * 1024 });
    ch.readyState = 'connecting';
    this.channel = ch;
    return ch;
  }

  sdp() {
    let sdp = `${sdpWithFingerprint(this.fp)}a=ice-ufrag:u${this.ufrag}\r\na=x-fake-pc:${this.id}\r\n`;
    if (FakePC.mitm) sdp += 'a=fingerprint:sha-256 ' + Array(32).fill('AB').join(':') + '\r\n';
    return sdp;
  }

  async createOffer(o = {}) {
    if (o.iceRestart) this.ufrag++;
    return { type: 'offer', sdp: this.sdp() };
  }

  async createAnswer() {
    return { type: 'answer', sdp: this.sdp() };
  }

  async setLocalDescription(d) {
    this.localDescription = d;
    if (d.type === 'offer') this.signalingState = 'have-local-offer';
    else {
      this.signalingState = 'stable';
      this.currentLocalDescription = d;
      this.currentRemoteDescription = this.remoteDescription;
    }
    setImmediate(() => {
      const c = { candidate: `candidate:1 1 udp 2122260223 ${hex(randomBytes(4))}.local 9 typ host`, sdpMid: '0', sdpMLineIndex: 0, usernameFragment: `u${this.ufrag}` };
      this.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate: c }));
      this.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate: null }));
    });
  }

  async setRemoteDescription(d) {
    this.remoteDescription = d;
    this.remote = FakePC.byId.get(Number(/a=x-fake-pc:(\d+)/.exec(d.sdp)[1]));
    if (d.type === 'offer') this.signalingState = 'have-remote-offer';
    else {
      this.signalingState = 'stable';
      this.currentRemoteDescription = d;
      this.currentLocalDescription = this.localDescription;
      this.link();
    }
  }

  /** The offerer applied the answer: ICE + DTLS + SCTP come up, the negotiated channels open. */
  link() {
    if (this.connected || !FakePC.connect || !this.remote || this.remote.closed) return;
    const a = this.channel;
    const b = this.remote.channel;
    a.peer = b;
    b.peer = a;
    for (const pc of [this, this.remote]) {
      pc.connected = true;
      pc.sctp = { maxMessageSize: 262144, transport: null };
    }
    setImmediate(() => {
      for (const pc of [this, this.remote]) {
        pc.setState('iceConnectionState', 'iceconnectionstatechange', 'connected');
        pc.setState('connectionState', 'connectionstatechange', 'connected');
      }
      for (const ch of [a, b]) {
        ch.readyState = 'open';
        ch.dispatchEvent(new Event('open'));
      }
    });
  }

  setState(prop, event, value) {
    this[prop] = value;
    this.dispatchEvent(new Event(event));
  }

  async addIceCandidate(c) {
    this.candidates.push(c);
  }

  getConfiguration() {
    return this.config;
  }

  setConfiguration(c) {
    this.config = c;
  }

  async getStats() {
    const type = FakePC.path;
    return new Map([
      ['T', { type: 'transport', selectedCandidatePairId: 'P' }],
      ['P', { type: 'candidate-pair', localCandidateId: 'L', remoteCandidateId: 'R', state: 'succeeded', nominated: true }],
      ['L', { type: 'local-candidate', candidateType: type }],
      ['R', { type: 'remote-candidate', candidateType: 'host' }],
    ]);
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.signalingState = 'closed';
    this.connectionState = 'closed';
    if (this.channel?.readyState === 'open') this.channel.closeBoth();
    else if (this.channel) this.channel.readyState = 'closed';
  }
}

// ---------------------------------------------------------------- globals

class MemoryStorage {
  constructor() {
    this.map = new Map();
  }

  getItem(k) {
    return this.map.has(k) ? this.map.get(k) : null;
  }

  setItem(k, v) {
    this.map.set(k, String(v));
  }

  removeItem(k) {
    this.map.delete(k);
  }
}

export function installGlobals(server) {
  const win = new EventTarget();
  const beacons = [];
  const define = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  define('location', { origin: 'http://localhost:8600', protocol: 'http:', host: 'localhost:8600' });
  define('addEventListener', win.addEventListener.bind(win));
  define('removeEventListener', win.removeEventListener.bind(win));
  define('sessionStorage', new MemoryStorage());
  define('localStorage', new MemoryStorage());
  define('navigator', {
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36',
    vendor: 'Google Inc.', maxTouchPoints: 0,
    sendBeacon: (url, body) => {
      beacons.push([url, body]);
      server.fetch(url, { method: 'POST', body: String(body) });
      return true;
    },
  });
  define('fetch', (input, init) => server.fetch(input, init));
  define('WebSocket', FakeWebSocket);
  define('RTCPeerConnection', FakePC);
  FakeWebSocket.server = server;
  return {
    beacons,
    /** Dispatches a window event; returns false when a listener called preventDefault() (beforeunload guard). */
    fire: (type, props = {}) => win.dispatchEvent(Object.assign(new Event(type, { cancelable: true }), props)),
  };
}

export function resetFakes() {
  FakePC.all = [];
  FakePC.byId = new Map();
  FakePC.connect = true;
  FakePC.path = 'host';
  FakePC.mitm = false;
  FakeWebSocket.all = [];
}

