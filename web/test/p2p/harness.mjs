// Test harness for the OSP engine: an in-memory DataChannel pair (RTCDataChannel surface: send, bufferedAmount,
// 'bufferedamountlow', binaryType, close) with a seeded PRNG for drop / duplicate / delay / disconnect faults and a
// buffer cap that throws OperationError like libwebrtc; a fake clock; test sinks; and a transfer helper that wires
// a sender and a recipient engine through the real pipe adapter (pipeFromChannel).

import { b64url, newShareKeys, randomBytes } from '../../public/crypto.js';
import { decodeFrame, runRecipient, runSender } from '../../public/p2p/osp.js';
import { pipeFromChannel } from '../../public/p2p/pipe-webrtc.js';

export const RECIPIENT = 'Alice.Test@Dev.TEST';

export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const immediate = () => new Promise((resolve) => setImmediate(resolve));

/** Real timers that never keep the test process alive (an engine left waiting must not delay the run's exit). */
export const realClock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const h = setTimeout(fn, ms);
    h.unref?.();
    return h;
  },
  clearTimeout: (h) => clearTimeout(h),
};
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Polls `cond` (real time) until true; fails after `ms`. */
export async function until(cond, ms = 10_000, what = 'condition') {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(2);
  }
}

/** Lets pending real async work (WebCrypto, channel deliveries) run. */
export async function settle(rounds = 20) {
  for (let i = 0; i < rounds; i++) {
    await immediate();
    await sleep(1);
  }
}

export function pattern(n, seed = 7) {
  const out = new Uint8Array(n);
  for (let j = 0; j < n; j++) out[j] = (j * 31 + seed) % 251;
  return out;
}

export function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function makeFile(size, { name = 'contrat signé.pdf', type = 'application/pdf', seed = 7 } = {}) {
  const data = pattern(size, seed);
  return { file: new File([data], name, { type, lastModified: 1_700_000_000_000 }), data };
}

/** A virtual clock for the engine timers; real async work still runs on the real event loop. */
export class FakeClock {
  constructor() {
    this.t = 0;
    this.timers = new Map();
    this.seq = 0;
  }

  now() {
    return this.t;
  }

  setTimeout(fn, ms) {
    const id = ++this.seq;
    this.timers.set(id, { at: this.t + Math.max(0, ms), fn });
    return id;
  }

  clearTimeout(id) {
    this.timers.delete(id);
  }

  /** Moves time forward, firing due timers in order and letting async work settle after each. */
  async advance(ms) {
    const end = this.t + ms;
    for (;;) {
      let next = null;
      for (const [id, tm] of this.timers) if (tm.at <= end && (!next || tm.at < next[1].at)) next = [id, tm];
      if (!next) break;
      this.timers.delete(next[0]);
      this.t = next[1].at;
      next[1].fn();
      await settle(3);
    }
    this.t = end;
  }
}

const FRAME_NAMES = { 1: 'HELLO', 2: 'CONFIRM', 3: 'MANIFEST', 4: 'START', 5: 'COMPLETE', 6: 'ABORT', 16: 'DATA', 17: 'ACK' };

export function describeFrame(bytes) {
  try {
    const f = decodeFrame(bytes);
    return { name: FRAME_NAMES[f.type] ?? `0x${f.type.toString(16)}`, ...f };
  } catch {
    return { name: 'MALFORMED' };
  }
}

const toU8 = (d) => (d instanceof Uint8Array ? d : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : new Uint8Array(d));

/**
 * One side of the fake channel. `opts.filter(frame, info)` may return 'pass' | 'drop' | 'dup' | Uint8Array
 * (replacement); `opts.delay()` returns extra ms per frame (order is kept, like SCTP ordered delivery).
 */
export class FakeChannel extends EventTarget {
  constructor(name, opts) {
    super();
    this.name = name;
    this.opts = opts;
    this.peer = null;
    this.binaryType = 'blob';
    this.bufferedAmountLowThreshold = 0;
    this.bufferedAmount = 0;
    this.maxBuffered = 0;
    this.readyState = 'open';
    this.outbox = [];
    this.flushing = false;
    this.overflowed = false;
    this.sentFrames = [];
    this.received = [];
  }

  send(data) {
    if (this.readyState !== 'open') throw Object.assign(new Error('channel closed'), { name: 'InvalidStateError' });
    const frame = toU8(data).slice();
    if (this.bufferedAmount + frame.length > this.opts.cap) {
      // libwebrtc: overflowing the send queue closes the channel.
      this.overflowed = true;
      this.closeBoth();
      throw Object.assign(new Error('send queue full'), { name: 'OperationError' });
    }
    this.bufferedAmount += frame.length;
    this.maxBuffered = Math.max(this.maxBuffered, this.bufferedAmount);
    this.sentFrames.push(frame);
    this.opts.onSend?.(this, frame);
    this.outbox.push(frame);
    this.flush();
  }

  async flush() {
    if (this.flushing) return;
    this.flushing = true;
    while (this.outbox.length && this.readyState === 'open') {
      const frame = this.outbox.shift();
      const delay = this.opts.delay?.() ?? 0;
      if (delay > 0) await sleep(delay);
      else await immediate();
      if (this.readyState !== 'open') break;
      const before = this.bufferedAmount;
      this.bufferedAmount -= frame.length;
      if (before > this.bufferedAmountLowThreshold && this.bufferedAmount <= this.bufferedAmountLowThreshold) {
        this.dispatchEvent(new Event('bufferedamountlow'));
      }
      const verdict = this.opts.filter?.(frame, { from: this.name, channel: this }) ?? 'pass';
      if (verdict === 'drop') continue;
      if (Array.isArray(verdict)) {
        for (const f of verdict) this.peer.deliver(f); // injected frames
        continue;
      }
      const payload = verdict instanceof Uint8Array ? verdict : frame;
      this.peer.deliver(payload);
      if (verdict === 'dup') this.peer.deliver(payload);
    }
    this.flushing = false;
  }

  deliver(frame) {
    if (this.readyState !== 'open') return;
    this.received.push(frame);
    this.opts.onDeliver?.(this, frame);
    const ev = new Event('message');
    ev.data = frame.buffer.slice(frame.byteOffset, frame.byteOffset + frame.byteLength);
    this.dispatchEvent(ev);
  }

  close() {
    this.closeBoth();
  }

  closeBoth() {
    for (const ch of [this, this.peer]) {
      if (ch.readyState !== 'open') continue;
      ch.readyState = 'closed';
      setImmediate(() => ch.dispatchEvent(new Event('close')));
    }
  }
}

/** A connected pair: `a` is the sender's end, `b` the recipient's. */
export function channelPair(opts = {}) {
  const o = { cap: 16 * 1024 * 1024, ...opts };
  const a = new FakeChannel('sender', o);
  const b = new FakeChannel('recipient', o);
  a.peer = b;
  b.peer = a;
  return { a, b };
}

/** A pipe pair over a fake channel pair, with consistent DTLS fingerprints (unless `binding` overrides). */
export function pipePair(opts = {}) {
  const { a, b } = channelPair(opts);
  const fpS = opts.fpSender ?? randomBytes(32);
  const fpR = opts.fpRecipient ?? randomBytes(32);
  const sp = pipeFromChannel(a, {
    role: 'sender', maxFrame: opts.maxFrame ?? 262144, clock: realClock,
    getBinding: opts.senderBinding ?? (() => ({ local: fpS, remote: fpR })),
  });
  const rp = pipeFromChannel(b, {
    role: 'recipient', maxFrame: opts.maxFrame ?? 262144, clock: realClock,
    getBinding: opts.recipientBinding ?? (() => ({ local: fpR, remote: fpS })),
  });
  return { a, b, sp, rp, fpS, fpR };
}

export function sdpWithFingerprint(fp) {
  const pairs = Array.from(fp, (x) => x.toString(16).padStart(2, '0').toUpperCase()).join(':');
  return [
    'v=0', 'o=- 1 2 IN IP4 127.0.0.1', 's=-', 't=0 0', 'a=group:BUNDLE 0',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0',
    `a=fingerprint:sha-256 ${pairs}`, 'a=setup:actpass', 'a=sctp-port:5000', '',
  ].join('\r\n');
}

/** An in-memory sink with optional slow writes and a gate on close(). */
export function testSink({ writeDelay = 0, closeGate = null, failAt = -1, kind = 'memory' } = {}) {
  const sink = {
    kind,
    parts: [],
    writes: 0,
    closed: false,
    closing: false,
    aborted: null,
    async write(u8) {
      if (sink.writes++ === failAt) throw Object.assign(new Error('quota'), { name: 'QuotaExceededError' });
      if (writeDelay) await sleep(writeDelay);
      sink.parts.push(u8.slice());
    },
    async close() {
      sink.closing = true;
      if (closeGate) await closeGate;
      sink.closed = true;
      return { url: 'blob:test' };
    },
    async abort(reason) {
      sink.aborted = reason ?? 'aborted';
      return { leftEmptyFile: false };
    },
    bytes: () => concat(sink.parts),
  };
  return sink;
}

/**
 * A sender and a recipient engine on one share, connected through `connect()`.
 * Options: file, declaredSize, clock (both) / senderClock / recipientClock, autoAccept (true | false | ms),
 * claim (async), forwardAck (server forwards the ack token to the sender as `done`), closeDelivered, sink, k1Recipient,
 * head (packed container head of a `text`/`item` payload carried by `file`, r5).
 */
export function transferSetup(o = {}) {
  const keys = o.keys ?? newShareKeys();
  const { file } = o.file ? { file: o.file } : makeFile(o.size ?? 3 * 65472 + 1234);
  const sink = o.sink ?? testSink();
  const log = { sender: [], recipient: [] };
  const acks = [];
  const result = { sender: null, recipient: null };
  const lost = { sender: 0, recipient: 0 };
  const forwardAck = o.forwardAck ?? true;
  let accepted = null;

  const sender = runSender({
    file, head: o.head, ...keys, recipient: o.senderRecipient ?? RECIPIENT, clock: o.senderClock ?? o.clock ?? realClock,
    closeDelivered: o.closeDelivered ?? (async () => ({ status: 'exhausted', changed: true })),
    on: {
      state: (p, d) => log.sender.push(['state', p, d]),
      progress: (p) => log.sender.push(['progress', p.records]),
      abort: (x) => {
        log.sender.push(['abort', x.code, x.by]);
        result.sender ??= { aborted: x.code, by: x.by };
      },
      lost: (x) => {
        lost.sender++;
        log.sender.push(['lost', x.reason]);
        o.onLost?.('sender', x);
      },
      done: (x) => {
        log.sender.push(['done', x]);
        result.sender ??= { done: x };
      },
    },
  });

  const recipient = runRecipient({
    k1: o.k1Recipient ?? keys.k1, shareId: keys.shareId, declaredSize: o.declaredSize ?? file.size,
    clock: o.recipientClock ?? o.clock ?? realClock, sinkKind: sink.kind,
    claim: o.claim ?? (async () => ({ k2: keys.k2, recipient: RECIPIENT.trim().toLowerCase() })),
    openSink: o.openSink ?? (() => Promise.resolve(sink)),
    postAck: async (token) => {
      acks.push(token);
      if (o.postAck) return o.postAck(token);
      if (forwardAck) setImmediate(() => sender.signalDone(token));
    },
    on: {
      state: (p, d) => log.recipient.push(['state', p, d]),
      progress: (p) => log.recipient.push(['progress', p.records]),
      offer: (meta) => {
        log.recipient.push(['offer', meta]);
        const a = o.autoAccept ?? true;
        if (a === true) accepted = recipient.accept();
        else if (typeof a === 'number') setTimeout(() => (accepted = recipient.accept()), a);
      },
      abort: (x) => {
        log.recipient.push(['abort', x.code, x.by]);
        result.recipient ??= x.error ? { aborted: x.code, by: x.by, error: x.error } : { aborted: x.code, by: x.by };
      },
      lost: (x) => {
        lost.recipient++;
        log.recipient.push(['lost', x.reason]);
        o.onLost?.('recipient', x);
      },
      switched: () => {
        result.recipient ??= { switched: true };
      },
      done: (x) => {
        log.recipient.push(['done', x]);
        result.recipient ??= { done: x };
      },
    },
  });

  const links = [];
  /** Attaches both engines to a fresh pipe pair (options as pipePair). */
  function connect(pairOpts = {}) {
    const pair = pipePair({ ...o.pair, ...pairOpts });
    links.push(pair);
    sender.attach(pair.sp);
    recipient.attach(pair.rp);
    return pair;
  }

  const ackToken = async () => {
    const { deriveAckToken } = await import('../../public/crypto.js');
    return b64url(await deriveAckToken(keys.k1, keys.k2, keys.shareId));
  };

  return {
    keys, file, sink, sender, recipient, log, acks, result, lost, links, connect, ackToken,
    get accepted() {
      return accepted;
    },
    bothEnded: () => result.sender !== null && result.recipient !== null,
    framesFrom(side, name) {
      const out = [];
      for (const l of links) for (const f of (side === 'sender' ? l.a : l.b).sentFrames) {
        const d = describeFrame(f);
        if (!name || d.name === name) out.push(d);
      }
      return out;
    },
  };
}
