// OSP/1, the transfer protocol of Direct mode (oneSafe6_common/share-protocol/SPEC.md §3). Transport-agnostic: it runs over any `Pipe`
// (§3.8): a WebRTC DataChannel in phase 1, a QUIC stream later. No DOM access: `node --test` drives it with in-memory
// pipes.
//
// One endpoint object lives for the whole transfer and survives transport losses: every new pipe (a rebuilt
// PeerConnection) is `attach()`ed and restarts at HELLO → CONFIRM → MANIFEST (a new run, new run header) →
// START{fromRecord = what the recipient already wrote}. The session (session.js) decides when to rebuild a pipe; this
// module only reports `lost`.
//
//   sender                                   recipient
//   HELLO{transferId}  ───────────────────▶
//                      ◀─────────────────── HELLO           (then the recipient claims K2 over REST)
//   CONFIRM{mac}       ◀──────────────────▶ CONFIRM         (HMAC over both DTLS fingerprints, §2.8)
//   MANIFEST{run}      ───────────────────▶
//                      ◀─────────────────── START{from} + ACK{next, credit}
//   DATA i (credit)    ───────────────────▶ decrypt, write, ACK every 16 written records
//                      ◀─────────────────── ACK{N, N}, then COMPLETE once the file is closed
//
// r5: a `text` or `item` container (no file to save) needs no "Enregistrer" click: once record 0 shows its type, the
// recipient opens a bounded memory sink itself and grants the regular credit window at once (SPEC §3.3 step 6).

import {
  RECORD_BYTES, MODE_P2P, MAX_ITEM_BYTES, ShareFormatError, b64url, unb64url, hex, randomBytes, recordCount, packContainerHead,
  parseContainerHead, parseItem, createEncoder, createDecoder, confirmTranscriptHash, confirmMac, verifyConfirmMac,
  deriveAckToken,
} from '../crypto.js';
import * as C from './constants.js';
import { EngineError, toEngineError } from './errors.js';
import { openContentSink } from './sinks.js';

const enc = new TextEncoder();
const utf8 = new TextDecoder('utf-8', { fatal: true });

export const FRAME = Object.freeze({
  HELLO: 0x01, CONFIRM: 0x02, MANIFEST: 0x03, START: 0x04, COMPLETE: 0x05, ABORT: 0x06, DATA: 0x10, ACK: 0x11,
});
export const FLAG_FINAL = 0x01;

const U32_MAX = 0xffffffff;
// Containers shown in the page instead of saved (SPEC §3.6, r5), with their content cap: the server-mode limit for
// text, the item limit of AMENDMENT-item §1.2 (lower) for items.
const INLINE_MAX_BYTES = Object.freeze({ text: C.SERVER_MAX_BYTES, item: MAX_ITEM_BYTES });
const JSON_FRAMES = new Set([FRAME.HELLO, FRAME.CONFIRM, FRAME.MANIFEST, FRAME.START, FRAME.COMPLETE, FRAME.ABORT]);
// Which role may send each frame type.
const AUTHOR = {
  [FRAME.HELLO]: 'both', [FRAME.CONFIRM]: 'both', [FRAME.ABORT]: 'both', [FRAME.MANIFEST]: 'sender',
  [FRAME.DATA]: 'sender', [FRAME.START]: 'recipient', [FRAME.COMPLETE]: 'recipient', [FRAME.ACK]: 'recipient',
};

/** A failure detected by this side. `code` is the ABORT code (§3.7); `msg` a fixed English string, never user data. */
export class OspError extends Error {
  constructor(code, msg = code) {
    super(msg);
    this.name = 'OspError';
    this.code = code;
    this.msg = msg;
  }
}
const violation = (msg) => new OspError('protocol', msg);

function toBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  throw violation('binary frame expected');
}

const isInt = (n, min, max) => Number.isSafeInteger(n) && n >= min && n <= max;
const isPlainObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
const HEX32 = /^[0-9a-f]{32}$/;

function b64urlOf(s, length) {
  if (typeof s !== 'string') return null;
  try {
    const b = unb64url(s);
    return b.length === length ? b : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- frame codec (§3.1, §3.2)

/** `body`: an object for the JSON types, bytes for DATA/ACK. */
export function encodeFrame(type, flags = 0, body = {}) {
  let payload;
  if (JSON_FRAMES.has(type)) {
    payload = enc.encode(JSON.stringify(body));
    if (payload.length > C.MAX_JSON_BODY) throw violation('json body too large');
  } else {
    payload = toBytes(body);
  }
  const out = new Uint8Array(2 + payload.length);
  out[0] = type;
  out[1] = flags;
  out.set(payload, 2);
  return out;
}

export function encodeData(index, ciphertext, final) {
  const out = new Uint8Array(6 + ciphertext.length);
  out[0] = FRAME.DATA;
  out[1] = final ? FLAG_FINAL : 0;
  new DataView(out.buffer).setUint32(2, index);
  out.set(ciphertext, 6);
  return out;
}

export function encodeAck(nextNeeded, creditLimit) {
  const out = new Uint8Array(10);
  out[0] = FRAME.ACK;
  const view = new DataView(out.buffer);
  view.setUint32(2, nextNeeded);
  view.setUint32(6, creditLimit);
  return out;
}

const VALIDATE = {
  [FRAME.HELLO](o) {
    if (o.proto !== 'OSP' || !isInt(o.vmin, 1, 255) || !isInt(o.vmax, 1, 255) || o.vmin > o.vmax) {
      throw violation('bad hello');
    }
    if ((o.role !== 'sender' && o.role !== 'recipient') || !Array.isArray(o.caps) || !b64urlOf(o.rand, 16)) {
      throw violation('bad hello');
    }
    if (o.role === 'sender' && !(typeof o.transferId === 'string' && HEX32.test(o.transferId))) {
      throw violation('bad transfer id');
    }
    return { vmin: o.vmin, vmax: o.vmax, role: o.role, transferId: o.role === 'sender' ? o.transferId : undefined };
  },
  [FRAME.CONFIRM](o) {
    if (!b64urlOf(o.mac, 32)) throw violation('bad confirm');
    return { mac: o.mac };
  },
  [FRAME.MANIFEST](o) {
    const e = Array.isArray(o.entries) && o.entries.length === 1 ? o.entries[0] : null;
    if (
      typeof o.transferId !== 'string' || !HEX32.test(o.transferId) || !b64urlOf(o.run, 24) ||
      !isInt(o.recordSize, 0, Number.MAX_SAFE_INTEGER) || !isInt(o.totalRecords, 1, U32_MAX + 1) ||
      !isInt(o.payloadLength, 0, Number.MAX_SAFE_INTEGER) || !isPlainObject(e) || e.id !== 0 || e.firstRecord !== 0 ||
      e.records !== o.totalRecords
    ) {
      throw violation('bad manifest');
    }
    return {
      transferId: o.transferId, run: o.run, recordSize: o.recordSize, totalRecords: o.totalRecords,
      payloadLength: o.payloadLength,
    };
  },
  [FRAME.START](o) {
    if (!isInt(o.fromRecord, 0, U32_MAX)) throw violation('bad start');
    return { fromRecord: o.fromRecord };
  },
  [FRAME.COMPLETE](o) {
    if (!isInt(o.records, 1, U32_MAX + 1) || !isInt(o.bytes, 0, Number.MAX_SAFE_INTEGER)) throw violation('bad complete');
    return { records: o.records, bytes: o.bytes };
  },
  // A malformed ABORT is still an abort; an unknown code becomes 'protocol'. `msg` is never kept.
  [FRAME.ABORT]: (o) => ({ code: C.ABORT_CODES.includes(o.code) ? o.code : 'protocol' }),
};

/**
 * Decodes and validates one frame. Returns `{type, flags, body, raw}` for JSON frames (`raw` = the frame bytes, used by
 * the CONFIRM transcript), `{type, index, final, ciphertext}` for DATA, `{type, nextNeeded, creditLimit}` for ACK, and
 * `{type, ignored: true}` for unknown types ≥ 0x80. Throws OspError('protocol') on anything else.
 */
export function decodeFrame(bytes) {
  const b = toBytes(bytes);
  if (b.length < 2) throw violation('short frame');
  if (b.length > C.MAX_FRAME_BYTES) throw violation('frame too large');
  const type = b[0];
  const flags = b[1];
  if (type >= 0x80) return { type, flags, ignored: true };
  if (JSON_FRAMES.has(type)) {
    if (flags !== 0) throw violation('unknown flags');
    if (b.length - 2 > C.MAX_JSON_BODY) throw violation('json body too large');
    let obj;
    try {
      obj = JSON.parse(utf8.decode(b.subarray(2)));
    } catch {
      if (type === FRAME.ABORT) return { type, flags, body: { code: 'protocol' }, raw: b.slice() };
      throw violation('bad json');
    }
    if (!isPlainObject(obj)) {
      if (type === FRAME.ABORT) return { type, flags, body: { code: 'protocol' }, raw: b.slice() };
      throw violation('bad json');
    }
    return { type, flags, body: VALIDATE[type](obj), raw: b.slice() };
  }
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (type === FRAME.DATA) {
    if ((flags & ~FLAG_FINAL) !== 0) throw violation('unknown flags');
    if (b.length < 6) throw violation('short data');
    return { type, flags, index: view.getUint32(2), final: (flags & FLAG_FINAL) !== 0, ciphertext: b.subarray(6) };
  }
  if (type === FRAME.ACK) {
    if (flags !== 0) throw violation('unknown flags');
    if (b.length !== 10) throw violation('bad ack');
    return { type, flags, nextNeeded: view.getUint32(2), creditLimit: view.getUint32(6) };
  }
  throw violation('unknown frame type');
}

// ---------------------------------------------------------------- shared machinery

const systemClock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h),
};

class Timer {
  constructor(clock, fn) {
    this.clock = clock;
    this.fn = fn;
    this.handle = null;
  }

  start(ms) {
    this.stop();
    this.handle = this.clock.setTimeout(() => {
      this.handle = null;
      this.fn();
    }, ms);
  }

  stop() {
    if (this.handle !== null) this.clock.clearTimeout(this.handle);
    this.handle = null;
  }

  get armed() {
    return this.handle !== null;
  }
}

const sleep = (clock, ms) => new Promise((resolve) => clock.setTimeout(resolve, ms));

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Maps a thrown value to an ABORT code. */
function abortCodeOf(err, role) {
  if (err instanceof OspError) return err.code;
  if (err instanceof ShareFormatError) {
    if (err.code === 'fingerprint') return 'auth_failed';
    if (err.code === 'bad_index') return 'protocol';
    return role === 'recipient' ? 'integrity' : 'protocol';
  }
  if (err instanceof EngineError && C.ABORT_CODES.includes(err.code)) return err.code;
  return 'protocol';
}

/** Sink failures (EngineError from sinks.js, or a raw DOMException) → disk_full / sink_error / size_mismatch. */
function sinkFailure(err) {
  if (err instanceof EngineError && ['disk_full', 'sink_error', 'size_mismatch'].includes(err.code)) {
    return new OspError(err.code, 'sink failure');
  }
  return new OspError(err?.name === 'QuotaExceededError' ? 'disk_full' : 'sink_error', 'sink failure');
}

/** One transport (one PeerConnection generation) and the protocol state that lives and dies with it. */
class Link {
  constructor(pipe) {
    this.pipe = pipe;
    this.dead = false;
    this.myHello = null; // our HELLO frame bytes
    this.peerHello = null; // the peer's HELLO frame bytes
    this.transferId = null;
    this.version = 0;
    this.transcript = null;
    this.confirmSent = false;
    this.peerConfirmed = false;
    this.earlyConfirm = null; // recipient: one peer CONFIRM received before K2
    this.run = null; // per-run state (encoder or decoder)
  }
}

class Endpoint {
  constructor(role, opts) {
    this.role = role;
    this.peerRole = role === 'sender' ? 'recipient' : 'sender';
    this.clock = opts.clock ?? systemClock;
    this.on = opts.on ?? {};
    this.k1 = opts.k1;
    this.k2 = opts.k2 ?? null;
    this.shareId = opts.shareId;
    this.giveUpCode = opts.giveUpCode ?? (() => 'timeout');
    this.link = null;
    this.phase = 'idle';
    this.detail = {};
    this.terminal = false;
    this.abortCode = null;
    this.work = Promise.resolve();
    this.helloTimer = new Timer(this.clock, () => this.abort('timeout', 'hello timeout'));
    this.confirmTimer = new Timer(this.clock, () => this.abort('timeout', 'confirm timeout'));
    this.progressTimer = new Timer(this.clock, () => this.abort(this.giveUpCode(), 'no progress'));
  }

  emit(name, ...args) {
    const fn = this.on[name];
    if (!fn) return;
    try {
      fn(...args);
    } catch (err) {
      queueMicrotask(() => {
        throw err; // a UI handler bug must surface, but never break the engine
      });
    }
  }

  setPhase(phase, detail = {}, force = false) {
    if (this.phase === phase && !force) return;
    this.phase = phase;
    this.detail = detail;
    this.emit('state', phase, detail);
  }

  /** Runs the protocol over a new transport. Any previous transport is dropped. */
  attach(pipe) {
    if (this.terminal || !this.acceptsLinks()) {
      pipe.close('closed');
      return;
    }
    this.dropLink('replaced');
    const link = new Link(pipe);
    this.link = link;
    pipe.onFrame = (bytes) => this.onFrame(link, bytes);
    pipe.onClose = (info) => this.onPipeClose(link, info?.reason ?? 'closed');
    if (!(pipe.maxFrame >= C.MAX_FRAME_BYTES)) {
      this.abort('unsupported', 'max message size too small');
      return;
    }
    link.myHello = encodeFrame(FRAME.HELLO, 0, this.helloBody());
    this.helloTimer.start(C.HELLO_TIMEOUT_MS);
    this.send(link, link.myHello);
  }

  acceptsLinks() {
    return true;
  }

  dropLink(reason) {
    const old = this.link;
    if (!old || old.dead) return;
    old.dead = true;
    this.helloTimer.stop();
    this.confirmTimer.stop();
    old.pipe.close(reason);
  }

  /** Sends on a link; a closed pipe is reported by its onClose, so a failed send is not an error here. */
  async send(link, frame) {
    if (link.dead) return;
    try {
      await link.pipe.send(frame);
    } catch {
      // the pipe reports the loss through onClose
    }
  }

  onFrame(link, bytes) {
    if (link.dead || link !== this.link || this.terminal) return;
    let frame;
    try {
      frame = decodeFrame(bytes);
    } catch (err) {
      this.fail(err);
      return;
    }
    if (frame.ignored) return;
    if (frame.type === FRAME.ABORT) {
      this.peerAborted(link, frame.body.code);
      return;
    }
    if (AUTHOR[frame.type] !== this.peerRole && AUTHOR[frame.type] !== 'both') {
      this.fail(violation('frame in the wrong direction'));
      return;
    }
    this.enqueue(link, () => this.handle(link, frame));
  }

  /** Frames are handled one at a time, in arrival order (ABORT excepted); work of a dropped link is skipped. */
  enqueue(link, fn) {
    const task = this.work.then(async () => {
      if ((link && link.dead) || this.terminal) return;
      await fn();
    });
    this.work = task.catch((err) => this.fail(err));
    return task;
  }

  helloFields(h) {
    const v = Math.min(h.vmax, C.OSP_VERSION);
    if (v < Math.max(h.vmin, C.OSP_VERSION)) throw new OspError('version', 'no common version');
    return v;
  }

  /** The two DTLS fingerprints of this link in (sender, recipient) order. Frozen by the pipe on first read (§2.8). */
  bindingOf(link) {
    let b;
    try {
      b = link.pipe.channelBinding;
    } catch {
      throw new OspError('auth_failed', 'no channel binding');
    }
    const ok = (x) => x instanceof Uint8Array && x.length === 32;
    if (!b || !ok(b.local) || !ok(b.remote)) throw new OspError('auth_failed', 'no channel binding');
    return this.role === 'sender' ? { fpSender: b.local, fpRecipient: b.remote } : { fpSender: b.remote, fpRecipient: b.local };
  }

  confirmFields(link, author) {
    return {
      k1: this.k1, k2: this.k2, shareId: this.shareId, role: author, ...this.bindingOf(link),
      transferId: link.transferId, version: link.version, transcriptHash: link.transcript,
    };
  }

  fail(err) {
    if (this.terminal) return;
    this.abort(abortCodeOf(err, this.role), err instanceof OspError ? err.msg : 'local failure', err);
  }

  /** Local, terminal abort: ABORT on the current link (if any), pipe closed 250 ms later; the session mirrors it. */
  abort(code, msg = code, cause) {
    if (this.terminal) return;
    this.terminal = true;
    this.abortCode = code;
    this.stopTimers();
    const link = this.link;
    if (link && !link.dead) {
      link.dead = true;
      link.pipe.send(encodeFrame(FRAME.ABORT, 0, { code, msg })).catch(() => {});
      this.clock.setTimeout(() => link.pipe.close('aborted'), C.ABORT_CLOSE_DELAY_MS);
    }
    this.cleanup(code);
    this.setPhase('failed', { code });
    const detail = { code, by: 'local' };
    if (cause instanceof EngineError) detail.error = cause;
    this.emit('abort', detail);
  }

  peerAborted(link, code) {
    if (this.terminal) return;
    this.terminal = true;
    this.abortCode = code;
    this.stopTimers();
    if (link && !link.dead) {
      link.dead = true;
      link.pipe.close('peer_abort');
    }
    this.cleanup(code);
    this.setPhase('failed', { code });
    this.emit('abort', { code, by: 'peer' });
  }

  /**
   * An ABORT relayed over signaling: the in-band one may have been lost with the channel, or no channel ever opened
   * (the sender gave up connecting).
   */
  peerAbort(code) {
    if (this.terminal) return;
    this.peerAborted(this.link, C.ABORT_CODES.includes(code) ? code : 'protocol');
  }

  onPipeClose(link, reason) {
    if (link.dead) return;
    link.dead = true;
    if (link !== this.link || this.terminal) return;
    this.helloTimer.stop();
    this.confirmTimer.stop();
    if (reason === 'auth_failed') {
      // The pipe saw a fingerprint other than the one CONFIRM bound (§2.8): no retry, no fallback.
      this.abort('auth_failed', 'channel binding changed');
      return;
    }
    this.onLinkLost(reason);
  }

  stopTimers() {
    this.helloTimer.stop();
    this.confirmTimer.stop();
    this.progressTimer.stop();
  }

  cleanup() {}
}

// ---------------------------------------------------------------- sender

/** Reads, encrypts and keeps up to READ_AHEAD records ahead of the one being sent (one run). */
class RecordReader {
  constructor(sender, encoder, from) {
    this.sender = sender;
    this.encoder = encoder;
    this.next = from;
    this.queue = new Map();
    this.last = Promise.resolve();
  }

  /** `index` must be the lowest record not consumed yet. */
  get(index) {
    this.fill(index + C.READ_AHEAD);
    const sealed = this.queue.get(index);
    this.queue.delete(index);
    return sealed ?? Promise.reject(violation('record not prepared'));
  }

  fill(upTo) {
    const s = this.sender;
    while (this.next <= upTo && this.next < s.total) {
      const i = this.next++;
      const plaintext = s.readRecord(i);
      // Reads may finish in any order; seal() calls stay in index order.
      const sealed = Promise.all([plaintext, this.last]).then(([pt]) => this.encoder.seal(i, pt, i === s.total - 1));
      sealed.catch(() => {}); // a run that ends early leaves prepared records unobserved
      this.last = sealed;
      this.queue.set(i, sealed);
    }
  }
}

class SenderEndpoint extends Endpoint {
  constructor(opts) {
    super('sender', opts);
    const { file } = opts;
    this.file = file;
    this.recipient = opts.recipient;
    this.transferId = opts.transferId ?? hex(randomBytes(16));
    if (!HEX32.test(this.transferId)) throw new EngineError('state');
    this.size = file.size;
    this.lastModified = file.lastModified;
    // `opts.head`: the packed head of a `text` (or `item`) container whose content is `file` (r5); a file otherwise.
    this.head = opts.head ?? packContainerHead({ type: 'file', name: file.name, mime: file.type, size: file.size });
    if (!(this.head instanceof Uint8Array)) throw new EngineError('state');
    this.payloadLength = this.head.length + this.size;
    this.total = recordCount(this.payloadLength);
    this.closeDelivered = opts.closeDelivered;
    this.acked = 0; // records the recipient has written (highest ACK.nextNeeded)
    this.complete = false; // COMPLETE received
    this.shareExpiredFlag = false;
    this.deliveredSent = false;
    this.finalizeTimer = new Timer(this.clock, () => this.onFinalizeTimeout());
    this.acceptTimer = new Timer(this.clock, () => this.abort('timeout', 'accept timeout'));
  }

  helloBody() {
    return {
      proto: 'OSP', vmin: C.OSP_VERSION, vmax: C.OSP_VERSION, role: 'sender', caps: [],
      rand: b64url(randomBytes(16)), transferId: this.transferId,
    };
  }

  get progress() {
    return { bytes: this.bytesOf(this.acked), total: this.size, records: this.acked, totalRecords: this.total };
  }

  bytesOf(records) {
    if (records >= this.total) return this.size;
    return Math.max(0, Math.min(this.size, records * RECORD_BYTES - this.head.length));
  }

  async handle(link, f) {
    switch (f.type) {
      case FRAME.HELLO: return this.onHello(link, f);
      case FRAME.CONFIRM: return this.onConfirm(link, f);
      case FRAME.START: return this.onStart(link, f);
      case FRAME.ACK: return this.onAck(link, f);
      case FRAME.COMPLETE: return this.onComplete(f);
      default: throw violation('unexpected frame');
    }
  }

  async onHello(link, f) {
    if (link.peerHello) throw violation('second hello');
    if (f.body.role !== 'recipient') throw violation('unexpected peer role');
    link.version = this.helloFields(f.body);
    link.peerHello = f.raw;
    link.transferId = this.transferId;
    this.helloTimer.stop();
    link.transcript = await confirmTranscriptHash(link.myHello, link.peerHello);
    const mac = await confirmMac(this.confirmFields(link, 'sender'));
    if (link.dead) return;
    link.confirmSent = true;
    this.confirmTimer.start(C.CONFIRM_TIMEOUT_MS);
    await this.send(link, encodeFrame(FRAME.CONFIRM, 0, { mac: b64url(mac) }));
  }

  async onConfirm(link, f) {
    if (!link.confirmSent || link.peerConfirmed) throw violation('unexpected confirm');
    const ok = await verifyConfirmMac({ ...this.confirmFields(link, 'recipient'), mac: f.body.mac });
    if (!ok) throw new OspError('auth_failed', 'confirm mismatch');
    link.peerConfirmed = true;
    this.confirmTimer.stop();
    if (this.phase === 'finalizing' || this.phase === 'done') {
      this.rejectLink(link, 'closed', 'transfer already delivered');
      return;
    }
    const encoder = await createEncoder({
      k1: this.k1, k2: this.k2, shareId: this.shareId, recipient: this.recipient, mode: MODE_P2P,
    });
    if (link.dead) return;
    link.run = { encoder, started: false, sendNext: 0, creditLimit: 0, lastAckNext: 0, reader: null, pumping: false };
    await this.send(
      link,
      encodeFrame(FRAME.MANIFEST, 0, {
        transferId: this.transferId, run: b64url(encoder.header), recordSize: RECORD_BYTES, totalRecords: this.total,
        payloadLength: this.payloadLength, entries: [{ id: 0, firstRecord: 0, records: this.total }],
      }),
    );
  }

  onStart(link, f) {
    const run = link.run;
    if (!run || run.started) throw violation('unexpected start');
    const from = f.body.fromRecord;
    if (from >= this.total) throw violation('start beyond the last record');
    run.started = true;
    run.sendNext = from;
    run.creditLimit = from;
    run.lastAckNext = from;
    run.reader = new RecordReader(this, run.encoder, from);
    if (from > 0) {
      // A resume: the recipient accepted on an earlier channel (its ACK may have been lost with it).
      this.acceptTimer.stop();
      this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
      this.setPhase('transferring', {}, true);
    } else {
      // The recipient decides where to save; its "Enregistrer" click is bounded too.
      this.acceptTimer.start(C.ACCEPT_TIMEOUT_MS);
      this.setPhase('awaiting-accept', {}, true);
    }
  }

  onAck(link, f) {
    const run = link.run;
    if (!run?.started) throw violation('ack before start');
    const { nextNeeded: next, creditLimit: limit } = f;
    if (next < run.lastAckNext || next > run.sendNext || limit < next) throw violation('bad ack');
    run.lastAckNext = next;
    run.creditLimit = limit;
    if (next > this.acked) {
      this.acked = next;
      this.emit('progress', this.progress);
      if (this.progressTimer.armed) this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
    }
    if (next >= this.total) {
      // Every record is written on the recipient side: no recovery, no new run from now on.
      this.progressTimer.stop();
      this.acceptTimer.stop();
      this.setPhase('finalizing', { complete: false });
      return;
    }
    if (limit > 1) {
      // A credit beyond record 0 means the recipient accepted: the accept wait is over whatever the phase.
      this.acceptTimer.stop();
      if (this.phase !== 'transferring') {
        this.setPhase('transferring');
        this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
      }
    }
    this.pump(link);
  }

  onComplete(f) {
    if (this.phase !== 'finalizing' || this.complete) throw violation('unexpected complete');
    if (f.body.records !== this.total || f.body.bytes !== this.size) throw violation('complete mismatch');
    this.complete = true;
    this.setPhase('finalizing', { complete: true }, true);
    if (this.shareExpiredFlag) {
      this.finish(false);
      return;
    }
    this.finalizeTimer.start(C.FINALIZE_TIMEOUT_MS);
  }

  async pump(link) {
    const run = link.run;
    if (!run || run.pumping) return;
    run.pumping = true;
    try {
      while (!link.dead && !this.terminal && run.sendNext < this.total && run.sendNext < run.creditLimit) {
        const i = run.sendNext;
        const ct = await run.reader.get(i);
        if (link.dead || this.terminal) return;
        run.sendNext = i + 1;
        await this.send(link, encodeData(i, ct, i === this.total - 1));
      }
    } catch (err) {
      if (!link.dead) this.fail(err);
    } finally {
      run.pumping = false;
    }
  }

  async readRecord(i) {
    const start = i * RECORD_BYTES;
    const end = Math.min(this.payloadLength, start + RECORD_BYTES);
    const out = new Uint8Array(end - start);
    const h = this.head.length;
    let at = 0;
    if (start < h) {
      const part = this.head.subarray(start, Math.min(h, end));
      out.set(part, 0);
      at = part.length;
    }
    const from = Math.max(0, start - h);
    const to = end - h;
    if (to > from) {
      this.checkFile();
      let buf;
      try {
        buf = await this.file.slice(from, to).arrayBuffer();
      } catch {
        throw new OspError('file_unreadable', 'file read failed');
      }
      this.checkFile();
      if (buf.byteLength !== to - from) throw new OspError('file_unreadable', 'short read');
      out.set(new Uint8Array(buf), at);
    }
    return out;
  }

  checkFile() {
    if (this.file.size !== this.size || this.file.lastModified !== this.lastModified) {
      throw new OspError('file_unreadable', 'file changed');
    }
  }

  acceptsLinks() {
    return this.phase !== 'done';
  }

  /** ABORT for one link only: the transfer itself goes on (finalizing). */
  rejectLink(link, code, msg) {
    link.dead = true;
    link.pipe.send(encodeFrame(FRAME.ABORT, 0, { code, msg })).catch(() => {});
    this.clock.setTimeout(() => link.pipe.close('rejected'), C.ABORT_CLOSE_DELAY_MS);
  }

  onLinkLost(reason) {
    if (this.phase === 'finalizing') {
      // No recovery once every record is written; wait for the recipient's ack (signaling `done`).
      if (!this.complete) this.finalizeTimer.start(C.FINALIZE_TIMEOUT_MS);
      return;
    }
    this.emit('lost', { reason });
  }

  onFinalizeTimeout() {
    if (this.phase === 'done') return;
    if (this.complete) this.deliveredClose();
    else this.abort('timeout', 'no completion');
  }

  /** §3.3 step 8 (b): COMPLETE received but no valid `done` within 60 s → close the share as delivered. */
  async deliveredClose() {
    this.deliveredSent = true;
    let res = null;
    try {
      res = await this.closeDelivered?.();
    } catch {
      res = null;
    }
    if (this.phase === 'done') return;
    if (res && !res.changed && res.status === 'exhausted') this.finish(true);
    else this.finish(false, 'ack_missing');
  }

  /** Signaling `done{ackToken}`: only a recipient holding K1 ‖ K2 that finished can produce it (§2.9). */
  async signalDone(ackToken) {
    if (this.phase === 'done') return true;
    let ok = false;
    try {
      const got = unb64url(ackToken);
      ok = equalBytes(got, await deriveAckToken(this.k1, this.k2, this.shareId));
    } catch {
      ok = false;
    }
    if (!ok) {
      this.emit('note', 'ack_mismatch');
      return false;
    }
    this.finish(true);
    return true;
  }

  /** Signaling `closed{reason:'expired'}` (§4.12): a running transfer may finish, nothing else starts. */
  shareExpired() {
    this.shareExpiredFlag = true;
    if (this.phase === 'finalizing' && this.complete) this.finish(false);
    else if (this.phase !== 'transferring' && this.phase !== 'finalizing') this.abort('closed', 'share expired');
  }

  /** Signaling `claimed`: the recipient now holds K2, so its CONFIRM is due; restart the wait (§3.3 step 2). */
  claimed() {
    const link = this.link;
    if (link && !link.dead && link.confirmSent && !link.peerConfirmed) this.confirmTimer.start(C.CONFIRM_TIMEOUT_MS);
  }

  finish(acked, code) {
    if (this.phase === 'done') return;
    this.terminal = true;
    this.stopTimers();
    const link = this.link;
    if (link && !link.dead) {
      link.dead = true;
      link.pipe.close('done');
    }
    this.setPhase('done', { acked });
    this.emit('done', code ? { acked, code } : { acked });
  }

  stopTimers() {
    super.stopTimers();
    this.finalizeTimer.stop();
    this.acceptTimer.stop();
  }
}

// ---------------------------------------------------------------- recipient

class RecipientEndpoint extends Endpoint {
  constructor(opts) {
    super('recipient', opts);
    this.declaredSize = Number(opts.declaredSize);
    this.claimFn = opts.claim;
    this.openSinkFn = opts.openSink;
    this.postAckFn = opts.postAck;
    this.recipient = opts.recipient ?? null; // E, from the claim
    this.sinkKind = opts.sinkKind ?? null;
    this.claiming = null;
    this.transferId = null;
    this.first = null; // values of the first MANIFEST of this transfer
    this.runs = new Set(); // random parts of every run header seen
    this.meta = null; // authenticated container head
    this.headLength = 0;
    this.pt0 = null; // record 0's content bytes, kept until accept()
    this.offered = false;
    this.accepting = false;
    this.accepted = false;
    this.sink = null;
    this.sinkClosed = false;
    this.nextNeeded = 0; // records written to the sink
    this.written = 0; // content bytes written
    this.unacked = 0;
    this.finalizing = false;
    this.finalizeFailed = false; // finalize() itself failed: its abort must go through
    this.ackTimer = new Timer(this.clock, () => this.flushAck());
    this.acceptTimer = new Timer(this.clock, () => this.abort('timeout', 'accept timeout'));
  }

  helloBody() {
    return { proto: 'OSP', vmin: C.OSP_VERSION, vmax: C.OSP_VERSION, role: 'recipient', caps: [], rand: b64url(randomBytes(16)) };
  }

  get hasKey() {
    return this.k2 !== null;
  }

  get progress() {
    return {
      bytes: this.written, total: this.meta?.size ?? this.declaredSize, records: this.nextNeeded,
      totalRecords: this.first?.totalRecords ?? 0,
    };
  }

  acceptsLinks() {
    return !this.finalizing;
  }

  async handle(link, f) {
    switch (f.type) {
      case FRAME.HELLO: return this.onHello(link, f);
      case FRAME.CONFIRM: return this.onConfirm(link, f);
      case FRAME.MANIFEST: return this.onManifest(link, f);
      case FRAME.DATA: return this.onData(link, f);
      default: throw violation('unexpected frame');
    }
  }

  async onHello(link, f) {
    if (link.peerHello) throw violation('second hello');
    if (f.body.role !== 'sender') throw violation('unexpected peer role');
    link.version = this.helloFields(f.body);
    if (this.transferId && f.body.transferId !== this.transferId) throw violation('transfer id changed');
    this.transferId = f.body.transferId;
    link.transferId = f.body.transferId;
    link.peerHello = f.raw;
    this.helloTimer.stop();
    link.transcript = await confirmTranscriptHash(link.peerHello, link.myHello);
    if (this.k2) {
      await this.sendConfirm(link);
      return;
    }
    if (!this.offered) this.setPhase('claiming');
    this.ensureKey(link);
  }

  /** K2 comes from the claim, made once per transfer, only after a live sender said HELLO (§3.3 step 2). */
  ensureKey(link) {
    if (!this.claiming) {
      this.claiming = Promise.resolve()
        .then(() => this.claimFn())
        .then((r) => {
          if (!(r?.k2 instanceof Uint8Array) || r.k2.length !== 32 || typeof r.recipient !== 'string') {
            throw new EngineError('claim_failed');
          }
          this.k2 = r.k2;
          this.recipient = r.recipient;
          this.emit('key');
        });
    }
    this.claiming.then(
      () => {
        if (link === this.link && !link.dead && !link.confirmSent) this.enqueue(link, () => this.sendConfirm(link));
      },
      (err) => this.onClaimError(err),
    );
  }

  onClaimError(err) {
    if (this.terminal) return;
    if (err?.code === 'switched') {
      // The sender's fallback upload won the race: the share is in server mode now (§3.3 step 2).
      this.terminal = true;
      this.stopTimers();
      this.dropLink('switched');
      this.setPhase('switched');
      this.emit('switched');
      return;
    }
    this.abort('claim_failed', 'claim failed', toEngineError(err, 'claim_failed'));
  }

  async sendConfirm(link) {
    if (link.confirmSent || link.dead) return;
    const mac = await confirmMac(this.confirmFields(link, 'recipient'));
    if (link.dead) return;
    link.confirmSent = true;
    if (!this.offered) this.setPhase('confirming');
    this.confirmTimer.start(C.CONFIRM_TIMEOUT_MS);
    await this.send(link, encodeFrame(FRAME.CONFIRM, 0, { mac: b64url(mac) }));
    if (link.earlyConfirm) {
      const early = link.earlyConfirm;
      link.earlyConfirm = null;
      await this.verifyPeerConfirm(link, early);
    }
  }

  async onConfirm(link, f) {
    if (!link.peerHello || link.peerConfirmed) throw violation('unexpected confirm');
    if (!link.confirmSent) {
      // The sender confirms as soon as it has both HELLOs; we may still be claiming K2. Keep one.
      if (link.earlyConfirm) throw violation('second early confirm');
      link.earlyConfirm = f;
      return;
    }
    await this.verifyPeerConfirm(link, f);
  }

  async verifyPeerConfirm(link, f) {
    const ok = await verifyConfirmMac({ ...this.confirmFields(link, 'sender'), mac: f.body.mac });
    if (!ok) throw new OspError('auth_failed', 'confirm mismatch');
    link.peerConfirmed = true;
    this.confirmTimer.stop();
  }

  async onManifest(link, f) {
    if (!link.peerConfirmed || link.run) throw violation('unexpected manifest');
    const m = f.body;
    if (m.transferId !== link.transferId || m.recordSize !== RECORD_BYTES) throw violation('manifest mismatch');
    if (this.first) {
      if (m.payloadLength !== this.first.payloadLength || m.totalRecords !== this.first.totalRecords) {
        throw new OspError('size_mismatch', 'manifest changed');
      }
    } else {
      if (m.totalRecords !== recordCount(m.payloadLength)) throw new OspError('size_mismatch', 'record count mismatch');
      this.first = { payloadLength: m.payloadLength, totalRecords: m.totalRecords };
    }
    const header = unb64url(m.run);
    // A run header reused with restarted record indices would reuse GCM nonces under one key.
    const runId = hex(header.subarray(8));
    if (this.runs.has(runId)) throw violation('run header reused');
    this.runs.add(runId);
    const from = this.accepted ? this.nextNeeded : 0;
    let decoder;
    try {
      decoder = await createDecoder({
        k1: this.k1, k2: this.k2, shareId: this.shareId, recipient: this.recipient, mode: MODE_P2P, header,
        startIndex: from,
      });
    } catch {
      throw violation('bad run header');
    }
    if (link.dead) return;
    link.run = { decoder, expected: from, granted: 0 };
    await this.send(link, encodeFrame(FRAME.START, 0, { fromRecord: from }));
    this.sendAck(link);
    if (this.accepted) {
      this.setPhase('transferring', {}, true);
    } else if (this.offered) {
      this.setPhase('ready', this.offerDetail(), true);
    }
  }

  offerDetail() {
    const detail = { name: this.meta.name, size: this.meta.size, mime: this.meta.mime, sink: this.sinkKind };
    if (this.meta.itemBundle) detail.itemBundle = true;
    return detail;
  }

  /** ACK{nextNeeded, creditLimit}. Before the "Enregistrer" click the credit is 1 (record 0 only). */
  sendAck(link, final = false) {
    const run = link?.run;
    if (!run || link.dead) return;
    this.unacked = 0;
    this.ackTimer.stop();
    // Never acknowledge a record this run has not delivered yet (a record 0 written from an earlier run).
    const next = Math.min(this.nextNeeded, run.expected);
    let limit;
    if (final) limit = this.first.totalRecords;
    else if (this.accepted) limit = Math.min(this.nextNeeded + C.CREDIT_WINDOW, U32_MAX);
    else limit = 1;
    run.granted = Math.max(run.granted, limit);
    this.send(link, encodeAck(next, limit));
  }

  flushAck() {
    if (this.unacked > 0) this.sendAck(this.link);
  }

  async onData(link, f) {
    const run = link.run;
    if (!run) throw violation('data before start');
    const total = this.first.totalRecords;
    const i = f.index;
    if (i >= total) throw new OspError('integrity', 'record index beyond the end');
    if (i !== run.expected || i >= run.granted) throw violation('unexpected record index');
    const final = i === total - 1;
    if (f.final !== final) throw violation('final flag mismatch');
    run.expected = i + 1;
    // `final` comes from the authenticated MANIFEST, never from the transport.
    const pt = await run.decoder.open(i, f.ciphertext, final);
    if (final) {
      run.decoder.finish();
      if (pt.length !== this.first.payloadLength - (total - 1) * RECORD_BYTES) {
        throw new OspError('size_mismatch', 'final record length');
      }
    }
    if (i === 0) {
      await this.onRecordZero(pt);
      return;
    }
    if (i < this.nextNeeded) return; // already written
    if (!this.accepted) throw violation('data before accept');
    if (this.written + pt.length > this.meta.size) throw new OspError('size_mismatch', 'more data than declared');
    await this.writeContent(pt);
    this.nextNeeded = i + 1;
    this.emit('progress', this.progress);
    if (final) {
      await this.finalize();
      return;
    }
    this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
    if (++this.unacked >= C.ACK_EVERY) this.sendAck(this.link);
    else if (!this.ackTimer.armed) this.ackTimer.start(C.ACK_TIMER_MS);
  }

  async onRecordZero(pt) {
    if (this.meta) {
      // A fresh run after a lost channel re-sends record 0: same authenticated content, offered already.
      if (!this.accepted) this.pt0 = pt.subarray(this.headLength);
      return;
    }
    let head;
    try {
      head = parseContainerHead(pt);
    } catch {
      throw new OspError('integrity', 'bad container head');
    }
    const { meta, headLength } = head;
    const inline = Object.hasOwn(INLINE_MAX_BYTES, meta.type);
    if (meta.type !== 'file' && !inline) throw new OspError('integrity', 'unknown container type');
    if (meta.size !== this.declaredSize || this.first.payloadLength !== headLength + meta.size) {
      throw new OspError('size_mismatch', 'declared size mismatch');
    }
    if (inline) {
      if (meta.size > INLINE_MAX_BYTES[meta.type]) throw new OspError('size_mismatch', 'inline content over its cap');
      this.meta = { type: meta.type, size: meta.size };
      this.headLength = headLength;
      return this.receiveInline(pt.subarray(headLength));
    }
    this.meta = { type: 'file', name: meta.name, size: meta.size, mime: meta.mime };
    if (meta.itemBundle === true) this.meta.itemBundle = true; // AMENDMENT-item §2: the page shows the bundle notice
    this.headLength = headLength;
    this.pt0 = pt.subarray(headLength);
    this.offered = true;
    this.progressTimer.stop();
    this.acceptTimer.start(C.ACCEPT_TIMEOUT_MS);
    this.setPhase('ready', this.offerDetail());
    const { type, ...offer } = this.meta;
    this.emit('offer', offer);
  }

  /**
   * A `text` or `item` container (r5): nothing to save, so no click. The content goes into a memory sink bounded by
   * the declared size and is handed to the page on `done`; the regular credit window follows record 0 at once.
   */
  async receiveInline(content0) {
    this.offered = true;
    this.sink = openContentSink(this.meta.size);
    this.sinkKind = this.sink.kind;
    this.accepted = true;
    this.progressTimer.stop();
    this.emit('sink', this.sinkKind);
    await this.writeContent(content0);
    this.nextNeeded = 1;
    this.emit('progress', this.progress);
    if (this.first.totalRecords === 1) {
      await this.finalize();
      return;
    }
    this.setPhase('transferring');
    this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
    if (this.link && !this.link.dead) this.sendAck(this.link);
  }

  /**
   * The "Enregistrer" click. MUST be called synchronously from the click handler: `openSink` runs before any await
   * (showSaveFilePicker needs the user activation). Resolves once the sink is open; `picker_cancelled` rejects and
   * leaves the offer in place.
   */
  accept() {
    if (this.terminal || this.phase !== 'ready' || this.accepting || this.accepted) {
      return Promise.reject(new EngineError('state', { fatal: false }));
    }
    this.accepting = true;
    let opening;
    try {
      opening = Promise.resolve(this.openSinkFn(this.meta));
    } catch (err) {
      opening = Promise.reject(err);
    }
    return this.afterSinkOpen(opening);
  }

  async afterSinkOpen(opening) {
    let sink;
    try {
      sink = await opening;
    } catch (err) {
      this.accepting = false;
      const e = toEngineError(err, 'sink_error');
      if (e.code !== 'picker_cancelled') this.abort(C.ABORT_CODES.includes(e.code) ? e.code : 'sink_error', 'sink open failed', e);
      throw e;
    }
    if (this.terminal) {
      sink.abort?.('closed')?.catch?.(() => {});
      throw new EngineError(this.abortCode ?? 'closed');
    }
    this.sink = sink;
    this.sinkKind = sink.kind ?? this.sinkKind;
    this.accepted = true;
    this.accepting = false;
    this.acceptTimer.stop();
    this.emit('sink', this.sinkKind);
    this.enqueue(null, async () => {
      const pt0 = this.pt0;
      this.pt0 = null;
      await this.writeContent(pt0);
      this.nextNeeded = 1;
      this.emit('progress', this.progress);
      if (this.first.totalRecords === 1) {
        await this.finalize();
        return;
      }
      this.setPhase('transferring');
      this.progressTimer.start(C.PROGRESS_TIMEOUT_MS);
      if (this.link && !this.link.dead) this.sendAck(this.link);
    });
  }

  async writeContent(pt) {
    if (!pt || pt.length === 0) return;
    try {
      await this.sink.write(pt);
    } catch (err) {
      throw sinkFailure(err);
    }
    this.written += pt.length;
  }

  /** §3.3 step 8: ACK{N,N} first (the sender stops waiting), then commit the file, COMPLETE, and the read ack. */
  async finalize() {
    this.finalizing = true;
    this.progressTimer.stop();
    this.ackTimer.stop();
    this.setPhase('finalizing');
    const total = this.first.totalRecords;
    // In-band completion only on a run that delivered every record (else signaling `done` tells the sender).
    const link = this.link;
    const inBand = link && !link.dead && link.run?.expected === total;
    if (inBand) this.sendAck(link, true);
    if (this.written !== this.meta.size) {
      this.finalizeFailed = true;
      throw new OspError('size_mismatch', 'size differs at the end');
    }
    let result;
    try {
      result = await this.sink.close();
    } catch (err) {
      this.finalizeFailed = true;
      throw sinkFailure(err);
    }
    if (this.meta.type === 'item') {
      // A malformed item is never acknowledged: the read is not burnt on content the page cannot show.
      try {
        parseItem(result.content);
      } catch {
        this.finalizeFailed = true;
        throw new OspError('integrity', 'bad item');
      }
    }
    this.sinkClosed = true;
    if (this.terminal) return; // never an ack or `done` after an abort
    if (inBand && link === this.link && !link.dead) {
      await this.send(link, encodeFrame(FRAME.COMPLETE, 0, { records: total, bytes: this.meta.size }));
    }
    const token = b64url(await deriveAckToken(this.k1, this.k2, this.shareId));
    let acked = false;
    for (let attempt = 0; ; attempt++) {
      try {
        await this.postAckFn(token);
        acked = true;
        break;
      } catch (err) {
        const retry = err?.status === 0 || err?.status >= 500;
        if (!retry || attempt >= C.ACK_RETRY_DELAYS_MS.length) break;
        await sleep(this.clock, C.ACK_RETRY_DELAYS_MS[attempt]);
      }
    }
    this.terminal = true;
    this.stopTimers();
    this.setPhase('done');
    const out = { type: this.meta.type, name: this.meta.name, size: this.meta.size, sink: this.sinkKind, acked };
    if (result?.url) out.url = result.url;
    if (result?.content) out.content = result.content;
    this.emit('done', out);
  }

  onLinkLost(reason) {
    if (this.finalizing) return;
    this.ackTimer.stop();
    this.emit('lost', { reason });
  }

  peerAborted(link, code) {
    if (this.finalizing && !this.terminal) {
      // Every record is written and verified: finish locally whatever the sender says.
      if (link && !link.dead) {
        link.dead = true;
        link.pipe.close('peer_abort');
      }
      return;
    }
    super.peerAborted(link, code);
  }

  /**
   * Once every record is written and verified (`finalizing`), only finalize()'s own failures (size, sink.close())
   * abort: a session end, a lost-channel timer or a cancel must not delete a complete file while it is committed.
   */
  abort(code, msg, cause) {
    if (this.sinkClosed || (this.finalizing && !this.finalizeFailed)) return;
    super.abort(code, msg, cause);
  }

  /** Signaling `closed{reason:'expired'}`: a running transfer may finish; its ack will be refused (§4.12). */
  shareExpired() {
    if (this.phase !== 'transferring' && this.phase !== 'finalizing') this.abort('closed', 'share expired');
  }

  cleanup() {
    this.pt0 = null;
    this.ackTimer.stop();
    this.acceptTimer.stop();
    if (this.sink && !this.sinkClosed) {
      Promise.resolve()
        .then(() => this.sink.abort('incomplete'))
        .then((r) => this.emit('sinkAborted', r ?? {}), () => this.emit('sinkAborted', {}));
    }
  }

  stopTimers() {
    super.stopTimers();
    this.ackTimer.stop();
    this.acceptTimer.stop();
  }
}

/**
 * Sender side of one transfer.
 * @param {object} opts
 * @param {File|{size:number,lastModified:number,name:string,type:string,slice:Function}} opts.file
 * @param {Uint8Array} opts.k1 @param {Uint8Array} opts.k2 @param {string} opts.shareId
 * @param {string} opts.recipient   recipient address (normalized inside the run key)
 * @param {Uint8Array} [opts.head]   packed container head of a `text`/`item` container whose content is `opts.file`
 *        (r5); absent → a `file` container head built from `opts.file`
 * @param {string} [opts.transferId] 32 hex; constant for a sender session
 * @param {() => Promise<{status:string, changed:boolean}>} [opts.closeDelivered]   REST close `delivered` (§5.10)
 * @param {() => string} [opts.giveUpCode]   'timeout' | 'relay_unavailable'
 * @param {{now, setTimeout, clearTimeout}} [opts.clock]
 * @param {object} [opts.on]  state(phase, detail), progress(p), abort({code, by, error?}), lost({reason}),
 *                            done({acked, code?}), note(code)
 */
export function runSender(opts) {
  return new SenderEndpoint(opts);
}

/**
 * Recipient side of one transfer.
 * @param {object} opts
 * @param {Uint8Array} opts.k1 @param {string} opts.shareId
 * @param {number} opts.declaredSize   `/meta.size`
 * @param {() => Promise<{k2: Uint8Array, recipient: string}>} opts.claim   throws EngineError('switched') when the
 *        share answered in server mode
 * @param {(meta) => Promise<Sink>} opts.openSink   called synchronously from accept() (`file` containers only)
 * @param {(ackTokenB64url: string) => Promise<void>} opts.postAck
 * @param {string} [opts.sinkKind]   the planned sink, reported with the offer
 * @param {object} [opts.on]  state, progress, offer(meta), abort, lost, done({name,size,sink,url?,acked}), switched,
 *                            key, sink(kind), sinkAborted({leftEmptyFile?}); `done` carries `type` and, for a
 *                            `text`/`item` container (r5, no offer, no accept()), `content` (Uint8Array)
 */
export function runRecipient(opts) {
  return new RecipientEndpoint(opts);
}
