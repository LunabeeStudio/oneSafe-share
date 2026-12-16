// Signaling WebSocket client (oneSafe6_common/share-protocol/SPEC.md §4.2, §4.8, §9.3): versioned envelope, first-frame hello, per-direction
// `seq`, reconnect with backoff, and the REST probe that turns a lasting refusal into a final state. No DOM access at
// module level (the WebSocket class, URL and clock can be injected for tests).

import * as C from './constants.js';

// Close codes after which the client reconnects (anything else is final).
const RECONNECT_CODES = new Set([1001, 1005, 1006, 1011, 1012, 1013]);
const BUILD_RE = /^[A-Za-z0-9._-]{1,64}$/;
const OPEN = 1;
const enc = new TextEncoder();

const systemClock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h),
};

const timeOf = (d) => (d == null ? null : d instanceof Date ? d.getTime() : typeof d === 'number' ? d : Date.parse(d));

/**
 * @param {object} opts
 * @param {string} opts.path   '/api/shares/<id>/signal' | '/api/verifications/<nonce>/signal'
 * @param {object} opts.hello   sender {secret} | recipient {}
 * @param {string} opts.build   /api/config.build
 * @param {() => Promise<null|{code:number, reason:string}>} [opts.probe]   REST probe after every 3 consecutive attempts
 *        that never opened; a non-null verdict ends the connection with that code/reason
 * @param {Date|string|number|null} [opts.deadline]   recipient, unclaimed: no reconnect after it (→ 4408 'deadline')
 * @param {(t: string, b: object) => void} opts.onMessage
 * @param {(state: 'connecting'|'open'|'reconnecting'|'closed', info: {code?, reason?}) => void} opts.onState
 * @param {(code: number, reason: string) => boolean} [opts.retryCode]   extra codes to keep retrying at the 15 s cap
 *        (the sender uses it for 4426)
 */
export function connectSignal({
  path, hello, build, probe, deadline, onMessage, onState, retryCode, url, WebSocketImpl, clock = systemClock,
  random = Math.random,
}) {
  const target = url ?? `${globalThis.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${globalThis.location.host}${path}`;
  const WS = WebSocketImpl ?? globalThis.WebSocket;
  const buildId = typeof build === 'string' && BUILD_RE.test(build) ? build : 'unknown';
  let ws = null;
  let state = 'connecting';
  let ended = false;
  let ready = false; // `welcome` received on the current socket
  let outSeq = 0;
  let inSeq = -1;
  let attempt = 0;
  let failedOpens = 0;
  let timer = null;
  let deadlineAt = timeOf(deadline);

  const setState = (s, info = {}) => {
    state = s;
    onState?.(s, info);
  };

  function raw(t, b) {
    const text = JSON.stringify({ sig: C.SIG_VERSION, build: buildId, seq: outSeq, t, b });
    if (enc.encode(text).length > C.ENVELOPE_MAX_BYTES) return false; // the server would close with 4400
    try {
      ws.send(text);
    } catch {
      return false;
    }
    outSeq++;
    return true;
  }

  function open() {
    if (ended) return;
    let sock;
    try {
      sock = new WS(target);
    } catch {
      closedWith(1006, 'unavailable', false);
      return;
    }
    let opened = false;
    ws = sock;
    outSeq = 0;
    inSeq = -1;
    ready = false;
    sock.onopen = () => {
      if (sock !== ws) return;
      opened = true;
      failedOpens = 0;
      raw('hello', hello ?? {});
    };
    sock.onmessage = (ev) => {
      if (sock === ws) handle(ev.data);
    };
    sock.onclose = (ev) => {
      if (sock !== ws) return;
      ws = null;
      ready = false;
      closedWith(ev.code, ev.reason || '', opened);
    };
    sock.onerror = () => {}; // a close event follows
  }

  function handle(data) {
    if (typeof data !== 'string') return;
    let m;
    try {
      m = JSON.parse(data);
    } catch {
      return;
    }
    if (!m || typeof m !== 'object' || typeof m.t !== 'string' || !Number.isSafeInteger(m.seq)) return;
    if (m.seq <= inSeq) return; // replayed or reordered
    inSeq = m.seq;
    const b = m.b && typeof m.b === 'object' && !Array.isArray(m.b) ? m.b : {};
    if (m.t === 'welcome' && !ready) {
      ready = true;
      attempt = 0;
      setState('open');
    }
    onMessage?.(m.t, b);
  }

  async function closedWith(code, reason, opened) {
    if (ended) return;
    const extra = !RECONNECT_CODES.has(code) && retryCode?.(code, reason) === true;
    if (!RECONNECT_CODES.has(code) && !extra) {
      finish(code, reason);
      return;
    }
    if (deadlineAt !== null && clock.now() >= deadlineAt) {
      finish(4408, 'deadline');
      return;
    }
    if (!opened) {
      failedOpens++;
      if (probe && failedOpens % C.PROBE_EVERY_FAILED_OPENS === 0) {
        let verdict = null;
        try {
          verdict = await probe();
        } catch {
          verdict = null;
        }
        if (ended) return;
        if (verdict) {
          finish(verdict.code, verdict.reason);
          return;
        }
      }
    }
    const delays = C.RECONNECT_DELAYS_MS;
    const base = extra ? delays[delays.length - 1] : delays[Math.min(attempt, delays.length - 1)];
    attempt++;
    const delay = Math.round(base * (1 + (random() * 2 - 1) * C.RECONNECT_JITTER));
    setState('reconnecting', { code, reason });
    timer = clock.setTimeout(() => {
      timer = null;
      open();
    }, delay);
  }

  function finish(code, reason) {
    ended = true;
    ready = false;
    if (timer) clock.clearTimeout(timer);
    timer = null;
    setState('closed', { code, reason });
  }

  open();

  return {
    get state() {
      return state;
    },
    get ready() {
      return ready;
    },
    /** Sends one message once `welcome` arrived on the current socket; returns false when it could not be sent. */
    send(t, b = {}) {
      if (ended || !ready || !ws || ws.readyState !== OPEN) return false;
      return raw(t, b);
    },
    setDeadline(d) {
      deadlineAt = timeOf(d);
    },
    /** Ends the connection for good, without a state callback. */
    close() {
      if (ended) return;
      ended = true;
      ready = false;
      if (timer) clock.clearTimeout(timer);
      timer = null;
      const sock = ws;
      ws = null;
      try {
        sock?.close(1000);
      } catch {
        // already closing
      }
      state = 'closed';
    },
  };
}
