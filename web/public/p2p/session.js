// Direct-mode sessions, the entry points of the UI (oneSafe6_common/share-protocol/SPEC.md §9.6). A session ties together the REST calls
// (api.js), the signaling socket (signal.js), one PeerConnection per generation (pipe-webrtc.js), the OSP engine
// (osp.js) and, for the recipient, the sink (sinks.js). It owns recovery: tier 1 (ICE restart on the same
// PeerConnection) and tier 2 (a new PeerConnection; the engine resumes from the recipient's last written record).
//
// Ordering (§1.2): the sender creates its RTCPeerConnection only on `peer-ready`, i.e. once a DKIM-verified recipient
// joined, so no IP address leaves either browser before the proof.

import {
  ackCommitment, b64, b64url, encryptStored, hex, newShareKeys, normalizeRecipient, packContainerHead, randomBytes,
  unb64url,
} from '../crypto.js';
import { t } from '../i18n.js';
import * as api from './api.js';
import * as C from './constants.js';
import { EngineError } from './errors.js';
import { runRecipient, runSender } from './osp.js';
import { createPeer } from './pipe-webrtc.js';
import { connectSignal } from './signal.js';
import { clientClass, openSink, probeSink } from './sinks.js';

const MARKER_KEY = 'oss.p2p.sender';
const ACTIVE_SENDER = new Set(['connecting', 'awaiting-accept', 'transferring', 'reconnecting', 'finalizing']);

// ---------------------------------------------------------------- helpers

function storage(kind) {
  try {
    return globalThis[kind] ?? null;
  } catch {
    return null; // blocked site data
  }
}

function readMarker() {
  try {
    const raw = storage('sessionStorage')?.getItem(MARKER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeMarker(value) {
  try {
    storage('sessionStorage')?.setItem(MARKER_KEY, JSON.stringify(value));
  } catch {
    // without storage there is simply no reload marker
  }
}

function removeMarker() {
  try {
    storage('sessionStorage')?.removeItem(MARKER_KEY);
  } catch {
    // storage unavailable
  }
}

function caller(on) {
  return (name, ...args) => {
    const fn = on?.[name];
    if (!fn) return;
    try {
      fn(...args);
    } catch (err) {
      queueMicrotask(() => {
        throw err; // a UI handler bug must surface without breaking the session
      });
    }
  };
}

/** Bytes, EWMA rate over 1 s samples (α = 0.2) and ETA for the `progress` event (§9.6). */
class ProgressMeter {
  constructor() {
    this.bytes = 0;
    this.total = 0;
    this.rate = 0;
    this.sampleBytes = 0;
    this.sampleAt = 0;
  }

  set(bytes, total) {
    this.bytes = bytes;
    this.total = total;
    if (!this.sampleAt) {
      this.sampleAt = Date.now();
      this.sampleBytes = bytes;
    }
  }

  tick() {
    const now = Date.now();
    if (!this.sampleAt) return;
    const dt = now - this.sampleAt;
    if (dt < 900) return;
    const instant = ((this.bytes - this.sampleBytes) * 1000) / dt;
    this.rate = this.rate ? 0.2 * instant + 0.8 * this.rate : instant;
    this.sampleAt = now;
    this.sampleBytes = this.bytes;
  }

  snapshot(path) {
    const left = Math.max(0, this.total - this.bytes);
    return {
      bytes: this.bytes, total: this.total, rate: Math.round(this.rate),
      eta: this.rate > 0 ? Math.ceil(left / this.rate) : null, path: path ?? 'unknown',
    };
  }
}

/** The TURN credentials of the current pairing, refreshed on demand before a restart or rebuild (§3.5, §4.13). */
class TurnState {
  constructor() {
    this.creds = null;
    this.waiters = [];
  }

  set(b) {
    const ttl = Number(b?.ttl);
    this.creds = {
      iceServers: Array.isArray(b?.iceServers) ? b.iceServers : [],
      expiresAt: Date.now() + (Number.isFinite(ttl) ? ttl : 0) * 1000,
      relay: b?.relay === true,
    };
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) w();
  }

  get iceServers() {
    return this.creds?.iceServers ?? [];
  }

  async refreshIfNeeded(sig) {
    if (this.creds && this.creds.expiresAt - Date.now() >= C.TURN_REFRESH_MARGIN_S * 1000) return;
    if (!sig.send('turn-refresh', {})) return;
    await new Promise((resolve) => {
      const t = setTimeout(resolve, C.TURN_REFRESH_WAIT_MS);
      this.waiters.push(() => {
        clearTimeout(t);
        resolve();
      });
    });
  }
}

function reportBody({ outcome, code, path, bytesDone, startedAt, resumes, iceRestarts, sink }) {
  const body = {
    outcome, path: path ?? 'unknown', bytesDone: Math.max(0, Math.floor(bytesDone || 0)),
    durationMs: startedAt ? Math.max(0, Date.now() - startedAt) : 0, resumes, iceRestarts, client: clientClass(),
  };
  if (code && C.REPORT_CODES.includes(code)) body.code = code;
  if (sink) body.sink = sink;
  return body;
}

// ---------------------------------------------------------------- sender

/**
 * Creates a Direct share for `file`, or for `text` (a string, r5: a `text` container, ≤ the server-mode limit), and
 * keeps it alive while this page is open.
 * Rejects with EngineError (server `error` text as message) if the creation fails.
 */
export async function startSenderSession({
  file: fileIn, text, recipient, senderName, senderEmail, ttlHours, config, on = {},
}) {
  let file = fileIn;
  let head = null; // a `text` container head; null for a file
  if (typeof text === 'string') {
    const bytes = new TextEncoder().encode(text);
    if (bytes.length > C.SERVER_MAX_BYTES) throw new EngineError('state');
    file = new Blob([bytes]);
    head = packContainerHead({ type: 'text', size: bytes.length });
  }
  if (!file || typeof file.size !== 'number' || typeof file.slice !== 'function') throw new EngineError('state');
  const emit = caller(on);
  let state = 'creating';
  let detail = {};
  const setState = (s, d = {}) => {
    state = s;
    detail = d;
    emit('state', s, d);
  };
  setState('creating');

  const { shareId, k1, k2 } = newShareKeys();
  const normalized = normalizeRecipient(recipient);
  const declaredSize = file.size;
  const lastModified = file.lastModified;
  const created = await api.createP2PShare({
    mode: 'p2p', shareId, recipientEmail: normalized, senderEmail: senderEmail || undefined,
    senderName: senderName || undefined, k2: b64(k2), ackCommit: b64(await ackCommitment(k1, k2, shareId)), ttlHours,
    declaredSize, client: clientClass(),
  });
  const { senderSecret, cancelToken } = created;
  const transferId = hex(randomBytes(16));
  const meter = new ProgressMeter();
  const turn = new TurnState();

  let terminal = false;
  let engine = null;
  let engineSession = null; // `peer-ready` session the engine serves
  let failedSession = null;
  let authFailed = false;
  let peer = null;
  let gen = 0;
  let attempts = 0; // tier-2 rebuilds of the current transfer
  let rebuilding = false; // a rebuild waits for TURN credentials: one channel loss counts once
  let resumes = 0;
  let iceRestarts = 0;
  let iceFailedOnce = false;
  let awaitingTurn = false;
  let turnTimer = null;
  let connectTimer = null;
  let tier1Timer = null;
  let ticker = null;
  let path = 'unknown';
  let startedAt = 0;
  let deliveredClose = false; // this page sent the `delivered` close
  let noteCode = null;
  let reported = new Set();
  let reloadNoted = false;
  let suppressUntil = 0;

  // ------------------------------------------------ exit machinery (armed while the share is live)

  const onBeforeUnload = (e) => {
    if (Date.now() < suppressUntil) return;
    e.preventDefault();
    e.returnValue = '';
  };
  const onPageHide = () => {
    if (terminal) return;
    sig.send('bye', { reason: 'pagehide' });
    api.beaconClose(shareId, { senderSecret, reason: 'pagehide' });
  };
  const onPageShow = (e) => {
    if (e.persisted && !terminal) end('closed', { reason: 'sender_bye' });
  };
  let armed = false;
  function arm() {
    armed = true;
    writeMarker({ shareId, cancelToken, recipient: normalized });
    addEventListener('beforeunload', onBeforeUnload);
    addEventListener('pagehide', onPageHide);
    addEventListener('pageshow', onPageShow);
  }
  function disarm() {
    if (!armed) return;
    armed = false;
    removeMarker();
    removeEventListener('beforeunload', onBeforeUnload);
    removeEventListener('pagehide', onPageHide);
    removeEventListener('pageshow', onPageShow);
  }

  // ------------------------------------------------ helpers

  const fallbackPossible = () => declaredSize <= C.SERVER_MAX_BYTES && !authFailed;
  const canFallback = () => !terminal && state === 'failed' && fallbackPossible();
  const giveUpCode = () => (iceFailedOnce && turn.creds && !turn.creds.relay ? 'relay_unavailable' : 'timeout');
  const engineLive = () => engine && !engine.terminal;

  function clearTimers() {
    clearTimeout(turnTimer);
    clearTimeout(connectTimer);
    clearTimeout(tier1Timer);
    turnTimer = connectTimer = tier1Timer = null;
  }

  function startTicker() {
    if (ticker) return;
    ticker = setInterval(() => {
      meter.tick();
      emit('progress', meter.snapshot(path));
    }, 1000);
  }

  function stopTicker() {
    clearInterval(ticker);
    ticker = null;
  }

  function report(outcome, code) {
    if (reported.has(outcome)) return;
    reported.add(outcome);
    sig.send('report', reportBody({ outcome, code, path, bytesDone: meter.bytes, startedAt, resumes, iceRestarts }));
  }

  function setPath(type) {
    if (type === path) return;
    path = type;
    sig.send('path', { type });
    emit('progress', meter.snapshot(path));
  }

  /** The PeerConnection is gone: the server stops counting this room on a relay (§4.9). */
  function clearPath() {
    if (path === 'unknown') return;
    path = 'unknown';
    sig.send('path', { type: 'none' });
  }

  /** The server forgets the path at every pairing (§4.9): re-report the one of a channel that is still up. */
  function resendPath() {
    if (path !== 'unknown' && peer?.pipe && !peer.pipe.closed) sig.send('path', { type: path });
  }

  function closePeer(reason) {
    const p = peer;
    peer = null;
    if (p) clearPath();
    p?.close(reason);
  }

  /** Back from `reconnecting` to what the engine is doing. */
  function restoreState() {
    if (!engineLive()) return;
    const phase = engine.phase;
    if (phase === 'idle') setState('connecting', { attempt: attempts + 1 });
    else if (phase === 'finalizing') setState('finalizing', engine.detail);
    else setState(phase);
  }

  // ------------------------------------------------ engine

  function newEngine(session) {
    const e = runSender({
      file, head: head ?? undefined, k1, k2, shareId, recipient: normalized, transferId, giveUpCode,
      closeDelivered: () => {
        deliveredClose = true;
        return api.closeShare(shareId, { senderSecret, reason: 'delivered' });
      },
      on: {
        state: (phase, d) => {
          if (e !== engine || terminal) return;
          if (phase === 'awaiting-accept' || phase === 'transferring') {
            clearTimeout(tier1Timer);
            tier1Timer = null;
            setState(phase);
            startTicker();
          } else if (phase === 'finalizing') {
            stopTicker();
            // In-band COMPLETE proves delivery; report now, the server closes signaling right after its `done`.
            if (d.complete) report('done');
            setState('finalizing', d);
          }
        },
        progress: (p) => {
          if (e !== engine) return;
          meter.set(p.bytes, p.total);
          emit('progress', meter.snapshot(path));
        },
        abort: ({ code, by, error }) => {
          if (e !== engine) return;
          onEngineAbort(code, by, error);
        },
        lost: ({ reason }) => {
          if (e !== engine || reason === 'rebuild' || reason === 'replaced') return;
          rebuild();
        },
        done: ({ acked, code }) => {
          if (e !== engine) return;
          report('done', code ?? (acked ? undefined : 'ack_missing') ?? noteCode);
          end('done', { acked });
        },
        note: (code) => {
          noteCode = code;
        },
      },
    });
    engine = e;
    engineSession = session;
    attempts = 0;
    startedAt = Date.now();
    reported = new Set();
    meter.set(0, declaredSize);
    return e;
  }

  function onEngineAbort(code, by) {
    if (by === 'local') sig.send('abort', { code });
    if (code === 'auth_failed') authFailed = true;
    failedSession = engineSession;
    clearTimers();
    stopTicker();
    report(code === 'user_cancelled' ? 'aborted' : 'failed', code);
    const p = peer;
    peer = null;
    if (p) clearPath();
    setTimeout(() => p?.close('aborted'), C.ABORT_CLOSE_DELAY_MS);
    if (terminal) return;
    const fallback = fallbackPossible();
    setState('failed', { code, canFallback: fallback });
    emit('error', new EngineError(code, { canFallback: fallback }));
  }

  // ------------------------------------------------ connections

  function buildPeer() {
    rebuilding = false;
    if (!engineLive() || terminal) return;
    closePeer('rebuild');
    const myGen = ++gen;
    let p;
    try {
      p = newPeer(myGen);
    } catch {
      // No WebRTC here (API missing or disabled): the recipient hears `unsupported`, a fallback code (§3.7).
      engine.abort('unsupported', 'no WebRTC');
      return;
    }
    peer = p;
    clearTimeout(connectTimer);
    // A channel that does not open in time counts as a tier-2 attempt (§3.5).
    connectTimer = setTimeout(() => {
      connectTimer = null;
      if (p === peer && !p.pipe) rebuild();
    }, C.CONNECT_TIMEOUT_MS);
    p.start();
  }

  function newPeer(myGen) {
    const p = createPeer({
      role: 'sender', gen: myGen, iceServers: turn.iceServers, signal: (t, b) => sig.send(t, b),
      on: {
        open: (pipe) => {
          if (p !== peer) return;
          clearTimeout(connectTimer);
          connectTimer = null;
          engine?.attach(pipe);
        },
        failed: () => {
          if (p === peer) rebuild();
        },
        tier1: (reason) => {
          if (p !== peer) return;
          if (reason === 'failed') iceFailedOnce = true;
          tier1();
        },
        recovered: () => {
          if (p !== peer) return;
          clearTimeout(tier1Timer);
          tier1Timer = null;
          if (state === 'reconnecting') restoreState();
        },
        path: (type) => {
          if (p === peer) setPath(type);
        },
      },
    });
    return p;
  }

  /** Tier 2: a new PeerConnection; the engine resumes on it. Gives up after MAX_TIER2 rebuilds. */
  async function rebuild() {
    // Already rebuilding: the same loss reported again (our own closePeer ends the recipient's channel too).
    if (rebuilding || terminal || !engineLive() || engine.phase === 'finalizing') return;
    clearTimeout(tier1Timer);
    tier1Timer = null;
    if (attempts >= C.MAX_TIER2) {
      engine.abort(giveUpCode(), 'too many rebuilds');
      return;
    }
    attempts++;
    resumes++;
    rebuilding = true;
    closePeer('rebuild');
    setState('reconnecting', { tier: 2 });
    const e = engine;
    try {
      await turn.refreshIfNeeded(sig);
    } finally {
      rebuilding = false;
    }
    if (e === engine && engineLive() && !peer) buildPeer();
  }

  /** Tier 1: ICE restart on the same PeerConnection; no recovery within 15 s → tier 2. */
  async function tier1() {
    const p = peer;
    if (!p || p.closed || terminal || !engineLive() || engine.phase === 'finalizing' || tier1Timer) return;
    iceRestarts++;
    if (ACTIVE_SENDER.has(state)) setState('reconnecting', { tier: 1 });
    tier1Timer = setTimeout(() => {
      tier1Timer = null;
      if (p === peer) rebuild();
    }, C.TIER1_RECOVERY_MS);
    await turn.refreshIfNeeded(sig);
    if (p === peer) p.restartIce();
  }

  function onPeerReady(session) {
    if (terminal || state === 'uploading' || typeof session !== 'string') return;
    if (engineLive() && engine.phase === 'finalizing') return;
    const fresh = !engineLive() || session !== engineSession;
    if (state === 'failed' && session === failedSession) return; // the session that failed re-joined
    if (!fresh && peer?.pipe && !peer.pipe.closed) return; // idempotent: the channel is up
    if (fresh) {
      // A new recipient proof: fresh transfer state, same transferId.
      const old = engine;
      engine = null;
      old?.abort('closed', 'new recipient session');
      closePeer('rebuild');
      newEngine(session);
      setState('connecting', { attempt: 1 });
    } else {
      closePeer('rebuild');
      setState('reconnecting', { tier: 2 });
    }
    // Wait for the turn-creds that follows peer-ready; cached credentials after 2 s at most.
    awaitingTurn = true;
    clearTimeout(turnTimer);
    turnTimer = setTimeout(() => {
      if (!awaitingTurn) return;
      awaitingTurn = false;
      buildPeer();
    }, C.TURN_REFRESH_WAIT_MS);
  }

  // ------------------------------------------------ signaling

  function onSignal(t, b) {
    switch (t) {
      case 'welcome':
        if (state === 'creating' || state === 'offline') {
          if (engineLive() && engine.phase !== 'idle') restoreState();
          else setState('waiting');
        }
        break;
      case 'peer-ready':
        onPeerReady(b.session);
        break;
      case 'turn-creds':
        turn.set(b);
        peer?.setIceServers(turn.iceServers);
        if (awaitingTurn) {
          awaitingTurn = false;
          clearTimeout(turnTimer);
          buildPeer();
        }
        resendPath();
        break;
      case 'answer':
        if (peer && b.pc === gen && typeof b.sdp === 'string') peer.handleAnswer(b.sdp);
        break;
      case 'candidate':
        if (peer && b.pc === gen && typeof b.candidate === 'string') peer.addCandidate(b);
        break;
      case 'renegotiate':
        // No peer: a rebuild or a peer-ready build is pending and replaces the channel anyway.
        if (peer && b.pc === gen) {
          if (b.tier === 1) tier1();
          else rebuild();
        }
        break;
      case 'abort':
        engine?.peerAbort(b.code);
        break;
      case 'verification':
        emit('verification', { status: b.status, reason: b.reason });
        break;
      case 'claimed':
        engine?.claimed();
        break;
      case 'resync':
        if (state === 'connecting' || state === 'reconnecting') tier1();
        break;
      case 'done':
        if (engine && typeof b.ackToken === 'string') engine.signalDone(b.ackToken);
        break;
      case 'closed':
        onClosed(b.reason);
        break;
      case 'mode-changed':
        if (state === 'uploading') end('fallback-done');
        break;
      default:
        break; // peer-offline (the channel may still work), error notices
    }
  }

  function onClosed(reason) {
    if (terminal) return;
    if (reason === 'sender_delivered' && deliveredClose) return; // our own close; the engine finishes
    if (reason === 'expired' && engineLive() && (engine.phase === 'transferring' || engine.phase === 'finalizing')) {
      engine.shareExpired(); // §4.12: the running transfer may finish
      return;
    }
    end('closed', { reason: typeof reason === 'string' ? reason : 'closed' });
  }

  function onSignalState(s, info) {
    if (terminal) return;
    if (s === 'reconnecting') {
      if (info.code === 4426 && !reloadNoted) {
        reloadNoted = true;
        emit('error', new EngineError('version', { fatal: false, message: t('engine.reloadAfter') }));
      }
      if (state === 'waiting' || state === 'creating') setState('offline', info.code === 4426 ? { reload: true } : {});
      return;
    }
    if (s !== 'closed') return;
    const { code, reason } = info;
    if (code === 1000) {
      if (reason === 'mode_changed') end('fallback-done');
      return; // 'done': the `done` message drives the engine
    }
    if (code === 4410) {
      if (reason === 'exhausted') {
        if (!deliveredClose) {
          report('done');
          end('done', { acked: true }); // §3.3 step 8 (d)
        }
        return;
      }
      if (reason === 'mode_server') {
        end('fallback-done');
        return;
      }
      onClosed(reason);
      return;
    }
    if (code === 4409) {
      end('closed', { reason: 'replaced' });
      return;
    }
    // Any other final code: a transfer running over the channel goes on (its end does not need signaling).
    if (engineLive() && engine.phase !== 'idle') return;
    const fallback = fallbackPossible();
    // `final`: signaling is over for this page, no recipient can pair with it any more (only a fallback or
    // "Arrêter" remain). Without a fallback, leaving needs no confirmation: pagehide still closes the share.
    if (!fallback) removeEventListener('beforeunload', onBeforeUnload);
    setState('failed', { code: 'protocol', canFallback: fallback, final: true });
    emit('error', new EngineError('protocol', { canFallback: fallback }));
  }

  async function probe() {
    try {
      const meta = await api.getMeta(shareId);
      if (meta.mode === 'server') return { code: 4410, reason: 'mode_server' };
      if (meta.status !== 'active') return { code: 4410, reason: meta.status };
      return null;
    } catch (err) {
      if (err?.status === 404) return { code: 4410, reason: 'not_found' };
      if (err?.status === 403) return { code: 4403, reason: 'forbidden' };
      return null;
    }
  }

  // ------------------------------------------------ terminal states

  function end(s, d = {}) {
    if (terminal) return;
    terminal = true;
    clearTimers();
    stopTicker();
    awaitingTurn = false;
    const e = engine;
    engine = null;
    if (e && !e.terminal) e.abort('closed', 'session ended');
    closePeer(s);
    sig.close();
    disarm();
    setState(s, d);
  }

  arm();
  const sig = connectSignal({
    path: `/api/shares/${shareId}/signal`, hello: { secret: senderSecret }, build: config?.build, probe,
    onMessage: onSignal, onState: onSignalState, retryCode: (code) => code === 4426,
  });

  return {
    shareId,
    link: `${location.origin}/s/${shareId}#${b64url(k1)}`,
    expiresAt: created.expiresAt,
    recipient: created.recipient,
    warning: created.warning ?? null,
    policy: created.policy,
    get state() {
      return state;
    },
    get detail() {
      return detail;
    },

    canFallback,

    /** "Déposer sur le serveur à la place" (§1.4, §5.9): same link, same keys, a mode-0 stored blob. */
    async fallbackToServer() {
      if (!canFallback()) throw new EngineError('state', { fatal: false });
      const e = engine;
      engine = null;
      if (e && !e.terminal) e.abort('closed', 'fallback');
      clearTimers();
      closePeer('fallback');
      setState('uploading');
      try {
        if (file.size !== declaredSize || file.lastModified !== lastModified) throw new EngineError('file_unreadable');
        const packed = head ?? packContainerHead({ type: 'file', name: file.name, mime: file.type, size: file.size });
        let blob;
        try {
          blob = await encryptStored({ k1, k2, shareId, recipient: normalized }, new Blob([packed, file]));
        } catch {
          throw new EngineError('file_unreadable');
        }
        await api.putCiphertext(shareId, senderSecret, blob);
      } catch (err) {
        const ee = err instanceof EngineError ? err : new EngineError('protocol');
        if (ee.code === 'not_p2p') {
          disarm();
          end('fallback-done'); // an earlier attempt went through
          return;
        }
        if (ee.status === 410 || ee.status === 404) {
          end('closed', { reason: ee.status === 404 ? 'not_found' : 'closed' });
          throw ee;
        }
        setState('failed', { code: ee.code, canFallback: fallbackPossible() });
        throw ee;
      }
      disarm(); // the share has no sender credential any more: closing this page must not touch it
      end('fallback-done');
    },

    /** "Arrêter le partage" (the UI asks for confirmation first). */
    async stop() {
      if (terminal) return;
      const e = engine;
      engine = null;
      if (e && !e.terminal) {
        e.abort('user_cancelled', 'stopped');
        sig.send('abort', { code: 'user_cancelled' });
        report('aborted', 'user_cancelled');
      }
      sig.send('bye', { reason: 'stop' });
      try {
        await api.closeShare(shareId, { senderSecret, reason: 'stop' });
      } catch {
        // the `bye` above closes it as well
      }
      end('closed', { reason: 'sender_stop' });
    },

    /** Call right before following the mailto: link (Firefox fires beforeunload on it). */
    suppressUnloadGuard(ms = 2000) {
      suppressUntil = Date.now() + ms;
    },
  };
}

// ---------------------------------------------------------------- recipient

/**
 * Receives a Direct share with a verified session (`nonce`, cookie-bound). `k1` is the b64url string from the link
 * fragment. `sink` (optional) is the probeSink() result of the pre-proof check; probed again when absent.
 */
export async function startRecipientSession({ shareId, k1, nonce, declaredSize, config, sink, on = {} }) {
  let k1Bytes = null;
  try {
    k1Bytes = unb64url(String(k1 ?? ''));
  } catch {
    k1Bytes = null;
  }
  if (!k1Bytes || k1Bytes.length !== 32) throw new EngineError('auth_failed');
  const size = Number(declaredSize);
  const plan = sink ?? (await probeSink({ size, swEnabled: config?.swSink !== false }));
  const emit = caller(on);
  let state = 'joining';
  let detail = {};
  const setState = (s, d = {}) => {
    state = s;
    detail = d;
    emit('state', s, d);
  };

  const meter = new ProgressMeter();
  const turn = new TurnState();
  let terminal = false;
  let peer = null;
  let gen = 0;
  let awaitingTurn = false;
  let buffered = [];
  let inbound = Promise.resolve(); // offers and candidates, applied one at a time and in order
  let deadline = null;
  let lostTimer = null;
  let ticker = null;
  let path = 'unknown';
  let iceRestarts = 0;
  let resumes = 0;
  let startedAt = 0;
  let shareGone = false;
  let guarded = false;
  const reported = new Set();

  const onBeforeUnload = (e) => {
    e.preventDefault();
    e.returnValue = '';
  };
  const guard = (on) => {
    if (on === guarded) return;
    guarded = on;
    if (on) addEventListener('beforeunload', onBeforeUnload);
    else removeEventListener('beforeunload', onBeforeUnload);
  };

  const engineBusy = () => !engine.terminal && engine.phase !== 'idle';
  const giveUpCode = () => (peer?.iceFailed && turn.creds && !turn.creds.relay ? 'relay_unavailable' : 'timeout');

  function startTicker() {
    if (ticker) return;
    ticker = setInterval(() => {
      meter.tick();
      emit('progress', meter.snapshot(path));
    }, 1000);
  }

  function stopTicker() {
    clearInterval(ticker);
    ticker = null;
  }

  function report(outcome, code) {
    if (reported.has(outcome)) return;
    reported.add(outcome);
    sig.send(
      'report',
      reportBody({ outcome, code, path, bytesDone: meter.bytes, startedAt, resumes, iceRestarts, sink: engine.sinkKind ?? plan.kind }),
    );
  }

  function setPath(type) {
    if (type === path) return;
    path = type;
    sig.send('path', { type });
    emit('progress', meter.snapshot(path));
  }

  /** The PeerConnection is gone: the server stops counting this room on a relay (§4.9). */
  function clearPath() {
    if (path === 'unknown') return;
    path = 'unknown';
    sig.send('path', { type: 'none' });
  }

  /** The server forgets the path at every pairing (§4.9): re-report the one of a channel that is still up. */
  function resendPath() {
    if (path !== 'unknown' && peer?.pipe && !peer.pipe.closed) sig.send('path', { type: path });
  }

  function closePeer(reason, delay = 0) {
    const p = peer;
    peer = null;
    if (!p) return;
    clearPath();
    if (delay) setTimeout(() => p.close(reason), delay);
    else p.close(reason);
  }

  function restoreState() {
    if (!engineBusy()) return;
    const phase = engine.phase;
    if (phase === 'ready') setState('ready', engine.detail);
    else setState(phase);
  }

  async function claimWithRetry() {
    for (let i = 0; i < C.CLAIM_RETRIES; i++) {
      if (terminal) throw new EngineError('closed');
      try {
        const r = await api.claim(nonce);
        if (r.mode === 'server') throw new EngineError('switched', { fatal: false });
        return { k2: r.k2, recipient: r.recipient };
      } catch (err) {
        if (err?.code === 'switched') throw err;
        const retry = err?.status === 0 || (err?.status === 409 && (err.code === 'sender_offline' || err.code === 'not_joined'));
        if (!retry) throw err instanceof EngineError ? err : new EngineError('claim_failed');
        await new Promise((resolve) => setTimeout(resolve, C.CLAIM_RETRY_MS));
      }
    }
    throw new EngineError('claim_failed');
  }

  const engine = runRecipient({
    k1: k1Bytes, shareId, declaredSize: size, sinkKind: plan.kind, claim: claimWithRetry, giveUpCode,
    openSink: (meta) => openSink(plan.kind, { name: meta.name, size: meta.size }),
    postAck: (token) => api.postAck(nonce, token),
    on: {
      state: (phase, d) => {
        if (terminal) return;
        if (phase === 'claiming' || phase === 'confirming' || phase === 'finalizing') setState(phase);
        else if (phase === 'ready') setState('ready', d);
        else if (phase === 'transferring') {
          setState('transferring');
          startTicker();
        }
        if (phase === 'finalizing') {
          // Every record is written and verified: no lost-channel deadline any more, the engine finishes alone.
          stopTicker();
          clearTimeout(lostTimer);
          lostTimer = null;
        }
      },
      key: () => {
        deadline = null;
        sig.setDeadline(null); // claimed: the session stays valid while the share is active
      },
      offer: (meta) => emit('offer', meta),
      sink: () => guard(true), // the sink is open: leaving now would lose the file
      progress: (p) => {
        meter.set(p.bytes, p.total);
        emit('progress', meter.snapshot(path));
      },
      abort: ({ code, by, error }) => onEngineAbort(code, by, error),
      lost: ({ reason }) => {
        if (terminal || reason === 'rebuild' || reason === 'replaced') return;
        resumes++;
        sig.send('renegotiate', { pc: gen, tier: 2 });
        setState('reconnecting', { tier: 2 });
        armLostTimer();
      },
      switched: () => end('switched'),
      done: (result) => {
        report('done', result.acked ? undefined : 'ack_failed');
        stopTicker();
        guard(false); // picker/sw: the file is on disk; memory: its download has already been started
        closePeer('done', 2000); // lets COMPLETE leave
        const out = { type: result.type, name: result.name, size: result.size, sink: result.sink, acked: result.acked };
        if (result.url) out.url = result.url;
        if (result.content) out.content = result.content; // text / item (r5): shown by the page, never saved
        end('done');
        emit('done', out);
      },
    },
  });

  // A lost channel that no new PeerConnection replaces in time ends the transfer.
  function armLostTimer() {
    clearTimeout(lostTimer);
    lostTimer = setTimeout(() => {
      lostTimer = null;
      if (!engine.terminal) engine.abort(giveUpCode(), 'not reconnected');
    }, C.PROGRESS_TIMEOUT_MS);
  }

  function onEngineAbort(code, by, error) {
    if (by === 'local') sig.send('abort', { code });
    report(code === 'user_cancelled' ? 'aborted' : 'failed', code);
    clearTimeout(lostTimer);
    stopTicker();
    guard(false);
    closePeer('aborted', C.ABORT_CLOSE_DELAY_MS);
    if (terminal) return;
    const awaitingFallback = C.FALLBACK_CODES.includes(code) && !shareGone && size <= C.SERVER_MAX_BYTES;
    if (!awaitingFallback) {
      terminal = true;
      sig.close();
    }
    setState('failed', { code, awaitingFallback });
    emit('error', error ?? new EngineError(code));
  }

  /** Signaling-level failure (busy, disabled, protocol): the transfer cannot start or go on. */
  function fail(code) {
    if (terminal) return;
    terminal = true;
    report('failed', code);
    if (!engine.terminal && engine.phase !== 'finalizing') engine.abort('closed', 'signaling refused');
    clearTimeout(lostTimer);
    stopTicker();
    guard(false);
    closePeer('failed');
    sig.close();
    setState('failed', { code, awaitingFallback: false });
    emit('error', new EngineError(code));
  }

  function end(s, d = {}) {
    if (terminal) return;
    terminal = true;
    clearTimeout(lostTimer);
    stopTicker();
    awaitingTurn = false;
    buffered = [];
    // A finalizing engine holds a complete, verified file: it commits it and posts the ack on its own.
    if (!engine.terminal && engine.phase !== 'finalizing') engine.abort('closed', 'session ended');
    if (s !== 'done') {
      guard(false);
      closePeer(s);
    }
    sig.close();
    setState(s, d);
  }

  function onSwitched() {
    if (engine.phase === 'finalizing' || engine.phase === 'done') return;
    end('switched');
  }

  // ------------------------------------------------ connections

  function onPeerReady() {
    if (terminal || engine.terminal) return;
    if (peer?.pipe && !peer.pipe.closed) return; // the channel is up: nothing to redo
    if (!engineBusy()) setState('connecting');
    if (!startedAt) startedAt = Date.now();
    awaitingTurn = true; // offers wait for the turn-creds that follows
  }

  /** Offers and candidates in arrival order; an offer may first wait for fresh TURN credentials (§3.5). */
  function queueInbound(kind, b) {
    inbound = inbound.then(() => (kind === 'offer' ? onOffer(b) : onCandidate(b))).catch(() => {});
  }

  async function onOffer(b) {
    if (terminal || engine.terminal || typeof b.sdp !== 'string' || !Number.isSafeInteger(b.pc)) return;
    if (b.pc < gen) return;
    await turn.refreshIfNeeded(sig);
    if (terminal || engine.terminal) return;
    if (b.pc > gen || !peer) {
      // Tier 2 (or the first connection): a new PeerConnection generation.
      closePeer('rebuild');
      gen = b.pc;
      let p;
      try {
        p = newPeer();
      } catch {
        engine.abort('unsupported', 'no WebRTC'); // checked before the proof; defence in depth
        return;
      }
      peer = p;
    }
    await peer.handleOffer(b.sdp);
  }

  function newPeer() {
    const p = createPeer({
      role: 'recipient', gen, iceServers: turn.iceServers, signal: (t, x) => sig.send(t, x),
      on: {
        open: (pipe) => {
          if (p !== peer) return;
          clearTimeout(lostTimer);
          lostTimer = null;
          engine.attach(pipe);
        },
        failed: () => {
          if (p === peer) sig.send('renegotiate', { pc: p.gen, tier: 2 });
        },
        tier1: () => {
          if (p !== peer) return;
          iceRestarts++;
          sig.send('renegotiate', { pc: p.gen, tier: 1 });
          if (engineBusy()) setState('reconnecting', { tier: 1 });
        },
        recovered: () => {
          if (p === peer && state === 'reconnecting') restoreState();
        },
        path: (type) => {
          if (p === peer) setPath(type);
        },
      },
    });
    return p;
  }

  function onCandidate(b) {
    if (peer && b.pc === gen && typeof b.candidate === 'string') peer.addCandidate(b);
  }

  // ------------------------------------------------ signaling

  function onSignal(t, b) {
    if (terminal && t !== 'mode-changed') return;
    switch (t) {
      case 'welcome':
        if (typeof b.deadline === 'string' && !engine.hasKey) {
          deadline = b.deadline;
          sig.setDeadline(deadline);
        }
        if (!b.peer && (state === 'joining' || state === 'connecting')) setState('waiting-sender', { deadline });
        break;
      case 'peer-ready':
        onPeerReady();
        break;
      case 'turn-creds':
        turn.set(b);
        peer?.setIceServers(turn.iceServers);
        if (awaitingTurn) {
          awaitingTurn = false;
          const queued = buffered;
          buffered = [];
          for (const [kind, body] of queued) queueInbound(kind, body);
        }
        resendPath();
        break;
      case 'offer':
      case 'candidate':
        if (awaitingTurn || !turn.creds) buffered.push([t, b]);
        else queueInbound(t, b);
        break;
      case 'abort':
        engine.peerAbort(b.code);
        break;
      case 'peer-offline':
        if (b.role === 'sender' && !engineBusy() && !peer?.pipe) setState('waiting-sender', { deadline });
        break;
      case 'resync':
        if (state === 'connecting' || state === 'reconnecting') sig.send('renegotiate', { pc: gen, tier: 1 });
        break;
      case 'closed':
        onClosed(b.reason);
        break;
      case 'mode-changed':
        onSwitched();
        break;
      default:
        break; // done (our ack was accepted), error notices
    }
  }

  function onClosed(reason) {
    if (engine.phase === 'finalizing' || engine.phase === 'done') return; // the file is complete and verified
    if (reason === 'expired' && engine.phase === 'transferring') {
      shareGone = true;
      engine.shareExpired(); // §4.12: may finish; the ack will be refused
      return;
    }
    shareGone = true;
    end('closed', { reason: typeof reason === 'string' ? reason : 'closed' });
  }

  function onSignalState(s, info) {
    if (s !== 'closed') return;
    const { code, reason } = info;
    if (terminal && !(state === 'failed' && detail.awaitingFallback)) return;
    // The file is complete and verified: the engine reaches `done` without signaling (the ack is a REST call).
    if (engine.phase === 'finalizing') return;
    if (code === 1000) {
      if (reason === 'mode_changed') onSwitched();
      return;
    }
    if (code === 4408) return end('expired');
    if (code === 4410) {
      if (reason === 'mode_server') return onSwitched();
      if (reason === 'expired' && engine.phase === 'transferring') {
        shareGone = true;
        engine.shareExpired();
        return;
      }
      return onClosed(reason);
    }
    if (code === 4409) return reason === 'busy' ? fail('busy') : end('closed', { reason: 'replaced' });
    if (code === 4403) return reason === 'not_verified' ? end('expired') : fail('protocol');
    if (code === 4426) return fail('version');
    // Other final codes: a transfer running over the channel goes on (the ack is a REST call).
    if (peer?.pipe && !peer.pipe.closed && engineBusy()) return;
    if (state === 'failed' && detail.awaitingFallback) return end('failed', detail);
    fail('protocol');
  }

  async function probe() {
    try {
      const v = await api.verificationStatus(nonce);
      if (v.status === 'rejected' || v.status === 'expired' || v.status === 'consumed') return { code: 4408, reason: 'deadline' };
    } catch (err) {
      if (err?.status === 403 || err?.status === 404) return { code: 4408, reason: 'deadline' };
    }
    try {
      const meta = await api.getMeta(shareId);
      if (meta.mode === 'server') return { code: 4410, reason: 'mode_server' };
      if (meta.status !== 'active') return { code: 4410, reason: meta.status };
    } catch (err) {
      if (err?.status === 404) return { code: 4410, reason: 'not_found' };
    }
    return null;
  }

  setState('joining');
  const sig = connectSignal({
    path: `/api/verifications/${nonce}/signal`, hello: {}, build: config?.build, probe,
    onMessage: onSignal, onState: onSignalState,
  });

  return {
    get state() {
      return state;
    },
    get detail() {
      return detail;
    },
    /** The "Enregistrer" click. MUST be called synchronously from the click handler (showSaveFilePicker). */
    accept() {
      return engine.accept();
    },
    async cancel() {
      if (terminal) return;
      if (!engine.terminal) engine.abort('user_cancelled', 'cancelled');
      else end('failed', { code: 'user_cancelled', awaitingFallback: false }); // stop waiting for a fallback
    },
  };
}

// ---------------------------------------------------------------- reload marker

/**
 * On the creation page load: a marker left by a sender tab that was closed or reloaded while its Direct share was
 * live. Cancels that share with the cancel-only token when no sender socket is live any more (§9.6). Returns
 * `{shareId, recipient, cancelled}` when the share is gone (cancelled now, or already closed by the page's own
 * pagehide), null otherwise (duplicated tab still live, share switched to server mode, delivered or expired).
 */
export async function recoverAfterReload() {
  const marker = readMarker();
  removeMarker();
  if (!marker || typeof marker.shareId !== 'string' || typeof marker.cancelToken !== 'string') return null;
  const out = { shareId: marker.shareId, recipient: typeof marker.recipient === 'string' ? marker.recipient : '' };
  try {
    const meta = await api.getMeta(marker.shareId);
    if (meta.mode !== 'p2p') return null;
    if (meta.status === 'closed') return { ...out, cancelled: true };
    if (meta.status !== 'active' || meta.presence === 'online') return null;
    const r = await api.closeShare(marker.shareId, { cancelToken: marker.cancelToken, reason: 'reload' });
    return { ...out, cancelled: r.changed || r.status === 'closed' };
  } catch {
    return null;
  }
}
