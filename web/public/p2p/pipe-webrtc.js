// WebRTC transport for OSP (oneSafe6_common/share-protocol/SPEC.md §3.8): one RTCPeerConnection per generation (`pc`), one negotiated
// DataChannel (id 0, ordered, reliable), the DTLS fingerprints that CONFIRM binds, ICE restart, and the direct/relay
// path from getStats(). No browser API is touched at module level: `pipeFromChannel` also runs under `node --test`
// with a fake channel.

import { ShareFormatError, parseSdpFingerprint, sha256 } from '../crypto.js';
import * as C from './constants.js';

const systemClock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h),
};

function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Wraps an RTCDataChannel (or an object with the same surface: send, close, bufferedAmount,
 * bufferedAmountLowThreshold, binaryType, addEventListener) into an OSP Pipe.
 *
 * @param {object} opts
 * @param {'sender'|'recipient'} opts.role
 * @param {number} opts.maxFrame   SCTP max message size (+Infinity allowed)
 * @param {() => {local: Uint8Array, remote: Uint8Array}} opts.getBinding   the two DTLS fingerprints; may throw
 *        ShareFormatError('fingerprint'). Read once, when CONFIRM runs, then frozen for this channel.
 * @param {(binding) => void} [opts.onBound]
 * @returns the Pipe, plus `bound` and `checkFingerprint(side, sdp)` for the PeerConnection wrapper.
 */
export function pipeFromChannel(dc, { role, maxFrame = 65536, getBinding, onBound, clock = systemClock }) {
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = C.BUFFERED_LOW;
  let closed = false;
  let binding = null;
  let chain = Promise.resolve();
  const waiters = new Set();

  const wakeAll = () => {
    for (const w of waiters) w();
    waiters.clear();
  };
  dc.addEventListener('bufferedamountlow', wakeAll);

  // Resolves on 'bufferedamountlow', on close, or after 1 s (re-check: never rely on one event alone).
  const drained = () =>
    new Promise((resolve) => {
      const h = clock.setTimeout(done, 1000);
      function done() {
        clock.clearTimeout(h);
        waiters.delete(done);
        resolve();
      }
      waiters.add(done);
    });

  const pipe = {
    role,
    maxFrame,
    onFrame: () => {},
    onClose: () => {},

    get channelBinding() {
      if (!binding) {
        const b = getBinding();
        binding = Object.freeze({ local: b.local.slice(), remote: b.remote.slice() });
        onBound?.(binding);
      }
      return binding;
    },

    get bound() {
      return binding !== null;
    },

    get closed() {
      return closed;
    },

    /** Resolves once the frame is queued below HIGH_WATER; frames leave in call order. Rejects once closed. */
    send(frame) {
      if (closed) return Promise.reject(new Error('pipe closed'));
      const p = chain.then(async () => {
        if (closed) throw new Error('pipe closed');
        while (dc.bufferedAmount > C.HIGH_WATER) {
          await drained();
          if (closed) throw new Error('pipe closed');
        }
        try {
          dc.send(frame);
        } catch (err) {
          // OperationError (send queue full) or InvalidStateError: the channel is unusable.
          pipe.close('send_failed');
          throw err;
        }
      });
      chain = p.catch(() => {});
      return p;
    },

    /**
     * §2.8: once CONFIRM has bound this channel, every description applied on its PeerConnection must carry the same
     * fingerprint. Returns false (and closes the pipe with 'auth_failed') on any mismatch or parse failure.
     */
    checkFingerprint(side, sdp) {
      if (!binding) return true;
      let fp;
      try {
        fp = parseSdpFingerprint(sdp);
      } catch {
        pipe.close('auth_failed');
        return false;
      }
      if (!equalBytes(fp, binding[side])) {
        pipe.close('auth_failed');
        return false;
      }
      return true;
    },

    close(reason = 'local') {
      if (closed) return;
      closed = true;
      wakeAll();
      try {
        dc.close();
      } catch {
        // already closed
      }
      pipe.onClose({ reason });
    },
  };

  dc.addEventListener('message', (e) => {
    if (closed) return;
    const d = e.data;
    if (d instanceof ArrayBuffer) pipe.onFrame(new Uint8Array(d));
    else if (ArrayBuffer.isView(d)) pipe.onFrame(new Uint8Array(d.buffer, d.byteOffset, d.byteLength));
    else pipe.onFrame(new Uint8Array(0)); // text or Blob: not an OSP frame → protocol error upstream
  });
  dc.addEventListener('close', () => pipe.close('closed'));
  dc.addEventListener('error', () => pipe.close('error'));
  return pipe;
}

/** 'relay' when either end of the selected candidate pair is a TURN relay, else 'direct'; null when unknown. */
export function pathOf(stats) {
  let pair = null;
  stats.forEach((s) => {
    if (!pair && s.type === 'transport' && s.selectedCandidatePairId) pair = stats.get(s.selectedCandidatePairId) ?? null;
  });
  if (!pair) {
    stats.forEach((s) => {
      if (!pair && s.type === 'candidate-pair' && (s.selected || (s.nominated && s.state === 'succeeded'))) pair = s;
    });
  }
  if (!pair) return null;
  const local = stats.get(pair.localCandidateId);
  const remote = stats.get(pair.remoteCandidateId);
  if (!local && !remote) return null;
  return local?.candidateType === 'relay' || remote?.candidateType === 'relay' ? 'relay' : 'direct';
}

/**
 * One PeerConnection generation. The sender is always the offerer.
 *
 * @param {object} opts
 * @param {'sender'|'recipient'} opts.role
 * @param {number} opts.gen   `pc` generation, carried by every signaling message of this connection
 * @param {RTCIceServer[]} opts.iceServers
 * @param {(t: string, b: object) => void} opts.signal   sends offer / answer / candidate
 * @param {object} [opts.on]  open(pipe), failed(reason) (closed before the channel opened), tier1(reason),
 *                            recovered(), path('direct'|'relay')
 */
export function createPeer({ role, gen, iceServers, signal, on = {}, clock = systemClock }) {
  const pc = new RTCPeerConnection({
    iceServers, iceTransportPolicy: 'all', bundlePolicy: 'max-bundle', rtcpMuxPolicy: 'require',
  });
  const dc = pc.createDataChannel('osp', { negotiated: true, id: 0, ordered: true });
  let pipe = null;
  let closed = false;
  let negotiation = Promise.resolve();
  let remoteSet = false;
  let disconnectedTimer = null;
  let pathTimer = null;
  let lastPath = null;
  let iceBad = false;
  let iceFailed = false;

  const fire = (name, ...args) => {
    try {
      on[name]?.(...args);
    } catch (err) {
      queueMicrotask(() => {
        throw err;
      });
    }
  };

  /** Negotiation steps run one at a time; errors are reported, never thrown at the signaling handler. */
  const serial = (fn) => {
    const p = negotiation.then(() => (closed ? undefined : fn()));
    negotiation = p.catch(() => {});
    return p.catch(() => {});
  };

  pc.addEventListener('icecandidate', (e) => {
    if (closed) return;
    const c = e.candidate;
    signal('candidate', {
      pc: gen, candidate: c ? c.candidate : '', sdpMid: c?.sdpMid ?? null,
      sdpMLineIndex: c?.sdpMLineIndex ?? null, usernameFragment: c?.usernameFragment ?? null,
    });
  });

  pc.addEventListener('iceconnectionstatechange', () => {
    if (closed) return;
    const s = pc.iceConnectionState;
    if (s === 'connected' || s === 'completed') {
      if (disconnectedTimer) clock.clearTimeout(disconnectedTimer);
      disconnectedTimer = null;
      if (iceBad) {
        iceBad = false;
        fire('recovered');
      }
    } else if (s === 'disconnected') {
      disconnectedTimer ??= clock.setTimeout(() => {
        disconnectedTimer = null;
        iceBad = true;
        fire('tier1', 'disconnected');
      }, C.ICE_DISCONNECTED_MS);
    } else if (s === 'failed') {
      if (disconnectedTimer) clock.clearTimeout(disconnectedTimer);
      disconnectedTimer = null;
      iceBad = true;
      iceFailed = true;
      fire('tier1', 'failed');
    }
  });

  pc.addEventListener('connectionstatechange', () => {
    const s = pc.connectionState;
    if (s === 'failed' || s === 'closed') lose(`pc_${s}`);
  });

  dc.addEventListener('close', () => {
    if (!pipe) lose('channel_closed');
  });

  dc.addEventListener(
    'open',
    () => {
      if (closed) return;
      const mms = pc.sctp?.maxMessageSize;
      pipe = pipeFromChannel(dc, {
        role, maxFrame: typeof mms === 'number' && mms > 0 ? mms : 65536, getBinding, onBound: checkCertificate, clock,
      });
      watchDtls();
      startPath();
      fire('open', pipe);
    },
    { once: true },
  );

  /** Fingerprints of the last negotiated (stable) descriptions, in (local, remote) order (§2.8). */
  function getBinding() {
    // current*Description = the descriptions of the last time the connection was 'stable', never a pending one.
    const local = pc.currentLocalDescription ?? (pc.signalingState === 'stable' ? pc.localDescription : null);
    const remote = pc.currentRemoteDescription ?? (pc.signalingState === 'stable' ? pc.remoteDescription : null);
    if (!local || !remote) throw new ShareFormatError('fingerprint', 'no negotiated description');
    return { local: parseSdpFingerprint(local.sdp), remote: parseSdpFingerprint(remote.sdp) };
  }

  // Optional hardening (§2.8): the peer's certificate must hash to the fingerprint CONFIRM bound.
  async function checkCertificate(binding) {
    try {
      const certs = pc.sctp?.transport?.getRemoteCertificates?.();
      if (!certs?.length) return;
      const digest = await sha256(new Uint8Array(certs[0]));
      if (!equalBytes(digest, binding.remote)) pipe?.close('auth_failed');
    } catch {
      // not supported here
    }
  }

  // A DTLS transport that leaves 'connected' after CONFIRM is a new handshake: rebuild, never continue (§2.8).
  function watchDtls() {
    const t = pc.sctp?.transport;
    if (!t?.addEventListener) return;
    t.addEventListener('statechange', () => {
      if (pipe?.bound && t.state !== 'connected') pipe.close('dtls');
    });
  }

  function startPath() {
    const poll = async () => {
      if (closed) return;
      try {
        const type = pathOf(await pc.getStats());
        if (type && type !== lastPath) {
          lastPath = type;
          fire('path', type);
        }
      } catch {
        // stats unavailable
      }
    };
    poll();
    pathTimer = setInterval(poll, C.PATH_POLL_MS);
  }

  function lose(reason) {
    if (closed) return;
    if (pipe) {
      pipe.close(reason);
    } else {
      close(reason);
      fire('failed', reason);
    }
  }

  async function applyRemote(desc) {
    if (pipe && !pipe.checkFingerprint('remote', desc.sdp)) {
      close('auth_failed');
      return false;
    }
    await pc.setRemoteDescription(desc);
    remoteSet = true;
    return true;
  }

  async function applyLocal(desc) {
    await pc.setLocalDescription(desc);
    if (pipe && !pipe.checkFingerprint('local', pc.localDescription.sdp)) {
      close('auth_failed');
      return false;
    }
    return true;
  }

  function close(reason = 'closed') {
    if (closed) return;
    closed = true;
    if (disconnectedTimer) clock.clearTimeout(disconnectedTimer);
    if (pathTimer) clearInterval(pathTimer);
    pipe?.close(reason);
    try {
      dc.close();
    } catch {
      // already closed
    }
    try {
      pc.close();
    } catch {
      // already closed
    }
  }

  return {
    gen,
    get pipe() {
      return pipe;
    },
    get closed() {
      return closed;
    },
    get healthy() {
      return !closed && pc.connectionState !== 'failed' && pc.connectionState !== 'closed';
    },
    get iceFailed() {
      return iceFailed;
    },
    get path() {
      return lastPath;
    },

    /** Sender: the first offer of this generation. */
    start() {
      return serial(async () => {
        const offer = await pc.createOffer();
        if (await applyLocal(offer)) signal('offer', { pc: gen, sdp: pc.localDescription.sdp });
      });
    },

    /** Sender, tier 1: new ICE credentials on the same PeerConnection; DTLS/SCTP and the channel survive. */
    restartIce() {
      return serial(async () => {
        if (pc.signalingState !== 'stable') return;
        const offer = await pc.createOffer({ iceRestart: true });
        if (await applyLocal(offer)) signal('offer', { pc: gen, sdp: pc.localDescription.sdp });
      });
    },

    handleAnswer(sdp) {
      return serial(async () => {
        if (pc.signalingState !== 'have-local-offer') return;
        await applyRemote({ type: 'answer', sdp });
      });
    },

    /** Recipient: answers the first offer and every ICE-restart offer of this generation. */
    handleOffer(sdp) {
      return serial(async () => {
        if (!(await applyRemote({ type: 'offer', sdp }))) return;
        const answer = await pc.createAnswer();
        if (await applyLocal(answer)) signal('answer', { pc: gen, sdp: pc.localDescription.sdp });
      });
    },

    addCandidate(b) {
      return serial(async () => {
        if (!remoteSet) return; // the description it belongs to was refused
        const init =
          b.candidate === ''
            ? { candidate: '', sdpMid: b.sdpMid ?? null, sdpMLineIndex: b.sdpMLineIndex ?? 0 }
            : { candidate: b.candidate, sdpMid: b.sdpMid, sdpMLineIndex: b.sdpMLineIndex, usernameFragment: b.usernameFragment };
        try {
          await pc.addIceCandidate(init);
        } catch {
          // stale or malformed candidate: ICE copes without it
        }
      });
    },

    setIceServers(servers) {
      try {
        pc.setConfiguration({ ...pc.getConfiguration(), iceServers: servers });
      } catch {
        // keeps the previous servers
      }
    },

    close,
  };
}
