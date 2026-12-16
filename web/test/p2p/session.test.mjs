// Sender and recipient sessions (web/public/p2p/session.js) end to end under Node: an in-process server (REST +
// signaling, SPEC §4–§5), fake RTCPeerConnections whose SDP carries real a=fingerprint lines, the real engine, pipe
// adapter, signaling client and memory sink.
import './session-hook.mjs';
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { resolveObjectURL } from 'node:buffer';

import { b64url, decryptStored, parseContainerHead, randomBytes, unb64, unb64url } from '../../public/crypto.js';
import * as api from '../../public/p2p/api.js';
import { recoverAfterReload, startRecipientSession, startSenderSession } from '../../public/p2p/session.js';
import { FakePC, FakeServer, FakeWebSocket, installGlobals, resetFakes } from './fakes.mjs';
import { pattern, settle, until } from './harness.mjs';

const config = { build: 'test-build', swSink: true };
const MEMORY = { kind: 'memory', maxBytes: 1024 ** 3, ok: true };

let server;
let env;
beforeEach(() => {
  resetFakes();
  server = new FakeServer();
  env = installGlobals(server);
});

const names = (states) => states.map(([s]) => s);
const dedupe = (list) => list.filter((s, i) => s !== list[i - 1]);

async function startSender({ size = 300_000, name = 'rapport final.pdf' } = {}) {
  const data = pattern(size);
  const file = new File([data], name, { type: 'application/pdf', lastModified: 1_700_000_000_000 });
  const S = { states: [], errors: [], verifications: [], progress: [] };
  const sender = await startSenderSession({
    file, recipient: ' Alice@Dev.TEST ', senderName: 'Bob', ttlHours: 2, config,
    on: {
      state: (s, d) => S.states.push([s, d]),
      error: (e) => S.errors.push(e),
      verification: (v) => S.verifications.push(v),
      progress: (p) => S.progress.push(p),
    },
  });
  await until(() => sender.state === 'waiting', 5000, 'sender waiting');
  return { sender, S, data, file, size };
}

async function startRecipient(sender, size, { k1, autoAccept = true, onProgress, onState } = {}) {
  const nonce = server.verify(sender.shareId);
  const R = { states: [], errors: [], offers: [], done: null, progress: [] };
  const session = await startRecipientSession({
    shareId: sender.shareId, k1: k1 ?? sender.link.split('#')[1], nonce, declaredSize: size, config, sink: MEMORY,
    on: {
      state: (s, d) => {
        R.states.push([s, d]);
        onState?.(s, d);
      },
      error: (e) => R.errors.push(e),
      offer: (meta) => {
        R.offers.push(meta);
        if (autoAccept) R.accepted = session.accept();
      },
      progress: (p) => {
        R.progress.push(p);
        onProgress?.(p);
      },
      done: (r) => (R.done = r),
    },
  });
  return { recipient: session, R, nonce };
}

async function bytesOf(url) {
  return new Uint8Array(await resolveObjectURL(url).arrayBuffer());
}

test('session: Direct transfer end to end, IPs only after peer-ready, read counted on the ack', async () => {
  const { sender, S, data, size } = await startSender();
  assert.match(sender.link, /^http:\/\/localhost:8600\/s\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
  assert.equal(FakePC.all.length, 0, 'no RTCPeerConnection before a verified recipient joined');
  assert.ok(sessionStorage.getItem('oss.p2p.sender'), 'reload marker');
  assert.equal(env.fire('beforeunload'), false, 'leaving is guarded while the share is live');
  const meta = server.share(sender.shareId).meta;
  assert.equal(meta.declaredSize, size);
  assert.equal(meta.recipientEmail, 'alice@dev.test');
  assert.equal(meta.client, 'chromium/desktop');
  assert.equal(unb64(meta.k2).length, 32);
  assert.equal(unb64(meta.ackCommit).length, 32);

  const { R } = await startRecipient(sender, size);
  await until(() => sender.state === 'done' && R.done, 10_000, 'both done');
  assert.deepEqual(S.states.at(-1), ['done', { acked: true }]);
  assert.deepEqual(dedupe(names(S.states)), ['creating', 'waiting', 'connecting', 'awaiting-accept', 'transferring', 'finalizing', 'done']);
  assert.deepEqual(dedupe(names(R.states)), ['joining', 'connecting', 'claiming', 'confirming', 'ready', 'transferring', 'finalizing', 'done']);
  assert.deepEqual(R.offers, [{ name: 'rapport final.pdf', size, mime: 'application/pdf' }]);
  assert.equal(R.done.name, 'rapport final.pdf');
  assert.equal(R.done.sink, 'memory');
  assert.deepEqual(await bytesOf(R.done.url), data);
  assert.equal(server.share(sender.shareId).status, 'exhausted');
  // exit machinery disarmed on `done`
  assert.equal(sessionStorage.getItem('oss.p2p.sender'), null);
  assert.equal(env.fire('beforeunload'), true);
  const reports = server.log.filter(([, t]) => t === 'report').map(([role, , b]) => [role, b.outcome, b.client]);
  assert.deepEqual(reports.sort(), [['recipient', 'done', 'chromium/desktop'], ['sender', 'done', 'chromium/desktop']]);
  assert.ok(server.log.some(([role, t, b]) => role === 'sender' && t === 'path' && b.type === 'direct'));
  assert.equal(S.progress.at(-1).bytes, size);
  assert.equal(S.progress.at(-1).path, 'direct');
});

test('session: a mangled K1 → auth_failed on both sides, no fallback, no read burnt', async () => {
  const { sender, S, size } = await startSender({ size: 10_000 });
  const { R } = await startRecipient(sender, size, { k1: b64url(randomBytes(32)) });
  await until(() => sender.state === 'failed' && R.states.at(-1)?.[0] === 'failed', 10_000);
  assert.deepEqual(S.states.at(-1), ['failed', { code: 'auth_failed', canFallback: false }]);
  assert.deepEqual(R.states.at(-1), ['failed', { code: 'auth_failed', awaitingFallback: false }]);
  assert.equal(sender.canFallback(), false);
  await assert.rejects(sender.fallbackToServer(), (e) => e.code === 'state');
  assert.equal(server.share(sender.shareId).status, 'active');
  assert.equal(S.errors.at(-1).code, 'auth_failed');
  await sender.stop();
});

test('session: a server adding its own fingerprint to the SDP (MITM) → auth_failed, no ciphertext', async () => {
  const { sender, S, size } = await startSender({ size: 10_000 });
  FakePC.mitm = true;
  const { R } = await startRecipient(sender, size);
  await until(() => sender.state === 'failed', 10_000);
  assert.equal(S.states.at(-1)[1].code, 'auth_failed');
  await until(() => R.states.at(-1)?.[0] === 'failed', 5000);
  assert.equal(R.offers.length, 0, 'record 0 never reached the recipient');
  await sender.stop();
});

test('session: no connection → 3 rebuilds then timeout; fallback upload; the recipient switches without a new proof', async () => {
  const { sender, S, data, size } = await startSender({ size: 50_000 });
  FakePC.connect = false;
  const { R, nonce } = await startRecipient(sender, size);
  await until(() => sender.state === 'failed', 10_000, 'sender gives up');
  assert.deepEqual(S.states.at(-1), ['failed', { code: 'timeout', canFallback: true }]);
  assert.ok(FakePC.all.length >= 4, 'the first PeerConnection and 3 rebuilds');
  assert.equal(S.states.filter(([s, d]) => s === 'reconnecting' && d.tier === 2).length, 3);
  await until(() => R.states.at(-1)?.[0] === 'failed', 5000, 'recipient failed');
  assert.deepEqual(R.states.at(-1), ['failed', { code: 'timeout', awaitingFallback: true }]);
  assert.equal(sender.canFallback(), true);

  await sender.fallbackToServer();
  assert.equal(sender.state, 'fallback-done');
  assert.equal(sessionStorage.getItem('oss.p2p.sender'), null, 'marker removed once the PUT succeeded');
  assert.equal(env.fire('beforeunload'), true, 'closing the page no longer touches the share');
  await until(() => R.states.at(-1)?.[0] === 'switched', 5000, 'recipient switched');
  const share = server.share(sender.shareId);
  assert.equal(share.mode, 'server');
  // what receive.js then does with the same verified session
  const claim = await api.claim(nonce);
  assert.equal(claim.mode, 'server');
  const k1 = sender.link.split('#')[1];
  const payload = await decryptStored({ k1: unb64url(k1), k2: claim.k2, shareId: sender.shareId, recipient: claim.recipient }, claim.blob);
  const { meta, headLength } = parseContainerHead(payload);
  assert.deepEqual(meta, { v: 2, type: 'file', name: 'rapport final.pdf', mime: 'application/pdf', size });
  assert.deepEqual(payload.subarray(headLength), data);
  // a late pagehide after the fallback must not close the server copy
  env.fire('pagehide');
  await settle();
  assert.equal(server.share(sender.shareId).status, 'active');
});

test('session: the channel dies mid-transfer → tier-2 rebuild, resume, byte-exact', async () => {
  const { sender, S, data, size } = await startSender({ size: 8 * 1024 * 1024 });
  let cut = false;
  const { R } = await startRecipient(sender, size, {
    onProgress: (p) => {
      if (!cut && p.bytes > 1024 * 1024) {
        cut = true;
        FakePC.all.find((pc) => pc.connected && !pc.closed).channel.closeBoth();
      }
    },
  });
  await until(() => sender.state === 'done' && R.done, 20_000, 'both done');
  assert.equal(cut, true);
  assert.ok(S.states.some(([s, d]) => s === 'reconnecting' && d.tier === 2));
  assert.ok(R.states.some(([s, d]) => s === 'reconnecting' && d.tier === 2));
  assert.ok(FakePC.all.length >= 4, 'a second generation');
  const offers = server.log.filter(([role, t]) => role === 'sender' && t === 'offer').map(([, , b]) => b.pc);
  assert.deepEqual([...new Set(offers)], [1, 2]);
  assert.deepEqual(await bytesOf(R.done.url), data);
  assert.deepEqual(S.states.at(-1), ['done', { acked: true }]);
  // Each side reports `none` when its PeerConnection goes away, so the server stops counting a relay room (§4.9).
  for (const role of ['sender', 'recipient']) {
    const paths = server.log.filter(([r, t]) => r === role && t === 'path').map(([, , b]) => b.type);
    assert.deepEqual(paths.slice(0, 3), ['direct', 'none', 'direct'], `${role} paths ${paths}`);
  }
});

test('session: a renegotiate for the lost channel during the TURN refresh wait counts as the same rebuild', async () => {
  const { sender, S, data, size } = await startSender({ size: 50_000 });
  server.turn = { ...server.turn, ttl: 100 }; // < 180 s left: every rebuild asks for fresh credentials…
  server.answerTurnRefresh = (role) => role === 'recipient'; // …and the sender waits the full 2 s for them
  FakePC.connect = false;
  const { R } = await startRecipient(sender, size);
  const tier2 = () => S.states.filter(([s, d]) => s === 'reconnecting' && d.tier === 2).length;
  await until(() => tier2() === 1, 5000, 'first rebuild');
  // The recipient saw its channel go (our closePeer) and asks for a rebuild of the generation being replaced.
  server.socketOf(sender.shareId, 'sender').push('renegotiate', { pc: 1, tier: 2 });
  FakePC.connect = true; // the next generation may connect
  await until(() => sender.state === 'done' && R.done, 15_000, 'both done').catch((e) => {
    throw new Error(`${e.message}: ${JSON.stringify(S.states)} / ${names(R.states)}`);
  });
  assert.equal(tier2(), 1, `states ${names(S.states)}`);
  const offers = server.log.filter(([role, t]) => role === 'sender' && t === 'offer').map(([, , b]) => b.pc);
  assert.deepEqual([...new Set(offers)], [1, 2], 'exactly one new generation');
  assert.deepEqual(await bytesOf(R.done.url), data);
});

async function startTextSender(text) {
  const S = { states: [], errors: [] };
  const sender = await startSenderSession({
    text, recipient: 'alice@dev.test', ttlHours: 2, config,
    on: { state: (st, d) => S.states.push([st, d]), error: (e) => S.errors.push(e) },
  });
  await until(() => sender.state === 'waiting', 5000, 'sender waiting');
  return { sender, S, size: new TextEncoder().encode(text).length };
}

test('session (r5): a Direct text is received in memory without a click and handed to the page', async () => {
  const text = `IBAN FR76 ${'€'.repeat(40_000)}`;
  const { sender, S, size } = await startTextSender(text);
  assert.equal(server.share(sender.shareId).meta.declaredSize, size, 'declaredSize = UTF-8 bytes of the text');
  const { R } = await startRecipient(sender, size, { autoAccept: false });
  await until(() => sender.state === 'done' && R.done, 10_000, 'both done');
  assert.deepEqual(S.states.at(-1), ['done', { acked: true }]);
  assert.deepEqual(R.offers, [], 'no offer, no "Enregistrer"');
  assert.equal(names(R.states).includes('ready'), false);
  assert.equal(R.done.type, 'text');
  assert.equal(R.done.acked, true);
  assert.equal(R.done.url, undefined);
  assert.equal(new TextDecoder().decode(R.done.content), text);
  assert.equal(server.share(sender.shareId).status, 'exhausted');
});

test('session (r5): a Direct text that cannot connect falls back to a server-mode text container', async () => {
  const { sender, size } = await startTextSender('top secret');
  FakePC.connect = false;
  const { nonce } = await startRecipient(sender, size, { autoAccept: false });
  await until(() => sender.state === 'failed', 10_000, 'sender gives up');
  await sender.fallbackToServer();
  assert.equal(sender.state, 'fallback-done');
  const claim = await api.claim(nonce);
  const k1 = sender.link.split('#')[1];
  const payload = await decryptStored({ k1: unb64url(k1), k2: claim.k2, shareId: sender.shareId, recipient: claim.recipient }, claim.blob);
  const { meta, headLength } = parseContainerHead(payload);
  assert.deepEqual(meta, { v: 2, type: 'text', size });
  assert.equal(new TextDecoder().decode(payload.subarray(headLength)), 'top secret');
});

test('session (r5): a text over the server-mode limit is refused before any share is created', async () => {
  await assert.rejects(
    startSenderSession({ text: 'x'.repeat(26_214_401), recipient: 'alice@dev.test', ttlHours: 2, config }),
    (e) => e.code === 'state',
  );
});

test('session: no WebRTC on the sender → abort unsupported to the recipient, fallback offered', async () => {
  const { sender, S, size } = await startSender({ size: 10_000 });
  globalThis.RTCPeerConnection = undefined; // e.g. Tor Browser, media.peerconnection.enabled=false
  const { R } = await startRecipient(sender, size);
  await until(() => sender.state === 'failed', 5000, 'sender failed');
  assert.deepEqual(S.states.at(-1), ['failed', { code: 'unsupported', canFallback: true }]);
  // The abort mirror leaves over signaling right after the state change: wait for it rather than race it.
  await until(
    () => server.log.some(([role, t, b]) => role === 'sender' && t === 'abort' && b.code === 'unsupported'),
    5000,
    'abort mirrored',
  );
  await until(() => R.states.at(-1)?.[0] === 'failed', 5000, 'recipient failed');
  assert.equal(R.states.at(-1)[1].code, 'unsupported');
  assert.equal(sender.canFallback(), true);
  await sender.stop();
});

test('session: a final signaling refusal marks the failure final; without a fallback leaving is no longer guarded', async () => {
  const small = await startSender({ size: 1000 });
  server.socketOf(small.sender.shareId, 'sender').serverClose(4403, 'forbidden');
  await until(() => small.sender.state === 'failed', 5000);
  assert.deepEqual(small.S.states.at(-1), ['failed', { code: 'protocol', canFallback: true, final: true }]);
  assert.equal(env.fire('beforeunload'), false, 'the file can still be dropped on the server: guarded');
  await small.sender.stop();

  const big = await startSender({ size: 26_214_401 });
  server.socketOf(big.sender.shareId, 'sender').serverClose(4403, 'forbidden');
  await until(() => big.sender.state === 'failed', 5000);
  assert.deepEqual(big.S.states.at(-1), ['failed', { code: 'protocol', canFallback: false, final: true }]);
  assert.equal(env.fire('beforeunload'), true, 'nothing left to lose by leaving');
  env.fire('pagehide'); // leaving still closes the share
  await settle();
  assert.equal(server.share(big.sender.shareId).status, 'closed');
});

test('session: a live channel re-reports its path on turn-creds (the server forgets it at each pairing)', async () => {
  const { sender, size } = await startSender({ size: 4 * 1024 * 1024 });
  let pushed = false;
  const { R } = await startRecipient(sender, size, {
    onProgress: (p) => {
      if (pushed || p.bytes < 512 * 1024) return;
      pushed = true;
      server.pair(sender.shareId); // a re-pairing (e.g. the recipient's signaling reconnected)
    },
  });
  await until(() => sender.state === 'done' && R.done, 20_000, 'both done');
  assert.equal(pushed, true);
  for (const role of ['sender', 'recipient']) {
    const paths = server.log.filter(([r, t]) => r === role && t === 'path').map(([, , b]) => b.type);
    assert.deepEqual(paths.slice(0, 2), ['direct', 'direct'], `${role} paths ${paths}`);
  }
});

test('session: a final signaling close while the recipient finalizes keeps the file and ends in done', async () => {
  const { sender, data, size } = await startSender({ size: 300_000 });
  const { R } = await startRecipient(sender, size, {
    onState: (s) => {
      // e.g. the same session opened in another tab: 4409 replaced, while the file is being committed
      if (s === 'finalizing') server.socketOf(sender.shareId, 'recipient')?.serverClose(4409, 'replaced');
    },
  });
  await until(() => R.done, 10_000, 'recipient done');
  await until(() => R.states.at(-1)?.[0] === 'done', 5000, 'recipient state done');
  assert.ok(!R.states.some(([s]) => s === 'closed' || s === 'failed'), `states ${names(R.states)}`);
  assert.deepEqual(await bytesOf(R.done.url), data);
  assert.equal(server.share(sender.shareId).status, 'exhausted', 'the ack (REST) went through');
  await until(() => sender.state === 'done', 5000, 'sender done');
});

test('session: ICE failure → tier-1 restart on the same PeerConnection, fingerprints re-checked, transfer completes', async () => {
  const { sender, S, data, size } = await startSender({ size: 6 * 1024 * 1024 });
  let kicked = false;
  const { R } = await startRecipient(sender, size, {
    onProgress: (p) => {
      if (kicked || p.bytes < 512 * 1024) return;
      kicked = true;
      const pc = FakePC.all[0]; // the sender's (offerer) PeerConnection
      pc.setState('iceConnectionState', 'iceconnectionstatechange', 'failed');
      setTimeout(() => pc.setState('iceConnectionState', 'iceconnectionstatechange', 'connected'), 50);
    },
  });
  await until(() => sender.state === 'done' && R.done, 20_000, 'both done');
  assert.ok(S.states.some(([s, d]) => s === 'reconnecting' && d.tier === 1));
  const offers = server.log.filter(([role, t]) => role === 'sender' && t === 'offer').map(([, , b]) => b.pc);
  assert.deepEqual(offers, [1, 1], 'an ICE-restart offer on the same generation');
  assert.equal(FakePC.all.length, 2, 'no rebuild');
  assert.deepEqual(await bytesOf(R.done.url), data);
});

test('session: a renegotiation carrying another fingerprint after CONFIRM → auth_failed', async () => {
  const { sender, S, size } = await startSender({ size: 6 * 1024 * 1024 });
  let kicked = false;
  const { R } = await startRecipient(sender, size, {
    onProgress: (p) => {
      if (kicked || p.bytes < 512 * 1024) return;
      kicked = true;
      FakePC.all[0].fp = randomBytes(32); // the next offer carries a different certificate
      FakePC.all[0].setState('iceConnectionState', 'iceconnectionstatechange', 'failed');
    },
  });
  await until(() => R.states.at(-1)?.[0] === 'failed', 10_000, 'recipient failed');
  assert.equal(R.states.at(-1)[1].code, 'auth_failed');
  await until(() => sender.state === 'failed', 5000);
  assert.deepEqual(S.states.at(-1), ['failed', { code: 'auth_failed', canFallback: false }]);
  await sender.stop();
});

test('session: "Arrêter" closes the share; a waiting recipient sees closed', async () => {
  const { sender, S, size } = await startSender({ size: 1000 });
  FakePC.connect = false;
  const { R } = await startRecipient(sender, size);
  await until(() => R.states.some(([s]) => s === 'connecting'), 5000);
  await sender.stop();
  assert.deepEqual(S.states.at(-1), ['closed', { reason: 'sender_stop' }]);
  assert.equal(server.share(sender.shareId).status, 'closed');
  assert.equal(sessionStorage.getItem('oss.p2p.sender'), null);
  await until(() => R.states.at(-1)?.[0] === 'closed', 5000);
  assert.deepEqual(R.states.at(-1), ['closed', { reason: 'sender_stop' }]);
});

test('session: pagehide sends bye + a sendBeacon close with the sender secret', async () => {
  const { sender, S } = await startSender({ size: 1000 });
  env.fire('pagehide');
  assert.equal(env.beacons.length, 1);
  assert.equal(env.beacons[0][0], `/api/shares/${sender.shareId}/close`);
  assert.equal(JSON.parse(env.beacons[0][1]).reason, 'pagehide');
  await until(() => sender.state === 'closed', 5000);
  assert.equal(S.states.at(-1)[1].reason, 'sender_bye');
  assert.equal(server.share(sender.shareId).status, 'closed');
  assert.ok(server.log.some(([role, t, b]) => role === 'sender' && t === 'bye' && b.reason === 'pagehide'));
});

test('session: a valid `done` is required; the 4410 exhausted close on reconnect also means delivered', async () => {
  const { sender, S, size } = await startSender({ size: 1000 });
  FakePC.connect = false;
  await startRecipient(sender, size);
  await until(() => sender.state === 'connecting', 5000);
  // the server (or a forger) pushes a `done` with a wrong token: ignored
  server.socketOf(sender.shareId, 'sender').push('done', { ackToken: b64url(randomBytes(32)) });
  await settle();
  assert.notEqual(sender.state, 'done');
  // the share got exhausted while this page was disconnected
  server.share(sender.shareId).status = 'exhausted';
  server.socketOf(sender.shareId, 'sender').serverClose(1006);
  await until(() => sender.state === 'done', 5000);
  assert.deepEqual(S.states.at(-1), ['done', { acked: true }]);
});

test('recoverAfterReload: cancels a share whose page is gone; keeps a live duplicate; nothing without a marker', async () => {
  assert.equal(await recoverAfterReload(), null);

  const live = await startSender({ size: 1000 });
  assert.equal(await recoverAfterReload(), null, 'duplicated tab: the sender is online');
  assert.equal(server.share(live.sender.shareId).status, 'active');
  await live.sender.stop();

  const gone = await startSender({ size: 1000 });
  const marker = sessionStorage.getItem('oss.p2p.sender');
  // the page dies without pagehide: its socket drops and cannot come back
  const accept = server.accept.bind(server);
  server.accept = (ws) => setImmediate(() => ws.serverClose(1006));
  server.socketOf(gone.sender.shareId, 'sender').serverClose(1006);
  await settle();
  sessionStorage.setItem('oss.p2p.sender', marker);
  const out = await recoverAfterReload();
  assert.deepEqual(out, { shareId: gone.sender.shareId, recipient: 'alice@dev.test', cancelled: true });
  assert.equal(server.share(gone.sender.shareId).status, 'closed');
  assert.equal(server.share(gone.sender.shareId).closeReason, 'sender_reload');
  assert.equal(sessionStorage.getItem('oss.p2p.sender'), null);
  server.accept = accept;
  await until(() => gone.sender.state === 'closed', 20_000, 'the old session learns it');
  assert.ok(FakeWebSocket.all.length > 0);
});
