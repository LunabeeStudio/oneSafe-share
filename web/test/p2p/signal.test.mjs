// Signaling client (web/public/p2p/signal.js): envelope, seq, reconnect policy and REST probe (SPEC §4.2, §4.8, §9.3).
import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as C from '../../public/p2p/constants.js';
import { connectSignal } from '../../public/p2p/signal.js';
import { FakeClock, settle } from './harness.mjs';

class FakeWS {
  static all = [];

  constructor(url) {
    this.url = url;
    this.readyState = 0;
    this.sent = [];
    this.closedWith = null;
    FakeWS.all.push(this);
  }

  send(text) {
    this.sent.push(JSON.parse(text));
  }

  close(code) {
    this.closedWith = code;
    this.readyState = 3;
  }

  // test side
  open() {
    this.readyState = 1;
    this.onopen?.();
  }

  push(seq, t, b = {}) {
    this.onmessage?.({ data: JSON.stringify({ sig: 1, build: 'srv', seq, t, b }) });
  }

  drop(code, reason = '') {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
}

function connect(opts = {}) {
  FakeWS.all = [];
  const clock = new FakeClock();
  const messages = [];
  const states = [];
  const sig = connectSignal({
    path: '/api/shares/x/signal', url: 'ws://test/api/shares/x/signal', hello: { secret: 'S' }, build: 'abc123',
    WebSocketImpl: FakeWS, clock, random: () => 0.5, onMessage: (t, b) => messages.push([t, b]),
    onState: (s, info) => states.push([s, info]), ...opts,
  });
  return { sig, clock, messages, states, ws: () => FakeWS.all.at(-1) };
}

test('envelope: hello first (seq 0), nothing else before welcome, then increasing seq', () => {
  const { sig, ws, states } = connect();
  assert.equal(ws().url, 'ws://test/api/shares/x/signal');
  ws().open();
  assert.deepEqual(ws().sent, [{ sig: 1, build: 'abc123', seq: 0, t: 'hello', b: { secret: 'S' } }]);
  assert.equal(sig.send('path', { type: 'direct' }), false, 'before welcome');
  ws().push(0, 'welcome', { role: 'sender' });
  assert.deepEqual(states.at(-1), ['open', {}]);
  assert.equal(sig.ready, true);
  assert.equal(sig.send('path', { type: 'direct' }), true);
  assert.equal(sig.send('report', { outcome: 'done' }), true);
  assert.deepEqual(ws().sent.map((m) => [m.seq, m.t]), [[0, 'hello'], [1, 'path'], [2, 'report']]);
});

test('envelope: a message over 7000 B is not sent; an invalid build is replaced', () => {
  const { sig, ws } = connect({ build: 'bad build!' });
  ws().open();
  ws().push(0, 'welcome');
  assert.equal(ws().sent[0].build, 'unknown');
  assert.equal(sig.send('offer', { pc: 1, sdp: 'x'.repeat(C.ENVELOPE_MAX_BYTES) }), false);
  assert.equal(sig.send('offer', { pc: 1, sdp: 'x'.repeat(100) }), true);
  assert.equal(ws().sent.at(-1).seq, 1, 'a refused message does not consume a seq');
});

test('server seq: non-increasing messages are dropped; malformed ones ignored', () => {
  const { ws, messages } = connect();
  ws().open();
  ws().push(0, 'welcome');
  ws().push(1, 'peer-ready', { session: 'a' });
  ws().push(1, 'peer-ready', { session: 'dup' });
  ws().push(0, 'claimed');
  ws().onmessage({ data: 'not json' });
  ws().onmessage({ data: JSON.stringify({ seq: 5 }) });
  ws().push(4, 'claimed', [1, 2]);
  assert.deepEqual(messages, [['welcome', {}], ['peer-ready', { session: 'a' }], ['claimed', {}]]);
});

test('reconnect: 1006 → backoff 1, 2, 4 s…, hello again on the new socket with seq reset', async () => {
  const { sig, ws, clock, states } = connect();
  ws().open();
  ws().push(0, 'welcome');
  sig.send('path', { type: 'relay' });
  ws().drop(1006);
  assert.deepEqual(states.at(-1), ['reconnecting', { code: 1006, reason: '' }]);
  assert.equal(FakeWS.all.length, 1);
  await clock.advance(999);
  assert.equal(FakeWS.all.length, 1);
  await clock.advance(1);
  assert.equal(FakeWS.all.length, 2);
  ws().drop(1006); // never opened
  await clock.advance(2000);
  assert.equal(FakeWS.all.length, 3);
  ws().open();
  assert.deepEqual(ws().sent, [{ sig: 1, build: 'abc123', seq: 0, t: 'hello', b: { secret: 'S' } }]);
  ws().push(0, 'welcome');
  ws().drop(1012, 'restart');
  await clock.advance(1000);
  assert.equal(FakeWS.all.length, 4, 'backoff restarts after a welcome');
});

test('reconnect: final codes stop; close() ends silently', async () => {
  const a = connect();
  a.ws().open();
  a.ws().push(0, 'welcome');
  a.ws().drop(4410, 'exhausted');
  assert.deepEqual(a.states.at(-1), ['closed', { code: 4410, reason: 'exhausted' }]);
  await a.clock.advance(60_000);
  assert.equal(FakeWS.all.length, 1);

  const b = connect();
  b.ws().open();
  b.ws().push(0, 'welcome');
  const before = b.states.length;
  b.sig.close();
  assert.equal(b.ws().closedWith, 1000);
  assert.equal(b.states.length, before, 'no callback on close()');
  assert.equal(b.sig.send('path', { type: 'direct' }), false);
});

test('probe: after 3 attempts that never opened, a terminal REST answer ends the connection', async () => {
  let probes = 0;
  const verdicts = [null, { code: 4410, reason: 'closed' }];
  const { ws, clock, states } = connect({
    probe: async () => verdicts[probes++],
  });
  for (let i = 0; i < 6; i++) {
    ws().drop(1006);
    await settle(2);
    if (states.at(-1)[0] === 'closed') break;
    await clock.advance(20_000);
  }
  assert.equal(probes, 2);
  assert.deepEqual(states.at(-1), ['closed', { code: 4410, reason: 'closed' }]);
  assert.equal(FakeWS.all.length, 6);
});

test('deadline: an unclaimed recipient stops reconnecting once its verified window is over', async () => {
  const { sig, ws, clock, states } = connect({ deadline: 5000 });
  ws().open();
  ws().push(0, 'welcome');
  ws().drop(1006);
  await clock.advance(1000);
  assert.equal(FakeWS.all.length, 2);
  await clock.advance(5000);
  ws().drop(1006);
  assert.deepEqual(states.at(-1), ['closed', { code: 4408, reason: 'deadline' }]);
  // a claimed session has no deadline
  const b = connect({ deadline: 1 });
  b.sig.setDeadline(null);
  await b.clock.advance(10);
  b.ws().drop(1006);
  assert.equal(b.states.at(-1)[0], 'reconnecting');
  assert.ok(sig);
});

test('retryCode: the sender keeps retrying a 4426 at the 15 s cap', async () => {
  const { ws, clock, states } = connect({ retryCode: (code) => code === 4426 });
  ws().drop(4426, 'sig_version');
  assert.deepEqual(states.at(-1), ['reconnecting', { code: 4426, reason: 'sig_version' }]);
  await clock.advance(14_999);
  assert.equal(FakeWS.all.length, 1);
  await clock.advance(1);
  assert.equal(FakeWS.all.length, 2);
});
