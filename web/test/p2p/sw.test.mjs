// The /dl/ download worker (web/public/sw.js, SPEC §9.5) run in a vm context with a fake `self`, real MessagePorts
// and real Response/ReadableStream: handshake, headers, backpressure acks, end/abort/cancel, unknown ids, kill switch.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const SOURCE = readFileSync(new URL('../../public/sw.js', import.meta.url), 'utf8');
const ID = 'ab'.repeat(16);

function loadWorker({ kill = false } = {}) {
  const src = kill ? SOURCE.replace('const KILL = false;', 'const KILL = true;') : SOURCE;
  assert.notEqual(src, kill ? SOURCE : null, 'kill switch constant present');
  const listeners = {};
  const self = {
    location: new URL('http://localhost:8600/sw.js'),
    registration: { unregister: async () => (self.unregistered = true) },
    addEventListener: (type, fn) => (listeners[type] ??= []).push(fn),
    skipWaiting: () => assert.fail('sw.js must never call skipWaiting()'),
  };
  const unrefTimeout = (fn, ms) => {
    const h = setTimeout(fn, ms);
    h.unref(); // the 60 s registration expiry must not hold the test process
    return h;
  };
  const ctx = vm.createContext({
    self, Response, ReadableStream, CountQueuingStrategy, URL, setTimeout: unrefTimeout, clearTimeout, Uint8Array,
    ArrayBuffer, Error,
  });
  vm.runInContext(src, ctx, { filename: 'sw.js' });
  const fire = (type, ev) => {
    for (const fn of listeners[type] ?? []) fn(ev);
  };
  const ports = [];
  /** postMessage from the page to registration.active, with a fresh MessageChannel. */
  const post = (data) => {
    const ch = new MessageChannel();
    const inbox = [];
    ch.port1.onmessage = (e) => inbox.push(e.data);
    ch.port1.unref(); // a failed test must not keep the process alive
    ch.port2.unref();
    ports.push(ch.port1);
    fire('message', { data, ports: [ch.port2], waitUntil() {} });
    return { port: ch.port1, inbox };
  };
  const fetchDl = (path) => {
    let response = null;
    fire('fetch', { request: { url: `http://localhost:8600${path}` }, respondWith: (r) => (response = r) });
    return response;
  };
  return { self, fire, post, fetchDl, listeners, close: () => ports.forEach((p) => p.close()) };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));
async function waitFor(cond, what) {
  for (let i = 0; i < 400 && !cond(); i++) await tick();
  assert.ok(cond(), `timed out: ${what}`);
}

test('sw: probe ping answers pong; no install-time skipWaiting', async () => {
  const w = loadWorker();
  w.fire('install', { waitUntil() {} });
  w.fire('activate', { waitUntil() {} });
  const { inbox } = w.post({ type: 'ping', id: 'probe' });
  await waitFor(() => inbox.length === 1, 'pong');
  assert.equal(inbox[0].type, 'pong');
  assert.equal(w.self.unregistered, undefined);
  w.close();
});

test('sw: register handshake validates id, name, size and protocol version', async () => {
  const w = loadWorker();
  const ok = w.post({ type: 'register', id: ID, name: 'a.bin', size: 3, version: 1 });
  const dup = w.post({ type: 'register', id: ID, name: 'a.bin', size: 3, version: 1 });
  const bads = [
    { type: 'register', id: 'xyz', name: 'a', size: 1, version: 1 },
    { type: 'register', id: 'cd'.repeat(16), name: '', size: 1, version: 1 },
    { type: 'register', id: 'cd'.repeat(16), name: 'a', size: -1, version: 1 },
    { type: 'register', id: 'cd'.repeat(16), name: 'a', size: 1, version: 2 },
  ].map((m) => w.post(m));
  await waitFor(() => ok.inbox.length && dup.inbox.length && bads.every((b) => b.inbox.length), 'answers');
  assert.deepEqual(ok.inbox, [{ type: 'registered', id: ID }]);
  assert.deepEqual(dup.inbox, [{ type: 'error' }]);
  for (const b of bads) assert.deepEqual(b.inbox, [{ type: 'error' }]);
  w.close();
});

test('sw: /dl/<id> streams the chunks as an attachment, with acks and a clean end', async () => {
  const w = loadWorker();
  const { port, inbox } = w.post({ type: 'register', id: ID, name: 'contrat signé (v2).pdf', size: 6, version: 1 });
  await waitFor(() => inbox.length === 1, 'registered');
  assert.equal(w.fetchDl('/other.js'), null, 'outside /dl/: not intercepted');
  const res = w.fetchDl(`/dl/${ID}`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Content-Type'), 'application/octet-stream');
  assert.equal(
    res.headers.get('Content-Disposition'),
    `attachment; filename="contrat sign_ (v2).pdf"; filename*=UTF-8''contrat%20sign%C3%A9%20%28v2%29.pdf`,
  );
  assert.equal(res.headers.get('Content-Length'), '6');
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(res.headers.get('Content-Security-Policy'), 'sandbox');
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  await waitFor(() => inbox.some((m) => m.type === 'started'), 'started');
  for (const part of [[1, 2, 3], [4, 5, 6]]) {
    const buf = Uint8Array.from(part).buffer;
    port.postMessage({ type: 'chunk', data: buf }, [buf]);
  }
  await waitFor(() => inbox.filter((m) => m.type === 'ack').length === 2, 'acks');
  port.postMessage({ type: 'end' });
  assert.deepEqual([...new Uint8Array(await res.arrayBuffer())], [1, 2, 3, 4, 5, 6]);
  // a second navigation to the same id (or any unknown id) gets 204: the page stays put
  assert.equal(w.fetchDl(`/dl/${ID}`).status, 204);
  assert.equal(w.fetchDl(`/dl/${'ef'.repeat(16)}`).status, 204);
  w.close();
});

test('sw: acks follow the consumer (bounded queue), not the producer', async () => {
  const w = loadWorker();
  const { port, inbox } = w.post({ type: 'register', id: ID, name: 'big.bin', size: 10, version: 1 });
  await waitFor(() => inbox.length === 1, 'registered');
  const res = w.fetchDl(`/dl/${ID}`);
  for (let i = 0; i < 10; i++) {
    const buf = Uint8Array.of(i).buffer;
    port.postMessage({ type: 'chunk', data: buf }, [buf]);
  }
  await tick();
  await tick();
  const early = inbox.filter((m) => m.type === 'ack').length;
  assert.ok(early <= 4, `${early} acks with nobody reading`);
  const reader = res.body.getReader();
  const got = [];
  while (got.length < 10) got.push(...(await reader.read()).value);
  await waitFor(() => inbox.filter((m) => m.type === 'ack').length === 10, 'all acks');
  assert.deepEqual(got, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  w.close();
});

test('sw: abort errors the download (never a truncated "complete" file); a user cancel reaches the page', async () => {
  const w = loadWorker();
  const a = w.post({ type: 'register', id: ID, name: 'a.bin', size: 100, version: 1 });
  await waitFor(() => a.inbox.length === 1, 'registered');
  const res = w.fetchDl(`/dl/${ID}`);
  const buf = Uint8Array.of(1, 2).buffer;
  a.port.postMessage({ type: 'chunk', data: buf }, [buf]);
  a.port.postMessage({ type: 'abort' });
  const reader = res.body.getReader();
  await assert.rejects(async () => {
    for (;;) if ((await reader.read()).done) break;
  }, /incomplete/);

  const id2 = 'cd'.repeat(16);
  const b = w.post({ type: 'register', id: id2, name: 'b.bin', size: 100, version: 1 });
  await waitFor(() => b.inbox.length === 1, 'registered');
  const res2 = w.fetchDl(`/dl/${id2}`);
  await res2.body.cancel();
  await waitFor(() => b.inbox.some((m) => m.type === 'cancelled'), 'cancelled');
  w.close();
});

test('sw: a download whose navigation never came is not served after an abort', async () => {
  const w = loadWorker();
  const { port, inbox } = w.post({ type: 'register', id: ID, name: 'a.bin', size: 1, version: 1 });
  await waitFor(() => inbox.length === 1, 'registered');
  port.postMessage({ type: 'abort' }); // the page gave up waiting for 'started'
  await tick();
  assert.equal(w.fetchDl(`/dl/${ID}`).status, 204);
  w.close();
});

test('sw: KILL = true unregisters on activate and refuses every download', async () => {
  const w = loadWorker({ kill: true });
  let pending;
  w.fire('activate', { waitUntil: (p) => (pending = p) });
  await pending;
  assert.equal(w.self.unregistered, true);
  const probe = w.post({ type: 'ping', id: 'probe' });
  const reg = w.post({ type: 'register', id: ID, name: 'a.bin', size: 1, version: 1 });
  await waitFor(() => probe.inbox.length && reg.inbox.length, 'answers');
  assert.equal(probe.inbox[0].type, 'killed');
  assert.equal(reg.inbox[0].type, 'killed');
  assert.equal(w.fetchDl(`/dl/${ID}`).status, 204);
  w.close();
});
