// OSP/1 engine (web/public/p2p/osp.js) over in-memory channels: oneSafe6_common/share-protocol/SPEC.md §3 and the engine list of §12.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { RECORD_BYTES, b64url, packContainerHead, randomBytes, recordCount, unhex } from '../../public/crypto.js';
import * as C from '../../public/p2p/constants.js';
import { EngineError } from '../../public/p2p/errors.js';
import {
  FLAG_FINAL, FRAME, OspError, decodeFrame, encodeAck, encodeData, encodeFrame,
} from '../../public/p2p/osp.js';
import {
  FakeClock, describeFrame, makeFile, mulberry32, pattern, sdpWithFingerprint, settle, sleep, testSink, transferSetup,
  until,
} from './harness.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/share-v2.json', import.meta.url), 'utf8'));

async function sameBytes(t) {
  const want = new Uint8Array(await t.file.arrayBuffer());
  const got = t.sink.bytes();
  assert.equal(got.length, want.length, 'written length');
  assert.ok(got.every((b, i) => b === want[i]), 'written bytes differ');
}

/** Rewrites the JSON body of one frame type (the CONFIRM MAC does not cover MANIFEST/START). */
function rewrite(name, edit) {
  return (frame) => {
    const d = describeFrame(frame);
    if (d.name !== name) return 'pass';
    const body = JSON.parse(new TextDecoder().decode(frame.subarray(2)));
    return encodeFrame(frame[0], frame[1], edit(body));
  };
}

const helloBody = (role, extra = {}) => ({
  proto: 'OSP', vmin: 1, vmax: 1, role, caps: [], rand: b64url(randomBytes(16)), ...extra,
});

// ---------------------------------------------------------------- codec

test('codec: JSON frames round-trip and keep their exact bytes for the transcript', () => {
  const frame = encodeFrame(FRAME.HELLO, 0, helloBody('sender', { transferId: 'e0'.repeat(16) }));
  const f = decodeFrame(frame);
  assert.equal(f.type, FRAME.HELLO);
  assert.equal(f.body.role, 'sender');
  assert.equal(f.body.transferId, 'e0'.repeat(16));
  assert.deepEqual(f.raw, frame);
});

test('codec: the HELLO frames of the crypto vectors decode', () => {
  const cf = vectors.confirm.find((v) => v.name === 'cf-role1');
  const s = decodeFrame(unhex(cf.helloSender));
  const r = decodeFrame(unhex(cf.helloRecipient));
  assert.equal(s.body.role, 'sender');
  assert.equal(s.body.transferId, cf.transferId);
  assert.equal(r.body.role, 'recipient');
  assert.equal(r.body.transferId, undefined);
});

test('codec: DATA and ACK binary layouts', () => {
  const ct = randomBytes(40);
  const data = encodeData(0x01020304, ct, true);
  assert.deepEqual([...data.subarray(0, 6)], [FRAME.DATA, FLAG_FINAL, 1, 2, 3, 4]);
  const d = decodeFrame(data);
  assert.equal(d.index, 0x01020304);
  assert.equal(d.final, true);
  assert.deepEqual(d.ciphertext, ct);
  const ack = decodeFrame(encodeAck(17, 273));
  assert.equal(ack.nextNeeded, 17);
  assert.equal(ack.creditLimit, 273);
  assert.equal(encodeAck(1, 2).length, 10);
});

test('codec: unknown types ≥ 0x80 are ignored, anything else malformed is a protocol error', () => {
  assert.equal(decodeFrame(Uint8Array.of(0x90, 0x07, 1, 2, 3)).ignored, true);
  const bad = [
    Uint8Array.of(0x01),
    Uint8Array.of(0x20, 0, 0),
    Uint8Array.of(FRAME.DATA, 0x02, 0, 0, 0, 0),
    Uint8Array.of(FRAME.ACK, 0, 0, 0, 0, 1),
    Uint8Array.of(FRAME.ACK, 1, 0, 0, 0, 1, 0, 0, 0, 2),
    encodeFrame(FRAME.START, 1, { fromRecord: 0 }),
    Uint8Array.of(FRAME.START, 0, 0x7b),
    encodeFrame(FRAME.START, 0, { fromRecord: -1 }),
    encodeFrame(FRAME.START, 0, [1]),
    encodeFrame(FRAME.HELLO, 0, helloBody('sender')), // sender without transferId
    encodeFrame(FRAME.HELLO, 0, { ...helloBody('recipient'), vmin: 2, vmax: 1 }),
    encodeFrame(FRAME.HELLO, 0, { ...helloBody('recipient'), proto: 'XYZ' }),
    encodeFrame(FRAME.CONFIRM, 0, { mac: b64url(randomBytes(31)) }),
    encodeFrame(FRAME.MANIFEST, 0, { transferId: 'e0'.repeat(16), run: b64url(randomBytes(24)), recordSize: RECORD_BYTES,
      totalRecords: 2, payloadLength: 70000, entries: [{ id: 0, firstRecord: 0, records: 3 }] }),
    new Uint8Array(C.MAX_FRAME_BYTES + 1),
  ];
  for (const frame of bad) {
    assert.throws(() => decodeFrame(frame), (e) => e instanceof OspError && e.code === 'protocol', describeFrame(frame).name);
  }
  assert.throws(() => encodeFrame(FRAME.ABORT, 0, { code: 'protocol', msg: 'x'.repeat(9000) }), OspError);
});

test('codec: an ABORT is always an abort, with an unknown code read as protocol', () => {
  assert.equal(decodeFrame(encodeFrame(FRAME.ABORT, 0, { code: 'integrity', msg: 'x' })).body.code, 'integrity');
  assert.equal(decodeFrame(encodeFrame(FRAME.ABORT, 0, { code: 'nope' })).body.code, 'protocol');
  assert.equal(decodeFrame(Uint8Array.of(FRAME.ABORT, 0, 0x7b)).body.code, 'protocol');
});

// ---------------------------------------------------------------- happy paths

const headLength = (size) => packContainerHead({ type: 'file', name: 'contrat signé.pdf', mime: 'application/pdf', size }).length;

for (const [label, size] of [
  ['N = 1 (10 KiB)', 10 * 1024],
  ['N = 1, empty file (record 0 is FINAL)', 0],
  ['payload an exact multiple of R (full final record)', 2 * RECORD_BYTES - headLength(2 * RECORD_BYTES)],
  ['payload R + 1', RECORD_BYTES + 1 - headLength(RECORD_BYTES)],
  ['40 records', 39 * RECORD_BYTES + 777],
]) {
  test(`transfer: ${label}`, async () => {
    const t = transferSetup({ size });
    t.connect();
    await until(t.bothEnded, 20_000, 'both ends');
    assert.deepEqual(t.result.sender, { done: { acked: true } });
    assert.equal(t.result.recipient.done.size, size);
    assert.equal(t.result.recipient.done.name, 'contrat signé.pdf');
    assert.equal(t.result.recipient.done.url, 'blob:test');
    assert.equal(t.result.recipient.done.acked, true);
    await sameBytes(t);
    assert.equal(t.sink.closed, true);
    assert.deepEqual(t.acks, [await t.ackToken()]);
    const manifest = t.framesFrom('sender', 'MANIFEST')[0].body;
    assert.equal(manifest.totalRecords, recordCount(manifest.payloadLength));
    assert.equal(manifest.payloadLength, size + headLength(size));
    const complete = t.framesFrom('recipient', 'COMPLETE');
    assert.deepEqual(complete.map((f) => f.body), [{ records: manifest.totalRecords, bytes: size }]);
  });
}

test('transfer: progress is monotonic and ends at the declared size on both sides', async () => {
  const t = transferSetup({ size: 20 * RECORD_BYTES });
  t.connect();
  await until(t.bothEnded, 20_000);
  for (const side of ['sender', 'recipient']) {
    const recs = t.log[side].filter((e) => e[0] === 'progress').map((e) => e[1]);
    assert.ok(recs.length > 0);
    assert.ok(recs.every((r, i) => i === 0 || r >= recs[i - 1]), `${side} progress not monotonic`);
  }
  assert.equal(t.sender.progress.bytes, t.file.size);
  assert.equal(t.recipient.progress.bytes, t.file.size);
});

// ---------------------------------------------------------------- flow control

test('credit: no bulk DATA before accept(), the window is never exceeded, ACK every 16 written records', async () => {
  const clock = new FakeClock(); // the 250 ms ACK timer never fires: count-based ACKs only
  let credit = 0;
  const violations = [];
  const t = transferSetup({
    size: 39 * RECORD_BYTES + 100, autoAccept: false, recipientClock: clock,
    pair: {
      onSend: (ch, frame) => {
        const f = describeFrame(frame);
        if (ch.name === 'sender' && f.name === 'DATA' && f.index >= credit) violations.push([f.index, credit]);
      },
      onDeliver: (ch, frame) => {
        const f = describeFrame(frame);
        if (ch.name === 'sender' && f.name === 'ACK') credit = Math.max(credit, f.creditLimit);
      },
    },
  });
  t.connect();
  await until(() => t.recipient.phase === 'ready', 10_000, 'offer');
  await settle();
  assert.deepEqual(t.framesFrom('sender', 'DATA').map((f) => f.index), [0], 'only record 0 before the click');
  assert.equal(t.sender.phase, 'awaiting-accept');
  await t.recipient.accept();
  await until(t.bothEnded, 20_000);
  assert.deepEqual(violations, []);
  const acks = t.framesFrom('recipient', 'ACK').map((f) => [f.nextNeeded, f.creditLimit]);
  assert.deepEqual(acks, [[0, 1], [1, 257], [17, 273], [33, 289], [40, 40]]);
  await sameBytes(t);
});

test('credit: a DATA beyond the granted credit is a protocol error', async () => {
  const t = transferSetup({
    size: 5 * RECORD_BYTES, autoAccept: false,
    pair: {
      filter: (frame) => {
        const f = describeFrame(frame);
        // record 0 is the only one allowed before the click: smuggle record 1 right behind it
        return f.name === 'DATA' && f.index === 0 ? [frame, encodeData(1, randomBytes(RECORD_BYTES + 16), false)] : 'pass';
      },
    },
  });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(t.result.recipient.aborted, 'protocol');
  await until(() => t.result.sender !== null);
  assert.deepEqual(t.result.sender, { aborted: 'protocol', by: 'peer' });
});

test('backpressure: send() waits on bufferedAmount, the channel queue never overflows', async () => {
  const t = transferSetup({
    size: 200 * RECORD_BYTES,
    pair: { cap: C.HIGH_WATER + C.MAX_FRAME_BYTES * 2, delay: () => 1 },
  });
  const pair = t.connect();
  await until(t.bothEnded, 60_000);
  assert.equal(pair.a.overflowed, false, 'OperationError: queue overflow');
  assert.ok(pair.a.maxBuffered > C.BUFFERED_LOW, `no real pressure (max ${pair.a.maxBuffered})`);
  assert.ok(pair.a.maxBuffered <= C.HIGH_WATER + C.MAX_FRAME_BYTES, `buffered ${pair.a.maxBuffered}`);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('finalize: ACK{N,N} reaches the sender before sink.close() resolves; COMPLETE only after', async () => {
  let open;
  const gate = new Promise((resolve) => (open = resolve));
  const sink = testSink({ closeGate: gate });
  const t = transferSetup({ size: 3 * RECORD_BYTES, sink });
  const pair = t.connect();
  const total = recordCount(3 * RECORD_BYTES + headLength(3 * RECORD_BYTES));
  await until(() => t.sender.phase === 'finalizing', 10_000, 'sender finalizing');
  assert.equal(sink.closing, true);
  assert.equal(sink.closed, false);
  const lastAck = describeFrame(pair.a.received.filter((f) => describeFrame(f).name === 'ACK').at(-1));
  assert.deepEqual([lastAck.nextNeeded, lastAck.creditLimit], [total, total]);
  assert.equal(t.framesFrom('recipient', 'COMPLETE').length, 0);
  assert.deepEqual(t.sender.detail, { complete: false });
  open();
  await until(t.bothEnded, 10_000);
  assert.equal(t.framesFrom('recipient', 'COMPLETE').length, 1);
  assert.equal(t.result.sender.done.acked, true);
});

// ---------------------------------------------------------------- timers

test('accept: a click later than PROGRESS_TIMEOUT_MS does not abort', async () => {
  const clock = new FakeClock();
  const t = transferSetup({ size: 4 * RECORD_BYTES, clock, autoAccept: false });
  t.connect();
  await until(() => t.recipient.phase === 'ready', 10_000, 'offer');
  await clock.advance(C.PROGRESS_TIMEOUT_MS + 10_000);
  await settle();
  assert.equal(t.result.sender, null);
  assert.equal(t.result.recipient, null);
  await t.recipient.accept();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('accept: no click within ACCEPT_TIMEOUT_MS → timeout on both sides, nothing written', async () => {
  const clock = new FakeClock();
  const t = transferSetup({ size: 4 * RECORD_BYTES, clock, autoAccept: false });
  t.connect();
  await until(() => t.recipient.phase === 'ready', 10_000, 'offer');
  await clock.advance(C.ACCEPT_TIMEOUT_MS + 1000);
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'timeout');
  assert.equal(t.result.sender.aborted, 'timeout');
  assert.equal(t.sink.writes, 0);
  await assert.rejects(t.recipient.accept(), (e) => e instanceof EngineError && e.code === 'state');
});

test('progress: no new record for PROGRESS_TIMEOUT_MS after the click → timeout', async () => {
  const clock = new FakeClock();
  let stall = false;
  const t = transferSetup({
    size: 30 * RECORD_BYTES, clock,
    pair: { filter: (frame) => (stall && describeFrame(frame).name === 'DATA' ? 'drop' : 'pass') },
    sink: testSink(),
  });
  t.connect();
  await until(() => t.recipient.nextNeeded >= 5, 10_000, 'some records');
  stall = true; // the channel keeps "working" but delivers nothing
  await settle();
  await clock.advance(C.PROGRESS_TIMEOUT_MS + 1000);
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted ?? t.result.sender.aborted, 'timeout');
  assert.ok(t.sink.aborted, 'sink aborted');
});

test('handshake: no peer HELLO within HELLO_TIMEOUT_MS → timeout', async () => {
  const clock = new FakeClock();
  const t = transferSetup({ size: 100, clock, pair: { filter: (f) => (describeFrame(f).name === 'HELLO' ? 'drop' : 'pass') } });
  t.connect();
  await settle();
  await clock.advance(C.HELLO_TIMEOUT_MS + 10);
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'timeout');
  assert.equal(t.result.recipient.aborted, 'timeout');
});

// ---------------------------------------------------------------- resume (tier 2)

test('tier 2: a lost channel resumes from the last written record with a new run header', async () => {
  let dataSeen = 0;
  const t = transferSetup({
    size: 30 * RECORD_BYTES + 5,
    onLost: (side) => {
      if (side === 'sender') setImmediate(() => t.connect());
    },
    pair: {
      filter: (frame, { channel }) => {
        if (describeFrame(frame).name !== 'DATA') return 'pass';
        if (++dataSeen === 12) {
          channel.closeBoth(); // the PeerConnection dies mid-transfer
          return 'drop';
        }
        return 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 20_000);
  assert.equal(t.links.length, 2);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
  const runs = t.framesFrom('sender', 'MANIFEST').map((f) => f.body.run);
  assert.equal(runs.length, 2);
  assert.notEqual(runs[0], runs[1], 'a resumed run has a new run header');
  const starts = t.framesFrom('recipient', 'START').map((f) => f.body.fromRecord);
  assert.equal(starts[0], 0);
  assert.ok(starts[1] >= 1 && starts[1] <= 11, `resume from ${starts[1]}`);
  const second = t.links[1].a.sentFrames.map(describeFrame).filter((f) => f.name === 'DATA').map((f) => f.index);
  assert.equal(second[0], starts[1], 'DATA restarts at START.fromRecord');
  // every record written exactly once
  assert.equal(t.sink.bytes().length, t.file.size);
});

test('tier 2: repeated random disconnects (seeded) still deliver a byte-exact file', async () => {
  const rng = mulberry32(20261013);
  let left = 3;
  const t = transferSetup({
    size: 60 * RECORD_BYTES + 3,
    onLost: (side) => {
      if (side === 'sender') setImmediate(() => t.connect());
    },
    pair: {
      delay: () => (rng() < 0.1 ? 1 : 0),
      filter: (frame, { channel }) => {
        if (left > 0 && describeFrame(frame).name === 'DATA' && rng() < 0.05) {
          left--;
          channel.closeBoth();
          return 'drop';
        }
        return 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 30_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('tier 2: a resumed MANIFEST with another totalRecords → size_mismatch', async () => {
  let dataSeen = 0;
  const t = transferSetup({
    size: 20 * RECORD_BYTES,
    onLost: (side) => {
      if (side !== 'sender') return;
      setImmediate(() =>
        t.connect({
          filter: rewrite('MANIFEST', (m) => ({ ...m, totalRecords: m.totalRecords + 1, entries: [{ id: 0, firstRecord: 0, records: m.totalRecords + 1 }] })),
        }),
      );
    },
    pair: { filter: (f, { channel }) => (describeFrame(f).name === 'DATA' && ++dataSeen === 6 ? (channel.closeBoth(), 'drop') : 'pass') },
  });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(t.result.recipient.aborted, 'size_mismatch');
  assert.ok(t.sink.aborted);
});

test('tier 2: a resumed MANIFEST reusing an earlier run header → protocol (no GCM nonce reuse)', async () => {
  let dataSeen = 0;
  let firstRun = null;
  const t = transferSetup({
    size: 20 * RECORD_BYTES,
    onLost: (side) => {
      if (side !== 'sender') return;
      setImmediate(() => t.connect({ filter: rewrite('MANIFEST', (m) => ({ ...m, run: firstRun })) }));
    },
    pair: {
      filter: (f, { channel }) => {
        const d = describeFrame(f);
        if (d.name === 'MANIFEST') firstRun = d.body.run;
        return d.name === 'DATA' && ++dataSeen === 6 ? (channel.closeBoth(), 'drop') : 'pass';
      },
    },
  });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(t.result.recipient.aborted, 'protocol');
});

// ---------------------------------------------------------------- integrity

test('integrity: a DATA FINAL flag that disagrees with totalRecords → protocol', async () => {
  const t = transferSetup({
    size: 5 * RECORD_BYTES,
    pair: {
      filter: (frame) => {
        const f = describeFrame(frame);
        if (f.name !== 'DATA' || f.index !== 1) return 'pass';
        const forged = frame.slice();
        forged[1] = FLAG_FINAL;
        return forged;
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'protocol');
  assert.deepEqual(t.result.sender, { aborted: 'protocol', by: 'peer' });
});

test('integrity: a flipped ciphertext byte → integrity, sink aborted, file never complete', async () => {
  const t = transferSetup({
    size: 8 * RECORD_BYTES,
    pair: {
      filter: (frame) => {
        const f = describeFrame(frame);
        if (f.name !== 'DATA' || f.index !== 3) return 'pass';
        const forged = frame.slice();
        forged[6 + 1000] ^= 0x01;
        return forged;
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'integrity');
  assert.deepEqual(t.result.sender, { aborted: 'integrity', by: 'peer' });
  assert.equal(t.sink.aborted, 'incomplete');
  assert.equal(t.sink.closed, false);
  assert.equal(t.acks.length, 0, 'no read acknowledgement');
});

test('integrity: a dropped DATA frame (seeded) is a protocol error, never a silent gap', async () => {
  const rng = mulberry32(42);
  let dropped = false;
  const t = transferSetup({
    size: 30 * RECORD_BYTES,
    pair: {
      filter: (frame) => {
        if (!dropped && describeFrame(frame).name === 'DATA' && describeFrame(frame).index > 0 && rng() < 0.2) {
          dropped = true;
          return 'drop';
        }
        return 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(dropped, true);
  assert.equal(t.result.recipient.aborted, 'protocol');
  assert.ok(t.sink.aborted);
});

test('integrity: a duplicated DATA frame (seeded) is a protocol error', async () => {
  const rng = mulberry32(7);
  let duplicated = false;
  const t = transferSetup({
    size: 30 * RECORD_BYTES,
    pair: {
      filter: (frame) => {
        if (!duplicated && describeFrame(frame).name === 'DATA' && describeFrame(frame).index > 0 && rng() < 0.2) {
          duplicated = true;
          return 'dup';
        }
        return 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'protocol');
});

test('integrity: random per-frame delays (seeded, order kept) still deliver a byte-exact file', async () => {
  const rng = mulberry32(99);
  const t = transferSetup({ size: 25 * RECORD_BYTES + 17, pair: { delay: () => (rng() < 0.3 ? Math.floor(rng() * 3) : 0) } });
  t.connect();
  await until(t.bothEnded, 30_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('integrity: unknown frame types ≥ 0x80 are ignored mid-transfer', async () => {
  const t = transferSetup({
    size: 6 * RECORD_BYTES,
    pair: {
      filter: (frame) => {
        const f = describeFrame(frame);
        return f.name === 'DATA' && f.index === 2 ? [Uint8Array.of(0x99, 0xff, 1, 2, 3), frame] : 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('size: an authenticated size other than /meta.size → size_mismatch before any write', async () => {
  const t = transferSetup({ size: 3 * RECORD_BYTES, declaredSize: 3 * RECORD_BYTES + 1 });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'size_mismatch');
  assert.equal(t.sink.writes, 0);
});

test('size: a sink QuotaExceededError → disk_full', async () => {
  const t = transferSetup({ size: 10 * RECORD_BYTES, sink: testSink({ failAt: 4 }) });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'disk_full');
  assert.deepEqual(t.result.sender, { aborted: 'disk_full', by: 'peer' });
});

// ---------------------------------------------------------------- authentication

test('auth: a mangled K1 makes CONFIRM fail → auth_failed on both sides, no later channel accepted', async () => {
  const t = transferSetup({ size: 1000, k1Recipient: randomBytes(32) });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'auth_failed');
  assert.equal(t.result.recipient.aborted, 'auth_failed');
  assert.equal(t.framesFrom('sender', 'MANIFEST').length, 0, 'no ciphertext after a failed CONFIRM');
  assert.equal(t.framesFrom('sender', 'DATA').length, 0);
  // no tier-2 retry: a new channel is refused at once
  const pair = t.connect();
  await settle();
  assert.equal(pair.sp.closed, true);
});

test('auth: a substituted DTLS fingerprint (MITM) → auth_failed, no ciphertext sent', async () => {
  const fpS = randomBytes(32);
  const fpR = randomBytes(32);
  const fpMitm = randomBytes(32);
  const t = transferSetup({
    size: 1000,
    pair: { senderBinding: () => ({ local: fpS, remote: fpMitm }), recipientBinding: () => ({ local: fpR, remote: fpS }) },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'auth_failed');
  assert.equal(t.result.recipient.aborted, 'auth_failed');
  assert.equal(t.framesFrom('sender', 'DATA').length, 0);
});

test('auth: an SDP with no usable fingerprint → auth_failed', async () => {
  const t = transferSetup({
    size: 1000,
    pair: {
      senderBinding: () => {
        throw new Error('fingerprint');
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'auth_failed');
});

test('auth: the remote fingerprint changing mid-transfer → auth_failed, no further DATA', async () => {
  let pair;
  let dataDelivered = 0;
  let sentAtSwitch = -1;
  const t = transferSetup({
    size: 40 * RECORD_BYTES,
    pair: {
      onDeliver: (ch, frame) => {
        if (ch.name !== 'recipient' || describeFrame(frame).name !== 'DATA') return;
        if (++dataDelivered === 8) {
          // same fingerprint: accepted; another one: refused (§2.8)
          assert.equal(pair.sp.checkFingerprint('remote', sdpWithFingerprint(pair.fpR)), true);
          sentAtSwitch = pair.a.sentFrames.filter((f) => f[0] === FRAME.DATA).length;
          assert.equal(pair.sp.checkFingerprint('remote', sdpWithFingerprint(randomBytes(32))), false);
        }
      },
    },
  });
  pair = t.connect();
  await until(() => t.result.sender !== null, 10_000);
  assert.equal(t.result.sender.aborted, 'auth_failed');
  await settle();
  assert.equal(pair.a.sentFrames.filter((f) => f[0] === FRAME.DATA).length, sentAtSwitch, 'DATA after the switch');
  // the channel is gone: the session mirrors the ABORT over signaling
  t.recipient.peerAbort('auth_failed');
  assert.deepEqual(t.result.recipient, { aborted: 'auth_failed', by: 'peer' });
  await until(() => t.sink.aborted === 'incomplete', 2000, 'sink aborted');
});

test('auth: a peer HELLO with the wrong role → protocol', async () => {
  const t = transferSetup({
    size: 1000,
    pair: {
      filter: (frame, { from }) =>
        from === 'recipient' && describeFrame(frame).name === 'HELLO'
          ? encodeFrame(FRAME.HELLO, 0, helloBody('sender', { transferId: 'ab'.repeat(16) }))
          : 'pass',
    },
  });
  t.connect();
  await until(() => t.result.sender !== null, 10_000);
  assert.equal(t.result.sender.aborted, 'protocol');
});

test('auth: no common OSP version → version', async () => {
  const t = transferSetup({
    size: 1000,
    pair: {
      filter: (frame, { from }) =>
        from === 'recipient' && describeFrame(frame).name === 'HELLO'
          ? encodeFrame(FRAME.HELLO, 0, { ...helloBody('recipient'), vmin: 2, vmax: 3 })
          : 'pass',
    },
  });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'version');
  assert.deepEqual(t.result.recipient, { aborted: 'version', by: 'peer' });
});

test('auth: a sender CONFIRM that arrives before K2 is buffered, then verified', async () => {
  let release;
  const claimed = new Promise((resolve) => (release = resolve));
  let confirmBeforeKey = false;
  const t = transferSetup({
    size: 5 * RECORD_BYTES,
    claim: async () => {
      await claimed;
      return { k2: t.keys.k2, recipient: 'alice.test@dev.test' };
    },
    pair: {
      onDeliver: (ch, frame) => {
        if (ch.name === 'recipient' && describeFrame(frame).name === 'CONFIRM' && !t.recipient.hasKey) confirmBeforeKey = true;
      },
    },
  });
  t.connect();
  await until(() => confirmBeforeKey, 10_000, 'early CONFIRM');
  await settle();
  assert.equal(t.recipient.phase, 'claiming');
  assert.equal(t.framesFrom('recipient', 'CONFIRM').length, 0, 'no recipient CONFIRM without K2');
  release();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('claim: an answer in server mode → switched, the P2P attempt ends', async () => {
  const t = transferSetup({ size: 1000, claim: async () => Promise.reject(new EngineError('switched', { fatal: false })) });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.deepEqual(t.result.recipient, { switched: true });
  assert.equal(t.recipient.phase, 'switched');
});

test('claim: a refused claim → claim_failed with the server error kept', async () => {
  const refusal = new EngineError('claims_exhausted', { message: 'Ce partage a atteint le nombre maximal de tentatives.', status: 410 });
  const t = transferSetup({ size: 1000, claim: async () => Promise.reject(refusal) });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'claim_failed');
  assert.equal(t.result.recipient.error, refusal);
  assert.deepEqual(t.result.sender, { aborted: 'claim_failed', by: 'peer' });
});

test('transport: maxFrame below 65,494 B → unsupported', async () => {
  const t = transferSetup({ size: 1000, pair: { maxFrame: 65536 - 100 } });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'unsupported');
  assert.equal(t.result.recipient.aborted, 'unsupported');
});

test('transport: maxFrame = +Infinity (unlimited) is accepted', async () => {
  const t = transferSetup({ size: 2 * RECORD_BYTES, pair: { maxFrame: Infinity } });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.done.acked, true);
});

// ---------------------------------------------------------------- sender file and finalization

test('sender: a file whose lastModified changes mid-transfer → file_unreadable', async () => {
  const { file: real } = makeFile(10 * RECORD_BYTES);
  let slices = 0;
  const file = {
    name: real.name, type: real.type, size: real.size, lastModified: real.lastModified,
    slice(a, b) {
      if (++slices === 8) this.lastModified += 1; // after the click (records 0..4 are read ahead at START)
      return real.slice(a, b);
    },
  };
  const t = transferSetup({ file });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'file_unreadable');
  assert.deepEqual(t.result.recipient, { aborted: 'file_unreadable', by: 'peer' });
  assert.equal(t.sink.aborted, 'incomplete');
});

test('sender: a NotReadableError while reading → file_unreadable', async () => {
  const { file: real } = makeFile(10 * RECORD_BYTES);
  let slices = 0;
  const file = {
    name: real.name, type: real.type, size: real.size, lastModified: real.lastModified,
    slice(a, b) {
      if (++slices === 5) return { arrayBuffer: () => Promise.reject(Object.assign(new Error('gone'), { name: 'NotReadableError' })) };
      return real.slice(a, b);
    },
  };
  const t = transferSetup({ file });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.aborted, 'file_unreadable');
});

test('sender: `done` only with the valid ack token; a wrong token is ignored', async () => {
  const t = transferSetup({ size: 2 * RECORD_BYTES, forwardAck: false });
  t.connect();
  await until(() => t.result.recipient !== null && t.sender.detail.complete === true, 10_000);
  assert.equal(t.sender.phase, 'finalizing');
  assert.equal(await t.sender.signalDone(b64url(randomBytes(32))), false);
  assert.equal(await t.sender.signalDone('not base64url!'), false);
  assert.equal(t.sender.phase, 'finalizing');
  assert.equal(t.result.sender, null);
  assert.equal(await t.sender.signalDone(await t.ackToken()), true);
  assert.deepEqual(t.result.sender, { done: { acked: true } });
});

test('sender: COMPLETE and no valid `done` for 60 s → delivered close → done{acked:false}', async () => {
  const clock = new FakeClock();
  const closes = [];
  const t = transferSetup({
    size: 2 * RECORD_BYTES, forwardAck: false, senderClock: clock,
    closeDelivered: async () => {
      closes.push(clock.now());
      return { status: 'exhausted', changed: true };
    },
  });
  t.connect();
  await until(() => t.result.recipient !== null && t.sender.detail.complete === true, 10_000);
  const start = clock.now();
  await clock.advance(C.FINALIZE_TIMEOUT_MS - 1000);
  assert.equal(closes.length, 0);
  await clock.advance(2000);
  await until(() => t.result.sender !== null);
  assert.deepEqual(closes, [start + C.FINALIZE_TIMEOUT_MS]);
  assert.equal(t.result.sender.done.acked, false);
  assert.equal(t.result.sender.done.code, 'ack_missing');
});

test('sender: the delivered close loses the race to the ack (changed:false, exhausted) → done{acked:true}', async () => {
  const clock = new FakeClock();
  const t = transferSetup({
    size: 1000, forwardAck: false, senderClock: clock,
    closeDelivered: async () => ({ status: 'exhausted', changed: false }),
  });
  t.connect();
  await until(() => t.result.recipient !== null && t.sender.detail.complete === true, 10_000);
  await clock.advance(C.FINALIZE_TIMEOUT_MS + 1);
  await until(() => t.result.sender !== null);
  assert.deepEqual(t.result.sender, { done: { acked: true } });
});

test('sender: channel lost in finalizing before COMPLETE → waits for `done`, then timeout', async () => {
  const clock = new FakeClock();
  let open;
  const gate = new Promise((resolve) => (open = resolve));
  const t = transferSetup({ size: 2 * RECORD_BYTES, forwardAck: false, senderClock: clock, sink: testSink({ closeGate: gate }) });
  const pair = t.connect();
  await until(() => t.sender.phase === 'finalizing', 10_000);
  pair.a.closeBoth();
  await settle();
  assert.equal(t.lost.sender, 0, 'no recovery in finalizing');
  open();
  await until(() => t.result.recipient !== null, 10_000);
  assert.ok(t.result.recipient.done, 'the recipient still finishes');
  await clock.advance(C.FINALIZE_TIMEOUT_MS + 1);
  await until(() => t.result.sender !== null);
  assert.equal(t.result.sender.aborted, 'timeout');
  // the ack can still prove delivery afterwards
  assert.equal(await t.sender.signalDone(await t.ackToken()), true);
  assert.equal(t.sender.phase, 'done');
});

test('recipient: the ack POST is retried on 5xx and network errors, then done anyway', async () => {
  const clock = new FakeClock();
  const calls = [];
  const t = transferSetup({
    size: 1000, recipientClock: clock,
    postAck: async () => {
      calls.push(clock.now());
      throw new EngineError('http_503', { status: calls.length % 2 ? 503 : 0 });
    },
  });
  t.connect();
  await until(() => calls.length === 1, 10_000);
  for (const d of C.ACK_RETRY_DELAYS_MS) await clock.advance(d);
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(calls.length, 1 + C.ACK_RETRY_DELAYS_MS.length);
  assert.equal(t.result.recipient.done.acked, false);
  assert.equal(t.sink.closed, true);
});

test('recipient: a refused ack (403) is not retried', async () => {
  const calls = [];
  const t = transferSetup({
    size: 1000,
    postAck: async () => {
      calls.push(1);
      throw new EngineError('ack_invalid', { status: 403 });
    },
  });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(calls.length, 1);
  assert.equal(t.result.recipient.done.acked, false);
});

test('recipient: picker_cancelled keeps the offer; a second click works', async () => {
  const sink = testSink();
  let first = true;
  const t = transferSetup({
    size: 3 * RECORD_BYTES, autoAccept: false, sink,
    openSink: () => {
      if (first) {
        first = false;
        return Promise.reject(new EngineError('picker_cancelled', { fatal: false }));
      }
      return Promise.resolve(sink);
    },
  });
  t.connect();
  await until(() => t.recipient.phase === 'ready', 10_000);
  await assert.rejects(t.recipient.accept(), (e) => e.code === 'picker_cancelled' && e.fatal === false);
  assert.equal(t.recipient.phase, 'ready');
  await t.recipient.accept();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.sender.done.acked, true);
  await sameBytes(t);
});

test('recipient: user cancel → user_cancelled, sink aborted, sender told', async () => {
  const t = transferSetup({ size: 60 * RECORD_BYTES, sink: testSink({ writeDelay: 2 }) });
  t.connect();
  await until(() => t.recipient.nextNeeded > 3, 10_000);
  t.recipient.abort('user_cancelled');
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'user_cancelled');
  assert.deepEqual(t.result.sender, { aborted: 'user_cancelled', by: 'peer' });
  assert.equal(t.sink.aborted, 'incomplete');
});

test('sender: a resume START{fromRecord > 0} disarms the accept timer (the click\'s ACK was lost with the channel)', async () => {
  const clock = new FakeClock();
  const t = transferSetup({ size: 60 * RECORD_BYTES, senderClock: clock, autoAccept: false, sink: testSink({ writeDelay: 15 }) });
  const first = t.connect();
  await until(() => t.recipient.phase === 'ready' && t.sender.phase === 'awaiting-accept', 10_000, 'offer');
  first.a.closeBoth(); // the channel dies before the click reaches the sender
  await until(() => t.lost.sender === 1 && t.lost.recipient === 1, 10_000, 'channel lost');
  await t.recipient.accept(); // record 0 written; no channel carries ACK{1, 257}
  await clock.advance(C.ACCEPT_TIMEOUT_MS - 10_000); // e.g. a save dialog left open, then a slow rebuild
  assert.equal(t.result.sender, null);
  t.connect();
  await until(() => t.sender.phase === 'transferring' && t.recipient.nextNeeded >= 3, 10_000, 'records flowing again');
  assert.deepEqual(t.framesFrom('recipient', 'START').map((f) => f.body.fromRecord), [0, 1]);
  await clock.advance(20_000); // past the first offer's accept deadline, records still flowing
  await until(t.bothEnded, 30_000);
  assert.equal(t.result.sender.done?.acked, true, JSON.stringify(t.result.sender));
  await sameBytes(t);
});

test('recipient: an abort while sink.close() commits the file is ignored: file kept, one ack, one done', async () => {
  let open;
  const gate = new Promise((resolve) => (open = resolve));
  const sink = testSink({ closeGate: gate });
  const t = transferSetup({ size: 3 * RECORD_BYTES, sink });
  t.connect();
  await until(() => sink.closing, 10_000, 'sink closing');
  assert.equal(t.recipient.phase, 'finalizing');
  t.recipient.abort('closed', 'session ended'); // e.g. signaling closed with 4409 replaced
  t.recipient.abort('timeout', 'not reconnected'); // e.g. the session's lost-channel timer
  open();
  await until(t.bothEnded, 10_000);
  assert.equal(sink.aborted, null, 'the committed file was deleted');
  assert.equal(sink.closed, true);
  assert.equal(t.acks.length, 1);
  assert.ok(t.result.recipient.done, JSON.stringify(t.result.recipient));
  assert.equal(t.log.recipient.filter(([e]) => e === 'abort').length, 0);
  assert.equal(t.log.recipient.filter(([e]) => e === 'done').length, 1);
  await sameBytes(t);
});

test('recipient: a sink.close() failure in finalizing still aborts with sink_error, no ack', async () => {
  const sink = testSink();
  sink.close = async () => {
    sink.closing = true;
    throw new Error('commit failed');
  };
  const t = transferSetup({ size: 3 * RECORD_BYTES, sink });
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(t.result.recipient.aborted, 'sink_error', JSON.stringify(t.result.recipient));
  assert.equal(t.acks.length, 0);
  await until(() => sink.aborted !== null, 2_000, 'sink aborted');
  assert.equal(sink.aborted, 'incomplete');
});

// ---------------------------------------------------------------- r5: text and item containers (SPEC §3.3 step 6, §3.6)

const enc = new TextEncoder();

/** u32(h) ‖ JSON: a head packContainerHead refuses to write (items, unknown types). */
function rawHead(obj) {
  const json = enc.encode(JSON.stringify(obj));
  const out = new Uint8Array(4 + json.length);
  new DataView(out.buffer).setUint32(0, json.length);
  out.set(json, 4);
  return out;
}

/** A sender carrying a `text`/`item` container; nobody ever clicks "Enregistrer" (autoAccept false). */
function inlineSetup(type, content, o = {}) {
  const size = o.file?.size ?? content.length;
  const head = type === 'text' ? packContainerHead({ type: 'text', size }) : rawHead({ v: 2, type, size });
  return transferSetup({ file: o.file ?? new Blob([content]), head, autoAccept: false, ...o });
}

/** A content of `size` zero bytes read lazily (no 25 MiB buffer in the test). */
const lazyFile = (size) => ({ size, lastModified: 0, name: '', type: '', slice: (a, b) => new Blob([new Uint8Array(b - a)]) });

const ITEM = enc.encode(JSON.stringify({
  v: 1, name: 'Banque', fields: [{ label: 'Mot de passe', kind: 'password', value: 's3cr3t', secret: true }],
}));

test('r5 text: a multi-record text arrives in memory without any click, then exactly one ack', async () => {
  const content = enc.encode(`mot de passe ${'é'.repeat(2 * RECORD_BYTES)}`);
  const t = inlineSetup('text', content);
  t.connect();
  await until(t.bothEnded, 20_000);
  assert.deepEqual(t.result.sender, { done: { acked: true } });
  const done = t.result.recipient.done;
  assert.equal(done.type, 'text');
  assert.equal(done.acked, true);
  assert.equal(done.sink, 'memory');
  assert.equal(done.url, undefined, 'no download');
  assert.deepEqual(done.content, content);
  assert.equal(t.log.recipient.some((e) => e[0] === 'offer'), false, 'no offer');
  assert.equal(t.log.recipient.some((e) => e[0] === 'state' && e[1] === 'ready'), false, 'no ready state');
  assert.equal(t.sink.writes, 0, 'the page sink is never opened');
  assert.equal(t.accepted, null);
  const acks = t.framesFrom('recipient', 'ACK');
  assert.deepEqual([acks[0].nextNeeded, acks[0].creditLimit], [0, 1], 'record 0 first, as for a file');
  assert.deepEqual([acks[1].nextNeeded, acks[1].creditLimit], [1, 1 + C.CREDIT_WINDOW], 'then the window, unclicked');
  assert.deepEqual(t.acks, [await t.ackToken()]);
  const manifest = t.framesFrom('sender', 'MANIFEST')[0].body;
  assert.deepEqual(t.framesFrom('recipient', 'COMPLETE').map((f) => f.body), [
    { records: manifest.totalRecords, bytes: content.length },
  ]);
});

test('r5 text: a one-record text (N = 1) completes from record 0', async () => {
  const content = enc.encode('top secret');
  const t = inlineSetup('text', content);
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.deepEqual(t.result.sender, { done: { acked: true } });
  assert.deepEqual(t.result.recipient.done.content, content);
  assert.equal(t.framesFrom('sender', 'DATA').length, 1);
  assert.equal(t.acks.length, 1);
});

test('r5 text: a lost channel resumes the text from the last written record', async () => {
  let dataSeen = 0;
  const content = pattern(20 * RECORD_BYTES + 9, 3);
  const t = inlineSetup('text', content, {
    onLost: (side) => {
      if (side === 'sender') setImmediate(() => t.connect());
    },
    pair: {
      filter: (frame, { channel }) => {
        if (describeFrame(frame).name !== 'DATA') return 'pass';
        if (++dataSeen === 8) {
          channel.closeBoth();
          return 'drop';
        }
        return 'pass';
      },
    },
  });
  t.connect();
  await until(t.bothEnded, 20_000);
  assert.equal(t.links.length, 2);
  assert.equal(t.result.sender.done.acked, true);
  assert.deepEqual(t.result.recipient.done.content, content);
  const starts = t.framesFrom('recipient', 'START').map((f) => f.body.fromRecord);
  assert.ok(starts[1] >= 1, `resume from ${starts[1]}`);
  assert.equal(t.acks.length, 1);
});

test('r5 item: an item travels in Direct and reaches the page as content', async () => {
  const t = inlineSetup('item', ITEM);
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.deepEqual(t.result.sender, { done: { acked: true } });
  assert.equal(t.result.recipient.done.type, 'item');
  assert.deepEqual(t.result.recipient.done.content, ITEM);
  assert.equal(t.log.recipient.some((e) => e[0] === 'offer'), false);
});

test('r5 item: a malformed item → integrity, never acknowledged', async () => {
  const bad = enc.encode(JSON.stringify({ v: 1, name: 'x', fields: [{ label: 'a', kind: 'photo', value: 'b' }] }));
  const t = inlineSetup('item', bad);
  t.connect();
  await until(() => t.result.recipient !== null, 10_000);
  assert.equal(t.result.recipient.aborted, 'integrity');
  assert.deepEqual(t.acks, []);
});

test('r5 interop: the record-0 payloads of the shared vectors (the apps\' container encoder) arrive byte-exact', async () => {
  const items = JSON.parse(readFileSync(new URL('../vectors/item-v1.json', import.meta.url), 'utf8')).items;
  const payloads = [
    ['c-text', 'text', vectors.containers.find((v) => v.name === 'c-text').payloadHex],
    ...items.map((v) => [v.name, 'item', v.payloadHex]),
  ];
  for (const [name, type, payloadHex] of payloads) {
    const payload = unhex(payloadHex);
    const h = 4 + new DataView(payload.buffer, payload.byteOffset).getUint32(0);
    const content = payload.slice(h);
    const t = transferSetup({ file: new Blob([content]), head: payload.slice(0, h), autoAccept: false });
    t.connect();
    await until(t.bothEnded, 10_000, name);
    assert.equal(t.result.recipient.done?.type, type, name);
    assert.deepEqual(t.result.recipient.done.content, content, name);
    assert.equal(t.acks.length, 1, name);
  }
});

test('r5 cap: a text over the server-mode limit → size_mismatch before any write, no ack', async () => {
  const size = C.SERVER_MAX_BYTES + 1;
  const t = inlineSetup('text', null, { file: lazyFile(size) });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'size_mismatch');
  assert.deepEqual(t.result.sender, { aborted: 'size_mismatch', by: 'peer' });
  assert.deepEqual(t.framesFrom('sender', 'DATA').map((f) => f.index), [0], 'no bulk data');
  assert.deepEqual(t.acks, []);
});

test('r5 cap: a text of exactly the server-mode limit is accepted at record 0', async () => {
  const t = inlineSetup('text', null, { file: lazyFile(C.SERVER_MAX_BYTES) });
  t.connect();
  await until(() => t.recipient.phase === 'transferring', 10_000, 'transferring');
  t.recipient.abort('user_cancelled', 'test over');
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'user_cancelled');
});

test('r5 cap: an item over 1 MiB → size_mismatch', async () => {
  const t = inlineSetup('item', null, { file: lazyFile(1_048_577) });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'size_mismatch');
  assert.deepEqual(t.acks, []);
});

test('r5: an unknown container type in Direct → integrity', async () => {
  const t = inlineSetup('video', enc.encode('x'));
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'integrity');
  assert.deepEqual(t.acks, []);
});

test('r5: a text whose authenticated size differs from /meta.size → size_mismatch', async () => {
  const content = enc.encode('abc');
  const t = inlineSetup('text', content, { declaredSize: 4 });
  t.connect();
  await until(t.bothEnded, 10_000);
  assert.equal(t.result.recipient.aborted, 'size_mismatch');
});

test('payload helpers stay consistent with the spec record layout', () => {
  assert.equal(pattern(5).length, 5);
  assert.equal(recordCount(0), 1);
  assert.equal(C.MAX_FRAME_BYTES, 2 + 4 + RECORD_BYTES + 16);
  assert.ok(sleep);
});
