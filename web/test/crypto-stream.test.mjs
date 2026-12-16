// web/public/crypto.js: streaming behaviour, API rules and edge cases (SPEC §2, §9.1) with random keys.
// Run: node --test "web/test/**/*.test.mjs"

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import * as C from '../public/crypto.js';

const R = C.RECORD_BYTES;
const RCT = C.RECORD_CT_BYTES;
const keys = () => {
  const { shareId, k1, k2 } = C.newShareKeys();
  return { shareId, k1, k2, recipient: ' Bob@Example.ORG ' };
};

async function rejectsCode(promiseOrFn, code) {
  await assert.rejects(promiseOrFn, (err) => {
    assert.ok(err instanceof C.ShareFormatError, `expected ShareFormatError, got ${err}`);
    assert.equal(err.code, code);
    return true;
  });
}
function throwsCode(fn, code) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof C.ShareFormatError, `expected ShareFormatError, got ${err}`);
    assert.equal(err.code, code);
    return true;
  });
}

/** Deterministic pseudo-random bytes for the payload slice [offset, offset + n), without materializing the payload. */
function fill(buf, offset) {
  for (let j = 0; j < buf.length; j++) {
    const x = offset + j;
    buf[j] = (x * 2654435761 + (x >>> 13)) & 0xff;
  }
  return buf;
}
const payloadOf = (n) => fill(new Uint8Array(n), 0);
const bytesOfBlob = async (blob) => new Uint8Array(await blob.arrayBuffer());

describe('sizes and keys', () => {
  test('recordCount / storedLength (SPEC §2.4, §2.6)', () => {
    assert.equal(C.recordCount(0), 1);
    assert.equal(C.recordCount(1), 1);
    assert.equal(C.recordCount(R), 1);
    assert.equal(C.recordCount(R + 1), 2);
    assert.equal(C.recordCount(2 * R), 2);
    assert.equal(C.storedLength(0), 40);
    assert.equal(C.storedLength(R), 24 + R + 16);
    // Server-mode budget: 25 MiB of content + a maximal head stays below maxCiphertextBytes.
    assert.equal(C.recordCount(26_218_500), 401);
    assert.equal(C.storedLength(26_218_500), 26_224_940);
    assert.ok(C.storedLength(26_218_500) <= 26_279_936);
    assert.equal(C.MAX_PLAINTEXT_BYTES, 26_214_400);
    throwsCode(() => C.recordCount(-1), 'state');
    throwsCode(() => C.recordCount(1.5), 'state');
  });

  test('newShareKeys', () => {
    const a = C.newShareKeys();
    const b = C.newShareKeys();
    assert.match(a.shareId, /^[A-Za-z0-9_-]{22}$/);
    assert.equal(a.k1.length, 32);
    assert.equal(a.k2.length, 32);
    assert.notEqual(a.shareId, b.shareId);
    assert.notDeepEqual(a.k1, b.k1);
  });

  test('normalizeRecipient is trim + toLowerCase, no Unicode normalization', () => {
    assert.equal(C.normalizeRecipient('  Alice@Example.COM\t'), 'alice@example.com');
    const decomposed = 'Élan@x.test'; // E + combining acute, kept as is
    assert.equal(C.normalizeRecipient(decomposed), 'élan@x.test');
  });
});

describe('encoding helpers', () => {
  test('b64 / b64url / hex round trips and RFC 4648 vectors', () => {
    const te = new TextEncoder();
    for (const [plain, b64] of [['', ''], ['f', 'Zg=='], ['fo', 'Zm8='], ['foo', 'Zm9v'], ['foobar', 'Zm9vYmFy']]) {
      assert.equal(C.b64(te.encode(plain)), b64);
      assert.deepEqual(C.unb64(b64), te.encode(plain));
    }
    for (const n of [0, 1, 2, 3, 31, 32, 33, 5000, 70000]) {
      const b = C.randomBytes(Math.min(n, 65536));
      assert.deepEqual(C.unb64(C.b64(b)), b);
      assert.deepEqual(C.unb64url(C.b64url(b)), b);
      assert.doesNotMatch(C.b64url(b), /[+/=]/);
      assert.deepEqual(C.unhex(C.hex(b)), b);
    }
    assert.equal(C.hex(Uint8Array.of(0, 15, 255)), '000fff');
    assert.deepEqual(C.unhex('000FfF'), Uint8Array.of(0, 15, 255));
  });

  test('decoders reject malformed input', () => {
    for (const bad of ['Zg=', 'Zg', 'Z===', 'Zm9v!', 'Zm 9v', null]) assert.throws(() => C.unb64(bad), TypeError);
    for (const bad of ['Zg==', 'Z', 'ab+c', 'ab/c', 'a b']) assert.throws(() => C.unb64url(bad), TypeError);
    for (const bad of ['0', 'zz', '0g']) assert.throws(() => C.unhex(bad), TypeError);
  });

  test('sha256', async () => {
    const data = new TextEncoder().encode('abc');
    assert.equal(C.hex(await C.sha256(data)), createHash('sha256').update(data).digest('hex'));
  });
});

describe('container head', () => {
  test('text and file heads round trip, key order is fixed', () => {
    const t = C.packContainerHead({ type: 'text', size: 3 });
    assert.equal(new TextDecoder().decode(t.subarray(4)), '{"v":2,"type":"text","size":3}');
    assert.deepEqual(C.parseContainerHead(t), { meta: { v: 2, type: 'text', size: 3 }, headLength: t.length });
    const f = C.packContainerHead({ size: 7, mime: 'image/png', name: 'a.png', type: 'file' });
    assert.equal(new TextDecoder().decode(f.subarray(4)), '{"v":2,"type":"file","name":"a.png","mime":"image/png","size":7}');
    assert.deepEqual(C.parseContainerHead(f).meta, { v: 2, type: 'file', name: 'a.png', mime: 'image/png', size: 7 });
  });

  test('sender limits: name ≤ 255 UTF-16 units (no split pair), mime ≤ 127 else octet-stream', () => {
    const long = C.parseContainerHead(C.packContainerHead({ type: 'file', name: 'x'.repeat(400), mime: 'm'.repeat(128), size: 0 }));
    assert.equal(long.meta.name.length, 255);
    assert.equal(long.meta.mime, 'application/octet-stream');
    const empty = C.parseContainerHead(C.packContainerHead({ type: 'file', name: 'a', mime: '', size: 0 }));
    assert.equal(empty.meta.mime, 'application/octet-stream');
    const ok = C.parseContainerHead(C.packContainerHead({ type: 'file', name: 'a', mime: 'm'.repeat(127), size: 0 }));
    assert.equal(ok.meta.mime.length, 127);
    const emoji = C.parseContainerHead(C.packContainerHead({ type: 'file', name: 'a'.repeat(254) + '😀z', mime: 'x/y', size: 0 }));
    assert.equal(emoji.meta.name, 'a'.repeat(254)); // the pair would straddle unit 255: dropped whole
    const worst = C.packContainerHead({ type: 'file', name: '\u0001'.repeat(255), mime: '\u0001'.repeat(127), size: 2 ** 53 - 1 });
    assert.ok(worst.length - 4 <= C.MAX_CONTAINER_HEAD_JSON);
  });

  test('packContainerHead rejects invalid meta', () => {
    throwsCode(() => C.packContainerHead({ type: 'dir', size: 0 }), 'bad_container');
    throwsCode(() => C.packContainerHead({ type: 'text', size: -1 }), 'bad_container');
    throwsCode(() => C.packContainerHead({ type: 'text', size: 1.5 }), 'bad_container');
    throwsCode(() => C.packContainerHead({ type: 'text' }), 'bad_container');
  });

  test('parseContainerHead rejects malformed heads', () => {
    const te = new TextEncoder();
    const raw = (json, extra = 0, declared) => {
      const j = te.encode(json);
      const out = new Uint8Array(4 + j.length + extra);
      new DataView(out.buffer).setUint32(0, declared ?? j.length);
      out.set(j, 4);
      return out;
    };
    const bad = [
      new Uint8Array(3),
      raw('{"v":2,"type":"text","size":1}', 0, 4097),
      raw('{"v":2,"type":"text","size":1}', 0, 40), // head longer than the bytes
      raw('{"v":1,"type":"text","size":1}'),
      raw('{"v":2,"type":"text","size":-1}'),
      raw('{"v":2,"type":"text","size":1.5}'),
      raw('{"v":2,"type":"text","size":"1"}'),
      raw(`{"v":2,"type":"text","size":${2 ** 53}}`),
      raw('{"v":2,"type":"file","size":1,"mime":"a/b"}'),
      raw('{"v":2,"type":"file","size":1,"name":"a"}'),
      raw('[2]'),
      raw('null'),
      raw('{"v":2,'),
      raw(''),
    ];
    const invalidUtf8 = raw('{"v":2,"type":"text","size":1}');
    invalidUtf8[5] = 0xff;
    bad.push(invalidUtf8);
    for (const b of bad) throwsCode(() => C.parseContainerHead(b), 'bad_container');
    // r4 (AMENDMENT-item §3): a valid head with another string type is `unsupported_type`, not `bad_container`.
    throwsCode(() => C.parseContainerHead(raw('{"v":2,"type":"zip","size":1}')), 'unsupported_type');
  });
});

describe('stored blobs (encryptStored / decryptStored)', () => {
  for (const n of [0, 1, 1000, R - 1, R, R + 1, 2 * R, 3 * R + 17]) {
    test(`round trip, payload ${n} B`, async () => {
      const k = keys();
      const payload = payloadOf(n);
      const blob = await C.encryptStored(k, new Blob([payload]));
      assert.equal(blob.size, C.storedLength(n));
      const bytes = await bytesOfBlob(blob);
      C.validateStoredStructure(bytes);
      assert.deepEqual(await C.decryptStored(k, bytes), payload);

      // Same bytes as an encoder run with the salt taken from the blob's header (only the salt is random).
      const encoder = await C.createEncoder({ ...k, mode: C.MODE_SERVER, salt: bytes.slice(8, 24) });
      assert.deepEqual(encoder.header, bytes.subarray(0, 24));
      const records = C.recordCount(n);
      for (let i = 0; i < records; i++) {
        const ct = await encoder.seal(i, payload.subarray(i * R, Math.min(n, (i + 1) * R)), i === records - 1);
        assert.deepEqual(ct, bytes.subarray(24 + i * RCT, 24 + i * RCT + ct.length));
      }
    });
  }

  test('empty payload: one empty final record (40 B)', async () => {
    const k = keys();
    const bytes = await bytesOfBlob(await C.encryptStored(k, new Blob([])));
    assert.equal(bytes.length, 40);
    assert.equal((await C.decryptStored(k, bytes)).length, 0);
  });

  test('exact multiple of the record size ends with a full final record', async () => {
    const k = keys();
    const bytes = await bytesOfBlob(await C.encryptStored(k, new Blob([payloadOf(2 * R)])));
    assert.equal(bytes.length, 24 + 2 * RCT);
    // Appending an empty final record is refused even though it would authenticate.
    await rejectsCode(C.decryptStored(k, new Uint8Array([...bytes, ...new Uint8Array(16)])), 'empty_final');
  });

  test('container payload from a Blob: head + file without reading the file whole', async () => {
    const k = keys();
    const content = payloadOf(150_000);
    const head = C.packContainerHead({ type: 'file', name: 'doc.bin', mime: 'application/x-test', size: content.length });
    const blob = await C.encryptStored(k, new Blob([head, new Blob([content])]));
    const payload = await C.decryptStored(k, await bytesOfBlob(blob));
    const { meta, headLength } = C.parseContainerHead(payload);
    assert.equal(meta.name, 'doc.bin');
    assert.equal(payload.length - headLength, meta.size);
    assert.deepEqual(payload.subarray(headLength), content);
  });

  test('truncation, reorder, tamper and trailing bytes are rejected', async () => {
    const k = keys();
    const payload = payloadOf(3 * R + 100);
    const bytes = await bytesOfBlob(await C.encryptStored(k, new Blob([payload])));
    const at = (i) => 24 + i * RCT;
    const flip = (offset) => {
      const b = bytes.slice();
      b[offset] ^= 0x01;
      return b;
    };
    const cases = [
      ['drop final record', bytes.slice(0, at(3)), 'auth'],
      ['cut mid-record (10 B left)', bytes.slice(0, at(3) + 10), 'truncated'],
      ['cut inside the header', bytes.slice(0, 20), 'truncated'],
      ['only the header', bytes.slice(0, 24), 'truncated'],
      ['swap records 1 and 2', new Uint8Array([...bytes.subarray(0, at(1)), ...bytes.subarray(at(2), at(3)),
        ...bytes.subarray(at(1), at(2)), ...bytes.subarray(at(3))]), 'auth'],
      ['drop record 1', new Uint8Array([...bytes.subarray(0, at(1)), ...bytes.subarray(at(2))]), 'auth'],
      ['flip a salt bit', flip(8), 'auth'],
      ['flip a magic bit', flip(1), 'bad_header'],
      ['flip a reserved bit', flip(7), 'bad_header'],
      ['flip a body bit in record 1', flip(at(1) + 5), 'auth'],
      ['flip a tag bit of the final record', flip(bytes.length - 1), 'auth'],
      // Last record partial (116 B): any appended bytes extend it, so it no longer authenticates.
      ['1 trailing byte', new Uint8Array([...bytes, 0]), 'auth'],
      ['16 trailing bytes', new Uint8Array([...bytes, ...new Uint8Array(16)]), 'auth'],
      ['a whole duplicated record', new Uint8Array([...bytes, ...bytes.subarray(at(1), at(2))]), 'auth'],
    ];
    // Last record full: appended bytes start a new (partial, empty or bogus) record.
    const aligned = await bytesOfBlob(await C.encryptStored(k, new Blob([payloadOf(3 * R)])));
    cases.push(
      ['1 trailing byte after a full record', new Uint8Array([...aligned, 0]), 'truncated'],
      ['15 trailing bytes after a full record', new Uint8Array([...aligned, ...new Uint8Array(15)]), 'truncated'],
      ['16 trailing bytes after a full record', new Uint8Array([...aligned, ...new Uint8Array(16)]), 'empty_final'],
      ['17 trailing bytes after a full record', new Uint8Array([...aligned, ...new Uint8Array(17)]), 'auth'],
    );
    for (const [label, blob, code] of cases) {
      await rejectsCode(C.decryptStored(k, blob), code).catch((err) => assert.fail(`${label}: ${err.message}`));
    }
    assert.deepEqual(await C.decryptStored({ ...k, recipient: 'bob@example.org ' }, bytes), payload); // same normalized
    await rejectsCode(C.decryptStored({ ...k, recipient: 'bob@example.net' }, bytes), 'auth');
  });
});

describe('encoder rules', () => {
  test('a salt option that is not 16 bytes is refused', async () => {
    const k = keys();
    for (const salt of [new Uint8Array(15), new Uint8Array(17), Array(16).fill(0), 'x'.repeat(16), null, new Uint16Array(8)]) {
      await rejectsCode(C.createEncoder({ ...k, mode: 0, salt }), 'state');
    }
  });

  test('fresh salt per run: headers never repeat', async () => {
    const k = keys();
    const seen = new Set();
    for (let i = 0; i < 300; i++) {
      const { header } = await C.createEncoder({ ...k, mode: i % 2 });
      assert.deepEqual([...header.subarray(0, 8)], [0x4f, 0x53, 2, 0, 0, 0, 0, 0]);
      seen.add(C.hex(header.subarray(8)));
    }
    assert.equal(seen.size, 300);
    const a = await bytesOfBlob(await C.encryptStored(k, new Blob([payloadOf(10)])));
    const b = await bytesOfBlob(await C.encryptStored(k, new Blob([payloadOf(10)])));
    assert.notDeepEqual(a, b);
  });

  test('sequencing, final and length rules (state)', async () => {
    const k = keys();
    const full = new Uint8Array(R);
    let e = await C.createEncoder({ ...k, mode: 1 });
    await e.seal(0, full, false);
    await rejectsCode(e.seal(0, full, false), 'state'); // same index again
    await rejectsCode(e.seal(2, full, false), 'state'); // skip
    await e.seal(1, new Uint8Array(5), true);
    await rejectsCode(e.seal(2, new Uint8Array(5), true), 'state'); // after final

    e = await C.createEncoder({ ...k, mode: 1 });
    await rejectsCode(e.seal(0, new Uint8Array(R - 1), false), 'state'); // short non-final
    await rejectsCode(e.seal(0, new Uint8Array(R + 1), true), 'state'); // oversized final
    await rejectsCode(e.seal(-1, full, false), 'state');
    await rejectsCode(e.seal(0.5, full, false), 'state');
    await rejectsCode(e.seal(0, full, 1), 'state');
    await rejectsCode(e.seal(0, 'text', true), 'state');
    await rejectsCode(e.seal(3, new Uint8Array(0), true), 'state'); // empty final only at index 0
    // A resumed run may start anywhere, then continues sequentially.
    await e.seal(7, full, false);
    await rejectsCode(e.seal(9, full, false), 'state');
    await e.seal(8, Uint8Array.of(1), true);

    e = await C.createEncoder({ ...k, mode: 0 });
    assert.equal((await e.seal(0, new Uint8Array(0), true)).length, 16);
  });

  test('pipelined seals are checked in call order', async () => {
    const k = keys();
    const e = await C.createEncoder({ ...k, mode: 1 });
    const payload = payloadOf(4 * R + 3);
    const cts = await Promise.all([0, 1, 2, 3, 4].map((i) => e.seal(i, payload.subarray(i * R, Math.min(payload.length, (i + 1) * R)), i === 4)));
    const d = await C.createDecoder({ ...k, mode: 1, header: e.header });
    const out = [];
    for (const [i, ct] of cts.entries()) out.push(await d.open(i, ct, i === 4));
    d.finish();
    assert.deepEqual(Buffer.concat(out), Buffer.from(payload));
  });

  test('invalid keys, mode or recipient are refused', async () => {
    const k = keys();
    await rejectsCode(C.createEncoder({ ...k, mode: 2 }), 'state');
    await rejectsCode(C.createEncoder({ ...k, k1: new Uint8Array(31), mode: 0 }), 'state');
    await rejectsCode(C.createEncoder({ ...k, k2: undefined, mode: 0 }), 'state');
    await rejectsCode(C.createEncoder({ ...k, shareId: '', mode: 0 }), 'state');
    await rejectsCode(C.createEncoder({ ...k, recipient: undefined, mode: 0 }), 'state');
  });
});

describe('decoder rules', () => {
  test('header checks', async () => {
    const k = keys();
    const { header } = await C.createEncoder({ ...k, mode: 1 });
    const variant = (i, v) => {
      const h = header.slice();
      h[i] = v;
      return h;
    };
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: header.subarray(0, 23) }), 'bad_header');
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: variant(0, 0x50) }), 'bad_header');
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: variant(2, 1) }), 'unsupported_version');
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: variant(3, 1) }), 'bad_header');
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: variant(6, 1) }), 'bad_header');
    await rejectsCode(C.createDecoder({ ...k, mode: 1, header: 'x' }), 'bad_header');
  });

  test('wrong mode, recipient, shareId or run header do not authenticate', async () => {
    const k = keys();
    const e = await C.createEncoder({ ...k, mode: 1 });
    const ct = await e.seal(0, Uint8Array.of(1, 2, 3), true);
    const other = await C.createEncoder({ ...k, mode: 1 });
    for (const params of [
      { ...k, mode: 0, header: e.header },
      { ...k, recipient: 'alice@example.org', mode: 1, header: e.header },
      { ...k, shareId: `${k.shareId}x`, mode: 1, header: e.header },
      { ...k, mode: 1, header: other.header },
    ]) {
      const d = await C.createDecoder(params);
      await rejectsCode(d.open(0, ct, true), 'auth');
    }
    const ok = await C.createDecoder({ ...k, recipient: 'BOB@example.org', mode: 1, header: e.header });
    assert.deepEqual(await ok.open(0, ct, true), Uint8Array.of(1, 2, 3));
  });

  test('missing final, reorder, trailing record, bad lengths', async () => {
    const k = keys();
    const e = await C.createEncoder({ ...k, mode: 1 });
    const payload = payloadOf(2 * R + 9);
    const cts = [
      await e.seal(0, payload.subarray(0, R), false),
      await e.seal(1, payload.subarray(R, 2 * R), false),
      await e.seal(2, payload.subarray(2 * R), true),
    ];
    const dec = () => C.createDecoder({ ...k, mode: 1, header: e.header });

    let d = await dec();
    await d.open(0, cts[0], false);
    await d.open(1, cts[1], false);
    throwsCode(() => d.finish(), 'truncated');
    await d.open(2, cts[2], true);
    d.finish();
    await rejectsCode(d.open(3, cts[2], true), 'trailing_data');

    d = await dec();
    await rejectsCode(d.open(1, cts[1], false), 'bad_index');
    d = await dec();
    await rejectsCode(d.open(0, cts[1], false), 'auth'); // reordered bytes under the right index
    d = await dec();
    await rejectsCode(d.open(0, cts[0], true), 'auth'); // final flag must match the sealer's
    d = await dec();
    await rejectsCode(d.open(0, cts[0].subarray(1), false), 'bad_length');
    d = await dec();
    await rejectsCode(d.open(0, new Uint8Array(RCT + 1), true), 'bad_length');
    d = await dec();
    await rejectsCode(d.open(0, new Uint8Array(15), true), 'bad_length');
    d = await dec();
    await d.open(0, cts[0], false);
    await rejectsCode(d.open(1, new Uint8Array(16), true), 'bad_length'); // empty final only at index 0
    d = await dec();
    await rejectsCode(d.open(0, cts[0], 'yes'), 'state');
  });
});

describe('large streaming', () => {
  test('50 MiB + 123 B through encoder → decoder, record by record, constant memory', async () => {
    const k = keys();
    const length = 50 * 1024 * 1024 + 123;
    const n = C.recordCount(length);
    const e = await C.createEncoder({ ...k, mode: C.MODE_P2P });
    const d = await C.createDecoder({ ...k, mode: C.MODE_P2P, header: e.header });
    const src = new Uint8Array(R);
    const hashIn = createHash('sha256');
    const hashOut = createHash('sha256');
    let total = 0;
    for (let i = 0; i < n; i++) {
      const final = i === n - 1;
      const pt = fill(final ? new Uint8Array(length - i * R) : src, i * R);
      hashIn.update(pt);
      const ct = await e.seal(i, pt, final);
      assert.equal(ct.length, pt.length + 16);
      const out = await d.open(i, ct, final);
      hashOut.update(out);
      total += out.length;
    }
    d.finish();
    assert.equal(total, length);
    assert.equal(hashOut.digest('hex'), hashIn.digest('hex'));
  });

  test('a resumed run (new encoder, new header) continues from the next unwritten record', async () => {
    const k = keys();
    const length = 10 * R + 5;
    const n = C.recordCount(length);
    const payload = payloadOf(length);
    const slice = (i) => payload.subarray(i * R, Math.min(length, (i + 1) * R));
    const first = await C.createEncoder({ ...k, mode: 1 });
    const d1 = await C.createDecoder({ ...k, mode: 1, header: first.header });
    const out = [];
    for (let i = 0; i < 4; i++) out.push(await d1.open(i, await first.seal(i, slice(i), false), false));
    const second = await C.createEncoder({ ...k, mode: 1 });
    assert.notDeepEqual(second.header, first.header);
    const d2 = await C.createDecoder({ ...k, mode: 1, header: second.header, startIndex: 4 });
    for (let i = 4; i < n; i++) out.push(await d2.open(i, await second.seal(i, slice(i), i === n - 1), i === n - 1));
    d2.finish();
    assert.deepEqual(Buffer.concat(out), Buffer.from(payload));
    // A record of the first run does not open in the second one.
    const d3 = await C.createDecoder({ ...k, mode: 1, header: second.header, startIndex: 4 });
    const again = await C.createEncoder({ ...k, mode: 1, salt: first.header.slice(8) });
    await again.seal(3, slice(3), false);
    await rejectsCode(d3.open(4, await again.seal(4, slice(4), false), false), 'auth');
  });
});

describe('key confirmation helpers', () => {
  test('both sides compute the same MAC only with the same keys and inputs', async () => {
    const k = keys();
    const helloS = new TextEncoder().encode('\x01\x00{"role":"sender"}');
    const helloR = new TextEncoder().encode('\x01\x00{"role":"recipient"}');
    const transcriptHash = await C.confirmTranscriptHash(helloS, helloR);
    const fields = {
      fpSender: C.randomBytes(32),
      fpRecipient: C.randomBytes(32),
      transferId: C.hex(C.randomBytes(16)),
      version: 1,
      transcriptHash,
    };
    const fromSender = await C.confirmMac({ ...k, role: 'sender', ...fields });
    assert.equal(await C.verifyConfirmMac({ ...k, role: 'sender', ...fields, mac: C.b64url(fromSender) }), true);
    assert.equal(await C.verifyConfirmMac({ ...k, role: 'recipient', ...fields, mac: fromSender }), false);
    // A length-framed transcript: moving a byte across the HELLO boundary changes the hash.
    const shifted = await C.confirmTranscriptHash(helloS.subarray(0, -1), new Uint8Array([...helloS.subarray(-1), ...helloR]));
    assert.notDeepEqual(shifted, transcriptHash);
  });
});
