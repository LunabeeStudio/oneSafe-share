// web/public/crypto.js against the frozen share-v2 vectors (SPEC §2.10) and the format rules of SPEC §2.
// Run: node --test "web/test/**/*.test.mjs"

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import * as C from '../public/crypto.js';
import { applyMutation, generateVectorsJson, pattern, VECTORS_PATH } from './gen-vectors.mjs';

const V = JSON.parse(readFileSync(VECTORS_PATH, 'utf8'));
const { unhex, hex } = C;
const subtle = globalThis.crypto.subtle;

const K = {
  k1: unhex(V.inputs.k1),
  k2: unhex(V.inputs.k2),
  shareId: V.inputs.shareId,
  recipient: V.inputs.recipient,
};
const R = C.RECORD_BYTES;
const RCT = C.RECORD_CT_BYTES;
const byName = (list) => new Map(list.map((v) => [v.name, v]));
const positives = byName(V.positive);

/** Rejects with a ShareFormatError carrying `code`. */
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

/** Encrypts `payload` as one run with crypto.js (fixed salt), returning header, records and the joined blob. */
async function encryptRun(params, payload) {
  const encoder = await C.createEncoder(params);
  const n = C.recordCount(payload.length);
  const records = [];
  for (let i = 0; i < n; i++) {
    records.push(await encoder.seal(i, payload.subarray(i * R, Math.min(payload.length, (i + 1) * R)), i === n - 1));
  }
  const blob = new Uint8Array(C.HEADER_BYTES + records.reduce((s, r) => s + r.length, 0));
  blob.set(encoder.header, 0);
  let at = C.HEADER_BYTES;
  for (const r of records) {
    blob.set(r, at);
    at += r.length;
  }
  return { header: encoder.header, records, blob };
}

const paramsOf = (v) => ({ ...K, recipient: v.recipient ?? K.recipient, mode: v.mode, salt: unhex(v.salt) });

/** The blob of a positive vector (or of the crafted n-empty-final), rebuilt and checked against its sha256. */
const blobCache = new Map();
async function baseBlob(name) {
  if (!blobCache.has(name)) {
    let blob;
    if (name === 'n-empty-final') blob = unhex(V.negative.find((v) => v.name === name).blobHex);
    else {
      const v = positives.get(name);
      blob = (await encryptRun(paramsOf(v), pattern(v.payloadLength))).blob;
      assert.equal(hex(await C.sha256(blob)), v.blobSha256);
    }
    blobCache.set(name, blob);
  }
  return blobCache.get(name);
}
function recordsOf(blob) {
  const out = [];
  for (let at = C.HEADER_BYTES; at < blob.length; at += RCT) out.push(blob.subarray(at, Math.min(blob.length, at + RCT)));
  return out;
}

describe('vectors file', () => {
  test('constants match crypto.js', () => {
    assert.deepEqual(V.constants, {
      headerBytes: C.HEADER_BYTES,
      recordBytes: C.RECORD_BYTES,
      tagBytes: C.TAG_BYTES,
      magic: '4f53',
      formatVersion: C.FORMAT_VERSION,
    });
    assert.equal(C.RECORD_CT_BYTES, 65488);
    assert.equal(V.inputs.recipientNormalized, C.normalizeRecipient(V.inputs.recipient));
    assert.equal(V.inputs.recipientUtf8Normalized, C.normalizeRecipient(V.inputs.recipientUtf8));
  });

  test('generator is deterministic and reproduces the committed file', () => {
    assert.equal(generateVectorsJson(), readFileSync(VECTORS_PATH, 'utf8'));
  });

  test('required vector names are present', () => {
    const names = new Set([...V.positive, ...V.containers, ...V.resume, ...V.negative, ...V.recordApi, ...V.confirm,
      ...V.fingerprints].map((v) => v.name));
    for (const n of ['p-0', 'p-1', 'p-R-1', 'p-R', 'p-R+1', 'p-2R', 'p-3R+17', 'p-1-mode1', 'p-1-utf8-recipient',
      'c-text', 'c-file', 'r-p2p-from-2', 'n-append-byte', 'n-append-16', 'n-append-17', 'n-append-record',
      'n-trunc-boundary', 'n-trunc-mid', 'n-swap-records', 'n-drop-record-0', 'n-flip-tag', 'n-flip-salt', 'n-reserved',
      'n-flags', 'n-magic', 'n-version', 'n-wrong-mode', 'n-wrong-recipient', 'n-wrong-shareid', 'n-wrong-k1',
      'n-empty-final', 'ra-after-final', 'ra-no-final', 'ra-skip-index', 'ra-short-nonfinal', 'cf-role1', 'cf-role2',
      'cf-neg-role-byte', 'cf-neg-fp-swapped', 'cf-neg-transfer-bit', 'cf-neg-hello-order', 'fp-session-only',
      'fp-media-only', 'fp-duplicated', 'fp-lowercase', 'fp-plus-sha512', 'fp-two-values', 'fp-31-pairs', 'fp-none']) {
      assert.ok(names.has(n), n);
    }
  });
});

describe('positive vectors', () => {
  for (const v of V.positive) {
    test(v.name, async () => {
      const payload = pattern(v.payloadLength);
      const { header, records, blob } = await encryptRun(paramsOf(v), payload);
      assert.equal(hex(header), v.header);
      assert.equal(records.length, v.records);
      assert.equal(records.length, C.recordCount(v.payloadLength));
      assert.equal(blob.length, v.blobLength);
      assert.equal(blob.length, C.storedLength(v.payloadLength));
      assert.equal(hex(await C.sha256(blob)), v.blobSha256);
      if (v.blobHex) assert.equal(hex(blob), v.blobHex);

      // info layout (§2.3) and runKey = HKDF(K1 || K2, salt, info), independently of crypto.js.
      const info = unhex(v.info);
      const e = new TextEncoder().encode(C.normalizeRecipient(v.recipient));
      assert.equal(info.length, 60 + e.length);
      assert.equal(new TextDecoder().decode(info.subarray(0, 8)), 'share-v2');
      assert.deepEqual([...info.subarray(8, 12)], [0, v.mode, 0, 22]);
      assert.equal(new TextDecoder().decode(info.subarray(12, 34)), K.shareId);
      assert.deepEqual([...info.subarray(34, 36)], [e.length >> 8, e.length & 0xff]);
      assert.deepEqual(info.subarray(36, 36 + e.length), e);
      assert.equal(hex(info.subarray(36 + e.length)), v.header);
      const base = await subtle.importKey('raw', new Uint8Array([...K.k1, ...K.k2]), 'HKDF', false, ['deriveBits']);
      const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: unhex(v.salt), info }, base, 256);
      assert.equal(hex(new Uint8Array(bits)), v.runKey);

      // Nonces: the first and the last record open under runKey with the vector's nonces.
      const key = await subtle.importKey('raw', unhex(v.runKey), 'AES-GCM', false, ['decrypt']);
      const first = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unhex(v.nonceFirst) }, key, records[0]));
      assert.deepEqual(first, payload.subarray(0, Math.min(R, payload.length)));
      const last = new Uint8Array(
        await subtle.decrypt({ name: 'AES-GCM', iv: unhex(v.nonceLast) }, key, records[records.length - 1]),
      );
      assert.deepEqual(last, payload.subarray((records.length - 1) * R));

      // Decode with the record API (any mode) and, in mode 0, as a stored blob.
      const decoder = await C.createDecoder({ ...paramsOf(v), header: unhex(v.header) });
      const parts = [];
      for (let i = 0; i < records.length; i++) parts.push(await decoder.open(i, records[i], i === records.length - 1));
      decoder.finish();
      assert.deepEqual(Buffer.concat(parts), Buffer.from(payload));
      if (v.mode === C.MODE_SERVER) {
        C.validateStoredStructure(blob);
        assert.deepEqual(await C.decryptStored(paramsOf(v), blob), payload);
      }
    });
  }

  test('p-1-utf8-recipient: info carries the UTF-8 byte length (22), not the UTF-16 length (20)', () => {
    const v = positives.get('p-1-utf8-recipient');
    assert.equal(unhex(v.info).length, 82);
    assert.equal(C.normalizeRecipient(v.recipient).length, 20);
  });
});

describe('containers', () => {
  for (const v of V.containers) {
    test(v.name, async () => {
      const payload = unhex(v.payloadHex);
      const content = v.text !== undefined ? new TextEncoder().encode(v.text) : pattern(v.contentLength);
      const head = C.packContainerHead({ ...v.head, size: content.length });
      assert.equal(new TextDecoder().decode(head.subarray(4)), v.headJson);
      assert.deepEqual(Buffer.concat([head, content]), Buffer.from(payload));

      const { blob } = await encryptRun(paramsOf(v), payload);
      assert.equal(hex(blob), v.blobHex);
      assert.equal(hex(await C.sha256(blob)), v.blobSha256);

      const decrypted = await C.decryptStored(paramsOf(v), unhex(v.blobHex));
      const { meta, headLength } = C.parseContainerHead(decrypted);
      assert.equal(headLength, head.length);
      assert.equal(decrypted.length - headLength, meta.size);
      assert.deepEqual({ ...meta }, { v: 2, ...v.head, size: content.length });
      if (v.text !== undefined) assert.equal(new TextDecoder().decode(decrypted.subarray(headLength)), v.text);
    });
  }
});

describe('resume vectors', () => {
  for (const v of V.resume) {
    test(v.name, async () => {
      const payload = pattern(v.payloadLength);
      const n = C.recordCount(v.payloadLength);
      const encoder = await C.createEncoder(paramsOf(v));
      assert.equal(hex(encoder.header), v.header);
      const cts = [];
      for (const r of v.records) {
        assert.equal(r.final, r.index === n - 1);
        const ct = await encoder.seal(r.index, payload.subarray(r.index * R, Math.min(payload.length, (r.index + 1) * R)), r.final);
        assert.equal(ct.length, r.ctLength);
        assert.equal(hex(await C.sha256(ct)), r.ctSha256);
        cts.push(ct);
      }
      const decoder = await C.createDecoder({ ...paramsOf(v), header: unhex(v.header), startIndex: v.startIndex });
      const out = [];
      for (const [i, r] of v.records.entries()) out.push(await decoder.open(r.index, cts[i], r.final));
      decoder.finish();
      assert.deepEqual(Buffer.concat(out), Buffer.from(payload.subarray(v.startIndex * R)));

      const early = await C.createDecoder({ ...paramsOf(v), header: unhex(v.header), startIndex: v.startIndex });
      await rejectsCode(early.open(0, cts[0], false), 'bad_index');
    });
  }
});

describe('negative vectors (stored blobs)', () => {
  for (const v of V.negative) {
    test(`${v.name} → ${v.error}`, async () => {
      let blob;
      if (v.crafted) {
        blob = unhex(v.blobHex);
        assert.equal(hex(await C.sha256(blob)), v.blobSha256);
      } else {
        blob = await baseBlob(v.base);
        if (v.mutation) blob = applyMutation(blob, v.mutation);
      }
      const params = { ...K };
      for (const [k, value] of Object.entries(v.decryptWith ?? {})) params[k] = k === 'k1' || k === 'k2' ? unhex(value) : value;
      if (v.decryptWith?.mode !== undefined) {
        // Stored blobs are mode 0 by definition; another mode goes through the record API.
        const decoder = await C.createDecoder({ ...params, header: blob.subarray(0, 24) });
        await rejectsCode(decoder.open(0, blob.subarray(24), true), v.error);
        return;
      }
      await rejectsCode(C.decryptStored(params, blob), v.error);
      if (['truncated', 'empty_final', 'bad_header', 'unsupported_version'].includes(v.error)) {
        throwsCode(() => C.validateStoredStructure(blob), v.error);
      } else {
        C.validateStoredStructure(blob);
      }
    });
  }
});

describe('record API vectors', () => {
  for (const v of V.recordApi) {
    test(`${v.name} → ${v.error}`, async () => {
      const blob = await baseBlob(v.base);
      const recs = recordsOf(blob);
      const decoder = await C.createDecoder({ ...K, mode: 0, header: blob.subarray(0, 24) });
      for (const [i, op] of v.ops.entries()) {
        const run = op.finish ? async () => decoder.finish() : () => decoder.open(op.open, recs[op.record], op.final);
        if (i < v.ops.length - 1) await run();
        else await rejectsCode(run, v.error);
      }
    });
  }

  test('a failed decoder stays failed', async () => {
    const blob = await baseBlob('p-3R+17');
    const recs = recordsOf(blob);
    const decoder = await C.createDecoder({ ...K, mode: 0, header: blob.subarray(0, 24) });
    await rejectsCode(decoder.open(0, recs[1], false), 'auth');
    await rejectsCode(decoder.open(0, recs[0], false), 'auth');
    throwsCode(() => decoder.finish(), 'auth');
  });
});

describe('confirm vectors', () => {
  const confirms = byName(V.confirm);
  const fieldsOf = (v) => ({
    role: v.role === 1 ? 'sender' : 'recipient',
    fpSender: unhex(v.fpSender),
    fpRecipient: unhex(v.fpRecipient),
    transferId: v.transferId,
    version: v.version,
    transcriptHash: unhex(v.transcriptHash),
  });

  for (const v of V.confirm.filter((c) => !c.base)) {
    test(v.name, async () => {
      assert.equal(hex(await C.confirmTranscriptHash(unhex(v.helloSender), unhex(v.helloRecipient))), v.transcriptHash);
      const input = C.confirmInput(fieldsOf(v));
      assert.equal(input.length, 127);
      assert.equal(hex(input), v.input);
      const mac = await C.confirmMac({ ...K, ...fieldsOf(v) });
      assert.equal(hex(mac), v.mac);
      assert.equal(C.b64url(mac), v.macB64url);
      assert.equal(await C.verifyConfirmMac({ ...K, ...fieldsOf(v), mac }), v.verify);
      assert.equal(await C.verifyConfirmMac({ ...K, ...fieldsOf(v), mac: v.macB64url }), v.verify);

      // confirmKey = HKDF(K1 || K2, salt = shareId, info = "share-v2-confirm"); MAC = HMAC-SHA256(confirmKey, input).
      const base = await subtle.importKey('raw', new Uint8Array([...K.k1, ...K.k2]), 'HKDF', false, ['deriveBits']);
      const te = new TextEncoder();
      const bits = await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: te.encode(K.shareId), info: te.encode('share-v2-confirm') }, base, 256,
      );
      assert.equal(hex(new Uint8Array(bits)), v.confirmKey);
      const hk = await subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      assert.equal(hex(new Uint8Array(await subtle.sign('HMAC', hk, input))), v.mac);
    });
  }

  test('the two roles give different MACs', () => {
    assert.notEqual(confirms.get('cf-role1').mac, confirms.get('cf-role2').mac);
  });

  for (const v of V.confirm.filter((c) => c.base)) {
    test(v.name, async () => {
      const b = confirms.get(v.base);
      const fields = fieldsOf(b);
      const w = v.verifyWith;
      if (w.role) fields.role = w.role === 1 ? 'sender' : 'recipient';
      if (w.swapFingerprints) [fields.fpSender, fields.fpRecipient] = [fields.fpRecipient, fields.fpSender];
      if (w.transferIdXor) {
        const t = unhex(fields.transferId);
        t[w.transferIdXor.offset] ^= parseInt(w.transferIdXor.mask, 16);
        fields.transferId = hex(t);
      }
      if (w.swapHellos) fields.transcriptHash = await C.confirmTranscriptHash(unhex(b.helloRecipient), unhex(b.helloSender));
      assert.equal(await C.verifyConfirmMac({ ...K, ...fields, mac: unhex(b.mac) }), v.verify);
    });
  }

  test('wrong keys, wrong shareId and malformed MACs do not verify', async () => {
    const b = confirms.get('cf-role2');
    const fields = fieldsOf(b);
    const mac = unhex(b.mac);
    assert.equal(await C.verifyConfirmMac({ ...K, k2: new Uint8Array(32), ...fields, mac }), false);
    assert.equal(await C.verifyConfirmMac({ ...K, shareId: 'oneSafeShareVector0002', ...fields, mac }), false);
    assert.equal(await C.verifyConfirmMac({ ...K, ...fields, mac: mac.subarray(0, 31) }), false);
    assert.equal(await C.verifyConfirmMac({ ...K, ...fields, mac: 'not base64url!' }), false);
    assert.equal(await C.verifyConfirmMac({ ...K, ...fields, mac: null }), false);
  });

  test('confirmInput rejects malformed fields', () => {
    const fields = fieldsOf(confirms.get('cf-role1'));
    throwsCode(() => C.confirmInput({ ...fields, role: 1 }), 'state');
    throwsCode(() => C.confirmInput({ ...fields, transferId: fields.transferId.toUpperCase() }), 'state');
    throwsCode(() => C.confirmInput({ ...fields, transferId: fields.transferId.slice(2) }), 'state');
    throwsCode(() => C.confirmInput({ ...fields, fpSender: new Uint8Array(31) }), 'state');
    throwsCode(() => C.confirmInput({ ...fields, transcriptHash: new Uint8Array(33) }), 'state');
    throwsCode(() => C.confirmInput({ ...fields, version: 0 }), 'state');
  });
});

describe('SDP fingerprint vectors', () => {
  for (const v of V.fingerprints) {
    test(v.name, () => {
      assert.ok(v.sdp.includes('\r\n') && !/[^\r]\n/.test(v.sdp), 'CRLF line endings');
      if (v.error) throwsCode(() => C.parseSdpFingerprint(v.sdp), v.error);
      else assert.equal(hex(C.parseSdpFingerprint(v.sdp)), v.fp);
    });
  }

  test('LF-only SDPs parse the same way; a media fingerprint with trailing junk fails', () => {
    const lf = V.fingerprints.find((v) => v.name === 'fp-duplicated').sdp.replace(/\r\n/g, '\n');
    assert.equal(hex(C.parseSdpFingerprint(lf)), V.fingerprints[0].fp);
    const junk = lf.replace(/(a=fingerprint:sha-256 [0-9A-F:]+)\n(a=setup)/, '$1 x\n$2');
    throwsCode(() => C.parseSdpFingerprint(junk), 'fingerprint');
    throwsCode(() => C.parseSdpFingerprint(undefined), 'fingerprint');
    const upper = lf.replace(/a=fingerprint:/g, 'A=FINGERPRINT:');
    assert.equal(hex(C.parseSdpFingerprint(upper)), V.fingerprints[0].fp);
  });
});

describe('ack token and commitment', () => {
  test('vectors', async () => {
    const token = await C.deriveAckToken(K.k1, K.k2, K.shareId);
    assert.equal(hex(token), V.ack.ackToken);
    assert.equal(C.b64url(token), V.ack.ackTokenB64url);
    const commit = await C.ackCommitment(K.k1, K.k2, K.shareId);
    assert.equal(hex(commit), V.ack.ackCommit);
    assert.equal(C.b64(commit), V.ack.ackCommitB64);
    assert.deepEqual(await C.sha256(unhex(V.ack.ackToken)), commit);
  });

  test('the token is bound to K1, K2 and shareId and differs from the confirm key', async () => {
    const token = hex(await C.deriveAckToken(K.k1, K.k2, K.shareId));
    assert.notEqual(hex(await C.deriveAckToken(new Uint8Array(32), K.k2, K.shareId)), token);
    assert.notEqual(hex(await C.deriveAckToken(K.k1, new Uint8Array(32), K.shareId)), token);
    assert.notEqual(hex(await C.deriveAckToken(K.k1, K.k2, 'oneSafeShareVector0002')), token);
    assert.notEqual(V.confirm[0].confirmKey, token);
    await rejectsCode(C.deriveAckToken(K.k1.subarray(1), K.k2, K.shareId), 'state');
  });
});
