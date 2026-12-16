// Generates web/test/vectors/share-v2.json (SPEC §2.10). Deterministic: `node web/test/gen-vectors.mjs` overwrites the
// file with the same bytes every time. crypto.test.mjs re-runs generateVectorsJson() and compares.
//
// Deliberately independent from web/public/crypto.js: this is a second implementation of SPEC §2 written against
// node:crypto (hkdfSync, createCipheriv, createHmac), so the vectors check crypto.js instead of echoing it.
// Expected error codes and fingerprint results are taken from the spec, not computed.

import { createCipheriv, createHash, createHmac, hkdfSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const VECTORS_PATH = fileURLToPath(new URL('./vectors/share-v2.json', import.meta.url));

const R = 65472;
const TAG = 16;
const RCT = R + TAG;
const HEADER = 24;

const seq = (from, n) => Uint8Array.from({ length: n }, (_, i) => (from + i) & 0xff);
const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (b) => Buffer.from(b).toString('base64');
const b64url = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));
const u16 = (n) => Uint8Array.of(n >>> 8, n & 0xff);
const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
const utf8 = (s) => new Uint8Array(Buffer.from(s, 'utf8'));

/** byte[j] = j % 251, for the payload slice [offset, offset + n). */
export function pattern(n, offset = 0) {
  return Uint8Array.from({ length: n }, (_, j) => (offset + j) % 251);
}

export const INPUTS = {
  k1: seq(0x00, 32),
  k2: seq(0x20, 32),
  shareId: 'oneSafeShareVector0001',
  recipient: ' Alice.Test@Dev.TEST ',
  recipientUtf8: ' Łukasz.Élan@Dev.TEST ',
  saltA: seq(0x40, 16),
  saltB: seq(0x50, 16),
};

// ------------------------------------------------------------------ reference implementation (node:crypto)

const normalize = (email) => String(email).trim().toLowerCase();
const hkdf = (ikm, salt, info) => new Uint8Array(hkdfSync('sha256', ikm, salt, info, 32));

function header(salt) {
  const h = new Uint8Array(HEADER);
  h.set([0x4f, 0x53, 0x02, 0x00, 0, 0, 0, 0], 0);
  h.set(salt, 8);
  return h;
}

function info(mode, shareId, recipient, hdr) {
  const s = utf8(shareId);
  const e = utf8(normalize(recipient));
  return concat(utf8('share-v2'), Uint8Array.of(0x00, mode), u16(s.length), s, u16(e.length), e, hdr);
}

function nonce(index, final) {
  const n = Buffer.alloc(12);
  n.writeUIntBE(index, 5, 6); // 88-bit big-endian index; indices here fit in 48 bits
  n[11] = final ? 1 : 0;
  return new Uint8Array(n);
}

function seal(key, index, final, pt) {
  const c = createCipheriv('aes-256-gcm', key, nonce(index, final), { authTagLength: TAG });
  return concat(c.update(pt), c.final(), c.getAuthTag());
}

function recordCount(length) {
  return Math.max(1, Math.ceil(length / R));
}

/** Encrypts `payload` as one run; returns everything a vector exposes. */
function run({ k1 = INPUTS.k1, k2 = INPUTS.k2, shareId = INPUTS.shareId, recipient = INPUTS.recipient, mode, salt }, payload) {
  const hdr = header(salt);
  const inf = info(mode, shareId, recipient, hdr);
  const key = hkdf(concat(k1, k2), salt, inf);
  const n = recordCount(payload.length);
  const records = [];
  for (let i = 0; i < n; i++) records.push(seal(key, i, i === n - 1, payload.subarray(i * R, Math.min(payload.length, (i + 1) * R))));
  return { header: hdr, info: inf, runKey: key, records, blob: concat(hdr, ...records) };
}

function containerHead(meta) {
  const head = meta.type === 'file'
    ? { v: 2, type: 'file', name: meta.name, mime: meta.mime, size: meta.size }
    : { v: 2, type: 'text', size: meta.size };
  const json = JSON.stringify(head);
  return { json, bytes: concat(u32(utf8(json).length), utf8(json)) };
}

// ------------------------------------------------------------------ SDP skeleton (CRLF, one data-channel m= line)

const fpString = (bytes, lower = false) => {
  const s = Array.from(bytes, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
  return lower ? s.toLowerCase() : s;
};

function sdp({ session = [], media = [] }) {
  return [
    'v=0',
    'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    ...session,
    'a=group:BUNDLE 0',
    'a=extmap-allow-mixed',
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    'a=ice-ufrag:Q2vT',
    'a=ice-pwd:4wDbt6wUPbvB2nGyqk4E4m0V',
    'a=ice-options:trickle',
    ...media,
    'a=setup:actpass',
    'a=mid:0',
    'a=sctp-port:5000',
    'a=max-message-size:262144',
    '',
  ].join('\r\n');
}

// ------------------------------------------------------------------ vectors

const mutate = (bytes, f) => f(new Uint8Array(bytes));

export function generateVectors() {
  const { k1, k2, shareId, saltA, saltB } = INPUTS;

  const positiveSpecs = [
    ['p-0', 0, 0],
    ['p-1', 1, 0],
    ['p-R-1', R - 1, 0],
    ['p-R', R, 0],
    ['p-R+1', R + 1, 0],
    ['p-2R', 2 * R, 0],
    ['p-3R+17', 3 * R + 17, 0],
    ['p-1-mode1', 1, 1],
    ['p-1-utf8-recipient', 1, 0, INPUTS.recipientUtf8],
  ];
  const blobs = new Map();
  const positive = positiveSpecs.map(([name, length, mode, recipient = INPUTS.recipient]) => {
    const r = run({ mode, salt: saltA, recipient }, pattern(length));
    blobs.set(name, r);
    const n = r.records.length;
    return {
      name,
      mode,
      recipient,
      salt: hex(saltA),
      payloadLength: length,
      header: hex(r.header),
      info: hex(r.info),
      runKey: hex(r.runKey),
      records: n,
      nonceFirst: hex(nonce(0, n === 1)),
      nonceLast: hex(nonce(n - 1, true)),
      blobLength: r.blob.length,
      blobSha256: hex(sha256(r.blob)),
      ...(r.blob.length <= 2048 ? { blobHex: hex(r.blob) } : {}),
    };
  });

  const containers = [
    { name: 'c-text', head: { type: 'text' }, content: utf8('top secret'), text: 'top secret' },
    {
      name: 'c-file',
      head: { type: 'file', name: 'contrat signé.pdf', mime: 'application/pdf' },
      content: pattern(100),
      contentLength: 100,
    },
  ].map(({ name, head, content, ...rest }) => {
    const h = containerHead({ ...head, size: content.length });
    const payload = concat(h.bytes, content);
    const r = run({ mode: 0, salt: saltA }, payload);
    return {
      name,
      mode: 0,
      recipient: INPUTS.recipient,
      salt: hex(saltA),
      head,
      ...rest,
      headJson: h.json,
      payloadHex: hex(payload),
      blobSha256: hex(sha256(r.blob)),
      blobHex: hex(r.blob),
    };
  });

  // Resume: a new run (salt B, mode 1) that starts at record 2 of a 4-record payload.
  const resumeLength = 3 * R + 17;
  const resumeHeader = header(saltB);
  const resumeKey = hkdf(concat(k1, k2), saltB, info(1, shareId, INPUTS.recipient, resumeHeader));
  const resumePayload = pattern(resumeLength);
  const resumeRecords = [2, 3].map((index) => {
    const final = index === recordCount(resumeLength) - 1;
    const ct = seal(resumeKey, index, final, resumePayload.subarray(index * R, Math.min(resumeLength, (index + 1) * R)));
    return { index, final, ctLength: ct.length, ctSha256: hex(sha256(ct)) };
  });
  const resume = [{
    name: 'r-p2p-from-2',
    mode: 1,
    recipient: INPUTS.recipient,
    salt: hex(saltB),
    payloadLength: resumeLength,
    startIndex: 2,
    header: hex(resumeHeader),
    runKey: hex(resumeKey),
    records: resumeRecords,
  }];

  // Crafted: authentic records, but the final record is empty while N > 1.
  const craftedHeader = header(saltA);
  const craftedKey = hkdf(concat(k1, k2), saltA, info(0, shareId, INPUTS.recipient, craftedHeader));
  const crafted = concat(craftedHeader, seal(craftedKey, 0, false, pattern(R)), seal(craftedKey, 1, true, new Uint8Array(0)));
  blobs.set('n-empty-final', { blob: crafted, records: [crafted.subarray(HEADER, HEADER + RCT), crafted.subarray(HEADER + RCT)] });

  const zeros = (n) => '00'.repeat(n);
  const negative = [
    { name: 'n-append-byte', base: 'p-2R', mutation: { op: 'append', hex: zeros(1) }, error: 'truncated' },
    { name: 'n-append-16', base: 'p-2R', mutation: { op: 'append', hex: zeros(16) }, error: 'empty_final' },
    { name: 'n-append-17', base: 'p-2R', mutation: { op: 'append', hex: zeros(17) }, error: 'auth' },
    { name: 'n-append-record', base: 'p-2R', mutation: { op: 'duplicateLastRecord' }, error: 'auth' },
    { name: 'n-trunc-boundary', base: 'p-2R', mutation: { op: 'dropLastRecord' }, error: 'auth' },
    { name: 'n-trunc-mid', base: 'p-R+1', mutation: { op: 'truncate', length: 65522 }, error: 'truncated' },
    { name: 'n-trunc-header', base: 'p-1', mutation: { op: 'truncate', length: 39 }, error: 'truncated' },
    { name: 'n-swap-records', base: 'p-3R+17', mutation: { op: 'swapRecords', i: 0, j: 1 }, error: 'auth' },
    { name: 'n-drop-record-0', base: 'p-3R+17', mutation: { op: 'dropRecord', i: 0 }, error: 'auth' },
    { name: 'n-flip-tag', base: 'p-1', mutation: { op: 'xor', offset: 39, mask: '01' }, error: 'auth' },
    { name: 'n-flip-body', base: 'p-3R+17', mutation: { op: 'xor', offset: HEADER + RCT + 1000, mask: '80' }, error: 'auth' },
    { name: 'n-flip-salt', base: 'p-1', mutation: { op: 'xor', offset: 8, mask: '01' }, error: 'auth' },
    { name: 'n-reserved', base: 'p-1', mutation: { op: 'xor', offset: 4, mask: '01' }, error: 'bad_header' },
    { name: 'n-flags', base: 'p-1', mutation: { op: 'xor', offset: 3, mask: '01' }, error: 'bad_header' },
    { name: 'n-magic', base: 'p-1', mutation: { op: 'xor', offset: 0, mask: '01' }, error: 'bad_header' },
    { name: 'n-version', base: 'p-1', mutation: { op: 'set', offset: 2, hex: '03' }, error: 'unsupported_version' },
    { name: 'n-wrong-mode', base: 'p-1', decryptWith: { mode: 1 }, error: 'auth' },
    { name: 'n-wrong-recipient', base: 'p-1', decryptWith: { recipient: 'bob@dev.test' }, error: 'auth' },
    { name: 'n-wrong-shareid', base: 'p-1', decryptWith: { shareId: 'oneSafeShareVector0002' }, error: 'auth' },
    { name: 'n-wrong-k1', base: 'p-1', decryptWith: { k1: 'ff'.repeat(32) }, error: 'auth' },
    {
      name: 'n-empty-final',
      crafted: 'N=2: full record 0 + encrypted empty final record 1',
      mode: 0,
      salt: hex(saltA),
      blobLength: crafted.length,
      blobSha256: hex(sha256(crafted)),
      blobHex: hex(crafted),
      error: 'empty_final',
    },
  ];

  // Record-level API: `ops` run in order on createDecoder({mode, startIndex: 0, header of `base`}); "record": j is the
  // j-th ciphertext record of `base`. Every op but the last succeeds; the last one throws `error`.
  const recordApi = [
    {
      name: 'ra-after-final',
      base: 'p-R+1',
      ops: [{ open: 0, record: 0, final: false }, { open: 1, record: 1, final: true }, { open: 2, record: 1, final: true }],
      error: 'trailing_data',
    },
    { name: 'ra-no-final', base: 'p-2R', ops: [{ open: 0, record: 0, final: false }, { finish: true }], error: 'truncated' },
    {
      name: 'ra-skip-index',
      base: 'p-3R+17',
      ops: [{ open: 0, record: 0, final: false }, { open: 2, record: 2, final: false }],
      error: 'bad_index',
    },
    { name: 'ra-short-nonfinal', base: 'p-R+1', ops: [{ open: 0, record: 1, final: false }], error: 'bad_length' },
    {
      name: 'ra-empty-final-at-1',
      base: 'n-empty-final',
      ops: [{ open: 0, record: 0, final: false }, { open: 1, record: 1, final: true }],
      error: 'bad_length',
    },
    { name: 'ra-wrong-final-flag', base: 'p-2R', ops: [{ open: 0, record: 0, final: true }], error: 'auth' },
    {
      name: 'ra-reorder',
      base: 'p-3R+17',
      ops: [{ open: 0, record: 1, final: false }],
      error: 'auth',
    },
  ];
  for (const v of recordApi) {
    if (!blobs.has(v.base)) throw new Error(`unknown base ${v.base}`);
  }

  // Key confirmation.
  const fpSender = seq(0xa0, 32);
  const fpRecipient = seq(0xc0, 32);
  const transferId = seq(0xe0, 16);
  const helloFrame = (body) => concat(Uint8Array.of(0x01, 0x00), utf8(JSON.stringify(body)));
  const helloSender = helloFrame({
    proto: 'OSP', vmin: 1, vmax: 1, role: 'sender', caps: [], rand: b64url(seq(0x00, 16)), transferId: hex(transferId),
  });
  const helloRecipient = helloFrame({ proto: 'OSP', vmin: 1, vmax: 1, role: 'recipient', caps: [], rand: b64url(seq(0x10, 16)) });
  const transcript = (s, r) => sha256(concat(u32(s.length), s, u32(r.length), r));
  const confirmKey = hkdf(concat(k1, k2), utf8(shareId), utf8('share-v2-confirm'));
  const confirmInput = (role, fpS, fpR, tid, th) =>
    concat(utf8('OSP1-confirm'), Uint8Array.of(0x00, role), fpS, fpR, tid, Uint8Array.of(1), th);
  const transcriptHash = transcript(helloSender, helloRecipient);
  const confirm = [1, 2].map((role) => {
    const input = confirmInput(role, fpSender, fpRecipient, transferId, transcriptHash);
    if (input.length !== 127) throw new Error('confirm input length');
    const mac = new Uint8Array(createHmac('sha256', confirmKey).update(input).digest());
    return {
      name: `cf-role${role}`,
      role,
      confirmKey: hex(confirmKey),
      fpSender: hex(fpSender),
      fpRecipient: hex(fpRecipient),
      transferId: hex(transferId),
      version: 1,
      helloSender: hex(helloSender),
      helloRecipient: hex(helloRecipient),
      transcriptHash: hex(transcriptHash),
      input: hex(input),
      mac: hex(mac),
      macB64url: b64url(mac),
      verify: true,
    };
  });
  confirm.push(
    { name: 'cf-neg-role-byte', base: 'cf-role2', verifyWith: { role: 1 }, verify: false },
    { name: 'cf-neg-fp-swapped', base: 'cf-role2', verifyWith: { swapFingerprints: true }, verify: false },
    { name: 'cf-neg-transfer-bit', base: 'cf-role2', verifyWith: { transferIdXor: { offset: 15, mask: '01' } }, verify: false },
    { name: 'cf-neg-hello-order', base: 'cf-role2', verifyWith: { swapHellos: true }, verify: false },
  );

  // SDP fingerprints.
  const fp = fpString(fpSender);
  const line = (value, algo = 'sha-256') => `a=fingerprint:${algo} ${value}`;
  const fingerprints = [
    { name: 'fp-session-only', sdp: sdp({ session: [line(fp)] }), fp: hex(fpSender) },
    { name: 'fp-media-only', sdp: sdp({ media: [line(fp)] }), fp: hex(fpSender) },
    { name: 'fp-duplicated', sdp: sdp({ session: [line(fp)], media: [line(fp)] }), fp: hex(fpSender) },
    { name: 'fp-lowercase', sdp: sdp({ media: [line(fpString(fpSender, true), 'SHA-256')] }), fp: hex(fpSender) },
    { name: 'fp-plus-sha512', sdp: sdp({ media: [line(fp), line(fpString(seq(0x00, 64)), 'sha-512')] }), error: 'fingerprint' },
    { name: 'fp-two-values', sdp: sdp({ session: [line(fp)], media: [line(fpString(fpRecipient))] }), error: 'fingerprint' },
    { name: 'fp-31-pairs', sdp: sdp({ media: [line(fpString(seq(0xa0, 31)))] }), error: 'fingerprint' },
    { name: 'fp-none', sdp: sdp({}), error: 'fingerprint' },
  ];

  const ackToken = hkdf(concat(k1, k2), utf8(shareId), utf8('share-v2-ack'));
  const ackCommit = sha256(ackToken);

  // Self-checks of the reference against the spec's arithmetic (§2.6).
  if (blobs.get('p-0').blob.length !== 40 || positive[8].info.length / 2 !== 82) throw new Error('reference drift');

  return {
    format: 'share-v2',
    vectorsVersion: 1,
    constants: { headerBytes: HEADER, recordBytes: R, tagBytes: TAG, magic: '4f53', formatVersion: 2 },
    inputs: {
      k1: hex(k1),
      k2: hex(k2),
      shareId,
      recipient: INPUTS.recipient,
      recipientNormalized: normalize(INPUTS.recipient),
      recipientUtf8: INPUTS.recipientUtf8,
      recipientUtf8Normalized: normalize(INPUTS.recipientUtf8),
      saltA: hex(saltA),
      saltB: hex(saltB),
      payloadPattern: 'byte[j] = j % 251',
    },
    positive,
    containers,
    resume,
    negative,
    recordApi,
    confirm,
    fingerprints,
    ack: { ackToken: hex(ackToken), ackTokenB64url: b64url(ackToken), ackCommit: hex(ackCommit), ackCommitB64: b64(ackCommit) },
  };
}

/** Applies a negative vector's `mutation` to a blob (also used by crypto.test.mjs). */
export function applyMutation(blob, m) {
  const recordStart = (i) => HEADER + i * RCT;
  const recordsOf = (b) => {
    const out = [];
    for (let at = HEADER; at < b.length; at += RCT) out.push(b.subarray(at, Math.min(b.length, at + RCT)));
    return out;
  };
  switch (m.op) {
    case 'append':
      return concat(blob, Buffer.from(m.hex, 'hex'));
    case 'duplicateLastRecord': {
      const records = recordsOf(blob);
      return concat(blob, records[records.length - 1]);
    }
    case 'dropLastRecord': {
      const records = recordsOf(blob);
      return blob.slice(0, blob.length - records[records.length - 1].length);
    }
    case 'truncate':
      return blob.slice(0, m.length);
    case 'swapRecords': {
      const records = recordsOf(blob).map((r) => r.slice());
      [records[m.i], records[m.j]] = [records[m.j], records[m.i]];
      return concat(blob.subarray(0, HEADER), ...records);
    }
    case 'dropRecord':
      return concat(blob.subarray(0, recordStart(m.i)), blob.subarray(Math.min(blob.length, recordStart(m.i) + RCT)));
    case 'xor':
      return mutate(blob, (b) => ((b[m.offset] ^= parseInt(m.mask, 16)), b));
    case 'set':
      return mutate(blob, (b) => (b.set(Buffer.from(m.hex, 'hex'), m.offset), b));
    default:
      throw new Error(`unknown mutation ${m.op}`);
  }
}

export const generateVectorsJson = () => `${JSON.stringify(generateVectors(), null, 2)}\n`;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeFileSync(VECTORS_PATH, generateVectorsJson());
  console.log(`wrote ${VECTORS_PATH}`);
}
