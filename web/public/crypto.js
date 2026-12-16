// Browser-side crypto, format `share-v2` (WebCrypto only, no dependency, no DOM: `node --test` imports it too).
// Normative description: oneSafe6_common/share-protocol/SPEC.md §2 (bytes) and §9.1 (this module's API). In short:
//   K1, K2   = 32 random bytes each; link = https://app/s/{shareId}#{b64url(K1)}; K2 is kept by the server.
//   run      = one encryption session, opened by a 24-B cleartext header:
//              'O' 'S' | version 0x02 | flags 0x00 | reserved 00 00 00 00 | salt (16 fresh random bytes)
//   runKey   = HKDF-SHA256(ikm = K1 || K2, salt, info = "share-v2" 0x00 mode u16|shareId u16|recipient header)
//   records  = payload cut into 65,472-B plaintext records, each AES-256-GCM with an empty AAD and
//              nonce = 88-bit big-endian record index || final flag (0x01 on the last record only).
//              The final record is never empty, except for an empty payload (then it is the only record).
//   payload  = container: u32 head length | head JSON {v:2,type,name?,mime?,size[,itemBundle]} | content bytes
//              (file name and type are encrypted, the server never sees them). r4 (oneSafe6_common/share-protocol/AMENDMENT-item.md):
//              type 'item' (content = item JSON, parseItem), `itemBundle: true` on a file head (a zip of an item
//              with attachments), and a valid head with another string type → 'unsupported_type'.
//   stored blob (server mode) = header || ct_0 || ... || ct_{N-1}
// The salt is always drawn inside the encoder: every (re)start of an encryption is a new run, so a record index is
// never sealed twice under one key. The encoder's `salt` option exists for the test vectors only.

const enc = new TextEncoder();
const utf8 = new TextDecoder('utf-8', { fatal: true });

export const FORMAT_VERSION = 2;
export const HEADER_BYTES = 24;
export const RECORD_BYTES = 65472;
export const TAG_BYTES = 16;
export const RECORD_CT_BYTES = RECORD_BYTES + TAG_BYTES;
export const MODE_SERVER = 0;
export const MODE_P2P = 1;
export const MAX_PLAINTEXT_BYTES = 25 * 1024 * 1024;
export const MAX_CONTAINER_HEAD_JSON = 4096;
export const MAX_ITEM_BYTES = 1_048_576; // item JSON content (AMENDMENT-item §1.2)
export const MAX_ITEM_FIELDS = 1024;
export const MAX_ITEM_ICON_BYTES = 65_536;

const MAGIC = [0x4f, 0x53]; // "OS"
const SALT_BYTES = 16;
const KEY_BYTES = 32;
const RUN_LABEL = enc.encode('share-v2');
const CONFIRM_LABEL = enc.encode('OSP1-confirm');
const CONFIRM_INPUT_BYTES = 127;
const OCTET_STREAM = 'application/octet-stream';

/**
 * Format, decoding and misuse failures. `code` is one of SPEC §2.7, or 'fingerprint' (§2.8). 'unsupported_type'
 * (AMENDMENT-item §3) is the only code a recipient answers by keeping its session and sending no ack.
 */
export class ShareFormatError extends Error {
  constructor(code, message = code) {
    super(`share-v2: ${message}`);
    this.name = 'ShareFormatError';
    this.code = code;
  }
}

// ---------------------------------------------------------------- encoding

function bytesOf(x, code = 'state') {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  throw new ShareFormatError(code, 'bytes expected');
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const u16 = (n) => Uint8Array.of(n >>> 8, n & 0xff);
const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
const isIndex = (n) => Number.isSafeInteger(n) && n >= 0;

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export function b64(bytes) {
  const b = bytesOf(bytes);
  let s = '';
  for (let i = 0; i < b.length; i += 4096) s += String.fromCharCode(...b.subarray(i, i + 4096));
  return btoa(s);
}

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

export function unb64(str) {
  if (typeof str !== 'string' || !B64_RE.test(str)) throw new TypeError('invalid base64');
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export const b64url = (bytes) => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function unb64url(str) {
  if (typeof str !== 'string' || !B64URL_RE.test(str) || str.length % 4 === 1) throw new TypeError('invalid base64url');
  return unb64(str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4));
}

export const hex = (bytes) => Array.from(bytesOf(bytes), (b) => b.toString(16).padStart(2, '0')).join('');

export function unhex(str) {
  if (typeof str !== 'string' || str.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(str)) throw new TypeError('invalid hex');
  const out = new Uint8Array(str.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(str.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytesOf(bytes)));
}

// ---------------------------------------------------------------- keys and sizes

export function newShareKeys() {
  return { shareId: b64url(randomBytes(16)), k1: randomBytes(KEY_BYTES), k2: randomBytes(KEY_BYTES) };
}

/** Exactly trim() then toLowerCase(), no Unicode normalization: the server and phase-4 peers do the same. */
export const normalizeRecipient = (email) => String(email).trim().toLowerCase();

export function recordCount(payloadLength) {
  if (!isIndex(payloadLength)) throw new ShareFormatError('state', 'invalid payload length');
  return Math.max(1, Math.ceil(payloadLength / RECORD_BYTES));
}

export const storedLength = (payloadLength) => HEADER_BYTES + payloadLength + TAG_BYTES * recordCount(payloadLength);

function checkSecrets({ k1, k2, shareId }) {
  if (!(k1 instanceof Uint8Array) || k1.length !== KEY_BYTES || !(k2 instanceof Uint8Array) || k2.length !== KEY_BYTES) {
    throw new ShareFormatError('state', 'K1 and K2 must be 32 bytes');
  }
  if (typeof shareId !== 'string' || shareId === '') throw new ShareFormatError('state', 'shareId expected');
}

async function hkdf(k1, k2, salt, info) {
  const ikm = concat(k1, k2);
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  ikm.fill(0);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 256));
}

// ---------------------------------------------------------------- container (record 0 holds the head)

const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/** Keeps at most `max` UTF-16 code units without splitting a surrogate pair. */
function truncateUnits(s, max) {
  if (s.length <= max) return s;
  const code = s.charCodeAt(max - 1);
  return s.slice(0, code >= 0xd800 && code <= 0xdbff ? max - 1 : max);
}

/** `meta` = {type:'file', name, mime, size} | {type:'text', size}. Returns u32(h) || head JSON (key order is normative). */
export function packContainerHead(meta) {
  const size = meta?.size;
  if (!isIndex(size)) throw new ShareFormatError('bad_container', 'invalid size');
  let head;
  if (meta.type === 'file') {
    const mime = typeof meta.mime === 'string' && meta.mime.length > 0 && meta.mime.length <= 127 ? meta.mime : OCTET_STREAM;
    head = { v: 2, type: 'file', name: truncateUnits(String(meta.name ?? ''), 255), mime, size };
  } else if (meta.type === 'text') {
    head = { v: 2, type: 'text', size };
  } else {
    throw new ShareFormatError('bad_container', 'invalid type');
  }
  const json = enc.encode(JSON.stringify(head));
  if (json.length > MAX_CONTAINER_HEAD_JSON) throw new ShareFormatError('bad_container', 'head too long');
  return concat(u32(json.length), json);
}

/**
 * Parses the head at the start of a payload (record 0 plaintext or the whole payload). The caller checks, once the
 * stream has ended, that payloadLength − headLength === meta.size. `name`/`mime` are untrusted.
 * meta = {v:2, type:'text', size} | {v:2, type:'item', size} | {v:2, type:'file', name, mime, size[, itemBundle:true]}.
 * A head that passes every check but whose `type` is another string → 'unsupported_type' (AMENDMENT-item §3).
 */
export function parseContainerHead(bytes) {
  const b = bytesOf(bytes, 'bad_container');
  if (b.length < 4) throw new ShareFormatError('bad_container', 'no head');
  const h = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  if (h > MAX_CONTAINER_HEAD_JSON || 4 + h > b.length) throw new ShareFormatError('bad_container', 'bad head length');
  let head;
  try {
    head = JSON.parse(utf8.decode(b.subarray(4, 4 + h)));
  } catch {
    throw new ShareFormatError('bad_container', 'unreadable head');
  }
  if (head === null || typeof head !== 'object' || Array.isArray(head) || head.v !== 2 || !isIndex(head.size)) {
    throw new ShareFormatError('bad_container', 'invalid head');
  }
  if (typeof head.type !== 'string') throw new ShareFormatError('bad_container', 'invalid head');
  let meta;
  if (head.type === 'text') meta = { v: 2, type: 'text', size: head.size };
  else if (head.type === 'item') meta = { v: 2, type: 'item', size: head.size };
  else if (head.type === 'file') {
    if (typeof head.name !== 'string' || typeof head.mime !== 'string') throw new ShareFormatError('bad_container', 'invalid head');
    meta = { v: 2, type: 'file', name: head.name, mime: head.mime, size: head.size };
    if (has(head, 'itemBundle')) {
      if (typeof head.itemBundle !== 'boolean') throw new ShareFormatError('bad_container', 'invalid itemBundle');
      if (head.itemBundle) meta.itemBundle = true;
    }
  } else throw new ShareFormatError('unsupported_type', 'unsupported container type');
  return { meta, headLength: 4 + h };
}

const ATTACHMENT_KINDS = new Set(['file', 'photo', 'video']);
const isObject = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);

/**
 * The content of an `item` container (AMENDMENT-item §1.2): `{v:1, name, icon?, fields:[{label, kind, value, secret}]}`
 * read with the JSON.parse grammar (duplicate keys: last wins). Returns `{name, icon?, fields}`: `icon` = the decoded
 * bytes (≤ 65,536, absent for no icon or an empty string; the renderer checks the PNG/JPEG magic), `secret` defaults
 * to false, unknown members are dropped, `kind` is kept as sent (unknown kinds render as text). Everything else,
 * including a field carrying `file` or of an attachment kind, → 'bad_container'. Values are untrusted text.
 */
export function parseItem(bytes) {
  const b = bytesOf(bytes, 'bad_container');
  const bad = (message) => new ShareFormatError('bad_container', message);
  if (b.length > MAX_ITEM_BYTES) throw bad('item too large');
  let item;
  try {
    item = JSON.parse(utf8.decode(b));
  } catch {
    throw bad('unreadable item');
  }
  if (!isObject(item) || item.v !== 1 || typeof item.name !== 'string' || !Array.isArray(item.fields)) {
    throw bad('invalid item');
  }
  if (item.fields.length > MAX_ITEM_FIELDS) throw bad('too many fields');
  let icon = null;
  if (has(item, 'icon')) {
    if (typeof item.icon !== 'string') throw bad('invalid icon');
    try {
      icon = unb64(item.icon);
    } catch {
      throw bad('invalid icon');
    }
    if (icon.length > MAX_ITEM_ICON_BYTES) throw bad('icon too large');
  }
  const fields = item.fields.map((f) => {
    if (!isObject(f) || typeof f.label !== 'string' || typeof f.kind !== 'string') throw bad('invalid field');
    if (has(f, 'file') || ATTACHMENT_KINDS.has(f.kind)) throw bad('attachment outside a bundle');
    if (typeof f.value !== 'string') throw bad('invalid field value');
    if (has(f, 'secret') && typeof f.secret !== 'boolean') throw bad('invalid secret flag');
    return { label: f.label, kind: f.kind, value: f.value, secret: f.secret === true };
  });
  const out = { name: item.name, fields };
  if (icon && icon.length > 0) out.icon = icon;
  return out;
}

// ---------------------------------------------------------------- streaming AEAD

function buildHeader(salt) {
  const header = new Uint8Array(HEADER_BYTES);
  header.set(MAGIC, 0);
  header[2] = FORMAT_VERSION; // flags (3) and reserved (4..7) stay 0x00
  header.set(salt, 8);
  return header;
}

function checkHeader(header) {
  if (header.length !== HEADER_BYTES || header[0] !== MAGIC[0] || header[1] !== MAGIC[1]) {
    throw new ShareFormatError('bad_header', 'bad magic');
  }
  if (header[2] !== FORMAT_VERSION) throw new ShareFormatError('unsupported_version', `version ${header[2]}`);
  if (header[3] !== 0 || header[4] !== 0 || header[5] !== 0 || header[6] !== 0 || header[7] !== 0) {
    throw new ShareFormatError('bad_header', 'bad flags');
  }
}

async function runKey({ k1, k2, shareId, recipient, mode }, header, usage) {
  checkSecrets({ k1, k2, shareId });
  if (mode !== MODE_SERVER && mode !== MODE_P2P) throw new ShareFormatError('state', 'invalid mode');
  if (typeof recipient !== 'string') throw new ShareFormatError('state', 'recipient expected');
  const s = enc.encode(shareId);
  const e = enc.encode(normalizeRecipient(recipient));
  if (s.length > 0xffff || e.length > 0xffff) throw new ShareFormatError('state', 'shareId or recipient too long');
  const info = concat(RUN_LABEL, Uint8Array.of(0, mode), u16(s.length), s, u16(e.length), e, header);
  const bits = await hkdf(k1, k2, header.subarray(8), info);
  const key = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, [usage]);
  bits.fill(0);
  return key;
}

function nonce(index, final) {
  const n = new Uint8Array(12); // bytes 0..10 = index (88-bit big-endian), byte 11 = final flag
  const view = new DataView(n.buffer);
  view.setUint32(3, Math.floor(index / 2 ** 32));
  view.setUint32(7, index >>> 0);
  n[11] = final ? 1 : 0;
  return n;
}

/**
 * One run. `seal(index, plaintext, final)`: the first call may use any index ≥ 0 (a resumed transfer starts at the
 * recipient's next record), every later one must be the previous index + 1, nothing after the final record; a
 * non-final plaintext is exactly RECORD_BYTES, a final one 1..RECORD_BYTES (0 only at index 0). Misuse → 'state'.
 */
export async function createEncoder({ k1, k2, shareId, recipient, mode, salt } = {}) {
  if (salt !== undefined && !(salt instanceof Uint8Array && salt.length === SALT_BYTES)) {
    throw new ShareFormatError('state', 'invalid run salt');
  }
  const header = buildHeader(salt ?? randomBytes(SALT_BYTES));
  const key = await runKey({ k1, k2, shareId, recipient, mode }, header, 'encrypt');
  let next = -1; // unknown until the first seal
  let closed = false;
  return {
    header: header.slice(),
    async seal(index, plaintext, final) {
      if (closed) throw new ShareFormatError('state', 'run already ended');
      const pt = bytesOf(plaintext);
      if (!isIndex(index) || (next >= 0 && index !== next)) throw new ShareFormatError('state', 'non-sequential index');
      if (typeof final !== 'boolean') throw new ShareFormatError('state', 'final flag expected');
      const lengthOk = final
        ? pt.length <= RECORD_BYTES && (pt.length > 0 || index === 0)
        : pt.length === RECORD_BYTES;
      if (!lengthOk) throw new ShareFormatError('state', 'bad plaintext length');
      // State moves before the await, so pipelined calls are checked in call order.
      next = index + 1;
      closed = final;
      try {
        return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(index, final) }, key, pt));
      } catch (err) {
        closed = true;
        throw err;
      }
    },
  };
}

/**
 * One run, records in order from `startIndex`. `final` comes from the authenticated record count, never from the
 * transport. Any failure is permanent for this decoder. `finish()` throws 'truncated' unless the final record opened.
 */
export async function createDecoder({ k1, k2, shareId, recipient, mode, header, startIndex = 0 } = {}) {
  const h = bytesOf(header, 'bad_header').slice();
  checkHeader(h);
  if (!isIndex(startIndex)) throw new ShareFormatError('state', 'invalid start index');
  const key = await runKey({ k1, k2, shareId, recipient, mode }, h, 'decrypt');
  let next = startIndex;
  let finalSeen = false;
  let finalOpened = false;
  let failure = null;
  const fail = (code, message) => {
    failure ??= code;
    return new ShareFormatError(code, message);
  };
  return {
    async open(index, ciphertext, final) {
      if (failure) throw new ShareFormatError(failure, 'decoder already failed');
      if (finalSeen) throw fail('trailing_data', 'record after the final one');
      if (index !== next) throw fail('bad_index', 'unexpected record index');
      if (typeof final !== 'boolean') throw fail('state', 'final flag expected');
      if (!(ciphertext instanceof ArrayBuffer || ArrayBuffer.isView(ciphertext))) throw fail('bad_length', 'bytes expected');
      const ct = bytesOf(ciphertext);
      const lengthOk = final
        ? ct.length <= RECORD_CT_BYTES && ct.length >= TAG_BYTES + (index === 0 ? 0 : 1)
        : ct.length === RECORD_CT_BYTES;
      if (!lengthOk) throw fail('bad_length', 'bad record length');
      next = index + 1;
      finalSeen = final;
      let pt;
      try {
        pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(index, final) }, key, ct));
      } catch {
        throw fail('auth', 'record authentication failed');
      }
      if (final) finalOpened = true;
      return pt;
    },
    finish() {
      if (failure) throw new ShareFormatError(failure, 'decoder already failed');
      if (!finalOpened) throw new ShareFormatError('truncated', 'no final record');
    },
  };
}

// ---------------------------------------------------------------- stored blobs (server mode and fallback, mode 0)

function storedLayout(blob) {
  if (blob.length < HEADER_BYTES + TAG_BYTES) throw new ShareFormatError('truncated', 'blob too short');
  checkHeader(blob.subarray(0, HEADER_BYTES));
  const c = blob.length - HEADER_BYTES;
  const r = c % RECORD_CT_BYTES;
  if (r > 0 && r < TAG_BYTES) throw new ShareFormatError('truncated', 'partial record');
  if (r === TAG_BYTES && c > TAG_BYTES) throw new ShareFormatError('empty_final', 'empty final record');
  return r === 0
    ? { records: c / RECORD_CT_BYTES, lastLength: RECORD_CT_BYTES }
    : { records: Math.floor(c / RECORD_CT_BYTES) + 1, lastLength: r };
}

/** Structural checks of a stored blob (no key needed), SPEC §2.6. Throws ShareFormatError. */
export function validateStoredStructure(bytes) {
  storedLayout(bytesOf(bytes, 'truncated'));
}

/** Encrypts a payload Blob (container head + content) record by record, reading `source.slice()` per record. */
export async function encryptStored({ k1, k2, shareId, recipient }, source) {
  const length = source.size;
  const records = recordCount(length);
  const encoder = await createEncoder({ k1, k2, shareId, recipient, mode: MODE_SERVER });
  const parts = [encoder.header];
  for (let i = 0; i < records; i++) {
    const start = i * RECORD_BYTES;
    const pt = new Uint8Array(await source.slice(start, Math.min(length, start + RECORD_BYTES)).arrayBuffer());
    parts.push(await encoder.seal(i, pt, i === records - 1));
  }
  return new Blob(parts, { type: OCTET_STREAM });
}

/** Decrypts a whole stored blob. Returns the payload (parse it with parseContainerHead). */
export async function decryptStored({ k1, k2, shareId, recipient }, bytes) {
  const blob = bytesOf(bytes, 'truncated');
  const { records, lastLength } = storedLayout(blob);
  const decoder = await createDecoder({
    k1, k2, shareId, recipient, mode: MODE_SERVER, header: blob.subarray(0, HEADER_BYTES),
  });
  const out = new Uint8Array(blob.length - HEADER_BYTES - TAG_BYTES * records);
  let at = HEADER_BYTES;
  let pos = 0;
  for (let i = 0; i < records; i++) {
    const final = i === records - 1;
    const length = final ? lastLength : RECORD_CT_BYTES;
    const pt = await decoder.open(i, blob.subarray(at, at + length), final);
    out.set(pt, pos);
    pos += pt.length;
    at += length;
  }
  decoder.finish();
  return out;
}

// ---------------------------------------------------------------- key confirmation (P2P), SPEC §2.8

const FINGERPRINT_PREFIX_RE = /^a=fingerprint:/i;
const FINGERPRINT_LINE_RE = /^a=fingerprint:sha-256 ([0-9A-F]{2}(?::[0-9A-F]{2}){31})\r?$/i;

/**
 * The DTLS certificate fingerprint of an SDP. Every a=fingerprint line (session or media level) must be a sha-256 line
 * with 32 pairs and all must carry the same value: a browser may check DTLS against any listed digest, so an extra
 * line could hide a MITM certificate. Fails closed with ShareFormatError('fingerprint').
 */
export function parseSdpFingerprint(sdp) {
  if (typeof sdp !== 'string') throw new ShareFormatError('fingerprint', 'no SDP');
  let value = null;
  for (const line of sdp.split('\n')) {
    if (!FINGERPRINT_PREFIX_RE.test(line)) continue;
    const m = FINGERPRINT_LINE_RE.exec(line);
    if (!m) throw new ShareFormatError('fingerprint', 'unsupported fingerprint line');
    const fp = m[1].replace(/:/g, '').toLowerCase();
    if (value !== null && fp !== value) throw new ShareFormatError('fingerprint', 'conflicting fingerprints');
    value = fp;
  }
  if (value === null) throw new ShareFormatError('fingerprint', 'no fingerprint');
  return unhex(value);
}

/** SHA-256(u32(len) || HELLO_sender || u32(len) || HELLO_recipient), frames exactly as on the wire. */
export async function confirmTranscriptHash(helloSenderFrame, helloRecipientFrame) {
  const s = bytesOf(helloSenderFrame);
  const r = bytesOf(helloRecipientFrame);
  return sha256(concat(u32(s.length), s, u32(r.length), r));
}

const fixedBytes = (x, length, what) => {
  const b = bytesOf(x);
  if (b.length !== length) throw new ShareFormatError('state', `${what} must be ${length} bytes`);
  return b;
};

/** The 127-byte MAC input. `role` is the author of the CONFIRM: its own role when sending, the peer's when verifying. */
export function confirmInput({ role, fpSender, fpRecipient, transferId, version, transcriptHash }) {
  const roleByte = role === 'sender' ? 0x01 : role === 'recipient' ? 0x02 : 0;
  if (!roleByte) throw new ShareFormatError('state', 'invalid role');
  if (typeof transferId !== 'string' || !/^[0-9a-f]{32}$/.test(transferId)) {
    throw new ShareFormatError('state', 'transferId must be 32 lowercase hex chars');
  }
  if (!Number.isInteger(version) || version < 1 || version > 255) throw new ShareFormatError('state', 'invalid version');
  const input = concat(
    CONFIRM_LABEL,
    Uint8Array.of(0x00, roleByte),
    fixedBytes(fpSender, 32, 'fpSender'),
    fixedBytes(fpRecipient, 32, 'fpRecipient'),
    unhex(transferId),
    Uint8Array.of(version),
    fixedBytes(transcriptHash, 32, 'transcriptHash'),
  );
  if (input.length !== CONFIRM_INPUT_BYTES) throw new ShareFormatError('state', 'bad confirm input');
  return input;
}

async function confirmKey({ k1, k2, shareId }, usage) {
  checkSecrets({ k1, k2, shareId });
  const bits = await hkdf(k1, k2, enc.encode(shareId), enc.encode('share-v2-confirm'));
  const key = await crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);
  bits.fill(0);
  return key;
}

export async function confirmMac({ k1, k2, shareId, ...inputFields }) {
  const input = confirmInput(inputFields);
  const key = await confirmKey({ k1, k2, shareId }, 'sign');
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, input));
}

/** `mac` as bytes or as its b64url (CONFIRM body). Constant-time comparison inside WebCrypto. */
export async function verifyConfirmMac({ k1, k2, shareId, mac, ...inputFields }) {
  let tag;
  try {
    tag = typeof mac === 'string' ? unb64url(mac) : bytesOf(mac);
  } catch {
    return false;
  }
  if (tag.length !== 32) return false;
  const input = confirmInput(inputFields);
  const key = await confirmKey({ k1, k2, shareId }, 'verify');
  return crypto.subtle.verify('HMAC', key, tag, input);
}

// ---------------------------------------------------------------- read acknowledgement, SPEC §2.9

/** Proof that the recipient finished: only a holder of K1 || K2 can derive it; the server keeps its SHA-256. */
export async function deriveAckToken(k1, k2, shareId) {
  checkSecrets({ k1, k2, shareId });
  return hkdf(k1, k2, enc.encode(shareId), enc.encode('share-v2-ack'));
}

export async function ackCommitment(k1, k2, shareId) {
  return sha256(await deriveAckToken(k1, k2, shareId));
}
