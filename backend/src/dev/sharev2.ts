// Dev only: TypeScript mirror of the browser's share-v2 crypto (web/public/crypto.js,
// oneSafe6_common/share-protocol/SPEC.md §2), written against node:crypto. The acceptance tests encrypt and
// decrypt like a real client with it, and check it against the shared JSON vectors
// (web/test/vectors/share-v2.json) so it can no longer drift from crypto.js unnoticed.
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

export const FORMAT_VERSION = 2;
export const HEADER_BYTES = 24;
export const RECORD_BYTES = 65_472;
export const TAG_BYTES = 16;
export const RECORD_CT_BYTES = RECORD_BYTES + TAG_BYTES;
export const MODE_SERVER = 0;
export const MODE_P2P = 1;
export const MAX_CONTAINER_HEAD_JSON = 4096;
const SALT_BYTES = 16;
const CONFIRM_INPUT_BYTES = 127;
const OCTET_STREAM = 'application/octet-stream';

/** Same codes as crypto.js (SPEC §2.7, plus 'fingerprint' §2.8). */
export class ShareFormatError extends Error {
  constructor(
    readonly code: string,
    message = code,
  ) {
    super(`share-v2: ${message}`);
  }
}

export type Keys = { k1: Uint8Array; k2: Uint8Array; shareId: string };
export type RunParams = Keys & { recipient: string; mode: number };

const utf8 = (s: string) => Buffer.from(s, 'utf8');
const u16 = (n: number) => Buffer.from([n >>> 8, n & 0xff]);
const u32 = (n: number) => Buffer.from([n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
const isIndex = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;
export const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest();
const hkdf = (k1: Uint8Array, k2: Uint8Array, salt: Uint8Array, info: Uint8Array) =>
  Buffer.from(hkdfSync('sha256', Buffer.concat([k1, k2]), salt, info, 32));

export function newShareKeys(): Keys {
  return { shareId: randomBytes(16).toString('base64url'), k1: randomBytes(32), k2: randomBytes(32) };
}

/** Exactly trim() then toLowerCase(), no Unicode normalization (SPEC §2.3): the server stores the same string. */
export const normalizeRecipient = (email: string) => String(email).trim().toLowerCase();

export const recordCount = (payloadLength: number) => Math.max(1, Math.ceil(payloadLength / RECORD_BYTES));
export const storedLength = (payloadLength: number) => HEADER_BYTES + payloadLength + TAG_BYTES * recordCount(payloadLength);

// --- Run header, key and nonces (§2.2–§2.4) ------------------------------------------

export function runHeader(salt: Uint8Array): Buffer {
  const header = Buffer.alloc(HEADER_BYTES); // flags (3) and reserved (4..7) stay 0x00
  header[0] = 0x4f;
  header[1] = 0x53;
  header[2] = FORMAT_VERSION;
  Buffer.from(salt).copy(header, 8);
  return header;
}

function checkHeader(header: Uint8Array): void {
  if (header.length !== HEADER_BYTES || header[0] !== 0x4f || header[1] !== 0x53) {
    throw new ShareFormatError('bad_header', 'bad magic');
  }
  if (header[2] !== FORMAT_VERSION) throw new ShareFormatError('unsupported_version', `version ${header[2]}`);
  if (header[3] !== 0 || header[4] !== 0 || header[5] !== 0 || header[6] !== 0 || header[7] !== 0) {
    throw new ShareFormatError('bad_header', 'bad flags');
  }
}

/** HKDF info: "share-v2" 0x00 mode u16|shareId u16|recipient (UTF-8 byte lengths) header. */
export function runInfo({ shareId, recipient, mode }: Omit<RunParams, 'k1' | 'k2'>, header: Uint8Array): Buffer {
  const s = utf8(shareId);
  const e = utf8(normalizeRecipient(recipient));
  return Buffer.concat([utf8('share-v2'), Buffer.from([0x00, mode]), u16(s.length), s, u16(e.length), e, header]);
}

export function runKey(p: RunParams, header: Uint8Array): Buffer {
  if (p.mode !== MODE_SERVER && p.mode !== MODE_P2P) throw new ShareFormatError('state', 'invalid mode');
  return hkdf(p.k1, p.k2, header.subarray(8, HEADER_BYTES), runInfo(p, header));
}

/** 88-bit big-endian record index ‖ final flag. */
export function recordNonce(index: number, final: boolean): Buffer {
  const n = Buffer.alloc(12);
  n.writeUInt32BE(Math.floor(index / 2 ** 32), 3);
  n.writeUInt32BE(index >>> 0, 7);
  n[11] = final ? 1 : 0;
  return n;
}

// --- Streaming AEAD (one run = one encoder / decoder) ------------------------------------

export function createEncoder(p: RunParams & { salt?: Uint8Array }) {
  if (p.salt !== undefined && p.salt.length !== SALT_BYTES) throw new ShareFormatError('state', 'invalid run salt');
  const header = runHeader(p.salt ?? randomBytes(SALT_BYTES));
  const key = runKey(p, header);
  let next = -1;
  let closed = false;
  return {
    header,
    key,
    seal(index: number, plaintext: Uint8Array, final: boolean): Buffer {
      if (closed) throw new ShareFormatError('state', 'run already ended');
      if (!isIndex(index) || (next >= 0 && index !== next)) throw new ShareFormatError('state', 'non-sequential index');
      const lengthOk = final
        ? plaintext.length <= RECORD_BYTES && (plaintext.length > 0 || index === 0)
        : plaintext.length === RECORD_BYTES;
      if (!lengthOk) throw new ShareFormatError('state', 'bad plaintext length');
      next = index + 1;
      closed = final;
      const c = createCipheriv('aes-256-gcm', key, recordNonce(index, final), { authTagLength: TAG_BYTES });
      return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
    },
  };
}

/** Records in order from `startIndex`; `final` comes from the authenticated record count. Failures are permanent. */
export function createDecoder(p: RunParams & { header: Uint8Array; startIndex?: number }) {
  const header = Buffer.from(p.header);
  checkHeader(header);
  const key = runKey(p, header);
  let next = p.startIndex ?? 0;
  let finalSeen = false;
  let finalOpened = false;
  let failure: string | null = null;
  const fail = (code: string, message: string) => {
    failure ??= code;
    return new ShareFormatError(code, message);
  };
  return {
    open(index: number, ct: Uint8Array, final: boolean): Buffer {
      if (failure) throw new ShareFormatError(failure, 'decoder already failed');
      if (finalSeen) throw fail('trailing_data', 'record after the final one');
      if (index !== next) throw fail('bad_index', 'unexpected record index');
      const lengthOk = final
        ? ct.length <= RECORD_CT_BYTES && ct.length >= TAG_BYTES + (index === 0 ? 0 : 1)
        : ct.length === RECORD_CT_BYTES;
      if (!lengthOk) throw fail('bad_length', 'bad record length');
      next = index + 1;
      finalSeen = final;
      try {
        const d = createDecipheriv('aes-256-gcm', key, recordNonce(index, final), { authTagLength: TAG_BYTES });
        d.setAuthTag(ct.subarray(ct.length - TAG_BYTES));
        const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - TAG_BYTES)), d.final()]);
        if (final) finalOpened = true;
        return pt;
      } catch {
        throw fail('auth', 'record authentication failed');
      }
    },
    finish(): void {
      if (failure) throw new ShareFormatError(failure, 'decoder already failed');
      if (!finalOpened) throw new ShareFormatError('truncated', 'no final record');
    },
  };
}

// --- Stored blobs (server mode and fallback, mode 0), §2.6 ------------------------------

function storedLayout(blob: Uint8Array): { records: number; lastLength: number } {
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

/** header ‖ ct_0 ‖ … ‖ ct_{N−1}, always mode 0. `salt` is for the vectors only. */
export function encryptStored(p: Keys & { recipient: string }, payload: Uint8Array, salt?: Uint8Array): Buffer {
  const encoder = createEncoder({ ...p, mode: MODE_SERVER, salt });
  const n = recordCount(payload.length);
  const parts = [encoder.header];
  for (let i = 0; i < n; i++) {
    parts.push(encoder.seal(i, payload.subarray(i * RECORD_BYTES, Math.min(payload.length, (i + 1) * RECORD_BYTES)), i === n - 1));
  }
  return Buffer.concat(parts);
}

/** Structural checks first, then every record (the one ending at EOF with F = 1). Returns the payload. */
export function decryptStored(p: Keys & { recipient: string; mode?: number }, blob: Uint8Array): Buffer {
  const { records, lastLength } = storedLayout(blob);
  const decoder = createDecoder({ ...p, mode: p.mode ?? MODE_SERVER, header: blob.subarray(0, HEADER_BYTES) });
  const out: Buffer[] = [];
  let at = HEADER_BYTES;
  for (let i = 0; i < records; i++) {
    const final = i === records - 1;
    const length = final ? lastLength : RECORD_CT_BYTES;
    out.push(decoder.open(i, blob.subarray(at, at + length), final));
    at += length;
  }
  decoder.finish();
  return Buffer.concat(out);
}

// --- Container (§2.5): u32(h) ‖ head JSON ‖ content -------------------------------------

export type ContainerMeta =
  | { v: 2; type: 'text'; size: number }
  | { v: 2; type: 'file'; name: string; mime: string; size: number };

/** Keeps at most `max` UTF-16 code units without splitting a surrogate pair. */
function truncateUnits(s: string, max: number): string {
  if (s.length <= max) return s;
  const code = s.charCodeAt(max - 1);
  return s.slice(0, code >= 0xd800 && code <= 0xdbff ? max - 1 : max);
}

/** Key order is normative (the vectors are byte-exact). */
export function packContainerHead(meta: { type: 'text'; size: number } | { type: 'file'; name: string; mime: string; size: number }): Buffer {
  const head =
    meta.type === 'file'
      ? {
          v: 2,
          type: 'file',
          name: truncateUnits(meta.name, 255),
          mime: meta.mime.length > 0 && meta.mime.length <= 127 ? meta.mime : OCTET_STREAM,
          size: meta.size,
        }
      : { v: 2, type: 'text', size: meta.size };
  const json = utf8(JSON.stringify(head));
  if (json.length > MAX_CONTAINER_HEAD_JSON) throw new ShareFormatError('bad_container', 'head too long');
  return Buffer.concat([u32(json.length), json]);
}

export const packText = (text: string) => {
  const body = utf8(text);
  return Buffer.concat([packContainerHead({ type: 'text', size: body.length }), body]);
};

export const packFile = (name: string, mime: string, data: Uint8Array) =>
  Buffer.concat([packContainerHead({ type: 'file', name, mime, size: data.length }), data]);

/** Whole payload → head + content, with the end-of-stream size check (bad_container otherwise). */
export function unpackPayload(payload: Uint8Array): { meta: ContainerMeta; content: Buffer } {
  const b = Buffer.from(payload);
  if (b.length < 4) throw new ShareFormatError('bad_container', 'no head');
  const h = b.readUInt32BE(0);
  if (h > MAX_CONTAINER_HEAD_JSON || 4 + h > b.length) throw new ShareFormatError('bad_container', 'bad head length');
  let head: Record<string, unknown>;
  try {
    head = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(4, 4 + h)));
  } catch {
    throw new ShareFormatError('bad_container', 'unreadable head');
  }
  if (!head || typeof head !== 'object' || head.v !== 2 || !isIndex(head.size)) {
    throw new ShareFormatError('bad_container', 'invalid head');
  }
  let meta: ContainerMeta;
  if (head.type === 'text') meta = { v: 2, type: 'text', size: head.size };
  else if (head.type === 'file' && typeof head.name === 'string' && typeof head.mime === 'string') {
    meta = { v: 2, type: 'file', name: head.name, mime: head.mime, size: head.size };
  } else throw new ShareFormatError('bad_container', 'invalid head');
  const content = b.subarray(4 + h);
  if (content.length !== meta.size) throw new ShareFormatError('bad_container', 'size mismatch');
  return { meta, content };
}

// --- Key confirmation (§2.8) --------------------------------------------------------------

const FINGERPRINT_PREFIX_RE = /^a=fingerprint:/i;
const FINGERPRINT_LINE_RE = /^a=fingerprint:sha-256 ([0-9A-F]{2}(?::[0-9A-F]{2}){31})\r?$/i;

/** Every a=fingerprint line must be sha-256 with 32 pairs, all equal, at least one; else 'fingerprint'. */
export function parseSdpFingerprint(sdp: string): Buffer {
  let value: string | null = null;
  for (const line of sdp.split('\n')) {
    if (!FINGERPRINT_PREFIX_RE.test(line)) continue;
    const m = FINGERPRINT_LINE_RE.exec(line);
    if (!m) throw new ShareFormatError('fingerprint', 'unsupported fingerprint line');
    const fp = m[1].replace(/:/g, '').toLowerCase();
    if (value !== null && fp !== value) throw new ShareFormatError('fingerprint', 'conflicting fingerprints');
    value = fp;
  }
  if (value === null) throw new ShareFormatError('fingerprint', 'no fingerprint');
  return Buffer.from(value, 'hex');
}

/** SHA-256(u32(len) ‖ HELLO_sender ‖ u32(len) ‖ HELLO_recipient), frames exactly as on the wire. */
export const confirmTranscriptHash = (helloSender: Uint8Array, helloRecipient: Uint8Array) =>
  sha256(Buffer.concat([u32(helloSender.length), helloSender, u32(helloRecipient.length), helloRecipient]));

export type ConfirmFields = {
  /** Author of the CONFIRM. */
  role: 'sender' | 'recipient';
  fpSender: Uint8Array;
  fpRecipient: Uint8Array;
  /** 32 lowercase hex chars. */
  transferId: string;
  version: number;
  transcriptHash: Uint8Array;
};

export function confirmInput(f: ConfirmFields): Buffer {
  if (!/^[0-9a-f]{32}$/.test(f.transferId)) throw new ShareFormatError('state', 'transferId must be 32 lowercase hex');
  const sized = (b: Uint8Array, n: number) => {
    if (b.length !== n) throw new ShareFormatError('state', `expected ${n} bytes`);
    return b;
  };
  const input = Buffer.concat([
    utf8('OSP1-confirm'),
    Buffer.from([0x00, f.role === 'sender' ? 0x01 : 0x02]),
    sized(f.fpSender, 32),
    sized(f.fpRecipient, 32),
    Buffer.from(f.transferId, 'hex'),
    Buffer.from([f.version]),
    sized(f.transcriptHash, 32),
  ]);
  if (input.length !== CONFIRM_INPUT_BYTES) throw new ShareFormatError('state', 'bad confirm input');
  return input;
}

export const confirmKey = ({ k1, k2, shareId }: Keys) => hkdf(k1, k2, utf8(shareId), utf8('share-v2-confirm'));

export const confirmMac = (keys: Keys, f: ConfirmFields) =>
  createHmac('sha256', confirmKey(keys)).update(confirmInput(f)).digest();

export function verifyConfirmMac(keys: Keys, f: ConfirmFields, mac: Uint8Array): boolean {
  const expected = confirmMac(keys, f);
  return mac.length === expected.length && timingSafeEqual(mac, expected);
}

// --- Read acknowledgement (§2.9) -----------------------------------------------------------

export const deriveAckToken = ({ k1, k2, shareId }: Keys) => hkdf(k1, k2, utf8(shareId), utf8('share-v2-ack'));
export const ackCommitment = (keys: Keys) => sha256(deriveAckToken(keys));
