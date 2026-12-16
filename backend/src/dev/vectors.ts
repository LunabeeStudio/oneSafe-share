// Dev only: checks the TypeScript share-v2 mirror (sharev2.ts) and the server's structural
// blob check against web/test/vectors/share-v2.json, the vectors crypto.js is tested
// against too (oneSafe6_common/share-protocol/SPEC.md §2.10, §12.3). Each check throws on the first mismatch,
// naming the vector.
import { readFileSync } from 'node:fs';
import {
  ackCommitment,
  confirmInput,
  type ConfirmFields,
  confirmKey,
  confirmMac,
  confirmTranscriptHash,
  createDecoder,
  createEncoder,
  decryptStored,
  deriveAckToken,
  encryptStored,
  HEADER_BYTES,
  normalizeRecipient,
  packContainerHead,
  parseSdpFingerprint,
  RECORD_BYTES,
  RECORD_CT_BYTES,
  recordCount,
  recordNonce,
  runInfo,
  ShareFormatError,
  sha256,
  unpackPayload,
  verifyConfirmMac,
} from './sharev2.js';

// The JSON is loosely typed on purpose: every field read is compared to a recomputation.
type J = any;

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Buffer.from(s, 'hex');

function check(cond: unknown, vector: string, what: string): asserts cond {
  if (!cond) throw new Error(`vector ${vector}: ${what}`);
}

/** byte[j] = j % 251 for the payload slice [offset, offset + n). */
export function pattern(n: number, offset = 0): Buffer {
  const out = Buffer.alloc(n);
  for (let j = 0; j < n; j++) out[j] = (offset + j) % 251;
  return out;
}

/** The error code a mirror call throws, or null when it succeeds. */
function errorOf(fn: () => unknown): string | null {
  try {
    fn();
    return null;
  } catch (err) {
    if (err instanceof ShareFormatError) return err.code;
    throw err;
  }
}

export class Vectors {
  readonly v: J;
  /** Blob of every positive vector (and the crafted n-empty-final), as the mirror produced it. */
  private readonly blobs = new Map<string, Buffer>();

  constructor(path: string) {
    this.v = JSON.parse(readFileSync(path, 'utf8'));
    check(this.v.format === 'share-v2' && this.v.vectorsVersion === 1, 'file', 'unexpected format/version');
  }

  private keys(over: J = {}) {
    const i = this.v.inputs;
    return { k1: unhex(over.k1 ?? i.k1), k2: unhex(over.k2 ?? i.k2), shareId: (over.shareId ?? i.shareId) as string };
  }

  /** Constants and the recipient normalization (trim + toLowerCase, UTF-8 byte length in `info`). */
  checkInputs(): void {
    const { constants: c, inputs: i } = this.v;
    check(c.headerBytes === HEADER_BYTES && c.recordBytes === RECORD_BYTES && c.tagBytes === 16, 'constants', 'sizes');
    check(c.magic === '4f53' && c.formatVersion === 2, 'constants', 'magic/version');
    check(normalizeRecipient(i.recipient) === i.recipientNormalized, 'inputs', 'recipient normalization');
    check(normalizeRecipient(i.recipientUtf8) === i.recipientUtf8Normalized, 'inputs', 'non-ASCII recipient normalization');
    check(
      i.recipientUtf8Normalized.length === 20 && Buffer.byteLength(i.recipientUtf8Normalized, 'utf8') === 22,
      'inputs',
      'UTF-16 vs UTF-8 length of the non-ASCII recipient',
    );
  }

  /** Header, HKDF info, run key, nonces, blob bytes; the blob decrypts back to the payload. */
  checkPositive(): number {
    for (const p of this.v.positive as J[]) {
      const params = { ...this.keys(), recipient: p.recipient as string, mode: p.mode as number };
      const payload = pattern(p.payloadLength);
      const enc = createEncoder({ ...params, salt: unhex(p.salt) });
      check(hex(enc.header) === p.header, p.name, 'header');
      check(hex(runInfo(params, enc.header)) === p.info, p.name, 'HKDF info');
      check(hex(enc.key) === p.runKey, p.name, 'run key');
      const n = recordCount(p.payloadLength);
      check(n === p.records, p.name, 'record count');
      check(hex(recordNonce(0, n === 1)) === p.nonceFirst && hex(recordNonce(n - 1, true)) === p.nonceLast, p.name, 'nonces');
      const parts = [enc.header];
      for (let i = 0; i < n; i++) {
        parts.push(enc.seal(i, payload.subarray(i * RECORD_BYTES, Math.min(payload.length, (i + 1) * RECORD_BYTES)), i === n - 1));
      }
      const blob = Buffer.concat(parts);
      check(blob.length === p.blobLength && hex(sha256(blob)) === p.blobSha256, p.name, 'blob length / sha256');
      if (p.blobHex !== undefined) check(hex(blob) === p.blobHex, p.name, 'blob bytes');
      const back = decryptStored({ ...params }, blob);
      check(back.equals(payload), p.name, 'decryption round trip');
      if (p.mode === 0) {
        check(encryptStored(params, payload, unhex(p.salt)).equals(blob), p.name, 'encryptStored');
      }
      this.blobs.set(p.name, blob);
    }
    check(this.v.positive.find((p: J) => p.name === 'p-1-utf8-recipient')?.info.length === 2 * 82, 'p-1-utf8-recipient', 'info is 82 B');
    return this.v.positive.length;
  }

  /** Container heads (byte-exact JSON) and a resumed P2P run that starts at record 2. */
  checkContainersAndResume(): number {
    for (const c of this.v.containers as J[]) {
      const params = { ...this.keys(), recipient: c.recipient as string };
      const content = c.head.type === 'text' ? Buffer.from(c.text, 'utf8') : pattern(c.contentLength);
      const head = packContainerHead({ ...c.head, size: content.length });
      check(head.subarray(4).toString('utf8') === c.headJson, c.name, 'head JSON');
      const payload = Buffer.concat([head, content]);
      check(hex(payload) === c.payloadHex, c.name, 'payload');
      const blob = encryptStored(params, payload, unhex(c.salt));
      check(hex(blob) === c.blobHex && hex(sha256(blob)) === c.blobSha256, c.name, 'blob');
      const { meta, content: back } = unpackPayload(decryptStored(params, blob));
      check(back.equals(content) && meta.type === c.head.type, c.name, 'unpacked content');
      if (meta.type === 'file') check(meta.name === c.head.name && meta.mime === c.head.mime, c.name, 'file name/type');
    }
    for (const r of this.v.resume as J[]) {
      const params = { ...this.keys(), recipient: r.recipient as string, mode: r.mode as number };
      const enc = createEncoder({ ...params, salt: unhex(r.salt) });
      check(hex(enc.header) === r.header && hex(enc.key) === r.runKey, r.name, 'header / run key');
      const payload = pattern(r.payloadLength);
      const n = recordCount(r.payloadLength);
      const dec = createDecoder({ ...params, header: enc.header, startIndex: r.startIndex });
      for (const rec of r.records as J[]) {
        const pt = payload.subarray(rec.index * RECORD_BYTES, Math.min(payload.length, (rec.index + 1) * RECORD_BYTES));
        const ct = enc.seal(rec.index, pt, rec.index === n - 1);
        check(rec.final === (rec.index === n - 1), r.name, `final flag of record ${rec.index}`);
        check(ct.length === rec.ctLength && hex(sha256(ct)) === rec.ctSha256, r.name, `record ${rec.index}`);
        check(dec.open(rec.index, ct, rec.final).equals(pt), r.name, `decrypt record ${rec.index}`);
      }
      dec.finish();
    }
    return this.v.containers.length + this.v.resume.length;
  }

  /** Mutated / wrongly keyed blobs fail with the expected code; the record-level API rules. */
  checkNegativesAndRecordApi(): number {
    for (const n of this.v.negative as J[]) {
      let blob: Buffer;
      if (n.blobHex !== undefined) {
        blob = unhex(n.blobHex);
        check(blob.length === n.blobLength && hex(sha256(blob)) === n.blobSha256, n.name, 'crafted blob');
        this.blobs.set(n.name, blob);
      } else {
        const base = this.blobs.get(n.base);
        check(base, n.name, `unknown base ${n.base}`);
        blob = n.mutation ? applyMutation(base, n.mutation) : base;
      }
      const over = n.decryptWith ?? {};
      const params = {
        ...this.keys(over),
        recipient: (over.recipient ?? this.v.inputs.recipient) as string,
        mode: (over.mode ?? 0) as number,
      };
      const got = errorOf(() => decryptStored(params, blob));
      check(got === n.error, n.name, `expected ${n.error}, got ${got ?? 'success'}`);
    }
    for (const ra of this.v.recordApi as J[]) {
      const blob = this.blobs.get(ra.base);
      check(blob, ra.name, `unknown base ${ra.base}`);
      const records: Buffer[] = [];
      for (let at = HEADER_BYTES; at < blob.length; at += RECORD_CT_BYTES) {
        records.push(blob.subarray(at, Math.min(blob.length, at + RECORD_CT_BYTES)));
      }
      const dec = createDecoder({
        ...this.keys(),
        recipient: this.v.inputs.recipient,
        mode: 0,
        header: blob.subarray(0, HEADER_BYTES),
      });
      const ops = ra.ops as J[];
      ops.forEach((op, i) => {
        const run = () => (op.finish ? dec.finish() : dec.open(op.open, records[op.record], op.final));
        const got = errorOf(run);
        const want = i === ops.length - 1 ? ra.error : null;
        check(got === want, ra.name, `op ${i}: expected ${want ?? 'success'}, got ${got ?? 'success'}`);
      });
    }
    return this.v.negative.length + this.v.recordApi.length;
  }

  /** Confirm key, transcript hash, 127-B MAC input and MAC; negatives; SDP fingerprints; ack token. */
  checkConfirmFingerprintsAck(): number {
    const keys = this.keys();
    const base = new Map<string, ConfirmFields & { mac: Buffer; helloS: Buffer; helloR: Buffer }>();
    for (const c of this.v.confirm as J[]) {
      if (c.base === undefined) {
        const f: ConfirmFields = {
          role: c.role === 1 ? 'sender' : 'recipient',
          fpSender: unhex(c.fpSender),
          fpRecipient: unhex(c.fpRecipient),
          transferId: c.transferId,
          version: c.version,
          transcriptHash: confirmTranscriptHash(unhex(c.helloSender), unhex(c.helloRecipient)),
        };
        check(hex(confirmKey(keys)) === c.confirmKey, c.name, 'confirm key');
        check(hex(f.transcriptHash) === c.transcriptHash, c.name, 'transcript hash');
        check(hex(confirmInput(f)) === c.input, c.name, 'MAC input');
        const mac = confirmMac(keys, f);
        check(hex(mac) === c.mac && mac.toString('base64url') === c.macB64url, c.name, 'MAC');
        check(verifyConfirmMac(keys, f, mac) === c.verify, c.name, 'verify');
        base.set(c.name, { ...f, mac, helloS: unhex(c.helloSender), helloR: unhex(c.helloRecipient) });
        continue;
      }
      const b = base.get(c.base);
      check(b, c.name, `unknown base ${c.base}`);
      const w = c.verifyWith;
      const f: ConfirmFields = { ...b };
      if (w.role !== undefined) f.role = w.role === 1 ? 'sender' : 'recipient';
      if (w.swapFingerprints) [f.fpSender, f.fpRecipient] = [b.fpRecipient, b.fpSender];
      if (w.transferIdXor) {
        const t = unhex(b.transferId);
        t[w.transferIdXor.offset] ^= parseInt(w.transferIdXor.mask, 16);
        f.transferId = hex(t);
      }
      if (w.swapHellos) f.transcriptHash = confirmTranscriptHash(b.helloR, b.helloS);
      check(verifyConfirmMac(keys, f, b.mac) === c.verify, c.name, `verify should be ${c.verify}`);
    }
    for (const fp of this.v.fingerprints as J[]) {
      let got: string;
      try {
        got = hex(parseSdpFingerprint(fp.sdp));
      } catch (err) {
        got = (err as ShareFormatError).code;
      }
      check(got === (fp.fp ?? fp.error), fp.name, `expected ${fp.fp ?? fp.error}, got ${got}`);
    }
    const ack = this.v.ack;
    const token = deriveAckToken(keys);
    check(hex(token) === ack.ackToken && token.toString('base64url') === ack.ackTokenB64url, 'ack', 'ack token');
    const commit = ackCommitment(keys);
    check(hex(commit) === ack.ackCommit && commit.toString('base64') === ack.ackCommitB64, 'ack', 'ack commitment');
    return this.v.confirm.length + this.v.fingerprints.length + 1;
  }

  /**
   * The server's key-less structural check (§2.6) accepts every positive blob, refuses
   * every blob a decoder rejects before any decryption, and lets authentication failures
   * through (only K1 ‖ K2 can detect those).
   */
  checkServerStructure(validate: (buf: Buffer) => string | null): number {
    const structural = new Set(['truncated', 'empty_final', 'bad_header', 'unsupported_version']);
    for (const p of this.v.positive as J[]) {
      check(validate(this.blobs.get(p.name)!) === null, p.name, 'refused by validateStoredBlob');
    }
    let n = this.v.positive.length;
    for (const v of this.v.negative as J[]) {
      if (v.decryptWith) continue;
      const blob = v.blobHex !== undefined ? unhex(v.blobHex) : applyMutation(this.blobs.get(v.base)!, v.mutation);
      const want = structural.has(v.error) ? 'bad_ciphertext' : null;
      check(validate(blob) === want, v.name, `validateStoredBlob should return ${want}`);
      n++;
    }
    return n;
  }

  /** Fingerprint vectors as SDPs, for the server's signaling sanitizer. */
  fingerprintSdps(): { name: string; sdp: string; ok: boolean }[] {
    return (this.v.fingerprints as J[]).map((f) => ({ name: f.name, sdp: f.sdp, ok: f.fp !== undefined }));
  }
}

/** Mirror of applyMutation in web/test/gen-vectors.mjs. */
function applyMutation(blob: Buffer, m: J): Buffer {
  const recordsOf = (b: Buffer) => {
    const out: Buffer[] = [];
    for (let at = HEADER_BYTES; at < b.length; at += RECORD_CT_BYTES) out.push(b.subarray(at, Math.min(b.length, at + RECORD_CT_BYTES)));
    return out;
  };
  const recordStart = (i: number) => HEADER_BYTES + i * RECORD_CT_BYTES;
  switch (m.op) {
    case 'append':
      return Buffer.concat([blob, unhex(m.hex)]);
    case 'duplicateLastRecord':
      return Buffer.concat([blob, recordsOf(blob).at(-1)!]);
    case 'dropLastRecord':
      return Buffer.from(blob.subarray(0, blob.length - recordsOf(blob).at(-1)!.length));
    case 'truncate':
      return Buffer.from(blob.subarray(0, m.length));
    case 'swapRecords': {
      const records = recordsOf(blob).map((r) => Buffer.from(r));
      [records[m.i], records[m.j]] = [records[m.j], records[m.i]];
      return Buffer.concat([blob.subarray(0, HEADER_BYTES), ...records]);
    }
    case 'dropRecord':
      return Buffer.concat([blob.subarray(0, recordStart(m.i)), blob.subarray(Math.min(blob.length, recordStart(m.i) + RECORD_CT_BYTES))]);
    case 'xor': {
      const out = Buffer.from(blob);
      out[m.offset] ^= parseInt(m.mask, 16);
      return out;
    }
    case 'set': {
      const out = Buffer.from(blob);
      unhex(m.hex).copy(out, m.offset);
      return out;
    }
    default:
      throw new Error(`unknown mutation ${m.op}`);
  }
}
