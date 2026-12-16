import crypto from 'node:crypto';
import { config } from './config.js';

export const randomHex = (bytes: number) => crypto.randomBytes(bytes).toString('hex');
export const randomB64Url = (bytes: number) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (data: string | Buffer) => crypto.createHash('sha256').update(data).digest();

/** Envelope-encrypt K2 with the KEK. Layout: iv(12) | tag(16) | ciphertext. AAD binds it to the share. */
export function wrapK2(k2: Buffer, shareId: string): Buffer {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', config.kek, iv);
  cipher.setAAD(Buffer.from(`k2:${shareId}`));
  const ct = Buffer.concat([cipher.update(k2), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]);
}

export function unwrapK2(wrapped: Buffer, shareId: string): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-gcm', config.kek, wrapped.subarray(0, 12));
  decipher.setAAD(Buffer.from(`k2:${shareId}`));
  decipher.setAuthTag(wrapped.subarray(12, 28));
  return Buffer.concat([decipher.update(wrapped.subarray(28)), decipher.final()]);
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'hex');
  const bb = Buffer.from(b, 'hex');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/** Constant-time comparison; a missing value (e.g. a NULL hash column) never matches. */
export function timingSafeEqualBuf(a: Uint8Array | null | undefined, b: Uint8Array | null | undefined): boolean {
  return !!a && !!b && a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** Decodes a 32-byte value sent as base64url without padding (sender secret, cancel token, ack token). */
export function decodeB64Url32(value: unknown): Buffer | null {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) ? Buffer.from(value, 'base64url') : null;
}

/** Decodes a 32-byte value sent as standard base64 (K2, ack commitment). */
export function decodeB64_32(value: unknown): Buffer | null {
  if (typeof value !== 'string') return null;
  const buf = Buffer.from(value, 'base64');
  return buf.length === 32 ? buf : null;
}

// --- share-v2 stored blob (oneSafe6_common/share-protocol/SPEC.md §2.2, §2.6) -----------------------
// header (24 B) = 'O' 'S' | version 0x02 | flags 0x00 | reserved 00 00 00 00 | salt (16 B),
// then records of 65 472 plaintext bytes, each sealed with a 16 B GCM tag.
const V2_HEADER_BYTES = 24;
const V2_TAG_BYTES = 16;
const V2_RECORD_CT_BYTES = 65_472 + V2_TAG_BYTES;

/**
 * Structural check of a stored blob, without any key: header fields and a record
 * layout that can end with a valid final record. Returns an error code or null.
 */
export function validateStoredBlob(buf: Buffer): 'bad_ciphertext' | null {
  if (buf.length < V2_HEADER_BYTES + V2_TAG_BYTES) return 'bad_ciphertext';
  if (buf[0] !== 0x4f || buf[1] !== 0x53 || buf[2] !== 0x02 || buf[3] !== 0x00 || buf.readUInt32BE(4) !== 0) {
    return 'bad_ciphertext';
  }
  // A lone empty final record (16 B), full records only, or a final record holding ≥ 1 byte.
  const c = buf.length - V2_HEADER_BYTES;
  const r = c % V2_RECORD_CT_BYTES;
  return c === V2_TAG_BYTES || r === 0 || r > V2_TAG_BYTES ? null : 'bad_ciphertext';
}
