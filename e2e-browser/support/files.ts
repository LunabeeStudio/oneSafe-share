// Test payloads: a deterministic AES-128-CTR keystream (SPEC §12.4), so a run needs no fixture in the repo and a
// corrupted or reordered record changes the SHA-256. Files are written once per (seed, size, name) under the OS temp
// dir and passed to `setInputFiles` by path (Playwright refuses in-memory buffers of 50 MB or more).
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';

export type TestFile = { path: string; name: string; size: number; sha256: string };

const ROOT = path.join(os.tmpdir(), 'onesafe-e2e-files');
const CHUNK = 1024 * 1024;

function cipherFor(seed: string) {
  const key = crypto.createHash('sha256').update(`onesafe-e2e:${seed}`).digest().subarray(0, 16);
  return crypto.createCipheriv('aes-128-ctr', key, Buffer.alloc(16));
}

/** `size` bytes of keystream for `seed`, in memory (small payloads only). */
export function keystreamBuffer(size: number, seed: string): Buffer {
  const cipher = cipherFor(seed);
  return Buffer.concat([cipher.update(Buffer.alloc(size)), cipher.final()]);
}

export function sha256Hex(data: Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/** SHA-256 and size of a file on disk, streamed. */
export async function hashFile(file: string): Promise<{ size: number; sha256: string }> {
  const hash = crypto.createHash('sha256');
  let size = 0;
  await pipeline(fs.createReadStream(file, { highWaterMark: CHUNK }), async function* (source) {
    for await (const chunk of source as AsyncIterable<Buffer>) {
      size += chunk.length;
      hash.update(chunk);
    }
  });
  return { size, sha256: hash.digest('hex') };
}

/** A keystream file named `name` (the name the sender's file input shows), generated once and reused. */
export async function keystreamFile({ name, size, seed }: { name: string; size: number; seed: string }): Promise<TestFile> {
  const dir = path.join(ROOT, `${seed}-${size}`);
  const file = path.join(dir, name);
  const shaFile = path.join(dir, `.${name}.sha256`);
  try {
    if (fs.statSync(file).size === size) {
      const sha256 = fs.readFileSync(shaFile, 'utf8').trim();
      if (/^[0-9a-f]{64}$/.test(sha256)) return { path: file, name, size, sha256 };
    }
  } catch {
    // not generated yet
  }
  fs.mkdirSync(dir, { recursive: true });
  const cipher = cipherFor(seed);
  const hash = crypto.createHash('sha256');
  const zeros = Buffer.alloc(CHUNK);
  const tmp = `${file}.${process.pid}.part`;
  const fd = fs.openSync(tmp, 'w');
  try {
    for (let done = 0; done < size; ) {
      const n = Math.min(CHUNK, size - done);
      const chunk = cipher.update(n === CHUNK ? zeros : zeros.subarray(0, n));
      hash.update(chunk);
      let off = 0;
      while (off < chunk.length) off += fs.writeSync(fd, chunk, off, chunk.length - off);
      done += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  const sha256 = hash.digest('hex');
  fs.writeFileSync(shaFile, `${sha256}\n`);
  return { path: file, name, size, sha256 };
}
