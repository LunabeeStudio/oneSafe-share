// REST calls of both modes (oneSafe6_common/share-protocol/SPEC.md §5). Every failure is an EngineError carrying the server `code`, its
// text in the page language (by code when known, else the server's `error`, AMENDMENT-native §8) and the HTTP
// `status` (0 = network error). No DOM access at module level.

import { unb64 } from '../crypto.js';
import { apiErrorText } from '../i18n.js';
import { EngineError } from './errors.js';

const enc = new TextEncoder();

/** b64url(UTF8(JSON)) for the X-Share-Meta header. */
function metaHeader(obj) {
  let s = '';
  for (const b of enc.encode(JSON.stringify(obj))) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function request(path, opts = {}) {
  try {
    return await fetch(path, { credentials: 'same-origin', ...opts });
  } catch {
    throw new EngineError('network', { status: 0, fatal: false });
  }
}

async function failure(res) {
  const body = await res.json().catch(() => ({}));
  const code = typeof body.code === 'string' ? body.code : null;
  return new EngineError(code ?? `http_${res.status}`, {
    message: apiErrorText(code, typeof body.error === 'string' ? body.error : '', res.status),
    status: res.status,
  });
}

async function jsonOf(res) {
  if (!res.ok) throw await failure(res);
  return res.json().catch(() => ({}));
}

export async function getConfig() {
  return jsonOf(await request('/api/config'));
}

export async function getMeta(shareId) {
  return jsonOf(await request(`/api/shares/${encodeURIComponent(shareId)}/meta`));
}

export async function verificationStatus(nonce) {
  return jsonOf(await request(`/api/verifications/${encodeURIComponent(nonce)}/status`));
}

/** P2P create: metadata only, no body (SPEC §5.3). Returns the 201 body incl. senderSecret and cancelToken. */
export async function createP2PShare(meta) {
  return jsonOf(await request('/api/shares', { method: 'POST', headers: { 'X-Share-Meta': metaHeader(meta) } }));
}

/** Server-mode create: `blob` is the stored blob (header ‖ records), `meta` as SPEC §5.3. */
export async function createServerShare(meta, blob) {
  return jsonOf(
    await request('/api/shares', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'X-Share-Meta': metaHeader(meta) },
      body: blob,
    }),
  );
}

/**
 * Releases K2 (SPEC §5.7). Returns `{ mode, shareId, k2, recipient, blob? }`: `recipient` is the stored, normalized
 * address (input `E` of the run key), `blob` the stored blob in server mode. The read is not consumed here.
 */
export async function claim(nonce) {
  const res = await request(`/api/verifications/${encodeURIComponent(nonce)}/claim`, {
    method: 'POST',
    headers: { 'X-Share-Client': '2' },
  });
  if (!res.ok) throw await failure(res);
  const mode = res.headers.get('X-Share-Mode');
  let k2;
  let recipient;
  try {
    k2 = unb64(res.headers.get('X-Share-K2') || '');
    recipient = decodeURIComponent(res.headers.get('X-Share-Recipient') || '');
  } catch {
    k2 = null;
  }
  if (!k2 || k2.length !== 32 || !recipient || (mode !== 'p2p' && mode !== 'server')) {
    throw new EngineError('claim_failed', { status: res.status });
  }
  const out = { mode, shareId: res.headers.get('X-Share-Id') || '', k2, recipient };
  if (mode === 'server') out.blob = new Uint8Array(await res.arrayBuffer());
  return out;
}

/** Read acknowledgement (SPEC §5.8): `ackToken` as b64url. */
export async function postAck(nonce, ackToken) {
  return jsonOf(
    await request(`/api/verifications/${encodeURIComponent(nonce)}/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Share-Client': '2' },
      body: JSON.stringify({ ackToken }),
    }),
  );
}

/** Sender close (SPEC §5.10). `body` = {senderSecret | cancelToken, reason}. Returns `{status, changed}`. */
export async function closeShare(shareId, body) {
  const out = await jsonOf(
    await request(`/api/shares/${encodeURIComponent(shareId)}/close`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  );
  return { status: out.status, changed: out.changed === true };
}

/** Same as closeShare from `pagehide`: sendBeacon sends the JSON as text/plain, which the server accepts. */
export function beaconClose(shareId, body) {
  try {
    return navigator.sendBeacon(`/api/shares/${encodeURIComponent(shareId)}/close`, JSON.stringify(body));
  } catch {
    return false;
  }
}

/** In-place fallback (SPEC §5.9): uploads a mode-0 stored blob; the share switches to server mode. */
export async function putCiphertext(shareId, senderSecret, blob) {
  return jsonOf(
    await request(`/api/shares/${encodeURIComponent(shareId)}/ciphertext`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', 'X-Sender-Secret': senderSecret },
      body: blob,
    }),
  );
}
