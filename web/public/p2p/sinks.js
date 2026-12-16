// Where the recipient writes the file (oneSafe6_common/share-protocol/SPEC.md §9.4, §9.5), first match:
//   picker  desktop Chromium: showSaveFilePicker, written in place on disk;
//   sw      Firefox, Android Chrome, Brave: a download streamed by the /dl/ service worker (web/public/sw.js);
//   memory  everything else (Safari and every iOS browser in 1a): a Blob, capped at 1 GiB desktop / 256 MiB mobile.
// r5: `text` and `item` containers never touch the disk: openContentSink() keeps them in memory, bounded by the
// server-mode limit, and hands the bytes back to the page, which shows them like a server-mode share.
// A sink never presents an incomplete file as complete: abort() removes the picker file, errors the download, or drops
// the memory parts. No window/document/navigator access at module level (`node --test` imports this file).

import { hex, randomBytes } from '../crypto.js';
import * as C from './constants.js';
import { EngineError } from './errors.js';

export const MEMORY_CAP_DESKTOP = 1024 ** 3;
export const MEMORY_CAP_MOBILE = 256 * 1024 ** 2;

const OCTET_STREAM = 'application/octet-stream';

/** Platform traits used by sink selection and telemetry. `env` defaults to the page globals. */
export function platform(env = globalThis) {
  const nav = env.navigator ?? {};
  const ua = String(nav.userAgent ?? '');
  const iPadOS = /Macintosh/.test(ua) && (nav.maxTouchPoints ?? 0) > 1;
  const uaMobile = typeof nav.userAgentData?.mobile === 'boolean' ? nav.userAgentData.mobile : /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  const mobile = uaMobile || iPadOS;
  const appleWebKit = nav.vendor === 'Apple Computer, Inc.'; // Safari and every iOS browser
  const android = /Android/i.test(ua);
  const inAppBrowser =
    (appleWebKit && mobile && !/Safari\//.test(ua)) || /FBAN|FBAV|Instagram|Line\/|GSA\//.test(ua) || /; wv\)/.test(ua);
  return { mobile, android, appleWebKit, inAppBrowser };
}

/** Telemetry client class (§11.1): `<chromium|firefox|webkit|other>/<desktop|mobile>`. */
export function clientClass(env = globalThis) {
  const p = platform(env);
  const nav = env.navigator ?? {};
  const ua = String(nav.userAgent ?? '');
  const brands = Array.isArray(nav.userAgentData?.brands) ? nav.userAgentData.brands.map((b) => b.brand) : [];
  let engine = 'other';
  if (p.appleWebKit) engine = 'webkit';
  else if (/Firefox\//.test(ua)) engine = 'firefox';
  else if (brands.includes('Chromium') || /Chrome\/|Chromium\//.test(ua)) engine = 'chromium';
  return `${engine}/${p.mobile ? 'mobile' : 'desktop'}`;
}

const memoryCap = (p) => (p.mobile ? MEMORY_CAP_MOBILE : MEMORY_CAP_DESKTOP);

/** Feature detection only (no service-worker round trip). */
export function chooseSink({ size, swEnabled }, env = globalThis) {
  const p = platform(env);
  let kind;
  let maxBytes;
  if ('showSaveFilePicker' in env && !p.android && !p.appleWebKit) {
    kind = 'picker';
    maxBytes = Infinity;
  } else if (
    swEnabled && 'serviceWorker' in (env.navigator ?? {}) && env.isSecureContext && !p.appleWebKit && !p.inAppBrowser
  ) {
    kind = 'sw';
    maxBytes = Infinity;
  } else {
    kind = 'memory';
    maxBytes = memoryCap(p);
  }
  return { kind, maxBytes, ok: Number(size) <= maxBytes };
}

/**
 * The pre-proof capability check the UI runs (§9.4): chooseSink, then for 'sw' a live round trip with the worker.
 * Any service-worker failure (refused registration in private browsing, kill switch, no answer) → memory.
 */
export async function probeSink({ size, swEnabled }) {
  if (!swEnabled) await unregisterDownloadWorkers();
  const choice = chooseSink({ size, swEnabled });
  if (choice.kind !== 'sw') return choice;
  try {
    await withTimeout(pingWorker(), C.SW_PROBE_TIMEOUT_MS);
    return choice;
  } catch {
    const maxBytes = memoryCap(platform());
    return { kind: 'memory', maxBytes, ok: Number(size) <= maxBytes };
  }
}

/**
 * Opens a sink. For 'picker', showSaveFilePicker is the first thing that runs (no await before it): call this
 * synchronously from the click handler.
 * Sink = { kind, write(u8) → Promise, close() → Promise<{url?}>, abort(reason) → Promise<{leftEmptyFile?}> }
 */
export function openSink(kind, { name, size }) {
  if (kind === 'picker') return openPickerSink(name);
  if (kind === 'sw') return openWorkerSink(name, size);
  return Promise.resolve(openMemorySink(name, size));
}

/**
 * The sink of a `text` or `item` container (SPEC §3.6, r5): no user gesture, no download, no disk write. Bounded by
 * `maxBytes` (the declared size, itself ≤ the server-mode limit): one byte more → `size_mismatch`. close() returns
 * `{content}`, the whole content as one Uint8Array.
 */
export function openContentSink(maxBytes) {
  let parts = [];
  let bytes = 0;
  return {
    kind: 'memory',
    async write(u8) {
      if (bytes + u8.length > maxBytes) throw new EngineError('size_mismatch');
      parts.push(u8.slice());
      bytes += u8.length;
    },
    async close() {
      const content = new Uint8Array(bytes);
      let at = 0;
      for (const p of parts) {
        content.set(p, at);
        at += p.length;
      }
      parts = [];
      return { content };
    },
    async abort() {
      parts = [];
      return { leftEmptyFile: false };
    },
  };
}

// ---------------------------------------------------------------- file names

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]/g;
const RESERVED_RE = /[/\\:*?"<>|]/g;
const MAX_NAME = 200;

/** Keeps at most `max` UTF-16 code units without splitting a surrogate pair. */
function cut(s, max) {
  if (s.length <= max) return s;
  const code = s.charCodeAt(max - 1);
  return s.slice(0, code >= 0xd800 && code <= 0xdbff ? max - 1 : max);
}

const trimEnds = (s) => s.replace(/^[\s.]+|[\s.]+$/g, '');

/** The sender-declared name made safe for a download or a save dialog (§9.4). */
export function sanitizeFileName(name) {
  let s = String(name ?? '').normalize('NFC').replace(CONTROL_RE, '').replace(RESERVED_RE, '_');
  s = trimEnds(s);
  if (s.length > MAX_NAME) {
    const dot = s.lastIndexOf('.');
    const ext = dot > 0 && s.length - dot <= 16 ? s.slice(dot) : '';
    s = trimEnds(cut(s, MAX_NAME - ext.length)) + ext;
  }
  return s || 'fichier';
}

// ---------------------------------------------------------------- shared helpers

function sinkError(err) {
  if (err instanceof EngineError) return err;
  return new EngineError(err?.name === 'QuotaExceededError' ? 'disk_full' : 'sink_error');
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const h = setTimeout(() => reject(new Error('timeout')), ms);
    promise.then(
      (v) => {
        clearTimeout(h);
        resolve(v);
      },
      (e) => {
        clearTimeout(h);
        reject(e);
      },
    );
  });
}

/** Collects small writes into ~1 MiB chunks. */
class Batcher {
  constructor(size) {
    this.size = size;
    this.buf = null;
    this.used = 0;
  }

  /** Adds bytes; returns the full chunks to flush (each an ArrayBuffer-backed Uint8Array). */
  push(u8) {
    const out = [];
    let at = 0;
    while (at < u8.length) {
      this.buf ??= new Uint8Array(this.size);
      const n = Math.min(this.size - this.used, u8.length - at);
      this.buf.set(u8.subarray(at, at + n), this.used);
      this.used += n;
      at += n;
      if (this.used === this.size) out.push(this.take());
    }
    return out;
  }

  take() {
    const chunk = this.used === this.size ? this.buf : this.buf.slice(0, this.used);
    this.buf = null;
    this.used = 0;
    return chunk;
  }

  get pending() {
    return this.used;
  }
}

/** Starts a download of `url` from a hidden anchor. */
function clickAnchor(href, download) {
  const a = document.createElement('a');
  a.href = href;
  if (download !== undefined) a.download = download;
  a.hidden = true;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
}

// ---------------------------------------------------------------- picker (desktop Chromium)

async function openPickerSink(name) {
  let handle;
  try {
    handle = await globalThis.showSaveFilePicker({ suggestedName: sanitizeFileName(name) });
  } catch (err) {
    if (err?.name === 'AbortError') throw new EngineError('picker_cancelled', { fatal: false });
    throw sinkError(err);
  }
  let writable;
  try {
    writable = await handle.createWritable(); // the target is created (or truncated) now
  } catch (err) {
    throw sinkError(err);
  }
  const batch = new Batcher(C.SW_BATCH_BYTES);
  let failed = false;
  const write = async (chunk) => {
    try {
      await writable.write(chunk);
    } catch (err) {
      failed = true;
      throw sinkError(err);
    }
  };
  return {
    kind: 'picker',
    async write(u8) {
      if (failed) throw new EngineError('sink_error');
      for (const chunk of batch.push(u8)) await write(chunk);
    },
    async close() {
      if (batch.pending) await write(batch.take());
      try {
        await writable.close(); // commits the swap file onto the chosen name
      } catch (err) {
        throw sinkError(err);
      }
      return {};
    },
    async abort() {
      failed = true;
      try {
        await writable.abort();
      } catch {
        // already closed or errored
      }
      if (typeof handle.remove !== 'function') return { leftEmptyFile: true };
      try {
        await handle.remove();
        return { leftEmptyFile: false };
      } catch {
        return { leftEmptyFile: true };
      }
    },
  };
}

// ---------------------------------------------------------------- memory (Safari, iOS, fallback)

function openMemorySink(name, size) {
  const cap = memoryCap(platform());
  const fileName = sanitizeFileName(name);
  let parts = [];
  let bytes = 0;
  return {
    kind: 'memory',
    async write(u8) {
      if (bytes + u8.length > cap || bytes + u8.length > size) throw new EngineError('disk_full');
      parts.push(u8);
      bytes += u8.length;
    },
    async close() {
      const url = URL.createObjectURL(new Blob(parts, { type: OCTET_STREAM }));
      parts = [];
      // The only copy lives in this tab: start the download now rather than waiting for a click.
      try {
        clickAnchor(url, fileName);
      } catch {
        // the UI shows the link as well
      }
      return { url };
    },
    async abort() {
      parts = [];
      return { leftEmptyFile: false };
    },
  };
}

// ---------------------------------------------------------------- service worker (Firefox, Android Chrome, Brave)

const SW_URL = '/sw.js';
const SW_SCOPE = '/dl/';

async function workerRegistration() {
  const reg = await navigator.serviceWorker.register(SW_URL, { scope: SW_SCOPE });
  if (reg.active) return reg;
  const worker = reg.installing ?? reg.waiting;
  if (!worker) throw new Error('no worker');
  await new Promise((resolve, reject) => {
    const check = () => {
      if (worker.state === 'activated') resolve();
      else if (worker.state === 'redundant') reject(new Error('worker redundant'));
    };
    worker.addEventListener('statechange', check);
    check();
  });
  if (!reg.active) throw new Error('no active worker');
  return reg;
}

/** One ping/pong through `registration.active.postMessage` (the only message that keeps a worker alive). */
async function pingWorker() {
  const reg = await workerRegistration();
  const channel = new MessageChannel();
  const answer = new Promise((resolve, reject) => {
    channel.port1.onmessage = (e) => {
      if (e.data?.type === 'pong') resolve();
      else reject(new Error(e.data?.type ?? 'bad answer'));
    };
  });
  reg.active.postMessage({ type: 'ping', id: 'probe' }, [channel.port2]);
  try {
    await answer;
  } finally {
    channel.port1.close();
  }
}

/** Kill switch (`/api/config.swSink === false`): remove every download worker of this origin. */
async function unregisterDownloadWorkers() {
  try {
    const regs = (await navigator.serviceWorker?.getRegistrations?.()) ?? [];
    await Promise.all(regs.filter((r) => r.scope.endsWith(SW_SCOPE)).map((r) => r.unregister()));
  } catch {
    // no service worker support
  }
}

async function openWorkerSink(name, size) {
  let reg;
  try {
    reg = await workerRegistration();
  } catch {
    return fallbackToMemory(name, size);
  }
  try {
    await reg.update(); // sw.js is never cached: picks up a KILL or a new SW_VERSION
  } catch {
    // offline or update refused: the running version stays in charge
  }
  const active = reg.active;
  if (!active) return fallbackToMemory(name, size);
  const id = hex(randomBytes(16));
  const channel = new MessageChannel();
  const port = channel.port1;
  let started = false;
  let cancelled = false;
  let unacked = 0;
  const ackWaiters = [];
  let onStarted;
  const startedP = new Promise((resolve) => (onStarted = resolve));
  let onRegistered;
  const registeredP = new Promise((resolve, reject) => (onRegistered = { resolve, reject }));

  const wake = () => {
    while (ackWaiters.length) ackWaiters.shift()();
  };
  port.onmessage = (e) => {
    const m = e.data ?? {};
    if (m.type === 'registered' && m.id === id) onRegistered.resolve();
    else if (m.type === 'killed') onRegistered.reject(new Error('killed'));
    else if (m.type === 'started') {
      started = true;
      onStarted();
    } else if (m.type === 'ack') {
      unacked = Math.max(0, unacked - 1);
      wake();
    } else if (m.type === 'cancelled') {
      cancelled = true; // the user cancelled the download
      wake();
    }
  };

  const ping = setInterval(() => {
    try {
      reg.active?.postMessage({ type: 'ping', id });
    } catch {
      // worker gone: writes will stall and the transfer times out
    }
  }, C.SW_PING_MS);
  const stop = () => {
    clearInterval(ping);
    try {
      port.close();
    } catch {
      // closed
    }
  };

  try {
    active.postMessage({ type: 'register', id, name: sanitizeFileName(name), size, version: 1 }, [channel.port2]);
    await withTimeout(registeredP, C.SW_PROBE_TIMEOUT_MS);
  } catch {
    stop();
    return fallbackToMemory(name, size);
  }

  // No `download` attribute: the worker answers this navigation with an attachment; an unknown id gets a 204.
  clickAnchor(`/dl/${id}`);
  const startedInTime = await Promise.race([
    startedP.then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), C.SW_STARTED_TIMEOUT_MS)),
  ]);
  if (!startedInTime) {
    port.postMessage({ type: 'abort' });
    stop();
    return fallbackToMemory(name, size); // nothing written yet
  }

  const batch = new Batcher(C.SW_BATCH_BYTES);
  const post = async (chunk) => {
    while (unacked >= C.SW_MAX_UNACKED && !cancelled) await new Promise((resolve) => ackWaiters.push(resolve));
    if (cancelled) throw new EngineError('sink_error');
    const buf = chunk.buffer.byteLength === chunk.byteLength ? chunk.buffer : chunk.slice().buffer;
    port.postMessage({ type: 'chunk', data: buf }, [buf]);
    unacked++;
  };
  return {
    kind: 'sw',
    get started() {
      return started;
    },
    async write(u8) {
      if (cancelled) throw new EngineError('sink_error');
      for (const chunk of batch.push(u8)) await post(chunk);
    },
    async close() {
      if (batch.pending) await post(batch.take());
      while (unacked > 0 && !cancelled) await new Promise((resolve) => ackWaiters.push(resolve));
      if (cancelled) throw new EngineError('sink_error');
      port.postMessage({ type: 'end' });
      stop();
      return {};
    },
    async abort() {
      if (!cancelled) {
        try {
          port.postMessage({ type: 'abort' }); // controller.error(): the browser marks the download as failed
        } catch {
          // port closed
        }
      }
      cancelled = true;
      wake();
      stop();
      return { leftEmptyFile: false };
    },
  };
}

function fallbackToMemory(name, size) {
  if (Number(size) > memoryCap(platform())) throw new EngineError('sink_error');
  return openMemorySink(name, size);
}
