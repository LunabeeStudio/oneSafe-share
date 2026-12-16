// Download service worker of Direct mode (oneSafe6_common/share-protocol/SPEC.md §9.5). Registered by p2p/sinks.js with scope /dl/ only:
// it streams a received file to the browser's download manager as /dl/<random id>, nothing else. Classic script, no
// imports, no caching, no other fetch interception.
//
// page → worker  registration.active.postMessage({type:'register', id, name, size, version}, [port])
//                (an ExtendableMessageEvent: the only message kind that keeps the worker alive; the page also pings
//                every 10 s, since Firefox stops an idle worker ~30 s after its last functional event)
// worker → page  port: registered | killed, started (the /dl/<id> navigation arrived), ack (a chunk was consumed),
//                pong, cancelled (the user cancelled the download)
// page → worker  port: chunk {data: ArrayBuffer} | end | abort (→ controller.error(): the download is marked failed)
'use strict';

const SW_VERSION = 1; // bump to replace this worker (pages call registration.update() before each download)
const KILL = false; // kill switch: true → unregister on activate and refuse every download (pages fall back to memory)
const PROTOCOL = 1;
const REGISTRATION_TTL_MS = 60000; // a registered id whose navigation never came is forgotten
const ID_RE = /^[0-9a-f]{32}$/;

const downloads = new Map();

self.addEventListener('install', () => {
  // No skipWaiting(): a new version takes over once no download of the current one is running.
});

self.addEventListener('activate', (event) => {
  if (KILL) event.waitUntil(self.registration.unregister());
});

self.addEventListener('message', (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') return;
  const port = event.ports && event.ports[0];
  if (msg.type === 'register') register(msg, port);
  else if (msg.type === 'ping') ping(msg, port);
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/dl/')) return;
  event.respondWith(respond(url.pathname.slice('/dl/'.length)));
});

function register(msg, port) {
  if (!port) return;
  if (KILL) {
    port.postMessage({ type: 'killed', version: SW_VERSION });
    return;
  }
  const valid =
    typeof msg.id === 'string' && ID_RE.test(msg.id) && !downloads.has(msg.id) &&
    typeof msg.name === 'string' && msg.name.length > 0 && msg.name.length <= 255 &&
    Number.isSafeInteger(msg.size) && msg.size >= 0 && msg.version === PROTOCOL;
  if (!valid) {
    port.postMessage({ type: 'error' });
    return;
  }
  const d = { id: msg.id, name: msg.name, size: msg.size, port, controller: null, started: false, done: false, pending: 0 };
  d.expiry = setTimeout(() => {
    if (!d.started) forget(d);
  }, REGISTRATION_TTL_MS);
  downloads.set(d.id, d);
  port.onmessage = (e) => onPortMessage(d, e.data);
  port.postMessage({ type: 'registered', id: d.id });
}

function ping(msg, port) {
  if (msg.id === 'probe') {
    if (port) port.postMessage({ type: KILL ? 'killed' : 'pong', version: SW_VERSION });
    return;
  }
  const d = downloads.get(msg.id);
  if (d) d.port.postMessage({ type: 'pong' });
}

function respond(id) {
  const d = downloads.get(id);
  // Unknown id (worker restarted, registration expired, second navigation): 204 aborts the navigation and keeps the
  // recipient page alive. Never fetch(event.request).
  if (KILL || !d || d.started || d.done) return new Response(null, { status: 204 });
  d.started = true;
  clearTimeout(d.expiry);
  const stream = new ReadableStream(
    {
      start(controller) {
        d.controller = controller;
      },
      // Called when the queue has room after an enqueue: the chunks enqueued so far were taken by the download.
      pull() {
        while (d.pending > 0) {
          d.pending--;
          d.port.postMessage({ type: 'ack' });
        }
      },
      cancel() {
        if (d.done) return;
        d.done = true;
        d.port.postMessage({ type: 'cancelled' });
        forget(d);
      },
    },
    new CountQueuingStrategy({ highWaterMark: 4 }),
  );
  d.port.postMessage({ type: 'started' });
  return new Response(stream, { status: 200, headers: downloadHeaders(d) });
}

function onPortMessage(d, m) {
  if (!m || typeof m !== 'object' || d.done) return;
  if (m.type === 'chunk') {
    if (!d.controller || !(m.data instanceof ArrayBuffer)) return;
    try {
      // Counted first: enqueue() calls pull() synchronously when the queue still has room, which acks this chunk.
      d.pending++;
      d.controller.enqueue(new Uint8Array(m.data));
    } catch {
      d.done = true;
      d.port.postMessage({ type: 'cancelled' });
      forget(d);
    }
  } else if (m.type === 'end') {
    d.done = true;
    try {
      if (d.controller) d.controller.close();
    } catch {
      // stream already cancelled
    }
    forget(d);
  } else if (m.type === 'abort') {
    d.done = true;
    try {
      // Content-Length is not enough (some engines ignore it): an errored stream marks the download as failed.
      if (d.controller) d.controller.error(new Error('incomplete'));
    } catch {
      // stream already cancelled
    }
    forget(d);
  }
}

function forget(d) {
  clearTimeout(d.expiry);
  downloads.delete(d.id);
}

function downloadHeaders(d) {
  // RFC 6266 / 8187: an ASCII fallback, then the exact UTF-8 name. Never the sender-declared type.
  const ascii = d.name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const exact = encodeURIComponent(d.name).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${exact}`,
    'Content-Length': String(d.size),
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': 'sandbox',
    'Cache-Control': 'no-store',
  };
}
