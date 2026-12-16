// Test hooks, injected with `context.addInitScript` only (SPEC §9.8): nothing here ships in web/public. Every
// function in this file that runs in a page is serialized with Function#toString, so it must be self-contained
// (no imports, no outer variables).

/** What a context's pages get, per peer. */
export type HookOptions = {
  /** `globalThis.__ONESAFE_TEST__`, the only hook read by shipped code (p2p/constants.js). */
  engine?: { connectTimeoutMs?: number; progressTimeoutMs?: number };
  /** Wraps RTCPeerConnection: `force` = iceTransportPolicy 'relay'; `unreachable` = relay only, through a dead TURN. */
  relay?: 'force' | 'unreachable';
  /** Records every RTCPeerConnection / RTCDataChannel the page creates (window.__e2e.pcs / .channels). */
  trackChannels?: boolean;
  /** Sender: flips one ciphertext byte of the DATA frame with this record index, once. */
  tamperDataIndex?: number;
  /** Recipient on Chromium: showSaveFilePicker returns an OPFS file (optionally slowed down per write). */
  picker?: { writeDelayMs?: number };
  /**
   * Sender: alters one character of the MAC in the first OSP CONFIRM frame it sends (still valid b64url, another
   * MAC), so the recipient's CONFIRM check fails with `auth_failed` (SPEC §2.8, §18.13).
   */
  tamperConfirm?: boolean;
  /** `window.localStorage` throws on every access (blocked site data, some private modes): SPEC §18.10. */
  storageThrows?: boolean;
};

/** window.__e2e: what the hooks record for the test. */
export type E2EState = {
  csp: string[];
  states: string[];
  pcs: RTCPeerConnection[];
  channels: RTCDataChannel[];
  picker: { calls: number; files: string[] };
  tampered: number | null;
  /** The sender altered its CONFIRM frame (tamperConfirm). */
  confirmTampered: boolean;
  /**
   * Successive values of the r3 attributes (SPEC §18.3, §18.7), keyed `<id>@<attribute>`:
   * `proof-progress@data-stage` (s.html) and `transfer-anim@data-anim` (both pages).
   */
  attrs: Record<string, string[]>;
  /** Successive current steps (`li[aria-current="step"]` → data-step) of each stepper, keyed by the <ol> id (§18.8). */
  steps: Record<string, string[]>;
  /** Every moment a visible stepper did not carry exactly one `aria-current="step"` item. */
  stepErrors: string[];
};

type Sha256 = { update(data: Uint8Array): void; digest(): string };

declare global {
  interface Window {
    __e2e?: E2EState;
    __e2eSha256?: () => Sha256;
    __ONESAFE_TEST__?: Record<string, number>;
    showSaveFilePicker?: (options?: { suggestedName?: string }) => Promise<FileSystemFileHandle>;
  }
}

/** The init script. Installed before any page script runs, on every document of the context. */
export function pageHooks(opts: HookOptions): void {
  const e2e: E2EState = {
    csp: [],
    states: [],
    pcs: [],
    channels: [],
    picker: { calls: 0, files: [] },
    tampered: null,
    confirmTampered: false,
    attrs: {},
    steps: {},
    stepErrors: [],
  };
  window.__e2e = e2e;

  if (opts.storageThrows) {
    // Window attributes live on the global object itself: an own accessor shadows them for every page script.
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      get() {
        throw new DOMException('The operation is insecure.', 'SecurityError');
      },
    });
  }

  // Every CSP violation of the document (SPEC §12.4: zero `securitypolicyviolation` events).
  document.addEventListener(
    'securitypolicyviolation',
    (e) => {
      e2e.csp.push(`${e.effectiveDirective || e.violatedDirective} blocked=${e.blockedURI || '-'} at ${e.sourceFile || '-'}:${e.lineNumber || 0}`);
    },
    true,
  );

  // Every value the Direct card (index) or section (s.html) takes, in order: MutationObserver batches records,
  // and record i's oldValue is record i-1's new value.
  const push = (s: string | null) => {
    if (s && e2e.states[e2e.states.length - 1] !== s) e2e.states.push(s);
  };
  const observer = new MutationObserver((records) => {
    for (let i = 1; i < records.length; i++) push(records[i].oldValue);
    const last = records[records.length - 1];
    if (last) push((last.target as Element).getAttribute('data-state'));
  });
  const watch = () => {
    for (const id of ['p2p-card', 'p2p-section']) {
      const el = document.getElementById(id);
      if (!el) continue;
      push(el.getAttribute('data-state'));
      observer.observe(el, { attributes: true, attributeFilter: ['data-state'], attributeOldValue: true });
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', watch, { once: true });
  else watch();

  // r3 recorders (SPEC §18.13), observed on the whole document from the start, so that a change made before
  // DOMContentLoaded or by a module script is not missed. Records arrive in order; a record's oldValue is the value
  // the previous record (same element, same attribute) set, and the current value closes the chain.
  const WATCHED: Record<string, string> = { 'proof-progress': 'data-stage', 'transfer-anim': 'data-anim' };
  const pushTo = (list: string[], v: string | null) => {
    if (v !== null && list[list.length - 1] !== v) list.push(v);
  };
  const ux = new MutationObserver((records) => {
    const touched = new Set<Element>();
    for (const r of records) {
      const el = r.target as Element;
      if (r.attributeName === 'aria-current') {
        const ol = el.parentElement;
        if (!ol || !ol.id.startsWith('steps-')) continue;
        const list = (e2e.steps[ol.id] ??= []);
        // Set (oldValue null): this item became the current step. Removed while nothing was recorded yet: it was the
        // initial current step of the static HTML.
        if (r.oldValue === null || list.length === 0) pushTo(list, el.getAttribute('data-step'));
        continue;
      }
      const attr = WATCHED[el.id];
      if (!attr || attr !== r.attributeName) continue;
      pushTo((e2e.attrs[`${el.id}@${attr}`] ??= []), r.oldValue);
      touched.add(el);
    }
    for (const el of touched) pushTo(e2e.attrs[`${el.id}@${WATCHED[el.id]}`], el.getAttribute(WATCHED[el.id]));
    // One aria-current item at every moment a stepper is visible (§18.8), checked after each batch of changes.
    for (const ol of Array.from(document.querySelectorAll('ol[id^="steps-"]'))) {
      if (ol.closest('[hidden]')) continue;
      const current = Array.from(ol.querySelectorAll('li[aria-current="step"]')).map((li) => li.getAttribute('data-step'));
      if (current.length !== 1) e2e.stepErrors.push(`${ol.id}: [${current.join(', ')}]`);
    }
  });
  ux.observe(document, {
    subtree: true,
    attributes: true,
    attributeOldValue: true,
    attributeFilter: ['aria-current', 'data-stage', 'data-anim'],
  });

  if (opts.engine) window.__ONESAFE_TEST__ = { ...opts.engine };

  if (opts.picker) {
    const delay = Number(opts.picker.writeDelayMs) || 0;
    window.showSaveFilePicker = async (options) => {
      e2e.picker.calls++;
      const root = await navigator.storage.getDirectory();
      const name = String(options?.suggestedName || 'fichier');
      const handle = await root.getFileHandle(name, { create: true });
      e2e.picker.files.push(name);
      if (delay > 0) {
        // Slow disk: each write (the sink batches 1 MiB) waits `delay` ms first.
        const createWritable = handle.createWritable.bind(handle);
        Object.defineProperty(handle, 'createWritable', {
          configurable: true,
          value: async (o?: FileSystemCreateWritableOptions) => {
            const writable = await createWritable(o);
            const write = writable.write.bind(writable);
            Object.defineProperty(writable, 'write', {
              configurable: true,
              value: async (data: FileSystemWriteChunkType) => {
                await new Promise((resolve) => setTimeout(resolve, delay));
                return write(data);
              },
            });
            return writable;
          },
        });
      }
      return handle;
    };
  }

  if (typeof RTCPeerConnection === 'function' && (opts.relay || opts.trackChannels)) {
    const Native = window.RTCPeerConnection;
    if (opts.trackChannels) {
      const create = Native.prototype.createDataChannel;
      Native.prototype.createDataChannel = function (this: RTCPeerConnection, ...args: Parameters<RTCPeerConnection['createDataChannel']>) {
        const dc = create.apply(this, args);
        e2e.channels.push(dc);
        return dc;
      };
    }
    const tweak = (config?: RTCConfiguration): RTCConfiguration => {
      const c: RTCConfiguration = { ...(config || {}) };
      if (opts.relay) c.iceTransportPolicy = 'relay';
      // Port 9 (discard) on loopback: no allocation ever succeeds (Firefox even ignores loopback servers), so ICE has
      // no candidate at all and the connection attempt times out.
      if (opts.relay === 'unreachable') c.iceServers = [{ urls: 'turn:127.0.0.1:9?transport=udp', username: 'e2e', credential: 'e2e' }];
      return c;
    };
    class E2EPeerConnection extends Native {
      constructor(config?: RTCConfiguration) {
        super(tweak(config));
        e2e.pcs.push(this);
      }

      setConfiguration(config?: RTCConfiguration) {
        return super.setConfiguration(tweak(config));
      }
    }
    window.RTCPeerConnection = E2EPeerConnection;
  }

  if (typeof RTCDataChannel === 'function' && (typeof opts.tamperDataIndex === 'number' || opts.tamperConfirm)) {
    const target = opts.tamperDataIndex;
    const send = RTCDataChannel.prototype.send as (this: RTCDataChannel, data: unknown) => void;
    RTCDataChannel.prototype.send = function (this: RTCDataChannel, data: unknown) {
      if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        const u8 = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        // OSP DATA frame (SPEC §3.1): 0x10, flags, u32 index, ciphertext (≥ 16 B tag).
        if (
          typeof target === 'number' &&
          e2e.tampered === null &&
          u8.length > 6 + 16 &&
          u8[0] === 0x10 &&
          ((u8[2] << 24) | (u8[3] << 16) | (u8[4] << 8) | u8[5]) >>> 0 === target
        ) {
          const copy = u8.slice();
          copy[6 + Math.min(100, copy.length - 7)] ^= 0xff;
          e2e.tampered = target;
          return send.call(this, copy);
        }
        // OSP CONFIRM frame (SPEC §3.1, §3.2): 0x02, 0x00, ASCII JSON {"mac":"<b64url 32 B>"}. The first MAC character
        // becomes another b64url character: the frame stays well-formed, the MAC no longer matches.
        if (opts.tamperConfirm && !e2e.confirmTampered && u8.length > 12 && u8[0] === 0x02 && u8[1] === 0x00) {
          const at = new TextDecoder().decode(u8.subarray(2)).indexOf('"mac":"');
          if (at >= 0) {
            const copy = u8.slice();
            const i = 2 + at + '"mac":"'.length;
            copy[i] = copy[i] === 0x41 ? 0x42 : 0x41; // 'A' ↔ 'B'
            e2e.confirmTampered = true;
            return send.call(this, copy);
          }
        }
      }
      return send.call(this, data);
    } as RTCDataChannel['send'];
  }
}

/**
 * Incremental SHA-256 (FIPS 180-4) for files too large for one `crypto.subtle.digest` call. Installed in pages as
 * `window.__e2eSha256`; also runs under Node (checked against node:crypto).
 */
export function createSha256(): Sha256 {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
  ]);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64);
  const tail = new Uint8Array(64);
  let tailLength = 0;
  let total = 0;

  function compress(p: Uint8Array, off: number) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      W[i] = (p[j] << 24) | (p[j + 1] << 16) | (p[j + 2] << 8) | p[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = W[i - 15];
      const y = W[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      W[i] = W[i - 16] + s0 + W[i - 7] + s1; // Uint32Array stores modulo 2^32
    }
    let a = H[0];
    let b = H[1];
    let c = H[2];
    let d = H[3];
    let e = H[4];
    let f = H[5];
    let g = H[6];
    let h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    H[0] += a;
    H[1] += b;
    H[2] += c;
    H[3] += d;
    H[4] += e;
    H[5] += f;
    H[6] += g;
    H[7] += h;
  }

  return {
    update(data: Uint8Array) {
      total += data.length;
      let i = 0;
      if (tailLength > 0) {
        const n = Math.min(64 - tailLength, data.length);
        tail.set(data.subarray(0, n), tailLength);
        tailLength += n;
        i = n;
        if (tailLength < 64) return;
        compress(tail, 0);
        tailLength = 0;
      }
      for (; i + 64 <= data.length; i += 64) compress(data, i);
      if (i < data.length) {
        tail.set(data.subarray(i), 0);
        tailLength = data.length - i;
      }
    },
    digest() {
      const bits = total * 8;
      tail[tailLength++] = 0x80;
      if (tailLength > 56) {
        tail.fill(0, tailLength);
        compress(tail, 0);
        tailLength = 0;
      }
      tail.fill(0, tailLength, 56);
      const hi = Math.floor(bits / 0x100000000);
      const lo = bits >>> 0;
      tail.set([hi >>> 24, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255, lo >>> 24, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255], 56);
      compress(tail, 0);
      let out = '';
      for (let i = 0; i < 8; i++) out += H[i].toString(16).padStart(8, '0');
      return out;
    },
  };
}

/** Init script content that defines window.__e2eSha256 from createSha256's source. */
export const sha256InitScript = `window.__e2eSha256 = ${createSha256.toString()};`;

// ---------------------------------------------------------------- page-side readers (page.evaluate)

/** Size and SHA-256 of an OPFS file written through the picker stub; null when it does not exist (removed). */
export async function opfsDigest(name: string): Promise<{ size: number; sha256: string } | null> {
  let handle: FileSystemFileHandle;
  try {
    handle = await (await navigator.storage.getDirectory()).getFileHandle(name);
  } catch {
    return null;
  }
  const file = await handle.getFile();
  if (file.size <= 256 * 1024 * 1024) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
    return { size: file.size, sha256: Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('') };
  }
  // WebCrypto has no incremental digest: stream the file through the injected JS SHA-256.
  if (!window.__e2eSha256) throw new Error('window.__e2eSha256 missing');
  const hash = window.__e2eSha256();
  const reader = file.stream().getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    hash.update(value);
  }
  return { size: file.size, sha256: hash.digest() };
}
