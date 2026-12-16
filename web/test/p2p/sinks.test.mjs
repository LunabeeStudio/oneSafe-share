// Sink selection, platform detection, file-name sanitizing and the memory sink (web/public/p2p/sinks.js, SPEC §9.4).
// Importing the module under Node also checks that it touches no window/document/navigator at module level.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveObjectURL } from 'node:buffer';

import {
  MEMORY_CAP_DESKTOP, MEMORY_CAP_MOBILE, chooseSink, clientClass, openContentSink, openSink, platform, sanitizeFileName,
} from '../../public/p2p/sinks.js';
import { EngineError } from '../../public/p2p/errors.js';

const UA = {
  chromeDesktop: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36',
  chromeAndroid: 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Mobile Safari/537.36',
  androidWebView: 'Mozilla/5.0 (Linux; Android 15; Pixel 9; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/152.0.0.0 Mobile Safari/537.36',
  firefoxDesktop: 'Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0',
  safariMac: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15',
  iphoneSafari: 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1',
  iphoneGmail: 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148',
  facebookAndroid: 'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0 Mobile Safari/537.36 [FBAN/EMA;FBLC/fr_FR;FBAV/400.0]',
};

const env = (ua, { vendor = 'Google Inc.', touch = 0, picker = false, sw = true, secure = true, uaData } = {}) => {
  const navigator = { userAgent: ua, vendor, maxTouchPoints: touch };
  if (uaData) navigator.userAgentData = uaData;
  if (sw) navigator.serviceWorker = {};
  const e = { navigator, isSecureContext: secure };
  if (picker) e.showSaveFilePicker = () => {};
  return e;
};
const APPLE = 'Apple Computer, Inc.';

test('platform: desktop, Android, iOS, iPadOS, in-app browsers', () => {
  assert.deepEqual(platform(env(UA.chromeDesktop)), { mobile: false, android: false, appleWebKit: false, inAppBrowser: false });
  assert.deepEqual(platform(env(UA.chromeAndroid)), { mobile: true, android: true, appleWebKit: false, inAppBrowser: false });
  assert.deepEqual(platform(env(UA.iphoneSafari, { vendor: APPLE })), { mobile: true, android: false, appleWebKit: true, inAppBrowser: false });
  assert.equal(platform(env(UA.safariMac, { vendor: APPLE, touch: 5 })).mobile, true, 'iPadOS reports a Mac UA');
  assert.equal(platform(env(UA.safariMac, { vendor: APPLE, touch: 0 })).mobile, false);
  assert.equal(platform(env(UA.iphoneGmail, { vendor: APPLE })).inAppBrowser, true, 'WKWebView without "Safari/"');
  assert.equal(platform(env(UA.facebookAndroid)).inAppBrowser, true);
  assert.equal(platform(env(UA.androidWebView)).inAppBrowser, true);
  assert.equal(platform(env(UA.chromeDesktop, { uaData: { mobile: true } })).mobile, true, 'userAgentData wins');
});

test('clientClass: telemetry classes', () => {
  assert.equal(clientClass(env(UA.chromeDesktop)), 'chromium/desktop');
  assert.equal(clientClass(env(UA.chromeAndroid)), 'chromium/mobile');
  assert.equal(clientClass(env(UA.firefoxDesktop, { vendor: '' })), 'firefox/desktop');
  assert.equal(clientClass(env(UA.iphoneSafari, { vendor: APPLE })), 'webkit/mobile');
  assert.equal(clientClass(env('curl/8', { vendor: '' })), 'other/desktop');
});

test('chooseSink: picker → sw → memory, by feature detection', () => {
  const big = 5 * 1024 ** 3;
  assert.deepEqual(chooseSink({ size: big, swEnabled: true }, env(UA.chromeDesktop, { picker: true })), { kind: 'picker', maxBytes: Infinity, ok: true });
  // Android Chrome has showSaveFilePicker (132+) but uses the download worker
  assert.equal(chooseSink({ size: big, swEnabled: true }, env(UA.chromeAndroid, { picker: true })).kind, 'sw');
  assert.equal(chooseSink({ size: big, swEnabled: true }, env(UA.firefoxDesktop, { vendor: '' })).kind, 'sw');
  // Brave without the picker flag
  assert.equal(chooseSink({ size: big, swEnabled: true }, env(UA.chromeDesktop)).kind, 'sw');
  // kill switch / insecure context → memory
  assert.deepEqual(chooseSink({ size: big, swEnabled: false }, env(UA.firefoxDesktop, { vendor: '' })), { kind: 'memory', maxBytes: MEMORY_CAP_DESKTOP, ok: false });
  assert.equal(chooseSink({ size: 10, swEnabled: true }, env(UA.firefoxDesktop, { vendor: '', secure: false })).kind, 'memory');
  // Safari and every iOS browser: memory in 1a
  assert.deepEqual(chooseSink({ size: 100 * 1024 ** 2, swEnabled: true }, env(UA.iphoneSafari, { vendor: APPLE })), { kind: 'memory', maxBytes: MEMORY_CAP_MOBILE, ok: true });
  assert.equal(chooseSink({ size: 300 * 1024 ** 2, swEnabled: true }, env(UA.iphoneSafari, { vendor: APPLE })).ok, false);
  assert.equal(chooseSink({ size: 10, swEnabled: true }, env(UA.safariMac, { vendor: APPLE, picker: true })).kind, 'memory');
  assert.equal(chooseSink({ size: MEMORY_CAP_DESKTOP, swEnabled: true }, env(UA.safariMac, { vendor: APPLE })).ok, true);
  // in-app browsers never get the worker
  assert.equal(chooseSink({ size: 10, swEnabled: true }, env(UA.facebookAndroid)).kind, 'memory');
});

test('sanitizeFileName: §9.4 rules', () => {
  assert.equal(sanitizeFileName('contrat signé.pdf'), 'contrat signé.pdf');
  assert.equal(sanitizeFileName('a/b\\c:d*e?f"g<h>i|j.txt'), 'a_b_c_d_e_f_g_h_i_j.txt');
  assert.equal(sanitizeFileName('  ..secret.txt.. '), 'secret.txt');
  assert.equal(sanitizeFileName('evil‮txt.exe'), 'eviltxt.exe', 'bidi override removed');
  assert.equal(sanitizeFileName('a\u0000b\u001fc\u007fd\u0085e‎f⁦g'), 'abcdefg');
  assert.equal(sanitizeFileName('éte.txt'), 'éte.txt', 'NFC');
  assert.equal(sanitizeFileName(''), 'fichier');
  assert.equal(sanitizeFileName('...'), 'fichier');
  assert.equal(sanitizeFileName(null), 'fichier');
  const long = sanitizeFileName(`${'x'.repeat(300)}.tar.gz`);
  assert.equal(long.length, 200);
  assert.ok(long.endsWith('.gz'));
  const emoji = sanitizeFileName(`${'😀'.repeat(150)}.png`);
  assert.ok(emoji.length <= 200);
  assert.ok(emoji.endsWith('.png'));
  assert.ok(!/[\ud800-\udbff](?![\udc00-\udfff])/.test(emoji), 'no split surrogate pair');
});

test('memory sink: writes, closes to an application/octet-stream object URL, enforces its size', async () => {
  const sink = await openSink('memory', { name: 'a.bin', size: 6 });
  assert.equal(sink.kind, 'memory');
  await sink.write(Uint8Array.of(1, 2, 3));
  await sink.write(Uint8Array.of(4, 5, 6));
  await assert.rejects(sink.write(Uint8Array.of(7)), (e) => e instanceof EngineError && e.code === 'disk_full');
  const { url } = await sink.close();
  const blob = resolveObjectURL(url);
  assert.equal(blob.type, 'application/octet-stream');
  assert.deepEqual([...new Uint8Array(await blob.arrayBuffer())], [1, 2, 3, 4, 5, 6]);
  URL.revokeObjectURL(url);
  const other = await openSink('memory', { name: 'b.bin', size: 10 });
  await other.write(Uint8Array.of(1));
  assert.deepEqual(await other.abort('incomplete'), { leftEmptyFile: false });
});

test('content sink (r5): text/item kept in memory, bounded, returned whole on close', async () => {
  const sink = openContentSink(6);
  assert.equal(sink.kind, 'memory');
  const first = Uint8Array.of(1, 2, 3);
  await sink.write(first);
  first[0] = 9; // the sink keeps its own copy
  await sink.write(Uint8Array.of(4, 5));
  await assert.rejects(sink.write(Uint8Array.of(6, 7)), { code: 'size_mismatch' });
  await sink.write(Uint8Array.of(6));
  assert.deepEqual(await sink.close(), { content: Uint8Array.of(1, 2, 3, 4, 5, 6) });
  const other = openContentSink(4);
  await other.write(Uint8Array.of(1));
  assert.deepEqual(await other.abort('x'), { leftEmptyFile: false });
});

