// Recipient page (oneSafe6_common/share-protocol/SPEC.md §9.9). The recipient proves they own the address by sending a DKIM-signed e-mail;
// the verified, cookie-bound session then releases K2:
//   server mode  claim → stored blob → decrypted here → shown or offered → read ack (the server deletes it);
//   Direct       signaling join → the sender's browser connects → claim → key confirmation → "Enregistrer" click →
//                streamed into the chosen sink (p2p/session.js) → read ack. r5: a text or an item needs no click: the
//                engine keeps it in memory and this page shows it as in server mode.
// K1 comes from the link fragment and never reaches the server.
// r4 (oneSafe6_common/share-protocol/AMENDMENT-item.md): an `item` container is shown field by field (item.js), an item bundle (a file with
// `itemBundle`) gets the plaintext notice, an unknown container type keeps the session and sends no ack.

import {
  b64url, decryptStored, deriveAckToken, parseContainerHead, parseItem, ShareFormatError, unb64url,
} from './crypto.js';
import { apiErrorText, formatDateTime, formatDuration, formatSize, localizePage, t } from './i18n.js';
import { renderItem } from './item.js';
import { claim, getConfig, getMeta, postAck, verificationStatus } from './p2p/api.js';
import { keepAwake } from './p2p/attention.js';
import { ACK_RETRY_DELAYS_MS } from './p2p/constants.js';
import { ENGINE_MESSAGES, EngineError } from './p2p/errors.js';
import { startRecipientSession } from './p2p/session.js';
import { platform, probeSink, sanitizeFileName } from './p2p/sinks.js';
import { createStepper, createTransferAnim, isWebmail, setEmphasis, webmailLink, webmailName } from './ui.js';

localizePage();

const $ = (id) => document.getElementById(id);
const sections = ['loading', 'gone', 'other-tab', 'intro', 'waiting', 'rejected', 'revealed', 'unsupported-type', 'p2p-section'];
let current = 'loading';
let loadingPhase = 'init'; // 'init' (meta, status), 'resume' (POST /resume) or 'decrypt' (server claim + decryption)

const steps = createStepper($('steps-recipient'));
const setAnim = createTransferAnim($('transfer-anim'), $('anim-toggle'));

/** One visible section; focus goes to its heading so screen readers follow the change. */
function show(name) {
  for (const s of sections) $(s).hidden = s !== name;
  if (name !== 'revealed' && name !== 'p2p-section') $('dl-arrow').hidden = true;
  const changed = name !== current;
  current = name;
  document.title = `${$(name).dataset.title || $('loading-text').textContent} · oneSafe Share`;
  syncView();
  if (changed && name !== 'intro') stopPresencePoll();
  // New section, or the control that had focus is gone (hidden or disabled): the heading takes it. Without a change
  // the page must not jump back to the top.
  if (changed) $(name).querySelector('h1')?.focus();
  else if (stranded()) $(name).querySelector('h1')?.focus({ preventScroll: true });
}

/** True when keyboard focus sits on nothing (body) or on an element that is no longer rendered. */
function stranded() {
  const a = document.activeElement;
  return !a || a === document.body || a.getClientRects().length === 0 || a.disabled === true;
}
/** A control that hides itself must not strand the keyboard: focus moves to `target` (a live status). */
function rescueFocus(target) {
  if (stranded()) target.focus();
}
const announce = (msg) => {
  const live = $('sr-live');
  live.textContent = '';
  setTimeout(() => (live.textContent = msg), 60);
};

const shareId = location.pathname.split('/').filter(Boolean)[1] || '';
const storeKey = `k1:${shareId}`;

// ---------------------------------------------------------------- stored proof session (U11, §18.6)

// localStorage['oss.rx.<shareId>'] = {v:1, nonce, address?, subject?, body?, webmail, expiresAt, savedAt}: lets a
// reload (or a retry) of this browser pick up a proof without a new e-mail. address/subject/body only while pending.
// `webmail` (the server hint) picks the webmail button of the proof step, also after a reload.
// Never stored: K1, K2, the ack token, the cookie (HttpOnly anyway). Without storage the page behaves as in 1a.
const ENTRY_PREFIX = 'oss.rx.';
const entryKey = ENTRY_PREFIX + shareId;
const ENTRY_MAX_AGE_MS = 50 * 60_000;

function parseEntry(raw) {
  try {
    const e = JSON.parse(raw);
    const saved = Date.parse(e?.savedAt);
    if (!e || e.v !== 1 || typeof e.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(e.nonce)) return null;
    if (!Number.isFinite(saved) || Date.now() - saved > ENTRY_MAX_AGE_MS) return null;
    return e;
  } catch {
    return null;
  }
}

/** Every load, before anything else: drop invalid or stale entries of any share (no third-party name left behind). */
function housekeeping() {
  try {
    const keys = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k?.startsWith(ENTRY_PREFIX)) keys.push(k);
    }
    for (const k of keys) {
      try {
        if (!parseEntry(localStorage.getItem(k))) localStorage.removeItem(k);
      } catch {}
    }
  } catch {}
}
housekeeping();

function readEntry() {
  try {
    const raw = localStorage.getItem(entryKey);
    if (raw == null) return null;
    const e = parseEntry(raw);
    if (!e) localStorage.removeItem(entryKey);
    return e;
  } catch {
    return null;
  }
}
function saveEntry(e) {
  try {
    localStorage.setItem(entryKey, JSON.stringify(e));
  } catch {}
}
function removeEntry() {
  try {
    localStorage.removeItem(entryKey);
  } catch {}
}
/** First answer other than `pending`: keep only what a resume needs (the subject names the sender). */
function slimEntry(n) {
  const e = readEntry();
  if (!e || e.nonce !== n || !('address' in e || 'subject' in e || 'body' in e)) return;
  saveEntry({ v: 1, nonce: e.nonce, webmail: e.webmail ?? null, expiresAt: e.expiresAt, savedAt: e.savedAt });
}

// ---------------------------------------------------------------- single-tab guard (§18.6)

// The stored nonce and the HttpOnly cookie are shared by every tab of this browser: one tab per share runs the flow.
let guardHeld = false;
let guardChannel = null;

function lockGuard() {
  return new Promise((resolve, reject) => {
    navigator.locks
      .request(`${ENTRY_PREFIX}${shareId}`, { ifAvailable: true }, (lock) => {
        resolve(Boolean(lock));
        return lock ? new Promise(() => {}) : undefined; // held for the page's lifetime
      })
      .catch(reject);
  });
}

/** Without Web Locks: a holder answers pings; no answer within 300 ms → this page becomes the holder. */
function channelGuard() {
  if (typeof BroadcastChannel !== 'function') return Promise.resolve(true);
  guardChannel ??= new BroadcastChannel('oss.rx');
  return new Promise((resolve) => {
    let answered = false;
    guardChannel.onmessage = (e) => {
      const m = e.data;
      if (!m || m.shareId !== shareId) return;
      if (m.t === 'pong') answered = true;
      else if (m.t === 'ping' && guardHeld) guardChannel.postMessage({ t: 'pong', shareId });
    };
    guardChannel.postMessage({ t: 'ping', shareId });
    setTimeout(() => resolve(!answered), 300);
  });
}

async function acquireGuard() {
  if (guardHeld) return true;
  let ok;
  try {
    ok = typeof navigator.locks?.request === 'function' ? await lockGuard() : await channelGuard();
  } catch {
    try {
      ok = await channelGuard();
    } catch {
      ok = true; // neither API works: no guard
    }
  }
  guardHeld = ok;
  return ok;
}

function showOtherTab(text) {
  $('other-tab-text').textContent = text || t('rx.otherTab');
  show('other-tab');
}

// K1 lives in the fragment (never sent to the server). Remove it from the URL
// right away; keep it in this tab's sessionStorage so a reload still works.
let k1 = location.hash.slice(1);
try {
  if (k1) sessionStorage.setItem(storeKey, k1);
  else k1 = sessionStorage.getItem(storeKey) || '';
} catch {}
if (location.hash) history.replaceState(null, '', location.pathname);
let k1Bytes = null;
try {
  const bytes = unb64url(k1);
  if (bytes.length === 32) k1Bytes = bytes;
} catch {}

function forgetK1() {
  try {
    sessionStorage.removeItem(storeKey);
  } catch {}
}

const DEFAULT_CONFIG = { build: '', p2p: 'off', swSink: true, abuseContact: null };
const configReady = getConfig().then(
  (c) => ({ ...DEFAULT_CONFIG, ...c }),
  () => ({ ...DEFAULT_CONFIG }),
);
let config = DEFAULT_CONFIG;

// ---------------------------------------------------------------- formatting and copy (sizes, dates: i18n.js)

const mmss = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// A Direct share sent from the oneSafe app (/meta.senderKind, AMENDMENT-native §7.4): the sender reopens the app,
// there is no sending page to keep open.
const fromApp = () => meta?.senderKind === 'app';
const closedBySender = () => t(fromApp() ? 'rx.closedByApp' : 'rx.closedBySender');
const CLAIMS_TEXT = t('rx.claimsExhausted');
const STATUS_TEXT = {
  exhausted: t('rx.exhausted'),
  expired: t('rx.expired'),
};
const goneText = (status) => (status === 'closed' ? closedBySender() : (STATUS_TEXT[status] ?? t('rx.gone')));
const CLOSED_TEXT = {
  ...STATUS_TEXT,
  operator: t('rx.operator'),
  claims_exhausted: CLAIMS_TEXT,
  replaced: t('rx.replaced'),
  not_found: t('rx.notFound'),
};
const SENDER_CLOSED = new Set(['closed', 'sender_stop', 'sender_bye', 'sender_reload', 'sender_offline']);
const closedText = (reason) => (SENDER_CLOSED.has(reason) ? closedBySender() : (CLOSED_TEXT[reason] ?? t('rx.gone')));
const PRESENCE_TEXT = { online: t('rx.presenceOnline'), offline: t('rx.presenceOffline'), closed: t('rx.presenceClosed') };
const PATH_TEXT = {
  direct: t('common.pathDirect'),
  relay: t('common.pathRelay'),
};

/**
 * French text for a failure. Copy is keyed on the code (an ABORT `msg` from the peer is never shown); a REST refusal
 * more specific than the code (e.g. the claim cap behind `claim_failed`) shows the server's own French text.
 */
function messageFor(code, err) {
  if (err instanceof EngineError && err.status > 0 && err.code !== code && !ENGINE_MESSAGES[err.code]) return err.message;
  if (ENGINE_MESSAGES[code]) return ENGINE_MESSAGES[code];
  if (err instanceof EngineError) return err.message;
  return ENGINE_MESSAGES.protocol;
}
const withoutDot = (s) => s.replace(/[.\s]+$/, '');

/**
 * `status` is the share's when known: `exhausted` means someone already opened it, which the recipient must hear
 * about if it was not them. The sender's declared e-mail, when there is one, gives a way to ask for a new link.
 */
function gone(reason, status) {
  // A network blip, a rate limit or a server error is not a dead link: say so and offer a reload, not "ask for a new link".
  const transient = status === 'transient';
  $('gone-lead').hidden = transient;
  $('gone-next').hidden = transient;
  $('gone-reload').hidden = !transient;
  $('gone-reason').textContent = reason;
  $('gone-not-you').textContent = status === 'exhausted' ? t('rx.notYou', { who: who() }) : '';
  $('gone-not-you').hidden = status !== 'exhausted';
  const email = meta?.sender?.email;
  $('gone-write').hidden = !email;
  if (email) {
    $('gone-write').href = `mailto:${encodeURIComponent(email)}`;
    $('gone-write').textContent = t('rx.writeTo', { who: who() });
  }
  show('gone');
}

function rejected(reason, detail) {
  $('rejected-reason').textContent = reason;
  $('rejected-detail').textContent = detail || '';
  $('rejected-more').hidden = !detail;
  show('rejected');
}

function showAbuse() {
  const contact = config.abuseContact;
  if (typeof contact !== 'string' || !contact) return;
  let node;
  if (/^https?:\/\//i.test(contact)) {
    node = document.createElement('a');
    node.href = contact;
    node.target = '_blank';
    node.rel = 'noopener noreferrer';
    node.textContent = contact;
  } else if (/^[^\s@]+@[^\s@]+$/.test(contact)) {
    node = document.createElement('a');
    node.href = `mailto:${contact}`;
    node.textContent = contact;
  } else {
    node = document.createTextNode(contact);
  }
  $('abuse-line').replaceChildren(t('common.abuse'), node);
  $('abuse-line').hidden = false;
}

// ---------------------------------------------------------------- intro

let meta = null;
/** The sender as they declared themselves: their name, else their e-mail, else null (both are optional). */
const senderLabel = () => meta?.sender?.name || meta?.sender?.email || null;
/** The name as shown in headings and sentences: capped, so a very long one cannot push the page off the screen. */
const shortName = (name) => (name && Array.from(name).length > 30 ? `${Array.from(name).slice(0, 29).join('')}…` : name);
const who = () => shortName(senderLabel()) ?? t('rx.who');
const whoCap = () => shortName(senderLabel()) ?? t('rx.whoCap');
let sinkPlan; // Direct: the pre-proof probeSink() result, handed to the session
let initSeq = 0;
let presenceTimer = null;

function stopPresencePoll() {
  clearInterval(presenceTimer);
  presenceTimer = null;
}

function setProveEnabled(on, label = t('rx.prove')) {
  $('prove-btn').disabled = !on;
  $('prove-btn').textContent = label;
  $('resume-btn').disabled = !on;
}

function renderPresence(presence) {
  const p = PRESENCE_TEXT[presence] ? presence : 'offline';
  $('meta-presence').dataset.presence = p;
  $('meta-presence').textContent = p === 'closed' && fromApp() ? t('rx.presenceClosedApp') : PRESENCE_TEXT[p];
  $('presence-note').textContent = t(fromApp() ? 'rx.presenceNoteApp' : 'rx.presenceNoteWeb');
  $('presence-note').hidden = p !== 'offline';
}

function renderMeta(m) {
  const s = m.sender;
  const isDirect = m.mode === 'p2p';
  // v4: who sent it, and what confirming means (registered mail: the e-mail is the ID shown at the counter).
  const name = senderLabel();
  $('intro-title').textContent = name ? t('rx.introTitle', { who: name }) : t('rx.introTitleAnon');
  $('prove-title').textContent = t('rx.proveTitle', { recipient: m.recipient });
  $('prove-body').textContent = t('rx.proveBody', { who: whoCap() });
  $('p2p-privacy').textContent = t('rx.ipNote', { who: whoCap() });
  $('direct-lead').textContent = t('rx.directLead', { who: whoCap() });
  $('waiting-recipient').textContent = m.recipient;
  // The "De" row only when the sender gave a name or an e-mail (the web page sends neither: no empty row then).
  const declared = s ? [s.name, s.email && `<${s.email}>`].filter(Boolean).join(' ') : '';
  $('meta-sender').textContent = declared ? t('rx.senderDeclared', { sender: declared }) : '';
  $('meta-sender-label').hidden = !declared;
  $('meta-sender').hidden = !declared;
  $('meta-recipient').textContent = m.recipient;
  $('meta-expiry').textContent = formatDateTime(m.expiresAt);
  $('meta-mode').textContent = isDirect ? t(m.senderKind === 'app' ? 'rx.modeDirectApp' : 'rx.modeDirect') : t('rx.modeServer');
  $('meta-presence-label').hidden = !isDirect;
  $('meta-presence').hidden = !isDirect;
  $('presence-note').hidden = true;
  if (isDirect) renderPresence(m.presence);
  $('meta-size').textContent = Number.isFinite(m.size) ? formatSize(m.size) : '—';
  $('meta-claims').textContent = Number.isInteger(m.claimsLeft) ? String(m.claimsLeft) : '—';
  steps.setLabel('receive', isDirect ? t('rx.stepSave') : t('rx.stepShow'));
  // Shown before any proof: the recipient's IP reaches the sender right after it.
  $('p2p-privacy').hidden = !isDirect;
  $('intro-hint').hidden = true;
  $('full-link-box').hidden = true;
  $('capability-warning').hidden = true;
}

async function init() {
  const seq = ++initSeq;
  stopTimers();
  stopPresencePoll();
  if (!/^[A-Za-z0-9_-]{22}$/.test(shareId)) return gone(t('rx.invalidLink'));
  if (!k1) return gone(t('rx.noFragment'));
  if (!k1Bytes) return gone(t('rx.badFragment'));
  $('loading-text').textContent = t('rx.loading');
  loadingPhase = 'init';
  show('loading');
  try {
    const [cfg, m] = await Promise.all([configReady, getMeta(shareId)]);
    if (seq !== initSeq) return;
    config = cfg;
    showAbuse();
    meta = m;
    if (m.status !== 'active' || m.claimsLeft === 0) {
      removeEntry();
      return gone(m.status !== 'active' ? goneText(m.status) : CLAIMS_TEXT, m.status);
    }
    renderMeta(m);
    // One tab per share: before reading the stored session and before any status/resume/claim/proof call.
    if (!(await acquireGuard())) {
      if (seq === initSeq) showOtherTab();
      return;
    }
    if (seq !== initSeq) return;
    $('intro-error').hidden = true;
    $('resume-btn').hidden = true;
    setProveEnabled(true);
    const entry = readEntry();
    if (entry && (await restoreEntry(entry, seq))) return;
    if (seq !== initSeq) return;
    show('intro');
    if (m.mode === 'p2p') await prepareDirect(seq);
  } catch (err) {
    if (seq !== initSeq) return;
    const definitive = err?.status >= 400 && err.status < 500 && err.status !== 429;
    gone(err?.status === 404 ? t('rx.notFound') : err?.message || t('rx.loadFailed'), definitive ? undefined : 'transient');
  }
}

/**
 * Direct share, before any proof: sender presence (polled), and whether this browser can receive a file of the
 * declared size at all (§9.4 probe). A recipient never spends a proof on a transfer that cannot work.
 */
async function prepareDirect(seq) {
  presenceTimer = setInterval(pollPresence, 10_000);
  const block = (msg) => {
    $('capability-warning').textContent = msg;
    $('capability-warning').hidden = false;
    setProveEnabled(false);
  };
  if (typeof RTCPeerConnection === 'undefined') return block(ENGINE_MESSAGES.unsupported);
  setProveEnabled(false, t('rx.checkingBrowser'));
  const plan = await probeOnce();
  if (seq !== initSeq) return;
  setProveEnabled(true);
  const p = platform();
  let hint = '';
  if (p.inAppBrowser) {
    // The fragment (K1) left the address bar on load: the app's "open in browser" would carry an incomplete link.
    hint = t('rx.inAppHint');
    $('full-link').textContent = `${location.origin}${location.pathname}#${k1}`;
  } else if (p.appleWebKit && p.mobile) {
    hint = t('rx.iphoneHint');
  }
  $('intro-hint').textContent = hint;
  $('intro-hint').hidden = !hint;
  $('full-link-box').hidden = !p.inAppBrowser;
  if (plan && !plan.ok) {
    sinkPlan = undefined;
    return block(tooBigText());
  }
  sinkPlan = plan;
}

const tooBigText = () =>
  t('rx.tooBig', { size: formatSize(meta.size), where: t(platform().mobile ? 'rx.tooBigMobile' : 'rx.tooBigDesktop') });

let sinkProbe = null;
/** The §9.4 capability probe, once per page (the declared size does not change); undefined = the session probes. */
function probeOnce() {
  sinkProbe ??= probeSink({ size: meta.size, swEnabled: config.swSink !== false }).catch(() => undefined);
  return sinkProbe;
}

/** Pre-proof check before a resume (§18.6 step 1): the same blocking warning as the intro when it fails. */
async function directCapable() {
  let msg = '';
  if (typeof RTCPeerConnection === 'undefined') msg = ENGINE_MESSAGES.unsupported;
  else {
    const plan = await probeOnce();
    if (plan && !plan.ok) msg = tooBigText();
    sinkPlan = plan && plan.ok ? plan : undefined;
  }
  if (!msg) return true;
  $('capability-warning').textContent = msg;
  $('capability-warning').hidden = false;
  setProveEnabled(false);
  show('intro');
  return false;
}

async function pollPresence() {
  if (current !== 'intro') return stopPresencePoll();
  let m;
  try {
    m = await getMeta(shareId);
  } catch {
    return;
  }
  if (current !== 'intro') return;
  if (m.status !== 'active') return gone(goneText(m.status), m.status);
  if (m.claimsLeft === 0) return gone(CLAIMS_TEXT);
  if (m.mode !== meta.mode) return init(); // the sender switched to server mode meanwhile
  meta = m;
  renderPresence(m.presence);
  $('meta-claims').textContent = String(m.claimsLeft);
}

// ---------------------------------------------------------------- proof by e-mail

let nonce = null;
let pollTimer = null;
let eventSource = null;
let countdownTimer = null;

async function requestVerification() {
  let res;
  try {
    res = await fetch(`/api/shares/${encodeURIComponent(shareId)}/verifications`, {
      method: 'POST',
      credentials: 'same-origin',
    });
  } catch {
    throw new EngineError('network', { status: 0 });
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new EngineError(body.code || `http_${res.status}`, { message: apiErrorText(body.code, body.error, res.status), status: res.status });
  }
  return body;
}

async function startVerification() {
  $('intro-error').hidden = true;
  $('prove-btn').disabled = true;
  $('restart-btn').disabled = true;
  stopTimers();
  try {
    const v = await requestVerification();
    nonce = v.nonce;
    const now = Date.now();
    const end = now + (Number(v.expiresInSeconds) || 0) * 1000;
    const webmail = isWebmail(v.webmail) ? v.webmail : null;
    saveEntry({
      v: 1, nonce: v.nonce, address: v.address, subject: v.subject, body: v.body, webmail,
      expiresAt: new Date(end).toISOString(), savedAt: new Date(now).toISOString(),
    });
    showWaiting({ address: v.address, subject: v.subject, body: v.body, webmail }, end);
    watch(v.nonce);
  } catch (err) {
    $('intro-error').textContent = err.message;
    $('intro-error').hidden = false;
    show('intro');
  } finally {
    if ($('capability-warning').hidden) $('prove-btn').disabled = false;
    $('restart-btn').disabled = false;
    if (current === 'intro' && !$('prove-btn').disabled) $('prove-btn').focus();
  }
}

/**
 * The waiting step for a verification (fresh, or restored from the stored entry while still pending). v4 (SPEC §18.2):
 * a webmail button beside the mail app link, as on the sender's link screen. The provider is the server's hint for the
 * recipient's address (Gmail, Outlook, Microsoft 365), else Gmail: the proof must leave from that very mailbox.
 */
function showWaiting({ address, subject, body, webmail }, endMs) {
  $('mailto').href = `mailto:${address}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  const provider = isWebmail(webmail) ? webmail : 'gmail';
  const web = webmailLink(provider, t('tx.sendWith', { provider: webmailName(provider) }), { to: address, subject, body });
  $('webmail')?.remove();
  if (web) {
    web.id = 'webmail';
    // Desktop: the webmail first (both look primary); phone: the mail app first.
    const mobile = platform().mobile;
    setEmphasis(web, true);
    if (mobile) $('mail-actions').append(web);
    else $('mail-actions').prepend(web);
  }
  $('manual-to').textContent = address;
  $('manual-subject').textContent = subject;
  $('restart-btn').hidden = true;
  setProofStage('waiting');
  show('waiting');
  rescueFocus($('proof-status'));
  startCountdown(endMs);
}

// U4: live proof progress. `received` = a mail addressed to this code arrived (never who sent it).
const PROOF_TEXT = {
  waiting: t('rx.proofWaiting'),
  received: t('rx.proofReceived'),
  verified: t('rx.proofVerified'),
  rejected: t('rx.proofRejected'),
};
const ITEM_SR = { todo: t('step.todo'), current: t('step.current'), done: t('step.done'), error: t('step.error') };
const RECEIVED_HOLD_MS = 600; // the `received` visual may stay this long before the verdict (never longer)
let proofStage = 'waiting';
let receivedAt = 0;

function setProofStage(stage) {
  const hadMail = proofStage === 'received' || (stage === 'rejected' && receivedAt > 0);
  if (stage === 'waiting') receivedAt = 0;
  if (stage === 'received' && proofStage !== 'received') receivedAt = Date.now();
  const items = {
    waiting: ['todo', 'todo', 'todo'],
    received: ['done', 'current', 'todo'],
    verified: ['done', 'done', 'done'],
    rejected: hadMail ? ['done', 'done', 'error'] : ['todo', 'todo', 'error'],
  }[stage];
  proofStage = stage;
  $('proof-progress').dataset.stage = stage;
  $('proof-progress').querySelectorAll('li[data-item]').forEach((li, i) => {
    li.dataset.status = items[i];
    li.querySelector('.item-state').textContent = ITEM_SR[items[i]];
  });
  $('proof-status').textContent = PROOF_TEXT[stage];
  if (current === 'waiting') rescueFocus($('proof-status'));
}

const COUNTDOWN_NOTICES = [
  [300, t('rx.left5')],
  [60, t('rx.left1')],
  [0, t('rx.left0')],
];

/** #countdown is outside every live region; the remaining time is announced only at 5 min, 1 min and 0. */
function startCountdown(endMs) {
  clearInterval(countdownTimer);
  const leftNow = () => Math.max(0, Math.round(((Number.isFinite(endMs) ? endMs : 0) - Date.now()) / 1000));
  let prev = leftNow();
  const tick = () => {
    const left = leftNow();
    $('countdown').textContent = left > 0 ? t('rx.timeChip', { time: mmss(left) }) : t('rx.timeOver');
    $('countdown-chip').dataset.left = left === 0 ? 'over' : left <= 60 ? 'urgent' : '';
    // Offered well before the window ends (≥ 20 s): a new code when the mail could not be sent in time.
    if (left <= 60) $('restart-btn').hidden = false;
    if (proofStage === 'waiting') {
      const notice = COUNTDOWN_NOTICES.find(([t]) => left <= t && prev > t);
      if (notice) $('proof-status').textContent = `${PROOF_TEXT.waiting} ${notice[1]}`;
    }
    prev = left;
  };
  tick();
  countdownTimer = setInterval(tick, 1000);
}

function stopTimers() {
  clearTimeout(pollTimer);
  clearInterval(countdownTimer);
  if (eventSource) eventSource.close();
  eventSource = null;
}

// Apply a status update (SSE or polling, in order); returns true when it is final.
function handleStatus(n, st) {
  if (n !== nonce) return true; // an older attempt
  if (st.status === 'pending') {
    // `received` is shown as soon as it arrives; a `waiting` after it is ignored (stage only moves forward).
    if (st.stage === 'received' && proofStage === 'waiting') setProofStage('received');
    return false;
  }
  stopTimers();
  slimEntry(n);
  const hold = proofStage === 'received' ? Math.max(0, receivedAt + RECEIVED_HOLD_MS - Date.now()) : 0;
  const apply = () => {
    if (n !== nonce) return;
    if (st.status === 'verified' || st.status === 'claimed') {
      setProofStage('verified');
      onVerified(n);
    } else if (st.status === 'consumed') {
      removeEntry();
      init(); // used up meanwhile (share gone, claim cap): the share's status says why
    } else {
      setProofStage('rejected');
      removeEntry();
      rejected(st.reason || PROOF_TEXT.rejected, st.detail);
    }
  };
  if (hold > 0) setTimeout(apply, hold);
  else apply();
  return true;
}

// Server-Sent Events first (instant unlock); fall back to polling on any error.
function watch(n) {
  if (!('EventSource' in window)) return poll(n);
  let settled = false;
  const es = new EventSource(`/api/verifications/${n}/events`);
  eventSource = es;
  es.onmessage = (e) => {
    try {
      settled = handleStatus(n, JSON.parse(e.data)) || settled;
    } catch {}
  };
  es.onerror = () => {
    es.close();
    if (eventSource === es) eventSource = null;
    if (!settled && n === nonce) poll(n);
  };
}

async function poll(n) {
  try {
    if (handleStatus(n, await verificationStatus(n))) return;
  } catch (err) {
    if (n !== nonce) return;
    if (err.status === 403 || err.status === 404) {
      stopTimers();
      removeEntry();
      setProofStage('rejected');
      return rejected(err.message);
    }
  }
  pollTimer = setTimeout(() => poll(n), 2000);
}

function onVerified(n) {
  if (meta?.mode === 'p2p') startDirect(n);
  else revealServer(n);
}

// ---------------------------------------------------------------- resume without a new e-mail (U11, §18.6)

/**
 * Page load with a stored entry: the session's status decides. Returns true when it took over the page (waiting step,
 * resume, server claim), false to show the normal intro (possibly with #resume-btn).
 */
async function restoreEntry(entry, seq) {
  let st;
  try {
    st = await verificationStatus(entry.nonce);
  } catch (err) {
    if (err?.status === 403 || err?.status === 404) removeEntry();
    return false;
  }
  if (seq !== initSeq) return true;
  const direct = meta.mode === 'p2p';
  switch (st.status) {
    case 'pending': {
      if (typeof entry.address !== 'string' || typeof entry.subject !== 'string' || typeof entry.body !== 'string') {
        return false; // slimmed entry: the mail content is gone, a new proof is simpler
      }
      nonce = entry.nonce;
      showWaiting({ address: entry.address, subject: entry.subject, body: entry.body, webmail: entry.webmail }, Date.parse(entry.expiresAt));
      if (st.stage === 'received') setProofStage('received');
      watch(nonce); // a mail already sent still unlocks the page
      return true;
    }
    case 'verified':
      slimEntry(entry.nonce);
      nonce = entry.nonce;
      if (direct) resumeFlow(entry.nonce);
      else revealServer(entry.nonce, { restored: true });
      return true;
    case 'claimed':
      slimEntry(entry.nonce);
      nonce = entry.nonce;
      if (!direct) {
        revealServer(entry.nonce, { restored: true }); // row 2a or the fallback re-claim
        return true;
      }
      // Never automatic: a reload during a transfer must not spend a claim without the recipient asking.
      $('resume-btn').hidden = false;
      return false;
    default:
      removeEntry();
      return false;
  }
}

async function postResume(n) {
  let res;
  try {
    res = await fetch(`/api/verifications/${encodeURIComponent(n)}/resume`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-Share-Client': '2' },
    });
  } catch {
    throw new EngineError('network', { status: 0 });
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new EngineError(body.code || `http_${res.status}`, { message: apiErrorText(body.code, body.error, res.status), status: res.status });
  }
  return body;
}

/** Ends this page's recipient session (its signaling socket closes; the server drops the row). */
async function endRecipientSession() {
  const session = rsession;
  rsession = null;
  rx = null; // events of the ended session are ignored from now on
  clearInterval(rxCountdown);
  if (!session) return;
  try {
    await session.cancel();
  } catch {}
}

const BUSY_RETRY_MS = 500;
const BUSY_WAIT_MS = 5000;
let resuming = false;

/** §18.6 resume flow: capability check, end the old session, POST /resume, then the same nonce joins again. */
async function resumeFlow(n) {
  if (resuming) return;
  resuming = true;
  const seq = initSeq;
  try {
    if (meta?.mode === 'p2p' && !(await directCapable())) return;
    await endRecipientSession();
    if (seq !== initSeq) return;
    loadingPhase = 'resume';
    $('loading-text').textContent = t('rx.resuming');
    show('loading');
    nonce = n;
    let r;
    for (const until = Date.now() + BUSY_WAIT_MS; ; ) {
      try {
        r = await postResume(n);
        break;
      } catch (err) {
        if (err?.code !== 'busy' || Date.now() + BUSY_RETRY_MS > until) throw err;
        await sleep(BUSY_RETRY_MS); // a socket of this session is still closing
      }
    }
    if (seq !== initSeq || n !== nonce) return;
    if (r.mode === 'server') revealServer(n, { restored: true });
    else startDirect(n, { resumed: true });
  } catch (err) {
    if (seq !== initSeq) return;
    if (err?.code === 'busy') return showOtherTab(err.message); // the entry stays
    if (err?.status > 0) {
      removeEntry();
      $('resume-btn').hidden = true;
    }
    $('intro-error').textContent =
      err?.code === 'verification_expired' ? t('rx.proofExpired') : err?.message || ENGINE_MESSAGES.protocol;
    $('intro-error').hidden = false;
    show('intro');
    if (meta?.mode === 'p2p') prepareDirect(seq); // presence poll and hints, as on a normal intro
  } finally {
    resuming = false;
  }
}

// ---------------------------------------------------------------- server mode (and Direct after a fallback)

let fileUrl = null;

/**
 * v4: after a download, the page says where the file went: the browser's downloads, which every desktop browser opens
 * from its toolbar (top right, #dl-arrow points at it) or with a shortcut. A web page cannot open the Finder or the
 * Explorer on a file. Phones: no shortcut and no arrow (the download notice is the system's).
 */
function downloadsKeys() {
  if (platform().mobile) return '';
  const ua = navigator.userAgent;
  const mac = /Macintosh|Mac OS X/.test(ua);
  if (/Firefox\//.test(ua)) return mac ? '⌘⇧Y' : t('rx.keysFirefoxPc');
  if (/Chrome\/|Chromium\/|Edg\//.test(ua)) return mac ? '⌘⇧J' : 'Ctrl+J';
  if (/Safari\//.test(ua)) return '⌥⌘L';
  return '';
}
function showDownloadsHint(keysEl) {
  const keys = downloadsKeys();
  keysEl.textContent = keys ? t('rx.dlKeys', { keys }) : '';
  keysEl.hidden = !keys;
  $('dl-arrow').hidden = platform().mobile;
}
// Server mode: the click on « Télécharger » starts the download; the card then says where the file is.
$('file-download').addEventListener('click', () => {
  setTimeout(() => {
    $('file-download').hidden = true;
    $('file-done').hidden = false;
    showDownloadsHint($('file-keys'));
    $('file-done').focus({ preventScroll: true });
  });
});

async function revealServer(n, { restored = false } = {}) {
  $('loading-text').textContent = t('rx.decrypting');
  loadingPhase = 'decrypt';
  show('loading');
  let k2;
  let head;
  try {
    const r = await claim(n);
    if (r.mode !== 'server' || !r.blob) throw new EngineError('claim_failed');
    k2 = r.k2;
    const payload = await decryptStored({ k1: k1Bytes, k2, shareId, recipient: r.recipient }, r.blob);
    const parsed = parseContainerHead(payload);
    head = parsed.meta;
    const content = payload.subarray(parsed.headLength);
    if (content.length !== head.size) throw new ShareFormatError('bad_container');
    showContent(head, content);
  } catch (err) {
    // A newer container type (AMENDMENT-item §3): not a failure of the share. The session, the stored entry and K1
    // stay (an updated page can still open it within the claim window) and no ack is sent.
    if (err instanceof ShareFormatError && err.code === 'unsupported_type') return showUnsupported();
    const refused = [403, 404, 409, 410].includes(err?.status);
    if (refused && err.status !== 409) removeEntry();
    if (restored && refused) {
      // A stored session that can no longer claim: back to the intro (a new proof).
      removeEntry();
      loadingPhase = 'init';
      return init();
    }
    return rejected(
      err instanceof ShareFormatError ? t('rx.decryptFailed') : err?.message || ENGINE_MESSAGES.protocol,
    );
  }
  forgetK1();
  acknowledge(n, k2, head.type);
}

function showUnsupported() {
  $('unsupported-text').textContent = t('item.unsupported');
  show('unsupported-type');
}

/** The plaintext notice of an item bundle (AMENDMENT-item §2.3), placed after `anchor` in the visible section. */
function showBundleNote(on, anchor) {
  const note = $('bundle-note');
  note.textContent = on ? t('item.bundleNote') : '';
  note.hidden = !on;
  if (on && anchor && note.previousElementSibling !== anchor) anchor.after(note);
}

const ITEM_STRINGS = {
  reveal: t('item.reveal'), hide: t('item.hide'), copy: t('item.copy'), masked: t('item.masked'),
  noLabel: t('item.noLabel'), empty: t('item.empty'),
};

function showContent(head, content) {
  const name = senderLabel();
  $('revealed-title').textContent = name ? t('rx.revealedTitle', { who: name }) : t('rx.revealedAnon');
  $('secret-card').hidden = true;
  $('secret').hidden = true;
  $('copy-secret').hidden = true;
  $('file-card').hidden = true;
  $('item-view').hidden = true;
  showBundleNote(false);
  if (head.type === 'item') {
    // Parsed before anything is shown: a malformed item is `bad_container` (the same copy as an altered link).
    const item = parseItem(content);
    renderItem(document, { name: $('item-name'), icon: $('item-icon'), fields: $('item-fields') }, item, {
      strings: ITEM_STRINGS,
      copy: copyValue,
    });
    $('item-view').hidden = false;
  } else if (head.type === 'file') {
    // Untrusted metadata: sanitized name, never the declared type.
    const name = sanitizeFileName(head.name);
    if (fileUrl) URL.revokeObjectURL(fileUrl);
    fileUrl = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
    $('file-name').textContent = name;
    $('file-size').textContent = formatSize(content.length);
    $('file-download').href = fileUrl;
    $('file-download').download = name;
    $('file-download').hidden = false;
    $('file-done').hidden = true;
    $('file-again').href = fileUrl;
    $('file-again').download = name;
    $('file-card').hidden = false;
    showBundleNote(head.itemBundle === true, $('file-card'));
  } else {
    $('secret').textContent = new TextDecoder().decode(content);
    $('secret-card').hidden = false;
    $('secret').hidden = false;
    $('copy-secret').hidden = false;
  }
  $('revealed-note').textContent = t('rx.confirmingRead');
  show('revealed');
}

/** Read ack (§2.9): only a holder of K1 and K2 can derive the token; the server then deletes the share. */
async function acknowledge(n, k2, type) {
  const keep = t(type === 'file' ? 'rx.keepFile' : type === 'item' ? 'rx.keepItem' : 'rx.keepText');
  let ok = false;
  try {
    const token = b64url(await deriveAckToken(k1Bytes, k2, shareId));
    for (let attempt = 0; ; attempt++) {
      try {
        await postAck(n, token);
        ok = true;
        break;
      } catch (err) {
        const retry = err?.status === 0 || err?.status >= 500;
        if (!retry || attempt >= ACK_RETRY_DELAYS_MS.length) break;
        await sleep(ACK_RETRY_DELAYS_MS[attempt]);
      }
    }
  } catch {}
  removeEntry();
  $('revealed-note').textContent = t(ok ? 'rx.ackOk' : 'rx.ackPending', { keep });
}

// ---------------------------------------------------------------- Direct

const RX_ENDED = new Set(['done', 'closed', 'expired', 'switched']);
const RX_PROGRESS = new Set(['transferring', 'reconnecting', 'finalizing', 'done']);
const RX_CONNECTED = new Set(['claiming', 'confirming', 'ready', 'transferring', 'reconnecting', 'finalizing']);
const DOWNLOAD_URL_LIFETIME_MS = 60_000;

let rsession = null;
let rx = null; // the current reception: its state and what the section shows
let rxSeq = 0;
let rxCountdown = null;
let revokeTimer = null;

async function startDirect(n, { resumed = false } = {}) {
  const seq = ++rxSeq;
  rsession = null;
  rx = {
    seq, nonce: n, state: 'joining', detail: {}, progress: null, quartile: 0, offer: null, accepting: false,
    accepted: false, saveNote: '', error: null, result: null, urlRevoked: false,
  };
  const mine = () => rx?.seq === seq;
  resetDirectSection();
  $('resume-note').hidden = !resumed;
  show('p2p-section');
  renderRx();
  try {
    const session = await startRecipientSession({
      shareId, k1, nonce: n, declaredSize: meta.size, config, sink: sinkPlan,
      on: {
        state: (s, d) => mine() && onRxState(s, d ?? {}),
        progress: (p) => mine() && onRxProgress(p),
        offer: (m) => {
          if (mine()) rx.offer = m;
        },
        error: (e) => {
          if (!mine()) return;
          rx.error = e;
          if ([403, 404, 410].includes(e?.status)) removeEntry(); // the session can no longer be resumed
          renderRx();
        },
        done: (r) => mine() && onRxDone(r),
      },
    });
    if (mine()) rsession = session;
  } catch (err) {
    if (mine()) onRxState('failed', { code: err?.code ?? 'protocol', awaitingFallback: false });
  }
}

function resetDirectSection() {
  clearInterval(rxCountdown);
  $('p2p-countdown').hidden = true;
  $('p2p-offer').hidden = true;
  $('p2p-save').disabled = false;
  $('p2p-progress').hidden = true;
  $('p2p-progress-text').hidden = true;
  $('p2p-path').hidden = true;
  $('p2p-error').hidden = true;
  $('p2p-download').hidden = true;
  $('p2p-done-note').hidden = true;
  $('p2p-retry').hidden = true;
}

function onRxState(s, d) {
  const prev = rx.state;
  rx.state = s;
  rx.detail = d;
  if (s === 'done' || s === 'closed') removeEntry();
  // auth_failed ends the session for good: no frictionless retry with a mangled K1 or behind an active MITM.
  if (s === 'failed' && (d.code === 'auth_failed' || [403, 404, 410].includes(rx.error?.status))) removeEntry();
  if (s !== 'failed') rx.error = null;
  if (s === 'ready') rx.sinkKind = d.sink;
  // Keep the screen on while the transfer can still happen (a sleeping phone freezes this page).
  keepAwake(!RX_ENDED.has(s) && !(s === 'failed' && !d.awaitingFallback));
  if (s !== prev) syncRxCountdown();
  renderRx();
  if (s === 'switched') revealServer(rx.nonce); // same verified session: the claim now returns the stored blob
}

function syncRxCountdown() {
  clearInterval(rxCountdown);
  rxCountdown = null;
  const el = $('p2p-countdown');
  const deadline = rx.state === 'waiting-sender' ? Date.parse(rx.detail.deadline ?? '') : NaN;
  if (!Number.isFinite(deadline)) {
    el.hidden = true;
    return;
  }
  const tick = () => {
    el.textContent = t('rx.timeLeft', { time: mmss(Math.max(0, Math.round((deadline - Date.now()) / 1000))) });
  };
  tick();
  el.hidden = false;
  rxCountdown = setInterval(tick, 1000);
}

const quartileOf = (p) => (p.total > 0 ? Math.floor((Math.min(p.bytes, p.total) * 4) / p.total) * 25 : 100);

function onRxProgress(p) {
  rx.progress = p;
  // The status region is announced: it changes only at 25/50/75/100 %; the detailed line below is not live.
  if (rx.state === 'transferring' && quartileOf(p) > rx.quartile) {
    rx.quartile = quartileOf(p);
    $('p2p-status').textContent = rxStatusText();
  }
  renderRxProgress();
}

function onRxDone(result) {
  rx.result = result;
  forgetK1();
  if (result.content) return showDirectContent(result);
  if (result.url) {
    const name = sanitizeFileName(result.name);
    $('p2p-download').href = result.url;
    $('p2p-download').download = name;
  }
  renderRx();
}

/**
 * A Direct `text` or `item` (r5): the engine kept it in memory and already posted the read ack after the verified final
 * record; it is shown exactly like a server-mode share.
 */
function showDirectContent(result) {
  try {
    showContent({ type: result.type }, result.content);
  } catch {
    return rejected(t('rx.decryptFailed'));
  }
  const keep = t(result.type === 'item' ? 'rx.keepItem' : 'rx.keepText');
  $('revealed-note').textContent = t(result.acked ? 'rx.directReadDone' : 'rx.ackPending', { keep });
}

function revokeDownload() {
  const url = rx?.result?.url;
  if (!url || rx.urlRevoked) return;
  rx.urlRevoked = true;
  URL.revokeObjectURL(url);
  renderRx();
}

function offerName() {
  const o = rx.offer ?? rx.detail;
  return { name: sanitizeFileName(o.name), size: formatSize(Number(o.size) || 0) };
}

function rxStatusText() {
  const { state: s, detail: d, quartile: q } = rx;
  switch (s) {
    case 'joining':
      return t('rx.joining');
    case 'waiting-sender':
      return t(fromApp() ? 'rx.waitingSenderApp' : 'rx.waitingSender');
    case 'connecting':
      return t('rx.connecting');
    case 'claiming':
      return t('rx.claiming');
    case 'confirming':
      return t('rx.confirming');
    case 'ready': {
      const { name, size } = offerName();
      return t('rx.ready', { name, size });
    }
    case 'transferring':
      return q > 0 ? t('rx.transferringPct', { pct: q }) : t('rx.transferring');
    case 'reconnecting':
      return t('rx.reconnecting');
    case 'finalizing':
      return t('rx.finalizing');
    case 'done':
      return t('rx.done');
    case 'failed':
      return d.awaitingFallback
        ? t('rx.failedFallback')
        : t('rx.failed', { reason: withoutDot(messageFor(d.code, rx.error)) });
    case 'switched':
      return t('rx.switched');
    case 'closed':
      return closedText(d.reason);
    case 'expired':
      return t('rx.expiredDirect');
    default:
      return '';
  }
}

const SAVE_NOTES = {
  picker: t('rx.notePicker'),
  sw: t('rx.noteSw'),
  memory: t('rx.noteMemory'),
};

function progressLine(p) {
  const parts = [t('common.of', { done: formatSize(Math.min(p.bytes, p.total)), total: formatSize(p.total) })];
  if (p.rate > 0 && p.bytes < p.total) parts.push(`${formatSize(p.rate)}/s`);
  if (p.rate > 0 && p.eta != null && p.bytes < p.total) parts.push(t('common.eta', { eta: formatDuration(p.eta) }));
  return parts.join(' · ');
}

function renderRxProgress() {
  const p = rx.progress;
  const s = rx.state;
  const shown = Boolean(p) && RX_PROGRESS.has(s);
  const bar = $('p2p-progress');
  bar.hidden = !shown;
  $('p2p-progress-text').hidden = !shown;
  if (shown) {
    bar.max = Math.max(1, p.total);
    bar.value = p.total > 0 ? Math.min(p.bytes, p.total) : 1;
    bar.textContent = `${quartileOf(p)} %`;
    $('p2p-progress-text').textContent = progressLine(p);
  }
  const path = PATH_TEXT[p?.path];
  $('p2p-path').textContent = path ?? '';
  $('p2p-path').hidden = !path || !RX_CONNECTED.has(s);
}

function renderRx() {
  if (!rx) return;
  const { state: s, detail: d } = rx;
  $('p2p-section').dataset.state = s;
  $('p2p-status').textContent = rxStatusText();

  const ready = s === 'ready';
  $('p2p-offer').hidden = !ready;
  if (ready) {
    const { name, size } = offerName();
    $('p2p-save').textContent = t('rx.save', { name, size });
    $('p2p-save').disabled = rx.accepting;
    const note = SAVE_NOTES[d.sink ?? rx.sinkKind] ?? '';
    $('p2p-save-note').textContent = rx.saveNote ? `${rx.saveNote} ${note}` : note;
  }
  renderRxProgress();

  // A file already written in place (picker) or streamed to Downloads (sw) is left incomplete: say so.
  const failed = s === 'failed' && !d.awaitingFallback;
  const incomplete = failed && rx.accepted && rx.sinkKind !== 'memory';
  $('p2p-error').textContent = incomplete ? t('rx.incomplete') : '';
  $('p2p-error').hidden = !incomplete;

  const done = s === 'done';
  const url = rx.result?.url;
  $('p2p-download').hidden = !done || !url || rx.urlRevoked;
  let doneNote = '';
  if (done && rx.result) {
    const kind = rx.result.sink;
    if (url && rx.urlRevoked) doneNote = t('rx.doneUrlExpired');
    else if (url) doneNote = t('rx.doneUrl');
    else if (kind === 'picker') doneNote = t('rx.donePicker');
    else doneNote = t('rx.doneDownloads');
    doneNote += t('rx.doneEnd');
  }
  $('p2p-done-note').textContent = doneNote;
  $('p2p-done-note').hidden = !doneNote;
  // The file went to the browser's downloads (memory sink: started by the page; service worker: streamed there).
  const inDownloads = done && Boolean(rx.result) && rx.result.sink !== 'picker';
  if (inDownloads) showDownloadsHint($('p2p-keys'));
  else $('p2p-keys').hidden = true;
  if (current === 'p2p-section' && !inDownloads) $('dl-arrow').hidden = true;

  // An item bundle holds a plaintext .txt (AMENDMENT-item §2.3): said from the offer to the end of the transfer.
  const bundle = Boolean((rx.offer ?? d)?.itemBundle) && (RX_RECEIVE_STEP.has(s) || done) && s !== 'switched';
  showBundleNote(bundle, $('p2p-offer'));

  $('p2p-retry').hidden = !(s === 'expired' || failed);
  syncView();
}

// ---------------------------------------------------------------- stepper and transfer animation (§18.7, §18.8)

const RX_CONNECT_STEP = new Set(['joining', 'waiting-sender', 'connecting', 'claiming', 'confirming']);
const RX_RECEIVE_STEP = new Set(['ready', 'transferring', 'reconnecting', 'finalizing', 'switched']);
const RX_ANIM = {
  transferring: 'working',
  reconnecting: 'working',
  finalizing: 'working',
  done: 'done',
  failed: 'error',
  closed: 'error',
  expired: 'error',
};

// v4: two steps, « Confirmer par e-mail » then « Afficher » / « Recevoir » (the connection is part of receiving).
function rxStep() {
  const s = rx?.state ?? 'joining';
  if (s === 'done') return { step: 'receive', status: 'done' };
  if (RX_CONNECT_STEP.has(s) || RX_RECEIVE_STEP.has(s)) return { step: 'receive' };
  return { step: 'receive', status: 'error' }; // failed, closed, expired
}

function syncSteps() {
  if (current === 'gone' || current === 'other-tab') return steps.hide(true);
  steps.hide(current === 'loading'); // the spinner stands alone
  let r;
  switch (current) {
    case 'loading':
      r = { step: loadingPhase === 'init' ? 'prove' : 'receive' };
      break;
    case 'waiting':
      r = { step: 'prove' };
      break;
    case 'rejected':
      r = { step: 'prove', status: 'error' };
      break;
    case 'revealed':
      r = { step: 'receive', status: 'done' };
      break;
    case 'unsupported-type':
      r = { step: 'receive', status: 'error' };
      break;
    case 'p2p-section':
      r = rxStep();
      break;
    default:
      r = { step: 'prove' };
  }
  steps.set(r.step, r.status);
}

function syncAnim() {
  if (current === 'loading' && loadingPhase === 'decrypt') return setAnim('working');
  if (current === 'revealed') return setAnim('done');
  if (current === 'p2p-section' && rx) return setAnim(RX_ANIM[rx.state] ?? 'idle');
  setAnim('idle');
}

function syncView() {
  syncSteps();
  syncAnim();
}

$('p2p-save').addEventListener('click', () => {
  const session = rsession;
  if (!session || rx?.state !== 'ready' || rx.accepting) return;
  // accept() first: the save dialog needs the click's user activation (no await before it).
  const opening = session.accept();
  const seq = rx.seq;
  rx.accepting = true;
  rx.saveNote = '';
  $('p2p-save').disabled = true;
  $('p2p-status').focus();
  opening.then(
    () => {
      if (rx?.seq !== seq) return;
      rx.accepting = false;
      rx.accepted = true;
      renderRx();
    },
    (err) => {
      if (rx?.seq !== seq) return;
      rx.accepting = false;
      if (err?.code === 'picker_cancelled') rx.saveNote = ENGINE_MESSAGES.picker_cancelled;
      renderRx(); // other failures arrive as the `failed` state
    },
  );
});

// Memory sink: the only copy lives in this tab; the link stays until 60 s after its last use.
$('p2p-download').addEventListener('click', () => {
  clearTimeout(revokeTimer);
  revokeTimer = setTimeout(revokeDownload, DOWNLOAD_URL_LIFETIME_MS);
});

// A failed or expired Direct attempt: resume without a new e-mail while the stored session allows it (never after
// auth_failed, whose entry is already gone), else a new proof as in 1a.
$('p2p-retry').addEventListener('click', () => {
  const entry = readEntry();
  if (entry) resumeFlow(entry.nonce);
  else init();
});

// ---------------------------------------------------------------- wiring

$('resume-btn').addEventListener('click', () => {
  const entry = readEntry();
  if (entry) resumeFlow(entry.nonce);
  else {
    $('resume-btn').hidden = true;
    startVerification();
  }
});
$('other-tab-retry').addEventListener('click', () => init());
$('prove-btn').addEventListener('click', startVerification);
$('restart-btn').addEventListener('click', startVerification);
$('retry-btn').addEventListener('click', () => init());
$('unsupported-reload').addEventListener('click', () => location.reload());
$('gone-reload').addEventListener('click', () => location.reload());

async function copyFrom(el, btn) {
  const label = (btn.dataset.label ??= btn.textContent);
  try {
    await navigator.clipboard.writeText(el.textContent); // some in-app webviews have no async clipboard
    btn.textContent = t('common.copied');
    announce(t('common.copied'));
  } catch {
    getSelection()?.selectAllChildren(el); // let the user copy it by hand
    btn.textContent = t('common.selected');
    announce(t('common.selected'));
  }
  setTimeout(() => (btn.textContent = label), 1500);
}

/** Item fields: the value lives in item.js, not in the DOM while masked; without a clipboard, the user reveals it. */
async function copyValue(value, btn) {
  const label = (btn.dataset.label ??= btn.textContent);
  try {
    await navigator.clipboard.writeText(value);
    btn.textContent = t('common.copied');
    announce(t('common.copied'));
  } catch {
    btn.textContent = t('common.copyFailed');
    announce(t('common.copyFailed'));
  }
  setTimeout(() => (btn.textContent = label), 1500);
}
$('copy-secret').addEventListener('click', () => copyFrom($('secret'), $('copy-secret')));
document.querySelectorAll('[data-copy]').forEach((btn) => btn.addEventListener('click', () => copyFrom($(btn.dataset.copy), btn)));

init();
