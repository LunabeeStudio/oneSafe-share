// Sender page (oneSafe6_common/share-protocol/SPEC.md §9.9). Two ways to share:
//   Serveur  the content is encrypted here into a share-v2 stored blob and uploaded; read once, then deleted.
//   Direct   a file or a text (r5): the server only gets metadata and K2; the content goes from this tab to the
//            recipient's browser once the recipient has proven their address (p2p/session.js). This tab must stay
//            open until the end.
// K1 never leaves this page except inside the link fragment, which the sender delivers.

import {
  ackCommitment, b64, b64url, encryptStored, MAX_PLAINTEXT_BYTES, newShareKeys, normalizeRecipient, packContainerHead,
} from './crypto.js';
import { formatDateTime, formatDuration, formatSize, formatTime, localizePage, t } from './i18n.js';
import { createServerShare, getConfig } from './p2p/api.js';
import {
  chime, keepAwake, notify, primeSound, requestNotifications, setAttention, setSoundEnabled, soundEnabled,
} from './p2p/attention.js';
import { ENGINE_MESSAGES, EngineError } from './p2p/errors.js';
import { recoverAfterReload, startSenderSession } from './p2p/session.js';
import { platform } from './p2p/sinks.js';
import { createStepper, createTransferAnim, setEmphasis, webmailLink, webmailName } from './ui.js';

localizePage();

const $ = (id) => document.getElementById(id);
const form = $('create-form');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SENDER_KEY = 'oss.sender'; // the sender's name kept by earlier versions (§18.10): removed at page load
const MOBILE_CONFIRM_BYTES = 1024 ** 3; // mobile senders confirm the estimated duration above 1 GiB
const MOBILE_UPLINK_BYTES_PER_S = 10e6 / 8; // 10 Mbit/s, for that estimate only

const DEFAULT_CONFIG = {
  build: '',
  serverMaxBytes: MAX_PLAINTEXT_BYTES,
  serverTtlHours: [1, 2, 4, 8, 12, 24],
  serverDefaultTtlHours: 24,
  p2pTtlHours: [1, 2, 8, 24],
  p2pDefaultTtlHours: 2,
  abuseContact: null,
};
let config = { ...DEFAULT_CONFIG };
let busy = false;

const steps = createStepper($('steps-sender'));
const setAnim = createTransferAnim($('transfer-anim'), $('anim-toggle'));

// ---------------------------------------------------------------- formatting (i18n.js: sizes, durations, dates)

const hourLabel = (h) => (h === 1 ? t('tx.hour1') : h % 24 === 0 && h > 24 ? t('tx.days', { n: h / 24 }) : t('tx.hours', { n: h }));

function showError(msg) {
  const el = $('create-error');
  el.textContent = msg;
  el.hidden = !msg;
  if (!msg) for (const f of document.querySelectorAll('#create-form [aria-invalid]')) f.removeAttribute('aria-invalid');
  syncSteps();
}

/** A refused submit: the alert says why, the field is marked invalid and takes the focus (WCAG 3.3.1, 3.3.3). */
function fail(msg, field) {
  showError(msg);
  if (field) {
    field.setAttribute('aria-invalid', 'true');
    field.focus();
  }
}

function errorText(err) {
  if (err instanceof EngineError) return err.message; // server error by code, or the engine's copy
  if (err?.name === 'NotReadableError' || err?.name === 'NotFoundError') return ENGINE_MESSAGES.file_unreadable;
  if (err?.name === 'ShareFormatError') return t('tx.encryptFailed');
  return t('tx.unexpected');
}

// ---------------------------------------------------------------- configuration

const hoursList = (v, fallback) =>
  Array.isArray(v) && v.length && v.every((h) => Number.isInteger(h) && h > 0) ? v : fallback;

/** Rebuilds a TTL select from the server's options, keeping the current choice when it is still offered. */
function fillSelect(select, hours, preferred) {
  const current = Number(select.value);
  const selected = hours.includes(current) ? current : hours.includes(preferred) ? preferred : hours[0];
  select.replaceChildren(...hours.map((h) => new Option(hourLabel(h), String(h), h === preferred, h === selected)));
}

function abuseNode(contact) {
  if (/^https?:\/\//i.test(contact) || /^[^\s@]+@[^\s@]+$/.test(contact)) {
    const a = document.createElement('a');
    a.textContent = contact;
    if (contact.includes('@') && !/^https?:/i.test(contact)) a.href = `mailto:${contact}`;
    else {
      a.href = contact;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
    }
    return a;
  }
  return document.createTextNode(contact);
}

function applyConfig() {
  const c = config;
  fillSelect(form.elements.ttl, hoursList(c.serverTtlHours, DEFAULT_CONFIG.serverTtlHours), c.serverDefaultTtlHours);
  fillSelect(form.elements.p2pTtl, hoursList(c.p2pTtlHours, DEFAULT_CONFIG.p2pTtlHours), c.p2pDefaultTtlHours);
  if (typeof c.abuseContact === 'string' && c.abuseContact) {
    $('abuse-line').replaceChildren(t('common.abuse'), abuseNode(c.abuseContact));
    $('abuse-line').hidden = false;
  }
  syncForm();
}

// ---------------------------------------------------------------- form

const kind = () => form.elements.kind.value;
const selectedFile = () => form.elements.file.files[0] || null;
const serverMax = () => (Number.isSafeInteger(config.serverMaxBytes) ? config.serverMaxBytes : MAX_PLAINTEXT_BYTES);
/** Direct is always offered by the service; it needs WebRTC on this side (Tor Browser, WebRTC disabled, some webviews have none). */
const directAvailable = () => typeof RTCPeerConnection === 'function';
/** Over 25 MiB without Direct: the refusal says why (this browser is missing WebRTC). */
const tooBigText = (size) => `${t('tx.tooBig', { size: formatSize(size) })} ${ENGINE_MESSAGES.unsupported}`;
/** 'p2p' only with Direct available and chosen (a file or, r5, a text). */
const mode = () => (directAvailable() && form.elements.mode.value === 'p2p' ? 'p2p' : 'server');
const idleLabel = () => (mode() === 'p2p' ? t('tx.createDirect') : t('tx.createServer'));

let modeForced = false; // Direct was selected because of the file size, not by the user
function syncForm() {
  const isFile = kind() === 'file';
  const file = isFile ? selectedFile() : null;
  const tooBig = Boolean(file && file.size > serverMax());
  const direct = directAvailable();
  const serverRadio = form.querySelector('input[name="mode"][value="server"]');
  const directRadio = form.querySelector('input[name="mode"][value="p2p"]');
  $('text-field').hidden = isFile;
  $('file-field').hidden = !isFile;
  $('mode-field').hidden = !direct;
  if (direct && tooBig) {
    if (!directRadio.checked) {
      directRadio.checked = true;
      modeForced = true;
    }
    serverRadio.disabled = true;
  } else {
    serverRadio.disabled = false;
    if (modeForced) serverRadio.checked = true;
    modeForced = false;
  }
  $('mode-locked').hidden = !(isFile && direct && tooBig);
  // Phone (app.css): the options show their titles only, the chosen one's help line sits under them. Decorative
  // copy of the visible option text (aria-hidden): screen readers read the hint inside each option.
  $('mode-hint').textContent = form.querySelector('input[name="mode"]:checked')?.closest('.choice')?.querySelector('.fine')?.textContent ?? '';
  const isDirect = mode() === 'p2p';
  $('ttl-field').hidden = isDirect;
  $('p2p-ttl-field').hidden = !isDirect;
  $('file-limit').textContent = direct ? t('tx.fileLimitDirect') : t('tx.fileLimit');
  if (!busy) $('create-label').textContent = idleLabel();
  syncSteps();
}

form.querySelectorAll('input[name="kind"]').forEach((r) =>
  r.addEventListener('change', () => {
    showError('');
    syncForm();
  }),
);
form.querySelectorAll('input[name="mode"]').forEach((r) =>
  r.addEventListener('change', () => {
    modeForced = false;
    showError('');
    syncForm();
  }),
);
form.elements.file.addEventListener('change', () => {
  const f = selectedFile();
  $('file-info').textContent = f ? formatSize(f.size) : ''; // the file input already shows the name
  showError('');
  syncForm();
  if (f && f.size > serverMax() && !directAvailable()) showError(tooBigText(f.size));
});

// Pre-check the recipient domain as soon as the address is typed: refusal
// (no DMARC) or warning (provider not known to DKIM-sign its mail).
let checkSeq = 0;
async function checkRecipient() {
  const email = normalizeRecipient(form.elements.recipient.value || '');
  const el = $('recipient-warning');
  const seq = ++checkSeq;
  if (!EMAIL_RE.test(email)) {
    el.hidden = true;
    return;
  }
  try {
    const res = await fetch(`/api/eligibility?email=${encodeURIComponent(email)}`);
    const body = await res.json();
    if (seq !== checkSeq) return; // a newer check is in flight
    const msg = body.ok ? body.warning : body.reason;
    el.textContent = msg || '';
    el.classList.toggle('blocking', !body.ok);
    el.setAttribute('role', body.ok ? 'status' : 'alert'); // a refusal interrupts, a warning waits its turn
    if (msg && !body.ok) form.elements.recipient.setAttribute('aria-invalid', 'true');
    else form.elements.recipient.removeAttribute('aria-invalid');
    el.hidden = !msg;
  } catch {
    el.hidden = true;
  }
}
form.elements.recipient.addEventListener('change', checkRecipient);
form.elements.recipient.addEventListener('blur', checkRecipient);

// aria-disabled, not disabled: a disabled button drops the keyboard focus to <body>. The submit handler already
// ignores a second submit while busy, and the live region tells a screen-reader user what is happening.
function setBusy(label) {
  busy = true;
  $('create-btn').setAttribute('aria-disabled', 'true');
  $('create-label').textContent = label;
  $('create-live').textContent = label;
}
function setIdle() {
  busy = false;
  $('create-btn').removeAttribute('aria-disabled');
  $('create-label').textContent = idleLabel();
  $('create-live').textContent = '';
}

// The form no longer asks for the sender's name (§18.10): a name an earlier version kept in this browser is removed,
// so it does not linger. Guarded: without storage there is nothing to remove.
function forgetSenderName() {
  try {
    localStorage.removeItem(SENDER_KEY);
  } catch {
    // storage unavailable: nothing was kept
  }
}

// Why the recipient's address, and why the sender sends the link: "Pourquoi ?" shows or hides the detail under it
// (a disclosure button: keyboard, touch and screen readers alike). While it is open, Escape closes it from anywhere on
// the page (Safari does not focus a clicked button) and puts the focus back on the button, unless another field has it.
const whyBtn = $('recipient-why-btn');
function closeWhyOnEscape(e) {
  if (e.key !== 'Escape') return;
  setWhyOpen(false);
  const active = document.activeElement;
  if (!active || active === document.body || active === whyBtn) whyBtn.focus();
}
function setWhyOpen(open) {
  whyBtn.setAttribute('aria-expanded', String(open));
  $('recipient-why-more').hidden = !open;
  if (open) document.addEventListener('keydown', closeWhyOnEscape);
  else document.removeEventListener('keydown', closeWhyOnEscape);
}
whyBtn.addEventListener('click', () => setWhyOpen(whyBtn.getAttribute('aria-expanded') !== 'true'));

function resetForm() {
  form.reset();
  modeForced = false;
  setWhyOpen(false); // the form is hidden once a share is created: nothing left open behind it
  $('file-info').textContent = '';
  syncForm();
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  if (busy) return;
  const m = mode();
  // Inside the user gesture, before any await: the end-of-transfer chime needs a resumed AudioContext.
  if (m === 'p2p') primeSound();
  submit(m);
});
// Typing or choosing a file answers the error that marked the field.
form.addEventListener('input', (e) => e.target.removeAttribute?.('aria-invalid'));

function submit(m) {
  showError('');
  const data = new FormData(form);
  const k = kind();
  const secret = String(data.get('secret') || '');
  const file = selectedFile(); // kept: form.reset() below empties the input
  const recipientTyped = String(data.get('recipient') || '').trim();
  const recipient = normalizeRecipient(data.get('recipient') || '');
  if (k === 'text' && !secret.trim()) return fail(t('tx.enterText'), form.elements.secret);
  if (k === 'file' && !file) return fail(t('tx.chooseFile'), form.elements.file);
  if (m === 'server' && k === 'file' && file.size > serverMax()) return fail(tooBigText(file.size), form.elements.file);
  // Direct text (r5): the recipient keeps it in memory, under the server-mode limit (SPEC §3.6).
  if (m === 'p2p' && k === 'text' && new TextEncoder().encode(secret).length > serverMax()) {
    return showError(t('tx.textTooLong'));
  }
  if (!EMAIL_RE.test(recipient)) return fail(t('tx.badRecipient'), form.elements.recipient);
  if (m === 'server') {
    return createServer({ k, secret, file, recipient, recipientTyped, ttlHours: Number(data.get('ttl')) });
  }

  if (direct && !TERMINAL.has(direct.state)) {
    return showError(t('tx.directRunning'));
  }
  if (k === 'file' && platform().mobile && file.size > MOBILE_CONFIRM_BYTES) {
    const eta = formatDuration(file.size / MOBILE_UPLINK_BYTES_PER_S);
    const ok = confirm(t('tx.mobileConfirm', { size: formatSize(file.size), eta }));
    if (!ok) return;
  }
  return createDirect({
    file: k === 'file' ? file : undefined, text: k === 'text' ? secret : undefined, recipient, recipientTyped,
    ttlHours: Number(data.get('p2pTtl')),
  });
}

// ---------------------------------------------------------------- server mode

async function createServer({ k, secret, file, recipient, recipientTyped, ttlHours }) {
  setBusy(t('tx.encrypting'));
  setAnim('working');
  $('create-progress-box').hidden = false;
  let created = false;
  try {
    let payload;
    let size;
    if (k === 'file') {
      size = file.size;
      payload = new Blob([packContainerHead({ type: 'file', name: file.name, mime: file.type, size }), file]);
    } else {
      const bytes = new TextEncoder().encode(secret);
      size = bytes.length;
      if (size > serverMax()) return showError(t('tx.textTooLong'));
      payload = new Blob([packContainerHead({ type: 'text', size }), bytes]);
    }
    const { shareId, k1, k2 } = newShareKeys();
    const blob = await encryptStored({ k1, k2, shareId, recipient }, payload);
    const ackCommit = b64(await ackCommitment(k1, k2, shareId));
    setBusy(t('tx.sending'));
    const body = await createServerShare(
      {
        mode: 'server',
        shareId,
        recipientEmail: recipient,
        k2: b64(k2), // K1 stays here: it only goes into the link fragment.
        ackCommit,
        ttlHours,
        declaredSize: size,
      },
      blob,
    );
    resetForm();
    showCreated({
      isDirect: false, link: `${location.origin}/s/${shareId}#${b64url(k1)}`, recipient, recipientTyped,
      expiresAt: body.expiresAt, warning: body.warning,
    });
    created = true;
  } catch (err) {
    showError(errorText(err));
  } finally {
    $('create-progress-box').hidden = true;
    setAnim(created ? 'done' : 'idle');
    setIdle();
  }
}

// ---------------------------------------------------------------- Direct mode

const TERMINAL = new Set(['done', 'fallback-done', 'closed']);
const CONNECTED = new Set(['awaiting-accept', 'transferring', 'reconnecting', 'finalizing']);
const PROGRESS_STATES = new Set(['transferring', 'reconnecting', 'finalizing', 'done']);
const FALLBACK_NOTE = t('tx.fallbackNote');
const CLOSED_TEXT = {
  sender_stop: t('tx.closedStop'),
  sender_bye: t('tx.closedBye'),
  sender_reload: t('tx.closedReload'),
  expired: t('tx.closedExpired'),
  sender_offline: t('tx.closedOffline'),
  operator: t('tx.closedOperator'),
  claims_exhausted: t('tx.closedClaims'),
  replaced: t('tx.closedReplaced'),
  not_found: t('tx.closedNotFound'),
};
const VERIFICATION_TEXT = {
  pending: t('tx.verifPending'),
  verified: t('tx.verifVerified'),
  expired: t('tx.verifExpired'),
};
const MAX_ATTEMPTS_SHOWN = 6;

// r5: a Direct text says "Texte" where a file says "Fichier" (i18n `…Text` variants).
const TEXT_VARIANTS = {
  'tx.notifyTransmitted': 'tx.notifyTransmittedText',
  'tx.notifyDelivered': 'tx.notifyDeliveredText',
  'tx.titleDelivered': 'tx.titleDeliveredText',
  'tx.titleUploaded': 'tx.titleUploadedText',
  'tx.awaitingAccept': 'tx.awaitingAcceptText',
  'tx.finalizing': 'tx.finalizingText',
  'tx.doneUnacked': 'tx.doneUnackedText',
  'tx.done': 'tx.doneText',
  'tx.fallbackDone': 'tx.fallbackDoneText',
};
const tk = (key) => t((direct?.kind === 'text' && TEXT_VARIANTS[key]) || key);

/** The Direct share of this tab (one at a time): its session and what the card shows. */
let direct = null;
let directSeq = 0;

async function createDirect({ file, text, recipient, recipientTyped, ttlHours }) {
  setBusy(t('tx.creating'));
  const seq = ++directSeq;
  direct = { seq, kind: text === undefined ? 'file' : 'text', session: null, state: 'creating', detail: {}, progress: null, quartile: 0, pct: -1, error: null, note: '', actionError: '' };
  const mine = () => direct?.seq === seq;
  let session;
  try {
    session = await startSenderSession({
      file, text, recipient, ttlHours, config,
      on: {
        state: (s, d) => mine() && onDirectState(s, d ?? {}),
        progress: (p) => mine() && onDirectProgress(p),
        verification: (v) => mine() && onVerification(v),
        error: (e) => mine() && onDirectError(e),
      },
    });
  } catch (err) {
    if (mine()) direct = null;
    showError(errorText(err));
    setIdle();
    return;
  }
  if (!mine()) return;
  direct.session = session;
  setIdle();
  resetForm();
  resetDirectCard();
  showCreated({
    isDirect: true, link: session.link, recipient, recipientTyped, expiresAt: session.expiresAt,
    warning: session.warning,
  });
  keepAwake(true);
  renderDirect();
}

function onDirectState(s, d) {
  const prev = direct.state;
  direct.state = s;
  direct.detail = d;
  if (s !== 'failed' && s !== 'uploading') direct.actionError = '';
  if (s !== 'failed') direct.error = null;
  if (s === 'connecting' && !CONNECTED.has(prev) && prev !== 'connecting') {
    direct.progress = null; // a new recipient session: a fresh transfer
    direct.quartile = 0;
    direct.pct = -1;
  }
  if (s !== prev) attentionFor(s, d);
  // A final failure without a fallback: nothing will happen on this page any more.
  if (TERMINAL.has(s) || (s === 'failed' && d.final && !d.canFallback)) keepAwake(false);
  renderDirect();
}

/** Title/favicon badge while the tab is hidden, chime and notification on the moments that need the sender. */
function attentionFor(s, d) {
  if (s === 'waiting') setAttention({ badge: 'none' });
  else if (s === 'offline') setAttention({ title: t('tx.titleOffline'), badge: 'error' });
  else if (s === 'awaiting-accept') setAttention({ title: t('tx.titleConnected'), badge: 'action' });
  else if (s === 'done') {
    chime('done');
    notify(d.acked === false ? tk('tx.notifyTransmitted') : tk('tx.notifyDelivered'));
    setAttention({ title: tk('tx.titleDelivered'), badge: 'done' });
  } else if (s === 'fallback-done') {
    chime('done');
    setAttention({ title: tk('tx.titleUploaded'), badge: 'done' });
  } else if (s === 'failed') {
    chime('error');
    notify(t('tx.notifyFailed'));
    setAttention({ title: t('tx.titleFailed'), badge: 'error' });
  } else if (s === 'closed') {
    if (d.reason === 'sender_stop') {
      setAttention({ badge: 'none' });
    } else {
      chime('error');
      setAttention({ title: t('tx.titleClosed'), badge: 'error' });
    }
  }
}

const quartileOf = (p) => (p.total > 0 ? Math.floor((Math.min(p.bytes, p.total) * 4) / p.total) * 25 : 100);

function onDirectProgress(p) {
  direct.progress = p;
  if (direct.state === 'transferring') {
    const pct = p.total > 0 ? Math.floor((Math.min(p.bytes, p.total) * 100) / p.total) : 100;
    if (pct !== direct.pct) {
      direct.pct = pct;
      setAttention({ title: t('tx.titlePct', { pct }), badge: 'action' });
    }
    // The status region is announced: only at 25/50/75/100 %, the detailed line is not live.
    const q = quartileOf(p);
    if (q > direct.quartile) {
      direct.quartile = q;
      const statusText = directStatusText();
  if ($('p2p-status').textContent !== statusText) $('p2p-status').textContent = statusText; // an identical rewrite would be re-announced
    }
  }
  renderDirectProgress();
}

function onVerification(v) {
  // Stepper: "destinataire vérifié" while the page still waits for the recipient's connection.
  if (direct) {
    direct.verifiedSeen = v.status === 'verified';
    syncSteps();
  }
  const text =
    v.status === 'rejected'
      ? t('tx.verifRejected', { reason: v.reason || t('tx.verifRejectedDefault') })
      : VERIFICATION_TEXT[v.status];
  if (!text) return;
  const now = new Date();
  const time = document.createElement('time');
  time.dateTime = now.toISOString();
  time.textContent = formatTime(now);
  const li = document.createElement('li');
  li.append(time, text);
  const list = $('p2p-attempts');
  list.prepend(li);
  while (list.children.length > MAX_ATTEMPTS_SHOWN) list.lastElementChild.remove();
  $('p2p-activity').hidden = false;
  if (v.status === 'verified') {
    chime('ready');
    notify(t('tx.notifyVerified'));
    setAttention({ title: t('tx.titleVerified'), badge: 'action' });
  }
}

function onDirectError(e) {
  if (e?.fatal === false) direct.note = e.message; // e.g. a newer server: reload after the transfer
  else direct.error = e;
  renderDirect();
}

function failureText(code, err) {
  return ENGINE_MESSAGES[code] ?? (err instanceof EngineError ? err.message : ENGINE_MESSAGES.protocol);
}

function directStatusText() {
  const { state: s, detail: d, quartile: q } = direct;
  switch (s) {
    case 'creating':
      return t('tx.creating');
    case 'waiting':
      return t('tx.waiting');
    case 'offline':
      return t('tx.offline');
    case 'connecting':
      return t('tx.connecting');
    case 'awaiting-accept':
      return tk('tx.awaitingAccept');
    case 'transferring':
      return q > 0 ? t('tx.transferringPct', { pct: q }) : t('tx.transferring');
    case 'reconnecting':
      return t('tx.reconnecting');
    case 'finalizing':
      return tk('tx.finalizing');
    case 'done':
      return d.acked === false ? tk('tx.doneUnacked') : tk('tx.done');
    case 'failed':
      return d.code === 'auth_failed' ? t('tx.failedAuth') : t('tx.failed');
    case 'uploading':
      return t('tx.uploading');
    case 'fallback-done':
      return tk('tx.fallbackDone');
    case 'closed':
      return CLOSED_TEXT[d.reason] ?? t('tx.closed');
    default:
      return '';
  }
}

function progressLine(p) {
  const parts = [t('common.of', { done: formatSize(Math.min(p.bytes, p.total)), total: formatSize(p.total) })];
  if (p.rate > 0 && p.bytes < p.total) parts.push(`${formatSize(p.rate)}/s`);
  if (p.rate > 0 && p.eta != null && p.bytes < p.total) parts.push(t('common.eta', { eta: formatDuration(p.eta) }));
  return parts.join(' · ');
}

const PATH_TEXT = {
  direct: t('common.pathDirect'),
  relay: t('common.pathRelay'),
};

function renderDirectProgress() {
  const p = direct.progress;
  const s = direct.state;
  const shown = Boolean(p) && PROGRESS_STATES.has(s) && !(s === 'done' && p.bytes < p.total);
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
  $('p2p-path').hidden = !path || !(CONNECTED.has(s) || s === 'done');
}

/** A view change can hide the control that had the focus (stop, copy, webmail): move it to the title, never to <body>. */
function rescueFocus() {
  const a = document.activeElement;
  if (a && a !== document.body && a.getClientRects().length) return;
  if (!$('created').hidden) $('created-title').focus({ preventScroll: true });
}

function renderDirect() {
  if (!direct) return;
  const hadFocus = $('created').contains(document.activeElement);
  const { state: s, detail: d, session } = direct;
  const live = !TERMINAL.has(s);
  $('p2p-card').dataset.state = s;
  $('p2p-status').textContent = directStatusText();
  renderDirectProgress();

  const failed = s === 'failed';
  const authFailed = failed && d.code === 'auth_failed';
  const canFallback = failed && Boolean(session?.canFallback());
  let error = direct.actionError;
  if (!error && failed) {
    error = authFailed ? t('tx.checkLink') : failureText(d.code, direct.error);
  }
  $('p2p-error').textContent = error;
  $('p2p-error').hidden = !error;
  $('p2p-failed').hidden = !failed || authFailed;
  $('p2p-fallback').hidden = !canFallback;
  // `final`: signaling ended for good, no recipient can reach this page any more.
  $('p2p-failed-note').textContent = d.final
    ? canFallback
      ? t('tx.finalFallback')
      : t('tx.finalNoFallback')
    : canFallback
      ? FALLBACK_NOTE
      : t('tx.retryOpen');

  $('p2p-note').textContent = live ? direct.note : '';
  $('p2p-note').hidden = !live || !direct.note;
  $('p2p-live').hidden = !live;
  $('p2p-stop').hidden = !live || s === 'creating' || s === 'uploading';
  // The link stops working once the share is over (a fallback keeps it working, in server mode).
  const linkDead = s === 'done' || s === 'closed';
  $('mailto-link').hidden = linkDead;
  syncSenderWebmail();
  $('share-link').hidden = linkDead || !canWebShare();
  if (linkDead) $('p2p-comeback').hidden = true;
  const phase = DIRECT_PHASE[s] ?? 'live';
  $('created').dataset.phase = phase;
  $('created-title').textContent = directTitle(s, phase);
  syncNewShare();
  setAnim(DIRECT_ANIM[s] ?? 'idle');
  syncSteps();
  if (hadFocus) requestAnimationFrame(rescueFocus);
}

/**
 * v4 link view: `live` shows the link to send, `moving` says to keep the page open, `end` and `failed` keep the
 * status and the next action only (app.css hides the rest by data-phase).
 */
const DIRECT_PHASE = {
  creating: 'live',
  waiting: 'live',
  offline: 'live',
  connecting: 'moving',
  'awaiting-accept': 'moving',
  transferring: 'moving',
  reconnecting: 'moving',
  finalizing: 'moving',
  uploading: 'moving',
  done: 'end',
  'fallback-done': 'end',
  closed: 'end',
  failed: 'failed',
};
/** The tab titles name the outcome ("Fichier remis · oneSafe Share"): the page title is their first part. */
const headOf = (title) => title.split(' · ')[0];
function directTitle(s, phase) {
  if (phase === 'live') return t('tx.readyDirect');
  if (phase === 'moving') return t('tx.headMoving');
  if (s === 'done') return headOf(tk('tx.titleDelivered'));
  if (s === 'fallback-done') return headOf(tk('tx.titleUploaded'));
  if (s === 'closed') return headOf(t('tx.titleClosed'));
  return headOf(t('tx.titleFailed'));
}

const DIRECT_ANIM = {
  'awaiting-accept': 'working',
  transferring: 'working',
  reconnecting: 'working',
  finalizing: 'working',
  uploading: 'working',
  done: 'done',
  'fallback-done': 'done',
  failed: 'error',
  closed: 'error',
};

// ---------------------------------------------------------------- stepper (§18.8)

let createdDirect = false;
let lastDirectStep = 'send-link'; // the step a `closed` share marks in error

function directStep() {
  const { state: s, verifiedSeen } = direct ?? {};
  switch (s) {
    case 'waiting':
    case 'offline':
      return { step: verifiedSeen ? 'transfer' : 'send-link' };
    case 'connecting':
    case 'awaiting-accept':
    case 'transferring':
    case 'reconnecting':
    case 'finalizing':
    case 'uploading':
      return { step: 'transfer' };
    case 'done':
      return { step: 'done', status: 'done' };
    case 'fallback-done': // the file is on the server, the recipient has not received it yet
      return { step: 'transfer', status: 'done', sr: t('tx.uploadedSr') };
    case 'failed':
      return { step: 'transfer', status: 'error' };
    case 'closed':
      return { step: lastDirectStep, status: 'error' };
    default:
      return { step: 'send-link' };
  }
}

function syncSteps() {
  // The compose view tells the whole story on the left instead (#story): no step list there.
  steps.hide($('created').hidden);
  if ($('created').hidden) {
    steps.setDirect(mode() === 'p2p');
    steps.set('create', $('create-error').hidden ? 'current' : 'error');
    return;
  }
  steps.setDirect(createdDirect);
  if (!createdDirect) return steps.set('send-link'); // no live view in server mode
  const { step, status, sr } = directStep();
  if (direct?.state !== 'closed') lastDirectStep = step;
  steps.set(step, status, sr);
}

function resetDirectCard() {
  $('p2p-attempts').replaceChildren();
  $('p2p-activity').hidden = true;
  $('p2p-error').hidden = true;
  $('p2p-note').hidden = true;
  $('p2p-progress').hidden = true;
  $('p2p-progress-text').hidden = true;
  $('p2p-path').hidden = true;
  $('p2p-failed').hidden = true;
  $('p2p-stop').removeAttribute('aria-disabled');
  $('p2p-fallback').removeAttribute('aria-disabled');
}

/** One live Direct share per tab: while it runs, "Nouveau partage" opens a new tab instead of replacing this page. */
function syncNewShare() {
  const live = Boolean(direct) && !TERMINAL.has(direct.state);
  $('new-share').hidden = live;
  $('new-share-tab').hidden = !live;
}

$('p2p-stop').addEventListener('click', async () => {
  const session = direct?.session;
  if ($('p2p-stop').hasAttribute('aria-disabled') || !session || TERMINAL.has(direct.state)) return;
  if (!confirm(t('tx.confirmStop'))) return;
  $('p2p-stop').setAttribute('aria-disabled', 'true'); // not `disabled`: that would drop the focus to <body>
  try {
    await session.stop();
  } finally {
    $('p2p-stop').removeAttribute('aria-disabled');
  }
});

$('p2p-fallback').addEventListener('click', async () => {
  const session = direct?.session;
  if ($('p2p-fallback').hasAttribute('aria-disabled') || !session?.canFallback()) return;
  $('p2p-fallback').setAttribute('aria-disabled', 'true');
  direct.actionError = '';
  try {
    await session.fallbackToServer();
  } catch (err) {
    if (direct?.session === session) {
      direct.actionError = errorText(err);
      renderDirect();
    }
  } finally {
    $('p2p-fallback').removeAttribute('aria-disabled');
  }
});

$('p2p-sound').checked = soundEnabled();
$('p2p-sound').addEventListener('change', () => {
  const on = $('p2p-sound').checked;
  setSoundEnabled(on);
  if (on) {
    primeSound();
    chime('ready'); // a preview, so the sender knows what to listen for
  }
});

function syncNotifyButton() {
  const btn = $('p2p-notify');
  if (typeof Notification === 'undefined' || Notification.permission === 'denied') {
    btn.hidden = true;
    return;
  }
  btn.hidden = false;
  const granted = Notification.permission === 'granted';
  btn.disabled = granted;
  btn.textContent = granted ? t('tx.notifyOn') : t('tx.notifyAsk');
}
$('p2p-notify').addEventListener('click', async () => {
  await requestNotifications();
  syncNotifyButton();
});

// ---------------------------------------------------------------- link ready (both modes)

const canWebShare = () => platform().mobile && typeof navigator.share === 'function';
let sharePayload = null;

function showCreated({ isDirect, link, recipient, recipientTyped, expiresAt, warning }) {
  form.hidden = true;
  $('compose').hidden = true;
  createdDirect = isDirect;
  lastDirectStep = 'send-link';
  $('reload-warning').hidden = true;
  $('recipient-warning').hidden = true;
  $('created').hidden = false;
  $('created').dataset.phase = isDirect ? 'live' : 'server';
  $('created-title').textContent = isDirect ? t('tx.readyDirect') : t('tx.ready');
  $('created-recipient').textContent = recipient;
  $('created-link').textContent = link;
  $('created-expiry').textContent = formatDateTime(expiresAt);
  $('created-expiry-extra').textContent = ''; // v4: the lead already says the page must stay open
  $('created-warning').textContent = warning || '';
  $('created-warning').hidden = !warning;
  $('p2p-comeback').hidden = true;
  $('p2p-card').hidden = !isDirect;
  if (isDirect) {
    $('p2p-awake').textContent = platform().mobile ? t('tx.awakeMobile') : t('tx.awakeDesktop');
    syncNotifyButton();
  }

  // The invitation is written in the sender's page language (the recipient's is unknown here), in the first person:
  // it leaves from the sender's own mailbox or app.
  const subject = t('tx.mailSubject');
  const proof = t('tx.mailProof', { recipient });
  const open = t('tx.mailOpen', { link });
  const text = `${t(isDirect ? 'tx.mailDirect' : 'tx.mailServer')}\n\n${open}\n\n${proof}`;
  $('mailto-link').href = `mailto:${encodeURIComponent(recipient)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(text)}`;
  $('mailto-link').hidden = false;
  showSenderWebmail({ to: recipientTyped || recipient, subject, body: text });
  // Web Share first on mobile (a messaging app is often closer at hand than the mail client).
  sharePayload = { title: subject, text: text.replace(`\n\n${open}`, ''), url: link };
  $('share-link').hidden = !canWebShare();
  syncNewShare();
  syncSteps();
  if (!isDirect) setAnim('done');
  $('created-title').focus();
}

// ---------------------------------------------------------------- webmail link for the sender (U1, §18.2)

// v4: Gmail beside the mail app, for every share (most senders write from a webmail; the mail app button stays for
// the others). The form no longer asks for the sender's e-mail, so there is no provider hint to choose from.
let senderWebmail = null; // the link shown for the current share, or null

function showSenderWebmail(fields) {
  senderWebmail = webmailLink('gmail', t('tx.sendWith', { provider: webmailName('gmail') }), fields);
  $('sender-webmail').replaceChildren(...(senderWebmail ? [senderWebmail] : []));
  syncSenderWebmail();
}

/** Shown and hidden with #mailto-link; desktop: the hinted webmail is primary, mobile: the mail app stays primary. */
function syncSenderWebmail() {
  const box = $('sender-webmail');
  const mailto = $('mailto-link');
  box.hidden = !senderWebmail || mailto.hidden;
  const webmailFirst = Boolean(senderWebmail) && !platform().mobile;
  if (senderWebmail) setEmphasis(senderWebmail, webmailFirst);
  setEmphasis(mailto, !webmailFirst);
  // Primary first; moved only when needed (moving a node drops its focus).
  const container = $('sender-mail-actions');
  const first = webmailFirst ? box : mailto;
  if (container.firstElementChild !== first) container.prepend(first);
}

$('sender-webmail').addEventListener('click', (e) => {
  if (e.target instanceof Element && e.target.closest('a')) {
    afterLinkSent();
  }
});

/** On mobile, the sender leaves for the mail or messaging app: remind them to come back (the file leaves from here). */
function afterLinkSent() {
  if (direct && !TERMINAL.has(direct.state) && platform().mobile) $('p2p-comeback').hidden = false;
}

$('share-link').addEventListener('click', async () => {
  if (!sharePayload) return;
  try {
    await navigator.share(sharePayload);
  } catch (err) {
    if (err?.name === 'AbortError') return; // the sheet was dismissed
  }
  afterLinkSent();
});

$('mailto-link').addEventListener('click', () => {
  // Firefox fires beforeunload on a mailto: navigation; the page is not actually left.
  if (direct?.session && !TERMINAL.has(direct.state)) direct.session.suppressUnloadGuard();
  afterLinkSent();
});

/** The button label changes under the user's focus: say it in a live region too (emptied first so a repeat is heard). */
function announceCopy(msg) {
  const s = $('copy-status');
  s.textContent = '';
  setTimeout(() => (s.textContent = msg), 60);
  setTimeout(() => (s.textContent = ''), 3000);
}
const COPY_LABEL = $('copy-label').textContent; // "Copier le lien", already in the page language
$('copy-link').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText($('created-link').textContent);
    $('copy-label').textContent = t('common.copied');
    announceCopy(t('common.copied'));
  } catch {
    getSelection()?.selectAllChildren($('created-link')); // let the user copy it by hand
    $('copy-label').textContent = t('common.selected');
    announceCopy(t('common.selected'));
  }
  setTimeout(() => ($('copy-label').textContent = COPY_LABEL), 1500);
});

$('new-share').addEventListener('click', () => {
  if (direct && !TERMINAL.has(direct.state)) return; // the "new tab" link is shown instead
  direct = null;
  sharePayload = null;
  senderWebmail = null;
  $('sender-webmail').replaceChildren();
  setAnim('idle');
  setAttention({ badge: 'none' });
  keepAwake(false);
  $('created').hidden = true;
  $('created-link').textContent = '';
  $('p2p-card').hidden = true;
  resetDirectCard();
  form.hidden = false;
  $('compose').hidden = false;
  showError(''); // after the form is back: the stepper returns to "Créer"
  $('hero-title').focus();
});

// ---------------------------------------------------------------- page load

// A Direct share left by a reload or a closed tab: it is cancelled (its link no longer works), say so.
function showReloadWarning(email) {
  $('reload-text').textContent = email ? t('tx.reloadCancelledFor', { email }) : t('tx.reloadCancelled');
  $('reload-recreate').textContent = email ? t('tx.recreateFor', { email }) : t('tx.recreate');
  $('reload-recreate').dataset.email = email || '';
  $('reload-warning').hidden = false;
}
$('reload-recreate').addEventListener('click', () => {
  const email = $('reload-recreate').dataset.email;
  if (email) form.elements.recipient.value = email;
  form.elements.kind.value = 'file';
  if (directAvailable()) form.elements.mode.value = 'p2p';
  $('reload-warning').hidden = true;
  syncForm();
  checkRecipient();
  form.elements.file.focus();
});

forgetSenderName();
syncForm();
getConfig()
  .then((c) => {
    config = { ...DEFAULT_CONFIG, ...c };
  })
  .catch(() => {
    // no config: server mode only, as before Direct existed
  })
  .finally(applyConfig);
recoverAfterReload()
  .then((r) => {
    if (r?.cancelled && form.hidden === false) showReloadWarning(r.recipient);
  })
  .catch(() => {});
