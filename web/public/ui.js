// Small UI helpers shared by the sender (create.js) and recipient (receive.js) pages (oneSafe6_common/share-protocol/SPEC.md §18).
// No network, no storage, no inline styles: state is expressed with `hidden`, classes and data-* attributes only.

import { t } from './i18n.js';

// ---------------------------------------------------------------- U1 webmail compose links (§18.2)

const enc = encodeURIComponent;
const COMPOSE = {
  gmail: (to, su, body) => `https://mail.google.com/mail/?view=cm&fs=1&to=${enc(to)}&su=${enc(su)}&body=${enc(body)}`,
  outlook: (to, su, body) =>
    `https://outlook.live.com/mail/0/deeplink/compose?to=${enc(to)}&subject=${enc(su)}&body=${enc(body)}`,
  microsoft365: (to, su, body) =>
    `https://outlook.office.com/mail/deeplink/compose?to=${enc(to)}&subject=${enc(su)}&body=${enc(body)}`,
};

/** True for a provider hint the server may send (`gmail` | `outlook` | `microsoft365`); anything else means no link. */
export const isWebmail = (hint) => typeof hint === 'string' && Object.prototype.hasOwnProperty.call(COMPOSE, hint);

/** Provider name shown on the button (both Outlook hints read "Outlook"). */
export const webmailName = (hint) => (hint === 'gmail' ? 'Gmail' : 'Outlook');

/** Pre-filled compose URL for a server-provided hint, or null (never a guessed provider). */
export function composeUrl(hint, { to, subject, body }) {
  return isWebmail(hint) ? COMPOSE[hint](String(to ?? ''), String(subject ?? ''), String(body ?? '')) : null;
}

/** A webmail link: always a new tab, so the page that must stay open is never navigated away. */
export function webmailLink(hint, label, fields) {
  const url = composeUrl(hint, fields);
  if (!url) return null;
  const a = document.createElement('a');
  a.className = 'button';
  a.href = url;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.dataset.provider = hint;
  a.textContent = label;
  a.setAttribute('aria-label', `${label} (${t('common.newTab')})`); // it opens in a new tab: say so
  return a;
}

/** Primary/secondary look of a link button (desktop: the hinted webmail is primary, mobile: the mail app). */
export function setEmphasis(el, primary) {
  el.classList.toggle('primary', primary);
  el.classList.toggle('ghost', !primary);
}

// ---------------------------------------------------------------- U6 stepper (§18.8)

const STEP_SR = { todo: '', current: t('step.current'), done: t('step.done'), error: t('step.error') };

/**
 * Drives one `<ol>` of `li[data-step]`: exactly one item carries aria-current="step"; the ones before it are done,
 * the ones after it todo. Direct-only items (`data-mode="p2p"`) are hidden in server mode, server-only items
 * (`data-mode="server"`) in Direct mode.
 */
export function createStepper(ol) {
  const items = [...ol.querySelectorAll('li[data-step]')];
  const box = ol.closest('.stepper') ?? ol;
  let last = null;
  const api = {
    /** Current step id and its status (`current` | `error` | `done`); `sr` overrides the hidden status text. */
    set(step, status = 'current', sr) {
      const idx = Math.max(0, items.findIndex((li) => li.dataset.step === step));
      items.forEach((li, i) => {
        const st = i < idx ? 'done' : i === idx ? status : 'todo';
        li.dataset.status = st;
        if (i === idx) li.setAttribute('aria-current', 'step');
        else li.removeAttribute('aria-current');
        const label = li.querySelector('.step-state');
        if (label) label.textContent = i === idx && sr ? sr : STEP_SR[st];
      });
      last = items[idx]?.dataset.step ?? null;
    },
    /** The step id currently marked aria-current. */
    get current() {
      return last;
    },
    setDirect(direct) {
      for (const li of items) {
        if (li.dataset.mode === 'p2p') li.hidden = !direct;
        else if (li.dataset.mode === 'server') li.hidden = direct;
      }
    },
    setLabel(step, text) {
      const el = items.find((li) => li.dataset.step === step)?.querySelector('.step-label');
      if (el) el.textContent = text;
    },
    hide(hidden) {
      box.hidden = hidden;
    },
  };
  return api;
}

// ---------------------------------------------------------------- U5 transfer animation (§18.7)

/**
 * `#transfer-anim` (decorative, aria-hidden) and its pause button. Only `data-anim`, `hidden`, `data-paused` and
 * `aria-pressed` change here; every keyframe lives in app.css. `<progress>` and the status text stay the source of truth.
 */
export function createTransferAnim(figure, toggle) {
  let state = figure.dataset.anim || 'idle';
  const setPaused = (paused) => {
    figure.toggleAttribute('data-paused', paused);
    toggle.setAttribute('aria-pressed', String(paused));
  };
  toggle.addEventListener('click', () => setPaused(!figure.hasAttribute('data-paused')));
  const set = (next) => {
    if (!['idle', 'working', 'done', 'error'].includes(next)) next = 'idle';
    toggle.hidden = next !== 'working';
    if (next === state) return;
    state = next;
    if (next !== 'working') setPaused(false); // the pause choice lasts while `working` only
    figure.dataset.anim = next;
    figure.hidden = next === 'idle';
  };
  set(state);
  return set;
}
