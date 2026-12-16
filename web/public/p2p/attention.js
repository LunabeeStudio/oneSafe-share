// Keeping a long transfer alive and noticed (oneSafe6_common/share-protocol/SPEC.md §9.7): Screen Wake Lock, title + favicon badge while the
// tab is hidden, an opt-in chime (Web Audio only: the CSP has no media-src) and opt-in notifications. No DOM access at
// module level.

let wakeLock = null;
let wantAwake = false;
let visibilityHooked = false;
let attention = null; // { title, badge } while a badge is requested
let original = null; // { title, icon } of the page
let audio = null;
let sound = null; // read from localStorage on first use

const BADGE_COLORS = { action: '#f5a524', done: '#2bb673', error: '#e5484d' };

function onVisibility() {
  if (document.visibilityState === 'visible') {
    if (wantAwake && !wakeLock) acquire();
    restoreTitle();
  } else if (attention) {
    applyAttention();
  }
}

function hookVisibility() {
  if (visibilityHooked || typeof document === 'undefined') return;
  visibilityHooked = true;
  document.addEventListener('visibilitychange', onVisibility);
}

async function acquire() {
  try {
    wakeLock = await navigator.wakeLock.request('screen');
    wakeLock.addEventListener('release', () => {
      wakeLock = null; // released by the browser when the tab is hidden; re-acquired when visible again
    });
    return true;
  } catch {
    wakeLock = null;
    return false;
  }
}

/** Screen Wake Lock while `on`; re-acquired each time the tab becomes visible again. */
export async function keepAwake(on) {
  wantAwake = Boolean(on);
  hookVisibility();
  if (!wantAwake) {
    const lock = wakeLock;
    wakeLock = null;
    try {
      await lock?.release();
    } catch {
      // already released
    }
    return false;
  }
  if (typeof navigator === 'undefined' || !('wakeLock' in navigator)) return false;
  if (wakeLock) return true;
  if (document.visibilityState !== 'visible') return false;
  return acquire();
}

function iconLink() {
  return document.querySelector('link[rel~="icon"]');
}

function badgeIcon(color) {
  const svg =
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<rect width="32" height="32" rx="8" fill="#1d1d1f"/>' +
    `<circle cx="16" cy="16" r="9" fill="${color}"/></svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

function applyAttention() {
  if (!attention) return;
  original ??= { title: document.title, icon: iconLink()?.getAttribute('href') ?? null };
  document.title = attention.title;
  const color = BADGE_COLORS[attention.badge];
  const link = iconLink();
  if (link && color) link.setAttribute('href', badgeIcon(color));
}

function restoreTitle() {
  if (!original) return;
  document.title = original.title;
  const link = iconLink();
  if (link && original.icon) link.setAttribute('href', original.icon);
  original = null;
}

/** Title and favicon badge shown while the tab is hidden; `badge: 'none'` clears it. */
export function setAttention({ title, badge = 'none' } = {}) {
  if (typeof document === 'undefined') return;
  hookVisibility();
  if (badge === 'none' || !title) {
    attention = null;
    restoreTitle();
    return;
  }
  attention = { title: String(title), badge };
  if (document.hidden) applyAttention();
}

/** Creates/resumes the AudioContext. Call synchronously inside a user gesture (submit or click). */
export function primeSound() {
  try {
    const Ctx = globalThis.AudioContext ?? globalThis.webkitAudioContext;
    if (!Ctx) return;
    audio ??= new Ctx();
    if (audio.state === 'suspended') audio.resume().catch(() => {});
  } catch {
    audio = null;
  }
}

export function setSoundEnabled(on) {
  sound = Boolean(on);
  try {
    localStorage.setItem('oss.sound', sound ? '1' : '0');
  } catch {
    // storage unavailable: kept for this page only
  }
}

export function soundEnabled() {
  if (sound === null) {
    try {
      sound = localStorage.getItem('oss.sound') === '1';
    } catch {
      sound = false;
    }
  }
  return sound;
}

const CHIMES = {
  ready: [[660, 0, 0.12], [880, 0.14, 0.16]],
  done: [[523, 0, 0.12], [659, 0.13, 0.12], [784, 0.26, 0.22]],
  error: [[330, 0, 0.18], [247, 0.2, 0.26]],
};

/** A short tone sequence (OscillatorNode), only when sound is enabled and primed. */
export function chime(kind) {
  if (!soundEnabled() || !audio || !CHIMES[kind]) return;
  try {
    const t0 = audio.currentTime + 0.02;
    for (const [freq, at, dur] of CHIMES[kind]) {
      const osc = audio.createOscillator();
      const gain = audio.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.0001, t0 + at);
      gain.gain.exponentialRampToValueAtTime(0.15, t0 + at + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, t0 + at + dur);
      osc.connect(gain).connect(audio.destination);
      osc.start(t0 + at);
      osc.stop(t0 + at + dur + 0.02);
    }
  } catch {
    // audio unavailable
  }
}

/** Asks for notification permission (from a click). False when unsupported (iOS tabs) or refused. */
export async function requestNotifications() {
  if (typeof Notification === 'undefined') return false;
  if (Notification.permission === 'granted') return true;
  if (Notification.permission === 'denied') return false;
  try {
    return (await Notification.requestPermission()) === 'granted';
  } catch {
    return false;
  }
}

/** A notification while the tab is hidden. Never put a file name or a full e-mail address in `text`. */
export function notify(text) {
  if (typeof Notification === 'undefined' || Notification.permission !== 'granted' || !document.hidden) return;
  try {
    new Notification('oneSafe Share', { body: String(text), icon: '/img/icon.svg', tag: 'onesafe-share' });
  } catch {
    // Android Chrome only allows notifications from a service worker
  }
}
