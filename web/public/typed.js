// Headline typing effect, as on onesafe-apps.com. Purely decorative: the <h1>
// carries a static screen-reader label and the animated part is aria-hidden.
// It stops after two swaps (about five seconds): moving text with no way to pause it fails WCAG 2.2.2.
import { t } from './i18n.js';

const el = document.getElementById('typed');
const words = t('typed.words').split('|');
const TONES = 6;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function loop() {
  for (let i = 0; i < 2; i++) {
    await sleep(1800);
    while (el.textContent) {
      el.textContent = el.textContent.slice(0, -1);
      await sleep(30);
    }
    const next = (i + 1) % words.length;
    el.className = `typed tone-${(next % TONES) + 1}`;
    for (const ch of words[next]) {
      el.textContent += ch;
      await sleep(55);
    }
  }
}

if (el && !matchMedia('(prefers-reduced-motion: reduce)').matches) loop();
