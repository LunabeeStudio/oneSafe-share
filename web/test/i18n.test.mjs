// web/public/i18n.js (AMENDMENT-native §8.2, §17.2): language choice, FR/EN dictionaries complete and consistent with
// the pages and scripts, server error codes, and the CSP rule that no page carries inline script or style.
// Run: node --test "web/test/**/*.test.mjs"

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { API_ERROR_CODES, apiErrorTextIn, LANG, MESSAGES, pickLang, STATIC_EN, translate } from '../public/i18n.js';
import { ENGINE_MESSAGES } from '../public/p2p/errors.js';

const PUBLIC = fileURLToPath(new URL('../public/', import.meta.url));
const PAGES = ['index.html', 's.html', 'securite.html', 'fonctionnement.html', 'confidentialite.html'];
const read = (rel) => readFileSync(join(PUBLIC, rel), 'utf8');

function scripts(dir = PUBLIC, prefix = '') {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) out.push(...scripts(join(dir, entry.name), `${prefix}${entry.name}/`));
    else if (entry.name.endsWith('.js')) out.push(`${prefix}${entry.name}`);
  }
  return out;
}

const placeholders = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe('language choice', () => {
  test('first fr*/en* entry of navigator.languages wins, anything else is English', () => {
    assert.equal(pickLang(['fr-FR', 'en-US']), 'fr');
    assert.equal(pickLang(['fr']), 'fr');
    assert.equal(pickLang(['FR-ca']), 'fr');
    assert.equal(pickLang(['en-GB', 'fr-FR']), 'en');
    assert.equal(pickLang(['de-DE', 'fr-FR']), 'fr');
    assert.equal(pickLang(['de-DE', 'es']), 'en');
    assert.equal(pickLang(['fry']), 'en'); // Frisian is not French
    assert.equal(pickLang([]), 'en');
    assert.equal(pickLang(undefined), 'en');
  });

  test('outside a browser the modules run in French (the existing engine tests read French copy)', () => {
    assert.equal(LANG, 'fr');
    assert.equal(ENGINE_MESSAGES.unsupported, MESSAGES.fr['engine.unsupported']);
  });
});

describe('dictionaries', () => {
  test('FR and EN have the same keys and the same placeholders', () => {
    assert.deepEqual(Object.keys(MESSAGES.en).sort(), Object.keys(MESSAGES.fr).sort());
    for (const key of Object.keys(MESSAGES.fr)) {
      assert.deepEqual(placeholders(MESSAGES.en[key]), placeholders(MESSAGES.fr[key]), key);
      assert.ok(MESSAGES.en[key].trim(), `${key}: empty English text`);
    }
  });

  test('every key a script uses exists; every script text key is used', () => {
    // i18n.js uses its own size.* and common.httpError keys; every other script is scanned for quoted keys.
    const used = new Set(['size.b', 'size.kb', 'size.mb', 'size.gb', 'common.httpError']);
    for (const file of scripts().filter((f) => f !== 'i18n.js')) {
      const src = read(file);
      for (const m of src.matchAll(/['`]((?:common|size|step|engine|rx|item|tx|typed|sec)\.[A-Za-z0-9_]+)['`]/g)) used.add(m[1]);
      if (src.includes('`engine.${code}`')) for (const c of Object.keys(ENGINE_MESSAGES)) used.add(`engine.${c}`);
    }
    for (const key of used) assert.ok(MESSAGES.fr[key] !== undefined, `missing text: ${key}`);
    assert.deepEqual(Object.keys(MESSAGES.fr).filter((k) => !used.has(k)), []);
  });

  test('every data-i18n key of the pages has an English text, and none is left unused', () => {
    const used = new Set();
    for (const page of PAGES) {
      const html = read(page);
      for (const m of html.matchAll(/data-i18n="([^"]+)"/g)) used.add(m[1]);
      for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) {
        for (const pair of m[1].split(';')) used.add(pair.split(':')[1].trim());
      }
    }
    for (const key of used) assert.ok(STATIC_EN[key] !== undefined, `no English text for ${key}`);
    assert.deepEqual(Object.keys(STATIC_EN).filter((k) => !used.has(k)), []);
  });

  test('translate: placeholders, French fallback for a missing key', () => {
    assert.equal(translate('en', 'rx.dlKeys', { keys: '⌘⇧J' }), '(shortcut ⌘⇧J)');
    assert.equal(translate('fr', 'rx.dlKeys', { keys: '⌘⇧J' }), '(raccourci ⌘⇧J)');
    assert.equal(translate('en', 'no.such.key'), 'no.such.key');
  });

  test('the r4 copy of the amendment is verbatim in French', () => {
    assert.equal(
      MESSAGES.fr['item.bundleNote'],
      'Ce fichier contient un fichier texte avec les valeurs en clair (mots de passe compris). Supprimez-le après usage.',
    );
    assert.match(MESSAGES.fr['rx.waitingSenderApp'], /L’expéditeur doit rouvrir oneSafe Share pour que le transfert démarre\./);
    assert.match(MESSAGES.fr['item.unsupported'], /^Ce contenu nécessite une version plus récente : mettez à jour/);
  });
});

describe('server error codes', () => {
  test('known codes are shown in the page language, unknown ones keep the server text', () => {
    assert.equal(apiErrorTextIn('en', 'gone', 'Ce partage n’est plus disponible', 410), 'This share is no longer available');
    assert.equal(apiErrorTextIn('fr', 'session_invalid', 'whatever', 403), 'Session de vérification absente ou invalide');
    assert.equal(apiErrorTextIn('en', 'rate_limited', 'Too many requests, try again in 12 s', 429), 'Too many requests, try again in 12 s');
    assert.equal(apiErrorTextIn('en', null, '', 502), 'Error 502');
    assert.equal(apiErrorTextIn('fr', undefined, undefined, 502), 'Erreur 502');
    for (const code of ['upgrade_required', 'server_error', 'verification_not_found', 'bad_app']) {
      assert.ok(API_ERROR_CODES.includes(code), code);
    }
    // Removed gates (Direct mode and app access are always on).
    for (const code of ['app_disabled', 'p2p_disabled', 'beta_required']) {
      assert.ok(!API_ERROR_CODES.includes(code), code);
    }
  });
});

describe('pages stay CSP-strict', () => {
  for (const page of PAGES) {
    test(`${page}: no inline script, style or event handler`, () => {
      const html = read(page);
      for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
        assert.match(m[1], /\bsrc="\/[^"]+\.js"/, 'external module only');
        assert.equal(m[2].trim(), '', 'no inline script body');
      }
      assert.doesNotMatch(html, /<style\b/i);
      assert.doesNotMatch(html, /\sstyle=/i);
      assert.doesNotMatch(html, /\son[a-z]+=/i);
      assert.doesNotMatch(html, /javascript:/i);
    });
  }
});

describe('copy rules', () => {
  test('no non-breaking hyphen (it breaks search and screen readers) in any message', () => {
    for (const dict of [MESSAGES.fr, MESSAGES.en, STATIC_EN]) {
      for (const [key, value] of Object.entries(dict)) {
        assert.ok(!JSON.stringify(value).includes('\u2011'), key);
      }
    }
  });

  test('the mailbox check is called a confirmation, never a proof of identity (it proves a mailbox, not a person)', () => {
    for (const dict of [MESSAGES.fr, MESSAGES.en]) {
      for (const [key, value] of Object.entries(dict)) {
        if (typeof value === 'string') assert.ok(!/identité|identity/i.test(value), `${key}: ${value}`);
      }
    }
  });
});
