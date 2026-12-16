// Helpers for the r3 UX contract (oneSafe6_common/share-protocol/SPEC.md §18): the compose URLs the pages must build, what the init-script
// recorders saw (steppers, proof stages, transfer animation), the stored recipient session, and the checks of the
// "Pourquoi c'est sûr" page. Functions passed to page.evaluate are self-contained (serialized with toString).
import type { Locator, Page } from '@playwright/test';
import { BASE_URL } from './env';
import { expect, type Peer } from './fixtures';
import { sha256Hex } from './files';
import { getConfig, getHealth, getJson } from './stack';

// ---------------------------------------------------------------- U1 webmail compose links (§18.2)

export type Webmail = 'gmail' | 'outlook' | 'microsoft365';
export type MailFields = { to: string; subject: string; body: string };

/** The §18.2 compose URL, written independently of web/public/ui.js (parameters in the spec's order). */
export function composeUrl(hint: Webmail, { to, subject, body }: MailFields): string {
  const e = encodeURIComponent;
  switch (hint) {
    case 'gmail':
      return `https://mail.google.com/mail/?view=cm&fs=1&to=${e(to)}&su=${e(subject)}&body=${e(body)}`;
    case 'outlook':
      return `https://outlook.live.com/mail/0/deeplink/compose?to=${e(to)}&subject=${e(subject)}&body=${e(body)}`;
    case 'microsoft365':
      return `https://outlook.office.com/mail/deeplink/compose?to=${e(to)}&subject=${e(subject)}&body=${e(body)}`;
  }
}

/** Address, subject and body of a `mailto:` link (percent-decoded; a literal `+` stays a `+`). */
export function mailtoFields(href: string | null): MailFields {
  const m = /^mailto:([^?]*)\?(.*)$/s.exec(href ?? '');
  if (!m) throw new Error(`not a mailto link with a query: ${href}`);
  const params = new Map<string, string>();
  for (const kv of m[2].split('&')) {
    const i = kv.indexOf('=');
    if (i > 0) params.set(kv.slice(0, i), decodeURIComponent(kv.slice(i + 1)));
  }
  return { to: decodeURIComponent(m[1]), subject: params.get('subject') ?? '', body: params.get('body') ?? '' };
}

/**
 * A webmail link as §18.2 wants it: exact pre-filled URL, a new tab without opener/referrer, the provider in
 * data-provider. Never followed (no test navigates to a webmail).
 */
export async function expectWebmailLink(link: Locator, hint: Webmail, fields: MailFields, label: string): Promise<void> {
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute('data-provider', hint);
  await expect(link).toHaveAttribute('target', '_blank');
  await expect(link).toHaveAttribute('rel', /\bnoopener\b/);
  await expect(link).toHaveAttribute('rel', /\bnoreferrer\b/);
  await expect(link).toHaveText(label);
  expect(await link.getAttribute('href')).toBe(composeUrl(hint, fields));
}

// ---------------------------------------------------------------- recorders (hooks.ts) and steppers (§18.8)

export type UxRecord = { attrs: Record<string, string[]>; steps: Record<string, string[]>; stepErrors: string[] };

export function uxRecord(page: Page): Promise<UxRecord> {
  return page.evaluate(() => ({
    attrs: window.__e2e?.attrs ?? {},
    steps: window.__e2e?.steps ?? {},
    stepErrors: window.__e2e?.stepErrors ?? [],
  }));
}

export type Stepper = 'steps-sender' | 'steps-recipient';

/** data-step of the item carrying aria-current="step" (null when none). */
export function currentStep(page: Page, stepper: Stepper): Promise<string | null> {
  return page.evaluate((id) => {
    const items = Array.from(document.querySelectorAll(`#${id} li[aria-current="step"]`));
    return items.length === 1 ? items[0].getAttribute('data-step') : items.length ? `${items.length} items` : null;
  }, stepper);
}

/**
 * The terminal state of a successful journey: the last step current with status done, the only current item
 * ("Terminé" for the sender; the recipient's two steps end on « Afficher » / « Recevoir »).
 */
export async function expectFinalStep(page: Page, stepper: Stepper): Promise<void> {
  const last = stepper === 'steps-recipient' ? 'receive' : 'done';
  await expect(page.locator(`#${stepper} li[aria-current="step"]`)).toHaveCount(1);
  await expect(page.locator(`#${stepper} li[data-step="${last}"]`)).toHaveAttribute('aria-current', 'step');
  await expect(page.locator(`#${stepper} li[data-step="${last}"]`)).toHaveAttribute('data-status', 'done');
}

/** Proof stages (§18.3): `received` seen, before `verified`, and never `waiting` after `received`. */
export function expectProofStages(stages: string[] | undefined): void {
  const list = stages ?? [];
  const what = `#proof-progress[data-stage]: ${list.join(' → ') || '(nothing recorded)'}`;
  const received = list.indexOf('received');
  expect(received, what).toBeGreaterThanOrEqual(0);
  expect(list.indexOf('verified'), what).toBeGreaterThan(received);
  expect(list.slice(received), what).not.toContain('waiting');
}

/** `wanted` appears in `list` in this order (other values may sit in between). */
export function expectInOrder(list: string[] | undefined, wanted: string[], what: string): void {
  let i = 0;
  for (const v of list ?? []) if (v === wanted[i]) i++;
  expect(i, `${what}: ${(list ?? []).join(' → ') || '(nothing recorded)'} should contain ${wanted.join(' → ')}`).toBe(wanted.length);
}

// ---------------------------------------------------------------- U5 transfer animation (§18.7)

/** Every animation still running on #transfer-anim or a descendant (pseudo-elements included), as `<what>:<name>`. */
export function runningAnimations(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const fig = document.getElementById('transfer-anim');
    if (!fig) return ['#transfer-anim missing'];
    const out: string[] = [];
    for (const el of [fig, ...Array.from(fig.querySelectorAll('*'))]) {
      for (const pseudo of [null, '::before', '::after']) {
        const name = getComputedStyle(el, pseudo).animationName;
        if (name && name !== 'none') out.push(`${el.tagName.toLowerCase()}.${el.className}${pseudo ?? ''}:${name}`);
      }
    }
    return out;
  });
}

/** animation-play-state of every animated element of #transfer-anim (the figure and its descendants). */
export function animationPlayStates(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const fig = document.getElementById('transfer-anim');
    if (!fig) return [];
    return [fig, ...Array.from(fig.querySelectorAll('*'))]
      .map((el) => getComputedStyle(el))
      .filter((cs) => cs.animationName && cs.animationName !== 'none')
      .map((cs) => cs.animationPlayState);
  });
}

/** No inline style anywhere in the document (CSP strict, §18.1). */
export async function expectNoInlineStyle(page: Page): Promise<void> {
  expect(await page.evaluate(() => document.querySelectorAll('[style]').length), `[style] elements on ${page.url()}`).toBe(0);
}

// ---------------------------------------------------------------- U11 stored recipient session (§18.6)

/** Every `localStorage['oss.rx.*']` entry of the page's origin (parsed; the raw string when it is not JSON). */
export function rxEntries(page: Page): Promise<Record<string, unknown>> {
  return page.evaluate(() => {
    const out: Record<string, unknown> = {};
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k || !k.startsWith('oss.rx.')) continue;
      const raw = localStorage.getItem(k);
      try {
        out[k] = JSON.parse(raw ?? 'null');
      } catch {
        out[k] = raw;
      }
    }
    return out;
  });
}

/** After a flow: no stored entry keeps the mail content (address/subject/body name the sender, §18.6). */
export async function expectNoMailInStorage(page: Page): Promise<void> {
  for (const [key, entry] of Object.entries(await rxEntries(page))) {
    const e = (entry ?? {}) as Record<string, unknown>;
    expect(['address', 'subject', 'body'].filter((f) => f in e), `${key} keeps mail fields`).toEqual([]);
  }
}

/** Requests of `page` whose path matches `re` (from now on), for "no such call" checks. */
export function watchRequests(page: Page, re: RegExp): string[] {
  const seen: string[] = [];
  page.on('request', (req) => {
    const url = new URL(req.url());
    if (re.test(url.pathname)) seen.push(`${req.method()} ${url.pathname}`);
  });
  return seen;
}

// ---------------------------------------------------------------- U7 / U8 "Pourquoi c'est sûr" (§18.9)

/** Clicks a `target=_blank` link and returns the new tab (instrumented: its CSP record is checked at teardown). */
export async function openInNewTab(peer: Peer, link: Locator): Promise<Page> {
  const [page] = await Promise.all([peer.context.waitForEvent('page'), link.click()]);
  peer.instrument(page);
  await page.waitForLoadState('domcontentloaded');
  return page;
}

/** The link to /securite that both pages carry (new tab: following it in place would end a transfer or a proof). */
export async function expectSecurityLink(page: Page): Promise<Locator> {
  const link = page.locator('#security-link');
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute('href', '/securite');
  await expect(link).toHaveAttribute('target', '_blank');
  await expect(link).toHaveAttribute('rel', /\bnoopener\b/);
  await expect(link).toHaveText("Pourquoi c'est sûr ?");
  return link;
}

type Manifest = { v: number; algorithm: string; build: string; aggregate: string; files: { path: string; sha256: string }[] };

const PATH_RE = /^(?!\.{1,2}(\/|$))(?!.*\/\.{1,2}(\/|$))[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*\.(js|html)$/;
// crypto.js and the nine engine files of SPEC §9.2: the code that handles K1, K2 and the plaintext.
const CORE_FILES = [
  'crypto.js',
  ...['api', 'attention', 'constants', 'errors', 'osp', 'pipe-webrtc', 'session', 'signal', 'sinks'].map((n) => `p2p/${n}.js`),
];

/** The served manifest, checked, with the digests recomputed here from the files as served. */
async function servedManifest(): Promise<{ manifest: Manifest; local: string[]; aggregate: string }> {
  const { status, body: manifest } = await getJson<Manifest>('/hashes.json');
  expect(status, 'GET /hashes.json').toBe(200);
  expect(manifest.v).toBe(1);
  expect(manifest.algorithm).toBe('sha256');
  const paths = manifest.files.map((f) => f.path);
  expect(paths, 'manifest paths are bytewise sorted (ASCII: code-unit order)').toEqual([...paths].sort());
  for (const p of paths) expect(p, 'manifest path').toMatch(PATH_RE);
  for (const p of [...CORE_FILES, 'index.html', 's.html', 'securite.html', 'securite.js']) expect(paths, 'manifest coverage').toContain(p);
  const local: string[] = [];
  for (const f of manifest.files) {
    const res = await fetch(`${BASE_URL}/${f.path}`, { redirect: 'error' });
    expect(res.status, `GET /${f.path}`).toBe(200);
    const hex = sha256Hex(new Uint8Array(await res.arrayBuffer())); // fetch decodes a gzip transfer, as the page's does
    expect(hex, `sha256 of the served ${f.path}`).toBe(f.sha256);
    local.push(hex);
  }
  // `sha256sum` listing ("<hex>  <path>\n") in the manifest's order.
  const aggregate = sha256Hex(Buffer.from(manifest.files.map((f, i) => `${local[i]}  ${f.path}\n`).join(''), 'utf8'));
  expect(aggregate, 'aggregate of the served files').toBe(manifest.aggregate);
  return { manifest, local, aggregate };
}

/**
 * /securite as §18.9 / §18.13 want it: content outline, honest source-code wording, repository links from
 * /api/config, and a "Version en cours" block whose server SHA, manifest and recomputed digests match what this test
 * recomputes itself from the served files.
 */
export async function expectSecurityPage(page: Page): Promise<void> {
  await expect(page).toHaveURL(/\/securite$/);
  await expect(page).toHaveTitle("oneSafe Share · Pourquoi c'est sûr");
  for (const id of ['cles', 'preuve', 'lecture', 'direct', 'serveur', 'limites', 'code-source', 'version']) {
    await expect(page.locator(`h2#${id}`), `section #${id}`).toBeVisible();
  }
  await expect(page.locator('section:has(h2#preuve)')).toContainText('20 minutes');

  // U8 wording: oneSafe is open source; the Share code is published per deploy (deploy-<version> tag); never "authentic".
  const text = await page.locator('main').innerText();
  expect(text).toContain('Apache-2.0');
  expect(text).toContain('deploy-<version>');
  for (const forbidden of ['authentique', 'certifié', 'code vérifié']) expect(text.toLowerCase(), `page text`).not.toContain(forbidden);

  const config = await getConfig();
  expect(Array.isArray(config.sourceRepos), '/api/config.sourceRepos').toBe(true);
  const repos = (config.sourceRepos ?? []).filter((u) => u.startsWith('https://'));
  await expect(page.locator('#source-repos a')).toHaveCount(repos.length);
  expect(await page.locator('#source-repos a').evaluateAll((as) => as.map((a) => a.getAttribute('href')))).toEqual(repos);

  // Version block: the page's own recomputation agrees with the manifest…
  await expect(page.locator('#version-status')).toHaveAttribute('data-result', 'match', { timeout: 15_000 });
  const { sha } = await getHealth();
  await expect(page.locator('#version-sha')).toHaveText(sha);
  // …and both agree with what this test downloads and hashes on its side.
  const { manifest, local, aggregate } = await servedManifest();
  await expect(page.locator('#version-build')).toHaveText(manifest.build);
  await expect(page.locator('#version-aggregate')).toHaveText(manifest.aggregate);
  await expect(page.locator('#version-aggregate-local')).toHaveText(aggregate);
  await expect(page.locator('#version-files tr[data-path]')).toHaveCount(manifest.files.length);
  const rows = await page.locator('#version-files tr[data-path]').evaluateAll((trs) =>
    trs.map((tr) => ({
      path: tr.getAttribute('data-path'),
      codes: Array.from(tr.querySelectorAll('code')).map((c) => c.textContent),
      ok: tr.querySelector('.result')?.getAttribute('data-ok') ?? null,
    })),
  );
  const byPath = new Map(rows.map((r) => [r.path, r]));
  manifest.files.forEach((f, i) => {
    const row = byPath.get(f.path);
    expect(row, `row ${f.path}`).toBeDefined();
    expect(row!.codes, `row ${f.path}: file, announced, recomputed`).toEqual([f.path, f.sha256, local[i]]);
    expect(row!.ok, `row ${f.path} result`).toBe('true');
  });
  for (const p of ['index.html', 's.html']) await expect(page.locator(`tr[data-path="${p}"]`)).toHaveCount(1);
  // The core is listed first (display order only).
  expect(rows[0]?.path, 'first row').toMatch(/^(crypto\.js|p2p\/.+\.js)$/);
  if (sha === manifest.build) await expect(page.locator('#version-skew')).toBeHidden();
  else await expect(page.locator('#version-skew')).toContainText('ne proviennent pas de la même version');
  const unverifiable = [sha, manifest.build].some((v) => v === 'dev' || v.endsWith('-dirty'));
  if (unverifiable) await expect(page.locator('#version-unverifiable')).toBeVisible();
  else await expect(page.locator('#version-unverifiable')).toBeHidden();
  await expectNoInlineStyle(page);
}
