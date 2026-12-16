// "Pourquoi c'est sûr" (SPEC §18.9, §18.13 U7/U8), in the project's browser (Chromium and Firefox): reachable from the
// home page in a new tab, repository links from SOURCE_REPOS, and a "Version en cours" block whose digests match the
// served files. Spends no share and no verification (the per-IP budgets are left to the transfer tests).
// The link from s.html is covered by ux-server.spec.ts (it needs a share). Also: the "En différé ou en direct"
// page (/fonctionnement), linked under the sending modes.
import { engineOf } from '../support/env';
import { test, expect } from '../support/fixtures';
import { gotoPage } from '../support/flows';
import { expectNoInlineStyle, expectSecurityLink, expectSecurityPage, openInNewTab } from '../support/ux';

test.describe('"Pourquoi c\'est sûr" page', () => {
  test('reachable from the home page; repos from config; served files match the manifest', { tag: '@pr' }, async ({ peers, browserName }) => {
    const visitor = await peers.open('visitor', { browser: engineOf(browserName) });
    await gotoPage(visitor.page, '/');
    await expect(visitor.page.locator('#create-form')).toBeVisible();
    // v4: one link, in the header (#security-link, checked below); the footer only credits Lunabee.
    await expect(visitor.page.locator('header #security-link')).toHaveAttribute('target', '_blank');

    const page = await openInNewTab(visitor, await expectSecurityLink(visitor.page));
    await expectSecurityPage(page);
    await expect(visitor.page.locator('#create-form')).toBeVisible(); // the home page was not navigated away
    await expectNoInlineStyle(visitor.page);
  });

  test('a served script that differs from the manifest is reported as a mismatch', { tag: '@pr' }, async ({ peers, browserName }) => {
    const visitor = await peers.open('visitor', { browser: engineOf(browserName) });
    // Only this page's fetch of create.js is altered (one byte); the manifest stays the served one.
    await visitor.page.route('**/create.js', async (route) => {
      const res = await route.fetch();
      const body = Buffer.from(await res.body());
      body[0] ^= 0x01;
      await route.fulfill({ status: 200, contentType: 'text/javascript', body });
    });
    await gotoPage(visitor.page, '/securite');
    await expect(visitor.page.locator('#version-status')).toHaveAttribute('data-result', 'mismatch', { timeout: 15_000 });
    await expect(visitor.page.locator('#version-status')).toContainText('ne correspondent pas');
    const row = visitor.page.locator('tr[data-path="create.js"]');
    await expect(row.locator('.result')).toContainText('✗');
    await expect(row.locator('.result')).toHaveAttribute('data-ok', 'false');
    await expect(visitor.page.locator('tr[data-path="crypto.js"] .result')).toHaveAttribute('data-ok', 'true');
    // The aggregate recomputed from what was received differs from the announced one.
    const announced = await visitor.page.locator('#version-aggregate').textContent();
    await expect(visitor.page.locator('#version-aggregate-local')).toHaveText(/^[0-9a-f]{64}$/);
    expect(await visitor.page.locator('#version-aggregate-local').textContent()).not.toBe(announced);
  });
});

// "En différé ou en direct" (/fonctionnement): linked right under the two sending modes, in a new tab (following
// it in place would lose the form), French or English from the browser. Spends no share.
test.describe('"En différé ou en direct" page', () => {
  test('linked under the two modes in a new tab; French and English', { tag: '@pr' }, async ({ peers, browserName }) => {
    const visitor = await peers.open('visitor', { browser: engineOf(browserName) });
    await gotoPage(visitor.page, '/');
    // The mode choice (and so the link) shows for a text too: no need to pick « Fichier ».
    const link = visitor.page.locator('#mode-field #modes-link');
    await expect(link).toBeVisible();
    expect(await link.evaluate((a) => a.getBoundingClientRect().top >= a.closest('#mode-field')!.querySelector('.choice-row')!.getBoundingClientRect().bottom), 'link under the two options').toBe(true);
    await expect(link).toHaveAttribute('href', '/fonctionnement');
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(link).toHaveAttribute('rel', /\bnoopener\b/);
    await expect(link).toHaveText('En savoir plus');
    await expect(link).toHaveAttribute('aria-label', /^En savoir plus .*\(nouvel onglet\)$/);

    const page = await openInNewTab(visitor, link);
    await expect(page).toHaveURL(/\/fonctionnement$/);
    await expect(page.locator('html')).toHaveAttribute('lang', 'fr');
    await expect(page).toHaveTitle('oneSafe Share · En différé ou en direct');
    await expect(page.locator('h1')).toHaveCount(1);
    await expect(page.locator('h1')).toHaveText('En différé ou en direct');
    for (const id of ['commun', 'deposer', 'direct', 'choisir']) await expect(page.locator(`h2#${id}`), `section #${id}`).toBeVisible();
    await expect(page.locator('main a[href="/securite"]')).toBeVisible();
    await expectNoInlineStyle(page);
    await expect(visitor.page.locator('#create-form')).toBeVisible(); // the home page was not navigated away

    const reader = await peers.open('reader-en', { browser: engineOf(browserName), locale: 'en-US' });
    await gotoPage(reader.page, '/fonctionnement');
    await expect(reader.page.locator('html')).toHaveAttribute('lang', 'en');
    await expect(reader.page).toHaveTitle('oneSafe Share · Stored or live');
    await expect(reader.page.locator('h1')).toHaveText('Stored or live');
    await expect(reader.page.locator('main a[href="/securite"]')).toHaveText('Why is it secure?');
  });
});
