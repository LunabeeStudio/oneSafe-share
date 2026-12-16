// The sender's name (SPEC §18.10): the form no longer asks for it and sends none, and the recipient page shows no
// empty "De" row. A name kept by an earlier version in localStorage['oss.sender'] is removed at page load. Next to the
// recipient field, one sentence says why the address is needed and why the sender sends the link; "Pourquoi ?" shows
// or hides the detail. The form works without storage. Server-mode text shares to the dev recipient: no verification.
import type { Page } from '@playwright/test';
import { RECIPIENT } from '../support/env';
import { test, expect } from '../support/fixtures';
import { openShare } from '../support/flows';
import { getMeta, shareIdOf } from '../support/stack';
import { mailtoFields } from '../support/ux';

function storedSender(page: Page): Promise<string | null> {
  return page.evaluate(() => localStorage.getItem('oss.sender'));
}

async function fillShare(page: Page, text: string): Promise<void> {
  await page.locator('textarea[name="secret"]').fill(text);
  await page.locator('input[name="recipient"]').fill(RECIPIENT);
}

async function submit(page: Page): Promise<string> {
  await page.locator('#create-btn').click();
  await expect(page.locator('#created, #create-error').visible()).toHaveCount(1, { timeout: 60_000 });
  await expect(page.locator('#create-error')).toBeHidden();
  await expect(page.locator('#created-link')).toHaveText(/\/s\/[A-Za-z0-9_-]{22}#/);
  return ((await page.locator('#created-link').textContent()) || '').trim();
}

test.describe('No sender name', () => {
  test('no name field; an old stored name is removed; the address is explained; the share carries no name', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const page = sender.page;
    await page.goto('/');
    await expect(page.locator('input[name="senderName"]')).toHaveCount(0);
    await expect(page.locator('input[name="senderEmail"]')).toHaveCount(0);
    await expect(page.locator('#remember-me')).toHaveCount(0);

    // A name kept by an earlier version (v2, or v1 "Se souvenir de moi") does not survive the next visit.
    for (const old of [{ v: 2, name: 'Ancien' }, { v: 1, name: 'Ancien', email: 'a@dev.test' }]) {
      await page.evaluate((o) => localStorage.setItem('oss.sender', JSON.stringify(o)), old);
      await page.reload();
      await expect.poll(() => storedSender(page)).toBeNull();
    }

    // The sentence describes the field; "Pourquoi ?" is a disclosure button (click, Escape, keyboard).
    await expect(page.locator('input[name="recipient"]')).toHaveAttribute('aria-describedby', /\brecipient-why\b/);
    await expect(page.locator('#recipient-why')).toContainText('Nous ne devons jamais voir le lien complet');
    const why = page.locator('#recipient-why-btn');
    await expect(why).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('#recipient-why-more')).toBeHidden();
    await why.click();
    await expect(why).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#recipient-why-more')).toBeVisible();
    await expect(page.locator('#recipient-why-more')).toContainText('nous ne pouvons ni déchiffrer votre secret, ni envoyer le lien');
    await page.keyboard.press('Escape');
    await expect(why).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('#recipient-why-more')).toBeHidden();
    await expect(why).toBeFocused();
    // Escape works from anywhere while it is open (Safari does not focus a clicked button), not only on the button.
    await why.click();
    await page.locator('body').click({ position: { x: 2, y: 2 } });
    await page.keyboard.press('Escape');
    await expect(page.locator('#recipient-why-more')).toBeHidden();
    await expect(why).toBeFocused();
    await why.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#recipient-why-more')).toBeVisible();

    // The share is created without any name: none stored, none sent, and the invitation speaks in the first person.
    await fillShare(page, `Sans nom ${crypto.randomUUID()}`);
    const link = await submit(page);
    expect(await storedSender(page)).toBeNull();
    expect((await getMeta(shareIdOf(link))).sender).toBeNull();
    const mail = mailtoFields(await page.locator('#mailto-link').getAttribute('href'));
    expect(mail.body.startsWith('Je vous ai envoyé un secret chiffré.')).toBe(true);

    // The recipient page: no name in the title, and no "De" row in the details.
    const rx = await sender.newPage();
    await openShare(sender, link, rx);
    await expect(rx.locator('#intro-title')).toHaveText('Quelqu’un vous a envoyé un secret chiffré');
    await rx.locator('#intro details.mini > summary').click();
    await expect(rx.locator('#meta-recipient')).toBeVisible();
    await expect(rx.locator('#meta-sender-label')).toHaveAttribute('hidden', '');
    await expect(rx.locator('#meta-sender')).toHaveAttribute('hidden', '');
    await rx.close();

    // "Nouveau partage" and a reload still show no name field; the recipient is never remembered.
    await page.locator('#new-share').click();
    await expect(page.locator('input[name="senderName"]')).toHaveCount(0);
    await expect(page.locator('input[name="recipient"]')).toHaveValue('');
  });

  test('localStorage unavailable: the form still works and the share is created', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { storageThrows: true } });
    const page = sender.page;
    await page.goto('/');
    expect(await page.evaluate(() => {
      try {
        void localStorage.length;
        return 'readable';
      } catch {
        return 'throws';
      }
    })).toBe('throws');

    await fillShare(page, `Sans stockage ${crypto.randomUUID()}`);
    await submit(page);
    await expect(page.locator('#created-title')).toHaveText('Lien prêt');
    expect(sender.log.filter((l) => l.startsWith('[pageerror]')), 'uncaught page errors').toEqual([]);
  });
});
