// r3 UX in server mode, Chromium (SPEC §18, browser additions of §18.13): steppers, live proof stages, the sender's
// webmail compose link (the recipient proof step offers the mail app link only), transfer animation, link to "Pourquoi c'est sûr" from s.html, 20-minute window.
// Budget: two creations, one verification (the other recipient hints are rendered from an intercepted answer).
import crypto from 'node:crypto';
import type { Page } from '@playwright/test';
import { RECIPIENT } from '../support/env';
import { test, expect } from '../support/fixtures';
import { createServerShare, openShare, prove } from '../support/flows';
import { getMeta, simulateReply } from '../support/stack';
import {
  currentStep, expectFinalStep, expectInOrder, expectNoInlineStyle, expectNoMailInStorage, expectProofStages,
  expectSecurityLink, expectSecurityPage, expectWebmailLink, mailtoFields, openInNewTab, rxEntries, uxRecord, type Webmail,
} from '../support/ux';

/** Google Workspace default signature of the dev zone (dns.ts serves the key for `<label>-test.<date>.gappssmtp.com`). */
const GWS_SIGNER = 'gws-test.20251104.gappssmtp.com';

/**
 * §18.2 (v4): the recipient proof step offers the webmail of the hinted provider (Gmail without a hint) first and the
 * mail app link, both primary, with the same fields; plus the collapsed manual copy.
 */
async function expectMailActions(rp: Page, provider: Webmail): Promise<void> {
  await expect(rp.locator('#mail-actions > *')).toHaveCount(2);
  await expect(rp.locator('#mail-actions > :first-child')).toHaveId('webmail');
  await expect(rp.locator('#mailto')).toBeVisible();
  await expect(rp.locator('#mailto')).toHaveClass(/\bprimary\b/);
  await expect(rp.locator('#mailto')).toHaveText('Ouvrir ma messagerie');
  await expectWebmailLink(
    rp.locator('#webmail'),
    provider,
    mailtoFields(await rp.locator('#mailto').getAttribute('href')),
    `Envoyer avec ${provider === 'gmail' ? 'Gmail' : 'Outlook'}`,
  );
  await expect(rp.locator('#webmail')).toHaveClass(/\bprimary\b/);
  await expect(rp.locator('#waiting details summary')).toHaveText('Le bouton ne fonctionne pas ?');
}

test.describe('r3 UX, server mode', () => {
  test('stepper, live proof stages, Gmail link for the sender, webmail + mail app for the recipient, animation', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    // Google Workspace recipient (dev zone: MX → Google, collision-free): the server hints `gmail`.
    const to = `bob.${Date.now()}@gws.test`;
    const secret = `Étapes r3 ${crypto.randomUUID()}`;

    const share = await createServerShare(sender, { text: secret, recipient: to });

    // Sender, server mode: Direct-only step hidden, "Envoyer le lien" current, and it stays current after a link
    // action (no live view in server mode).
    const sp = sender.page;
    await expect(sp.locator('#steps-sender li[data-step="transfer"]')).toBeHidden();
    await expect(sp.locator('#steps-sender li[data-step="open"]')).toBeVisible();
    expect(await currentStep(sp, 'steps-sender')).toBe('send-link');
    // One Gmail link (hint of /api/eligibility for the sender's address), same subject and text as the mailto link,
    // primary and first on desktop.
    await expect(sp.locator('#sender-webmail a')).toHaveCount(1, { timeout: 30_000 });
    const senderMail = mailtoFields(await sp.locator('#mailto-link').getAttribute('href'));
    expect(senderMail.to).toBe(to);
    expect(senderMail.body).toContain(share.link); // the full link, #K1 included
    await expectWebmailLink(sp.locator('#sender-webmail a'), 'gmail', senderMail, 'Envoyer avec Gmail');
    await expect(sp.locator('#sender-webmail a')).toHaveClass(/\bprimary\b/);
    await expect(sp.locator('#sender-mail-actions > :first-child')).toHaveId('sender-webmail');
    await sp.locator('#copy-link').click();
    await expect.poll(() => currentStep(sp, 'steps-sender')).toBe('send-link');

    // Recipient: "Afficher" in server mode; the security link opens a new tab.
    const rp = recipient.page;
    await openShare(recipient, share.link);
    await expect(rp.locator('#meta-mode')).toHaveText('Différé');
    await expect(rp.locator('#steps-recipient li[data-step="receive"]')).toContainText('Afficher');
    expect(await currentStep(rp, 'steps-recipient')).toBe('prove');
    const security = await openInNewTab(recipient, await expectSecurityLink(rp));
    await expectSecurityPage(security);
    await recipient.closePage(security);
    await expect(rp.locator('#intro')).toBeVisible(); // the share page was not navigated away

    const nonce = await prove(recipient, to, { reply: false });
    expect(await currentStep(rp, 'steps-recipient')).toBe('prove');
    // The server hints Gmail (Workspace domain): Gmail and the mail app, pre-filled like the manual copy (§18.2).
    await expectMailActions(rp, 'gmail');
    const proofMail = mailtoFields(await rp.locator('#mailto').getAttribute('href'));
    expect(proofMail.to).toBe((await rp.locator('#manual-to').textContent())?.trim());
    expect(proofMail.subject).toBe((await rp.locator('#manual-subject').textContent())?.trim());
    await expect(rp.locator('#manual-to')).toHaveText(/^verify\+[0-9a-f]{32}@/);

    // U4 / U9: waiting stage, countdown outside the live region, 20-minute window.
    await expect(rp.locator('#proof-progress')).toHaveAttribute('data-stage', 'waiting');
    // Items still to come never read as achieved to assistive technology.
    for (const item of ['received', 'signature', 'valid']) {
      await expect(rp.locator(`#proof-progress [data-item="${item}"] .item-state`)).toHaveText(/— en attente$/);
    }
    await expect(rp.locator('#proof-status')).toHaveAttribute('role', 'status');
    await expect(rp.locator('#proof-status')).toContainText('En attente de votre e-mail');
    expect(await rp.evaluate(() => {
      const c = document.getElementById('countdown');
      return Boolean(c && !c.closest('#proof-status') && !c.closest('[aria-live], [role="status"], [role="alert"]'));
    }), '#countdown outside every live region').toBe(true);
    await expect(rp.locator('#countdown')).toHaveText(/^Cet e-mail reste valable\s*:\s*(19|20):\d\d$/);

    // The proof, signed with the Workspace default key (the From domain itself publishes no DKIM key).
    await simulateReply(nonce, to, { signingDomain: GWS_SIGNER });

    await expect(rp.locator('#revealed')).toBeVisible({ timeout: 30_000 });
    expect(await rp.locator('#secret').textContent()).toBe(secret);
    await expect(rp.locator('#revealed-note')).toContainText('dernière lecture', { timeout: 30_000 });
    expect((await getMeta(share.shareId)).status).toBe('exhausted');

    // What the recorders saw.
    const rx = await uxRecord(rp);
    expectProofStages(rx.attrs['proof-progress@data-stage']);
    expect(rx.steps['steps-recipient'], 'recipient steps').toEqual(['prove', 'receive']);
    expect(rx.stepErrors, 'recipient: exactly one aria-current at every moment').toEqual([]);
    await expectFinalStep(rp, 'steps-recipient');
    expectInOrder(rx.attrs['transfer-anim@data-anim'], ['working', 'done'], 'recipient #transfer-anim');
    await expect(rp.locator('#transfer-anim')).toHaveAttribute('data-anim', 'done');
    await expect(rp.locator('#transfer-anim .ta-done')).toBeVisible();

    const tx = await uxRecord(sp);
    expect(tx.steps['steps-sender'], 'sender steps').toEqual(['create', 'send-link']);
    expect(tx.stepErrors, 'sender: exactly one aria-current at every moment').toEqual([]);
    expectInOrder(tx.attrs['transfer-anim@data-anim'], ['working', 'done'], 'sender #transfer-anim');

    // The stored session is gone after the ack; nothing kept the mail content.
    expect(Object.keys(await rxEntries(rp))).toEqual([]);
    await expectNoMailInStorage(rp);
    await expectNoInlineStyle(sp);
    await expectNoInlineStyle(rp);
  });

  test('recipient hints Outlook and Microsoft 365 pick the webmail button (hint kept in storage); Gmail for the sender', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    const share = await createServerShare(sender, {
      text: `Indices ${crypto.randomUUID()}`,
      recipient: RECIPIENT,
    });

    // Sender (v4): Gmail beside the mail app for every share, without any hint (the form asks no e-mail).
    const sp = sender.page;
    await expect(sp.locator('#sender-webmail a')).toHaveCount(1);
    await expectWebmailLink(
      sp.locator('#sender-webmail a'),
      'gmail',
      mailtoFields(await sp.locator('#mailto-link').getAttribute('href')),
      'Envoyer avec Gmail',
    );

    // Recipient: the classifier is tested on the server (acceptance case 25); here the page follows whatever hint
    // the verification answer carries. The answer is intercepted, so nothing reaches the server (no
    // verification spent) and the session stays pending (status polls answered `pending`).
    const rp = recipient.page;
    const meta = await getMeta(share.shareId);
    const nonce = crypto.randomBytes(16).toString('hex');
    const fields = {
      to: `verify+${nonce}@${meta.verifyAddressDomain}`,
      subject: `Je confirme ouvrir le partage oneSafe [${nonce.slice(0, 8)}]`,
      body: 'Envoyez ce message tel quel.\nMerci !',
    };
    const pending = { status: 'pending', stage: 'waiting' };
    await rp.route('**/api/shares/*/verifications', (route) =>
      route.request().method() === 'POST'
        ? route.fulfill({
            status: 201,
            json: { nonce, address: fields.to, subject: fields.subject, body: fields.body, expiresInSeconds: 1200, webmail: 'outlook' },
          })
        : route.continue(),
    );
    await rp.route(`**/api/verifications/${nonce}/**`, (route) =>
      route.request().url().endsWith('/events') ? route.abort() : route.fulfill({ status: 200, json: pending }),
    );

    await openShare(recipient, share.link);
    await rp.locator('#prove-btn').click();
    await expect(rp.locator('#waiting')).toBeVisible();
    await expect(rp.locator('#manual-to')).toHaveText(fields.to);
    await expectMailActions(rp, 'outlook');
    expect(mailtoFields(await rp.locator('#mailto').getAttribute('href'))).toEqual(fields);

    // The pending session is stored (mail fields kept while pending, with the hint); with a Microsoft 365 hint, a
    // reload restores the waiting step from storage, with the Microsoft 365 compose link.
    const key = `oss.rx.${share.shareId}`;
    const entry = (await rxEntries(rp))[key] as Record<string, unknown>;
    expect(entry).toMatchObject({ v: 1, nonce, address: fields.to, subject: fields.subject, body: fields.body, webmail: 'outlook' });
    await rp.evaluate(([k, e]) => localStorage.setItem(k, JSON.stringify({ ...e, webmail: 'microsoft365' })), [key, entry] as const);
    await rp.reload();
    await expect(rp.locator('#waiting')).toBeVisible({ timeout: 30_000 });
    await expectMailActions(rp, 'microsoft365');
    expect(mailtoFields(await rp.locator('#mailto').getAttribute('href'))).toEqual(fields);
    expect(await currentStep(rp, 'steps-recipient')).toBe('prove');
    await expect(rp.locator('#proof-progress')).toHaveAttribute('data-stage', 'waiting');
    expect((await getMeta(share.shareId)).claimsLeft).toBe(3);
    await expectNoInlineStyle(rp);
  });
});
