// Server mode through the UI, in the project's browser (Chromium and Firefox): share-v2 stored blob, DKIM proof,
// claim, decryption in the page, and the read counted only once the recipient's ack is accepted (SPEC §1.3, §2.9).
import { RECIPIENT, engineOf } from '../support/env';
import { test, expect } from '../support/fixtures';
import { keystreamBuffer, sha256Hex } from '../support/files';
import { clickDownload, createServerShare, downloaded, gotoPage, holdRequests, openShare, prove } from '../support/flows';
import { getMeta } from '../support/stack';

test.describe('server mode', () => {
  test('text round trip: the read is consumed only by the ack', { tag: '@pr' }, async ({ peers, browserName }) => {
    const sender = await peers.open('sender', { browser: engineOf(browserName) });
    const recipient = await peers.open('recipient', { browser: engineOf(browserName) });
    const secret = `Code d’accès : ${crypto.randomUUID()}\nIBAN FR76 3000 6000 0112 3456 7890 189 — « été » ✓`;

    const share = await createServerShare(sender, { text: secret, recipient: RECIPIENT });
    // v4: Gmail and the mail app, for every share (SPEC §18.2).
    await expect(sender.page.locator('#mailto-link')).toBeVisible();
    await expect(sender.page.locator('#sender-webmail a')).toHaveCount(1);
    await expect(sender.page.locator('#sender-webmail a')).toHaveText('Envoyer avec Gmail');
    const ack = await holdRequests(recipient.page, '**/api/verifications/*/ack');

    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#meta-mode')).toHaveText('Différé');
    await expect(recipient.page.locator('#p2p-privacy')).toBeHidden();
    await prove(recipient, RECIPIENT);

    await expect(recipient.page.locator('#revealed')).toBeVisible({ timeout: 30_000 });
    await expect(recipient.page.locator('#secret')).toBeVisible();
    expect(await recipient.page.locator('#secret').textContent()).toBe(secret);

    // Claimed and decrypted, ack held: the share is still readable, one claim spent.
    await expect.poll(ack.seen, { message: 'the page posts its read ack' }).toBe(1);
    await expect(recipient.page.locator('#revealed-note')).toHaveText(/Confirmation de la lecture/);
    const during = await getMeta(share.shareId);
    expect(during.status).toBe('active');
    expect(during.claimsLeft).toBe(2);

    ack.release();
    await expect(recipient.page.locator('#revealed-note')).toContainText('dernière lecture');
    expect((await getMeta(share.shareId)).status).toBe('exhausted');

    // The link no longer opens anything.
    const again = await recipient.newPage();
    await gotoPage(again, share.link);
    await expect(again.locator('#gone')).toBeVisible();
    await expect(again.locator('#gone-reason')).toContainText('déjà servi');
  });

  test('file round trip: sanitized name, byte-exact download, acked', { tag: '@pr' }, async ({ peers, browserName }) => {
    const sender = await peers.open('sender', { browser: engineOf(browserName) });
    const recipient = await peers.open('recipient', { browser: engineOf(browserName) });
    const content = keystreamBuffer(3 * 1024 * 1024 + 123, `server-file-${browserName}`);
    const name = 'rapport été <2026>.bin';
    const safeName = 'rapport été _2026_.bin'; // sanitizeFileName: reserved characters → _

    const share = await createServerShare(sender, {
      file: { name, mimeType: 'text/html', buffer: content }, // the declared type is never used by the recipient
      recipient: RECIPIENT,
    });
    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#meta-mode')).toHaveText('Différé');
    await prove(recipient, RECIPIENT);

    await expect(recipient.page.locator('#file-card')).toBeVisible({ timeout: 30_000 });
    await expect(recipient.page.locator('#file-name')).toHaveText(safeName);
    const file = await downloaded(await clickDownload(recipient.page, '#file-download'));
    expect(file.name).toBe(safeName);
    expect(file.size).toBe(content.length);
    expect(file.sha256).toBe(sha256Hex(content));

    await expect(recipient.page.locator('#revealed-note')).toContainText('dernière lecture', { timeout: 30_000 });
    const meta = await getMeta(share.shareId);
    expect(meta.status).toBe('exhausted');
    expect(meta.mode).toBe('server');
  });
});
