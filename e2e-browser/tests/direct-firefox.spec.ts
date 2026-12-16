// Direct (P2P) mode between engines (SPEC §12.4): every pair that involves Firefox. A Firefox recipient has no
// showSaveFilePicker, so the file streams to the download manager through the /dl/ service worker (sinks.js `sw`);
// Playwright's `download` event gives the finished file.
import type { Download } from '@playwright/test';
import { MiB, RECIPIENT, type BrowserName } from '../support/env';
import { test, expect, type Peers } from '../support/fixtures';
import { keystreamFile, type TestFile } from '../support/files';
import {
  CARD, SECTION, acceptOffer, createDirectShare, downloaded, openShare, pickerFile, prove, waitForState,
} from '../support/flows';
import { getMeta } from '../support/stack';

/** Sender in `from`, recipient in `to`; checks both ends and the received bytes. */
async function transfer(peers: Peers, from: BrowserName, to: BrowserName, file: TestFile): Promise<void> {
  const sender = await peers.open('sender', { browser: from });
  const recipient = await peers.open('recipient', { browser: to, hooks: to === 'chromium' ? { picker: {} } : {} });

  const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
  await openShare(recipient, share.link);
  await expect(recipient.page.locator('#meta-mode')).toHaveText(/^Direct/);
  await expect(recipient.page.locator('#p2p-privacy')).toBeVisible();
  await prove(recipient, RECIPIENT);

  let download: Promise<Download> | null = null;
  if (to === 'firefox') {
    download = recipient.page.waitForEvent('download', { timeout: 180_000 });
    download.catch(() => {}); // awaited below; never an unhandled rejection
  }
  const note = await acceptOffer(recipient, file.name);
  if (to === 'firefox') expect(note, 'Firefox receives through the service-worker sink').toContain('au fil de la réception');

  await waitForState(recipient.page, SECTION, 'done', { timeout: 180_000 });
  await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
  await expect(sender.page.locator('#p2p-status')).toContainText('Fichier remis');

  if (download) {
    const got = await downloaded(await download);
    expect(got.name).toBe(file.name);
    expect(got.size).toBe(file.size);
    expect(got.sha256).toBe(file.sha256);
    await expect(recipient.page.locator('#p2p-done-note')).toContainText('vos téléchargements');
  } else {
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
  }
  expect((await getMeta(share.shareId)).status).toBe('exhausted');
}

test.describe('Direct with Firefox', () => {
  test('Chromium sender → Firefox recipient, 8 MiB, service-worker download', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'vers-firefox-8Mio.bin', size: 8 * MiB, seed: 'pair-c-f' });
    await transfer(peers, 'chromium', 'firefox', file);
  });

  test('Chromium sender → Firefox recipient, text (r5): shown in the page, no download', { tag: '@pr' }, async ({ peers }) => {
    const secret = `code d’accès : 4815-1623-42 ✓\n${'x'.repeat(100_000)}`;
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'firefox' });
    const share = await createDirectShare(sender, { text: secret, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await expect(recipient.page.locator('#revealed')).toBeVisible({ timeout: 90_000 });
    expect(await recipient.page.locator('#secret').textContent()).toBe(secret);
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    await expect(sender.page.locator('#p2p-status')).toContainText('Texte remis');
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
  });

  test('Firefox sender → Chromium recipient, 24 MiB', { tag: '@nightly' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'depuis-firefox-24Mio.bin', size: 24 * MiB, seed: 'pair-f-c' });
    await transfer(peers, 'firefox', 'chromium', file);
  });

  test('Firefox ↔ Firefox, 24 MiB', { tag: '@nightly' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'firefox-firefox-24Mio.bin', size: 24 * MiB, seed: 'pair-f-f' });
    await transfer(peers, 'firefox', 'firefox', file);
  });
});
