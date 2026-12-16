// Direct (P2P) mode, Chromium ↔ Chromium, through the real pages (SPEC §1.2, §3, §12.4 @pr). The recipient's
// showSaveFilePicker is stubbed to an OPFS file (hooks.ts) so the received bytes can be hashed in the page.
import { KiB, MiB, RECIPIENT } from '../support/env';
import { test, expect } from '../support/fixtures';
import { keystreamFile } from '../support/files';
import {
  CARD, SECTION, acceptOffer, clickDownload, createDirectShare, downloaded, holdRequests, openShare,
  pickerFile, prove, waitForState,
} from '../support/flows';
import { getConfig, getMeta, simulateReply, sleep, turnStatus } from '../support/stack';

const PATH_DIRECT = 'Connexion directe';
const PATH_RELAY = 'Via le relais oneSafe (toujours chiffré de bout en bout)';
const AUDIT_LIMIT = 64 * 1024; // SPEC §12.4: signaling bytes < 64 KB, no HTTP body carries ciphertext

/** In the page: one recipient signaling attempt (SPEC §4.2 hello), reporting the close and the message types seen. */
async function signalAttempt({ nonce, build }: { nonce: string; build: string }) {
  return new Promise<{ code: number; reason: string; types: string[] }>((resolve) => {
    const types: string[] = [];
    const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/verifications/${nonce}/signal`);
    const timer = setTimeout(() => {
      ws.close();
      resolve({ code: -1, reason: 'timeout', types });
    }, 15_000);
    ws.onopen = () => ws.send(JSON.stringify({ sig: 1, build, seq: 0, t: 'hello', b: {} }));
    ws.onmessage = (e) => {
      try {
        types.push(String(JSON.parse(String(e.data)).t));
      } catch {
        types.push('?');
      }
    };
    ws.onclose = (e) => {
      clearTimeout(timer);
      resolve({ code: e.code, reason: e.reason, types });
    };
  });
}

test.describe('Direct, Chromium ↔ Chromium', () => {
  test('40 MiB, direct path, byte-exact, read counted on ack, frame audit', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'transfert-40Mio.bin', size: 40 * MiB, seed: 'direct-40' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });

    // > 25 MiB: Direct is selected and locked by itself.
    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT, expectLocked: true });

    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#meta-mode')).toHaveText(/^Direct/);
    await expect(recipient.page.locator('#meta-presence')).toHaveText('En ligne');
    // The IP notice is on the intro before any proof (the IP reaches the sender right after `verified`).
    await expect(recipient.page.locator('#p2p-privacy')).toBeVisible();
    await prove(recipient, RECIPIENT);

    // No bulk data before the explicit "Enregistrer" click: the sender waits in awaiting-accept.
    await waitForState(recipient.page, SECTION, 'ready', { timeout: 90_000 });
    await waitForState(sender.page, CARD, 'awaiting-accept', { timeout: 30_000 });
    await sleep(1500);
    await expect(sender.page.locator(CARD)).toHaveAttribute('data-state', 'awaiting-accept');
    const note = await acceptOffer(recipient, file.name);
    expect(note).toContain('remplacé immédiatement'); // picker sink

    await waitForState(recipient.page, SECTION, 'done', { timeout: 180_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    await expect(sender.page.locator('#p2p-status')).toContainText('Fichier remis');
    await expect(sender.page.locator('#p2p-path')).toHaveText(PATH_DIRECT);
    await expect(recipient.page.locator('#p2p-status')).toHaveText('Fichier reçu et vérifié.');

    const got = await pickerFile(recipient);
    expect(got, 'the picker file exists').not.toBeNull();
    expect(got!.size).toBe(file.size);
    expect(got!.sha256).toBe(file.sha256);

    expect((await getMeta(share.shareId)).status).toBe('exhausted');
    // The server closes both sockets after `done`: the sender is no longer present.
    await expect.poll(async () => (await getMeta(share.shareId)).presence).not.toBe('online');

    // Frame audit: the ciphertext went over the DataChannel only.
    for (const peer of [sender, recipient]) {
      expect(peer.wsBytes, `${peer.name} signaling bytes`).toBeLessThan(AUDIT_LIMIT);
      expect(peer.largestApiBody(), `${peer.name} largest /api/ body`).toBeLessThan(AUDIT_LIMIT);
    }
    expect(sender.api.some((c) => c.method === 'PUT'), 'no fallback upload').toBe(false);
  });

  test('text (r5): no "Enregistrer" click, shown as in server mode, read counted on ack', { tag: '@pr' }, async ({ peers }) => {
    // ≈ 200 KB of UTF-8: several records, so the credit window is granted without any click.
    const secret = `IBAN FR76 3000 6000 0112 3456 7890 189\n${'mot de passe é€ '.repeat(10_000)}`;
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });

    const share = await createDirectShare(sender, { text: secret, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#meta-mode')).toHaveText(/^Direct/);
    await prove(recipient, RECIPIENT);

    await expect(recipient.page.locator('#revealed')).toBeVisible({ timeout: 90_000 });
    expect(await recipient.page.locator('#secret').textContent()).toBe(secret);
    await expect(recipient.page.locator('#copy-secret')).toBeVisible();
    await expect(recipient.page.locator('#file-card')).toBeHidden();
    await expect(recipient.page.locator('#revealed-note')).toContainText('sans passer par notre serveur');
    expect(await recipient.states()).not.toContain('ready'); // never offered, never saved

    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    await expect(sender.page.locator('#p2p-status')).toContainText('Texte remis'); // acked: a valid done{ackToken}
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
    for (const peer of [sender, recipient]) {
      expect(peer.wsBytes, `${peer.name} signaling bytes`).toBeLessThan(AUDIT_LIMIT);
      expect(peer.largestApiBody(), `${peer.name} largest /api/ body`).toBeLessThan(AUDIT_LIMIT);
    }
    expect(sender.api.some((c) => c.method === 'PUT'), 'no fallback upload').toBe(false);
  });

  test('10 KiB (one record): finalizing until the ack is accepted, then done on both sides', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'petit.txt', size: 10 * KiB, seed: 'direct-10k' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#p2p-privacy')).toBeVisible();
    const ack = await holdRequests(recipient.page, '**/api/verifications/*/ack');
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);

    // The file is complete and verified, the ack is held: nothing is consumed yet.
    await expect.poll(ack.seen, { message: 'the recipient posts its read ack', timeout: 30_000 }).toBe(1);
    await waitForState(recipient.page, SECTION, 'finalizing');
    await waitForState(sender.page, CARD, 'finalizing', { timeout: 30_000 });
    const during = await getMeta(share.shareId);
    expect(during.status).toBe('active');
    expect(during.claimsLeft).toBe(2);

    ack.release();
    await waitForState(recipient.page, SECTION, 'done');
    await waitForState(sender.page, CARD, 'done', { timeout: 30_000 });
    await expect(sender.page.locator('#p2p-status')).toContainText('Fichier remis'); // acked: a valid done{ackToken}
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
    const got = await pickerFile(recipient);
    expect(got).toEqual({ size: file.size, sha256: file.sha256 });
  });

  test('relay forced on both sides: path relay, byte-exact', { tag: ['@pr', '@nightly'] }, async ({ peers }) => {
    const turn = await turnStatus();
    test.skip(!turn.reachable, `relay test skipped: ${turn.reason}`);
    const file = await keystreamFile({ name: 'relais-8Mio.bin', size: 8 * MiB, seed: 'direct-relay' });
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { relay: 'force' } });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { relay: 'force', picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    // coturn caps each allocation at TURN_MAX_BPS (25 Mbit/s by default).
    await waitForState(recipient.page, SECTION, 'done', { timeout: 120_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    await expect(sender.page.locator('#p2p-path')).toHaveText(PATH_RELAY);
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
  });

  test('tampered DATA frame: integrity abort, no completed file', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'altere-4Mio.bin', size: 4 * MiB, seed: 'direct-tamper' });
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { tamperDataIndex: 5 } });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);

    await waitForState(recipient.page, SECTION, 'failed', { timeout: 60_000 });
    await expect(recipient.page.locator('#p2p-status')).toContainText('Données altérées');
    await expect(recipient.page.locator('#p2p-error')).toContainText('incomplet');
    await expect(recipient.page.locator('#p2p-download')).toBeHidden();
    expect(await sender.page.evaluate(() => window.__e2e?.tampered)).toBe(5);
    expect(await recipient.states()).not.toContain('done');

    const left = await pickerFile(recipient);
    expect(left === null || left.size < file.size, 'the partial picker file is removed (or at least never complete)').toBe(true);
    await waitForState(sender.page, CARD, 'failed', { timeout: 30_000 });
    expect((await getMeta(share.shareId)).status).toBe('active'); // a failure never burns the read
  });

  test('sender closes the tab mid-transfer: the recipient stops, nothing is presented as complete', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'interrompu-32Mio.bin', size: 32 * MiB, seed: 'direct-close' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    // A slow disk (≈ 4 MiB/s) keeps the transfer running; a lost sender is given up after 20 s.
    const recipient = await peers.open('recipient', {
      browser: 'chromium',
      hooks: { picker: { writeDelayMs: 250 }, engine: { progressTimeoutMs: 20_000 } },
    });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT, expectLocked: true });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    await waitForState(recipient.page, SECTION, 'transferring', { timeout: 60_000 });
    await expect
      .poll(async () => Number(await recipient.page.locator('#p2p-progress').getAttribute('value')), { timeout: 30_000 })
      .toBeGreaterThan(0);

    await sender.closePage(); // pagehide: bye + beacon close

    const end = await waitForState(recipient.page, SECTION, ['closed', 'failed'], { timeout: 90_000 });
    if (end === 'closed') {
      await expect(recipient.page.locator('#p2p-status')).toContainText('fermé sa page');
      const meta = await getMeta(share.shareId);
      expect(meta.status).toBe('closed');
      expect(meta.presence).toBe('closed');
    }
    expect(await recipient.states()).not.toContain('done');
    await expect(recipient.page.locator('#p2p-download')).toBeHidden();
    const left = await pickerFile(recipient);
    expect(left === null || left.size < file.size, 'no complete file is left behind').toBe(true);
  });

  test('ICE cannot connect (≤ 25 MiB): fallback to the server, same link, no second proof', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'repli-5Mio.bin', size: 5 * MiB, seed: 'direct-fallback' });
    // Relay only, through a dead TURN: no candidate at all. Connection attempts time out after 3 s instead of 30 s.
    const failing = { relay: 'unreachable', engine: { connectTimeoutMs: 3_000 } } as const;
    const sender = await peers.open('sender', { browser: 'chromium', hooks: failing });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { ...failing, picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT); // the only DKIM proof of this test

    // First attempt + 3 rebuilds time out: the sender gives up and offers the server instead.
    await waitForState(sender.page, CARD, 'failed', { timeout: 120_000 });
    await expect(sender.page.locator('#p2p-fallback')).toBeVisible();
    await expect(sender.page.locator('#p2p-failed-note')).toContainText('Le même lien continuera de fonctionner');
    // The recipient keeps its verified session open for that fallback.
    await waitForState(recipient.page, SECTION, 'failed', { timeout: 60_000 });
    await expect(recipient.page.locator('#p2p-status')).toContainText('déposer le secret sur le serveur');
    expect(await recipient.states()).not.toContain('ready');

    // The recipient's server-mode claim is held until the sender's tab is closed: after `fallback-done`, closing the
    // sender page must not touch the server copy.
    const claim = await holdRequests(recipient.page, '**/api/verifications/*/claim');
    await sender.page.locator('#p2p-fallback').click();
    await waitForState(sender.page, CARD, 'fallback-done', { timeout: 60_000, stopOn: ['closed'] }); // from `failed`
    await expect(sender.page.locator('#p2p-status')).toContainText('Fichier déposé sur le serveur');
    await expect.poll(() => sender.api.some((c) => c.method === 'PUT' && c.path.endsWith('/ciphertext'))).toBe(true);
    await expect.poll(claim.seen, { message: 'switched → server-mode claim', timeout: 30_000 }).toBeGreaterThan(0);
    await sender.closePage();
    await sleep(1000); // let a pagehide beacon, if any, reach the server first
    claim.release();

    await expect(recipient.page.locator('#file-card')).toBeVisible({ timeout: 30_000 });
    const got = await downloaded(await clickDownload(recipient.page, '#file-download'));
    expect(got.name).toBe(file.name);
    expect(got.size).toBe(file.size);
    expect(got.sha256).toBe(file.sha256);
    await expect(recipient.page.locator('#revealed-note')).toContainText('dernière lecture', { timeout: 30_000 });
    expect(await recipient.states()).toContain('switched');
    const meta = await getMeta(share.shareId);
    expect(meta.mode).toBe('server');
    expect(meta.status).toBe('exhausted');
  });

  test('an unverified recipient cannot join: no peer-ready, no ICE before the DKIM proof', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'attente.bin', size: 64 * KiB, seed: 'direct-gate' });
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { trackChannels: true } });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });
    const stranger = await peers.open('stranger', { browser: 'chromium' });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    const nonce = await prove(recipient, RECIPIENT, { reply: false }); // pending: the e-mail is not sent yet
    const { build } = await getConfig();

    // Check 1 (SPEC §4.5): the recipient socket of a pending verification is refused after hello, with 4403.
    const pending = await recipient.page.evaluate(signalAttempt, { nonce, build });
    expect(pending.code, `close ${pending.code} ${pending.reason}`).toBe(4403);
    expect(pending.reason).toBe('not_verified');
    expect(pending.types).not.toContain('peer-ready');
    expect(pending.types).not.toContain('turn-creds');

    // Without the session cookie (another browser profile, same origin) the upgrade itself is refused (HTTP 403).
    await stranger.page.goto('/');
    const foreign = await stranger.page.evaluate(signalAttempt, { nonce, build });
    expect(foreign.code).toBe(1006);
    expect(foreign.types).toEqual([]);

    // The sender saw the attempt live, stayed `waiting` and never created a PeerConnection (no IP left its browser).
    await expect(sender.page.locator('#p2p-attempts')).toContainText('confirme sa boîte');
    await sleep(1000);
    await expect(sender.page.locator(CARD)).toHaveAttribute('data-state', 'waiting');
    expect(await sender.page.evaluate(() => window.__e2e?.pcs.length)).toBe(0);
    expect(await sender.states()).not.toContain('connecting');

    // Positive control: the same session, once proven, pairs at once (the gate was the proof, nothing else).
    await simulateReply(nonce, RECIPIENT);
    await waitForState(recipient.page, SECTION, 'ready', { timeout: 90_000 });
    await waitForState(sender.page, CARD, 'awaiting-accept', { timeout: 30_000 });
    expect(await sender.page.evaluate(() => window.__e2e?.pcs.length)).toBeGreaterThan(0);
    await expect(sender.page.locator('#p2p-attempts')).toContainText('a confirmé sa boîte');
  });
});
