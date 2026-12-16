// Long Direct-mode runs, Chromium ↔ Chromium (SPEC §12.4 @nightly): 1 GiB with a heap guard, tier-2 resume after a
// DataChannel loss, coturn paused mid-transfer, idle signaling. The forced-relay test lives in direct.spec.ts
// (tagged @pr and @nightly).
import { GiB, MiB, RECIPIENT } from '../support/env';
import { test, expect, type Peer } from '../support/fixtures';
import { keystreamFile } from '../support/files';
import {
  CARD, SECTION, acceptOffer, createDirectShare, openShare, pickerFile, prove, waitForState,
} from '../support/flows';
import { compose, getMeta, sleep, turnStatus } from '../support/stack';

const HEAP_LIMIT = 150_000_000; // JSHeapUsedSize < 150 MB on both pages during the 1 GiB transfer

let turnPaused = false;

test.afterEach(async () => {
  if (!turnPaused) return;
  await compose(['unpause', 'turn']).catch(() => {});
  turnPaused = false;
});

/** Samples the page's JSHeapUsedSize (CDP Performance domain) every second until stop(). */
async function heapSampler(peer: Peer): Promise<{ stop(): Promise<{ max: number; samples: number }> }> {
  const cdp = await peer.context.newCDPSession(peer.page);
  await cdp.send('Performance.enable');
  let max = 0;
  let samples = 0;
  let running = true;
  const loop = (async () => {
    while (running) {
      try {
        const { metrics } = await cdp.send('Performance.getMetrics');
        max = Math.max(max, metrics.find((m) => m.name === 'JSHeapUsedSize')?.value ?? 0);
        samples++;
      } catch {
        // page busy or gone: next tick
      }
      await sleep(1000);
    }
  })();
  return {
    async stop() {
      running = false;
      await loop;
      await cdp.detach().catch(() => {});
      return { max, samples };
    },
  };
}

/** Fraction of the file the recipient has written, from its <progress>. */
async function written(peer: Peer): Promise<number> {
  const bar = peer.page.locator('#p2p-progress');
  const value = Number(await bar.getAttribute('value'));
  const max = Number(await bar.getAttribute('max'));
  return max > 1 ? value / max : 0;
}

const mb = (n: number) => `${(n / 1e6).toFixed(1)} MB`;

test.describe('Direct, nightly', () => {
  test('1 GiB Chromium ↔ Chromium: byte-exact, JS heap bounded on both sides', { tag: '@nightly' }, async ({ peers }) => {
    test.setTimeout(40 * 60_000);
    const file = await keystreamFile({ name: 'gros-1Gio.bin', size: GiB, seed: 'nightly-1g' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    // On-disk profile: the picker stub writes to OPFS, whose in-memory quota would not hold 1 GiB.
    const recipient = await peers.open('recipient', { browser: 'chromium', persistent: true, hooks: { picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT, expectLocked: true });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await waitForState(recipient.page, SECTION, 'ready', { timeout: 90_000 });

    const heaps = [await heapSampler(sender), await heapSampler(recipient)];
    const started = Date.now();
    await acceptOffer(recipient, file.name);
    await waitForState(recipient.page, SECTION, 'done', { timeout: 30 * 60_000 });
    const seconds = (Date.now() - started) / 1000;
    const [senderHeap, recipientHeap] = await Promise.all(heaps.map((h) => h.stop()));
    await waitForState(sender.page, CARD, 'done', { timeout: 120_000 });

    test.info().annotations.push({
      type: 'transfer',
      description: `1 GiB in ${seconds.toFixed(0)} s (${mb(GiB / seconds)}/s); max JS heap sender ${mb(senderHeap.max)}, recipient ${mb(recipientHeap.max)}`,
    });
    expect(senderHeap.samples).toBeGreaterThan(0);
    expect(recipientHeap.samples).toBeGreaterThan(0);
    expect(senderHeap.max, 'sender JSHeapUsedSize').toBeLessThan(HEAP_LIMIT);
    expect(recipientHeap.max, 'recipient JSHeapUsedSize').toBeLessThan(HEAP_LIMIT);
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
  });

  test('DataChannel closed mid-transfer: tier-2 resume completes byte-exact', { tag: '@nightly' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'reprise-48Mio.bin', size: 48 * MiB, seed: 'nightly-resume' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', {
      browser: 'chromium',
      hooks: { picker: { writeDelayMs: 100 }, trackChannels: true },
    });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT, expectLocked: true });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    await expect.poll(() => written(recipient), { timeout: 60_000 }).toBeGreaterThan(0.25);

    // Close the negotiated channel: both pipes see `close` → new PeerConnection, new run, START{fromRecord: written}.
    const closed = await recipient.page.evaluate(() => {
      const open = (window.__e2e?.channels ?? []).filter((dc) => dc.readyState === 'open');
      for (const dc of open) dc.close();
      return open.length;
    });
    expect(closed).toBe(1);

    await waitForState(recipient.page, SECTION, 'done', { timeout: 180_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    expect(await recipient.states()).toContain('reconnecting');
    expect(await recipient.page.evaluate(() => window.__e2e?.pcs.length ?? 0)).toBeGreaterThan(1);
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
  });

  test('coturn paused > 30 s during a relayed transfer: it recovers', { tag: '@nightly' }, async ({ peers }) => {
    const turn = await turnStatus();
    test.skip(!turn.reachable, `relay test skipped: ${turn.reason}`);
    test.setTimeout(10 * 60_000);
    const file = await keystreamFile({ name: 'pause-relais-64Mio.bin', size: 64 * MiB, seed: 'nightly-turn-pause' });
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { relay: 'force' } });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { relay: 'force', picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT, expectLocked: true });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    await expect.poll(() => written(recipient), { timeout: 60_000 }).toBeGreaterThan(0.1);
    expect(await written(recipient), 'still running when coturn stops').toBeLessThan(0.9);

    turnPaused = true;
    await compose(['pause', 'turn']);
    try {
      await sleep(35_000);
    } finally {
      await compose(['unpause', 'turn']);
      turnPaused = false;
    }

    await waitForState(recipient.page, SECTION, 'done', { timeout: 5 * 60_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    expect(await recipient.states()).toContain('reconnecting');
    await expect(sender.page.locator('#p2p-path')).toHaveText('Via le relais oneSafe (toujours chiffré de bout en bout)');
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
  });

  test('signaling idle > 60 s: the sender stays online and the transfer works', { tag: '@nightly' }, async ({ peers }) => {
    test.setTimeout(5 * 60_000);
    const file = await keystreamFile({ name: 'patience-1Mio.bin', size: MiB, seed: 'nightly-idle' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await sleep(70_000); // > the 60 s idle timeouts of common proxies; the server pings every 25 s
    expect(await sender.states()).not.toContain('offline');
    await expect(sender.page.locator(CARD)).toHaveAttribute('data-state', 'waiting');
    expect((await getMeta(share.shareId)).presence).toBe('online');

    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    await waitForState(recipient.page, SECTION, 'done', { timeout: 120_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000 });
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
  });
});
