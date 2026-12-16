// r3 UX in Direct mode, Chromium ↔ Chromium (SPEC §18, browser additions of §18.13): steppers through a whole
// transfer, live proof stages, animation (pause control, reduced motion), the sender's Gmail link, and U11 re-claims
// without a new e-mail (after an integrity failure, after a reload before the claim, after a reload during the
// transfer), the single-tab guard, and no resume after `auth_failed`.
// Budget (per-IP limits shared by the whole run): one creation and one verification per test.
import { KiB, MiB, RECIPIENT } from '../support/env';
import { test, expect } from '../support/fixtures';
import { keystreamFile } from '../support/files';
import {
  CARD, SECTION, acceptOffer, createDirectShare, gotoPage, holdFirstRequest, openShare, pickerFile, prove,
  waitForState,
} from '../support/flows';
import { getMeta, sleep } from '../support/stack';
import {
  animationPlayStates, currentStep, expectFinalStep, expectInOrder, expectNoInlineStyle, expectNoMailInStorage,
  expectProofStages, expectWebmailLink, mailtoFields, runningAnimations, rxEntries, uxRecord, watchRequests,
} from '../support/ux';

const VERIFICATION_POST = /^\/api\/shares\/[^/]+\/verifications$/;
const RESUME = /^\/api\/verifications\/[0-9a-f]{32}\/resume$/;

test.describe('r3 UX, Direct', () => {
  test('steppers, proof stages, animation (pause; reduced motion), Gmail link for the sender', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'etapes-16Mio.bin', size: 16 * MiB, seed: 'ux-direct-steps' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    // Reduced motion on the recipient only: its figure must stand still while the sender's animates and pauses.
    // A slow disk (≈ 5 MiB/s) keeps both sides in `working` long enough to look at them.
    const recipient = await peers.open('recipient', {
      browser: 'chromium',
      reducedMotion: 'reduce',
      hooks: { picker: { writeDelayMs: 200 } },
    });
    const sp = sender.page;
    const rp = recipient.page;

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await expect(sp.locator('#steps-sender li[data-step="transfer"]')).toBeVisible();
    await expect(sp.locator('#steps-sender li[data-step="open"]')).toBeHidden();
    expect(await currentStep(sp, 'steps-sender')).toBe('send-link');
    // The sender's Gmail link in Direct mode too (hint from /api/eligibility, fetched beside the engine's create).
    await expect(sp.locator('#sender-webmail a')).toHaveCount(1, { timeout: 30_000 });
    await expectWebmailLink(
      sp.locator('#sender-webmail a'),
      'gmail',
      mailtoFields(await sp.locator('#mailto-link').getAttribute('href')),
      'Envoyer avec Gmail',
    );
    // v4: copying the link does not move the steps ("Envoyer le lien" stays current until the transfer starts).
    await sp.locator('#copy-link').click();
    expect(await currentStep(sp, 'steps-sender')).toBe('send-link');

    await openShare(recipient, share.link);
    await expect(rp.locator('#steps-recipient li[data-step="receive"]')).toContainText('Recevoir');
    await prove(recipient, RECIPIENT);
    // The proof step offers Gmail (no hint for the dev zone) and the mail app link, both primary (§18.2, v4).
    await expect(rp.locator('#mail-actions > *')).toHaveCount(2);
    await expect(rp.locator('#webmail')).toHaveAttribute('data-provider', 'gmail');
    await expect(rp.locator('#mailto')).toHaveClass(/\bprimary\b/);

    await waitForState(rp, SECTION, 'ready', { timeout: 90_000 });
    await waitForState(sp, CARD, 'awaiting-accept', { timeout: 30_000 });
    expect(await currentStep(sp, 'steps-sender')).toBe('transfer');
    expect(await currentStep(rp, 'steps-recipient')).toBe('receive');

    // Sender `working` (awaiting-accept, stable until the click): the pause control (WCAG 2.2.2).
    const anim = sp.locator('#transfer-anim');
    const toggle = sp.locator('#anim-toggle');
    await expect(anim).toHaveAttribute('data-anim', 'working');
    await expect(anim).toBeVisible();
    await expect(toggle).toBeVisible();
    await expect(toggle).toHaveText("Mettre l'animation en pause");
    await expect(toggle).toHaveAttribute('aria-pressed', 'false');
    const running = await animationPlayStates(sp);
    expect(running.length, 'animated elements while working').toBeGreaterThan(0);
    expect(running.every((s) => s === 'running'), running.join(', ')).toBe(true);
    await toggle.click();
    await expect(anim).toHaveAttribute('data-paused', '');
    await expect(toggle).toHaveAttribute('aria-pressed', 'true');
    await expect.poll(async () => [...new Set(await animationPlayStates(sp))]).toEqual(['paused']);

    await acceptOffer(recipient, file.name);
    // Recipient `working` under reduced motion: nothing moves, no pause button, the <progress> stays.
    await expect(rp.locator('#transfer-anim')).toHaveAttribute('data-anim', 'working', { timeout: 30_000 });
    expect(await runningAnimations(rp), 'animations under prefers-reduced-motion').toEqual([]);
    await expect(rp.locator('#anim-toggle')).toBeHidden();
    await expect(rp.locator('#p2p-progress')).toBeVisible();
    await expect(rp.locator('#p2p-progress-text')).toBeVisible();

    await waitForState(rp, SECTION, 'done', { timeout: 120_000 });
    await waitForState(sp, CARD, 'done', { timeout: 60_000 });
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });

    // Completion moment on both sides; the pause choice ended with `working`; reduced motion: static and visible.
    await expect(anim).toHaveAttribute('data-anim', 'done');
    await expect(anim).not.toHaveAttribute('data-paused');
    await expect(sp.locator('#transfer-anim .ta-done')).toBeVisible();
    await expect(toggle).toBeHidden();
    await expect(rp.locator('#transfer-anim')).toHaveAttribute('data-anim', 'done');
    await expect(rp.locator('#transfer-anim .ta-done')).toBeVisible();
    expect(await runningAnimations(rp)).toEqual([]);

    // Recorders: every stepper change, the final one included, kept exactly one current step.
    const tx = await uxRecord(sp);
    expect(tx.steps['steps-sender'], 'sender steps').toEqual(['create', 'send-link', 'transfer', 'done']);
    expect(tx.stepErrors, 'sender: exactly one aria-current at every moment').toEqual([]);
    await expectFinalStep(sp, 'steps-sender');
    expectInOrder(tx.attrs['transfer-anim@data-anim'], ['working', 'done'], 'sender #transfer-anim');

    const rx = await uxRecord(rp);
    expect(rx.steps['steps-recipient'], 'recipient steps').toEqual(['prove', 'receive']);
    expect(rx.stepErrors, 'recipient: exactly one aria-current at every moment').toEqual([]);
    await expectFinalStep(rp, 'steps-recipient');
    expectProofStages(rx.attrs['proof-progress@data-stage']);
    expectInOrder(rx.attrs['transfer-anim@data-anim'], ['working', 'done'], 'recipient #transfer-anim');

    expect(Object.keys(await rxEntries(rp)), 'stored session removed on done').toEqual([]);
    await expectNoMailInStorage(rp);
    await expectNoInlineStyle(sp);
    await expectNoInlineStyle(rp);
  });

  test('re-claim after an integrity failure: #p2p-retry resumes without a new e-mail (counted)', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'reprise-4Mio.bin', size: 4 * MiB, seed: 'ux-direct-retry' });
    // The sender alters one DATA frame of the first run only: the resumed run is clean.
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { tamperDataIndex: 5 } });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });
    const rp = recipient.page;

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT); // the only DKIM proof of this test
    await acceptOffer(recipient, file.name);
    await waitForState(rp, SECTION, 'failed', { timeout: 60_000 });
    await expect(rp.locator('#p2p-status')).toContainText('Données altérées');
    await waitForState(sender.page, CARD, 'failed', { timeout: 30_000 });
    expect(await sender.page.evaluate(() => window.__e2e?.tampered)).toBe(5);
    // Resumable: the stored session (nonce only, the mail content is gone after the verdict) stays.
    const key = `oss.rx.${share.shareId}`;
    expect((await rxEntries(rp))[key], 'stored session after a failure').toBeTruthy();
    await expectNoMailInStorage(rp);
    expect((await getMeta(share.shareId)).claimsLeft).toBe(2);

    const resumes = watchRequests(rp, RESUME);
    await expect(rp.locator('#p2p-retry')).toBeVisible();
    await rp.locator('#p2p-retry').click();
    await expect(rp.locator('#resume-note')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#resume-note')).toContainText('pas besoin de renvoyer');
    await expect.poll(() => rp.locator(SECTION).getAttribute('data-state'), { timeout: 30_000 }).not.toBe('failed');
    expect(resumes.length, 'POST /resume').toBeGreaterThan(0);

    await acceptOffer(recipient, file.name);
    await waitForState(rp, SECTION, 'done', { timeout: 120_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000, stopOn: ['closed'] });
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });

    expect(recipient.api.filter((c) => c.method === 'POST' && VERIFICATION_POST.test(c.path)), 'no second proof').toHaveLength(1);
    const meta = await getMeta(share.shareId);
    expect(meta.status).toBe('exhausted');
    expect(meta.claimsLeft, 'the resumed attempt counted as a claim').toBe(1);
    expect(Object.keys(await rxEntries(rp))).toEqual([]);
  });

  test('recipient reloaded right after the proof (before the claim): resumes from storage, no new e-mail', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'recharge-2Mio.bin', size: 2 * MiB, seed: 'ux-direct-reload-verified' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: {} } });
    const rp = recipient.page;

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    // The first claim is held (it never reaches the server): the session is `verified`, not claimed, at the reload.
    const claim = await holdFirstRequest(rp, '**/api/verifications/*/claim');
    await prove(recipient, RECIPIENT);
    await expect.poll(claim.seen, { message: 'the recipient claims after the proof', timeout: 90_000 }).toBe(1);
    const resumes = watchRequests(rp, RESUME);
    await rp.reload();
    await claim.drop();

    // Automatic resume (stored `verified` session): same nonce, no proof step, the resume note.
    await expect(rp.locator('#resume-note')).toBeVisible({ timeout: 30_000 });
    expect(resumes.length, 'POST /resume after the reload').toBeGreaterThan(0);
    await acceptOffer(recipient, file.name);
    await waitForState(rp, SECTION, 'done', { timeout: 120_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000, stopOn: ['closed'] });
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });

    expect(recipient.api.filter((c) => c.method === 'POST' && VERIFICATION_POST.test(c.path)), 'no second proof').toHaveLength(1);
    const meta = await getMeta(share.shareId);
    expect(meta.status).toBe('exhausted');
    expect(meta.claimsLeft, 'one counted claim (the held one never reached the server)').toBe(2);
    const rx = await uxRecord(rp); // the document after the reload
    // v4: « Confirmer par e-mail » is the first step, current while the page loads; "no new e-mail" is the single
    // verification POST checked above. Here: the steps went straight on to receiving.
    expect(rx.steps['steps-recipient'], 'recipient steps after the reload').toEqual(['prove', 'receive']);
    await expectFinalStep(rp, 'steps-recipient');
    expect(Object.keys(await rxEntries(rp))).toEqual([]);
  });

  test('recipient reloaded during the transfer: resume only on click; a second tab is held off', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'onglets-24Mio.bin', size: 24 * MiB, seed: 'ux-direct-reload-claimed' });
    const sender = await peers.open('sender', { browser: 'chromium' });
    // Slow disk (≈ 4 MiB/s): the transfer lasts long enough for a reload, then for a second tab.
    const recipient = await peers.open('recipient', { browser: 'chromium', hooks: { picker: { writeDelayMs: 250 } } });
    const rp = recipient.page;

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await acceptOffer(recipient, file.name);
    await waitForState(rp, SECTION, 'transferring', { timeout: 60_000 });
    await expect.poll(async () => Number(await rp.locator('#p2p-progress').getAttribute('value')), { timeout: 30_000 }).toBeGreaterThan(0);
    expect((await getMeta(share.shareId)).claimsLeft).toBe(2);

    // Reload: the session is `claimed` → no automatic resume (it would spend a claim), the intro offers it.
    const resumes = watchRequests(rp, RESUME);
    const claims = watchRequests(rp, /\/claim$/);
    await rp.reload();
    await expect(rp.locator('#intro')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#resume-btn')).toBeVisible();
    await expect(rp.locator('#resume-btn')).toHaveText('Reprendre la réception (sans nouvel e-mail)');
    await expect(rp.locator('#prove-btn')).toBeVisible(); // a new proof stays possible
    await sleep(2000);
    expect(resumes, 'no /resume before the click').toEqual([]);
    expect(claims, 'no claim before the click').toEqual([]);
    expect((await getMeta(share.shareId)).claimsLeft).toBe(2);

    await rp.locator('#resume-btn').click();
    await expect(rp.locator('#resume-note')).toBeVisible({ timeout: 30_000 });
    expect(resumes.length, 'POST /resume on the click').toBeGreaterThan(0);
    await acceptOffer(recipient, file.name);
    await waitForState(rp, SECTION, 'transferring', { timeout: 60_000 });

    // Second tab of the same browser on the same full link, during the transfer: held off by the single-tab guard,
    // without any status, resume, claim, proof or signaling request.
    const tab = await recipient.newPage();
    const forbidden = watchRequests(tab, /\/(status|events|resume|claim|signal|ack)$|\/verifications$/);
    const sockets: string[] = [];
    tab.on('websocket', (ws) => sockets.push(ws.url()));
    await gotoPage(tab, share.link);
    await expect(tab.locator('#other-tab')).toBeVisible({ timeout: 30_000 });
    // Not a live region: focus goes to the heading, whose description carries the sentence (one announcement, not two).
    await expect(tab.locator('#other-tab')).not.toHaveAttribute('role', /.+/);
    await expect(tab.locator('#other-tab h1')).toHaveAccessibleDescription(/déjà ouvert dans un autre onglet/);
    await expect(tab.locator('#other-tab-text')).toContainText('déjà ouvert dans un autre onglet');
    await expect(tab.locator('#intro')).toBeHidden();
    await expect(tab.locator('#steps-recipient')).toBeHidden();
    await sleep(1500);
    expect(forbidden, 'requests of the held-off tab').toEqual([]);
    expect(sockets, 'sockets of the held-off tab').toEqual([]);

    await waitForState(rp, SECTION, 'done', { timeout: 180_000 });
    await waitForState(sender.page, CARD, 'done', { timeout: 60_000, stopOn: ['closed'] });
    expect(await pickerFile(recipient)).toEqual({ size: file.size, sha256: file.sha256 });
    expect(forbidden, 'requests of the held-off tab').toEqual([]);
    await recipient.closePage(tab);

    expect(recipient.api.filter((c) => c.method === 'POST' && VERIFICATION_POST.test(c.path)), 'no second proof').toHaveLength(1);
    const meta = await getMeta(share.shareId);
    expect(meta.status).toBe('exhausted');
    expect(meta.claimsLeft, 'the resumed attempt counted, the second tab did not').toBe(1);
    expect(Object.keys(await rxEntries(rp))).toEqual([]);
  });

  test('auth_failed (altered CONFIRM): the stored session is dropped, #p2p-retry asks for a new proof', { tag: '@pr' }, async ({ peers }) => {
    const file = await keystreamFile({ name: 'confirm.bin', size: 64 * KiB, seed: 'ux-direct-auth' });
    const sender = await peers.open('sender', { browser: 'chromium', hooks: { tamperConfirm: true } });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    const rp = recipient.page;

    const share = await createDirectShare(sender, { file: file.path, recipient: RECIPIENT });
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT);
    await waitForState(rp, SECTION, 'failed', { timeout: 90_000 });
    expect(await sender.page.evaluate(() => window.__e2e?.confirmTampered)).toBe(true);
    await expect(rp.locator(SECTION)).toContainText('authentifiée');
    expect(await recipient.states()).not.toContain('ready');
    expect(Object.keys(await rxEntries(rp)), 'no resumable session after auth_failed').toEqual([]);

    const resumes = watchRequests(rp, RESUME);
    await expect(rp.locator('#p2p-retry')).toBeVisible();
    await rp.locator('#p2p-retry').click();
    // Back to the intro for a new proof: no resume offered, none attempted.
    await expect(rp.locator('#intro')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#resume-btn')).toBeHidden();
    await expect(rp.locator('#prove-btn')).toBeVisible();
    await sleep(1500);
    expect(resumes, 'no /resume after auth_failed').toEqual([]);
    expect(recipient.api.filter((c) => c.method === 'POST' && VERIFICATION_POST.test(c.path))).toHaveLength(1);
  });
});
