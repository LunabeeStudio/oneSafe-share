// r4 recipient page (oneSafe6_common/share-protocol/AMENDMENT-item.md §1.4, §2.3, §3; AMENDMENT-native.md §7.4, §8.2, §13, §17.2), Chromium:
// an `item` container (masked fields, reveal, copy, ack), an item bundle (plaintext notice), an unknown container type
// (no ack, session kept), the English locale on the three pages, and the offline copy of an app-sent Direct share.
// Budget: 5 creations, 1 real verification (the item case); the other proofs are stubbed in the page (support/items.ts).
import { RECIPIENT } from '../support/env';
import { test, expect } from '../support/fixtures';
import { gotoPage, openShare, prove } from '../support/flows';
import { countAcks, createAppDirectShare, createCraftedServerShare, itemVector, stubProof } from '../support/items';
import { getMeta } from '../support/stack';

const ITEM_HEAD = '{"v":2,"type":"item","size":__SIZE__}';

test.describe('r4 item containers', () => {
  test('item share: masked fields, reveal, copy, then the read ack', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    await recipient.context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const v = itemVector('i-basic');
    await sender.page.goto('/');
    const share = await createCraftedServerShare(sender.page, { headTemplate: ITEM_HEAD, content: v.itemJson, recipient: RECIPIENT });
    const acks = countAcks(recipient.page);

    await openShare(recipient, share.link);
    await expect(recipient.page.locator('#meta-mode')).toHaveText('Différé');
    await prove(recipient, RECIPIENT);

    const rp = recipient.page;
    await expect(rp.locator('#item-view')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#item-name')).toHaveText(v.item.name);
    await expect(rp.locator('#item-icon')).toBeHidden(); // i-basic has no icon
    await expect(rp.locator('#secret')).toBeHidden();
    await expect(rp.locator('#file-card')).toBeHidden();
    const rows = rp.locator('.item-field');
    await expect(rows).toHaveCount(4);
    // §1.3: password and otp masked (kind, and the secret flag), the unknown kind renders as text.
    expect(await rows.evaluateAll((lis) => lis.map((li) => [(li as HTMLElement).dataset.kind, (li as HTMLElement).dataset.masked]))).toEqual([
      ['text', 'false'], ['password', 'true'], ['otp', 'true'], ['text', 'false'],
    ]);
    await expect(rows.nth(0)).toContainText('alice');
    await expect(rows.nth(0).locator('.item-reveal')).toHaveCount(0);
    // A masked value is not in the DOM until revealed.
    const password = v.item.fields[1].value;
    const otp = v.item.fields[2].value;
    expect(await rp.locator('#item-view').textContent()).not.toContain(password);
    expect(await rp.locator('#item-view').textContent()).not.toContain(otp);
    await rows.nth(1).locator('.item-reveal').click();
    await expect(rows.nth(1).locator('.item-value')).toHaveText(password);
    await expect(rows.nth(1).locator('.item-reveal')).toHaveAttribute('data-open', 'true'); // the label flips Afficher/Masquer: no aria-pressed on top
    await rows.nth(1).locator('.item-reveal').click();
    await expect(rows.nth(1).locator('.item-value')).not.toContainText(password);
    // Copy works on a masked value (it stays out of the DOM).
    await rows.nth(2).locator('.item-copy').click();
    await expect(rows.nth(2).locator('.item-copy')).toHaveText('Copié');
    expect(await rp.evaluate(() => navigator.clipboard.readText())).toBe(otp);
    expect(await rp.locator('#item-view').textContent()).not.toContain(otp);
    // No field value in the title or the URL.
    for (const f of v.item.fields.filter((field) => field.value.length >= 5)) {
      expect(await rp.title()).not.toContain(f.value);
      expect(rp.url()).not.toContain(encodeURIComponent(f.value));
    }

    // Read ack as for a text: the share is consumed.
    await expect(rp.locator('#revealed-note')).toContainText('dernière lecture', { timeout: 30_000 });
    await expect(rp.locator('#revealed-note')).toContainText('Copiez les valeurs');
    expect(acks()).toBe(1);
    expect((await getMeta(share.shareId)).status).toBe('exhausted');
  });

  test('item bundle: download plus the plaintext notice', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    await sender.page.goto('/');
    const share = await createCraftedServerShare(sender.page, {
      headTemplate: '{"v":2,"type":"file","name":"Compte bancaire.zip","mime":"application/zip","size":__SIZE__,"itemBundle":true}',
      content: Buffer.from('PK\u0005\u0006' + '\u0000'.repeat(18), 'latin1'), // an empty zip: the page never parses it
      recipient: RECIPIENT,
    });
    const stub = await stubProof(recipient.page, share);
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT, { reply: false });

    const rp = recipient.page;
    await expect(rp.locator('#file-card')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#file-name')).toHaveText('Compte bancaire.zip');
    await expect(rp.locator('#bundle-note')).toBeVisible();
    await expect(rp.locator('#bundle-note')).toHaveText(
      'Ce fichier contient un fichier texte avec les valeurs en clair (mots de passe compris). Supprimez-le après usage.',
    );
    await expect(rp.locator('#item-view')).toBeHidden();
    await expect.poll(stub.acks).toBe(1);
  });

  test('unknown container type: update message, session kept, no ack', { tag: '@pr' }, async ({ peers }) => {
    const sender = await peers.open('sender', { browser: 'chromium' });
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    await sender.page.goto('/');
    const share = await createCraftedServerShare(sender.page, {
      headTemplate: '{"v":2,"type":"future","size":__SIZE__}',
      content: 'contenu d’une version future',
      recipient: RECIPIENT,
    });
    const stub = await stubProof(recipient.page, share);
    await openShare(recipient, share.link);
    await prove(recipient, RECIPIENT, { reply: false });

    const rp = recipient.page;
    await expect(rp.locator('#unsupported-type')).toBeVisible({ timeout: 30_000 });
    await expect(rp.locator('#unsupported-text')).toContainText('nécessite une version plus récente');
    await expect(rp.locator('#rejected')).toBeHidden(); // not the bad_container ("lien altéré") copy
    await expect(rp.locator('#steps-recipient li[data-step="receive"]')).toHaveAttribute('data-status', 'error');
    await rp.waitForTimeout(2_000);
    expect(stub.acks()).toBe(0);
    // The stored session and K1 stay: an updated page can still open the share.
    const kept = await rp.evaluate((id) => ({
      entry: localStorage.getItem(`oss.rx.${id}`) !== null,
      k1: sessionStorage.getItem(`k1:${id}`) !== null,
    }), share.shareId);
    expect(kept).toEqual({ entry: true, k1: true });
    expect((await getMeta(share.shareId)).status).toBe('active');
  });
});

test.describe('r4 English locale', () => {
  test('en-US browser: English on the home, recipient and security pages', { tag: '@pr' }, async ({ peers }) => {
    const visitor = await peers.open('visitor', { browser: 'chromium', locale: 'en-US' });
    const page = visitor.page;

    await page.goto('/');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await expect(page).toHaveTitle('oneSafe Share · Secure sharing');
    await expect(page.locator('#create-btn')).toHaveText('Create the secure link');
    await expect(page.locator('#steps-sender li[data-step="create"]')).toContainText('Create');
    await expect(page.locator('#recipient-why')).toContainText('We mustn’t see the full link');
    await expect(page.locator('#recipient-why-btn')).toHaveText('Why?');
    // Script texts too (a refused submit).
    await page.locator('#create-btn').click();
    await expect(page.locator('#create-error')).toHaveText('Enter the text to share.');

    // Recipient page, an item share (stubbed proof): every text in English, the item content as sent.
    const v = itemVector('i-basic');
    const share = await createCraftedServerShare(page, { headTemplate: ITEM_HEAD, content: v.itemJson, recipient: RECIPIENT });
    const rx = await visitor.newPage();
    visitor.page = rx;
    const stub = await stubProof(rx, share);
    await openShare(visitor, share.link, rx);
    await expect(rx.locator('html')).toHaveAttribute('lang', 'en');
    await expect(rx.locator('#intro-title')).toHaveText(/ sent you an encrypted secret$/);
    await expect(rx.locator('#meta-mode')).toHaveText('Stored');
    await expect(rx.locator('#prove-btn')).toHaveText('Confirm by e-mail');
    await prove(visitor, RECIPIENT, { reply: false });
    await expect(rx.locator('#item-view')).toBeVisible({ timeout: 30_000 });
    await expect(rx.locator('#revealed h1')).toHaveText(/^(From .+|Here is what was sent to you)$/);
    await expect(rx.locator('.item-field').nth(1).locator('.item-reveal')).toHaveText('Show');
    await expect(rx.locator('.item-field').nth(0)).toContainText(v.item.fields[0].label); // labels are the sender's
    await expect(rx.locator('#revealed-note')).toContainText('That was the last read', { timeout: 30_000 });
    expect(stub.acks()).toBe(1);

    // A server refusal shown from its code: an unknown share.
    await gotoPage(rx, `/s/${'A'.repeat(22)}#${'A'.repeat(43)}`);
    await expect(rx.locator('#gone-reason')).toHaveText('This share does not exist or was deleted.');

    // "Why is it secure", with the app section (native-13).
    await rx.goto('/securite');
    await expect(rx).toHaveTitle('oneSafe Share · Why is it secure');
    await expect(rx.locator('h2#application')).toHaveText('In the oneSafe app');
    await expect(rx.locator('#version-status')).toHaveAttribute('data-result', 'match', { timeout: 15_000 });
    await expect(rx.locator('#version-status')).toContainText('match the manifest');
  });

  test('fr-FR browser: the security page has the app section in French', { tag: '@pr' }, async ({ peers }) => {
    const visitor = await peers.open('visitor', { browser: 'chromium' });
    await visitor.page.goto('/securite');
    await expect(visitor.page.locator('html')).toHaveAttribute('lang', 'fr');
    await expect(visitor.page.locator('h2#application')).toHaveText('Dans l\'application oneSafe');
    await expect(visitor.page.locator('section:has(h2#application)')).toContainText('stockage chiffré');
    await expect(visitor.page.locator('section:has(h2#serveur)')).toContainText('le type d\'application (web, Android, iOS) et sa version');
  });
});

test.describe('r4 app sender', () => {
  test('Direct share sent from the app: "rouvrir oneSafe" offline copy', { tag: '@pr' }, async ({ peers }) => {
    const share = await createAppDirectShare(RECIPIENT);
    const recipient = await peers.open('recipient', { browser: 'chromium' });
    await openShare(recipient, share.link);
    const rp = recipient.page;
    expect((await getMeta(share.shareId)) as unknown as { senderKind: string }).toMatchObject({ senderKind: 'app' });
    await expect(rp.locator('#meta-mode')).toHaveText('Direct (depuis l’application oneSafe)');
    await expect(rp.locator('#meta-presence')).toHaveText('Hors ligne pour le moment');
    await expect(rp.locator('#presence-note')).toBeVisible();
    await expect(rp.locator('#presence-note')).toContainText('L’expéditeur doit rouvrir oneSafe pour que le transfert démarre.');
  });
});
