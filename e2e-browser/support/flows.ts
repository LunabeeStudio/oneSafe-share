// User journeys through the real pages (DOM contract: oneSafe6_common/share-protocol/SPEC.md §13.2): create a share, open it, prove the
// address with the dev DKIM reply, receive. Every wait fails early, with the page's own status text, when the
// flow reaches a state it cannot leave.
import type { Download, Page, Route } from '@playwright/test';
import { BASE_URL } from './env';
import { expect, type Peer } from './fixtures';
import { hashFile } from './files';
import { opfsDigest } from './hooks';
import { shareIdOf, simulateReply } from './stack';

export type Created = { link: string; shareId: string };
export type FilePayload = string | { name: string; mimeType: string; buffer: Buffer };

export const CARD = '#p2p-card'; // sender (index.html)
export const SECTION = '#p2p-section'; // recipient (s.html)
const DEAD_ENDS = ['failed', 'closed', 'expired'];
const GOTO_TIMEOUT_MS = 20_000; // a local page loads in well under a second; see gotoPage

/**
 * Polls `selector`'s data-state until it is one of `wanted`. Stops early on a state of `stopOn` (by default the
 * dead ends that are not wanted) and reports the page's status line.
 */
export async function waitForState(
  page: Page,
  selector: string,
  wanted: string | string[],
  { timeout = 60_000, stopOn }: { timeout?: number; stopOn?: string[] } = {},
): Promise<string> {
  const want = Array.isArray(wanted) ? wanted : [wanted];
  const stops = stopOn ?? DEAD_ENDS.filter((s) => !want.includes(s));
  const deadline = Date.now() + timeout;
  let state: string | null = null;
  for (;;) {
    state = await page.locator(selector).getAttribute('data-state', { timeout: 5_000 }).catch(() => null);
    if (state && want.includes(state)) return state;
    if ((state && stops.includes(state)) || Date.now() > deadline) break;
    await page.waitForTimeout(200);
  }
  const status = ((await page.locator('#p2p-status').textContent().catch(() => '')) || '').trim();
  const error = (await page.locator('#p2p-error').isVisible().catch(() => false))
    ? ` / ${((await page.locator('#p2p-error').textContent()) || '').trim()}`
    : '';
  throw new Error(`${selector} is "${state}" («${status}»${error}), expected ${want.join(' | ')}`);
}

async function pickKind(page: Page, kind: 'text' | 'file'): Promise<void> {
  // The radios are visually hidden (styled segmented control): click their label.
  await page.locator(`label:has(input[name="kind"][value="${kind}"])`).click();
  await expect(page.locator(`input[name="kind"][value="${kind}"]`)).toBeChecked();
}

async function submitCreate(page: Page): Promise<Created> {
  await page.locator('#create-btn').click();
  const outcome = page.locator('#created, #create-error').visible();
  await expect(outcome).toHaveCount(1, { timeout: 60_000 });
  if (await page.locator('#create-error').isVisible()) {
    throw new Error(`share creation refused: ${(await page.locator('#create-error').textContent())?.trim()}`);
  }
  const link = ((await page.locator('#created-link').textContent()) || '').trim();
  return { link, shareId: shareIdOf(link) };
}

/** Server mode, text or file (≤ 25 MiB, "Serveur" being the default mode). */
export async function createServerShare(
  peer: Peer,
  { text, file, recipient }: { text?: string; file?: FilePayload; recipient: string },
): Promise<Created> {
  const page = peer.page;
  await gotoPage(page, '/');
  await expect(page.locator('#create-form')).toBeVisible();
  if (file !== undefined) {
    await pickKind(page, 'file');
    await page.locator('input[name="file"]').setInputFiles(file);
  } else {
    await page.locator('textarea[name="secret"]').fill(text ?? '');
  }
  await page.locator('input[name="recipient"]').fill(recipient);
  const created = await submitCreate(page);
  await expect(page.locator('#created-title')).toHaveText('Lien prêt');
  await expect(page.locator(CARD)).toBeHidden();
  return created;
}

/**
 * Direct mode: "Fichier", the file, "Direct" (locked by itself above 25 MiB) — or, r5, a text with "Direct" chosen.
 * Resolves once the sender's signaling is up (card `waiting`).
 */
export async function createDirectShare(
  peer: Peer,
  { file, text, recipient, expectLocked }:
    { file?: FilePayload; text?: string; recipient: string; expectLocked?: boolean },
): Promise<Created> {
  const page = peer.page;
  await gotoPage(page, '/');
  await expect(page.locator('#create-form')).toBeVisible();
  if (file !== undefined) {
    await pickKind(page, 'file');
    await page.locator('input[name="file"]').setInputFiles(file);
  } else {
    await page.locator('textarea[name="secret"]').fill(text ?? '');
  }
  await expect(page.locator('#mode-field')).toBeVisible({ timeout: 15_000 }); // after /api/config
  const direct = page.locator('input[name="mode"][value="p2p"]');
  if (expectLocked) {
    await expect(page.locator('#mode-locked')).toBeVisible();
    await expect(direct).toBeChecked();
    await expect(page.locator('input[name="mode"][value="server"]')).toBeDisabled();
  } else {
    await direct.check();
  }
  await page.locator('input[name="recipient"]').fill(recipient);
  const created = await submitCreate(page);
  await expect(page.locator('#created-title')).toHaveText('Partage direct prêt');
  await waitForState(page, CARD, 'waiting', { timeout: 30_000 });
  return created;
}

/**
 * `page.goto` that survives a navigation Playwright loses. Firefox (Juggler) now and then never reports the
 * navigation of a freshly opened tab: the document loads and runs (every request 200, `readyState` complete), but
 * `goto` stays pending until the test timeout whatever `waitUntil` (`load`, `domcontentloaded`, even `commit`),
 * and locators keep waiting for that navigation to finish. Reproduced on any URL, a plain SVG included (about 1 %
 * of fresh-tab gotos), not seen on a reused tab: not a page bug. When `goto` times out although the tab shows the
 * target document, navigate away and back once: those navigations are tracked. Any other failure is rethrown.
 */
export async function gotoPage(page: Page, url: string): Promise<void> {
  const target = new URL(url, BASE_URL).pathname;
  try {
    await page.goto(url, { timeout: GOTO_TIMEOUT_MS });
  } catch (err) {
    const at = await page.evaluate(() => location.pathname).catch(() => null);
    if (at !== target) throw err;
    // Leave the lost document first: going straight back to a URL with a fragment would only be a same-document
    // navigation, and the lost one would stay pending.
    await page.goto('about:blank');
    await page.goto(url, { timeout: GOTO_TIMEOUT_MS });
  }
}

/** Opens the link (fragment included) and waits for the intro (fails with the page's reason when the share is gone). */
export async function openShare(peer: Peer, link: string, page: Page = peer.page): Promise<void> {
  await gotoPage(page, link);
  await expect(page.locator('#intro, #gone').visible()).toHaveCount(1, { timeout: 30_000 });
  if (await page.locator('#gone').isVisible()) {
    throw new Error(`share unavailable: ${((await page.locator('#gone-reason').textContent()) || '').trim()}`);
  }
}

/**
 * « Confirmer par e-mail », read the nonce from the manual address, deliver the DKIM-signed reply (signed by
 * `signingDomain` when given, else by the recipient's domain). Returns the nonce.
 */
export async function prove(
  peer: Peer,
  recipient: string,
  { reply = true, signingDomain }: { reply?: boolean; signingDomain?: string } = {},
): Promise<string> {
  const page = peer.page;
  const button = page.locator('#prove-btn');
  // Direct: the button waits for the pre-proof capability check, which may block it for good.
  await expect
    .poll(
      async () => {
        if (await page.locator('#capability-warning').isVisible()) return `blocked: ${await page.locator('#capability-warning').textContent()}`;
        // v4: « Confirmer par e-mail » / "Confirm by e-mail" (EN locale, r4); « Vérification du navigateur… » while probing.
        return (await button.isEnabled()) && /Confirmer|Confirm/.test((await button.textContent()) || '') ? 'ready' : 'probing';
      },
      { message: 'proof button', timeout: 20_000 },
    )
    .toBe('ready');
  await button.click();
  await expect(page.locator('#waiting')).toBeVisible({ timeout: 20_000 });
  await expect(page.locator('#manual-to')).toHaveText(/^verify\+[0-9a-f]{32}@/);
  const to = (await page.locator('#manual-to').textContent()) || '';
  const nonce = /^verify\+([0-9a-f]{32})@/.exec(to.trim())?.[1] ?? '';
  if (reply) await simulateReply(nonce, recipient, { signingDomain });
  return nonce;
}

/** Recipient in `ready`: checks the offer, clicks "Enregistrer {nom}", returns the sink note shown with it. */
export async function acceptOffer(peer: Peer, name: string, { timeout = 90_000 } = {}): Promise<string> {
  const page = peer.page;
  await waitForState(page, SECTION, 'ready', { timeout });
  const save = page.locator('#p2p-save');
  await expect(save).toBeVisible();
  await expect(save).toContainText(`Enregistrer ${name}`);
  const note = ((await page.locator('#p2p-save-note').textContent()) || '').trim();
  await save.click();
  return note;
}

/** Size and SHA-256 of the file the picker stub wrote (last one by default); null when it was removed. */
export async function pickerFile(peer: Peer, name?: string): Promise<{ size: number; sha256: string } | null> {
  const file = name ?? (await peer.page.evaluate(() => window.__e2e?.picker.files.at(-1) ?? null));
  if (!file) return null;
  return peer.page.evaluate(opfsDigest, file);
}

/** Size and SHA-256 of a finished download. */
export async function downloaded(download: Download): Promise<{ name: string; size: number; sha256: string }> {
  const failure = await download.failure();
  if (failure) throw new Error(`download of ${download.suggestedFilename()} failed: ${failure}`);
  const file = await download.path();
  return { name: download.suggestedFilename(), ...(await hashFile(file)) };
}

/** Clicks a download link/button and returns the finished download. */
export async function clickDownload(page: Page, selector: string): Promise<Download> {
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 60_000 }), page.locator(selector).click()]);
  return download;
}

/**
 * Holds the first request matching `pattern` on `page` (it never reaches the server) and lets every later one through;
 * `drop()` aborts the held one if it is still pending (e.g. after a reload cancelled it).
 */
export async function holdFirstRequest(page: Page, pattern: string): Promise<{ seen: () => number; drop: () => Promise<void> }> {
  let held: Route | null = null;
  let seen = 0;
  await page.route(pattern, async (route) => {
    seen++;
    if (seen === 1) {
      held = route;
      return;
    }
    await route.continue().catch(() => {});
  });
  return {
    seen: () => seen,
    drop: async () => {
      const route: Route | null = held;
      held = null;
      await route?.abort().catch(() => {});
    },
  };
}

/** Holds every request matching `pattern` on `page` until `release()` (e.g. the read ack, to look at the share meanwhile). */
export async function holdRequests(page: Page, pattern: string): Promise<{ seen: () => number; release: () => void }> {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  let seen = 0;
  await page.route(pattern, async (route) => {
    seen++;
    await gate;
    await route.continue().catch(() => {}); // the page may be gone by then
  });
  return { seen: () => seen, release };
}
