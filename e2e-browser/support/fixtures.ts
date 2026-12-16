// Fixtures: a worker-wide pool of browsers (the project's own plus the other engine, launched on demand with the
// WebRTC test flags) and, per test, `peers`: one browser context per side (sender, recipient…) with the test hooks,
// a network audit (WebSocket bytes, /api/ body sizes) and a CSP check at teardown.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test as base, expect, type Browser, type BrowserContext, type BrowserType, type Page, type TestInfo } from '@playwright/test';
import { BASE_URL, LAUNCH_OPTIONS, type BrowserName } from './env';
import { pageHooks, sha256InitScript, type HookOptions } from './hooks';
import { compose, waitForHealth } from './stack';

export { expect };

const CONTEXT_OPTIONS = {
  baseURL: BASE_URL,
  acceptDownloads: true,
  locale: 'fr-FR',
  timezoneId: 'Europe/Paris',
  viewport: { width: 1280, height: 900 },
};

export class BrowserPool {
  private readonly launched = new Map<BrowserName, Browser>();

  constructor(
    private readonly types: Record<BrowserName, BrowserType>,
    private readonly own: Browser,
    readonly headless: boolean,
  ) {}

  type(name: BrowserName): BrowserType {
    return this.types[name];
  }

  async get(name: BrowserName): Promise<Browser> {
    if (this.own.browserType().name() === name) return this.own;
    let browser = this.launched.get(name);
    if (!browser) {
      browser = await this.types[name].launch({ ...LAUNCH_OPTIONS[name], headless: this.headless });
      this.launched.set(name, browser);
    }
    return browser;
  }

  async close(): Promise<void> {
    for (const b of this.launched.values()) await b.close().catch(() => {});
    this.launched.clear();
  }
}

export type ApiCall = { method: string; path: string; requestBytes: number; responseBytes: number };

/** One side of a transfer: its own browser context (own cookies, sessionStorage, OPFS) and its first page. */
export class Peer {
  readonly pages: Page[] = [];
  /** Payload bytes of every WebSocket frame, both directions, all pages. */
  wsBytes = 0;
  readonly api: ApiCall[] = [];
  readonly log: string[] = [];
  readonly csp: string[] = [];

  constructor(
    readonly name: string,
    readonly browserName: BrowserName,
    readonly context: BrowserContext,
    public page: Page,
    readonly userDataDir: string | null,
  ) {
    this.instrument(page);
  }

  instrument(page: Page): void {
    if (this.pages.includes(page)) return;
    this.pages.push(page);
    page.on('websocket', (ws) => {
      const add = (f: { payload: string | Buffer }) => {
        this.wsBytes += typeof f.payload === 'string' ? Buffer.byteLength(f.payload) : f.payload.length;
      };
      ws.on('framesent', add);
      ws.on('framereceived', add);
    });
    page.on('requestfinished', async (req) => {
      const url = new URL(req.url());
      if (!url.pathname.startsWith('/api/')) return;
      let responseBytes = 0;
      try {
        responseBytes = (await req.sizes()).responseBodySize;
      } catch {
        responseBytes = Number((await req.response())?.headers()['content-length'] ?? 0);
      }
      this.api.push({ method: req.method(), path: url.pathname, requestBytes: req.postDataBuffer()?.length ?? 0, responseBytes });
    });
    page.on('console', (m) => this.log.push(`[${m.type()}] ${m.text()}`));
    page.on('pageerror', (e) => this.log.push(`[pageerror] ${e.message}`));
  }

  /** Another tab of the same context (same cookies, not the same sessionStorage). */
  async newPage(): Promise<Page> {
    const page = await this.context.newPage();
    this.instrument(page);
    return page;
  }

  /** CSP violations recorded by the hooks in `page` (kept on the peer, checked at teardown). */
  async collectCsp(page: Page = this.page): Promise<void> {
    if (page.isClosed()) return;
    const found = await page.evaluate(() => window.__e2e?.csp ?? []).catch(() => [] as string[]);
    for (const v of found) if (!this.csp.includes(v)) this.csp.push(v);
  }

  /** Closes a tab like a user would (pagehide runs, no beforeunload prompt), after reading its CSP record. */
  async closePage(page: Page = this.page): Promise<void> {
    await this.collectCsp(page);
    await page.close({ runBeforeUnload: false });
  }

  /** The successive data-state values of the Direct card / section (window.__e2e.states). */
  states(page: Page = this.page): Promise<string[]> {
    return page.evaluate(() => window.__e2e?.states ?? []);
  }

  largestApiBody(): number {
    return this.api.reduce((m, c) => Math.max(m, c.requestBytes, c.responseBytes), 0);
  }
}

export type PeerOptions = {
  browser: BrowserName;
  hooks?: HookOptions;
  /** A persistent profile (on-disk OPFS with the normal quota) instead of an in-memory context. */
  persistent?: boolean;
  /** Emulated `prefers-reduced-motion` of the context (SPEC §18.7). */
  reducedMotion?: 'reduce' | 'no-preference';
  /** Browser locale (`navigator.languages`, Accept-Language); default fr-FR. r4: the pages pick FR or EN from it. */
  locale?: string;
};

export class Peers {
  private readonly list: Peer[] = [];

  constructor(
    private readonly pool: BrowserPool,
    private readonly testInfo: TestInfo,
  ) {}

  async open(name: string, opts: PeerOptions): Promise<Peer> {
    let context: BrowserContext;
    let userDataDir: string | null = null;
    const contextOptions = {
      ...CONTEXT_OPTIONS,
      ...(opts.reducedMotion ? { reducedMotion: opts.reducedMotion } : {}),
      ...(opts.locale ? { locale: opts.locale } : {}),
    };
    if (opts.persistent) {
      userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `onesafe-e2e-${name}-`));
      context = await this.pool.type(opts.browser).launchPersistentContext(userDataDir, {
        ...LAUNCH_OPTIONS[opts.browser],
        ...contextOptions,
        headless: this.pool.headless,
      });
    } else {
      context = await (await this.pool.get(opts.browser)).newContext(contextOptions);
    }
    await context.addInitScript(pageHooks, opts.hooks ?? {});
    await context.addInitScript({ content: sha256InitScript });
    const page = context.pages()[0] ?? (await context.newPage());
    const peer = new Peer(name, opts.browser, context, page, userDataDir);
    this.list.push(peer);
    return peer;
  }

  async dispose(): Promise<void> {
    const info = this.testInfo;
    const failed = info.status !== info.expectedStatus;
    const problems: string[] = [];
    for (const peer of this.list) {
      for (const page of peer.pages) {
        if (page.isClosed()) continue;
        await peer.collectCsp(page);
        if (failed) {
          const shot = await page.screenshot({ fullPage: true, timeout: 5_000 }).catch(() => null);
          if (shot) await info.attach(`${peer.name}-${peer.pages.indexOf(page)}.png`, { body: shot, contentType: 'image/png' });
          const states = await peer.states(page).catch(() => [] as string[]);
          if (states.length) await info.attach(`${peer.name}-states.txt`, { body: states.join(' → '), contentType: 'text/plain' });
        }
      }
      if (failed) {
        const api = peer.api.map((c) => `${c.method} ${c.path} req=${c.requestBytes} res=${c.responseBytes}`);
        await info.attach(`${peer.name}-log.txt`, {
          body: [...peer.log, '', `ws bytes: ${peer.wsBytes}`, ...api].join('\n'),
          contentType: 'text/plain',
        });
      }
      if (peer.csp.length) problems.push(`${peer.name} (${peer.browserName}): CSP violations: ${peer.csp.join(' | ')}`);
    }
    for (const peer of this.list) {
      await peer.context.close().catch(() => {});
      if (peer.userDataDir) fs.rmSync(peer.userDataDir, { recursive: true, force: true });
    }
    if (problems.length) throw new Error(problems.join('\n'));
  }
}

export const test = base.extend<{ peers: Peers }, { browsers: BrowserPool; freshRateLimits: void }>({
  // The @pr suite spends more than the 20 verifications / 10 min per-IP budget across both projects: the Firefox
  // project starts its own worker, so restarting the backend there gives it a fresh budget (global-setup does the
  // same before the Chromium project). Production limits are untouched.
  freshRateLimits: [
    async ({}, use, workerInfo) => {
      if (workerInfo.project.name === 'firefox' && process.env.E2E_SKIP_RESTART !== '1') {
        await compose(['restart', 'backend'], 180_000);
        await waitForHealth(120_000);
      }
      await use();
    },
    { scope: 'worker', auto: true },
  ],
  browsers: [
    async ({ playwright, browser }, use, workerInfo) => {
      const pool = new BrowserPool(
        { chromium: playwright.chromium, firefox: playwright.firefox },
        browser,
        workerInfo.project.use.headless ?? true,
      );
      await use(pool);
      await pool.close();
    },
    { scope: 'worker' },
  ],
  peers: async ({ browsers }, use, testInfo) => {
    const peers = new Peers(browsers, testInfo);
    await use(peers);
    await peers.dispose();
  },
});
