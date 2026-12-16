// Browser tests of OneSafe Share (oneSafe6_common/share-protocol/SPEC.md §12.4), on the host against the docker compose stack.
//   npx playwright test --grep @pr        what CI runs on every push / PR
//   npx playwright test --grep @nightly   long runs (nightly.yml)
// Serial on purpose: one stack, per-IP rate limits shared by every browser, CPU-bound transfers.
import { defineConfig } from '@playwright/test';
import { BASE_URL, CHROMIUM_LAUNCH, FIREFOX_LAUNCH } from './support/env';

const CI = Boolean(process.env.CI);

export default defineConfig({
  testDir: './tests',
  globalSetup: './support/global-setup.ts',
  outputDir: 'test-results',
  fullyParallel: false,
  workers: 1,
  // No retries: each run spends verifications of a 20 / 10 min per-IP budget; traces explain failures instead.
  retries: 0,
  forbidOnly: CI,
  timeout: 180_000,
  expect: { timeout: 15_000 },
  reporter: CI
    ? [['list'], ['github'], ['html', { open: 'never', outputFolder: 'playwright-report' }]]
    : [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: {
    baseURL: BASE_URL,
    acceptDownloads: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      // Server mode in Chromium, Chromium ↔ Chromium Direct transfers, Chromium nightly runs.
      name: 'chromium',
      // r3 UX (SPEC §18.13): ux-*.spec.ts, remember-me and the security page.
      testMatch: [
        'server-mode.spec.ts',
        'direct.spec.ts',
        'direct-nightly.spec.ts',
        'ux-server.spec.ts',
        'ux-direct.spec.ts',
        'remember-me.spec.ts',
        'security-page.spec.ts',
        // r4 (AMENDMENT-item, AMENDMENT-native §17.2): item containers, bundles, unknown types, EN locale, app sender.
        'items.spec.ts',
      ],
      use: { browserName: 'chromium', launchOptions: CHROMIUM_LAUNCH },
    },
    {
      // Server mode in Firefox, and every Direct pair that involves Firefox (the Chromium side is launched on demand).
      name: 'firefox',
      testMatch: ['server-mode.spec.ts', 'direct-firefox.spec.ts', 'security-page.spec.ts'],
      use: { browserName: 'firefox', launchOptions: FIREFOX_LAUNCH },
    },
  ],
});
