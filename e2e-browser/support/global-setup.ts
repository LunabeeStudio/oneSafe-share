// Runs once before the suite (SPEC §12.4). Through nginx every browser request reaches the backend from the same
// address, so the per-IP limits (create 30/h, verifications 20/10 min, WS upgrades 20/min) would be shared with
// earlier runs and with the server acceptance tests: restarting the backend empties its in-memory rate-limit store.
// E2E_SKIP_RESTART=1 skips the restart (stack managed elsewhere).
import { BASE_URL } from './env';
import { compose, getConfig, waitForHealth } from './stack';

export default async function globalSetup(): Promise<void> {
  if (process.env.E2E_SKIP_RESTART !== '1') {
    process.stdout.write('[e2e] docker compose restart backend (fresh rate-limit store)…\n');
    await compose(['restart', 'backend'], 180_000);
  }
  await waitForHealth(120_000);
  const config = await getConfig();
  process.stdout.write(`[e2e] ${BASE_URL} up: build ${config.build || '-'}\n`);
}
