// Dev only: the acceptance suite's tiny runner (sequential tests, colored output,
// per-test cleanup) and polling helpers.

let failures = 0;
let skipped = 0;
const cleanups: (() => unknown)[] = [];

/** Runs after every test, failed or not (e.g. closes the test's sockets). */
export function afterEach(fn: () => unknown): void {
  cleanups.push(fn);
}

export async function test(name: string, fn: () => Promise<void>): Promise<void> {
  const t0 = Date.now();
  try {
    await fn();
    const ms = Date.now() - t0;
    console.log(`  \u001b[32m✔\u001b[0m ${name}${ms >= 2000 ? ` \u001b[2m(${(ms / 1000).toFixed(1)} s)\u001b[0m` : ''}`);
  } catch (err) {
    failures++;
    console.log(`  \u001b[31m✘ ${name}\u001b[0m\n      ${(err as Error).message}`);
  } finally {
    for (const fn of cleanups) {
      try {
        await fn();
      } catch {}
    }
  }
}

export function skip(name: string, why: string): void {
  skipped++;
  console.log(`  \u001b[33m–\u001b[0m ${name} \u001b[2m(skipped: ${why})\u001b[0m`);
}

export function section(title: string): void {
  console.log(`\n${title}`);
}

export function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Polls `fn` until it returns a truthy value; throws `label` after `timeoutMs`. */
export async function waitUntil<T>(fn: () => Promise<T>, timeoutMs: number, label: string, everyMs = 100): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error(`${label} (after ${timeoutMs} ms)`);
    await sleep(everyMs);
  }
}

export const results = () => ({ failures, skipped });
