// Where the tests run and what they need from the local stack (oneSafe6_common/share-protocol/SPEC.md §12.4). Values come from the
// environment first, then from the repo's `.env` (the file `oss setup` writes and `docker compose` reads).
import fs from 'node:fs';
import path from 'node:path';
import type { LaunchOptions } from '@playwright/test';

export const REPO_ROOT = path.resolve(__dirname, '..', '..');

let dotEnvCache: Record<string, string> | null = null;

/** The repo `.env` as a plain map (comments and blank lines skipped, surrounding quotes removed). */
export function dotEnv(): Record<string, string> {
  if (dotEnvCache) return dotEnvCache;
  const out: Record<string, string> = {};
  let text = '';
  try {
    text = fs.readFileSync(path.join(REPO_ROOT, '.env'), 'utf8');
  } catch {
    // no .env: environment variables only
  }
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m) continue;
    let value = m[2];
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, ''); // inline comment after an unquoted value
    out[m[1]] = value;
  }
  dotEnvCache = out;
  return out;
}

/** `process.env[name]`, else the repo `.env`, else `fallback`. */
export function setting(name: string, fallback = ''): string {
  const v = process.env[name];
  if (v !== undefined && v !== '') return v;
  return dotEnv()[name] ?? fallback;
}

export const BASE_URL = (process.env.E2E_BASE_URL || `http://localhost:${setting('WEB_PORT', '8600')}`).replace(/\/$/, '');

/** Recipient of every share: `dev.test` is the fake DKIM zone of the dev backend (DEV_DNS_ZONE=true, p=reject). */
export const RECIPIENT = process.env.E2E_RECIPIENT || 'alice@dev.test';

/**
 * Two browsers on one host must see each other's host candidates as plain IPs: mDNS obfuscation off
 * (SPEC §12.4). The dev backend accepts IP-literal host candidates when DEV_DNS_ZONE=true (§4.7).
 */
export const CHROMIUM_LAUNCH: LaunchOptions = {
  args: ['--disable-features=WebRtcHideLocalIpsWithMdns'],
};

export const FIREFOX_LAUNCH: LaunchOptions = {
  firefoxUserPrefs: {
    'media.peerconnection.ice.obfuscate_host_addresses': false,
    // Without a camera/microphone permission Firefox gathers only its default-route address, and it looks
    // that route up from the page host: for http://localhost the lookup fails and no candidate at all is
    // gathered (ICE fails at once, "failed to find default addresses"). A default microphone permission
    // turns on every-interface gathering; nothing calls getUserMedia.
    'permissions.default.microphone': 1,
  },
};

export const LAUNCH_OPTIONS = { chromium: CHROMIUM_LAUNCH, firefox: FIREFOX_LAUNCH } as const;
export type BrowserName = keyof typeof LAUNCH_OPTIONS;

/** The project's browser as a peer browser (WebKit has no CI job in release 1a, SPEC §0). */
export function engineOf(name: string): BrowserName {
  if (name === 'chromium' || name === 'firefox') return name;
  throw new Error(`unsupported browser for these tests: ${name}`);
}

export const KiB = 1024;
export const MiB = 1024 * 1024;
export const GiB = 1024 * MiB;
