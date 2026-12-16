// Native app identification (oneSafe6_common/share-protocol/AMENDMENT-native.md §4.1, §4.2): the `X-Share-App: <platform>/<build>`
// request header and the upgrade gate (426). App access has no rollout flag: it is always on.
// The header is not authenticated: it only selects app behaviour (bearer session, telemetry, TTLs) and the gate.
import type { FastifyReply, FastifyRequest } from 'fastify';
import { APP_BUILD_RE, type AppPlatform, config } from './config.js';
import { sendError } from './i18n.js';

export type ShareApp = { platform: AppPlatform; build: string };

declare module 'fastify' {
  interface FastifyRequest {
    /** Set by the onRequest hook: the valid X-Share-App of an app request, null for a web request. */
    shareApp: ShareApp | null;
  }
}

/** §4.1: null when absent, 'bad' when malformed, else {platform, build}. */
export function parseAppHeader(value: string | string[] | undefined): ShareApp | 'bad' | null {
  if (value === undefined) return null;
  if (typeof value !== 'string') return 'bad'; // repeated header
  const slash = value.indexOf('/');
  if (slash < 0) return 'bad';
  const platform = value.slice(0, slash);
  const build = value.slice(slash + 1);
  if ((platform !== 'android' && platform !== 'ios') || !APP_BUILD_RE.test(build)) return 'bad';
  return { platform, build };
}

/**
 * §4.1 `compareBuild`: dot-separated components compared one by one, numerically when both are all digits, else as
 * ASCII strings; a missing component counts as `0`. Returns < 0, 0 or > 0.
 */
export function compareBuild(a: string, b: string): number {
  const pa = a.split('.');
  const pb = b.split('.');
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '0';
    const y = pb[i] ?? '0';
    if (/^\d+$/.test(x) && /^\d+$/.test(y)) {
      const d = BigInt(x) - BigInt(y);
      if (d !== 0n) return d < 0n ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

const isGatedPath = (url: string) => {
  const path = url.split('?')[0];
  return path.startsWith('/api/') && path !== '/api/health';
};

/**
 * Root onRequest hook (REST routes and WebSocket upgrades alike, before any route check): a malformed header → 400
 * `bad_app`; an app below its platform's `minClient` → 426 `upgrade_required` (Node's default reason phrase
 * "Upgrade Required", no `Upgrade` header; on a WebSocket upgrade it is answered before the 101).
 */
export async function appHook(req: FastifyRequest, reply: FastifyReply) {
  req.shareApp = null;
  if (!isGatedPath(req.url)) return;
  const app = parseAppHeader(req.headers['x-share-app']);
  if (app === null) return;
  if (app === 'bad') return sendError(reply, 400, 'bad_app');
  const min = config.apps[app.platform].minClient;
  if (min !== null && compareBuild(app.build, min) < 0) return sendError(reply, 426, 'upgrade_required');
  req.shareApp = app;
}

/** `<platform>/mobile`: the telemetry client class of an app (§6). */
export const appClient = (app: ShareApp | null) => (app ? `${app.platform}/mobile` : null);

/** `<platform>-<build>` sanitized to [A-Za-z0-9._-]{0,64}: the telemetry build of an app socket (§6). */
export const appBuildTag = (app: ShareApp) => `${app.platform}-${app.build}`.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64);
