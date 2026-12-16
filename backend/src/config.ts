// Runtime configuration, read once from the environment.
import net from 'node:net';

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var ${name}`);
  return v;
}

function int(name: string, def: number): number {
  const v = process.env[name];
  if (!v) return def;
  const n = Number(v);
  if (!Number.isSafeInteger(n)) throw new Error(`${name} must be an integer`);
  return n;
}

/** Comma-separated list, blanks dropped. */
function list(name: string): string[] {
  return (process.env[name] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

const kekB64 = required('ONESAFE_KEK');
const kek = Buffer.from(kekB64, 'base64');
if (kek.length !== 32) throw new Error('ONESAFE_KEK must be 32 bytes, base64-encoded');

// Removed gates: Direct mode and native app access are always on. A leftover setting is ignored, loudly.
for (const name of ['P2P_MODE', 'P2P_BETA_CODE', 'APP_ANDROID_MODE', 'APP_IOS_MODE']) {
  if (process.env[name] !== undefined) console.warn(`${name} is no longer read (Direct mode and app access are always on)`);
}

/** P2P_IP_DENYLIST: IPv4/IPv6 addresses or CIDRs (create, both signaling upgrades, fallback PUT). */
function parseDenylist(entries: string[]): net.BlockList {
  const blockList = new net.BlockList();
  for (const entry of entries) {
    const [addr, prefix, extra] = entry.split('/');
    const family = net.isIP(addr);
    if (!family || extra !== undefined) throw new Error(`P2P_IP_DENYLIST: invalid entry "${entry}"`);
    const type = family === 4 ? 'ipv4' : 'ipv6';
    if (prefix === undefined) {
      blockList.addAddress(addr, type);
      continue;
    }
    const bits = Number(prefix);
    if (!/^\d{1,3}$/.test(prefix) || bits > (family === 4 ? 32 : 128)) {
      throw new Error(`P2P_IP_DENYLIST: invalid prefix in "${entry}"`);
    }
    blockList.addSubnet(addr, bits, type);
  }
  return blockList;
}

const turnSecret = process.env.TURN_SECRET ?? '';
const turnUrls = list('TURN_URLS');
// coturn would refuse every credential: fail at startup rather than at the first relayed transfer.
if (turnUrls.length > 0 && !turnSecret) throw new Error('TURN_URLS is set but TURN_SECRET is empty');
const turnTtlSeconds = int('TURN_TTL', 900);
if (turnTtlSeconds <= 180) throw new Error('TURN_TTL must exceed the 180 s refresh margin');
// One share can hold at most 2 × this × coturn user-quota allocations (oneSafe6_common/share-protocol/SPEC.md §4.13).
const turnMaxMintsPerRole = int('TURN_MAX_MINTS_PER_ROLE', 3);
if (turnMaxMintsPerRole < 1) throw new Error('TURN_MAX_MINTS_PER_ROLE must be at least 1');

/**
 * SOURCE_REPOS (U8): public repositories linked from the "Pourquoi c'est sûr" page. Unset → the public oneSafe Share,
 * Android and iOS repositories; set but empty → no link. At most 5 plain https URLs: anything else is a startup error.
 */
const DEFAULT_SOURCE_REPOS = [
  'https://github.com/LunabeeStudio/oneSafe-share',
  'https://github.com/LunabeeStudio/oneSafe6_SDK_Android',
  'https://github.com/LunabeeStudio/oneSafe6_iOS',
];
const SOURCE_REPO_RE = /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9._~%/-]*)?$/;
function parseSourceRepos(): string[] {
  if (process.env.SOURCE_REPOS === undefined) return DEFAULT_SOURCE_REPOS;
  const repos = list('SOURCE_REPOS');
  if (repos.length > 5) throw new Error('SOURCE_REPOS: at most 5 entries');
  for (const url of repos) {
    if (!SOURCE_REPO_RE.test(url)) throw new Error(`SOURCE_REPOS: invalid URL "${url}" (plain https:// URLs only)`);
  }
  return repos;
}

// --- Native apps (oneSafe6_common/share-protocol/AMENDMENT-native.md §4.4, §10.3, §11, §12) ------------------------

export const APP_PLATFORMS = ['android', 'ios'] as const;
export type AppPlatform = (typeof APP_PLATFORMS)[number];
/** `build` of `X-Share-App: <platform>/<build>` (§4.1); also the grammar of APP_*_MIN_CLIENT / APP_*_SOFT_CLIENT. */
export const APP_BUILD_RE = /^[A-Za-z0-9._-]{1,32}$/;

function appBuild(name: string): string | null {
  const v = (process.env[name] ?? '').trim();
  if (!v) return null;
  if (!APP_BUILD_RE.test(v)) throw new Error(`${name}: invalid build "${v}" ([A-Za-z0-9._-], 1 to 32 characters)`);
  return v;
}

const appPlatform = (p: 'ANDROID' | 'IOS') => ({
  /** Below → 426 upgrade_required on every /api/* route but /api/health (null = none). */
  minClient: appBuild(`APP_${p}_MIN_CLIENT`),
  /** Below → the apps MAY suggest an update (published only). */
  softClient: appBuild(`APP_${p}_SOFT_CLIENT`),
});

const DOMAIN_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
/** VERIFY_DOMAIN_ALIASES: extra domains whose verify+<nonce>@<alias> proofs the inbound accepts (§12). */
function parseVerifyAliases(): string[] {
  const out = list('VERIFY_DOMAIN_ALIASES').map((d) => d.toLowerCase());
  for (const d of out) if (!DOMAIN_RE.test(d)) throw new Error(`VERIFY_DOMAIN_ALIASES: invalid domain "${d}"`);
  return out;
}

const ORIGIN_RE = /^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/;
/** PUBLIC_URL_ALIASES: extra exact origins accepted by the WebSocket Origin checks during a host move (§12). */
function parsePublicUrlAliases(): string[] {
  const out = list('PUBLIC_URL_ALIASES').map((o) => o.replace(/\/$/, '').toLowerCase());
  for (const o of out) if (!ORIGIN_RE.test(o)) throw new Error(`PUBLIC_URL_ALIASES: invalid origin "${o}" (https?://host[:port])`);
  return out;
}

const IOS_APP_ID_RE = /^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$/;
const ANDROID_PACKAGE_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const CERT_FINGERPRINT_RE = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
export type AndroidAppLink = { package: string; fingerprints: string[] };

/**
 * APPLINKS_IOS_APP_IDS / APPLINKS_IOS_APP_CLIP_IDS / APPLINKS_ANDROID (§10.3): anything malformed is a startup error;
 * empty = that file 404s (no iOS app ID and no App Clip ID for the iOS one).
 */
function parseAppLinks(): { iosAppIds: string[]; iosAppClipIds: string[]; android: AndroidAppLink[] } {
  const iosIds = (name: string): string[] => {
    const ids = list(name);
    for (const id of ids) {
      if (!IOS_APP_ID_RE.test(id)) throw new Error(`${name}: invalid app ID "${id}" (<TeamID>.<bundleId>)`);
    }
    return ids;
  };
  const iosAppIds = iosIds('APPLINKS_IOS_APP_IDS');
  const iosAppClipIds = iosIds('APPLINKS_IOS_APP_CLIP_IDS');
  const android = list('APPLINKS_ANDROID').map((entry): AndroidAppLink => {
    const eq = entry.indexOf('=');
    const pkg = eq < 0 ? entry : entry.slice(0, eq).trim();
    const fingerprints = eq < 0 ? [] : entry.slice(eq + 1).split('|').map((f) => f.trim());
    if (!ANDROID_PACKAGE_RE.test(pkg)) throw new Error(`APPLINKS_ANDROID: invalid package "${pkg}"`);
    if (fingerprints.length === 0 || !fingerprints.every((f) => CERT_FINGERPRINT_RE.test(f))) {
      throw new Error(`APPLINKS_ANDROID: "${pkg}" needs SHA-256 fingerprints AA:BB:… (32 uppercase hex pairs, "|"-separated)`);
    }
    return { package: pkg, fingerprints };
  });
  return { iosAppIds, iosAppClipIds, android };
}

/**
 * Legacy verification cookie (`osv_<nonce>`, Path=/api/verifications/<nonce>) still read until this date (§11): deploy
 * + 8 days, the longest claimed-cookie life (168 h share TTL). LEGACY_COOKIE_UNTIL (ISO 8601) overrides the default.
 */
const LEGACY_COOKIE_UNTIL_DEFAULT = '2026-11-15T00:00:00Z';
function parseLegacyCookieUntil(): Date {
  const v = (process.env.LEGACY_COOKIE_UNTIL ?? '').trim() || LEGACY_COOKIE_UNTIL_DEFAULT;
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) throw new Error(`LEGACY_COOKIE_UNTIL: invalid date "${v}"`);
  return d;
}

/** Proof window: a pending verification must receive its proof mail within this many minutes (U9). */
const VERIFICATION_TTL_MINUTES = 20;
/** Direct mode: a verified session (and a resumed attempt) stays usable until the proof + this many minutes (U10/U11). */
const P2P_SESSION_MINUTES = 30;

export const config = {
  port: int('PORT', 3000),
  databaseUrl: required('DATABASE_URL'),
  publicUrl: required('PUBLIC_URL').replace(/\/$/, ''),
  /** Extra origins accepted by the WebSocket Origin checks (PUBLIC_URL_ALIASES, host move). */
  publicUrlAliases: parsePublicUrlAliases(),
  /** Domain that receives the DKIM-signed proofs (verify+<nonce>@<verifyDomain>). */
  verifyDomain: required('VERIFY_DOMAIN').toLowerCase(),
  /** Extra proof domains accepted by the inbound (VERIFY_DOMAIN_ALIASES); the advertised address stays verifyDomain. */
  verifyDomainAliases: parseVerifyAliases(),
  /** Native apps: per-platform build gates (X-Share-App, AMENDMENT-native §4); app access is always on. */
  apps: { android: appPlatform('ANDROID'), ios: appPlatform('IOS') } as Record<AppPlatform, ReturnType<typeof appPlatform>>,
  /** /.well-known app-link files (AMENDMENT-native §10). */
  appLinks: parseAppLinks(),
  /** Legacy verification cookie name read until this date (AMENDMENT-native §11). */
  legacyCookieReadUntil: parseLegacyCookieUntil(),
  /** Key-encryption key for K2 at rest (stand-in for KMS in the MVP). */
  kek,
  mail: {
    /** Outgoing mail (sender notifications). Empty = notifications disabled. */
    host: process.env.SMTP_HOST ?? '',
    port: int('SMTP_PORT', 25),
    from: process.env.MAIL_FROM ?? 'oneSafe Share <no-reply@localhost>',
    /** STARTTLS required on the relay: a notification names both parties of a share. `off` for a local relay. */
    requireTls: (process.env.SMTP_REQUIRE_TLS ?? 'on') !== 'off',
  },
  inbound: {
    smtpPort: int('INBOUND_SMTP_PORT', 2525),
    /** PEM certificate chain and key offered on STARTTLS (INBOUND_TLS_CERT, INBOUND_TLS_KEY); both empty = no STARTTLS. */
    tlsCertPath: process.env.INBOUND_TLS_CERT ?? '',
    tlsKeyPath: process.env.INBOUND_TLS_KEY ?? '',
    webhookSecret: process.env.INBOUND_WEBHOOK_SECRET ?? '',
    maxMessageBytes: 512 * 1024,
  },
  /** A pending proof must arrive within 20 min of the verification's creation (U9). */
  verificationTtlMinutes: VERIFICATION_TTL_MINUTES,
  /** Server mode: a verified, unclaimed session stays usable until the proof + 5 min (`deadline_at`). */
  verifiedSlackMinutes: 5,
  /** Direct mode: a verified session, or a resumed attempt, stays usable until the proof + 30 min (`deadline_at`). */
  p2pSessionMinutes: P2P_SESSION_MINUTES,
  /** Verification cookie lifetime at creation: the worst case is a proof at minute 20, then 30 min of session. */
  verificationCookieSeconds: (VERIFICATION_TTL_MINUTES + P2P_SESSION_MINUTES) * 60,
  /** Public repositories shown on the "Pourquoi c'est sûr" page (/api/config.sourceRepos). */
  sourceRepos: parseSourceRepos(),
  /** 25 MiB of plaintext (text or file), server mode and fallback. */
  maxPlaintextBytes: 25 * 1024 * 1024,
  /** share-v2 stored blob: the 24 B header, ≤ 401 tags (6 416 B) and a 4 KiB container head fit the 64 KiB margin. */
  maxCiphertextBytes: 25 * 1024 * 1024 + 64 * 1024,
  /** Bounds on the requests that carry a ciphertext (uploads.ts); share creation is anonymous. */
  upload: {
    /** Uploads read or stored at the same time; each holds up to ~25 MiB in memory. */
    maxConcurrent: int('UPLOAD_MAX_CONCURRENT', 8),
    /** Ciphertext bytes one client block (IPv4 address, IPv6 /48) may send per hour. */
    bytesPerClientHour: int('UPLOAD_BYTES_PER_HOUR', 512 * 1024 * 1024),
    /** Ciphertext bytes at rest, all shares together: uploads are refused beyond (size it to the database disk). */
    maxStoredBytes: int('UPLOAD_MAX_STORED_BYTES', 10 * 1024 * 1024 * 1024),
  },
  serverTtlHours: [1, 2, 4, 8, 12, 24],
  serverDefaultTtlHours: 24,
  serverMaxTtlHours: 24,
  /** Successful claims per share, each with a DKIM-verified session (a fresh proof, or a Direct resume, U11). */
  maxClaims: 3,
  /** Server mode: ciphertext and K2 are destroyed this long after the last claim without an ack. */
  serverAckWindowMinutes: 10,
  /** Build identifier (/api/health, /api/config, signaling `build`): [A-Za-z0-9._-], ≤ 64 chars. */
  gitSha: (process.env.GIT_SHA || 'dev').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64),
  /** E-mail or URL shown on both P2P pages; empty = not shown. */
  abuseContact: (process.env.ABUSE_CONTACT ?? '').trim(),
  p2p: {
    ttlHours: [1, 2, 8, 24],
    defaultTtlHours: 2,
    /** Direct lifetimes offered by (and accepted from) the native apps (AMENDMENT-native §7.3). */
    appTtlHours: [1, 2, 8],
    /** A sender offline this long (no live socket) closes its share. */
    senderGraceMinutes: int('P2P_SENDER_GRACE_MIN', 15),
    /**
     * An app sender offline this long closes its share. The apps cannot resume a Direct share after their process
     * dies, so a short grace (not the whole TTL) keeps a recipient from waiting hours for a sender that never returns.
     */
    appSenderGraceMinutes: int('P2P_APP_SENDER_GRACE_MIN', 15),
    /** Concurrent rooms on a relayed path before TURN credentials are withheld. */
    maxRelayRooms: int('P2P_MAX_RELAY_ROOMS', 4),
    ipDenylist: parseDenylist(list('P2P_IP_DENYLIST')),
    /** Kill switch for the recipient's service-worker download sink. */
    swSink: (process.env.P2P_SW_SINK ?? 'on') !== 'off',
  },
  turn: {
    /** coturn static-auth-secret, used as a string (coturn uses strlen). */
    secret: turnSecret,
    /** Empty = STUN only (kill switch). */
    urls: turnUrls,
    stunUrls: list('STUN_URLS'),
    ttlSeconds: turnTtlSeconds,
    refreshMarginSeconds: 180,
    /** New TURN usernames per role over a share's life (one per claim on a steady socket). */
    maxMintsPerRole: turnMaxMintsPerRole,
  },
  /** Dev only: serve fake DNS records for *.test domains (see dns.ts). Never enable in prod. */
  devDnsZone: process.env.DEV_DNS_ZONE === 'true',
  devDkimKeyPath: process.env.DEV_DKIM_KEY_PATH ?? '/tmp/onesafe-dev-dkim.pem',
};

/** PUBLIC_URL on https: the verification cookie carries the `__Host-` prefix (which requires Secure). */
const secureCookies = config.publicUrl.startsWith('https://');

/** Verification cookie name (AMENDMENT-native §11): `__Host-osv_<nonce>` on https, `osv_<nonce>` on http (dev). */
export const cookieName = (nonce: string) => `${secureCookies ? '__Host-' : ''}osv_${nonce}`;

/** Pre-r4 cookie name (`osv_<nonce>`, Path=/api/verifications/<nonce>), read until `legacyCookieReadUntil`. */
export const legacyCookieName = (nonce: string) => `osv_${nonce}`;

/** Origins accepted by the WebSocket Origin checks: PUBLIC_URL and PUBLIC_URL_ALIASES (exact strings). */
export const isAllowedOrigin = (origin: string | undefined): boolean =>
  origin !== undefined && (origin === config.publicUrl || config.publicUrlAliases.includes(origin));

/** True when `ip` (as given by Fastify's `req.ip`) is in P2P_IP_DENYLIST. */
export function isIpDenied(ip: string | undefined): boolean {
  if (!ip) return false;
  const addr = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip)?.[1] ?? ip;
  const family = net.isIP(addr);
  if (!family) return false;
  return config.p2p.ipDenylist.check(addr, family === 4 ? 'ipv4' : 'ipv6');
}

/**
 * The client a per-IP limit counts against (rate limits, signaling socket caps): an IPv4 address (IPv4-mapped
 * IPv6 unwrapped) as is, an IPv6 address by its /64, the smallest block a single subscriber gets, so rotating the
 * interface identifier inside one block buys nothing.
 */
export function clientKey(ip: string | undefined): string {
  if (!ip) return 'unknown';
  const v4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip)?.[1];
  if (v4) return v4;
  const addr = ip.replace(/%.*$/, ''); // zone index
  if (!net.isIPv6(addr)) return ip;
  let text = addr.toLowerCase();
  const dotted = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    text = `${text.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = tail === undefined ? [] : tail ? tail.split(':') : [];
  const groups = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return `${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(':')}::/64`;
}

/**
 * The client a byte budget counts against: like clientKey, but an IPv6 address by its /48, the block a provider
 * routes to one site. A /48 holds 65 536 /64, each of which is a separate clientKey.
 */
export function clientBlock(ip: string | undefined): string {
  const key = clientKey(ip);
  return key.endsWith('::/64') ? `${key.slice(0, -5).split(':').slice(0, 3).join(':')}::/48` : key;
}

/** Dev only: loopback is exempt from the per-IP limits so that `oss test` can run repeatedly in the container. */
export function isLimitExempt(ip: string | undefined): boolean {
  return config.devDnsZone && (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1');
}
