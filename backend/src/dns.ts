// DNS resolver used for DKIM keys and DMARC policies.
// Answers are cached for at most 1 hour (spec). In dev, a fake zone for *.test
// domains lets the whole DKIM pipeline run locally with a locally generated key.
import { promises as dns } from 'node:dns';
import { devDkimPublicKeyB64 } from './dev/devDkim.js';
import { config } from './config.js';

type Answer = string[][] | string[] | unknown[];
type Cached = { value: Answer; error?: Error };
const cache = new Map<string, Cached & { at: number }>();
const TTL_MS = 60 * 60 * 1000;
/** A "no such name / no such record" answer is kept for less: the record may be published any minute. */
const NEGATIVE_TTL_MS = 5 * 60 * 1000;
const NEGATIVE_CODES = new Set(['ENOTFOUND', 'ENODATA']);
/** The names come from inbound mail (d=, s=) and from typed addresses: the cache must not grow with them. */
const MAX_CACHE_ENTRIES = 5000;

/** Stores an answer as the newest entry; over the cap, expired entries go first, then the oldest ones. */
function remember(key: string, answer: Cached): void {
  const now = Date.now();
  cache.delete(key);
  cache.set(key, { at: now, ...answer });
  if (cache.size <= MAX_CACHE_ENTRIES) return;
  for (const [k, v] of cache) if (now - v.at >= TTL_MS) cache.delete(k);
  for (const k of cache.keys()) {
    if (cache.size <= MAX_CACHE_ENTRIES) break;
    cache.delete(k);
  }
}

function nx(name: string): Error {
  const err = new Error(`queryTxt ENOTFOUND ${name}`) as NodeJS.ErrnoException;
  err.code = 'ENOTFOUND';
  return err;
}

/**
 * Fake zone (dev only). dev.test: p=reject, weak.test: p=none (like gmail.com),
 * nodmarc.test: no DMARC, custom.test: p=none but not a known provider (sender warning),
 * <x>.learn.test: same as custom.test, one fresh domain per test (domain learning).
 * gws.test / my-gws.test: Google Workspace (MX → Google), no DMARC, signed by the
 * default key <x>-test.<date>.gappssmtp.com (served here for *-test labels only).
 * m365.test: Microsoft 365 (MX → *.mail.protection.outlook.com), no DMARC, no DKIM: not
 * eligible, only used by the webmail-hint tests (webmail.ts).
 * tempfail.test: its DKIM key lookup fails with SERVFAIL (deferred proofs).
 */
function devZone(name: string, rr: string): Answer | null {
  const lower = name.toLowerCase();
  const pub = () => devDkimPublicKeyB64();
  if (/^dev\._domainkey\.[a-z0-9-]+-test\.\d{8}\.gappssmtp\.com$/.test(lower) && rr === 'TXT') {
    return [[`v=DKIM1; k=rsa; p=${pub()}`]];
  }
  if (!lower.endsWith('.test')) return null;
  if (rr === 'MX' && ['gws.test', 'my-gws.test'].includes(lower)) {
    return [{ exchange: 'aspmx.l.google.com', priority: 1 }];
  }
  if (rr === 'MX' && lower === 'm365.test') {
    return [{ exchange: 'm365-test.mail.protection.outlook.com', priority: 0 }];
  }
  if (rr !== 'TXT') throw nx(name);
  const key = pub();
  const records: Record<string, string> = {
    'dev._domainkey.dev.test': `v=DKIM1; k=rsa; p=${key}`,
    '_dmarc.dev.test': 'v=DMARC1; p=reject',
    'dev._domainkey.weak.test': `v=DKIM1; k=rsa; p=${key}`,
    '_dmarc.weak.test': 'v=DMARC1; p=none',
    'dev._domainkey.nodmarc.test': `v=DKIM1; k=rsa; p=${key}`,
    'dev._domainkey.custom.test': `v=DKIM1; k=rsa; p=${key}`,
    '_dmarc.custom.test': 'v=DMARC1; p=none',
  };
  // *.learn.test: fresh p=none domains (not on the known-provider list) for tests.
  const learn = /^(?:dev\._domainkey|_dmarc)\.[a-z0-9-]+\.learn\.test$/.exec(name.toLowerCase());
  if (learn) return [[name.startsWith('_dmarc') ? 'v=DMARC1; p=none' : `v=DKIM1; k=rsa; p=${key}`]];
  if (name.toLowerCase() === 'dev._domainkey.tempfail.test') {
    throw Object.assign(new Error(`queryTxt ESERVFAIL ${name}`), { code: 'ESERVFAIL' });
  }
  const rec = records[name.toLowerCase()];
  if (!rec) throw nx(name);
  return [[rec]];
}

export async function resolver(name: string, rr: string): Promise<Answer> {
  if (config.devDnsZone) {
    const fake = devZone(name, rr);
    if (fake) return fake;
  }
  const key = `${rr}:${name.toLowerCase()}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < (hit.error ? NEGATIVE_TTL_MS : TTL_MS)) {
    if (hit.error) throw hit.error;
    return hit.value;
  }
  try {
    const value = (await dns.resolve(name, rr)) as Answer;
    remember(key, { value });
    return value;
  } catch (err) {
    // "No such name" and "no such record" are answers too: asking again for each request is free amplification.
    if (NEGATIVE_CODES.has((err as NodeJS.ErrnoException).code ?? '')) remember(key, { value: [], error: err as Error });
    throw err;
  }
}

const MAX_DMARC_PARENT_LABELS = 7;

/**
 * Returns the effective DMARC `p=` for a domain, or null. Looks at the domain, then at its parents, never at the
 * TLD alone. A name with many labels is not walked label by label: after the domain itself, the walk resumes at
 * its last 7 labels (the DMARC tree walk), so one address costs at most 7 lookups whatever it looks like.
 */
export async function dmarcPolicy(domain: string): Promise<string | null> {
  const labels = domain.toLowerCase().split('.');
  const starts = [0];
  for (let i = Math.max(1, labels.length - MAX_DMARC_PARENT_LABELS); i + 1 < labels.length; i++) starts.push(i);
  for (const i of starts) {
    const d = labels.slice(i).join('.');
    try {
      const txt = (await resolver(`_dmarc.${d}`, 'TXT')) as string[][];
      const rec = txt.map((parts) => parts.join('')).find((t) => /^v=DMARC1/i.test(t.trim()));
      if (rec) {
        const tags = Object.fromEntries(
          rec.split(';').map((kv) => kv.trim().split('=').map((s) => s.trim().toLowerCase())),
        );
        // For a parent (organizational) domain, `sp=` applies to subdomains.
        return (i > 0 && tags.sp) || tags.p || null;
      }
    } catch {
      // NXDOMAIN / no record: try parent.
    }
  }
  return null;
}
