// Google Workspace tenants without custom DKIM: Google signs their outgoing mail with
// its default key, d=<primary domain, dots → hyphens>.<YYYYMMDD>.gappssmtp.com
// (e.g. lunabee.com → d=lunabee-com.20251104.gappssmtp.com).
//
// Accepting that signature as "aligned" is only safe when the hyphenated name cannot
// collide with another domain. Collisions are real and cheap (a Workspace trial is
// free): mail.victim.com and mail-victim.com both map to mail-victim-com; so do
// victim.co.uk / victim-co.uk, and a-b.com / a.b.com (creatable by the owner of b.com).
//
// Collision-free case: the From domain has exactly two labels and no hyphen
// (lunabee.com). The expected label then contains a single hyphen, standing for the
// only dot; the sole other preimage would be the dot-less "lunabee-com", which cannot
// be a registered domain. Everything else is refused (the admin must enable DKIM).
import { resolver } from '../dns.js';

const COLLISION_FREE = /^[a-z0-9]+\.[a-z]{2,63}$/;
const GOOGLE_MX = /(^|\.)(google\.com|googlemail\.com)\.?$/i;

export function isCollisionFreeDomain(domain: string): boolean {
  return COLLISION_FREE.test(domain.toLowerCase());
}

export function isGoogleDefaultSigner(d: string): boolean {
  return /\.gappssmtp\.com$/i.test(d);
}

/** True when `d` is Google's default Workspace signing domain for exactly `fromDomain`. */
export function isGoogleDefaultAlignedFor(d: string, fromDomain: string): boolean {
  const domain = fromDomain.toLowerCase();
  if (!isCollisionFreeDomain(domain)) return false;
  const [label, tld] = domain.split('.');
  return new RegExp(`^${label}-${tld}\\.\\d{8}\\.gappssmtp\\.com$`).test(d.toLowerCase());
}

/** True when every exchange of an MX answer is Google's (and there is at least one). */
export function allGoogleMx(mx: { exchange: string }[]): boolean {
  return mx.length > 0 && mx.every((r) => GOOGLE_MX.test(r.exchange));
}

/** True when the domain's mail is hosted by Google (Workspace). */
export async function usesGoogleMx(domain: string): Promise<boolean> {
  return (await googleMxStatus(domain)) === 'google';
}

/** `unknown` when the MX lookup failed for a reason other than "no such name / no MX" (timeout, SERVFAIL…). */
export async function googleMxStatus(domain: string): Promise<'google' | 'other' | 'unknown'> {
  try {
    return allGoogleMx((await resolver(domain, 'MX')) as { exchange: string }[]) ? 'google' : 'other';
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'ENOTFOUND' || code === 'ENODATA' ? 'other' : 'unknown';
  }
}
