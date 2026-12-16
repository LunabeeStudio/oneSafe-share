// Webmail hint (U1, oneSafe6_common/share-protocol/SPEC.md §18.2): which webmail can pre-fill a compose window for
// an address, so the pages can offer "Écrire avec Gmail / Outlook" next to the mailto link.
// A convenience only: it never feeds eligibility, DKIM or any other security decision, and a
// wrong guess only shows a useless button. The browser never does the DNS lookup itself.
import { resolver } from './dns.js';
import { isKnownConsumerDomain } from './eligibility.js';
import { allGoogleMx } from './inbound/googleWorkspace.js';

export type Webmail = 'gmail' | 'outlook' | 'microsoft365';

/** No answer within this delay → no hint (the lookup result is discarded). */
const MX_TIMEOUT_MS = 1500;
const GMAIL_DOMAINS = new Set(['gmail.com', 'googlemail.com']);
/** Outlook.com consumer domains: outlook.fr, hotmail.com, live.co.uk, outlook.com.br… */
const OUTLOOK_RE = /^(outlook|hotmail|live)\.(com|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$/;
const M365_MX = /\.mail\.protection\.outlook\.com\.?$/i;

/** Classifies an MX answer (null: no lookup answer, an error or a timeout). */
async function mxWebmail(domain: string): Promise<Webmail | null> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), MX_TIMEOUT_MS);
  });
  const lookup = (async (): Promise<Webmail | null> => {
    const mx = (await resolver(domain, 'MX')) as { exchange: string }[];
    if (!Array.isArray(mx)) return null;
    if (allGoogleMx(mx)) return 'gmail'; // Google Workspace
    if (mx.length > 0 && mx.every((r) => M365_MX.test(String(r?.exchange ?? '')))) return 'microsoft365';
    return null;
  })().catch(() => null);
  try {
    return await Promise.race([lookup, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The webmail whose compose URL fits this address, or null. Never throws and logs nothing
 * about the address; at most one MX lookup (1-h cache in dns.ts), bounded to 1.5 s.
 */
export async function webmailFor(email: string | null | undefined): Promise<Webmail | null> {
  try {
    const addr = String(email ?? '').trim().toLowerCase();
    const at = addr.lastIndexOf('@');
    if (at < 0) return null;
    const domain = addr.slice(at + 1);
    if (!domain) return null;
    if (GMAIL_DOMAINS.has(domain)) return 'gmail';
    if (domain === 'msn.com' || OUTLOOK_RE.test(domain)) return 'outlook';
    if (isKnownConsumerDomain(domain)) return null; // icloud.com, yahoo.fr, orange.fr…: no compose link
    return await mxWebmail(domain);
  } catch {
    return null;
  }
}
