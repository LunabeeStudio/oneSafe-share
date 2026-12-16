// Recipient domain eligibility, checked when a share is created.
//
// A published DMARC record (any policy, p=none included) is required: it shows the
// domain is managed for e-mail authentication, which in practice goes with DKIM
// signing of outgoing mail. Security does not depend on it — every proof must carry a
// valid DKIM signature from the exact From domain (rules 1–2) — it only avoids
// creating shares the recipient could never unlock.
import { config } from './config.js';
import { pool } from './db.js';
import { dmarcPolicy } from './dns.js';
import type { Lang } from './i18n.js';
import { isCollisionFreeDomain, usesGoogleMx } from './inbound/googleWorkspace.js';

export type Eligibility = { ok: true; policy: string; warning?: string } | { ok: false; reason: string };

// Mailbox providers known to DKIM-sign every outgoing mail with their own domain.
// gmail.com verified in lot 1; the others are expected to sign and remain to be
// confirmed with `oss check-eml`. Any other domain gets a warning, not a refusal:
// a custom domain may sign or not (e.g. OVH Exchange without DKIM enabled).
const KNOWN_SIGNING_DOMAINS = new Set([
  'gmail.com', 'googlemail.com',
  'outlook.com', 'outlook.fr', 'hotmail.com', 'hotmail.fr', 'live.com', 'live.fr', 'msn.com',
  'icloud.com', 'me.com', 'mac.com',
  'yahoo.com', 'yahoo.fr',
  'orange.fr', 'wanadoo.fr', 'free.fr', 'laposte.net',
  'proton.me', 'protonmail.com',
]);
const DEV_KNOWN_DOMAINS = new Set(['dev.test', 'weak.test']);

/** One of the consumer mailbox providers above (no DNS lookup needed to know it). */
export function isKnownConsumerDomain(domain: string): boolean {
  return KNOWN_SIGNING_DOMAINS.has(domain);
}

function isKnownSigner(domain: string): boolean {
  return KNOWN_SIGNING_DOMAINS.has(domain) || (config.devDnsZone && DEV_KNOWN_DOMAINS.has(domain));
}

/** Verdict for a recipient address; `reason` / `warning` in `lang` (AMENDMENT-native §8.2). */
export async function checkRecipientDomain(email: string, lang: Lang = 'fr'): Promise<Eligibility> {
  const domain = email.split('@')[1];
  const policy = await dmarcPolicy(domain);
  // Google Workspace always signs outgoing mail (default gappssmtp key when the admin
  // has not enabled DKIM); usable as proof only for collision-free domains.
  const googleSigned = isCollisionFreeDomain(domain) && (await usesGoogleMx(domain));
  if (!policy && googleSigned) return { ok: true, policy: 'absent' };
  if (!policy) {
    return {
      ok: false,
      reason:
        lang === 'en'
          ? `The domain ${domain} publishes no DMARC policy: its mail service probably does not sign its e-mails. The recipient could not confirm their mailbox.`
          : `Le domaine ${domain} ne publie aucune politique DMARC : sa messagerie ne signe probablement pas ses e-mails. Le destinataire ne pourrait pas confirmer sa boîte.`,
    };
  }
  if (isKnownSigner(domain) || googleSigned) return { ok: true, policy };

  // Learned from past proofs (see domain_stats).
  const { rows } = await pool.query(
    'SELECT proofs_ok, proofs_unsigned FROM domain_stats WHERE domain=$1',
    [domain],
  );
  const stats = rows[0];
  if (stats?.proofs_ok > 0) return { ok: true, policy };
  if (stats?.proofs_unsigned > 0) {
    return {
      ok: true,
      policy,
      warning:
        lang === 'en'
          ? `Warning: a recent e-mail from ${domain} was not signed (DKIM). The recipient will probably not be able ` +
            `to decrypt the secret until the administrator of ${domain} enables DKIM.`
          : `Attention : un e-mail récent venant de ${domain} n'était pas signé (DKIM). Le destinataire ne pourra ` +
            `probablement pas déchiffrer le secret tant que l'administrateur de ${domain} n'aura pas activé DKIM.`,
    };
  }
  return {
    ok: true,
    policy,
    warning:
      lang === 'en'
        ? `We do not know ${domain} yet. The recipient can decrypt the secret if their mail service signs its e-mails (DKIM). ` +
          `Otherwise the page will tell them what to ask their administrator.`
        : `Nous ne connaissons pas encore ${domain}. Le destinataire pourra déchiffrer le secret si sa messagerie signe ses e-mails (DKIM). ` +
          `Sinon, la page lui dira quoi demander à son administrateur.`,
  };
}
