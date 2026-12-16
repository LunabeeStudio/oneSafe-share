// Message-level rules 1–4 (DKIM), shared by the inbound pipeline and the
// `check-eml` diagnostic.
//
// Deviation from the original spec (lot 1 finding): rule 5 (DMARC p=quarantine|reject)
// is dropped — gmail.com, outlook.com and hotmail.com publish p=none. DMARC only tells
// receivers what to do with *unauthenticated* mail; we refuse those anyway. Instead,
// rule 2 uses STRICT alignment (d= must equal the From domain): relaxed alignment would
// let a subdomain delegated to a third party (d=mail.corp.com) sign for ceo@corp.com.
// One exception: Google Workspace's default signature (d=<domain>.<date>.gappssmtp.com)
// for collision-free domains — see googleWorkspace.ts. Always evaluated on the raw message:
// Authentication-Results headers added upstream are never trusted.
import { authenticate } from 'mailauth';
import { config } from '../config.js';
import { resolver } from '../dns.js';
import { googleMxStatus, isGoogleDefaultAlignedFor, isGoogleDefaultSigner } from './googleWorkspace.js';
import { strictFromAddress } from './proof.js';

export interface Envelope {
  ip?: string;
  helo?: string;
  mailFrom?: string;
}

/** Per-signature verdict, for diagnostics. */
export interface SignatureReport {
  domain: string;
  selector: string;
  algo: string;
  keyBits: number | null;
  signedHeaders: string[];
  result: string;
  /** How d= matches the From domain: exact, or Google Workspace default signature. */
  alignment: 'exact' | 'google-workspace-default' | null;
  /** First rule (1–4) this signature fails, or null when it satisfies all of them. */
  failedRule: number | null;
  reason: string;
}

export interface RulesResult {
  ok: boolean;
  /**
   * The failure may go away on a retry (DKIM key or MX lookup temporarily failed): the caller defers the message
   * instead of rejecting the proof.
   */
  transient?: boolean;
  /** Highest-ranked failure, e.g. "règle 3 : en-têtes non signés (to)". */
  reason: string;
  fromAddr?: string;
  dkimDomain?: string;
  /** `t=` of the accepted signature, when it has one. */
  signatureTimestamp: Date | null;
  /**
   * Raw header lines the accepted signature covers. Anything the proof relies on (nonce, subject, date) is read
   * from these, never from the whole message: a header prepended after signing is not among them.
   */
  signedHeaderLines: string[];
  /** Informational only (not a rule any more). */
  dmarcPolicy: string | null;
  signatures: SignatureReport[];
}

const REQUIRED_SIGNED_HEADERS = ['from', 'to', 'subject'];

function domainOf(addr: string): string {
  return addr.slice(addr.lastIndexOf('@') + 1).toLowerCase();
}

/**
 * Strict alignment (d= is exactly the From domain), or Google Workspace default key. The default key is only accepted
 * while the From domain's MX is Google's (`googleMx`), as at creation: a domain that left Workspace keeps its old
 * gappssmtp key name, which a new Workspace tenant of a colliding name could sign with.
 */
function alignment(d: string, fromDomain: string, googleMx: boolean): SignatureReport['alignment'] {
  if (d.toLowerCase() === fromDomain) return 'exact';
  if (googleMx && isGoogleDefaultAlignedFor(d, fromDomain)) return 'google-workspace-default';
  return null;
}

function judge(r: any, fromDomain: string, googleMx: boolean): Pick<SignatureReport, 'failedRule' | 'reason'> {
  if (r.status?.result !== 'pass') {
    const why = r.status?.comment ? `, ${r.status.comment}` : '';
    return { failedRule: 1, reason: `règle 1 : signature DKIM ${r.status?.result ?? 'invalide'} (d=${r.signingDomain}${why})` };
  }
  if (String(r.algo) === 'rsa-sha1') {
    return { failedRule: 1, reason: `règle 1 : algorithme rsa-sha1 interdit (RFC 8301)` };
  }
  if (!alignment(r.signingDomain, fromDomain, googleMx)) {
    if (isGoogleDefaultSigner(r.signingDomain)) {
      return {
        failedRule: 2,
        reason: `règle 2 : signature Google Workspace par défaut (d=${r.signingDomain}) non acceptable pour ${fromDomain} (DKIM du domaine non activé ; sous-domaine, tiret ou autre domaine principal)`,
      };
    }
    return { failedRule: 2, reason: `règle 2 : d=${r.signingDomain} ≠ domaine du From (${fromDomain})` };
  }
  const signed = String(r.signingHeaders?.keys ?? '').split(':').map((h) => h.trim().toLowerCase());
  const missing = REQUIRED_SIGNED_HEADERS.filter((h) => !signed.includes(h));
  if (missing.length) return { failedRule: 3, reason: `règle 3 : en-têtes non signés (${missing.join(', ')})` };
  const ed25519 = String(r.algo).startsWith('ed25519');
  if (!ed25519 && !(r.modulusLength >= 2048)) {
    return { failedRule: 4, reason: `règle 4 : clé RSA trop faible (${r.modulusLength ?? '?'} bits)` };
  }
  return { failedRule: null, reason: 'ok' };
}

export async function checkMessageRules(raw: Buffer, env: Envelope = {}): Promise<RulesResult> {
  const auth = await authenticate(raw, {
    resolver: resolver as never,
    ip: env.ip ?? '127.0.0.1',
    helo: env.helo,
    sender: env.mailFrom,
    mta: config.verifyDomain,
    disableArc: true, // ARC ignored in the MVP: forwarded mail is refused.
    disableBimi: true,
  });
  const dmarcPolicy = String((auth.dmarc as any)?.policy ?? (auth.dmarc as any)?.p ?? '').toLowerCase() || null;

  const unsigned = { signatureTimestamp: null, signedHeaderLines: [] };
  const froms = auth.dkim?.headerFrom ?? [];
  if (froms.length !== 1 || auth.dkim?.fromFields !== 1) {
    return { ok: false, reason: 'en-tête From absent ou multiple', ...unsigned, dmarcPolicy, signatures: [] };
  }
  const fromAddr = String(froms[0]).toLowerCase();
  const fromDomain = domainOf(fromAddr);

  // Rules 1–4: at least one signature must satisfy all of them. Third-party
  // signatures (d=sendgrid.net…) naturally fail alignment and are ignored.
  const results = ((auth.dkim?.results ?? []) as any[]).filter((r) => r.status?.result !== 'none'); // "none" = no signature at all
  // The MX is looked up only for a Google default signature that would otherwise be aligned.
  const mx = results.some((r) => r.status?.result === 'pass' && isGoogleDefaultAlignedFor(String(r.signingDomain), fromDomain))
    ? await googleMxStatus(fromDomain)
    : 'other';
  const googleMx = mx === 'google';
  const signatures: SignatureReport[] = results.map((r) => ({
    domain: r.signingDomain,
    selector: r.selector,
    algo: r.algo,
    keyBits: r.modulusLength ?? null,
    signedHeaders: String(r.signingHeaders?.keys ?? '').split(':').map((h) => h.trim().toLowerCase()).filter(Boolean),
    result: r.status?.result ?? 'unknown',
    alignment: alignment(r.signingDomain, fromDomain, googleMx),
    ...judge(r, fromDomain, googleMx),
  }));
  const goodIndex = signatures.findIndex((s) => s.failedRule === null);
  if (goodIndex < 0) {
    // Report the failure of the signature that went furthest through the rules.
    const best = [...signatures].sort((a, b) => (b.failedRule ?? 0) - (a.failedRule ?? 0))[0];
    // A key that could not be fetched, or an unknown MX, may be a passing proof on the next delivery attempt.
    const transient = mx === 'unknown' || signatures.some((s) => s.result === 'temperror');
    return {
      ok: false,
      transient,
      reason: best?.reason ?? 'règle 1 : aucune signature DKIM',
      fromAddr,
      ...unsigned,
      dmarcPolicy,
      signatures,
    };
  }
  const good = signatures[goodIndex];
  const accepted = results[goodIndex];
  const signedHeaderLines: string[] = (accepted.signingHeaders?.headers ?? []).map(String);

  // The address rule 6 compares comes out of an address parser. It is trusted only for a From an address parser
  // cannot read two ways: comments, groups, lists and nested angle brackets are refused.
  const signedFrom = signedHeaderLines.find((l) => /^from[ \t]*:/i.test(l));
  if (!signedFrom || strictFromAddress(signedFrom) !== fromAddr) {
    return {
      ok: false,
      reason: 'en-tête From non conforme (une adresse seule ou « Nom <adresse> »)',
      fromAddr,
      ...unsigned,
      dmarcPolicy,
      signatures,
    };
  }

  return {
    ok: true,
    reason: 'ok',
    fromAddr,
    dkimDomain: good.domain,
    signatureTimestamp: accepted.signTime ? new Date(accepted.signTime) : null,
    signedHeaderLines,
    dmarcPolicy,
    signatures,
  };
}
