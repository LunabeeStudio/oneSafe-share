// What a proof e-mail must look like beyond its DKIM signature: the subject the recipient is asked to send, and the
// checks that tell a message they composed on purpose from one that was replayed or produced by a machine.
// No database or configuration here, so the dev tools and tests can use it alone.
import { simpleParser, type ParsedMail } from 'mailparser';
import type { Lang } from '../i18n.js';

const SUBJECT_START: Record<Lang, string> = {
  fr: 'Je confirme ouvrir le partage oneSafe envoyé par ',
  en: 'I confirm opening the oneSafe share sent by ',
};
const ANONYMOUS_SENDER: Record<Lang, string> = { fr: 'un expéditeur', en: 'a sender' };

const subjectTag = (nonce: string): string => `[${nonce.slice(0, 8)}]`;

/** The subject the recipient is asked to send (§5.6): the anti-phishing line, then the `[nonce8]` tag. */
export function proofSubject(l: Lang, who: string | null, nonce: string): string {
  return `${SUBJECT_START[l]}${who ?? ANONYMOUS_SENDER[l]} ${subjectTag(nonce)}`;
}

/**
 * True when `subject` is the confirmation line for this nonce, in either language, whatever the sender name.
 * Anchored at both ends: "Automatic reply: …" or "Re: …" around an echoed subject is not a confirmation.
 */
export function isProofSubject(subject: string | undefined, nonce: string): boolean {
  const s = (subject ?? '').normalize('NFC').replace(/\s+/g, ' ').trim();
  const end = ` ${subjectTag(nonce)}`;
  return Object.values(SUBJECT_START).some((start) => s.startsWith(start) && s.endsWith(end) && s.length > start.length + end.length);
}

/** Headers a message carries once; a second instance may be one added after signing. */
const SINGLE_HEADERS = ['from', 'to', 'cc', 'subject', 'message-id', 'date', 'reply-to', 'sender'];

/** Name of a header of SINGLE_HEADERS present more than once, or null. */
export function duplicatedHeader(mail: ParsedMail): string | null {
  const seen = new Set<string>();
  for (const { key } of mail.headerLines) {
    if (!SINGLE_HEADERS.includes(key)) continue;
    if (seen.has(key)) return key;
    seen.add(key);
  }
  return null;
}

/**
 * Why the message was not composed by a person as a new message (auto-reply, vacation notice, bounce, bulk mail,
 * reply to another message), or null. A proof is a new message sent on purpose; an auto-responder answering a
 * mail whose Reply-To is the verification address is not.
 */
export function automatedMailReason(mail: ParsedMail): string | null {
  const text = (name: string): string => {
    const v = mail.headers.get(name);
    return (typeof v === 'string' ? v : '').trim().toLowerCase();
  };
  const autoSubmitted = text('auto-submitted');
  if (mail.headers.has('auto-submitted') && !/^no\b/.test(autoSubmitted)) return 'message automatique (Auto-Submitted)';
  if (['bulk', 'junk', 'list', 'auto_reply', 'auto-reply'].includes(text('precedence'))) return 'message automatique (Precedence)';
  for (const name of ['x-autoreply', 'x-autorespond', 'x-auto-response-suppress']) {
    if (mail.headers.has(name)) return `message automatique (${name})`;
  }
  if (mail.headers.has('in-reply-to') || mail.headers.has('references')) return 'réponse à un autre message (In-Reply-To / References)';
  const contentType = mail.headers.get('content-type') as { value?: string } | undefined;
  if (String(contentType?.value ?? '').toLowerCase() === 'multipart/report') return 'notification de remise (multipart/report)';
  return null;
}

const ADDR_SPEC = String.raw`[^\s@<>()",;:\\\[\]]+@[a-z0-9.-]+`;
/** `addr-spec`, or a display name (words and quoted strings) followed by `<addr-spec>`; nothing else. */
const STRICT_FROM = new RegExp(
  String.raw`^(?:(${ADDR_SPEC})|(?:"(?:[^"\\]|\\.)*"|[^<>()",;:@\\\[\]])*<(${ADDR_SPEC})>)$`,
  'i',
);

/**
 * The address of a raw `From:` header line when it has one unambiguous reading, lower-cased; else null. No comment,
 * group, address list, route or second angle-addr: those are where address parsers disagree with each other.
 */
export function strictFromAddress(line: string): string | null {
  const value = line.replace(/\r?\n[ \t]+/g, ' ').replace(/^from[ \t]*:/i, '').trim();
  const m = STRICT_FROM.exec(value);
  return m ? (m[1] ?? m[2]).toLowerCase() : null;
}

/** The message reduced to the header lines a signature covers, parsed like any other message. */
export function parseSignedHeaders(lines: string[]): Promise<ParsedMail> {
  return simpleParser(Buffer.from(`${lines.join('\r\n')}\r\n\r\n`), {
    skipHtmlToText: true,
    skipTextToHtml: true,
    skipImageLinks: true,
  });
}
