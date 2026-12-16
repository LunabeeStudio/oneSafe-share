// Lot 1 diagnostic: evaluate rules 1–4 (DKIM, real DNS) on a real
// message exported as .eml (Gmail « Afficher l'original », Outlook « Afficher la source »…).
// Rules 6–9 depend on a live share/nonce and are not evaluated here.
//
//   docker compose exec -T backend node dist/dev/check-eml.js < message.eml
import { simpleParser } from 'mailparser';
import { checkMessageRules } from '../inbound/rules.js';

const chunks: Buffer[] = [];
for await (const c of process.stdin) chunks.push(c as Buffer);
const raw = Buffer.concat(chunks);
if (!raw.length) {
  console.error('usage: check-eml < message.eml');
  process.exit(2);
}

const parsed = await simpleParser(raw, { skipHtmlToText: true, skipTextToHtml: true, skipImageLinks: true });
const rules = await checkMessageRules(raw);
console.log(
  JSON.stringify({
    ...rules,
    subject: parsed.subject ?? null,
    date: parsed.date?.toISOString() ?? null,
    messageId: parsed.messageId ?? null,
    // What the receiving provider concluded — informational only, never trusted.
    upstreamAuthResults: [parsed.headers.get('authentication-results')].flat().filter(Boolean).map(String),
  }),
);
