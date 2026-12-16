// What may appear in logs. A shareId is half of what opens a share, a nonce names a live session, and an address is
// personal data: logs carry a short hash of the first two (the same `shareHash` as telemetry) and never a query
// string (`/api/eligibility?email=…`).
import crypto from 'node:crypto';
import { config } from './config.js';
import { sha256 } from './crypto.js';

/** First 16 hex of sha256: enough to follow one share or session through the logs, useless to open it. */
export const logRef = (secret: string): string => sha256(secret).toString('hex').slice(0, 16);

// Derived from the KEK: an address pseudonym cannot be recomputed from a guessed address without the server's secret.
const pseudonymKey = crypto.createHmac('sha256', config.kek).update('onesafe-share log pseudonym v1').digest();

/** Short keyed hash of personal data (an address): the same value links log lines, and reveals nothing without the KEK. */
export const pseudonym = (value: string): string =>
  crypto.createHmac('sha256', pseudonymKey).update(value).digest('hex').slice(0, 12);

/** A request URL as logged: identifiers in the path replaced by their `logRef`, the query string dropped. */
export function redactUrl(url: string): string {
  const q = url.indexOf('?');
  const path = (q < 0 ? url : url.slice(0, q))
    .replace(/^(\/api\/shares\/)([A-Za-z0-9_-]{22})(?=\/|$)/, (_m, pre: string, id: string) => `${pre}~${logRef(id)}`)
    .replace(/^(\/api\/verifications\/)([0-9a-f]{32})(?=\/|$)/, (_m, pre: string, nonce: string) => `${pre}~${logRef(nonce)}`);
  return q < 0 ? path : `${path}?…`;
}

/** Free text as logged: the local part of every address it quotes is dropped (`…@example.org`). */
export const redactAddresses = (text: string): string => text.replace(/[^\s@<>"',;:()]+@/g, '…@');
